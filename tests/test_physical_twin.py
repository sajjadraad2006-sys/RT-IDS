"""Tests for PhysicalTwinMonitor and Z3 Invariant I_5 end-to-end CPS verification."""
import numpy as np

from backend.safety.formal_verifier import FormalSafetyVerifier, InvariantType
from backend.safety.physical_twin import PhysicalTwinMonitor


def test_physical_twin_detects_dynamics_and_valve_conflict(tmp_path):
    rng = np.random.default_rng(9)
    n = 300
    t = np.linspace(0, 20, n)
    fcv_d = 50.0 + 10.0 * np.sin(t)
    fcv_z = fcv_d + rng.normal(0, 0.2, size=n)
    flow = 2.0 * fcv_z + rng.normal(0, 0.3, size=n)
    X_train = np.column_stack([fcv_d, fcv_z, flow])
    cols = ["P1_FCV01D", "P1_FCV01Z", "P1_FT01"]

    twin = PhysicalTwinMonitor(alpha=5.0).fit(X_train, feature_names=cols)
    res_ok, conf_ok = twin.score_sequence(X_train)
    assert float(np.median(res_ok[2:])) < 2.0
    assert float(conf_ok.mean()) < 0.05

    # Inject spoofing / physical anomaly: valve command diverges from feedback and exceeds envelope
    X_attack = X_train[:30].copy()
    X_attack[15:, 0] = 95.0   # commanded 95%
    X_attack[15:, 1] = 10.0   # actual stuck at 10%
    X_attack[15:, 2] = 350.0  # physical sensor spike
    res_atk, conf_atk = twin.score_sequence(X_attack)
    assert float(res_atk[15:].max()) > float(res_ok[2:].max())
    assert float(conf_atk[15:].max()) >= 0.5

    # Save & reload round-trip
    p = tmp_path / "twin.pkl"
    twin.save(p)
    twin2 = PhysicalTwinMonitor().load(p)
    res2, conf2 = twin2.score_sequence(X_attack)
    np.testing.assert_allclose(res2, res_atk)
    np.testing.assert_allclose(conf2, conf_atk)

    # Wire directly into FormalSafetyVerifier Invariant I5
    verifier = FormalSafetyVerifier(
        system_secret_key=b"test_secret_32_bytes_key_123456!",
        physical_residual_threshold=2.5,
    )
    params = twin2.to_verifier_parameters(float(res2[16]), float(conf2[16]), port=502)
    blocked = verifier.verify_and_sign("drop_port", "502", severity="critical", confidence=0.99, parameters=params)
    assert blocked.admitted is False
    assert InvariantType.I5_PHYSICAL_SAFETY in blocked.violated_invariants


def test_physical_twin_cross_plant_scaling_high_dim_and_soft_conflict(tmp_path):
    """High-dimensional (D=20) plant stays calibrated near p99=2.0 and grades conflict softly."""
    rng = np.random.default_rng(17)
    n = 600
    t = np.linspace(0, 40, n)
    # 3 valves (*D/*Z = 6 cols) + 14 coupled plant sensors = 20 channels (boiler/turbine-like)
    cols = []
    cols_data = []
    for k in range(3):
        cmd = 45.0 + 15.0 * np.sin(t + k * 0.7)
        pos = cmd + rng.normal(0, 0.25, size=n)
        cols.extend([f"P1_FCV0{k+1}D", f"P1_FCV0{k+1}Z"])
        cols_data.extend([cmd, pos])
    base_state = 200.0 + 30.0 * np.cos(t)
    for j in range(14):
        cols.append(f"P1_SENS{j+1:02d}")
        cols_data.append((j + 1) * 0.4 * base_state + rng.normal(0, 0.3, size=n))
    X_train = np.column_stack(cols_data)

    twin = PhysicalTwinMonitor(alpha=10.0, loo_alpha=100.0, envelope_margin_frac=0.10).fit(
        X_train, feature_names=cols
    )
    res_ben, conf_ben = twin.score_sequence(X_train)
    assert 0.5 <= float(np.percentile(res_ben[2:], 99.0)) <= 2.35
    assert float(np.percentile(conf_ben, 99.0)) < 0.05

    # 1. Mild single-channel excursion (e.g. setpoint ramp slightly beyond envelope) -> graded, < 0.55
    X_mild = X_train[:40].copy()
    span_ch = float(X_train[:, 6].max() - X_train[:, 6].min())
    X_mild[20:, 6] = float(X_train[:, 6].max()) + 0.16 * span_ch
    res_mild, conf_mild = twin.score_sequence(X_mild)
    assert float(res_mild[20:].max()) >= 2.5
    assert 0.05 < float(conf_mild[20:].max()) < 0.55

    # 2. Single valve command-vs-position tampering in 20-channel plant -> no D dilution!
    X_valve = X_train[:40].copy()
    X_valve[20:, 0] = 95.0
    X_valve[20:, 1] = 10.0
    res_valve, conf_valve = twin.score_sequence(X_valve)
    assert float(res_valve[20:].max()) >= 2.5
    assert float(conf_valve[20:].max()) >= 0.5
    assert float(conf_valve[20:].mean()) > float(conf_mild[20:].mean())

    # Round-trip save/load fidelity
    pkl = tmp_path / "twin20.pkl"
    twin.save(pkl)
    twin_loaded = PhysicalTwinMonitor().load(pkl)
    r_l, c_l = twin_loaded.score_sequence(X_valve)
    np.testing.assert_allclose(r_l, res_valve)
    np.testing.assert_allclose(c_l, conf_valve)


def test_physical_twin_generic_plc_pairs_and_slow_ramp():
    """Auto-detects generic cmd/fb & _cmd/_pos pairs across conveyors, tanks, and boilers."""
    rng = np.random.default_rng(42)
    n = 400
    t = np.linspace(0, 40, n)
    conv_cmd = 60.0 + 15.0 * np.sin(t)
    conv_fb = conv_cmd + rng.normal(0, 0.2, size=n)
    heater_cmd = 40.0 + 10.0 * np.cos(t * 0.7)
    heater_pos = heater_cmd + rng.normal(0, 0.2, size=n)
    temp = 1.8 * heater_pos + rng.normal(0, 0.3, size=n)
    cols = ["cmd_conveyor", "fb_conveyor", "boiler_heater_cmd", "boiler_heater_pos", "boiler_temp"]
    X_ben = np.column_stack([conv_cmd, conv_fb, heater_cmd, heater_pos, temp])

    twin = PhysicalTwinMonitor().fit(X_ben, feature_names=cols)
    assert (0, 1) in twin._cmd_pos_pairs
    assert (2, 3) in twin._cmd_pos_pairs

    res_ok, conf_ok = twin.score_sequence(X_ben)
    assert float(np.percentile(res_ok[25:], 99.0)) <= 2.35
    assert float(np.percentile(conf_ok, 99.0)) < 0.05

    # Inject a very slow sensor bias drift (+1.0 deg on boiler_temp) + actuator mismatch
    X_drift = X_ben[:160].copy()
    X_drift[40:, 4] += np.linspace(0.0, 2.5, 120)
    res_d, _ = twin.score_sequence(X_drift)
    assert float(res_d[100:].max()) >= 2.5

    X_jam = X_ben[:40].copy()
    X_jam[20:, 0] = 85.0
    X_jam[20:, 1] = 0.0
    _, conf_jam = twin.score_sequence(X_jam)
    assert float(conf_jam[20:].max()) >= 0.5
