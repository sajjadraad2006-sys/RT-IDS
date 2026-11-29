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
