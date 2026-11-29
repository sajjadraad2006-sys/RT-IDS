"""Stage 4 tests: trained on benign only, unseen distribution must score
higher reconstruction error than benign (unknown-anomaly signal).

Validates: threshold calibration, anomaly ratio, save/load, and score_batch."""
import numpy as np
from backend.detection.autoencoder import AutoencoderDetector
from backend.detection.features import FEATURE_NAMES

N_FEATURES = len(FEATURE_NAMES)


def test_autoencoder_flags_unseen_pattern():
    rng = np.random.default_rng(2)
    X_benign = rng.normal(0, 1, size=(3000, N_FEATURES))
    X_val = rng.normal(0, 1, size=(500, N_FEATURES))
    ae = AutoencoderDetector(n_features=N_FEATURES, k=3.0).fit(
        X_benign, X_val, epochs=3, batch=256)
    assert ae.threshold is not None and ae.threshold > 0
    unseen = rng.normal(6, 1, size=(1, N_FEATURES))[0]  # distribution shift = attack
    benign_err = ae.score(rng.normal(0, 1, size=(1, N_FEATURES))[0])
    assert ae.score(unseen) > benign_err
    flagged, err = ae.is_unknown_anomaly(unseen)
    assert flagged and err > ae.threshold


def test_benign_stays_below_threshold():
    rng = np.random.default_rng(2)
    X_benign = rng.normal(0, 1, size=(3000, N_FEATURES))
    X_val = rng.normal(0, 1, size=(500, N_FEATURES))
    ae = AutoencoderDetector(n_features=N_FEATURES, k=3.0).fit(
        X_benign, X_val, epochs=5, batch=256)
    # Most benign flows should NOT be flagged (some at boundary is OK)
    benign_test = rng.normal(0, 1, size=(100, N_FEATURES))
    errors = ae.score_batch(benign_test)
    flagged_count = np.sum(errors > ae.threshold)
    # With k=3, we expect <5% false positives on benign
    assert flagged_count < 10, f"Too many false positives: {flagged_count}/100"


def test_anomaly_ratio():
    rng = np.random.default_rng(2)
    X_benign = rng.normal(0, 1, size=(3000, N_FEATURES))
    X_val = rng.normal(0, 1, size=(500, N_FEATURES))
    ae = AutoencoderDetector(n_features=N_FEATURES, k=3.0).fit(
        X_benign, X_val, epochs=3, batch=256)
    unseen = rng.normal(6, 1, size=(1, N_FEATURES))[0]
    err = ae.score(unseen)
    ratio = ae.anomaly_ratio(err)
    assert ratio > 3.0, "Unseen pattern should be >3 std devs from mean"


def test_score_batch():
    rng = np.random.default_rng(2)
    X_benign = rng.normal(0, 1, size=(1000, N_FEATURES))
    X_val = rng.normal(0, 1, size=(200, N_FEATURES))
    ae = AutoencoderDetector(n_features=N_FEATURES, k=3.0).fit(
        X_benign, X_val, epochs=2, batch=256)
    scores = ae.score_batch(rng.normal(0, 1, size=(50, N_FEATURES)))
    assert len(scores) == 50
    assert all(s >= 0 for s in scores)


def test_save_and_load(tmp_path):
    rng = np.random.default_rng(2)
    X_benign = rng.normal(0, 1, size=(1000, N_FEATURES))
    X_val = rng.normal(0, 1, size=(200, N_FEATURES))
    ae = AutoencoderDetector(n_features=N_FEATURES, k=3.0).fit(
        X_benign, X_val, epochs=2, batch=256)
    path = tmp_path / "ae_test.pt"
    ae.save(path)

    ae2 = AutoencoderDetector(n_features=N_FEATURES).load(path, N_FEATURES)
    assert ae2.threshold is not None
    assert abs(ae2.threshold - ae.threshold) < 1e-4


def test_autoencoder_empirical_quantile_calibration():
    """Verify that autoencoder thresholding uses empirical quantile / percentile calibration."""
    rng = np.random.default_rng(42)
    X_benign = rng.normal(0, 1, size=(500, N_FEATURES))
    X_val = rng.normal(0, 1, size=(200, N_FEATURES))

    ae = AutoencoderDetector(n_features=N_FEATURES, quantile=99.0).fit(
        X_benign, X_val, epochs=2, batch=256
    )
    val_errs = ae.errors(X_val)
    expected_p99 = float(np.percentile(val_errs, 99.0))
    assert abs(ae.threshold - expected_p99) < 1e-5
    assert ae.quantile == 99.0


def test_normalizer_volumetric_log1p():
    """Verify that Normalizer with log_transform_skewed handles heavy-tailed volumetric features."""
    from backend.detection.normalizer import Normalizer, apply_log1p_volumetric

    # Heavy-tailed values like bytes_per_sec = 10,000,000
    sample = np.zeros((5, N_FEATURES))
    sample[:, 6] = [100.0, 1000.0, 100000.0, 5000000.0, 10000000.0]  # bytes_per_sec column

    norm = Normalizer(log_transform_skewed=True)
    norm.fit(sample)
    trans = norm.transform(sample)

    assert trans.shape == (5, N_FEATURES)
    assert not np.isnan(trans).any()
    assert not np.isinf(trans).any()
    # Check that heavy tail was squashed logarithmically rather than linearly blowing up
    assert np.all(np.abs(trans) < 100.0)


def test_fit_handles_remainder_one_batchnorm(tmp_path):
    """Remainder-1 final mini-batch must not trigger BatchNorm1d ValueError."""
    rng = np.random.default_rng(7)
    X_benign = rng.normal(0, 1, size=(33, N_FEATURES))  # 33 % 16 == 1
    X_val = rng.normal(0, 1, size=(12, N_FEATURES))

    ae = AutoencoderDetector(n_features=N_FEATURES, quantile=99.0).fit(
        X_benign, X_val, epochs=2, batch=16
    )
    assert ae.threshold is not None and np.isfinite(ae.threshold)


def test_custom_hidden_dims_save_and_load(tmp_path):
    rng = np.random.default_rng(11)
    X_benign = rng.normal(0, 1, size=(512, N_FEATURES))
    X_val = rng.normal(0, 1, size=(128, N_FEATURES))
    ae = AutoencoderDetector(
        n_features=N_FEATURES, quantile=99.0, hidden_dims=(128, 64, 16), dropout=0.05
    ).fit(X_benign, X_val, epochs=2, batch=128)
    path = tmp_path / "ae_wide.pt"
    ae.save(path)

    loaded = AutoencoderDetector(n_features=N_FEATURES).load(path, N_FEATURES)
    assert loaded.hidden_dims == (128, 64, 16)
    assert abs(loaded.threshold - ae.threshold) < 1e-5
    np.testing.assert_allclose(loaded.score_batch(X_val), ae.score_batch(X_val), rtol=1e-5, atol=1e-5)


def test_hybrid_res_ae_detects_shift_and_preserves_calibration(tmp_path):
    import torch
    torch.manual_seed(19)
    rng = np.random.default_rng(19)
    X_benign = rng.normal(0, 1, size=(1200, N_FEATURES))
    X_val = rng.normal(0, 1, size=(300, N_FEATURES))
    ae = AutoencoderDetector(
        n_features=N_FEATURES,
        quantile=99.0,
        hidden_dims=(128, 64, 24),
        dropout=0.05,
        architecture="hybrid_res_ae",
    ).fit(X_benign, X_val, epochs=10, batch=256)

    val_errs = ae.errors(X_val)
    assert abs(ae.threshold - float(np.percentile(val_errs, 99.0))) < 1e-5
    # Test subtle shift (only 4 features shifted slightly — hybrid catches both recon & latent shift)
    anomalous = rng.normal(0, 1, size=(64, N_FEATURES))
    anomalous[:, :4] += 5.0
    assert float(ae.score_batch(anomalous).mean()) > float(val_errs.mean()) * 2.5

    path = tmp_path / "hybrid_ae.pt"
    ae.save(path)
    loaded = AutoencoderDetector(n_features=N_FEATURES).load(path, N_FEATURES)
    assert loaded.architecture == "hybrid_res_ae"
    assert abs(loaded.threshold - ae.threshold) < 1e-5
    np.testing.assert_allclose(loaded.score_batch(X_val), val_errs, rtol=1e-5, atol=1e-5)
    assert ae.net is not None and not ae.net.training

    path = tmp_path / "ae_bn.pt"
    ae.save(path)
    loaded = AutoencoderDetector(n_features=N_FEATURES, device="cpu").load(path, N_FEATURES)
    assert loaded.net is not None and not loaded.net.training


def test_quantile_fraction_vs_100_percent():
    """Verify quantile=0.99 converts to 99th percentile while quantile=1.0 uses 1st/100th accurately."""
    rng = np.random.default_rng(11)
    X_benign = rng.normal(0, 1, size=(200, N_FEATURES))
    X_val = rng.normal(0, 1, size=(100, N_FEATURES))

    ae_frac = AutoencoderDetector(n_features=N_FEATURES, quantile=0.99).fit(
        X_benign, X_val, epochs=2, batch=64
    )
    val_errs_frac = ae_frac.errors(X_val)
    assert abs(ae_frac.threshold - float(np.percentile(val_errs_frac, 99.0))) < 1e-5

    ae_one = AutoencoderDetector(n_features=N_FEATURES, quantile=1.0).fit(
        X_benign, X_val, epochs=2, batch=64
    )
    val_errs_one = ae_one.errors(X_val)
    assert abs(ae_one.threshold - float(np.percentile(val_errs_one, 1.0))) < 1e-5


def test_hybrid_res_ae_multi_centroid_and_site_local_recalibration(tmp_path):
    """Verify multi-centroid Mahalanobis scoring, tighter bottleneck, legacy fallback, and site-local recalibration."""
    import torch

    torch.manual_seed(23)
    rng = np.random.default_rng(23)
    # Two distinct benign clusters (e.g. enterprise HTTP vs IoT telemetry)
    c1 = rng.normal(-2.5, 0.35, size=(600, N_FEATURES))
    c2 = rng.normal(2.5, 0.35, size=(600, N_FEATURES))
    X_benign = np.vstack([c1, c2])
    X_val = np.vstack([
        rng.normal(-2.5, 0.35, size=(200, N_FEATURES)),
        rng.normal(2.5, 0.35, size=(200, N_FEATURES)),
    ])
    ae = AutoencoderDetector(
        n_features=N_FEATURES,
        quantile=99.0,
        hidden_dims=(128, 64, 12),
        dropout=0.05,
        architecture="hybrid_res_ae",
        n_latent_clusters=16,
    ).fit(X_benign, X_val, epochs=8, batch=256)

    assert ae._z_centroids is not None
    assert ae._z_centroids.shape == (16, 12)

    # Point halfway between the two modes (0, 0, ...) should look anomalous relative to multi-centroid benign modes
    midpoint_anomalies = rng.normal(0.0, 0.25, size=(64, N_FEATURES))
    val_errs = ae.score_batch(X_val)
    mid_errs = ae.score_batch(midpoint_anomalies)
    assert float(mid_errs.mean()) > float(val_errs.mean()) * 1.5

    ckpt_path = tmp_path / "hybrid_multi.pt"
    ae.save(ckpt_path)
    loaded = AutoencoderDetector(n_features=N_FEATURES).load(ckpt_path, N_FEATURES)
    assert loaded._z_centroids is not None
    assert loaded._z_centroids.shape == (16, 12)
    np.testing.assert_allclose(loaded.score_batch(X_val), val_errs, rtol=1e-5, atol=1e-5)

    # Backward compatibility: single-center checkpoint without z_centroids
    raw_ckpt = torch.load(ckpt_path, map_location="cpu", weights_only=True)
    raw_ckpt.pop("z_centroids", None)
    raw_ckpt.pop("n_latent_clusters", None)
    legacy_path = tmp_path / "hybrid_single_legacy.pt"
    torch.save(raw_ckpt, legacy_path)
    loaded_legacy = AutoencoderDetector(n_features=N_FEATURES).load(legacy_path, N_FEATURES)
    assert loaded_legacy._z_centroids is None
    assert len(loaded_legacy.score_batch(X_val)) == len(X_val)

    # Site-local recalibration on shifted topology drives false positives back down to ~1%
    X_site_train = rng.normal(6.0, 0.4, size=(600, N_FEATURES))
    X_site_eval = rng.normal(6.0, 0.4, size=(400, N_FEATURES))
    fpr_before = float(np.mean(ae.score_batch(X_site_eval) > ae.threshold))
    assert fpr_before > 0.50

    ae.recalibrate_site_local(X_site_train, quantile=99.0, n_clusters=8)
    fpr_after = float(np.mean(ae.score_batch(X_site_eval) > ae.threshold))
    assert fpr_after < 0.05


