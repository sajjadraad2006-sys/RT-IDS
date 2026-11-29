"""Stage 3 tests on synthetic separable data (real eval is trainer.py on
CICIDS2017 — never fewer than 10k test samples).

Tests verify: class imbalance handling, feature importance, batch prediction,
and the confidence-gated attack classification."""
import numpy as np
from backend.detection.classifier import AttackClassifier
from backend.detection.features import FEATURE_NAMES

N_FEATURES = len(FEATURE_NAMES)


def test_classifier_learns_separable_data():
    rng = np.random.default_rng(1)
    benign = rng.normal(0, 0.3, size=(800, N_FEATURES))
    ddos = rng.normal(4, 0.3, size=(200, N_FEATURES))  # imbalanced on purpose
    X = np.vstack([benign, ddos])
    y = np.array(["Benign"] * 800 + ["DDoS"] * 200)
    clf = AttackClassifier().fit(X, y)
    label, conf = clf.predict(rng.normal(4, 0.3, size=(1, N_FEATURES))[0])
    assert label == "DDoS" and conf > 0.9
    assert clf.is_confident_attack(label, conf)
    assert len(clf.feature_importance(5)) >= 1


def test_benign_classified_correctly():
    rng = np.random.default_rng(1)
    benign = rng.normal(0, 0.3, size=(800, N_FEATURES))
    ddos = rng.normal(4, 0.3, size=(200, N_FEATURES))
    X = np.vstack([benign, ddos])
    y = np.array(["Benign"] * 800 + ["DDoS"] * 200)
    clf = AttackClassifier().fit(X, y)
    label, conf = clf.predict(rng.normal(0, 0.3, size=(1, N_FEATURES))[0])
    assert label == "Benign"
    assert not clf.is_confident_attack(label, conf)


def test_batch_predict():
    rng = np.random.default_rng(1)
    benign = rng.normal(0, 0.3, size=(800, N_FEATURES))
    ddos = rng.normal(4, 0.3, size=(200, N_FEATURES))
    X = np.vstack([benign, ddos])
    y = np.array(["Benign"] * 800 + ["DDoS"] * 200)
    clf = AttackClassifier().fit(X, y)
    labels, confs = clf.predict_batch(rng.normal(4, 0.3, size=(10, N_FEATURES)))
    assert len(labels) == 10
    assert len(confs) == 10
    assert all(isinstance(l, str) for l in labels)


def test_multiclass_classification():
    rng = np.random.default_rng(1)
    benign = rng.normal(0, 0.3, size=(400, N_FEATURES))
    ddos = rng.normal(4, 0.3, size=(100, N_FEATURES))
    scan = rng.normal(-4, 0.3, size=(100, N_FEATURES))
    X = np.vstack([benign, ddos, scan])
    y = np.array(["Benign"] * 400 + ["DDoS"] * 100 + ["PortScan"] * 100)
    clf = AttackClassifier().fit(X, y)
    assert len(clf.classes_) == 3
    assert "DDoS" in clf.classes_ and "PortScan" in clf.classes_


def test_classifier_rare_boost_threshold():
    rng = np.random.default_rng(7)
    X = np.vstack([
        rng.normal(0, 0.3, size=(300, N_FEATURES)),
        rng.normal(4, 0.3, size=(50, N_FEATURES)),
    ])
    y = np.array(["Benign"] * 300 + ["WebAttack"] * 50)
    clf = AttackClassifier().fit(
        X, y, n_estimators=20, max_depth=3,
        max_class_weight=4.0, weight_power=0.5, rare_boost_threshold=100,
    )
    label, conf = clf.predict(rng.normal(4, 0.3, size=(1, N_FEATURES))[0])
    assert label == "WebAttack" and conf > 0.8


def test_classifier_early_stopping_temperature_and_v4_schema(tmp_path):
    from backend.detection.features import FEATURE_NAMES_V4

    rng = np.random.default_rng(13)
    n_v4 = len(FEATURE_NAMES_V4)
    X_tr = np.vstack([rng.normal(0, 0.4, size=(400, n_v4)), rng.normal(3.5, 0.4, size=(150, n_v4))])
    y_tr = np.array(["Benign"] * 400 + ["DDoS"] * 150)
    X_val = np.vstack([rng.normal(0, 0.4, size=(120, n_v4)), rng.normal(3.5, 0.4, size=(60, n_v4))])
    y_val = np.array(["Benign"] * 120 + ["DDoS"] * 60)

    clf = AttackClassifier().fit(
        X_tr,
        y_tr,
        n_estimators=100,
        max_depth=4,
        validation_data=(X_val, y_val),
        early_stopping_rounds=10,
        use_lightgbm=True,
        lgb_weight=0.35,
        calibrate_temperature=True,
    )
    assert clf.feature_names == FEATURE_NAMES_V4
    assert clf.lgb_model is not None
    assert 0.3 <= clf.temperature <= 3.0
    probs = clf.predict_proba(X_val)
    assert probs.shape == (len(X_val), 2)
    np.testing.assert_allclose(probs.sum(axis=1), np.ones(len(X_val)), atol=1e-5)

    p = tmp_path / "clf_v4.pkl"
    clf.save(p)
    loaded = AttackClassifier().load(p)
    assert loaded.feature_names == FEATURE_NAMES_V4
    assert abs(loaded.temperature - clf.temperature) < 1e-6
    np.testing.assert_allclose(loaded.predict_proba(X_val), probs, atol=1e-5)

