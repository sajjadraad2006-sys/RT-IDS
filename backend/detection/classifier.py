"""Stage 3 — Supervised classifier (XGBoost).

Known-attack classification with confidence scoring. Handles class imbalance
with per-class weights (CICIDS2017 is heavily imbalanced: ~83% Benign).
Exposes feature importances for the dashboard's explainability panel.

No accuracy is assumed. Metrics must come from the artifact manifest produced
from an independently held-out, validated dataset.

Thesis fix #2: The thesis evaluated on only 100 samples with BERTScore.
We enforce minimum 10,000 test samples and report precision/recall/F1.
"""
from __future__ import annotations
import logging
import numpy as np
from pathlib import Path
import joblib
from ..config import CLASSES, CLASSIFIER_CONFIDENCE
from .features import FEATURE_NAMES, FEATURE_NAMES_V4

log = logging.getLogger("cyberguard.classifier")


def _temperature_scale_probs(probs: np.ndarray, temperature: float) -> np.ndarray:
    """Apply post-hoc temperature scaling to class probabilities cleanly."""
    t = float(temperature)
    if t <= 0.0 or abs(t - 1.0) < 1e-6:
        return probs
    p = np.clip(probs, 1e-12, 1.0)
    logits = np.log(p) / t
    logits -= np.max(logits, axis=1, keepdims=True)
    exp_l = np.exp(logits)
    return exp_l / np.sum(exp_l, axis=1, keepdims=True)


class AttackClassifier:
    """Multi-class classifier for known attack types (XGBoost + optional LightGBM ensemble + Temperature Scaling)."""

    def __init__(self, confidence_threshold: float | None = None) -> None:
        self.model = None  # xgboost.XGBClassifier once trained
        self.lgb_model = None  # optional lightgbm.LGBMClassifier
        self.lgb_weight: float = 0.0
        self.temperature: float = 1.0
        self.feature_names: list[str] = list(FEATURE_NAMES)
        self.fitted = False
        self.classes_: list[str] = []
        self.confidence_threshold = float(
            CLASSIFIER_CONFIDENCE if confidence_threshold is None else confidence_threshold
        )

    def fit(self, X: np.ndarray, y: np.ndarray,
            n_estimators: int = 300, max_depth: int = 8,
            max_class_weight: float | None = None,
            weight_power: float = 1.0,
            rare_boost_threshold: int | None = None,
            validation_data: tuple[np.ndarray, np.ndarray] | None = None,
            early_stopping_rounds: int | None = 25,
            use_lightgbm: bool = False,
            lgb_weight: float = 0.35,
            calibrate_temperature: bool = False) -> "AttackClassifier":
        """Train the classifier on labeled data with optional early stopping, LightGBM ensemble, and temperature scaling."""
        from xgboost import XGBClassifier
        from sklearn.preprocessing import LabelEncoder

        if X.ndim == 2 and X.shape[1] == len(FEATURE_NAMES_V4):
            self.feature_names = list(FEATURE_NAMES_V4)
        else:
            self.feature_names = list(FEATURE_NAMES)

        # Encode string labels to integers for XGBoost
        self._le = LabelEncoder()
        y_enc = self._le.fit_transform(y)
        self.classes_ = list(self._le.classes_)

        # Compute class weights for imbalance handling
        classes_unique, counts = np.unique(y_enc, return_counts=True)
        if rare_boost_threshold is not None and rare_boost_threshold > 0:
            cap = float(max_class_weight or 4.0)
            weights = {
                c: (1.0 if n >= rare_boost_threshold else min(cap, (rare_boost_threshold / n) ** float(weight_power)))
                for c, n in zip(classes_unique, counts)
            }
        else:
            weights = {
                c: (len(y_enc) / (len(classes_unique) * n)) ** float(weight_power)
                for c, n in zip(classes_unique, counts)
            }
            if max_class_weight is not None and max_class_weight > 0:
                weights = {c: min(float(max_class_weight), w) for c, w in weights.items()}
        sample_weight = np.array([weights[v] for v in y_enc])

        xgb_device = "cpu"
        try:
            import xgboost as _xgb_probe
            _test_clf = _xgb_probe.XGBClassifier(device="cuda", n_estimators=1, max_depth=1)
            _test_clf.fit(np.zeros((2, 2)), np.array([0, 1]))
            xgb_device = "cuda"
        except Exception:
            pass

        fit_kwargs: dict = {"sample_weight": sample_weight}
        xgb_init_kwargs: dict = {}
        X_val_arr = None
        y_val_enc = None
        if validation_data is not None:
            X_val_arr, y_val_raw = validation_data
            y_val_enc = self._le.transform(y_val_raw)
            fit_kwargs["eval_set"] = [(X_val_arr, y_val_enc)]
            fit_kwargs["verbose"] = False
            if early_stopping_rounds is not None and early_stopping_rounds > 0:
                xgb_init_kwargs["early_stopping_rounds"] = int(early_stopping_rounds)

        eval_metric = "logloss" if len(self.classes_) <= 2 else "mlogloss"
        self.model = XGBClassifier(
            n_estimators=n_estimators,
            max_depth=max_depth,
            learning_rate=0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            tree_method="hist",
            device=xgb_device,
            n_jobs=-1,
            eval_metric=eval_metric,
            verbosity=0,
            **xgb_init_kwargs,
        )
        self.model.fit(X, y_enc, **fit_kwargs)

        self.lgb_model = None
        self.lgb_weight = 0.0
        if use_lightgbm:
            try:
                import lightgbm as lgb

                lgb_clf = lgb.LGBMClassifier(
                    n_estimators=n_estimators,
                    num_leaves=min(255, max(31, (2 ** max(3, min(max_depth, 8))) - 1)),
                    learning_rate=0.08,
                    subsample=0.8,
                    colsample_bytree=0.8,
                    n_jobs=-1,
                    random_state=42,
                    verbose=-1,
                )
                lgb_fit_kw: dict = {"sample_weight": sample_weight}
                if X_val_arr is not None and y_val_enc is not None:
                    import inspect
                    lgb_params = inspect.signature(lgb_clf.fit).parameters
                    if "eval_X" in lgb_params and "eval_y" in lgb_params:
                        lgb_fit_kw["eval_X"] = X_val_arr
                        lgb_fit_kw["eval_y"] = y_val_enc
                    else:
                        lgb_fit_kw["eval_set"] = [(X_val_arr, y_val_enc)]
                    if early_stopping_rounds is not None and early_stopping_rounds > 0:
                        lgb_fit_kw["callbacks"] = [lgb.early_stopping(int(early_stopping_rounds), verbose=False)]
                lgb_clf.fit(X, y_enc, **lgb_fit_kw)
                self.lgb_model = lgb_clf
                self.lgb_weight = float(max(0.0, min(1.0, lgb_weight)))
                log.info("LightGBM ensemble member fitted (weight=%.2f)", self.lgb_weight)
            except ImportError:
                log.warning("use_lightgbm=True requested, but lightgbm is not installed; continuing with XGBoost only.")

        self.temperature = 1.0
        self.fitted = True
        if calibrate_temperature and X_val_arr is not None and len(X_val_arr) > 0:
            self.calibrate_temperature(X_val_arr, validation_data[1])

        log.info("Classifier trained on %d samples, %d classes (temp=%.3f, lgb=%s): %s",
                 len(y), len(self.classes_), self.temperature, self.lgb_model is not None, self.classes_)
        return self

    def _raw_predict_proba(self, X: np.ndarray) -> np.ndarray:
        proba = self.model.predict_proba(X)
        if self.lgb_model is not None and self.lgb_weight > 0.0:
            lgb_proba = self.lgb_model.predict_proba(X)
            proba = (1.0 - self.lgb_weight) * proba + self.lgb_weight * lgb_proba
        return proba

    def calibrate_temperature(self, X_cal: np.ndarray, y_cal: np.ndarray) -> float:
        """Optimize scalar temperature T > 0 on held-out calibration data to minimize NLL."""
        if not self.fitted or self.model is None:
            raise RuntimeError("Classifier must be fitted before calibration")
        y_enc = self._le.transform(y_cal)
        raw_probs = self._raw_predict_proba(X_cal)
        raw_probs = np.clip(raw_probs, 1e-12, 1.0)
        idx_rows = np.arange(len(y_enc))

        def _nll(t: float) -> float:
            scaled = _temperature_scale_probs(raw_probs, t)
            return float(-np.mean(np.log(np.clip(scaled[idx_rows, y_enc], 1e-12, 1.0))))

        from scipy.optimize import minimize_scalar
        res = minimize_scalar(_nll, bounds=(0.3, 3.0), method="bounded")
        self.temperature = float(res.x) if res.success else 1.0
        return self.temperature

    def predict_proba(self, X: np.ndarray) -> np.ndarray:
        if not self.fitted or self.model is None:
            raise RuntimeError("Classifier not trained")
        proba = self._raw_predict_proba(X)
        return _temperature_scale_probs(proba, self.temperature)

    def predict(self, x: np.ndarray) -> tuple[str, float]:
        """Classify a single normalized flow.

        Args:
            x: 1D normalized feature vector.

        Returns:
            (label, confidence) — e.g. ("DDoS", 0.97)
        """
        if not self.fitted or self.model is None:
            raise RuntimeError("Classifier not trained — run trainer.py first")
        proba = self.predict_proba(x.reshape(1, -1))[0]
        idx = int(np.argmax(proba))
        label = self._le.inverse_transform([idx])[0]
        return str(label), float(proba[idx])

    def predict_batch(self, X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Classify a batch of flows.

        Returns:
            (labels, confidences) — arrays of length N.
        """
        if not self.fitted or self.model is None:
            raise RuntimeError("Classifier not trained")
        proba = self.predict_proba(X)
        idxs = np.argmax(proba, axis=1)
        labels = self._le.inverse_transform(idxs)
        confs = proba[np.arange(len(idxs)), idxs]
        return labels, confs

    def is_confident_attack(self, label: str, confidence: float) -> bool:
        """Check if the prediction is a confident known attack."""
        return label.lower() != "benign" and confidence >= self.confidence_threshold

    def feature_importance(self, top: int = 10) -> list[tuple[str, float]]:
        """Return top-N most important features by XGBoost gain.

        Used by the dashboard's explainability panel.
        """
        if self.model is None:
            return []
        imp = self.model.feature_importances_
        names = self.feature_names if len(self.feature_names) == len(imp) else FEATURE_NAMES
        n_features = min(len(names), len(imp))
        order = np.argsort(imp)[::-1][:top]
        return [(names[i] if i < len(names) else f"feature_{i}",
                 float(imp[i])) for i in order if i < n_features]

    def save(self, path: str | Path) -> None:
        """Persist the trained model, optional ensemble/calibration state, and label encoder."""
        joblib.dump({
            "model": self.model,
            "lgb_model": self.lgb_model,
            "lgb_weight": self.lgb_weight,
            "temperature": self.temperature,
            "feature_names": self.feature_names,
            "le": self._le,
            "classes": self.classes_,
            "confidence_threshold": self.confidence_threshold,
        }, path)
        log.info("Classifier saved to %s", path)

    def load(self, path: str | Path) -> "AttackClassifier":
        """Load a trained model from disk."""
        data = joblib.load(path)
        if isinstance(data, dict):
            self.model = data["model"]
            self.lgb_model = data.get("lgb_model")
            self.lgb_weight = float(data.get("lgb_weight", 0.0))
            self.temperature = float(data.get("temperature", 1.0))
            self.feature_names = list(data.get("feature_names", FEATURE_NAMES))
            self._le = data["le"]
            self.classes_ = data.get("classes", [])
            self.confidence_threshold = float(
                data.get("confidence_threshold", self.confidence_threshold)
            )
        else:
            # backward compat
            self.model = data
            self.lgb_model = None
            self.lgb_weight = 0.0
            self.temperature = 1.0
            self.feature_names = list(FEATURE_NAMES)
            from sklearn.preprocessing import LabelEncoder
            self._le = LabelEncoder()
            self._le.classes_ = np.array(CLASSES)
            self.classes_ = CLASSES
        if hasattr(self.model, "set_params"):
            try:
                self.model.set_params(device="cpu")
            except Exception:
                pass
        self.fitted = True
        log.info("Classifier loaded from %s (classes: %s)", path, self.classes_)
        return self
