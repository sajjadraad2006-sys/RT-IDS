"""Physical Twin Residual & Actuation Safety Conflict Monitor for Cyber-Physical Systems.

Fits a dual-view physical plant twin on benign telemetry (e.g. HAI ICS dataset):
1. Cross-sensor Leave-One-Out (LOO) Ridge invariants: detects sustained sensor/setpoint
   spoofing that breaks physical conservation & control-loop coupling across channels.
2. Autoregressive lag-1 temporal dynamics predictor: detects abrupt transient injections.

Outputs:
- Feature 44 (``physical_residual_score``): normalized residual ``|y(t) - y_hat(t)|``.
- Feature 45 (``actuation_safety_conflict``): ``[0.0, 1.0]`` envelope / valve-mismatch conflict.
- Parameter payload for ``FormalSafetyVerifier`` Invariant ``I_5``.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import joblib
import numpy as np


class PhysicalTwinMonitor:
    """Data-driven physical plant twin for CPS residual & safety-envelope scoring."""

    def __init__(
        self,
        alpha: float = 10.0,
        loo_alpha: float = 100.0,
        envelope_margin_frac: float = 0.10,
    ) -> None:
        self.alpha = float(alpha)
        self.loo_alpha = float(loo_alpha)
        self.envelope_margin_frac = float(envelope_margin_frac)
        self.feature_names: list[str] = []
        self._mean: np.ndarray | None = None
        self._std: np.ndarray | None = None
        self._weights: np.ndarray | None = None
        self._loo_mat: np.ndarray | None = None
        self._dyn_median: float = 0.0
        self._dyn_mad: float = 1.0
        self._loo_median: float = 0.0
        self._loo_mad: float = 1.0
        self._res_p99: float = 2.5
        self._env_low: np.ndarray | None = None
        self._env_high: np.ndarray | None = None
        self._cmd_pos_pairs: list[tuple[int, int]] = []
        self._pair_diff_bound: np.ndarray | None = None
        self.fitted: bool = False

    def fit(
        self,
        X_benign: np.ndarray,
        *,
        feature_names: list[str] | None = None,
    ) -> "PhysicalTwinMonitor":
        """Fit cross-sensor LOO invariants, lag dynamics, and safety envelopes on benign rows."""
        X = np.asarray(X_benign, dtype=np.float64)
        if X.ndim != 2 or len(X) < 10:
            raise ValueError("X_benign must be a 2D array with at least 10 sequential rows")
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
        n_cols = X.shape[1]
        self.feature_names = list(feature_names) if feature_names else [f"sensor_{i}" for i in range(n_cols)]

        self._mean = X.mean(axis=0)
        self._std = np.maximum(X.std(axis=0), 1e-4)
        Xn = (X - self._mean) / self._std

        # 1. Cross-sensor Leave-One-Out (LOO) Ridge matrix: P / diag(P)
        cov = Xn.T @ Xn
        precision = np.linalg.inv(cov + self.loo_alpha * np.eye(n_cols, dtype=np.float64))
        diag_p = np.maximum(np.diag(precision), 1e-9)
        self._loo_mat = precision / diag_p[None, :]
        loo_err = np.sqrt(np.mean((Xn @ self._loo_mat) ** 2, axis=1))
        self._loo_median = float(np.median(loo_err))
        self._loo_mad = max(float(np.median(np.abs(loo_err - self._loo_median))) * 1.4826, 1e-4)

        # 2. Lag-1 state + first difference features (with bias) -> next-step normalized state
        prev = Xn[1:-1]
        prev2 = Xn[:-2]
        delta = prev - prev2
        ones = np.ones((len(prev), 1), dtype=np.float64)
        A = np.hstack([prev, delta, ones])
        Y = Xn[2:]

        gram = A.T @ A + self.alpha * np.eye(A.shape[1], dtype=np.float64)
        self._weights = np.linalg.solve(gram, A.T @ Y)

        pred = A @ self._weights
        step_err = np.sqrt(np.mean((Y - pred) ** 2, axis=1))
        self._dyn_median = float(np.median(step_err))
        self._dyn_mad = max(float(np.median(np.abs(step_err - self._dyn_median))) * 1.4826, 1e-4)

        loo_z = np.maximum(0.0, (loo_err[2:] - self._loo_median) / self._loo_mad)
        dyn_z = np.maximum(0.0, (step_err - self._dyn_median) / self._dyn_mad)
        combined = 0.70 * loo_z + 0.30 * dyn_z
        self._res_p99 = float(np.percentile(combined, 99.0))

        # 3. Safe operating envelope per channel
        q_low = np.percentile(X, 0.1, axis=0)
        q_high = np.percentile(X, 99.9, axis=0)
        span = np.maximum(q_high - q_low, self._std)
        margin = span * self.envelope_margin_frac
        self._env_low = q_low - margin
        self._env_high = q_high + margin

        # 4. Identify actuator command (*D) vs valve/sensor position (*Z) pairs
        name_to_idx = {name: i for i, name in enumerate(self.feature_names)}
        self._cmd_pos_pairs = []
        for idx, name in enumerate(self.feature_names):
            if name.endswith("D") and (name[:-1] + "Z") in name_to_idx:
                self._cmd_pos_pairs.append((idx, name_to_idx[name[:-1] + "Z"]))
        if self._cmd_pos_pairs:
            bounds = []
            for d_idx, z_idx in self._cmd_pos_pairs:
                diff = np.abs(X[:, d_idx] - X[:, z_idx])
                bounds.append(float(np.percentile(diff, 99.5)) + 2.0 * max(float(diff.std()), 1e-3))
            self._pair_diff_bound = np.asarray(bounds, dtype=np.float64)
        else:
            self._pair_diff_bound = None

        self.fitted = True
        return self

    def score_sequence(self, X_seq: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        """Score a sequential plant telemetry matrix into ``(physical_residual_score, actuation_safety_conflict)``."""
        if not self.fitted or self._weights is None or self._loo_mat is None or self._mean is None or self._std is None:
            raise RuntimeError("PhysicalTwinMonitor is not fitted")
        X = np.nan_to_num(np.asarray(X_seq, dtype=np.float64), nan=0.0, posinf=0.0, neginf=0.0)
        n = len(X)
        residuals = np.zeros(n, dtype=np.float32)
        conflicts = np.zeros(n, dtype=np.float32)
        if n == 0:
            return residuals, conflicts

        out_of_env = (X < self._env_low) | (X > self._env_high)
        env_frac = np.mean(out_of_env, axis=1)

        if self._cmd_pos_pairs and self._pair_diff_bound is not None:
            pair_viol = np.zeros(n, dtype=np.float64)
            for k, (d_idx, z_idx) in enumerate(self._cmd_pos_pairs):
                diff = np.abs(X[:, d_idx] - X[:, z_idx])
                pair_viol += (diff > self._pair_diff_bound[k]).astype(np.float64)
            pair_frac = pair_viol / len(self._cmd_pos_pairs)
            conflicts = np.clip(np.maximum(env_frac * 5.0, pair_frac * 3.0), 0.0, 1.0).astype(np.float32)
        else:
            conflicts = np.clip(env_frac * 5.0, 0.0, 1.0).astype(np.float32)

        Xn = (X - self._mean) / self._std
        loo_err = np.sqrt(np.mean((Xn @ self._loo_mat) ** 2, axis=1))
        loo_z = np.maximum(0.0, (loo_err - self._loo_median) / self._loo_mad)
        dyn_z = np.zeros(n, dtype=np.float64)
        if n >= 3:
            prev = Xn[1:-1]
            prev2 = Xn[:-2]
            delta = prev - prev2
            ones = np.ones((len(prev), 1), dtype=np.float64)
            A = np.hstack([prev, delta, ones])
            pred = A @ self._weights
            step_err = np.sqrt(np.mean((Xn[2:] - pred) ** 2, axis=1))
            dyn_z[2:] = np.maximum(0.0, (step_err - self._dyn_median) / self._dyn_mad)

        combined = 0.70 * loo_z + 0.30 * dyn_z
        residuals = np.clip(combined, 0.0, 1e6).astype(np.float32)
        return residuals, conflicts

    @staticmethod
    def to_verifier_parameters(
        residual_score: float,
        conflict_score: float,
        *,
        port: int | None = None,
        asset_role: str = "plc",
        emergency_interlock_active: bool = False,
        **extra: Any,
    ) -> dict[str, Any]:
        """Build FormalSafetyVerifier Invariant I_5 parameters from physical twin outputs."""
        params: dict[str, Any] = {
            "asset_role": asset_role,
            "physical_residual_score": float(residual_score),
            "actuation_safety_conflict": float(conflict_score),
            "emergency_interlock_active": bool(emergency_interlock_active),
        }
        if port is not None:
            params["port"] = int(port)
            params["is_ics_ot_port"] = True
        params.update(extra)
        return params

    def save(self, path: str | Path) -> None:
        joblib.dump(
            {
                "alpha": self.alpha,
                "loo_alpha": self.loo_alpha,
                "envelope_margin_frac": self.envelope_margin_frac,
                "feature_names": self.feature_names,
                "mean": self._mean,
                "std": self._std,
                "weights": self._weights,
                "loo_mat": self._loo_mat,
                "dyn_median": self._dyn_median,
                "dyn_mad": self._dyn_mad,
                "loo_median": self._loo_median,
                "loo_mad": self._loo_mad,
                "res_p99": self._res_p99,
                "env_low": self._env_low,
                "env_high": self._env_high,
                "cmd_pos_pairs": self._cmd_pos_pairs,
                "pair_diff_bound": self._pair_diff_bound,
            },
            path,
        )

    def load(self, path: str | Path) -> "PhysicalTwinMonitor":
        data = joblib.load(path)
        self.alpha = float(data["alpha"])
        self.loo_alpha = float(data.get("loo_alpha", 100.0))
        self.envelope_margin_frac = float(data["envelope_margin_frac"])
        self.feature_names = list(data["feature_names"])
        self._mean = data["mean"]
        self._std = data["std"]
        self._weights = data["weights"]
        self._loo_mat = data["loo_mat"]
        self._dyn_median = float(data["dyn_median"])
        self._dyn_mad = float(data["dyn_mad"])
        self._loo_median = float(data["loo_median"])
        self._loo_mad = float(data["loo_mad"])
        self._res_p99 = float(data["res_p99"])
        self._env_low = data["env_low"]
        self._env_high = data["env_high"]
        self._cmd_pos_pairs = list(data["cmd_pos_pairs"])
        self._pair_diff_bound = data["pair_diff_bound"]
        self.fitted = True
        return self
