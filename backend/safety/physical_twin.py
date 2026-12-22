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
from scipy.signal import lfilter, lfilter_zi


def _causal_ewma(series: np.ndarray, alpha: float) -> np.ndarray:
    """Causal exponential moving average preserving initial steady state without startup dip."""
    arr = np.asarray(series, dtype=np.float64)
    if len(arr) <= 1:
        return arr.copy()
    b = np.array([alpha], dtype=np.float64)
    a = np.array([1.0, -(1.0 - alpha)], dtype=np.float64)
    zi = lfilter_zi(b, a) * arr[0]
    out, _ = lfilter(b, a, arr, zi=zi)
    return out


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
        self._dyn_ch_med: np.ndarray | None = None
        self._dyn_ch_scale: np.ndarray | None = None
        self._loo_median: float = 0.0
        self._loo_mad: float = 1.0
        self._loo_ch_med: np.ndarray | None = None
        self._loo_ch_scale: np.ndarray | None = None
        self._pers_alpha: float = 0.08
        self._pers_median: float | None = None
        self._pers_mad: float = 1.0
        self._pers_p99: float | None = None
        self._pers_slow_alpha: float = 0.025
        self._pers_slow_median: float | None = None
        self._pers_slow_mad: float = 1.0
        self._pers_slow_p99: float | None = None
        self._res_p99: float = 2.5
        self._env_low: np.ndarray | None = None
        self._env_high: np.ndarray | None = None
        self._env_span: np.ndarray | None = None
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
        std_floor = np.maximum(0.05 * np.abs(self._mean), 0.05)
        self._std = np.maximum(X.std(axis=0), std_floor)
        Xn = (X - self._mean) / self._std

        # 1. Cross-sensor Leave-One-Out (LOO) Ridge matrix with per-channel robust scaling
        cov = Xn.T @ Xn
        precision = np.linalg.inv(cov + self.loo_alpha * np.eye(n_cols, dtype=np.float64))
        diag_p = np.maximum(np.diag(precision), 1e-9)
        self._loo_mat = precision / diag_p[None, :]
        loo_raw = np.abs(Xn @ self._loo_mat)
        self._loo_ch_med = np.median(loo_raw, axis=0)
        loo_ch_iqr = np.median(np.abs(loo_raw - self._loo_ch_med), axis=0) * 1.4826
        self._loo_ch_scale = np.maximum(
            loo_ch_iqr,
            np.maximum(0.25 * np.percentile(loo_raw, 90.0, axis=0), 0.05),
        )
        loo_z_mat = np.maximum(0.0, (loo_raw - self._loo_ch_med) / self._loo_ch_scale)
        del loo_raw, cov
        k_top = min(2, n_cols)
        loo_rms = np.sqrt(np.mean(loo_z_mat ** 2, axis=1))
        loo_top = np.mean(np.sort(loo_z_mat, axis=1)[:, -k_top:], axis=1)
        del loo_z_mat
        loo_err = 0.40 * loo_rms + 0.60 * loo_top
        del loo_rms, loo_top
        self._loo_median = float(np.median(loo_err))
        self._loo_mad = max(
            float(np.median(np.abs(loo_err - self._loo_median))) * 1.4826,
            0.25 * float(np.percentile(loo_err, 90.0)),
            0.05,
        )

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
        dyn_raw = np.abs(Y - pred)
        del A, Y, pred, prev, prev2, delta, ones, Xn
        self._dyn_ch_med = np.median(dyn_raw, axis=0)
        dyn_ch_iqr = np.median(np.abs(dyn_raw - self._dyn_ch_med), axis=0) * 1.4826
        self._dyn_ch_scale = np.maximum(
            dyn_ch_iqr,
            np.maximum(0.25 * np.percentile(dyn_raw, 90.0, axis=0), 0.05),
        )
        dyn_z_mat = np.maximum(0.0, (dyn_raw - self._dyn_ch_med) / self._dyn_ch_scale)
        del dyn_raw
        dyn_rms = np.sqrt(np.mean(dyn_z_mat ** 2, axis=1))
        dyn_top = np.mean(np.sort(dyn_z_mat, axis=1)[:, -k_top:], axis=1)
        del dyn_z_mat
        step_err = 0.40 * dyn_rms + 0.60 * dyn_top
        del dyn_rms, dyn_top
        self._dyn_median = float(np.median(step_err))
        self._dyn_mad = max(
            float(np.median(np.abs(step_err - self._dyn_median))) * 1.4826,
            0.25 * float(np.percentile(step_err, 90.0)),
            0.05,
        )

        loo_z = np.maximum(0.0, (loo_err[2:] - self._loo_median) / self._loo_mad)
        dyn_z = np.maximum(0.0, (step_err - self._dyn_median) / self._dyn_mad)
        combined = 0.70 * loo_z + 0.30 * dyn_z
        self._res_p99 = max(float(np.percentile(combined, 99.0)), 1.0)

        pers_raw = _causal_ewma(loo_z, self._pers_alpha)
        self._pers_median = float(np.median(pers_raw))
        self._pers_mad = max(
            float(np.median(np.abs(pers_raw - self._pers_median))) * 1.4826,
            0.25 * float(np.percentile(pers_raw, 90.0)),
            0.05,
        )
        pers_z = np.maximum(0.0, (pers_raw - self._pers_median) / self._pers_mad)
        self._pers_p99 = max(float(np.percentile(pers_z, 99.5)), 1.0)

        # Slower drift EWMA catches gradual ramp/bias attacks across boilers, tanks, and conveyors
        pers_slow_raw = _causal_ewma(loo_z, self._pers_slow_alpha)
        self._pers_slow_median = float(np.median(pers_slow_raw))
        self._pers_slow_mad = max(
            float(np.median(np.abs(pers_slow_raw - self._pers_slow_median))) * 1.4826,
            0.25 * float(np.percentile(pers_slow_raw, 90.0)),
            0.05,
        )
        pers_slow_z = np.maximum(0.0, (pers_slow_raw - self._pers_slow_median) / self._pers_slow_mad)
        self._pers_slow_p99 = max(float(np.percentile(pers_slow_z, 99.8)), 1.0)

        # 3. Safe operating envelope per channel
        q_low = np.percentile(X, 0.1, axis=0)
        q_high = np.percentile(X, 99.9, axis=0)
        span = np.maximum(q_high - q_low, self._std)
        self._env_span = np.maximum(span, 1e-6)
        margin = span * self.envelope_margin_frac
        self._env_low = q_low - margin
        self._env_high = q_high + margin

        # 4. Plant-agnostic actuator command vs feedback/position pair detection
        #    Supports HAI (*D/*Z) and standard PLC conventions (cmd_X / fb_X / pos_X / X_cmd / X_pos).
        self._cmd_pos_pairs = self._detect_cmd_pos_pairs(self.feature_names)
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

    @staticmethod
    def _detect_cmd_pos_pairs(feature_names: list[str]) -> list[tuple[int, int]]:
        """Detect actuator command vs feedback/position column pairs across PLC naming styles."""
        name_to_idx = {name: i for i, name in enumerate(feature_names)}
        lower_to_idx = {name.lower(): i for i, name in enumerate(feature_names)}
        seen: set[tuple[int, int]] = set()
        pairs: list[tuple[int, int]] = []
        for idx, name in enumerate(feature_names):
            candidates: list[int] = []
            if name.endswith("D") and (name[:-1] + "Z") in name_to_idx:
                candidates.append(name_to_idx[name[:-1] + "Z"])
            low = name.lower()
            if low.startswith("cmd_"):
                stem = low[4:]
                for prefix in ("pos_", "fb_", "actual_", "state_", "meas_"):
                    if (prefix + stem) in lower_to_idx:
                        candidates.append(lower_to_idx[prefix + stem])
                for suffix in ("_pos", "_fb", "_actual", "_state", "_meas"):
                    if (stem + suffix) in lower_to_idx:
                        candidates.append(lower_to_idx[stem + suffix])
            elif low.endswith("_cmd"):
                stem = low[:-4]
                for suffix in ("_pos", "_fb", "_actual", "_state", "_meas"):
                    if (stem + suffix) in lower_to_idx:
                        candidates.append(lower_to_idx[stem + suffix])
                for prefix in ("pos_", "fb_", "actual_"):
                    if (prefix + stem) in lower_to_idx:
                        candidates.append(lower_to_idx[prefix + stem])
            for fb_idx in candidates:
                pair = (idx, fb_idx)
                if fb_idx != idx and pair not in seen:
                    seen.add(pair)
                    pairs.append(pair)
        return pairs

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

        n_cols = X.shape[1]
        env_span = self._env_span if self._env_span is not None else np.maximum(self._env_high - self._env_low, self._std)
        overshoot = np.maximum(0.0, np.maximum(self._env_low - X, X - self._env_high)) / np.maximum(env_span, 1e-6)
        max_over = np.max(overshoot, axis=1)
        breadth = np.sum(overshoot > 0.02, axis=1) / max(1.0, min(3.0, 0.4 * n_cols))
        soft_env = np.clip(0.60 * np.tanh(max_over * 1.5) + 0.40 * np.minimum(1.0, breadth), 0.0, 1.0)

        if self._cmd_pos_pairs and self._pair_diff_bound is not None:
            pair_excess_list = []
            for k, (d_idx, z_idx) in enumerate(self._cmd_pos_pairs):
                diff = np.abs(X[:, d_idx] - X[:, z_idx])
                bound = max(float(self._pair_diff_bound[k]), 0.05)
                pair_excess_list.append(np.maximum(0.0, diff - bound) / bound)
            pair_excess = np.column_stack(pair_excess_list)
            max_pair_excess = np.max(pair_excess, axis=1)
            pair_active = np.sum(pair_excess > 0.05, axis=1)
            pair_denom = max(1.0, min(2.0, 0.5 * len(self._cmd_pos_pairs)))
            pair_score = np.clip(
                0.65 * np.tanh(max_pair_excess * 1.5) + 0.35 * np.minimum(1.0, pair_active / pair_denom),
                0.0,
                1.0,
            )
            conflicts = np.maximum(soft_env, pair_score).astype(np.float32)
        else:
            conflicts = soft_env.astype(np.float32)

        Xn = (X - self._mean) / self._std
        k_top = min(2, n_cols)
        loo_raw = np.abs(Xn @ self._loo_mat)
        if self._loo_ch_med is not None and self._loo_ch_scale is not None:
            loo_z_mat = np.maximum(0.0, (loo_raw - self._loo_ch_med) / self._loo_ch_scale)
            loo_err = 0.40 * np.sqrt(np.mean(loo_z_mat ** 2, axis=1)) + 0.60 * np.mean(
                np.sort(loo_z_mat, axis=1)[:, -k_top:], axis=1
            )
        else:
            loo_err = np.sqrt(np.mean(loo_raw ** 2, axis=1))
        loo_z = np.maximum(0.0, (loo_err - self._loo_median) / self._loo_mad)

        dyn_z = np.zeros(n, dtype=np.float64)
        if n >= 3:
            prev = Xn[1:-1]
            prev2 = Xn[:-2]
            delta = prev - prev2
            ones = np.ones((len(prev), 1), dtype=np.float64)
            A = np.hstack([prev, delta, ones])
            pred = A @ self._weights
            dyn_raw = np.abs(Xn[2:] - pred)
            if self._dyn_ch_med is not None and self._dyn_ch_scale is not None:
                dyn_z_mat = np.maximum(0.0, (dyn_raw - self._dyn_ch_med) / self._dyn_ch_scale)
                step_err = 0.40 * np.sqrt(np.mean(dyn_z_mat ** 2, axis=1)) + 0.60 * np.mean(
                    np.sort(dyn_z_mat, axis=1)[:, -k_top:], axis=1
                )
            else:
                step_err = np.sqrt(np.mean(dyn_raw ** 2, axis=1))
            dyn_z[2:] = np.maximum(0.0, (step_err - self._dyn_median) / self._dyn_mad)

        combined = 0.70 * loo_z + 0.30 * dyn_z
        # Calibrate benign training p99 to ~2.0 so FormalSafetyVerifier I_5 (2.5) stays plant-invariant
        scaled = 2.0 * combined / max(self._res_p99, 1.0)
        if self._pers_median is not None and self._pers_p99 is not None and n >= 10:
            pers_raw = _causal_ewma(loo_z, self._pers_alpha)
            pers_z = np.maximum(0.0, (pers_raw - self._pers_median) / max(self._pers_mad, 1e-6))
            pers_scaled = 2.0 * pers_z / max(self._pers_p99, 1.0)
            scaled = np.maximum(scaled, pers_scaled)
        if self._pers_slow_median is not None and self._pers_slow_p99 is not None and n >= 25:
            slow_raw = _causal_ewma(loo_z, self._pers_slow_alpha)
            slow_z = np.maximum(0.0, (slow_raw - self._pers_slow_median) / max(self._pers_slow_mad, 1e-6))
            slow_scaled = 2.0 * slow_z / max(self._pers_slow_p99, 1.0)
            scaled = np.maximum(scaled, slow_scaled)
        residuals = np.clip(scaled, 0.0, 1e6).astype(np.float32)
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
                "dyn_ch_med": self._dyn_ch_med,
                "dyn_ch_scale": self._dyn_ch_scale,
                "loo_median": self._loo_median,
                "loo_mad": self._loo_mad,
                "loo_ch_med": self._loo_ch_med,
                "loo_ch_scale": self._loo_ch_scale,
                "pers_alpha": self._pers_alpha,
                "pers_median": self._pers_median,
                "pers_mad": self._pers_mad,
                "pers_p99": self._pers_p99,
                "pers_slow_alpha": self._pers_slow_alpha,
                "pers_slow_median": self._pers_slow_median,
                "pers_slow_mad": self._pers_slow_mad,
                "pers_slow_p99": self._pers_slow_p99,
                "res_p99": self._res_p99,
                "env_low": self._env_low,
                "env_high": self._env_high,
                "env_span": self._env_span,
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
        self._dyn_ch_med = data.get("dyn_ch_med")
        self._dyn_ch_scale = data.get("dyn_ch_scale")
        self._loo_median = float(data["loo_median"])
        self._loo_mad = float(data["loo_mad"])
        self._loo_ch_med = data.get("loo_ch_med")
        self._loo_ch_scale = data.get("loo_ch_scale")
        self._pers_alpha = float(data.get("pers_alpha", 0.08))
        raw_pm = data.get("pers_median")
        self._pers_median = float(raw_pm) if raw_pm is not None else None
        self._pers_mad = float(data.get("pers_mad", 1.0))
        raw_pp = data.get("pers_p99")
        self._pers_p99 = float(raw_pp) if raw_pp is not None else None
        self._pers_slow_alpha = float(data.get("pers_slow_alpha", 0.025))
        raw_psm = data.get("pers_slow_median")
        self._pers_slow_median = float(raw_psm) if raw_psm is not None else None
        self._pers_slow_mad = float(data.get("pers_slow_mad", 1.0))
        raw_psp = data.get("pers_slow_p99")
        self._pers_slow_p99 = float(raw_psp) if raw_psp is not None else None
        self._res_p99 = float(data["res_p99"])
        self._env_low = data["env_low"]
        self._env_high = data["env_high"]
        self._env_span = data.get("env_span")
        self._cmd_pos_pairs = list(data["cmd_pos_pairs"])
        self._pair_diff_bound = data["pair_diff_bound"]
        self.fitted = True
        return self
