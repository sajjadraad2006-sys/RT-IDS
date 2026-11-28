"""Stage 4 — Deep autoencoder for unknown-behavior detection.

Trained ONLY on benign traffic. Attack = high reconstruction error.
Architecture: N -> 64 -> 32 -> 16 (bottleneck) -> 32 -> 64 -> N.
Threshold: empirical validation quantile (default 99.5th percentile) when
``quantile`` is set, or ``mean + k * std`` of validation errors when
``quantile=None``.

The autoencoder learns to compress-and-reconstruct benign traffic through
a 16-neuron bottleneck. When it sees traffic deviating from the learned benign
manifold, reconstruction error rises — signaling an unknown anomaly for review.
"""
from __future__ import annotations
import logging
import numpy as np
from pathlib import Path
try:
    import torch
    from torch import nn
    _AE_BASE = nn.Module
except ImportError:
    torch = None
    nn = None
    _AE_BASE = object

log = logging.getLogger("cyberguard.autoencoder")


class _AE(_AE_BASE):
    """Symmetric autoencoder: N -> h1 -> h2 -> bottleneck -> h2 -> h1 -> N."""

    def __init__(
        self,
        n_features: int,
        hidden_dims: tuple[int, int, int] = (64, 32, 16),
        dropout: float = 0.1,
    ) -> None:
        if torch is None or nn is None:
            return
        super().__init__()
        h1, h2, bottleneck = hidden_dims
        self.hidden_dims = (int(h1), int(h2), int(bottleneck))
        self.encoder = nn.Sequential(
            nn.Linear(n_features, h1), nn.BatchNorm1d(h1), nn.ReLU(), nn.Dropout(dropout),
            nn.Linear(h1, h2), nn.BatchNorm1d(h2), nn.ReLU(), nn.Dropout(dropout * 0.5),
            nn.Linear(h2, bottleneck),  # bottleneck
        )
        self.decoder = nn.Sequential(
            nn.Linear(bottleneck, h2), nn.BatchNorm1d(h2), nn.ReLU(),
            nn.Linear(h2, h1), nn.BatchNorm1d(h1), nn.ReLU(),
            nn.Linear(h1, n_features),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        if torch is None:
            raise RuntimeError("PyTorch is required for Autoencoder forward pass")
        return self.decoder(self.encoder(x))


def _no_grad(fn):
    if torch is not None and hasattr(torch, "no_grad"):
        return torch.no_grad()(fn)
    return fn


class AutoencoderDetector:
    """Unknown-anomaly evidence: high error means distributional deviation.

    Args:
        n_features: Number of input features.
        k: Fallback threshold multiplier (mean + k * std) used when
           ``quantile`` is None.
        quantile: Empirical percentile in ``(0, 100]`` (or fraction ``(0, 1)``)
           computed on held-out benign validation errors. Defaults to ``99.5``.
        device: 'cuda', 'cpu', or None for auto-detect.
    """

    def __init__(self, n_features: int, k: float = 3.0,
                 quantile: float | None = 99.5,
                 device: str | None = None,
                 hidden_dims: tuple[int, int, int] = (64, 32, 16),
                 dropout: float = 0.1) -> None:
        self.n_features = n_features
        self.k = k
        self.quantile = quantile
        self.hidden_dims = (int(hidden_dims[0]), int(hidden_dims[1]), int(hidden_dims[2]))
        self.dropout = float(dropout)
        self.threshold: float | None = None
        self._mean_err: float = 0.0
        self._std_err: float = 0.0
        if torch is None:
            self.device = "cpu"
            self.net = None
        else:
            self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")
            self.net = _AE(n_features, hidden_dims=self.hidden_dims, dropout=self.dropout).to(self.device)

    def fit(self, X_benign: np.ndarray, X_val: np.ndarray,
            epochs: int = 50, lr: float = 1e-3, batch: int = 512,
            callback=None) -> "AutoencoderDetector":
        """Train on benign-only data. Calibrate threshold on validation set.

        Args:
            X_benign: Normalized benign training features.
            X_val: Normalized benign validation features (for threshold calibration).
            epochs: Number of training epochs.
            lr: Learning rate.
            batch: Mini-batch size.
            callback: Optional function(epoch, loss) called each epoch.
        """
        if torch is None or self.net is None:
            raise RuntimeError("PyTorch is required to fit neural autoencoder")
        if len(X_benign) == 0 or len(X_val) == 0:
            raise ValueError("X_benign and X_val must both be non-empty")

        opt = torch.optim.Adam(self.net.parameters(), lr=lr, weight_decay=1e-5)
        scheduler = torch.optim.lr_scheduler.ReduceLROnPlateau(opt, patience=5, factor=0.5)
        loss_fn = nn.MSELoss(reduction="none")
        Xb = torch.tensor(X_benign, dtype=torch.float32, device=self.device)

        for epoch in range(epochs):
            # BatchNorm1d requires >1 sample per batch while in training mode.
            self.net.train(len(Xb) > 1)
            perm = torch.randperm(len(Xb), device=self.device)
            epoch_loss = 0.0
            n_batches = 0
            for i in range(0, len(Xb), batch):
                idx = perm[i:i + batch]
                if len(idx) < 2 and len(Xb) > 1:
                    continue
                out = self.net(Xb[idx])
                loss = loss_fn(out, Xb[idx]).mean()
                opt.zero_grad()
                loss.backward()
                opt.step()
                epoch_loss += loss.item()
                n_batches += 1
            avg_loss = epoch_loss / max(n_batches, 1)
            scheduler.step(avg_loss)
            if callback:
                callback(epoch, avg_loss)

        self.net.eval()
        # Calibrate threshold on held-out BENIGN validation data
        errs = self.errors(X_val)
        self._mean_err = float(errs.mean())
        self._std_err = float(errs.std())
        if self.quantile is not None:
            raw_q = float(self.quantile)
            if not np.isfinite(raw_q) or raw_q <= 0.0 or raw_q > 100.0:
                raise ValueError(f"quantile must be in (0, 100], got {self.quantile}")
            q = raw_q * 100.0 if raw_q < 1.0 else raw_q
            self.threshold = float(np.percentile(errs, q))
            log.info("Autoencoder threshold calibrated via %.2fth empirical percentile: %.4f (mean=%.4f, std=%.4f)",
                     q, self.threshold, self._mean_err, self._std_err)
        else:
            self.threshold = self._mean_err + self.k * self._std_err
            log.info("Autoencoder trained (%d epochs). Threshold=%.4f (mean=%.4f + %.1f*std=%.4f)",
                     epochs, self.threshold, self._mean_err, self.k, self._std_err)
        return self

    @_no_grad
    def errors(self, X: np.ndarray, batch_size: int = 8192) -> np.ndarray:
        """Compute per-sample reconstruction MSE in bounded mini-batches.

        Returns:
            1D array of reconstruction errors (length = number of samples).
        """
        if torch is None or self.net is None:
            raise RuntimeError("PyTorch is required to score neural autoencoder")
        self.net.eval()
        X_arr = np.asarray(X, dtype=np.float32)
        if X_arr.ndim == 1:
            X_arr = X_arr.reshape(1, -1)
        if len(X_arr) == 0:
            return np.zeros((0,), dtype=np.float32)

        chunks = []
        for start in range(0, len(X_arr), batch_size):
            Xt = torch.tensor(X_arr[start:start + batch_size], dtype=torch.float32, device=self.device)
            out = self.net(Xt)
            chunk_errs = ((out - Xt) ** 2).mean(dim=1).cpu().numpy()
            chunks.append(chunk_errs)
        errors = np.concatenate(chunks, axis=0) if len(chunks) > 1 else chunks[0]
        return np.clip(
            np.nan_to_num(errors, nan=1e30, posinf=1e30, neginf=1e30),
            0.0, 1e30,
        )

    def score(self, x: np.ndarray) -> float:
        """Reconstruction error for one normalized flow."""
        return float(self.errors(x.reshape(1, -1))[0])

    def score_batch(self, X: np.ndarray) -> np.ndarray:
        """Reconstruction errors for a batch of flows."""
        return self.errors(X)

    def is_unknown_anomaly(self, x: np.ndarray) -> tuple[bool, float]:
        """Check if a flow exceeds the calibrated unknown-anomaly threshold.

        Returns:
            (is_anomaly, reconstruction_error)
        """
        err = self.score(x)
        if self.threshold is None:
            raise RuntimeError("autoencoder is not fitted")
        return err > self.threshold, err

    def anomaly_ratio(self, err: float) -> float:
        """How many standard deviations above the mean this error is."""
        if self._std_err <= 0:
            return 0.0
        return (err - self._mean_err) / max(self._std_err, 1e-9)

    def save(self, path: str | Path) -> None:
        """Persist model weights, threshold, and calibration stats."""
        if torch is None:
            raise RuntimeError("PyTorch is required to save neural autoencoder artifacts")
        torch.save({
            "state": self.net.state_dict(),
            "threshold": self.threshold,
            "k": self.k,
            "quantile": self.quantile,
            "mean_err": self._mean_err,
            "std_err": self._std_err,
            "n_features": self.n_features,
            "hidden_dims": self.hidden_dims,
            "dropout": self.dropout,
        }, path)
        log.info("Autoencoder saved to %s", path)

    def load(self, path: str | Path, n_features: int | None = None) -> "AutoencoderDetector":
        """Load model from disk in evaluation mode."""
        if torch is None:
            raise RuntimeError("PyTorch is required to load neural autoencoder artifacts")
        ckpt = torch.load(path, map_location=self.device, weights_only=True)
        nf = n_features or ckpt.get("n_features", self.n_features)
        state = ckpt["state"]
        hdims = ckpt.get("hidden_dims")
        if hdims is None and "encoder.0.weight" in state and "encoder.4.weight" in state and "encoder.8.weight" in state:
            hdims = (
                int(state["encoder.0.weight"].shape[0]),
                int(state["encoder.4.weight"].shape[0]),
                int(state["encoder.8.weight"].shape[0]),
            )
        self.hidden_dims = tuple(int(v) for v in (hdims or self.hidden_dims))
        self.dropout = float(ckpt.get("dropout", self.dropout))
        self.net = _AE(nf, hidden_dims=self.hidden_dims, dropout=self.dropout).to(self.device)
        self.net.load_state_dict(state)
        self.net.eval()
        self.threshold = ckpt["threshold"]
        self.k = ckpt.get("k", self.k)
        self.quantile = ckpt.get("quantile", self.quantile)
        self._mean_err = ckpt.get("mean_err", 0.0)
        self._std_err = ckpt.get("std_err", 0.0)
        self.n_features = nf
        log.info("Autoencoder loaded from %s (threshold=%.4f)", path, self.threshold)
        return self
