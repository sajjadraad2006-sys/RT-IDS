"""Stage 4 — Deep autoencoder for unknown-behavior detection.

Trained ONLY on benign traffic. Attack = high anomaly score.

Supports two architectures (100% checkpoint backward-compatible):
- ``"mlp"`` (legacy): Symmetric BatchNorm+ReLU MLP ``N -> h1 -> h2 -> b -> h2 -> h1 -> N``
  using mean squared reconstruction error.
- ``"hybrid_res_ae"``: Denoising Residual Autoencoder with LayerNorm + SiLU,
  per-feature standardized reconstruction error (preventing 1-2 zero-IQR
  features from dominating), and latent-space Mahalanobis distance so both
  volumetric outliers and subtle correlational/spoofing shifts are surfaced.
"""
from __future__ import annotations

import logging
from pathlib import Path

import numpy as np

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
    """Symmetric legacy MLP autoencoder: N -> h1 -> h2 -> bottleneck -> h2 -> h1 -> N."""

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
            nn.Linear(h2, bottleneck),
        )
        self.decoder = nn.Sequential(
            nn.Linear(bottleneck, h2), nn.BatchNorm1d(h2), nn.ReLU(),
            nn.Linear(h2, h1), nn.BatchNorm1d(h1), nn.ReLU(),
            nn.Linear(h1, n_features),
        )

    def encode(self, x: torch.Tensor) -> torch.Tensor:
        if torch is None:
            raise RuntimeError("PyTorch is required for Autoencoder encode")
        return self.encoder(x)

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        if torch is None:
            raise RuntimeError("PyTorch is required for Autoencoder forward pass")
        return self.decoder(self.encoder(x))


class _ResBlock(_AE_BASE):
    """Pre-norm residual block using batch-size-invariant LayerNorm + SiLU."""

    def __init__(self, dim: int, dropout: float = 0.05) -> None:
        super().__init__()
        self.block = nn.Sequential(
            nn.LayerNorm(dim),
            nn.SiLU(),
            nn.Linear(dim, dim),
            nn.LayerNorm(dim),
            nn.SiLU(),
            nn.Dropout(dropout),
            nn.Linear(dim, dim),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return x + self.block(x)


class _HybridResAE(_AE_BASE):
    """Denoising Residual Autoencoder with explicit latent bottleneck access."""

    def __init__(
        self,
        n_features: int,
        hidden_dims: tuple[int, int, int] = (128, 64, 24),
        dropout: float = 0.05,
    ) -> None:
        if torch is None or nn is None:
            return
        super().__init__()
        h1, h2, bottleneck = hidden_dims
        self.hidden_dims = (int(h1), int(h2), int(bottleneck))
        self.in_proj = nn.Sequential(
            nn.Linear(n_features, h1),
            nn.LayerNorm(h1),
            nn.SiLU(),
        )
        self.enc_res = _ResBlock(h1, dropout=dropout)
        self.enc_down = nn.Sequential(
            nn.Linear(h1, h2),
            nn.LayerNorm(h2),
            nn.SiLU(),
            nn.Dropout(dropout * 0.5),
            nn.Linear(h2, bottleneck),
        )
        self.dec_up = nn.Sequential(
            nn.Linear(bottleneck, h2),
            nn.LayerNorm(h2),
            nn.SiLU(),
            nn.Linear(h2, h1),
        )
        self.dec_res = _ResBlock(h1, dropout=0.0)
        self.out_proj = nn.Sequential(
            nn.LayerNorm(h1),
            nn.SiLU(),
            nn.Linear(h1, n_features),
        )

    def encode(self, x: torch.Tensor) -> torch.Tensor:
        if torch is None:
            raise RuntimeError("PyTorch is required for Autoencoder encode")
        return self.enc_down(self.enc_res(self.in_proj(x)))

    def decode(self, z: torch.Tensor) -> torch.Tensor:
        if torch is None:
            raise RuntimeError("PyTorch is required for Autoencoder decode")
        return self.out_proj(self.dec_res(self.dec_up(z)))

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.decode(self.encode(x))


def _no_grad(fn):
    if torch is not None and hasattr(torch, "no_grad"):
        return torch.no_grad()(fn)
    return fn


def _build_net(
    architecture: str,
    n_features: int,
    hidden_dims: tuple[int, int, int],
    dropout: float,
):
    if architecture == "hybrid_res_ae":
        return _HybridResAE(n_features, hidden_dims=hidden_dims, dropout=dropout)
    return _AE(n_features, hidden_dims=hidden_dims, dropout=dropout)


class AutoencoderDetector:
    """Unknown-anomaly evidence: high anomaly score means distributional deviation."""

    def __init__(
        self,
        n_features: int,
        k: float = 3.0,
        quantile: float | None = 99.5,
        device: str | None = None,
        hidden_dims: tuple[int, int, int] = (64, 32, 16),
        dropout: float = 0.1,
        architecture: str = "mlp",
        n_latent_clusters: int = 24,
    ) -> None:
        self.n_features = n_features
        self.k = k
        self.quantile = quantile
        self.architecture = str(architecture)
        self.hidden_dims = (int(hidden_dims[0]), int(hidden_dims[1]), int(hidden_dims[2]))
        self.dropout = float(dropout)
        self.n_latent_clusters = max(1, int(n_latent_clusters))
        self.threshold: float | None = None
        self._mean_err: float = 0.0
        self._std_err: float = 0.0

        # Hybrid calibration statistics (None for legacy "mlp" architecture)
        self._feat_scale: np.ndarray | None = None
        self._z_mean: np.ndarray | None = None
        self._z_centroids: np.ndarray | None = None
        self._z_inv_cov: np.ndarray | None = None
        self._recon_scale: float = 1.0
        self._mahal_scale: float = 1.0
        self._recon_weight: float = 0.60
        self._mahal_weight: float = 0.40

        if torch is None:
            self.device = "cpu"
            self.net = None
        else:
            self.device = device or ("cuda" if torch.cuda.is_available() else "cpu")
            self.net = _build_net(
                self.architecture, n_features, self.hidden_dims, self.dropout
            ).to(self.device)

    def fit(
        self,
        X_benign: np.ndarray,
        X_val: np.ndarray,
        epochs: int = 50,
        lr: float = 1e-3,
        batch: int = 512,
        callback=None,
    ) -> "AutoencoderDetector":
        """Train on benign-only data and calibrate threshold on held-out benign validation."""
        if torch is None or self.net is None:
            raise RuntimeError("PyTorch is required to fit neural autoencoder")
        if len(X_benign) == 0 or len(X_val) == 0:
            raise ValueError("X_benign and X_val must both be non-empty")

        is_hybrid = self.architecture == "hybrid_res_ae"
        opt = torch.optim.AdamW(
            self.net.parameters(),
            lr=lr,
            weight_decay=1e-4 if is_hybrid else 1e-5,
        )
        scheduler = (
            torch.optim.lr_scheduler.CosineAnnealingLR(opt, T_max=max(1, epochs))
            if is_hybrid
            else torch.optim.lr_scheduler.ReduceLROnPlateau(opt, patience=5, factor=0.5)
        )
        loss_fn = nn.SmoothL1Loss(beta=1.0, reduction="none") if is_hybrid else nn.MSELoss(reduction="none")

        Xb_np = np.asarray(X_benign, dtype=np.float32)
        Xb = torch.tensor(Xb_np, dtype=torch.float32, device=self.device)
        # Per-feature benign spread used only for gentle denoising Gaussian jitter
        if is_hybrid:
            feat_std = torch.tensor(
                np.maximum(Xb_np.std(axis=0), 1e-2).astype(np.float32),
                device=self.device,
            )

        for epoch in range(epochs):
            self.net.train(len(Xb) > 1)
            perm = torch.randperm(len(Xb), device=self.device)
            epoch_loss = 0.0
            n_batches = 0
            for i in range(0, len(Xb), batch):
                idx = perm[i : i + batch]
                if len(idx) < 2 and len(Xb) > 1:
                    continue
                target_b = Xb[idx]
                if is_hybrid:
                    # Denoising corruption: 10% random feature masking + 3% Gaussian jitter
                    keep_mask = (torch.rand_like(target_b) > 0.10).float()
                    noise = torch.randn_like(target_b) * (0.03 * feat_std)
                    inp_b = torch.clamp(target_b * keep_mask + noise, -50.0, 50.0)
                else:
                    inp_b = target_b
                out = self.net(inp_b)
                loss = loss_fn(out, target_b).mean()
                opt.zero_grad()
                loss.backward()
                if is_hybrid:
                    torch.nn.utils.clip_grad_norm_(self.net.parameters(), 2.0)
                opt.step()
                epoch_loss += float(loss.item())
                n_batches += 1
            avg_loss = epoch_loss / max(n_batches, 1)
            if is_hybrid:
                scheduler.step()
            else:
                scheduler.step(avg_loss)
            if callback:
                callback(epoch, avg_loss)

        self.net.eval()
        if is_hybrid:
            self._calibrate_hybrid_stats(X_val)

        self._calibrate_threshold(X_val, epochs=epochs)
        return self

    def _calibrate_threshold(self, X_val: np.ndarray, *, epochs: int | None = None) -> None:
        errs = self.errors(X_val)
        self._mean_err = float(errs.mean())
        self._std_err = float(errs.std())
        if self.quantile is not None:
            raw_q = float(self.quantile)
            if not np.isfinite(raw_q) or raw_q <= 0.0 or raw_q > 100.0:
                raise ValueError(f"quantile must be in (0, 100], got {self.quantile}")
            q = raw_q * 100.0 if raw_q < 1.0 else raw_q
            self.threshold = float(np.percentile(errs, q))
            log.info(
                "Autoencoder (%s) threshold calibrated via %.2fth empirical percentile: %.4f (mean=%.4f, std=%.4f)",
                self.architecture,
                q,
                self.threshold,
                self._mean_err,
                self._std_err,
            )
        else:
            self.threshold = self._mean_err + self.k * self._std_err
            log.info(
                "Autoencoder (%s) calibrated%s. Threshold=%.4f (mean=%.4f + %.1f*std=%.4f)",
                self.architecture,
                f" ({epochs} epochs)" if epochs is not None else "",
                self.threshold,
                self._mean_err,
                self.k,
                self._std_err,
            )

    def recalibrate_site_local(
        self,
        X_benign_local: np.ndarray,
        *,
        quantile: float | None = None,
        n_clusters: int | None = None,
        stat_fraction: float = 0.70,
        seed: int = 42,
    ) -> "AutoencoderDetector":
        """Recalibrate hybrid stats, multi-centroid clusters, and threshold on site-local benign traffic.

        Keeps neural encoder/decoder weights frozen so no backprop is required at deployment time.
        """
        if torch is None or self.net is None:
            raise RuntimeError("PyTorch is required to recalibrate autoencoder")
        X_arr = np.asarray(X_benign_local, dtype=np.float32)
        if X_arr.ndim == 1:
            X_arr = X_arr.reshape(1, -1)
        if len(X_arr) < 10:
            raise ValueError(f"Need at least 10 site-local benign samples, got {len(X_arr)}")
        if quantile is not None:
            self.quantile = quantile
        if n_clusters is not None:
            self.n_latent_clusters = max(1, int(n_clusters))

        self.net.eval()
        if self.architecture == "hybrid_res_ae":
            if len(X_arr) >= 200 and 0.1 < stat_fraction < 0.95:
                rng = np.random.default_rng(seed)
                perm = rng.permutation(len(X_arr))
                split_idx = int(len(X_arr) * stat_fraction)
                X_stats = X_arr[perm[:split_idx]]
                X_thresh = X_arr[perm[split_idx:]]
            else:
                X_stats = X_arr
                X_thresh = X_arr
            self._calibrate_hybrid_stats(X_stats, n_clusters=self.n_latent_clusters)
            self._calibrate_threshold(X_thresh)
        else:
            self._calibrate_threshold(X_arr)
        return self

    @_no_grad
    def _forward_batched(
        self, X: np.ndarray, batch_size: int = 8192, *, return_latent: bool = False
    ) -> tuple[np.ndarray, np.ndarray | None]:
        self.net.eval()
        X_arr = np.asarray(X, dtype=np.float32)
        if X_arr.ndim == 1:
            X_arr = X_arr.reshape(1, -1)
        if len(X_arr) == 0:
            empty_sq = np.zeros((0, self.n_features), dtype=np.float32)
            empty_z = np.zeros((0, self.hidden_dims[2]), dtype=np.float32) if return_latent else None
            return empty_sq, empty_z

        sq_chunks = []
        z_chunks = [] if return_latent else None
        for start in range(0, len(X_arr), batch_size):
            Xt = torch.tensor(X_arr[start : start + batch_size], dtype=torch.float32, device=self.device)
            if return_latent:
                z = self.net.encode(Xt)
                out = self.net.decode(z)
                z_chunks.append(z.cpu().numpy())
            else:
                out = self.net(Xt)
            sq_chunks.append(((out - Xt) ** 2).cpu().numpy())
        sq = np.concatenate(sq_chunks, axis=0) if len(sq_chunks) > 1 else sq_chunks[0]
        zs = (np.concatenate(z_chunks, axis=0) if len(z_chunks) > 1 else z_chunks[0]) if return_latent else None
        return sq, zs

    def _calibrate_hybrid_stats(
        self,
        X_val: np.ndarray,
        *,
        n_clusters: int | None = None,
    ) -> None:
        sq_val, z_val = self._forward_batched(X_val, return_latent=True)
        # Floor at 0.05 so near-zero discrete variance doesn't blow up minor noise
        self._feat_scale = np.maximum(
            sq_val.mean(axis=0) + sq_val.std(axis=0),
            0.05,
        ).astype(np.float32)
        recon_raw = np.mean(sq_val / self._feat_scale, axis=1)
        self._recon_scale = float(max(np.percentile(recon_raw, 95.0), 1e-3))

        z_f64 = z_val.astype(np.float64)
        b_dim = z_f64.shape[1]
        self._z_mean = z_f64.mean(axis=0)

        req_k = self.n_latent_clusters if n_clusters is None else max(1, int(n_clusters))
        k_eff = min(req_k, max(1, len(z_f64) // max(10, b_dim)))
        if k_eff >= 2:
            from sklearn.cluster import MiniBatchKMeans

            kmeans = MiniBatchKMeans(
                n_clusters=k_eff,
                random_state=42,
                n_init=3,
                batch_size=min(2048, len(z_f64)),
            )
            labels = kmeans.fit_predict(z_f64)
            self._z_centroids = kmeans.cluster_centers_.astype(np.float64)
            cov_input = z_f64 - self._z_centroids[labels]
        else:
            self._z_centroids = self._z_mean.reshape(1, -1)
            cov_input = z_f64

        if len(cov_input) > b_dim + 1:
            cov = np.atleast_2d(np.cov(cov_input, rowvar=False))
            cov_reg = cov + 1e-2 * np.eye(b_dim, dtype=np.float64)
            self._z_inv_cov = np.linalg.pinv(cov_reg)
        else:
            self._z_inv_cov = np.eye(b_dim, dtype=np.float64)

        mahal_raw = self._min_mahalanobis(z_f64)
        self._mahal_scale = float(max(np.percentile(mahal_raw, 95.0), 1e-3))

    def _min_mahalanobis(self, z_arr: np.ndarray, chunk_size: int = 8192) -> np.ndarray:
        """Compute minimum Mahalanobis distance to nearest benign latent centroid."""
        z_f64 = np.asarray(z_arr, dtype=np.float64)
        b_dim = max(z_f64.shape[1], 1)
        centroids = (
            self._z_centroids
            if self._z_centroids is not None and len(self._z_centroids) > 0
            else self._z_mean.reshape(1, -1)
        )
        inv_cov = 0.5 * (self._z_inv_cov + self._z_inv_cov.T)
        if len(centroids) == 1:
            diff = z_f64 - centroids[0]
            d2 = np.maximum(np.sum((diff @ inv_cov) * diff, axis=1), 0.0)
            return np.sqrt(d2) / b_dim

        eigvals, eigvecs = np.linalg.eigh(inv_cov)
        proj = eigvecs * np.sqrt(np.maximum(eigvals, 0.0))
        z_proj = z_f64 @ proj
        c_proj = centroids @ proj

        out = np.empty(len(z_proj), dtype=np.float64)
        for start in range(0, len(z_proj), chunk_size):
            zp_chunk = z_proj[start : start + chunk_size]
            diff = zp_chunk[:, None, :] - c_proj[None, :, :]
            d2_min = np.min(np.sum(diff * diff, axis=2), axis=1)
            out[start : start + chunk_size] = np.sqrt(np.maximum(d2_min, 0.0)) / b_dim
        return out

    @_no_grad
    def errors(self, X: np.ndarray, batch_size: int = 8192) -> np.ndarray:
        """Compute per-sample anomaly score in bounded mini-batches."""
        if torch is None or self.net is None:
            raise RuntimeError("PyTorch is required to score neural autoencoder")
        self.net.eval()
        X_arr = np.asarray(X, dtype=np.float32)
        if X_arr.ndim == 1:
            X_arr = X_arr.reshape(1, -1)
        if len(X_arr) == 0:
            return np.zeros((0,), dtype=np.float32)

        if self.architecture == "hybrid_res_ae" and self._feat_scale is not None and self._z_inv_cov is not None:
            sq, zs = self._forward_batched(X_arr, batch_size=batch_size, return_latent=True)
            recon_norm = np.mean(sq / self._feat_scale, axis=1) / max(self._recon_scale, 1e-6)
            mahal_raw = self._min_mahalanobis(zs, chunk_size=batch_size)
            mahal_norm = mahal_raw / max(self._mahal_scale, 1e-6)
            combined = (self._recon_weight * recon_norm + self._mahal_weight * mahal_norm).astype(np.float32)
            return np.clip(np.nan_to_num(combined, nan=1e30, posinf=1e30, neginf=1e30), 0.0, 1e30)

        chunks = []
        for start in range(0, len(X_arr), batch_size):
            Xt = torch.tensor(X_arr[start : start + batch_size], dtype=torch.float32, device=self.device)
            out = self.net(Xt)
            chunk_errs = ((out - Xt) ** 2).mean(dim=1).cpu().numpy()
            chunks.append(chunk_errs)
        errors = np.concatenate(chunks, axis=0) if len(chunks) > 1 else chunks[0]
        return np.clip(
            np.nan_to_num(errors, nan=1e30, posinf=1e30, neginf=1e30),
            0.0,
            1e30,
        )

    def score(self, x: np.ndarray) -> float:
        """Anomaly score for one normalized flow."""
        return float(self.errors(x.reshape(1, -1))[0])

    def score_batch(self, X: np.ndarray) -> np.ndarray:
        """Anomaly scores for a batch of flows."""
        return self.errors(X)

    def is_unknown_anomaly(self, x: np.ndarray) -> tuple[bool, float]:
        """Check if a flow exceeds the calibrated unknown-anomaly threshold."""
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
        payload = {
            "state": self.net.state_dict(),
            "threshold": self.threshold,
            "k": self.k,
            "quantile": self.quantile,
            "mean_err": self._mean_err,
            "std_err": self._std_err,
            "n_features": self.n_features,
            "hidden_dims": self.hidden_dims,
            "dropout": self.dropout,
            "architecture": self.architecture,
        }
        if self.architecture == "hybrid_res_ae":
            payload.update({
                "n_latent_clusters": self.n_latent_clusters,
                "feat_scale": self._feat_scale.tolist() if self._feat_scale is not None else None,
                "z_mean": self._z_mean.tolist() if self._z_mean is not None else None,
                "z_centroids": self._z_centroids.tolist() if self._z_centroids is not None else None,
                "z_inv_cov": self._z_inv_cov.tolist() if self._z_inv_cov is not None else None,
                "recon_scale": self._recon_scale,
                "mahal_scale": self._mahal_scale,
                "recon_weight": self._recon_weight,
                "mahal_weight": self._mahal_weight,
            })
        torch.save(payload, path)
        log.info("Autoencoder (%s) saved to %s", self.architecture, path)

    def load(self, path: str | Path, n_features: int | None = None) -> "AutoencoderDetector":
        """Load model from disk in evaluation mode (backward-compatible with legacy checkpoints)."""
        if torch is None:
            raise RuntimeError("PyTorch is required to load neural autoencoder artifacts")
        ckpt = torch.load(path, map_location=self.device, weights_only=True)
        nf = n_features or ckpt.get("n_features", self.n_features)
        state = ckpt["state"]
        arch = ckpt.get("architecture", "mlp")
        hdims = ckpt.get("hidden_dims")
        if hdims is None and "encoder.0.weight" in state and "encoder.4.weight" in state and "encoder.8.weight" in state:
            hdims = (
                int(state["encoder.0.weight"].shape[0]),
                int(state["encoder.4.weight"].shape[0]),
                int(state["encoder.8.weight"].shape[0]),
            )
        self.architecture = str(arch)
        self.hidden_dims = tuple(int(v) for v in (hdims or self.hidden_dims))
        self.dropout = float(ckpt.get("dropout", self.dropout))
        self.net = _build_net(self.architecture, nf, self.hidden_dims, self.dropout).to(self.device)
        self.net.load_state_dict(state)
        self.net.eval()
        self.threshold = ckpt["threshold"]
        self.k = ckpt.get("k", self.k)
        self.quantile = ckpt.get("quantile", self.quantile)
        self._mean_err = ckpt.get("mean_err", 0.0)
        self._std_err = ckpt.get("std_err", 0.0)
        self.n_features = nf

        if self.architecture == "hybrid_res_ae":
            fs = ckpt.get("feat_scale")
            zm = ckpt.get("z_mean")
            zc = ckpt.get("z_centroids")
            zic = ckpt.get("z_inv_cov")
            self.n_latent_clusters = max(1, int(ckpt.get("n_latent_clusters", self.n_latent_clusters)))
            self._feat_scale = np.asarray(fs, dtype=np.float32) if fs is not None else None
            self._z_mean = np.asarray(zm, dtype=np.float64) if zm is not None else None
            self._z_centroids = np.asarray(zc, dtype=np.float64) if zc is not None else None
            self._z_inv_cov = np.asarray(zic, dtype=np.float64) if zic is not None else None
            self._recon_scale = float(ckpt.get("recon_scale", 1.0))
            self._mahal_scale = float(ckpt.get("mahal_scale", 1.0))
            self._recon_weight = float(ckpt.get("recon_weight", 0.60))
            self._mahal_weight = float(ckpt.get("mahal_weight", 0.40))
        else:
            self._feat_scale = None
            self._z_mean = None
            self._z_centroids = None
            self._z_inv_cov = None

        log.info("Autoencoder (%s) loaded from %s (threshold=%.4f)", self.architecture, path, self.threshold)
        return self
