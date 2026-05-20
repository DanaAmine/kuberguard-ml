"""Dual-Branch Temporal Autoencoder (DBTA) for KubeGuard-ML."""

from __future__ import annotations

from typing import Tuple

import numpy as np

try:
    import torch
    from torch import nn
except ImportError:  # pragma: no cover
    torch = None
    nn = None


ARCHITECTURE_DIAGRAM = r"""
DBTA Architecture
=================
Input window [T x 42]
 |-- Branch 1: behavioral+temporal [T x 22] -> LSTM encoder -> bottleneck h_b
 |-- Branch 2: network+resource    [T x 20] -> CNN encoder  -> bottleneck h_n
                 h_b, h_n -> attention fusion -> shared latent z
                 z -> LSTM/CNN decoders -> reconstructed [T x 42]
"""


if torch is not None:

    class AttentionFusion(nn.Module):
        """Attention-weighted concatenation of branch bottlenecks."""

        def __init__(self, latent_dim: int) -> None:
            """Create a two-branch attention fusion layer."""
            super().__init__()
            self.score = nn.Linear(latent_dim, 1)

        def forward(self, behavioral: torch.Tensor, network: torch.Tensor) -> torch.Tensor:
            """Fuse two latent tensors using learned attention weights."""
            stacked = torch.stack([behavioral, network], dim=1)
            weights = torch.softmax(self.score(stacked), dim=1)
            return (stacked * weights).sum(dim=1)


    class DualBranchTemporalAutoencoder(nn.Module):
        """Novel DBTA model with LSTM and CNN branches."""

        def __init__(self, input_dim: int = 42, seq_len: int = 10, latent_dim: int = 32) -> None:
            """Initialize the DBTA architecture."""
            super().__init__()
            self.input_dim = input_dim
            self.seq_len = seq_len
            self.behavioral_dim = 22
            self.network_dim = input_dim - self.behavioral_dim
            self.behavioral_encoder = nn.LSTM(self.behavioral_dim, 48, batch_first=True)
            self.behavioral_to_latent = nn.Linear(48, latent_dim)
            self.network_encoder = nn.Sequential(
                nn.Conv1d(self.network_dim, 32, kernel_size=3, padding=1),
                nn.ReLU(),
                nn.Conv1d(32, latent_dim, kernel_size=3, padding=1),
                nn.AdaptiveAvgPool1d(1),
            )
            self.fusion = AttentionFusion(latent_dim)
            self.behavioral_decoder = nn.LSTM(latent_dim, 48, batch_first=True)
            self.behavioral_out = nn.Linear(48, self.behavioral_dim)
            self.network_decoder = nn.Sequential(
                nn.Conv1d(latent_dim, 32, kernel_size=3, padding=1),
                nn.ReLU(),
                nn.Conv1d(32, self.network_dim, kernel_size=3, padding=1),
            )

        def forward(self, x: torch.Tensor) -> torch.Tensor:
            """Reconstruct a batch of 42-feature temporal windows."""
            behavioral = x[:, :, : self.behavioral_dim]
            network = x[:, :, self.behavioral_dim :]
            _, (h_n, _) = self.behavioral_encoder(behavioral)
            b_latent = self.behavioral_to_latent(h_n[-1])
            n_latent = self.network_encoder(network.transpose(1, 2)).squeeze(-1)
            latent = self.fusion(b_latent, n_latent)
            repeated = latent.unsqueeze(1).repeat(1, self.seq_len, 1)
            decoded_behavioral, _ = self.behavioral_decoder(repeated)
            behavioral_out = self.behavioral_out(decoded_behavioral)
            cnn_in = repeated.transpose(1, 2)
            network_out = self.network_decoder(cnn_in).transpose(1, 2)
            return torch.cat([behavioral_out, network_out], dim=-1)

        def weighted_mse(self, prediction: torch.Tensor, target: torch.Tensor) -> torch.Tensor:
            """Compute weighted MSE with behavioral features weighted by 2.0."""
            weights = torch.ones(self.input_dim, device=target.device)
            weights[: self.behavioral_dim] = 2.0
            return torch.mean(weights * (prediction - target) ** 2)

        def parameter_count(self) -> int:
            """Return the number of trainable parameters."""
            return sum(p.numel() for p in self.parameters() if p.requires_grad)

        def print_summary(self) -> None:
            """Print architecture diagram and parameter count."""
            print(ARCHITECTURE_DIAGRAM)
            print(f"Trainable parameters: {self.parameter_count():,}")

else:

    class DualBranchTemporalAutoencoder:  # type: ignore[no-redef]
        """Numpy fallback DBTA interface for environments without torch."""

        def __init__(self, input_dim: int = 42, seq_len: int = 10, latent_dim: int = 32) -> None:
            """Initialize a fallback reconstruction model."""
            self.input_dim = input_dim
            self.seq_len = seq_len
            self.latent_dim = latent_dim
            self.center = np.zeros(input_dim)

        def fit(self, x: np.ndarray) -> "DualBranchTemporalAutoencoder":
            """Fit the fallback model by storing the training centroid."""
            self.center = x.reshape(-1, x.shape[-1]).mean(axis=0)
            return self

        def predict(self, x: np.ndarray) -> np.ndarray:
            """Reconstruct input windows with the learned centroid."""
            return np.broadcast_to(self.center, x.shape)

        def parameter_count(self) -> int:
            """Return the fallback parameter count."""
            return int(self.input_dim)

        def print_summary(self) -> None:
            """Print architecture diagram and fallback parameter count."""
            print(ARCHITECTURE_DIAGRAM)
            print(f"Trainable parameters: {self.parameter_count():,} (numpy fallback)")


def reconstruction_error(x: np.ndarray, y: np.ndarray) -> np.ndarray:
    """Compute weighted reconstruction error for numpy arrays."""
    weights = np.ones(x.shape[-1])
    weights[:22] = 2.0
    return np.mean(weights * (x - y) ** 2, axis=(1, 2))


def split_feature_branches(x: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    """Split DBTA input into behavioral-temporal and network-resource branches."""
    return x[..., :22], x[..., 22:]
