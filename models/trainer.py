"""Training utilities for the DBTA model."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

import numpy as np

from autoencoder import DualBranchTemporalAutoencoder, reconstruction_error

try:
    import torch
    from torch.utils.data import DataLoader, TensorDataset
except ImportError:  # pragma: no cover
    torch = None


@dataclass
class TrainingConfig:
    """Training configuration for early-stopped DBTA training."""

    epochs: int = 25
    batch_size: int = 32
    learning_rate: float = 1e-3
    patience: int = 5


class DBTATrainer:
    """Train DBTA with early stopping."""

    def __init__(self, config: TrainingConfig | None = None) -> None:
        """Initialize trainer configuration."""
        self.config = config or TrainingConfig()

    def train(self, train_x: np.ndarray, val_x: np.ndarray) -> Dict[str, List[float]]:
        """Train a DBTA model and return loss history."""
        model = DualBranchTemporalAutoencoder(seq_len=train_x.shape[1])
        if torch is None:
            model.fit(train_x)
            train_loss = float(reconstruction_error(train_x, model.predict(train_x)).mean())
            val_loss = float(reconstruction_error(val_x, model.predict(val_x)).mean())
            return {"train_loss": [train_loss], "val_loss": [val_loss]}
        device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
        model.to(device)
        optimizer = torch.optim.Adam(model.parameters(), lr=self.config.learning_rate)
        train_loader = DataLoader(
            TensorDataset(torch.tensor(train_x, dtype=torch.float32)),
            batch_size=self.config.batch_size,
            shuffle=True,
        )
        val_tensor = torch.tensor(val_x, dtype=torch.float32, device=device)
        best_val = float("inf")
        patience_left = self.config.patience
        history = {"train_loss": [], "val_loss": []}
        for _epoch in range(self.config.epochs):
            model.train()
            losses = []
            for (batch,) in train_loader:
                batch = batch.to(device)
                optimizer.zero_grad()
                loss = model.weighted_mse(model(batch), batch)
                loss.backward()
                optimizer.step()
                losses.append(float(loss.detach().cpu()))
            model.eval()
            with torch.no_grad():
                val_loss = float(model.weighted_mse(model(val_tensor), val_tensor).detach().cpu())
            history["train_loss"].append(float(np.mean(losses)))
            history["val_loss"].append(val_loss)
            if val_loss < best_val:
                best_val = val_loss
                patience_left = self.config.patience
            else:
                patience_left -= 1
            if patience_left <= 0:
                break
        return history
