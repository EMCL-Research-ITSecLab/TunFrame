from __future__ import annotations

import torch
from torch import nn


class L2RMLP(nn.Module):
    """The paper's two 100-neuron ReLU layers and multilabel output."""

    def __init__(
        self,
        input_dim: int,
        output_dim: int = 4,
        hidden_dims: tuple[int, int] = (100, 100),
    ) -> None:
        super().__init__()
        if input_dim < 1:
            raise ValueError("input_dim must be positive")
        if output_dim < 1:
            raise ValueError("output_dim must be positive")

        first, second = hidden_dims
        self.network = nn.Sequential(
            nn.Linear(input_dim, first),
            nn.ReLU(),
            nn.Linear(first, second),
            nn.ReLU(),
            nn.Linear(second, output_dim),
        )

    def forward(self, inputs: torch.Tensor) -> torch.Tensor:
        """Return logits; sigmoid is applied only for inference."""
        return self.network(inputs)

    def predict_proba(self, inputs: torch.Tensor) -> torch.Tensor:
        return torch.sigmoid(self.forward(inputs))

    def hidden_weight_l2(self) -> torch.Tensor:
        """Return the paper's L2 penalty over hidden-layer kernels only."""
        return (
            self.network[0].weight.square().sum()
            + self.network[2].weight.square().sum()
        )

