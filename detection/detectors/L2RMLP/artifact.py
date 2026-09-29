from __future__ import annotations

import pickle
from pathlib import Path
from typing import Any

import numpy as np
import torch

from detection.detectors.L2RMLP.model import L2RMLP


BUNDLE_FORMAT = "tunframe-l2r-mlp"
BUNDLE_VERSION = 1


def save_bundle(
    path: str | Path,
    model: L2RMLP,
    preprocessor: Any,
    selected_features: list[str],
    output_labels: list[str],
    threshold: float,
    training_config: dict[str, Any],
    metrics: dict[str, float],
    metadata: dict[str, Any] | None = None,
) -> Path:
    """Save a self-contained pickle without pickling the nn.Module itself."""
    destination = Path(path).expanduser().resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    state_dict = {
        name: tensor.detach().cpu().numpy()
        for name, tensor in model.state_dict().items()
    }
    bundle = {
        "format": BUNDLE_FORMAT,
        "version": BUNDLE_VERSION,
        "model_config": {
            "input_dim": len(selected_features),
            "output_dim": len(output_labels),
            "hidden_dims": (100, 100),
        },
        "model_state_dict": state_dict,
        "preprocessor": preprocessor,
        "selected_features": list(selected_features),
        "output_labels": list(output_labels),
        "threshold": float(threshold),
        "training_config": training_config,
        "metrics": metrics,
        "metadata": metadata or {},
    }
    with destination.open("wb") as handle:
        pickle.dump(bundle, handle, protocol=pickle.HIGHEST_PROTOCOL)
    return destination


def load_bundle(path: str | Path) -> tuple[L2RMLP, dict[str, Any]]:
    """Load a trusted L2R-MLP bundle and reconstruct the PyTorch model."""
    source = Path(path).expanduser().resolve()
    with source.open("rb") as handle:
        bundle = pickle.load(handle)

    if not isinstance(bundle, dict) or bundle.get("format") != BUNDLE_FORMAT:
        raise ValueError(f"unsupported L2R-MLP model bundle: {source}")
    if bundle.get("version") != BUNDLE_VERSION:
        raise ValueError(
            f"unsupported L2R-MLP bundle version {bundle.get('version')}; "
            f"expected {BUNDLE_VERSION}"
        )

    model = L2RMLP(**bundle["model_config"])
    tensor_state = {
        name: torch.from_numpy(np.asarray(value))
        for name, value in bundle["model_state_dict"].items()
    }
    model.load_state_dict(tensor_state, strict=True)
    model.eval()
    return model, bundle

