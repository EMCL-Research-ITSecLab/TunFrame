"""Native TunFrame-style pickle bundles for MambaDNS."""

import pickle
from pathlib import Path
from tempfile import NamedTemporaryFile

import torch

from detection.detectors.MambaDNS.model import MambaClassifier
from detection.detectors.MambaDNS.packets import PACKET_BYTES


DEFAULT_MODEL_PATH = Path(__file__).resolve().parent / "model" / "mamba_dns.pkl"
BUNDLE_FORMAT = "tunframe-mamba-dns"
BUNDLE_VERSION = 2


def save_bundle(path: Path, model: MambaClassifier, model_config: dict,
                training: dict, metrics: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    bundle = {
        "format": BUNDLE_FORMAT,
        "version": BUNDLE_VERSION,
        "model_config": model_config,
        "packet_bytes": PACKET_BYTES,
        "output_labels": ["benign", "tunnel"],
        "threshold": 0.5,
        "state_dict": {name: value.detach().cpu().numpy() for name, value in model.state_dict().items()},
        "training": training,
        "metrics": metrics,
    }
    with NamedTemporaryFile(dir=path.parent, delete=False) as handle:
        temporary = Path(handle.name)
        try:
            pickle.dump(bundle, handle, protocol=pickle.HIGHEST_PROTOCOL)
            handle.close()
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


def load_bundle(path: Path) -> tuple[MambaClassifier, dict]:
    """Load a trusted bundle and reconstruct the network on the CPU."""
    with path.open("rb") as handle:
        bundle = pickle.load(handle)
    if (
        not isinstance(bundle, dict)
        or bundle.get("format") != BUNDLE_FORMAT
        or bundle.get("version") != BUNDLE_VERSION
        or bundle.get("packet_bytes") != PACKET_BYTES
    ):
        raise ValueError(f"Unsupported MambaDNS model bundle: {path}")
    model = MambaClassifier(**bundle["model_config"])
    model.load_state_dict({name: torch.from_numpy(value) for name, value in bundle["state_dict"].items()})
    model.eval()
    return model, bundle
