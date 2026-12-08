import os
from pathlib import Path


PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_MODEL_PATH = PACKAGE_DIR / "model" / "l2r_mlp.pkl"


def model_path() -> Path:
    """Return the configured model path, allowing per-run overrides."""
    return Path(os.environ.get("L2R_MLP_MODEL_PATH", str(DEFAULT_MODEL_PATH))).expanduser()

