# Model paths and the 0.5 alarm threshold (PyTorch inference artifact + training outputs).
from pathlib import Path

DETECTOR_DIR = Path(__file__).resolve().parent

MODEL_PATH = DETECTOR_DIR / "model" / "lstm_dataset2.pt"

THRESHOLD = 0.5

TRAIN_MODEL_PATH = DETECTOR_DIR / "model" / "lstm_dataset2.pt"
TRAIN_RESULTS_PATH = DETECTOR_DIR / "results" / "eval_dataset2.json"
TRAIN_CHECKPOINT_DIR = DETECTOR_DIR / "results" / "checkpoints"
