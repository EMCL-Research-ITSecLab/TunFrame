# DNS-label character dictionary, fixed-length zero-padded one-hot, 3 classes Normal/DGA/Tunneling; CSV pool with a seeded split.
import os
from pathlib import Path

import numpy as np

DETECTOR_DIR = Path(__file__).resolve().parent

PALAU_DATA_DIR = DETECTOR_DIR / "data" / "palau"
PALAU_TRAIN_CSV = os.path.join(PALAU_DATA_DIR, "train_combined_multiclass.csv")
PALAU_TEST_CSV = os.path.join(PALAU_DATA_DIR, "test_combined_multiclass.csv")

PALAU_CLASS_CODE_TO_NAME = {0: "Normal", 1: "DGA", 2: "Tunneling"}
DATASET_2_CLASSES = ["Normal", "DGA", "Tunneling"]

DATASET_2_CHAR_TO_IDX = {}
for _i in range(10):
    DATASET_2_CHAR_TO_IDX[str(_i)] = _i
for _i, _c in enumerate("abcdefghijklmnopqrstuvwxyz"):
    DATASET_2_CHAR_TO_IDX[_c] = 10 + _i
for _i, _c in enumerate("ABCDEFGHIJKLMNOPQRSTUVWXYZ"):
    DATASET_2_CHAR_TO_IDX[_c] = 36 + _i
DATASET_2_CHAR_TO_IDX["-"] = 62
DATASET_2_CHAR_TO_IDX["_"] = 63
DATASET_2_DICTIONARY_SIZE = 64

DATASET_2_MAX_LENGTH = 65
PAD_VALUE = 0

DATASET_2_TRAIN_FRAC = 0.70
DATASET_2_TEST_FRAC = 0.20
DATASET_2_SEED = 42


def extract_first_label(name):
    """First DNS label (the part before the first '.')."""
    return str(name).rstrip(".").split(".", 1)[0]


def load_dataset_2(data_dir=PALAU_DATA_DIR):
    """Recombined Palau pool as (first-label texts, class names)."""
    import pandas as pd

    frames = []
    for path in (PALAU_TRAIN_CSV, PALAU_TEST_CSV):
        if Path(data_dir) != PALAU_DATA_DIR:
            path = os.path.join(str(data_dir), os.path.basename(path))
        frames.append(pd.read_csv(path))
    df = pd.concat(frames, ignore_index=True)

    texts = [extract_first_label(d) for d in df["domain"].astype(str)]
    labels = [PALAU_CLASS_CODE_TO_NAME[int(c)] for c in df["class"]]

    return texts, labels


def map_characters(text, char_to_idx=DATASET_2_CHAR_TO_IDX):
    """Text -> dictionary indices; ValueError on an unknown character."""
    try:
        return [char_to_idx[ch] for ch in text]
    except KeyError as exc:
        raise ValueError(
            f"character {exc} of {text!r} is not in the character "
            "dictionary; the paper does not define a fallback for "
            "unknown characters"
        ) from exc


def map_and_pad(texts, char_to_idx=DATASET_2_CHAR_TO_IDX,
                max_length=DATASET_2_MAX_LENGTH):
    """Dictionary indices zero-padded to max_length; ValueError if longer."""
    lengths = np.fromiter((len(t) for t in texts), dtype=np.int64,
                          count=len(texts))
    if len(lengths) and int(lengths.max()) > max_length:
        raise ValueError(
            f"longest sample has length {int(lengths.max())} > "
            f"max_length {max_length} [PAPER: Table 2.7]; the paper "
            "defines no truncation"
        )
    X = np.full((len(texts), max_length), PAD_VALUE, dtype=np.int32)
    for i, text in enumerate(texts):
        X[i, : len(text)] = map_characters(text, char_to_idx)
    return X, lengths


def encode_labels(labels, class_order=DATASET_2_CLASSES):
    """Class names -> class indices in `class_order` order."""
    name_to_idx = {name: i for i, name in enumerate(class_order)}
    return np.fromiter((name_to_idx[label] for label in labels),
                       dtype=np.int64, count=len(labels))


def split_data(X, y, train_frac=DATASET_2_TRAIN_FRAC,
               test_frac=DATASET_2_TEST_FRAC, seed=DATASET_2_SEED):
    """Seeded random-permutation train/test split (70/20, 10% unused)."""
    n = len(X)
    rng = np.random.default_rng(seed)
    perm = rng.permutation(n)
    n_train = int(n * train_frac)
    n_test = int(n * test_frac)
    train_idx = perm[:n_train]
    test_idx = perm[n_train:n_train + n_test]
    return X[train_idx], X[test_idx], y[train_idx], y[test_idx]


def to_one_hot(X, dictionary_size=DATASET_2_DICTIONARY_SIZE,
               dtype=np.float32):
    """Index matrix -> one-hot float matrix."""
    return np.eye(dictionary_size, dtype=dtype)[X]
