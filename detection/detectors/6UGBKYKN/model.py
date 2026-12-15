# PyTorch char-LSTM: architecture constants, .pt checkpoint I/O and inference.
# torch is imported lazily (inside functions) so that detector discovery never
# needs it; numpy is enough to describe the encoding contract.
from pathlib import Path

import numpy as np

from . import features

LSTM_UNITS = 256
DROPOUT_RATE = 0.5
N_RELU_LAYERS = 2
DENSE_UNITS = (256, 256)
ADAM_LEARNING_RATE = 0.001

CHECKPOINT_FORMAT = "6UGBKYKN-paper-lstm-pt-1"


def build_module(max_length=features.DATASET_2_MAX_LENGTH,
                 dictionary_size=features.DATASET_2_DICTIONARY_SIZE,
                 n_classes=len(features.DATASET_2_CLASSES)):
    """Untrained paper architecture as a ``torch.nn.Module``.

    Input ``(batch, max_length, dictionary_size)`` float32 one-hot; output
    ``(batch, n_classes)`` logits (the softmax lives in
    :meth:`PaperLSTM.probabilities` and is applied at inference only).
    """
    import torch
    from torch import nn

    if len(DENSE_UNITS) != N_RELU_LAYERS:
        raise ValueError(
            f"DENSE_UNITS {DENSE_UNITS} has {len(DENSE_UNITS)} entries "
            f"but N_RELU_LAYERS [PAPER: Table 2.8] is {N_RELU_LAYERS}"
        )
    lstm_units, dropout_rate = LSTM_UNITS, DROPOUT_RATE
    dense_units, n_out = DENSE_UNITS, n_classes

    class CharLSTM(nn.Module):
        """LSTM(last timestep) -> dropout -> 2x Dense(relu) -> linear logits."""

        def __init__(self):
            super().__init__()
            self.lstm = nn.LSTM(input_size=dictionary_size,
                                hidden_size=lstm_units, batch_first=True)
            self.dropout = nn.Dropout(dropout_rate)
            self.dropout_1 = nn.Dropout(dropout_rate)
            self.dense = nn.Linear(lstm_units, dense_units[0])
            self.dense_1 = nn.Linear(dense_units[0], dense_units[1])
            self.classifier = nn.Linear(dense_units[1], n_out)

        def forward(self, x):
            # Sequence model: only the last timestep feeds the classifier.
            out, _ = self.lstm(x)
            x = out[:, -1, :]
            x = self.dropout(x)
            x = torch.relu(self.dense(x))
            x = self.dropout_1(x)
            x = torch.relu(self.dense_1(x))
            return self.classifier(x)

    return CharLSTM()


class PaperLSTM:
    """Inference wrapper around the paper's char-LSTM (torch backend)."""

    def __init__(self, module, max_length=features.DATASET_2_MAX_LENGTH,
                 dictionary_size=features.DATASET_2_DICTIONARY_SIZE,
                 classes=tuple(features.DATASET_2_CLASSES), device="cpu"):
        self.module = module
        self.max_length = int(max_length)
        self.dictionary_size = int(dictionary_size)
        self.classes = list(classes)
        self.device = device
        self.module.to(device)
        self.module.eval()

    @classmethod
    def build(cls,
              max_length=features.DATASET_2_MAX_LENGTH,
              dictionary_size=features.DATASET_2_DICTIONARY_SIZE,
              n_classes=len(features.DATASET_2_CLASSES),
              classes=tuple(features.DATASET_2_CLASSES),
              device="cpu"):
        """Untrained paper architecture, ready for a training loop."""
        module = build_module(max_length=max_length,
                              dictionary_size=dictionary_size,
                              n_classes=n_classes)
        return cls(module, max_length=max_length,
                   dictionary_size=dictionary_size, classes=classes,
                   device=device)

    @classmethod
    def load(cls, path, device="cpu"):
        """Load a trained ``.pt`` checkpoint and validate its I/O contract."""
        import torch

        path = Path(path)
        if not path.exists():
            raise FileNotFoundError(
                f"{path} not found — convert or train the model first, e.g.:\n"
                "  python -m detection.detectors.6UGBKYKN.train"
            )
        checkpoint = torch.load(path, map_location="cpu", weights_only=True)
        if not isinstance(checkpoint, dict) or "state_dict" not in checkpoint:
            raise ValueError(f"{path} is not a PaperLSTM .pt checkpoint")
        max_length = int(checkpoint.get("max_length",
                                        features.DATASET_2_MAX_LENGTH))
        dictionary_size = int(checkpoint.get("dictionary_size",
                                             features.DATASET_2_DICTIONARY_SIZE))
        classes = list(checkpoint.get("classes", features.DATASET_2_CLASSES))
        module = build_module(max_length=max_length,
                              dictionary_size=dictionary_size,
                              n_classes=len(classes))
        cls._validate(module, checkpoint["state_dict"],
                      max_length=max_length, dictionary_size=dictionary_size,
                      n_classes=len(classes))
        module.load_state_dict(checkpoint["state_dict"], strict=True)
        return cls(module, max_length=max_length,
                   dictionary_size=dictionary_size, classes=classes,
                   device=device)

    @staticmethod
    def _validate(module, state_dict,
                  max_length=features.DATASET_2_MAX_LENGTH,
                  dictionary_size=features.DATASET_2_DICTIONARY_SIZE,
                  n_classes=len(features.DATASET_2_CLASSES)):
        """Reject checkpoints whose tensors do not match the encoding contract."""
        if dictionary_size != features.DATASET_2_DICTIONARY_SIZE:
            raise ValueError(
                f"checkpoint dictionary size {dictionary_size} != expected "
                f"{features.DATASET_2_DICTIONARY_SIZE} — artifact does not "
                "match the Dataset-2 encoding contract"
            )
        if max_length != features.DATASET_2_MAX_LENGTH:
            raise ValueError(
                f"checkpoint max_length {max_length} != expected "
                f"{features.DATASET_2_MAX_LENGTH} — artifact does not match "
                "the Dataset-2 encoding contract"
            )
        expected = module.state_dict()
        missing = sorted(set(expected) - set(state_dict))
        unexpected = sorted(set(state_dict) - set(expected))
        if missing or unexpected:
            raise ValueError(
                f"checkpoint tensors mismatch: missing {missing}, "
                f"unexpected {unexpected}"
            )
        for key, value in expected.items():
            if tuple(state_dict[key].shape) != tuple(value.shape):
                raise ValueError(
                    f"checkpoint tensor {key} has shape "
                    f"{tuple(state_dict[key].shape)} != expected "
                    f"{tuple(value.shape)} — artifact does not match the "
                    "paper architecture"
                )
        if n_classes != len(features.DATASET_2_CLASSES):
            raise ValueError(
                f"checkpoint has {n_classes} classes != expected "
                f"{len(features.DATASET_2_CLASSES)} — artifact does not "
                "match the Dataset-2 class order"
            )

    def save(self, path):
        """Save as a ``.pt`` checkpoint (appends the suffix if missing)."""
        import torch

        path = Path(path)
        if path.suffix != ".pt":
            path = Path(str(path) + ".pt")
        path.parent.mkdir(parents=True, exist_ok=True)
        torch.save({
            "format": CHECKPOINT_FORMAT,
            "state_dict": {k: v.detach().cpu() for k, v
                           in self.module.state_dict().items()},
            "classes": list(self.classes),
            "max_length": self.max_length,
            "dictionary_size": self.dictionary_size,
        }, path)
        return str(path.resolve())

    def probabilities(self, names, batch_size=256):
        """P(class | name) per input name, column order Normal/DGA/Tunneling."""
        import torch

        names = list(names)
        n_classes = len(self.classes)
        if not names:
            return np.zeros((0, n_classes), dtype=np.float32)
        labels = [features.extract_first_label(n) for n in names]
        X, _ = features.map_and_pad(labels)
        X_onehot = features.to_one_hot(X)
        was_training = self.module.training
        self.module.eval()
        # The oneDNN/MKLDNN fused LSTM drifts by up to 1.7e-5 per probability
        # against the native path. Disable it for inference only (restored
        # afterwards) so results do not depend on the BLAS backend of the
        # machine.
        mkldnn_enabled = torch.backends.mkldnn.enabled
        torch.backends.mkldnn.enabled = False
        chunks = []
        try:
            with torch.no_grad():
                for start in range(0, len(names), batch_size):
                    batch = torch.from_numpy(
                        X_onehot[start:start + batch_size]).to(self.device)
                    logits = self.module(batch)
                    chunks.append(torch.softmax(logits, dim=1).cpu().numpy())
        finally:
            torch.backends.mkldnn.enabled = mkldnn_enabled
            self.module.train(was_training)
        return np.concatenate(chunks, axis=0).astype(np.float32, copy=False)
