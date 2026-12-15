# CLI train/eval: 150 epochs, batch 512, EarlyStopping on train accuracy (patience 30), per-epoch checkpoints
import argparse
import json
import sys
import time
from pathlib import Path

import numpy as np
import torch
from sklearn.metrics import (
    classification_report,
    precision_recall_fscore_support,
)

from . import features
from .config import TRAIN_CHECKPOINT_DIR, TRAIN_MODEL_PATH, TRAIN_RESULTS_PATH
from .model import ADAM_LEARNING_RATE, PaperLSTM

DEFAULT_EPOCHS = 150
DEFAULT_BATCH_SIZE = 512
DEFAULT_SEED = 42
EARLY_STOP_PATIENCE = 30


def parse_args(argv=None):
    p = argparse.ArgumentParser(
        description="Train the 3316-paper Dataset-2 (Palau) character "
                    "LSTM detector.",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--data-dir", default=str(features.PALAU_DATA_DIR),
                   help="directory containing train_combined_multiclass.csv "
                        "and test_combined_multiclass.csv")
    p.add_argument("--epochs", type=int, default=DEFAULT_EPOCHS,
                   help="[DECIDED — paper silent] epochs; EarlyStopping "
                        "watches TRAINING accuracy (patience 30, restores "
                        "best weights), mirroring the reconstruction of record")
    p.add_argument("--batch-size", type=int, default=DEFAULT_BATCH_SIZE,
                   help="[DECIDED — paper silent] batch size")
    p.add_argument("--seed", type=int, default=DEFAULT_SEED,
                   help="[DECIDED — paper silent] RNG seed (weight init, "
                        "per-epoch batch order, split permutation)")
    p.add_argument("--input-dtype", choices=["float32", "float16"],
                   default="float32",
                   help="one-hot dtype of a training batch (batches are "
                        "encoded on the fly, so no 36 GB pool matrix is held)")
    p.add_argument("--max-samples", type=int, default=None,
                   help="truncate the pool for smoke runs; the split then "
                        "no longer matches the paper")
    p.add_argument("--output", default=str(TRAIN_MODEL_PATH),
                   help="model output path (default: model/lstm_dataset2.pt)")
    p.add_argument("--results", default=str(TRAIN_RESULTS_PATH),
                   help="results JSON output path (default: "
                        "results/eval_dataset2.json)")
    p.add_argument("--checkpoint-dir", default=str(TRAIN_CHECKPOINT_DIR),
                   help="per-epoch checkpoint directory (default: "
                        "results/checkpoints/)")
    p.add_argument("--no-checkpoints", action="store_true",
                   help="disable the per-epoch checkpoint saves "
                        "(~1.9 MB per epoch otherwise)")
    p.add_argument("--preprocess-only", action="store_true",
                   help="load + encode + split + report distributions, "
                        "then exit without building or training")
    return p.parse_args(argv)


def evaluate(y_test, y_pred, class_order):
    """sklearn classification report + per-class/weighted P/R/F1 + accuracy."""
    labels = list(range(len(class_order)))
    print(classification_report(y_test, y_pred, labels=labels,
                                target_names=class_order, digits=4,
                                zero_division=0))
    p_c, r_c, f_c, sup = precision_recall_fscore_support(
        y_test, y_pred, labels=labels, average=None, zero_division=0)
    p_w, r_w, f_w, _ = precision_recall_fscore_support(
        y_test, y_pred, labels=labels, average="weighted", zero_division=0)
    return {
        "per_class": {
            name: {"precision": float(precision), "recall": float(recall),
                   "f1": float(f1), "support": int(s)}
            for name, precision, recall, f1, s
            in zip(class_order, p_c, r_c, f_c, sup)
        },
        "weighted_average": {"precision": float(p_w), "recall": float(r_w),
                             "f1": float(f_w)},
        "accuracy": float((y_pred == y_test).mean()),
    }


def save_evaluation_results(results, args, model_path, n_train, n_test):
    """Results JSON in the eval_dataset2.json shape, plus a 'training' block."""
    payload = {
        "paper": "10.12694/scpe.v25i6.3316",
        "detector": "LSTM character-based DNS tunneling detector",
        "dataset": "2",
        "n_train": n_train,
        "n_test": n_test,
        "classes": features.DATASET_2_CLASSES,
        "per_class": results["per_class"],
        "weighted_average": results["weighted_average"],
        "accuracy": results["accuracy"],
        "notes": [
            "Per-class metrics use the standard definitions; the paper's "
            "Eq. (2.2) prints recall as TP/(TP+TN) — see evaluate().",
            "The paper's 'Weighted Average' rows do not reproduce from its "
            "own per-class tables; 'weighted_average' here is sklearn's "
            "support-weighted average (reference only).",
        ],
        "training": {
            "epochs": args.epochs,
            "batch_size": args.batch_size,
            "seed": args.seed,
            "input_dtype": args.input_dtype,
            "model_path": str(model_path),
        },
    }
    path = Path(args.results)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2)
    return str(path.resolve())


def _one_hot_batch(X, indices, dtype):
    """One-hot encode a batch of index rows (avoids the full 36 GB matrix)."""
    return torch.from_numpy(features.to_one_hot(X[indices])).to(dtype)


def _predict(model, X, dtype, batch_size, device):
    """Class indices for every row of ``X`` (index matrix)."""
    model.eval()
    out = []
    with torch.no_grad():
        for start in range(0, len(X), batch_size):
            batch = _one_hot_batch(X, slice(start, start + batch_size),
                                   dtype).to(device)
            out.append(model(batch).argmax(dim=1).cpu().numpy())
    return np.concatenate(out) if out else np.zeros(0, dtype=np.int64)


def main(argv=None):
    args = parse_args(argv)
    started = time.time()

    torch.manual_seed(args.seed)
    rng = np.random.default_rng(args.seed)
    device = "cuda" if torch.cuda.is_available() else "cpu"

    texts, labels = features.load_dataset_2(args.data_dir)
    print(f"Loaded {len(texts)} samples from {args.data_dir}")
    if args.max_samples is not None and args.max_samples < len(texts):
        print(f"[smoke] Truncating pool to {args.max_samples} samples — "
              "the split differs from the default")
        texts = texts[:args.max_samples]
        labels = labels[:args.max_samples]

    X, lengths = features.map_and_pad(texts)
    print(f"Encoded: X {X.shape} {X.dtype}; label lengths "
          f"min {int(lengths.min())} / median {int(np.median(lengths))} / "
          f"max {int(lengths.max())} / mean {lengths.mean():.2f}")
    y = features.encode_labels(labels)

    X_train, X_test, y_train, y_test = features.split_data(X, y, seed=args.seed)
    n_train, n_test = len(y_train), len(y_test)
    print(f"Split: n_train {n_train} / n_test {n_test} / "
          f"unused {len(y) - n_train - n_test}")
    pool_counts = np.bincount(y, minlength=len(features.DATASET_2_CLASSES))
    print("Pool class distribution: "
          + ", ".join(f"{name} {int(c)}" for name, c
                      in zip(features.DATASET_2_CLASSES, pool_counts)))
    print(f"Train-split distribution: "
          f"{np.bincount(y_train, minlength=len(features.DATASET_2_CLASSES)).tolist()}")
    print(f"Test-split distribution: "
          f"{np.bincount(y_test, minlength=len(features.DATASET_2_CLASSES)).tolist()}")

    if args.preprocess_only:
        return 0

    dtype = torch.float16 if args.input_dtype == "float16" else torch.float32
    per_row = features.DATASET_2_MAX_LENGTH * features.DATASET_2_DICTIONARY_SIZE
    print(f"One-hot batches: {args.batch_size} x {per_row} x "
          f"{dtype.itemsize} bytes = "
          f"{args.batch_size * per_row * dtype.itemsize / 1e6:.1f} MB "
          f"({args.input_dtype}); device={device}")

    paper = PaperLSTM.build(device=device)
    model = paper.module
    n_params = sum(p.numel() for p in model.parameters())
    print(f"Model: {n_params} parameters; architecture "
          f"LSTM({features.DATASET_2_MAX_LENGTH}x"
          f"{features.DATASET_2_DICTIONARY_SIZE}) -> 2x Dense(256) -> 3")

    optimizer = torch.optim.Adam(model.parameters(), lr=ADAM_LEARNING_RATE)
    loss_fn = torch.nn.CrossEntropyLoss()
    checkpoint_dir = Path(args.checkpoint_dir)
    if not args.no_checkpoints:
        checkpoint_dir.mkdir(parents=True, exist_ok=True)

    best_accuracy, best_state, best_epoch = -1.0, None, -1
    epochs_without_improvement = 0
    for epoch in range(1, args.epochs + 1):
        model.train()
        perm = rng.permutation(n_train)
        correct, total, epoch_loss = 0, 0, 0.0
        for start in range(0, n_train, args.batch_size):
            idx = perm[start:start + args.batch_size]
            xb = _one_hot_batch(X_train, idx, dtype).to(device)
            yb = torch.from_numpy(y_train[idx]).to(device)
            optimizer.zero_grad()
            logits = model(xb)
            loss = loss_fn(logits, yb)
            loss.backward()
            optimizer.step()
            epoch_loss += float(loss) * len(idx)
            correct += int((logits.argmax(dim=1) == yb).sum())
            total += len(idx)
        train_accuracy = correct / total
        print(f"Epoch {epoch}/{args.epochs} — loss {epoch_loss / total:.4f} "
              f"— accuracy {train_accuracy:.4f}")

        if not args.no_checkpoints:
            paper.save(checkpoint_dir / (
                f"lstm_dns_dataset_2_epoch_{epoch:03d}_"
                f"loss_{epoch_loss / total:.4f}_acc_{train_accuracy:.4f}.pt"))

        if train_accuracy > best_accuracy:
            best_accuracy, best_epoch = train_accuracy, epoch
            best_state = {k: v.detach().clone()
                          for k, v in model.state_dict().items()}
            epochs_without_improvement = 0
        else:
            epochs_without_improvement += 1
            if epochs_without_improvement >= EARLY_STOP_PATIENCE:
                print(f"EarlyStopping at epoch {epoch} "
                      f"(best train accuracy {best_accuracy:.4f} "
                      f"at epoch {best_epoch})")
                break

    if best_state is not None:
        model.load_state_dict(best_state)

    y_pred = _predict(model, X_test, dtype, args.batch_size, device)
    results = evaluate(y_test, y_pred, features.DATASET_2_CLASSES)
    print(f"Test accuracy: {results['accuracy']:.4f}")

    model_path = paper.save(args.output)
    results_path = save_evaluation_results(results, args, model_path,
                                           n_train, n_test)
    print(f"Saved model   -> {model_path}")
    print(f"Saved results -> {results_path}")
    print(f"Done in {time.time() - started:.0f} s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
