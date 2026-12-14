"""Train the DNS byte classifier on labeled, recorded DNS query captures."""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import subprocess
from collections import Counter
from itertools import islice, zip_longest
from pathlib import Path
from tempfile import TemporaryFile
from typing import NamedTuple

import numpy as np
import torch
from sklearn.metrics import accuracy_score, confusion_matrix, precision_recall_fscore_support, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from detection.detector_base.feature_extraction import get_registered_domain, validate_fqdn
from detection.detectors.MambaDNS.artifact import DEFAULT_MODEL_PATH, save_bundle
from detection.detectors.MambaDNS.model import MambaClassifier, PAPER_EXPAND, PAPER_STATE_SIZE, PAPER_WIDTH
from detection.detectors.MambaDNS.packets import PACKET_BYTES, encode_query


class Query(NamedTuple):
    packet: bytes
    length: int
    name: str
    label: int
    capture: str


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def read_capture(path: Path, label: int) -> list[Query]:
    """Read DNS payloads from already-captured UDP queries with TShark."""
    display_filter = "udp && dns.qry.name && dns.flags.response == 0"
    command = [
        "tshark", "-n", "-r", str(path),
        "-Y", display_filter, "-T", "fields", "-E", "occurrence=f",
        "-e", "dns.qry.name", "-e", "udp.payload",
    ]
    queries = []
    with TemporaryFile() as errors:
        with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=errors, text=True) as process:
            for line in process.stdout:
                name, raw = line.rstrip("\r\n").split("\t", maxsplit=1)
                if not name or not raw:
                    continue
                event = {"dns": {"qname": name}}
                if not validate_fqdn(event) or not get_registered_domain(event):
                    continue
                encoded = encode_query(bytes.fromhex(raw.replace(":", "")))
                if encoded is not None:
                    packet, length = encoded
                    queries.append(Query(packet, length, name.rstrip(".").casefold(), label, path.name))
            if process.wait() != 0:
                errors.seek(0)
                raise RuntimeError(f"TShark failed for {path}: {errors.read().decode(errors='replace')}")
    return queries


def load_queries(root: Path, per_class: int | None, seed: int) -> tuple[list[Query], dict]:
    """Deduplicate byte inputs, discard conflicting labels, and sample by capture."""
    rng = random.Random(seed)
    captures = {}
    by_label = [[], []]
    seen = [set(), set()]
    tunnel_directory = "tunneling" if (root / "tunneling").is_dir() else "tunnel"
    for label, directory in enumerate(("benign", tunnel_directory)):
        files = sorted(path for path in (root / directory).glob("*") if path.suffix in {".pcap", ".pcapng"})
        if not files:
            raise ValueError(f"Expected a labeled capture under {root / directory}")
        for path in files:
            queries = read_capture(path, label)
            unique = []
            for query in queries:
                key = (query.packet, query.length)
                if key not in seen[label]:
                    seen[label].add(key)
                    unique.append(query)
            captures[str(path.relative_to(root))] = {"sha256": sha256(path), "queries": len(queries)}
            by_label[label].append(unique)

    conflicts = seen[0] & seen[1]
    examples = []
    for captures_for_label in by_label:
        for queries in captures_for_label:
            rng.shuffle(queries)
        rows = (
            query for row in zip_longest(*captures_for_label) for query in row
            if query is not None and (query.packet, query.length) not in conflicts
        )
        examples.extend(islice(rows, per_class))
    return examples, captures


def split_queries(examples: list[Query], seed: int) -> tuple[list[Query], list[Query]]:
    """Keep every occurrence of a normalized query name in one partition."""
    groups = [query.name for query in examples]
    indices = GroupShuffleSplit(n_splits=1, test_size=0.3, random_state=seed)
    train_indices, test_indices = next(indices.split(examples, groups=groups))
    train = [examples[index] for index in train_indices]
    test = [examples[index] for index in test_indices]
    if any({query.label for query in rows} != {0, 1} for rows in (train, test)):
        raise ValueError("Training and holdout each require benign and tunnel query names")
    return train, test


def query_loader(rows: list[Query], batch_size: int, generator=None) -> DataLoader:
    packets = np.frombuffer(b"".join(query.packet for query in rows), dtype=np.uint8)
    packets = torch.from_numpy(packets.copy().reshape(-1, PACKET_BYTES))
    lengths = torch.tensor([query.length for query in rows])
    labels = torch.tensor([query.label for query in rows])
    return DataLoader(TensorDataset(packets, lengths, labels), batch_size=batch_size,
                      shuffle=generator is not None, generator=generator)


def evaluate(model: MambaClassifier, rows: list[Query], batch_size: int, device: torch.device) -> dict:
    model.eval()
    probabilities = []
    with torch.inference_mode():
        for packets, lengths, _ in query_loader(rows, batch_size):
            logits = model(packets.to(device), lengths.to(device))
            probabilities.extend(logits.softmax(dim=-1)[:, 1].cpu().tolist())
    expected = [query.label for query in rows]
    predicted = np.asarray(probabilities) >= 0.5
    precision, recall, f1, _ = precision_recall_fscore_support(
        expected, predicted, average="binary", zero_division=0
    )
    tn, fp, fn, tp = confusion_matrix(expected, predicted, labels=[0, 1]).ravel()
    capture_totals = Counter((query.label, query.capture) for query in rows)
    capture_alarms = Counter((query.label, query.capture)
                             for query, flagged in zip(rows, predicted) if flagged)
    return {
        "accuracy": float(accuracy_score(expected, predicted)),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),
        "roc_auc": float(roc_auc_score(expected, probabilities)),
        "false_positive_rate": float(fp / (tn + fp)),
        "confusion": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "captures": [
            {"capture": capture, "label": label, "queries": total, "alarms": capture_alarms[label, capture]}
            for (label, capture), total in sorted(capture_totals.items())
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data-path", required=True, type=Path, help="directory with benign/ and tunneling/ PCAPs")
    parser.add_argument("--output", type=Path, default=DEFAULT_MODEL_PATH)
    parser.add_argument("--samples-per-class", type=int, help="limit examples per label across captures")
    parser.add_argument("--epochs", type=int, default=30)
    parser.add_argument("--batch-size", type=int, default=128)
    parser.add_argument("--learning-rate", type=float, default=1e-4)
    parser.add_argument("--width", type=int, default=PAPER_WIDTH)
    parser.add_argument("--state-size", type=int, default=PAPER_STATE_SIZE)
    parser.add_argument("--expand", type=int, default=PAPER_EXPAND)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--device", default="auto", help="PyTorch device, or auto")
    args = parser.parse_args()
    dimensions = (args.epochs, args.batch_size, args.width, args.state_size, args.expand)
    if min(dimensions) < 1 or args.learning_rate <= 0 or (
        args.samples_per_class is not None and args.samples_per_class < 1
    ):
        parser.error("model dimensions, training sizes and learning rate must be positive")

    torch.manual_seed(args.seed)
    selected_device = "cuda" if torch.cuda.is_available() else "cpu"
    device = torch.device(selected_device if args.device == "auto" else args.device)
    examples, captures = load_queries(args.data_path, args.samples_per_class, args.seed)
    train, test = split_queries(examples, args.seed)
    print(f"Training on {len(train):,} queries, holding out {len(test):,} on {device}", flush=True)
    loader = query_loader(train, args.batch_size, torch.Generator().manual_seed(args.seed))
    model_config = {"width": args.width, "state_size": args.state_size, "expand": args.expand}
    model = MambaClassifier(**model_config).to(device)
    optimizer = torch.optim.AdamW(model.parameters(), lr=args.learning_rate)
    criterion = nn.CrossEntropyLoss()
    for epoch in range(args.epochs):
        model.train()
        total_loss = 0.0
        for packets, lengths, labels in loader:
            optimizer.zero_grad(set_to_none=True)
            logits = model(packets.to(device), lengths.to(device))
            loss = criterion(logits, labels.to(device))
            batch_loss = loss.item()
            if not math.isfinite(batch_loss):
                raise RuntimeError(f"Non-finite training loss at epoch {epoch + 1}; check the unconstrained transition")
            loss.backward()
            optimizer.step()
            total_loss += batch_loss * len(labels)
        print(f"epoch {epoch + 1:02}/{args.epochs}: loss={total_loss / len(train):.6f}", flush=True)

    metrics = evaluate(model, test, args.batch_size, device)
    training = {
        "source_captures": captures,
        "training_counts": dict(Counter(query.label for query in train)),
        "test_counts": dict(Counter(query.label for query in test)),
        "train_queries": len(train),
        "test_queries": len(test),
        "split": "70/30 by normalized query name",
        "samples_per_class": args.samples_per_class,
        "seed": args.seed,
        "epochs": args.epochs,
        "batch_size": args.batch_size,
        "learning_rate": args.learning_rate,
        "optimizer": "AdamW",
        "device": str(device),
    }
    save_bundle(args.output, model, model_config, training, metrics)
    print(json.dumps(metrics, indent=2))
    print(f"Model exported to {args.output}")


if __name__ == "__main__":
    main()
