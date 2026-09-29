from __future__ import annotations

import argparse
import json
import random
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import torch
import yaml
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_selection import RFE
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from detection.detectors.L2RMLP.artifact import save_bundle
from detection.detectors.L2RMLP.config import DEFAULT_MODEL_PATH
from detection.detectors.L2RMLP.model import L2RMLP
from detection.detectors.L2RMLP.preprocessing import TabularPreprocessor


PAPER_DOI = "10.1016/j.dsm.2024.10.005"
DEFAULT_CONFIG: dict[str, Any] = {
    "output_path": str(DEFAULT_MODEL_PATH),
    "service_column": "service",
    "attack_label_column": "label",
    "output_labels": ["ftp", "smtp", "http", "ssh"],
    "n_features": 10,
    "test_size": 0.2,
    "random_seed": 42,
    "rfe_estimators": 100,
    "epochs": 100,
    "batch_size": 256,
    "learning_rate": 0.01,
    "l2_lambda": 0.0001,
    "optimizer": "sgd",
    "threshold": 0.5,
    "max_rows": None,
    "device": "auto",
}


def normalize_column_names(frame: pd.DataFrame) -> pd.DataFrame:
    renamed = {
        column: str(column).strip().lower().replace(" ", "_")
        for column in frame.columns
    }
    return frame.rename(columns=renamed)


def _feature_schema(directory: Path) -> list[str] | None:
    candidates = sorted(directory.glob("*features*.csv"))
    if not candidates:
        return None
    schema = pd.read_csv(candidates[0])
    if schema.empty:
        return None
    preferred = next(
        (
            column
            for column in schema.columns
            if str(column).strip().lower() in {"name", "feature", "features"}
        ),
        schema.columns[0],
    )
    names = [str(value).strip() for value in schema[preferred].dropna()]
    return names or None


def _choose_csv_files(directory: Path) -> list[Path]:
    csv_files = sorted(directory.glob("*.csv"))
    usable = [
        path
        for path in csv_files
        if not any(
            token in path.name.lower()
            for token in ("features", "list_events", "_gt")
        )
    ]
    partitions = [
        path
        for path in usable
        if "training-set" in path.name.lower()
        or "testing-set" in path.name.lower()
    ]
    if partitions:
        return partitions
    numbered = [
        path
        for path in usable
        if path.stem.lower() in {f"unsw-nb15_{index}" for index in range(1, 5)}
    ]
    return numbered or usable


def load_dataset(
    data_path: str | Path,
    max_rows: int | None = None,
) -> tuple[pd.DataFrame, list[str]]:
    source = Path(data_path).expanduser().resolve()
    if not source.exists():
        raise FileNotFoundError(f"training data path does not exist: {source}")

    if source.is_file():
        files = [source]
        schema = _feature_schema(source.parent)
    else:
        files = _choose_csv_files(source)
        schema = _feature_schema(source)
    if not files:
        raise FileNotFoundError(f"no training CSV files found under {source}")

    frames: list[pd.DataFrame] = []
    rows_remaining = max_rows
    for path in files:
        limit = rows_remaining if rows_remaining is not None else None
        raw_numbered_file = path.stem.lower() in {
            f"unsw-nb15_{index}" for index in range(1, 5)
        }
        if raw_numbered_file:
            if not schema:
                raise ValueError(
                    f"{path.name} has no header; place UNSW-NB15_features.csv beside it"
                )
            frame = pd.read_csv(
                path,
                header=None,
                names=schema,
                nrows=limit,
                low_memory=False,
            )
        else:
            frame = pd.read_csv(path, nrows=limit, low_memory=False)
        frames.append(frame)
        if rows_remaining is not None:
            rows_remaining -= len(frame)
            if rows_remaining <= 0:
                break

    combined = pd.concat(frames, ignore_index=True)
    return normalize_column_names(combined), [str(path) for path in files]


def clean_dataset(frame: pd.DataFrame) -> pd.DataFrame:
    """Apply the paper's invalid/null/duplicate row removal."""
    cleaned = frame.replace([np.inf, -np.inf], np.nan)
    cleaned = cleaned.dropna(axis=0, how="any")
    cleaned = cleaned.drop_duplicates().reset_index(drop=True)
    return cleaned


def _attack_mask(values: pd.Series) -> pd.Series:
    numeric = pd.to_numeric(values, errors="coerce")
    text = values.astype(str).str.strip().str.lower()
    positives = {
        "attack",
        "attacked",
        "malicious",
        "tunnel",
        "tunneled",
        "true",
    }
    return numeric.eq(1) | text.isin(positives)


def _normalized_service(values: pd.Series) -> pd.Series:
    normalized = values.astype(str).str.strip().str.lower()
    return normalized.replace(
        {"ftp-data": "ftp", "ftp_data": "ftp", "https": "http"}
    )


def build_multilabel_targets(
    frame: pd.DataFrame,
    service_column: str,
    attack_label_column: str,
    output_labels: list[str],
) -> tuple[pd.DataFrame, np.ndarray]:
    if service_column not in frame.columns:
        raise ValueError(f"service label column not found: {service_column}")
    if attack_label_column not in frame.columns:
        raise ValueError(f"attack label column not found: {attack_label_column}")

    services = _normalized_service(frame[service_column])
    attacks = _attack_mask(frame[attack_label_column])
    labels = [label.strip().lower() for label in output_labels]

    # The output neurons describe tunneled services. Benign rows become
    # all-zero targets; attack rows outside the four paper labels are excluded.
    keep = ~attacks | services.isin(labels)
    curated = frame.loc[keep].reset_index(drop=True)
    curated_services = services.loc[keep].reset_index(drop=True)
    curated_attacks = attacks.loc[keep].reset_index(drop=True)

    targets = np.zeros((len(curated), len(labels)), dtype=np.float32)
    for index, label in enumerate(labels):
        targets[:, index] = (
            curated_attacks & curated_services.eq(label)
        ).astype(np.float32)
    if not targets.any():
        raise ValueError("curated dataset contains no positive output labels")
    return curated, targets


def candidate_feature_columns(
    frame: pd.DataFrame,
    service_column: str,
    attack_label_column: str,
) -> list[str]:
    excluded = {
        service_column,
        attack_label_column,
        "attack_cat",
        "id",
        "srcip",
        "dstip",
        "sport",
        "dsport",
        "stime",
        "ltime",
    }
    candidates = [
        column
        for column in frame.columns
        if column not in excluded and frame[column].nunique(dropna=False) > 1
    ]
    if not candidates:
        raise ValueError("no usable training features remain after excluding labels")
    return candidates


def select_features(
    train_frame: pd.DataFrame,
    train_targets: np.ndarray,
    candidates: list[str],
    n_features: int,
    random_seed: int,
    estimators: int,
) -> list[str]:
    if len(candidates) < n_features:
        raise ValueError(
            f"requested {n_features} features but dataset only provides {len(candidates)}"
        )
    selection_preprocessor = TabularPreprocessor(candidates)
    encoded = selection_preprocessor.fit_transform(train_frame[candidates])
    estimator = RandomForestClassifier(
        n_estimators=estimators,
        random_state=random_seed,
        n_jobs=-1,
    )
    selector = RFE(
        estimator=estimator,
        n_features_to_select=n_features,
        step=1,
    )
    selector.fit(encoded, train_targets)
    return [
        feature
        for feature, selected in zip(candidates, selector.support_)
        if selected
    ]


def _stratification_keys(targets: np.ndarray) -> np.ndarray | None:
    keys = np.where(targets.sum(axis=1) == 0, -1, targets.argmax(axis=1))
    _, counts = np.unique(keys, return_counts=True)
    return keys if len(counts) > 1 and counts.min() >= 2 else None


def set_random_seeds(seed: int) -> None:
    random.seed(seed)
    np.random.seed(seed)
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)


def _device(requested: str) -> torch.device:
    if requested == "auto":
        return torch.device("cuda" if torch.cuda.is_available() else "cpu")
    return torch.device(requested)


def train_network(
    x_train: np.ndarray,
    y_train: np.ndarray,
    config: dict[str, Any],
) -> L2RMLP:
    device = _device(str(config["device"]))
    model = L2RMLP(
        input_dim=x_train.shape[1],
        output_dim=y_train.shape[1],
    ).to(device)
    criterion = nn.BCEWithLogitsLoss()
    optimizer_name = str(config["optimizer"]).lower()
    optimizer_class = (
        torch.optim.Adam if optimizer_name == "adam" else torch.optim.SGD
    )
    optimizer = optimizer_class(
        model.parameters(),
        lr=float(config["learning_rate"]),
    )
    dataset = TensorDataset(
        torch.from_numpy(x_train),
        torch.from_numpy(y_train),
    )
    generator = torch.Generator().manual_seed(int(config["random_seed"]))
    loader = DataLoader(
        dataset,
        batch_size=int(config["batch_size"]),
        shuffle=True,
        generator=generator,
    )

    model.train()
    for epoch in range(int(config["epochs"])):
        total_loss = 0.0
        for features, labels in loader:
            features = features.to(device)
            labels = labels.to(device)
            optimizer.zero_grad(set_to_none=True)
            data_loss = criterion(model(features), labels)
            loss = (
                data_loss
                + float(config["l2_lambda"]) * model.hidden_weight_l2()
            )
            loss.backward()
            optimizer.step()
            total_loss += loss.item() * len(features)
        average_loss = total_loss / len(dataset)
        print(
            f"epoch {epoch + 1:03d}/{config['epochs']}: "
            f"loss={average_loss:.6f}"
        )

    model.to("cpu")
    model.eval()
    return model


def evaluate_model(
    model: L2RMLP,
    features: np.ndarray,
    targets: np.ndarray,
    threshold: float,
) -> dict[str, float]:
    with torch.no_grad():
        probabilities = model.predict_proba(
            torch.from_numpy(features)
        ).numpy()
    predictions = (probabilities >= threshold).astype(np.float32)
    metrics = {
        "subset_accuracy": float(accuracy_score(targets, predictions)),
        "precision_micro": float(
            precision_score(
                targets,
                predictions,
                average="micro",
                zero_division=0,
            )
        ),
        "recall_micro": float(
            recall_score(
                targets,
                predictions,
                average="micro",
                zero_division=0,
            )
        ),
        "f1_micro": float(
            f1_score(
                targets,
                predictions,
                average="micro",
                zero_division=0,
            )
        ),
    }
    try:
        metrics["auc_macro"] = float(
            roc_auc_score(targets, probabilities, average="macro")
        )
    except ValueError:
        metrics["auc_macro"] = float("nan")
    return metrics


def train_from_dataframe(
    frame: pd.DataFrame,
    config: dict[str, Any],
    source_files: list[str] | None = None,
) -> tuple[Path, dict[str, float], list[str]]:
    resolved = {**DEFAULT_CONFIG, **config}
    set_random_seeds(int(resolved["random_seed"]))
    frame = clean_dataset(normalize_column_names(frame))
    service_column = str(resolved["service_column"]).lower()
    attack_label_column = str(resolved["attack_label_column"]).lower()
    output_labels = [
        str(label).lower() for label in resolved["output_labels"]
    ]
    frame, targets = build_multilabel_targets(
        frame,
        service_column,
        attack_label_column,
        output_labels,
    )

    row_indices = np.arange(len(frame))
    train_indices, test_indices = train_test_split(
        row_indices,
        test_size=float(resolved["test_size"]),
        random_state=int(resolved["random_seed"]),
        stratify=_stratification_keys(targets),
    )
    train_frame = frame.iloc[train_indices].reset_index(drop=True)
    test_frame = frame.iloc[test_indices].reset_index(drop=True)
    y_train = targets[train_indices]
    y_test = targets[test_indices]

    candidates = candidate_feature_columns(
        frame,
        service_column,
        attack_label_column,
    )
    selected = select_features(
        train_frame,
        y_train,
        candidates,
        int(resolved["n_features"]),
        int(resolved["random_seed"]),
        int(resolved["rfe_estimators"]),
    )
    preprocessor = TabularPreprocessor(selected)
    x_train = preprocessor.fit_transform(train_frame[selected])
    x_test = preprocessor.transform(test_frame[selected])
    model = train_network(x_train, y_train, resolved)
    metrics = evaluate_model(
        model,
        x_test,
        y_test,
        float(resolved["threshold"]),
    )

    serializable_config = {
        key: value
        for key, value in resolved.items()
        if key != "data_path"
    }
    destination = save_bundle(
        resolved["output_path"],
        model,
        preprocessor,
        selected,
        output_labels,
        float(resolved["threshold"]),
        serializable_config,
        metrics,
        metadata={
            "paper_doi": PAPER_DOI,
            "source_files": source_files or [],
            "cleaned_rows": len(frame),
            "training_rows": len(train_frame),
            "test_rows": len(test_frame),
            "torch_version": torch.__version__,
        },
    )
    return destination, metrics, selected


def _load_yaml(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    with Path(path).expanduser().open() as handle:
        content = yaml.safe_load(handle) or {}
    if not isinstance(content, dict):
        raise ValueError("training configuration must be a YAML mapping")
    return content.get("training", content)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Train and export the PyTorch L2R-MLP detector"
    )
    parser.add_argument(
        "--config",
        help="optional YAML training configuration",
    )
    parser.add_argument(
        "--data-path",
        help="CSV file or directory containing training CSV files",
    )
    parser.add_argument(
        "--output",
        dest="output_path",
        help="output .pkl model bundle",
    )
    parser.add_argument("--service-column")
    parser.add_argument("--attack-label-column")
    parser.add_argument(
        "--output-labels",
        help="comma-separated output labels",
    )
    parser.add_argument("--n-features", type=int)
    parser.add_argument("--test-size", type=float)
    parser.add_argument("--random-seed", type=int)
    parser.add_argument("--rfe-estimators", type=int)
    parser.add_argument("--epochs", type=int)
    parser.add_argument("--batch-size", type=int)
    parser.add_argument("--learning-rate", type=float)
    parser.add_argument("--l2-lambda", type=float)
    parser.add_argument(
        "--optimizer",
        choices=("sgd", "adam"),
    )
    parser.add_argument("--threshold", type=float)
    parser.add_argument("--max-rows", type=int)
    parser.add_argument(
        "--device",
        help="auto, cpu, cuda, or another PyTorch device",
    )
    return parser.parse_args()


def resolved_config(args: argparse.Namespace) -> dict[str, Any]:
    config = {**DEFAULT_CONFIG, **_load_yaml(args.config)}
    for key, value in vars(args).items():
        if key != "config" and value is not None:
            config[key] = value
    if isinstance(config.get("output_labels"), str):
        config["output_labels"] = [
            value.strip()
            for value in config["output_labels"].split(",")
            if value.strip()
        ]
    if not config.get("data_path"):
        raise ValueError(
            "data_path is required via --data-path or the YAML configuration"
        )
    if not str(config["output_path"]).lower().endswith(".pkl"):
        raise ValueError("output_path must end in .pkl")
    return config


def main() -> None:
    config = resolved_config(parse_args())
    frame, source_files = load_dataset(
        config["data_path"],
        config.get("max_rows"),
    )
    destination, metrics, selected = train_from_dataframe(
        frame,
        config,
        source_files,
    )
    print(f"selected features: {', '.join(selected)}")
    print(json.dumps(metrics, indent=2, allow_nan=True))
    print(f"model exported to: {destination}")


if __name__ == "__main__":
    main()

