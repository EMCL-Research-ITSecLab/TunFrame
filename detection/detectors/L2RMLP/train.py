from __future__ import annotations

import argparse
import json
import random
import re
import warnings
from pathlib import Path
from typing import Any

import numpy as np
import pandas as pd
import torch
import yaml
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_selection import RFE
from sklearn.metrics import (
    accuracy_score,
    hamming_loss,
    precision_recall_fscore_support,
    roc_auc_score,
)
from sklearn.model_selection import train_test_split
from torch import nn
from torch.utils.data import DataLoader, TensorDataset

from detection.detectors.L2RMLP.artifact import save_bundle
from detection.detectors.L2RMLP.config import DEFAULT_MODEL_PATH
from detection.detectors.L2RMLP.model import L2RMLP
from detection.detectors.L2RMLP.preprocessing import TabularPreprocessor


PAPER_DOI = "10.1016/j.dsm.2024.10.005"
DEFAULT_CONFIG: dict[str, Any] = {
    "data_path": None,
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
    "positive_weight": "none",
    "threshold": 0.5,
    "max_rows": None,
    "device": "auto",
}


RAW_UNSW_STEMS = {
    f"unsw{separator}nb15_{index}"
    for separator in ("-", "_")
    for index in range(1, 5)
}


COLUMN_ALIASES = {
    "smeansz": "smean",
    "dmeansz": "dmean",
    "res_bdy_len": "response_body_len",
    "sintpkt": "sinpkt",
    "dintpkt": "dinpkt",
}


def normalize_column_names(frame: pd.DataFrame) -> pd.DataFrame:
    renamed = {}
    for column in frame.columns:
        normalized = re.sub(
            r"[^a-z0-9]+",
            "_",
            str(column).strip().lower(),
        ).strip("_")
        renamed[column] = COLUMN_ALIASES.get(normalized, normalized)
    normalized_frame = frame.rename(columns=renamed)
    if normalized_frame.columns.duplicated().any():
        duplicates = normalized_frame.columns[
            normalized_frame.columns.duplicated()
        ].unique()
        raise ValueError(
            "column normalization produced duplicates: " + ", ".join(duplicates)
        )
    return normalized_frame


def _feature_schema(directory: Path) -> list[str] | None:
    candidates = sorted(directory.glob("*features*.csv"))
    if not candidates:
        return None
    schema = pd.read_csv(candidates[0], encoding="cp1252")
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
        if path.stem.lower() in RAW_UNSW_STEMS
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
        schema_directory = source.parent
    else:
        files = _choose_csv_files(source)
        schema_directory = source
    if not files:
        raise FileNotFoundError(f"no training CSV files found under {source}")

    needs_schema = any(
        path.stem.lower() in RAW_UNSW_STEMS for path in files
    )
    schema = _feature_schema(schema_directory) if needs_schema else None

    frames: list[pd.DataFrame] = []
    rows_remaining = max_rows
    for path in files:
        limit = rows_remaining if rows_remaining is not None else None
        raw_numbered_file = path.stem.lower() in RAW_UNSW_STEMS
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
    cleaned = frame.replace(r"^\s*$", np.nan, regex=True)
    cleaned = cleaned.replace([np.inf, -np.inf], np.nan)
    cleaned = cleaned.dropna(axis=0, how="any")
    cleaned = cleaned.drop_duplicates().reset_index(drop=True)
    return cleaned


def build_multilabel_targets(
    frame: pd.DataFrame,
    service_column: str,
    attack_label_column: str,
    output_labels: list[str],
) -> tuple[pd.DataFrame, np.ndarray]:
    """Prepare the flow rows and encode their service labels."""
    if service_column not in frame.columns:
        raise ValueError(f"service label column not found: {service_column}")

    if (
        not output_labels
        or "" in output_labels
        or len(set(output_labels)) != len(output_labels)
    ):
        raise ValueError("output_labels must contain distinct non-empty values")

    candidates = candidate_feature_columns(frame, service_column, attack_label_column)
    services = frame[service_column].astype("string").str.strip().str.lower()
    keep = services.isin(output_labels)
    curated = frame.loc[keep, [*candidates, service_column]].copy()
    curated[service_column] = services.loc[keep]
    curated = clean_dataset(curated)
    if curated.empty:
        raise ValueError("dataset curation removed every row")

    curated_services = curated[service_column].to_numpy()
    targets = (curated_services[:, None] == output_labels).astype(np.float32)
    return curated, targets


def candidate_feature_columns(
    frame: pd.DataFrame,
    service_column: str,
    attack_label_column: str,
) -> list[str]:
    # Match the bundled model's input curation before dropping incomplete rows.
    excluded = {
        service_column,
        attack_label_column,
        "label",
        "attack_cat",
        "id",
        "srcip",
        "dstip",
        "sport",
        "dsport",
        "stime",
        "ltime",
        "proto",
        "state",
    }
    candidates = [column for column in frame.columns if column not in excluded]
    if not candidates:
        raise ValueError("no training features remain after excluding labels and flow metadata")
    return candidates


def select_features(
    train_frame: pd.DataFrame,
    train_targets: np.ndarray,
    candidates: list[str],
    n_features: int,
    random_seed: int,
    estimators: int,
) -> list[str]:
    """Refit RF and remove its least important feature until n_features remain.

    This implements Algorithm 2's recursive elimination loop on real training
    data. RF impurity importances are not L2-regularized weights: the paper does
    not define how to combine RF with the L2 loss in its step 4.
    """
    if n_features < 1:
        raise ValueError("n_features must be positive")
    if len(candidates) < n_features:
        raise ValueError(
            f"requested {n_features} features but dataset only provides {len(candidates)}"
        )
    selection_preprocessor = TabularPreprocessor(candidates)
    encoded = selection_preprocessor.fit_transform(train_frame[candidates])
    estimator = RandomForestClassifier(
        n_estimators=estimators,
        random_state=random_seed,
        n_jobs=1,
    )
    selector = RFE(
        estimator=estimator,
        n_features_to_select=n_features,
        step=1,
        importance_getter="feature_importances_",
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


def automatic_positive_weights(targets: np.ndarray) -> np.ndarray:
    positives = targets.sum(axis=0)
    if np.any(positives == 0):
        missing = np.flatnonzero(positives == 0).tolist()
        raise ValueError(
            f"cannot auto-weight outputs with no positive training rows: {missing}"
        )
    negatives = len(targets) - positives
    return (negatives / positives).astype(np.float32)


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
    positive_weights = None
    if str(config["positive_weight"]).lower() == "auto":
        positive_weights = torch.from_numpy(
            automatic_positive_weights(y_train)
        ).to(device)
    criterion = nn.BCEWithLogitsLoss(pos_weight=positive_weights)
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
    output_labels: list[str] | None = None,
) -> dict[str, Any]:
    with torch.no_grad():
        probabilities = model.predict_proba(torch.from_numpy(features)).numpy()
    predictions = (probabilities >= threshold).astype(np.float32)

    metrics: dict[str, Any] = {
        # Strict multilabel accuracy: every output must match for a row.
        "subset_accuracy": float(accuracy_score(targets, predictions)),
        # Element-wise binary accuracy across all output bits.
        "binary_accuracy": float(1.0 - hamming_loss(targets, predictions)),
    }
    for average in ("micro", "macro", "samples"):
        precision, recall, f1, _ = precision_recall_fscore_support(
            targets,
            predictions,
            average=average,
            zero_division=0,
        )
        metrics[f"precision_{average}"] = float(precision)
        metrics[f"recall_{average}"] = float(recall)
        metrics[f"f1_{average}"] = float(f1)

    positive_rows = targets.sum(axis=1) > 0
    if positive_rows.any():
        metrics["service_argmax_accuracy_on_positive_rows"] = float(
            accuracy_score(
                targets[positive_rows].argmax(axis=1),
                probabilities[positive_rows].argmax(axis=1),
            )
        )

    actual_detection = positive_rows.astype(np.int8)
    predicted_detection = predictions.any(axis=1).astype(np.int8)
    detection_scores = probabilities.max(axis=1)
    detection_available = len(np.unique(actual_detection)) > 1
    metrics["detection_metrics_available"] = detection_available
    if detection_available:
        detection_precision, detection_recall, detection_f1, _ = (
            precision_recall_fscore_support(
                actual_detection,
                predicted_detection,
                average="binary",
                zero_division=0,
            )
        )
        metrics.update(
            {
                "detection_accuracy": float(
                    accuracy_score(actual_detection, predicted_detection)
                ),
                "detection_precision": float(detection_precision),
                "detection_recall": float(detection_recall),
                "detection_f1": float(detection_f1),
                "detection_auc": float(
                    roc_auc_score(actual_detection, detection_scores)
                ),
            }
        )

    per_label: dict[str, dict[str, Any]] = {}
    for index in range(targets.shape[1]):
        precision, recall, f1, _ = precision_recall_fscore_support(
            targets[:, index],
            predictions[:, index],
            average="binary",
            zero_division=0,
        )
        actual = targets[:, index].astype(bool)
        predicted = predictions[:, index].astype(bool)
        counts = {
            "tp": int((actual & predicted).sum()),
            "tn": int((~actual & ~predicted).sum()),
            "fp": int((~actual & predicted).sum()),
            "fn": int((actual & ~predicted).sum()),
        }
        label_metrics: dict[str, Any] = {
            "positives": int(targets[:, index].sum()),
            "predicted_positives": int(predictions[:, index].sum()),
            "accuracy": float(accuracy_score(targets[:, index], predictions[:, index])),
            "precision": float(precision),
            "recall": float(recall),
            "f1": float(f1),
            "confusion_counts": counts,
        }
        if len(np.unique(targets[:, index])) > 1:
            label_metrics["auc"] = float(
                roc_auc_score(targets[:, index], probabilities[:, index])
            )
        label_name = (
            output_labels[index]
            if output_labels is not None and index < len(output_labels)
            else str(index)
        )
        per_label[label_name] = label_metrics
    metrics["per_label"] = per_label

    auc_columns = [
        index
        for index in range(targets.shape[1])
        if len(np.unique(targets[:, index])) > 1
    ]
    if auc_columns:
        per_output_auc = [
            roc_auc_score(targets[:, index], probabilities[:, index])
            for index in auc_columns
        ]
        metrics["auc_macro"] = float(np.mean(per_output_auc))
        metrics["auc_output_count"] = len(auc_columns)
    else:
        metrics["auc_macro"] = float("nan")
        metrics["auc_output_count"] = 0
    return metrics


def target_distribution(
    targets: np.ndarray,
    output_labels: list[str],
) -> dict[str, Any]:
    return {
        "rows": int(len(targets)),
        "all_zero_rows": int((targets.sum(axis=1) == 0).sum()),
        "positive_rows": int((targets.sum(axis=1) > 0).sum()),
        "positive_counts": {
            label: int(targets[:, index].sum())
            for index, label in enumerate(output_labels)
        },
    }


def train_from_dataframe(
    frame: pd.DataFrame,
    config: dict[str, Any],
    source_files: list[str] | None = None,
) -> tuple[Path, dict[str, Any], list[str]]:
    resolved = _with_training_defaults(config)
    set_random_seeds(int(resolved["random_seed"]))
    frame = normalize_column_names(frame)
    service_column = str(resolved["service_column"]).lower()
    attack_label_column = str(resolved["attack_label_column"]).lower()
    output_labels = [
        str(label).strip().lower() for label in resolved["output_labels"]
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
    training_distribution = target_distribution(y_train, output_labels)
    test_distribution = target_distribution(y_test, output_labels)
    missing_training_labels = [
        label
        for label, count in training_distribution["positive_counts"].items()
        if count == 0
    ]
    if missing_training_labels:
        raise ValueError(
            "training split has no positive rows for outputs: "
            + ", ".join(missing_training_labels)
            + "; provide more representative data or remove those outputs"
        )
    for label, count in test_distribution["positive_counts"].items():
        if count < 20:
            warnings.warn(
                f"test split has only {count} positive {label!r} rows; "
                "its threshold metrics are not statistically reliable",
                stacklevel=2,
            )
    print("target distribution:")
    print(
        json.dumps(
            {"training": training_distribution, "test": test_distribution},
            indent=2,
        )
    )
    candidates = train_frame.columns.drop(service_column).tolist()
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
        output_labels,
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
            "paper_fidelity": {
                "status": "adapted_not_reproduction",
            },
            "preprocessing": {
                "categorical_encoder": "LabelEncoder per column",
                "handle_unknown": preprocessor.handle_unknown,
                "scaler": "MinMaxScaler",
                "fit_split": "training",
            },
            "feature_selection": {
                "estimator": "RandomForestClassifier",
                "importance_getter": "feature_importances_",
                "l2_regularized": False,
                "step": 1,
                "stopping_rule": "feature_count",
                "candidate_features": candidates,
                "selected_features": selected,
            },
            "training_distribution": training_distribution,
            "test_distribution": test_distribution,
            "torch_version": torch.__version__,
        },
    )
    return destination, metrics, selected


def _load_yaml(path: str | None) -> dict[str, Any]:
    if not path:
        return {}
    with Path(path).expanduser().open() as handle:
        content = yaml.safe_load(handle) or {}
    if isinstance(content, dict):
        content = content.get("training", content)
    if not isinstance(content, dict):
        raise ValueError("training configuration must be a YAML mapping")
    return content


def _with_training_defaults(config: dict[str, Any]) -> dict[str, Any]:
    unknown = config.keys() - DEFAULT_CONFIG.keys()
    if unknown:
        raise ValueError("unknown training settings: " + ", ".join(sorted(unknown)))
    return {**DEFAULT_CONFIG, **config}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Train and export the PyTorch L2R-MLP service classifier"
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
    parser.add_argument(
        "--attack-label-column",
        help="name of the intrusion label column to exclude from training features",
    )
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
    parser.add_argument(
        "--positive-weight",
        choices=("none", "auto"),
        help="optional train-split positive weighting for imbalanced outputs",
    )
    parser.add_argument("--threshold", type=float)
    parser.add_argument("--max-rows", type=int)
    parser.add_argument(
        "--device",
        help="auto, cpu, cuda, or another PyTorch device",
    )
    return parser.parse_args()


def resolved_config(args: argparse.Namespace) -> dict[str, Any]:
    config = _with_training_defaults(_load_yaml(args.config))
    for key, value in vars(args).items():
        if key != "config" and value is not None:
            config[key] = value
    if isinstance(config.get("output_labels"), str):
        config["output_labels"] = [
            value.strip()
            for value in config["output_labels"].split(",")
            if value.strip()
        ]
    if config.get("optimizer") not in {"sgd", "adam"}:
        raise ValueError("optimizer must be one of: sgd, adam")
    if config.get("positive_weight") not in {"none", "auto"}:
        raise ValueError("positive_weight must be one of: none, auto")
    if not 0.0 < float(config["test_size"]) < 1.0:
        raise ValueError("test_size must be between 0 and 1")
    if not 0.0 <= float(config["threshold"]) <= 1.0:
        raise ValueError("threshold must be between 0 and 1")
    if int(config["n_features"]) < 1:
        raise ValueError("n_features must be positive")
    if int(config["epochs"]) < 1 or int(config["batch_size"]) < 1:
        raise ValueError("epochs and batch_size must be positive")
    if float(config["l2_lambda"]) < 0:
        raise ValueError("l2_lambda cannot be negative")
    if not config.get("data_path"):
        raise ValueError(
            "data_path is required via --data-path or the YAML configuration"
        )
    if not str(config["output_path"]).lower().endswith(".pkl"):
        raise ValueError("output_path must end in .pkl")
    return config


def main() -> None:
    config = resolved_config(parse_args())
    print("resolved training configuration:")
    print(json.dumps(config, indent=2))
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

