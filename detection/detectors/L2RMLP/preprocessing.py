from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder, MinMaxScaler, OrdinalEncoder


@dataclass
class TabularPreprocessor:
    """Apply Algorithm 1 independently per column, then MinMax normalization.

    LabelEncoder sorts unique labels, making the paper's unspecified set order
    deterministic. Unknown-category encoding is a deployment extension; use
    handle_unknown="error" for LabelEncoder's original behavior.
    """

    feature_names: list[str]
    categorical_columns: list[str] = field(default_factory=list)
    numeric_columns: list[str] = field(default_factory=list)
    numeric_medians: dict[str, float] = field(default_factory=dict)
    encoder: OrdinalEncoder | None = None  # Compatibility with existing bundles.
    scaler: MinMaxScaler | None = None
    label_encoders: dict[str, LabelEncoder] = field(default_factory=dict)
    handle_unknown: str = "error"

    def fit(self, frame: pd.DataFrame) -> "TabularPreprocessor":
        if self.handle_unknown not in {"error", "use_encoded_value"}:
            raise ValueError("handle_unknown must be error or use_encoded_value")
        self._require_columns(frame)
        selected = frame.loc[:, self.feature_names].copy()
        if selected.isna().any().any():
            raise ValueError("remove null training rows before fitting the preprocessor")
        self.categorical_columns = [
            column
            for column in self.feature_names
            if not pd.api.types.is_numeric_dtype(selected[column])
            or pd.api.types.is_bool_dtype(selected[column])
        ]
        self.numeric_columns = [
            column for column in self.feature_names if column not in self.categorical_columns
        ]

        self.encoder = None
        self.label_encoders = {
            column: LabelEncoder().fit(selected[column].astype(str))
            for column in self.categorical_columns
        }
        self.numeric_medians = {}

        for column in self.numeric_columns:
            numeric = pd.to_numeric(selected[column], errors="coerce")
            median = numeric.median()
            self.numeric_medians[column] = float(median) if not pd.isna(median) else 0.0

        encoded = self._encode(selected)
        self.scaler = MinMaxScaler()
        self.scaler.fit(encoded)
        return self

    def transform(self, frame: pd.DataFrame) -> np.ndarray:
        if self.scaler is None:
            raise RuntimeError("preprocessor has not been fitted")
        self._require_columns(frame)
        if (
            self.__dict__.get("handle_unknown", "use_encoded_value") == "error"
            and frame[self.feature_names].isna().any().any()
        ):
            raise ValueError("null inference values are not defined by Algorithm 1")
        encoded = self._encode(frame.loc[:, self.feature_names].copy())
        return self.scaler.transform(encoded).astype(np.float32)

    def fit_transform(self, frame: pd.DataFrame) -> np.ndarray:
        return self.fit(frame).transform(frame)

    def _encode(self, frame: pd.DataFrame) -> np.ndarray:
        output = pd.DataFrame(index=frame.index)
        if self.categorical_columns:
            encoders = getattr(self, "label_encoders", {})
            if encoders:
                for column in self.categorical_columns:
                    encoder = encoders[column]
                    values = frame[column].astype("string").fillna("<missing>").astype(str)
                    if self.handle_unknown == "error":
                        output[column] = encoder.transform(values)
                    else:
                        known = values.isin(encoder.classes_).to_numpy()
                        codes = np.full(len(values), -1.0)
                        codes[known] = encoder.transform(values.iloc[known])
                        output[column] = codes
            elif self.encoder is not None:
                # Old pickles contain an OrdinalEncoder and no label_encoders.
                values = frame[self.categorical_columns].astype(str).fillna("<missing>")
                transformed = self.encoder.transform(values)
                for index, column in enumerate(self.categorical_columns):
                    output[column] = transformed[:, index]
            else:
                raise RuntimeError("categorical encoder has not been fitted")

        for column in self.numeric_columns:
            values = pd.to_numeric(frame[column], errors="coerce")
            # Old pickles have no handle_unknown instance attribute. Preserve
            # their historical imputation behavior when loading them.
            if self.__dict__.get("handle_unknown", "use_encoded_value") == "error":
                if not np.isfinite(values.to_numpy(dtype=float)).all():
                    raise ValueError(f"invalid numeric values for feature {column!r}")
                output[column] = values.astype(float)
                continue
            output[column] = values.fillna(self.numeric_medians[column]).astype(float)

        return output.loc[:, self.feature_names].to_numpy(dtype=np.float64)

    def _require_columns(self, frame: pd.DataFrame) -> None:
        missing = [column for column in self.feature_names if column not in frame.columns]
        if missing:
            raise ValueError(f"missing required features: {', '.join(missing)}")

