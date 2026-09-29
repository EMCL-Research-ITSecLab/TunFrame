from __future__ import annotations

from dataclasses import dataclass, field

import numpy as np
import pandas as pd
from sklearn.preprocessing import MinMaxScaler, OrdinalEncoder


@dataclass
class TabularPreprocessor:
    """Label-encode categorical features and MinMax-normalize all features."""

    feature_names: list[str]
    categorical_columns: list[str] = field(default_factory=list)
    numeric_columns: list[str] = field(default_factory=list)
    numeric_medians: dict[str, float] = field(default_factory=dict)
    encoder: OrdinalEncoder | None = None
    scaler: MinMaxScaler | None = None

    def fit(self, frame: pd.DataFrame) -> "TabularPreprocessor":
        self._require_columns(frame)
        selected = frame.loc[:, self.feature_names].copy()
        self.categorical_columns = [
            column
            for column in self.feature_names
            if not pd.api.types.is_numeric_dtype(selected[column])
            or pd.api.types.is_bool_dtype(selected[column])
        ]
        self.numeric_columns = [
            column for column in self.feature_names if column not in self.categorical_columns
        ]

        if self.categorical_columns:
            self.encoder = OrdinalEncoder(
                handle_unknown="use_encoded_value",
                unknown_value=-1,
                dtype=np.float64,
            )
            self.encoder.fit(
                selected[self.categorical_columns].astype(str).fillna("<missing>")
            )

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
        encoded = self._encode(frame.loc[:, self.feature_names].copy())
        return self.scaler.transform(encoded).astype(np.float32)

    def fit_transform(self, frame: pd.DataFrame) -> np.ndarray:
        return self.fit(frame).transform(frame)

    def _encode(self, frame: pd.DataFrame) -> np.ndarray:
        output = pd.DataFrame(index=frame.index)
        if self.categorical_columns:
            if self.encoder is None:
                raise RuntimeError("categorical encoder has not been fitted")
            values = frame[self.categorical_columns].astype(str).fillna("<missing>")
            transformed = self.encoder.transform(values)
            for index, column in enumerate(self.categorical_columns):
                output[column] = transformed[:, index]

        for column in self.numeric_columns:
            values = pd.to_numeric(frame[column], errors="coerce")
            output[column] = values.fillna(self.numeric_medians[column]).astype(float)

        return output.loc[:, self.feature_names].to_numpy(dtype=np.float64)

    def _require_columns(self, frame: pd.DataFrame) -> None:
        missing = [column for column in self.feature_names if column not in frame.columns]
        if missing:
            raise ValueError(f"missing required features: {', '.join(missing)}")

