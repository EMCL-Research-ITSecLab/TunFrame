from __future__ import annotations

import logging

import pandas as pd
import torch

from detection.detector_base.detector_base import Detector
from detection.detector_base.feature_extraction import get_registered_domain
from detection.detectors.L2RMLP.artifact import load_bundle
from detection.detectors.L2RMLP.config import model_path
from detection.detectors.L2RMLP.runtime_features import RuntimeFeatureExtractor


logger = logging.getLogger("dns_detector")


class L2RMLPDetector(Detector):
    """L2-regularized multilabel MLP adapted to TunFrame's streaming API."""

    def __init__(self) -> None:
        super().__init__()
        self.model = None
        self.bundle = None
        self.preprocessor = None
        self.feature_extractor = None
        self.threshold = 0.5
        self.enabled = False
        self._missing_feature_warning_emitted = False

        path = model_path()
        if not path.is_file():
            logger.warning(
                f"[!] L2RMLPDetector disabled: model not found at {path}. "
                "Run detection.detectors.L2RMLP.train first."
            )
            return

        self.model, self.bundle = load_bundle(path)
        self.preprocessor = self.bundle["preprocessor"]
        selected_features = self.bundle["selected_features"]
        self.feature_extractor = RuntimeFeatureExtractor(selected_features)
        self.threshold = float(self.bundle.get("threshold", 0.5))
        self.enabled = True

    def reset(self) -> None:
        super().reset()
        if self.feature_extractor is not None:
            self.feature_extractor.reset()
        self._missing_feature_warning_emitted = False

    def detect(self, logline: dict) -> None:
        if not self.enabled:
            return
        domain = get_registered_domain(logline)
        if not domain or domain in self.alarms:
            return

        raw_features = self.feature_extractor.extract(domain, logline)
        if raw_features is None:
            if not self._missing_feature_warning_emitted:
                logger.warning(
                    "[!] L2RMLPDetector cannot calculate every selected model feature "
                    "from the current DNS log schema; affected records are skipped."
                )
                self._missing_feature_warning_emitted = True
            return

        inputs = self.preprocessor.transform(pd.DataFrame([raw_features]))
        tensor = torch.from_numpy(inputs)
        with torch.no_grad():
            probabilities = self.model.predict_proba(tensor)[0]
        if torch.any(probabilities >= self.threshold).item():
            self.alarms.add(domain)

