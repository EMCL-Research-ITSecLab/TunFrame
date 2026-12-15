# Scores the first qname label per registered domain with the char LSTM; alarms at P(Tunneling) >= 0.5.
from detection.detector_base.detector_base import Detector
from detection.detector_base.feature_extraction import (
    get_fqdn,
    get_registered_domain,
    is_response,
)

from . import features
from .config import MODEL_PATH, THRESHOLD
from .model import PaperLSTM


# A Long Short Term Memory Model for Character-based Analysis of DNS Tunneling Detection
class LSTM_6UGBKYKN(Detector):
    def __init__(self, model_path=MODEL_PATH):
        super().__init__()
        try:
            self.model = PaperLSTM.load(model_path)
        except ImportError as exc:  # torch is imported lazily by model.py
            raise RuntimeError(
                "torch is required for the 6UGBKYKN character LSTM; install "
                "the detector requirements:\n"
                "  pip install -r detection/detectors/6UGBKYKN/requirements.txt"
            ) from exc
        self.tunneling_index = features.DATASET_2_CLASSES.index("Tunneling")

    def detect(self, logline: dict):
        domain = get_registered_domain(logline)
        if not domain:
            return
        if domain in self.alarms:
            return
        if is_response(logline):
            return
        qname = get_fqdn(logline)
        if not isinstance(qname, str) or not qname:
            return
        try:
            probs = self.model.probabilities([qname])
        except ValueError:
            return
        if probs[0][self.tunneling_index] >= THRESHOLD:
            self.alarms.add(domain)

    def evaluate(self, tunneling_domains: set[str],
                 all_domains: set[str],
                 total_loglines: int,
                 tunneling_queries: int,
                 global_allowlist: set,
                 tunneling_responses: int = 0,
                 expansion_factor: float = 1.0) -> dict:
        return super().evaluate(
            tunneling_domains, all_domains, total_loglines,
            tunneling_queries, global_allowlist,
            tunneling_responses=tunneling_responses,
            expansion_factor=expansion_factor,
        )
