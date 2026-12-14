import logging
import os
from pathlib import Path

import torch

from detection.detector_base.detector_base import Detector
from detection.detector_base.feature_extraction import get_registered_domain, is_response, json_safe_get
from detection.detectors.MambaDNS.artifact import DEFAULT_MODEL_PATH, load_bundle
from detection.detectors.MambaDNS.packets import decode_collector_payload, encode_query


logger = logging.getLogger("dns_detector")


class MambaDNSDetector(Detector):
    """Score captured DNS query bytes and alarm on the registered domain."""

    def __init__(self):
        super().__init__()
        self.model = None
        self.warned_missing_payload = False
        path = Path(os.environ.get("MAMBA_DNS_MODEL_PATH", DEFAULT_MODEL_PATH)).expanduser()
        if not path.is_file():
            logger.warning("MambaDNS model bundle missing at %s", path)
            return
        self.model, bundle = load_bundle(path)
        self.threshold = float(bundle["threshold"])

    def detect(self, logline: dict) -> None:
        if self.model is None or is_response(logline):
            return
        if json_safe_get(logline, "network.protocol", "UDP") != "UDP":
            return
        domain = get_registered_domain(logline)
        if not domain or domain in self.alarms:
            return

        payload = decode_collector_payload(json_safe_get(logline, "extracted.dns_payload"))
        if payload is None:
            if not self.warned_missing_payload:
                logger.warning("MambaDNS requires DNS-collector extract.add-payload in the query logs")
                self.warned_missing_payload = True
            return
        encoded = encode_query(payload)
        if encoded is None:
            return
        packet, length = encoded
        with torch.inference_mode():
            logits = self.model(torch.tensor([list(packet)]), torch.tensor([length]))
            probability = logits.softmax(dim=-1)[0, 1].item()
        if probability >= self.threshold:
            self.alarms.add(domain)
