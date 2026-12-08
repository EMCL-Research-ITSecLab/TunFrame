from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from statistics import mean, pstdev
from typing import Any

from detection.detector_base.feature_extraction import (
    extract_packet_size,
    extract_response_time_ms,
    extract_timestamp_date,
    extract_ttl,
    get_fqdn,
    is_response,
    json_safe_get,
)


@dataclass
class FlowState:
    first_timestamp: float | None = None
    last_timestamp: float | None = None
    query_sizes: list[float] = field(default_factory=list)
    response_sizes: list[float] = field(default_factory=list)
    query_times: list[float] = field(default_factory=list)
    response_times: list[float] = field(default_factory=list)
    latest_latency_seconds: float = 0.0
    latest_dns_ttl: float = 0.0


class RuntimeFeatureExtractor:
    """Build flow-like features from TunFrame's streamed DNS observations."""

    def __init__(self, feature_names: list[str]) -> None:
        self.feature_names = list(feature_names)
        self.states: dict[str, FlowState] = defaultdict(FlowState)

    def reset(self) -> None:
        self.states.clear()

    def extract(self, domain: str, event: dict[str, Any]) -> dict[str, Any] | None:
        state = self.states[domain]
        try:
            timestamp = extract_timestamp_date(event).timestamp()
        except (TypeError, ValueError, KeyError):
            timestamp = state.last_timestamp if state.last_timestamp is not None else 0.0

        if state.first_timestamp is None:
            state.first_timestamp = timestamp
        state.last_timestamp = timestamp

        packet_size = float(extract_packet_size(event) or 0)
        if is_response(event):
            state.response_sizes.append(packet_size)
            state.response_times.append(timestamp)
            state.latest_dns_ttl = float(extract_ttl(event) or 0)
            latency_ms = extract_response_time_ms(event)
            if isinstance(latency_ms, (int, float)) and latency_ms >= 0:
                state.latest_latency_seconds = float(latency_ms) / 1000.0
        else:
            state.query_sizes.append(packet_size)
            state.query_times.append(timestamp)

        result: dict[str, Any] = {}
        for feature in self.feature_names:
            value = self._feature_value(feature, event, state)
            if value is None:
                return None
            result[feature] = value
        return result

    def _feature_value(self, feature: str, event: dict[str, Any], state: FlowState) -> Any:
        direct = json_safe_get(event, feature, None)
        if direct is not None:
            return direct

        key = feature.strip().lower().replace("-", "_")
        duration = max((state.last_timestamp or 0) - (state.first_timestamp or 0), 1e-9)
        spkts = len(state.query_sizes)
        dpkts = len(state.response_sizes)
        sbytes = sum(state.query_sizes)
        dbytes = sum(state.response_sizes)
        total_packets = spkts + dpkts

        aliases: dict[str, Any] = {
            "dur": duration,
            "proto": json_safe_get(event, "network.protocol", "udp"),
            "state": "CON",
            "spkts": spkts,
            "dpkts": dpkts,
            "sbytes": sbytes,
            "dbytes": dbytes,
            "rate": total_packets / duration,
            # UNSW-NB15 load fields are measured in bits per second.
            "sload": (sbytes * 8.0) / duration,
            "dload": (dbytes * 8.0) / duration,
            "sloss": 0.0,
            "dloss": 0.0,
            "sinpkt": self._mean_interval(state.query_times),
            "dinpkt": self._mean_interval(state.response_times),
            "sjit": self._jitter(state.query_times),
            "djit": self._jitter(state.response_times),
            "swin": 0.0,
            "dwin": 0.0,
            "stcpb": 0.0,
            "dtcpb": 0.0,
            "tcprtt": state.latest_latency_seconds,
            "synack": 0.0,
            "ackdat": 0.0,
            "smean": mean(state.query_sizes) if state.query_sizes else 0.0,
            "dmean": mean(state.response_sizes) if state.response_sizes else 0.0,
            # UNSW's dttl is an IP TTL. DNSCollector does not expose it, so this
            # documented runtime approximation uses the DNS answer TTL.
            "dttl": state.latest_dns_ttl,
            "sttl": 0.0,
            "response_body_len": state.response_sizes[-1] if state.response_sizes else 0.0,
            "trans_depth": 0.0,
            "ct_srv_src": total_packets,
            "ct_state_ttl": total_packets,
            "ct_dst_ltm": total_packets,
            "ct_src_dport_ltm": spkts,
            "ct_dst_sport_ltm": dpkts,
            "ct_dst_src_ltm": total_packets,
            "is_ftp_login": 0.0,
            "ct_ftp_cmd": 0.0,
            "ct_flw_http_mthd": 0.0,
            "ct_src_ltm": total_packets,
            "ct_srv_dst": total_packets,
            "is_sm_ips_ports": 0.0,
            "dns_length": float(extract_packet_size(event) or 0),
            "qname_length": len(get_fqdn(event) or ""),
        }
        return aliases.get(key)

    @staticmethod
    def _intervals(values: list[float]) -> list[float]:
        return [right - left for left, right in zip(values, values[1:])]

    @classmethod
    def _mean_interval(cls, values: list[float]) -> float:
        intervals = cls._intervals(values)
        return mean(intervals) if intervals else 0.0

    @classmethod
    def _jitter(cls, values: list[float]) -> float:
        intervals = cls._intervals(values)
        return pstdev(intervals) if len(intervals) > 1 else 0.0

