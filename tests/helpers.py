"""Synthetic collector events and minimal detectors shared by the tests."""
import json

from detection import evaluate as ev
from detection.detector_base.detector_base import Detector
from detection.detector_base.feature_extraction import get_registered_domain

TUNNEL = {'tunnel.com'}


def evt(qname, qr=False, qtype='A', ts='2026-11-24T10:00:00.000000000Z'):
    """A dnstap query (or, with ``qr``, response) event as the DNS collector writes it."""
    return {"dns": {"qname": qname, "qtype": qtype, "flags": {"qr": qr}, "qdcount": 1, "ancount": 0,
                    "length": 50, "qclass": "IN"},
            "network": {"query-ip": "172.16.40.40"}, "dnstap": {"timestamp-rfc3339ns": ts}}


def resp(qname, answers):
    """A response event carrying ``answers`` as its answer records."""
    e = evt(qname, qr=True)
    e["dns"]["resource-records"] = {"an": answers}
    return e


def gen(events):
    """Feed ``events`` like a log reader that never runs dry before the end."""
    yield from events


def write_log(path, events):
    """Write ``events`` as a collector log (one JSON object per line) and return ``path``."""
    path.write_text("".join(json.dumps(e) + "\n" for e in events))
    return path


def wartime(detectors, lines, tunnel=TUNNEL, allowlist=(), **kwargs):
    """Run one wartime window over ``lines`` with a fresh stop event."""
    ev.wartime_stop_event.clear()
    return ev.run_wartime(detectors, lines, set(tunnel), set(allowlist), **kwargs)


class Never(Detector):
    """Never raises an alarm."""

    def detect(self, logline):
        pass


class FlagTunnel(Detector):
    """Raises an alarm on tunnel.com at its first query."""

    def detect(self, logline):
        if get_registered_domain(logline) == 'tunnel.com':
            self.alarms.add('tunnel.com')


class Recorder(Detector):
    """Never alarms; records every query name that reaches detect()."""

    def __init__(self):
        super().__init__()
        self.seen = []

    def detect(self, logline):
        self.seen.append(logline['dns']['qname'])
