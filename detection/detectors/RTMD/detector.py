"""Host-centric RT-MD, projected onto TunFrame's registered-domain alarm keys."""
from datetime import datetime, timezone
from ipaddress import ip_address

from detection.detector_base.detector_base import Detector
from detection.detector_base.feature_extraction import get_fqdn, is_response, registered_domain
from detection.detectors.RTMD import config
from detection.detectors.RTMD.engine import Engine


class RTMD(Detector):
    def __init__(self):
        self.engine = None
        self.watermark = None
        self._allowlist_snapshot = None
        super().__init__()
        self.engine = Engine(config.BINARY, config.ROOT, config.THRESHOLD, config.RESET_MS,
                             config.POPULARITY if config.USE_POPULARITY else None, config.REPLY_TIMEOUT)

    def on_phase_reset(self):
        if self.engine is not None:
            self.engine.request(op='reset')
        self.watermark = None

    def reset(self, clear_allowlist=False, reset_state=True):
        super().reset(clear_allowlist=clear_allowlist, reset_state=reset_state)
        self.host_alerts = {}
        self.counts = dict(queries=0, responses_ignored=0, invalid_events=0, late_queries=0,
                           native_alerts=0, unprojectable_domains=0)
        self._allowlist_snapshot = None

    def detect(self, logline):
        if is_response(logline):
            self.counts['responses_ignored'] += 1
            return
        try:
            name = get_fqdn(logline).rstrip('.')
            client = str(ip_address(logline['network']['query-ip']))
            stamp = datetime.fromisoformat(logline['dnstap']['timestamp-rfc3339ns'].replace('Z', '+00:00'))
            if stamp.tzinfo is None or not name:
                raise ValueError('Missing timezone or query name')
            elapsed = stamp - datetime(1970, 1, 1, tzinfo=timezone.utc)
            timestamp_ms = (elapsed.days * 86400 + elapsed.seconds) * 1000 + elapsed.microseconds // 1000
            if timestamp_ms < 0 or timestamp_ms > 2**63 - 1 - 2 * config.RESET_MS:
                raise ValueError('Timestamp outside native range')
        except (KeyError, TypeError, AttributeError, ValueError, OverflowError):
            self.counts['invalid_events'] += 1
            return
        if self.watermark is not None and timestamp_ms < self.watermark:
            self.counts['late_queries'] += 1
            return
        # Include peacetime allowlist changes in the native Top-K deduction too.
        if self._allowlist_snapshot != self.allowlist:
            self.engine.request(op='allowlist', domains=sorted(self.allowlist))
            self._allowlist_snapshot = set(self.allowlist)
        result = self.engine.request(op='query', name=name, client=client, timestamp_ms=timestamp_ms)
        self.watermark = timestamp_ms
        self.counts['queries'] += 1
        if result.get('invalid'):
            self.counts['invalid_events'] += 1
            return
        alert = result['alert']
        if alert is not None:
            self.counts['native_alerts'] += 1
            self.host_alerts[client] = alert
            for item in alert['top_domains']:
                key = registered_domain(item['domain'])
                if key:
                    if key not in self.allowlist:
                        self.alarms.add(key)
                else:
                    self.counts['unprojectable_domains'] += 1

    def evaluate(self, *args, **kwargs):
        result = super().evaluate(*args, **kwargs)
        result.update(native_decision_unit='client_host', native_host_alerts=self.host_alerts.copy(),
                      rtmd_statistics=self.counts.copy(), threshold_units_per_second=config.THRESHOLD,
                      reset_interval_ms=config.RESET_MS, popularity_allowlist=config.USE_POPULARITY)
        return result

    def close(self):
        if self.engine is not None:
            self.engine.close()
