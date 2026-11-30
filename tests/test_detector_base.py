"""Detector base class: confusion counts, leakage volumes, allowlist, reset, feature helpers."""
import pytest

import main
from detection.detector_base.detector_base import Detector
from detection.detector_base.feature_extraction import (get_registered_domain, get_txt_content,
                                                        normalize_tunneling_domains)
from detection.detector_base.metrics import false_positive_rate, true_positive_rate
from tests.helpers import Never, evt, resp


def test_true_negatives_exclude_missed_tunnel_domains():
    d = Never()
    d.alarms = set()
    r = d.evaluate({'tunnel.com'}, {'tunnel.com', 'a.com', 'b.com'}, 10, 2, set())
    assert (r['tp'], r['fp'], r['tn'], r['fn']) == (0, 0, 2, 1)


def test_uplink_counts_every_label_below_the_registered_domain():
    d = Never()
    d.process_line(evt('abcdefghij.tunnel.com'), True)
    one = d.lv_up
    d.process_line(evt('seq.abcdefghij.tunnel.com'), True)
    assert (one, d.lv_up - one) == (10, 13)


def test_downlink_counts_answer_record_data():
    d = Never()
    d.process_line(resp('abc.tunnel.com', [{"rdatatype": "A", "rdata": "1.2.3.4"},
                                           {"rdatatype": "AAAA", "rdata": "::1"}]), True)
    a_and_aaaa = d.lv_down
    d.process_line(resp('abc.tunnel.com', []), True)
    d.process_line(resp('abc.tunnel.com', [{"rdatatype": "TXT", "rdata": "hello"}]), True)
    assert (a_and_aaaa, d.lv_down - a_and_aaaa) == (20, 5)


def test_average_process_time_is_over_detect_calls_only():
    d = Never()
    d.allowlist = {'allowed.com'}
    for q in ['a.allowed.com', 'b.allowed.com', 'c.allowed.com', 'x.other.org']:
        d.process_line(evt(q), False)
    r = d.evaluate(set(), {'allowed.com', 'other.org'}, 4, 0, set())
    assert d.detect_calls == 1
    assert r['avg_process_time_ms'] == pytest.approx(d.total_process_time * 1000)


def test_allowlisted_tunnel_traffic_is_accounted_and_not_missed():
    d = Never()
    d.allowlist = {'tunnel.com'}
    d.process_line(evt('abcdef.tunnel.com'), True)
    d.process_line(resp('abcdef.tunnel.com', [{"rdatatype": "A", "rdata": "1.2.3.4"}]), True)
    r = d.evaluate({'tunnel.com'}, {'tunnel.com'}, 2, 1, set(), tunneling_responses=1)
    assert (r['allowlisted_tunnel_queries'], r['allowlisted_tunnel_responses'],
            r['allowlisted_tunnel_up_bytes'], r['allowlisted_tunnel_down_bytes'],
            r['tunneling_missed'], d.detect_calls) == (1, 1, 6, 4, 0, 0)


def test_real_traffic_estimate_uses_the_configured_encoding_factor():
    d = Never()
    d.process_line(evt('abcdefghijklmnop.tunnel.com'), True)  # 16 payload bytes
    r = d.evaluate({'tunnel.com'}, {'tunnel.com'}, 1, 1, set(),
                   expansion_factor=main.config_expansion_factor({'encoding': 'base32map'}))
    assert r['expansion_factor'] == 4.8
    assert r['estimated_real_traffic_up_bytes'] == pytest.approx(16 / 4.8)


class FlagEverything(Detector):
    def __init__(self):
        super().__init__()
        self.calls = 0

    def detect(self, logline):
        self.calls += 1
        self.alarms.add(get_registered_domain(logline))


def test_alarmed_domains_skip_detect_until_reset():
    d = FlagEverything()
    for q in ['a.tunnel.com', 'b.tunnel.com', 'x.example.org', 'c.tunnel.com']:
        d.process_line(evt(q), q.endswith('tunnel.com'))
    assert (d.calls, d.alarmed_lines_skipped, d.detect_calls, d.processed_lines, d.tunneling_missed) == (2, 2, 2, 4, 0)
    d.reset()
    d.process_line(evt('d.tunnel.com'), True)
    assert (d.calls, d.alarmed_lines_skipped) == (3, 0)


def test_reset_keeps_allowlist_and_clears_window_state():
    d = Never()
    d.allowlist = {'keep.com'}
    d.alarms = {'x.com'}
    d.lv_up = 5
    d.reset()
    assert d.allowlist == {'keep.com'}
    assert not d.alarms
    assert d.lv_up == 0


def test_txt_content_reads_the_collector_schema():
    line = resp('a.tunnel.com', [{"rdatatype": "TXT", "rdata": "ND"}, {"rdatatype": "A", "rdata": "1.2.3.4"}])
    assert get_txt_content(line) == ["ND"]


def test_ground_truth_is_normalized_to_registered_domains():
    assert normalize_tunneling_domains(['Example.COM.', 'example.com']) == ['example.com']
    with pytest.raises(ValueError):
        normalize_tunneling_domains(['tunnel.example.com'])


def test_rates_guard_a_zero_denominator():
    assert true_positive_rate(0, 0) == 0
    assert false_positive_rate(0, 4) == 0.0
    assert true_positive_rate(1, 1) == 0.5
