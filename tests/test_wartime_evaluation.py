"""Peacetime and wartime evaluation (detection/evaluate.py): counts, stop reasons, name handling."""
import os
import subprocess
import sys

import pytest

import main
from detection import evaluate as ev
from detection import report_charts
from detection.detector_base.detector_base import Detector
from detection.reporting import summarize_detectors
from tests.helpers import FlagTunnel, Never, Recorder, evt, gen, resp, wartime


def test_tunnel_counts_are_queries_and_responses():
    lines = [evt('aa.tunnel.com'), resp('aa.tunnel.com', [{"rdatatype": "A", "rdata": "1.2.3.4"}]),
             evt('bb.tunnel.com'), resp('bb.tunnel.com', []), evt('x.org')]
    out = wartime([Never()], gen(lines))
    counts, r = out[5], out[0][0]
    assert (counts['tunnel_queries'], counts['tunnel_responses']) == (2, 2)
    assert (r['tunneling_missed'], r['tunneling_missed_responses']) == (2, 2)


def test_no_carry_over_between_configurations():
    dets = [FlagTunnel()]
    wartime(dets, gen([evt('x%d.tunnel.com' % i) for i in range(5)] + [evt('a.com')]))
    for d in dets:
        d.reset()  # what main.py does at every configuration boundary
    out = wartime(dets, gen([evt('benign%d.org' % i) for i in range(3)] + [evt('y%d.tunnel.com' % i) for i in range(5)]))
    r = out[0][0]
    assert (out[1], r['processed_lines'], r['tp'], r['fp']) == (4, 4, 1, 0)


def test_run_peacetime_sets_peacetime_done():
    ev.run_peacetime([Never()], gen([evt('p.net')]), {'tunnel.com'})
    assert ev.peacetime_done.is_set()


def test_wartime_domain_universe_excludes_peacetime_domains():
    det = [Never()]
    ev.run_peacetime(det, gen([evt('peace%d.net' % i) for i in range(20)]), {'tunnel.com'})
    ev.generate_allowlists(det, set())
    det[0].alarms = {'war1.org'}  # one false positive in wartime
    res = wartime(det, gen([evt('war%d.org' % i) for i in range(4)]))
    assert len(res[4]) == 4
    assert res[0][0]['fpr'] == pytest.approx(0.25)


def test_peacetime_skips_events_without_qname():
    no_qname = evt('x.org')
    del no_qname['dns']['qname']
    count, _ = ev.run_peacetime([Never()], gen([no_qname, evt('ok.net')]), {'tunnel.com'})
    assert count == 1


def test_ground_truth_and_alarms_are_case_insensitive():
    out = wartime([FlagTunnel()], gen([evt('AbC.TuNnEl.CoM')]), {main.normalize_name('Tunnel.COM.')})
    assert out[0][0]['tp'] == 1
    assert out[2] == 1


def test_load_detectors_returns_instances_and_fails_on_missing():
    path = os.path.join(main.PROJECT_ROOT, "detection", "detectors")
    loaded = ev.load_detectors(path, ["MarkAll"])
    assert [type(x).__name__ for x in loaded] == ["MarkAll"]
    assert isinstance(loaded[0], Detector)
    with pytest.raises(RuntimeError):
        ev.load_detectors(path, ["NoSuchDetector"])


def test_loading_a_detector_does_not_import_main():
    code = ("import sys; sys.path.insert(0, %r); import detection.detectors.MarkAll.detector; "
            "print('main' in sys.modules)" % str(main.PROJECT_ROOT))
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout.strip()
    assert out == "False"


def test_interrupt_yields_partial_evaluation():
    def interrupting():
        yield evt('aa.tunnel.com')
        yield evt('x.org')
        raise KeyboardInterrupt
    out = wartime([Never()], interrupting())
    assert out[5]['interrupted']
    assert out[1] == 2
    assert out[0][0]['fn'] == 1


def test_window_stops_when_every_tunnel_domain_is_detected():
    out = wartime([FlagTunnel()], gen([evt('a.tunnel.com')] + [evt('x.org')] * 3))
    assert out[5]['stop_reason'] == 'all_detected'


def _finishing_lines(finish_reason):
    for i in range(3):
        yield evt('x%d.tunnel.com' % i)
    ev.finish_window(finish_reason)
    while True:
        yield None


def test_until_finished_window_ends_with_the_finish_reason():
    counts = wartime([FlagTunnel()], _finishing_lines('replay_complete'),
                     transfer_event=ev.transfer_complete_event, stop_when_all_detected=False)[5]
    assert (counts['stop_reason'], counts['tunnel_queries']) == ('replay_complete', 3)


def test_all_detected_still_stops_a_fixed_window_first():
    counts = wartime([FlagTunnel()], _finishing_lines('client_exited'),
                     transfer_event=ev.transfer_complete_event)[5]
    assert (counts['stop_reason'], counts['tunnel_queries']) == ('all_detected', 1)


def test_malformed_names_are_dropped_and_recorded_per_domain():
    lines = [evt('ok.example.com'), evt('a..x.example.com'), evt('a..y.example.com'),
             evt('localhost'), evt('a..z.tunnel.com')]
    counts = wartime([Never()], gen(lines))[5]
    dropped = counts['dropped_names']
    assert (counts['dropped_lines'], counts['dropped_tunnel_lines'], counts['total_queries']) == (4, 1, 1)
    assert list(dropped) == ['tunnel.com', 'example.com', '(no registered domain)']
    assert dropped['example.com']['examples'] == ['a..x.example.com', 'a..y.example.com']
    assert dropped['example.com']['reasons'] == {'empty label': 2}
    assert dropped['(no registered domain)']['reasons'] == {'no registered domain': 1}


def test_non_dns_characters_alarm_for_every_detector_in_wartime():
    """Non-ASCII, U+FFFD, control characters, spaces, collector escapes and '*' raise an alarm on the
    registered domain and never reach detect(); allowlisted domains never alarm. Underscore names and
    long labels reach detect(); empty labels and names without a registered domain are dropped."""
    names = ['t\u00e4.tunnel.com', 'x\ufffdy.other.org', 'c\x01d.third.net', 'a b.fourth.io', 'a\\200b.fifth.de',
             '*.sixth.com', 'q\u00fc.allowed.com', '_dmarc.example.com', 'a' * 70 + '.example.com',
             'a..b.example.com', 'localhost']
    dets = [Recorder(), Recorder()]
    for d in dets:
        d.allowlist = {'allowed.com'}
    out = wartime(dets, gen([evt(n) for n in names]), stop_when_all_detected=False)
    results, counts = out[0], out[5]
    flagged = {'tunnel.com', 'other.org', 'third.net', 'fourth.io', 'fifth.de', 'sixth.com'}
    for r in results:
        assert set(r['rule_alarms']) == flagged
        assert r['rule_alarm_count'] == 6
        assert r['tp'] == 1
        assert set(r['false_positives_list']) == flagged - {'tunnel.com'}
    for d in dets:
        assert d.seen == ['_dmarc.example.com', 'a' * 70 + '.example.com']
    assert counts['tunnel_queries'] == 1
    assert out[3] == {'tunnel.com'}
    dropped = counts['dropped_names']
    assert dropped['tunnel.com']['auto_alarm']
    assert dropped['tunnel.com']['reasons'] == {'non-DNS character': 1}
    assert not dropped['example.com']['auto_alarm']
    assert 'allowed.com' not in results[0]['alarms_raised']


def test_peacetime_drops_non_dns_names_without_alarm():
    det = Recorder()

    def lines():
        yield evt('t\u00e4.tunnel.com')
        yield evt('ok.example.com')
        ev.peacetime_stop_event.set()
        while True:
            yield None
    ev.run_peacetime([det], lines(), set())
    assert det.alarms == set()
    assert det.seen == ['ok.example.com']


def _seen_with_case(case):
    det = Recorder()
    out = wartime([det], gen([evt('0.MzXw6ytb.Tunnel.com'), resp('0.mzxw6ytb.tunnel.com', [])]), subdomain_case=case)
    assert out[2] == 2  # ground truth still matches query and response
    return det.seen


def test_subdomain_case_is_applied_before_detect():
    assert _seen_with_case('preserve')[0] == '0.MzXw6ytb.Tunnel.com'
    assert _seen_with_case('lowercase')[0] == '0.mzxw6ytb.Tunnel.com'
    assert _seen_with_case('uppercase')[0] == '0.MZXW6YTB.Tunnel.com'


def test_0x20_case_is_mixed_and_shared_by_query_and_response():
    query, response = _seen_with_case('0x20')
    mixed = query.split('.')[1]
    assert mixed.lower() == 'mzxw6ytb'
    assert mixed not in ('mzxw6ytb', 'MZXW6YTB')
    assert query == response.replace('.tunnel.com', '.Tunnel.com')


def test_subdomain_case_applies_in_peacetime():
    det = Recorder()
    ev.run_peacetime([det], gen([evt('ab.Example.org')]), set(), subdomain_case='uppercase')
    assert det.seen == ['AB.Example.org']


def test_benign_only_window_counts_every_alarm_as_false_positive():
    det = FlagTunnel()
    det.alarms = {'a.org', 'b.org'}
    results = [det.evaluate(set(), {'a.org', 'b.org', 'c.org', 'd.org'}, 10, 0, set())]
    main.add_false_alarm_rates(results, 1800)
    summary = summarize_detectors(results)[0]
    assert (summary['fp'], summary['tn'], summary['fpr'], summary['fp_domains_per_hour']) == (2, 2, 0.5, 4.0)
    assert summary['false_positives_sample'] == ['a.org', 'b.org']
    # The report keeps the benign-only window out of the tunnel aggregates.
    state = {'configs': [{'name': 'benign_only', 'detectors': [summary]}, {'name': 'cfg', 'detectors': [summary]}],
             'planned_configs': ['benign_only', 'cfg']}
    assert [c['name'] for c in report_charts._completed(state)] == ['cfg']
    assert report_charts._benign_window(state)['name'] == 'benign_only'
