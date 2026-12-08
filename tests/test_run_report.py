"""Run directory, run.json, run.log, charts, report.html, live metrics and dashboard controls."""
import datetime
import json
import logging
import time

import pytest

import main
from detection import evaluate as ev
from detection import monitoring
from detection.reporting import RunReport
from tests.helpers import FlagTunnel, Never, evt, gen, resp, wartime

INTERRUPTED = 'not run: the run was interrupted (Ctrl+C)'


def test_skipped_configuration_leaves_a_self_contained_results_file(results_dir):
    path = main.save_status_result({'global': {'name': 'T'}}, 'cfgX', 'skipped', 'client failed')
    data = json.loads(path.read_text())
    run_info = data['metadata']['run_info']
    assert data['metadata']['run_status'] == {'status': 'skipped', 'reason': 'client failed'}
    assert data['detectors'] == []
    assert 'dnsexfiltrator_config' in data['metadata']
    assert len(run_info['git_commit']) == 40
    assert run_info['libraries']['tldextract'] != ''


def test_unstarted_windows_recorded_as_skipped_after_an_interrupt(results_dir):
    report = main.start_run_report({'global': {'name': 'v3'}})
    report.set_planned_configs(['baseline', 'p1', 'p2'])
    main.save_status_result({}, 'baseline', 'skipped', 'already recorded')
    main.record_unstarted_windows({}, INTERRUPTED, [{'name': 'p1', 'throttle': 5}])
    assert {c['name']: (c['status'], c['reason']) for c in report.state['configs']} == {
        'baseline': ('skipped', 'already recorded'), 'p1': ('skipped', INTERRUPTED), 'p2': ('skipped', INTERRUPTED)}
    assert sorted(p.name for p in report.configs_dir.iterdir()) == ['baseline.json', 'p1.json', 'p2.json']
    p1 = json.loads((report.configs_dir / 'p1.json').read_text())
    assert p1['metadata']['dnsexfiltrator_config'] == {'name': 'p1', 'throttle': 5}


@pytest.fixture
def finished_run(results_dir, monkeypatch):
    """A completed run with one evaluated window (cfgA) and one skipped window (cfgB)."""
    main.logger.setLevel(logging.INFO)                         # run.log needs INFO
    monkeypatch.setattr(main.console_handler, 'level', logging.ERROR)  # the console stays quiet
    cfg = {'global': {'name': 'harness run'}}
    report = main.start_run_report(cfg)
    report.set_planned_configs(['cfgA', 'cfgB'])
    out = wartime([FlagTunnel()], gen([evt('aa.tunnel.com'), evt('x.org')]))
    now = datetime.datetime.now()
    main.build_and_save_metadata(report.config_file('cfgA'), out[0], out[1], out[2], out[3], out[4], now, now, 60, 0,
                                 {'tunnel.com'}, False, '', None, '192.168.4.4', '1.1.1.1', cfg,
                                 counts=out[5], config_name='cfgA')
    main.save_status_result(cfg, 'cfgB', 'skipped', 'no traffic')
    main.logger.info("progress line", extra={'progress': True})
    main.finalize_run_report('completed')
    return report


def test_one_directory_per_run(finished_run, results_dir):
    assert finished_run.dir.parent == results_dir
    assert sorted(p.name for p in (finished_run.dir / 'configs').iterdir()) == ['cfgA.json', 'cfgB.json']


def test_run_json_tracks_status_per_configuration(finished_run):
    state = json.loads((finished_run.dir / 'run.json').read_text())
    assert state['status'] == 'completed'
    assert [(c['name'], c['status']) for c in state['configs']] == [('cfgA', 'completed'), ('cfgB', 'skipped')]
    assert state['configs'][0]['detectors'][0]['f1'] == 1.0


def test_run_log_mirrors_the_console_without_progress_lines(finished_run):
    log = (finished_run.dir / 'run.log').read_text()
    assert 'RUN SUMMARY' in log
    assert 'progress line' not in log


def test_report_and_charts_written_in_light_and_dark(finished_run):
    charts = finished_run.dir / 'charts'
    for name in ('bars_f1.png', 'bars_f1-dark.png', 'heatmap_f1.png', 'heatmap_f1-dark.png'):
        assert (charts / name).exists(), name
    html = (finished_run.dir / 'report.html').read_text()
    assert "tunframe-theme" in html
    assert "bars_f1-dark.png" in html
    assert "Detector comparison" in html


@pytest.fixture
def wartime_report(tmp_path, monkeypatch):
    """A run report in the wartime phase, installed as main.REPORT."""
    report = RunReport(tmp_path, 'control test')
    report.set_phase('wartime', 'cfg')
    monkeypatch.setattr(main, 'REPORT', report)
    return report


def test_skip_requested_before_the_window_opens_applies_when_it_opens(wartime_report):
    control = main.RunControl()
    control.handle('skip_config')
    assert not ev.wartime_stop_event.is_set()
    control.open_window()
    assert ev.wartime_stop_event.is_set()
    assert ev._external_stop["reason"] == "user_skip"


def test_skip_still_pending_when_a_window_closes_is_dropped(wartime_report):
    control = main.RunControl()
    control.open_window()
    control.close_window()
    control.handle('skip_config')
    control.close_window()
    control.open_window()
    assert not ev.wartime_stop_event.is_set()


def test_dashboard_skip_and_stop_reach_the_run(wartime_report):
    control = main.RunControl()
    control.open_window()
    watcher = monitoring.ControlWatcher(wartime_report, control.handle, poll_interval=0.05).start()
    try:
        wartime_report.control_path.write_text(json.dumps({"id": 1, "action": "skip_config"}))
        assert ev.wartime_stop_event.wait(2)
        out = ev.run_wartime([Never()], gen([evt('a.org')]), {'tunnel.com'}, set())
        assert out[5]['stop_reason'] == 'user_skip'
        wartime_report.control_path.write_text(json.dumps({"id": 2, "action": "stop_run"}))
        assert control.stop_requested.wait(2)
        time.sleep(0.2)  # let the watcher acknowledge
        assert ev.peacetime_stop_event.is_set()
        assert wartime_report.state['control']['id'] == 2
        assert wartime_report.state['control']['accepted']
    finally:
        watcher.stop()
        control.close_window()


@pytest.fixture(scope='module')
def sampled_metrics(tmp_path_factory):
    """Run the metrics sampler over a log with benign, tunnel and NXDOMAIN traffic."""
    tmp = tmp_path_factory.mktemp('metrics')
    report = RunReport(tmp, 'monitor test')
    dns = tmp / 'dns.json'
    dns.write_text('')
    sampler = monitoring.MetricsSampler(report, dns, {'tunnel.com'}, [], interval=0.3, resource_interval=60).start()
    nxdomain = resp('a.example.org', [])
    nxdomain['dns']['rcode'] = 'NXDOMAIN'
    with open(dns, 'a') as f:
        for q in ['a.example.org'] * 4 + ['x1.tunnel.com', 'x2.tunnel.com']:
            f.write(json.dumps(evt(q)) + "\n")
        f.write(json.dumps(nxdomain) + "\n")
    time.sleep(1.2)
    sampler.stop()
    return sampler, [json.loads(line) for line in open(report.metrics_path)]


def test_metrics_count_dns_traffic(sampled_metrics):
    _, samples = sampled_metrics
    assert sum(s['dns']['queries'] for s in samples) == 6
    assert sum(s['dns']['tunnel_queries'] for s in samples) == 2
    assert samples[-1]['rcodes'].get('NXDOMAIN') == 1
    assert samples[-1]['top_domains'][0] == ['example.org', 4, False]
    assert samples[-1]['host']['cpu'] is not None


def test_dns_details_split_benign_and_tunnel_traffic(sampled_metrics):
    sampler, samples = sampled_metrics
    detail = sampler._detail()
    assert detail['qtypes'] == {'b': {'A': 4}, 't': {'A': 2}}
    assert detail['qname_len']['b'] == {'10': 4}
    assert sum(detail['entropy']['t'].values()) == 2
    assert detail['avg']['b']['query_bytes'] == 50.0
    assert any('dns_detail' in s for s in samples)
