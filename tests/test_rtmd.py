"""Real upstream-core checks. Build RTMD/native with Cargo to enable native tests."""
import json

import pytest

from detection import evaluate as ev
from detection.detectors.RTMD import config
from detection.detectors.RTMD.engine import Engine
from tests.helpers import evt, wartime


@pytest.fixture
def native():
    if not config.BINARY.is_file():
        pytest.skip('Build RTMD/native with cargo build --release --locked first')
    workers = []

    def make(threshold=.05, reset_ms=120000, popularity=None):
        worker = Engine(config.BINARY, config.ROOT, threshold, reset_ms, popularity, 30.)
        workers.append(worker)
        return worker

    yield make
    for worker in workers:
        worker.close()


def query(worker, name, stamp=1000000, client='192.0.2.1'):
    return worker.request(op='query', name=name, client=client, timestamp_ms=stamp)


@pytest.fixture
def adapter(native, monkeypatch):
    monkeypatch.setattr(config, 'THRESHOLD', .05)  # raw threshold 6, strict >
    monkeypatch.setattr(config, 'USE_POPULARITY', False)
    detector, = ev.load_detectors(str(config.ROOT.parent), ['RTMD'])
    yield detector
    detector.close()


def test_missing_binary_is_an_actionable_error(tmp_path):
    with pytest.raises(FileNotFoundError, match='cargo build --release --locked'):
        Engine(tmp_path / 'absent', config.ROOT, 1., 120000, None, 1.)


def test_original_core_aggregates_domains_and_uses_strict_threshold(native):
    worker = native()
    assert query(worker, 'aaa.tunnel.com')['value'] == 3
    assert query(worker, 'AAA.TUNNEL.COM')['value'] == 0  # case-insensitive duplicate
    equal = query(worker, 'bbb.example.net')
    assert equal['value'] == 6 and equal['alert'] is None
    over = query(worker, 'c.example.org')
    assert over['alert']['total'] == 7
    assert {d['domain']: d['units'] for d in over['alert']['top_domains']} == {
        'tunnel.com': 3, 'example.net': 3, 'example.org': 1}


def test_host_state_is_separate_and_root_queries_carry_no_subdomain(native):
    worker = native()
    assert query(worker, 'aaaa.tunnel.com')['value'] == 4
    assert query(worker, 'aaaa.tunnel.com', client='192.0.2.2')['value'] == 4
    assert query(worker, 'example.org')['value'] == 0


def test_subdomain_dots_are_information_units(native):
    result = query(native(), 'ab.cd.tunnel.com')
    assert result['value'] == 5


def test_original_reset_order_is_preserved_including_boundary_duplicate(native):
    worker = native()
    assert query(worker, 'aaa.tunnel.com', 0)['value'] == 3
    assert query(worker, 'aaa.tunnel.com', 120001)['value'] == 0
    # Reset is triggered by this unique query, after its Bloom insertion.
    assert query(worker, 'bbb.tunnel.com', 120002)['value'] == 3
    assert query(worker, 'bbb.tunnel.com', 120003)['value'] == 6
    assert query(worker, 'bbb.tunnel.com', 120004)['value'] == 0


def test_idle_eviction_and_explicit_reset(native):
    worker = native()
    assert query(worker, 'aaa.tunnel.com', 0)['value'] == 3
    assert query(worker, 'aaa.tunnel.com', 240001)['value'] == 3
    worker.request(op='reset')
    assert query(worker, 'aaa.tunnel.com', 240002)['value'] == 3


def test_original_custom_suffixes_and_popularity_filter(native, tmp_path):
    parsed = query(native(), 'payload.bucket.cloudfront.net')
    assert parsed['domain'] == 'bucket.cloudfront.net' and parsed['subdomain'] == 'payload'
    popular = tmp_path / 'popular.csv'
    popular.write_text('1,cloudfront.net\n2,example.org\n')
    worker = native(popularity=popular)
    assert query(worker, 'payload.bucket.cloudfront.net')['alert'] is None
    assert query(worker, 'payload.example.org')['value'] == 0
    assert query(worker, 'a.new-domain.net')['value'] == 1


def test_new_framework_allowlist_deducts_retained_host_information(native):
    worker = native()
    query(worker, 'aaaa.example.org')
    worker.request(op='allowlist', domains=['example.org'])
    result = query(worker, 'bbb.tunnel.com')
    assert result['value'] == 3 and result['alert'] is None
    result = query(worker, 'cccc.tunnel.com')
    assert result['alert']['total'] == 7
    assert {d['domain'] for d in result['alert']['top_domains']} == {'tunnel.com'}


def test_canonical_allowlist_covers_more_specific_native_attribution(native):
    worker = native()
    worker.request(op='allowlist', domains=['cloudfront.net'])
    assert query(worker, 'payload.bucket.cloudfront.net')['value'] == 0
    assert query(worker, 'payload.notcloudfront.net')['alert'] is not None


def test_native_topk_is_bounded_and_keeps_heavy_domain(native):
    worker = native(threshold=1 / 120)
    for i in range(100):
        query(worker, f'a.domain{i}.com')
    for i in range(20):
        result = query(worker, f'{i:020d}.heavy-domain.com')
    top = result['alert']['top_domains']
    assert len(top) <= 75 and 'heavy-domain.com' in {row['domain'] for row in top}


def test_native_reverse_dns_uses_network_attribution(native):
    result = query(native(threshold=1 / 120), '1.1.64.100.in-addr.arpa')
    assert result['value'] == 2
    assert result['alert']['top_domains'] == [{'domain': 'RDNS 100.64.0.0/16', 'units': 2.}]


def test_missing_popularity_data_fails_instead_of_silent_ablation(native, tmp_path):
    with pytest.raises(FileNotFoundError, match='Tranco LJL44'):
        native(popularity=tmp_path / 'missing.csv')


def test_worker_errors_are_reported_and_process_exits_cleanly(native):
    worker = native()
    with pytest.raises(RuntimeError, match='unknown variant'):
        worker.request(op='not_an_operation')
    worker.close()
    assert worker.process.poll() is not None


def test_adapter_reset_flags_and_state_continuity(adapter):
    adapter.detect(evt('aaaa.tunnel.com'))
    adapter.reset(reset_state=False)
    adapter.detect(evt('bbb.example.net'))
    assert adapter.alarms == {'tunnel.com', 'example.net'}
    adapter.allowlist.add('allowed.org')
    adapter.reset()
    assert adapter.allowlist == {'allowed.org'} and not adapter.host_alerts
    adapter.detect(evt('bbb.example.net'))
    assert not adapter.alarms
    adapter.reset(clear_allowlist=True, reset_state=False)
    assert not adapter.allowlist and adapter.counts['queries'] == 0


def test_adapter_peacetime_allowlist_updates_native_retained_state(adapter):
    adapter.detect(evt('aaaa.allowed.org'))
    adapter.reset(clear_allowlist=True, reset_state=False)
    adapter.allowlist = {'allowed.org'}
    adapter.process_line(evt('bbb.tunnel.com'), True)
    assert not adapter.alarms
    adapter.process_line(evt('cccc.tunnel.com'), True)
    assert adapter.alarms == {'tunnel.com'}


def test_adapter_projects_native_cdn_attribution_to_framework_key(adapter):
    adapter.detect(evt('1234567.bucket.cloudfront.net'))
    assert adapter.alarms == {'cloudfront.net'}
    native_alert = next(iter(adapter.host_alerts.values()))
    assert native_alert['top_domains'][0]['domain'] == 'bucket.cloudfront.net'


def test_wartime_exports_host_alerts_without_changing_domain_metrics(adapter):
    results = wartime([adapter], iter([evt('aaa.tunnel.com'), evt('bbbb.example.net')]),
                      stop_when_all_detected=False)[0]
    assert results[0]['tp'] == 1 and results[0]['fp'] == 1
    assert results[0]['native_decision_unit'] == 'client_host'
    assert results[0]['native_host_alerts']['172.16.40.40']['total'] == 7
    json.dumps(results, allow_nan=False)


def test_framework_allowlist_and_malformed_rule_remain_distinguishable(adapter):
    adapter.allowlist.add('allowed.org')
    wartime([adapter], iter([evt('bigpayload.allowed.org'), evt(r'aa\200.tunnel.com')]),
            stop_when_all_detected=False)
    assert adapter.counts['queries'] == 0
    assert adapter.rule_alarms == {'tunnel.com'}
    assert not adapter.host_alerts


def test_invalid_and_late_queries_do_not_corrupt_native_clock(adapter):
    invalid = evt('aaaa.tunnel.com')
    invalid['network']['query-ip'] = 'bad-ip'
    adapter.detect(invalid)
    adapter.detect(evt('aaaa.tunnel.com', qr=True))
    adapter.detect(evt('aaaa.tunnel.com', ts='2026-12-08T10:00:00.123999999Z'))
    adapter.detect(evt('bbbb.tunnel.com', ts='2026-12-08T10:00:00.122999999Z'))
    assert adapter.counts['invalid_events'] == adapter.counts['responses_ignored'] == adapter.counts['late_queries'] == 1
    assert not adapter.alarms
    assert adapter.watermark % 1000 == 123


def test_default_author_tranco_resource_and_checkpoint_free_inference(native):
    if not config.POPULARITY.is_file():
        pytest.skip('Install the original Tranco LJL44 resource for this integration check')
    worker = native(popularity=config.POPULARITY)
    assert query(worker, 'longpayload.google.com')['value'] == 0
    assert query(worker, 'a.nonexistent-tunframe-test-domain-2026.com')['value'] == 1
