"""Framework lifecycle contract for available paper-detector adapters.

Default tests stub model loading, not the adapters or their phase state. Set
TUNFRAME_REAL_MODEL_SMOKE=1 to exercise installed checkpoints as well. Model
files remain external; DBM-ENSec's feature-only reconstruction is not a trained
ordinary-collector detector.
"""
import copy
import importlib
import json
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from detection import evaluate as ev
from detection.detector_base.feature_extraction import get_registered_domain


ROOT = Path(__file__).resolve().parents[1]
NAMES = ("TabuPIO", "TBDMfDCC", "EncodingBehaviorFusion", "HighAccuracyCharCNN",
         "RealTrafficDNS", "TimeFrequencyDNS", "DBMENSec")
AVAILABLE = [name for name in NAMES if (ROOT / 'detection/detectors' / name / 'detector.py').is_file()]
REAL = os.environ.get('TUNFRAME_REAL_MODEL_SMOKE') == '1'
OPTIONAL = {'torch', 'transformers', 'numpy', 'pandas', 'sklearn', 'joblib',
            'xgboost', 'lightgbm', 'catboost', 'dpkt', 'scapy'}


def event(name='aa.example.org', stamp='2026-12-08T10:00:00Z', response=False):
    return {'dns': {'qname': name, 'qtype': 'A', 'id': 1234,
                    'flags': {'qr': response}, 'qdcount': 1, 'ancount': int(response),
                    'arcount': 0, 'nscount': 0, 'length': 61 if response else 45,
                    'rcode': 'NOERROR', 'resource-records': {'an': [
                        {'name': name, 'rdatatype': 'A', 'rdata': '203.0.113.1', 'ttl': 120}
                    ] if response else []}},
            'network': {'query-ip': '192.0.2.2', 'response-ip': '192.0.2.53',
                        'query-port': 53000, 'response-port': 53, 'protocol': 'UDP'},
            'dnstap': {'timestamp-rfc3339ns': stamp}}


class ModelStub:
    length_layer = 'dns'
    feature_names = ('qdcount', 'ancount', 'arcount', 'nscount', 'qd_qname_len', 'qd_qname_shannon')
    window, fine, step = 300, 10., 10.
    max_length = 256

    def predict(self, rows, **kwargs):
        return [0] * len(rows)

    def probabilities(self, rows):
        return [0.] * len(rows)

    def score(self, features, variant):
        return -1.

    def scores(self, group):
        return {'cnn': 0., 'rf': 0., 'rf_cnn': 0.}


def load_adapter(name, monkeypatch, tmp_path):
    try:
        module = importlib.import_module('detection.detectors.' + name + '.detector')
    except ModuleNotFoundError as exc:
        if exc.name.split('.')[0] in OPTIONAL:
            pytest.skip('Install optional model dependency: ' + exc.name)
        raise
    if REAL and name == 'DBMENSec':
        pytest.skip('No research DBM-ENSec checkpoint/23-feature collector input available; contract tested with stub separately')
    if not REAL:
        model = ModelStub()
        if name == 'TabuPIO':
            monkeypatch.setattr(module, 'joblib', SimpleNamespace(load=lambda path: {'schema_version': 1, 'model': model}))
        elif name == 'TBDMfDCC':
            def classifier(directory, max_length):
                model.max_length = max_length
                return model
            monkeypatch.setattr(module, 'DNSClassifier', classifier)
        elif name == 'DBMENSec':
            (tmp_path / 'ensemble.joblib').touch()
            monkeypatch.setenv('DBMENSEC_MODEL_DIR', str(tmp_path))
            monkeypatch.setattr(module, 'Predictor', lambda path: model)
        else:
            loaders = {'EncodingBehaviorFusion': 'FusionModel', 'HighAccuracyCharCNN': 'CharCNN',
                       'RealTrafficDNS': 'RealTrafficModel', 'TimeFrequencyDNS': 'TimeFrequencyModel'}
            if name == 'TimeFrequencyDNS':
                from detection.detectors.TimeFrequencyDNS.features import Lexicon
                model.lexicon = Lexicon(['example', 'test'])
            monkeypatch.setattr(module, loaders[name], SimpleNamespace(load=lambda path: model))
    loaded = ev.load_detectors(str(ROOT / 'detection/detectors'), [name])
    assert len(loaded) == 1
    return loaded[0]


def warm(detector, name):
    events = [event(), event('bb.example.org', '2026-12-08T10:00:01Z')]
    if name == 'DBMENSec':
        from detection.detectors.DBMENSec.preprocess import FEATURE_NAMES
        for item in events:
            item['dbm_ensec_features'] = dict.fromkeys(FEATURE_NAMES, 0.)
    for item in events:
        detector.detect(item)


def buffer_state(detector, name):
    if name == 'EncodingBehaviorFusion':
        return dict(detector.pairer.pending)
    if name == 'RealTrafficDNS':
        return copy.deepcopy(detector.groups)
    if name == 'TimeFrequencyDNS':
        return dict((key, list(value)) for key, value in detector.history.items())
    return None


@pytest.mark.parametrize('name', AVAILABLE)
def test_reset_contract_preserves_allowlist_and_requested_state(name, monkeypatch, tmp_path):
    detector = load_adapter(name, monkeypatch, tmp_path)
    warm(detector, name)
    state = buffer_state(detector, name)
    detector.allowlist = {'allowed.example.net'}
    detector.alarms.add('old.example.com')
    detector.reset(reset_state=False)
    assert detector.allowlist == {'allowed.example.net'}
    assert not detector.alarms and detector.processed_lines == 0
    assert buffer_state(detector, name) == state
    detector.reset()
    assert detector.allowlist == {'allowed.example.net'}
    if state is not None:
        assert not buffer_state(detector, name)
    detector.reset(clear_allowlist=True, reset_state=False)
    assert not detector.allowlist


@pytest.mark.parametrize('name', [name for name in AVAILABLE if name != 'DBMENSec'])
def test_wartime_uses_current_evaluation_api(name, monkeypatch, tmp_path):
    detector = load_adapter(name, monkeypatch, tmp_path)
    rows = [event(), event(response=True), event('bb.example.org'),
            event('cc.example.com'), event('cc.example.com', response=True)]
    results, count, _, _, domains, stats = ev.run_wartime(
        [detector], iter(rows), {'example.com'}, set(), expansion_factor=2., stop_when_all_detected=False)
    assert count == len(rows)
    assert stats['tunnel_queries'] == stats['tunnel_responses'] == 1
    assert results[0]['tp'] + results[0]['fp'] + results[0]['tn'] + results[0]['fn'] == len(domains)
    assert results[0]['expansion_factor'] == 2.
    json.dumps(results, allow_nan=False)


@pytest.mark.parametrize('name', [name for name in AVAILABLE if name != 'DBMENSec'])
def test_allowlisted_lines_never_reach_model(name, monkeypatch, tmp_path):
    detector = load_adapter(name, monkeypatch, tmp_path)
    detector.allowlist.add('example.org')
    monkeypatch.setattr(detector, 'detect', lambda event: pytest.fail('Allowlisted line reached detect'))
    detector.process_line(event(), True)
    assert detector.detect_calls == 0 and detector.allowlisted_tunnel_lines == 1


def test_realtraffic_evaluation_preserves_day_context(monkeypatch, tmp_path):
    if 'RealTrafficDNS' not in AVAILABLE:
        pytest.skip('RealTrafficDNS is not on this branch')
    detector = load_adapter('RealTrafficDNS', monkeypatch, tmp_path)
    warm(detector, 'RealTrafficDNS')
    state = buffer_state(detector, 'RealTrafficDNS')
    detector.evaluate(set(), {'example.org'}, 2, 0, set(), tunneling_responses=0, expansion_factor=1.)
    assert buffer_state(detector, 'RealTrafficDNS') == state
    detector.reset(reset_state=False)
    assert detector.group_counts['classified'] == 0
    assert buffer_state(detector, 'RealTrafficDNS') == state


def test_fusion_pairs_across_metric_only_reset(monkeypatch, tmp_path):
    if 'EncodingBehaviorFusion' not in AVAILABLE:
        pytest.skip('EncodingBehaviorFusion is not on this branch')
    detector = load_adapter('EncodingBehaviorFusion', monkeypatch, tmp_path)
    detector.detect(event())
    detector.reset(reset_state=False)
    detector.detect(event(stamp='2026-12-08T10:00:00.010000Z', response=True))
    assert detector.pairer.counts['pairs'] == 1
    detector.reset()
    assert not detector.pairer.pending and detector.pairer.counts['pairs'] == 0


def test_timefrequency_waits_for_a_complete_window(monkeypatch, tmp_path):
    if 'TimeFrequencyDNS' not in AVAILABLE:
        pytest.skip('TimeFrequencyDNS is not on this branch')
    detector = load_adapter('TimeFrequencyDNS', monkeypatch, tmp_path)
    detector.detect(event())
    detector.detect(event(stamp='2026-12-08T10:04:59Z'))
    assert detector.counts['windows'] == 0
    detector.detect(event(stamp='2026-12-08T10:05:00Z'))
    assert detector.counts['windows'] == 1
    state = buffer_state(detector, 'TimeFrequencyDNS')
    detector.reset(reset_state=False)
    assert detector.counts['windows'] == 0 and buffer_state(detector, 'TimeFrequencyDNS') == state


def test_improved_transformer_is_an_independent_variant(monkeypatch, tmp_path):
    if 'TBDMfDCC' not in AVAILABLE:
        pytest.skip('TBDMfDCC is not on this branch')
    authors = load_adapter('TBDMfDCC', monkeypatch, tmp_path)
    assert authors.variant == 'authors' and authors.classifier.max_length == 256
    improved = type(authors)(variant='improved')
    assert improved.variant == 'improved' and improved.classifier.max_length == 64
    improved.process_line(event(), False)
    assert improved.detect_calls == 1
    improved.reset(clear_allowlist=True, reset_state=False)
    assert improved.detect_calls == 0


def test_dbm_rejects_missing_feature_input(monkeypatch, tmp_path):
    if 'DBMENSec' not in AVAILABLE:
        pytest.skip('DBMENSec is not on this branch')
    detector = load_adapter('DBMENSec', monkeypatch, tmp_path)
    with pytest.raises(ValueError, match='23 Table 2 values'):
        detector.detect(event())


@pytest.mark.parametrize('name', AVAILABLE)
def test_malformed_rule_is_not_a_model_decision(name, monkeypatch, tmp_path):
    detector = load_adapter(name, monkeypatch, tmp_path)
    monkeypatch.setattr(detector, 'detect', lambda event: pytest.fail('Malformed name reached model'))
    row = event(r'aa\200bb.example.org')
    results, count, _, _, _, _ = ev.run_wartime(
        [detector], iter([row]), {'example.org'}, set(), stop_when_all_detected=False)
    assert count == 1 and results[0]['rule_alarm_count'] == 1
    assert results[0]['detect_calls'] == 0
