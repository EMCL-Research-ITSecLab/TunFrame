"""Leaked volume: DNSExfiltrator net payload, ULV/DLV shares and the Paxson bound per window."""
import base64

import pytest

import main
from detection import exfil_payload as xp
from detection.detector_base.detector_base import Detector
from detection.detector_base.readfile import readjson
from detection.reporting import SUMMARY_KEYS
from tests.helpers import FlagTunnel, Never, evt, gen, wartime, write_log

BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"


def words(raw):
    """Encode ``raw`` in DNSExfiltrator's base32 word form."""
    return "".join(xp.WORDS[BASE32.index(c)] for c in base64.b32encode(raw).decode().rstrip("="))


INIT = words(b"1|3030|")  # init message: transfer 1, 3030-byte file


def test_chunk_sizes_per_encoding():
    assert xp.chunk_bytes("a" * 63, "base32") == 39
    assert xp.chunk_bytes("kit" * 21, "base32map") == 13
    assert xp.chunk_bytes("ab" * 31, "hex") == 31


def test_init_decoded_only_when_complete():
    assert xp.decode_init(INIT) == ("1", 3030)
    assert xp.decode_init(INIT[:9]) is None
    assert xp.decode_init(words(b"1|303")) is None
    assert xp.decode_init(words(b"1|3030")) is None


class AlarmAfter(Detector):
    """Raises an alarm on the tunnel domain at its n-th data query."""

    def __init__(self, n):
        super().__init__()
        self.n, self.seen = n, 0

    def detect(self, logline):
        if logline['dns']['qname'].count('.') == 3:
            self.seen += 1
            if self.seen >= self.n:
                self.alarms.add('tunnel.com')


def test_net_volume_counts_unique_data_chunks_up_to_each_alarm(tmp_path):
    c1, c2, c3 = "a" * 16, "b" * 16, "c" * 8  # base32: 10, 10, 5 bytes
    lines = [evt(INIT[:12] + '.tunnel.com'), evt(INIT[12:] + '.tunnel.com'),  # init split over two queries
             evt('0.%s.tunnel.com' % c1), evt('eee.tunnel.com'),              # data, dilution
             evt('0.%s.tunnel.com' % c1), evt('1.%s.tunnel.com' % c2),        # retried chunk, data
             evt('2.%s.tunnel.com' % c3), evt('www.example.org')]
    path = write_log(tmp_path / 'log.json', lines)
    out = wartime([Never(), AlarmAfter(3)], readjson(str(path), max_idle_seconds=0.3),
                  payload=xp.DNSExfilPayload('base32'))
    counts, results = out[5], out[0]
    main.add_leak_shares(results, dict(counts))
    assert (counts['tunnel_init_queries'], counts['tunnel_data_queries'], counts['tunnel_dilution_queries'],
            counts['tunnel_retried_queries']) == (2, 4, 1, 1)
    assert counts['tunnel_net_up_bytes'] == 25
    assert counts['exfil_file_bytes'] == 3030
    assert [r['net_up_bytes'] for r in results] == [25, 10]
    assert results[0]['estimated_real_traffic_up_bytes'] == 25
    assert results[0]['ulv_basis'] == 'file'
    assert results[0]['ulv_percent'] == pytest.approx(100 * 25 / 3030)


def test_net_volume_check():
    assert main.net_volume_check({'tunnel_net_up_bytes': 3030, 'exfil_file_bytes': 3030}, True) == 'match'
    assert main.net_volume_check({'tunnel_net_up_bytes': 25, 'exfil_file_bytes': 3030}, False) == 'incomplete'


def test_leak_shares_relate_leakage_to_the_window_payload():
    results = [{'traffic_volume_up_bytes': 25, 'allowlisted_tunnel_up_bytes': 5, 'traffic_volume_down_bytes': 0},
               {'traffic_volume_up_bytes': 500, 'traffic_volume_down_bytes': 10}]
    main.add_leak_shares(results, {'tunnel_up_bytes': 100, 'tunnel_down_bytes': 0})
    assert results[0]['ulv_percent'] == 30.0     # leaked plus allowlisted
    assert results[1]['ulv_percent'] == 100.0    # capped
    assert results[0]['dlv_percent'] is None     # no downlink in the window
    assert 'ulv_percent' in SUMMARY_KEYS


@pytest.fixture
def replay_window_with_paxson():
    """A replay window over ten tunnel queries and one dropped name, with Never and FlagTunnel."""
    lines = [evt('AbCdEf%02d.tunnel.com' % i, ts='2026-11-24T10:00:%02d.000000000Z' % i) for i in range(10)]
    lines.insert(3, evt('bad..label.tunnel.com', ts='2026-11-24T10:00:02.500000000Z'))
    paxson = main.paxson_window_for({'global': {'subdomain_case': 'lowercase'}}, {'tunnel.com'}, "replay")
    out = wartime([Never(), FlagTunnel()], gen(lines), paxson=paxson, subdomain_case='lowercase')
    main.add_leak_shares(out[0], out[5])
    return out[5], out[0][0], out[0][1]


def test_paxson_bound_per_window_and_detector(replay_window_with_paxson):
    counts, never, flag = replay_window_with_paxson
    dropped = counts['dropped_names']['tunnel.com']
    assert counts['paxson_tunnel_queries'] == 10
    assert counts['dropped_tunnel_lines'] == 1
    assert dropped['examples'] == ['bad..label.tunnel.com']
    assert dropped['reasons'] == {'empty label': 1}
    # The raw (case-preserved) name is measured.
    assert counts['paxson_groups'][0]['case'] == 'keep'
    assert counts['paxson_metadata']['case']['tunnel.com']['case'] == 'keep'
    # Lines from the alarm on do not count for the detector; the rate is the window's.
    assert never['paxson_up_bytes'] == counts['paxson_bound_bytes'] > 0
    assert flag['paxson_up_bytes'] == 0
    assert never['exfil_rate_bytes_per_s'] == flag['exfil_rate_bytes_per_s'] == counts['paxson_bound_bytes'] / 9
    assert (never['paxson_ulv_percent'], flag['paxson_ulv_percent']) == (100.0, 0.0)


def test_replay_net_leak_is_the_paxson_bound(replay_window_with_paxson):
    counts, never, flag = replay_window_with_paxson
    assert (never['net_up_bytes'], flag['net_up_bytes']) == (never['paxson_up_bytes'], flag['paxson_up_bytes'])
    assert never['net_volume_method'] == 'paxson_bound'
    assert never['ulv_basis'] == 'paxson_bound'
    assert counts['tunnel_net_method'] == 'paxson_bound'
    assert counts['tunnel_net_up_bytes'] == counts['paxson_bound_bytes']


def test_paxson_bound_includes_rule_alarm_lines_and_excludes_dropped_ones():
    names = ['ok1.tunnel.com', 't\u00e4.tunnel.com', 't\u00e4..x.tunnel.com', 'x..y.tunnel.com', 'ok2.tunnel.com']
    lines = [evt(n, ts='2026-11-24T10:00:0%d.000000000Z' % i) for i, n in enumerate(names)]
    out = wartime([Never()], gen(lines), stop_when_all_detected=False,
                  paxson=main.paxson_window_for({'global': {}}, {'tunnel.com'}, "replay"))
    counts = out[5]
    assert counts['paxson_tunnel_queries'] == 4
    assert counts['tunnel_queries'] == 4
    assert counts['dropped_names']['tunnel.com']['reasons'] == {'non-DNS character': 2, 'empty label': 1}
    assert out[0][0]['paxson_up_bytes'] > 0
