"""config.yaml handling in main.py: DNSExfiltrator configurations, durations, replays, validation."""
import pytest

import main
from detection import evaluate as ev


def exfil_configs(**dnsexfil):
    """main.get_dnsexfiltrator_configs() for an enabled dnsexfiltrator block, keyed by name."""
    block = {'enabled': True, 'baseline': {'domains': ['t.com']}, **dnsexfil}
    return {c['name']: c for c in main.get_dnsexfiltrator_configs({'dnsexfiltrator': block})}


# --- DNSExfiltrator configurations -------------------------------------------------------------

SWEEP_CFG = dict(baseline={'throttle': 0, 'label_max_size': 50, 'domains': ['tunnel.com']},
                 sweeps=[{'name': 's', 'parameter': 'throttle', 'values': [5]}],
                 profiles=[{'name': 'p', 'encoding': 'hex'}])


def test_profiles_inherit_the_baseline():
    p = exfil_configs(**SWEEP_CFG)['p']
    assert {k: p[k] for k in ('domains', 'throttle', 'label_max_size', 'encoding')} == \
        {'domains': ['tunnel.com'], 'throttle': 0, 'label_max_size': 50, 'encoding': 'hex'}


def test_configurations_are_tagged_with_their_dashboard_group():
    groups = {n: (c.get('_group'), c.get('_kind')) for n, c in exfil_configs(**SWEEP_CFG).items()}
    assert groups['baseline'] == ('Baseline', 'baseline')
    assert groups['s_throttle_5'] == ('s', 'sweep')
    assert groups['p'] == ('Profiles', 'profile')


@pytest.mark.parametrize('baseline', [
    {'encoding': 'base64'},                             # removed from the tool
    {'encoding': 'base32map', 'label_max_size': 11},    # too short for any data
    {'label_max_size': 64},
])
def test_invalid_baseline_rejected(baseline):
    with pytest.raises(ValueError):
        exfil_configs(baseline=dict({'domains': ['t.com']}, **baseline))


def test_shortest_usable_label_accepted():
    exfil_configs(baseline={'domains': ['t.com'], 'encoding': 'base32map', 'label_max_size': 12})


@pytest.mark.parametrize('sweep', [
    {'name': 'x', 'parameter': 'throtle', 'values': [1]},        # unknown parameter
    {'name': 's', 'parameter': 'throttle', 'value': [1, 2]},     # unknown key
    {'name': 's', 'parameter': 'throttle', 'values': []},
])
def test_invalid_sweep_rejected(sweep):
    with pytest.raises(ValueError):
        exfil_configs(sweeps=[sweep])


def test_valid_sweep_accepted():
    exfil_configs(sweeps=[{'name': 's', 'parameter': 'throttle', 'values': [1, 2]}])


def test_domain_count_sweep_takes_the_first_n_domains_of_its_pool():
    cfg = {'traffic': {'tunnel': {'tunneling_domains': ['x.org']}},   # replay-only: never a sweep pool
           'dnsexfiltrator': {'enabled': True, 'baseline': {'domains': ['a.com', 'b.net', 'c.org']},
                              'sweeps': [{'name': 'dom', 'parameter': 'domain_count', 'values': [1, 3]},
                                         {'name': 'pool', 'parameter': 'domain_count', 'values': [2],
                                          'domains': ['c.org', 'b.net', 'a.com']}]}}
    configs = {c['name']: c for c in main.get_dnsexfiltrator_configs(cfg)}
    assert configs['dom_domain_count_1']['domains'] == ['a.com']
    assert configs['dom_domain_count_3']['domains'] == ['a.com', 'b.net', 'c.org']
    assert configs['dom_domain_count_3']['_value'] == 3
    assert configs['pool_domain_count_2']['domains'] == ['c.org', 'b.net']
    too_many = dict(cfg['dnsexfiltrator'], sweeps=[{'name': 'x', 'parameter': 'domain_count', 'values': [4]}])
    with pytest.raises(ValueError):
        main.get_dnsexfiltrator_configs(dict(cfg, dnsexfiltrator=too_many))


@pytest.mark.parametrize('profiles', [[{'name': 'baseline'}], [{'name': 'p'}, {'name': 'p'}]])
def test_duplicate_configuration_names_rejected(profiles):
    with pytest.raises(ValueError):
        exfil_configs(profiles=profiles)


def test_distinct_profile_names_accepted():
    exfil_configs(profiles=[{'name': 'p'}, {'name': 'q'}])


def test_dnsexfiltrator_domains_are_routed_once_each():
    routed = main.validate_dnsexfil_domains([{'name': 'a', 'domains': ['Tunnel.com', 'other.net']},
                                             {'name': 'b', 'domains': ['other.net', 'third.org']}])
    assert routed == ['tunnel.com', 'other.net', 'third.org']


@pytest.mark.parametrize('domains', [[], ['sub.tunnel.com']])
def test_empty_or_non_registered_dnsexfiltrator_domains_rejected(domains):
    with pytest.raises(ValueError):
        main.validate_dnsexfil_domains([{'name': 'a', 'domains': domains}])


def test_expansion_factor_follows_the_encoding():
    assert main.config_expansion_factor({'encoding': 'base32map'}) == 4.8


# --- Config keys -------------------------------------------------------------------------------

def test_renamed_keys_rejected():
    with pytest.raises(ValueError):
        main.check_config_keys({'timing': {'duration': 60}})


def test_unknown_keys_reported():
    unknown = main.unknown_config_keys({'timing': {'wartime_duraton': 5, 'peacetime_duration': 1}, 'traffc': {},
                                        'traffic': {'wildcard': {'pcap': 'w'}, 'benign': {'pcap': 'b'}}})
    assert unknown == ['timing.wartime_duraton', 'traffc']


def test_obsolete_keys_ignored_with_a_warning():
    assert ('traffic', 'wildcard') in main.IGNORED_CONFIG_KEYS
    assert ('traffic', 'tunnel', 'tunnel_server_ip') in main.IGNORED_CONFIG_KEYS
    assert main.unknown_config_keys({'traffic': {'tunnel': {'tunnel_server_ip': '192.168.4.4'}}}) == []
    assert main.DNSEXFIL_SERVER_IP == '192.168.4.4'


def test_results_dir_comes_from_output_logdir():
    assert main.resolve_results_dir({'output': {'logdir': './results/'}}) == (main.CONFIG_PATH.parent / 'results').resolve()


def test_global_allowlist_parsing(tmp_path):
    (tmp_path / 'top.csv').write_text("1,Google.com\n2,example.org.\n# comment\n\n0.0.0.0 ads.example.net\nplain.de\n")
    assert ev.load_global_allowlist('top.csv', base_dir=str(tmp_path)) == \
        {'google.com', 'example.org', 'example.net', 'plain.de'}


def test_subdomain_case_setting():
    assert main.config_subdomain_case({}) == 'preserve'
    assert main.config_subdomain_case({'global': {'subdomain_case': 32}}) == '0x20'
    with pytest.raises(ValueError):
        main.config_subdomain_case({'global': {'subdomain_case': 'random'}})


def test_paxson_compressors_setting():
    assert main.config_paxson_compressors({}) == ('deflate', 'bzip2', 'ppmd')
    assert main.unknown_config_keys({'metrics': {'paxson': {'compressors': ['ppmd']}}}) == []
    for bad in (['gzip'], []):
        with pytest.raises(ValueError):
            main.config_paxson_compressors({'metrics': {'paxson': {'compressors': bad}}})


# --- Durations and windows ---------------------------------------------------------------------

def parse(value, **kwargs):
    try:
        return main.parse_duration(value, 'k', **kwargs)
    except ValueError:
        return 'error'


@pytest.mark.parametrize('value, seconds', [
    ('5h', 18000.0), ('20m', 1200.0), ('90s', 90.0), ('1h30m', 5400.0), ('1.5h', 5400.0),
    ('2 hours 15 min', 8100.0), ('20', 1200.0), (0.5, 30.0), ('720h', 2592000.0),
])
def test_duration_parsing(value, seconds):
    assert parse(value) == seconds


@pytest.mark.parametrize('value', [
    '5x', '', '5h foo', '-5m', 'until_finished', 0, True,
    # Values that would reach timers, JSON or the console as nan/inf, out of range or ambiguous.
    'nan', 'inf', '1e309', float('inf'), float('nan'), '\u0661\u0662', '\uff11\uff12m',
    '5h 5h', '0.0001s', '31 days', '1e5', '+5', 'x' * 70,
])
def test_invalid_durations_rejected(value):
    assert parse(value) == 'error'


def test_duration_options():
    assert parse('until finished', allow_until_finished=True) is None
    assert parse(0, allow_zero=True) == 0.0
    assert main.benign_window_duration({'timing': {'benign_only_duration': '30m'}}) == 1800.0


@pytest.mark.parametrize('value, expected', [
    ('unset', None), ('until_finished', None), ('Until finished', None), ('until-finished', None),
    (5, 300.0), ('0.5', 30.0), (0, 'error'), (-1, 'error'), ('soon', 'error'),
])
def test_wartime_duration(value, expected):
    try:
        got = main.config_wartime_duration({'timing': {'wartime_duration': value}} if value != 'unset' else {})
    except ValueError:
        got = 'error'
    assert got == expected


def test_replay_and_dnsexfiltrator_durations_split():
    assert main.config_window_duration({'timing': {'wartime_duration': 2}}, 'replay') == 120.0
    assert main.config_window_duration({'timing': {'wartime_duration': 2, 'dnsexfiltrator_duration': 'until_finished'}},
                                       'dnsexfiltrator') is None
    assert main.config_window_duration({'timing': {'replay_duration': 3}}, 'replay') == 180.0
    assert main.config_window_duration({'timing': {'replay_duration': 3}}, 'dnsexfiltrator') is None
    assert main.unknown_config_keys({'timing': {'replay_duration': 1, 'dnsexfiltrator_duration': 1}}) == []
    assert ev.format_duration(None) == 'until finished'


def test_window_plan():
    timing = {'timing': {'benign_only_duration': 10}}
    assert main.benign_window_duration(timing) == 600.0
    assert main.tunnel_windows_planned(timing) is False
    assert main.tunnel_windows_planned({**timing, 'dnsexfiltrator': {'enabled': True}}) is True
    assert main.tunnel_windows_planned({**timing, 'traffic': {'tunnel': {'replay': True}}}) is True
    assert main.benign_window_duration({}) == 0.0
    assert main.tunnel_windows_planned({}) is True


# --- Pcaps, rates and factors ------------------------------------------------------------------

@pytest.mark.parametrize('func, value', [
    *[(main.validate_pcap_name, v) for v in ('-K', '--help', '../x.pcap', '/etc/passwd', 'a\nb', '')],
    *[(main.parse_pps, v) for v in ('10; touch /tmp/x', -1, float('inf'), True)],
    *[(main.parse_expansion_factor, v) for v in (0, -1, 'x', float('nan'))],
])
def test_hostile_pcap_pps_and_factor_values_rejected(func, value):
    with pytest.raises(ValueError):
        func(value, 'k')


def test_pcap_names_and_rates_accepted():
    assert main.replay_path('a.pcap') == './a.pcap'
    assert main.validate_pcap_name('sub/a.pcap', 'k') == 'sub/a.pcap'
    assert main.parse_pps(0, 'k') is None


def replays(tunnel):
    return main.get_tunnel_replays({'traffic': {'tunnel': {'replay': True, **tunnel}}})


def test_several_tunnel_pcaps_get_one_window_each():
    got = replays({'pps': 50, 'expansion_factor': 2, 'pcaps': [
        {'pcap': 'iodine-NULL.pcap', 'tunneling_domains': ['GGY666.tk']},
        {'pcap': 'dnscat2.pcap', 'tunneling_domains': ['example.com'], 'name': 'dnscat2', 'pps': 100,
         'expansion_factor': 1.6}]})
    assert [(r['name'], r['pcap'], r['tunneling_domains'], r['pps'], r['expansion_factor']) for r in got] == [
        ('tunnel_replay_iodine-NULL', 'iodine-NULL.pcap', ['ggy666.tk'], 50, 2.0),
        ('dnscat2', 'dnscat2.pcap', ['example.com'], 100, 1.6)]


def test_single_tunnel_pcap_keeps_the_tunnel_replay_window():
    assert [r['name'] for r in replays({'pcap': 'iodine.pcap', 'tunneling_domains': ['example.com']})] == ['tunnel_replay']


def test_no_replay_without_traffic_tunnel_replay():
    assert main.get_tunnel_replays({'traffic': {'tunnel': {'pcaps': [{'pcap': 'a.pcap'}]}}}) == []


@pytest.mark.parametrize('tunnel', [
    {'pcap': 'a.pcap', 'tunneling_domains': ['a.com'], 'pcaps': [{'pcap': 'b.pcap', 'tunneling_domains': ['b.com']}]},
    {'pcaps': [{'pcap': 'a.pcap'}]},
    {'pcaps': [{'pcap': 'a.pcap', 'tunneling_domains': ['x.a.com']}]},
    {'pcaps': [{'pcap': 'a.pcap', 'tunneling_domains': ['a.com'], 'speed': 1}]},
    {'pcaps': [{'pcap': 'a.pcap', 'tunneling_domains': ['a.com']}, {'pcap': 'a.pcap', 'tunneling_domains': ['b.com']}]},
    {'pcaps': []},
])
def test_invalid_tunnel_replays_rejected(tunnel):
    with pytest.raises(ValueError):
        replays(tunnel)


def test_missing_pcaps_named_per_replay_window():
    cfg = {'traffic': {'pcap_path': '/nonexistent', 'tunnel': {
        'replay': True, 'pcaps': [{'pcap': 'a.pcap', 'tunneling_domains': ['a.com']},
                                  {'pcap': 'b.pcap', 'tunneling_domains': ['b.com']}]}}}
    assert [label for label, _ in main.missing_pcaps(cfg)] == ['tunnel (tunnel_replay_a)', 'tunnel (tunnel_replay_b)']
