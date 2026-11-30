"""Structural checks of the Docker orchestration in main.py.

run_setup() and run_wartime_phase() drive containers and cannot run without Docker, so these
tests read main.py's source and check that the steps the evaluation depends on are wired in the
right order. Prefer a behaviour test wherever a step can run without Docker.
"""
import pytest

import main


@pytest.fixture(scope='module')
def source():
    return (main.PROJECT_ROOT / 'main.py').read_text()


@pytest.fixture(scope='module')
def wartime_phase(source):
    return source[source.index("def run_wartime_phase("):]


def test_detectors_are_reset_at_every_configuration(source):
    assert "detector.reset()" in source


def test_detectors_are_reset_before_each_tunnel_replay_window(wartime_phase):
    loop = wartime_phase[wartime_phase.index('for replay_idx, replay in enumerate(replays)'):
                         wartime_phase.index('run_single_window(replay["name"]')]
    assert 'detector.reset()' in loop


def test_peacetime_replay_only_with_a_peacetime_phase(source):
    assert "    if peacetime_duration:\n        if benign_enabled:" in source


def test_bind_routes_dnsexfiltrator_domains_and_replays_read_their_own(source):
    assert "generate_all_configs(routed_domains," in source
    assert "replays = get_tunnel_replays(cfg)" in source


def test_benign_segment_per_window_and_tunnel_replay_inside_its_window(wartime_phase):
    assert 'prepare_wartime_segment("benign"' in wartime_phase
    assert 'managed_replay_start("benign"' in wartime_phase
    assert 'managed_replay_start("tunnel"' in wartime_phase
    assert "wildcard" not in wartime_phase.lower()


def test_background_traffic_starts_before_the_client(wartime_phase):
    start = wartime_phase.index('start_background_replays()\n\n            logger.info(f"[+] Starting DNSExfiltrator client')
    assert start < wartime_phase.index('"mono", "/app/DNSExfiltrator.exe"')


def test_tunnel_cache_flushed_before_offsets_and_server_start(source):
    flush = source.index("if flush_tunnel_cache(domains):")
    assert flush < source.index('"python3", "-u", "/app/dnsExfiltrator.py",')
    assert flush < source.index("server_log_offset = log_end_offset(SERVER_LOG)")


def test_stop_on_transfer_complete_switches_the_watcher(source):
    assert "['dnsexfiltrator', 'stop_on_transfer_complete'], True)" in source
    assert "if stop_on_transfer else None" in source
    assert "transfer_event=transfer_complete_event if stop_on_transfer else None" in source


def test_window_order(wartime_phase):
    positions = [wartime_phase.index(marker) for marker in (
        "run_single_window(BENIGN_WINDOW",
        'run_single_window(replay["name"]',
        "if dnsexfil_enabled and dnsexfil_configs:\n        # Verify",
        'run_single_window("wartime"',
    )]
    assert positions == sorted(positions)
