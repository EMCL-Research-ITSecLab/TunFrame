"""Commands sent to the containers and the generated BIND configuration (no Docker is called)."""
import os

import pytest

import main
from config import dns_config_generator as dcg


class FakeRun:
    returncode = 0
    stdout = ''
    stderr = ''


@pytest.fixture
def docker_calls(monkeypatch):
    """Record every subprocess.run command main.py issues instead of running it."""
    calls = []
    monkeypatch.setattr(main.subprocess, 'run', lambda cmd, **kw: (calls.append(cmd), FakeRun())[1])
    return calls


def test_client_runs_under_a_pty_wrapper(docker_calls):
    main.docker_exec_bg_logged('dnsexfiltrator-client', '/data/logs/client.log', 'mono', '/app/x.exe', 'a b', pty=True)
    cmd = docker_calls[0]
    assert '-e' in cmd and 'TERM=xterm' in cmd
    assert any(a.startswith('TUNFRAME_CMD=') for a in cmd)
    assert 'script -qec "$TUNFRAME_CMD" /dev/null' in cmd[-1]
    assert 'tee -a /data/logs/client.log' in cmd[-1]


def test_server_runs_directly(docker_calls):
    main.docker_exec_bg_logged('dnsexfiltrator-server', '/app/logs/server.log', 'python3', '-u', 'x.py')
    cmd = docker_calls[0]
    assert 'TERM=xterm' not in cmd
    assert 'script' not in cmd[-1]
    assert 'python3 -u x.py 2>&1 | tee -a /app/logs/server.log' in cmd[-1]


def test_bind_servers_get_a_loopback_rndc_channel(tmp_path):
    dcg.generate_all_configs(['tunnel.com'], '192.168.4.4', '1.1.1.1',
                             os.path.join(main.PROJECT_ROOT, 'config', 'templates'), str(tmp_path))
    keys = [(tmp_path / s / 'config' / 'rndc.key').read_text() for s in dcg.BIND_SERVERS]
    confs = [(tmp_path / s / 'config' / 'named.conf').read_text() for s in dcg.BIND_SERVERS]
    assert len(set(keys)) == 1
    assert 'hmac-sha256' in keys[0]
    for conf in confs:
        assert conf.startswith('include "/etc/bind/rndc.key";')
        assert 'inet 127.0.0.1 port 953 allow { 127.0.0.1; }' in conf


def test_tunnel_cache_flush_covers_resolver_root_and_tld(docker_calls):
    assert main.flush_tunnel_cache(['tunnel.com'])
    assert [c[2] for c in docker_calls] == list(dcg.BIND_SERVERS)
    assert all(c[-2:] == ['flushtree', 'tunnel.com'] for c in docker_calls)
