"""Dashboard server (scripts/dashboard.py): run listing, control endpoint protection, log chunks."""
import json
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import main
from detection.reporting import RunReport

sys.path.insert(0, str(main.PROJECT_ROOT / 'scripts'))
import dashboard  # noqa: E402

TOKEN = 'tok123'


@pytest.fixture
def run_report(tmp_path):
    return RunReport(tmp_path, 'dashboard test')


@pytest.fixture
def server(run_report, tmp_path, monkeypatch):
    """A dashboard on a free localhost port serving ``tmp_path``; yields its base URL."""
    monkeypatch.setattr(dashboard.DashboardHandler, 'results_dir', tmp_path.resolve(), raising=False)
    monkeypatch.setattr(dashboard.DashboardHandler, 'token', TOKEN, raising=False)
    try:
        httpd = ThreadingHTTPServer(('127.0.0.1', 0), dashboard.DashboardHandler)
    except PermissionError:
        pytest.skip("binding a local port is not permitted here")
    monkeypatch.setattr(dashboard.DashboardHandler, 'port', httpd.server_address[1], raising=False)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield 'http://127.0.0.1:%d' % httpd.server_address[1]
    httpd.shutdown()
    httpd.server_close()


def status(request):
    try:
        return urllib.request.urlopen(request).status
    except urllib.error.HTTPError as e:
        return e.code


def test_control_needs_token_and_local_origin(server, run_report):
    def post(headers):
        return status(urllib.request.Request(server + '/api/run/%s/control' % run_report.dir.name,
                                             data=b'{"action": "skip_config"}', method='POST', headers=headers))
    assert post({}) == 403
    assert post({'X-TunFrame-Token': TOKEN, 'Origin': 'http://evil.example'}) == 403
    assert post({'X-TunFrame-Token': TOKEN, 'Origin': server}) == 200
    control = json.loads(run_report.control_path.read_text())
    assert (control['id'], control['action']) == (1, 'skip_config')  # the rejected requests wrote nothing
    assert TOKEN in urllib.request.urlopen(server + '/').read().decode()


@pytest.mark.parametrize('path', ['/', '/api/runs'])
def test_get_answers_only_its_local_host_name(server, path):
    """DNS rebinding: a request for a foreign Host name is refused."""
    assert status(urllib.request.Request(server + path)) == 200
    foreign = 'evil.example:%d' % dashboard.DashboardHandler.port
    assert status(urllib.request.Request(server + path, headers={'Host': foreign})) == 403


def test_log_chunks_end_at_a_line_break(tmp_path):
    log = tmp_path / 'server.log'
    log.write_bytes(b"[+] File size: 3030 bytes\n[=-] 12.5%\tReceiving\t\r[==-] 40.0%\tReceiving\t\r\n")
    assert dashboard.read_chunk(log, 0, 30, align_lines=True)['data'].endswith(b"\n")


def test_tool_log_cleaning_collapses_progress_and_keeps_colour():
    assert dashboard.clean_tool_log("\x1b[1m[=] 10%\r[==] 20%\x1b[0m\ndone") == "[==] 20%\x1b[0m\ndone"
    assert dashboard.clean_tool_log("\x1b[2K\x1b[31mred\x1b[0m") == "\x1b[31mred\x1b[0m"


def test_runs_are_listed(results_dir):
    report = main.start_run_report({'global': {'name': 'listed run'}})
    main.finalize_run_report('completed')
    runs = dashboard.list_runs(results_dir)
    assert [r['id'] for r in runs] == [report.dir.name]
    assert runs[0]['status'] == 'completed'
