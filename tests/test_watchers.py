"""Phase timers and the watchers that end a window: transfer complete, process end, progress."""
import threading
import time

import pytest

import main
from detection import monitoring


def test_timer_of_a_finished_phase_cannot_stop_the_next_one():
    event = threading.Event()
    main.PhaseTimer(event, 0.3).start().cancel()  # configuration 1 ended early
    event.clear()
    start = time.time()
    main.PhaseTimer(event, 1.0).start()           # configuration 2 runs 1.0 s
    event.wait(3)
    assert 0.9 <= time.time() - start <= 1.5


def test_until_finished_starts_no_timer():
    event = threading.Event()
    main.PhaseTimer(event, None).start().cancel()
    assert not event.is_set()


def test_transfer_watcher_signals_only_this_configurations_transfer(tmp_path):
    log = tmp_path / 'server.log'
    log.write_bytes(b"[+] File saved successfully\n")  # from an earlier configuration
    done = threading.Event()
    watcher = main.TransferWatcher(log, log.stat().st_size, done, settle_seconds=0.1, poll_interval=0.05).start()
    try:
        time.sleep(0.3)
        assert not done.is_set(), "old marker must be ignored"
        with open(log, 'ab') as f:
            f.write(b"[+] All data received!\n[+] File saved succ")
        time.sleep(0.3)
        assert not done.is_set(), "partial line must be ignored"
        with open(log, 'ab') as f:
            f.write(b"essfully\n")
        assert done.wait(2)
        assert watcher.completed_after is not None
    finally:
        watcher.cancel()


@pytest.mark.parametrize('states, grace, ends', [
    ([True, True, False], 0.15, 1),  # seen, then gone
    ([False], 0.15, 1),              # never seen, past the startup grace
    ([None], 0.15, 0),               # unknown state (docker exec failed) never counts as exited
    ([True], 0.15, 0),               # still running
    ([False], 5, 0),                 # never seen, still within the grace
])
def test_process_end_watcher(monkeypatch, states, grace, ends):
    seq, ended = list(states), []
    monkeypatch.setattr(main, 'process_running', lambda c, p: seq.pop(0) if len(seq) > 1 else seq[0])
    watcher = main.ProcessEndWatcher("c", "p", lambda w: ended.append(time.monotonic()),
                                     poll_interval=0.02, startup_grace=grace).start()
    time.sleep(0.6)
    watcher.cancel()
    assert len(ended) == ends


def test_transfer_progress_from_the_server_log(tmp_path):
    log = tmp_path / 'server.log'
    log.write_bytes(b"[==] 99.0%\tReceiving\t\r\n")  # previous configuration
    progress = monitoring.ExfilProgress(log, log.stat().st_size)
    with open(log, 'ab') as f:
        f.write(b"\x1b[1;34m[+] File size: 3030 bytes\x1b[0m\n[=-] 12.5%\tReceiving\t\r[==-] 40.0%\tReceiving\t\r")
    assert progress.poll() == {'percent': 40.0, 'file_size': 3030, 'saved': False}
    with open(log, 'ab') as f:
        f.write(b"\n[+] All data received!\n[+] File saved successfully\n")
    after = progress.poll()
    assert after['percent'] == 100.0
    assert after['saved']
