"""Collector log reader (readjson) and how windows end on a live log."""
import json
import threading
import time

import main
from detection import evaluate as ev
from detection.detector_base.detector_base import Detector
from detection.detector_base.readfile import log_end_offset, readjson
from tests.helpers import Never, evt, wartime, write_log


def test_reader_delivers_bursts_quickly(tmp_path):
    path = write_log(tmp_path / 'log.json', [evt('q%d.example.com' % i) for i in range(3000)])
    reader = readjson(str(path))
    start, n = time.time(), 0
    while n < 3000:
        if next(reader) is not None:
            n += 1
    assert 3000 / max(time.time() - start, 1e-9) > 1000


def test_reader_resumes_at_offset_strips_nul_and_waits_for_whole_lines(tmp_path):
    path = tmp_path / 'log.json'
    path.write_bytes((json.dumps(evt('old.example.com')) + "\n").encode())
    reader = readjson(str(path), start_offset=log_end_offset(str(path)))
    split = json.dumps(evt('split.example.com'))
    with open(path, 'ab') as f:
        f.write(b"\x00" * 64 + (json.dumps(evt('nul.example.com')) + "\n").encode())  # NUL-padded line
        f.write(split[:20].encode())                                                # partial line

    def read(n):
        return [x['dns']['qname'] for x in (next(reader) for _ in range(n)) if x]
    got = read(5)
    with open(path, 'ab') as f:
        f.write((split[20:] + "\n").encode())
    got += read(5)
    assert got == ['nul.example.com', 'split.example.com']
    # A start offset inside a line resumes at the next whole line.
    mid_line = readjson(str(path), start_offset=5)
    assert next(x for x in mid_line if x)['dns']['qname'] == 'nul.example.com'


def test_reader_reports_its_offset_after_each_line(tmp_path):
    lines = [(json.dumps(evt('t%d.tunnel.com' % i)) + "\n").encode() for i in range(3)]
    path = tmp_path / 'log.json'
    path.write_bytes(b"".join(lines))
    reader, pos = readjson(str(path)), 0
    for line in lines:
        pos += len(line)
        next(reader)
        assert reader.offset == pos


def test_idle_window_ends_on_its_timer(tmp_path):
    path = tmp_path / 'idle.json'
    path.write_text('')
    timer = main.PhaseTimer(ev.wartime_stop_event, 0.3).start()
    start = time.time()
    counts = wartime([Never()], readjson(str(path)))[5]
    timer.cancel()
    assert 0.25 <= time.time() - start <= 0.6
    assert counts['stop_reason'] == 'timer'


def test_transfer_end_drains_the_log_up_to_that_moment(tmp_path):
    path = write_log(tmp_path / 'log.json', [evt('t%d.tunnel.com' % i) for i in range(3)])

    class Appender(Detector):
        """Appends lines while the window drains, like ongoing benign traffic."""
        done = False

        def detect(self, logline):
            if not self.done:
                self.done = True
                with open(path, 'ab') as f:
                    for i in range(10):
                        f.write((json.dumps(evt('late%d.org' % i)) + "\n").encode())

    transfer = threading.Event()
    transfer.set()
    timer = main.PhaseTimer(ev.wartime_stop_event, 5).start()
    start = time.time()
    out = wartime([Appender()], readjson(str(path)), transfer_event=transfer)
    timer.cancel()
    assert out[1] == 3  # the 10 lines appended later are ignored
    assert out[5]['stop_reason'] == 'transfer_complete'
    assert time.time() - start < 1.0
    # The window counts the tunnel payload it saw: t0..t2 are 2 bytes each.
    assert (out[5]['tunnel_up_bytes'], out[5]['tunnel_down_bytes']) == (6, 0)
