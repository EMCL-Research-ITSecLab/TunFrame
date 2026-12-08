"""Lifetime-managed connection to the unchanged authors' Rust detection core."""
import json
from pathlib import Path
import select
import subprocess
import weakref


def _stop(process):
    if process.stdin:
        try:
            process.stdin.close()
        except BrokenPipeError:
            pass
    try:
        process.wait(timeout=2.)
    except subprocess.TimeoutExpired:
        process.terminate()
        try:
            process.wait(timeout=2.)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()
    if process.stdout:
        process.stdout.close()


class Engine:
    def __init__(self, binary, root, threshold, reset_ms, popularity, timeout):
        binary, root = Path(binary).resolve(), Path(root).resolve()
        if not binary.is_file():
            raise FileNotFoundError(
                f'Build RT-MD first: cargo build --release --locked --manifest-path {root}/native/Cargo.toml')
        if popularity is not None and not Path(popularity).is_file():
            raise FileNotFoundError(
                f'RT-MD requires the authors\' Tranco LJL44 top-1m.csv at {popularity}; see RTMD/README.md')
        self.timeout = timeout
        self.process = subprocess.Popen([str(binary)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        text=True, encoding='utf-8', bufsize=1)
        self._finalizer = weakref.finalize(self, _stop, self.process)
        try:
            self.request(op='init', threshold=threshold, reset_ms=reset_ms,
                         suffix_lists=[str(root / 'psl' / name) for name in
                                       ('public_suffix_list.dat', 'old.dat', 'cdn.dat')],
                         popularity=str(Path(popularity).resolve()) if popularity is not None else None,
                         internal=str(root / 'allowlist/local/local-tld.list'),
                         manual=str(root / 'allowlist/manual.list'))
        except Exception:
            self.close()
            raise

    def request(self, **payload):
        if self.process.poll() is not None:
            raise RuntimeError(f'RT-MD worker exited with code {self.process.returncode}')
        try:
            self.process.stdin.write(json.dumps(payload, allow_nan=False) + '\n')
            self.process.stdin.flush()
            if not select.select([self.process.stdout], [], [], self.timeout)[0]:
                self.close()
                raise TimeoutError('RT-MD worker reply timed out')
            line = self.process.stdout.readline()
            if not line:
                raise RuntimeError('RT-MD worker closed its output')
            reply = json.loads(line)
        except (BrokenPipeError, OSError, json.JSONDecodeError) as error:
            self.close()
            raise RuntimeError('RT-MD worker protocol failed') from error
        if 'error' in reply:
            raise RuntimeError('RT-MD: ' + reply['error'])
        return reply

    def close(self):
        self._finalizer()
