"""TunFrame controller: runs one experiment described in ``config.yaml``.

``main()`` drives a run through its phases (see documentation/run-lifecycle.md):

* ``run_setup()`` validates the configuration, loads the detectors and the
  global allowlist, generates the BIND configurations and starts the
  ``essential`` Docker profile and the live monitoring;
* ``run_peacetime_phase()`` replays benign traffic so the detectors learn
  their allowlists (``generate_allowlists()``);
* ``run_wartime_phase()`` runs the benign-only window, the tunnel replay
  window and one window per DNSExfiltrator configuration, evaluates every
  window and saves its results;
* ``finalize_run_report()`` writes the summary, the charts and report.html.

Run it from the project root with ``python3 main.py``; the configuration
path is fixed to ``config.yaml`` next to this file.
"""
import subprocess
import time
import json
import re
import shlex
import math
import yaml
from pathlib import Path, PurePosixPath
import sys
import threading
import logging
import warnings
from datetime import datetime
import shutil
import filecmp
import copy
import signal

# Suppress sklearn version warnings
warnings.filterwarnings('ignore', category=UserWarning, module='sklearn')


PROJECT_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_ROOT))

from detection.evaluate import load_detectors, run_peacetime, run_wartime, generate_allowlists, save_results, load_global_allowlist, wartime_stop_event, transfer_complete_event, request_wartime_stop, reset_wartime_stop, peacetime_stop_event, peacetime_done, cfg_safe_get, format_duration, finish_window, clear_window_finish
from detection.detector_base.readfile import readjson, log_end_offset
from detection.detector_base.feature_extraction import normalize_name, normalize_tunneling_domains, get_registered_domain, parse_subdomain_case
from config.dns_config_generator import generate_all_configs, BIND_SERVERS, RNDC_CONTAINER_KEY_PATH
from detection.reporting import RunReport, ReportLogHandler
from detection.monitoring import MetricsSampler, ControlWatcher
from detection.exfil_payload import DNSExfilPayload
from detection.paxson_bound import PaxsonWindow, parse_compressors, window_case
from detection.report_charts import build_report, fmt_bytes

CONFIG_PATH = PROJECT_ROOT / "config.yaml"
DOCKER_PATH = PROJECT_ROOT / "docker"
DOCKER_COMPOSE_FILE = DOCKER_PATH / "docker-compose.yml"
DOCKER_ENV_FILE = DOCKER_PATH / ".env"
CONFIG_TEMPLATE_DIR = PROJECT_ROOT / "config" / "templates"
RESULTS_DIR = PROJECT_ROOT / "results"
REPORT = None  # RunReport of the current run, created in run_setup
DETECTOR_PATH = PROJECT_ROOT / "detection" / "detectors"
LOGFILE = DOCKER_PATH / "dns-collector" / "logs" / "dnslogs.json"
# DNSExfiltrator server output, appended across configurations (see docker_exec_bg_logged).
SERVER_LOG = DOCKER_PATH / "dnsexfiltrator-server" / "volume" / "logs" / "server.log"
CLIENT_LOG = DOCKER_PATH / "dnsexfiltrator-client" / "data" / "logs" / "client.log"
MONITORED_CONTAINERS = ("resolver", "root-simulator", "tld-simulator", "dnscollector", "pcap-replayer",
                        "dnsexfiltrator-server", "dnsexfiltrator-client")

class UnifiedOutputHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.last_progress_length = 0
        self._lock = threading.Lock()
        self.setFormatter(logging.Formatter('%(message)s'))

    def emit(self, record):
        try:
            msg = self.format(record)
            is_progress = getattr(record, 'progress', False)

            with self._lock:
                if is_progress:
                    padded_msg = msg.ljust(self.last_progress_length)
                    sys.stdout.write(f"\r{padded_msg}")
                    sys.stdout.flush()
                    self.last_progress_length = len(msg)
                else:
                    if self.last_progress_length > 0:
                        sys.stdout.write("\r" + " " * self.last_progress_length + "\r")
                        self.last_progress_length = 0
                    sys.stdout.write(msg + "\n")
                    sys.stdout.flush()
        except Exception:
            self.handleError(record)

logger = logging.getLogger('dns_detector')
logger.setLevel(logging.INFO)
logger.handlers.clear()

console_handler = UnifiedOutputHandler()
console_handler.setLevel(logging.INFO)
logger.addHandler(console_handler)

logger.propagate = False


def banner(title: str, width: int = 60) -> None:
    """Log a section heading."""
    logger.info("\n" + "=" * width)
    logger.info(title)
    logger.info("=" * width)


def load_config(path=CONFIG_PATH):
    with open(path) as f:
        return yaml.safe_load(f)


def write_docker_env(pcap_dir):
    DOCKER_ENV_FILE.write_text(f"PCAP_PATH={pcap_dir}\n")


def compose_up(profile):
    cmd = [
        "docker",
        "compose",
        "-f", str(DOCKER_COMPOSE_FILE),
        "--profile", profile,
        "up",
        "-d",
        # Rebuild images whose sources changed (e.g. dnsExfiltrator.cs, compiled
        # into the client image), so a run always uses the code in the repo.
        # Unchanged images come from the build cache.
        "--build",
    ]
    result = subprocess.run(cmd, check=False, capture_output=True, text=True)
    if result.returncode != 0:
        logger.error(f"[!] Docker compose up failed for profile {profile}")
        logger.error(f"[!] stdout: {result.stdout}")
        logger.error(f"[!] stderr: {result.stderr}")
        raise RuntimeError(f"Docker compose up failed for profile {profile}")
    return result


def compose_down():
    cmd = [
        "docker",
        "compose",
        "-f", str(DOCKER_COMPOSE_FILE),
        "--profile", "*",
        "down"
    ]
    try:
        result = subprocess.run(cmd, check=False, capture_output=True, text=True)
        if result.returncode != 0:
            logger.warning(f"[!] Docker compose down returned code {result.returncode}")
            if result.stderr:
                logger.warning(f"[!] Error: {result.stderr.strip()}")
        else:
            logger.info("[+] Docker containers stopped successfully")
    except Exception as e:
        logger.error(f"[!] Failed to run docker compose down: {e}")


def docker_exec(container: str, *docker_cmd: str, check: bool = True):
    cmd = ["docker", "exec", container] + list(docker_cmd)
    subprocess.run(cmd, check=check)


def docker_exec_bg_logged(container: str, logfile: str, *tool_cmd: str, check: bool = False,
                          pty: bool = False):
    """Start a tool detached in ``container`` with its output made visible again.

    The dnsexfiltrator containers run ``sleep infinity`` as their main process, so
    a plain ``docker exec -d`` would have Docker discard the tool's stdout/stderr
    and ``docker logs`` (which follows PID 1) would show nothing. This wraps the
    tool in a POSIX ``sh -c`` that tees the combined output both to ``logfile``
    (on a bind-mounted path, so it persists on the host) and to the container's
    PID 1 stdout (``/proc/1/fd/1``), so it reappears in ``docker logs`` and the
    Docker Desktop logs panel. ``init: true`` on both containers makes PID 1 the
    init process whose fd 1 is the container's log stream.

    ``sh`` on both images is dash, so the POSIX pipe form is used rather than bash
    process substitution.

    With ``pty=True`` the tool runs under ``script`` on a pseudo-terminal. The
    mono client block-buffers stdout and drops its colours when its output is a
    plain pipe; a PTY makes it line-buffer and emit ANSI colours, so the log
    streams live and in colour (``TERM=xterm`` is passed for the colour support).
    The command is passed through the ``TUNFRAME_CMD`` environment variable so no
    quoting of it leaks into the ``script -c`` string.
    """
    inner = " ".join(shlex.quote(a) for a in tool_cmd)
    log_dir = str(PurePosixPath(logfile).parent)
    # The PTY path passes the command via an env var so that ``script -c`` (which
    # re-parses it through ``sh -c``) sees the quoting intact; the direct path
    # keeps the command inline so dash parses the quoting itself.
    run = 'script -qec "$TUNFRAME_CMD" /dev/null' if pty else inner
    wrapped = (
        f"mkdir -p {shlex.quote(log_dir)}; "
        f"{run} 2>&1 | tee -a {shlex.quote(logfile)} > /proc/1/fd/1"
    )
    env = ["-e", f"TUNFRAME_CMD={inner}", "-e", "TERM=xterm"] if pty else []
    cmd = ["docker", "exec", "-d", *env, container, "sh", "-c", wrapped]
    return subprocess.run(cmd, capture_output=True, text=True, check=check)


def flush_tunnel_cache(domains) -> bool:
    """Drop cached answers for the tunnel domains on every simulated BIND server.

    DNSExfiltrator sends byte-identical queries when file, password and
    encoding stay the same, and its server answers the init query with a TTL.
    Without a flush, the next configuration's init is answered from the cache
    with the previous session's ACK: the new server never sees it and the
    client aborts with WrongAck. Only the tunnel domains are flushed; cached
    benign answers stay.

    Returns:
        bool: True if every flush succeeded.
    """
    ok = True
    for server in BIND_SERVERS:
        for domain in domains:
            result = subprocess.run(
                ["docker", "exec", server, "rndc", "-k", RNDC_CONTAINER_KEY_PATH,
                 "-s", "127.0.0.1", "flushtree", str(domain)],
                capture_output=True, text=True, check=False,
            )
            if result.returncode != 0:
                ok = False
                logger.warning(f"[!] Could not flush cached {domain} answers on {server}: "
                               f"{(result.stderr or result.stdout).strip()}")
    return ok


def check_process_running(container: str, process_name: str, expect_running: bool = True) -> bool:
    """Check if a process is running in a Docker container.
    
    Args:
        container: Docker container name
        process_name: Process name or pattern to search for
        expect_running: If True, logs error when not running; if False, logs info
    
    Returns:
        True if process is running, False otherwise
    """
    try:
        cmd = ["docker", "exec", container, "ps", "aux"]
        result = subprocess.run(cmd, capture_output=True, text=True, check=True)
        is_running = process_name in result.stdout
        
        if not is_running and expect_running:
            # Get container logs for debugging
            try:
                logs_cmd = ["docker", "logs", container]
                logs_result = subprocess.run(logs_cmd, capture_output=True, text=True, check=False)
                if logs_result.stdout:
                    logger.error(f"[!] Container {container} logs (last 500 chars):\n{logs_result.stdout[-500:]}")
            except Exception:
                pass
            
            # Also show what processes ARE running
            if result.stdout:
                logger.error(f"[!] Processes in {container}: {result.stdout.strip()}")
        
        return is_running
    except Exception as e:
        logger.debug(f"[!] Error checking process {process_name} in {container}: {e}")
        return False


def tunnel_traffic_seen(start_offset: int, tunneling_domains: set, settle_seconds: float = 3.0) -> bool:
    """Return True if a query/response for a tunneling domain was logged since
    ``start_offset``.

    The DNSExfiltrator client is a one-shot exfiltration: for a small input
    file it finishes in about a second, long before the pre-wartime liveness
    gate runs, so a client that is no longer running has usually *finished*,
    not crashed. This reads the DNS log from the offset recorded before the
    client started and looks for traffic to a ground-truth tunneling domain,
    which proves the client actually ran. It rescans until such a line appears
    or ``settle_seconds`` elapse, so it tolerates both collector lag and the
    continuous benign traffic that keeps the log growing.
    """
    if not tunneling_domains:
        return False
    deadline = time.monotonic() + settle_seconds
    while True:
        end = log_end_offset(LOGFILE)
        if end > start_offset:
            try:
                with open(LOGFILE, "rb") as f:
                    f.seek(start_offset)
                    data = f.read(end - start_offset)
                for raw in data.split(b"\n"):
                    raw = raw.strip(b"\x00 \t\r\n")
                    if not raw:
                        continue
                    try:
                        event = json.loads(raw.decode("utf-8"))
                    except (ValueError, UnicodeDecodeError):
                        continue
                    if get_registered_domain(event) in tunneling_domains:
                        return True
            except OSError as e:
                logger.debug(f"[!] tunnel_traffic_seen read error: {e}")
        if time.monotonic() >= deadline:
            return False
        time.sleep(0.2)


# ---------------------------------------------------------------------------
# Managed replays for the peacetime -> wartime split.
#
# Every replay is started and stopped explicitly. Peacetime replays a pcap, is stopped, and reports how
# many packets it actually sent; wartime then resumes the SAME pcap right after
# that packet (via ``prepare_wartime_segment``), so wartime never reuses the
# benign traffic the allowlist was learned from, and every DNSExfiltrator config
# window sees the identical wartime segment.
#
# Each label writes tcpreplay's output to its own logfile inside the replayer
# container; ``exec tcpreplay`` replaces the wrapping shell so the only matching
# process is tcpreplay itself, stopped with ``pkill -INT -x tcpreplay`` (SIGINT
# makes tcpreplay flush its final "Actual: N packets sent" stats before exiting).
# ---------------------------------------------------------------------------
REPLAY_LOG_DIR = "/tmp/tunframe-replays"


def _replay_logfile(label: str) -> str:
    return f"{REPLAY_LOG_DIR}/{label}.log"


def replay_path(pcap: str) -> str:
    """The pcap argument tcpreplay gets: relative to /app (traffic.pcap_path), never option-like."""
    return pcap if pcap.startswith("./") else f"./{pcap}"


def managed_replay_start(label: str, pcap: str, pps) -> None:
    """Start a tcpreplay in the replayer container, detached, capturing its stats."""
    if not pcap:
        logger.warning(f"[-] Skipping {label} replay (no pcap)")
        return
    # Values are validated at setup (parse_pps, validate_pcap_name); quote them anyway, they go
    # through a shell. "./" keeps a pcap name from ever being read as a tcpreplay option.
    valid_rate = isinstance(pps, (int, float)) and not isinstance(pps, bool) and math.isfinite(pps) and pps > 0
    rate = f"--pps={shlex.quote(str(pps))} " if valid_rate else ""
    logfile = _replay_logfile(label)
    inner = (
        f"mkdir -p {REPLAY_LOG_DIR} && cd /app && "
        f"exec tcpreplay {rate}-i replay0 {shlex.quote(replay_path(pcap))} > {shlex.quote(logfile)} 2>&1"
    )
    rate_desc = "original speed" if not rate else f"{pps} PPS"
    logger.info(f"[+] Starting {label} replay ({rate_desc}) from {pcap}")
    subprocess.run(
        ["docker", "exec", "-d", "pcap-replayer", "sh", "-c", inner], check=False
    )


def managed_replay_stop_all() -> None:
    """Stop every tcpreplay in the replayer container with SIGINT so stats flush."""
    subprocess.run(
        ["docker", "exec", "pcap-replayer", "pkill", "-INT", "-x", "tcpreplay"],
        capture_output=True, text=True, check=False,
    )


def managed_replay_packets_sent(label: str) -> int:
    """Return the packet count tcpreplay reported for ``label`` (0 if unknown)."""
    res = subprocess.run(
        ["docker", "exec", "pcap-replayer", "cat", _replay_logfile(label)],
        capture_output=True, text=True, check=False,
    )
    match = re.search(r"Actual:\s+(\d+)\s+packets", res.stdout or "")
    return int(match.group(1)) if match else 0


def prepare_wartime_segment(label: str, pcap: str, packets_sent: int, host_pcap_dir: Path) -> str:
    """Return the pcap basename wartime should replay for ``label``.

    When peacetime sent ``packets_sent`` packets, slice them off the front with
    ``editcap`` so wartime starts at the packet after peacetime stopped. Returns
    the original pcap unchanged when there was no peacetime, when ``editcap`` is
    unavailable, or when slicing fails (wartime then replays from packet 0).
    """
    if not pcap or not packets_sent or packets_sent <= 0:
        return pcap
    editcap = shutil.which("editcap")
    if not editcap:
        logger.warning(
            f"[!] editcap not found on host; {label} wartime replays from packet 0 "
            f"(cannot skip the {packets_sent} peacetime packets)"
        )
        return pcap
    src = host_pcap_dir / pcap
    if not src.exists():
        logger.warning(f"[!] {label} pcap {src} not found; cannot slice, replaying from packet 0")
        return pcap
    segment = f"{src.stem}__wartime_segment.pcap"
    dst = host_pcap_dir / segment
    try:
        # editcap <in> <out> 1-N  deletes packets 1..N, keeping N+1..end.
        subprocess.run(
            [editcap, str(src), str(dst), f"1-{packets_sent}"],
            check=True, capture_output=True, text=True,
        )
    except (subprocess.CalledProcessError, OSError) as e:
        detail = getattr(e, "stderr", "") or str(e)
        logger.warning(f"[!] editcap failed for {label}: {detail}; wartime replays from packet 0")
        return pcap
    if not dst.exists() or dst.stat().st_size == 0:
        logger.warning(f"[!] {label} wartime segment is empty (peacetime consumed the whole pcap?)")
        return pcap
    logger.info(f"[+] {label}: skipping {packets_sent} peacetime packets; wartime replays {segment}")
    return segment


# Ratio of encoded query characters to raw payload bytes per encoding
# (thesis section 2.3.1). Used to estimate the real data volume from ULV.
ENCODING_EXPANSION_FACTORS = {
    'base32': 8 / 5,       # 1.6
    'base32map': 3 * 8 / 5,  # 4.8: each Base32 character becomes a 3-letter word
    'hex': 2.0,
}
# Encodings the DNSExfiltrator client supports (base64 was removed from the tool).
DNSEXFIL_ENCODINGS = tuple(ENCODING_EXPANSION_FACTORS)


def dnsexfil_chunk_bytes(encoding: str, label_max_size: int) -> int:
    """File bytes one DNSExfiltrator data query carries (mirrors the client's chunk size).

    base32: ``⌊5·l/8⌋ − 1``; base32map: the same over ``⌊l/3⌋`` base32 characters
    (each becomes a three-letter word); hex: ``⌊l/2⌋ − 1``. The ``− 1`` is a byte
    the client keeps reserved per chunk.
    """
    if encoding == 'hex':
        return label_max_size // 2 - 1
    chars = label_max_size // 3 if encoding == 'base32map' else label_max_size
    return chars * 5 // 8 - 1


def config_subdomain_case(cfg: dict) -> str:
    """Return ``global.subdomain_case`` (default ``preserve``), see ``parse_subdomain_case()``."""
    return parse_subdomain_case(cfg_safe_get(cfg, ['global', 'subdomain_case']))


def config_paxson_compressors(cfg: dict) -> tuple:
    """Return ``metrics.paxson.compressors`` (default: deflate, bzip2, ppmd), see ``parse_compressors()``."""
    return parse_compressors(cfg_safe_get(cfg, ['metrics', 'paxson', 'compressors']))


def paxson_window_for(cfg: dict, domains, source: str, encoding: str = None) -> PaxsonWindow:
    """Paxson collector for a window's tunnel domains.

    ``source`` is ``dnsexfiltrator`` (the domains carry one transfer, case
    follows the encoding), ``replay`` or ``other``; see ``resolve_case()``.
    """
    return PaxsonWindow(window_case(domains, config_subdomain_case(cfg), source, encoding),
                        one_transfer=source == "dnsexfiltrator", compressors=config_paxson_compressors(cfg))


def config_expansion_factor(config: dict) -> float:
    """Return the expansion factor for one DNSExfiltrator configuration.

    An explicit ``expansion_factor`` in the configuration wins; otherwise the
    factor is derived from its ``encoding``.

    Args:
        config: Filled DNSExfiltrator configuration.

    Returns:
        float: Expansion factor (1.0 for an unknown encoding, with a warning).
    """
    if config.get('expansion_factor') is not None:
        return parse_expansion_factor(config['expansion_factor'], f"dnsexfiltrator {config.get('name', '')}.expansion_factor")
    encoding = str(config.get('encoding', '')).lower()
    if encoding not in ENCODING_EXPANSION_FACTORS:
        logger.warning(f"[!] Unknown encoding '{encoding}', using expansion factor 1.0")
        return 1.0
    return ENCODING_EXPANSION_FACTORS[encoding]


class PhaseTimer:
    """Cancellable timer that sets a phase stop event after a duration.

    Every phase must cancel its timer when it ends, also when it ends early
    (all tunnels detected, log ended, error). A cancelled timer can no longer
    set the event, so it cannot cut a later phase short.

    Args:
        event: Stop event to set when the duration has elapsed.
        duration: Phase duration in seconds; ``None`` for a window that runs
            until its tunnel has finished (no timer at all).
    """

    def __init__(self, event: threading.Event, duration):
        self._timer = threading.Timer(duration, event.set) if duration is not None else None
        if self._timer:
            self._timer.daemon = True

    def start(self) -> "PhaseTimer":
        """Start the timer and return self."""
        if self._timer:
            self._timer.start()
        return self

    def cancel(self) -> None:
        """Cancel the timer; a no-op if it already fired."""
        if self._timer:
            self._timer.cancel()


class TransferWatcher:
    """Signal the end of a DNSExfiltrator transfer from the server log.

    The server prints ``TRANSFER_DONE_MARKER`` after it has written the
    received file. The watcher reads the server log from ``start_offset`` (the
    log is appended across configurations), and when the marker appears waits
    ``settle_seconds`` for the DNS collector to write the last queries and
    responses, then sets ``event``. Like ``PhaseTimer`` it must be cancelled
    when the window ends.

    Args:
        server_log: Server log on the host (bind-mounted from the container).
        start_offset: Byte offset of the log before this configuration's server started.
        event: Event to set once the transfer is complete.
        settle_seconds: Delay between the marker and setting ``event``.
        poll_interval: Seconds between reads of the server log.
    """

    TRANSFER_DONE_MARKER = "File saved successfully"

    def __init__(self, server_log: Path, start_offset: int, event: threading.Event,
                 settle_seconds: float = 2.0, poll_interval: float = 0.5):
        self._log = Path(server_log)
        self._offset = start_offset
        self._event = event
        self._settle = settle_seconds
        self._poll = poll_interval
        self._cancelled = threading.Event()
        self._started_at = None
        self.completed_after = None  # seconds from start() to the marker
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> "TransferWatcher":
        """Start watching and return self."""
        self._started_at = time.monotonic()
        self._thread.start()
        return self

    def cancel(self) -> None:
        """Stop watching; a no-op once the event has been set."""
        self._cancelled.set()

    def _run(self) -> None:
        pending = b""
        while not self._cancelled.is_set():
            try:
                with open(self._log, "rb") as f:
                    f.seek(self._offset)
                    chunk = f.read()
            except OSError:
                chunk = b""
            if chunk:
                self._offset += len(chunk)
                pending += chunk
                *lines, pending = pending.split(b"\n")
                if any(self.TRANSFER_DONE_MARKER.encode() in line for line in lines):
                    self.completed_after = time.monotonic() - self._started_at
                    logger.info(f"[+] Transfer complete after {self.completed_after:.1f}s "
                                f"(server saved the file); ending the window once the log is caught up")
                    if not self._cancelled.wait(self._settle):
                        self._event.set()
                    return
            self._cancelled.wait(self._poll)


def process_running(container: str, pattern: str):
    """``True``/``False`` whether a process matching ``pattern`` (``pgrep -f``) runs in ``container``.

    ``None`` if that cannot be told (``docker exec`` failed), so a hiccup is
    never mistaken for the process having exited.
    """
    try:
        res = subprocess.run(["docker", "exec", container, "pgrep", "-f", pattern],
                             capture_output=True, text=True, timeout=10, check=False)
    except Exception:
        return None
    return {0: True, 1: False}.get(res.returncode)


class ProcessEndWatcher:
    """Call ``on_end()`` once a process in a container has exited (windows that run until finished).

    Polls ``pgrep -f pattern`` every ``poll_interval`` seconds. The process
    counts as exited once it was seen running and is gone, or when it was
    never seen within ``startup_grace`` seconds (it finished before the first
    poll, or never started). Must be cancelled when the window ends.
    """

    def __init__(self, container: str, pattern: str, on_end, poll_interval: float = 2.0,
                 startup_grace: float = 10.0):
        self._container, self._pattern, self._on_end = container, pattern, on_end
        self._poll, self._grace = poll_interval, startup_grace
        self._cancelled = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self) -> "ProcessEndWatcher":
        self._thread.start()
        return self

    def cancel(self) -> None:
        self._cancelled.set()

    @property
    def cancelled(self) -> bool:
        return self._cancelled.is_set()

    def _run(self) -> None:
        started, seen = time.monotonic(), False
        while not self._cancelled.wait(self._poll):
            running = process_running(self._container, self._pattern)
            if running:
                seen = True
            elif running is False and (seen or time.monotonic() - started >= self._grace):
                if not self._cancelled.is_set():
                    self._on_end(self)
                return


def replay_end_watcher(pcap: str, settle_seconds: float = 2.0) -> ProcessEndWatcher:
    """End a tunnel replay window once its ``tcpreplay`` has replayed the whole pcap.

    Reason ``replay_complete`` when tcpreplay wrote its final statistics,
    ``replay_ended`` when it exited without them (e.g. an unreadable pcap).
    """
    def on_end(watcher):
        # Give the collector time to write the last replayed packets.
        if watcher._cancelled.wait(settle_seconds):
            return
        res = subprocess.run(["docker", "exec", "pcap-replayer", "cat", _replay_logfile("tunnel")],
                             capture_output=True, text=True, check=False)
        if re.search(r"Actual:\s+\d+\s+packets", res.stdout or ""):
            logger.info(f"[+] Tunnel replay of {pcap} finished; ending the window once the log is caught up")
            finish_window("replay_complete")
        else:
            logger.warning(f"[!] tcpreplay of {pcap} exited without statistics; ending the window. "
                           f"Its output: {(res.stdout or res.stderr or '').strip()[-300:]}")
            finish_window("replay_ended")
    return ProcessEndWatcher("pcap-replayer", f"replay0 {re.escape(replay_path(pcap))}", on_end)


def client_end_watcher(grace_seconds: float = 6.0) -> ProcessEndWatcher:
    """End a DNSExfiltrator window when the client exits without the transfer completing.

    The client is one-shot: it exits after the transfer or after giving up
    (retries exhausted). After it exits the server gets ``grace_seconds`` to
    report the file as saved (``TransferWatcher``); otherwise the window
    ends with reason ``client_exited``.
    """
    def on_end(watcher):
        if transfer_complete_event.wait(grace_seconds) or watcher.cancelled:
            return
        logger.warning("[!] DNSExfiltrator client exited without the server saving the file; ending the window")
        finish_window("client_exited")
    return ProcessEndWatcher("dnsexfiltrator-client", "DNSExfiltrator.exe", on_end)


def wartime_end_info(counts: dict, watcher: "TransferWatcher" = None) -> dict:
    """Describe how a wartime window ended, for the results metadata.

    ``transfer_completed`` and ``transfer_seconds`` are ``None`` when no
    transfer was watched (benign-only, tunnel replay and fallback windows, or
    ``stop_on_transfer_complete: false``).
    """
    return {
        "reason": counts.get("stop_reason"),
        "transfer_completed": (watcher.completed_after is not None) if watcher else None,
        "transfer_seconds": round(watcher.completed_after, 3) if watcher and watcher.completed_after is not None else None,
    }


BENIGN_WINDOW = "benign_only"  # name of the benign-only window and its results file
REPLAY_WINDOW = "tunnel_replay"  # name of the tunnel pcap replay window and its results file
REPLAY_ENTRY_KEYS = {"name", "pcap", "tunneling_domains", "pps", "expansion_factor"}


def validate_pcap_name(value, key: str) -> str:
    """Return a pcap name that stays inside ``traffic.pcap_path`` and cannot act as a tcpreplay option.

    A file name or relative path below ``traffic.pcap_path``: not absolute, no
    ``..``, not starting with ``-``, printable characters only.

    Raises:
        ValueError: Otherwise.
    """
    name = value.strip() if isinstance(value, str) else ""
    parts = PurePosixPath(name).parts
    if (not name or len(name) > 255 or not name.isprintable() or name.startswith(("-", "/", "~"))
            or "\\" in name or ".." in parts):
        raise ValueError(f"{key} must be a pcap file name inside traffic.pcap_path (no absolute path, no '..', "
                         f"not starting with '-'); got {value!r}")
    return name


def parse_pps(value, key: str):
    """Replay rate: ``None`` (unset or 0: original timing) or a positive finite number of packets per second.

    Raises:
        ValueError: For anything else (text, negative, ``nan``/``inf``).
    """
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value < 0:
        raise ValueError(f"{key} must be a number of packets per second (0 or unset: original timing); got {value!r}")
    return value or None


def parse_expansion_factor(value, key: str) -> float:
    """Expansion factor: unset means 1; otherwise a finite number > 0.

    Raises:
        ValueError: For anything else.
    """
    if value is None:
        return 1.0
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError(f"{key} must be a number > 0; got {value!r}")
    return float(value)


def get_tunnel_replays(cfg: dict) -> list:
    """Return the tunnel pcap replays of the run, one window each, in configured order.

    Two forms (only one may be used):

    * ``traffic.tunnel.pcap`` with ``traffic.tunnel.tunneling_domains``: one
      window named ``tunnel_replay`` (the original single-pcap form).
    * ``traffic.tunnel.pcaps``: a list of ``{pcap, tunneling_domains, name,
      pps, expansion_factor}``; ``name`` defaults to ``tunnel_replay_<file
      stem>``, ``pps`` and ``expansion_factor`` to ``traffic.tunnel.pps`` and
      ``traffic.tunnel.expansion_factor``.

    Returns:
        list: ``{"name", "pcap", "tunneling_domains", "pps", "expansion_factor"}``
        per replay; empty unless ``traffic.tunnel.replay`` is set.

    Raises:
        ValueError: Both forms set, an entry without pcap or tunneling domains,
            an unknown key, a domain that is not an eTLD+1, or two replays with
            the same window name.
    """
    if not cfg_safe_get(cfg, ["traffic", "tunnel", "replay"], False):
        return []
    tunnel = cfg_safe_get(cfg, ["traffic", "tunnel"], {}) or {}
    default_pps = parse_pps(tunnel.get("pps"), "traffic.tunnel.pps")
    default_factor = parse_expansion_factor(tunnel.get("expansion_factor"), "traffic.tunnel.expansion_factor")
    entries = tunnel.get("pcaps")
    if entries is not None:
        if tunnel.get("pcap") or tunnel.get("tunneling_domains"):
            raise ValueError("Use either traffic.tunnel.pcaps or traffic.tunnel.pcap with "
                             "traffic.tunnel.tunneling_domains, not both")
        if not isinstance(entries, list) or not entries:
            raise ValueError("traffic.tunnel.pcaps must be a non-empty list of {pcap, tunneling_domains}")
    else:
        entries = [{"name": REPLAY_WINDOW, "pcap": tunnel.get("pcap"),
                    "tunneling_domains": tunnel.get("tunneling_domains")}]
    replays, names = [], set()
    for i, entry in enumerate(entries, 1):
        where = f"traffic.tunnel.pcaps[{i}]" if tunnel.get("pcaps") is not None else "traffic.tunnel"
        if not isinstance(entry, dict):
            raise ValueError(f"{where} must be a mapping with pcap and tunneling_domains")
        unknown = sorted(set(entry) - REPLAY_ENTRY_KEYS)
        if unknown:
            raise ValueError(f"{where}: unknown key(s) {', '.join(unknown)}; allowed: {', '.join(sorted(REPLAY_ENTRY_KEYS))}")
        if not entry.get("pcap"):
            raise ValueError(f"{where} needs a pcap (the tunnel pcap to replay)")
        pcap = validate_pcap_name(entry.get("pcap"), f"{where}.pcap")
        domains = normalize_tunneling_domains(entry.get("tunneling_domains") or [])
        if not domains:
            raise ValueError(f"{where} needs tunneling_domains (the tunnel domains in {pcap})")
        name = str(entry.get("name") or f"{REPLAY_WINDOW}_{Path(pcap).stem}").strip()
        if not name.isprintable() or len(name) > 120:
            raise ValueError(f"{where}.name must be printable text of at most 120 characters; got {name!r}")
        if name in names:
            raise ValueError(f"Two tunnel replays are named '{name}'; give them distinct names")
        names.add(name)
        replays.append({
            "name": name, "pcap": pcap, "tunneling_domains": domains,
            "pps": parse_pps(entry["pps"], f"{where}.pps") if "pps" in entry else default_pps,
            "expansion_factor": (parse_expansion_factor(entry["expansion_factor"], f"{where}.expansion_factor")
                                 if "expansion_factor" in entry else default_factor),
        })
    return replays


UNTIL_FINISHED = "until_finished"
DEFAULT_PEACETIME_UNTIL_FINISHED = 20 * 60  # seconds; peacetime default when tunnel windows have no fixed length


# Window kinds and their duration keys. replay_duration and dnsexfiltrator_duration default to
# wartime_duration, which is also the length of the fallback window (a tool started by hand).
WINDOW_DURATION_KEYS = {"wartime": "wartime_duration", "replay": "replay_duration",
                        "dnsexfiltrator": "dnsexfiltrator_duration"}


_DURATION_UNITS = {"h": 3600, "hr": 3600, "hrs": 3600, "hour": 3600, "hours": 3600,
                   "m": 60, "min": 60, "mins": 60, "minute": 60, "minutes": 60,
                   "s": 1, "sec": 1, "secs": 1, "second": 1, "seconds": 1}
# ASCII only (\d would also match other scripts' digits); a plain number is digits with an optional fraction.
_DURATION_PART = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*([a-z]+)", re.ASCII)
_DURATION_NUMBER = re.compile(r"[0-9]+(?:\.[0-9]+)?", re.ASCII)
DURATION_MIN_SECONDS = 1             # a non-zero duration must be at least this long
DURATION_MAX_SECONDS = 30 * 86400    # and at most 30 days (timers, JSON and the dashboard stay finite)


def parse_duration(value, key: str, *, allow_until_finished: bool = False, allow_zero: bool = False):
    """Parse a ``timing`` value to seconds.

    Accepted: a plain number (minutes, as before), or a string such as
    ``"5h"``, ``"20m"``, ``"90s"``, ``"1h30m"``, ``"1.5h"`` or ``"2 hours 15 min"``
    (units h/hr/hours, m/min/minutes, s/sec/seconds, combinable), and with
    ``allow_until_finished`` the word ``until_finished`` (returns ``None``).

    The result is a finite number of seconds: 0 (only with ``allow_zero``) or
    between ``DURATION_MIN_SECONDS`` and ``DURATION_MAX_SECONDS``. Text must be
    ASCII, at most 64 characters, and name each unit at most once.

    Raises:
        ValueError: For anything else: other types, ``nan``/``inf``, negative
            or out-of-range values, unknown or repeated units, 0 unless ``allow_zero``.
    """
    hint = "e.g. 20m, 5h, 1h30m or a number of minutes" + (f", or '{UNTIL_FINISHED}'" if allow_until_finished else "")
    error = ValueError(f"timing.{key} must be a duration ({hint}); got {value!r}")
    if isinstance(value, bool) or not isinstance(value, (int, float, str)):
        raise error
    if isinstance(value, str):
        text = value.strip().lower()
        if len(text) > 64 or not text.isascii():
            raise error
        if allow_until_finished and text.replace(" ", "_").replace("-", "_") == UNTIL_FINISHED:
            return None
        if _DURATION_NUMBER.fullmatch(text):
            seconds = float(text) * 60
        else:
            compact = text.replace(",", " ")
            parts = _DURATION_PART.findall(compact)
            units = [_DURATION_UNITS.get(unit) for _, unit in parts]
            if (not parts or _DURATION_PART.sub("", compact).strip() or None in units
                    or len(set(units)) != len(units)):
                raise error
            seconds = sum(float(n) * u for (n, _), u in zip(parts, units))
    else:
        seconds = float(value) * 60
    if not math.isfinite(seconds) or seconds < 0:
        raise error
    if seconds == 0:
        if allow_zero:
            return 0.0
        raise ValueError(f"timing.{key} must be longer than 0 ({hint}); got {value!r}")
    if not DURATION_MIN_SECONDS <= seconds <= DURATION_MAX_SECONDS:
        raise ValueError(f"timing.{key} must lie between {DURATION_MIN_SECONDS} s and "
                         f"{DURATION_MAX_SECONDS // 86400} days; got {value!r}")
    return seconds


def config_window_duration(cfg: dict, kind: str = "wartime"):
    """Length of a tunnel window of ``kind`` in seconds, or ``None`` for ``until_finished``.

    ``kind`` is ``replay`` (``timing.replay_duration``), ``dnsexfiltrator``
    (``timing.dnsexfiltrator_duration``) or ``wartime``
    (``timing.wartime_duration``: the default of the other two, ``until_finished``
    if unset). A value is a duration (``20m``, ``5h``, ``1h30m`` or a plain number of
    minutes, see ``parse_duration()``) or ``until_finished``:

    * replay window: minutes: runs exactly that long; ``until_finished``: ends
      once its pcap has been replayed.
    * DNSExfiltrator window: minutes: an upper bound, it still ends early once
      the file has arrived (``stop_on_transfer_complete``); ``until_finished``:
      no timer, ends once the file has arrived or the client has exited without it.

    Raises:
        ValueError: For any other value.
    """
    key = WINDOW_DURATION_KEYS[kind]
    value = cfg_safe_get(cfg, ["timing", key])
    if value is None and kind != "wartime":
        return config_window_duration(cfg, "wartime")
    if value is None:
        return None  # until_finished
    return parse_duration(value, key, allow_until_finished=True)


def config_wartime_duration(cfg: dict):
    """``timing.wartime_duration`` in seconds (``None``: until finished), see ``config_window_duration()``."""
    return config_window_duration(cfg, "wartime")


def benign_window_duration(cfg: dict) -> float:
    """Length of the benign-only window in seconds; 0 means no such window.

    The benign-only window (``timing.benign_only_duration``, a duration such as ``30m``, see ``parse_duration()``) runs
    between peacetime and the tunnel windows. It is a wartime window without
    tunnel traffic: only the benign replay runs, so every alarm
    is a false positive and it measures the FPR without adversarial load.

    Raises:
        ValueError: If the duration is negative.
    """
    value = cfg_safe_get(cfg, ["timing", "benign_only_duration"], 0)
    return parse_duration(value if value is not None else 0, "benign_only_duration", allow_zero=True)


def tunnel_windows_planned(cfg: dict) -> bool:
    """Whether tunnel windows follow peacetime (and the benign-only window).

    False only for a benign-only run: a benign-only window and neither tunnel
    replay nor DNSExfiltrator. Without a benign-only window a tunnel window
    always runs: the replay, the DNSExfiltrator configurations, or a single
    ``wartime`` window for a tool started by hand.
    """
    if not benign_window_duration(cfg):
        return True
    return bool(cfg_safe_get(cfg, ["traffic", "tunnel", "replay"], False)
                or cfg_safe_get(cfg, ["dnsexfiltrator", "enabled"], False))


def add_false_alarm_rates(results: list, window_seconds: float) -> None:
    """Add ``fp_domains_per_hour``: falsely flagged domains per hour of the window."""
    hours = (window_seconds or 0) / 3600
    for result in results or []:
        result["fp_domains_per_hour"] = (result.get("fp") or 0) / hours if hours > 0 else None


def add_leak_shares(results: list, counts: dict) -> None:
    """Add ULV% and DLV% to every detector result.

    ``ulv_percent`` is how much of the exfiltrated file left before the
    detector's alarm. In DNSExfiltrator mode it is exact: ``net_up_bytes`` (file
    bytes of the data chunks before the alarm) over the file size the tool
    announced (``ulv_basis: "file"``). Where the net leak is the Paxson bound
    (tunnel replays, ``net_volume_method: "paxson_bound"``) it is that bound
    over the bound of all tunnel queries of the window (``ulv_basis:
    "paxson_bound"``), so ULV % always relates the net leak to the whole.
    Otherwise it is the share of the window's raw tunnel uplink payload (query
    names) that passed before the alarm (``ulv_basis: "tunnel_payload"``). ``dlv_percent``
    is the raw share for the downlink (answer records). ``paxson_ulv_percent``
    is the detector's Paxson bound over the window's (``paxson_bound_bytes``).
    Allowlisted tunnel traffic never raises an alarm, so it counts as leaked.
    ``None`` when there is nothing to relate to.
    """
    up, down = counts.get("tunnel_up_bytes", 0), counts.get("tunnel_down_bytes", 0)
    file_bytes = counts.get("exfil_file_bytes") or counts.get("exfil_file_bytes_server")
    paxson_total = counts.get("paxson_bound_bytes")
    for result in results or []:
        lv_up = (result.get("traffic_volume_up_bytes") or 0) + (result.get("allowlisted_tunnel_up_bytes") or 0)
        lv_down = (result.get("traffic_volume_down_bytes") or 0) + (result.get("allowlisted_tunnel_down_bytes") or 0)
        if result.get("net_up_bytes") is not None and file_bytes:
            result["ulv_percent"] = min(100.0, 100.0 * result["net_up_bytes"] / file_bytes)
            result["ulv_basis"] = "file"
        elif result.get("net_volume_method") == "paxson_bound" and paxson_total:
            result["ulv_percent"] = min(100.0, 100.0 * result["net_up_bytes"] / paxson_total)
            result["ulv_basis"] = "paxson_bound"
        else:
            result["ulv_percent"] = min(100.0, 100.0 * lv_up / up) if up else None
            result["ulv_basis"] = "tunnel_payload"
        result["dlv_percent"] = min(100.0, 100.0 * lv_down / down) if down else None
        if result.get("paxson_up_bytes") is not None:
            result["paxson_ulv_percent"] = (min(100.0, 100.0 * result["paxson_up_bytes"] / paxson_total)
                                            if paxson_total else None)


def net_volume_check(counts: dict, transfer_completed) -> str:
    """Compare the decoded data of a window with the file size the tools report.

    Returns ``"match"`` (the unique data chunks add up to the announced size),
    ``"mismatch"``, ``"incomplete"`` (the transfer did not finish in the
    window) or ``"unknown"`` (no decoded volume or no size).
    """
    net, size = counts.get("tunnel_net_up_bytes"), counts.get("exfil_file_bytes") or counts.get("exfil_file_bytes_server")
    if net is None or not size:
        return "unknown"
    if net == size:
        return "match"
    return "incomplete" if transfer_completed is False or net < size else "mismatch"


def exfil_payload_for(config: dict):
    """``DNSExfilPayload`` for a configuration, or ``None`` (with a warning) for an unknown encoding."""
    try:
        return DNSExfilPayload(config.get('encoding'))
    except ValueError as e:
        logger.warning(f"[!] {e}: net exfiltration volume falls back to the expansion-factor estimate")
        return None


_SERVER_FILE_SIZE = re.compile(rb"File size: ([0-9]+) bytes")


def server_reported_file_size(start_offset: int):
    """File size the DNSExfiltrator server reported for this configuration (server log from ``start_offset``)."""
    try:
        with open(SERVER_LOG, "rb") as f:
            f.seek(start_offset)
            sizes = _SERVER_FILE_SIZE.findall(re.sub(rb"\x1b\[[0-9;]*m", b"", f.read()))
    except OSError:
        return None
    return int(sizes[-1]) if sizes else None


def build_and_save_metadata(
    results_file: Path,
    results: list,
    logcount: int,
    tunnel_count: int,
    seen_tunnels: set,
    alldomains: set,
    start_timestamp: datetime,
    end_timestamp: datetime,
    wartime_duration: float,
    peacetime_duration: float,
    tunneling_domains_set: set,
    tunneling_enabled: bool,
    tunneling_pcap: str,
    tunneling_pps,
    server_ip: str,
    public_resolver: str,
    cfg: dict,
    counts: dict = None,
    status: str = "completed",
    status_reason: str = "",
    dnsexfil_config: dict = None,
    config_name: str = "wartime",
    wartime_end: dict = None,
):
    """Build metadata, save the results file and record it in the run report.

    ``tunnel_percentage`` is the share of tunneling queries among all queries;
    responses are counted separately in ``counts``.
    """
    counts = counts or {}
    paxson_metadata = counts.pop("paxson_metadata", None)
    add_leak_shares(results, counts)
    total_queries = counts.get("total_queries", 0)
    tunnel_queries = counts.get("tunnel_queries", 0)
    tunnel_percentage = (tunnel_queries / total_queries * 100) if total_queries > 0 else 0
    
    benign_enabled = bool(cfg_safe_get(cfg, ["traffic", "benign", "enabled"], False))
    benign_pcap = cfg_safe_get(cfg, ["traffic", "benign", "pcap"], "")
    benign_pps = cfg_safe_get(cfg, ["traffic", "benign", "pps"])
    
    metadata = {
        "experiment": {
            "name": cfg_safe_get(cfg, ['global', 'name'], 'unknown'),
            "description": cfg_safe_get(cfg, ['global', 'description']),
            "subdomain_case": config_subdomain_case(cfg),
            "start_timestamp": start_timestamp.isoformat(),
            "end_timestamp": end_timestamp.isoformat(),
            "wartime_duration": format_duration(wartime_duration),
            "peacetime_duration": format_duration(peacetime_duration),
            "actual_runtime": format_duration((end_timestamp - start_timestamp).total_seconds()),
        },
        "traffic_config": {
            "benign": {
                "enabled": benign_enabled,
                "pcap": benign_pcap,
                "pps": benign_pps,
            },
            "tunnel": {
                "replay_enabled": tunneling_enabled,
                "pcap": tunneling_pcap,
                "pps": tunneling_pps,
                "tunneling_domains": list(tunneling_domains_set),
                "tunneling_domains_seen": list(seen_tunnels),
                "tunnel_server_ip": server_ip,
            },
            "pcap_path": cfg_safe_get(cfg, ['traffic', 'pcap_path'], ''),
        },
        "dataset_statistics": {
            "total_loglines": logcount,
            "tunnel_loglines": tunnel_count,
            "total_queries": total_queries,
            "total_responses": counts.get("total_responses", 0),
            "tunnel_queries": tunnel_queries,
            "tunnel_responses": counts.get("tunnel_responses", 0),
            "tunnel_percentage": tunnel_percentage,
            "tunnel_up_bytes": counts.get("tunnel_up_bytes", 0),
            "tunnel_down_bytes": counts.get("tunnel_down_bytes", 0),
            **{key: counts[key] for key in (
                "tunnel_net_up_bytes", "tunnel_data_queries", "tunnel_init_queries", "tunnel_dilution_queries",
                "tunnel_retried_queries", "exfil_file_bytes", "exfil_file_bytes_server", "init_encoding",
                "source_file_bytes", "net_volume_check", "window_seconds", "tunnel_net_method",
                "paxson_bound_bytes", "paxson_tunnel_queries", "paxson_one_transfer",
                "tunnel_active_seconds", "exfil_rate_bytes_per_s", "net_rate_bytes_per_s", "paxson_net_ratio",
                "paxson_by_domain", "paxson_groups", "dropped_lines", "dropped_queries", "dropped_tunnel_lines",
                "dropped_other_domains_lines", "dropped_names") if key in counts},
            "unique_domains": len(alldomains),
            "logfile": str(LOGFILE)
        },
        "global_config": {
            "public_resolver": public_resolver,
            "detector_path": str(DETECTOR_PATH)
        },
        "complete_config": cfg,
        "window_type": "benign_only" if config_name == BENIGN_WINDOW else "tunnel",
        "dnsexfiltrator_config": dnsexfil_config,
        "run_info": get_run_info(),
        "run_status": {"status": status, "reason": status_reason},
        "wartime_end": wartime_end,
        "paxson_bound": paxson_metadata,
    }
    save_results(str(results_file), results, metadata)
    get_report(cfg).record_config(
        config_name, status, status_reason, results_file, results=results,
        dataset_statistics=metadata["dataset_statistics"], dnsexfil_config=dnsexfil_config,
        started=start_timestamp, finished=end_timestamp, wartime_end=wartime_end,
    )


_RUN_INFO = None


def _command_output(cmd: list) -> str:
    """Return the stripped stdout of a command, or an empty string on failure."""
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=10, cwd=PROJECT_ROOT)
        return result.stdout.strip() if result.returncode == 0 else ""
    except Exception:
        return ""


def get_run_info() -> dict:
    """Collect code and tool versions for reproducibility (cached per run).

    Returns:
        dict: git commit and dirty flag, Python version, versions of the Python
        libraries the harness depends on, and Docker / Docker Compose versions.
        Unavailable values are empty strings.
    """
    global _RUN_INFO
    if _RUN_INFO is None:
        try:
            from importlib.metadata import version as _pkg_version
        except ImportError:  # pragma: no cover
            _pkg_version = None
        libraries = {}
        for package in ("tldextract", "fqdn", "PyYAML", "pyppmd", "dnspython"):
            try:
                libraries[package] = _pkg_version(package) if _pkg_version else ""
            except Exception:
                libraries[package] = ""
        _RUN_INFO = {
            "git_commit": _command_output(["git", "rev-parse", "HEAD"]),
            "git_dirty": bool(_command_output(["git", "status", "--porcelain", "--untracked-files=no"])),
            "python_version": sys.version.split()[0],
            "libraries": libraries,
            "docker_version": _command_output(["docker", "--version"]),
            "docker_compose_version": _command_output(["docker", "compose", "version", "--short"]),
        }
    return _RUN_INFO


def save_status_result(cfg: dict, config_name: str, status: str, reason: str, dnsexfil_config: dict = None) -> Path:
    """Write a results file for a configuration that produced no measurements.

    Every requested configuration leaves a results file, so gaps in a sweep
    are visible in the data and not only in the console log.

    Args:
        cfg: Complete experiment configuration.
        config_name: Name of the DNSExfiltrator configuration (or "wartime").
        status: "skipped" (never started) or "failed" (error while starting).
        reason: Human-readable reason.
        dnsexfil_config: The DNSExfiltrator configuration, if any.

    Returns:
        Path: The written results file.
    """
    report = get_report(cfg)
    name = cfg_safe_get(cfg, ['global', 'name'], 'experiment')
    results_file = report.config_file(config_name)
    metadata = {
        "experiment": {
            "name": name,
            "description": cfg_safe_get(cfg, ['global', 'description']),
            "config_name": config_name,
            "timestamp": datetime.now().isoformat(),
        },
        "complete_config": cfg,
        "dnsexfiltrator_config": dnsexfil_config,
        "run_info": get_run_info(),
        "run_status": {"status": status, "reason": reason},
    }
    logger.warning(f"[!] Configuration {config_name} {status}: {reason}")
    save_results(str(results_file), [], metadata)
    report.record_config(config_name, status, reason, results_file, dnsexfil_config=dnsexfil_config)
    return results_file


def start_run_report(cfg: dict) -> RunReport:
    """Create the run directory in ``RESULTS_DIR`` and mirror the console log into it."""
    global REPORT
    close_run_report()
    REPORT = RunReport(
        RESULTS_DIR,
        name=cfg_safe_get(cfg, ['global', 'name'], 'experiment'),
        description=cfg_safe_get(cfg, ['global', 'description']),
        run_info=get_run_info(),
        complete_config=cfg,
    )
    logger.addHandler(ReportLogHandler(REPORT))
    return REPORT


def get_report(cfg: dict) -> RunReport:
    """Return the current run report, creating one if none is active."""
    return REPORT or start_run_report(cfg)


def close_run_report() -> None:
    """Stop mirroring the console log into the run directory."""
    for handler in list(logger.handlers):
        if isinstance(handler, ReportLogHandler):
            logger.removeHandler(handler)
            handler.close()


def set_phase(phase: str, detail: str = "") -> None:
    """Record the current phase in the run report, if there is one."""
    if REPORT is not None:
        REPORT.set_phase(phase, detail)


def set_current(**fields) -> None:
    """Merge ``fields`` into run.json's ``current`` (the running configuration); no fields clears it."""
    if REPORT is None:
        return
    current = dict(REPORT.state.get("current") or {}, **fields) if fields else None
    REPORT.update(current=current)


class RunControl:
    """Requests from the dashboard: skip the running configuration or stop the run.

    A request that arrives while no wartime window is open (server start,
    peacetime) is applied when the next window opens; a stop also ends
    peacetime and skips every remaining configuration.

    ``handle()`` runs in the ControlWatcher thread, ``open_window()`` and
    ``close_window()`` in the main thread; one lock keeps the window state
    and the pending skip consistent between them, so a request is never
    lost while a window opens or closes.
    """

    def __init__(self):
        self.stop_requested = threading.Event()
        self._lock = threading.Lock()
        self._skip_pending = False
        self._window_open = False

    def handle(self, action: str) -> None:
        """Apply a dashboard request (``stop_run`` or ``skip_config``)."""
        with self._lock:
            if action == "stop_run":
                logger.warning("[!] Dashboard: stop requested - evaluating the current window, then ending the run")
                self.stop_requested.set()
                peacetime_stop_event.set()
                if self._window_open:
                    request_wartime_stop("user_stop")
            elif action == "skip_config":
                if REPORT is not None and REPORT.state.get("phase") == "wartime":
                    logger.warning("[!] Dashboard: skipping the running configuration")
                    if self._window_open:
                        request_wartime_stop("user_skip")
                    else:
                        self._skip_pending = True
                else:
                    logger.info("[i] Dashboard: skip ignored - no wartime window is running")

    def open_window(self) -> None:
        """Arm a new wartime window and apply requests made before it opened."""
        with self._lock:
            reset_wartime_stop()
            self._window_open = True
            if self.stop_requested.is_set():
                request_wartime_stop("user_stop")
            elif self._skip_pending:
                self._skip_pending = False
                request_wartime_stop("user_skip")

    def close_window(self) -> None:
        """Mark the window as closed; a skip still pending is dropped."""
        with self._lock:
            self._window_open = False
            self._skip_pending = False


RUN_CONTROL = RunControl()
MONITORS = []  # MetricsSampler, ControlWatcher of the current run
USER_END_REASONS = {"user_skip": "skipped from the dashboard", "user_stop": "run stopped from the dashboard"}


def start_monitoring(tunneling_domains) -> None:
    """Start the metrics sampler and the dashboard control watcher for the run."""
    stop_monitoring()
    sampler = MetricsSampler(REPORT, LOGFILE, {normalize_name(d) for d in tunneling_domains},
                             MONITORED_CONTAINERS).start()
    MONITORS[:] = [sampler, ControlWatcher(REPORT, RUN_CONTROL.handle).start()]


def stop_monitoring() -> None:
    for monitor in MONITORS:
        monitor.stop()
    MONITORS.clear()


def watch_exfil(server_log_offset=None) -> None:
    """Follow the transfer progress of the running configuration in the metrics."""
    if MONITORS:
        MONITORS[0].watch_exfil(SERVER_LOG if server_log_offset is not None else None, server_log_offset or 0)


# Default values for every DNSExfiltrator configuration.
DNSEXFIL_DEFAULTS = {
    'file': '/data/synthetic_cc_data_100.csv',
    'password': 'tunframe',
    'throttle': 10,
    'throttle_random': 0,
    'label_max_size': 63,
    'encoding': 'base32',
    'dilution': 0,
    'domains': [],
    'expansion_factor': None,  # None: derive from 'encoding'
}
# Sweep-only parameters that set real parameters. domain_count: the first N
# domains of the sweep's ``domains`` pool (default: the baseline's domains).
VIRTUAL_SWEEP_PARAMETERS = ('domain_count',)
# Keys of a sweep block; 'domains' is the domain pool of a domain_count sweep.
SWEEP_KEYS = {'name', 'parameter', 'values', 'domains'}


def _check_dnsexfil_keys(where: str, keys) -> None:
    """Raise ValueError if a DNSExfiltrator config block uses unknown parameters."""
    unknown = sorted(set(keys) - set(DNSEXFIL_DEFAULTS) - {'name'})
    if unknown:
        raise ValueError(
            f"Unknown DNSExfiltrator parameter(s) in {where}: {unknown}. "
            f"Valid parameters: {sorted(DNSEXFIL_DEFAULTS)}"
        )


# Keys that older docs or configs used but the code does not read.
# Renamed keys abort the run because ignoring them would silently change it.
RENAMED_CONFIG_KEYS = {
    ('timing', 'duration'): "use timing.wartime_duration (minutes)",
    ('detector', 'names'): "use detectors.active (list of detector directory names)",
}
IGNORED_CONFIG_KEYS = {
    ('traffic', 'tunnel', 'tunnel_server_ip'): "no longer needed: DNSExfiltrator domains are always forwarded "
                                               "to the dnsexfiltrator-server container (192.168.4.4)",
    ('traffic', 'tunnel', 'docker'): "live tunneling is configured in the dnsexfiltrator section",
    ('traffic', 'tunnel', 'toolname'): "not used",
    ('allowlist', 'local_allowlist_dir'): "saved per-detector allowlists are not supported; use a peacetime phase",
    ('traffic', 'wildcard'): "wildcard pcaps are no longer supported; merge such traffic into the benign pcap",
}


# Every key main.py reads. None marks a mapping whose keys are validated elsewhere
# (dnsexfiltrator.baseline: _check_dnsexfil_keys) or a list (sweeps, profiles).
KNOWN_CONFIG_KEYS = {
    'global': {'name': None, 'description': None, 'public_resolver': None, 'subdomain_case': None},
    'detectors': {'active': None},
    'timing': {'wartime_duration': None, 'replay_duration': None, 'dnsexfiltrator_duration': None,
               'peacetime_duration': None, 'benign_only_duration': None},
    'allowlist': {'global_allowlist_path': None},
    'traffic': {
        'pcap_path': None,
        'benign': {'enabled': None, 'pcap': None, 'pps': None},
        'tunnel': {'replay': None, 'pcap': None, 'pcaps': None, 'pps': None, 'tunneling_domains': None,
                   'expansion_factor': None},
    },
    'dnsexfiltrator': {'enabled': None, 'stop_on_transfer_complete': None, 'baseline': None,
                       'sweeps': None, 'profiles': None},
    'output': {'logdir': None},
    'metrics': {'paxson': {'compressors': None}},
}


def unknown_config_keys(cfg, known=KNOWN_CONFIG_KEYS, prefix=()) -> list:
    """Return the dotted paths of keys in ``cfg`` that ``main.py`` never reads.

    Renamed and ignored keys (see ``RENAMED_CONFIG_KEYS``, ``IGNORED_CONFIG_KEYS``)
    are reported by ``check_config_keys()`` itself and left out here.
    """
    if not isinstance(cfg, dict):
        return []
    reported = set(RENAMED_CONFIG_KEYS) | set(IGNORED_CONFIG_KEYS)
    unknown = []
    for key, value in cfg.items():
        path = prefix + (key,)
        if path in reported or any(path[:len(r)] == r for r in reported):
            continue
        if key not in known:
            unknown.append(".".join(map(str, path)))
        elif isinstance(known[key], dict):
            unknown.extend(unknown_config_keys(value, known[key], path))
    return unknown


def check_config_keys(cfg: dict) -> None:
    """Reject renamed configuration keys and warn about ignored and unknown ones.

    Args:
        cfg: Configuration dictionary.

    Raises:
        ValueError: If a renamed key (for example ``timing.duration``) is set.
    """
    _missing = object()
    errors = []
    for path, hint in RENAMED_CONFIG_KEYS.items():
        if cfg_safe_get(cfg, list(path), _missing) is not _missing:
            errors.append(f"'{'.'.join(path)}' is not supported: {hint}")
    if errors:
        raise ValueError("Invalid configuration:\n  " + "\n  ".join(errors))
    for path, hint in IGNORED_CONFIG_KEYS.items():
        if cfg_safe_get(cfg, list(path), _missing) is not _missing:
            logger.warning(f"[!] Config key '{'.'.join(path)}' is ignored: {hint}")
    for path in unknown_config_keys(cfg):
        logger.warning(f"[!] Unknown config key '{path}' is ignored (typo?); see documentation/configuration.md")


def resolve_results_dir(cfg: dict) -> Path:
    """Return the results directory from ``output.logdir`` (default ``results``).

    Relative paths are resolved against the directory of ``config.yaml``.
    """
    logdir = Path(cfg_safe_get(cfg, ['output', 'logdir'], 'results') or 'results')
    return logdir if logdir.is_absolute() else (CONFIG_PATH.parent / logdir).resolve()


# Fixed address of the dnsexfiltrator-server container (docker/docker-compose.yml): the simulated
# TLD forwards the DNSExfiltrator domains there.
DNSEXFIL_SERVER_IP = "192.168.4.4"


def validate_dnsexfil_domains(configs: list) -> list:
    """Check the domains of every DNSExfiltrator config; return all of them.

    These domains (and only these) are routed to the tunnel server in the
    BIND configs of resolver, root and TLD, and each configuration's domains
    are its ground truth. ``traffic.tunnel.tunneling_domains`` is not used
    here: it only declares the tunnel domains of the replayed pcap.

    Args:
        configs: Filled DNSExfiltrator configurations.

    Returns:
        list: Every domain used by a configuration, normalised, in first-use order.

    Raises:
        ValueError: If a config has no domains or a domain is not a registered
            domain (eTLD+1).
    """
    routed, problems = [], []
    for config in configs:
        name = config.get('name', 'config')
        try:
            domains = normalize_tunneling_domains(config.get('domains') or [])
        except ValueError as e:
            problems.append(f"{name}: {e}")
            continue
        if not domains:
            problems.append(f"{name}: no domains configured")
        routed.extend(d for d in domains if d not in routed)
    if problems:
        raise ValueError("Invalid DNSExfiltrator domains:\n  " + "\n  ".join(problems))
    return routed


def get_dnsexfiltrator_configs(cfg: dict):
    """Get DNSExfiltrator configurations from config file.

    Builds the baseline, one config per sweep value and the predefined
    profiles. Sweeps and profiles inherit every value they do not set from the
    filled baseline; the baseline inherits from ``DNSEXFIL_DEFAULTS``.
    Unknown parameter names in the baseline, a sweep or a profile raise
    ValueError at startup.

    Args:
        cfg: Configuration dictionary

    Returns:
        list: List of dnsexfiltrator configurations

    Raises:
        ValueError: If a block uses an unknown parameter name.
    """
    dnsexfil_enabled = cfg_safe_get(cfg, ['dnsexfiltrator', 'enabled'], False)
    if not dnsexfil_enabled:
        logger.info("[+] DNSExfiltrator disabled")
        return []

    banner("DNSExfiltrator Configurations")

    def with_base(base: dict, overrides: dict) -> dict:
        """Deep-copy ``base`` and apply ``overrides`` on top."""
        filled = copy.deepcopy(base)
        filled.update(copy.deepcopy(overrides or {}))
        return filled

    configs = []

    # 1. Baseline (inherits DNSEXFIL_DEFAULTS)
    baseline_cfg = cfg_safe_get(cfg, ['dnsexfiltrator', 'baseline'], None) or {}
    _check_dnsexfil_keys("baseline", baseline_cfg)
    base_cfg = with_base(DNSEXFIL_DEFAULTS, baseline_cfg)
    base_cfg.pop('name', None)
    if baseline_cfg:
        logger.info("[+] Processing baseline configuration")
        configs.append(with_base(base_cfg, {'name': 'baseline', '_group': 'Baseline', '_kind': 'baseline'}))

    # 2. Sweeps (inherit the filled baseline)
    sweeps = cfg_safe_get(cfg, ['dnsexfiltrator', 'sweeps'], []) or []
    for sweep in sweeps:
        sweep_name = sweep.get('name', 'unnamed_sweep')
        unknown = sorted(set(sweep) - SWEEP_KEYS)
        if unknown:
            raise ValueError(f"Unknown key(s) in sweep '{sweep_name}': {unknown}. Valid keys: {sorted(SWEEP_KEYS)}")
        if not isinstance(sweep.get('values'), list) or not sweep['values']:
            raise ValueError(f"Sweep '{sweep_name}' needs a non-empty list 'values'")
        parameter = sweep.get('parameter', '')
        if parameter not in DNSEXFIL_DEFAULTS and parameter not in VIRTUAL_SWEEP_PARAMETERS:
            raise ValueError(
                f"Unknown sweep parameter '{parameter}' in sweep '{sweep_name}'. "
                f"Valid parameters: {sorted(DNSEXFIL_DEFAULTS) + list(VIRTUAL_SWEEP_PARAMETERS)}"
            )
        pool = list(sweep.get('domains') or base_cfg.get('domains') or [])
        for value in sweep.get('values', []):
            if parameter == 'domain_count':
                if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= len(pool):
                    raise ValueError(
                        f"Sweep '{sweep_name}': domain_count {value!r} needs an integer between 1 and "
                        f"{len(pool)} (the number of domains in its 'domains' pool)"
                    )
                sweep_config = with_base(base_cfg, {'domains': pool[:value]})
            else:
                sweep_config = with_base(base_cfg, {parameter: value})
            sweep_config['name'] = f"{sweep_name}_{parameter}_{value}"
            sweep_config['_group'] = sweep_name
            sweep_config['_kind'] = 'sweep'
            sweep_config['_parameter'] = parameter
            sweep_config['_value'] = value
            configs.append(sweep_config)
            logger.info(f"[+] Added sweep config: {sweep_config['name']} ({parameter}={value})")

    # 3. Profiles (inherit the filled baseline)
    profiles = cfg_safe_get(cfg, ['dnsexfiltrator', 'profiles'], []) or []
    for profile in profiles:
        profile_name = profile.get('name', 'unnamed_profile')
        _check_dnsexfil_keys(f"profile '{profile_name}'", profile)
        filled_profile = with_base(base_cfg, profile)
        filled_profile['name'] = profile_name
        filled_profile['_group'] = 'Profiles'
        filled_profile['_kind'] = 'profile'
        configs.append(filled_profile)
        logger.info(f"[+] Added profile: {profile_name}")

    # If no configurations were found, run the baseline values once
    if not configs:
        configs.append(with_base(base_cfg, {'name': 'default', '_group': 'Baseline', '_kind': 'baseline'}))
        logger.info("[+] Created default configuration")

    # Names identify a configuration in run.json, the dashboard and the report;
    # a second configuration with the same name would replace the first there.
    seen, duplicates = set(), []
    for config in configs:
        if config['name'] in seen and config['name'] not in duplicates:
            duplicates.append(config['name'])
        seen.add(config['name'])
    if duplicates:
        raise ValueError(f"Duplicate DNSExfiltrator configuration name(s): {duplicates}. "
                         "Every baseline, sweep value and profile needs its own name.")

    # Encodings and label sizes the client accepts and that leave room for data;
    # checked here so a run never starts a configuration the client would reject.
    problems = []
    for config in configs:
        name, encoding, size = config.get('name'), config.get('encoding'), config.get('label_max_size')
        if encoding not in DNSEXFIL_ENCODINGS:
            problems.append(f"{name}: encoding {encoding!r} is not one of {list(DNSEXFIL_ENCODINGS)}")
        elif isinstance(size, bool) or not isinstance(size, int) or not 1 <= size <= 63:
            problems.append(f"{name}: label_max_size {size!r} must be an integer from 1 to 63")
        elif dnsexfil_chunk_bytes(encoding, size) < 1:
            problems.append(f"{name}: label_max_size {size} leaves no room for data with {encoding} "
                            f"(minimum {min(l for l in range(1, 64) if dnsexfil_chunk_bytes(encoding, l) >= 1)})")
    if problems:
        raise ValueError("Invalid DNSExfiltrator configurations:\n  " + "\n  ".join(problems))

    logger.info(f"[+] Total DNSExfiltrator configurations: {len(configs)}")
    logger.info("="*60)

    return configs


class RunAborted(Exception):
    """The user declined to continue at a setup prompt."""


def missing_pcaps(cfg: dict) -> list:
    """Return ``(label, path)`` for every pcap the run replays that does not exist on the host.

    Checked: the benign pcap (``traffic.benign.enabled``) and the tunnel pcap
    (``traffic.tunnel.replay``: every replayed tunnel pcap), all relative to
    ``traffic.pcap_path``.
    """
    pcap_dir = PROJECT_ROOT / (cfg_safe_get(cfg, ['traffic', 'pcap_path']) or './pcaps')
    wanted = []
    if cfg_safe_get(cfg, ["traffic", "benign", "enabled"], False):
        wanted.append(("benign", cfg_safe_get(cfg, ["traffic", "benign", "pcap"], "")))
    try:
        replays = get_tunnel_replays(cfg)
    except ValueError:
        replays = []  # reported by run_setup()
    wanted.extend((f"tunnel ({r['name']})", r["pcap"]) for r in replays)
    return [(label, pcap_dir / pcap) for label, pcap in wanted if pcap and not (pcap_dir / pcap).is_file()]


def ask_yes_no(question: str) -> bool:
    """Ask on the console; ``False`` when there is no interactive console to ask on."""
    if not sys.stdin or not sys.stdin.isatty():
        logger.warning("[!] No interactive console to ask on - not continuing")
        return False
    try:
        answer = input(f"{question} [y/N] ")
    except EOFError:
        return False
    return answer.strip().lower() in ("y", "yes")


def confirm_missing_pcaps(cfg: dict, report: RunReport) -> None:
    """Warn about missing pcaps (console and dashboard) and ask whether to continue.

    Raises:
        RunAborted: the user did not confirm.
    """
    missing = missing_pcaps(cfg)
    if not missing:
        return
    for label, path in missing:
        text = f"{label.capitalize()} pcap not found: {path}"
        logger.warning(f"[!] WARNING: {text}")
        report.add_warning(text)
    logger.warning("[!] Without it the replay fails and that traffic is missing from the run")
    set_phase("setup", "missing pcap - waiting for confirmation in the console")
    if not ask_yes_no("[?] Continue anyway?"):
        raise RunAborted("missing pcap: " + ", ".join(str(path) for _, path in missing))
    logger.warning("[!] Continuing without the missing pcap(s)")
    report.add_warning("Run continued without the missing pcap(s)")
    set_phase("setup")


def run_setup(cfg: dict):
    """Setup phase: validate the config, load detectors, clean state, start docker containers.

    Everything that can reject the run (configuration, detectors, global
    allowlist) is checked before any container is touched.

    Returns:
        tuple: (wartime_duration, peacetime_duration, tunneling_domains, server_ip,
                public_resolver, global_allowlist, active_detectors, results_file,
                dnsexfil_configs)
    """
    global RESULTS_DIR
    check_config_keys(cfg)
    RESULTS_DIR = resolve_results_dir(cfg)
    report = start_run_report(cfg)
    logger.info(f"[+] Run directory: {report.dir}")

    # Load timing configuration (minutes); None: tunnel windows run until finished.
    wartime_duration = config_wartime_duration(cfg)
    replay_duration = config_window_duration(cfg, "replay")
    dnsexfil_duration = config_window_duration(cfg, "dnsexfiltrator")
    peacetime_duration_config = cfg_safe_get(cfg, ["timing", "peacetime_duration"], None)

    if peacetime_duration_config is None:
        # Default to wartime_duration / 3 (20 minutes when the windows run until finished)
        peacetime_duration = wartime_duration / 3 if wartime_duration is not None else DEFAULT_PEACETIME_UNTIL_FINISHED
    else:
        peacetime_duration = parse_duration(peacetime_duration_config, "peacetime_duration", allow_zero=True)

    # The tunneling domains of a replay only declare the tunnel domains of its
    # pcap (the ground truth of its window); they are read only when
    # traffic.tunnel.replay is set.
    # Fail fast (before DNS configs are generated) unless every entry is an eTLD+1.
    replays = get_tunnel_replays(cfg)
    replay_active = bool(replays)
    # Values that reach tcpreplay through a shell or the metrics: validate them before anything starts.
    benign_pcap_name = cfg_safe_get(cfg, ["traffic", "benign", "pcap"])
    if cfg_safe_get(cfg, ["traffic", "benign", "enabled"], False) and benign_pcap_name:
        validate_pcap_name(benign_pcap_name, "traffic.benign.pcap")
    parse_pps(cfg_safe_get(cfg, ["traffic", "benign", "pps"]), "traffic.benign.pps")
    parse_pps(cfg_safe_get(cfg, ["traffic", "tunnel", "pps"]), "traffic.tunnel.pps")
    parse_expansion_factor(cfg_safe_get(cfg, ["traffic", "tunnel", "expansion_factor"]), "traffic.tunnel.expansion_factor")
    replay_domains = []
    for replay in replays:
        replay_domains += [d for d in replay["tunneling_domains"] if d not in replay_domains]
    if not replay_active and (cfg_safe_get(cfg, ["traffic", "tunnel", "tunneling_domains"])
                              or cfg_safe_get(cfg, ["traffic", "tunnel", "pcaps"])):
        logger.info("[i] traffic.tunnel.tunneling_domains / pcaps ignored: they are only used for the tunnel pcap replay")
    # The simulated TLD forwards the DNSExfiltrator domains to the server container.
    server_ip = DNSEXFIL_SERVER_IP
    public_resolver = cfg_safe_get(cfg, ['global', 'public_resolver'], '1.1.1.1')
    subdomain_case = config_subdomain_case(cfg)  # validate before anything starts
    config_paxson_compressors(cfg)
    global_allowlist_path = cfg_safe_get(cfg, ['allowlist', 'global_allowlist_path'])
    active_detectors_list = cfg_safe_get(cfg, ['detectors', 'active'], None)
    
    if global_allowlist_path is None:
        global_allowlist_path = ""
    
    # Get DNSExfiltrator configurations to calculate total duration, and make
    # sure every config domain is routed to the simulated DNS hierarchy.
    # Optional benign-only window between peacetime and the tunnel windows.
    benign_seconds = benign_window_duration(cfg)
    tunnel_windows = tunnel_windows_planned(cfg)
    dnsexfil_configs = get_dnsexfiltrator_configs(cfg)
    # Only DNSExfiltrator domains are routed to the tunnel server (BIND configs).
    routed_domains = validate_dnsexfil_domains(dnsexfil_configs)
    # Paxson bound: letter case must be decidable for every configuration (raises otherwise);
    # explicit expansion factors must be numbers > 0.
    for c in dnsexfil_configs:
        window_case(c.get('domains') or [], subdomain_case, "dnsexfiltrator", c.get('encoding'))
        config_expansion_factor(c)
    # Every known tunnel domain: ground truth of the replay window, peacetime and
    # benign-only warnings, tunnel marking in the live metrics.
    tunneling_domains = replay_domains + [d for d in routed_domains if d not in replay_domains]
    # Window names that are not DNSExfiltrator configurations.
    for reserved, used in ((BENIGN_WINDOW, benign_seconds), *((r["name"], True) for r in replays)):
        if used and any(c['name'] == reserved for c in dnsexfil_configs):
            raise ValueError(f"DNSExfiltrator configuration name '{reserved}' is reserved")
    for replay in replays:
        if replay["name"] in (BENIGN_WINDOW, "wartime"):
            raise ValueError(f"Tunnel replay name '{replay['name']}' is reserved")
    # Windows: benign-only -> tunnel replay -> DNSExfiltrator configurations;
    # a single "wartime" window when none of them is enabled.
    fallback_window = tunnel_windows and not replay_active and not dnsexfil_configs
    if wartime_duration is None and fallback_window:
        raise ValueError(f"timing.wartime_duration: {UNTIL_FINISHED} needs a tunnel replay or DNSExfiltrator "
                         "(a window for a tool started by hand has nothing to finish); set it in minutes")
    if (dnsexfil_duration is None and dnsexfil_configs
            and cfg_safe_get(cfg, ['dnsexfiltrator', 'stop_on_transfer_complete'], True) is False):
        raise ValueError(f"timing.dnsexfiltrator_duration: {UNTIL_FINISHED} ends DNSExfiltrator windows when the file "
                         "has arrived; it cannot be combined with dnsexfiltrator.stop_on_transfer_complete: false")
    report.set_planned_configs(([BENIGN_WINDOW] if benign_seconds else []) + [r["name"] for r in replays]
                               + [c['name'] for c in dnsexfil_configs] + (["wartime"] if fallback_window else []))
    benign_group = [{"name": BENIGN_WINDOW, "group": "Benign-only", "kind": "benign_only",
                     "parameter": None, "value": None}] if benign_seconds else []
    replay_group = [{"name": r["name"], "group": "Tunnel replay", "kind": "replay",
                     "parameter": "pcap", "value": r["pcap"]} for r in replays]
    report.update(mode="tunnel" if tunnel_windows else "benign_only", config_groups=benign_group + replay_group + [
        {"name": c['name'], "group": c.get('_group', 'Baseline'), "kind": c.get('_kind', 'baseline'),
         "parameter": c.get('_parameter'), "value": c.get('_value')}
        for c in dnsexfil_configs
    ])
    report.update(timing={"wartime_duration": wartime_duration, "replay_duration": replay_duration,
                          "dnsexfiltrator_duration": dnsexfil_duration, "peacetime_duration": peacetime_duration,
                          "benign_only_duration": benign_seconds})
    
    # Calculate total estimated duration (upper bound: every window runs to its timer)
    tunnel_window_count = len(replays) + len(dnsexfil_configs) + int(fallback_window)
    window_lengths = ([replay_duration] * len(replays) + [dnsexfil_duration] * len(dnsexfil_configs)
                      + [wartime_duration] * int(fallback_window))
    total_estimated_duration = (peacetime_duration + benign_seconds + sum(window_lengths)
                                if None not in window_lengths else None)
    
    banner("EXPERIMENT SETUP")
    logger.info(f"[+] Experiment: {cfg_safe_get(cfg, ['global', 'name'], '')}")
    logger.info(f"[+] Peacetime Duration: {format_duration(peacetime_duration)}")
    logger.info(f"[+] Subdomain case for the detectors: {subdomain_case}")
    if benign_seconds:
        logger.info(f"[+] Benign-only window: {format_duration(benign_seconds)} "
                    + ("(before the tunnel windows)" if tunnel_windows else "(benign-only run: no tunnel windows)"))
        if not cfg_safe_get(cfg, ["traffic", "benign", "enabled"], False):
            logger.warning("[!] Benign-only window without benign replay: only external DNS traffic is evaluated")
    
    if replays:
        logger.info(f"[+] Replay window duration: {format_duration(replay_duration)}"
                    + (" (until the pcap has been replayed)" if replay_duration is None else ""))
    if dnsexfil_configs:
        logger.info(f"[+] DNSExfiltrator window duration: {format_duration(dnsexfil_duration)}"
                    + (" (until the file has arrived)" if dnsexfil_duration is None
                       else " (upper bound)" if cfg_safe_get(cfg, ['dnsexfiltrator', 'stop_on_transfer_complete'], True)
                       else ""))
    if fallback_window:
        logger.info(f"[+] Wartime Duration: {format_duration(wartime_duration)}")
    for replay in replays:
        logger.info(f"[+] Tunnel replay window {replay['name']}: {replay['pcap']} "
                    f"(tunneling domains: {', '.join(replay['tunneling_domains'])})")
    if dnsexfil_configs:
        logger.info(f"[+] Number of DNSExfiltrator configs: {len(dnsexfil_configs)}")
    
    logger.info(f"[+] Total Estimated Duration: {format_duration(total_estimated_duration)}"
                if total_estimated_duration is not None
                else "[+] Total Estimated Duration: unknown (tunnel windows run until finished)")
    logger.info("="*60)

    # Load the detectors and the global allowlist now, so a missing detector or
    # allowlist aborts the run before any container is started.
    logger.info("[+] Loading detectors...")
    active_detectors = load_detectors(DETECTOR_PATH, active_detectors_list)
    logger.info(f"\n{len(active_detectors)} detectors loaded: {[type(d).__name__ for d in active_detectors]}\n")
    global_allowlist = load_global_allowlist(global_allowlist_path, base_dir=CONFIG_PATH.parent)
    # Last check before containers are touched: it may wait for the user.
    confirm_missing_pcaps(cfg, report)

    results_file = report.config_file("wartime")
    
    # Ensure docker is stopped before cleaning up
    logger.info("[+] Ensuring clean state...")
    compose_down()
    
    # Clear old logfile. This is the only truncation: the collector container
    # is stopped at this point. During a run, phases read from byte offsets.
    LOGFILE.parent.mkdir(parents=True, exist_ok=True)
    if LOGFILE.exists():
        file_size = LOGFILE.stat().st_size / (1024*1024)
        logger.info(f"[+] Clearing old logfile ({file_size:.1f} MB)")
        LOGFILE.write_text("")
    else:
        LOGFILE.touch()
    clear_tool_logs()

    write_docker_env(PROJECT_ROOT / (cfg_safe_get(cfg, ['traffic', 'pcap_path']) or './pcaps'))
    generate_all_configs(routed_domains, server_ip, public_resolver, CONFIG_TEMPLATE_DIR, DOCKER_PATH)
    
    logger.info("[+] Starting docker compose")
    compose_up("essential")
    time.sleep(5)
    start_monitoring(tunneling_domains)

    return (
        wartime_duration, peacetime_duration, tunneling_domains, server_ip,
        public_resolver, global_allowlist, active_detectors, results_file,
        dnsexfil_configs
    )


def run_peacetime_phase(
    peacetime_duration: float,
    tunneling_domains_set: set,
    global_allowlist: set,
    active_detectors: list,
    log_generator,
    cfg: dict,
):
    """Peacetime phase: replay benign traffic and feed it to the detectors.

    The detectors and the global allowlist are loaded by ``run_setup()``;
    ``generate_allowlists()`` turns the peacetime alarms into allowlists afterwards.

    Returns:
        tuple: (active_detectors, global_allowlist, tunneling_domains_set,
                alldomains, peace_logcount, start_timestamp, peacetime_packets)
    """
    start_timestamp = datetime.now()

    benign_enabled = bool(cfg_safe_get(cfg, ["traffic", "benign", "enabled"], False))
    benign_pcap = cfg_safe_get(cfg, ["traffic", "benign", "pcap"], "")
    benign_pps = cfg_safe_get(cfg, ["traffic", "benign", "pps"])

    # The benign replay starts here only if there is a peacetime phase; with
    # peacetime disabled it is started by every wartime window.
    if peacetime_duration:
        if benign_enabled:
            managed_replay_start("benign", benign_pcap, benign_pps)
            logger.info(f"[+] Benign traffic started - running for {format_duration(peacetime_duration)}...")
        else:
            logger.info("[+] No benign traffic - waiting for external DNS traffic or wartime...")

    alldomains = set()
    peace_logcount = 0

    # PEACETIME
    if peacetime_duration:
        banner("PEACETIME PHASE - Building Allowlist")
        logger.info(f"[+] Peacetime started: Running for {format_duration(peacetime_duration)}...")
        set_phase("peacetime")
        
        peacetime_stop_event.clear()
        peacetime_done.clear()
        
        # Start timer that will signal peacetime to stop
        peace_timer = PhaseTimer(peacetime_stop_event, peacetime_duration).start()
        try:
            # Run peacetime (will block until stop event is set)
            peace_logcount, alldomains = run_peacetime(active_detectors, log_generator, tunneling_domains_set,
                                                       subdomain_case=config_subdomain_case(cfg))
        finally:
            peace_timer.cancel()
        
        # run_peacetime() sets peacetime_done itself when it returns.
        if peacetime_done.is_set():
            logger.info("[+] Peacetime done!")

        logger.info("[+] Generating allowlists...")

    # Stop the peacetime replays and remember how far each pcap was replayed, so
    # wartime can resume right after the last peacetime packet (see
    # prepare_wartime_segment). Empty when there was no peacetime phase -> P=0 ->
    # wartime replays each pcap from packet 0.
    peacetime_packets = {}
    if peacetime_duration:
        managed_replay_stop_all()
        time.sleep(1)  # let tcpreplay flush its final "Actual: N packets" stats
        if benign_enabled:
            peacetime_packets["benign"] = managed_replay_packets_sent("benign")
        logger.info(f"[+] Peacetime replay stopped at (packets sent): {peacetime_packets}")

    return (
        active_detectors, global_allowlist, tunneling_domains_set,
        alldomains, peace_logcount, start_timestamp, peacetime_packets
    )


def _short_list(items, limit: int = 5) -> str:
    """Return up to ``limit`` items of a list, with a count of the rest."""
    items = sorted(items)
    shown = ", ".join(items[:limit])
    return shown + (f" (+{len(items) - limit} more)" if len(items) > limit else "")


STOP_REASON_LABELS = {
    "transfer_complete": "ended: transfer complete",
    "replay_complete": "ended: tunnel pcap replayed",
    "replay_ended": "ended: tunnel replay exited without statistics",
    "client_exited": "ended: DNSExfiltrator client exited (transfer incomplete)",
    "all_detected": "ended: all tunnels detected",
    "timer": "ended: timer",
    "log_ended": "ended: log ended",
    "interrupted": "ended: interrupted",
    "user_skip": "ended: skipped from the dashboard",
    "user_stop": "ended: run stopped from the dashboard",
}


def show_results(results, config_name=None, peacetime_logcount=0, wartime_duration=None, stop_reason=None,
                 benign_only=False):
    """Log a compact results table for one wartime window.

    Full per-detector results (alarm lists, leakage, timing) are in the
    window's file under ``configs/``; the console shows the headline numbers
    and up to five missed and falsely flagged domains per detector. A
    benign-only window (``benign_only``) shows false-positive figures only.
    """
    if not results:
        logger.info("\n[!] No results to display")
        return

    title = f"RESULTS - {config_name}" if config_name else "RESULTS"
    details = []
    if peacetime_logcount > 0:
        details.append(f"peacetime lines: {peacetime_logcount}")
    if wartime_duration:
        details.append(f"wartime: {format_duration(wartime_duration)}")
    if stop_reason:
        details.append(STOP_REASON_LABELS.get(stop_reason, f"ended: {stop_reason}"))
    banner(title + (f"  ({', '.join(details)})" if details else ""), width=96)

    if benign_only:
        logger.info(f"{'Detector':<18} {'FPR':>10} {'FP':>6} {'TN':>8} {'FP/h':>8} {'Allowlist':>10} {'Runtime':>8}")
        logger.info("-" * 96)
        sorted_results = sorted(results, key=lambda r: (r.get('fpr', 0), r.get('detector_name', '')))
        for r in sorted_results:
            per_hour = r.get('fp_domains_per_hour')
            logger.info(
                f"{r.get('detector_name', 'Unknown')[:18]:<18} {r.get('fpr', 0):>10.6f} {r.get('fp', 0):>6} "
                f"{r.get('tn', 0):>8} {(f'{per_hour:.1f}' if per_hour is not None else '-'):>8} "
                f"{r.get('allowlist_size', 0):>10} {r.get('runtime', 0):>7.1f}s"
            )
        for r in sorted_results:
            if r.get('false_positives_list'):
                logger.info(f"  {r.get('detector_name')}: false alarms {_short_list(r['false_positives_list'])}")
        logger.info("(benign-only window: no tunnel traffic, every alarm is a false positive)")
        logger.info("")
        return

    logger.info(f"{'Detector':<18} {'Prec':>6} {'Recall':>6} {'F1':>6} {'FPR':>8} "
                f"{'TP':>4} {'FP':>5} {'FN':>4} {'Leak up':>11} {'Leak down':>11} {'Runtime':>8}")
    logger.info("-" * 96)
    sorted_results = sorted(results, key=lambda r: r.get('f1', 0), reverse=True)
    for r in sorted_results:
        logger.info(
            f"{r.get('detector_name', 'Unknown')[:18]:<18} {r.get('precision', 0):>6.3f} {r.get('recall', 0):>6.3f} "
            f"{r.get('f1', 0):>6.3f} {r.get('fpr', 0):>8.5f} {r.get('tp', 0):>4} {r.get('fp', 0):>5} {r.get('fn', 0):>4} "
            f"{fmt_bytes(r.get('traffic_volume_up_bytes', 0)):>11} {fmt_bytes(r.get('traffic_volume_down_bytes', 0)):>11} "
            f"{r.get('runtime', 0):>7.1f}s"
        )
    for r in sorted_results:
        missed = r.get('false_negatives_list') or []
        false_alarms = r.get('false_positives_list') or []
        if missed:
            logger.info(f"  {r.get('detector_name')}: missed {_short_list(missed)}")
        if false_alarms:
            logger.info(f"  {r.get('detector_name')}: false alarms {_short_list(false_alarms)}")
    logger.info("")


def log_run_summary(report) -> None:
    """Log one line per configuration with each detector's F1 score (FPR for the benign-only window)."""
    configs = report.state.get("configs", [])
    detectors = []
    for config in configs:
        for row in config.get("detectors", []):
            if row["detector"] not in detectors:
                detectors.append(row["detector"])
    state = report.state
    banner(f"RUN SUMMARY - {state.get('name')} ({state.get('status')})", width=96)
    if not configs:
        logger.info("No configuration finished.")
        return
    logger.info(f"{'Configuration':<28} {'Status':<12}" + "".join(f" {d[:10]:>10}" for d in detectors))
    logger.info("-" * 96)
    for config in configs:
        # The benign-only window has no tunnel traffic: its F1 is meaningless, show its FPR.
        key, fmt = ("fpr", ">10.6f") if config["name"] == BENIGN_WINDOW else ("f1", ">10.3f")
        values = {row["detector"]: row.get(key) for row in config.get("detectors", [])}
        cells = "".join(f" {values[d]:{fmt}}" if values.get(d) is not None else f" {'-':>10}" for d in detectors)
        logger.info(f"{config['name'][:28]:<28} {config['status']:<12}{cells}")
        if config.get("reason") and config["status"] != "completed":
            logger.info(f"  {config['reason']}")
    if detectors:
        logger.info(f"(values: F1 per detector; FPR for {BENIGN_WINDOW})"
                    if any(c["name"] == BENIGN_WINDOW for c in configs) else "(values: F1 per detector)")


def run_wartime_phase(
    wartime_duration: float,
    peacetime_duration: float,
    tunneling_domains_set: set,
    global_allowlist: set,
    active_detectors: list,
    alldomains: set,
    start_timestamp: datetime,
    server_ip: str,
    public_resolver: str,
    cfg: dict,
    results_file: Path,
    dnsexfil_configs: list = None,
    results_sink: list = None,
    peacetime_packets: dict = None
):
    """Run every window after peacetime and save each one's results.

    Order: benign-only window (``timing.benign_only_duration``), tunnel pcap
    replay window (``traffic.tunnel.replay``), one window per DNSExfiltrator
    configuration; a single ``wartime`` window when none of them is enabled.

    Completed windows are appended to ``results_sink`` as soon as they finish,
    so the caller still has them after an interrupt. A window ended by Ctrl+C
    is evaluated, saved with status ``interrupted``, and the interrupt is then
    re-raised.
    """
    benign_seconds = benign_window_duration(cfg)
    tunnel_windows = tunnel_windows_planned(cfg)
    if not benign_seconds:
        banner("WARTIME PHASE")

    replays = get_tunnel_replays(cfg)
    tunneling_enabled = bool(replays)
    # Windows without their own tunnel pcap record the configured replays.
    tunneling_pcap = ", ".join(r["pcap"] for r in replays)
    tunneling_pps = cfg_safe_get(cfg, ["traffic", "tunnel", "pps"])
    dnsexfil_enabled = cfg_safe_get(cfg, ['dnsexfiltrator', 'enabled'], False)
    # Window lengths per kind (None: until finished), see config_window_duration().
    replay_duration = config_window_duration(cfg, "replay")
    dnsexfil_duration = config_window_duration(cfg, "dnsexfiltrator")
    # Until finished: DNSExfiltrator windows always end when the file has arrived.
    stop_on_transfer = dnsexfil_duration is None or bool(cfg_safe_get(cfg, ['dnsexfiltrator', 'stop_on_transfer_complete'], True))

    all_results = results_sink if results_sink is not None else []

    # Benign background traffic. It is started and stopped per
    # wartime window (managed_replay_*), each beginning at the packet after the
    # one peacetime stopped on: prepare_wartime_segment slices the already-shown
    # peacetime packets off the front once, here, and the window replays the
    # remaining segment. With no peacetime the segment is the whole pcap.
    peacetime_packets = peacetime_packets or {}
    host_pcap_dir = PROJECT_ROOT / (cfg_safe_get(cfg, ['traffic', 'pcap_path']) or './pcaps')

    benign_enabled = bool(cfg_safe_get(cfg, ["traffic", "benign", "enabled"], False))
    benign_pcap = cfg_safe_get(cfg, ["traffic", "benign", "pcap"], "")
    benign_pps = cfg_safe_get(cfg, ["traffic", "benign", "pps"])

    benign_wartime_pcap = (
        prepare_wartime_segment("benign", benign_pcap, peacetime_packets.get("benign", 0), host_pcap_dir)
        if benign_enabled else benign_pcap
    )

    def start_background_replays():
        """Start the benign replay for one wartime window, from the segment start."""
        if benign_enabled:
            managed_replay_start("benign", benign_wartime_pcap, benign_pps)

    # Window order: benign-only (optional) -> tunnel pcap replay (optional) ->
    # DNSExfiltrator configurations. Without any of them a single "wartime"
    # window runs (tunnel traffic from a tool started by hand, no ground truth).
    replay_window = tunneling_enabled
    dnsexfil_window_count = len(dnsexfil_configs) if dnsexfil_enabled and dnsexfil_configs else 0
    fallback_window = tunnel_windows and not replay_window and not dnsexfil_window_count
    # Window numbering for the dashboard.
    index_offset = 1 if benign_seconds else 0
    total_windows = index_offset + len(replays) + dnsexfil_window_count + int(fallback_window)

    def run_single_window(name: str, duration: float, window_file: Path, benign: bool,
                          log_offset: int, index: int, ground_truth: set, replay: dict = None):
        """Run and save one window outside the DNSExfiltrator loop.

        Used for the benign-only window (``benign``: no tunnel traffic, every
        alarm is a false positive), a tunnel pcap replay window (``replay``,
        see ``get_tunnel_replays()``: its pcap starts and stops with the
        window) and the fallback wartime window. All see the same benign
        segment. ``ground_truth`` holds the window's tunneling domains.
        """
        tunnel_pcap = replay is not None
        pcap = replay["pcap"] if tunnel_pcap else tunneling_pcap
        pps = replay["pps"] if tunnel_pcap else tunneling_pps
        factor = (replay["expansion_factor"] if tunnel_pcap
                  else parse_expansion_factor(cfg_safe_get(cfg, ['traffic', 'tunnel', 'expansion_factor']),
                                              "traffic.tunnel.expansion_factor"))
        if benign:
            logger.info(f"[+] Benign-only window started (no tunnel traffic): running for {format_duration(duration)}...")
        elif tunnel_pcap:
            logger.info(f"[+] Tunnel replay window {name} started ({pcap}): "
                        + ("running until the pcap has been replayed..." if duration is None
                           else f"running for {format_duration(duration)}..."))
        else:
            logger.info(f"[+] Wartime started: Running for {format_duration(duration)}...")
        set_phase("wartime", "benign only" if benign else "tunnel replay" if tunnel_pcap else "")

        # Fresh generator, starting where this window began in the log
        window_log_generator = readjson(str(LOGFILE), start_offset=log_offset)

        RUN_CONTROL.open_window()
        war_timer = PhaseTimer(wartime_stop_event, duration).start()
        # Until finished: a replay window ends once its pcap has been replayed.
        until_finished = tunnel_pcap and duration is None
        clear_window_finish()
        REPORT.update(current={"name": name, "index": index, "total": total_windows,
                               "started": datetime.now().isoformat(timespec="seconds"),
                               "window_started": datetime.now().isoformat(timespec="seconds"),
                               **({"parameters": {"traffic": "benign only (no tunnel)"}} if benign else
                                  {"parameters": {"pcap": pcap, "pps": pps or "original timing",
                                                  "tunneling_domains": sorted(ground_truth)}} if tunnel_pcap else {})})

        # Start benign for this window, from the wartime segment start, and the
        # tunnel pcap from its first packet (stopped with the window).
        start_background_replays()
        if tunnel_pcap:
            managed_replay_start("tunnel", pcap, pps)
        replay_watcher = replay_end_watcher(pcap).start() if until_finished else None
        window_start = datetime.now()

        # Run the window (blocks until its stop event is set or all tunnels are
        # detected). The TN/FPR universe is the set of domains seen in this window only.
        try:
            results, logcount, tunnel_count, seen_tunnels, window_domains, counts = run_wartime(
                active_detectors, window_log_generator, ground_truth, global_allowlist,
                expansion_factor=factor,
                subdomain_case=config_subdomain_case(cfg),
                paxson=paxson_window_for(cfg, ground_truth, "replay" if tunnel_pcap else "other"),
                transfer_event=transfer_complete_event if until_finished else None,
                stop_when_all_detected=not until_finished,
            )
        finally:
            war_timer.cancel()
            if replay_watcher:
                replay_watcher.cancel()
            RUN_CONTROL.close_window()
            managed_replay_stop_all()
        set_current()
        alldomains.update(window_domains)

        end_timestamp = datetime.now()
        counts["window_seconds"] = round((end_timestamp - window_start).total_seconds(), 1)
        if benign:
            add_false_alarm_rates(results, counts["window_seconds"])
            if counts.get("tunnel_queries"):
                logger.warning(f"[!] Benign-only window saw {counts['tunnel_queries']} queries to tunneling domains; "
                               "they are evaluated as tunnel traffic")

        all_results.append({
            'config_name': name,
            'results': results,
            'logcount': logcount,
            'tunnel_count': tunnel_count
        })
        show_results(results, config_name=name, wartime_duration=duration,
                     stop_reason=counts.get("stop_reason"), benign_only=benign)
        build_and_save_metadata(
            results_file=window_file,
            results=results,
            logcount=logcount,
            tunnel_count=tunnel_count,
            seen_tunnels=seen_tunnels,
            alldomains=window_domains,
            # The window's own start (not the run's), as for DNSExfiltrator configurations.
            start_timestamp=window_start,
            end_timestamp=end_timestamp,
            wartime_duration=duration,
            peacetime_duration=peacetime_duration,
            tunneling_domains_set=ground_truth,
            tunneling_enabled=tunnel_pcap,
            tunneling_pcap=pcap,
            tunneling_pps=pps,
            server_ip=server_ip,
            public_resolver=public_resolver,
            cfg=cfg,
            counts=counts,
            config_name=name,
            wartime_end=wartime_end_info(counts),
            status="interrupted" if counts.get("interrupted") or counts.get("stop_reason") in USER_END_REASONS else "completed",
            status_reason=("Ctrl+C during wartime; partial window" if counts.get("interrupted")
                           else USER_END_REASONS.get(counts.get("stop_reason"), ""))
        )
        if counts.get("interrupted"):
            raise KeyboardInterrupt

    # Benign-only window (optional): peacetime -> benign-only -> tunnel windows.
    if benign_seconds:
        banner("BENIGN-ONLY WINDOW")
        if RUN_CONTROL.stop_requested.is_set():
            save_status_result(cfg, BENIGN_WINDOW, "skipped", USER_END_REASONS["user_stop"])
        else:
            # Behave like the first tunnel window that follows: the replay window
            # continues from peacetime, a DNSExfiltrator configuration starts
            # from a reset detector (allowlists kept).
            if not replay_window and dnsexfil_window_count:
                for detector in active_detectors:
                    detector.reset()
            run_single_window(BENIGN_WINDOW, benign_seconds, get_report(cfg).config_file(BENIGN_WINDOW),
                              True, log_end_offset(LOGFILE), 1, tunneling_domains_set)
            # Alarms and counters of the benign-only window must not carry over
            # into the tunnel window; detector state continues like live traffic.
            for detector in active_detectors:
                detector.reset(reset_state=False)
        if not tunnel_windows:
            return alldomains, all_results
        banner("WARTIME PHASE")

    # Tunnel pcap replays (optional): one window per pcap, after the benign-only
    # window and before the DNSExfiltrator configurations. Each window reads the
    # log from its own start offset (the log is never truncated while the
    # collector writes to it).
    for replay_idx, replay in enumerate(replays):
        if RUN_CONTROL.stop_requested.is_set():
            save_status_result(cfg, replay["name"], "skipped", USER_END_REASONS["user_stop"])
        else:
            # The first replay continues from peacetime (and the benign-only
            # window); every further one starts from a reset detector, as the
            # DNSExfiltrator configurations do, so one tunnel's traffic cannot
            # influence the next (allowlists are kept).
            if replay_idx:
                for detector in active_detectors:
                    detector.reset()
            run_single_window(replay["name"], replay_duration, get_report(cfg).config_file(replay["name"]),
                              False, log_end_offset(LOGFILE), index_offset + 1,
                              {normalize_name(d) for d in replay["tunneling_domains"]}, replay=replay)
        index_offset += 1

    # Configurations requested by the user; each one gets a results file,
    # also when it is skipped.
    requested_configs = list(dnsexfil_configs or [])

    if RUN_CONTROL.stop_requested.is_set():
        remaining = (requested_configs if dnsexfil_window_count
                     else [{'name': 'wartime'}] if fallback_window else [])
        for skipped in remaining:
            save_status_result(cfg, skipped.get('name', 'config'), "skipped", USER_END_REASONS["user_stop"],
                               dnsexfil_config=skipped if dnsexfil_window_count else None)
        return alldomains, all_results

    # Handle DNSExfiltrator configurations sequentially
    if dnsexfil_enabled and dnsexfil_configs:
        # Verify resolver is running and accessible before starting DNSExfiltrator
        # DNSExfiltrator client needs to connect to resolver at 172.16.0.2
        def container_exists(container_name: str) -> bool:
            """Check if a container exists (regardless of running state)."""
            try:
                subprocess.run(
                    ["docker", "inspect", container_name],
                    capture_output=True, text=True, check=True
                )
                return True
            except Exception:
                return False
        
        def container_is_running(container_name: str) -> bool:
            """Check if a container is running."""
            try:
                result = subprocess.run(
                    ["docker", "inspect", "--format", "{{.State.Running}}", container_name],
                    capture_output=True, text=True, check=True
                )
                return result.stdout.strip() == "true"
            except Exception as e:
                logger.debug(f"[!] Error checking container {container_name}: {e}")
                return False
        
        # Check resolver container
        if not container_is_running("resolver"):
            logger.error("[!] Resolver container is not running!")
            logger.error("[!] DNSExfiltrator needs the resolver at 172.16.0.2")
            logger.error("[!] Try running: docker compose -f docker-compose.yml --profile essential up -d")
            dnsexfil_configs = []
        else:
            # Check if resolver is listening on port 53 or if BIND9 is running
            # Use ps aux to check for BIND9 process (more reliable than netstat/ss which may not be installed)
            try:
                check_cmd = ["docker", "exec", "resolver", "ps", "aux"]
                check_result = subprocess.run(check_cmd, capture_output=True, text=True, check=False)
                if check_result.returncode == 0:
                    if "named" not in check_result.stdout and "bind9" not in check_result.stdout.lower():
                        logger.warning("[!] BIND9 process not found in resolver, but continuing anyway")
                        # Don't fail here, the connectivity test will catch it
                else:
                    logger.warning("[!] Could not check resolver processes")
            except Exception as e:
                logger.warning(f"[!] Could not check resolver: {e}. Continuing with connectivity test.")
            
            # Start the dnsexfiltrator containers once
            logger.info("[+] Starting DNSExfiltrator containers...")
            try:
                logger.info(f"[+] Running: docker compose -f {DOCKER_COMPOSE_FILE} --profile dnsexfiltrator up -d")
                compose_up("dnsexfiltrator")
                time.sleep(5)
                
                # List containers to verify they were created
                try:
                    list_cmd = ["docker", "ps", "-a", "--format", "table {{.Names}}\t{{.Status}}"]
                    list_result = subprocess.run(list_cmd, capture_output=True, text=True, check=False)
                    logger.info(f"[+] Containers after compose up:\n{list_result.stdout}")
                except Exception:
                    pass
                
                # Wait for containers to be fully ready
                logger.info("[+] Waiting for DNSExfiltrator containers to be ready...")
                for i in range(10):  # Try for 10 seconds
                    if container_exists("dnsexfiltrator-server") and container_exists("dnsexfiltrator-client"):
                        logger.info(f"[+] DNSExfiltrator containers are ready after {i+1}s")
                        break
                    time.sleep(1)
                else:
                    logger.error("[!] DNSExfiltrator containers did not start within 10 seconds")
                    dnsexfil_configs = []
            except Exception as e:
                logger.error(f"[!] Failed to start DNSExfiltrator containers: {e}")
                dnsexfil_configs = []
            
            # Verify containers exist and are running
            server_exists = container_exists("dnsexfiltrator-server")
            client_exists = container_exists("dnsexfiltrator-client")
            server_running = container_is_running("dnsexfiltrator-server") if server_exists else False
            client_running = container_is_running("dnsexfiltrator-client") if client_exists else False
            
            # If containers don't exist, try to list all containers for debugging
            if not server_exists or not client_exists:
                try:
                    list_cmd = ["docker", "ps", "-a", "--format", "table {{.Names}}\t{{.Status}}"]
                    list_result = subprocess.run(list_cmd, capture_output=True, text=True, check=False)
                    logger.error(f"[!] Current containers:\n{list_result.stdout}")
                except Exception:
                    pass
            
            if not server_exists or not client_exists:
                logger.error("[!] DNSExfiltrator containers do not exist!")
                logger.error(f"[!] Server exists: {server_exists}, Client exists: {client_exists}")
                dnsexfil_configs = []
            elif not server_running or not client_running:
                logger.error("[!] DNSExfiltrator containers not running!")
                logger.error(f"[!] Server running: {server_running}, Client running: {client_running}")
                dnsexfil_configs = []
            else:
                logger.info("[+] DNSExfiltrator containers are running")
                
                # Check if client can reach resolver
                connectivity_ok = True
                try:
                    # Try to resolve via the resolver from the client container
                    test_cmd = ["docker", "exec", "dnsexfiltrator-client", "dig", "@172.16.0.2", "example.com", "+timeout=2", "+tries=1"]
                    test_result = subprocess.run(test_cmd, capture_output=True, text=True, check=False, timeout=5)
                    if "connection timed out" in test_result.stdout or "no servers could be reached" in test_result.stdout:
                        logger.error("[!] DNSExfiltrator client cannot reach resolver at 172.16.0.2!")
                        logger.error(f"[!] Dig output: {test_result.stdout[-200:]}")
                        connectivity_ok = False
                    else:
                        logger.info("[+] Connectivity check: DNSExfiltrator client can reach resolver")
                except Exception as e:
                    logger.warning(f"[!] Could not verify connectivity: {e}")
                    connectivity_ok = True  # Assume ok if we can't check
                
                if not connectivity_ok:
                    dnsexfil_configs = []
        # Track domains seen across all configs (initialized before conditional to avoid UnboundLocalError)
        all_seen_domains = set()

        if not dnsexfil_configs:
            logger.warning("[!] No DNSExfiltrator configurations will be run")
            for skipped in requested_configs:
                save_status_result(cfg, skipped.get('name', 'config'), "skipped",
                                   "DNSExfiltrator readiness checks failed (resolver, containers or connectivity); see console log",
                                   dnsexfil_config=skipped)
        else:
            logger.info(f"[+] Running {len(dnsexfil_configs)} DNSExfiltrator configurations sequentially")
            logger.info("[+] Windows run until the file has arrived (or the client exits without it)"
                        if dnsexfil_duration is None
                        else "[+] Windows end early once the file has arrived" if stop_on_transfer
                        else "[+] Windows run their full duration (stop_on_transfer_complete: false)")
            
            # Prepare directories
            server_volume_dir = PROJECT_ROOT / "docker/dnsexfiltrator-server/volume"
            server_volume_dir.mkdir(parents=True, exist_ok=True)
            client_data_dir = PROJECT_ROOT / "docker/dnsexfiltrator-client/data"
            client_data_dir.mkdir(parents=True, exist_ok=True)
            
            
            # Run each configuration sequentially
        for config_idx, config in enumerate(dnsexfil_configs):
            config_name = config.get('name', f'config_{config_idx}')
            if RUN_CONTROL.stop_requested.is_set():
                save_status_result(cfg, config_name, "skipped", USER_END_REASONS["user_stop"], dnsexfil_config=config)
                continue
            
            # Check if containers still exist at the start of each config
            server_exists_at_start = container_exists("dnsexfiltrator-server")
            client_exists_at_start = container_exists("dnsexfiltrator-client")
            if not server_exists_at_start or not client_exists_at_start:
                logger.warning(f"[!] WARNING: Containers missing at start of config {config_name}!")
                logger.warning(f"[!] Server exists: {server_exists_at_start}, Client exists: {client_exists_at_start}")
                # Try to recreate containers
                try:
                    logger.info("[+] Attempting to recreate DNSExfiltrator containers...")
                    compose_up("dnsexfiltrator")
                    time.sleep(5)
                except Exception as e:
                    logger.error(f"[!] Failed to recreate containers: {e}")
                    save_status_result(cfg, config_name, "failed", f"could not recreate DNSExfiltrator containers: {e}", dnsexfil_config=config)
                    continue
            
            domains = config.get('domains', [])
            password = config.get('password', 'tunframe')
            filepath = config.get('file', '/data/synthetic_cc_data_100.csv')
            
            logger.info(f"\n[+] --- Running DNSExfiltrator configuration: {config_name} ({config_idx + 1}/{len(dnsexfil_configs)}) ---")
            set_phase("wartime", config_name)
            parameters = {k: v for k, v in config.items() if k != 'name' and not k.startswith('_')}
            # Show the factor actually used; None in the config means "derive from encoding".
            factor = round(config_expansion_factor(config), 3)
            parameters['expansion_factor'] = (factor if config.get('expansion_factor') is not None
                                              else f"{factor:g} (from {config.get('encoding', '')})")
            REPORT.update(current={"name": config_name, "index": index_offset + config_idx + 1, "total": total_windows,
                                   "started": datetime.now().isoformat(timespec="seconds"), "window_started": None,
                                   "parameters": parameters})
            
            # The configuration's own domains are its ground truth (validated non-empty at setup)
            config_tunneling_domains_set = {normalize_name(d) for d in domains}
            
            # Update domain file for this configuration (single file)
            domains_file = server_volume_dir / "domains.txt"
            domains_file.write_text("\n".join(domains))
            
            # Update client domains file
            client_domains_file = client_data_dir / "domains.txt"
            client_domains_file.write_text("\n".join(domains))
            
            # Stop any existing server and client processes (if containers exist)
            if container_exists("dnsexfiltrator-server"):
                docker_exec("dnsexfiltrator-server", "pkill", "-f", "dnsExfiltrator.py", check=False)
            else:
                logger.warning("[!] dnsexfiltrator-server container does not exist, skipping pkill")
            
            if container_exists("dnsexfiltrator-client"):
                docker_exec("dnsexfiltrator-client", "pkill", "-f", "DNSExfiltrator.exe", check=False)
            else:
                logger.warning("[!] dnsexfiltrator-client container does not exist, skipping pkill")
            
            time.sleep(1)

            # Every configuration must reach its own server: drop answers the
            # resolver chain cached for the previous configuration's queries.
            if flush_tunnel_cache(domains):
                logger.info(f"[+] Flushed cached answers for {', '.join(domains)}")

            # Record where this configuration starts in the log BEFORE starting
            # DNSExfiltrator; the log is never truncated while the collector runs.
            config_offset = log_end_offset(LOGFILE)
            server_log_offset = log_end_offset(SERVER_LOG)
            set_current(server_log_offset=server_log_offset, client_log_offset=log_end_offset(CLIENT_LOG))
            watch_exfil(server_log_offset)
            
            # Reset state for this configuration - create fresh log generator
            config_start_timestamp = datetime.now()
            config_log_generator = readjson(str(LOGFILE), start_offset=config_offset)
            
            # Start server for this configuration
            logger.info(f"[+] Starting DNSExfiltrator server with {len(domains)} domains")
            result = docker_exec_bg_logged(
                "dnsexfiltrator-server", "/app/logs/server.log",
                "python3", "-u", "/app/dnsExfiltrator.py",
                "-f", "/app/domains.txt",
                "-p", password,
                "-o", "/app/outputfile",
            )
            if result.returncode != 0:
                logger.error(f"[!] Failed to start server: {result.stderr}")
                if result.stdout:
                    logger.error(f"[!] Stdout: {result.stdout}")
                # Try running without -d to see the error
                try:
                    test_cmd = [
                        "docker", "exec", "dnsexfiltrator-server",
                        "python3", "-u", "/app/dnsExfiltrator.py",
                        "-f", "/app/domains.txt",
                        "-p", password,
                        "-o", "/app/outputfile",
                    ]
                    test_result = subprocess.run(test_cmd, capture_output=True, text=True, timeout=5)
                    logger.error(f"[!] Server test output: {test_result.stdout}")
                    logger.error(f"[!] Server test error: {test_result.stderr}")
                except Exception as e:
                    logger.error(f"[!] Server test failed: {e}")
            else:
                # Get the actual process PID from the container
                try:
                    pid_check = subprocess.run(
                        ["docker", "exec", "dnsexfiltrator-server", "pgrep", "-f", "dnsExfiltrator.py"],
                        capture_output=True, text=True, check=False
                    )
                    pid = pid_check.stdout.strip() if pid_check.stdout.strip() else "unknown"
                except Exception:
                    pid = "unknown"
                logger.info(f"  Server started (PID: {pid})")
            
            # Verify server is running
            time.sleep(1)
            if not check_process_running("dnsexfiltrator-server", "dnsExfiltrator.py"):
                logger.error("[!] DNSExfiltrator server failed to start or crashed!")
                logger.error(f"[!] Skipping configuration: {config_name}")
                save_status_result(cfg, config_name, "skipped", "DNSExfiltrator server failed to start or crashed", dnsexfil_config=config)
                continue
            
            # The window (timer and background traffic) starts before the
            # one-shot client, so benign traffic overlaps the
            # exfiltration instead of following it.
            RUN_CONTROL.open_window()
            war_timer = PhaseTimer(wartime_stop_event, dnsexfil_duration).start()
            set_current(window_started=datetime.now().isoformat(timespec="seconds"))
            clear_window_finish()
            transfer_watcher = (
                TransferWatcher(SERVER_LOG, server_log_offset, transfer_complete_event).start()
                if stop_on_transfer else None
            )
            start_background_replays()

            logger.info(f"[+] Starting DNSExfiltrator client: {filepath}")
            
            throttle = config.get('throttle')
            throttle_random = config.get('throttle_random')
            label_size = config.get('label_max_size')
            encoding = config.get('encoding')
            dil = config.get('dilution')
            
            # Ensure the data file is in the client data directory
            # filepath can be absolute or just a filename
            if filepath.startswith('/data/'):
                # Absolute path in container's /data directory - use as-is
                client_filepath = filepath[6:]  # Remove '/data/' prefix for relative path in container
            elif filepath.startswith('/'):
                # Absolute path on host - copy to client data dir
                src_path = Path(filepath)
                if src_path.exists():
                    dest_path = client_data_dir / src_path.name
                    # Copy also when a different file of the same name is already there,
                    # so the configured file is the one that is exfiltrated.
                    if not dest_path.exists() or not filecmp.cmp(src_path, dest_path, shallow=False):
                        replaced = dest_path.exists()
                        shutil.copy2(src_path, dest_path)
                        logger.info(f"[+] {'Replaced' if replaced else 'Copied'} {src_path.name} "
                                    f"in the client data directory")
                    client_filepath = src_path.name
                else:
                    logger.warning(f"[!] File not found on host: {filepath}")
                    client_filepath = Path(filepath).name
            else:
                # Relative path - assume it's already in data directory or will be handled
                client_filepath = filepath
            
            # Use absolute paths in container
            # DNSExfiltrator.exe is built in /app by Dockerfile
            cmd = [
                "mono", "/app/DNSExfiltrator.exe",
                f"/data/{client_filepath}",
                "/data/domains.txt",
                password,
                "s=172.16.0.2",
            ]
            
            if throttle is not None:
                cmd.append(f"t={throttle}")
            if throttle_random is not None:
                cmd.append(f"tr={throttle_random}")
            if label_size is not None:
                cmd.append(f"l={label_size}")
            if encoding is not None:
                cmd.append(f"e={encoding}")
            if dil is not None:
                cmd.append(f"dil={dil}")
            

            result = docker_exec_bg_logged(
                "dnsexfiltrator-client", "/data/logs/client.log", *cmd, pty=True,
            )
            if result.returncode != 0:
                logger.error(f"[!] Failed to start client: {result.stderr}")
                if result.stdout:
                    logger.error(f"[!] Stdout: {result.stdout}")
                
                # Check if executable exists
                try:
                    exe_check = subprocess.run(
                        ["docker", "exec", "dnsexfiltrator-client", "ls", "-la", "/app/DNSExfiltrator.exe"],
                        capture_output=True, text=True, check=False
                    )
                    if exe_check.returncode != 0:
                        logger.error("[!] DNSExfiltrator.exe not found at /app/DNSExfiltrator.exe")
                        logger.error(f"[!] Executable check: {exe_check.stderr}")
                    else:
                        logger.info(f"[+] DNSExfiltrator.exe exists: {exe_check.stdout.strip()}")
                except Exception:
                    pass
                
                # Check if file exists in container
                try:
                    file_check = subprocess.run(
                        ["docker", "exec", "dnsexfiltrator-client", "ls", "-la", f"/data/{client_filepath}"],
                        capture_output=True, text=True, check=False
                    )
                    if file_check.returncode != 0:
                        logger.error(f"[!] File /data/{client_filepath} not found in container!")
                        logger.error(f"[!] Container file check: {file_check.stderr}")
                        # List what IS in /data
                        try:
                            ls_result = subprocess.run(
                                ["docker", "exec", "dnsexfiltrator-client", "ls", "-la", "/data/"],
                                capture_output=True, text=True, check=False
                            )
                            if ls_result.returncode == 0:
                                logger.error(f"[!] Files in /data/: {ls_result.stdout}")
                        except Exception:
                            pass
                except Exception:
                    pass
                
                # Try running without -d to see the error
                try:
                    test_cmd = [
                        "docker", "exec", "dnsexfiltrator-client",
                        "mono", "/app/DNSExfiltrator.exe",
                        f"/data/{client_filepath}",
                        "/data/domains.txt",
                        password,
                        "s=172.16.0.2",
                    ]
                    test_result = subprocess.run(test_cmd, capture_output=True, text=True, timeout=5)
                    logger.error(f"[!] Client test output: {test_result.stdout[:500]}")
                    logger.error(f"[!] Client test error: {test_result.stderr[:500]}")
                except Exception as e:
                    logger.error(f"[!] Client test failed: {e}")
            else:
                # Get the actual process PID from the container
                try:
                    pid_check = subprocess.run(
                        ["docker", "exec", "dnsexfiltrator-client", "pgrep", "-f", "DNSExfiltrator.exe"],
                        capture_output=True, text=True, check=False
                    )
                    pid = pid_check.stdout.strip() if pid_check.stdout.strip() else "unknown"
                except Exception:
                    pid = "unknown"
                logger.info(f"  Client started (PID: {pid})")
            
            # Verify the configuration actually produced tunnel traffic.
            #
            # The client is a one-shot exfiltration: for a small input file it
            # finishes in ~1s, before this gate runs. "Client no longer running"
            # therefore does NOT mean it crashed, so we must not skip on that
            # alone. A config is healthy if the client is still sending OR it
            # already put tunnel traffic in the log; it is genuinely broken only
            # when the client is gone AND no tunnel traffic appeared (bad exe,
            # unreachable resolver, server not answering, ...).
            time.sleep(1)
            client_running = check_process_running(
                "dnsexfiltrator-client", "DNSExfiltrator.exe", expect_running=False
            )
            if not client_running:
                # Not running: confirm it finished successfully rather than
                # crashing by looking for its tunnel traffic in the log. This
                # also makes the gate robust when the client container lacks
                # procps (no `ps`), where the liveness check can never succeed.
                if not tunnel_traffic_seen(config_offset, config_tunneling_domains_set, settle_seconds=3.0):
                    logger.error("[!] DNSExfiltrator client is not running and produced no tunnel traffic!")
                    logger.error(f"[!] Skipping configuration: {config_name}")
                    war_timer.cancel()
                    RUN_CONTROL.close_window()
                    if transfer_watcher:
                        transfer_watcher.cancel()
                    managed_replay_stop_all()
                    save_status_result(cfg, config_name, "skipped", "DNSExfiltrator client produced no tunnel traffic", dnsexfil_config=config)
                    continue
                logger.info("[+] Client already finished; tunnel traffic captured in log")
            else:
                logger.info("[+] DNSExfiltrator client is running")

            # The server must stay up to ACK the exfiltration. Unlike the
            # client it is not one-shot, so its liveness is a valid check.
            if not check_process_running("dnsexfiltrator-server", "dnsExfiltrator.py"):
                logger.error(f"[!] DNSExfiltrator server is not running! Skipping config: {config_name}")
                war_timer.cancel()
                RUN_CONTROL.close_window()
                if transfer_watcher:
                    transfer_watcher.cancel()
                managed_replay_stop_all()
                save_status_result(cfg, config_name, "skipped", "DNSExfiltrator server stopped before wartime", dnsexfil_config=config)
                continue

            logger.info("[+] DNSExfiltrator server and client started; tunnel traffic reached the resolver")
            # Until finished: also end the window if the client gives up without the transfer completing.
            client_watcher = client_end_watcher().start() if dnsexfil_duration is None else None
            
            # Start every configuration from a clean detector state: alarms,
            # counters, runtime and leakage of earlier configs must not carry
            # over (the allowlist from peacetime is kept).
            for detector in active_detectors:
                detector.reset()

            logger.info(f"[+] Wartime started for config {config_name}: "
                        + ("running until the file has arrived..." if dnsexfil_duration is None
                           else f"Running for {format_duration(dnsexfil_duration)}..."))

            # Run wartime detection for this specific configuration with clean state
            try:
                results, logcount, tunnel_count, seen_tunnels, config_alldomains, counts = run_wartime(
                    active_detectors, config_log_generator, config_tunneling_domains_set, global_allowlist,
                    expansion_factor=config_expansion_factor(config),
                    transfer_event=transfer_complete_event if stop_on_transfer else None,
                    payload=exfil_payload_for(config),
                    subdomain_case=config_subdomain_case(cfg),
                    paxson=paxson_window_for(cfg, config_tunneling_domains_set, "dnsexfiltrator",
                                             config.get('encoding')),
                    stop_when_all_detected=dnsexfil_duration is not None,
                )
            finally:
                war_timer.cancel()
                RUN_CONTROL.close_window()
                if transfer_watcher:
                    transfer_watcher.cancel()
                if client_watcher:
                    client_watcher.cancel()
                # Stop this window's background replay so the next config starts
                # it again from the same segment packet.
                managed_replay_stop_all()
            
            # Store results for this configuration
            all_results.append({
                'config_name': config_name,
                'results': results,
                'logcount': logcount,
                'tunnel_count': tunnel_count
            })
            
            # Update all seen domains
            all_seen_domains.update(config_alldomains)
            
            # Show results for this configuration
            show_results(results, config_name=config_name, wartime_duration=dnsexfil_duration,
                         stop_reason=counts.get("stop_reason"))
            
            # Build metadata and save results for this configuration
            config_end_timestamp = datetime.now()
            user_end = USER_END_REASONS.get(counts.get("stop_reason"))
            # Every detector alarming on every tunnel domain ends the window on purpose,
            # usually before the file has arrived: that is not a failed transfer.
            all_detected = counts.get("stop_reason") == "all_detected"
            transfer_incomplete = (bool(transfer_watcher) and transfer_watcher.completed_after is None
                                   and not user_end and not all_detected)
            if transfer_incomplete and not counts.get("interrupted"):
                logger.warning(f"[!] {config_name}: the server never reported the file as saved - "
                               "the exfiltration did not complete (see the server and client logs)")
            
            # Net volume: the tools' own numbers next to the decoded DNS traffic.
            counts["exfil_file_bytes_server"] = server_reported_file_size(server_log_offset)
            source = client_data_dir / client_filepath  # the file the client read (may be in a subdirectory)
            if source.is_file():
                counts["source_file_bytes"] = source.stat().st_size
            counts["net_volume_check"] = net_volume_check(
                counts, transfer_watcher.completed_after is not None if transfer_watcher else None)
            if counts["net_volume_check"] == "mismatch":
                logger.warning(f"[!] {config_name}: decoded tunnel data ({counts.get('tunnel_net_up_bytes')} B) does not "
                               f"match the file size the tool reported ({counts.get('exfil_file_bytes') or counts.get('exfil_file_bytes_server')} B)")

            # Save per-config results
            config_results_file = REPORT.config_file(config_name)
            build_and_save_metadata(
                results_file=config_results_file,
                results=results,
                logcount=logcount,
                tunnel_count=tunnel_count,
                seen_tunnels=seen_tunnels,
                alldomains=config_alldomains,
                start_timestamp=config_start_timestamp,
                end_timestamp=config_end_timestamp,
                wartime_duration=dnsexfil_duration,
                peacetime_duration=peacetime_duration,
                tunneling_domains_set=config_tunneling_domains_set,
                tunneling_enabled=tunneling_enabled,
                tunneling_pcap=tunneling_pcap,
                tunneling_pps=tunneling_pps,
                server_ip=server_ip,
                public_resolver=public_resolver,
                cfg=cfg,
                counts=counts,
                dnsexfil_config=dict(config, expansion_factor_used=config_expansion_factor(config)),
                config_name=config_name,
                wartime_end=wartime_end_info(counts, transfer_watcher),
                status="interrupted" if counts.get("interrupted") or user_end else "completed",
                status_reason=("Ctrl+C during wartime; partial window" if counts.get("interrupted")
                               else user_end if user_end
                               else "exfiltration did not complete within the window" if transfer_incomplete
                               else "all detectors alarmed before the transfer completed"
                               if all_detected and transfer_watcher and transfer_watcher.completed_after is None
                               else "")
            )
            if counts.get("interrupted"):
                raise KeyboardInterrupt
            
            logger.info(f"[+] Completed configuration: {config_name}")
            
            # Check if traffic was detected
            if logcount == 0:
                logger.warning(f"[!] WARNING: No DNS traffic detected for config {config_name}!")
                logger.warning("[!] This likely means DNSExfiltrator failed to generate traffic")
                logger.warning("[!] Check: DNSExfiltrator processes, network connectivity, DNS resolver")
            elif tunnel_count == 0:
                logger.warning(f"[!] WARNING: No tunneling traffic detected for config {config_name}!")
                logger.warning(f"[!] DNS traffic was seen ({logcount} lines) but no tunneling domains were detected")
                logger.warning(f"[!] Expected tunneling domains: {config_tunneling_domains_set}")
                logger.warning(f"[!] Detected domains: {seen_tunnels}")
            
            # Stop client and server for this configuration
            docker_exec("dnsexfiltrator-server", "pkill", "-f", "dnsExfiltrator.py", check=False)
            docker_exec("dnsexfiltrator-client", "pkill", "-f", "DNSExfiltrator.exe", check=False)
            time.sleep(1)
        
        watch_exfil(None)
        set_current()

        # Update the alldomains with all domains seen across all configs
        alldomains.update(all_seen_domains)
        
        logger.info(f"[+] Completed all {len(dnsexfil_configs)} DNSExfiltrator configurations")
    elif fallback_window:
        # No benign-only window, replay or DNSExfiltrator: one wartime window for
        # tunnel traffic from a tool started by hand (no ground truth).
        run_single_window("wartime", wartime_duration, results_file, False, log_end_offset(LOGFILE),
                          index_offset + 1, tunneling_domains_set)

    return alldomains, all_results


# DNSExfiltrator output of a run, copied into its run directory at the end
# (the dashboard's Exfil server / Exfil client tabs read these for finished runs).
RUN_TOOL_LOGS = {"exfil-server.log": SERVER_LOG, "exfil-client.log": CLIENT_LOG}


def clear_tool_logs() -> None:
    """Empty the DNSExfiltrator server and client logs at the start of a run.

    They are shared by all runs and appended across configurations; the
    containers are stopped at this point, so nothing writes to them.
    """
    for path in RUN_TOOL_LOGS.values():
        if path.exists() and path.stat().st_size:
            path.write_text("")
            logger.info(f"[+] Cleared {path.name} of the previous run")


def archive_tool_logs(run_dir: Path) -> None:
    """Copy this run's DNSExfiltrator server and client logs into its directory."""
    for name, path in RUN_TOOL_LOGS.items():
        try:
            if path.exists() and path.stat().st_size:
                shutil.copyfile(path, run_dir / name)
        except OSError as e:
            logger.warning(f"[!] Could not copy {path.name} into the run directory: {e}")


def finalize_run_report(status: str, reason: str = "") -> None:
    """Close the run report: final status, summary, charts and report.html."""
    if REPORT is None:
        return
    stop_monitoring()
    archive_tool_logs(REPORT.dir)
    REPORT.finish(status, reason)
    log_run_summary(REPORT)
    try:
        report_html = build_report(REPORT.dir)
        logger.info(f"[+] Report: {report_html}")
    except Exception as e:
        logger.warning(f"[!] Could not build report.html: {e}")
    logger.info(f"[+] Run directory: {REPORT.dir}")
    close_run_report()


def _show_partial_results(all_experiment_results: list, peace_logcount: int, wartime_duration) -> None:
    """Print the windows that finished before the run was aborted."""
    if not all_experiment_results:
        return
    logger.info("\n[+] Showing partial results before exit:")
    for result_entry in all_experiment_results:
        show_results(
            result_entry['results'],
            config_name=result_entry.get('config_name'),
            peacetime_logcount=peace_logcount,
            wartime_duration=wartime_duration,
            benign_only=result_entry.get('config_name') == BENIGN_WINDOW,
        )


def record_unstarted_windows(cfg: dict, reason: str, dnsexfil_configs=None) -> None:
    """Save every planned window without a results entry as ``skipped`` with ``reason``.

    Used when the run ends early (Ctrl+C, a termination signal, an error), so
    every requested window still leaves a results file with its reason, as
    for a stop from the dashboard. Does nothing before the run report exists.
    """
    if REPORT is None:
        return
    done = {c["name"] for c in REPORT.state.get("configs", [])}
    by_name = {c.get("name"): c for c in dnsexfil_configs or []}
    for name in REPORT.state.get("planned_configs", []):
        if name not in done:
            try:
                save_status_result(cfg, name, "skipped", reason, dnsexfil_config=by_name.get(name))
            except Exception as e:  # never let bookkeeping hide the original error
                logger.warning(f"[!] Could not record window {name}: {e}")


# Name of the signal that ended the run (SIGTERM, SIGHUP), or None for Ctrl+C.
TERMINATED_BY = None


def _interrupt_on_signal(signum, frame) -> None:
    """Turn SIGTERM/SIGHUP into the Ctrl+C path, so the run still saves and cleans up.

    Without this, ``kill`` or closing the terminal ends the process without
    running ``main()``'s ``finally``: the containers keep running and
    run.json stays ``running``.
    """
    global TERMINATED_BY
    TERMINATED_BY = signal.Signals(signum).name
    raise KeyboardInterrupt


def install_signal_handlers() -> None:
    """Handle SIGTERM and SIGHUP (where available) like Ctrl+C."""
    for name in ("SIGTERM", "SIGHUP"):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), _interrupt_on_signal)


def main():
    global RUN_CONTROL
    cfg = load_config(CONFIG_PATH)
    RUN_CONTROL = RunControl()
    install_signal_handlers()
    
    # Reset events
    peacetime_stop_event.clear()
    peacetime_done.clear()
    wartime_stop_event.clear()
    
    all_experiment_results = []
    peace_logcount = 0
    wartime_duration = None
    run_status, run_reason = "failed", "aborted"
    dnsexfil_configs = []

    try:
        # Run setup phase
        (
            wartime_duration, peacetime_duration, tunneling_domains, server_ip,
            public_resolver, global_allowlist, active_detectors, results_file,
            dnsexfil_configs
        ) = run_setup(cfg)
        
        tunneling_domains_set = {normalize_name(d) for d in tunneling_domains}
        
        # Create log generator
        log_generator = readjson(str(LOGFILE), start_offset=log_end_offset(LOGFILE))
        
        # Run peacetime phase
        (
            active_detectors, global_allowlist, tunneling_domains_set,
            alldomains, peace_logcount, start_timestamp, peacetime_packets
        ) = run_peacetime_phase(
            peacetime_duration, tunneling_domains_set, global_allowlist,
            active_detectors, log_generator, cfg
        )

        generate_allowlists(active_detectors, global_allowlist)


        # Run wartime phase(s)
        alldomains, _ = run_wartime_phase(
            wartime_duration, peacetime_duration, tunneling_domains_set, global_allowlist,
            active_detectors, alldomains, start_timestamp,
            server_ip, public_resolver, cfg, results_file, dnsexfil_configs,
            results_sink=all_experiment_results, peacetime_packets=peacetime_packets
        )
        run_status, run_reason = (("interrupted", "stopped from the dashboard")
                                  if RUN_CONTROL.stop_requested.is_set() else ("completed", ""))

    except RunAborted as e:
        logger.warning(f"[!] Run aborted: {e}")
        run_status, run_reason = "failed", f"aborted: {e}"
        record_unstarted_windows(cfg, f"not run: the run was aborted ({e})", dnsexfil_configs)

    except KeyboardInterrupt:
        logger.info("\n[!] Interrupted by user - shutting down...")
        _show_partial_results(all_experiment_results, peace_logcount, wartime_duration)
        run_status, run_reason = "interrupted", TERMINATED_BY or "Ctrl+C"
        record_unstarted_windows(cfg, f"not run: the run was interrupted ({run_reason})", dnsexfil_configs)

    except Exception as e:
        logger.error(f"[!] Error: {e}", exc_info=True)
        _show_partial_results(all_experiment_results, peace_logcount, wartime_duration)
        run_status, run_reason = "failed", str(e)
        record_unstarted_windows(cfg, f"not run: the run failed ({e})", dnsexfil_configs)

    finally:
        peacetime_stop_event.set()
        wartime_stop_event.set()
        compose_down()
        finalize_run_report(run_status, run_reason)


if __name__ == "__main__":
    main()
