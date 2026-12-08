"""Detector loading and the peacetime and wartime loops.

``load_detectors()`` imports the detector packages, ``run_peacetime()`` feeds
benign traffic to them, ``generate_allowlists()`` turns peacetime alarms into
allowlists, and ``run_wartime()`` feeds one window and evaluates every
detector on it. The phase stop events shared with ``main.py`` live here too.
"""
import os
import importlib
import inspect
import threading
import logging
from detection.detector_base.readfile import log_end_offset
from detection.detector_base.feature_extraction import (
    get_registered_domain, load_domain_list, is_response, get_fqdn,
    query_name_problem, AUTO_ALARM_PROBLEMS,
    query_payload_bytes, answer_payload_bytes,
    DEFAULT_SUBDOMAIN_CASE, apply_subdomain_case_to_event,
)
import json

# Get the logger configured in main.py
logger = logging.getLogger('dns_detector')


def load_global_allowlist(allowlist_path: str, base_dir=None) -> set:
    """Load the global allowlist.

    Args:
        allowlist_path: Path to the allowlist file. Empty means no allowlist.
            A relative path is resolved against ``base_dir``.
        base_dir: Directory of the configuration file; relative paths are
            resolved against it instead of the working directory.

    Returns:
        set: Registered domains (eTLD+1), see ``load_domain_list()``.

    Raises:
        FileNotFoundError: If the configured file does not exist.
    """
    if not allowlist_path:
        return set()
    path = allowlist_path
    if base_dir is not None and not os.path.isabs(path):
        path = os.path.join(str(base_dir), path)
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Global allowlist not found: {path}")
    global_allowlist = load_domain_list(path)
    logger.info(f"[+] Global allowlist: {len(global_allowlist)} domains from {path}")
    return global_allowlist


def save_results(results_file: str, results: list, metadata: dict) -> None:
    """Save one window's ``metadata`` and per-detector ``results`` to a JSON file."""
    output = {
        "metadata": metadata,
        "detectors": results
    }
    with open(results_file, 'w') as f:
        json.dump(output, f, indent=2)
    logger.info(f"[+] Results saved to {results_file}")


def _printable(text) -> str:
    """``text`` with non-printable characters escaped, so names from the traffic cannot drive the terminal."""
    return "".join(c if c.isprintable() else f"\\x{ord(c):02x}" for c in str(text))


# Reasons recorded in dropped_names, by query_name_problem() result.
_PROBLEM_REASONS = {"non_dns_character": "non-DNS character", "empty_label": "empty label"}


class DroppedNames:
    """Lines whose query name does not fit the DNS name rules (``query_name_problem()``).

    * Names with an empty label, or without a registered domain (eTLD+1), are
      dropped for every detector, the ground-truth counts and the Paxson bound.
    * Names with non-DNS characters are dropped as well in peacetime; in
      wartime they raise an alarm on their registered domain for every
      detector (malformed-name rule, ``auto_alarm``) and are counted and
      enter the Paxson bound, but never reach ``detect()``.

    This keeps, per registered domain, how many lines were affected, why, and
    a few names as captured, so a run shows afterwards which domains did not
    match the rules. ``log_summary()`` writes one line per phase to the run log.
    """
    NO_DOMAIN = "(no registered domain)"
    MAX_DOMAINS = 1000   # further domains are only counted (other_domains_lines)
    MAX_EXAMPLES = 5     # distinct names kept per domain

    def __init__(self, tunneling_domains=()):
        self.tunneling_domains = set(tunneling_domains)
        self.lines = self.queries = self.tunnel_lines = self.other_domains_lines = 0
        self.by_domain = {}

    def add(self, logline: dict, qname, domain: str, problem, auto_alarm: bool = False) -> None:
        response = is_response(logline)
        tunnel = bool(domain) and domain in self.tunneling_domains
        self.lines += 1
        self.queries += not response
        self.tunnel_lines += tunnel
        key = domain or self.NO_DOMAIN
        entry = self.by_domain.get(key)
        if entry is None:
            if len(self.by_domain) >= self.MAX_DOMAINS:
                self.other_domains_lines += 1
                return
            entry = self.by_domain[key] = {"lines": 0, "queries": 0, "tunnel": tunnel, "reasons": {},
                                           "auto_alarm": False, "examples": []}
        entry["lines"] += 1
        entry["queries"] += not response
        entry["auto_alarm"] = entry["auto_alarm"] or auto_alarm
        # Every rule the name breaks is counted (a name can break two).
        for reason, broken in ((_PROBLEM_REASONS.get(problem, problem), bool(problem)),
                               ("no registered domain", not domain)):
            if broken:
                entry["reasons"][reason] = entry["reasons"].get(reason, 0) + 1
        if qname not in entry["examples"] and len(entry["examples"]) < self.MAX_EXAMPLES:
            entry["examples"].append(qname)

    def as_counts(self) -> dict:
        """Fields for ``dataset_statistics`` (domains with the most dropped lines first)."""
        ordered = dict(sorted(self.by_domain.items(), key=lambda kv: (not kv[1]["tunnel"], -kv[1]["lines"], kv[0])))
        return {"dropped_lines": self.lines, "dropped_queries": self.queries,
                "dropped_tunnel_lines": self.tunnel_lines, "dropped_other_domains_lines": self.other_domains_lines,
                "dropped_names": ordered}

    def log_summary(self, phase: str) -> None:
        if not self.lines:
            return
        top = ", ".join(f"{_printable(d)} ({e['lines']}{', tunnel' if e['tunnel'] else ''}"
                        f"{', flagged' if e['auto_alarm'] else ''})"
                        for d, e in list(self.as_counts()["dropped_names"].items())[:10])
        more = f", +{len(self.by_domain) - 10} more" if len(self.by_domain) > 10 else ""
        log = logger.warning if self.tunnel_lines else logger.info
        log(f"[!] {phase}: {self.lines} lines with malformed query names ({self.queries} queries, "
            f"{len(self.by_domain)} domains, {self.tunnel_lines} lines to tunneling domains): {top}{more}")


def generate_allowlists(detectors: list, global_allowlist: set) -> None:
    """Generate and assign allowlists to detectors after peacetime."""
    for detector in detectors:
        detector_name = type(detector).__name__
        # Get allowlist from detector's alarms (from peacetime)
        local_allowlist = detector.alarms
        detector.reset(clear_allowlist=True, reset_state=False)
        detector.allowlist = local_allowlist.union(global_allowlist)
        logger.info(f"[+] {detector_name} allowlist size: {len(detector.allowlist)}")


def run_peacetime(detectors: list, log_generator, tunneling_domains: set,
                  subdomain_case: str = DEFAULT_SUBDOMAIN_CASE) -> tuple:
    """Run peacetime phase to build allowlists.

    Sets ``peacetime_done`` when the phase has finished. ``subdomain_case``:
    see ``run_wartime()``.

    Returns:
        tuple: (peace_logcount, alldomains)
    """
    try:
        return _run_peacetime(detectors, log_generator, tunneling_domains, subdomain_case)
    finally:
        peacetime_done.set()


def _run_peacetime(detectors: list, log_generator, tunneling_domains: set, subdomain_case: str) -> tuple:
    """Peacetime loop; see ``run_peacetime()``."""
    alldomains = set()
    peace_logcount = 0
    dropped = DroppedNames(tunneling_domains)
    
    # The caller clears peacetime_stop_event before arming the phase timer;
    # clearing it here would swallow a stop that was already signalled.
    while not peacetime_stop_event.is_set():
        try:
            logline = next(log_generator)
        except StopIteration:
            logger.warning(f"\n⚠ Log ended after {peace_logcount} lines")
            break
        
        # Idle poll: the reader yields None so the stop event is re-checked.
        if logline is None:
            continue
        raw_qname = get_fqdn(logline)  # as captured, for the dropped-name record
        apply_subdomain_case_to_event(logline, subdomain_case)
        # Same guard as run_wartime(): events without a query name are skipped.
        if get_fqdn(logline) is None:
            continue

        domain = get_registered_domain(logline)
        if domain in tunneling_domains:
            logger.warning(f"[!] WARNING! Tunneling domain {domain} seen during peacetime!")

        # Peacetime drops every malformed name; the malformed-name rule alarms only in wartime.
        problem = query_name_problem(raw_qname)
        if problem or not domain:
            dropped.add(logline, raw_qname, domain, problem)
            logger.debug(f"[!] Malformed query name dropped: {_printable(raw_qname)}")
            continue
        
        # Only update progress every 100 lines
        if peace_logcount % 100 == 0:
            logger.info(f"[PEACETIME] Processing line {peace_logcount} ({domain})", extra={'progress': True})
        
        peace_logcount += 1
        
        if domain:
            alldomains.add(domain)

        for detector in detectors:
            detector.process_line(logline, False)

    dropped.log_summary("Peacetime")
    return peace_logcount, alldomains


def run_wartime(detectors: list, log_generator, tunneling_domains: set, global_allowlist: set,
                expansion_factor: float = 1.0, transfer_event: threading.Event = None,
                payload=None, subdomain_case: str = DEFAULT_SUBDOMAIN_CASE, paxson=None,
                stop_when_all_detected: bool = True) -> tuple:
    """Run one wartime window and evaluate all detectors on it.

    The domain universe used for TN and FPR contains only the registered
    domains seen in this wartime window. Domains seen during peacetime or in
    other DNSExfiltrator configurations are never part of it.

    Args:
        detectors: Detector instances to feed.
        log_generator: Generator yielding parsed log events (or None when idle).
        tunneling_domains: Ground-truth tunneling domains for this window.
        global_allowlist: Global allowlist (reported per detector).
        expansion_factor: Encoding expansion factor of the tunnel traffic in
            this window, used to estimate the real uplink data volume.
        transfer_event: Set when the window's tunnel has finished (the
            exfiltrated file has arrived, the tunnel pcap has been replayed,
            the client has exited; see ``finish_window()``). The window then
            keeps reading until it has caught up with the log as it was at
            that moment (or the log is idle), and ends with the reason given
            to ``finish_window()`` (``transfer_complete`` if the event was set
            directly). ``None`` disables this.
        payload: ``DNSExfilPayload`` of the configuration (DNSExfiltrator mode).
            Tunnel queries are then split into init, data and dilution queries,
            and every result gets ``net_up_bytes``: the file bytes of the unique
            data chunks that passed before the detector's alarm (exact, from the
            chunk length and the encoding). ``estimated_real_traffic_up_bytes``
            is set to the same value. Without it the estimate stays
            ``traffic_volume_up_bytes / expansion_factor``.
        subdomain_case: Case of the subdomain labels as the detectors get
            them (``preserve``, ``lowercase``, ``uppercase`` or ``0x20``),
            emulating where they observe DNS. Every event's ``dns.qname`` is
            rewritten before anything reads it; ground truth and payload
            accounting compare case-insensitively and are not affected.
        paxson: ``PaxsonWindow`` (``detection/paxson_bound.py``) for the
            window's tunnel domains, or ``None``. Every tunnel query that
            reaches the detectors is added with the query name as captured
            (before the case rewrite); malformed lines are dropped for it as
            for the detectors (see ``DroppedNames``). ``counts`` then gets the window's Paxson statistics and every
            result ``paxson_up_bytes`` (bound over the tunnel queries that
            passed before the detector's alarm, summed over the tunnel
            domains), ``paxson_up_bytes_by_domain`` and the window's
            ``exfil_rate_bytes_per_s``.

    Returns:
        tuple: (results, logcount, tunnel_count, seen_tunnels, alldomains, counts).
        ``logcount`` and ``tunnel_count`` count log lines (queries and
        responses). ``alldomains`` is the set of registered domains seen in
        this window. ``counts`` splits lines into ``total_queries``,
        ``total_responses``, ``tunnel_queries`` and ``tunnel_responses``, plus
        the dropped malformed lines (``DroppedNames.as_counts()``),
        ``stop_when_all_detected``: end the window once every detector has
        flagged every tunneling domain (``all_detected``). ``False`` for
        windows that run until their tunnel has finished.
        ``interrupted`` (True if Ctrl+C ended the window early) and
        ``stop_reason``: ``transfer_complete``, ``all_detected``, ``timer``,
        ``log_ended``, ``interrupted``, or a reason passed to
        ``request_wartime_stop`` (``user_skip``, ``user_stop``).
    """
    alldomains = set()
    tunneling_domains_seen = {domain: False for domain in tunneling_domains}
    
    logcount = 0
    tunnel_count = 0
    # tunnel_up_bytes / tunnel_down_bytes: the whole tunnel payload of the window,
    # the denominator of a detector's ULV% / DLV% (share leaked before its alarm).
    counts = {"total_queries": 0, "total_responses": 0, "tunnel_queries": 0, "tunnel_responses": 0,
              "tunnel_up_bytes": 0, "tunnel_down_bytes": 0}
    if payload is not None:
        # tunnel_net_up_bytes: file bytes of the unique data chunks in the window.
        counts.update({"tunnel_net_up_bytes": 0, "tunnel_data_queries": 0, "tunnel_init_queries": 0,
                       "tunnel_dilution_queries": 0, "tunnel_retried_queries": 0})
    dropped = DroppedNames(tunneling_domains)
    window_chunks = set()
    detector_chunks = [set() for _ in detectors]
    detector_net = [0] * len(detectors)
    
    # The caller clears wartime_stop_event before arming the phase timer;
    # clearing it here would swallow a stop that was already signalled.
    interrupted = False
    stop_reason = None
    drain_target = None
    try:
        while not wartime_stop_event.is_set():
            if transfer_event is not None and transfer_event.is_set():
                if drain_target is None:
                    path = getattr(log_generator, "path", None)
                    drain_target = log_end_offset(path) if path else 0
                    logger.info("[+] Transfer complete - finishing the window after catching up with the log")
                if getattr(log_generator, "offset", drain_target) >= drain_target:
                    stop_reason = _finish["reason"] or "transfer_complete"
                    break
            try:
                logline = next(log_generator)
            except StopIteration:
                logger.warning(f"\n⚠ Log ended after {logcount} lines")
                stop_reason = "log_ended"
                break

            # Idle poll: the reader yields None so the stop events are re-checked.
            # Idle after the transfer finished means the log has been caught up.
            if logline is None:
                if drain_target is not None:
                    stop_reason = _finish["reason"] or "transfer_complete"
                    break
                continue
            raw_qname = get_fqdn(logline)  # as captured, for the Paxson bound
            apply_subdomain_case_to_event(logline, subdomain_case)
            if get_fqdn(logline) is None:
                continue

            domain = get_registered_domain(logline)
            # Judged on the name as captured (before the case rewrite), see query_name_problem().
            problem = query_name_problem(raw_qname)
            rule_alarm = bool(domain) and problem in AUTO_ALARM_PROBLEMS
            if (problem or not domain) and not rule_alarm:
                # Malformed: dropped for the detectors, the counts and the Paxson bound.
                dropped.add(logline, raw_qname, domain, problem)
                logger.debug(f"[!] Malformed query name dropped: {_printable(raw_qname)}")
                continue

            alldomains.add(domain)

            # Only update progress every 100 lines
            if logcount % 100 == 0:
                logger.info(f"[WARTIME] Processing line {logcount} ({domain})", extra={'progress': True})
        
            istunnel = False
            logcount += 1
            response = is_response(logline)
            counts["total_responses" if response else "total_queries"] += 1
        
            if domain in tunneling_domains:
                tunneling_domains_seen[domain] = True
                istunnel = True
                tunnel_count += 1
                counts["tunnel_responses" if response else "tunnel_queries"] += 1
                if response:
                    counts["tunnel_down_bytes"] += answer_payload_bytes(logline)
                else:
                    counts["tunnel_up_bytes"] += query_payload_bytes(logline)
                logger.debug(f"[!] Tunneling seen...({domain})")
        
            if rule_alarm:
                # Malformed-name rule: a name with non-DNS characters (non-ASCII, control
                # characters, escapes, ...) counts as detected by every detector. The line is
                # counted above and enters the Paxson bound, but never reaches detect() or the decoder.
                dropped.add(logline, raw_qname, domain, problem, auto_alarm=True)
                if any([detector.flag_malformed(domain) for detector in detectors]):
                    logger.info(f"[!] {_printable(domain)}: query name with non-DNS characters "
                                f"({_printable(raw_qname)[:80]}); flagged for all detectors (malformed-name rule)")
                if paxson is not None and istunnel and not response:
                    # The alarming line itself never counts as leaked (only allowlisted detectors leak it).
                    paxson.add_event(logline, raw_qname, domain, _leak_mask(detectors, domain))
            else:
                chunk = payload.classify(logline) if payload is not None and istunnel else None
                if chunk is not None:
                    kind, key, size = chunk
                    counts[f"tunnel_{kind}_queries"] += 1
                    if kind == "data":
                        if key in window_chunks:
                            counts["tunnel_retried_queries"] += 1
                        else:
                            window_chunks.add(key)
                            counts["tunnel_net_up_bytes"] += size

                for detector in detectors:
                    detector.process_line(logline, istunnel)

                if paxson is not None and istunnel and not response:
                    paxson.add_event(logline, raw_qname, domain, _leak_mask(detectors, domain))

                # Net leakage per detector: data chunks that passed before its alarm
                # (same rule as traffic_volume_up_bytes: the alarming line is not counted).
                if chunk is not None and chunk[0] == "data":
                    for i, detector in enumerate(detectors):
                        if domain not in detector.alarms and chunk[1] not in detector_chunks[i]:
                            detector_chunks[i].add(chunk[1])
                            detector_net[i] += chunk[2]

            done = True

            for detector in detectors:
                if detector.alarms.intersection(tunneling_domains) != tunneling_domains or len(tunneling_domains) == 0:
                    done = False
                    break

            if done and stop_when_all_detected:
                logger.info("[+] All tunneling domains detected. Stopping Wartime...")
                stop_reason = "all_detected"
                wartime_stop_event.set()
    
    except KeyboardInterrupt:
        # Ctrl+C: stop reading and evaluate the partial window so its
        # results can still be written (status 'interrupted').
        interrupted = True
        logger.warning("\n[!] Interrupted: evaluating the partial wartime window")
    counts["interrupted"] = interrupted
    external, _external_stop["reason"] = _external_stop["reason"], None
    counts["stop_reason"] = "interrupted" if interrupted else (stop_reason or external or "timer")
    
    seen_tunnels = set([domain for domain, seen in tunneling_domains_seen.items() if seen])
    counts.update(dropped.as_counts())
    dropped.log_summary("Wartime window")
    
    if payload is not None:
        counts["exfil_file_bytes"] = payload.announced_size
        counts["init_encoding"] = payload.announced_encoding

    paxson_per_detector = None
    if paxson is not None:
        paxson_window, paxson_per_detector = paxson.finish(len(detectors))
        counts.update(paxson_window)
        counts["paxson_metadata"] = paxson.metadata()
        net = counts.get("tunnel_net_up_bytes")
        if payload is not None and net:
            active = counts["tunnel_active_seconds"]
            counts["net_rate_bytes_per_s"] = net / active if active > 0 else None
            counts["paxson_net_ratio"] = counts["paxson_bound_bytes"] / net
    # Net leak: one variable for every tunnel window. DNSExfiltrator windows decode the file bytes
    # exactly; windows without a decoder (tunnel replays) use the Paxson bound.
    paxson_net = payload is None and paxson_per_detector is not None and counts.get("tunnel_queries", 0) > 0
    if payload is not None:
        counts["tunnel_net_method"] = "decoded"
    elif paxson_net:
        counts["tunnel_net_up_bytes"] = counts["paxson_bound_bytes"]
        counts["net_rate_bytes_per_s"] = counts.get("exfil_rate_bytes_per_s")
        counts["tunnel_net_method"] = "paxson_bound"

    results = []
    for i, detector in enumerate(detectors):
        logger.debug(f"\n=== Evaluation of {type(detector).__name__} ===")
        result = detector.evaluate(
            seen_tunnels, alldomains, logcount, counts["tunnel_queries"], global_allowlist,
            tunneling_responses=counts["tunnel_responses"],
            expansion_factor=expansion_factor,
        )
        if payload is not None:
            result["net_up_bytes"] = detector_net[i]
            result["estimated_real_traffic_up_bytes"] = detector_net[i]
            result["net_volume_method"] = "decoded"
        elif paxson_net:
            result["net_up_bytes"] = paxson_per_detector[i]["paxson_up_bytes"]
            result["net_volume_method"] = "paxson_bound"
        else:
            result["net_volume_method"] = "expansion_factor"
        if paxson_per_detector is not None:
            result.update(paxson_per_detector[i])
        results.append(result)
    
    return results, logcount, tunnel_count, seen_tunnels, alldomains, counts


def _leak_mask(detectors: list, domain: str) -> int:
    """Bit ``i`` set if a line of ``domain`` got past detector ``i`` (allowlisted or not flagged yet).

    Same rule as ``traffic_volume_up_bytes``: the line that raises the alarm
    is not counted, allowlisted tunnel traffic counts as leaked.
    """
    mask = 0
    for i, detector in enumerate(detectors):
        if domain in detector.allowlist or domain not in detector.alarms:
            mask |= 1 << i
    return mask


def cfg_safe_get(cfg: dict, path: list[str], default: any = None) -> any:
    """safe get values from yaml with default values"""
    cur = cfg
    for key in path:
        if not isinstance(cur, dict) or key not in cur:
            return default
        cur = cur[key]
    return cur

def format_duration(seconds: float) -> str:
    """Convert seconds to a human-readable duration.

    The value is rounded to whole seconds. Seconds are omitted once the
    duration reaches an hour.

    Args:
        seconds: Duration in seconds (int or float), or ``None`` for a window
            that runs until its tunnel has finished.

    Returns:
        str: For example ``'1h20m'``, ``'5m30s'``, ``'0s'`` or ``'until finished'``.
    """
    if seconds is None:
        return "until finished"
    seconds = int(round(seconds or 0))
    hours = seconds // 3600
    minutes = (seconds % 3600) // 60
    secs = seconds % 60
    
    parts = []
    if hours > 0:
        parts.append(f"{hours}h")
    if minutes > 0:
        parts.append(f"{minutes}m")
    if secs > 0 and hours == 0:  # Only show seconds if no hours
        parts.append(f"{secs}s")
    
    return "".join(parts) or "0s"

# Phase stop events shared with main.py (set by PhaseTimer or by early stop).
wartime_stop_event = threading.Event()
# Set when the exfiltrated file has arrived at the server (see main.TransferWatcher).
transfer_complete_event = threading.Event()
# Reason for a stop requested from outside the timer (dashboard controls).
_external_stop = {"reason": None}
# Why the window's tunnel finished (set together with transfer_complete_event, see finish_window()).
_finish = {"reason": None}


def finish_window(reason: str) -> None:
    """Signal that the window's tunnel has finished, e.g. ``replay_complete`` or ``client_exited``.

    The first reason wins; ``run_wartime()`` then drains the log and ends the
    window with it.
    """
    if not transfer_complete_event.is_set():
        _finish["reason"] = reason
        transfer_complete_event.set()


def clear_window_finish() -> None:
    """Reset the finish signal before a window starts."""
    _finish["reason"] = None
    transfer_complete_event.clear()


def reset_wartime_stop() -> None:
    """Clear the stop event and any pending external stop reason (new window)."""
    _external_stop["reason"] = None
    wartime_stop_event.clear()


def request_wartime_stop(reason: str) -> None:
    """End the running wartime window now and record ``reason`` as its stop reason."""
    _external_stop["reason"] = reason
    wartime_stop_event.set()
peacetime_stop_event = threading.Event()
peacetime_done = threading.Event()

def load_detectors(detectors_path, active_detectors=None):
    """Load and instantiate detectors from ``detectors_path``.

    Every subdirectory with a ``detector.py`` is a detector package. Only
    concrete ``Detector`` subclasses defined in that ``detector.py`` are used;
    imported helper classes and other classes are ignored.

    Error policy: a detector listed in ``active_detectors`` that is missing or
    fails to import or instantiate aborts the run. Without an active list,
    a failing detector is logged with its traceback and skipped.

    Args:
        detectors_path: Directory containing one subdirectory per detector.
        active_detectors: Directory names to load, or None for all.

    Returns:
        list: Detector instances.

    Raises:
        RuntimeError: If an explicitly requested detector cannot be loaded.
    """
    from detection.detector_base.detector_base import Detector

    requested = set(active_detectors) if active_detectors is not None else None
    detectors = []
    failures = []
    found = set()
    for folder in sorted(os.listdir(detectors_path)):
        folder_path = os.path.join(detectors_path, folder)
        if not os.path.isdir(folder_path) or folder.startswith("__"):
            continue
        if requested is not None and folder not in requested:
            logger.info(f"⊘ Skipping {folder} (not in active detectors)")
            continue
        if not os.path.isfile(os.path.join(folder_path, "detector.py")):
            logger.warning(f"⚠ Skipping {folder} (no detector.py)")
            continue
        found.add(folder)
        logger.info(f"✓ Loading: {folder}")
        try:
            module = importlib.import_module(f"detection.detectors.{folder}.detector")
            classes = [obj for _, obj in inspect.getmembers(module, inspect.isclass)
                       if obj.__module__ == module.__name__ and issubclass(obj, Detector)
                       and not inspect.isabstract(obj)]
            if not classes:
                raise ImportError(f"no concrete Detector subclass in {folder}/detector.py")
            for cls in classes:
                detectors.append(cls())
        except Exception as e:
            logger.error(f"✗ Failed to load {folder}: {e}", exc_info=True)
            failures.append(folder)

    missing = sorted(requested - found) if requested is not None else []
    if missing:
        raise RuntimeError(f"Requested detectors not found in {detectors_path}: {missing}")
    if requested is not None and failures:
        raise RuntimeError(f"Requested detectors failed to load: {failures}")
    return detectors
