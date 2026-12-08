# AGENTS.md

Guidance for coding agents working in this repository.

TunFrame benchmarks DNS tunneling detectors against adversarial evasion (bachelor's thesis project). A host-side controller (`main.py`) drives an isolated Docker DNS environment, replays benign/tunnel pcaps and runs a modified DNSExfiltrator live, feeds every logged query/response to the detectors, and evaluates them per window. The `documentation/` pages are the authoritative spec; read the relevant one before changing behaviour.

## Commands

```bash
source .venv/bin/activate                     # CPython 3.12 venv; keep code 3.9-compatible where it costs nothing
pip install -r requirements-dev.txt
python3 -m pytest tests                       # full suite, no Docker needed
python3 -m pytest tests/test_paxson_bound.py  # one module
python3 -m pytest tests/test_config.py -k until_finished   # one test by name

python3 main.py                               # live run; needs Docker, reads ./config.yaml (fixed path, unversioned; template: example_config.yaml)
python3 scripts/dashboard.py                  # dashboard on 127.0.0.1:8050 (--results DIR --port N)
python3 scripts/validate_paxson_bound.py results/<run>   # offline check: bound I >= decoded payload P per window
```

`main.py` has no CLI: running it starts a real experiment, so never use it as a smoke test. Run the pytest suite after every change to `main.py`, `detection/` or `scripts/`. Dashboard server tests bind a local port and skip where that is not allowed. There is no linter configured.

`docker/dnsexfiltrator-tests/` holds separate unittest suites that model an older protocol version of the tool (see its README); they are not part of `pytest tests`.

## Architecture

**Run flow** (all in the main thread of `main.py`, no detection thread): `setup → peacetime → benign-only window → tunnel replay window(s) → one window per DNSExfiltrator configuration → evaluation`. Every phase is optional. `run_setup()`, `run_peacetime_phase()`, `run_wartime_phase()` and `main()` are the entry points; each phase is bounded by a cancellable `PhaseTimer` plus watchers (`TransferWatcher`, `ProcessEndWatcher`) that set stop reasons (`timer`, `all_detected`, `transfer_complete`, `replay_complete`, `client_exited`, `user_skip`, …). Stop events live in `detection/evaluate.py` (`wartime_stop_event`, `peacetime_stop_event`, …) and are reset by `tests/conftest.py`.

**Data path:** the DNS-collector container writes every query/response the resolver sees (plus packets tcpreplay sends on dummy interface `replay0`) as JSON lines to `docker/dns-collector/logs/dnslogs.json`. `detection/detector_base/readfile.py` follows that file from the byte offset where each phase started (the log is cleared only at setup, never truncated mid-run). `detection/evaluate.py` loads detectors, runs the peacetime/wartime loops over the log, applies allowlists and the malformed-name rule, and calls each detector's `detect()`.

**Detectors** live in `detection/detectors/<Name>/detector.py` (contents unversioned except `MarkAll`), subclass `Detector` from `detection/detector_base/detector_base.py`, and add the registered domain (eTLD+1) to `self.alarms`. `Detector.evaluate()` computes domain-level TP/FP/FN/TN per window plus leakage fields. Peacetime alarms become each detector's allowlist; detectors are reset (allowlist kept, `on_phase_reset()` called) before each DNSExfiltrator configuration and each further replay window.

**Key invariants:**
- Registered domain (eTLD+1, via `tldextract` against the ICANN section of the PSL bundled with the pinned version) is the single key for ground truth, allowlists and alarms. `tldextract` is pinned in both `requirements.txt` and `docker/dnsexfiltrator-server/requirements.txt`; change both together.
- Query names are classified by `query_name_problem()` in `feature_extraction.py`: valid → `detect()`; non-DNS characters → in wartime alarm for *every* detector (`rule_alarms`), dropped in peacetime; empty label / no registered domain → dropped everywhere.
- `net_up_bytes` is the one "net leak" used for all means/rankings: exactly decoded file bytes in DNSExfiltrator windows (`detection/exfil_payload.py`), the Paxson bound in tunnel replays. Leak shares (ULV/DLV %) are only aggregated over DNSExfiltrator windows. The benign-only window is excluded from all tunnel aggregates.
- `detection/paxson_bound.py` is a lossless upper bound (Paxson et al. 2013) over names, query types and timing; `pyppmd` and `dnspython` are pinned because they determine the numbers.

**Results:** `detection/reporting.py` manages `results/<name>_<timestamp>/` (`run.json`, `run.log`, `configs/<window>.json`); `detection/monitoring.py` writes `metrics.jsonl` and reads `control.json` (dashboard skip/stop); `detection/report_charts.py` writes charts and `report.html`. `scripts/dashboard.py` + `scripts/dashboard_static/` (plain JS, no build step) serve the live dashboard from those files; it is localhost-only and its only write is `control.json`.

**Docker** (`docker/docker-compose.yml`, images pinned by digest): profile `essential` = BIND resolver (172.16.0.2), root/TLD simulators, collector, pcap-replayer; profile `dnsexfiltrator` = client (172.16.40.40) and server (192.168.4.4). BIND configs and per-run rndc keys are generated by `config/dns_config_generator.py` from `config/templates/`; only DNSExfiltrator domains are routed to the server.

## Conventions

- Adding or renaming a `config.yaml` key: update `KNOWN_CONFIG_KEYS` / `RENAMED_CONFIG_KEYS` / `IGNORED_CONFIG_KEYS` in `main.py`, `example_config.yaml`, `documentation/configuration.md`, and `tests/test_config.py`.
- `tests/test_wartime_wiring.py` asserts on `main.py` source text (e.g. loop headers like `for replay_idx, replay in enumerate(replays)`, call order of Docker steps). Renaming or reordering those lines breaks it; prefer behaviour tests where Docker is not needed.
- Behaviour changes ship with the matching `documentation/*.md` update in the same commit.
- Commits use Conventional Commits with a scope: `feat(metrics): …`, `fix(main): …`, `docs: …`, `test: …`.
