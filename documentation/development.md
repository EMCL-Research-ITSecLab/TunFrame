# Development

## Project structure

```text
TunFrame/
├── main.py                        # Controller: setup, phases, windows, evaluation, results
├── example_config.yaml            # Template for config.yaml (config.yaml itself is not versioned)
├── requirements.txt
├── config/
│   ├── dns_config_generator.py    # BIND configs and rndc keys from the templates
│   └── templates/                 # resolver, root and TLD named.conf templates
├── detection/
│   ├── evaluate.py                # Detector loading, peacetime and wartime loops, allowlists
│   ├── exfil_payload.py           # Decodes DNSExfiltrator traffic: init, data, dilution, net volume
│   ├── paxson_bound.py            # Paxson bound: upper bound on the bytes tunnel queries can carry
│   ├── reporting.py               # Run directory: run.json, run.log, configs/
│   ├── monitoring.py              # Live metrics (metrics.jsonl) and dashboard control requests
│   ├── report_charts.py           # Charts and report.html of a run
│   ├── detector_base/
│   │   ├── detector_base.py       # Detector base class and metrics
│   │   ├── feature_extraction.py  # Helpers for DNS-collector events, eTLD+1 handling
│   │   ├── metrics.py             # TPR / FPR helpers
│   │   └── readfile.py            # Follows the DNS-collector JSON log
│   └── detectors/                 # One directory per detection method (not versioned)
├── docker/
│   ├── docker-compose.yml         # Resolver, simulated root/TLD, collector, replayer, DNSExfiltrator
│   ├── dnsexfiltrator-client/     # Client source and image; data/ holds the files to exfiltrate
│   ├── dnsexfiltrator-server/     # Server image; volume/ holds the server script
│   ├── dnsexfiltrator-tests/      # Protocol test suites for the tool
│   ├── dns-collector/             # Collector config; logs/ holds dnslogs.json
│   └── pcap-replayer/             # tcpreplay image
├── documentation/                 # This documentation
├── tests/                         # pytest suite (no Docker needed)
└── scripts/
    ├── dashboard.py               # Live dashboard (http://127.0.0.1:8050)
    ├── dashboard_static/          # Dashboard page, styles and charts
    └── validate_paxson_bound.py   # Paxson bound vs. known payload of DNSExfiltrator windows
```

## Tests

```bash
pip install -r requirements-dev.txt
python3 -m pytest tests
```

The suite runs without Docker. Run it after every change to `main.py`, `detection/` or `scripts/`.

| Module | Covers |
| --- | --- |
| `test_detector_base.py` | Confusion counts, leakage volumes, allowlist, `reset()`, feature helpers |
| `test_wartime_evaluation.py` | Peacetime and wartime evaluation, stop reasons, malformed names, subdomain case |
| `test_log_reader.py` | Collector log reader, timer and transfer-complete window ends |
| `test_config.py` | `config.yaml` validation: DNSExfiltrator configurations, durations, replays, pcaps |
| `test_watchers.py` | Phase timers, transfer and process-end watchers, transfer progress |
| `test_docker_commands.py` | Container commands and the generated BIND configuration (Docker is mocked) |
| `test_exfil_volume.py` | DNSExfiltrator net volume, ULV/DLV shares, Paxson bound per window |
| `test_paxson_bound.py` | The Paxson bound itself (`detection/paxson_bound.py`) |
| `test_run_report.py` | Run directory, `run.json`, `run.log`, charts, `report.html`, metrics, dashboard controls |
| `test_dashboard.py` | Dashboard server: run listing, control endpoint protection, log chunks |
| `test_wartime_wiring.py` | Order of the Docker orchestration steps in `main.py`, checked on its source |

The dashboard server tests bind a local port and are skipped where that is not permitted.

After a run with DNSExfiltrator windows, check the bound against the known payload:

```bash
python3 scripts/validate_paxson_bound.py results/<run>
```

It prints the bound I, the file bytes that crossed the tunnel P (`tunnel_net_up_bytes`), I/P and both rates per window, and exits non-zero if I < P anywhere: the encrypted archive is incompressible, so a bound below it is a bug.

## DNSExfiltrator test suites

`docker/dnsexfiltrator-tests/` holds two suites from the protocol review of the tool:

```bash
cd docker/dnsexfiltrator-tests
python3 -m unittest test_contract_differential -v   # 22 contract tests
python3 test_phase_d_fixes.py                        # 5 checks of the fixes
```

Both are self-contained Python re-implementations of the client and server logic; they do not run the C# client or the server script. They were written before base64 was removed and before the sequence number moved into its own label, so they model that earlier protocol. See the suite's [README](../docker/dnsexfiltrator-tests/README.md).

## Dependencies

`tldextract` is pinned in both `requirements.txt` and `docker/dnsexfiltrator-server/requirements.txt`: the Public Suffix List snapshot bundled with that version defines the registered domains (eTLD+1) used for ground truth, allowlists, alarms and the server's domain check. Change both pins together.

The BIND and DNS-collector images in `docker/docker-compose.yml` are pinned by digest, so every run uses the same resolver and collector versions (the git commit in `run_info` identifies them). To update, pull the new image, take its digest from `docker image inspect --format '{{index .RepoDigests 0}}' <image>`, replace it in the compose file and rerun a short experiment.

`pyppmd` and `dnspython` are pinned for the [Paxson bound](detectors.md#paxson-bound): the PPMd implementation determines the compressed sizes, and `dnspython` maps query type names to their numbers. Their versions are stored in every window file (`metadata.paxson_bound.versions`).

Optional on the host: `editcap` (Wireshark) to cut the peacetime part off the benign pcap, see [Run lifecycle](run-lifecycle.md#2-peacetime-optional).

## Adding a tunneling tool

Pre-recorded tunnel traffic needs no integration: replay it in a tunnel replay window (`traffic.tunnel.replay` with `traffic.tunnel.pcaps`, or `traffic.tunnel.pcap` and `traffic.tunnel.tunneling_domains` for a single pcap); several pcaps run in separate windows.

A live tool needs:

1. separate client and server images,
2. both containers in `docker/docker-compose.yml`, the client on `client-network` (querying the resolver at `172.16.0.2`), the server on `server-network` (`192.168.0.0/16`); the simulated TLD forwards the routed domains to `DNSEXFIL_SERVER_IP` in `main.py` (`192.168.4.4`), so a second live tool needs its own address there,
3. integration in `main.py` like DNSExfiltrator: its domains passed to `generate_all_configs` so they are routed to the server, a window per run of the tool with the tool's domains as ground truth, and starting and stopping the tool per window.

`traffic.tunnel.tunneling_domains` does not route anything; it only declares the domains of a replayed pcap.
