# Detectors and metrics

## Writing a detector

1. Create a directory under `detection/detectors/` named after the method, with a `detector.py` in it. (The contents of `detection/detectors/` are not versioned.)
2. In `detector.py`, subclass `Detector` from [`detection/detector_base/detector_base.py`](../detection/detector_base/detector_base.py) and implement `detect(logline)`. Add the registered domain (eTLD+1) to `self.alarms` when it should raise an alarm.
3. Optionally override `on_phase_reset()` to clear internal state (windows, trackers, sketches) when the detector is reset between windows (see [Lifecycle](#lifecycle)).

```python
from detection.detector_base.detector_base import Detector
from detection.detector_base.feature_extraction import get_registered_domain, extract_subdomain_string, shannon_entropy


class HighEntropy(Detector):
    def detect(self, logline: dict):
        if shannon_entropy(extract_subdomain_string(logline)) > 4.0:
            self.alarms.add(get_registered_domain(logline))
```

Only concrete `Detector` subclasses defined in `detector.py` itself are loaded; imported helper classes are ignored. `detectors.active` selects detectors by directory name. A listed detector that is missing or fails to load aborts the run; without the list, every detector is loaded and failing ones are skipped with their traceback.

### Log lines

`detect()` receives one parsed DNS-collector event per query or response the resolver saw, e.g. `dns.qname` (its subdomain labels in the case set by [`global.subdomain_case`](configuration.md#global), by default as captured), `dns.qtype`, `dns.flags.qr` (response), `dns.rcode`, `dns.resource-records.an` (answers), `network.query-ip`, `dnstap.timestamp-rfc3339ns`. [`detection/detector_base/feature_extraction.py`](../detection/detector_base/feature_extraction.py) has helpers for them, among others `get_fqdn`, `get_registered_domain`, `extract_subdomain_string`, `shannon_entropy`, `is_response`, `extract_record_type`, `extract_ttl`, `extract_packet_size`, `extract_query_ip`, `extract_timestamp`, `get_txt_content`, `query_payload_bytes` and `answer_payload_bytes`.

Registered domains are computed with `tldextract` against the ICANN section of the Public Suffix List snapshot bundled with the pinned `tldextract` version (private suffixes are not suffixes); ground truth, allowlists and alarms all use this key.

### What reaches `detect()`

Events without a query name are skipped for all detectors. Every other query name, as captured, falls into one of three classes (`query_name_problem()` in [`feature_extraction.py`](../detection/detector_base/feature_extraction.py)):

| Class | Example | What happens |
| --- | --- | --- |
| Only DNS characters: ASCII letters, digits, `-`, `_`, dots between labels | `www.example.com`, `_dmarc.example.com`, `_ldap._tcp.corp.de`, labels over 63 characters | Evaluated normally (below) |
| **Non-DNS character**: anything else, e.g. non-ASCII letters, `U+FFFD` from undecodable bytes, control characters, spaces, `*`, `/`, the backslash escapes the collector writes for special bytes | `tä.tunnel.com`, `a\200b.example.com` | **Wartime (every tunnel window and the benign-only window): malformed-name rule.** The registered domain is added to the alarms of **every** detector (unless allowlisted), as if each had flagged it; the line counts as a normal line (query, tunnel query) and enters the Paxson bound, but never reaches `detect()` or the DNSExfiltrator decoder. A run-log line names each domain flagged this way, and each result lists them in `rule_alarms` / `rule_alarm_count` (they are part of `alarms_raised`, TP and FP). **Peacetime:** dropped, no alarm (so it never ends up in an allowlist) |
| Empty label (`a..b.example.com`, a leading dot), or no registered domain (`localhost`, mDNS `….local`) | | Dropped for every detector, the counts and the Paxson bound (the only lines the bound leaves out) |

Every phase records the affected lines per registered domain, with the broken rules, whether the rule raised an alarm, and a few names as captured, in the window file (`dataset_statistics.dropped_names`, see [Output](output.md#window-files)) and as one summary line in the run log, so a run shows afterwards which domains did not match the rules. Names with underscores or long labels used to be dropped as well; since they now reach the detectors, FPR and TN are not directly comparable with runs from before this change.

For every line that is evaluated normally, per detector:

1. If its registered domain is in the detector's **allowlist**, `detect()` is not called. Tunnel traffic skipped this way is counted separately (`allowlisted_tunnel_*`) and counts as leaked.
2. If the detector has **already flagged** the domain in the current phase, `detect()` is not called either; the decision for that domain is final (counted as `alarmed_lines_skipped`).
3. Otherwise `detect()` runs and its time is measured.

### RT-MD adapter

The optional [RTMD plugin](../detection/detectors/RTMD/README.md) runs the authors'
Rust host-centric detector through a synchronous worker. Build the native worker
and install the original Tranco resource before selecting `RTMD` in
`detectors.active`. It requires no trained model. Top-K attribution domains are
projected to the framework's registered-domain keys; `native_host_alerts` retains
the host decisions and native attribution. Reverse-network keys that cannot be
projected remain visible there. Existing allowlist, malformed-name and
already-alarmed-domain rules still apply. Metric-only resets preserve native
state; full phase resets clear it. See the plugin README for its published
operating point and preserved paper/code differences.

## Lifecycle

| Moment | What happens to each detector |
| --- | --- |
| Run start | Fresh instance; empty allowlist |
| Peacetime | Sees all lines as benign |
| End of peacetime | Its alarms become its allowlist, together with the global allowlist. Alarms and counters are cleared; internal state is kept |
| Benign-only window | Before it: reset (allowlist kept, `on_phase_reset()` called) if a DNSExfiltrator configuration follows directly, otherwise unchanged. After it: alarms and counters cleared, state kept |
| Tunnel replay window | Continues from the previous phase |
| Each DNSExfiltrator configuration | Reset before it: alarms, counters and timing cleared, allowlist kept, `on_phase_reset()` called |

Alarms are therefore always per window: a domain flagged in one window is inspected again in the next.

## Metrics

After every window `Detector.evaluate()` classifies every registered domain seen in that window (the window's domain universe; domains of other phases never count):

| Class | Domains |
| --- | --- |
| TP | flagged tunneling domains |
| FP | flagged domains that are not tunneling domains |
| FN | tunneling domains seen in the window but not flagged |
| TN | all other domains seen in the window |

Tunneling domains are the window's ground truth (see [Run lifecycle](run-lifecycle.md#4-tunnel-windows-wartime)) that actually appeared in it; if no tunnel traffic appeared, there are none. Alarms on allowlisted domains are discarded.

From these: `precision`, `recall` (= `tpr`), `f1`, `fpr` = FP / (FP + TN), `accuracy`. All are 0 when undefined. The lists `alarms_raised`, `true_positives_list`, `false_positives_list` and `false_negatives_list` are stored as well, plus `rule_alarms` and `rule_alarm_count`: the alarms the malformed-name rule raised (see [What reaches `detect()`](#what-reaches-detect)), so a detector's own alarms can be told apart.

### Leakage

| Field | Meaning |
| --- | --- |
| `traffic_volume_up_bytes` | Query payload (all subdomain label bytes) of tunnel queries that passed before the detector flagged their domain; the alarming line itself is not counted |
| `traffic_volume_down_bytes` | Answer RDATA bytes of tunnel responses before the alarm |
| `allowlisted_tunnel_*` | Lines, queries, responses and bytes of tunnel traffic that the allowlist kept from the detector |
| `net_up_bytes` | **Net leak**, one variable for every tunnel window and the one all means, rankings and comparisons use: the bytes that left before the alarm. DNSExfiltrator windows: file bytes of the unique data chunks that passed before the alarm, decoded exactly from the traffic (see [DNSExfiltrator](dnsexfiltrator.md#what-the-metrics-read-from-the-traffic)); `net_volume_method: "decoded"`. Tunnel replays (no decoder): the Paxson bound of the queries before the alarm, i.e. `paxson_up_bytes`; `net_volume_method: "paxson_bound"` |
| `estimated_real_traffic_up_bytes` | Equal to `net_up_bytes` in DNSExfiltrator windows; otherwise `traffic_volume_up_bytes / expansion_factor` (`net_volume_method: "expansion_factor"`) |
| `ulv_percent` | Uplink leaked share: the net leak over the whole transfer. DNSExfiltrator: `net_up_bytes` over the file size the client announced (`ulv_basis: "file"`), i.e. how much of the zipped, encrypted file left before the alarm. Tunnel replays: `net_up_bytes` over the Paxson bound of all tunnel queries of the window (`ulv_basis: "paxson_bound"`). Otherwise the share of the window's raw tunnel uplink (`ulv_basis: "tunnel_payload"`) |
| `dlv_percent` | Downlink leaked share of the window's raw tunnel answer bytes |
| `paxson_up_bytes` | Paxson bound (see below) of the tunnel queries that passed before the alarm: at most this many bytes left, whatever the tunnel's encoding. Summed over the window's tunnel domains; `paxson_up_bytes_by_domain` has the parts |
| `paxson_ulv_percent` | `paxson_up_bytes` over the Paxson bound of all tunnel queries of the window (`paxson_bound_bytes`) |
| `exfil_rate_bytes_per_s` | Exfiltration rate of the window, the same for every detector: Paxson bound of all tunnel queries over the time from the first to the last tunnel query (`null` with fewer than two) |

Allowlisted tunnel traffic counts as leaked in `ulv_percent`, `dlv_percent` and `paxson_ulv_percent`. They are `null` when the window had no tunnel traffic to relate to.

### Paxson bound

[`detection/paxson_bound.py`](../detection/paxson_bound.py) implements the information measurement of Paxson et al., *Practical Comprehensive Bounds on Surreptitious Communication Over DNS* (USENIX Security 2013, §2, §5.3, §6.5), as an upper-bound metric. It is not a detector: no thresholds, no fast filter, no cached-query filter, no inspected-domain list. It is computed for the ground-truth tunnel domains of every window and is mainly meant for **tunnel replays**, where the payload is unknown and `estimated_real_traffic_up_bytes` relies on a guessed expansion factor. In DNSExfiltrator windows the exact `net_up_bytes` stays the reference and the bound is a cross-check (`paxson_net_ratio`, [validation script](development.md#offline-checks)).

Queries are grouped per client and registered domain (eTLD+1) and sorted by capture time. Per group three streams are encoded reversibly and compressed with raw DEFLATE (zlib level 9), bzip2 (level 9) and PPMd8 (`pyppmd`, order 6, 16 MiB, with end mark); the smallest output of each stream counts:

| Part | Stream |
| --- | --- |
| `I_name` | The smaller of A: all names joined with `..` (an empty label, so the join can be split again), and B: the distinct names joined the same way plus their 1-based indices as 24-bit integers |
| `I_type` | Numeric query types (A = 1, AAAA = 28, TXT = 16) as 16-bit integers |
| `I_time` | Intervals between consecutive queries in units of 10 ms (rounded half up) as 32-bit integers; 0 for a single query |

`I = I_name + I_type + I_time` in bytes. Since every step is lossless, the bound never under-estimates the information the queries carry, whatever the encoding (names, codebook-style repetition, query types, timing). Integers are big-endian; a value that does not fit is an error, never truncated. Like the paper, the bound ignores the few bits needed to tell which compressor or variant won.

**Letter case.** As in the paper, case is kept unless the configuration guarantees that it cannot carry information. Then names are lowercased:

| Condition | Case | Why |
| --- | --- | --- |
| `global.subdomain_case: "0x20"` | lowercase | A resolver with 0x20 encoding randomises case, so the attacker cannot use it |
| DNSExfiltrator window, encoding `base32`, `base32map` or `hex` | lowercase | The client lowercases every query |
| Tunnel replay, benign traffic, `subdomain_case` `preserve`, `lowercase` or `uppercase` | keep | The encoding of a recorded tool is unknown; `lowercase` and `uppercase` only change the defender's log view |

With case kept, the name is the whole query name as captured, because the case of the registered domain itself carries information; lowercased, it is the query name minus the registered domain. A DNSExfiltrator configuration whose case cannot be decided aborts the run at setup. The metric reads names as captured, before `global.subdomain_case` rewrites them for the detectors. It covers every tunnel query the detectors see or that raises the malformed-name rule; only dropped lines (empty labels, no registered domain) stay out (see [What reaches `detect()`](#what-reaches-detect)). A name that would break the `..` separator (leading or trailing dot, empty label, leading backslash) is escaped reversibly: a leading `\`, then `\` as `\\` and `.` as `\d`.

The window file stores the statistics per domain and per group in `dataset_statistics` and the parameters, library versions and the case decision with its reason in `metadata.paxson_bound` (see [Output](output.md#window-files)).

### Benign-only window

There is no tunnel traffic, so every alarm is a false positive and FP, TN and `fpr` are the meaningful figures. Each detector additionally gets `fp_domains_per_hour`: falsely flagged registered domains per hour of the window.

### Performance

`runtime` (seconds spent in `detect()`), `avg_process_time_ms` (per `detect()` call), `processed_lines`, `detect_calls`, `alarmed_lines_skipped`, `total_loglines`, plus the allowlist size and the detector-specific part of the allowlist (`unique_allowlist`).
