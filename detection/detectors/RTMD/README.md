# RT-MD

[Paper](https://doi.org/10.1145/3830454.3832620): *RT-MD: Host-Centric Real-Time
Detection of Multi-Domain DNS Data Exfiltration* (CCS 2026).
[Authors' code](https://github.com/kxxt/rt-md), revision
`50f5d900bd121e57ce2797119e7337fceccc3d5f` (GPL-3.0).

Uses the original Rust `bfcms` detector, cache, salted Bloom filter and Top-K
tracker, with the original configurable suffix lists. No classifier training
or checkpoint is needed. See [NOTICE](NOTICE) for vendored source attribution.

With Rust 1.90 installed, from the repository root:

```sh
cargo build --release --locked --manifest-path detection/detectors/RTMD/native/Cargo.toml
```

Place the authors' `allowlist/popularity/top-1m.csv` (Tranco LJL44, 2025-04-07)
at `detection/detectors/RTMD/data/top-1m.csv`, or set `RTMD_POPULARITY` to its path.
Then add `RTMD` to the existing `detectors.active` list. Missing resources fail
clearly; no downloads/builds occur during a benchmark. `RTMD_BINARY` optionally
selects a prebuilt worker. Build output and the popularity dataset stay outside Git.

`config.py` defaults to R=120 s and θ=2.0083 units/s (Table 2, DG, target FPR
0.001), using the authors' truncation to an integer threshold and strict `>`.
This is a published operating point, not a threshold calibrated on TunFrame.
Popularity filtering is enabled; disabling it is an explicit ablation.

Native decisions concern client hosts; TunFrame alarms use the eTLD+1 of each
reported Top-K domain. Results retain `native_host_alerts` and native counters.
Reverse-network attribution keys remain in host alerts when no eTLD+1 exists.
Framework allowlists and already-alarmed-domain suppression still apply, so
this adapter does not reproduce the authors' complete host-stream evaluation.
Responses are ignored; invalid/late queries are counted. Metric-only resets
preserve host state; full resets clear it. IPC timing is not paper throughput.

The original implementation checks duplicates before time resets and clears
the Bloom filter after inserting the first new query beyond the interval.
These released-code behaviors are preserved, including boundary re-counting.
Run `python -m pytest tests/test_rtmd.py` after building, then the full `tests/`
suite. The native core also detects 6/9 hosts on the released `adversial-md`
stream (23,361 queries), matching Table 2 at this threshold. That stream has no
benign hosts; the paper's FPR and private-data results remain unverified.
