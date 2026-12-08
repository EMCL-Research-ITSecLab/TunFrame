"""Check the Paxson bound against the known payload of DNSExfiltrator windows.

Usage: python scripts/validate_paxson_bound.py results/<run> [results/<run> ...]

For every DNSExfiltrator window of a run, P is the number of file bytes that
actually crossed the tunnel (``tunnel_net_up_bytes``: the unique data chunks,
decoded exactly; on a completed transfer the zipped, encrypted archive). The
RC4-encrypted archive is incompressible, so the Paxson bound I of the
window's tunnel queries must be at least P. I < P means the bound failed and
there is a bug. ``source_file_bytes`` (the uncompressed CSV) is deliberately
not used: it is compressible, so I < source size is no contradiction.

Tunnel replay windows have no known payload; they are listed with their
bound and exfiltration rate only. Exit status 1 if any window has I < P,
2 if no DNSExfiltrator window with a Paxson bound was found.
"""
import json
import sys
from pathlib import Path


def _fmt_rate(value):
    return f"{value:,.1f} B/s" if value is not None else "–"


def check_run(run_dir: Path) -> tuple:
    """Print one line per window; return (checked windows, failed windows)."""
    checked, failed = 0, []
    files = sorted((run_dir / "configs").glob("*.json"))
    if not files:
        print(f"{run_dir}: no window files in configs/")
        return 0, []
    print(f"\n{run_dir}")
    print(f"{'window':<44} {'I (B)':>9} {'P (B)':>9} {'I/P':>7} {'rate I':>12} {'rate P':>12}  check")
    for path in files:
        data = json.loads(path.read_text())
        stats = (data.get("metadata") or {}).get("dataset_statistics") or {}
        bound = stats.get("paxson_bound_bytes")
        if bound is None:
            print(f"{path.stem:<44} {'–':>9}  (no Paxson bound: run predates the metric or window skipped)")
            continue
        # Only decoded windows have a known payload; in replay windows the net leak IS the bound.
        decoded = stats.get("tunnel_net_method", "decoded") == "decoded" and "tunnel_data_queries" in stats
        payload = stats.get("tunnel_net_up_bytes") if decoded else None
        rate = _fmt_rate(stats.get("exfil_rate_bytes_per_s"))
        if payload is None:
            print(f"{path.stem:<44} {bound:>9} {'–':>9} {'–':>7} {rate:>12} {'–':>12}  no known payload")
            continue
        if payload == 0:
            print(f"{path.stem:<44} {bound:>9} {0:>9} {'–':>7} {rate:>12} {'–':>12}  no data chunks")
            continue
        checked += 1
        ok = bound >= payload
        if not ok:
            failed.append(path.stem)
        note = "" if stats.get("net_volume_check") in (None, "match") else f" ({stats['net_volume_check']})"
        print(f"{path.stem:<44} {bound:>9} {payload:>9} {bound / payload:>7.3f} {rate:>12} "
              f"{_fmt_rate(stats.get('net_rate_bytes_per_s')):>12}  {'ok' if ok else 'FAIL: I < P'}{note}")
    return checked, failed


def main(argv) -> int:
    if not argv:
        print(__doc__.strip().splitlines()[2])
        return 2
    checked, failed = 0, []
    for arg in argv:
        c, f = check_run(Path(arg))
        checked += c
        failed += f
    print()
    if failed:
        print(f"FAIL: the bound is below the known payload in {len(failed)} of {checked} windows: {', '.join(failed)}")
        return 1
    if not checked:
        print("No DNSExfiltrator window with a Paxson bound found.")
        return 2
    print(f"OK: I >= P in all {checked} DNSExfiltrator windows.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
