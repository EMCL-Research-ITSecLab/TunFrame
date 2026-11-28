"""Paxson bound: an upper bound on the bytes a stream of DNS queries can carry.

Implements the information measurement of Paxson et al., "Practical
Comprehensive Bounds on Surreptitious Communication Over DNS" (USENIX Security
2013, §2, §5.3, §6.5) as a leakage METRIC, not as a detector: there are no
thresholds, no fast filter (§6.4), no cached-query filter (§6.1) and no
inspected-domain list (§6.6).

Per group of queries (default key: client and registered domain, eTLD+1) three
streams are encoded reversibly and compressed with several lossless
compressors; the smallest output of each stream counts:

    I_name = min(A, B)
        A = best(b"..".join(names) + b"..")
        B = best(b"..".join(D) + b"..") + best(pack_u24(idx))
            D: distinct names in order of first occurrence, idx: 1-based index into D
    I_type = best(pack_u16(qtypes))                  numeric RR types (A=1, AAAA=28, TXT=16)
    I_time = best(pack_u32(round(dt / R)))           R = 10 ms; 0 if L < 2
    I      = I_name + I_type + I_time                bytes

``best(b) = min over compressors C of len(C(b))``. ``".."`` is an empty label,
which no DNS name contains, so the concatenations can be split again. Because
every encoding and compressor is lossless, ``I`` never under-estimates the
information in the queries, whatever encoding the tunnel uses.

Letter case (``resolve_case``): case is kept, as in the paper, unless the
configuration guarantees that it cannot carry information; then names are
lowercased. In keep mode the name is the whole query name as captured, because
the case of the registered domain itself carries information (§5.3). In
lowercase mode it is the query name minus the eTLD+1.

Like the paper, the bound does not count the few bits a decoder would need to
know which compressor and which variant (A/B) won, nor the stream lengths.
"""
from __future__ import annotations

import bz2
import platform
import re
import zlib
from dataclasses import dataclass, field
from importlib import metadata as _metadata
from typing import Callable, Iterable, Optional

import dns.rdatatype
import pyppmd

from detection.detector_base.feature_extraction import _EXTRACT, json_safe_get, is_response, registered_domain

# Assumed timing resolution of the attacker (§5.3: median jitter 32 ms, a quarter of clients < 10 ms).
TIME_RESOLUTION_NS = 10_000_000
SEPARATOR = b".."
CASE_KEEP = "keep"
CASE_LOWER = "lowercase"
GROUPING = "client_etld1"

# DNSExfiltrator encodings whose output is lowercase only (the client calls
# ToLower() on every init part and data chunk, docker/dnsexfiltrator-client/dnsExfiltrator.cs).
LOWERCASE_ENCODINGS = frozenset({"base32", "base32map", "hex"})


# --------------------------------------------------------------------------- compressors

@dataclass(frozen=True)
class Compressor:
    """A lossless compressor in raw or minimal-header form, with its inverse."""
    name: str
    params: dict
    compress: Callable[[bytes], bytes]
    decompress: Callable[[bytes], bytes]


def _deflate(data: bytes) -> bytes:
    c = zlib.compressobj(9, zlib.DEFLATED, -15, 9, zlib.Z_DEFAULT_STRATEGY)
    return c.compress(data) + c.flush(zlib.Z_FINISH)


def _inflate(data: bytes) -> bytes:
    d = zlib.decompressobj(-15)
    out = d.decompress(data) + d.flush()
    if not d.eof:
        raise ValueError("raw DEFLATE stream is not terminated")
    return out


_PPMD_ORDER = 6
_PPMD_MEM = 16 << 20
_PPMD_RESTORE = pyppmd.PPMD8_RESTORE_METHOD_RESTART


def _ppmd(data: bytes) -> bytes:
    enc = pyppmd.Ppmd8Encoder(_PPMD_ORDER, _PPMD_MEM, _PPMD_RESTORE)
    # The end mark makes the stream self-delimiting: decoding needs no length.
    return enc.encode(data) + enc.flush(endmark=True)


def _unppmd(data: bytes) -> bytes:
    dec = pyppmd.Ppmd8Decoder(_PPMD_ORDER, _PPMD_MEM, _PPMD_RESTORE)
    out = dec.decode(data, -1)
    if not dec.eof:
        raise ValueError("PPMd stream has no end mark")
    return out


COMPRESSORS = {
    "deflate": Compressor("deflate", {"library": "zlib", "level": 9, "wbits": -15, "mem_level": 9,
                                      "format": "raw DEFLATE (RFC 1951), no header"},
                          _deflate, _inflate),
    "bzip2": Compressor("bzip2", {"library": "bz2", "level": 9,
                                  "format": "bzip2 stream (4-byte header and end-of-stream marker cannot be omitted)"},
                        lambda b: bz2.compress(b, 9), bz2.decompress),
    "ppmd": Compressor("ppmd", {"library": "pyppmd", "variant": "PPMd8 (var. I rev. 1)", "max_order": _PPMD_ORDER,
                                "mem_size": _PPMD_MEM, "restore_method": "restart", "endmark": True,
                                "format": "raw range-coder stream with end mark, no header"},
                       _ppmd, _unppmd),
}
# Paxson's set (gzip, bzip2, ppmd); gzip is replaced by headerless DEFLATE.
DEFAULT_COMPRESSORS = ("deflate", "bzip2", "ppmd")


def parse_compressors(value) -> tuple:
    """Validate a compressor list (config ``metrics.paxson.compressors``); ``None`` means the default.

    Raises:
        ValueError: For an empty list or an unknown name.
    """
    if value is None:
        return DEFAULT_COMPRESSORS
    if isinstance(value, str) or not isinstance(value, (list, tuple)) or not value:
        raise ValueError(f"metrics.paxson.compressors must be a non-empty list (got {value!r})")
    names = []
    for entry in value:
        name = str(entry).strip().lower()
        if name not in COMPRESSORS:
            raise ValueError(f"unknown Paxson compressor {entry!r}; known: {', '.join(COMPRESSORS)}")
        if name not in names:
            names.append(name)
    return tuple(names)


def best(data: bytes, compressors: Iterable[str] = DEFAULT_COMPRESSORS) -> tuple:
    """Return ``(size, compressor name)`` of the smallest compressed form of ``data``."""
    result = None
    for name in compressors:
        size = len(COMPRESSORS[name].compress(data))
        if result is None or size < result[0]:
            result = (size, name)
    if result is None:
        raise ValueError("no compressor given")
    return result


# --------------------------------------------------------------------------- packing

def _pack(values, width: int) -> bytes:
    limit = 1 << (8 * width)
    out = bytearray()
    for v in values:
        v = int(v)
        if v < 0 or v >= limit:
            raise OverflowError(f"value {v} does not fit into an unsigned {8 * width}-bit integer")
        out += v.to_bytes(width, "big")
    return bytes(out)


def pack_u16(values) -> bytes:
    return _pack(values, 2)


def pack_u24(values) -> bytes:
    return _pack(values, 3)


def pack_u32(values) -> bytes:
    return _pack(values, 4)


def unpack(data: bytes, width: int) -> list:
    """Inverse of ``pack_u16/u24/u32``."""
    if len(data) % width:
        raise ValueError("length is not a multiple of the integer width")
    return [int.from_bytes(data[i:i + width], "big") for i in range(0, len(data), width)]


# --------------------------------------------------------------------------- queries

@dataclass(frozen=True, slots=True)
class Query:
    """One DNS query as the metric sees it.

    ``cache_hit`` is reserved for a later cached-query filter (§6.1) and is
    ignored by the metric.
    """
    timestamp_ns: int
    client: str
    qname: str
    qtype: int
    cache_hit: Optional[bool] = None


_RFC3339 = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[Tt ](\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|z|[+-]\d{2}:\d{2})$")


def parse_timestamp_ns(text: str) -> int:
    """Parse an RFC 3339 timestamp with up to nanosecond precision to integer Unix ns.

    Raises:
        ValueError: If ``text`` is not such a timestamp.
    """
    from datetime import datetime, timezone, timedelta
    m = _RFC3339.match(str(text or "").strip())
    if not m:
        raise ValueError(f"not an RFC 3339 timestamp: {text!r}")
    year, month, day, hour, minute, second, frac, tz = m.groups()
    if tz in ("Z", "z"):
        offset = timezone.utc
    else:
        sign = 1 if tz[0] == "+" else -1
        offset = timezone(sign * timedelta(hours=int(tz[1:3]), minutes=int(tz[4:6])))
    base = datetime(int(year), int(month), int(day), int(hour), int(minute), int(second), tzinfo=offset)
    frac_ns = int((frac or "0")[:9].ljust(9, "0"))
    return int(base.timestamp()) * 1_000_000_000 + frac_ns


def qtype_number(qtype) -> int:
    """Numeric RR type of a type mnemonic (``"AAAA"`` -> 28, ``"TYPE65"`` -> 65) or number.

    Raises:
        ValueError: If the type is unknown.
    """
    if isinstance(qtype, int) and not isinstance(qtype, bool):
        value = qtype
    else:
        try:
            value = int(dns.rdatatype.from_text(str(qtype).strip()))
        except Exception as e:
            raise ValueError(f"unknown query type {qtype!r}") from e
    if not 0 <= value <= 0xFFFF:
        raise ValueError(f"query type {qtype!r} out of range")
    return value


def _strip_root(qname: str) -> str:
    return qname[:-1] if qname.endswith(".") else qname


def query_from_event(event: dict, qname: Optional[str] = None) -> Optional[Query]:
    """Build a ``Query`` from a DNS-collector event; ``None`` for a response.

    Args:
        event: Parsed DNS-collector event.
        qname: The query name as captured. Pass it when the event's
            ``dns.qname`` has been rewritten (``apply_subdomain_case_to_event``).

    Raises:
        ValueError: Missing query name, timestamp or an unknown query type.
    """
    if is_response(event):
        return None
    name = qname if qname is not None else json_safe_get(event, "dns.qname")
    if not isinstance(name, str):
        raise ValueError("event has no query name")
    return Query(
        timestamp_ns=parse_timestamp_ns(json_safe_get(event, "dnstap.timestamp-rfc3339ns", "")),
        client=str(json_safe_get(event, "network.query-ip", "")),
        qname=_strip_root(name),
        qtype=qtype_number(json_safe_get(event, "dns.qtype")),
    )


# --------------------------------------------------------------------------- case

def resolve_case(subdomain_case: str, source: str, encoding: Optional[str] = None) -> tuple:
    """Decide whether letter case can carry information to the attacker.

    Args:
        subdomain_case: ``global.subdomain_case`` (already parsed).
        source: ``"dnsexfiltrator"``, ``"replay"`` or anything else (unknown traffic).
        encoding: The DNSExfiltrator encoding of the configuration.

    Returns:
        tuple: ``(case, reason)`` with case ``"lowercase"`` or ``"keep"``.

    Raises:
        ValueError: For a DNSExfiltrator source whose encoding is missing or
            unknown (case cannot be decided from the configuration).
    """
    if subdomain_case == "0x20":
        return CASE_LOWER, ("global.subdomain_case is 0x20: a resolver with 0x20 encoding randomises letter case, "
                            "so case carries no information to the attacker (Paxson §5.3)")
    if source == "dnsexfiltrator":
        enc = str(encoding or "").strip().lower()
        if enc in LOWERCASE_ENCODINGS:
            return CASE_LOWER, f"DNSExfiltrator with encoding {enc}: the client lowercases every query"
        raise ValueError(f"cannot decide letter case for DNSExfiltrator encoding {encoding!r}: "
                         f"known lowercase encodings are {', '.join(sorted(LOWERCASE_ENCODINGS))}")
    what = "tunnel replay: the encoding of the recorded tool is unknown" if source == "replay" else \
        "traffic of unknown origin"
    return CASE_KEEP, f"{what}; case is kept as in Paxson §5.3 (global.subdomain_case={subdomain_case} only changes the log view)"


def query_name(qname: str, case: str) -> str:
    """The name that enters the name stream, see the module docstring.

    A name that would break the ``".."`` separator (leading or trailing dot,
    an empty label inside) or that starts with a backslash is escaped
    reversibly (``escape_name()``); every other name is used as is.

    Raises:
        ValueError: For an unknown case mode.
    """
    qname = _strip_root(qname)
    if case == CASE_KEEP:
        name = qname
    elif case == CASE_LOWER:
        name = _EXTRACT(qname).subdomain.lower()
    else:
        raise ValueError(f"unknown case mode {case!r}")
    if name.startswith((".", "\\")) or name.endswith(".") or ".." in name:
        return escape_name(name)
    return name


def escape_name(name: str) -> str:
    """Reversible form without dots for a name that would break the ``".."`` separator.

    ``"\\"`` + the name with ``\\`` -> ``\\\\`` and ``.`` -> ``\\d``. The
    result contains no dot and is the only kind of name that starts with a
    backslash, so the name stream stays splittable and decodable. Only names
    with non-DNS characters (malformed-name rule) can need it.
    """
    return "\\" + name.replace("\\", "\\\\").replace(".", "\\d")


def unescape_name(name: str) -> str:
    """Inverse of ``escape_name()``; names without the leading backslash are returned unchanged."""
    if not name.startswith("\\"):
        return name
    out, i, body = [], 0, name[1:]
    while i < len(body):
        if body[i] != "\\":
            out.append(body[i])
            i += 1
        elif i + 1 < len(body) and body[i + 1] in ("\\", "d"):
            out.append("\\" if body[i + 1] == "\\" else ".")
            i += 2
        else:
            raise ValueError(f"not an escaped name: {name!r}")
    return "".join(out)


def _encode(name: str) -> bytes:
    return name.encode("utf-8", "surrogateescape")


# --------------------------------------------------------------------------- streams and bound

@dataclass
class Streams:
    """The uncompressed streams of one group (inputs of the compressors)."""
    names: bytes          # variant A
    distinct: bytes       # variant B: D
    index: bytes          # variant B: idx as u24
    types: bytes          # u16
    times: bytes          # u32 intervals in units of R (empty if L < 2)
    count: int            # L
    distinct_count: int   # |D|


def encode_streams(queries: list, case: str, resolution_ns: int = TIME_RESOLUTION_NS) -> Streams:
    """Encode a group's queries into the five streams (sorted by time, stable)."""
    ordered = sorted(queries, key=lambda q: q.timestamp_ns)
    names = [_encode(query_name(q.qname, case)) for q in ordered]
    first = {}
    for n in names:
        first.setdefault(n, len(first) + 1)
    distinct = list(first)
    half = resolution_ns // 2
    dts = [(b.timestamp_ns - a.timestamp_ns + half) // resolution_ns for a, b in zip(ordered, ordered[1:])]
    return Streams(
        names=SEPARATOR.join(names) + SEPARATOR,
        distinct=SEPARATOR.join(distinct) + SEPARATOR,
        index=pack_u24(first[n] for n in names),
        types=pack_u16(q.qtype for q in ordered),
        times=pack_u32(dts),
        count=len(ordered),
        distinct_count=len(distinct),
    )


def split_names(stream: bytes) -> list:
    """Inverse of the name concatenation: ``b"a..bb.."`` -> ``[b"a", b"bb"]``."""
    if not stream.endswith(SEPARATOR):
        raise ValueError("name stream is not terminated")
    return stream[:-len(SEPARATOR)].split(SEPARATOR)


@dataclass
class GroupBound:
    """Paxson bound of one group of queries, in bytes."""
    I: int
    I_name: int
    I_type: int
    I_time: int
    variant: str          # "A" (all names) or "B" (distinct names + index)
    compressors: dict     # winning compressor per stream
    L: int
    D: int
    case: str
    case_reason: str = ""
    client: str = ""
    domain: str = ""
    first_ns: int = 0
    last_ns: int = 0

    def as_dict(self) -> dict:
        return {"client": self.client, "domain": self.domain, "I": self.I, "I_name": self.I_name,
                "I_type": self.I_type, "I_time": self.I_time, "variant": self.variant,
                "compressors": self.compressors, "L": self.L, "D": self.D,
                "case": self.case, "case_reason": self.case_reason}


def bound(queries: list, case: str, compressors: Iterable[str] = DEFAULT_COMPRESSORS,
          resolution_ns: int = TIME_RESOLUTION_NS) -> GroupBound:
    """Paxson bound of one group of queries.

    Raises:
        ValueError: For an empty group or a name that breaks the separator.
        OverflowError: If |D|, a query type or an interval does not fit its integer width.
    """
    if not queries:
        raise ValueError("empty group")
    compressors = tuple(compressors)
    s = encode_streams(queries, case, resolution_ns)
    a, a_c = best(s.names, compressors)
    d, d_c = best(s.distinct, compressors)
    i, i_c = best(s.index, compressors)
    if a <= d + i:
        i_name, variant, winners = a, "A", {"names": a_c}
    else:
        i_name, variant, winners = d + i, "B", {"distinct": d_c, "index": i_c}
    i_type, t_c = best(s.types, compressors)
    winners["types"] = t_c
    if s.count >= 2:
        i_time, tm_c = best(s.times, compressors)
        winners["times"] = tm_c
    else:
        i_time = 0
    stamps = [q.timestamp_ns for q in queries]
    return GroupBound(I=i_name + i_type + i_time, I_name=i_name, I_type=i_type, I_time=i_time,
                      variant=variant, compressors=winners, L=s.count, D=s.distinct_count, case=case,
                      first_ns=min(stamps), last_ns=max(stamps))


# --------------------------------------------------------------------------- window collector

def _rate(nbytes, first_ns, last_ns):
    seconds = (last_ns - first_ns) / 1e9
    return (nbytes / seconds if seconds > 0 else None), seconds


@dataclass
class PaxsonWindow:
    """Collects the tunnel queries of one window and computes the Paxson bounds.

    Groups are (client, eTLD+1) of the window's tunnel domains. For every
    query, ``leaked_mask`` has bit ``i`` set if the query got past detector
    ``i`` (its domain was allowlisted or not yet flagged), so each detector's
    bound covers exactly the queries that left before its alarm.

    Args:
        case_by_domain: ``{domain: (case, reason)}`` for every tunnel domain.
        one_transfer: The domains carry one transfer (DNSExfiltrator).
        compressors: Compressor names, see ``parse_compressors``.
    """
    case_by_domain: dict
    one_transfer: bool = False
    compressors: tuple = DEFAULT_COMPRESSORS
    _groups: dict = field(default_factory=dict)

    def add(self, query: Query, domain: str, leaked_mask: int) -> None:
        if domain not in self.case_by_domain:
            raise ValueError(f"no case setting for tunnel domain {domain!r}")
        self._groups.setdefault((query.client, domain), []).append((query, leaked_mask))

    def add_event(self, event: dict, qname: str, domain: str, leaked_mask: int) -> None:
        """Add a DNS-collector event (responses are ignored)."""
        query = query_from_event(event, qname)
        if query is not None:
            self.add(query, domain, leaked_mask)

    def _bound(self, queries, domain, client):
        case, reason = self.case_by_domain[domain]
        b = bound(queries, case, self.compressors)
        b.case_reason, b.client, b.domain = reason, client, domain
        return b

    def finish(self, n_detectors: int) -> tuple:
        """Compute the bounds.

        Returns:
            tuple: ``(window, per_detector)``. ``window`` holds the window
            statistics (``paxson_bound_bytes``, ``paxson_by_domain``,
            ``paxson_groups``, ``tunnel_active_seconds``,
            ``exfil_rate_bytes_per_s``, ...). ``per_detector`` is a list with
            ``paxson_up_bytes``, ``paxson_up_bytes_by_domain`` and
            ``exfil_rate_bytes_per_s`` per detector.
        """
        groups, by_domain = [], {}
        detector_by_domain = [dict() for _ in range(n_detectors)]
        total, first, last = 0, None, None
        for (client, domain), entries in sorted(self._groups.items()):
            queries = [q for q, _ in entries]
            full = self._bound(queries, domain, client)
            groups.append(full)
            total += full.I
            first = full.first_ns if first is None else min(first, full.first_ns)
            last = full.last_ns if last is None else max(last, full.last_ns)
            agg = by_domain.setdefault(domain, {"I": 0, "I_name": 0, "I_type": 0, "I_time": 0, "L": 0,
                                                "clients": 0, "_first": full.first_ns, "_last": full.last_ns,
                                                "case": full.case})
            for key in ("I", "I_name", "I_type", "I_time", "L"):
                agg[key] += getattr(full, key)
            agg["clients"] += 1
            agg["_first"], agg["_last"] = min(agg["_first"], full.first_ns), max(agg["_last"], full.last_ns)
            for i in range(n_detectors):
                leaked = [q for q, mask in entries if mask >> i & 1]
                if len(leaked) == len(entries):
                    value = full.I
                elif leaked:
                    value = self._bound(leaked, domain, client).I
                else:
                    value = 0
                detector_by_domain[i][domain] = detector_by_domain[i].get(domain, 0) + value
        for agg in by_domain.values():
            agg["rate_bytes_per_s"], agg["active_seconds"] = _rate(agg["I"], agg.pop("_first"), agg.pop("_last"))
        rate, active = _rate(total, first, last) if first is not None else (None, 0.0)
        window = {
            "paxson_bound_bytes": total,
            "paxson_tunnel_queries": sum(g.L for g in groups),
            "paxson_by_domain": by_domain,
            "paxson_groups": [g.as_dict() for g in groups],
            "paxson_one_transfer": self.one_transfer,
            "tunnel_active_seconds": round(active, 3),
            "exfil_rate_bytes_per_s": rate,
        }
        per_detector = [{"paxson_up_bytes": sum(d.values()), "paxson_up_bytes_by_domain": d,
                         "exfil_rate_bytes_per_s": rate} for d in detector_by_domain]
        return window, per_detector

    def metadata(self) -> dict:
        return metadata(self.compressors, self.case_by_domain, self.one_transfer)


def _version(package: str) -> str:
    try:
        return _metadata.version(package)
    except Exception:
        return ""


def metadata(compressors: Iterable[str] = DEFAULT_COMPRESSORS, case_by_domain: Optional[dict] = None,
             one_transfer: bool = False) -> dict:
    """Parameters and library versions that determine the Paxson bound."""
    return {
        "metric": "Paxson bound (Paxson et al., USENIX Security 2013)",
        "grouping": GROUPING,
        "one_transfer": one_transfer,
        "time_resolution_ms": TIME_RESOLUTION_NS / 1e6,
        "separator": SEPARATOR.decode(),
        "integers": "big-endian unsigned: qtype u16, index u24, interval u32",
        "compressors": {name: COMPRESSORS[name].params for name in compressors},
        "case": {domain: {"case": c, "reason": r} for domain, (c, r) in sorted((case_by_domain or {}).items())},
        "versions": {"python": platform.python_version(), "zlib": zlib.ZLIB_RUNTIME_VERSION,
                     "pyppmd": _version("pyppmd"), "dnspython": _version("dnspython"),
                     "tldextract": _version("tldextract")},
    }


def window_case(domains: Iterable[str], subdomain_case: str, source: str, encoding: Optional[str] = None) -> dict:
    """``{domain: (case, reason)}`` for every tunnel domain of a window, see ``resolve_case``."""
    return {registered_domain(d) or d: resolve_case(subdomain_case, source, encoding) for d in domains}
