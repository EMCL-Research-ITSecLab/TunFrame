"""Unit tests of the Paxson bound (detection/paxson_bound.py).

Run from the project root: ``python3 -m pytest tests/test_paxson_bound.py``
"""
import os
import random
import string
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from detection import paxson_bound as pb  # noqa: E402

MS = 1_000_000


def q(name, t_ms=0, qtype=1, client="10.0.0.1"):
    return pb.Query(timestamp_ns=t_ms * MS, client=client, qname=name, qtype=qtype)


def stream(names, step_ms=100, qtypes=None):
    qtypes = qtypes or [1] * len(names)
    return [q(n, i * step_ms, t) for i, (n, t) in enumerate(zip(names, qtypes))]


class Reversibility(unittest.TestCase):
    def setUp(self):
        rng = random.Random(1)
        labels = ["".join(rng.choice(string.ascii_letters + string.digits) for _ in range(rng.randint(0, 40)))
                  for _ in range(200)]
        self.names = [(f"{lab}.Tunnel.com" if lab else "Tunnel.com") for lab in labels]
        self.names += self.names[:50]  # repeats, so D is shorter than the name list
        self.types = [rng.choice([1, 16, 28, 10, 65535]) for _ in self.names]
        self.times = sorted(rng.randint(0, 3_600_000) for _ in self.names)
        self.queries = [q(n, t, ty) for n, t, ty in zip(self.names, self.times, self.types)]

    def test_all_streams_decode(self):
        for case in (pb.CASE_KEEP, pb.CASE_LOWER):
            s = pb.encode_streams(self.queries, case)
            expected = [pb._encode(pb.query_name(n, case)) for n in self.names]
            for name in pb.DEFAULT_COMPRESSORS:
                c = pb.COMPRESSORS[name]
                with self.subTest(case=case, compressor=name):
                    names = pb.split_names(c.decompress(c.compress(s.names)))
                    self.assertEqual(names, expected)
                    distinct = pb.split_names(c.decompress(c.compress(s.distinct)))
                    idx = pb.unpack(c.decompress(c.compress(s.index)), 3)
                    self.assertEqual([distinct[i - 1] for i in idx], expected)
                    self.assertEqual(pb.unpack(c.decompress(c.compress(s.types)), 2), self.types)
                    dts = pb.unpack(c.decompress(c.compress(s.times)), 4)
                    # Round half up, in units of R = 10 ms.
                    self.assertEqual(dts, [(b - a + 5) // 10 for a, b in zip(self.times, self.times[1:])])

    def test_keep_mode_contains_registered_domain_as_captured(self):
        self.assertEqual(pb.query_name("aB.TuNnel.com.", pb.CASE_KEEP), "aB.TuNnel.com")
        self.assertEqual(pb.query_name("aB.TuNnel.com.", pb.CASE_LOWER), "ab")
        self.assertEqual(pb.query_name("TuNnel.com", pb.CASE_LOWER), "")


class Separator(unittest.TestCase):
    def test_splits_differ(self):
        a = pb.encode_streams(stream(["a.x.com", "aaa.x.com"]), pb.CASE_LOWER).names
        b = pb.encode_streams(stream(["aa.x.com", "aa.x.com"]), pb.CASE_LOWER).names
        self.assertNotEqual(a, b)
        self.assertEqual(pb.split_names(a), [b"a", b"aaa"])
        self.assertEqual(pb.split_names(b), [b"aa", b"aa"])

    def test_empty_names_are_reversible(self):
        s = pb.encode_streams(stream(["x.com", "a.x.com", "x.com"]), pb.CASE_LOWER)
        self.assertEqual(pb.split_names(s.names), [b"", b"a", b""])

    def test_separator_breaking_names_are_escaped_reversibly(self):
        names = ["a..b.x.com", ".a.x.com", "x.com..", "\\200b.x.com", "t\u00e4..\\x.x.com", "plain.x.com"]
        encoded = [pb.query_name(n, pb.CASE_KEEP) for n in names]
        self.assertEqual(encoded[-1], "plain.x.com")  # normal names stay as they are
        stream = pb.SEPARATOR.join(pb._encode(e) for e in encoded) + pb.SEPARATOR
        decoded = [pb.unescape_name(b.decode("utf-8", "surrogateescape")) for b in pb.split_names(stream)]
        self.assertEqual(decoded, [pb._strip_root(n) for n in names])
        for e in encoded[:-1]:
            self.assertNotIn(".", e)


class Codepoints(unittest.TestCase):
    def test_codebook_prefers_variant_b(self):
        rng = random.Random(7)
        names = [rng.choice(["zero-bit-label-one.d.com", "one-bit-label-two.d.com"]) for _ in range(5000)]
        queries = stream(names)
        s = pb.encode_streams(queries, pb.CASE_LOWER)
        a = pb.best(s.names)[0]
        b = pb.best(s.distinct)[0] + pb.best(s.index)[0]
        self.assertLess(b, a)
        self.assertEqual(pb.bound(queries, pb.CASE_LOWER).variant, "B")
        # About one bit per query must remain: 5000 bits = 625 bytes.
        self.assertGreaterEqual(pb.bound(queries, pb.CASE_LOWER).I_name, 600)


class Case(unittest.TestCase):
    def test_case_flipping_adds_information(self):
        rng = random.Random(3)
        names = ["".join(c.upper() if rng.random() < .5 else c for c in "abcdefghijklmnop") + ".x.com"
                 for _ in range(300)]
        keep = pb.bound(stream(names), pb.CASE_KEEP).I_name
        lower = pb.bound(stream(names), pb.CASE_LOWER).I_name
        self.assertGreater(keep, lower)

    def test_resolve_case(self):
        self.assertEqual(pb.resolve_case("0x20", "replay")[0], pb.CASE_LOWER)
        self.assertEqual(pb.resolve_case("preserve", "dnsexfiltrator", "base32map")[0], pb.CASE_LOWER)
        self.assertEqual(pb.resolve_case("preserve", "replay")[0], pb.CASE_KEEP)
        self.assertEqual(pb.resolve_case("lowercase", "replay")[0], pb.CASE_KEEP)
        for enc in (None, "base64", "rot13"):
            with self.subTest(enc=enc), self.assertRaises(ValueError):
                pb.resolve_case("preserve", "dnsexfiltrator", enc)


class Sanity(unittest.TestCase):
    def test_nonnegative_and_grows_with_length(self):
        rng = random.Random(5)
        names = ["".join(rng.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(50)) + ".t.com"
                 for _ in range(400)]
        sizes = [pb.bound(stream(names[:n]), pb.CASE_LOWER).I for n in (1, 10, 50, 100, 200, 400)]
        self.assertTrue(all(s >= 0 for s in sizes))
        for small, large in zip(sizes, sizes[1:]):
            self.assertGreater(large, small - 16)  # up to compressor noise
        # Random base32 text carries 5 bits per character: the bound cannot fall below that.
        self.assertGreaterEqual(sizes[-1], 400 * 50 * 5 // 8)

    def test_single_query_has_no_time(self):
        self.assertEqual(pb.bound([q("a.x.com")], pb.CASE_LOWER).I_time, 0)

    def test_overflow_is_an_error(self):
        with self.assertRaises(OverflowError):
            pb.pack_u16([65536])
        with self.assertRaises(OverflowError):
            pb.pack_u24([1 << 24])
        with self.assertRaises(OverflowError):
            pb.bound([q("a.x.com", 0), q("b.x.com", (1 << 32) * 10)], pb.CASE_LOWER)

    def test_empty_group_is_an_error(self):
        with self.assertRaises(ValueError):
            pb.bound([], pb.CASE_LOWER)


class Parsing(unittest.TestCase):
    def test_nanosecond_timestamps(self):
        a = pb.parse_timestamp_ns("2026-11-27T13:59:15.123456789Z")
        b = pb.parse_timestamp_ns("2026-11-27T14:59:15.123456790+01:00")
        self.assertEqual(b - a, 1)
        self.assertEqual(a % 1_000_000_000, 123456789)
        with self.assertRaises(ValueError):
            pb.parse_timestamp_ns("")

    def test_query_from_event(self):
        event = {"dns": {"qname": "Ab.x.com.", "qtype": "AAAA", "flags": {"qr": False}},
                 "network": {"query-ip": "172.16.40.40"},
                 "dnstap": {"timestamp-rfc3339ns": "2026-11-27T13:59:15.5Z"}}
        query = pb.query_from_event(event)
        self.assertEqual((query.qname, query.qtype, query.client), ("Ab.x.com", 28, "172.16.40.40"))
        self.assertIsNone(query.cache_hit)
        self.assertEqual(pb.query_from_event(event, "ab.x.com").qname, "ab.x.com")
        event["dns"]["qtype"] = "NOTATYPE"
        with self.assertRaises(ValueError):
            pb.query_from_event(event)
        event["dns"]["flags"]["qr"] = True
        self.assertIsNone(pb.query_from_event(event))

    def test_compressor_config(self):
        self.assertEqual(pb.parse_compressors(None), pb.DEFAULT_COMPRESSORS)
        self.assertEqual(pb.parse_compressors(["PPMD", "deflate"]), ("ppmd", "deflate"))
        for bad in ([], "deflate", ["gzip"]):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                pb.parse_compressors(bad)


class Window(unittest.TestCase):
    def test_per_detector_and_rate(self):
        rng = random.Random(9)
        case = {d: pb.resolve_case("preserve", "dnsexfiltrator", "base32") for d in ("a.com", "b.com")}
        w = pb.PaxsonWindow(case, one_transfer=True)
        for i in range(200):
            domain = "a.com" if i % 2 else "b.com"
            label = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz234567") for _ in range(40))
            # Detector 0 never alarms; detector 1 flags a.com after query 100; detector 2 everything at once.
            mask = 0b001 | (0b010 if domain == "b.com" or i < 100 else 0)
            w.add(q(f"{label}.{domain}", i * 100), domain, mask)
        window, det = w.finish(3)
        self.assertEqual(det[0]["paxson_up_bytes"], window["paxson_bound_bytes"])
        self.assertLess(det[1]["paxson_up_bytes"], det[0]["paxson_up_bytes"])
        self.assertGreater(det[1]["paxson_up_bytes"], 0)
        self.assertEqual(det[2]["paxson_up_bytes"], 0)
        self.assertEqual(set(window["paxson_by_domain"]), {"a.com", "b.com"})
        self.assertAlmostEqual(window["tunnel_active_seconds"], 19.9)
        self.assertAlmostEqual(window["exfil_rate_bytes_per_s"], window["paxson_bound_bytes"] / 19.9)
        self.assertTrue(all(d["exfil_rate_bytes_per_s"] == window["exfil_rate_bytes_per_s"] for d in det))
        self.assertEqual(window["paxson_tunnel_queries"], 200)

    def test_empty_window(self):
        window, det = pb.PaxsonWindow({}).finish(2)
        self.assertEqual(window["paxson_bound_bytes"], 0)
        self.assertIsNone(window["exfil_rate_bytes_per_s"])
        self.assertEqual(det[1]["paxson_up_bytes"], 0)

    def test_unknown_domain_is_an_error(self):
        with self.assertRaises(ValueError):
            pb.PaxsonWindow({}).add(q("a.x.com"), "x.com", 1)


if __name__ == "__main__":
    unittest.main()
