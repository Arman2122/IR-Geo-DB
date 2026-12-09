#!/usr/bin/env python3
"""Offline unit tests for build/domain_verify.py.

    python3 build/test_domain_verify.py

Exercises RFC 1035 wire encoding/decoding, IntervalSet lookups, hybrid
UDP/DoH transport selection and anti-poisoning canaries, dual-provider
consensus classification, aftermarket parking detection, 2-strike grace,
foreign-aftermarket resurrection guards, anomaly circuit breakers, and
RIPE reverse-DNS + rolling Tranco discovery without touching the network.
"""

from __future__ import annotations

import os
import socket
import struct
import sys
import tempfile
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import domain_verify as dv  # noqa: E402
from testkit import done, eq, ok  # noqa: E402


def _build_wire_response(
    qname: str,
    *,
    qid: int = 0x1234,
    qtype: int = dv.QTYPE_A,
    rcode: int = dv.RCODE_NOERROR,
    truncated: bool = False,
    answers: list[tuple[int, bytes]] = (),
) -> bytes:
    qwire = dv.encode_dns_query(qname, qtype=qtype, qid=qid)
    question = qwire[12:]
    flags = 0x8180 | (0x0200 if truncated else 0) | (rcode & 0x0F)
    hdr = struct.pack("!HHHHHH", qid, flags, 1, len(answers), 0, 0)
    rrs = bytearray()
    for rtype, rdata in answers:
        # Compressed name pointer 0xC00C -> question qname at byte 12
        rrs.extend(b"\xc0\x0c")
        rrs.extend(struct.pack("!HHIH", rtype, 1, 300, len(rdata)))
        rrs.extend(rdata)
    return hdr + question + bytes(rrs)


# --------------------------------------------------------- RFC 1035 wire DNS

q = dv.encode_dns_query("Digikala.COM.", qtype=dv.QTYPE_A, qid=0x4242)
eq(struct.unpack("!HHHHHH", q[:12]), (0x4242, 0x0100, 1, 0, 0, 0),
   "encode_dns_query: standard recursive query header")
ok(q[12:].startswith(b"\x08digikala\x03com\x00"), "encode_dns_query: lower-cased wire labels")

for bad_name in ("", ".", "a" * 64 + ".com", "a." * 130 + "com"):
    try:
        dv.encode_dns_query(bad_name)
        ok(False, f"encode_dns_query rejects {bad_name[:20]!r}")
    except ValueError:
        ok(True, f"encode_dns_query rejects {bad_name[:20]!r}")

pkt_a = _build_wire_response(
    "digikala.com", qid=77,
    answers=[(dv.QTYPE_CNAME, b"\x04edge\xc0\x0c"),
             (dv.QTYPE_A, socket.inet_aton("185.143.233.5"))],
)
qid, res = dv.decode_dns_response(pkt_a, expected_qid=77)
eq((qid, res.rcode, res.v4, res.v6, res.has_cname, res.truncated),
   (77, 0, ("185.143.233.5",), (), True, False),
   "decode_dns_response: CNAME + compressed A record")

v6_bytes = socket.inet_pton(socket.AF_INET6, "2001:790::1")
_, res6 = dv.decode_dns_response(
    _build_wire_response("ipm.example", qtype=dv.QTYPE_AAAA,
                         answers=[(dv.QTYPE_AAAA, v6_bytes)]))
eq(res6.v6, ("2001:790::1",), "decode_dns_response: IPv6 AAAA record")

# Truncated (TC=1) packet with cut-short RR section does not crash
trunc_pkt = _build_wire_response(
    "big.example", truncated=True,
    answers=[(dv.QTYPE_A, socket.inet_aton("2.144.0.1"))],
)[:-3]
_, res_tc = dv.decode_dns_response(trunc_pkt)
eq(res_tc.truncated, True, "decode_dns_response: TC flag preserved on partial packet")

# Malformed packets raise ValueError
for bad_pkt, why in (
    (b"short", "under 12-byte header"),
    (q, "QR=0 query packet"),
    (pkt_a[:15], "truncated question"),
    (_build_wire_response("x.com", qid=10), "QID mismatch"),
    (struct.pack("!HHHHHH", 1, 0x8180, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01",
     "self-referential compression pointer loop"),
):
    try:
        dv.decode_dns_response(bad_pkt, expected_qid=99 if why == "QID mismatch" else None)
        ok(False, f"decode_dns_response rejects {why}")
    except ValueError:
        ok(True, f"decode_dns_response rejects {why}")


# -------------------------------------------------------------- IntervalSet

iset = dv.IntervalSet(["2.144.0.0/15", "2.146.0.0/15", "185.143.232.0/22",
                       "2001:790::/32"])
ok("2.144.0.1" in iset and "2.147.255.255" in iset,
   "IntervalSet: adjacent IPv4 blocks merge seamlessly")
ok("2.143.255.255" not in iset and "2.148.0.0" not in iset,
   "IntervalSet: exact IPv4 boundaries")
ok("2001:790:abcd::1" in iset and "2001:791::1" not in iset,
   "IntervalSet: IPv6 lookup and boundaries")


# ------------------------------------------- HybridDNSResolver health & mode

BOGONS = dv.IntervalSet(["10.0.0.0/8", "127.0.0.0/8", *dv.CENSORSHIP_SINKHOLES])
IR_NETS = dv.IntervalSet(["2.144.0.0/14", "185.143.232.0/22", "2001:790::/32"])
PARKING = dv.IntervalSet(dv.PARKING_CIDRS)


def _mock_transport(table: dict[tuple[str, str, int], dv.DNSResult]):
    def query(prov: str, qname: str, qtype: int = dv.QTYPE_A, **_kw) -> dv.DNSResult:
        return table.get(
            (prov, qname, qtype),
            table.get(("*", qname, qtype), dv.DNSResult(rcode=-1)),
        )
    return query


CLEAN_CANARY = {
    ("*", "google.com", dv.QTYPE_A): dv.DNSResult(0, ("142.250.180.14",)),
    ("*", "youtube.com", dv.QTYPE_A): dv.DNSResult(0, ("142.250.185.78",)),
    ("*", "nxdomain-canary.ir-geo-db.invalid", dv.QTYPE_A): dv.DNSResult(dv.RCODE_NXDOMAIN),
}

with dv.HybridDNSResolver() as r_udp:
    r_udp.query_udp = _mock_transport(CLEAN_CANARY)
    r_udp.query_doh = _mock_transport({})
    eq(r_udp.probe_health(BOGONS), "udp", "probe_health: selects UDP when clean")

# Iranian ISP transparent DNS hijacking (10.10.34.35 on youtube.com over UDP)
POISONED_UDP = {
    **CLEAN_CANARY,
    ("cloudflare", "youtube.com", dv.QTYPE_A): dv.DNSResult(0, ("10.10.34.35",)),
}
with dv.HybridDNSResolver() as r_hijack:
    r_hijack.query_udp = _mock_transport(POISONED_UDP)
    r_hijack.query_doh = _mock_transport(CLEAN_CANARY)
    eq(r_hijack.probe_health(BOGONS), "doh",
       "probe_health: rejects 10.10.34.x hijacked UDP and switches to DoH")

# Captive portal spoofing .invalid instead of NXDOMAIN
SPOOFED_NX = {
    **CLEAN_CANARY,
    ("google", "nxdomain-canary.ir-geo-db.invalid", dv.QTYPE_A): dv.DNSResult(0, ("198.51.100.1",)),
}
with dv.HybridDNSResolver() as r_nx:
    r_nx.query_udp = _mock_transport(SPOOFED_NX)
    r_nx.query_doh = _mock_transport({})
    eq(r_nx.probe_health(BOGONS), "offline",
       "probe_health: rejects spoofed .invalid canary and marks offline if DoH fails")

# Seamless UDP -> DoH per-query fallback on truncation, drop (-1), or REFUSED (5)
with dv.HybridDNSResolver() as r_fb:
    r_fb.mode = "udp"
    r_fb.query_udp = _mock_transport({
        ("cloudflare", "trunc.example", dv.QTYPE_A): dv.DNSResult(0, (), truncated=True),
        ("cloudflare", "refused.example", dv.QTYPE_A): dv.DNSResult(dv.RCODE_REFUSED),
        ("cloudflare", "drop.example", dv.QTYPE_A): dv.DNSResult(-1),
    })
    r_fb.query_doh = _mock_transport({
        ("cloudflare", "trunc.example", dv.QTYPE_A): dv.DNSResult(0, ("2.144.0.10",)),
        ("cloudflare", "refused.example", dv.QTYPE_A): dv.DNSResult(0, ("2.144.0.11",)),
        ("cloudflare", "drop.example", dv.QTYPE_A): dv.DNSResult(dv.RCODE_NXDOMAIN),
    })
    eq(r_fb.query("cloudflare", "trunc.example", dv.QTYPE_A).v4, ("2.144.0.10",),
       "UDP mode falls back to DoH on TC=1 truncation")
    eq(r_fb.query("cloudflare", "refused.example", dv.QTYPE_A).v4, ("2.144.0.11",),
       "UDP mode falls back to DoH on RCODE_REFUSED throttling")
    eq(r_fb.query("cloudflare", "drop.example", dv.QTYPE_A).rcode, dv.RCODE_NXDOMAIN,
       "UDP mode falls back to DoH on UDP packet timeout (-1)")

# Sustained UDP drops (>= 64 failures > successes) auto-demote mode to "doh"
with dv.HybridDNSResolver() as r_demote:
    r_demote.mode = "udp"
    r_demote.query_udp = _mock_transport({})
    r_demote.query_doh = _mock_transport({
        ("*", "ok.example", dv.QTYPE_A): dv.DNSResult(0, ("2.144.0.1",)),
    })
    for _ in range(64):
        r_demote.query("cloudflare", "ok.example", dv.QTYPE_A)
    eq(r_demote.mode, "doh",
       "sustained UDP packet loss auto-demotes resolver mode to DoH")


# ---------------------------------------------------------- classify_domain


class FakeResolver:
    def __init__(self, answers: dict[tuple[str, str, int], dv.DNSResult], mode: str = "doh"):
        self.answers = answers
        self.mode = mode

    def probe_health(self, _bogons) -> str:
        return self.mode

    def query(self, provider: str, qname: str, qtype: int = dv.QTYPE_A) -> dv.DNSResult:
        return self.answers.get(
            (provider, qname, qtype),
            self.answers.get(("*", qname, qtype), dv.DNSResult(rcode=-1)),
        )


fake_cls = FakeResolver({
    ("*", "ir-site.com", dv.QTYPE_A): dv.DNSResult(0, ("185.143.233.10",)),
    ("*", "cdn-site.com", dv.QTYPE_A): dv.DNSResult(0, ("104.21.10.5",)),
    ("*", "godaddy-parked.com", dv.QTYPE_A): dv.DNSResult(0, ("13.248.169.48", "76.223.54.146")),
    ("*", "sedo-parked.com", dv.QTYPE_A): dv.DNSResult(0, ("64.190.63.111",)),
    ("*", "bogon-only.com", dv.QTYPE_A): dv.DNSResult(0, ("10.10.34.35", "127.0.0.1")),
    # Dual-provider NXDOMAIN consensus vs disagreement
    ("cloudflare", "both-dead.com", dv.QTYPE_A): dv.DNSResult(dv.RCODE_NXDOMAIN),
    ("google", "both-dead.com", dv.QTYPE_A): dv.DNSResult(dv.RCODE_NXDOMAIN),
    ("cloudflare", "split-nx.com", dv.QTYPE_A): dv.DNSResult(dv.RCODE_NXDOMAIN),
    ("google", "split-nx.com", dv.QTYPE_A): dv.DNSResult(0, ("2.144.1.1",)),
    ("cloudflare", "half-timeout.com", dv.QTYPE_A): dv.DNSResult(dv.RCODE_NXDOMAIN),
    ("google", "half-timeout.com", dv.QTYPE_A): dv.DNSResult(dv.RCODE_SERVFAIL),
    # NODATA apex rescued by IPv6 AAAA or www.<domain>
    ("*", "v6only.com", dv.QTYPE_A): dv.DNSResult(0, ()),
    ("cloudflare", "v6only.com", dv.QTYPE_AAAA): dv.DNSResult(0, v6=("2001:790::55",)),
    ("*", "wwwonly.com", dv.QTYPE_A): dv.DNSResult(0, ()),
    ("*", "wwwonly.com", dv.QTYPE_AAAA): dv.DNSResult(0, ()),
    ("cloudflare", "www.wwwonly.com", dv.QTYPE_A): dv.DNSResult(0, ("2.144.5.5",)),
    # Empty zone (SOA/NS only, zero A/AAAA on apex + www across both providers)
    ("*", "emptyzone.com", dv.QTYPE_A): dv.DNSResult(0, ()),
    ("*", "emptyzone.com", dv.QTYPE_AAAA): dv.DNSResult(0, ()),
    ("*", "www.emptyzone.com", dv.QTYPE_A): dv.DNSResult(0, ()),
    # Primary SERVFAIL rescued by secondary live A record
    ("cloudflare", "pri-servfail.com", dv.QTYPE_A): dv.DNSResult(dv.RCODE_SERVFAIL),
    ("google", "pri-servfail.com", dv.QTYPE_A): dv.DNSResult(0, ("2.144.7.7",)),
})

for domain, expected in (
    ("ir-site.com", "alive_ir"),
    ("cdn-site.com", "alive_ext"),
    ("godaddy-parked.com", "parked"),
    ("sedo-parked.com", "parked"),
    ("bogon-only.com", "unknown"),
    ("both-dead.com", "dead"),
    ("split-nx.com", "alive_ir"),
    ("half-timeout.com", "unknown"),
    ("v6only.com", "alive_ir"),
    ("wwwonly.com", "alive_ir"),
    ("emptyzone.com", "dead"),
    ("pri-servfail.com", "alive_ir"),
):
    got = dv.classify_domain(
        domain, fake_cls, ir_target=IR_NETS, parking=PARKING, bogons=BOGONS)
    eq(got, expected, f"classify_domain({domain}) -> {expected}")


# ------------------------------------------------ DomainLedger & rDNS match

with tempfile.TemporaryDirectory() as ltmp:
    led = dv.DomainLedger(
        tranco_cursor=25_000,
        records={"digikala.com": ["alive_ir", "2026-12-10", 0, "corpus"]},
        tranco_neg={"google.com": "2026-12-10"},
    )
    led.save(ltmp)
    p = os.path.join(ltmp, dv.LEDGER_FILENAME)
    with open(p, "rb") as fh:
        b1 = fh.read()
    eq(b1[4:8], b"\x00\x00\x00\x00", "DomainLedger: gzip mtime=0 for deterministic diffs")
    loaded = dv.DomainLedger.load(ltmp)
    eq((loaded.tranco_cursor, loaded.records, loaded.tranco_neg),
       (25_000, led.records, led.tranco_neg),
       "DomainLedger: save/load round-trip")
    with open(p, "wb") as fh:
        fh.write(b"corrupt")
    eq(dv.DomainLedger.load(ltmp).records, {},
       "DomainLedger: corrupt ledger degrades cleanly to empty state")

rdns_hits = dv.rdns_candidates_for_ir(
    [
        "2.144.10.0/24 hosting-ir.com",
        "2.128.0.0/11 supernet-ir.net",
        "2001:790:1::/48 ipv6-ir.org",
        "8.8.8.0/24 dns.google",
    ],
    ["2.144.0.0/14", "2001:790::/32"],
)
eq(rdns_hits, {"hosting-ir.com", "supernet-ir.net", "ipv6-ir.org"},
   "rdns_candidates_for_ir: matches IPv4/IPv6 subnets and covering supernets")


# ----------------------------------------- verify_and_discover full pipeline

with tempfile.TemporaryDirectory() as st_dir:
    corpus = [
        "digikala.com",       # alive_ir
        "cf-backed.com",      # alive_ext (kept in corpus!)
        "cold-dead.com",      # dead NXDOMAIN on cold start -> pruned immediately
        "parked-squat.com",   # parked on Bodis -> pruned immediately
        "flaky-servfail.com", # unknown -> preserved
    ]
    rdns_pairs = [
        "2.144.20.0/24 rdns-iran.net",     # resolves to Iran -> promoted!
        "2.144.21.0/24 rdns-foreign.net",  # resolves abroad -> rejected
        "2.144.22.0/24 mirror.ubuntu.com", # FOREIGN_INFRA_SUFFIXES -> blocked
    ]
    tranco = [
        "google.com",         # FOREIGN_INFRA_SUFFIXES -> skipped without probing
        "bad-ad.com",         # forbidden_suffixes -> skipped
        "new-iran-shop.com",  # resolves to Iran -> promoted!
        "foreign-blog.com",   # resolves abroad -> cached in tranco_neg
    ]

    r_day1 = FakeResolver({
        ("*", "digikala.com", dv.QTYPE_A): dv.DNSResult(0, ("185.143.233.5",)),
        ("*", "cf-backed.com", dv.QTYPE_A): dv.DNSResult(0, ("104.21.1.1",)),
        ("*", "cold-dead.com", dv.QTYPE_A): dv.DNSResult(dv.RCODE_NXDOMAIN),
        ("*", "parked-squat.com", dv.QTYPE_A): dv.DNSResult(0, ("199.59.243.200",)),
        ("*", "flaky-servfail.com", dv.QTYPE_A): dv.DNSResult(dv.RCODE_SERVFAIL),
        ("*", "rdns-iran.net", dv.QTYPE_A): dv.DNSResult(0, ("2.144.20.5",)),
        ("*", "rdns-foreign.net", dv.QTYPE_A): dv.DNSResult(0, ("93.184.216.34",)),
        ("*", "mirror.ubuntu.com", dv.QTYPE_A): dv.DNSResult(0, ("2.144.22.5",)),
        ("*", "new-iran-shop.com", dv.QTYPE_A): dv.DNSResult(0, ("2.144.99.9",)),
        ("*", "foreign-blog.com", dv.QTYPE_A): dv.DNSResult(0, ("93.184.216.34",)),
    })

    active1, rep1 = dv.verify_and_discover(
        corpus=corpus,
        ir_target_nets=["2.144.0.0/14", "185.143.232.0/22"],
        ir_and_cdn_nets=["2.144.0.0/14", "185.143.232.0/22"],
        private_nets=["10.0.0.0/8", "127.0.0.0/8"],
        rdns_pairs=rdns_pairs,
        tranco_candidates=tranco,
        forbidden_suffixes={"bad-ad.com"},
        lkg_dir=st_dir,
        resolver=r_day1,
        now=datetime(2026, 12, 1, tzinfo=timezone.utc),
        log=lambda _m: None,
    )
    eq(active1,
       {"digikala.com", "cf-backed.com", "flaky-servfail.com",
        "rdns-iran.net", "new-iran-shop.com"},
       "Day 1: cold NXDOMAIN & parked pruned; SERVFAIL preserved; rDNS + Tranco IR promoted")
    eq((rep1["pruned_dead"], rep1["pruned_parked"],
        rep1["discovered_rdns"], rep1["discovered_tranco"]),
       (1, 1, 1, 1),
       "Day 1: audit report counts")
    ok("mirror.ubuntu.com" not in active1 and "bad-ad.com" not in active1,
       "Day 1: FOREIGN_INFRA_SUFFIXES and blocklists never auto-promote")

    # Day 2 (age=1 < LIVE_TTL_DAYS=7): cached live entries are NOT re-probed
    active2, rep2 = dv.verify_and_discover(
        corpus=corpus,
        ir_target_nets=["2.144.0.0/14", "185.143.232.0/22"],
        ir_and_cdn_nets=["2.144.0.0/14", "185.143.232.0/22"],
        private_nets=["10.0.0.0/8", "127.0.0.0/8"],
        lkg_dir=st_dir,
        resolver=FakeResolver({}),
        now=datetime(2026, 12, 2, tzinfo=timezone.utc),
        log=lambda _m: None,
    )
    eq(rep2["probed_corpus"], 0, "Day 2: fresh ledger entries skip redundant DNS probes")
    eq(active2, active1, "Day 2: active set unchanged")

    # Day 9 (age=8 >= LIVE_TTL_DAYS): cf-backed.com returns NXDOMAIN -> Strike 1 grace!
    r_day9 = FakeResolver({
        ("*", "digikala.com", dv.QTYPE_A): dv.DNSResult(0, ("185.143.233.5",)),
        ("*", "cf-backed.com", dv.QTYPE_A): dv.DNSResult(dv.RCODE_NXDOMAIN),
        ("*", "flaky-servfail.com", dv.QTYPE_A): dv.DNSResult(0, ("2.144.1.1",)),
        ("*", "rdns-iran.net", dv.QTYPE_A): dv.DNSResult(0, ("2.144.20.5",)),
        ("*", "new-iran-shop.com", dv.QTYPE_A): dv.DNSResult(0, ("2.144.99.9",)),
    })
    active9, _ = dv.verify_and_discover(
        corpus=corpus,
        ir_target_nets=["2.144.0.0/14", "185.143.232.0/22"],
        ir_and_cdn_nets=["2.144.0.0/14", "185.143.232.0/22"],
        private_nets=["10.0.0.0/8", "127.0.0.0/8"],
        lkg_dir=st_dir,
        resolver=r_day9,
        now=datetime(2026, 12, 9, tzinfo=timezone.utc),
        log=lambda _m: None,
    )
    ok("cf-backed.com" in active9,
       "Day 9: previously-alive domain survives 1st NXDOMAIN strike (2-strike grace)")

    # Day 10: strike>0 triggers immediate re-probe; 2nd consecutive NXDOMAIN prunes it
    active10, rep10 = dv.verify_and_discover(
        corpus=corpus,
        ir_target_nets=["2.144.0.0/14", "185.143.232.0/22"],
        ir_and_cdn_nets=["2.144.0.0/14", "185.143.232.0/22"],
        private_nets=["10.0.0.0/8", "127.0.0.0/8"],
        lkg_dir=st_dir,
        resolver=r_day9,
        now=datetime(2026, 12, 10, tzinfo=timezone.utc),
        log=lambda _m: None,
    )
    ok("cf-backed.com" not in active10 and rep10["pruned_dead"] == 2,
       "Day 10: 2nd consecutive NXDOMAIN strike prunes expired domain")

    # Day 25 (>= DEAD_RETRY_DAYS=14):
    # - cold-dead.com is bought by a foreign site (93.184.216.34) -> blocked from resurrecting!
    # - parked-squat.com launches on Iranian IP (2.144.50.1) -> resurrected!
    r_day25 = FakeResolver({
        ("*", "digikala.com", dv.QTYPE_A): dv.DNSResult(0, ("185.143.233.5",)),
        ("*", "flaky-servfail.com", dv.QTYPE_A): dv.DNSResult(0, ("2.144.1.1",)),
        ("*", "rdns-iran.net", dv.QTYPE_A): dv.DNSResult(0, ("2.144.20.5",)),
        ("*", "new-iran-shop.com", dv.QTYPE_A): dv.DNSResult(0, ("2.144.99.9",)),
        ("*", "cold-dead.com", dv.QTYPE_A): dv.DNSResult(0, ("93.184.216.34",)),
        ("*", "parked-squat.com", dv.QTYPE_A): dv.DNSResult(0, ("2.144.50.1",)),
        ("*", "cf-backed.com", dv.QTYPE_A): dv.DNSResult(dv.RCODE_NXDOMAIN),
    })
    active25, _ = dv.verify_and_discover(
        corpus=corpus,
        ir_target_nets=["2.144.0.0/14", "185.143.232.0/22"],
        ir_and_cdn_nets=["2.144.0.0/14", "185.143.232.0/22"],
        private_nets=["10.0.0.0/8", "127.0.0.0/8"],
        lkg_dir=st_dir,
        resolver=r_day25,
        now=datetime(2026, 12, 25, tzinfo=timezone.utc),
        log=lambda _m: None,
    )
    ok("cold-dead.com" not in active25,
       "Day 25: dead domain re-registered on foreign IP cannot re-enter geosite:ir")
    ok("parked-squat.com" in active25,
       "Day 25: parked domain launched on Iranian IP resurrects cleanly")

# Anomaly circuit breaker (< 40 % alive across >= 200 probed corpus domains)
big_corpus = [f"site-{i}.com" for i in range(220)]
r_anomaly = FakeResolver({
    ("*", f"site-{i}.com", dv.QTYPE_A): (
        dv.DNSResult(0, ("2.144.1.1",)) if i < 20
        else dv.DNSResult(dv.RCODE_NXDOMAIN)
    )
    for i in range(220)
})
active_anom, rep_anom = dv.verify_and_discover(
    corpus=big_corpus,
    ir_target_nets=["2.144.0.0/14"],
    ir_and_cdn_nets=["2.144.0.0/14"],
    private_nets=["10.0.0.0/8"],
    resolver=r_anomaly,
    log=lambda _m: None,
)
eq((len(active_anom), rep_anom["pruned_dead"]), (220, 0),
   "anomaly circuit breaker refuses mass pruning when < 40% resolve alive")

# Offline resolver preserves corpus untouched
active_off, rep_off = dv.verify_and_discover(
    corpus=["a.com", "b.com"],
    ir_target_nets=["2.144.0.0/14"],
    ir_and_cdn_nets=["2.144.0.0/14"],
    private_nets=["10.0.0.0/8"],
    resolver=FakeResolver({}, mode="offline"),
    log=lambda _m: None,
)
eq((active_off, rep_off["dns_mode"]), ({"a.com", "b.com"}, "offline"),
   "offline mode preserves corpus without pruning")

done()
