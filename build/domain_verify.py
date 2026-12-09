#!/usr/bin/env python3
"""First-party Iranian domain verification and active-web discovery.

Maintains the non-.ir Iranian domain set without depending on third-party
domain-aggregator repositories:

  1. Dual-provider DNS health & anti-parking verification:
     Every non-.ir domain in `data/ir-domains-corpus.txt` is probed against two
     independent global resolvers (Cloudflare and Google Public DNS). Over
     unpoisoned networks (GitHub Actions runners), multiplexed UDP/53 queries
     verify ~80,000 domains in < 1 minute; behind filtered or DNS-hijacked ISPs,
     a pre-flight canary detects UDP blocking or `10.10.34.x` injection and
     switches automatically to encrypted RFC 8484 DNS-over-HTTPS.
       - A domain is marked `dead` only when *both* Cloudflare and Google
         independently confirm `NXDOMAIN` (or zero routable `A`/`AAAA` records
         on both the apex and `www.`). `SERVFAIL` and timeouts are `unknown`
         and never drop a domain.
       - Previously verified live domains get a 2-strike grace window across
         daily runs; unverified cold-corpus `NXDOMAIN` entries and domains
         resolving solely to aftermarket domain-parking sinkholes (Sedo, Bodis,
         GoDaddy/Afternic, Trellian, ParkingCrew) are pruned immediately.
       - Resurrecting a previously dead or parked domain requires resolving to
         dedicated Iranian IP infrastructure (`alive_ir`), so an expired `.com`
         later bought by a foreign company cannot re-enter `geosite:ir`.

  2. First-party active discovery (RIPE reverse-DNS + Tranco Top-1M):
     Candidate gTLD domains from RIPE NCC's `in-addr.arpa` / `ip6.arpa`
     delegations covering `ir` / `ir-cdn` space and rolling daily shards of the
     Tranco Top-1M active web are resolved and promoted into `geosite:ir`
     whenever their public `A`/`AAAA` records land inside dedicated Iranian IP
     space (`(ir | ir-cdn) - foreign_clouds - private - parking`) and pass all
     PSL, curated-exclusion, and blocklist guards.

Standard library only.
"""

from __future__ import annotations

import collections
import concurrent.futures
import gzip
import http.client
import ipaddress
import json
import os
import random
import socket
import ssl
import struct
import tempfile
import threading
import time
import zlib
from bisect import bisect_right
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Iterable, NamedTuple

from model import _parents, clean_domain

QTYPE_A = 1
QTYPE_AAAA = 28
QTYPE_CNAME = 5

RCODE_NOERROR = 0
RCODE_SERVFAIL = 2
RCODE_NXDOMAIN = 3
RCODE_REFUSED = 5

LEDGER_FILENAME = "ir-domain-ledger.json.gz"
LEDGER_SCHEMA = 1

LIVE_TTL_DAYS = 7
DEAD_RETRY_DAYS = 14
NEG_TTL_DAYS = 21
DEAD_STRIKES_REQUIRED = 2

# If fewer than 40 % of a large corpus batch resolves alive, assume a systemic
# resolver/network anomaly and refuse to prune rather than wiping valid entries.
MIN_CORPUS_ALIVE_RATIO = 0.40
MIN_ANOMALY_SAMPLE = 200

DEFAULT_TRANCO_BATCH = 25_000
DEFAULT_CORPUS_BUDGET_S = 1200.0
DEFAULT_DISCOVERY_BUDGET_S = 240.0
UDP_WORKERS = 128
DOH_WORKERS = 96

PROVIDERS = {
    "cloudflare": {
        "udp": ("1.1.1.1", "1.0.0.1"),
        "doh_host": "cloudflare-dns.com",
    },
    "google": {
        "udp": ("8.8.8.8", "8.8.4.4"),
        "doh_host": "dns.google",
    },
}

# Known Iranian ISP transparent DNS-hijacking / censorship sinkholes + RFC bogons.
CENSORSHIP_SINKHOLES = (
    "10.10.34.0/24",
    "2001:4188:2:600::/56",
)

# Verified domain-parking and expired-domain aftermarket lander networks.
# Domains resolving *exclusively* here have expired and been squatted/parked.
PARKING_CIDRS = (
    "13.248.169.48/32",    # GoDaddy / Afternic / Dan.com AWS Global Accelerator
    "76.223.54.146/32",    # GoDaddy / Afternic / Dan.com AWS Global Accelerator
    "15.197.148.33/32",    # GoDaddy parked lander
    "3.33.130.190/32",     # GoDaddy parked lander
    "3.33.251.168/32",     # GoDaddy Registry / Afternic lander
    "15.197.225.128/32",   # GoDaddy Registry / Afternic lander
    "64.190.63.0/24",      # Sedo domain parking
    "199.59.240.0/22",     # Bodis domain parking
    "103.224.182.0/23",    # Trellian / Above.com domain parking
    "103.224.212.0/23",    # Trellian / Above.com domain parking
    "104.247.81.0/24",     # ParkingCrew / Team Internet parking
    "104.247.82.0/24",     # ParkingCrew / Team Internet parking
)

# Global shared platforms / foreign infrastructure suffixes that auto-discovery
# must never promote even if an edge or mirror node sits inside an Iranian ISP.
FOREIGN_INFRA_SUFFIXES = frozenset({
    "akam.net", "akamai.net", "akamaiedge.net", "akamaized.net", "amazonaws.com",
    "apple-dns.net", "apple.com", "appspot.com", "archlinux.org",
    "azure.com", "azureedge.net", "azurewebsites.net", "bing.com",
    "blogspot.com", "cdn77.org", "cloudflare-dns.com", "cloudflare.com",
    "cloudflare.net", "cloudfront.net", "debian.org", "digicert.com",
    "discord.com", "docker.com", "docker.io", "edgekey.net", "edgesuite.net",
    "facebook.com", "fastly.net", "fbcdn.net", "fedoraproject.org",
    "firebaseapp.com", "gcorelabs.com", "gcdn.co", "github.com", "github.io",
    "githubusercontent.com", "gitlab.com", "gitlab.io", "google.com",
    "googleapis.com", "googleusercontent.com", "googlevideo.com", "gstatic.com",
    "herokuapp.com", "icloud.com", "instagram.com", "jsdelivr.net",
    "kali.org", "letsencrypt.org", "live.com", "microsoft.com",
    "microsoftonline.com", "mozilla.org", "msn.com", "netlify.app",
    "netflix.com", "nflxvideo.net", "npmjs.org", "ntp.org", "office.com",
    "ooklaserver.net", "openai.com", "pages.dev", "pypi.org", "ripe.net",
    "sectigo.com", "speedtest.net", "spotify.com", "steamcommunity.com",
    "steampowered.com", "t.me", "telegram.org", "tiktok.com", "trafficmanager.net",
    "twimg.com", "twitter.com", "ubuntu.com", "vercel.app", "web.app",
    "whatsapp.com", "whatsapp.net", "wikimedia.org", "wikipedia.org",
    "windows.com", "windowsupdate.com", "workers.dev", "wordpress.com",
    "wordpress.org", "x.com", "yahoo.com", "youtube.com", "ytimg.com",
})


class DNSResult(NamedTuple):
    rcode: int                 # DNS RCODE (0=NOERROR, 3=NXDOMAIN), or -1 on transport error
    v4: tuple[str, ...] = ()
    v6: tuple[str, ...] = ()
    has_cname: bool = False
    truncated: bool = False


# ------------------------------------------------------ fast IP interval set


class IntervalSet:
    """Sorted, disjoint integer intervals per IP family for O(log N) lookup."""

    def __init__(self, networks: Iterable = ()):
        by_ver: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
        for item in networks:
            net = (item if isinstance(item, (ipaddress.IPv4Network, ipaddress.IPv6Network))
                   else ipaddress.ip_network(item, strict=False))
            by_ver[net.version].append((int(net.network_address), int(net.broadcast_address)))
        self._starts: dict[int, list[int]] = {4: [], 6: []}
        self._ends: dict[int, list[int]] = {4: [], 6: []}
        for ver in (4, 6):
            merged: list[list[int]] = []
            for s, e in sorted(by_ver[ver]):
                if merged and s <= merged[-1][1] + 1:
                    if e > merged[-1][1]:
                        merged[-1][1] = e
                else:
                    merged.append([s, e])
            self._starts[ver] = [s for s, _ in merged]
            self._ends[ver] = [e for _, e in merged]

    def __contains__(self, addr: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        ip = ipaddress.ip_address(addr) if isinstance(addr, str) else addr
        ver = ip.version
        val = int(ip)
        starts = self._starts[ver]
        i = bisect_right(starts, val) - 1
        return i >= 0 and val <= self._ends[ver][i]


# --------------------------------------------------------- RFC 1035 wire DNS


def encode_dns_query(qname: str, qtype: int = QTYPE_A, qid: int = 0) -> bytes:
    """Build a standard RFC 1035 recursive query packet."""
    clean = qname.strip().rstrip(".").lower()
    if not clean or len(clean) > 253:
        raise ValueError(f"invalid DNS query name: {qname!r}")
    parts = clean.split(".")
    wire_labels = bytearray()
    for label in parts:
        raw = label.encode("ascii")
        if not (1 <= len(raw) <= 63):
            raise ValueError(f"invalid label in {qname!r}")
        wire_labels.append(len(raw))
        wire_labels.extend(raw)
    wire_labels.append(0)
    hdr = struct.pack("!HHHHHH", qid & 0xFFFF, 0x0100, 1, 0, 0, 0)
    return hdr + bytes(wire_labels) + struct.pack("!HH", qtype, 1)


def _skip_or_read_name(buf: bytes, offset: int) -> tuple[str, int]:
    parts: list[str] = []
    jumped = False
    next_offset = offset
    hops = 0
    while True:
        if offset >= len(buf) or hops > 64:
            raise ValueError("malformed or cyclic DNS name")
        hops += 1
        ln = buf[offset]
        if ln == 0:
            offset += 1
            if not jumped:
                next_offset = offset
            break
        if (ln & 0xC0) == 0xC0:
            if offset + 1 >= len(buf):
                raise ValueError("truncated compression pointer")
            ptr = ((ln & 0x3F) << 8) | buf[offset + 1]
            if not jumped:
                next_offset = offset + 2
                jumped = True
            offset = ptr
        elif (ln & 0xC0) == 0:
            offset += 1
            end = offset + ln
            if end > len(buf):
                raise ValueError("truncated DNS label")
            parts.append(buf[offset:end].decode("ascii", errors="replace").lower())
            offset = end
        else:
            raise ValueError("reserved DNS label flag")
    return ".".join(parts), next_offset


def decode_dns_response(buf: bytes, expected_qid: int | None = None) -> tuple[int, DNSResult]:
    """Decode an RFC 1035 DNS response into `(qid, DNSResult)`."""
    if len(buf) < 12:
        raise ValueError("DNS packet shorter than 12-byte header")
    qid, flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", buf[:12])
    if (flags & 0x8000) == 0:
        raise ValueError("DNS packet is a query, not a response")
    if expected_qid is not None and qid != expected_qid:
        raise ValueError(f"DNS transaction ID mismatch ({qid} != {expected_qid})")
    truncated = bool((flags >> 9) & 1)
    rcode = flags & 0x0F

    pos = 12
    for _ in range(qdcount):
        _, pos = _skip_or_read_name(buf, pos)
        if pos + 4 > len(buf):
            raise ValueError("truncated question section")
        pos += 4

    v4: list[str] = []
    v6: list[str] = []
    has_cname = False
    for _ in range(ancount):
        if truncated and pos >= len(buf):
            break
        _, pos = _skip_or_read_name(buf, pos)
        if pos + 10 > len(buf):
            if truncated:
                break
            raise ValueError("truncated RR header")
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", buf[pos:pos + 10])
        pos += 10
        end = pos + rdlen
        if end > len(buf):
            if truncated:
                break
            raise ValueError("truncated RDATA")
        rdata = buf[pos:end]
        pos = end
        if rtype == QTYPE_A and rdlen == 4:
            v4.append(socket.inet_ntoa(rdata))
        elif rtype == QTYPE_AAAA and rdlen == 16:
            v6.append(socket.inet_ntop(socket.AF_INET6, rdata))
        elif rtype == QTYPE_CNAME:
            has_cname = True

    return qid, DNSResult(rcode=rcode, v4=tuple(v4), v6=tuple(v6),
                          has_cname=has_cname, truncated=truncated)


# --------------------------------------------- hybrid UDP + RFC 8484 DoH


class HybridDNSResolver:
    """Thread-safe dual-provider resolver (unpoisoned UDP/53 or RFC 8484 DoH)."""

    def __init__(self, udp_timeout: float = 0.7, doh_timeout: float = 4.0):
        self.udp_timeout = udp_timeout
        self.doh_timeout = doh_timeout
        self.mode = "uninitialised"   # "udp" | "doh" | "offline"
        self._ssl_ctx = ssl.create_default_context()
        self._local = threading.local()
        self._lock = threading.Lock()
        self._sockets: list[socket.socket] = []
        self._https_conns: list[http.client.HTTPSConnection] = []
        self._rr = 0
        self._udp_ok = 0
        self._udp_fail = 0

    def close(self) -> None:
        with self._lock:
            socks, conns = list(self._sockets), list(self._https_conns)
            self._sockets.clear()
            self._https_conns.clear()
        for s in socks:
            try:
                s.close()
            except OSError:
                pass
        for c in conns:
            try:
                c.close()
            except OSError:
                pass

    def __enter__(self) -> HybridDNSResolver:
        return self

    def __exit__(self, *_exc) -> None:
        self.close()

    def _get_udp_socket(self) -> socket.socket:
        sock = getattr(self._local, "udp_sock", None)
        if sock is None:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.settimeout(self.udp_timeout)
            self._local.udp_sock = sock
            with self._lock:
                self._sockets.append(sock)
        return sock

    def _drop_doh_conn(self, host: str) -> None:
        conns = getattr(self._local, "doh_conns", None)
        if not conns:
            return
        conn = conns.pop(host, None)
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass

    def _get_doh_conn(self, host: str) -> http.client.HTTPSConnection:
        conns = getattr(self._local, "doh_conns", None)
        if conns is None:
            conns = self._local.doh_conns = {}
        conn = conns.get(host)
        if conn is None:
            conn = http.client.HTTPSConnection(
                host, 443, timeout=self.doh_timeout, context=self._ssl_ctx)
            conns[host] = conn
            with self._lock:
                self._https_conns.append(conn)
        return conn

    def query_udp(self, provider: str, qname: str, qtype: int = QTYPE_A,
                  attempts: int = 2) -> DNSResult:
        servers = PROVIDERS[provider]["udp"]
        self._rr = (self._rr + 1) & 0x7FFFFFFF
        server = servers[self._rr % len(servers)]
        sock = self._get_udp_socket()
        for attempt in range(max(1, attempts)):
            qid = random.randint(1, 65534)
            try:
                wire = encode_dns_query(qname, qtype=qtype, qid=qid)
            except ValueError:
                return DNSResult(rcode=RCODE_NXDOMAIN)
            try:
                sock.sendto(wire, (server, 53))
                deadline = time.monotonic() + self.udp_timeout
                while True:
                    rem = deadline - time.monotonic()
                    if rem <= 0:
                        break
                    sock.settimeout(max(0.05, rem))
                    raw, _addr = sock.recvfrom(4096)
                    try:
                        got_id, res = decode_dns_response(raw)
                    except ValueError:
                        continue
                    if got_id == qid:
                        return res
            except (OSError, TimeoutError):
                server = servers[(attempt + 1) % len(servers)]
                continue
        return DNSResult(rcode=-1)

    def query_doh(self, provider: str, qname: str, qtype: int = QTYPE_A) -> DNSResult:
        host = str(PROVIDERS[provider]["doh_host"])
        try:
            wire = encode_dns_query(qname, qtype=qtype, qid=0)
        except ValueError:
            return DNSResult(rcode=RCODE_NXDOMAIN)
        hdrs = {
            "Content-Type": "application/dns-message",
            "Accept": "application/dns-message",
            "Content-Length": str(len(wire)),
        }
        for _ in range(2):
            conn = self._get_doh_conn(host)
            try:
                conn.request("POST", "/dns-query", body=wire, headers=hdrs)
                resp = conn.getresponse()
                raw = resp.read(65536)
                if resp.will_close:
                    self._drop_doh_conn(host)
                if resp.status == 200:
                    _, parsed = decode_dns_response(raw)
                    return parsed
                if resp.status == 429:
                    time.sleep(0.15)
            except (http.client.HTTPException, OSError, TimeoutError, ValueError):
                self._drop_doh_conn(host)
        return DNSResult(rcode=-1)

    def probe_health(self, bogon_set: IntervalSet) -> str:
        """Select unpoisoned UDP/53 when clean, else RFC 8484 DoH, else offline."""
        def valid_transport(qfn) -> bool:
            for prov in ("cloudflare", "google"):
                g = qfn(prov, "google.com", QTYPE_A)
                if g.rcode != RCODE_NOERROR or not g.v4 or any(ip in bogon_set for ip in g.v4):
                    return False
                # Detect Iranian ISP transparent UDP/53 hijacking (10.10.34.x on youtube.com)
                yt = qfn(prov, "youtube.com", QTYPE_A)
                if yt.rcode != RCODE_NOERROR or not yt.v4 or any(ip in bogon_set for ip in yt.v4):
                    return False
                # RFC 6761 §6.4: .invalid must always answer authoritative NXDOMAIN
                nx = qfn(prov, "nxdomain-canary.ir-geo-db.invalid", QTYPE_A)
                if nx.rcode != RCODE_NXDOMAIN:
                    return False
            return True

        if valid_transport(self.query_udp):
            self.mode = "udp"
            return self.mode
        if valid_transport(self.query_doh):
            self.mode = "doh"
            return self.mode
        self.mode = "offline"
        return self.mode

    def query(self, provider: str, qname: str, qtype: int = QTYPE_A) -> DNSResult:
        if self.mode == "udp":
            res = self.query_udp(provider, qname, qtype, attempts=1)
            if res.truncated or res.rcode in (-1, RCODE_REFUSED):
                with self._lock:
                    self._udp_fail += 1
                    if self._udp_fail >= 64 and self._udp_fail > self._udp_ok:
                        self.mode = "doh"
                doh = self.query_doh(provider, qname, qtype)
                if doh.rcode != -1:
                    return doh
            else:
                with self._lock:
                    self._udp_ok += 1
            return res
        if self.mode == "doh":
            return self.query_doh(provider, qname, qtype)
        return DNSResult(rcode=-1)


# ----------------------------------------------- per-domain classification


def _usable_ips(ips: Iterable[str], bogons: IntervalSet) -> list[str]:
    out = []
    for ip in ips:
        try:
            if ip not in bogons:
                out.append(ip)
        except ValueError:
            continue
    return out


def _classify_ips(ips: list[str], ir_target: IntervalSet,
                  parking: IntervalSet) -> str:
    if all(ip in parking for ip in ips):
        return "parked"
    non_parked = [ip for ip in ips if ip not in parking]
    if any(ip in ir_target for ip in non_parked):
        return "alive_ir"
    return "alive_ext"


def classify_domain(
    domain: str,
    resolver,
    *,
    ir_target: IntervalSet,
    parking: IntervalSet,
    bogons: IntervalSet,
    primary: str = "cloudflare",
) -> str:
    """Classify `domain` into `alive_ir`, `alive_ext`, `parked`, `dead`, or `unknown`."""
    secondary = "google" if primary == "cloudflare" else "cloudflare"
    res_pri = resolver.query(primary, domain, QTYPE_A)

    if res_pri.rcode == RCODE_NOERROR and res_pri.v4:
        usable = _usable_ips(res_pri.v4, bogons)
        if not usable:
            return "unknown"
        return _classify_ips(usable, ir_target, parking)

    if res_pri.rcode == RCODE_NXDOMAIN:
        # RFC 8020: NXDOMAIN covers the entire subtree, including www.<domain>.
        # Require independent agreement from the secondary provider before
        # declaring it dead.
        res_sec = resolver.query(secondary, domain, QTYPE_A)
        if res_sec.rcode == RCODE_NXDOMAIN:
            return "dead"
        if res_sec.rcode == RCODE_NOERROR and res_sec.v4:
            usable_s = _usable_ips(res_sec.v4, bogons)
            return _classify_ips(usable_s, ir_target, parking) if usable_s else "unknown"
        return "unknown"

    if res_pri.rcode == RCODE_NOERROR and not res_pri.v4:
        # NODATA on apex A: check IPv6 AAAA and `www.<domain>` A before deciding.
        res_v6 = resolver.query(primary, domain, QTYPE_AAAA)
        if res_v6.rcode == RCODE_NOERROR and res_v6.v6:
            usable6 = _usable_ips(res_v6.v6, bogons)
            if usable6:
                return _classify_ips(usable6, ir_target, parking)

        www_name = domain if domain.startswith("www.") else f"www.{domain}"
        if www_name != domain:
            res_www = resolver.query(primary, www_name, QTYPE_A)
            if res_www.rcode == RCODE_NOERROR and res_www.v4:
                usable_w = _usable_ips(res_www.v4, bogons)
                if usable_w:
                    return _classify_ips(usable_w, ir_target, parking)

        # Confirm empty apex + www on secondary before marking NODATA dead.
        sec_apex = resolver.query(secondary, domain, QTYPE_A)
        if sec_apex.rcode == RCODE_NOERROR and sec_apex.v4:
            usable_sa = _usable_ips(sec_apex.v4, bogons)
            if usable_sa:
                return _classify_ips(usable_sa, ir_target, parking)
        sec_v6 = resolver.query(secondary, domain, QTYPE_AAAA)
        if sec_v6.rcode == RCODE_NOERROR and sec_v6.v6:
            usable_s6 = _usable_ips(sec_v6.v6, bogons)
            if usable_s6:
                return _classify_ips(usable_s6, ir_target, parking)
        if www_name != domain:
            sec_www = resolver.query(secondary, www_name, QTYPE_A)
            if sec_www.rcode == RCODE_NOERROR and sec_www.v4:
                usable_sw = _usable_ips(sec_www.v4, bogons)
                if usable_sw:
                    return _classify_ips(usable_sw, ir_target, parking)
        if sec_apex.rcode in (RCODE_NOERROR, RCODE_NXDOMAIN):
            return "dead"
        return "unknown"

    # Primary timed out or returned SERVFAIL/REFUSED: check secondary for live A
    res_sec = resolver.query(secondary, domain, QTYPE_A)
    if res_sec.rcode == RCODE_NOERROR and res_sec.v4:
        usable_s = _usable_ips(res_sec.v4, bogons)
        if usable_s:
            return _classify_ips(usable_s, ir_target, parking)
    return "unknown"


# ----------------------------------------------------------- ledger storage


@dataclass
class DomainLedger:
    tranco_cursor: int = 0
    # domain -> [status, checked_yyyy_mm_dd, strikes, origin]
    records: dict[str, list] = field(default_factory=dict)
    # domain -> checked_yyyy_mm_dd (negative Tranco cache so foreign sites aren't re-probed daily)
    tranco_neg: dict[str, str] = field(default_factory=dict)

    @classmethod
    def load(cls, lkg_dir: str | None) -> DomainLedger:
        if not lkg_dir:
            return cls()
        path = os.path.join(lkg_dir, LEDGER_FILENAME)
        if not os.path.isfile(path):
            return cls()
        try:
            with open(path, "rb") as fh:
                data = json.loads(gzip.decompress(fh.read()).decode("utf-8"))
            if not isinstance(data, dict) or data.get("schema") != LEDGER_SCHEMA:
                return cls()
            recs = data.get("records")
            neg = data.get("tranco_neg")
            return cls(
                tranco_cursor=int(data.get("tranco_cursor") or 0),
                records=dict(recs) if isinstance(recs, dict) else {},
                tranco_neg=dict(neg) if isinstance(neg, dict) else {},
            )
        except (OSError, ValueError, TypeError, EOFError):
            return cls()

    def save(self, lkg_dir: str | None) -> None:
        if not lkg_dir:
            return
        os.makedirs(lkg_dir, exist_ok=True)
        path = os.path.join(lkg_dir, LEDGER_FILENAME)
        payload = {
            "schema": LEDGER_SCHEMA,
            "tranco_cursor": self.tranco_cursor,
            "records": self.records,
            "tranco_neg": self.tranco_neg,
        }
        raw_json = (json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n").encode("utf-8")
        compressed = gzip.compress(raw_json, compresslevel=6, mtime=0)
        fd, tmp = tempfile.mkstemp(dir=lkg_dir, suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as fh:
                fh.write(compressed)
            os.replace(tmp, path)
        except BaseException:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise


# ----------------------------------------- RIPE reverse-DNS candidate match


def rdns_candidates_for_ir(
    rdns_pairs: Iterable[str],
    ir_and_cdn_nets: Iterable,
) -> set[str]:
    """Extract non-.ir NS operator domains whose reverse-DNS zone overlaps Iran."""
    target = IntervalSet(ir_and_cdn_nets)
    starts = target._starts
    ends = target._ends
    found: set[str] = set()
    for item in rdns_pairs:
        cidr_s, sep, dom = item.partition(" ")
        if not sep:
            continue
        try:
            net = ipaddress.ip_network(cidr_s, strict=False)
        except ValueError:
            continue
        ver = net.version
        ns, ne = int(net.network_address), int(net.broadcast_address)
        s_list, e_list = starts[ver], ends[ver]
        # Overlaps iff the last interval starting <= ne ends >= ns
        idx = bisect_right(s_list, ne) - 1
        if idx >= 0 and e_list[idx] >= ns:
            cleaned = clean_domain(dom)
            if cleaned and "." in cleaned:
                found.add(cleaned)
    return found


# ------------------------------------------- orchestration & audit pipeline


def _days_between(older_ymd: str, newer_ymd: str) -> int:
    try:
        d0 = datetime.strptime(older_ymd, "%Y-%m-%d").date()
        d1 = datetime.strptime(newer_ymd, "%Y-%m-%d").date()
        return max(0, (d1 - d0).days)
    except ValueError:
        return 9999


def _is_blocked_candidate(
    dom: str,
    forbidden_suffixes: set[str],
    ir_tlds: tuple[str, ...],
) -> bool:
    if "." not in dom:
        return True
    if any(dom == t or dom.endswith("." + t) for t in ir_tlds):
        return True
    return any(p in forbidden_suffixes for p in _parents(dom))


def _probe_batch(
    targets: list[str],
    probe_fn: Callable[[str], tuple[str, str]],
    *,
    workers: int,
    budget_seconds: float,
    label: str,
    log: Callable[[str], None],
) -> dict[str, str]:
    """Probe `targets` concurrently in bounded chunks with progress and wall-clock budget."""
    results: dict[str, str] = {}
    if not targets:
        return results
    total = len(targets)
    chunk_size = 2_000
    next_report = 10_000
    t0 = time.monotonic()
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        for start in range(0, total, chunk_size):
            elapsed = time.monotonic() - t0
            if budget_seconds > 0 and elapsed >= budget_seconds and start > 0:
                log(f"  warn: {label} DNS budget ({budget_seconds:.0f}s) reached at "
                    f"{len(results):,}/{total:,}; remaining entries deferred to next run")
                break
            chunk = targets[start:start + chunk_size]
            for dom, outcome in pool.map(probe_fn, chunk):
                results[dom] = outcome
            if total >= 10_000 and len(results) >= next_report:
                log(f"    ... verified {len(results):,}/{total:,} {label} domains "
                    f"({time.monotonic() - t0:.1f}s)")
                next_report += 10_000
    return results


def verify_and_discover(
    *,
    corpus: Iterable[str],
    ir_target_nets: Iterable,
    ir_and_cdn_nets: Iterable,
    private_nets: Iterable,
    rdns_pairs: Iterable[str] = (),
    tranco_candidates: list[str] = (),
    forbidden_suffixes: set[str] = frozenset(),
    ir_tlds: tuple[str, ...] = ("ir", "xn--mgba3a4f16a"),
    lkg_dir: str | None = None,
    resolver=None,
    tranco_batch: int = DEFAULT_TRANCO_BATCH,
    corpus_budget_seconds: float = DEFAULT_CORPUS_BUDGET_S,
    discovery_budget_seconds: float = DEFAULT_DISCOVERY_BUDGET_S,
    now: datetime | None = None,
    log: Callable[[str], None] = print,
) -> tuple[set[str], dict]:
    """Verify the first-party Iranian corpus and discover new Iran-hosted domains.

    Returns `(active_domains, audit_report)`. If DNS resolvers are unreachable
    (offline local build or air-gapped test), gracefully preserves all corpus
    and previously-alive ledger entries without pruning.
    """
    today = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%d")
    corpus_set = {
        c for raw in corpus
        if (c := clean_domain(raw)) is not None
        and not _is_blocked_candidate(c, forbidden_suffixes, ir_tlds)
    }

    ir_target = IntervalSet(ir_target_nets)
    parking = IntervalSet(PARKING_CIDRS)
    bogons = IntervalSet(list(private_nets) + list(CENSORSHIP_SINKHOLES))

    ledger = DomainLedger.load(lkg_dir)
    owns_resolver = resolver is None
    if resolver is None:
        resolver = HybridDNSResolver()

    try:
        mode = (resolver.probe_health(bogons)
                if getattr(resolver, "mode", "uninitialised") == "uninitialised"
                else resolver.mode)
        if mode == "offline":
            log("  warn: DNS resolvers unreachable — skipping live liveness pruning")
            preserved = set(corpus_set)
            for dom, rec in ledger.records.items():
                if (isinstance(rec, list) and len(rec) >= 4
                        and rec[0] in ("alive_ir", "alive_ext")
                        and not _is_blocked_candidate(dom, forbidden_suffixes, ir_tlds)):
                    preserved.add(dom)
            return preserved, {
                "dns_mode": "offline",
                "corpus_total": len(corpus_set),
                "probed_corpus": 0,
                "probed_discovery": 0,
                "active_corpus": len(corpus_set),
                "pruned_dead": 0,
                "pruned_parked": 0,
                "discovered_rdns": 0,
                "discovered_tranco": 0,
            }

        workers = UDP_WORKERS if mode == "udp" else DOH_WORKERS

        # 1. Decide which corpus + previously-discovered domains need probing today.
        tracked_discovered = {
            dom for dom, rec in ledger.records.items()
            if isinstance(rec, list) and len(rec) >= 4
            and rec[3] in ("rdns", "tranco")
            and dom not in corpus_set
            and not _is_blocked_candidate(dom, forbidden_suffixes, ir_tlds)
        }
        all_known = sorted(corpus_set | tracked_discovered)

        to_probe_known: list[str] = []
        for dom in all_known:
            rec = ledger.records.get(dom)
            if not (isinstance(rec, list) and len(rec) >= 4):
                to_probe_known.append(dom)
                continue
            status, checked_at, strikes, _origin = rec[:4]
            age = _days_between(str(checked_at), today)
            if status in ("alive_ir", "alive_ext") and int(strikes) > 0:
                to_probe_known.append(dom)
            elif status in ("alive_ir", "alive_ext") and age >= LIVE_TTL_DAYS:
                to_probe_known.append(dom)
            elif status in ("dead", "parked") and age >= DEAD_RETRY_DAYS:
                to_probe_known.append(dom)

        def probe_one(d: str) -> tuple[str, str]:
            pri = "cloudflare" if (zlib.crc32(d.encode("ascii")) & 1) == 0 else "google"
            return d, classify_domain(
                d, resolver, ir_target=ir_target, parking=parking,
                bogons=bogons, primary=pri)

        known_results = _probe_batch(
            to_probe_known, probe_one, workers=workers,
            budget_seconds=corpus_budget_seconds, label="corpus", log=log)

        # Anomaly safety check: if resolvers broke mid-batch and < 40 % of a
        # substantial corpus sample came back alive, refuse to apply dead drops.
        definite = [st for st in known_results.values() if st != "unknown"]
        alive_sample = sum(1 for st in definite if st in ("alive_ir", "alive_ext"))
        anomaly = (len(definite) >= MIN_ANOMALY_SAMPLE
                   and (alive_sample / len(definite)) < MIN_CORPUS_ALIVE_RATIO)
        if anomaly:
            log(f"  warn: DNS anomaly ({alive_sample}/{len(definite)} alive, "
                f"under {MIN_CORPUS_ALIVE_RATIO:.0%}) — refusing to prune this run")

        for dom, outcome in known_results.items():
            prev = ledger.records.get(dom)
            origin = (prev[3] if isinstance(prev, list) and len(prev) >= 4
                      else ("corpus" if dom in corpus_set else "tranco"))
            prev_status = prev[0] if isinstance(prev, list) and len(prev) >= 1 else None
            prev_strikes = int(prev[2]) if isinstance(prev, list) and len(prev) >= 3 else 0

            if outcome == "unknown" or (anomaly and outcome in ("dead", "parked")):
                if prev is not None:
                    continue
                ledger.records[dom] = ["alive_ext", today, 0, origin]
                continue

            if outcome in ("alive_ir", "alive_ext"):
                # A domain that was already confirmed dead or parked may only
                # re-enter if it comes back on Iranian infrastructure (`alive_ir`),
                # blocking foreign aftermarket buyers of expired `.com` names.
                if prev_status in ("dead", "parked") and outcome != "alive_ir":
                    ledger.records[dom] = [prev_status, today, prev_strikes, origin]
                elif origin in ("rdns", "tranco") and outcome != "alive_ir":
                    # Auto-discovered domains must stay hosted on Iranian space.
                    strikes = prev_strikes + 1
                    new_st = "dead" if strikes >= DEAD_STRIKES_REQUIRED else prev_status or "dead"
                    ledger.records[dom] = [new_st, today, strikes, origin]
                else:
                    ledger.records[dom] = [outcome, today, 0, origin]
            elif outcome == "parked":
                ledger.records[dom] = ["parked", today, DEAD_STRIKES_REQUIRED, origin]
            elif outcome == "dead":
                if prev_status in ("alive_ir", "alive_ext"):
                    strikes = prev_strikes + 1
                    if strikes >= DEAD_STRIKES_REQUIRED:
                        ledger.records[dom] = ["dead", today, strikes, origin]
                    else:
                        ledger.records[dom] = [prev_status, today, strikes, origin]
                else:
                    # Cold unverified corpus NXDOMAIN: prune on first build.
                    ledger.records[dom] = ["dead", today, DEAD_STRIKES_REQUIRED, origin]

        # 2. Active discovery from RIPE reverse-DNS + rolling Tranco Top-1M shard.
        # Expire negative Tranco cache entries older than NEG_TTL_DAYS.
        ledger.tranco_neg = {
            d: dt for d, dt in ledger.tranco_neg.items()
            if _days_between(str(dt), today) < NEG_TTL_DAYS
        }

        all_forbidden = set(forbidden_suffixes) | set(FOREIGN_INFRA_SUFFIXES)
        rdns_cands = {
            d for d in rdns_candidates_for_ir(rdns_pairs, ir_and_cdn_nets)
            if d not in corpus_set
            and d not in ledger.records
            and not _is_blocked_candidate(d, all_forbidden, ir_tlds)
        }

        tranco_batch_list: list[str] = []
        if tranco_candidates and tranco_batch > 0:
            n_tranco = len(tranco_candidates)
            cursor = ledger.tranco_cursor % n_tranco
            scanned = 0
            while scanned < n_tranco and len(tranco_batch_list) < tranco_batch:
                raw_d = tranco_candidates[cursor]
                cursor = (cursor + 1) % n_tranco
                scanned += 1
                d = clean_domain(raw_d)
                if not d or d in corpus_set or d in rdns_cands:
                    continue
                if d in ledger.records or d in ledger.tranco_neg:
                    continue
                if _is_blocked_candidate(d, all_forbidden, ir_tlds):
                    continue
                tranco_batch_list.append(d)
            ledger.tranco_cursor = cursor

        discovery_targets = sorted(rdns_cands) + tranco_batch_list
        discovery_results = _probe_batch(
            discovery_targets, probe_one, workers=workers,
            budget_seconds=discovery_budget_seconds, label="discovery", log=log)
        for dom, outcome in discovery_results.items():
            src_tag = "rdns" if dom in rdns_cands else "tranco"
            if outcome == "alive_ir":
                ledger.records[dom] = ["alive_ir", today, 0, src_tag]
            elif outcome != "unknown" and src_tag == "tranco":
                ledger.tranco_neg[dom] = today

        # Prune ledger entries for domains no longer in corpus unless alive discovered
        active: set[str] = set()
        pruned_dead = 0
        pruned_parked = 0
        disc_rdns = 0
        disc_tranco = 0
        active_corpus = 0

        for dom in corpus_set:
            rec = ledger.records.get(dom)
            if not (isinstance(rec, list) and len(rec) >= 4):
                active.add(dom)
                active_corpus += 1
                continue
            st = rec[0]
            if st in ("alive_ir", "alive_ext"):
                if not _is_blocked_candidate(dom, forbidden_suffixes, ir_tlds):
                    active.add(dom)
                    active_corpus += 1
            elif st == "parked":
                pruned_parked += 1
            else:
                pruned_dead += 1

        for dom, rec in list(ledger.records.items()):
            if dom in corpus_set:
                continue
            if not (isinstance(rec, list) and len(rec) >= 4):
                del ledger.records[dom]
                continue
            st, _dt, _strk, origin = rec[:4]
            if (origin in ("rdns", "tranco")
                    and st == "alive_ir"
                    and not _is_blocked_candidate(dom, all_forbidden, ir_tlds)):
                active.add(dom)
                if origin == "rdns":
                    disc_rdns += 1
                else:
                    disc_tranco += 1
            elif st in ("dead", "parked"):
                del ledger.records[dom]

        ledger.save(lkg_dir)
        report = {
            "dns_mode": mode,
            "corpus_total": len(corpus_set),
            "probed_corpus": len(known_results),
            "probed_discovery": len(discovery_results),
            "active_corpus": active_corpus,
            "pruned_dead": pruned_dead,
            "pruned_parked": pruned_parked,
            "discovered_rdns": disc_rdns,
            "discovered_tranco": disc_tranco,
        }
        log(f"  DNS domain verification ({mode}, {len(known_results):,} corpus + "
            f"{len(discovery_results):,} discovery probed): "
            f"{active_corpus:,} active corpus, -{pruned_dead:,} dead NXDOMAIN, "
            f"-{pruned_parked:,} parked/expired, +{disc_rdns:,} RIPE rDNS, "
            f"+{disc_tranco:,} Tranco Iran-hosted")
        return active, report
    finally:
        if owns_resolver and hasattr(resolver, "close"):
            resolver.close()
