#!/usr/bin/env python3
"""One function per output format.

Each emitter takes a normalised IPSet or DomainSet plus a BuildContext, writes
files under ctx.outdir, and records them in the manifest. Emitters never
mutate the dataset.

A dataset's *role* decides intent:
    direct  Iranian services — route directly, resolve with an Iranian DNS
    block   ads / malware / phishing / cryptominers / nsfw — sinkhole
    proxy   sites that block Iran — force through the proxy
    plain   reference data — lists only

Match-type equivalence, verified against each implementation:
    suffix  == Xray `domain:x`  == sing-box `domain_suffix: x`
            == Clash `+.x`      == Surge `DOMAIN-SUFFIX,x`
    full    == Xray `full:x`    == sing-box `domain: x`
            == Clash `x`        == Surge `DOMAIN,x`
    keyword == Xray `keyword:x` == sing-box `domain_keyword`
    regex   == Xray `regexp:x`  == sing-box `domain_regex`
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field

from model import DomainSet, IPSet, invert_networks

PROJECT = "https://github.com/Arman2122/IR-Geo-DB"


@dataclass
class BuildContext:
    outdir: str
    timestamp: str
    version: str
    resolver: str = "178.22.122.100"
    resolver_alt: str = "10.202.10.10"
    manifest: list = field(default_factory=list)

    def path(self, relpath: str) -> str:
        full = os.path.join(self.outdir, relpath)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        return full

    def record(self, relpath: str, entries: int, note: str = "") -> None:
        self.manifest.append({"file": relpath.replace(os.sep, "/"),
                              "entries": entries, "note": note})


def header(ctx: BuildContext, title: str, count: int, sources, comment="#") -> str:
    lines = [
        title,
        f"Entries: {count}",
        f"Built:   {ctx.timestamp}   Release: {ctx.version}",
        f"Sources: {', '.join(sources) if sources else 'n/a'}",
        f"Project: {PROJECT}",
    ]
    return "".join(f"{comment} {ln}\n" for ln in lines) + comment + "\n"


def write_lines(ctx: BuildContext, relpath: str, lines, title: str, count: int,
                sources, comment="#", note="") -> None:
    body = header(ctx, title, count, sources, comment) + "\n".join(lines)
    if not body.endswith("\n"):
        body += "\n"
    with open(ctx.path(relpath), "w", encoding="utf-8", newline="\n") as fh:
        fh.write(body)
    ctx.record(relpath, count, note)


def write_json(ctx: BuildContext, relpath: str, obj, count: int, note="") -> None:
    with open(ctx.path(relpath), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(obj, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    ctx.record(relpath, count, note)


# ------------------------------------------------------------------ IP sets


def ip_text(ctx: BuildContext, s: IPSet) -> None:
    """Plain CIDR per line; also the pfSense/OPNsense URL-table format."""
    if s.v4:
        write_lines(ctx, f"text/{s.slug}-ipv4.txt", [str(n) for n in s.v4],
                    f"{s.title} — IPv4 CIDR", len(s.v4), s.sources)
    if s.v6:
        write_lines(ctx, f"text/{s.slug}-ipv6.txt", [str(n) for n in s.v6],
                    f"{s.title} — IPv6 CIDR", len(s.v6), s.sources)
    write_lines(ctx, f"text/{s.slug}-all.txt",
                [str(n) for n in s.all_networks()],
                f"{s.title} — all CIDR", s.total, s.sources)


def ip_mikrotik(ctx: BuildContext, s: IPSet) -> None:
    listname = s.slug.upper().replace("-", "_")
    for ver, nets, root in (("ipv4", s.v4, "/ip"), ("ipv6", s.v6, "/ipv6")):
        if not nets:
            continue
        adds = [f"add address={n} list={listname}" for n in nets]
        write_lines(ctx, f"mikrotik/{s.slug}-{ver}.rsc",
                    [f"{root} firewall address-list"] + adds,
                    f"{s.title} — RouterOS {ver} address-list {listname} (append)",
                    len(nets), s.sources)
        # removing only dynamic=no leaves DNS-populated entries intact
        write_lines(ctx, f"mikrotik/{s.slug}-{ver}-reset.rsc",
                    [f"{root} firewall address-list",
                     f"remove [find list={listname} dynamic=no]"] + adds,
                    f"{s.title} — RouterOS {ver} address-list {listname} (replace)",
                    len(nets), s.sources)


# `create ... -exist` is ignored only when a loaded set has exactly the same
# parameters, so `maxelem` must not move from one daily build to the next.
# That rules out sizing it to the entry count: it would change nearly every
# day. Instead it is left at the kernel default (65536) until the set is
# within 75 % of that, then fixed once at a value far above any list we
# publish. Omitting it keeps a small set's `create` line identical to what
# users have loaded already.
IPSET_DEFAULT_MAXELEM = 65536
IPSET_DEFAULT_LIMIT = IPSET_DEFAULT_MAXELEM * 3 // 4   # 49,152
IPSET_LARGE_MAXELEM = 1048576


def ipset_create(slug: str, family: str, entries: int) -> str:
    """The `create` line for one family: default maxelem, or the fixed large one."""
    inet = "inet6" if family == "v6" else "inet"
    size = (f" maxelem {IPSET_LARGE_MAXELEM}"
            if entries > IPSET_DEFAULT_LIMIT else "")
    return f"create {slug}-{family} hash:net family {inet}{size} -exist"


def ip_ipset(ctx: BuildContext, s: IPSet) -> None:
    lines = []
    if s.v4:
        lines += [ipset_create(s.slug, "v4", len(s.v4)), f"flush {s.slug}-v4"]
        lines += [f"add {s.slug}-v4 {n} -exist" for n in s.v4]
    if s.v6:
        lines += [ipset_create(s.slug, "v6", len(s.v6)), f"flush {s.slug}-v6"]
        lines += [f"add {s.slug}-v6 {n} -exist" for n in s.v6]
    write_lines(ctx, f"ipset/{s.slug}.ipset", lines,
                f"{s.title} — ipset restore", s.total, s.sources)


def _nft_elements(nets, indent="      ") -> list[str]:
    out, row = [], []
    for n in nets:
        row.append(str(n))
        if len(row) == 8:
            out.append(indent + ", ".join(row) + ",")
            row = []
    if row:
        out.append(indent + ", ".join(row))
    elif out:
        out[-1] = out[-1].rstrip(",")
    return out


def ip_nftables(ctx: BuildContext, s: IPSet) -> None:
    """One file is one `nft -f` transaction, so a reload replaces each set.

    Each set is declared (a no-op once it exists) and flushed, then filled.
    `delete table` would also clear stale prefixes, but it would break any
    rule the user has pointed at these sets. The split is for old nft,
    checked down to 0.9.3: 0.9.x loses track of a set declared inside a
    `table {}` block when the table already exists, so the flush fails or
    crashes; and 0.9.3 rejects `add element` ranges that overlap the
    contents being flushed, so the elements go in the block.
    """
    name = s.slug.replace("-", "_")
    sets = [(f"{name}_{ver}", nets, typ) for ver, nets, typ in
            (("v4", s.v4, "ipv4_addr"), ("v6", s.v6, "ipv6_addr")) if nets]
    lines = ["add table inet geo"]
    lines += [f"add set inet geo {setname} {{ type {typ}; flags interval; auto-merge; }}"
              for setname, _, typ in sets]
    lines += [f"flush set inet geo {setname}" for setname, _, _ in sets]
    lines.append("table inet geo {")
    for setname, nets, typ in sets:
        lines += [f"  set {setname} {{", f"    type {typ}",
                  "    flags interval", "    auto-merge", "    elements = {"]
        lines += _nft_elements(nets)
        lines += ["    }", "  }"]
    lines.append("}")
    write_lines(ctx, f"nftables/{s.slug}.nft", lines,
                f"{s.title} — nftables sets", s.total, s.sources)


def ip_clash(ctx: BuildContext, s: IPSet) -> None:
    """Clash/Mihomo ipcidr provider. The .list form is what compiles to .mrs."""
    nets = [str(n) for n in s.all_networks()]
    write_lines(ctx, f"clash/{s.slug}-ip.yaml",
                ["payload:"] + [f"  - '{n}'" for n in nets],
                f"{s.title} — Clash ipcidr rule-provider", len(nets), s.sources)
    write_lines(ctx, f"clash/{s.slug}-ip.list", nets,
                f"{s.title} — Clash ipcidr rule-provider (text)",
                len(nets), s.sources)


def ip_singbox_source(ctx: BuildContext, s: IPSet) -> None:
    write_json(ctx, f"sing-box/source/geoip-{s.slug}.json",
               {"version": 1,
                "rules": [{"ip_cidr": [str(n) for n in s.all_networks()]}]},
               s.total)


def ip_surge(ctx: BuildContext, s: IPSet, role: str) -> None:
    policy = {"block": "REJECT", "proxy": "PROXY"}.get(role, "DIRECT")
    lines = [f"IP-CIDR,{n},no-resolve" for n in s.v4]
    lines += [f"IP-CIDR6,{n},no-resolve" for n in s.v6]
    write_lines(ctx, f"surge/{s.slug}-ip.list", lines,
                f"{s.title} — Surge / Loon rule list", s.total, s.sources)
    qx = [f"IP-CIDR,{n},{policy}" for n in s.v4]
    qx += [f"IP6-CIDR,{n},{policy}" for n in s.v6]
    write_lines(ctx, f"quantumultx/{s.slug}-ip.list", qx,
                f"{s.title} — Quantumult X filter ({policy})", s.total, s.sources)


def ip_wireguard(ctx: BuildContext, s: IPSet) -> None:
    nets = ", ".join(str(n) for n in s.all_networks())
    write_lines(ctx, f"wireguard/{s.slug}-allowedips.conf",
                [f"AllowedIPs = {nets}"],
                f"{s.title} — WireGuard AllowedIPs", s.total, s.sources)


def ip_wireguard_exclude(ctx: BuildContext, s: IPSet, private_nets: list) -> None:
    """Inverse AllowedIPs: full address space minus this set and private space.

    Emits both an IPv4-only file (for IPv4-only WireGuard peers) and a
    dual-stack IPv4 + IPv6 file (so clients on dual-stack Iranian ISPs such as
    Irancell and MCI do not leak IPv6 traffic outside the tunnel).
    """
    excl_v4 = invert_networks(s.v4 + private_nets, version=4)
    nets_v4 = ", ".join(str(n) for n in excl_v4)
    write_lines(ctx, f"wireguard/{s.slug}-exclude-allowedips.conf",
                [f"AllowedIPs = {nets_v4}"],
                f"{s.title} — WireGuard inverse AllowedIPs (all IPv4 except {s.slug} & private)",
                len(excl_v4), s.sources)

    excl_v6 = invert_networks(s.v6 + private_nets, version=6)
    excl_dual = excl_v4 + excl_v6
    nets_dual = ", ".join(str(n) for n in excl_dual)
    write_lines(ctx, f"wireguard/{s.slug}-exclude-dualstack-allowedips.conf",
                [f"AllowedIPs = {nets_dual}"],
                f"{s.title} — WireGuard dual-stack inverse AllowedIPs (all IPv4/IPv6 except {s.slug} & private)",
                len(excl_dual), s.sources)


def ip_amnezia(ctx: BuildContext, s: IPSet) -> None:
    """AmneziaVPN split-tunnel JSON array (IPv4 CIDRs)."""
    if not s.v4:
        return
    entries = [{"hostname": str(n), "ip": ""} for n in s.v4]
    write_json(ctx, f"amnezia/{s.slug}-ipv4.json", entries, len(entries))


def ip_json(ctx: BuildContext, s: IPSet) -> None:
    write_json(ctx, f"json/{s.slug}-ip.json", {
        "set": s.slug, "title": s.title, "sources": s.sources,
        "generated": ctx.timestamp, "version": ctx.version,
        "ipv4": [str(n) for n in s.v4], "ipv6": [str(n) for n in s.v6],
    }, s.total)


IP_EMITTERS = [ip_text, ip_mikrotik, ip_ipset, ip_nftables, ip_clash,
               ip_singbox_source, ip_wireguard, ip_json]


# -------------------------------------------------------------- domain sets


def dom_text(ctx: BuildContext, d: DomainSet) -> None:
    plain = d.plain_domains()
    write_lines(ctx, f"text/{d.slug}-domains.txt", plain,
                f"{d.title} — domains", len(plain), d.sources,
                note=f"{d.unrepresentable()} keyword/regex rules omitted"
                if d.unrepresentable() else "")
    if d.keyword:
        write_lines(ctx, f"text/{d.slug}-keywords.txt", sorted(d.keyword),
                    f"{d.title} — keywords", len(d.keyword), d.sources)
    if d.regex:
        write_lines(ctx, f"text/{d.slug}-regex.txt", sorted(d.regex),
                    f"{d.title} — regular expressions", len(d.regex), d.sources)


def dom_singbox_source(ctx: BuildContext, d: DomainSet) -> None:
    rule = {}
    if d.full:
        rule["domain"] = sorted(d.full)
    if d.suffix:
        rule["domain_suffix"] = sorted(d.suffix)
    if d.keyword:
        rule["domain_keyword"] = sorted(d.keyword)
    if d.regex:
        rule["domain_regex"] = sorted(d.regex)
    write_json(ctx, f"sing-box/source/geosite-{d.slug}.json",
               {"version": 1, "rules": [rule] if rule else []}, d.total)


def dom_clash(ctx: BuildContext, d: DomainSet) -> None:
    payload = [f"+.{n}" for n in sorted(d.suffix)] + sorted(d.full)
    write_lines(ctx, f"clash/{d.slug}-domain.yaml",
                ["payload:"] + [f"  - '{p}'" for p in payload],
                f"{d.title} — Clash domain rule-provider", len(payload), d.sources)
    write_lines(ctx, f"clash/{d.slug}-domain.list", payload,
                f"{d.title} — Clash domain rule-provider (text)",
                len(payload), d.sources)

    # keywords and regexes have no place in a domain-behaviour provider
    if d.keyword or d.regex:
        classical = [f"DOMAIN-SUFFIX,{n}" for n in sorted(d.suffix)]
        classical += [f"DOMAIN,{n}" for n in sorted(d.full)]
        classical += [f"DOMAIN-KEYWORD,{k}" for k in sorted(d.keyword)]
        classical += [f"DOMAIN-REGEX,{r}" for r in sorted(d.regex)]
        write_lines(ctx, f"clash/{d.slug}-classical.yaml",
                    ["payload:"] + [f"  - '{c}'" for c in classical],
                    f"{d.title} — Clash classical rule-provider",
                    len(classical), d.sources)


def dom_surge(ctx: BuildContext, d: DomainSet, role: str) -> None:
    policy = {"block": "REJECT", "proxy": "PROXY"}.get(role, "DIRECT")
    rules = [f"DOMAIN-SUFFIX,{n}" for n in sorted(d.suffix)]
    rules += [f"DOMAIN,{n}" for n in sorted(d.full)]
    rules += [f"DOMAIN-KEYWORD,{k}" for k in sorted(d.keyword)]
    write_lines(ctx, f"surge/{d.slug}-domain.list", rules,
                f"{d.title} — Surge / Loon rule list", len(rules), d.sources)

    # in a Surge DOMAIN-SET a bare domain is exact, a leading dot is the suffix
    dset = [f".{n}" for n in sorted(d.suffix)] + sorted(d.full)
    write_lines(ctx, f"surge/{d.slug}-domainset.txt", dset,
                f"{d.title} — Surge DOMAIN-SET", len(dset), d.sources)

    qx = [f"HOST-SUFFIX,{n},{policy}" for n in sorted(d.suffix)]
    qx += [f"HOST,{n},{policy}" for n in sorted(d.full)]
    qx += [f"HOST-KEYWORD,{k},{policy}" for k in sorted(d.keyword)]
    write_lines(ctx, f"quantumultx/{d.slug}-domain.list", qx,
                f"{d.title} — Quantumult X filter ({policy})", len(qx), d.sources)


def dom_hosts(ctx: BuildContext, d: DomainSet) -> None:
    plain = d.plain_domains()
    note = (f"{d.unrepresentable()} keyword/regex rules cannot be expressed "
            "in hosts format") if d.unrepresentable() else ""
    body = [f"0.0.0.0 {n}" for n in plain]
    write_lines(ctx, f"hosts/{d.slug}.txt", body,
                f"{d.title} — hosts blocklist", len(plain), d.sources, note=note)
    write_lines(ctx, f"mikrotik/adlist-{d.slug}.txt", body,
                f"{d.title} — RouterOS adlist", len(plain), d.sources, note=note)


def dom_adguard(ctx: BuildContext, d: DomainSet) -> None:
    rules = [f"||{n}^" for n in sorted(d.suffix)]
    rules += [f"|{n}^" for n in sorted(d.full)]
    rules += [f"/{r}/" for r in sorted(d.regex)]
    write_lines(ctx, f"adguard/{d.slug}.txt", rules,
                f"{d.title} — AdGuard DNS filter", len(rules), d.sources)


def _rpz_serial(version: str) -> str:
    """Strictly numeric RFC 1912 SOA serial (1..4294967295) from a release tag."""
    digits = re.sub(r"\D", "", version)[:10]
    if not digits:
        return "1"
    val = int(digits)
    if val <= 0:
        return "1"
    if val > 4_294_967_295:
        digits = digits[:8]
        val = int(digits) or 1
    return str(val)


def dom_rpz(ctx: BuildContext, d: DomainSet) -> None:
    serial = _rpz_serial(ctx.version)
    lines = ["$TTL 60",
             f"@ IN SOA localhost. root.localhost. ({serial} 3600 600 86400 60)",
             "  IN NS localhost.", ""]
    for n in sorted(d.suffix):
        lines.append(f"{n} CNAME .")
        lines.append(f"*.{n} CNAME .")
    for n in sorted(d.full):
        lines.append(f"{n} CNAME .")
    write_lines(ctx, f"rpz/{d.slug}.zone", lines,
                f"{d.title} — RPZ zone (NXDOMAIN)", len(d.suffix) + len(d.full),
                d.sources, comment=";")


def dom_dnsmasq_block(ctx: BuildContext, d: DomainSet) -> None:
    # Empty target returns NXDOMAIN for A, AAAA, and HTTPS/SVCB across all
    # dnsmasq versions, preventing IPv6 AAAA leaks that /0.0.0.0 leaves open.
    write_lines(ctx, f"dnsmasq/{d.slug}-block.conf",
                [f"address=/{n}/" for n in d.plain_domains()],
                f"{d.title} — dnsmasq NXDOMAIN blocklist",
                len(d.plain_domains()), d.sources)


def dom_unbound_block(ctx: BuildContext, d: DomainSet) -> None:
    lines = ["server:"] + [f'  local-zone: "{n}." always_nxdomain'
                           for n in d.plain_domains()]
    write_lines(ctx, f"unbound/{d.slug}-block.conf", lines,
                f"{d.title} — Unbound NXDOMAIN zones",
                len(d.plain_domains()), d.sources)


def dom_smartdns_block(ctx: BuildContext, d: DomainSet) -> None:
    write_lines(ctx, f"smartdns/{d.slug}-block.conf",
                [f"address /{n}/#" for n in d.plain_domains()],
                f"{d.title} — SmartDNS block", len(d.plain_domains()), d.sources)


def dom_mikrotik_dns(ctx: BuildContext, d: DomainSet) -> None:
    """Forward to an Iranian resolver and learn the resolved addresses.

    address-list= on a type=FWD entry writes every resolved address into that
    list dynamically, which is what catches Iranian services behind a foreign
    CDN — no static IP list can know those in advance.

    Also writes a `-reset.rsc` variant tagged with comment=IR-Geo-DB so daily
    re-imports replace only managed entries without touching user rules.
    """
    listname = d.slug.upper().replace("-", "_")
    tag = f"IR-Geo-DB-{listname}"
    adds = [
        f"add type=FWD name={n} match-subdomain=yes "
        f"forward-to={ctx.resolver} address-list={listname} ttl=1d comment={tag}"
        for n in sorted(d.suffix)
    ] + [
        f"add type=FWD name={n} "
        f"forward-to={ctx.resolver} address-list={listname} ttl=1d comment={tag}"
        for n in sorted(d.full)
    ]
    note = (f"{len(d.regex)} regex rules omitted — RouterOS uses POSIX regex, "
            "not RE2") if d.regex else ""
    count = len(d.suffix) + len(d.full)
    write_lines(ctx, f"mikrotik/{d.slug}-dns.rsc", ["/ip dns static"] + adds,
                f"{d.title} — RouterOS DNS forwarders + {listname} address-list (append)",
                count, d.sources, note=note)
    write_lines(ctx, f"mikrotik/{d.slug}-dns-reset.rsc",
                ["/ip dns static", f"remove [find comment={tag}]"] + adds,
                f"{d.title} — RouterOS DNS forwarders + {listname} address-list (replace)",
                count, d.sources, note=note)


def dom_amnezia(ctx: BuildContext, d: DomainSet) -> None:
    """AmneziaVPN split-tunnel JSON array (domains)."""
    plain = d.plain_domains()
    entries = [{"hostname": n, "ip": ""} for n in plain]
    note = (f"{d.unrepresentable()} keyword/regex rules omitted"
            if d.unrepresentable() else "")
    write_json(ctx, f"amnezia/{d.slug}-domains.json", entries, len(entries),
               note=note)


def dom_dnsmasq_route(ctx: BuildContext, d: DomainSet) -> None:
    write_lines(ctx, f"dnsmasq/{d.slug}-route.conf",
                [f"server=/{n}/{ctx.resolver}" for n in d.plain_domains()],
                f"{d.title} — dnsmasq split DNS via {ctx.resolver}",
                len(d.plain_domains()), d.sources)


def dom_unbound_route(ctx: BuildContext, d: DomainSet) -> None:
    lines = []
    for n in d.plain_domains():
        lines += ["forward-zone:", f'  name: "{n}."',
                  f"  forward-addr: {ctx.resolver}", ""]
    write_lines(ctx, f"unbound/{d.slug}-route.conf", lines,
                f"{d.title} — Unbound forward zones via {ctx.resolver}",
                len(d.plain_domains()), d.sources)


def dom_smartdns_route(ctx: BuildContext, d: DomainSet) -> None:
    lines = [f"server {ctx.resolver} -group iran -exclude-default-group"]
    lines += [f"nameserver /{n}/iran" for n in d.plain_domains()]
    write_lines(ctx, f"smartdns/{d.slug}-route.conf", lines,
                f"{d.title} — SmartDNS group routing",
                len(d.plain_domains()), d.sources)


DOMAIN_EMITTERS_COMMON = [dom_text, dom_singbox_source, dom_clash]
DOMAIN_EMITTERS_BLOCK = [dom_hosts, dom_adguard, dom_rpz, dom_dnsmasq_block,
                         dom_unbound_block, dom_smartdns_block]
DOMAIN_EMITTERS_DIRECT = [dom_mikrotik_dns, dom_dnsmasq_route,
                          dom_unbound_route, dom_smartdns_route, dom_amnezia]

# Every format for every set is ~700 MiB, most of it the same domains with
# different punctuation. Past this size a set skips the verbose formats: RPZ
# writes two lines per domain, Unbound writes a stanza.
LARGE_SET = 100_000

# block-all exists so a router can be given a single URL. Clash, sing-box and
# Surge users reference the individual rule-sets instead.
AGGREGATE_EMITTERS = [dom_text, dom_hosts, dom_adguard, dom_dnsmasq_block]


def emit_ipset(ctx: BuildContext, s: IPSet, role: str) -> None:
    for fn in IP_EMITTERS:
        fn(ctx, s)
    ip_surge(ctx, s, role)
    if role == "direct":
        ip_amnezia(ctx, s)


def emit_domainset(ctx: BuildContext, d: DomainSet, role: str,
                   profile: str = "auto") -> str:
    if profile == "auto":
        profile = "large" if d.total >= LARGE_SET else "full"

    if profile == "aggregate":
        # dom_hosts also writes the RouterOS adlist
        for fn in AGGREGATE_EMITTERS:
            fn(ctx, d)
        return profile

    for fn in DOMAIN_EMITTERS_COMMON:
        fn(ctx, d)
    by_role = {"block": DOMAIN_EMITTERS_BLOCK,
               "direct": DOMAIN_EMITTERS_DIRECT}.get(role, [])
    verbose = {dom_rpz, dom_unbound_block, dom_smartdns_block,
               dom_unbound_route, dom_smartdns_route}
    for fn in by_role:
        if profile == "large" and fn in verbose:
            continue
        fn(ctx, d)

    if profile == "full":
        dom_surge(ctx, d, role)
    else:
        dset = [f".{n}" for n in sorted(d.suffix)] + sorted(d.full)
        write_lines(ctx, f"surge/{d.slug}-domainset.txt", dset,
                    f"{d.title} — Surge DOMAIN-SET", len(dset), d.sources)
    return profile
