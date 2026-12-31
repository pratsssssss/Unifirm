#!/usr/bin/env python3
"""Deterministic seed and dictionary builders for the network-service targets (DHCPv6, DNS, HTTP framing).

Inputs of the network-input shim (harness/netin/netin.c) with NETIN_FRAMING=len16 are a sequence of records, each a
2-byte big-endian length + the packet bytes; `frame()` builds them. The shim patches correlation fields when it
delivers a record (DHCPv6 transaction ID + the client's CLIENTID; DNS reply ID + question), so the seeds below carry
zero transaction IDs, no CLIENTID, and DNS replies carry no question section.

Naming (as the local-input adapters): valid-* must be accepted by the daemon (the run-time self-check verifies it),
malformed-* must not; other seeds are plain corpus entries. Everything here is fixed bytes: the same code gives the
same seeds (tests/test_netsvc.py checks the hash list).
"""
from __future__ import annotations

import struct


def frame(*records: bytes) -> bytes:
    return b"".join(struct.pack(">H", len(r)) + r for r in records)


# ------------------------------------------------------------------ DHCPv6 (RFC 8415), server -> client messages
D6_ADVERTISE, D6_REPLY = 2, 7
_SERVER_DUID = struct.pack(">HH", 3, 1) + bytes.fromhex("020000000001")       # DUID-LL, Ethernet, 02:00:00:00:00:01


def d6opt(code: int, data: bytes) -> bytes:
    return struct.pack(">HH", code, len(data)) + data


def _ip6(text: str) -> bytes:
    import ipaddress
    return ipaddress.IPv6Address(text).packed


def _dnsname(name: str) -> bytes:
    return b"".join(bytes([len(p)]) + p.encode() for p in name.split(".") if p) + b"\0"


def d6_msg(mtype: int, options: list[bytes]) -> bytes:
    return bytes([mtype, 0, 0, 0]) + b"".join(options)    # transaction ID: set by the shim (fixup=dhcpv6)


def d6_ia_na(addr: str = "2001:db8:0:1::100", t1: int = 1800, t2: int = 2880, pref: int = 3600, valid: int = 7200,
             iaid: int = 1, extra: bytes = b"") -> bytes:
    iaaddr = d6opt(5, _ip6(addr) + struct.pack(">II", pref, valid))
    return d6opt(3, struct.pack(">III", iaid, t1, t2) + iaaddr + extra)


def d6_ia_pd(prefix: str = "2001:db8:100::", plen: int = 56, t1: int = 1800, t2: int = 2880, pref: int = 3600,
             valid: int = 7200, iaid: int = 1, extra: bytes = b"") -> bytes:
    iapref = d6opt(26, struct.pack(">IIB", pref, valid, plen) + _ip6(prefix) + extra)
    return d6opt(25, struct.pack(">III", iaid, t1, t2) + iapref)


def d6_common() -> list[bytes]:
    return [d6opt(2, _SERVER_DUID), d6opt(7, b"\xff")]          # SERVERID, PREFERENCE 255


def dhcpv6_seeds() -> dict[str, bytes]:
    """Seeds of the odhcp6c target: record 1 answers the SOLICIT, record 2 the REQUEST (more records: later idle)."""
    dns = d6opt(23, _ip6("2001:db8::53") + _ip6("2001:db8::54"))
    search = d6opt(24, _dnsname("lan") + _dnsname("example.org"))
    ntp = d6opt(56, d6opt(1, _ip6("2001:db8::123")) + d6opt(3, _dnsname("ntp.example.org")))
    sip = d6opt(21, _dnsname("sip.example.org")) + d6opt(22, _ip6("2001:db8::5060"))
    aftr = d6opt(64, _dnsname("aftr.example.org"))
    solmax = d6opt(82, struct.pack(">I", 3600)) + d6opt(83, struct.pack(">I", 86400))
    status_ok = d6opt(13, struct.pack(">H", 0) + b"Success")
    # MAP-E container: S46 rule (89) + BR (90) (RFC 7598); parsed by odhcp6c into the map environment
    s46_rule = d6opt(89, struct.pack(">BBBB", 1, 8, 16, 40) + bytes([192, 0, 2, 0]) + _ip6("2001:db8:ff00::")[:5]
                     + d6opt(93, struct.pack(">BBH", 6, 0, 0)))
    mape = d6opt(94, s46_rule + d6opt(90, _ip6("2001:db8::1")))
    common = d6_common()
    adv = d6_msg(D6_ADVERTISE, common + [d6_ia_na(), d6_ia_pd(), dns, search, status_ok])
    rep = d6_msg(D6_REPLY, common + [d6_ia_na(), d6_ia_pd(), dns, search, status_ok])
    rep_full = d6_msg(D6_REPLY, common + [d6_ia_na(), d6_ia_pd(), dns, search, ntp, sip, aftr, solmax, mape,
                                          d6opt(20, b""), d6opt(32, struct.pack(">I", 3600))])
    seeds = {
        "valid-advertise-reply": frame(adv, rep),
        "valid-advertise-reply-alloptions": frame(adv, rep_full),
        "valid-advertise-na-only": frame(d6_msg(D6_ADVERTISE, common + [d6_ia_na(), dns]),
                                         d6_msg(D6_REPLY, common + [d6_ia_na(), dns])),
        "rapidcommit-reply": frame(d6_msg(D6_REPLY, common + [d6opt(14, b""), d6_ia_na(), d6_ia_pd(), dns, search])),
        "advertise-nobinding": frame(d6_msg(D6_ADVERTISE, common + [d6opt(3, struct.pack(">III", 1, 0, 0)
                                                                         + d6opt(13, struct.pack(">H", 2) + b"NoAddrsAvail"))]),
                                     rep),
        "reply-pd-exclude": frame(adv, d6_msg(D6_REPLY, common + [d6_ia_na(), d6_ia_pd(extra=d6opt(67, b"\x40\x01"))])),
        "reply-zero-lifetimes": frame(adv, d6_msg(D6_REPLY, common + [d6_ia_na(pref=0, valid=0), d6_ia_pd(pref=0, valid=0)])),
        # rejected by the client: no SERVERID (dhcpv6_response_is_valid: serverid_ok stays false)
        "malformed-advertise-noserverid": frame(d6_msg(D6_ADVERTISE, [d6_ia_na(), dns])),
        # rejected: an IA_ADDR at the top level (options_valid = false)
        "malformed-advertise-toplevel-iaaddr": frame(d6_msg(D6_ADVERTISE, common + [d6opt(5, _ip6("2001:db8::1") + b"\0" * 8)])),
    }
    return seeds


DHCPV6_DICT = [d6opt(c, b"")[:4] for c in (1, 2, 3, 5, 7, 12, 13, 14, 20, 21, 22, 23, 24, 25, 26, 31, 32, 39, 56, 64,
                                           67, 82, 83, 89, 90, 93, 94, 95, 96)] + \
    [b"\x02\x00\x00\x00", b"\x07\x00\x00\x00", b"\x0a\x00\x00\x00", _ip6("fe80::1"), _ip6("2001:db8::"), b"\xff\xff\xff\xff"]


# ------------------------------------------------------------------ DNS (RFC 1035 + EDNS)
def dname(name: str) -> bytes:
    return _dnsname(name) if name not in ("", ".") else b"\0"


def dns_header(ident: int = 0, flags: int = 0x0100, qd: int = 0, an: int = 0, ns: int = 0, ar: int = 0) -> bytes:
    return struct.pack(">HHHHHH", ident, flags, qd, an, ns, ar)


def dns_query(name: str, qtype: int = 1, ident: int = 0x1234, edns: bytes | None = None) -> bytes:
    q = dns_header(ident, 0x0100, 1, 0, 0, 1 if edns is not None else 0) + dname(name) + struct.pack(">HH", qtype, 1)
    return q + (edns or b"")


def dns_opt(size: int = 1232, options: bytes = b"", do: bool = False) -> bytes:
    return b"\0" + struct.pack(">HHIH", 41, size, 0x8000 if do else 0, len(options)) + options


def rr(name: bytes, rtype: int, rdata: bytes, ttl: int = 300, klass: int = 1) -> bytes:
    return name + struct.pack(">HHIH", rtype, klass, ttl, len(rdata)) + rdata


PTR_Q = b"\xc0\x0c"         # compression pointer to the question name (offset 12, where the shim splices it)


def dns_reply_body(flags: int, answers: list[bytes], authority: list[bytes] = (), additional: list[bytes] = ()) -> bytes:
    """A reply as the upstream channel's record: 12-byte header (ID/QDCOUNT set by the shim), no question, sections."""
    return dns_header(0, flags, 0, len(answers), len(authority), len(additional)) + b"".join(answers) + \
        b"".join(authority) + b"".join(additional)


def dns_query_seeds() -> dict[str, bytes]:
    """dnsmasq_query: every record is a client query to dnsmasq's port 53 socket. localhost / 127.0.0.1 are answered
    from the firmware's /etc/hosts (no upstream needed): those are the valid-* seeds."""
    ecs = struct.pack(">HHHBB", 8, 7, 1, 24, 0) + bytes([192, 0, 2])
    cookie = struct.pack(">HH", 10, 8) + b"\x01\x02\x03\x04\x05\x06\x07\x08"
    return {
        "valid-a-localhost": frame(dns_query("localhost", 1)),
        "valid-ptr-loopback": frame(dns_query("1.0.0.127.in-addr.arpa", 12)),
        "valid-a-localhost-edns": frame(dns_query("localhost", 1, edns=dns_opt(1232, ecs + cookie))),
        "aaaa-localhost": frame(dns_query("localhost", 28)),
        "a-lan-local": frame(dns_query("router.lan", 1)),
        "any-lan": frame(dns_query("lan", 255)),
        "mx-txt-srv-forwarded": frame(dns_query("example.org", 15), dns_query("example.org", 16),
                                      dns_query("_sip._udp.example.org", 33)),
        "ptr-rfc1918-local": frame(dns_query("1.1.168.192.in-addr.arpa", 12)),
        "ds-dnskey": frame(dns_query("example.org", 43, edns=dns_opt(1232, do=True)), dns_query("org", 48)),
        "query-chaos-version": frame(dns_query("version.bind", 16)[:-2] + struct.pack(">H", 3)),
        "malformed-short-header": frame(b"\x12\x34\x01\x00\x00"),
        "malformed-qdcount-noquestion": frame(dns_header(0x1234, 0x0100, 1)),
        "malformed-compression-loop": frame(dns_header(0x1234, 0x0100, 1) + b"\xc0\x0c" + struct.pack(">HH", 1, 1)),
    }


def dns_upstream_seeds() -> dict[str, bytes]:
    """dnsmasq_upstream (answers use public addresses: dnsmasq rebind protection drops RFC 1918 and TEST-NET
    answers, rfc1035.c private_net()): record 1 is a client query (to dnsmasq's port 53 channel); dnsmasq forwards it to the
    configured upstream server, and record 2 is that server's reply (ID and question copied in by the shim)."""
    a_q = dns_query("www.example.org", 1)
    aaaa_q = dns_query("www.example.org", 28)
    mx_q = dns_query("example.org", 15)
    txt_q = dns_query("example.org", 16)
    srv_q = dns_query("_sip._udp.example.org", 33)
    ok = 0x8180
    soa = rr(PTR_Q, 6, dname("ns.example.org") + dname("hostmaster.example.org") + struct.pack(">IIIII", 1, 3600, 600, 86400, 300))
    a1 = rr(PTR_Q, 1, bytes([93, 184, 216, 34]))
    cname = rr(PTR_Q, 5, dname("cdn.example.net"))
    a_cdn = rr(dname("cdn.example.net"), 1, bytes([151, 101, 1, 69]))
    return {
        "valid-a": frame(a_q, dns_reply_body(ok, [a1])),
        "valid-a-two-records": frame(a_q, dns_reply_body(ok, [a1, rr(PTR_Q, 1, bytes([93, 184, 216, 35]))])),
        "valid-aaaa": frame(aaaa_q, dns_reply_body(ok, [rr(PTR_Q, 28, _ip6("2606:2800:220:1:248:1893:25c8:1946"))])),
        "valid-cname-chain": frame(a_q, dns_reply_body(ok, [cname, a_cdn])),
        "valid-mx": frame(mx_q, dns_reply_body(ok, [rr(PTR_Q, 15, struct.pack(">H", 10) + dname("mail.example.org"))])),
        "valid-txt": frame(txt_q, dns_reply_body(ok, [rr(PTR_Q, 16, b"\x0bv=spf1 -all" + b"\x05hello")])),
        "valid-srv": frame(srv_q, dns_reply_body(ok, [rr(PTR_Q, 33, struct.pack(">HHH", 10, 5, 5060) + dname("sip.example.org"))])),
        "valid-a-edns": frame(dns_query("www.example.org", 1, edns=dns_opt(1232)), dns_reply_body(ok, [a1], [], [dns_opt(1232)])),
        "nxdomain-soa": frame(a_q, dns_reply_body(0x8183, [], [soa])),
        "nodata-soa": frame(a_q, dns_reply_body(ok, [], [soa])),
        "servfail": frame(a_q, dns_reply_body(0x8182, [])),
        "truncated-tc": frame(a_q, dns_reply_body(0x8380, [])),
        "rebind-private-answer": frame(a_q, dns_reply_body(ok, [rr(PTR_Q, 1, bytes([192, 168, 1, 1]))])),
        "referral-ns-glue": frame(a_q, dns_reply_body(0x8100, [], [rr(PTR_Q, 2, dname("ns1.example.org"))],
                                                      [rr(dname("ns1.example.org"), 1, bytes([199, 43, 135, 53]))])),
        "malformed-rdlength-beyond-end": frame(a_q, dns_reply_body(ok, [PTR_Q + struct.pack(">HHIH", 1, 1, 60, 200) + b"\x01\x02"])),
        "malformed-answer-pointer-loop": frame(a_q, dns_header(0, ok, 0, 1) + b"\xc0\x1c\xc0\x1a" + struct.pack(">HHIH", 1, 1, 60, 4) + b"\x01\x02\x03\x04"),
    }


DNS_DICT = [b"\xc0\x0c", b"\x00\x01\x00\x01", b"\x00\x1c\x00\x01", b"\x00\x05\x00\x01", b"\x00\x06\x00\x01",
            b"\x00\x0f\x00\x01", b"\x00\x10\x00\x01", b"\x00\x21\x00\x01", b"\x00\x29", b"\x00\x2b\x00\x01",
            b"\x00\x30\x00\x01", b"\x00\x2e\x00\x01", b"\x81\x80", b"\x81\x83", b"\x83\x80", b"\x84\x00",
            b"\x00\x00\x0e\x10", b"\x07example\x03org\x00", b"\x03lan\x00", b"\x07in-addr\x04arpa\x00",
            b"\x00\x08", b"\x00\x0a", b"\x00\x0c", b"\xc0"]


def write_dict(path, tokens: list[bytes]) -> None:
    """AFL++ dictionary: one "\\xNN" escaped token per line (afl-fuzz -x)."""
    with open(path, "w", encoding="ascii") as fh:
        for i, t in enumerate(tokens):
            fh.write(f'tok{i:03d}="' + "".join(f"\\x{b:02x}" for b in t) + '"\n')
