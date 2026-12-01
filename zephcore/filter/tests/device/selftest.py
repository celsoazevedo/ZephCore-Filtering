#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline tests of the device tools: the console splitter (devlib.Console) on byte streams shaped as
server_main_common.cpp and helpers/PacketLog.h write them, the session-prefix rules, and shadow.py's log
parser and reception classifier. No firmware, no hardware.

    python3 selftest.py            (with --filter-native EXE also checks a replay through filter_native)
"""

import argparse
import sys

import devlib
import shadow


class FakeLink:
    """Delivers scripted chunks: each write() of a command releases the next response chunks."""

    def __init__(self, chunks):
        self.script = list(chunks)
        self.pending = []
        self.out = b""

    def read(self, timeout):
        return self.pending.pop(0) if self.pending else b""

    def write(self, data):
        self.out += data
        self.pending, self.script = self.script, []

    def close(self):
        pass


class NullLog:
    def write(self, *a):
        pass

    def note(self, *a):
        pass


FAILS = []


def expect(name, got, want):
    if got != want:
        FAILS.append(name)
        print("FAIL %s: got %r, want %r" % (name, got, want))
    else:
        print("PASS %s" % name)


def console(chunks):
    return devlib.Console(FakeLink(chunks), NullLog(), reply_timeout=0.3, quiet=0.01)


def test_console():
    log = b"[00:00:01.560,000] \x1b[0m<inf> zephcore_server_main: CLI cmd len=6: filter\x1b[0m\r\n"
    c = console([b"filt", b"er" + log[:20], log[20:] + b"\r\n  -> on; rules 0/32\r\n"])
    r = c.cmd("filter")
    expect("log record inside the echo", (r.s, r.stray), ("on; rules 0/32", b""))
    expect("log record kept", len(c.logs), 1)

    c = console([b"set name X\r\n[00:00:03.340,000] <inf> store: Saved prefs\r\n  -> OK\r\n"])
    expect("log record between newline and reply", c.cmd("set name X").s, "OK")

    c = console([b"ver[00012345] <wrn> x: y\r\n\r\n  -> 1.0\r\n"])
    expect("log record with an unformatted timestamp", (c.cmd("ver").s, len(c.logs)), ("1.0", 1))

    c = console([b"filter list\r\n  -> 0: drop type=advert\n1: forward hops=[2,*]\r\n"])
    expect("multi-line reply", c.cmd("filter list").s, "0: drop type=advert\n1: forward hops=[2,*]")

    c = console([b"\r\n"])
    expect("blank line, no reply", c.cmd("", expect_reply=False).text, None)

    c = console([b"get acl\r\nACL:\r\n"])
    r = c.cmd("get acl", expect_reply=False)
    expect("printed output is not a reply", (r.text, r.stray), (None, b"ACL:\r\n"))

    pkt_rx = b"00:00:12 - 1/1/1970 U RAW: 0A0101999800\r\n" \
             b"00:00:12 - 1/1/1970 U: RX, len=6 (type=2, route=D, payload_len=2) SNR=8 RSSI=-60 score=1000 " \
             b"time=172 hash=570C833AA538FD25 [98 -> 99]\r\n"
    c = console([b"fil\r\n" + pkt_rx + b"filter\r\n  -> on\r\n" + b"12345 RAW: 11\r\n"])
    r = c.cmd("filter")
    expect("echo cut by packet lines, reprinted", r.s, "on")
    expect("packet lines extracted", [t for _, _, t in c.packets][:1], ["00:00:12 - 1/1/1970 U RAW: 0A0101999800"])
    expect("packet lines ordered against the reply",
           [off <= r.off_echo for off, _, _ in c.packets], [True, True, False])

    c = console([b"filter add text=\"RAW: AB\"\r\n  -> OK - rule 0 added\r\n"])
    expect("reply text that looks like a packet line is not one", c.cmd('filter add text="RAW: AB"').s,
           "OK - rule 0 added")
    expect("... and was not extracted", c.packets, [])


def test_prefix():
    ents = devlib.sessions.parse("> cli \n< ok on\n> \n< err empty line\n> time 5\n< ok t=5\n"
                                 "> region Foo\n< ok\n> cli add region=Foo\n< ok OK - rule 0 added\n"
                                 "> cli a\\x08b\n< ok Err - usage\n> cli list\n< ok x\n")
    steps, stop = devlib.session_prefix(ents)
    expect("prefix steps", [s[0] for s in steps], ["cli", "region", "cli"])
    expect("prefix stops at an untypeable command", stop.startswith("a command the console cannot carry"), True)
    ents = devlib.sessions.parse("> cli on\n< ok OK\n> rx hex=00 snr=0 region=* air=0 stock=1\n< ok badpkt\n")
    expect("prefix stops at rx", devlib.session_prefix(ents)[1], "rx")
    caps = {}
    for p in devlib.all_sessions():
        c = devlib.session_capacity(devlib.sessions.load(p), p.name)
        caps[c] = caps.get(c, 0) + 1
    expect("every recorded session names its capacity", sorted(caps), sorted(set(caps)))
    print("     sessions per capacity: %r" % caps)


def test_shadow_parse():
    lines = [
        "14:01:24 - 10/2/2026 U RAW: 150341E248D93B1BA948BC7E",
        "14:01:24 - 10/2/2026 U: RX, len=12 (type=5, route=F, payload_len=10) SNR=-7 RSSI=-106 score=949 "
        "time=476 hash=C3CD323A5235CB60",
        "14:01:25 - 10/2/2026 U: TX, len=13 (type=5, route=F, payload_len=10)",
        "1715770351 RAW: 0901AA0102030405",
        "1715770351: RX, len=8 (type=2, route=F, payload_len=5) SNR=3 RSSI=-90 score=1000 time=100 "
        "hash=0011223344556677 [02 -> 01]",
        "14:01:26 - 10/2/2026 U RAW: FF",
        "14:01:27 - 10/2/2026 U: TX, len=40 (type=2, route=D, payload_len=20) [AA -> BB]",
        "14:01:28 - 10/2/2026 U: RX, len=8 (type=2, route=F, payload_len=5) SNR=3 RSSI=-90 score=1000 "
        "time=100 hash=0011223344556677 [02 -> 01]",
    ]
    recs, tx, bad = shadow.parse_lines(lines)
    expect("receptions", len(recs), 3)
    expect("transmits", tx, 2)
    expect("an RX without its RAW line is not paired", len(bad), 1)
    expect("snr and air parsed", (recs[0].rx["snr"], recs[0].rx["air"]), ("-7", "476"))
    expect("numeric datetime", recs[1].rx["dst"], "01")
    expect("RAW without RX: did not parse", recs[2].rx, None)

    node = bytes([0x01]) + bytes(31)
    flood = devlib.oracle_client.packet(1, 2, bytes([0x55, 0x66]) + bytes(10))
    to_me = devlib.oracle_client.packet(1, 2, bytes([0x01, 0x66]) + bytes(10))
    direct = devlib.oracle_client.packet(2, 2, bytes(12), path=b"\x01")

    def rec(wire, h):
        r = shadow.Reception(wire)
        p = shadow.wire_parts(wire)
        r.rx = {"len": str(len(wire)), "type": str(p[1]), "hash": h, "snr": "0", "air": "10"}
        return r

    filler = [rec(devlib.oracle_client.packet(1, 2, bytes([0x55, 0x66, i, i >> 8]) + bytes(8)), "F%015X" % i)
              for i in range(200)]
    rs = [rec(flood, "AA"), rec(flood, "AA"), rec(to_me, "BB"), rec(direct, "CC"), rec(direct, "CC")]
    rs += filler[:150] + [rec(flood, "AA")]
    shadow.classify(rs, node)
    expect("classes", [r.cls for r in rs[:5]], ["feed", "skip", "unknown", "feed", "feed"])
    expect("an old duplicate is undecidable", rs[-1].cls, "unknown")
    rs = [rec(flood, "AA")] + filler[:190] + [rec(flood, "AA")]
    shadow.classify(rs, node)
    expect("a duplicate past the seen table is new again", rs[-1].cls, "feed")


def test_replay(fn_exe):
    """A capture built by hand: the prediction must count what the rules say."""
    oc = devlib.oracle_client
    node = bytes([0x01]) * 32
    pkts = [oc.packet(1, 2, bytes([0x55, 0x66, i]) + bytes(10)) for i in range(3)]
    pkts.append(oc.packet(1, 5, oc.group_payload(oc.PUBLIC_PSK, oc.group_text("Bob", "hi"))))
    lines = []
    for i, w in enumerate(pkts):
        lines.append("0 RAW: %s" % w.hex().upper())
        lines.append("0: RX, len=%d (type=%d, route=F, payload_len=%d) SNR=0 RSSI=-80 score=1000 time=50 "
                     "hash=%016X" % (len(w), (w[0] >> 2) & 15, len(w) - 2, i))
    cap = {"node_pub": node.hex(), "packets": lines, "history": [],
           "setup": ["filter add type=msg action=forward", "filter add sender=^Bob$ action=forward"],
           "device_hits": {"0": 3, "1": 1}}
    out = []
    ok, exact = shadow.compare(cap, fn_exe, out=out.append)
    expect("replay through filter_native", (ok, exact), (True, True))
    cap["device_hits"] = {"0": 2, "1": 1}
    ok, exact = shadow.compare(cap, fn_exe, out=out.append)
    expect("a wrong device count is reported", ok, False)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--filter-native")
    args = ap.parse_args()
    test_console()
    test_prefix()
    test_shadow_parse()
    fn = devlib.find_filter_native(args.filter_native)
    if fn:
        test_replay(fn)
    else:
        print("SKIP replay: filter_native not found")
    print("%s: %d failures" % ("FAIL" if FAILS else "PASS", len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
