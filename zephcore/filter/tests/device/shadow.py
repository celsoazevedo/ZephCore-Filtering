#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""EXPERIMENTAL. Live-traffic cross-check of the packet filter: the repeater's own rule hit counters
against a prediction from its packet log.

    shadow.py --port /dev/ttyACM0 --minutes 30        live, on a repeater built with packet logging
    shadow.py --replay capture.json                   predict again from a saved capture
    shadow.py --native EXE --selftest                 native build (lora_inject + packet logging):
                                                      inject a traffic mix, then compare

The repeater must run a build with boards/common/packet_logging.conf (RAW/RX/TX lines on the console).
The tool switches the filter on (rules count only while it is on), installs counting rules
(action=forward: they never drop anything), zeroes the counters, records the console's packet log for
the chosen time, reads `jfilter stats`, and puts the filter back in a fresh node's state (off). It then
feeds the recorded receptions, in order, to filter_native (ZephCore's filter on ZephCore's mesh core,
tests/differential), switched on and holding the same rules and channels and the repeater's public key,
and compares the predicted hits per rule with the repeater's.

What a console log cannot tell, and how each case is handled (see README.md):
  - duplicates: the repeater drops a flood packet whose hash is in its 160-entry seen table before the
    filter sees it. Modelled from the logged hashes; a duplicate whose first sighting is too far back
    to be sure, or a packet first heard before the recording began, cannot be decided.
  - packets for this repeater: a TXT_MSG/REQ/RESPONSE/PATH whose destination hash is this node's, or an
    ANON_REQ to it, may decrypt with a key only the repeater holds; then it is consumed, not forwarded.
    Unpredictable.
  - advert signatures: a forged advert never reaches the filter. Checked here when PyNaCl is present;
    otherwise adverts are assumed genuine.
  - the repeater's own transmissions heard back (other than adverts): their hashes are not in the log.
Unpredictable receptions are fed to a second prediction; each rule's count must lie between the two.
Rules with region= or throttle= cannot be predicted from a log and are refused.
"""

import argparse
import json
import re
import sys
import time

import devlib
from devlib import CheckError, FilterNative, SAVE_DELAY_S, filter_snapshot, fresh_diff, reset_fresh

SEEN_TABLE = 160              # SimpleMeshTables.h MAX_PACKET_HASHES
SEEN_MARGIN = 20              # marks of unknown hash (own transmissions) the model may have missed

DEFAULT_RULES = [
    "jfilter add chan=Public type=txt action=forward",
    "jfilter add route=direct action=forward",
    "jfilter add type=advert hops=[2,*] action=forward",
    "jfilter add type=advert action=forward",
    "jfilter add type=txt action=forward",
    "jfilter add type=msg,req,response,anonreq action=forward",
    "jfilter add type=path,ack prob=50 action=forward",
    "jfilter add hops=[3,*] action=forward",
    "jfilter add len=[*,40] snr=[*,-5] action=forward",
    "jfilter add action=forward",
]

RAW_RE = re.compile(r"^(?P<dt>.*?) RAW: (?P<hex>[0-9A-Fa-f]*)$")
RX_RE = re.compile(r"^(?P<dt>.*?): RX, len=(?P<len>\d+) \(type=(?P<type>\d+), route=(?P<route>[FD]), "
                   r"payload_len=(?P<plen>\d+)\) SNR=(?P<snr>-?\d+) RSSI=(?P<rssi>-?\d+) score=(?P<score>-?\d+) "
                   r"time=(?P<air>\d+) hash=(?P<hash>[0-9A-Fa-f]+)"
                   r"(?: \[(?P<src>[0-9A-F]{2}) -> (?P<dst>[0-9A-F]{2})\])?$")
TX_RE = re.compile(r"^(?P<dt>.*?): TX, len=(?P<len>\d+) \(type=(?P<type>\d+), route=(?P<route>[FD]), "
                   r"payload_len=(?P<plen>\d+)\)(?: \[(?P<src>[0-9A-F]{2}) -> (?P<dst>[0-9A-F]{2})\])?$")


class Reception:
    def __init__(self, raw):
        self.raw = raw            # bytes as received
        self.rx = None            # the RX line's fields, None when the packet did not parse
        self.cls = None           # classification
        self.why = ""


def parse_lines(lines):
    """Packet-log lines -> (receptions in order, transmit count, unparsed lines)."""
    recs = []
    tx = 0
    bad = []
    after_raw = False             # Dispatcher::checkRecv prints RX right after its RAW line
    for line in lines:
        m = RAW_RE.match(line)
        if m:
            recs.append(Reception(bytes.fromhex(m.group("hex"))))
            after_raw = True
            continue
        m = RX_RE.match(line)
        if m and after_raw and int(m.group("len")) == len(recs[-1].raw):
            recs[-1].rx = m.groupdict()
        elif TX_RE.match(line):
            tx += 1
        else:
            bad.append(line)
        after_raw = False
    return recs, tx, bad


def wire_parts(b):
    """(route, type, path_count, path_hash_size, path, payload) of wire bytes, or None."""
    if len(b) < 2:
        return None
    hdr = b[0]
    route, ptype = hdr & 3, (hdr >> 2) & 15
    i = 5 if route in (0, 3) else 1
    if i >= len(b):
        return None
    pl = b[i]
    hs = (pl >> 6) + 1
    n = pl & 63
    path = b[i + 1:i + 1 + n * hs]
    return route, ptype, n, hs, path, b[i + 1 + n * hs:]


def advert_genuine(payload):
    try:
        import nacl.signing
        import nacl.exceptions
    except ImportError:
        return None
    if len(payload) < 100:
        return None
    pub, ts, sig, app = payload[:32], payload[32:36], payload[36:100], payload[100:]
    try:
        nacl.signing.VerifyKey(pub).verify(pub + ts + app[:32], sig)   # MAX_ADVERT_DATA_SIZE = 32
        return True
    except (nacl.exceptions.BadSignatureError, ValueError, Exception):
        return False


def classify(recs, node_pub):
    """Decide, per reception, whether the filter's packet check runs on the repeater: "feed" (the
    mesh-core model in filter_native decides), "skip" (it certainly does not run) or "unknown"."""
    node_hash = node_pub[0]
    seen = []                 # marked hashes, oldest first
    for r in recs:
        if r.rx is None:
            r.cls, r.why = "skip", "did not parse"
            continue
        p = wire_parts(r.raw)
        if p is None or int(r.rx["len"]) != len(r.raw) or int(r.rx["type"]) != p[1]:
            r.cls, r.why = "unknown", "RX line does not match its RAW bytes"
            continue
        route, ptype, n, hs, path, payload = p
        h = r.rx["hash"].upper()
        direct = route in (2, 3)
        if h in seen:
            age = len(seen) - seen.index(h)
            if direct:
                r.cls, r.why = "feed", "direct: checked before the seen table"
            elif age > SEEN_TABLE - SEEN_MARGIN:
                r.cls, r.why = "unknown", "duplicate of a sighting %d marks back" % age
            else:
                r.cls, r.why = "skip", "duplicate (seen table)"
            continue
        if ptype in (0, 1, 2, 8) and len(payload) >= 1 and payload[0] == node_hash:
            r.cls, r.why = "unknown", "addressed to this repeater; may decrypt with a contact's key"
        elif ptype == 7 and len(payload) >= 1 and payload[0] == node_hash:
            r.cls, r.why = "unknown", "anonymous request to this repeater"
        elif ptype == 4 and not direct and len(payload) >= 100 and payload[:32] != node_pub:
            g = advert_genuine(payload)
            if g is False:
                r.cls, r.why = "skip", "forged advert signature"
            else:
                r.cls, r.why = "feed", "advert" + ("" if g else " (signature not checked)")
        else:
            r.cls, r.why = "feed", ""
        if not direct:
            seen.append(h)
        elif r.cls == "feed":
            seen.append(h)   # a forwarded direct packet is marked; close enough for the duplicate model
        if len(seen) > SEEN_TABLE:
            seen.pop(0)
    return recs


def rule_args(line):
    """The text after the command word of a setup line; captures before 1.19.1-zephcore-f1 used `filter`."""
    for w in (devlib.WORD + " ", devlib.REF_WORD + " "):
        if line.startswith(w):
            return line[len(w):]
    return None


def is_add(line):
    return (rule_args(line) or "").startswith("add ")


def predict(fn_exe, node_pub, setup, recs, include_unknown):
    """Feed the receptions to filter_native; returns the per-rule hits it ends with."""
    fn = FilterNative(fn_exe)
    fn.raw("self " + node_pub.hex())
    fn.cli(b"on")                         # record() counted with the filter on
    for c in setup:
        fn.cli(rule_args(c).encode())
    fn.cli(b"stats reset")
    for r in recs:
        if r.cls == "feed" or (include_unknown and r.cls == "unknown"):
            direct = (r.raw[0] & 3) in (2, 3)
            resp = fn.raw("rx hex=%s snr=%d region=%s air=%s stock=1" % (
                r.raw.hex(), 4 * int(r.rx["snr"]), "none" if direct else "*", r.rx["air"]))
            r.model = resp
    stats = fn.cli(b"stats").decode()
    fn.close()
    return parse_hits(stats)


def parse_hits(stats):
    m = re.search(r"hits:((?: \d+:\d+)*)$", stats or "")
    if not m:
        raise CheckError("cannot read hits from %r" % stats)
    return {int(a): int(b) for a, b in (x.split(":") for x in m.group(1).split())}


def check_rules(rules):
    for r in rules:
        if "region=" in r or "throttle=" in r:
            raise CheckError("not predictable from a console log: %r" % r)
        if "action=forward" not in r:
            raise CheckError("shadow rules must count only (action=forward): %r" % r)


def compare(capture, fn_exe, out=print):
    node_pub = bytes.fromhex(capture["node_pub"])
    before, _, _ = parse_lines(capture.get("history", []))
    recs, ntx, bad = parse_lines(capture["packets"])
    classify(before + recs, node_pub)     # receptions before the window fill the seen table too
    lo = predict(fn_exe, node_pub, capture["setup"], recs, False)
    hi = predict(fn_exe, node_pub, capture["setup"], recs, True)
    dev = {int(k): v for k, v in capture["device_hits"].items()}
    counts = {}
    for r in recs:
        counts.setdefault((r.cls, r.why), 0)
        counts[(r.cls, r.why)] += 1
    out("receptions %d (transmits %d, unrecognised lines %d)" % (len(recs), ntx, len(bad)))
    for (cls, why), n in sorted(counts.items()):
        out("  %-7s %5d  %s" % (cls, n, why))
    out("rule  device  predicted  with-unknown  verdict      rule")
    ok_all = True
    exact = True
    rules = [c for c in capture["setup"] if is_add(c)]
    for i, rule in enumerate(rules):
        d, a, b = dev.get(i, 0), lo.get(i, 0), hi.get(i, 0)
        ok = a <= d <= b
        ok_all &= ok
        exact &= d == a == b
        out("%4d  %6d  %9d  %12d  %-11s  %s" % (i, d, a, b, "ok" if ok else "MISMATCH",
                                                 rule_args(rule)[len("add "):]))
    for line in bad[:10]:
        out("unrecognised: %r" % line)
    return ok_all, exact


# ---------------------------------------------------------------- live and native

def record(con, setup, seconds, settle, progress=print, during=None):
    """Switch the filter on, install the rules, zero the counters, record, read the hits. Returns the
    capture."""
    r = con.cmd("jfilter on").s
    if r != "OK - filter on":
        raise CheckError("jfilter on answered %r" % r)
    for c in setup:
        r = con.cmd(c).s or ""
        if not r.startswith("OK"):
            raise CheckError("%r answered %r" % (c, r))
    con.cmd("jfilter ratelimit advert 0")
    t_end = time.monotonic() + settle
    while time.monotonic() < t_end:
        con.pump(0.2)
    start = con.cmd("jfilter stats reset")
    if start.s != "OK - filter stats reset":
        raise CheckError("stats reset answered %r" % start.s)
    if during:
        during()
    t_end = time.monotonic() + seconds
    last = 0
    while time.monotonic() < t_end:
        con.pump(0.5)
        if time.monotonic() - last > 30:
            last = time.monotonic()
            progress("recording: %d packet lines, %d s left" % (len(con.packets), t_end - time.monotonic()))
    stats = con.cmd("jfilter stats")
    lines = [t for off, _, t in con.packets if start.off_reply <= off <= stats.off_echo]
    history = [t for off, _, t in con.packets if off < start.off_reply]
    return {"setup": setup, "device_hits": parse_hits(stats.s), "device_stats": stats.s,
            "packets": lines, "history": history[-800:]}


def selftest_traffic(t, node_pub):
    """A mix for the native build: floods, directs (to and past this node, and repeated), duplicates,
    group texts on a stored and an unknown channel, packets addressed to this node, adverts genuine and
    forged, short packets."""
    import random
    import struct
    oc = devlib.oracle_client
    rng = random.Random(11)
    psk = oc.PUBLIC_PSK
    me = node_pub[0]
    pkts = []
    for i in range(60):
        kind = i % 12
        payload = bytes(rng.randrange(256) for _ in range(rng.randrange(6, 60)))
        if kind == 0:
            pkts.append(oc.packet(1, 2, bytes([(me + 1) & 255]) + payload))
        elif kind == 1:
            pkts.append(oc.packet(1, 5, oc.group_payload(psk, oc.group_text("Al%d" % i, "hello %d" % i))))
        elif kind == 2:
            pkts.append(oc.packet(2, 2, payload, path=bytes([me, 0x42])))          # this node is next hop
        elif kind == 3:
            pkts.append(pkts[-1])                                                 # the same direct again
        elif kind == 4:
            pkts.append(oc.packet(2, 2, payload, path=bytes([(me + 3) & 255])))    # not for this node
        elif kind == 5:
            pkts.append(oc.packet(1, 8, payload, path=bytes(rng.randrange(256) for _ in range(4))))
        elif kind == 6:
            pkts.append(oc.packet(1, 3, payload[:4]))
        elif kind == 7:
            pkts.append(pkts[-2])                                                 # a flood duplicate
        elif kind == 8:
            pkts.append(oc.packet(1, 0, bytes([me]) + payload[:30]))              # addressed to this node
        elif kind == 9:
            pkts.append(oc.packet(1, 6, oc.group_payload(bytes(range(16)), payload)))
        elif kind == 10:
            pkts.append(oc.packet(0, 2, bytes([(me + 5) & 255]) + payload, codes=(0, 0)))  # transport, code 0
        else:
            pkts.append(oc.packet(1, 2, payload[:3]))                             # too short
    try:
        import nacl.signing
        key = nacl.signing.SigningKey(bytes([9]) * 32)
        pub = bytes(key.verify_key)
        for ts in (1800000000, 1800000300):
            app = bytes([0x81]) + b"shadow"
            sig = key.sign(pub + struct.pack("<I", ts) + app).signature
            pkts.append(oc.packet(1, 4, pub + struct.pack("<I", ts) + sig + app, path=b"\x10\x20"))
        forged = bytearray(pkts[-1])
        forged[-1] ^= 1
        pkts.append(bytes(forged))
    except ImportError:
        pass
    for i, w in enumerate(pkts):
        t.inject_armed(w, snr=(i % 15) - 10)
        time.sleep(0.1)
    time.sleep(3)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--port", help="serial port of a repeater built with packet logging")
    src.add_argument("--replay", help="a capture written by an earlier run")
    src.add_argument("--native", help="native build with lora_inject and packet logging (with --selftest)")
    ap.add_argument("--baud", type=int, default=115200)
    ap.add_argument("--minutes", type=float, default=30.0, help="recording time")
    ap.add_argument("--settle", type=float, default=30.0,
                    help="seconds of packet log before counting starts (feeds the duplicate model)")
    ap.add_argument("--rules", help="file of `jfilter add ... action=forward` lines (default: a built-in set)")
    ap.add_argument("--filter-native", help="filter_native executable (tests/differential/build.py)")
    ap.add_argument("--capture", default=None, help="write the capture here (default shadow-<time>.json)")
    ap.add_argument("--log", default=None, help="console log (default shadow-<time>.log)")
    ap.add_argument("--discard-filter-config", action="store_true",
                    help="run although the filter is not fresh; its rules and channels are lost")
    ap.add_argument("--selftest", action="store_true", help="native only: inject a traffic mix")
    ap.add_argument("--workdir", default="shadow-work")
    args = ap.parse_args()
    print("shadow.py is experimental: it has been validated only against the native build, not a board.",
          file=sys.stderr)
    def fn_for(caps):
        exe = devlib.find_filter_native(args.filter_native, caps)
        if not exe:
            raise CheckError("no filter_native built at %d/%d/%d: zephcore/filter/tests/differential/build.py "
                             "--capacity R,C,O" % tuple(caps))
        return exe

    stamp = time.strftime("%Y%m%d-%H%M%S")
    if args.replay:
        with open(args.replay) as f:
            capture = json.load(f)
        ok, exact = compare(capture, fn_for(tuple(capture.get("capacity", (32, 32, 512)))))
        print("%s (%s)" % ("CONSISTENT" if ok else "INCONSISTENT", "exact" if exact else "within bounds"))
        return 0 if ok else 1

    setup = DEFAULT_RULES
    if args.rules:
        with open(args.rules) as f:
            setup = [l.strip() for l in f if l.strip() and not l.startswith("#")]
    check_rules([c for c in setup if is_add(c)])
    log = devlib.RunLog(args.log or "shadow-%s.log" % stamp)
    if args.native:
        target = devlib.NativeTarget(args.native, args.workdir, log, None, inject=True)
        con = target.boot(erase_flash=True)
    else:
        target = devlib.SerialTarget(args.port, args.baud, log)
        con = target.connect()
    capture = None
    changed = False         # nothing is sent that changes the board before the freshness gate has passed
    try:
        probe = con.cmd("jfilter").s or ""
        st = devlib.parse_status(probe)
        if st is None:
            raise CheckError("`jfilter` answered %r: no filter in this firmware" % probe)
        caps = (st["max_rules"], st["max_chans"], st["max_cache"])
        snap = filter_snapshot(con)
        if fresh_diff(snap) and not args.discard_filter_config:
            raise CheckError("the filter is not in a fresh node's state: %s. Nothing was changed. Re-run with "
                             "--discard-filter-config to reset it (rules and channels are lost; private keys "
                             "cannot be read back); it is left fresh, off, at the end" % "; ".join(fresh_diff(snap)))
        fn_exe = fn_for(caps)
        rules = [c for c in setup if is_add(c)]
        if len(rules) > caps[0]:            # a small-RAM build: keep the first ones and the catch-all
            setup = rules[:caps[0] - 1] + rules[-1:]
            print("note: the repeater holds %d rules; using %r" % (caps[0], setup), file=sys.stderr)
        key = con.cmd("get public.key").s or ""
        try:
            node_pub = bytes.fromhex(key[2:]) if key.startswith("> ") else b""
        except ValueError:
            node_pub = b""
        if len(node_pub) != 32:
            raise CheckError("`get public.key` answered %r, not a 32-byte key in hex" % key)
        changed = True
        reset_fresh(con)
        if not args.native:
            time.sleep(1)
            con.drain()
            if not con.packets:
                print("note: no packet-log lines seen yet; is this a packet_logging.conf build?", file=sys.stderr)
        seconds = 1 if args.selftest else args.minutes * 60
        during = (lambda: selftest_traffic(target, node_pub)) if args.selftest else None
        capture = record(con, setup, seconds, 0 if args.selftest else args.settle, during=during)
        capture["node_pub"] = node_pub.hex()
        capture["capacity"] = list(caps)
        capture["firmware"] = con.cmd("ver").s
    finally:
        if changed:
            try:
                reset_fresh(con)
                time.sleep(SAVE_DELAY_S + 0.6)   # the restored state is what the file holds
            except (Exception, KeyboardInterrupt) as e:
                print("WARNING: could not restore the fresh filter state (%s: %s); restore it by hand: "
                      "`jfilter clear`, `jfilter chan del <name>` for each channel, `jfilter chan add Public %s`, "
                      "`jfilter ratelimit advert 0`, `jfilter off`" % (type(e).__name__, e, devlib.PUBLIC_PSK_HEX),
                      file=sys.stderr)
        target.stop()
        log.close()
    path = args.capture or "shadow-%s.json" % stamp
    with open(path, "w") as f:
        json.dump(capture, f, indent=1)
    ok, exact = compare(capture, fn_exe)
    print("%s (%s); capture: %s" % ("CONSISTENT" if ok else "INCONSISTENT", "exact" if exact else "within bounds",
                                    path))
    return 0 if ok else 1


if __name__ == "__main__":
    try:
        sys.exit(main())
    except CheckError as e:
        print("shadow.py: %s" % e, file=sys.stderr)
        sys.exit(2)
    except KeyboardInterrupt:
        print("shadow.py: interrupted", file=sys.stderr)
        sys.exit(130)
