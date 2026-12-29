#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""End-to-end checks of the packet filter across a simulated mesh of real repeater firmwares.

    meshsim.py --builds /work/build/meshsim [--seed 1] [--only s1,s2] [--out DIR]

Topology (links switched per scenario):

    X ----- R4 ------+                 X:  virtual node (Python), sends injected packets
            |  \\     |                 CA: companion "Alice" (real firmware, TCP protocol)
    CA --- R1 - R2 - R3 --- CB          CB: companion "Bob"   (real firmware, TCP protocol)
            \\________/                 R1..R4: repeaters with the filter (real firmware)
             via R4 (bypass)

The line CA-R1-R2-R3-CB is always up. R4 is linked to R1 and R3 only in the bypass scenarios, and to
R2 (with X behind it) only in the path= and rssi= scenarios. X is in R2's own range, far away, only in the
rssi= and spam scenarios. Every expected result comes from docs/FILTER.md.
"""

import argparse
import json
import pathlib
import re
import signal
import sys
import time
import traceback

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

from air import Air, payload_of, path_of, ptype_of, route_of  # noqa: E402
from nodes import Companion, NodeError, Repeater, devlib  # noqa: E402

oc = devlib.oracle_client
PUBLIC_PSK = bytes.fromhex(devlib.PUBLIC_PSK_HEX)
CHANNELS = [("Public", PUBLIC_PSK), ("#alpha", oc.hashtag_secret("#alpha")),
            ("#beta", oc.hashtag_secret("#beta")), ("#gamma", oc.hashtag_secret("#gamma"))]
PUB, ALPHA, BETA, GAMMA = 0, 1, 2, 3

T_ADVERT, T_TXT_MSG, T_GRP_TXT, T_REQ, T_RESPONSE, T_PATH, T_ACK, T_ANON = 4, 2, 5, 0, 1, 8, 3, 7

LINE = [("CA", "R1"), ("R1", "R2"), ("R2", "R3"), ("R3", "CB")]
BYPASS = [("R1", "R4"), ("R4", "R3")]
SIDE = [("X", "R4"), ("R4", "R2")]
FAR = [("X", "R2")]


class Results:
    def __init__(self, path):
        self.path = path
        self.rows = []
        self.scenario = None
        self.failed = 0

    def begin(self, sid, title):
        self.scenario = sid
        print("\n######## %s: %s" % (sid, title), flush=True)

    def check(self, what, ok, detail=""):
        self.rows.append({"scenario": self.scenario, "check": what, "ok": bool(ok), "detail": detail})
        if not ok:
            self.failed += 1
        print("  %s %s%s" % ("PASS" if ok else "FAIL", what, (" -- " + detail) if detail and not ok else ""),
              flush=True)
        return ok

    def note(self, text):
        self.rows.append({"scenario": self.scenario, "note": text})
        print("  note: %s" % text, flush=True)

    def save(self):
        with open(self.path, "w") as f:
            json.dump(self.rows, f, indent=1)


class Mesh:
    def __init__(self, builds, out, seed):
        self.out = pathlib.Path(out)
        self.out.mkdir(parents=True, exist_ok=True)
        self.seed = seed
        self.log = devlib.RunLog(str(self.out / "consoles.log"))
        self.air = Air(seed, log_path=str(self.out / "air.jsonl"))
        b = pathlib.Path(builds)
        exe = "zephyr/zephcore_native_linux.exe"
        self.reps = {n: Repeater(n, b / "rep" / exe, self.out / n, seed * 100 + i + 1, self.log)
                     for i, n in enumerate(["R1", "R2", "R3", "R4"])}
        self.ca = Companion("CA", b / "comp-a" / exe, self.out / "CA", seed * 100 + 11, self.log, 5000, "Alice")
        self.cb = Companion("CB", b / "comp-b" / exe, self.out / "CB", seed * 100 + 12, self.log, 5001, "Bob")
        self.nodes = dict(self.reps, CA=self.ca, CB=self.cb)
        self.msg_ts = 1790000000 + seed * 100000

    # -- setup

    def boot(self):
        for n in self.nodes.values():
            n.fresh()
            self.air.add_firmware(n.name, n.rx_path, n.tx_path)
        self.air.add_virtual("X")
        for a, b in LINE:
            self.air.link(a, b, snr=8, rssi=-85)
        for a, b in BYPASS + SIDE:
            self.air.link(a, b, snr=6, rssi=-90, up=False)
        for a, b in FAR:
            self.air.link(a, b, snr=-4, rssi=-115, up=False)
        self.air.start()
        seen = {}
        for n in self.reps.values():
            for _ in range(20):
                n.start()
                if n.hash not in seen:
                    break
                # a 1-byte ID shared with another repeater would blur path= and loop checks: next seed
                n.stop()
                n.seed += 1000
                n.fresh()
                self.air.add_firmware(n.name, n.rx_path, n.tx_path)
            seen[n.hash] = n.name
            n.cmd("time %d" % int(time.time()))
        radio = self.reps["R1"].cmd("get radio") or ""
        m = re.match(r"> ([\d.]+),([\d.]+),(\d+),(\d+)", radio)
        if m:
            self.air.bw_khz, self.air.sf, self.air.cr = float(m.group(2)), int(m.group(3)), int(m.group(4))
        for c in (self.ca, self.cb):
            c.start()
            for i, (name, psk) in enumerate(CHANNELS):
                c.set_channel(i, name, psk)
        self.ca.add_contact(self.cb.pub, "Bob", 1)
        self.cb.add_contact(self.ca.pub, "Alice", 1)
        for r in ("R2", "R3"):
            self.ca.add_contact(self.reps[r].pub, r, 2)
        self.air.settle(quiet=3.0, limit=60, min_wait=14)     # boot adverts
        return radio

    def ids(self):
        return {n: r.hash for n, r in self.reps.items()}

    def shutdown(self):
        for n in self.nodes.values():
            try:
                n.stop()
            except Exception:
                pass
        self.air.stop()
        self.log.close()

    def line_only(self):
        for a, b in BYPASS + SIDE + FAR:
            self.air.set_up(a, b, False)

    def reset_filters(self):
        for r in self.reps.values():
            devlib.reset_fresh(r.console)

    # -- traffic

    def originate(self, node, fn, ptype, timeout=8.0):
        """Run fn() and return the payload of the first packet of `ptype` that `node` then transmits."""
        m = self.air.mark()
        fn()
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            for t in self.air.txs_since(m, sender=node):
                if ptype_of(t.wire) == ptype:
                    return payload_of(t.wire)
            time.sleep(0.02)
        raise NodeError("%s transmitted no packet of type %d" % (node, ptype))

    def chan(self, comp, idx, text):
        """A channel message with a timestamp from a fixed sequence, so its bytes, the air's loss decisions on
        it and any prob= roll repeat from run to run."""
        self.msg_ts += 1
        ts = self.msg_ts
        return self.originate(comp.name, lambda: comp.send_channel(idx, text, ts), T_GRP_TXT)

    def comp_advert(self, comp):
        return self.originate(comp.name, comp.advert, T_ADVERT)

    def rep_advert(self, rname):
        r = self.reps[rname]
        return self.originate(rname, lambda: r.cmd("advert"), T_ADVERT)

    def dm(self, text):
        """CA -> CB direct message; (payload, route of CA's transmit)."""
        m = self.air.mark()
        self.ca.send_dm(self.cb.pub, text)
        end = time.monotonic() + 8
        while time.monotonic() < end:
            for t in self.air.txs_since(m, sender="CA"):
                if ptype_of(t.wire) == T_TXT_MSG:
                    return payload_of(t.wire), route_of(t.wire)
            time.sleep(0.02)
        raise NodeError("CA sent no TXT_MSG")

    def x_flood(self, rng_byte):
        """X sends a flood TXT_MSG (opaque payload, addressed to nobody here): every repeater relays it."""
        payload = bytes([0xEE, 0xDD, rng_byte]) + bytes((rng_byte * 7 + i) & 0xFF for i in range(17))
        wire = oc.packet(1, T_TXT_MSG, payload, hash_size=2)
        self.air.transmit("X", wire)
        return payload

    def x_public(self, name, text):
        """X sends a message on Public under any name, and is silent until its airtime is over."""
        self.msg_ts += 1
        payload = oc.group_payload(PUBLIC_PSK, oc.group_text(name, text, ts=self.msg_ts))
        self.air.transmit("X", oc.packet(1, T_GRP_TXT, payload, hash_size=2))
        t = self.air.txs_since(0, sender="X")[-1]
        time.sleep(t.t1 - t.t0 + 0.05)
        return payload

    def settle(self, quiet=2.5):
        self.air.settle(quiet=quiet, limit=45)

    def at(self, payload, node, since):
        return bool(self.air.delivered(payload, node, since))

    def sent(self, payload, node, since):
        return bool(self.air.transmitted(payload, node, since))

    def hits(self, rname, idx):
        s = self.reps[rname].cmd("filter get %d" % idx) or ""
        m = re.search(r" hits=(\d+)", s)
        return (int(m.group(1)) if m else None), s

    def status(self, rname):
        return devlib.parse_status(self.reps[rname].cmd("filter"))

    def judged(self, rname, since_t, pred):
        """How many receptions since air time since_t the filter of `rname` was asked about that match pred:
        the first hearing of each flood (not one `rname` itself sent before), and every hearing of a direct
        packet whose next hop is `rname`."""
        own = {}
        for t in self.air.txs_since(0, sender=rname):
            own.setdefault((ptype_of(t.wire), payload_of(t.wire)), t.t0)
        seen, n = set(), 0
        for t, w, st in self.air.ports[rname].fw_rx:
            if t < since_t or st != "ok":
                continue
            if route_of(w) == "direct":
                n += 1 if self.first_relay(w, rname) and pred(w) else 0
                continue
            k = (ptype_of(w), payload_of(w))
            if k in seen:
                continue
            seen.add(k)
            if k in own and own[k] < t:
                continue
            n += 1 if pred(w) else 0
        return n

    def is_id(self, entry, rname):
        """A path entry (hex, 1 to 4 bytes) is this repeater's ID."""
        return bool(entry) and self.reps[rname].pub[:len(entry) // 2].hex() == entry

    def first_relay(self, wire, rname):
        p = path_of(wire)
        return bool(p) and self.is_id(p[0], rname)

    def via(self, wire, rname):
        return any(self.is_id(e, rname) for e in path_of(wire))


# ---------------------------------------------------------------- scenarios

def expect_flow(res, m, label, payload, since, reach=True, beyond=("R3", "CB"), blocker="R2"):
    """reach: the packet arrives at CB. Otherwise: the blocker never sends it and nothing beyond it hears it."""
    if reach:
        return res.check("%s reaches CB" % label, m.at(payload, "CB", since),
                         "not delivered to CB (R2 sent: %s)" % m.sent(payload, "R2", since))
    got = [n for n in beyond if m.at(payload, n, since)]
    return res.check("%s stopped at %s" % (label, blocker), not got and not m.sent(payload, blocker, since),
                     "%s transmitted it: %s; delivered beyond to: %s" % (blocker, m.sent(payload, blocker, since), got))


def expect_hits(res, m, rname, idx, want, label):
    got, line = m.hits(rname, idx)
    return res.check("%s: %s rule %d hits=%s" % (label, rname, idx, want), got == want, "filter get %d: %r" % (idx, line))


def s0_baseline(m, res):
    res.begin("s0", "no rules, filter off: everything flows")
    m.line_only()
    m.reset_filters()
    since, t0 = m.air.mark(), m.air.now()
    items = [("CA advert", m.comp_advert(m.ca))]
    m.settle()
    for idx, name in ((PUB, "Public"), (ALPHA, "#alpha"), (BETA, "#beta"), (GAMMA, "#gamma")):
        items.append(("%s message" % name, m.chan(m.ca, idx, "s0 %s" % name)))
        m.settle()
    items.append(("R1 advert", m.rep_advert("R1")))
    m.settle()
    p, route = m.dm("s0 dm 1")
    items.append(("first DM (%s)" % route, p))
    m.settle(4.0)
    p2, route2 = m.dm("s0 dm 2")
    items.append(("second DM (%s)" % route2, p2))
    m.settle(4.0)
    for label, p in items:
        expect_flow(res, m, label, p, since)
    res.check("second DM goes direct (path learned from CB's returned path)", route2 == "direct", route2)
    texts = m.cb.channel_texts()
    for idx, name in ((PUB, "Public"), (ALPHA, "#alpha"), (BETA, "#beta"), (GAMMA, "#gamma")):
        res.check("CB's app shows the %s message" % name, (idx, "Alice: s0 %s" % name) in texts, repr(texts[-6:]))
    dms = [t for k, _, _, t in m.cb.inbox if k == "dm"]
    res.check("CB's app shows both DMs", "s0 dm 1" in dms and "s0 dm 2" in dms, repr(dms))
    rev = m.chan(m.cb, BETA, "s0 back")
    m.settle()
    res.check("CB -> CA message reaches CA", m.at(rev, "CA", since), "")
    for r in m.reps:
        st = m.status(r)
        res.check("%s: filter off, no rules, nothing counted" % r,
                  st and not st["on"] and st["rules"] == 0 and st["limiter"] == 0, repr(st))
    del t0


def s1_packet_rules(m, res):
    res.begin("s1", "type=, route=, hops= drop rules on R2 stop that traffic beyond it; the rest flows")
    m.line_only()
    m.reset_filters()
    r2 = m.reps["R2"]
    res.check("filter on", r2.cmd("filter on") == "OK - filter on")

    # type=advert
    r2.cmd("filter add type=advert")
    since, t0 = m.air.mark(), m.air.now()
    adv = m.comp_advert(m.ca)
    m.settle()
    msg = m.chan(m.ca, PUB, "s1 type")
    m.settle()
    expect_flow(res, m, "type=advert: CA advert", adv, since, reach=False)
    res.check("type=advert: R1 still relays the advert (its filter is off)", m.sent(adv, "R1", since))
    expect_flow(res, m, "type=advert: Public message", msg, since)
    want = m.judged("R2", t0, lambda w: ptype_of(w) == T_ADVERT)
    expect_hits(res, m, "R2", 0, want, "type=advert (adverts R2 heard)")

    # route=direct: CA's DM to CB goes direct once the path is known
    r2.cmd("filter clear")
    r2.cmd("filter add route=direct")
    plen, path = m.ca.contact_path(m.cb.pub)
    res.check("CA holds a direct path to CB", plen != 0xFF, "path len %d" % plen)
    since, t0 = m.air.mark(), m.air.now()
    dm, route = m.dm("s1 direct")
    m.settle(4.0)
    msg = m.chan(m.ca, PUB, "s1 route")
    m.settle()
    res.check("route=direct: the DM was sent direct", route == "direct", route)
    expect_flow(res, m, "route=direct: direct DM", dm, since, reach=False)
    expect_flow(res, m, "route=direct: flood Public message", msg, since)
    want = m.judged("R2", t0, lambda w: route_of(w) == "direct")
    expect_hits(res, m, "R2", 0, want, "route=direct (direct packets with R2 as next hop, each hearing)")

    # hops=[1,*]: a flood from CA reaches R2 with 1 hop (R1), R1's own advert with 0
    r2.cmd("filter clear")
    r2.cmd("filter add hops=[1,*]")
    since, t0 = m.air.mark(), m.air.now()
    msg = m.chan(m.ca, PUB, "s1 hops")
    m.settle()
    adv = m.rep_advert("R1")
    m.settle()
    expect_flow(res, m, "hops=[1,*]: CA message (1 hop at R2)", msg, since, reach=False)
    expect_flow(res, m, "hops=[1,*]: R1 advert (0 hops at R2)", adv, since)
    want = m.judged("R2", t0, lambda w: route_of(w) == "flood" and len(path_of(w)) >= 1)
    expect_hits(res, m, "R2", 0, want, "hops=[1,*] (floods R2 heard with 1+ hops)")
    for r in ("R1", "R3"):
        st = m.status(r)
        res.check("%s (no rules, off) counted nothing" % r, st and not st["on"] and st["limiter"] == 0, repr(st))


def s2_content(m, res):
    res.begin("s2", "content rules (chan=, sender=, text=) on R2 stop only those messages")
    m.line_only()
    m.reset_filters()
    r2 = m.reps["R2"]
    r2.cmd("filter on")
    res.check("rule 0 chan=#alpha", r2.cmd("filter add chan=#alpha") == "OK - rule 0 added")
    res.check("rule 1 chan=#beta text=^SPAM", r2.cmd("filter add chan=#beta text=^SPAM") == "OK - rule 1 added")
    res.check("rule 2 sender=^Carol$", r2.cmd("filter add sender=^Carol$") == "OK - rule 2 added")
    chans = r2.cmd("filter chan list") or ""
    res.check("R2 stores Public, #alpha, #beta and not #gamma",
              all(c in chans for c in ("Public", "#alpha", "#beta")) and "#gamma" not in chans, chans)
    since = m.air.mark()
    plan = [  # (sender name, channel, text, expected to reach CB, rule expected to drop it)
        ("Alice", ALPHA, "hello a1", False, 0),
        ("Alice", BETA, "hello b1", True, None),
        ("Alice", BETA, "SPAM b2", False, 1),
        ("Alice", GAMMA, "SPAM g1", True, None),     # #gamma is not stored on R2
        ("Alice", PUB, "hello p1", True, None),
        ("Carol", PUB, "hi p2", False, 2),
        ("Carol", GAMMA, "hi g2", True, None),
        ("Carol", BETA, "hi b3", False, 2),
        ("Carol", ALPHA, "hi a4", False, 0),        # first match wins: rule 0
    ]
    sent = []
    for who, idx, text, reach, rule in plan:
        if m.ca.node_name != who:
            m.ca.rename(who)
        sent.append((who, idx, text, reach, rule, m.chan(m.ca, idx, text)))
        m.settle()
    m.ca.rename("Alice")
    texts = m.cb.channel_texts()
    for who, idx, text, reach, rule, p in sent:
        label = "%s on %s %r" % (who, CHANNELS[idx][0], text)
        expect_flow(res, m, label, p, since, reach=reach)
        res.check("%s %s CB's app" % (label, "shows in" if reach else "absent from"),
                  ((idx, "%s: %s" % (who, text)) in texts) == reach, repr(texts[-8:]))
    for rule in range(3):
        expect_hits(res, m, "R2", rule, sum(1 for s in sent if s[4] == rule), "content")


def s3_forward(m, res):
    res.begin("s3", "action=forward counts but stops nothing; previewing a drop")
    m.line_only()
    m.reset_filters()
    r2 = m.reps["R2"]
    r2.cmd("filter on")
    r2.cmd("filter add chan=#alpha action=forward")
    r2.cmd("filter add type=advert action=forward")
    since = m.air.mark()
    items = [("#alpha 1", m.chan(m.ca, ALPHA, "s3 a1"))]
    m.settle()
    items.append(("#alpha 2", m.chan(m.ca, ALPHA, "s3 a2")))
    m.settle()
    items.append(("#beta", m.chan(m.ca, BETA, "s3 b1")))
    m.settle()
    items.append(("CA advert", m.comp_advert(m.ca)))
    m.settle()
    for label, p in items:
        expect_flow(res, m, "forward rules: " + label, p, since)
    expect_hits(res, m, "R2", 0, 2, "forward chan=#alpha")
    expect_hits(res, m, "R2", 1, 1, "forward type=advert")
    st = r2.cmd("filter stats") or ""
    res.check("forward rules bill no airtime (air:0s)", st.startswith("lim:0 abort:0 air:0s:"), st)

    # a forward rule right before the drop it shadows: counts what the drop would catch, relays it
    r2.cmd("filter clear")
    r2.cmd("filter add chan=#alpha action=forward")
    r2.cmd("filter add chan=#alpha")
    since = m.air.mark()
    p = m.chan(m.ca, ALPHA, "s3 preview")
    m.settle()
    expect_flow(res, m, "preview: #alpha relayed while the forward rule sits above the drop", p, since)
    expect_hits(res, m, "R2", 0, 1, "preview: forward rule")
    expect_hits(res, m, "R2", 1, 0, "preview: drop rule below it")
    r2.cmd("filter del 0")
    since = m.air.mark()
    p = m.chan(m.ca, ALPHA, "s3 enforced")
    m.settle()
    expect_flow(res, m, "preview removed: #alpha now dropped", p, since, reach=False)
    expect_hits(res, m, "R2", 0, 1, "enforced drop rule")


def s4_advert_limit(m, res):
    res.begin("s4", "advert limit: repeated adverts from one origin pass once per window")
    m.line_only()
    m.reset_filters()
    r2 = m.reps["R2"]
    r2.cmd("filter on")
    res.check("ratelimit 1 h", r2.cmd("filter ratelimit advert 1") == "OK - advert ratelimit 1h")
    r2.cmd("filter add type=advert action=forward")     # the guide: a forward rule does not exempt
    since = m.air.mark()
    ca = []
    for i in range(3):
        ca.append(m.comp_advert(m.ca))
        m.settle()
    r1 = []
    for i in range(2):
        r1.append(m.rep_advert("R1"))
        m.settle()
    expect_flow(res, m, "CA advert 1 (first in the window)", ca[0], since)
    expect_flow(res, m, "CA advert 2", ca[1], since, reach=False)
    expect_flow(res, m, "CA advert 3", ca[2], since, reach=False)
    expect_flow(res, m, "R1 advert 1", r1[0], since)
    expect_flow(res, m, "R1 advert 2", r1[1], since, reach=False)
    st = m.status("R2")
    res.check("R2 status: limiter 3, cache 2", st and st["limiter"] == 3 and st["cache"] == 2, repr(st))
    expect_hits(res, m, "R2", 0, 5, "forward type=advert counts every advert, the limit still applies")
    res.check("ratelimit clear", r2.cmd("filter ratelimit clear") == "OK - advert cache cleared")
    since = m.air.mark()
    p = m.comp_advert(m.ca)
    m.settle()
    expect_flow(res, m, "after clear: CA advert passes again", p, since)
    # the window counts adverts R2 relayed: one refused after the filter (repeat off) does not use it up
    res.check("ratelimit clear (2)", r2.cmd("filter ratelimit clear") == "OK - advert cache cleared")
    res.check("set repeat off", r2.cmd("set repeat off") == "OK - repeat is now OFF")
    since = m.air.mark()
    p = m.comp_advert(m.ca)
    m.settle()
    expect_flow(res, m, "repeat off: CA advert", p, since, reach=False)
    st = m.status("R2")
    res.check("repeat off: the refused advert left no window (cache 0)", st and st["cache"] == 0, repr(st))
    res.check("set repeat on", r2.cmd("set repeat on") == "OK - repeat is now ON")
    since = m.air.mark()
    p = m.comp_advert(m.ca)
    m.settle()
    p2 = m.comp_advert(m.ca)
    m.settle()
    expect_flow(res, m, "repeat on: CA's next advert passes", p, since)
    expect_flow(res, m, "repeat on: and the one after is limited", p2, since, reach=False)
    # `filter off` stops the window too, and `filter on` goes on with it
    hits, _ = m.hits("R2", 0)
    res.check("filter off", r2.cmd("filter off") == "OK - filter off")
    since = m.air.mark()
    p = m.comp_advert(m.ca)
    m.settle()
    expect_flow(res, m, "off: CA's next advert passes", p, since)
    expect_hits(res, m, "R2", 0, hits, "off: not counted")
    res.check("filter on", r2.cmd("filter on") == "OK - filter on")
    since = m.air.mark()
    p = m.comp_advert(m.ca)
    m.settle()
    expect_flow(res, m, "on again: CA's next advert is limited", p, since, reach=False)
    st3 = m.status("R3")
    res.check("R3 (no limit) relayed what R2 passed; its filter counted nothing", st3 and st3["limiter"] == 0,
              repr(st3))
    res.note("the window's expiry is not shown: the limiter runs on uptime and the smallest window is 1 h")


def s5_path(m, res):
    res.begin("s5", "path= rule isolates one upstream repeater (R4)")
    m.line_only()
    m.reset_filters()
    for a, b in SIDE:
        m.air.set_up(a, b, True)
    r2 = m.reps["R2"]
    r4 = m.reps["R4"].pub[:3].hex().upper()      # 3 bytes, compared over the packet's ID size (the guide)
    r2.cmd("filter on")
    res.check("rule route=flood path=^%s" % r4, r2.cmd("filter add route=flood path=^%s" % r4) == "OK - rule 0 added")
    since, t0 = m.air.mark(), m.air.now()
    xs, cas = [], []
    for i in range(3):
        xs.append(m.x_flood(i + 1))
        m.settle()
        cas.append(m.chan(m.ca, PUB, "s5 ca %d" % i))
        m.settle()
    for i, p in enumerate(xs):
        res.check("X flood %d relayed by R4" % i, m.sent(p, "R4", since))
        expect_flow(res, m, "X flood %d (first relay R4)" % i, p, since, reach=False)
    for i, p in enumerate(cas):
        expect_flow(res, m, "CA message %d (first relay R1)" % i, p, since)
    want = m.judged("R2", t0, lambda w: route_of(w) == "flood" and m.first_relay(w, "R4"))
    expect_hits(res, m, "R2", 0, want, "path=^R4 (floods R2 heard whose first relay is R4)")
    res.note("R4 also relays CA's messages back to R2 (path R1>R2>R4): R2 has seen them, so they are not "
             "judged again")
    for a, b in SIDE:
        m.air.set_up(a, b, False)


def s6_runtime(m, res):
    res.begin("s6", "filter off at runtime restores flow; on applies the rules again")
    m.line_only()
    m.reset_filters()
    r2 = m.reps["R2"]
    r2.cmd("filter add type=txt")
    since = m.air.mark()
    p = m.chan(m.ca, BETA, "s6 off-before")
    m.settle()
    expect_flow(res, m, "rule added while off: group text flows", p, since)
    expect_hits(res, m, "R2", 0, 0, "off: nothing counted")
    res.check("filter on", r2.cmd("filter on") == "OK - filter on")
    since = m.air.mark()
    p = m.chan(m.ca, BETA, "s6 on")
    m.settle()
    expect_flow(res, m, "on: group text stopped", p, since, reach=False)
    expect_hits(res, m, "R2", 0, 1, "on")
    res.check("filter off", r2.cmd("filter off") == "OK - filter off")
    since = m.air.mark()
    p = m.chan(m.ca, BETA, "s6 off")
    m.settle()
    expect_flow(res, m, "off again: group text flows", p, since)
    expect_hits(res, m, "R2", 0, 1, "off: count unchanged")
    r2.cmd("filter on")
    since = m.air.mark()
    p = m.chan(m.ca, BETA, "s6 on again")
    m.settle()
    expect_flow(res, m, "on again: stopped", p, since, reach=False)
    expect_hits(res, m, "R2", 0, 2, "on again")


def remote(m, pub, cmd):
    """A remote CLI command, typed once the air is quiet (as a person would, not mid-burst)."""
    m.settle(2.0)
    return m.ca.cli(pub, cmd)


def login(m, pub, timeout=15.0):
    m.settle(2.0)
    ok = m.ca.login(pub, "password", timeout=timeout)
    m.settle(2.0)
    return ok


def s7_remote(m, res):
    res.begin("s7", "remote admin over the mesh changes R2's rules; the guide's warning about relays between")
    m.line_only()
    m.reset_filters()
    r2, r3 = m.reps["R2"], m.reps["R3"]
    ok = login(m, r2.pub)
    res.check("CA logs in to R2 (2 hops) as admin", ok is True, "login result %r" % ok)
    if ok is not True:
        return
    for cmd, want in (("filter on", "OK - filter on"), ("filter add chan=#alpha", "OK - rule 0 added")):
        got = remote(m, r2.pub, cmd)
        res.check("remote %r -> %r" % (cmd, want), got == want, "got %r" % got)
    res.check("R2's console shows the remote rule", r2.cmd("filter list") == "0: drop chan=#alpha")
    since = m.air.mark()
    a = m.chan(m.ca, ALPHA, "s7 alpha")
    m.settle()
    b = m.chan(m.ca, BETA, "s7 beta")
    m.settle()
    expect_flow(res, m, "after the remote edit: #alpha", a, since, reach=False)
    expect_flow(res, m, "after the remote edit: #beta", b, since)
    got = remote(m, r2.pub, "filter get 0") or ""
    res.check("remote 'filter get 0' shows hits=1", got.startswith("drop chan=#alpha hits=1 "), repr(got))

    # a drop rule on R2 for the admin's own packet types: R2's own filter never gates traffic to R2
    got = remote(m, r2.pub, "filter add type=anonreq,req,response,msg,path,ack")
    res.check("remote: drop rule for the admin's own packet types added on R2", got == "OK - rule 1 added", repr(got))
    got = remote(m, r2.pub, "filter list")
    res.check("R2 still answers its admin after that rule",
              got == "0: drop chan=#alpha\n1: drop type=req,response,msg,ack,anonreq,path", repr(got))
    ok = login(m, r2.pub)
    res.check("and a new login to R2 still succeeds", ok is True, repr(ok))
    got = remote(m, r2.pub, "filter clear")
    res.check("remote 'filter clear'", got == "OK - rules cleared (chans kept)", repr(got))

    # managing R3 through R2: a broad drop rule on R2 silences it (the guide's warning) ...
    r2.cmd("filter add")
    res.check("R2: catch-all drop rule (filter add)", r2.cmd("filter list") == "0: drop")
    ok = login(m, r2.pub)
    res.check("R2's catch-all never blocks logging in to R2 itself", ok is True, repr(ok))
    got = remote(m, r2.pub, "filter list")
    res.check("and R2 answers its admin", got == "0: drop", repr(got))
    m.ca.reset_path(r3.pub)
    since = m.air.mark()
    ok = login(m, r3.pub, timeout=12)
    res.check("login to R3 through R2 fails while R2 drops everything", ok is None, "login result %r" % ok)
    anon = [t for t in m.air.txs_since(since, sender="CA") if ptype_of(t.wire) == T_ANON]
    res.check("CA's login request stopped at R2", anon and not any(m.at(payload_of(t.wire), "R3", since)
                                                                    for t in anon), "%d sent" % len(anon))
    # ... unless the guide's forward rule for the admin types sits on top
    got = r2.cmd("filter add type=anonreq,req,response,msg,path,ack action=forward")
    res.check("R2: forward rule for remote-admin types added", got == "OK - rule 1 added", got)
    res.check("R2: moved to the top", r2.cmd("filter move 1 0") == "OK - rule 1 moved to 0")
    r2.cmd("filter stats reset")
    since, t0 = m.air.mark(), m.air.now()
    ok = login(m, r3.pub)
    res.check("login to R3 through R2 now succeeds", ok is True, "login result %r" % ok)
    got = remote(m, r3.pub, "filter") if ok else None
    res.check("R3 answers a remote 'filter' through R2", bool(got) and got.startswith("off; rules 0/"), repr(got))
    p = m.chan(m.ca, BETA, "s7 still dropped")
    m.settle()
    expect_flow(res, m, "group text still dropped by the catch-all", p, since, reach=False)
    admin = (T_ANON, T_REQ, T_RESPONSE, T_TXT_MSG, T_PATH, T_ACK)
    want0 = m.judged("R2", t0, lambda w: ptype_of(w) in admin)
    want1 = m.judged("R2", t0, lambda w: ptype_of(w) not in admin)
    expect_hits(res, m, "R2", 0, want0, "forward rule: every admin packet R2 judged")
    expect_hits(res, m, "R2", 1, want1, "catch-all: every other packet R2 judged")
    res.note("R2 judged %d admin packets and %d others while CA logged in to R3 and ran one command"
             % (want0, want1))


def s8_bypass(m, res):
    res.begin("s8", "a drop rule on R2 does not stop traffic with another path around it (via R4)")
    m.line_only()
    m.reset_filters()
    r2 = m.reps["R2"]
    r2.cmd("filter on")
    r2.cmd("filter add chan=#alpha")
    since = m.air.mark()
    p = m.chan(m.ca, ALPHA, "s8 line")
    m.settle()
    expect_flow(res, m, "line only: #alpha", p, since, reach=False)
    for a, b in BYPASS:
        m.air.set_up(a, b, True)
    since = m.air.mark()
    p = m.chan(m.ca, ALPHA, "s8 bypass")
    m.settle()
    res.check("bypass up: R2 still does not relay #alpha", not m.sent(p, "R2", since))
    res.check("bypass up: R4 relays it", m.sent(p, "R4", since))
    res.check("bypass up: #alpha reaches CB around R2", m.at(p, "CB", since))
    ws = [d.tx.wire for d in m.air.delivered(p, "CB", since)]
    res.check("CB's copy came via R4, not R2", ws and all(m.via(w, "R4") and not m.via(w, "R2") for w in ws),
              repr([path_of(w) for w in ws]))
    res.check("CB's app shows it", (ALPHA, "Alice: s8 bypass") in m.cb.channel_texts())
    expect_hits(res, m, "R2", 0, 2, "R2 counted both")
    for a, b in BYPASS:
        m.air.set_up(a, b, False)


def s9_lossy(m, res):
    res.begin("s9", "lossy air (25% per link, collisions): a dropped channel never gets past R2")
    m.line_only()
    m.reset_filters()
    r2 = m.reps["R2"]
    r2.cmd("filter on")
    r2.cmd("filter add chan=#alpha")
    m.air.set_loss(0.25)
    since, t0 = m.air.mark(), m.air.now()
    alpha, beta = [], []
    try:
        for i in range(6):
            alpha.append(m.chan(m.ca, ALPHA, "s9 a%d" % i))
            time.sleep(0.6)
            beta.append(m.chan(m.ca, BETA, "s9 b%d" % i))
            time.sleep(0.6)
        m.settle()
    finally:
        m.air.set_loss(0.0)
    leaked = [i for i, p in enumerate(alpha) if m.sent(p, "R2", since) or m.at(p, "R3", since) or m.at(p, "CB", since)]
    res.check("no #alpha message passes R2", not leaked, "leaked: %r" % leaked)
    got = sum(1 for p in beta if m.at(p, "CB", since))
    res.note("#beta delivered to CB: %d of 6; air losses: %r" % (got, m.air.losses(since)))
    want = m.judged("R2", t0, lambda w: payload_of(w) in alpha)
    expect_hits(res, m, "R2", 0, want, "hits equal the #alpha packets R2 actually received")


def s10_prob(m, res):
    res.begin("s10", "prob= rolls the same on two repeaters for the same packet (R2 and R4, bypass up)")
    m.line_only()
    m.reset_filters()
    for a, b in BYPASS:
        m.air.set_up(a, b, True)
    for r in ("R2", "R4"):
        m.reps[r].cmd("filter on")
        m.reps[r].cmd("filter add chan=#alpha prob=50")
    since = m.air.mark()
    ps = []
    for i in range(8):
        ps.append(m.chan(m.ca, ALPHA, "s10 roll %d" % i))
        m.settle()
    same = [(m.sent(p, "R2", since), m.sent(p, "R4", since)) for p in ps]
    res.check("for every message, R2 and R4 decided alike", all(a == b for a, b in same), repr(same))
    for i, p in enumerate(ps):
        if not (same[i][0] or same[i][1]):
            res.check("message %d, dropped by both: never reaches R3 or CB" % i,
                      not m.at(p, "R3", since) and not m.at(p, "CB", since))
    both = [p for p, (a, b) in zip(ps, same) if a and b]
    collided = sum(1 for p in both if not m.at(p, "R3", since)
                   and any(d.status == "collision" for d in m.air.deliveries
                           if d.tx.id >= since and d.receiver == "R3" and payload_of(d.tx.wire) == p))
    res.note("relayed by both: %d; of those, R2's and R4's copies collided at R3 and neither got through: %d "
             "(no CAD in the stand-in radio, so both send in their listen-before-talk slot)" % (len(both), collided))
    dropped = sum(1 for a, _ in same if not a)
    expect_hits(res, m, "R2", 0, dropped, "prob=50 on R2")
    expect_hits(res, m, "R4", 0, dropped, "prob=50 on R4")
    res.note("prob=50 dropped %d of 8" % dropped)
    for a, b in BYPASS:
        m.air.set_up(a, b, False)


def s11_src(m, res):
    res.begin("s11", "src= stops one sender's direct messages and paths, by the ID byte it signs them with")
    m.line_only()
    m.reset_filters()
    r2 = m.reps["R2"]
    ca, cb = m.ca.pub[:1].hex().upper(), m.cb.pub[:1].hex().upper()
    res.check("CA and CB have different ID bytes", ca != cb, "both %s" % ca)
    r2.cmd("filter on")
    res.check("rule src=<CA>", r2.cmd("filter add src=%s" % ca) == "OK - rule 0 added")
    m.ca.reset_path(m.cb.pub)
    since, t0 = m.air.mark(), m.air.now()
    dm, route = m.dm("s11 from CA")
    m.settle(4.0)
    adv = m.comp_advert(m.ca)
    m.settle()
    pub = m.chan(m.ca, PUB, "s11 public")
    m.settle()
    expect_flow(res, m, "CA's DM (%s)" % route, dm, since, reach=False)
    expect_flow(res, m, "CA's advert (its type has no source byte)", adv, since)
    expect_flow(res, m, "CA's Public message (no source byte)", pub, since)
    back = m.air.mark()
    m.cb.send_dm(m.ca.pub, "s11 from CB")
    m.settle(4.0)
    got = [payload_of(t.wire) for t in m.air.txs_since(back, sender="CB") if ptype_of(t.wire) == T_TXT_MSG]
    res.check("CB sent a DM", bool(got))
    for p in got[:1]:
        res.check("CB's DM (source %s) reaches CA" % cb, m.at(p, "CA", back))
    has_src = (T_REQ, T_RESPONSE, T_TXT_MSG, T_PATH)
    want = m.judged("R2", t0, lambda w: ptype_of(w) in has_src and payload_of(w)[1:2].hex().upper() == ca)
    expect_hits(res, m, "R2", 0, want, "src= (request, response, message, and path packets from CA R2 judged)")


def s12_rssi(m, res):
    res.begin("s12", "rssi= stops what R2 hears weakly, by the signal of the hop into R2")
    m.line_only()
    m.reset_filters()
    r2 = m.reps["R2"]
    r2.cmd("filter on")
    res.check("rule rssi=[*,-100)", r2.cmd("filter add rssi=[*,-100)") == "OK - rule 0 added")
    for a, b in FAR:
        m.air.set_up(a, b, True)
    since = m.air.mark()
    far = m.x_flood(101)
    m.settle()
    msg = m.chan(m.ca, PUB, "s12 near")
    m.settle()
    expect_flow(res, m, "X's flood heard at -115 dBm", far, since, reach=False)
    expect_flow(res, m, "CA's message heard from R1 at -85 dBm", msg, since)
    expect_hits(res, m, "R2", 0, 1, "rssi=[*,-100)")
    for a, b in FAR:
        m.air.set_up(a, b, False)
    for a, b in SIDE:
        m.air.set_up(a, b, True)
    since = m.air.mark()
    p = m.x_flood(102)
    m.settle()
    expect_flow(res, m, "X's flood relayed by R4, heard at -90 dBm", p, since)
    expect_hits(res, m, "R2", 0, 1, "the relayed one is not weak")
    m.line_only()
    # the bounds: -115 is inside [-115,-115], outside (-115,*]
    r2.cmd("filter clear")
    r2.cmd("filter add rssi=(-115,-100]")
    r2.cmd("filter add rssi=[-115,-115]")
    for a, b in FAR:
        m.air.set_up(a, b, True)
    since = m.air.mark()
    p = m.x_flood(103)
    m.settle()
    expect_flow(res, m, "X's flood, [-115,-115]", p, since, reach=False)
    expect_hits(res, m, "R2", 0, 0, "(-115,-100] excludes -115")
    expect_hits(res, m, "R2", 1, 1, "[-115,-115] includes it")
    m.line_only()


def s13_spam(m, res):
    res.begin("s13", "filter spam on R2: new names repeating one line stop there, ordinary messages do not")
    m.line_only()
    m.reset_filters()
    r2 = m.reps["R2"]
    line = "cheap watches at example dot com, buy now"
    r2.cmd("filter on")
    res.check("filter spam drop", (r2.cmd("filter spam drop") or "").startswith("OK - "))
    r2.cmd("filter add type=txt hops=0")            # X's messages are scored but not relayed, to save airtime
    for a, b in FAR:
        m.air.set_up(a, b, True)
    since = m.air.mark()
    p = [m.x_public("xQ7f%dZk9" % i, line) for i in range(8)][-1]
    m.settle()
    s = devlib.SPAM_RE.match(r2.cmd("filter spam") or "")
    res.check("warming up: the line is flagged, and nothing is dropped as spam",
              s and int(s.group(4)) > 0 and s.group(5) == "0" and s.group(6) == "warming up 6h", s and s.group(0))
    r2.cmd("filter spam off")                       # forget that history
    r2.cmd("filter spam drop")
    for i in range(130):
        m.x_public("Regular %d" % i, "good morning from number %d" % i)
    m.settle()
    s = devlib.SPAM_RE.match(r2.cmd("filter spam") or "")
    res.check("128 names end the warm-up", s and s.group(6) == "warmed up", s and s.group(0))
    r2.cmd("filter clear")
    r2.cmd("filter spam reset")
    since = m.air.mark()
    spam = []
    for i in range(8):
        spam.append(m.x_public("xR8g%dYm4" % i, line))
        m.settle()
    talk = m.chan(m.ca, PUB, "anyone near the lake today?")
    m.settle()
    known = m.x_public("Regular 7", "lunch?")       # a short text: its hop's burst of new names is not held against it
    m.settle()
    other = m.chan(m.ca, GAMMA, line)
    m.settle()
    passed = [m.sent(p, "R2", since) for p in spam]
    res.note("R2 relayed of the 8 copies: %r (all come over the hop of 130 new names)" % passed)
    expect_flow(res, m, "the last copy", spam[-1], since, reach=False)
    expect_flow(res, m, "CA's Public message", talk, since)
    expect_flow(res, m, "a known name's short message over the same hop", known, since)
    expect_flow(res, m, "the same line on #gamma, which R2 does not store", other, since)
    s = devlib.SPAM_RE.match(r2.cmd("filter spam") or "")
    res.check("R2 scored the 10 Public messages and counts %d drops" % passed.count(False),
              s and s.group(3) == "10" and int(s.group(5)) == passed.count(False), s and s.group(0))

    def one_more(i, cmd, what, reach):
        r2.cmd(cmd)
        since = m.air.mark()
        p = m.x_public("xR9g%dYm4" % i, line)
        m.settle()
        expect_flow(res, m, what + ": one more copy", p, since, reach=reach)
        return devlib.SPAM_RE.match(r2.cmd("filter spam") or "")

    one_more(0, "filter spam shadow", "shadow", True)
    s = one_more(1, "filter spam drop", "drop again", False)
    off = one_more(2, "filter off", "off", True)
    res.check("off: not scored", s and off and off.group(3) == s.group(3), "%s; %s" % (s and s.group(0), off and off.group(0)))
    on = one_more(3, "filter on", "on again, warming up", True)
    res.check("on again: scored, in a new warm-up", s and on and int(on.group(3)) == int(s.group(3)) + 1 and
              on.group(6) == "warming up 6h", on and on.group(0))
    m.line_only()


SCENARIOS = [("s0", s0_baseline), ("s1", s1_packet_rules), ("s2", s2_content), ("s3", s3_forward),
             ("s4", s4_advert_limit), ("s5", s5_path), ("s6", s6_runtime), ("s7", s7_remote),
             ("s8", s8_bypass), ("s9", s9_lossy), ("s10", s10_prob), ("s11", s11_src),
             ("s12", s12_rssi), ("s13", s13_spam)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--builds", default="/work/build/meshsim")
    ap.add_argument("--out", default="/work/build/meshsim/run")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--only", default="")
    args = ap.parse_args()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))     # still stop every node on the way out
    only = set(filter(None, args.only.split(",")))
    out = pathlib.Path(args.out)
    res = Results(str(out / "results.json"))
    m = Mesh(args.builds, out, args.seed)
    t_start = time.monotonic()
    try:
        radio = m.boot()
        print("radio %s; repeater IDs %s; seed %d" % (radio, m.ids(), args.seed), flush=True)
        for sid, fn in SCENARIOS:
            if only and sid not in only:
                continue
            try:
                fn(m, res)
            except Exception as e:
                res.check("%s ran to the end" % sid, False, "%s: %s" % (type(e).__name__, e))
                traceback.print_exc()
            res.save()
    finally:
        m.shutdown()
        res.save()
    n = sum(1 for r in res.rows if "ok" in r)
    print("\n%s: %d checks, %d failed, %.0f s; logs in %s" % ("PASS" if not res.failed else "FAIL", n, res.failed,
                                                               time.monotonic() - t_start, out))
    return 1 if res.failed else 0


if __name__ == "__main__":
    sys.exit(main())
