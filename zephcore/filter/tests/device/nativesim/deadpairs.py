#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Dead pairs on the real firmware, over simulated hours: the hooks in RepeaterMesh.cpp and RepeaterFilter.cpp
that feed them, and ZephCore's own filter, whose table and switch stay as they were.

    deadpairs.py --new EXE --upstream EXE --filter-native FN --lfsimg TOOL [--workdir DIR] [--log FILE]
                 [--json FILE] [--ratio 300] [--cpu N] [--only NAME ...]

EXE are native_sim repeaters with the lora_inject radio (build.sh rep-inject and up-inject), run at up to --ratio
times real time; --cpu pins them to one host CPU, without which they are slower. Every verdict is compared with the
rule FILTER.md gives, applied to the uptimes the radio logs, and at the end the counters with filter_native's, given
the same packets at the same uptimes.

  off       plain ZephCore writes a table with a dead pair; then this firmware, its two switches on one at a time:
            nothing is refused or tracked
  on        both switches on: requests and logins without an answer are held back after 8 over 2 h, let through
            once an hour, and flow again after a reply; answered ones, direct ones, and those to this node are
            never held back; remote admin works; a refused request leaves no twin guard record; either switch off
            stops the refusals; a reboot forgets the pairs and keeps the switches, `filter off` too, and `filter on`
            then holds a pair back again
  table     after all that <base>/filter and prefs.json's fwd_filter are unchanged, and plain ZephCore, back on the
            same flash, still holds its pair back
Each runs twice: ZephCore's filter left on, and left off.
"""

import argparse
import json
import pathlib
import random
import re
import shutil
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "robust"))
import rlib  # noqa: E402
from rlib import devlib, oc  # noqa: E402

REQ, RESPONSE, TXT, ACK, ANON, PATH = 0, 1, 2, 3, 7, 8
TABLE = devlib.LEGACY_FILE
PREFS = "/repeater/prefs.json"
MIN = 60000
rng = random.Random(11)
STATUS_RE = re.compile(r"(on|off); pairs (\d+)/\d+; dead (\d+); refused req (\d+) anon (\d+); probes (\d+); "
                       r"timed out (\d+)")


class Results:
    def __init__(self, log):
        self.log = log
        self.items = []
        self.group = "-"

    def check(self, name, ok, detail=""):
        status = "PASS" if ok else "FAIL"
        detail = "" if ok else detail
        self.items.append({"group": self.group, "name": name, "status": status, "detail": detail})
        print("%-4s %-9s %s%s" % (status, self.group, name, " -- " + detail if detail else ""), flush=True)
        self.log.write(status.lower(), "%s %s %s" % (self.group, name, detail))
        return ok

    def expect(self, name, got, want):
        return self.check(name, got == want, "got %r, want %r" % (got, want))


class Pair:
    """One requester and target, and FILTER.md's rule: dead after 8 requests in a row without an answer over at
    least 2 hours, then one request an hour. Whole minutes of uptime, as the filter counts them."""

    def __init__(self, ptype, src, dst):
        self.ptype, self.src, self.dst = ptype, src, dst
        self.key = bytes([src]) + bytes(rng.randbytes(31))      # a login carries the sender's whole key
        self.sent = []                                          # relayed since the last answer, minutes

    def wire(self, route=1, path=b""):
        if self.ptype == ANON:
            return oc.packet(route, ANON, bytes([self.dst]) + self.key + rng.randbytes(34), path=path)
        return oc.packet(route, REQ, bytes([self.dst, self.src]) + rng.randbytes(18), path=path)

    def reply(self, ptype=RESPONSE, route=1, path=b""):
        return oc.packet(route, ptype, bytes([self.src, self.dst]) + rng.randbytes(18), path=path)

    def allows(self, t):
        m = t // MIN
        dead = len(self.sent) >= 8 and m - self.sent[0] >= 120
        if dead and m - self.sent[-1] < 60:
            return False
        self.sent.append(m)
        return True


class Node:
    """The firmware in one work directory, on accelerated time."""

    def __init__(self, args, log, name):
        self.args, self.log = args, log
        self.dir = pathlib.Path(args.workdir) / name
        shutil.rmtree(self.dir, ignore_errors=True)
        self.fw = None
        self.fn = None
        self.seen = set()                                       # payloads the mesh drops before the filter
        self.events = []

    def boot(self, exe):
        self.stop()
        self.fw = rlib.Firmware(exe, self.dir, self.log, self.args.lfsimg,
                                extra=["--rt-ratio=%g" % self.args.ratio, "--lora-inject-poll-ms=200"],
                                cpu=self.args.cpu)
        self.con = self.fw.boot()
        self.events = []
        self.anchor = None
        self.self_hash = next(int(m.group(1), 16) for _, line in self.fw.out_since(0)
                              for m in [re.search(r"Repeater ID: ([0-9a-f]{2})", line)] if m)
        self.poll()
        while not any(e[0] == "tx" for e in self.events):       # the boot advert first
            time.sleep(0.05)
            self.poll()
        time.sleep(0.1)

    def stop(self):
        if self.fw:
            self.fw.stop()

    def cmd(self, line):
        """A console command; filter commands go to filter_native too, at the time of the last event."""
        if self.fn and line.startswith("filter "):
            self.fn.cli(line[len("filter "):].encode())
        return self.con.cmd(line).s

    def sleep(self, minutes):
        """Let about that much simulated time pass, at the speed seen since the last call."""
        t = self.now()
        wall = time.monotonic()
        speed = self.args.ratio * 1000.0
        if self.anchor and wall - self.anchor[1] > 0.5:
            speed = min(speed, (t - self.anchor[0]) / (wall - self.anchor[1]))
        self.anchor = (t, wall)
        time.sleep(minutes * MIN / speed)

    def poll(self):
        for ev in self.fw.new_radio_events():
            self.events.append(ev)
            if self.fn and ev[0] == "rx" and ev[3] == "ok":
                payload = rlib.parse_wire(ev[2])[3]
                if payload in self.seen:
                    continue
                self.seen.add(payload)
                self.fn.raw("time %d" % ev[1])
                self.log.write("fn", self.fn.raw("rx hex=%s snr=32 region=* air=0 stock=1" % ev[2].hex()))

    def now(self):
        """Uptime in ms: a received ACK of nobody's is logged with it, and relayed at most."""
        return self.send(oc.packet(1, ACK, rng.randbytes(4)))[0]

    def batch(self, wires, wait=0.35):
        """Receive the packets back to back: [(uptime, relayed)]. `wait` is wall time for the relays."""
        for _ in range(6):
            self.poll()
            n0 = len(self.events)
            self.fw.inject_many(wires)
            end = time.monotonic() + 5
            while time.monotonic() < end and sum(e[0] == "rx" for e in self.events[n0:]) < len(wires):
                time.sleep(0.01)
                self.poll()
            got = [e for e in self.events[n0:] if e[0] == "rx"]
            if [e[2] for e in got] == wires and got[0][3] == "ok":
                if any(e[3] != "ok" for e in got):
                    raise devlib.CheckError("the radio went deaf inside a batch")
                break
            time.sleep(0.2)                                     # the radio was transmitting
        else:
            raise devlib.CheckError("the radio never received the batch")
        want = [rlib.parse_wire(w)[3] for w in wires]
        end = time.monotonic() + wait
        sent = []
        while time.monotonic() < end and not all(w in sent for w in want):
            time.sleep(0.01)
            self.poll()
            sent = [rlib.parse_wire(e[2])[3] for e in self.events[n0:] if e[0] == "tx"]
        time.sleep(0.03)
        return [(e[1], w in sent) for e, w in zip(got, want)]

    def send(self, wire):
        return self.batch([wire])[0]

    def file(self, path):
        return self.fw.file_get(path)

    def fwd_pref(self):
        m = re.search(rb"[{,]fwd_filter:(\w+)", self.file(PREFS) or b"")
        return m and m.group(1)


def rounds(node, res, pairs, until, answers, what):
    """A request of every pair every 10 to 20 minutes until until(uptime): each relayed or refused as the rule
    says. answers: pair -> a function making the reply its target sends when a request got through."""
    bad, n, refused = [], 0, {p: 0 for p in pairs}
    while True:
        for p in pairs:
            t, relayed = node.send(p.wire())
            want = p.allows(t)
            n += 1
            refused[p] += not want
            if relayed != want:
                bad.append("%02x>%02x at %d min: %s" % (p.src, p.dst, t // MIN, "relayed" if relayed else "refused"))
            if relayed and p in answers:
                node.send(answers[p]())
                p.sent = []
        if until(t):
            break
        node.sleep(10)
    res.check("%s: %d requests as the rule says, %d refused" % (what, n, sum(refused.values())), not bad,
              "; ".join(bad[:6]))
    return refused


def upstream_table(node, res, args, on):
    """Plain ZephCore finds a dead pair and saves it; its filter then stays on or is switched off."""
    node.boot(args.upstream)
    p = Pair(REQ, (node.self_hash + 0x40) & 0xFF, (node.self_hash + 0x41) & 0xFF)
    t0 = node.now()
    refused = rounds(node, res, [p], lambda t: t - t0 > 170 * MIN, {}, "plain ZephCore")
    res.check("plain ZephCore holds the pair back", refused[p] > 0, "never refused")
    node.sleep(5)                                               # saved within 60 s of a pair dying
    res.expect("plain ZephCore: `filter %s`" % ("on" if on else "off"), node.cmd("filter on" if on else "filter off"),
               "OK - filter on" if on else "OK - filter off")
    node.cmd("set name dead-pairs")                             # prefs.json holds every pref once saved
    node.stop()
    table = node.file(TABLE)
    res.check("plain ZephCore saved its table", table is not None and len(table) == 19, repr(table))
    res.expect("and its switch", node.fwd_pref(), b"1" if on else b"0")
    return p, table


def scenario_off(node, res, args, p):
    node.boot(args.new)
    res.check("this filter starts off", (node.cmd("filter") or "").startswith("off; rules 0/"))
    p.sent = []
    for cmds, what in ((["filter deadpair on"], "`filter deadpair on` alone"),
                       (["filter deadpair off", "filter on"], "`filter on` alone")):
        for c in cmds:
            res.expect(c, node.cmd(c), "OK - " + (c[len("filter "):] if "deadpair" in c else c))
        t0 = node.now()
        got = []
        while node.now() - t0 < 160 * MIN:
            got.append(node.send(p.wire())[1])
            node.sleep(10)
        res.check("%s: all %d requests of a silent pair relayed" % (what, len(got)), len(got) > 9 and all(got),
                  repr(got))
        m = STATUS_RE.match(node.cmd("filter deadpair") or "")
        res.check("%s: no pair tracked" % what, m and m.group(2, 3, 4) == ("0", "0", "0"), m and m.group(0))


def scenario_on(node, res, args, p):
    h = node.self_hash

    def at(i):
        return (h + i) & 0xFF

    node.fn = devlib.FilterNative(args.filter_native)
    node.fn.raw("self " + bytes([h]).hex())
    node.fn.cli(b"on")
    res.expect("both switches on", node.cmd("filter deadpair on"), "OK - deadpair on")
    login = Pair(ANON, at(0x50), at(0x51))
    asked, asked2 = Pair(REQ, at(0x60), at(0x61)), Pair(REQ, at(0x62), at(0x63))
    answered, logged_in = Pair(REQ, at(0x70), at(0x71)), Pair(ANON, at(0x72), at(0x73))
    away = bytes([at(1)])                                       # a direct reply that does not come through here
    answers = {answered: answered.reply, logged_in: lambda: logged_in.reply(route=2, path=away)}
    pairs = [p, login, asked, asked2, answered, logged_in]

    t0 = node.now()
    refused = rounds(node, res, pairs, lambda t: t - t0 > 165 * MIN, answers, "both switches on")
    for q, name in ((p, "requests"), (login, "logins"), (asked, "requests (2)"), (asked2, "requests (3)")):
        res.check("unanswered %s are held back" % name, refused[q] > 0, "never refused")
    res.check("answered requests and logins never are", refused[answered] + refused[logged_in] == 0, repr(refused))

    # what is not a flood request of the pair, or not an answer to it
    mine = Pair(REQ, p.src, h)
    got = [node.send(mine.wire())[1] for _ in range(12)]
    m = STATUS_RE.match(node.cmd("filter deadpair") or "")
    res.check("12 requests to this node's own address: relayed, not tracked", all(got) and m and m.group(2) == "6",
              "%r, %s" % (got, m and m.group(0)))
    t, relayed = node.send(p.wire(route=2, path=bytes([h])))
    res.check("a direct request of the dead pair is relayed", relayed)
    for wire, what in ((Pair(REQ, p.src, at(0x42)).reply(), "an answer from another node"),
                       (Pair(REQ, p.dst, p.src).reply(), "a message from the requester to the target"),
                       (oc.packet(1, ACK, bytes([p.src, p.dst, 1, 2])), "an ACK")):
        node.send(wire)
        t, relayed = node.send(p.wire())
        want = p.allows(t)
        res.check("after %s the pair is still dead" % what, relayed == want, "relayed %r, want %r" % (relayed, want))

    admin = rlib.Admin(node.fw, node.con)
    res.check("an admin logs in to this node over the mesh", admin.login())
    res.expect("and its command is answered", admin.command(b"get name"), b"> dead-pairs")
    node.poll()

    # hourly probes, a refused request against the twin guard, then a reply of each kind
    t1 = node.now()
    n = len(p.sent)
    rounds(node, res, [p, login], lambda t: t - t1 > 185 * MIN, {}, "3 more hours")
    res.check("one request an hour is let through", len(p.sent) - n in (3, 4), "%d in 3 h" % (len(p.sent) - n))
    twins(node, res, asked, away)
    for q, wire, what in ((asked2, asked2.reply(PATH), "a PATH"), (login, login.reply(TXT, 2, away), "a direct message")):
        t, relayed = node.send(q.wire())
        want = q.allows(t)
        if want:                                                # the hourly one: the next is refused
            res.check("the hourly request before %s" % what, relayed)
            t, relayed = node.send(q.wire())
            want = q.allows(t)
        res.check("held back before %s" % what, not relayed and not want, "relayed %r, want %r" % (relayed, want))
        node.send(wire)
        q.sent = []
        got = [node.send(q.wire()) for _ in range(3)]
        res.check("%s from the target: its requests flow again" % what, all(r for _, r in got), repr(got))
        for t, _ in got:
            q.allows(t)

    res.expect("the counters are filter_native's", node.cmd("filter deadpair"), node.fn.cli(b"deadpair").decode())
    node.fn.close()
    node.fn = None

    # each switch by itself stops the refusals
    while not p.allows(node.send(p.wire())[0]):                 # up to the hourly one: the next hour is all refusals
        node.sleep(5)
    got = []
    for c in ("filter deadpair off", "filter deadpair on", "filter off", "filter on"):
        node.cmd(c)
        got.append(node.send(p.wire())[1])
    res.expect("`filter deadpair off` and `filter off` stop the refusals, and `on` resumes them", got,
               [True, False, True, False])
    res.expect("clear stats", node.cmd("clear stats"), "(OK - stats reset)")
    node.cmd("set name dead-pairs 2")

    def reboot(state):
        time.sleep(devlib.SAVE_DELAY_S + 0.6)
        node.boot(args.new)
        st, dp = node.cmd("filter") or "", node.cmd("filter deadpair") or ""
        res.check("filter %s: a reboot keeps both switches and forgets the pairs" % state,
                  st.startswith(state + "; ") and dp.startswith("on; pairs 0/"), "%r, %r" % (st, dp))
        p.sent = []

    node.cmd("filter off")
    reboot("off")
    got = [node.send(p.wire())[1] for _ in range(12)]
    m = STATUS_RE.match(node.cmd("filter deadpair") or "")
    res.check("still off: its requests are relayed, not tracked", all(got) and m and m.group(2) == "0",
              "%r, %s" % (got, m and m.group(0)))
    res.expect("filter on again", node.cmd("filter on"), "OK - filter on")
    t0 = node.now()
    refused = rounds(node, res, [p], lambda t: t - t0 > 165 * MIN, {}, "on again after the reboot")
    res.check("the pair is held back again", refused[p] > 0, "never refused")
    reboot("on")
    res.check("so the pair's next request is relayed", node.send(p.wire())[1])
    t0 = node.now()
    while node.now() - t0 < 380 * MIN:                          # ZephCore's own routine save comes after 6 h
        node.sleep(60)


def twins(node, res, q, away):
    """The twin guard drops a damaged copy of a flood it saw relayed and heard twice. A refused request must leave
    it no record: once the pair is answered, a damaged copy of that request is relayed like any other."""
    def damaged(w):
        return w[:-1] + bytes([w[-1] ^ 1])

    t, relayed = node.send(q.wire())
    if q.allows(t):
        res.check("the hourly request before the twin guard check", relayed)
    w = q.wire()
    dup = rlib.parse_wire(w)
    again = oc.packet(1, REQ, dup[3], path=bytes([q.src ^ 0x11]))
    got = node.batch([w, again, q.reply(route=2, path=away), damaged(w)])
    res.check("a refused request leaves no twin guard record", [r for _, r in got] == [False, False, False, True],
              repr(got))
    q.sent = [got[3][0] // MIN]
    w = q.wire()
    again = oc.packet(1, REQ, rlib.parse_wire(w)[3], path=bytes([q.src ^ 0x11]))
    node.seen.add(rlib.parse_wire(damaged(w))[3])               # the twin guard comes before the filter
    got = node.batch([w, again, damaged(w)])
    res.check("a relayed one does", got[0][1] and not got[2][1], repr(got))
    q.allows(got[0][0])


def scenario_table(node, res, args, p, table, on):
    node.stop()
    res.expect("ZephCore's table byte for byte", node.file(TABLE), table)
    res.expect("its switch too", node.fwd_pref(), b"1" if on else b"0")
    node.boot(args.upstream)
    st = node.cmd("filter") or ""
    res.check("plain ZephCore again: its pair and its switch", st.startswith("> %s, pairs 1/128, dead 1," %
              ("on" if on else "off")), st)
    got = [node.send(p.wire())[1] for _ in range(3)]
    res.check("plain ZephCore again: the pair is %s" % ("held back" if on else "relayed"),
              not any(got[1:]) if on else all(got), repr(got))
    node.stop()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--new", required=True)
    ap.add_argument("--upstream", required=True)
    ap.add_argument("--filter-native", required=True)
    ap.add_argument("--lfsimg", required=True)
    ap.add_argument("--workdir", default="/tmp/filter-deadpairs")
    ap.add_argument("--log")
    ap.add_argument("--json")
    ap.add_argument("--ratio", type=float, default=300)
    ap.add_argument("--cpu", type=int)
    ap.add_argument("--only", nargs="*", choices=["on", "off"], help="ZephCore's filter left on, or off")
    args = ap.parse_args()
    log = devlib.RunLog(args.log)
    res = Results(log)
    t0 = time.monotonic()
    for on in (True, False):
        name = "on" if on else "off"
        if args.only and name not in args.only:
            continue
        node = Node(args, log, "zephcore-" + name)
        try:
            res.group = "table-" + name
            p, table = upstream_table(node, res, args, on)
            res.group = "off-" + name
            scenario_off(node, res, args, p)
            res.group = "on-" + name
            scenario_on(node, res, args, p)
            res.group = "table-" + name
            scenario_table(node, res, args, p, table, on)
        except (devlib.CheckError, devlib.LinkClosed, rlib.Finding) as e:
            res.check("ran to the end", False, "%s: %s" % (type(e).__name__, e))
        node.stop()
    failed = sum(i["status"] == "FAIL" for i in res.items)
    summary = "%s: %d passed, %d failed in %.0f s" % ("FAIL" if failed else "PASS", len(res.items) - failed, failed,
                                                      time.monotonic() - t0)
    if args.json:
        pathlib.Path(args.json).write_text(json.dumps({"summary": summary, "items": res.items}, indent=1))
    log.close()
    print()
    print(summary)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
