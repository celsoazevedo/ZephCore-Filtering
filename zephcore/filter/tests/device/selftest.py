#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline tests of the device tools: the console splitter (devlib.Console) on byte streams shaped as
server_main_common.cpp and helpers/PacketLog.h write them, the session-prefix rules, shadow.py's log
parser and reception classifier, and the fresh-state handling of check.py and shadow.py (the freshness
gate, the reset, the restore after the checks or an interruption) against a simulated board. No firmware,
no hardware.

    python3 selftest.py            (with --filter-native EXE also checks a replay through filter_native)
"""

import argparse
import contextlib
import io
import os
import sys
import tempfile

import check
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


class SimClock:
    """The tools' time while they drive a SimBoard: sleeping advances it, and the board's deferred save."""

    def __init__(self):
        self.t = 0.0
        self.board = None

    def advance(self, s):
        self.t += max(0.0, s)
        if self.board:
            self.board.settle()


CLOCK = SimClock()
FRESH = (False, [], [("Public", "11")], 0, False, ("off", 80))


CLEARED = {"filter ratelimit clear": "OK - advert cache cleared", "filter stats reset": "OK - filter stats reset",
           "filter deadpair clear": "OK - deadpair cleared", "filter spam reset": "OK - spam counters reset"}


class SimBoard:
    """A repeater console with the filter commands the fresh-state handling uses, `get/set repeat`, `get/set
    name` and `region`, and the filter's deferred save: an edit is saved 3 s after the latest one, on CLOCK.
    Each command is recorded; the commands in `interrupt_at` (a command, or a command and which occurrence of
    it) raise KeyboardInterrupt, once each, in order."""

    READ_ONLY = ("filter", "filter list", "filter chan list", "filter deadpair", "filter spam", "ver", "region",
                 "get repeat", "get public.key", "get name")
    EDITS = ("filter clear", "filter add ", "filter chan del ", "filter chan add ", "filter ratelimit advert ",
             "filter deadpair o", "filter spam threshold ")

    def __init__(self, on=False, rules=(), chans=(("Public", "11"),), hours=0, deadpair=False,
                 spam=("off", 80), interrupt_at=(), close_at=None):
        self.on, self.rules, self.chans, self.hours = on, list(rules), list(chans), hours
        self.deadpair, self.spam = deadpair, spam
        self.repeat = "on"
        self.name = "Rep"
        self.regions = []
        self.sent = []
        self.packets = []
        self.interrupt_at = [interrupt_at] if isinstance(interrupt_at, str) else list(interrupt_at)
        self.close_at = close_at
        self.pubkey = "> " + "ab" * 32
        self.saved = self.state()
        self.edit_at = None
        CLOCK.board = self

    def state(self):
        return (self.on, list(self.rules), list(self.chans), self.hours, self.deadpair, self.spam)

    def fresh(self):
        return self.state() == FRESH

    def settle(self):
        if self.edit_at is not None and CLOCK.t - self.edit_at >= 3.0:
            self.saved, self.edit_at = self.state(), None

    def drain(self, *a, **kw):
        pass

    def pump(self, s):
        CLOCK.advance(s)

    def changed_by(self):
        """The commands sent that change something."""
        return [c for c in self.sent if c not in self.READ_ONLY and not c.startswith("filter list ") and
                not c.startswith("filter chan list ")]

    def cmd(self, line, **kw):
        line = line.decode("latin-1") if isinstance(line, bytes) else line
        CLOCK.advance(0.02)
        self.sent.append(line)
        if self.interrupt_at:
            at, nth = self.interrupt_at[0] if isinstance(self.interrupt_at[0], tuple) else (self.interrupt_at[0], 1)
            if line == at and self.sent.count(line) == nth:
                self.interrupt_at.pop(0)
                raise KeyboardInterrupt()
        if line == self.close_at and not self.interrupt_at:
            self.close_at = None
            raise devlib.LinkClosed("the board rebooted")
        before = self.state()
        r = devlib.Reply(line)
        out = self.answer(line)
        r.text = None if out is None else out.encode("latin-1")
        if line.startswith(self.EDITS) or self.state() != before:
            self.edit_at = CLOCK.t
        return r

    def answer(self, line):
        if line == "filter":
            return "%s; rules %d/32; chans %d/32; ratelimit advert %dh; cache 0; limiter 0; aborted 0" % (
                "on" if self.on else "off", len(self.rules), len(self.chans), self.hours)
        if line.startswith("filter list"):
            return "\n".join("%d: %s" % (i, r) for i, r in enumerate(self.rules)) or "no rules"
        if line.startswith("filter chan list"):
            return " ".join("%d:%s:%s" % (i, n, h) for i, (n, h) in enumerate(self.chans)) or "no channels"
        if line in ("filter on", "filter off"):
            self.on = line == "filter on"
            return "OK - filter " + line.split()[1]
        if line == "filter clear":
            self.rules = []
            return "OK - rules cleared (chans kept)"
        if line.startswith("filter add "):
            self.rules.append("drop " + line[len("filter add "):])
            return "OK - rule %d added" % (len(self.rules) - 1)
        if line.startswith("filter chan del "):
            name = line[len("filter chan del "):]
            self.chans = [c for c in self.chans if c[0] != name.strip('"')]
            return "OK - chan %s deleted" % name
        if line.startswith("filter chan add Public "):
            self.chans.append(("Public", "11"))
            return "OK - chan Public h=11"
        if line.startswith("filter ratelimit advert "):
            self.hours = int(line[len("filter ratelimit advert "):])
            return "OK - advert ratelimit %dh" % self.hours
        if line in CLEARED:
            return CLEARED[line]
        if line == "filter deadpair":
            return ("on" if self.deadpair else "off") + ("; pairs 0/128; dead 0; refused req 0 anon 0; probes 0; "
                                                         "timed out 0")
        if line in ("filter deadpair on", "filter deadpair off"):
            self.deadpair = line.endswith("on")
            return "OK - " + line[len("filter "):]
        if line == "filter spam":
            return "spam %s; threshold %d; scored 0; flagged 0; dropped 0" % self.spam
        if line in ("filter spam off", "filter spam shadow", "filter spam drop"):
            self.spam = (line.split()[2], self.spam[1])
            return "OK - " + line[len("filter "):]
        if line.startswith("filter spam threshold "):
            self.spam = (self.spam[0], int(line.split()[3]))
            return "OK - " + line[len("filter "):]
        if line == "ver":
            return "1.18.2-zephcore-f2 (Build: 1-Dec-2026)"
        if line == "region":
            return "*^ F\n" + "".join("%s F\n" % r for r in self.regions)
        if line.startswith("region put "):
            self.regions.append(line[11:])
            return "OK - (flood allowed)"
        if line.startswith("region remove "):
            self.regions.remove(line[14:])
            return "OK"
        if line == "get repeat":
            return "> " + self.repeat
        if line.startswith("set repeat "):
            self.repeat = line[11:]
            return "OK"
        if line == "get public.key":
            return self.pubkey
        if line == "get name":
            return "> " + self.name
        if line.startswith("set name "):
            self.name = line[9:]
            return "OK"
        return "Unknown command"


class SimTarget:
    kind = "serial"
    board = None

    def __init__(self, *a):
        pass

    def boot(self, erase_flash=False):
        return SimTarget.board

    def connect(self):
        return SimTarget.board

    def stop(self):
        pass

    def alive(self):
        return True


class NoTime:
    """time for check.py and shadow.py: sleeping advances CLOCK instead of waiting."""

    def sleep(self, s):
        CLOCK.advance(s)

    def monotonic(self):
        return CLOCK.t

    def __getattr__(self, name):
        import time
        return getattr(time, name)


def quiet():
    """The tools' own output (their PASS/FAIL lines and warnings) stays out of the selftest's."""
    out = io.StringIO()
    stack = contextlib.ExitStack()
    stack.enter_context(contextlib.redirect_stdout(out))
    stack.enter_context(contextlib.redirect_stderr(out))
    return stack


def f1_board(**kw):
    """A board upgraded from 1.18.2-zephcore-f1, which saved the filter on at its first boot."""
    return SimBoard(on=True, **kw)


def owner_board(**kw):
    return SimBoard(on=True, rules=["type=advert"], chans=[("Public", "11"), ("ops", "A8")], hours=12,
                    deadpair=True, spam=("drop", 70), **kw)


def ctx_for(board, discard=False):
    args = argparse.Namespace(discard_filter_config=discard, filter_native=None, native=None)
    log = devlib.RunLog(os.path.join(tempfile.mkdtemp(), "check.log"))
    ctx = check.Ctx(args, SimTarget(), log, check.Results(log))
    ctx.con = board
    return ctx


def test_fresh_state():
    snap = devlib.filter_snapshot(SimBoard())
    expect("fresh: off, Public only", (devlib.is_fresh(snap), devlib.fresh_diff(snap)), (True, []))
    expect("f1 board: on is the only difference", devlib.fresh_diff(devlib.filter_snapshot(f1_board())),
           ["the filter is on (as a board that ran 1.18.2-zephcore-f1 saves at its first boot, or because "
            "`filter on` was typed)"])
    expect("owner's config: every difference named", len(devlib.fresh_diff(devlib.filter_snapshot(owner_board()))), 6)
    snap["on"], snap["status"] = None, "Unknown command"
    expect("no status line is not fresh", devlib.is_fresh(snap), False)
    b = owner_board()
    devlib.reset_fresh(b)
    expect("reset_fresh: fresh, off", (b.fresh(), devlib.is_fresh(devlib.filter_snapshot(b))), (True, True))


def test_preflight_restore():
    check.time = shadow.time = NoTime()
    b = SimBoard()
    ctx = ctx_for(b)
    with quiet():
        ran = check.preflight(ctx)
    expect("preflight on a fresh board: runs, changes nothing", (ran, b.changed_by()), (True, []))
    b = f1_board()
    ctx = ctx_for(b)
    with quiet():
        ran = check.preflight(ctx)
    expect("preflight on an f1 board: refused, nothing changed", (ran, b.changed_by()), (False, []))
    expect("the refusal says the filter is on", "the filter is on" in ctx.res.items[-1]["detail"], True)
    b = owner_board()
    ctx = ctx_for(b, discard=True)
    with quiet():
        ran = check.preflight(ctx)
    expect("preflight with --discard-filter-config: reset and saved before any check",
           (ran, b.fresh(), b.saved == FRESH, ctx.dirty), (True, True, True, True))
    b.cmd("filter on")
    b.cmd("set repeat off")
    b.cmd("set name Rep-fc")
    b.regions = ["FiltTest"]
    CLOCK.advance(4)                            # the changed state is what the file holds
    ctx.repeat_saved, ctx.regions_added, ctx.name_saved = "> on", [b"FiltTest"], "Rep"
    with quiet():
        check.restore(ctx)
    expect("restore: fresh and saved, relaying on, region removed, name back, nothing left to warn about",
           (b.fresh(), b.saved == FRESH, b.repeat, b.regions, b.name, ctx.dirty, ctx.repeat_saved, ctx.name_saved),
           (True, True, "on", [], "Rep", False, None, None))


def test_salvage():
    """check.py interrupted, or failing, in the middle of a group: the board is restored, also when the link
    closes during the restore (a `reboot` the tool typed runs 2 s later), and the run does not end PASS."""
    check.time = NoTime()
    check.devlib.SerialTarget = SimTarget
    saved_groups = check.GROUPS

    def group(ctx):
        check.repeat_guard(ctx)
        ctx.dirty = True
        ctx.cmd("filter on")
        ctx.cmd("filter add type=advert")
        ctx.cmd("filter ratelimit advert 3")
        check.time.sleep(4)                     # the changed state is what the file holds
        if ctx.args.only == "boom":
            raise RuntimeError("a bug in the tool")
        ctx.cmd("filter add type=ack")          # interrupted here

    public = "filter chan add Public %s" % devlib.PUBLIC_PSK_HEX
    cases = (("ctrl-c", [(("ctrl-c", group),)], {"interrupt_at": "filter add type=ack"}, 130),
             ("boom", [(("boom", group),)], {"interrupt_at": "filter add type=ack"}, 1),
             ("ctrl-c, link closed by a reboot during the restore", [(("ctrl-c", group),)],
              {"interrupt_at": "filter add type=ack", "close_at": "filter clear"}, 130),
             ("capacity, interrupted between deleting Public and adding it back", None,
              {"interrupt_at": public}, 130))
    try:
        for label, groups, kw, rc_want in cases:
            check.GROUPS = list(groups[0]) if groups else saved_groups
            only = groups[0][0][0] if groups else "capacity"
            SimTarget.board = SimBoard(**kw)
            sys.argv = ["check.py", "--port", "SIM", "--only", only,
                        "--log", os.path.join(tempfile.mkdtemp(), "check.log")]
            out = io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                rc = check.main()
            b = SimTarget.board
            last = [l for l in out.getvalue().splitlines() if l.strip()][-1]
            expect("%s: filter fresh and saved, relaying on, summary %s" % (label, last.split(":")[0]),
                   (rc, b.fresh(), b.saved == FRESH, b.repeat, last.startswith("PASS")),
                   (rc_want, True, True, "on", False))
            if rc_want == 130:
                expect("%s: ends INTERRUPTED" % label, last.startswith("INTERRUPTED: "), True)
    finally:
        check.GROUPS = saved_groups
        check.devlib.SerialTarget = devlib.SerialTarget


def test_shadow_interrupted():
    """shadow.py interrupted after it changed the board restores it and waits for the save; a second
    interruption during that restore is reported, not a traceback."""
    shadow.time = NoTime()
    real_target, real_find = devlib.SerialTarget, devlib.find_filter_native
    devlib.SerialTarget, devlib.find_filter_native = SimTarget, lambda *a: "filter_native"
    stop = ("filter stats reset", 2)           # record()'s: after the rules, saved during the settling time
    try:
        for label, stops in (("once", [stop]), ("again during its restore", [stop, ("filter chan del Public", 2)])):
            board = SimBoard(interrupt_at=stops)
            SimTarget.board = board
            sys.argv = ["shadow.py", "--port", "SIM", "--minutes", "0.01",
                        "--log", os.path.join(tempfile.mkdtemp(), "shadow.log")]
            out = io.StringIO()
            try:
                with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
                    shadow.main()
                how = "returned"
            except KeyboardInterrupt:
                how = "interrupted"
            if label == "once":
                expect("shadow.py interrupted once: restored, saved", (how, board.fresh(), board.saved == FRESH),
                       ("interrupted", True, True))
            else:
                expect("shadow.py interrupted again during its restore: says so", (how, "could not restore" in
                       out.getvalue()), ("interrupted", True))
    finally:
        devlib.SerialTarget, devlib.find_filter_native = real_target, real_find


def test_shadow_gate():
    """shadow.py on a board that is not fresh, or with no filter_native: nothing on the board changes."""
    shadow.time = NoTime()
    real_target, real_find = devlib.SerialTarget, devlib.find_filter_native
    devlib.SerialTarget = SimTarget
    try:
        garbled = SimBoard()
        garbled.pubkey = "> 0123zz"
        for label, board, find in (("an f1 board", f1_board(), lambda *a: "filter_native"),
                                   ("an owner's config", owner_board(), lambda *a: "filter_native"),
                                   ("no filter_native built", SimBoard(), lambda *a: None),
                                   ("a public key that is not hex", garbled, lambda *a: "filter_native")):
            SimTarget.board = board
            devlib.find_filter_native = find
            before = board.state()
            sys.argv = ["shadow.py", "--port", "SIM", "--minutes", "0.01",
                        "--log", os.path.join(tempfile.mkdtemp(), "shadow.log")]
            try:
                with quiet():
                    shadow.main()
                refused = False
            except devlib.CheckError:
                refused = True
            expect("shadow.py, %s: refused, nothing changed" % label,
                   (refused, board.changed_by(), board.state()), (True, [], before))
    finally:
        devlib.SerialTarget, devlib.find_filter_native = real_target, real_find


def test_replay(fn_exe):
    """A capture built by hand: the prediction must count what the rules say."""
    oc = devlib.oracle_client
    node = bytes([0x01]) * 32
    pkts = [oc.packet(1, 2, bytes([0x55, 0x66, i]) + bytes(10)) for i in range(3)]
    pkts.append(oc.packet(1, 5, oc.group_payload(oc.PUBLIC_PSK, oc.group_text("Bob", "hi"))))
    pkts.append(oc.packet(1, 8, bytes([0x55, 0x66]) + bytes(20)))
    lines = []
    for i, w in enumerate(pkts):
        lines.append("0 RAW: %s" % w.hex().upper())
        lines.append("0: RX, len=%d (type=%d, route=F, payload_len=%d) SNR=0 RSSI=%d score=1000 time=50 "
                     "hash=%016X" % (len(w), (w[0] >> 2) & 15, len(w) - 2, -80 - 10 * i, i))
    cap = {"node_pub": node.hex(), "packets": lines, "history": [],
           "setup": ["filter add type=msg action=forward", "filter add sender=^Bob$ action=forward",
                     "filter add src=66 rssi=[-120,-120] action=forward"],
           "device_hits": {"0": 3, "1": 1, "2": 1}}
    out = []
    ok, exact = shadow.compare(cap, fn_exe, out=out.append)
    expect("replay through filter_native", (ok, exact), (True, True))
    cap["device_hits"] = {"0": 2, "1": 1, "2": 1}
    ok, exact = shadow.compare(cap, fn_exe, out=out.append)
    expect("a wrong device count is reported", ok, False)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--filter-native")
    args = ap.parse_args()
    test_console()
    test_prefix()
    test_shadow_parse()
    test_fresh_state()
    test_preflight_restore()
    test_salvage()
    test_shadow_gate()
    test_shadow_interrupted()
    fn = devlib.find_filter_native(args.filter_native)
    if fn:
        test_replay(fn)
    else:
        print("SKIP replay: filter_native not found")
    print("%s: %d failures" % ("FAIL" if FAILS else "PASS", len(FAILS)))
    return 1 if FAILS else 0


if __name__ == "__main__":
    sys.exit(main())
