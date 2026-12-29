#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Console conformance and persistence checks of the repeater packet filter on the real firmware.

    check.py --port /dev/ttyACM0                 a repeater on a serial port
    check.py --native EXE --lfsimg TOOL          the native_sim build (nativesim/run.sh does this)

Groups (--only, comma-separated; default: every group the target supports):

  dispatch   `filter` and its alias `jfilter` recognised exactly as RepeaterMesh::handleCommand says; other
             commands still work
  replies    recorded reference sessions (tests/differential/sessions) replayed on the console, byte
             for byte; prefixes that depend only on `filter` and `region` commands
  generated  cli-only sequences from the fuzzer's generator, expected replies from filter_native
  persist    save delay and power-cut boundary, one write per burst, first boot (the filter off), `filter on`
             kept across a restart, saved bytes against filter_native
  flush      `reboot` writes the pending save first: typed at once after an edit, at the end of a pasted script,
             after a save, with nothing to save, and with edits typed after it
  extras     dead pairs, the spam scorer, `insert`, `replace`, src= and rssi=: replies and their length, what is
             saved and that it reloads, the file without an extension block again when all are at the defaults
  capacity   32 rules and 32 channels at maximum length, saved and reloaded
  erase      factory reset (back to the filter off), an edit followed quickly by `erase`, and edits between
             `erase` and its reboot
  damaged    damaged filter files at boot, with and without an extension block (native only: the flash image
             is edited offline)
  rx         injected packets through the receive hooks (native build with the lora_inject radio); with all of it
             configured, `filter off` relays everything, `filter on` brings all of it back, and a reboot keeps both
  absent     ZephCore's own dead-pair filter is not in the build: its commands reach this filter, its table
             refuses nothing, and neither its file nor its pref is read or changed (same build)
  remote     admin login and `filter` commands as CLI messages over injected packets (same build); a
             read-only and a guest login get no reply to them and change nothing

On a serial port the tool refuses to start unless the filter is in a fresh node's state (filter off,
no rules, only Public, defaults), or --discard-filter-config is given; it switches the filter on for the
checks that need it and puts it back in that state at the end. It never sends `erase` to a serial port
unless --allow-erase is given (erase wipes the whole node: identity, name, password, radio settings).
Every byte sent and received goes to the log file.
"""

import argparse
import json
import os
import pathlib
import random
import re
import struct
import sys
import time
import traceback

import devlib
from devlib import (CheckError, LinkClosed, FilterNative, PUBLIC_PSK_HEX, SAVE_DELAY_S, filter_snapshot,
                    file_errors, fresh_diff, is_fresh, parse_status, read_caps, reset_fresh, session_prefix)

FRESH_STATUS = "off; rules 0/{r}; chans 1/{c}; ratelimit advert 0h; cache 0; limiter 0; aborted 0"
USAGE = ("Err - usage: on|off|add|insert|replace|list|get|enable|disable|move|del|clear|chan|ratelimit|stats|"
         "deadpair|spam")
DEADPAIR_USAGE = "Err - usage: deadpair [on|off|status|clear]"
SPAM_USAGE = "Err - usage: spam [off|shadow|drop|threshold <1..100>|reset]"
NO_SCORER = "Err - no spam scorer in this build"
REPLY_MAX = 156             # FilterCli.h FILTER_CLI_REPLY_MAX without the NUL
PREFS_FILE = "/repeater/prefs.json"


class Results:
    def __init__(self, log):
        self.log = log
        self.items = []
        self.group = "-"

    def _add(self, status, name, detail):
        self.items.append({"group": self.group, "name": name, "status": status, "detail": detail})
        line = "%-4s %-9s %s%s" % (status, self.group, name, (" -- " + detail) if detail else "")
        print(line, flush=True)
        self.log.write(status.lower(), "%s %s %s" % (self.group, name, detail))

    def check(self, name, ok, detail=""):
        self._add("PASS" if ok else "FAIL", name, "" if ok else detail)
        return ok

    def expect(self, name, got, want):
        ok = got == want
        return self.check(name, ok, "got %r, want %r" % (got, want))

    def skip(self, name, why):
        self._add("SKIP", name, why)

    def info(self, name, text):
        self._add("INFO", name, text)

    def counts(self):
        c = {}
        for i in self.items:
            c[i["status"]] = c.get(i["status"], 0) + 1
        return c


class Ctx:
    def __init__(self, args, target, log, res):
        self.args = args
        self.t = target
        self.log = log
        self.res = res
        self.con = None
        self.caps = None
        self.native = target.kind == "native"
        self.fn_exe = None          # filter_native at the device's capacity (set in preflight)
        self.dirty = False          # the filter may not be fresh (restore at the end)
        self.regions_added = []
        self.repeat_saved = None    # serial: `get repeat` before the check turned relaying off
        self.name_saved = None      # the node name while dispatch has it changed
        self.counter_only = 0

    # -- restarts

    def boot(self, erase_flash=False):
        self.con = self.t.boot(erase_flash=erase_flash)
        return self.con

    def fresh_boot(self):
        """Native: power off, remove the filter file, power on (a first boot of the filter)."""
        self.t.stop()
        self.t.file_rm()
        return self.boot()

    def restart(self):
        """A power cycle that keeps the flash: power cut on native, `reboot` on a serial port."""
        if self.native:
            self.t.stop()
            return self.boot()
        self.con = self.t.reboot()
        return self.con

    def cmd(self, line, **kw):
        return self.con.cmd(line, **kw)

    def fn(self):
        if not self.fn_exe:
            return None
        return FilterNative(self.fn_exe)

    def fresh_status(self):
        return FRESH_STATUS.format(r=self.caps[0], c=self.caps[1])

    def wait_saved(self):
        time.sleep(SAVE_DELAY_S + 0.6)


# ---------------------------------------------------------------- preflight

def preflight(ctx):
    res = ctx.res
    res.group = "preflight"
    con = ctx.con
    ver = ctx.cmd("ver").s
    res.info("firmware", ver or "(no reply)")
    st = ctx.cmd("filter")
    p = parse_status(st.s)
    if p is None:
        res.check("filter command present", False, "`filter` answered %r (on 1.19.1-zephcore-f1 this filter is "
                  "`jfilter`; plain ZephCore has none)" % st.s)
        return False
    ctx.caps = read_caps(lambda text: ctx.cmd(("filter " + text).strip()).s)
    if ctx.caps is None:
        res.check("filter deadpair", False, "%r; this firmware is older than 1.19.1-zephcore-f2" %
                  ctx.cmd("filter deadpair").s)
        return False
    res.info("capacity", "rules %d, channels %d, dead pairs %d, spam scorer %d" % ctx.caps)
    ctx.fn_exe = devlib.find_filter_native(ctx.args.filter_native, ctx.caps)
    res.info("filter_native", str(ctx.fn_exe) if ctx.fn_exe else
             "none built at %d/%d/%d/%d: checks against it are skipped (tests/differential/build.py --capacity)"
             % ctx.caps)
    snap = filter_snapshot(con)
    ctx.initial = snap
    ctx.region_initial = ctx.cmd("region").s
    res.info("regions", repr(ctx.region_initial))
    why = "; ".join(fresh_diff(snap))
    if why:
        ctx.log.note("filter state at start: %r" % snap)
        if ctx.native:
            res.info("start state", "not fresh (native image reused): %s" % why)
        elif not ctx.args.discard_filter_config:
            print("\nThe filter on this repeater is not in a fresh node's state: %s.\n  status: %s\n  rules: %s\n"
                  "  channels: %s\nNothing was changed. Re-run with --discard-filter-config to let the tool reset "
                  "it to a fresh node's state (filter off, no rules, only Public) before the checks and leave it "
                  "so at the end. Write down what you want to keep first: private channel keys cannot be read "
                  "back." % (why, snap["status"], snap["rules"], snap["chans"]), file=sys.stderr)
            res.check("fresh filter at start", False, "not fresh (%s); nothing was changed" % why)
            return False
        else:
            res.info("start state", "not fresh (%s); discarded as requested" % why)
            ctx.dirty = True
            reset_fresh(con)
            snap = filter_snapshot(con)
            if not res.check("filter reset to a fresh node's state", is_fresh(snap), "; ".join(fresh_diff(snap))):
                return False
            ctx.wait_saved()
    return True


def restore(ctx):
    """Leave the filter fresh, the region table, relaying and the node name as found; say what was left
    otherwise."""
    if ctx.con is None:
        return
    for name in reversed(ctx.regions_added):
        ctx.cmd(b"region remove " + name)
    ctx.regions_added = []
    reset_fresh(ctx.con)
    snap = filter_snapshot(ctx.con)
    ok = is_fresh(snap)
    regions = ctx.cmd("region").s
    ctx.res.group = "restore"
    if ctx.repeat_saved == "> on":
        r = ctx.cmd("set repeat on").s
        back = ctx.cmd("get repeat").s == "> on"
        ctx.res.check("relaying turned back on", back, "set repeat on: %r" % r)
        if back:
            ctx.repeat_saved = None
    if ctx.name_saved is not None:
        ctx.cmd("set name " + ctx.name_saved)
        if ctx.res.expect("node name restored", ctx.cmd("get name").s, "> " + ctx.name_saved):
            ctx.name_saved = None
    ctx.res.check("filter left fresh", ok, repr(snap))
    ctx.res.check("regions left as found", regions == getattr(ctx, "region_initial", regions),
                  "now %r, was %r" % (regions, getattr(ctx, "region_initial", None)))
    if ok:
        time.sleep(SAVE_DELAY_S + 0.6)   # the fresh state is what the file holds
        ctx.dirty = False


def salvage(ctx):
    """After an interruption or a tool error on a serial port: a best-effort restore(), once more after a
    reconnect if the link closed (a `reboot` the tool typed may still run). main()'s warnings then name
    what is still not restored."""
    if ctx.native or not (ctx.dirty or ctx.regions_added or ctx.repeat_saved == "> on" or
                          ctx.name_saved is not None):
        return
    print("Restoring what the checks changed...", file=sys.stderr)
    for attempt in (1, 2):
        try:
            if attempt == 2 or ctx.con is None or not ctx.t.alive():
                ctx.t.stop()
                ctx.con = ctx.t.connect()
            restore(ctx)
            return
        except LinkClosed as e:
            if attempt == 2:
                print("Could not restore (LinkClosed: %s)." % e, file=sys.stderr)
        except (Exception, KeyboardInterrupt) as e:
            print("Could not restore (%s: %s)." % (type(e).__name__, e), file=sys.stderr)
            return


# ---------------------------------------------------------------- dispatch

def check_dispatch(ctx):
    res = ctx.res
    res.group = "dispatch"
    status = ctx.fresh_status()
    # {w}: the word, and its alias of 1.19.1-zephcore-f1, which answers exactly the same
    cases = [
        ("{w}", status, "the filter's status line"),
        ("{w}   ", status, "trailing spaces: args empty"),
        (" {w}", status, "leading space stripped by handleCommand"),
        ("   {w} list", "no rules", "leading spaces"),
        ("{w}   list", "no rules", "spaces after the word"),
        ("{w}x", "Unknown command", "not the filter command: the stock CLI"),
        ("{w}s list", "Unknown command", "not the filter command"),
        ("{w}\tlist", "Unknown command", "a tab is not the separator"),
        ("{w} bogus", USAGE, "the filter's usage line"),
        ("{w} ON", USAGE, "sub-commands are case-sensitive"),
        ("{w} status", USAGE, "a command of ZephCore's own filter"),
        ("{w} chan add", "Err - usage: filter chan add <name> [<psk-hex>]", "a usage reply names filter"),
        ("ab|{w}", "ab|" + status, "remote 'xx|' header reflected, rest dispatched"),
        ("ab|{w} list", "ab|no rules", "remote header"),
        ("ab|{w}x", "ab|Unknown command", "remote header, then the stock CLI"),
        ("ab| {w}", "ab|Unknown command", "no spaces skipped after the header"),
        ("{w}  deadpair   status", DEADPAIR_FRESH.format("off", ctx.caps[2]), "spaces between the words"),
    ]
    cases = [(line.format(w=w), want, why) for w in ("filter", "jfilter") for line, want, why in cases]
    cases += [(line, "Unknown command", "not the word or its alias") for line in
              ("FILTER", "Filter list", "JFILTER", "Jfilter list", "jjfilter", "j filter", "kfilter list")]
    for line, want, why in cases:
        res.expect("%r (%s)" % (line, why), ctx.cmd(line).s, want)
    got = ctx.cmd("", expect_reply=False).text
    res.check("blank line: no reply", got is None, "got %r" % got)

    # `region load`: an unindented name-like line ends the load uncommitted and runs as a command
    before = ctx.cmd("region").s
    ctx.cmd("region load")
    res.expect("'filter' ends `region load` and runs", ctx.cmd("filter").s, status)
    res.expect("region map unchanged after the aborted load", ctx.cmd("region").s, before)

    # the rest of the CLI
    v = ctx.cmd("ver").s or ""
    res.check("ver", " (Build: " in v, "got %r" % v)
    name = ctx.cmd("get name").s or ""
    res.check("get name", name.startswith("> "), "got %r" % name)
    orig = name[2:]
    probe = (orig[:20] + "-fc") if orig else "fc"
    ctx.name_saved = orig
    res.expect("set name", ctx.cmd("set name " + probe).s, "OK")
    res.expect("get name after set", ctx.cmd("get name").s, "> " + probe)
    res.expect("set name restored", ctx.cmd("set name " + orig).s, "OK")
    if res.expect("get name restored", ctx.cmd("get name").s, "> " + orig):
        ctx.name_saved = None
    res.expect("region listing", ctx.cmd("region").s, ctx.region_initial)
    nb = ctx.cmd("neighbors").s
    res.check("neighbors", nb is not None and nb != "Unknown command", "got %r" % nb)
    res.expect("filter still answers", ctx.cmd("filter").s, status)


# ---------------------------------------------------------------- replies

COUNTERS = [
    (re.compile(rb"\b(hits|pass)=\d+"), rb"\1=#"),
    (re.compile(rb"\bair=\d+s"), rb"air=#s"),
    (re.compile(rb"lim:\d+ abort:\d+ air:\d+s:\d+%"), rb"lim:# abort:# air:#s:#%"),
    (re.compile(rb"\b(\d+):\d+(?=( \d+:\d+)*$)"), rb"\1:#"),
    (re.compile(rb"\bcache \d+"), rb"cache #"),
    (re.compile(rb"\blimiter \d+; aborted \d+"), rb"limiter #; aborted #"),
    (re.compile(rb"pairs \d+(/\d+); dead \d+; refused req \d+ anon \d+; probes \d+; timed out \d+"), rb"pairs #\1"),
    (re.compile(rb"scored \d+; flagged \d+; dropped \d+"), rb"scored #; flagged #; dropped #"),
]


def without_counters(b):
    """A reply with every traffic counter blanked: on a live repeater packets keep arriving while the
    recorded sessions assume none."""
    for rx, rep in COUNTERS:
        b = rx.sub(rep, b)
    return b


def replay_steps(ctx, steps, label, fn=None):
    """Run session steps on the console (and on filter_native when given); returns (pass, fail)."""
    res = ctx.res
    ok_n = bad_n = 0
    for st in steps:
        if st[0] == "region":
            r = ctx.cmd(b"region put " + st[1])
            if r.s != "OK - (flood allowed)":
                res.check("%s: region put %r" % (label, st[1]), False, "got %r" % r.s)
                bad_n += 1
            else:
                if st[1] not in ctx.regions_added:
                    ctx.regions_added.append(st[1])
            if fn:
                fn.raw("region " + devlib.esc(st[1]))
            continue
        _, text, want, tag = st
        line = devlib.cli_line(text)
        got = ctx.cmd(line).text or b""
        if fn:
            fn.cli(text)
        if got == want:
            ok_n += 1
        elif not ctx.native and without_counters(got) == without_counters(want):
            ok_n += 1
            ctx.counter_only += 1
            ctx.log.note("counters differ (live traffic): %r vs recorded %r" % (got, want))
        else:
            bad_n += 1
            res.check("%s: %s%s" % (label, devlib.show(line), (" [%s]" % tag) if tag else ""), False,
                      "got %r, want %r" % (got, want))
    return ok_n, bad_n


def repeat_guard(ctx):
    """Serial: the replayed sessions add arbitrary drop rules (`filter add` alone drops everything), so
    the repeater stops relaying while they run (`set repeat off`), and relays again at the end."""
    if ctx.native:
        return True
    if ctx.args.keep_repeating:
        ctx.res.skip("%s on a live repeater" % ctx.res.group, "--keep-repeating: these sessions install drop rules")
        return False
    if ctx.repeat_saved is None:
        ctx.repeat_saved = ctx.cmd("get repeat").s
        if ctx.repeat_saved == "> on":
            r = ctx.cmd("set repeat off").s
            ctx.res.info("relaying", "turned off for the replayed sessions (%r); turned back on at the end" % r)
    return True


def fresh_for_replay(ctx):
    if ctx.native and ctx.args.reset == "boot":
        ctx.fresh_boot()
    else:
        ctx.dirty = True
        for name in reversed(ctx.regions_added):
            ctx.cmd(b"region remove " + name)
        ctx.regions_added = []
        reset_fresh(ctx.con)
    ctx.dirty = True


def check_replies(ctx):
    res = ctx.res
    res.group = "replies"
    if not repeat_guard(ctx):
        return
    user_regions = ctx.region_initial not in ("*^ F\n", "*^ \n")
    total_ok = total_bad = 0
    full = partial = skipped = other_cap = 0
    for path in devlib.all_sessions():
        entries = devlib.sessions.load(path)
        name = str(path.relative_to(devlib.SESSION_DIR))
        cap = devlib.session_capacity(entries, name)
        if cap != ctx.caps:
            other_cap += 1          # recorded at another capacity: its replies name other limits
            continue
        steps, stop = session_prefix(entries)
        if not any(s[0] == "cli" for s in steps):
            skipped += 1
            res.skip(name, "no replayable prefix (stops at: %s)" % stop)
            continue
        uses_regions = any(s[0] == "region" or b"region=" in s[1] for s in steps if s[0] in ("cli", "region"))
        if uses_regions and user_regions:
            skipped += 1
            res.skip(name, "the repeater has regions defined; region names would resolve differently")
            continue
        fresh_for_replay(ctx)
        fn = ctx.fn() if (ctx.native and ctx.args.reset == "boot") else None
        ok_n, bad_n = replay_steps(ctx, steps, name, fn)
        total_ok += ok_n
        total_bad += bad_n
        if stop == "end":
            full += 1
        else:
            partial += 1
        ncli = sum(1 for s in steps if s[0] == "cli")
        res.check("%s: %d commands%s" % (name, ncli, "" if stop == "end" else " (prefix; stops at %s)" % stop),
                  bad_n == 0, "%d of %d replies differ" % (bad_n, ncli))
        if fn:
            # the file the firmware saved for these commands, against filter_native's
            fn.raw("flush")
            want = fn.cfg()
            fn.close()
            ctx.wait_saved()
            ctx.t.stop()
            got = ctx.t.file_get()
            res.check("%s: saved file equals filter_native's" % name, got == want,
                      "got %s, want %s" % (got.hex() if got else got, want.hex() if want else want))
            ctx.boot()
    res.info("summary", "capacity %d/%d/%d/%d: %d sessions whole, %d as a prefix, %d skipped (no replayable "
             "prefix), %d not replayed (recorded at another capacity); %d replies equal, %d differ" %
             (ctx.caps + (full, partial, skipped, other_cap, total_ok, total_bad)))
    if full + partial == 0:
        res.skip("recorded sessions", "none recorded at this device's capacity %d/%d/%d/%d" % ctx.caps)
    if ctx.counter_only:
        res.info("live traffic", "%d of the equal replies differed only in traffic counters (see the log)"
                 % ctx.counter_only)


def check_generated(ctx):
    res = ctx.res
    res.group = "generated"
    if not ctx.fn_exe:
        res.skip("generated sequences", "no filter_native at this capacity (tests/differential/build.py)")
        return
    if not repeat_guard(ctx):
        return
    import fuzzgen
    total = bad = 0
    # the device does not show its bucket size, and no command depends on it
    capacity = ctx.caps[:2] + fuzzgen.DEFAULT_CAPACITY[2:3] + ctx.caps[2:]
    for seed in range(ctx.args.gen_seeds):
        lines = fuzzgen.flatten(fuzzgen.generate(1000 + seed, capacity=capacity))
        items = devlib.sessions.items(devlib.sessions.parse("\n".join(
            "> " + x for x in lines if not x.startswith("#!"))))
        fresh_for_replay(ctx)
        fn = ctx.fn()
        steps = []
        for it in items:
            verb, _, rest = it.partition(" ")
            if verb == "region":
                try:
                    name = devlib.unesc(rest)
                except ValueError:
                    continue
                if fn.raw(it).startswith("ok"):
                    steps.append(("region", name))
                continue
            if verb != "cli":
                continue
            try:
                text = devlib.unesc(rest)
            except ValueError:
                continue
            if not devlib.typeable(text):
                continue
            resp = fn.raw(it)
            if not resp.startswith("ok"):
                continue
            steps.append(("cli", text, devlib.unesc(resp[3:]) if len(resp) > 2 else b"", None))
        fn.close()
        ok_n, bad_n = replay_steps(ctx, steps, "seed %d" % (1000 + seed))
        total += ok_n + bad_n
        bad += bad_n
    res.check("%d generated commands over %d sequences" % (total, ctx.args.gen_seeds), bad == 0,
              "%d replies differ from filter_native" % bad)


# ---------------------------------------------------------------- persistence

EDITS = [
    "filter on",
    "filter add type=advert",
    "filter add chan=#test sender=^bob throttle=60",
    'filter add type=txt,data route=flood hops=[2,*] len=(10,100) snr=[*,-8.6] text="^RX in place"',
    "filter add path=^a1>b2c3$ hsize=2,3 prob=25 action=forward",
    "filter add chanhash=1f region=unscoped",
    "filter chan add priv 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
    "filter add chan=priv,Public sender=^Spam|^Bot[0-9]+$",
    "filter disable 1",
    "filter move 3 0",
    "filter ratelimit advert 48",
    "filter off",
]


def run_fn(ctx, lines):
    fn = ctx.fn()
    for l in lines:
        fn.cli(l[len("filter "):].encode() if l.startswith("filter ") else b"")
    fn.raw("flush")
    data = fn.cfg()
    fn.close()
    return data


def check_persist(ctx):
    res = ctx.res
    res.group = "persist"
    if ctx.native:
        persist_native(ctx)
    else:
        persist_serial(ctx)


def persist_native(ctx):
    res = ctx.res
    t = ctx.t
    fresh_file = None
    if ctx.fn_exe:
        fn = ctx.fn()
        fn.raw("flush")
        fresh_file = fn.cfg()
        fn.close()

    # first boot: Public is provisioned and saved about 3 s after boot, with no command
    t.stop()
    t.file_rm()
    mark = t.out_mark()
    ctx.boot()
    time.sleep(SAVE_DELAY_S + 0.8)
    saves = t.saves_since(mark)
    res.check("first boot saves once, unprompted", len(saves) == 1, "saves at uptime %r ms" % saves)
    # RepeaterMesh::begin() loads the filter and logs "RepeaterMesh started" at the same uptime
    began = next((t.log_uptime_ms(l) for _, l in t.out_since(mark) if "RepeaterMesh started" in l), None)
    if saves and began is not None:
        res.check("first-boot save 3000 ms after the load (+1 tick)", 3000 <= saves[0] - began <= 3060,
                  "load at %r ms, save at %r ms" % (began, saves[0]))
    t.stop()
    got = t.file_get()
    if fresh_file is not None:
        res.check("first-boot file equals filter_native's", got == fresh_file,
                  "got %s" % (got.hex() if got else got))
    res.check("first-boot file: filter off, no rules, Public (PARITY #13)",
              got is not None and got[:4] == bytes([7, 0, 0, 1]), "file %r" % (got.hex() if got else got))
    ctx.boot()
    res.expect("first boot status: the filter is off (PARITY #13)", ctx.cmd("filter").s, ctx.fresh_status())
    res.expect("first boot channels", ctx.cmd("filter chan list").s, "0:Public:11")

    # delay measured on the firmware's own clock: CLI log line to save log line
    mark = t.out_mark()
    r = ctx.cmd("filter add type=advert")
    ctx.wait_saved()
    lines = t.out_since(mark)
    t_cmd = next((t.log_uptime_ms(l) for _, l in lines if "CLI cmd" in l and "filter add" in l), None)
    saves = t.saves_since(mark)
    if t_cmd is None or len(saves) != 1:
        res.check("save follows the edit by 3000 ms", False, "cmd at %r, saves %r" % (t_cmd, saves))
    else:
        d = saves[0] - t_cmd
        res.check("save follows the edit by 3000 ms (uptime clock, +1 tick)", 3000 <= d <= 3060,
                  "%.0f ms" % d)
        res.info("save delay", "%.0f ms after the command on the firmware clock" % d)

    # burst: the deadline follows the latest edit; one write
    mark = t.out_mark()
    burst_uptimes = []
    for i in range(5):
        ctx.cmd("filter add type=txt hops=%d" % i)
        time.sleep(0.8)
    lines = t.out_since(mark)
    burst_uptimes = [t.log_uptime_ms(l) for _, l in lines if "CLI cmd" in l and "filter add" in l]
    time.sleep(SAVE_DELAY_S + 0.6)
    saves = t.saves_since(mark)
    res.check("a burst of 5 edits 0.8 s apart is written once", len(saves) == 1, "saves %r" % saves)
    if saves and burst_uptimes:
        d = saves[0] - burst_uptimes[-1]
        res.check("burst saved 3000 ms after its latest edit", 3000 <= d <= 3060, "%.0f ms" % d)

    # what writes and what does not (the filter is still off, as on a first boot)
    quiet_cmds = ["filter", "filter list", "filter get 0", "filter stats", "filter stats reset",
                  "filter ratelimit", "filter ratelimit clear", "filter chan", "filter chan list", "filter off",
                  "filter deadpair", "filter deadpair off", "filter deadpair clear", "filter spam", "filter spam reset"]
    mark = t.out_mark()
    for c in quiet_cmds:
        ctx.cmd(c)
    time.sleep(SAVE_DELAY_S + 0.6)
    res.check("show commands, stats, dead-pair and spam resets, ratelimit clear and a no-op `off` write nothing",
              t.saves_since(mark) == [], "saves %r" % t.saves_since(mark))
    mark = t.out_mark()
    rr = ctx.cmd("filter on")
    time.sleep(SAVE_DELAY_S + 0.6)
    res.check("`filter on` from the default off is an edit and writes once (PARITY #13)",
              rr.s == "OK - filter on" and len(t.saves_since(mark)) == 1,
              "reply %r, saves %r" % (rr.s, t.saves_since(mark)))
    mark = t.out_mark()
    ctx.cmd("filter on")
    time.sleep(SAVE_DELAY_S + 0.6)
    res.check("a no-op `on` writes nothing", t.saves_since(mark) == [], "saves %r" % t.saves_since(mark))
    t.stop()
    ctx.boot()
    st = parse_status(ctx.cmd("filter").s)
    res.check("`filter on` survives a power cycle", st is not None and st["on"] is True, repr(st))
    for c, why in (("filter add foo=bar", "a rejected add"), ("filter ratelimit advert 0", "window set to its value"),
                   ("filter enable 0", "enabling an enabled rule"), ("filter deadpair on", "`deadpair on`"),
                   ("filter insert 0 src=7 type=msg", "a rejected insert"),
                   ("filter replace 0 type=advert src=7a,7b type=msg", "a replaced rule")):
        mark = t.out_mark()
        rr = ctx.cmd(c)
        time.sleep(SAVE_DELAY_S + 0.6)
        res.check("%s is an edit and writes once (PARITY 'same on purpose')" % why,
                  len(t.saves_since(mark)) == 1, "reply %r, saves %r" % (rr.s, t.saves_since(mark)))

    # the power-cut boundary, by bisection on the wall clock
    def survives(delay):
        t.stop()
        t.file_rm()
        ctx.boot()
        time.sleep(0.05)
        t0 = ctx.cmd("filter add type=ack").t_reply
        time.sleep(max(0.0, delay - (time.monotonic() - t0)))
        t.stop()
        ctx.boot()
        lst = ctx.cmd("filter list").s
        return lst == "0: drop type=ack"

    lo, hi = 2.0, 4.0
    lo_ok, hi_ok = survives(lo), survives(hi)
    res.check("power cut 2.0 s after an edit loses it", not lo_ok, "edit survived")
    res.check("power cut 4.0 s after an edit keeps it", hi_ok, "edit lost")
    if not lo_ok and hi_ok:
        for _ in range(6):
            mid = (lo + hi) / 2
            if survives(mid):
                hi = mid
            else:
                lo = mid
        res.info("power-cut boundary", "between %.3f and %.3f s after the edit's reply (documented: about 3 s)"
                 % (lo, hi))
        res.check("power-cut boundary within 3.0 s +- 0.15 s", 2.85 <= lo and hi <= 3.15,
                  "boundary %.3f..%.3f s" % (lo, hi))

    persist_full_volume(ctx)

    # saved bytes against filter_native, for a varied set of edits
    if not ctx.fn_exe:
        res.skip("saved bytes equal filter_native's", "filter_native not found")
        return
    t.stop()
    t.file_rm()
    ctx.boot()
    for l in EDITS:
        ctx.cmd(l)
    ctx.wait_saved()
    t.stop()
    got = t.file_get()
    want = run_fn(ctx, EDITS)
    res.check("saved bytes equal filter_native's for the same %d commands" % len(EDITS), got == want,
              "got %s, want %s" % (got.hex() if got else got, want.hex() if want else want))
    ctx.boot()
    snap = filter_snapshot(ctx.con)
    res.check("state after reload is the edited state", snap["on"] is False and snap["hours"] == 48 and
              len(snap["rules"]) == 6, repr(snap))
    ctx.dirty = True


def persist_full_volume(ctx):
    """A save that fails because the volume is full: logged, not retried, the old file left whole, the
    edit lost at the next boot; a later edit tries again (docs/FILTER.md: a failed save)."""
    res = ctx.res
    t = ctx.t
    ctx.fresh_boot()
    n_rules = min(22, ctx.caps[0] - 1)        # leaves room for the edit; never stored inline by littlefs
    for i in range(n_rules):
        ctx.cmd("filter add type=txt hops=%d hsize=4" % i)
    ctx.wait_saved()
    t.stop()
    before = t.file_get()
    n = 0
    while n < 200:
        t.file_put(b"\xa5" * 4000, "/junk%03d" % n)
        n += 1
        if int(t.df()["total"]) - int(t.df()["used"]) <= 1:
            break
    for _ in range(3):                         # until the last write did not fit
        try:
            t.file_put(b"\xa5" * 4000, "/junk%03d" % n)
            n += 1
        except CheckError:
            break
    df = t.df()
    res.info("full volume", "%d junk files; %s of %s blocks in use" % (n, df["used"], df["total"]))
    mark = t.out_mark()
    ctx.boot()
    ctx.cmd("filter add type=advert hsize=4")
    time.sleep(SAVE_DELAY_S + 1.0)
    errs = [l for _, l in t.out_since(mark) if "<err>" in l and "filter:" in l]
    res.check("a save that does not fit is logged as an error", len(errs) == 1 and not t.saves_since(mark),
              "errors %r, saves %r" % (errs, t.saves_since(mark)))
    time.sleep(6)
    errs2 = [l for _, l in t.out_since(mark) if "<err>" in l and "filter:" in l]
    res.check("and not retried", len(errs2) == len(errs), "errors %r" % errs2)
    st = parse_status(ctx.cmd("filter").s)
    res.check("the edit stays in RAM", st is not None and st["rules"] == n_rules + 1, repr(st))
    ctx.cmd("filter ratelimit advert 0")
    time.sleep(SAVE_DELAY_S + 1.0)
    errs3 = [l for _, l in t.out_since(mark) if "<err>" in l and "filter:" in l]
    res.check("a later edit (window set to its value) tries again", len(errs3) == len(errs2) + 1, repr(errs3))
    t.stop()
    res.check("the old file is left whole", t.file_get() == before, "file changed")
    ctx.boot()
    st = parse_status(ctx.cmd("filter").s)
    res.check("the unsaved edit is gone after a power cycle", st is not None and st["rules"] == n_rules,
              repr(st))
    t.stop()
    for i in range(n):
        t.file_rm("/junk%03d" % i)


def persist_serial(ctx):
    res = ctx.res
    res.info("method", "restarts use the `reboot` command, which runs 2 s after it is typed; there is no "
             "power cut and no flash access on a serial port")
    logs_on_console = any("Saved filter" in l for _, l in ctx.con.logs)
    ctx.dirty = True
    reset_fresh(ctx.con)
    time.sleep(SAVE_DELAY_S + 0.6)
    r = ctx.cmd("filter on").s
    time.sleep(SAVE_DELAY_S + 0.6)
    ctx.restart()
    st = parse_status(ctx.cmd("filter").s)
    res.check("`filter on` survives `reboot` typed 3.6 s later (PARITY #13: saved like any setting)",
              r == "OK - filter on" and st is not None and st["on"] is True, "reply %r, status %r" % (r, st))

    # burst / no-write commands: only observable when the firmware logs to this console
    if logs_on_console:
        mark = len(ctx.con.logs)
        for i in range(5):
            ctx.cmd("filter add type=txt hsize=4 hops=%d" % i)
            time.sleep(0.8)
        time.sleep(SAVE_DELAY_S + 0.6)
        ctx.con.drain()
        saves = [l for _, l in ctx.con.logs[mark:] if "Saved filter" in l]
        res.check("a burst of 5 edits is written once (console log)", len(saves) == 1, repr(saves))
    else:
        res.skip("one write per burst", "the firmware does not log to this console (release builds log "
                 "nothing); observable on the native build")


# ---------------------------------------------------------------- `reboot` with a save pending

def paste(ctx, lines):
    """Lines sent in one go, as a terminal pastes them, the last of which ends the link. Returns the console text."""
    con = ctx.con
    text = con.drain(quiet=0.05)
    data = b"".join(l.encode() + b"\r" for l in lines)
    try:
        for i in range(0, len(data), 64):
            con.send_raw(data[i:i + 64])
            while con.pump(0.0):
                pass
        end = time.monotonic() + 15
        while time.monotonic() < end:
            con.pump(0.1)
    except LinkClosed:
        pass
    return text + con.clean


def check_flush(ctx):
    """RepeaterMesh::flushPendingWrites(): a clean reboot writes the filter's pending save first."""
    res = ctx.res
    res.group = "flush"
    t = ctx.t
    ctx.dirty = True

    def fresh():
        if ctx.native:
            ctx.fresh_boot()
        else:
            reset_fresh(ctx.con)
        ctx.wait_saved()

    def restart(before=()):
        """`reboot`, then the lines of `before` within its 2 s; the state after the boot, and the writes since."""
        mark = t.out_mark() if ctx.native else None
        if not ctx.native:
            if before:
                raise CheckError("not on a serial port")
            ctx.restart()
            return filter_snapshot(ctx.con), None
        r = ctx.cmd("reboot")
        for c in before:
            ctx.cmd(c)
        if r.s != "OK - rebooting" or not t.wait_exit(8):
            res.check("`reboot` restarts the firmware", False, repr(r.s))
        saves = t.saves_since(mark)
        ctx.boot()
        return filter_snapshot(ctx.con), saves

    for wait, writes in ((0.0, 1), (1.5, 1), (3.6, 0)):
        fresh()
        t0 = ctx.cmd("filter add type=ack hsize=4").t_reply
        time.sleep(max(0.0, wait - (time.monotonic() - t0)))    # measured from the reply, not the drain
        snap, saves = restart()
        res.check("`reboot` %.1f s after an edit keeps it" % wait, snap["rules"] == ["0: drop type=ack hsize=4"], repr(snap))
        if saves is not None:
            res.check("and writes %s" % ("once" if writes else "nothing more"), len(saves) == writes, "saves %r" % saves)

    fresh()
    ctx.cmd("filter on")
    ctx.cmd("filter add type=advert hsize=4")
    ctx.wait_saved()
    for c in ("filter disable 0", "filter chan add #flushed", "filter ratelimit advert 5", "filter deadpair on",
              "filter add type=path hsize=4", "filter add type=ack hsize=4", "filter disable 2", "filter off",
              "filter enable all"):
        ctx.cmd(c)
    want = filter_snapshot(ctx.con)
    res.check("`filter enable all` enables every rule and switches the filter on", want["on"] is True and want["rules"] ==
              ["0: drop type=advert hsize=4", "1: drop type=path hsize=4", "2: drop type=ack hsize=4"], repr(want))
    snap, saves = restart()
    res.expect("edits, their save, more edits, and `reboot`: everything is kept", snap, want)
    if saves is not None:
        res.check("the later edits are written once", len(saves) == 1, "saves %r" % saves)
        _, saves = restart()
        res.check("`reboot` with nothing to save writes nothing", saves == [], "saves %r" % saves)

    fresh()
    script = ["filter clear", "filter chan add #pasted", "filter ratelimit advert 48", "filter deadpair on", "filter on"]
    script += ["filter add type=txt hsize=4 hops=%d" % i for i in range(ctx.caps[0] - 1)]
    script += ["filter add chan=#pasted text=^x|y$", "reboot"]
    if ctx.native:
        text = paste(ctx, script)
        exited = t.wait_exit(8)
        ctx.boot()
    else:
        text = paste(ctx, script)
        exited = True
        t.stop()
        time.sleep(4)
        ctx.con = t.connect()
    res.check("a pasted script of %d lines that ends in `reboot`: every line answered OK" % len(script),
              exited and text.count(b"  -> OK") == len(script), "%d of %d" % (text.count(b"  -> OK"), len(script)))
    snap = filter_snapshot(ctx.con)
    rules = ["%d: drop type=txt hops=[%d,%d] hsize=4" % (i, i, i) for i in range(ctx.caps[0] - 1)]
    rules += ["%d: drop chan=#pasted text=^x|y$" % (ctx.caps[0] - 1)]
    res.check("and all of it is kept", snap["on"] is True and snap["hours"] == 48 and snap["deadpair"] and
              snap["rules"] == rules and [c.split(":")[1] for c in snap["chans"]] == ["Public", "#pasted"], repr(snap))

    if ctx.native:
        fresh()
        ctx.cmd("filter add type=ack hsize=4")
        snap, saves = restart(["filter add type=path hsize=4", "filter on"])
        res.check("edits typed between `reboot` and the restart are kept too", snap["on"] is True and
                  snap["rules"] == ["0: drop type=ack hsize=4", "1: drop type=path hsize=4"], repr(snap))
        res.check("in one write", len(saves) == 1, "saves %r" % saves)


# ---------------------------------------------------------------- dead pairs, spam scorer, insert, replace, src=, rssi=

DEADPAIR_FRESH = "{}; pairs 0/{}; dead 0; refused req 0 anon 0; probes 0; timed out 0"
SPAM_FRESH = "spam {}; threshold {}; scored 0; flagged 0; dropped 0"
SRC_ONLY = "Err - src= only matches req/response/msg/path traffic"

# (command, reply), from FilterCli.cpp; None: filter_native's reply alone. Run in order on a fresh filter.
DEADPAIR_REPLIES = [
    ("deadpair", DEADPAIR_FRESH.format("off", "{slots}")),
    ("deadpair status", DEADPAIR_FRESH.format("off", "{slots}")),
    ("deadpair on", "OK - deadpair on"),
    ("deadpair", DEADPAIR_FRESH.format("on", "{slots}")),
    ("deadpair clear", "OK - deadpair cleared"),
    ("deadpair off", "OK - deadpair off"),
    ("deadpair ON", DEADPAIR_USAGE),
    ("deadpair on now", DEADPAIR_USAGE),
    ("deadpair status x", DEADPAIR_USAGE),
    ("deadpair dead", DEADPAIR_USAGE),
    ("deadpairs", USAGE),
]
SPAM_REPLIES = [
    ("spam", SPAM_FRESH.format("off", 80)),
    ("spam shadow", "OK - spam shadow"),
    ("spam", SPAM_FRESH.format("shadow", 80) + "; warming up 6h"),
    ("spam drop", "OK - spam drop"),
    ("spam threshold 1", "OK - spam threshold 1"),
    ("spam", SPAM_FRESH.format("drop", 1) + "; warming up 6h"),
    ("spam threshold 100", "OK - spam threshold 100"),
    ("spam threshold 0", "Err - threshold must be 1..100"),
    ("spam threshold 101", "Err - threshold must be 1..100"),
    ("spam threshold", "Err - threshold must be 1..100"),
    ("spam threshold 7x", "Err - threshold must be 1..100"),
    ("spam threshold 70 x", SPAM_USAGE),
    ("spam reset", "OK - spam counters reset"),
    ("spam reset x", SPAM_USAGE),
    ("spam status", SPAM_USAGE),
    ("spam DROP", SPAM_USAGE),
    ("spam off", "OK - spam off"),
    ("spam", SPAM_FRESH.format("off", 100)),
    ("spam threshold 80", "OK - spam threshold 80"),
]
EDIT_REPLIES = [
    ("insert", "Err - rule index required"),
    ("insert x type=ack", "Err - rule index required"),
    ("insert 1 type=ack", "Err - insert index must be 0..0"),
    ("insert 0 type=ack", "OK - rule 0 inserted"),
    ("insert 0 type=msg", "OK - rule 0 inserted"),
    ("insert 1 type=path action=forward", "OK - rule 1 inserted"),
    ("insert 3 type=req", "OK - rule 3 inserted"),
    ("insert 5 type=req", "Err - insert index must be 0..4"),
    ("insert 2 type=nope", None),
    ("insert 0 chan=#ins type=ack", "Err - sender=/text=/chan= only match group traffic"),
    ("chan list", "0:Public:11"),
    ("list", "0: drop type=msg\n1: forward type=path\n2: drop type=ack\n3: drop type=req"),
    ("replace", "Err - rule index required"),
    ("replace 4 type=req", "Err - no such rule"),
    ("replace 1 type=response hops=2", "OK - rule 1 replaced"),
    ("get 1", "drop type=response hops=[2,2] hits=0 air=0s"),
    ("disable 1", "OK - rule 1 disabled"),
    ("replace 1 type=data", "OK - rule 1 replaced"),
    ("get 1", "drop type=data hits=0 air=0s"),
    ("replace 1 chan=#rep prob=0", None),
    ("chan list", "0:Public:11"),
    ("get 1", "drop type=data hits=0 air=0s"),
    ("replace 0", "OK - rule 0 replaced"),
    ("get 0", "drop hits=0 air=0s"),
    ("clear", "OK - rules cleared (chans kept)"),
]
CONDITION_REPLIES = [
    ("add type=req src=AA,0b", "OK - rule 0 added"),
    ("list", "0: drop type=req src=AA,0B"),
    ("replace 0 src=01,02,03,04 type=advert,msg", "OK - rule 0 replaced"),
    ("list", "0: drop type=advert,msg src=01,02,03,04"),
    ("replace 0 src=01,02 src=ff", "OK - rule 0 replaced"),
    ("list", "0: drop src=FF"),
    ("add src=01,02,03,04,05", "Err - src takes at most 4 entries"),
    ("add src=", "Err - src entries must be 2 hex chars"),
    ("add src=a", "Err - src entries must be 2 hex chars"),
    ("add src=aab", "Err - src entries must be 2 hex chars"),
    ("add src=aa,", "Err - src entries must be 2 hex chars"),
    ("add src=0x", "Err - src entries must be 2 hex chars"),
    ("add src=aa type=advert", SRC_ONLY),
    ("add src=aa chanhash=11", SRC_ONLY),
    ("add src=aa text=x", SRC_ONLY),
    ("replace 0 rssi=-90", "OK - rule 0 replaced"),
    ("list", "0: drop rssi=[-90,-90]"),
    ("replace 0 rssi=(-100,-80] src=7f snr=-3", "OK - rule 0 replaced"),
    ("list", "0: drop snr=[-3.00,-3.00] src=7F rssi=(-100,-80]"),
    ("replace 0 rssi=(-100,-80) region=unscoped", "OK - rule 0 replaced"),
    ("list", "0: drop rssi=(-100,-80) region=unscoped"),
    ("replace 0 rssi=[*,-95) type=txt text=x", "OK - rule 0 replaced"),
    ("list", "0: drop type=txt rssi=[*,-95) text=x"),
    ("replace 0 rssi=(*,*) type=ack", "OK - rule 0 replaced"),
    ("list", "0: drop type=ack"),
    ("replace 0 rssi=-90.5", "Err - bad rssi interval"),
    ("replace 0 rssi=[-40000,0]", "Err - bad rssi interval"),
    ("replace 0 rssi=", "Err - bad rssi interval"),
    ("replace 0 rssi=[-90]", "Err - bad rssi interval"),
    ("get 0", "drop type=ack hits=0 air=0s"),
]
# Rules at their longest: `list` and `get` cut them.
LONG_REPLIES = [
    ("replace 0 type=req,response,msg,path route=flood hops=(1,12) len=[10,184] snr=[-20.25,10.5] "
     "path=^a1b2c3d4>e5f6a7b8>c9d0e1f2$ hsize=2,3 src=01,02,03,04 rssi=[-120,-20) prob=50",
     "OK - rule 0 replaced"),
    ("list", None),
    ("get 0", None),
    ("replace 0 type=req,response,msg,path route=direct len=[10,184] snr=[-20.25,10.5] src=01,02,03,04 "
     "rssi=[-120,-20) region=unscoped prob=50 throttle=65535", "OK - rule 0 replaced"),
    ("list", None),
    ("get 0", None),
]
EXTRA_EDITS = [
    "filter clear", "filter add type=msg src=0a", "filter add type=advert hsize=4",
    "filter add type=txt rssi=[*,-100] action=forward", "filter disable 2",
    "filter insert 0 type=req src=01,02,ff rssi=(-90,-20)", "filter add rssi=-90 chan=#extra",
    "filter move 1 3", "filter replace 1 type=ack hsize=4", "filter deadpair on",
]
SPAM_EDITS = ["filter spam drop", "filter spam threshold 70"]


def check_extras(ctx):
    res = ctx.res
    res.group = "extras"
    ctx.dirty = True
    if ctx.native:
        ctx.fresh_boot()
    else:
        reset_fresh(ctx.con)
    fn = ctx.fn()
    scorer = ctx.caps[3]
    longest = 0
    tables = DEADPAIR_REPLIES + (SPAM_REPLIES if scorer else [(c, NO_SCORER) for c, _ in SPAM_REPLIES])
    for cmd, want in tables + EDIT_REPLIES + CONDITION_REPLIES + LONG_REPLIES:
        got = ctx.cmd("filter " + cmd).s
        longest = max(longest, len(got or ""))
        if want is not None:
            res.expect("%r" % cmd, got, want.replace("{slots}", str(ctx.caps[2])))
        if fn:
            model = fn.cli(cmd.encode()).decode("latin-1")
            if got != model or want is None:
                res.expect("%r: filter_native's reply" % cmd, got, model)
    if fn:
        fn.close()
    res.check("no reply above %d characters" % REPLY_MAX, longest <= REPLY_MAX, "%d" % longest)

    edits = EXTRA_EDITS + (SPAM_EDITS if scorer else [])
    refused = [c for c in edits if not (ctx.cmd(c).s or "").startswith("OK")]
    res.expect("edits accepted", refused, [])
    before = filter_snapshot(ctx.con)
    res.expect("settings after the edits", (before["deadpair"], before["spam"], before["rules"]),
               (True, ("drop", 70) if scorer else devlib.SPAM_DEFAULT,
                ["0: drop type=req src=01,02,FF rssi=(-90,-20)", "1: drop type=ack hsize=4",
                 "2: disabled forward type=txt rssi=[*,-100]", "3: drop type=msg src=0A",
                 "4: drop chan=#extra rssi=[-90,-90]"]))
    ctx.wait_saved()

    def saved(label, snap, lines):
        ctx.t.stop()
        data = ctx.t.file_get()
        ctx.boot()
        res.expect("%s: saved header, extension block, and enabled bytes" % label, file_errors(data, snap), [])
        if ctx.fn_exe:
            res.check("%s: saved bytes equal filter_native's" % label, data == run_fn(ctx, lines),
                      "got %s" % (data and data.hex()))
        return data

    if ctx.native:
        saved("extras", before, edits)
    else:
        ctx.restart()
    res.expect("the same settings after a restart", dict(filter_snapshot(ctx.con), status=None),
               dict(before, status=None))
    if scorer:
        res.expect("the scorer warms up again", ctx.cmd("filter spam").s,
                   SPAM_FRESH.format("drop", 70) + "; warming up 6h")

    # all of it back at the defaults: the file has no extension block, as one of 1.19.1-zephcore-f1
    back = ["filter deadpair off", "filter replace 0 type=req", "filter del 2", "filter del 2", "filter del 2"]
    back += ["filter spam off", "filter spam threshold 80"] if scorer else []
    for c in back:
        ctx.cmd(c)
    ctx.wait_saved()
    snap = filter_snapshot(ctx.con)
    if ctx.native:
        data = saved("back at the defaults", snap, edits + back)
        res.expect("back at the defaults: no extension block", len(data or b""), 7 + 2 * 190 + 2 * 50)
    else:
        ctx.restart()
    res.expect("the same after another restart", dict(filter_snapshot(ctx.con), status=None), dict(snap, status=None))

    if ctx.native and not scorer:
        # a file from a build with the scorer: its setting is kept for the next such build
        ctx.t.stop()
        kept = devlib.settings_block(spam=("shadow", 33))
        ctx.t.file_put(devlib.cfgcodec.split(ctx.t.file_get())[0] + kept)
        ctx.boot()
        ctx.cmd("filter ratelimit advert 7")
        ctx.wait_saved()
        ctx.t.stop()
        res.expect("no scorer: a saved mode and threshold are kept", devlib.cfgcodec.split(ctx.t.file_get())[1].hex(),
                   kept.hex())
        ctx.boot()


# ---------------------------------------------------------------- capacity

def capacity_commands(caps):
    rules, chans = caps[:2]
    cmds = []
    names = []
    for i in range(1, chans):
        if i % 3 == 0:
            name = "priv chan %02d" % i            # 13 bytes, a space, a 32-byte key
            psk = "%02x" % i * 32
            cmds.append('filter chan add "%s" %s' % (name, psk))
        elif i % 3 == 1:
            name = "#cap-channel-%02d" % i          # 15 bytes: the name limit
            cmds.append("filter chan add %s" % name)
        else:
            name = "16key-chan-%02d" % i
            cmds.append("filter chan add %s %s" % (name, "%02x" % (i + 100) * 16))
        names.append(name)
    for i in range(rules):
        ch = names[i % len(names)] if names else "Public"
        chq = '"%s"' % ch if " " in ch else ch
        if i % 2 == 0:
            sender = ("^S%02d" % i + "abcdefghijk$|^Tuvwxyz012345").ljust(31, "Z")[:31]
            text = ("^T%02d" % i + "abcdefghijklmnop|qrstuvwxyz0123456|789ABCDEFGHIJKLMN").ljust(63, "Q")[:63]
            c = "filter add sender=%s text=%s path=^a1b2c3d4>e5f6a7b8>c9d0e1f2>a3b4c5%02x hsize=4 chan=%s" % (
                sender, text, i, chq)
        elif i % 4 == 1:
            c = ("filter add type=req,response,msg,path route=flood hops=(2,%d) len=[10,184] snr=[-20.25,10.5] "
                 "hsize=4 src=%02x,a1,a2,a3 rssi=[-120,-%d) prob=%d throttle=65535 action=forward"
                 % (i + 3, i, i + 1, i % 100 + 1))
        else:
            c = ("filter add type=advert,txt,data,msg,ack,req,response,path route=flood hops=(2,%d) "
                 "len=[10,184] snr=[-20.25,10.5] hsize=4 chanhash=%02x prob=%d throttle=65535 action=forward"
                 % (i + 3, i, i % 100 + 1))
        cmds.append(c)
    return cmds


def check_capacity(ctx):
    res = ctx.res
    res.group = "capacity"
    rules, chans = ctx.caps[:2]
    ctx.dirty = True
    if ctx.native:
        ctx.fresh_boot()
    else:
        reset_fresh(ctx.con)
    cmds = capacity_commands(ctx.caps) + ["filter deadpair on"]
    if ctx.caps[3]:
        cmds += ["filter spam drop", "filter spam threshold 100"]
    bad = []
    for i, c in enumerate(cmds):
        assert len(c) - len("filter ") <= 184, c
        r = ctx.cmd(c).s or ""
        if not r.startswith("OK"):
            bad.append((c, r))
        if i == chans - 2:
            # channel store full, rule list not yet
            res.expect("`filter chan add` on a full store", ctx.cmd("filter chan add #one-more").s,
                       "Err - bad psk or store full")
            res.expect("`filter add chan=#new` on a full store", ctx.cmd("filter add chan=#one-more hsize=4").s,
                       "Err - chan store full")
    res.check("%d channel and %d rule commands and the two switches accepted" % (chans - 1, rules), not bad,
              repr(bad[:3]))
    st = parse_status(ctx.cmd("filter").s)
    res.check("store full", st and st["rules"] == rules and st["chans"] == chans, repr(st))
    res.expect("one rule more is refused", ctx.cmd("filter add type=advert hsize=4").s, "Err - rule list full")
    before = filter_snapshot(ctx.con)
    gets = [ctx.cmd("filter get %d" % i).s for i in range(rules)]
    ctx.wait_saved()
    if ctx.native:
        ctx.t.stop()
        data = ctx.t.file_get()
        size = len(data) if data else 0
        exts = [e for e in map(devlib.rule_ext, before["rules"]) if e]
        res.expect("rules with src= and rssi=", len(exts), len(range(1, rules, 4)))
        ext = devlib.settings_block(True, before["spam"], exts)
        res.expect("file size: 7 + 190 per rule + 50 per channel + the extension block", size,
                   7 + 190 * rules + 50 * chans + len(ext))
        res.expect("full file: its extension block", devlib.cfgcodec.split(data)[1].hex(), ext.hex())
        res.expect("full file: header, and the enabled bytes of its records", file_errors(data, before), [])
        df = ctx.t.df()
        used, total, blk = int(df["used"]), int(df["total"]), int(df["block"])
        res.info("filesystem", "filter file %d bytes; volume %d of %d blocks of %d bytes in use (%d KB free)"
                 % (size, used, total, blk, (total - used) * blk // 1024))
        if ctx.fn_exe:
            want = run_fn(ctx, cmds)
            res.check("full file equals filter_native's", data == want, "differs")
        ctx.boot()
    else:
        ctx.restart()
    after = filter_snapshot(ctx.con)
    res.check("listings identical after restart", after == before, "before %r, after %r" % (before, after))
    gets2 = [ctx.cmd("filter get %d" % i).s for i in range(rules)]
    res.check("`filter get` of every rule identical after restart", gets2 == gets,
              "first difference at %r" % next((i for i in range(rules) if gets[i] != gets2[i]), None))


# ---------------------------------------------------------------- erase

def check_erase(ctx):
    res = ctx.res
    res.group = "erase"
    if not ctx.native and not ctx.args.allow_erase:
        res.skip("factory reset", "needs --allow-erase (wipes identity, name, password and radio settings)")
        return
    t = ctx.t
    ctx.dirty = True

    def do_erase(then=()):
        """`erase`, then the lines of `then` before its reboot."""
        mark = t.out_mark() if ctx.native else None
        r = ctx.cmd("erase")
        for c in then:
            ctx.cmd(c)
        ok = r.s == "File system erase: OK - rebooting"
        if ctx.native:
            exited = t.wait_exit(8)
            saves = t.saves_since(mark)
            ctx.boot()
            return ok and exited, saves, r.s
        try:
            while True:
                ctx.con.pump(0.2)
        except LinkClosed:
            pass
        except Exception:
            pass
        t.stop()
        time.sleep(4)
        ctx.con = t.connect()
        return ok, [], r.s

    reset_fresh(ctx.con)
    ctx.cmd("filter on")
    ctx.cmd("filter add type=advert hsize=4")
    ctx.cmd("filter chan add #erase-test")
    ctx.cmd("filter ratelimit advert 5")
    ctx.cmd("filter add src=01 rssi=[*,-100]")
    ctx.cmd("filter deadpair on")
    ctx.cmd("filter spam drop")
    ctx.cmd("filter spam threshold 70")
    ctx.wait_saved()
    ok, saves, reply = do_erase()
    res.check("erase answers and reboots", ok, "reply %r" % reply)
    snap = filter_snapshot(ctx.con)
    res.check("after erase the filter is a fresh node's, off (PARITY #13)", is_fresh(snap), repr(snap))
    if ctx.native:
        time.sleep(SAVE_DELAY_S + 0.6)
        t.stop()
        data = t.file_get()
        ctx.boot()
        res.check("and has saved its Public channel, filter off, by 3 s after boot", data is not None and
                  data[:4] == bytes([7, 0, 0, 1]), "file %r" % (data.hex() if data else data))

    for delay in (0.2, 1.5):
        ctx.cmd("filter add type=advert hsize=4")
        time.sleep(delay)
        ok, saves, reply = do_erase()
        snap = filter_snapshot(ctx.con)
        res.check("edit then `erase` %.1f s later: rules do not come back" % delay,
                  ok and is_fresh(snap), "reply %r, state %r" % (reply, snap))
        if ctx.native:
            res.check("edit then `erase` %.1f s later: nothing saved between erase and reboot" % delay,
                      saves == [], "saves at %r" % saves)

    if not ctx.native:
        return
    # an edit after `erase` is written before its reboot, onto the new volume. The next boot keeps that volume only if
    # it holds this role's data, such as the prefs `set name` writes; else it formats again
    old = ["filter on", "filter add type=advert hsize=4", "filter chan add #erased", "filter ratelimit advert 9",
           "filter deadpair on"]
    for name in (False, True):
        for c in old:
            ctx.cmd(c)
        ctx.wait_saved()
        ctx.cmd("filter add type=path hsize=4")
        ok, saves, reply = do_erase((["set name erased"] if name else []) + ["filter", "filter add type=ack hsize=4"])
        what = "edit, `erase`, %san edit" % ("`set name`, " if name else "")
        res.check(what + ": the edit is written before the reboot", ok and len(saves) == 1, "saves %r" % saves)
        snap = filter_snapshot(ctx.con)
        if name:
            res.check(what + ": only the last edit is there", snap["rules"] == ["0: drop type=ack hsize=4"] and
                      not snap["on"] and snap["hours"] == 0 and not snap["deadpair"] and snap["chans"] == [], repr(snap))
            res.expect(what + ": and the name", ctx.cmd("get name").s, "> erased")
        else:
            res.check(what + ": the filter is a fresh node's", is_fresh(snap), repr(snap))
    ctx.cmd("erase")
    t.wait_exit(8)
    ctx.boot()
    ctx.wait_saved()


# ---------------------------------------------------------------- damaged files

def check_damaged(ctx):
    res = ctx.res
    res.group = "damaged"
    if not ctx.native:
        res.skip("damaged files", "needs offline access to the flash (native build)")
        return
    t = ctx.t
    setup = ["filter on", "filter add type=advert", "filter add type=txt hops=[2,*]",
             "filter add chan=#dmg-a sender=^x", "filter add route=direct action=forward", "filter chan add #dmg-b",
             "filter ratelimit advert 3"]
    ctx.fresh_boot()
    for c in setup:
        ctx.cmd(c)
    ctx.wait_saved()
    t.stop()
    good = t.file_get()
    res.check("baseline file: 4 rules, 3 channels", good is not None and len(good) == 7 + 4 * 190 + 3 * 50,
              "len %r" % (len(good) if good else None))
    if not good:
        return

    def flip(b, i):
        b = bytearray(b)
        b[i] ^= 0x5A
        return bytes(b)

    r1 = 7 + 190
    variants = [
        ("whole file, saved with the filter on", good, "whole"),
        ("whole file, saved with the filter off", good[:1] + bytes([0]) + good[2:], "whole"),
        ("unknown version", bytes([8]) + good[1:], "empty"),
        ("version 6", bytes([6]) + good[1:], "empty"),
        ("bad header: enabled byte 2", good[:1] + bytes([2]) + good[2:], "empty"),
        ("bad header: 40 rules", good[:2] + bytes([40]) + good[3:], "empty"),
        ("bad header: window 721 h", good[:5] + struct.pack("<H", 721) + good[7:], "empty"),
        ("header cut short", good[:4], "empty"),
        ("empty file", b"", "empty"),
        ("bad CRC in rule 1", flip(good, r1 + 10), "salvaged"),
        ("bad CRC in rule 1, saved with the filter off", flip(good[:1] + bytes([0]) + good[2:], r1 + 10), "salvaged"),
        ("bad CRC in rule 0", flip(good, 7 + 3), "salvaged"),
        ("cut inside rule 2", good[:7 + 2 * 190 + 50], "salvaged"),
        ("cut inside channel 1", good[:7 + 4 * 190 + 60], "salvaged"),
        ("bad channel record 2 (secret length 7)", good[:7 + 4 * 190 + 2 * 50 + 48] + bytes([7]) +
         good[7 + 4 * 190 + 2 * 50 + 49:], "salvaged"),
    ]
    for label, data, kind in variants:
        t.stop()
        t.file_put(data)
        ctx.boot()
        snap = filter_snapshot(ctx.con)
        if kind == "empty":
            ok = snap["on"] is False and snap["hours"] == 0 and snap["rules"] == ["no rules"] and snap["chans"] == []
            res.check("%s: empty filter (off, no rules, no channels, window 0; PARITY #13)" % label, ok, repr(snap))
        else:
            res.check("%s: keeps the file's on/off state" % label, snap["on"] is (data[1] == 1),
                      "file byte %d, status %r" % (data[1], snap["status"]))
        if ctx.fn_exe:
            fn = ctx.fn()
            fn.raw("cfg put" + (" " + data.hex() if data else ""))
            fn.raw("reboot")
            want = {"status": fn.cli(b"").decode("latin-1")}
            fn.close()
            res.expect("%s: status equals filter_native's" % label, snap["status"], want["status"])
            fn = ctx.fn()
            fn.raw("cfg put" + (" " + data.hex() if data else ""))
            fn.raw("reboot")
            want_rules = fn.cli(b"list").decode("latin-1").split("\n")
            want_chans = fn.cli(b"chan list").decode("latin-1")
            fn.close()
            res.expect("%s: rules equal filter_native's" % label, snap["rules"], want_rules)
            got_chans = ctx.cmd("filter chan list").s
            res.expect("%s: channels equal filter_native's" % label, got_chans, want_chans)
        time.sleep(SAVE_DELAY_S + 0.6)
        t.stop()
        after = t.file_get()
        res.check("%s: file left as it is" % label, after == data, "rewritten: %s" % (after.hex() if after else after))
    damaged_extension(ctx)
    t.stop()
    t.file_rm()
    ctx.boot()
    res.check("absent file: a fresh node (Public stored)", is_fresh(filter_snapshot(ctx.con)), "")


def damaged_extension(ctx):
    """Files whose extension block is damaged, cut, or of a later version. No rule with src= or rssi= may come
    back enabled without all of its conditions."""
    res = ctx.res
    t = ctx.t
    ctx.fresh_boot()
    for c in ("filter on", "filter add type=msg src=0a", "filter add type=advert hsize=4",
              "filter add type=txt rssi=[*,-100] action=forward", "filter disable 2",
              "filter add type=req src=01,02 rssi=(-90,-20)", "filter chan add #dmg", "filter deadpair on"):
        ctx.cmd(c)
    ctx.wait_saved()
    t.stop()
    v7 = devlib.cfgcodec.split(t.file_get())[0]
    whole = {"on": True, "hours": 0, "chans": None, "deadpair": True, "spam": ("drop", 70),
             "rules": ["drop type=msg src=0A", "drop type=advert hsize=4",
                       "disabled forward type=txt rssi=[*,-100]", "drop type=req src=01,02 rssi=(-90,-20)"]}
    none = dict(whole, deadpair=False, spam=devlib.SPAM_DEFAULT,
                rules=["disabled drop type=msg", whole["rules"][1], "disabled forward type=txt",
                       "disabled drop type=req"])
    F_PAIRS, F_SPAM = b"\1\1\1", b"\2\2\2\x46"
    F_R0, F_R2 = b"\3\5\0\1\1\1\x0a", b"\3\x09\2\0\2\5\0\0\x9c\xff\x07"
    F_R3 = b"\3\x0d\3\1\1\2\1\2\2\5\xa6\xff\xec\xff\x10"
    wrap = devlib.ext_wrap
    body = F_PAIRS + F_SPAM + F_R0 + F_R2 + F_R3
    ext = wrap(body)
    bad = bytearray(ext)
    bad[9] ^= 1
    one = lambda i, rule: dict(whole, rules=whole["rules"][:i] + [rule] + whole["rules"][i + 1:])
    variants = [
        ("the whole block", ext, whole),
        ("no block", b"", none),
        ("a flipped bit", bytes(bad), none),
        ("wrong CRC", ext[:-1] + bytes([ext[-1] ^ 1]), none),
        ("cut in its header", ext[:5], none),
        ("cut after its header", ext[:7], none),
        ("cut in a field", ext[:20], none),
        ("cut in its CRC", ext[:-1], none),
        ("a byte after it", ext + b"\0", none),
        ("a second block after it", ext + ext, none),
        ("another magic", wrap(body, magic=b"JFY\x1a"), none),
        ("version 2", wrap(body, version=2), none),
        ("a body length of 65535", ext[:5] + b"\xff\xff" + ext[7:], none),
        ("a field longer than the body", wrap(body[:-15] + b"\3\x20" + body[-13:]), none),
        ("an unknown field, with the rest known", wrap(b"\x09\3abc" + body), whole),
        ("a field for a rule that is not there", wrap(body + b"\3\5\x09\1\1\1\x0a"), whole),
        ("a rule field of 0 bytes", wrap(b"\3\0" + body), whole),
        ("a rule named twice", wrap(body + F_R0), one(0, "disabled drop type=msg src=0A")),
        ("a condition of a later version", wrap(F_PAIRS + F_SPAM + b"\3\x08\0\1\1\1\x0a\x07\1\x55" + F_R2 + F_R3),
         one(0, "disabled drop type=msg src=0A")),
        ("enabled byte 2", wrap(F_PAIRS + F_SPAM + b"\3\5\0\2\1\1\x0a" + F_R2 + F_R3),
         one(0, "disabled drop type=msg")),
        ("a rule field without conditions", wrap(F_PAIRS + F_SPAM + b"\3\2\0\1" + F_R2 + F_R3),
         one(0, "disabled drop type=msg")),
        ("five sources", wrap(F_PAIRS + F_SPAM + b"\3\x09\0\1\1\5\1\2\3\4\5" + F_R2 + F_R3),
         one(0, "disabled drop type=msg")),
        ("rssi= without flags", wrap(F_PAIRS + F_SPAM + F_R0 + F_R2 + b"\3\x09\3\1\2\5\xa6\xff\xec\xff\0"),
         one(3, "disabled drop type=req")),
        ("dead pairs 2, spam mode 3, threshold 0", wrap(b"\1\1\2" + b"\2\2\3\0" + F_R0 + F_R2 + F_R3),
         dict(whole, deadpair=False, spam=devlib.SPAM_DEFAULT)),
        ("no rule fields", wrap(F_PAIRS + F_SPAM), dict(none, deadpair=True, spam=("drop", 70))),
    ]
    data = [(label, v7 + e, want) for label, e, want in variants]
    broken = bytearray(v7)
    broken[7 + 2 * 190 + 10] ^= 1
    data.append(("rule 2's record damaged, a whole block", bytes(broken) + ext, dict(whole, rules=whole["rules"][:2])))
    cut = v7[:-1]
    data.append(("cut in the last channel, then a whole block", cut + ext, None))
    for label, image, want in data:
        t.stop()
        t.file_put(image)
        ctx.boot()
        snap = filter_snapshot(ctx.con)
        if want is not None:
            want = dict(want, chans=["0:Public:11", snap["chans"][-1] if len(snap["chans"]) == 2 else "1:#dmg"],
                        rules=["%d: %s" % r for r in enumerate(want["rules"])],
                        spam=want["spam"] if ctx.caps[3] else devlib.SPAM_DEFAULT)
            res.expect("extension, %s" % label, dict(snap, status=None), dict(want, status=None))
        if ctx.fn_exe:
            fn = ctx.fn()
            fn.load(image)
            ask = lambda c: fn.cli(c.encode()).decode("latin-1")
            res.expect("extension, %s: state equals filter_native's" % label,
                       (snap["status"], snap["rules"], snap["deadpair"], snap["spam"]),
                       (ask(""), ask("list").split("\n"), ask("deadpair").startswith("on; "),
                        devlib.spam_setting(ask("spam"))))
            fn.close()
        time.sleep(SAVE_DELAY_S + 0.6)
        t.stop()
        res.check("extension, %s: file left as it is" % label, t.file_get() == image, "rewritten")
        ctx.boot()
        ctx.cmd("filter ratelimit advert 9")
        ctx.wait_saved()
        snap = filter_snapshot(ctx.con)
        t.stop()
        after = t.file_get()
        if ctx.caps[3]:
            res.expect("extension, %s: the next save is sound" % label, file_errors(after, snap), [])


# ---------------------------------------------------------------- receive path (lora_inject build)

class Radio:
    """Injected receptions and the transmits they cause (native build with the lora_inject radio)."""

    def __init__(self, ctx):
        self.ctx = ctx
        self.t = ctx.t
        self.rng = random.Random(7)
        self.self_hash = None
        for _, line in self.t.out:
            m = devlib.re.search(r"Repeater ID: ([0-9a-f]{2})", line)
            if m:
                self.self_hash = int(m.group(1), 16)

    def unique(self, n):
        return bytes(self.rng.randrange(256) for _ in range(n))

    def flood_msg(self, ptype=2, path=b""):
        dest = (self.self_hash + 1) & 0xFF
        payload = bytes([dest, (dest + 7) & 0xFF]) + self.unique(18)
        return devlib.oracle_client.packet(1, ptype, payload, path=path)

    def group_text(self, psk, sender, text):
        ts = self.rng.randrange(1 << 30)
        pl = devlib.oracle_client.group_payload(psk, devlib.oracle_client.group_text(sender, text, ts=ts))
        return devlib.oracle_client.packet(1, 5, pl)

    def inject_ok(self, wire):
        return self.t.inject_armed(wire)

    def send(self, wire, wait=3.0, rssi=-60):
        """Inject one packet; True if the repeater retransmitted its payload within `wait` seconds."""
        n0 = self.t.inject_armed(wire, rssi=rssi)
        payload = parse_wire(wire)[3]
        end = time.monotonic() + wait
        while time.monotonic() < end:
            for ev in self.t.radio_events()[n0:]:
                if ev[0] == "tx":
                    p = parse_wire(ev[2])
                    if p and p[3] == payload:
                        return True
            time.sleep(0.05)
        return False


def parse_wire(b):
    """(header, transport codes, path, payload) of a wire packet, or None."""
    if len(b) < 2:
        return None
    hdr = b[0]
    i = 1
    codes = None
    if hdr & 3 in (0, 3):
        codes = b[1:5]
        i = 5
    if i >= len(b):
        return None
    pl = b[i]
    hs = (pl >> 6) + 1
    n = (pl & 63) * hs
    return hdr, codes, b[i + 1:i + 1 + n], b[i + 1 + n:]


def check_rx(ctx):
    res = ctx.res
    res.group = "rx"
    if not (ctx.native and ctx.t.inject):
        res.skip("receive path", "needs the native build with the lora_inject radio (nativesim)")
        return
    ctx.fresh_boot()
    time.sleep(12)    # let the boot advert go out first
    radio = Radio(ctx)
    if radio.self_hash is None:
        res.check("repeater id in the log", False, "no 'Repeater ID' line")
        return
    oc = devlib.oracle_client
    psk = bytes.fromhex(PUBLIC_PSK_HEX)
    ctx.dirty = True

    # a fresh node: the filter is off (PARITY #13), so Public is stored but nothing is decrypted or counted
    res.expect("fresh node: the filter is off", ctx.cmd("filter").s, ctx.fresh_status())
    res.expect("off: content rule added", ctx.cmd("filter add chan=Public text=^drop-me").s, "OK - rule 0 added")
    res.check("off: a Public message matching the rule is relayed",
              radio.send(radio.group_text(psk, "Alice", "drop-me 0")), "not relayed")
    res.expect("off: nothing counted", ctx.cmd("filter get 0").s, "drop chan=Public text=^drop-me hits=0 air=0s")
    res.expect("off: no airtime evaluated", ctx.cmd("filter stats").s, "lim:0 abort:0 air:0s:0%; hits: 0:0")
    res.expect("filter on", ctx.cmd("filter on").s, "OK - filter on")
    res.check("on: the same kind of message is decrypted and dropped",
              not radio.send(radio.group_text(psk, "Alice", "drop-me 00")), "relayed")
    g = ctx.cmd("filter get 0").s or ""
    res.check("on: counted", g.startswith("drop chan=Public text=^drop-me hits=1 air="), "got %r" % g)
    ctx.cmd("filter clear")
    ctx.cmd("filter stats reset")

    res.check("no rules: a flood TXT_MSG is relayed", radio.send(radio.flood_msg()), "not relayed")
    res.expect("count rule added", ctx.cmd("filter add type=msg action=forward").s, "OK - rule 0 added")
    res.check("counting rule: still relayed", radio.send(radio.flood_msg()), "not relayed")
    res.check("counting rule: still relayed (2)", radio.send(radio.flood_msg()), "not relayed")
    res.expect("counting rule: hits 2", ctx.cmd("filter get 0").s, "forward type=msg hits=2 air=0s")
    res.check("other types not counted", radio.send(radio.flood_msg(ptype=0)), "REQ not relayed")
    res.expect("counting rule: still hits 2", ctx.cmd("filter get 0").s, "forward type=msg hits=2 air=0s")
    ctx.cmd("filter clear")
    res.expect("drop rule added", ctx.cmd("filter add type=msg").s, "OK - rule 0 added")
    res.check("drop rule: TXT_MSG not relayed", not radio.send(radio.flood_msg()), "relayed")
    res.check("drop rule: REQ still relayed", radio.send(radio.flood_msg(ptype=0)), "not relayed")
    g = ctx.cmd("filter get 0").s or ""
    res.check("drop rule: hits 1", g.startswith("drop type=msg hits=1 air="), "got %r" % g)
    st = ctx.cmd("filter stats").s or ""
    res.check("stats show the hit", st.startswith("lim:0 abort:0 air:") and st.endswith("hits: 0:1"), repr(st))
    res.expect("filter off", ctx.cmd("filter off").s, "OK - filter off")
    res.check("filter off: TXT_MSG relayed despite the rule", radio.send(radio.flood_msg()), "not relayed")
    ctx.cmd("filter on")
    res.check("filter on: dropped again", not radio.send(radio.flood_msg()), "relayed")
    ctx.cmd("filter clear")

    # src= and rssi=: the source byte is payload[1] of req, response, msg, and path; the RSSI is the reception's
    src = (radio.self_hash + 8) & 0xFF                              # flood_msg()'s source
    ctx.cmd("filter add src=%02x" % src)
    res.check("src=: a message from that source is dropped", not radio.send(radio.flood_msg()), "relayed")
    res.check("src=: a request from it too", not radio.send(radio.flood_msg(ptype=0)), "relayed")
    ctx.cmd("filter replace 0 src=%02x,%02x" % (src ^ 1, src ^ 2))
    res.check("src=: another source is relayed", radio.send(radio.flood_msg()), "not relayed")
    group = oc.packet(1, 5, bytes([src ^ 1, src ^ 1]) + radio.unique(20))
    res.check("src=: a group text with those bytes is relayed", radio.send(group), "not relayed")
    ctx.cmd("filter replace 0 rssi=[*,-100)")
    for dbm, relayed in ((-99, True), (-100, True), (-101, False), (-128, False), (0, True)):
        res.check("rssi=[*,-100): %d dBm %s" % (dbm, "relayed" if relayed else "dropped"),
                  radio.send(radio.flood_msg(), rssi=dbm) == relayed, "not so")
    g = ctx.cmd("filter get 0").s or ""
    res.check("rssi=: hits 2", g.startswith("drop rssi=[*,-100) hits=2 "), repr(g))
    ctx.cmd("filter replace 0 rssi=[-80,-70] chan=Public")
    res.check("rssi= with chan=: a Public message at -75 dBm is dropped",
              not radio.send(radio.group_text(psk, "Alice", "one"), rssi=-75), "relayed")
    res.check("rssi= with chan=: at -60 dBm it is relayed",
              radio.send(radio.group_text(psk, "Alice", "two"), rssi=-60), "not relayed")
    ctx.cmd("filter clear")

    # content rules: Public is stored on a fresh node, so its messages are decrypted once the filter is on
    res.expect("content rule", ctx.cmd("filter add chan=Public text=^drop-me").s, "OK - rule 0 added")
    res.check("content rule: matching Public message not relayed",
              not radio.send(radio.group_text(psk, "Alice", "drop-me 1")), "relayed")
    res.check("content rule: other Public message relayed",
              radio.send(radio.group_text(psk, "Alice", "keep me")), "not relayed")
    ctx.cmd("filter add sender=^Bob$ action=forward")
    res.check("sender counting rule: relayed", radio.send(radio.group_text(psk, "Bob", "hello")), "not relayed")
    g0, g1 = ctx.cmd("filter get 0").s or "", ctx.cmd("filter get 1").s or ""
    res.check("content hits", g0.startswith("drop chan=Public text=^drop-me hits=1") and
              g1.startswith("forward sender=^Bob$ hits=1"), "%r / %r" % (g0, g1))
    # a verdict covers one packet: not the next one the repeater keeps in the same buffer. Its pool hands buffers
    # out in turn, and repeats, which the seen table stops, bring the dropped message's round again
    config = pathlib.Path(ctx.t.exe).parent.joinpath(".config").read_text()
    pool = int(re.search(r"^CONFIG_ZEPHCORE_PACKET_POOL_SIZE=(\d+)$", config, re.M).group(1))
    dropped = radio.group_text(psk, "Alice", "drop-me 4")
    time.sleep(1)
    for _ in range(pool):
        radio.inject_ok(dropped)
    res.check("the next packet in a dropped message's buffer is relayed", radio.send(oc.packet(1, 3, radio.unique(4))),
              "not relayed")
    other = bytes(range(16))
    res.check("a channel the repeater does not store is relayed (no decrypt)",
              radio.send(radio.group_text(other, "Alice", "drop-me 2")), "not relayed")
    ctx.cmd("filter chan del Public")
    res.check("Public deleted: its messages are no longer decrypted, so relayed",
              radio.send(radio.group_text(psk, "Alice", "drop-me 3")), "not relayed")
    ctx.cmd("filter clear")
    ctx.cmd("filter chan add Public %s" % PUBLIC_PSK_HEX)

    rx_spam(ctx, radio, psk)

    # regions: the arrival region the repeater derives from a transport code (RepeaterFilter.cpp
    # packetFilterRegion), against region= rules resolved by name prefix
    import hashlib
    import hmac

    def transport_code(name, ptype, payload):
        key = hashlib.sha256(("#" + name).encode()).digest()[:16]      # RegionMap: implicit hashtag key
        d = hmac.new(key, bytes([ptype]) + payload, hashlib.sha256).digest()
        code = d[0] | d[1] << 8
        return 1 if code == 0 else 0xFFFE if code == 0xFFFF else code

    def scoped_msg(region):
        payload = bytes([(radio.self_hash + 1) & 0xFF, 0x33]) + radio.unique(18)
        code = transport_code(region, 2, payload) if region else 0x1234
        return oc.packet(0, 2, payload, codes=(code, 0))

    res.expect("region put", ctx.cmd("region put FiltTest").s, "OK - (flood allowed)")
    ctx.regions_added.append(b"FiltTest")
    res.expect("region rule (prefix resolved)", ctx.cmd("filter add region=FiltT action=forward").s,
               "OK - rule 0 added")
    res.expect("region rule listed by its full name", ctx.cmd("filter list").s, "0: forward region=FiltTest")
    ctx.cmd("filter add region=unscoped action=forward")
    res.check("transport flood in the region relayed", radio.send(scoped_msg("FiltTest")), "not relayed")
    res.check("plain flood (unscoped) relayed", radio.send(radio.flood_msg()), "not relayed")
    res.check("transport flood with an unknown code not relayed (stock region check)",
              not radio.send(scoped_msg(None)), "relayed")
    g0, g1 = ctx.cmd("filter get 0").s or "", ctx.cmd("filter get 1").s or ""
    res.check("region hits: 1 in FiltTest, 1 unscoped, the unknown code in neither",
              g0.startswith("forward region=FiltTest hits=1") and g1.startswith("forward region=unscoped hits=1"),
              "%r / %r" % (g0, g1))
    ctx.cmd("filter clear")
    ctx.cmd("region remove FiltTest")
    ctx.regions_added.remove(b"FiltTest")

    # advert limiter: needs signed adverts
    try:
        import nacl.signing
    except ImportError:
        res.skip("advert limiter", "PyNaCl is not installed (needed to sign adverts)")
        return
    key = nacl.signing.SigningKey(bytes(range(32)))
    pub = bytes(key.verify_key)

    def advert(ts):
        app = bytes([0x82]) + b"lim-test"   # repeater type, name
        sig = key.sign(pub + struct.pack("<I", ts) + app).signature
        return oc.packet(1, 4, pub + struct.pack("<I", ts) + sig + app)

    res.expect("ratelimit 1 h", ctx.cmd("filter ratelimit advert 1").s, "OK - advert ratelimit 1h")
    res.check("first advert of a node relayed", radio.send(advert(1800000000)), "not relayed")
    res.check("its next advert within the window dropped", not radio.send(advert(1800000100)), "relayed")
    st = parse_status(ctx.cmd("filter").s)
    res.check("limiter counted one drop, one origin cached", st and st["limiter"] == 1 and st["cache"] == 1,
              repr(st))
    res.expect("ratelimit clear", ctx.cmd("filter ratelimit clear").s, "OK - advert cache cleared")
    res.check("after clear the node's advert is relayed again", radio.send(advert(1800000200)), "not relayed")
    # off: the window is kept but limits nothing, not even an origin already cached
    before = parse_status(ctx.cmd("filter").s)
    res.expect("filter off with the window set", ctx.cmd("filter off").s, "OK - filter off")
    res.check("off: the cached node's next advert within the window is relayed", radio.send(advert(1800000300)),
              "not relayed")
    st = parse_status(ctx.cmd("filter").s)
    res.check("off: cache and limiter count unchanged", before and st and st["cache"] == before["cache"] == 1 and
              st["limiter"] == before["limiter"], "before %r, after %r" % (before, st))
    ctx.cmd("filter on")
    res.check("on again: its next advert is dropped", not radio.send(advert(1800000400)), "relayed")
    ctx.cmd("filter ratelimit advert 0")

    rx_switch(ctx, radio, psk)


def rx_switch(ctx, radio, psk):
    """A rule by type, a content rule, the advert window, dead pairs, and the scorer, all set: `filter off` relays
    everything and counts nothing, `filter on` and `filter enable all` bring all of it back, and a reboot keeps on and
    off. (A dead pair takes 2 h: here the requests are tracked or not, and nativesim/deadpairs.py has the refusals.)"""
    import nacl.signing
    res, t, oc = ctx.res, ctx.t, devlib.oracle_client
    scorer = ctx.caps[3]
    line = "cheap watches at example dot com, buy now"
    keys = 0

    def adverts():
        """Two adverts of a node not heard before."""
        nonlocal keys
        keys += 1
        key = nacl.signing.SigningKey(bytes([0x40 + keys]) * 32)
        pub, app = bytes(key.verify_key), b"\x82switch-test"
        for ts in (1800000000, 1800000100):
            stamp = struct.pack("<I", ts)
            yield oc.packet(1, 4, pub + stamp + key.sign(pub + stamp + app).signature + app)

    def counters():
        spam = devlib.SPAM_RE.match(ctx.cmd("filter spam").s or "")
        return [(ctx.cmd("filter").s or "").partition(";")[2], ctx.cmd("filter get 0").s, ctx.cmd("filter get 1").s,
                ctx.cmd("filter deadpair").s, spam and spam.group(3, 4, 5)]

    def warm_up():
        """130 names end the scorer's warm-up; a rule for the time keeps them off the air."""
        if not scorer:
            return
        ctx.cmd("filter insert 0 type=txt")
        for i in range(130):
            radio.inject_ok(radio.group_text(psk, "Regular %d" % i, "good morning from number %d" % i))
        time.sleep(0.5)
        ctx.cmd("filter del 0")
        m = devlib.SPAM_RE.match(ctx.cmd("filter spam").s or "")
        res.check("switch: 130 names end the warm-up", m and m.group(6) == "warmed up", m and m.group(0))

    def traffic(what, on, warm=True):
        """What each part of the filter acts on; `warm`: the scorer has had its names."""
        what = "switch: %s: " % what
        before = counters()
        got = [radio.send(w) for w in adverts()]
        res.expect(what + "a node's two adverts", got, [True, not on])
        res.expect(what + "an ACK, which rule 0 drops", radio.send(oc.packet(1, 3, radio.unique(4))), not on)
        res.expect(what + "a Public message rule 1 drops", radio.send(radio.group_text(psk, "Alice", "drop-me")), not on)
        res.expect(what + "a request", radio.send(radio.flood_msg(ptype=0)), True)
        if scorer:
            got = [radio.send(radio.group_text(psk, "xQ%d%dZk9" % (keys, i), line), wait=1.5) for i in range(8)]
            res.expect(what + "the last of 8 new names with one line", got[-1], not (on and warm))
        after = counters()
        if not on:
            res.expect(what + "nothing is counted, tracked, or scored", after, before)
            return
        st = parse_status("on;" + after[0])
        was = parse_status("on;" + before[0])
        res.check(what + "each part counted", st and was and st["limiter"] == was["limiter"] + 1 and
                  after[1] != before[1] and after[2] != before[2] and after[3].startswith("on; pairs 1/") and
                  (not scorer or int(after[4][0]) == int(before[4][0]) + 9), "before %r, after %r" % (before, after))

    def reboot(want):
        ctx.wait_saved()
        r = ctx.cmd("reboot").s
        res.check("switch: `reboot`", r == "OK - rebooting" and t.wait_exit(8), repr(r))
        ctx.boot()
        res.expect("switch: %s after a reboot, with every setting" % ("on" if want["on"] else "off"),
                   dict(filter_snapshot(ctx.con), status=None), dict(want, status=None))
        time.sleep(12)    # the boot advert first

    ctx.fresh_boot()
    time.sleep(12)
    for c in ["filter add type=ack", "filter add chan=Public text=^drop-me", "filter ratelimit advert 1",
              "filter deadpair on"] + (["filter spam drop"] if scorer else []):
        r = ctx.cmd(c).s
        res.check("switch: `%s`" % c, (r or "").startswith("OK - "), repr(r))
    traffic("all set, never on", False)
    res.expect("switch: filter on", ctx.cmd("filter on").s, "OK - filter on")
    on = filter_snapshot(ctx.con)
    warm_up()
    traffic("on", True)
    res.expect("switch: filter off", ctx.cmd("filter off").s, "OK - filter off")
    off = filter_snapshot(ctx.con)
    res.expect("switch: off keeps every setting", dict(off, status=None), dict(on, on=False, status=None))
    traffic("off", False)
    reboot(off)
    traffic("off after a reboot", False)
    ctx.cmd("filter on")
    warm_up()
    traffic("on again", True)
    reboot(on)
    warm_up()
    traffic("on after a reboot", True)
    for c in ("filter off", "filter disable 0", "filter enable all"):
        ctx.cmd(c)
    res.expect("switch: `filter enable all`: rule 0 and the filter are on", dict(filter_snapshot(ctx.con), status=None),
               dict(on, status=None))
    traffic("on by `enable all`", True, warm=False)
    ctx.fresh_boot()
    ctx.wait_saved()


def rx_spam(ctx, radio, psk):
    """The spam scorer on received Public texts: every one is scored, whatever a rule decides; nothing is dropped
    during the warm-up; 128 names end it; then a new name repeating a line is dropped. The counts are those of
    filter_native, given the same packets at the same uptimes."""
    res = ctx.res
    if not ctx.caps[3]:
        res.expect("no scorer in this build", ctx.cmd("filter spam drop").s, NO_SCORER)
        res.check("no scorer: Public messages relayed", radio.send(radio.group_text(psk, "Alice", "hi")), "not relayed")
        return
    fn = ctx.fn()
    lines = ["filter off", "filter clear", "filter stats reset", "filter ratelimit advert 0", "filter on",
             "filter spam drop", "filter add type=txt hops=0"]
    for c in lines:
        r = ctx.cmd(c).s
        if not (r or "").startswith("OK"):
            res.check(c, False, repr(r))
    n0 = len(ctx.t.radio_events())
    if fn:
        for c in lines:
            fn.cli(c[len("filter "):].encode())

    def feed():
        """Give filter_native what the radio received since the last call."""
        nonlocal n0
        evs = ctx.t.radio_events()[n0:]
        n0 += len(evs)
        for ev in evs:
            if fn and ev[0] == "rx" and ev[3] == "ok":
                fn.raw("time %d" % ev[1])
                fn.raw("rx hex=%s snr=32 region=* air=0 stock=1" % ev[2].hex())

    def same(label):
        time.sleep(0.5)
        feed()
        got = ctx.cmd("filter spam").s
        if fn:
            res.expect("spam: %s: filter_native's counts" % label, got, fn.cli(b"spam").decode("latin-1"))
        return devlib.SPAM_RE.match(got or "")

    # the rule drops them, so none takes airtime; the scorer learns their names all the same
    for i in range(20):
        radio.inject_ok(radio.group_text(psk, "Regular %d" % i, "good morning from number %d" % i))
    m = same("20 names during the warm-up")
    res.check("spam: messages a rule drops are scored", m and m.group(3) == "20" and m.group(5) == "0" and
              m.group(6) == "warming up 6h", m and m.group(0))
    for i in range(20, 130):
        radio.inject_ok(radio.group_text(psk, "Regular %d" % i, "good morning from number %d" % i))
    m = same("130 names")
    res.check("spam: 128 names end the warm-up", m and m.group(6) == "warmed up", m and m.group(0))
    ctx.cmd("filter clear")
    if fn:
        fn.cli(b"clear")
    res.check("spam: a known name's message is relayed", radio.send(radio.group_text(psk, "Regular 3", "lunch?")),
              "not relayed")
    sent = [radio.send(radio.group_text(psk, "xQ7f%dZk9" % i, "cheap watches at example dot com, buy now"), wait=1.5)
            for i in range(8)]
    m = same("8 new names with one line")
    res.check("spam: the last of 8 new names repeating a line is dropped", not sent[-1], "relayed: %r" % sent)
    res.check("spam: the drops are counted", m and int(m.group(5)) == sent.count(False), "%s; relayed %r" %
              (m and m.group(0), sent))
    ctx.cmd("filter spam shadow")
    ctx.cmd("filter spam reset")
    if fn:
        fn.cli(b"spam shadow")
        fn.cli(b"spam reset")
    res.check("spam shadow: the same message is relayed",
              radio.send(radio.group_text(psk, "xQ7f9Zk9", "cheap watches at example dot com, buy now")), "not relayed")
    m = same("shadow")
    res.check("spam shadow: flagged, not dropped", m and m.group(3, 4, 5) == ("1", "1", "0"), m and m.group(0))
    # off: nothing is scored; on: a new warm-up (PARITY #27)
    for c, scored, state in (("filter off", "1", None), ("filter on", "2", "warming up 6h")):
        ctx.cmd(c)
        if fn:
            fn.cli(c[len("filter "):].encode())
        res.check("spam: `%s`: a message is relayed" % c, radio.send(radio.group_text(psk, "Regular 4", c)),
                  "not relayed")
        m = same(c)
        res.check("spam: `%s`: %s scored" % (c, scored), m and m.group(3) == scored and state in (None, m.group(6)),
                  m and m.group(0))
    ctx.cmd("filter spam off")
    if fn:
        fn.close()


# ---------------------------------------------------------------- ZephCore's own filter is not in the build

def up_table(src, dst):
    """ZephCore's FwdFilter table (helpers/FwdFilter.cpp save(), version 2) with one dead request pair
    src > dst: 8 unanswered requests begun 200 min ago, 3 refused, last forwarded and heard now."""
    return bytes([0x46, 2, 1, 0, src, 0, 0, 0, dst, 8 << 3 | 6, 5, 3, 0, 200, 0, 0, 0, 0, 0])


def check_absent(ctx):
    """ZephCore's own dead-pair filter (helpers/FwdFilter) is not in this build: `filter status`, `dead`, and
    `top` answer this filter's usage; `on`, `off`, and `clear` act on this filter only; and the table at
    <base>/filter, whatever it holds, and the pref fwd_filter stay as they were."""
    res = ctx.res
    res.group = "absent"
    if not (ctx.native and ctx.t.inject):
        res.skip("ZephCore's own filter", "needs the native build with the lora_inject radio (nativesim)")
        return
    t = ctx.t
    ctx.fresh_boot()
    radio = Radio(ctx)
    if radio.self_hash is None:
        res.check("repeater id in the log", False, "no 'Repeater ID' line")
        return
    ctx.dirty = True
    ctx.cmd("set name absent")                    # an edit of the prefs, so prefs.json holds them all
    time.sleep(1)
    src, dst = (radio.self_hash + 0x40) & 0xFF, (radio.self_hash + 0x41) & 0xFF
    fresh = ctx.fresh_status()

    def pref():
        m = re.search(rb"\bfwd_filter:(\w+)", t.file_get(PREFS_FILE) or b"")
        return m and m.group(1)

    t.stop()
    if not res.check("prefs.json holds fwd_filter", pref() is not None, repr(t.file_get(PREFS_FILE))):
        ctx.boot()
        return
    files = (("no file", None), ("ZephCore's table with a dead pair", up_table(src, dst)),
             ("foreign bytes", bytes(range(200, 256)) * 9))
    for (label, data), want_pref in zip(files, (b"1", b"0", b"1")):
        t.stop()
        t.file_rm()
        t.file_rm(devlib.LEGACY_FILE)
        if data is not None:
            t.file_put(data, devlib.LEGACY_FILE)
        t.file_put(re.sub(rb"\b(fwd_filter:)\w+", rb"\g<1>" + want_pref, t.file_get(PREFS_FILE)), PREFS_FILE)
        ctx.boot()
        res.expect("%s: this filter starts fresh" % label, ctx.cmd("filter").s, fresh)
        for sub in ("status", "dead", "top"):
            res.expect("%s: `filter %s` is not a command" % (label, sub), ctx.cmd("filter " + sub).s, USAGE)
        ctx.cmd("filter add type=advert hsize=4")
        res.expect("%s: `filter on`" % label, ctx.cmd("filter on").s, "OK - filter on")
        st = parse_status(ctx.cmd("filter").s)
        res.check("%s: `filter on` switched this filter on" % label, st and st["on"] and st["rules"] == 1, repr(st))
        res.expect("%s: `filter off`" % label, ctx.cmd("filter off").s, "OK - filter off")
        res.expect("%s: `filter clear`" % label, ctx.cmd("filter clear").s, "OK - rules cleared (chans kept)")
        res.expect("%s: `filter off` and `clear` acted on this filter" % label, ctx.cmd("filter").s, fresh)
        res.expect("%s: another pref set and saved" % label, ctx.cmd("set name absent " + want_pref.decode()).s, "OK")
        if data is not None:
            time.sleep(max(0.0, 12 - t.uptime_s()))      # the boot advert first
            wire = devlib.oracle_client.packet(1, 0, bytes([dst, src]) + radio.unique(18))
            res.check("%s: a request of the pair src > dst is relayed" % label, radio.send(wire), "not relayed")
        ctx.wait_saved()
        t.stop()
        res.expect("%s: <base>/filter as it was" % label, t.file_get(devlib.LEGACY_FILE), data)
        res.expect("%s: fwd_filter as it was" % label, pref(), want_pref)
    t.file_rm(devlib.LEGACY_FILE)
    ctx.boot()


# ---------------------------------------------------------------- remote admin over the mesh

def check_remote(ctx):
    """Log in as admin over injected packets, send `filter` commands as CLI text messages, decrypt the
    repeater's replies from its transmits and compare them with the console's."""
    res = ctx.res
    res.group = "remote"
    if not (ctx.native and ctx.t.inject):
        res.skip("remote admin", "needs the native build with the lora_inject radio (nativesim)")
        return
    try:
        import nacl.bindings as nb
        import nacl.signing
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as e:
        res.skip("remote admin", "needs PyNaCl and cryptography (%s)" % e)
        return
    import hashlib
    import hmac
    oc = devlib.oracle_client
    ctx.fresh_boot()
    time.sleep(12)
    radio = Radio(ctx)
    ctx.dirty = True
    rep_pub = bytes.fromhex((ctx.cmd("get public.key").s or "> ")[2:])
    if len(rep_pub) != 32:
        res.check("repeater public key", False, "get public.key gave %r" % rep_pub.hex())
        return
    for i in range(1, 256):
        key = nacl.signing.SigningKey(bytes([i]) * 32)
        pub = bytes(key.verify_key)
        if pub[0] != rep_pub[0]:
            break
    secret = nb.crypto_scalarmult(nb.crypto_sign_ed25519_sk_to_curve25519(bytes(key) + pub),
                                  nb.crypto_sign_ed25519_pk_to_curve25519(rep_pub))

    def seal(plain):
        return oc.group_payload(secret, plain)[1:]          # MAC(2) | AES-128-ECB, as encryptThenMAC

    def unseal(mac_ct):
        mac, ct = mac_ct[:2], mac_ct[2:]
        if hmac.new(secret, ct, hashlib.sha256).digest()[:2] != mac or not ct or len(ct) % 16:
            return None
        d = Cipher(algorithms.AES(secret[:16]), modes.ECB()).decryptor()
        return d.update(ct) + d.finalize()

    def wait_tx(n0, pred, wait=6.0):
        end = time.monotonic() + wait
        while time.monotonic() < end:
            for ev in ctx.t.radio_events()[n0:]:
                if ev[0] == "tx":
                    p = parse_wire(ev[2])
                    if p and pred(p):
                        return p
            time.sleep(0.05)
        return None

    ts = [1800000000]

    def remote(cmd):
        ts[0] += 5
        body = struct.pack("<I", ts[0]) + bytes([1 << 2]) + cmd.encode("latin-1")   # TXT_TYPE_CLI_DATA
        wire = oc.packet(1, 2, bytes([rep_pub[0], pub[0]]) + seal(body))
        n0 = radio.inject_ok(wire)
        p = wait_tx(n0, lambda p: (p[0] >> 2) & 15 == 2 and p[3][:2] == bytes([pub[0], rep_pub[0]]))
        if p is None:
            return None
        plain = unseal(p[3][2:])
        if plain is None:
            return b"<undecryptable>"
        return plain[5:].split(b"\0", 1)[0]

    mark = ctx.t.out_mark()
    login = oc.packet(1, 7, bytes([rep_pub[0]]) + pub + seal(struct.pack("<I", ts[0]) + b"password"))
    n0 = radio.inject_ok(login)
    resp = wait_tx(n0, lambda p: p[3][:2] == bytes([pub[0], rep_pub[0]]))
    logged = ctx.t.wait_out("Login success", mark, 3)
    res.check("admin login over the mesh (default password)", logged and resp is not None,
              "login log %r, response %r" % (logged, resp))
    if not logged:
        return

    def same(cmd, want=None):
        got = remote(cmd)
        local = ctx.cmd(cmd).text
        if want is not None:
            res.expect("remote %r" % cmd, got, want)
        res.check("remote %r equals the console's reply" % cmd, got == local, "remote %r, console %r" % (got, local))

    same("filter", ctx.fresh_status().encode())
    mark = ctx.t.out_mark()
    got = remote("filter add type=advert hsize=4")
    res.expect("remote edit", got, b"OK - rule 0 added")
    res.expect("remote edit visible on the console", ctx.cmd("filter list").s, "0: drop type=advert hsize=4")
    time.sleep(SAVE_DELAY_S + 0.6)
    res.check("remote edit saved 3 s later", len(ctx.t.saves_since(mark)) == 1, "saves %r" % ctx.t.saves_since(mark))
    for i in range(6):
        ctx.cmd("filter add type=txt,data,msg route=flood hops=(1,%d) len=[10,120] chanhash=%02x hsize=4 "
                "action=forward" % (i + 3, i))
    same("filter list")
    same("filter list 3")
    same("ab|filter list")
    same("ab|jfilter")
    same("ab|filter")
    same("filter get 1")
    same("filter chan list")
    same("jfilter list 3")
    same("filterx", b"Unknown command")
    same("jfilterx", b"Unknown command")
    same("filter status", USAGE.encode())
    same("filter deadpair")
    same("ab|jfilter deadpair status")
    same("filter spam")
    for cmd, want in (("filter insert 1 type=msg src=0a rssi=[*,-100)", b"OK - rule 1 inserted"),
                      ("filter replace 0 type=req,response,msg,path route=direct len=[10,184] snr=[-20.25,10.5] "
                       "src=01,02,03,04 rssi=[-120,-20) region=unscoped prob=50 throttle=65535",
                       b"OK - rule 0 replaced"),
                      ("jfilter deadpair on", b"OK - deadpair on"),
                      ("filter spam threshold 70", b"OK - spam threshold 70" if ctx.caps[3] else NO_SCORER.encode())):
        res.expect("remote %r" % cmd, remote(cmd), want)
    same("filter get 0")
    same("filter list")
    same("filter list 1")
    same("filter deadpair")
    same("filter spam")
    ctx.cmd("filter deadpair off")
    ctx.cmd("filter spam threshold 80")
    got = remote("filter clear")
    res.expect("remote clear", got, b"OK - rules cleared (chans kept)")
    res.expect("cleared on the console", ctx.cmd("filter list").s, "no rules")

    # read-only and guest logins reach no CLI, so no `filter` command
    res.expect("set ro.password", ctx.cmd("set ro.password rosecret").s, "OK")
    guest_pw = (ctx.cmd("get guest.password").s or "> ")[2:].encode("latin-1")   # empty: an empty login is a guest
    taken = {rep_pub[0], pub[0]}
    for role, pw in (("read-only", b"rosecret"), ("guest", guest_pw)):
        for i in range(2, 256):
            k2 = nacl.signing.SigningKey(bytes([i]) * 32)
            pub2 = bytes(k2.verify_key)
            if pub2[0] not in taken:
                break
        taken.add(pub2[0])
        sec2 = nb.crypto_scalarmult(nb.crypto_sign_ed25519_sk_to_curve25519(bytes(k2) + pub2),
                                    nb.crypto_sign_ed25519_pk_to_curve25519(rep_pub))
        ts[0] += 5
        mark = ctx.t.out_mark()
        login = oc.packet(1, 7, bytes([rep_pub[0]]) + pub2 + oc.group_payload(sec2, struct.pack("<I", ts[0]) + pw)[1:])
        n0 = radio.inject_ok(login)
        resp = wait_tx(n0, lambda p: p[3][:2] == bytes([pub2[0], rep_pub[0]]))
        res.check("%s login over the mesh" % role, ctx.t.wait_out("Login success", mark, 3) and resp is not None,
                  "response %r" % (resp,))
        before = (ctx.cmd("filter").s, ctx.cmd("filter list").s)
        for cmd in ("filter on", "filter add type=advert", "filter"):
            ts[0] += 5
            body = struct.pack("<I", ts[0]) + bytes([1 << 2]) + cmd.encode("latin-1")
            n0 = radio.inject_ok(oc.packet(1, 2, bytes([rep_pub[0], pub2[0]]) + oc.group_payload(sec2, body)[1:]))
            p = wait_tx(n0, lambda p: (p[0] >> 2) & 15 == 2 and p[3][:2] == bytes([pub2[0], rep_pub[0]]), wait=4.0)
            res.check("%s %r gets no reply" % (role, cmd), p is None, "a reply was sent")
        res.expect("%s: the filter unchanged on the console" % role, (ctx.cmd("filter").s, ctx.cmd("filter list").s),
                   before)
    ctx.cmd("set ro.password")


# ---------------------------------------------------------------- main

GROUPS = [("dispatch", check_dispatch), ("replies", check_replies), ("generated", check_generated),
          ("persist", check_persist), ("flush", check_flush), ("extras", check_extras), ("capacity", check_capacity),
          ("erase", check_erase), ("damaged", check_damaged), ("rx", check_rx), ("absent", check_absent),
          ("remote", check_remote)]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    tg = ap.add_mutually_exclusive_group(required=True)
    tg.add_argument("--port", help="serial port of a repeater (e.g. /dev/ttyACM0, COM5)")
    tg.add_argument("--native", help="native_sim repeater executable (zephcore_native_linux.exe)")
    ap.add_argument("--baud", type=int, default=115200, help="serial baud rate (USB CDC ignores it)")
    ap.add_argument("--lfsimg", help="lfsimg tool (native; nativesim/run.sh builds it)")
    ap.add_argument("--workdir", default="device-check-work", help="native: flash image and logs go here")
    ap.add_argument("--inject", action="store_true", help="native: the build has the lora_inject radio")
    ap.add_argument("--filter-native", action="append",
                    help="filter_native executable; repeat for several capacities, the one matching the "
                    "device is used (default: build-filter-tests/native*)")
    ap.add_argument("--only", help="comma-separated groups (default: all)")
    ap.add_argument("--skip", help="comma-separated groups to leave out")
    ap.add_argument("--reset", choices=("boot", "cli"), default=None,
                    help="how sessions start fresh: boot (native default: remove the file, power on) or "
                    "cli (serial: commands only)")
    ap.add_argument("--gen-seeds", type=int, default=6, help="generated sequences to replay")
    ap.add_argument("--log", default=None, help="log file (default: filter-check-<time>.log)")
    ap.add_argument("--json", default=None, help="also write the results as JSON here")
    ap.add_argument("--discard-filter-config", action="store_true",
                    help="serial: run although the filter is not fresh; its rules and channels are lost")
    ap.add_argument("--allow-erase", action="store_true",
                    help="serial: also run the factory-reset checks (wipes the whole node)")
    ap.add_argument("--keep-repeating", action="store_true",
                    help="serial: never turn relaying off; the session replays (which add drop rules) are skipped")
    args = ap.parse_args()
    if args.reset is None:
        args.reset = "boot" if args.native else "cli"
    logpath = args.log or "filter-check-%s.log" % time.strftime("%Y%m%d-%H%M%S")
    os.makedirs(os.path.dirname(os.path.abspath(logpath)), exist_ok=True)
    log = devlib.RunLog(logpath)
    res = Results(log)
    log.note("argv: %r" % sys.argv)
    if args.native:
        if not args.lfsimg:
            ap.error("--native needs --lfsimg")
        target = devlib.NativeTarget(args.native, args.workdir, log, args.lfsimg, inject=args.inject)
    else:
        target = devlib.SerialTarget(args.port, args.baud, log)
    ctx = Ctx(args, target, log, res)
    only = set(args.only.split(",")) if args.only else None
    skip = set(args.skip.split(",")) if args.skip else set()
    started = time.monotonic()
    rc = 0
    try:
        ctx.boot(erase_flash=bool(args.native))
        if preflight(ctx):
            for name, fn in GROUPS:
                if (only and name not in only) or name in skip:
                    continue
                try:
                    if ctx.con is None or not target.alive():
                        ctx.boot()
                    fn(ctx)
                except (CheckError, LinkClosed) as e:
                    res.group = name
                    res.check("group ran to the end", False, "%s: %s" % (type(e).__name__, e))
                    log.note(traceback.format_exc())
                    try:
                        if args.native:
                            ctx.boot()
                        else:
                            ctx.con = target.connect()
                    except Exception as e2:
                        log.note("reconnect failed: %s" % e2)
            if target.alive() or not args.native:
                restore(ctx)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        rc = 130
        salvage(ctx)
    except Exception as e:
        res.group = "tool"
        res.check("tool ran", False, "%s: %s" % (type(e).__name__, e))
        log.note(traceback.format_exc())
        salvage(ctx)
    finally:
        if ctx.dirty and not args.native:
            print("\nWARNING: the filter may not be in a fresh state. Check with `filter`, `filter list`, "
                  "`filter chan list`; restore with `filter clear`, `filter chan del <name>` for each channel, "
                  "`filter chan add Public %s`, `filter ratelimit advert 0`, `filter off`." % PUBLIC_PSK_HEX,
                  file=sys.stderr)
            if ctx.regions_added:
                print("Regions added by the check (RAM only, gone at the next reboot): %r" % ctx.regions_added,
                      file=sys.stderr)
        if ctx.repeat_saved == "> on" and not args.native:
            print("WARNING: relaying was turned off for the check and may still be off (it is saved): "
                  "send `set repeat on`.", file=sys.stderr)
        if ctx.name_saved is not None and not args.native:
            print("WARNING: the node name was changed for the check and may not be restored: send "
                  "`set name %s`." % ctx.name_saved, file=sys.stderr)
        target.stop()
    c = res.counts()
    summary = "%d passed, %d failed, %d skipped in %.0f s; log: %s" % (
        c.get("PASS", 0), c.get("FAIL", 0), c.get("SKIP", 0), time.monotonic() - started, logpath)
    print("\n" + ("INTERRUPTED: " if rc == 130 else "FAIL: " if c.get("FAIL") else "PASS: ") + summary)
    log.note(summary)
    log.close()
    if args.json:
        with open(args.json, "w") as f:
            json.dump({"results": res.items, "counts": c}, f, indent=1)
    if rc:
        return rc
    return 1 if c.get("FAIL") else 0


if __name__ == "__main__":
    sys.exit(main())
