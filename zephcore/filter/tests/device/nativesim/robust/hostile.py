#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Hostile input against the native repeater (best run on the ASan + UBSan build).

    hostile.py console  --exe EXE --lfsimg LFSIMG --filter-native FN --workdir DIR [--minutes 20] [--seed N]
    hostile.py packets  ... [--rate 200]
    hostile.py storage  ...
    hostile.py powercut ...

console  random and malformed `filter` commands from the CLI grammar (tests/differential/fuzzgen.py), raw
         bytes (overlong lines, control bytes, NULs, no newline), bursts faster than the replies, other
         repeater commands, `region load`, and the same commands as CLI messages over the mesh from a
         logged-in admin, with and without the `xx|` header, some with the alias `jfilter`.
packets  a flood of fuzzgen-steered, valid, malformed, truncated and random packets through the stand-in
         radio while rules of every kind are active (content rules on stored channels, path, region,
         throttle, prob, hops, len, snr, rssi, src, hsize), with the advert limit, the dead-pair back-off and the
         spam scorer, and with console edits during the flood.
storage  saves on a nearly full LittleFS volume, and the filter file corrupted between boots, its extension
         block also with a right CRC over wrong contents.
powercut power cuts at random moments around the deferred save.

Every phase watches for: the process dying, a sanitizer report, the console not answering within the probe
timeout, and wrong state: after each phase the filter must reload to what the console showed, the console
after a boot must show what filter_native loads from the same file bytes, and a saved file must have in its
extension block what the console showed, with every rule that has src= or rssi= disabled in its own record.
Exit 0 when nothing was found.
A JSON summary goes to DIR/summary.json.
"""

import argparse
import collections
import json
import os
import pathlib
import random
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rlib  # noqa: E402
from rlib import CheckError, Finding, devlib, fuzzgen, oc  # noqa: E402

SAVE_WAIT = devlib.SAVE_DELAY_S + 0.8

SAFE_CMDS = [
    "ver", "board", "clock", "get name", "get public.key", "get radio", "get repeat", "get af", "get tx",
    "get flood.max", "get advert.interval", "get role", "neighbors", "stats-core", "stats-radio",
    "stats-packets", "clear stats", "region", "region list", "fwd", "fwd list", "fwd stats", "fwd help",
    "filter status", "filter dead", "filter top", "get acl", "advert", "discover.neighbors", "get cad.stats",
    "get dutycycle",
    "region put RobZ", "region remove RobZ", "region put #RobY", "region remove #RobY", "region default RobZ",
    "fwd add both deny route=direct hops=60", "fwd del 0", "fwd clear", "set name Robust", "get name",
    "filterx", "FILTER", " filter", "   filter list", "filter\tlist", "ab|filter", "ab|filter list",
    "zz|filter chan list", "a|filter", "|||filter", "ab|", "ab|filterx", "filter ", "filter  ", "time 1800000000",
    "jfilter", "jfilterx", "jjfilter", "ab|jfilter list", "j", "jfilter chan list",
    "get lat", "get lon", "log", "stats", "help",
]


class Phase:
    def __init__(self, args, name):
        self.args = args
        self.name = name
        self.rng = random.Random(args.seed)
        self.wd = pathlib.Path(args.workdir)
        self.wd.mkdir(parents=True, exist_ok=True)
        self.log = devlib.RunLog(self.wd / ("%s.log" % name))
        self.fw = rlib.Firmware(args.exe, self.wd / "fw", self.log, args.lfsimg, san_dir=args.san_dir)
        self.fn = devlib.FilterNative(args.filter_native)
        self.counts = collections.Counter()
        self.findings = []
        self.notes = []
        self.rss = []
        self.probe_ms = []
        self.con = None
        self.t0 = time.monotonic()

    def say(self, text):
        line = "%s [%s] %s" % (rlib.now(), self.name, text)
        print(line, flush=True)
        self.log.note(text)

    def boot(self, erase=False):
        self.con = self.fw.boot(erase_flash=erase)
        self.counts["boots"] += 1
        return self.con

    def probe(self, what):
        t = time.monotonic()
        st = rlib.probe(self.con, self.fw, what, timeout=self.args.probe_timeout)
        self.probe_ms.append(int((time.monotonic() - t) * 1000))
        rss = self.fw.rss_kb()
        if rss:
            self.rss.append((round(time.monotonic() - self.t0), rss))
        self.counts["probes"] += 1
        return st

    def snapshot(self):
        return devlib.filter_snapshot(self.con)

    @staticmethod
    def as_shown(data, scorer):
        """The file as devlib.file_errors() expects it from what the console shows: without the scorer's settings, which
        a build that has no scorer keeps and does not show, and without what stands in the unused bound of an rssi=
        interval that is open on that side."""
        if not data:
            return data
        cc = devlib.cfgcodec
        v7, ext = cc.split(data)
        fields = []
        for fid, v in cc.ext_fields(ext) or []:
            if fid == cc.EXT_SPAM and not scorer:
                continue
            r = cc.ext_rule(v[1:]) if fid == cc.EXT_RULE and v else None
            if r and r[2]:
                lo, hi, flags = r[2]
                rssi = (0 if flags & devlib.IV_LO_ANY else lo, 0 if flags & devlib.IV_HI_ANY else hi, flags)
                v = cc.ext_rule_field(v[0], r[0], r[1], rssi)
            fields.append((fid, v))
        return v7 + (cc.ext_block(fields) if fields else b"")

    def reload_check(self, label):
        """Wait for the deferred save, take the console's view, cut the power, and check that the file
        gives that view in filter_native and that the firmware shows it again after the boot."""
        self.probe("%s: before the reload check" % label)
        time.sleep(SAVE_WAIT)
        before = self.snapshot()
        scorer = "no spam scorer" not in (self.con.cmd("filter spam").s or "")
        self.fw.check_alive(label)
        self.fw.stop()
        data = self.fw.file_get()
        want = rlib.fn_snapshot(self.fn, data or b"") if data is not None else None
        wrong = devlib.file_errors(self.as_shown(data, scorer), before)
        if wrong:
            raise Finding("%s: the saved file is not what the console showed: %s" % (label, "; ".join(wrong)))
        self.boot()
        self.probe("%s: after the boot" % label)
        after = self.snapshot()
        self.counts["reload_checks"] += 1
        if not rlib.same_state(before, after):
            raise Finding("%s: state after a power cycle differs from before: %s" %
                      (label, rlib.state_diff(before, after)))
        if want is not None and not rlib.same_state(after, want):
            raise Finding("%s: console differs from filter_native's load of the saved file: %s" %
                      (label, rlib.state_diff(after, want)))
        return after

    def finish(self, ok):
        self.fw.stop()
        self.fn.close()
        summ = {
            "phase": self.name, "seed": self.args.seed, "minutes": round((time.monotonic() - self.t0) / 60, 2),
            "ok": ok, "findings": self.findings, "notes": self.notes, "counts": dict(self.counts),
            "rss_kb_first_last_max": [self.rss[0][1], self.rss[-1][1], max(r for _, r in self.rss)]
            if self.rss else None,
            "probe_ms_median_max": [sorted(self.probe_ms)[len(self.probe_ms) // 2], max(self.probe_ms)]
            if self.probe_ms else None,
            "env": rlib.env_report(),
        }
        (self.wd / "summary.json").write_text(json.dumps(summ, indent=1))
        self.say("%s: %s" % ("PASS" if ok else "FAIL", json.dumps({k: summ[k] for k in
            ("minutes", "counts", "rss_kb_first_last_max", "probe_ms_median_max")})))
        for f in self.findings:
            self.say("FINDING: %s" % f)
        self.log.close()
        return 0 if ok else 1


# ---------------------------------------------------------------- console

class ConsolePhase(Phase):
    def __init__(self, args):
        super().__init__(args, "console")
        self.gen = fuzzgen.Gen(args.seed)
        self.admin = None

    def grammar_text(self):
        """One `filter` argument string from the fuzzer's CLI grammar, as raw bytes."""
        self.gen.blocks = []
        x = self.rng.random()
        if x < 0.1:
            self.gen.gen_region()
            item = self.gen.blocks[-1][-1]
            return None, b"region put " + oc.unesc(item[len("region "):]) if item.startswith("region ") else b"region"
        self.gen.gen_cli()
        item = self.gen.blocks[-1][-1]
        text = oc.unesc(item[4:]) if item.startswith("cli ") else b""
        return text, None

    def grammar_line(self):
        text, other = self.grammar_text()
        if other is not None:
            return other
        word = b"jfilter" if self.rng.random() < 0.1 else b"filter"
        return word + (b" " + text if text else b"")

    def junk(self):
        g = self.rng
        n = g.choice([0, 1, 3, 10, 50, 200, 255, 256, 300, 600, 1500])
        alphabet = g.choice([bytes(range(256)), b"\x00\x01\x02\x7f\x08\x1b[A\x03\x04\x1a", b"filter add=\"|*^$\\ ",
                     b"\r\n\r\n\r", b"\x00"])
        return bytes(g.choice(alphabet) for _ in range(n))

    def other_cmd(self):
        return self.rng.choice(SAFE_CMDS).encode()

    def region_load(self):
        g = self.rng
        lines = [b"region load"]
        for _ in range(g.randint(0, 8)):
            ind = b" " * g.choice([0, 1, 1, 2, 3, 7, 8, 12])
            name = g.choice([b"RobA", b"RobB", b"#RobC", b"x" * 40, b"", b"Rob D", b"F", b"jfilter", b"filter"])
            tail = g.choice([b"", b" F", b" FF", b" x", b"\x00", b" F " + b"q" * 100])
            lines.append(ind + name + tail)
        if g.random() < 0.6:
            lines.append(b"")                                        # commit
        elif g.random() < 0.5:
            lines.append(self.grammar_line())                        # an unindented command aborts the load
        return lines

    def send_lines(self, lines, wait=True):
        data = b"".join(l + self.rng.choice([b"\r", b"\r", b"\n", b"\r\n"]) for l in lines)
        self.con.send_raw(data)
        if wait:
            self.con.drain(quiet=0.15, limit=20.0)

    def remote_one(self):
        g = self.rng
        x = g.random()
        if x < 0.55:
            cmd = self.grammar_line()
        elif x < 0.7:
            cmd = self.other_cmd()
        elif x < 0.8:
            cmd = self.junk()[:150]
        else:
            cmd = g.choice([b"filter", b"filter list", b"filter chan list", b"filter stats", b"filter ratelimit",
                            b"jfilter", b"filter top"])
        if g.random() < 0.4:
            cmd = g.choice([b"ab", b"zz", b"\x01\x02", b"||", b"  "]) + b"|" + cmd
        if g.random() < 0.08:
            # the longest text a CLI message carries: 180 cipher bytes, 4 timestamp + 1 flags
            cmd = (cmd + b" " + bytes(g.randrange(33, 127) for _ in range(200)))[:171]
            self.counts["remote_max_len"] += 1
        elif g.random() < 0.05:
            for line in self.region_load()[:-1]:
                self.fw.inject_rx(self.admin.cli_wire(line[:171] or b" "))
            self.counts["remote_region_load"] += 1
        cmd = cmd[:171]
        self.counts["remote"] += 1
        y = g.random()
        if y < 0.08:
            wire = self.admin.cli_wire(cmd, ts=self.admin.ts)                # same timestamp: the retry path
            self.counts["remote_retry"] += 1
        elif y < 0.12:
            wire = self.admin.cli_wire(cmd, ts=self.admin.ts - g.randint(1, 1000))   # replayed: refused
            self.counts["remote_replay"] += 1
        elif y < 0.16:
            wire = self.admin.cli_wire(cmd, flags=g.choice([0, 2, 3, 7]))    # plain text / other text types
            self.counts["remote_flags"] += 1
        else:
            wire = self.admin.cli_wire(cmd)
        self.fw.inject_rx(wire)

    def replies_quiet(self, quiet=3.0, limit=60.0):
        """Wait until the repeater has sent no reply to the admin for `quiet` seconds: replies to earlier
        remote commands queue for airtime, and the next one seen would be taken for this command's."""
        last, seen, end = time.monotonic(), None, time.monotonic() + limit
        while time.monotonic() < end and time.monotonic() - last < quiet:
            n = sum(1 for ev in self.fw.radio_events() if ev[0] == "tx" and self.admin.is_reply(rlib.parse_wire(ev[2])))
            if n != seen:
                seen, last = n, time.monotonic()
            time.sleep(0.2)

    def remote_compare(self):
        """A read-only command over the mesh and on the console: same reply."""
        g = self.rng
        cmd = g.choice([b"filter", b"filter list", b"filter chan list", b"filter list 1", b"filter ratelimit",
                        b"jfilter list", b"filter dead"])
        hdr = g.choice([b"", b"", b"ab|"])
        self.replies_quiet()
        self.con.drain(quiet=0.3, limit=5.0)
        got = self.admin.command(hdr + cmd)
        local = self.con.cmd(hdr + cmd).text
        self.counts["remote_compared"] += 1
        if got is None:
            self.counts["remote_no_reply"] += 1
            self.notes.append("no remote reply to %r (radio busy?)" % (hdr + cmd))
            return
        if got != local:
            raise Finding("remote reply differs from the console's for %r: remote %r, console %r" %
                      (hdr + cmd, got, local))

    def login(self):
        ts = self.admin.ts + 1000 if self.admin else None
        self.admin = rlib.Admin(self.fw, self.con)
        if ts:
            self.admin.ts = ts
        for _ in range(3):
            self.admin.ts += 10
            if self.admin.login():
                return
            time.sleep(1)
        raise CheckError("admin login over the mesh failed")

    def run(self):
        a = self.args
        self.boot(erase=True)
        time.sleep(12)                    # the boot advert first: the radio is deaf while it transmits
        self.login()
        end = self.t0 + a.minutes * 60
        next_reload = time.monotonic() + a.reload_every
        n = 0
        while time.monotonic() < end:
            g = self.rng
            x = g.random()
            n += 1
            if x < 0.30:
                line = self.grammar_line()
                self.send_lines([line], wait=g.random() < 0.7)
                self.counts["grammar"] += 1
            elif x < 0.38:
                self.con.send_raw(self.junk())
                self.counts["junk"] += 1
            elif x < 0.42:
                self.con.send_raw(b"filter add text=" + bytes(g.randrange(33, 127) for _ in range(g.choice([250, 256, 400, 1000]))) + b"\r")
                self.counts["overlong"] += 1
            elif x < 0.50:
                burst = [self.grammar_line() if g.random() < 0.6 else self.other_cmd() for _ in range(g.randint(5, 80))]
                self.send_lines(burst, wait=False)
                self.counts["burst_lines"] += len(burst)
                self.counts["bursts"] += 1
            elif x < 0.62:
                self.send_lines([self.other_cmd()], wait=g.random() < 0.7)
                self.counts["other"] += 1
            elif x < 0.66:
                self.send_lines(self.region_load(), wait=True)
                self.counts["region_load"] += 1
            elif x < 0.90:
                self.remote_one()
            elif x < 0.93:
                self.probe("console fuzz")
                self.remote_compare()
            else:
                self.probe("console fuzz")
            if n % 25 == 0:
                self.probe("console fuzz")
            if time.monotonic() >= next_reload:
                self.reload_check("console fuzz, %d actions" % n)
                time.sleep(12)
                self.login()
                next_reload = time.monotonic() + a.reload_every
        self.counts["actions"] = n
        self.reload_check("console fuzz end")


# ---------------------------------------------------------------- packets

BASE_RULES = [
    "add chan=Public text=^drop-me",
    "add chan=#test sender=^Bot",
    "add chan=Public,#test,priv sender=Alice action=forward",
    "add type=txt text=BEACON throttle=5",
    "add type=advert throttle=2 action=forward",
    "add path=^AB>CD region=RobN",
    "add path=EE$ hsize=1",
    "add region=unscoped type=txt,data prob=50",
    "add region=RobS hops=[2,5]",
    "add type=msg,req len=(10,100) snr=[-10,5] action=forward",
    "add hsize=2,3 route=direct prob=30",
    "add chanhash=11 action=forward",
    "add type=trace,control,raw,multipart prob=30",
    "add type=ack throttle=1",
    "add type=anonreq,response,path hops=(3,64]",
    "add sender=\"Test Bot\" text=\"hello world\"",
    "add text=^RX|^ID:\\d prob=70 throttle=3",
    "add type=req,msg,path src=03,0a,AB prob=50",
    "insert 0 rssi=[*,-110) type=txt,advert throttle=3",
]


class PacketPhase(Phase):
    def __init__(self, args):
        super().__init__(args, "packets")
        self.channels = {}
        self.regions = ["RobN", "RobS", "#RobE"]

    def setup_rules(self):
        c = self.con
        c.cmd("filter clear")
        for r in self.regions:
            c.cmd("region put %s" % r)
        for name, psk in (("#test", None), ("priv", bytes(range(16))), ("#robust", None)):
            c.cmd("filter chan add %s%s" % (name, (" " + psk.hex()) if psk else ""))
        self.channels = {"Public": rlib.PUBLIC_PSK, "#test": oc.hashtag_secret("#test"), "priv": bytes(range(16)),
                 "#robust": oc.hashtag_secret("#robust")}
        bad = []
        for r in BASE_RULES:
            rep = c.cmd("filter " + r).s or ""
            if not rep.startswith("OK"):
                bad.append("%s -> %s" % (r, rep))
        gen = fuzzgen.Gen(self.args.seed + 1)
        for _ in range(8):
            txt = gen.gen_add()
            c.cmd(("filter " + txt)[:255])
        for line in ("ratelimit advert 1", "deadpair on", "spam drop", "spam threshold 60", "on"):
            c.cmd("filter " + line)
        if bad:
            self.notes.append("base rules refused: %s" % bad)
        return bad

    def run(self):
        a = self.args
        self.boot(erase=True)
        time.sleep(12)
        self_hash = None
        for _, line in self.fw.out:
            m = devlib.re.search(r"Repeater ID: ([0-9a-f]{2})", line)
            if m:
                self_hash = int(m.group(1), 16)
        bad = self.setup_rules()
        if bad:
            self.say("base rules refused (the test's own syntax, not a finding): %s" % bad)
        signer = rlib.Signer(700, a.seed)
        maker = rlib.PacketMaker(a.seed, self_hash, self.regions, self.channels, signer)
        edit_gen = fuzzgen.Gen(a.seed + 2)
        end = self.t0 + a.minutes * 60
        next_edit = time.monotonic() + 10
        next_restore = time.monotonic() + 120
        next_reload = time.monotonic() + a.reload_every
        last_limiter = 0
        batch_s = 0.05
        while time.monotonic() < end:
            t = time.monotonic()
            k = max(1, int(a.rate * batch_s))
            wires = [maker.one() for _ in range(k)]
            self.fw.inject_many(wires, snr=self.rng.randint(-60, 40), rssi=self.rng.randint(-130, -20))
            self.counts["injected"] += k
            if self.rng.random() < 0.01:
                self.fw.inject_line(self.rng.choice([b"rx zz 1 2\n", b"rx 1 1 1\n", b"rx \n", b"garbage\n",
                                     b"rx " + b"ab" * 300 + b" 1 1\n", b"rx 00 x y\n"]))
                self.counts["bad_lines"] += 1
            for ev in self.fw.new_radio_events():
                self.counts["ev_%s_%s" % (ev[0], ev[3] or "tx")] += 1
            if time.monotonic() >= next_edit:
                st = self.probe("packet flood")
                if st["limiter"] < last_limiter:
                    self.notes.append("limiter count went down %d -> %d (a reset command?)" % (last_limiter, st["limiter"]))
                last_limiter = st["limiter"]
                for _ in range(self.rng.randint(1, 4)):
                    edit_gen.blocks = []
                    edit_gen.gen_cli()
                    item = edit_gen.blocks[-1][-1]
                    text = oc.unesc(item[4:]) if item.startswith("cli ") else b""
                    line = (b"filter " + text)[:255]
                    if any(b in line for b in (0, 8, 10, 13, 127)):
                        continue
                    self.con.cmd(line)
                    self.counts["edits"] += 1
                for line in ("filter stats", "filter deadpair", "filter spam"):
                    self.con.cmd(line)
                next_edit = time.monotonic() + self.rng.uniform(5, 20)
            if time.monotonic() >= next_restore:
                self.setup_rules()
                self.counts["restores"] += 1
                next_restore = time.monotonic() + 120
            if time.monotonic() >= next_reload:
                self.reload_check("packet flood")
                time.sleep(2)
                self.setup_rules()
                next_reload = time.monotonic() + a.reload_every
            left = batch_s - (time.monotonic() - t)
            if left > 0:
                time.sleep(left)
        # let the queue drain, then the last checks
        quiet_since = time.monotonic()
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline and time.monotonic() - quiet_since < 5:
            if self.fw.new_radio_events():
                quiet_since = time.monotonic()
            time.sleep(0.2)
        st = self.probe("after the flood")
        self.notes.append("final status: %r" % st)
        for line in ("filter stats", "filter deadpair", "filter spam"):
            self.notes.append("final %s: %r" % (line, self.con.cmd(line).s))
        self.reload_check("packet flood end")


# ---------------------------------------------------------------- storage

class StoragePhase(Phase):
    def __init__(self, args):
        super().__init__(args, "storage")
        self.gen = fuzzgen.Gen(args.seed)
        self.pubkey = None

    def add_big_rules(self, n):
        g = self.rng
        for _ in range(n):
            pat = "".join(g.choice("abcdefgh") for _ in range(g.randint(20, 60)))
            self.con.cmd("filter add sender=^%s text=%s type=txt hsize=4 action=forward" % (pat[:40], pat[:60]))

    def check_identity(self, label):
        k = self.con.cmd("get public.key").s
        if self.pubkey is None:
            self.pubkey = k
        elif k != self.pubkey:
            raise Finding("%s: identity changed: %r -> %r" % (label, self.pubkey, k))

    def saves(self, mark):
        return len(self.fw.saves_since(mark))

    def fill(self, free_blocks):
        """Leave about free_blocks blocks free with a filler file (process stopped)."""
        if "/filler " in self.fw.ls():
            self.fw.file_rm("/filler")
        df = self.fw.df()
        used, total, block = int(df["used"]), int(df["total"]), int(df["block"])
        size = max(0, (total - used - free_blocks) * block)
        while True:
            try:
                self.fw.file_put(b"\xa5" * size, "/filler")
                break
            except CheckError:
                if size == 0:
                    raise
                size = max(0, size - block // 2)
        df2 = self.fw.df()
        return size, int(df2["total"]) - int(df2["used"])

    def full_volume(self, end):
        a = self.args
        self.boot(erase=True)
        self.check_identity("first boot")
        self.con.cmd("filter on")
        self.add_big_rules(4)
        self.reload_check("storage setup")
        it = 0
        while time.monotonic() < end:
            it += 1
            self.fw.stop()
            free = self.rng.choice([0, 0, 1, 1, 2, 3, 4, 6])
            size, left = self.fill(free)
            self.counts["fills"] += 1
            self.boot()
            self.probe("boot on a full volume (free %d blocks)" % left)
            self.check_identity("full volume boot")
            mark = self.fw.out_mark()
            s0 = self.snapshot()
            g = self.rng
            x = g.random()
            if x < 0.5:
                self.add_big_rules(g.randint(1, 6))
            elif x < 0.7:
                for _ in range(g.randint(1, 5)):
                    self.con.cmd("filter chan add #r%d" % g.randrange(1000))
            elif x < 0.85:
                self.con.cmd("filter del 0")
                self.con.cmd("filter del 0")
            else:
                self.con.cmd("filter clear")
            time.sleep(SAVE_WAIT)
            s1 = self.snapshot()
            saved = self.saves(mark)
            self.counts["saves_ok" if saved else "saves_failed"] += 1
            # a second edit after a failed save: is the whole state written then?
            if not saved and g.random() < 0.5:
                self.con.cmd("filter del %d" % max(0, len(s1["rules"]) - 1))
                time.sleep(SAVE_WAIT)
                s1 = self.snapshot()
                saved = self.saves(mark)
                self.counts["second_edit"] += 1
            self.probe("after a save on a full volume")
            self.fw.stop()
            data = self.fw.file_get()
            want = rlib.fn_snapshot(self.fn, data or b"") if data is not None else None
            self.boot()
            s2 = self.snapshot()
            self.check_identity("boot after a full-volume save")
            if want is None:
                raise Finding("full volume, free %d: the filter file is gone" % left)
            if not rlib.same_state(s2, want):
                raise Finding("full volume, free %d: console differs from the file's content: %s" %
                          (left, rlib.state_diff(s2, want)))
            if saved and not rlib.same_state(s1, s2):
                raise Finding("full volume, free %d: a logged save did not persist the state: %s" %
                          (left, rlib.state_diff(s1, s2)))
            if not saved and not rlib.same_state(s0, s2) and not rlib.same_state(s1, s2):
                raise Finding("full volume, free %d: no save logged, but the state after the boot is neither "
                          "the old nor the new one: %s" % (left, rlib.state_diff(s0, s2)))
            if g.random() < 0.25:
                self.fw.stop()
                self.fw.file_rm("/filler")
                self.boot()
        self.notes.append("full-volume iterations: %d" % it)

    def corrupt(self, data):
        g = self.rng
        b = bytearray(data)
        x = g.random()
        how = ""
        if x < 0.2 and len(b) >= 7:
            v7, ext = devlib.cfgcodec.split(data)
            body = bytearray(ext[7:-2]) or bytearray(b"\1\1\1\2\2\2\x46")
            for _ in range(g.randint(0, 3)):
                body[g.randrange(len(body))] = g.choice([0, 1, 2, 3, 4, 5, 7, 9, 255, g.randrange(256)])
            if g.random() < 0.3:
                i = g.randrange(len(body) + 1)
                body[i:i] = g.choice([b"\1\1\1", b"\7\2ab", b"\3\5\0\1\1\1\x0a", b"\3\x09\1\1\2\5\0\0\0\0\x0c"])
            return v7 + devlib.ext_wrap(bytes(body)), "extension block changed, its CRC right"
        x = (x - 0.2) / 0.8
        if x < 0.2 and b:
            for _ in range(g.randint(1, 8)):
                i = g.randrange(len(b))
                b[i] ^= 1 << g.randrange(8)
            how = "bit flips"
        elif x < 0.35:
            b = b[:g.randrange(len(b) + 1)]
            how = "cut at %d" % len(b)
        elif x < 0.45:
            b += bytes(g.randrange(256) for _ in range(g.choice([1, 50, 190, 1000, 9000])))
            how = "extended"
        elif x < 0.55:
            b = bytearray(g.randrange(256) for _ in range(g.choice([0, 1, 5, 7, 197, 4096, 30000])))
            if b and g.random() < 0.5:
                b[0] = 7
            how = "random bytes"
        elif x < 0.75 and len(b) >= 5:
            b[g.randrange(5)] = g.choice([0, 1, 2, 7, 31, 32, 33, 64, 255])
            how = "header byte"
        elif x < 0.85 and len(b) > 7:
            i = g.randrange(7, len(b))
            b[i:i] = bytes(b[7:7 + 190])
            how = "record duplicated"
        else:
            for _ in range(g.randint(1, 30)):
                if b:
                    b[g.randrange(len(b))] = g.randrange(256)
            how = "bytes replaced"
        return bytes(b), how

    def good_file(self):
        """A valid file from filter_native: random rules and channels."""
        fn = self.fn
        fn.raw("wipe")
        fn.raw("cli on")
        for r in ("RobN", "RobS"):
            fn.raw("region " + r)
        for _ in range(self.rng.randint(0, 40)):
            self.gen.blocks = []
            self.gen.gen_cli()
            item = self.gen.blocks[-1][-1]
            if item.startswith("cli "):
                fn.raw(item)
        fn.raw("flush")
        return fn.cfg()

    def corruption(self, end):
        self.fw.stop()
        if "/filler " in self.fw.ls():
            self.fw.file_rm("/filler")
        it = 0
        while time.monotonic() < end:
            it += 1
            self.fw.stop()
            x = self.rng.random()
            source = "legacy" if x < 0.15 else "prev" if x < 0.3 else None    # moved at boot, or jfilter itself
            legacy = source is not None
            base = self.good_file() or b""
            data, how = self.corrupt(base)
            full = False
            if legacy:
                for f in (devlib.FILTER_FILE, devlib.PREV_FILE):
                    if self.fw.file_get(f) is not None:
                        self.fw.file_rm(f)
                self.fw.file_put(data, devlib.LEGACY_FILE if source == "legacy" else devlib.PREV_FILE)
                if self.rng.random() < 0.4:
                    self.fill(self.rng.choice([0, 0, 1]))     # the move's write to jfilter fails
                    full = True
                    self.counts["%s_full" % source] += 1
                    how += ", volume full"
                how = "%s, %s" % (source, how)
            else:
                self.fw.file_put(data)
            self.boot()
            self.probe("boot with a damaged file (%s)" % how)
            got = self.snapshot()
            fresh = {"on": False, "hours": 0, "rules": ["no rules"], "chans": ["0:Public:11"], "deadpair": False,
                     "spam": devlib.SPAM_DEFAULT}
            if source == "legacy" and data[:1] != b"\x07":              # not this filter's: a fresh node
                want = fresh
            else:                                                        # moved, or loaded, as it is
                want = rlib.fn_snapshot(self.fn, data)
            self.counts["corrupt_boots"] += 1
            self.counts[source or "cfg"] += 1
            if not rlib.same_state(got, want):
                raise Finding("damaged file (%s, %d bytes, hex %s): console differs from filter_native: %s" %
                          (how, len(data), data[:64].hex(), rlib.state_diff(got, want)))
            if source == "prev" and not full:
                self.fw.stop()
                if self.fw.file_get(devlib.PREV_FILE) is not None or self.fw.file_get() is None:
                    raise Finding("filter_cfg moved (%s): it is still there, or jfilter is not" % how)
                self.boot()
            if full:
                # the move could not be written, nor the save 3 s later: the next boot moves the file again
                time.sleep(SAVE_WAIT)
                self.fw.stop()
                cfg_now = self.fw.file_get()
                src_now = self.fw.file_get(devlib.LEGACY_FILE if source == "legacy" else devlib.PREV_FILE)
                self.boot()
                again = self.snapshot()
                if cfg_now is not None:
                    want = rlib.fn_snapshot(self.fn, cfg_now)
                    self.counts["%s_full_saved" % source] += 1
                elif src_now != data:
                    raise Finding("full volume (%s): the old file changed before jfilter was written" % how)
                else:
                    self.counts["%s_full_kept" % source] += 1
                if not rlib.same_state(again, want):
                    raise Finding("old file moved on a full volume (%s): the next boot shows other state: %s" %
                                  (how, rlib.state_diff(again, want)))
            elif self.rng.random() < 0.3:
                self.con.cmd("filter add type=ack hsize=4")
                self.reload_check("after a damaged file (%s)" % how)
            if full:
                self.fw.stop()
                self.fw.file_rm("/filler")
            elif self.rng.random() < 0.1:
                self.fw.stop()
                if source == "legacy":
                    self.fw.file_rm(devlib.LEGACY_FILE)
        if self.fw.proc is None:
            self.boot()
        self.notes.append("corruption iterations: %d" % it)

    def run(self):
        half = self.t0 + self.args.minutes * 60 / 2
        self.full_volume(half)
        self.corruption(self.t0 + self.args.minutes * 60)


# ---------------------------------------------------------------- power cuts

class PowercutPhase(Phase):
    """Power cuts at random moments around the deferred save: the state after the boot must be the old or
    the new one, a logged save must have kept the new one, and nothing may pile up on the volume."""

    def __init__(self, args):
        super().__init__(args, "powercut")

    def edit(self, nrules):
        g = self.rng
        if nrules >= 12 or (nrules > 2 and g.random() < 0.4):
            return "filter del %d" % g.randrange(nrules)
        x = g.random()
        if x < 0.3:
            pat = "".join(g.choice("abcxyz") for _ in range(g.randint(1, 60)))
            return "filter add sender=^%s type=txt hsize=4 action=forward" % pat
        if x < 0.6:
            verb = g.choice(["add", "insert 0", "replace %d" % max(0, nrules - 1)])
            return "filter %s src=%02x rssi=[*,-%d)" % (verb, g.randrange(256), g.randint(60, 128))
        if x < 0.7:
            return "filter " + g.choice(["deadpair on", "deadpair off", "spam drop", "spam off", "spam threshold 55"])
        if x < 0.8:
            return "filter chan add #pc%d" % g.randrange(10000)
        return "filter ratelimit advert %d" % g.randint(1, 720)

    def run(self):
        a = self.args
        self.boot(erase=True)
        self.con.cmd("filter on")
        self.reload_check("power-cut setup")
        used = []
        end = self.t0 + a.minutes * 60
        it = 0
        while time.monotonic() < end:
            it += 1
            g = self.rng
            old = self.snapshot()
            nrules = 0 if old["rules"] == ["no rules"] else len(old["rules"])
            if len(old["chans"]) >= 30:
                self.con.cmd("filter chan del %s" % old["chans"][-1].split(":")[1])
                time.sleep(SAVE_WAIT)
                old = self.snapshot()
            line = self.edit(nrules)
            mark = self.fw.out_mark()
            r = self.con.cmd(line)
            t_reply = r.t_reply or time.monotonic()
            new = self.snapshot()
            if rlib.same_state(old, new):
                self.counts["no_change"] += 1
            delay = g.uniform(2.9, 3.5) if g.random() < 0.8 else g.uniform(0, 6)
            time.sleep(max(0.0, delay - (time.monotonic() - t_reply)))
            self.fw.check_alive("before a power cut")
            self.fw.stop()
            logged = len(self.fw.saves_since(mark)) > 0
            data = self.fw.file_get()
            files = self.fw.ls()
            df = self.fw.df()
            used.append(int(df["used"]))
            if "jfilter.tmp" in files:
                self.counts["tmp_left"] += 1
            want = rlib.fn_snapshot(self.fn, data or b"") if data is not None else None
            self.boot()
            self.probe("boot after a power cut %.3f s after an edit" % delay)
            got = self.snapshot()
            self.counts["cuts"] += 1
            if want is None:
                raise Finding("power cut %.3f s after %r: no filter file left" % (delay, line))
            if not rlib.same_state(got, want):
                raise Finding("power cut %.3f s after %r: console differs from the file: %s" %
                              (delay, line, rlib.state_diff(got, want)))
            if rlib.same_state(got, new):
                self.counts["kept_new"] += 1
            elif rlib.same_state(got, old):
                self.counts["kept_old"] += 1
                if logged:
                    raise Finding("power cut %.3f s after %r: a save was logged, but the old state came back" %
                                  (delay, line))
            else:
                raise Finding("power cut %.3f s after %r: neither the old nor the new state: %s" %
                              (delay, line, rlib.state_diff(got, new)))
            time.sleep(SAVE_WAIT)
        if len(used) > 20 and max(used[-10:]) > max(used[:10]) + 4:
            raise Finding("volume use grows over power cuts: blocks %r ... %r" % (used[:10], used[-10:]))
        self.notes.append("blocks used: first %r, last %r" % (used[:5], used[-5:]))
        self.reload_check("power cuts end")


PHASES = {"console": ConsolePhase, "packets": PacketPhase, "storage": StoragePhase, "powercut": PowercutPhase}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("phase", choices=sorted(PHASES))
    ap.add_argument("--exe", required=True)
    ap.add_argument("--lfsimg", required=True)
    ap.add_argument("--filter-native", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--minutes", type=float, default=20)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--rate", type=float, default=200, help="packets per second (packets phase)")
    ap.add_argument("--probe-timeout", type=float, default=10)
    ap.add_argument("--reload-every", type=float, default=300, help="seconds between reload checks")
    ap.add_argument("--san-dir", help="ASan log_path directory to scan")
    args = ap.parse_args()
    ph = PHASES[args.phase](args)
    ok = True
    try:
        ph.run()
    except Finding as f:
        ph.findings.append(str(f))
        ok = False
    except (CheckError, rlib.LinkClosed) as e:
        try:
            ph.fw.check_alive("tool error: %s" % e)
            ph.findings.append("tool error (not a finding by itself): %s" % e)
        except Finding as f:
            ph.findings.append(str(f))
        ok = False
    except KeyboardInterrupt:
        ph.findings.append("interrupted")
        ok = False
    if ok:
        try:
            ph.fw.check_alive("the end of the phase")
        except Finding as f:
            ph.findings.append(str(f))
            ok = False
    return ph.finish(ok)


if __name__ == "__main__":
    sys.exit(main())
