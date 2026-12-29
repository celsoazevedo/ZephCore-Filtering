#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Weeks of repeater uptime in hours: the native firmware at accelerated simulated time.

    longrun.py --exe EXE --lfsimg LFSIMG --filter-native FN --workdir DIR [--days 62] [--continuous-days 52]
               [--reboot-days 2.5] [--start-ms 0] [--ratio 1e6] [--poll-ms 1000] [--check-hours 6]

The firmware forces native_sim's real-time mode at boot (adapters/transport/linux_native_setup.c), but
--rt-ratio scales it, so simulated time runs as fast as the host allows: about 400x for the plain build and
150x under ASan, or about 5000x and 300x with --cpu, which pins the firmware to one host CPU (native_sim runs
one thread at a time; unpinned, every hand-over between its threads crosses cores). Use robust/build.sh's `fast` or `fast-asan`
variant: their stand-in radio takes --lora-inject-poll-ms, so its own poll costs little.

The first boot runs --continuous-days without a reboot (more than 49.71 days crosses 2^32 ms of uptime,
where the mesh core's 32-bit millisecond clock wraps); then the node reboots every --reboot-days until the
uptimes add up to --days. --start-ms sets the kernel's tick counter (gdb, after the PTY appears) so the
first boot starts near the wrap instead.

Background traffic, in simulated time, is checked against a model computed from the uptime the stand-in
radio logs for every reception:
  rule 0  type=data chanhash=5A throttle=600 action=forward   hits and throttle passes
  rule 1  type=data chanhash=5B throttle=60 (drop)            hits, passes, and no relay of a hit
  rule 2  chan=Public text=^LR action=forward                 hits (content rule, decrypted)
  rule 3  src=A7 rssi=[*,-100) (drop)                         hits, and no relay of a hit
  advert window --hours, signed adverts from --origins nodes   limiter count, cache size, no relay of a drop: the
                                                              time-bucketed Bloom filter, false positives included
  spam shadow (a build with the scorer)                       the counts of filter_native, given the same texts at
                                                              the same uptimes
Every --check-hours (hourly within a day of the wrap) it also checks: the console answers; an edit is saved
3.0 s (+ at most 100 ms) after the command on the firmware's clock, once; RSS and simulated speed. At each
reboot and at the end the filter must reload to what the console showed. Exit 0 when nothing was found.
"""

import argparse
import collections
import json
import os
import pathlib
import random
import re
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rlib  # noqa: E402
from rlib import CheckError, Finding, devlib, oc  # noqa: E402

WRAP_MS = 1 << 32
DAY_MS = 86400000
RULES = ["filter add type=data chanhash=5A throttle=600 action=forward",
         "filter add type=data chanhash=5B throttle=60",
         "filter add chan=Public text=^LR action=forward",
         "filter add src=A7 rssi=[*,-100)"]
THROTTLE = {0: 600, 1: 60}
GET_RE = re.compile(r"hits=(\d+)(?: pass=(\d+))? air=(\d+)s$")
LOGTS_RE = re.compile(r"^\[(\d+):(\d+):(\d+)\.(\d+),(\d+)\]")


def log_us(line):
    """A Zephyr log record's timestamp in microseconds (32-bit cycles at 1 MHz: wraps every 71.6 min)."""
    m = LOGTS_RE.match(line)
    if not m:
        return None
    h, mi, s, ms, us = (int(x) for x in m.groups())
    return (((h * 60 + mi) * 60 + s) * 1000 + ms) * 1000 + us


class AdvertHistory:
    """The advert limiter as the reference's AdvertRateLimiter.cpp describes it: 8 buckets of a Bloom filter over
    the origin's public key, 8 bits each origin; a bucket takes the origins relayed in one seventh of the window
    and is forgotten 8 slices after its start. Ours (PARITY #19): a bucket below 512 bytes takes half as many
    origins as it has bytes; the adverts of others are relayed and not remembered."""

    M64 = (1 << 64) - 1

    def __init__(self, hours, bucket_bytes):
        self.slice_min = -(-hours * 60 // 7)
        self.nbits = bucket_bytes * 8
        self.max_origins = bucket_bytes // 2 if bucket_bytes < 512 else 0xFFFF
        self.buckets = {}                # slice number -> [bits, origins]
        self.relayed = {}                # origin -> slice it was last admitted in

    def mix(self, z):
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9 & self.M64
        z = (z ^ (z >> 27)) * 0x94D049BB133111EB & self.M64
        return z ^ (z >> 31)

    def mask(self, pub):
        h = 0xCBF29CE484222325
        for b in pub:
            h = (h ^ b) * 0x100000001B3 & self.M64
        h = self.mix(h)
        out = 0
        for _ in range(8):
            h = (h + 0x9E3779B97F4A7C15) & self.M64
            out |= 1 << self.mix(h) % self.nbits
        return out

    def live(self, t):
        s = t // 60000 // self.slice_min
        return [self.buckets[k] for k in range(s - 7, s + 1) if k in self.buckets]

    def admit(self, pub, t):
        """None when the advert may be relayed, and its origin is recorded if there is room; else why not."""
        s, m = t // 60000 // self.slice_min, self.mask(pub)
        if any(b[0] & m == m for b in self.live(t)):
            return "within the window" if s - self.relayed.get(pub, s - 8) < 8 else "false positive"
        b = self.buckets.setdefault(s, [0, 0])
        if b[1] < self.max_origins:
            b[0] |= m
            b[1] += 1
            self.relayed[pub] = s
        return None

    def count(self, t):
        return sum(b[1] for b in self.live(t))


class Model:
    """What the filter's counters must read, from the receptions the radio log shows."""

    def __init__(self, hours=1, bucket_bytes=512):
        self.hours = hours
        self.bucket_bytes = bucket_bytes
        self.counts = collections.Counter()
        self.reset_boot()

    def reset_boot(self):
        self.thr = {i: {"seen": False, "last": 0, "pass": 0, "hits": 0} for i in THROTTLE}
        self.content_hits = 0
        self.weak_hits = 0
        self.history = AdvertHistory(self.hours, self.bucket_bytes)
        self.drops = 0
        self.pending = {}                # admitted advert's payload -> uptime, until its relay
        self.no_relay = {}               # payload -> why it must not be relayed

    def on_rx(self, info, t):
        kind = info["kind"]
        self.counts["rx_" + kind] += 1
        if kind in ("thr0", "thr1"):
            i = int(kind[3])
            s = self.thr[i]
            if not s["seen"] or t - s["last"] >= THROTTLE[i] * 1000:
                s["seen"], s["last"] = True, t
                s["pass"] += 1
            else:
                s["hits"] += 1
                if i == 1:
                    self.no_relay[info["payload"]] = ("rule 1 throttle hit (drop) at %d" % t, t)
        elif kind == "lr":
            self.content_hits += 1
        elif kind == "weak":
            self.weak_hits += 1
            self.no_relay[info["payload"]] = ("rssi= rule hit at %d" % t, t)
        elif kind == "adv":
            why = self.history.admit(info["key"], t)
            if why:
                self.drops += 1
                self.counts["adv_dropped, " + why] += 1
                self.no_relay[info["payload"]] = ("advert limiter drop at %d (%s)" % (t, why), t)
            else:
                self.pending[info["payload"]] = t

    def on_tx(self, payload, t):
        why = self.no_relay.pop(payload, None)
        if why:
            raise Finding("relayed a packet the filter must drop: %s; relay at %d" % (why[0], t))
        if self.pending.pop(payload, None) is not None:
            self.counts["adv_relayed"] += 1

    def expire(self, t):
        for pl, t0 in list(self.pending.items()):
            if t - t0 > 120000:
                del self.pending[pl]
                self.counts["adv_not_relayed"] += 1
        for pl, (_, t0) in list(self.no_relay.items()):
            if t - t0 > 120000:
                del self.no_relay[pl]
                self.counts["drop_not_relayed"] += 1


class LongRun:
    def __init__(self, args):
        self.a = args
        self.rng = random.Random(args.seed)
        self.wd = pathlib.Path(args.workdir)
        self.wd.mkdir(parents=True, exist_ok=True)
        self.log = devlib.RunLog(self.wd / "longrun.log")
        extra = ["--rt-ratio=%g" % args.ratio, "--lora-inject-poll-ms=%d" % args.poll_ms]
        self.fw = rlib.Firmware(args.exe, self.wd / "fw", self.log, args.lfsimg, extra=extra, san_dir=args.san_dir,
                                cpu=args.cpu)
        self.fn = devlib.FilterNative(args.filter_native)
        self.model = Model(args.hours, args.bucket_bytes)
        self.scorer = False               # the build has the spam scorer: self.fn is fed every text
        self.counts = collections.Counter()
        self.inj = {}                     # wire -> info, until its reception is logged
        self.up = 0                       # latest firmware uptime seen (ms), and when it was read
        self.up_wall = time.monotonic()
        self.anchor = (0, time.monotonic())
        self.rate = 300.0                 # simulated ms per wall ms, estimated
        self.lr_names = [n for n in ("#lr%d" % i for i in range(300))
                         if oc.channel_hash(oc.hashtag_secret(n)) not in (0x11, 0x5A, 0x5B)][:100]
        self.points = []                  # checkpoint records
        self.notes = []
        self.findings = []
        self.boot_uptimes = []
        self.signer = rlib.Signer(args.origins, args.seed)
        self.adv_next = {}
        self.adv_ts = 1800000000
        self.seq = 0
        self.self_hash = None
        self.con = None
        self.t0 = time.monotonic()
        self.edit_rule = None

    def say(self, text):
        print("%s %s" % (rlib.now(), text), flush=True)
        self.log.note(text)

    # ------------------------------------------------------------ firmware and time

    def boot(self, start_ms=0):
        self.inj.clear()
        if not start_ms:
            self.con = self.fw.boot()
        else:
            self.con = self.boot_at(start_ms)
        self.counts["boots"] += 1
        self.up = start_ms
        self.up_wall = time.monotonic()
        self.anchor = (start_ms, time.monotonic())
        for _, line in self.fw.out:
            m = re.search(r"Repeater ID: ([0-9a-f]{2})", line)
            if m:
                self.self_hash = int(m.group(1), 16)

    def boot_at(self, start_ms):
        """devlib's boot, with the kernel's tick counter set by gdb before the console attaches."""
        fw = self.fw
        fw.stop()
        fw._rlog_pos, fw._rlog_buf = 0, b""
        fw.tx_path.write_bytes(b"")
        fw.rx_path.write_bytes(b"")
        args = [fw.exe, "--flash=%s" % fw.flash, "--wait_uart", "--lora-inject-rx=%s" % fw.rx_path,
                "--lora-inject-tx=%s" % fw.tx_path]
        mark = len(fw.out)
        fw.proc = subprocess.Popen(args, cwd=str(fw.workdir), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   stdin=subprocess.DEVNULL)
        fw.t_boot = time.monotonic()
        fw.boots += 1
        import threading
        threading.Thread(target=fw._reader, args=(fw.proc,), daemon=True).start()
        pty = None
        end = time.monotonic() + 30
        while pty is None and time.monotonic() < end:
            for _, line in fw.out_since(mark):
                m = re.search(r"connected to pseudotty: (/dev/pts/\d+)", line)
                if m:
                    pty = m.group(1)
            time.sleep(0.01)
        if pty is None:
            raise CheckError("no pseudotty line")
        ticks = start_ms // 10                    # CONFIG_SYS_CLOCK_TICKS_PER_SEC=100
        r = rlib.run_cmd(["gdb", "-q", "-batch", "-p", str(fw.proc.pid), "-ex",
                          "set var *(unsigned long long*)&curr_tick = %d" % ticks, "-ex",
                          "print *(unsigned long long*)&curr_tick"], timeout=60)
        out = r.stdout.decode(errors="replace")
        if ("= %d" % ticks) not in out:
            raise CheckError("gdb could not set curr_tick: %s" % out[-400:])
        self.notes.append("boot at uptime %d ms (curr_tick %d set by gdb)" % (start_ms, ticks))
        fw.console = devlib.Console(devlib.TtyLink(pty), fw.log, reply_timeout=3.0, quiet=0.08)
        end = time.monotonic() + 30
        while devlib.BANNER not in fw.console.clean:
            if time.monotonic() > end or fw.proc.poll() is not None:
                raise CheckError("no banner after the gdb boot")
            fw.console.pump(0.05)
        fw.console.drain(quiet=0.2)
        return fw.console

    def est_up(self):
        return self.up + (time.monotonic() - self.up_wall) * 1000 * self.rate

    def pump(self):
        """Read the radio log: receptions into the model, relays checked against it."""
        evs = self.fw.new_radio_events()
        now = time.monotonic()
        for kind, up, wire, status in evs:
            if up > self.up:
                self.up, self.up_wall = up, now
                if now - self.anchor[1] >= 1.0:
                    r = (up - self.anchor[0]) / ((now - self.anchor[1]) * 1000)
                    self.rate = 0.5 * self.rate + 0.5 * r
                    self.anchor = (up, now)
            if kind == "rx":
                info = self.inj.pop(wire, None)
                self.counts["rx_" + (status or "?")] += 1
                if info and status == "ok":
                    self.model.on_rx(info, up)
                    if self.scorer and info["kind"] in ("lr", "txt"):
                        self.fn.raw("time %d" % up)
                        self.fn.raw("rx hex=%s snr=0 region=* air=0 stock=1" % wire.hex())
            elif kind == "tx":
                self.counts["tx"] += 1
                p = rlib.parse_wire(wire)
                if p:
                    self.model.on_tx(p[3], up)
        if evs:
            self.model.expire(self.up)
        return evs

    # ------------------------------------------------------------ traffic

    def unique(self, n):
        self.seq += 1
        return self.seq.to_bytes(4, "little") + bytes(self.rng.randrange(256) for _ in range(n - 4))

    def inject(self, kind, wire, **info):
        info["kind"] = kind
        p = rlib.parse_wire(wire)
        info["payload"] = p[3] if p else b""
        self.inj[wire] = info
        self.fw.inject_many([wire], snr=self.rng.randint(-20, 20), rssi=info.get("rssi", -80))
        self.counts["inj_" + kind] += 1

    def marker(self):
        dest = ((self.self_hash or 0) + 1) & 0xFF
        wire = oc.packet(rlib.ROUTE_DIRECT, 2, self.unique(24), path=bytes([dest]))
        self.inject("marker", wire)
        return wire

    def traffic(self, dense=False):
        """One background packet."""
        g = self.rng
        x = g.random()
        if dense or x < 0.25:
            ch = g.choice([0x5A, 0x5B])
            wire = oc.packet(rlib.ROUTE_FLOOD, 6, bytes([ch]) + self.unique(40))
            self.inject("thr0" if ch == 0x5A else "thr1", wire)
        elif x < 0.30:
            dbm = g.choice([-128, -101, -100, -99, -60])
            wire = oc.packet(rlib.ROUTE_FLOOD, 0, bytes([(self.self_hash or 0) ^ 1, 0xA7]) + self.unique(18))
            self.inject("weak" if dbm < -100 else "strong", wire, rssi=dbm)
        elif x < 0.45:
            text = "LR %d" % self.seq if g.random() < 0.6 else "hello %d" % self.seq if g.random() < 0.5 else "hello"
            name = "Lr%d" % g.randrange(5 if g.random() < 0.7 else 4000)
            pl = oc.group_payload(rlib.PUBLIC_PSK, oc.group_text(name, text, ts=1800000000 + self.seq))
            self.seq += 1
            self.inject("lr" if text.startswith("LR") else "txt", oc.packet(rlib.ROUTE_FLOOD, 5, pl))
        elif x < 0.70:
            self.advert()
        elif x < 0.85:
            self.marker()
        else:
            junk = bytes(g.randrange(256) for _ in range(g.randint(1, 255)))
            p = rlib.parse_wire(junk)
            if p and ((p[0] >> 2) & 15) in (4, 5, 6):
                return                    # might reach a rule or the limiter: kept out of the model's way
            self.inject("junk", junk)

    def advert(self, origin=None):
        g = self.rng
        if origin is not None:
            i = origin
        elif g.random() < 0.3:
            i = g.randrange(min(10, len(self.signer.keys)))     # frequent nodes: drops within the window
        else:
            i = g.randrange(len(self.signer.keys))
        self.adv_ts += g.randint(1, 50)
        pl = self.signer.advert(i, self.adv_ts)
        self.inject("adv", oc.packet(rlib.ROUTE_FLOOD, 4, pl), key=pl[:32])

    # ------------------------------------------------------------ checks

    def barrier(self, extra_wall=0.15):
        """Every packet injected so far has reached the radio and been handled."""
        w = self.marker()
        end = time.monotonic() + 60
        while wire_pending(self, w):
            self.pump()
            if time.monotonic() > end:
                self.fw.check_alive("barrier")
                raise Finding("the stand-in radio stopped taking packets (marker not received in 60 s)")
            time.sleep(0.005)
        time.sleep(extra_wall)
        self.pump()

    def cmd(self, line, timeout=10.0):
        try:
            return self.con.cmd(line, timeout=timeout)
        except CheckError as e:
            self.fw.check_alive(line)
            raise Finding("console did not answer %r: %s" % (line, e))

    def rule_counts(self, i):
        s = self.cmd("filter get %d" % i).s or ""
        m = GET_RE.search(s)
        if not m:
            raise Finding("filter get %d: unexpected reply %r" % (i, s))
        return int(m.group(1)), int(m.group(2)) if m.group(2) else None, s

    def check_counters(self, label):
        self.barrier()
        up0 = self.up
        st = rlib.probe(self.con, self.fw, label)
        self.barrier()
        m = self.model
        errs = []
        for i in THROTTLE:
            hits, passes, s = self.rule_counts(i)
            if hits != m.thr[i]["hits"] or passes != m.thr[i]["pass"]:
                errs.append("rule %d: firmware hits=%d pass=%s, model hits=%d pass=%d (%s)" %
                            (i, hits, passes, m.thr[i]["hits"], m.thr[i]["pass"], s))
        for i, want in ((2, m.content_hits), (3, m.weak_hits)):
            hits, _, s = self.rule_counts(i)
            if hits != want:
                errs.append("rule %d: firmware hits=%d, model %d" % (i, hits, want))
        if st["limiter"] != m.drops:
            errs.append("limiter: firmware %d, model %d" % (st["limiter"], m.drops))
        cached = {m.history.count(t) for t in [*range(up0, self.up, 60000), self.up]}   # while the probe ran
        if st["cache"] not in cached:
            errs.append("advert cache: firmware %d, model %s" % (st["cache"], sorted(cached)))
        if self.scorer:
            got, want = ((r or "").split("; warm")[0] for r in (self.cmd("filter spam").s,
                                                               self.fn.cli(b"spam").decode("latin-1")))
            self.counts["spam_scored"] = int(devlib.SPAM_RE.match(got).group(3))
            if got != want:
                errs.append("spam scorer: firmware %r, filter_native %r" % (got, want))
        if errs:
            raise Finding("%s at uptime %d ms: %s" % (label, self.up, "; ".join(errs)))
        return st

    def check_save(self, label):
        """An edit is saved once, 3.0 s after the command on the firmware's clock."""
        if self.edit_rule is None:
            line = "filter add type=ack hsize=4 action=forward"
        else:
            line = "filter del %d" % self.edit_rule
        mark = self.fw.out_mark()
        r = self.cmd(line)
        if self.edit_rule is None:
            m = re.match(r"OK - rule (\d+) added", r.s or "")
            if not m:
                raise Finding("%s: %r -> %r" % (label, line, r.s))
            self.edit_rule = int(m.group(1))
        else:
            self.edit_rule = None
        end = time.monotonic() + 20
        t_cmd = t_save = None
        nsaves = 0
        while time.monotonic() < end:
            for _, l in self.fw.out_since(mark):
                if t_cmd is None and "CLI cmd" in l and line[:30] in l:
                    t_cmd = log_us(l)
                if t_cmd is not None and "Saved filter to" in l:
                    nsaves += 1
                    if t_save is None:
                        t_save = log_us(l)
            if t_save is not None:
                break
            self.pump()
            time.sleep(0.01)
        if t_cmd is None or t_save is None:
            raise Finding("%s at uptime ~%d: no save logged after %r (cmd %r, save %r)" %
                          (label, self.up, line, t_cmd, t_save))
        delay = ((t_save - t_cmd) % (1 << 32)) / 1000.0
        # a second save would follow within the same maintenance pass; let a little simulated time pass
        time.sleep(0.05)
        nsaves = sum(1 for _, l in self.fw.out_since(mark) if "Saved filter to" in l)
        self.counts["save_checks"] += 1
        if not (3000 <= delay <= 3100) or nsaves != 1:
            raise Finding("%s at uptime ~%d: edit %r saved %.1f ms after the command, %d save(s)" %
                          (label, self.up, line, delay, nsaves))
        return delay

    def checkpoint(self, label, save=True):
        t = time.monotonic()
        st = self.check_counters(label)
        delay = self.check_save(label) if save else None
        core = self.cmd("stats-core").s
        rss = self.fw.rss_kb()
        wall = time.monotonic() - self.t0
        prev = self.points[-1] if self.points else None
        speed = None
        if prev and self.up > prev["uptime_ms"] and wall > prev["wall_s"]:
            speed = round((self.up - prev["uptime_ms"]) / ((wall - prev["wall_s"]) * 1000), 1)
        pt = {"wall_s": round(wall, 1), "uptime_ms": self.up, "days": round(self.up / DAY_MS, 3),
              "rate": speed, "rss_kb": rss, "save_delay_ms": delay, "limiter": st["limiter"],
              "cache": st["cache"], "check_wall_ms": int((time.monotonic() - t) * 1000), "stats_core": core,
              "thr": {i: dict(self.model.thr[i]) for i in THROTTLE}, "content": self.model.content_hits,
              "events": self.fw.events_seen}
        self.points.append(pt)
        self.say("%s: day %.2f (uptime %d ms) speed %sx rss %s KB save %s ms limiter %d cache %d core %s" %
                 (label, self.up / DAY_MS, self.up, speed, rss, delay, st["limiter"], st["cache"], core))

    def reload_check(self, label):
        self.barrier()
        time.sleep(0.2)
        before = devlib.filter_snapshot(self.con)
        self.fw.stop()
        data = self.fw.file_get()
        want = rlib.fn_snapshot(self.fn, data or b"")
        self.boot()
        after = devlib.filter_snapshot(self.con)
        self.counts["reload_checks"] += 1
        if not rlib.same_state(before, after):
            raise Finding("%s: state after a power cycle differs: %s" % (label, rlib.state_diff(before, after)))
        if not rlib.same_state(after, want):
            raise Finding("%s: console differs from filter_native's load of the file: %s" %
                          (label, rlib.state_diff(after, want)))

    # ------------------------------------------------------------ the run

    def setup(self):
        c = self.con
        c.cmd("filter clear")
        for r in RULES:
            rep = c.cmd(r).s or ""
            if not rep.startswith("OK"):
                raise CheckError("%r -> %r" % (r, rep))
        c.cmd("filter ratelimit advert %d" % self.a.hours)
        c.cmd("filter on")
        self.scorer = c.cmd("filter spam shadow").s == "OK - spam shadow"
        if self.scorer:
            for line in (b"on", b"spam shadow"):
                self.fn.cli(line)
            self.fn.raw("flush")

    def run_boot(self, until_ms, label):
        """Traffic and checkpoints until the firmware's uptime reaches until_ms."""
        a = self.a
        next_traffic = self.est_up()
        next_check = self.up + a.check_hours * 3600000
        last_wall_check = time.monotonic()
        while self.up < until_ms:
            near_wrap = abs(self.up - WRAP_MS) < DAY_MS
            dense = abs(self.est_up() - WRAP_MS) < 180000
            self.pump()
            if self.est_up() >= next_traffic:
                self.traffic(dense=dense and self.rng.random() < 0.7)
                if dense and self.rng.random() < 0.1:
                    self.advert(origin=0)
                mean = 3000 if dense else a.traffic_mean_s * 1000
                next_traffic = self.est_up() + self.rng.expovariate(1.0 / mean)
            if self.up >= next_check:
                self.checkpoint("%s check" % label, save=True)
                if self.rng.random() < 0.3:
                    self.cmd("filter chan add %s" % self.rng.choice(self.lr_names))
                if self.rng.random() < 0.2:
                    self.cmd("filter chan del %s" % self.rng.choice(self.lr_names))
                step = 3600000 if near_wrap else a.check_hours * 3600000
                next_check = self.up + step
                last_wall_check = time.monotonic()
            if time.monotonic() - last_wall_check > 600:
                self.fw.check_alive("long run")
                last_wall_check = time.monotonic()
            time.sleep(0.004)
        self.checkpoint("%s end" % label, save=True)

    def run(self):
        a = self.a
        total_target = a.days * DAY_MS
        self.boot(a.start_ms)
        self.setup()
        time.sleep(0.5)
        self.barrier()
        first_end = a.start_ms + a.continuous_days * DAY_MS
        self.checkpoint("boot 1 start", save=True)
        self.run_boot(first_end, "boot 1")
        done = self.up - a.start_ms
        self.boot_uptimes.append(self.up)
        n = 1
        while done < total_target:
            n += 1
            # a typed reboot: settings persist, RAM state (throttle, counters, advert cache) starts again
            self.barrier()
            before = devlib.filter_snapshot(self.con)
            self.con.send_raw(b"reboot\r")
            try:
                self.con.drain(quiet=0.5, limit=5.0)
            except rlib.LinkClosed:
                pass
            if not self.fw.wait_exit(30):
                raise Finding("`reboot` did not end the process")
            self.boot()
            self.model.reset_boot()
            self.fn.raw("reboot")
            after = devlib.filter_snapshot(self.con)
            if not rlib.same_state(before, after):
                raise Finding("reboot %d: state differs: %s" % (n - 1, rlib.state_diff(before, after)))
            self.counts["reboots"] += 1
            self.barrier()
            self.checkpoint("boot %d start" % n, save=True)
            self.run_boot(min(a.reboot_days * DAY_MS, total_target - done), "boot %d" % n)
            done += self.up
            self.boot_uptimes.append(self.up)
        if self.counts["rx_ok"] < 24 * a.days:
            raise Finding("the run shows little: %d receptions in %g days" % (self.counts["rx_ok"], a.days))
        self.reload_check("end of the long run")

    def finish(self, ok):
        try:
            self.fw.stop()
        except Exception:
            pass
        self.fn.close()
        rates = [p["rate"] for p in self.points if p["rate"]]
        rss = [p["rss_kb"] for p in self.points if p["rss_kb"]]
        summ = {"ok": ok, "findings": self.findings, "notes": self.notes, "counts": dict(self.counts),
                "model": dict(self.model.counts), "boot_uptimes_ms": self.boot_uptimes,
                "uptime_days_total": round(sum(self.boot_uptimes) / DAY_MS - self.a.start_ms / DAY_MS, 3),
                "wall_hours": round((time.monotonic() - self.t0) / 3600, 2),
                "rate_first_last": [rates[0], rates[-1]] if rates else None,
                "rss_kb_first_last_max": [rss[0], rss[-1], max(rss)] if rss else None,
                "env": rlib.env_report(), "args": vars(self.a)}
        (self.wd / "summary.json").write_text(json.dumps(summ, indent=1))
        (self.wd / "points.json").write_text(json.dumps(self.points, indent=1))
        self.say("%s: %s" % ("PASS" if ok else "FAIL", json.dumps({k: summ[k] for k in
                 ("uptime_days_total", "wall_hours", "counts", "rate_first_last", "rss_kb_first_last_max")})))
        for f in self.findings:
            self.say("FINDING: %s" % f)
        self.log.close()
        return 0 if ok else 1


def wire_pending(lr, w):
    return w in lr.inj


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--exe", required=True)
    ap.add_argument("--lfsimg", required=True)
    ap.add_argument("--filter-native", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--days", type=float, default=62)
    ap.add_argument("--continuous-days", type=float, default=52)
    ap.add_argument("--reboot-days", type=float, default=2.5)
    ap.add_argument("--start-ms", type=int, default=0)
    ap.add_argument("--ratio", type=float, default=1e6)
    ap.add_argument("--poll-ms", type=int, default=1000)
    ap.add_argument("--check-hours", type=float, default=6)
    ap.add_argument("--traffic-mean-s", type=float, default=30)
    ap.add_argument("--origins", type=int, default=40, help="advertising nodes")
    ap.add_argument("--hours", type=int, default=1, help="the advert window")
    ap.add_argument("--bucket-bytes", type=int, default=512, help="the build's ZEPHCORE_FILTER_ADVERT_BUCKET_BYTES")
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--san-dir")
    ap.add_argument("--cpu", type=int, help="pin the firmware to this host CPU: about 12 times faster (plain), "
                    "1.8 times (ASan), as native_sim's threads then hand over without crossing cores")
    args = ap.parse_args()
    lr = LongRun(args)
    ok = True
    try:
        lr.run()
    except Finding as f:
        lr.findings.append(str(f))
        ok = False
    except (CheckError, rlib.LinkClosed) as e:
        try:
            lr.fw.check_alive("tool error: %s" % e)
            lr.findings.append("tool error (not a finding by itself): %s" % e)
        except Finding as f:
            lr.findings.append(str(f))
        ok = False
    except KeyboardInterrupt:
        lr.findings.append("interrupted")
        ok = False
    if ok:
        try:
            lr.fw.check_alive("the end of the run")
        except Finding as f:
            lr.findings.append(str(f))
            ok = False
    return lr.finish(ok)


if __name__ == "__main__":
    sys.exit(main())
