#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Upgrades and downgrades on the real firmware: the filter's settings survive the move of its file to
<base>/jfilter from <base>/filter (versions f1 and f2) and from <base>/filter_cfg (1.18.3-f1 to 1.19.0-f1),
and ZephCore's own filter, which since 1.19.1 keeps its table at <base>/filter and replaces any other file
there at boot, never touches them; nor does this filter touch ZephCore's files.

    upgrade.py --new EXE --f1 EXE --f2 EXE --f183 EXE --f190 EXE --upstream EXE --lfsimg TOOL [--workdir DIR]
               [--log FILE] [--json FILE] [--only NAME ...]

Every EXE is a native_sim repeater with the lora_inject radio (build.sh rep-inject, old-f1, old-f2,
old-f183, old-f190, up-inject); --f183 and --f190 are 1.18.3-zephcore-f1 and 1.19.0-zephcore-f1, which
keep filter_cfg; --upstream is ZephCore 1.19.1 without the filter. One flash image goes from one firmware
to the next, as when a board is flashed. Each step compares the console's view of the filter (status,
every rule in full, every channel) and the saved bytes, read from the image with lfsimg while the firmware
is stopped. The filter's command word is `jfilter` on the new firmware and `filter` on the older ones.
"""

import argparse
import json
import os
import pathlib
import re
import shutil
import signal
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import devlib  # noqa: E402
import fuzzcmp  # noqa: E402  (differential/, on devlib's path)
import oracle_client as oc  # noqa: E402

CFG = devlib.FILTER_FILE
PREV = devlib.PREV_FILE
OLD = devlib.LEGACY_FILE
PREFS = "/repeater/prefs.json"

# The filter's command word on each firmware; plain upstream has no such filter.
WORDS = {"new": devlib.WORD, "f1": "filter", "f2": "filter", "f183": "filter", "f190": "filter", "upstream": None}

# Settings typed on every firmware, after its command word: channels, rules of several kinds, a disabled
# rule, a window.
CONFIG = [
	"chan add #upgrade",
	"chan add k32 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
	"add type=advert throttle=600",
	"add chan=#upgrade sender=^bob text=spam|scam",
	"add route=flood hops=[3,*] action=forward",
	"add path=^A1>B2 hsize=1 prob=50",
	"add snr=[*,-8.5] len=(10,120)",
	"disable 3",
	"ratelimit advert 48",
]

FRESH_STATUS = "off; rules 0/{r}; chans 1/{c}; ratelimit advert 0h; cache 0/{n}; limiter 0; aborted 0"
EMPTY_STATUS = "{s}; rules 0/{r}; chans 0/{c}; ratelimit advert 0h; cache 0/{n}; limiter 0; aborted 0"

# ZephCore 1.19.1's FwdFilter table (helpers/FwdFilter.cpp save(), version 2): with no pairs, as its boot load
# writes over a file it cannot read; ZephCore 1.18.3 and 1.19.0 wrote version 1.
UP_EMPTY = bytes([0x46, 2, 0, 0])
UP_STATUS_RE = re.compile(r"> (on|off), pairs \d+/\d+, dead \d+, refused req:\d+ anon:\d+, probes \d+, timed out \d+")
# ZephCore's own log line at its boot load, and ours at a move and at the deletion of filter_cfg
UP_REPLACED_LOG = "filter: stored table not usable, cleared"
MOVED_LOG = "Moved filter config from /lfs/repeater/filter"
MOVED_PREV_LOG = "Moved filter config from /lfs/repeater/filter_cfg"
REMOVED_PREV_LOG = "Removed /lfs/repeater/filter_cfg"


def up_table(src, dst):
	"""That table with one dead request pair src > dst: 8 unanswered requests begun 200 min ago, 3 refused,
	last forwarded and heard now."""
	return bytes([0x46, 2, 1, 0, src, 0, 0, 0, dst, 8 << 3 | 6, 5, 3, 0, 200, 0, 0, 0, 0, 0])


def up_status(on, pairs, dead, refused):
	return "> %s, pairs %d/128, dead %d, refused req:%d anon:0, probes 0, timed out 0" % (
		"on" if on else "off", pairs, dead, refused)


class Results:
	def __init__(self, log):
		self.log = log
		self.items = []
		self.group = "-"

	def _add(self, status, name, detail):
		self.items.append({"group": self.group, "name": name, "status": status, "detail": detail})
		print("%-4s %-11s %s%s" % (status, self.group, name, (" -- " + detail) if detail else ""), flush=True)
		self.log.write(status.lower(), "%s %s %s" % (self.group, name, detail))

	def check(self, name, ok, detail=""):
		self._add("PASS" if ok else "FAIL", name, "" if ok else detail)
		return ok

	def expect(self, name, got, want):
		return self.check(name, got == want, "got %r, want %r" % (got, want))

	def info(self, name, text):
		self._add("INFO", name, text)


class Bench:
	"""One flash image in workdir/<name>, booted with whichever firmware a step names."""

	def __init__(self, args, log, res, name):
		self.args = args
		self.log = log
		self.res = res
		self.dir = pathlib.Path(args.workdir) / name
		shutil.rmtree(self.dir, ignore_errors=True)
		self.dir.mkdir(parents=True)
		self.t = None
		self.word = None

	def boot(self, which):
		self.stop()
		self.t = devlib.NativeTarget(getattr(self.args, which), self.dir, self.log, self.args.lfsimg, inject=True)
		self.word = WORDS[which]
		self.mark = 0
		con = self.t.boot()
		self.log.note("booted %s" % which)
		return con

	def stop(self):
		if self.t:
			self.t.stop()

	def cmd(self, line):
		return self.t.console.cmd(line).s

	def fcmd(self, args=""):
		"""A command to the filter, in this firmware's word."""
		return self.cmd(self.word + (" " + args if args else ""))

	def log_has(self, needle):
		"""A log line ends with `needle` (log lines end at the path they name)."""
		return any(l.rstrip().endswith(needle) for _, l in self.t.out_since(0))

	def log_contains(self, needle):
		return any(needle in l for _, l in self.t.out_since(0))

	def log_order(self, first, then):
		"""Both lines were logged, `first` before `then`."""
		lines = [l.rstrip() for _, l in self.t.out_since(0)]
		a = next((i for i, l in enumerate(lines) if l.endswith(first)), None)
		b = next((i for i, l in enumerate(lines) if l.endswith(then)), None)
		return a is not None and b is not None and a < b

	def self_hash(self):
		for _, line in self.t.out_since(0):
			m = re.search(r"Repeater ID: ([0-9a-f]{2})", line)
			if m:
				return int(m.group(1), 16)
		return None

	def wait_saved(self, mark, timeout=6.0):
		end = time.monotonic() + timeout
		while time.monotonic() < end:
			if self.t.saves_since(mark):
				return True
			time.sleep(0.05)
		return False

	def file(self, path):
		return self.t.file_get(path)

	def files(self):
		"""Every file on the volume: path -> bytes."""
		out = {}
		for line in self.t.ls().splitlines():
			parts = line.split()
			if len(parts) == 2 and parts[1] != "dir":
				out[parts[0]] = self.file(parts[0])
		return out

	def snapshot(self):
		con = self.t.console
		snap = devlib.filter_snapshot(con, self.word)
		p = devlib.parse_status(snap["status"])
		snap["gets"] = [con.cmd("%s get %d" % (self.word, i)).s for i in range(p["rules"] if p else 0)]
		return snap

	def configure(self, on):
		"""CONFIG and on or off, then the save. Returns the replies."""
		mark = self.t.out_mark()
		replies = [self.fcmd(c) for c in CONFIG + ["on" if on else "off"]]
		bad = [(c, r) for c, r in zip(CONFIG, replies) if not (r or "").startswith("OK")]
		self.res.check("settings typed", not bad, "refused: %r" % bad)
		self.res.check("settings saved", self.wait_saved(mark), "no 'Saved filter' line within 6 s")
		return replies


def fresh_status(snap):
	p = devlib.parse_status(snap["status"])
	if not p:
		return None
	return FRESH_STATUS.format(r=p["max_rules"], c=p["max_chans"], n=p["max_cache"])


def empty_status(snap, on):
	p = devlib.parse_status(snap["status"])
	if not p:
		return None
	return EMPTY_STATUS.format(s="on" if on else "off", r=p["max_rules"], c=p["max_chans"], n=p["max_cache"])


def same_view(res, what, got, want):
	"""A snapshot against an earlier one: every field, named on failure."""
	diff = [k for k in ("status", "rules", "chans", "gets") if got.get(k) != want.get(k)]
	res.check(what, not diff, "; ".join("%s: got %r, want %r" % (k, got.get(k), want.get(k)) for k in diff))


def hexs(b):
	return "absent" if b is None else b.hex()


# ---------------------------------------------------------------- traffic

class Traffic:
	"""Injected flood packets and whether the repeater relays them."""

	def __init__(self, bench):
		self.b = bench
		self.n = 0

	def flood(self, ptype, payload, path=b""):
		return oc.packet(1, ptype, payload, path=path)

	def req(self, dst, src):
		self.n += 1
		return self.flood(0, bytes([dst, src]) + os.urandom(2 + 16))

	def relayed(self, wire, wait=4.0):
		n0 = self.b.t.inject_armed(wire)
		payload = fuzzcmp.parse_wire(wire)[3]
		end = time.monotonic() + wait
		while time.monotonic() < end:
			for ev in self.b.t.radio_events()[n0:]:
				if ev[0] == "tx":
					p = fuzzcmp.parse_wire(ev[2])
					if p and p[3] == payload:
						return True
			time.sleep(0.05)
		return False


# ---------------------------------------------------------------- scenarios

def old_to_new(args, log, res, old, on):
	"""f1 or f2 (the file at the old name) with the settings, then the new firmware on the same image; then
	back and forth."""
	b = Bench(args, log, res, "%s-%s" % (old, "on" if on else "off"))
	b.boot(old)
	b.configure(on)
	before = b.snapshot()
	b.stop()
	old_bytes = b.file(OLD)
	res.check("%s saved its file at the old name only" % old, old_bytes is not None and b.file(CFG) is None,
		  "old %s, new %s" % (hexs(old_bytes), hexs(b.file(CFG))))

	b.boot("new")
	res.check("new firmware logs the move", b.log_has(MOVED_LOG))
	# our load must come first in RepeaterMesh::begin(): ZephCore's then replaces the old file
	res.check("the move ran before ZephCore's own filter replaced the old file", b.log_order(MOVED_LOG, UP_REPLACED_LOG),
		  "no %r line before a %r line" % (MOVED_LOG, UP_REPLACED_LOG))
	same_view(res, "same status, rules and channels after the upgrade", b.snapshot(), before)
	b.stop()
	res.expect("jfilter holds the old file's bytes", hexs(b.file(CFG)), hexs(old_bytes))
	res.expect("ZephCore's own filter wrote its empty table over the old file", hexs(b.file(OLD)), hexs(UP_EMPTY))
	res.check("no filter_cfg", b.file(PREV) is None)

	b.boot("new")
	res.check("next boot reads jfilter (no second move)", not b.log_contains("Moved filter config"))
	res.check("next boot: ZephCore's own filter keeps its table", not b.log_has(UP_REPLACED_LOG))
	same_view(res, "same view on the next boot", b.snapshot(), before)
	b.stop()

	# downgrade: the old firmware finds ZephCore's table at its file name, an unknown version to it
	b.boot(old)
	snap = b.snapshot()
	res.expect("downgrade to %s: it starts empty (%s)" % (old, "on, as f1 does" if old == "f1" else "off"),
		   (snap["status"], snap["rules"], snap["chans"]), (empty_status(snap, old == "f1"), ["no rules"], []))
	time.sleep(devlib.SAVE_DELAY_S + 0.8)
	b.stop()
	res.expect("downgrade wrote nothing", (hexs(b.file(OLD)), hexs(b.file(CFG))), (hexs(UP_EMPTY), hexs(old_bytes)))

	b.boot("new")
	same_view(res, "back on the new firmware: the settings from jfilter", b.snapshot(), before)
	# an edit made after the upgrade lives in jfilter only
	mark = b.t.out_mark()
	res.expect("edit after the upgrade", b.fcmd("ratelimit advert 2"), "OK - advert ratelimit 2h")
	b.wait_saved(mark)
	edited = b.snapshot()
	b.stop()
	cfg_edited = b.file(CFG)
	res.check("the edit is saved to jfilter only", cfg_edited is not None and cfg_edited != old_bytes and
		  b.file(OLD) == UP_EMPTY, "cfg %s, old %s" % (hexs(cfg_edited), hexs(b.file(OLD))))

	# an edit on the old firmware writes the old name; the new one keeps jfilter, and ZephCore's filter
	# replaces that file again
	b.boot(old)
	mark = b.t.out_mark()
	b.fcmd("ratelimit advert 5")
	res.check("an edit on %s is saved" % old, b.wait_saved(mark))
	b.stop()
	res.check("%s wrote its own file at the old name" % old, (b.file(OLD) or b"")[:1] == b"\x07", hexs(b.file(OLD)))
	b.boot("new")
	same_view(res, "back on the new firmware: jfilter wins over an edit made on %s" % old, b.snapshot(), edited)
	b.stop()
	res.expect("the old name holds ZephCore's table again", hexs(b.file(OLD)), hexs(UP_EMPTY))


def scenario_f2(args, log, res, on):
	res.group = "f2-%s" % ("on" if on else "off")
	old_to_new(args, log, res, "f2", on)


def scenario_f1(args, log, res):
	res.group = "f1-first"
	b = Bench(args, log, res, "f1-first")
	b.boot("f1")
	res.check("f1 first-boot save", b.wait_saved(0))
	before = b.snapshot()
	res.check("f1 starts on, Public only", before["on"] is True and before["chans"] == ["0:Public:11"] and
		  before["rules"] == ["no rules"], "snapshot %r" % before)
	b.stop()
	old_bytes = b.file(OLD)
	b.boot("new")
	same_view(res, "f1 first-boot board: same view (on, Public)", b.snapshot(), before)
	b.stop()
	res.expect("jfilter holds f1's bytes", hexs(b.file(CFG)), hexs(old_bytes))
	res.expect("ZephCore's empty table at the old name", hexs(b.file(OLD)), hexs(UP_EMPTY))

	res.group = "f1-config"
	old_to_new(args, log, res, "f1", True)


def fwd_filter_pref(prefs):
	"""prefs.json's fwd_filter (its keys are not quoted), or None."""
	m = re.search(rb"[{,]fwd_filter:(\d+)[,}]", prefs or b"")
	return int(m.group(1)) if m else None


def scenario_upstream(args, log, res):
	"""Plain upstream 1.19.1 with its own filter used (a table with a dead pair, requests refused, switched
	off), then this firmware, then plain upstream again: no file ZephCore uses is changed or deleted, and both
	filters keep their settings. The table is written with lfsimg as FwdFilter::save() writes it: upstream
	saves a changed table only when a pair dies or revives (8 unanswered requests over at least 2 h) or hourly."""
	res.group = "upstream"
	b = Bench(args, log, res, "upstream")
	b.boot("upstream")
	me = b.self_hash()
	res.check("upstream: repeater id in the log", me is not None)
	if me is None:
		return
	src, dst = (me + 0x40) & 0xFF, (me + 0x41) & 0xFF
	b.stop()
	b.t.file_put(up_table(src, dst), OLD)
	b.boot("upstream")
	tr = Traffic(b)
	time.sleep(12)    # the boot advert first: the radio is deaf while it transmits
	res.expect("upstream: its table loaded", b.cmd("filter"), up_status(True, 1, 1, 0))
	res.check("upstream: the dead pair's requests are refused",
		  not tr.relayed(tr.req(dst, src)) and not tr.relayed(tr.req(dst, src)))
	res.check("upstream: another pair's request is relayed", tr.relayed(tr.req((dst + 1) & 0xFF, src)))
	res.expect("upstream: `filter off`", b.cmd("filter off"), "OK - filter off")
	res.expect("upstream: no `jfilter` there", b.cmd("jfilter"), "Unknown command")
	b.stop()
	files = b.files()
	table = files.get(OLD)
	res.expect("upstream kept its table", hexs(table), hexs(up_table(src, dst)))
	res.expect("upstream saved fwd_filter off", fwd_filter_pref(files.get(PREFS)), 0)
	res.info("files on plain upstream", " ".join("%s=%d" % (k, len(v or b"")) for k, v in sorted(files.items())))

	b.boot("new")
	snap = b.snapshot()
	res.expect("this filter starts fresh (off, Public)", snap["status"], fresh_status(snap))
	res.check("no move from ZephCore's table", not b.log_contains("Moved filter config"))
	res.expect("ZephCore's own filter: still off, its pair kept", b.cmd("filter"), up_status(False, 1, 1, 0))
	time.sleep(devlib.SAVE_DELAY_S + 0.8)
	b.stop()
	after = b.files()
	res.expect("files after the upgrade: only jfilter added", sorted(after), sorted(set(files) | {CFG}))
	res.expect("ZephCore's table byte for byte", hexs(after.get(OLD)), hexs(table))
	res.expect("prefs.json's fwd_filter kept", fwd_filter_pref(after.get(PREFS)), 0)
	changed = sorted(k for k in files if k != OLD and after.get(k) != files[k])
	res.info("files the upgrade boot rewrote (ZephCore's own)", " ".join(changed) or "none")
	cfg = after.get(CFG)
	res.check("jfilter is a fresh node's file (off, Public)", cfg is not None and cfg[:4] == bytes([7, 0, 0, 1]),
		  hexs(cfg))

	b.boot("new")
	tr = Traffic(b)
	time.sleep(12)
	res.check("ZephCore's filter off: the dead pair's request is relayed", tr.relayed(tr.req(dst, src)))
	res.expect("this filter still fresh", b.fcmd(), fresh_status(snap))
	b.stop()
	files2 = b.files()

	# back to plain upstream: it ignores jfilter, and finds its table and switch as it left them
	b.boot("upstream")
	res.expect("back on plain upstream: its table and its off state", b.cmd("filter"), up_status(False, 1, 1, 0))
	time.sleep(devlib.SAVE_DELAY_S + 0.8)
	b.stop()
	back = b.files()
	res.expect("back on plain upstream: no file created or deleted", sorted(back), sorted(files2))
	res.expect("back on plain upstream: its table byte for byte", hexs(back.get(OLD)), hexs(table))
	res.expect("back on plain upstream: fwd_filter kept", fwd_filter_pref(back.get(PREFS)), 0)
	res.expect("back on plain upstream: jfilter left alone", hexs(back.get(CFG)), hexs(cfg))


def scenario_fwd_saves(args, log, res):
	"""This firmware with settings, then ZephCore's own filter saves its table and its switch: the settings
	survive."""
	res.group = "fwd-saves"
	b = Bench(args, log, res, "fwd-saves")
	b.boot("new")
	b.configure(True)
	before = b.snapshot()
	b.stop()
	cfg = b.file(CFG)
	res.check("no file at the old name on a node that never had one", b.file(OLD) is None, hexs(b.file(OLD)))

	b.boot("new")
	for c, want in (("filter clear", "OK"), ("filter off", "OK - filter off"), ("filter on", "OK - filter on"),
			("filter off", "OK - filter off")):
		res.expect("ZephCore's filter: %r" % c, b.cmd(c), want)
	same_view(res, "this filter unchanged by them", b.snapshot(), before)
	time.sleep(devlib.SAVE_DELAY_S + 0.8)
	b.stop()
	res.expect("`filter clear` saved ZephCore's empty table at the old name", hexs(b.file(OLD)), hexs(UP_EMPTY))
	res.expect("jfilter untouched", hexs(b.file(CFG)), hexs(cfg))
	b.boot("new")
	same_view(res, "settings intact after a reboot", b.snapshot(), before)
	res.check("ZephCore's filter: off survived the reboot", (b.cmd("filter") or "").startswith("> off,"))
	b.cmd("filter on")
	b.stop()


def scenario_power_cut(args, log, res):
	"""Power cuts during the boot that moves the file, in which ZephCore's own filter then writes its table
	over the old one."""
	res.group = "power-cut"
	b = Bench(args, log, res, "power-cut")
	b.boot("f2")
	b.configure(True)
	before = b.snapshot()
	b.stop()
	old_bytes = b.file(OLD)
	seed = b.dir / "f2.bin"
	shutil.copy(b.t.flash, seed)
	UP_TMP = OLD + ".tmp"

	def cut(delay):
		"""Power on with the new firmware, power off `delay` s later; the files it left."""
		shutil.copy(seed, b.t.flash)
		p = subprocess.Popen([args.new, "--flash=%s" % b.t.flash], cwd=str(b.dir), stdout=subprocess.DEVNULL,
				     stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
		time.sleep(delay)
		p.send_signal(signal.SIGKILL)
		p.wait()
		return b.file(CFG), b.file(CFG + ".tmp"), b.file(OLD)

	def bisect(moved):
		lo, hi = 0.0, 0.2
		for _ in range(14):
			mid = (lo + hi) / 2
			if moved(cut(mid)):
				hi = mid
			else:
				lo = mid
		return lo, hi

	# the moments of the move and of ZephCore's table write, by bisection on the wall clock
	lo, hi = bisect(lambda f: f[0] is not None)
	res.info("move", "jfilter appears %.1f to %.1f ms after power-on" % (lo * 1000, hi * 1000))
	ulo, uhi = bisect(lambda f: f[2] != old_bytes)
	res.info("ZephCore's table", "replaces the old file %.1f to %.1f ms after power-on" % (ulo * 1000, uhi * 1000))

	# cuts around those moments: jfilter whole, or absent with the old file whole; the next boot completes
	outcomes = {"before": 0, "during": 0, "moved": 0, "moved+replaced": 0}
	bad = []
	booted = 0
	span = max(0.008, uhi - lo + 0.008)
	for i in range(60):
		delay = max(0.0, lo - 0.004 + i * span / 59)
		cfg, tmp, old = cut(delay)
		if old not in (old_bytes, UP_EMPTY) or (cfg is None and old != old_bytes) or cfg not in (None, old_bytes):
			bad.append((delay, hexs(cfg)[:40], hexs(old)[:40]))
		kind = ("moved+replaced" if old == UP_EMPTY else "moved") if cfg is not None else (
			"during" if tmp is not None else "before")
		outcomes[kind] += 1
		if cfg is None and booted < 6:
			booted += 1
			b.boot("new")
			same_view(res, "cut %s the move at %.2f ms: the next boot completes it" % (kind, delay * 1000),
				  b.snapshot(), before)
			b.stop()
			res.expect("cut at %.2f ms: then jfilter holds the old bytes" % (delay * 1000), hexs(b.file(CFG)),
				   hexs(old_bytes))
	res.check("every cut left jfilter whole, or absent with the old file whole", not bad, "bad: %r" % bad[:5])
	res.info("cuts", "%d before the move, %d during it (temp file left), %d after it, %d after ZephCore's table too" %
		 (outcomes["before"], outcomes["during"], outcomes["moved"], outcomes["moved+replaced"]))
	res.check("the sweep caught both sides of the move", outcomes["before"] + outcomes["during"] > 0 and
		  outcomes["moved"] + outcomes["moved+replaced"] > 0, repr(outcomes))

	# cuts at chosen points inside the move's atomic write, under gdb: once filterFileLoad() runs, stop at a
	# point and kill the process there
	gdb = shutil.which("gdb")
	stops = [("temp file created, nothing written", ["break writeFilter"]),
		 ("two records written", ["break fs_write", "ignore $bpnum 2"]),
		 ("temp written, before its sync", ["break fs_sync"]),
		 ("temp synced, before the rename", ["break fs_rename"])]
	for what, cmds in stops if gdb else []:
		shutil.copy(seed, b.t.flash)
		argv = [gdb, "-q", "-batch", "-ex", "set pagination off", "-ex", "break filterFileLoad", "-ex", "run"]
		for c in cmds:
			argv += ["-ex", c]
		argv += ["-ex", "continue", "-ex", "bt 3", "-ex", "kill", "--args", args.new, "--flash=%s" % b.t.flash]
		try:
			r = subprocess.run(argv, cwd=str(b.dir), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
			out = r.stdout.decode("latin-1")
		except subprocess.TimeoutExpired as e:
			out = "timeout: %s" % ((e.stdout or b"").decode("latin-1")[-300:])
		stopped = "Breakpoint 2, " in out or "Breakpoint 3, " in out
		log.write("gdb", out)
		cfg, tmp, old = b.file(CFG), b.file(CFG + ".tmp"), b.file(OLD)
		res.check("cut with %s: stopped there" % what, stopped, out[-300:])
		res.check("cut with %s: old file whole, no jfilter, the temp file left" % what,
			  old == old_bytes and cfg is None and tmp is not None,
			  "old %s, cfg %s, tmp %s" % (hexs(old)[:16], hexs(cfg)[:16], hexs(tmp)[:16]))
		b.boot("new")
		same_view(res, "cut with %s: the next boot completes the move" % what, b.snapshot(), before)
		b.stop()
		res.check("cut with %s: then jfilter holds the old bytes, the temp file gone" % what,
			  b.file(CFG) == old_bytes and b.file(CFG + ".tmp") is None, hexs(b.file(CFG))[:40])
	if not gdb:
		res.info("gdb cuts", "gdb not found: cuts inside the write not run")

	def gdb_run(cmds, first="filterFileLoad"):
		"""The new firmware under gdb, from `first` on: cmds, then kill."""
		argv = [gdb, "-q", "-batch", "-ex", "set pagination off", "-ex", "set confirm off", "-ex", "break " + first,
			"-ex", "run"]
		for c in cmds:
			argv += ["-ex", c]
		argv += ["-ex", "kill", "--args", args.new, "--flash=%s" % b.t.flash]
		try:
			r = subprocess.run(argv, cwd=str(b.dir), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
			out = r.stdout.decode("latin-1")
		except subprocess.TimeoutExpired as e:
			out = "timeout: %s" % ((e.stdout or b"").decode("latin-1")[-300:])
		log.write("gdb", out)
		return out

	if gdb:
		# a cut inside ZephCore's table write, after the move (its second atomic write, at the rename)
		shutil.copy(seed, b.t.flash)
		out = gdb_run(["break zephcore_fs_atomic_write", "ignore $bpnum 1", "continue", "bt 3", "break fs_rename",
			       "continue", "bt 3"])
		res.check("cut in ZephCore's table write: stopped at its rename", "saveFilter" in out and "fs_rename" in out,
			  out[-400:])
		cfg, old, utmp = b.file(CFG), b.file(OLD), b.file(UP_TMP)
		res.check("cut in ZephCore's table write: jfilter whole, the old file whole",
			  cfg == old_bytes and old == old_bytes, "cfg %s, old %s, its temp %s" % (hexs(cfg)[:16],
			  hexs(old)[:16], hexs(utmp)[:16]))
		b.boot("new")
		res.check("cut in ZephCore's table write: no second move", not b.log_contains("Moved filter config"))
		same_view(res, "cut in ZephCore's table write: the next boot loads jfilter", b.snapshot(), before)
		b.stop()
		res.expect("cut in ZephCore's table write: then its table at the old name", hexs(b.file(OLD)), hexs(UP_EMPTY))

		# fs_stat() of jfilter fails with -EIO: not taken for an absent file, so nothing moves or is
		# written by this filter; ZephCore's boot load then replaces the old file, and the settings are lost
		shutil.copy(seed, b.t.flash)
		out = gdb_run(["break fs_stat", "continue", "bt 3", "return -5", "delete", "break RepeaterMesh::loop",
			       "continue"], first="filterFileLoad")
		res.check("stat error: fs_stat of jfilter failed", "jfilter" in out and "RepeaterMesh::loop" in out,
			  out[-400:])
		cfg, old = b.file(CFG), b.file(OLD)
		res.check("stat error: this filter wrote nothing; ZephCore's table replaced the old file (settings lost)",
			  cfg is None and old == UP_EMPTY, "cfg %s, old %s" % (hexs(cfg)[:16], hexs(old)[:16]))
		b.boot("new")
		snap = b.snapshot()
		res.expect("stat error: the next boot is a fresh node", snap["status"], fresh_status(snap))
		b.stop()

		# an fs_read() of the old file fails part-way (rule 1's record): not taken for a short file; the same
		# loss follows
		shutil.copy(seed, b.t.flash)
		out = gdb_run(["break fs_read", "ignore $bpnum 4", "continue", "bt 3", "return (ssize_t)-5", "delete",
			       "break RepeaterMesh::loop", "continue"])
		res.check("read error: fs_read failed inside the load", "PacketFilter::load" in out and "RepeaterMesh::loop" in out,
			  out[-400:])
		cfg, tmp, old = b.file(CFG), b.file(CFG + ".tmp"), b.file(OLD)
		res.check("read error: this filter wrote nothing; ZephCore's table replaced the old file (settings lost)",
			  cfg is None and tmp is None and old == UP_EMPTY,
			  "cfg %s, tmp %s, old %s" % (hexs(cfg)[:16], hexs(tmp)[:16], hexs(old)[:16]))

		# the write of jfilter fails at boot (its rename): ZephCore's table replaces the old file at once,
		# and the deferred save writes jfilter 3 s later
		shutil.copy(seed, b.t.flash)
		out = gdb_run(["break fs_rename", "continue", "return -5", "delete", "break filterFileSave", "continue",
			       "bt 2", "finish"])
		res.check("failed write: the deferred save ran", "runPacketFilterSave" in out, out[-400:])
		res.expect("failed write: then jfilter holds the old bytes", hexs(b.file(CFG)), hexs(old_bytes))
		res.expect("failed write: ZephCore's table at the old name", hexs(b.file(OLD)), hexs(UP_EMPTY))

	# a temp file half written by a cut, beside the old file
	shutil.copy(seed, b.t.flash)
	b.t.file_put(old_bytes[:100], CFG + ".tmp")
	b.boot("new")
	same_view(res, "a half-written jfilter.tmp: the move completes", b.snapshot(), before)
	b.stop()
	res.expect("jfilter holds the old bytes", hexs(b.file(CFG)), hexs(old_bytes))
	res.check("the temp file is gone", b.file(CFG + ".tmp") is None)


def scenario_new_to_upstream(args, log, res):
	"""The new firmware with settings, then plain upstream 1.19.1, then back."""
	for start in ("new", "f2"):
		res.group = "to-upstream-%s" % start
		b = Bench(args, log, res, "to-upstream-%s" % start)
		b.boot(start)
		b.configure(True)
		if start == "f2":
			b.boot("new")   # the move: jfilter written, ZephCore's table at the old name
		before = b.snapshot()
		b.stop()
		cfg, old = b.file(CFG), b.file(OLD)
		res.info("files before upstream", " ".join(b.t.ls().split()))

		b.boot("upstream")
		res.expect("upstream: no `jfilter` there", b.cmd("jfilter"), "Unknown command")
		st = b.cmd("filter")
		res.check("upstream: its own filter answers `filter`", UP_STATUS_RE.fullmatch(st or "") is not None, repr(st))
		time.sleep(devlib.SAVE_DELAY_S + 0.8)
		b.stop()
		res.expect("upstream left jfilter alone", hexs(b.file(CFG)), hexs(cfg))
		res.expect("upstream left the old name as it was", hexs(b.file(OLD)), hexs(old))

		b.boot("upstream")
		res.expect("upstream `filter clear`", b.cmd("filter clear"), "OK")
		b.stop()
		res.expect("upstream saved its table at the old name", hexs(b.file(OLD)), hexs(UP_EMPTY))
		res.expect("jfilter still the same bytes", hexs(b.file(CFG)), hexs(cfg))

		b.boot("new")
		same_view(res, "back on the new firmware: settings intact", b.snapshot(), before)
		b.stop()


def scenario_released(args, log, res, old):
	"""1.18.3-zephcore-f1 or 1.19.0-zephcore-f1, which keep filter_cfg, to the new firmware and back."""
	name = {"f183": "1.18.3-f1", "f190": "1.19.0-f1"}[old]
	res.group = old
	b = Bench(args, log, res, old)
	b.boot(old)
	b.configure(True)
	# `idkfa` unlocks that version's FwdFilter, which then saves its version-1 file at the old name
	res.expect("`idkfa` on %s" % name, b.cmd("idkfa"), "OK - filter on")
	before = b.snapshot()
	b.stop()
	prev, blob = b.file(PREV), b.file(OLD)
	res.check("%s saved filter_cfg, and its FwdFilter file at the old name" % name,
		  prev is not None and b.file(CFG) is None and (blob or b"")[:3] == b"F\x01\x01",
		  "filter_cfg %s, old %s" % (hexs(prev)[:16], hexs(blob)))
	seed = b.dir / "seed.bin"
	shutil.copy(b.t.flash, seed)

	b.boot("new")
	res.check("the new firmware moves filter_cfg", b.log_has(MOVED_PREV_LOG))
	res.check("then deletes it", b.log_order(MOVED_PREV_LOG, REMOVED_PREV_LOG))
	same_view(res, "same status, rules and channels after the upgrade", b.snapshot(), before)
	b.stop()
	res.expect("jfilter holds filter_cfg's bytes; filter_cfg gone", (hexs(b.file(CFG)), hexs(b.file(PREV))),
		   (hexs(prev), "absent"))
	res.expect("ZephCore's table replaced the version-1 file", hexs(b.file(OLD)), hexs(UP_EMPTY))

	b.boot("new")
	res.check("next boot: no move, nothing deleted", not b.log_contains("Moved filter config") and
		  not b.log_contains(REMOVED_PREV_LOG))
	same_view(res, "same view on the next boot", b.snapshot(), before)
	b.stop()

	# downgrade: no filter_cfg, and ZephCore's table at the old name is not this filter's: a fresh node, saved
	b.boot(old)
	snap = b.snapshot()
	res.expect("downgrade to %s: a fresh node (off, no rules, Public only)" % name,
		   (snap["status"], snap["rules"], snap["chans"]), (fresh_status(snap), ["no rules"], ["0:Public:11"]))
	mark = b.t.out_mark()
	res.check("%s saves the fresh node to filter_cfg" % name, b.wait_saved(mark))
	res.expect("an edit on %s" % name, b.fcmd("ratelimit advert 3"), "OK - advert ratelimit 3h")
	time.sleep(devlib.SAVE_DELAY_S + 0.8)
	b.stop()
	res.check("%s wrote filter_cfg only" % name, b.file(PREV) is not None and b.file(CFG) == prev and
		  b.file(OLD) == UP_EMPTY, "filter_cfg %s, jfilter %s, old %s" % (hexs(b.file(PREV))[:16],
		  hexs(b.file(CFG))[:16], hexs(b.file(OLD))))

	# back: jfilter loads, and the filter_cfg left by the downgrade (with its edit) is deleted
	b.boot("new")
	res.check("back on the new firmware: no move", not b.log_contains("Moved filter config"))
	res.check("back on the new firmware: the stale filter_cfg deleted", b.log_has(REMOVED_PREV_LOG))
	same_view(res, "back on the new firmware: the settings from jfilter, not the downgrade's", b.snapshot(), before)
	b.stop()
	res.expect("then jfilter unchanged, filter_cfg gone", (hexs(b.file(CFG)), hexs(b.file(PREV))), (hexs(prev), "absent"))

	# power cuts during the move: jfilter whole or absent; filter_cfg deleted only once jfilter is in place
	def cut(delay):
		shutil.copy(seed, b.t.flash)
		p = subprocess.Popen([args.new, "--flash=%s" % b.t.flash], cwd=str(b.dir), stdout=subprocess.DEVNULL,
				     stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
		time.sleep(delay)
		p.send_signal(signal.SIGKILL)
		p.wait()
		return b.file(CFG), b.file(PREV)

	lo, hi = 0.0, 0.2
	for _ in range(14):
		mid = (lo + hi) / 2
		if cut(mid)[0] is None:
			lo = mid
		else:
			hi = mid
	res.info("move", "jfilter appears %.1f to %.1f ms after power-on" % (lo * 1000, hi * 1000))
	kinds = {"not moved": 0, "moved, filter_cfg kept": 0, "moved, filter_cfg deleted": 0}
	bad = []
	for i in range(40):
		delay = max(0.0, lo - 0.004 + i * 0.012 / 39)
		cfg, pv = cut(delay)
		if cfg not in (None, prev) or pv not in (None, prev) or (cfg is None and pv is None):
			bad.append((delay, hexs(cfg)[:16], hexs(pv)[:16]))
		kinds["not moved" if cfg is None else "moved, filter_cfg kept" if pv else "moved, filter_cfg deleted"] += 1
	res.check("every cut left jfilter whole, or absent with filter_cfg whole", not bad, "bad: %r" % bad[:5])
	res.info("cuts", ", ".join("%d %s" % (n, k) for k, n in kinds.items()))
	gdb = shutil.which("gdb")
	if gdb:
		# a cut after jfilter is written, before filter_cfg is deleted
		shutil.copy(seed, b.t.flash)
		argv = [gdb, "-q", "-batch", "-ex", "set pagination off", "-ex", "set confirm off", "-ex", "break removePrev",
			"-ex", "run", "-ex", "break fs_unlink", "-ex", "continue", "-ex", "bt 3", "-ex", "kill", "--args", args.new,
			"--flash=%s" % b.t.flash]
		r = subprocess.run(argv, cwd=str(b.dir), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
		out = r.stdout.decode("latin-1")
		log.write("gdb", out)
		res.check("cut before the delete: stopped in removePrev", "fs_unlink" in out and "removePrev" in out,
			  out[-300:])
		res.expect("cut before the delete: jfilter whole, filter_cfg whole", (hexs(b.file(CFG)), hexs(b.file(PREV))),
			   (hexs(prev), hexs(prev)))
		b.boot("new")
		res.check("cut before the delete: the next boot loads jfilter, deletes filter_cfg",
			  not b.log_contains("Moved filter config") and b.log_has(REMOVED_PREV_LOG))
		same_view(res, "cut before the delete: same settings", b.snapshot(), before)
		b.stop()
		res.check("cut before the delete: then filter_cfg gone", b.file(PREV) is None)

	# a node that moved from f2 under this version (filter_cfg, the f2 file still at the old name)
	res.group = "f2-" + old
	m = Bench(args, log, res, "f2-" + old)
	m.boot("f2")
	m.configure(True)
	before = m.snapshot()
	m.stop()
	old_bytes = m.file(OLD)
	m.boot(old)
	res.check("%s moves the f2 file" % name, m.log_has(MOVED_LOG))
	m.stop()
	res.expect("filter_cfg holds the f2 bytes, the old file kept", (hexs(m.file(PREV)), hexs(m.file(OLD))),
		   (hexs(old_bytes), hexs(old_bytes)))
	m.boot("new")
	res.check("the new firmware moves filter_cfg, not the old file", m.log_has(MOVED_PREV_LOG) and
		  not m.log_has(MOVED_LOG))
	same_view(res, "f2 settings intact on the new firmware", m.snapshot(), before)
	m.stop()
	res.expect("jfilter holds them; filter_cfg gone; ZephCore's table replaced the f2 file",
		   (hexs(m.file(CFG)), hexs(m.file(PREV)), hexs(m.file(OLD))), (hexs(old_bytes), "absent", hexs(UP_EMPTY)))


SCENARIOS = {
	"f2-on": lambda a, l, r: scenario_f2(a, l, r, True),
	"f2-off": lambda a, l, r: scenario_f2(a, l, r, False),
	"f1": scenario_f1,
	"upstream": scenario_upstream,
	"fwd-saves": scenario_fwd_saves,
	"power-cut": scenario_power_cut,
	"to-upstream": scenario_new_to_upstream,
	"f183": lambda a, l, r: scenario_released(a, l, r, "f183"),
	"f190": lambda a, l, r: scenario_released(a, l, r, "f190"),
}


def main():
	ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
	for name in ("new", "f1", "f2", "f183", "f190", "upstream"):
		ap.add_argument("--" + name, required=True, help="native_sim repeater with lora_inject")
	ap.add_argument("--lfsimg", required=True)
	ap.add_argument("--workdir", default="/tmp/filter-upgrade")
	ap.add_argument("--log")
	ap.add_argument("--json")
	ap.add_argument("--only", nargs="*", choices=sorted(SCENARIOS))
	args = ap.parse_args()

	log = devlib.RunLog(args.log)
	res = Results(log)
	t0 = time.monotonic()
	for name, fn in SCENARIOS.items():
		if args.only and name not in args.only:
			continue
		try:
			fn(args, log, res)
		except (devlib.CheckError, devlib.LinkClosed) as e:
			res.check("%s ran to the end" % name, False, "%s: %s" % (type(e).__name__, e))
	counts = {}
	for i in res.items:
		counts[i["status"]] = counts.get(i["status"], 0) + 1
	failed = counts.get("FAIL", 0)
	summary = "%s: %d passed, %d failed in %.0f s" % ("FAIL" if failed else "PASS", counts.get("PASS", 0), failed,
							  time.monotonic() - t0)
	if args.json:
		pathlib.Path(args.json).write_text(json.dumps({"summary": summary, "items": res.items}, indent=1))
	log.close()
	print()
	print(summary)
	return 1 if failed else 0


if __name__ == "__main__":
	sys.exit(main())
