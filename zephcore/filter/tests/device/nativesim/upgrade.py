#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Upgrades and downgrades on the real firmware: the filter's settings survive the move of its file from
<base>/filter (versions f1 and f2) to <base>/filter_cfg, and upstream's FwdFilter, which now writes
<base>/filter, never touches them.

    upgrade.py --new EXE --f1 EXE --f2 EXE --f183 EXE --upstream EXE --lfsimg TOOL [--workdir DIR]
               [--log FILE] [--json FILE] [--only NAME ...]

Every EXE is a native_sim repeater with the lora_inject radio (build.sh rep-inject, old-f1, old-f2,
old-f183, up-inject); --f183 is 1.18.3-zephcore-f1, the first version with filter_cfg. One flash image goes from one firmware to the next, as when a board is flashed. Each step
compares the console's view of the filter (status, every rule in full, every channel) and the saved bytes,
read from the image with lfsimg while the firmware is stopped.
"""

import argparse
import json
import os
import pathlib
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
OLD = devlib.LEGACY_FILE

# Settings typed on every old firmware: channels, rules of several kinds, a disabled rule, a window.
CONFIG = [
	"filter chan add #upgrade",
	"filter chan add k32 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
	"filter add type=advert throttle=600",
	"filter add chan=#upgrade sender=^bob text=spam|scam",
	"filter add route=flood hops=[3,*] action=forward",
	"filter add path=^A1>B2 hsize=1 prob=50",
	"filter add snr=[*,-8.5] len=(10,120)",
	"filter disable 3",
	"filter ratelimit advert 48",
]

FRESH_STATUS = "off; rules 0/{r}; chans 1/{c}; ratelimit advert 0h; cache 0/{n}; limiter 0; aborted 0"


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

	def boot(self, which):
		self.stop()
		self.t = devlib.NativeTarget(getattr(self.args, which), self.dir, self.log, self.args.lfsimg, inject=True)
		self.mark = 0
		con = self.t.boot()
		self.log.note("booted %s" % which)
		return con

	def stop(self):
		if self.t:
			self.t.stop()

	def cmd(self, line):
		return self.t.console.cmd(line).s

	def log_has(self, needle):
		return any(needle in l for _, l in self.t.out_since(0))

	def wait_saved(self, mark, timeout=6.0):
		end = time.monotonic() + timeout
		while time.monotonic() < end:
			if self.t.saves_since(mark):
				return True
			time.sleep(0.05)
		return False

	def file(self, path):
		return self.t.file_get(path)

	def snapshot(self):
		con = self.t.console
		snap = devlib.filter_snapshot(con)
		p = devlib.parse_status(snap["status"])
		snap["gets"] = [con.cmd("filter get %d" % i).s for i in range(p["rules"] if p else 0)]
		return snap

	def configure(self, on):
		"""CONFIG and `filter on`/`filter off`, then the save. Returns the replies."""
		mark = self.t.out_mark()
		replies = [self.cmd(c) for c in CONFIG + ["filter on" if on else "filter off"]]
		bad = [(c, r) for c, r in zip(CONFIG, replies) if not (r or "").startswith("OK")]
		self.res.check("settings typed", not bad, "refused: %r" % bad)
		self.res.check("settings saved", self.wait_saved(mark), "no 'Saved filter' line within 6 s")
		return replies


def fresh_status(snap):
	p = devlib.parse_status(snap["status"])
	if not p:
		return None
	return FRESH_STATUS.format(r=p["max_rules"], c=p["max_chans"], n=p["max_cache"])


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

	def via(self, hashes):
		self.n += 1
		return self.flood(5, bytes([0x99]) + os.urandom(2 + 32), path=hashes)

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
	"""An old firmware with the settings, then the new one on the same image; then back and forth."""
	b = Bench(args, log, res, "%s-%s" % (old, "on" if on else "off"))
	b.boot(old)
	b.configure(on)
	before = b.snapshot()
	b.stop()
	old_bytes = b.file(OLD)
	res.check("%s saved its file at the old name only" % old, old_bytes is not None and b.file(CFG) is None,
		  "old %s, new %s" % (hexs(old_bytes), hexs(b.file(CFG))))

	b.boot("new")
	res.check("new firmware logs the move", b.log_has("Moved filter config from /lfs/repeater/filter"))
	after = b.snapshot()
	same_view(res, "same status, rules and channels after the upgrade", after, before)
	b.stop()
	res.expect("filter_cfg holds the old file's bytes", hexs(b.file(CFG)), hexs(old_bytes))
	res.expect("old file left as it was", hexs(b.file(OLD)), hexs(old_bytes))

	b.boot("new")
	res.check("next boot reads filter_cfg (no second move)", not b.log_has("Moved filter config"))
	same_view(res, "same view on the next boot", b.snapshot(), before)

	# downgrade: the old firmware reads its own file, which the new one left alone
	b.boot(old)
	same_view(res, "downgrade to %s: its settings as it left them" % old, b.snapshot(), before)
	b.stop()
	res.expect("downgrade wrote nothing", (hexs(b.file(OLD)), hexs(b.file(CFG))), (hexs(old_bytes), hexs(old_bytes)))

	# an edit made after the upgrade lives in filter_cfg only
	b.boot("new")
	mark = b.t.out_mark()
	res.expect("edit after the upgrade", b.cmd("filter ratelimit advert 2"), "OK - advert ratelimit 2h")
	b.wait_saved(mark)
	edited = b.snapshot()
	b.stop()
	cfg_edited = b.file(CFG)
	res.check("the edit is saved to filter_cfg, not to the old file",
		  cfg_edited is not None and cfg_edited != old_bytes and b.file(OLD) == old_bytes,
		  "cfg %s, old %s" % (hexs(cfg_edited), hexs(b.file(OLD))))
	b.boot(old)
	res.info("downgrade after an edit on the new firmware", "%s shows %r (its own file)" % (old, b.cmd("filter")))
	mark = b.t.out_mark()
	b.cmd("filter ratelimit advert 5")
	b.wait_saved(mark)
	b.boot("new")
	same_view(res, "back on the new firmware: filter_cfg wins over an edit made on %s" % old, b.snapshot(), edited)
	b.stop()
	return b, old_bytes, before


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
	res.expect("filter_cfg holds f1's bytes", hexs(b.file(CFG)), hexs(old_bytes))
	res.expect("old file left as it was", hexs(b.file(OLD)), hexs(old_bytes))

	res.group = "f1-config"
	old_to_new(args, log, res, "f1", True)


def scenario_upstream(args, log, res):
	"""Plain upstream with its FwdFilter used, then this firmware."""
	res.group = "upstream"
	b = Bench(args, log, res, "upstream")
	b.boot("upstream")
	seq = [("idkfa", "OK - filter on"), ("filter rpt add ab", "OK"),
	       ("filter src add 12 dst 34", "OK - rule 0"), ("filter req.limit 5", "OK"),
	       ("filter", "> rpt:1 src:1 req.limit:5/h")]
	for c, want in seq:
		res.expect("upstream: %s" % c, b.cmd(c), want)
	b.stop()
	blob = b.file(OLD)
	res.check("upstream saved its blob at the old name", blob is not None and blob[:2] == b"F\x01", hexs(blob))

	b.boot("new")
	snap = b.snapshot()
	res.expect("this filter starts fresh", snap["status"], fresh_status(snap))
	res.check("no move from upstream's blob", not b.log_has("Moved filter config"))
	time.sleep(devlib.SAVE_DELAY_S + 0.8)
	b.stop()
	res.expect("upstream's file untouched", hexs(b.file(OLD)), hexs(blob))
	cfg = b.file(CFG)
	res.check("filter_cfg is a fresh node's file (off, Public)", cfg is not None and cfg[:4] == bytes([7, 0, 0, 1]),
		  hexs(cfg))

	# what an operator sees: upstream's rules act, and only `idkfa off` reaches them
	b.boot("new")
	tr = Traffic(b)
	for c in ("filter", "filter rpt", "filter rpt add cd", "filter src", "filter req.limit"):
		res.info("operator types %r" % c, repr(b.cmd(c)))
	res.check("a flood via ab is not relayed (upstream's repeater rule)", not tr.relayed(tr.via(bytes([0x10, 0xab]))))
	res.check("a flood REQ 12 > 34 is not relayed (upstream's source rule)", not tr.relayed(tr.req(0x34, 0x12)))
	res.check("other floods are relayed", tr.relayed(tr.via(bytes([0x10, 0x20]))) and tr.relayed(tr.req(0x35, 0x12)))
	res.expect("`idkfa off` reaches upstream", b.cmd("idkfa off"), "OK - filter off")
	res.check("then the flood via ab is relayed", tr.relayed(tr.via(bytes([0x10, 0xab]))))
	res.check("and the REQ 12 > 34 too", tr.relayed(tr.req(0x34, 0x12)))
	b.stop()
	off_blob = b.file(OLD)
	res.check("upstream saved itself off, rules kept", off_blob is not None and off_blob[:3] == b"F\x01\x00" and
		  off_blob[3:] == blob[3:], hexs(off_blob))
	b.boot("new")
	res.check("off survives a reboot", tr.relayed(tr.via(bytes([0x10, 0xab]))))
	b.stop()


def scenario_idkfa(args, log, res):
	"""This firmware with settings, then upstream's `idkfa` saves: the settings survive."""
	res.group = "idkfa"
	b = Bench(args, log, res, "idkfa")
	b.boot("new")
	b.configure(True)
	before = b.snapshot()
	b.stop()
	cfg = b.file(CFG)

	# no CONFIG rule matches the probes below (flood REQ or GRP_DATA via 10 > xx, SNR 8): they show
	# upstream's filter alone
	b.boot("new")
	tr = Traffic(b)
	res.expect("`idkfa` reaches upstream", b.cmd("idkfa"), "OK - filter on")
	res.info("`filter rpt add ab` after idkfa", repr(b.cmd("filter rpt add ab")))
	ok = all(tr.relayed(tr.via(bytes([0x10, h]))) for h in (0xab, 0x01, 0xfe))
	res.check("upstream unlocked but inert: floods via any repeater relayed", ok)
	ok = all(tr.relayed(tr.req(d, s)) for d, s in ((0x34, 0x12), (0x00, 0xff), (0x77, 0x77)))
	res.check("upstream inert: flood REQs relayed (no source rule, no request limit)", ok)
	ok = all(tr.relayed(tr.req(0x34, 0x12)) for _ in range(8))
	res.check("upstream inert: eight REQs of one pair relayed", ok)
	b.stop()
	blob = b.file(OLD)
	res.check("`idkfa` saved upstream's blob at the old name", blob is not None and blob[:3] == b"F\x01\x01", hexs(blob))
	res.expect("filter_cfg untouched by `idkfa`", hexs(b.file(CFG)), hexs(cfg))

	b.boot("new")
	res.expect("`idkfa off`", b.cmd("idkfa off"), "OK - filter off")
	b.stop()
	b.boot("new")
	same_view(res, "settings intact after upstream's saves and a reboot", b.snapshot(), before)
	b.stop()
	res.expect("filter_cfg still the same bytes", hexs(b.file(CFG)), hexs(cfg))

	# the migration's copy exists before a command can run: f2 file, new firmware, `idkfa` at once
	res.group = "idkfa-move"
	m = Bench(args, log, res, "idkfa-move")
	m.boot("f2")
	m.configure(True)
	before = m.snapshot()
	m.stop()
	old_bytes = m.file(OLD)
	m.boot("new")
	res.expect("`idkfa` typed right after the upgrade boot", m.cmd("idkfa"), "OK - filter on")
	m.stop()
	res.expect("filter_cfg holds the f2 bytes", hexs(m.file(CFG)), hexs(old_bytes))
	res.check("upstream's blob replaced the old file", (m.file(OLD) or b"")[:2] == b"F\x01", hexs(m.file(OLD)))
	m.boot("new")
	same_view(res, "settings intact after the reboot", m.snapshot(), before)
	m.stop()


def scenario_power_cut(args, log, res):
	"""Power cuts during the boot that moves the file."""
	res.group = "power-cut"
	b = Bench(args, log, res, "power-cut")
	b.boot("f2")
	b.configure(True)
	before = b.snapshot()
	b.stop()
	old_bytes = b.file(OLD)
	seed = b.dir / "f2.bin"
	shutil.copy(b.t.flash, seed)

	def cut(delay):
		"""Power on with the new firmware, power off `delay` s later; the files it left."""
		shutil.copy(seed, b.t.flash)
		p = subprocess.Popen([args.new, "--flash=%s" % b.t.flash], cwd=str(b.dir), stdout=subprocess.DEVNULL,
				     stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)
		time.sleep(delay)
		p.send_signal(signal.SIGKILL)
		p.wait()
		return b.file(CFG), b.file(CFG + ".tmp"), b.file(OLD)

	# the moment of the move, by bisection on the wall clock: no filter_cfg at lo, filter_cfg at hi
	lo, hi = 0.0, 0.2
	for _ in range(14):
		mid = (lo + hi) / 2
		if cut(mid)[0] is None:
			lo = mid
		else:
			hi = mid
	res.info("move", "filter_cfg appears %.1f to %.1f ms after power-on" % (lo * 1000, hi * 1000))

	# cuts around that moment: the old file always whole, filter_cfg absent or whole, the next boot completes
	outcomes = {"before": 0, "during": 0, "after": 0}
	bad = []
	booted = 0
	for i in range(60):
		delay = max(0.0, lo - 0.004 + i * 0.008 / 59)
		cfg, tmp, old = cut(delay)
		if old != old_bytes or (cfg is not None and cfg != old_bytes):
			bad.append((delay, hexs(cfg)[:40], hexs(old)[:40]))
		kind = "after" if cfg is not None else ("during" if tmp is not None else "before")
		outcomes[kind] += 1
		if cfg is None and booted < 6:
			booted += 1
			b.boot("new")
			same_view(res, "cut %s the move at %.2f ms: the next boot completes it" % (kind, delay * 1000),
				  b.snapshot(), before)
			b.stop()
			res.expect("cut at %.2f ms: then filter_cfg holds the old bytes" % (delay * 1000), hexs(b.file(CFG)),
				   hexs(old_bytes))
	res.check("every cut left the old file whole and filter_cfg absent or whole", not bad, "bad: %r" % bad[:5])
	res.info("cuts", "%d before the move, %d during it (temp file left), %d after" %
		 (outcomes["before"], outcomes["during"], outcomes["after"]))
	res.check("the sweep caught both sides of the move", outcomes["before"] + outcomes["during"] > 0 and
		  outcomes["after"] > 0, repr(outcomes))

	# cuts at chosen points inside the move's atomic write, under gdb: once migrateLegacy() runs, stop at a
	# point and kill the process there
	gdb = shutil.which("gdb")
	stops = [("temp file created, nothing written", ["break writeFilter"]),
		 ("two records written", ["break fs_write", "ignore $bpnum 2"]),
		 ("temp written, before its sync", ["break fs_sync"]),
		 ("temp synced, before the rename", ["break fs_rename"])]
	for what, cmds in stops if gdb else []:
		shutil.copy(seed, b.t.flash)
		argv = [gdb, "-q", "-batch", "-ex", "set pagination off", "-ex", "break migrateLegacy", "-ex", "run"]
		for c in cmds:
			argv += ["-ex", c]
		argv += ["-ex", "continue", "-ex", "bt 3", "-ex", "kill", "--args", args.new, "--flash=%s" % b.t.flash]
		try:
			r = subprocess.run(argv, cwd=str(b.dir), stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=60)
			out = r.stdout.decode("latin-1")
		except subprocess.TimeoutExpired as e:
			out = "timeout: %s" % ((e.stdout or b"").decode("latin-1")[-300:])
		stopped = "Breakpoint 2" in out or "Breakpoint 3" in out
		log.write("gdb", out)
		cfg, tmp, old = b.file(CFG), b.file(CFG + ".tmp"), b.file(OLD)
		res.check("cut with %s: stopped there" % what, stopped, out[-300:])
		res.check("cut with %s: old file whole, no filter_cfg, the temp file left" % what,
			  old == old_bytes and cfg is None and tmp is not None,
			  "old %s, cfg %s, tmp %s" % (hexs(old)[:16], hexs(cfg)[:16], hexs(tmp)[:16]))
		b.boot("new")
		same_view(res, "cut with %s: the next boot completes the move" % what, b.snapshot(), before)
		b.stop()
		res.check("cut with %s: then filter_cfg holds the old bytes, the temp file gone" % what,
			  b.file(CFG) == old_bytes and b.file(CFG + ".tmp") is None, hexs(b.file(CFG))[:40])
	if not gdb:
		res.info("gdb cuts", "gdb not found: cuts inside the write not run")

	def gdb_run(cmds, first="migrateLegacy"):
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
		# fs_stat() of filter_cfg fails with -EIO: not taken for an absent file, so nothing moves or is written
		shutil.copy(seed, b.t.flash)
		out = gdb_run(["break fs_stat", "continue", "bt 3", "return -5", "delete", "break RepeaterMesh::loop",
			       "continue"], first="filterFileLoad")
		res.check("stat error: fs_stat of filter_cfg failed", "filter_cfg" in out and "RepeaterMesh::loop" in out,
			  out[-400:])
		cfg, old = b.file(CFG), b.file(OLD)
		res.check("stat error: nothing written, old file whole", cfg is None and old == old_bytes,
			  "cfg %s, old %s" % (hexs(cfg)[:16], hexs(old)[:16]))
		b.boot("new")
		same_view(res, "stat error: the next boot moves everything", b.snapshot(), before)
		b.stop()
		res.expect("stat error: then filter_cfg holds the old bytes", hexs(b.file(CFG)), hexs(old_bytes))

		# an fs_read() of the old file fails part-way (rule 1's record): not taken for a short file
		shutil.copy(seed, b.t.flash)
		out = gdb_run(["break fs_read", "ignore $bpnum 4", "continue", "bt 3", "return (ssize_t)-5", "delete",
			       "break RepeaterMesh::loop", "continue"])
		res.check("read error: fs_read failed inside the load", "PacketFilter::load" in out and "RepeaterMesh::loop" in out,
			  out[-400:])
		cfg, tmp, old = b.file(CFG), b.file(CFG + ".tmp"), b.file(OLD)
		res.check("read error: nothing written, old file whole", cfg is None and tmp is None and old == old_bytes,
			  "cfg %s, tmp %s, old %s" % (hexs(cfg)[:16], hexs(tmp)[:16], hexs(old)[:16]))
		b.boot("new")
		same_view(res, "read error: the next boot moves everything", b.snapshot(), before)
		b.stop()
		res.expect("read error: then filter_cfg holds the old bytes", hexs(b.file(CFG)), hexs(old_bytes))

		# the write of filter_cfg fails at boot (its rename): the deferred save writes it 3 s later
		shutil.copy(seed, b.t.flash)
		out = gdb_run(["break fs_rename", "continue", "return -5", "delete", "break filterFileSave", "continue",
			       "bt 2", "finish"])
		res.check("failed write: the deferred save ran", "runPacketFilterSave" in out, out[-400:])
		res.expect("failed write: then filter_cfg holds the old bytes", hexs(b.file(CFG)), hexs(old_bytes))
		res.expect("failed write: old file whole", hexs(b.file(OLD)), hexs(old_bytes))

	# a temp file half written by a cut, beside the old file
	shutil.copy(seed, b.t.flash)
	b.t.file_put(old_bytes[:100], CFG + ".tmp")
	b.boot("new")
	same_view(res, "a half-written filter_cfg.tmp: the move completes", b.snapshot(), before)
	b.stop()
	res.expect("filter_cfg holds the old bytes", hexs(b.file(CFG)), hexs(old_bytes))
	res.check("the temp file is gone", b.file(CFG + ".tmp") is None)


def scenario_downgrade_after_idkfa(args, log, res):
	"""f2 settings moved by the new firmware, then `idkfa`, then back to f2."""
	res.group = "idkfa-f2"
	b = Bench(args, log, res, "idkfa-f2")
	b.boot("f2")
	b.configure(True)
	before = b.snapshot()
	b.stop()
	old_bytes = b.file(OLD)
	b.boot("new")
	res.expect("`idkfa` on the new firmware", b.cmd("idkfa"), "OK - filter on")
	b.stop()
	blob = b.file(OLD)
	res.check("upstream's blob replaced the old file", (blob or b"")[:3] == b"F\x01\x01", hexs(blob))
	res.expect("filter_cfg holds the f2 bytes", hexs(b.file(CFG)), hexs(old_bytes))

	b.boot("f2")
	snap = b.snapshot()
	p = devlib.parse_status(snap["status"])
	want = "off; rules 0/{r}; chans 0/{c}; ratelimit advert 0h; cache 0/{n}; limiter 0; aborted 0"
	res.expect("f2 starts empty and off (upstream's blob is an unknown version to it)", snap["status"],
		   want.format(r=p["max_rules"], c=p["max_chans"], n=p["max_cache"]) if p else None)
	res.info("f2 sees", "rules %r, channels %r" % (snap["rules"], snap["chans"]))
	time.sleep(devlib.SAVE_DELAY_S + 0.8)
	b.stop()
	res.expect("f2 wrote nothing", (hexs(b.file(OLD)), hexs(b.file(CFG))), (hexs(blob), hexs(old_bytes)))
	b.boot("new")
	same_view(res, "back on the new firmware: the settings from filter_cfg", b.snapshot(), before)
	b.stop()


def scenario_new_to_upstream(args, log, res):
	"""The new firmware with settings, then plain upstream: what its FwdFilter loader makes of our files."""
	for start in ("new", "f2"):
		res.group = "to-upstream-%s" % start
		b = Bench(args, log, res, "to-upstream-%s" % start)
		b.boot(start)
		b.configure(True)
		if start == "f2":
			b.boot("new")   # the move: filter_cfg written, the old file kept
		before = b.snapshot()
		b.stop()
		cfg, old = b.file(CFG), b.file(OLD)
		res.info("files before upstream", " ".join(b.t.ls().split()))

		b.boot("upstream")
		for c in ("filter", "filter list", "filter rpt", "idkfa off"):
			res.info("upstream answers %r" % c, repr(b.cmd(c)))
		time.sleep(devlib.SAVE_DELAY_S + 0.8)
		b.stop()
		res.expect("upstream left filter_cfg alone", hexs(b.file(CFG)), hexs(cfg))
		res.expect("upstream left the old name as it was", hexs(b.file(OLD)), hexs(old))

		b.boot("upstream")
		res.expect("upstream `idkfa`", b.cmd("idkfa"), "OK - filter on")
		res.info("upstream answers 'filter' after idkfa", repr(b.cmd("filter")))
		b.stop()
		blob = b.file(OLD)
		res.check("upstream saved its blob at the old name", (blob or b"")[:3] == b"F\x01\x01", hexs(blob))
		res.expect("filter_cfg still the same bytes", hexs(b.file(CFG)), hexs(cfg))

		b.boot("new")
		same_view(res, "back on the new firmware: settings intact", b.snapshot(), before)
		b.stop()


def scenario_f183(args, log, res):
	"""1.18.3-zephcore-f1, which already keeps filter_cfg, to the new firmware and back."""
	res.group = "f183"
	b = Bench(args, log, res, "f183")
	b.boot("f183")
	b.configure(True)
	before = b.snapshot()
	b.stop()
	cfg = b.file(CFG)
	res.check("1.18.3-f1 saved filter_cfg only", cfg is not None and b.file(OLD) is None,
		  "cfg %s, old %s" % (hexs(cfg)[:16], hexs(b.file(OLD))[:16]))

	b.boot("new")
	res.check("no move on the new firmware", not b.log_has("Moved filter config"))
	same_view(res, "same status, rules and channels after the upgrade", b.snapshot(), before)
	b.stop()
	res.expect("filter_cfg unchanged", hexs(b.file(CFG)), hexs(cfg))

	b.boot("f183")
	same_view(res, "downgrade to 1.18.3-f1: the same settings", b.snapshot(), before)
	b.stop()
	res.expect("downgrade wrote nothing", hexs(b.file(CFG)), hexs(cfg))

	# both read and write the same file: an edit on either is seen by the other
	b.boot("new")
	mark = b.t.out_mark()
	res.expect("edit on the new firmware", b.cmd("filter ratelimit advert 2"), "OK - advert ratelimit 2h")
	res.check("edit saved", b.wait_saved(mark))
	edited = b.snapshot()
	b.stop()
	b.boot("f183")
	same_view(res, "1.18.3-f1 sees the edit", b.snapshot(), edited)
	b.stop()

	# a node that moved from f2 under 1.18.3-f1 (both files), then the new firmware
	res.group = "f2-f183"
	m = Bench(args, log, res, "f2-f183")
	m.boot("f2")
	m.configure(True)
	before = m.snapshot()
	m.stop()
	old_bytes = m.file(OLD)
	m.boot("f183")
	res.check("1.18.3-f1 moves the f2 file", m.log_has("Moved filter config"))
	m.stop()
	res.expect("filter_cfg holds the f2 bytes", hexs(m.file(CFG)), hexs(old_bytes))
	m.boot("new")
	res.check("no second move on the new firmware", not m.log_has("Moved filter config"))
	same_view(res, "f2 settings intact on the new firmware", m.snapshot(), before)
	m.stop()
	res.expect("both files unchanged", (hexs(m.file(CFG)), hexs(m.file(OLD))), (hexs(old_bytes), hexs(old_bytes)))


SCENARIOS = {
	"f2-on": lambda a, l, r: scenario_f2(a, l, r, True),
	"f2-off": lambda a, l, r: scenario_f2(a, l, r, False),
	"f1": scenario_f1,
	"upstream": scenario_upstream,
	"idkfa": scenario_idkfa,
	"power-cut": scenario_power_cut,
	"idkfa-f2": scenario_downgrade_after_idkfa,
	"to-upstream": scenario_new_to_upstream,
	"f183": scenario_f183,
}


def main():
	ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
	for name in ("new", "f1", "f2", "f183", "upstream"):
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
