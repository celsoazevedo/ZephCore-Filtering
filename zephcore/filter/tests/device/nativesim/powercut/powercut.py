#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Power cuts against the packet filter's saved settings, on the native_sim repeater.

    powercut.py torture --kind save|others|reboot|migrate|erase --cuts N [--workers W] [--seed S] COMMON
    powercut.py precise --target save|compact|reloc|reboot|migrate|erase|upgrade [--base IMG | --base-cut DIR [--cut-at K]]
                        [--live-only | --replayed] [--faults] [--workers W] [--seed S] COMMON
    powercut.py replay VIOLATION_DIR [--repeat N] --exe EXE --fn FN --lfsimg TOOL --workdir DIR

COMMON: --exe (repeater with lora_inject, build.sh), --fn (filter_native at the same capacity), --lfsimg,
--workdir, --json.

The invariant after every cut: <base>/jfilter is exactly the bytes last saved before the edits or the
bytes of the state after them (filter_native computes both), the next boot shows that state, and the volume
mounts and takes the next save. Anything else is a violation; its images and log are kept under
<workdir>/violations/.

torture: each worker owns a flash image near the filter's capacity. A cycle boots it, checks the state,
types a random edit burst and cuts power at a random moment: 60% between 2.9 and 3.3 s after the last edit
(the save is due at 3 s), 40% anywhere from the first command to 4 s after the last. Kinds:
  save     filter edits only
  others   filter edits mixed with `setperm` (ACL saved 5 s later, arranged to fall due with the filter save)
           and `set name` typed just before the save; the node name is checked too
  reboot   edits, some with `setperm`, then `reboot`, which writes what is unsaved 2 s later: cut around that write,
           or not cut, and then everything must be saved
  migrate  no jfilter, and the old file <base>/filter of f2 or <base>/filter_cfg of 1.18.3-f1 to 1.19.0-f1; the
           cut lands in the boot that moves it to jfilter, then deletes filter_cfg; the old file stays as it was
  erase    `erase` (format and reboot), with or without unsaved edits, cut at a random moment after it
precise: one save is recorded under gdb (every flash write and erase, gdbcut.py); then the firmware is cut at
each of them in turn (a SIGKILL while stopped at the op), and images with each op torn (a prefix written,
bits half programmed, an erase half done) are built offline from the record and booted. Targets:
  save     a save of a configuration near capacity
  compact  the first save that compacts the directory's metadata pair
  reloc    the first save that relocates it (use the rep-cycles build)
  reboot   what `reboot` writes before it restarts, with an edit and a `setperm` unsaved
  migrate  the boot that moves <base>/filter to jfilter
  erase    `erase`: the format of the whole volume
  upgrade  the whole boot, from power-on, of an image an older release left (--base, made by ../upgrade.py)
With --faults, each write and erase in turn also returns -EIO, once and with every later one: the boot still shows
the settings, and the next one has them; and `reboot` still restarts.
"""

import argparse
import concurrent.futures
import json
import os
import pathlib
import random
import shutil
import signal
import subprocess
import sys
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import pcutlib as pl  # noqa: E402
from pcutlib import devlib  # noqa: E402

GDBCUT = HERE / "gdbcut.py"
DAMAGE_LOGS = ("damaged", "unknown version", "header damaged", "filter empty")


class HarnessError(Exception):
	"""The test itself went wrong (a reply the model did not predict, a timeout); not a power-cut verdict."""


# ---------------------------------------------------------------- shared checks

def check_boot(con, t, model, full, mark=0):
	"""The state the firmware loaded is the model's: status line always; every rule, channel, and setting when
	full, and the file then holds them (devlib.file_errors). Returns a failure text or None."""
	got = con.cmd(pl.W).s
	want = model.cmd(pl.W)
	if got != want:
		return "boot status %r, want %r" % (got, want)
	bad = [l for _, l in t.out_since(mark) if "filter" in l and any(d in l for d in DAMAGE_LOGS)]
	if bad:
		return "boot logged %r" % bad[:2]
	if full:
		sd = devlib.filter_snapshot(con)
		sm = pl.snapshot(model.cmd)
		if sd != sm:
			diff = [k for k in sd if sd[k] != sm[k]]
			return "boot snapshot differs in %s: got %r, want %r" % (diff, {k: sd[k] for k in diff},
										   {k: sm[k] for k in diff})
		wrong = devlib.file_errors(model.saved(), sd)
		if wrong:
			return "the file is not what the console shows: %s" % "; ".join(wrong)
	return None


def send(con, line, want, t=None):
	r = con.cmd(line)
	if want is not None and r.s != want:
		if t is not None and not t.alive():
			raise devlib.LinkClosed()
		raise HarnessError("reply to %r: got %r, want %r" % (line, r.s, want))
	return r


# ---------------------------------------------------------------- torture

class Worker:
	def __init__(self, a, wid):
		self.a = a
		self.wid = wid
		self.dir = pathlib.Path(a.workdir) / ("w%02d" % wid)
		shutil.rmtree(self.dir, ignore_errors=True)
		self.dir.mkdir(parents=True)
		self.seed = a.seed * 1000 + wid
		self.rng = random.Random(self.seed)
		self.log = devlib.RunLog(None)
		self.t = pl.Target(a.exe, self.dir, self.log, a.lfsimg, inject=True)
		self.img = pl.Image(a.lfsimg, self.t.flash)
		self.model = pl.Model(a.fn)
		self.gen = pl.Gen(self.rng, self.model)
		self.rec = pl.Recorder(self.dir / "cuts.jsonl")
		self.saved = None
		self.cycle = 0
		self.names = None          # node names a boot may show (others)
		self.prev = {}             # the last cut, for a failure found at the next boot
		self.move_window = {}      # source -> (lo, hi) seconds after power-on (migrate)

	def newlog(self):
		self.log.close()
		self.log = devlib.RunLog(str(self.dir / "cycle.log"))
		self.t.log = self.log

	def violation(self, what, info, files=None):
		vdir = self.dir.parent / "violations" / ("w%02d-c%05d" % (self.wid, self.cycle))
		f = {"pre.bin": self.dir / "pre.bin", "post.bin": self.dir / "post.bin", "cycle.log": self.dir / "cycle.log"}
		f.update(files or {})
		info = dict(info, what=what, worker=self.wid, seed=self.seed, cycle=self.cycle, kind=self.a.kind,
			    prev=self.prev)
		kept = pl.keep_violation(vdir, f, info)
		print("VIOLATION w%02d c%d: %s (kept in %s)" % (self.wid, self.cycle, what, kept), flush=True)
		self.rec.add({"w": self.wid, "c": self.cycle, "kind": self.a.kind, "outcome": "VIOLATION", "what": what,
			      "kept": kept})

	# -- setup

	def setup(self, fresh):
		"""Boot (a fresh image when asked), let the first-boot save happen, fill the configuration to near
		capacity, wait for the save, and check its bytes."""
		self.newlog()
		cfg0 = self.img.get(pl.CFG) if not fresh and self.img.mountable() else None
		con = self.t.boot(erase_flash=fresh)
		if cfg0 is None and not self.t.wait_out("Saved filter", 0, 8):
			raise HarnessError("no first-boot save")
		self.model.load(cfg0)
		st = self.model.status()
		rt = self.rng.randint(max(0, st["max_rules"] - 3), st["max_rules"])
		ct = self.rng.randint(max(1, st["max_chans"] - 3), st["max_chans"])
		cmds = self.gen.fill_cmds(rt, ct)
		if self.rng.random() < 0.5:
			cmds.append(("filter on", self.model.cmd("filter on")))
		for c in ("filter deadpair on", "filter spam drop", "filter ratelimit advert 48"):
			cmds.append((c, self.model.cmd(c)))
		mark = self.t.out_mark()
		for line, want in cmds:
			send(con, line, want)
		if not self.t.wait_out("Saved filter", mark, 8):
			raise HarnessError("no save after the fill")
		self.t.kill()
		want = self.model.saved()
		got = self.img.get(pl.CFG)
		if got != want:
			raise HarnessError("setup saved %s, model %s" % (pl.hexs(got), pl.hexs(want)))
		self.saved = got
		self.names = None

	# -- one cut during ordinary saves

	def plan_burst(self, others):
		"""Steps (line, expected reply or None, when) planned on the model, which ends in the burst's state.
		when: None (at once), ("t0", s) after the first command, ("last", s) after the last filter edit."""
		steps = []
		acl = others and self.rng.random() < 0.6
		if acl:
			steps.append(("setperm %s %d" % (pl.rbytes(self.rng, 32).hex(), self.rng.randint(0, 3)), None, None))
		for _ in range(self.gen.burst_len()):
			c = self.gen.next_cmd()
			steps.append((c, self.model.cmd(c), None))
		if others:
			hours = self.model.status()["hours"]
			c = "filter ratelimit advert %d" % self.rng.choice([h for h in (1, 2, 24, 48, 168, 720) if h != hours])
			steps.append((c, self.model.cmd(c), ("t0", 2.0 + self.rng.uniform(-0.3, 0.3)) if acl else None))
			if self.rng.random() < 0.7:
				steps.append(("set name pc%d" % self.rng.randrange(10 ** 6), None, ("last", self.rng.uniform(2.5, 3.1))))
		return steps

	def cycle_save(self, others):
		rng = self.rng
		self.newlog()
		pre = self.dir / "pre.bin"
		self.img.copy_to(pre)
		self.model.load(self.saved)
		con = self.t.boot()
		fail = check_boot(con, self.t, self.model, full=(self.cycle % self.a.full_every == 0))
		if fail:
			self.violation("after the previous cut: " + fail, {})
			return False
		name_old = None
		if others:
			name_old = con.cmd("get name").s
			if self.names and name_old not in self.names:
				self.violation("after the previous cut: node name %r, want one of %r" % (name_old, self.names), {})
				return False
		steps = self.plan_burst(others)
		s_new = self.model.saved()
		edit_idx = [i for i, (l, w, _) in enumerate(steps) if w is not None and pl.is_edit_reply(w)]
		last_edit = edit_idx[-1] if edit_idx else None
		plan = "window" if rng.random() < 0.6 else "random"
		delay = rng.uniform(2.9, 3.3)
		est = 0.13 * len(steps) + (2.3 if any(s[2] for s in steps) else 0)
		mark = self.t.out_mark()
		t0 = time.monotonic()
		killer = self.t.kill_at(t0 + rng.uniform(0, est + 4.0)) if plan == "random" else None
		done = 0
		t_last = None
		new_name = None
		try:
			for i, (line, want, when) in enumerate(steps):
				if when:
					base = t0 if when[0] == "t0" else t_last
					if base is not None:
						time.sleep(max(0.0, base + when[1] - time.monotonic()))
				if line.startswith("set name "):
					new_name = "> " + line[9:]
				r = send(con, line, want, self.t)
				done = i + 1
				if i == last_edit:
					t_last = r.t_reply or time.monotonic()
					if plan == "window":
						killer = self.t.kill_at(t_last + delay)
			if killer is None:
				killer = self.t.kill_at(time.monotonic() + rng.uniform(0, 0.5))
			killer.join()
		except (devlib.LinkClosed, devlib.CheckError, OSError):
			if killer is None or (killer.join(0.5) or killer.t_kill is None):
				if self.t.alive():
					raise
		finally:
			if killer:
				killer.join()
			self.t.kill()
		t_kill = killer.t_kill if killer else None
		mid = done < len(steps)
		post = self.dir / "post.bin"
		self.img.copy_to(post)
		info = {"plan": plan, "steps": [s[0] for s in steps], "done": done,
			"delay": (t_kill - t_last) if (t_kill and t_last) else None,
			"since_t0": (t_kill - t0) if t_kill else None}
		try:
			files = self.img.ls()
			cfg = self.img.get(pl.CFG)
		except devlib.CheckError as e:
			self.violation("volume does not mount after the cut: %s" % e, info)
			return False
		allowed = {"old": self.saved, "new": s_new}
		if mid:
			# the burst stopped early: the state after the commands that answered, and after the one in flight
			self.model.load(self.saved)
			for line, want, _ in steps[:done]:
				if want is not None:
					self.model.cmd(line)
			allowed["prefix"] = self.model.saved()
			if steps[done][1] is not None:
				self.model.cmd(steps[done][0])
				allowed["prefix+1"] = self.model.saved()
		outcome = next((k for k in ("old", "new", "prefix", "prefix+1") if k in allowed and cfg == allowed[k]), None)
		if outcome is None:
			self.violation("jfilter is %s; old %s, new %s" % (pl.hexs(cfg), pl.hexs(self.saved), pl.hexs(s_new)),
				       info)
			return False
		if outcome in ("old", "new") and self.saved == s_new:
			outcome = "same"
		for must in ("/repeater/_main.id", "/repeater/prefs.json"):
			if must not in files:
				self.violation("%s lost after the cut" % must, info)
				return False
		rec = {"w": self.wid, "c": self.cycle, "kind": self.a.kind, "plan": plan, "outcome": outcome, "mid": mid,
		       "delay": info["delay"], "since_t0": info["since_t0"], "tmp": pl.TMP in files,
		       "logged_save": self.t.logged("Saved filter", mark), "n_old": len(self.saved or b""),
		       "n_new": len(s_new or b""), "steps": len(steps), "done": done}
		self.rec.add(rec)
		self.prev = dict(rec, steps=info["steps"])
		self.saved = cfg
		if others:
			self.names = {name_old} | ({new_name} if new_name else set())
		return True

	# -- one cut around what `reboot` writes

	def cycle_reboot(self):
		rng = self.rng
		self.newlog()
		self.img.copy_to(self.dir / "pre.bin")
		self.model.load(self.saved)
		con = self.t.boot()
		fail = check_boot(con, self.t, self.model, full=(self.cycle % self.a.full_every == 0))
		if fail:
			self.violation("after the previous cut: " + fail, {})
			return False
		steps = []
		if rng.random() < 0.6:
			steps.append(("setperm %s %d" % (pl.rbytes(rng, 32).hex(), rng.randint(0, 3)), None))
		for _ in range(self.gen.burst_len()):
			c = self.gen.next_cmd()
			steps.append((c, self.model.cmd(c)))
		for line, want in steps:
			send(con, line, want, self.t)
		s_new = self.model.saved()
		r = rng.random()
		delay = None if r < 0.3 else rng.uniform(1.95, 2.15) if r < 0.85 else rng.uniform(0, 2.4)
		t0 = time.monotonic()
		killer = self.t.kill_at(t0 + delay) if delay is not None else None
		try:
			con.cmd("reboot")
		except (devlib.LinkClosed, devlib.CheckError, OSError):
			pass
		restarted = self.t.wait_dead(8)
		if killer:
			killer.join()
		cut = killer is not None and killer.t_kill is not None
		self.t.kill()
		self.img.copy_to(self.dir / "post.bin")
		info = {"steps": [s[0] for s in steps] + ["reboot"], "delay": delay, "cut": cut}
		if not restarted:
			self.violation("no restart within 8 s of `reboot`", info)
			return False
		try:
			files = self.img.ls()
			cfg = self.img.get(pl.CFG)
		except devlib.CheckError as e:
			self.violation("volume does not mount after the cut: %s" % e, info)
			return False
		if cfg not in ((self.saved, s_new) if cut else (s_new,)) or any(
				p not in files for p in ("/repeater/_main.id", "/repeater/prefs.json")):
			self.violation("jfilter is %s; old %s, new %s; %s" % (pl.hexs(cfg), pl.hexs(self.saved), pl.hexs(s_new),
									     "cut" if cut else "not cut"), info)
			return False
		outcome = "same" if self.saved == s_new else "new" if cfg == s_new else "old"
		self.prev = {"w": self.wid, "c": self.cycle, "kind": "reboot", "outcome": outcome, "delay": delay, "cut": cut,
			     "tmp": pl.TMP in files}
		self.rec.add(self.prev)
		self.prev = dict(self.prev, steps=info["steps"])
		self.saved = cfg
		return True

	# -- one cut in the boot that moves the old file

	def mig_image(self, source):
		"""The image of a node that last ran f2 (source "legacy": only the old file) or 1.18.3-f1 to 1.19.0-f1
		("prev": filter_cfg, beside ZephCore's table or nothing at the old name). Neither wrote an extension
		block."""
		data = self.saved = devlib.cfgcodec.split(self.saved)[0]
		for p in (pl.CFG, pl.TMP, pl.PREV, pl.OLD):
			self.img.rm(p)
		if source == "legacy":
			self.img.put(pl.OLD, data)
		else:
			self.img.put(pl.PREV, data)
			if self.rng.random() < 0.5:
				self.img.put(pl.OLD, pl.UP_EMPTY)
		return data

	def cut_boot(self, delay):
		p = subprocess.Popen([self.a.exe, "--flash=%s" % self.t.flash], cwd=str(self.dir), stdout=subprocess.DEVNULL,
				     stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, start_new_session=True)
		t0 = time.monotonic()
		while time.monotonic() - t0 < delay:
			left = delay - (time.monotonic() - t0)
			time.sleep(left if left > 0.002 else 0)
		os.killpg(p.pid, signal.SIGKILL)
		p.wait()

	def calibrate_move(self, source):
		"""When jfilter appears after power-on, by bisection on the wall clock (as upgrade.py does)."""
		mig = self.dir / "mig.bin"
		lo, hi = 0.0, 0.5
		for _ in range(14):
			self.img.copy_from(mig)
			mid = (lo + hi) / 2
			self.cut_boot(mid)
			if self.img.get(pl.CFG) is None:
				lo = mid
			else:
				hi = mid
		self.move_window[source] = (lo, hi)
		return lo, hi

	def cycle_migrate(self):
		rng = self.rng
		self.newlog()
		if self.cycle % 3 == 0:
			self.vary()
		source = rng.choice(["legacy", "prev"])
		data = self.mig_image(source)
		old0 = self.img.get(pl.OLD)
		mig = self.dir / "mig.bin"
		self.img.copy_to(mig)
		shutil.copyfile(mig, self.dir / "pre.bin")
		if source not in self.move_window or self.cycle % 50 == 0:
			self.calibrate_move(source)
			self.img.copy_from(mig)
		lo, hi = self.move_window[source]
		r = rng.random()
		if r < 0.5:
			delay = rng.uniform(max(0, lo - 0.003), hi + 0.003)
		elif r < 0.8:
			delay = rng.uniform(max(0, lo - 0.02), hi + 0.02)
		else:
			delay = rng.uniform(0, hi + 0.1)
		self.cut_boot(delay)
		self.img.copy_to(self.dir / "post.bin")
		info = {"delay": delay, "window": self.move_window[source], "source": source}
		try:
			old, prev = self.img.get(pl.OLD), self.img.get(pl.PREV)
			cfg, tmp = self.img.get(pl.CFG), self.img.get(pl.TMP)
		except devlib.CheckError as e:
			self.violation("volume does not mount after the cut: %s" % e, info)
			return False
		if cfg not in (None, data):
			self.violation("jfilter is %s, the moved file %s" % (pl.hexs(cfg), pl.hexs(data)), info)
			return False
		# the old file is never touched; filter_cfg is deleted only once jfilter is in place
		prev_ok = prev is None if source == "legacy" else prev == data or (prev is None and cfg is not None)
		if old != old0 or not prev_ok:
			self.violation("jfilter %s, old file %s, filter_cfg %s; the moved file %s, old file before %s" % (
				pl.hexs(cfg), pl.hexs(old), pl.hexs(prev), pl.hexs(data), pl.hexs(old0)), info)
			return False
		outcome = "not-moved" if cfg is None else "moved+deleted" if source == "prev" and prev is None else "moved"
		self.model.load(data)
		con = self.t.boot()
		fail = check_boot(con, self.t, self.model, full=(self.cycle % 2 == 0))
		moved_log = self.t.logged("Moved filter config")
		self.t.kill()
		if fail:
			self.violation("next boot: " + fail, info)
			return False
		if moved_log != (outcome == "not-moved"):
			self.violation("next boot %s the move after a cut that left it %s" % ("redid" if moved_log else "skipped",
											   outcome), info)
			return False
		if self.img.get(pl.CFG) != data or self.img.get(pl.OLD) != old0 or self.img.get(pl.PREV) is not None:
			self.violation("after the next boot: jfilter %s, old %s, filter_cfg %s; want %s, %s, absent" % (
				pl.hexs(self.img.get(pl.CFG)), pl.hexs(self.img.get(pl.OLD)), pl.hexs(self.img.get(pl.PREV)),
				pl.hexs(data), pl.hexs(old0)), info)
			return False
		self.rec.add({"w": self.wid, "c": self.cycle, "kind": "migrate", "source": source, "outcome": outcome,
			      "delay": delay, "tmp": tmp is not None, "lo": lo, "hi": hi, "n": len(data)})
		return True

	def vary(self):
		"""An uncut edit burst and its save, so the next cuts work on other bytes."""
		self.model.load(self.saved)
		con = self.t.boot()
		mark = self.t.out_mark()
		edited = False
		for _ in range(self.rng.randint(1, 8)):
			c = self.gen.next_cmd()
			want = self.model.cmd(c)
			send(con, c, want)
			edited |= pl.is_edit_reply(want)
		if edited:
			self.t.wait_out("Saved filter", mark, 8)
		self.t.kill()
		want = self.model.saved()
		got = self.img.get(pl.CFG)
		if got != want:
			raise HarnessError("uncut save wrote %s, model %s" % (pl.hexs(got), pl.hexs(want)))
		self.saved = got

	# -- one cut after `erase`

	def cycle_erase(self):
		rng = self.rng
		self.newlog()
		self.img.copy_to(self.dir / "pre.bin")
		self.model.load(self.saved)
		con = self.t.boot()
		fail = check_boot(con, self.t, self.model, full=False)
		if fail:
			self.violation("after the previous cut: " + fail, {})
			return False
		pend = None
		if rng.random() < 0.5:
			for _ in range(rng.randint(1, 4)):
				c = self.gen.next_cmd()
				send(con, c, self.model.cmd(c))
			pend = self.model.saved()
		r = rng.random()
		delay = rng.uniform(0, 0.05) if r < 0.3 else rng.uniform(0, 2.4) if r < 0.9 else None
		t0 = time.monotonic()
		killer = self.t.kill_at(t0 + delay) if delay is not None else None
		reply = None
		try:
			reply = con.cmd("erase", timeout=8).s
		except (devlib.LinkClosed, devlib.CheckError, OSError):
			pass
		if killer:
			killer.join()
		else:
			self.t.wait_dead(8)
		self.t.kill()
		self.img.copy_to(self.dir / "post.bin")
		info = {"delay": delay, "pending": pend is not None, "reply": reply}
		cfg = "unmountable"
		if self.img.mountable():
			cfg = self.img.get(pl.CFG)
		if cfg == self.saved:
			outcome = "old"
		elif cfg is None or cfg == "unmountable":
			outcome = "erased"
		else:
			self.violation("after erase: jfilter %s; old %s, unsaved edits %s" % (
				pl.hexs(cfg) if cfg != "unmountable" else cfg, pl.hexs(self.saved), pl.hexs(pend)), info)
			return False
		self.model.load(self.saved if outcome == "old" else None)
		con = self.t.boot()
		fail = check_boot(con, self.t, self.model, full=True)
		self.t.kill()
		if fail:
			self.violation("next boot after erase (%s): %s" % (outcome, fail), info)
			return False
		self.rec.add({"w": self.wid, "c": self.cycle, "kind": "erase", "outcome": outcome, "delay": delay,
			      "pending": pend is not None, "mountable": cfg != "unmountable",
			      "replied": reply is not None})
		if outcome == "erased":
			self.setup(fresh=False)
		return True

	# -- loop

	def run(self, cuts):
		self.setup(fresh=True)
		ok = 0
		errors = 0
		while self.cycle < cuts:
			self.cycle += 1
			try:
				kind = self.a.kind
				if kind in ("save", "others"):
					good = self.cycle_save(kind == "others")
				elif kind == "reboot":
					good = self.cycle_reboot()
				elif kind == "migrate":
					good = self.cycle_migrate()
				else:
					good = self.cycle_erase()
			except (HarnessError, devlib.CheckError, devlib.LinkClosed) as e:
				errors += 1
				self.t.kill()
				print("HARNESS w%02d c%d: %s: %s" % (self.wid, self.cycle, type(e).__name__, e), flush=True)
				self.rec.add({"w": self.wid, "c": self.cycle, "kind": self.a.kind, "outcome": "harness",
					      "error": "%s: %s" % (type(e).__name__, e)})
				if errors > 20:
					raise
				good = False
			ok += good
			if not good:
				self.setup(fresh=True)
		if self.a.kind in ("save", "others", "reboot"):
			# the last cut's image, booted as every other one was at the start of the next cycle
			self.cycle += 1
			self.newlog()
			self.img.copy_to(self.dir / "pre.bin")
			self.model.load(self.saved)
			fail = check_boot(self.t.boot(), self.t, self.model, full=True)
			if fail:
				self.violation("after the last cut: " + fail, {})
		self.t.kill()
		self.model.close()
		self.rec.close()


def torture_worker(a):
	w = Worker(a, a.wid)
	w.run(a.cuts)
	return 0


def summarize_torture(a, recs, elapsed):
	by = {}
	for r in recs:
		by[r["outcome"]] = by.get(r["outcome"], 0) + 1
	cuts = [r for r in recs if r["outcome"] not in ("harness",)]
	viol = [r for r in recs if r["outcome"] == "VIOLATION"]
	out = {"kind": a.kind, "exe": a.exe, "seed": a.seed, "workers": a.workers, "cuts": len(cuts),
	       "outcomes": by, "violations": viol, "elapsed_s": round(elapsed)}
	if a.kind in ("save", "others"):
		for plan in ("window", "random"):
			sub = [r for r in cuts if r.get("plan") == plan and r["outcome"] != "VIOLATION"]
			d = {}
			for r in sub:
				d[r["outcome"]] = d.get(r["outcome"], 0) + 1
			out["plan_" + plan] = d
		out["midburst"] = sum(1 for r in cuts if r.get("mid"))
		out["tmp_left"] = sum(1 for r in cuts if r.get("tmp"))
		# outcome against the delay after the last edit, in 50 ms bins over the save window
		bins = {}
		for r in cuts:
			if r.get("delay") is None or r["outcome"] == "VIOLATION":
				continue
			b = "%.2f" % (int(r["delay"] * 20) / 20.0)
			bins.setdefault(b, {}).setdefault(r["outcome"], 0)
			bins[b][r["outcome"]] += 1
		out["by_delay"] = dict(sorted(bins.items()))
		out["sizes"] = sorted({r.get("n_new") for r in cuts if r.get("n_new")})[-3:]
	if a.kind in ("migrate", "reboot"):
		out["tmp_left"] = sum(1 for r in cuts if r.get("tmp"))
	if a.kind == "reboot":
		out["not_cut"] = sum(1 for r in cuts if r.get("cut") is False)
	if a.kind == "erase":
		out["unmountable"] = sum(1 for r in cuts if r.get("mountable") is False)
		out["with_pending_edits"] = sum(1 for r in cuts if r.get("pending"))
	return out


def torture(a):
	work = pathlib.Path(a.workdir)
	shutil.rmtree(work, ignore_errors=True)
	work.mkdir(parents=True)
	per = [a.cuts // a.workers + (1 if i < a.cuts % a.workers else 0) for i in range(a.workers)]
	procs = []
	t0 = time.monotonic()
	for i, n in enumerate(per):
		if n == 0:
			continue
		argv = [sys.executable, str(pathlib.Path(__file__).resolve()), "torture-worker", "--wid", str(i),
			"--cuts", str(n), "--kind", a.kind, "--seed", str(a.seed), "--exe", a.exe, "--fn", a.fn,
			"--lfsimg", a.lfsimg, "--workdir", a.workdir, "--full-every", str(a.full_every)]
		f = open(work / ("w%02d.out" % i), "w")
		procs.append((subprocess.Popen(argv, stdout=f, stderr=subprocess.STDOUT), f))
	last = 0
	while any(p.poll() is None for p, _ in procs):
		time.sleep(5)
		n = sum(len((work / ("w%02d" % i) / "cuts.jsonl").read_text().splitlines())
			for i in range(a.workers) if (work / ("w%02d" % i) / "cuts.jsonl").exists())
		if time.monotonic() - last > 60:
			last = time.monotonic()
			print("  %s: %d/%d cuts, %.0f s" % (a.kind, n, a.cuts, time.monotonic() - t0), flush=True)
	rcs = [p.returncode for p, _ in procs]
	for _, f in procs:
		f.close()
	recs = []
	for i in range(a.workers):
		p = work / ("w%02d" % i) / "cuts.jsonl"
		if p.exists():
			recs += [json.loads(l) for l in p.read_text().splitlines() if l.strip()]
	out = summarize_torture(a, recs, time.monotonic() - t0)
	out["worker_exit"] = rcs
	for i, rc in enumerate(rcs):
		if rc:
			print("worker %d exited %d; see %s" % (i, rc, work / ("w%02d.out" % i)))
	print(json.dumps({k: v for k, v in out.items() if k != "violations"}, indent=1))
	n_viol = len(out["violations"])
	print("%s: %s %d cuts, %d violations" % ("FAIL" if n_viol or any(rcs) else "PASS", a.kind, out["cuts"], n_viol))
	if a.json:
		pathlib.Path(a.json).write_text(json.dumps(out, indent=1))
	return 1 if n_viol or any(rcs) else 0


# ---------------------------------------------------------------- precise

def classify_blocks(ops):
	"""What a recorded save did to littlefs metadata: compaction (an erase from lfs_dir_compact) and
	relocation (a commit to the root pair, blocks 0 and 1, which only a relocated child dir causes)."""
	compact = any(o["kind"] == "erase" and "lfs_dir_compact" in o["at"] for o in ops)
	root = any(o["kind"] == "write" and pl.LFS_OFFSET <= o["off"] < pl.LFS_OFFSET + 2 * pl.BLOCK for o in ops)
	return {"compact": compact, "reloc": root}


def phase(op):
	at = op["at"]
	for name, label in (("flatten", "flatten"), ("littlefs_open", "open temp"), ("littlefs_write", "write temp"),
			    ("littlefs_sync", "sync temp"), ("littlefs_rename", "rename"), ("littlefs_unlink", "unlink"),
			    ("littlefs_close", "close"), ("littlefs_mkdir", "mkdir"), ("flash_area_flatten", "flatten"),
			    ("littlefs_mount", "mount/format"), ("lfs_format", "format")):
		if name in at:
			return label
	return at[3] if len(at) > 3 else "?"


class Precise:
	def __init__(self, a, target):
		self.a = a
		self.target = target
		self.dir = pathlib.Path(a.workdir) / ("precise-" + target)
		shutil.rmtree(self.dir, ignore_errors=True)
		self.dir.mkdir(parents=True)
		self.rng = random.Random(a.seed)
		self.local = threading.local()
		self.results = []
		self.lock = threading.Lock()
		self.arm = {"upgrade": "", "erase": "RepeaterDataStore::formatFileSystem",
			    "reboot": "RepeaterMesh::flushPendingWrites"}.get(target, "filterFileSave")
		self.acl = None            # reboot: the contacts' file before and after
		self.source = pl.OLD if target == "migrate" else pl.CFG       # where the settings are before the ops
		self.others = {}           # files that must stay as they are

	def model(self):
		if not hasattr(self.local, "m"):
			self.local.m = pl.Model(self.a.fn)
		return self.local.m

	# -- base image and trigger

	def prepare(self):
		self.base = self.dir / "base.bin"
		self.base_cut = None
		if self.a.base_cut:
			# the image a cut inside an earlier record left: its pre.bin with the ops before the cut
			rdir = pathlib.Path(self.a.base_cut)
			ops = [json.loads(l) for l in (rdir / "ops.jsonl").read_text().splitlines()]
			root = [o["op"] for o in ops if o["kind"] == "write" and
				pl.LFS_OFFSET <= o["off"] < pl.LFS_OFFSET + 2 * pl.BLOCK]
			k = {"orphan": (root[0] + 1) if root else None, "before-rename": len(ops) - 1}.get(self.a.cut_at)
			if k is None:
				k = int(self.a.cut_at)
			img = bytearray((rdir / "pre.bin").read_bytes())
			pl.apply_ops(img, ops[:k])
			self.base.write_bytes(bytes(img))
			self.base_cut = k
		elif self.a.base:
			shutil.copyfile(self.a.base, self.base)
		if self.a.base or self.a.base_cut:
			img = pl.Image(self.a.lfsimg, self.base)
			if self.target == "upgrade":
				self.source = next((p for p in (pl.CFG, pl.PREV, pl.OLD) if img.get(p) is not None), pl.CFG)
				self.others = {p: img.get(p) for p in img.ls() if p not in (pl.CFG, pl.PREV) and not p.endswith("/")}
			self.s_old = img.get(self.source)
			if self.s_old is None:
				raise HarnessError("the base image has no %s" % self.source)
		elif self.target == "upgrade":
			raise HarnessError("--target upgrade needs --base")
		else:
			w = Worker(argparse.Namespace(**dict(vars(self.a), kind="save", workdir=str(self.dir / "setup"))), 0)
			w.setup(fresh=True)
			w.img.copy_to(self.base)
			self.s_old = w.saved
			w.model.close()
		self.trigger_line = None
		if self.target == "migrate":
			img = pl.Image(self.a.lfsimg, self.base)
			self.s_old = devlib.cfgcodec.split(self.s_old)[0]      # f2 wrote no extension block
			img.put(pl.OLD, self.s_old)
			img.rm(pl.CFG)
		elif self.target == "erase":
			self.trigger_line = "erase"
		elif self.target != "upgrade":
			self.new_trigger()

	def new_trigger(self):
		m = self.model()
		m.load(self.s_old)
		hours = m.status()["hours"]
		self.trigger_line = "filter ratelimit advert %d" % (hours % 720 + 1)
		m.cmd(self.trigger_line)
		self.s_new = m.saved()

	def trigger(self, con):
		"""Type what starts the armed call."""
		lines = [self.trigger_line]
		if self.target == "reboot":
			lines = ["setperm %s 3" % ("5a" * 32), self.trigger_line, "reboot"]
		for line in lines:
			con.cmd(line, timeout=10)

	def allowed(self):
		if self.source != pl.CFG:
			return {"old": None, "new": self.s_old}
		if self.target in ("erase", "upgrade"):
			return {"old": self.s_old}
		return {"old": self.s_old, "new": self.s_new}

	def gdb_run(self, src, kill_at, jobdir, fail_at=-1, fail_all=False):
		"""Boot `src` under gdbcut.py, trigger the armed call, wait until the cut or the end of the call. With
		fail_at, the boot goes on to its deferred save, and check_boot() is applied to it.
		Returns (ops, pre image path, flash path, cut, ended, what the boot with the failure got wrong)."""
		jobdir = pathlib.Path(jobdir)
		shutil.rmtree(jobdir, ignore_errors=True)
		jobdir.mkdir(parents=True)
		flash = jobdir / "flash.bin"
		shutil.copyfile(src, flash)
		log = devlib.RunLog(str(jobdir / "run.log"))
		t = pl.Target(self.a.exe, jobdir, log, self.a.lfsimg, inject=True)
		opslog = jobdir / "ops.jsonl"
		env = {"PCUT_ARM": self.arm, "PCUT_KILL_AT": str(kill_at), "PCUT_FLASH": str(flash),
		       "PCUT_PRE": str(jobdir / "pre.bin"), "PCUT_LOG": str(opslog), "PCUT_FAIL_AT": str(fail_at),
		       "PCUT_FAIL_ALL": str(int(fail_all)), "PCUT_UNTIL": "RepeaterMesh::loop" if self.target == "upgrade" else ""}
		fail = None
		prefix = ["gdb", "-q", "-batch", "-x", str(GDBCUT)]
		try:
			if self.trigger_line:
				con = t.boot(prefix=prefix, env=env)
				try:
					self.trigger(con)
				except (devlib.LinkClosed, devlib.CheckError, OSError):
					pass
			else:
				con = t.boot(prefix=prefix, env=env, wait_uart=fail_at >= 0)
			end = time.monotonic() + 40
			while time.monotonic() < end:
				txt = opslog.read_text() if opslog.exists() else ""
				if '"cut"' in txt or '"exit"' in txt:
					break
				if '"end"' in txt:
					time.sleep(0.2)
					break
				time.sleep(0.05)
			if fail_at >= 0 and self.target == "reboot":
				if not t.wait_dead(10):
					fail = "no restart"
			elif fail_at >= 0:
				m = self.model()
				m.load(self.s_old)
				if self.trigger_line:
					m.cmd(self.trigger_line)
				got, want = devlib.filter_snapshot(con), pl.snapshot(m.cmd)
				fail = "; ".join("%s: got %r, want %r" % (k, got[k], want[k]) for k in want if got[k] != want[k])
				time.sleep(devlib.SAVE_DELAY_S + 0.5)
		finally:
			t.kill()
			log.close()
		recs = [json.loads(l) for l in opslog.read_text().splitlines()] if opslog.exists() else []
		ops = [r for r in recs if "op" in r]
		cut = next((r["cut"] for r in recs if "cut" in r), None)
		ended = any("end" in r for r in recs)
		return ops, jobdir / "pre.bin", flash, cut, ended, fail

	def record(self):
		"""The reference run: every op of the armed call, and the image it started from. For compact and reloc,
		saves are repeated (each starting where the last left off) until one does what the target needs."""
		for i in range(400):
			ops, pre, flash, _, ended, _ = self.gdb_run(self.base, -1, self.dir / ("rec%03d" % i))
			if not ended:
				raise HarnessError("reference run did not finish the armed call")
			kinds = classify_blocks(ops)
			if self.target not in ("compact", "reloc") or kinds[self.target]:
				break
			# the save completed: carry on from its image and state
			self.base = self.dir / "base.bin"
			shutil.copyfile(flash, self.base)
			got = pl.Image(self.a.lfsimg, self.base).get(pl.CFG)
			if got != self.s_new:
				raise HarnessError("uncut save wrote %s, model %s" % (pl.hexs(got), pl.hexs(self.s_new)))
			self.s_old = self.s_new
			self.new_trigger()
		else:
			raise HarnessError("no save did %s within 400 saves" % self.target)
		self.ops = ops
		self.pre = self.dir / "pre.bin"
		shutil.copyfile(pre, self.pre)
		post = bytearray(self.pre.read_bytes())
		pl.apply_ops(post, ops)
		self.post_matches = bytes(post) == flash.read_bytes()
		if self.target == "reboot":
			self.acl = [pl.Image(self.a.lfsimg, p).get(pl.ACL) for p in (self.pre, flash)]
			if self.acl[0] == self.acl[1]:
				raise HarnessError("`reboot` wrote no contacts")
		self.kinds = kinds
		self.searched = i + 1
		(self.dir / "ops.jsonl").write_text("".join(json.dumps(o) + "\n" for o in ops))
		return ops

	# -- verification of one image

	def verify(self, image, name, follow=True):
		"""Boot a cut image: jfilter is an allowed state, the boot shows it, and the next save and boot work."""
		m = self.model()
		jobdir = self.dir / "jobs" / name
		shutil.rmtree(jobdir, ignore_errors=True)
		jobdir.mkdir(parents=True)
		shutil.copyfile(image, jobdir / "flash.bin")
		log = devlib.RunLog(str(jobdir / "run.log"))
		t = pl.Target(self.a.exe, jobdir, log, self.a.lfsimg, inject=True)
		img = pl.Image(self.a.lfsimg, t.flash)
		res = {"name": name}
		allowed = self.allowed()
		try:
			cfg = img.get(pl.CFG) if img.mountable() else "unmountable"
			res["tmp"] = img.mountable() and img.get(pl.TMP) is not None
			if self.target == "erase" and (cfg is None or cfg == "unmountable"):
				outcome, state = "erased", None
			else:
				outcome = next((k for k, v in allowed.items() if v == cfg), None)
				if outcome is None:
					return dict(res, outcome="VIOLATION", what="jfilter is %s" % (
						cfg if cfg == "unmountable" else pl.hexs(cfg)))
				state = self.s_old if self.target in ("migrate", "erase", "upgrade") else cfg
			if self.source != pl.CFG and img.get(self.source) != self.s_old:
				# filter_cfg is deleted, once jfilter is in place; the older file never
				if self.source == pl.OLD or cfg is None or img.get(self.source) is not None:
					return dict(res, outcome="VIOLATION", what="%s changed" % self.source)
			changed = [p for p, d in self.others.items() if img.get(p) != d]
			if changed:
				return dict(res, outcome="VIOLATION", what="changed: %s" % " ".join(changed))
			if self.acl and img.get(pl.ACL) not in self.acl:
				return dict(res, outcome="VIOLATION", what="the contacts' file is neither the old nor the new one")
			res["outcome"] = outcome
			m.load(state)
			con = t.boot()
			fail = check_boot(con, t, m, full=True)
			if fail:
				return dict(res, outcome="VIOLATION", what="boot: " + fail)
			if not follow:
				return res
			# the next edit is saved and survives a boot: the cut left a volume that still works
			first_boot = state is None or cfg is None
			mark = t.out_mark()
			line = "filter ratelimit advert %d" % (m.status()["hours"] % 720 + 3)
			send(con, line, m.cmd(line))
			if not t.wait_out("Saved filter", mark, 8):
				return dict(res, outcome="VIOLATION", what="no save after the cut (first boot %s)" % first_boot)
			t.kill()
			want = m.saved()
			got = img.get(pl.CFG)
			if got != want:
				return dict(res, outcome="VIOLATION", what="next save wrote %s, want %s" % (pl.hexs(got), pl.hexs(want)))
			m.load(want)
			con = t.boot()
			fail = check_boot(con, t, m, full=False)
			if fail:
				return dict(res, outcome="VIOLATION", what="boot after the next save: " + fail)
			return res
		except (HarnessError, devlib.CheckError, devlib.LinkClosed) as e:
			return dict(res, outcome="harness", what="%s: %s" % (type(e).__name__, e))
		finally:
			t.kill()
			log.close()
			if res.get("outcome") not in ("VIOLATION", "harness"):
				shutil.rmtree(jobdir, ignore_errors=True)

	# -- jobs

	def live_job(self, k):
		jobdir = self.dir / "live" / ("k%03d" % k)
		ops, _pre, flash, cut, ended, _ = self.gdb_run(self.base, k, jobdir)
		res = {"name": "live-k%03d" % k, "k": k, "cut": cut, "phase": phase(self.ops[k]) if k < len(self.ops) else "after"}
		if cut != k:
			return dict(res, outcome="harness", what="no cut at op %d (cut %r, ended %r)" % (k, cut, ended))
		same = [o["off"] for o in ops] == [o["off"] for o in self.ops[:k]]
		expect = bytearray(self.pre.read_bytes())
		pl.apply_ops(expect, self.ops[:k])
		res["replay_exact"] = same and bytes(expect) == flash.read_bytes()
		v = self.verify(flash, "live-k%03d" % k)
		res.update({x: v[x] for x in v if x != "name"})
		if self.target == "reboot" and k == len(self.ops) and res["outcome"] == "old":
			return dict(res, outcome="VIOLATION", what="not saved by the end of what `reboot` writes")
		if res["outcome"] not in ("VIOLATION", "harness"):
			shutil.rmtree(jobdir, ignore_errors=True)
		return res

	def replayed_job(self, k):
		"""A cut before op k, its image built from the record (which the live cuts show to be exact)."""
		path = self.dir / "img" / ("cut%03d.bin" % k)
		path.parent.mkdir(parents=True, exist_ok=True)
		img = bytearray(self.pre.read_bytes())
		pl.apply_ops(img, self.ops[:k])
		path.write_bytes(bytes(img))
		v = self.verify(path, "cut-k%03d" % k, follow=k % 8 == 0 or k > len(self.ops) - 16)
		if v.get("outcome") not in ("VIOLATION", "harness"):
			path.unlink()
		return dict(v, k=k, phase=phase(self.ops[k]) if k < len(self.ops) else "after")

	def fault_job(self, k, all_later):
		"""The boot or save goes on after op k returned -EIO; then the power is cut."""
		name = "fault-k%03d-%s" % (k, "on" if all_later else "once")
		jobdir = self.dir / "live" / name
		_ops, _pre, flash, _cut, ended, fail = self.gdb_run(self.base, -1, jobdir, k, all_later)
		res = {"name": name, "k": k, "phase": phase(self.ops[k])}
		if '"failed"' not in (jobdir / "ops.jsonl").read_text() or not ended:
			return dict(res, outcome="harness", what="op %d did not fail (ended %r)" % (k, ended))
		if fail:
			return dict(res, outcome="VIOLATION", what="the boot with the failure: " + fail)
		v = self.verify(flash, name)
		res.update({x: v[x] for x in v if x != "name"})
		if self.target == "upgrade" and not all_later and res["outcome"] != "new" and self.source != pl.CFG:
			return dict(res, outcome="VIOLATION", what="not moved by the end of the boot (%s)" % res["outcome"])
		if res["outcome"] not in ("VIOLATION", "harness"):
			shutil.rmtree(jobdir, ignore_errors=True)
		return res

	def offline_jobs(self):
		"""Torn ops: (name, k, how). how: ("prefix", nbytes), ("bits", unit start, seed), ("erase", "half"|"bits"),
		("units", n) for a multi-unit erase cut after n units."""
		jobs = []
		for k, op in enumerate(self.ops):
			n = op["len"]
			meta = any(f in op["at"] for f in ("lfs_dir_commitcrc", "lfs_dir_compact", "lfs_dir_commit"))
			if op["kind"] == "write":
				if meta:
					cuts = sorted(set([1, n - 1] + list(range(16, n, 16))))
					tears = [(p, self.rng.randrange(1 << 30)) for p in range(0, n, 16) for _ in range(2)]
				else:
					cuts = [self.rng.choice(range(16, n, 16))] if n > 16 else [max(1, n // 2)]
					tears = [(self.rng.choice(range(0, n, 16)), self.rng.randrange(1 << 30))]
				jobs += [("k%03d-prefix%d" % (k, p), k, ("prefix", p)) for p in cuts if 0 < p < n]
				jobs += [("k%03d-bits%d-%d" % (k, p, s), k, ("bits", p, s)) for p, s in tears]
			else:
				units = n // pl.BLOCK
				if units > 1:
					step = 1 if units <= 160 else units // 128
					jobs += [("k%03d-units%d" % (k, u), k, ("units", u)) for u in range(1, units, step)]
				else:
					jobs += [("k%03d-erase-half" % k, k, ("erase", "half")),
						 ("k%03d-erase-bits" % k, k, ("erase", "bits"))]
		return jobs

	def build(self, k, how):
		img = bytearray(self.pre.read_bytes())
		pl.apply_ops(img, self.ops[:k])
		op = self.ops[k]
		off, n = op["off"], op["len"]
		if how[0] == "prefix":
			pl.apply_ops(img, [dict(op, len=how[1], data=op["data"][:2 * how[1]])])
		elif how[0] == "bits":
			p, seed = how[1], how[2]
			r = random.Random(seed)
			pl.apply_ops(img, [dict(op, len=p, data=op["data"][:2 * p])])
			src = bytes.fromhex(op["data"])
			for i in range(p, min(p + 16, n)):
				img[off + i] &= src[i] | r.getrandbits(8)
		elif how[0] == "units":
			img[off:off + how[1] * pl.BLOCK] = b"\xff" * (how[1] * pl.BLOCK)
		elif how[1] == "half":
			img[off:off + n // 2] = b"\xff" * (n // 2)
		else:
			r = random.Random(k)
			for i in range(off, off + n):
				img[i] |= r.getrandbits(8)
		return bytes(img)

	def offline_job(self, name, k, how):
		path = self.dir / "img" / (name + ".bin")
		path.parent.mkdir(parents=True, exist_ok=True)
		path.write_bytes(self.build(k, how))
		v = self.verify(path, "off-" + name)
		if v.get("outcome") not in ("VIOLATION", "harness"):
			path.unlink()
		return dict(v, k=k, how=list(how), phase=phase(self.ops[k]))

	def run(self):
		t0 = time.monotonic()
		self.prepare()
		self.record()
		n = len(self.ops)
		print("  precise %s: %d ops recorded (%s), replay of the record %s, searched %d save(s)" % (
			self.target, n, ", ".join("%s %d" % (kd, sum(1 for o in self.ops if o["kind"] == kd))
						  for kd in ("write", "erase")),
			"matches" if self.post_matches else "DIFFERS", self.searched), flush=True)
		jobs = [("cut" if self.a.replayed else "live", k) for k in range(n + 1)]
		if not self.a.live_only and not self.a.replayed:
			jobs += [("off",) + j for j in self.offline_jobs()]
		if self.a.faults:
			jobs += [("fault", k, later) for k in range(n) for later in (False, True)]
		with concurrent.futures.ThreadPoolExecutor(self.a.workers) as ex:
			futs = []
			for j in jobs:
				if j[0] == "live":
					futs.append(ex.submit(self.live_job, j[1]))
				elif j[0] == "cut":
					futs.append(ex.submit(self.replayed_job, j[1]))
				elif j[0] == "fault":
					futs.append(ex.submit(self.fault_job, j[1], j[2]))
				else:
					futs.append(ex.submit(self.offline_job, j[1], j[2], j[3]))
			done = 0
			for f in concurrent.futures.as_completed(futs):
				r = f.result()
				done += 1
				with self.lock:
					self.results.append(r)
				if r["outcome"] in ("VIOLATION", "harness"):
					print("  %s %s: %s" % (r["outcome"], r["name"], r.get("what")), flush=True)
				if done % 100 == 0:
					print("  precise %s: %d/%d" % (self.target, done, len(jobs)), flush=True)
		out = {"target": self.target, "exe": self.a.exe, "ops": n, "searched_saves": self.searched,
		       "base_cut": self.base_cut,
		       "repairs": sorted({f for o in self.ops for f in o["at"] if f in ("lfs_fs_deorphan", "lfs_fs_demove",
											 "littlefs_unlink")}),
		       "record_replays_exactly": self.post_matches,
		       "metadata": self.kinds if self.target != "erase" else "n/a",
		       "ops_by_phase": {}, "elapsed_s": round(time.monotonic() - t0)}
		for o in self.ops:
			p = phase(o)
			out["ops_by_phase"][p] = out["ops_by_phase"].get(p, 0) + 1
		for group in ("live", "cut", "off", "fault"):
			sub = [r for r in self.results if r["name"].startswith(group)]
			d = {}
			for r in sub:
				d[r["outcome"]] = d.get(r["outcome"], 0) + 1
			out[group] = d
		out["live_replay_exact"] = sum(1 for r in self.results if r.get("replay_exact"))
		out["live_by_phase"] = {}
		for r in sorted((r for r in self.results if r["name"].startswith("live")), key=lambda r: r["k"]):
			out["live_by_phase"].setdefault(r["phase"], {}).setdefault(r["outcome"], 0)
			out["live_by_phase"][r["phase"]][r["outcome"]] += 1
		out["results"] = sorted(self.results, key=lambda r: r["name"])
		out["violations"] = [r for r in self.results if r["outcome"] == "VIOLATION"]
		out["harness"] = [r for r in self.results if r["outcome"] == "harness"]
		return out


def precise(a):
	pathlib.Path(a.workdir).mkdir(parents=True, exist_ok=True)
	outs = []
	for target in a.target:
		p = Precise(a, target)
		out = p.run()
		outs.append(out)
		print(json.dumps({k: v for k, v in out.items() if k not in ("violations", "harness", "results")}, indent=1))
		n = {g: sum(out[g].values()) for g in ("live", "cut", "off", "fault")}
		print("%s: precise %s, %d cut points (%d live, %d replayed, %d torn), %d write errors, %d violations, "
		      "%d harness errors" % ("FAIL" if out["violations"] or out["harness"] else "PASS", target,
					     n["live"] + n["cut"] + n["off"], n["live"], n["cut"], n["off"], n["fault"],
					     len(out["violations"]), len(out["harness"])), flush=True)
	if a.json:
		pathlib.Path(a.json).write_text(json.dumps(outs, indent=1, default=str))
	bad = any(o["violations"] or o["harness"] for o in outs)
	print("%s: precise %s: %d cut points, %d write errors, %d violations, %d harness errors" % (
		"FAIL" if bad else "PASS", " ".join(a.target),
		sum(sum(o[g].values()) for o in outs for g in ("live", "cut", "off")), sum(sum(o["fault"].values()) for o in outs),
		sum(len(o["violations"]) for o in outs), sum(len(o["harness"]) for o in outs)))
	return 1 if bad else 0


# ---------------------------------------------------------------- replay

def replay(a):
	"""Run a kept torture cut again from its pre.bin: the same commands and the same moment, --repeat times."""
	vdir = pathlib.Path(a.dir)
	info = json.loads((vdir / "info.json").read_text())
	src = info if info.get("steps") else info.get("prev", {})
	kind = info.get("kind")
	work = pathlib.Path(a.workdir)
	shutil.rmtree(work, ignore_errors=True)
	work.mkdir(parents=True)
	log = devlib.RunLog(str(work / "replay.log"))
	t = pl.Target(a.exe, work, log, a.lfsimg, inject=True)
	img = pl.Image(a.lfsimg, t.flash)
	model = pl.Model(a.fn)
	counts = {}
	for n in range(a.repeat):
		img.copy_from(vdir / "pre.bin")
		if kind == "migrate":
			src = pl.PREV if info.get("source") == "prev" else pl.OLD
			data = img.get(src)
			w = argparse.Namespace(exe=a.exe)
			Worker.cut_boot(argparse.Namespace(a=w, t=t, dir=work), info["delay"])
			cfg, now = img.get(pl.CFG), img.get(src)
			gone = now is None and src == pl.PREV and cfg is not None      # deleted once jfilter was written
			out = ("VIOLATION" if (now != data and not gone) or cfg not in (None, data) else
			       "not-moved" if cfg is None else "moved")
		else:
			saved = img.get(pl.CFG)
			model.load(saved)
			steps = src["steps"]
			wants = []
			for line in steps:
				wants.append(model.cmd(line) if line.startswith(pl.W + " ") or line == pl.W else None)
			s_new = model.saved()
			con = t.boot()
			t0 = time.monotonic()
			last = max((i for i, w_ in enumerate(wants) if w_ and pl.is_edit_reply(w_)), default=None)
			killer = None
			if src.get("plan") == "random" and src.get("since_t0") is not None:
				killer = t.kill_at(t0 + src["since_t0"])
			try:
				for i, line in enumerate(steps):
					r = con.cmd(line)
					if i == last and src.get("plan") == "window" and src.get("delay") is not None:
						killer = t.kill_at((r.t_reply or time.monotonic()) + src["delay"])
			except (devlib.LinkClosed, devlib.CheckError, OSError):
				pass
			if killer:
				killer.join()
			t.kill()
			cfg = img.get(pl.CFG)
			out = pl.classify(cfg, saved, s_new) or "VIOLATION"
		counts[out] = counts.get(out, 0) + 1
		print("replay %d: %s" % (n + 1, out), flush=True)
	model.close()
	print(json.dumps(counts))
	return 1 if "VIOLATION" in counts else 0


# ---------------------------------------------------------------- main

def main():
	ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
	sub = ap.add_subparsers(dest="cmd", required=True)

	def common(p):
		p.add_argument("--exe", required=True, help="native_sim repeater with lora_inject (build.sh)")
		p.add_argument("--fn", required=True, help="filter_native built at the same capacity")
		p.add_argument("--lfsimg", required=True)
		p.add_argument("--workdir", required=True)
		p.add_argument("--seed", type=int, default=1)
		p.add_argument("--workers", type=int, default=8)
		p.add_argument("--json")

	t = sub.add_parser("torture")
	common(t)
	t.add_argument("--kind", choices=["save", "others", "reboot", "migrate", "erase"], default="save")
	t.add_argument("--cuts", type=int, default=100)
	t.add_argument("--full-every", type=int, default=10, help="compare every rule and channel every Nth boot")
	w = sub.add_parser("torture-worker")
	common(w)
	w.add_argument("--wid", type=int, required=True)
	w.add_argument("--kind", required=True)
	w.add_argument("--cuts", type=int, required=True)
	w.add_argument("--full-every", type=int, default=10)
	p = sub.add_parser("precise")
	common(p)
	p.add_argument("--target", nargs="+", choices=["save", "compact", "reloc", "reboot", "migrate", "erase", "upgrade"],
		       default=["save"])
	p.add_argument("--live-only", action="store_true", help="skip the torn-op images built offline")
	p.add_argument("--replayed", action="store_true", help="cut points only, their images built from the record")
	p.add_argument("--faults", action="store_true", help="also let each write and erase fail")
	p.add_argument("--base", help="start from this flash image (one a torture run aged, or one an older release left) "
		       "instead of a fresh fill")
	p.add_argument("--base-cut", help="start from the image a cut left inside the record in this precise directory "
		       "(its pre.bin and ops.jsonl): a second cut, during the save that repairs the first")
	p.add_argument("--cut-at", default="orphan", help="with --base-cut: orphan (just after the first commit to the "
		       "root pair, which leaves an orphan), before-rename, or an op index")
	r = sub.add_parser("replay", help="run a kept violation's cut again")
	r.add_argument("dir", help="a directory under <workdir>/violations/")
	r.add_argument("--exe", required=True)
	r.add_argument("--fn", required=True)
	r.add_argument("--lfsimg", required=True)
	r.add_argument("--workdir", required=True)
	r.add_argument("--repeat", type=int, default=20)
	a = ap.parse_args()
	if a.cmd == "replay":
		return replay(a)
	if a.cmd == "torture":
		return torture(a)
	if a.cmd == "torture-worker":
		return torture_worker(a)
	return precise(a)


if __name__ == "__main__":
	sys.exit(main())
