# SPDX-License-Identifier: MIT
"""Shared by powercut.py: the native target (optionally under gdb), the flash image, the filter_native model of
the expected state, the random edit generator, and the check that a cut kept the filter's settings."""

import json
import os
import pathlib
import random
import re
import shutil
import signal
import subprocess
import sys
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
import devlib  # noqa: E402

CFG = devlib.FILTER_FILE          # /repeater/jfilter
TMP = CFG + ".tmp"
PREV = devlib.PREV_FILE           # /repeater/filter_cfg, the file of 1.18.3-f1 to 1.19.0-f1
OLD = devlib.LEGACY_FILE          # /repeater/filter, upstream's FwdFilter table since 1.18.3
UP_EMPTY = bytes([0x46, 3, 0, 0])  # that table with no pairs, as ZephCore 1.19.2 saves it
ACL = "/repeater/acl"
W = devlib.WORD                   # filter
LFS_OFFSET = 0x100000             # linux_common.overlay lfs_partition
LFS_SIZE = 0x80000
BLOCK = 4096


class Violation(Exception):
	"""A cut left the filter's settings in a state the invariant does not allow."""


# ---------------------------------------------------------------- flash image

class Image:
	"""A native_sim flash file, read and changed with lfsimg (the firmware's littlefs) while nothing runs on it."""

	def __init__(self, lfsimg, path):
		self.lfsimg = str(lfsimg)
		self.path = pathlib.Path(path)

	def _run(self, *args, data=None):
		return subprocess.run([self.lfsimg, str(self.path)] + list(args), input=data, stdout=subprocess.PIPE,
				      stderr=subprocess.PIPE)

	def mountable(self):
		return self._run("df").returncode == 0

	def get(self, path):
		"""File bytes, None when absent; raises when the volume does not mount."""
		r = self._run("get", path)
		if r.returncode == 2:
			return None
		if r.returncode != 0:
			raise devlib.CheckError("lfsimg get %s: %s" % (path, r.stderr.decode().strip()))
		return r.stdout

	def ls(self):
		r = self._run("ls")
		if r.returncode != 0:
			raise devlib.CheckError("lfsimg ls: %s" % r.stderr.decode().strip())
		out = {}
		for line in r.stdout.decode().splitlines():
			p, _, size = line.rpartition(" ")
			out[p] = size
		return out

	def put(self, path, data):
		if self._run("put", path, data=data).returncode != 0:
			raise devlib.CheckError("lfsimg put %s failed" % path)

	def rm(self, path):
		if self._run("rm", path).returncode != 0:
			raise devlib.CheckError("lfsimg rm %s failed" % path)

	def copy_to(self, dest):
		shutil.copyfile(self.path, dest)

	def copy_from(self, src):
		shutil.copyfile(src, self.path)


def apply_ops(data, ops):
	"""The flash simulator's effect of writes and erases (flash_simulator.c): a write pulls bits to 0 (the
	stored byte AND the data), an erase sets the unit to 0xFF. Changes the bytearray in place."""
	for op in ops:
		off, n = op["off"], op["len"]
		if op["kind"] == "erase":
			data[off:off + n] = b"\xff" * n
		else:
			src = bytes.fromhex(op["data"])
			for i in range(n):
				data[off + i] &= src[i]
	return data


# ---------------------------------------------------------------- target

class Target(devlib.NativeTarget):
	"""devlib's native target, startable under gdb (prefix) with extra environment, and killable at a moment."""

	def _reader(self, proc):
		out = self.out
		for raw in proc.stdout:
			line = devlib.ANSI.sub("", raw.decode("latin-1")).rstrip("\r\n")
			with self.out_lock:
				out.append((time.monotonic(), line))
			try:
				self.log.write("proc", line)
			except (ValueError, AttributeError):
				pass

	def boot(self, erase_flash=False, prefix=None, env=None, wait_uart=True, quiet=0.04):
		self.stop()
		if erase_flash and self.flash.exists():
			self.flash.unlink()
		args = [self.exe, "--flash=%s" % self.flash] + (["--wait_uart"] if wait_uart else [])
		if self.inject:
			self.rx_path.write_bytes(b"")
			if not self.tx_path.exists():
				self.tx_path.write_bytes(b"")
			args += ["--lora-inject-rx=%s" % self.rx_path, "--lora-inject-tx=%s" % self.tx_path]
		if prefix:
			args = list(prefix) + ["--args"] + args
		self.log.note("boot: %s" % " ".join(args))
		with self.out_lock:
			self.out = []
		mark = self.boot_mark = 0
		e = dict(os.environ)
		e.update(env or {})
		self.proc = subprocess.Popen(args, cwd=str(self.workdir), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
					     stdin=subprocess.DEVNULL, env=e, start_new_session=True)
		self.t_boot = time.monotonic()
		self.boots += 1
		threading.Thread(target=self._reader, args=(self.proc,), daemon=True).start()
		if not wait_uart:
			return None
		pty = None
		end = time.monotonic() + (60 if prefix else 20)
		while pty is None and time.monotonic() < end:
			with self.out_lock:
				for _, line in self.out[mark:]:
					m = re.search(r"connected to pseudotty: (/dev/pts/\d+)", line)
					if m:
						pty = m.group(1)
			if self.proc.poll() is not None:
				raise devlib.CheckError("native process exited at boot (%s)" % self.proc.returncode)
			time.sleep(0.01)
		if pty is None:
			raise devlib.CheckError("no pseudotty line from the native process")
		self.console = devlib.Console(devlib.TtyLink(pty), self.log, reply_timeout=3.0, quiet=quiet)
		end = time.monotonic() + (60 if prefix else 20)
		while True:
			if any("starting event-driven loop" in l for _, l in self.out_since(mark)):
				break
			if devlib.BANNER in self.console.clean:
				break
			if time.monotonic() > end or self.proc.poll() is not None:
				raise devlib.CheckError("native firmware did not reach its event loop")
			self.console.pump(0.05)
		self.console.drain(quiet=0.2)
		return self.console

	def kill(self):
		"""Power cut: SIGKILL to the whole session (gdb and the firmware when under gdb)."""
		if self.proc and self.proc.poll() is None:
			try:
				os.killpg(self.proc.pid, signal.SIGKILL)
			except ProcessLookupError:
				pass
			self.proc.wait()
		if self.console:
			self.console.close()
			self.console = None
		self.proc = None

	def stop(self):
		self.kill()

	def kill_at(self, when):
		"""A thread that cuts power at monotonic time `when`; returns it (join it before reading the image)."""
		proc = self.proc
		th = threading.Thread(daemon=True)
		th.t_kill = None

		def run():
			left = when - time.monotonic()
			if left > 0:
				time.sleep(left)
			if proc.poll() is None:
				th.t_kill = time.monotonic()
				try:
					os.killpg(proc.pid, signal.SIGKILL)
				except ProcessLookupError:
					pass
		th.run = run
		th.start()
		return th

	def wait_dead(self, timeout):
		if not self.proc:
			return True
		try:
			self.proc.wait(timeout)
		except subprocess.TimeoutExpired:
			return False
		if self.console:
			self.console.close()
			self.console = None
		self.proc = None
		return True

	def logged(self, needle, mark=0):
		"""A process log line since mark (the log restarts at each boot)."""
		return any(needle in l for _, l in self.out_since(mark))


# ---------------------------------------------------------------- model

class Model:
	"""ZephCore's filter in filter_native (tests/differential): the expected replies and saved bytes."""

	def __init__(self, exe):
		self.fn = devlib.FilterNative(exe)

	def cmd(self, line):
		"""Reply text of a console line `filter ...`."""
		assert line == W or line.startswith(W + " "), line
		text = line[len(W):].lstrip(" ")
		return self.fn.cli(text.encode("latin-1")).decode("latin-1")

	def load(self, data):
		"""Boot the model on this file (None: no file, a first boot)."""
		r = self.fn.raw("cfg rm" if data is None else "cfg put " + data.hex())
		if not r.startswith("ok"):
			raise devlib.CheckError("filter_native cfg: %s" % r)
		if not self.fn.raw("reboot").startswith("ok"):
			raise devlib.CheckError("filter_native reboot")

	def saved(self):
		"""The bytes the firmware would save now (the model's deferred save, run at once)."""
		self.fn.raw("flush")
		return self.fn.cfg()

	def status(self):
		return devlib.parse_status(self.cmd(W))

	def all_chan_names(self):
		out, start = [], 0
		for _ in range(64):
			items, nxt = devlib.parse_chans(self.cmd(W + (" chan list %d" % start if start else " chan list")))
			out += [n for _, n, _ in items]
			if nxt is None:
				return out
			start = nxt
		return out

	def close(self):
		self.fn.close()


class _Adapter:
	"""A cmd(line) -> text callable as the console object devlib.all_lines() expects."""

	class _R:
		def __init__(self, s):
			self.s = s

	def __init__(self, fn):
		self.fn = fn

	def cmd(self, line):
		return self._R(self.fn(line))


def snapshot(cmd):
	"""devlib.filter_snapshot() through cmd(line) -> reply text."""
	return devlib.filter_snapshot(_Adapter(cmd))


# ---------------------------------------------------------------- edits

TYPES = ["advert", "txt", "data", "req", "response", "msg", "ack", "anonreq", "path", "trace", "multipart",
	 "control", "raw", "any"]
SENDER_PATS = ["SpamBot", "^SpamBot$", "^Bot[0-9]+$", "^Alice$|^Bob$", '"^Test Bot$"', "^bob", "WeatherBot",
	       "^[A-Za-z0-9_]+$", "Bot", "^x$|^y$|^z$"]
TEXT_PATS = ["BEACON", "^BEACON", "^BEACON$", '"^RX in place"', "^ID:\\s*\\d\\d\\d$", "^PING$|^PONG$",
	     "spam|scam", "^-?\\d+\\.?\\d*$", "\\[[^\\]]*\\]", "a" * 40, "^hello world$", "^.{2}$"]
WORDS = ["test", "memes", "defer", "local", "weather", "chat", "auction", "foo", "mychan", "wardriving", "noisy",
	 "relay", "ops", "mesh", "alpha", "bravo", "delta", "echo", "golf", "hotel", "kilo", "lima", "oscar"]


def rbytes(rng, n):
	return bytes(rng.getrandbits(8) for _ in range(n))


def _interval(rng, lo, hi, real=False):
	def v():
		if real:
			return "%g" % (rng.randint(lo * 4, hi * 4) / 4.0)
		return str(rng.randint(lo, hi))
	f = rng.random()
	if f < 0.25:
		return v()
	a, b = sorted([v(), v()], key=float)
	if f < 0.45:
		return "[%s,*]" % a
	if f < 0.6:
		return "[*,%s]" % b
	return "%s%s,%s%s" % (rng.choice("[("), a, b, rng.choice("])"))


class Gen:
	"""Random `filter ...` edit bursts that keep the configuration near capacity, using every kind of rule
	condition, channels with derived and given keys, the advert window, dead pairs, the spam scorer, and on/off."""

	def __init__(self, rng, model):
		self.rng = rng
		self.model = model
		self.serial = 0

	def rule(self, chans, verb="add"):
		r = self.rng
		keys = ["type", "route", "hops", "len", "snr", "rssi", "path", "hsize", "chan", "chanhash", "region", "sender",
			"text", "prob", "throttle", "action"]
		parts = []
		if r.random() < 0.25:           # src= does not go with group conditions or other types
			keys = [k for k in keys if k not in ("type", "chan", "chanhash", "sender", "text")]
			parts.append("src=" + ",".join("%02x" % r.randrange(256) for _ in range(r.randint(1, 4))))
			if r.random() < 0.5:
				parts.append("type=" + ",".join(r.sample(["req", "response", "msg", "path"], r.randint(1, 3))))
		for k in r.sample(keys, r.randint(1, 7)):
			if k == "type":
				parts.append("type=" + ",".join(r.sample(TYPES[:-1], r.randint(1, 3))) if r.random() < 0.95
					     else "type=any")
			elif k == "route":
				parts.append("route=" + r.choice(["flood", "direct"]))
			elif k == "hops":
				parts.append("hops=" + _interval(r, 0, 64))
			elif k == "len":
				parts.append("len=" + _interval(r, 0, 255))
			elif k == "snr":
				parts.append("snr=" + _interval(r, -32, 31, real=True))
			elif k == "rssi":
				parts.append("rssi=" + _interval(r, -130, 0))
			elif k == "path":
				n = r.randint(1, 4)
				w = r.randint(1, 2)
				p = ">".join(rbytes(r, w).hex().upper() for _ in range(n))
				parts.append("path=%s%s%s" % ("^" if r.random() < 0.4 else "", p, "$" if r.random() < 0.3 else ""))
			elif k == "hsize":
				parts.append("hsize=" + ",".join(sorted(r.sample("1234", r.randint(1, 2)))))
			elif k == "chan" and chans:
				parts.append("chan=" + ",".join(r.sample(chans, min(len(chans), r.randint(1, 2)))))
			elif k == "chanhash":
				parts.append("chanhash=%02X" % r.randrange(256))
			elif k == "region":
				parts.append("region=" + r.choice(["unscoped", "*"]))
			elif k == "sender":
				parts.append("sender=" + r.choice(SENDER_PATS))
			elif k == "text":
				parts.append("text=" + r.choice(TEXT_PATS))
			elif k == "prob":
				parts.append("prob=%d" % r.randint(1, 100))
			elif k == "throttle":
				parts.append("throttle=%d" % r.randint(1, 65535))
			elif k == "action":
				parts.append("action=" + r.choice(["drop", "forward"]))
		line = "filter %s %s" % (verb, " ".join(parts))
		while len(line) > 180:
			parts.pop()
			line = "filter %s %s" % (verb, " ".join(parts))
		return line

	def chan_add(self):
		r = self.rng
		self.serial += 1
		if r.random() < 0.5:
			return "filter chan add #%s%d" % (r.choice(WORDS), self.serial)
		key = rbytes(r, r.choice([16, 32])).hex()
		return "filter chan add %s%d %s" % (r.choice(WORDS).capitalize(), self.serial, key)

	def one(self, n, rmax, chans, cmax):
		r = self.rng
		m = len(chans)
		w = {"add": 7 if n < rmax else 1, "insert": 1, "replace": 1.5 if n else 0, "switch": 1.5,
		     "del": (3 if n >= rmax - 1 else 1) if n else 0,
		     "move": 2 if n > 1 else 0, "endis": 2 if n else 0, "clear": 0.04,
		     "chan_add": 4 if m < cmax else 0.5, "chan_del": (2 if m >= cmax - 1 else 0.4) if m else 0,
		     "rate": 1, "onoff": 1, "read": 0.6}
		kind = r.choices(list(w), weights=list(w.values()))[0]
		if kind == "add":
			return self.rule(chans)
		if kind == "insert":
			return self.rule(chans, "insert %d" % r.randint(0, n))
		if kind == "replace":
			return self.rule(chans, "replace %d" % r.randrange(n))
		if kind == "switch":
			return "filter " + r.choice(["deadpair on", "deadpair off", "deadpair clear", "spam off", "spam shadow",
						     "spam drop", "spam threshold %d" % r.randint(1, 100), "spam reset"])
		if kind == "del":
			return "filter del %d" % r.randrange(n)
		if kind == "move":
			return "filter move %d %d" % (r.randrange(n), r.randrange(n))
		if kind == "endis":
			return "filter %s %d" % (r.choice(["enable", "disable"]), r.randrange(n))
		if kind == "clear":
			return "filter clear"
		if kind == "chan_add":
			return self.chan_add()
		if kind == "chan_del":
			name = r.choice(chans)
			return 'filter chan del "%s"' % name if " " in name else "filter chan del %s" % name
		if kind == "rate":
			return "filter ratelimit advert %d" % r.choice([0, 1, 2, 24, 48, 168, 720, r.randint(0, 720)])
		if kind == "onoff":
			return "filter " + r.choice(["on", "off"])
		return r.choice(["filter list", "filter get %d" % r.randrange(max(n, 1)), "filter stats", "filter chan list",
				 "filter ratelimit", "filter deadpair", "filter spam"])

	def burst_len(self):
		r = self.rng.random()
		if r < 0.3:
			return 1
		if r < 0.7:
			return self.rng.randint(2, 5)
		if r < 0.95:
			return self.rng.randint(6, 15)
		return self.rng.randint(16, 30)

	def next_cmd(self):
		st = self.model.status()
		chans = self.model.all_chan_names()
		return self.one(st["rules"], st["max_rules"], chans, st["max_chans"])

	def fill_cmds(self, rules_target, chans_target):
		"""Commands that fill the model's configuration to about these counts (applied to the model as made)."""
		out = []
		for _ in range(400):
			st = self.model.status()
			if st["rules"] >= rules_target and st["chans"] >= chans_target:
				break
			if st["chans"] < chans_target:
				c = self.chan_add()
			else:
				c = self.rule(self.model.all_chan_names())
			out.append((c, self.model.cmd(c)))
		return out


def is_edit_reply(reply):
	"""A reply that says the configuration changed (the firmware then pushes its save back by 3 s)."""
	return bool(reply) and reply.startswith("OK") and not reply.endswith((" stats reset", " cache cleared",
									       " counters reset", "deadpair cleared"))


# ---------------------------------------------------------------- results

class Recorder:
	"""One JSON line per cut, and the images of any violation kept beside it."""

	def __init__(self, path):
		self.f = open(path, "a")

	def add(self, rec):
		self.f.write(json.dumps(rec, sort_keys=True) + "\n")
		self.f.flush()

	def close(self):
		self.f.close()


def keep_violation(dirpath, files, info):
	dirpath = pathlib.Path(dirpath)
	dirpath.mkdir(parents=True, exist_ok=True)
	for name, src in files.items():
		if src and pathlib.Path(src).exists():
			shutil.copyfile(src, dirpath / name)
	(dirpath / "info.json").write_text(json.dumps(info, indent=1, sort_keys=True, default=str))
	return str(dirpath)


def hexs(b):
	return "absent" if b is None else "%d bytes %s" % (len(b), b[:12].hex())


def classify(got, old, new):
	"""old / new / same (both allowed and equal) or None (a violation)."""
	if got == old and got == new:
		return "same"
	if got == old:
		return "old"
	if got == new:
		return "new"
	return None


def seeded(seed):
	return random.Random(seed)
