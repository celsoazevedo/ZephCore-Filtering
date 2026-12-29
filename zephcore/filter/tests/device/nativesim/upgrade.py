#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Upgrades and downgrades on the real firmware: every earlier release of this fork, then this version, on one
flash image, as when a board is flashed; back to an older firmware; and again to this version.

    upgrade.py --new EXE --small EXE --f1 EXE --f2 EXE --f183 EXE --f190 EXE --f191 EXE --f191f2 EXE
               --f192 EXE --up191 EXE --upstream EXE --lfsimg TOOL [--workdir DIR] [--log FILE] [--json FILE]
               [--jobs N] [--only NAME ...]

Every EXE is a native_sim repeater with the lora_inject radio (build.sh rep-inject, rep-inject-small, old-f1,
old-f2, old-f183, old-f190, old-f191, old-f191f2, old-f192, up-f191, up-inject); --up191 and --upstream are ZephCore
1.19.1 and 1.19.2 without the filter. Each step compares the console's view of the filter (status, every rule in full,
every channel, dead pairs, scorer), the repeater's other settings, and the saved files, read from the image with
lfsimg while the firmware is stopped.

Scenarios (--only takes the start of a name):
  upgrade-REL-on, -off  32 rules with every kind of condition, 32 channels, advert window, and node settings, all
                        typed on REL; the first boot of this version, a reboot, edits and their saves
  first-REL             REL booted once and never configured
  off-REL               a node saved with the filter off, a rule, and an advert window, and from 1.19.1-f2 on dead
                        pairs and the scorer: nothing runs until `filter on`, and then all of it does
  via-REL, via191-REL   REL, then plain ZephCore 1.19.2 or 1.19.1, then this version
  chain                 configured on 1.18.2-f1, then every release in turn
  small-REL             8 rules and 8 channels, then this version as built for a board with 64 KB of RAM
  own-*                 ZephCore's own filter used before: its table and switch stay as they are
  full-REL, faults-REL  a full volume, and file system calls that fail, in the boot that moves the file and in the
                        first save (cuts at every flash write are powercut/powercut.py precise --target upgrade)
  back-ORIGIN           from this version to every older firmware and back, for each way a node came here
  settings              the settings only this version has, over reboots
  no-scorer             and through a build without the spam scorer
"""

import argparse
import concurrent.futures
import hashlib
import json
import pathlib
import re
import shutil
import struct
import subprocess
import sys
import time

import nacl.signing

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent / "robust"))
import rlib  # noqa: E402
from rlib import devlib, oc  # noqa: E402

CFG = devlib.FILTER_FILE
PREV = devlib.PREV_FILE
OLD = devlib.LEGACY_FILE
PREFS = "/repeater/prefs.json"
PUBLIC_ONLY = ["0:Public:11"]

# Of each firmware: its name, the filter's command word, the filter's file, and whether it starts on.
FW = {
	"f1": ("1.18.2-zephcore-f1", "filter", OLD, True),
	"f2": ("1.18.2-zephcore-f2", "filter", OLD, False),
	"f183": ("1.18.3-zephcore-f1", "filter", PREV, False),
	"f190": ("1.19.0-zephcore-f1", "filter", PREV, False),
	"f191": ("1.19.1-zephcore-f1", "jfilter", CFG, False),
	"f191f2": ("1.19.1-zephcore-f2", "filter", CFG, False),
	"f192": ("1.19.2-zephcore-f1", "filter", CFG, False),
	"new": ("this version", devlib.WORD, CFG, False),
	"small": ("this version for 64 KB of RAM", devlib.WORD, CFG, False),
	"up191": ("ZephCore 1.19.1", None, None, False),
	"upstream": ("ZephCore 1.19.2", None, None, False),
}
RELEASES = ("f1", "f2", "f183", "f190", "f191", "f191f2", "f192")
HOLD_ALL = ("f191f2", "f192")              # the releases that hold every setting of this version
UPSTREAMS = ("up191", "upstream")

KEY16 = "00112233445566778899aabbccddeeff"
KEY32 = "f0e1d2c3b4a5968778695a4b3c2d1e0f102132435465768798a9bacbdcedfe0f"


def _chans():
	"""31 channels beside Public: names that give the key, and keys of 16 and 32 bytes."""
	out = ["chan add #up%02d" % i for i in range(1, 16)]
	out += ["chan add K16n%02d %s%02x" % (i, KEY16[:30], i) for i in range(8)]
	out += ["chan add K32n%02d %s%02x" % (i, KEY32[:62], i) for i in range(7)]
	return out + ["chan add LastOf32chans15 " + KEY32]


# 32 rules, which every release takes: each kind of condition alone or with others, both actions, and the longest
# values. Which of them are switched off is in DISABLED.
RULES = [
	"add type=advert throttle=600",
	"add type=advert hops=[3,*]",
	"add chan=#up01 sender=^bob text=spam|scam",
	"add chan=#up02,K32n00",
	"add chanhash=A7",
	"add route=flood hops=(20,40] action=forward",
	"add route=direct type=trace,path",
	"add path=^A1>B2 hsize=1 prob=50",
	"add path=C3D4>E5F6$ hsize=2",
	"add path=AA>BB>CC>DD",
	"add snr=[*,-8.5] len=(10,120)",
	"add snr=[-3,7.25] type=ack",
	"add len=164",
	"add region=unscoped type=multipart",
	"add region=* type=control",
	'add text="^RX in place" sender="^Test Bot$"',
	'add text="%s"' % ("[^a-z ]? " * 7),
	"add sender=[0123456789ABCDEFabcdefghijkl]+",
	"add type=req,response,anonreq hops=[5,9)",
	"add type=any prob=1 len=[250,255]",
	"add type=raw,control,multipart throttle=65535",
	"add type=data chan=#up03",
	"add type=msg hops=7",
	"add hsize=1,2,3 hops=63",
	"add type=txt chan=Public action=forward",
	"add chan=LastOf32chans15",
	"add chan=K16n07 text=\\d\\d\\d$",
	"add type=ack prob=100 hops=2 action=forward",
	"add type=response path=77$",
	"add route=flood type=req hops=4",
	"add chan=#up15 sender=^x$|^y$ prob=99 throttle=1 action=forward",
	"add type=txt",
]
DISABLED = (3, 9, 24, 31)
CONFIG = _chans() + RULES + ["disable %d" % i for i in DISABLED] + ["ratelimit advert 48"]
# the same kinds within 8 rules and 8 channels
SMALL_CONFIG = _chans()[:4] + _chans()[15:18] + [
	"add type=advert throttle=600", "add chan=#up01 sender=^bob text=spam|scam", "add chan=K16n02",
	"add route=flood hops=[20,*] action=forward", "add path=^A1>B2 hsize=1 prob=50", "add snr=[*,-8.5] len=(10,120)",
	'add text="%s"' % ("[^a-z ]? " * 7), "add type=txt chan=Public", "disable 3", "disable 7", "ratelimit advert 48"]

# Conditions and switches of 1.19.1-f2 and later, typed over CONFIG.
NEW_CONFIG = [
	"replace 1 type=req src=A7,11 throttle=3600",
	"replace 4 type=advert rssi=[*,-110]",
	"replace 6 type=msg src=3C action=forward",
	"replace 13 src=01,02,03,FF rssi=(-90,-20] hops=[1,*]",
	"disable 13",
	"deadpair on",
	"spam threshold 65",
	"spam drop",
]


def config_of(rel):
	"""The most that `rel` can hold."""
	return CONFIG + (NEW_CONFIG if rel in HOLD_ALL else [])


# The repeater's other settings: what is typed on the old release, and what is then compared.
NODE_SET = [
	"set name Upgrade Test", "set radio 869.525,250,10,5", "set tx 14", "password hunter22",
	"set guest.password guesty", "set advert.interval 120", "set flood.advert.interval 24", "set lat 40.125",
	"set lon -8.5", "set flood.max 40", "set owner.info hello|there", "set repeat on",
	"region put alpha", "region put beta alpha", "region put gamma", "region denyf beta", "region home alpha",
	"region save",
	"setperm %s 3" % ("ab" * 32), "setperm %s 1" % ("cd" * 32), "setperm %s 2" % ("5e" * 32),
]
NODE_GET = ["get public.key", "get name", "get radio", "get freq", "get tx", "get guest.password", "get repeat",
	    "get advert.interval", "get flood.advert.interval", "get lat", "get lon", "get flood.max", "get owner.info",
	    "get af", "get rxdelay", "get path.hash.mode", "get loop.detect", "region", "region home",
	    "region get alpha", "region get beta", "region get gamma", "get acl"]
NODE_FILES = ("/repeater/_main.id", "/repeater/acl", "/repeater/regions2")

# The reply that shows ZephCore's table of request pairs; 1.19.2 added the sweepers
UP_STATUS_RE = re.compile(r"> (on|off), pairs \d+/\d+, dead \d+, refused req:\d+ anon:\d+, probes \d+, timed out \d+"
			  r"(, sweepers (on|off) \d+, refused \d+)?")
MOVED_LOG = "Moved filter config from /lfs/repeater/filter"
MOVED_PREV_LOG = "Moved filter config from /lfs/repeater/filter_cfg"
REMOVED_PREV_LOG = "Removed /lfs/repeater/filter_cfg"


def up_table(pairs, fw):
	"""That table as `fw` saves it (helpers/FwdFilter.cpp save(): version 3 in 1.19.2, before that 2), with one dead
	request pair per (src, dst): 8 unanswered requests begun 200 min ago, 3 refused, last forwarded and heard now."""
	version, flags = (3, 2) if fw == "upstream" else (2, 6)
	out = bytes([0x46, version, len(pairs), 0])
	for src, dst in pairs:
		out += bytes([src, 0, 0, 0, dst, 8 << 3 | flags, 5, 3, 0, 200, 0, 0, 0, 0, 0])
	return out


def up_status(on, pairs, fw, sweep=True):
	return "> %s, pairs %d/128, dead %d, refused req:0 anon:0, probes 0, timed out 0%s" % (
		"on" if on else "off", pairs, pairs,
		", sweepers %s 0, refused 0" % ("on" if sweep else "off") if fw == "upstream" else "")


def hexs(b):
	return "absent" if b is None else "%d bytes %s" % (len(b), hashlib.sha256(b).hexdigest()[:12]) \
		if len(b) > 40 else b.hex()


# ---------------------------------------------------------------- results

class Results:
	"""One scenario's checks."""

	def __init__(self, log, name):
		self.log = log
		self.name = name
		self.at = ""
		self.items = []

	def _add(self, status, name, detail):
		name = (self.at + ": " if self.at else "") + name
		self.items.append({"group": self.name, "name": name, "status": status, "detail": detail})
		print("%-4s %-15s %s%s" % (status, self.name, name, (" -- " + detail) if detail else ""), flush=True)
		self.log.write(status.lower(), "%s %s %s" % (self.name, name, detail))

	def check(self, name, ok, detail=""):
		self._add("PASS" if ok else "FAIL", name, "" if ok else detail)
		return ok

	def expect(self, name, got, want):
		return self.check(name, got == want, "got %r, want %r" % (got, want))

	def info(self, name, text):
		self._add("INFO", name, text)


def view_errors(got, want):
	"""How two views (Bench.view()) differ, one text per field."""
	out = []
	for k in want:
		if got.get(k) == want[k]:
			continue
		if isinstance(want[k], list) and len(got.get(k) or []) == len(want[k]):
			i = next(i for i in range(len(want[k])) if got[k][i] != want[k][i])
			out.append("%s %d: got %r, want %r" % (k, i, got[k][i], want[k][i]))
		else:
			out.append("%s: got %r, want %r" % (k, got.get(k), want[k]))
	return out


def prefs(data):
	"""prefs.json as {"radio.freq": value, ...}; ZephCore writes its keys without quotes."""
	text = re.sub(r'"(?:\\.|[^"\\])*"|([A-Za-z_]\w*)(?=:)', lambda m: '"%s"' % m.group(1) if m.group(1) else m.group(0),
		      (data or b"{}").decode("latin-1"))
	out = {}

	def walk(prefix, obj):
		for k, v in obj.items():
			if isinstance(v, dict):
				walk(prefix + k + ".", v)
			else:
				out[prefix + k] = v
	walk("", json.loads(text, strict=False))
	return out


# ---------------------------------------------------------------- the node

class Bench:
	"""One flash image in workdir/<name>, booted with whichever firmware a step names."""

	def __init__(self, args, log, res):
		self.args = args
		self.log = log
		self.res = res
		self.dir = pathlib.Path(args.workdir) / res.name
		shutil.rmtree(self.dir, ignore_errors=True)
		self.dir.mkdir(parents=True)
		self.t = None
		self.fw = None
		self.flash = self.dir / "flash.bin"

	def boot(self, fw):
		self.stop()
		self.t = devlib.NativeTarget(getattr(self.args, fw), self.dir, self.log, self.args.lfsimg, inject=True)
		self.fw = fw
		self.word = FW[fw][1]
		return self.t.boot()

	def stop(self):
		"""Power off, without a warning."""
		if self.t:
			self.t.stop()

	def cmd(self, line):
		return self.t.console.cmd(line).s

	def fcmd(self, text=""):
		"""A command to the filter, in this firmware's word."""
		return self.cmd(self.word + (" " + text if text else ""))

	def logged(self, needle, end=False):
		"""A log line of this boot holds `needle`, or ends with it."""
		return any(l.rstrip().endswith(needle) if end else needle in l for _, l in self.t.out_since(0))

	def moved(self):
		"""Which file this boot moved to jfilter, from the log."""
		return PREV if self.logged(MOVED_PREV_LOG, True) else OLD if self.logged(MOVED_LOG, True) else None

	def type(self, lines, what="settings typed", saved=True):
		"""Filter commands that must all answer OK, then their save."""
		mark = self.t.out_mark()
		bad = [(c, r) for c, r in ((c, self.fcmd(c)) for c in lines) if not (r or "").startswith("OK")]
		self.res.check(what, not bad, "refused: %r" % bad[:4])
		if saved:
			self.res.check(what + ": saved", self.saved(mark), "no 'Saved filter' line within 8 s")

	def saved(self, mark=0, timeout=8.0):
		end = time.monotonic() + timeout
		while time.monotonic() < end:
			if self.t.saves_since(mark):
				return True
			time.sleep(0.05)
		return False

	def type_node(self):
		"""The other settings of the repeater, typed; the contacts are saved 5 s later."""
		bad = [(c, r) for c, r in ((c, self.cmd(c)) for c in NODE_SET)
		       if not re.match(r"OK|password now| home is", r or "")]
		self.res.check("the repeater's other settings typed", not bad, "refused: %r" % bad[:4])

	# -- what the console shows

	def view(self):
		"""The whole state of the filter as the console shows it, without the size of the advert cache, which only
		older releases show."""
		snap = devlib.filter_snapshot(self.t.console, self.word)
		n = 0 if snap["rules"] == ["no rules"] else len(snap["rules"])
		status = re.sub(r"(cache \d+)/\d+", r"\1", snap["status"] or "")
		return {"status": status, "rules": snap["rules"], "gets": [self.fcmd("get %d" % i) for i in range(n)],
			"chans": snap["chans"], "deadpair": snap["deadpair"], "spam": snap["spam"]}

	def node(self):
		"""The repeater's other settings as the console shows them, without those this firmware does not have."""
		out = {}
		for c in NODE_GET:
			r = self.t.console.cmd(c, expect_reply=c != "get acl")
			text = r.s if r.s is not None else r.stray.decode("latin-1")
			if not text.startswith("??"):
				out[c] = text
		return out

	def same(self, what, want, node=None):
		"""The filter's view is `want`, and the other settings are `node`."""
		bad = view_errors(self.view(), want)
		self.res.check(what, not bad, "; ".join(bad))
		if node:
			got = self.node()
			bad = ["%s: got %r, want %r" % (k, got.get(k), node[k]) for k in node if got.get(k) != node[k]]
			self.res.check(what + ": the repeater's other settings", not bad, "; ".join(bad))

	# -- the image, with the firmware stopped

	def file(self, path):
		return self.t.file_get(path)

	def files(self):
		"""Every file on the volume: path -> bytes."""
		names = [l.split() for l in self.t.ls().splitlines()]
		return {n[0]: self.file(n[0]) for n in names if len(n) == 2 and n[1] != "dir"}

	def same_files(self, what, before):
		"""Identity, contacts, and regions byte for byte; every value of prefs.json that was there."""
		now = self.files()
		bad = [p for p in NODE_FILES if now.get(p) != before.get(p)]
		was, got = prefs(before.get(PREFS)), prefs(now.get(PREFS))
		bad += ["%s %r, was %r" % (k, got.get(k), v) for k, v in was.items() if got.get(k) != v]
		self.res.check(what, not bad, "; ".join(bad))

	def keep(self, name):
		p = self.dir / (name + ".bin")
		shutil.copyfile(self.flash, p)
		return p

	def restore(self, image):
		self.stop()
		shutil.copyfile(image, self.flash)


def source_ok(files, data):
	"""After a boot that could not finish the move: jfilter whole, or one of the older files as it was."""
	return data in (files.get(CFG), files.get(PREV), files.get(OLD))


# ---------------------------------------------------------------- traffic

def packets():
	"""Flood and direct packets that meet a share of CONFIG's conditions, the same bytes in every run."""
	tag = oc.hashtag_secret
	key = bytes.fromhex
	P, F, D = oc.packet, oc.ROUTE_FLOOD, oc.ROUTE_DIRECT

	def text(psk, who, body, n):
		return P(F, oc.T_GRP_TXT, oc.group_payload(psk, oc.group_text(who, body, ts=1700000000 + n)), path=b"\x21\x22")
	return [
		text(tag("#up01"), "bobby", "cheap spam", 1), text(tag("#up01"), "bobby", "good morning", 2),
		text(tag("#up02"), "anna", "hello", 3), text(key(KEY32[:62] + "00"), "anna", "hello", 4),
		text(key(KEY32), "anna", "last channel", 5), text(key(KEY16[:30] + "07"), "cleo", "code 123", 6),
		text(oc.PUBLIC_PSK, "Test Bot", "RX in place", 7), text(oc.PUBLIC_PSK, "dora", "x" + "a" * 70, 8),
		text(tag("#nobody"), "eve", "a channel this node does not hold", 9),
		P(F, oc.T_ACK, bytes(range(4)), path=b"\x31\x32"), P(F, oc.T_REQ, bytes(range(20)), path=b"\x41\x42\x43\x44"),
		P(F, oc.T_TXT_MSG, bytes(range(1, 40)), path=bytes(range(0x51, 0x58))),
		P(F, oc.T_REQ, bytes(range(2, 24)), path=b"\xAA\xBB\xCC\xDD"),
		P(F, oc.T_RESPONSE, bytes(range(3, 25)), path=b"\x61\x77"),
		P(F, oc.T_TXT_MSG, bytes(range(4, 26)), path=b"\xC3\xD4\xE5\xF6", hash_size=2),
		P(F, oc.T_REQ, bytes(range(5, 27)), path=bytes(range(0x81, 0x87))),
	]


def hits(b):
	"""How many of packets() each rule took, from a boot whose counters are at zero."""
	for wire in packets():
		b.t.inject_armed(wire)
		time.sleep(0.05)
	time.sleep(0.3)
	out = []
	for i in range(devlib.parse_status(b.fcmd())["rules"]):
		m = re.search(r" hits=(\d+)", b.fcmd("get %d" % i) or "")
		out.append(int(m.group(1)) if m else None)
	return out


# ---------------------------------------------------------------- upgrades

def configured(b, rel, on, config=None, node=True):
	"""Boot `rel` on an empty flash and type everything. Returns the views and the files."""
	r = b.res
	config = config or config_of(rel)
	b.boot(rel)
	if node:
		b.type_node()
		t_node = time.monotonic()
	b.type(config + ["on" if on else "off"])
	view, other = b.view(), b.node()
	st = devlib.parse_status(b.fcmd())
	r.check("it holds all of it", st and st["rules"] == sum(c.startswith("add") for c in config) and
		st["chans"] == 1 + sum(c.startswith("chan add") for c in config) and st["on"] == on and st["hours"] == 48, repr(st))
	if node:
		time.sleep(max(0.0, t_node + 5.5 - time.monotonic()))        # the contacts' save
	b.stop()
	return view, other, b.files()


def upgraded_files(r, rel, files, before):
	"""The files after the first boot of this version."""
	src = FW[rel][2]
	r.expect("jfilter holds the bytes %s saved" % FW[rel][0], hexs(files.get(CFG)), hexs(before[src]))
	r.check("no filter_cfg, no temp file", PREV not in files and not any(p.endswith(".tmp") for p in files),
		" ".join(files))
	r.expect("<base>/filter as it was", hexs(files.get(OLD)), hexs(before.get(OLD)))


def scenario_upgrade(b, rel, on):
	r = b.res
	r.at = rel
	view, node, before = configured(b, rel, on)
	seed = b.keep("seed")
	r.info("files", " ".join("%s=%d" % (p, len(d)) for p, d in sorted(before.items())))
	if on:
		b.boot(rel)
		took = hits(b)
		r.check("the packets meet several rules", sum(1 for h in took if h) >= 5 and None not in took, repr(took))
		b.restore(seed)

	r.at = "first boot"
	b.boot("new")
	r.expect("the file it moved", b.moved(), {OLD: OLD, PREV: PREV, CFG: None}[FW[rel][2]])
	b.same("same filter", view, node)
	b.stop()
	upgraded_files(r, rel, b.files(), before)
	b.same_files("other files", before)

	r.at = "second boot"
	b.boot("new")
	r.check("nothing to move", b.moved() is None and not b.logged(REMOVED_PREV_LOG))
	b.same("same filter", view, node)
	if on:
		r.expect("the same packets meet the same rules", hits(b), took)

	r.at = "after an edit"
	b.type(["ratelimit advert 49"], "one setting changed")
	edited = dict(view, status=view["status"].replace("advert 48h", "advert 49h"))
	b.fcmd("stats reset")
	now = b.view()
	now["status"] = re.sub(r"aborted \d+$", "aborted 0", now["status"])
	r.check("only that setting differs", not view_errors(now, edited), "; ".join(view_errors(now, edited)))
	b.stop()
	data = b.file(CFG)
	want = before[FW[rel][2]]
	r.check("the file differs only in the window", data == want[:5] + bytes([49, 0]) + want[7:],
		"%s, was %s" % (hexs(data), hexs(want)))

	r.at = "after a reboot"
	b.boot("new")
	b.same("same filter", edited, node)
	b.type(["del 12", "move 0 5", "enable 3", "chan del #up14", "chan add #afterwards", "add len=77",
		"off" if on else "on", "ratelimit advert 48"], "larger edits")
	r.expect("a node setting changed", b.cmd("set name Upgraded Node"), "OK")
	last, node2 = b.view(), b.node()
	r.expect("`reboot`", b.cmd("reboot"), "OK - rebooting")
	r.check("the firmware restarted", b.t.wait_exit(8))
	b.boot("new")
	b.same("the edits, after `reboot`", last, node2)
	b.stop()
	b.boot("new")
	b.same("the edits, after a power cycle", last, node2)
	b.stop()
	files = b.files()
	r.check("the contacts, regions, and identity as they were", all(files.get(p) == before[p] for p in NODE_FILES))
	was, got = prefs(before[PREFS]), prefs(files.get(PREFS))
	r.expect("prefs.json: only the name differs", {k: got.get(k) for k in was if got.get(k) != was[k]},
		 {"name": "Upgraded Node"})
	r.expect("<base>/filter still as it was", hexs(files.get(OLD)), hexs(before.get(OLD)))


def relayed(b, wire, wait=2.0):
	"""The repeater takes this packet in and sends its payload on."""
	n0 = b.t.inject_armed(wire)
	payload = rlib.parse_wire(wire)[3]
	end = time.monotonic() + wait
	while time.monotonic() < end:
		if any(e[0] == "tx" and rlib.parse_wire(e[2])[3] == payload for e in b.t.radio_events()[n0:]):
			return True
		time.sleep(0.03)
	return False


def advert(seed, ts):
	"""A flood advert of the repeater whose key comes from `seed`."""
	key = nacl.signing.SigningKey(bytes([seed]) * 32)
	pub, stamp, app = bytes(key.verify_key), struct.pack("<I", ts), b"\x82off-test"
	return oc.packet(oc.ROUTE_FLOOD, oc.T_ADVERT, pub + stamp + key.sign(pub + stamp + app).signature + app)


def scenario_off(b, rel):
	"""A node saved with the filter off, a rule for ACKs, an advert window of 48 h, and from 1.19.1-f2 on dead pairs and
	the scorer in drop mode. Off stops all of it, except on 1.19.2-f1, where it stopped the rule only."""
	r = b.res
	extras = rel in HOLD_ALL
	config = ["add type=ack", "chan add #off", "ratelimit advert 48"] + (
		["deadpair on", "spam threshold 65", "spam drop"] if extras else [])
	r.at = rel
	view, node, before = configured(b, rel, False, config)
	h = next(int(m.group(1), 16) for _, line in b.t.out_since(0) for m in [re.search(r"Repeater ID: ([0-9a-f]{2})", line)] if m)
	serial = 0
	count = {}

	def boot(fw):
		b.boot(fw)
		count.update(acks=0, limiter=0, pairs=0, scored=0)

	def traffic(what, on, rest=None):
		"""Two adverts of one node, an ACK, a request, and a message on Public. The rule works if `on`, the others if
		`rest`; what does not work counts nothing."""
		nonlocal serial
		rest = on if rest is None else rest
		serial += 1
		got = [relayed(b, advert(serial, 1800000000 + i * 100)) for i in range(2)]
		r.expect("%s: the second advert of a node is %s" % (what, "held back" if rest else "relayed"), got, [True, not rest])
		r.check("%s: the ACK is %s" % (what, "dropped" if on else "relayed"),
			relayed(b, oc.packet(oc.ROUTE_FLOOD, oc.T_ACK, bytes([1, 2, 3, serial]))) != on)
		count["acks"] += on
		count["limiter"] += rest
		if extras:
			r.check(what + ": a request is relayed", relayed(b, oc.packet(oc.ROUTE_FLOOD, oc.T_REQ, bytes(
				[(h + 1) & 0xFF, (h + 2) & 0xFF]) + bytes([serial]) * 18)))
			r.check(what + ": a message is relayed", relayed(b, oc.packet(oc.ROUTE_FLOOD, oc.T_GRP_TXT, oc.group_payload(
				oc.PUBLIC_PSK, oc.group_text("Regular", "good morning %d" % serial, ts=1700000000 + serial)))))
			count["pairs"] |= rest
			count["scored"] += rest
			dp, sp = b.fcmd("deadpair"), devlib.SPAM_RE.match(b.fcmd("spam") or "")
			r.check("%s: dead pairs %s the request" % (what, "track" if rest else "do not track"),
				(dp or "").startswith("on; pairs %d/" % count["pairs"]), repr(dp))
			r.check("%s: the scorer %s the message" % (what, "scores" if rest else "does not score"), sp and
				sp.group(1, 2, 3) == ("drop", "65", str(count["scored"])), sp and sp.group(0))
		st, rule = devlib.parse_status(b.fcmd()), b.fcmd("get 0")
		r.check(what + ": the status", st and st["on"] == on and st["hours"] == 48 and st["limiter"] == count["limiter"] and
			(rule or "").startswith("drop type=ack hits=%d " % count["acks"]), "%r, %r" % (st, rule))

	boot(rel)
	traffic("off", False, rel == "f192")
	for at in ("first boot", "second boot"):
		r.at = at
		boot("new")
		b.same("same settings", view, node)
		traffic("off", False)
	b.type(["on"], "`filter on`")
	traffic("on", True)
	r.at = "third boot"
	boot("new")
	b.same("same settings, and on", dict(view, status=view["status"].replace("off;", "on;")), node)
	traffic("on", True)
	b.type(["off"], "`filter off`")
	traffic("off again", False)
	r.at = "fourth boot"
	boot("new")
	b.same("same settings, and off", view, node)
	traffic("off again", False)
	b.stop()
	b.same_files("other files", before)


def scenario_first(b, rel):
	"""A node that was never configured."""
	r = b.res
	b.boot(rel)
	r.check("first-boot save", b.saved())
	view = b.view()
	r.check("it starts %s, with only Public" % ("on" if FW[rel][3] else "off"), view["chans"] == PUBLIC_ONLY and
		view["rules"] == ["no rules"] and view["status"].startswith("on;" if FW[rel][3] else "off;"), repr(view))
	node = b.node()
	b.stop()
	before = b.files()
	b.boot("new")
	b.same("same filter", view, node)
	b.stop()
	upgraded_files(r, rel, b.files(), before)
	b.same_files("other files", before)
	b.boot("new")
	b.same("same filter on the next boot", view, node)


def scenario_chain(b):
	"""Every release in turn, as a node that took each upgrade."""
	r = b.res
	r.at = "f1"
	view, node, before = configured(b, "f1", True)
	for rel in RELEASES[1:] + ("new", "new"):
		r.at = rel
		b.boot(rel)
		b.same("same filter", view, node)
		time.sleep(devlib.SAVE_DELAY_S + 0.8)
		b.stop()
		b.same_files("other files", before)
	r.expect("jfilter holds the bytes 1.18.2-f1 saved", hexs(b.file(CFG)), hexs(before[OLD]))


def scenario_via(b, rel, up):
	"""From REL to plain ZephCore, and then here. ZephCore replaces the file of 1.18.2, whose name its own filter
	uses, and leaves the later ones alone."""
	r = b.res
	r.at = rel
	view, node, before = configured(b, rel, True)
	r.at = up
	b.boot(up)
	time.sleep(devlib.SAVE_DELAY_S + 0.8)
	b.stop()
	lost = FW[rel][2] == OLD
	r.expect("the settings' file", hexs(b.file(FW[rel][2])), hexs(up_table([], up) if lost else before[FW[rel][2]]))
	r.at = "new"
	for boot in ("first", "next"):
		b.boot("new")
		if lost:
			fresh = devlib.fresh_diff(devlib.filter_snapshot(b.t.console))
			r.check("%s boot: the filter is fresh" % boot, not fresh, "; ".join(fresh))
			b.saved(timeout=5.0)
		else:
			b.same("%s boot: same filter" % boot, view, node)
	b.stop()
	b.same_files("other files", before)


def scenario_small(b, rel):
	"""8 rules and 8 channels, the most a board with 64 KB of RAM holds. (The old build holds more.)"""
	r = b.res
	r.at = rel
	view, node, before = configured(b, rel, True, SMALL_CONFIG)
	status = re.sub(r"(rules|chans) (\d+)/32", r"\1 \2/8", view["status"])
	r.at = "small"
	b.boot("small")
	r.check("no spam scorer in this build", "no spam scorer" in (b.fcmd("spam") or ""), repr(b.fcmd("spam")))
	b.same("same filter", dict(view, status=status), node)
	b.stop()
	upgraded_files(r, rel, b.files(), before)
	b.boot("small")
	b.same("same filter on the next boot", dict(view, status=status), node)
	b.type(["ratelimit advert 47", "ratelimit advert 48"], "an edit and back")
	b.stop()
	r.expect("the file is as before", hexs(b.file(CFG)), hexs(before[FW[rel][2]]))
	b.boot("small")
	b.same("same filter after the edit", dict(view, status=status), node)


# ---------------------------------------------------------------- ZephCore's own filter

def scenario_own(b, rel, ours, theirs):
	"""ZephCore's own filter used on 1.19.1-f1 (theirs: its switch) beside this one (ours), or alone on plain
	ZephCore. Its table is written with lfsimg as FwdFilter::save() writes it: ZephCore saves a changed table only
	when a pair dies or revives (8 unanswered requests over at least 2 h) or hourly."""
	r = b.res
	r.at = rel
	pairs = [(0x70 + i, 0x90 + i) for i in range(5)]
	if ours is None:
		b.boot(rel)
		b.type_node()
		b.stop()
	else:
		view = configured(b, rel, ours)[0]
	table = up_table(pairs, rel)
	b.t.file_put(table, OLD)
	b.boot(rel)
	r.expect("ZephCore's own filter holds the pairs", b.cmd("filter"), up_status(True, 5, rel))
	switch = {"zc.fwd_filter": int(theirs)}
	r.expect("its switch", b.cmd("filter " + ("on" if theirs else "off")), "OK - filter " + ("on" if theirs else "off"))
	if rel == "upstream":
		switch["zc.fwd_sweep"] = int(not theirs)
		word = "sweepers " + ("off" if theirs else "on")
		r.expect("the switch for sweepers", b.cmd("filter " + word), "OK - " + word)

	def switches(files):
		p = prefs(files[PREFS])
		return {k: p.get(k) for k in switch}
	node = b.node()
	if ours is not None:
		b.same("this filter is its own", view)
	time.sleep(1.0)
	b.stop()
	before = b.files()
	r.expect("its switches saved", switches(before), switch)
	r.expect("the table kept", hexs(before.get(OLD)), hexs(table))

	def untouched(what):
		b.stop()
		files = b.files()
		r.expect(what + ": the table byte for byte", hexs(files.get(OLD)), hexs(before[OLD]))
		r.expect(what + ": its switches", switches(files), switch)
		return files

	r.at = "new"
	b.boot("new")
	if ours is None:
		view = b.view()
		r.check("this filter starts fresh", not devlib.fresh_diff(devlib.filter_snapshot(b.t.console, b.word)),
			repr(view))
		r.check("the first-boot save", b.saved())
	b.same("the filter is on or off as this filter was", view, node)
	r.check("no move from ZephCore's table", b.moved() is None)
	time.sleep(devlib.SAVE_DELAY_S + 0.8)
	files = untouched("first boot")
	r.expect("prefs.json as it was", hexs(files[PREFS]), hexs(before[PREFS]))
	b.boot("new")
	b.same("same filter on the next boot", view, node)
	b.type(["on", "off", "clear", "deadpair on", "deadpair clear"], "`filter on`, `off`, `clear`, and `deadpair`")
	r.expect("a node setting changed", b.cmd("set name Another Name"), "OK")
	time.sleep(1.0)
	untouched("after edits")
	b.boot("new")
	r.check("the edits are there", b.view()["status"].startswith("off; rules 0/32") and b.view()["deadpair"])
	untouched("after another boot")

	r.at = "back on " + rel
	b.boot(rel)
	r.expect("its own filter as it was left", b.cmd("filter"), up_status(theirs, 5, rel, switch.get("zc.fwd_sweep", 1)))
	untouched("then")


def scenario_own_v1(b, rel):
	"""1.18.3 and 1.19.0 kept a first version of ZephCore's filter, unlocked by `idkfa`, with its file."""
	r = b.res
	r.at = rel
	view = configured(b, rel, True)[0]
	b.boot(rel)
	r.expect("`idkfa`", b.cmd("idkfa"), "OK - filter on")
	time.sleep(1.0)
	b.stop()
	before = b.files()
	r.check("its version-1 file is there", (before.get(OLD) or b"")[:3] == b"F\x01\x01", hexs(before.get(OLD)))
	r.at = "new"
	for boot in ("first", "second"):
		b.boot("new")
		b.same("%s boot: same filter" % boot, view)
		b.stop()
		r.expect("%s boot: that file as it was" % boot, hexs(b.file(OLD)), hexs(before[OLD]))
	upgraded_files(r, rel, b.files(), before)


# ---------------------------------------------------------------- flash trouble

def fill(b, free):
	"""Files that leave `free` blocks of the volume. Returns their paths."""
	df = b.t.df()
	left = int(df["total"]) - int(df["used"])
	block = int(df["block"])
	made = []
	while left > free:
		n = min(left - free, 32)
		# one block per 4 KB, less for longer files: littlefs keeps pointers in them
		path = "/fill%03d" % len(made)
		try:
			b.t.file_put(b"\x5a" * (n * block - 512 if n > 1 else block - 64), path)
		except devlib.CheckError:
			if n == 1:
				break
			left = free + 1
			continue
		made.append(path)
		df = b.t.df()
		left = int(df["total"]) - int(df["used"])
	return made


def scenario_full(b, rel):
	"""The first boot and the first save on a volume that is full or nearly so."""
	r = b.res
	r.at = rel
	view, _, before = configured(b, rel, True)
	data = before[FW[rel][2]]
	seed = b.keep("seed")
	for free in (0, 1, 2, 3, 6):
		r.at = "%d blocks free" % free
		b.restore(seed)
		made = fill(b, free)
		df = b.t.df()
		left = int(df["total"]) - int(df["used"])
		b.boot("new")
		b.same("first boot shows the settings", view)
		time.sleep(devlib.SAVE_DELAY_S + 0.8)
		b.stop()
		files = b.files()
		r.check("jfilter whole, or the older file as it was (%d free: %s)" % (left, "moved" if CFG in files else "not moved"),
			source_ok(files, data) and files.get(CFG) in (None, data), " ".join(files))
		b.boot("new")
		b.same("next boot shows them", view)
		mark = b.t.out_mark()
		b.fcmd("ratelimit advert 5")
		ok = b.saved(mark, 5.0)
		edited = dict(view, status=view["status"].replace("advert 48h", "advert 5h"))
		b.stop()
		files = b.files()
		want = data[:5] + bytes([5, 0]) + data[7:]
		r.check("a save (%s): the new settings, or the ones before" % ("done" if ok else "refused"),
			files.get(CFG) == want if ok else source_ok(files, data) and files.get(CFG) in (None, data), " ".join(files))
		b.boot("new")
		b.same("and the boot after it", edited if ok else view)
		b.stop()
		for p in made:
			b.t.file_rm(p)
		b.boot("new")
		b.same("with room again", edited if ok else view)
		b.type(["ratelimit advert 6"], "and an edit")
		b.stop()
		files = b.files()
		r.expect("then jfilter holds everything", hexs(files.get(CFG)), hexs(data[:5] + bytes([6, 0]) + data[7:]))
		r.check("and filter_cfg is gone", PREV not in files)


def gdb(b, first, cmds):
	"""This version under gdb from the first call of `first`: cmds, then a kill. Returns gdb's output."""
	argv = ["gdb", "-q", "-batch", "-ex", "set pagination off", "-ex", "set confirm off", "-ex", "break " + first,
		"-ex", "run"]
	for c in cmds:
		argv += ["-ex", c]
	argv += ["-ex", "kill", "--args", b.args.new, "--flash=%s" % b.flash]
	try:
		out = subprocess.run(argv, cwd=str(b.dir), stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
				     stdin=subprocess.DEVNULL, timeout=90).stdout.decode("latin-1")
	except subprocess.TimeoutExpired as e:
		out = "timeout: " + (e.stdout or b"").decode("latin-1")[-400:]
	b.log.write("gdb", out)
	return out


# A file system call that fails once in the first boot: (name, the function it is in, gdb commands). Each stops
# at the call, returns the error from it, and lets the boot finish.
LOOP = ["delete", "break RepeaterMesh::loop", "continue"]
FAULTS = [
	("stat of jfilter", "filterFileLoad", ["break fs_stat", "continue", "return (int)-5"]),
	("open of the settings", "filterFileLoad", ["break fs_open", "continue", "return (int)-5"]),
	("first read", "filterFileLoad", ["break fs_read", "continue", "return (ssize_t)-5"]),
	("read in the middle", "filterFileLoad", ["break fs_read", "ignore $bpnum 9", "continue", "return (ssize_t)-5"]),
]
MOVE_FAULTS = [
	("stat of the older file", "filterFileLoad", ["break fs_stat", "ignore $bpnum 1", "continue", "return (int)-5"]),
	("open of the temp file", "filterFileSave", ["break fs_open", "continue", "return (int)-5"]),
	("first write", "filterFileSave", ["break fs_write", "continue", "return (ssize_t)-28"]),
	("write in the middle", "filterFileSave", ["break fs_write", "ignore $bpnum 20", "continue", "return (ssize_t)-5"]),
	("sync", "filterFileSave", ["break fs_sync", "continue", "return (int)-5"]),
	("rename", "filterFileSave", ["break fs_rename", "continue", "return (int)-5"]),
]


def scenario_faults(b, rel):
	r = b.res
	r.at = rel
	view, _, before = configured(b, rel, True)
	src = FW[rel][2]
	data = before[src]
	seed = b.keep("seed")
	faults = FAULTS + (MOVE_FAULTS if src != CFG else [])
	if src == PREV:
		faults = faults + [("delete of filter_cfg", "removePrev", ["break fs_unlink", "continue", "return (int)-5"])]
	for name, first, cmds in faults:
		r.at = name + " fails"
		b.restore(seed)
		out = gdb(b, first, cmds + LOOP)
		r.check("the call failed, and the boot went on", "hit Breakpoint 2," in out and
			re.search(r"<err> zephcore_\w+: .*failed", out) and "RepeaterMesh::loop" in out, out[-1500:])
		files = b.files()
		r.check("jfilter whole, or the older file as it was (%s)" % ("moved" if CFG in files else "not moved"),
			source_ok(files, data) and files.get(CFG) in (None, data), " ".join(files))
		b.boot("new")
		b.same("the next boot has the settings", view)
		time.sleep(0.2)
		b.stop()
		files = b.files()
		r.expect("then jfilter holds them", hexs(files.get(CFG)), hexs(data))
		r.check("and filter_cfg is gone", PREV not in files and CFG + ".tmp" not in files, " ".join(files))
	if src != CFG:
		r.at = "rename fails, power stays on"
		b.restore(seed)
		out = gdb(b, "filterFileSave", ["break fs_rename", "continue", "return (int)-5", "delete",
						"break filterFileSave", "continue", "bt 4", "finish"])
		r.check("the deferred save ran", re.search(r"flushPacketFilterSave.*RepeaterMesh::loop", out, re.S), out[-900:])
		r.expect("then jfilter holds the settings", hexs(b.file(CFG)), hexs(data))
		r.at = "a temp file cut short"
		b.restore(seed)
		b.t.file_put(data[:100], CFG + ".tmp")
		b.boot("new")
		b.same("the move completes", view)
		b.stop()
		r.check("jfilter whole, the temp file gone", b.file(CFG) == data and b.file(CFG + ".tmp") is None)


# ---------------------------------------------------------------- going back

def for_f191(view):
	"""What 1.19.1-f1 shows of this version's settings: rules with src= or rssi= switched off and without them."""
	def rule(line, listed):
		cut = re.sub(r" (?:src|rssi)=\S+", "", line)
		if cut == line:
			return line
		head, body = line.split(": ", 1) if listed else ("", line)
		body = re.sub(r" (?:src|rssi)=\S+", "", body)
		if not body.startswith("disabled "):
			body = "disabled " + body
		return (head + ": " if listed else "") + body
	return dict(view, rules=[rule(l, True) for l in view["rules"]], gets=[rule(l, False) for l in view["gets"]],
		    deadpair=False, spam=devlib.SPAM_DEFAULT)


def empty_view(on, chans):
	return {"status": "%s; rules 0/32; chans %d/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0" % (
		"on" if on else "off", len(chans)), "rules": ["no rules"], "gets": [], "chans": chans}


ORIGINS = {   # how the node came to this version
	"new": [], "f1": ["f1"], "f2": ["f2"], "f183": ["f183"], "f190": ["f190"], "f191": ["f191"],
	"f191f2": ["f191f2"], "f192": ["f192"], "up191": ["up191"], "upstream": ["upstream"], "f2-f190": ["f2", "f190"],
	"f2-f191": ["f2", "f191"], "f2-f191f2": ["f2", "f191f2"], "f2-f192": ["f2", "f192"], "f2-upstream": ["f2", "upstream"],
}


def scenario_back(b, origin):
	r = b.res
	path = ORIGINS[origin]
	old_view = None
	r.at = "setup"
	if path and path[0] not in UPSTREAMS:
		old_view = configured(b, path[0], True, CONFIG)[0]
	for fw in path[1:] if old_view else path:
		b.boot(fw)
		time.sleep(devlib.SAVE_DELAY_S + 0.8)
	b.boot("new")
	if not old_view or path[-1] in UPSTREAMS:
		# also a node of 1.18.2 that ZephCore ran on, which replaced the old file
		fresh = devlib.fresh_diff(devlib.filter_snapshot(b.t.console))
		r.check("the filter is fresh", not fresh, "; ".join(fresh))
		b.saved()
		b.type(CONFIG)
	b.type(["replace 20 len=99", "off"] + NEW_CONFIG, "settings of this version")
	mine, node = b.view(), b.node()
	r.check("they show", mine["deadpair"] and mine["spam"] == ("drop", 65) and
		sum(" src=" in l or " rssi=" in l for l in mine["rules"]) == 4, repr(mine))
	b.stop()
	seed = b.keep("seed")
	files = b.files()
	legacy = (files.get(OLD) or b"")[:1] == b"\x07"
	r.info("files", " ".join("%s=%d" % (p, len(d)) for p, d in sorted(files.items())))

	def returned(what, want):
		b.boot("new")
		b.same("back on this version " + what, want, node)
		b.stop()
		now = b.files()
		r.check("back on this version %s: no filter_cfg left" % what, PREV not in now)
		return now

	for fw in RELEASES[::-1] + UPSTREAMS:
		r.at = "to " + fw
		b.restore(seed)
		b.boot(fw)
		if fw in UPSTREAMS:
			r.expect("no filter from this fork", b.cmd("jfilter"), "Unknown command")
		if fw in UPSTREAMS + ("f191",):
			st = b.cmd("filter") or ""
			r.check("ZephCore's own filter answers, on as it was", UP_STATUS_RE.fullmatch(st) and st.startswith("> on"), st)
		if fw in HOLD_ALL:
			want = mine
		elif fw == "f191":
			want = for_f191(mine)
		elif legacy and fw not in UPSTREAMS:
			want = old_view
		elif fw in ("f190", "f183"):
			want = empty_view(False, PUBLIC_ONLY)
		else:
			want = empty_view(fw == "f1", [] if OLD in files else PUBLIC_ONLY)
		if fw not in UPSTREAMS:
			old = {} if fw in HOLD_ALL else {"deadpair": False, "spam": devlib.SPAM_DEFAULT}
			b.same("what FILTER.md says is there", dict(want, **old))
		now = b.node()
		bad = ["%s: got %r, want %r" % (k, now[k], node[k]) for k in now if k in node and now[k] != node[k]]
		r.check("the repeater's other settings", not bad, "; ".join(bad))
		time.sleep(devlib.SAVE_DELAY_S + 0.8)
		b.stop()
		r.expect("it left jfilter alone", hexs(b.file(CFG)), hexs(files[CFG]))
		now = returned("", mine)
		r.expect("jfilter unchanged", hexs(now.get(CFG)), hexs(files[CFG]))
		if fw in UPSTREAMS:
			continue
		b.restore(seed)
		b.boot(fw)
		full = len(want["rules"]) == 32
		b.type(["ratelimit advert 7", "del 31" if full else "add len=33"], "edits there")
		there = b.view()
		b.stop()
		if FW[fw][2] == CFG:
			r.check("they are what it had, and the edits", there["rules"] == want["rules"][:31], repr(there["rules"]))
		returned("after edits there", there if FW[fw][2] == CFG else mine)


def scenario_settings(b):
	"""Dead pairs, the scorer's mode and threshold, src=, and rssi= over reboots, together and one at a time."""
	r = b.res
	b.boot("new")
	b.saved()

	def over_reboots(what):
		b.stop()
		want = b.want
		snap_file = b.file(CFG)
		b.boot("new")
		b.same(what + ": after a power cycle", want)
		snap = devlib.filter_snapshot(b.t.console, b.word)
		r.expect(what + ": `reboot`", b.cmd("reboot"), "OK - rebooting")
		b.t.wait_exit(8)
		b.boot("new")
		b.same(what + ": after `reboot`", want)
		b.stop()
		bad = devlib.file_errors(b.file(CFG), snap)
		r.check(what + ": the file holds what the console shows", not bad and b.file(CFG) == snap_file, "; ".join(bad))
		b.boot("new")

	steps = [("everything", CONFIG + NEW_CONFIG + ["on"]), ("everything, switched off", ["off"]),
		 ("scorer in shadow", ["spam shadow", "spam threshold 1"]), ("dead pairs off", ["deadpair off"]),
		 ("threshold alone", ["spam off", "spam threshold 100"]), ("defaults", ["spam threshold 80"]),
		 ("rules with both, enabled and disabled", ["replace 0 src=00 rssi=0", "replace 31 src=FF,FE rssi=(-120,*]",
							    "disable 31", "enable 13"]),
		 ("dead pairs alone", ["clear", "deadpair on"]), ("scorer alone", ["deadpair off", "spam drop"])]
	for what, cmds in steps:
		b.type(cmds, what)
		b.want = b.view()
		over_reboots(what)


def scenario_no_scorer(b):
	"""A build without the spam scorer, such as one with the MQTT uplink, and back: the scorer's settings stay."""
	r = b.res
	b.boot("new")
	b.saved()
	b.type(SMALL_CONFIG + ["replace 2 type=req src=A7,11 rssi=[*,-90]", "deadpair on", "spam threshold 65", "spam drop",
			       "on"])
	view, node = b.view(), b.node()
	r.expect("the scorer is set", view["spam"], ("drop", 65))
	b.boot("small")
	b.same("without the scorer", dict(view, status=view["status"].replace("/32", "/8"), spam=devlib.SPAM_DEFAULT), node)
	b.type(["ratelimit advert 47"], "an edit")
	b.boot("new")
	b.same("with it again", dict(view, status=view["status"].replace("advert 48h", "advert 47h")), node)


# ---------------------------------------------------------------- main

SCENARIOS = {"chain": (scenario_chain,), "settings": (scenario_settings,), "no-scorer": (scenario_no_scorer,)}
for _rel in RELEASES:
	SCENARIOS["upgrade-%s-on" % _rel] = (scenario_upgrade, _rel, True)
	SCENARIOS["upgrade-%s-off" % _rel] = (scenario_upgrade, _rel, False)
	SCENARIOS["first-" + _rel] = (scenario_first, _rel)
	SCENARIOS["off-" + _rel] = (scenario_off, _rel)
	SCENARIOS["via-" + _rel] = (scenario_via, _rel, "upstream")
	SCENARIOS["via191-" + _rel] = (scenario_via, _rel, "up191")
	SCENARIOS["full-" + _rel] = (scenario_full, _rel)
	SCENARIOS["faults-" + _rel] = (scenario_faults, _rel)
for _rel in ("f1", "f190", "f191", "f192"):
	SCENARIOS["small-" + _rel] = (scenario_small, _rel)
for _ours in (True, False):
	for _theirs in (True, False):
		SCENARIOS["own-f191-%s-%s" % ("on" if _ours else "off", "on" if _theirs else "off")] = (
			scenario_own, "f191", _ours, _theirs)
for _up in UPSTREAMS:
	SCENARIOS["own-%s-on" % _up] = (scenario_own, _up, None, True)
	SCENARIOS["own-%s-off" % _up] = (scenario_own, _up, None, False)
SCENARIOS["own-f183"] = (scenario_own_v1, "f183")
SCENARIOS["own-f190"] = (scenario_own_v1, "f190")
for _origin in ORIGINS:
	SCENARIOS["back-" + _origin] = (scenario_back, _origin)


def run(args, log, name):
	fn, *rest = SCENARIOS[name]
	res = Results(log, name)
	b = Bench(args, log, res)
	try:
		fn(b, *rest)
	except Exception as e:   # noqa: BLE001  a scenario that stops early is a failure, not the end of the others
		res.check("ran to the end", False, "%s: %s" % (type(e).__name__, e))
	finally:
		b.stop()
	return res.items


def main():
	ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
	for name in FW:
		ap.add_argument("--" + name, required=True, help="native_sim repeater with lora_inject")
	ap.add_argument("--lfsimg", required=True)
	ap.add_argument("--workdir", default="/tmp/filter-upgrade")
	ap.add_argument("--log")
	ap.add_argument("--json")
	ap.add_argument("--jobs", type=int, default=4)
	ap.add_argument("--only", nargs="*", metavar="NAME", help="scenarios whose names start so")
	args = ap.parse_args()
	names = [n for n in SCENARIOS if not args.only or any(n.startswith(o) for o in args.only)]
	if not names:
		ap.error("no such scenario; there are: " + " ".join(SCENARIOS))

	log = devlib.RunLog(args.log)
	t0 = time.monotonic()
	with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
		items = [i for got in ex.map(lambda n: run(args, log, n), names) for i in got]
	print()
	failed = 0
	for name in names:
		n = {s: sum(1 for i in items if i["group"] == name and i["status"] == s) for s in ("PASS", "FAIL")}
		failed += n["FAIL"]
		print("%-20s %3d passed, %d failed" % (name, n["PASS"], n["FAIL"]))
	passed = sum(1 for i in items if i["status"] == "PASS")
	summary = "%s: %d passed, %d failed in %.0f s" % ("FAIL" if failed else "PASS", passed, failed, time.monotonic() - t0)
	if args.json:
		pathlib.Path(args.json).write_text(json.dumps({"summary": summary, "items": items}, indent=1))
	log.close()
	print()
	print(summary)
	return 1 if failed else 0


if __name__ == "__main__":
	sys.exit(main())
