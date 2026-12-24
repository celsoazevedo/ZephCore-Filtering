# SPDX-License-Identifier: MIT
"""gdb script: record the flash simulator's writes and erases inside one call of a chosen function, or cut
power (SIGKILL) just before the Nth of them, or let the Nth of them fail. Loaded with
`gdb -q -batch -x gdbcut.py --args EXE ...`; configured by environment:

  PCUT_ARM       function whose call opens the window (filterFileSave, zephcore_fs_format_all, ...); empty: the
                 window is open from power-on
  PCUT_UNTIL     function whose first call closes the window (default: the armed call returns)
  PCUT_ARM_NTH   which call of it, counted from 1 (default 1)
  PCUT_KILL_AT   op index in the window to cut before (0 = before the first write or erase; the op count = as
                 the call returns); -1 records only
  PCUT_FAIL_AT   op index in the window that returns -EIO instead of running; with PCUT_FAIL_ALL=1 every later
                 one too, also after the window
  PCUT_FLASH     the flash file; copied to PCUT_PRE when the window opens (the image the ops start from)
  PCUT_LOG       JSON lines: one per op (kind, flash offset, length, data, callers), then a closing line

A cut is a SIGKILL sent while the process is stopped at the breakpoint, so nothing after it runs: the flash file
holds exactly the ops before it.
"""

import json
import os
import shutil
import signal

import gdb

ARM = os.environ.get("PCUT_ARM", "filterFileSave")
ARM_NTH = int(os.environ.get("PCUT_ARM_NTH", "1"))
UNTIL = os.environ.get("PCUT_UNTIL")
KILL_AT = int(os.environ.get("PCUT_KILL_AT", "-1"))
FAIL_AT = int(os.environ.get("PCUT_FAIL_AT", "-1"))
FAIL_ALL = os.environ.get("PCUT_FAIL_ALL") == "1"
FLASH = os.environ.get("PCUT_FLASH")
PRE = os.environ.get("PCUT_PRE")
LOG = open(os.environ["PCUT_LOG"], "w") if os.environ.get("PCUT_LOG") else None

state = {"calls": 0, "armed": not ARM, "ops": 0, "done": False, "failing": False}


def emit(obj):
	if LOG:
		LOG.write(json.dumps(obj) + "\n")
		LOG.flush()


def args4():
	"""The first four integer arguments at a function's first instruction (x86-64 or AArch64)."""
	arch = gdb.selected_frame().architecture().name()
	regs = ("$rdi", "$rsi", "$rdx", "$rcx") if "x86" in arch or "i386" in arch else ("$x0", "$x1", "$x2", "$x3")
	return [int(gdb.parse_and_eval(r)) & 0xFFFFFFFFFFFFFFFF for r in regs]


def callers(depth=16):
	out = []
	f = gdb.selected_frame().older()
	while f is not None and len(out) < depth:
		out.append(f.name() or "?")
		f = f.older()
	return out


def kill():
	pid = gdb.selected_inferior().pid
	emit({"cut": state["ops"]})
	os.kill(pid, signal.SIGKILL)


class ArmBp(gdb.Breakpoint):
	def stop(self):
		state["calls"] += 1
		if state["calls"] != ARM_NTH or state["done"]:
			return False
		state["arm_pending"] = True
		return True


def close(ret):
	"""The window is over. True (stop) when the cut was due at its end."""
	state["armed"] = False
	state["done"] = True
	emit({"end": state["ops"], "ret": ret})
	if KILL_AT == state["ops"]:
		kill()
		return True
	return False


class UntilBp(gdb.Breakpoint):
	def stop(self):
		return False if state["done"] else close(None)


class DisarmBp(gdb.FinishBreakpoint):
	def stop(self):
		try:
			rv = int(self.return_value) if self.return_value is not None else None
		except gdb.error:
			rv = None
		return close(rv)

	def out_of_scope(self):
		pass


class OpBp(gdb.Breakpoint):
	def __init__(self, spec, kind):
		super().__init__(spec, internal=True)
		self.kind = kind

	def stop(self):
		if state["failing"] and FAIL_ALL:
			state["fail_pending"] = True
			return True
		if not state["armed"]:
			return False
		if state["ops"] == FAIL_AT and not state["failing"]:
			emit({"failed": state["ops"], "at": callers()})
			state["failing"] = state["fail_pending"] = True
			return True
		if state["ops"] == KILL_AT:
			kill()
			return True
		_dev, off, a2, a3 = args4()
		rec = {"op": state["ops"], "kind": self.kind, "off": off}
		if self.kind == "write":
			rec["len"] = a3
			rec["data"] = bytes(gdb.selected_inferior().read_memory(a2, a3)).hex()
		else:
			rec["len"] = a2
		rec["at"] = callers()
		emit(rec)
		state["ops"] += 1
		return False


gdb.execute("set pagination off")
gdb.execute("set confirm off")
gdb.execute("handle all nostop noprint pass")
if ARM:
	ArmBp(ARM, internal=True)
elif FLASH and PRE:
	shutil.copyfile(FLASH, PRE)
if UNTIL:
	UntilBp(UNTIL, internal=True)
OpBp("*flash_sim_write", "write")
OpBp("*flash_sim_erase", "erase")
gdb.execute("run")
while gdb.selected_inferior().pid != 0:
	if state.pop("arm_pending", False):
		state["armed"] = True
		if FLASH and PRE:
			shutil.copyfile(FLASH, PRE)
		emit({"armed": ARM, "call": state["calls"]})
		if not UNTIL:
			DisarmBp(gdb.newest_frame(), internal=True)
	if state.pop("fail_pending", False):
		gdb.execute("return (int)-5", to_string=True)
	try:
		gdb.execute("continue")
	except gdb.error:
		break
emit({"exit": True, "ops": state["ops"], "armed_calls": state["calls"]})
