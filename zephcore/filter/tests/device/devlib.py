# SPDX-License-Identifier: MIT
"""Shared by check.py and shadow.py: the repeater console, the two kinds of target (a native_sim
process or a board on a serial port), the filter_native model, and the recorded sessions.

Standard library only. pyserial is used when it is importable; otherwise a serial port is opened as a
tty with termios.
"""

import os
import pathlib
import re
import select
import signal
import struct
import subprocess
import sys
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[3]
sys.path.insert(0, str(REPO / "zephcore" / "filter" / "tests" / "oracle"))
sys.path.insert(0, str(REPO / "zephcore" / "filter" / "tests" / "differential"))

import cfgcodec  # noqa: E402  (the saved file's version 7 part)
import oracle_client  # noqa: E402  (escaping, packet and group-payload builders)
import sessions  # noqa: E402  (recorded session files)

esc = oracle_client.esc
unesc = oracle_client.unesc

PUBLIC_PSK_HEX = "8b3387e9c5cdea6ac9e5edbaa115cd72"
SAVE_DELAY_S = 3.0          # RepeaterFilter.cpp PACKET_FILTER_SAVE_DELAY_MS
REBOOT_DELAY_S = 2.0        # CommonCLI::scheduleReboot
CONSOLE_LINE_MAX = 255      # server_main_common.cpp CLI_LINE_BUF_SIZE - 1
FILTER_FILE = "/repeater/jfilter"      # inside the LittleFS volume (/lfs/repeater/jfilter)
PREV_FILE = "/repeater/filter_cfg"     # the file of 1.18.3-f1 to 1.19.0-f1, moved at boot, then deleted
LEGACY_FILE = "/repeater/filter"       # the file of f1 and f2, moved at boot; upstream's FwdFilter table since 1.18.3
WORD = "filter"             # the filter's command word (FilterCli.h FILTER_CLI_WORD); 1.19.1-f1 used `jfilter`


class LinkClosed(Exception):
    """The console went away (process exit, USB re-enumeration)."""


class CheckError(Exception):
    """The target did not behave as the console protocol says; not a filter verdict."""


# ---------------------------------------------------------------- logging

class RunLog:
    """Everything sent and received, with wall-clock offsets: the file a failure report needs."""

    def __init__(self, path):
        self.path = path
        self.t0 = time.monotonic()
        self.f = open(path, "w", encoding="utf-8", errors="backslashreplace") if path else None
        self.lock = threading.Lock()

    def now(self):
        return time.monotonic() - self.t0

    def write(self, kind, text):
        if not self.f:
            return
        with self.lock:
            self.f.write("%9.3f %-5s %s\n" % (self.now(), kind, text))
            self.f.flush()

    def note(self, text):
        self.write("note", text)

    def close(self):
        if self.f:
            self.f.close()
            self.f = None


def show(b):
    """Bytes for a log line: printable ASCII as is, everything else escaped."""
    return esc(b)


# ---------------------------------------------------------------- links

class TtyLink:
    """A pseudo-terminal or serial device opened raw with termios (no pyserial needed)."""

    def __init__(self, path, baud=None):
        import termios
        import tty
        self.fd = os.open(path, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
        tty.setraw(self.fd)
        attrs = termios.tcgetattr(self.fd)
        attrs[2] |= termios.CLOCAL | termios.CREAD
        attrs[2] &= ~termios.HUPCL
        if baud:
            speed = getattr(termios, "B%d" % baud, None)
            if speed is None:
                raise CheckError("baud %d not supported by termios here" % baud)
            attrs[4] = attrs[5] = speed
        termios.tcsetattr(self.fd, termios.TCSANOW, attrs)

    def read(self, timeout):
        try:
            r, _, _ = select.select([self.fd], [], [], max(0.0, timeout))
        except (OSError, ValueError):
            raise LinkClosed()
        if not r:
            return b""
        try:
            data = os.read(self.fd, 4096)
        except BlockingIOError:
            return b""
        except OSError:
            raise LinkClosed()
        if not data:
            raise LinkClosed()
        return data

    def write(self, data):
        view = memoryview(data)
        while view:
            try:
                n = os.write(self.fd, view)
            except BlockingIOError:
                select.select([], [self.fd], [], 1.0)
                continue
            except OSError:
                raise LinkClosed()
            view = view[n:]

    def close(self):
        try:
            os.close(self.fd)
        except OSError:
            pass


class PySerialLink:
    def __init__(self, path, baud):
        import serial
        self.mod = serial
        self.s = serial.Serial(path, baud or 115200, timeout=0, write_timeout=5)

    def read(self, timeout):
        end = time.monotonic() + timeout
        while True:
            try:
                n = self.s.in_waiting
                if n:
                    return self.s.read(n)
            except (OSError, self.mod.SerialException):
                raise LinkClosed()
            if time.monotonic() >= end:
                return b""
            time.sleep(0.005)

    def write(self, data):
        try:
            self.s.write(data)
            self.s.flush()
        except (OSError, self.mod.SerialException):
            raise LinkClosed()

    def close(self):
        try:
            self.s.close()
        except Exception:
            pass


def open_serial(path, baud):
    try:
        import serial  # noqa: F401
    except ImportError:
        return TtyLink(path, baud)
    return PySerialLink(path, baud)


# ---------------------------------------------------------------- console

# A Zephyr log record ("[00:00:01.560,000] <inf> module: text", or "[00001234]" with unformatted
# timestamps), with or without colour codes. With
# CONFIG_LOG_BACKEND_UART the records share the console with the CLI and can arrive in the middle of
# an echoed command; a record always runs to the end of its line.
LOG_REC = re.compile(rb"\[(?:\d{2}:\d{2}:\d{2}\.\d{3},\d{3}|\d{8})\] (?:\x1b\[[0-9;]*m)?<(?:inf|wrn|err|dbg)> "
                     rb"[^\n]*\n")
# helpers/PacketLog.h and RepeaterMesh::logRxRaw() lines (CONFIG_ZEPHCORE_PACKET_LOGGING): printk, always
# at column 0 (zc_console_line_start), "<datetime> RAW: <HEX>" or "<datetime>: RX|TX, len=...".
PKT_LINE = re.compile(rb"[^\r\n]* RAW: [0-9A-Fa-f]*\r?\n|"
                      rb"[^\r\n]*: (?:RX|TX), len=\d+ \(type=\d+, route=[FD], payload_len=\d+\)[^\r\n]*\r?\n")
ANSI = re.compile(r"\x1b\[[0-9;]*m")


class Reply:
    def __init__(self, cmd):
        self.cmd = cmd
        self.text = None      # reply bytes after "  -> ", None when the console printed none
        self.stray = b""      # anything else that arrived (not echo, not reply, not a log record)
        self.logs = []        # log records seen while the command ran, decoded, colour stripped
        self.t_sent = 0.0
        self.t_reply = None   # when the reply's line end arrived
        self.t_done = 0.0
        self.off_echo = None  # console-text offsets of the echo's and the reply's line ends
        self.off_reply = None

    @property
    def s(self):
        return None if self.text is None else self.text.decode("latin-1")


class Console:
    """The repeater's serial CLI (server_main_common.cpp): each byte echoed, then on Enter "\\r\\n",
    then "  -> <reply>\\r\\n" when the reply is not empty. No prompt.

    Log records and packet-log lines are taken out of the stream; each packet line keeps its position
    (the console-text offset it arrived at) so it can be ordered against command replies."""

    def __init__(self, link, log, reply_timeout=3.0, quiet=0.15):
        self.link = link
        self.log = log
        self.reply_timeout = reply_timeout
        self.quiet = quiet
        self.raw = b""        # received, not yet a complete line
        self.clean = b""      # console text not yet consumed
        self.consumed = 0     # console-text bytes consumed so far (offset of clean[0])
        self.col0 = True      # the console text so far ends at a line start
        self.logs = []        # (monotonic, text) of every log record seen on this console
        self.packets = []     # (offset, monotonic, text) of every packet-log line

    def _feed(self, data):
        self.log.write("recv", show(data))
        self.raw += data
        self._split(final=False)

    def _text(self, b):
        if b:
            self.clean += b
            self.col0 = b.endswith(b"\n")

    def _split(self, final):
        while True:
            nl = self.raw.find(b"\n")
            if nl < 0:
                break
            line, self.raw = self.raw[:nl + 1], self.raw[nl + 1:]
            m = LOG_REC.search(line)
            if m:
                self.logs.append((time.monotonic(), ANSI.sub("", m.group(0).decode("latin-1")).rstrip("\r\n")))
                self._text(line[:m.start()])
                continue
            if self.col0 and PKT_LINE.fullmatch(line):
                self.packets.append((self.consumed + len(self.clean), time.monotonic(),
                                     line.rstrip(b"\r\n").decode("latin-1")))
                continue
            self._text(line)
        if final:
            self._text(self.raw)
            self.raw = b""

    def pump(self, timeout):
        data = self.link.read(timeout)
        if data:
            self._feed(data)
        return bool(data)

    def _take(self, n):
        out, self.clean = self.clean[:n], self.clean[n:]
        self.consumed += n
        return out

    def drain(self, quiet=None, limit=5.0):
        """Read until the console has been quiet for `quiet` seconds; returns the console text."""
        quiet = self.quiet if quiet is None else quiet
        end = time.monotonic() + limit
        while time.monotonic() < end and self.pump(quiet):
            pass
        self._split(final=True)
        return self._take(len(self.clean))

    def _wait_for(self, pred, timeout):
        end = time.monotonic() + timeout
        while not pred():
            left = end - time.monotonic()
            if left <= 0:
                return False
            self.pump(min(left, 0.05))
        return True

    def send_raw(self, data):
        self.log.write("send", show(data))
        self.link.write(data)

    def cmd(self, line, timeout=None, expect_reply=True):
        """Type one line and return its Reply. Without expect_reply, an absent reply costs 0.5 s."""
        if isinstance(line, str):
            line = line.encode("latin-1")
        if any(b in line for b in (0, 8, 10, 13, 127)) or len(line) > CONSOLE_LINE_MAX:
            raise CheckError("not typeable on the console: %r" % line)
        timeout = self.reply_timeout if timeout is None else timeout
        stray = self.drain(quiet=0.02, limit=0.5)
        r = Reply(line)
        r.stray = stray
        nlogs = len(self.logs)
        r.t_sent = time.monotonic()
        self.send_raw(line + b"\r")
        head = line + b"\r\n"
        # the echo (reprinted whole if a packet line cut it), then the newline process_cli_commands()
        # prints before running the command
        if not self._wait_for(lambda: head in self.clean, timeout):
            self._split(final=True)
            raise CheckError("no echo for %r; console had %r" % (line, self.clean[-200:]))
        i = self.clean.index(head)
        r.stray += self._take(i)
        self._take(len(head))
        r.off_echo = self.consumed
        # "  -> <reply>\r\n", or nothing for an empty reply
        self._wait_for(lambda: b"\r\n" in self.clean or (self.clean and not b"  -> ".startswith(self.clean[:5])),
                       timeout if expect_reply else 0.5)
        if self.clean.startswith(b"  -> ") and b"\r\n" in self.clean:
            end = self.clean.find(b"\r\n")
            r.text = self._take(end + 2)[5:end]
            r.off_reply = self.consumed
            r.t_reply = time.monotonic()
        r.stray += self.drain(quiet=self.quiet)
        r.t_done = time.monotonic()
        r.logs = [t for _, t in self.logs[nlogs:]]
        self.log.write("reply", "%s -> %s%s" % (show(line), "(none)" if r.text is None else show(r.text),
                                                 (" STRAY " + show(r.stray)) if r.stray else ""))
        return r

    def close(self):
        self.link.close()


# ---------------------------------------------------------------- targets

BANNER = b"=== ZephCore Repeater ==="


class NativeTarget:
    """The native_sim build as a process. Its flash is a file, so a restart is a power cycle and the
    LittleFS volume can be read and damaged while the process is stopped (lfsimg)."""

    kind = "native"

    def __init__(self, exe, workdir, log, lfsimg, inject=False, flash_name="flash.bin"):
        self.exe = str(exe)
        self.workdir = pathlib.Path(workdir)
        self.workdir.mkdir(parents=True, exist_ok=True)
        self.log = log
        self.lfsimg = str(lfsimg) if lfsimg else None
        self.inject = inject
        self.flash = self.workdir / flash_name
        self.rx_path = self.workdir / "inject-rx.txt"
        self.tx_path = self.workdir / "inject-tx.txt"
        self.proc = None
        self.console = None
        self.out = []            # (monotonic, line) of the process's stdout (its log backend)
        self.out_lock = threading.Lock()
        self.boots = 0
        self.t_boot = 0.0

    # -- process

    def _reader(self, proc):
        for raw in proc.stdout:
            line = ANSI.sub("", raw.decode("latin-1")).rstrip("\r\n")
            with self.out_lock:
                self.out.append((time.monotonic(), line))
            self.log.write("proc", line)

    def boot(self, erase_flash=False):
        """Start the process (a power-on) and return the console once the CLI loop runs."""
        self.stop()
        if erase_flash and self.flash.exists():
            self.flash.unlink()
        # --wait_uart: the PTY driver drops what the firmware writes before a client opens the PTY
        args = [self.exe, "--flash=%s" % self.flash, "--wait_uart"]
        if self.inject:
            self.rx_path.write_bytes(b"")
            if not self.tx_path.exists():
                self.tx_path.write_bytes(b"")
            args += ["--lora-inject-rx=%s" % self.rx_path, "--lora-inject-tx=%s" % self.tx_path]
        self.log.note("boot: %s" % " ".join(args))
        mark = len(self.out)
        self.proc = subprocess.Popen(args, cwd=str(self.workdir), stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        self.t_boot = time.monotonic()
        self.boots += 1
        threading.Thread(target=self._reader, args=(self.proc,), daemon=True).start()
        pty = None
        end = time.monotonic() + 20
        while pty is None and time.monotonic() < end:
            with self.out_lock:
                for _, line in self.out[mark:]:
                    m = re.search(r"connected to pseudotty: (/dev/pts/\d+)", line)
                    if m:
                        pty = m.group(1)
            if self.proc.poll() is not None:
                raise CheckError("native process exited at boot (%s)" % self.proc.returncode)
            time.sleep(0.01)
        if pty is None:
            raise CheckError("no pseudotty line from the native process")
        self.console = Console(TtyLink(pty), self.log, reply_timeout=3.0, quiet=0.08)
        # ready: the event-loop log line (logging builds) or the console banner (CONFIG_LOG=n builds)
        end = time.monotonic() + 20
        while True:
            if any("starting event-driven loop" in l for _, l in self.out_since(mark)):
                break
            if BANNER in self.console.clean:
                break
            if time.monotonic() > end or self.proc.poll() is not None:
                raise CheckError("native firmware did not reach its event loop")
            self.console.pump(0.05)
        self.console.drain(quiet=0.2)
        return self.console

    def stop(self):
        """Power cut: SIGKILL, nothing in RAM survives. The flash file is mmap()ed, so every write
        the firmware made is in it."""
        if self.console:
            self.console.close()
            self.console = None
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait()
        self.proc = None

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def wait_exit(self, timeout):
        """For `reboot`/`erase`: the native_sim reboot stub exits the process."""
        if not self.proc:
            return True
        try:
            self.proc.wait(timeout)
        except subprocess.TimeoutExpired:
            return False
        if self.console:
            self.console.close()
            self.console = None
        return True

    def uptime_s(self):
        return time.monotonic() - self.t_boot

    # -- process log

    def out_mark(self):
        with self.out_lock:
            return len(self.out)

    def out_since(self, mark):
        with self.out_lock:
            return list(self.out[mark:])

    def wait_out(self, needle, mark, timeout):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            for _, line in self.out_since(mark):
                if needle in line:
                    return True
            if self.proc is None or self.proc.poll() is not None:
                return False
            time.sleep(0.01)
        return False

    @staticmethod
    def log_uptime_ms(line):
        m = re.match(r"\[(\d+):(\d+):(\d+)\.(\d+),(\d+)\]", line)
        if not m:
            return None
        h, mi, s, ms, us = (int(x) for x in m.groups())
        return ((h * 60 + mi) * 60 + s) * 1000 + ms + us / 1000.0

    def saves_since(self, mark):
        """Uptime (ms) of every "Saved filter" log line since mark: one per committed write."""
        return [self.log_uptime_ms(l) for _, l in self.out_since(mark) if "Saved filter to" in l]

    # -- flash image (process stopped)

    def _img(self, *args, data=None):
        if self.alive():
            raise CheckError("flash image accessed while the firmware runs")
        r = subprocess.run([self.lfsimg, str(self.flash)] + list(args), input=data,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return r

    def file_get(self, path=FILTER_FILE):
        r = self._img("get", path)
        if r.returncode == 2:
            return None
        if r.returncode != 0:
            raise CheckError("lfsimg get %s: %s" % (path, r.stderr.decode()))
        return r.stdout

    def file_put(self, data, path=FILTER_FILE):
        r = self._img("put", path, data=data)
        if r.returncode != 0:
            raise CheckError("lfsimg put %s: %s" % (path, r.stderr.decode()))

    def file_rm(self, path=FILTER_FILE):
        r = self._img("rm", path)
        if r.returncode != 0:
            raise CheckError("lfsimg rm %s: %s" % (path, r.stderr.decode()))

    def ls(self):
        r = self._img("ls")
        return r.stdout.decode()

    def df(self):
        r = self._img("df")
        return dict(kv.split("=") for kv in r.stdout.decode().split())

    # -- injected radio traffic

    def inject_rx(self, wire, snr=8, rssi=-60):
        with open(self.rx_path, "a") as f:
            f.write("rx %s %d %d\n" % (wire.hex(), snr, rssi))
        self.log.write("inj", wire.hex())

    def inject_armed(self, wire, snr=8, rssi=-60, tries=8):
        """Inject until an armed receiver takes it (a real radio is deaf while it transmits, and so is
        lora_inject). Returns the radio-event index from which the reception's effects are read."""
        for _ in range(tries):
            n0 = len(self.radio_events())
            self.inject_rx(wire, snr, rssi)
            end = time.monotonic() + 1.0
            status = None
            while time.monotonic() < end and status is None:
                for ev in self.radio_events()[n0:]:
                    if ev[0] == "rx" and ev[2] == wire:
                        status = ev[3]
                time.sleep(0.02)
            if status == "ok":
                return n0
            time.sleep(0.4)
        raise CheckError("injected packet never reached an armed receiver")

    def radio_events(self):
        """(kind, uptime ms, bytes, status) per line of the injection log."""
        out = []
        if not self.tx_path.exists():
            return out
        for line in self.tx_path.read_text().splitlines():
            f = line.split()
            if len(f) >= 3:
                out.append((f[0], int(f[1]), bytes.fromhex(f[2]), f[3] if len(f) > 3 else ""))
        return out


class SerialTarget:
    """A board on a serial port. Restarts are the `reboot` command; flash is not accessible."""

    kind = "serial"

    def __init__(self, port, baud, log, reconnect_s=30.0):
        self.port = port
        self.baud = baud
        self.log = log
        self.reconnect_s = reconnect_s
        self.console = None

    def boot(self, erase_flash=False):
        if erase_flash:
            raise CheckError("cannot erase a serial target's flash from here")
        return self.connect()

    def connect(self):
        end = time.monotonic() + self.reconnect_s
        last = None
        while time.monotonic() < end:
            try:
                link = open_serial(self.port, self.baud)
                break
            except Exception as e:  # the port is absent while the board re-enumerates
                last = e
                time.sleep(0.5)
        else:
            raise CheckError("could not open %s: %s" % (self.port, last))
        self.console = Console(link, self.log, reply_timeout=4.0, quiet=0.3)
        self.console.drain(quiet=0.5, limit=10)
        # backspaces clear any half-typed line without dispatching it
        self.console.send_raw(b"\x7f" * 64)
        self.console.drain(quiet=0.3)
        return self.console

    def stop(self):
        if self.console:
            self.console.close()
            self.console = None

    def alive(self):
        return self.console is not None

    def reboot(self, settle_s=4.0):
        """Send `reboot`, wait for the port to go and come back."""
        r = self.console.cmd("reboot")
        if r.s != "OK - rebooting":
            raise CheckError("reboot answered %r" % r.s)
        end = time.monotonic() + REBOOT_DELAY_S + 3.0
        try:
            while time.monotonic() < end:
                self.console.pump(0.1)
        except LinkClosed:
            pass
        self.stop()
        time.sleep(settle_s)
        return self.connect()


# ---------------------------------------------------------------- filter_native

class FilterNative:
    """ZephCore's filter on its host mesh core behind the oracle protocol (tests/differential)."""

    def __init__(self, exe):
        self.exe = str(exe)
        self.p = subprocess.Popen([self.exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                  stderr=subprocess.DEVNULL)

    def raw(self, line):
        self.p.stdin.write(line.encode("ascii") + b"\n")
        self.p.stdin.flush()
        out = self.p.stdout.readline()
        if not out:
            raise CheckError("filter_native exited")
        return out.decode("ascii").rstrip("\n")

    def cli(self, text):
        """Reply bytes of `filter <text>`, as the console would print them."""
        resp = self.raw("cli " + esc(text) if text else "cli")
        if not resp.startswith("ok"):
            raise CheckError("filter_native: %s" % resp)
        return unesc(resp[3:]) if len(resp) > 2 else b""

    def cfg(self):
        """The saved file, or None."""
        resp = self.raw("cfg get")
        if resp == "ok none":
            return None
        return bytes.fromhex(resp.split("hex=", 1)[1]) if "hex=" in resp else b""

    def load(self, data):
        """Power cycle with `data` as the saved file."""
        self.raw("cfg put" + (" " + data.hex() if data else ""))
        self.raw("reboot")

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(5)
        except Exception:
            self.p.kill()


def read_caps(ask):
    """What a build holds, as its replies show it: (rules, channels, dead-pair slots, spam scorer 0 or 1), or
    None without a status line. ask(text) answers `filter <text>`. The size of the advert history is not shown."""
    p = parse_status(ask(""))
    pairs = re.search(r"; pairs \d+/(\d+); ", ask("deadpair") or "")
    if not p or not pairs:
        return None
    return p["max_rules"], p["max_chans"], int(pairs.group(1)), int((ask("spam") or "").startswith("spam "))


def filter_native_caps(exe):
    fn = FilterNative(exe)
    try:
        return read_caps(lambda text: fn.cli(text.encode()).decode("latin-1"))
    finally:
        fn.close()


def find_filter_native(explicit=None, caps=None):
    """A filter_native executable, from the paths given (one or a list) or tests/differential/build.py's
    default build directories; with caps, only one built at that capacity."""
    if isinstance(explicit, (str, pathlib.Path)):
        explicit = [explicit]
    cands = [pathlib.Path(c) for c in (explicit or [])]
    cands += sorted((REPO / "build-filter-tests").glob("native*/filter_native"))
    for c in cands:
        if c.exists() and (caps is None or filter_native_caps(c) == tuple(caps)):
            return c
    return None


# ---------------------------------------------------------------- recorded sessions

SESSION_DIR = REPO / "zephcore" / "filter" / "tests" / "differential" / "sessions"
# Commands that only read state, or only move the protocol's clock or node key: with no packet
# received yet, none of them changes what a `cli` command answers.
PASSIVE = {"version", "selftest", "dump", "time", "adv", "loop", "flush", "self"}


def cli_line(text):
    """The console line of a command: the word, then a space and `text` (bytes) if any."""
    return WORD.encode() + ((b" " + text) if text else b"")


def typeable(text):
    line = cli_line(text)
    return not any(b in line for b in (0, 8, 10, 13, 127)) and len(line) <= CONSOLE_LINE_MAX


def session_prefix(entries):
    """The leading part of a session that depends only on `cli` (and `region`) commands.

    Returns (steps, stop) where steps are ("cli", text bytes, expected reply bytes, tag) or
    ("region", name bytes) and stop says why the prefix ended ("end" for the whole session)."""
    steps = []
    for e in entries:
        if e.kind != "cmd":
            continue
        verb, _, rest = e.text.partition(" ")
        resp = e.expect[1] if e.expect else e.ref
        tag = e.expect[0] if e.expect else None
        if resp is not None and resp.startswith("err"):
            continue               # refused by the protocol: changed nothing
        if verb in PASSIVE:
            continue
        if verb in ("cfg", "fs") and rest.split(" ")[0] in ("get", "ls"):
            continue
        if verb == "region":
            if resp is not None and resp.startswith("ok"):
                steps.append(("region", unesc(rest)))
            continue
        if verb == "cli":
            if resp is None:
                continue
            text = unesc(rest)
            if not typeable(text):
                return steps, "a command the console cannot carry (%s)" % e.text[:40]
            expected = unesc(resp[3:]) if len(resp) > 2 else b""
            steps.append(("cli", text, expected, tag))
            continue
        return steps, verb if verb != "cfg" and verb != "fs" else "%s %s" % (verb, rest.split(" ")[0])
    return steps, "end"


def all_sessions():
    return sorted(SESSION_DIR.rglob("*.session"))


def session_capacity(entries, where):
    """The capacity a session was recorded at (its `#! capacity` line), as read_caps() gives it."""
    rules, chans, _, slots, spam = sessions.declared_capacity(entries, where)
    return rules, chans, slots, spam


# ---------------------------------------------------------------- filter console helpers

# Up to 1.19.1-f1 the cache had a size: "cache 0/512".
STATUS_RE = re.compile(r"^(on|off); rules (\d+)/(\d+); chans (\d+)/(\d+); ratelimit advert (\d+)h; "
                       r"cache (\d+)(?:/\d+)?; limiter (\d+); aborted (\d+)$")
SPAM_RE = re.compile(r"^spam (off|shadow|drop); threshold (\d+); scored (\d+); flagged (\d+); dropped (\d+)"
                     r"(?:; (warming up \d+h|warmed up))?$")
SPAM_DEFAULT = ("off", 80)
CHAN_RE = re.compile(r"(\d+):(.*?):([0-9A-F]{2})(?= \d+:|; next=\d+$|$)")


def parse_status(s):
    m = STATUS_RE.match(s or "")
    if not m:
        return None
    g = m.groups()
    return {"on": g[0] == "on", "rules": int(g[1]), "max_rules": int(g[2]), "chans": int(g[3]),
            "max_chans": int(g[4]), "hours": int(g[5]), "cache": int(g[6]), "limiter": int(g[7]),
            "aborted": int(g[8])}


def parse_chans(s):
    """`filter chan list` -> [(index, name, tag)], and the next index if the list continues."""
    s = s or ""
    nxt = None
    m = re.search(r"; next=(\d+)$", s)
    if m:
        nxt = int(m.group(1))
    return [(int(a), b, c) for a, b, c in CHAN_RE.findall(s)], nxt


def all_lines(con, first):
    """Every line of a paginated `filter list` / `filter chan list`."""
    out = []
    start = 0
    for _ in range(64):
        r = con.cmd("%s %d" % (first, start) if start else first)
        text = r.s or ""
        if first.endswith("chan list"):
            items, nxt = parse_chans(text)
            out += ["%d:%s:%s" % it for it in items]
            if nxt is None:
                return out
            start = nxt
        else:
            lines = text.split("\n")
            if lines and lines[-1] == "...":
                lines = lines[:-1]
                out += lines
                start = int(lines[-1].split(":", 1)[0]) + 1
            else:
                return out + lines
    raise CheckError("listing does not end")


def spam_setting(reply):
    """(mode, threshold) of a `filter spam` reply; the defaults when the build has no scorer."""
    m = SPAM_RE.match(reply or "")
    return (m.group(1), int(m.group(2))) if m else SPAM_DEFAULT


def filter_snapshot(con, word=WORD):
    """The whole persisted state as the console shows it (counters excluded); `word` is the firmware's
    command word. A build without dead pairs or without the spam scorer shows their defaults."""
    st = con.cmd(word).s
    p = parse_status(st)
    rules = all_lines(con, word + " list")
    chans = all_lines(con, word + " chan list")
    return {"on": p and p["on"], "hours": p and p["hours"], "rules": rules, "chans": chans,
            "deadpair": (con.cmd(word + " deadpair").s or "").startswith("on; pairs "),
            "spam": spam_setting(con.cmd(word + " spam").s), "status": st}


# ---------------------------------------------------------------- the saved file (FilterCodec.h)

IV_LO_INC, IV_HI_INC, IV_LO_ANY, IV_HI_ANY, IV_SET = 1, 2, 4, 8, 16


def ext_wrap(body, magic=cfgcodec.EXT_MAGIC, version=cfgcodec.EXT_VERSION):
    """An extension block around any body, also one cfgcodec.ext_block() cannot make."""
    out = magic + bytes([version]) + struct.pack("<H", len(body)) + body
    return out + struct.pack("<H", cfgcodec.crc16(out))


def settings_block(deadpair=False, spam=SPAM_DEFAULT, rules=()):
    """The extension block for these settings, empty when all are the defaults. rules: cfgcodec.ext_rule_field()
    arguments (index, enabled, src bytes, rssi) of each rule with src= or rssi=."""
    fields = [(cfgcodec.EXT_DEADPAIR, b"\1")] if deadpair else []
    if spam != SPAM_DEFAULT:
        fields.append((cfgcodec.EXT_SPAM, bytes([("off", "shadow", "drop").index(spam[0]), spam[1]])))
    fields += [(cfgcodec.EXT_RULE, cfgcodec.ext_rule_field(*r)) for r in rules]
    return cfgcodec.ext_block(fields) if fields else b""


def rule_ext(line):
    """A `filter list` line's rule for settings_block(), or None when it has neither src= nor rssi=."""
    idx, _, body = line.partition(": ")
    body = re.split(r" (?:region|sender|text)=", body)[0]      # printed after both; may hold anything
    src = re.search(r" src=([0-9A-F,]+)", body)
    iv = re.search(r" rssi=([\[(])([^,]+),([^\])]+)([\])])", body)
    if not src and not iv:
        return None
    rssi = None
    if iv:
        flags = (iv.group(1) == "[") * IV_LO_INC | (iv.group(4) == "]") * IV_HI_INC
        flags |= (iv.group(2) == "*") * IV_LO_ANY | (iv.group(3) == "*") * IV_HI_ANY
        rssi = tuple(0 if v == "*" else int(v) for v in iv.group(2, 3)) + (flags or IV_SET,)
    return (int(idx), not body.startswith("disabled "),
            bytes.fromhex(src.group(1).replace(",", "")) if src else b"", rssi)


def file_errors(data, snap):
    """How a saved file differs from what a filter_snapshot() says it holds: header, extension block, and the
    rule that a rule with src= or rssi= is disabled in its version 7 record."""
    if not data or len(data) < cfgcodec.HEADER_BYTES:
        return ["no filter file"]
    rules = [] if snap["rules"] == ["no rules"] else snap["rules"]
    v7, ext = cfgcodec.split(data)
    out = []
    want = cfgcodec.header(7, int(snap["on"]), len(rules), len(snap["chans"]), snap["hours"])
    if v7[:cfgcodec.HEADER_BYTES] != want:
        return ["header %s, want %s" % (v7[:cfgcodec.HEADER_BYTES].hex(), want.hex())]
    cut = any(r.endswith("..") for r in rules)                # a rule too long for a listing: conditions not shown
    exts = [rule_ext(r) for r in rules]
    for i, r in enumerate(rules):
        on = v7[cfgcodec.HEADER_BYTES + i * cfgcodec.RULE_RECORD]
        if on != int(exts[i] is None and ": disabled " not in r[:14]) and not r.endswith(".."):
            out.append("rule %d: enabled byte %d in its record: %r" % (i, on, r))
    want = settings_block(snap["deadpair"], snap["spam"], [e for e in exts if e])
    if ext != want and not cut:
        out.append("extension block %s, want %s" % (ext.hex() or "none", want.hex() or "none"))
    return out


def fresh_diff(snap):
    """How a snapshot differs from a fresh node's filter (off, PARITY #13; no rules; only Public; window 0; dead
    pairs and spam scorer off, threshold 80), one reason per difference; empty when fresh."""
    out = []
    if snap["on"] is None:
        out.append("`filter` gave no status line (%r)" % snap["status"])
    elif snap["on"]:
        out.append("the filter is on (as a board that ran 1.18.2-zephcore-f1 saves at its first boot, or "
                   "because `filter on` was typed)")
    if snap["hours"]:
        out.append("advert window %dh" % snap["hours"])
    if snap["rules"] != ["no rules"]:
        out.append("%d rule(s)" % len(snap["rules"]))
    if snap["chans"] != ["0:Public:11"]:
        out.append("channels %s, not only 0:Public:11" % (" ".join(snap["chans"]) or "none"))
    if snap["deadpair"]:
        out.append("dead-pair back-off on")
    if snap["spam"] != SPAM_DEFAULT:
        out.append("spam scorer %s, threshold %d" % snap["spam"])
    return out


def is_fresh(snap):
    return not fresh_diff(snap)


def reset_fresh(con):
    """Put the filter in a fresh node's state with commands only (no erase), the filter off. Returns the
    replies."""
    out = [con.cmd("filter clear").s]
    for _ in range(40):
        items, _ = parse_chans(con.cmd("filter chan list").s)
        if not items:
            break
        name = items[-1][1]
        out.append(con.cmd('filter chan del "%s"' % name if " " in name else "filter chan del %s" % name).s)
    out.append(con.cmd("filter chan add Public %s" % PUBLIC_PSK_HEX).s)
    for c in ("ratelimit advert 0", "off", "ratelimit clear", "deadpair off", "deadpair clear", "spam off",
              "spam threshold %d" % SPAM_DEFAULT[1], "spam reset", "stats reset"):
        out.append(con.cmd("filter " + c).s)
    return out
