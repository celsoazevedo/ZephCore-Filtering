# SPDX-License-Identifier: MIT
"""Firmware nodes of the mesh simulation: native_sim processes with the lora_inject radio.

Repeater: the repeater build, driven over its PTY console (devlib.Console).
Companion: the companion build, driven over its TCP companion protocol (docs/LINUX_NATIVE.md), as an
app would.
"""

import pathlib
import queue
import re
import shutil
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "device"))

import devlib  # noqa: E402

ANSI = re.compile(r"\x1b\[[0-9;]*m")


class NodeError(Exception):
    pass


class FwNode:
    def __init__(self, name, exe, workdir, seed, log):
        self.name = name
        self.exe = str(exe)
        self.workdir = pathlib.Path(workdir)
        self.seed = seed
        self.log = log
        self.flash = self.workdir / "flash.bin"
        self.rx_path = self.workdir / "rx.txt"
        self.tx_path = self.workdir / "tx.txt"
        self.proc = None
        self.out = []
        self.out_lock = threading.Lock()
        self.outfile = None

    def fresh(self):
        if self.workdir.exists():
            shutil.rmtree(self.workdir)
        self.workdir.mkdir(parents=True)
        self.tx_path.write_bytes(b"")
        self.rx_path.write_bytes(b"")

    def _reader(self, proc):
        for raw in proc.stdout:
            line = ANSI.sub("", raw.decode("latin-1")).rstrip("\r\n")
            with self.out_lock:
                self.out.append((time.monotonic(), line))
            if self.outfile:
                self.outfile.write(line + "\n")
                self.outfile.flush()

    def start(self, extra=()):
        self.rx_path.write_bytes(b"")
        args = [self.exe, "--flash=%s" % self.flash, "--seed=%d" % self.seed,
                "--lora-inject-rx=%s" % self.rx_path, "--lora-inject-tx=%s" % self.tx_path] + list(extra)
        self.log.note("%s start: %s" % (self.name, " ".join(args)))
        if self.outfile is None:
            self.outfile = open(self.workdir / "stdout.log", "a")
        self.mark0 = self.out_mark()
        self.proc = subprocess.Popen(args, cwd=str(self.workdir), stdout=subprocess.PIPE,
                                     stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        threading.Thread(target=self._reader, args=(self.proc,), daemon=True).start()

    def stop(self):
        if self.proc and self.proc.poll() is None:
            self.proc.send_signal(signal.SIGKILL)
            self.proc.wait()
        self.proc = None

    def alive(self):
        return self.proc is not None and self.proc.poll() is None

    def out_mark(self):
        with self.out_lock:
            return len(self.out)

    def out_since(self, mark):
        with self.out_lock:
            return [l for _, l in self.out[mark:]]

    def wait_out(self, pattern, mark, timeout):
        rx = re.compile(pattern)
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            for l in self.out_since(mark):
                m = rx.search(l)
                if m:
                    return m
            if not self.alive():
                return None
            time.sleep(0.02)
        return None


class Repeater(FwNode):
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.console = None
        self.pub = None

    def start(self):
        super().start(["--wait_uart"])
        m = self.wait_out(r"connected to pseudotty: (/dev/pts/\d+)", self.mark0, 20)
        if not m:
            raise NodeError("%s: no pseudotty line" % self.name)
        self.console = devlib.Console(devlib.TtyLink(m.group(1)), self.log, reply_timeout=4.0, quiet=0.08)
        end = time.monotonic() + 20
        while not any("starting event-driven loop" in l for l in self.out_since(self.mark0)):
            if time.monotonic() > end or not self.alive():
                raise NodeError("%s did not reach its event loop" % self.name)
            self.console.pump(0.05)
        self.console.drain(quiet=0.2)
        r = self.cmd("get public.key")
        if not r or not r.startswith("> "):
            raise NodeError("%s: get public.key answered %r" % (self.name, r))
        self.pub = bytes.fromhex(r[2:].strip())
        return self

    def stop(self):
        if self.console:
            self.console.close()
            self.console = None
        super().stop()

    def cmd(self, line):
        r = self.console.cmd(line)
        return r.s

    @property
    def hash(self):
        return self.pub[:1].hex().upper()


# ---------------------------------------------------------------- companion protocol

CMD_APP_START = 0x01
CMD_SEND_TXT_MSG = 0x02
CMD_SEND_CHANNEL_TXT_MSG = 0x03
CMD_SET_DEVICE_TIME = 0x06
CMD_SEND_SELF_ADVERT = 0x07
CMD_SET_ADVERT_NAME = 0x08
CMD_ADD_UPDATE_CONTACT = 0x09
CMD_SYNC_NEXT_MESSAGE = 0x0A
CMD_RESET_PATH = 0x0D
CMD_DEVICE_QUERY = 0x16
CMD_SEND_LOGIN = 0x1A
CMD_GET_CONTACT_BY_KEY = 0x1E
CMD_SET_CHANNEL = 0x20

PACKET_OK = 0x00
PACKET_ERROR = 0x01
PACKET_CONTACT = 0x03
PACKET_SELF_INFO = 0x05
PACKET_SENT = 0x06
PACKET_NO_MORE_MSGS = 0x0A
PACKET_DEVICE_INFO = 0x0D
PACKET_CONTACT_MSG_V3 = 0x10
PACKET_CHANNEL_MSG_V3 = 0x11

PUSH_SEND_CONFIRMED = 0x82
PUSH_MSG_WAITING = 0x83
PUSH_LOGIN_SUCCESS = 0x85
PUSH_LOGIN_FAIL = 0x86

TXT_TYPE_PLAIN = 0
TXT_TYPE_CLI_DATA = 1


class Companion(FwNode):
    """A companion firmware and the app side of its TCP protocol."""

    def __init__(self, name, exe, workdir, seed, log, port, node_name):
        super().__init__(name, exe, workdir, seed, log)
        self.port = port
        self.node_name = node_name
        self.sock = None
        self.resp = queue.Queue()
        self.pushes = []
        self.push_lock = threading.Lock()
        self.inbox = []          # ("chan", ch_idx, path_len, text) | ("dm", prefix, txt_type, text)
        self.pub = None

    def start(self):
        super().start()
        m = self.wait_out(r"TCP companion transport listening on :%d|bind\(%d\) failed" % (self.port, self.port),
                          self.mark0, 20)
        if not m or "failed" in m.group(0):
            raise NodeError("%s: TCP transport did not start (%s); is port %d free?"
                            % (self.name, m.group(0) if m else "no log line", self.port))
        end = time.monotonic() + 10
        while True:
            try:
                self.sock = socket.create_connection(("127.0.0.1", self.port), timeout=2)
                break
            except OSError:
                if time.monotonic() > end:
                    raise NodeError("%s: cannot connect to port %d" % (self.name, self.port))
                time.sleep(0.2)
        self.sock.settimeout(None)
        threading.Thread(target=self._sock_reader, daemon=True).start()
        self.request(bytes([CMD_DEVICE_QUERY, 3]), want=PACKET_DEVICE_INFO)
        info = self.request(bytes([CMD_APP_START, 3]) + b"\0" * 6 + b"meshsim", want=PACKET_SELF_INFO)
        self.pub = info[4:36]
        self.ok(bytes([CMD_SET_DEVICE_TIME]) + struct.pack("<I", int(time.time())))
        self.ok(bytes([CMD_SET_ADVERT_NAME]) + self.node_name.encode())
        return self

    def stop(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None
        super().stop()

    def _sock_reader(self):
        buf = b""
        sock = self.sock
        while True:
            try:
                data = sock.recv(4096)
            except OSError:
                return
            if not data:
                return
            buf += data
            while len(buf) >= 3:
                if buf[0] != 0x3E:     # '>'
                    buf = buf[1:]
                    continue
                n = buf[1] | buf[2] << 8
                if len(buf) < 3 + n:
                    break
                frame, buf = buf[3:3 + n], buf[3 + n:]
                self.log.write("comp", "%s <- %s" % (self.name, frame.hex()))
                if frame and frame[0] >= 0x80:
                    with self.push_lock:
                        self.pushes.append((time.monotonic(), frame))
                else:
                    self.resp.put(frame)

    def send_frame(self, payload):
        self.log.write("comp", "%s -> %s" % (self.name, payload.hex()))
        self.sock.sendall(b"<" + struct.pack("<H", len(payload)) + payload)

    def request(self, payload, want=None, timeout=5.0):
        while not self.resp.empty():
            self.resp.get_nowait()
        self.send_frame(payload)
        try:
            f = self.resp.get(timeout=timeout)
        except queue.Empty:
            raise NodeError("%s: no response to %s" % (self.name, payload[:1].hex()))
        if want is not None and f[0] != want:
            raise NodeError("%s: %s answered %s" % (self.name, payload[:1].hex(), f.hex()))
        return f

    def ok(self, payload):
        return self.request(payload, want=PACKET_OK)

    # -- app actions

    def set_channel(self, idx, name, secret16):
        nb = name.encode()[:31]
        self.ok(bytes([CMD_SET_CHANNEL, idx]) + nb + b"\0" * (32 - len(nb)) + secret16)

    def send_channel(self, idx, text, ts=None):
        ts = int(time.time()) if ts is None else ts
        self.ok(bytes([CMD_SEND_CHANNEL_TXT_MSG, TXT_TYPE_PLAIN, idx]) + struct.pack("<I", ts) + text.encode())

    def advert(self, flood=True):
        self.ok(bytes([CMD_SEND_SELF_ADVERT, 1 if flood else 0]))

    def rename(self, name):
        self.node_name = name
        self.ok(bytes([CMD_SET_ADVERT_NAME]) + name.encode())

    def add_contact(self, pub, name, adv_type):
        nb = name.encode()[:31]
        frame = (bytes([CMD_ADD_UPDATE_CONTACT]) + pub + bytes([adv_type, 0, 0xFF]) + b"\0" * 64
                 + nb + b"\0" * (32 - len(nb)) + struct.pack("<I", 0))
        self.ok(frame)

    def reset_path(self, pub):
        self.ok(bytes([CMD_RESET_PATH]) + pub)

    def contact_path(self, pub):
        """(out_path_len, path bytes) the companion holds for a contact; out_path_len 255 = unknown (flood)."""
        f = self.request(bytes([CMD_GET_CONTACT_BY_KEY]) + pub, want=PACKET_CONTACT)
        plen = f[35]
        if plen == 0xFF:
            return plen, b""
        hs = (plen >> 6) + 1
        return plen, f[36:36 + (plen & 63) * hs]

    def send_dm(self, pub, text):
        f = self.request(bytes([CMD_SEND_TXT_MSG, TXT_TYPE_PLAIN, 0]) + struct.pack("<I", int(time.time()))
                         + pub[:6] + text.encode(), want=PACKET_SENT)
        return f[1] == 1, f[2:6]       # sent by flood, expected ack

    def push_mark(self):
        with self.push_lock:
            return len(self.pushes)

    def wait_push(self, code, mark, timeout):
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            with self.push_lock:
                for _, f in self.pushes[mark:]:
                    if f[0] == code:
                        return f
            time.sleep(0.05)
        return None

    def login(self, pub, password, timeout=15.0):
        """True on PUSH_CODE_LOGIN_SUCCESS, False on LOGIN_FAIL, None if nothing came back."""
        m = self.push_mark()
        self.request(bytes([CMD_SEND_LOGIN]) + pub + password.encode(), want=PACKET_SENT)
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            with self.push_lock:
                for _, f in self.pushes[m:]:
                    if f[0] == PUSH_LOGIN_SUCCESS and f[2:8] == pub[:6]:
                        return True
                    if f[0] == PUSH_LOGIN_FAIL and f[2:8] == pub[:6]:
                        return False
            time.sleep(0.05)
        return None

    def sync(self):
        """Drain the companion's message queue into self.inbox, as an app does on MSG_WAITING."""
        for _ in range(200):
            f = self.request(bytes([CMD_SYNC_NEXT_MESSAGE]))
            if f[0] == PACKET_NO_MORE_MSGS:
                return
            if f[0] == PACKET_CHANNEL_MSG_V3:
                self.inbox.append(("chan", f[4], f[5], f[11:].decode("utf-8", "replace")))
            elif f[0] == PACKET_CONTACT_MSG_V3:
                self.inbox.append(("dm", f[4:10], f[11], f[16:].decode("utf-8", "replace")))

    def cli(self, pub, command, timeout=15.0):
        """Send a CLI command to a logged-in server; the reply text, or None if none came back."""
        self.sync()
        n0 = len(self.inbox)
        mark = self.push_mark()
        self.request(bytes([CMD_SEND_TXT_MSG, TXT_TYPE_CLI_DATA, 0]) + struct.pack("<I", int(time.time()))
                     + pub[:6] + command.encode(), want=PACKET_SENT)
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if not self.wait_push(PUSH_MSG_WAITING, mark, min(1.0, max(0.0, end - time.monotonic()))):
                continue
            mark = self.push_mark()
            self.sync()
            for kind, pfx, ttype, text in self.inbox[n0:]:
                if kind == "dm" and pfx == pub[:6] and ttype == TXT_TYPE_CLI_DATA:
                    return text
        return None

    def channel_texts(self):
        self.sync()
        return [(i, t) for k, i, _, t in self.inbox if k == "chan" and not t.startswith("(>>")]
