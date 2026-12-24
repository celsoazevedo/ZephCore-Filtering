# SPDX-License-Identifier: MIT
"""Shared by hostile.py and longrun.py: the native firmware with extra options, its radio log read
incrementally, sanitizer scanning, remote admin over injected packets, packet makers, and the
"saved file reloads to what the console shows" check.

Standard library, plus PyNaCl and cryptography for signed adverts and remote admin."""

import hashlib
import hmac
import os
import pathlib
import random
import re
import struct
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
DEV = HERE.parents[1]
sys.path.insert(0, str(DEV))
sys.path.insert(0, str(DEV.parents[0] / "differential"))

import devlib  # noqa: E402
from devlib import CheckError, LinkClosed  # noqa: E402,F401
import fuzzgen  # noqa: E402

oc = devlib.oracle_client
PUBLIC_PSK = bytes.fromhex(devlib.PUBLIC_PSK_HEX)
SAN_RE = re.compile(r"ERROR: AddressSanitizer|runtime error:|UndefinedBehaviorSanitizer|LeakSanitizer|"
                    r"AddressSanitizer:DEADLYSIGNAL|Segmentation fault")
ROUTE_TFLOOD, ROUTE_FLOOD, ROUTE_DIRECT, ROUTE_TDIRECT = 0, 1, 2, 3


class Finding(Exception):
    """Something the firmware must not do: a crash, a sanitizer report, a hang, wrong state."""


# ---------------------------------------------------------------- firmware

class Firmware(devlib.NativeTarget):
    """devlib.NativeTarget with extra command-line options (through a wrapper that execs the firmware,
    so the PID and SIGKILL stay the firmware's), a radio log read incrementally, the process's RSS,
    and sanitizer reports picked out of its output."""

    def __init__(self, exe, workdir, log, lfsimg, extra=(), inject=True, san_dir=None, cpu=None):
        workdir = pathlib.Path(workdir)
        workdir.mkdir(parents=True, exist_ok=True)
        wrapper = workdir / "fw.sh"
        pin = "taskset -c %d " % cpu if cpu is not None else ""
        wrapper.write_text("#!/bin/sh\nexec %s%s \"$@\" %s\n" % (pin, exe, " ".join(extra)))
        wrapper.chmod(0o755)
        super().__init__(wrapper, workdir, log, lfsimg, inject=inject)
        self.real_exe = str(exe)
        self.san_dir = pathlib.Path(san_dir) if san_dir else None
        self._rlog_pos = 0
        self._rlog_buf = b""
        self.events_seen = 0

    def boot(self, erase_flash=False):
        self._rlog_pos = 0
        self._rlog_buf = b""
        if self.tx_path.exists():
            self.tx_path.write_bytes(b"")
        con = super().boot(erase_flash)
        return con

    def pid(self):
        return self.proc.pid if self.proc else None

    def rss_kb(self):
        try:
            for line in open("/proc/%d/status" % self.proc.pid):
                if line.startswith("VmRSS:"):
                    return int(line.split()[1])
        except (OSError, AttributeError, TypeError):
            pass
        return None

    def sanitizer_lines(self, mark=0):
        out = [l for _, l in self.out_since(mark) if SAN_RE.search(l)]
        if self.san_dir and self.san_dir.exists():
            for f in sorted(self.san_dir.glob("asan.*")):
                out.append("%s: %s" % (f, f.read_text(errors="replace")[:400]))
        return out

    def check_alive(self, what):
        """Finding when the process died or a sanitizer reported."""
        san = self.sanitizer_lines()
        if san:
            raise Finding("sanitizer report during %s: %s" % (what, " | ".join(san[:6])))
        if not self.alive():
            rc = self.proc.returncode if self.proc else None
            tail = " | ".join(l for _, l in self.out[-8:])
            raise Finding("firmware exited (rc %s) during %s; last output: %s" % (rc, what, tail))

    def new_radio_events(self):
        """(kind, uptime ms, bytes, status) for each line appended to the radio log since the last call."""
        out = []
        try:
            with open(self.tx_path, "rb") as f:
                f.seek(self._rlog_pos)
                data = f.read()
        except OSError:
            return out
        self._rlog_pos += len(data)
        data = self._rlog_buf + data
        lines = data.split(b"\n")
        self._rlog_buf = lines.pop()
        for line in lines:
            p = line.split()
            if len(p) >= 3:
                try:
                    out.append((p[0].decode(), int(p[1]), bytes.fromhex(p[2].decode()),
                                p[3].decode() if len(p) > 3 else ""))
                except ValueError:
                    continue
        self.events_seen += len(out)
        return out

    def inject_many(self, wires, snr=8, rssi=-60):
        with open(self.rx_path, "a") as f:
            for w in wires:
                f.write("rx %s %d %d\n" % (w.hex(), snr, rssi))

    def inject_line(self, raw):
        """Append raw text to the receive file (may be malformed on purpose)."""
        with open(self.rx_path, "ab") as f:
            f.write(raw)


def probe(con, fw, what, timeout=10.0):
    """The event loop still answers the console: a blank line (ends a half-typed line, commits a
    `region load`), then `filter`, whose reply must be a status line within the timeout."""
    fw.check_alive(what)
    try:
        con.send_raw(b"\r\r")
        con.drain(quiet=0.3, limit=30.0)
        r = con.cmd(devlib.WORD, timeout=timeout)
    except CheckError as e:
        fw.check_alive(what)
        raise Finding("hang during %s: %s" % (what, e))
    st = devlib.parse_status(r.s)
    if st is None:
        # a stray reply (a queued command's) can come first; one retry
        r = con.cmd(devlib.WORD, timeout=timeout)
        st = devlib.parse_status(r.s)
    if st is None:
        fw.check_alive(what)
        raise Finding("no status line after %s: %r" % (what, r.s))
    return st


# ---------------------------------------------------------------- packets

def parse_wire(b):
    """(header, transport codes, path, payload) of a wire packet, or None."""
    if len(b) < 2:
        return None
    hdr = b[0]
    i = 1
    codes = None
    if hdr & 3 in (0, 3):
        codes = b[1:5]
        i = 5
    if i >= len(b):
        return None
    pl = b[i]
    hs = (pl >> 6) + 1
    n = (pl & 63) * hs
    return hdr, codes, b[i + 1:i + 1 + n], b[i + 1 + n:]


def transport_code(region_name, ptype, payload):
    """RegionMap's transport code for a region with an implicit hashtag key (check.py)."""
    key = hashlib.sha256(("#" + region_name.lstrip("#")).encode()).digest()[:16]
    d = hmac.new(key, bytes([ptype]) + payload, hashlib.sha256).digest()
    code = d[0] | d[1] << 8
    return 1 if code == 0 else 0xFFFE if code == 0xFFFF else code


class Signer:
    """Signed adverts from many origins (PyNaCl), for the advert limiter's history."""

    def __init__(self, n, seed):
        import nacl.signing
        rng = random.Random(seed)
        self.keys = [nacl.signing.SigningKey(bytes(rng.randrange(256) for _ in range(32))) for _ in range(n)]

    def advert(self, i, ts, name=b"rb", flags=0x82):
        key = self.keys[i % len(self.keys)]
        pub = bytes(key.verify_key)
        app = bytes([flags]) + name
        sig = key.sign(pub + struct.pack("<I", ts) + app).signature
        return pub + struct.pack("<I", ts) + sig + app


class PacketMaker:
    """Valid, malformed and random packets for the flood, steered by fuzzgen's generator so that many
    of them match the rules it wrote."""

    def __init__(self, seed, self_hash, regions, channels, signer):
        self.rng = random.Random(seed)
        self.gen = fuzzgen.Gen(seed)
        self.self_hash = self_hash
        self.regions = regions          # names put on the firmware
        self.channels = channels        # name -> psk stored on the firmware
        self.signer = signer
        self.adv_ts = 1800000000

    def from_fuzzgen(self):
        self.gen.blocks = []
        self.gen.gen_rx()
        item = self.gen.blocks[-1][-1]
        m = re.search(r"hex=([0-9a-f]+)", item)
        return bytes.fromhex(m.group(1)) if m else b"\x11"

    def group_text(self):
        g = self.rng
        name, psk = g.choice(list(self.channels.items())) if self.channels else ("Public", PUBLIC_PSK)
        if g.random() < 0.15:
            psk = bytes(g.randrange(256) for _ in range(16))       # a channel the node does not store
        sender = g.choice(fuzzgen.SENDERS + ["", "x" * 40, "été", "Bot\x01", "a:b"])
        text = g.choice(fuzzgen.TEXTS + ["", "y" * 150, "\x00\x01\x02", "drop-me", "BEACON " + str(g.randrange(999)),
                                         "".join(chr(g.randrange(1, 0x2FF)) for _ in range(g.randint(1, 60)))])
        if g.random() < 0.1:
            plain = bytes(g.randrange(256) for _ in range(g.randint(0, 170)))
        else:
            plain = oc.group_text(sender, text, ts=g.randrange(1 << 32), txt_type=g.choice([0, 0, 0, 1, 2, 7]))
        payload = oc.group_payload(psk, plain[:184 - 3])
        ptype = 5 if g.random() < 0.85 else 6
        return self.wrap(ptype, payload)

    def advert(self):
        g = self.rng
        self.adv_ts += g.randint(0, 30)
        i = g.randrange(len(self.signer.keys))
        ts = self.adv_ts if g.random() < 0.9 else g.randrange(1 << 32)
        pl = self.signer.advert(i, ts, name=bytes(g.randrange(32, 127) for _ in range(g.randint(0, 20))),
                                flags=g.choice([0x81, 0x82, 0x83, 0x84, 0x91, 0x92]))
        return self.wrap(4, pl)

    def wrap(self, ptype, payload):
        """Wire bytes on a random route, with a path and, for a transport flood, a real region code."""
        g = self.rng
        route = g.choice([ROUTE_FLOOD] * 6 + [ROUTE_TFLOOD] * 3 + [ROUTE_DIRECT, ROUTE_TDIRECT])
        hs = g.choice([1, 1, 1, 2, 3])
        hops = g.choice([0, 0, 1, 2, 3, 5, 8, g.randint(0, 64 // hs)])
        path = bytes(g.randrange(256) for _ in range(hops * hs))
        if route in (ROUTE_DIRECT, ROUTE_TDIRECT) and hops and self.self_hash is not None:
            path = bytes([self.self_hash]) + path[1:]               # addressed through this repeater
        codes = (0, 0)
        if route in (ROUTE_TFLOOD, ROUTE_TDIRECT):
            if self.regions and g.random() < 0.7:
                codes = (transport_code(g.choice(self.regions), ptype, payload), g.randrange(1 << 16))
            else:
                codes = (g.randrange(1 << 16), g.randrange(1 << 16))
        wire = oc.packet(route, ptype, payload, path=path, hash_size=hs, codes=codes)
        return wire[:255]

    def addressed(self):
        """REQ, ANON_REQ, TXT_MSG, PATH or RESPONSE to this repeater's hash: decrypt attempts that fail."""
        g = self.rng
        ptype = g.choice([0, 1, 2, 7, 8])
        h = self.self_hash if self.self_hash is not None else 0
        if ptype == 7:
            payload = bytes([h]) + bytes(g.randrange(256) for _ in range(g.randint(32, 150)))
        else:
            payload = bytes([h, g.randrange(256)]) + bytes(g.randrange(256) for _ in range(g.randint(0, 150)))
        return self.wrap(ptype, payload)

    def request(self):
        """Flood REQ and ANON_REQ between 256 pairs of nodes, more than the dead-pair table holds, and now and
        then an answer."""
        g = self.rng
        src, dst = g.randrange(16), 0x80 | g.randrange(16)
        if g.random() < 0.1:
            return oc.packet(ROUTE_FLOOD, g.choice([1, 2, 8]), bytes([src, dst]) + g.randbytes(20))
        if g.random() < 0.3:
            return oc.packet(ROUTE_FLOOD, 7, bytes([dst, src, 1, 2, 3]) + g.randbytes(50))
        return oc.packet(ROUTE_FLOOD, 0, bytes([dst, src]) + g.randbytes(20))

    def mutate(self, wire):
        g = self.rng
        b = bytearray(wire)
        for _ in range(g.randint(1, 4)):
            k = g.randrange(5)
            if k == 0 and b:
                i = g.randrange(len(b))
                b[i] ^= 1 << g.randrange(8)
            elif k == 1 and len(b) > 1:
                del b[g.randrange(1, len(b)):]
            elif k == 2:
                b += bytes(g.randrange(256) for _ in range(g.randint(1, 60)))
            elif k == 3 and len(b) > 2:
                i = 5 if b[0] & 3 in (0, 3) else 1
                if i < len(b):
                    b[i] = g.randrange(256)                          # path length byte
            elif b:
                b[0] = g.randrange(256)                              # header
        return bytes(b[:255]) or b"\x00"

    def junk(self):
        g = self.rng
        return bytes(g.randrange(256) for _ in range(g.randint(1, 255)))

    def one(self):
        g = self.rng
        x = g.random()
        if x < 0.30:
            w = self.from_fuzzgen()
        elif x < 0.50:
            w = self.group_text()
        elif x < 0.62:
            w = self.advert()
        elif x < 0.66:
            w = self.addressed()
        elif x < 0.70:
            w = self.request()
        elif x < 0.80:
            w = self.junk()
        else:
            w = self.mutate(g.choice([self.from_fuzzgen, self.group_text, self.advert])())
        return w[:255] if w else b"\x00"


# ---------------------------------------------------------------- remote admin

class Admin:
    """An admin logged in over injected packets (as check.py's remote group): CLI text messages to the
    repeater, replies decrypted from its transmits."""

    def __init__(self, fw, con, key_seed=1):
        import nacl.bindings as nb
        import nacl.signing
        self.fw = fw
        self.con = con
        self.rep_pub = bytes.fromhex((con.cmd("get public.key").s or "> ")[2:])
        if len(self.rep_pub) != 32:
            raise CheckError("get public.key: %r" % self.rep_pub)
        for i in range(key_seed, key_seed + 255):
            key = nacl.signing.SigningKey(bytes([i & 0xFF]) * 32)
            pub = bytes(key.verify_key)
            if pub[0] != self.rep_pub[0]:
                break
        self.pub = pub
        self.secret = nb.crypto_scalarmult(nb.crypto_sign_ed25519_sk_to_curve25519(bytes(key) + pub),
                                           nb.crypto_sign_ed25519_pk_to_curve25519(self.rep_pub))
        self.ts = 1800000000
        self.replies = {}

    def seal(self, plain):
        return oc.group_payload(self.secret, plain)[1:]

    def unseal(self, mac_ct):
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        mac, ct = mac_ct[:2], mac_ct[2:]
        if hmac.new(self.secret, ct, hashlib.sha256).digest()[:2] != mac or not ct or len(ct) % 16:
            return None
        d = Cipher(algorithms.AES(self.secret[:16]), modes.ECB()).decryptor()
        return d.update(ct) + d.finalize()

    def is_reply(self, p):
        return p and (p[0] >> 2) & 15 == 2 and p[3][:2] == bytes([self.pub[0], self.rep_pub[0]])

    def login(self, password=b"password", wait=8.0):
        mark = self.fw.out_mark()
        wire = oc.packet(1, 7, bytes([self.rep_pub[0]]) + self.pub + self.seal(struct.pack("<I", self.ts) + password))
        self.fw.inject_armed(wire)
        return self.fw.wait_out("Login success", mark, wait)

    def cli_wire(self, cmd_bytes, ts=None, flags=1):
        if ts is None:
            self.ts += 5
            ts = self.ts
        body = struct.pack("<I", ts) + bytes([flags << 2]) + cmd_bytes
        return oc.packet(1, 2, bytes([self.rep_pub[0], self.pub[0]]) + self.seal(body))

    def decode(self, p):
        plain = self.unseal(p[3][2:])
        if plain is None:
            return b"<undecryptable>"
        return plain[5:].split(b"\0", 1)[0]

    def command(self, cmd_bytes, wait=8.0):
        """One CLI command over the mesh; its decrypted reply, or None when none came."""
        wire = self.cli_wire(cmd_bytes)
        n0 = len(self.fw.radio_events())
        self.fw.inject_armed(wire)
        end = time.monotonic() + wait
        while time.monotonic() < end:
            for ev in self.fw.radio_events()[n0:]:
                if ev[0] == "tx":
                    p = parse_wire(ev[2])
                    if self.is_reply(p):
                        return self.decode(p)
            time.sleep(0.05)
        return None


# ---------------------------------------------------------------- persisted state

def fn_snapshot(fn, data):
    """filter_native's console view of a filter file: the state the firmware must show after loading it."""
    fn.load(data)
    st = fn.cli(b"").decode("latin-1")
    p = devlib.parse_status(st)
    rules, chans = [], []
    start = 0
    for _ in range(64):
        t = fn.cli(("list %d" % start if start else "list").encode()).decode("latin-1")
        lines = t.split("\n")
        if lines and lines[-1] == "...":
            lines = lines[:-1]
            rules += lines
            start = int(lines[-1].split(":", 1)[0]) + 1
        else:
            rules += lines
            break
    start = 0
    for _ in range(64):
        t = fn.cli(("chan list %d" % start if start else "chan list").encode()).decode("latin-1")
        items, nxt = devlib.parse_chans(t)
        chans += ["%d:%s:%s" % it for it in items]
        if nxt is None:
            break
        start = nxt
    return {"on": p and p["on"], "hours": p and p["hours"], "rules": rules, "chans": chans,
            "deadpair": fn.cli(b"deadpair").startswith(b"on; pairs "),
            "spam": devlib.spam_setting(fn.cli(b"spam").decode("latin-1")), "status": st}


def same_state(a, b):
    """Snapshots equal apart from the traffic counters in the status line."""
    return dict(a, status=None) == dict(b, status=None)


def state_diff(a, b):
    out = []
    for k in ("on", "hours", "deadpair", "spam"):
        if a[k] != b[k]:
            out.append("%s %r vs %r" % (k, a[k], b[k]))
    for k in ("rules", "chans"):
        if a[k] != b[k]:
            out.append("%s differ: %r vs %r" % (k, a[k][:6], b[k][:6]))
    return "; ".join(out)


def run_cmd(argv, **kw):
    return subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, **kw)


def now():
    return time.strftime("%H:%M:%S")


def env_report():
    return {k: os.environ.get(k, "") for k in ("ASAN_OPTIONS", "UBSAN_OPTIONS")}
