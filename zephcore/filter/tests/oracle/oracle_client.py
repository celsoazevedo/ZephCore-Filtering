# SPDX-License-Identifier: MIT
"""Client side of the filter oracle line protocol (PROTOCOL.md).

Escaping, a process wrapper, and builders for MeshCore wire packets,
including real AES-128 + HMAC-SHA-256 group payloads. Standard library only,
so a fuzzer or a second driver's test can import it as is.
"""

import hashlib
import hmac
import struct
import subprocess

# ---------------------------------------------------------------- escaping


def esc(data, space=False):
    """Protocol escape: bytes (or str, UTF-8) -> printable ASCII."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    out = []
    for c in data:
        if c == 0x5C:
            out.append("\\\\")
        elif c == 0x0A:
            out.append("\\n")
        elif c == 0x0D:
            out.append("\\r")
        elif c < 0x20 or c > 0x7E or (space and c == 0x20):
            out.append("\\x%02x" % c)
        else:
            out.append(chr(c))
    return "".join(out)


def unesc(text):
    """Inverse of esc(); raises ValueError on a malformed escape."""
    out = bytearray()
    i = 0
    while i < len(text):
        c = text[i]
        if c != "\\":
            out.append(ord(c))
            i += 1
            continue
        if i + 1 >= len(text):
            raise ValueError("dangling backslash")
        n = text[i + 1]
        if n == "\\":
            out.append(0x5C)
            i += 2
        elif n == "n":
            out.append(0x0A)
            i += 2
        elif n == "r":
            out.append(0x0D)
            i += 2
        elif n == "x" and i + 3 < len(text) and _ishex(text[i + 2:i + 4]):
            out.append(int(text[i + 2:i + 4], 16))
            i += 4
        else:
            raise ValueError("bad escape at %d" % i)
    return bytes(out)


def _ishex(s):
    return len(s) == 2 and all(c in "0123456789abcdefABCDEF" for c in s)


# ---------------------------------------------------------------- process


class OracleError(Exception):
    pass


class Oracle:
    """One oracle process. Every call sends one line and reads one line."""

    def __init__(self, exe, stderr=None):
        self.proc = subprocess.Popen([exe], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=stderr)

    def raw(self, line):
        self.proc.stdin.write(line.encode("ascii") + b"\n")
        self.proc.stdin.flush()
        resp = self.proc.stdout.readline()
        if not resp:
            raise OracleError("oracle exited (rc=%s) on: %s" % (self.proc.poll(), line))
        return resp.decode("ascii").rstrip("\n")

    def ok(self, line):
        """Send a command that must succeed; returns the text after 'ok'."""
        resp = self.raw(line)
        if resp == "ok":
            return ""
        if not resp.startswith("ok "):
            raise OracleError("%s -> %s" % (line, resp))
        return resp[3:]

    def cli(self, text):
        """Run `filter <text>`; returns the reply as str (latin-1, byte for byte)."""
        return unesc(self.ok("cli " + esc(text))).decode("latin-1")

    def rx(self, wire, snr=0, region="*", air=0, stock=1, rssi=None):
        """Receive one packet; returns the response fields as a dict. rssi: quarter-dBm, None to leave it out."""
        reg = region if region in ("*", "none") else esc(region, space=True)
        resp = self.ok("rx hex=%s snr=%d region=%s air=%d stock=%d%s" %
                       (wire.hex(), snr, reg, air, stock, "" if rssi is None else " rssi=%d" % rssi))
        if resp == "badpkt":
            return {"badpkt": True}
        return dict(f.split("=", 1) for f in resp.split(" "))

    def close(self):
        if self.proc.poll() is None:
            self.proc.stdin.close()
            self.proc.wait()
        return self.proc.returncode


# ---------------------------------------------------------------- crypto

_SBOX = bytes.fromhex(
    "637c777bf26b6fc53001672bfed7ab76ca82c97dfa5947f0add4a2af9ca472c0"
    "b7fd9326363ff7cc34a5e5f171d8311504c723c31896059a071280e2eb27b275"
    "09832c1a1b6e5aa0523bd6b329e32f8453d100ed20fcb15b6acbbe394a4c58cf"
    "d0efaafb434d338545f9027f503c9fa851a3408f929d38f5bcb6da2110fff3d2"
    "cd0c13ec5f974417c4a77e3d645d197360814fdc222a908846eeb814de5e0bdb"
    "e0323a0a4906245cc2d3ac629195e479e7c8376d8dd54ea96c56f4ea657aae08"
    "ba78252e1ca6b4c6e8dd741f4bbd8b8a703eb5664803f60e613557b986c11d9e"
    "e1f8981169d98e949b1e87e9ce5528df8ca1890dbfe6426841992d0fb054bb16")


def _xt(a):
    a <<= 1
    return (a ^ 0x1B) & 0xFF if a & 0x100 else a


def aes128_encrypt_block(key, block):
    """FIPS-197 AES-128, one 16-byte block."""
    rk = bytearray(key)
    rcon = 1
    while len(rk) < 176:
        t = rk[-4:]
        if len(rk) % 16 == 0:
            t = bytearray([_SBOX[t[1]] ^ rcon, _SBOX[t[2]], _SBOX[t[3]], _SBOX[t[0]]])
            rcon = _xt(rcon)
        rk += bytes(a ^ b for a, b in zip(rk[-16:-12], t))
    s = bytearray(a ^ b for a, b in zip(block, rk[:16]))
    for r in range(1, 11):
        s = bytearray(_SBOX[b] for b in s)
        s = bytearray(s[4 * ((c + row) % 4) + row] for c in range(4) for row in range(4))
        if r != 10:
            m = bytearray()
            for c in range(4):
                a0, a1, a2, a3 = s[4 * c:4 * c + 4]
                m += bytes([_xt(a0) ^ _xt(a1) ^ a1 ^ a2 ^ a3,
                            a0 ^ _xt(a1) ^ _xt(a2) ^ a2 ^ a3,
                            a0 ^ a1 ^ _xt(a2) ^ _xt(a3) ^ a3,
                            _xt(a0) ^ a0 ^ a1 ^ a2 ^ _xt(a3)])
            s = m
        s = bytearray(a ^ b for a, b in zip(s, rk[16 * r:16 * r + 16]))
    return bytes(s)


assert aes128_encrypt_block(bytes(range(16)), bytes.fromhex("00112233445566778899aabbccddeeff")) \
    == bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")

PUBLIC_PSK = bytes.fromhex("8b3387e9c5cdea6ac9e5edbaa115cd72")


def hashtag_secret(name):
    """16-byte PSK of a '#name' channel (companion-app convention)."""
    return hashlib.sha256(name.encode("utf-8")).digest()[:16]


def channel_hash(psk):
    """1-byte on-air channel hash: sha256(psk)[0] over the 16 or 32 key bytes."""
    return hashlib.sha256(psk).digest()[0]


def group_payload(psk, plaintext):
    """GRP_TXT/GRP_DATA payload: hash(1) | HMAC-SHA-256[:2] | AES-128-ECB(zero padded)."""
    secret = psk + bytes(32 - len(psk))
    pt = plaintext + bytes(-len(plaintext) % 16)
    ct = b"".join(aes128_encrypt_block(secret[:16], pt[i:i + 16]) for i in range(0, len(pt), 16))
    mac = hmac.new(secret, ct, hashlib.sha256).digest()[:2]
    return bytes([channel_hash(psk)]) + mac + ct


def group_text(sender, text, ts=12345, txt_type=0):
    """Decrypted GRP_TXT body: ts(4, LE) | txt_type(1) | '<sender>: <text>'."""
    body = sender.encode("utf-8") + b":" + ((b" " + text.encode("utf-8")) if text else b"")
    return struct.pack("<I", ts) + bytes([txt_type]) + body


# ---------------------------------------------------------------- packets

ROUTE_TRANSPORT_FLOOD, ROUTE_FLOOD, ROUTE_DIRECT, ROUTE_TRANSPORT_DIRECT = 0, 1, 2, 3
(T_REQ, T_RESPONSE, T_TXT_MSG, T_ACK, T_ADVERT, T_GRP_TXT, T_GRP_DATA, T_ANON_REQ,
 T_PATH, T_TRACE, T_MULTIPART, T_CONTROL) = range(12)
T_RAW_CUSTOM = 15


def test_path(hops, hash_size=1):
    """The reference tests' path pattern: entry e, byte b = (e+1)*16 + b."""
    return bytes(((e + 1) << 4) | b for e in range(hops) for b in range(hash_size))


def packet(route, ptype, payload, path=b"", hash_size=1, codes=(0, 0), ver=0):
    """Wire bytes: header | [transport codes] | path_len | path | payload."""
    out = bytes([(route & 3) | ((ptype & 15) << 2) | ((ver & 3) << 6)])
    if route in (ROUTE_TRANSPORT_FLOOD, ROUTE_TRANSPORT_DIRECT):
        out += struct.pack("<HH", *codes)
    out += bytes([((hash_size - 1) << 6) | (len(path) // hash_size)])
    return out + path + payload


def advert_payload(key4, fill=0, app_len=0):
    """Advert payload long enough for the core (pubkey 32 | ts 4 | sig 64 | app data),
    with the limiter's origin key at payload offsets 8, 14, 20, 26."""
    p = bytearray([fill]) * (100 + app_len)
    for off, b in zip((8, 14, 20, 26), key4):
        p[off] = b
    return bytes(p)
