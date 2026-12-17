#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Write seed inputs for the fuzz targets from the recorded sessions and the unit tests' literals.

    python3 zephcore/filter/tests/fuzz/make_seeds.py OUT_DIR

writes OUT_DIR/{cli,load,packet,pattern,mesh}/. The byte layouts are those the harnesses read
(fuzz_common.h buildState() and each fuzz_<name>.cpp). Dependency-free.
"""
from __future__ import annotations

import hashlib
import re
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
TESTS = HERE.parent
SESSIONS = TESTS / "differential" / "sessions"
UNIT = TESTS / "unit"

MODE_FRESH, MODE_FILE = 1, 2
MODE_ON = 8


def unesc(text: str) -> bytes | None:
    """PROTOCOL.md section 2 escapes: \\\\, \\n, \\r, \\xNN."""
    out = bytearray()
    i = 0
    while i < len(text):
        c = text[i]
        if c != "\\":
            out += c.encode("latin-1")
            i += 1
            continue
        if i + 1 >= len(text):
            return None
        n = text[i + 1]
        if n == "\\":
            out += b"\\"
            i += 2
        elif n == "n":
            out += b"\n"
            i += 2
        elif n == "r":
            out += b"\r"
            i += 2
        elif n == "x" and i + 3 < len(text) and re.match(r"[0-9a-fA-F]{2}", text[i + 2:i + 4]):
            out.append(int(text[i + 2:i + 4], 16))
            i += 4
        else:
            return None
    return bytes(out)


def sessions():
    """(name, [command lines], [(command, response)]) per session file."""
    for path in sorted(SESSIONS.rglob("*.session")):
        cmds, pairs = [], []
        last = None
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("> "):
                last = line[2:]
                cmds.append(last)
            elif line.startswith("< ") and last is not None:
                pairs.append((last, line[2:]))
        yield path.relative_to(SESSIONS).as_posix().replace("/", "_"), cmds, pairs


def blob(b: bytes) -> bytes:
    b = b[:255]
    return bytes([len(b)]) + b


def write(dirpath: Path, data: bytes) -> None:
    dirpath.mkdir(parents=True, exist_ok=True)
    (dirpath / hashlib.sha1(data).hexdigest()).write_bytes(data)


def region_sel(text: str) -> bytes:
    if text == "none":
        return b"\x00"
    if text == "*":
        return b"\x01"
    name = unesc(text) or b""
    return b"\x03" + blob(name)


def rx_fields(cmd: str) -> dict[str, str]:
    return dict(f.split("=", 1) for f in cmd.split(" ")[1:] if "=" in f)


def files_in(pairs) -> list[bytes]:
    """Config files: cfg/fs put arguments and cfg/fs get answers."""
    out = []
    for cmd, resp in pairs:
        a = cmd.split(" ")
        if a[0] == "cfg" and len(a) == 3 and a[1] == "put":
            out.append(bytes.fromhex(a[2]))
        elif a[0] == "fs" and len(a) == 4 and a[1] == "put" and a[2].endswith(("/filter", "/filter_cfg")):
            out.append(bytes.fromhex(a[3]))
        if resp.startswith("ok hex=") and a[0] in ("cfg", "fs"):
            out.append(bytes.fromhex(resp[7:]))
    return out


def cli_lines(cmds) -> list[bytes]:
    out = []
    for c in cmds:
        if c.startswith("cli "):
            t = unesc(c[4:])
            if t is not None and b"\n" not in t and b"\0" not in t:
                out.append(t)
        elif c == "cli":
            out.append(b"")
    return out


C_STR = r'"((?:[^"\\]|\\.)*)"'


def c_literal(s: str) -> bytes:
    return s.encode("latin-1").decode("unicode_escape").encode("latin-1")


def pattern_pairs() -> list[tuple[bytes, bytes]]:
    pairs = []
    for path in sorted(UNIT.glob("*.cpp")):
        text = path.read_text(encoding="utf-8", errors="replace")
        for m in re.finditer(r"(?:matches|filterPatternMatches)\(\s*" + C_STR + r"\s*,\s*" + C_STR, text):
            pairs.append((c_literal(m.group(1)), c_literal(m.group(2))))
        for m in re.finditer(r"(?:valid|reason|filterPatternValid)\(\s*" + C_STR, text):
            pairs.append((c_literal(m.group(1)), b"Alice: hello world"))
        for m in re.finditer(r"(?:sender|text)=(\"[^\"]*\"|[^\s\"]+)", text):
            v = m.group(1).strip('"')
            pairs.append((v.encode("latin-1", "replace"), b"Alice"))
    return pairs


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    out = Path(sys.argv[1])
    group_txt = bytes.fromhex("1500")   # flood GRP_TXT, no path
    plain = b"\x00\x00\x00\x00\x00Alice: hello"

    for name, cmds, pairs in sessions():
        # mesh: the session's commands, plus a decrypting group packet on stored channel 0
        lines = [c.encode("latin-1") for c in cmds]
        lines.append(b"grp 0 1500 " + plain.hex().encode() + b" 0 * 100 1")
        write(out / "mesh", b"\n".join(lines))

        # cli: a fresh node switched on, then the session's console lines
        cl = cli_lines(cmds)
        if cl:
            write(out / "cli", bytes([MODE_FRESH | MODE_ON]) + b"\n".join(cl))

        # load: every config file, cut at its middle
        files = files_in(pairs)
        for f in files:
            write(out / "load", struct.pack("<H", len(f) // 2) + f)

        # packet: the console lines and received packets in order, on a fresh node switched on
        seq = bytearray([MODE_FRESH | MODE_ON]) + struct.pack("<I", 1000)
        for c in cmds:
            if c.startswith("cli "):
                t = unesc(c[4:])
                if t is not None and len(t) < 256:
                    seq += b"\x06" + blob(t)
            elif c.startswith("rx "):
                f = rx_fields(c)
                try:
                    wire = bytes.fromhex(f["hex"])
                    snr = int(f["snr"]) & 0xFF
                    air = min(int(f["air"]), 0xFFFF)
                except (KeyError, ValueError):
                    continue
                seq += b"\x10" + blob(wire) + bytes([snr]) + region_sel(f.get("region", "none"))
                seq += b"\x40" + struct.pack("<H", 1) + struct.pack("<H", air)
        seq += b"\x01" + blob(group_txt + b"\x11" + bytes(19)) + b"\x00\x01" + b"\x00\x00\x00" + b"\x00\x00"
        seq += b"\x00\x00" + blob(plain)
        write(out / "packet", bytes(seq))
        for f in files[:4]:
            # mesh: the file left at an older path (f1 and f2; 1.18.3-f1 to 1.19.0-f1), which a boot without
            # the config moves
            for old in (b"filter", b"filter_cfg"):
                write(out / "mesh", b"\n".join([b"fs put /lfs/repeater/" + old + b" " + f.hex().encode(), b"reboot",
                                                 b"cli", b"cli list", b"flush", b"fs ls", b"dump"]))
            write(out / "packet", bytes([MODE_FILE | MODE_ON]) + struct.pack("<H", len(f)) + f +
                  struct.pack("<I", 0) + b"\x10" + blob(bytes.fromhex("11000102") + bytes(120)))

    for p, s in pattern_pairs():
        write(out / "pattern", b"\x2f" + struct.pack("<H", 4999) + blob(p) + s)
    return 0


if __name__ == "__main__":
    sys.exit(main())
