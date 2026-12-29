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
    """(name, [command lines], [(command, response)]) per session file; ours too, where it differs (`!`)."""
    for path in sorted(SESSIONS.rglob("*.session")):
        cmds, pairs = [], []
        last = None
        for line in path.read_text(encoding="utf-8").splitlines():
            if line.startswith("> "):
                last = line[2:]
                cmds.append(last)
            elif line.startswith("< ") and last is not None:
                pairs.append((last, line[2:]))
            elif line.startswith("! ") and last is not None:
                pairs.append((last, line[2:].split(" ", 1)[1]))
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
        elif a[0] == "fs" and len(a) == 4 and a[1] == "put" and a[2].endswith(("filter", "/filter_cfg")):
            out.append(bytes.fromhex(a[3]))
        if resp.startswith("ok hex=") and a[0] in ("cfg", "fs"):
            out.append(bytes.fromhex(resp[7:].split(" ")[0]))
    return out


def waits(cmd: str) -> int:
    """Milliseconds an `adv` command lets pass."""
    m = re.fullmatch(r"adv (\d+)", cmd)
    return int(m.group(1)) if m else 0


def packet_clock(ms: int) -> bytes:
    """fuzz_packet's time step: the coarsest unit that holds it."""
    for sel, unit in ((0, 1), (1, 1000), (2, 60000), (3, 3600000)):
        if ms // unit <= 0xFFFF:
            return bytes([sel << 6]) + struct.pack("<H", ms // unit)
    return b"\xc0\xff\xff"


def cli_lines(cmds) -> list[bytes]:
    out = []
    for c in cmds:
        if waits(c) >= 60000:
            out.append(b"+%d" % min(waits(c) // 60000, 999999))
        elif c.startswith(("cli ", "jcli ")):
            t = unesc(c.split(" ", 1)[1])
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


def tlv(kind: int, value: bytes) -> bytes:
    return bytes([kind, len(value)]) + value


def extension(body: bytes) -> bytes:
    """An extension block without its checksum: fuzz_load's flag bit 0 has the harness fill that in."""
    return b"JFX\x1a\x01" + struct.pack("<H", len(body)) + body + b"\0\0"


def new_features(out: Path) -> None:
    """Short inputs for what takes long to reach by chance: dead pairs, the scorer past its warm-up, src=, rssi=,
    and damaged or foreign extension blocks."""
    src, rssi = tlv(1, b"\xa7"), tlv(2, struct.pack("<hhB", -90, -40, 0x13))
    fields = {
        "settings": tlv(1, b"\1") + tlv(2, b"\2\x32"),
        "rules": tlv(3, b"\0\1" + src) + tlv(3, b"\1\0" + src + rssi) + tlv(3, b"\2\1" + rssi),
        "twice": tlv(3, b"\0\1" + src) + tlv(3, b"\0\1" + rssi),
        "none": tlv(3, b"\0\1") + tlv(3, b"\1\1" + tlv(1, b"")),
        "unknown": tlv(9, b"xyz") + tlv(3, b"\0\1" + src + tlv(7, b"\1")) + tlv(3, b"\x1f\1" + src),
        "ranges": tlv(2, b"\3\0") + tlv(3, b"\0\1" + tlv(1, b"\1\2\3\4\5")) + tlv(3, b"\1\2" + src),
        "cut": tlv(1, b"\1") + b"\3\x20\0\1",
        "empty": b"",
    }
    rule = bytes([1, 1, 0x10]) + bytes(185) + b"\0\0"
    channel = b"Public".ljust(16, b"\0") + bytes.fromhex("8b3387e9c5cdea6ac9e5edbaa115cd72").ljust(32, b"\0") + b"\x10\x11"
    for on in (0, 1):   # records that say enabled as well: only the block may decide for the rules it names
        head = b"\x07\x01\x03\x01\x00\x0c\x00" + (bytes([on]) + rule[1:]) * 3 + channel
        for body in fields.values():
            f = head + extension(body)
            write(out / "load", struct.pack("<HB", len(head) + 4, 1) + f)
            write(out / "load", struct.pack("<HB", len(f) * 8 - 3, 0) + f)
            state = bytes([0x83 | MODE_ON, 1]) + struct.pack("<HBB", 12, 3, 1) + (bytes([on]) + rule[1:188]) * 3 + channel
            write(out / "cli", state + blob(body) + b"list\nenable 1\nget 1\ndeadpair\nspam")

    write(out / "cli", bytes([MODE_FRESH | MODE_ON]) + b"\n".join([
        b"add type=req src=A7,11 rssi=[-90,-40]", b"insert 0 rssi=(*,-120)", b"replace 1 src=01,02,03,04 hops=2",
        b"get 0", b"get 1", b"list", b"move 0 1", b"del 0", b"deadpair on", b"deadpair status", b"+600", b"deadpair",
        b"deadpair clear", b"deadpair off", b"spam shadow", b"spam threshold 42", b"spam", b"+400", b"spam drop",
        b"spam reset", b"spam off", b"off", b"enable all", b"disable all", b"insert 9 hops=1", b"replace 9 hops=1", b"stats reset"]))

    # flood REQ A7 -> 11 and a flood ANON_REQ to 22, 12 times 30 minutes apart, then the answer; the filter on, and off
    on = b"\x06" + blob(b"deadpair on")
    for wire, switch in ((bytes.fromhex("0100") + b"\x11\xa7" + bytes(18), MODE_ON),
                         (bytes.fromhex("0100") + b"\x11\xa7" + bytes(18), 0),
                         (bytes.fromhex("1d00") + b"\x22" + bytes(range(50)), MODE_ON)):
        write(out / "packet", bytes([MODE_FRESH | switch]) + struct.pack("<I", 1000) + on + b"\x18" + blob(wire) +
              b"\x0c\x1e" + struct.pack("<H", 100) + b"\x08" + blob(wire) + b"\x14\x3c" + struct.pack("<H", 100) +
              b"\x0a\xc0\xa7\x00\x40\x01\x00" + b"\x08" + blob(wire) + b"\x09\x05" + struct.pack("<H", 100))

    # a content drop, then other receptions into the same slot: the same packet, and an advert
    grp = blob(bytes.fromhex("150100") + b"\x11" + bytes(19))
    seen = b"\x40\x01\x00\x64\x00"
    write(out / "packet", bytes([MODE_FRESH | MODE_ON]) + struct.pack("<I", 1000) + b"\x06" + blob(b"add text=buy") +
          (b"\x01" + grp + b"\0\x01" + seen + b"\0\0" + blob(b"\0\0\0\0\0Alice: buy")) + b"\x10" + grp + b"\0\x01" + seen +
          (b"\x01" + grp + b"\0\x01" + seen + b"\0\0" + blob(b"\0\0\0\0\0Alice: buy")) +
          b"\x10" + blob(bytes.fromhex("1100") + bytes(120)) + b"\0\x01" + seen)

    # the keys offered for Public's hash with a rule and the scorer set: filter off, enable all, the rule alone, and off
    write(out / "packet", bytes([MODE_FRESH]) + struct.pack("<I", 1000) + b"\x06" + blob(b"add type=txt") +
          b"\x06" + blob(b"spam drop") + b"\x03\x11\x04" + b"\x24" + b"\x03\x11\x04" + b"\x06" + blob(b"spam off") +
          b"\x03\x11\x04" + b"\x04" + b"\x03\x11\x04")

    # 34 advert origins in one slice, each heard twice: a small build records 32 (PARITY #19); the filter on, and off
    for switch in (MODE_ON, 0):
        write(out / "packet", bytes([MODE_FRESH | switch]) + struct.pack("<I", 1000) + b"\x06" +
              blob(b"ratelimit advert 48") + b"".join(
                  b"\x10" + blob(bytes.fromhex("1100") + bytes([i]) * 32 + bytes(88)) + b"\0\x01" + seen + b"\x02"
                  for i in range(34)))

    # the scorer after 7 hours: random names, one of them repeating itself
    texts = [b"%c%c%c%d: line %d of nothing" % (97 + i * 7 % 26, 97 + i * 11 % 26, 98 + i * 3 % 25, i * 37 % 97, i // 3)
             for i in range(12)] + [b"zqx9: buy now buy now"] * 8
    seq = bytearray([MODE_FRESH | MODE_ON]) + struct.pack("<I", 1000) + b"\xe9\x02\x20"
    lines = [b"cli on", b"cli spam drop", b"cli spam threshold 33", b"adv 25200000"]
    for i, text in enumerate(texts):
        plain = b"\0\0\0\0\0" + text
        seq += b"\x01" + blob(bytes.fromhex("150100") + b"\x11" + bytes(19)) + b"\0\x01"
        seq += (b"\xc0\x07\x00" if i == 0 else b"\x40\x05\x00") + b"\x64\x00" + b"\0\0" + blob(plain)
        lines += [b"grp 0 1501a1 " + plain.hex().encode() + b" 0 * 100 1 -320", b"adv 5000"]
    write(out / "packet", bytes(seq))
    write(out / "packet", bytes([MODE_FRESH]) + bytes(seq[1:5]) + b"\x06" + blob(b"add sender=zqx9") + bytes(seq[5:]))
    write(out / "mesh", b"\n".join(lines + [b"more", b"flush", b"reboot", b"more"]))
    write(out / "mesh", b"\n".join([b"cli off", b"cli add sender=zqx9"] + lines[1:] + [b"more", b"flush", b"reboot", b"more"]))
    req = b"rx hex=010011a7" + b"00" * 18 + b" snr=0 region=* air=100 stock=1 rssi=-320"
    for switch in (b"cli on", b"cli off"):
        write(out / "mesh", b"\n".join([switch, b"cli deadpair on"] + [req, b"adv 1200000"] * 14 +
                                       [b"rx hex=0600a711" + b"00" * 18 + b" snr=0 region=none air=100 stock=1", req,
                                        b"more", b"cfg get", b"flush", b"cfg get"]))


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
            write(out / "load", struct.pack("<HB", len(f) // 2, 0) + f)

        # packet: the console lines and received packets in order, on a fresh node switched on
        seq = bytearray([MODE_FRESH | MODE_ON]) + struct.pack("<I", 1000)
        passed = 1
        for c in cmds:
            passed += waits(c)
            if c.startswith(("cli ", "jcli ")):
                t = unesc(c.split(" ", 1)[1])
                if t is not None and len(t) < 256:
                    seq += b"\x06" + blob(t)
            elif c.startswith("rx "):
                f = rx_fields(c)
                try:
                    wire = bytes.fromhex(f["hex"])
                    snr = int(f["snr"]) & 0xFF
                    rssi = max(-128, min(127, int(f.get("rssi", "-320")) // 4)) & 0xFF
                    air = min(int(f["air"]), 0xFFFF)
                except (KeyError, ValueError):
                    continue
                seq += b"\x90" + blob(wire) + bytes([snr, rssi]) + region_sel(f.get("region", "none"))
                seq += packet_clock(passed) + struct.pack("<H", air)
                passed = 1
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

    new_features(out)
    for p, s in pattern_pairs():
        write(out / "pattern", b"\x2f" + struct.pack("<H", 4999) + blob(p) + s)
    return 0


if __name__ == "__main__":
    sys.exit(main())
