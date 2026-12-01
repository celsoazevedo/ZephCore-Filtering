# SPDX-License-Identifier: MIT
"""The filter's persisted file (version 7) in Python, for building config files to feed both drivers.

Layout as zephcore/filter/FilterCodec.cpp and the reference's PacketFilter.cpp write it: a 7-byte
header (version, enabled, rule count, channel count, spare, advert window u16), 190-byte rule
records (188 payload bytes closed by a CRC-16/CCITT-FALSE, little-endian), 50-byte channel records.
"""

import struct

HEADER_BYTES = 7
RULE_PAYLOAD = 188
RULE_RECORD = 190
CHAN_RECORD = 50

# Rule payload offsets (FilterCodec.cpp R_*).
R_ENABLED, R_ACTION, R_TYPE_LO, R_ROUTE = 0, 1, 2, 3
R_HOPS, R_LEN, R_SNR = 4, 10, 16
R_PATH_BYTES, R_PATH_LEN, R_PATH_COUNT, R_PATH_POS, R_HSIZE = 22, 38, 42, 43, 44
R_CHAN_MASK, R_CHAN_HASH, R_CHAN_FLAGS = 48, 52, 53
R_SENDER, R_TEXT, R_REGIONS = 54, 86, 150
R_PROB, R_THROTTLE, R_TYPE_HI, R_RESERVED, R_CRC = 182, 184, 186, 187, 188

# Struct padding of the reference's record (PARITY #9: kept by the reference, zero here). Byte 187 is
# the reserved byte both refuse when non-zero; it is not in this list.
PADDING = (9, 15, 21, 45, 46, 47, 183)


def crc16(data):
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def _put_str(out, off, size, s):
    b = s if isinstance(s, (bytes, bytearray)) else s.encode("latin-1")
    b = b[:size]
    out[off:off + len(b)] = b


def rule_payload(r):
    """188 payload bytes of a rule given as a dict (missing keys are zero / unset)."""
    out = bytearray(RULE_PAYLOAD)
    out[R_ENABLED] = r.get("enabled", 1)
    out[R_ACTION] = r.get("action", 1)
    t = r.get("type", 0)
    out[R_TYPE_LO] = t & 0xFF
    out[R_TYPE_HI] = (t >> 8) & 0xFF
    out[R_ROUTE] = r.get("route", 0)
    for off, key in ((R_HOPS, "hops"), (R_LEN, "len"), (R_SNR, "snr")):
        lo, hi, fl = r.get(key, (0, 0, 0))
        struct.pack_into("<HHB", out, off, lo & 0xFFFF, hi & 0xFFFF, fl)
    entries = r.get("path", [])
    for i, e in enumerate(entries[:4]):
        out[R_PATH_BYTES + 4 * i:R_PATH_BYTES + 4 * i + len(e[:4])] = e[:4]
        out[R_PATH_LEN + i] = r.get("path_len", [len(x) for x in entries])[i]
    out[R_PATH_COUNT] = r.get("path_count", len(entries))
    out[R_PATH_POS] = r.get("path_pos", 0)
    out[R_HSIZE] = r.get("hsize", 0)
    struct.pack_into("<I", out, R_CHAN_MASK, r.get("chan_mask", 0) & 0xFFFFFFFF)
    out[R_CHAN_HASH] = r.get("chan_hash", 0)
    out[R_CHAN_FLAGS] = r.get("chan_flags", 0)
    _put_str(out, R_SENDER, 32, r.get("sender", b""))
    _put_str(out, R_TEXT, 64, r.get("text", b""))
    _put_str(out, R_REGIONS, 32, r.get("regions", b""))
    out[R_PROB] = r.get("prob", 0)
    struct.pack_into("<H", out, R_THROTTLE, r.get("throttle", 0))
    for off, val in r.get("raw", {}).items():   # byte overrides, e.g. padding or invalid values
        out[off] = val
    return out


def rule_record(r, crc=True):
    p = rule_payload(r)
    c = crc16(p) if crc is True else crc
    return bytes(p) + struct.pack("<H", c & 0xFFFF)


def chan_record(name, secret, slen=None, hsh=None):
    out = bytearray(CHAN_RECORD)
    _put_str(out, 0, 16, name)
    out[16:16 + len(secret[:32])] = secret[:32]
    out[48] = len(secret) if slen is None else slen
    out[49] = 0 if hsh is None else hsh
    return bytes(out)


def header(version=7, enabled=1, nrules=0, nchans=0, rl=0, spare=0):
    return bytes([version, enabled, nrules, nchans, spare]) + struct.pack("<H", rl)


def build(rules=(), chans=(), version=7, enabled=1, rl=0, nrules=None, nchans=None):
    """A whole file. rules: dicts (or ready 190-byte records); chans: ready 50-byte records."""
    recs = [r if isinstance(r, (bytes, bytearray)) else rule_record(r) for r in rules]
    return (header(version, enabled, len(recs) if nrules is None else nrules,
                   len(chans) if nchans is None else nchans, rl)
            + b"".join(recs) + b"".join(chans))


def zero_padding(data):
    """The file this port writes for the same state as a reference file whose rule records carry
    non-zero padding: padding zeroed and each rule CRC recomputed (PARITY #9)."""
    if len(data) < HEADER_BYTES:
        return data
    out = bytearray(data)
    for i in range(data[2]):
        off = HEADER_BYTES + i * RULE_RECORD
        if off + RULE_RECORD > len(out):
            break
        for p in PADDING:
            out[off + p] = 0
        struct.pack_into("<H", out, off + R_CRC, crc16(out[off:off + RULE_PAYLOAD]))
    return bytes(out)
