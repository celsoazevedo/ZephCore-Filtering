# SPDX-License-Identifier: MIT
"""The filter's persisted file (version 7) in Python, for building config files to feed both drivers.

Layout as zephcore/filter/FilterCodec.cpp and the reference's PacketFilter.cpp write it: a 7-byte
header (version, enabled, rule count, channel count, spare, advert window u16), 190-byte rule
records (188 payload bytes closed by a CRC-16/CCITT-FALSE, little-endian), 50-byte channel records.
Ours may be followed by the extension block of FilterCodec.h (PARITY #16), read and written below from
that description alone.
"""

import hashlib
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


def right_hashes(data):
    """The file with every whole channel record's hash byte set from its secret, as both sides write it."""
    if len(data) < HEADER_BYTES:
        return data
    out = bytearray(data)
    first = HEADER_BYTES + data[2] * RULE_RECORD
    for off in range(first, min(first + data[3] * CHAN_RECORD, len(out) - CHAN_RECORD + 1), CHAN_RECORD):
        if out[off + 48] in (16, 32):
            out[off + 49] = hashlib.sha256(out[off + 16:off + 16 + out[off + 48]]).digest()[0]
    return bytes(out)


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


# ---------------------------------------------------------------- the extension block (PARITY #16)

EXT_MAGIC, EXT_VERSION = b"JFX\x1a", 1
EXT_DEADPAIR, EXT_SPAM, EXT_RULE = 1, 2, 3
COND_SRC, COND_RSSI = 1, 2
SPAM_DEFAULT = (0, 80)
INTERVAL_FLAGS = 0x1F


def ext_rule_field(idx, enabled, src=b"", rssi=None, extra=b""):
    """The value of a rule's field. rssi: (lo, hi, flags), endpoints signed. extra: raw conditions."""
    v = bytes([idx, enabled])
    if src:
        v += bytes([COND_SRC, len(src)]) + bytes(src)
    if rssi:
        v += bytes([COND_RSSI, 5]) + struct.pack("<HHB", rssi[0] & 0xFFFF, rssi[1] & 0xFFFF, rssi[2])
    return v + extra


def ext_block(fields, magic=EXT_MAGIC, version=EXT_VERSION):
    """A whole block from (id, value) pairs."""
    body = b"".join(bytes([i, len(v)]) + v for i, v in fields)
    out = magic + bytes([version]) + struct.pack("<H", len(body)) + body
    return out + struct.pack("<H", crc16(out))


def ext_fields(block):
    """The (id, value) pairs of a sound block, or None: magic, version, length, CRC and field bounds."""
    if len(block) < 9 or block[:4] != EXT_MAGIC or block[4] != EXT_VERSION:
        return None
    if struct.unpack_from("<H", block, 5)[0] != len(block) - 9 or crc16(block[:-2]) != struct.unpack(
            "<H", block[-2:])[0]:
        return None
    out, body = [], block[7:-2]
    while body:
        if len(body) < 2 or body[1] > len(body) - 2:
            return None
        out.append((body[0], body[2:2 + body[1]]))
        body = body[2 + body[1]:]
    return out


def ext_rule(value):
    """(enabled, src bytes, rssi or None) from a rule field's value after its index, or None when it has no
    condition or one that is unknown or malformed."""
    if not value or value[0] > 1:
        return None
    src, rssi, rest = b"", None, value[1:]
    while rest:
        if len(rest) < 2 or rest[1] > len(rest) - 2:
            return None
        cond, v = rest[0], rest[2:2 + rest[1]]
        if cond == COND_SRC and 1 <= len(v) <= 4:
            src = v
        elif cond == COND_RSSI and len(v) == 5 and v[4] and not v[4] & ~INTERVAL_FLAGS:
            rssi = struct.unpack("<hhB", v)
        else:
            return None
        rest = rest[2 + rest[1]:]
    return (value[0], src, rssi) if src or rssi else None


def split(data):
    """(the version 7 part, what follows it) of a whole file."""
    end = HEADER_BYTES + data[2] * RULE_RECORD + data[3] * CHAN_RECORD
    return data[:end], data[end:]


def conditions_text(src, rssi):
    """src= and rssi= of one rule as the drivers print them."""
    return " src=%s rssi=%d:%d:%02x" % ((src.hex(),) + (rssi or (0, 0, 0)))


def as_reference(data):
    """The reference's `cfg get` answer, after its "ok hex=", for a file of ours; ValueError if the block is not
    exactly what ours should have written: sound, without a default, in list order, each of its rules disabled in
    its version 7 record."""
    v7, block = split(data)
    if not block:
        return v7.hex()
    fields = ext_fields(block)
    if not fields:
        raise ValueError("the extension block is empty or not sound")
    out, more = bytearray(v7), ""
    dp, spam, last = 0, SPAM_DEFAULT, (0, -1)
    for fid, v in fields:
        if (fid, v[0] if fid == EXT_RULE else -1) <= last:
            raise ValueError("extension fields out of order")
        last = (fid, v[0] if fid == EXT_RULE else -1)
        if fid == EXT_DEADPAIR and v == b"\x01":
            dp = 1
        elif fid == EXT_SPAM and len(v) == 2 and v[0] <= 2 and 1 <= v[1] <= 100 and tuple(v) != SPAM_DEFAULT:
            spam = tuple(v)
        elif fid == EXT_RULE and v[0] < data[2]:
            rule = ext_rule(v[1:])
            if rule is None:
                raise ValueError("rule field %s" % v.hex())
            off = HEADER_BYTES + v[0] * RULE_RECORD
            if out[off + R_ENABLED] != 0:
                raise ValueError("rule %d is enabled in its version 7 record, without its conditions" % v[0])
            out[off + R_ENABLED] = rule[0]
            struct.pack_into("<H", out, off + R_CRC, crc16(out[off:off + RULE_PAYLOAD]))
            more += " more=%d%s" % (v[0], conditions_text(*rule[1:]))
        else:
            raise ValueError("extension field %d value %s" % (fid, v.hex()))
    head = " dp=%d spam=%d:%d" % ((dp,) + spam) if dp or spam != SPAM_DEFAULT else ""
    return bytes(out).hex() + head + more


def ext_loaded(block, nrules):
    """What loading a file with this block must do beyond the version 7 part, when nrules rules load:
    (dead pairs on, spam mode, threshold, {rule: (enabled, src, rssi)}). A block that is not sound changes
    nothing. A rule is None, and must be disabled, when its field is not understood, holds no condition, or is
    not the only one that names it."""
    dp, spam, rules = 0, list(SPAM_DEFAULT), {}
    for fid, v in ext_fields(block) or ():
        if fid == EXT_DEADPAIR and len(v) == 1:
            dp = int(v[0] == 1)
        elif fid == EXT_SPAM and len(v) == 2:
            if v[0] <= 2:
                spam[0] = v[0]
            if 1 <= v[1] <= 100:
                spam[1] = v[1]
        elif fid == EXT_RULE and v and v[0] < nrules:
            rule = ext_rule(v[1:])
            rules[v[0]] = rule if v[0] not in rules and rule and (rule[1] or rule[2]) else None
    return dp, spam[0], spam[1], rules
