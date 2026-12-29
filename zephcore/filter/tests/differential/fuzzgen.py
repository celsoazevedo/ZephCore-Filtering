# SPDX-License-Identifier: MIT
"""Session generator for the differential fuzzer.

A session is a list of blocks; a block is a tuple of items, each a protocol command line or a
comparator directive ("#! name"). Blocks are what the shrinker removes, so a sequence whose meaning
depends on staying together (a probe of a documented difference, a flush before a long clock jump)
is one block. Everything is drawn from one random.Random(seed): a seed reproduces a session.

The generator keeps a model of what it asked for (channels, regions, rules, the clock) so that
packets can be derived from the rules just added, and so that inputs with documented
platform-dependent or deliberately different results only appear inside their probe blocks.

Every session starts with `switch whole`, so `cli off` stops the whole filter in the reference too
(PARITY #30).

Every boot (the session's start, reboot, wipe) is followed in the same block by `cli on` or
`cli off`, before anything else reaches the filter: a boot without a usable config file leaves the
filter off here and on in the reference (PARITY #13). Two exceptions: a reboot inside the parity3,
parity9, parity6load, parity7, parity13, and parity16 probes, after which the `cli on` or `cli off`
comes once the probe's closing `wipe` is done; and gen_filter_off()'s reboots, each from a file that
both sides have just saved. The first block holds the `switch` and the first boot's, and the shrinker
keeps it.

Every packet carries its own rssi=, also when the same bytes come again. Packets are fed one at a time, as
ZephCore finishes one before it reads the next.
"""

import hashlib
import os
import random
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "oracle"))
sys.path.insert(0, os.path.join(HERE, ".."))

from oracle_client import (PUBLIC_PSK, esc, group_payload, group_text, hashtag_secret,  # noqa: E402
                           channel_hash, packet)
import capacity as caplib  # noqa: E402
import cfgcodec  # noqa: E402
import errkinds  # noqa: E402
import fuzzcmp  # noqa: E402

# Payload types and routes.
T_REQ, T_RESPONSE, T_TXT_MSG, T_ACK, T_ADVERT, T_GRP_TXT, T_GRP_DATA, T_ANON_REQ = range(8)
T_PATH, T_TRACE, T_MULTIPART, T_CONTROL = 8, 9, 10, 11
T_RAW = 15
R_TFLOOD, R_FLOOD, R_DIRECT, R_TDIRECT = 0, 1, 2, 3

# Every 32-byte encoding of a point of order 1, 2, 4 or 8 (CORE#3): the eight points with either sign bit,
# and the non-canonical y = p and y = p + 1.
SMALL_ORDER_KEYS = [bytes.fromhex(h) for h in (
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0000000000000000000000000000000000000000000000000000000000000080",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000080",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")]

TYPE_NAMES = {"advert": T_ADVERT, "txt": T_GRP_TXT, "data": T_GRP_DATA, "req": T_REQ, "response": T_RESPONSE,
              "msg": T_TXT_MSG, "ack": T_ACK, "anonreq": T_ANON_REQ, "path": T_PATH, "trace": T_TRACE,
              "multipart": T_MULTIPART, "control": T_CONTROL, "raw": T_RAW}

SENDERS = ["Alice", "Bob", "bob", "SpamBot", "Bot42", "Bot", "Test Bot", "DF)EQ4X:", "Carol", "BotA",
           "WeatherBot", "x", "MySpamBot2", "Alice2", "AliceBob", "xxBob", "P/M£<$£H", "John\U0001F600",
           "(Alice|Bob)", "a|b", "Dan", "some", "q" * 40, "Z9"]
TEXTS = ["hello", "hello world", "BEACON 123", "BEACON", "RX in place now", "RX OK", "RX  OK", "ID:123",
         "ID: 042", "ID:12", "PING", "PONG", "note: hi", "name: test: this is a test: hello", "OK then RX",
         "v1.2", "v1x2", "[TEST]", "say\"OK\"", "a" * 60, "a" * 20 + "b", "BOT", "BOT here", "x BOT y",
         "emoji \U0001F600 ok", "\tleading tab", "", "123", "-12", "12.5", "abc2", "trailing  "]
CHAN_NAMES = ["#test", "#memes", "#defer", "#local", "#weather", "#chat", "#auction", "#foo", "#mychan",
              "#wardriving", "#a", "#xy", "#noisy", "#chan32"]
PRIV_NAMES = ["priv", "admin", "two words", "k32", "Ops", "été", "Z"]
REGION_NAMES = ["TestNorth", "TestSouth", "TestNorthEast", "Foo", "#Foo", "Bar", "#Bar", "$priv", "R-1", "a",
                "Ab", "AbC", "é", "#", "Foo2", "TestN", "XX"]
BAD_REGION_NAMES = ["none", "*", "bad name", "a.b", "x" * 31, "", "Fo,o"]
JUNK_PATTERNS = ["[a", "a**", "*Bot", "A^B", "^$", ".*", "a|", "|a", "a||b", "a|b|c|d|e|f|g|h|i", "\\d{3}",
                 "a*a*a*a*a*a*b", "(a|b)", "[^0-9]+$", "^[A-Za-z0-9_]+$", "\\[[^\\]]*\\]", "^-?\\d+\\.?\\d*$",
                 "x\\|y", "[|]", "\\", "a\\", "[]", "[^]", "^\\s+", "\\w+\\W", "^.{2}$", "[z-a]", "[\x7f-\xff]",
                 "é+", "^.........$", "a+?", "^*", "$a", "a$b"]

# Patterns whose match exhausts TinyRegex's step budget on the subject paired with them.
PATHOLOGICAL = [("a*a*a*a*a*a*b", "a" * 60), ("a*a*a*a*a*a*b", "a" * 30), ("(a*)*b", "a" * 50),
                (".*.*.*.*.*x", "y" * 80), ("a*a*a*a*b|c", "a" * 45), ("\\w*\\w*\\w*\\w*!", "w" * 60),
                ("a?a?a?a?a?a?aaaaaa", "aaaaaa"), ("[ab]*[ab]*[ab]*c", "ab" * 30), ("x*x*x*x*x*x*x*y", "x" * 25)]

# Group-text bodies that probe the sender/text split (after the 5-byte header).
TRICKY_BODIES = [b"Bob \t: hi", b"Bob:\r\n\t hi", b": no sender", b"Alice:", b"Alice: ", b"a:b:c", b"a: b: c",
                 b"x\x00y: z", b"Bob\x00: hi", b"  : x", b"\t\t", b"", b":", b": ", b"::", b"a::b", b"DF)EQ4X:: hello",
                 b"Alice:hi", b"Alice : hi", b"Alice\t: \t hi", b"\xc3\xa9t\xc3\xa9: caf\xc3\xa9", b"q" * 170,
                 b"s" * 60 + b": " + b"t" * 100, b"a: " + b"a" * 120]

# The pattern alphabet for random patterns, and subjects drawn from the letters they use.
REGEX_TOKENS = ["a", "b", "c", "A", "1", " ", ".", "*", "+", "?", "^", "$", "|", "\\", "\\d", "\\w", "\\s",
                "\\D", "\\W", "\\S", "[", "]", "[ab]", "[^a]", "[a-c]", "-", "\\.", "\\|", "x", ":"]
SUBJECT_CHARS = "aabbc A1 x:.-|"

MAX_CLOCK = 1 << 62


def _sha(b):
    return hashlib.sha256(b).digest()


def colliding_keys(target, n, salt):
    """n distinct 16-byte keys whose channel hash is target, deterministic."""
    out, i = [], 0
    while len(out) < n:
        k = _sha(b"%s-%d" % (salt, i))[:16]
        if channel_hash(k) == target:
            out.append(k)
        i += 1
    return out


PUBLIC_COLLIDERS = colliding_keys(0x11, 6, b"public")
TEST_HASH = channel_hash(hashtag_secret("#test"))
TEST_COLLIDERS = colliding_keys(TEST_HASH, 4, b"test")


def regex_escape(s):
    out = []
    for ch in s:
        if ch in ".^$*+?[]\\|":
            out.append("\\" + ch)
        else:
            out.append(ch)
    return "".join(out)


def name_char_ok(c):
    return c in (0x2D, 0x24, 0x23) or 0x30 <= c <= 0x39 or c >= 0x41


class Model:
    """What the generator asked for. Approximate: commands may fail; it only steers generation."""

    def __init__(self):
        self.t = 0
        self.since_loop = 0
        self.self_key = bytes([0xEE]) * 32
        self.regions = []            # exact stored names, as RegionMap::putRegion would keep them
        self.channels = {"Public": PUBLIC_PSK}
        self.intents = []            # recent rule intents, most recent last
        self.nrules = 0
        self.window_h = 0
        self.throttles = []
        self.origins = [_sha(b"origin")]   # public keys of adverts seen before
        self.wires = []              # recent packets, to receive again
        self.repeaters = [bytes([0x10, 0x11, 0x12]), bytes([0xA1, 0xB2, 0xC3]), bytes([0x30, 0x31, 0x32]),
                          bytes([0xEE, 0xEE, 0xEE])]

    def boot(self):
        self.t = 0
        self.since_loop = 0

    def reset_store(self):
        """A boot without a usable config file."""
        self.boot()
        self.channels = {"Public": PUBLIC_PSK}
        self.nrules = 0

    def region_put(self, name):
        b = name.encode("utf-8")
        if not b or len(b) >= 31 or name == "none" or not all(name_char_ok(c) for c in b):
            return
        key = b[1:] if b[:1] == b"#" else b
        for r in self.regions:
            rb = r.encode("utf-8")
            if (rb[1:] if rb[:1] == b"#" else rb) == key:
                return
        if len(self.regions) < 32:
            self.regions.append(name)


DEFAULT_CAPACITY = caplib.DEFAULT


class Gen:
    def __init__(self, seed, length=None, capacity=DEFAULT_CAPACITY):
        self.rng = random.Random(seed)
        self.m = Model()
        self.blocks = []
        n = self.rng.choice([40, 80, 150, 300, 500, 800]) if length is None else length
        self.length = n
        self.max_rules, self.max_chans, self.bucket, self.pairs, self.scorer = capacity
        self.slice_origins = slice_origins(self.bucket)

    # ------------------------------------------------------------ helpers

    def r(self):
        return self.rng.random()

    def pick(self, seq):
        return self.rng.choice(seq)

    def emit(self, *items):
        self.blocks.append(tuple(items))

    def cli(self, text):
        """A cli command from text (str, sent as UTF-8) or raw bytes; sometimes by the word of 1.19.1-f1."""
        return ("cli " if self.rng.random() < 0.95 else "jcli ") + esc(text)

    def rand_rssi(self):
        """An RSSI in quarter-dBm: mostly what a radio reports, sometimes at or past the ends of int16 dBm."""
        g = self.rng
        x = g.random()
        if x < 0.9:
            return g.randint(-140 * 4, -10 * 4)
        if x < 0.97:
            return g.randint(-1000, 200)
        return g.choice([0, 1, -1, 2, -2, 32767 * 4, 32767 * 4 + 2, 32767 * 4 + 3, 32768 * 4, -32768 * 4,
                         -32768 * 4 - 2, -32768 * 4 - 3, 400000, -400000])

    def rx(self, wire, snr=0, region="*", air=0, stock=1, rssi=None):
        """An rx command."""
        return "rx hex=%s snr=%d region=%s air=%d stock=%d rssi=%d" % (
            wire.hex(), snr, region, air, stock, self.rand_rssi() if rssi is None else rssi)

    def onoff(self):
        """What follows every boot (PARITY #13): mostly on, sometimes off, which keeps the filter off."""
        return "cli on" if self.rng.random() < 0.8 else "cli off"

    def generate(self):
        g = self.rng
        self.emit("switch whole", self.onoff())
        # a little setup so content rules have something to bite on
        for _ in range(g.randint(0, 3)):
            self.gen_region()
        while sum(len(b) for b in self.blocks) < self.length:
            x = g.random()
            if x < 0.42:
                self.gen_rx()
            elif x < 0.72:
                self.gen_cli()
            elif x < 0.82:
                self.gen_clock()
            elif x < 0.86:
                self.emit(self.pick(["loop", "flush", "flush", "loop"]))
                self.m.since_loop = 0
                if self.blocks[-1][0] == "flush":
                    self.m.t += 3000
            elif x < 0.89:
                self.emit(self.pick(["dump", "dump", "more"]))
            elif x < 0.935:
                self.gen_persist()
            elif x < 0.95:
                self.gen_region()
            elif x < 0.958:
                self.gen_self()
            elif x < 0.965:
                self.gen_probe()
            elif x < 0.977:
                self.gen_bulk()
            else:
                self.gen_misc()
        return self.blocks

    def gen_bulk(self):
        """Many rules, many channels, an advert burst or a crowded channel hash."""
        g = self.rng
        k = g.choice(["rules", "chans", "adverts", "adverts", "adverts", "collide", "patterns", "patterns", "deadpairs",
                      "deadpairs", "deadpairs", "off", "off", "off"] + ["spam", "spam"] * bool(self.scorer))
        if k == "deadpairs":
            return self.gen_dead_pairs()
        if k == "off":
            return self.gen_filter_off()
        if k == "spam":
            return self.gen_spam()
        if k == "patterns":
            # pattern engine torture: one pattern rule at a time on Public traffic with random subjects
            self.emit(self.cli("clear"))
            self.m.nrules = 0
            for _ in range(g.randint(1, 4)):
                field = self.pick(["sender", "text"])
                if g.random() < 0.3:
                    p, subj = self.pick(PATHOLOGICAL)
                else:
                    p, subj = self.random_pattern(31 if field == "sender" else 63), None
                act = self.pick(["", " action=forward"])
                self.emit(self.cli("add %s%s" % (self.quote(field, p), act)))
                for _ in range(g.randint(5, 25)):
                    x = subj[:g.randint(1, len(subj))] if subj and g.random() < 0.7 else self.random_subject()
                    other = self.random_subject() or "z"
                    sender, text = (x, other) if field == "sender" else (other, x)
                    pt = group_text(sender or "q", text, ts=g.randrange(1 << 32))
                    wire = packet(R_FLOOD, T_GRP_TXT, group_payload(PUBLIC_PSK, pt[:160]))
                    self.emit(self.rx(wire, air=7))
                self.emit(self.cli("stats"), self.cli("clear"))
            return
        if k == "rules":
            for _ in range(g.randint(10, 34)):
                self.emit(self.cli(self.gen_add() if g.random() < 0.7 else self.pick(
                    ["add type=advert", "add chan=#test sender=^SpamBot$ text=^BEACON hops=[2,*]",
                     "add type=txt,data snr=[*,-8.5]", "add route=flood path=^A1B2C3",
                     "add type=advert route=flood path=^A1B2C3 throttle=3600", "add chan=#foo sender=^Alice$ "
                     "action=forward", "add region=unscoped", "add text=\"^RX in place\" prob=50",
                     "add sender=^Alice$|^Bob$|^Carol$|^Dan$ chan=#local,#weather",
                     "add type=req,msg src=A1,B2 rssi=[*,-110]", "insert 0 src=10 action=forward",
                     "insert 1 rssi=(-90,-40)", "replace 0 src=01,02,03,04 type=response"])))
            self.emit(self.cli("list"))
            for start in (1, 3, 7, 12, 20, 31):
                self.emit(self.cli("list %d" % start))
        elif k == "chans":
            for i in range(g.randint(10, 34)):
                if g.random() < 0.5:
                    self.emit(self.cli("chan add #c%d" % i))
                    self.m.channels["#c%d" % i] = hashtag_secret("#c%d" % i)
                else:
                    key = bytes(g.randrange(256) for _ in range(g.choice([16, 32])))
                    self.emit(self.cli("chan add p%d %s" % (i, key.hex())))
                    self.m.channels["p%d" % i] = key
            for c in ("chan list", "chan list 5", "chan list 13", "chan list 20", "chan list 31", "chan"):
                self.emit(self.cli(c))
        elif k == "adverts":
            if g.random() < 0.8:
                n = g.choice([1, 2, 48, 720])
                self.emit(self.cli("ratelimit advert %d" % n))
                self.m.window_h = n
            # enough for false positives: a bucket's bits are crowded at about one origin per byte
            count = g.choice([5, 20, 60, min(600, self.bucket), min(600, self.bucket * 2)])
            if g.random() < 0.3:
                self.emit(self.cli("off"))
            origins = [bytes(g.randrange(256) for _ in range(32)) for _ in range(count)]
            self.m.origins = origins[:8]
            slice_ms = max(1, self.m.window_h * 60 // 7) * 60000
            for rep in range(g.choice([1, 2, 3, 9])):
                for o in origins if rep == 0 else g.sample(origins, min(30, count)):
                    p = o + bytes(g.randrange(256) for _ in range(68))
                    wire = packet(R_FLOOD, T_ADVERT, p, path=bytes([0x10, 0x20]))
                    self.emit(self.rx(wire, air=g.randint(0, 900), stock=1 if g.random() < 0.97 else 0))
                    if self.slice_origins and rep == 0 and g.random() < 1.2 / self.slice_origins:
                        self.step(slice_ms + 60000)   # the next slice takes new origins again
                    if g.random() < 0.02:
                        self.step(g.choice([1000, 60000, slice_ms // 3]))
                if g.random() < 0.7:
                    self.step(g.choice([60000, slice_ms - 1, slice_ms, slice_ms + 60000,
                                        3600000 * max(1, self.m.window_h) - 60000, 3600000 * self.m.window_h,
                                        3600000 * self.m.window_h + slice_ms]))
                    self.emit(self.cli("ratelimit"))
            self.emit(self.cli("ratelimit"), self.cli(""), "dump")
        else:
            keys = PUBLIC_COLLIDERS[:g.randint(3, 6)]
            for i, k2 in enumerate(keys):
                self.emit(self.cli("chan add col%d %s" % (i, k2.hex())))
                self.m.channels["col%d" % i] = k2
            self.emit(self.cli("chan add alias %s" % keys[0].hex()))
            for k2 in [PUBLIC_PSK] + keys:
                pl = group_payload(k2, group_text(self.pick(SENDERS), self.pick(TEXTS)))
                wire = packet(R_FLOOD, T_GRP_TXT, pl)
                self.emit(self.rx(wire, air=10))

    # ------------------------------------------------------------ dead pairs

    def fresh_boot(self, *items):
        """A wipe, the filter on or, more rarely, off, then items, as one block."""
        self.emit("wipe", self.pick(["cli on"] * 9 + ["cli off"]), *items)
        self.m.reset_store()

    def switch(self):
        """A command that turns the filter on or off, or leaves it as it is."""
        return self.cli(self.pick(["off", "off", "off", "on", "on", "enable all", "disable all"]))

    def request(self, anon, key, dst):
        g = self.rng
        if anon:
            body = bytes([dst]) + key + bytes(g.randrange(256) for _ in range(g.randint(3, 40)))
            ptype = T_ANON_REQ
        else:
            body = bytes([dst, key[0]]) + bytes(g.randrange(256) for _ in range(g.randint(3, 40)))
            ptype = T_REQ
        path = bytes(g.randrange(256) for _ in range(g.randint(0, 4)))
        return packet(self.pick([R_FLOOD, R_FLOOD, R_FLOOD, R_TFLOOD]), ptype, body, path=path)

    def reply(self, requester, target):
        g = self.rng
        ptype = self.pick([T_RESPONSE, T_RESPONSE, T_PATH, T_TXT_MSG])
        body = bytes([requester, target]) + bytes(g.randrange(256) for _ in range(g.randint(0, 40)))
        if g.random() < 0.5:
            return packet(R_FLOOD, ptype, body, path=bytes(g.randrange(256) for _ in range(g.randint(0, 3))))
        hop = self.m.self_key[:1] if g.random() < 0.5 else bytes([g.randrange(256)])
        return packet(R_DIRECT, ptype, body, path=hop + bytes([g.randrange(256)]))

    def pair_status(self):
        self.emit(self.pick(["more", self.cli("deadpair"), self.cli("deadpair status")]))

    def gen_dead_pairs(self):
        """Hours or days of flood requests and logins, answered or not."""
        g = self.rng
        self.fresh_boot(self.cli("deadpair on"))
        if g.random() < 0.5:   # the hour the table counts from, and the first request in it
            self.step(g.randrange(3 * 3600000))
        n = g.choice([1, 1, 2, 4, 12, self.pairs + 10])
        targets = [g.randrange(256) for _ in range(g.choice([1, 2, 8, 40]))]
        if g.random() < 0.3:
            targets.append(self.m.self_key[0])
        pairs = [(g.random() < 0.4, bytes(g.randrange(256) for _ in range(32)), self.pick(targets)) for _ in range(n)]
        for a in pairs[:2]:   # the same login prefix, and the same requester byte, from another key
            pairs.append((a[0], a[1][:g.choice([1, 4])] + bytes(g.randrange(256) for _ in range(31))[:31], a[2]))
        pairs = [(a, (k + bytes(32))[:32], d) for a, k, d in pairs]
        answers = g.choice([0.0, 0.0, 0.05, 0.3])
        gap = g.choice([1, 5, 10, 15, 20, 30]) * 60000
        for _ in range(g.choice([15, 30, 60])):
            anon, key, dst = self.pick(pairs) if n > 4 else self.pick(pairs[:max(1, n)])
            stock = 1 if g.random() < 0.95 else 0
            region = "*" if g.random() < 0.97 else "none"
            self.emit(self.rx(self.request(anon, key, dst), region=region, air=g.choice([0, 7, 300]), stock=stock))
            if g.random() < answers:
                self.emit(self.rx(self.reply(key[0], dst), region="none"))
            x = g.random()
            if x < 0.75:
                self.step(gap + g.randint(-30000, 30000))
            elif x < 0.85:
                self.step(g.choice([3600000, 3599999, 3600001, 7200000, 7199999, 60000, 59999, 6 * 3600000]))
            elif x < 0.9:
                self.step(g.choice([1, 2, 5, 6]) * 86400000 + g.randint(0, 3600000))
            elif x < 0.95:   # about the seven days after which a pair is forgotten, on or off
                off = g.random() < 0.3
                if off:
                    self.emit(self.pick([self.cli("off"), self.cli("deadpair off")]))
                self.step(7 * 86400000 + g.randint(-gap, 2 * 3600000))
                if off:
                    self.emit("cli on", self.cli("deadpair on"))
            if g.random() < 0.15:
                self.pair_status()
            if g.random() < 0.02:
                self.emit(self.pick([self.cli("deadpair clear"), self.cli("deadpair off"), self.switch(),
                                     self.cli("stats reset"), "flush"]))
                self.emit("cli on", self.cli("deadpair on"))
        if n > self.pairs:
            for anon, key, dst in pairs:
                self.emit(self.rx(self.request(anon, key, dst)))
                if g.random() < 0.05:
                    self.step(g.choice([60000, 600000, 3600000]))
        self.emit("more", "dump")
        if g.random() < 0.5:   # the switch is kept, the table is not
            self.emit("flush", "reboot", self.onoff())
            self.m.boot()
            self.emit(self.rx(self.request(*pairs[0])), "more", "cfg get")

    # ------------------------------------------------------------ spam

    WORDS = ("the net is up on node seven tonight good signal from hill top anyone near river test ok thanks "
             "morning all battery low weather rain wind copy that see you repeater down again").split()

    def new_name(self):
        """A sender name nobody used before: a person's, or one that looks random."""
        g = self.rng
        x = g.random()
        if x < 0.4:
            return self.pick(["Ana", "Rui", "Tom", "Kay", "Lee", "Max", "Zoe", "Ivo"]) + self.pick(
                ["", " ", "-", "_"]) + self.pick(["home", "car", "mob", "M", "node", "two"]) + str(g.randint(0, 99))
        if x < 0.85:
            return "".join(self.pick("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
                           for _ in range(g.randint(4, 12)))
        return self.pick(["\U0001F680%d", "é%d", "%d", "node-%d", "    %d", "X%dX"]) % g.randint(0, 9999)

    def line(self):
        g = self.rng
        return " ".join(self.pick(self.WORDS) for _ in range(g.choice([1, 2, 4, 8, 16])))

    def vary(self, line):
        """The same line as a spammer would disguise it."""
        g = self.rng
        x = g.random()
        if x < 0.6:
            return line
        if x < 0.7:
            return line.upper()
        if x < 0.8:
            return line + self.pick(["!", "!!!", " ", ".", " %d" % g.randint(0, 99)])
        if x < 0.9:
            return line.replace(" ", self.pick(["  ", "-", ", "]))
        return self.line() + self.pick([". ", "! ", "? ", "\n"]) + line

    def conversation(self, n):
        """n messages as (milliseconds before it, first hop, channel, sender, text)."""
        g = self.rng
        people = [self.new_name() for _ in range(g.choice([3, 20, 140]))]
        hubs = [g.randrange(256) for _ in range(g.choice([1, 3, 12]))]
        chans = ["Public", "#test"]
        old_lines = [self.line()]
        out = []
        while len(out) < n:
            x = g.random()
            hop, chan = self.pick(hubs), self.pick(chans)
            if x < 0.45:     # ordinary talk
                for _ in range(g.randint(1, 8)):
                    out.append((g.randint(2000, 600000), self.pick(hubs), chan, self.pick(people), self.line()))
            elif x < 0.6:    # one sender, one line, over and over
                who = self.pick(people) if g.random() < 0.5 else self.new_name()
                what, dt = self.pick(old_lines + [self.line()]), g.choice([500, 3000, 15000, 25000, 120000])
                old_lines.append(what)
                for _ in range(g.randint(3, 14)):
                    out.append((dt + g.randint(0, 2000), hop, chan, who, self.vary(what)))
            elif x < 0.75:   # one line, a new name each time
                what, dt = self.pick(old_lines + [self.line()]), g.choice([1000, 8000, 60000, 900000])
                old_lines.append(what)
                for _ in range(g.randint(3, 14)):
                    out.append((dt, hop if g.random() < 0.8 else self.pick(hubs), chan, self.new_name(), self.vary(what)))
            elif x < 0.88:   # a surge of new names, each with its own line
                for _ in range(g.randint(4, 25)):
                    out.append((g.randint(500, 40000), hop, chan, self.new_name(), self.line()))
            elif x < 0.95:   # a pause: to the edges of the decay, tick and rotation periods
                h = 3600000
                out.append((g.choice([600000, h, 6 * h, 24 * h, 73 * h, 7 * 24 * h, 15 * 24 * h, (1 << 16) * 4000,
                                      (1 << 24) * 4000]) + g.randint(-5000, 5000), hop, chan, self.pick(people),
                            self.line()))
            else:            # odd names and texts
                out.append((g.randint(0, 5000), self.pick([hop, 0]), chan, self.pick(["", " ", "a" * 31, "\U0001F600", "1"]),
                            self.pick(["", " ", "!!!", "a", "x" * 120, "Hi. Hi. Hi. Hi.", "....", "1 2 3 4"])))
            if len(old_lines) > 6:
                old_lines = old_lines[-6:]
        return out[:n]

    def gen_spam(self):
        """A conversation through the filter with the scorer on."""
        g = self.rng
        mode = self.pick(["shadow", "drop", "drop"])
        self.fresh_boot(self.cli("chan add #test"), self.cli("spam " + mode))
        self.m.channels["#test"] = hashtag_secret("#test")
        if g.random() < 0.7:
            self.emit(self.cli("spam threshold %d" % g.choice([1, 20, 35, 50, 60, 70, 80, 100, g.randint(1, 100)])))
        if g.random() < 0.3:
            self.emit(self.cli(self.pick(["add type=txt sender=^Ana action=forward", "add type=txt text=test",
                                          "add chan=#test throttle=60", "add type=txt prob=50"])))
        if g.random() < 0.7:
            self.step(6 * 3600000 + g.randint(-2000, 2000))
        for dt, hop, chan, who, what in self.conversation(g.choice([20, 60, 150])):
            self.step(dt)
            pt = group_text(who, what, ts=g.randrange(1 << 32))[:168]
            path = bytes([hop]) + bytes(g.randrange(256) for _ in range(g.randint(0, 3))) if hop else b""
            wire = packet(R_FLOOD if g.random() < 0.95 else R_DIRECT, T_GRP_TXT,
                          group_payload(self.m.channels[chan], pt), path=path)
            self.emit(self.rx(wire, air=g.choice([0, 200])))
            if g.random() < 0.3:
                self.emit(self.pick(["more", self.cli("spam")]))
            if g.random() < 0.01:
                self.emit(self.cli("spam " + self.pick(["off", "shadow", "drop", "reset", "threshold 40"])))
            if g.random() < 0.01:   # switched off and on again it starts to learn again (PARITY #27)
                self.emit(self.pick([self.cli("off"), self.cli("off"), self.cli("disable all")]))
                if g.random() < 0.5:
                    self.step(g.choice([1000, 3600000, 6 * 3600000]))
            if g.random() < 0.03:   # with the filter on, this restarts nothing
                self.emit(self.pick(["cli on", "cli on", self.cli("enable all")]))
        self.emit("more", "dump")
        if g.random() < 0.5:   # mode and threshold are kept, what was learned is not
            self.emit("flush", "reboot", self.onoff(), self.cli("spam"), "cfg get")
            self.m.boot()

    # ------------------------------------------------------------ off

    # Rules that would decide much of mixed_traffic() if the filter were on.
    STRONG_RULES = ["add", "add type=advert", "add type=advert action=forward", "add type=txt sender=^Ana",
                    "add type=txt action=forward", "add type=req,anonreq", "add type=req action=forward", "add hops=[0,2]",
                    "add type=txt throttle=60", "add chan=Public text=e", "add type=advert prob=50", "add src=10,20",
                    "add rssi=[*,-90]", "add type=response,path,msg", "add chanhash=11 action=forward"]

    def parts(self):
        """Commands that switch on one or more of the parts with a switch of their own."""
        g = self.rng
        cmds = ["ratelimit advert %d" % g.choice([1, 2, 6, 48]), "deadpair on"] + (
            ["spam " + self.pick(["shadow", "drop", "drop"])] if self.scorer else [])
        return g.sample(cmds, g.randint(1, len(cmds)))

    def cast(self):
        """Who sends mixed_traffic(): the adverts' origins, the requests and logins, the names, and a line that is sent
        again and again."""
        g = self.rng
        return ([bytes(g.randrange(256) for _ in range(32)) for _ in range(g.choice([1, 2, 5]))],
                [(g.random() < 0.4, bytes(g.randrange(256) for _ in range(32)), g.randrange(256))
                 for _ in range(g.choice([1, 2, 3]))],
                [self.new_name() for _ in range(6)], self.line())

    def mixed_traffic(self, n, cast):
        """n steps of a node's day as command lines: adverts, requests and logins that go unanswered or not, and
        channel messages."""
        g = self.rng
        origins, asks, names, what = cast
        out = []
        while len(out) < n:
            x = g.random()
            stock = 1 if g.random() < 0.95 else 0
            air = g.choice([0, 7, 300, g.randint(0, 2000)])
            if x < 0.3:
                wire = packet(R_FLOOD if g.random() < 0.9 else R_TFLOOD, T_ADVERT,
                              self.pick(origins) + bytes(g.randrange(256) for _ in range(68)),
                              path=bytes(g.randrange(256) for _ in range(g.randint(0, 3))))
                out.append((g.choice([1000, 600000, 3600000]), self.rx(wire, air=air, stock=stock)))
            elif x < 0.65:
                anon, key, dst = self.pick(asks)
                out.append((g.choice([5, 10, 15, 30]) * 60000 + g.randint(-30000, 30000),
                            self.rx(self.request(anon, key, dst), air=air, stock=stock)))
                if g.random() < 0.1:
                    out.append((1000, self.rx(self.reply(key[0], dst), region="none")))
            else:
                who, text = (self.new_name(), what) if g.random() < 0.6 else (self.pick(names), self.line())
                pt = group_text(who, self.vary(text), ts=g.randrange(1 << 32))[:168]
                wire = packet(R_FLOOD, T_GRP_TXT if g.random() < 0.95 else T_GRP_DATA, group_payload(PUBLIC_PSK, pt),
                              path=bytes([0x10]))
                out.append((g.choice([500, 8000, 60000]), self.rx(wire, air=air, stock=stock)))
        return out[:n]

    def traffic(self, n, cast):
        """mixed_traffic(), with a look at the state now and then."""
        g = self.rng
        for dt, line in self.mixed_traffic(n, cast):
            self.step(dt)
            self.emit(line)
            if g.random() < 0.05:
                self.emit(self.pick([self.cli(self.pick(["", "stats", "ratelimit", "deadpair", "list"])), "dump", "more"]))

    def gen_filter_off(self):
        """The advert limit, the dead pairs, the scorer, and rules, on and then off for a while: off, none of them does
        or learns anything, across changes to their settings, saves, and reboots. On again, what was learned
        before has aged, and the scorer starts afresh."""
        g = self.rng
        m = self.m
        cast = self.cast()   # the same all along: what was learned from them while on must do nothing while off
        self.fresh_boot(*[self.cli(c) for c in self.parts()])
        for _ in range(g.choice([0, 0, 1, 3])):   # none, so that the parts see all of it
            self.emit(self.cli(self.pick(self.STRONG_RULES)))
        if g.random() < 0.3:   # past the scorer's warm-up, or not
            self.step(6 * 3600000)
        for leg in range(g.choice([1, 2, 3])):
            self.traffic(g.choice([10, 30, 60]), cast)
            self.emit(self.cli("off"))
            for _ in range(g.choice([1, 1, 2])):
                self.traffic(g.choice([5, 15, 40]), cast)
                if g.random() < 0.3:
                    self.step(g.choice([3600000, 6 * 3600000, 86400000, 7 * 86400000]) + g.randint(-60000, 60000))
                if g.random() < 0.3:
                    self.emit(self.cli(self.pick(self.parts() + [
                        "ratelimit advert 0", "deadpair off", "deadpair clear", "ratelimit clear", "stats reset",
                        "disable all", "off"])))
                if g.random() < 0.2:   # both sides boot from a file they saved alike, off
                    self.emit("flush", "reboot", "dump", "more")
                    m.boot()
            self.emit("dump", "more", self.pick(["cli on", "cli on", self.cli("enable all")]))
        self.traffic(g.choice([10, 30]), cast)
        self.emit("dump", "more")

    # ------------------------------------------------------------ fixture

    def gen_region(self):
        g = self.rng
        if g.random() < 0.85:
            name = self.pick(REGION_NAMES + ["%s%d" % (self.pick(["R", "Zone", "#Z"]), g.randint(0, 40))])
        else:
            name = self.pick(BAD_REGION_NAMES)
        if name == "":
            self.emit("region")
            return
        self.m.region_put(name)
        self.emit("region " + esc(name, space=True))

    def gen_self(self):
        g = self.rng
        n = g.choice([1, 2, 3, 8, 32, 32])
        key = bytes(g.randrange(256) for _ in range(n))
        if g.random() < 0.5:
            key = self.pick(self.m.repeaters)[:min(n, 3)] + key[3:]
        if key[0] == 0:   # a zero first byte only inside the CORE#1 probe
            key = bytes([0x5A]) + key[1:]
        self.m.self_key = key + bytes(32 - len(key))
        self.emit("self " + key.hex())

    def gen_misc(self):
        g = self.rng
        x = g.random()
        if x < 0.15:
            self.emit("version")
        elif x < 0.25:
            self.emit("selftest")
        elif x < 0.35:
            self.emit("time")
        else:
            self.emit(self.pick(["", "bogus", "loop x", "dump 1", "time -1", "adv", "adv x", "rx", "rx hex=00",
                                 "rx hex=1100 snr=0 region=* air=0 stock=1 stock=1", "cfg", "cfg put zz",
                                 "cfg bogus", "reboot now", " cli", "cli \\q", "cli a\\x00b", "self", "self zz",
                                 "self " + "11" * 33, "region a b", "rx hex=11 snr=200 region=* air=0 stock=1",
                                 "rx hex=11 snr=0 region=nowhere air=0 stock=1",
                                 "rx hex=11 snr=0 region=* air=4294967296 stock=1",
                                 "rx hex=11 snr=0 region=* air=0 stock=2", "rx snr=0 region=* air=0 stock=1 hex=1",
                                 "rx hex=11 snr=0 region=* air=0 stock=1 rssi=400001", "more 1", "jcli \\q",
                                 "rx hex=11 snr=0 region=* air=0 stock=1 rssi=1.5", "jcli",
                                 "time  5", "flush 1", "wipe 0", "fs", "switch", "switch off", "switch whole x"]))

    # ------------------------------------------------------------ clock

    def step(self, ms):
        """One clock step; a step that would leave 2^31 ms without a loop gets a flush first, so a
        pending save never straddles the reference's 32-bit save timer (PARITY #4, see the probe)."""
        ms = max(0, min(ms, MAX_CLOCK - self.m.t - 10000))
        cmd = "adv %d" % ms if self.r() < 0.8 else "time %d" % (self.m.t + ms)
        if self.m.since_loop + ms >= 1 << 31:
            self.m.t += 3000
            self.m.t += ms
            self.m.since_loop = ms
            self.emit("flush", cmd.split()[0] + " " + (str(ms) if cmd.startswith("adv") else str(self.m.t)))
            return
        self.m.t += ms
        self.m.since_loop += ms
        self.emit(cmd)

    def gen_clock(self):
        g = self.rng
        x = g.random()
        if x < 0.45:
            self.step(g.choice([1, 10, 100, 500, 999, 1000, 2999, 3000, 3001, g.randint(0, 5000)]))
        elif x < 0.65 and self.m.throttles:
            t = self.pick(self.m.throttles) * 1000
            self.step(t + g.choice([-1, 0, 1, -1000, 1000, 0]))
        elif x < 0.85 and self.m.window_h:
            w = self.m.window_h * 3600000
            self.step(w + g.choice([-60001, -60000, -1, 0, 1, 59999, 60000, 60001, -3600000]))
        else:
            self.step(g.choice([1 << 31, (1 << 31) - 1, (1 << 32) - 1, 1 << 32, (1 << 32) + 1,
                                (1 << 32) + 3000, 10 ** 12, 3 * (1 << 32) + 7, 49 * 86400000,
                                g.randint(0, 1 << 40), (1 << 32) * 60000 - self.m.t - g.randint(0, 120000)]))

    # ------------------------------------------------------------ persistence

    def gen_persist(self):
        g = self.rng
        x = g.random()
        if x < 0.25:
            self.emit("cfg get")
        elif x < 0.45:
            self.emit("reboot", self.onoff())
            self.m.boot()
        elif x < 0.55:
            self.emit("wipe", self.onoff())
            self.m.boot()
            self.m.channels = {"Public": PUBLIC_PSK}
            self.m.nrules = 0
        elif x < 0.62:
            self.emit("cfg rm", "reboot", self.onoff())
            self.m.boot()
            self.m.channels = {"Public": PUBLIC_PSK}
            self.m.nrules = 0
        else:
            data = self.gen_cfg_file()
            items = ["cfg put " + data.hex() if data else "cfg put"]
            if g.random() < 0.9:
                items += ["reboot", self.onoff()]
                self.m.boot()
            self.emit(*items)

    def rand_rule_dict(self):
        """A rule record with valid fields (as filter add could store, plus file-only values)."""
        g = self.rng
        r = {"enabled": g.choice([1, 1, 0]), "action": g.choice([1, 1, 2])}
        if g.random() < 0.5:
            r["type"] = g.choice([1 << T_ADVERT, 1 << T_GRP_TXT, (1 << T_GRP_TXT) | (1 << T_GRP_DATA),
                                  1 << T_TRACE, 1 << T_RAW, g.randrange(1 << 12) | (g.choice([0, 1]) << 15)])
        if g.random() < 0.3:
            r["route"] = g.choice([1, 2, 3])
        for key, signed in (("hops", False), ("len", False), ("snr", True)):
            if g.random() < 0.25:
                fl = g.choice([0x03, 0x01, 0x02, 0x10, 0x05, 0x0A, 0x09, 0x06])
                lo = (g.randint(-40, 40) if signed else g.randint(0, 200)) & 0xFFFF
                hi = (g.randint(-40, 40) if signed else g.randint(0, 200)) & 0xFFFF
                order = lambda v: (v ^ 0x8000) - 0x8000
                if fl == 0x10 or (order(lo) > order(hi) and g.random() < 0.7):
                    lo, hi = sorted((lo, hi), key=order)   # never one the reference refuses (PARITY #6)
                r[key] = (lo, hi, fl)
        if g.random() < 0.25:
            n = g.randint(1, 4)
            hs = g.randint(1, 4)
            r["path"] = [self.pick(self.m.repeaters)[:hs] + bytes(max(0, hs - 3)) for _ in range(n)]
            r["path_pos"] = g.randrange(4)
        if g.random() < 0.2:
            r["hsize"] = g.randrange(1, 16)
        if g.random() < 0.3:
            r["chan_flags"] = g.choice([1, 2, 3])
            r["chan_mask"] = g.choice([1, 2, 3, 0, 0xFFFFFFFF, 1 << 31, g.randrange(1 << 32)])
            r["chan_hash"] = g.choice([0x11, TEST_HASH, g.randrange(256)])
        if g.random() < 0.3:
            r["sender"] = self.pick(SENDERS[:12] + JUNK_PATTERNS).encode("utf-8")[:31]
        if g.random() < 0.3:
            r["text"] = self.pick(TEXTS[:14] + JUNK_PATTERNS).encode("utf-8")[:63]
        if g.random() < 0.2 and self.m.regions:
            r["regions"] = ",".join(g.sample(self.m.regions + ["unscoped"], g.randint(1, 2))).encode("utf-8")[:31]
        if g.random() < 0.2:
            r["prob"] = g.choice([1, 50, 99, 100, g.randint(1, 100)])
        if g.random() < 0.2:
            r["throttle"] = g.choice([1, 2, 60, 65535])
        return r

    def rand_chan_record(self):
        g = self.rng
        if g.random() < 0.5:
            name = self.pick(CHAN_NAMES)
            secret = hashtag_secret(name)
        else:
            name = self.pick(PRIV_NAMES)
            secret = bytes(g.randrange(256) for _ in range(g.choice([16, 32])))
        return cfgcodec.chan_record(name.encode("utf-8")[:15], secret, hsh=channel_hash(secret))

    def gen_cfg_file(self):
        """A config file: valid, or damaged in one of the ways a load must survive. Never a version
        byte 3..6 (PARITY #3), non-zero rule padding, or a wrong channel hash (PARITY #9): those are probes."""
        g = self.rng
        rules = [self.rand_rule_dict() for _ in range(min(self.max_rules, g.choice([0, 1, 2, 3, 5, 8, 32])))]
        chans = [self.rand_chan_record() for _ in range(min(self.max_chans, g.choice([0, 1, 2, 4, 32])))]
        x = g.random()
        recs = [cfgcodec.rule_record(r) for r in rules]
        nr, nc, ver, en, rl = None, None, 7, g.choice([0, 1, 1]), g.choice([0, 0, 1, 48, 720])
        if x < 0.35:
            pass   # valid
        elif x < 0.45 and recs:
            i = g.randrange(len(recs))
            b = bytearray(recs[i])
            off = g.randrange(len(b))
            b[off] ^= 1 << g.randrange(8)
            recs[i] = bytes(b)   # CRC (or a field it covers) broken
        elif x < 0.6 and recs:
            # invalid field value under a correct CRC
            i = g.randrange(len(recs))
            d = rules[i]
            d.setdefault("raw", {})
            off, val = g.choice([(cfgcodec.R_ENABLED, 2), (cfgcodec.R_ACTION, 0), (cfgcodec.R_ACTION, 3),
                                 (cfgcodec.R_ROUTE, 4), (cfgcodec.R_HOPS + 4, 0x20), (cfgcodec.R_SNR + 4, 0x40),
                                 (cfgcodec.R_PATH_COUNT, 5), (cfgcodec.R_PATH_POS, 4), (cfgcodec.R_HSIZE, 0x10),
                                 (cfgcodec.R_CHAN_FLAGS, 4), (cfgcodec.R_PROB, 101), (cfgcodec.R_TYPE_HI, 0x10),
                                 (cfgcodec.R_TYPE_HI, 0x40), (cfgcodec.R_RESERVED, 1), (cfgcodec.R_PATH_LEN, 0),
                                 (cfgcodec.R_PATH_LEN, 5), (cfgcodec.R_SENDER + 31, 0x41),
                                 (cfgcodec.R_TEXT + 63, 0x41), (cfgcodec.R_REGIONS + 31, 0x41)])
            if off == cfgcodec.R_PATH_LEN:
                d.setdefault("path", [b"\x10"])
                d["path_count"] = max(1, len(d["path"]))
            if off in (cfgcodec.R_SENDER + 31, cfgcodec.R_TEXT + 63, cfgcodec.R_REGIONS + 31):
                start = {cfgcodec.R_SENDER + 31: cfgcodec.R_SENDER, cfgcodec.R_TEXT + 63: cfgcodec.R_TEXT,
                         cfgcodec.R_REGIONS + 31: cfgcodec.R_REGIONS}[off]
                for k in range(start, off + 1):
                    d["raw"][k] = 0x41
            d["raw"][off] = val
            recs[i] = cfgcodec.rule_record(d)
        elif x < 0.7:
            # counts beyond what the build holds but within the file's 32 are PARITY #7: a probe
            nr = g.choice([len(recs) + 1, len(recs) + 2, 33, 255, max(0, len(recs) - 1)])
            nc = g.choice([None, len(chans) + 1, 33, max(0, len(chans) - 1)])
            if self.max_rules < nr <= 32:
                nr = 33
            if nc is not None and self.max_chans < nc <= 32:
                nc = 33
        elif x < 0.78:
            ver = g.choice([0, 1, 2, 8, 9, 255])
        elif x < 0.84:
            en = g.choice([2, 255])
        elif x < 0.88:
            rl = g.choice([721, 65535])
        elif x < 0.92 and chans:
            i = g.randrange(len(chans))
            b = bytearray(chans[i])
            k = g.choice(["empty", "noterm", "slen"])
            if k == "empty":
                b[0] = 0
            elif k == "noterm":
                b[0:16] = b"N" * 16
            else:
                b[48] = g.choice([0, 15, 17, 31, 33, 255])
            chans[i] = bytes(b)
        data = cfgcodec.build(recs, chans, version=ver, enabled=en, rl=rl, nrules=nr, nchans=nc)
        if g.random() < 0.15:
            data = data[:g.randrange(len(data) + 1)]   # truncated anywhere, header included
        elif g.random() < 0.05:
            data = data + bytes(g.randrange(256) for _ in range(g.randint(1, 60)))
        return cfgcodec.right_hashes(data)

    # ------------------------------------------------------------ probes of documented differences

    def gen_probe(self):
        g = self.rng
        kinds = ["parity4", "parity4", "parity3", "parity9", "parity10", "core1", "core2", "core3", "core4", "parity28",
                 "parity6load", "parity13", "parity16", "parity16", "parity16"]
        if not self.scorer:
            kinds += ["parity18"]
        if self.max_rules < 32 or self.max_chans < 32:
            kinds += ["parity7", "parity7"]
        k = g.choice(kinds)
        if k == "parity4":
            # an edit, then a jump of k*2^32 + d with d < 3000 and no loop in between
            n = g.randint(0, 720)
            d = g.randrange(3000)
            j = g.choice([1, 1, 2]) * (1 << 32) + d
            if self.m.t + j + 3000 > MAX_CLOCK:
                return
            self.m.window_h = n
            self.m.t += j + 3000 - d
            self.m.since_loop = 0
            self.emit("#! parity4 len=7", self.cli("ratelimit advert %d" % n), "adv %d" % j, "loop", "cfg get",
                      "adv %d" % (3000 - d), "loop", "cfg get")
        elif k == "parity3":
            rules = [self.rand_rule_dict() for _ in range(g.randint(0, min(3, self.max_rules)))]
            data = cfgcodec.build([cfgcodec.rule_payload(r)[:g.choice([124, 156, 160])] for r in rules],
                                  [self.rand_chan_record() for _ in range(g.randint(0, min(2, self.max_chans)))],
                                  version=g.randint(3, 6))
            if g.random() < 0.3:
                data = data[:g.randrange(len(data) + 1)]
            self.m.boot()
            self.m.channels = {"Public": PUBLIC_PSK}
            self.m.nrules = 0
            self.emit("#! parity3 len=6", "cfg put " + data.hex() if data else "cfg put", "reboot", "dump",
                      self.cli("list"), self.cli("chan list"), "wipe", self.onoff())
        elif k == "parity9" and self.max_chans and g.random() < 0.3:
            # wrong channel hashes: the reference works them out again at the boot after a save
            chans = []
            for _ in range(g.randint(1, min(3, self.max_chans))):
                rec = bytearray(self.rand_chan_record())
                rec[49] ^= g.randrange(1, 256)
                chans.append(bytes(rec))
            data = cfgcodec.build([self.rand_rule_dict() for _ in range(g.randint(0, min(2, self.max_rules)))], chans)
            self.m.boot()
            self.m.t = 3000
            self.m.channels = {"Public": PUBLIC_PSK}
            self.m.nrules = 0
            self.emit("#! parity9 hash=1 len=9", "cfg put " + data.hex(), "reboot", "dump",
                      self.cli("ratelimit advert %d" % g.randint(1, 720)), "flush", "reboot", "dump", "wipe",
                      self.onoff())
            self.m.boot()
        elif k == "parity9":
            rules = []
            for _ in range(g.randint(1, min(4, self.max_rules))):
                d = self.rand_rule_dict()
                d.pop("prob", None)
                d["raw"] = {p: g.randrange(1, 256) for p in g.sample(cfgcodec.PADDING, g.randint(1, 3))}
                rules.append(d)
            data = cfgcodec.build(rules, [self.rand_chan_record() for _ in range(g.randint(0, min(2, self.max_chans)))])
            n = g.randint(0, 720)
            self.m.boot()
            self.m.t = 3000
            self.m.channels = {"Public": PUBLIC_PSK}
            self.m.nrules = 0
            self.emit("#! parity9 len=8", "cfg put " + data.hex(), "reboot", "dump", self.cli("list"),
                      self.cli("ratelimit advert %d" % n), "flush", "cfg get", "wipe", self.onoff())
            self.m.boot()
        elif k == "parity6load":
            n = g.randint(1, min(5, self.max_rules))
            k_inv = g.randrange(n)
            rules = [self.rand_rule_dict() for _ in range(n)]
            key = self.pick(["hops", "len", "snr"])
            lo = g.randint(1, 300)
            hi = g.randrange(lo)
            if key == "snr" and g.random() < 0.5:
                lo, hi = g.randint(0, 40), (-g.randint(1, 40)) & 0xFFFF
            rules[k_inv][key] = (lo, hi, 0x10)
            data = cfgcodec.build(rules, [self.rand_chan_record() for _ in range(g.randint(0, min(2, self.max_chans)))])
            self.m.boot()
            self.m.channels = {"Public": PUBLIC_PSK}
            self.m.nrules = 0
            self.emit("#! parity6load len=4 k=%d n=%d" % (k_inv, n), "cfg put " + data.hex(), "reboot", "dump", "wipe",
                      self.onoff())
        elif k == "parity16":
            self.probe_extension()
        elif k == "parity18":
            # every spam command is refused by a build without the scorer; the reference obeys
            self.m.reset_store()
            self.emit("#! parity18 len=5", "more", self.cli("spam " + self.pick(["shadow", "drop", "threshold 50", "off", "reset", "",
                                                                    "bogus", "threshold 0"])), "more",
                      self.cli("spam"), "wipe", self.onoff())
        elif k == "parity7":
            # a file announcing more rules or channels than this build holds (at most the file's 32)
            nr = g.randint(0, self.max_rules)
            nc = g.randint(0, self.max_chans)
            if self.max_rules < 32 and (self.max_chans == 32 or g.random() < 0.5):
                nr = g.randint(self.max_rules + 1, 32)
            else:
                nc = g.randint(self.max_chans + 1, 32)
            en, rl = g.choice([0, 1]), g.choice([0, 3, 720])
            data = cfgcodec.build([self.rand_rule_dict() for _ in range(nr)],
                                  [self.rand_chan_record() for _ in range(nc)], enabled=en, rl=rl)
            self.m.boot()
            self.m.channels = {"Public": PUBLIC_PSK}
            self.m.nrules = 0
            self.emit("#! parity7 len=4 rules=%d chans=%d enabled=%d rl=%d" %
                      (min(nr, self.max_rules), min(nc, self.max_chans), en, rl),
                      "cfg put " + data.hex(), "reboot", "dump", "wipe", self.onoff())
        elif k == "parity10":
            v = self.pick(["nan", "-nan", "inf", "-inf", "infinity", "NAN", "1e10", "-1e10", "1e30", "3e38",
                           "1e39", "536870912", "-536870912", "1073741824", "0x1p40", "9999999999"])
            form = self.pick(["snr=%s", "snr=[%s,*]", "snr=[*,%s]", "snr=(%s,1)", "snr=(-1,%s]",
                              "type=advert snr=%s", "snr=[%s,%s]"])
            text = "add " + (form.replace("%s", v))
            self.emit("#! parity10 len=2", self.cli(text), self.cli("clear"))
            self.m.nrules = 0
            self.m.intents = []
        elif k == "parity13":
            # a fresh boot: the status line, a Public message, the state
            boot = ["wipe"] if g.random() < 0.7 else ["cfg rm", "reboot"]
            air = g.randint(1, 5000)
            pt = group_text(self.pick(SENDERS), self.pick(TEXTS), ts=g.randrange(1 << 32))
            wire = packet(R_FLOOD, T_GRP_TXT, group_payload(PUBLIC_PSK, pt[:160]))
            items = boot + [self.cli(""), self.rx(wire, g.randint(-40, 40), air=air), "dump", "wipe"]
            self.m.boot()
            self.m.channels = {"Public": PUBLIC_PSK}
            self.m.nrules = 0
            self.emit("#! parity13 len=%d air=%d" % (len(items), air), *items, self.onoff())
        elif k == "parity28":
            # a flood that names 63 one-byte hops, of a type that reaches the hook
            ptype = g.choice([T_REQ, T_RESPONSE, T_TXT_MSG, T_ACK, T_ADVERT, T_GRP_TXT, T_GRP_TXT, T_GRP_DATA, T_ANON_REQ, T_PATH])
            if ptype in (T_GRP_TXT, T_GRP_DATA):
                payload = group_payload(PUBLIC_PSK, group_text(self.pick(SENDERS), self.pick(TEXTS))[:100])
            else:
                payload = bytes(g.randrange(256) for _ in range(g.randint(100, 180)))
            wire = packet(g.choice([R_FLOOD, R_TFLOOD]), ptype, payload, path=bytes(g.randrange(256) for _ in range(63)),
                          codes=(g.randrange(65536), g.randrange(65536)))
            self.m.reset_store()
            self.emit("#! parity28 len=6", "wipe", self.onoff(), self.cli(self.pick([
                "add", "add hops=63", "add hops=[63,*] action=forward", "add route=flood throttle=5", "add type=txt text=e",
                "add type=advert,txt,req"])),
                      self.rx(wire, g.randint(-128, 127), g.choice(["*", "*", "none"]), g.randint(0, 500), g.randint(0, 1)),
                      "dump", "wipe", self.onoff())
        elif k == "core2":
            # a direct TRACE whose next hash entry runs past the payload, the bytes inside it naming this node
            s = g.choice([1, 2, 3])
            inside = g.randint(1, (1 << s) - 1)
            hops = g.randint(0, min(63, (175 - (1 << s)) >> s))
            key = bytes([g.randrange(1, 256)]) + bytes(g.randrange(256) for _ in range(inside - 1))
            payload = (bytes(g.randrange(256) for _ in range(8)) + bytes([s | (g.randrange(64) << 2)]) +
                       bytes(g.randrange(256) for _ in range(hops << s)) + key)
            route = g.choice([R_DIRECT, R_TDIRECT])
            wire = packet(route, T_TRACE, payload, path=bytes(g.randrange(256) for _ in range(hops)),
                          codes=(g.randrange(65536), g.randrange(65536)))
            restore = self.m.self_key
            self.m.boot()
            self.m.channels = {"Public": PUBLIC_PSK}
            self.m.nrules = 0
            self.emit("#! core2 len=5", "self " + key.hex(), self.cli(self.pick(["add type=trace", "add",
                                                                               "add route=direct",
                                                                               "add type=trace action=forward"])),
                      self.rx(wire, g.randint(-128, 127), "none", g.randint(0, 500), g.randint(0, 1)),
                      "dump", "wipe", self.onoff(), "self " + restore.hex())
        elif k == "core3":
            # a flood ANON_REQ to this node from a small-order key, under the all-zero secret
            sender = self.pick(SMALL_ORDER_KEYS)
            body = group_payload(bytes(32), bytes(g.randrange(256) for _ in range(g.randint(1, 40))))[1:]
            dest = self.m.self_key[0]
            wire = packet(g.choice([R_FLOOD, R_TFLOOD]), T_ANON_REQ, bytes([dest]) + sender + body,
                          path=bytes(g.randrange(256) for _ in range(g.choice([0, 1, 2, 5]))),
                          codes=(g.randrange(65536), g.randrange(65536)))
            self.m.boot()
            self.m.channels = {"Public": PUBLIC_PSK}
            self.m.nrules = 0
            self.emit("#! core3 len=4", self.cli(self.pick(["add type=anonreq", "add", "add route=flood",
                                                            "add type=anonreq action=forward"])),
                      self.rx(wire, g.randint(-128, 127), g.choice(["*", "*", "none"]), g.randint(0, 500),
                              g.randint(0, 1)),
                      "dump", "wipe", self.onoff())
        elif k == "core4":
            # a direct TRACE naming this node as its next hop and more than four times in its hash list
            s = g.randrange(4)
            width = 1 << s
            key = self.m.self_key[:width]
            m = g.randint(5, min(12, 175 // width))
            entries = [key] * m
            for i in g.sample(range(m), g.randint(0, m - 5)):
                entries[i] = bytes(g.randrange(256) for _ in range(width))
            hops = g.choice([i for i in range(min(m, 64)) if entries[i] == key])
            payload = (bytes(g.randrange(256) for _ in range(8)) + bytes([s | (g.randrange(64) << 2)]) +
                       b"".join(entries))
            wire = packet(g.choice([R_DIRECT, R_TDIRECT]), T_TRACE, payload,
                          path=bytes(g.randrange(256) for _ in range(hops)),
                          codes=(g.randrange(65536), g.randrange(65536)))
            self.m.boot()
            self.m.channels = {"Public": PUBLIC_PSK}
            self.m.nrules = 0
            self.emit("#! core4 len=4", self.cli(self.pick(["add type=trace action=forward", "add route=flood",
                                                            "add type=trace", "add hops=[0,*] action=forward"])),
                      self.rx(wire, g.randint(-128, 127), "none", g.randint(0, 500), 1 if g.random() < 0.8 else 0),
                      "dump", "wipe", self.onoff())
        else:
            path_len = g.choice([0, 1, 2, 5, 0x41, 0x82, 63])
            plen = g.randrange(9)
            body = bytes(g.randrange(256) for _ in range(plen))
            route = g.choice([R_DIRECT, R_TDIRECT])
            hdr = bytes([route | (T_TRACE << 2)])
            codes = struct.pack("<HH", g.randrange(65536), g.randrange(65536)) if route == R_TDIRECT else b""
            hs, cnt = (path_len >> 6) + 1, path_len & 63
            wire = hdr + codes + bytes([path_len]) + bytes(hs * cnt) + body
            restore = self.m.self_key
            self.m.boot()
            self.m.channels = {"Public": PUBLIC_PSK}
            self.m.nrules = 0
            self.emit("#! core1 len=5", "self 00", self.cli(self.pick(["add type=trace", "add", "add route=direct",
                                                                   "add type=trace action=forward"])),
                      self.rx(wire, g.randint(-128, 127), "none", g.randint(0, 500), g.randint(0, 1)),
                      "dump", "wipe", self.onoff(), "self " + restore.hex())

    def probe_extension(self):
        """A file with an extension block: sound, damaged, or holding what this version does not know."""
        g = self.rng
        n = g.randint(0, min(4, self.max_rules))
        rules = [self.rand_rule_dict() for _ in range(n)]
        fields, extended = [], []
        if g.random() < 0.6:
            fields.append((cfgcodec.EXT_DEADPAIR, self.pick([b"\x01", b"\x01", b"\x00", b"\x02", b"", b"\x01\x00"])))
        if g.random() < 0.6:
            fields.append((cfgcodec.EXT_SPAM, self.pick([bytes([g.randrange(3), g.randint(1, 100)]), b"\x02\x00", b"\x03\x50",
                                                         b"\x01\x65", b"\x02", b"\x01\x32\x00"])))
        for i in range(n):
            if g.random() < 0.6:
                src = bytes(g.randrange(256) for _ in range(g.choice([0, 1, 2, 4])))
                rssi = None if src and g.random() < 0.5 else (-g.randint(80, 130), -g.randint(20, 80), 0x13)
                extra = self.pick([b""] * 8 + [b"\x03\x01\x00", b"\x01\x05abcde", b"\x01\x00", b"\x02\x05\0\0\0\0\0", b"\x09",
                                               b"\x02\x05\0\0\0\0\x40", b"\x01\x09\x01"])
                fields.append((cfgcodec.EXT_RULE, cfgcodec.ext_rule_field(i, self.pick([1, 1, 1, 0, 2]), src, rssi, extra)))
                extended.append(i)
                rules[i]["enabled"] = int(g.random() < 0.1)   # ours always writes 0
        if g.random() < 0.15:
            fields.append((g.randint(4, 255), bytes(g.randrange(256) for _ in range(g.choice([0, 1, 7, 255])))))
        if g.random() < 0.1:
            fields.append((cfgcodec.EXT_RULE, cfgcodec.ext_rule_field(g.choice([n, n + 1, 31, 32, 255]), 1, b"\x01")))
        if g.random() < 0.1 and extended:   # a rule named twice
            fields.append((cfgcodec.EXT_RULE, cfgcodec.ext_rule_field(self.pick(extended), g.randrange(2), b"\x77")))
        if g.random() < 0.2:
            g.shuffle(fields)
        block = bytearray(cfgcodec.ext_block(fields, version=1 if g.random() < 0.95 else g.randrange(256)))
        x = g.random()
        if x < 0.2:
            block[g.randrange(len(block))] ^= 1 << g.randrange(8)
        elif x < 0.3:
            del block[g.randrange(1, len(block)):]
        elif x < 0.35:
            block += bytes(g.randrange(256) for _ in range(g.randint(1, 20)))
        data = cfgcodec.build(rules, [self.rand_chan_record() for _ in range(g.randint(0, min(2, self.max_chans)))],
                              enabled=g.choice([0, 1, 1]), rl=g.choice([0, 48])) + bytes(block)
        self.m.reset_store()
        self.emit("#! parity16 len=3", "cfg put " + data.hex(), "reboot", "wipe", self.onoff())

    # ------------------------------------------------------------ cli

    def interval(self, kind, target=None):
        """(text, example value inside, example value outside or None)."""
        g = self.rng
        if kind == "rssi":
            if target is None:
                target = g.randint(-130, -30)
            lo, hi = target - g.randint(0, 12), target + g.randint(0, 12)
            return self.pick([
                ("%d" % target, target, target + 1), ("[%d,%d]" % (lo, hi), target, hi + 1),
                ("(%d,%d)" % (lo - 1, hi + 1), target, hi + 1), ("[*,%d]" % hi, lo, hi + 1),
                ("[*,%d)" % (hi + 1), hi, hi + 1), ("[%d,*]" % lo, hi, lo - 1), ("(%d,%d)" % (hi, lo), None, target),
                (self.pick(["0", "-0", "32767", "-32768", "[-32768,32767]", "(*,*)", "[-5,5]", "+3", "[*,*]"]), None, None),
                (self.pick(["32768", "-32769", "1.5", "-80.0", "", "a", "[-90", "[-90,-80,-70]", "- 5", "--5", "[,]",
                            "-1e2", "[-90;-80]"]), None, None)])
        if kind == "snr":
            def fmt(q):
                v = q / 4.0
                return self.pick(["%g" % v, "%.2f" % v, "%.1f" % v if q % 2 == 0 else "%.2f" % v])
            if target is None:
                target = g.randint(-60, 60)
            lo = target - g.randint(0, 12)
            hi = target + g.randint(0, 12)
            x = g.random()
            if x < 0.25:
                return fmt(target), target, target + 1
            if x < 0.45:
                return "[%s,%s]" % (fmt(lo), fmt(hi)), target, hi + 1
            if x < 0.55:
                return "(%s,%s)" % (fmt(lo - 1), fmt(hi + 1)), target, hi + 1
            if x < 0.65:
                return "[*,%s]" % fmt(hi), lo, hi + 1
            if x < 0.75:
                return "[%s,*]" % fmt(lo), hi, lo - 1
            if x < 0.8:
                return "(%s,%s)" % (fmt(hi), fmt(lo)), None, target   # inverted (PARITY #6)
            if x < 0.85:
                return self.pick(["(-1,1)", "(-0.25,0.25)", "(-8.5,0]", "[-8.6,-8.4]", "-8.6", "[*,-8.5]",
                                  "(*,*)", "[*,*]", "32767.25", "-8192", "8191.75", "-8192.25", "0.1", "0.125",
                                  "0.375", "-0.125", "\" 7\"", "+5", "1.", ".5", "-.5"]), None, None
            return self.pick(["abc", "[2", "[a,b]", "", "[,]", "(1,2", "1,2]", "[1;2]", "--1", "1e", "1.5x",
                              "[1,2]x", "(", "[", "[*", "*", "[1,*", "40000", "-40000", "8192"]), None, None
        top = 64 if kind == "hops" else 184
        if target is None:
            target = g.randint(0, top)
        lo = max(0, target - g.randint(0, 3))
        hi = target + g.randint(0, 3)
        x = g.random()
        if x < 0.3:
            return str(target), target, target + 1
        if x < 0.5:
            return "[%d,%d]" % (lo, hi), target, hi + 1
        if x < 0.6:
            return "(%d,%d)" % (max(0, lo - 1), hi + 1), target, hi + 1
        if x < 0.68:
            return "[%d,*]" % lo, hi, (lo - 1 if lo > 0 else None)
        if x < 0.76:
            return "[*,%d]" % hi, lo, hi + 1
        if x < 0.8:
            return "(%d,%d)" % (hi, lo), None, target   # inverted
        if x < 0.88:
            return self.pick(["0", "32767", "32768", "[0,32767]", "(*,*)", "[*,*]", "+5", "\" 7\"", "-1", "07",
                              "(0,1)", "[3,3)", "(3,3]", "(3,4)", "[5,2]"]), None, None
        return self.pick(["70000", "a", "[2", "[a,b]", "", "[1,2", "x]", "[1,2,3]", "(1;2)", "0x10", "1.5",
                          "[-1,2]", "[ 1,2]"]), None, None

    def path_spec(self):
        """(text, entries as bytes, anchor) for path=."""
        g = self.rng
        n = g.choice([1, 1, 2, 3, 4])
        entries = []
        for _ in range(n):
            base = self.pick(self.m.repeaters)
            nb = g.choice([1, 1, 2, 3, 4])
            entries.append((base + bytes([g.randrange(256)]))[:nb])
        anchor = g.choice([0, 0, 1, 2, 3])
        txt = ">".join(e.hex().upper() if g.random() < 0.5 else e.hex() for e in entries)
        txt = ("^" if anchor & 1 else "") + txt + ("$" if anchor & 2 else "")
        if g.random() < 0.1:
            txt = self.pick(["zz", "A", "^", "$", "^$", ">", "A1>", ">A1", "A1>>B2", "A1B2C3D4E5", "10>20>30>40>50",
                             "10203040>10203040>10203040>10203040$", "^10>20>30>40$", "0x10", "1 0", "\"A1\""])
            return txt, [], 0
        return txt, entries, anchor

    def pattern(self, field):
        """(pattern, an example that matches or None, an example that does not or None)."""
        g = self.rng
        pool = SENDERS if field == "sender" else TEXTS
        ex = self.pick(pool)
        other = self.pick(pool)
        x = g.random()
        if x < 0.05:
            # step-budget patterns, with a subject that exhausts the budget, or nearly
            p, subj = self.pick(PATHOLOGICAL)
            subj = subj[:max(1, len(subj) - g.choice([0, 0, 1, 2, 5, 10, 20]))]
            return p, subj, None
        if x < 0.14:
            # random patterns over a small alphabet, with random subjects over its letters
            return self.random_pattern(31 if field == "sender" else 63), self.random_subject(), self.random_subject()
        if not ex or x < 0.1:
            return self.pick(JUNK_PATTERNS), None, None
        if x < 0.25:
            p = "^" + regex_escape(ex) + "$"
        elif x < 0.4:
            i = g.randrange(len(ex))
            j = g.randint(i + 1, len(ex))
            p = regex_escape(ex[i:j])
            if i == 0 and g.random() < 0.5:
                p = "^" + p
            if j == len(ex) and g.random() < 0.5:
                p += "$"
        elif x < 0.5:
            p = "^" + regex_escape(ex[:max(1, len(ex) // 2)]) + ".*"
        elif x < 0.6:
            chars = []
            for ch in ex:
                if ch.isdigit() and g.random() < 0.5:
                    chars.append("\\d")
                elif ch.isalpha() and ch.isascii() and g.random() < 0.3:
                    chars.append(self.pick(["[A-Za-z]", "\\w", "."]))
                elif ch == " " and g.random() < 0.5:
                    chars.append("\\s")
                else:
                    chars.append(regex_escape(ch))
            p = "^" + "".join(chars) + "$"
        elif x < 0.72:
            alts = ["^" + regex_escape(self.pick(pool)) + "$" for _ in range(g.randint(1, 3))]
            alts.insert(g.randrange(len(alts) + 1), "^" + regex_escape(ex) + "$")
            p = "|".join(alts)
        elif x < 0.8:
            p = regex_escape(ex).replace("\\", "\\") + self.pick(["*", "+", "?", ""])
        else:
            p = self.pick(JUNK_PATTERNS + [regex_escape(ex)])
            return p, None, None
        return p, ex, (other if other != ex else None)

    def quote(self, key, val):
        if " " in val or (val and self.r() < 0.05):
            return '%s="%s"' % (key, val)
        return "%s=%s" % (key, val)

    def type_list(self):
        g = self.rng
        names = g.sample(list(TYPE_NAMES), g.choice([1, 1, 1, 2, 3]))
        if g.random() < 0.05:
            names.append("any")
        if g.random() < 0.04:
            names.append(self.pick(["wat", "TXT", "", "advert,"]))
        return names

    def gen_add(self):
        g = self.rng
        intent = {}
        conds = []
        keys = g.sample(["type", "route", "hops", "len", "snr", "path", "hsize", "chan", "chanhash", "region",
                         "sender", "text", "prob", "throttle", "action", "src", "rssi"], g.choice([0, 1, 1, 2, 2, 3, 4, 5]))
        if "src" in keys and g.random() < 0.8:
            keys = [k for k in keys if k not in ("chan", "sender", "text", "chanhash")]
        content = any(k in keys for k in ("chan", "sender", "text"))
        for k in keys:
            if k == "type":
                names = self.type_list()
                if content and g.random() < 0.8:
                    names = [n for n in names if n in ("txt", "data", "any")] or ["txt"]
                elif "src" in keys and g.random() < 0.8:
                    names = [n for n in names if n in ("req", "response", "msg", "path", "any")] or ["msg"]
                intent["type"] = [TYPE_NAMES[n] for n in names if n in TYPE_NAMES]
                conds.append("type=" + ",".join(names))
            elif k == "route":
                v = self.pick(["flood", "flood", "direct", "Flood", "sideways"])
                intent["route"] = v
                conds.append("route=" + v)
            elif k == "src":
                srcs = [g.randrange(256) for _ in range(g.choice([1, 1, 2, 3, 4]))]
                intent["src"] = srcs
                txt = ",".join(("%02X" if g.random() < 0.5 else "%02x") % s for s in srcs)
                if g.random() < 0.12:
                    txt = self.pick(["A", "A1,", ",A1", "A1B2", "zz", "", "01,02,03,04,05", "A1,,B2", "0x1", "A1 ,B2", "a1,b"])
                conds.append(self.quote("src", txt))
            elif k in ("hops", "len", "snr", "rssi"):
                txt, inside, outside = self.interval(k)
                intent[k] = (inside, outside)
                conds.append(self.quote(k, txt))
            elif k == "path":
                txt, entries, anchor = self.path_spec()
                intent["path"] = (entries, anchor)
                conds.append(self.quote("path", txt))
            elif k == "hsize":
                vals = g.sample(["1", "2", "3", "4"], g.randint(1, 2))
                if g.random() < 0.08:
                    vals = [self.pick(["5", "0", "2x", "", "1,,2"])]
                intent["hsize"] = [int(v) for v in vals if v in ("1", "2", "3", "4")]
                conds.append("hsize=" + ",".join(vals))
            elif k == "chan":
                names = []
                for _ in range(g.choice([1, 1, 2, 3, 12, 33])):
                    if g.random() < 0.6 and self.m.channels:
                        names.append(self.pick(list(self.m.channels)))
                    else:
                        names.append(self.pick(CHAN_NAMES + ["#", "nosuchchan", "#" + "q" * 15, "a=b", "Public"]))
                for n in names:
                    if n.startswith("#") and 2 <= len(n.encode()) <= 15 and n not in self.m.channels:
                        self.m.channels[n] = hashtag_secret(n)
                intent["chan"] = [n for n in names if n in self.m.channels]
                conds.append(self.quote("chan", ",".join(names)))
            elif k == "chanhash":
                h = self.pick([0x11, TEST_HASH] + [channel_hash(v) for v in self.m.channels.values()]
                              + [g.randrange(256)])
                intent["chanhash"] = h
                v = "%02X" % h if g.random() < 0.5 else "%02x" % h
                if g.random() < 0.06:
                    v = self.pick(["ABCD", "1", "zz", "0x11", "", "11223344"])
                conds.append("chanhash=" + v)
            elif k == "region":
                toks = []
                for _ in range(g.choice([1, 1, 2])):
                    y = g.random()
                    if y < 0.5 and self.m.regions:
                        nm = self.pick(self.m.regions)
                        if g.random() < 0.3 and len(nm) > 2:
                            nm = nm[:g.randint(1, len(nm) - 1)]   # a prefix
                        toks.append(nm)
                    elif y < 0.75:
                        toks.append(self.pick(["unscoped", "*", "unscoped"]))
                    else:
                        toks.append(self.pick(["Nowhere", "#", "", "#Foo", "TestN", "none", "x" * 33]))
                intent["region"] = toks
                conds.append("region=" + ",".join(toks))
            elif k in ("sender", "text"):
                p, ex, nonex = self.pattern(k)
                intent[k] = (ex, nonex)
                conds.append(self.quote(k, p))
            elif k == "prob":
                v = self.pick(["1", "50", "75", "99", "100", "10", "0", "101", "+5", "-1", "abc", "33"])
                conds.append("prob=" + v)
                intent["prob"] = v
            elif k == "throttle":
                v = self.pick(["1", "2", "5", "60", "65535", "0", "65536", "+3", "x"])
                conds.append("throttle=" + v)
                if v.isdigit() and 1 <= int(v) <= 65535:
                    self.m.throttles = (self.m.throttles + [int(v)])[-4:]
            else:
                conds.append("action=" + self.pick(["drop", "forward", "forward", "ban", "logonly", "DROP"]))
        if g.random() < 0.05:
            conds.append(self.pick(["foo=bar", "nokeyvalue", "=x", "type", "\"", "text=", "sender=", "chan=#"]))
        if g.random() < 0.04 and conds:
            conds.append(conds[0])   # a repeated key replaces the earlier value
        g.shuffle(conds)
        text = "add" + "".join(" " + c for c in conds)
        if g.random() < 0.03:
            text = text + " " + "x" * g.randint(100, 200)   # long lines (command too long)
        self.m.intents = (self.m.intents + [intent])[-6:]
        x = g.random()
        if x < 0.12:
            text = "insert " + self.idx() + text[3:]
        elif x < 0.24:
            return "replace " + self.idx() + text[3:]
        self.m.nrules = min(32, self.m.nrules + 1)
        return text

    def idx(self):
        g = self.rng
        n = max(1, self.m.nrules)
        x = g.random()
        if x < 0.55:
            return str(g.randrange(min(n, 4)))
        if x < 0.85:
            return str(g.randrange(n + 1))
        return self.pick(["-1", "+1", "32", "99", "a", "", "1 2", "0x1", "00", "4294967296", "1.0"])

    def gen_cli(self):
        g = self.rng
        x = g.random()
        if x < 0.32:
            text = self.gen_add()
        elif x < 0.37:
            text = self.pick(["", "", "on", "off", "on", "off x", "status", "bogus", "  ", "ON"])
        elif x < 0.45:
            text = self.pick(["list", "list", "list " + self.idx(), "list x", "stats", "stats", "stats reset",
                              "stats x", "chan", "chan list", "chan list " + self.idx(), "ratelimit", "chan list 40"])
        elif x < 0.55:
            text = "get " + self.idx() if g.random() < 0.9 else "get"
        elif x < 0.62:
            text = self.pick(["enable ", "disable "]) + (self.idx() if g.random() < 0.7 else self.pick(
                ["all", "all", "all", "all", "\"all\"", "all x", "ALL", "all 0", "0 all"]))
        elif x < 0.67:
            text = "move %s %s" % (self.idx(), self.idx())
        elif x < 0.73:
            text = "del " + self.idx() if g.random() < 0.95 else "del"
            self.m.nrules = max(0, self.m.nrules - 1)
        elif x < 0.75:
            text = "clear"
            self.m.nrules = 0
        elif x < 0.86:
            text = self.gen_chan_cmd()
        elif x < 0.95:
            n = self.pick([0, 1, 1, 2, 2, 5, 24, 48, 720, 1, 721])
            if 0 <= n <= 720:
                self.m.window_h = n
            text = self.pick(["ratelimit advert %d" % n, "ratelimit advert %d" % n, "ratelimit clear",
                              "ratelimit advert +5", "ratelimit advert", "ratelimit advert 5 x", "ratelimit bogus"])
        elif x < 0.965:
            text = self.pick(["deadpair", "deadpair on", "deadpair on", "deadpair off", "deadpair status", "deadpair clear",
                              "deadpair x", "deadpair on x", "deadpair status 1"])
        elif x < 0.975:
            # a build without the scorer refuses them all, and only what changes nothing is sent to it here
            text = self.pick(["spam", "spam x", "spam threshold", "spam threshold 0", "spam threshold 101", "spam off x"] +
                             ["spam shadow", "spam drop", "spam off", "spam threshold 50", "spam reset"] * 2 * bool(self.scorer))
        else:
            text = self.pick(["insert", "insert 0", "replace", "replace 0", "insert 0 type=wat", "replace 0 src=1",
                              "add " + "a=" * 70, "list 0 1", "chan add", "chan del", "chan bogus", "move 0",
                              "get 0 1", "\"unbalanced", "add text=\"a b", "add x" * 40, "filter",
                              "chan add #x " + "0" * 32])
        if g.random() < 0.06:
            text = self.noise(text)
        self.emit(self.cli(text))

    def noise(self, text):
        """Spacing, quoting and raw bytes the CLI must survive."""
        g = self.rng
        b = bytearray(text.encode("utf-8"))
        for _ in range(g.randint(1, 3)):
            k = g.randrange(6)
            i = g.randrange(len(b) + 1)
            if k == 0:
                b[i:i] = b" " * g.randint(1, 3)
            elif k == 1:
                b[i:i] = b'"'
            elif k == 2:
                b[i:i] = bytes([g.choice([0x01, 0x09, 0x0A, 0x0D, 0x1F, 0x7F, 0x80, 0xC3, 0xE9, 0xFF])])
            elif k == 3 and b:
                del b[min(i, len(b) - 1)]
            elif k == 4:
                b = bytearray(b" ") + b + bytearray(b" ")
            else:
                b[i:i] = self.pick([b"=", b",", b"[", b"(", b"*", b"\\", b"$", b"^", b">", b"|"])
        return bytes(b)

    def gen_chan_cmd(self):
        g = self.rng
        x = g.random()
        if x < 0.45:
            name = self.pick(CHAN_NAMES)
            psk = ""
            if g.random() < 0.2:
                psk = " " + self.pick([hashtag_secret(name).hex(), "#other", "0" * 31, "zz" * 16])
            if 2 <= len(name.encode()) <= 15:
                self.m.channels[name] = hashtag_secret(name)
            return "chan add %s%s" % (name, psk)
        if x < 0.7:
            name = self.pick(PRIV_NAMES)
            k = self.pick(PUBLIC_COLLIDERS + TEST_COLLIDERS + [bytes(g.randrange(256) for _ in range(16)),
                                                               bytes(g.randrange(256) for _ in range(32)),
                                                               PUBLIC_PSK])
            hexk = k.hex() if g.random() < 0.8 else k.hex().upper()
            if g.random() < 0.08:
                hexk = self.pick(["", "abc", "0" * 33, "g" * 32, k.hex() + "00"])
            if " " not in name and len(name.encode()) < 16:
                self.m.channels[name] = k
            q = '"%s"' % name if " " in name else name
            return "chan add %s %s" % (q, hexk)
        if x < 0.92 and self.m.channels:
            names = [n for n in self.m.channels if n != "Public" or g.random() < 0.1]
            if not names:
                return "chan list"
            name = self.pick(names)
            if g.random() < 0.7:
                self.m.channels.pop(name, None)
            q = '"%s"' % name if " " in name else name
            return "chan del " + q
        return self.pick(["chan add", "chan add a,b 00112233445566778899aabbccddeeff", "chan add # ",
                          "chan add " + "n" * 16 + " " + "00" * 16, "chan del nosuch", "chan add x=y " + "11" * 16,
                          "chan add Public", "chan add \"\" " + "11" * 16])

    # ------------------------------------------------------------ packets

    def path_bytes(self, hs, n, want=None, anchor=0):
        g = self.rng
        entries = [(self.pick(self.m.repeaters) + bytes([g.randrange(256)]))[:hs] if g.random() < 0.7
                   else bytes(g.randrange(256) for _ in range(hs)) for _ in range(n)]
        if want:
            k = len(want)
            if k <= n:
                if anchor == 1:
                    start = 0
                elif anchor == 2:
                    start = n - k
                elif anchor == 3:
                    start = 0
                else:
                    start = g.randint(0, n - k)
                for i, e in enumerate(want):
                    cur = bytearray(entries[start + i])
                    m = min(len(e), hs)
                    cur[:m] = e[:m]
                    entries[start + i] = bytes(cur)
        return b"".join(entries)

    def random_pattern(self, limit):
        g = self.rng
        p = "".join(self.pick(REGEX_TOKENS) for _ in range(g.randint(1, 12)))
        return p[:limit]

    def random_subject(self):
        g = self.rng
        return "".join(self.pick(SUBJECT_CHARS) for _ in range(g.choice([0, 1, 2, 5, 12, 40, 90])))

    def group_plain(self, ptype, sender=None, text=None, size=None):
        g = self.rng
        if ptype == T_GRP_TXT:
            if g.random() < 0.06:
                return struct.pack("<I", g.randrange(1 << 32)) + bytes([0]) + self.pick(TRICKY_BODIES)
            if g.random() < 0.08:
                body = bytes(g.randrange(256) for _ in range(g.randint(0, 60)))
                return struct.pack("<I", g.randrange(1 << 32)) + bytes([g.randrange(4)]) + body
            s = self.pick(SENDERS) if sender is None else sender
            t = self.pick(TEXTS) if text is None else text
            if g.random() < 0.05:
                pt = struct.pack("<I", g.randrange(1 << 32)) + bytes([0]) + t.encode("utf-8")   # no sender
            else:
                pt = group_text(s, t, ts=g.randrange(1 << 32), txt_type=g.choice([0, 0, 0, 1, 2]))
            if g.random() < 0.05:
                pt += b"\x00" + bytes(g.randrange(256) for _ in range(g.randint(1, 10)))   # bytes after a NUL
            if size is not None:
                pt = (pt + bytes(size))[:size]
            return pt[:168]
        n = g.randint(0, 150) if size is None else size
        return bytes(g.randrange(256) for _ in range(n))

    def key_for(self, intent):
        """(psk, how): a stored channel's key (the intent's if any), an unknown key, or a wrong key."""
        g = self.rng
        x = g.random()
        if intent and intent.get("chan") and x < 0.85:
            name = self.pick(intent["chan"])
            return self.m.channels.get(name, PUBLIC_PSK), "stored"
        if x < 0.7 and self.m.channels:
            return self.pick(list(self.m.channels.values())), "stored"
        if x < 0.8:
            return self.pick(PUBLIC_COLLIDERS + TEST_COLLIDERS), "collide"
        return bytes(g.randrange(256) for _ in range(g.choice([16, 32]))), "unknown"

    def advert_payload(self):
        g = self.rng
        if g.random() < 0.15 or not self.m.origins:
            o = bytes(g.randrange(256) for _ in range(32))
            self.m.origins = (self.m.origins + [o])[-8:]
        else:
            o = self.pick(self.m.origins)
        p = bytearray(o)
        if g.random() < 0.05:
            p[g.randrange(32)] ^= 1 << g.randrange(8)   # almost the same origin
        if g.random() < 0.05:
            p[:] = self.m.self_key   # our own advert
        p += struct.pack("<I", g.randrange(1 << 32)) + bytes(g.randrange(256) for _ in range(64))
        p += bytes(g.randrange(256) for _ in range(g.choice([0, 0, 1, 10, 32, 40, 84])))
        if g.random() < 0.06:
            p = p[:g.choice([0, 1, 31, 32, 36, 99])]
        return bytes(p)

    def payload_for(self, ptype, intent=None, size=None):
        g = self.rng
        if ptype in (T_GRP_TXT, T_GRP_DATA):
            if g.random() < 0.08:
                return bytes(g.randrange(256) for _ in range(g.choice([0, 1, 2, 3, 4, 5, 18, 19, 35])))
            psk, how = self.key_for(intent)
            sender = text = None
            if intent:
                if intent.get("sender") and intent["sender"][0] is not None:
                    sender = intent["sender"][0] if g.random() < 0.8 else intent["sender"][1]
                if intent.get("text") and intent["text"][0] is not None:
                    text = intent["text"][0] if g.random() < 0.8 else intent["text"][1]
            psize = None
            if size is not None:
                psize = max(0, ((size - 3) // 16) * 16 - g.choice([0, 1, 5]))
            pl = group_payload(psk, self.group_plain(ptype, sender, text, psize))
            if how == "collide" and g.random() < 0.5:
                pl = bytes([channel_hash(PUBLIC_PSK)]) + pl[1:]
            if g.random() < 0.04:
                b = bytearray(pl)
                b[g.randrange(1, len(b))] ^= 1   # MAC or ciphertext damaged
                pl = bytes(b)
            if g.random() < 0.04:
                pl = pl[:-g.randint(1, 15)]      # not block-aligned
            if intent and intent.get("chanhash") is not None and g.random() < 0.5:
                pl = bytes([intent["chanhash"]]) + pl[1:]
            return pl[:184]
        if ptype == T_ADVERT:
            return self.advert_payload()
        if ptype == T_ANON_REQ and g.random() < 0.5:
            dest = self.m.self_key[0] if g.random() < 0.7 else g.randrange(256)
            secret = bytes(32) if g.random() < 0.8 else bytes([1]) * 32
            body = group_payload(secret, bytes(g.randrange(256) for _ in range(g.randint(1, 40))))[1:]
            return (bytes([dest]) + bytes(g.randrange(256) for _ in range(32)) + body)[:184]
        if ptype == T_TRACE:
            s = g.randrange(4)
            p = bytearray(g.randrange(256) for _ in range(8)) + bytes([s | (g.randrange(64) << 2)])
            hashes = bytes(g.randrange(256) for _ in range(g.randint(0, 40)))
            p += hashes
            return bytes(p[:184])
        if ptype == T_CONTROL and g.random() < 0.5:
            return bytes([0x80 | g.randrange(128)]) + bytes(g.randrange(256) for _ in range(g.randint(0, 30)))
        n = size if size is not None else g.choice([0, 1, 2, 3, 4, 5, 6, 9, 10, 35, 36, 37, 99, 100, 183, 184,
                                                    g.randint(0, 184)])
        return bytes(g.randrange(256) for _ in range(n))

    def fix_trace_hop(self, payload, route, path_len_byte):
        """Make a direct TRACE name this node as its next hop (PROTOCOL.md section 5)."""
        g = self.rng
        if len(payload) < 9 or g.random() < 0.3:
            return payload
        s = payload[8] & 3
        off = path_len_byte << s
        p = bytearray(payload)
        k = 1 << s
        if 9 + off + k <= len(p):
            p[9 + off:9 + off + k] = self.m.self_key[:k]
        return bytes(p)

    def build_packet(self, ptype, route, hs, hops, payload, want_path=None, anchor=0):
        g = self.rng
        if (hops + 1) * hs > 64 and g.random() < 0.7:
            hops = max(0, 64 // hs - 1)
        path = self.path_bytes(hs, hops, want_path, anchor)
        if route in (R_DIRECT, R_TDIRECT) and hops > 0 and g.random() < 0.7:
            path = self.m.self_key[:hs] + path[hs:]
        if ptype == T_TRACE and route in (R_DIRECT, R_TDIRECT):
            if self.m.self_key[0] == 0 and len(payload) < 9:
                payload = payload + bytes(9 - len(payload))   # short direct TRACE: the CORE#1 probe's
            payload = self.fix_trace_hop(payload, route, ((hs - 1) << 6) | hops)
        codes = (g.choice([0, 0, g.randrange(65536)]), g.randrange(65536))
        return packet(route, ptype, payload, path=path, hash_size=hs, codes=codes)

    def malformed(self, wire):
        g = self.rng
        x = g.random()
        b = bytearray(wire)
        if x < 0.3:
            return bytes(b[:g.randint(1, max(1, len(b) - 1))])
        if x < 0.45:
            b[0] |= g.choice([0x40, 0x80, 0xC0])          # payload version
            return bytes(b)
        if x < 0.6:
            i = 5 if b[0] & 3 in (0, 3) else 1
            if i < len(b):
                b[i] = 0xC0 | (b[i] & 63)                  # path mode 3
            return bytes(b)
        if x < 0.75:
            i = 5 if b[0] & 3 in (0, 3) else 1
            if i < len(b):
                b[i] = g.choice([0x3F, 0x7F, 0xA2, 0x60])  # path longer than 64 bytes or than the frame
            return bytes(b)
        if x < 0.9:
            return bytes(b) + bytes(g.randrange(256) for _ in range(g.randint(150, 250)))[:255 - len(b)]
        return bytes(g.randrange(256) for _ in range(g.randint(1, 255)))

    def gen_rx(self):
        g = self.rng
        intent = self.pick(self.m.intents) if self.m.intents and g.random() < 0.55 else None
        miss = g.random() < 0.3
        if intent is not None:
            types = intent.get("type") or ([T_GRP_TXT] if any(k in intent for k in ("chan", "sender", "text")) else
                                           [T_REQ, T_RESPONSE, T_TXT_MSG, T_PATH] if "src" in intent else None)
            ptype = self.pick(types) if types else self.pick([T_GRP_TXT, T_GRP_DATA, T_ADVERT, g.randrange(16)])
            if miss and g.random() < 0.3:
                ptype = g.randrange(16)
        else:
            ptype = self.pick([T_GRP_TXT] * 4 + [T_GRP_DATA] * 2 + [T_ADVERT] * 3 +
                              [T_REQ, T_RESPONSE, T_TXT_MSG, T_ACK, T_ANON_REQ, T_PATH, T_TRACE, T_TRACE,
                               T_MULTIPART, T_CONTROL, T_RAW, 12, 13, 14])
        route = self.pick([R_FLOOD, R_FLOOD, R_FLOOD, R_TFLOOD, R_DIRECT, R_TDIRECT])
        if intent and intent.get("route") in ("flood", "direct") and not (miss and g.random() < 0.5):
            route = R_FLOOD if intent["route"] == "flood" else self.pick([R_DIRECT, R_TDIRECT])
            if route == R_FLOOD and g.random() < 0.3:
                route = R_TFLOOD
        hs = self.pick([1, 1, 1, 2, 3])
        if intent and intent.get("hsize") and not miss:
            hs = min(3, self.pick(intent["hsize"]))
        hops = self.pick([0, 0, 1, 1, 2, 3, 4, 5, 8, g.randint(0, 63)])
        if intent and intent.get("hops") and intent["hops"][0] is not None:
            v = intent["hops"][1] if miss and intent["hops"][1] is not None else intent["hops"][0]
            hops = max(0, min(63, v))
        want_path, anchor = None, 0
        if intent and intent.get("path") and intent["path"][0]:
            want_path, anchor = intent["path"]
            hops = max(hops, len(want_path) + (0 if anchor == 3 else g.randint(0, 2)))
            if anchor == 3:
                hops = len(want_path)
            if miss:
                want_path = None
        size = None
        if intent and intent.get("len") and intent["len"][0] is not None:
            v = intent["len"][1] if miss and intent["len"][1] is not None else intent["len"][0]
            size = max(0, min(184, v))
        payload = self.payload_for(ptype, intent, size)
        if size is not None and ptype not in (T_GRP_TXT, T_GRP_DATA, T_ADVERT):
            payload = (payload + bytes(size))[:size]
        if intent and intent.get("src") and len(payload) >= 2 and ptype not in (T_GRP_TXT, T_GRP_DATA, T_ADVERT):
            payload = payload[:1] + bytes([self.pick(intent["src"]) if not miss else g.randrange(256)]) + payload[2:]
        if hops * hs > 64:
            hops = 64 // hs
        if ptype in (T_GRP_TXT, T_GRP_DATA) and len(payload) >= 4:
            self.m.recent_payloads = (getattr(self.m, "recent_payloads", []) + [(ptype, payload)])[-6:]
        if getattr(self.m, "recent_payloads", None) and g.random() < 0.12:
            # the same group payload again, on another route or path: same packet hash, different packet
            ptype, payload = self.pick(self.m.recent_payloads)
            route = self.pick([R_FLOOD, R_TFLOOD, R_DIRECT, R_DIRECT, R_TDIRECT])
            hops = self.pick([0, 1, 2, 63 // hs, 64 // hs - 1, 64 // hs])
        wire = self.build_packet(ptype, route, hs, hops, payload, want_path, anchor)
        if g.random() < 0.06:
            wire = self.malformed(wire)
        if len(wire) > 255:
            wire = wire[:255]
        if self.m.wires and g.random() < 0.08:
            wire = self.pick(self.m.wires)   # the same bytes again, with their own rssi
        self.m.wires = (self.m.wires + [wire])[-4:]
        snr = g.randint(-128, 127)
        if intent and intent.get("snr") and intent["snr"][0] is not None:
            v = intent["snr"][1] if miss and intent["snr"][1] is not None else intent["snr"][0]
            snr = max(-128, min(127, v))
        if g.random() < 0.05:
            snr = self.pick([-128, 127, 0, -1])
        if route in (R_FLOOD, R_TFLOOD):
            region = "*" if g.random() < 0.7 else ("none" if g.random() < 0.4 or not self.m.regions
                                                   else esc(self.pick(self.m.regions), space=True))
        else:
            region = "none" if g.random() < 0.9 else self.pick(["*"] + [esc(r, space=True) for r in self.m.regions])
        if intent and intent.get("region") and g.random() < 0.6:
            tok = self.pick(intent["region"])
            if tok in ("unscoped", "*"):
                region = "*"
            else:
                full = [r for r in self.m.regions if r.lstrip("#").startswith(tok.lstrip("#"))]
                if full:
                    region = esc(self.pick(full), space=True)
        air = self.pick([0, 0, 1, 50, 120, 250, 1000, 2500, g.randint(0, 5000), (1 << 32) - 1, g.randrange(1 << 32)])
        stock = 1 if g.random() < 0.85 else 0
        rssi = None
        if intent and intent.get("rssi") and intent["rssi"][0] is not None:
            v = intent["rssi"][1] if miss and intent["rssi"][1] is not None else intent["rssi"][0]
            rssi = v * 4 + g.choice([0, 0, 1, -1, 2, -2])   # whole dBm and the ways they round
        self.emit(self.rx(self.core_cut(wire, snr), snr, region, air, stock, rssi))

    def core_cut(self, wire, snr):
        """Outside the core2 and core4 probes, a direct TRACE is cut back to the end of its path when its next
        hash entry runs past the payload and the reference would take that entry as this node's, or would read
        it past the packet slot (CORE#2), or when its hash list names this node more than four times (CORE#4).
        Outside the parity28 probe, a flood of 63 one-byte hops loses its last one (PARITY #28)."""
        pkt = fuzzcmp.parse_wire(wire)
        if pkt is None:
            return wire
        if fuzzcmp.flood_path_full(pkt[0], pkt[2]):
            at = len(wire) - len(pkt[3]) - 64
            return wire[:at] + bytes([62]) + wire[at + 1:at + 63] + pkt[3]
        cut = fuzzcmp.trace_entry_cut(*pkt, snr)
        if cut is not None and (cut[1] is None or cut[1] == self.m.self_key[:len(cut[1])]):
            return wire[:len(wire) - len(pkt[3]) + 9 + cut[0]]
        if fuzzcmp.trace_too_many_visits(*pkt, self.m.self_key):
            return wire[:len(wire) - len(pkt[3]) + 9 + pkt[2] * (1 << (pkt[3][8] & 3))]
        return wire


def slice_origins(bucket):
    """The advert origins one time slice of our limiter holds, or None: a small bucket stops recording there, the
    reference's never does (PARITY #19)."""
    return bucket // 2 if bucket < 512 else None


def limit_origins(blocks, most):
    """The blocks with at most `most` advert origins in any one slice of the limiter's window: a further one becomes
    an origin already heard in it. Where the window is not known it is taken for the longest."""
    t, hours = 0, 0
    heard = {}   # origin -> when it was last sent
    out = []
    for block in blocks:
        items = []
        for it in block:
            verb, _, rest = it.partition(" ")
            if verb in ("adv", "time") and rest.isdigit():
                t = t + int(rest) if verb == "adv" else max(t, int(rest))
            elif it == "flush":
                t += 3000
            elif it in ("reboot", "wipe"):
                t, hours, heard = 0, None if it == "reboot" else 0, {}
            elif verb in ("cli", "jcli") and "ratelimit" in rest.replace('"', ""):
                tok = errkinds.tokens(rest)
                if (len(tok) == 3 and tok[:2] == ["ratelimit", "advert"] and re.fullmatch(r" *[+-]?\d+", tok[2]) and
                        0 <= int(tok[2]) <= 720):
                    if hours is not None and int(tok[2]) != hours:
                        heard = {}   # a new window starts with an empty history
                    hours = int(tok[2])
            pkt = fuzzcmp.parse_wire(bytes.fromhex(rest[4:].split(" ")[0])) if re.match(
                "rx hex=(?:[0-9a-f]{2})+ ", it) else None
            if pkt is not None and pkt[0] in (0, 1) and pkt[1] == T_ADVERT and len(pkt[3]) >= 100:
                origin = pkt[3][:32].hex()
                slice_ms = -(-60 * (720 if hours is None else hours) // 7) * 60000
                now = [o for o, at in heard.items() if t - at < slice_ms]
                if origin not in now and len(now) >= most:
                    other = now[pkt[3][0] % len(now)]
                    it = it.replace(origin, other, 1)
                    origin = other
                heard[origin] = t
            items.append(it)
        out.append(tuple(items))
    return out


def generate(seed, length=None, capacity=DEFAULT_CAPACITY):
    gen = Gen(seed, length, capacity)
    blocks = gen.generate()
    return limit_origins(blocks, gen.slice_origins) if gen.slice_origins else blocks


def flatten(blocks):
    return [item for b in blocks for item in b]
