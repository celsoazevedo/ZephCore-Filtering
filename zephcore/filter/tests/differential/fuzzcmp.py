# SPDX-License-Identifier: MIT
"""Comparison of the oracle's and the native driver's responses (PROTOCOL.md section 8), with every
documented difference handled by a named rule. A difference no rule names is a Mismatch.

Rules (each names its source):

  section 8     err lines compare the token only; version compares cfgver; fs is implementation-specific.
  PARITY#6      Both save a rule whose interval can never match (both ends exclusive, lo > hi). The
                reference's next boot loses that rule and every rule after it, ours loads them all.
                The first dump after a reboot from such a file must show exactly that; from then on the
                two states differ and nothing is compared until a resync (wipe, or cfg put/rm then
                reboot with no save in between). Probe `parity6load`: the same for a version 7 file.
  PARITY#4      The reference's lazy save compares 32-bit millis(): a save pending across >= 2^32 ms
                is due here and not there. The generator keeps every pending save away from that
                (a flush precedes any long jump); probe `parity4` checks the exact difference: the
                first loop saves here only, the loop 3000 ms after the edit (mod 2^32) saves there only.
  PARITY#3      Probe `parity3`: a version 3..6 file loads as the empty state here.
  PARITY#9      Probe `parity9`: padding bytes of loaded rule records are written back by the reference,
                as zero here (the file equals the reference's with padding zeroed and CRCs redone). With
                hash=1 the file holds wrong channel hashes: both load them, and at the boot after a save
                the reference works them out again, while ours keeps them.
  PARITY#10     Probe `parity10`: an snr endpoint that is not finite or |x*4| >= 2^31 is refused here
                with "Err - bad snr interval" (the reference's result is platform-dependent).
  PARITY#7      Probe `parity7` (builds holding fewer than 32 rules or channels): a file announcing more
                rules or channels than the build holds loads the records that fit here; the reference
                rejects it whole and boots empty.
  CORE#1        Probe `core1`: a direct TRACE shorter than its 9-byte header never reaches the forward
                hook on ZephCore (Mesh.cpp: "header must be present"); the reference reads the
                zero-filled slot beyond the payload and runs the hook when this node's key starts 00.
                Only when the rx differs, the first dump after it may, and only in what that hook run
                moved.
  CORE#2        Probe `core2`: a direct TRACE whose next hash entry runs past the payload never reaches
                the forward hook on ZephCore (Mesh.cpp: "the next hash entry must be whole"); the
                reference compares the entry with the zero bytes after the payload (the SNR byte at
                index 184) and runs the hook when they equal this node's key. Outside the probe the
                generator cuts such a TRACE back to the end of its path (trace_entry_cut). Only when
                the rx differs, the first dump after it may, and only in what that hook run moved.
  CORE#3        Probe `core3`: a flood ANON_REQ addressed to this node from a small-order sender key
                (Identity::isSmallOrder) is not decrypted on ZephCore and reaches the forward hook; the
                reference decrypts it under the all-zero secret and consumes it. Only when the rx
                differs, the first dump after it may, and only in what that hook run moved.
  CORE#4        Probe `core4`: a direct TRACE whose hash list names this node more than four times is
                not forwarded on ZephCore (Mesh.cpp traceVisitsOk(), after the forward hook); the reference
                forwards it. Both run the hook: the rx differs in `relay` alone, and no dump differs.
  PARITY#13     A boot with no usable config file (none, or a header that is damaged or of an unknown version)
                leaves the filter off here and on in the reference. Parity13 predicts each side's on/off state
                from its own file, and every dump or status line compared must show the prediction. Until both
                sides agree (`cli on`, `cli off`, or `cli enable all`), a dump may differ in `enabled` alone and a
                status line in `on;`/`off;` alone. That on/off is an edit on one side only (`enable all` is one on
                both): the extra save it causes is excused once, when the model of both sides' save deadlines (no
                other edit since the boot or the last joint save) predicts it, and so is the config file that
                differs, exactly as predicted, until both files are known equal again. If that save overwrote a
                file put after the boot, the next boot diverges until a resync. Probe `parity13`: at a fresh boot
                ours reports `off;`, relays a Public message without decrypting it and bills nothing; the reference
                reports `on;`, decrypts it and bills its airtime.
  PARITY#15     Refused commands: the reference answers with one of a few short errors, ours with a text
                that must belong to the same kind (../oracle/errkinds.py).
  PARITY#16     Stored bytes: ours keeps dead pairs, the spam settings, src= and rssi= in a block after the
                version 7 records, the reference in its own store. Our file must be the reference's version
                7 bytes, each rule with src= or rssi= disabled in its record, and the block must hold
                exactly the rest (cfgcodec.as_reference). Probe `parity16`: a file with a block, sound or
                not, loads here as its version 7 part, which is all the reference reads of it, plus what a
                sound block says (cfgcodec.ext_loaded); no rule may load enabled without its conditions.
  PARITY#18     A build without the spam scorer refuses every `filter spam` command. When the reference
                accepted it the states differ until a resync.
  PARITY#20     Ours offers the core no channel keys while nothing could use the content: the scorer is off and
                no enabled rule can match a group packet. The rx then says content=- cand=0 dec=0 where the
                reference offered keys and, if one fitted, let the content pass; every other field must agree.
                Only while both are on, the latest dump and more show that state, and no command since could have
                changed it (a recording has no dumps: fuzz.states() gives them). selftest() pins what this
                does not excuse.
  PARITY#27     Switched on, our scorer starts afresh. After `switch whole` the oracle's driver does the same to the
                reference, and nothing is excused. Probe `parity27`, without `switch whole`: a more must differ in
                `warm` alone, as after a boot here; then the two differ until a resync.
  PARITY#30     `cli off` stops the whole filter here and the rules alone in the reference. After `switch whole`,
                with which every generated session starts, the oracle's driver calls none of the reference's hooks
                while its rules are off, and nothing is excused. Whatever the reference does, check_off() holds ours
                to it. Probe `parity30`, without `switch whole`: the first difference while ours is off is
                excused, and the two differ until a resync.
  PARITY#28     Probe `parity28`: a flood that names 63 one-byte hops never reaches the forward hook on ZephCore
                (Mesh.cpp routeRecvPacket(): the count field is 6 bits); the reference runs it, and relays the
                packet with a broken path length. The decrypt step before the hook is the same. Outside the probe
                the generator takes the last hop off such a flood. Only when the rx differs, the first dump after
                it may, and only in what that hook run moved.
"""

import collections
import hashlib
import hmac
import re

import cfgcodec
import errkinds
from oracle_client import unesc

PUBLIC_RECORD = cfgcodec.chan_record(b"Public", bytes.fromhex("8b3387e9c5cdea6ac9e5edbaa115cd72"), hsh=0x11)
EMPTY_DUMP = "ok enabled=1 rl=0 lim=0 cache=0 abort=0 saved=0 eval=0 rules=0 chans=0"   # the reference's
OURS_EMPTY_DUMP = "ok enabled=0 rl=0 lim=0 cache=0 abort=0 saved=0 eval=0 rules=0 chans=0"   # PARITY#13
NO_HOOK = "ok relay=0 hook=- check=- content=- cand=- dec=-"
FRESH_STATUS_RE = re.compile(r"^ok on; rules 0/\d+; chans 1/\d+; ratelimit advert 0h; cache 0; limiter 0; "
                             r"aborted 0$")
# A Public message at a fresh boot (probe parity13): decrypted and billed there, neither here.
P13_RX_REF = "ok relay=1 hook=1 check=allow content=allow cand=1 dec=1"
P13_RX_OURS = "ok relay=1 hook=1 check=allow content=- cand=0 dec=0"
# cli commands that never edit the filter.
READ_ONLY_CLI = ("", "list", "chan list", "stats", "ratelimit", "deadpair", "deadpair status", "spam")
NO_SCORER = "ok Err - no spam scorer in this build"
# cli commands that can change the rules, and the rule type bits of the packets that carry channel content.
RULE_CLI = ("add", "insert", "replace", "del", "clear", "move", "enable", "disable")
GROUP_TYPES = 1 << 5 | 1 << 6
# What only a packet, or the dead pairs' clock, moves in a dump (its globals and its rules) and in a more.
COUNTERS = ("saved", "eval", "lim", "abort", "hits", "air", "tpass", "tseen", "tlast", "pairs", "dead", "refreq",
            "refanon", "probes", "timedout", "scored", "flagged", "dropped")


class Mismatch(Exception):
    def __init__(self, index, cmd, ref, ours, why, signature):
        Exception.__init__(self, why)
        self.index, self.cmd, self.ref, self.ours, self.why, self.signature = index, cmd, ref, ours, why, signature


def parse_dump(line):
    """(globals, [rule dicts], [chan dicts]) from a dump response."""
    glob, rules, chans, cur = {}, [], [], None
    for tok in line[3:].split(" ") if line.startswith("ok ") else []:
        k, _, v = tok.partition("=")
        if k == "rule":
            cur = {}
            rules.append(cur)
        elif k == "chan":
            cur = {}
            chans.append(cur)
        (glob if cur is None else cur)[k] = v
    return glob, rules, chans


def rehashed(line):
    """A dump with each channel's hash worked out from its secret."""
    head, *chans = line.split(" chan=")
    for k, chan in enumerate(chans):
        f = dict(t.partition("=")[::2] for t in chan.split(" "))
        secret = bytes.fromhex(f["secret"])[:int(f["slen"])]
        chans[k] = chan.replace(" hash=" + f["hash"], " hash=%02x" % hashlib.sha256(secret).digest()[0])
    return " chan=".join([head] + chans)


def cli_text(cmd):
    """What follows the command word of a `cli` or `jcli` line, still escaped."""
    return cmd.partition(" ")[2]


def decoded(resp):
    """The text of an `ok <escaped reply>` response."""
    return unesc(resp[3:]).decode("latin-1")


def rule_inverted(rule):
    """The reference's validRule() interval test: both ends exclusive, lo > hi."""
    for key in ("hops", "len", "snr", "rssi"):
        lo, hi, fl = rule.get(key, "0:0:00").split(":")
        signed = [(int(v) & 0xFFFF ^ 0x8000) - 0x8000 for v in (lo, hi)]
        if not int(fl, 16) & 0x0F and signed[0] > signed[1]:
            return True
    return False


def parse_more(line):
    """(globals, {rule index: its src and rssi}) from a more response."""
    glob, rules, cur = {}, {}, None
    for tok in line[3:].split(" ") if line.startswith("ok ") else []:
        k, _, v = tok.partition("=")
        if k == "rule":
            cur = rules[int(v)] = {}
        else:
            (glob if cur is None else cur)[k] = v
    return glob, rules


def dump_diff(ref, ours):
    """The first differing dump field, as 'key' (or 'rule[i].key' / 'chan[i].key')."""
    a, b = ref.split(" "), ours.split(" ")
    where = "global"
    for i in range(max(len(a), len(b))):
        x = a[i] if i < len(a) else ""
        y = b[i] if i < len(b) else ""
        k = (x or y).partition("=")[0]
        if k in ("rule", "chan"):
            where = "%s[%s]" % (k, (x or y).partition("=")[2])
        if x != y:
            return "%s.%s" % (where, k) if where != "global" else k, x, y
    return None, None, None


def file_boot(f, side):
    """How a side boots from its config file: ("fresh"|"empty"|"loaded"|"unknown", enabled or None).
    The header checks are PacketFilter::load()'s, which the reference shares; the reference migrates
    versions 3..6 (PARITY#3, only inside its probe)."""
    if f[0] == "none":
        return "fresh", side == "ref"
    if f[0] == "save":
        return "loaded", f[2]
    b = f[1]
    if b[:1] and side == "ref" and 3 <= b[0] <= 6:
        return "unknown", None
    if (len(b) < cfgcodec.HEADER_BYTES or b[0] != 7 or b[1] > 1 or b[2] > 32 or b[3] > 32 or
            b[5] | (b[6] << 8) > 720):
        return "empty", side == "ref"
    return "loaded", b[1] == 1


class Parity13:
    """PARITY#13 bookkeeping: each side's config file, its on/off state and, from a boot until both
    sides save alike, its pending save deadline. A side's file is ("none",), ("exact", version 7 bytes, the
    rest as `cfg get` answers it) or ("save", k, enabled): the k-th save, whose content both sides share
    apart from the enabled byte.
    Deadlines are those that hold when no edit happened since the boot; a cli command that may have
    been an edit makes them uncertain (maybe_edit), a lone save proves there was none."""

    SIDES = ("ours", "ref")

    def __init__(self):
        self.file = {"ours": ("none",), "ref": ("none",)}
        self.k = 0
        self.save_content = {}   # k -> "fresh" or "empty": the k-th save held that state, untouched
        self.lone13 = False      # a lone save excused here since the files were last equal
        self.boot()

    def boot(self):
        self.cls, self.en, self.dl, self.base = {}, {}, {}, {}
        for s in self.SIDES:
            self.cls[s], self.en[s] = file_boot(self.file[s], s)
            self.dl[s] = 3000 if self.cls[s] == "fresh" else None
            self.base[s] = self.cls[s] if self.cls[s] != "loaded" else self.content(s)   # the state, as saved
        self.maybe_edit = False
        self.unmodelled = False

    def known(self):
        return None not in self.en.values()

    def en_differ(self):
        return self.known() and self.en["ours"] != self.en["ref"]

    def active(self):
        return self.en_differ() or self.dl["ours"] != self.dl["ref"]

    # ---- what each side shows

    def check_shown(self, ref_en, ours_en):
        """The on/off states a dump or status line shows against the prediction; a reason, or None."""
        for s, v in (("ref", ref_en), ("ours", ours_en)):
            if v is not None and self.en[s] is not None and v != self.en[s]:
                return "%s shows the filter %s, the PARITY#13 model predicts %s" % (
                    s, "on" if v else "off", "on" if self.en[s] else "off")
        return None

    def learn(self, ref_en, ours_en):
        for s, v in (("ref", ref_en), ("ours", ours_en)):
            if v is not None:
                self.en[s] = v

    def explain_dump(self, ref, ours):
        if not self.en_differ():
            return False
        pat = "enabled=%d " % self.en["ref"]
        return ref.startswith("ok " + pat) and ours == "ok enabled=%d " % self.en["ours"] + ref[3 + len(pat):]

    def explain_status(self, ref, ours):
        if not self.en_differ():
            return False
        word = lambda on: "ok on;" if on else "ok off;"
        rw, ow = word(self.en["ref"]), word(self.en["ours"])
        return ref.startswith(rw) and ours == ow + ref[len(rw):]

    # ---- cli

    def cli(self, t, text, ref, ours):
        """Update after a cli command both sides answered alike."""
        if ref == ours == "ok OK - all rules enabled":   # always an edit on both sides
            if None in self.en.values():
                self.unmodelled = True
            self.dl = {"ours": t + 3000, "ref": t + 3000}
            self.en = {"ours": True, "ref": True}
            return
        if ref in ("ok OK - filter on", "ok OK - filter off") and ref == ours:
            on = ref.endswith(" on")
            changed = [s for s in self.SIDES if self.en[s] != on]
            if None in self.en.values():
                self.unmodelled = True
            elif len(changed) == 2:
                self.dl = {"ours": t + 3000, "ref": t + 3000}   # an edit on both sides
            elif len(changed) == 1:
                if self.maybe_edit:
                    self.unmodelled = True
                self.dl[changed[0]] = t + 3000                  # an edit on one side only
            self.en = {"ours": on, "ref": on}
            return
        if text.strip(" ") not in READ_ONLY_CLI:
            self.maybe_edit = True

    # ---- saves

    def explain_save(self, t, ref_saved, ours_saved):
        """A lone save the deadline model predicts."""
        if ref_saved == ours_saved or self.unmodelled or not self.active():
            return False
        s, o = ("ours", "ref") if ours_saved else ("ref", "ours")
        due = lambda d: d is not None and d <= t
        return due(self.dl[s]) and not due(self.dl[o])

    def missed_save(self, t, ref_saved, ours_saved):
        """A reason when a save the model predicts did not happen on either side and no edit can have
        re-armed it; None otherwise."""
        if ref_saved or ours_saved or self.unmodelled or self.maybe_edit or not self.active():
            return None
        due = [s for s in self.SIDES if self.dl[s] is not None and self.dl[s] <= t]
        return ("PARITY#13 model: %s should have saved by t=%d" % (" and ".join(due), t)) if due else None

    def saved(self, t, ref_saved, ours_saved, tag):
        """Update after a loop or flush; tag is the rule that excused a difference in it, if any."""
        if ref_saved and ours_saved:
            self.k += 1
            untouched = not self.maybe_edit and self.base["ours"] == self.base["ref"] in ("fresh", "empty")
            if untouched:
                self.save_content[self.k] = self.base["ours"]
            for s in self.SIDES:
                self.file[s] = ("save", self.k, self.en[s])
                self.base[s] = self.save_content.get(self.k, ("save", self.k))
            self.dl = {"ours": None, "ref": None}
            self.maybe_edit = False
            self.lone13 = False
            return
        if not ref_saved and not ours_saved:
            due = any(d is not None and d <= t for d in self.dl.values())
            if due:                     # re-armed by an edit on both sides: their deadlines agree again
                self.dl = {"ours": None, "ref": None}
            return
        s = "ours" if ours_saved else "ref"
        self.k += 1
        if tag == "PARITY#13":
            # no edit since the boot or the last joint save: the state saved is that one, with the agreed
            # on/off state
            b = self.base[s]
            if b in ("fresh", "empty"):
                chans = [PUBLIC_RECORD] if b == "fresh" else []
                self.file[s] = ("exact", cfgcodec.build([], chans, enabled=int(self.en[s])), "")
            elif b[0] == "save":
                self.file[s] = ("save", b[1], self.en[s])
            else:
                self.file[s] = ("save", self.k, self.en[s])
            self.maybe_edit = False
            self.lone13 = True
        else:
            self.file[s] = ("save", self.k, self.en[s])
            if self.active():
                self.unmodelled = True
        self.dl[s] = None

    # ---- files

    def put(self, data):
        self.file = {"ours": ("exact", data, ""), "ref": ("exact", data, "")}
        self.lone13 = False

    def rm(self):
        self.file = {"ours": ("none",), "ref": ("none",)}
        self.lone13 = False

    def same_files(self, resp=None):
        """Both files are known to hold the same state: an equal `cfg get` answer (resp), or the reference's
        PARITY#4 catch-up save. Two saves share one label, each keeping its own enabled byte; anything else
        becomes the exact bytes."""
        fo, fr = self.file["ours"], self.file["ref"]
        if fo[0] == fr[0] == "save":
            self.file["ref"] = ("save", fo[1], fr[2])
        elif resp is None:
            return
        elif resp == "ok none":
            self.file = {"ours": ("none",), "ref": ("none",)}
        else:
            v7, _, rest = resp[7:].partition(" ")
            f = ("exact", bytes.fromhex(v7), " " + rest if rest else "")
            self.file = {"ours": f, "ref": f}
        self.lone13 = False

    def content(self, s):
        """What a side's next boot loads, apart from its on/off state and pending save."""
        f = self.file[s]
        cls = file_boot(f, s)[0]
        if cls != "loaded":
            return cls
        if f[0] == "save":
            return self.save_content.get(f[1], ("save", f[1]))
        b = bytearray(f[1])
        b[1] = 0
        for name, chans in (("empty", []), ("fresh", [PUBLIC_RECORD])):
            if not f[2] and bytes(b) == cfgcodec.build([], chans, enabled=0):
                return name
        return ("exact", bytes(b), f[2])

    def boots_differ(self):
        """A lone save excused here left files that load different filters: the next boot diverges."""
        return self.lone13 and self.content("ours") != self.content("ref")

    def explain_cfg(self, ref, ours):
        """Differing `cfg get` answers the file model predicts exactly."""
        fo, fr = self.file["ours"], self.file["ref"]

        def exact(f):
            return "ok none" if f[0] == "none" else ("ok hex=" + f[1].hex() + f[2] if f[0] == "exact" else None)

        if exact(fo) is not None and exact(fr) is not None:
            return ours == exact(fo) and ref == exact(fr)
        if fo[0] == fr[0] == "save" and fo[1] == fr[1] and fo[2] != fr[2] and ref.startswith("ok hex=07"):
            h = ref[7:]
            return h[2:4] == "%02x" % fr[2] and ours == "ok hex=" + h[:2] + "%02x" % fo[2] + h[4:]
        return False


def shown_enabled(verb, line):
    """The on/off state a dump or a status reply shows, else None."""
    if verb == "dump" and line.startswith("ok enabled="):
        return line[11:12] == "1"
    if verb == "cli" and re.match(r"ok (on|off); rules ", line):
        return line.startswith("ok on;")
    return None


HOOK_COUNTERS = ("saved", "eval", "hits", "air", "tpass", "tseen", "tlast")


def without_hook_counters(dump):
    """A dump without the fields one run of checkPacket can change."""
    return " ".join(t for t in dump.split(" ") if t.partition("=")[0] not in HOOK_COUNTERS)


def rx_fields(line):
    if not line.startswith("ok ") or line == "ok badpkt":
        return {"_": line}
    return dict(t.split("=", 1) for t in line[3:].split(" "))


def parse_rx_wire(cmd):
    """(route, type, path_len byte, payload length) of an rx command's packet, or None."""
    for tok in cmd.split(" ")[1:]:
        if tok.startswith("hex="):
            try:
                w = bytes.fromhex(tok[4:])
            except ValueError:
                return None
            if not w:
                return None
            route, ptype = w[0] & 3, (w[0] >> 2) & 15
            i = 1 + (4 if route in (0, 3) else 0)
            if len(w) <= i:
                return None
            pl = w[i]
            n = (pl & 63) * ((pl >> 6) + 1)
            return route, ptype, pl, len(w) - i - 1 - n
    return None


def rx_arg(cmd, name):
    """One `name=value` field of an rx command, or None."""
    for tok in cmd.split(" ")[1:]:
        if tok.startswith(name + "="):
            return tok[len(name) + 1:]
    return None


def parse_wire(w):
    """(route, type, path-length byte, payload) of a packet Dispatcher::tryParsePacket accepts, or None
    (`ok badpkt`; PROTOCOL.md section 5, Parse)."""
    if not w or w[0] >> 6 != 0:
        return None
    route, ptype = w[0] & 3, (w[0] >> 2) & 15
    i = 1 + (4 if route in (0, 3) else 0)
    if len(w) <= i or w[i] >> 6 == 3:
        return None
    pl = w[i]
    n = (pl & 63) * ((pl >> 6) + 1)
    payload = w[i + 1 + n:]
    if n > 64 or len(w) < i + 1 + n or len(payload) > 184:
        return None
    return route, ptype, pl, payload


def trace_entry_cut(route, ptype, pl, payload, snr):
    """For a direct TRACE whose next hash entry runs past the payload (CORE#2): (offset of the entry, the
    bytes the reference compares with the node key there, None where it reads past the packet slot's
    SNR byte at index 184). None for any other packet."""
    if route not in (2, 3) or ptype != 9 or pl >= 64 or len(payload) < 9:
        return None
    s = payload[8] & 3
    off, ln = pl << s, len(payload) - 9
    if off >= ln or off + (1 << s) <= ln:
        return None
    first, end = 9 + off, 9 + off + (1 << s)
    if end > 185:
        return off, None
    slot = bytearray(185)
    slot[:len(payload)] = payload
    slot[184] = snr & 0xFF
    return off, bytes(slot[first:end])


_P = 2 ** 255 - 19
_D = -121665 * pow(121666, _P - 2, _P) % _P
_SQRTM1 = pow(2, (_P - 1) // 4, _P)


def small_order(key):
    """Identity::isSmallOrder(): key decodes, as Monocypher decodes it (non-canonical y allowed), to a point
    of order 1, 2, 4 or 8."""
    y = (int.from_bytes(key, "little") & ((1 << 255) - 1)) % _P
    x2 = (y * y - 1) * pow(_D * y * y + 1, _P - 2, _P) % _P
    if x2 != 0 and pow(x2, (_P - 1) // 2, _P) != 1:
        return False
    x = pow(x2, (_P + 3) // 8, _P)
    if x * x % _P != x2:
        x = x * _SQRTM1 % _P
    for _ in range(3):   # doubled three times: [8]P, on -x^2 + y^2 = 1 + d x^2 y^2
        t = _D * x * x * y * y % _P
        x, y = 2 * x * y * pow(1 + t, _P - 2, _P) % _P, (y * y + x * x) * pow(1 - t, _P - 2, _P) % _P
    return (x, y) == (0, 1)


def anon_req_small_order(route, ptype, payload, node_key):
    """A flood ANON_REQ the reference consumes and ZephCore does not (CORE#3): addressed to this node, from a
    small-order sender key, verifying and decrypting under the all-zero secret (PROTOCOL.md section 5)."""
    if route not in (0, 1) or ptype != 7 or len(payload) < 36 or payload[0] != node_key[0]:
        return False
    ct = payload[35:]
    if not ct or len(ct) % 16 or hmac.new(bytes(32), ct, hashlib.sha256).digest()[:2] != payload[33:35]:
        return False
    return small_order(payload[1:33])


def trace_too_many_visits(route, ptype, pl, payload, node_key):
    """A direct TRACE that both cores hand to the forward hook and ZephCore then refuses (CORE#4): its next
    entry is whole and names this node, and its hash list names this node more than four times."""
    if route not in (2, 3) or ptype != 9 or pl >= 64 or len(payload) < 9:
        return False
    k = 1 << (payload[8] & 3)
    hashes = payload[9:]
    off = pl * k
    if off + k > len(hashes) or hashes[off:off + k] != node_key[:k]:
        return False
    return sum(hashes[i:i + k] == node_key[:k] for i in range(0, len(hashes) - k + 1, k)) > 4


def flood_path_full(route, pl):
    """A flood whose path holds 63 one-byte hops (PARITY#28): the reference takes one more, ZephCore does not."""
    return route in (0, 1) and pl == 63


class Comparator:
    def __init__(self, scorer=True):
        """scorer: the native driver has the spam scorer (capacity.py's fifth number)."""
        self.scorer = scorer
        self.rules = []                        # those of the latest dump, None once they may have changed; a
        self.scoring = False                   # driver starts with none. Whether the latest more shows the
                                               # scorer on, likewise
        self.ours_on = False                   # our filter; None from a reboot until it is shown
        self.idle = {}                         # dump or more -> its COUNTERS, while ours is off
        self.off_packets = 0                   # packets that check_off() held to the answer without a filter
        self.excused = collections.Counter()   # rule tag -> differences excused
        self.skipped = 0                       # commands not compared while the states differ
        self.skipped_by = collections.Counter()  # the same, by the rule whose difference made them differ
        self.t = 0
        self.put_data = b""                    # the latest config file put
        self.last_edit_t = 0                   # latest cli command or boot: a possible edit
        self.saved_since_edit = False          # a loop at >= last_edit_t + 3000 happened since
        self.dump_inverted = False             # the rule list holds a rule the reference cannot load again,
        self.more_inverted = False             # ... by its hops, len or snr, or by its rssi
        self.file_inverted = (False, False)    # both, of the saved file
        self.lost_check = False                # the next dump shows what each side loaded from such a file
        self.files_differ = False
        self.ref_owes = False                  # the reference has a save pending that ours already did
        self.put_since = False                 # cfg put/rm since that save became owed
        self.diverged = False
        self.diverged_tag = "PARITY#6"         # the rule whose difference made the states differ
        self.div_files_equal = False
        self.probe = None
        self.probe_args = {}
        self.probe_step = collections.Counter()
        self.excusals = {}                     # index -> tag, for session recording
        self.p13 = Parity13()
        self.node_key = bytes([0xEE]) * 32     # the drivers' default; `self` sets it

    # ---------------------------------------------------------------- helpers

    def fail(self, i, cmd, ref, ours, why, sig):
        raise Mismatch(i, cmd, ref, ours, why, sig)

    def excuse(self, i, tag):
        self.excused[tag] += 1
        self.excusals[i] = tag

    def directive(self, text):
        """A probe: its name, then key=value arguments; len= (required) is the number of commands it spans.
        The `capacity` directive of a session file is not a probe."""
        parts = text[2:].split()
        if parts and parts[0] == "capacity":
            return
        self.probe = parts[0] if parts else None
        self.probe_args = dict(p.split("=", 1) for p in parts[1:] if "=" in p)
        if not self.probe_args.get("len", "").isdigit() or int(self.probe_args["len"]) < 1:
            raise ValueError("probe directive %r: needs len=N, the number of commands it spans" % text)
        self.probe_left = int(self.probe_args["len"])
        self.probe_step = collections.Counter()

    def track_time(self, verb, ours):
        if verb in ("time", "adv", "flush") and ours.startswith("ok t="):
            self.t = int(ours[5:].split(" ")[0])
        if verb in ("reboot", "wipe") and ours == "ok":
            self.t = 0
            self.last_edit_t = 0
            self.saved_since_edit = False

    def resync(self):
        self.diverged = False
        self.files_differ = False
        self.ref_owes = False
        self.put_since = False
        self.file_inverted = (False, False)
        self.lost_check = False

    # ---------------------------------------------------------------- one command

    def feed(self, i, cmd, ref, ours, aux=False):
        """One command and both responses. aux marks a dump or more the executor inserted."""
        verb = cmd.split(" ", 1)[0]
        if verb == "jcli":   # the same command by its old name (PARITY #14)
            verb = "cli"
        if ref is None or ours is None:
            self.fail(i, cmd, ref, ours, "a driver produced no response (exited?)", "dead")
        self.track_time(verb, ours if ours.startswith("ok") else ref)
        if verb == "self" and ref == "ok" and ours == "ok":
            key = bytes.fromhex(cmd.split(" ", 1)[1])
            self.node_key = key + bytes(32 - len(key))
        if cmd.startswith("cfg put"):
            self.put_data = bytes.fromhex(cmd[8:]) if ref == "ok" and ours == "ok" else b""
        self.check_off(i, cmd, verb, ref, ours)
        ending = False
        if self.probe is not None:
            self.probe_step[verb] += 1
            if not aux:
                self.probe_left -= 1
                ending = self.probe_left <= 0

        if cmd == "cfg get" and ours.startswith("ok hex="):
            ours = self.as_reference(i, cmd, ref, ours)
        if self.lost_check and verb == "dump":
            self.check_lost(i, cmd, ref, ours)
            self.after(i, cmd, verb, ref, ours)
        elif self.diverged:
            self.feed_diverged(i, cmd, verb, ref, ours)
        elif self.probe is not None and self.feed_probe(i, cmd, verb, ref, ours):
            self.after(i, cmd, verb, ref, ours)
        else:
            self.compare(i, cmd, verb, ref, ours)
            self.after(i, cmd, verb, ref, ours)
        if ending:
            self.probe = None

    def compare(self, i, cmd, verb, ref, ours):
        if ref.startswith("err") or ours.startswith("err"):
            if not (ref.startswith("err") and ours.startswith("err")):
                self.fail(i, cmd, ref, ours, "one side refused the command", "err:" + verb)
            return
        if verb == "version":
            if ref.split("cfgver=")[-1] != ours.split("cfgver=")[-1]:
                self.fail(i, cmd, ref, ours, "cfgver differs", "version")
            return
        if verb == "fs":
            return
        if verb in ("loop", "flush"):
            self.compare_save(i, cmd, verb, ref, ours)
            return
        if cmd == "cfg get":
            if ref != ours:
                if not self.files_differ and not self.p13.explain_cfg(ref, ours):
                    self.fail(i, cmd, ref, ours, "config files differ", "cfg")
                self.excuse(i, "PARITY#4" if self.files_differ else "PARITY#13")
            return
        if verb == "cli" and self.excused_reply(i, cmd, ref, ours):
            return
        why = self.p13.check_shown(shown_enabled(verb, ref), shown_enabled(verb, ours))
        if why:
            self.fail(i, cmd, ref, ours, why, "parity13:" + verb)
        if ref != ours and ((verb == "dump" and self.p13.explain_dump(ref, ours)) or
                            (verb == "cli" and self.p13.explain_status(ref, ours))):
            self.excuse(i, "PARITY#13")
            return
        if verb == "dump" and ref != ours:
            key, x, y = dump_diff(ref, ours)
            self.fail(i, cmd, ref, ours, "dump differs at %s: %r vs %r" % (key, x, y), "dump:" + key.split(".")[-1])
        if verb == "more" and ref != ours:
            key, x, y = dump_diff(ref, ours)
            self.fail(i, cmd, ref, ours, "more differs at %s: %r vs %r" % (key, x, y), "more:" + key.split(".")[-1])
        if verb == "rx" and ref != ours and self.keys_not_needed(ref, ours):
            self.excuse(i, "PARITY#20")
            return
        if verb == "rx" and ref != ours:
            a, b = rx_fields(ref), rx_fields(ours)
            diff = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
            self.fail(i, cmd, ref, ours, "rx differs in " + ",".join(diff), "rx:" + ",".join(diff))
        if ref != ours:
            sub = ""
            if verb == "cli":
                sub = ":" + (cli_text(cmd).strip().split(" ") or [""])[0][:12]
            self.fail(i, cmd, ref, ours, "responses differ", verb + sub)

    def check_off(self, i, cmd, verb, ref, ours):
        """PARITY#30, from our responses alone: while our filter is off a packet gets the answer it would get
        without a filter, and no counter moves."""
        if self.ours_on is not False:
            return
        if verb == "rx":
            f = rx_fields(ours)
            if "hook" not in f:
                return
            relays = rx_arg(cmd, "stock") == "1" and (rx_arg(cmd, "region") != "none" or parse_rx_wire(cmd)[0] > 1)
            hook = ("-", "-") if f["hook"] == "-" else (str(int(relays)), "allow")
            read = (f["content"], f["cand"], f["dec"])
            if (f["hook"], f["check"]) != hook or read not in (("-", "-", "-"), ("-", "0", "0")):
                self.fail(i, cmd, ref, ours, "our filter is off, and this is not the answer without one", "off:rx")
            self.off_packets += 1
        if verb in ("dump", "more") and ours.startswith("ok"):
            now = [t for t in ours.split(" ") if t.partition("=")[0] in COUNTERS]
            was = self.idle.setdefault(verb, now)
            if now != was:
                self.fail(i, cmd, ref, ours, "our filter is off, and it counted: %s" % " ".join(
                    "%s->%s" % (x, y) for x, y in zip(was, now) if x != y), "off:" + verb)

    def keys_not_needed(self, ref, ours):
        """PARITY#20: an rx that differs only because ours offered no keys, in a state where no rule and no
        scorer could have used the content."""
        if (self.rules is None or (self.scorer and self.scoring is not False) or not self.ours_on or
                not self.p13.en["ref"]):
            return False
        for r in self.rules:
            types = int(r["type"], 16)
            if r["en"] == "1" and (types == 0 or types & GROUP_TYPES):
                return False
        a = rx_fields(ref)
        return (a.get("cand", "-") not in ("-", "0") and
                (a.get("content"), a.get("dec")) in (("allow", "1"), ("-", "0")) and
                rx_fields(ours) == dict(a, content="-", cand="0", dec="0"))

    def as_reference(self, i, cmd, ref, ours):
        """Our file as the reference's `cfg get` would answer it (PARITY#16)."""
        try:
            want = "ok hex=" + cfgcodec.as_reference(bytes.fromhex(ours[7:]))
        except (ValueError, IndexError) as e:
            data = bytes.fromhex(ours[7:])
            put = self.p13.file["ours"]
            if put[0] == "exact" and put[1] == data:
                return ours   # a damaged file as it was put
            self.fail(i, cmd, ref, ours, "our file: %s" % e, "cfg:ours")
        if want != ours:
            self.excuse(i, "PARITY#16")
        return want

    def excused_reply(self, i, cmd, ref, ours):
        """PARITY#15 and #18: a refused command whose reply differs."""
        if ref == ours or not ours.startswith("ok Err - "):
            return False
        text = decoded("ok " + cli_text(cmd))
        if not self.scorer and ours == NO_SCORER and errkinds.tokens(text)[:1] == ["spam"]:
            self.excuse(i, "PARITY#18")
            if ref.startswith("ok OK"):
                self.diverge("PARITY#18")
            return True
        if not ref.startswith("ok Err - "):
            return False
        if not errkinds.same_kind(text, decoded(ref), decoded(ours)):
            self.fail(i, cmd, ref, ours, "our error does not belong to the reference's kind", "errkind")
        self.excuse(i, "PARITY#15")
        return True

    def diverge(self, tag):
        self.diverged = True
        self.diverged_tag = tag
        self.div_files_equal = False

    def check_lost(self, i, cmd, ref, ours):
        """The first dump after a reboot from a file with a rule the reference refuses (PARITY#6)."""
        self.lost_check = False
        (ga, ra, ca), (gb, rb, cb) = parse_dump(ref), parse_dump(ours)
        n = lambda g: {x: y for x, y in g.items() if x not in ("rules", "enabled")}
        if len(ra) >= len(rb) or ra != rb[:len(ra)] or ca != cb or n(ga) != n(gb) or (
                not rule_inverted(rb[len(ra)]) and not self.file_inverted[1]):
            self.fail(i, cmd, ref, ours, "PARITY#6: expected every rule here, and the ones before the interval that "
                      "cannot match in the reference", "parity6:dump")
        self.excuse(i, "PARITY#6")

    def compare_save(self, i, cmd, verb, ref, ours):
        rt, ot = ref.split(" save=")[0], ours.split(" save=")[0]
        if rt != ot:
            self.fail(i, cmd, ref, ours, "clock differs", verb + ":t")
        rs, os_ = ref.endswith("save=1"), ours.endswith("save=1")
        straddle = (not self.saved_since_edit) and self.t - self.last_edit_t >= (1 << 32)
        if rs == os_:
            why = self.p13.missed_save(self.t, rs, os_)
            if why:
                self.fail(i, cmd, ref, ours, why, verb + ":parity13")
            if os_:
                self.files_differ = False
                self.ref_owes = False
                self.put_since = False
                self.file_inverted = (self.dump_inverted, self.more_inverted)
            return
        if os_ and not rs:
            if straddle:
                self.excuse(i, "PARITY#4")
                self.ref_owes = True
                self.files_differ = True
                self.put_since = False
                return
            if self.p13.explain_save(self.t, rs, os_):
                self.excuse(i, "PARITY#13")   # `on` was an edit here only
                return
            self.fail(i, cmd, ref, ours, "ours saved, the reference did not", verb + ":save")
        # the reference saved, ours did not
        if self.ref_owes:
            self.excuse(i, "PARITY#4")
            self.ref_owes = False
            self.files_differ = self.put_since
            self.put_since = False
            self.file_inverted = (self.dump_inverted, self.more_inverted)
            return
        if self.p13.explain_save(self.t, rs, os_):
            self.excuse(i, "PARITY#13")   # `off` was an edit there only
            return
        self.fail(i, cmd, ref, ours, "the reference saved, ours did not", verb + ":save")

    def after(self, i, cmd, verb, ref, ours):
        """State updates once a command's responses were accepted."""
        if verb == "cli":
            self.last_edit_t = self.t
            self.saved_since_edit = False
        if verb in ("loop", "flush") and self.t - self.last_edit_t >= 3000:
            self.saved_since_edit = True
        self.watch_rules(cmd, verb, ours)
        if cmd.startswith("cfg put") or cmd == "cfg rm":
            if ref == "ok" and ours == "ok":
                self.files_differ = False
                self.file_inverted = (False, False)
                if self.ref_owes:
                    self.put_since = True
        if verb == "reboot" and ref == "ok":
            if self.files_differ:
                self.diverge("PARITY#4")
            elif self.p13.boots_differ():
                self.diverge("PARITY#13")
            elif any(self.file_inverted):
                self.diverge("PARITY#6")
                self.lost_check = True
            else:
                self.resync()
        if verb == "wipe" and ref == "ok":
            self.resync()
        self.p13_after(i, cmd, verb, ref, ours)

    def learn_state(self, dump, more):
        """Whether our filter is on (PARITY#30), its rules, and whether the scorer is on (PARITY#20)."""
        if dump is not None:
            glob, self.rules, _ = parse_dump(dump)
            self.set_on(glob.get("enabled") == "1")
        if more is not None:
            self.scoring = not parse_more(more)[0]["spam"].startswith("0:")

    def set_on(self, on):
        if on is not self.ours_on:
            self.idle = {}
        self.ours_on = on

    def watch_rules(self, cmd, verb, ours):
        """Whether our filter is on (PARITY#30), what its rules and its scorer are (PARITY#20), and whether the rule
        list holds a rule the reference cannot load again (PARITY#6)."""
        if verb == "dump" and ours.startswith("ok"):
            self.learn_state(ours, None)
            self.dump_inverted = any(rule_inverted(r) for r in self.rules)
        if verb == "more" and ours.startswith("ok"):
            self.learn_state(None, ours)
            self.more_inverted = any(rule_inverted(r) for r in parse_more(ours)[1].values())
        if verb == "cli" and ours.startswith("ok"):
            word = (errkinds.tokens(decoded("ok " + cli_text(cmd))) or [""])[0]
            if ours in ("ok OK - filter on", "ok OK - all rules enabled"):
                self.set_on(True)
            elif ours == "ok OK - filter off":
                self.set_on(False)
            if cli_text(cmd).strip(" ") not in READ_ONLY_CLI:
                self.idle = {}
            if word in RULE_CLI:
                self.rules = None
            if word == "spam":
                self.scoring = None
        if verb in ("reboot", "wipe") and ours == "ok":
            self.rules = self.scoring = None
            self.ours_on = False if verb == "wipe" else None
            self.idle = {}
            self.dump_inverted = self.more_inverted = False

    def p13_after(self, i, cmd, verb, ref, ours):
        """The PARITY#13 model follows every command, compared or not."""
        m = self.p13
        m.learn(shown_enabled(verb, ref), shown_enabled(verb, ours))
        if verb == "cli" and ref.startswith("ok") and ours.startswith("ok"):
            m.cli(self.t, cli_text(cmd), ref, ours)
        elif verb in ("loop", "flush") and ref.startswith("ok") and ours.startswith("ok"):
            m.saved(self.t, ref.endswith("save=1"), ours.endswith("save=1"), self.excusals.get(i))
            if (not self.diverged and self.excusals.get(i) == "PARITY#4" and ref.endswith("save=1") and
                    not ours.endswith("save=1") and not self.files_differ):
                m.same_files()   # the reference caught up: both files hold the same state
        elif cmd == "cfg get" and ref == ours and (ref == "ok none" or ref.startswith("ok hex=")):
            m.same_files(ref)
        elif ref == "ok" and ours == "ok":
            if cmd.startswith("cfg put"):
                m.put(bytes.fromhex(cmd[8:]) if len(cmd) > 8 else b"")
            elif cmd == "cfg rm":
                m.rm()
            elif verb == "reboot":
                m.boot()
            elif verb == "wipe":
                m.rm()
                m.boot()

    # ---------------------------------------------------------------- after a divergence

    def feed_diverged(self, i, cmd, verb, ref, ours):
        self.skipped += 1
        self.skipped_by[self.diverged_tag] += 1
        if ref != ours:
            self.excuse(i, self.diverged_tag)
        both_ok = ref == "ok" and ours == "ok"
        if (cmd.startswith("cfg put") or cmd == "cfg rm") and both_ok:
            self.div_files_equal = True
        if verb in ("loop", "flush") and (ref.endswith("save=1") or ours.endswith("save=1")):
            self.div_files_equal = False
        if both_ok and (verb == "wipe" or (verb == "reboot" and self.div_files_equal)):
            self.resync()
        self.watch_rules(cmd, verb, ours)
        if verb == "cli":
            self.last_edit_t = self.t
            self.saved_since_edit = False
        self.p13_after(i, cmd, verb, ref, ours)

    # ---------------------------------------------------------------- probes

    def core_rx_differs(self, p, cmd, ref, ours):
        """True when an rx differs exactly as the mesh core difference of probe p predicts, for a packet that
        meets the difference's condition: the hook ran on one side only (CORE#1 to #3, PARITY#28), or the core
        forwards on one side only (CORE#4)."""
        ran = {"ref": rx_fields(ref).get("hook", "-") != "-", "ours": rx_fields(ours).get("hook", "-") != "-"}
        if p == "core1":
            w = parse_rx_wire(cmd)
            return (w is not None and w[0] in (2, 3) and w[1] == 9 and w[2] < 64 and w[3] < 9 and
                    ours == NO_HOOK and ran["ref"])
        hexarg, snr = rx_arg(cmd, "hex"), rx_arg(cmd, "snr")
        try:
            pkt = parse_wire(bytes.fromhex(hexarg or ""))
            snr = int(snr)
        except (ValueError, TypeError):
            return False
        if pkt is None:
            return False
        route, ptype, pl, payload = pkt
        if p == "core2":
            cut = trace_entry_cut(route, ptype, pl, payload, snr)
            if cut is None or cut[1] is None:
                return False
            return cut[1] == self.node_key[:len(cut[1])] and ours == NO_HOOK and ran["ref"]
        if p == "core4":
            a, b = rx_fields(ref), rx_fields(ours)
            return (trace_too_many_visits(route, ptype, pl, payload, self.node_key) and a.get("relay") == "1" and
                    b.get("relay") == "0" and dict(a, relay="0") == b)
        if p == "parity28":
            return flood_path_full(route, pl) and ran["ref"] and rx_fields(ours) == dict(
                rx_fields(ref), relay="0", hook="-", check="-")
        return anon_req_small_order(route, ptype, payload, self.node_key) and ref == NO_HOOK and ran["ours"]

    def feed_probe(self, i, cmd, verb, ref, ours):
        """True when the probe accepted (or excused) this response."""
        p = self.probe
        n = self.probe_step[verb]
        if p == "parity4":
            if verb == "loop":
                rs, os_ = ref.endswith("save=1"), ours.endswith("save=1")
                if n == 1:
                    if not (os_ and not rs):
                        self.fail(i, cmd, ref, ours, "PARITY#4 probe: expected a save here only", "parity4:loop1")
                    self.excuse(i, "PARITY#4")
                    self.ref_owes = True
                    self.files_differ = True
                    self.put_since = False
                    return True
                if not (rs and not os_):
                    self.fail(i, cmd, ref, ours, "PARITY#4 probe: expected a save in the reference only",
                              "parity4:loop2")
                self.excuse(i, "PARITY#4")
                self.ref_owes = False
                self.files_differ = False
                self.file_inverted = (self.dump_inverted, self.more_inverted)
                return True
            return False
        if p == "parity3":
            if verb in ("cfg", "reboot", "wipe") or self.probe_step["reboot"] == 0:
                return False
            if verb == "dump" and ours != OURS_EMPTY_DUMP:
                self.fail(i, cmd, ref, ours, "PARITY#3 probe: a v3..6 file must load as the empty state here",
                          "parity3:dump")
            if ref != ours:
                # migrated to an empty filter there: only the on/off state differs
                self.excuse(i, "PARITY#13" if verb == "dump" and ref == EMPTY_DUMP else "PARITY#3")
            return True
        if p == "parity9":
            if verb == "dump" and self.probe_step["reboot"] == 2 and not self.probe_step["wipe"]:
                if ref == ours or ref != rehashed(ours):
                    self.fail(i, cmd, ref, ours, "PARITY#9 probe: after a save and a boot the reference has worked out "
                              "each channel's hash, and ours has kept the file's", "parity9:hash")
                self.excuse(i, "PARITY#9")
                return True
            if cmd == "cfg get":
                if not (ref.startswith("ok hex=") and ours.startswith("ok hex=")):
                    self.fail(i, cmd, ref, ours, "PARITY#9 probe: no file", "parity9:cfg")
                want = cfgcodec.zero_padding(bytes.fromhex(ref[7:]))
                if bytes.fromhex(ours[7:]) != want:
                    self.fail(i, cmd, ref, ours, "PARITY#9 probe: ours is not the reference's file with zero padding",
                              "parity9:cfg")
                if ref == ours:
                    self.fail(i, cmd, ref, ours, "PARITY#9 probe: the reference no longer keeps padding",
                              "parity9:same")
                self.excuse(i, "PARITY#9")
                return True
            return False
        if p == "parity10":
            if verb == "cli" and n == 1:
                if ref.startswith("ok Err - ") and self.excused_reply(i, cmd, ref, ours):
                    return True
                if ours != "ok Err - bad snr interval" or not ref.startswith("ok"):
                    self.fail(i, cmd, ref, ours, "PARITY#10 probe: ours must refuse the snr endpoint",
                              "parity10:add")
                self.excuse(i, "PARITY#10")
                self.probe_args["refadded"] = "1"
                return True
            if verb == "dump" and self.probe_step["cli"] == 1:
                if ref != ours:
                    self.excuse(i, "PARITY#10")
                return True
            return False
        if p in ("core1", "core2", "core3", "core4", "parity28"):
            tag = "PARITY#28" if p == "parity28" else "CORE#" + p[4]
            if verb == "rx":
                self.probe_args["dumps_at_rx"] = self.probe_step["dump"]
                self.probe_args["rx_excused"] = False
                if ref == ours:
                    return True
                if not self.core_rx_differs(p, cmd, ref, ours):
                    self.fail(i, cmd, ref, ours, "%s probe: unexpected difference" % tag, p + ":rx")
                self.excuse(i, tag)
                self.probe_args["rx_excused"] = True
                return True
            # the first dump after the rx: only what the hook moved there may differ, if it ran on one side only
            # (never for CORE#4, where both cores run it)
            if (verb == "dump" and self.probe_step["rx"] == 1 and
                    self.probe_step["dump"] == self.probe_args["dumps_at_rx"] + 1):
                if ref != ours:
                    if p == "core4":
                        self.fail(i, cmd, ref, ours, "CORE#4 probe: the dump differs; both cores ran the hook",
                                  "core4:dump")
                    if not self.probe_args["rx_excused"]:
                        self.fail(i, cmd, ref, ours, "%s probe: the dump differs, the rx did not" % tag, p + ":dump")
                    if without_hook_counters(ref) != without_hook_counters(ours):
                        self.fail(i, cmd, ref, ours, "%s probe: the dump differs beyond the hook's counters" % tag,
                                  p + ":dump")
                    self.excuse(i, tag)
                return True
            return False
        if p == "parity7":
            if verb == "dump" and self.probe_step["reboot"] == 1:
                g, rules, chans = parse_dump(ours)
                a = self.probe_args
                ok = (ref == EMPTY_DUMP and len(rules) == int(a["rules"]) and len(chans) == int(a["chans"]) and
                      g.get("enabled") == a["enabled"] and g.get("rl") == a["rl"])
                if not ok:
                    self.fail(i, cmd, ref, ours, "PARITY#7 probe: expected the empty state in the reference and the "
                              "records that fit here", "parity7:dump")
                if ref != ours:
                    self.excuse(i, "PARITY#7")
                    self.diverge("PARITY#7")   # until the probe's wipe
                return True
            return False
        if p == "parity13":
            if verb == "cli" and n == 1:
                if not (FRESH_STATUS_RE.match(ref) and ours == "ok off;" + ref[len("ok on;"):]):
                    self.fail(i, cmd, ref, ours, "PARITY#13 probe: a fresh node reports off here, on there",
                              "parity13:status")
                self.excuse(i, "PARITY#13")
                return True
            if verb == "rx":
                if ref != P13_RX_REF or ours != P13_RX_OURS:
                    self.fail(i, cmd, ref, ours, "PARITY#13 probe: a Public message is relayed by both, decrypted "
                              "and billed there only", "parity13:rx")
                self.excuse(i, "PARITY#13")
                return True
            if verb == "dump" and self.probe_step["rx"] == 1:
                billed = " eval=%s " % self.probe_args["air"]
                want = ref.replace("ok enabled=1 ", "ok enabled=0 ", 1).replace(billed, " eval=0 ", 1)
                if not (ref.startswith("ok enabled=1 ") and billed in ref and ours == want):
                    self.fail(i, cmd, ref, ours, "PARITY#13 probe: expected the reference's state, on, with the "
                              "message's airtime billed, and ours off with nothing billed", "parity13:dump")
                if ref != ours:
                    self.excuse(i, "PARITY#13")
                return True
            return False
        if p == "parity30":
            if ref == ours or self.ours_on is not False or verb not in ("rx", "dump", "more"):
                return False
            self.excuse(i, "PARITY#30")
            self.diverge("PARITY#30")   # until a wipe
            return True
        if p == "parity27":
            if verb != "more" or ref == ours:
                return False
            if not self.ours_on or ours != re.sub(r" warm=\d+", " warm=21600", ref):
                self.fail(i, cmd, ref, ours, "PARITY#27 probe: expected a scorer that starts to learn, and no other "
                          "difference", "parity27:more")
            self.excuse(i, "PARITY#27")
            self.diverge("PARITY#27")   # until a wipe
            return True
        if p == "parity6load":
            if verb == "dump" and self.probe_step["reboot"] == 1:
                k, n_all = int(self.probe_args["k"]), int(self.probe_args["n"])
                (ga, ra, ca), (gb, rb, cb) = parse_dump(ref), parse_dump(ours)
                ok = (len(ra) == k and len(rb) == n_all and ra == rb[:k] and ca == cb and
                      {x: y for x, y in ga.items() if x != "rules"} == {x: y for x, y in gb.items() if x != "rules"})
                if not ok:
                    self.fail(i, cmd, ref, ours, "PARITY#6 load probe: expected the whole file here, the rules "
                              "before the inverted one in the reference", "parity6load:dump")
                if ref != ours:
                    self.excuse(i, "PARITY#6")
                self.diverge("PARITY#6")   # until the probe's wipe
                return True
            return False
        if p == "parity18":
            if verb == "more" and self.probe_step["wipe"] == 0:
                if ours != self.probe_args.setdefault("before", ours):
                    self.fail(i, cmd, ref, ours, "PARITY#18 probe: a refused spam command changed something",
                              "parity18:more")
            return False
        if p == "parity16":
            return self.feed_parity16(i, cmd, verb, ref, ours)
        return False

    def feed_parity16(self, i, cmd, verb, ref, ours):
        """A file with an extension block. The reference reads its version 7 part alone, so ours must be the
        reference's state plus what a sound block says."""
        if self.probe_step["reboot"] == 0 or verb not in ("dump", "more"):
            return False
        a = self.probe_args
        if verb == "dump":
            glob, rules, chans = parse_dump(ref)
            a["want"] = want = cfgcodec.ext_loaded(cfgcodec.split(self.put_data)[1], len(rules))
            for idx, rule in want[3].items():
                rules[idx]["en"] = str(int(rule is not None and rule[0]))
            if parse_dump(ours) != (glob, rules, chans):
                self.fail(i, cmd, ref, ours, "PARITY#16 probe: expected the version 7 state, with the rules enabled "
                          "that a sound block enables", "parity16:dump")
        else:
            glob, rules = parse_more(ours)
            dp, mode, threshold, conds = a["want"]
            if (glob["dp"], glob["spam"]) != (str(dp), "%d:%d" % (mode, threshold)):
                self.fail(i, cmd, ref, ours, "PARITY#16 probe: expected dp=%d spam=%d:%d" % (dp, mode, threshold),
                          "parity16:more")
            for idx, (en, src, rssi) in ((i, r) for i, r in conds.items() if r is not None):
                want = parse_more("ok rule=0" + cfgcodec.conditions_text(src, rssi))[1][0]
                if (src or rssi) and rules.get(idx) != want:
                    self.fail(i, cmd, ref, ours, "PARITY#16 probe: rule %d: expected %s" % (idx, want),
                              "parity16:more")
            if set(rules) - set(conds):
                self.fail(i, cmd, ref, ours, "PARITY#16 probe: conditions the block does not hold", "parity16:more")
        if ref != ours:
            self.excuse(i, "PARITY#16")
        if verb == "more":
            self.diverge("PARITY#16")   # until the probe's wipe
        return True


# ---------------------------------------------------------------- self-tests

def selftest():
    """Problems found: PARITY#20 must excuse a decryption nothing could have used, and nothing more; a filter that is
    off may do nothing; and the probes of PARITY#27 and #30 excuse only what they name."""
    known, missing = "allow cand=1 dec=1", "- cand=0 dec=0"
    msg = "rx hex=15001100 snr=0 region=* air=100 stock=1"
    rx = "ok relay=1 hook=1 check=allow content="
    rule = "rule=0 en=%d act=drop type=%s route=0 hops=1:1:03"

    def feed(steps, ref, ours, cmd=msg, scorer=True, on=(1, 1), probe=None):
        """The signature or the excuse of the last command, after steps that must pass."""
        c = Comparator(scorer=scorer)
        c.p13.check_shown = lambda *_: None   # no boot to predict here
        c.p13.en = {"ref": bool(on[0]), "ours": bool(on[1])}
        if probe:
            c.directive("#! %s len=9" % probe)
        for i, (text, a, b) in enumerate(steps):
            c.feed(i, text, a, b)
        try:
            c.feed(9, cmd, ref, ours)
        except Mismatch as m:
            return m.signature
        return c.excusals.get(9)

    def outcome(rules, ref=rx + known, ours=rx + missing, spam=0, scorer=True, late=None, on=(1, 1)):
        dumps = [" ".join(["ok enabled=%d rules=%d chans=0" % (x, len(rules))] + rules) for x in on]
        steps = [("dump", *dumps), ("more", "ok dp=0 spam=%d:80" % spam, "ok dp=0 spam=%d:80" % spam)]
        return feed(steps + ([(late[0], late[1], late[1])] if late else []), ref, ours, scorer=scorer, on=on)

    dump = "ok enabled=%d rl=1 lim=2 cache=3 abort=0 saved=0 eval=%d rules=0 chans=0"
    more = "ok dp=1 pairs=%d dead=0 refreq=0 refanon=0 probes=0 timedout=0 spam=1:80 scored=%d flagged=0 dropped=0 warm=%d"

    def off(resp, cmd=msg, late=None):
        """Both sides alike, so that only check_off() can object."""
        seen = [("cli off", "ok OK - filter off"), ("dump", dump % (0, 100)), ("more", more % (4, 5, 60))]
        return feed([(c, a, a) for c, a in seen + ([late] if late else [])], resp, resp, cmd, on=(0, 0))

    def probe(name, ref, ours, cmd, on):
        first = [("dump", dump % (on, 100), dump % (on, 100)), ("more", more % (4, 5, 60), more % (4, 5, 60))]
        return feed(first, ref, ours, cmd, on=(on, on), probe=name)

    excused, caught = "PARITY#20", "rx:cand,content,dec"
    held = "ok relay=0 hook=0 check=drop content=- cand=- dec=-"
    cases = [
        ("no rules", excused, outcome([])),
        ("a rule for adverts", excused, outcome([rule % (1, "0010")])),
        ("a disabled rule for every type", excused, outcome([rule % (0, "0000")])),
        ("no key fitted", excused, outcome([], ref=rx + "- cand=2 dec=0")),
        ("the scorer on in a build without it", excused, outcome([], spam=2, scorer=False)),
        ("a rule for every type", caught, outcome([rule % (1, "0000")])),
        ("a rule for channel messages", caught, outcome([rule % (1, "0020")])),
        ("a rule for channel data", caught, outcome([rule % (1, "0050")])),
        ("the second rule", caught, outcome([rule % (1, "0010"), rule % (1, "0000")])),
        ("shadow mode", caught, outcome([], spam=1)),
        ("off here alone", caught, outcome([], on=(1, 0))),
        ("off there alone", caught, outcome([], on=(0, 1))),
        ("off in both", caught, outcome([], on=(0, 0))),
        ("switched off since", caught, outcome([], late=("cli off", "ok OK - filter off"))),
        ("drop mode", caught, outcome([], spam=2)),
        ("the reference dropped it", "rx:cand,check,content,dec,hook,relay",
         outcome([], ref="ok relay=0 hook=- check=- content=drop cand=1 dec=1")),
        ("a rule forwarded it there", "rx:cand,check,content,dec",
         outcome([], ref="ok relay=1 hook=1 check=forward content=forward cand=1 dec=1")),
        ("ours did not relay it", "rx:cand,content,dec,relay",
         outcome([], ours="ok relay=0 hook=1 check=allow content=" + missing)),
        ("ours says 0 keys, yet decrypted", "rx:cand", outcome([], ours=rx + "allow cand=0 dec=1")),
        ("ours found keys, none fitted", "rx:content,dec", outcome([], ours=rx + "- cand=1 dec=0")),
        ("rules changed since the dump", caught, outcome([], late=("cli add hops=1", "ok OK - rule 0 added"))),
        ("the same by the old word", caught, outcome([], late=('jcli "add" hops=1', "ok OK - rule 0 added"))),
        ("scorer changed since the more", caught, outcome([], late=("cli spam drop", "ok OK - spam drop"))),
        ("booted since", caught, outcome([], late=("reboot", "ok"))),

        ("off: relayed", None, off(rx + missing)),
        ("off: refused by the stock checks", None, off("ok relay=0 hook=0 check=allow content=" + missing,
                                                       msg.replace("stock=1", "stock=0"))),
        ("off: a flood without a region", None, off("ok relay=0 hook=0 check=allow content=" + missing,
                                                    msg.replace("region=*", "region=none"))),
        ("off: not relayed", "off:rx", off("ok relay=0 hook=0 check=allow content=" + missing)),
        ("off: an advert held back", "off:rx", off(held, msg.replace("hex=15", "hex=11"))),
        ("off: a message scored", "off:rx", off(rx + known)),
        ("off: a key offered", "off:rx", off(rx + "- cand=1 dec=0")),
        ("off: a message dropped", "off:rx", off("ok relay=0 hook=- check=- content=drop cand=1 dec=1")),
        ("off: nothing counted", None, off(dump % (0, 100), "dump")),
        ("off: airtime counted", "off:dump", off(dump % (0, 200), "dump")),
        ("off: counters reset", None, off(dump % (0, 0), "dump", ("cli stats reset", "ok OK - filter stats reset"))),
        ("on again: airtime counted", None, off(dump % (1, 200), "dump", ("cli on", "ok OK - filter on"))),
        ("off: the warm-up goes on", None, off(more % (4, 5, 0), "more")),
        ("off: a pair learned", "off:more", off(more % (5, 5, 60), "more")),
        ("off: a message counted", "off:more", off(more % (4, 6, 60), "more")),
        ("on: held back", None, off(held, msg.replace("hex=15", "hex=11"), ("cli on", "ok OK - filter on"))),

        ("probe parity30, off", "PARITY#30", probe("parity30", held, rx + "- cand=- dec=-", msg, 0)),
        ("probe parity30, on", "rx:check,hook,relay", probe("parity30", held, rx + "- cand=- dec=-", msg, 1)),
        ("no probe, off", "rx:check,hook,relay", probe(None, held, rx + "- cand=- dec=-", msg, 0)),
        ("probe parity30, ours held it back", "off:rx", probe("parity30", rx + "- cand=- dec=-", held, msg, 0)),
        ("probe parity27", "PARITY#27", probe("parity27", more % (4, 5, 60), more % (4, 5, 21600), "more", 1)),
        ("probe parity27, still off", "parity27:more", probe("parity27", more % (4, 5, 60), more % (4, 5, 21600), "more", 0)),
        ("probe parity27, a count too", "parity27:more", probe("parity27", more % (4, 5, 60), more % (4, 0, 21600), "more", 1)),
        ("probe parity27, not afresh", "parity27:more", probe("parity27", more % (4, 5, 60), more % (4, 5, 100), "more", 1)),
        ("no probe, warm", "more:warm", probe(None, more % (4, 5, 60), more % (4, 5, 21600), "more", 1)),
    ]
    return ["comparator: %s: %s, expected %s" % (name, got, want) for name, want, got in cases if got != want]
