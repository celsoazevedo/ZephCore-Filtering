# SPDX-License-Identifier: MIT
"""Comparison of the oracle's and the native driver's responses (PROTOCOL.md section 8), with every
documented difference handled by a named rule. A difference no rule names is a Mismatch.

Rules (each names its source):

  section 8     err lines compare the token only; version compares cfgver; fs is implementation-specific.
  PARITY#6      The reference cannot save while its rule list holds an interval its loader refuses
                (both ends exclusive, lo > hi as unsigned 16-bit). While it does: its save attempts
                fail and are retried (save=1 with ours 0), ours saves; config files may differ and the
                reference's file must not change. After a reboot with differing files the two states
                differ and nothing is compared until a resync (wipe, or cfg put/rm then reboot with
                no save in between). Probe `parity6load`: a file holding such a rule loads whole here,
                and only the rules before it in the reference.
  PARITY#4      The reference's lazy save compares 32-bit millis(): a save pending across >= 2^32 ms
                is due here and not there. The generator keeps every pending save away from that
                (a flush precedes any long jump); probe `parity4` checks the exact difference: the
                first loop saves here only, the loop 3000 ms after the edit (mod 2^32) saves there only.
  PARITY#3      Probe `parity3`: a version 3..6 file loads as the empty state here.
  PARITY#9      Probe `parity9`: padding bytes of loaded rule records are written back by the reference,
                as zero here (the file equals the reference's with padding zeroed and CRCs redone).
  PARITY#10     Probe `parity10`: an snr endpoint that is not finite or |x*4| >= 2^31 is refused here
                with "Err - bad snr interval" (the reference's result is platform-dependent).
  PARITY#7      Probe `parity7` (builds holding fewer than 32 rules or channels): a file announcing more
                rules or channels than the build holds loads the records that fit here; the reference
                rejects it whole and boots empty.
  CORE#1        Probe `core1`: a direct TRACE shorter than its 9-byte header never reaches the forward
                hook on ZephCore (Mesh.cpp: "header must be present"); the reference reads the
                zero-filled slot beyond the payload and runs the hook when this node's key starts 00.
"""

import collections

import cfgcodec

EMPTY_DUMP = "ok enabled=1 rl=0 lim=0 cache=0 abort=0 saved=0 eval=0 rules=0 chans=0"
NO_HOOK = "ok relay=0 hook=- check=- content=- cand=- dec=-"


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


def rule_inverted(rule):
    """The reference's validRule() interval test (PacketFilter.cpp:660-667)."""
    for key in ("hops", "len", "snr"):
        lo, hi, fl = rule.get(key, "0:0:00").split(":")
        lo, hi, fl = int(lo) & 0xFFFF, int(hi) & 0xFFFF, int(fl, 16)
        if not (fl & 0x05) and not (fl & 0x0A) and lo > hi:
            return True
    return False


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


class Comparator:
    def __init__(self):
        self.excused = collections.Counter()   # rule tag -> differences excused
        self.skipped = 0                       # commands not compared while the states differ
        self.t = 0
        self.last_edit_t = 0                   # latest cli command or boot: a possible edit
        self.saved_since_edit = False          # a loop at >= last_edit_t + 3000 happened since
        self.ref_inverted = False
        self.files_differ = False
        self.ref_owes = False                  # the reference has a save pending that ours already did
        self.put_since = False                 # cfg put/rm since that save became owed
        self.ref_frozen_cfg = None             # the reference's file while files_differ
        self.diverged = False
        self.diverged_tag = "PARITY#6"         # the rule whose difference made the states differ
        self.div_files_equal = False
        self.probe = None
        self.probe_args = {}
        self.probe_step = collections.Counter()
        self.excusals = {}                     # index -> tag, for session recording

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
        self.ref_frozen_cfg = None

    # ---------------------------------------------------------------- one command

    def feed(self, i, cmd, ref, ours, aux=False):
        """One command and both responses; aux marks a dump the executor inserted."""
        verb = cmd.split(" ", 1)[0]
        if ref is None or ours is None:
            self.fail(i, cmd, ref, ours, "a driver produced no response (exited?)", "dead")
        self.track_time(verb, ours if ours.startswith("ok") else ref)
        ending = False
        if self.probe is not None:
            self.probe_step[verb] += 1
            if not aux:
                self.probe_left -= 1
                ending = self.probe_left <= 0

        if self.diverged:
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
                if not self.files_differ:
                    self.fail(i, cmd, ref, ours, "config files differ", "cfg")
                self.excuse(i, "PARITY#6" if not self.ref_owes else "PARITY#4")
            if self.files_differ:
                if self.ref_frozen_cfg is not None and ref != self.ref_frozen_cfg and not self.ref_owes:
                    self.fail(i, cmd, ref, ours, "the reference's file changed while it cannot save", "cfg:ref")
                self.ref_frozen_cfg = ref
            return
        if verb == "dump" and ref != ours:
            key, x, y = dump_diff(ref, ours)
            self.fail(i, cmd, ref, ours, "dump differs at %s: %r vs %r" % (key, x, y), "dump:" + key.split(".")[-1])
        if verb == "rx" and ref != ours:
            a, b = rx_fields(ref), rx_fields(ours)
            diff = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
            self.fail(i, cmd, ref, ours, "rx differs in " + ",".join(diff), "rx:" + ",".join(diff))
        if ref != ours:
            sub = ""
            if verb == "cli":
                sub = ":" + (cmd[4:].strip().split(" ") or [""])[0][:12]
            self.fail(i, cmd, ref, ours, "responses differ", verb + sub)

    def compare_save(self, i, cmd, verb, ref, ours):
        rt, ot = ref.split(" save=")[0], ours.split(" save=")[0]
        if rt != ot:
            self.fail(i, cmd, ref, ours, "clock differs", verb + ":t")
        rs, os_ = ref.endswith("save=1"), ours.endswith("save=1")
        straddle = (not self.saved_since_edit) and self.t - self.last_edit_t >= (1 << 32)
        if rs == os_:
            if os_:
                if self.ref_inverted:
                    self.files_differ = True
                else:
                    self.files_differ = False
                    self.ref_owes = False
                    self.put_since = False
                    self.ref_frozen_cfg = None
            return
        if os_ and not rs:
            if straddle:
                self.excuse(i, "PARITY#4")
                self.ref_owes = True
                self.files_differ = True
                self.put_since = False
                return
            self.fail(i, cmd, ref, ours, "ours saved, the reference did not", verb + ":save")
        # the reference saved, ours did not
        if self.ref_inverted:
            self.excuse(i, "PARITY#6")   # a retry of a save that fails
            return
        if self.ref_owes:
            self.excuse(i, "PARITY#4")
            self.ref_owes = False
            self.files_differ = self.put_since
            self.put_since = False
            self.ref_frozen_cfg = None
            return
        self.fail(i, cmd, ref, ours, "the reference saved, ours did not", verb + ":save")

    def after(self, i, cmd, verb, ref, ours):
        """State updates once a command's responses were accepted."""
        if verb == "cli":
            self.last_edit_t = self.t
            self.saved_since_edit = False
        if verb in ("loop", "flush") and self.t - self.last_edit_t >= 3000:
            self.saved_since_edit = True
        if verb == "dump" and ref.startswith("ok"):
            self.ref_inverted = any(rule_inverted(r) for r in parse_dump(ref)[1])
        if cmd.startswith("cfg put") or cmd == "cfg rm":
            if ref == "ok" and ours == "ok":
                self.files_differ = False
                self.ref_frozen_cfg = None
                if self.ref_owes or self.ref_inverted:
                    self.put_since = True
        if verb == "reboot" and ref == "ok":
            if self.files_differ:
                self.diverged = True
                self.diverged_tag = "PARITY#4" if self.ref_owes and not self.ref_inverted else "PARITY#6"
                self.div_files_equal = False
            else:
                self.resync()
            self.ref_inverted = False
        if verb == "wipe" and ref == "ok":
            self.resync()
            self.ref_inverted = False

    # ---------------------------------------------------------------- after a divergence (PARITY#6)

    def feed_diverged(self, i, cmd, verb, ref, ours):
        self.skipped += 1
        if ref != ours:
            self.excuse(i, self.diverged_tag)
        both_ok = ref == "ok" and ours == "ok"
        if (cmd.startswith("cfg put") or cmd == "cfg rm") and both_ok:
            self.div_files_equal = True
        if verb in ("loop", "flush") and (ref.endswith("save=1") or ours.endswith("save=1")):
            self.div_files_equal = False
        if verb == "wipe" and both_ok:
            self.resync()
            self.ref_inverted = False
        elif verb == "reboot" and both_ok and self.div_files_equal:
            self.resync()
            self.ref_inverted = False
        if verb == "dump" and ref.startswith("ok"):
            self.ref_inverted = any(rule_inverted(r) for r in parse_dump(ref)[1])
        if verb == "cli":
            self.last_edit_t = self.t
            self.saved_since_edit = False

    # ---------------------------------------------------------------- probes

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
                self.files_differ = self.ref_inverted
                self.ref_frozen_cfg = None
                return True
            return False
        if p == "parity3":
            if verb in ("cfg", "reboot", "wipe") or self.probe_step["reboot"] == 0:
                return False
            if verb == "dump" and ours != EMPTY_DUMP:
                self.fail(i, cmd, ref, ours, "PARITY#3 probe: a v3..6 file must load as the empty state here",
                          "parity3:dump")
            if ref != ours:
                self.excuse(i, "PARITY#3")
            return True
        if p == "parity9":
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
                if ref == ours:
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
        if p == "core1":
            if verb == "rx":
                if ref == ours:
                    return True
                w = parse_rx_wire(cmd)
                ok = (w is not None and w[0] in (2, 3) and w[1] == 9 and w[2] < 64 and w[3] < 9)
                if not ok or ours != NO_HOOK or rx_fields(ref).get("hook", "-") == "-":
                    self.fail(i, cmd, ref, ours, "CORE#1 probe: unexpected difference", "core1:rx")
                self.excuse(i, "CORE#1")
                return True
            if verb == "dump" and self.probe_step["rx"] == 1:
                if ref != ours:
                    self.excuse(i, "CORE#1")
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
                    self.diverged = True   # until the probe's wipe
                    self.diverged_tag = "PARITY#7"
                    self.div_files_equal = False
                return True
            return False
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
                self.diverged = True   # until the probe's wipe
                self.diverged_tag = "PARITY#6"
                self.div_files_equal = False
                return True
            return False
        return False
