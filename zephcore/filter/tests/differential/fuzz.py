#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Differential fuzzer: the reference filter (oracle) and ZephCore's (native driver) fed the same
protocol sessions, compared response by response (fuzzcmp.py names every excused difference).

    fuzz.py [--capacity SIZE] run [--seconds S | --sessions N] [--jobs J] [--seed BASE] [--out DIR]
    fuzz.py one SEED [--trace]                 one generated session; shrink it on a mismatch
    fuzz.py record [FILE ... | --all]          re-record the oracle's responses into session files
    fuzz.py replay [FILE ... | --all]          replay session files against the native driver
    fuzz.py keep SEED [--name N]               keep a generated session under sessions/found/
    fuzz.py selfcheck                          the comparator's self-tests, then the oracle's own selfcheck.py
                                               cases, against the native driver switched on first (PARITY #13);
                                               exit 0 when only the cases of SELFCHECK_EXPECTED fail, each as
                                               it says

Executables come from --oracle/--native, else they are built (oracle/build.py, build.py); the oracle
from FILTER_ORACLE_SRC, or else from the clone fetch.py keeps in build-filter-tests/oracle-src.
A mismatch is shrunk to a minimal session that still mismatches the same way and written to
--out (default build-filter-tests/fuzz/) as a session file.
"""

import argparse
import collections
import multiprocessing
import os
import pathlib
import re
import subprocess
import sys
import time

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[3]
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent / "oracle"))
sys.path.insert(0, str(HERE.parent))

import capacity as caplib  # noqa: E402
import fuzzcmp  # noqa: E402
import fuzzgen  # noqa: E402
import sessions  # noqa: E402
from oracle_client import unesc  # noqa: E402

SESSIONS_DIR = HERE / "sessions"
SAN_ENV = {"ASAN_OPTIONS": "detect_leaks=0:abort_on_error=1:strict_memcmp=1",
           "UBSAN_OPTIONS": "print_stacktrace=1:halt_on_error=1"}
AUX_CLI = ("add", "insert", "replace", "del", "clear", "move", "enable", "disable", "on", "off", "chan", "ratelimit",
           "stats")
AUX_MORE_CLI = ("deadpair", "spam", "on")
SPAM_MODES = {"1": "shadow", "2": "drop"}   # the scorer's mode as a more shows it -> the word that sets it
# selfcheck.py cases this port fails by design: name -> (the failure it must show, the PARITY.md row).
SELFCHECK_EXPECTED = {
    "backup_repair": ("Mismatch: canonical and backup: ", "PARITY #1: no backup file"),
}


# ---------------------------------------------------------------- executables

def _native_build():
    import importlib.util
    spec = importlib.util.spec_from_file_location("native_build", HERE / "build.py")
    nb = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(nb)
    return nb


def parse_capacity(text):
    return caplib.parse(text)


def executables(args, capacity=None, need_oracle=True):
    """(oracle, native) for a capacity (default: --capacity). --oracle/--native are taken as given, and
    every run checks the capacity each driver reports on stderr."""
    caps = capacity or args.capacity
    oracle, native = args.oracle, args.native
    if oracle is None and need_oracle:
        sys.path.insert(0, str(HERE.parent / "oracle"))
        import build as obuild
        oracle = str(obuild.build(sanitize=args.sanitize, quiet=True, capacity=caps))
    if native is None:
        native = str(_native_build().build(sanitize=args.sanitize, quiet=True, capacity=caps))
    return oracle, native


def reported_capacity(stderr):
    """The capacity.NAMES numbers of a driver's `capacity ...` line; the oracle's has no spam, as it always has
    the scorer."""
    for line in stderr.splitlines():
        if line.startswith("capacity "):
            f = dict(t.split("=", 1) for t in line.split()[1:])
            return tuple(int(f[n]) for n in caplib.NAMES if n in f)
    return None


# ---------------------------------------------------------------- execution

def cli_verb(text):
    """The first token as both consoles read it (nextToken): leading spaces skipped, double quotes removed,
    a quoted space kept."""
    tok, quoted = [], False
    for c in text.lstrip(" "):
        if c == '"':
            quoted = not quoted
        elif c == " " and not quoted:
            break
        else:
            tok.append(c)
    return "".join(tok)


def cli_command(cmd):
    """The text of a cli or jcli line, or None."""
    verb, _, rest = cmd.partition(" ")
    if verb not in ("cli", "jcli"):
        return None
    try:
        return unesc(rest).decode("latin-1")
    except ValueError:
        return None


def expand(items, aux=True):
    """[(kind, text)]: kind "dir" (comparator only), "cmd" or "aux" (an inserted dump or more). A dump follows
    every command that can change the rule list or the stored state, so the comparator always knows the rules
    (PARITY#6) and divergence shows where it starts; a more follows it once a command has named src= or rssi=,
    and follows every boot, on, deadpair and spam command."""
    out = []
    conditions = False
    for it in items:
        if it.startswith("#!"):
            out.append(("dir", it))
            continue
        out.append(("cmd", it))
        text = cli_command(it)
        verb = cli_verb(text) if text is not None else None
        if text is not None and re.search("(src|rssi)=", text.replace('"', "")):
            conditions = True
        boot = it.split(" ", 1)[0] in ("reboot", "wipe")
        if aux and (boot or verb in AUX_CLI):
            out.append(("aux", "dump"))
        if aux and (boot or verb in AUX_MORE_CLI or (verb in AUX_CLI and conditions)):
            out.append(("aux", "more"))
    return out


def run_driver(exe, lines, env=None, timeout=300):
    data = ("\n".join(lines) + "\n").encode("ascii") if lines else b""
    e = dict(os.environ)
    if env:
        e.update(env)
    try:
        p = subprocess.run([exe], input=data, capture_output=True, timeout=timeout, env=e)
    except subprocess.TimeoutExpired:
        return [], "timeout after %d s" % timeout, -1
    out = p.stdout.decode("ascii", "replace").split("\n")
    if out and out[-1] == "":
        out.pop()
    return out, p.stderr.decode("utf-8", "replace"), p.returncode


def sanitizer_report(stderr):
    return "runtime error" in stderr or "Sanitizer" in stderr or "AddressSanitizer" in stderr


class Outcome:
    def __init__(self):
        self.mismatch = None
        self.crash = None
        self.cmp = None
        self.records = []      # (kind, text, ref, ours)
        self.tally = {}


def states(lines, native, env):
    """What a dump and a more would answer before each command of a session, from a run of ours of its own."""
    out = run_driver(native, [x for it in lines for x in ("dump", "more", it)], env)[0]
    return list(zip(out[0::3], out[1::3]))


def switches(line):
    """(filter on?, scorer mode) as far as a dump or a more shows them, else None for either."""
    glob = fuzzcmp.parse_dump(line)[0] if line.startswith(("ok enabled=", "ok dp=")) else {}
    return glob.get("enabled"), glob["spam"].partition(":")[0] if "spam" in glob else None


def restarts(lines, ours, known=()):
    """PARITY#27: {index of an `on` that switched ours on while the scorer was: the scorer's mode, as a word}.
    ours: our responses; known: states(), for lines without the inserted dumps."""
    out = {}
    on, mode = "0", "0"   # a first boot
    for j, (line, resp) in enumerate(zip(lines, ours)):
        for shown in known[j] if j < len(known) else ():
            on, mode = (new or old for new, old in zip(switches(shown), (on, mode)))
        if resp == "ok OK - filter on" and on == "0" and mode in SPAM_MODES:
            out[j] = SPAM_MODES[mode]
        on, mode = (new or old for new, old in zip(switches(resp), (on, mode)))
        on = {"ok OK - filter on": "1", "ok OK - filter off": "0"}.get(resp, on)
    return out


def run_oracle(exe, lines, restart, env=None):
    """run_driver() on the reference. After each command of restart it also gets `spam off` and `spam <mode>`,
    which do there what our `on` does by itself (PARITY#27); their responses are left out."""
    sent = [[line] + (["cli spam off", "cli spam " + restart[j]] if j in restart else [])
            for j, line in enumerate(lines)]
    out, err, rc = run_driver(exe, [x for group in sent for x in group], env)
    kept, k = [], 0
    for group in sent:
        kept += out[k:k + 1]
        extra = out[k + 1:k + len(group)]
        if any(not x.startswith("ok OK - ") for x in extra):
            return kept, err + "\nthe reference refused %s: %s" % (group[1:], extra), 1
        k += len(group)
    return kept, err, rc


def execute(items, oracle, native, env=None, aux=True, capacity=None):
    """Both drivers on one session. capacity, when given, is what both must report. Without the inserted dumps
    (aux) the comparator learns the rules from states()."""
    ex = expand(items, aux)
    lines = [t for k, t in ex if k != "dir"]
    ours, our_err, our_rc = run_driver(native, lines, env)
    known = [] if aux else states(lines, native, env)
    restart = restarts(lines, ours, known)
    ref, ref_err, ref_rc = run_oracle(oracle, lines, restart, env)
    o = Outcome()
    for name, err, rc in (("oracle", ref_err, ref_rc), ("native", our_err, our_rc)):
        if rc != 0 or sanitizer_report(err):
            o.crash = "%s exited %d%s:\n%s" % (name, rc, " with a sanitizer report" if sanitizer_report(err) else "",
                                               "\n".join(err.splitlines()[-30:]))
    rc_ref, rc_our = reported_capacity(ref_err), reported_capacity(our_err)
    if o.crash is None and (rc_ref is None or rc_our is None or rc_ref != rc_our[:4] or
                            (capacity and rc_our != tuple(capacity))):
        o.crash = "capacity: oracle %s, native %s, wanted %s" % (rc_ref, rc_our, capacity)
    for line in our_err.splitlines():
        if line.startswith("native-tally "):
            o.tally = {k: int(v) for k, v in (t.split("=") for t in line.split()[1:])}
    c = fuzzcmp.Comparator(scorer=rc_our is None or bool(rc_our[4]))
    o.cmp = c
    j = 0
    for k, t in ex:   # every response is recorded; the comparator stops at the first mismatch
        if k == "dir":
            if o.mismatch is None:
                c.directive(t)
            o.records.append((k, t, None, None))
            continue
        r = ref[j] if j < len(ref) else None
        u = ours[j] if j < len(ours) else None
        o.records.append((k, t, r, u))
        if o.mismatch is None:
            try:
                if j < len(known):
                    c.learn_state(*known[j])
                c.feed(j, t, r, u, aux=k == "aux", restarted=j in restart)
            except fuzzcmp.Mismatch as m:
                o.mismatch = m
        j += 1
    if o.crash and o.mismatch is None:
        o.mismatch = fuzzcmp.Mismatch(j, "", None, None, o.crash, "crash")
    return o


# ---------------------------------------------------------------- shrinking

def signature(o):
    return None if o.mismatch is None else o.mismatch.signature


def shrink(blocks, oracle, native, env, want, budget=300, capacity=None):
    """Delta debugging over blocks: the smallest list found within budget seconds that still mismatches
    with signature want. The first block (the first boot's `cli on`/`cli off`, PARITY #13) is kept."""
    head, blocks = blocks[:1], blocks[1:]

    def fails(bl):
        return signature(execute(fuzzgen.flatten(head + bl), oracle, native, env, capacity=capacity)) == want

    t0 = time.time()
    n = 2
    while len(blocks) >= 2 and time.time() - t0 < budget:
        size = max(1, len(blocks) // n)
        reduced = False
        for start in range(0, len(blocks), size):
            cand = blocks[:start] + blocks[start + size:]
            if cand and fails(cand):
                blocks = cand
                n = max(n - 1, 2)
                reduced = True
                break
        if not reduced:
            if size == 1:
                break
            n = min(len(blocks), n * 2)
    return head + blocks


def truncate_at(blocks, o):
    """Blocks up to and including the one holding the mismatching command."""
    for n in range(1, len(blocks)):
        if sum(1 for k, _ in expand(fuzzgen.flatten(blocks[:n])) if k != "dir") > o.mismatch.index:
            return blocks[:n]
    return blocks


def session_entries(o, header, capacity):
    """A session file from an execution: commands with the oracle's responses, and a `!` line where the
    comparator excused a difference. The inserted dumps become commands, so a probe's len= counts those
    up to its last command."""
    entries = [sessions.Entry("comment", "# " + h) for h in header]
    entries.append(sessions.Entry("directive", sessions.capacity_directive(capacity)))
    j = 0
    span = None   # [directive entry, its commands still to come, records so far]
    for k, t, r, u in o.records:
        if k == "dir":
            entries.append(sessions.Entry("directive", t))
            n = re.search(r"\blen=(\d+)", t)
            span = [entries[-1], int(n.group(1)), 0] if n else None
            continue
        if span is not None:
            span[2] += 1
            if k != "aux":
                span[1] -= 1
                if span[1] == 0:
                    span[0].text = re.sub(r"\blen=\d+", "len=%d" % span[2], span[0].text)
                    span = None
        e = sessions.Entry("cmd", t, r if r is not None else "(no response)")
        if j in o.cmp.excusals and r != u:
            e.expect = (o.cmp.excusals[j], u)
        elif o.mismatch is not None and j == o.mismatch.index:
            entries.append(sessions.Entry("comment", "# MISMATCH: %s" % o.mismatch.why))
            entries.append(sessions.Entry("comment", "# ours: %s" % (u if u is not None else "(no response)")))
        entries.append(e)
        j += 1
    return entries


# ---------------------------------------------------------------- one session (worker)

def run_seed(job):
    seed, oracle, native, env, out_dir, length, do_shrink, capacity = job
    blocks = fuzzgen.generate(seed, length, capacity)
    o = execute(fuzzgen.flatten(blocks), oracle, native, env, capacity=capacity)
    res = {"seed": seed, "stats": collect(o), "excused": dict(o.cmp.excused), "skipped": dict(o.cmp.skipped_by)}
    if o.mismatch is not None:
        sig = o.mismatch.signature
        res["signature"] = sig
        res["why"] = o.mismatch.why
        small = truncate_at(blocks, o) if sig != "crash" else blocks
        if do_shrink:
            small = shrink(small, oracle, native, env, sig, capacity=capacity)
        so = execute(fuzzgen.flatten(small), oracle, native, env, capacity=capacity)
        path = pathlib.Path(out_dir) / ("mismatch-%s-%d.session" % (safe(sig), seed))
        path.parent.mkdir(parents=True, exist_ok=True)
        sessions.save(path, session_entries(so, ["fuzz.py seed %d, shrunk to %d blocks" % (seed, len(small)),
                                                 "signature %s: %s" % (sig, so.mismatch.why if so.mismatch else "?")],
                                            capacity))
        res["file"] = str(path)
        res["commands"] = len(fuzzgen.flatten(small))
    return res


def safe(s):
    return "".join(c if c.isalnum() or c in "-_" else "_" for c in s)[:60]


def collect(o):
    s = collections.Counter()
    for k, t, r, u in o.records:
        if k == "dir" or u is None:
            continue
        verb = t.split(" ", 1)[0]
        s["commands"] += 1
        s["cmd:" + verb] += 1
        if k == "aux":
            s["aux dumps"] += 1
        if verb == "rx":
            if u == "ok badpkt":
                s["rx badpkt"] += 1
                continue
            f = fuzzcmp.rx_fields(u)
            if "relay" not in f:
                s["rx err"] += 1
                continue
            s["packets"] += 1
            s["relay=" + f["relay"]] += 1
            s["hook=" + f["hook"]] += 1
            s["check=" + f["check"]] += 1
            s["content=" + f["content"]] += 1
            if f["dec"] == "1":
                s["decrypt: ok"] += 1
            elif f["dec"] == "0":
                s["decrypt: candidates, no key matched" if f["cand"] != "0" else "decrypt: no candidate"] += 1
                s["decrypt: %s candidates" % f["cand"]] += 1
            else:
                s["decrypt: not attempted"] += 1
            if f["cand"] not in ("-", "0", "1"):
                s["decrypt: >1 candidates"] += 1
        if verb in ("loop", "flush") and u.endswith("save=1"):
            s["saves"] += 1
    for key, v in o.tally.items():
        s["native:" + key] += v
    return s


# ---------------------------------------------------------------- run

def cmd_run(args):
    if not args.seconds and not args.sessions:
        args.seconds = 60
    oracle, native = executables(args)
    caps = parse_capacity(args.capacity)
    env = SAN_ENV if args.sanitize else None
    out_dir = args.out or str(REPO / "build-filter-tests" / "fuzz")
    total = collections.Counter()
    excused = collections.Counter()
    skipped = collections.Counter()
    found = collections.OrderedDict()
    t0 = time.time()
    sessions_run = 0

    def jobs():
        i = 0
        while True:
            if args.sessions and i >= args.sessions:
                return
            if args.seconds and time.time() - t0 > args.seconds:
                return
            yield (args.seed + i, oracle, native, env, out_dir, args.length, not args.no_shrink, caps)
            i += 1

    with multiprocessing.Pool(args.jobs) as pool:
        for res in pool.imap_unordered(run_seed, jobs()):
            sessions_run += 1
            total.update(res["stats"])
            excused.update(res["excused"])
            skipped.update(res["skipped"])
            if "signature" in res:
                sig = res["signature"]
                if sig not in found:
                    found[sig] = res
                    print("MISMATCH %s (seed %d, %d commands): %s\n  -> %s" % (sig, res["seed"], res.get("commands", 0),
                                                                             res["why"].splitlines()[0],
                                                                             res.get("file")), flush=True)
                found[sig]["count"] = found[sig].get("count", 0) + 1
            if args.progress and sessions_run % args.progress == 0:
                print("... %d sessions, %d commands, %d mismatches, %.0f s" %
                      (sessions_run, total["commands"], len(found), time.time() - t0), flush=True)
    summary(total, excused, skipped, found, sessions_run, time.time() - t0, args)
    return 1 if found else 0


def summary(total, excused, skipped, found, n, secs, args):
    print("\n==== differential fuzz summary%s, capacity %s ====" % (" (sanitized)" if args.sanitize else "",
                                                                  ",".join(map(str, parse_capacity(args.capacity)))))
    print("sessions %d, commands %d (%d inserted dumps), %.0f s, %d commands/s" %
          (n, total["commands"], total["aux dumps"], secs, total["commands"] / max(secs, 1e-9)))
    print("commands by verb: " + ", ".join("%s %d" % (k[4:], v) for k, v in sorted(total.items())
                                           if k.startswith("cmd:")))
    print("packets %d (rx %d, badpkt %d)" % (total["packets"], total["cmd:rx"], total["rx badpkt"]))
    for group in ("check=", "content=", "relay=", "hook=", "decrypt: "):
        print("  " + ", ".join("%s %d" % (k, v) for k, v in sorted(total.items()) if k.startswith(group)))
    print("native: " + ", ".join("%s %d" % (k[7:], v) for k, v in sorted(total.items()) if k.startswith("native:")))
    print("saves seen %d" % total["saves"])
    print("excused differences: " + (", ".join("%s %d" % kv for kv in sorted(excused.items())) or "none") +
          "; commands not compared while the states differ (after a documented difference): %d (%s)" %
          (sum(skipped.values()), ", ".join("%s %d" % kv for kv in sorted(skipped.items())) or "none"))
    print("mismatch classes: %d" % len(found))
    for sig, res in found.items():
        print("  %s x%d  first seed %d  %s" % (sig, res.get("count", 1), res["seed"], res.get("file", "")))


def cmd_one(args):
    oracle, native = executables(args)
    caps = parse_capacity(args.capacity)
    env = SAN_ENV if args.sanitize else None
    blocks = fuzzgen.generate(args.seed, args.length, caps)
    o = execute(fuzzgen.flatten(blocks), oracle, native, env, capacity=caps)
    if args.trace:
        for k, t, r, u in o.records:
            print(("   " if k == "aux" else "") + ("> " if k != "dir" else "") + t[:200])
            if k != "dir":
                print("  < " + (r or "")[:200])
                if r != u:
                    print("  ! " + (u or "")[:200])
    print("excused: %s, skipped %d" % (dict(o.cmp.excused), o.cmp.skipped))
    if o.mismatch is None:
        print("no mismatch (%d commands)" % len(o.records))
        return 0
    print("MISMATCH %s at command %d: %s\n  cmd  %s\n  ref  %s\n  ours %s" %
          (o.mismatch.signature, o.mismatch.index, o.mismatch.why, o.mismatch.cmd[:300], o.mismatch.ref,
           o.mismatch.ours))
    small = truncate_at(blocks, o)
    if not args.no_shrink and o.mismatch.signature != "crash":
        small = shrink(small, oracle, native, env, o.mismatch.signature, capacity=caps)
    so = execute(fuzzgen.flatten(small), oracle, native, env, capacity=caps)
    out = pathlib.Path(args.out or REPO / "build-filter-tests" / "fuzz") / ("seed-%d.session" % args.seed)
    out.parent.mkdir(parents=True, exist_ok=True)
    sessions.save(out, session_entries(so, ["fuzz.py one %d" % args.seed], caps))
    print("shrunk to %d commands: %s" % (len(fuzzgen.flatten(small)), out))
    return 1


# ---------------------------------------------------------------- recorded sessions

def session_files(args):
    if args.all or not args.files:
        return sorted(SESSIONS_DIR.rglob("*.session"))
    return [pathlib.Path(f) for f in args.files]


def driver_capacity(exe, env=None):
    """The capacity a driver executable reports, from an empty session."""
    _, err, _ = run_driver(exe, [], env)
    return reported_capacity(err)


def capacity_executables(args, caps, cache, need_oracle=True):
    """(oracle, native) for a session file's capacity, or None when --oracle/--native were given for
    another one."""
    if caps not in cache:
        oracle, native = executables(args, caps, need_oracle)
        given = [e for e, flag in ((oracle, args.oracle), (native, args.native)) if flag]
        if any(caps[:len(driver_capacity(e))] != driver_capacity(e) for e in given):
            cache[caps] = None
        else:
            cache[caps] = (oracle, native)
    return cache[caps]


def excused_lines(entries):
    """The `!` lines of a session file, counted by the name of the difference."""
    return collections.Counter(e.expect[0] for e in entries if e.kind == "cmd" and e.expect is not None)


def tag_order(tag):
    name, _, number = tag.partition("#")
    return name, int(number) if number.isdigit() else 0


def cmd_record(args):
    """Re-record each file's `<` lines from the oracle built at the file's capacity. The native driver runs
    too, and each `!` line becomes what the comparator excuses there; any other difference is reported.
    Every changed `!` line is printed, and the number of excused differences by name, before and after."""
    bad = 0
    before, after = collections.Counter(), collections.Counter()
    changed = 0
    cache = {}
    for path in session_files(args):
        entries = sessions.load(path)
        caps = sessions.declared_capacity(entries, str(path))
        exes = capacity_executables(args, caps, cache)
        name = path.relative_to(REPO) if path.is_relative_to(REPO) else path
        if exes is None:
            print("%s: recorded at capacity %s, the given drivers hold another: skipped" % (name, caps))
            continue
        oracle, native = exes
        o = execute(sessions.items(entries), oracle, native, aux=False, capacity=caps)
        cmds = [e for e in entries if e.kind == "cmd"]
        resp = [(r, u) for k, t, r, u in o.records if k != "dir"]
        before.update(excused_lines(entries))
        notes = []
        refs = 0
        for j, (e, (r, u)) in enumerate(zip(cmds, resp)):
            refs += e.ref is not None and e.ref != r
            e.ref = r if r is not None else "(no response)"
            was, e.expect = e.expect, None
            if not sessions.matches(e.text, r or "", u or ""):
                if j in o.cmp.excusals:
                    e.expect = (o.cmp.excusals[j], u)
                else:
                    e.expect = was
                    notes.append("command %d: UNEXPLAINED difference: oracle %r, ours %r" % (j, r, u))
                    bad += 1
            if e.expect != was:
                changed += 1
                notes.append("CHANGED ! line of command %d `%s`\n    was %s\n    is  %s" % (
                    j, e.text[:120], *("! %s %s" % x if x else "none" for x in (was, e.expect))))
        if o.mismatch is not None:
            notes.append(o.mismatch.why if o.mismatch.signature == "crash" else
                         "UNEXPLAINED: the comparator stopped at `%s`: %s" % (o.mismatch.cmd[:120], o.mismatch.why))
            bad += 1
        after.update(excused_lines(entries))
        sessions.save(path, entries)
        print("%s: %d commands recorded at capacity %s, %d < lines changed" % (
            name, len(cmds), ",".join(map(str, caps)), refs))
        for n in notes:
            print("  " + n)
    print("excused differences: " + (", ".join(
        "%s %d" % (tag, after[tag]) + (" (was %d)" % before[tag] if before[tag] != after[tag] else "")
        for tag in sorted(before | after, key=tag_order)) or "none"))
    print("%d ! lines changed%s; %d unexplained differences" % (
        changed, ": read each one above" if changed else "", bad))
    return 1 if bad else 0


def replay_file(path, native, oracle=None, env=None):
    entries = sessions.load(path)
    cmds = [e for e in entries if e.kind == "cmd"]
    ours, err, rc = run_driver(native, [e.text for e in cmds], env)
    problems = []
    if rc != 0 or sanitizer_report(err):
        problems.append("native exited %d: %s" % (rc, err[-500:]))
    caps = sessions.declared_capacity(entries, str(path))
    if reported_capacity(err) != caps:
        problems.append("recorded at capacity %s, the native driver holds %s" % (caps, reported_capacity(err)))
        return problems
    for j, e in enumerate(cmds):
        u = ours[j] if j < len(ours) else None
        if e.expect is not None:
            ok = u == e.expect[1]
            want = "! " + e.expect[1]
        else:
            ok = u is not None and e.ref is not None and sessions.matches(e.text, e.ref, u)
            want = "< %s" % e.ref
        if not ok:
            problems.append("command %d `%s`: want %s, ours %s" % (j, e.text[:120], want[:300], u))
            break
    if oracle:
        lines = [e.text for e in cmds]
        refs, _, _ = run_oracle(oracle, lines, restarts(lines, ours, states(lines, native, env)), env)
        for j, e in enumerate(cmds):
            if (refs[j] if j < len(refs) else None) != e.ref and e.text.split(" ")[0] != "fs":
                problems.append("command %d: the oracle now answers %r (recorded %r)" % (j, refs[j] if j < len(refs)
                                                                                        else None, e.ref))
                break
    return problems


def cmd_replay(args):
    """Replay each file against the native driver built at the file's capacity."""
    env = SAN_ENV if args.sanitize else None
    bad = 0
    excused = collections.Counter()
    cache = {}
    for path in session_files(args):
        entries = sessions.load(path)
        excused.update(excused_lines(entries))
        caps = sessions.declared_capacity(entries, str(path))
        exes = capacity_executables(args, caps, cache, need_oracle=args.with_oracle)
        if exes is None:
            print("skip %s (recorded at capacity %s, the given drivers hold another)" % (path, caps))
            continue
        problems = replay_file(path, exes[1], exes[0] if args.with_oracle else None, env)
        print("%-4s %s" % ("FAIL" if problems else "ok", path))
        for p in problems:
            print("     " + p)
        bad += bool(problems)
    print("excused differences: " + (", ".join("%s %d" % kv for kv in sorted(
        excused.items(), key=lambda kv: tag_order(kv[0]))) or "none"))
    return 1 if bad else 0


def cmd_keep(args):
    """Keep one generated session as a recorded session file: sessions/found/ at the default capacity,
    sessions/cap-small/ at the small one, else sessions/cap-<the numbers>/."""
    oracle, native = executables(args)
    caps = parse_capacity(args.capacity)
    blocks = fuzzgen.generate(args.seed, args.length, caps)
    o = execute(fuzzgen.flatten(blocks), oracle, native, capacity=caps)
    if o.mismatch is not None:
        print("seed %d mismatches (%s): not kept; use `one` to shrink it" % (args.seed, o.mismatch.signature))
        return 1
    sub = "found" if caps == fuzzgen.DEFAULT_CAPACITY else "cap-" + (
        "small" if caps == caplib.PRESETS["small"] else "x".join(map(str, caps)))
    out = SESSIONS_DIR / sub / ("%s.session" % (args.name or "seed-%d" % args.seed))
    out.parent.mkdir(parents=True, exist_ok=True)
    flags = (" --length %d" % args.length if args.length else "") + \
        (" --capacity %s" % args.capacity if caps != fuzzgen.DEFAULT_CAPACITY else "")
    header = ["Kept by `fuzz.py keep %d%s` (the file is the record: a later generator may not reproduce it" %
              (args.seed, flags), "from the seed). The dumps the fuzzer inserts are written out as commands."]
    header += [w for w in (args.why or "").replace("\\n", "\n").split("\n") if w]
    sessions.save(out, session_entries(o, header, caps))
    print("%s: %d commands, excused %s" % (out, len([r for r in o.records if r[0] != "dir"]), dict(o.cmp.excused)))
    return 0


def restart_selftest(oracle):
    """Problems found: PARITY#27's restart must be demanded after an `on` that switches the filter on, and
    refused after any other. The reference plays both sides, ours with the restarts of each version."""
    rx = "rx hex=%s snr=0 region=* air=0 stock=1" % fuzzgen.packet(
        fuzzgen.R_FLOOD, fuzzgen.T_GRP_TXT, fuzzgen.group_payload(fuzzgen.PUBLIC_PSK, fuzzgen.group_text("Ana", "hi")),
        path=b"\x10").hex()
    items = ["cli on", "cli spam drop", "adv 3600000", rx, "cli on", "more", "adv 3600000", "cli off", "adv 3600000",
             "cli on", "more", rx, "more"]
    lines = [t for _, t in expand(items)]
    ons = [j for j, t in enumerate(lines) if t == "cli on"]
    problems = []
    for name, restart, want in (("as it should be", ons[2:], None), ("no restart", [], "more:warm"),
                                ("a restart at every `on`", ons[1:], "more:warm")):
        ours = run_oracle(oracle, lines, {j: "drop" for j in restart})[0]
        needed = restarts(lines, ours)
        ref = run_oracle(oracle, lines, needed)[0]
        c, got = fuzzcmp.Comparator(), None
        try:
            for j, t in enumerate(lines):
                c.feed(j, t, ref[j], ours[j], restarted=j in needed)
        except fuzzcmp.Mismatch as m:
            got = m.signature
        if got != want or c.excused:
            problems.append("scorer restart: %s: %s, expected %s; excused %s" % (name, got, want, dict(c.excused)))
    return problems


def cmd_selfcheck(args):
    """The self-tests of the comparator and of PARITY#27's restart, then the oracle's self-check on the native
    driver: exit 0 when the only failures are SELFCHECK_EXPECTED."""
    oracle, native = executables(args)
    wrong = fuzzcmp.selftest() + restart_selftest(oracle)
    for problem in wrong:
        print("UNEXPECTED: " + problem)
    import selfcheck
    os.environ.setdefault("ASAN_OPTIONS", "detect_leaks=0")
    os.environ.setdefault("UBSAN_OPTIONS", "print_stacktrace=1")
    failed = selfcheck.run(native, prelude=("cli on",), ours=True)   # the reference's fixture is on (PARITY #13)
    bad = len(wrong)
    for name, (prefix, why) in SELFCHECK_EXPECTED.items():
        if name not in failed:
            print("UNEXPECTED: %s passed, but %s says it differs" % (name, why))
            bad += 1
        elif failed[name].startswith(prefix):
            print("expected: %s differs (%s)" % (name, why))
    for name, problem in failed.items():
        if name not in SELFCHECK_EXPECTED or not problem.startswith(SELFCHECK_EXPECTED[name][0]):
            print("UNEXPECTED: %s failed" % name)
            bad += 1
    return 1 if bad else 0


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--oracle", help="oracle executable (default: build it)")
    ap.add_argument("--native", help="native driver executable (default: build it)")
    ap.add_argument("--sanitize", action="store_true", help="ASan+UBSan builds of both drivers")
    ap.add_argument("--capacity", default="default",
                    help="filter capacities of both drivers: %s (run, one, keep; record and replay use each "
                         "file's own)" % caplib.HELP)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="fuzz for a time or session budget (default 60 s)")
    r.add_argument("--seconds", type=float, default=0, help="stop starting sessions after this long")
    r.add_argument("--sessions", type=int, default=0, help="stop after this many sessions")
    r.add_argument("--jobs", type=int, default=os.cpu_count())
    r.add_argument("--seed", type=int, default=1)
    r.add_argument("--length", type=int, default=None, help="commands per session (default: varied)")
    r.add_argument("--out", help="directory for shrunk mismatch sessions")
    r.add_argument("--no-shrink", action="store_true")
    r.add_argument("--progress", type=int, default=0, help="print progress every N sessions")
    o = sub.add_parser("one", help="one session")
    o.add_argument("seed", type=int)
    o.add_argument("--length", type=int, default=None)
    o.add_argument("--trace", action="store_true")
    o.add_argument("--out")
    o.add_argument("--no-shrink", action="store_true")
    for name in ("record", "replay"):
        p = sub.add_parser(name)
        p.add_argument("files", nargs="*")
        p.add_argument("--all", action="store_true", help="every file under differential/sessions/")
        if name == "replay":
            p.add_argument("--with-oracle", action="store_true", help="also check the oracle still answers `<`")
    k = sub.add_parser("keep", help="record one generated session under sessions/found/")
    k.add_argument("seed", type=int)
    k.add_argument("--length", type=int, default=None)
    k.add_argument("--name")
    k.add_argument("--why", help="comment lines for the file header (\\n separates lines)")
    sub.add_parser("selfcheck")
    args = ap.parse_args()
    if args.sanitize:
        os.environ.update(SAN_ENV)
    return {"run": cmd_run, "one": cmd_one, "record": cmd_record, "replay": cmd_replay, "keep": cmd_keep,
            "selfcheck": cmd_selfcheck}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
