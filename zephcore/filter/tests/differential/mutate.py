#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Self-test of the differential fuzzer: build the native driver from a copy of zephcore/filter with one
deliberate defect, fuzz it against the oracle, and report how fast the defect is found.

    mutate.py [--capacity SIZE] [--only NAME ...] [--sessions N] [--jobs J] [--keep]

Each copy lives in a temporary directory (deleted afterwards unless --keep); the repository is never
modified. Needs the oracle (built as ../oracle/README.md says) and CMake/Ninja on PATH.
"""

import argparse
import multiprocessing
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
FILTER = HERE.parents[1]
REPO = FILTER.parents[1]
sys.path.insert(0, str(HERE))

import fuzz  # noqa: E402

# (name, file relative to zephcore/filter, text, replacement, what it breaks)
MUTATIONS = [
    ("verdict-swap", "tests/differential/native_driver.h",
     'case FILTER_ACT_ALLOW:\n\t\treturn "allow";\n\tcase FILTER_ACT_DROP:\n\t\treturn "drop";',
     'case FILTER_ACT_ALLOW:\n\t\treturn "drop";\n\tcase FILTER_ACT_DROP:\n\t\treturn "allow";',
     "driver: the allow and drop verdicts swapped in the rx response"),
    ("stash-not-cleared", "tests/support/filter_mesh.h",
     "\t\t_packet_filter.noteReply(packet, k_uptime_get());\n\t\t_packet_filter.clearContentVerdict();\n",
     "\t\t_packet_filter.noteReply(packet, k_uptime_get());\n",
     "wiring: the content verdict is not cleared before a receive (a stale verdict can reach the next packet)"),
    ("content-drop-ignored", "tests/support/filter_mesh.h",
     "\t\t\tpacket->markDoNotRetransmit();",
     "\t\t\t;",
     "wiring: a content drop does not stop the packet; it reaches the forward hook"),
    ("content-region-null", "tests/support/filter_mesh.h",
     "\t\t\t\t\t\t\t       packetFilterRegion(recv_pkt_region), air_ms)) ==\n\t\t    FILTER_ACT_DROP) {",
     "\t\t\t\t\t\t\t       NULL, air_ms)) ==\n\t\t    FILTER_ACT_DROP) {",
     "wiring: content rules see no arrival region"),
    ("window-rounded-down", "AdvertLimiter.cpp",
     "((uint32_t)_hours * 60 + FILTER_ADVERT_BUCKETS - 2)",
     "((uint32_t)_hours * 60)",
     "filter: the advert window's slices are rounded down, not up"),
    ("window-before-stock", "tests/support/filter_mesh.h",
     "\t\tif (packetFilterDrops(packet)) return false;\n\t\tif (!stock_checks_pass) return false;",
     "\t\tif (packetFilterDrops(packet)) return false;\n\t\t_packet_filter.onForwardAllowed(packet, k_uptime_get());\n"
     "\t\tif (!stock_checks_pass) return false;",
     "wiring: an advert refused by the stock checks starts its origin window"),
    ("throttle-boundary", "PacketFilter.cpp",
     "now_ms - s.throttle_last_ms < (uint64_t)r.throttle * 1000u",
     "now_ms - s.throttle_last_ms <= (uint64_t)r.throttle * 1000u",
     "filter: the throttle window includes its end (the next pass comes 1 ms late)"),
    ("save-deadline-first-edit", "tests/support/filter_mesh.h",
     "\t\tif (_packet_filter.takeEdited()) _packet_filter_save_at = k_uptime_get() + PACKET_FILTER_SAVE_DELAY_MS;\n\t\treturn true;",
     "\t\tif (_packet_filter.takeEdited() && _packet_filter_save_at == 0) _packet_filter_save_at = k_uptime_get() + PACKET_FILTER_SAVE_DELAY_MS;\n"
     "\t\treturn true;",
     "wiring: the save deadline is armed by the first edit of a burst, not the latest"),
    ("region-wildcard-null", "tests/support/filter_mesh.h",
     'return r->isWildcard() ? "unscoped" : r->name;',
     'return r->isWildcard() ? NULL : r->name;',
     "wiring: the wildcard arrival region reaches the filter as no region"),
    ("prob-roll", "PacketFilter.cpp",
     "return (x % 100) < prob;",
     "return (x % 100) <= prob;",
     "filter: prob= decides one more percent of packets"),
    ("bucket-not-cleared", "AdvertLimiter.cpp",
     "\t\t\tmemset(_bits[_head], 0, sizeof(_bits[_head]));\n",
     "",
     "filter: the advert history keeps the origins of a slice that fell out of the window"),
    ("default-on", "PacketFilter.cpp",
     "\t_enabled = false;\n\t_dirty = false;",
     "\t_enabled = true;\n\t_dirty = false;",
     "filter: a node with no usable config file starts with the filter on (PARITY #13 reverted)"),
    ("rssi-not-noted", "tests/support/filter_mesh.h",
     "\t\t_packet_filter.noteRxRssi(packet, _radio->getLastRSSI());\n",
     "",
     "wiring: rssi= never learns the packet's signal strength"),
    ("no-keys-for-data", "PacketFilter.cpp",
     "(r.type_mask & (FILTER_TYPE_GRP_TXT | FILTER_TYPE_GRP_DATA))",
     "(r.type_mask & FILTER_TYPE_GRP_TXT)",
     "filter: channel data is not decrypted for a rule that reads it (PARITY #20 goes too far)"),
    ("no-keys-for-scorer", "PacketFilter.cpp",
     "\tif (FILTER_SPAM && spamMode() != SpamScorer::MODE_OFF) return true;\n",
     "",
     "filter: messages are not decrypted for the scorer alone (PARITY #20 goes too far)"),
    ("hold-boundary", "DeadPairs.cpp",
     "age(now, s->t_fwd) < HOLD_MIN",
     "age(now, s->t_fwd) <= HOLD_MIN",
     "filter: a dead pair's probe comes a minute late"),
    ("message-does-not-revive", "DeadPairs.cpp",
     "type != PAYLOAD_TYPE_PATH && type != PAYLOAD_TYPE_TXT_MSG",
     "type != PAYLOAD_TYPE_PATH",
     "filter: a TXT_MSG from the target does not revive a dead pair"),
    ("extended-rule-enabled", "FilterCodec.cpp",
     "r.enabled && !filterRuleIsExtended(r) ? 1 : 0",
     "r.enabled ? 1 : 0",
     "filter: a rule with src= or rssi= is stored enabled in its version 7 record (PARITY #16)"),
    ("scorer-not-restarted", "FilterCli.cpp",
     "if (switched_on) filter",
     "if (switched_on && false) filter",
     "filter: `on` leaves the scorer warmed up (PARITY #27)"),
    ("scorer-always-restarted", "FilterCli.cpp",
     "switched_on = on && !filter.isEnabled();",
     "switched_on = on;",
     "filter: `on` restarts the scorer although the filter was on (PARITY #27)"),
]


def build_mutant(name, rel, old, new, workdir, capacity=fuzz.fuzzgen.DEFAULT_CAPACITY):
    copy = pathlib.Path(workdir) / name / "filter"
    shutil.copytree(FILTER, copy, ignore=shutil.ignore_patterns("__pycache__", "build*"))
    path = copy / rel
    text = path.read_text()
    if old not in text:
        raise RuntimeError("%s: text to mutate not found in %s" % (name, rel))
    path.write_text(text.replace(old, new, 1))
    build = pathlib.Path(workdir) / name / "build"
    cmake = shutil.which("cmake")
    cfg = [cmake, "-S", str(copy / "tests" / "differential"), "-B", str(build), "-DFILTER_NATIVE_REPO=%s" % REPO,
           "-DFILTER_NATIVE_CAPACITY=" + ",".join(map(str, capacity))]
    if shutil.which("ninja"):
        cfg += ["-G", "Ninja"]
    for cmd in (cfg, [cmake, "--build", str(build)]):
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError("%s: build failed:\n%s" % (name, r.stdout[-2000:] + r.stderr[-2000:]))
    return str(build / "filter_native")


def hunt(oracle, native, sessions, jobs, out, seed=1, capacity=fuzz.fuzzgen.DEFAULT_CAPACITY):
    """Sessions until the first mismatch: (sessions run, commands run, seconds, signature, file, shrunk size)."""
    t0 = time.time()
    commands = 0
    jobs_it = ((seed + i, oracle, native, None, out, None, True, capacity)
               for i in range(sessions))
    n = 0
    with multiprocessing.Pool(jobs) as pool:
        for res in pool.imap(fuzz.run_seed, jobs_it):
            n += 1
            commands += res["stats"]["commands"]
            if "signature" in res:
                pool.terminate()
                return n, commands, time.time() - t0, res["signature"], res.get("file"), res.get("commands")
    return n, commands, time.time() - t0, None, None, None


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--oracle", help="oracle executable (default: build it)")
    ap.add_argument("--capacity", default="default", help="of both drivers (some defects show at one size alone)")
    ap.add_argument("--only", nargs="*", help="mutation names")
    ap.add_argument("--sessions", type=int, default=2000, help="give up after this many sessions")
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--keep", action="store_true", help="keep the mutant copies")
    args = ap.parse_args()
    if args.oracle is None:
        sys.path.insert(0, str(HERE.parent / "oracle"))
        import build as obuild
        args.oracle = str(obuild.build(quiet=True, capacity=args.capacity))
    caps = fuzz.parse_capacity(args.capacity)
    workdir = tempfile.mkdtemp(prefix="filter-mutants-")
    missed = 0
    try:
        for name, rel, old, _, _ in MUTATIONS:
            if old not in (FILTER / rel).read_text():
                sys.exit("%s: its text is no longer in %s" % (name, rel))
        for name, rel, old, new, what in MUTATIONS:
            if args.only and name not in args.only:
                continue
            exe = build_mutant(name, rel, old, new, workdir, caps)
            n, cmds, secs, sig, path, small = hunt(args.oracle, exe, args.sessions, args.jobs,
                                                   str(pathlib.Path(workdir) / name / "out"), capacity=caps)
            if sig is None:
                missed += 1
                print("MISSED  %-26s after %d sessions (%d commands, %.1f s): %s" % (name, n, cmds, secs, what))
            else:
                print("caught  %-26s session %d, %d commands, %.1f s, as %s (shrunk to %s commands)\n"
                      "        %s\n        %s" % (name, n, cmds, secs, sig, small, what, path))
    finally:
        if not args.keep:
            shutil.rmtree(workdir, ignore_errors=True)
    return 1 if missed else 0


if __name__ == "__main__":
    sys.exit(main())
