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
     "filter: a node with no usable config file starts with the rules on (PARITY #13 reverted)"),
    ("rssi-not-noted", "tests/support/filter_mesh.h",
     "\t\t_packet_filter.noteRxRssi(packet, _radio->getLastRSSI());\n",
     "",
     "wiring: rssi= never learns the packet's signal strength"),
    ("no-keys-for-data", "PacketFilter.cpp",
     "(r.type_mask & (FILTER_TYPE_GRP_TXT | FILTER_TYPE_GRP_DATA))",
     "(r.type_mask & FILTER_TYPE_GRP_TXT)",
     "filter: channel data is not decrypted for a rule that reads it (PARITY #20 goes too far)"),
    ("no-keys-for-scorer", "PacketFilter.cpp",
     "\tif (scores()) return true;\n",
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
    ("on-restarts-scorer", "FilterCli.cpp",
     "\t\tfilter.setEnabled(on);\n",
     "\t\tif (on && !filter.isEnabled() && filter.spamMode() != 0) {\n\t\t\tconst uint8_t mode = filter.spamMode();\n"
     "\t\t\tfilter.setSpamMode(0, (uint32_t)(now_ms / 1000u));\n\t\t\tfilter.setSpamMode(mode, (uint32_t)(now_ms / 1000u));\n"
     "\t\t}\n\t\tfilter.setEnabled(on);\n",
     "switch: `on` makes the scorer forget and warm up again, as 1.19.1-f2 did"),
    ("off-stops-limit", "PacketFilter.cpp",
     "if (!_enabled && _limiter.hours() == 0 && !scores()) return FILTER_ACT_ALLOW;",
     "if (!_enabled) return FILTER_ACT_ALLOW;",
     "switch: with the rules off no advert is held back"),
    ("off-forgets-the-limit", "PacketFilter.cpp",
     "if (!_enabled && _limiter.hours() == 0 && !scores()) return FILTER_ACT_ALLOW;",
     "if (!_enabled && !scores()) return FILTER_ACT_ALLOW;",
     "switch: with the rules and the scorer off no advert is held back"),
    ("off-forgets-the-scorer", "PacketFilter.cpp",
     "if (!_enabled && _limiter.hours() == 0 && !scores()) return FILTER_ACT_ALLOW;",
     "if (!_enabled && _limiter.hours() == 0) return FILTER_ACT_ALLOW;",
     "switch: with the rules off and no window, the scorer's messages do not count as evaluated"),
    ("off-still-counts", "PacketFilter.cpp",
     "\tif (!_enabled && _limiter.hours() == 0 && !scores()) return FILTER_ACT_ALLOW;\n",
     "",
     "switch: with everything off packets still count as evaluated"),
    ("off-commits-no-advert", "PacketFilter.cpp",
     "\tif (pkt->getPayloadType() != PAYLOAD_TYPE_ADVERT) return;\n",
     "\tif (!_enabled || pkt->getPayloadType() != PAYLOAD_TYPE_ADVERT) return;\n",
     "switch: with the rules off a relayed advert starts no window"),
    ("off-refuses-no-request", "PacketFilter.cpp",
     "\tif (!_dead_pairs.refusesRequest(",
     "\tif (!_enabled || !_dead_pairs.refusesRequest(",
     "switch: with the rules off the dead pairs learn and refuse nothing"),
    ("off-hears-no-reply", "PacketFilter.cpp",
     "\t_dead_pairs.noteReply(pkt, now_ms);",
     "\tif (_enabled) _dead_pairs.noteReply(pkt, now_ms);",
     "switch: with the rules off an answer revives no pair"),
    ("off-stops-pair-clock", "PacketFilter.cpp",
     "\tif (deadPairEnabled()) _dead_pairs.advance(now_ms);",
     "\tif (_enabled && deadPairEnabled()) _dead_pairs.advance(now_ms);",
     "switch: with the rules off the pairs do not age when they are looked at"),
    ("off-stops-scorer", "PacketFilter.cpp",
     "\tif (scores()) return true;\n\tif (!_enabled) return false;\n",
     "\tif (!_enabled) return false;\n\tif (scores()) return true;\n",
     "switch: with the rules off no message reaches the scorer"),
    ("off-runs-packet-rules", "PacketFilter.cpp",
     "for (int i = 0; _enabled && i < _num_rules; i++) {",
     "for (int i = 0; i < _num_rules; i++) {",
     "switch: with the rules off and another part on, the packet rules still decide"),
    ("off-runs-content-rules", "PacketFilter.cpp",
     "for (int i = 0; _enabled && i < _num_rules && !decided; i++) {",
     "for (int i = 0; i < _num_rules && !decided; i++) {",
     "switch: with the rules off and the scorer on, the content rules still decide"),
    ("off-has-no-airtime", "tests/support/filter_mesh.h",
     "\tbool packetFilterDrops(const mesh::Packet *packet)\n\t{\n\t\tconst uint32_t air_ms = _packet_filter.isActive()",
     "\tbool packetFilterDrops(const mesh::Packet *packet)\n\t{\n\t\tconst uint32_t air_ms = _packet_filter.isEnabled()",
     "wiring: with the rules off the check gets no airtime"),
    ("off-refuses-for-free", "tests/support/filter_mesh.h",
     "\t\tconst uint64_t now = k_uptime_get();\n\t\tconst uint32_t air_ms = _packet_filter.isActive()",
     "\t\tconst uint64_t now = k_uptime_get();\n\t\tconst uint32_t air_ms = _packet_filter.isEnabled()",
     "wiring: with the rules off a refused request saves no airtime"),
    ("off-scores-for-free", "tests/support/filter_mesh.h",
     "\t\tconst uint32_t air_ms = _packet_filter.isActive() ? _radio->getEstAirtimeFor(packet->getRawLength()) : 0;\n"
     "\t\tif (observeContent(",
     "\t\tconst uint32_t air_ms = _packet_filter.isEnabled() ? _radio->getEstAirtimeFor(packet->getRawLength()) : 0;\n"
     "\t\tif (observeContent(",
     "wiring: with the rules off a message the scorer drops saves no airtime"),
    ("active-without-pairs", "PacketFilter.h",
     "_enabled || _limiter.hours() != 0 || scores() || _dead_pairs.isEnabled()",
     "_enabled || _limiter.hours() != 0 || scores()",
     "switch: with the dead pairs alone a refused request saves no airtime"),
    ("enable-all-leaves-rules-off", "PacketFilter.cpp",
     "_rules[i].rule.enabled = true;\n\t_enabled = true;\n",
     "_rules[i].rule.enabled = true;\n",
     "switch: `enable all` does not turn the rules on"),
    ("enable-all-skips-the-first", "PacketFilter.cpp",
     "for (int i = 0; i < _num_rules; i++) _rules[i].rule.enabled = true;",
     "for (int i = 1; i < _num_rules; i++) _rules[i].rule.enabled = true;",
     "switch: `enable all` leaves the first rule as it was"),
    ("enable-all-not-saved", "PacketFilter.cpp",
     "\t_enabled = true;\n\tmarkEdited();\n",
     "\tif (!_enabled) markEdited();\n\t_enabled = true;\n",
     "switch: `enable all` with the rules already on is not saved"),
    ("disable-all-works", "FilterCli.cpp",
     "\t\tif (!on) {\n\t\t\treplys(reply, usage);\n",
     "\t\tif (!on) {\n\t\t\tfilter.setEnabled(false);\n\t\t\treplys(reply, \"OK - filter off\");\n",
     "switch: `disable all` is taken for `off`"),
    ("off-disables-each-rule", "PacketFilter.cpp",
     "\tif (_enabled != on) {\n",
     "\tif (_enabled != on) {\n\t\tfor (int i = 0; !on && i < _num_rules; i++) _rules[i].rule.enabled = false;\n",
     "switch: `off` disables each rule, so `on` does not bring the same ones back"),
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
