#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Compare the spam scorer with the reference's own SpamScorer.cpp, message by message.

    compare.py [--messages N] [--seed N] [--jobs N] [--sanitize] [--dest DIR] [--url URL]
    compare.py --record        print the table of ../unit/spam_recorded_tests.cpp from the reference

The reference comes from ../oracle/fetch.py: a checkout at the commit in ../oracle/PIN, or FILTER_ORACLE_SRC.
Its file is compiled as it is. The same random and adversarial messages go to both scorers, and every score,
flag, counter, and table entry must be equal after each one. --jobs runs that many seeds, from --seed up, at
the same time, N messages each. Exit code 0: all equal; 1: a difference, printed with the seed that repeats
it; 2: could not fetch or build.
"""

import argparse
import os
import pathlib
import shlex
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "oracle"))

import fetch  # noqa: E402


def build(sanitize, dest, url):
    ref = fetch.ensure_checkout(dest, url) / "examples" / "simple_repeater"
    if not (ref / "SpamScorer.cpp").is_file():
        raise fetch.FetchError("the reference at %s has no SpamScorer.cpp" % fetch.pin())
    out = fetch.REPO_ROOT / "build-filter-tests" / ("spam-compare-san" if sanitize else "spam-compare")
    out.mkdir(parents=True, exist_ok=True)
    cxx = shlex.split(os.environ.get("CXX", "c++"))
    # Plain char is unsigned on every target; see ../CMakeLists.txt.
    flags = ["-std=c++17", "-g", "-funsigned-char"]
    flags += ["-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=all"] if sanitize else ["-O2"]
    units = {"ref_scorer.cpp": ["-w", "-isystem", str(ref)], "compare.cpp": ["-Wall", "-Wextra", "-I", str(HERE.parents[1])]}
    for unit, extra in units.items():
        run([*cxx, *flags, *extra, "-c", str(HERE / unit), "-o", str(out / (unit + ".o"))])
    run([*cxx, *flags, *(str(out / (unit + ".o")) for unit in units), "-o", str(out / "compare")])
    return out / "compare"


def run(cmd):
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise fetch.FetchError("failed: %s\n%s" % (" ".join(cmd), r.stderr))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--messages", type=int, default=200000, help="messages per seed (default %(default)s)")
    ap.add_argument("--seed", type=int, default=1, help="first seed (default %(default)s)")
    ap.add_argument("--jobs", type=int, default=4, help="number of seeds (default %(default)s)")
    ap.add_argument("--sanitize", action="store_true", help="ASan + UBSan build")
    ap.add_argument("--record", action="store_true", help="print the reference's recorded answers and stop")
    ap.add_argument("--dest", help="reference checkout directory (see fetch.py)")
    ap.add_argument("--url", default=fetch.DEFAULT_URL, help="reference repository (see fetch.py)")
    args = ap.parse_args()
    try:
        exe = build(args.sanitize, args.dest, args.url)
    except fetch.FetchError as e:
        print("compare.py: %s" % e, file=sys.stderr)
        return 2
    if args.record:
        return subprocess.run([str(exe), "record"]).returncode
    seeds = range(args.seed, args.seed + args.jobs)
    procs = [subprocess.Popen([str(exe), str(seed), str(args.messages)], stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True) for seed in seeds]
    failed = 0
    for seed, proc in zip(seeds, procs):
        out = proc.communicate()[0].strip()
        print("seed %d: %s" % (seed, out), flush=True)
        failed += proc.returncode != 0
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
