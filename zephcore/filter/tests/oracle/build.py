#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Fetch the reference if needed, configure and build the filter oracle.

    build.py [--sanitize] [--capacity SIZE] [--build-dir DIR] [--dest DIR] [--url URL]

Prints the path of the filter_oracle executable. The default build directory
is build-filter-tests/oracle/ at the repository root (oracle-san/ with
--sanitize, which adds AddressSanitizer and UndefinedBehaviorSanitizer).
--capacity builds the reference with other capacities (its PacketFilterConfig.h
flags FILTER_MAX_RULES, FILTER_MAX_CHANNELS, FILTER_ADVERT_CACHE_SIZE): default
(32,32,512), small (8,8,32) or RULES,CHANNELS,ORIGINS within the ranges of
zephcore/filter/Kconfig (2..32, 2..32, 1..4096); a non-default build goes to a
directory named with it (oracle-8x8x32/). --dest and --url are passed to
fetch.py; FILTER_ORACLE_SRC is honoured the same way.
"""

import argparse
import pathlib
import shutil
import subprocess
import sys

import fetch

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import capacity as caplib  # noqa: E402

DEFAULT_CAPACITY = caplib.DEFAULT


def parse_capacity(text):
    try:
        return caplib.parse(text)
    except ValueError as e:
        raise fetch.FetchError("capacity %s" % e)


def build(build_dir=None, sanitize=False, dest=None, url=fetch.DEFAULT_URL, quiet=False, capacity="default"):
    """Build the oracle; returns the executable's path. quiet: the build's output is shown only if it fails."""
    caps = parse_capacity(capacity)
    src = fetch.ensure_checkout(dest, url)
    if build_dir is None:
        name = "oracle-san" if sanitize else "oracle"
        if caps != DEFAULT_CAPACITY:
            name += "-" + "x".join(map(str, caps))
        build_dir = fetch.REPO_ROOT / "build-filter-tests" / name
    build_dir = pathlib.Path(build_dir).resolve()
    cmake = shutil.which("cmake")
    if cmake is None:
        raise fetch.FetchError("cmake not found on PATH")
    cfg = [cmake, "-S", str(HERE), "-B", str(build_dir),
           "-DFILTER_ORACLE_SRC=%s" % src,
           "-DFILTER_ORACLE_SANITIZE=%s" % ("ON" if sanitize else "OFF"),
           "-DFILTER_ORACLE_CAPACITY=%s" % ("" if caps == DEFAULT_CAPACITY else ",".join(map(str, caps)))]
    if not (build_dir / "CMakeCache.txt").exists() and shutil.which("ninja"):
        cfg += ["-G", "Ninja"]
    for cmd in (cfg, [cmake, "--build", str(build_dir)]):
        r = subprocess.run(cmd, stdout=subprocess.PIPE if quiet else sys.stderr, stderr=subprocess.STDOUT,
                           text=True, errors="replace")
        if r.returncode != 0:
            out = "\n".join(r.stdout.splitlines()[-80:]) if quiet else "(output above)"
            raise fetch.FetchError("failed: %s\n%s" % (" ".join(cmd), out))
    exe = build_dir / "filter_oracle"
    if not exe.exists():
        raise fetch.FetchError("build finished but %s is missing" % exe)
    return exe


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sanitize", action="store_true", help="ASan + UBSan build")
    ap.add_argument("--capacity", default="default", help=caplib.HELP)
    ap.add_argument("--build-dir", help="build directory")
    ap.add_argument("--dest", help="reference checkout directory (see fetch.py)")
    ap.add_argument("--url", default=fetch.DEFAULT_URL, help="reference repository (see fetch.py)")
    args = ap.parse_args()
    try:
        print(build(args.build_dir, args.sanitize, args.dest, args.url, capacity=args.capacity))
    except fetch.FetchError as e:
        print("build.py: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
