#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Configure and build the native driver (ZephCore's filter behind the oracle protocol).

    build.py [--sanitize] [--capacity SIZE] [--build-dir DIR]

Prints the path of the filter_native executable. The default build directory is
build-filter-tests/native/ at the repository root (native-san/ with --sanitize,
which adds AddressSanitizer and UndefinedBehaviorSanitizer). --capacity builds
with other filter capacities, as Kconfig sets them: default (32,32,512), small
(8,8,32) or RULES,CHANNELS,ORIGINS within the Kconfig ranges (2..32, 2..32,
1..4096); a non-default build goes to a directory named with it (native-8x8x32/).
"""

import argparse
import pathlib
import shutil
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[3]
sys.path.insert(0, str(HERE.parent))

import capacity as caplib  # noqa: E402

DEFAULT_CAPACITY = caplib.DEFAULT


class BuildError(Exception):
    pass


def parse_capacity(text):
    try:
        return caplib.parse(text)
    except ValueError as e:
        raise BuildError("capacity %s" % e)


def capacity_name(caps):
    return "x".join(map(str, caps))


def build(build_dir=None, sanitize=False, quiet=False, capacity="default"):
    """Build the native driver; returns the executable's path. quiet: the build's output is shown only if it
    fails."""
    caps = parse_capacity(capacity)
    if build_dir is None:
        name = "native-san" if sanitize else "native"
        if caps != DEFAULT_CAPACITY:
            name += "-" + capacity_name(caps)
        build_dir = REPO_ROOT / "build-filter-tests" / name
    build_dir = pathlib.Path(build_dir).resolve()
    cmake = shutil.which("cmake")
    if cmake is None:
        raise BuildError("cmake not found on PATH")
    cfg = [cmake, "-S", str(HERE), "-B", str(build_dir),
           "-DFILTER_NATIVE_SANITIZE=%s" % ("ON" if sanitize else "OFF"),
           "-DFILTER_NATIVE_CAPACITY=%s" % ("" if caps == DEFAULT_CAPACITY else ",".join(map(str, caps)))]
    if not (build_dir / "CMakeCache.txt").exists() and shutil.which("ninja"):
        cfg += ["-G", "Ninja"]
    for cmd in (cfg, [cmake, "--build", str(build_dir)]):
        r = subprocess.run(cmd, stdout=subprocess.PIPE if quiet else sys.stderr, stderr=subprocess.STDOUT,
                           text=True, errors="replace")
        if r.returncode != 0:
            out = "\n".join(r.stdout.splitlines()[-80:]) if quiet else "(output above)"
            raise BuildError("failed: %s\n%s" % (" ".join(cmd), out))
    exe = build_dir / "filter_native"
    if not exe.exists():
        raise BuildError("build finished but %s is missing" % exe)
    return exe


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--sanitize", action="store_true", help="ASan + UBSan build")
    ap.add_argument("--capacity", default="default", help=caplib.HELP)
    ap.add_argument("--build-dir", help="build directory")
    args = ap.parse_args()
    try:
        print(build(args.build_dir, args.sanitize, capacity=args.capacity))
    except BuildError as e:
        print("build.py: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
