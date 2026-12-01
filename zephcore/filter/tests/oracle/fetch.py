#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Make the reference filter source available at the commit pinned in PIN.

    fetch.py [--dest DIR] [--url URL]

Prints the checkout path. With FILTER_ORACLE_SRC set, that existing checkout
is used as it is (never fetched into or checked out) and must already be at
the pin with no changes to tracked files. Otherwise the checkout lives in DIR (default
build-filter-tests/oracle-src/ at the repository root): a blobless clone of URL
(default the GitHub repository) with the pinned commit checked out detached.
Progress (clone, fetch, checkout) goes to stderr.
"""

import argparse
import os
import pathlib
import subprocess
import sys

HERE = pathlib.Path(__file__).resolve().parent
REPO_ROOT = HERE.parents[3]
DEFAULT_URL = "https://github.com/jhuebert/MeshCore.git"
DEFAULT_DEST = REPO_ROOT / "build-filter-tests" / "oracle-src"


class FetchError(Exception):
    pass


def pin():
    sha = (HERE / "PIN").read_text().strip()
    if len(sha) != 40 or any(c not in "0123456789abcdef" for c in sha):
        raise FetchError("PIN does not hold a 40-hex commit: %r" % sha)
    return sha


def git(*args, cwd=None, check=True):
    r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True)
    if check and r.returncode != 0:
        raise FetchError("git %s failed:\n%s" % (" ".join(args), r.stderr.strip()))
    return r


def head_of(path):
    r = git("-C", str(path), "rev-parse", "HEAD", check=False)
    return r.stdout.strip() if r.returncode == 0 else None


def verify(path, sha):
    head = head_of(path)
    if head != sha:
        raise FetchError("%s is at %s, the pin is %s" % (path, head or "<not a git checkout>", sha))
    if not (path / "examples" / "simple_repeater" / "PacketFilter.cpp").is_file():
        raise FetchError("%s is at the pin but its work tree is not checked out" % path)
    if git("-C", str(path), "status", "--porcelain", "--untracked-files=no").stdout.strip():
        raise FetchError("%s has local changes; the reference must be built unmodified" % path)


def ensure_checkout(dest=None, url=DEFAULT_URL):
    """Return the path of a reference checkout whose HEAD is the pin."""
    sha = pin()
    env_src = os.environ.get("FILTER_ORACLE_SRC")
    if env_src:
        path = pathlib.Path(env_src).resolve()
        if not path.is_dir():
            raise FetchError("FILTER_ORACLE_SRC=%s is not a directory" % env_src)
        verify(path, sha)
        return path

    path = pathlib.Path(dest).resolve() if dest else DEFAULT_DEST
    if path.exists() and head_of(path) is None:
        raise FetchError("%s exists but is not a git checkout; remove it" % path)
    if not path.exists():
        print("cloning %s into %s" % (url, path), file=sys.stderr, flush=True)
        path.parent.mkdir(parents=True, exist_ok=True)
        git("clone", "--filter=blob:none", "--no-checkout", url, str(path))
    checked_out = git("-C", str(path), "ls-files", check=False).stdout != ""
    if head_of(path) != sha or not checked_out:
        if git("-C", str(path), "cat-file", "-e", sha + "^{commit}", check=False).returncode != 0:
            print("fetching %s" % sha, file=sys.stderr, flush=True)
            git("-C", str(path), "fetch", "--filter=blob:none", "origin", sha)
        print("checking out %s" % sha, file=sys.stderr, flush=True)
        git("-C", str(path), "checkout", "--quiet", "--detach", sha)
    verify(path, sha)
    return path


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--dest", help="checkout directory (default %s)" % DEFAULT_DEST)
    ap.add_argument("--url", default=DEFAULT_URL, help="repository to clone (default %(default)s)")
    args = ap.parse_args()
    try:
        print(ensure_checkout(args.dest, args.url))
    except FetchError as e:
        print("fetch.py: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
