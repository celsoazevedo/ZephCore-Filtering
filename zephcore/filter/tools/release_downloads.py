#!/usr/bin/env python3
"""Print a release body: the notes with the <!-- downloads --> line replaced by a table of files.

One row per published repeater build in the board manifests: the device name, the file a new
user flashes, and the update file where the platform has one. Which file is which comes from
gen_provider_catalog.py. Fails if a build has no file to install, or a repeater file belongs to
no build.

    release_downloads.py --notes releasenotes/RELEASE_NOTES_<tag>.md --tag <tag> \\
        --repo <owner>/<repo> (--assets-json <file> | --firmware-dir <dir>)

--assets-json takes the output of `gh release view <tag> --json assets`.
"""
import argparse
import os
import re
import sys
from urllib.parse import quote

ROOT = os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "zephcore", "scripts"))
sys.path.insert(0, ROOT)
import board_manifest  # noqa: E402
import gen_provider_catalog as catalog  # noqa: E402

MARKER = "<!-- downloads -->"
ROLE = "repeater"
# The table column for each files_for() type.
COLUMN = {"download": "install", "flash-wipe": "install", "flash": "update", "flash-update": "update"}
# Names for boards whose upstream manifest has no catalog.device.
NAMES = {"wio_tracker_l1_1w": "Seeed Studio Wio Tracker L1 Pro 1W"}


def label(device, subtitle):
    return f"{device} ({subtitle})" if subtitle else device


def builds(boards):
    """Each published repeater build as files_for() takes it, with the name it gets in the table."""
    out = []
    for b in boards:
        if b.release is None or ROLE not in (b.release.get("roles") or []):
            continue
        device = (b.catalog or {}).get("device") or NAMES.get(b.name)
        if not device:
            device = b.name.replace("_", " ")
            print(f"release_downloads.py: {b.name} has no catalog.device; named {device!r}",
                  file=sys.stderr)
        base = dict(stem=b.stem, kind=catalog.KIND[b.platform])
        out.append(dict(base, name=label(device, (b.catalog or {}).get("subtitle"))))
        for v in b.release.get("variants") or []:
            out.append(dict(base, variant=v["id"], name=label(device, v.get("subtitle") or v["id"])))
    return out


def rows(boards, assets):
    """(name, install file, update file or None) for each repeater build, sorted by name."""
    out, errors, claimed = [], [], set()
    for b in builds(boards):
        files = {COLUMN[ftype]: name for ftype, name, _title in catalog.files_for(assets, b, ROLE)}
        if "install" not in files:
            errors.append(b["stem"] + (f" ({b['variant']})" if b.get("variant") else "")
                          + ": no file to install")
        mid = f"-{b['variant']}" if b.get("variant") else ""
        own = re.compile(rf"^{re.escape(b['stem'])}-{ROLE}{mid}-{catalog.HASH_RE}(?:[-.]|$)")
        claimed.update(a for a in assets if own.match(a))
        out.append((b["name"], files.get("install"), files.get("update")))
    errors += [f"{a}: belongs to no repeater build in the board manifests"
               for a in sorted(assets) if f"-{ROLE}-" in a and a not in claimed]
    names = [r[0] for r in out]
    errors += [f"{n}: more than one row has this name" for n in sorted(set(names)) if names.count(n) > 1]
    if errors:
        raise SystemExit("release_downloads.py:\n  " + "\n  ".join(errors))
    return sorted(out, key=lambda r: (r[0].lower(), r[0]))


def table(found, tag, repo):
    def link(name):
        if not name:
            return ""
        return f"[{name}](https://github.com/{repo}/releases/download/{quote(tag)}/{quote(name)})"
    lines = ["| Device | Install | Update |", "|---|---|---|"]
    lines += [f"| {device} | {link(install)} | {link(update)} |" for device, install, update in found]
    return "\n".join(lines)


def body(notes, table_text):
    if notes.count(MARKER) != 1:
        raise SystemExit(f"release_downloads.py: the notes need one {MARKER} line, "
                         f"found {notes.count(MARKER)}")
    return notes.replace(MARKER, table_text)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--notes", required=True, help="release notes with a %s line" % MARKER)
    ap.add_argument("--tag", required=True, help="release tag")
    ap.add_argument("--repo", required=True, help="owner/repo")
    assets = ap.add_mutually_exclusive_group(required=True)
    assets.add_argument("--assets-json", help="output of gh release view <tag> --json assets")
    assets.add_argument("--firmware-dir", help="directory of release files")
    args = ap.parse_args(argv)

    with open(args.notes, encoding="utf-8") as f:
        notes = f.read()
    found = rows(board_manifest.load_boards(), catalog.load_assets(args))
    sys.stdout.write(body(notes, table(found, args.tag, args.repo)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
