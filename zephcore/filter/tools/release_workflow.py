#!/usr/bin/env python3
"""Generate .github/workflows/filter-release.yml from upstream's build.yml.

This fork's releases are built by upstream's release pipeline with three changes:
it runs only when started by hand, it has its own name, and it marks the release
as a pre-release, which in upstream's pipeline also skips publishing the catalog
branch. Everything else is upstream's text.

Run it after every merge of upstream. With --check it changes nothing and fails
if the committed file is out of date.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
WORKFLOWS = os.path.join(HERE, "..", "..", "..", ".github", "workflows")
SOURCE = os.path.join(WORKFLOWS, "build.yml")
TARGET = os.path.join(WORKFLOWS, "filter-release.yml")

HEADER = (
    "# Generated from build.yml by zephcore/filter/tools/release_workflow.py. Do not edit.\n"
    "# Start it by hand: Actions tab, or `gh workflow run filter-release.yml --ref filter`.\n"
)

# (upstream text, replacement). Each must occur exactly once.
CHANGES = [
    ("name: build firmware\n", "name: filter release\n"),
    ('on:\n  push:\n    branches: [ "master" ]\n', "on:\n  workflow_dispatch:\n"),
    ('  prerelease: "false"\n', '  prerelease: "true"\n'),
]


def generate():
    text = open(SOURCE, encoding="utf-8").read()
    for old, new in CHANGES:
        if text.count(old) != 1:
            sys.exit("release_workflow.py: expected exactly one %r in build.yml, found %d; "
                     "upstream changed it, update CHANGES" % (old, text.count(old)))
        text = text.replace(old, new)
    return HEADER + text


def main(argv):
    text = generate()
    if "--check" in argv[1:]:
        current = open(TARGET, encoding="utf-8").read() if os.path.exists(TARGET) else ""
        if current != text:
            sys.exit("filter-release.yml is out of date: run zephcore/filter/tools/release_workflow.py")
        return 0
    open(TARGET, "w", encoding="utf-8", newline="\n").write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
