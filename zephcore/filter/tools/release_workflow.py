#!/usr/bin/env python3
"""Generate .github/workflows/filter-release.yml from upstream's build.yml.

This fork's releases are built by upstream's release pipeline with these changes:
it runs only when started by hand, it has its own name, it marks the release as a
pre-release (which in upstream's pipeline also skips publishing the catalog
branch), and it builds and publishes repeater firmware only. Everything else is
upstream's text.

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
    # Repeater firmware only.
    ("      run: bash build.sh nrf\n", "      run: bash build.sh nrf repeaters\n"),
    ("      run: bash build.sh linux\n", "      run: bash build.sh linux repeaters\n"),
    ("        bash build.sh nrf54l\n", "        bash build.sh nrf54l repeaters\n"),
    ("        bash build.sh mg24\n", "        bash build.sh mg24 repeaters\n"),
    ("        bash build.sh stm32wl\n", "        bash build.sh stm32wl repeaters\n"),
    ("    needs: [build-nrf, build-esp32-companions, build-esp32-repeaters, build-linux,\n",
     "    needs: [build-nrf, build-esp32-repeaters, build-linux,\n"),
]

# Jobs removed whole: (first line of the job, first line of the job after it).
DROP_JOBS = [
    ("  build-esp32-companions:\n", "  create-release:\n"),
]


def generate():
    text = open(SOURCE, encoding="utf-8").read()
    for start, end in DROP_JOBS:
        if text.count(start) != 1 or text.count(end) != 1 or text.index(start) > text.index(end):
            sys.exit("release_workflow.py: cannot find job %r before %r in build.yml; "
                     "upstream changed it, update DROP_JOBS" % (start, end))
        text = text[:text.index(start)] + text[text.index(end):]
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
