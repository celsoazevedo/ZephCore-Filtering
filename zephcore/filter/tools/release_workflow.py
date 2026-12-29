#!/usr/bin/env python3
"""Generate .github/workflows/filter-release.yml from upstream's build.yml.

This fork's releases are built by upstream's release pipeline with these changes:
it runs only when started by hand, it has its own name, it marks the release as a
pre-release (which in upstream's pipeline also skips publishing the catalog
branch), and it builds and publishes repeater firmware only: upstream's builds of
roles that nobody publishes are left out too. One job is added
after upstream's: it puts a downloads table in the release body. Everything
else is upstream's text.

Run it after every merge of upstream. With --check it changes nothing and fails
if the committed file is out of date.
"""
import os
import re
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

# Steps removed whole, comments above them included: they compile roles that no release publishes, and one that
# fails would stop ours. (step name, how many there are)
DROP_STEPS = [
    ("compile-only roles", 2),
]

# Jobs added after upstream's last job.
EXTRA_JOBS = """
  # Replaces the <!-- downloads --> line of the release body with a table of the published files.
  release-downloads:
    needs: create-release
    runs-on: ubuntu-24.04
    permissions:
      contents: write

    steps:
    - uses: actions/checkout@v7

    - uses: actions/setup-python@v7
      with:
        python-version: '${{ env.python_version }}'

    - run: pip install -r requirements.txt

    - name: add the downloads table to the release body
      env:
        GH_TOKEN: ${{ secrets.GITHUB_TOKEN }}
        TAG: ${{ needs.create-release.outputs.release_tag }}
      run: |
        gh release view "$TAG" --json assets > "$RUNNER_TEMP/assets.json"
        python zephcore/filter/tools/release_downloads.py --assets-json "$RUNNER_TEMP/assets.json" \\
          --notes "releasenotes/RELEASE_NOTES_$TAG.md" --tag "$TAG" --repo "$GITHUB_REPOSITORY" \\
          > "$RUNNER_TEMP/body.md"
        gh release edit "$TAG" --notes-file "$RUNNER_TEMP/body.md"
"""


def generate():
    text = open(SOURCE, encoding="utf-8").read()
    for start, end in DROP_JOBS:
        if text.count(start) != 1 or text.count(end) != 1 or text.index(start) > text.index(end):
            sys.exit("release_workflow.py: cannot find job %r before %r in build.yml; "
                     "upstream changed it, update DROP_JOBS" % (start, end))
        text = text[:text.index(start)] + text[text.index(end):]
    for name, count in DROP_STEPS:
        text, found = re.subn(r"(?:    #.*\n)*    - name: %s\n(?:      .*\n)+\n" % re.escape(name), "", text)
        if found != count:
            sys.exit("release_workflow.py: expected %d steps %r in build.yml, found %d; "
                     "upstream changed it, update DROP_STEPS" % (count, name, found))
    for old, new in CHANGES:
        if text.count(old) != 1:
            sys.exit("release_workflow.py: expected exactly one %r in build.yml, found %d; "
                     "upstream changed it, update CHANGES" % (old, text.count(old)))
        text = text.replace(old, new)
    if [line for line in text.splitlines() if line[:1] not in ("", " ", "#")][-1] != "jobs:":
        sys.exit("release_workflow.py: jobs: is no longer the last top-level key of build.yml; "
                 "upstream changed it, update EXTRA_JOBS")
    return HEADER + text + EXTRA_JOBS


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
