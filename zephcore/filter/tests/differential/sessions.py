# SPDX-License-Identifier: MIT
"""Recorded session files: protocol commands, each followed by the oracle's response.

    # text          a comment, kept as written
    #! capacity R C O  the rules, channels and advert origins the reference was built with; required
    #! name k=v     a comparator directive (fuzzcmp.py), not sent to a driver
    > command       a protocol command line
    < response      what the oracle (the reference at the pinned commit) answered
    ! TAG response  what ours must answer instead, TAG naming the documented reason: PARITY#n
                    (zephcore/filter/PARITY.md) or CORE#n (a mesh core difference, differential/README.md)

A `<` or `!` line belongs to the `>` line before it. Replay compares ours with the `!` line when there
is one, exactly; otherwise with the `<` line by PROTOCOL.md section 8: an `err` response compares
only the token, `version` only cfgver, and `fs` is not compared.
"""

import re

TAG_RE = re.compile(r"^(PARITY#\d+|CORE#\d+)$")


class Entry:
    def __init__(self, kind, text, ref=None, expect=None):
        self.kind = kind        # "comment", "directive" or "cmd"
        self.text = text
        self.ref = ref          # oracle response
        self.expect = expect    # (tag, response) for a deliberate difference


class FormatError(Exception):
    pass


def parse(text, where="<session>"):
    entries = []
    for n, line in enumerate(text.splitlines(), 1):
        if line == "" or (line.startswith("#") and not line.startswith("#!")):
            entries.append(Entry("comment", line))
        elif line.startswith("#!"):
            entries.append(Entry("directive", line))
        elif line.startswith("> "):
            entries.append(Entry("cmd", line[2:]))
        elif line.startswith("< ") or line.startswith("! "):
            if not entries or entries[-1].kind != "cmd":
                raise FormatError("%s:%d: response without a command" % (where, n))
            if line[0] == "<":
                if entries[-1].ref is not None:
                    raise FormatError("%s:%d: second '<' line" % (where, n))
                entries[-1].ref = line[2:]
            else:
                tag, _, resp = line[2:].partition(" ")
                if not TAG_RE.match(tag):
                    raise FormatError("%s:%d: '!' needs a PARITY#n or CORE#n tag" % (where, n))
                if entries[-1].expect is not None:
                    raise FormatError("%s:%d: second '!' line" % (where, n))
                entries[-1].expect = (tag, resp)
        else:
            raise FormatError("%s:%d: unrecognised line" % (where, n))
    return entries


def load(path):
    with open(path, encoding="ascii") as f:
        return parse(f.read(), str(path))


def render(entries):
    out = []
    for e in entries:
        if e.kind == "cmd":
            out.append("> " + e.text)
            if e.ref is not None:
                out.append("< " + e.ref)
            if e.expect is not None:
                out.append("! %s %s" % e.expect)
        else:
            out.append(e.text)
    return "\n".join(out) + "\n"


def save(path, entries):
    with open(path, "w", encoding="ascii") as f:
        f.write(render(entries))


def capacity_directive(caps):
    return "#! capacity " + " ".join(map(str, caps))


def declared_capacity(entries, where="<session>"):
    """The capacity.NAMES numbers the file was recorded at, from its `#! capacity R C B P S` line."""
    for e in entries:
        if e.kind == "directive" and e.text.split()[1:2] == ["capacity"]:
            parts = e.text.split()[2:]
            if len(parts) == 5 and all(p.isdigit() for p in parts):
                return tuple(int(p) for p in parts)
            raise FormatError("%s: bad capacity line %r" % (where, e.text))
    raise FormatError("%s: no '#! capacity R C B P S' line" % where)


def items(entries):
    """The commands and directives, in order, as the executor and the comparator take them."""
    return [e.text if e.kind == "cmd" else e.text for e in entries if e.kind in ("cmd", "directive")]


def matches(cmd, expected, ours):
    """Section 8 equality of one recorded response with ours."""
    verb = cmd.split(" ", 1)[0]
    if expected.startswith("err"):
        return ours.startswith("err")
    if verb == "version":
        return ours.startswith("ok ") and expected.split("cfgver=")[-1] == ours.split("cfgver=")[-1]
    if verb == "fs":
        return True
    return expected == ours
