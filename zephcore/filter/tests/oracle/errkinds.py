# SPDX-License-Identifier: MIT
"""PARITY #15: the reference answers a refused command with one of a few short errors, ours says what was wrong.

Both must refuse the same commands, and our text must be one of those that belong to the reference's kind and
talk about the command that was given.
"""

import re


def _half_number(toks):
    """An index that starts as a number and does not end as one: `get 1.0`."""
    return any(t[:1].isdigit() and not t.isdigit() for t in toks[1:3])


def _five_sources(toks):
    """More src= entries than either takes: the reference counts them before it reads them."""
    return any(t.startswith("src=") and t.count(",") >= 4 for t in toks)


# kind: the reference's "Err - <kind>"; then our texts, each with what the command must contain: a string, 1 for the
# key the text names, a test of the command's tokens, or None for anything.
KINDS = {
    "usage": [
        (r"unbalanced quotes", '"'),
        (r"command too long", None),
    ],
    "value": [
        (r"rule index required", None),
        (r"no such rule", _half_number),
        (r"insert index must be 0\.\.\d+", _half_number),
        (r"expected key=value, got '.*'", None),
        (r"bad (hops|len|snr|rssi) interval", 1),
        (r"bad path spec", "path"),
        (r"route must be flood\|direct", "route"),
        (r"action must be drop\|forward", "action"),
        (r"chanhash must be 2 hex chars", "chanhash"),
        (r"src entries must be 2 hex chars", "src"),
        (r"src= only matches req/response/msg/path traffic", "src"),
        (r"sender=/text=/chan= only match group traffic", "type"),
        (r"empty regex", "="),
        (r"bad/long (sender|text) regex", 1),
        (r"(?:too many alternatives \(max 8\)|empty alternative|.*) in (sender|text) regex", 1),
        (r"bad type", "type"),
        (r"bad hsize", "hsize"),
        (r"region list too long", "region"),
        (r"move: source and target are the same rule", "move"),
        (r"bad psk or store full", "chan"),
    ],
    "range": [
        (r"hours must be 0\.\.720 \(0=off\)", "ratelimit"),
        (r"prob must be 1\.\.100 \(omit for 100%\)", "prob"),
        (r"throttle must be 1\.\.65535 s \(omit for no limit\)", "throttle"),
        (r"hsize values are 1\.\.4", "hsize"),
        (r"src takes at most 4 entries", "src"),
        (r"src entries must be 2 hex chars", _five_sources),
        (r"chan list start index must be 0\.\.\d+", "chan"),
        (r"start index \d+ is past the last (?:rule|channel) \(-?\d+\)", "list"),
        (r"insert index must be 0\.\.\d+", "insert"),
        (r"threshold must be 1\.\.100", "threshold"),
    ],
    "name": [
        (r"empty chan name", "chan"),
        (r"name too long", "chan"),
        (r"chan name must not contain , = \" or control chars", "chan"),
        (r"empty region name", "region"),
    ],
    "psk": [
        (r"psk must be 32 or 64 hex chars", "chan"),
        (r"psk required for non-# names", "chan"),
    ],
    "full": [
        (r"rule list full", None),
        (r"chan store full", "chan"),
    ],
    "not found": [
        (r"no such rule", None),
        (r"unknown chan '.*'", "chan"),
        (r"unknown channel", "chan"),
        (r"unknown type '.*'", "type"),
        (r"unknown region '.*'", "region"),
        (r"unknown param '.*'", "="),
    ],
    "exists": [
        (r"channel exists", "chan"),
    ],
}

REPLY_MAX = 156   # FILTER_CLI_REPLY_MAX without its NUL
GENERAL_USAGE = ("Err - usage: on|off|add|insert|replace|list|get|enable|disable|move|del|clear|chan|ratelimit|stats|"
                 "deadpair|spam")
VERBS = GENERAL_USAGE[len("Err - usage: "):].split("|")


def tokens(command):
    """The command's tokens as both consoles read them: quotes group and are removed."""
    out, cur, quoted = [], None, False
    for c in command:
        if c == '"':
            quoted = not quoted
            cur = cur or ""
        elif c == " " and not quoted:
            if cur is not None:
                out.append(cur)
            cur = None
        else:
            cur = (cur or "") + c
    return out + ([cur] if cur is not None else [])


def _usage_ok(command, ours):
    """A usage reply names the command's own verb, at its start or after a comma (`enable <idx>|all, disable <idx>`);
    the general one answers a verb that does not exist."""
    toks = tokens(command)
    if ours == GENERAL_USAGE:
        return bool(toks) and toks[0] not in VERBS
    m = re.fullmatch(r"Err - usage: (?:filter )?(\S.*)", ours, re.S)
    return m is not None and bool(toks) and any(toks[0] in part.split(" ")[0].split("|") for part in m.group(1).split(", "))


def same_kind(command, ref, ours):
    """True when ref is one of the reference's short errors and ours a text that belongs to it. command: what
    follows the command word, decoded; ref and ours: the decoded replies."""
    if not ref.startswith("Err - ") or not ours.startswith("Err - "):
        return False
    kind = ref[len("Err - "):]
    if kind == "usage" and ours.startswith("Err - usage: "):
        return _usage_ok(command, ours)
    plain = command.replace('"', "")
    if len(ours) == REPLY_MAX and not ours.endswith("'"):
        ours += "'"   # a quoted token cut by the end of the reply
    for pattern, word in KINDS.get(kind, ()):
        m = re.fullmatch("Err - " + pattern, ours, re.S)
        if m is None:
            continue
        if callable(word):
            return word(tokens(command))
        if word == 1:
            word = m.group(1)
        return word is None or word in (command if word == '"' else plain)
    return False
