#!/usr/bin/env python3
"""Mutation testing for the packet filter host tests (zephcore/filter/tests). Dependency-free.

Generates mutants of production filter sources, builds each one in a private copy of the tree,
runs the test areas that link the file, and records whether a test failed (killed), the build
failed (invalid, not counted) or every case passed (survived). Never writes to the source tree.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import queue
import random
import re
import shutil
import subprocess
import sys
import threading
import time
from dataclasses import dataclass, asdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
TESTS = HERE.parent
ROOT = TESTS.parents[2]
sys.path.insert(0, str(TESTS))

import capacity as caplib  # noqa: E402

FILTER_REL = "zephcore/filter"
DEFAULT_FILES = ["FilterPattern.cpp", "FilterCodec.cpp", "AdvertLimiter.cpp", "DeadPairs.cpp", "SpamScorer.cpp",
                 "PacketFilter.cpp", "FilterCli.cpp"]
SHORT = {"FilterPattern.cpp": "FP", "FilterCodec.cpp": "FC", "AdvertLimiter.cpp": "AL", "DeadPairs.cpp": "DP",
         "SpamScorer.cpp": "SS", "PacketFilter.cpp": "PF", "FilterCli.cpp": "CLI"}
CASE_TIMEOUT_MIN = 10.0
CASE_TIMEOUT_FACTOR = 20.0
BUILD_TIMEOUT = 600

# ---------------------------------------------------------------------------- lexer

PUNCT = sorted("""<<= >>= ... -> ++ -- << >> <= >= == != && || += -= *= /= %= &= |= ^= ::
               { } [ ] ( ) ; : , . ? ~ ! + - * / % & | ^ = < > #""".split(), key=len, reverse=True)
TYPE_WORDS = {"char", "int", "bool", "long", "short", "unsigned", "signed", "void", "float", "double",
              "const", "auto", "static", "struct", "class", "enum", "volatile", "inline"}
VALUE_KEYWORDS = {"true", "false", "this", "NULL", "nullptr"}
UNARY_CONTEXT = {"return", "case", "sizeof", "else", "do"}
NUM_RE = re.compile(r"(0[xX][0-9a-fA-F]+|\d+\.\d*(?:[eE][+-]?\d+)?|\d+)([uUlLfF]*)")


@dataclass
class Tok:
    kind: str    # ident, num, str, chr, punct, pp
    text: str
    start: int
    end: int
    line: int


def lex(src: str) -> list[Tok]:
    """Tokens of a C/C++ source; comments dropped, each preprocessor line one 'pp' token."""
    toks: list[Tok] = []
    i, n, line = 0, len(src), 1
    at_line_start = True
    while i < n:
        c = src[i]
        if c == "\n":
            line += 1
            i += 1
            at_line_start = True
            continue
        if c in " \t\r\f\v":
            i += 1
            continue
        if src.startswith("//", i):
            j = src.find("\n", i)
            i = n if j < 0 else j
            continue
        if src.startswith("/*", i):
            j = src.find("*/", i + 2)
            j = n if j < 0 else j + 2
            line += src.count("\n", i, j)
            i = j
            continue
        if c == "#" and at_line_start:
            j = i
            while True:
                k = src.find("\n", j)
                k = n if k < 0 else k
                if k > 0 and src[k - 1] == "\\":
                    j = k + 1
                    continue
                break
            toks.append(Tok("pp", src[i:k], i, k, line))
            line += src.count("\n", i, k)
            i = k
            continue
        at_line_start = False
        if c == '"' or c == "'":
            j = i + 1
            while j < n and src[j] != c:
                j += 2 if src[j] == "\\" else 1
            toks.append(Tok("str" if c == '"' else "chr", src[i:j + 1], i, j + 1, line))
            i = j + 1
            continue
        if c.isalpha() or c == "_":
            j = i
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            toks.append(Tok("ident", src[i:j], i, j, line))
            i = j
            continue
        if c.isdigit():
            m = NUM_RE.match(src, i)
            toks.append(Tok("num", m.group(0), i, m.end(), line))
            i = m.end()
            continue
        for p in PUNCT:
            if src.startswith(p, i):
                toks.append(Tok("punct", p, i, i + len(p), line))
                i += len(p)
                break
        else:
            i += 1
    return toks


# ---------------------------------------------------------------------------- mutants

@dataclass
class Mutant:
    id: str
    file: str
    line: int
    func: str
    op: str
    start: int
    end: int
    orig: str
    repl: str


def is_type_word(t: Tok | None) -> bool:
    if t is None or t.kind != "ident":
        return False
    w = t.text
    return w in TYPE_WORDS or w.endswith("_t") or (w[0].isupper() and any(ch.islower() for ch in w))


def is_operand_end(t: Tok | None) -> bool:
    """The token can end an operand, so a following +-*& is binary."""
    if t is None:
        return False
    if t.kind in ("num", "str", "chr"):
        return True
    if t.kind == "ident":
        return t.text not in UNARY_CONTEXT and not is_type_word(t)
    return t.text in (")", "]")


def match_paren(toks: list[Tok], i: int) -> int:
    """Index of the token closing the bracket at toks[i]."""
    pairs = {"(": ")", "[": "]", "{": "}"}
    open_, close = toks[i].text, pairs[toks[i].text]
    depth = 0
    for j in range(i, len(toks)):
        if toks[j].kind != "punct":
            continue
        if toks[j].text == open_:
            depth += 1
        elif toks[j].text == close:
            depth -= 1
            if depth == 0:
                return j
    return len(toks) - 1


def constant_groups(src_root: Path) -> dict[str, list[str]]:
    """Named constants that may be swapped with each other: name -> its group, in definition order."""
    families = [
        ("FILTER_ACT_", r"FILTER_ACT_(ALLOW|DROP|FORWARD)$"),
        ("FILTER_ROUTE_", r"FILTER_ROUTE_(FLOOD|DIRECT)$"),
        ("FILTER_PATH_", r"FILTER_PATH_(ANY|FIRST|LAST)$"),
        ("FILTER_CHANFLG_", r"FILTER_CHANFLG_\w+$"),
        ("FILTER_IV_", r"FILTER_IV_\w+$"),
        ("FILTER_TYPE_", r"FILTER_TYPE_(?!BIT|MASK_ALL)\w+$"),
        ("PAYLOAD_TYPE_", r"PAYLOAD_TYPE_\w+$"),
        ("ROUTE_TYPE_", r"ROUTE_TYPE_\w+$"),
        ("LEN", r"FILTER_(SENDER|TEXT|REGIONS|CHAN_NAME|CHAN_SECRET)_LEN$"),
        ("CAP", r"FILTER_(MAX_RULES|MAX_CHANNELS|ADVERT_BUCKET_BYTES|DEADPAIR_SLOTS)$"),
        ("R_", r"R_[A-Z_]+$"),
        ("C_", r"C_[A-Z_]+$"),
    ]
    names: list[str] = []
    for rel in ("zephcore/filter/FilterRule.h", "zephcore/filter/FilterConfig.h", "zephcore/filter/FilterCodec.cpp",
                "zephcore/include/mesh/Packet.h"):
        path = src_root / rel
        if path.is_file():
            for m in re.finditer(r"^\s*#\s*define\s+([A-Z_][A-Z0-9_]*)\b", path.read_text(errors="replace"), re.M):
                if m.group(1) not in names:
                    names.append(m.group(1))
    groups: dict[str, list[str]] = {}
    for _, pattern in families:
        members = [nm for nm in names if re.match(pattern, nm)]
        if len(members) > 1:
            for nm in members:
                groups.setdefault(nm, members)
    return groups


def function_spans(toks: list[Tok]) -> list[tuple[int, int, str]]:
    """(first token, last token, name) of each function body, methods named Class::name."""
    spans = []
    classes: list[tuple[int, str]] = []   # (closing index, name)
    i = 0
    while i < len(toks):
        t = toks[i]
        while classes and i > classes[-1][0]:
            classes.pop()
        if t.kind == "ident" and t.text in ("class", "struct") and i + 2 < len(toks):
            j = i + 1
            while j < len(toks) and toks[j].text not in ("{", ";"):
                j += 1
            if j < len(toks) and toks[j].text == "{":
                names = [toks[k].text for k in range(i + 1, j) if toks[k].kind == "ident"]
                if toks[i + 1].kind == "ident" and i + 3 < j and toks[i + 2].text == "::":
                    names = [toks[i + 1].text + "::" + toks[i + 3].text]
                classes.append((match_paren(toks, j), names[0] if names else "?"))
                i = j + 1
                continue
        if t.text == "{" and t.kind == "punct":
            j = i - 1
            while j >= 0 and toks[j].kind == "ident" and toks[j].text in ("const", "override", "noexcept"):
                j -= 1
            # constructor initializer lists: skip back over ": a(b), c(d)"
            k = j
            while k >= 0 and toks[k].text == ")":
                op = k
                depth = 0
                while op >= 0:
                    if toks[op].text == ")":
                        depth += 1
                    elif toks[op].text == "(":
                        depth -= 1
                        if depth == 0:
                            break
                    op -= 1
                if op > 0 and toks[op - 1].kind == "ident" and op > 1 and toks[op - 2].text in (":", ","):
                    k = op - 3
                    continue
                if op > 0 and toks[op - 1].text in ("PRINTF_LIKE", "__attribute__"):
                    k = op - 2
                    continue
                if op > 0 and toks[op - 1].kind == "ident":
                    name = toks[op - 1].text
                    if op > 2 and toks[op - 2].text == "::":
                        name = toks[op - 3].text + "::" + name
                    elif classes:
                        name = classes[-1][1] + "::" + name
                    if name not in ("if", "while", "for", "switch"):
                        end = match_paren(toks, i)
                        spans.append((i, end, name))
                        i = end + 1
                        break
                break
            else:
                pass
            if spans and spans[-1][0] == i:
                continue
        i += 1
    return spans


def generate(src: str, rel: str, groups: dict[str, list[str]]) -> list[Mutant]:
    """Every mutant of one source file, in source order."""
    toks = lex(src)
    funcs = function_spans(toks)
    func_of = {}
    bool_func = set()
    for a, b, name in funcs:
        for k in range(a, b + 1):
            func_of[k] = name
        # return type: the tokens before the name on the same declaration
        j = a - 1
        while j >= 0 and toks[j].text != "(":
            j -= 1
        decl_start = j
        while decl_start > 0 and toks[decl_start - 1].text not in (";", "}", "{") and toks[decl_start - 1].kind != "pp":
            decl_start -= 1
        if any(toks[k].text == "bool" for k in range(decl_start, j)):
            bool_func.add(name)
    lines = src.split("\n")
    out: list[Mutant] = []
    short = SHORT.get(Path(rel).name, Path(rel).stem)

    def add(op: str, tok_a: Tok, tok_b: Tok, repl: str, idx: int):
        start, end = tok_a.start, tok_b.end
        orig = src[start:end]
        if orig == repl:
            return
        key = f"{rel}|{start}|{end}|{orig}|{repl}".encode()
        mid = f"{short}-{hashlib.sha1(key).hexdigest()[:8]}"
        out.append(Mutant(mid, rel, tok_a.line, func_of.get(idx, ""), op, start, end, orig, repl))

    skip_until = -1
    in_attr_until = -1
    stmt_start = True
    i = 0
    while i < len(toks):
        t = toks[i]
        prev = toks[i - 1] if i > 0 else None
        nxt = toks[i + 1] if i + 1 < len(toks) else None
        if i <= skip_until:
            i += 1
            continue
        if t.kind == "pp":
            m = re.match(r"(\s*#\s*define\s+[A-Z_][A-Z0-9_]*\s+\(?)(\d+)([uU]?)(\)?\s*)$", t.text)
            if m:
                v = int(m.group(2))
                base = t.start + len(m.group(1))
                for nv in (v + 1, v - 1):
                    if nv >= 0:
                        fake = Tok("num", m.group(2), base, base + len(m.group(2)), t.line)
                        add("const", fake, fake, str(nv), i)
            stmt_start = True
            i += 1
            continue
        # never mutate these
        if t.kind == "ident" and t.text in ("static_assert", "PRINTF_LIKE", "__attribute__", "va_start", "va_end"):
            j = i + 1
            if j < len(toks) and toks[j].text == "(":
                skip_until = match_paren(toks, j)
                if t.text == "static_assert" and skip_until + 1 < len(toks) and toks[skip_until + 1].text == ";":
                    skip_until += 1
            i += 1
            continue
        if t.kind == "ident" and t.text in ("if", "while") and nxt is not None and nxt.text == "(":
            close = match_paren(toks, i + 1)
            if close > i + 2:
                a, b = toks[i + 2], toks[close - 1]
                cond = src[a.start:b.end]
                add("cond-neg", a, b, f"!({cond})", i)
                add("cond-true", a, b, "true", i)
                add("cond-false", a, b, "false", i)
            stmt_start = False
            i += 2
            continue
        if t.kind == "ident" and t.text == "for" and nxt is not None and nxt.text == "(":
            close = match_paren(toks, i + 1)
            semis = [k for k in range(i + 2, close) if toks[k].text == ";"]
            if len(semis) == 2 and semis[1] > semis[0] + 1:
                add("cond-false", toks[semis[0] + 1], toks[semis[1] - 1], "false", i)
            stmt_start = False
            i += 2
            continue
        # statement deletion
        if stmt_start and func_of.get(i):
            end = i
            depth = 0
            while end < len(toks):
                x = toks[end].text
                if x in ("(", "[", "{"):
                    depth += 1
                elif x in (")", "]", "}"):
                    depth -= 1
                    if depth < 0:
                        break
                elif x == ";" and depth == 0:
                    break
                end += 1
            if end < len(toks) and toks[end].text == ";":
                first = t.text
                second = nxt.text if nxt else ""
                if first in ("break", "continue") and end == i + 1:
                    add("stmt-del", t, toks[end], ";", i)
                elif first == "return" and end == i + 1:
                    add("stmt-del", t, toks[end], ";", i)
                elif first == "return" and end > i + 1:
                    expr = src[toks[i + 1].start:toks[end - 1].end]
                    name = func_of.get(i, "")
                    if expr not in ("true", "false"):
                        if name in bool_func:
                            add("return", toks[i + 1], toks[end - 1], f"!({expr})", i)
                        elif not re.fullmatch(r"-?\d+", expr):
                            add("return", toks[i + 1], toks[end - 1], "0", i)
                elif t.kind == "ident" and (second in ("=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<=", ">>=",
                                                       "(", ".", "->", "[", "++", "--")) and not is_type_word(t) \
                        and first not in ("return", "case", "default", "goto", "else", "do", "sizeof"):
                    add("stmt-del", t, toks[end], ";", i)
                elif t.text in ("++", "--") or (t.text == "*" and nxt is not None and nxt.kind == "ident"):
                    add("stmt-del", t, toks[end], ";", i)
        stmt_start = t.text in (";", "{", "}") or (t.kind == "ident" and t.text in ("else", "do")) or \
            (t.text == ":" and prev is not None and (prev.text == "default" or (i > 1 and toks[i - 2].text == "case")))
        if t.text == ")":
            # end of an if/while/for header: a statement follows
            depth = 0
            k = i
            while k >= 0:
                if toks[k].text == ")":
                    depth += 1
                elif toks[k].text == "(":
                    depth -= 1
                    if depth == 0:
                        break
                k -= 1
            if k > 0 and toks[k - 1].text in ("if", "while", "for", "switch"):
                stmt_start = True

        if t.kind == "num":
            m = NUM_RE.fullmatch(t.text)
            if m and not (prev is not None and prev.text in (".",)):
                body, suffix = m.group(1), m.group(2)
                if body.lower().startswith("0x"):
                    v = int(body, 16)
                    width = len(body) - 2
                    for nv in (v + 1, v - 1):
                        if nv >= 0:
                            add("const", t, t, f"0x{nv:0{width}X}{suffix}" if body[2:].isupper() or not
                                any(ch.isalpha() for ch in body[2:]) else f"0x{nv:0{width}x}{suffix}", i)
                elif "." in body or "e" in body.lower():
                    v = float(body)
                    for nv in (v + 1, v - 1):
                        add("const", t, t, f"{nv!r}{suffix}", i)
                else:
                    v = int(body)
                    for nv in (v + 1, v - 1):
                        if nv >= 0:
                            add("const", t, t, f"{nv}{suffix}", i)
        if func_of.get(i) is None and not (t.kind == "num"):
            i += 1
            continue
        if t.kind == "ident":
            if t.text in ("true", "false"):
                add("bool", t, t, "false" if t.text == "true" else "true", i)
            elif t.text in groups and not (prev is not None and prev.text in (".", "->", "::")):
                members = groups[t.text]
                k = members.index(t.text)
                alts = {members[(k + 1) % len(members)], members[(k - 1) % len(members)]} - {t.text}
                for alt in sorted(alts):
                    add("name-swap", t, t, alt, i)
        elif t.kind == "punct":
            x = t.text
            binary = is_operand_end(prev)
            ror = {"<": ["<=", ">="], "<=": ["<", ">"], ">": [">=", "<="], ">=": [">", "<"],
                   "==": ["!="], "!=": ["=="]}
            if x in ror:
                for r in ror[x]:
                    add("ror", t, t, r, i)
            elif x in ("&&", "||"):
                add("lor", t, t, "||" if x == "&&" else "&&", i)
            elif x == "!" and nxt is not None:
                add("not-del", t, t, "", i)
            elif x == "~":
                add("bit-not-del", t, t, "", i)
            elif x in ("++", "--"):
                add("aor", t, t, "--" if x == "++" else "++", i)
            elif x in ("+=", "-=", "*=", "/=", "|=", "&=", "^=", "<<=", ">>="):
                swap = {"+=": "-=", "-=": "+=", "*=": "/=", "/=": "*=", "|=": "&=", "&=": "|=", "^=": "|=",
                        "<<=": ">>=", ">>=": "<<="}
                add("aor" if x in ("+=", "-=", "*=", "/=") else "bor", t, t, swap[x], i)
                if x in ("+=", "-=", "|=", "&=", "^="):
                    add("aor-assign", t, t, "=", i)
            elif x in ("<<", ">>"):
                add("shift", t, t, ">>" if x == "<<" else "<<", i)
            elif binary and x in ("+", "-", "*", "/", "%"):
                if x == "*" and not (nxt is not None and (nxt.kind in ("num", "ident") or nxt.text == "(")):
                    pass
                else:
                    swap = {"+": ["-"], "-": ["+"], "*": ["/"], "/": ["*"], "%": ["/", "*"]}
                    for r in swap[x]:
                        add("aor", t, t, r, i)
            elif binary and x in ("&", "|", "^"):
                swap = {"&": ["|", "^"], "|": ["&", "^"], "^": ["|", "&"]}
                for r in swap[x]:
                    add("bor", t, t, r, i)
            elif not binary and x == "-" and nxt is not None and nxt.kind in ("num", "ident", "punct"):
                add("neg-del", t, t, "", i)
        i += 1
    # a mutant identical to another (same span and text) is listed once
    seen, unique = set(), []
    for mu in out:
        if mu.id not in seen:
            seen.add(mu.id)
            unique.append(mu)
    return unique


def apply(src: str, mu: Mutant) -> str:
    return src[:mu.start] + mu.repl + src[mu.end:]


def line_text(src: str, offset: int) -> str:
    a = src.rfind("\n", 0, offset) + 1
    b = src.find("\n", offset)
    return src[a:b if b >= 0 else len(src)].strip()


# ---------------------------------------------------------------------------- tree, build, cases

def area_table(cmake: Path) -> tuple[list[str], dict[str, list[str]]]:
    text = cmake.read_text()
    areas = re.search(r"^set\(FILTER_AREAS\s+([^)]*)\)", text, re.M).group(1).split()
    raw = {m.group(1): m.group(2).split() for m in re.finditer(r"^set\(AREA_FILTER_(\w+)\s*([^)]*)\)", text, re.M)}

    def resolve(area, seen=()):
        files = []
        for item in raw.get(area, []):
            m = re.fullmatch(r"\$\{AREA_FILTER_(\w+)\}", item)
            if m:
                files += resolve(m.group(1), seen + (area,))
            elif item.startswith('"'):
                continue
            else:
                files.append(item)
        return files
    return areas, {a: resolve(a) for a in areas}


def affected_areas(rel: str, areas: list[str], table: dict[str, list[str]]) -> list[str]:
    name = Path(rel).name
    if name.endswith(".h"):
        return [a for a in areas if table.get(a)]
    return [a for a in areas if name in table.get(a, [])]


def load_cases(tree: Path) -> dict[str, list[dict]]:
    cases: dict[str, list[dict]] = {}
    for path in sorted((tree / FILTER_REL / "tests" / "catalog.d").glob("*.json")):
        data = json.loads(path.read_text())
        cases[path.stem] = [dict(c, area=path.stem) for c in data["cases"]]
    return cases


def tool_paths() -> dict:
    found = {n: shutil.which(n) for n in ("cmake", "ninja")}
    missing = [n for n, p in found.items() if not p]
    if missing:
        sys.exit("not found on PATH: " + ", ".join(missing))
    cxx = os.environ.get("CXX") or next((shutil.which(c) for c in ("c++", "clang++", "g++") if shutil.which(c)), None)
    cc = os.environ.get("CC") or next((shutil.which(c) for c in ("cc", "clang", "gcc") if shutil.which(c)), None)
    return {"cmake": found["cmake"], "ninja": found["ninja"], "cxx": str(Path(cxx).absolute()),
            "cc": str(Path(cc).absolute()) if cc else None}


def copy_tree(src_root: Path, dst: Path):
    """zephcore/ and tests/ only; build output is not copied."""
    dst.mkdir(parents=True, exist_ok=True)
    for part in ("zephcore", "tests"):
        target = dst / part
        if target.exists():
            shutil.rmtree(target)
        shutil.copytree(src_root / part, target, symlinks=True,
                        ignore=shutil.ignore_patterns("__pycache__", "build-filter-tests", ".git"))


def allow_warnings(tree: Path):
    """A mutant that only adds a warning (an unused variable) must still build: drop the production
    sources' -Werror in this private copy."""
    cmake = tree / FILTER_REL / "tests" / "CMakeLists.txt"
    text = cmake.read_text()
    cmake.write_text(text.replace("COMPILE_OPTIONS -Werror", "COMPILE_OPTIONS -Wno-error"))


class Worker:
    def __init__(self, idx: int, root: Path, tools: dict, sanitize: bool, capacity: tuple | None):
        self.idx = idx
        self.root = root
        self.tree = root / "tree"
        self.build = root / "build"
        self.tools = tools
        self.sanitize = sanitize
        self.capacity = capacity
        self.originals: dict[str, str] = {}
        self.dirty: str | None = None

    def configure(self) -> dict:
        caps = ("",) * len(caplib.NAMES) if self.capacity is None else tuple(map(str, self.capacity))
        cmd = [self.tools["cmake"], "-S", self.tree / FILTER_REL / "tests", "-B", self.build, "-G", "Ninja",
               "-DCMAKE_BUILD_TYPE=Debug", f"-DCMAKE_MAKE_PROGRAM={self.tools['ninja']}",
               f"-DCMAKE_CXX_COMPILER={self.tools['cxx']}",
               f"-DFILTER_TEST_SANITIZERS={'ON' if self.sanitize else 'OFF'}",
               f"-DFILTER_TEST_MAX_RULES={caps[0]}", f"-DFILTER_TEST_MAX_CHANNELS={caps[1]}",
               f"-DFILTER_TEST_ADVERT_BUCKET_BYTES={caps[2]}", f"-DFILTER_TEST_DEADPAIR_SLOTS={caps[3]}",
               f"-DFILTER_TEST_SPAM={caps[4]}",
               f"-DFILTER_TEST_SMALL_CAPACITY={caplib.text(caplib.PRESETS['small'])}"]
        if self.tools["cc"]:
            cmd.append(f"-DCMAKE_C_COMPILER={self.tools['cc']}")
        p = subprocess.run([str(c) for c in cmd], capture_output=True, text=True)
        if p.returncode != 0:
            raise RuntimeError(f"configure failed in {self.build}:\n{p.stdout[-3000:]}{p.stderr[-3000:]}")
        return json.loads((self.build / "filter_areas.json").read_text())

    def build_targets(self, targets: list[str], timeout=BUILD_TIMEOUT) -> tuple[bool, str]:
        cmd = [self.tools["ninja"], "-C", str(self.build)] + [f"filter_{t}" for t in targets]
        try:
            p = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
        except subprocess.TimeoutExpired:
            return False, "build timed out"
        return p.returncode == 0, (p.stdout + p.stderr)[-2000:]

    def write(self, rel: str, text: str):
        path = self.tree / rel
        if rel not in self.originals:
            self.originals[rel] = path.read_text()
        path.write_text(text)

    def restore(self, rel: str):
        if rel in self.originals:
            (self.tree / rel).write_text(self.originals[rel])

    def run_case(self, case: dict, timeout: float, env) -> tuple[str, str]:
        exe = self.build / f"filter_{case['area']}"
        try:
            p = subprocess.run([str(exe), "--case", case["id"]], capture_output=True, text=True, errors="replace",
                               timeout=timeout, env=env, cwd=self.tree)
        except subprocess.TimeoutExpired:
            return "timeout", f"timed out after {timeout:.0f} s"
        if p.returncode != 0:
            return "fail", (p.stderr + p.stdout).strip()[-300:]
        if p.stdout.strip() != f"PASS {case['id']}":
            return "fail", "no PASS marker: " + p.stdout.strip()[:200]
        return "pass", ""


def test_env(sanitize: bool) -> dict:
    env = os.environ.copy()
    if sanitize:
        env.setdefault("ASAN_OPTIONS", "halt_on_error=1:abort_on_error=0")
        env.setdefault("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
        env.setdefault("MallocNanoZone", "0")
    return env


# ---------------------------------------------------------------------------- driver

def parse_capacity(text: str | None):
    """None for the default (FilterConfig.h's fallbacks), else the five numbers of capacity.py."""
    try:
        caps = caplib.parse(text or "default")
    except ValueError as exc:
        sys.exit(f"--capacity: {exc}")
    return None if caps == caplib.DEFAULT else caps


def select_mutants(all_mutants: list[Mutant], args) -> list[Mutant]:
    chosen: dict[str, Mutant] = {}
    by_file: dict[str, list[Mutant]] = {}
    for mu in all_mutants:
        by_file.setdefault(mu.file, []).append(mu)
    rng = random.Random(args.seed)
    for rel, mus in by_file.items():
        if args.sample and args.sample < len(mus):
            for mu in rng.sample(mus, args.sample):
                chosen[mu.id] = mu
        else:
            for mu in mus:
                chosen[mu.id] = mu
        if args.functions:
            fre = re.compile(args.functions)
            for mu in mus:
                if fre.search(mu.func):
                    chosen[mu.id] = mu
    if args.ids:
        wanted = set(args.ids.split(","))
        chosen = {k: v for k, v in chosen.items() if k in wanted}
    if args.only_survivors:
        prev = {r["id"] for r in read_results(Path(args.only_survivors)) if r["status"] == "survived"}
        chosen = {k: v for k, v in chosen.items() if k in prev}
    order = {mu.id: n for n, mu in enumerate(all_mutants)}
    return sorted(chosen.values(), key=lambda m: order[m.id])


def read_results(path: Path) -> list[dict]:
    if not path.is_file():
        return []
    out = {}
    for line in path.read_text().splitlines():
        if line.strip():
            r = json.loads(line)
            out[r["id"]] = r
    return list(out.values())


def write_report(out_dir: Path, mutants: list[Mutant], results: list[dict], sources: dict[str, str],
                 hashes: dict[str, str]):
    by_id = {r["id"]: r for r in results if r.get("source_sha256") == hashes.get(r["file"])}
    lines = ["# Mutation report", ""]
    lines.append("| File | sha256 | Generated | Run | Invalid | Killed | Survived | Score |")
    lines.append("|---|---|---:|---:|---:|---:|---:|---:|")
    totals = [0, 0, 0, 0, 0]
    files = sorted({m.file for m in mutants}, key=lambda f: DEFAULT_FILES.index(Path(f).name)
                   if Path(f).name in DEFAULT_FILES else 99)
    for rel in files:
        mus = [m for m in mutants if m.file == rel]
        rs = [by_id[m.id] for m in mus if m.id in by_id]
        inv = sum(r["status"] == "invalid" for r in rs)
        kil = sum(r["status"] == "killed" for r in rs)
        sur = sum(r["status"] == "survived" for r in rs)
        score = f"{100.0 * kil / (kil + sur):.1f}%" if kil + sur else "-"
        lines.append(f"| {rel} | {hashes[rel][:12]} | {len(mus)} | {len(rs)} | {inv} | {kil} | {sur} | {score} |")
        for k, v in enumerate((len(mus), len(rs), inv, kil, sur)):
            totals[k] += v
    score = f"{100.0 * totals[3] / (totals[3] + totals[4]):.1f}%" if totals[3] + totals[4] else "-"
    lines.append(f"| total | | {totals[0]} | {totals[1]} | {totals[2]} | {totals[3]} | {totals[4]} | {score} |")
    lines += ["", "Score = killed / (killed + survived). Invalid mutants (build failed) are not counted.", ""]
    lines += ["## Survivors", ""]
    for rel in files:
        src = sources[rel]
        surv = [m for m in mutants if m.file == rel and by_id.get(m.id, {}).get("status") == "survived"]
        if not surv:
            continue
        lines += [f"### {rel}", ""]
        for m in surv:
            before = line_text(src, m.start)
            after = line_text(apply(src, m), m.start)
            lines.append(f"- `{m.id}` {rel}:{m.line} `{m.func}` [{m.op}] `{m.orig}` -> `{m.repl or '(deleted)'}`")
            lines.append(f"  - before: `{before}`")
            lines.append(f"  - after:  `{after}`")
        lines.append("")
    (out_dir / "report.md").write_text("\n".join(lines) + "\n")
    surv_json = [dict(asdict(m), before=line_text(sources[m.file], m.start),
                      after=line_text(apply(sources[m.file], m), m.start))
                 for m in mutants if by_id.get(m.id, {}).get("status") == "survived"]
    (out_dir / "survivors.json").write_text(json.dumps(surv_json, indent=1) + "\n")
    return totals


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("files", nargs="*", help="Production files in zephcore/filter/ (default: the seven host-built .cpp)")
    ap.add_argument("--source", default=str(ROOT), help="Tree to copy zephcore/ and tests/ from (default: this repo)")
    ap.add_argument("--work", default=str(ROOT / "build-filter-tests" / "mutation"),
                    help="Work directory: worker copies, results.jsonl, report.md")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 2), help="Parallel workers")
    ap.add_argument("--seed", type=int, default=1, help="Sampling seed")
    ap.add_argument("--sample", type=int, default=0, help="Uniform sample of N mutants per file (0: all)")
    ap.add_argument("--functions", help="Regex: also run every mutant in functions whose name matches")
    ap.add_argument("--ids", help="Comma-separated mutant IDs to run")
    ap.add_argument("--only-survivors", metavar="RESULTS", help="Only mutants that survived in this results.jsonl")
    ap.add_argument("--sanitize", action="store_true", help="Build with ASan + UBSan")
    ap.add_argument("--capacity", help=caplib.HELP)
    ap.add_argument("--list", action="store_true", help="Print the mutants and exit")
    ap.add_argument("--report-only", action="store_true", help="Rewrite report.md from results.jsonl and exit")
    ap.add_argument("--fresh", action="store_true", help="Ignore earlier results (default: resume)")
    args = ap.parse_args(argv)

    source = Path(args.source).resolve()
    work = Path(args.work).resolve()
    if work == source or source in work.parents and not str(work).startswith(str(source / "build-filter-tests")):
        sys.exit("--work must be outside the source tree (or under its build-filter-tests/)")
    files = args.files or DEFAULT_FILES
    rels = [f if f.startswith(FILTER_REL) else f"{FILTER_REL}/{f}" for f in files]
    capacity = parse_capacity(args.capacity)

    # Mutants are generated from a snapshot of the source files, so a concurrent edit cannot mix in.
    sources = {rel: (source / rel).read_text() for rel in rels}
    hashes = {rel: hashlib.sha256(text.encode()).hexdigest() for rel, text in sources.items()}
    groups = constant_groups(source)
    all_mutants = [mu for rel in rels for mu in generate(sources[rel], rel, groups)]
    mutants = select_mutants(all_mutants, args)

    if args.list:
        for mu in mutants:
            print(f"{mu.id}\t{mu.file}:{mu.line}\t{mu.func}\t{mu.op}\t{mu.orig!r} -> {mu.repl!r}")
        print(f"{len(mutants)} mutants ({len(all_mutants)} generated)", file=sys.stderr)
        return 0

    work.mkdir(parents=True, exist_ok=True)
    results_path = work / "results.jsonl"
    if args.fresh and results_path.exists():
        results_path.rename(work / f"results.{int(time.time())}.jsonl")
    (work / "mutants.json").write_text(json.dumps([asdict(m) for m in all_mutants], indent=0) + "\n")
    done = {r["id"]: r for r in read_results(results_path) if r.get("source_sha256") == hashes.get(r["file"])}
    if args.report_only:
        totals = write_report(work, mutants, list(done.values()), sources, hashes)
        print(f"report: {work / 'report.md'} ({totals})")
        return 0
    todo = [m for m in mutants if m.id not in done]
    print(f"{len(all_mutants)} mutants generated, {len(mutants)} selected, {len(done)} already done, "
          f"{len(todo)} to run", flush=True)

    tools = tool_paths()
    env = test_env(args.sanitize)
    snapshot = work / "snapshot"
    copy_tree(source, snapshot)
    for rel, text in sources.items():
        (snapshot / rel).write_text(text)
    areas, table = area_table(snapshot / FILTER_REL / "tests" / "CMakeLists.txt")
    catalog = load_cases(snapshot)

    jobs = max(1, min(args.jobs, len(todo))) if todo else 1
    workers = []
    for k in range(jobs):
        w = Worker(k, work / f"w{k:02d}", tools, args.sanitize, capacity)
        if (w.tree / "zephcore").exists():
            shutil.rmtree(w.tree)
        copy_tree(snapshot, w.tree)
        allow_warnings(w.tree)
        workers.append(w)
    manifests = {}

    def prepare(w):
        manifests[w.idx] = w.configure()
        built = [a for a, info in manifests[w.idx]["areas"].items() if info["status"] == "built"]
        ok, log = w.build_targets(built, timeout=1800)
        if not ok:
            raise RuntimeError(f"baseline build failed in {w.build}:\n{log}")

    threads = [threading.Thread(target=prepare, args=(w,)) for w in workers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if len(manifests) != len(workers):
        return 1
    manifest = manifests[0]["areas"]
    built = {a for a, info in manifest.items() if info["status"] == "built"}

    def cases_for(rel: str) -> list[dict]:
        out = []
        for area in affected_areas(rel, areas, table):
            if area not in built:
                continue
            compiled = {Path(t).name for t in manifest[area]["tests"]}
            out += [c for c in catalog.get(area, []) if Path(c["source"]).name in compiled]
        return out

    # Baseline: every case of every affected area passes, timed for the per-case timeout.
    base_time: dict[str, float] = {}
    needed = {c["id"]: c for rel in rels for c in cases_for(rel)}
    print(f"baseline: {len(needed)} cases", flush=True)
    for case in needed.values():
        t0 = time.monotonic()
        status, detail = workers[0].run_case(case, 300, env)
        base_time[case["id"]] = time.monotonic() - t0
        if status != "pass":
            print(f"baseline failure: {case['id']}: {detail}", file=sys.stderr)
            return 1

    kills: dict[str, int] = {}
    lock = threading.Lock()
    q: queue.Queue = queue.Queue()
    for mu in todo:
        q.put(mu)
    counters = {"killed": 0, "survived": 0, "invalid": 0}
    started = time.monotonic()
    total = len(todo)

    def run_one(w: Worker, mu: Mutant) -> dict:
        rel = mu.file
        if w.dirty and w.dirty != rel:
            w.restore(w.dirty)
        w.write(rel, apply(sources[rel], mu))
        w.dirty = rel
        areas_here = [a for a in affected_areas(rel, areas, table) if a in built]
        t0 = time.monotonic()
        ok, log = w.build_targets(areas_here)
        res = {"id": mu.id, "file": rel, "line": mu.line, "func": mu.func, "op": mu.op, "orig": mu.orig,
               "repl": mu.repl, "source_sha256": hashes[rel], "sanitize": args.sanitize,
               "capacity": capacity, "build_s": round(time.monotonic() - t0, 2)}
        if not ok:
            res.update(status="invalid", detail=log[-600:])
            return res
        cases = cases_for(rel)
        with lock:
            cases.sort(key=lambda c: (-kills.get(c["id"], 0), base_time.get(c["id"], 0)))
        for case in cases:
            timeout = max(CASE_TIMEOUT_MIN, CASE_TIMEOUT_FACTOR * base_time.get(case["id"], 1.0))
            status, detail = w.run_case(case, timeout, env)
            if status != "pass":
                res.update(status="killed", killer=case["id"], how=status, detail=detail[-300:])
                with lock:
                    kills[case["id"]] = kills.get(case["id"], 0) + 1
                return res
        res.update(status="survived")
        return res

    def loop(w: Worker):
        while True:
            try:
                mu = q.get_nowait()
            except queue.Empty:
                break
            try:
                res = run_one(w, mu)
            except Exception as exc:   # keep the run going; the mutant stays undone
                print(f"worker {w.idx}: {mu.id}: {exc}", file=sys.stderr, flush=True)
                continue
            with lock:
                counters[res["status"]] += 1
                with open(results_path, "a") as fh:
                    fh.write(json.dumps(res) + "\n")
                n = sum(counters.values())
                if n % 25 == 0 or n == total:
                    rate = n / max(1e-6, time.monotonic() - started)
                    print(f"[{n}/{total}] killed {counters['killed']} survived {counters['survived']} "
                          f"invalid {counters['invalid']} ({rate:.2f}/s)", flush=True)
        if w.dirty:
            w.restore(w.dirty)

    threads = [threading.Thread(target=loop, args=(w,)) for w in workers]
    for t in threads:
        t.start()
    try:
        for t in threads:
            t.join()
    except KeyboardInterrupt:
        print("interrupted: results so far are kept; rerun to resume", file=sys.stderr)
        return 130
    done = {r["id"]: r for r in read_results(results_path) if r.get("source_sha256") == hashes.get(r["file"])}
    totals = write_report(work, mutants, list(done.values()), sources, hashes)
    print(f"report: {work / 'report.md'}  generated {totals[0]}, run {totals[1]}, invalid {totals[2]}, "
          f"killed {totals[3]}, survived {totals[4]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
