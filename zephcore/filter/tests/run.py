#!/usr/bin/env python3
"""Build and run the packet filter host tests (zephcore/filter/tests). Dependency-free.

Areas, their production sources and their test files are defined by CMakeLists.txt,
which writes filter_areas.json into the build directory; this runner reads it.
"""
from __future__ import annotations

import argparse
import contextlib
import fcntl
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import capacity as caplib

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
CATALOG_DIR = HERE / "catalog.d"
BUILD_ROOT = ROOT / "build-filter-tests"
ID_RE = re.compile(r"^FILT-([A-Z0-9]+)-(\d{3})$")
AREA_RE = re.compile(r"^[a-z0-9]+$")
# Per-case hang detector: a sanitized build runs several times slower.
CASE_TIMEOUT = 10
SANITIZED_CASE_TIMEOUT = 60
LIST_TIMEOUT = 30
CONFIGURE_TIMEOUT = 300
BUILD_TIMEOUT = 1200
DEFAULT_CAPACITY = caplib.DEFAULT


class UsageError(Exception):
    """Bad arguments, catalogs or selection: exit 2."""


def parse_capacity(text: str) -> tuple[int, ...]:
    try:
        return caplib.parse(text)
    except ValueError as exc:
        raise UsageError(f"--capacity: {exc}") from exc


def rel(path: Path) -> str:
    try:
        return path.resolve().relative_to(ROOT).as_posix()
    except ValueError:
        return str(path)


# ---- catalogs ---------------------------------------------------------------

def load_catalogs() -> dict[str, list[dict]]:
    """Every catalog.d/<area>.json, validated; IDs unique across areas."""
    catalogs: dict[str, list[dict]] = {}
    seen: dict[str, str] = {}
    for path in sorted(CATALOG_DIR.glob("*.json")):
        area = path.stem
        where = rel(path)
        if not AREA_RE.match(area):
            raise UsageError(f"{where}: area names are lower-case letters and digits")
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise UsageError(f"{where}: {exc}") from exc
        cases = data.get("cases") if isinstance(data, dict) else None
        if data.get("schema_version") != 1 or not isinstance(cases, list) or not cases:
            raise UsageError(f"{where}: needs \"schema_version\": 1 and a non-empty \"cases\" list")
        source_prefix = f"{rel(HERE)}/unit/{area}_"
        for case in cases:
            if not isinstance(case, dict) or not all(
                    isinstance(case.get(k), str) and case[k] for k in ("id", "name", "source")):
                raise UsageError(f"{where}: every case needs non-empty string id, name and source")
            cid, name, source = case["id"], case["name"], case["source"]
            m = ID_RE.match(cid)
            if not m or m.group(1) != area.upper():
                raise UsageError(f"{where}: {cid!r} is not FILT-{area.upper()}-NNN")
            if cid in seen:
                raise UsageError(f"{where}: duplicate case ID {cid} (also in {seen[cid]})")
            if any(c in name for c in "\t\r\n"):
                raise UsageError(f"{where}: {cid} name contains a tab or newline")
            if not (source.startswith(source_prefix) and source.endswith(".cpp")):
                raise UsageError(f"{where}: {cid} source must be {source_prefix}*.cpp, got {source!r}")
            if not (ROOT / source).is_file():
                raise UsageError(f"{where}: {cid} source {source} does not exist")
            seen[cid] = where
        catalogs[area] = [{**case, "area": area} for case in cases]
    return catalogs


# ---- tools ------------------------------------------------------------------

def sibling_c_compiler(cxx: str, given: str) -> str | None:
    """The C compiler of the same family and version (monocypher is C); None lets CMake choose."""
    for name in (Path(cxx).name, Path(given).name):
        for cpp, c in (("clang++", "clang"), ("g++", "gcc"), ("c++", "cc")):
            if cpp in name:
                candidate = Path(cxx).with_name(name.replace(cpp, c))
                if candidate.is_file():
                    return str(candidate)
                found = shutil.which(name.replace(cpp, c))
                if found:
                    return str(Path(found).absolute())
                break
    return None


def find_tools() -> dict:
    found = {name: shutil.which(name) for name in ("cmake", "ninja")}
    missing = [name for name, path in found.items() if not path]
    if missing:
        raise UsageError("not found on PATH: " + ", ".join(missing)
                         + " (the filter host tests need CMake 3.20+ and Ninja on PATH)")

    # Absolute but not symlink-resolved: clang picks C++ mode from the name it is invoked by.
    def resolve(name):
        path = shutil.which(name)
        return str(Path(path).absolute()) if path else None

    cxx_env = os.environ.get("CXX")
    if cxx_env:
        cxx = resolve(cxx_env)
        if not cxx:
            raise UsageError(f"CXX={cxx_env!r} is not an executable")
    else:
        cxx = next((p for p in map(resolve, ("c++", "clang++", "g++")) if p), None)
        if not cxx:
            raise UsageError("no C++ compiler found; set CXX")
    cc_env = os.environ.get("CC")
    if cc_env:
        cc = resolve(cc_env)
        if not cc:
            raise UsageError(f"CC={cc_env!r} is not an executable")
    else:
        cc = sibling_c_compiler(cxx, cxx_env or cxx)
    version = subprocess.run([cxx, "--version"], capture_output=True, text=True, errors="replace")
    return {"cmake": found["cmake"], "ninja": found["ninja"], "cxx": cxx, "cc": cc,
            "compiler_version": version.stdout.strip() or version.stderr.strip()}


def test_environment(sanitize: bool) -> dict:
    env = os.environ.copy()
    if sanitize:
        asan = "halt_on_error=1:abort_on_error=0"
        if platform.system() == "Linux":
            asan += ":detect_leaks=1"
        env.setdefault("ASAN_OPTIONS", asan)
        env.setdefault("UBSAN_OPTIONS", "halt_on_error=1:print_stacktrace=1")
        if platform.system() == "Darwin":
            env.setdefault("MallocNanoZone", "0")
    return env


@contextlib.contextmanager
def build_lock(path: Path):
    """Exclusive lock around configure and build: concurrent runs share the build dir."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "a+") as handle:
        try:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            print(f"Waiting for {rel(path)} (another run is building)...", flush=True)
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def run_tool(cmd, timeout):
    try:
        proc = subprocess.run([str(c) for c in cmd], cwd=ROOT, capture_output=True, text=True,
                              errors="replace", timeout=timeout)
        return proc.returncode, proc.stdout + proc.stderr
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", "replace")
        return None, out + f"\ntimed out after {timeout} s"


def tail(text: str, lines: int = 80) -> str:
    parts = text.rstrip().splitlines()
    return "\n".join(parts[-lines:])


def cached_compiler(build: Path) -> str | None:
    cache = build / "CMakeCache.txt"
    if not cache.is_file():
        return None
    for line in cache.read_text(errors="replace").splitlines():
        if line.startswith("CMAKE_CXX_COMPILER:"):
            return line.split("=", 1)[1]
    return None


def configure(build: Path, tools: dict, sanitize: bool, capacity: tuple[int, ...]) -> dict:
    """Configure (always: cheap, and it refreshes the area manifest); returns the manifest."""
    previous = cached_compiler(build)
    if previous is not None and previous != tools["cxx"]:
        print(f"Compiler changed ({previous} -> {tools['cxx']}): clearing {rel(build)}", flush=True)
        shutil.rmtree(build)
    # The default build leaves the capacities to FilterConfig.h's fallbacks.
    caps = ("",) * len(capacity) if capacity == DEFAULT_CAPACITY else tuple(map(str, capacity))
    cmd = [tools["cmake"], "-S", HERE, "-B", build, "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Debug",
           f"-DCMAKE_MAKE_PROGRAM={tools['ninja']}", f"-DCMAKE_CXX_COMPILER={tools['cxx']}",
           f"-DFILTER_TEST_SANITIZERS={'ON' if sanitize else 'OFF'}",
           f"-DFILTER_TEST_MAX_RULES={caps[0]}", f"-DFILTER_TEST_MAX_CHANNELS={caps[1]}",
           f"-DFILTER_TEST_ADVERT_BUCKET_BYTES={caps[2]}", f"-DFILTER_TEST_DEADPAIR_SLOTS={caps[3]}",
           f"-DFILTER_TEST_SPAM={caps[4]}", f"-DFILTER_TEST_SMALL_CAPACITY={caplib.text(caplib.PRESETS['small'])}"]
    if tools["cc"]:
        cmd.append(f"-DCMAKE_C_COMPILER={tools['cc']}")
    code, out = run_tool(cmd, CONFIGURE_TIMEOUT)
    if code != 0:
        raise RuntimeError("CMake configure failed:\n" + tail(out))
    in_warning = False
    for line in out.splitlines():
        if line.startswith("CMake Warning"):
            in_warning = True
        elif in_warning and not line.startswith("  "):
            in_warning = False
        if in_warning or line.startswith("-- Area "):
            print(line, flush=True)
    return json.loads((build / "filter_areas.json").read_text(encoding="utf-8"))


# ---- running ----------------------------------------------------------------

def check_listing(exe: Path, expected: dict[str, str], env) -> str | None:
    """Compare the executable's --list with the catalog; None when they agree."""
    try:
        proc = subprocess.run([str(exe), "--list"], capture_output=True, text=True, errors="replace",
                              timeout=LIST_TIMEOUT, env=env, cwd=ROOT)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f"{exe.name} --list failed: {exc}"
    if proc.returncode != 0:
        return f"{exe.name} --list exited {proc.returncode}: {tail(proc.stderr + proc.stdout, 20)}"
    actual: dict[str, str] = {}
    duplicates = []
    for line in proc.stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 2 or not all(parts):
            return f"{exe.name} --list: malformed line {line!r}"
        if parts[0] in actual:
            duplicates.append(parts[0])
        actual[parts[0]] = parts[1]
    missing = sorted(expected.keys() - actual.keys())
    unexpected = sorted(actual.keys() - expected.keys())
    renamed = sorted(k for k in expected.keys() & actual.keys() if expected[k] != actual[k])
    if not (missing or unexpected or renamed or duplicates):
        return None
    lines = ["executable and catalog disagree:"]
    if missing:
        lines.append("  in catalog, not in executable: " + ", ".join(missing))
    if unexpected:
        lines.append("  in executable, not in catalog: " + ", ".join(unexpected))
    for k in renamed:
        lines.append(f"  {k} renamed: catalog {expected[k]!r}, executable {actual[k]!r}")
    if duplicates:
        lines.append("  duplicate in executable: " + ", ".join(sorted(set(duplicates))))
    return "\n".join(lines)


def run_case(exe: Path, case: dict, env, timeout: int) -> dict:
    started = time.monotonic()
    try:
        proc = subprocess.run([str(exe), "--case", case["id"]], capture_output=True, text=True,
                              errors="replace", timeout=timeout, env=env, cwd=ROOT)
    except subprocess.TimeoutExpired:
        return {"status": "ERROR", "detail": f"timed out after {timeout} s",
                "seconds": time.monotonic() - started}
    except OSError as exc:
        return {"status": "ERROR", "detail": str(exc), "seconds": time.monotonic() - started}
    seconds = time.monotonic() - started
    if proc.returncode != 0:
        how = (f"killed by signal {-proc.returncode}" if proc.returncode < 0
               else f"exit code {proc.returncode}")
        return {"status": "FAIL", "detail": f"{how}\n{tail(proc.stderr + proc.stdout, 40)}".rstrip(),
                "seconds": seconds}
    if proc.stdout.strip() != f"PASS {case['id']}":
        return {"status": "ERROR", "seconds": seconds,
                "detail": "exit 0 without the exact success marker "
                          f"'PASS {case['id']}' (diagnostics belong on stderr); stdout: {proc.stdout.strip()[:300]!r}"}
    notes = [line.strip() for line in proc.stderr.splitlines() if line.startswith("note:")]
    return {"status": "PASS", "detail": "", "seconds": seconds, "notes": notes}


def snapshot(build: Path, run_dir: Path, areas: dict) -> dict[str, Path]:
    """Copy the built executables so a concurrent rebuild cannot replace them mid-run."""
    run_dir.mkdir(parents=True, exist_ok=True)
    copies = {}
    for area, info in areas.items():
        src = Path(info["executable"])
        dst = run_dir / src.name
        shutil.copy2(src, dst)
        copies[area] = dst
    return copies


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("action", choices=("list", "run"))
    parser.add_argument("--area", action="append", default=[], help="Only this area (repeatable)")
    parser.add_argument("--case", help="Only this exact case ID")
    parser.add_argument("--sanitize", action="store_true", help="ASan + UBSan build (build-filter-tests/asan)")
    parser.add_argument("--capacity", default="default", metavar="SIZE",
                        help=f"Filter capacities: {caplib.HELP}; each has its own build directory")
    parser.add_argument("--allow-missing", action="store_true",
                        help="Do not fail when an area is NOT-BUILT because a production source is missing")
    args = parser.parse_args(argv)

    try:
        capacity = parse_capacity(args.capacity)
        catalogs = load_catalogs()
        all_cases = {c["id"]: c for cases in catalogs.values() for c in cases}
        for area in args.area:
            if not AREA_RE.match(area):
                raise UsageError(f"bad area name {area!r}")
        if args.case is not None:
            if args.case not in all_cases:
                raise UsageError(f"unknown case ID {args.case!r}: not in any catalog.d/*.json")
            if args.area and all_cases[args.case]["area"] not in args.area:
                raise UsageError(f"{args.case} is in area {all_cases[args.case]['area']}, not {args.area}")
    except UsageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    def selected(case):
        return (args.case is None or case["id"] == args.case) and (not args.area or case["area"] in args.area)

    if args.action == "list":
        unknown = [a for a in args.area if a not in catalogs]
        if unknown:
            print(f"no catalog for area: {', '.join(unknown)}", file=sys.stderr)
        n = 0
        for area in sorted(catalogs):
            for case in catalogs[area]:
                if selected(case):
                    print(f"{case['id']:18} {area:8} {case['name']}")
                    n += 1
        print(f"{n} cases (catalogs only; nothing built)")
        return 0

    sanitize = args.sanitize
    mode = "asan" if sanitize else "plain"
    if capacity != DEFAULT_CAPACITY:
        mode += "-" + "x".join(map(str, capacity))
    build = BUILD_ROOT / mode
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:6]
    report = {"schema_version": 1, "run_id": run_id, "mode": mode, "sanitize": sanitize,
              "capacity": dict(zip(caplib.NAMES, capacity)),
              "selection": {"areas": args.area, "case": args.case, "allow_missing": args.allow_missing},
              "host": platform.platform(), "python": sys.version.split()[0],
              "areas": {}, "cases": [], "errors": []}
    results: list[dict] = []
    area_notes: dict[str, str] = {}
    errors: list[str] = []
    not_built_areas: list[str] = []
    run_dir = BUILD_ROOT / "runs" / run_id

    try:
        tools = find_tools()
    except UsageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    report["compiler"] = tools["compiler_version"]
    print(f"Compiler: {tools['compiler_version'].splitlines()[0] if tools['compiler_version'] else tools['cxx']}")
    print(f"Capacity: {', '.join(f'{n} {v}' for n, v in zip(caplib.NAMES, capacity))} ({rel(build)})")

    env = test_environment(sanitize)
    timeout = SANITIZED_CASE_TIMEOUT if sanitize else CASE_TIMEOUT
    exes: dict[str, Path] = {}
    manifest_areas: dict = {}
    try:
        with build_lock(BUILD_ROOT / f"{mode}.lock"):
            manifest = configure(build, tools, sanitize, capacity)
            manifest_areas = manifest["areas"]
            # A stray file fails a run over every area; a narrower run only warns.
            for path in manifest.get("unknown_tests", []):
                message = f"{path}: its area is not in the CMakeLists.txt area table"
                if args.area or args.case is not None:
                    print(f"WARNING: {message}", flush=True)
                else:
                    errors.append(message)

            areas = set(manifest_areas) | set(catalogs)
            if args.area:
                unknown = [a for a in args.area if a not in areas]
                if unknown:
                    raise UsageError(f"unknown area: {', '.join(unknown)} (known: {', '.join(sorted(areas))})")
                areas = set(args.area)
            if args.case is not None:
                areas = {all_cases[args.case]["area"]}

            to_build = {}
            for area in sorted(areas):
                info = manifest_areas.get(area)
                if info is None:
                    errors.append(f"area {area}: has a catalog but no entry in the CMakeLists.txt area table")
                    continue
                if info["status"] == "built":
                    if area not in catalogs:
                        errors.append(f"area {area}: has test sources but no catalog.d/{area}.json")
                        area_notes[area] = "no catalog"
                        continue
                    print(f"Building filter_{area}...", flush=True)
                    code, out = run_tool([tools["cmake"], "--build", build, "--target", f"filter_{area}"],
                                         BUILD_TIMEOUT)
                    if code != 0:
                        errors.append(f"area {area}: build failed")
                        area_notes[area] = "BUILD FAILED"
                        print(f"BUILD FAILED: filter_{area}\n{tail(out)}", file=sys.stderr, flush=True)
                        continue
                    to_build[area] = info
            exes = snapshot(build, run_dir, to_build)
    except UsageError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except (RuntimeError, OSError, json.JSONDecodeError, KeyError) as exc:
        errors.append(str(exc))
        print(f"ERROR: {exc}", file=sys.stderr)
        areas = set()

    def record(case, status, detail="", seconds=0.0, notes=()):
        result = dict(case, status=status, detail=detail, seconds=seconds, notes=list(notes))
        results.append(result)
        print(f"{status:9} {case['id']:18} {case['name']}", flush=True)
        if status in ("FAIL", "ERROR") and detail:
            print("          " + detail.replace("\n", "\n          "), flush=True)
        for note in notes:
            print("          " + note, flush=True)

    def record_all(cases, status, detail):
        for case in cases:
            record(case, status, detail)

    try:
        for area in sorted(areas):
            info = manifest_areas.get(area)
            cases = [c for c in catalogs.get(area, []) if selected(c)]
            if info is None:
                record_all(cases, "BLOCKED", "area not in the area table")
                continue
            status = info["status"]
            if status == "not-built":
                not_built_areas.append(area)
                area_notes[area] = "NOT-BUILT: missing " + ", ".join(info["missing"])
                record_all(cases, "NOT-BUILT", "production sources missing")
                continue
            if status == "no-tests":
                area_notes[area] = "no test sources"
                if catalogs.get(area):
                    errors.append(f"area {area}: catalog lists cases but there are no unit/{area}_*.cpp files")
                record_all(cases, "BLOCKED", "no test sources")
                continue
            compiled = set(info["tests"])
            skipped = set(info["skipped_tests"])
            if area not in exes:
                record_all(cases, "BLOCKED", area_notes.get(area, "not built"))
                continue
            note = "built"
            if not info["with_filter"]:
                note = "built without filter sources (missing " + ", ".join(info["missing"]) + ")"
                if skipped:
                    not_built_areas.append(area)
            area_notes[area] = note
            expected = {c["id"]: c["name"] for c in catalogs[area] if c["source"] in compiled}
            stray = [c["id"] for c in catalogs[area] if c["source"] not in compiled | skipped]
            if stray:
                errors.append(f"area {area}: catalog sources not part of the area build: {', '.join(stray)}")
            mismatch = check_listing(exes[area], expected, env)
            if mismatch:
                errors.append(f"area {area}: {mismatch}")
                record_all(cases, "BLOCKED", "catalog mismatch")
                continue
            for case in cases:
                if case["source"] in skipped:
                    record(case, "NOT-BUILT", "needs the filter sources")
                elif case["id"] not in expected:
                    record(case, "BLOCKED", "source not built")
                else:
                    r = run_case(exes[area], case, env, timeout)
                    record(case, r["status"], r["detail"], r["seconds"], r.get("notes", ()))
    except KeyboardInterrupt:
        errors.append("interrupted")
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)
        with contextlib.suppress(OSError):
            run_dir.parent.rmdir()

    # ---- summary ----
    counts = {s: sum(r["status"] == s for r in results) for s in ("PASS", "FAIL", "ERROR", "BLOCKED", "NOT-BUILT")}
    print("\nAreas:")
    for area in sorted(areas):
        n = sum(1 for r in results if r["area"] == area)
        print(f"  {area:8} {n:3} cases  {area_notes.get(area, '')}")
    executed = counts["PASS"] + counts["FAIL"] + counts["ERROR"]
    if executed == 0 and "interrupted" not in errors:
        errors.append("no case ran")
    if errors:
        print("\nErrors:")
        for e in errors:
            print("  " + e.replace("\n", "\n  "))
    with_notes = sum(1 for r in results if r["status"] == "PASS" and r["notes"])
    print(f"\nSummary: {counts['PASS']} passed ({with_notes} with a note), {counts['FAIL']} failed, "
          f"{counts['ERROR']} errors, {counts['BLOCKED']} blocked, {counts['NOT-BUILT']} not built")
    if with_notes:
        print(f"!!! {with_notes} passing case{'s' if with_notes != 1 else ''} skipped or replaced a part that does "
              "not apply to this build (notes under each): this run is not full coverage.")
    # A missing production source fails the run, unless --allow-missing (never for --case).
    missing_fails = args.case is not None or not args.allow_missing
    if not_built_areas:
        print("\n!!! NOT-BUILT: production sources missing for: " + ", ".join(sorted(set(not_built_areas))))
        if args.case is not None:
            consequence = "Failing: the requested case was not built."
        elif missing_fails:
            consequence = "Failing (--allow-missing accepts this)."
        else:
            consequence = "Not a failure with --allow-missing."
        print(f"!!! {counts['NOT-BUILT']} catalogued cases did not run. {consequence}")

    failed = bool(errors) or any(counts[s] for s in ("FAIL", "ERROR", "BLOCKED"))
    if (counts["NOT-BUILT"] or not_built_areas) and missing_fails:
        failed = True
    if args.case is not None and counts["PASS"] != 1:
        failed = True

    report.update({"areas": {a: area_notes.get(a, "") for a in sorted(areas)}, "counts": counts,
                   "passed_with_notes": with_notes, "errors": errors, "passed": not failed,
                   "cases": [{k: r.get(k) for k in ("id", "area", "name", "status", "seconds", "detail", "notes")}
                             for r in results]})
    results_dir = BUILD_ROOT / "results"
    results_dir.mkdir(parents=True, exist_ok=True)
    out = results_dir / f"{run_id}.json"
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Results: {rel(out)}")
    print("PASSED" if not failed else "FAILED")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
