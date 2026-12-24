#!/bin/sh
# SPDX-License-Identifier: MIT
# Build the fuzz targets with libFuzzer, ASan and UBSan, and run them all in parallel.
#
#   zephcore/filter/tests/fuzz/run.sh [SECONDS] [CAPACITY] [HARNESS...]
#
# SECONDS per harness (default 600). CAPACITY: "default" (or empty), "small", or five numbers (../capacity.py).
# Linux with clang, CMake and Ninja. Work goes to build-filter-tests/fuzz-<capacity>/: the build, corpus/<h>/
# (seeded from corpus/ in this directory and make_seeds.py), <h>.log, and crash-*/leak-*/timeout-* files.
# FUZZ_REFERENCE_SRC=<reference checkout> adds the PatternMatch differential to fuzz_pattern.
set -eu

HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../../../.." && pwd)
SECONDS_EACH=${1:-600}
CAP=${2:-default}
shift $(( $# > 2 ? 2 : $# ))
HARNESSES=${*:-cli load packet pattern mesh}

CAP=${CAP:-default}
CAPDEF=$(python3 -c 'import sys; sys.path.insert(0, sys.argv[1]); import capacity
print(capacity.text(capacity.parse(sys.argv[2])))' "$HERE/.." "$CAP")
TAG=$(echo "$CAP" | tr , x)
WORK="$ROOT/build-filter-tests/fuzz-$TAG"
mkdir -p "$WORK"

CC=${CC:-clang} CXX=${CXX:-clang++} cmake -S "$HERE" -B "$WORK/build" -G Ninja \
	-DFUZZ_CAPACITY="$CAPDEF" -DFUZZ_REFERENCE_SRC="${FUZZ_REFERENCE_SRC:-}" >/dev/null
cmake --build "$WORK/build" >/dev/null

python3 "$HERE/make_seeds.py" "$WORK/seeds"
export ASAN_OPTIONS=${ASAN_OPTIONS:-quarantine_size_mb=64:detect_leaks=1}
running=""
for h in $HARNESSES; do
	mkdir -p "$WORK/corpus/$h" "$WORK/artifacts/$h"
	dict=""
	[ -f "$HERE/$h.dict" ] && dict="-dict=$HERE/$h.dict"
	seeds="$WORK/seeds/$h"
	[ -d "$HERE/corpus/$h" ] && seeds="$seeds $HERE/corpus/$h"
	# shellcheck disable=SC2086
	"$WORK/build/fuzz_$h" "$WORK/corpus/$h" $seeds $dict -max_len=8192 -timeout=10 -rss_limit_mb=2048 \
		-max_total_time="$SECONDS_EACH" -print_final_stats=1 -artifact_prefix="$WORK/artifacts/$h/" \
		>"$WORK/$h.log" 2>&1 &
	running="$running $h:$!"
done
status=0
for job in $running; do
	h=${job%%:*}
	if wait "${job#*:}"; then rc=0; else rc=$?; fi
	echo "== $h: exit $rc: $(grep -E '^#[0-9]+.*(DONE|pulse|NEW|REDUCE)' "$WORK/$h.log" | tail -1)"
	[ "$rc" -eq 0 ] || status=1
	for a in "$WORK/artifacts/$h"/*; do
		[ -e "$a" ] || continue
		echo "   artifact: $a"
		status=1
	done
done
exit $status
