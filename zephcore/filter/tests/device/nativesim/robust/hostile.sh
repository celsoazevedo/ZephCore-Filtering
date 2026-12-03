#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# hostile.py on the ASan + UBSan build, one angle or all four at once (inside the build container).
#
#   hostile.sh console|packets|storage|powercut|all [MINUTES] [SEED]    default: 25 minutes, seed 1
#
# Needs robust/build.sh tools asan. Results in $OUT/hostile/<angle><TAG>/ (summary.json, <angle>.log), the
# console output in $OUT/hostile/<angle><TAG>.out. Exit 0 when no angle found anything.
# VARIANT=asan-small FN=$OUT/filter_native-8x8x64/filter_native TAG=-small runs the small-RAM build.
set -u
OUT=${OUT:-/work/build/robust}
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/sanenv.sh"
WHAT=${1:-all}
MIN=${2:-25}
SEED=${3:-1}
RES=$OUT/hostile
VARIANT=${VARIANT:-asan}
FN=${FN:-$OUT/filter_native-build/filter_native}
TAG=${TAG:-}
mkdir -p "$RES"

one() {
	local a=$1
	local n=$a$TAG
	rm -rf "${RES:?}/$n" "$RES/san-$n"
	mkdir -p "$RES/san-$n"
	(
		san_env "$RES/san-$n"
		python3 "$HERE/hostile.py" "$a" --exe "$OUT/$VARIANT/zephyr/zephcore_native_linux.exe" --lfsimg "$OUT/lfsimg" \
			--filter-native "$FN" --workdir "$RES/$n" --minutes "$MIN" --seed "$SEED" --san-dir "$RES/san-$n"
	) > "$RES/$n.out" 2>&1
	local rc=$?
	local rep
	rep=$(san_reports "$RES/san-$n" "$RES/$n/$a.log")
	if [ $rc -eq 0 ] && [ -z "$rep" ]; then
		echo "PASS $n: $(tail -1 "$RES/$n.out")"
	else
		echo "FAIL $n (rc $rc): $(grep -h FINDING "$RES/$n.out" | head -3)${rep:+ sanitizer: $rep}"
		return 1
	fi
}

case $WHAT in
all)
	pids=()
	for a in console packets storage powercut; do one $a & pids+=($!); done
	rc=0
	for p in "${pids[@]}"; do wait "$p" || rc=1; done
	exit $rc ;;
console|packets|storage|powercut) one "$WHAT" ;;
*) echo "usage: hostile.sh console|packets|storage|powercut|all [MINUTES] [SEED]"; exit 2 ;;
esac
