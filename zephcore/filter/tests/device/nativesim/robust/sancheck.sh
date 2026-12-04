#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# The firmware steps of ../run.sh, against the ASan + UBSan builds of robust/build.sh. A step passes
# only when check.py passes and no sanitizer report was written.
#
#   sancheck.sh            every step
#   sancheck.sh STEP ...   some of: inject-all small-all replies-cli-reset shadow-selftest serial-path
#
# Needs robust/build.sh tools asan asan-small asan-log. Results in $OUT/results-san/.
set -u
WS=${WS:-/work/ws}
OUT=${OUT:-/work/build/robust}
HERE=$(cd "$(dirname "$0")" && pwd)
NS=$(cd "$HERE/.." && pwd)
DEV=$(cd "$NS/.." && pwd)
RES=$OUT/results-san
EXE=zephyr/zephcore_native_linux.exe
FN=$OUT/filter_native-build/filter_native
FN8=$OUT/filter_native-8x8x32/filter_native
mkdir -p "$RES"
. "$HERE/sanenv.sh"

steps=("$@")
[ ${#steps[@]} -eq 0 ] && steps=(inject-all small-all replies-cli-reset shadow-selftest serial-path)

status=0
summary=()
# A fresh report directory for a step, in the environment of what starts next.
prep() {
	rm -rf "$RES/san-$1"
	mkdir -p "$RES/san-$1"
	san_env "$RES/san-$1"
}

run_step() {
	local name=$1
	shift
	local san="$RES/san-$name"
	[ -d "$san" ] || prep "$name"
	echo
	echo "######## $name ($(date +%H:%M:%S))"
	"$@" 2>&1 | tee "$RES/$name.out"
	local rc=${PIPESTATUS[0]}
	local reports
	reports=$(san_reports "$san" "$RES/$name.log" "$RES/$name.out" ${SAN_LOGS:-})
	if [ "$rc" -eq 0 ] && [ -z "$reports" ]; then
		summary+=("PASS $name: $(tail -1 "$RES/$name.out")")
	else
		summary+=("FAIL $name: rc=$rc; $(tail -1 "$RES/$name.out")${reports:+; sanitizer: $reports}")
		status=1
	fi
}

cd "$DEV" || exit 1
for s in "${steps[@]}"; do
	case $s in
	inject-all) prep inject-all; run_step inject-all python3 check.py --native "$OUT/asan/$EXE" --inject --lfsimg "$OUT/lfsimg" \
		--filter-native "$FN" --workdir "$RES/work-inject" --gen-seeds 20 \
		--log "$RES/inject-all.log" --json "$RES/inject-all.json" ;;
	small-all) prep small-all; run_step small-all python3 check.py --native "$OUT/asan-small/$EXE" --inject --lfsimg "$OUT/lfsimg" \
		--filter-native "$FN" --filter-native "$FN8" --workdir "$RES/work-small" --gen-seeds 20 \
		--log "$RES/small-all.log" --json "$RES/small-all.json" ;;
	replies-cli-reset) prep replies-cli-reset; run_step replies-cli-reset python3 check.py --native "$OUT/asan/$EXE" --inject \
		--lfsimg "$OUT/lfsimg" --filter-native "$FN" --workdir "$RES/work-cli" --only replies,generated --reset cli \
		--log "$RES/replies-cli-reset.log" --json "$RES/replies-cli-reset.json" ;;
	shadow-selftest) prep shadow-selftest; run_step shadow-selftest python3 shadow.py --native "$OUT/asan-log/$EXE" --selftest \
		--filter-native "$FN" --workdir "$RES/work-shadow" --capture "$RES/shadow-selftest.json" \
		--log "$RES/shadow-selftest.log" ;;
	serial-path)
		LINK=$RES/serial-tty
		rm -rf "$RES/work-serial"
		prep serial-path
		python3 "$NS/serial_harness.py" --exe "$OUT/asan/$EXE" --workdir "$RES/work-serial" --link "$LINK" --fresh &
		HARNESS=$!
		for _ in $(seq 100); do [ -e "$LINK" ] && break; sleep 0.2; done
		SAN_LOGS=$RES/work-serial/harness.log run_step serial-path python3 check.py --port "$LINK" --filter-native "$FN" --allow-erase --gen-seeds 3 \
			--log "$RES/serial-path.log" --json "$RES/serial-path.json"
		kill $HARNESS 2>/dev/null; wait $HARNESS 2>/dev/null
		;;
	*) echo "unknown step $s"; exit 2 ;;
	esac
done

echo
echo "######## summary (results in $RES)"
printf '%s\n' "${summary[@]}"
exit $status
