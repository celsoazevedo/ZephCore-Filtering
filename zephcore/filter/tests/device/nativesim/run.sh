#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# The packet filter's device checks against the real firmware run as native_sim processes.
# One command, inside the west workspace container:
#
#   bash zephcore/filter/tests/device/nativesim/run.sh
#
# SKIP_BUILD=1 reuses the builds in $OUT. Logs and JSON results go to $OUT/results/.
set -u
WS=${WS:-/work/ws}
OUT=${OUT:-/work/build/filter-device}
HERE=$(cd "$(dirname "$0")" && pwd)
DEV=$(cd "$HERE/.." && pwd)
RES=$OUT/results
EXE=zephyr/zephcore_native_linux.exe
FN=$OUT/filter_native-build/filter_native
FN8=$OUT/filter_native-8x8x64/filter_native
mkdir -p "$RES"

if [ "${SKIP_BUILD:-0}" != 1 ]; then
	bash "$HERE/build.sh" || { echo "build failed"; exit 1; }
fi

status=0
summary=()
step() {
	local name=$1
	shift
	echo
	echo "######## $name"
	"$@" 2>&1 | tee "$RES/$name.out"
	if [ "${PIPESTATUS[0]}" -eq 0 ]; then
		summary+=("PASS $name: $(tail -1 "$RES/$name.out")")
	else
		summary+=("FAIL $name: $(tail -1 "$RES/$name.out")")
		status=1
	fi
}

cd "$DEV" || exit 1
step selftest python3 selftest.py --filter-native "$FN"
step inject-all python3 check.py --native "$OUT/rep-inject/$EXE" --inject --lfsimg "$OUT/lfsimg" \
	--filter-native "$FN" --workdir "$RES/work-inject" --gen-seeds 20 \
	--log "$RES/inject-all.log" --json "$RES/inject-all.json"
step small-all python3 check.py --native "$OUT/rep-inject-small/$EXE" --inject --lfsimg "$OUT/lfsimg" \
	--filter-native "$FN" --filter-native "$FN8" --workdir "$RES/work-small" --gen-seeds 20 \
	--log "$RES/small-all.log" --json "$RES/small-all.json"
step stock-console python3 check.py --native "$OUT/rep/$EXE" --lfsimg "$OUT/lfsimg" --filter-native "$FN" \
	--workdir "$RES/work-stock" --only dispatch,replies,persist,capacity,erase,damaged \
	--log "$RES/stock-console.log" --json "$RES/stock-console.json"
step replies-cli-reset python3 check.py --native "$OUT/rep-inject/$EXE" --inject --lfsimg "$OUT/lfsimg" \
	--filter-native "$FN" --workdir "$RES/work-cli" --only replies,generated --reset cli \
	--log "$RES/replies-cli-reset.log" --json "$RES/replies-cli-reset.json"
step shadow-selftest python3 shadow.py --native "$OUT/rep-inject-log/$EXE" --selftest --filter-native "$FN" \
	--workdir "$RES/work-shadow" --capture "$RES/shadow-selftest.json" --log "$RES/shadow-selftest.log"
step roles python3 "$HERE/roles.py" --out "$OUT" --log "$RES/roles.log"

# check.py's serial-port path, against the native build behind a PTY symlink that follows reboots
LINK=$RES/serial-tty
rm -rf "$RES/work-serial"
python3 "$HERE/serial_harness.py" --exe "$OUT/rep-inject/$EXE" --workdir "$RES/work-serial" --link "$LINK" --fresh &
HARNESS=$!
for _ in $(seq 100); do [ -e "$LINK" ] && break; sleep 0.2; done
step serial-path python3 check.py --port "$LINK" --filter-native "$FN" --allow-erase --gen-seeds 3 \
	--log "$RES/serial-path.log" --json "$RES/serial-path.json"
kill $HARNESS 2>/dev/null; wait $HARNESS 2>/dev/null

echo
echo "######## summary (results in $RES)"
printf '%s\n' "${summary[@]}"
exit $status
