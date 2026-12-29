#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# The packet filter's device checks against the real firmware run as native_sim processes.
# One command, inside the west workspace container:
#
#   bash zephcore/filter/tests/device/nativesim/run.sh              every step
#   bash zephcore/filter/tests/device/nativesim/run.sh STEP ...     some of: selftest inject-all small-all stock-console
#                                                                   replies-cli-reset shadow-selftest roles dead-pairs
#                                                                   upgrade serial-path
#
# SKIP_BUILD=1 reuses the builds in $OUT; with it, several run.sh with different steps can run at the same time.
# Logs and JSON results go to $OUT/results/.
set -u
WS=${WS:-/work/ws}
OUT=${OUT:-/work/build/filter-device}
HERE=$(cd "$(dirname "$0")" && pwd)
DEV=$(cd "$HERE/.." && pwd)
RES=$OUT/results
EXE=zephyr/zephcore_native_linux.exe
FN=$OUT/filter_native-build/filter_native
FN8=$OUT/filter_native-small/filter_native
mkdir -p "$RES"

steps=("$@")
[ ${#steps[@]} -eq 0 ] && steps=(selftest inject-all small-all stock-console replies-cli-reset shadow-selftest roles
	dead-pairs upgrade serial-path)
variants=()
[ "${steps[*]}" = upgrade ] &&
	variants=(tools rep-inject rep-inject-small up-inject up-f191 old-f1 old-f2 old-f183 old-f190 old-f191 old-f191f2
		old-f192)
if [ "${SKIP_BUILD:-0}" != 1 ]; then
	bash "$HERE/build.sh" "${variants[@]}" || { echo "build failed"; exit 1; }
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

skip() {
	echo
	echo "######## $1"
	echo "SKIP $1: $2" | tee "$RES/$1.out"
	summary+=("SKIP $1: $2")
}

# upgrade.py: every earlier release and plain ZephCore, then this one, on the same flash image, and back
upgrade_step() {
	local missing=""
	for v in rep-inject rep-inject-small up-inject up-f191 old-f1 old-f2 old-f183 old-f190 old-f191 old-f191f2 old-f192; do
		[ -x "$OUT/$v/$EXE" ] || missing="$missing $v"
	done
	if [ -n "$missing" ]; then
		skip upgrade "no build of$missing (build.sh needs \$PRISTINE for up-inject, \$OLD_WS for old-f1 and \
old-f2, \$OLD19_WS for old-f183 and old-f190, \$OLD191_WS for old-f191, old-f191f2, and up-f191, and \$F192_TREE for \
old-f192)"
		return
	fi
	step upgrade python3 "$HERE/upgrade.py" --new "$OUT/rep-inject/$EXE" --small "$OUT/rep-inject-small/$EXE" \
		--upstream "$OUT/up-inject/$EXE" --up191 "$OUT/up-f191/$EXE" \
		--f191 "$OUT/old-f191/$EXE" --f191f2 "$OUT/old-f191f2/$EXE" --f192 "$OUT/old-f192/$EXE" \
		--f1 "$OUT/old-f1/$EXE" --f2 "$OUT/old-f2/$EXE" --f183 "$OUT/old-f183/$EXE" --f190 "$OUT/old-f190/$EXE" \
		--lfsimg "$OUT/lfsimg" \
		--workdir "$RES/work-upgrade" --log "$RES/upgrade.log" --json "$RES/upgrade.json"
}

# The stock native build has no radio in a container without SPI and GPIO devices. Upstream's native SX126x
# driver (since 1.18.3) then segfaults at the first transmit, about 10 s after boot (the deferred advert), so the
# console checks cannot run on it. Recognised from its boot log.
stock_has_radio() {
	local d
	d=$(mktemp -d)
	timeout 3 "$OUT/rep/$EXE" --flash="$d/flash.bin" > "$d/out.txt" 2>&1
	! grep -q "LoRa device not ready" "$d/out.txt"
	local rc=$?
	rm -rf "${d:?}"
	return $rc
}

# check.py's serial-port path, against the native build behind a PTY symlink that follows reboots
serial_step() {
	local link=$RES/serial-tty harness
	rm -rf "$RES/work-serial"
	python3 "$HERE/serial_harness.py" --exe "$OUT/rep-inject/$EXE" --workdir "$RES/work-serial" --link "$link" --fresh &
	harness=$!
	for _ in $(seq 100); do [ -e "$link" ] && break; sleep 0.2; done
	step serial-path python3 check.py --port "$link" --filter-native "$FN" --allow-erase --gen-seeds 3 \
		--log "$RES/serial-path.log" --json "$RES/serial-path.json"
	kill $harness 2>/dev/null; wait $harness 2>/dev/null
}

cd "$DEV" || exit 1
for s in "${steps[@]}"; do
	case $s in
	selftest) step selftest python3 selftest.py --filter-native "$FN" ;;
	inject-all) step inject-all python3 check.py --native "$OUT/rep-inject/$EXE" --inject --lfsimg "$OUT/lfsimg" \
		--filter-native "$FN" --workdir "$RES/work-inject" --gen-seeds 20 \
		--log "$RES/inject-all.log" --json "$RES/inject-all.json" ;;
	small-all) step small-all python3 check.py --native "$OUT/rep-inject-small/$EXE" --inject --lfsimg "$OUT/lfsimg" \
		--filter-native "$FN" --filter-native "$FN8" --workdir "$RES/work-small" --gen-seeds 20 \
		--log "$RES/small-all.log" --json "$RES/small-all.json" ;;
	stock-console)
		if stock_has_radio; then
			step stock-console python3 check.py --native "$OUT/rep/$EXE" --lfsimg "$OUT/lfsimg" --filter-native "$FN" \
				--workdir "$RES/work-stock" --only dispatch,replies,persist,flush,capacity,erase,damaged \
				--log "$RES/stock-console.log" --json "$RES/stock-console.json"
		else
			skip stock-console "the stock build has no radio device here (LoRa device not ready), and upstream's \
native SX126x driver (since 1.18.3) then segfaults at its first transmit (sx126x_ensure_ready -> \
gpio_native_linux.c:283, k_sem_give on a GPIO device whose chip never opened); not a filter fault, \
the same with the filter off. The console checks run on rep-inject above."
		fi ;;
	replies-cli-reset) step replies-cli-reset python3 check.py --native "$OUT/rep-inject/$EXE" --inject \
		--lfsimg "$OUT/lfsimg" --filter-native "$FN" --workdir "$RES/work-cli" --only replies,generated --reset cli \
		--log "$RES/replies-cli-reset.log" --json "$RES/replies-cli-reset.json" ;;
	shadow-selftest) step shadow-selftest python3 shadow.py --native "$OUT/rep-inject-log/$EXE" --selftest \
		--filter-native "$FN" --workdir "$RES/work-shadow" --capture "$RES/shadow-selftest.json" \
		--log "$RES/shadow-selftest.log" ;;
	roles) step roles python3 "$HERE/roles.py" --out "$OUT" --log "$RES/roles.log" ;;
	dead-pairs)
		if [ -x "$OUT/up-inject/$EXE" ]; then
			step dead-pairs python3 "$HERE/deadpairs.py" --new "$OUT/rep-inject/$EXE" --upstream "$OUT/up-inject/$EXE" \
				--filter-native "$FN" --lfsimg "$OUT/lfsimg" --cpu 0 --workdir "$RES/work-deadpairs" \
				--log "$RES/dead-pairs.log" --json "$RES/dead-pairs.json"
		else
			skip dead-pairs "no build of up-inject (build.sh needs \$PRISTINE for it)"
		fi ;;
	upgrade) upgrade_step ;;
	serial-path) serial_step ;;
	*) echo "unknown step $s"; exit 2 ;;
	esac
done

echo
echo "######## summary (results in $RES)"
printf '%s\n' "${summary[@]}"
exit $status
