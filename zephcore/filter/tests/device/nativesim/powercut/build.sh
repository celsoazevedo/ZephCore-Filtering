#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build what the power-cut tests run: lfsimg, filter_native at both capacities and the native_sim repeater
# with the lora_inject radio, at both capacities and with flash timing simulated. Run inside the west
# workspace container (docs/LINUX_NATIVE.md).
#
#   build.sh [variant ...]        default: every variant
#
# Variants (output in $OUT/<variant>/zephyr/zephcore_native_linux.exe):
#   tools          lfsimg, filter_native, and filter_native-small
#   rep            repeater with lora_inject (../build.sh rep-inject)
#   rep-small      the same at the small-RAM capacities (8 rules, 8 channels, no spam scorer)
#   rep-slow       rep with the flash simulator's timing on: every erase and write waits, so a save lasts
#                  long enough on the wall clock for a timed cut to land inside it
#   rep-small-slow rep-small with the same timing
#   rep-cycles     rep with littlefs block-cycles 2 (cycles.overlay): metadata relocations every few dozen saves
#
# Environment: WS (west workspace, default /work/ws), OUT (default /work/build/powercut), and for the slow
# variants ERASE_US (default 40000), WRITE_US (default 300), READ_US (default 2).
set -u
WS=${WS:-/work/ws}
OUT=${OUT:-/work/build/powercut}
ERASE_US=${ERASE_US:-40000}
WRITE_US=${WRITE_US:-300}
READ_US=${READ_US:-2}
HERE=$(cd "$(dirname "$0")" && pwd)
NS=$(cd "$HERE/.." && pwd)
BOARD=native_sim/native/64
REP=boards/common/repeater.conf
mkdir -p "$OUT"
cd "$WS" || exit 1

variants=("$@")
[ ${#variants[@]} -eq 0 ] && variants=(tools rep rep-small rep-slow rep-small-slow rep-cycles)

SMALL=(-DCONFIG_ZEPHCORE_FILTER_MAX_RULES=8 -DCONFIG_ZEPHCORE_FILTER_MAX_CHANNELS=8
	-DCONFIG_ZEPHCORE_FILTER_ADVERT_BUCKET_BYTES=64 -DCONFIG_ZEPHCORE_FILTER_SPAM=n)
SLOW=(-DCONFIG_FLASH_SIMULATOR_SIMULATE_TIMING=y -DCONFIG_FLASH_SIMULATOR_MIN_ERASE_TIME_US=$ERASE_US
	-DCONFIG_FLASH_SIMULATOR_MIN_WRITE_TIME_US=$WRITE_US -DCONFIG_FLASH_SIMULATOR_MIN_READ_TIME_US=$READ_US)

wb() {
	local name=$1
	shift
	echo "=== $name ($(date +%H:%M:%S))"
	rm -rf "${OUT:?}/$name"
	if west build -b $BOARD zephcore --pristine -d "$OUT/$name" -- -DEXTRA_CONF_FILE="$NS/inject.conf;$REP" \
		-DZEPHYR_EXTRA_MODULES="$NS/lora_inject" "$@" > "$OUT/$name.log" 2>&1; then
		echo "    ok: $OUT/$name/zephyr/zephcore_native_linux.exe"
	else
		echo "    FAILED, see $OUT/$name.log"; tail -20 "$OUT/$name.log"; return 1
	fi
}

rc=0
for v in "${variants[@]}"; do
	case $v in
	tools)
		L=$WS/modules/fs/littlefs
		gcc -O1 -I"$L" -D__maybe_unused="__attribute__((unused))" -DLFS_NO_MALLOC -DLFS_NO_DEBUG \
			-DLFS_NO_WARN -o "$OUT/lfsimg" "$NS/lfsimg.c" "$L/lfs.c" "$L/lfs_util.c" || rc=1
		python3 "$WS/zephcore/filter/tests/differential/build.py" --build-dir "$OUT/filter_native-build" \
			> "$OUT/filter_native.log" 2>&1 || { echo "filter_native build failed"; rc=1; }
		python3 "$WS/zephcore/filter/tests/differential/build.py" --capacity small \
			--build-dir "$OUT/filter_native-small" > "$OUT/filter_native-small.log" 2>&1 \
			|| { echo "filter_native-small build failed"; rc=1; }
		echo "=== tools: $OUT/lfsimg $OUT/filter_native-build/filter_native $OUT/filter_native-small/filter_native"
		;;
	rep) wb rep || rc=1 ;;
	rep-small) wb rep-small "${SMALL[@]}" || rc=1 ;;
	rep-slow) wb rep-slow "${SLOW[@]}" || rc=1 ;;
	rep-small-slow) wb rep-small-slow "${SMALL[@]}" "${SLOW[@]}" || rc=1 ;;
	rep-cycles) wb rep-cycles -DEXTRA_DTC_OVERLAY_FILE="$HERE/cycles.overlay" || rc=1 ;;
	*) echo "unknown variant $v"; rc=2 ;;
	esac
done
exit $rc
