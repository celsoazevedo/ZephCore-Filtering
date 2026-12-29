#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build the robust/ variants of the native repeater (inside the west workspace container).
#
#   build.sh [variant ...]        default: tools asan asan-small asan-log fast fast-asan fast-small
#
# Variants (output in $OUT/<variant>/zephyr/zephcore_native_linux.exe):
#   tools       lfsimg and filter_native (both capacities), by ../build.sh into $OUT
#   asan        ../build.sh's rep-inject with ASan + UBSan (sanitize.conf), halting on the first report
#   asan-small  asan at the small-RAM capacities (8 rules, 8 channels, 64-byte advert buckets, no spam scorer)
#   asan-log    asan + packet logging + printk on the console (../build.sh's rep-inject-log)
#   fast        rep-inject run with a longer receive poll period (--lora-inject-poll-ms), for long runs, and without
#               the radio's report of silence every 2 minutes, which at thousands of times real time never stops
#   fast-asan   fast with ASan + UBSan
#   fast-small  fast at the small-RAM capacities
#
# Environment: WS (default /work/ws), OUT (default /work/build/robust).
set -u
WS=${WS:-/work/ws}
OUT=${OUT:-/work/build/robust}
HERE=$(cd "$(dirname "$0")" && pwd)
NS=$(cd "$HERE/.." && pwd)
BOARD=native_sim/native/64
REP=boards/common/repeater.conf
SAN="$HERE/sanitize.conf"
SANFLAGS="-DEXTRA_CPPFLAGS=-fno-sanitize-recover=undefined -fno-omit-frame-pointer"
SMALL=(-DCONFIG_ZEPHCORE_FILTER_MAX_RULES=8 -DCONFIG_ZEPHCORE_FILTER_MAX_CHANNELS=8
	-DCONFIG_ZEPHCORE_FILTER_ADVERT_BUCKET_BYTES=64 -DCONFIG_ZEPHCORE_FILTER_SPAM=n)
QUIET=-DCONFIG_ZEPHCORE_LORA_LOG_LEVEL_WRN=y
mkdir -p "$OUT"
cd "$WS" || exit 1

variants=("$@")
[ ${#variants[@]} -eq 0 ] && variants=(tools asan asan-small asan-log fast fast-asan fast-small)

wb() {
	local name=$1
	shift
	echo "=== $name ($(date +%H:%M:%S))"
	rm -rf "${OUT:?}/$name"
	if west build -b $BOARD zephcore --pristine -d "$OUT/$name" -- "$@" > "$OUT/$name.log" 2>&1; then
		echo "    ok: $OUT/$name/zephyr/zephcore_native_linux.exe"
	else
		echo "    FAILED, see $OUT/$name.log"; tail -20 "$OUT/$name.log"; return 1
	fi
}

rc=0
for v in "${variants[@]}"; do
	case $v in
	tools) OUT=$OUT bash "$NS/build.sh" tools || rc=1 ;;
	asan) wb asan -DEXTRA_CONF_FILE="$NS/inject.conf;$REP;$SAN" -DZEPHYR_EXTRA_MODULES="$NS/lora_inject" \
		"$SANFLAGS" || rc=1 ;;
	asan-small) wb asan-small -DEXTRA_CONF_FILE="$NS/inject.conf;$REP;$SAN" -DZEPHYR_EXTRA_MODULES="$NS/lora_inject" \
		"$SANFLAGS" "${SMALL[@]}" || rc=1 ;;
	asan-log) wb asan-log \
		-DEXTRA_CONF_FILE="$NS/inject.conf;$REP;boards/common/packet_logging.conf;$NS/printk_pty.conf;$SAN" \
		-DZEPHYR_EXTRA_MODULES="$NS/lora_inject" "$SANFLAGS" || rc=1 ;;
	fast) wb fast -DEXTRA_CONF_FILE="$NS/inject.conf;$REP" -DZEPHYR_EXTRA_MODULES="$NS/lora_inject" $QUIET || rc=1 ;;
	fast-small) wb fast-small -DEXTRA_CONF_FILE="$NS/inject.conf;$REP" -DZEPHYR_EXTRA_MODULES="$NS/lora_inject" \
		$QUIET "${SMALL[@]}" || rc=1 ;;
	fast-asan) wb fast-asan -DEXTRA_CONF_FILE="$NS/inject.conf;$REP;$SAN" -DZEPHYR_EXTRA_MODULES="$NS/lora_inject" \
		$QUIET "$SANFLAGS" || rc=1 ;;
	*) echo "unknown variant $v"; rc=2 ;;
	esac
done
exit $rc
