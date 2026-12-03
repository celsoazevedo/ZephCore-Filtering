#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build the native_sim firmwares the mesh simulation runs: the repeater and two companions, all on
# the test-only lora_inject radio (../device/nativesim/lora_inject, used unchanged).
# Run inside the west workspace container (docs/LINUX_NATIVE.md).
#
#   build.sh [variant ...]        default: rep comp-a comp-b
#
# Variants (output in $OUT/<variant>/zephyr/zephcore_native_linux.exe):
#   rep      repeater with the packet filter (boards/common/repeater.conf)
#   comp-a   companion, TCP companion port 5000
#   comp-b   companion, TCP companion port 5001 (the port is a build option; two companions need two)
#
# Environment: WS (west workspace, default /work/ws), OUT (default /work/build/meshsim).
set -u
WS=${WS:-/work/ws}
OUT=${OUT:-/work/build/meshsim}
HERE=$(cd "$(dirname "$0")" && pwd)
NS=$(cd "$HERE/../device/nativesim" && pwd)
BOARD=native_sim/native/64
mkdir -p "$OUT"
cd "$WS" || exit 1

variants=("$@")
[ ${#variants[@]} -eq 0 ] && variants=(rep comp-a comp-b)

wb() {
	local name=$1
	shift
	echo "=== $name ($(date +%H:%M:%S))"
	rm -rf "${OUT:?}/$name"
	if west build -b $BOARD zephcore --pristine -d "$OUT/$name" -- \
		-DZEPHYR_EXTRA_MODULES="$NS/lora_inject" "$@" > "$OUT/$name.log" 2>&1; then
		echo "    ok: $OUT/$name/zephyr/zephcore_native_linux.exe"
	else
		echo "    FAILED, see $OUT/$name.log"; tail -20 "$OUT/$name.log"; return 1
	fi
}

rc=0
for v in "${variants[@]}"; do
	case $v in
	rep) wb rep -DEXTRA_CONF_FILE="$NS/inject.conf;boards/common/repeater.conf" || rc=1 ;;
	comp-a) wb comp-a -DEXTRA_CONF_FILE="$NS/inject.conf" -DCONFIG_ZEPHCORE_TCP_PORT=5000 || rc=1 ;;
	comp-b) wb comp-b -DEXTRA_CONF_FILE="$NS/inject.conf" -DCONFIG_ZEPHCORE_TCP_PORT=5001 || rc=1 ;;
	*) echo "unknown variant $v"; rc=2 ;;
	esac
done
exit $rc
