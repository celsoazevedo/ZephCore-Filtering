#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Build the native_sim firmware variants the filter's device checks run, plus lfsimg and filter_native.
# Run inside the west workspace container (docs/LINUX_NATIVE.md); needs a 64-bit host.
#
#   build.sh [variant ...]        default: every variant
#
# Variants (output in $OUT/<variant>/zephyr/zephcore_native_linux.exe):
#   rep            repeater, Femtofox preset: the stock native build, no radio present
#   rep-inject     repeater, test-only lora_inject radio (inject.conf + ./lora_inject module)
#   rep-inject-small  rep-inject as on a board with 64 KB of RAM (8 rules, 8 channels, 512 bytes of advert
#                  history, no spam scorer)
#   rep-inject-log rep-inject + boards/common/packet_logging.conf + printk_pty.conf (shadow.py's self-test)
#   rep-nofilter   repeater with -DCONFIG_ZEPHCORE_PACKET_FILTER=n
#   room, comp     room server and companion of this tree
#   room-up, comp-up  the same roles from an unmodified zephcore/ in $PRISTINE (skipped when absent)
#   up-inject      rep-inject from the unmodified tree: upstream's repeater, for upgrade.py
#   up-f191        the same from ZephCore 1.19.1, for upgrade.py, built in $OLD191_WS (skipped when absent)
#   old-f1, old-f2 rep-inject of versions f1 and f2, for upgrade.py, built in $OLD_WS (skipped when absent)
#   old-f183, old-f190  rep-inject of 1.18.3-zephcore-f1 and 1.19.0-zephcore-f1, for upgrade.py, built in
#                  $OLD19_WS (skipped when absent)
#   old-f191, old-f191f2  rep-inject of 1.19.1-zephcore-f1 and -f2, for upgrade.py, built in $OLD191_WS (skipped
#                  when absent)
#   old-f192       rep-inject of 1.19.2-zephcore-f1, for upgrade.py, built in $WS (skipped when absent)
#
# Environment: WS (west workspace, default /work/ws), OUT (default /work/build/filter-device),
# PRISTINE (an unmodified zephcore/ app directory beside $WS/zephyr, default $WS/zephcore-up; from the
# host, keeping .gitattributes' CRLF for the loramac-node patches: git archive 1.19.2-zephcore zephcore,
# unpacked to $WS/zephcore-up; see ../README.md). OLD_WS (default /work/ws182): a west workspace at the
# Zephyr pin of f1 and f2, holding their trees as F1_TREE and F2_TREE (default $OLD_WS/zephcore-f1 and
# $OLD_WS/zephcore, the latter its manifest). OLD19_WS (default /work/ws190): a west workspace at the Zephyr
# pin of 1.18.3-f1 and 1.19.0-f1, holding their trees as F183_TREE and F190_TREE (default
# $OLD19_WS/zephcore-f183 and $OLD19_WS/zephcore, the latter its manifest). OLD191_WS (default /work/ws191): a
# west workspace at the Zephyr pin of 1.19.1, holding the trees of 1.19.1-f1, 1.19.1-f2, and ZephCore 1.19.1 as
# F191_TREE, F191F2_TREE, and UP191_TREE (default $OLD191_WS/zephcore-f191, $OLD191_WS/zephcore, its manifest, and
# $OLD191_WS/zephcore-up191); see ../README.md. F192_TREE (default $WS/zephcore-f192): the tree of 1.19.2-f1, whose
# Zephyr pin is this tree's.
set -u
WS=${WS:-/work/ws}
OUT=${OUT:-/work/build/filter-device}
PRISTINE=${PRISTINE:-$WS/zephcore-up}
OLD_WS=${OLD_WS:-/work/ws182}
F1_TREE=${F1_TREE:-$OLD_WS/zephcore-f1}
F2_TREE=${F2_TREE:-$OLD_WS/zephcore}
OLD19_WS=${OLD19_WS:-/work/ws190}
F183_TREE=${F183_TREE:-$OLD19_WS/zephcore-f183}
F190_TREE=${F190_TREE:-$OLD19_WS/zephcore}
OLD191_WS=${OLD191_WS:-/work/ws191}
F191_TREE=${F191_TREE:-$OLD191_WS/zephcore-f191}
F191F2_TREE=${F191F2_TREE:-$OLD191_WS/zephcore}
UP191_TREE=${UP191_TREE:-$OLD191_WS/zephcore-up191}
F192_TREE=${F192_TREE:-$WS/zephcore-f192}
HERE=$(cd "$(dirname "$0")" && pwd)
BOARD=native_sim/native/64
FEMTO=boards/linux_native/femtofox.conf
REP=boards/common/repeater.conf
mkdir -p "$OUT"
cd "$WS" || exit 1

variants=("$@")
[ ${#variants[@]} -eq 0 ] && variants=(tools rep rep-inject rep-inject-small rep-inject-log rep-nofilter room comp \
	room-up comp-up up-inject up-f191 old-f1 old-f2 old-f183 old-f190 old-f191 old-f191f2 old-f192)

wb() {
	local name=$1 app=$2
	shift 2
	echo "=== $name ($(date +%H:%M:%S))"
	rm -rf "${OUT:?}/$name"
	if west build -b $BOARD "$app" --pristine -d "$OUT/$name" -- "$@" > "$OUT/$name.log" 2>&1; then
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
			-DLFS_NO_WARN -o "$OUT/lfsimg" "$HERE/lfsimg.c" "$L/lfs.c" "$L/lfs_util.c" || rc=1
		python3 "$WS/zephcore/filter/tests/differential/build.py" --build-dir "$OUT/filter_native-build" \
			> "$OUT/filter_native.log" 2>&1 || { echo "filter_native build failed"; rc=1; }
		python3 "$WS/zephcore/filter/tests/differential/build.py" --capacity small \
			--build-dir "$OUT/filter_native-small" > "$OUT/filter_native-small.log" 2>&1 \
			|| { echo "filter_native-small build failed"; rc=1; }
		echo "=== tools: $OUT/lfsimg $OUT/filter_native-build/filter_native $OUT/filter_native-small/filter_native"
		;;
	rep) wb rep zephcore -DEXTRA_CONF_FILE="$FEMTO;$REP" || rc=1 ;;
	rep-inject)
		wb rep-inject zephcore -DEXTRA_CONF_FILE="$HERE/inject.conf;$REP" \
			-DZEPHYR_EXTRA_MODULES="$HERE/lora_inject" || rc=1 ;;
	rep-inject-log)
		wb rep-inject-log zephcore \
			-DEXTRA_CONF_FILE="$HERE/inject.conf;$REP;boards/common/packet_logging.conf;$HERE/printk_pty.conf" \
			-DZEPHYR_EXTRA_MODULES="$HERE/lora_inject" || rc=1 ;;
	rep-inject-small)
		wb rep-inject-small zephcore -DEXTRA_CONF_FILE="$HERE/inject.conf;$REP" \
			-DZEPHYR_EXTRA_MODULES="$HERE/lora_inject" -DCONFIG_ZEPHCORE_FILTER_MAX_RULES=8 \
			-DCONFIG_ZEPHCORE_FILTER_MAX_CHANNELS=8 -DCONFIG_ZEPHCORE_FILTER_ADVERT_BUCKET_BYTES=64 \
			-DCONFIG_ZEPHCORE_FILTER_SPAM=n || rc=1 ;;
	rep-nofilter) wb rep-nofilter zephcore -DEXTRA_CONF_FILE="$FEMTO;$REP" -DCONFIG_ZEPHCORE_PACKET_FILTER=n || rc=1 ;;
	room) wb room zephcore -DEXTRA_CONF_FILE="$FEMTO;boards/common/room_server.conf" || rc=1 ;;
	comp) wb comp zephcore -DEXTRA_CONF_FILE="$FEMTO" || rc=1 ;;
	room-up|comp-up)
		if [ ! -f "$PRISTINE/CMakeLists.txt" ]; then
			echo "=== $v skipped: no unmodified tree in $PRISTINE"
			continue
		fi
		if [ $v = room-up ]; then
			wb room-up "$PRISTINE" -DEXTRA_CONF_FILE="$FEMTO;boards/common/room_server.conf" || rc=1
		else
			wb comp-up "$PRISTINE" -DEXTRA_CONF_FILE="$FEMTO" || rc=1
		fi
		;;
	up-inject)
		if [ ! -f "$PRISTINE/CMakeLists.txt" ]; then
			echo "=== $v skipped: no unmodified tree in $PRISTINE"
			continue
		fi
		wb up-inject "$PRISTINE" -DEXTRA_CONF_FILE="$HERE/inject.conf;$REP" \
			-DZEPHYR_EXTRA_MODULES="$HERE/lora_inject" || rc=1 ;;
	old-f1|old-f2)
		tree=$F1_TREE
		[ $v = old-f2 ] && tree=$F2_TREE
		if [ ! -f "$tree/CMakeLists.txt" ] || [ ! -d "$OLD_WS/.west" ]; then
			echo "=== $v skipped: no tree in $tree or no west workspace in $OLD_WS"
			continue
		fi
		# the tree's own inject radio, built against its own Zephyr
		(cd "$OLD_WS" && wb $v "$tree" -DEXTRA_CONF_FILE="$tree/filter/tests/device/nativesim/inject.conf;$REP" \
			-DZEPHYR_EXTRA_MODULES="$tree/filter/tests/device/nativesim/lora_inject") || rc=1
		;;
	old-f183|old-f190)
		tree=$F183_TREE
		[ $v = old-f190 ] && tree=$F190_TREE
		if [ ! -f "$tree/CMakeLists.txt" ] || [ ! -d "$OLD19_WS/.west" ]; then
			echo "=== $v skipped: no tree in $tree or no west workspace in $OLD19_WS"
			continue
		fi
		(cd "$OLD19_WS" && wb $v "$tree" -DEXTRA_CONF_FILE="$tree/filter/tests/device/nativesim/inject.conf;$REP" \
			-DZEPHYR_EXTRA_MODULES="$tree/filter/tests/device/nativesim/lora_inject") || rc=1
		;;
	old-f191|old-f191f2|up-f191)
		case $v in
		old-f191) tree=$F191_TREE ;;
		old-f191f2) tree=$F191F2_TREE ;;
		up-f191) tree=$UP191_TREE ;;
		esac
		if [ ! -f "$tree/CMakeLists.txt" ] || [ ! -d "$OLD191_WS/.west" ]; then
			echo "=== $v skipped: no tree in $tree or no west workspace in $OLD191_WS"
			continue
		fi
		# ZephCore's tree has no inject radio of its own: the one of 1.19.1-f2
		inj=$F191F2_TREE/filter/tests/device/nativesim
		(cd "$OLD191_WS" && wb $v "$tree" -DEXTRA_CONF_FILE="$inj/inject.conf;$REP" \
			-DZEPHYR_EXTRA_MODULES="$inj/lora_inject") || rc=1
		;;
	old-f192)
		if [ ! -f "$F192_TREE/CMakeLists.txt" ]; then
			echo "=== $v skipped: no tree in $F192_TREE"
			continue
		fi
		wb $v "$F192_TREE" -DEXTRA_CONF_FILE="$F192_TREE/filter/tests/device/nativesim/inject.conf;$REP" \
			-DZEPHYR_EXTRA_MODULES="$F192_TREE/filter/tests/device/nativesim/lora_inject" || rc=1 ;;
	*) echo "unknown variant $v"; rc=2 ;;
	esac
done
exit $rc
