#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Every power-cut test of the filter's saved settings, in one command, inside the west workspace container:
#
#   bash zephcore/filter/tests/device/nativesim/powercut/run.sh [--cuts N] [--workers W] [--seed S] [STEP ...]
#
# N (default 5000) is the number of cuts during ordinary saves at the default capacity. The other torture
# steps scale from it: small N/5 (8 rules, 8 channels), slow N/5 (flash timing simulated), cycles N/5 (littlefs
# relocations every few dozen saves), others N/10, reboot N/10 + N/10 with slow flash, migrate N/30 + N/30 with slow
# flash, erase N/50 + N/50 with slow flash. The precise steps cut at every flash write and erase of one recorded
# operation and do not scale; precise-aged does so on the images the save and cycles steps left behind (hundreds of saves old), and
# precise-double on images a cut inside the relocating save left (a second cut during the repair). upgrade cuts, and
# lets fail, every write of the first boot after each earlier release, and of the first save after 1.19.1-f2, on
# the images ../upgrade.py kept in SEEDS; it is skipped without them.
# STEP names a subset: save small slow cycles others reboot migrate erase precise precise-reboot precise-aged
# precise-double upgrade.
# SKIP_BUILD=1 reuses the builds in $OUT. Results (JSON and logs) go to $OUT/results/.
set -u
WS=${WS:-/work/ws}
OUT=${OUT:-/work/build/powercut}
WORK=${WORK:-/work/pcut-run}
SEEDS=${SEEDS:-/work/build/filter-device/results/work-upgrade}
HERE=$(cd "$(dirname "$0")" && pwd)
CUTS=5000
WORKERS=12
SEED=1
steps=()
while [ $# -gt 0 ]; do
	case $1 in
	--cuts) CUTS=$2; shift 2 ;;
	--workers) WORKERS=$2; shift 2 ;;
	--seed) SEED=$2; shift 2 ;;
	-h|--help) sed -n '3,15p' "$0"; exit 0 ;;
	*) steps+=("$1"); shift ;;
	esac
done
[ ${#steps[@]} -eq 0 ] && steps=(save small slow cycles others reboot migrate erase precise precise-reboot precise-aged
	precise-double upgrade)

if [ "${SKIP_BUILD:-0}" != 1 ]; then
	bash "$HERE/build.sh" || { echo "build failed"; exit 1; }
fi
EXE=zephyr/zephcore_native_linux.exe
FN=$OUT/filter_native-build/filter_native
FN8=$OUT/filter_native-small/filter_native
RES=$OUT/results
mkdir -p "$RES" "$WORK"
PC=(python3 "$HERE/powercut.py")

status=0
summary=()
run() {
	local name=$1
	shift
	echo
	echo "######## $name ($(date +%H:%M:%S))"
	"$@" --seed "$SEED" --workers "$WORKERS" --lfsimg "$OUT/lfsimg" --workdir "$WORK/$name" \
		--json "$RES/$name.json" 2>&1 | tee "$RES/$name.out"
	local rc=${PIPESTATUS[0]}
	summary+=("$name: $(tail -1 "$RES/$name.out")")
	[ "$rc" -eq 0 ] || status=1
}
torture() {
	local name=$1 variant=$2 fn=$3 kind=$4 cuts=$5
	[ "$cuts" -ge 1 ] || cuts=1
	run "$name" "${PC[@]}" torture --kind "$kind" --cuts "$cuts" --exe "$OUT/$variant/$EXE" --fn "$fn"
}
precise() {
	local name=$1 variant=$2 fn=$3
	shift 3
	run "$name" "${PC[@]}" precise --target "$@" --exe "$OUT/$variant/$EXE" --fn "$fn"
}

for s in "${steps[@]}"; do
	case $s in
	save) torture save rep "$FN" save "$CUTS" ;;
	small) torture small rep-small "$FN8" save $((CUTS / 5)) ;;
	slow) torture slow rep-slow "$FN" save $((CUTS / 5)) ;;
	cycles) torture cycles rep-cycles "$FN" save $((CUTS / 5)) ;;
	others) torture others rep "$FN" others $((CUTS / 10)) ;;
	reboot)
		torture reboot rep "$FN" reboot $((CUTS / 10))
		torture reboot-slow rep-slow "$FN" reboot $((CUTS / 10)) ;;
	migrate)
		torture migrate rep "$FN" migrate $((CUTS / 30))
		torture migrate-slow rep-slow "$FN" migrate $((CUTS / 30)) ;;
	erase)
		torture erase rep "$FN" erase $((CUTS / 50))
		torture erase-slow rep-slow "$FN" erase $((CUTS / 50)) ;;
	precise)
		precise precise rep "$FN" save compact migrate erase
		precise precise-small rep-small "$FN8" save
		precise precise-reloc rep-cycles "$FN" reloc ;;
	precise-reboot) precise precise-reboot rep "$FN" reboot --faults ;;
	precise-aged)
		precise precise-aged rep "$FN" save --base "$WORK/save/w00/flash.bin"
		precise precise-aged-cycles rep-cycles "$FN" save erase --base "$WORK/cycles/w00/flash.bin" ;;
	precise-double)
		R=$WORK/precise-reloc/precise-reloc
		precise precise-double-orphan rep-cycles "$FN" save --base-cut "$R" --cut-at orphan
		precise precise-double-rename rep-cycles "$FN" save --base-cut "$R" --cut-at before-rename ;;
	upgrade)
		for r in f1 f2 f183 f190 f191 f191f2; do
			[ -f "$SEEDS/upgrade-$r-on/seed.bin" ] || { echo "upgrade from $r skipped: no image in $SEEDS"; continue; }
			precise "upgrade-$r" rep "$FN" upgrade --faults --base "$SEEDS/upgrade-$r-on/seed.bin"
		done
		[ -f "$SEEDS/upgrade-f191f2-on/seed.bin" ] &&
			precise upgrade-f191f2-save rep "$FN" save --faults --base "$SEEDS/upgrade-f191f2-on/seed.bin" ;;
	*) echo "unknown step $s"; exit 2 ;;
	esac
done

echo
echo "######## summary (results in $RES)"
printf '%s\n' "${summary[@]}"
exit $status
