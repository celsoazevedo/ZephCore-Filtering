#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# longrun.py's standard runs (inside the build container).
#
#   longrun.sh full        62 days on the plain `fast` build: 52 days without a reboot (crossing 2^32 ms),
#                          then a reboot every 2.5 days (about 3 hours of wall time, 20 minutes pinned)
#   longrun.sh wrap-asan   4 days on `fast-asan`, starting 2 days before 2^32 ms (about 35 minutes, 20 pinned)
#   longrun.sh churn       10 days on `fast-small` with a 36 h advert window and 300 advertising nodes, so that its
#                          64-byte history buckets give false positives, a reboot every 2.5 days (about 35
#                          minutes, 3 pinned)
#
# CPU=N pins the firmware to host CPU N (much faster, see longrun.py --cpu); TAG=x names the result
# directory <run>x, so a second run does not replace the first.
# Needs robust/build.sh tools fast fast-asan fast-small. Results in $OUT/longrun/<run><TAG>/ (summary.json, points.json,
# longrun.log), the console output in $OUT/longrun/<run><TAG>.out.
set -u
OUT=${OUT:-/work/build/robust}
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/sanenv.sh"
RES=$OUT/longrun
mkdir -p "$RES"
RUN=${1:-full}
N=$RUN${TAG:-}
COMMON=(--lfsimg "$OUT/lfsimg" --filter-native "$OUT/filter_native-build/filter_native" --workdir "$RES/$N")
[ -n "${CPU:-}" ] && COMMON+=(--cpu "$CPU")
rm -rf "${RES:?}/$N" "$RES/san-$N"
mkdir -p "$RES/san-$N"
case $RUN in
full)
	python3 "$HERE/longrun.py" --exe "$OUT/fast/zephyr/zephcore_native_linux.exe" "${COMMON[@]}" \
		--days 62 --continuous-days 52 --reboot-days 2.5 --check-hours 6 > "$RES/$N.out" 2>&1 ;;
wrap-asan)
	san_env "$RES/san-$N"
	python3 "$HERE/longrun.py" --exe "$OUT/fast-asan/zephyr/zephcore_native_linux.exe" "${COMMON[@]}" \
		--start-ms $(( (1 << 32) - 2 * 86400000 )) --days 4 --continuous-days 4 --check-hours 2 \
		--san-dir "$RES/san-$N" > "$RES/$N.out" 2>&1 ;;
churn)
	python3 "$HERE/longrun.py" --exe "$OUT/fast-small/zephyr/zephcore_native_linux.exe" "${COMMON[@]}" \
		--filter-native "$OUT/filter_native-small/filter_native" --days 10 --continuous-days 2.5 \
		--reboot-days 2.5 --check-hours 6 --origins 300 --hours 36 --bucket-bytes 64 --traffic-mean-s 15 \
		> "$RES/$N.out" 2>&1 ;;
*) echo "usage: longrun.sh full|wrap-asan|churn"; exit 2 ;;
esac
rc=$?
rep=$(san_reports "$RES/san-$N" "$RES/$N/longrun.log")
if [ $rc -eq 0 ] && [ -z "$rep" ]; then
	echo "PASS $N: $(tail -1 "$RES/$N.out")"
else
	echo "FAIL $N (rc $rc): $(grep -h FINDING "$RES/$N.out" | head -3)${rep:+ sanitizer: $rep}"
	exit 1
fi
