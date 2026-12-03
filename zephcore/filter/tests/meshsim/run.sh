#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# The packet filter across a simulated mesh of real firmwares. One command, inside the west workspace
# container (docs/LINUX_NATIVE.md):
#
#   bash zephcore/filter/tests/meshsim/run.sh                  build, then every scenario
#   SKIP_BUILD=1 bash zephcore/filter/tests/meshsim/run.sh     reuse the builds in $OUT
#   bash zephcore/filter/tests/meshsim/run.sh --only s2,s7     some scenarios (s0 first if s1 is wanted)
#
# Environment: SEED (default 1), OUT (default /work/build/meshsim). Logs go to $OUT/run-seed$SEED/.
# Needs TCP ports 5000 and 5001 free (the two companions).
set -u
OUT=${OUT:-/work/build/meshsim}
SEED=${SEED:-1}
HERE=$(cd "$(dirname "$0")" && pwd)
if [ "${SKIP_BUILD:-0}" != 1 ]; then
	OUT=$OUT bash "$HERE/build.sh" || { echo "build failed"; exit 1; }
fi
RUN=$OUT/run-seed$SEED
rm -rf "$RUN"
exec python3 "$HERE/meshsim.py" --builds "$OUT" --out "$RUN" --seed "$SEED" "$@"
