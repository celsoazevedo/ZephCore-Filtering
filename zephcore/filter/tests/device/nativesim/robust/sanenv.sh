# SPDX-License-Identifier: MIT
# Sourced by robust/ scripts: sanitizer runtime options and the report scan.

# san_env DIR: every sanitized process started from here on stops at its first report. ASan writes it to
# DIR/asan.<pid>; UBSan (GCC's, linked with ASan) ignores log_path and writes to the process's stderr, so
# the scan below also reads the logs that captured it. Leak checking is off: native_sim exits through its
# own stubs or SIGKILL.
san_env() {
	export ASAN_OPTIONS="halt_on_error=1:abort_on_error=1:detect_leaks=0:detect_stack_use_after_return=1:strict_string_checks=1:check_initialization_order=1:log_path=$1/asan"
	export UBSAN_OPTIONS="halt_on_error=1:abort_on_error=1:print_stacktrace=1:log_path=$1/ubsan"
}

# san_reports DIR [LOG ...]: one line per report file in DIR and per sanitizer line in the logs; empty if none.
san_reports() {
	local dir=$1
	shift
	local f
	for f in "$dir"/asan.* "$dir"/ubsan.*; do
		[ -s "$f" ] || continue
		echo "$f: $(grep -m1 -E 'ERROR: AddressSanitizer|runtime error|SUMMARY' "$f" | cut -c1-200)"
	done
	for f in "$@"; do
		[ -f "$f" ] || continue
		grep -m3 -E 'ERROR: AddressSanitizer|runtime error:|UndefinedBehaviorSanitizer|LeakSanitizer|=== exit (-6|134)$' "$f" \
			| sed "s|^|$f: |" | cut -c1-240
	done
}
