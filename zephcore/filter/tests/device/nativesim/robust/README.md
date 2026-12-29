# Robustness runs of the native repeater

The real repeater firmware (glue code, hooks, mesh core, storage) as a `native_sim` process, built with
sanitizers, fed hostile input and run for weeks of simulated uptime. Test tools only; nothing here is built
into firmware. Run inside the west workspace container, as `../run.sh` is (`docs/LINUX_NATIVE.md`); the
image needs `pip install -r zephyr/scripts/requirements-base.txt pynacl cryptography` and gdb.

## Commands

One command per angle, from the workspace root. `OUT` (default `/work/build/robust`) holds builds and results.

```sh
R=zephcore/filter/tests/device/nativesim/robust
bash $R/build.sh                       # tools and every variant below (about 1 minute)
bash $R/sancheck.sh                    # ../run.sh's firmware steps on the ASan + UBSan builds (about 45 minutes)
bash $R/hostile.sh all 25              # console, packets, storage, powercut: 25 minutes each, in parallel
bash $R/hostile.sh packets 25 2        # one angle; the third argument is the seed
VARIANT=asan-small FN=$OUT/filter_native-small/filter_native TAG=-small bash $R/hostile.sh packets 25
bash $R/longrun.sh full                # 62 days of uptime, crossing 2^32 ms (about 3 hours)
bash $R/longrun.sh wrap-asan           # 4 days around 2^32 ms under ASan + UBSan (about 35 minutes)
bash $R/longrun.sh churn               # 10 days, 300 advertising nodes, small advert history (about 35 minutes)
CPU=12 TAG=-pinned bash $R/longrun.sh full   # the same, pinned to host CPU 12: about 20 minutes
```

Each prints `PASS` or `FAIL` with the findings; details are in `$OUT/results-san/`, `$OUT/hostile/` and
`$OUT/longrun/` (a `summary.json` and a full log per run). The `hostile.py` and `longrun.py` docstrings say
what each angle does and checks.

## How it works

- **Sanitizers.** `sanitize.conf` sets `CONFIG_ASAN`, `CONFIG_UBSAN` and `CONFIG_ASAN_RECOVER=n`; `build.sh` adds
  `-fno-sanitize-recover=undefined`, so the first report of either ends the process. `sanenv.sh` sets the
  runtime options. ASan writes its report to a file; GCC's UBSan, linked with ASan, ignores `log_path` and
  writes to stderr, so the scripts also scan the captured firmware output.
- **Hostile input** (`hostile.py`): commands from the differential fuzzer's grammar
  (`../../../differential/fuzzgen.py`), raw bytes, CLI messages over the mesh from a logged-in admin,
  packet floods through the stand-in radio, a nearly full LittleFS volume (`lfsimg` writes a filler file),
  damaged filter files, and power cuts. After each phase the filter must reload to what the console showed,
  and the console after a boot must show what `filter_native` loads from the same file.
- **Accelerated time** (`longrun.py`). The firmware forces real-time mode at boot
  (`adapters/transport/linux_native_setup.c`), but `--rt-ratio` still scales it. The plain build then runs
  at about 430 times real time and the ASan build at about 150 times. Pinned to one host CPU (`CPU=N`,
  `longrun.py --cpu`) they reach about 6000 and 330 times: native_sim runs one thread at a time, and
  unpinned every hand-over between its threads crosses cores. What remains is mostly the PTY UART
  driver's 10 ms receive poll. At those speeds the tool sends fewer packets per simulated hour. The `fast` builds pass
  `--lora-inject-poll-ms` to `../lora_inject`, so the stand-in radio's own poll costs little, and leave out the radio's
  log line for every 2 minutes without a packet, which would never let the console go quiet. `--start-ms` sets the
  kernel's tick counter with gdb before the console attaches, so a boot can start just before 2^32 ms. Counters are
  checked against a
  model computed from the uptime the radio logs for every reception, including the false positives of the
  advert history's Bloom filter; the spam scorer's against `filter_native`, given the same texts at the same uptimes.

## Limits

- `native_sim/native/64` only: `unsigned long` is 64 bits, unlike on the ARM targets, so a 32-bit
  `unsigned long` overflow cannot show here. The mesh core's clock is `k_uptime_get_32()` on every target,
  so its wrap at 2^32 ms does show.
- Zephyr's log timestamps are 32-bit microsecond cycles and wrap every 71.6 minutes; `longrun.py` uses
  differences only. `devlib.saves_since()` reads them as absolute times, so it is not usable past 71 minutes.
- Under ASan a save takes about 125 ms longer, so `check.py`'s wall-clock power-cut boundary
  (3.0 s +- 0.15 s) can fail on the ASan build while the delay on the firmware's clock is exact.
- The radio driver, real flash, and real time are not exercised (see `../../README.md`).
