# Packet filter host tests

Hardware-free tests for `zephcore/filter/`. A separate CMake project from upstream's
`tests/`, which it reuses (`tests/unit/main.cpp`, `test.h`, `tests/support/`) but never edits.

Other test tools: [differential/](differential/README.md) (comparison with the reference),
[fuzz/](fuzz/README.md) (coverage-guided fuzzing), [device/](device/README.md) (firmware as a Linux
process, and a real board), [meshsim/](meshsim/README.md) (several firmwares in a simulated mesh), and
[tools/](tools/README.md) (mutation testing).

## Running

Runs on Linux and macOS. Needs Python 3.10+, CMake 3.20+, and Ninja on PATH, plus GCC or Clang
(`CXX`/`CC` are honoured). From the repository root:

```sh
python3 zephcore/filter/tests/run.py run                       # every area
python3 zephcore/filter/tests/run.py run --area core           # one area (repeatable)
python3 zephcore/filter/tests/run.py run --case FILT-CORE-001  # one case
python3 zephcore/filter/tests/run.py run --sanitize            # ASan + UBSan
python3 zephcore/filter/tests/run.py run --capacity small      # the sizes of a 64 KB board
python3 zephcore/filter/tests/run.py run --capacity 8,4,16,16,1   # any sizes, see below
python3 zephcore/filter/tests/run.py run --allow-missing       # a NOT-BUILT area is not a failure
python3 zephcore/filter/tests/run.py list                      # catalogued cases, no build
```

Builds go to `build-filter-tests/plain/` or `build-filter-tests/asan/` and are reused between
runs; a JSON summary of each run is written to `build-filter-tests/results/`. Concurrent runs
are safe: configure and build hold a lock, and cases run from a copy of the executables.

`--capacity` builds the suite with other filter capacities, as Kconfig sets them and `FilterConfig.h`
reads them: `RULES,CHANNELS,BUCKET,PAIRS,SPAM`, the last one 1 or 0 for a build with or without the spam
scorer. `default` is 32,32,512,128,1, and `small` is 8,8,64,128,0, the firmware default on a SoC with 64 KB of
RAM or less. The ranges are those of Kconfig (`capacity.py`); the smallest is 2,2,16,16,0. Each capacity has
its own build directory and combines with `--sanitize`. A test must be correct at every capacity: it
derives its sizes from `FILTER_MAX_*`, and a part that needs more rules or channels than the build
holds checks instead that the next one is refused (`fits()` in `support/capacity_fit.h`) and writes
a `note:` line on stderr. The runner prints every note under its case's `PASS` line and counts the
passing cases that wrote one, in the summary (`237 passed (22 with a note)`) and in the JSON
summary (`passed_with_notes`, and `notes` per case): a run at a smaller capacity is not full
coverage.

Mutation testing (break the production code on purpose, check that a case fails) is
`tools/mutate.py`; see [tools/README.md](tools/README.md).

Every case runs in its own process (`filter_<area> --case <id>`) and passes only with exit code 0
and stdout exactly `PASS <id>`, so diagnostics go to stderr. A case that runs longer than 10 s
(60 s with `--sanitize`, whose builds run several times slower) is stopped and reported as an error:
the limit detects a hang and is not a speed requirement. Exit code: 0 when everything selected
passed, 1 on any failure (a run in which no case ran is a failure), 2 for bad arguments or
catalogues.

## Areas

`unit/<area>_*.cpp` belongs to `<area>` and is built into the executable `filter_<area>`. The
area table at the top of `CMakeLists.txt` names each area's production sources:

| Area | Production sources (in `zephcore/filter/`) |
|---|---|
| `support` | none (tests of the scaffold itself) |
| `pattern` | `FilterPattern.cpp`, `third_party/tinyregex/TinyRegex.cpp` |
| `deadpair` | `DeadPairs.cpp`, plus ZephCore's own `helpers/FwdFilter.cpp` to compare it with |
| `spam` | `SpamScorer.cpp` |
| `core` | `pattern`, `deadpair`, and `spam` + `FilterCodec.cpp`, `AdvertLimiter.cpp`, `PacketFilter.cpp` |
| `cli`, `vectors` | `core` + `FilterCli.cpp` |
| `mesh` | as `cli`, plus ZephCore's mesh core (`Mesh.cpp`, `Dispatcher.cpp`, packet pool, `Identity.cpp`, and monocypher) |

An area whose production sources do not all exist is not configured and is reported
`NOT-BUILT`, which fails the run unless `--allow-missing` is given (`--case` on one of its cases
fails regardless). An area with no test sources at all is reported but is not a failure. `mesh`
is the exception: without the filter sources it still builds `unit/mesh_smoke_*.cpp`
with `FILTER_TEST_HAVE_FILTER=0`; its other files are `NOT-BUILT` until the filter exists.

Every area links ZephCore's `Packet.cpp`, `Utils.cpp`, and `compat/SHA256.cpp` over the host
crypto below. Production filter sources compile with `-Werror` on top of
`-Wall -Wextra -Wpedantic`; ZephCore and upstream test headers are system includes, so their
warnings do not count against filter code. `FilterFile.cpp` and `RepeaterFilter.cpp` are
firmware-only and never built here.

## Adding a test

1. Write `TEST(symbol, "FILT-<AREA>-NNN", "name")` in `unit/<area>_<topic>_tests.cpp`, using
   `CHECK` from `test.h`. A new file needs no CMake edit; a new area needs a row in the table.
2. Add `{"id", "name", "source"}` to `catalog.d/<area>.json` (same schema as `tests/catalog.json`;
   `source` is the repo-relative path). The runner fails on any case missing from, extra to,
   renamed in, or duplicated across the catalogues. IDs are unique across areas.
3. Write expected values independently of the code under test (a standard, the reference's own
   expectations, or a hand-derived byte layout), never by running the code.

Helpers in `support/`:

- `capacity_fit.h`: `if (!fits("part", rules, chans)) return;` guards a part that needs more rules
  or channels than the build holds; `fitsCli()` also checks the console's refusals (areas that link
  `FilterCli.cpp`).
- `packet_builder.h`: `makePacket(spec)` for any route, path (hash size 1-3), and SNR;
  `toWire`/`fromWire` (real `Packet::writeTo`/`readFrom`); `advertPayload`/`makeAdvert`;
  `publicChannel()`, `hashtagChannel("#name")`, `makeChannel(psk)`; `makeGroupText` and
  `makeGroupData` (encrypted exactly as the companion sends); `decryptGroupPayload`; hex helpers.
- `mesh_fixture.h` (`mesh` area): `MeshFixture` runs a real `mesh::Mesh` and feeds frames through
  the radio receive path (`receive(packet)`); `RecordingMesh` offers `channels`, records group
  deliveries and forward queries in order (`events`, e.g. `"SGF"`) and takes its forward verdict
  from the overridable `decideForward()`; `transmitAll()` returns what the node sent;
  `makeSignedAdvert` signs as `Mesh::createAdvert` does (unsigned adverts never reach forwarding).
- Real SHA-256 and AES: call `mesh::Utils` (`sha256`, `encryptThenMAC`, ...) or the `SHA256`
  class as production code does.

## Host substitutes and their limits

- **PSA Crypto** is replaced by `support/psa/crypto.h` + `host_psa.cpp`, on SHA-256, HMAC-SHA-256,
  and AES-128 written from FIPS 180-4, RFC 2104, and FIPS 197 (`host_crypto.cpp`). ZephCore's own
  `Utils.cpp` and `SHA256.cpp` run unchanged on top, so padding, MAC length, and return values are
  production behaviour. Proven by known-answer tests (`support` area). Not proven: that the
  firmware's PSA backend gives the same results on target, constant-time behaviour, and key storage.
- **Zephyr**: logging is discarded (`tests/support/zephyr/`), `printk` writes to stderr,
  `sys_reboot` throws (only `Utils::cryptoPanicReboot` reaches it). No kernel, threads, or timers.
- **Radio and clock** are upstream's scripted `Radio` and fake `Clock`
  (`tests/support/dispatcher_fixture.h`); the RNG is deterministic. No IRQs, airtime, or LBT.
- Upstream's `tests/support/hash_capture.*` (marker bytes instead of SHA-256) is not used.
- Host and targets are little-endian; big-endian behaviour is not covered.

## What the host tests do not cover

- `RepeaterFilter.cpp`, `FilterFile.cpp`, and the hook lines in `zephcore/app/RepeaterMesh.cpp` are
  not built by any host test.
- `support/filter_mesh.h` stands in for them in the `mesh` and `vectors` areas and in
  `differential/`. It is a copy of that attachment kept by hand: a reviewer compared it line by line
  with the firmware on 2026-12-01, and nothing keeps the two in sync. Its known divergences:
  - the arrival region (`recv_pkt_region`) is an input, where `RepeaterMesh::onRecvPacket` derives
    it from the packet;
  - the stock forwarding checks are one boolean, before the region check: `disable_fwd`, the flood
    hop limits, loop detection, and the refusals upstream's repeater adds after the region check
    (the twin guard, `roleAllowsForward`, and its own dead-pair filter, `FwdFilter::onRequest`). Each only
    refuses, so their order relative to the region check changes nothing the filter sees; the upstream
    receive-time hooks (`filterRecvFloodPacket`, twin bookkeeping, and `FwdFilter::noteReply`) are not
    mirrored;
  - what `handleCommand` does itself (blank lines, leading spaces, the remote `xx|` header, the
    routing of `region load`, and passing `filter` on to upstream's `FwdFilter`) is not mirrored;
  - the reply buffer sizes are literals copied from the firmware;
  - that `loop()` and `msUntilNextMaintenance()` call the save hooks is not exercised;
  - the file store is in memory: `jfilter`, `filter_cfg` of 1.18.3-f1 to 1.19.0-f1, and the old `filter` of
    f1 and f2, each with fault switches for the fs calls the firmware makes (stat, open, read, atomic write,
    and unlink); its unlink aborts on any name but `filter_cfg`.
- That the repeater asks the radio for no airtime estimate while the filter is off (`RepeaterFilter.cpp`
  passes 0, and so does `filter_mesh.h`) is not observable: `checkPacket` and `checkContent` return
  before they use the value, so a test passing the real estimate instead gets the same results.
- The firmware-side check is in [device/](device/README.md).
