# Packet filter: design

Repeater packet filter for ZephCore: relay rules, a keyed channel store, and a per-origin advert rate limiter,
configured at runtime with `jfilter ...` CLI commands.

It is a native rewrite of the filter in [jhuebert/MeshCore](https://github.com/jhuebert/MeshCore), branch
`repeater-filter` (the *reference*). The pinned reference commit and the file-by-file mapping are in
[PROVENANCE.md](PROVENANCE.md). User documentation is [docs/FILTER.md](docs/FILTER.md).

## 1. Principles

1. **Same behaviour as the reference wherever a user or a test can observe it.** CLI syntax, every reply text,
   every verdict, counters, limits, and the persisted bytes match the reference at the pinned commit, apart from
   the command word (`jfilter`, [PARITY.md](PARITY.md) #14). A rule set that works on jhuebert's firmware works
   here with that word changed.
2. **ZephCore's structure everywhere else.** Tabs, ZephCore naming, Kconfig, Zephyr storage, and the event
   loop's deadlines. No Arduino idioms (`millis()`, `FILESYSTEM`, `ltoa`).
3. **Contained.** Everything lives in `zephcore/filter/`. Outside it there are only the hook lines listed in §4.
4. **Inert when left out.** With `CONFIG_ZEPHCORE_PACKET_FILTER=n` the build is the upstream build apart from
   the version string: every hook is inside `#if IS_ENABLED(CONFIG_ZEPHCORE_PACKET_FILTER)`.
5. **ZephCore invariants hold** (`AGENTS.md`): no heap in the filter, main thread only, no polling, bounded work per packet,
   and no retries or read-back checks added to make a symptom go away.
6. **Off until an operator switches it on.** A node with no loadable filter configuration starts with the
   filter off, unlike the reference, and `jfilter on` is saved like any other setting
   ([PARITY.md](PARITY.md) #13).

A deliberate difference from the reference is recorded in [PARITY.md](PARITY.md) with its reason. Anything not
listed there and not matching the reference is a bug.

## 2. Layout

```
zephcore/filter/
  README.md  DESIGN.md  PROVENANCE.md  PARITY.md  CHANGELOG.md
  Kconfig  CMakeLists.txt
  FilterConfig.h            capacities (Kconfig-backed, with host fallbacks)
  FilterRule.h              rule and channel records, constants
  FilterPattern.{h,cpp}     sender=/text= pattern language over TinyRegex
  FilterCodec.{h,cpp}       persisted byte format: header, rule record + CRC-16, channel record
  AdvertLimiter.{h,cpp}     per-origin advert window
  PacketFilter.{h,cpp}      rule list, channel store, evaluation, counters, load/save over streams
  FilterCli.{h,cpp}         the `jfilter ...` commands
  FilterFile.cpp            Zephyr storage adapter (firmware only)
  RepeaterFilter.cpp        RepeaterMesh members that attach the filter (firmware only)
  third_party/tinyregex/    kokke/tiny-regex-c as modified by the reference, verbatim
  docs/FILTER.md            user guide
  tests/                    host tests, reference oracle, differential and device tools (§6)
```

## 3. Modules

| Module | Depends on | Notes |
|---|---|---|
| `FilterPattern` | TinyRegex | `|` alternation, validation at `jfilter add` time, step budget; a budget abort is a non-match and is counted |
| `FilterCodec` | `FilterRule.h` | Explicit field-by-field little-endian encode/decode at pinned offsets. Never `memcpy` of a struct. |
| `AdvertLimiter` | `mesh::Packet` | RAM only; a window starts when the repeater decides to relay an advert, not when it is seen |
| `PacketFilter` | all of the above, `mesh::Packet`, `mesh::GroupChannel`, `mesh::Utils` | Pure logic. No Zephyr headers, no clock, no filesystem: time, airtime, region, and I/O are passed in. |
| `FilterCli` | `PacketFilter`, `FilterPattern` | A reply is at most 157 bytes including the NUL, the reference's limit; `RepeaterFilter.cpp` asserts at build time that the repeater's smallest reply buffer holds that. Region names resolve through a narrow interface. |
| `FilterFile`, `RepeaterFilter` | Zephyr, `RepeaterMesh` | The only files that include Zephyr or role headers. Not built for host tests. |

Decisions that shape the code:

- **Time.** Every entry point takes `uint64_t now_ms`, a monotonic uptime. The firmware passes `k_uptime_get()`.
  The reference folds a 32-bit `millis()` into 64 bits and needs its loop to notice the wrap; a 64-bit clock
  removes that.
- **Region.** The engine receives the arrival region as a name: `NULL` (direct route or unknown transport code),
  `"unscoped"` (the wildcard), or the region's canonical name. It never sees `RegionMap`.
- **Persisted format.** Byte-identical to the reference's version 7 file (5-byte header, 2-byte advert window,
  190-byte rule records each closed by a CRC-16/CCITT-FALSE, and 50-byte channel records). Reasons: the
  reference's byte fixtures port directly, the two implementations can be compared on saved bytes, and the
  `prob=` roll is salted with an FNV-1a digest of the record bytes, so matching bytes is what makes `prob=`
  decide the same packets as the reference. The digest is computed when a rule is created, edited, or loaded,
  and is cached in RAM. Versions below 7 never existed on ZephCore and are not read; an unknown version loads
  as defaults.
- **Saving.** One file, `<repeater base>/jfilter`, written with ZephCore's atomic replace
  (`zephcore_fs_atomic_write`: temp file, sync, rename; ADR 0008). The reference's scratch file, read-back, and
  backup copy exist for Arduino filesystems without an atomic rename and are not ported. A save is attempted
  once, about 3 s after the last edit; if it fails the config stays dirty until the next edit (the failure is
  logged only in a build with logging on, which release builds are not).
  `erase` cancels a pending save, so the erased config is not written back before the reboot. (Without the
  cancel the rules would return only if something else also wrote repeater data in the 2 s before the reboot;
  otherwise the next boot finds no repeater data and formats again.)
- **Default state.** `resetEmpty()` leaves the filter off, so first boot, `erase`, a damaged header, and an
  unknown version all start off, and the first-boot save writes that; a file that loads keeps the on/off flag
  in its header. While off, the filter offers no channel keys and evaluates, counts, or remembers nothing
  ([PARITY.md](PARITY.md) #13).
- **Migration and boot order.** The file was `<repeater base>/filter` up to `1.18.2-zephcore-f2` and
  `<repeater base>/filter_cfg` in 1.18.3-f1 and 1.19.0-f1. From 1.19.1-f1 it is `jfilter`, a name clear of
  upstream's growing `filter` names: `FwdFilter` took the file in 1.18.3 and the command in 1.19.1. At boot,
  before the console runs and before upstream's `loadFilter()`, a node without `jfilter` (`fs_stat` gives
  `-ENOENT`) loads `filter_cfg` or, without that, an old `filter` that starts with our version byte (`0x07`),
  and writes `jfilter` at once. `filter_cfg` is deleted only after `jfilter` is written; if the write fails,
  nothing is deleted, the deferred save tries once more 3 s later, and the next boot moves `filter_cfg` again.
  A `filter_cfg` that reappears later (a downgrade and back) is deleted when `jfilter` loads. Upstream's
  `loadFilter()`, which runs next, replaces any `<repeater base>/filter` that is not a table of its own, logging
  `filter: stored table not usable, cleared` once, so settings moved from f1 or f2 exist only in RAM until
  `jfilter` is written. No earlier release reads `jfilter`, so a downgrade to any of them starts without the settings. An old
  `filter` that is upstream's or unrecognized means a fresh node. Any other `fs_stat` error, an unreadable
  source, or a read error part-way through it means empty and off, with nothing written or deleted; the next
  boot tries again, except that upstream has by then replaced an old `filter` it could not load.
  `tests/device/nativesim/upgrade.py` proves it on firmware.
- **Wake-up.** The save deadline is folded into `RepeaterMesh::msUntilNextMaintenance()`, like the deferred ACL
  write. Nothing polls.
- **Content rules.** `chan=`, `sender=` and `text=` need a decrypted group payload. `RepeaterMesh` offers the
  stored channel keys to the mesh core (`searchChannelsByHash`), the core decrypts, `onGroupDataRecv` evaluates
  the whole rule list once and stashes the verdict, and `allowPacketForward` consumes it. The stash is cleared
  before each received packet.
- **Memory.** All state is inside the `PacketFilter` object, sized by Kconfig. Defaults: 32 rules, 32 channels,
  and 512 advert origins (about 13 KB); 8 / 8 / 32 on a SoC with 64 KB of RAM or less (about 2.8 KB). The filter allocates nothing, but
  ZephCore's decryption, which content rules use, takes 280 bytes of heap per packet; on small-RAM boards the
  advert memory is kept small to leave that room.

## 4. Hook surface

Everything outside `zephcore/filter/`. Each site in the role's source is guarded by
`CONFIG_ZEPHCORE_PACKET_FILTER`, so `git grep -n ZEPHCORE_PACKET_FILTER -- ':!zephcore/filter'` lists those; the
Kconfig and CMake entries are single lines, and the rest are whole files of this fork's own.

| File | Hook |
|---|---|
| `zephcore/Kconfig` | `rsource "filter/Kconfig"` |
| `zephcore/CMakeLists.txt` | `add_subdirectory(filter)`; the fork's suffix on `ZEPHCORE_FIRMWARE_VERSION` |
| `zephcore/app/RepeaterMesh.h` | include, the `PacketFilter` member, and declarations of the overrides and helpers defined in `RepeaterFilter.cpp`. Every name we add carries a packet-filter prefix (`_packet_filter`, `loadPacketFilter()`, ...) so it cannot clash with upstream's own `FwdFilter` names |
| `zephcore/app/RepeaterMesh.cpp` | `allowPacketForward` (check first, so upstream's twin guard and `FwdFilter` only see what this filter lets through; commit last, after upstream's own refusals), `onRecvPacket` (verdict scope), `handleCommand` (`jfilter` commands, ahead of upstream's `FwdFilter`, which answers `filter`), `begin` (load, inside upstream's once-per-node block and before upstream's `loadFilter()`), `loop` (deferred save), `msUntilNextMaintenance` (save deadline), and `formatFileSystem` (an erase cancels a pending save) |
| `README.md` | replaced by this fork's own README, which sends readers to upstream for everything but the filter |
| `.github/workflows/filter-tests.yml` | a new workflow that runs the filter's host tests; upstream's workflows are not edited |
| `.github/workflows/filter-release.yml` | a new workflow, generated from upstream's `build.yml` by `tools/release_workflow.py`: the same release pipeline, started only by hand and building repeater firmware only |
| `releasenotes/RELEASE_NOTES_<version>.md` | one new file per fork version |

No other upstream file changes. Upstream's docs, release notes, `tests/`, and CI files are not edited, so a
rebase onto a new ZephCore release only has to re-place these hooks.

### Where this departs from `AGENTS.md`

`AGENTS.md` is written for changes proposed to upstream ZephCore. This directory is carried by a fork whose
first requirement is that a rebase onto a new upstream release stays cheap. Where the two conflict, containment
wins, deliberately:

- The work follows upstream's `master` (releases), not `dev`, and upstream is merged in, not rebased onto,
  because the branch is published.
- The tests are their own project with their own catalogues, not cases in upstream's `tests/catalog.json`, and
  they run from their own CI workflow.
- The documentation is in this directory. Upstream's `docs/`, ADRs, and release notes are not edited; the
  top-level `README.md` is this fork's own.

Everything else in `AGENTS.md` applies: root cause, no band-aids, the smallest change, capability gating, the
comment diet, and every invariant.

## 5. Code conventions

- ZephCore-owned style, as in `helpers/MeshTimeSync.*`: tabs (width 8), `/* */` comments, `#pragma once`,
  SPDX line, `_member` names, and `camelCase` methods.
- File header: SPDX, one line on what the file is, and one line naming the reference file it was ported from.
- Comments say what the code does or the invariant it keeps, in a few lines. No history, no rationale essays.
- No heap, no `std::string`/containers, no exceptions, no recursion without a stated bound, and no `float`
  printf.
- Capacities and limits come from `FilterConfig.h`; a limit that is part of the persisted format is a literal
  with a `static_assert`, not a Kconfig value.
- Production code compiles without warnings in the firmware build, and the host-built files also with
  `-Wall -Wextra -Wpedantic -Werror`.

## 6. Testing

Host tests are their own CMake project in `tests/`, with their own cases and catalogues. They reuse upstream's
test entry point and Zephyr stubs (`tests/unit/main.cpp`, `test.h`, `tests/support/`) without modifying them.
`python3 zephcore/filter/tests/run.py run` builds and runs them; CI runs them on every push.

| Angle | Where | What it shows |
|---|---|---|
| Unit tests per module | `tests/unit/` | each contract, with expected values taken from the reference, not from this code |
| Recorded sessions | `tests/differential/sessions/`, replayed by the `vectors` area | the reference's exact answers to curated command and packet sequences, replayed with no network |
| Differential fuzzing | `tests/differential/fuzz.py`, also under `--sanitize`; in CI | random command and packet sequences fed to this code on ZephCore's mesh core and to the reference built from the pinned commit; every reply, verdict, counter, and saved byte is equal or a listed difference |
| Damaged files | `core_persist` tests, the fuzzer | a file cut or corrupted at any byte loads to the same state as in the reference, apart from the on/off state when the header is unusable (PARITY #13) |
| Mesh integration | `mesh_filter` tests | the real `Mesh.cpp` receive path with real crypto: decrypt, content verdict, forward decision |
| Capacities | `run.py --capacity` | the suite at the small-RAM sizes as well as the defaults |
| Coverage-guided fuzzing | `tests/fuzz/` | libFuzzer on the CLI, loader, packet path, patterns, and receive path, with invariant checks, under ASan and UBSan |
| Mutation | `tests/tools/mutate.py` | how many deliberate breakages of the code the suite notices. A manual tool, not run in CI; the last full run is recorded in `tests/tools/README.md` |
| Firmware as a Linux process | `tests/device/nativesim/` | the real repeater firmware, hooks and storage included, driven through its console with packets injected by a stand-in radio. Run by hand in the build container |
| Device | `tests/device/check.py`, `shadow.py` | the same console checks on a real board, and an experimental comparison of live traffic with a host prediction |

The host tests do not build `RepeaterFilter.cpp`, `FilterFile.cpp`, or the hooks; `tests/README.md` says what
stands in for them and where that copy differs. Only the last two rows execute that code.

## 7. Maintenance

**Branches.** `master` is an exact copy of upstream's `master` and is never committed to. `filter` is this
fork's default branch: upstream plus the filter. Upstream is brought in by merging `master` into `filter`.

**Versions.** The firmware version is upstream's with `-f<N>` appended: `1.18.2-zephcore-f1` is this fork's
first revision on ZephCore 1.18.2. A new ZephCore base resets N to 1; a change on the same base increments it.
It is the one `set(ZEPHCORE_FIRMWARE_VERSION ...)` line in `zephcore/CMakeLists.txt`, which the release workflow
also reads, so keep its form. The whole string must stay within 19 characters (the companion copies it into a
20-byte field), which leaves `-f1` to `-f9`. Each version gets a `releasenotes/RELEASE_NOTES_<version>.md`, written from `tools/RELEASE_NOTES_TEMPLATE.md`, and
an entry in [CHANGELOG.md](CHANGELOG.md).

**A new ZephCore release.**

1. Update `master` from upstream (fast-forward only) and merge it into `filter`.
2. Resolve the merge: `README.md` stays this fork's; the version line takes upstream's new version with `-f1`;
   the hooks in §4 are re-placed if upstream moved the code around them.
3. Run `tools/release_workflow.py` so the release workflow follows upstream's `build.yml`. If it stops, upstream
   changed one of the lines or jobs it rewrites: adjust the script.
4. Check the two things the hooks rely on that upstream could change silently:
   - `loadPacketFilter()` still runs before upstream's `loadFilter()` in `RepeaterMesh::begin()`. Upstream's
     rewrites any `<repeater base>/filter` that is not its own table, so ours must move an f1 or f2 file first.
   - `erase` still reboots sooner than the filter's 3 s save delay (`CommonCLI::scheduleReboot` waits 2 s). That
     is what keeps a save armed after an `erase` from landing on the freshly formatted volume.

   A shrunk remote reply buffer is not silent: a `static_assert` in `RepeaterFilter.cpp` fails the build.
5. Run the host tests, the differential fuzzer, and the native firmware check (`tests/device/nativesim/run.sh`),
   then the device script on a board.
6. Write the release notes and the changelog entry.

**A new reference commit.** Change the commit in `tests/oracle/PIN` and in `PROVENANCE.md`, run
`tests/differential/fuzz.py record --all` and read the diff of the recorded sessions, run the fuzzer, port what
diverged, update `PARITY.md` and `docs/FILTER.md`, and increment the version.

**A release.** Releases are built on GitHub by `.github/workflows/filter-release.yml`, which is upstream's
release pipeline started by hand (`gh workflow run filter-release.yml --ref filter`, or the Actions tab), cut
down to repeater firmware: it builds every published board in the repeater role only, names the GitHub release
after the version string, and attaches the release notes. A last job (`tools/release_downloads.py`) replaces
the notes' `<!-- downloads -->` line with a table of each device's install and update files. It marks the release as a pre-release, which in
upstream's pipeline also means no `firmware-dist` catalogue branch is published. Once it has run on a real repeater,
`gh release edit <tag> --prerelease=false --latest` makes it a normal release. Running it again for the same
version replaces that release. Upstream's own `build.yml` is disabled in the fork's settings so updating
`master` does not publish upstream's firmware from here.
