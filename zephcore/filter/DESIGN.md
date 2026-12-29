# Packet filter: design

Repeater packet filter for ZephCore: relay rules, a keyed channel store, a per-origin advert rate limiter, a back-off
for flood requests nobody answers (dead pairs), and a scorer for message floods, configured at runtime with
`filter ...` CLI commands. It takes the place of ZephCore's own request filter (§4).

It is a native rewrite of the filter in [jhuebert/MeshCore](https://github.com/jhuebert/MeshCore), branch
`repeater-filter` (the *reference*). The pinned reference commit and the file-by-file mapping are in
[PROVENANCE.md](PROVENANCE.md). User documentation is [docs/FILTER.md](docs/FILTER.md).

## 1. Principles

1. **Same behaviour as the reference wherever a user or a test can observe it.** CLI syntax, every reply text,
   every verdict, counters, and limits match the reference at the pinned commit, apart from the differences in
   [PARITY.md](PARITY.md). A rule set that works on jhuebert's firmware works here.
2. **ZephCore's structure everywhere else.** Tabs, ZephCore naming, Kconfig, Zephyr storage, and the event
   loop's deadlines. No Arduino idioms (`millis()`, `FILESYSTEM`, `ltoa`).
3. **Contained.** Everything lives in `zephcore/filter/`. Outside it there are only the hook lines listed in §4.
4. **Inert when left out.** With `CONFIG_ZEPHCORE_PACKET_FILTER=n` the build is the upstream build, its own request
   filter included, apart from the version string: every hook is inside
   `#if IS_ENABLED(CONFIG_ZEPHCORE_PACKET_FILTER)`.
5. **ZephCore invariants hold** (`AGENTS.md`): no heap in the filter, main thread only, no polling, bounded work per
   packet, and no retries or read-back checks added to make a symptom go away.
6. **Off until an operator switches it on.** A node with no loadable filter configuration starts with the
   filter off, unlike the reference, and `filter on` is saved like any other setting
   ([PARITY.md](PARITY.md) #13). The advert window, dead pairs, and the scorer also have their own settings, off by
   default as in the reference.
7. **An upgrade loses nothing.** Every release loads the settings of every earlier one, and never deletes the old copy
   before the new one is written (§3, "Storage"). Out of our hands: ZephCore 1.19.1 replaces the file of a 1.18.2
   release.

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
  FilterCodec.{h,cpp}       persisted byte format: header, rule record + CRC-16, channel record, extension block
  AdvertLimiter.{h,cpp}     per-origin advert window
  DeadPairs.{h,cpp}         back-off for flood requests whose target never answers
  SpamScorer.{h,cpp}        behaviour score for decrypted group text
  PacketFilter.{h,cpp}      rule list, channel store, evaluation, counters, load/save over streams
  FilterCli.{h,cpp}         the `filter ...` commands
  FilterFile.cpp            Zephyr storage adapter (firmware only)
  RepeaterFilter.cpp        RepeaterMesh members that attach the filter (firmware only)
  FwdFilterOff.h            stands in for upstream's helpers/FwdFilter.h (firmware only)
  third_party/tinyregex/    kokke/tiny-regex-c as modified by the reference, verbatim
  docs/FILTER.md            user guide
  tests/                    host tests, reference oracle, differential and device tools (§6)
```

## 3. Modules

| Module | Depends on | Notes |
|---|---|---|
| `FilterPattern` | TinyRegex | `|` alternation, validation at `filter add` time, step budget; a budget abort is a non-match and is counted |
| `FilterCodec` | `FilterRule.h` | Explicit field-by-field little-endian encode/decode at pinned offsets. Never `memcpy` of a struct. |
| `AdvertLimiter` | `mesh::Packet` | A Bloom filter in 8 time buckets, RAM only; a window starts when the repeater decides to relay an advert, not when it is seen |
| `DeadPairs` | `mesh::Packet` | RAM only. Flood `REQ` by (source byte, target byte), `ANON_REQ` by (4 key bytes, target byte). Thresholds are constants, as in the reference |
| `SpamScorer` | nothing | RAM only, all integer arithmetic. Scores every decrypted group text, and is asked for a drop only when no rule decided. Left out by `CONFIG_ZEPHCORE_FILTER_SPAM=n` |
| `PacketFilter` | all of the above, `mesh::Packet`, `mesh::GroupChannel`, `mesh::Utils` | Pure logic. No Zephyr headers, no clock, no filesystem: time, airtime, region, and I/O are passed in. |
| `FilterCli` | `PacketFilter`, `FilterPattern` | A reply is at most 157 bytes including the NUL, the reference's limit; `RepeaterFilter.cpp` asserts at build time that the repeater's smallest reply buffer holds that. Region names resolve through a narrow interface. `FILTER_CLI_WORD` is `filter`; `jfilter` is an exact alias ([PARITY.md](PARITY.md) #14). |
| `FilterFile`, `RepeaterFilter`, `FwdFilterOff.h` | Zephyr, `RepeaterMesh` | The only files that include Zephyr or role headers. Not built for host tests. |

Decisions that shape the code:

- **Time.** Every entry point takes `uint64_t now_ms`, a monotonic uptime. The firmware passes `k_uptime_get()`.
  The reference folds a 32-bit `millis()` into 64 bits and needs its loop to notice the wrap; a 64-bit clock
  removes that.
- **Region.** The engine receives the arrival region as a name: `NULL` (direct route or unknown transport code),
  `"unscoped"` (the wildcard), or the region's canonical name. It never sees `RegionMap`.
- **RSSI.** A packet does not carry its RSSI, so `packetFilterReceives()` records the radio's last reading as the first
  thing in `onRecvPacket`, for every packet, filter on or off. There is one record, the packet's pointer and its dBm,
  which the next packet replaces; a packet other than the recorded one never matches `rssi=`. One is enough, as the core
  finishes each packet before it reads the next ([PARITY.md](PARITY.md) #19). Should another packet finish arriving
  before the hook runs, the reading is that packet's; the SNR has the same gap.
- **Persisted format.** Two parts:
  1. The reference's version 7 layout: 5-byte header, 2-byte advert window, 190-byte rule records each closed by a
     CRC-16/CCITT-FALSE, and 50-byte channel records. The reference's byte fixtures port directly, the two
     implementations can be compared on saved bytes, and the `prob=` roll is salted with an FNV-1a digest of the record
     bytes, so matching bytes make `prob=` decide the same packets. The digest covers the version 7 payload only, as in
     the reference; it is computed when a rule is created, edited, or loaded, and cached in RAM.
  2. An **extension block** after the channel records, for what version 7 cannot hold: the dead-pair switch, the
     scorer's mode and threshold, and, for each rule with `src=` or `rssi=`, its index, those conditions, and its real
     enabled flag. It starts with a magic and a version, its fields carry their length so that a reader can skip those
     it does not know, and it ends with a CRC-16. It is written only when it holds something that is not a default. The
     layout is in `FilterCodec.h`. The block must end the file: one that is damaged, or has so much as a byte after it,
     is discarded whole.

  **Safety rule.** A rule with `src=` or `rssi=` is written as *disabled* in its version 7 record, and its real flag is
  in the block. Firmware that does not know the block (1.19.1-f1 ignores trailing bytes), and this firmware when the
  block is missing or damaged, then sees a rule that does nothing, never one that lost its narrowing condition and drops
  far too much. The price: a `forward` rule that is off no longer exempts its packets from a broader drop rule below it.
  Any later condition that version 7 cannot hold must follow this rule.

  A build without the scorer keeps a saved mode and threshold in the file. The reference now keeps its settings in a
  store shared with its other features (`/fork_cfg`), which is not ported ([PARITY.md](PARITY.md) #1, #16). Versions
  below 7 never existed on ZephCore and are not read; an unknown version loads as defaults.
- **Saving.** One file, `<repeater base>/jfilter`, written with ZephCore's atomic replace
  (`zephcore_fs_atomic_write`: temp file, sync, rename; ADR 0008). The reference's scratch file, read-back, and
  backup copy exist for Arduino filesystems without an atomic rename and are not ported. A save is attempted
  once, about 3 s after the last edit; if it fails the config stays dirty until the next edit (the failure is
  logged only in a build with logging on, which release builds are not).
  A clean reboot or power-off writes a pending save first, through upstream's `flushPendingWrites()`. `erase` therefore
  cancels a pending save and empties the filter in RAM (`erasePacketFilter()`): neither the flush, nor an edit in the
  2 s before its reboot, can bring the erased config back.
- **Default state.** `resetEmpty()` leaves everything off, so first boot, `erase`, a damaged header, and an
  unknown version all start off, and the first-boot save writes that; a file that loads keeps the on/off flag
  in its header. While off, the filter offers no channel keys and evaluates, counts, scores, or remembers nothing,
  whatever its other settings say. Switching it on starts the scorer afresh, with a new warm-up (#27). The reference's
  flag also switched all of it, until `v1.19.0-r3` made it switch the rules only (#30). We followed that in 1.19.2-f1, a
  pre-release, and went back in 1.19.2-f2: the owner wants `filter off` to turn off all filters.
- **Storage: names and boot order.** The file has had three names, each release moving to the next:

  | Releases | File in `<repeater base>` |
  |---|---|
  | 1.18.2-f1, 1.18.2-f2 | `filter` |
  | 1.18.3-f1, 1.19.0-f1 | `filter_cfg` |
  | 1.19.1-f1 and later | `jfilter` |

  `filter` is the name of upstream's own table since ZephCore 1.18.3, so it must stay free: never go back to it, even
  though the command is `filter` again. At boot, before the console runs, a node without `jfilter` (`fs_stat` gives
  `-ENOENT`) loads `filter_cfg` or, without that, a `filter` that starts with our version byte (`0x07`), and writes
  `jfilter` at once. `filter_cfg` is deleted only after `jfilter` is written; if the write fails, nothing is deleted,
  the deferred save tries once more 3 s later, and the next boot moves the old file again. A `filter_cfg` that reappears
  later (a downgrade and back) is deleted when `jfilter` loads. A `filter` file is never written or deleted, whoever it
  belongs to: upstream's table is there again if the node goes back to ZephCore, and so are the settings of a 1.18.2
  release that upstream's filter never replaced. FILT-MESH-031 goes through every combination of the three files. A
  `filter` that is upstream's or unrecognized means a fresh node. Any other `fs_stat` error, an unreadable
  source, or a read error part-way through it means empty and off, with nothing written or deleted; the next boot tries
  again.

  **Boot order.** Up to 1.19.1-f1 our load had to run before upstream's `loadFilter()`, which replaces any `filter` that
  is not a table of its own. Upstream's no longer runs in this build, so the order no longer matters for that; what
  matters is that `loadFilter()` and `saveFilter()` stay unreachable (§4). The load still runs inside upstream's
  once-per-node block, before the console.
  `tests/device/nativesim/upgrade.py` proves the moves on firmware, from each release that used an older name.
- **Wake-up.** The save deadline is folded into `RepeaterMesh::msUntilNextMaintenance()`, like the deferred ACL
  write. Nothing polls.
- **Content rules.** `chan=`, `sender=` and `text=` need a decrypted group payload. `RepeaterMesh` offers the stored
  channel keys to the mesh core (`searchChannelsByHash`), the core decrypts, `onGroupDataRecv` evaluates the whole
  rule list once and stashes the verdict, and `allowPacketForward` consumes it. The stash is cleared before each
  received packet, which is what tells apart two packets in one pool slot: it holds no packet hash. The scorer runs in
  the same call, after the rules: it always learns from the message, and drops it only when no rule decided. Keys are
  offered only while the filter is on, and the scorer is too or an enabled rule has no `type=` or a group type in it;
  otherwise nothing can read the message, and it is not decrypted. Every such rule counts, not only those with a
  content condition: `onGroupDataRecv` also counts hits and spends throttle budget for messages that never reach `allowPacketForward`.
- **Dead pairs come last.** A request is counted only if everything else would relay it, and one that is refused leaves
  no record in upstream's twin guard: the check sits where upstream asks its own filter, before
  `TwinGuard::noteForward()`. Replies are noted before the seen table, flood or direct, since any copy proves the target
  is alive.
- **Memory.** All state is inside the `PacketFilter` object, sized by Kconfig, with smaller defaults on a SoC with 64 KB
  of RAM or less. The filter allocates nothing, but ZephCore's decryption, which content rules use, takes 280 bytes of
  heap per packet, so small-RAM boards must keep room for it.

  | | Default | 64 KB of RAM or less |
  |---|---|---|
  | Rules | 32 | 8 |
  | Channels | 32 | 8 |
  | Advert memory | 4 KB | 512 bytes, for at most 32 nodes per bucket (`FILTER_ADVERT_BUCKET_ORIGINS`, PARITY #19) |
  | Dead pairs | 128 (1.8 KB) | 128 (1.8 KB) |
  | Spam scorer | 4 KB | not built |
  | `PacketFilter` in total | about 19 KB | about 4.6 KB |

  The scorer is also left out by default of builds with the MQTT uplink (`CONFIG_ZEPHCORE_REPEATER_UPLINK`), which have
  no RAM to spare on ESP32-S3; this fork publishes none. Leaving out upstream's `FwdFilter` gives back about 2 KB. The
  tightest board is `lora_e5_mini` (64 KB): 764 bytes of heap are spare there after one 280-byte allocation,
  and it must not fall below 600.

### Measured side effects

The guide describes these in words. The figures come from simulations, not from a live mesh.

- **Advert limit, 4 KB record.** Share of the adverts that were due but held back by mistake, with a 48-hour window:
  with an advert every 47 hours, about 1 in 650 with 2,000 nodes, and almost none with 1,000. With an advert every 12
  hours, 1 in 90 with 1,000 nodes and 1 in 6 with 2,000; there, 1 node in 20 was not relayed for a whole week.
- **Advert limit, 512-byte record** (boards with 64 KB of RAM or less): at most about 1 in 50, with up to 2,000 nodes.
  Nodes past about 220 per window are not limited.
- **Scorer, `drop`.** In a mesh of 200 people over two weeks, 86 of 14,000 genuine messages were lost behind one first
  repeater, and none behind eight.
- **Scorer, after a warm-up during which hardly anybody wrote.** 35 of 40 regulars lost their first message, with one
  message a minute behind one first repeater.
- **Patterns.** A pathological pattern can stall the repeater for about a tenth of a second per check on an nRF52. This
  is an estimate, not a measurement.

## 4. Hook surface

Everything outside `zephcore/filter/`. Each site in the role's source is guarded by
`CONFIG_ZEPHCORE_PACKET_FILTER`, so `git grep -n ZEPHCORE_PACKET_FILTER -- ':!zephcore/filter'` lists those; the
Kconfig and CMake entries are single lines, and the rest are whole files of this fork's own.

| File | Hook |
|---|---|
| `zephcore/Kconfig` | `rsource "filter/Kconfig"` |
| `zephcore/CMakeLists.txt` | `add_subdirectory(filter)`; the fork's suffix on `ZEPHCORE_FIRMWARE_VERSION` |
| `zephcore/app/RepeaterMesh.h` | `FwdFilterOff.h` in place of upstream's `helpers/FwdFilter.h`, the `PacketFilter` member, and declarations of the overrides and helpers defined in `RepeaterFilter.cpp`. Every name we add carries a packet-filter prefix (`_packet_filter`, `loadPacketFilter()`, ...) so it cannot clash with upstream's own `FwdFilter` names |
| `zephcore/app/RepeaterMesh.cpp` | `onRecvPacket` (before anything else: the packet's RSSI, replies for dead pairs, and the verdict scope), `allowPacketForward` (rules first; dead pairs and the commit last, where upstream asks its own filter and before the twin guard's `noteForward()`), `handleCommand` (`filter` and `jfilter` commands), `begin` (load, inside upstream's once-per-node block), `loop` (deferred save), `msUntilNextMaintenance` (save deadline), `flushPendingWrites` (a pending save before a reboot), and `formatFileSystem` (an erase empties the filter). Upstream's uses of its filter are compiled out beside these hooks: the list is in §7 |
| `README.md` | replaced by this fork's own README, which sends readers to upstream for everything but the filter |
| `.github/workflows/filter-tests.yml` | a new workflow that runs the filter's host tests; upstream's workflows are not edited |
| `.github/workflows/filter-release.yml` | a new workflow, generated from upstream's `build.yml` by `tools/release_workflow.py`: the same release pipeline, started only by hand and building repeater firmware only |
| `releasenotes/RELEASE_NOTES_<version>.md` | one new file per fork version |

No other upstream file changes. Upstream's docs, release notes, `tests/`, and CI files are not edited, so a
rebase onto a new ZephCore release only has to re-place these hooks.

### In place of upstream's `FwdFilter`

Since 1.19.1, ZephCore has its own request filter: `helpers/FwdFilter.{h,cpp}`, the prefs `fwd_filter` and `fwd_sweep`,
the table `<repeater base>/filter`, and the command `filter`. Since 1.19.2 it also holds back sweepers (nodes that ask
many others without an answer), and waits 7 days before it gives up on a pair that was answered once. The reference has
neither rule, and we do not add them. Repeater builds with this filter leave it out, so there is one filter, one
command, and one set of rules. The forwarder role, and a repeater built with `CONFIG_ZEPHCORE_PACKET_FILTER=n`, keep
upstream's.

- **How.** `RepeaterMesh.h` includes `FwdFilterOff.h` instead of `helpers/FwdFilter.h`. It holds an empty class,
  `FwdFilterOff`, and `using FwdFilter = FwdFilterOff;`. Upstream's load, save, hourly tick, request check, command, and
  diagnostic log lines are compiled out beside our hooks. The class has the one no-op member that upstream's remaining
  lines call, `clearCounters()`, so those lines need no guard.
- **Why the class is not named `FwdFilter`.** `helpers/FwdFilter.cpp` is on upstream's source list and is still
  compiled. Two different classes of one name break the one-definition rule: the linker would keep one copy of each
  function, could pair upstream's code with our empty object, and that code would write a 2 KB table over whatever
  follows it. With its own name, nothing refers to upstream's functions and the linker drops them. This prints
  nothing when they are out of the image (on ESP32 and ESP32-S3, only the unused inline `FwdFilter::emit()`):

  ```sh
  arm-zephyr-eabi-nm -C build/zephyr/zephyr.elf | grep 'FwdFilter::'
  ```
- **What stays as it was.** Upstream's table file is never read or written, and its pref keeps its value in
  `prefs.json`, so a node that goes back to ZephCore finds its filter as it left it.
- **When upstream changes its filter**, follow "What to check in upstream's filter" in §7.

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
| Damaged files | `core_persist` and `core_storage` tests, the fuzzer | a file cut or corrupted at any byte loads as [PARITY.md](PARITY.md) #1 says; a damaged extension block never widens a rule |
| Dead pairs | `deadpair_*` tests | the rule in `DEADPAIR.md`, clock wraps included, and the same decisions as a simple model and as upstream's `FwdFilter` |
| Scorer | `spam_*` tests; `tests/spam/compare.py`, in CI | the reference's own vectors, benchmark bounds, and recorded answers; and the same score as his source file, message by message |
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
20-byte field), which leaves `-f1` to `-f9`. Each version gets a `releasenotes/RELEASE_NOTES_<version>.md`, written
from `tools/RELEASE_NOTES_TEMPLATE.md`, and an entry in [CHANGELOG.md](CHANGELOG.md).

**Documents.** Update these in the same change as the code, and go through the list before every release:

| Document | Update it when |
|---|---|
| The repository's [README.md](../../README.md) | a release changes the command, what the build replaces, or the boards it ran on |
| [docs/FILTER.md](docs/FILTER.md) | a command, condition, reply, default, or limit changes |
| [PARITY.md](PARITY.md) | a difference from jhuebert's filter is added, changed, or gone; its first line names the release, so also at every release |
| [CHANGELOG.md](CHANGELOG.md) and `releasenotes/` | every release |
| [PROVENANCE.md](PROVENANCE.md) | the reference commit changes, or something new is ported |
| This file | a module, hook, file format, RAM figure, or step in this section changes |
| This folder's [README.md](README.md) and those in `tests/` | a test, its result, or the hardware status changes |

Then search all of them for the old version, commit, and command names, and have someone who did not write the text check
it against the code.

**A new ZephCore release.**

1. Update `master` from upstream (fast-forward only) and merge it into `filter`.
2. Resolve the merge: `README.md` stays this fork's; the version line takes upstream's new version with `-f1`;
   the hooks in §4 are re-placed if upstream moved the code around them.
3. Run `tools/release_workflow.py` so the release workflow follows upstream's `build.yml`. If it stops, upstream
   changed one of the lines or jobs it rewrites: adjust the script.
4. Check the two things the hooks rely on that upstream could change silently:
   - Upstream's request filter is still out of the build, and nothing upstream added is lost with it: go through "What
     to check in upstream's filter" below.
   - `flushPendingWrites()` still runs, on the main thread, before every clean reboot and power-off, and
     `formatFileSystem()` still reaches `erasePacketFilter()`.

   A shrunk remote reply buffer is not silent: a `static_assert` in `RepeaterFilter.cpp` fails the build.
5. Run the host tests, the differential fuzzer, and the native firmware check (`tests/device/nativesim/run.sh`,
   upgrades from every earlier release included), then the device script on a board.
6. Write the release notes and the changelog entry.

**What to check in upstream's filter.** Upstream code inside the blocks below is not compiled. A merge puts upstream's
changes to them there without a conflict or a warning, new code that has nothing to do with its filter included. So
read upstream's diff of each block at every merge.

| Where | Compiled out | In its place |
|---|---|---|
| `RepeaterMesh.h`, includes | `helpers/FwdFilter.h` | `filter/FwdFilterOff.h`, `filter/PacketFilter.h` |
| `RepeaterMesh.cpp`, `allowPacketForward()` | `_filter.onRequest()` and `packetLogRequest()`, for flood packets | `packetFilterCommits()` |
| from `filter_get()` to `packetLogRequest()` | the table's file callbacks, `filterNow()`, `loadFilter()`, `saveFilter()`, `filterTick()`, and the `FLT` and `DEAD` lines of packet logging builds | nothing |
| `onRecvPacket()` | `_filter.noteReply()` | `packetFilterReceives()`, at the top of the function |
| `begin()`, once per node | `loadFilter()`, the first deadlines, the event hook, `filterLogTable()` | `loadPacketFilter()` |
| `handleCommand()` | `_filter.command()`, the `fwd_filter` and `fwd_sweep` switches with their `savePrefs()`, `saveFilter()` | `handlePacketFilterCommand()` |
| `loop()` | `filterTick()` | `runPacketFilterSave()` |

Upstream's `RepeaterShared::filter`, `_filter`, the call in `clearStats()`, the declarations, and the prefs `fwd_filter`
and `fwd_sweep` are still compiled and do nothing. `msUntilNextMaintenance()` still reads upstream's deadlines, so they must keep their
initial values: 0 for `_filter_tick_at` and `_filter_save_at`, -1 for `_filter_dump_slot`. Then check:

1. **A new call to a member that `FwdFilterOff` lacks**, or a new file that includes `helpers/FwdFilter.h` next to
   `RepeaterMesh.h`: the build fails. Add a no-op member, or guard the call.
2. **A new use that compiles but does something**: a pref, a command, or a reader or writer of `<repeater base>/filter`.
   Search upstream's diff for `FwdFilter`, `fwd_`, `_filter`, and `loadFilter`, and run the symbol check of §4.
3. **A new refusal in `allowPacketForward()`** after `roleAllowsForward()` must come before `packetFilterCommits()`,
   which counts the packet as relayed: it starts an advert's window and counts a request for its pair.
4. **A protection its users will miss here.** See whether the reference has it, and say so in the release notes if not.

**Before every release, check the reference for news.** Fetch jhuebert's `repeater-filter` branch and look at what came
after the pin:

```sh
git log --oneline <PIN>..origin/repeater-filter -- examples/simple_repeater FILTER.md DEADPAIR.md SPAM.md
```

Read his release notes and `v*-dev.*` tags too. New filter features and fixes go to the owner, who decides whether they
join this release. Features outside the filter (OTA, second radio, fleet, clock, power) are not ported.

**A new reference commit.** Change the commit in `tests/oracle/PIN` and in `PROVENANCE.md`, run
`tests/differential/fuzz.py record --all` and read the diff of the recorded sessions, run the fuzzer, port what
diverged, update `PARITY.md` and `docs/FILTER.md`, and increment the version. A new rule condition or setting that
version 7 cannot hold goes into the extension block, under its safety rule (§3).

**A release.** Releases are built on GitHub by `.github/workflows/filter-release.yml`, which is upstream's
release pipeline started by hand (`gh workflow run filter-release.yml --ref filter`, or the Actions tab), cut
down to repeater firmware: it builds every published board in the repeater role only, without upstream's compile-only builds of other roles, names the GitHub release
after the version string, and attaches the release notes. A last job (`tools/release_downloads.py`) replaces
the notes' `<!-- downloads -->` line with a table of each device's install and update files. It marks the release as a pre-release, which in
upstream's pipeline also means no `firmware-dist` catalogue branch is published. Once it has run on a real repeater,
`gh release edit <tag> --prerelease=false --latest` makes it a normal release. Running it again for the same
version replaces that release. Upstream's own `build.yml` is disabled in the fork's settings so updating
`master` does not publish upstream's firmware from here.
