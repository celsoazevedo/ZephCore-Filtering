# Provenance

This directory is a port of the repeater packet filter from
[jhuebert/MeshCore](https://github.com/jhuebert/MeshCore), branch `repeater-filter`, which is itself a fork of
[meshcore-dev/MeshCore](https://github.com/meshcore-dev/MeshCore). The design and behaviour are jhuebert's, apart
from the parts credited [below](#credits); this directory re-implements them for ZephCore.

| | |
|---|---|
| Reference repository | `https://github.com/jhuebert/MeshCore` |
| Reference branch | `repeater-filter` |
| Pinned commit | `06cfe8023bbf0e47cd45ae70303ea342d15d43ca` (2026-12-18), his tag `v1.19.0-dev.6` |
| Previous pin | `602d3f4bc4c0c040597f4aacc155d098bc07299d` (2026-11-30), up to 1.19.1-zephcore-f1 |
| Reference config format | version 7; since then also `/fork_cfg`, which is not ported |
| Reference licence | MIT, see [LICENSE-MeshCore.txt](LICENSE-MeshCore.txt) |

The pinned commit is the one this port was written from and tested against. Tools read it from
`tests/oracle/PIN`, from which the differential tests build the reference. The hash also appears in other
documents and in test comments; `git grep` for it when changing the pin.

## What was ported, and how

| Reference file (`examples/simple_repeater/`) | Here | How |
|---|---|---|
| `PacketFilter.h`, `PacketFilter.cpp` (rule model, evaluation, channels, persistence) | `FilterRule.h`, `PacketFilter.{h,cpp}`, `FilterCodec.{h,cpp}` | Rewritten |
| `PacketFilter.cpp` (CLI) and `CliUtil.h` | `FilterCli.{h,cpp}` | Rewritten |
| `PacketFilterConfig.h` | `FilterConfig.h`, `Kconfig` | Rewritten |
| `PatternMatch.{h,cpp}` | `FilterPattern.{h,cpp}` | Rewritten |
| `AdvertRateLimiter.{h,cpp}` | `AdvertLimiter.{h,cpp}` | Rewritten |
| `DeadPairFilter.{h,cpp}` | `DeadPairs.{h,cpp}` | Rewritten |
| `SpamScorer.{h,cpp}` | `SpamScorer.{h,cpp}` | Rewritten; the same tables, thresholds, and weights, without the heap |
| `KeyedChannel.h` | inside `PacketFilter.cpp` | Rewritten |
| `PersistUtil.h` (lazy save, staged save transaction, CRC) | `FilterFile.cpp` (file I/O), `RepeaterFilter.cpp` (save deadline), `FilterCodec.cpp` (CRC) | Staged save replaced by ZephCore's atomic file replace |
| `TinyRegex.{h,cpp}` | `third_party/tinyregex/` | Verbatim (third-party, public domain) |
| `MyMesh.{h,cpp}` filter hooks | `RepeaterFilter.cpp` and the hooks in `app/RepeaterMesh.{h,cpp}` | Rewritten |
| `FILTER.md`, `DEADPAIR.md`, `SPAM.md` | `docs/FILTER.md` | Adapted, as one guide |
| `test/test_packet_filter/` | `tests/unit/*_reference_tests.cpp`, and the reference-derived cases in `core_*` and `cli_*` | Expectations transcribed |
| `test/test_dead_pair/` | `tests/unit/deadpair_*_tests.cpp` | Not transcribed: they check the same rule from `DEADPAIR.md` and ZephCore's own tests |
| `test/test_spam_scorer/` | `tests/unit/spam_reference_tests.cpp`, `spam_vectors.h`, and `spam_bench_tests.cpp` | Vectors and benchmark bounds transcribed |

## Credits

- **Dead pairs.** The idea, the thresholds, and the behaviour are [ZephCore](https://github.com/liquidraver/ZephCore)'s
  (liquidraver, MIT): `helpers/FwdFilter.*` and ADR 0018, new in ZephCore 1.19.1. jhuebert adapted them to his filter,
  and `DeadPairs` follows his version.
- **Spam scorer.** As his `SPAM.md` says, the idea and direction come from Dale Ruane's work on a repeater spam scorer
  (jhuebert/MeshCore pull requests [#41](https://github.com/jhuebert/MeshCore/pull/41) and
  [#54](https://github.com/jhuebert/MeshCore/pull/54)) and from Flackrat's
  [openHop SpamGuard](https://github.com/flackrat/openhop-spamguard). SpamGuard is AGPL-3.0; jhuebert's scorer is a
  clean-room implementation that shares no code with it, and this one is written from jhuebert's, which is MIT.

## Not ported

Everything else in the reference fork: battery gate, chat bot, fleet management, ham mode, mesh clock, MQTT
observer, OTA, second radio, power saving, CLI scripts, and the shared configuration file `/fork_cfg`. They are out of
scope for this directory. Nor are changes he has not merged at the pinned commit: his pull request
[#71](https://github.com/jhuebert/MeshCore/pull/71), on what `filter off` stops, and his `repeater-filter-*` branches.

## Updating the pin

See [DESIGN.md](DESIGN.md) §7. In short: change the commit in `tests/oracle/PIN` and here, run the differential
tests, port the differences, and record any new deliberate difference in [PARITY.md](PARITY.md). Check his branch for
new filter features before every release.

## How our guide differs from jhuebert's

[docs/FILTER.md](docs/FILTER.md) follows jhuebert's `FILTER.md`, `DEADPAIR.md`, and `SPAM.md` at commit `06cfe802`.
Changes:

- **Removed:** features not ported (prebuilt firmware, chat bot, fleet replies, battery gate, his shared configuration
  file), history that never applied here (the `logonly` rename, the October 2026 format changes, two-pass evaluation,
  old config versions), the scorer's internals, and the unverified `meshcore_py` example.
- **Rewritten:** saving, limits, the config format, the dead-pair and scorer guides, now sections of that page, and two
  setups ("Cutting advert noise" and "Turning a rule off"), now pointers.
- **Added:** building, switching the filter on, capacity per board, cost, failed saves, damaged files, factory
  reset, upgrades, the per-alternative pattern limit, and the differences from his firmware.
- **Changed because the filter starts off:** `filter on` is a required quick-start step (optional in his), a
  fresh node's status line shows `off;`, and troubleshooting has a row for a filter that is off.
- **Examples:** command blocks have no `# comments` (pasted, they are refused), and replies are quoted as the
  repeater prints them.
- **Corrections** (his text, then the fact):
  - `^Alice$|^Bob$|^Carol$|^Dan$` is "28 of 31 characters": it is 27.
  - "What doesn't work" says `^(Alice|Bob)$` matches names ending with `Bot)`: it is `Bob)`.
  - Troubleshooting suggests `filter status`: there is no such command; the status is plain `filter`.
  - `set off` stops relaying: the command is `set repeat off`.
  - Bob is throttled with `sender="^bob"`: matching is case-sensitive, so `sender=^Bob`.
  - `hops=0` is traffic "originated here": it was heard straight from the sender.
  - Direct ACKs never reach a repeater: direct packets this repeater relays, ACKs included, pass the filter.
  - `hsize=3,4` compares full IDs: `hsize=3` does; without it a long `path=` ID is compared over the packet's ID
    size only, so `^A1B2C3` matches any 1-byte ID `A1`.
  - A `chan=` rule keeps remote admin reachable: admin traffic never uses a channel; forward its packet types.
  - "Flip the probe's action": no command changes only the action; write the rule again with `filter replace`.
  - `filter list` shows conditions "in evaluation order": in a fixed order.
  - Commands are limited to "about 180 characters": 184 after `filter `.
  - The scorer only sees `Public` and `#` channels: it sees every channel in the store, private ones included.
  - The scorer's 10-minute counts fade "smoothly": they round up at every message, so on a busy channel they hardly
    fade.
  - `filter stats` was listed twice in the command reference, and a link to an "Upgrading from earlier
    firmware" section pointed nowhere.
