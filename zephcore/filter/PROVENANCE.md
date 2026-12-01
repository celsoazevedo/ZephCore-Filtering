# Provenance

This directory is a port of the repeater packet filter from
[jhuebert/MeshCore](https://github.com/jhuebert/MeshCore), branch `repeater-filter`, which is itself a fork of
[meshcore-dev/MeshCore](https://github.com/meshcore-dev/MeshCore). The design and behaviour are jhuebert's; this
directory re-implements them for ZephCore.

| | |
|---|---|
| Reference repository | `https://github.com/jhuebert/MeshCore` |
| Reference branch | `repeater-filter` |
| Pinned commit | `602d3f4bc4c0c040597f4aacc155d098bc07299d` (2026-11-30) |
| Reference config format | version 7 |
| Reference licence | MIT, see [LICENSE-MeshCore.txt](LICENSE-MeshCore.txt) |

The pinned commit is the one this port was written from and tested against. Tools read it from
`tests/oracle/PIN`, which the differential tests build the reference from. The hash also appears, as
provenance, in other documents and in test comments; `git grep` for it when changing the pin.

## What was ported, and how

| Reference file (`examples/simple_repeater/`) | Here | How |
|---|---|---|
| `PacketFilter.h`, `PacketFilter.cpp` (rule model, evaluation, channels, persistence) | `FilterRule.h`, `PacketFilter.{h,cpp}`, `FilterCodec.{h,cpp}` | Rewritten |
| `PacketFilter.cpp` (CLI) and `CliUtil.h` | `FilterCli.{h,cpp}` | Rewritten |
| `PacketFilterConfig.h` | `FilterConfig.h`, `Kconfig` | Rewritten |
| `PatternMatch.{h,cpp}` | `FilterPattern.{h,cpp}` | Rewritten |
| `AdvertRateLimiter.{h,cpp}` | `AdvertLimiter.{h,cpp}` | Rewritten |
| `KeyedChannel.h` | inside `PacketFilter.cpp` | Rewritten |
| `PersistUtil.h` (lazy save, staged save transaction, CRC) | `FilterFile.cpp` (file I/O), `RepeaterFilter.cpp` (save deadline), `FilterCodec.cpp` (CRC) | Staged save replaced by ZephCore's atomic file replace |
| `TinyRegex.{h,cpp}` | `third_party/tinyregex/` | Verbatim (third-party, public domain) |
| `MyMesh.{h,cpp}` filter hooks | `RepeaterFilter.cpp` and the hooks in `app/RepeaterMesh.{h,cpp}` | Rewritten |
| `FILTER.md` | `docs/FILTER.md` | Adapted |
| `test/test_packet_filter/` | `tests/unit/*_reference_tests.cpp` and the reference-derived cases in `core_*` | Expectations transcribed |

## Not ported

Everything else in the reference fork: battery gate, chat bot, fleet management, ham mode, mesh clock, MQTT
observer, OTA, second radio, RX power saving, CLI scripts. They are out of scope for this directory.

## Updating the pin

See [DESIGN.md](DESIGN.md) §7. In short: change the commit in `tests/oracle/PIN` and here, run the differential
tests, port the differences, and record any new deliberate difference in [PARITY.md](PARITY.md).
