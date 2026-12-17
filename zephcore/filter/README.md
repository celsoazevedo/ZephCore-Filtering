# Packet filter for ZephCore repeaters

Lets a repeater choose what it relays. Rules match on packet type, route, hop count, size, signal, path, region,
channel, sender, and text, and either drop or only count. A per-node advert limit is included. Rules are set with
`jfilter ...` commands, over serial or as a remote admin, and survive reboots. The filter is off until `jfilter on`.

From `1.19.1-zephcore-f1` the command is `jfilter`, not `filter`: we had to switch, because ZephCore 1.19.1's own
filter, on by default, now answers `filter`. This filter still runs before ZephCore's.

Guide: [docs/FILTER.md](docs/FILTER.md).

## About this port

- **A port of jhuebert's filter** ([jhuebert/MeshCore](https://github.com/jhuebert/MeshCore), branch
  `repeater-filter`). The design is his. Commands, replies, and behaviour match; the differences are in
  [PARITY.md](PARITY.md), the origin in [PROVENANCE.md](PROVENANCE.md).
- **100% AI-written**, by AI agents directed by one person. No human has read every line.
- **Not part of ZephCore.** Report filter bugs here.

## Testing

| What | Result |
|---|---|
| Host tests: macOS (clang), Linux (GCC, arm64 and x86-64), plain and with ASan and UBSan | Pass |
| Comparison with jhuebert's code, input for input | No unexplained difference |
| Fuzzing, power-cut torture, and a simulated mesh | Pass |
| Firmware as a Linux process: console, saves, upgrades, `erase`, relaying, and remote admin | Pass |
| Firmware builds (by hand and for releases, not in CI) | nRF52, nRF54L, ESP32 (classic, S3, C3, C6), EFR32MG24, STM32WL, and Linux |
| Real hardware | A RAK3401 1W runs the latest release; the device checks have not been run on it |

Run the host tests:

```sh
python3 zephcore/filter/tests/run.py run             # plain
python3 zephcore/filter/tests/run.py run --sanitize  # with ASan and UBSan
```

Everything else is in [tests/README.md](tests/README.md).

## Building

Every repeater build includes the filter (`CONFIG_ZEPHCORE_PACKET_FILTER`, on by default). With
`-DCONFIG_ZEPHCORE_PACKET_FILTER=n` the build is upstream's repeater, apart from the version string.

## Maintenance

[DESIGN.md](DESIGN.md) covers the modules, the hooks into the repeater, and how to move to a new ZephCore release
or a new commit of jhuebert's filter.
