# Packet filter for ZephCore repeaters

Lets a repeater choose what it relays. Rules match on packet type, route, hop count, size, signal, path, region,
channel, sender, and text. A `drop` rule stops a packet; a `forward` rule counts it, and exempts it from the later rules
and from the spam scorer. Three more parts limit how often each node's advert is relayed, hold back requests nobody
answers, and spot message floods. Everything is set with `filter ...` commands, over serial or as a remote admin, and
survives reboots. The filter is off until `filter on`.

`jfilter`, the command of `1.19.1-zephcore-f1`, still works. ZephCore's own request filter is left out of these builds;
`filter deadpair` does the same job.

Guide: [docs/FILTER.md](docs/FILTER.md).

## About this port

- **A port of jhuebert's filter** ([jhuebert/MeshCore](https://github.com/jhuebert/MeshCore), branch
  `repeater-filter`, up to `v1.19.0-dev.6`). The design is his. Commands and behaviour match; the differences are in
  [PARITY.md](PARITY.md), the origin and credits in [PROVENANCE.md](PROVENANCE.md).
- **100% AI-written**, by AI agents directed by one person. No human has read every line.
- **Not part of ZephCore.** Report filter bugs here.

## Testing

<CHECK: the host test, fuzzing, and Linux process rows, against the final runs for 1.19.1-zephcore-f2.>

| What | Result |
|---|---|
| Host tests: macOS (clang), Linux (GCC, arm64 and x86-64), plain and with ASan and UBSan | Pass |
| Comparison with jhuebert's code, input for input | No unexplained difference |
| Fuzzing, power-cut torture, and a simulated mesh | Pass |
| Firmware as a Linux process: console, saves, upgrades, `erase`, relaying, and remote admin | Pass |
| Firmware builds (by hand and for releases, not in CI) | nRF52, nRF54L, ESP32 (classic, S3, C3, C6), EFR32MG24, STM32WL, and Linux |
| Real hardware | A RAK3401 1W ran `1.19.1-zephcore-f1`; this release has not run on hardware yet, and the device checks never have |

Run the host tests:

```sh
python3 zephcore/filter/tests/run.py run             # plain
python3 zephcore/filter/tests/run.py run --sanitize  # with ASan and UBSan
```

Everything else is in [tests/README.md](tests/README.md).

## Building

Every repeater build includes the filter (`CONFIG_ZEPHCORE_PACKET_FILTER`, on by default). With
`-DCONFIG_ZEPHCORE_PACKET_FILTER=n` the build is upstream's repeater, its own request filter included, apart from the
version string.

## Maintenance

[DESIGN.md](DESIGN.md) covers the modules, the hooks into the repeater, and how to move to a new ZephCore release
or a new commit of jhuebert's filter.
