# Packet filter for ZephCore repeaters

Lets a repeater decide which packets it relays. Rules match on packet type, route, hop count, size, signal,
path, region, channel, sender and message text; a rule drops what it matches, or only counts it. There is also a
per-node advert rate limit. Everything is configured at runtime with `filter ...` commands, over serial or
remotely as an admin, and survives reboots.

User guide: [docs/FILTER.md](docs/FILTER.md).

## What this is, plainly

- **It is a port.** The filter was designed and written by jhuebert for his MeshCore fork
  ([jhuebert/MeshCore](https://github.com/jhuebert/MeshCore), branch `repeater-filter`). This directory
  re-implements it for ZephCore and tracks it. Commands, replies and behaviour are meant to be the same; the
  known differences are in [PARITY.md](PARITY.md). Credit for the feature belongs to jhuebert. See
  [PROVENANCE.md](PROVENANCE.md).
- **It is about 99.9% AI-written.** The code, tests and documents here were written by AI coding agents
  (Claude), reviewed by another AI agent, and directed by one person. No human has read every line.
- **It has not been run on hardware yet.** The status table below says exactly what has and has not been
  done. Every board gets the same code; so far it has only been compiled for them.
- **It is not part of upstream ZephCore** and is not endorsed by the ZephCore or MeshCore maintainers. Bugs in
  the filter belong here, not there.

| | Status |
|---|---|
| Host tests (macOS clang on arm64, Linux GCC on aarch64; plain and ASan/UBSan; not yet on x86-64) | Pass |
| Compared with the original code, input for input, on the host | No unexplained difference; see [tests/differential/README.md](tests/differential/README.md) |
| Firmware builds | nRF52, nRF54L, ESP32 classic/S3/C3/C6, EFR32MG24, STM32WL, native Linux (64-bit) |
| The real repeater firmware run as a Linux process, with packets injected through a stand-in radio | Pass: console commands, saves and restarts on LittleFS, `erase`, damaged files, relaying decisions, remote admin. See [tests/device/README.md](tests/device/README.md) |
| Run on a device | **Not yet.** Nothing in this directory has been executed on real hardware: no real radio, flash or power cut |

A repeater that drops the wrong packets hurts everyone downstream of it. Start with `action=forward` rules, which
never drop anything, and read the counters before turning anything into a drop.

## Building

The filter is part of every repeater build of this fork (`CONFIG_ZEPHCORE_PACKET_FILTER`, on by default for the
repeater role). To build without it, add `-DCONFIG_ZEPHCORE_PACKET_FILTER=n`; the result is then the upstream
repeater, apart from the version string.

A fresh node has the filter on with no rules, which relays everything exactly as before.

## Tests

```sh
python3 zephcore/filter/tests/run.py run             # host tests
python3 zephcore/filter/tests/run.py run --sanitize  # the same under ASan + UBSan
```

[tests/README.md](tests/README.md) describes the host tests, [tests/differential/README.md](tests/differential/README.md)
the comparison with the reference, and [tests/device/README.md](tests/device/README.md) the checks to run on a
real board.

## Where things are

[DESIGN.md](DESIGN.md) describes the modules, the few lines that attach the filter to the repeater, and how to
carry the port across a new ZephCore release or a new reference commit.
