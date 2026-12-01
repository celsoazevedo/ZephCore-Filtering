# ZephCore Filtering

[ZephCore](https://github.com/liquidraver/ZephCore) with one addition: a **packet filter for repeaters**.

ZephCore is firmware for [MeshCore](https://github.com/meshcore-dev/MeshCore/) LoRa mesh nodes, built on Zephyr.
This repository is a fork of it, and the filter is the only thing it adds. The filter lets a repeater decide
which packets it relays: rules on packet type, route, hop count, signal, path, region, channel, sender and
message text, plus a limit on how often each node's advert is relayed, all set at runtime with `filter ...`
commands.

The filter was designed and written by jhuebert for
[his MeshCore fork](https://github.com/jhuebert/MeshCore) (branch `repeater-filter`). Here it is ported to
ZephCore.

> [!WARNING]
> **Use at your own risk.** This port was developed with AI: all of it was written by AI coding agents, and
> no human has read every line. It has had minimal testing. So far it has only been run on a
> computer, in tests and as a simulated repeater, and **not yet on a real device**. A repeater that drops the
> wrong packets hurts everyone downstream of it, so start with rules that only count (`action=forward`) and
> read the counters before you make anything drop.

## Where to look

| For | Go to |
|---|---|
| Everything about ZephCore itself: supported boards, flashing, building, CLI commands, roles, design | [liquidraver/ZephCore](https://github.com/liquidraver/ZephCore) and [its docs](https://github.com/liquidraver/ZephCore/tree/master/docs) |
| The filter: what it does, every command, examples | [zephcore/filter/docs/FILTER.md](zephcore/filter/docs/FILTER.md) |
| How this filter differs from jhuebert's | [zephcore/filter/PARITY.md](zephcore/filter/PARITY.md) |
| What has and has not been tested, and how this fork is maintained | [zephcore/filter/README.md](zephcore/filter/README.md) |

This repository documents only the filter. The `docs/` folder and everything else in it are ZephCore's, carried
along unchanged; read them at the source, where they are current. The filter guide is adapted from
[jhuebert's](https://github.com/jhuebert/MeshCore/blob/repeater-filter/FILTER.md).

## What is different from ZephCore

- **Repeater** firmware has the `filter` commands. The filter is off until you switch it on with `filter on`;
  until then the repeater relays exactly as ZephCore does. (A repeater that ran this fork's first release, f1,
  keeps the "on" that f1 saved; send `filter` to check.)
- The filter costs a repeater about 13 KB of RAM and 18 KB of flash. Boards with 64 KB of RAM or less hold
  fewer rules.
- This fork publishes **repeater firmware only**. For a companion, room server, observer or KISS modem, use
  [ZephCore's own releases](https://github.com/liquidraver/ZephCore/releases): this fork does not change them.
- The firmware reports a version such as `1.18.2-zephcore-f1`: the ZephCore version it is based on, then this
  fork's revision on it.

## Getting the firmware

Builds are on this repository's [Releases](https://github.com/celsoazevedo/ZephCore-Filtering/releases) page,
marked as pre-releases. Flash them the way ZephCore's README describes for a manual download.

Do not use the ZephCore web flasher or the Mesh America configurator for this firmware. They install ZephCore's
own builds, which have no filter, and may offer one as an update to a node running this fork.

To build it yourself, follow ZephCore's
[build instructions](https://github.com/liquidraver/ZephCore/blob/master/docs/BUILDING.md) in a checkout of this
repository. Every repeater build includes the filter.

## Problems

Report problems with the filter here, not to the ZephCore or MeshCore projects. Neither maintains or endorses
this fork.

## Credits and licence

- [ZephCore](https://github.com/liquidraver/ZephCore) by liquidraver and contributors.
- [MeshCore](https://github.com/meshcore-dev/MeshCore/), the protocol and the original firmware.
- The packet filter and its guide: [jhuebert](https://github.com/jhuebert/MeshCore).

MIT licensed, as the projects it comes from: [LICENSE](LICENSE) and
[zephcore/filter/LICENSE-MeshCore.txt](zephcore/filter/LICENSE-MeshCore.txt).
