# ZephCore Filtering

[ZephCore](https://github.com/liquidraver/ZephCore) with one addition: a packet filter for repeaters, ported from
[jhuebert's filter](https://github.com/jhuebert/MeshCore/blob/repeater-filter/FILTER.md).

> [!WARNING]
> **Use at your own risk.** This port is 100% developed with AI. We try to make OTA updates work, and we test on
> a single board, but that's it. Be careful what you block: a repeater that drops the wrong packets breaks the
> mesh for everyone behind it.

> [!IMPORTANT]
> **From `1.19.1-zephcore-f1` the command is `jfilter`, not `filter`.** We had to switch: ZephCore 1.19.1 has its
> own filter, on by default, and `filter` now controls it. This filter still runs before ZephCore's. Update your
> scripts and notes.

This repository forks a ZephCore release and adds the filter. A repeater can drop packets by type, route, hop
count, size, signal, path, region, channel, sender, or text, and limit how often each node's advert is relayed. For
more, see the [filter guide](zephcore/filter/docs/FILTER.md).

Rules are set with `jfilter ...` commands, over serial or as a remote admin, and survive reboots. The filter is off
until `jfilter on`.

## Where to look

For ZephCore itself (boards, flashing, CLI), see [liquidraver/ZephCore](https://github.com/liquidraver/ZephCore).
For the filter, see the [guide](zephcore/filter/docs/FILTER.md), the
[differences from jhuebert's](zephcore/filter/PARITY.md), and [how it is tested](zephcore/filter/README.md).

## Notes

- Our [releases](https://github.com/celsoazevedo/ZephCore-Filtering/releases) only include repeater firmware. For
  other roles, use [ZephCore's releases](https://github.com/liquidraver/ZephCore/releases) without filtering.
- Do not use the ZephCore web flasher or the Mesh America configurator: they install ZephCore without the filter.
- Updates keep your filter settings.
- Versions read `1.19.1-zephcore-f1`: the ZephCore base, then this fork's revision.
- ZephCore's own request filter, on by default since 1.19.1, answers `filter`; this one answers `jfilter` and runs
  first. See [ZephCore's own filter](zephcore/filter/docs/FILTER.md#zephcores-own-filter).
- The filter costs about 13 KB of RAM and 18 KB of flash.
- To build it, follow ZephCore's [build guide](https://github.com/liquidraver/ZephCore/blob/master/docs/BUILDING.md)
  in this repository.

## Problems and credits

Report filter problems here, not to ZephCore or jhuebert; neither maintains this fork.

Credit to
[ZephCore](https://github.com/liquidraver/ZephCore), [MeshCore](https://github.com/meshcore-dev/MeshCore/), and
[jhuebert](https://github.com/jhuebert/MeshCore) for the filter and its guide. MIT licensed: [LICENSE](LICENSE) and
[zephcore/filter/LICENSE-MeshCore.txt](zephcore/filter/LICENSE-MeshCore.txt).
