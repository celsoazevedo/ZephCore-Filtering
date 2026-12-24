# ZephCore Filtering

[ZephCore](https://github.com/liquidraver/ZephCore) for repeaters, with its own packet filter replaced by a port of
[jhuebert's filter](https://github.com/jhuebert/MeshCore/blob/repeater-filter/FILTER.md).

> [!WARNING]
> **Use at your own risk.** This port is 100% developed with AI. We try to make OTA updates work, and we test on
> a single board, but that's it. Be careful what you block: a repeater that drops the wrong packets breaks the
> mesh for everyone behind it.

> [!IMPORTANT]
> **From `1.19.1-zephcore-f2` the command is `filter` again.** `jfilter`, the command of `1.19.1-zephcore-f1`, still
> works. `filter on`, `filter off`, and `filter clear` now act on this filter, not on ZephCore's, which is no longer in
> this firmware: `filter on` switches your stored rules on, and `filter clear` deletes them. Check your scripts and
> notes.

This repository forks a ZephCore release and changes only the filter. A repeater can:

- drop packets by type, route, hop count, size, signal, path, region, channel, sender, or text;
- limit how often each node's advert is relayed;
- hold back requests to nodes that never answer (`filter deadpair`);
- spot message floods, and drop them if you want (`filter spam`).

For more, see the [filter guide](zephcore/filter/docs/FILTER.md).

Everything is set with `filter ...` commands, over serial or as a remote admin, and survives reboots. The filter is off
until `filter on`.

## ZephCore's own filter

Since 1.19.1, ZephCore has a filter of its own that is on by default. It's still very basic, so we replace it with
jhuebert's instead. Using `filter` here controls our own implementation of jhuebert's filtering.

jhuebert did port Zeph's only filter feature though (it holds back requests to nodes that never answer). You can switch
it on here by turning on the filter (`filter on`) and then `filter deadpair on`.

If you go back to official ZephCore, its filter will be used instead, but with their features and any settings you used
to have.

## Where to look

For ZephCore itself (boards, flashing, CLI), see [liquidraver/ZephCore](https://github.com/liquidraver/ZephCore).
For the filter, see the [guide](zephcore/filter/docs/FILTER.md), the
[differences from jhuebert's](zephcore/filter/PARITY.md), and [how it is tested](zephcore/filter/README.md).

## Notes

- Our [releases](https://github.com/celsoazevedo/ZephCore-Filtering/releases) only include repeater firmware. For
  other roles, use [ZephCore's releases](https://github.com/liquidraver/ZephCore/releases) without filtering.
- Do not use the ZephCore web flasher or the Mesh America configurator: they install ZephCore without the filter.
- Updates keep your filter settings. See
  [Upgrading and going back](zephcore/filter/docs/FILTER.md#upgrading-and-going-back).
- Versions read `1.19.1-zephcore-f2`: the ZephCore base, then this fork's revision.
- The filter costs about 17 KB of RAM and 24 KB of flash more than ZephCore's repeater, less on
  small-RAM boards.
- To build it, follow ZephCore's [build guide](https://github.com/liquidraver/ZephCore/blob/master/docs/BUILDING.md)
  in this repository.

## Problems and credits

Report filter problems here, not to ZephCore or jhuebert; neither maintains this fork.

Credit to
[ZephCore](https://github.com/liquidraver/ZephCore), [MeshCore](https://github.com/meshcore-dev/MeshCore/), and
[jhuebert](https://github.com/jhuebert/MeshCore) for the filter and its guide; more in
[PROVENANCE.md](zephcore/filter/PROVENANCE.md#credits). MIT licensed: [LICENSE](LICENSE) and
[zephcore/filter/LICENSE-MeshCore.txt](zephcore/filter/LICENSE-MeshCore.txt).
