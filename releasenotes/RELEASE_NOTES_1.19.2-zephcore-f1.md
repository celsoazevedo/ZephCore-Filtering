> [!CAUTION]
> `filter off` now stops only your rules. If your filter is off but you had set an advert limit, `filter deadpair`, or `filter spam`, they start working after this update. To stop them, send `filter ratelimit advert 0`, `filter deadpair off`, and `filter spam off`.

This is [ZephCore 1.19.2](https://github.com/liquidraver/ZephCore/releases/tag/1.19.2-zephcore) plus the packet filter. It reports itself as `1.19.2-zephcore-f1`: `f` for filter, `1` for this fork's first release on ZephCore 1.19.2.

> [!WARNING]
> - This port is 100% developed with AI, with minimal testing on real hardware. Use at your own risk.
> - Report problems with the filter here, not to ZephCore.
> - Updating from an earlier ZephCore or filter release, OTA included, should work. Going back to ZephCore works in our automated tests, but has not been tried on real hardware.

## What changed since 1.19.1-zephcore-f2

- Based on ZephCore 1.19.2. It lowers the transmit power of the Wio Tracker L1 Pro 1W, which was set higher than its radio module allows: update that board, or run `set tx 12` until you do.
- The filter now follows jhuebert's `v1.19.0-r3`.
- `filter off` stops only your rules. The advert limit, `filter deadpair`, and `filter spam` have their own switches, and work with or without `filter on`.
- `filter enable all` enables every rule, and switches the rules on.
- `reboot` right after a change no longer loses it.
- ZephCore 1.19.2 added two rules to its own filter: it holds back nodes that ask many others without an answer, and is more patient with nodes that answered before. This firmware uses jhuebert's filter instead, which has neither.
- Settings carry over from every earlier release of this fork, unless the node ran ZephCore 1.19.1 or 1.19.2 after a 1.18.2 release.

## Downloads

<!-- downloads -->

## Based on

| | |
|---|---|
| ZephCore | [1.19.2-zephcore](https://github.com/liquidraver/ZephCore/releases/tag/1.19.2-zephcore) |
| Filter | [jhuebert/MeshCore `repeater-filter` at `72694598`](https://github.com/jhuebert/MeshCore/tree/72694598ca5bb90a79f5fa2a563121faa7785c5e) |
