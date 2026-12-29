This is [ZephCore 1.19.2](https://github.com/liquidraver/ZephCore/releases/tag/1.19.2-zephcore) plus the packet filter. It reports itself as `1.19.2-zephcore-f2`: `f` for filter, `2` for this fork's second release on ZephCore 1.19.2.

> [!WARNING]
> - This port is 100% developed with AI, with minimal testing on real hardware. Use at your own risk.
> - Report problems with the filter here, not to ZephCore.
> - Updating from an earlier ZephCore or filter release, OTA included, should work. Going back to ZephCore works in our automated tests, but has not been tried on real hardware.

## What changed since 1.19.1-zephcore-f2

- Based on ZephCore 1.19.2. It lowers the transmit power of the Wio Tracker L1 Pro 1W, which was set higher than its radio module allows: update that board, or run `set tx 12` until you do.
- The filter now follows jhuebert's `v1.19.0-r3`, except for `filter off` (see below).
- `filter enable all` enables every rule, and turns the filter on.
- `reboot` right after a change no longer loses it.
- ZephCore 1.19.2 added two rules to its own filter: it holds back nodes that ask many others without an answer, and is more patient with nodes that answered before. This firmware uses jhuebert's filter instead, which has neither.
- Settings carry over from every earlier release of this fork, unless the node ran ZephCore 1.19.1 or 1.19.2 after a 1.18.2 release.

## `filter off` turns off all filters

In jhuebert's latest version, `filter off` only turns off your rules. We changed that: here it turns off all filters (your rules, the advert limit, `filter deadpair`, and `filter spam`), as in our last release, `1.19.1-zephcore-f2`. Your rules and settings are kept.

| Command | jhuebert's | Ours |
|---|---|---|
| `filter off` | Turns off your rules | Turns off all filters |
| `filter on` | Turns on your rules | Turns on your rules, and any other filter you have set |
| `filter enable all` | Enables every rule, and turns on your rules | Enables every rule, and does the same as `filter on` |
| `filter ratelimit advert <hours>` | Works with or without `filter on` | Needs `filter on` |
| `filter deadpair on` | Works with or without `filter on` | Needs `filter on` |
| `filter spam shadow` / `filter spam drop` | Works with or without `filter on` | Needs `filter on` |

If you used the pre-release `1.19.2-zephcore-f1`: there, the advert limit, `filter deadpair`, and `filter spam` worked with the filter off. Now they need `filter on`, which also turns on your rules, so check those first with `filter list`.

## Downloads

<!-- downloads -->

## Based on

| | |
|---|---|
| ZephCore | [1.19.2-zephcore](https://github.com/liquidraver/ZephCore/releases/tag/1.19.2-zephcore) |
| Filter | [jhuebert/MeshCore `repeater-filter` at `72694598`](https://github.com/jhuebert/MeshCore/tree/72694598ca5bb90a79f5fa2a563121faa7785c5e) |
