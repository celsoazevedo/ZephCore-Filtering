> [!CAUTION]
> - The command is `filter` again. `jfilter` still works.
> - ZephCore's own filter is no longer in this firmware. `filter off` and `filter clear` now act on this filter, and `filter clear` deletes your rules.
> - ZephCore's protection against unanswered requests was on by default. Now you have to switch it on: `filter on`, then `filter deadpair on`.

This is [ZephCore 1.19.1](https://github.com/liquidraver/ZephCore/releases/tag/1.19.1-zephcore) plus the packet filter. It reports itself as `1.19.1-zephcore-f2`: `f` for filter, `2` for this fork's second release on ZephCore 1.19.1.

> [!WARNING]
> - This port is 100% developed with AI, with minimal testing on real hardware. Use at your own risk.
> - Report problems with the filter here, not to ZephCore.
> - Updating from an earlier ZephCore or filter release, OTA included, should work. Going back to ZephCore works in our automated tests, but has not been tried on real hardware.

## What changed since 1.19.1-zephcore-f1

- The filter now follows jhuebert's `v1.19.0-dev.6`.
- `filter deadpair` holds back requests to nodes that never answer. It replaces ZephCore's own filter, and is off by default.
- `filter spam` spots message floods. Run `filter spam shadow`, which only counts, for at least two weeks before `drop`, which also discards some genuine messages. Off by default, and not on boards with 64 KB of RAM or less.
- Rules can match who sent a packet (`src=`) and its signal strength (`rssi=`).
- `filter insert` adds a rule at a position, and `filter replace` changes one in place.
- The advert limit has no fixed number of nodes any more. The window is a little longer than you set, and now and then it holds back a node it has not seen before.
- Settings carry over from every earlier release. <CHECK: confirmed by the upgrade runs, `1.18.2-zephcore-f1` and `-f2` included; if a flash error during a direct update can still lose them, bring back the advice to update to `1.19.0-zephcore-f1` first.>
- Going back to `1.19.1-zephcore-f1` keeps your rules, but those with `src=` or `rssi=` are switched off there and lose that condition: do not switch them on.

## Downloads

<!-- downloads -->

## Based on

| | |
|---|---|
| ZephCore | [1.19.1-zephcore](https://github.com/liquidraver/ZephCore/releases/tag/1.19.1-zephcore) |
| Filter | [jhuebert/MeshCore `repeater-filter` at `06cfe802`](https://github.com/jhuebert/MeshCore/tree/06cfe8023bbf0e47cd45ae70303ea342d15d43ca) |
