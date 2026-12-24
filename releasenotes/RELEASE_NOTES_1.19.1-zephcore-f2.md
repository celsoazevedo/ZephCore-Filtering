> [!CAUTION]
> - The command is `filter` again. `jfilter` still works.
> - `filter on`, `filter off`, and `filter clear` now act on this filter, not on ZephCore's, which is no longer in this firmware. `filter on` switches your stored rules on, and `filter clear` deletes them, so check your scripts and notes.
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
- `filter insert` adds a rule at a position, and `filter replace` puts a new rule in place of one: conditions you leave out are gone.
- The advert limit has no fixed number of nodes any more, except on boards with 64 KB of RAM or less, which limit about 220 per window. The window is a little longer than you set, and it can hold back a node it has never relayed, which is rare unless the repeater hears 1,000 nodes or more.
- Group messages are decrypted only when a rule or the spam scorer can use them.
- Settings carry over from every earlier release of this fork, unless the node ran ZephCore 1.19.1 after a 1.18.2 release. <CHECK: the final upgrade runs, `1.18.2-zephcore-f1` and `-f2` included.>
- Going back to `1.19.1-zephcore-f1` keeps your rules, but those with `src=` or `rssi=` are switched off there and lose that condition: do not switch them on.
- Going back to `1.19.0-zephcore-f1` or older does not keep your filter settings. If the node once ran a 1.18.2 release, its old rules can come back, switched on: send `filter` and `filter list`.

## Downloads

<!-- downloads -->

## Based on

| | |
|---|---|
| ZephCore | [1.19.1-zephcore](https://github.com/liquidraver/ZephCore/releases/tag/1.19.1-zephcore) |
| Filter | [jhuebert/MeshCore `repeater-filter` at `06cfe802`](https://github.com/jhuebert/MeshCore/tree/06cfe8023bbf0e47cd45ae70303ea342d15d43ca) |
