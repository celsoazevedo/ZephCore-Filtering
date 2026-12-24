> [!NOTE]
> This version uses the `filter` command.

This is [ZephCore 1.18.3](https://github.com/liquidraver/ZephCore/releases/tag/1.18.3-zephcore) plus the packet filter. It reports itself as `1.18.3-zephcore-f1`: `f` for filter, `1` for this fork's first release on ZephCore 1.18.3.

> [!WARNING]
> - This port is 100% developed with AI, with minimal testing on real hardware. Use at your own risk.
> - Report problems with the filter here, not to ZephCore.
> - Updating from an earlier ZephCore or filter release, OTA included, should work. Going back to ZephCore may need a clean install (untested).

## What changed since 1.18.2-zephcore-f2

- Based on ZephCore 1.18.3.
- Filter settings move to their own file; updating keeps them. Going back to f2 shows them as they were at the update, or an empty filter if `idkfa` was used.
- `filter` always means this filter, even after ZephCore 1.18.3's hidden `idkfa`. Rules given to ZephCore's filter on plain 1.18.3 stay active; `idkfa off` switches them off.
- Boards with 64 KB of RAM or less remember 32 nodes for the advert limit, down from 64.

## Downloads

<!-- downloads -->

## Based on

| | |
|---|---|
| ZephCore | [1.18.3-zephcore](https://github.com/liquidraver/ZephCore/releases/tag/1.18.3-zephcore) |
| Filter | [jhuebert/MeshCore `repeater-filter` at `602d3f4b`](https://github.com/jhuebert/MeshCore/tree/602d3f4bc4c0c040597f4aacc155d098bc07299d) |
