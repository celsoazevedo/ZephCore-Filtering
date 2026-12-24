> [!NOTE]
> This version uses the `filter` command.

This is [ZephCore 1.19.0](https://github.com/liquidraver/ZephCore/releases/tag/1.19.0-zephcore) plus the packet filter. It reports itself as `1.19.0-zephcore-f1`: `f` for filter, `1` for this fork's first release on ZephCore 1.19.0.

> [!WARNING]
> - This port is 100% developed with AI, with minimal testing on real hardware. Use at your own risk.
> - Report problems with the filter here, not to ZephCore.
> - Updating from an earlier ZephCore or filter release, OTA included, should work. Going back to ZephCore works in our automated tests, but has not been tried on real hardware.

## What changed since 1.18.3-zephcore-f1

- Based on ZephCore 1.19.0. Settings from 1.18.3-zephcore-f1 carry over as they are.
- ZephCore 1.19.0's new read-only login cannot use `filter`, as with guest logins.

## Downloads

<!-- downloads -->

## Based on

| | |
|---|---|
| ZephCore | [1.19.0-zephcore](https://github.com/liquidraver/ZephCore/releases/tag/1.19.0-zephcore) |
| Filter | [jhuebert/MeshCore `repeater-filter` at `602d3f4b`](https://github.com/jhuebert/MeshCore/tree/602d3f4bc4c0c040597f4aacc155d098bc07299d) |
