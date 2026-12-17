> [!CAUTION]
> - The command is now `jfilter`, not `filter`.
> - `filter` now controls ZephCore's own filter, which is on by default.
> - `filter on` and `filter off` reply exactly as ours did, so an old `filter off` looks as if it worked, but it switched ZephCore's filter off, not this one.
> - Update your scripts and notes.
> - This filter still runs first, before ZephCore's.
> - Going back to any earlier release of this fork starts without your filter settings.

This is [ZephCore 1.19.1](https://github.com/liquidraver/ZephCore/releases/tag/1.19.1-zephcore) plus the packet filter. It reports itself as `1.19.1-zephcore-f1`: `f` for filter, `1` for this fork's first release on ZephCore 1.19.1.

> [!WARNING]
> - This port is 100% developed with AI, with minimal testing on real hardware. Use at your own risk.
> - Report problems with the filter here, not to ZephCore.
> - Updating from an earlier ZephCore or filter release, OTA included, should work. Going back to ZephCore works in our automated tests, but has not been tried on real hardware.

## What changed since 1.19.0-zephcore-f1

- Based on ZephCore 1.19.1.
- The command is now `jfilter`; `filter` controls ZephCore's own filter, which is on by default.
- Settings carry over. On `1.18.2-zephcore-f1` or `-f2`, update to `1.19.0-zephcore-f1` first, check `filter list`, then update to this release: a flash error during a direct update can lose the settings.
- Going back to any earlier release of this fork starts without your filter settings.

## Downloads

<!-- downloads -->

## Based on

| | |
|---|---|
| ZephCore | [1.19.1-zephcore](https://github.com/liquidraver/ZephCore/releases/tag/1.19.1-zephcore) |
| Filter | [jhuebert/MeshCore `repeater-filter` at `602d3f4b`](https://github.com/jhuebert/MeshCore/tree/602d3f4bc4c0c040597f4aacc155d098bc07299d) |
