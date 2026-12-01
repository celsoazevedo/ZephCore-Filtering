# Changelog

Changes to the packet filter port. ZephCore's own release notes are in `releasenotes/`.

Each entry is a firmware version of this fork: the ZephCore version it is based on, then `-f` and this fork's
revision on that base (see [DESIGN.md](DESIGN.md) §7).

## 1.18.2-zephcore-f2 (unreleased)

| | |
|---|---|
| ZephCore base | `1.18.2-zephcore`, `master` at `da3513a` |
| Reference | jhuebert/MeshCore `repeater-filter` at `602d3f4bc4c0c040597f4aacc155d098bc07299d` |

- The filter is off by default: a node with no saved filter configuration (first boot, after `erase`, or with a
  config file whose header is damaged or whose version is unknown) starts with it off, and `filter on` switches
  it on and is saved. A config file that loads keeps the on/off state it was saved with, so a node upgraded
  from f1 keeps what f1 saved. [PARITY.md](PARITY.md) #13.
- Releases contain repeater firmware only: the release workflow builds the repeater role alone. (The published
  f1 release already contained only repeater firmware.)

## 1.18.2-zephcore-f1 (released 2026-12-01, pre-release)

| | |
|---|---|
| ZephCore base | `1.18.2-zephcore`, `master` at `da3513a` |
| Reference | jhuebert/MeshCore `repeater-filter` at `602d3f4bc4c0c040597f4aacc155d098bc07299d` |

- Initial port of the repeater packet filter: rules, keyed channel store, advert rate limiter, `filter ...` CLI,
  persistence.
