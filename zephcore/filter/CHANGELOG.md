# Changelog

Changes to the packet filter port. ZephCore's own release notes are in `releasenotes/`.

Each entry is a firmware version of this fork: the ZephCore version it is based on, then `-f` and this fork's
revision on that base (see [DESIGN.md](DESIGN.md) §7).

## 1.18.3-zephcore-f1 (unreleased)

| | |
|---|---|
| ZephCore base | `1.18.3-zephcore`, `master` at `c6e4958` |
| Reference | jhuebert/MeshCore `repeater-filter` at `602d3f4bc4c0c040597f4aacc155d098bc07299d` |

- Based on ZephCore 1.18.3.
- ZephCore 1.18.3 adds its own hidden filter (`FwdFilter`, unlocked with `idkfa`), which uses the same command
  word and file name. Here:
  - `filter` always reaches this filter, even after `idkfa`. ZephCore's filter cannot be configured, so it drops
    nothing. Its `idkfa` reply, `OK - filter on`, does not switch this filter on.
  - Settings move to `filter_cfg`. The first boot after upgrading from f1 or f2 copies them across, so rules,
    channels, the advert window, and the on/off state are kept. The old file stays, so a downgrade to f2 still
    finds them.

## 1.18.2-zephcore-f2 (released 2026-12-01, pre-release)

| | |
|---|---|
| ZephCore base | `1.18.2-zephcore`, `master` at `da3513a` |
| Reference | jhuebert/MeshCore `repeater-filter` at `602d3f4bc4c0c040597f4aacc155d098bc07299d` |

- The filter is off by default: a node with no saved filter configuration (first boot, after `erase`, or a
  config file with a damaged header or an unknown version) starts with it off; `filter on` switches it on and
  is saved. A config file that loads keeps the on/off state it was saved with, so a node upgraded from f1 keeps
  what f1 saved. [PARITY.md](PARITY.md) #13.
- Releases contain repeater firmware only: the release workflow builds the repeater role alone. (The published
  f1 release already contained only repeater firmware.)

## 1.18.2-zephcore-f1 (released 2026-12-01, pre-release)

| | |
|---|---|
| ZephCore base | `1.18.2-zephcore`, `master` at `da3513a` |
| Reference | jhuebert/MeshCore `repeater-filter` at `602d3f4bc4c0c040597f4aacc155d098bc07299d` |

- Initial port of the repeater packet filter: rules, keyed channel store, advert rate limiter, `filter ...` CLI,
  and persistence.
