# Changelog

Changes to the packet filter port. ZephCore's own release notes are in `releasenotes/`.

Each entry is a firmware version of this fork: the ZephCore version it is based on, then `-f` and this fork's
revision on that base (see [DESIGN.md](DESIGN.md) §7).

## 1.19.1-zephcore-f1 (released 2026-12-17)

| | |
|---|---|
| ZephCore base | `1.19.1-zephcore`, `master` at `e6da09f` |
| Reference | jhuebert/MeshCore `repeater-filter` at `602d3f4bc4c0c040597f4aacc155d098bc07299d` |

- Based on ZephCore 1.19.1.
- The command is now `jfilter`. We had to switch: ZephCore 1.19.1 replaced its hidden `idkfa` filter with a
  request filter of its own, on by default, which answers `filter`. A `filter ...` line now reaches ZephCore's
  filter, so scripts and notes need `jfilter`. This filter still runs before ZephCore's. Replies are unchanged.
  [PARITY.md](PARITY.md) #14.
- A request this filter lets through can still be held back by ZephCore's, after this filter's counters and
  throttles have counted it.
- Settings move to `/lfs/repeater/jfilter`, to keep clear of ZephCore's growing `filter` names (its file in
  1.18.3, its command in 1.19.1). The first boot copies them from `filter_cfg` (1.18.3-zephcore-f1,
  1.19.0-zephcore-f1) or from the f1 or f2 file, before ZephCore loads its own, so everything is kept.
  `filter_cfg` is deleted only after `jfilter` is written; if that write fails, nothing is deleted and the next
  boot tries again. A `filter_cfg` that reappears later is deleted.
- ZephCore 1.19.1 keeps its table in the f1 and f2 file, `/lfs/repeater/filter`, and replaces what it finds
  there at its first boot (logging `filter: stored table not usable, cleared` once).
- Going back to any earlier release (1.19.0-zephcore-f1, 1.18.3-zephcore-f1, f1, or f2) now starts without the
  filter settings.

## 1.19.0-zephcore-f1 (released 2026-12-07)

| | |
|---|---|
| ZephCore base | `1.19.0-zephcore`, `master` at `0076c92` |
| Reference | jhuebert/MeshCore `repeater-filter` at `602d3f4bc4c0c040597f4aacc155d098bc07299d` |

- Based on ZephCore 1.19.0. No change to the filter; with it switched off at build time, the firmware is
  identical to upstream's apart from the version string.
- ZephCore 1.19.0's new read-only login, like a guest login, cannot use `filter`: CLI commands over the mesh
  stay admin-only.
- Tests: upgrades from and downgrades to 1.18.3-zephcore-f1, read-only and guest logins, and ZephCore's new
  TRACE visit limit (CORE#4 in the differential tests).

## 1.18.3-zephcore-f1 (released 2026-12-04)

| | |
|---|---|
| ZephCore base | `1.18.3-zephcore`, `master` at `c6e4958` |
| Reference | jhuebert/MeshCore `repeater-filter` at `602d3f4bc4c0c040597f4aacc155d098bc07299d` |

- Based on ZephCore 1.18.3.
- ZephCore 1.18.3 adds its own hidden filter (`FwdFilter`, unlocked with `idkfa`), which uses the same command
  word and file name. Here:
  - `filter` always reaches this filter, even after `idkfa`, so ZephCore's filter cannot be configured. Rules
    given to it on plain ZephCore 1.18.3 stay active; `idkfa off` switches them off. Its `idkfa` reply,
    `OK - filter on`, does not switch this filter on.
  - Settings move to `filter_cfg`. The first boot after upgrading from f1 or f2 copies them across, so rules,
    channels, the advert window, and the on/off state are kept. The old file stays: a downgrade to f2 shows the
    settings as they were at the upgrade, and a later upgrade ignores changes made on f2. `idkfa` replaces the
    old file, so after it a downgrade starts with an empty filter. (From 1.19.1-zephcore-f1, a downgrade to any
    earlier release starts without the settings.)
- On boards with 64 KB of RAM or less, the advert limit remembers 32 nodes, down from 64. This leaves room for
  ZephCore's decryption, which content rules use.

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
