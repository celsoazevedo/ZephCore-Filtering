# Changelog

Changes to the packet filter port. ZephCore's own release notes are in `releasenotes/`.

Each entry is a firmware version of this fork: the ZephCore version it is based on, then `-f` and this fork's
revision on that base (see [DESIGN.md](DESIGN.md) §7).

## 1.19.2-zephcore-f2 (released 2026-12-29)

| | |
|---|---|
| ZephCore base | `1.19.2-zephcore`, `master` at `c35dfe1` |
| Reference | jhuebert/MeshCore `repeater-filter` at `72694598ca5bb90a79f5fa2a563121faa7785c5e` (`v1.19.0-r3`) |

- `filter off` turns off all filters again, as in 1.19.1-zephcore-f2: the rules, the advert limit, the dead pairs, and
  the scorer. The reference turns off the rules only. [PARITY.md](PARITY.md) #30.
- `filter on` restarts the scorer again. [PARITY.md](PARITY.md) #27.
- `filter enable all` stays. It enables every rule, and turns the whole filter on.

## 1.19.2-zephcore-f1 (released 2026-12-29, pre-release, since deleted)

| | |
|---|---|
| ZephCore base | `1.19.2-zephcore`, `master` at `c35dfe1` |
| Reference | jhuebert/MeshCore `repeater-filter` at `72694598ca5bb90a79f5fa2a563121faa7785c5e` (`v1.19.0-r3`) |

- Based on ZephCore 1.19.2. The two rules it added to its own filter, for sweepers and for pairs that were answered
  once, stay out of repeater builds with the rest of that filter.
- From the reference's `v1.19.0-r3`:
  - `filter off` stops the rules only. The advert limit, the dead pairs, and the scorer follow their own settings, so a
    node saved with the filter off and one of those set starts using it.
  - `filter enable all` enables every rule and switches the rules on.
- `filter on` no longer restarts the scorer, which now runs without it. [PARITY.md](PARITY.md) #27.
- A clean reboot or power-off saves a pending change first. `erase` also empties the filter in RAM, so that nothing
  brings it back before the reboot.

## 1.19.1-zephcore-f2 (released 2026-12-25)

| | |
|---|---|
| ZephCore base | `1.19.1-zephcore`, `master` at `e6da09f` |
| Reference | jhuebert/MeshCore `repeater-filter` at `06cfe8023bbf0e47cd45ae70303ea342d15d43ca` (`v1.19.0-dev.6`) |

- The command is `filter` again. `jfilter`, the word of 1.19.1-zephcore-f1, still works. [PARITY.md](PARITY.md) #14.
- ZephCore's own request filter (`FwdFilter`) is left out of repeater builds. Its table (`/lfs/repeater/filter`) and its
  setting stay on the node, unused, for a return to ZephCore. `filter status`, `filter dead`, and `filter top` are gone
  with it, and `filter on`, `filter off`, and `filter clear` act on this filter.
- Diagnostic builds (packet logging) no longer print ZephCore's `DEAD` and `FLT` lines, and nothing takes their place.
- From the reference's `v1.19.0-dev.6`:
  - `filter deadpair`: holds back flood requests whose target never answers, as ZephCore's filter did. Off by default.
  - `filter spam`: scores channel messages by how they are sent, and can drop floods (`shadow` or `drop`). Off by
    default, and not built on boards with 64 KB of RAM or less, nor in builds with the MQTT uplink, which we do not
    publish.
  - Rule conditions `src=` (the sender's first key byte) and `rssi=` (signal strength in dBm).
  - `filter insert` and `filter replace`.
  - The advert limit remembers nodes in a Bloom filter: no fixed number of nodes, a window up to about a seventh longer
    than set, and a small chance of holding back a node not seen before. Boards with 64 KB of RAM or less limit up
    to about 220 nodes per window. The status shows `cache N`, without a capacity.
  - Not followed: his short error texts. [PARITY.md](PARITY.md) #15.
- The settings file keeps its name and its version 7 layout. New settings go in a block at its end, written only when
  one is used. [PARITY.md](PARITY.md) #16.
- Group messages are decrypted only while the scorer is on, or an enabled rule can match them. [PARITY.md](PARITY.md)
  #20.
- Settings from every earlier release are kept, unless the node ran ZephCore 1.19.1 after a 1.18.2 release: ZephCore
  replaced the old file. A flash error while they move from a 1.18.2 release no longer risks
  them: nothing overwrites the old file any more.
- Going back to 1.19.1-zephcore-f1 keeps the rules, but those with `src=` or `rssi=` are switched off there and have
  lost that condition. Going back further can bring back the settings a node had when it left 1.18.2, on/off switch
  included, if it has run neither ZephCore 1.19.1 nor 1.19.1-zephcore-f1 since.
- `CONFIG_ZEPHCORE_FILTER_ADVERT_CACHE_SIZE` is gone. New: `CONFIG_ZEPHCORE_FILTER_ADVERT_BUCKET_BYTES`,
  `CONFIG_ZEPHCORE_FILTER_DEADPAIR_SLOTS`, and `CONFIG_ZEPHCORE_FILTER_SPAM`.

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
  1.19.0-zephcore-f1) or from the 1.18.2 file, before ZephCore loads its own, so everything is kept.
  `filter_cfg` is deleted only after `jfilter` is written; if that write fails, nothing is deleted and the next
  boot tries again. A `filter_cfg` that reappears later is deleted.
- ZephCore 1.19.1 keeps its table in the 1.18.2 file, `/lfs/repeater/filter`, and replaces what it finds
  there at its first boot (logging `filter: stored table not usable, cleared` once).
- Going back to any earlier release (1.19.0-zephcore-f1, 1.18.3-zephcore-f1, or either 1.18.2 release) now starts
  without the filter settings.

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
  - Settings move to `filter_cfg`. The first boot after upgrading from 1.18.2 copies them across, so rules,
    channels, the advert window, and the on/off state are kept. The old file stays: a downgrade to 1.18.2-zephcore-f2
    shows the settings as they were at the upgrade, and a later upgrade ignores changes made there. `idkfa` replaces the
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
