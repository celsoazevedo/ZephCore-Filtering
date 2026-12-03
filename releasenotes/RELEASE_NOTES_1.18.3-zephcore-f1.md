# ZephCore 1.18.3 with the repeater packet filter (1.18.3-zephcore-f1)

[ZephCore 1.18.3](https://github.com/liquidraver/ZephCore/releases/tag/1.18.3-zephcore) plus a packet filter for
repeaters, built by a fork, not by the ZephCore project. Upstream's 1.18.3 notes apply unchanged.

## What changed since 1.18.2-zephcore-f2

- **Based on ZephCore 1.18.3.**
- **Your filter configuration is kept.** It now lives in `/lfs/repeater/filter_cfg`. The first boot after
  upgrading from f1 or f2 copies it from `/lfs/repeater/filter`, so rules, channels, the advert window, and the
  on/off state are unchanged. The old file stays, so a downgrade to f2 still finds them as they were at the
  upgrade. Flash with a method that keeps settings.
- **ZephCore's own hidden filter.** ZephCore 1.18.3 adds a filter of its own, unlocked with the undocumented
  `idkfa`. Here, `filter` always reaches this filter, so ZephCore's cannot be configured and drops nothing. Its
  `idkfa` reply, `OK - filter on`, does not switch this filter on. Coming from plain ZephCore 1.18.3 with rules in
  its hidden filter, those rules stay active; `idkfa off` switches them off.
- Still **repeater firmware only**. For other roles, use
  [ZephCore's releases](https://github.com/liquidraver/ZephCore/releases).
- The filter is still off until `filter on` (a repeater that ran f1 keeps f1's saved "on").

## Read this before flashing

- The filter is a port of the one jhuebert wrote for his MeshCore fork
  ([jhuebert/MeshCore](https://github.com/jhuebert/MeshCore), branch `repeater-filter`). The design is his.
- The port is 100% AI-written. [zephcore/filter/README.md](https://github.com/celsoazevedo/ZephCore-Filtering/blob/1.18.3-zephcore-f1/zephcore/filter/README.md) has a table of
  exactly what has been tested and what has not, including how much of it has run on real hardware.
- A repeater that drops the wrong packets hurts everyone downstream of it. Start with counting rules
  (`action=forward`), switch the filter on, and read the counters before you turn anything into a drop.
- The firmware reports its version as `1.18.3-zephcore-f1`. Tools that compare that with upstream's releases,
  such as the ZephCore web flasher, will not recognise it and may offer upstream's firmware as an update.
  Accepting that removes the filter.

## What is added

- **Repeater builds** have the `filter ...` commands: rules that match on packet type, route, hops, size,
  signal, path, region, channel, sender and message text, and a per-node advert rate limit. Configured over
  serial or remotely as an admin; saved on the repeater. Guide:
  [zephcore/filter/docs/FILTER.md](https://github.com/celsoazevedo/ZephCore-Filtering/blob/1.18.3-zephcore-f1/zephcore/filter/docs/FILTER.md).
- While the filter is off it does no work on packets: it decrypts nothing, checks no rule and counts nothing.
  With the filter on and no rules, the repeater relays everything, but it decrypts group messages on every
  channel it stores, `Public` included, and estimates airtime for the counters.
- It costs about 13 KB of RAM and 18 KB of flash, whether it is on or off. Boards with 64 KB of RAM or less
  hold 8 rules, 8 channels and 64 advert origins instead of 32, 32 and 512; the `filter` status line shows what
  a build holds.

## Based on

| | |
|---|---|
| ZephCore | `1.18.3-zephcore` |
| Filter reference | jhuebert/MeshCore `repeater-filter` at `602d3f4bc4c0c040597f4aacc155d098bc07299d` |

Differences from jhuebert's firmware are listed in [zephcore/filter/PARITY.md](https://github.com/celsoazevedo/ZephCore-Filtering/blob/1.18.3-zephcore-f1/zephcore/filter/PARITY.md);
the filter being off by default is difference 13.
