# ZephCore 1.18.2 with the repeater packet filter (1.18.2-zephcore-f1)

> [!NOTE]
> This version uses the `filter` command.

This is [ZephCore 1.18.2](https://github.com/liquidraver/ZephCore/releases/tag/1.18.2-zephcore) plus one addition: a packet filter for repeaters.
It is built by a fork, not by the ZephCore project. Everything in upstream's 1.18.2 notes applies unchanged.

## Read this before flashing

- The filter is a port of the one jhuebert wrote for his MeshCore fork
  ([jhuebert/MeshCore](https://github.com/jhuebert/MeshCore), branch `repeater-filter`). The design is his.
- The port is 100% AI-written. [zephcore/filter/README.md](https://github.com/celsoazevedo/ZephCore-Filtering/blob/1.18.2-zephcore-f1/zephcore/filter/README.md) has a table of
  exactly what has been tested and what has not, including how much of it has run on real hardware.
- A repeater that drops the wrong packets hurts everyone downstream of it. Start with counting rules
  (`action=forward`) and read the counters before you turn anything into a drop.
- The firmware reports its version as `1.18.2-zephcore-f1`. Tools that compare that with upstream's releases,
  such as the ZephCore web flasher, will not recognise it and may offer upstream's firmware as an update.
  Accepting that removes the filter.

## What is added

- **Repeater builds** have the `filter ...` commands: rules that match on packet type, route, hops, size,
  signal, path, region, channel, sender and message text, and a per-node advert rate limit. Configured over
  serial or remotely as an admin; saved on the repeater. Guide:
  [zephcore/filter/docs/FILTER.md](https://github.com/celsoazevedo/ZephCore-Filtering/blob/1.18.2-zephcore-f1/zephcore/filter/docs/FILTER.md).
- A fresh node has the filter on with no rules, which relays everything as before.
- It costs about 13 KB of RAM and 18 KB of flash. Boards with 64 KB of RAM or less hold 8 rules, 8 channels and
  64 advert origins instead of 32, 32 and 512; the `filter` status line shows what a build holds.
- This release contains **repeater firmware only**. For a companion, room server, observer or KISS modem, use
  [ZephCore's own releases](https://github.com/liquidraver/ZephCore/releases).

## Based on

| | |
|---|---|
| ZephCore | `1.18.2-zephcore` |
| Filter reference | jhuebert/MeshCore `repeater-filter` at `602d3f4bc4c0c040597f4aacc155d098bc07299d` |

Differences from jhuebert's firmware are listed in [zephcore/filter/PARITY.md](https://github.com/celsoazevedo/ZephCore-Filtering/blob/1.18.2-zephcore-f1/zephcore/filter/PARITY.md).
