# ZephCore 1.18.2 with the repeater packet filter (1.18.2-zephcore-f2)

> [!NOTE]
> This version uses the `filter` command.

This is [ZephCore 1.18.2](https://github.com/liquidraver/ZephCore/releases/tag/1.18.2-zephcore) plus one addition: a packet filter for repeaters.
It is built by a fork, not by the ZephCore project. Everything in upstream's 1.18.2 notes applies unchanged.

## What changed since f1

- **The filter is now off until you type `filter on`.** A new install, a repeater after `erase`, and one whose
  saved filter configuration cannot be read start with the filter off, and the status line (`filter`) starts
  with `off;`. Rules you add while it is off are stored but do nothing until `filter on`. `filter on` is saved,
  so the filter stays on across reboots until you type `filter off`. See
  [Switching the filter on](https://github.com/celsoazevedo/ZephCore-Filtering/blob/1.18.2-zephcore-f2/zephcore/filter/docs/FILTER.md#switching-the-filter-on).
- **A repeater upgraded from f1 keeps the state it saved.** An upgrade that keeps the repeater's settings keeps
  its filter configuration too. f1 started with the filter on and saved that about 3 seconds after its first
  boot, so a repeater upgraded from f1 stays on unless you typed `filter off` there. Send `filter` after the
  upgrade to see which.
- This release, like f1, contains **repeater firmware only**, and the fork's release workflow now builds nothing
  else. For a companion, room server, observer or KISS modem, use
  [ZephCore's own releases](https://github.com/liquidraver/ZephCore/releases).

## Read this before flashing

- The filter is a port of the one jhuebert wrote for his MeshCore fork
  ([jhuebert/MeshCore](https://github.com/jhuebert/MeshCore), branch `repeater-filter`). The design is his.
- The port is 100% AI-written. [zephcore/filter/README.md](https://github.com/celsoazevedo/ZephCore-Filtering/blob/1.18.2-zephcore-f2/zephcore/filter/README.md) has a table of
  exactly what has been tested and what has not, including how much of it has run on real hardware.
- A repeater that drops the wrong packets hurts everyone downstream of it. Start with counting rules
  (`action=forward`), switch the filter on, and read the counters before you turn anything into a drop.
- The firmware reports its version as `1.18.2-zephcore-f2`. Tools that compare that with upstream's releases,
  such as the ZephCore web flasher, will not recognise it and may offer upstream's firmware as an update.
  Accepting that removes the filter.

## What is added

- **Repeater builds** have the `filter ...` commands: rules that match on packet type, route, hops, size,
  signal, path, region, channel, sender and message text, and a per-node advert rate limit. Configured over
  serial or remotely as an admin; saved on the repeater. Guide:
  [zephcore/filter/docs/FILTER.md](https://github.com/celsoazevedo/ZephCore-Filtering/blob/1.18.2-zephcore-f2/zephcore/filter/docs/FILTER.md).
- While the filter is off it does no work on packets: it decrypts nothing, checks no rule and counts nothing.
  With the filter on and no rules, the repeater relays everything, but it decrypts group messages on every
  channel it stores, `Public` included, and estimates airtime for the counters.
- It costs about 13 KB of RAM and 18 KB of flash, whether it is on or off. Boards with 64 KB of RAM or less
  hold 8 rules, 8 channels and 64 advert origins instead of 32, 32 and 512; the `filter` status line shows what
  a build holds.

## Based on

| | |
|---|---|
| ZephCore | `1.18.2-zephcore` |
| Filter reference | jhuebert/MeshCore `repeater-filter` at `602d3f4bc4c0c040597f4aacc155d098bc07299d` |

Differences from jhuebert's firmware are listed in [zephcore/filter/PARITY.md](https://github.com/celsoazevedo/ZephCore-Filtering/blob/1.18.2-zephcore-f2/zephcore/filter/PARITY.md);
the new default is difference 13.
