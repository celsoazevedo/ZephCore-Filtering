# Differences from jhuebert's filter

This compares `1.19.1-zephcore-f2` with jhuebert's `repeater-filter` branch at `v1.19.0-dev.6`, the commit in
[PROVENANCE.md](PROVENANCE.md). Any difference not listed here is a bug. The tests refer to the numbers, so they never
change.

Only his packet filter is ported. His battery gate, second radio, fleet, bot, and bridge can also decide what reaches
his filter. They are not here, and their effect is not listed.

## What you may notice

| # | What | jhuebert's | Ours | Why |
|---|---|---|---|---|
| 2 | Saving | 3 s after the first unsaved change, then read back. Tried again every 3 s if it fails. A first boot saves at once | 3 s after the last change or a first boot, so a power cut during a long paste can lose more. A failed save is not reported, and is tried again only after the next change | Fewer flash writes, and no retries without a known fault (`AGENTS.md`) |
| 3 | Old files | Imports `/filter_cfg`, versions 3 to 7 | Version 7 only | No ZephCore node wrote older ones |
| 5 | Rules and channels | 32 of each | The same, but 8 of each on boards with 64 KB of RAM or less | RAM |
| 6 | Ranges that can never match, such as `hops=(3,2)` | `filter add` accepts them, but the next boot loses that rule and every rule after it | Every rule loads, and such a rule never matches | Upgrades must not lose rules |
| 8 | `erase` | Keeps running, so a pending save writes the rules back | Cancels the pending save, then reboots | A factory reset must clear the rules |
| 13 | On or off at first | On when nothing is saved | Off until `filter on`. A saved configuration keeps its state | The owner's choice |
| 14 | Command | `filter` | `filter`, and `jfilter` does the same | `1.19.1-zephcore-f1` used `jfilter` |
| 15 | Errors | Short codes: `Err - not found` | The longer texts his filter had before: `Err - no such rule`. Other replies are the same | Clearer over a remote connection |
| 18 | Spam scorer | In every build | Left out on boards with 64 KB of RAM or less, and in builds with the MQTT uplink: `Err - no spam scorer in this build`. A saved mode stays in the file | RAM |
| 19 | Advert memory, dead pairs, and RSSI | 4 KB, 128 pairs, and the RSSI of 32 packets | The same 4 KB and 128 pairs, but 512 bytes on boards with 64 KB of RAM or less: about 220 nodes are limited per window, and the adverts of any others are relayed. The RSSI of one packet | RAM. One RSSI is enough, as ZephCore finishes each packet before it reads the next |
| 27 | Scorer after `filter on` | Its warm-up runs even while the filter is off. After `filter off`, `filter spam drop`, 6 hours, and `filter on`, it counts as warmed up without knowing anybody, and can drop ordinary messages that arrive close together | Switching the filter on makes the scorer forget what it learned and warm up again. The counts stay | Our filter starts off (#13), so that order of commands is likely |

On #2: `reboot` can also lose a change that is not saved yet. In his, one made up to 3 s before; in ours, up to 1 s
before, as ZephCore waits 2 s before it reboots.

## From ZephCore, not the filter

| # | What | jhuebert's | Ours |
|---|---|---|---|
| 22 | `rssi=` | A reading of -100.5 dBm counts as -101 | It counts as -100, as ZephCore's radio drivers report whole dBm |
| 23 | Airtime on LR1110 and LR1121 | At least 200 ms per packet | The estimate for the packet's length, as on other radios, so `air` is lower for short packets |
| 24 | Damaged copies | Can be relayed | ZephCore's twin guard does not relay a damaged copy of a flood it has already relayed. The rules see the copy and can count a hit, but it uses no advert window and does not count for dead pairs, as with any packet that is refused after the rules |
| 25 | Malformed and crafted packets | No such checks | A TRACE that is cut short never reaches the filter. One that names this node more than four times does, but is not relayed. The filter sees three kinds of packet for this node as passing traffic, because ZephCore does not accept them: a login request from a weak key, a message after too many failed decryptions from its source hash, and a path return with bad contents. [Details](tests/differential/README.md#mesh-core-differences) |
| 26 | Long commands over USB | Cut at 158 characters and run. The rest becomes the next command | All 184 characters after `filter ` work, and a longer command is refused whole |

## Storage and internals

You would only notice these with a damaged or hand-made file, or not at all.

| # | What | jhuebert's | Ours | Why |
|---|---|---|---|---|
| 1 | File | `/fork_cfg`, shared by all his features, with a checksum on every part and a backup. A damaged file is replaced with the previous save, or else the node starts fresh | `jfilter`, for the filter alone ([older names](DESIGN.md#3-modules)), without a backup. A damaged rule is lost with every rule after it, and a damaged header can leave the filter off and empty. Only the rules and the block in #16 have a checksum, so a damaged channel or advert window can load unnoticed | ZephCore writes files atomically, and version 7 has no other checksums |
| 4 | Clock | 32-bit, extended to 64 | Zephyr's 64-bit uptime | No 32-bit wrap to handle |
| 7 | File with more rules or channels than the build holds | Version 7: refused. `/fork_cfg`: loads what fits | Loads what fits, if the file has at most 32 of each | Moving between builds keeps what it can |
| 9 | Hand-made files | Non-zero padding in version 7 changes `prob=` until the next reboot. The hash of a channel is worked out again | Padding is always zero, and the hash is taken from the file | Only a hand-made file can differ |
| 10 | `snr=nan`, `snr=inf`, and huge numbers (`1e30`) | Give a value that depends on the board | Refused | Undefined in C |
| 12 | Listings in builds with 4 channels or fewer | Cut long conditions, some without saying so | Show them whole | His buffer is too small there. No default build is affected |
| 16 | Newer settings | Fields in `/fork_cfg` | A block after the version 7 data, for dead pairs, the scorer, `src=`, and `rssi=`. A rule with `src=` or `rssi=` is marked as disabled in the version 7 data, and its real state is in the block | Older releases of this fork still load the file, and never run such a rule without its condition |
| 17 | Scorer memory | 4 KB of heap, taken when the scorer is switched on. If that fails, it scores nothing | The same tables, always reserved | No heap in the filter |
| 20 | Decryption | Tries the stored channel keys on every group message while the filter is on | Only while the scorer is on or an enabled rule can match a group message | Less work. The result is the same |
| 21 | `prob=` with a text condition typed twice in one rule (`sender=abcdef sender=ab`) | Can pick other packets after a reboot | Picks the same ones. The percentage is the same in both | Version 7 stores the whole field |

#11 is no longer a difference: in both, a flood with transport code 0 has no region when the wildcard region denies
floods.

## Same on purpose

Odd, but kept so that both filters decide the same.

**Commands**

- Some commands that change nothing can still cause a save: a refused `filter add` or `filter insert`, enabling an enabled
  rule, and setting the advert window or the scorer's mode or threshold to the value it has.
- Numbers may have a sign (`prob=+5`), but rule numbers may not.
- A `path=` of four 4-byte entries followed by `$` is refused.
- With the rule list full, `filter add` and `filter insert` say so even when the rule itself is wrong.
- `filter list` output cannot be pasted into `filter add`; only its conditions can.
- `region=#` means the last region.
- `prob=100` is stored, though it does nothing.
- A drop rule needs no conditions: `filter add action=drop` drops everything that reaches it.

**Rules**

- `prob=` picks other packets after the rule is edited, or after deleting a channel it names or one stored before such a
  channel. Adding `src=` or `rssi=` does not change the pick.
- A `throttle=` pass is spent even if the packet is then refused for another reason, such as the hop limit.
- A `forward` rule exempts a message from the scorer, but not an advert from the advert limit or a request from dead
  pairs.
- Patterns are limited in steps, not in time. A bad enough set of rules could hold up the repeater for seconds per
  message (estimated).
- Pattern ranges that cross byte 0x80 depend on whether the compiler's `char` is signed. It is unsigned on every
  supported board.

**Adverts, dead pairs, and the scorer**

- The advert limit can hold back a node it has never relayed, and its window is up to about a seventh longer than set.
  Changing the window forgets the history.
- `filter deadpair off` keeps what was learned; `filter spam off` forgets it.
- The scorer also flags messages while it warms up and when a rule decides them, so `flagged` can be higher than what
  `drop` would drop.
- The warm-up ends after 6 hours even if few names were heard. The scorer can then drop ordinary messages that arrive
  close together, as every name looks new.
