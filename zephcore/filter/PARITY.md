# Differences from jhuebert's filter

Compared with jhuebert/MeshCore `repeater-filter` at the commit in [PROVENANCE.md](PROVENANCE.md). Any other
difference is a bug. The tests refer to these numbers, so keep them.

## Deliberate differences

1. **Storage.** His: `/fork_cfg`, one file for all his features, with a scratch file and a backup. Here: one file,
   `jfilter`, for the filter alone (`filter` in 1.18.2-f1 and -f2, `filter_cfg` in 1.18.3-f1 and 1.19.0-f1, moved on
   upgrade). Why: ZephCore writes files atomically. A file damaged later is not recovered from a copy: the filter
   starts empty. The contents are #16.
2. **Saving.** His: write, read back, and retry every 3 s. Here: one atomic write 3 s after the last edit; a
   failure is neither retried nor reported. Why: no retries without a known fault (`AGENTS.md`).
3. **Old formats.** His: imports his older `/filter_cfg`, versions 3 to 7. Here: version 7 only. Why: no ZephCore node
   wrote older ones.
4. **Clock.** His: a 32-bit `millis()` folded into 64 bits. Here: Zephyr's 64-bit uptime.
5. **Capacity.** His: 32 rules and 32 channels everywhere. Here: the same, through Kconfig, but 8 and 8 on boards with
   64 KB of RAM or less. Why: otherwise those boards run out of RAM. The other tables are #19.
6. **Interval bug.** <CHECK: the wording against the differential run> His: `filter add` accepts an inverted range with
   both ends excluded (`hops=(3,2)`), but his loader refuses it, so that rule and all after it are gone after a reboot
   (his version 7 file never saves). Here: it saves and loads, and never matches. Why: a bug in his validator. At the
   previous pin, ranges with a negative end, such as `snr=(-1,1)`, were affected too.
7. **Oversized file.** His: a version 7 file with more rules or channels than the build holds is rejected; his
   `/fork_cfg` loads what fits. Here: with up to 32 of each, the records that fit load. Why: moving between builds keeps
   what fits. Same at default capacity.
8. **`erase`.** His: keeps running, so a pending save writes the rules back. Here: ZephCore reboots, and the
   pending save is cancelled. Why: a factory reset must clear the rules.
9. **Padding.** His: non-zero padding in a hand-made version 7 file is kept and changes `prob=`. Here: always zero. Why:
   only a crafted file can carry it.
10. **Non-finite `snr=`.** His: `nan` and `inf` give platform-dependent values. Here: refused. Why: undefined in C.
11. **Denied unscoped floods.** Gone at the current pin: a flood with transport code 0, while the wildcard region denies
    floods, now has no region in both. Until then his filter saw it as region `unscoped`. The number is kept.
12. **Listings in tiny builds.** His: with 4 channels or fewer, long conditions are cut, some without a marker.
    Here: shown whole. Why: an artefact of his buffer size. Default and small-RAM builds are not affected.
13. **Off by default.** His: on when there is no saved configuration. Here: off until `filter on`; a loaded file
    keeps its state. Why: the owner's choice.
14. **Command word.** His: `filter`. Here: `filter`, and `jfilter` as an exact alias. Why: `1.19.1-zephcore-f1` used
    `jfilter`, as ZephCore's own filter was in the build and answered `filter`; commands noted for that release must
    keep working. Replies name `filter`.
15. **Error texts.** His: short codes (`Err - value`, `Err - usage`, `Err - not found`). Here: the longer texts his
    filter had before, which say what is wrong, and new commands answer in the same style. Why: clearer over a remote
    connection. Successful replies are the same.
16. **Storage of the new settings.** His: numbered fields in `/fork_cfg`. Here: version 7 as before, then an extension
    block for the dead-pair switch, the scorer's mode and threshold, and `src=` and `rssi=`. A rule with either
    condition is stored as disabled in its version 7 record, with its real state in the block. Why: older releases of
    this fork still load the rules, and never see one that lost its condition. A file that uses nothing new is
    unchanged.
17. **Scorer memory.** His: 4 KB of heap, taken when the scorer is switched on; when that fails, it scores nothing.
    Here: the same tables inside the filter object, cleared when it is switched off. Why: no heap in the filter.
18. **No scorer in small builds.** His: in every build. Here: left out with 64 KB of RAM or less; `filter spam` answers
    `Err - no spam scorer in this build`, and a saved mode is kept in the file. Why: RAM.
19. **Capacity of the new tables.** His: 4 KB of advert memory, 128 dead pairs, and 32 RSSI slots everywhere. Here: the
    same, through Kconfig, but <CHECK: sizes> on boards with 64 KB of RAM or less. Why: RAM. A smaller advert memory
    mistakes one node for another more often.

## Same on purpose

Odd, but kept so that both firmwares decide the same:

- Edits that change nothing (a rejected `filter add` or `filter insert`, the advert window set to its value, enabling an
  enabled rule, the scorer's mode or threshold set to its value) still cause a save.
- A first boot saves `Public` about 3 s later.
- An edit is saved 3 s later: a power cut sooner loses it, as does `reboot` within about 1 s (ZephCore's `reboot`
  waits 2 s).
- An unknown version or damaged header loads empty, without `Public`; a partly damaged file loads the rules
  before the damage.
- Numbers parse leniently (`prob=+5`), but a rule index refuses a sign.
- `path=` refuses four 4-byte entries followed by `$`.
- The advert limit can hold back a node it has never relayed (a Bloom filter's false positive), and its window is up to
  about a seventh longer than set. Changing the window forgets the history.
- Editing a rule, or deleting a channel it names, changes which packets `prob=` picks. `src=` and `rssi=` do not: the
  roll is salted with the version 7 fields only.
- Pattern ranges across byte 0x80 depend on whether `char` is signed (unsigned on every supported board).
- `filter list` output is not valid `filter add` input; only the conditions round-trip.
- With the rule list full, every `filter add` answers `rule list full`, even a malformed one, and so does every
  `filter insert` with a valid index.
- `region=#` matches the last region.
- `prob=100` is stored, though it equals no `prob=`.
- While on, the filter decrypts every stored channel, `Public` included, even with no rules.
- A pattern's budget limits steps, not time: a pathological rule set could stall the repeater for seconds per
  message (estimated). Only an admin can add rules.
- A `forward` rule exempts a message from the scorer, but not an advert from the advert limit or a request from dead
  pairs.
- The scorer flags messages while it warms up and while a rule decides them, so `flagged` can be higher than what
  `drop` would drop.
- `filter deadpair off` keeps the pairs learned so far; `filter spam off` forgets what was learned.
