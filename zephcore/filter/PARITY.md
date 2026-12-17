# Differences from jhuebert's filter

Compared with jhuebert/MeshCore `repeater-filter` at the commit in [PROVENANCE.md](PROVENANCE.md). Any other
difference is a bug. The tests refer to these numbers, so keep them.

## Deliberate differences

1. **Storage.** His: `/filter_cfg`, a scratch file, and a backup. Here: one file, `jfilter` (`filter` up to
   f2 and `filter_cfg` up to 1.19.0-f1, moved on upgrade). Why: ZephCore writes files atomically. A file
   damaged later is not recovered from a copy: the filter starts empty.
2. **Saving.** His: write, read back, and retry every 3 s. Here: one atomic write 3 s after the last edit; a
   failure is neither retried nor reported. Why: no retries without a known fault (`AGENTS.md`).
3. **Old formats.** His: reads versions 3 to 6. Here: version 7 only. Why: no ZephCore node wrote older ones.
4. **Clock.** His: a 32-bit `millis()` folded into 64 bits. Here: Zephyr's 64-bit uptime.
5. **Capacity.** His: 32 rules, 32 channels, and 512 advert origins everywhere. Here: the same, through Kconfig,
   but 8, 8, and 32 on boards with 64 KB of RAM or less. Why: otherwise those boards run out of RAM.
6. **Interval bug.** His: some intervals `filter add` accepts (`snr=(-1,1)`, `hops=(3,2)`) make every later
   save fail. Here: they save and load; an inverted interval never matches. Why: a bug in his validator.
7. **Oversized file.** His: a file with more rules or channels than the build holds is rejected. Here: with up to
   32 of each, the records that fit load. Why: moving between builds keeps what fits. Same at default capacity.
8. **`erase`.** His: keeps running, so a pending save writes the rules back. Here: ZephCore reboots, and the
   pending save is cancelled. Why: a factory reset must clear the rules.
9. **Padding.** His: non-zero padding in a hand-made file is kept and changes `prob=`. Here: always zero. Why:
   only a crafted file can carry it.
10. **Non-finite `snr=`.** His: `nan` and `inf` give platform-dependent values. Here: refused. Why: undefined in C.
11. **Denied unscoped floods.** His: seen as region `unscoped`. Here: no region, so `region=unscoped` does not
    count them. Why: ZephCore assigns no region; both refuse the packet.
12. **Listings in tiny builds.** His: with 4 channels or fewer, long conditions are cut, some without a marker.
    Here: shown whole. Why: an artefact of his buffer size. Default and small-RAM builds are not affected.
13. **Off by default.** His: on when there is no saved configuration. Here: off until `jfilter on`; a loaded file
    keeps its state. Why: the owner's choice.
14. **Command word.** His: `filter`. Here: `jfilter` (j for jhuebert), from `1.19.1-zephcore-f1`. Why: from
    ZephCore 1.19.1, `filter` controls ZephCore's own request filter, which is on by default, so this filter
    needs its own word. This filter still runs first.

## Same on purpose

Odd, but kept so that both firmwares decide the same:

- Edits that change nothing (a rejected `jfilter add`, the advert window set to its value, enabling an enabled
  rule) still cause a save.
- A first boot saves `Public` about 3 s later.
- An edit is saved 3 s later: a power cut sooner loses it, as does `reboot` within about 1 s (ZephCore's `reboot`
  waits 2 s).
- An unknown version or damaged header loads empty, without `Public`; a partly damaged file loads the rules
  before the damage.
- The status line shows `cache 0/N` while the advert window is 0.
- Numbers parse leniently (`prob=+5`), but a rule index refuses a sign.
- `path=` refuses four 4-byte entries followed by `$`.
- The advert cache evicts the oldest entry; refreshing an origin does not protect it.
- Editing a rule, or deleting a channel it names, changes which packets `prob=` picks.
- Pattern ranges across byte 0x80 depend on whether `char` is signed (unsigned on every supported board).
- `jfilter list` output is not valid `jfilter add` input; only the conditions round-trip.
- With the rule list full, every `jfilter add` answers `rule list full`, even a malformed one.
- `region=#` matches the last region.
- `prob=100` is stored, though it equals no `prob=`.
- While on, the filter decrypts every stored channel, `Public` included, even with no rules.
- A pattern's budget limits steps, not time: a pathological rule set could stall the repeater for seconds per
  message (estimated). Only an admin can add rules.
