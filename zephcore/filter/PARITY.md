# Differences from jhuebert's filter

Compared with jhuebert/MeshCore `repeater-filter` at the commit in [PROVENANCE.md](PROVENANCE.md). Any other
difference is a bug. The tests refer to these numbers, so keep them.

Only his packet filter is ported. His battery gate, second radio, fleet, bot, and bridge also decide what reaches his
filter; they are not here, and their effect on it is not listed.

## Deliberate differences

1. **Storage.** A damaged file is not replaced with the previous save. His: `/fork_cfg`, one file for all his features,
   with a checksum on every part and a backup copy; without a usable copy the node starts fresh (on, `Public`, no
   rules). Here: `jfilter`, for the filter alone (`filter` in 1.18.2-f1 and -f2, `filter_cfg` in 1.18.3-f1 and
   1.19.0-f1, moved on upgrade). A damaged rule is lost with all rules after it, and a damaged header can leave the
   filter empty (off, no channels). Only rules and the block in #16 have a checksum, so a damaged advert window or
   channel can load unnoticed. Why: ZephCore writes files atomically, and version 7 has no other checksums.
2. **Saving.** A power cut during a long paste can lose more here. His: a save 3 s after the first unsaved change, read
   back, and retried every 3 s; a first boot is saved at once. Here: one atomic write 3 s after the latest change, or
   after a first boot; a failure is neither retried nor reported. `reboot` within about 1 s of a change also loses it
   (ZephCore's `reboot` waits 2 s; his does not wait). Why: fewer flash writes, and no retries without a known fault
   (`AGENTS.md`).
3. **Old formats.** His: imports his older `/filter_cfg`, versions 3 to 7. Here: version 7 only. Why: no ZephCore node
   wrote older ones.
4. **Clock.** His: a 32-bit `millis()` folded into 64 bits. Here: Zephyr's 64-bit uptime.
5. **Capacity.** His: 32 rules and 32 channels everywhere. Here: the same, through Kconfig, but 8 and 8 on boards with
   64 KB of RAM or less. Why: otherwise those boards run out of RAM. The other tables are #19.
6. **Range bug.** His: `filter add` accepts a range whose ends are both excluded and the wrong way round (`hops=(3,2)`;
   also in `len=`, `snr=`, and `rssi=`), but his loader refuses it, so after a reboot that rule and all after it are
   gone. Here: every rule loads, and such a rule never matches. Why: dropping it would lose rules on an upgrade. At the
   previous pin he also refused ranges from a negative to a positive number, such as `snr=(-1,1)`.
7. **Oversized file.** His: a version 7 file with more rules or channels than the build holds is rejected; his
   `/fork_cfg` loads what fits. Here: with up to 32 of each, the records that fit load. Why: moving between builds keeps
   what fits. Same at default capacity.
8. **`erase`.** His: keeps running, so a pending save writes the rules back. Here: ZephCore reboots, and the
   pending save is cancelled. Why: a factory reset must clear the rules.
9. **Hand-made files.** His: non-zero padding in a version 7 file changes `prob=` until the next reboot, and his
   `/fork_cfg` works out a channel's hash again. Here: padding is always zero, and the hash is taken from the file. Why:
   only a crafted file can differ.
10. **Impossible `snr=` numbers.** His: `nan`, `inf`, and numbers far out of range (`1e30`) give platform-dependent
    values. Here: refused. Why: undefined in C.
11. **Denied unscoped floods.** No difference any more: a flood with transport code 0, while the wildcard region denies
    floods, has no region in both. At the previous pin his filter saw it as region `unscoped`. The number is kept.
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
18. **No scorer in some builds.** His: in every build. Here: left out with 64 KB of RAM or less, and in builds with the
    MQTT uplink; `filter spam` answers `Err - no spam scorer in this build`, and a saved mode is kept in the file. Why:
    RAM.
19. **Capacity of the new tables.** His: 4 KB of advert memory, 128 dead pairs, and 32 RSSI slots everywhere. Here: the
    same advert memory and dead pairs, through Kconfig, but 512 bytes of advert memory on boards with 64 KB of RAM or
    less, and one RSSI slot on every board. Why: RAM. Each of the 8 slices of the small memory records 32 nodes at most,
    so about 220 nodes are limited in one window and the adverts of any others are relayed; without that cap, a full
    memory would hold back nodes it has never relayed. His has no cap, at 8 times the size. One RSSI is enough, as
    ZephCore finishes each packet before it reads the next; his `rxdelay` (off by default) can hold packets back.
20. **Decryption.** Nothing changes for a user, except less work per message. His: decrypts group messages on every
    stored channel while the filter is on, even with no rules. Here: only while the scorer is on, or an enabled rule can
    match a group packet (one without `type=` can). Why: power. Without either, reading the message changes nothing.
21. **`prob=` after a reboot.** The percentage is the same in both. His: a rule typed with the same text condition twice
    (`sender=abcdef sender=ab`) can pick other packets after a reboot, as his file drops what the first one left behind.
    Here: it picks the same ones. Why: version 7 stores the whole field.

Numbers 22 to 26 come from ZephCore's radio drivers, mesh core, and console, not from the filter:

22. **`rssi=` to the dB.** A limit can act 1 dB apart. His: a reading of -100.5 dBm counts as -101. Here: as -100.
    Why: ZephCore's radio drivers report whole dBm, without the half.
23. **Airtime on LR1110 and LR1121.** The `air` figures are lower here for short packets. His: at least 200 ms per
    packet on these radios. Here: the estimate for its length, as on the other radios. Why: it is ZephCore's own
    estimate.
24. **Twin guard.** ZephCore does not relay a damaged copy of a flood it has already relayed; his core has no such
    check. Here: the rules see that copy and can count a hit, but it uses up no advert window and does not count for
    dead pairs. Why: the same holds for every packet the core refuses to relay.
25. **Malformed and crafted packets.** Before the filter, ZephCore refuses a TRACE that is cut short; after it, one that
    names this node more than four times. A login request from a weak key, or a message after too many failed
    decryptions from its source hash, is not decrypted for this node, so the filter sees it as passing traffic. Why:
    ZephCore's own hardening. Details: CORE#1 to CORE#4 in the
    [differential tests](tests/differential/README.md#mesh-core-differences).
26. **Long commands over USB.** His: a line is cut at 158 characters and run, and the rest becomes the next command.
    Here: all 184 characters after `filter ` work, and a longer command is refused whole. Why: ZephCore's console takes
    longer lines.

And one more in the filter:

27. **Scorer after `filter on`.** His: the scorer's warm-up runs while his filter is off, so after `filter off`,
    `filter spam drop`, 6 hours, and `filter on`, it counts as warmed up without knowing anybody, and can drop ordinary
    messages that arrive close together. Here: `filter on` starts the scorer afresh, as switching the scorer on does, so
    even a short `filter off` makes it forget what it learned and warm up again; the counts stay. Why: our filter starts
    off (#13), so that order of commands is a natural one.

## Same on purpose

Odd, but kept so that both firmwares decide the same:

- Edits that change nothing (a rejected `filter add` or `filter insert`, the advert window set to its value, enabling an
  enabled rule, the scorer's mode or threshold set to its value) still cause a save.
- Numbers parse leniently (`prob=+5`), but a rule index refuses a sign.
- `path=` refuses four 4-byte entries followed by `$`.
- The advert limit can hold back a node it has never relayed (a Bloom filter's false positive), and its window is up to
  about a seventh longer than set. Changing the window forgets the history.
- Editing a rule changes which packets `prob=` picks, and so does deleting a channel it names or one stored before
  such a channel. `src=` and `rssi=` do not: the roll is salted with the version 7 fields only.
- Pattern ranges across byte 0x80 depend on whether `char` is signed (unsigned on every supported board).
- `filter list` output is not valid `filter add` input; only the conditions round-trip.
- With the rule list full, every `filter add` answers `rule list full`, even a malformed one, and so does every
  `filter insert` with a valid index.
- `region=#` matches the last region.
- `prob=100` is stored, though it equals no `prob=`.
- A pattern's budget limits steps, not time: a pathological rule set could stall the repeater for seconds per
  message (estimated). Only an admin can add rules.
- A `forward` rule exempts a message from the scorer, but not an advert from the advert limit or a request from dead
  pairs.
- The scorer flags messages while it warms up and while a rule decides them, so `flagged` can be higher than what
  `drop` would drop.
- The scorer's warm-up ends after 6 hours even if it has heard few names, such as after a reboot before a quiet night.
  It can then drop ordinary messages that arrive close together, as every name looks new.
- A drop rule without conditions is accepted, so `filter add action=drop` or `filter replace 0 action=drop` drops
  everything that reaches it.
- A `throttle=` pass is spent even if the packet is then refused for another reason, such as the hop limit.
- `filter deadpair off` keeps the pairs learned so far; `filter spam off` forgets what was learned.
