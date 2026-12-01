# Differences from the reference

The reference is jhuebert/MeshCore `repeater-filter` at the commit in [PROVENANCE.md](PROVENANCE.md). Anything
that differs from it and is not listed here is a bug.

## Deliberate differences

| # | Reference | Here | Why |
|---|---|---|---|
| 1 | Config file `/filter_cfg`, with a scratch file and a backup copy that is loaded when the main file is unusable | One file, `filter`, in the repeater's storage directory. If its header is damaged the filter starts empty and relays everything | ZephCore replaces files atomically (temp file, sync, rename; ADR 0008), so a write cannot leave a half-written file. A file damaged later, by flash corruption, is not recovered from a second copy |
| 2 | A save is written to scratch, read back, then promoted; a failed save is retried every 3 s | One atomic write after the last edit. A failed save is not retried: the config stays in RAM, unsaved, until the next edit triggers another attempt. Release builds have logging off, so nothing reports the failure, as with ZephCore's own settings and ACL saves | `AGENTS.md` rule 2: no read-back checks or retries without a named failure they recover from |
| 3 | Config versions 3 to 6 are migrated on load | Only version 7 is read | No ZephCore node ever wrote an older version |
| 4 | 32-bit `millis()` folded into a 64-bit clock by the loop | 64-bit uptime passed in | Zephyr has a 64-bit uptime; nothing to fold |
| 5 | Capacities are compile-time `-D` flags, 32 rules, 32 channels and 512 advert origins on every board | Kconfig options with the same defaults, except 8 rules, 8 channels and 64 advert origins on a SoC with 64 KB of RAM or less | ZephCore configuration convention; at the full size the repeater does not fit in 64 KB of RAM |
| 6 | `filter add` accepts some intervals that the load-time validator refuses: any `snr=(a,b)` with a < 0 <= b (for example `snr=(-1,1)`), and inverted exclusive pairs such as `hops=(3,2)`. After such a rule is added, no save ever succeeds again and a reboot loses every later edit | The validator accepts every rule `filter add` can store. An inverted interval is kept and simply never matches | Reference bug (`PacketFilter.cpp:660-667`, an unsigned comparison of signed values). Without the fix this port would save the rule and then drop it, and every rule after it, at the next boot |
| 7 | A config file that announces more rules or channels than the build can hold is rejected whole | If it announces at most 32 of each (the format's normal size), the records that fit are loaded; beyond that it is rejected whole, as in the reference | Only reachable between builds with different capacities, for example a small-RAM build reading a file from a full-size one; rejecting the file would also drop every rule and channel that does fit. Identical at the default capacities |
| 8 | `erase` formats the filesystem and keeps running, so a pending or later save writes the filter config back | `erase` reboots 2 s later (ZephCore behaviour) and cancels a pending filter save | A factory reset must not leave filter rules behind |
| 9 | Padding bytes inside a loaded rule record are kept in RAM, written back, and salt the `prob=` roll | Padding is always zero | Only a hand-made file with a valid CRC can carry non-zero padding; a corrupted byte fails the CRC in both |
| 10 | An `snr=` endpoint that is not a finite number (`nan`, `inf`) or is astronomically large is converted with platform-dependent results (on a PC, `snr=nan` is stored as 0 dB) | Refused with `Err - bad snr interval` | The conversion is undefined behaviour in C; there is no single reference result to match |
| 11 | A flood packet with transport code 0 arriving while the wildcard region denies floods is seen by the filter as `unscoped` | The filter sees no region for it, so a `region=unscoped` rule does not count it | ZephCore's repeater assigns no region to such a packet before the filter runs (upstream behaviour). The packet is refused by the stock checks in both |
| 12 | In a build with 4 channels or fewer, `filter list` and `filter get` cut long conditions short, some without a marker, because the display buffer is sized from the channel count | Conditions are shown whole, whatever the channel capacity | The reference's cut is an artefact of a buffer size, and contradicts its own rule that a listing never shows a partial value. Not reachable at the default 32 channels or the small-RAM 8 |
| 13 | A node with no saved filter configuration (first boot, or with a config file whose header is damaged or whose version is unknown and no usable backup copy) has the filter **on**. With no rules it relays everything, but on a first boot, where it stores `Public`, it decrypts `Public` messages, and it counts airtime | The filter is **off** in those cases. `filter on` switches it on, and that is saved like any other setting. A file that loads (whole or in part) keeps the on/off state it was saved with | The owner's decision: the filter does nothing until an operator chooses to use it |

## Same on purpose

Behaviour that looks odd but is kept because the reference does it; changing one of these would make the two
firmwares decide differently on the same rules.

- A rejected `filter add`, setting the advert window to its current value, and enabling a rule that is already
  enabled each count as an edit and cause a save of an unchanged config.
- A first boot stores the `Public` channel and saves about 3 s later without any command.
- The save comes 3 s after the latest edit. A power cut inside that time loses the edit; so does a `reboot` sent
  within about 1 s of it, because ZephCore's `reboot` waits 2 s (the reference reboots at once and loses any
  edit of the last 3 s).
- A config file with an unknown version or a damaged header loads as an empty filter, without `Public`.
- A partly damaged file loads the rules before the damage and is not rewritten until the next edit.
- The status line shows `cache 0/N` while the advert window is 0; `filter ratelimit` shows the real count.
- Numbers are parsed leniently in most places (`prob=+5` is accepted) but a rule index refuses a sign.
- `path=` refuses a chain of four 4-byte entries followed by `$`.
- The advert cache evicts by first insertion; refreshing an origin does not protect it.
- The `prob=` roll changes when a rule is edited, including when deleting a channel renumbers its `chan=` list.
- In a pattern, a character range that crosses byte 0x80 depends on whether `char` is signed. It is unsigned on
  every supported microcontroller and on ARM Linux, as on the reference's boards; a native build for an x86 PC
  has signed `char` and differs there.
- `filter list` and `filter get` print a rule in a form that `filter add` does not accept back as a whole:
  only the conditions round-trip, not the leading action word or `disabled`.
- With the rule list full, every `filter add`, even a malformed one, answers `rule list full`.
- `region=#` resolves to the last defined region, because the `#` is ignored and an empty prefix matches all.
- `prob=100` is stored and shown although it behaves like no `prob=` at all.
- With the filter on, the repeater decrypts group messages for every channel key it stores, including `Public`,
  even with no rules.
- A pattern's step budget bounds steps, not time: a pathological pattern can cost on the order of 0.1 s per
  evaluation on a microcontroller, and a full list of such rules on the order of seconds per decrypted group
  message, during which the repeater does nothing else (estimated from host measurements, not measured on a
  device). It takes patterns an admin stored; anyone who can send on a stored channel can then trigger it.
