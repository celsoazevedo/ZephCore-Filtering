# Repeater packet filter: user guide

The packet filter lets a ZephCore repeater choose which packets it relays. Each rule drops or only counts the
packets it matches, and a separate limit relays each node's advert at most once per window. Rules are set over
serial or remotely as an admin.

> **Read this first.** This is a port of jhuebert's filter ([jhuebert/MeshCore](https://github.com/jhuebert/MeshCore),
> branch `repeater-filter`), and this guide is adapted from
> [his](https://github.com/jhuebert/MeshCore/blob/602d3f4bc4c0c040597f4aacc155d098bc07299d/FILTER.md). The port is
> 100% AI-written; [../README.md](../README.md) says how it is tested.
>
> **From `1.19.1-zephcore-f1` the command is `jfilter`, not `filter`.** We had to switch: ZephCore 1.19.1 has its
> own filter, on by default, and `filter` now controls it. This filter still runs before ZephCore's. Update your
> scripts and notes; see [ZephCore's own filter](#zephcores-own-filter).
>
> The filter is **off until `jfilter on`**. Add new rules with `action=forward` first: they count matches without
> dropping anything. Switch the filter on, read the counters (`jfilter stats`, `jfilter get <idx>`), and only then
> make a rule drop. Keep serial access the first time you enforce a drop.

**Quick navigation:** [Getting the filter](#getting-the-filter) ·
[Switching the filter on](#switching-the-filter-on) · [Quick start](#quick-start) ·
[Common setups](#common-setups) · [Command reference](#command-reference) ·
[Writing sender/text patterns](#writing-sendertext-patterns) · [Troubleshooting](#troubleshooting)

---

## Getting the filter

Every repeater build of this fork includes the filter (`CONFIG_ZEPHCORE_PACKET_FILTER`, on by default). Room
servers, forwarders, companions, and observers do not have it.

Send `jfilter` to check. A new install answers:

```text
off; rules 0/32; chans 1/32; ratelimit advert 0h; cache 0/512; limiter 0; aborted 0
```

`off` means built in but switched off. The numbers after the slashes are what the build can hold (see
[Limits and capacity](#limits-and-capacity)). A build without the filter answers `jfilter` with
`Unknown command`. On every build, `filter` reaches ZephCore's own filter, whose status starts `> on, pairs` or `> off, pairs` (see
[ZephCore's own filter](#zephcores-own-filter)).

To build a repeater without it, add `-DCONFIG_ZEPHCORE_PACKET_FILTER=n` (see ZephCore's
[BUILDING.md](../../../docs/BUILDING.md)):

```sh
west build -b rak4631 zephcore --pristine -- \
    -DEXTRA_CONF_FILE="boards/common/repeater.conf" -DCONFIG_ZEPHCORE_PACKET_FILTER=n
```

## Switching the filter on

**The filter is off until you type `jfilter on`.** A new install and a repeater after `erase` start off, with no
rules and only `Public` stored. One whose filter file cannot be read also starts off (see
[Saving, power cuts and factory reset](#saving-power-cuts-and-factory-reset)).

- **While off**, it decrypts nothing, checks no rule, applies no advert limit, and counts nothing. The repeater
  relays as without the filter.
- **Rules, channels, and the advert window** set while off are saved, but do nothing until `jfilter on`.
- **`jfilter on` is saved** and survives reboots. `jfilter off` keeps the rules; `erase` returns the filter to off.
- **On with no rules**, everything is relayed, but every stored channel is decrypted, `Public` included (see
  [What the filter costs](#what-the-filter-costs)).

The safe order: counting rules (`action=forward`), `jfilter on`, watch the counters, then drop rules. The
[Quick start](#quick-start) does this.

**After upgrading from f1** (`1.18.2-zephcore-f1`), the filter may be on although nobody switched it on: f1
started on and saved it. Send `jfilter`, and type `jfilter off` if you did not mean it.

### ZephCore's own filter

From `1.19.1-zephcore-f1` this filter's command is `jfilter` (j for jhuebert). We had to switch: ZephCore 1.19.1
replaced its hidden `idkfa` filter with a request filter of its own, on by default, which answers `filter`. A
`filter ...` line meant for this filter now reaches ZephCore's: update your scripts and notes.

ZephCore's filter holds back flood requests (`type=req,anonreq` in this filter's terms) from one node to another
once 8 have gone unanswered over at least 2 hours, then relays one per hour until a reply is heard. Its commands
are in ZephCore's
[CLI_commands.md](../../../docs/CLI_commands.md#request-filter-zephcore-only-repeater-and-forwarder). ZephCore's
instructions for `filter` apply to its filter, not to this one.

- **The replies look alike.** `filter on` and `filter off` answer `OK - filter on` and `OK - filter off`, as
  `jfilter on` and `jfilter off` do, but switch ZephCore's filter. `filter clear` answers `OK` and forgets
  ZephCore's table, not your rules. `filter` alone shows ZephCore's status (`> on, pairs ...` or `> off, pairs ...`), and this filter's
  other commands, such as `filter add`, answer `Err - filter [on|off|status|dead|top|clear]`. Check this filter
  with `jfilter`.
- **This filter still runs first.** ZephCore's only sees the requests this one lets through. A request it then
  holds back has already counted here: a counting rule `type=req action=forward` can show more hits than requests
  relayed, and a `throttle=` rule on requests, combined with ZephCore's one per hour, can relay less often than
  either alone.
- **Nothing is shared.** Each has its own switch, settings, and file. ZephCore's ignores channel messages, so
  `chan=`, `sender=`, and `text=` rules are unaffected. `clear stats` zeroes ZephCore's counters, not this filter's;
  `jfilter stats reset` zeroes this filter's.

## What it does

While it is on, the filter decides whether the repeater **relays** a packet or drops it. It governs forwarding,
not every packet that arrives.

- Each rule is a list of conditions. A packet that meets **all** of a rule's conditions is handled by that
  rule's action.
- If no rule matches, the packet goes on to the repeater's normal forwarding checks, exactly as without the
  filter. The filter only removes traffic you explicitly target.
- Rules that match on channel name, sender or message text look at the *decrypted* message, so they only fire
  on traffic the repeater can read with a channel key it stores. The other conditions (type, route, hops,
  signal strength, ...) work on every packet.

What the filter never sees:

- **Traffic addressed to this repeater.** A login, a request or a CLI command for the node itself is answered,
  not relayed, so the filter never gates your ability to log in or read status.
- **Packets the repeater would not relay anyway.** The filter is asked about flood packets of the kinds MeshCore
  floods (adverts, group text and data, messages, requests, responses, anonymous requests, returned paths and
  ACKs) and about direct packets for which this repeater is the next hop. TRACE, multipart, control and raw
  packets are never relayed by flood, so rules for them only see direct traffic.
- **The content of direct group traffic.** A group message on a direct route is relayed without being
  decrypted, so `chan=`, `sender=` and `text=` cannot match it; use `route=`, `type=` or `chanhash=`.

The filter is asked first; a packet it lets through can still be refused by the repeater's own checks
(`set repeat off`, the flood hop limits, region rules, loop detection,
[ZephCore's own filter](#zephcores-own-filter)). Rules, channels and settings, the on/off
switch included, survive reboots; counters do not.

## Quick start

Silence one noisy channel, counting first. The filter is off on a new install, so `jfilter on` is one of the
steps, not an option:

```text
jfilter add chan=#memes action=forward
jfilter on
jfilter stats
```

The repeater answers `OK - rule 0 added`, `OK - filter on`, then the counters. As `#memes` traffic arrives, the
hit count of rule 0 climbs (`lim:0 abort:0 air:0s:0%; hits: 0:3` after three messages) while the messages are
still relayed. Without `jfilter on` the count stays at 0. When the count looks right, replace the counting rule
with a dropping one:

```text
jfilter del 0
jfilter add chan=#memes
```

Rules drop unless they say `action=forward`. `jfilter on` is saved, so the filter stays on after a reboot;
`jfilter off` switches the whole filter off again and keeps the rules. Rules are numbered **from 0**, and the
repeater prints the number when it adds a rule. `jfilter del 0` removes rule 0 and `jfilter clear` removes all
rules.

## How rules work

### One rule = conditions ANDed together

Every condition in a single `jfilter add` command must be true for that rule to act. Adding more conditions
narrows the rule:

```text
jfilter add chan=#test sender=^SpamBot$ text=^BEACON hops=[2,*]
```

This drops messages on `#test` **from** `SpamBot` **whose** text starts with `BEACON` **and** that have already
hopped at least twice. If even one condition fails, this rule does nothing.

| Channel | Sender | Text | Flood hops | This rule acts? |
|---|---|---|---|---|
| `#test` | `SpamBot` | `BEACON 123` | 2 | Yes |
| `#other` | `SpamBot` | `BEACON 123` | 2 | No, wrong channel |
| `#test` | `Alice` | `BEACON 123` | 2 | No, wrong sender |
| `#test` | `SpamBot` | `Hello` | 2 | No, wrong text |
| `#test` | `SpamBot` | `BEACON 123` | 1 | No, too few hops |

### Want "either/or"? Use two rules

Separate rules are independent alternatives: either one can act. To drop messages from `SpamBot` **or**
messages starting with `BEACON` on `#test`, repeat the shared channel in each rule:

```text
jfilter add chan=#test sender=^SpamBot$
jfilter add chan=#test text=^BEACON
```

Inside a single `sender=`/`text=` pattern, `|` is the OR. See
[Writing sender/text patterns](#writing-sendertext-patterns).

### Good to know

- Some values accept comma-separated alternatives, an OR inside that one condition: `chan=#local,#weather`,
  `type=txt,data`. Only `type`, `chan`, `hsize` and `region` support this. `sender=Alice,Bob` searches for the
  literal text `Alice,Bob`; it is not a list.
- Rules are evaluated **top to bottom**: the first enabled rule whose conditions all match decides the packet.
  A rule with `action=forward` is final too: it counts the hit and lets the packet through, skipping the rest.
- A rule with `chan=`, `sender=` or `text=` is skipped for packets that do not decrypt (adverts, channels whose
  key is not stored), so a later packet-level rule still decides those. For a group message that does decrypt,
  the whole list is checked in order, packet-level and content rules alike.
- Name each condition once per rule. Repeating a key replaces the earlier value: `type=advert type=txt` is just
  `type=txt`, `chan=#a chan=#b` is just `chan=#b` (although `#a` stays in the channel store), and a second
  `path=` replaces the whole chain. `chanhash=` is a separate condition, so it survives a repeated `chan=`.
- A rule without `type=` applies to **all** packet types, including adverts. Add `type=` to narrow it.
- A rule with no conditions at all (`jfilter add` on its own) matches every packet: as a drop rule it stops the
  repeater relaying anything.
- Invalid input is refused with `Err - ...` and changes nothing: no half-added rule is left behind, and no
  channel the command would have added to the store.

## What you can match on

Each `jfilter add` takes one or more `key=value` conditions, separated by spaces. Values containing spaces go in
double quotes: `text="^RX in place"`.

| Condition | Values | Matches |
|---|---|---|
| `type` | `advert`, `txt`, `data`, `msg`, ... (see [`type`](#type)), `any` (comma-combine) | Packet type. `txt` means **group text**, `data` **group data**, `msg` a direct (one-to-one) message. `any` means every type, and wins beside named types |
| `route` | `flood` or `direct` | How the packet travels; omit to match either |
| `hops` | interval | Flood hop count (direct packets never match) |
| `len` | interval | Payload size in bytes |
| `snr` | interval, dB | Signal-to-noise ratio of the packet as received at your repeater |
| `path` | `[^]HEX>HEX>...[$]` | Repeater IDs on the flood path (see [`path`](#path)) |
| `hsize` | `1` to `4` (comma-combine) | Path ID size the packet uses, in bytes. `4` is accepted but never appears on air |
| `chan` | channel name(s) | Stored channel, proven by decryption (see [Channels](#channels)) |
| `chanhash` | 2 hex digits | On-air channel tag, no key needed (see [`chanhash`](#chanhash)) |
| `region` | region name(s), `unscoped` (comma-combine) | Flood region the packet arrived in (direct packets never match) |
| `sender` | pattern | Sender name in group text, e.g. `SpamBot` from `SpamBot: hello` |
| `text` | pattern | Message text in group text |
| `prob` | `1` to `100` | The rule decides only that percentage of the packets its conditions match (see [`prob`](#prob)) |
| `throttle` | seconds, `1` to `65535` | Rate gate: one matching packet per N seconds slips past, the rule decides the rest (see [`throttle`](#throttle)) |
| `action` | `drop` (default) or `forward` | `drop` discards the packet; `forward` stops the rule list and lets it through (see [shadow mode](#trying-a-rule-before-enforcing-it-shadow-mode)) |

`chan`, `sender` and `text` are content conditions: they are checked on the decrypted message. Everything else
is checked on the packet itself and works on every packet, including adverts.

### Interval syntax

Used by `hops`, `len` and `snr`:

| You type | Meaning |
|---|---|
| `3` | exactly 3 |
| `[2,*]` | 2 or more (endpoints included) |
| `(2,5)` | more than 2 and less than 5 (endpoints excluded) |
| `[*,-4]` | -4 or less (handy for `snr`) |

Examples: `hops=[2,*]` is at least 2 hops, `len=[*,80]` at most 80 bytes, `snr=[*,-8.5]` a signal of -8.5 dB or
weaker. SNR is kept in quarter-dB steps, and a value that is not a quarter is rounded to the nearest one
(`snr=-8.6` becomes -8.50); a packet's SNR is recorded between -32 and +31.75 dB. `hops` and `len` take whole
numbers from 0 to 32767. `jfilter list` shows an exact value as a range (`hops=3` lists as `hops=[3,3]`) and SNR
with two decimals.

An inverted range such as `hops=(3,2)` is accepted and never matches. Every range `jfilter add` accepts is saved
and reloaded as typed; on jhuebert's firmware some ranges break saving (see
[If you have used jhuebert's firmware](#if-you-have-used-jhueberts-firmware)).

## Channels, senders, and message text

### Channels

Content rules match against the repeater's store of named channels:

- `Public`, with the well-known Public key, is stored on a fresh node. It is an ordinary entry: you can delete
  it, and it only comes back when the saved configuration is missing (a new install or a factory reset).
- `#name` channels need no key: the key is derived from the name, exactly as the companion apps do. Write
  `chan=#memes` in a rule and the channel is added to the store automatically.
- Private (non-`#`) channels need a key: add them first with `jfilter chan add <name> <psk-hex>` (32 or 64 hex
  digits), then name them in a rule.
- A channel name is at most 15 characters (bytes) and cannot contain `,`, `=`, `"` or control characters. Spaces
  are fine; quote the value where you use it: `chan="two words"`.
- The on-air channel tag (hash) is one byte, so channels can collide. The repeater tries at most **4 distinct
  keys** per tag (names sharing one key count once); `jfilter chan add` warns
  (`(multiple keys on this hash; core tries 4)`) when a tag starts carrying more than one key.
- Channel names are literal: `chan=#test.*` is not "all test channels" but a channel named `#test.*`.
- If you delete the last channel a rule named, that rule lists as `chan=` and matches **nothing**,
  deliberately: deleting a channel never widens a rule into a catch-all.
- `chan=` only matches traffic that decrypts with the stored key. `chanhash=` matches the 1-byte tag carried on
  air, which other channels can share; use it only when you don't have (or want) the key.
- The store holds 32 channels on most builds and 8 on small-RAM boards (64 KB of RAM or less); `jfilter` shows
  yours. A `chan=` list can name them all as far as the command length allows; a command that is too long is
  refused whole (`Err - command too long`), never run as a truncated prefix.
- With the filter on, the repeater decrypts group messages for every stored channel, whether or not a rule names
  it (see [What the filter costs](#what-the-filter-costs)).

### Sender and text

Group-text messages look like `SenderName: message text` after decryption. They are the only packets these
conditions match: never adverts or binary group data.

- `sender=` matches the name **without** the colon: `SpamBot`, not `SpamBot:`. `text=` matches the message
  **only**: `BEACON 123`, not `SpamBot: BEACON 123`. Use both in one rule when you need both.
- The split is on the first **`: `** (colon and space), so a name may contain a colon: `DF)EQ4X:: hello` has the
  sender `DF)EQ4X:`, and a colon-space in the text (`Alice: note: hi`) does not split it. A message with no `: `
  (`Alice:hi`) splits on the first bare colon. Spaces around the separator belong to neither field.
- A name that itself contains `: ` cannot be recovered, as in the official client: `some: name: test: hello` has
  the sender `some` and the text `name: test: hello`.
- A message with no `:` at all has no sender field: `sender=` cannot match it, not even with `^$`.
- `.` counts **bytes**, not displayed characters: `P/M£<$£H` looks like 8 characters but is 10 bytes, so
  `sender=^........$` does not match it. See [Unicode and emoji notes](#unicode-and-emoji-notes).
- Matching is **case-sensitive**, and a pattern matches *anywhere* in the field unless you anchor it:
  `sender=SpamBot` also matches `MySpamBot2`, `sender=^SpamBot` also `SpamBot2`, and only `sender=^SpamBot$`
  means exactly `SpamBot` (not `spambot`).

## Cutting advert noise (rate limiter)

Independent of the rules, you can limit flood adverts per originating node: *each node's advert is relayed at
most once every N hours.* Use it on a well-connected repeater to stop re-flooding everyone's periodic adverts
while still passing each node's advert once per window, so it stays reachable through you. Like the rules, the
limit works only while the filter is on: while it is off, every advert is relayed and none is remembered.

```text
jfilter ratelimit advert 48
jfilter ratelimit clear
jfilter ratelimit
```

The first command sets the window, 0 to 720 hours, 0 for off (`OK - advert ratelimit 48h`); the optional second
forgets the history (`OK - advert cache cleared`); the third shows the window and how many nodes are remembered
(`ratelimit advert 48h; cache 1/512`).

- The window counts adverts this repeater actually **relayed**, not every advert it heard. An advert refused
  after the filter (by `set repeat off`, a hop limit, a region rule or loop detection) does not use up the
  node's window; one queued for sending that never makes it onto the air does.
- The window edge is minute-granular: an advert can be relayed again up to a minute before the full N hours.
- Rules run first. A drop rule that matches an advert decides it; a `forward` rule does not exempt an advert
  from the limit.
- The repeater remembers 512 nodes on most builds, 32 on small-RAM boards. When that is full, the node that was
  added first is forgotten, even if it was refreshed recently, and its next advert is relayed. The memory is RAM
  only: after a reboot every node's next advert is relayed.
- While the window is 0, the `jfilter` status line shows `cache 0/N`; `jfilter ratelimit` shows the real count.

## Command reference

All commands begin with `jfilter`, are case-sensitive, and work the same over serial and remote admin (see
[Managing the repeater remotely](#managing-the-repeater-remotely)). Every reply is at most 156 characters.

| Command | Effect and reply |
|---|---|
| `jfilter` | Status line: `on; rules 1/32; chans 2/32; ratelimit advert 0h; cache 0/512; limiter 0; aborted 0`: on or off (`off` until you type `jfilter on`), rules and channels used out of the capacity, advert window, nodes remembered, advert-limit drops, pattern aborts |
| `jfilter on` / `jfilter off` | Switch the whole filter; rules are kept. Saved like any other change; a new install starts off. `OK - filter on` / `OK - filter off` |
| `jfilter add <cond>=<val> ...` | Add a rule at the end of the list (see [What you can match on](#what-you-can-match-on)). `OK - rule 0 added` |
| `jfilter list [<start-idx>]` | One line per rule, e.g. `0: drop type=advert`, or `no rules` (see below) |
| `jfilter get <idx>` | One rule plus its counters: `drop chan=#test sender=^Bob throttle=60 hits=5 pass=12 air=2s` |
| `jfilter enable <idx>` / `jfilter disable <idx>` | Switch one rule. `OK - rule 2 enabled` / `OK - rule 2 disabled` |
| `jfilter move <from> <to>` | Move a rule so it ends up **at** index `<to>`; the rules in between shift and counters travel with the rule. `OK - rule 1 moved to 0` |
| `jfilter del <idx>` | Delete a rule; later rules shift down one index. `OK - rule 0 deleted` |
| `jfilter clear` | Delete all rules; channels and the advert window are kept. `OK - rules cleared (chans kept)` |
| `jfilter stats` | `lim:0 abort:0 air:0s:0%; hits: 0:3 1:0`: advert-limit drops, pattern aborts, estimated airtime saved and its share (see [shadow mode](#trying-a-rule-before-enforcing-it-shadow-mode)), then each rule's hits |
| `jfilter stats reset` | Zero hits, `pass=`, airtime, limiter drops and pattern aborts; throttle windows and the advert memory are kept. `OK - filter stats reset` |
| `jfilter chan` / `jfilter chan list [<start-idx>]` | Stored channels as `index:name:tag`: `0:Public:11 1:#memes:1F`. A list too long for one reply ends with `; next=N`; repeat with that index for the rest |
| `jfilter chan add <name> [<psk-hex>]` | Add a channel; the key is optional for `#` names. `OK - chan #memes h=1F (derived)` |
| `jfilter chan del <name>` | Remove a channel; rules that named it are updated. `OK - chan #memes deleted` |
| `jfilter ratelimit` | `ratelimit advert 48h; cache 1/512` |
| `jfilter ratelimit advert <hours>` | Set the advert window, 0 to 720 (0 = off). `OK - advert ratelimit 48h` |
| `jfilter ratelimit clear` | Forget every remembered node. `OK - advert cache cleared` |
| anything else | `Err - usage: on\|off\|add\|list\|get\|enable\|disable\|move\|del\|clear\|chan\|ratelimit\|stats` |

Notes:

- **Reading `jfilter list` output.** Each line is one rule, written the way you would type it after
  `jfilter add`, prefixed by its index:

  ```text
  0: drop type=advert
  1: forward chan=#weather
  2: disabled drop chan=#test sender=^Bob throttle=60
  ```

  The action comes first (after `disabled` for a disabled rule), then the conditions in a fixed order (type,
  route, hops, len, snr, path, hsize, chan, chanhash, region, sender, text, prob, throttle), whatever order you
  typed them in. Counters are in `jfilter get <idx>` (`hits=`, `pass=` with `throttle=`, `air=`) and
  `jfilter stats`.
- **Long output.** A rule too long for its line is cut at a condition boundary and ends with `..`;
  `jfilter get <idx>` shows more of it. A listing that does not fit ends with a `...` line: run `jfilter list <n>`
  with the index after the last one shown. A very long rule can crowd the counters out of `jfilter get`;
  `jfilter stats` still shows its hits. `jfilter stats` itself is cut at 156 characters with no marker, sometimes
  in the middle of a number, so with many rules read exact counts from `jfilter get <idx>`, not from the end of
  the `jfilter stats` line.
- **Rule numbers are indexes** counted from 0, the number before the `:` in `jfilter list`: `jfilter get 0`, not
  `jfilter get 0: drop advert`. A sign is refused (`jfilter get +1` answers `Err - rule index required`); an index
  past the end answers `Err - no such rule`. Deleting a rule shifts the later ones down.
- No command changes a rule's conditions or action: add the new version, move it into place, delete the old one.
- Counters and throttle state are RAM only and start from zero after a reboot, so each
  [`throttle=`](#throttle) rule lets its first match through. The rules themselves are kept.

## Common setups

Ready-to-use recipes. None of them does anything until the filter is on (`jfilter on`, see
[Switching the filter on](#switching-the-filter-on)). Consider adding each with `action=forward` first (see
[shadow mode](#trying-a-rule-before-enforcing-it-shadow-mode)). For adverts, see
[the rate limiter](#cutting-advert-noise-rate-limiter); to set a rule aside without deleting it, use
`jfilter disable <idx>` and later `jfilter enable <idx>`.

### Silencing one channel on a shared repeater

A `#memes` channel is eating your airtime, but you want everything else relayed:

```text
jfilter add chan=#memes
```

### Keeping local traffic local (hop-count gating)

You carry `#wardriving` but won't relay it across the wider mesh: anything that has already hopped twice or
more goes no further through you. Zero or one hop still passes.

```text
jfilter add chan=#wardriving hops=[2,*]
```

### Blocking a bot by name

A bot floods several channels you can decrypt. Scope the rule to the channels where it is a problem. The first
command matches the exact name, the second the name anywhere, the third the sender and the message text:

```text
jfilter add chan=#local,#weather sender=^BotName$
jfilter add chan=#local,#weather sender=BotName
jfilter add chan=#local sender=^BotName$ text="^RX in place"
```

### Slowing one sender down instead of muting them

Bob floods `#test`, but you don't want him gone, just quieter. Let one message per minute through and drop the
rest:

```text
jfilter add chan=#test sender=^Bob throttle=60
jfilter get 0
```

After a while `jfilter get 0` answers something like:

```text
drop chan=#test sender=^Bob throttle=60 hits=5 pass=12 air=2s
```

`pass=12` messages got through (one per minute), `hits=5` excess messages were dropped, and `air=2s` is the
estimated airtime those drops saved. Like every `sender=` rule, this matches the text of the message, not a
verified identity: a renamed sender evades it.

### Isolating one upstream repeater

One repeater (ID `A1B2C3`) keeps injecting junk into flood traffic. Drop anything whose recorded flood path
*starts* with it, or only the adverts it relayed:

```text
jfilter add route=flood path=^A1B2C3
jfilter add type=advert route=flood path=^A1B2C3
```

The first path entry is the earliest recorded relay, not necessarily your immediate neighbour; to match the
*most recent* relay, use `path=A1B2C3$`. An entry is compared over the shorter of what you wrote and the
packet's path ID size: on a packet with 1-byte IDs, `^A1B2C3` compares only `A1` and also catches every other
repeater whose ID starts with `A1`. Add `hsize=3` to compare all three bytes, at the cost of missing that
repeater's relays of packets with shorter IDs.

### Keeping unwanted regions off a channel

Flood packets can carry a region scope. The first rule drops plain, scope-less flood traffic on a channel; the
second drops `#mychan` traffic that arrived in region `Foo` while every other region still passes:

```text
jfilter add chan=#mychan region=unscoped
jfilter add chan=#mychan region=Foo
```

The region must already exist on the repeater (`region put` or `region def`, see
[CLI_commands.md](../../../docs/CLI_commands.md#region-filtering)). Direct packets have no region and are never
affected.

### Allowlist within a channel (let one sender through)

Drop everything on `#foo` **except** messages from Alice. Put the exception above the catch-all drop: rules are
tried top to bottom, so Alice's messages match the exception first and the drop never sees them.

```text
jfilter add chan=#foo sender=^Alice$ action=forward
jfilter add chan=#foo
```

Added the exception after the drop? `jfilter move <from> <to>` puts a rule **at** the target index. If rule 0 is
the drop and rule 1 Alice's exception, this moves the exception above it:

```text
jfilter move 1 0
```

## Examples for every condition

Complete, independent commands. Anything not specified is unrestricted. Rules act only while the filter is on,
and drop by default; add `action=forward` to count matches first.

### `type`

| Command | What matches |
|---|---|
| `jfilter add type=advert` | Adverts, regardless of route |
| `jfilter add type=txt` | Group text on any channel, without needing its key |
| `jfilter add type=data route=flood` | Group data AND flood route |
| `jfilter add type=txt,data snr=[*,-8.5]` | (Group text OR group data) AND weak signal |
| `jfilter add type=req,anonreq` | Requests or anonymous requests (such as logins) |
| `jfilter add type=msg` | Direct (one-to-one) text messages |

The other names work the same way: `response` (responses to requests), `ack`, `path` (returned paths), `trace`
(path traces), `control` (discovery), `raw` (application-defined payloads) and `multipart` (one part of a
multi-packet set). `type=any`, or no `type` at all, covers every type; an advert does not match
`type=txt,data`.

#### Encrypted payload types

`req`, `response`, `anonreq` and `msg` payloads are **encrypted end to end**, so a rule only sees the envelope.
A rule that combines `sender=`, `text=` or `chan=` with a `type=` list that has no group type is refused
(`Err - sender=/text=/chan= only match group traffic`) rather than accepted and never firing.

### `route`

| Command | What matches |
|---|---|
| `jfilter add route=flood` | Flood traffic, scoped or unscoped |
| `jfilter add route=direct` | Direct-routed traffic |
| `jfilter add route=flood len=[180,*]` | Flood traffic AND large payloads |

`route=direct` describes routing, not private messages. Combined with `hops` or `region` it gives a rule that
never matches, since those require flood.

### `hops`

Hops counts how many repeaters are already on the flood path. Direct packets never match, even `hops=[0,*]`.

| Command | What matches |
|---|---|
| `jfilter add hops=0` | Flood traffic with no path entries: heard straight from the node that sent it |
| `jfilter add hops=3` | Exactly 3 flood hops |
| `jfilter add chan=#wardriving hops=[2,*]` | `#wardriving` AND at least 2 hops |
| `jfilter add hops=(2,5)` | 3 or 4 hops, neither 2 nor 5 |

### `len`

Payload size in bytes: not the number of characters an app shows, and not the whole radio frame. Accented and
emoji characters count as several bytes. A payload is at most 184 bytes, so a larger `len=` never matches.

| Command | What matches |
|---|---|
| `jfilter add len=100` | Exactly 100 payload bytes |
| `jfilter add len=[180,*]` | 180 bytes or more |
| `jfilter add type=txt len=[*,80]` | Group text AND at most 80 payload bytes |

### `snr`

Signal-to-noise ratio measured at **your** repeater, in dB. Weak-signal traffic is not always unwanted: count
before you drop.

| Command | What matches |
|---|---|
| `jfilter add snr=[*,-8.5]` | -8.5 dB or weaker |
| `jfilter add snr=(-8.5,0]` | Stronger than -8.5, up to 0 dB |
| `jfilter add type=advert snr=[5,*]` | Adverts AND strong signal |

### `path`

`path` has its **own** syntax: repeater ID prefixes of 2, 4, 6 or 8 hex digits, up to four of them chained with
`>`, optionally anchored with `^` (first entry) and/or `$` (last entry). It is not a pattern.

| Command | What matches on a flood path |
|---|---|
| `jfilter add route=flood path=A1` | An entry starting `A1`, anywhere in the path |
| `jfilter add route=flood path=^A1` | First entry starts `A1` |
| `jfilter add route=flood path=A1$` | Last (most recent) entry starts `A1` |
| `jfilter add route=flood path=A1>B2` | `A1` immediately followed by `B2`, anywhere |
| `jfilter add route=flood path=^A1>B2$` | Exactly two entries: `A1`, then `B2` |
| `jfilter add route=flood path=^A1$` | Exactly one entry, starting `A1` |

For the path `10>A1>B2>30`: `A1>B2` matches, but `^A1>B2` and `A1>B2$` do not, and `A1>30` never matches because
the entries aren't adjacent. Each entry is compared over the shorter of what you wrote and the packet's path ID
size (see [Isolating one upstream repeater](#isolating-one-upstream-repeater)). A chain of four 8-digit entries
followed by `$` is refused (`Err - bad path spec`).

`path=` only matches **flood** traffic: a direct packet's path is the route still ahead of it, and a TRACE
packet's path holds signal readings.

### `hsize`

| Command | What matches |
|---|---|
| `jfilter add hsize=1` | Packets using one-byte path IDs |
| `jfilter add hsize=1,2` | One-byte OR two-byte path IDs |

`hsize` is neither a hop count nor the channel tag size.

### `chan`

| Command | What matches |
|---|---|
| `jfilter add chan=Public` | Traffic that decrypts with the stored Public key |
| `jfilter add chan=#noisy` | Traffic on `#noisy`; the channel is added to the store if needed |
| `jfilter add chan=#local,#weather` | Traffic on either channel |
| `jfilter add chan=#test sender=^Bob$ text=^BEACON` | `#test` AND sender exactly `Bob` AND text starts with `BEACON` |

`chan` alone also matches group data; adding `sender` or `text` restricts the rule to group text.

### `chanhash`

Matches the on-air channel tag without needing the key, handy for dropping a channel whose key you don't have.
Other channels with the same tag are caught too. `jfilter chan list` shows the tag of each stored channel.

| Command | What matches |
|---|---|
| `jfilter add chanhash=7A` | Group traffic carrying channel tag `7A` |
| `jfilter add type=txt chanhash=7A` | Group text AND tag `7A` |

Use exactly two hex digits, no `0x`, and one tag per rule: use separate rules for more.

### `region`

These examples assume regions `Foo` and `Bar` exist on the repeater.

| Command | What matches |
|---|---|
| `jfilter add region=unscoped` | Plain flood traffic without a region scope |
| `jfilter add region=Foo` | Flood traffic arriving in `Foo` |
| `jfilter add region=Foo,Bar` | Flood traffic arriving in either region |
| `jfilter add chan=#local region=Foo,unscoped` | `#local` AND (region `Foo` OR unscoped) |

`region=*` means **unscoped only**, not "every region". Direct traffic never matches a region condition. Names
are case-sensitive and resolved as the `region` commands resolve them (an exact name wins, otherwise a region
whose name starts with what you typed): check `jfilter list` to see which region a rule got.

### `sender`

Match the name without its colon: for `SpamBot: BEACON 123`, the sender is `SpamBot`.

| Command | What matches |
|---|---|
| `jfilter add sender=SpamBot` | Name *contains* `SpamBot`, including `MySpamBot2` |
| `jfilter add sender=^SpamBot$` | Name is exactly `SpamBot`, not `SpamBot2`, not `spambot` |
| `jfilter add chan=#test sender=^Bot[0-9]+$` | `#test` AND names like `Bot1`, `Bot42`, not `Bot` |
| `jfilter add sender="^Test Bot$"` | Name exactly `Test Bot`, with the space |
| `jfilter add sender=^Alice$\|^Bob$` | Name is exactly `Alice` **or** `Bob`. See [Alternation](#alternation) |

Without `chan`, a sender rule applies to all group text the repeater can decrypt.

### `text`

Match the message only: for `SpamBot: BEACON 123`, the text is `BEACON 123`.

| Command | What matches |
|---|---|
| `jfilter add text=BEACON` | Text contains `BEACON` anywhere |
| `jfilter add text=^BEACON` | Text starts with `BEACON` |
| `jfilter add text=^BEACON$` | Text is exactly `BEACON`, not `BEACON 123` |
| `jfilter add text="^RX in place"` | Text starts with that phrase, literal spaces |
| `jfilter add chan=#test text=^ID:\s*\d\d\d$` | `#test` AND `ID:`, optional whitespace, exactly three digits |
| `jfilter add text=^PING$\|^PONG$` | Text is exactly `PING` **or** `PONG`. See [Alternation](#alternation) |

The `ID:` pattern matches `ID:123` and `ID: 042`, but not `ID:12` or `ID:1234`.

### `prob`

A rule with `prob=N` decides only about N% of the packets its conditions match. On a failed roll the rule steps
aside and evaluation continues with the next rule, exactly as if the conditions had not matched: when every
matching rule fails its roll, the packet passes. This is *dosing*: pressure without a hard cutoff.

- Omit `prob=` for 100%. `prob=0` is refused; disable the rule instead.
- It works with both actions: `prob=75` drops, or ends the list with `forward`, for about 3 of 4 matching
  packets. A later rule decides the packets a dosed rule lets past.
- The roll is **deterministic per packet**: derived from the packet type and payload, so a copy relayed by a
  neighbour rolls **identically** to the first copy, while a new message (different text or timestamp) rolls
  afresh. It is also salted with the rule's own settings, so two rules roll differently, and a rule's roll
  changes when deleting a channel renumbers its `chan=` list. Use a plain drop where "exactly these packets"
  matters.

| Command | Effect |
|---|---|
| `jfilter add chan=#chat sender="^Bot" prob=50` | Halve the bot's relayed traffic on `#chat` without cutting it off |
| `jfilter add hsize=1 prob=75` | Relay only about a quarter of the packets that use ambiguous 1-byte path IDs |
| `jfilter add chan=#auction prob=70` | Shed about 70% of a busy event channel's load; users see degradation, not silence |
| `jfilter add type=advert action=forward prob=10` | Count a sample of about 10% of adverts without enforcing anything |

`hits` counts **decisions**, not condition matches: a packet the rule matched but stepped aside on (a failed
roll, or a [`throttle=`](#throttle) pass) is not a hit.

### `throttle`

A rule with `throttle=N` lets **at most one matching packet every N seconds slip past the rule untouched**;
every other matching packet inside those N seconds gets the rule's action. A packet that slips past behaves as on
a failed `prob` roll: evaluation continues with the next rule. This is a *rate gate*: "one per minute" instead of
a mute.

- It works with both actions: `drop` drops the excess; `forward` relays everything and counts the excess. Either
  way `hits` are the excess packets and `jfilter get` shows the passes as `pass=`.
- **One budget per rule**, shared by everything the rule matches: scope the rule to scope the budget.
  **Careful:** `chan=#test throttle=60` without `sender=` allows the whole *channel* one message per minute, and
  one busy sender can starve everyone else.
- Excess packets **do not extend** the window: a stream gets exactly one pass per N seconds however hard it is
  pushed, the next one exactly N seconds after the last pass.
- The state is RAM only: the first match after a reboot passes. `jfilter stats reset` does not reset it. With
  `prob=`, the roll comes first: a failed roll never touches the budget.

| Command | Effect |
|---|---|
| `jfilter add chan=#test sender=^Bob throttle=60` | Bob's `#test` messages: at most one per minute; the rest are dropped |
| `jfilter add sender="^Bot" throttle=10` | Slow a chatty bot to one message per 10 s instead of muting it |
| `jfilter add type=data throttle=600` | A misbehaving telemetry sender gets one report per 10 minutes relayed |
| `jfilter add type=advert region=XX throttle=3600` | Adverts arriving in region `XX` (which must exist): one per hour through this repeater |
| `jfilter add chan=#test sender=^Bob action=forward throttle=60` | Count only: `hits` is exactly what the `drop` version would catch |

## Trying a rule before enforcing it (shadow mode)

Not sure a rule is right? Add it with `action=forward`: with the filter on, matching packets are **counted but
still relayed**.
A packet on a direct route that this repeater is the next hop for is counted each time it is heard; a flood
packet is counted once, as long as the repeater still remembers having seen it.
Watch the counters, then enforce. Where the counting rule sits matters:

- **Preview a drop:** put the `forward` rule immediately **before** the drop rule it shadows. It counts exactly
  what the drop would catch and meanwhile relays it (first match wins). When satisfied, delete the `forward`
  rule and the drop takes over. Never leave such a rule in place by mistake: it silently disarms the drop.
- **Preview a throttle:** a `forward` rule with `throttle=` counts exactly what the throttled drop would catch.
  Keep only that rule while measuring; a throttled drop below it would never fire.
- **Log what passes:** a catch-all `forward` rule at the **end** of the list (e.g.
  `jfilter add type=txt action=forward`) only sees packets no earlier rule decided, and tallies them.

`forward` rules never drop anything and do not stop the [advert limit](#cutting-advert-noise-rate-limiter). The
[Quick start](#quick-start) shows a counting rule replaced by a drop.

**Airtime.** `jfilter stats` includes `air:<seconds>s:<percent>%`, an *estimate* of the time on air the dropped
packets (rule and advert-limit drops) would have used had they been relayed, for example:

```text
lim:118 abort:0 air:214s:36%; hits: 0:42
```

`jfilter get <idx>` shows one rule's share as `air=<seconds>s`; a `forward` rule bills nothing (`air=0s`).

- The seconds are rounded down from the repeater's own millisecond estimate for each received packet's length:
  a comparison between "with the rule" and "without it", not a measurement of the channel.
- The percentage is saved airtime divided by the estimated airtime of every packet the enabled filter judged,
  rounded to a whole percent (`0%` when nothing was judged).
- It is an **upper bound**: the filter is asked before the repeater's own checks, so a dropped packet is billed
  even if the repeater would not have relayed it anyway (hop limit, repeat off, loop detection, ZephCore's own
  filter).
- The airtime counters are RAM only and reset on reboot or `jfilter stats reset`.

## Managing the repeater remotely

Everything above works over the mesh, through the remote administration MeshCore repeaters use: from a client
that has the repeater as a contact, log in with the admin password, then send `jfilter ...` commands to the
repeater as CLI commands. The repeater runs them as if typed on serial and sends the reply back as a text
message; replies are identical either way. For a repeater out of reach, this is the normal way to manage it.
Guest and read-only logins cannot run CLI commands, so they cannot use `jfilter`.

A remote command must fit in one text message. A ZephCore companion cuts a message longer than 160 characters to
160 before sending it, and the repeater runs what arrives: keep remote commands shorter (`jfilter ` included) and
check the result with `jfilter get`. Other clients may have their own limit. Every `jfilter` command works
remotely.

**Keeping remote admin reachable.** Your own filter never blocks logging in to this repeater, but a broad drop
rule on a repeater *between* your client and the one you manage can silence the conversation. Remote
administration uses logins (`anonreq`), requests and responses, direct messages for the CLI, returned paths and
ACKs, never a group channel. Before enabling a broad drop rule on such a repeater, add a `forward` rule for those
types, move it to the top with `jfilter move <idx> 0`, and test remote admin while you still have serial access:

```text
jfilter add type=anonreq,req,response,msg,path,ack action=forward
```

This only keeps the relay path open; nothing in the filter authenticates anyone.

## Limits and capacity

| Limit | Value |
|---|---|
| Rules | 32 (8 on boards with 64 KB of RAM or less); `CONFIG_ZEPHCORE_FILTER_MAX_RULES`, 2 to 32 |
| Channels in the store | 32 (8 on boards with 64 KB of RAM or less); `CONFIG_ZEPHCORE_FILTER_MAX_CHANNELS`, 2 to 32 |
| Nodes the advert limit remembers | 512 (32 on boards with 64 KB of RAM or less); `CONFIG_ZEPHCORE_FILTER_ADVERT_CACHE_SIZE`, 1 to 4096 |
| Channel name | 15 characters (bytes) |
| Sender / text pattern | 31 / 63 characters |
| One alternative of a pattern | 29 symbols (see [Pattern limits](#pattern-limits)) |
| Alternatives per pattern | 8 (`\|`-separated) |
| `region=` list | 31 characters, after names are resolved |
| `path=` chain | 4 entries of 1 to 4 bytes |
| Advert window | 0 to 720 hours (0 = off) |
| `prob=` / `throttle=` | 1 to 100 / 1 to 65535 seconds |
| Command | 184 characters after `jfilter ` (less over the mesh, see [above](#managing-the-repeater-remotely)) |
| Reply | 156 characters |

**Your build's capacity** is in the `jfilter` status line. A fresh small-RAM board shows:

```text
off; rules 0/8; chans 1/8; ratelimit advert 0h; cache 0/32; limiter 0; aborted 0
```

Boards with 64 KB of RAM or less are detected from the devicetree when the firmware is built. To change a
capacity, set it when building, for example `-DCONFIG_ZEPHCORE_FILTER_MAX_RULES=16`. Each rule costs about 220
bytes of RAM, each channel 50, and each remembered node 8.

Flashing a smaller build over a larger configuration loads the rules and channels that fit. The rest is lost at
the next save, and a rule left with none of its channels matches nothing.

Pattern lengths count the **whole** pattern, every `|` and anchor included: `sender=` fits about four short exact
names (`^Alice$|^Bob$|^Carol$|^Dan$` is 27 of 31 characters) and `text=` about eight. Need more? Add a second
rule, or use one broader alternative such as `^Bot`. A pattern over a limit is **refused with an error**, never
silently shortened.

**What a rule is, and is not.** Rules match on *what a packet says*, not on who may send it: anyone can write any
sender name, and a channel key is shared by everyone who holds it. A `sender=` or `chan=` rule is a **content
policy** that reduces noise, not authentication.

## Saving, power cuts and factory reset

The configuration (on/off, rules, channels, and the advert window) is one file, `/lfs/repeater/jfilter`.
Counters, throttle state, and the advert memory are not saved.

- **When.** About 3 seconds after the last change; a burst of commands is one write. A fresh node writes its
  starting configuration about 3 seconds after boot. `jfilter stats reset`, `jfilter ratelimit clear`, and commands
  that only show something write nothing.
- **Power cuts.** The file is replaced atomically, so a cut during a save leaves the previous version. A cut can
  lose the last 3 seconds of changes. `reboot` waits 2 seconds, so it loses only changes made in the second
  before: do not end a pasted script with `reboot`.
- **Failed saves** (full or failing flash) are neither retried nor reported. The change stays in RAM until the next
  reboot. To retry without changing anything, set the advert window to its current value
  (`jfilter ratelimit advert <hours>`).
- **Damaged file.** A bad header or unknown version gives an empty filter: off, no rules, no channels, window 0.
  A damaged rule record keeps the rules before it, drops it and those after, and keeps the channels. A file cut
  short keeps the whole rules before the cut, and no channels if the cut is among the rules. A file that loads
  keeps its on/off state. The file stays as it is until your next change (an upgrade writes what loaded to
  `jfilter`); add the missing rules again.
- **Factory reset.** `erase` (USB only) wipes the file system and reboots. The repeater starts fresh: off, no
  rules, `Public` stored.
- **Upgrading** keeps your configuration. The file was `/lfs/repeater/filter` up to `1.18.2-zephcore-f2`, and
  `/lfs/repeater/filter_cfg` in `1.18.3-zephcore-f1` and `1.19.0-zephcore-f1`. The first boot of
  `1.19.1-zephcore-f1` or later copies the settings to `jfilter`, before ZephCore loads its own filter, and only
  then deletes `filter_cfg`. If writing `jfilter` fails, nothing is deleted and the save is tried again 3 seconds
  later. Until it succeeds, settings from f1 or f2 are in RAM only; a `filter_cfg` is moved again at the next
  boot. The new name keeps clear of ZephCore, which has taken `filter` for its file (1.18.3) and its command
  (1.19.1).
- **ZephCore's file.** ZephCore 1.19.1 keeps its own filter's table in `/lfs/repeater/filter`. At its first boot
  it replaces an older file there with its own and logs `filter: stored table not usable, cleared` once. That is
  harmless.
- **Downgrading** to any earlier release of this fork (`1.19.0-zephcore-f1`, `1.18.3-zephcore-f1`, f1, or f2)
  starts without your settings, as none of them reads `jfilter`: 1.19.0-f1 and 1.18.3-f1 start fresh (off, no
  rules, `Public`), f2 starts empty and off, and f1 starts on with no rules. Coming back finds `jfilter` as you left it; changes
  made on the older release are lost. Plain ZephCore (1.18.3 or later) ignores this filter's files; coming back
  finds them as you left them.

The format is jhuebert's version 7: a header, one checksummed record per rule, and one record per channel. Older
versions are not read. The layout is in `FilterCodec.h` and `FilterCodec.cpp`.

## What the filter costs

- **Memory.** About 13 KB of RAM and 18 KB of flash in a default build, on or off; about 2.8 KB of RAM on small-RAM
  boards.
- **Decryption.** While on, the repeater decrypts every group message on a stored channel, `Public` included, even
  with no rules. Channels stay stored after their rules are deleted: delete those no rule needs (`jfilter chan del
  Public`). While off, nothing is decrypted.
- **Patterns.** Each `sender=`/`text=` check has a step budget, so a bad pattern cannot hang the repeater, but a
  pathological one can stall it for about a tenth of a second per check on an nRF52 (an estimate, not a
  measurement). A check that runs out of budget does not match, so a later rule decides, and it counts in
  `aborted`. Do not start a pattern with `.*`: `.*BEACON` matches the same as `BEACON` but costs far more. Anchor
  with `^` where you can: `^RX.*OK`, not `.*RX.*OK`.

## Writing sender/text patterns

`sender=` and `text=` use a small pattern language (**TinyRegex**) built into the firmware. It is *not*
JavaScript, Python or PCRE regex: patterns copied from those often mean something different here.

### Rules of thumb

1. Type the pattern as-is: `sender=^Bot$`, **not** `sender=/^Bot$/i`.
2. Matching is **case-sensitive** and searches anywhere unless anchored.
3. `^` at the start and `$` at the end make the match exact.
4. Use `.*` for "anything", not a shell-style `*`.
5. There are **no groups, counted repeats or flags**.
6. `|` separates alternatives: `sender=^Alice$|^Bob$`. See [Alternation](#alternation).

### Supported syntax

| Syntax | Meaning | Example | Matches / does not match |
|---|---|---|---|
| Ordinary characters | Literal, case-sensitive | `Bot` | Matches `MyBot2`; not `bot` |
| `^` at pattern start | Start of the field | `^Bot` | Matches `Bot2`; not `MyBot` |
| `$` at pattern end | End of the field | `Bot$` | Matches `MyBot`; not `Bot2` |
| `^...$` | Whole field | `^Bot$` | Matches only `Bot` |
| `.` | Any one byte | `^B.t$` | Matches `Bot`, `B7t`; not `Bt` |
| `*` | Zero or more of the previous item | `^ab*c$` | Matches `ac`, `abc`, `abbbc` |
| `+` | One or more of the previous item | `^Bot\d+$` | Matches `Bot1`, `Bot42`; not `Bot` |
| `?` | Zero or one of the previous item | `^colou?r$` | Matches `color`, `colour` |
| `[abc]` | One character from the set | `^Bot[ABC]$` | Matches `BotA`, `BotB`, `BotC` |
| `[a-z]` | One character in a range | `^[A-Z][0-9]$` | Matches `A7`; not `a7` |
| `[^abc]` | One character *not* in the set | `^[^0-9]+$` | Matches `abc`; not `abc2` |
| `\d` | A digit | `^\d\d$` | Matches `42`; not `4` |
| `\w` | Letter, digit or underscore | `^\w+$` | Matches `Bot_42`; not `Bot-42` |
| `\s` | Any whitespace (space, tab, ...) | `^RX\s+OK$` | Matches `RX OK` and `RX  OK` |
| `\.` (escaped punctuation) | The literal character | `^v1\.2$` | Matches `v1.2`; not `v1x2` |
| `A\|B` | Either alternative (up to 8) | `^Alice$\|^Bob$` | Matches `Alice` or `Bob`; not `Alice2` |

Tips:

- A quantifier applies only to the item right before it: `ab+` repeats the `b`, not `ab`.
- A quantifier needs something in front of it to repeat, and `^`/`$` anchor only at the edges of a pattern, so
  `*Bot`, `a**` and `A^B` are accepted but match nothing at all. `Bot\d*` and `^A.*B$` are what you want.
- `[Bot]` means one of the characters `B`, `o`, `t`, not the word `Bot`.
- `\s` includes tabs and line breaks. For exactly one space, quote the pattern and type the space:
  `text="^RX OK$"`.
- To match punctuation such as `.`, `[` or `\` literally, put a backslash in front.

### Pattern limits

- A `sender=` pattern is at most 31 characters and a `text=` pattern at most 63, counting everything you type.
- Each alternative holds at most **29 symbols**. A symbol is one character, one `.`, one escape such as `\d`,
  one `[...]` set, one anchor or one quantifier. A plain phrase of 30 characters is therefore refused even in
  `text=`; match a shorter, distinctive part of it instead.
- The `[...]` sets of one alternative hold about 38 characters between them.
- A pattern beyond these limits, or with broken syntax such as an unclosed `[`, is refused with
  `Err - bad/long sender regex` or `Err - bad/long text regex`.

### Alternation

`|` at the top level of a `sender=`/`text=` pattern means OR, so one rule can cover several exact values:

```text
jfilter add chan=#test sender=^BotA$|^WeatherBot$
```

- **Anchors bind to their own alternative.** `^Alice|Bob$` means *starts with Alice* **or** *ends with Bob*, so
  `Alice2`, `xxBob` and `AliceBob` all match it. Put both anchors on each side (`^Alice$|^Bob$`) for an exact
  match.
- **There are no groups.** `|` splits wherever it appears at the top level, even between parentheses:
  `^(Alice|Bob)$` means *starts with `(Alice`* **or** *ends with `Bob)`*, neither Alice nor Bob. Write
  `^Alice$|^Bob$`; to match the literal name `(Alice|Bob)`, escape the pipe: `^(Alice\|Bob)$`.
- **At most 8 alternatives** per pattern, and no empty one (`A|`, `|A`, `A||B`), because a blank branch would
  match everything. The errors name the field: `Err - too many alternatives (max 8) in sender regex`,
  `Err - empty alternative in sender regex`.
- **A literal pipe needs an escape:** `text=a\|b` matches `a|b`, and `|` inside a set (`[|]`) is literal too. In
  this guide's tables a pipe is written `\|` so that the table renders: type a plain `|`.
- Alternatives are tried in turn and the first that matches decides. Each one that fails costs a full match
  attempt, so `PING|PONG` costs about twice what `PING` does: keep branches anchored (`^PING$|^PONG$`). If one
  alternative runs out of budget, the whole pattern counts as not matching.

### What doesn't work

These familiar features **do not exist** here, and some are silently read as ordinary pattern characters rather
than refused:

| You might try | What actually happens | Do this instead |
|---|---|---|
| Groups: `sender=^(Alice\|Bob)$` | The `\|` splits even inside the parentheses, so this matches a name *starting with* `(Alice` or *ending with* `Bob)`, not Alice, not Bob | `sender=^Alice$\|^Bob$` |
| Quantifier with nothing to repeat: `sender=*Bot`, `sender=a**` | Accepted, but matches nothing | `sender=Bot\d*` |
| Anchor away from an edge: `sender=A^B` | Accepted, but matches nothing | `sender=^A.*B$` |
| Counted repeat: `\d{3}` | Matches a digit followed by the literal `{3}` | `\d\d\d` |
| Case-insensitive: `/i`, `(?i)` | Not supported; matching is always case-sensitive | `^[Bb][Oo][Tt]$` |
| Word boundary: `\b` | Matches the letter `b` | See the word-boundary recipe below |
| Lookahead: `(?=...)` | Not supported | Two fragments: two rules, or `RX.*OK` for ordered text |
| `\n`, `\t` escapes | Match the letters `n`, `t` | `\s` for whitespace |
| Newlines / multiline mode | No per-line matching | Patterns apply to the whole field |

After copying a pattern from another tool, check it with `jfilter get <idx>` and a test message.

### Recipe table

Patterns are values for `sender=` or `text=`, exactly as typed.

| Goal | Pattern | Notes |
|---|---|---|
| Contains `BEACON` | `BEACON` | Also matches inside longer text |
| Starts with `BEACON` | `^BEACON` | |
| Ends with `BEACON` | `BEACON$` | |
| Exactly `BEACON` | `^BEACON$` | |
| Case choices for `bot` | `^[Bb][Oo][Tt]$` | Covers `bot`, `BOT`, `bOt` |
| Exactly three digits | `^\d\d\d$` | Instead of `\d{3}` |
| Two to four digits | `^\d\d\d?\d?$` | Instead of `\d{2,4}` |
| Optional sign and decimals | `^-?\d+\.?\d*$` | Matches `-12`, `12.5`, also `12.` |
| Literal brackets | `^\[TEST\]$` | Matches `[TEST]` |
| Name/ID characters only | `^[A-Za-z0-9_]+$` | Matches `Bot_42`; not `Bot-42` |
| `RX` followed later by `OK` | `RX.*OK` | Not `OK then RX` |
| Something in brackets | `\[[^\]]*\]` | Matches `[...]` |

**OR between names:** one rule with alternatives, or one broader pattern that covers the whole family:

```text
jfilter add chan=#test sender=^BotA$|^BotB$|^BotC$
jfilter add chan=#test sender=^Bot
```

**Word boundaries:** there is no `\b`. To drop `BOT` as a standalone word, use whichever of these you need: the
whole text, at the start followed by a space, at the end after a space, and between spaces:

```text
jfilter add text=^BOT$
jfilter add text="^BOT "
jfilter add text=" BOT$"
jfilter add text=" BOT "
```

**Two required fragments in any order:** there is no lookahead. If order matters, use `text=RX.*OK`. If either
order is fine, add two otherwise identical rules, one with `text=RX.*OK` and one with `text=OK.*RX`.

### Spaces, quotes, and sending from code

At the repeater CLI, double quotes only keep spaces inside one value, and backslashes pass through untouched:
don't double them. `text="^RX in place$"` wants exactly one space at each gap, `text=^RX\s+in\s+place$` one or
more whitespace characters. Without quotes a space ends the value: `jfilter add text=^RX in place` is refused
(`Err - expected key=value, got 'in'`). A literal double quote cannot be passed (quotes are removed); use `.` as
a stand-in: `text=^say.OK.$` matches `say"OK"`, but also `say!OK!`.

From code, make sure the backslashes arrive intact: in Python use a raw string
(`r'jfilter add text=^ID:\s*\d\d\d$'`), in JavaScript double them or use `String.raw`. A shell or JSON layer adds
its own escaping, so confirm what the repeater stored with `jfilter get <idx>`.

### Unicode and emoji notes

- Literal text with emoji or accented letters works: `sender=^John😀$` is fine.
- Each emoji or accented character is several **bytes**: `.` matches only part of one, and the bytes count
  against the [pattern limits](#pattern-limits). A pattern cannot count characters; when a name varies that way,
  match another stable property (`text=`, `len=`, `hops=`) instead of its length.
- There is no case-insensitive option. Use explicit choices like `[Bb]`; accented letters cannot be handled that
  way, so match them literally.

## Troubleshooting

Work up from one narrow counting rule and confirm each piece before combining:

```text
jfilter add chan=#test sender=^Bot[0-9]+$ text=^BEACON action=forward
jfilter on
jfilter list
jfilter get 0
jfilter stats
```

| Symptom | Check |
|---|---|
| A `filter ...` command answers `Err - filter [on\|off\|status\|dead\|top\|clear]`, a status starting `> on, pairs` or `> off, pairs`, or a bare `OK` | ZephCore's own filter answered: this filter's command is `jfilter`. `filter on` and `filter off` give the same replies as `jfilter on` and `jfilter off` but switch ZephCore's (see [ZephCore's own filter](#zephcores-own-filter)) |
| A counting rule on `req` or `anonreq` shows more hits than requests relayed, or requests pass less often than a `throttle=` allows | ZephCore's own filter runs after this one and holds back requests that go unanswered; `filter dead` lists those pairs |
| A command did nothing | Read the reply: an extra word, unbalanced quotes (`Err - unbalanced quotes`) or an over-long line (`Err - command too long`) is refused and changes nothing |
| `Err - expected key=value, got '...'` | A value with spaces needs double quotes: `text="^RX in place"` |
| `Err - rule list full` / `Err - chan store full` / `Err - bad psk or store full` | The build's capacity is reached (see `jfilter`): delete rules or channels, or build with more. `jfilter chan add` gives the last of the three both for a full store and for a key of the right length that is not hex (a key of the wrong length gets `Err - psk must be 32 or 64 hex chars`) |
| No rule gets any hits, and the advert limit drops nothing | The filter is probably off: the status line (`jfilter`) starts with `off;`. It is off on a new install, after `erase` and when the saved filter file could not be read, and rules added while it is off do nothing. Type `jfilter on` |
| One rule gets no hits | Is the rule enabled? Did an earlier rule (often a `forward` rule) match first? Is it traffic this repeater would relay (see [What it does](#what-it-does))? |
| Sender/text never matches | Is the channel stored? Is it group text, not group data, and not on a direct route? Right field (sender without colon, text without name)? |
| Message still arrives despite a matching rule | Another repeater can still deliver it; this one only controls its own relaying |
| Matches too broadly | Add `^`/`$` anchors; escape literal dots; check that a `path=` entry is not compared over one byte only |
| Pattern refused, or never matches | See [Pattern limits](#pattern-limits), [Alternation](#alternation) and [What doesn't work](#what-doesnt-work) |
| `aborted` counter grows | A pattern runs out of its step budget: simplify it (see [What the filter costs](#what-the-filter-costs)) |
| Changes vanished after a reboot, or the filter is off again | Power was cut within about 3 seconds of the change, `reboot` was sent within about 1 second of it (a pasted script ending in `reboot` loses its last changes), a save failed, or the file was damaged. See [Saving, power cuts and factory reset](#saving-power-cuts-and-factory-reset) |

## If you have used jhuebert's firmware

Commands, replies, and rules work the same under a new command word, so a rule set from his firmware works here
once `filter` is replaced with `jfilter` and the filter is on. Only the filter is ported. Differences you could
notice:

- **The command is `jfilter`**, not `filter`, which here reaches ZephCore's own filter (see
  [ZephCore's own filter](#zephcores-own-filter)).
- **The filter starts off**, where his starts on. A saved configuration keeps its state.
- **Ranges that broke saving work.** On his firmware some ranges `filter add` accepts, such as `snr=(-1,1)` or
  `hops=(3,2)`, stop the configuration from ever saving again. Here they save normally.
- **Storage:** one file, `/lfs/repeater/jfilter`, replaced atomically, instead of `/filter_cfg` with a scratch
  file and a backup. Failed saves are not retried.
- **Capacity depends on the build.** A configuration larger than the build loads what fits; his firmware rejects
  it whole.
- **Only format version 7 is read**; his older versions are not migrated.

The full list is in [PARITY.md](../PARITY.md).

## Differences from jhuebert's guide

This page follows jhuebert's `FILTER.md` at commit `602d3f4b`. Changes:

- **Removed:** features not ported (prebuilt firmware, chat bot, fleet replies, battery gate), history that never
  applied here (the `logonly` rename, the October 2026 format changes, two-pass evaluation, old config versions),
  and the unverified `meshcore_py` example.
- **Rewritten:** saving, limits, the config format, and two setups ("Cutting advert noise" and "Turning a rule
  off"), now pointers.
- **Added:** building, switching the filter on, capacity per board, cost, failed saves, damaged files, factory
  reset, upgrades, the per-alternative pattern limit, and the differences from his firmware.
- **Changed because ZephCore uses `filter`:** every command starts with `jfilter` ([PARITY.md](../PARITY.md) #14),
  and a section explains ZephCore's own filter.
- **Changed because the filter starts off:** `jfilter on` is a required quick-start step (optional in his), a
  fresh node's status line shows `off;`, and troubleshooting has a row for a filter that is off.
- **Examples:** command blocks have no `# comments` (pasted, they are refused), and replies are quoted as the
  repeater prints them.
- **Corrections** (his text, then the fact):
  - `^Alice$|^Bob$|^Carol$|^Dan$` is "28 of 31 characters": it is 27.
  - "What doesn't work" says `^(Alice|Bob)$` matches names ending with `Bot)`: it is `Bob)`.
  - Troubleshooting suggests `filter status`: his firmware has no such command, and here it shows ZephCore's
    filter; this filter's status is plain `jfilter`.
  - `set off` stops relaying: the command is `set repeat off`.
  - Bob is throttled with `sender="^bob"`: matching is case-sensitive, so `sender=^Bob`.
  - `hops=0` is traffic "originated here": it was heard straight from the sender.
  - Direct ACKs never reach a repeater: direct packets this repeater relays, ACKs included, pass the filter.
  - `hsize=3,4` compares full IDs: `hsize=3` does; without it a long `path=` ID is compared over the packet's ID
    size only, so `^A1B2C3` matches any 1-byte ID `A1`.
  - A `chan=` rule keeps remote admin reachable: admin traffic never uses a channel; forward its packet types.
  - "Flip the probe's action": no command changes a rule's action; delete the counting rule.
  - `filter list` shows conditions "in evaluation order": in a fixed order.
  - Commands are limited to "about 180 characters": 184 after `jfilter `.
  - `filter stats` was listed twice in the command reference, and a link to an "Upgrading from earlier
    firmware" section pointed nowhere.
