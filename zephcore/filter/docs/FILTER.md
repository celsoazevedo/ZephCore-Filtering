# Repeater packet filter: user guide

The packet filter lets a ZephCore repeater decide which packets it relays. You add rules over the repeater's
command line, locally over serial or remotely as an admin, and each rule either drops the packets it matches or
only counts them; a separate limit relays each node's advert at most once per time window. It is meant for
people who run repeaters on a busy mesh and want to cut traffic that does not need to travel through them.

> **Read this first.** This filter is a port of the packet filter that jhuebert designed and wrote for his
> MeshCore fork ([jhuebert/MeshCore](https://github.com/jhuebert/MeshCore), branch `repeater-filter`). The
> design is his, and so is the
> [original guide](https://github.com/jhuebert/MeshCore/blob/602d3f4bc4c0c040597f4aacc155d098bc07299d/FILTER.md)
> this page is adapted from. The ZephCore port was written entirely by AI and has not yet been run on real
> hardware; [../README.md](../README.md) says exactly what has and has not been done.
>
> In practice: the filter is **off until you type `filter on`**. Start with counting rules (`action=forward`),
> which never drop anything, then switch the filter on. Read the counters (`filter stats`, `filter get <idx>`)
> for a while, and only then turn a rule into a drop. Keep serial access to the repeater the first time you
> enforce a drop.

**Quick navigation:** [Getting the filter](#getting-the-filter) ·
[Switching the filter on](#switching-the-filter-on) · [Quick start](#quick-start) ·
[Common setups](#common-setups) · [Command reference](#command-reference) ·
[Writing sender/text patterns](#writing-sendertext-patterns) · [Troubleshooting](#troubleshooting)

---

## Getting the filter

The filter is built into every repeater build of this fork (the build option `CONFIG_ZEPHCORE_PACKET_FILTER` is
set by default for the repeater role). Only repeaters have it: room servers, companions and observers have no
`filter` command.

To check, send `filter`. A repeater with the filter answers with its status line. On a new install it reads:

```text
off; rules 0/32; chans 1/32; ratelimit advert 0h; cache 0/512; limiter 0; aborted 0
```

`off` means the filter is built in but switched off (see [Switching the filter on](#switching-the-filter-on)).
The numbers after the slashes are what your build can hold (see [Limits and capacity](#limits-and-capacity)).
A build without the filter answers `Unknown command`.

To build a repeater without the filter, add `-DCONFIG_ZEPHCORE_PACKET_FILTER=n`; the result is the stock
ZephCore repeater. For example (the rest of the build is in [BUILDING.md](../../../docs/BUILDING.md)):

```sh
west build -b rak4631 zephcore --pristine -- \
    -DEXTRA_CONF_FILE="boards/common/repeater.conf" -DCONFIG_ZEPHCORE_PACKET_FILTER=n
```

## Switching the filter on

**The filter is off until you type `filter on`.** A new install and a repeater after `erase` start with the
filter off, no rules and the `Public` channel stored. A repeater whose filter file cannot be read also starts
with the filter off (see [Saving, power cuts and factory reset](#saving-power-cuts-and-factory-reset)). The
status line then starts with `off;`.

**One exception: a repeater that ran this fork's first release, `1.18.2-zephcore-f1`.** That release started
with the filter on and saved it about 3 seconds after its first boot, so after upgrading, the repeater is still
on although nobody typed `filter on`. Send `filter` after upgrading: if you did not mean it to be on, type
`filter off`.

- **While the filter is off** it does no work on packets: it decrypts nothing, checks no rule, applies no advert
  limit and counts nothing. The repeater relays as it would without the filter.
- **Rules you add while it is off** are stored and saved, but do nothing until `filter on`. The same goes for
  channels and the advert window.
- **`filter on` is saved** like any other change (`OK - filter on`), so the filter stays on across reboots until
  you type `filter off`. `filter off` keeps the rules. `erase` returns the filter to off.
- **On with no rules**, the repeater relays everything, but it decrypts every group message on the channels it
  stores, `Public` included, and estimates airtime for the counters (see
  [What the filter costs](#what-the-filter-costs)).

The safe order is: add counting rules (`action=forward`), type `filter on`, watch the counters, and only then
add drop rules. The [Quick start](#quick-start) does exactly that.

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
(`set repeat off`, the flood hop limits, region rules, loop detection). Rules, channels and settings, the on/off
switch included, survive reboots; counters do not.

## Quick start

Silence one noisy channel, counting first. The filter is off on a new install, so `filter on` is one of the
steps, not an option:

```text
filter add chan=#memes action=forward
filter on
filter stats
```

The repeater answers `OK - rule 0 added`, `OK - filter on`, then the counters. As `#memes` traffic arrives, the
hit count of rule 0 climbs (`lim:0 abort:0 air:0s:0%; hits: 0:3` after three messages) while the messages are
still relayed. Without `filter on` the count stays at 0. When the count looks right, replace the counting rule
with a dropping one:

```text
filter del 0
filter add chan=#memes
```

Rules drop unless they say `action=forward`. `filter on` is saved, so the filter stays on after a reboot;
`filter off` switches the whole filter off again and keeps the rules. Rules are numbered **from 0**, and the
repeater prints the number when it adds a rule. `filter del 0` removes rule 0 and `filter clear` removes all
rules.

## How rules work

### One rule = conditions ANDed together

Every condition in a single `filter add` command must be true for that rule to act. Adding more conditions
narrows the rule:

```text
filter add chan=#test sender=^SpamBot$ text=^BEACON hops=[2,*]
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
filter add chan=#test sender=^SpamBot$
filter add chan=#test text=^BEACON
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
- A rule with no conditions at all (`filter add` on its own) matches every packet: as a drop rule it stops the
  repeater relaying anything.
- Invalid input is refused with `Err - ...` and changes nothing: no half-added rule is left behind, and no
  channel the command would have added to the store.

## What you can match on

Each `filter add` takes one or more `key=value` conditions, separated by spaces. Values containing spaces go in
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
numbers from 0 to 32767. `filter list` shows an exact value as a range (`hops=3` lists as `hops=[3,3]`) and SNR
with two decimals.

An inverted range such as `hops=(3,2)` is accepted and never matches. Every range `filter add` accepts is saved
and reloaded as typed; on jhuebert's firmware some ranges break saving (see
[If you have used jhuebert's firmware](#if-you-have-used-jhueberts-firmware)).

## Channels, senders, and message text

### Channels

Content rules match against the repeater's store of named channels:

- `Public`, with the well-known Public key, is stored on a fresh node. It is an ordinary entry: you can delete
  it, and it only comes back when the saved configuration is missing (a new install or a factory reset).
- `#name` channels need no key: the key is derived from the name, exactly as the companion apps do. Write
  `chan=#memes` in a rule and the channel is added to the store automatically.
- Private (non-`#`) channels need a key: add them first with `filter chan add <name> <psk-hex>` (32 or 64 hex
  digits), then name them in a rule.
- A channel name is at most 15 characters (bytes) and cannot contain `,`, `=`, `"` or control characters. Spaces
  are fine; quote the value where you use it: `chan="two words"`.
- The on-air channel tag (hash) is one byte, so channels can collide. The repeater tries at most **4 distinct
  keys** per tag (names sharing one key count once); `filter chan add` warns
  (`(multiple keys on this hash; core tries 4)`) when a tag starts carrying more than one key.
- Channel names are literal: `chan=#test.*` is not "all test channels" but a channel named `#test.*`.
- If you delete the last channel a rule named, that rule lists as `chan=` and matches **nothing**,
  deliberately: deleting a channel never widens a rule into a catch-all.
- `chan=` only matches traffic that decrypts with the stored key. `chanhash=` matches the 1-byte tag carried on
  air, which other channels can share; use it only when you don't have (or want) the key.
- The store holds 32 channels on most builds and 8 on small-RAM boards (64 KB of RAM or less); `filter` shows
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
filter ratelimit advert 48
filter ratelimit clear
filter ratelimit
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
- The repeater remembers 512 nodes on most builds, 64 on small-RAM boards. When that is full, the node that was
  added first is forgotten, even if it was refreshed recently, and its next advert is relayed. The memory is RAM
  only: after a reboot every node's next advert is relayed.
- While the window is 0, the `filter` status line shows `cache 0/N`; `filter ratelimit` shows the real count.

## Command reference

All commands begin with `filter`, are case-sensitive, and work the same over serial and remote admin (see
[Managing the repeater remotely](#managing-the-repeater-remotely)). Every reply is at most 156 characters.

| Command | Effect and reply |
|---|---|
| `filter` | Status line: `on; rules 1/32; chans 2/32; ratelimit advert 0h; cache 0/512; limiter 0; aborted 0`: on or off (`off` until you type `filter on`), rules and channels used out of the capacity, advert window, nodes remembered, advert-limit drops, pattern aborts |
| `filter on` / `filter off` | Switch the whole filter; rules are kept. Saved like any other change; a new install starts off. `OK - filter on` / `OK - filter off` |
| `filter add <cond>=<val> ...` | Add a rule at the end of the list (see [What you can match on](#what-you-can-match-on)). `OK - rule 0 added` |
| `filter list [<start-idx>]` | One line per rule, e.g. `0: drop type=advert`, or `no rules` (see below) |
| `filter get <idx>` | One rule plus its counters: `drop chan=#test sender=^Bob throttle=60 hits=5 pass=12 air=2s` |
| `filter enable <idx>` / `filter disable <idx>` | Switch one rule. `OK - rule 2 enabled` / `OK - rule 2 disabled` |
| `filter move <from> <to>` | Move a rule so it ends up **at** index `<to>`; the rules in between shift and counters travel with the rule. `OK - rule 1 moved to 0` |
| `filter del <idx>` | Delete a rule; later rules shift down one index. `OK - rule 0 deleted` |
| `filter clear` | Delete all rules; channels and the advert window are kept. `OK - rules cleared (chans kept)` |
| `filter stats` | `lim:0 abort:0 air:0s:0%; hits: 0:3 1:0`: advert-limit drops, pattern aborts, estimated airtime saved and its share (see [shadow mode](#trying-a-rule-before-enforcing-it-shadow-mode)), then each rule's hits |
| `filter stats reset` | Zero hits, `pass=`, airtime, limiter drops and pattern aborts; throttle windows and the advert memory are kept. `OK - filter stats reset` |
| `filter chan` / `filter chan list [<start-idx>]` | Stored channels as `index:name:tag`: `0:Public:11 1:#memes:1F`. A list too long for one reply ends with `; next=N`; repeat with that index for the rest |
| `filter chan add <name> [<psk-hex>]` | Add a channel; the key is optional for `#` names. `OK - chan #memes h=1F (derived)` |
| `filter chan del <name>` | Remove a channel; rules that named it are updated. `OK - chan #memes deleted` |
| `filter ratelimit` | `ratelimit advert 48h; cache 1/512` |
| `filter ratelimit advert <hours>` | Set the advert window, 0 to 720 (0 = off). `OK - advert ratelimit 48h` |
| `filter ratelimit clear` | Forget every remembered node. `OK - advert cache cleared` |
| anything else | `Err - usage: on\|off\|add\|list\|get\|enable\|disable\|move\|del\|clear\|chan\|ratelimit\|stats` |

Notes:

- **Reading `filter list` output.** Each line is one rule, written the way you would type it after
  `filter add`, prefixed by its index:

  ```text
  0: drop type=advert
  1: forward chan=#weather
  2: disabled drop chan=#test sender=^Bob throttle=60
  ```

  The action comes first (after `disabled` for a disabled rule), then the conditions in a fixed order (type,
  route, hops, len, snr, path, hsize, chan, chanhash, region, sender, text, prob, throttle), whatever order you
  typed them in. Counters are in `filter get <idx>` (`hits=`, `pass=` with `throttle=`, `air=`) and
  `filter stats`.
- **Long output.** A rule too long for its line is cut at a condition boundary and ends with `..`;
  `filter get <idx>` shows more of it. A listing that does not fit ends with a `...` line: run `filter list <n>`
  with the index after the last one shown. A very long rule can crowd the counters out of `filter get`;
  `filter stats` still shows its hits. `filter stats` itself is cut at 156 characters with no marker, sometimes
  in the middle of a number, so with many rules read exact counts from `filter get <idx>`, not from the end of
  the `filter stats` line.
- **Rule numbers are indexes** counted from 0, the number before the `:` in `filter list`: `filter get 0`, not
  `filter get 0: drop advert`. A sign is refused (`filter get +1` answers `Err - rule index required`); an index
  past the end answers `Err - no such rule`. Deleting a rule shifts the later ones down.
- No command changes a rule's conditions or action: add the new version, move it into place, delete the old one.
- Counters and throttle state are RAM only and start from zero after a reboot, so each
  [`throttle=`](#throttle) rule lets its first match through. The rules themselves are kept.

## Common setups

Ready-to-use recipes. None of them does anything until the filter is on (`filter on`, see
[Switching the filter on](#switching-the-filter-on)). Consider adding each with `action=forward` first (see
[shadow mode](#trying-a-rule-before-enforcing-it-shadow-mode)). For adverts, see
[the rate limiter](#cutting-advert-noise-rate-limiter); to set a rule aside without deleting it, use
`filter disable <idx>` and later `filter enable <idx>`.

### Silencing one channel on a shared repeater

A `#memes` channel is eating your airtime, but you want everything else relayed:

```text
filter add chan=#memes
```

### Keeping local traffic local (hop-count gating)

You carry `#wardriving` but won't relay it across the wider mesh: anything that has already hopped twice or
more goes no further through you. Zero or one hop still passes.

```text
filter add chan=#wardriving hops=[2,*]
```

### Blocking a bot by name

A bot floods several channels you can decrypt. Scope the rule to the channels where it is a problem. The first
command matches the exact name, the second the name anywhere, the third the sender and the message text:

```text
filter add chan=#local,#weather sender=^BotName$
filter add chan=#local,#weather sender=BotName
filter add chan=#local sender=^BotName$ text="^RX in place"
```

### Slowing one sender down instead of muting them

Bob floods `#test`, but you don't want him gone, just quieter. Let one message per minute through and drop the
rest:

```text
filter add chan=#test sender=^Bob throttle=60
filter get 0
```

After a while `filter get 0` answers something like:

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
filter add route=flood path=^A1B2C3
filter add type=advert route=flood path=^A1B2C3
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
filter add chan=#mychan region=unscoped
filter add chan=#mychan region=Foo
```

The region must already exist on the repeater (`region put` or `region def`, see
[CLI_commands.md](../../../docs/CLI_commands.md#region-filtering)). Direct packets have no region and are never
affected.

### Allowlist within a channel (let one sender through)

Drop everything on `#foo` **except** messages from Alice. Put the exception above the catch-all drop: rules are
tried top to bottom, so Alice's messages match the exception first and the drop never sees them.

```text
filter add chan=#foo sender=^Alice$ action=forward
filter add chan=#foo
```

Added the exception after the drop? `filter move <from> <to>` puts a rule **at** the target index. If rule 0 is
the drop and rule 1 Alice's exception, this moves the exception above it:

```text
filter move 1 0
```

## Examples for every condition

Complete, independent commands. Anything not specified is unrestricted. Rules act only while the filter is on,
and drop by default; add `action=forward` to count matches first.

### `type`

| Command | What matches |
|---|---|
| `filter add type=advert` | Adverts, regardless of route |
| `filter add type=txt` | Group text on any channel, without needing its key |
| `filter add type=data route=flood` | Group data AND flood route |
| `filter add type=txt,data snr=[*,-8.5]` | (Group text OR group data) AND weak signal |
| `filter add type=req,anonreq` | Requests or anonymous requests (such as logins) |
| `filter add type=msg` | Direct (one-to-one) text messages |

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
| `filter add route=flood` | Flood traffic, scoped or unscoped |
| `filter add route=direct` | Direct-routed traffic |
| `filter add route=flood len=[180,*]` | Flood traffic AND large payloads |

`route=direct` describes routing, not private messages. Combined with `hops` or `region` it gives a rule that
never matches, since those require flood.

### `hops`

Hops counts how many repeaters are already on the flood path. Direct packets never match, even `hops=[0,*]`.

| Command | What matches |
|---|---|
| `filter add hops=0` | Flood traffic with no path entries: heard straight from the node that sent it |
| `filter add hops=3` | Exactly 3 flood hops |
| `filter add chan=#wardriving hops=[2,*]` | `#wardriving` AND at least 2 hops |
| `filter add hops=(2,5)` | 3 or 4 hops, neither 2 nor 5 |

### `len`

Payload size in bytes: not the number of characters an app shows, and not the whole radio frame. Accented and
emoji characters count as several bytes. A payload is at most 184 bytes, so a larger `len=` never matches.

| Command | What matches |
|---|---|
| `filter add len=100` | Exactly 100 payload bytes |
| `filter add len=[180,*]` | 180 bytes or more |
| `filter add type=txt len=[*,80]` | Group text AND at most 80 payload bytes |

### `snr`

Signal-to-noise ratio measured at **your** repeater, in dB. Weak-signal traffic is not always unwanted: count
before you drop.

| Command | What matches |
|---|---|
| `filter add snr=[*,-8.5]` | -8.5 dB or weaker |
| `filter add snr=(-8.5,0]` | Stronger than -8.5, up to 0 dB |
| `filter add type=advert snr=[5,*]` | Adverts AND strong signal |

### `path`

`path` has its **own** syntax: repeater ID prefixes of 2, 4, 6 or 8 hex digits, up to four of them chained with
`>`, optionally anchored with `^` (first entry) and/or `$` (last entry). It is not a pattern.

| Command | What matches on a flood path |
|---|---|
| `filter add route=flood path=A1` | An entry starting `A1`, anywhere in the path |
| `filter add route=flood path=^A1` | First entry starts `A1` |
| `filter add route=flood path=A1$` | Last (most recent) entry starts `A1` |
| `filter add route=flood path=A1>B2` | `A1` immediately followed by `B2`, anywhere |
| `filter add route=flood path=^A1>B2$` | Exactly two entries: `A1`, then `B2` |
| `filter add route=flood path=^A1$` | Exactly one entry, starting `A1` |

For the path `10>A1>B2>30`: `A1>B2` matches, but `^A1>B2` and `A1>B2$` do not, and `A1>30` never matches because
the entries aren't adjacent. Each entry is compared over the shorter of what you wrote and the packet's path ID
size (see [Isolating one upstream repeater](#isolating-one-upstream-repeater)). A chain of four 8-digit entries
followed by `$` is refused (`Err - bad path spec`).

`path=` only matches **flood** traffic: a direct packet's path is the route still ahead of it, and a TRACE
packet's path holds signal readings.

### `hsize`

| Command | What matches |
|---|---|
| `filter add hsize=1` | Packets using one-byte path IDs |
| `filter add hsize=1,2` | One-byte OR two-byte path IDs |

`hsize` is neither a hop count nor the channel tag size.

### `chan`

| Command | What matches |
|---|---|
| `filter add chan=Public` | Traffic that decrypts with the stored Public key |
| `filter add chan=#noisy` | Traffic on `#noisy`; the channel is added to the store if needed |
| `filter add chan=#local,#weather` | Traffic on either channel |
| `filter add chan=#test sender=^Bob$ text=^BEACON` | `#test` AND sender exactly `Bob` AND text starts with `BEACON` |

`chan` alone also matches group data; adding `sender` or `text` restricts the rule to group text.

### `chanhash`

Matches the on-air channel tag without needing the key, handy for dropping a channel whose key you don't have.
Other channels with the same tag are caught too. `filter chan list` shows the tag of each stored channel.

| Command | What matches |
|---|---|
| `filter add chanhash=7A` | Group traffic carrying channel tag `7A` |
| `filter add type=txt chanhash=7A` | Group text AND tag `7A` |

Use exactly two hex digits, no `0x`, and one tag per rule: use separate rules for more.

### `region`

These examples assume regions `Foo` and `Bar` exist on the repeater.

| Command | What matches |
|---|---|
| `filter add region=unscoped` | Plain flood traffic without a region scope |
| `filter add region=Foo` | Flood traffic arriving in `Foo` |
| `filter add region=Foo,Bar` | Flood traffic arriving in either region |
| `filter add chan=#local region=Foo,unscoped` | `#local` AND (region `Foo` OR unscoped) |

`region=*` means **unscoped only**, not "every region". Direct traffic never matches a region condition. Names
are case-sensitive and resolved as the `region` commands resolve them (an exact name wins, otherwise a region
whose name starts with what you typed): check `filter list` to see which region a rule got.

### `sender`

Match the name without its colon: for `SpamBot: BEACON 123`, the sender is `SpamBot`.

| Command | What matches |
|---|---|
| `filter add sender=SpamBot` | Name *contains* `SpamBot`, including `MySpamBot2` |
| `filter add sender=^SpamBot$` | Name is exactly `SpamBot`, not `SpamBot2`, not `spambot` |
| `filter add chan=#test sender=^Bot[0-9]+$` | `#test` AND names like `Bot1`, `Bot42`, not `Bot` |
| `filter add sender="^Test Bot$"` | Name exactly `Test Bot`, with the space |
| `filter add sender=^Alice$\|^Bob$` | Name is exactly `Alice` **or** `Bob`. See [Alternation](#alternation) |

Without `chan`, a sender rule applies to all group text the repeater can decrypt.

### `text`

Match the message only: for `SpamBot: BEACON 123`, the text is `BEACON 123`.

| Command | What matches |
|---|---|
| `filter add text=BEACON` | Text contains `BEACON` anywhere |
| `filter add text=^BEACON` | Text starts with `BEACON` |
| `filter add text=^BEACON$` | Text is exactly `BEACON`, not `BEACON 123` |
| `filter add text="^RX in place"` | Text starts with that phrase, literal spaces |
| `filter add chan=#test text=^ID:\s*\d\d\d$` | `#test` AND `ID:`, optional whitespace, exactly three digits |
| `filter add text=^PING$\|^PONG$` | Text is exactly `PING` **or** `PONG`. See [Alternation](#alternation) |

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
| `filter add chan=#chat sender="^Bot" prob=50` | Halve the bot's relayed traffic on `#chat` without cutting it off |
| `filter add hsize=1 prob=75` | Relay only about a quarter of the packets that use ambiguous 1-byte path IDs |
| `filter add chan=#auction prob=70` | Shed about 70% of a busy event channel's load; users see degradation, not silence |
| `filter add type=advert action=forward prob=10` | Count a sample of about 10% of adverts without enforcing anything |

`hits` counts **decisions**, not condition matches: a packet the rule matched but stepped aside on (a failed
roll, or a [`throttle=`](#throttle) pass) is not a hit.

### `throttle`

A rule with `throttle=N` lets **at most one matching packet every N seconds slip past the rule untouched**;
every other matching packet inside those N seconds gets the rule's action. A packet that slips past behaves as on
a failed `prob` roll: evaluation continues with the next rule. This is a *rate gate*: "one per minute" instead of
a mute.

- It works with both actions: `drop` drops the excess; `forward` relays everything and counts the excess. Either
  way `hits` are the excess packets and `filter get` shows the passes as `pass=`.
- **One budget per rule**, shared by everything the rule matches: scope the rule to scope the budget.
  **Careful:** `chan=#test throttle=60` without `sender=` allows the whole *channel* one message per minute, and
  one busy sender can starve everyone else.
- Excess packets **do not extend** the window: a stream gets exactly one pass per N seconds however hard it is
  pushed, the next one exactly N seconds after the last pass.
- The state is RAM only: the first match after a reboot passes. `filter stats reset` does not reset it. With
  `prob=`, the roll comes first: a failed roll never touches the budget.

| Command | Effect |
|---|---|
| `filter add chan=#test sender=^Bob throttle=60` | Bob's `#test` messages: at most one per minute; the rest are dropped |
| `filter add sender="^Bot" throttle=10` | Slow a chatty bot to one message per 10 s instead of muting it |
| `filter add type=data throttle=600` | A misbehaving telemetry sender gets one report per 10 minutes relayed |
| `filter add type=advert region=XX throttle=3600` | Adverts arriving in region `XX` (which must exist): one per hour through this repeater |
| `filter add chan=#test sender=^Bob action=forward throttle=60` | Count only: `hits` is exactly what the `drop` version would catch |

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
  `filter add type=txt action=forward`) only sees packets no earlier rule decided, and tallies them.

`forward` rules never drop anything and do not stop the [advert limit](#cutting-advert-noise-rate-limiter). The
[Quick start](#quick-start) shows a counting rule replaced by a drop.

**Airtime.** `filter stats` includes `air:<seconds>s:<percent>%`, an *estimate* of the time on air the dropped
packets (rule and advert-limit drops) would have used had they been relayed, for example:

```text
lim:118 abort:0 air:214s:36%; hits: 0:42
```

`filter get <idx>` shows one rule's share as `air=<seconds>s`; a `forward` rule bills nothing (`air=0s`).

- The seconds are rounded down from the repeater's own millisecond estimate for each received packet's length:
  a comparison between "with the rule" and "without it", not a measurement of the channel.
- The percentage is saved airtime divided by the estimated airtime of every packet the enabled filter judged,
  rounded to a whole percent (`0%` when nothing was judged).
- It is an **upper bound**: the filter is asked before the repeater's own checks, so a dropped packet is billed
  even if the repeater would not have relayed it anyway (hop limit, repeat off, loop detection).
- The airtime counters are RAM only and reset on reboot or `filter stats reset`.

## Managing the repeater remotely

Everything above works over the mesh, through the remote administration MeshCore repeaters use: from a client
that has the repeater as a contact, log in with the admin password, then send `filter ...` commands to the
repeater as CLI commands. The repeater runs them as if typed on serial and sends the reply back as a text
message; replies are identical either way. For a repeater out of reach, this is the normal way to manage it.

A remote command must fit in one text message. A ZephCore companion cuts a message longer than 160 characters to
160 before sending it, and the repeater runs what arrives: keep remote commands shorter (`filter ` included) and
check the result with `filter get`. Other clients may have their own limit. Every `filter` command works
remotely.

**Keeping remote admin reachable.** Your own filter never blocks logging in to this repeater, but a broad drop
rule on a repeater *between* your client and the one you manage can silence the conversation. Remote
administration uses logins (`anonreq`), requests and responses, direct messages for the CLI, returned paths and
ACKs, never a group channel. Before enabling a broad drop rule on such a repeater, add a `forward` rule for those
types, move it to the top with `filter move <idx> 0`, and test remote admin while you still have serial access:

```text
filter add type=anonreq,req,response,msg,path,ack action=forward
```

This only keeps the relay path open; nothing in the filter authenticates anyone.

## Limits and capacity

| Limit | Value |
|---|---|
| Rules | 32 (8 on boards with 64 KB of RAM or less); `CONFIG_ZEPHCORE_FILTER_MAX_RULES`, 2 to 32 |
| Channels in the store | 32 (8 on boards with 64 KB of RAM or less); `CONFIG_ZEPHCORE_FILTER_MAX_CHANNELS`, 2 to 32 |
| Nodes the advert limit remembers | 512 (64 on boards with 64 KB of RAM or less); `CONFIG_ZEPHCORE_FILTER_ADVERT_CACHE_SIZE`, 1 to 4096 |
| Channel name | 15 characters (bytes) |
| Sender / text pattern | 31 / 63 characters |
| One alternative of a pattern | 29 symbols (see [Pattern limits](#pattern-limits)) |
| Alternatives per pattern | 8 (`\|`-separated) |
| `region=` list | 31 characters, after names are resolved |
| `path=` chain | 4 entries of 1 to 4 bytes |
| Advert window | 0 to 720 hours (0 = off) |
| `prob=` / `throttle=` | 1 to 100 / 1 to 65535 seconds |
| Command | 184 characters after `filter ` (less over the mesh, see [above](#managing-the-repeater-remotely)) |
| Reply | 156 characters |

**Your build's capacity** is in the `filter` status line. On a fresh small-RAM board it reads:

```text
off; rules 0/8; chans 1/8; ratelimit advert 0h; cache 0/64; limiter 0; aborted 0
```

"64 KB of RAM or less" is read from the board's devicetree when the firmware is built. To change a capacity, set
the option at build time, e.g. `-DCONFIG_ZEPHCORE_FILTER_MAX_RULES=16`; each rule costs about 220 bytes of RAM,
each channel 50 bytes and each remembered node 8 bytes.

If you flash a build with a smaller capacity over a saved configuration that holds more, the first rules and
channels that fit are loaded, a rule left naming only channels that did not fit matches nothing, and the rest is
gone from the file at the next save.

Pattern lengths count the **whole** pattern, every `|` and anchor included: `sender=` fits about four short exact
names (`^Alice$|^Bob$|^Carol$|^Dan$` is 27 of 31 characters) and `text=` about eight. Need more? Add a second
rule, or use one broader alternative such as `^Bot`. A pattern over a limit is **refused with an error**, never
silently shortened.

**What a rule is, and is not.** Rules match on *what a packet says*, not on who may send it: anyone can write any
sender name, and a channel key is shared by everyone who holds it. A `sender=` or `chan=` rule is a **content
policy** that reduces noise, not authentication.

## Saving, power cuts and factory reset

The configuration (the on/off switch, rules, channels and the advert window) is one file, `/lfs/repeater/filter`
on the repeater's internal flash. Counters, throttle state and the advert memory are never saved.

- **When it is written.** About **3 seconds** after the last change; a burst of commands costs one write.
  Commands that only show something, `filter stats reset` and `filter ratelimit clear` write nothing. A fresh
  node writes its starting configuration (filter off, `Public` stored) about 3 seconds after boot.
- **Power cuts.** The file is replaced atomically (written to a temporary file, synced, renamed over the old
  one), so a power cut during a save leaves the previous version. A power cut can lose the changes of the last 3
  seconds or so; everything saved before is safe. The `reboot` command waits 2 seconds before it restarts, so
  it loses only changes made in the second before it was sent: wait a moment after your last change, and do not
  end a pasted script with `reboot`.
- **A failed save** (full or failing flash) is **not retried**, and on a release build nothing reports it: there
  is no log and no command that shows an unsaved configuration. The change
  stays in RAM and is lost at the next reboot unless a later change saves. To try again without changing
  anything, set the advert window to its current value (`filter ratelimit advert <hours>`), which counts as a
  change.
- **A damaged file.** If the header cannot be read or carries an unknown version, the repeater starts with an
  empty filter: off, no rules, no channels (not even `Public`), advert window 0. If a rule record is damaged, the
  rules before it load and keep their indexes, that rule and every later one are dropped, and the channels still
  load. A file cut short keeps the whole rules before the cut, and no channels if the cut is among the rules. A
  file that loads, whole or in part, keeps the on/off setting it was saved with. The file is left as it is until
  your next change rewrites it; add the missing rules again with `filter add`.
- **Factory reset.** `erase` (USB only, see [CLI_commands.md](../../../docs/CLI_commands.md)) wipes the
  repeater's file system, filter file included, and reboots. The repeater then starts like a fresh node: filter
  off, no rules, `Public` stored. Type `filter on` again to use the filter.

The file uses the same binary format as jhuebert's firmware (version 7): a short header, one fixed-size record
per rule, each with its own checksum so that a damaged rule is detected, and one record per channel. Older format
versions are not read. The byte layout is in `FilterCodec.h` and `FilterCodec.cpp`; [DESIGN.md](../DESIGN.md)
explains why it matches the original.

## What the filter costs

- **Memory.** A default build adds about 13 KB of RAM (mostly the rule, channel and advert tables) and about
  18 KB of flash, whether the filter is on or off. The smaller tables of a small-RAM board take about 3 KB.
- **Decryption.** With the filter on, the repeater decrypts every group message whose channel key it stores,
  including `Public`, even when no rule needs it. While the filter is off it decrypts nothing and checks no
  rule. Channels stay stored after the rules that named them are deleted. Delete the channels no rule needs
  (`filter chan del Public`), or turn the filter off.
- **Patterns.** Each `sender=`/`text=` check has a step budget, so a bad pattern cannot hang the repeater, but a
  pathological one can stall it briefly every time it is checked against a message: an estimated tenth of a
  second per check on an nRF52-class chip for the worst patterns, against microseconds for ordinary ones (an
  estimate, not a measurement). A check that runs out of budget does not match, so a later rule decides the
  packet, and it counts in `aborted`: a growing `aborted` means some patterns stopped being checked, not that the
  filter is off. **Never start a pattern with `.*` or chain several `.*`:** an unanchored pattern already
  matches anywhere, so `.*BEACON` means the same as `BEACON` and costs far more (`.*x` runs out of budget on a
  100-character message that has no `x`). Anchor with `^` when you can: `^RX.*OK`, not `.*RX.*OK`.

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
filter add chan=#test sender=^BotA$|^WeatherBot$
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

After copying a pattern from another tool, check it with `filter get <idx>` and a test message.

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
filter add chan=#test sender=^BotA$|^BotB$|^BotC$
filter add chan=#test sender=^Bot
```

**Word boundaries:** there is no `\b`. To drop `BOT` as a standalone word, use whichever of these you need: the
whole text, at the start followed by a space, at the end after a space, and between spaces:

```text
filter add text=^BOT$
filter add text="^BOT "
filter add text=" BOT$"
filter add text=" BOT "
```

**Two required fragments in any order:** there is no lookahead. If order matters, use `text=RX.*OK`. If either
order is fine, add two otherwise identical rules, one with `text=RX.*OK` and one with `text=OK.*RX`.

### Spaces, quotes, and sending from code

At the repeater CLI, double quotes only keep spaces inside one value, and backslashes pass through untouched:
don't double them. `text="^RX in place$"` wants exactly one space at each gap, `text=^RX\s+in\s+place$` one or
more whitespace characters. Without quotes a space ends the value: `filter add text=^RX in place` is refused
(`Err - expected key=value, got 'in'`). A literal double quote cannot be passed (quotes are removed); use `.` as
a stand-in: `text=^say.OK.$` matches `say"OK"`, but also `say!OK!`.

From code, make sure the backslashes arrive intact: in Python use a raw string
(`r'filter add text=^ID:\s*\d\d\d$'`), in JavaScript double them or use `String.raw`. A shell or JSON layer adds
its own escaping, so confirm what the repeater stored with `filter get <idx>`.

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
filter add chan=#test sender=^Bot[0-9]+$ text=^BEACON action=forward
filter on
filter list
filter get 0
filter stats
```

| Symptom | Check |
|---|---|
| A command did nothing | Read the reply: an extra word, unbalanced quotes (`Err - unbalanced quotes`) or an over-long line (`Err - command too long`) is refused and changes nothing |
| `Err - expected key=value, got '...'` | A value with spaces needs double quotes: `text="^RX in place"` |
| `Err - rule list full` / `Err - chan store full` / `Err - bad psk or store full` | The build's capacity is reached (see `filter`): delete rules or channels, or build with more. `filter chan add` gives the last of the three both for a full store and for a key of the right length that is not hex (a key of the wrong length gets `Err - psk must be 32 or 64 hex chars`) |
| No rule gets any hits, and the advert limit drops nothing | The filter is probably off: the status line (`filter`) starts with `off;`. It is off on a new install, after `erase` and when the saved filter file could not be read, and rules added while it is off do nothing. Type `filter on` |
| One rule gets no hits | Is the rule enabled? Did an earlier rule (often a `forward` rule) match first? Is it traffic this repeater would relay (see [What it does](#what-it-does))? |
| Sender/text never matches | Is the channel stored? Is it group text, not group data, and not on a direct route? Right field (sender without colon, text without name)? |
| Message still arrives despite a matching rule | Another repeater can still deliver it; this one only controls its own relaying |
| Matches too broadly | Add `^`/`$` anchors; escape literal dots; check that a `path=` entry is not compared over one byte only |
| Pattern refused, or never matches | See [Pattern limits](#pattern-limits), [Alternation](#alternation) and [What doesn't work](#what-doesnt-work) |
| `aborted` counter grows | A pattern runs out of its step budget: simplify it (see [What the filter costs](#what-the-filter-costs)) |
| Changes vanished after a reboot, or the filter is off again | Power was cut within about 3 seconds of the change, `reboot` was sent within about 1 second of it (a pasted script ending in `reboot` loses its last changes), a save failed, or the file was damaged. See [Saving, power cuts and factory reset](#saving-power-cuts-and-factory-reset) |

## If you have used jhuebert's firmware

Commands, replies and rule behaviour are meant to be the same, so a rule set that works on jhuebert's firmware
works here unchanged once the filter is switched on. Only the filter is ported, not the other features of his
fork. What you could notice:

- **The filter starts off.** On jhuebert's firmware a node with no saved filter configuration, such as a new
  install, has the filter on: with no rules it relays everything, but it decrypts `Public` channel messages and
  counts airtime. Here it starts off and does nothing until you type `filter on`. A configuration saved with
  the filter on stays on.
- **Ranges that broke saving now save.** On jhuebert's firmware, `filter add` accepts a range that is exclusive
  at both ends with a negative low end and a high end of zero or more (such as `snr=(-1,1)`), or with its low end
  above its high end (such as `hops=(3,2)`); from then on the configuration never saves again, and a reboot
  loses every change made after that rule was added. Here such rules save and load normally.
- **Storage.** One file, `/lfs/repeater/filter`, replaced atomically, instead of `/filter_cfg` with a scratch
  file and a backup copy. A failed save is not retried (see
  [Saving, power cuts and factory reset](#saving-power-cuts-and-factory-reset)).
- **Capacity depends on the build** (see [Limits and capacity](#limits-and-capacity)). A saved configuration
  holding more than the build can take loads what fits, where jhuebert's firmware rejects the whole file.
- **Only the current format (version 7) is read**; his older versions 3 to 6 are not migrated.

## Differences from jhuebert's guide

This page follows the structure of jhuebert's `FILTER.md` at commit `602d3f4b`. What changed, and why:

- **Removed, not ported:** the prebuilt-firmware notice, the chat bot, fleet replies, the battery gate.
- **Removed, history that never applied to ZephCore:** the `logonly` rename, the October 2026 format changes,
  the old two-pass evaluation, migration of config versions 3 to 6, downgrading.
- **Removed, unverified:** the `meshcore_py` example; the remote section describes the firmware side instead.
- **Rewritten:** saving (atomic replace, no staged save), limits (from Kconfig and the headers), the config
  format (one paragraph), and the "Cutting advert noise" and "Turning a rule off" setups (now one-line pointers).
- **Added:** building, capacity per board, cost, failed saves and damaged files, factory reset, the
  per-alternative pattern limit, and the differences from jhuebert's firmware.
- **Changed because the filter starts off here:** a section on switching the filter on, `filter on` as a
  required step of the quick start (jhuebert's has it as an optional one) and the troubleshooting check, a fresh node's status line shown as `off;`, and a
  troubleshooting row for a filter that is off. jhuebert's guide describes a node that starts with the filter
  on.
- **Examples:** command blocks carry no `# comments` (pasted, a comment becomes part of the command and is
  refused), and replies are quoted as the repeater prints them.
- **Corrections** (original first, then what is true):
  - `^Alice$|^Bob$|^Carol$|^Dan$` is "28 of 31 characters": it is 27.
  - "What doesn't work" says `^(Alice|Bob)$` matches names ending with `Bot)`: it is `Bob)`.
  - Troubleshooting suggests `filter status`: no such command; the status is plain `filter`.
  - `set off` stops relaying: the command is `set repeat off`.
  - Bob is throttled with `sender="^bob"`: matching is case-sensitive, so `sender=^Bob`.
  - `hops=0` is traffic "originated here": it was heard straight from the sender.
  - Direct ACKs never reach a repeater: direct packets this repeater relays, ACKs included, pass the filter.
  - `hsize=3,4` compares full IDs: `hsize=3` does; without it a long `path=` ID is compared over the packet's ID
    size only, so `^A1B2C3` matches any 1-byte ID `A1`.
  - A `chan=` rule keeps remote admin reachable: admin traffic never uses a channel; forward its packet types.
  - "Flip the probe's action": no command changes a rule's action; delete the counting rule.
  - `filter list` shows conditions "in evaluation order": in a fixed order.
  - Commands are limited to "about 180 characters": 184 after `filter `.
  - `filter stats` was listed twice in the command reference, and a link to an "Upgrading from earlier
    firmware" section pointed nowhere.
