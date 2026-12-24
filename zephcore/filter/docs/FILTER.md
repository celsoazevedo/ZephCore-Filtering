# Repeater packet filter: user guide

The packet filter lets a ZephCore repeater choose which packets it relays. Each rule drops or only counts the
packets it matches. Three more parts, each with its own switch, limit how often each node's advert is relayed, hold
back requests to nodes that never answer, and spot message floods. Everything is set over serial or remotely as an
admin.

> **Read this first.** This is a port of jhuebert's filter ([jhuebert/MeshCore](https://github.com/jhuebert/MeshCore),
> branch `repeater-filter`), and this guide is adapted from his
> ([FILTER.md](https://github.com/jhuebert/MeshCore/blob/06cfe8023bbf0e47cd45ae70303ea342d15d43ca/FILTER.md),
> [DEADPAIR.md](https://github.com/jhuebert/MeshCore/blob/06cfe8023bbf0e47cd45ae70303ea342d15d43ca/DEADPAIR.md), and
> [SPAM.md](https://github.com/jhuebert/MeshCore/blob/06cfe8023bbf0e47cd45ae70303ea342d15d43ca/SPAM.md)). The port is
> 100% AI-written; [../README.md](../README.md) says how it is tested.
>
> The command is `filter`. `jfilter`, the word used by `1.19.1-zephcore-f1`, still works in its place.
>
> The filter is **off until `filter on`**. Add new rules with `action=forward` first: they count matches without
> dropping anything. Switch the filter on, read the counters (`filter stats`, `filter get <idx>`), and only then
> make a rule drop. Keep serial access the first time you enforce a drop.

**Quick navigation:** [Getting the filter](#getting-the-filter) ·
[Switching the filter on](#switching-the-filter-on) · [Quick start](#quick-start) ·
[Common setups](#common-setups) · [Advert limit](#cutting-advert-noise-rate-limiter) ·
[Dead pairs](#holding-back-requests-nobody-answers-dead-pairs) · [Spam scorer](#spotting-message-floods-spam-scorer) ·
[Command reference](#command-reference) · [Writing sender/text patterns](#writing-sendertext-patterns) ·
[Upgrading and going back](#upgrading-and-going-back) · [Troubleshooting](#troubleshooting)

---

## Getting the filter

Every repeater build of this fork includes the filter (`CONFIG_ZEPHCORE_PACKET_FILTER`, on by default). Room
servers, forwarders, companions, and observers do not have it.

Send `filter` to check. A new install answers:

```text
off; rules 0/32; chans 1/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0
```

`off` means built in but switched off. The numbers after the slashes are what the build can hold (see
[Limits and capacity](#limits-and-capacity)). Any other answer, such as `Unknown command` or a line that starts
`> on, pairs` or `> off, pairs`, comes from firmware without this filter.

**ZephCore's own filter is not in this firmware.** ZephCore 1.19.1 has a request filter that also answers `filter`;
here [`filter deadpair`](#holding-back-requests-nobody-answers-dead-pairs) does the same job, and you switch it on
yourself. What ZephCore's documents say about `filter` does not apply here.

To build a repeater without this filter, add `-DCONFIG_ZEPHCORE_PACKET_FILTER=n` (see ZephCore's
[BUILDING.md](../../../docs/BUILDING.md)). That gives you ZephCore's repeater, its own filter included:

```sh
west build -b rak4631 zephcore --pristine -- \
    -DEXTRA_CONF_FILE="boards/common/repeater.conf" -DCONFIG_ZEPHCORE_PACKET_FILTER=n
```

## Switching the filter on

**The filter is off until you type `filter on`.** A new install and a repeater after `erase` start off, with no
rules and only `Public` stored. One whose filter file cannot be read also starts off (see
[Saving, power cuts and factory reset](#saving-power-cuts-and-factory-reset)).

- **While off**, it decrypts nothing, checks no rule, applies no advert limit, holds back no requests, scores no
  messages, and counts nothing. The repeater relays as without the filter.
- **Rules, channels, and settings** changed while off are saved, but do nothing until `filter on`.
- **Dead pairs and the spam scorer have their own switches**, off by default. They need `filter on` as well.
- **`filter on` is saved** and survives reboots. `filter off` keeps the rules; `erase` returns the filter to off.
- **On with no rules**, and with the advert limit, dead pairs, and the scorer off, everything is relayed.

The safe order: counting rules (`action=forward`), `filter on`, watch the counters, then drop rules. The
[Quick start](#quick-start) does this.

**After upgrading from `1.18.2-zephcore-f1`**, the filter may be on although nobody switched it on: that release
started on and saved it. Send `filter`, and type `filter off` if you did not mean it.

## What it does

While it is on, the filter decides whether the repeater **relays** a packet or drops it. It governs forwarding,
not every packet that arrives.

- Each rule is a list of conditions. A packet that meets **all** of a rule's conditions is handled by that
  rule's action.
- If no rule matches, the packet goes on to the repeater's normal forwarding checks, exactly as without the
  filter. Rules only remove traffic you explicitly target.
- The [advert limit](#cutting-advert-noise-rate-limiter),
  [dead pairs](#holding-back-requests-nobody-answers-dead-pairs), and the
  [spam scorer](#spotting-message-floods-spam-scorer) are separate from the rules, and all off by default.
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

The rules are asked first; a packet they let through can still be refused by the repeater's own checks
(`set repeat off`, the flood hop limits, region rules, loop detection). Dead pairs come last. Rules, channels, and
settings, the switches included, survive reboots; counters and anything the filter has learned do not.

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
filter replace 0 chan=#memes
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
  `type=txt,data`. Only `type`, `src`, `chan`, `hsize`, and `region` support this. `sender=Alice,Bob` searches for the
  literal text `Alice,Bob`; it is not a list.
- Rules are evaluated **top to bottom**: the first enabled rule whose conditions all match decides the packet.
  A rule with `action=forward` is final too: it counts the hit and lets the packet through, skipping the rest.
- A rule with `chan=`, `sender=` or `text=` is skipped for packets that do not decrypt (adverts, channels whose
  key is not stored), so a later packet-level rule still decides those. For a group message that does decrypt,
  the whole list is checked in order, packet-level and content rules alike.
- Name each condition once per rule. Repeating a key replaces the earlier value: `type=advert type=txt` is just
  `type=txt`, `chan=#a chan=#b` is just `chan=#b` (although `#a` stays in the channel store), `src=A7 src=11` is
  just `src=11`, and a second `path=` replaces the whole chain. `chanhash=` is a separate condition, so it survives a
  repeated `chan=`.
- A rule without `type=` applies to **all** packet types its other conditions allow, adverts included. Add `type=` to
  narrow it. `src`, `chan`, `chanhash`, `sender`, and `text` only ever match the few types that carry them.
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
| `src` | 2 hex digits, up to 4 of them (comma-combine) | Who sent it: the first two hex digits of the sender's public key, on `req`, `response`, `msg`, and `path` packets only (see [`src`](#src)) |
| `route` | `flood` or `direct` | How the packet travels; omit to match either |
| `hops` | interval | Flood hop count (direct packets never match) |
| `len` | interval | Payload size in bytes |
| `snr` | interval, dB | Signal-to-noise ratio of the packet as received at your repeater |
| `rssi` | interval, dBm | Signal strength of the packet as received at your repeater, in whole dBm |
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
is checked on the packet itself. `src` needs one of its four packet types and `chanhash` a group message; the rest
work on every packet, including adverts.

### Interval syntax

Used by `hops`, `len`, `snr`, and `rssi`:

| You type | Meaning |
|---|---|
| `3` | exactly 3 |
| `[2,*]` | 2 or more (endpoints included) |
| `(2,5)` | more than 2 and less than 5 (endpoints excluded) |
| `[*,-4]` | -4 or less (handy for `snr` and `rssi`) |

Examples: `hops=[2,*]` is at least 2 hops, `len=[*,80]` at most 80 bytes, `snr=[*,-8.5]` a signal of -8.5 dB or
weaker. SNR is kept in quarter-dB steps, and a value that is not a quarter is rounded to the nearest one
(`snr=-8.6` becomes -8.50); a packet's SNR is recorded between -32 and +31.75 dB. `rssi` takes whole dBm, and a
reading loses its half dB: -100.5 dBm counts as -100. `hops` and `len` take whole numbers from 0 to 32767.
`filter list` shows an exact value as a range (`hops=3` lists as `hops=[3,3]`) and SNR with two decimals.

An inverted range such as `hops=(3,2)` is accepted and never matches.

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
- When the filter has a reason to read group messages, the repeater decrypts those of every stored channel, whether
  or not a rule names it (see [What the filter costs](#what-the-filter-costs)).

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
forgets the history (`OK - advert cache cleared`); the third shows the window and how many adverts are remembered
(`ratelimit advert 48h; cache 1`).

- **The window is a little longer than you set**, by up to about a seventh: with 48, a node's next advert is relayed
  after 48 h 4 min at the earliest and 54 h 56 min at the latest. MeshCore repeaters send a flood advert every 47
  hours by default: a window of 40 hours or less relays them all, and 48 relays every second one.
- **It can hold back a node it has never relayed.** The repeater keeps a compact record instead of a list of nodes,
  and now and then two nodes look the same in it, sometimes several times in a row. In a simulation with a 48-hour
  window and an advert from each node every 47 hours, it hit about 1 advert in 1,000 with 2,000 nodes, and almost none
  with 1,000. With an advert every 12 hours, it hit about 1 in 13 with 2,000 nodes, and 1 in 140 with 1,000.
- **Boards with 64 KB of RAM or less** have a smaller record. They limit about 220 nodes per window, fewer when many new
  ones appear at once; the adverts of any others are relayed as if there were no limit. In the same simulation, the
  mix-ups stayed below 1 advert in 150, whatever the number of nodes up to 2,000.
- The window counts adverts this repeater actually **relayed**, not every advert it heard. An advert refused
  after the filter (by `set repeat off`, a hop limit, a region rule, or loop detection) does not use up the
  node's window; one queued for sending that never makes it onto the air does.
- Rules run first. A drop rule that matches an advert decides it; a `forward` rule does not exempt an advert
  from the limit.
- The memory is RAM only: after a reboot, or after you change the window, every node's next advert is relayed.

## Holding back requests nobody answers (dead pairs)

Some apps and scripts keep asking a node that is gone, or that never answers, sometimes for days. Every one of those
requests floods the mesh. With `filter deadpair on` the repeater notices them and holds most of them back. It is off by
default and needs `filter on` as well:

```text
filter on
filter deadpair on
filter deadpair
```

The replies are `OK - filter on`, `OK - deadpair on`, and a status line:

```text
on; pairs 3/128; dead 1; refused req 4 anon 0; probes 2; timed out 1
```

A *pair* is one node asking another. The line shows the pairs remembered out of the capacity, how many are dead, the
requests and logins (`anon`) held back, the requests let through to test a dead pair, and the pairs forgotten.

- **When a pair is dead:** after 8 requests in a row without an answer, spread over at least 2 hours. From then on one
  request per hour is relayed, and the rest are held back.
- **One answer revives it.** A response, a returned path, or a direct message from the target to the requester puts the
  pair back to normal at once. This repeater has to hear it: an answer that only travels another way does not count.
- **Only flood requests and logins** (`type=req,anonreq`) are held back. Messages, adverts, channels, ACKs, direct
  routes, and requests to this repeater itself never are.
- **It looks last**, at requests that would otherwise have been relayed: a request dropped by a rule, a hop limit, a
  region rule, or loop detection does not count. A `forward` rule does not exempt a request.
- **A node that comes back** after a long silence may take up to an hour to answer through this repeater, since only
  one request per hour gets to it.
- **Pairs can be mixed up.** Requests carry only one byte of each node's ID, so two nodes can share a pair. An answer to
  either revives both, so a mix-up mostly lets more through.
- **What is remembered** is in RAM: after a reboot the repeater learns again, which takes at least 2 hours. Only
  the on/off switch is saved. Pairs not heard for 7 days are forgotten, and when the memory is full the least useful
  pair goes.
- **Counters.** Requests held back count in the airtime saved by `filter stats`. `filter stats reset` zeroes the
  counters and keeps the pairs; `filter deadpair clear` empties both (`OK - deadpair cleared`).

The limits (8 requests, 2 hours, one per hour) are fixed. To hold back requests from a node you know, use a rule
instead: see [Slowing down a node that polls too often](#slowing-down-a-node-that-polls-too-often).

## Spotting message floods (spam scorer)

The spam scorer looks at how channel messages are sent, not at what they say: bursts, the same line again and again,
many new or random-looking names at once. It gives each message a score from 0 to 100, and can drop the ones that reach
the threshold. It is off by default and needs `filter on` as well.

> **Run `shadow` for at least two weeks before `drop`.** `shadow` only counts. `drop` also discards genuine messages:
> see [What `drop` gets wrong](#what-drop-gets-wrong).

| Mode | What it does |
|---|---|
| `filter spam off` | Scores nothing (the default) |
| `filter spam shadow` | Scores and counts, drops nothing |
| `filter spam drop` | As `shadow`, and messages at or above the threshold are not relayed, once warmed up |

### Setting it up

1. **Exempt your own bots** with a `forward` rule, for one sender or for a whole channel:

   ```text
   filter add chan=Public sender=^WeatherBot$ action=forward
   filter add chan=#bots action=forward
   ```

   Use the bot's exact name, in quotes if it has a space: `sender="^Weather Bot$"`. Anyone can send under that name, so
   keep the rule to the channel the bot posts on. `filter add` puts the rule last, so your drop rules still come first.
2. **Count.** Switch the filter on if it is off, then the scorer:

   ```text
   filter on
   filter spam shadow
   ```

3. **Clear the count after 6 hours** with `filter spam reset`: during the [warm-up](#how-it-works) everybody looks new.
4. **Look now and then**, for at least two weeks. Send `filter spam`:

   ```text
   spam shadow; threshold 80; scored 412; flagged 3; dropped 0; warmed up
   ```

   `flagged` is what `drop` would have discarded, plus flagged messages from the bots you exempted. It does not say
   which messages they were. If you saw no spam in that time, they were genuine.
5. **Decide.** If you can live with that number, send `filter spam drop`. If people then miss messages, go back with
   `filter spam shadow`. Expect more losses after a reboot before a quiet time, such as the night: many people can
   then lose their first message of the morning. See [warm-up](#how-it-works).

### What `drop` gets wrong

These are genuine messages it discards, the most likely first:

- **A bot's fixed answer**, from the fifth time in 15 minutes. After that, one copy in 6 hours gets through, for 7 days.
  A bot that posts the same line every 40 minutes or more often is caught too, from the tenth copy.
- **The same line sent to several people**, from the fifth copy in 15 minutes. Another name in front (`@[Anna]`), other
  numbers, or other punctuation do not make it a different line.
- **A greeting that newcomers share**, such as "Hello, can anyone hear me?": the third newcomer's, and then that of
  every newcomer who uses it for 7 days.
- **New names that look random**, from the second one: the first message of `HeltecV3`, `iPhone12`, `RAK4631A`, or
  `KD9XYZ12`. `Heltec V3`, `KD9XYZ`, and `KD9XYZ-1` are fine.
- **Many newcomers at once**: the first message of the sixth in 10 minutes. Text without `name: ` in front counts as a
  newcomer every time.
- **People who write a lot**: the 32nd message in 10 minutes, or about the 24th from a newcomer.

On a busy channel the two newcomer counts hardly run down, so the newcomers can be hours apart.

**Hit hardest:**

- **People who all reach you through the same first repeater.** Newcomers are counted per channel and per first
  repeater, and everybody you hear directly counts as one group. In a simulated mesh of 200 people over two weeks, 86 of
  14,000 genuine messages were lost behind one first repeater, and none behind eight.
- **Everybody, about every 14 days after a reboot**, when the scorer forgets the names it knew and regulars look new
  for a moment.
- **People caught up in an attack.** While random names flood one first repeater, regulars behind it lose messages too,
  for hours. And only the name identifies a sender: a flood under your name gets you dropped as well.

**What passes:** normal conversation in people's own words, a lively one too; a bot that posts once an hour; and short
texts, with fewer than four words of three letters or more, such as `test` or `ping`, however often they are repeated
(only the limits on newcomers and on people who write a lot apply). Text in Cyrillic, Greek, Arabic, or Japanese never
counts as repeated, so the scorer does not catch repeated spam in it either.

### How it works

- **Warm-up.** The scorer starts out knowing nobody, so every name looks new: after a reboot, when you switch the
  filter on, and when you switch the scorer from `off` to `shadow` or `drop`. It drops nothing for the first 6 hours, or
  until it has learned 128 names, and then shows `warmed up`. Going from `shadow` to `drop` starts no new warm-up.
  Messages can be flagged during the warm-up.
- **The 6 hours count even if hardly anybody was heard**, overnight for example. Regulars still look new then. When many
  of them behind the same first repeater write within a short time, the first five get through, and the others lose
  their first message: 35 of 40 in a test with one message a minute. Their next messages get through.
- **What it sees.** Group text on channels the repeater can decrypt: `Public` and any other channel in the store, a
  private one included if you added its key. Direct messages and channels without a key are never scored.
- **Rules win.** When a rule decides a message, `drop` or `forward`, the scorer does not. The message is still scored
  and counted.
- **Threshold.** `filter spam threshold <1-100>`, 80 by default. A higher one rarely saves the messages above: most of
  them score 100. The exact limits are in jhuebert's
  [SPAM.md](https://github.com/jhuebert/MeshCore/blob/06cfe8023bbf0e47cd45ae70303ea342d15d43ca/SPAM.md).
- **What is kept.** The mode and the threshold are saved. What the scorer has learned is in RAM only: `filter spam off`
  forgets it, and so does switching the whole filter off and on. `filter spam reset` zeroes the three counts and keeps
  what was learned (`OK - spam counters reset`). Dropped messages count in the airtime saved by `filter stats`.
- **Not in every build.** Boards with 64 KB of RAM or less do not have it, nor do builds with ZephCore's MQTT uplink,
  which we do not publish. There `filter spam` answers `Err - no spam scorer in this build`.

## Command reference

All commands begin with `filter` (or `jfilter`), are case-sensitive, and work the same over serial and remote admin
(see [Managing the repeater remotely](#managing-the-repeater-remotely)). Every reply is at most 156 characters.

| Command | Effect and reply |
|---|---|
| `filter` | Status line: `on; rules 1/32; chans 2/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0`: on or off (`off` until you type `filter on`), rules and channels used out of the capacity, advert window, adverts remembered, advert-limit drops, pattern aborts |
| `filter on` / `filter off` | Switch the whole filter; rules are kept. Saved like any other change; a new install starts off. `OK - filter on` / `OK - filter off` |
| `filter add <cond>=<val> ...` | Add a rule at the end of the list (see [What you can match on](#what-you-can-match-on)). `OK - rule 0 added` |
| `filter insert <idx> <cond>=<val> ...` | Add a rule **at** index `<idx>`, from 0 to the number of rules; the rules from there on shift up one index and keep their counters. **Without conditions it matches everything**: `filter insert 0 action=drop` drops all the repeater would relay. `OK - rule 0 inserted` |
| `filter replace <idx> <cond>=<val> ...` | Put a new rule in place of rule `<idx>`, enabled, with its counters at zero. **Repeat every condition you want to keep**: `filter replace 0 action=drop` drops everything the repeater would relay. `OK - rule 0 replaced` |
| `filter list [<start-idx>]` | One line per rule, e.g. `0: drop type=advert`, or `no rules` (see below) |
| `filter get <idx>` | One rule plus its counters: `drop chan=#test sender=^Bob throttle=60 hits=5 pass=12 air=2s` |
| `filter enable <idx>` / `filter disable <idx>` | Switch one rule. `OK - rule 2 enabled` / `OK - rule 2 disabled` |
| `filter move <from> <to>` | Move a rule so it ends up **at** index `<to>`; the rules in between shift and counters travel with the rule. `OK - rule 1 moved to 0` |
| `filter del <idx>` | Delete a rule; later rules shift down one index. `OK - rule 0 deleted` |
| `filter clear` | Delete all rules; channels and the advert window are kept. `OK - rules cleared (chans kept)` |
| `filter stats` | `lim:0 abort:0 air:0s:0%; hits: 0:3 1:0`: advert-limit drops, pattern aborts, estimated airtime saved and its share (see [shadow mode](#trying-a-rule-before-enforcing-it-shadow-mode)), then each rule's hits |
| `filter stats reset` | Zero hits, `pass=`, airtime, advert-limit drops, pattern aborts, and the dead-pair counters; throttle windows, the advert memory, and the pairs are kept. `OK - filter stats reset` |
| `filter chan` / `filter chan list [<start-idx>]` | Stored channels as `index:name:tag`: `0:Public:11 1:#memes:1F`. A list too long for one reply ends with `; next=N`; repeat with that index for the rest |
| `filter chan add <name> [<psk-hex>]` | Add a channel; the key is optional for `#` names. `OK - chan #memes h=1F (derived)` |
| `filter chan del <name>` | Remove a channel; rules that named it are updated. `OK - chan #memes deleted` |
| `filter ratelimit` | `ratelimit advert 48h; cache 1` |
| `filter ratelimit advert <hours>` | Set the advert window, 0 to 720 (0 = off). `OK - advert ratelimit 48h` |
| `filter ratelimit clear` | Forget every remembered advert. `OK - advert cache cleared` |
| `filter deadpair` / `filter deadpair status` | `on; pairs 3/128; dead 1; refused req 4 anon 0; probes 2; timed out 1` (see [dead pairs](#holding-back-requests-nobody-answers-dead-pairs)) |
| `filter deadpair on` / `filter deadpair off` | Hold back requests nobody answers, or stop. Saved; off by default. `OK - deadpair on` / `OK - deadpair off` |
| `filter deadpair clear` | Forget every pair and zero the counters. `OK - deadpair cleared` |
| `filter spam` | `spam shadow; threshold 80; scored 412; flagged 3; dropped 0; warmed up` (see [spam scorer](#spotting-message-floods-spam-scorer)) |
| `filter spam off` / `filter spam shadow` / `filter spam drop` | Set the scorer's mode. Saved; off by default. `OK - spam shadow` |
| `filter spam threshold <1-100>` | Set the score that flags a message. Saved; 80 by default. `OK - spam threshold 80` |
| `filter spam reset` | Zero the three counts; what was learned is kept. `OK - spam counters reset` |
| anything else | `Err - usage: on\|off\|add\|insert\|replace\|list\|get\|enable\|disable\|move\|del\|clear\|chan\|ratelimit\|stats\|deadpair\|spam` |

Notes:

- **Reading `filter list` output.** Each line is one rule, written the way you would type it after
  `filter add`, prefixed by its index:

  ```text
  0: drop type=advert
  1: forward chan=#weather
  2: disabled drop chan=#test sender=^Bob throttle=60
  ```

  The action comes first (after `disabled` for a disabled rule), then the conditions in a fixed order (type,
  route, hops, len, snr, path, hsize, chan, chanhash, src, rssi, region, sender, text, prob, throttle), whatever
  order you typed them in. Counters are in `filter get <idx>` (`hits=`, `pass=` with `throttle=`, `air=`) and
  `filter stats`.
- **Long output.** A rule too long for its line is cut at a condition boundary and ends with `..`;
  `filter get <idx>` shows more of it. A listing that does not fit ends with a `...` line: run `filter list <n>`
  with the index after the last one shown. A very long rule can crowd the counters out of `filter get`;
  `filter stats` still shows its hits. `filter stats` itself is cut at 156 characters with no marker, sometimes
  in the middle of a number, so with many rules read exact counts from `filter get <idx>`, not from the end of
  the `filter stats` line.
- **Rule numbers are indexes** counted from 0, the number before the `:` in `filter list`: `filter get 0`, not
  `filter get 0: drop advert`. A sign is refused (`filter get +1` answers `Err - rule index required`); an index
  past the end answers `Err - no such rule`. Deleting a rule shifts the later ones down, and inserting one shifts them
  up. Adding the same rule twice gives you two rules.
- **To change a rule**, write the whole new version with `filter replace <idx> ...`: conditions you leave out are gone.
  To make `0: forward chan=#memes sender=^Bob` drop, send `filter replace 0 chan=#memes sender=^Bob`, not `filter
  replace 0 action=drop`, which has no condition left and drops everything. A refused `add`, `insert`, or `replace`
  changes nothing. With the list full, `insert` is refused and `replace` still works.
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

### Slowing down a node that polls too often

A script somewhere asks for status every few seconds. If its public key starts `A7`, this relays one of its
requests per hour and drops the rest:

```text
filter add type=req src=A7 throttle=3600
```

About one node in 256 shares those two digits, so check the count with `action=forward` first. If the requests are
never answered, [`filter deadpair on`](#holding-back-requests-nobody-answers-dead-pairs) does this without a rule.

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

Is the drop already there, as rule 0? Insert the exception above it:

```text
filter insert 0 chan=#foo sender=^Alice$ action=forward
```

A rule in the wrong place can be moved: `filter move <from> <to>` puts it **at** the target index.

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

### `rssi`

Signal strength measured at **your** repeater, in whole dBm: closer to 0 is stronger. The reading is taken when the
packet arrives. It is only good to about 1 dB, so leave some room around a limit.

| Command | What matches |
|---|---|
| `filter add rssi=[*,-110]` | -110 dBm or weaker |
| `filter add rssi=-50` | -50 dBm (or -50.5, which counts as -50) |
| `filter add type=advert rssi=[-80,-50]` | Adverts AND between -80 and -50 dBm |

### `src`

Who sent the packet: the first two hex digits of the sender's public key. Only `req`, `response`, `msg`, and `path`
packets carry them, so a rule with `src=` never matches anything else: not adverts, group messages, ACKs, or logins
(`anonreq`).

| Command | What matches |
|---|---|
| `filter add src=A7` | Requests, responses, direct messages, and returned paths from nodes whose key starts `A7` |
| `filter add type=req,response src=A7,11` | Requests or responses from keys starting `A7` or `11` |

Use exactly two hex digits per entry, and at most four entries. Around one node in 256 shares each value. A rule that
combines `src=` with `chan=`, `chanhash=`, `sender=`, or `text=`, or with a `type=` list holding none of the four types,
could never match, and is refused.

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
- A pass is spent even if the packet is then refused for another reason, such as a hop limit, a region rule, or the spam
  scorer.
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
  rule and the drop takes over. Never leave such a rule in place by mistake: it silently disarms the drop. With no
  drop rule yet, turn the counting rule into one with `filter replace <idx>` and the same conditions.
- **Preview a throttle:** a `forward` rule with `throttle=` counts exactly what the throttled drop would catch.
  Keep only that rule while measuring; a throttled drop below it would never fire.
- **Log what passes:** a catch-all `forward` rule at the **end** of the list (e.g.
  `filter add type=txt action=forward`) only sees packets no earlier rule decided, and tallies them.

`forward` rules never drop anything. They do not stop the [advert limit](#cutting-advert-noise-rate-limiter) or
[dead pairs](#holding-back-requests-nobody-answers-dead-pairs), but they do stop the
[spam scorer](#spotting-message-floods-spam-scorer). The [Quick start](#quick-start) shows a counting rule replaced by
a drop.

**Airtime.** `filter stats` includes `air:<seconds>s:<percent>%`, an *estimate* of the time on air the dropped
packets would have used had they been relayed. It counts drops by rules, the advert limit, dead pairs, and the spam
scorer, for example:

```text
lim:118 abort:0 air:214s:36%; hits: 0:42
```

`filter get <idx>` shows one rule's share as `air=<seconds>s`; a `forward` rule bills nothing (`air=0s`).

- The seconds are rounded down from the repeater's own millisecond estimate for each received packet's length:
  a comparison between "with the rule" and "without it", not a measurement of the channel.
- The percentage is saved airtime divided by the estimated airtime of every packet the enabled filter judged,
  rounded to a whole percent (`0%` when nothing was judged).
- It is an **upper bound**: the rules are asked before the repeater's own checks, so a dropped packet is billed
  even if the repeater would not have relayed it anyway (hop limit, repeat off, loop detection).
- The airtime counters are RAM only and reset on reboot or `filter stats reset`.

## Managing the repeater remotely

Everything above works over the mesh, through the remote administration MeshCore repeaters use: from a client
that has the repeater as a contact, log in with the admin password, then send `filter ...` commands to the
repeater as CLI commands. The repeater runs them as if typed on serial and sends the reply back as a text
message; replies are identical either way. For a repeater out of reach, this is the normal way to manage it.
Guest and read-only logins cannot run CLI commands, so they cannot use `filter`.

A remote command must fit in one text message. A ZephCore companion cuts a message longer than 160 characters to
160 before sending it, and the repeater runs what arrives: keep remote commands shorter (`filter ` included) and
check the result with `filter get`. Other clients may have their own limit. Every `filter` command works
remotely.

**Keeping remote admin reachable.** Your own filter never blocks logging in to this repeater, but a broad drop
rule on a repeater *between* your client and the one you manage can silence the conversation. Remote
administration uses logins (`anonreq`), requests and responses, direct messages for the CLI, returned paths and
ACKs, never a group channel. Before enabling a broad drop rule on such a repeater, put a `forward` rule for those
types at the top, and test remote admin while you still have serial access:

```text
filter insert 0 type=anonreq,req,response,msg,path,ack action=forward
```

This only keeps the relay path open; nothing in the filter authenticates anyone. It does not stop
[dead pairs](#holding-back-requests-nobody-answers-dead-pairs): where that is on, a node that has not answered for hours
gets one login attempt per hour through that repeater.

## Limits and capacity

| Limit | Value |
|---|---|
| Rules | 32 (8 on boards with 64 KB of RAM or less); `CONFIG_ZEPHCORE_FILTER_MAX_RULES`, 2 to 32 |
| Channels in the store | 32 (8 on boards with 64 KB of RAM or less); `CONFIG_ZEPHCORE_FILTER_MAX_CHANNELS`, 2 to 32 |
| Advert limit | Any number of nodes, with a [small chance of a mix-up](#cutting-advert-noise-rate-limiter); 4 KB of memory (512 bytes, about 220 nodes per window, on boards with 64 KB of RAM or less), in 8 parts of `CONFIG_ZEPHCORE_FILTER_ADVERT_BUCKET_BYTES`, a power of two from 16 to 4096 |
| Dead pairs | 128 on every board; `CONFIG_ZEPHCORE_FILTER_DEADPAIR_SLOTS`, 16 to 1024 |
| Spam scorer | Not on boards with 64 KB of RAM or less, nor in builds with the MQTT uplink; `CONFIG_ZEPHCORE_FILTER_SPAM` |
| Channel name | 15 characters (bytes) |
| Sender / text pattern | 31 / 63 characters |
| One alternative of a pattern | 29 symbols (see [Pattern limits](#pattern-limits)) |
| Alternatives per pattern | 8 (`\|`-separated) |
| `region=` list | 31 characters, after names are resolved |
| `path=` chain | 4 entries of 1 to 4 bytes |
| `src=` list | 4 entries |
| Advert window | 0 to 720 hours (0 = off) |
| `prob=` / `throttle=` | 1 to 100 / 1 to 65535 seconds |
| Command | 184 characters after `filter ` (less over the mesh, see [above](#managing-the-repeater-remotely)) |
| Reply | 156 characters |

**Your build's capacity** is in the `filter` status line. A fresh small-RAM board shows:

```text
off; rules 0/8; chans 1/8; ratelimit advert 0h; cache 0; limiter 0; aborted 0
```

Boards with 64 KB of RAM or less are detected from the devicetree when the firmware is built. To change a capacity, set
it when building, for example `-DCONFIG_ZEPHCORE_FILTER_MAX_RULES=16`. Each rule costs 240 bytes of RAM, each channel
50, and each dead pair 14.

Flashing a smaller build over a larger configuration loads the rules and channels that fit. The rest is lost at
the next save, and a rule left with none of its channels matches nothing.

Pattern lengths count the **whole** pattern, every `|` and anchor included: `sender=` fits about four short exact
names (`^Alice$|^Bob$|^Carol$|^Dan$` is 27 of 31 characters) and `text=` about eight. Need more? Add a second
rule, or use one broader alternative such as `^Bot`. A pattern over a limit is **refused with an error**, never
silently shortened.

**What a rule is, and is not.** Rules match on *what a packet says*, not on who may send it: anyone can write any
sender name, and a channel key is shared by everyone who holds it. A `sender=`, `src=`, or `chan=` rule is a **policy**
that reduces noise, not authentication.

## Saving, power cuts and factory reset

The configuration is one file, `/lfs/repeater/jfilter`: every switch, the rules, the channels, the advert window, and
the scorer's mode and threshold. Counters, throttle state, the advert memory, the pairs, and what the scorer has learned
are not saved.

- **When.** About 3 seconds after the latest change; commands less than 3 seconds apart are saved together. A fresh node
  writes its starting configuration about 3 seconds after boot. `filter stats reset`, `filter ratelimit clear`,
  `filter deadpair clear`, `filter spam reset`, and commands that only show something write nothing.
- **Power cuts.** The file is replaced atomically, so a cut during a save leaves the previous version. A cut loses
  every change since the last save, which can be a whole pasted script. So does a `reboot` sent within about a second
  of the latest change: do not end a pasted script with it, but wait 3 seconds first.
- **Failed saves** (full or failing flash) are neither retried nor reported. The change stays in RAM until the next
  reboot. To retry without changing anything, set the advert window to its current value
  (`filter ratelimit advert <hours>`).
- **Damaged file.** A bad header or unknown version gives an empty filter: off, no rules, no channels, window 0. A
  damaged rule record keeps the rules before it, drops it and those after, and keeps the channels. A file cut short
  keeps the whole rules before the cut, and no channels if the cut is among the rules. A file that loads keeps its
  on/off state. When only the part for the newer settings is damaged, rules with `src=` or `rssi=` come back switched
  off, without that condition, and dead pairs and the scorer are off. A `forward` rule that comes back switched off no
  longer protects its packets from a broader drop rule below it. The file stays as it is until your next change (an
  upgrade writes what loaded to `jfilter`); add the missing rules again. There is no backup copy. Damage to the advert
  window or a channel can go unnoticed, so check `filter` and `filter chan list` as well.
- **Factory reset.** `erase` (USB only) wipes the file system and reboots. The repeater starts fresh: off, no
  rules, `Public` stored.

The format is in [DESIGN.md](../DESIGN.md) and `FilterCodec.h`.

## Upgrading and going back

**Upgrading keeps everything**, from every earlier release: rules and their order, which ones are switched off, channels
and keys, the advert window, and the on/off switch. There is nothing to do. <CHECK: the final upgrade runs from
1.18.2-f1, 1.18.2-f2, 1.18.3-f1, 1.19.0-f1, and 1.19.1-f1, power cuts included.> If the flash fails while the settings
are being moved, nothing is deleted, and the next boot tries again.

**Coming from ZephCore 1.19.1 or `1.19.1-zephcore-f1`**, two things change:

- **`filter on`, `filter off`, and `filter clear` used to act on ZephCore's filter and now act on this one.** The
  replies to `on` and `off` are the same as before, so check your scripts and notes: `filter on` switches your stored
  rules on, and `filter clear` deletes them.
- **The protection against unanswered requests**, which ZephCore's filter gave by default, now has to be switched on:
  `filter on`, then `filter deadpair on`.

**Going back** works like this:

| To | What you find there |
|---|---|
| `1.19.1-zephcore-f1` | Your rules, channels, and settings. Rules with `src=` or `rssi=` are switched off and have lost that condition: **do not switch them on there**, or they match far more than you meant. A `forward` rule among them no longer protects its packets from a broader drop rule below it. The dead-pair and scorer settings are not used. The command there is `jfilter`; `filter` is ZephCore's own filter, as you left it |
| `1.19.0-zephcore-f1` or `1.18.3-zephcore-f1` | A fresh filter: off, no rules, only `Public`. **Or old settings**, see below |
| `1.18.2-zephcore-f2` | An empty filter: off, no rules, no channels. **Or old settings**, see below |
| `1.18.2-zephcore-f1` | An empty filter that is **on**. **Or old settings**, see below |
| ZephCore | No filter from this fork. ZephCore's own works as before, with the settings it had |

**Old settings can come back** on a node that once ran a 1.18.2 release of this fork, and has run neither ZephCore
1.19.1 nor `1.19.1-zephcore-f1`, which replaced the old file. They are the rules, channels, and on/off switch as they
were when it left 1.18.2, so the filter may be on. Send `filter` and `filter list` after going back.

Coming back to this release finds the settings as you left them; changes made on another release are lost.
`1.19.1-zephcore-f1` is the exception, as it uses the same file: changes made there are kept, but the first one
removes what that release does not know, which is every `src=` and `rssi=` condition and the dead-pair and scorer
settings. Those rules stay switched off: put the condition back with `filter replace`.

## What the filter costs

- **Memory.** Compared with ZephCore's repeater, on or off: about <CHECK: 17> KB of RAM and <CHECK: 24> KB of flash on
  an nRF52, and <CHECK: 3> KB and <CHECK: 19> KB on a board with 64 KB of RAM. About 4 KB of the RAM is the spam
  scorer's, used even while it is off.
- **Decryption.** Group messages are decrypted only while the spam scorer is on, or an enabled rule can match them. A
  rule without `type=` can, so add one where it fits: `type=advert hops=[3,*]` needs no decryption, `hops=[3,*]` does.
  Every stored channel is then decrypted, `Public` included. Channels stay stored after their rules are deleted: delete
  those no rule needs (`filter chan del Public`).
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
| `filter` answers `Unknown command`, or a status starting `> on, pairs` or `> off, pairs` | The firmware is not this fork's repeater build (see [Getting the filter](#getting-the-filter)) |
| `filter dead`, `filter top`, or `filter status` answers `Err - usage: ...` | Those are commands of ZephCore's own filter, which is not in this firmware. Use `filter deadpair` |
| A counting rule on `req` or `anonreq` shows more hits than requests relayed, or requests pass less often than a `throttle=` allows | `filter deadpair` is on and holds back requests nobody answers, after the rules have counted them |
| `filter deadpair` is on and holds back nothing | It needs `filter on` too, and 8 unanswered requests over at least 2 hours. It starts again after every reboot |
| `filter spam` shows flagged messages but drops none | The mode is `shadow`, it is still warming up, or a rule decided those messages. Flags counted before the switch to `drop` stay in the count |
| The spam scorer scores nothing | Is the filter on? Is the channel stored? It only sees group text the repeater can decrypt |
| The spam scorer drops a real message | Add a `forward` rule for that channel or sender, or go back to `filter spam shadow`. See [What `drop` gets wrong](#what-drop-gets-wrong) |
| The advert limit holds back a node never seen before | It was mistaken for another one: see [Cutting advert noise](#cutting-advert-noise-rate-limiter) |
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
| Changes vanished after a reboot, or the filter is off again | Power was cut within about 3 seconds of the latest change, `reboot` was sent within about 1 second of it (a pasted script ending in `reboot` can lose all its changes), a save failed, or the file was damaged. See [Saving, power cuts and factory reset](#saving-power-cuts-and-factory-reset) |

## If you have used jhuebert's firmware

Commands and rules work the same, so a rule set from his firmware works here once the filter is on. Only the packet
filter is ported, up to his `v1.19.0-dev.6`. Differences you could notice:

- **The filter starts off**, where his starts on. A saved configuration keeps its state.
- **Errors say what is wrong**, where his now answer `Err - value`, `Err - usage`, and the like.
- **Inverted ranges are safe.** On his firmware, a rule with a range such as `hops=(3,2)`, and every rule after it, is
  gone after a reboot. Here it is kept, and never matches.
- **Storage:** one file, `/lfs/repeater/jfilter`, replaced atomically, instead of his `/fork_cfg`. Failed saves are not
  retried, and there is no backup copy. His files are not read: add the rules again.
- **Saving** counts 3 seconds from the latest change, where his counts from the first one.
- **`rssi=` can act 1 dB apart:** a reading of -100.5 dBm counts as -100 here, and as -101 there.
- **Airtime figures** (`air`) are lower for short packets on boards with an LR1110 or LR1121 radio, where his counts at
  least 200 ms per packet.
- **Capacity depends on the build**, and [not every build](#how-it-works) has the spam scorer.
- **The scorer's memory is always reserved**, where his is taken when it is switched on.

The full list is in [PARITY.md](../PARITY.md).

## Differences from jhuebert's guides

This page follows jhuebert's `FILTER.md`, `DEADPAIR.md`, and `SPAM.md` at commit `06cfe802`. Changes:

- **Removed:** features not ported (prebuilt firmware, chat bot, fleet replies, battery gate, his shared configuration
  file), history that never applied here (the `logonly` rename, the October 2026 format changes, two-pass evaluation,
  old config versions), the scorer's internals, and the unverified `meshcore_py` example.
- **Rewritten:** saving, limits, the config format, the dead-pair and scorer guides, now sections of this page, and two
  setups ("Cutting advert noise" and "Turning a rule off"), now pointers.
- **Added:** building, switching the filter on, capacity per board, cost, failed saves, damaged files, factory
  reset, upgrades, the per-alternative pattern limit, and the differences from his firmware.
- **Changed because the filter starts off:** `filter on` is a required quick-start step (optional in his), a
  fresh node's status line shows `off;`, and troubleshooting has a row for a filter that is off.
- **Examples:** command blocks have no `# comments` (pasted, they are refused), and replies are quoted as the
  repeater prints them.
- **Corrections** (his text, then the fact):
  - `^Alice$|^Bob$|^Carol$|^Dan$` is "28 of 31 characters": it is 27.
  - "What doesn't work" says `^(Alice|Bob)$` matches names ending with `Bot)`: it is `Bob)`.
  - Troubleshooting suggests `filter status`: there is no such command; the status is plain `filter`.
  - `set off` stops relaying: the command is `set repeat off`.
  - Bob is throttled with `sender="^bob"`: matching is case-sensitive, so `sender=^Bob`.
  - `hops=0` is traffic "originated here": it was heard straight from the sender.
  - Direct ACKs never reach a repeater: direct packets this repeater relays, ACKs included, pass the filter.
  - `hsize=3,4` compares full IDs: `hsize=3` does; without it a long `path=` ID is compared over the packet's ID
    size only, so `^A1B2C3` matches any 1-byte ID `A1`.
  - A `chan=` rule keeps remote admin reachable: admin traffic never uses a channel; forward its packet types.
  - "Flip the probe's action": no command changes only the action; write the rule again with `filter replace`.
  - `filter list` shows conditions "in evaluation order": in a fixed order.
  - Commands are limited to "about 180 characters": 184 after `filter `.
  - The scorer only sees `Public` and `#` channels: it sees every channel in the store, private ones included.
  - The scorer's 10-minute counts fade "smoothly": they round up at every message, so on a busy channel they hardly
    fade.
  - `filter stats` was listed twice in the command reference, and a link to an "Upgrading from earlier
    firmware" section pointed nowhere.
