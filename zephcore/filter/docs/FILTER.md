# Repeater packet filter: user guide

Choose which packets your repeater relays. You add, inspect, and remove rules with `filter` commands, over serial or
remotely as an admin.

This is a port of [jhuebert's
filter](https://github.com/jhuebert/MeshCore/blob/72694598ca5bb90a79f5fa2a563121faa7785c5e/FILTER.md), and this guide
follows his. The port is 100% AI-written: see [how it is tested](../README.md#testing).

**Everything is off at first.** `filter on` starts your rules. The rate limiter, the dead-pair backoff, and the spam
scorer also need their own command. `filter off` turns off all filters, [unlike in jhuebert's](#filter-on-and-filter-off).

**Quick navigation:** [Quick start](#quick-start) · [Common setups](#common-setups) · [Command
reference](#command-reference) · [Examples for every condition](#examples-for-every-condition) · [Writing sender/text
patterns](#writing-sendertext-patterns) · [Upgrading and going back](#upgrading-and-going-back) ·
[Troubleshooting](#troubleshooting)

## What it does

The filter decides whether the repeater **relays** a packet or drops it.

- Each rule is a list of conditions. A packet that meets **all** of them gets the rule's action.
- If no rule matches, the packet is relayed as usual.
- Rules on channel, sender, or text only work on messages the repeater can decrypt. The others work on every packet.
- Packets for the repeater itself are never filtered, so its own rules never lock you out.
- Next to the rules, there is an [advert rate limiter](#cutting-advert-noise-rate-limiter), a [dead-pair
  backoff](#dead-pair-backoff-unanswered-requests), and a [spam scorer](#spam-scorer).

Rules, channels, and settings survive reboots. Counters, and what the filter has learned, start again.

## Quick start

Silence one noisy channel, keeping everything else:

```text
filter add chan=#memes
filter on
filter stats
```

`filter stats` shows the hits climb as `#memes` traffic arrives. Rules are numbered from **0**, and the repeater prints
the number when it adds one. To undo, delete the rule by its number, here `filter del 0`.

## How rules work

### One rule = conditions ANDed together

```text
filter add chan=#test sender=^SpamBot$ text=^BEACON hops=[2,*]
```

This drops messages on `#test` **from** `SpamBot` **whose** text starts with `BEACON` **and** that have already hopped
at least twice:

| Channel | Sender | Text | Flood hops | This rule acts? |
|---|---|---|---|---|
| `#test` | `SpamBot` | `BEACON 123` | 2 | Yes |
| `#other` | `SpamBot` | `BEACON 123` | 2 | No, wrong channel |
| `#test` | `Alice` | `BEACON 123` | 2 | No, wrong sender |
| `#test` | `SpamBot` | `Hello` | 2 | No, wrong text |
| `#test` | `SpamBot` | `BEACON 123` | 1 | No, too few hops |

### Want "either/or"? Use two rules

```text
filter add chan=#test sender=^SpamBot$
filter add chan=#test text=^BEACON
```

Inside one `sender=` or `text=` pattern, `|` is the OR: see [Alternation](#alternation).

### Good to know

- Rules are checked **top to bottom**, and the first match decides. The rules after it are skipped.
- Rules drop by default. `action=forward` counts the packet and lets it through.
- **A rule without conditions matches everything.** `filter add` on its own, or `filter replace 0 action=drop`, stops
  the repeater relaying anything. `prob`, `throttle`, and `action` do not narrow a rule.
- A rule without `type=` applies to every packet type its other conditions allow, adverts included.
- `type`, `src`, `chan`, `hsize`, and `region` accept a comma-separated list, which means OR: `chan=#local,#weather`.
- Use each condition once per rule. If you repeat one, the last counts.
- A refused command (`Err - ...`) changes nothing.

## What you can match on

Separate conditions with spaces. Values with spaces go in double quotes: `text="^RX in place"`.

| Condition | Values | Matches |
|---|---|---|
| `type` | `advert`, `txt`, `data`, `msg`, ... (see [`type`](#type)) | Packet type. `txt` means **group text**, `data` **group data**, `msg` a direct message |
| `route` | `flood` or `direct` | How the packet travels |
| `hops` | interval | Flood hop count |
| `len` | interval | Payload size in bytes |
| `snr` | interval, dB | Signal-to-noise ratio at your repeater |
| `rssi` | interval, dBm | Signal strength at your repeater |
| `src` | 2 hex digits; up to 4 values | Start of the sender's public key, on `req`, `response`, `msg`, and `path` packets |
| `path` | `[^]HEX>HEX>...[$]` | Repeater IDs on the flood path |
| `hsize` | `1`, `2`, `3` | Path ID size, in bytes |
| `chan` | channel name(s) | Stored channel, proven by decryption |
| `chanhash` | 2 hex digits | On-air channel tag, no key needed |
| `region` | region name(s), `unscoped` | Flood region the packet arrived in |
| `sender` | pattern | Sender name in group text |
| `text` | pattern | Message text in group text |
| `prob` | `1` to `100` | The rule decides only that percentage of its matches |
| `throttle` | seconds, `1` to `65535` | One match every N seconds slips past, the rule decides the rest |
| `action` | `drop` (default) or `forward` | What to do on a match |

`hops`, `path`, and `region` never match direct packets.

### Interval syntax

Used by `hops`, `len`, `snr`, and `rssi`:

| You type | Meaning |
|---|---|
| `3` | exactly 3 |
| `[2,*]` | 2 or more (endpoints included) |
| `(2,5)` | more than 2 and less than 5 (endpoints excluded) |
| `[*,-4]` | -4 or less |

SNR is rounded to quarter dB, RSSI is in whole dBm.

## Channels, senders, and message text

### Channels

- `Public` is stored from the start.
- `#name` channels need no key. Write `chan=#memes` in a rule, and the channel is stored automatically.
- Private channels need a key first: `filter chan add <name> <psk-hex>`, with 32 or 64 hex digits.
- Names have at most 15 characters, without `,`, `=`, or `"`. Quote a name with spaces: `chan="two words"`.
- Names are not patterns: `chan=#test.*` does **not** mean "all test channels".
- If you delete the last channel a rule named, that rule matches nothing.
- Group messages on a direct route are not decrypted, so `chan=`, `sender=`, and `text=` cannot match them.

### Sender and text

Group messages look like `SenderName: message text`. `sender=` matches the name **without** the colon, and `text=` the
message **only**. Matching is **case-sensitive**, and anywhere in the field unless you anchor it:

| You want | Pattern | For `SpamBot: hello` |
|---|---|---|
| Name *contains* `SpamBot` | `sender=SpamBot` | Matches; also `MySpamBot2` |
| Name *starts with* `SpamBot` | `sender=^SpamBot` | Matches; also `SpamBot2` |
| Name is *exactly* `SpamBot` | `sender=^SpamBot$` | Matches; not `SpamBot2`, not `spambot` |

Anyone can send under any name, so these rules reduce noise. They are not security.

## Cutting advert noise (rate limiter)

Relays each node's flood advert at most once every N hours. Needs `filter on`.

```text
filter ratelimit advert 48
filter ratelimit
filter ratelimit clear
```

The first command sets the window, from 0 (off) to 720 hours. The second shows it, and the third forgets the history.

- By default, MeshCore repeaters flood an advert every 47 hours. A window of 48 relays about every second one, and one
  of 40 or less changes nothing for them.
- The window can be up to a seventh longer than you set: 48 hours means 48 to 55.
- Now and then it holds back a node it has never relayed. This is rare with fewer than 1,000 nodes.
- Boards with 64 KB of RAM or less limit up to about 220 nodes per window, and relay the adverts of any others.

## Dead-pair backoff (unanswered requests)

Holds back flood requests to a node that never answers. Needs `filter on`.

```text
filter deadpair on
filter deadpair status
filter deadpair clear
```

- After 8 unanswered requests from one node to another, over at least 2 hours, only one request per hour is relayed.
- One answer from the target sets it back to normal, if your repeater hears it.
- Only flood requests and logins are held back. Messages, adverts, and channels never are.
- Node IDs in requests are short, so two pairs can be mixed up. An answer to either frees both.
- After a reboot, it learns again.

This is ZephCore's own filter, adapted by jhuebert.

## Spam scorer

Scores group messages by how they are sent, not by what they say: repeated lines, bursts, and many new or random-looking
names. Needs `filter on`. Boards with 64 KB of RAM or less do not have it.

| Mode | Behaviour |
|---|---|
| `filter spam off` | Nothing is scored (default) |
| `filter spam shadow` | Messages are scored and counted, nothing is dropped |
| `filter spam drop` | As shadow, and flagged messages are not relayed |

```text
filter spam shadow
filter spam
filter spam reset
filter spam threshold 80
```

`filter spam` shows the counters, `reset` sets them to zero, and `threshold` sets the score from which a message is
flagged (80 by default).

**Run `shadow` for at least two weeks before `drop`**, and look at `flagged`: that is what `drop` would have discarded,
plus messages that a rule already decided. `drop` also discards genuine messages, such as:

- the same line sent by one person or bot 5 times in 15 minutes, or 10 times in 6 hours. After that, only about one copy
  in 6 hours gets through, for 7 days;
- a greeting that several newcomers share, such as "Hello, can anyone hear me?";
- the first message of new names that look random, such as `HeltecV3`;
- the first message of newcomers, from the sixth in 10 minutes on. On a busy channel, they can even be hours apart;
- everything after a person's 31st message in 10 minutes;
- the first message of regulars, about every 14 days, or after a reboot followed by a quiet night.

To exempt someone, add a `forward` rule:

```text
filter add chan=#test sender=^WeatherBot$ action=forward
```

After a reboot, or when you switch the filter or the scorer on, it warms up for 6 hours or until it has learned 128
names, and drops nothing. Send `filter spam reset` after that, as the first counts mean little. It only sees channels in
the store. Scoring details are in jhuebert's
[SPAM.md](https://github.com/jhuebert/MeshCore/blob/72694598ca5bb90a79f5fa2a563121faa7785c5e/SPAM.md).

## Command reference

`jfilter`, the command of `1.19.1-zephcore-f1`, works too.

| Command | Effect |
|---|---|
| `filter` | Status line |
| `filter on` / `filter off` | `on` turns on your rules and any other filter you have set. `off` turns off all filters. Your rules and settings are kept |
| `filter add <cond>=<val> ...` | Add a rule at the end |
| `filter insert <idx> <cond>=<val> ...` | Add a rule at index `<idx>`; the rules from there on shift up one |
| `filter replace <idx> <cond>=<val> ...` | Overwrite rule `<idx>`. Repeat every condition you want to keep |
| `filter list [<start-idx>]` | One line per rule |
| `filter get <idx>` | One rule with its counters |
| `filter enable <idx>` / `filter disable <idx>` | Toggle a single rule |
| `filter enable all` | Enable every rule, and turn the filter on |
| `filter move <from> <to>` | Move a rule to index `<to>` |
| `filter del <idx>` | Delete a rule; later rules shift down one |
| `filter clear` | Delete all rules (channels and settings are kept) |
| `filter stats` | Hits per rule, and airtime saved |
| `filter stats reset` | Zero these counters, and those of the dead-pair backoff |
| `filter chan` / `filter chan list [<start-idx>]` | List the stored channels |
| `filter chan add <name> [<psk-hex>]` | Add a channel; the key is optional for `#` names |
| `filter chan del <name>` | Remove a channel |
| `filter ratelimit` | Show the advert window |
| `filter ratelimit advert <hours>` | Set the window (0 to 720; 0 = off) |
| `filter ratelimit clear` | Forget the advert history |
| `filter deadpair` / `filter deadpair status` | Dead-pair status |
| `filter deadpair on` / `filter deadpair off` | Enable or disable the backoff |
| `filter deadpair clear` | Forget all pairs, and zero the counters |
| `filter spam` | Spam scorer status |
| `filter spam off` / `filter spam shadow` / `filter spam drop` | Set the mode |
| `filter spam threshold <1-100>` | Set the threshold (default 80) |
| `filter spam reset` | Zero the counters |

### `filter on` and `filter off`

This is different from jhuebert's filter. We changed it so that `filter off` turns off all filters:

| Command | jhuebert's | Ours |
|---|---|---|
| `filter off` | Turns off your rules | Turns off all filters |
| `filter on` | Turns on your rules | Turns on your rules, and any other filter you have set |
| `filter enable all` | Enables every rule, and turns on your rules | Enables every rule, and does the same as `filter on` |
| `filter ratelimit advert <hours>` | Works with or without `filter on` | Needs `filter on` |
| `filter deadpair on` | Works with or without `filter on` | Needs `filter on` |
| `filter spam shadow` / `filter spam drop` | Works with or without `filter on` | Needs `filter on` |

`filter off` keeps your rules and settings, so `filter on` brings everything back.

### Reading the replies

| Command | Reply | Meaning |
|---|---|---|
| `filter` | `on; rules 1/32; chans 2/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0` | Filter on; 1 of 32 rules, 2 of 32 channels; advert window, adverts remembered, adverts held back; patterns that gave up |
| `filter list` | `0: drop type=advert` | Index, action, and conditions |
| `filter list` | `2: disabled drop chan=#test sender=^Bob` | A disabled rule |
| `filter get 0` | `drop chan=#test sender=^Bob throttle=60 hits=5 pass=12 air=2s` | 5 dropped, 12 let through by `throttle`, 2 seconds of airtime saved |
| `filter stats` | `lim:118 abort:0 air:214s:36%; hits: 0:42` | 118 adverts held back, no pattern gave up, 214 seconds (36%) of airtime saved, 42 hits for rule 0 |
| `filter chan` | `0:Public:11 1:#memes:1F` | Index, name, and tag of each channel |
| `filter deadpair` | `on; pairs 3/128; dead 1; refused req 4 anon 0; probes 2; timed out 1` | 3 pairs known, 1 dead; 4 requests and 0 logins held back, 2 let through as a test; 1 pair forgotten |
| `filter spam` | `spam shadow; threshold 80; scored 412; flagged 3; dropped 0; warmed up` | 412 messages scored, 3 flagged, none dropped |

- A list that ends with `...` goes on: send `filter list` with the next index. `filter chan` ends with `next=N` instead:
  send `filter chan list N`.
- A rule that ends with `..` is too long for its line: `filter get <idx>` shows more.
- To type a listed `forward` rule again, leave `forward` out and add `action=forward`.
- `filter deadpair` and `filter spam` only show their own setting. They can say `on` or `warmed up` while the filter is
  off and they do nothing: check `filter` too.
- Airtime is an estimate, and an upper bound.

## Common setups

### Silencing one channel on a shared repeater

```text
filter add chan=#memes
```

### Keeping local traffic local (hop-count gating)

Drops what has already hopped twice or more:

```text
filter add chan=#wardriving hops=[2,*]
```

### Blocking a bot by name

```text
filter add chan=#local,#weather sender=^BotName$
```

Or match the sender **and** the text:

```text
filter add chan=#local sender=^BotName$ text="^RX in place"
```

### Slowing one sender down instead of muting them

One message per minute gets through:

```text
filter add chan=#test sender=^Bob$ throttle=60
```

### Slowing down a node that polls too often

One request per hour gets through from keys that start with `A7`, about one node in 256:

```text
filter add type=req src=A7 throttle=3600
```

### Isolating one upstream repeater

Drops anything whose flood path *starts* with this repeater:

```text
filter add route=flood path=^A1B2C3
```

Or only the adverts it relayed first:

```text
filter add type=advert route=flood path=^A1B2C3
```

Use `path=A1B2C3$` for the *most recent* relay. On packets with 1-byte IDs, only `A1` is compared: see [`path`](#path).

### Keeping unwanted regions off a channel

```text
filter add chan=#mychan region=Foo
```

To drop messages without a region instead, which is nearly all of them on many meshes:

```text
filter add chan=#mychan region=unscoped
```

### Allowlist within a channel (let one sender through)

The exception goes above the drop:

```text
filter add chan=#foo sender=^Alice$ action=forward
filter add chan=#foo
```

Is the drop already rule 0? Insert the exception above it:

```text
filter insert 0 chan=#foo sender=^Alice$ action=forward
```

### Changing a rule in place

```text
filter replace 2 chan=#test sender=^Bob$ throttle=60
```

### Turning a rule off temporarily

```text
filter disable 2
filter enable 2
```

The second command switches it back on.

## Examples for every condition

Each of these **drops** what it matches. Add `action=forward` to only count.

### `type`

| Command | What matches |
|---|---|
| `filter add type=advert` | Adverts |
| `filter add type=txt` | Group text on any channel, without needing its key |
| `filter add type=data` | Group data |
| `filter add type=msg` | Direct (1:1) text messages |
| `filter add type=req` | Requests |
| `filter add type=response` | Responses to requests |
| `filter add type=anonreq` | Anonymous requests, such as logins |
| `filter add type=ack` | ACKs |
| `filter add type=path` | Returned paths |
| `filter add type=trace` | Path traces |
| `filter add type=control` | Control and discovery packets |
| `filter add type=raw` | Raw custom packets |
| `filter add type=multipart` | Parts of a multi-packet set |
| `filter add type=txt,data snr=[*,-8.5]` | (Group text OR group data) AND weak signal |

`type=any` is the same as no `type`. `trace`, `control`, `raw`, and `multipart` only match on a direct route.

`req`, `response`, `anonreq`, and `msg` are encrypted end to end, so `chan=`, `sender=`, and `text=` cannot match them.

### `route`

| Command | What matches |
|---|---|
| `filter add route=flood` | Flood traffic |
| `filter add route=direct` | Direct-routed traffic, which is not the same as private messages |
| `filter add route=flood len=[180,*]` | Flood traffic AND large payloads |

### `hops`

| Command | What matches |
|---|---|
| `filter add hops=0` | Flood traffic heard straight from its sender |
| `filter add hops=3` | Exactly 3 flood hops |
| `filter add chan=#wardriving hops=[2,*]` | `#wardriving` AND at least 2 hops |
| `filter add hops=(2,5)` | 3 or 4 hops |

### `len`

Payload size in bytes, at most 184. It is not the number of characters.

| Command | What matches |
|---|---|
| `filter add len=100` | Exactly 100 payload bytes |
| `filter add len=[180,*]` | 180 bytes or more |
| `filter add type=txt len=[*,80]` | Group text AND at most 80 payload bytes |

### `snr`

| Command | What matches |
|---|---|
| `filter add snr=[*,-8.5]` | -8.5 dB or weaker |
| `filter add snr=(-8.5,0]` | Stronger than -8.5, up to 0 dB |
| `filter add type=advert snr=[5,*]` | Adverts AND strong signal |

### `rssi`

| Command | What matches |
|---|---|
| `filter add rssi=[*,-110]` | -110 dBm or weaker |
| `filter add rssi=-50` | -50 dBm |
| `filter add type=advert rssi=[-80,-50]` | Adverts AND between -80 and -50 dBm |

### `src`

| Command | What matches |
|---|---|
| `filter add src=A7` | Requests, responses, direct messages, and returned paths from keys starting with `A7` |
| `filter add type=req,response src=A7,11` | Requests or responses from keys starting with `A7` or `11` |

It never matches adverts, group messages, ACKs, or logins. About one node in 256 shares each value.

### `path`

Repeater ID prefixes of 2, 4, 6, or 8 hex digits, up to four chained with `>`. `^` anchors the first entry, `$` the
last.

| Command | What matches on a flood path |
|---|---|
| `filter add path=A1` | An entry starting with `A1`, anywhere |
| `filter add path=^A1` | First entry starts with `A1` |
| `filter add path=A1$` | Last (most recent) entry starts with `A1` |
| `filter add path=A1>B2` | `A1` immediately followed by `B2`, anywhere |
| `filter add path=^A1>B2$` | Exactly two entries: `A1`, then `B2` |

Packets carry 1, 2, or 3 bytes of each ID, and only those are compared: `^A1B2C3` matches any 1-byte ID `A1`. Add
`hsize=3` to compare all three.

### `hsize`

| Command | What matches |
|---|---|
| `filter add hsize=1` | Packets with 1-byte path IDs |
| `filter add hsize=1,2` | 1-byte OR 2-byte path IDs |

### `chan`

| Command | What matches |
|---|---|
| `filter add chan=Public` | Traffic on `Public` |
| `filter add chan=#noisy` | Traffic on `#noisy` |
| `filter add chan=#local,#weather` | Traffic on either channel |
| `filter add chan=#test sender=^Bob$ text=^BEACON` | `#test` AND sender exactly `Bob` AND text starts with `BEACON` |

`chan` alone also matches group data.

### `chanhash`

For a channel whose key you don't have. Other channels with the same tag are caught too.

| Command | What matches |
|---|---|
| `filter add chanhash=7A` | Group traffic with channel tag `7A` |
| `filter add type=txt chanhash=7A` | Group text AND tag `7A` |

### `region`

The regions must exist on the repeater: see [region filtering](../../../docs/CLI_commands.md#region-filtering).

| Command | What matches |
|---|---|
| `filter add region=unscoped` | Flood traffic without a region |
| `filter add region=Foo` | Flood traffic arriving in `Foo` |
| `filter add region=Foo,Bar` | Flood traffic arriving in either region |
| `filter add chan=#local region=Foo,unscoped` | `#local` AND (region `Foo` OR no region) |

`region=*` means **unscoped only**, not "every region".

### `sender`

| Command | What matches |
|---|---|
| `filter add sender=SpamBot` | Name *contains* `SpamBot` |
| `filter add sender=^SpamBot$` | Name is exactly `SpamBot` |
| `filter add chan=#test sender=^Bot[0-9]+$` | `#test` AND names like `Bot1`, `Bot42` |
| `filter add sender="^Test Bot$"` | Name exactly `Test Bot`, with the space |
| `filter add sender=^Alice$\|^Bob$` | Name is exactly `Alice` **or** `Bob` |

Without `chan`, `sender` and `text` apply to every stored channel.

### `text`

| Command | What matches |
|---|---|
| `filter add text=BEACON` | Text contains `BEACON` |
| `filter add text=^BEACON` | Text starts with `BEACON` |
| `filter add text=^BEACON$` | Text is exactly `BEACON` |
| `filter add text="^RX in place"` | Text starts with that phrase |
| `filter add chan=#test text=^ID:\s*\d\d\d$` | `#test` AND `ID:` and three digits, such as `ID: 042` |
| `filter add text=^PING$\|^PONG$` | Text is exactly `PING` **or** `PONG` |

### `prob`

The rule decides only about N% of its matches. The rest go on to the next rule. Copies of the same packet get the same
result.

| Command | Effect |
|---|---|
| `filter add chan=#chat sender=^Bot prob=50` | Halve the bot's traffic on `#chat` |
| `filter add chan=#auction prob=70` | Drop about 70% of a busy channel |

### `throttle`

One match every N seconds slips past the rule and goes on to the next one. The rule decides all others.

| Command | Effect |
|---|---|
| `filter add chan=#test sender=^Bob$ throttle=60` | At most one of Bob's messages per minute |
| `filter add type=data throttle=600` | One group data packet per 10 minutes |
| `filter add chan=#test sender=^Bob$ action=forward throttle=60` | Only count what the `drop` version would catch |

**One budget per rule:** `chan=#test throttle=60` without `sender=` allows the whole *channel* one message per minute.

## Trying a rule before enforcing it (shadow mode)

With `action=forward`, matching packets are **counted but still relayed**:

```text
filter add chan=#test action=forward
filter stats
```

Happy with the count? Make it drop, using the number you got when you added it. `replace` overwrites that rule:

```text
filter replace 0 chan=#test
```

- The count does not show which messages matched.
- To preview a drop rule you already have, insert the `forward` rule right above it, and delete it afterwards. While it
  is there, the drop never fires.
- A `forward` rule also exempts its packets from the spam scorer, but not from the rate limiter or the dead-pair
  backoff.

## Managing the repeater remotely

Log in to the repeater with the admin password, then send `filter ...` commands as CLI messages. Keep them under 160
characters: a longer one can be cut short, and what is left still runs.

**Keeping remote admin reachable.** Your own rules never block logging in to this repeater. A broad drop rule on a
repeater **between** your app and this one can. On that repeater, put this rule on top first, and test it while you
still have serial access:

```text
filter insert 0 type=anonreq,req,response,msg,path,ack action=forward
```

## Limits and good-to-knows

| Limit | Value |
|---|---|
| Rules | 32 (8 on boards with 64 KB of RAM or less) |
| Channels in the store | 32 (8 on boards with 64 KB of RAM or less) |
| Channel name | 15 characters |
| Sender pattern | 31 characters |
| Text pattern | 63 characters |
| One pattern, or each part between `\|` | 29 symbols |
| Alternatives per pattern | 8 (`\|`-separated) |
| Advert window | 0 to 720 hours |
| Dead-pair table | 128 pairs |

- **Changes are saved about 3 seconds after your last command**, or when you send `reboot`. Cut the power sooner, and
  you lose everything since the last save, which can be a whole pasted script.
- A failed save, on a full flash for example, gives no message. The change is gone after the next reboot.
- From a damaged file, the repeater keeps the rules before the damage, or starts with everything off.
- `erase` (USB only) wipes the filter along with everything else.
- Add `type=` where it fits: `type=advert hops=[3,*]` saves decrypting messages that `hops=[3,*]` has to read.

## Upgrading and going back

**Upgrading keeps your rules, channels, and settings**, from every earlier release of this fork. The exception is a node
that went from a 1.18.2 release to ZephCore 1.19.1 or 1.19.2, and then here: its filter starts empty.

- **From ZephCore 1.19.1 or later, or `1.19.1-zephcore-f1`:** `filter` used to control ZephCore's own filter, which is
  not in this firmware. Now `filter on` switches your stored rules on, and `filter clear` deletes them. ZephCore held
  back unanswered requests by default: here, send `filter on`, then `filter deadpair on`.
- **From `1.19.2-zephcore-f1`:** there, the rate limiter, dead pairs, and the spam scorer worked with the filter off. Now
  they need `filter on`, which also turns on your rules. Check them with `filter list`, and send `filter disable <idx>`
  for any you don't want.
- **From `1.18.2-zephcore-f1`:** the filter may already be on. Send `filter` to check.

| Going back to | What you get |
|---|---|
| ZephCore | ZephCore's own filter, with the settings it had |
| `1.19.2-zephcore-f1` | Everything, but there `filter off` only turns off your rules |
| `1.19.1-zephcore-f2` | Everything |
| `1.19.1-zephcore-f1` | Your rules, channels, and settings; the command is `jfilter`. Rules with `src=` or `rssi=` are switched off and have lost that condition: **do not switch them on there**, or they match far too much |
| Older releases of this fork | An empty filter. If the node once ran a 1.18.2 release, the rules it had then can come back, and the filter may be on: send `filter` and `filter list` |

Back on this release, your settings are as you left them. If you changed any in `1.19.1-zephcore-f1`, the change is
kept, but the dead-pair and spam settings are gone, and rules that had `src=` or `rssi=` stay switched off without that
condition. Delete those before you send `filter enable all`, which switches them on too.

## Writing sender/text patterns

`sender=` and `text=` use a small pattern language, **TinyRegex**. It is *not* JavaScript, Python, or PCRE regex.

### Rules of thumb

1. Type the pattern as-is: `sender=^Bot$`, **not** `sender=/^Bot$/i`.
2. Use `.*` for "anything", not a shell-style `*`.
3. There are **no groups, counted repeats, or flags**.

### Supported syntax

| Syntax | Meaning | Example | Matches / does not match |
|---|---|---|---|
| Ordinary characters | Literal, case-sensitive | `Bot` | Matches `MyBot2`; not `bot` |
| `^` at pattern start | Start of the field | `^Bot` | Matches `Bot2`; not `MyBot` |
| `$` at pattern end | End of the field | `Bot$` | Matches `MyBot`; not `Bot2` |
| `.` | Any one byte | `^B.t$` | Matches `Bot`, `B7t`; not `Bt` |
| `*` | Zero or more of the previous item | `^ab*c$` | Matches `ac`, `abc`, `abbbc` |
| `+` | One or more of the previous item | `^Bot\d+$` | Matches `Bot1`, `Bot42`; not `Bot` |
| `?` | Zero or one of the previous item | `^colou?r$` | Matches `color`, `colour` |
| `[abc]` | One character from the set | `^Bot[ABC]$` | Matches `BotA`, `BotB`, `BotC` |
| `[a-z]` | One character in a range | `^[A-Z][0-9]$` | Matches `A7`; not `a7` |
| `[^abc]` | One character *not* in the set | `^[^0-9]+$` | Matches `abc`; not `abc2` |
| `\d` | A digit | `^\d\d$` | Matches `42`; not `4` |
| `\w` | Letter, digit, or underscore | `^\w+$` | Matches `Bot_42`; not `Bot-42` |
| `\s` | Any whitespace | `^RX\s+OK$` | Matches `RX OK` |
| `\.` (escaped punctuation) | The literal character | `^v1\.2$` | Matches `v1.2`; not `v1x2` |
| `A\|B` | Either alternative (up to 8) | `^Alice$\|^Bob$` | Matches `Alice` or `Bob`; not `Alice2` |

### Alternation

```text
filter add chan=#test sender=^BotA$|^WeatherBot$
```

- **Anchors belong to their own alternative.** `^Alice|Bob$` means *starts with Alice* **or** *ends with Bob*.
- **There are no groups.** Write `^Alice$|^Bob$`, not `^(Alice|Bob)$`.
- **A literal pipe needs an escape:** `text=a\|b` matches `a|b`.

### What doesn't work

| You might try | What happens | Do this instead |
|---|---|---|
| Groups: `^(Alice\|Bob)$` | Matches neither Alice nor Bob | `^Alice$\|^Bob$` |
| Shell-style `*`: `*Bot` | Accepted, but matches nothing | `Bot` |
| Anchor in the middle: `A^B` | Accepted, but matches nothing | `^A.*B$` |
| Counted repeat: `\d{3}` | Matches a digit and the text `{3}` | `\d\d\d` |
| Case-insensitive: `/i`, `(?i)` | Accepted, but does not match | `^[Bb][Oo][Tt]$` |
| Word boundary: `\b` | Matches the letter `b` | `" BOT "`, with the spaces |
| `\n`, `\t` | Match the letters `n`, `t` | `\s` |

### Recipe table

| Goal | Pattern |
|---|---|
| Ends with `BEACON` | `BEACON$` |
| Exactly three digits | `^\d\d\d$` |
| Two to four digits | `^\d\d\d?\d?$` |
| Literal brackets | `^\[TEST\]$` |
| Letters, digits, and `_` only | `^[A-Za-z0-9_]+$` |
| `RX` followed later by `OK` | `RX.*OK` |

- Don't start a pattern with `.*`: `BEACON` matches the same as `.*BEACON`, and is much faster.
- Double quotes only keep spaces inside a value, and backslashes pass through untouched. Don't double them.
- Emoji and accented letters work (`sender=^John😀$`), but count as several bytes: `.` does not match a whole one, and
  they use up more of the pattern length.
- `filter get <idx>` shows what the repeater stored.

## Troubleshooting

| Symptom | Check |
|---|---|
| Nothing gets any hits | Is the filter on? The `filter` status line starts with `on` or `off` |
| One rule gets no hits | Is it enabled? Did an earlier rule match first? |
| Sender/text never matches | Is the channel stored? Is it group text? Right field (sender without colon, text without name), right case? |
| Matches too broadly | Add `^`/`$` anchors. `sender=Bot` also matches `MyBot2` |
| Message still arrives despite a matching rule | Another repeater can still deliver it. This one only controls its own relaying |
| `Unknown command` | Firmware without this filter: check with `ver` |
| `filter` answers `> on, pairs` or `> off, pairs` | That is ZephCore's own filter. On `1.19.1-zephcore-f1`, use `jfilter` |
| `Err - expected key=value, got '...'` | A value with spaces needs double quotes |
| `Err - bad/long sender regex` or `text regex` | Pattern too long (see [Limits](#limits-and-good-to-knows)) or broken, such as a `[` without `]` |
| `Err - rule list full` or `Err - chan store full` | Delete a rule or a channel |
| `aborted` counter grows | A pattern is too complex. It does not match when it gives up: simplify it |
| `filter deadpair` holds back nothing | It needs `filter on` too, and 8 unanswered requests over at least 2 hours since the last reboot |
| `filter spam` flags but drops nothing | The mode is `shadow`, it is warming up, or a rule decided those messages |
| Changes vanished after a reboot | The power was cut within 3 seconds of the last command, or the save failed |

Differences from jhuebert's firmware are listed in [PARITY.md](../PARITY.md).
