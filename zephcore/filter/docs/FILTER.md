# Packet filter guide

This firmware lets your repeater choose what it relays. It has four filters:

| Filter | What it does | Command |
|---|---|---|
| [Rules](#rules) | Drops packets by channel, sender, text, type, hops, signal, region, and more | `filter add` |
| [Advert limit](#advert-limit) | Relays each node's advert only once every so many hours | `filter ratelimit advert` |
| [Dead pairs](#dead-pairs) | Holds back requests to nodes that never answer | `filter deadpair on` |
| [Spam scorer](#spam-scorer) | Spots message floods by how the messages are sent | `filter spam` |

**Everything is off at first, and nothing happens until you send `filter on`.** You can send commands over serial or
[remotely as an admin](#remote-use). Your rules and settings survive a reboot.

The filters only decide what your repeater passes on. They never block logins or commands to the repeater itself, and
another repeater can still deliver a packet that yours dropped.

This is a port of [jhuebert's
filter](https://github.com/jhuebert/MeshCore/blob/06cfe8023bbf0e47cd45ae70303ea342d15d43ca/FILTER.md), and this guide is
adapted from his. The port is 100% AI-written: see [how it is tested](../README.md#testing).

**Jump to:** [Quick start](#quick-start) · [Common setups](#common-setups) · [All commands](#all-commands) ·
[Conditions](#conditions) · [Text patterns](#text-patterns) · [Limits](#limits) · [Upgrading and going
back](#upgrading-and-going-back) · [Troubleshooting](#troubleshooting)

## Quick start

Say you want to stop relaying a noisy channel, `#memes`. Start with a rule that only counts:

```text
filter add chan=#memes action=forward
filter on
filter stats
```

`filter stats` ends in something like `hits: 0:3`, which means that rule 0 has matched 3 messages. They were still
relayed. The count does not show which messages they were, so make sure the rule is as narrow as you want it. Then make
it drop:

```text
filter replace 0 chan=#memes
```

Rules are numbered from 0, and the repeater tells you the number when you add one. Use that number here, as `replace`
overwrites whatever rule has it.

To undo this, `filter del 0` deletes the rule. `filter off` switches everything off and keeps your rules.

## Rules

A rule has one or more conditions, and a packet has to meet **all** of them:

```text
filter add chan=#test sender=^SpamBot$ text=^BEACON hops=[2,*]
```

This drops messages on `#test` that come from `SpamBot`, start with `BEACON`, and have already passed at least two
repeaters. If you want "either/or" instead, add two rules:

```text
filter add chan=#test sender=^SpamBot$
filter add chan=#test text=^BEACON
```

You can use [these conditions](#conditions). A few things to know:

- **The first match decides.** Rules are checked from top to bottom, and the ones after a match are skipped. A packet
  that matches no rule is relayed as usual.
- **Rules drop unless you add `action=forward`.** A `forward` rule counts the packet and lets it through, past the rules
  below it and the spam scorer. The advert limit and dead pairs still apply.
- **A rule without conditions matches everything.** `filter add` on its own, or `filter replace 0 action=drop`, stops
  your repeater relaying anything at all. `prob`, `throttle`, and `action` do not narrow a rule: `filter add
  throttle=60` lets one packet per minute through, of any kind, and drops the rest.
- **A rule without `type=` covers every kind of packet** its other conditions allow, adverts included.
- **Commas mean "or"** in `type`, `src`, `chan`, `hsize`, and `region`: `chan=#local,#weather`. For `sender` and `text`,
  use [`|`](#either-or) instead.
- **Use each condition once per rule.** If you repeat one, only the last counts.
- **Put values with spaces in double quotes:** `text="^RX in place"`.
- **A command with a mistake changes nothing.** The reply starts with `Err` and says why.
- **Rules cut noise, they are not security.** Anyone can send under any name, and everybody with a channel's key can
  post on it.

### Trying a rule first

Add `action=forward` to see what a rule would catch without dropping anything, and read the count with `filter stats` or
`filter get <number>`. When you are happy, send `filter replace <number>` with the same conditions and without
`action=forward`.

If you already have the drop rule, put the counting one right above it with `filter insert`. Delete it when you are
done: as long as it is there, the drop rule below it never acts.

## Common setups

Send `filter on` once for any of these to work.

**Stop relaying a channel:**

```text
filter add chan=#memes
```

**Keep a channel local.** This relays `#wardriving` only when it has passed no more than one repeater:

```text
filter add chan=#wardriving hops=[2,*]
```

**Block a bot by name,** here on two channels:

```text
filter add chan=#local,#weather sender=^BotName$
```

Without `^` and `$`, this matches any name that contains `BotName`. To drop only some of its messages, add their text:

```text
filter add chan=#local sender=^BotName$ text="^RX in place"
```

**Slow someone down instead of muting them.** This lets through one of Bob's messages per minute:

```text
filter add chan=#test sender=^Bob$ throttle=60
```

**Slow down a node that keeps polling.** If its public key starts with `A7`, this relays one request per hour:

```text
filter add type=req src=A7 throttle=3600
```

About one node in 256 shares those two digits, and they all share that one request. If nobody answers the requests,
[dead pairs](#dead-pairs) does this for you.

**Let only one person through on a channel.** The exception has to come first:

```text
filter add chan=#foo sender=^Alice$ action=forward
filter add chan=#foo
```

If the drop rule is already there as rule 0, put the exception above it:

```text
filter insert 0 chan=#foo sender=^Alice$ action=forward
```

**Drop what comes through one repeater**, here everything that a repeater whose ID starts with `A1B2C3` was the first to
relay:

```text
filter add route=flood path=^A1B2C3
```

To drop only the adverts among them, add `type=advert`. Many packets carry only one byte of each repeater's ID, so this
also catches other repeaters that start with `A1`. See [`path`](#path).

**Keep a region off a channel.** This drops messages from region `Foo`:

```text
filter add chan=#mychan region=Foo
```

To drop messages that have no region, use `region=unscoped` instead. On many meshes, that is nearly all of them.

## Advert limit

Every node announces itself with adverts, and each one floods the mesh. With this limit, your repeater relays each
node's advert once, then holds back the rest until the time you set has passed:

```text
filter ratelimit advert 48
filter ratelimit
filter ratelimit clear
```

The first command sets the time in hours, up to 720, and 0 switches the limit off. The second shows it (`ratelimit
advert 48h; cache 1`), and the third forgets which nodes were relayed.

- **Choosing a time.** MeshCore repeaters flood an advert every 47 hours by default. With 48 you relay about every
  second one. A limit of 40 hours or less does nothing against these.
- **It can take a little longer than you set,** by up to a seventh. With 48, that is between 48 and 55 hours.
- **Now and then it holds back a node it has never relayed,** because it mistook it for another. This is rare unless
  your repeater hears 1,000 nodes or more, or they advertise very often.
- **Small boards** (64 KB of RAM or less) limit about 220 nodes at a time. Adverts from any others are relayed as if
  there were no limit.
- **It starts again** after a reboot, or when you change the time: every node's next advert is relayed.
- **Only flood adverts count.** A rule that drops an advert comes first.

## Dead pairs

Some apps and scripts keep asking a node that is gone or never answers, sometimes for days, and every request floods the
mesh. This filter notices them and holds most of them back:

```text
filter deadpair on
filter deadpair
filter deadpair clear
filter deadpair off
```

The second command shows how it is doing:

```text
on; pairs 3/128; dead 1; refused req 4 anon 0; probes 2; timed out 1
```

A *pair* is one node asking another. Here the repeater remembers 3 of at most 128 pairs, and 1 is dead. It has held back
4 requests and no logins (`anon`), let 2 through to test a dead pair, and forgotten 1 pair. `filter deadpair clear`
forgets all pairs and sets the counts to zero.

- **A pair is dead** after 8 requests in a row without an answer, over at least 2 hours. From then on, only one request
  per hour gets through.
- **One answer brings it back at once,** as long as your repeater hears it: a response, a returned path, or a direct
  message to the node that asked.
- **Only flood requests and logins are held back.** Messages, adverts, channels, direct traffic, and requests to your
  own repeater never are.
- **A node that comes back** after a long silence can take up to an hour to be reachable through your repeater.
- **Two pairs can be mixed up,** as requests carry only a small part of each node's ID. An answer to one then brings
  back both.
- **It starts again after a reboot,** and needs at least 2 hours to learn. Pairs it has not heard for 7 days are
  forgotten.

These numbers are fixed. For a node you already know about, use [a rule](#common-setups).

## Spam scorer

The spam scorer looks at how channel messages are sent, not at what they say: bursts, the same line over and over, or
lots of new or random-looking names at once. Every message gets a score from 0 to 100, and those that reach the
threshold are flagged.

| Command | What it does |
|---|---|
| `filter spam shadow` | Counts flagged messages, drops nothing |
| `filter spam drop` | Drops flagged messages |
| `filter spam off` | Switches the scorer off |
| `filter spam` | Shows the counts |
| `filter spam reset` | Sets the counts to zero |
| `filter spam threshold 80` | Sets the threshold, from 1 to 100. 80 is the default |

> **Use `shadow` for at least two weeks before you try `drop`.** `drop` also discards some genuine messages.

### Setting it up

1. If you have bots, exempt them with a `forward` rule, for one sender or a whole channel:

   ```text
   filter add chan=Public sender=^WeatherBot$ action=forward
   filter add chan=#bots action=forward
   ```

2. Send `filter on`, then `filter spam shadow`.
3. After 6 hours, send `filter spam reset`. Until then the scorer is warming up and everybody looks new, so the first
   counts mean little.
4. Check `filter spam` now and then:

   ```text
   spam shadow; threshold 80; scored 412; flagged 3; dropped 0; warmed up
   ```

   `flagged` is what `drop` would have discarded, plus flagged messages that a rule had already decided, such as those
   from your bots. It does not say which messages they were, but if there was no spam in that time, they were genuine.
5. If you can live with that number, send `filter spam drop`. If people then miss messages, go back to `filter spam
   shadow`.

### What `drop` gets wrong

These genuine messages can be dropped:

- **A bot that repeats itself:** the fifth identical answer in 15 minutes, or the tenth in 6 hours (one every 40 minutes
  or more often). After that, only about one copy in 6 hours gets through, for 7 days.
- **The same line to several people,** from the fifth copy in 15 minutes, and then as for a bot. A different name in
  front (`@[Anna]`) does not make it a different line.
- **A greeting that newcomers share,** such as "Hello, can anyone hear me?", from the third newcomer on.
- **New names that look random,** such as `HeltecV3`, `iPhone12`, or `KD9XYZ12`: their first message, from the second
  such name on.
- **Many newcomers at once:** the first message of each newcomer from the sixth in 10 minutes on. If they all reach you
  through the same repeater and the channel is busy, with more than about one message every 2 minutes, this can hit
  nearly every newcomer, even hours apart.
- **People who write a lot:** the 32nd message in 10 minutes, or about the 24th from a newcomer.
- **Regulars, for a moment,** when the scorer does not know them: about every 14 days, and after a reboot before a quiet
  time, such as the night. Many people can then lose their first message of the morning.
- **Anyone whose name a spammer uses,** as the scorer only knows people by name.

It also misses things. Very short texts such as `test` never count as repeated, and neither does text in Cyrillic,
Greek, Arabic, or Japanese.

### Good to know

- **Warm-up.** Nothing is dropped for the first 6 hours, or until the scorer has learned 128 names. It starts again
  after a reboot, and each time you switch the filter or the scorer on. Going from `shadow` to `drop` does not start it
  again.
- **It only reads channels whose key is stored:** `Public`, and any you added. Direct messages are never scored.
- **Rules win.** When a rule decides a message, the scorer counts it but does not drop it.
- **A higher threshold rarely helps,** as most of the genuine messages above score 100.
- **Small boards** (64 KB of RAM or less) do not have it.

## All commands

`jfilter`, the command in `1.19.1-zephcore-f1`, still works in place of `filter`. `<n>` is a rule's number.

| Command | What it does |
|---|---|
| `filter` | Shows the status |
| `filter on` / `filter off` | Switches the whole filter. Your rules are kept |
| **Rules** | |
| `filter add <conditions>` | Adds a rule at the end |
| `filter insert <n> <conditions>` | Adds a rule at position `<n>`. The rules from there on move down one |
| `filter replace <n> <conditions>` | Puts a new rule in place of rule `<n>`. Conditions you leave out are gone |
| `filter list` / `filter list <n>` | Lists the rules, from rule `<n>` on |
| `filter get <n>` | Shows one rule and its counts |
| `filter enable <n>` / `filter disable <n>` | Switches one rule on or off |
| `filter move <from> <to>` | Moves a rule to another position |
| `filter del <n>` | Deletes a rule |
| `filter clear` | Deletes all rules. Channels and settings are kept |
| **Counts** | |
| `filter stats` | Shows every rule's hits and the airtime saved |
| `filter stats reset` | Sets these counts to zero, and those of dead pairs |
| **Channels** | |
| `filter chan` / `filter chan list <n>` | Lists the stored channels, from channel `<n>` on |
| `filter chan add <name>` | Stores a `#` channel |
| `filter chan add <name> <key>` | Stores a private channel. The key is 32 or 64 hex digits |
| `filter chan del <name>` | Removes a channel |
| **Advert limit** | |
| `filter ratelimit` | Shows the limit |
| `filter ratelimit advert <hours>` | Sets it, from 0 to 720. 0 is off |
| `filter ratelimit clear` | Forgets which nodes were relayed |
| **Dead pairs** | |
| `filter deadpair` / `filter deadpair status` | Shows the pairs and counts |
| `filter deadpair on` / `filter deadpair off` | Switches it |
| `filter deadpair clear` | Forgets all pairs and sets the counts to zero |
| **Spam scorer** | |
| `filter spam` | Shows the counts |
| `filter spam off` / `filter spam shadow` / `filter spam drop` | Sets what it does |
| `filter spam threshold <1-100>` | Sets the score that flags a message |
| `filter spam reset` | Sets the counts to zero |

### Reading the replies

**`filter`** shows the main switch, the rules and channels in use, and the advert limit:

```text
on; rules 1/32; chans 2/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0
```

`cache` is how many adverts it remembers, `limiter` how many it has held back, and `aborted` how often a pattern was too
slow to finish.

**`filter list`** shows each rule with its number and `drop` or `forward` in front, then the conditions as you type
them:

```text
0: drop type=advert
1: forward chan=#weather
2: disabled drop chan=#test sender=^Bob throttle=60
```

To add a `forward` rule again, leave out the front part and put `action=forward` at the end.

If the list ends in `...`, there is more: send `filter list` with the next number. A rule that ends in `..` was too long
to show in full, and `filter get <n>` shows more of it. When you delete, insert, or move a rule, the others can change
number, so check the list before you use one.

**`filter get`** adds the counts. This rule has dropped 5 messages, let 12 pass because of `throttle`, and saved about 2
seconds of airtime:

```text
drop chan=#test sender=^Bob throttle=60 hits=5 pass=12 air=2s
```

**`filter stats`** shows the hits of each rule, here 42 for rule 0:

```text
lim:118 abort:0 air:214s:36%; hits: 0:42
```

`lim` is the adverts held back, `abort` the slow patterns, and `air` the airtime saved: here 214 seconds, or 36% of the
airtime of all the packets the filter looked at. This is an estimate, and on the high side, as some of those packets
would not have been relayed anyway. With many rules the end of the line is cut off, so use `filter get <n>` instead.

**`filter chan`** shows each channel's number, name, and tag:

```text
0:Public:11 1:#memes:1F
```

If it ends in `next=10`, send `filter chan list 10` for the rest.

## Conditions

| Condition | Example | What it matches |
|---|---|---|
| [`type`](#type) | `type=advert` | The kind of packet |
| [`chan`](#chan-and-stored-channels) | `chan=#memes` | A channel whose key is stored |
| [`sender`](#sender-and-text) | `sender=^Bob$` | The sender's name in a channel message |
| [`text`](#sender-and-text) | `text=^BEACON` | The text of a channel message |
| `hops` | `hops=[2,*]` | How many repeaters a flood packet has already passed. 0 means you heard the sender directly |
| `route` | `route=flood` | How the packet travels: `flood` or `direct` |
| `snr` | `snr=[*,-8.5]` | Signal-to-noise ratio at your repeater, in dB |
| `rssi` | `rssi=[*,-110]` | Signal strength at your repeater, in whole dBm. Closer to 0 is stronger |
| `len` | `len=[180,*]` | Payload size in bytes, at most 184. This is not the number of characters |
| [`src`](#src) | `src=A7` | The start of the sender's public key |
| [`path`](#path) | `path=^A1` | Repeaters the packet has passed |
| `hsize` | `hsize=1` | How many bytes of each repeater's ID the packet carries: 1, 2, or 3 |
| [`chanhash`](#chanhash) | `chanhash=7A` | A channel's tag, when you do not have its key |
| [`region`](#region) | `region=unscoped` | The region a flood packet arrived in |
| [`prob`](#prob) | `prob=50` | Acts on only this percentage of the matches |
| [`throttle`](#throttle) | `throttle=60` | Lets one match through every so many seconds, and acts on the rest |
| `action` | `action=forward` | `drop` is the default. `forward` counts and lets through |

`hops`, `path`, and `region` only match flood packets, so together with `route=direct` they never match.

### Ranges

`hops`, `len`, `snr`, and `rssi` take one number or a range. Square brackets include the end, round ones leave it out:

| You type | Meaning |
|---|---|
| `3` | Exactly 3 |
| `[2,*]` | 2 or more |
| `[*,-4]` | -4 or less |
| `[-80,-50]` | From -80 to -50 |
| `(2,5)` | 3 or 4 |

Signal readings are never exact, so leave some room around a limit.

### `type`

| Value | Packet |
|---|---|
| `advert` | A node announcing itself |
| `txt` | Text on a channel |
| `data` | Other data on a channel |
| `msg` | A direct message |
| `req`, `response` | A request to a node, and its answer |
| `anonreq` | A request from a node that is not known yet, such as a login |
| `path` | A returned path |
| `ack` | A confirmation that a message arrived |
| `trace`, `control`, `raw`, `multipart` | Path traces, discovery, custom data, and parts of larger sets. Rules only see these on a direct route, as they are never relayed by flood |
| `any` | Everything, the same as leaving `type` out |

Requests, answers, and direct messages are encrypted between the two nodes. Your repeater cannot read them, so `chan`,
`sender`, and `text` only work for channel traffic.

### `chan` and stored channels

Your repeater can only read a channel if it has stored its key:

- **`Public`** is stored from the start.
- **`#` channels** need no key, and are stored as soon as you use them in a rule.
- **Private channels** need their key first: `filter chan add <name> <key>`.

`chan=` only matches messages that arrive by flood, as direct ones are passed on without being read. On its own it also
matches other data on the channel: add `type=txt` for text only.

Names have at most 15 characters, and cannot contain a comma, `=`, or `"`. They are taken literally, so `chan=#test.*`
is a channel with that exact name. If you remove the last channel a rule names, that rule matches nothing.

### `sender` and `text`

A channel message is sent as `Bob: hello`. The sender is `Bob`, without the colon, and the text is `hello`. Both use
[text patterns](#text-patterns), are **case-sensitive**, and match anywhere unless you add `^` (start) and `$` (end):

| Condition | What it matches |
|---|---|
| `sender=SpamBot` | Any name that contains `SpamBot`, such as `MySpamBot2` |
| `sender=^SpamBot$` | Exactly `SpamBot`, not `spambot` |
| `sender="^Test Bot$"` | Exactly `Test Bot` |
| `sender=^Bot[0-9]+$` | `Bot1`, `Bot42`, but not `Bot` |
| `text=BEACON` | `BEACON` anywhere in the text |
| `text=^BEACON` | Text that starts with `BEACON` |
| `text=^BEACON$` | Exactly `BEACON` |

Without `chan`, they apply to every channel your repeater can read. The name ends at the first colon followed by a
space, so a name that contains one is cut short there.

### `src`

The first two hex digits of the sender's public key. To name several nodes, up to four, separate them with commas:
`src=A7,11`. Only requests, responses, direct messages, and returned paths carry it, so it never matches adverts,
channel messages, or logins. About one node in 256 shares each value.

### `path`

The IDs of the repeaters a flood packet has passed, oldest first. Use 2, 4, 6, or 8 hex digits for each, `^` for the
first, `$` for the latest, and `>` between neighbours, up to four in a row:

| Condition | What it matches |
|---|---|
| `path=A1` | A repeater starting with `A1`, anywhere |
| `path=^A1` | The first repeater starts with `A1` |
| `path=A1$` | The latest repeater starts with `A1` |
| `path=A1>B2` | `A1`, and right after it `B2` |
| `path=^A1>B2$` | Exactly `A1`, then `B2` |

A packet carries 1 to 3 bytes of each ID, and only those are compared. On a packet with 1-byte IDs, `^A1B2C3` therefore
matches any repeater that starts with `A1`. Add `hsize=3` to compare all three bytes, which leaves out packets with
shorter IDs.

### `chanhash`

A channel's tag, two hex digits that every channel message carries. Use it to drop a channel whose key you do not have.
Other channels can have the same tag, and are then dropped too. `filter chan list` shows the tags of your stored
channels.

### `region`

One or more region names, or `unscoped` for packets without a region. The region has to exist on your repeater: see
[region filtering](../../../docs/CLI_commands.md#region-filtering). `region=*` also means `unscoped`, not "every
region". If no region has the exact name, the start of a name is enough, so check with `filter list` which one you got.

### `prob`

`prob=50` makes a rule act on about half of its matches, chosen by the packet's content. The others go on to the next
rule, as if this one had not matched:

```text
filter add chan=#chat sender=^Bot prob=50
```

Copies of the same message get the same result, so a message is not let through on a second try.

### `throttle`

`throttle=60` lets one match through every 60 seconds and drops the rest. The one it lets through still goes on to the
next rules. Up to 65535 seconds are possible.

**The rule has one allowance for everything it matches.** `chan=#test throttle=60` without `sender` allows the whole
channel one message per minute, and one busy person can use it up. With `action=forward`, nothing is dropped, and the
hits show what the drop would have caught.

## Text patterns

`sender` and `text` use a small pattern language. It looks like regex, but can do less.

| Pattern | Meaning | Example |
|---|---|---|
| `^` and `$` | Start and end | `^Bot$` matches only `Bot` |
| `.` | Any one character | `^B.t$` matches `Bot` and `B7t` |
| `*` | The previous one, zero or more times | `^RX.*OK$` matches `RX`, then anything, then `OK` |
| `+` | The previous one, once or more | `^Bot\d+$` matches `Bot1` and `Bot42` |
| `?` | The previous one, or nothing | `^colou?r$` matches `color` and `colour` |
| `[abc]`, `[a-z]` | One of these | `^Bot[ABC]$` matches `BotA` |
| `[^abc]` | Anything but these | `^[^0-9]+$` matches text without digits |
| `\d`, `\w`, `\s` | A digit; a letter, digit, or `_`; a space | `^ID:\s*\d\d\d$` matches `ID: 042` |
| `\` before a symbol | That symbol itself | `^v1\.2$` matches `v1.2`, `^\[TEST\]$` matches `[TEST]` |

- **There is no "ignore case".** Spell it out: `^[Bb][Oo][Tt]$`.
- **There are no groups or counts.** Write `\d\d\d`, not `\d{3}`. There is no `\b`, `\n`, or `\t` either.
- **`*` on its own does not mean "anything",** `.*` does. `sender=*Bot` is accepted but matches nothing: type
  `sender=Bot`.
- **Do not start with `.*`.** `BEACON` already matches anywhere, and `.*BEACON` is much slower.
- **Emoji and accented letters** work as they are (`sender=^John😀$`), but take up more than one character: `.` does not
  match a whole one.
- **A space ends the value** unless it is in double quotes. Leave backslashes as they are, there is no need to double
  them.
- **Not sure what was stored?** `filter get <n>` shows it.

### Either, or

`|` means "or", so one rule can cover several names:

```text
filter add chan=#test sender=^BotA$|^WeatherBot$
```

Repeat `^` and `$` for each: `^Alice|Bob$` means "starts with `Alice`, or ends with `Bob`". Brackets do not group, so
`^(Alice|Bob)$` does not work. For a real `|`, type `\|`.

## Remote use

Log in to the repeater from your app with the admin password, and send the same commands as CLI commands. Guests cannot
use them. Keep each command under 160 characters: a longer one can be cut short on the way, and what is left still runs.
Check with `filter get <n>`.

You cannot lock yourself out of your own repeater. But a broad drop rule on a repeater **between** you and another one
can cut you off from that other one. To prevent it, put this rule at the top on the repeater in between, and test it
while you can still reach that one over USB:

```text
filter insert 0 type=anonreq,req,response,msg,path,ack action=forward
```

Dead pairs still applies to logins: a node that has not answered for hours gets one attempt per hour.

## Limits

| | Most boards | 64 KB of RAM or less |
|---|---|---|
| Rules | 32 | 8 |
| Stored channels | 32 | 8 |
| Advert limit | Any number of nodes | About 220 nodes at a time |
| Dead pairs | 128 | 128 |
| Spam scorer | Yes | No |

`filter` shows what your board has. On all boards, a `sender` pattern has at most 31 characters, a `text` pattern 63,
and each part between `|` about 29. Without `|`, that means about 29 for the whole pattern. There can be 8 parts. A
pattern that is too long is refused, never shortened.

To save a little power, give your rules a `type` where it fits. `type=advert hops=[3,*]` never has to read channel
messages, but `hops=[3,*]` does.

## Saving

Changes are saved about 3 seconds after your latest command. **Wait for that before you reboot or cut the power,** or
you lose everything since the last save, which can be a whole pasted script.

What is saved: rules, channels, and all settings. Counts, and what the filters have learned, start again after a reboot.

A save that fails, because the flash is full for example, gives no message, and the change is gone after the next
reboot. From a damaged file, the repeater keeps the rules before the damage, or starts with the filter off. Check
`filter`, `filter list`, and `filter chan list` if something looks wrong. `erase` (USB only) wipes the filter along with
everything else.

## Upgrading and going back

**Upgrading keeps your rules, channels, and settings,** from every earlier release of this fork. There is one exception:
a node that went from a 1.18.2 release to ZephCore 1.19.1, and then to this one, starts with an empty filter.

**Coming from ZephCore 1.19.1 or `1.19.1-zephcore-f1`:**

- `filter` used to control ZephCore's own filter, which is not in this firmware. It now controls this one: `filter on`
  switches your stored rules on, and `filter clear` deletes them.
- ZephCore's filter held back requests nobody answers by default. To get that back, send `filter on`, then `filter
  deadpair on`.

**Coming from `1.18.2-zephcore-f1`,** the filter may already be on, as it was by default in that release. Send `filter`
to check.

**Going back** to an older release:

| To | What you get |
|---|---|
| ZephCore | ZephCore's own filter, with the settings it had |
| `1.19.1-zephcore-f1` | Your rules, channels, and settings. The command there is `jfilter`. Rules with `src=` or `rssi=` are switched off and have lost that condition. **Do not switch them on there,** or they match far too much |
| Older than that | An empty filter, or the old rules described below |

**Old rules can come back.** If the node once ran a 1.18.2 release, going back to `1.19.0-zephcore-f1` or older can
bring back the rules it had then, and the filter may be on. Send `filter` and `filter list` to check.

When you return to this release, your settings are as you left them. If you changed something in `1.19.1-zephcore-f1`,
that change is kept, but the dead pairs and spam scorer settings are gone, and rules that had `src=` or `rssi=` stay
switched off without that condition.

## Troubleshooting

| Problem | What to check |
|---|---|
| Nothing is dropped and nothing counts | `filter` starts with `off`. Send `filter on` |
| `Unknown command` | The node runs firmware without this filter. Send `ver` to see which |
| `filter` answers `> on, pairs` or `> off, pairs` | That is ZephCore's own filter. In `1.19.1-zephcore-f1`, this one is `jfilter` |
| One rule gets no hits | Is it disabled in `filter list`? Does a rule above it match first, such as a `forward` rule? |
| `sender` or `text` never matches | Is the channel in `filter chan list`? Is the case right? For `Bob: hello`, the name is `Bob` and the text is `hello` |
| A rule matches too much | Add `^` and `$`. With `path`, see [short IDs](#path) |
| A dropped message still arrives | Another repeater delivered it. Yours only controls what it relays itself |
| `Err - expected key=value` | A value with spaces needs double quotes |
| `Err - bad/long text regex` or `sender regex` | The pattern is too long (see [Limits](#limits)) or has a mistake, such as a `[` without `]` |
| `Err - rule list full` or `Err - chan store full` | Delete rules or channels you do not need |
| `aborted` goes up | A pattern is too complex to finish in time, and then does not match. Make it simpler |
| Dead pairs holds nothing back | It needs `filter on` too, and 8 unanswered requests over at least 2 hours since the last reboot |
| More requests are missing than a `throttle` rule explains | Dead pairs holds back some of those the rule let through |
| The spam scorer flags but does not drop | It is on `shadow`, still warming up, or a rule decided those messages |
| The spam scorer drops real messages | Add a `forward` rule for that person or channel, or go back to `filter spam shadow` |
| Changes are gone after a reboot | The reboot or power cut came within 3 seconds of the change, or the save failed. See [Saving](#saving) |

If you know jhuebert's firmware: commands and rules work the same here, and [PARITY.md](../PARITY.md) lists the
differences.
