# Filter oracle line protocol

The protocol spoken by `filter_oracle` (the reference filter, built from the commit in [PIN](PIN)) and by any
second driver that wraps another implementation of the same filter. Two drivers that behave the same must
print byte-identical lines for identical input, except where this document marks a field as
implementation-specific.

Contents: [framing](#1-framing) · [escaping](#2-escaping) · [session](#3-session-state) ·
[commands](#4-commands) · [`rx` in detail](#5-rx-the-receive-sequence) · [`dump`](#6-dump-format) ·
[what is assumed](#7-what-the-sequence-assumes) · [comparing two drivers](#8-comparing-two-drivers)

## 1. Framing

- The driver reads commands from stdin, one per line, each terminated by LF (0x0A). End of input ends the
  session; the driver exits with status 0.
- For every input line the driver writes exactly one response line to stdout, terminated by LF, and flushes.
  Nothing else is ever written to stdout. Diagnostics go to stderr, in any form.
- A command line holds printable ASCII only (0x20 to 0x7E). Any other byte, including CR, makes the line an
  error. An empty line is an error.
- The first space separates the verb from its arguments. For `cli` everything after that first space is one
  argument, spaces included (and so for `jcli`). For every other verb the line is split at each single space into fields, and an
  empty field (two spaces in a row, a leading or trailing space) is an error.
- A response is either `ok`, `ok <payload>`, or `err <reason>`. The reason is free text for humans. An `err`
  response means the command was malformed or refused **and changed nothing**.
- Numbers are decimal ASCII: `[0-9]+` for unsigned fields, `-?[0-9]+` for signed ones. Hex is case-insensitive
  on input and lowercase on output.

## 2. Escaping

Text that may hold arbitrary bytes (CLI commands and replies, region names, file paths, and the string fields
of `dump`) travels escaped:

| byte | escaped as |
|---|---|
| `\` (0x5C) | `\\` |
| LF (0x0A) | `\n` |
| CR (0x0D) | `\r` |
| 0x00 to 0x1F except LF and CR, 0x7F to 0xFF | `\x` and two lowercase hex digits, e.g. `\x00`, `\xe9` |
| every other byte, 0x20 to 0x7E | itself |

That is the canonical form, and every driver must output exactly it. A *field* (a value inside a
space-separated response such as `dump` or `fs ls`) additionally escapes the space as `\x20`, so it never
contains a space.

On input the decoder accepts `\\`, `\n`, `\r`, and `\x` followed by two hex digits of either case; any other
use of `\` is an error. Any byte can therefore be sent, including one that the line itself may not carry raw.

## 3. Session state

All state belongs to one filter instance, an in-memory filesystem, a clock, a region table, and the node key.
At start-up:

- the clock is at 0;
- the filesystem is empty and the filter has just booted on it: constructed, then `begin()`. On a first boot
  the reference provisions the `Public` channel (key `8b3387e9c5cdea6ac9e5edbaa115cd72`, hash `11`), which
  marks the configuration dirty at time 0;
- no region is defined;
- the node key (the repeater's public key) is 32 bytes of `ee`.

The region table, the node key, and what `switch` sets are settings of the test fixture, not of the filter: they
survive `reboot` and `wipe`.

Time is the uptime of the current boot in milliseconds, an unsigned 64-bit value. The reference reads Arduino
`millis()`, which the oracle answers with `t mod 2^32`. After every clock change the oracle feeds the new
`millis()` to the reference's 64-bit fold (`FilterRules::uptimeMillis`) in steps of at most 2^31 ms, the way the
repeater's main loop does continuously, so the reference's internal uptime always equals `t`. A driver whose
implementation takes 64-bit time passes `t` itself. Time never goes backwards within a boot; `reboot` and `wipe`
restart it at 0, as a power cycle restarts the uptime.

## 4. Commands

| Command | Effect | Response |
|---|---|---|
| `version` | | `ok pin=<40-hex reference commit> cfgver=<config format version the implementation writes>` |
| `selftest` | Known-answer tests of the crypto in use | `ok sha256 hmac aes mesh`, or `err selftest <which>` |
| `time` | | `ok t=<now>` |
| `time <ms>` | Set the clock; `ms` must be `>= now` | `ok t=<now>` |
| `adv <ms>` | Advance the clock by `ms` | `ok t=<now>` |
| `cli` / `cli <text>` | One `filter` console command (below) | `ok <escaped reply>` |
| `jcli` / `jcli <text>` | The same command by the word of release 1.19.1-f1, `jfilter` (below) | as `cli` |
| `region <name>` | Define a region (below) | `ok` |
| `self <hex>` | Set the node key: 1 to 32 bytes, zero-padded to 32 | `ok` |
| `switch whole` / `switch rules` | What `filter off` stops: every part of the filter, or its rules alone, as at the start (below) | `ok`, or `err` for `rules` on a filter with one switch |
| `rx hex=<hex> snr=<n> region=<r> air=<ms> stock=<0\|1> [rssi=<n>]` | Receive one packet ([§5](#5-rx-the-receive-sequence)) | `ok relay=… hook=… check=… content=… cand=… dec=…` or `ok badpkt` |
| `loop` | One pass of the filter's main-loop hook (`FilterRules::loop`) | `ok save=<0\|1>` |
| `flush` | Advance the clock by 3000 ms (the lazy-save delay), then `loop` | `ok t=<now> save=<0\|1>` |
| `cfg get` | Read the configuration (below) | `ok hex=<bytes>` and what those bytes do not hold, or `ok none` when there is no file |
| `cfg put` / `cfg put <hex>` | Make the configuration file exactly these bytes (empty without `<hex>`) and remove every other file the implementation keeps for its configuration (the reference's `/fork_cfg`, and each file's `.tmp` and `.bak`) | `ok` |
| `cfg rm` | Remove the configuration file and every other file the implementation keeps for it | `ok` |
| `fs ls` | List every file | `ok` then ` <path>=<size>` per file, paths as fields, sorted bytewise |
| `fs get <path>` | Read one file | as `cfg get` |
| `fs put <path>` / `fs put <path> <hex>` | Write one file | `ok` |
| `fs rm <path>` | Remove one file (absent is fine) | `ok` |
| `reboot` | Power cycle: destroy the filter (unsaved edits are lost), clock to 0, construct a new one, `begin()` on the same filesystem | `ok` |
| `wipe` | Erase the whole filesystem, then `reboot` (a first boot) | `ok` |
| `dump` | The state a version 7 file and its counters describe ([§6](#6-dump-format)) | `ok <fields>` |
| `more` | The rest: dead pairs, the spam scorer, `src=`, and `rssi=` ([§6](#6-dump-format)) | `ok <fields>` |

Any other verb, a wrong field count, a bad number, or a bad escape is `err`.

**`cli`.** The argument is the escaped text the operator types after the word `filter` on the repeater
console; `cli` alone is the bare `filter` command. ZephCore's port also answers `jfilter`, as an exact alias
(PARITY #14): its driver sends that word for `jcli`. The reference has one word, so its driver treats both verbs
alike. The driver decodes it, refuses it if it contains a NUL byte,
skips leading spaces (as `MyMesh::handleCommand` does after the word), and passes the rest to the CLI
(`filterCLI`). There is no length limit in the protocol; the reference refuses commands of 185 bytes or more
itself. The reply is the C string the CLI wrote, escaped; the reply buffer (at least 160 bytes) is zeroed first.
So `cli add type=advert` answers `ok OK - rule 0 added`, and a multi-line `filter list` reply comes back with
`\n` between its lines.

**`region <name>`.** Defines a region the way the repeater's `region put <name>` does (`RegionMap::putRegion`
with the root as parent). `name` is escaped. It must be 1 to 30 bytes, each `-`, `$`, `#`, a digit, or a byte
`>= 0x41`; it may not be `none`. Comparison against existing regions ignores one leading `#` on either side, and
a name already present is a no-op that still answers `ok` (so after `region Foo`, `region #Foo` adds nothing).
At most 32 regions. The CLI's `region=` predicate resolves names against this table exactly as the repeater
does: `*` and `unscoped` are keywords; otherwise one leading `#` is ignored, an exact name wins, and failing
that the **last** defined region whose name starts with the given text is taken.

**`switch`.** `filter off` stops the rules alone in the reference and the whole filter in ZephCore's port (PARITY #30).
After `switch whole`, while the reference's rules are off, the oracle's driver acts as if there were no filter: it
calls none of the filter's hooks in `rx` (`check` is `allow`, `cand` is 0) and does not let the dead pairs age. When
`filter on` or `filter enable all` switches the rules on again, the pairs age by all of that time, and a scorer that is
on starts afresh, as if by `spam off` and `spam <mode>` (PARITY #27). Nothing changes while the rules are on, or in what
a command answers or saves. The port always works that way: `switch whole` changes nothing there, and `switch rules` is
an `err`.

**`loop` / `flush`.** `save=1` means this call attempted to write the configuration (opened it for writing).
Whether the write was committed is visible through `cfg get`. The timer is 3000 ms after the latest edit in both
drivers; the reference's own is another (README, "Ours, and why").

**Files.** Paths are implementation-specific: the reference imports `/filter_cfg` (version 7) and saves to
`/fork_cfg`, with a `.tmp` and a `.bak` around a save. `cfg` is the portable view; `fs` is for debugging one
implementation, and a driver that cannot offer it answers `err`. `cfg put` takes a version 7 file, with or without
our extension block. `cfg get` answers with the bytes last put, or after a save:

- the reference: `ok hex=<version 7 bytes>`, then what version 7 has no room for, when it is not the default:
  ` dp=0|1 spam=<mode>:<threshold>`, and per rule with either condition ` more=<index> src=<hex> rssi=<interval>`;
- ours: `ok hex=<the whole file>`, the extension block included. `../differential/cfgcodec.py` turns that into the
  reference's form.

## 5. `rx`: the receive sequence

Fields, any order, each exactly once (`rssi` may be left out):

| field | meaning |
|---|---|
| `hex` | the packet as received over the air, 1 to 255 bytes |
| `snr` | the packet's SNR in quarter-dB, -128 to 127 (`Packet::_snr`) |
| `region` | the arrival region `MyMesh` derived: `none` (no region: a direct packet, or a transport code that matched nothing), `*` (the wildcard, "unscoped"), or the escaped name of a region defined with `region` (exact stored name) |
| `air` | the radio's airtime estimate for retransmitting this packet, in ms, 0 to 2^32-1 |
| `rssi` | the radio's RSSI for this packet in quarter-dBm, -400000 to 400000; 0 when left out. The filter rounds it to whole dBm |
| `stock` | 1 if the repeater's own forwarding checks that run after the filter would pass (repeat on, flood hop limits, and loop detection), else 0 |

The region is taken as given for any route type. What a real repeater can produce: direct routes arrive with
`none`; plain flood with `*` (or `none` if the wildcard denies flooding); transport flood with `*` when its
first transport code is 0, otherwise a defined region or `none`.

The sequence is the reference repeater's (`Dispatcher::checkRecv`, `MyMesh::onRecvPacket`,
`Mesh::onRecvPacket`, `Mesh::routeRecvPacket`, `MyMesh::allowPacketForward`, `MyMesh::searchChannelsByHash`,
`MyMesh::onGroupDataRecv`) with radio2, fleet, bot, and the battery gate removed. The oracle runs the
reference's own `Dispatcher.cpp` and `Mesh.cpp` for it; this section restates what they do.

**Parse** (`Dispatcher::tryParsePacket`). The packet slot is zero-filled first. Refused, answering
`ok badpkt` with nothing else happening, when: the payload version (header bits 6-7) is not 0; the path mode
(path-length bits 6-7) is 3; the path's byte length (count x hash size) exceeds 64; the packet ends before its
header, transport codes (route 0 and 3), path-length byte, and path are complete; the payload would exceed 184
bytes. A zero-length payload is accepted. Then `_snr = snr`.

**Bracket.** Before everything below, the filter is told the packet's RSSI, is shown the packet as a possible answer
from a dead pair's target, whether or not it will be forwarded, and its stashed content verdict is cleared.

**Group decrypt step.** Runs for GRP_TXT (5) and GRP_DATA (6) packets that are flood-routed or direct with
no path hashes, with a payload of at least 4 bytes:

1. candidates = the filter's `searchChannelsByHash(payload[0], max 4)` (0 when the rules and the scorer are off; ours
   offers none while the filter is off, or while nothing could use the content, PARITY #30 and #20);
2. for each candidate in order, verify-and-decrypt `payload[1..]` with its key (HMAC-SHA-256 over the
   ciphertext keyed with the 32-byte zero-padded secret, first 2 bytes compared; then AES-128-ECB with the
   first 16 key bytes; the ciphertext must be a non-empty multiple of 16 bytes). The first success ends the
   loop: `checkContent(packet, type, channel, plaintext, plaintext length, region, air if any part of the filter is on
   else 0)`, where the plaintext length is the whole decrypted length (padding included);
3. if `checkContent` returned drop, the packet is marked do-not-retransmit.

**When the forward hook runs.** The hook (described next) runs, at most once, exactly when one of these holds:

| route | type | condition |
|---|---|---|
| direct (2, 3) | TRACE (9) | path-length byte `< 64`, and `offset < len`, and the node key's first `2^s` bytes equal `payload[9+offset ..]`, where `s = payload[8] & 3`, `offset = path_len << s`, `len = (payload_len - 9) mod 256`. Payload bytes at or past `payload_len` read as 0, except index 184, which is the SNR byte. |
| direct | CONTROL (11) with `payload[0] & 0x80` | never |
| direct, path count > 0 | any other | the node key's first hash-size bytes equal the first path hash |
| flood (0, 1) | ACK (3) | payload >= 4 bytes |
| flood | PATH (8), REQ (0), RESPONSE (1), TXT_MSG (2) | payload >= 5 bytes |
| flood | ANON_REQ (7) | payload >= 36 bytes, and not consumed: it is consumed when `payload[0]` equals the node key's first byte and `payload[33..]` verifies and decrypts (as above) under an all-zero 32-byte secret |
| flood | GRP_TXT, GRP_DATA | payload >= 4 bytes, and not marked do-not-retransmit by the decrypt step |
| flood | ADVERT (4) | payload >= 100 bytes and `payload[0..31]` differs from the node key |
| flood | anything else (TRACE, MULTIPART, CONTROL, RAW_CUSTOM, 12-14) | never |

Rows are tried in order. Every flood row also requires room for this node's hash:
`(path count + 1) x hash size <= 64` (ours also a path count below 63, PARITY #28). Apart from TRACE, a direct packet with no path hashes never reaches the
hook (a group one still runs the decrypt step).

**The hook** (`MyMesh::allowPacketForward`):

1. `check = checkPacket(packet, millis(), region, air if any part of the filter is on else 0)`, the parts being the
   rules, the advert limit, the dead pairs, and the scorer;
2. if `check` is drop: the hook returns false;
3. else if `stock` is 0, or the packet is flood-routed and `region` is `none`: returns false;
4. else, if the dead pairs refuse the request (a flood REQ or ANON_REQ from a pair whose requests go unanswered):
   returns false;
5. else `onForwardAllowed(packet, millis())` and returns true.

**Response.** `ok relay=R hook=H check=C content=T cand=N dec=D`, all fields always present, in this order:

| field | value |
|---|---|
| `relay` | 1 if the core retransmits the received packet: the hook returned true, except for a direct ACK or MULTIPART, which the core answers by other means; else 0 |
| `hook` | `-` if the hook did not run, else `1`/`0` for its result |
| `check` | `-` if `checkPacket` was not called, else `allow`, `drop`, or `forward` |
| `content` | `-` if `checkContent` was not called, else `allow`, `drop`, or `forward` |
| `cand` | `-` if the group decrypt step did not run, else the candidate count (0 to 4) |
| `dec` | `-` if the step did not run, else `1` if a candidate decrypted, `0` if none did |

## 6. `dump` format

One line: `ok`, then space-separated `key=value` fields in this fixed order. Numbers are decimal unless noted;
strings are fields (§2).

Global: `enabled=0|1 rl=<advert window, hours> lim=<limiter drops> cache=<limiter cache entries>
abort=<regex budget aborts> saved=<airtime saved, ms> eval=<airtime evaluated, ms> rules=<n> chans=<n>`. `enabled` is
what `filter on` and `filter off` set.

Then per rule, in list order:
`rule=<index> en=0|1 act=drop|forward type=<16-bit payload-type mask, 4 hex> route=<route mask>
hops=<lo>:<hi>:<flags, 2 hex> len=<lo>:<hi>:<flags> snr=<lo>:<hi>:<flags> path=<count>:<anchor>:<entries>
hsize=<hash-size mask, hex> cmask=<channel mask, 8 hex> chash=<2 hex> cflags=<hex> sender=<s> text=<s>
region=<s> prob=<n> thr=<throttle s> hits=<n> air=<ms billed> tpass=<throttle passes> tseen=0|1
tlast=<last pass, uptime ms>`.

Interval endpoints are the stored values: `hops` and `len` unsigned, `snr` signed quarter-dB; flags are the
reference's bits (`01` lo inclusive, `02` hi inclusive, `04` lo open, `08` hi open, `10` set with both ends
exclusive, `00` unset). `path` entries are comma-separated hex, each as long as its stored length; anchor is
`0` none, `1` `^`, `2` `$`, `3` both. `cmask` bit i is store channel i.

Then per channel, in store order: `chan=<index> name=<s> secret=<32 bytes, 64 hex, zero-padded>
slen=<16|32> hash=<2 hex>`.

`more` answers `ok`, then: `dp=0|1 pairs=<slots used> dead=<dead pairs> refreq=<requests refused>
refanon=<logins refused> probes=<n> timedout=<pairs forgotten> spam=<mode, 0 off, 1 shadow, 2 drop>:<threshold>
scored=<n> flagged=<n> dropped=<n> warm=<seconds of warm-up left>`, and for each rule with either condition
`rule=<index> src=<hex> rssi=<interval, quarter-dBm>`.

## 7. What the sequence assumes

The parts of a repeater that are not the filter are fixed as follows; a second driver must assume the same.

- Every packet is a first reception (the duplicate table is not modelled).
- Every advert signature verifies.
- The node has no contacts: PATH/REQ/RESPONSE/TXT_MSG are never decrypted or consumed here.
- The node's shared secret with any peer is 32 zero bytes (only reachable by an ANON_REQ addressed to it).
- Packets the core would originate in reply (ACKs, path returns) are not sent and not reported.
- radio2 is off (forwarding is always allowed before the filter), the battery gate never suspends, and the
  fleet and bot channels do not exist, so `searchChannelsByHash` offers only the filter's store.

## 8. Comparing two drivers

Compare whole response lines, except:

- `err` lines: compare only the `err` token;
- `version`: `cfgver` is comparable, `pin` is what each side declares;
- `fs ls`, `fs get`, `fs put`, `fs rm`: implementation-specific;
- `loop` and `flush`: `save=` is comparable only where both implementations save on the same schedule;
- `dump`: comparable field by field where both implementations keep the same state.

Inputs whose result depends on the platform in the reference, which a fuzzer should not generate or should
classify separately, are listed in the README.

Responses depend on the filter's capacities. Each driver writes `capacity rules=R channels=C bucket=B pairs=P` on
stderr at start-up (ours adds `spam=0|1`), so a harness can check that the two it compares were built alike.
