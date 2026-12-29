# Differential testing against the reference

The strongest test of the port: ZephCore's filter, attached to ZephCore's mesh core exactly as the
repeater attaches it, fed the same protocol sessions as the reference filter on the reference's mesh core
(`../oracle/`), response by response. Every difference is either named below or a bug.

| File | What it is |
|---|---|
| `native_driver.h` | the protocol driver (`../oracle/PROTOCOL.md`) around `../support/filter_mesh.h`; header-only, shared by the program and the replayer |
| `native_main.cpp` | `filter_native`: the driver on stdin/stdout, with the real `helpers/RegionMap.cpp` |
| `native_identity.h` | the `mesh::Identity` members the core links against: signatures verify, the shared secret is zero (PROTOCOL.md section 7) |
| `host/` | the slice of Zephyr's fs API `RegionMap.cpp` compiles against, and inert `ZephyrFS` members |
| `CMakeLists.txt`, `build.py` | builds `filter_native` into `build-filter-tests/native/` (`native-san/` with `--sanitize`) |
| `fuzz.py` | the fuzzer, and the record/replay tools |
| `fuzzgen.py`, `fuzzcmp.py`, `cfgcodec.py`, `sessions.py` | session generator, comparator, config-file codec, session-file format |
| `mutate.py` | self-test: builds the driver from a copy of `zephcore/filter` with one defect and checks the fuzzer finds it |
| `sessions/*.session` | curated sessions walking the reference's user guide, with the oracle's responses; the files are the record (a new one is written by hand, `>` lines and comments, and `fuzz.py record FILE` adds the responses) |
| `sessions/found/*.session` | sessions kept from fuzzing, listed below |
| `sessions/cap-small/*.session` | sessions recorded from the reference built at the small capacity |

`../unit/vectors_sessions_tests.cpp` (area `vectors`) replays every recorded session in-process with the
normal unit tests: no network, no reference checkout.

**Capacities.** A recording holds the reference's answers at the capacities it was built with (`filter`'s
status line, `rule list full`, the sizes of the tables, and how a file announcing more records loads), so each
session file names them on a `#! capacity R C B P S` line ([../capacity.py](../capacity.py): rules, channels, bytes per
advert slice, dead pairs, and 1 or 0 for the spam scorer). A `vectors` case replays a file only in a build of
the same capacities (`run.py run --capacity ...`); in any other build it checks that the file parses and
writes a `note:` on stderr saying why replay does not apply. Every catalogued case therefore runs, and does
something true, at every capacity: the sessions in `sessions/` and `sessions/found/` replay at the default
capacity, and those in `sessions/cap-small/` at the small one (FILT-VECTORS-017).

## Commands

From the repository root, with CMake and Ninja on `PATH`. The oracle is built from a reference checkout at
the pin: `FILTER_ORACLE_SRC=<checkout>`, or else a clone `fetch.py` keeps in `build-filter-tests/oracle-src/`
(network needed the first time; see `../oracle/README.md`).

```sh
python3 zephcore/filter/tests/differential/build.py [--sanitize] [--capacity SIZE]   # prints .../filter_native
python3 zephcore/filter/tests/oracle/build.py [--sanitize] [--capacity SIZE]         # prints .../filter_oracle

python3 zephcore/filter/tests/differential/fuzz.py run --seconds 600              # all cores
python3 zephcore/filter/tests/differential/fuzz.py run --sessions 5000 --seed 7
python3 zephcore/filter/tests/differential/fuzz.py --sanitize run --seconds 300   # ASan+UBSan builds of both
python3 zephcore/filter/tests/differential/fuzz.py --capacity small run --seconds 300   # both at the small capacity
python3 zephcore/filter/tests/differential/fuzz.py one 1234 --trace               # one session, shrunk on a mismatch
python3 zephcore/filter/tests/differential/fuzz.py keep 1234 --name what-it-shows # keep it under sessions/found/
python3 zephcore/filter/tests/differential/fuzz.py replay --all [--with-oracle]   # replay against the native driver
python3 zephcore/filter/tests/differential/fuzz.py selfcheck                      # the self-tests below
python3 zephcore/filter/tests/differential/mutate.py                             # the fuzzer's self-test
```

`--capacity` is `default`, `small`, or `RULES,CHANNELS,BUCKET,PAIRS,SPAM` within the Kconfig ranges
([../capacity.py](../capacity.py)); it builds both drivers alike (the reference through its `-DFILTER_MAX_*` flags,
ours through the `CONFIG_ZEPHCORE_FILTER_*` values Kconfig sets) into directories named with it, and the generator
sizes bursts and files to it. Each driver reports its capacities on stderr and every session checks they agree.
`--oracle EXE` and `--native EXE` skip the builds. A mismatch is shrunk (delta debugging over the generator's blocks)
to a minimal session that mismatches the same way and written to `build-filter-tests/fuzz/` as a session file; add it
to `sessions/found/` once understood. `run` prints a summary: sessions, commands, packets, every verdict and decrypt
outcome, the native side's tally (fresh, loaded, salvaged, and damaged boots; limiter drops; regex aborts; throttle
passes; and saves), the packets that came while ours was off, the differences each rule excused, and the mismatch
classes. Look at the count of excused differences per rule: one that jumps from one release to the next is a finding,
even with no mismatch.

`selfcheck` runs two tests of the tools: what PARITY #20, #27, and #30 may excuse, and what a filter that is off may do
(`fuzzcmp.selftest()`); and `../oracle/selfcheck.py` on our driver, whose expected failures are `backup_repair`
(PARITY #1) and the five cases of what the reference does with its rules off (PARITY #30). It sends `cli on` first, as
the reference's fixture starts on.

**Bumping the reference pin.** Update `../oracle/PIN`, then one command moves the clone in
`build-filter-tests/oracle-src/` to the new pin (or checks `FILTER_ORACLE_SRC` is at it), rebuilds the
drivers at each capacity the sessions name, and re-records every session:

```sh
python3 zephcore/filter/tests/differential/fuzz.py record --all
git diff zephcore/filter/tests/differential/sessions/
```

`record` rewrites each `<` line from the oracle, and each `!` line to what the comparator excuses there. It prints
every `!` line that changed, was added, or went away, the number of excused differences per rule before and after, and
every other difference as UNEXPLAINED (exit 1). Read them all: a wrong rule would hide a difference here. The diff is
what changed upstream; then port it, or document it, and run `run.py run --area vectors`.

## Session files

```
# a comment            kept as written
#! capacity R C B P S  the capacities the drivers were built with (required)
#! name k=v            a probe directive for the comparator (not sent)
> command              one protocol command
< response             the oracle's response
! TAG response         ours must answer this instead; TAG is PARITY#n (../../PARITY.md) or CORE#n (below)
```

Replay compares ours with the `!` line when there is one, exactly; otherwise with `<` as PROTOCOL.md
section 8 says: an `err` compares only the token, `version` only `cfgver`, `fs` not at all. A probe
directive must give its length (`len=N`, the commands it spans).

Because the reference starts on and this port starts off (PARITY #13), sessions send `cli on` after a boot where the
filter's state matters, and carry `! PARITY#13` lines only where the difference itself is visible.
`14-default-off.session` walks the default-off behaviour. `20-rules-switch.session` (and `cap-small/04-rules-switch`,
without the scorer) has no `switch whole`, so it records what `off`, `on`, and `enable all` really do in the
reference, and ours on `! PARITY#30` and `! PARITY#27` lines. `21-filter-off.session` shows our `off` with `switch
whole`, where both answer alike. `record` refreshes every answer and reports a comparator stop as unexplained; `keep`
writes probe lengths that include the dumps it adds.

Kept from fuzzing, in `sessions/found/`, each for something no curated session records:

- `advert-burst-171.session`: 512 advert origins, two of them taken for repeats, at the default capacity
  (`cap-small/advert-burst-987.session` is the small one: 119 origins, one mix-up).
- `dead-pairs-1475.session`: unanswered requests over days, refused, probed, and timed out, some of them with the filter
  off (its `switch whole` was added by hand).
- `spam-1173.session`: a conversation with spam in it, through `spam drop`.
- `probes-3797.session`: the CORE#1 probe (a short direct TRACE) amid random traffic, with PARITY #3, #4,
  and #9.
- `probes-5338.session`: the PARITY #10 probe (a non-finite `snr=`) amid random traffic, with #3, #4, and #9.
- `probes-5798.session`: the PARITY #6 load probe (a file holding an inverted interval) amid random
  traffic, with #3 and #4.

## How ours is driven

`../support/filter_mesh.h` mirrors `RepeaterFilter.cpp` and the hook lines in `app/RepeaterMesh.cpp` function by
function (each piece names the firmware function); what the firmware reads from its surroundings is an input:
`k_uptime_get()` is the protocol clock, `recv_pkt_region` the rx `region`, `_radio->getEstAirtimeFor()` the rx `air`,
`_radio->getLastRSSI()` the rx `rssi`, and `stock` stands for every stock refusal between the filter's check and its
forward commit: `repeatOff()` (`set repeat off`, or ZephCore's eco mode), the flood hop limits, loop detection, and
the checks upstream's repeater adds after them (the twin guard and `roleAllowsForward`), none of which the protocol
models (the region check is kept as written). `FilterFile.cpp`'s load decision and atomic save run over an in-memory
file. The packet is parsed by ZephCore's `Dispatcher::tryParsePacket` into a zero-filled slot and handed to
`Mesh::onRecvPacket` through the mirrored `RepeaterMesh::onRecvPacket` (which clears the content verdict before the
call), as the oracle does with the reference's core.

**The command word.** A `cli` command is the text after `filter`, a `jcli` command the text after `jfilter`, the word of
release 1.19.1-f1. The native driver sends the whole console line, with either word. The oracle has one word, so
both must answer as the reference answers `filter` (PARITY #14).

**When it saves is not covered.** Both drivers save 3 s after the latest edit, as our firmware does. The reference's own
timer runs from the first unsaved edit (PARITY #2, `../oracle/README.md`).

Region names: `filter_native` resolves them with the real `RegionMap` (it is identical to the reference's
for `putRegion`, `findByName`, and `findByNamePrefix`) and runs `RuleRegionTable`, a restatement of the same
functions, beside it, aborting on any disagreement. The `vectors` area cannot compile `RegionMap.cpp` (it
needs `zephyr/fs/fs.h`, which only `host/` provides) and uses `RuleRegionTable` alone.

The clock is capped below 2^63 - 2^32 ms (`k_uptime_get()` is `int64_t`); a `time`/`adv` beyond answers
`err`. The generator stays below 2^62.

## What the comparator excuses

Each rule is in `fuzzcmp.py`. Nothing else is excused. A probe's commands are judged by the probe's own
rule, and the commands of a diverged stretch (after #4, #6, #7, #13, #16, #18, #27, or #30, listed in the table) are
not compared until a `wipe`, or a `cfg put`/`cfg rm` then a `reboot` with no save between; `run` counts them per rule.

**`filter off` (PARITY #30).** Every generated session starts with `switch whole`: while the reference's rules are off,
the oracle's driver calls none of its hooks, so off means "as without a filter" in both, and nothing is excused. While
they are on, the driver changes nothing. An excuse in the comparator instead would have to cover every counter and
verdict that the reference's parts touch while off, and all that follows from them once on again. What ours does while
off is also checked without the reference, in every session, probe, and diverged stretch (`Comparator.check_off()`): a
packet must get the answer it would get without a filter, and no counter may move (`off:rx`, `off:dump`, and
`off:more`). `fuzzgen.gen_filter_off()` sends the same adverts, requests, and messages with the filter on, off, and on
again, over days and restarts. Probe `parity30`, for a recorded session without `switch whole`: the first difference in
an rx, a `dump`, or a `more` while ours is off is excused, and nothing is compared until a `wipe`.

| Rule | Source | Handling |
|---|---|---|
| err token, `version`, `fs` | PROTOCOL.md section 8 | as stated |
| inverted interval | PARITY #6 | both save a rule whose interval can never match; the reference's next boot loses that rule and every rule after it. The comparator knows from `dump` and `more` when the saved file holds one (a dump follows every command that can change the rules). The first dump after a reboot from such a file must show exactly that loss; then the states differ. Probe `parity6load`: the same for a version 7 file |
| 32-bit save timer | PARITY #4 | the generator puts a `flush` before any step that would leave 2^31 ms without a loop. Probe `parity4`: an edit, a jump of k*2^32 + d (d < 3000), then the first loop saves here only and the loop at 3000 - d later saves there only, after which the files are equal |
| v3..6 files | PARITY #3 | probe `parity3`: ours loads the empty state; ends with `wipe` |
| padding | PARITY #9 | probe `parity9`: after an edit and a save, ours' file is the reference's with padding zeroed and rule CRCs recomputed |
| channel hashes | PARITY #9 | probe `parity9` with `hash=1`: a file with wrong channel hashes. Both load them as they are; at the boot after a save the reference works them out again and ours keeps them, so the dumps may differ in exactly those bytes |
| non-finite snr | PARITY #10 | probe `parity10`: ours answers `Err - bad snr interval` (unless the list is full); `clear` follows |
| file larger than the build | PARITY #7 | builds holding fewer than 32 rules or channels only; the generator keeps every other file within the build's capacity. Probe `parity7`: a file announcing more rules or channels than the build holds (at most 32) boots the reference empty and loads the records that fit here; nothing is compared until the probe's `wipe` |
| short direct TRACE | CORE#1 | probe `core1`, below: the rx may differ as described there, and only then the first dump after it, only in the airtime totals and the rule counters the hook moved; the probe ends at its `wipe` |
| TRACE entry past the payload | CORE#2 | probe `core2`, below, handled as `core1`. Outside the probe the generator cuts such a TRACE back to the end of its path whenever the reference would take the entry as this node's or read it past the packet slot (`fuzzgen.core_cut`, the prediction `fuzzcmp.trace_entry_cut`); TRACEs whose cut entry does not name this node are kept, and both sides refuse them |
| ANON_REQ from a small-order key | CORE#3 | probe `core3`, below, handled as `core1` with the sides swapped: the hook runs here only |
| TRACE naming this node more than four times | CORE#4 | probe `core4`, below: the rx may differ in `relay` alone (0 here, 1 there), with `hook`, `check`, and the rest equal; no dump may differ. Outside the probe the generator cuts such a TRACE back to the end of its path (`fuzzgen.core_cut`, the prediction `fuzzcmp.trace_too_many_visits`) |
| off by default | PARITY #13 | `Parity13` models each side's config file and predicts its on/off state at every boot (no file, a damaged header, or an unknown version: off here, on there); every dump and status line compared outside a probe or a diverged stretch must show the prediction, even when the two agree. Excused only: until the first `cli on`, `cli off`, or `cli enable all` after a boot, the `enabled` field of a dump and the `on;`/`off;` of a status line, at exactly the predicted values; one lone save on the side where that `on`/`off` was an edit, where a model of both sides' save deadlines (no other edit since the boot or the last joint save) predicts it; `cfg get` answers that differ in exactly the predicted way, until both sides hold the same file again (a joint save, an equal `cfg get`, `cfg put`/`cfg rm`, or the reference's PARITY #4 catch-up save). Divergence: only when such a lone save overwrote a file put after the boot, so that the next boot loads different filters; nothing is compared until a resync, as for #6. The generator follows every boot with `cli on` (80 %) or `cli off` (20 %), so the off state is also compared directly, except a boot from a file that both sides have just saved alike; a reboot inside a probe is followed by the probe's `dump` or `cli` first, and the `cli on` or `cli off` comes after the probe's closing `wipe`. Probe `parity13`: at a fresh boot, our status is the reference's with `off;` for `on;`; a `Public` message is relayed by both, decrypted there only; the dump differs only in `enabled` and the evaluated airtime. |
| error texts | PARITY #15 | both refuse, with different texts: ours must be of the same kind as the reference's short one (`../oracle/errkinds.py`). A command only one side refuses is a mismatch |
| stored bytes | PARITY #16 | `cfg get`: our file must be the reference's version 7 bytes, each rule with `src=` or `rssi=` disabled in its record, and the block after them must hold exactly the rest (`cfgcodec.as_reference`). Probe `parity16`: a file with a block, sound or damaged, loads as its version 7 part, which is all the reference reads of it, plus what a sound block says |
| no spam scorer | PARITY #18 | small capacity only: `Err - no spam scorer in this build` for any `spam` command; when the reference accepted it the states differ. Probe `parity18`: the refused command changed nothing |
| advert origins per slice | PARITY #19 | nothing is excused. With slices of less than 512 bytes the generator sends at most the origins one slice of ours records (`fuzzgen.limit_origins`); what happens beyond that is for the unit tests |
| no decryption without a reader | PARITY #20 | an rx may say `content=- cand=0 dec=0` where the reference offered keys and let the content pass, while both are on and the latest `dump` and `more` show the scorer off and no enabled rule that can match a group packet. Every other field must agree |
| the scorer after `on` | PARITY #27 | after `switch whole` the oracle's driver restarts the reference's scorer whenever its rules go from off to on, as ours restarts, so nothing is excused. Probe `parity27`, for a recorded session without `switch whole`: a `more` must differ in `warm` alone, which ours has back at six hours; then nothing is compared until a `wipe` |
| flood with 63 one-byte hops | PARITY #28 | probe `parity28`, handled as `core1`, except that the decrypt step before the hook must agree. Outside the probe the generator takes the last hop off such a flood (`fuzzgen.core_cut`) |

PARITY #1 (file names, backup) shows only through `fs` and through a backup the protocol cannot create
with `cfg` (`cfg put`/`cfg rm` remove it); `fuzz.py selfcheck` reports the self-check case it fails,
`backup_repair`, as expected. #5 is the capacity option itself. Inputs the generator never produces
outside their probe: version bytes 3..6, non-zero padding, wrong channel hashes, snr endpoints that are not finite or have
|x * 4| >= 2^31, a node key starting `00`, a direct TRACE whose cut-off next entry names this node, a direct TRACE naming this node more than four
times, a flood naming 63 one-byte hops, and an
ANON_REQ that verifies under the all-zero secret from a small-order key.

These rows are not observable through the protocol, or not handled by the comparator:

- **#8** (`erase`): not observable, `wipe` is an erase plus a reboot on both sides. FILT-MESH-012 checks
  that an erase cancels a pending save, on `filter_mesh.h`'s copy of `RepeaterMesh::formatFileSystem()`.
- **#11** (a flood with transport code 0 while the wildcard region denies floods): not reachable, the
  arrival region is an input (`rx region=`) and is never derived from the packet. No host test covers it.
- **#29** (low battery): not reachable. ZephCore's eco mode refuses a packet after the filter's check, as `set repeat
  off` does, and `stock=0` stands for both; the reference's battery gate, which comes before its filter, is not modelled.
- **#12** (the display cut in builds with 4 channels or fewer): not handled. The reference renders each
  condition into a buffer of `FILTER_MAX_CHANNELS * 16 + 16` bytes (`PacketFilter.cpp:1383`) and cuts a
  longer one, with `..` (`type=`, `path=`, `hsize=`, `chan=`) or silently (the fields built with
  `snprintf`); this port shows it whole. At 4 channels only a `type=` list of all 13 names is long enough,
  at 2 channels any `type=` list over 41 characters. A fuzz run at 4 channels or fewer therefore stops each
  session at the first listing the reference cuts (a `cli:get` or `cli:list` mismatch); 8 or more channels
  are not affected. No unit test covers it: a copy of `FilterCli.cpp` that ends a body with `..` at the
  first field longer than the reference's buffer still passes the `cli`, `vectors`, and `mesh` areas at
  2/2/1 and 4/4/16.

## Mesh core differences

**CORE#1. A direct TRACE with a payload shorter than 9 bytes.** ZephCore's `src/Mesh.cpp` requires the 9-byte TRACE
header (`pkt->payload_len >= 9`) and releases the packet. The reference's `Mesh.cpp` reads the tag, auth code, and
flags past the payload: `len` becomes `payload_len - 9` modulo 256 (247..255), `offset` is the path length (flags read
as 0), and the next-hop test compares this node's first key byte with `payload[9 + offset]`. The oracle zero-fills the
slot, so the hook (and the filter: rule hits, throttle, airtime) runs exactly when the path length byte is below 64
and the node key starts with `00`; on a device it depends on stale pool bytes. Apart from CORE#1 to #4 and PARITY #28,
the receive path is the same code in both cores for what the protocol can reach: the parser (`tryParsePacket`'s added
length guards refuse exactly what the reference refuses for want of bytes), the GRP_TXT/GRP_DATA and ADVERT branches,
`routeRecvPacket`, the Packet layout up to the SNR byte the TRACE test can read, and `RegionMap`. ZephCore's
contention tracking, the PATH inner-path and extra-type guards, and the failed-datagram budget (`macFails()`) do not
change what the filter sees here: all three act only on datagrams decrypted for a contact, and the protocol has none.
Nor does the length check ZephCore puts before it reads the first byte of a direct CONTROL (1.19.2): it differs only
for an empty payload, whose byte is 0 in the oracle's slot and stale on a device, where the reference may then take a
packet naming this node next for a control message and not relay it. Nor does the priority 0 that ZephCore gives a
flooded ACK or PATH it forwards (`routeRecvPacket`): it orders the transmit queue, which the protocol does not report.

**CORE#2. A direct TRACE whose next hash entry runs past the payload.** ZephCore's `src/Mesh.cpp` releases a direct
TRACE unless the entry for the next hop is whole inside the payload (`offset + hash_sz <= len`), so the hook never
runs for it. The reference compares this node's key with the entry as it lies in the packet slot: the payload bytes,
then zeros (the oracle zero-fills the slot), with the SNR byte at index 184, and beyond index 184 memory that is not
the packet's. So the hook runs there, and not here, when the payload part of the entry equals the start of this node's
key and the rest of the key's `2^s` bytes are zero (or the SNR byte). The probe sets a node key of 1 to `2^s - 1`
bytes and sends a TRACE whose payload ends with them where the next entry starts.

**CORE#3. An ANON_REQ from a small-order key.** ZephCore's `src/Mesh.cpp` decrypts an ANON_REQ addressed to
this node only when the sender key is not of small order (`Identity::isSmallOrder`, marked `ZEPHCORE: a
small-order sender key gives an all-zero secret`): such a key gives an all-zero shared secret. The reference
decrypts it, under the all-zero secret its fixture uses for every peer (PROTOCOL.md section 7), and consumes
it; here it is not decrypted, is routed, and reaches the hook. `native_identity.h` therefore has ZephCore's
real `isSmallOrder` (on Monocypher), and the comparator restates it in Python (`fuzzcmp.small_order`, checked
against Monocypher on all fourteen small-order encodings and random keys). The generator's other ANON_REQs
carry random sender keys; the probe uses one of the fourteen encodings (`fuzzgen.SMALL_ORDER_KEYS`).

**CORE#4. A TRACE naming this node more than four times.** ZephCore's `src/Mesh.cpp` forwards a direct TRACE
only if its hash list names this node at most four times (`traceVisitsOk()`, marked `ZEPHCORE`), and checks
that after the forward hook. Both cores run the hook, so the filter's verdict, counters, and throttle state
are the same; the reference then forwards the TRACE and ZephCore does not. The probe builds a hash list of 5
to 12 entries, at least five of them this node's key, with the next hop among them.

**PARITY #28. A flood that names 63 one-byte hops.** Since 1.19.2, ZephCore's `Mesh::routeRecvPacket()` refuses it
(`n < 63`): the hop count has 6 bits, and a 64th hop would spill into the hash size. The reference runs the hook and relays
the packet with a broken path length. What comes before the hook is the same in both: a channel message is still
decrypted for the content rules and the scorer, and an answer still revives a dead pair. The probe sends such a flood of
any type that reaches the hook.

`sessions/13-core-path.session` records one instance of each, at its end.

## Limits

- Duplicate suppression, contacts, transport-code region matching, retransmit timing, and packets the core
  originates are not modelled (PROTOCOL.md section 7); `../unit/mesh_filter_tests.cpp` covers the
  seen-table and real signatures.
- Filesystem faults are not reachable through the protocol; `filter_mesh.h` has switches for them.
- `RepeaterMesh::handleCommand`'s own prefix handling (blank lines, the `XX|` remote header) is not driven;
  the protocol enters at `handlePacketFilterCommand`, with this port's word, and the serial console's reply
  size.
- Built and run on macOS (Apple clang 21, arm64) and on Linux (GCC 13.3, Ubuntu 24.04, aarch64, in a
  container). Not yet built or run on x86-64, which is what GitHub's runners are.
