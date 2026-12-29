# Device checks for the packet filter

Tools that run the real repeater firmware and drive its console: `check.py` (console replies, saving,
dead pairs and the spam scorer, capacity, factory reset, damaged files, received packets, the absence of
ZephCore's own filter, and remote admin), `shadow.py` (experimental: live traffic against a prediction), and
`nativesim/` (the same firmware as a Linux process).

**What has been run so far:** everything below under "Native checks", on the native_sim build in a
Linux container (aarch64, Docker on macOS). **Nothing here has been run on a physical board.** The
steps in "On your board" are for that, and the results it reports are the first real ones.

## On your board

You need: the board flashed with a repeater build of this tree, a USB cable, and a computer with Python
3.8 or newer and this repository checked out at the same commit. `pip install pyserial` is optional on
Linux and macOS (the tool falls back to plain tty access) and required on Windows.

### 1. Build and flash

A normal repeater build, as for any ZephCore board; for example a RAK4631:

```sh
west build -b rak4631 zephcore --pristine -- -DEXTRA_CONF_FILE="boards/common/repeater.conf"
```

Flash it the way you always do. Repeater builds include the filter, switched off: a node with no saved
filter configuration relays everything and decrypts nothing until `filter on`.

Optional, to let the tool count flash writes: add `;boards/common/debug.conf` to `EXTRA_CONF_FILE`. Log
lines then appear on the console, and if `Saved filter to /lfs/repeater/jfilter` shows up there, the
"one write per burst" check runs too. Without it that check is skipped.

### 2. Check the starting state

Open the serial console, send these three commands, and close the console again:

```text
filter
filter list
filter chan list
```

A fresh filter answers `off; rules 0/32; chans 1/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0`,
`no rules`, and `0:Public:11`. On a board with 64 KB of RAM or less (the STM32WL boards, for example) both
numbers after the slashes are `8`, and `filter spam` answers `Err - no spam scorer in this build`; that is the
build's capacity, not a fault.

The tool refuses to start otherwise, changes nothing, and says what differs. A board that ran
`1.18.2-zephcore-f1` answers `on; rules 0/32; ...` although nobody typed `filter on`: f1 saved the filter
on at its first boot, and a file keeps the state it was saved with. Run the tool on such a board, or on
one with rules you no longer need, with `--discard-filter-config`: it then resets the filter to the fresh
state (off, no rules, only `Public`, dead pairs and the spam scorer off) before the first check and leaves it
so at the end. If you have rules you want to keep, write them down first: the tool cannot read back the keys
of private channels.

Also send `ver`. An image of this fork answers with a version ending in `-f<N>`, such as
`1.19.2-zephcore-f2 (Build: <date>)`; one without it is upstream ZephCore, whose own dead-pair filter answers
`filter` with a line such as `> on, pairs 0/128, dead 0, ...`. So does `1.19.1-zephcore-f1`, the one release
whose command for this filter is `jfilter`; this tool does not drive it. From `1.19.1-zephcore-f2` on, `jfilter`
is an alias of `filter`.

### 3. Run the console checks

```sh
python3 zephcore/filter/tests/device/check.py --port /dev/ttyACM0
```

(`/dev/cu.usbmodem...` on macOS, `COM5` on Windows.) Nothing else may have the port open. It takes
about 15 minutes, longer on a slow USB-serial bridge. While it runs it:

- types about 1200 commands and reboots the board about 8 times with `reboot`, also right after an edit, which must
  survive (the USB port goes away
  and comes back; the tool waits up to 30 s for the same port name to reappear);
- sets the node name to `<name>-fc` and back;
- adds temporary regions with `region put` (RAM only; removed at the end and gone after any reboot);
- **turns relaying off** (`set repeat off`) while it replays recorded sessions, because they add drop
  rules, including a bare `filter add`, which drops every packet; it turns relaying back on at the end.
  `--keep-repeating` skips those sessions instead;
- switches the filter on for the checks that need it, adds rules and channels, and puts the filter
  back in the fresh state (off) at the end. Its capacity and timing rules all carry `hsize=4`, which
  never occurs on air, so they cannot match live traffic.

The checks follow the capacity the board reports in `filter`, `filter deadpair`, and `filter spam`: the
capacity test fills exactly that many rules and channels, and only recorded sessions made at that capacity are
replayed (25 sessions exist for the default and 6 for the small one; the rest are counted as "recorded at
another capacity", not as failures). The generated sequences need `filter_native` built at the same capacity,
otherwise they are skipped:

```sh
python3 zephcore/filter/tests/differential/build.py                    # 32 rules, 32 channels, spam scorer
python3 zephcore/filter/tests/differential/build.py --capacity small   # 8 rules, 8 channels, no spam scorer
```

(CMake, Ninja, and a C++ compiler; `check.py` finds both builds by itself.)

It never sends `erase` unless you add `--allow-erase`. Do that only if you accept a factory reset of
the whole node: new identity, default name, password, and radio settings, which you then set again.

**Pass:** the last line is `PASS: N passed, 0 failed, M skipped ...` and the exit status is 0.
`SKIP` lines say what this setup cannot show (for example the damaged-file checks, which need flash
access, and the packet checks, which need the native build).

**Fail:** each failure is a line `FAIL <group> <check> -- got ..., want ...`, and the last line starts
with `FAIL:`. Send back:

1. the log file named on the last line (`filter-check-<date>-<time>.log`): every byte sent and
   received, with timestamps, and every result;
2. what was printed in the terminal;
3. the board, the build command, the output of `ver`, and the `filter` status line.

If the tool is interrupted (Ctrl-C) or stops on an error of its own, it restores what it changed: the
fresh filter (waiting until it is saved), relaying back on, the node name, and its temporary regions removed.
If the board went away during that (a `reboot` the tool had typed runs 2 s later), it reconnects once and
tries again. It then prints a warning for each thing it could not restore, and the last line starts with
`INTERRUPTED:` (or `FAIL:`), never `PASS:`. To restore by hand: `filter clear`, `filter chan del <name>`
for every channel, `filter chan add Public 8b3387e9c5cdea6ac9e5edbaa115cd72`, `filter ratelimit advert 0`,
`filter deadpair off`, `filter spam off`, `filter spam threshold 80`, `filter off`, `set repeat on` if it says
relaying was turned off, and `set name <name>` if it names one.

On a live repeater, packets keep arriving while the recorded sessions assume none. A reply that differs
from the recording only in a traffic counter (`hits=`, `limiter`, ...) is counted as equal and listed
in the log; any other difference is a failure.

### 4. Things only a real radio can show

Each of these is code that has run so far only on the native build (with a stand-in radio), never on
a real SoC, radio, or flash. A packet log (`boards/common/packet_logging.conf` added to the build) makes
items 2 and 4 visible on the console: an `RX` line for a received packet and, if relayed, a `TX` line of
the same `type=` and `payload_len=` shortly after. The filter counts and drops only while it is on:
send `filter on` before items 1 to 7 and `filter off` after them to return to the fresh state.

1. **A counting rule climbs with real traffic.** Send `filter add type=advert action=forward`, wait
   15 minutes, and send `filter get 0` twice a few minutes apart. Expect `forward type=advert hits=N air=0s`
   with N above 0 and growing; `filter stats` shows the same N. Remove it with `filter del 0`.
   First execution on hardware of: `RepeaterMesh::allowPacketForward` calling the filter
   (`packetFilterDrops`, `PacketFilter::checkPacket`) on the real receive path, with the real radio's
   airtime estimate.
2. **A drop rule stops relays.** With a second node that can hear the repeater, or with the packet log:
   send `filter add type=advert`, then make the second node (or any node nearby) send a flood advert.
   Expect `filter get 0` to count it and no relay of it: no `TX ... type=4` after its `RX` line, and a
   node that can hear only through this repeater does not receive it. Then `filter del 0` and send the
   advert again: now it is relayed. First execution on hardware of: the drop verdict reaching the
   dispatcher, so the packet is not retransmitted.
3. **A content rule on a stored channel.** `Public` is stored on a fresh node, and its messages are
   decrypted once the filter is on. Send
   `filter add chan=Public text=^FILTERTEST action=forward`, then from a companion near the repeater
   post `FILTERTEST 1` on Public, then `hello`. Expect `filter get 0` to show `hits=1` after both. Then
   `filter add sender=^<your companion name>$ action=forward` and post again: rule 1 counts it. Clean up
   with `filter clear`. First execution on hardware of: `searchChannelsByHash` offering the stored key,
   the core decrypting with it, and `onGroupDataRecv` judging the decrypted text.
4. **The advert limiter.** `filter ratelimit advert 1`, wait 30 minutes. Expect `filter ratelimit` to
   show `cache N` growing as nodes advertise, and `filter` to show `limiter M` above 0 once a node's
   second advert arrives within the hour; in the packet log such an advert has an `RX` line and no `TX`
   line. Restore with `filter ratelimit advert 0`. First execution on hardware of: the per-origin window
   (`onForwardAllowed`, `AdvertLimiter`) on real adverts.
5. **Remote admin.** From a companion app, log in to the repeater as admin and send `filter`,
   `filter add type=advert hsize=4`, `filter list`, and `filter del 0` as CLI commands. Expect the same
   replies as on serial (`OK - rule 0 added`, `0: drop type=advert hsize=4`, `OK - rule 0 deleted`), and
   `filter list` on serial showing the change. First execution over the air of: the `filter` command
   arriving through `onPeerDataRecv` with a sender timestamp, the remote reply limit, and the reply
   travelling back as a text message.
6. **Signal strength.** `filter add rssi=[*,0] action=forward`, then `filter add action=forward`, and wait
   15 minutes. Expect `filter get 0` to count packets and `filter get 1` to stay at `hits=0`: every packet has a
   signal strength, and it is below 0 dBm. Then replace rule 0 with bounds around a neighbour's RSSI from
   the packet log (`filter replace 0 rssi=[-95,-85] action=forward`) and expect both rules to count. Clean up
   with `filter clear`. First execution on hardware of: `noteRxRssi` with the radio driver's RSSI.
7. **The spam scorer.** `filter spam shadow`, wait an hour on a mesh with traffic on Public. Expect `filter spam`
   to show `scored N` growing by one per message, however many neighbours repeat it, and `flagged` near 0. Nothing
   is dropped in this mode. Restore with `filter spam off`.
8. **A power cut.** Send `filter add type=advert hsize=4`, wait 10 seconds, remove all power (USB and
   battery) for 10 seconds, power up: `filter list` shows the rule. Then send
   `filter add type=ack hsize=4` and remove power within one second: after power-up rule 0 is there and
   rule 1 is not (an edit is saved about 3 seconds after the latest change, or before a `reboot`), and `filter`
   answers normally. Clean up with `filter clear`. First execution on hardware of: the filter file written by
   atomic replace on real flash, interrupted by a real power loss (the native build models a power cut
   as killing the process, with no half-programmed flash pages).

### 5. Live-traffic cross-check (experimental)

`shadow.py` compares the repeater's own rule counters with a prediction from its packet log. It needs a
build with `boards/common/packet_logging.conf` added, and `filter_native` on the computer:

```sh
python3 zephcore/filter/tests/differential/build.py         # add --capacity small for a board that holds 8 rules
python3 zephcore/filter/tests/device/shadow.py --port /dev/ttyACM0 --minutes 30
```

Like `check.py` it refuses a filter that is not fresh, changing nothing, unless
`--discard-filter-config` is given. It switches the filter on, installs eleven counting rules (on a board
that holds 8, the first seven and the catch-all; `action=forward`, nothing is dropped), records for the
given time (plus 30 s of settling), reads `filter stats`, restores the fresh filter (off), and prints a
table: per rule, the repeater's count, the predicted count from the receptions it can decide, and the
count if the undecidable ones are added. `CONSISTENT` means every count lies in that range. The capture
is saved as `shadow-<time>.json`; `shadow.py --replay <file>` predicts again from it. Send back the JSON
and the log if it says `INCONSISTENT`.

Known sources of disagreement (each is reported as undecidable where the log allows):

- a packet first heard before the recording began, then heard again inside it (a duplicate the tool
  cannot recognize);
- a duplicate whose first sighting is more than about 140 receptions back (the repeater's seen table
  holds 160);
- a TXT_MSG, REQ, RESPONSE, or PATH addressed to this repeater, or an anonymous request to it: it may be
  consumed with a key only the repeater holds;
- the repeater's own transmissions (other than adverts) heard back from a neighbour;
- a forged advert, when PyNaCl is not installed to check signatures;
- a reception whose RAW and RX lines were split or garbled on the console.

## Native checks

The same firmware as a native_sim Linux process (docs/LINUX_NATIVE.md), in the west workspace container.
One command builds every variant and runs everything:

```sh
bash zephcore/filter/tests/device/nativesim/run.sh           # SKIP_BUILD=1 to reuse the builds
bash zephcore/filter/tests/device/nativesim/run.sh upgrade   # only the upgrade and downgrade step
```

With `SKIP_BUILD=1`, several `run.sh` with different steps can run at the same time: the head of the script names them.
Not `roles` beside the mesh simulation: both use TCP port 5000.

The upgrade step (`nativesim/upgrade.py`, about 45 min with its 4 jobs) takes one flash image from firmware to
firmware, as when a board is flashed: 1.18.2-f1, 1.18.2-f2, 1.18.3-f1, 1.19.0-f1, 1.19.1-f1, 1.19.1-f2,
1.19.2-f1, or plain ZephCore 1.19.1 or 1.19.2, then this version, and back. The settings are typed on the old release.
Each step compares the console's view of the filter (status, every rule in full, every channel, dead pairs, and scorer),
the repeater's other settings (name, radio, passwords, regions, contacts, ...), and the saved files. It covers:

- **upgrades** with 32 rules, 32 channels, and the filter on or off, then a reboot, edits, and a power cycle:
  `<base>/filter` (1.18.2) is copied to `<base>/jfilter` and stays, `<base>/filter_cfg` (1.18.3-f1 and
  1.19.0-f1) is deleted once `jfilter` holds its bytes, and `jfilter` (1.19.1-f1 and later) is used as it is; also a
  node never configured, every release in turn, a detour through plain ZephCore 1.19.1 or 1.19.2, and a build with the
  capacities of a board with 64 KB of RAM;
- **a node saved with the filter off**, but with a rule, an advert window, dead pairs, and the scorer set: with packets,
  that nothing runs on this version until `filter on`, that then all of it does, and that a reboot keeps on and off
  (1.19.2-f1 is the one release where `filter off` stopped the rules only);
- **ZephCore's own filter** used before: its table and its switch in `prefs.json` stay as they are;
- **trouble in the first boot and save**: a full volume, and file system calls that fail (under gdb);
- **going back** to every older firmware, with and without edits there, and returning, for each way a node can
  have come here: what FILTER.md says is found there, and this version's settings afterwards;
- **this version's own settings** (dead pairs, scorer, `src=`, `rssi=`) over reboots.

`--only NAME` runs the scenarios whose names start so. Power cuts at every flash write of the first boot are
`nativesim/powercut/run.sh upgrade`, on the images this step leaves.

It needs ten more builds: `rep-inject-small`, `up-inject` (from the unmodified tree below), `up-f191`, `old-f1`,
`old-f2`, `old-f183`, `old-f190`, `old-f191`, `old-f191f2`, and `old-f192`. 1.19.2-f1 has this tree's Zephyr pin, so its
tree goes beside `zephyr/` (`F192_TREE`, default `/work/ws/zephcore-f192`). The others need a west workspace at their own
Zephyr pin, outside the main one, with their trees exported from the host: 1.18.2-f1 and -f2 (`OLD_WS`, default
`/work/ws182`), 1.18.3-f1 and 1.19.0-f1 (`OLD19_WS`, default `/work/ws190`), and 1.19.1-f1, 1.19.1-f2, and ZephCore
1.19.1 (`OLD191_WS`, default `/work/ws191`):

```sh
docker exec <container> mkdir -p /work/ws182 /work/ws190 /work/ws191
put() { git archive $1 zephcore | docker exec -i <container> tar x -C /work/$2 --one-top-level=$3 --strip-components=1; }
put 1.18.2-zephcore-f2 ws182 zephcore        # `zephcore` is the workspace's manifest
put 1.18.2-zephcore-f1 ws182 zephcore-f1
put 1.19.0-zephcore-f1 ws190 zephcore
put 1.18.3-zephcore-f1 ws190 zephcore-f183
put 1.19.1-zephcore-f2 ws191 zephcore
put 1.19.1-zephcore-f1 ws191 zephcore-f191
put 1.19.1-zephcore ws191 zephcore-up191
put 1e24729f ws zephcore-f192              # 1.19.2-zephcore-f1, whose tag is deleted
put 1.19.2-zephcore ws zephcore-up           # the unmodified tree below
for w in ws182 ws190 ws191; do
  docker exec <container> sh -c "cd /work/$w && west init -l zephcore && west update --narrow -o=--depth=1"
done
```

A native build needs only a few of the modules: before `west update`, `west config manifest.project-filter --
'-.*,+zephyr,+littlefs,+mbedtls,+tf-psa-crypto,+picolibc,+loramac-node,+lora-basics-modem,+cmsis,+cmsis_6,+hal_nordic,+segger,+zcbor'`
cuts the download to about 1.5 GB per workspace. Without these builds the step is reported as skipped.

The dead-pair step (`nativesim/deadpairs.py`, about 11 minutes) runs plain ZephCore until its own filter has saved a
dead pair, then this firmware on the same flash image, on accelerated time: about 23 simulated hours for each of
two cases: ZephCore's filter left on, and left off. It checks every verdict on flood requests and logins (refused, let
through once an hour, and relayed again after an answer), with counters equal to `filter_native`'s, that `filter off` and
`filter deadpair off` each stop the refusals, and that ZephCore's table and switch are unchanged at the end. It needs
`up-inject` too.

The comparison of the room server, the companion, and a repeater without the filter needs ZephCore's own tree of this
version beside `zephyr/`, as `/work/ws/zephcore-up`: see `put` above. `git archive` of the path `zephcore` keeps the
CRLF that `.gitattributes` gives the loramac-node patches.

The repeater is checked at the default capacity and, as `rep-inject-small`, at the small-RAM one (8 rules,
8 channels, 64-byte advert buckets, and no spam scorer, set with `-DCONFIG_ZEPHCORE_FILTER_*`), each against a
`filter_native` built at the same capacity.

How the firmware runs without hardware:

- **Radio.** The stock native build (Femtofox preset) finds no SPI or GPIO device, logs `LoRa device
  not ready`, and carries on to the CLI loop. Since 1.18.3 it then segfaults at its first transmit,
  about 10 s after boot, in upstream's native SX126x driver (with the filter off too), so `run.sh` skips
  the `stock-console` step when that log line appears, and says why. For packet checks the `rep-inject`
  variant replaces the radio with `lora_inject`, a test-only Zephyr LoRa device (`lora_inject/`, added
  with `-DZEPHYR_EXTRA_MODULES` and `inject.conf`/`inject.overlay`, which select ZephCore's SX127x
  operations table: the plain Zephyr LoRa API). Packets appended to a host file are delivered to the
  radio's receive callback; transmits are written to another file. The radio driver itself is not
  exercised.
- **Console.** The native PTY UART, opened raw (`--wait_uart`, so nothing written before the tool
  attaches is lost). Log records share it (`CONFIG_LOG_BACKEND_UART`) and are cut out of the stream.
  `printk_pty.conf` sends printk there too in the packet-logging variant, as on a board.
- **Flash.** A file mapped by the flash simulator: killing the process is a power cut, restarting it a
  power-on. `lfsimg` (built from the workspace's littlefs) reads, writes, and damages files in the image
  while the process is stopped. `reboot` and `erase` end the process (the native_sim reboot stub); the
  tool starts it again on the same image.
- **Clock.** Real time (the native build forces it); the save delay is measured both on the firmware's
  clock (its log timestamps) and on the wall clock (power cuts at chosen delays).

Files: `check.py`, `shadow.py`, `devlib.py` (console, targets, and filter_native), `selftest.py` (offline
tests of the console splitter, the session prefixes, and shadow.py's parser and model; and, against a
simulated board with the firmware's deferred save, the fresh-state handling: for `check.py`, that preflight
changes nothing on a board that is not fresh, resets it and waits for the save with
`--discard-filter-config`, and that the restore after the checks, an interruption, or a tool error leaves
the filter fresh and saved, relaying on, and the node name and regions as found, also when the link closes
during it, with an `INTERRUPTED:` summary; for `shadow.py`, that it changes nothing on a board that is not
fresh, without filter_native, or with an unreadable public key, and that an interruption is followed by
the restore and its save, and a second one during the restore by a warning),
`nativesim/build.sh`, `nativesim/run.sh`, `nativesim/roles.py`, `nativesim/deadpairs.py`, `nativesim/upgrade.py`,
`nativesim/lfsimg.c`, `nativesim/lora_inject/`, `nativesim/inject.{conf,overlay}`, `nativesim/printk_pty.conf`,
and `nativesim/serial_harness.py` (keeps a PTY symlink pointing at the native build across reboots, so
`check.py --port` runs its serial-port path against it).
