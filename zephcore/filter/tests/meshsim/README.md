# The packet filter across a simulated mesh

The other filter tests run one node. These run seven: four real repeater firmwares and two real companion
firmwares as native_sim Linux processes, joined by a simulated air, plus one Python node that sends
crafted packets. Each scenario checks that a rule on one repeater stops the packets the guide
([../../docs/FILTER.md](../../docs/FILTER.md)) says it stops, and nothing else: by what arrives at the far
side, and by that repeater's own `filter get` counters.

## Running

Inside the west workspace container (docs/LINUX_NATIVE.md), one command builds the three firmwares and runs
every scenario:

```sh
bash zephcore/filter/tests/meshsim/run.sh
SKIP_BUILD=1 SEED=2 bash zephcore/filter/tests/meshsim/run.sh --only s0,s1
```

It takes about 10 minutes after the build, needs TCP ports 5000 and 5001 free, and ends with
`PASS: N checks, 0 failed` (exit status 0) or `FAIL: ...`. `west build` needs the Python package
`jsonschema` (`pip install jsonschema` if the container lacks it). Logs go to `$OUT/run-seed<seed>/`
(default `OUT=/work/build/meshsim`): `air.jsonl` (every transmit and every reception decision),
`consoles.log` (every repeater console byte and companion frame), `results.json`, and per node
`stdout.log`, `tx.txt` (lora_inject's log), and `flash.bin`.

## Topology

```text
      X ---- R4 -----+          X       virtual node (Python), sends crafted flood packets
             | \      |          CA, CB  companions "Alice" and "Bob": real firmware, driven over TCP
   CA --- R1 - R2 - R3 --- CB    R1..R4  repeaters with the filter: real firmware, driven over the console
            \_______/
            bypass via R4
```

The line `CA-R1-R2-R3-CB` is always up. R4 is linked to R1 and R3 only in the bypass scenarios (s8, s10), and
to R2, with X behind it, only in the `path=` (s5) and `rssi=` (s12) scenarios. X is within R2's own range, at
-115 dBm, only in s12 and s13. Rules always go on R2, the middle repeater.
Before each scenario every repeater's filter is reset to the fresh state (off, no rules, `Public` only).

## What is real and what is not

- **Real firmware:** the repeaters (the repeater build of this tree) and both companions (the companion
  build, on TCP ports 5000 and 5001; the port is a build option, so there are two builds). Companions send
  adverts, channel messages, direct messages, logins, and remote CLI commands through the companion protocol,
  as an app does, and their apps' view of received messages is read back the same way. All encryption,
  signing, routing, path learning, ACKs, and relaying is the firmware's.
- **Injected:** only X's packets, built with `oracle_client.packet`: flood `TXT_MSG` packets with opaque
  payloads, which repeaters relay without decrypting, and in s13 messages on Public under many names. A real
  originator there would need a third companion build.
- **The radio** is the test-only `lora_inject` device (../device/nativesim/lora_inject), used unchanged: one
  pair of files per node. The radio driver is not exercised.
- **Seed:** `--seed` (`SEED`) fixes the air's loss decisions and each firmware's entropy (native_sim
  `--seed`), so identities and repeater IDs repeat from run to run and the firmware's random delays start
  from the same state. Channel messages carry timestamps from a sequence set by the seed, so their bytes,
  the loss decisions on them, and `prob=` rolls repeat too; adverts and DMs carry the wall clock. The
  processes run in real time, so the order of events, and with it the collisions, can still vary.

## How a result is read

- **Where a packet went** comes from the air's own record (`air.jsonl`): a packet is identified by its
  payload, which relaying does not change. "Stopped at R2" means R2 never transmitted it and neither R3 nor
  CB received it; "reaches CB" means the air delivered it to CB. Channel messages and DMs are also checked
  in CB's app view (the companion protocol's message queue).
- **Expected hits** are counted from what R2's firmware actually received (lora_inject's `rx ... ok`
  lines), as the guide says the filter is asked: once per flood packet, on its first hearing (not for a
  packet R2 sent itself and heard back), and on every hearing of a direct packet whose next hop is R2.
- **Remote admin** is paced like a person: the harness waits for 2 s of quiet air after a login and before
  each remote command. Without that, a reply sent while a neighbour was still relaying the login's returned
  path was once lost to half duplex (the stand-in radio has no CAD, so nothing held the sender back).

## The air (air.py)

- **Range:** an undirected link list with a fixed SNR and RSSI per link (8 dB and -85 dBm on the line, 6 dB and
  -90 dBm on R4's links, -4 dB and -115 dBm between X and R2), switched on and off by the scenarios.
- **Airtime:** the Semtech time-on-air formula lora_inject uses (explicit header, CRC on, preamble 32 at
  SF7), at the radio settings the repeaters report (`get radio`: 869.618 MHz, 62.5 kHz, SF7, CR 4/5). A
  reception is delivered at the end of the sender's airtime.
- **Loss:** a probability per link (0 except in s9). Each decision is a hash of the seed, sender, receiver,
  packet bytes, and repeat count, so it does not depend on timing.
- **Collisions:** two receptions overlapping in time at one receiver are both lost (no capture effect;
  `capture_db` adds a simple one, unused here).
- **Half duplex:** a node loses any reception that overlaps one of its own transmits; the firmware is also
  deaf while lora_inject's transmit runs, and lora_inject logs that.

## Scenarios

| Id | What | Expected (from FILTER.md) |
|---|---|---|
| s0 | Baseline: no rules, filter off; adverts, four channels, a flood DM, then a direct DM | Everything reaches CB, the DM learns a path; no repeater counts anything |
| s1 | `type=advert`, `route=direct`, `hops=[1,*]` drop rules on R2, one at a time | That traffic stops at R2 (R3 and CB never hear it), the rest flows; hits equal the matching packets R2 judged |
| s2 | `chan=#alpha`, `chan=#beta text=^SPAM`, `sender=^Carol$`; R2 stores Public, #alpha, #beta, not #gamma | Only those messages stop; #gamma is never affected, even when its text or sender matches; hits per rule exact |
| s3 | `action=forward` rules; a forward rule previewing the drop below it, then removed | Nothing stops while forward rules match; they count; `air:0s`; the drop takes over when the preview goes |
| s4 | `filter ratelimit advert 1`, a forward rule for adverts; 3 adverts from CA, 2 from R1; then `set repeat off` and on | The first advert of each origin passes, the rest stop; `limiter 3`, `cache 2`; the forward rule does not exempt; `filter ratelimit clear` lets the next one through; an advert refused by `set repeat off` does not use up the window; with `filter off` adverts flow, and `filter on` limits them again |
| s5 | `route=flood path=^<R4's first 3 bytes>` on R2; X behind R4 | X's floods stop at R2, CA's (first relay R1) flow; the 3-byte entry is compared over the 2-byte IDs on air |
| s6 | A rule added while off, then `filter on`, `filter off`, `filter on` | Off: flows and counts nothing; on: stops; off: flows again, count unchanged |
| s7 | CA logs in to R2 over the mesh and edits its rules; a drop rule for the admin's own types, then a catch-all, on R2; CA manages R3 through that catch-all, without and with the guide's forward rule on top | Remote edits apply and stop the traffic; R2's own filter never blocks logging in to R2 or its replies; the catch-all silences R3's admin until the forward rule is moved to the top; both rules' hits equal the packets R2 judged |
| s8 | `chan=#alpha` on R2 with the bypass R1-R4-R3 up | R2 still drops it, but it reaches CB via R4 |
| s9 | 25% loss on every link and collisions, `chan=#alpha` on R2 | No #alpha message ever passes R2; R2's hits equal the #alpha packets it actually received |
| s10 | The same `chan=#alpha prob=50` on R2 and R4, bypass up | Each message is dropped by both or relayed by both (the roll depends on the packet and the rule only); one dropped by both never gets past them; equal hits |
| s11 | `src=<CA's ID byte>` on R2; a DM, an advert, and a Public message from CA, a DM from CB | CA's DM stops at R2; its advert and Public message, which carry no source byte, and CB's DM flow; hits equal CA's request, response, message, and path packets R2 judged |
| s12 | `rssi=[*,-100)` on R2; X heard by R2 at -115 dBm, then through R4 at -90 dBm; then rules whose bounds are -115 | Only what R2 itself hears weakly stops; the bounds are inclusive or exclusive as written |
| s13 | `filter spam drop` on R2; X sends one line under 8 random names, during the warm-up and after 130 names ended it; then `filter spam shadow` | Flagged but not dropped during the warm-up; after it the last copies stop at R2, while CA's message, a known name's short message over the same hop, and the same line on a channel R2 does not store flow; the drop count equals the copies not relayed; in shadow mode the copy flows; with `filter off` it flows and is not scored; `filter on` starts a new warm-up |

## What this does not show

- Real radio timing: the stand-in radio has no CAD, no RX duty cycle, no preamble detection, and no
  interrupt latency; delays are host scheduling, not a radio's.
- Listen-before-talk: ZephCore's forward delay is a random slot in a short LBT window that relies on CAD to
  let the first sender win. With no CAD, two repeaters that hear the same flood at once send within tens
  of milliseconds of each other. In s10, R2's and R4's copies collide at R3 every time both relay, so
  delivery there is not checked; s8 has only one relay and is.
- Real collisions and the capture effect: the collision model is all-or-nothing. Collisions do happen,
  mostly when R1 and R3 relay the same flood at once and it collides at R2; that copy is a duplicate, so
  nothing changes. Without CAD they are more frequent than listen-before-talk would allow.
- The advert window's expiry: the limiter runs on uptime and the smallest window is 1 hour of real time.
- Region rules and `throttle=` across several nodes (covered on one node by the other tests).
- Anything about a physical board, its flash, or its radio driver.
