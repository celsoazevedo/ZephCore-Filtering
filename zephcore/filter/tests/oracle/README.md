# Filter oracle

`filter_oracle` runs the reference packet filter (jhuebert/MeshCore, branch `repeater-filter`, at the commit
in [PIN](PIN)) on the host, behind the line protocol in [PROTOCOL.md](PROTOCOL.md). A second driver that wraps
ZephCore's rewrite and speaks the same protocol can then be fed the same input, and the two outputs compared
line by line. The two implementations cannot share a program: both define `mesh::Packet` and its friends.

The reference is compiled unmodified from a checkout outside this repository. This directory holds only the
driver, the shims the reference lacks, the build scripts, and these documents.

| File | What it is |
|---|---|
| `PIN` | the reference commit; every tool reads it from here (the hash also appears in documents, recorded sessions, and test comments as provenance) |
| `fetch.py` | makes a checkout of the reference at the pin available |
| `build.py` | fetch if needed, configure, build; prints the executable's path |
| `CMakeLists.txt` | builds `filter_oracle`; takes the checkout as `FILTER_ORACLE_SRC` |
| `oracle_main.cpp` | the driver |
| `shim/SHA256.h`, `shim/AES.h` | real SHA-256, HMAC-SHA-256, and AES-128 with the Arduino Crypto API |
| `shim/RegionMapShim.cpp` | the `RegionMap` members used, with the semantics of the real `RegionMap.cpp` |
| `shim/IdentityShim.cpp` | the `Identity` members `Mesh.cpp` links against, without Ed25519 |
| `oracle_client.py` | escaping, a process wrapper, and MeshCore packet builders (real group encryption) |
| `errkinds.py` | the kinds of refusal: the reference's short error for a command, and whether our longer text is of the same kind (PARITY #15) |
| `selfcheck.py` | cases from the reference's test suite, driven through the protocol |
| `PROTOCOL.md` | the protocol |

## Build and run

Needs git, CMake 3.16 or newer, a C++17 compiler, and Python 3; Ninja is used when present.

```sh
python3 zephcore/filter/tests/oracle/build.py              # prints .../build-filter-tests/oracle/filter_oracle
python3 zephcore/filter/tests/oracle/build.py --sanitize   # ASan + UBSan, in build-filter-tests/oracle-san/
python3 zephcore/filter/tests/oracle/build.py --capacity small   # 8 rules, 8 channels, 64-byte advert slices
python3 zephcore/filter/tests/oracle/selfcheck.py          # builds, then runs the cases
python3 zephcore/filter/tests/oracle/selfcheck.py --exe <path>
```

`--capacity` (`default`, `small`, or `RULES,CHANNELS,BUCKET,PAIRS,SPAM`; the names and ranges are in
[../capacity.py](../capacity.py)) builds the reference with other capacities, as its own build flags set them
(`-DFILTER_MAX_RULES`, `-DFILTER_MAX_CHANNELS`, `-DFILTER_ADVERT_BUCKET_BYTES`, `-DDEADPAIR_SLOTS`), into a directory
named with them. `SPAM` is ours alone: the reference always has its scorer. At start-up the oracle writes
`capacity rules=R channels=C bucket=B pairs=P` on stderr.

`build.py` calls `fetch.py`, which uses `FILTER_ORACLE_SRC` when it is set (an existing checkout, used as it is
and required to be at the pin) and otherwise keeps a blobless clone of
`https://github.com/jhuebert/MeshCore.git` in `build-filter-tests/oracle-src/`, checked out at the pin. Both
refuse a checkout whose `HEAD` is not the pin, and so does the CMake configure step. `--build-dir`, `--dest`,
and `--url` override the defaults. By hand:

```sh
cmake -S zephcore/filter/tests/oracle -B <build> -DFILTER_ORACLE_SRC=<checkout> [-DFILTER_ORACLE_SANITIZE=ON]
cmake --build <build>
```

A session:

```
$ printf 'cli add sender=^Alice$\ncli list\ndump\n' | filter_oracle
ok OK - rule 0 added
ok 0: drop sender=^Alice$
ok enabled=1 rl=0 lim=0 cache=0 abort=0 saved=0 eval=0 rules=1 chans=1 rule=0 en=1 act=drop ...
```

`oracle_client.py` builds packets for `rx`, for example a Public-channel text from Alice:

```python
from oracle_client import *
o = Oracle(exe)
o.rx(packet(ROUTE_FLOOD, T_GRP_TXT, group_payload(PUBLIC_PSK, group_text("Alice", "hello"))))
# {'relay': '0', 'hook': '-', 'check': '-', 'content': 'drop', 'cand': '1', 'dec': '1'}
```

## What is compiled, and what is emulated

From the reference, unmodified: the sources its own host test environment builds (`[env:native_packet_filter]`
in `platformio.ini`: `src/Utils.cpp`, `src/Packet.cpp`, `src/helpers/TxtDataHelpers.cpp`, the seven filter
`.cpp` files in `examples/simple_repeater/`, and `test/test_packet_filter/NativeTestStubs.cpp` for `ltoa`), plus
`src/Mesh.cpp` and `src/Dispatcher.cpp`, so the receive path in front of the filter is the core's own code. Its
host shims are used from the checkout by include path: `NativeShim.h` (force-included, as PlatformIO does: the
in-memory `NativeFS`) and `test/mocks/` (`Arduino.h`, whose `millis()` reads the oracle's clock, and
`Stream.h`).

Ours, and why:

- **Crypto.** The reference's `test/mocks/SHA256.h` and `AES.h` are fakes (a byte-mixing loop and a no-op), so
  its test suite never decrypts anything and its channel hashes are not the real ones. `shim/` puts real
  implementations ahead of them on the include path. The oracle checks them at start-up and on `selftest`
  against FIPS 180-2, RFC 4231, FIPS-197 / SP 800-38A vectors, and MeshCore's Public channel hash (`11`),
  and exits with status 2 if one fails. `selfcheck.py` encrypts in Python and the oracle decrypts, which checks
  the pair end to end.
- **RegionMap.** The reference's test stub (`RegionMapStub.cpp`) resolves a `region=` prefix to the first
  match in a fixed table. The real `RegionMap::findByNamePrefix` prefers an exact name, ignores a leading `#`,
  and otherwise takes the *last* match. The shim does what the real one does, over regions the protocol
  defines.
- **Identity.** `Mesh.cpp` needs Ed25519 for adverts and ANON_REQ. The shim verifies every signature and gives
  the node an all-zero shared secret.
- **The repeater around the filter.** `oracle_main.cpp` subclasses `mesh::Mesh` and overrides
  `allowPacketForward`, `searchChannelsByHash`, and `onGroupDataRecv` with `MyMesh`'s bodies, minus radio2,
  the fleet and bot channels, and the battery gate; `rx` brackets one receive as `MyMesh::onRecvPacket` does.
  PROTOCOL.md section 5 restates the whole sequence, and `selfcheck.py` checks that restatement against the
  real core on 3000 random packets.
- **The fork store.** The reference keeps the settings of all its features in one file, `/fork_cfg`, through
  `ForkConfig`. The oracle writes and reads that container with the filter's part alone, by `ForkConfig`'s own
  readers and writers, and imports `/filter_cfg` (version 7) when there is no fork store, as `ForkConfig::begin()`
  does. **When it saves is not the reference's.** `loop` runs the filter's older save timer, 3 s after the latest edit;
  `ForkConfig` saves 3 s after the first unsaved one. So a differential run compares what is saved, not when
  (PARITY #2).
- **The hourly tick of dead pairs.** The repeater's main loop ages the table every hour. A clock step in a session is
  walked in such steps, on the phase the table started with.
- **The switch.** After `switch whole` the driver does not call the reference while its rules are off, so that `filter
  off` does the same as in our port (PROTOCOL.md section 4). By default the reference acts as it is.

Choices the oracle makes where the repeater has state it does not model (PROTOCOL.md section 7): every packet
is a first reception, signatures verify, there are no contacts, the arrival region and the post-filter stock
checks are inputs, the packet slot is zero-filled before parsing (the device reuses a pool slot with stale
bytes), and the clock restarts at 0 on `reboot`.

## Self-check

`selfcheck.py` runs 54 cases in fresh oracle processes: CLI replies, packet verdicts, content rules on really
encrypted group texts, the advert limiter, the rules switch and what it leaves alone, `src=` and `rssi=`, `insert` and
`replace`, dead pairs, the spam scorer, `switch whole` (three cases of our own), persistence (among them recovery from
the backup file), and two core-path cases (TRACE next hop, and the section 5 model). Each case names the reference test
it reproduces, if there is one, and says where the packet had to change to pass through the core (adverts of 100+ bytes,
a direct packet addressed to this node, and a region on flood packets). One case documents a divergence from the reference's test rather than
agreeing with it: the region prefix lookup above.

## Limits

- **Host `long` is 64-bit.** The `snr=` parser does `(int32_t)lroundf(x * 4)` (PacketFilter.cpp:1286).
  For non-finite input or `|x * 4| >= 2^31` the result depends on the platform: on this host `snr=inf` is
  accepted as -0.25 dB and `snr=nan` as 0 dB, where a 32-bit MCU saturates or does something else. A fuzzer
  should keep `snr` endpoints finite and well inside `+-2^29`, or classify those inputs separately. `strtof`
  also accepts hex floats (`0x1p2`) and leading spaces inside quotes.
- **Float formatting.** `filter get`/`list` print SNR with `%.2f`; the oracle uses the host's printf.
- **32-bit save timer.** The oracle's save timer compares 32-bit `millis()` (PersistUtil.h:32), so a pending save that
  sees no `loop` for 2^32 ms or more may not be due. The repeater loops constantly; a fuzzer should run `loop`
  at least once between large clock jumps if it compares save timing.
- **Stale bytes.** A direct TRACE shorter than 9 payload bytes makes the core read its flags byte, and up to
  the SNR byte, beyond the payload (Mesh.cpp:49-58). The oracle zero-fills, the device does not.
- Not modelled: duplicate suppression, fault injection in the filesystem (`NativeFS` can, the protocol does not
  expose it), transport-code region matching, retransmit delays and queueing, and packets the core would send
  in reply.
- The RegionMap and Identity shims restate reference behaviour at this pin. A new pin needs them re-read.
- Built and run on macOS (Apple clang 21, arm64) and on Linux (GCC 13.3, Ubuntu 24.04, aarch64, in a
  container). Not yet built or run on x86-64, which is what GitHub's runners are.

## Reference behaviour worth knowing

Seen while building the oracle; the oracle reproduces all of it.

- `filter add` accepts an interval that the loader's `validRule()` refuses: both ends exclusive, with `lo > hi`
  compared as signed numbers, as in `hops=(3,2)`. It is saved, and the next boot loses that rule and every rule after
  it (PARITY #6).
- Numeric arguments go through `strtol` (CliUtil.h:402), so `prob=+5`, `list +1`, and `throttle=" 7"` are accepted,
  while a rule index (`get +1`) is refused.
- With the rule list full, any `filter add`, malformed or not, answers `Err - rule list full`.
- A first boot provisions `Public` and marks the config dirty, so it is written unprompted.
- `checkContent` reads `millis()` itself while `checkPacket` is handed the time (PacketFilter.cpp:648 vs 555).
