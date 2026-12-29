# Coverage-guided fuzzing

libFuzzer targets for the host-buildable filter code (`FilterPattern`, `FilterCodec`, `AdvertLimiter`, `DeadPairs`,
`SpamScorer`, `PacketFilter`, and `FilterCli`) and for the receive path through ZephCore's real `Mesh.cpp`, built with ASan
and UBSan. Each target checks invariants after every step, not just that nothing crashed; a failed check
prints its condition and aborts, so libFuzzer keeps the input.

Where this sits among the other angles (`../README.md`): the unit tests pin each contract, the differential
fuzzer (`../differential/`) compares generated sessions with the reference, and these targets mutate raw
bytes under coverage feedback, so they reach inputs the generator never writes (damaged files, odd bytes in
commands and patterns, and packets of any shape) and check properties that hold whatever the reference does.

## Targets

| Target | Input | Checks |
|---|---|---|
| `fuzz_cli` | a starting state, then console commands (the text after `filter`) separated by `\n`; `+N` lets N minutes pass | `filter` and `jfilter` before a command mean the same; the reply ends within 157 bytes (an exactly sized buffer, so ASan sees any write past it); the state invariants; save then load gives the same bytes; a change to the saved bytes arms a save; a refused (`Err`) or read-only command changes nothing saved; an `OK` reply did what it says and left every other rule alone; a rule just added, inserted, or replaced, shown by `get` and added again, is the same rule |
| `fuzz_load` | a u16 cut position, a flags byte (bit 0: the harness computes the file's checksums), then a saved file | load reads within its buffers; the state invariants; the loaded state saves and reloads to itself; the result does not depend on the state it replaces; the result matches the header; a failed header leaves the empty state; **no rule loads enabled without every condition the file gave it**, whatever is wrong with the extension block, and one wrong bit in a saved file never enables a changed rule; a read that stops at the cut loads like the file cut there; a cut file keeps a prefix of the whole file's rules and channels |
| `fuzz_packet` | a starting state, then operations: a received packet (wire bytes through `Packet::readFrom()`, with its RSSI), a decrypted group payload, a packet heard again, one request repeated over hours and its answer, a channel lookup, the switches, counter resets, a command, and a reboot | every operation runs on two copies whose packet slots differ only past the parsed bytes, which must agree in every answer and in their whole state; verdicts are allow, drop, or forward; with the rules off no rule decides or counts a hit, and with the window and the scorer off too everything passes and nothing is counted; a content verdict is what `checkPacket()` returns for the same reception, and never reaches the next packet in the same slot; an advert admitted for relay is dropped within its window, whether the rules are on or not, unless its time slice was full; only a flood request to another node is refused as a dead pair's, with one let through per hold; asking for the tables early changes nothing; the channels offered for a hash are the distinct stored keys with that hash, and none when nothing could use the content; the state invariants |
| `fuzz_pattern` | reason buffer size, a step budget, a pattern, and a subject | the reason stays within its buffer and comes only with a refusal; a valid pattern fits its storage and has at most 8 non-empty alternatives that each compile; an aborted match is a non-match; a match that completes within a budget gives the same answer with the filter's budget (5000), and an abort at 5000 means every smaller budget aborts; with `FUZZ_REFERENCE_SRC`, the reference's `PatternMatch.cpp` gives the same answers, reasons, and aborts |
| `fuzz_mesh` | lines of the oracle protocol (`../oracle/PROTOCOL.md`), plus `grp <channel> <header hex> <plaintext hex> <snr> <region> <air> <stock> [<rssi>]`, which encrypts a payload with a stored channel's key so that it decrypts | a console reply fits 157 bytes; the hooks agree (a filter drop is never relayed, a content drop never reaches the forwarding hook, a relay passed the hook, the forwarding check returns the content verdict of the same packet; with the rules off no rule lets a packet through, with the scorer off too no key is offered, and without a window either everything is allowed); unsaved changes always have a save pending; a flush leaves nothing unsaved; a state that was saved comes back unchanged after a reboot, and a second reboot finds what the first left; the state invariants |

The state invariants (`fuzz_common.h` `checkState()`): counts within capacity; every rule passes
`filterRuleValid()` and names only stored channels; every rule's cached `prob=` salt equals the digest of its
bytes; every channel has a name and a 16- or 32-byte key; saved airtime is at most evaluated airtime (unless the
dead pairs, working alone, refused a request, which counts as saved and not as evaluated), and at least the sum
of the rules' dropped airtime; no advert slice holds more origins than it may, and none without a window; one
slot per dead pair, a dead one with the unanswered requests for it, none kept past its time; the scorer drops no
more messages than it flagged, and flags no more than it scored.

The starting state (`buildState()`) is empty, fresh, a raw file, or a file assembled from record bytes with
the CRC added by the harness, with or without an extension block, so mutations reach every field without having to forge
a CRC. Region
names for `region=` can come from the input too.

`fuzz_packet` refuses a flood advert shorter than 100 bytes, as `Mesh::onRecvPacket()` does before any
forwarding check: the advert limiter hashes the whole public key without a length check, so the public API reads stale
bytes for a shorter one.

`fuzz_mesh` uses `../differential/native_driver.h` and `native_identity.h`, so every advert signature
verifies.

## Building and running

Linux with clang (libFuzzer), CMake, and Ninja; on macOS, Apple clang has no libFuzzer, so use a Linux
container. From the repository root:

```sh
zephcore/filter/tests/fuzz/run.sh 3600                 # every target for an hour, in parallel, default capacity
zephcore/filter/tests/fuzz/run.sh 1200 small           # the sizes of a 64 KB board, without the spam scorer
zephcore/filter/tests/fuzz/run.sh 600 default cli load # some targets only
FUZZ_REFERENCE_SRC=build-filter-tests/oracle-src zephcore/filter/tests/fuzz/run.sh 600 default pattern
```

`run.sh` builds into `build-filter-tests/fuzz-<capacity>/build/`, writes seeds there with `make_seeds.py`
(from the recorded sessions and the unit tests' literals), adds `corpus/` from this directory, and keeps the
growing corpus in `corpus/<target>/`, the logs in `<target>.log`, and any crash in `artifacts/<target>/`. It
exits 1 when any target left an artefact.

To reproduce or explain an artefact:

```sh
build-filter-tests/fuzz-default/build/fuzz_cli CRASH_FILE                 # runs it once
FUZZ_TRACE=1 build-filter-tests/fuzz-default/build/fuzz_cli CRASH_FILE    # cli, mesh: each command and reply
build-filter-tests/fuzz-default/build/fuzz_cli -minimize_crash=1 -max_total_time=60 CRASH_FILE
```

Without libFuzzer (GCC, Apple clang), `-DFUZZ_LIBFUZZER=OFF` links `replay_main.cpp` instead, which runs
the files and directories given once each, still under ASan and UBSan:

```sh
cmake -S zephcore/filter/tests/fuzz -B build-filter-tests/fuzz-replay -G Ninja -DFUZZ_LIBFUZZER=OFF
cmake --build build-filter-tests/fuzz-replay
build-filter-tests/fuzz-replay/fuzz_cli zephcore/filter/tests/fuzz/corpus/cli
```

Options: `-DFUZZ_CAPACITY=R,C,B,P,S` ([../capacity.py](../capacity.py)), `-DFUZZ_SANITIZE=OFF`, `-DFUZZ_COVERAGE=ON` (LLVM source-based coverage,
for measuring what a corpus reaches), and `-DFUZZ_REFERENCE_SRC=<reference checkout>`.

**How long.** An hour per target at the default capacity and 20 minutes at the small one after a change to the filter,
and a few minutes as a smoke test, which is what CI runs. `fuzz_cli` and
`fuzz_packet` run about 100 to 300 inputs a second, because every step saves and reloads the whole state;
the others run hundreds to tens of thousands.

## Corpus

`corpus/<target>/` is a small seed corpus: the inputs of the last run's corpora, at both capacities, that
together reach every edge they reached in the production files, chosen by libFuzzer's `-set_cover_merge=1`
with `-use_counters=0` on a build that instruments only those files. To redo it after a run:

```sh
for f in FilterPattern FilterCodec AdvertLimiter DeadPairs SpamScorer PacketFilter FilterCli \
	third_party/tinyregex/TinyRegex; do
	echo "src:*/zephcore/filter/$f.cpp"
done >allow.txt && echo 'fun:*' >>allow.txt
CC=clang CXX=clang++ cmake -S zephcore/filter/tests/fuzz -B build-filter-tests/fuzz-merge -G Ninja \
	-DFUZZ_SANITIZE=OFF -DCMAKE_CXX_FLAGS=-fsanitize-coverage-allowlist=$PWD/allow.txt
cmake --build build-filter-tests/fuzz-merge
build-filter-tests/fuzz-merge/fuzz_cli -set_cover_merge=1 -use_counters=0 NEW_DIR \
	build-filter-tests/fuzz-default/corpus/cli build-filter-tests/fuzz-small/corpus/cli
```

## Last long run

Of the targets as they were in 1.19.1-f1, before dead pairs, the spam scorer, and the rules switch of 1.19.2-f1.
2026-12-03, clang 18, Ubuntu 24.04, ASan and UBSan, every target in parallel. No crash, sanitizer report, leak,
timeout, or failed invariant in the filter code. Executions, the corpus at the end (inputs and size), and
libFuzzer's edge count (all instrumented code, harness and mesh core included):

| Target | 1 h default: executions | corpus | edges | 20 min 8,8,64: executions | corpus | edges |
|---|--:|--:|--:|--:|--:|--:|
| `fuzz_cli` | 337,304 | 1,239 / 1.6 MB | 1,082 | 311,548 | 1,217 / 1.5 MB | 1,066 |
| `fuzz_load` | 30,662,995 | 128 / 78 KB | 348 | 12,893,440 | 109 / 54 KB | 341 |
| `fuzz_packet` | 426,267 | 1,387 / 4.1 MB | 1,590 | 330,598 | 1,382 / 4.1 MB | 1,590 |
| `fuzz_pattern` | 113,070,767 | 608 / 18 KB | 315 | 13,204,424 | 604 / 18 KB | 315 |
| `fuzz_mesh` | 1,081,920 | 2,526 / 8.6 MB | 3,001 | 614,571 | 2,346 / 8.5 MB | 2,968 |

Two checks were added during the run and fuzzed again from those corpora: the `filter get` / `filter add`
round trip of `fuzz_cli` (30 min default, 250,569 executions; 20 min small, 309,853), and the second reboot
of `fuzz_mesh` against the `filter_mesh.h` that migrates the old config file (30 min, 505,165; 20 min,
658,867). In all, 174.7 million executions; every corpus then replayed clean through the final harnesses at
both capacities.

Production code the corpora reached, by LLVM source-based coverage: lines 1988/2005 at the default capacity
and 1991/2005 at 8,8,64; branch outcomes 1353/1424 and 1351/1424. The committed corpus reaches at least as
much at each capacity. Every line and branch the corpora reached is also reached by the unit tests, except
the clamps in `parseGroupText()` for a decrypted payload longer than 189 bytes, which `fuzz_packet` passes and
the mesh core never does (it decrypts at most 181).
