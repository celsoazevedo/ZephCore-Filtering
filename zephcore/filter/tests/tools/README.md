# Filter test tools

## `mutate.py`: mutation testing

A manual tool: CI does not run it, and its results stay in its work directory. It breaks the production
filter code on purpose, one change at a time, and checks that a test notices. Needs what `run.py` needs
(Python 3.10+, CMake, Ninja, and GCC or Clang). From the repository root:

```sh
python3 zephcore/filter/tests/tools/mutate.py                          # every mutant of the five host-built files
python3 zephcore/filter/tests/tools/mutate.py PacketFilter.cpp         # one file
python3 zephcore/filter/tests/tools/mutate.py --sample 200 --seed 7    # 200 per file, reproducible
python3 zephcore/filter/tests/tools/mutate.py --functions 'checkPacket|decideMatch'   # plus every mutant there
python3 zephcore/filter/tests/tools/mutate.py --list                   # print the mutants, run nothing
python3 zephcore/filter/tests/tools/mutate.py --only-survivors build-filter-tests/mutation/results.jsonl \
        --sanitize --work build-filter-tests/mutation-asan            # survivors again under ASan + UBSan
python3 zephcore/filter/tests/tools/mutate.py --capacity small         # at 8 rules / 8 channels / 64 origins
```

`--capacity` takes what `run.py` takes: `default`, `small`, or `RULES,CHANNELS,ORIGINS` (2..32, 2..32,
1..4096).

It never writes to the source tree. It snapshots `zephcore/` and `tests/` into the work directory (default
`build-filter-tests/mutation/`), gives each of `--jobs` workers its own copy and Ninja build, and for each
mutant rebuilds only the test areas that link the file (the area table in `../CMakeLists.txt`). Then it runs
their cases, stopping at the first failure. Results:

- **killed**: a case failed, crashed, or timed out (20 times its baseline, at least 10 s);
- **invalid**: the mutant did not compile (not counted; the workers build without `-Werror`, so a
  warning alone does not make a mutant invalid);
- **survived**: every case passed.

`results.jsonl` gets one line per mutant and is appended as the run goes: rerun the same command to resume,
or pass `--fresh`. `report.md` has the score per file (killed / (killed + survived)) and every survivor
with file, line, function, the original and the mutated text, and both lines. `survivors.json` has the
same, for scripts. Results are keyed to the source file's SHA-256, so a changed file is run again.

Mutants are generated from tokens, skipping comments, string literals, `static_assert`, `#include`, and
format attributes:

- relational and equality swaps, with boundary shifts;
- arithmetic, bitwise, and shift swaps, and compound assignments;
- `&&`/`||`, and removal of `!`, `~`, and unary `-`;
- `if`/`while` conditions negated or replaced by `true`/`false`, and a `for` condition replaced by `false`;
- integer and float constants (including `#define` values) plus and minus one;
- `true`/`false` swaps;
- named constants swapped within their family (`FILTER_ACT_*`, `FILTER_IV_*`, `PAYLOAD_TYPE_*`, the record
  offsets, the capacities, ...);
- statement deletion (assignments, calls, `break`, `continue`, and `return;`);
- return values negated (in `bool` functions) or zeroed.

Generation is deterministic: the same source gives the same mutants and IDs, and `--seed` fixes the sample.

A survivor is either equivalent (no input can tell it apart) or a gap. Close a gap with a test whose
expected value comes from the reference (its guide, its tests, or the oracle in `../oracle/`), never from
running our code.

### Last full run

On 2026-12-01, every mutant of the five host-built production files: 4,386 generated, 50 invalid, 4,090
killed, 246 survived (94.3 %). Of the survivors, 215 were judged equivalent, 16 are detectable only under
ASan/UBSan, and 15 only at non-default capacities. A later cleanup removed a few redundant lines from the
production files, so these counts are for the revision before it.
