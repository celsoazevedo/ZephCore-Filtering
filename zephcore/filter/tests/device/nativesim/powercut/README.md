# Power cuts against the filter's saved settings

Brute-force tests that a power cut never loses or corrupts the packet filter's saved settings, run on the real
repeater firmware as a native_sim process (`../`, `../../README.md`). Killing the process is a power cut: its
flash is a file mapped by the flash simulator, so every write made before the kill is in the file and nothing
after it.

**The invariant**, checked after every cut: `<base>/jfilter` holds exactly the bytes last saved before the
edits or exactly the bytes of the state after them (filter_native, built from the same filter code, computes
both), the next boot shows that state in full (status, every rule, every channel, the dead-pair and spam
settings), the file holds what the boot shows (extension block, and rules with `src=` or `rssi=` disabled in
their own records), the volume mounts, and identity and prefs are still there. Which of the two it was is
recorded. Anything else is a violation.

## One command

Inside the west workspace container (docs/LINUX_NATIVE.md):

```sh
bash zephcore/filter/tests/device/nativesim/powercut/run.sh                 # 5000 cuts, about 1.5 h
bash zephcore/filter/tests/device/nativesim/powercut/run.sh --cuts 500      # a tenth of everything
bash zephcore/filter/tests/device/nativesim/powercut/run.sh precise         # one step
```

`--cuts N` sets the cuts during ordinary saves at the default capacity; the other steps scale from it (see
the head of `run.sh`). `--workers W` (default 12) runs that many firmware processes at once; `--seed S`
changes every random choice. `SKIP_BUILD=1` reuses the builds. Results: `$OUT/results/<step>.json` and
`.out` (default `$OUT=/work/build/powercut`); the exit status is 0 only if nothing failed.

## Steps

| Step | Build | What it cuts |
|---|---|---|
| save | rep | ordinary saves near capacity (32 rules, 32 channels): random edit bursts, cut 2.9 to 3.3 s after the last edit (the save is due at 3 s) or at any moment from the first command to 4 s after the last |
| small | rep-small | the same at 8 rules and 8 channels, without the spam scorer |
| slow | rep-slow | the same with the flash simulator's timing on (an erase takes 40 ms, a write 0.3 ms), so a save lasts about 120 ms and timed cuts land inside it |
| cycles | rep-cycles | the same with littlefs `block-cycles = 2`, so metadata pairs relocate every few dozen saves |
| others | rep | filter edits mixed with `setperm` (the ACL write falls due with the filter save) and `set name` typed just before the save; the node name is checked as well |
| reboot | rep, rep-slow | edits, half of them with `setperm`, then `reboot`, which writes what is unsaved 2 s later: cut around that write, or not cut, and then all of it must be saved |
| migrate | rep, rep-slow | the boot that moves `<base>/filter` (f2) or `<base>/filter_cfg` (1.18.3-f1 to 1.19.0-f1) to `jfilter`: `jfilter` must be absent with the source as it was, or a copy; `filter_cfg` is deleted only after that, and the old file is never touched; the next boot finishes the move |
| erase | rep, rep-slow | `erase` with and without unsaved edits: afterwards the settings are the old ones or a fresh filter, never the unsaved edits |
| precise | rep, rep-small, rep-cycles | one save recorded under gdb (`gdbcut.py`); the firmware is then cut at every flash write and erase of it in turn, and images with each op torn are built from the record and booted. Targets: a save near capacity, the first save that compacts the metadata pair, the first that relocates it, the migration, and `erase` |
| precise-reboot | rep | the same for what `reboot` writes with an edit and a `setperm` unsaved: the contacts' file is checked too, and with a write or an erase that fails, once and with every later one, the node still restarts |
| precise-aged | rep, rep-cycles | the same for a save and for `erase`, on the images the save and cycles steps left after hundreds of saves (`--base`) |
| precise-double | rep-cycles | a second cut, at every op of the save that follows a cut inside the relocating save: once just after its first commit to the root pair (an orphan, so that save runs `lfs_fs_deorphan`), once just before its rename (a stale temp file to remove) (`--base-cut`) |
| upgrade | rep | the whole first boot, from power-on, of an image each earlier release left (32 rules, 32 channels, and the repeater's other settings, kept by `../upgrade.py`), and the first save after 1.19.1-f2. Each write and erase in turn is cut, torn, and made to fail with -EIO, once and with every later one (`--faults`). The older file stays until `jfilter` holds the settings, and no other file changes |

In the precise step a live cut is a SIGKILL sent while the firmware is stopped at a breakpoint on
`flash_sim_write` or `flash_sim_erase`, and every live image is compared with the record replayed up to that
op (`live_replay_exact`). `--replayed` builds the cut images from the record instead, without gdb, which is
faster. Torn ops are built offline from the record: a write with only a prefix of its bytes
(every 16-byte program unit of a metadata commit), a write whose last unit has a random subset of its bits
programmed, an erase half done or with random bits set, and the volume format cut after each 4 KB unit.
Every image is then booted, checked as above, and given one more edit, whose save and the boot after it must
work too.

## What the simulator does and does not model

The flash simulator (`zephyr/drivers/flash/flash_simulator.c`) with explicit erase, write unit 1 byte, erase
unit 4 KB: a write only clears bits and fails on a byte that is not erased; an erase sets the unit to 0xFF.
Writes are applied byte by byte to a shared mapping of the flash file, so a kill leaves every completed write
and no later one. Littlefs runs with the firmware's settings (read and program size 16, cache 64, lookahead
32, block cycles 512, and 128 blocks of 4 KB).

Not modelled, so not shown by the live cuts: a word or page half programmed, an erase half done, bits that
read differently each time after an interrupted program or erase, program disturb of neighbouring bits, and
the timing of a real part. The torn-op images stand in for the first two only as static patterns. Data
cached in RAM by a real flash part or controller does not exist here either.

## A violation

Each is kept under `<workdir>/violations/<worker>-<cycle>/`: `pre.bin` (the flash image before the cycle),
`post.bin` (after the cut), `cycle.log` (every byte on the console and every firmware log line), and
`info.json` (seed, commands, and the moment of the cut). `lfsimg post.bin ls` and `lfsimg post.bin get
/repeater/jfilter` read it; booting the firmware with `--flash=post.bin` shows what a user would see.
To run the same commands and cut again from `pre.bin`:

```sh
python3 powercut.py replay <dir> --exe ... --fn ... --lfsimg ... --workdir /tmp/replay --repeat 20
```

A violation found at boot ("after the previous cut") belongs to the cut before it, recorded under `prev`;
its `pre.bin` is the image that cut left.

## Files

`run.sh` (everything), `build.sh` (the builds), `powercut.py` (torture, precise, and replay), `pcutlib.py`
(target, image, model, and edit generator), `gdbcut.py` (the gdb script), and `cycles.overlay`
(`block-cycles = 2` for rep-cycles).
