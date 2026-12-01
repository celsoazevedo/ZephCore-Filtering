# TinyRegex

The regex engine behind the filter's `sender=` and `text=` patterns. `FilterPattern.cpp` adds `|` alternation
and add-time validation on top of it.

## Origin

[kokke/tiny-regex-c](https://github.com/kokke/tiny-regex-c), as modified by the reference
([jhuebert/MeshCore](https://github.com/jhuebert/MeshCore), branch `repeater-filter`), at the reference commit
`602d3f4bc4c0c040597f4aacc155d098bc07299d`:

| Here | Reference |
|---|---|
| `TinyRegex.h` | `examples/simple_repeater/TinyRegex.h` |
| `TinyRegex.cpp` | `examples/simple_repeater/TinyRegex.cpp` |

The reference added a per-call step budget (`re_set_step_budget()`, `re_budget_exhausted()`), rejection of
patterns longer than the engine's 30 symbols, byte-wise comparison of literals >= 0x80, and "match nothing" for a
quantifier or anchor used as an operand. `TinyRegex.h` lists the changes. The reference does not record which
upstream commit it started from.

## Licence

kokke/tiny-regex-c is public domain (The Unlicense). The reference's changes are part of jhuebert/MeshCore,
which is MIT licensed: see [../../LICENSE-MeshCore.txt](../../LICENSE-MeshCore.txt).

## Kept verbatim

Both files are byte-identical to the reference and keep its indentation and style. A change is made here only to
fix a build failure or a bug, and each one is fenced with a `// ZEPHCORE-FILTER:` comment so that a diff against
the reference shows nothing else. There are none at present. A new reference commit is taken by copying the two
files again.

To compare against a checkout of the reference:

```sh
diff -u <reference>/examples/simple_repeater/TinyRegex.h   zephcore/filter/third_party/tinyregex/TinyRegex.h
diff -u <reference>/examples/simple_repeater/TinyRegex.cpp zephcore/filter/third_party/tinyregex/TinyRegex.cpp
```

Both commands print nothing while the files are unchanged.
