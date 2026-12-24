# SPDX-License-Identifier: MIT
"""Filter capacities as the test tools accept them: rules, channels, bytes per advert-limiter bucket, dead-pair
slots, and 1 or 0 for a build with or without the spam scorer. The defaults, the small-RAM defaults and the
ranges are those of zephcore/filter/Kconfig; the small preset is written here and nowhere else in the tests."""

DEFAULT = (32, 32, 512, 128, 1)
PRESETS = {"default": DEFAULT, "small": (8, 8, 64, 128, 0)}
NAMES = ("rules", "channels", "bucket", "pairs", "spam")
RANGES = ((2, 32), (2, 32), (16, 4096), (16, 1024), (0, 1))


def text(values):
    return ",".join(map(str, values))


HELP = "%s or %s (%s; bucket a power of two)" % (
    ", ".join("%s (%s)" % (k, text(v)) for k, v in PRESETS.items()), ",".join(n.upper() for n in NAMES),
    ", ".join("%d..%d" % r for r in RANGES))


def parse(value):
    """The tuple for a preset name, comma-separated numbers or a tuple; ValueError if out of range."""
    if isinstance(value, tuple):
        values = value
    elif value in PRESETS:
        return PRESETS[value]
    else:
        parts = value.split(",")
        if not all(p.isdigit() for p in parts):
            raise ValueError("%r: expected %s" % (value, HELP))
        values = tuple(int(p) for p in parts)
    if len(values) != len(NAMES):
        raise ValueError("%r: expected %s" % (value, HELP))
    for v, (lo, hi), name in zip(values, RANGES, NAMES):
        if not lo <= v <= hi:
            raise ValueError("%r: %s must be %d..%d" % (value, name, lo, hi))
    if values[2] & (values[2] - 1):
        raise ValueError("%r: bucket must be a power of two" % (value,))
    return values
