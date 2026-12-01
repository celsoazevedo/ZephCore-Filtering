# SPDX-License-Identifier: MIT
"""Filter capacities (rules, channels, advert origins) as the test tools accept them: the defaults, the
small-RAM defaults and the ranges of zephcore/filter/Kconfig."""

DEFAULT = (32, 32, 512)
PRESETS = {"default": DEFAULT, "small": (8, 8, 64)}
RANGES = ((2, 32), (2, 32), (1, 4096))
HELP = "default (32,32,512), small (8,8,64) or RULES,CHANNELS,ORIGINS (2..32, 2..32, 1..4096)"


def parse(text):
    """(rules, channels, origins) from a preset name, RULES,CHANNELS,ORIGINS or a tuple; ValueError if out of range."""
    if isinstance(text, tuple):
        values = text
    elif text in PRESETS:
        return PRESETS[text]
    else:
        parts = text.split(",")
        if len(parts) != 3 or not all(p.isdigit() for p in parts):
            raise ValueError("%r: expected %s" % (text, HELP))
        values = tuple(int(p) for p in parts)
    for value, (lo, hi), what in zip(values, RANGES, ("rules", "channels", "advert origins")):
        if not lo <= value <= hi:
            raise ValueError("%r: %s must be %d..%d" % (text, what, lo, hi))
    return values
