/*
 * SPDX-License-Identifier: MIT
 * FilterPattern - the sender=/text= pattern language: TinyRegex plus top-level '|' alternation.
 * Ported from the reference's examples/simple_repeater/PatternMatch.{h,cpp}.
 *
 * '|' splits a pattern into alternatives, tried in order; the first match wins. A '|' after '\' or inside
 * [...] is a literal. Anchors bind to their own alternative and there are no groups: "^(A|B)$" is the
 * alternatives "^(A" and "B)$". Matching skips an empty or unparsable alternative and has no count limit, so
 * a stored pattern that filterPatternValid() would now refuse keeps its other alternatives.
 *
 * Step budget: TinyRegex charges one step on each entry to matchpattern/matchstar/matchplus/matchquestion,
 * and re_matchp() refills it, so every alternative gets the whole budget. Nothing in the filter calls
 * re_set_step_budget(): the budget is TinyRegex's RE_STEP_BUDGET_DEFAULT, 5000. Running out ends the
 * evaluation as a non-match.
 *
 * TinyRegex recurses at most 15 levels: each level consumes two of a pattern's at most 30 compiled objects.
 * It compiles into static buffers and keeps the budget in globals: main thread only.
 */

#pragma once

#include <stddef.h>

/* Buffer size that holds every reason filterPatternValid() writes. */
#define FILTER_PATTERN_ERR_MAX 48

/* Most alternatives a pattern may have when a rule is added. */
#define FILTER_PATTERN_MAX_ALTS 8

/* Syntax-check a pattern when a rule is added. `err` (at least err_sz >= 1 bytes) is always
 * written: a short reason phrase for a rejection made here, empty when the regex engine itself
 * rejected the pattern or it was too long. */
bool filterPatternValid(const char *pattern, char *err, size_t err_sz);

/* True if the pattern matches anywhere in `subject`. `aborted` may be NULL; otherwise it is
 * written on every call: true when the step budget ran out (which is a non-match). */
bool filterPatternMatches(const char *pattern, const char *subject, bool *aborted);
