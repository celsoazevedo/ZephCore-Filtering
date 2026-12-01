/*
 * SPDX-License-Identifier: MIT
 * FilterPattern - '|' alternation and add-time validation over TinyRegex.
 * Ported from the reference's examples/simple_repeater/PatternMatch.cpp.
 */

#include "FilterPattern.h"

#include <stdio.h>
#include <string.h>

#include "FilterRule.h"
#include "third_party/tinyregex/TinyRegex.h"

/* Holds the longest storable pattern with its NUL. */
#define SPLIT_BUF_LEN ((FILTER_SENDER_LEN > FILTER_TEXT_LEN) ? FILTER_SENDER_LEN : FILTER_TEXT_LEN)

/* Copy `pattern` into `buf` with every top-level '|' replaced by a NUL, so the alternatives follow each other
 * as C strings. The byte after a '\' and the bytes of a [...] class are never split points. Returns the number
 * of alternatives, empty ones included, or 0 if the pattern does not fit `buf`. */
static int splitAlternatives(const char *pattern, char *buf, size_t buf_sz)
{
	size_t len = strlen(pattern);

	if (len >= buf_sz) {
		return 0;
	}
	memcpy(buf, pattern, len + 1);

	int alts = 1;
	bool in_class = false;

	for (size_t i = 0; i < len; i++) {
		char c = buf[i];

		if (c == '\\') {
			i++;
		} else if (in_class) {
			in_class = (c != ']');
		} else if (c == '[') {
			in_class = true;
		} else if (c == '|') {
			buf[i] = '\0';
			alts++;
		}
	}
	return alts;
}

bool filterPatternValid(const char *pattern, char *err, size_t err_sz)
{
	char buf[SPLIT_BUF_LEN];

	err[0] = '\0';
	int alts = splitAlternatives(pattern, buf, sizeof(buf));
	if (alts == 0) {
		return false;
	}
	if (alts > FILTER_PATTERN_MAX_ALTS) {
		snprintf(err, err_sz, "too many alternatives (max %d)", FILTER_PATTERN_MAX_ALTS);
		return false;
	}

	const char *alt = buf;
	for (int i = 0; i < alts; i++, alt += strlen(alt) + 1) {
		if (alt[0] == '\0') {
			snprintf(err, err_sz, "empty alternative");
			return false;
		}
		if (re_compile(alt) == NULL) {
			return false;
		}
	}
	return true;
}

bool filterPatternMatches(const char *pattern, const char *subject, bool *aborted)
{
	char buf[SPLIT_BUF_LEN];

	if (aborted != NULL) {
		*aborted = false;
	}
	int alts = splitAlternatives(pattern, buf, sizeof(buf));

	const char *alt = buf;
	for (int i = 0; i < alts; i++, alt += strlen(alt) + 1) {
		/* filterPatternValid() refuses these; a stored pattern keeps its other alternatives */
		if (alt[0] == '\0') {
			continue;
		}
		re_t re = re_compile(alt);
		if (re == NULL) {
			continue;
		}
		int match_len;
		int idx = re_matchp(re, subject, &match_len);
		if (re_budget_exhausted()) {
			if (aborted != NULL) {
				*aborted = true;
			}
			return false;
		}
		if (idx >= 0) {
			return true;
		}
	}
	return false;
}
