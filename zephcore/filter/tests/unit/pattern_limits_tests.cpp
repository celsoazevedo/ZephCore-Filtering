/*
 * SPDX-License-Identifier: MIT
 * FilterPattern limits: pattern lengths, alternative count, bytes >= 0x80, empty inputs and the step budget.
 * Expected values follow the reference's PatternMatch.cpp and TinyRegex.cpp at the pinned commit.
 */

#include "test.h"

#include <FilterPattern.h>

#include <cstring>
#include <string>

namespace {

bool matches(const char *pattern, const char *subject)
{
	return filterPatternMatches(pattern, subject, nullptr);
}

bool valid(const char *pattern)
{
	char err[FILTER_PATTERN_ERR_MAX];
	bool ok = filterPatternValid(pattern, err, sizeof(err));
	CHECK(!ok || err[0] == '\0');
	return ok;
}

std::string reason(const char *pattern)
{
	char err[FILTER_PATTERN_ERR_MAX];
	CHECK(!filterPatternValid(pattern, err, sizeof(err)));
	return err;
}

/* Result and abort flag of one match; the flag starts true so a missed write shows. */
bool matchesAborted(const char *pattern, const std::string &subject, bool *aborted)
{
	*aborted = true;
	return filterPatternMatches(pattern, subject.c_str(), aborted);
}

} /* namespace */

TEST(senderLength, "FILT-PATTERN-025", "Longest storable sender pattern, and one byte more")
{
	const char *s31 = "^Alice$|^Bob$|^Carol$|^Dan$|^Ed";
	const char *s32 = "^Alice$|^Bob$|^Carol$|^Dan$|^Ed$";
	CHECK(strlen(s31) == 31 && strlen(s32) == 32);
	CHECK(valid(s31));
	CHECK(matches(s31, "Edward"));
	CHECK(matches(s31, "Dan"));
	CHECK(!matches(s31, "Bobby"));
	/* the 31-byte sender limit is the caller's check: 32 bytes still split and compile here */
	CHECK(valid(s32));
	CHECK(matches(s32, "Ed"));
	CHECK(!matches(s32, "Edward"));
}

TEST(textLength, "FILT-PATTERN-026", "Longest storable text pattern, and one byte more")
{
	const char *t63 = "^PING1$|^PING2$|^PING3$|^PING4$|^PING5$|^PING6$|^PING7$|^PING8$";
	const char *t64 = "^PING10$|^PING2$|^PING3$|^PING4$|^PING5$|^PING6$|^PING7$|^PING8$";
	CHECK(strlen(t63) == 63 && strlen(t64) == 64);
	CHECK(valid(t63));
	CHECK(matches(t63, "PING1"));
	CHECK(matches(t63, "PING8"));
	CHECK(!matches(t63, "PING8x"));
	CHECK(!matches(t63, "PING9"));
	CHECK(reason(t64) == "");
	bool aborted;
	CHECK(!matchesAborted(t64, "PING2", &aborted));
	CHECK(!aborted);
	CHECK(!matchesAborted(t64, "PING10", &aborted));
	CHECK(!aborted);
}

TEST(alternativeCount, "FILT-PATTERN-027", "Eight and nine alternatives, and the order of the checks")
{
	CHECK(valid("a|b|c|d|e|f|g|h"));
	CHECK(matches("a|b|c|d|e|f|g|h", "h"));
	CHECK(reason("a|b|c|d|e|f|g|h|i") == "too many alternatives (max 8)");
	/* the count is checked before any alternative */
	CHECK(reason("||||||||") == "too many alternatives (max 8)");
	CHECK(reason("|||||||") == "empty alternative");
	/* alternatives are checked in order, emptiness then the engine */
	const std::string deep(30, 'a');
	CHECK(reason((deep + "|").c_str()) == "");
	CHECK(reason(("|" + deep).c_str()) == "empty alternative");
	CHECK(reason("A||[a") == "empty alternative");
	CHECK(reason("A|[a|") == "");
	/* matching has no count limit and skips alternatives the engine refuses */
	CHECK(matches("a|b|c|d|e|f|g|h|i", "i"));
	CHECK(matches("A|BC\\", "A"));
	CHECK(!matches("A|BC\\", "BC"));
	CHECK(matches((deep + "|b").c_str(), "b"));
	CHECK(!matches((deep + "|b").c_str(), deep.c_str()));
}

TEST(highBytes, "FILT-PATTERN-028", "Bytes >= 0x80 in pattern and subject")
{
	CHECK(matches("Bot", "\xF0\x9F\x98\x80" "Bot" "\xF0\x9F\x98\x80"));
	CHECK(matches("^\xC2\xA3$", "\xC2\xA3"));
	CHECK(!matches("^\xC2\xA3$", "\xC2\xA4"));
	CHECK(matches("^\xFF$", "\xFF"));
	CHECK(!matches("^\xFF$", "\x7F"));
	CHECK(matches("^\\\xC2\xA3$", "\xC2\xA3"));
	CHECK(matches("^.$", "\xA3"));
	CHECK(matches("^.$", "\xFF"));
	CHECK(matches("^[\xC2\xA3]+$", "\xC2\xA3"));
	CHECK(!matches("^[\xC2\xA3]+$", "a"));
	CHECK(matches("^[\x80-\xBF]$", "\xA3"));
	CHECK(!matches("^[\x80-\xBF]$", "\xC2"));
	CHECK(!matches("^[\x80-\xBF]$", "a"));
	CHECK(matches("^[^\x80-\xFF]+$", "abc"));
	CHECK(!matches("^[^\x80-\xFF]+$", "ab\xC2\xA3"));
	CHECK(!matches("^\\d$", "\xB2"));
	CHECK(matches("^\\D$", "\xB2"));
	CHECK(valid("\xC2\xA3|x"));
	CHECK(matches("\xC2\xA3|x", "x"));
	CHECK(matches("\xC2\xA3|x", "a\xC2\xA3"));
	CHECK(!matches("\xC2\xA3|x", "\xC2"));
}

TEST(emptySubject, "FILT-PATTERN-029", "Empty subject; a match that starts at the end of the subject is no match")
{
	CHECK(matches("^$", ""));
	CHECK(matches("^", ""));
	CHECK(matches("^.*", ""));
	CHECK(matches("^.*$", ""));
	CHECK(matches("a|^$", ""));
	CHECK(!matches("a", ""));
	/* TinyRegex re_matchp(): an unanchored match found at the terminating NUL is reported as none */
	CHECK(!matches(".*", ""));
	CHECK(!matches("x*", ""));
	CHECK(!matches("a?", ""));
	CHECK(!matches("$", ""));
	CHECK(!matches("$", "abc"));
	CHECK(!matches("x*$", "abc"));
	CHECK(matches(".*", "x"));
	CHECK(matches("c$", "abc"));
}

TEST(emptyPattern, "FILT-PATTERN-030", "Empty pattern is refused and never matches")
{
	CHECK(reason("") == "empty alternative");
	bool aborted;
	CHECK(!matchesAborted("", "", &aborted));
	CHECK(!aborted);
	CHECK(!matchesAborted("", "anything", &aborted));
	CHECK(!aborted);
}

TEST(budgetSize, "FILT-PATTERN-031", "The step budget is 5000 steps per alternative")
{
	/* "a" costs one step per subject position tried, the terminating NUL included, and one more to finish a match */
	bool aborted;
	CHECK(!matchesAborted("a", std::string(4999, 'b'), &aborted));
	CHECK(!aborted);
	CHECK(!matchesAborted("a", std::string(5000, 'b'), &aborted));
	CHECK(aborted);
	CHECK(matchesAborted("a", std::string(4998, 'b') + "a", &aborted));
	CHECK(!aborted);
	CHECK(!matchesAborted("a", std::string(4999, 'b') + "a", &aborted));
	CHECK(aborted);
	/* the budget restarts for every alternative */
	CHECK(matchesAborted("x|a", std::string(4998, 'b') + "a", &aborted));
	CHECK(!aborted);
	CHECK(!matchesAborted("x|x|x|x|x|x|x|x", std::string(4999, 'b'), &aborted));
	CHECK(!aborted);
	CHECK(!matchesAborted("x|x|x|x|x|x|x|x", std::string(5000, 'b'), &aborted));
	CHECK(aborted);
}

TEST(budgetAbort, "FILT-PATTERN-032", "A pathological pattern exhausts the budget; the next call is unaffected")
{
	/* six stars over 30 a's: C(36,6) ways to split the a's, far beyond the budget */
	const std::string as(30, 'a');
	bool aborted;
	CHECK(!matchesAborted("a*a*a*a*a*a*b", as, &aborted));
	CHECK(aborted);
	CHECK(matchesAborted("^a", as, &aborted));
	CHECK(!aborted);
	/* an abort ends the evaluation: the alternative after it would match */
	CHECK(!matchesAborted("a*a*a*a*a*a*b|a", as, &aborted));
	CHECK(aborted);
	CHECK(!matches("a*a*a*a*a*a*b|a", as.c_str()));
	CHECK(matches("a", as.c_str()));
	/* the longest text pattern over the longest group text */
	const char *worst = "a*a*a*a*a*a*a*a*a*a*a*a*a*a*b|a*a*a*a*a*a*a*a*a*a*a*a*a*a*c|zzz";
	CHECK(strlen(worst) == 63 && valid(worst));
	const std::string as184(184, 'a');
	CHECK(!matchesAborted(worst, as184, &aborted));
	CHECK(aborted);
	CHECK(matchesAborted("a$", as184, &aborted));
	CHECK(!aborted);
}

TEST(outputs, "FILT-PATTERN-033", "aborted and err are written on every call; err is bounded by err_sz")
{
	bool aborted;
	CHECK(!matchesAborted("x", "abc", &aborted));
	CHECK(!aborted);
	CHECK(matchesAborted("b", "abc", &aborted));
	CHECK(!aborted);
	CHECK(!matchesAborted("[a", "abc", &aborted));
	CHECK(!aborted);

	char err[FILTER_PATTERN_ERR_MAX];
	strcpy(err, "junk");
	CHECK(filterPatternValid("^ok$", err, sizeof(err)) && err[0] == '\0');
	strcpy(err, "junk");
	CHECK(!filterPatternValid("[a", err, sizeof(err)) && err[0] == '\0');

	CHECK(FILTER_PATTERN_ERR_MAX == 48);
	CHECK(strlen("too many alternatives (max 8)") < FILTER_PATTERN_ERR_MAX);

	char one[1] = {'x'};
	CHECK(!filterPatternValid("A|", one, sizeof(one)) && one[0] == '\0');
	char small[16];
	memset(small, '#', sizeof(small));
	CHECK(!filterPatternValid("a|b|c|d|e|f|g|h|i", small, 10));
	CHECK(strcmp(small, "too many ") == 0);
	for (size_t i = 10; i < sizeof(small); i++) {
		CHECK(small[i] == '#');
	}
}
