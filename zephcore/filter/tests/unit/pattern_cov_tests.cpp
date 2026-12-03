/*
 * SPDX-License-Identifier: MIT
 * FilterPattern over TinyRegex: engine paths no earlier test reached, found by coverage measurement
 * (tests/fuzz/README.md).
 *
 * Every expected answer is the reference's: its PatternMatch.cpp and TinyRegex.cpp (jhuebert/MeshCore
 * repeater-filter @ 602d3f4b) built on the host and asked the same questions.
 */

#include "test.h"

#include <string>

#include "FilterPattern.h"

namespace {

bool matches(const char *pattern, const char *subject)
{
	bool aborted = true;
	const bool m = filterPatternMatches(pattern, subject, &aborted);
	CHECK(!aborted);
	return m;
}

/* Refused by the engine itself: no reason phrase. */
bool refusedByEngine(const std::string &pattern)
{
	char err[FILTER_PATTERN_ERR_MAX];
	return !filterPatternValid(pattern.c_str(), err, sizeof(err)) && err[0] == 0;
}

} /* namespace */

TEST(classCompileLimits, "FILT-PATTERN-034", "A class that is cut short or overflows the class buffer is refused")
{
	CHECK(refusedByEngine("[^"));
	CHECK(refusedByEngine("[a\\"));
	/* 39 class bytes fill the buffer; an escape needs two bytes from the 39th on */
	CHECK(refusedByEngine("[" + std::string(38, 'a') + "\\b]"));
	CHECK(refusedByEngine("[" + std::string(39, 'a') + "]"));
	CHECK(refusedByEngine("[" + std::string(40, 'a') + "]"));
	CHECK(!matches("[^", "x"));
	CHECK(!matches(("[" + std::string(39, 'a') + "]").c_str(), "a"));
}

TEST(classEscapes, "FILT-PATTERN-035", "Escapes d, D, w, W, s and S inside a class, and each escaped letter itself")
{
	CHECK(matches("[\\d]", "5"));
	CHECK(!matches("[\\d]", "d"));
	CHECK(matches("[\\D]", "x"));
	CHECK(!matches("[\\D]", "5"));
	CHECK(matches("[\\D]", "D"));
	CHECK(matches("[\\w]", "_"));
	CHECK(!matches("[\\w]", "!"));
	CHECK(matches("[\\w]", "w"));
	CHECK(matches("[\\W]", "!"));
	CHECK(!matches("[\\W]", "W"));
	CHECK(!matches("[\\W]", "a"));
	CHECK(matches("[\\s]", " "));
	CHECK(!matches("[\\s]", "s"));
	CHECK(matches("[\\S]", "x"));
	CHECK(!matches("[\\S]", " "));
	CHECK(matches("[\\S]", "S"));
}

TEST(dotAndEndAnchor, "FILT-PATTERN-036", "'.' matches neither CR nor LF; '$' before more pattern matches nothing")
{
	CHECK(!matches("a.b", "a\nb"));
	CHECK(!matches("a.b", "a\rb"));
	CHECK(matches("a.b", "axb"));
	CHECK(!matches("a$b", "ab"));
	CHECK(!matches("a$b", "a"));
	CHECK(matches("ab$", "ab"));
}

TEST(budgetInPlus, "FILT-PATTERN-037", "The step budget can run out on entry to a '+': an aborted non-match")
{
	bool aborted = false;
	CHECK(!filterPatternMatches("a+a+a+a+a+a+b", "aaaaaaaaaaa", &aborted));
	CHECK(aborted);
}
