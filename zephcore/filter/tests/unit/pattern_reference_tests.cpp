/*
 * SPDX-License-Identifier: MIT
 * FilterPattern vectors transcribed from the reference's test/test_packet_filter/test_packet_filter.cpp.
 * Each block names the reference test it came from.
 */

#include "test.h"

#include <FilterPattern.h>
#include <third_party/tinyregex/TinyRegex.h>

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

/* Reason of a rejected pattern; "" when the engine rejected it or it did not fit. */
std::string reason(const char *pattern)
{
	char err[FILTER_PATTERN_ERR_MAX];
	CHECK(!filterPatternValid(pattern, err, sizeof(err)));
	return err;
}

struct StepBudget {
	explicit StepBudget(int steps) { re_set_step_budget(steps); }
	~StepBudget() { re_set_step_budget(5000); }
};

} /* namespace */

TEST(engineLiteralsAndAnchors, "FILT-PATTERN-001", "Reference engine vectors: literals and anchors")
{
	/* TinyRegexLiterals.PlainMatch, NoMatch */
	CHECK(matches("hello", "say hello world"));
	CHECK(!matches("xyz", "say hello world"));
	/* TinyRegexAnchors.StartAnchor, EndAnchor, BothAnchors */
	CHECK(matches("^hello", "hello world"));
	CHECK(!matches("^ello", "hello world"));
	CHECK(matches("world$", "hello world"));
	CHECK(!matches("worl$", "hello world"));
	CHECK(matches("^abc$", "abc"));
	CHECK(!matches("^abc$", "abcd"));
}

TEST(engineClassesAndEscapes, "FILT-PATTERN-002", "Reference engine vectors: classes, escapes and UTF-8 bytes")
{
	/* TinyRegexClasses.Dot, CharClass, InvertedClass, RangeClass */
	CHECK(matches("h.llo", "hello"));
	CHECK(matches("h.llo", "hallo"));
	CHECK(matches("[abc]+", "xxabbay"));
	CHECK(!matches("[abc]+", "xxxy"));
	CHECK(matches("[^abc]+", "abxyzab"));
	CHECK(!matches("[^abc]+", "abcabc"));
	CHECK(matches("[a-f]+", "zzabcdefzz"));
	CHECK(matches("[0-9]+", "abc123"));
	/* TinyRegexClasses.EdgeClasses */
	CHECK(valid("[]"));
	CHECK(!matches("[]", "abc"));
	CHECK(matches("[-a]+", "--aa"));
	CHECK(matches("[a-]+", "a-a"));
	/* TinyRegexEscapes.DigitAndWord, Whitespace */
	CHECK(matches("\\d+", "ab-1234"));
	CHECK(matches("\\w+", "  foo_1"));
	CHECK(matches("\\W+", "ab!!?"));
	CHECK(matches("\\s+", "ab  \t c"));
	CHECK(matches("\\S+", "   abc"));
	/* TinyRegexEscapes.Utf8LiteralBytes */
	CHECK(matches("i \xF0\x9F\x98\x80", "hi \xF0\x9F\x98\x80 there"));
	CHECK(matches("\xF0\x9F\x98\x80 there", "hi \xF0\x9F\x98\x80 there"));
}

TEST(engineQuantifiers, "FILT-PATTERN-003", "Reference engine vectors: quantifiers")
{
	/* TinyRegexQuantifiers.StarPlusQuestion, GreedyStarScans */
	CHECK(matches("ab*c", "ac"));
	CHECK(matches("ab+c", "abc"));
	CHECK(!matches("ab+c", "ac"));
	CHECK(matches("ab?c", "ac"));
	CHECK(!matches("ab?c", "abbc"));
	CHECK(matches("a*x", "baaaaaxb"));
}

TEST(engineCompile, "FILT-PATTERN-004", "Reference engine vectors: what compiles and what is refused")
{
	/* TinyRegexCompile.ValidPatternsCompile */
	CHECK(valid("^hello world$"));
	CHECK(valid("[a-zA-Z0-9_]+"));
	/* TinyRegexCompile.TrailingBackslashRejected */
	CHECK(reason("abc\\") == "");
	CHECK(!matches("abc\\", "abc"));
	/* TinyRegexCompile.OverlongPatternRejectedNotTruncated */
	const std::string fits(29, 'a');
	const std::string too_long(30, 'a');
	CHECK(valid(fits.c_str()));
	CHECK(reason(too_long.c_str()) == "");
	CHECK(!matches(too_long.c_str(), too_long.c_str()));
	/* TinyRegexClasses.UnterminatedClassRejected */
	CHECK(reason("[ab") == "");
	CHECK(!matches("[ab", "xaZb"));
}

TEST(engineOperandWithoutSymbol, "FILT-PATTERN-005", "Reference engine vectors: nothing to repeat matches nothing")
{
	/* TinyRegexOperands.NothingToRepeatMatchesNothing */
	const char *pats[] = {"*Bot", "a**", "A^B", "^*", "?x", "a?*"};
	const char *subjects[] = {"Bot", "aBot9", "", "^^", "*Bot", "a"};
	for (const char *pat : pats) {
		for (const char *subj : subjects) {
			CHECK(reason("abcdefghijklmnopqrstuvwxyz0123456789") == "");
			CHECK(!matches(pat, subj));
		}
	}
	CHECK(matches("$*", "Bot"));
	CHECK(reason("abcdefghijklmnopqrstuvwxyz0123456789") == "");
	CHECK(matches("$*", "Bot"));
	CHECK(matches("Bot[0-9]*", "aBot9"));
	CHECK(matches("^Bot$", "Bot"));
	CHECK(matches("a*b*c", "xxaabbc"));
	CHECK(matches("[a-c]*b", "aab"));
}

TEST(engineBudget, "FILT-PATTERN-006", "Reference engine vectors: step budget abort and reset")
{
	const char *subject = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
	bool aborted = false;
	{
		/* TinyRegexBudget.AbortReportsExhaustion */
		StepBudget budget(10);
		CHECK(!filterPatternMatches("a*a*a*a*a*a*b", subject, &aborted));
		CHECK(aborted);
		CHECK(filterPatternMatches("abc", "xxabcxx", &aborted));
		CHECK(!aborted);
		/* No budget: the search runs to the end. A shorter subject than the reference's keeps it quick
		 * under sanitizers. */
		re_set_step_budget(0);
		CHECK(!filterPatternMatches("a*a*a*a*a*a*b", "aaaaaaaaaaaaaa", &aborted));
		CHECK(!aborted);
	}
	{
		/* TinyRegexBudget.CompletableMatchWithinBudget */
		StepBudget budget(10);
		CHECK(filterPatternMatches("a*b", "aaab", &aborted));
		CHECK(!aborted);
	}
}

TEST(alternation, "FILT-PATTERN-007", "Reference vectors: alternatives match anywhere and anchors bind per alternative")
{
	/* PatternMatchAlternation.MatchesEitherAlternative */
	CHECK(matches("Alice|Bob", "Alice"));
	CHECK(matches("Alice|Bob", "Bob"));
	CHECK(!matches("Alice|Bob", "Carol"));
	/* PatternMatchAlternation.UnanchoredAlternativesMatchAnywhere */
	CHECK(matches("Alice|Bob", "not-Alice"));
	CHECK(matches("Alice|Bob", "xxBobxx"));
	CHECK(matches("Bot|PING", "xxPINGxx"));
	/* PatternMatchAlternation.AnchorsBindToTheirOwnBranch */
	CHECK(matches("^A$|^B$", "A"));
	CHECK(matches("^A$|^B$", "B"));
	CHECK(!matches("^A$|^B$", "AB"));
	CHECK(matches("^Alice|Bob$", "AliceX"));
	CHECK(matches("^Alice|Bob$", "xxBob"));
	CHECK(!matches("^Alice|Bob$", "xAlicex xxBobx"));
}

TEST(literalPipes, "FILT-PATTERN-008", "Reference vectors: escaped pipe and pipe in a class are literal")
{
	/* PatternMatchEscapes.EscapedPipeAndClassPipeAreLiteral */
	CHECK(matches("a\\|b", "a|b"));
	CHECK(!matches("a\\|b", "aXXb"));
	CHECK(matches("[|]", "x|y"));
	CHECK(matches("[|]", "|"));
	CHECK(matches("x[ab|]z", "xbz"));
	CHECK(matches("x[ab|]z", "x|z"));
	CHECK(!matches("x[ab|]z", "xz"));
	CHECK(matches("[\\]]|A", "A"));
	CHECK(matches("[\\]]|A", "x]"));
}

TEST(validationReasons, "FILT-PATTERN-009", "Reference vectors: rejection reasons")
{
	/* PatternMatchValidation.EmptyAlternativesRejected */
	CHECK(reason("A|") == "empty alternative");
	CHECK(reason("|A") == "empty alternative");
	CHECK(reason("A||B") == "empty alternative");
	CHECK(reason("|") == "empty alternative");
	/* PatternMatchValidation.AlternativeCapEnforced */
	CHECK(valid("a|b|c|d|e|f|g|h"));
	CHECK(reason("a|b|c|d|e|f|g|h|i") == "too many alternatives (max 8)");
	/* PatternMatchValidation.EngineErrorsCarryNoReason */
	CHECK(reason("A|[a") == "");
	CHECK(reason("A|BC\\") == "");
	const std::string deep_branch(30, 'a');
	CHECK(reason(deep_branch.c_str()) == "");
}

TEST(determinism, "FILT-PATTERN-010", "Reference vectors: a verdict does not depend on the pattern compiled before")
{
	/* PatternMatchDeterminism.VerdictDoesNotDependOnEarlierPatterns */
	const char *pats[] = {"*Bot", "?x", "a**", "^*", "A^B", "^Bot$", "Bot[0-9]+",
			      "^a|b$", "[^a]+", "\\d{3}", "^$", "a|", "x[ab|]y"};
	const char *primes[] = {"a*b*c*d*", "[xyz]", "^abc$", "\\w\\d", "z", "*", "?"};
	const char *subjects[] = {"", "a", "Bot", "Bot42", "a*b", "xxBotxx", "{3}"};
	for (const char *p : pats) {
		for (const char *s : subjects) {
			bool first = matches(p, s);
			for (const char *prime : primes) {
				matches(prime, "seed");
				CHECK(matches(p, s) == first);
			}
		}
	}
}

TEST(storedPipePatterns, "FILT-PATTERN-011", "Reference vectors: a stored empty alternative is skipped")
{
	/* PatternMatchValidation.LegacyPipePatternsKeepTheirUsableBranches */
	CHECK(reason("A||B") == "empty alternative");
	CHECK(matches("A||B", "A"));
	CHECK(matches("A||B", "xBx"));
	CHECK(!matches("A||B", "zz"));
	CHECK(matches("A|", "A"));
	CHECK(!matches("A|", "zz"));
	CHECK(matches("|A", "A"));
	CHECK(!matches("|A", "zz"));
	CHECK(!matches("", "anything"));
	bool aborted = true;
	filterPatternMatches("A||B", "A", &aborted);
	CHECK(!aborted);
}

TEST(overLongPattern, "FILT-PATTERN-012", "Reference vectors: a pattern too long to split is refused, never truncated")
{
	/* PatternMatchValidation.OverLongPatternIsRejectedNotTruncated */
	const std::string over(32 + 64, 'a');
	CHECK(reason(over.c_str()) == "");
	bool aborted = true;
	CHECK(!filterPatternMatches(over.c_str(), "aa", &aborted));
	CHECK(!filterPatternMatches(over.c_str(), over.c_str(), &aborted));
	CHECK(!aborted);
}

TEST(groupedSpelling, "FILT-PATTERN-013", "Reference vectors: no groups, a pipe between parentheses still splits")
{
	/* PatternMatchValidation.GroupedSpellingSplitsAtThePipe */
	CHECK(!matches("^(A|B)$", "A"));
	CHECK(!matches("^(A|B)$", "B"));
	CHECK(matches("^(A|B)$", "(A"));
	CHECK(matches("^(A|B)$", "B)"));
	CHECK(matches("^(A|B)$", "(A|B)x"));
	CHECK(matches("^(A|B)$", "x(A|B)"));
	CHECK(matches("\\(A\\|B\\)", "(A|B)"));
	CHECK(!matches("\\(A\\|B\\)", "A|B"));
	CHECK(valid("^(A|B)$"));
}

TEST(withoutPipe, "FILT-PATTERN-014", "Reference vectors: a pattern without a pipe is one alternative")
{
	/* PatternMatchNoAlternation.UnchangedDialectWithoutPipe */
	CHECK(matches("^hello world$", "hello world"));
	CHECK(!matches("^hello world$", "hello world!"));
	CHECK(matches("Bot[0-9]+$", "Bot42"));
	CHECK(!matches("Bot[0-9]+$", "Bot"));
	CHECK(matches("\\d+", "ab-1234"));
	CHECK(matches("v1\\.2", "v1.2"));
	CHECK(!matches("v1\\.2", "v1x2"));
	CHECK(matches("RX.*OK", "RX  then OK"));
	CHECK(!matches("RX.*OK", "OK then RX"));
}

TEST(budgetAbortEndsEvaluation, "FILT-PATTERN-015", "Reference vectors: a budget abort ends the evaluation")
{
	const char *subject = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
	StepBudget budget(10);
	bool aborted = false;
	/* PatternMatchBudget.AbortStopsEvaluationAndIsReported */
	CHECK(!filterPatternMatches("a*a*a*a*a*b|a*a*a*a*a*c", subject, &aborted));
	CHECK(aborted);
	CHECK(filterPatternMatches("abc|cde", "xxabcxx", &aborted));
	CHECK(!aborted);
	/* FilterTest.RegexBudgetAbortFailsOpenAndCounts */
	CHECK(!filterPatternMatches("a*a*a*a*a*a*b", subject, &aborted));
	CHECK(aborted);
	/* FilterTest.AlternationBudgetAbortFailsOpenAndCountsOnce */
	CHECK(!filterPatternMatches("a*a*a*a*a*b|^PING$", subject, &aborted));
	CHECK(aborted);
}

TEST(budgetPerAlternative, "FILT-PATTERN-016", "Reference vectors: each alternative starts with the full budget")
{
	/* PatternMatchBudget.BudgetIsPerAlternative */
	StepBudget budget(20);
	bool aborted = true;
	CHECK(filterPatternMatches("a*a*a*a*a*b|abc", "abc", &aborted));
	CHECK(!aborted);
}

TEST(contentFields, "FILT-PATTERN-017", "Reference vectors: sender and text fields from the content-rule tests")
{
	/* FilterTest.SenderNameMayContainColon */
	CHECK(matches("^........$", "DF)EQ4X:"));
	CHECK(matches("^........$", "XNC:Q-C/"));
	CHECK(matches("^........$", "XE:P0AMN"));
	CHECK(matches("^hi$", "hi"));
	/* FilterTest.TextColonSpaceDoesNotSplitSender */
	CHECK(matches("^Alice$", "Alice"));
	CHECK(matches("^note: hi$", "note: hi"));
	/* FilterTest.SenderNameWithColonSpaceSplitsAtFirstDelimiter */
	CHECK(matches("^some$", "some"));
	CHECK(matches("^name: test: this is", "name: test: this is a test: hello"));
	CHECK(!matches("^some: name: test$", "some"));
	/* FilterTest.SenderPatternDotCountsUtf8Bytes */
	CHECK(matches("^........$", "58D6>AF5"));
	CHECK(!matches("^........$", "P/M\xC2\xA3<$\xC2\xA3H"));
	CHECK(matches("^..........$", "P/M\xC2\xA3<$\xC2\xA3H"));
	/* FilterTest.SenderRegexIsUnanchoredByDefault */
	CHECK(matches("Spam", "theSpamBot"));
	/* FilterTest.NoColonMeansAllText */
	CHECK(matches("^BEACON", "BEACON!"));
	/* FilterTest.GroupTextParsingStopsAtFirstNul */
	CHECK(matches("^hello$", "hello"));
	/* FilterTest.MissingSenderFieldIsNotAnEmptySender */
	CHECK(matches("^$", ""));
	/* FilterTest.SenderBeyondSixtyFourBytesIsVisible */
	const std::string name = std::string(100, 'a') + std::string(10, 'Z');
	CHECK(matches("ZZZZZZZZZZ$", name.c_str()));
	CHECK(matches("^a+Z+$", name.c_str()));
	CHECK(!matches("ZZZZZZZZZZ$", std::string(110, 'a').c_str()));
	/* FilterTest.AlternationSenderAndText */
	CHECK(matches("^Alice$|^Bob$", "Alice"));
	CHECK(matches("^Alice$|^Bob$", "Bob"));
	CHECK(!matches("^Alice$|^Bob$", "Carol"));
	CHECK(matches("^PING$|^PONG$", "PING"));
	CHECK(matches("^PING$|^PONG$", "PONG"));
	CHECK(!matches("^PING$|^PONG$", "HELLO"));
	/* FilterTest.AlternationFirstMatchWinsAgainstOverlappingRule */
	CHECK(matches("PING", "PING"));
	/* FilterTest.AddQuotedTextWithSpaces */
	CHECK(matches("^RX in place", "RX in place now"));
	/* FilterTest.ThrottleBudgetIsPerRule */
	CHECK(matches("^bob", "bob"));
	CHECK(!matches("^alice", "bob"));
}

TEST(addTimeVerdicts, "FILT-PATTERN-018", "Reference vectors: patterns the filter add tests accept and refuse")
{
	/* every sender=/text= value a reference test adds successfully */
	const char *accepted[] = {
		"^Bob", "spam", "^Alice$", "^........$", "^hi$", "^note: hi$", "^some$", "^name: test: this is",
		"^some: name: test$", "^..........$", "Spam", "^BEACON", "^hello$", "^$", "ZZZZZZZZZZ$", "^a+Z+$",
		".*", "^Alice", "a*a*a*a*a*a*b", "^Alice$|^Bob$", "^PING$|^PONG$", "PING", "a*a*a*a*a*b|^PING$",
		"^X", "^y", "^bob", "^alice", "hello", "^Bot$", "hi", "^SpamBot$", "^RX in place", "^SpamBot",
		"x", "^(Alice|Bob)$", "Alice\\|Bob",
	};
	for (const char *p : accepted) {
		CHECK(valid(p));
	}
	/* FilterTest.AddRejectsAlternationStructure */
	CHECK(reason("A|") == "empty alternative");
	CHECK(reason("|A") == "empty alternative");
	CHECK(reason("A||B") == "empty alternative");
	CHECK(reason("a|b|c|d|e|f|g|h|i") == "too many alternatives (max 8)");
	CHECK(reason("A|[a") == "");
	/* FilterTest.AddRejectsBadInputs: "[a" fails the compile check */
	CHECK(reason("[a") == "");
	/* FilterTest.AddRejectsOverlongRegexWithoutTruncating: 40 symbols */
	CHECK(reason(std::string(40, 'a').c_str()) == "");
	/* FilterTest.V7PatternLengthsRoundTrip; the 31-byte sender limit is the caller's check */
	std::string s31;
	while (s31.size() + 3 <= 31) {
		s31 += "[a]";
	}
	s31 += "a";
	std::string t63;
	while (t63.size() + 3 <= 57) {
		t63 += "[b]";
	}
	t63 += "\\d\\dab";
	CHECK(s31.size() == 31 && t63.size() == 63);
	CHECK(valid(s31.c_str()));
	CHECK(valid((s31 + "a").c_str()));
	CHECK(valid(t63.c_str()));
	CHECK(reason((t63 + "b").c_str()) == "");
	/* FilterTest.AddAcceptsGroupedSpellingButItDoesNotMatchAlice */
	CHECK(!matches("^(Alice|Bob)$", "Alice"));
}
