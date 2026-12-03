/*
 * SPDX-License-Identifier: MIT
 * Fuzz target: the sender=/text= pattern engine (FilterPattern over TinyRegex), with its step budget.
 *
 * Input: err buffer size (u8, 1..48), a step budget (u16), the pattern (blob), then the subject (the
 * rest); each string ends at its first NUL. Checks: the reason is written within the buffer and only with
 * a refusal; a valid pattern fits its storage and has at most FILTER_PATTERN_MAX_ALTS non-empty
 * alternatives that each compile; an aborted match is a non-match; the answer does not depend on whether
 * the caller asks about aborts; a match that completes within a budget gives the same answer with any
 * larger one, and a budget abort means every smaller budget aborts too. With FUZZ_HAVE_REFERENCE, the
 * reference's PatternMatch.cpp must give the same answers, reasons and aborts.
 */

#include "fuzz_common.h"

#include "third_party/tinyregex/TinyRegex.h"

#ifdef FUZZ_HAVE_REFERENCE
bool ref_patternValid(const char *pattern, char *err, size_t err_sz);
bool ref_patternMatches(const char *pattern, const char *subject, bool *aborted);
#endif

namespace {

/* TinyRegex's RE_STEP_BUDGET_DEFAULT, which the filter never changes. */
const int DEFAULT_BUDGET = 5000;

struct Result {
	bool match;
	bool aborted;
};

Result matchWith(int budget, const char *pattern, const char *subject)
{
	re_set_step_budget(budget);
	Result r;
	r.match = filterPatternMatches(pattern, subject, &r.aborted);
	re_set_step_budget(DEFAULT_BUDGET);
	return r;
}

/* Top-level alternatives as the dialect defines them: '|' outside a [...] class and not after '\'. */
std::vector<std::string> alternatives(const std::string &p)
{
	std::vector<std::string> alts(1);
	bool in_class = false;
	for (size_t i = 0; i < p.size(); i++) {
		const char c = p[i];
		if (c == '\\') {
			alts.back() += c;
			if (i + 1 < p.size()) alts.back() += p[++i];
		} else if (in_class) {
			alts.back() += c;
			in_class = c != ']';
		} else if (c == '|') {
			alts.emplace_back();
		} else {
			alts.back() += c;
			in_class = c == '[';
		}
	}
	return alts;
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	fuzz::Input in(data, size);
	const size_t err_sz = 1 + in.u8() % FILTER_PATTERN_ERR_MAX;
	const int budget = 1 + in.u16() % DEFAULT_BUDGET;
	const std::vector<uint8_t> pb = in.blob();
	const std::vector<uint8_t> sb = in.rest();
	const std::string pattern(std::string(pb.begin(), pb.end()).c_str());
	std::string subject(std::string(sb.begin(), sb.end()).c_str());
	if (subject.size() > 512) subject.resize(512);

	/* add-time validation */
	std::vector<uint8_t> errv((size_t)err_sz, 0xA5);
	fuzz::ExactBuf err(errv);
	const bool valid = filterPatternValid(pattern.c_str(), (char *)err.data(), err_sz);
	FUZZ_CHECK(memchr(err.data(), 0, err_sz) != NULL);
	if (err.data()[0]) FUZZ_CHECK(!valid);
	if (valid) {
		FUZZ_CHECK(pattern.size() < FILTER_TEXT_LEN);
		const std::vector<std::string> alts = alternatives(pattern);
		FUZZ_CHECK(alts.size() <= FILTER_PATTERN_MAX_ALTS);
		for (const std::string &a : alts) {
			FUZZ_CHECK(!a.empty());
			FUZZ_CHECK(re_compile(a.c_str()) != NULL);
		}
	}

	/* matching at the filter's budget */
	const Result r = matchWith(DEFAULT_BUDGET, pattern.c_str(), subject.c_str());
	if (r.aborted) FUZZ_CHECK(!r.match);
	FUZZ_CHECK(filterPatternMatches(pattern.c_str(), subject.c_str(), NULL) == r.match);

	/* budget monotonicity */
	const Result small = matchWith(budget, pattern.c_str(), subject.c_str());
	if (small.aborted) FUZZ_CHECK(!small.match);
	if (!small.aborted) {
		FUZZ_CHECK(!r.aborted);
		FUZZ_CHECK(small.match == r.match);
	}
	if (r.aborted) FUZZ_CHECK(small.aborted);

#ifdef FUZZ_HAVE_REFERENCE
	std::vector<uint8_t> refv((size_t)err_sz, 0x5A);
	fuzz::ExactBuf ref_err(refv);
	FUZZ_CHECK(ref_patternValid(pattern.c_str(), (char *)ref_err.data(), err_sz) == valid);
	FUZZ_CHECK(strcmp((const char *)ref_err.data(), (const char *)err.data()) == 0);
	bool ref_aborted = false;
	FUZZ_CHECK(ref_patternMatches(pattern.c_str(), subject.c_str(), &ref_aborted) == r.match);
	FUZZ_CHECK(ref_aborted == r.aborted);
#endif
	return 0;
}
