/*
 * SPDX-License-Identifier: MIT
 * Fuzz target: `filter` console commands on a filter whose starting state comes from the input.
 *
 * Input: the starting state (fuzz_common.h buildState()), then commands separated by '\n'; a command ends
 * at its first NUL, and a line of '+' and up to 6 digits lets that many minutes pass. After every command:
 * `filter` and `jfilter` before it mean the same, the reply ends within FILTER_CLI_REPLY_MAX bytes, the state
 * invariants hold, save then load reproduces the state byte for byte, a change to the saved bytes arms a
 * save, a refused command or a read-only one changes nothing saved, an "OK" reply did what it says and left
 * every other rule alone, and a rule just added, inserted, or replaced, shown by `filter get` and added again,
 * is the same rule. FUZZ_TRACE=1 prints each command and reply on stderr.
 */

#include "fuzz_common.h"

namespace {

/* The longest command filterCli() takes, NUL included (FilterCli.cpp CMD_BUF_LEN). */
const size_t CMD_MAX = 185;

bool startsWith(const std::string &s, const char *prefix)
{
	return s.compare(0, strlen(prefix), prefix) == 0;
}

using fuzz::sameInterval;

/* Equal as a user sees them: strings compared up to their NUL. */
bool sameRule(const FilterRule &a, const FilterRule &b)
{
	return a.enabled == b.enabled && a.action == b.action && a.type_mask == b.type_mask &&
	       a.route_mask == b.route_mask && sameInterval(a.hops, b.hops) && sameInterval(a.len, b.len) &&
	       sameInterval(a.snr, b.snr) && memcmp(&a.path, &b.path, sizeof(a.path)) == 0 &&
	       a.hash_size_mask == b.hash_size_mask && a.chan_mask == b.chan_mask && a.chan_hash == b.chan_hash &&
	       a.chan_flags == b.chan_flags && strcmp(a.sender, b.sender) == 0 && strcmp(a.text, b.text) == 0 &&
	       strcmp(a.regions, b.regions) == 0 && a.prob == b.prob && a.throttle == b.throttle &&
	       fuzz::sameExtension(a, b);
}

/* `filter get` shows a rule in `filter add` syntax: unless the reply was cut, adding what it shows gives the
 * same rule. */
void checkShownRule(const PacketFilter &f, fuzz::Regions &regions, int idx)
{
	static PacketFilter g;
	g = f;
	const std::string shown = fuzz::runCli(g, regions, "get " + std::to_string(idx), 0);
	const size_t stats = shown.rfind(" hits=");
	if (stats == std::string::npos || shown.size() >= FILTER_CLI_REPLY_MAX - 8) return;
	const std::string body = shown.substr(0, stats);
	if (body.size() >= 2 && body.compare(body.size() - 2, 2, "..") == 0) return;
	const bool fwd = startsWith(body, "forward");
	FUZZ_CHECK(fwd || startsWith(body, "drop"));
	const std::string cmd = "add" + body.substr(fwd ? 7 : 4) + (fwd ? " action=forward" : "");
	if (cmd.size() >= CMD_MAX) return;
	g.delRule(idx);
	const std::string reply = fuzz::runCli(g, regions, cmd, 0);
	if (fuzz::trace()) {
		fprintf(stderr, "  shown: %s\n  again: %s\n  -> %s\n", shown.c_str(), cmd.c_str(), reply.c_str());
	}
	FUZZ_CHECK(startsWith(reply, "OK - rule "));
	FUZZ_CHECK(sameRule(g.rule(g.numRules() - 1), f.rule(idx)));
}

std::vector<FilterRule> rulesOf(const PacketFilter &f)
{
	std::vector<FilterRule> out;
	for (int i = 0; i < f.numRules(); i++) out.push_back(f.rule(i));
	return out;
}

bool sameRules(const std::vector<FilterRule> &a, const std::vector<FilterRule> &b)
{
	if (a.size() != b.size()) return false;
	for (size_t i = 0; i < a.size(); i++) {
		if (a[i].enabled != b[i].enabled || !fuzz::sameConfig(a[i], b[i])) return false;
	}
	return true;
}

/* "OK - rule N <verb>": true, with N in *idx, when the reply is that. */
bool ruleReply(const std::string &reply, const char *verb, int *idx)
{
	int end = 0;
	return sscanf(reply.c_str(), "OK - rule %d %n", idx, &end) == 1 && end > 0 && reply.substr((size_t)end) == verb;
}

/* What a reply about one rule says is what happened to the rules, and nothing else did. */
bool checkRuleReply(const std::string &reply, std::vector<FilterRule> before, const PacketFilter &f,
		    fuzz::Regions &regions)
{
	int idx, to, end = 0;
	std::vector<FilterRule> after = rulesOf(f);
	const bool added = ruleReply(reply, "added", &idx);
	if (added || ruleReply(reply, "inserted", &idx)) {
		FUZZ_CHECK(idx >= 0 && (size_t)idx < after.size() && (!added || (size_t)idx == before.size()));
		checkShownRule(f, regions, idx);
		after.erase(after.begin() + idx);
	} else if (ruleReply(reply, "replaced", &idx)) {
		FUZZ_CHECK(idx >= 0 && (size_t)idx < after.size() && before.size() == after.size());
		const FilterRuleStats &st = f.ruleStats(idx);
		FUZZ_CHECK(st.hits == 0 && st.air_ms == 0 && st.throttle_pass == 0);
		checkShownRule(f, regions, idx);
		before[(size_t)idx] = after[(size_t)idx];
	} else if (ruleReply(reply, "deleted", &idx)) {
		FUZZ_CHECK(idx >= 0 && (size_t)idx < before.size());
		before.erase(before.begin() + idx);
	} else if (ruleReply(reply, "enabled", &idx) || ruleReply(reply, "disabled", &idx)) {
		FUZZ_CHECK(idx >= 0 && (size_t)idx < before.size());
		before[(size_t)idx].enabled = reply.find("enabled") != std::string::npos;
	} else if (sscanf(reply.c_str(), "OK - rule %d moved to %d%n", &idx, &to, &end) == 2 &&
		   (size_t)end == reply.size()) {
		FUZZ_CHECK(idx >= 0 && (size_t)idx < before.size() && to >= 0 && (size_t)to < before.size());
		const FilterRule r = before[(size_t)idx];
		before.erase(before.begin() + idx);
		before.insert(before.begin() + to, r);
	} else {
		return false;
	}
	FUZZ_CHECK(sameRules(before, after));
	return true;
}

/* '+' and 1 to 6 digits, nothing else: minutes. */
bool isWait(const std::string &line, uint64_t *minutes)
{
	if (line.size() < 2 || line.size() > 7 || line[0] != '+') return false;
	*minutes = 0;
	for (size_t i = 1; i < line.size(); i++) {
		if (line[i] < '0' || line[i] > '9') return false;
		*minutes = *minutes * 10 + (uint64_t)(line[i] - '0');
	}
	return true;
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	static PacketFilter f;
	static fuzz::Regions regions;
	fuzz::Input in(data, size);
	fuzz::buildState(in, f, regions);
	fuzz::checkState(f);
	fuzz::checkRoundTrip(f);

	uint64_t now_ms = 0;
	while (!in.empty()) {
		const std::string line = in.line('\n');
		const std::string cmd(line.c_str());
		uint64_t minutes;
		if (isWait(line, &minutes)) {
			now_ms += minutes * 60000u;
			continue;
		}
		const std::vector<uint8_t> before = fuzz::saveBytes(f);
		const std::vector<FilterRule> rules = rulesOf(f);
		const int chans = f.numChannels();

		const std::string reply = fuzz::runCli(f, regions, cmd, now_ms);
		if (fuzz::trace()) fprintf(stderr, "> %s\n< %s\n", cmd.c_str(), reply.c_str());

		const bool edited = f.takeEdited();
		const std::vector<uint8_t> after = fuzz::saveBytes(f);
		if (after != before) FUZZ_CHECK(edited);
		if (edited) FUZZ_CHECK(f.isDirty());
		if (startsWith(reply, "Err")) {
			FUZZ_CHECK(after == before);
		} else if (!startsWith(reply, "OK - ")) {
			FUZZ_CHECK(!edited);
			FUZZ_CHECK(after == before);
		} else if (checkRuleReply(reply, rules, f, regions)) {
			FUZZ_CHECK(edited && f.numChannels() >= chans);
		} else if (reply == "OK - all rules enabled") {
			std::vector<FilterRule> want = rules;
			for (FilterRule &r : want) r.enabled = true;
			FUZZ_CHECK(edited && f.isEnabled() && f.numChannels() == chans && sameRules(want, rulesOf(f)));
		} else if (startsWith(reply, "OK - rules cleared")) {
			FUZZ_CHECK(f.numRules() == 0 && f.numChannels() == chans);
		} else if (startsWith(reply, "OK - chan ")) {
			FUZZ_CHECK(f.numChannels() == chans + 1 || f.numChannels() == chans - 1);
			FUZZ_CHECK((size_t)f.numRules() == rules.size());
		} else {
			FUZZ_CHECK(sameRules(rules, rulesOf(f)) && f.numChannels() == chans);
			if (reply == "OK - filter on" || reply == "OK - filter off") {
				FUZZ_CHECK(f.isEnabled() == (reply == "OK - filter on"));
			} else if (reply == "OK - deadpair on" || reply == "OK - deadpair off") {
				FUZZ_CHECK(f.deadPairEnabled() == (reply == "OK - deadpair on"));
			} else if (reply == "OK - spam off" || reply == "OK - spam shadow" || reply == "OK - spam drop") {
				FUZZ_CHECK(edited && f.spamMode() == (reply == "OK - spam off" ? SpamScorer::MODE_OFF :
								      reply == "OK - spam shadow" ? SpamScorer::MODE_SHADOW :
								      SpamScorer::MODE_DROP));
			} else if (startsWith(reply, "OK - spam threshold ")) {
				FUZZ_CHECK(edited && reply == "OK - spam threshold " + std::to_string(f.spamThreshold()));
			} else if (startsWith(reply, "OK - advert ratelimit ")) {
				FUZZ_CHECK(edited && reply == "OK - advert ratelimit " + std::to_string(f.advertRatelimit()) + "h");
			} else {
				FUZZ_CHECK(reply == "OK - advert cache cleared" || reply == "OK - filter stats reset" ||
					   reply == "OK - deadpair cleared" || reply == "OK - spam counters reset");
				FUZZ_CHECK(!edited);
				FUZZ_CHECK(after == before);
			}
		}
		fuzz::checkState(f);
		fuzz::checkRoundTrip(f);
	}
	return 0;
}
