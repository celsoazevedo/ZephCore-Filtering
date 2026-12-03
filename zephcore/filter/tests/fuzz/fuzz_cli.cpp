/*
 * SPDX-License-Identifier: MIT
 * Fuzz target: `filter` console commands on a filter whose starting state comes from the input.
 *
 * Input: the starting state (fuzz_common.h buildState()), then commands separated by '\n'; a command ends
 * at its first NUL. After every command: the reply ends within FILTER_CLI_REPLY_MAX bytes, the state
 * invariants hold, save then load reproduces the state byte for byte, a change to the saved bytes arms a
 * save, a refused command or a read-only one changes nothing saved, an "OK" reply did what it says, and
 * a rule just added, shown by `filter get` and added again, is the same rule. FUZZ_TRACE=1 prints each
 * command and reply on stderr.
 */

#include "fuzz_common.h"

namespace {

/* The longest command filterCli() takes, NUL included (FilterCli.cpp CMD_BUF_LEN). */
const size_t CMD_MAX = 185;

bool startsWith(const std::string &s, const char *prefix)
{
	return s.compare(0, strlen(prefix), prefix) == 0;
}

bool sameInterval(const FilterInterval &a, const FilterInterval &b)
{
	return a.lo == b.lo && a.hi == b.hi && a.flags == b.flags;
}

/* Equal as a user sees them: strings compared up to their NUL. */
bool sameRule(const FilterRule &a, const FilterRule &b)
{
	return a.enabled == b.enabled && a.action == b.action && a.type_mask == b.type_mask &&
	       a.route_mask == b.route_mask && sameInterval(a.hops, b.hops) && sameInterval(a.len, b.len) &&
	       sameInterval(a.snr, b.snr) && memcmp(&a.path, &b.path, sizeof(a.path)) == 0 &&
	       a.hash_size_mask == b.hash_size_mask && a.chan_mask == b.chan_mask && a.chan_hash == b.chan_hash &&
	       a.chan_flags == b.chan_flags && strcmp(a.sender, b.sender) == 0 && strcmp(a.text, b.text) == 0 &&
	       strcmp(a.regions, b.regions) == 0 && a.prob == b.prob && a.throttle == b.throttle;
}

/* `filter get` shows a rule in `filter add` syntax: unless the reply was cut, adding what it shows gives the
 * same rule. */
void checkShownRule(const PacketFilter &f, fuzz::Regions &regions, int idx)
{
	static PacketFilter g;
	g = f;
	const std::string shown = fuzz::runCli(g, regions, "get " + std::to_string(idx));
	const size_t stats = shown.rfind(" hits=");
	if (stats == std::string::npos || shown.size() >= FILTER_CLI_REPLY_MAX - 8) return;
	const std::string body = shown.substr(0, stats);
	if (body.size() >= 2 && body.compare(body.size() - 2, 2, "..") == 0) return;
	const bool fwd = startsWith(body, "forward");
	FUZZ_CHECK(fwd || startsWith(body, "drop"));
	const std::string cmd = "add" + body.substr(fwd ? 7 : 4) + (fwd ? " action=forward" : "");
	if (cmd.size() >= CMD_MAX) return;
	g.delRule(idx);
	const std::string reply = fuzz::runCli(g, regions, cmd);
	if (fuzz::trace()) {
		fprintf(stderr, "  shown: %s\n  again: %s\n  -> %s\n", shown.c_str(), cmd.c_str(), reply.c_str());
	}
	FUZZ_CHECK(startsWith(reply, "OK - rule "));
	FUZZ_CHECK(sameRule(g.rule(g.numRules() - 1), f.rule(idx)));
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

	while (!in.empty()) {
		const std::string line = in.line('\n');
		const std::string cmd(line.c_str());
		const std::vector<uint8_t> before = fuzz::saveBytes(f);
		const int rules = f.numRules();
		const int chans = f.numChannels();

		const std::string reply = fuzz::runCli(f, regions, cmd);
		if (fuzz::trace()) fprintf(stderr, "> %s\n< %s\n", cmd.c_str(), reply.c_str());

		const bool edited = f.takeEdited();
		const std::vector<uint8_t> after = fuzz::saveBytes(f);
		if (after != before) FUZZ_CHECK(edited);
		if (edited) FUZZ_CHECK(f.isDirty());
		if (startsWith(reply, "Err")) {
			FUZZ_CHECK(after == before);
		} else if (!startsWith(reply, "OK - ")) {
			FUZZ_CHECK(!edited);
		} else if (reply == "OK - rule " + std::to_string(rules) + " added") {
			FUZZ_CHECK(f.numRules() == rules + 1);
			FUZZ_CHECK(f.numChannels() >= chans);
			checkShownRule(f, regions, rules);
		} else if (startsWith(reply, "OK - rule ") && reply.size() > 8 &&
			   reply.compare(reply.size() - 8, 8, " deleted") == 0) {
			FUZZ_CHECK(f.numRules() == rules - 1);
		} else if (startsWith(reply, "OK - rules cleared")) {
			FUZZ_CHECK(f.numRules() == 0 && f.numChannels() == chans);
		} else if (startsWith(reply, "OK - chan ")) {
			FUZZ_CHECK(f.numChannels() == chans + 1 || f.numChannels() == chans - 1);
			FUZZ_CHECK(f.numRules() == rules);
		} else if (reply == "OK - filter on" || reply == "OK - filter off") {
			FUZZ_CHECK(f.isEnabled() == (reply == "OK - filter on"));
		} else if (reply == "OK - advert cache cleared" || reply == "OK - filter stats reset") {
			FUZZ_CHECK(!edited);
			FUZZ_CHECK(after == before);
		}
		fuzz::checkState(f);
		fuzz::checkRoundTrip(f);
	}
	return 0;
}
