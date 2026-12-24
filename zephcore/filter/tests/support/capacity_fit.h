/*
 * SPDX-License-Identifier: MIT
 * Test helpers: fits() and fitsCli() guard a test part that needs more rules or channels than the build holds.
 */

#pragma once

#include "test.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>

#include "FilterCli.h"
#include "PacketFilter.h"
#include "mem_stream.h"

namespace filter_test {

/* A fresh filter (Public stored) filled to capacity refuses one more rule and one more channel, changing nothing. */
inline void checkFullStoreRefuses()
{
	PacketFilter f;
	f.resetFresh();
	for (int i = 0; i < FILTER_MAX_RULES; i++) CHECK(f.addRule() == i);
	for (int i = 1; i < FILTER_MAX_CHANNELS; i++) {
		CHECK(f.addChannel(("#fill" + std::to_string(i)).c_str(), NULL) == i);
	}
	const std::vector<uint8_t> before = saveBytes(f);
	f.takeEdited();
	CHECK(f.addRule() == -1);
	CHECK(f.addChannel("#onemore", NULL) == -1);
	CHECK(!f.takeEdited());
	CHECK(f.numRules() == FILTER_MAX_RULES && f.numChannels() == FILTER_MAX_CHANNELS);
	CHECK(saveBytes(f) == before);
}

/* The console on a fresh filter filled to capacity: a rule naming a new channel, one more channel and one more
 * rule get the reference's refusals. */
inline void checkFullConsoleRefuses()
{
	struct NoRegions : FilterRegionResolver {
		const char *resolveRegion(const char *) override { return NULL; }
	} regions;
	PacketFilter f;
	f.resetFresh();
	f.clearRules();
	auto cli = [&](const std::string &cmd) {
		char buf[FILTER_CLI_REPLY_MAX + 1];
		memset(buf, 0xA5, sizeof(buf));
		filterCli(f, regions, cmd.c_str(), buf, 0);
		CHECK((uint8_t)buf[FILTER_CLI_REPLY_MAX] == 0xA5);
		CHECK(memchr(buf, 0, FILTER_CLI_REPLY_MAX) != NULL);
		return std::string(buf);
	};
	auto expect = [&](const std::string &cmd, const std::string &want) {
		const std::string got = cli(cmd);
		if (got != want) {
			fprintf(stderr, "command:  '%s'\nreply:    '%s'\nexpected: '%s'\n", cmd.c_str(), got.c_str(),
				want.c_str());
		}
		CHECK(got == want);
	};
	for (int i = 1; i < FILTER_MAX_CHANNELS; i++) {
		CHECK(cli("chan add #fill" + std::to_string(i)).compare(0, 5, "OK - ") == 0);
	}
	expect("chan add #onemore", "Err - bad psk or store full");
	expect("add chan=#onemore", "Err - chan store full");
	for (int i = 0; i < FILTER_MAX_RULES; i++) expect("add", "OK - rule " + std::to_string(i) + " added");
	expect("add", "Err - rule list full");
}

inline void noteSkipped(const char *part, int rules, int chans)
{
	fprintf(stderr, "note: %s needs %d rules and %d channels, this build holds %d and %d: refusal checked, "
		"part skipped\n", part, rules, chans, FILTER_MAX_RULES, FILTER_MAX_CHANNELS);
}

/* True when this build holds `rules` rules and `chans` channels (Public included). Otherwise checks that a full
 * store refuses one more of each, notes on stderr that `part` is skipped, and returns false. */
inline bool fits(const char *part, int rules, int chans)
{
	if (rules <= FILTER_MAX_RULES && chans <= FILTER_MAX_CHANNELS) return true;
	checkFullStoreRefuses();
	noteSkipped(part, rules, chans);
	return false;
}

/* As fits(), and checks the console's refusals too. For the areas that link FilterCli.cpp. */
inline bool fitsCli(const char *part, int rules, int chans)
{
	if (rules <= FILTER_MAX_RULES && chans <= FILTER_MAX_CHANNELS) return true;
	checkFullStoreRefuses();
	checkFullConsoleRefuses();
	noteSkipped(part, rules, chans);
	return false;
}

}
