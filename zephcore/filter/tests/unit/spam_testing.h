/*
 * SPDX-License-Identifier: MIT
 * Helpers for the spam scorer tests that are not transcribed from the reference.
 */

#pragma once

#include <stdint.h>
#include <stdio.h>

#include <string>
#include <vector>

#include "SpamScorer.h"

namespace spam_test {

const uint32_t MIN = 60, HOUR = 3600, DAY = 86400;

/* A scorer in drop mode at the default threshold, warmed up by 6 h without traffic, and its clock. */
struct Channel {
	SpamScorer s;
	uint32_t   now = 6 * HOUR;
	int        drops = 0;
	int        highest = 0;

	/* The first message after the 6 h is what ends the warm-up. */
	Channel()
	{
		s.setMode(SpamScorer::MODE_DROP, 0);
		s.evaluate(now, 0xEE, 0, "Old Hand", 8, "hi", 2);
		s.resetCounters();
	}

	/* One message at `now`. The bytes are in exact-size heap blocks, so that ASan sees an over-read. */
	uint8_t say(const std::string &sender, const std::string &text, uint8_t first_hop = 0x11, uint8_t chash = 0x7A)
	{
		const std::vector<char> from(sender.begin(), sender.end()), what(text.begin(), text.end());
		const uint8_t score = s.evaluate(now, first_hop, chash, from.data(), from.size(), what.data(), what.size());
		if (s.shouldDrop(score)) drops++;
		if (score > highest) highest = score;
		return score;
	}

	/* The same, `wait` seconds after the last one. */
	uint8_t after(uint32_t wait, const std::string &sender, const std::string &text, uint8_t first_hop = 0x11)
	{
		now += wait;
		return say(sender, text, first_hop);
	}

	/* Make `names` known, over a first hop of their own, and let 6 h pass. The first message of a name ends
	 * its being new; the pause ends its being fresh. */
	void meet(const std::vector<std::string> &names)
	{
		for (const std::string &name : names) after(10 * MIN, name, "hi", 0xEE);
		now += 6 * HOUR + 1 * MIN;
		drops = 0;
		highest = 0;
	}
};

inline std::vector<std::string> people(int n)
{
	std::vector<std::string> names;
	for (int i = 0; i < n; i++) names.push_back("Regular " + std::to_string(i));
	return names;
}

/* Sentence number n: no two share a word, and no word has a digit. */
inline std::string sentence(int n)
{
	std::string s;
	for (const char *stem : { "alpha", "bravo", "gamma", "delta", "omega" }) {
		s += stem;
		for (int v = n + 1; v > 0; v /= 26) s += (char)('a' + v % 26);
		s += ' ';
	}
	return s;
}

/* The table key of a name: 32-bit FNV-1a folded to 16 bits, 1 for 0. Written from the reference's guide and
 * the FNV specification, to pick names that share an entry or a set. */
inline uint16_t nameKey(const std::string &name)
{
	uint32_t h = 2166136261u;
	for (char c : name) h = (h ^ (uint8_t)c) * 16777619u;
	const uint16_t key = (uint16_t)(h ^ (h >> 16));
	return key ? key : 1;
}

}
