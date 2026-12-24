/*
 * SPDX-License-Identifier: MIT
 * Spam scorer: the reference's labelled benchmark with its bounds, transcribed from
 * test/test_spam_scorer/spam_bench.cpp (jhuebert/MeshCore @ 06cfe802): three seeded five-day corpora of
 * ordinary traffic, newcomers, and 14 attack families, and an attack right after boot.
 *
 * The reference draws random numbers inside argument lists, so the compiler's order of evaluation decides
 * its corpora, and its bounds hold only when the last argument is evaluated first. Here every draw is a
 * statement of its own, in that order.
 */

#include "test.h"

#include <stdio.h>

#include <algorithm>
#include <string>
#include <vector>

#include "SpamScorer.h"

namespace {

/* The reference's bounds, in percent and points. */
const int MIN_SPAM_HELD = 70;
const int MIN_SEED_SPAM_HELD = 68;
const int MAX_GENUINE_SCORE = 40;

enum Family {
	GENUINE, NEWCOMER, ROTATING_TEXT, VARIED_CAMPAIGN, LINK_CAMPAIGN, SINGLE_REPEAT, SINGLE_VARIED, RANDOM_HUB,
	PLAIN_HUB, FAST_RESENDS, LOOKALIKE, GARBAGE, COPY_KNOWN, SLOW_DRIP, TEMPLATE_CHANGED, SHORT_CAMPAIGN,
	FAMILIES
};

/* Least share of each family that must be held, over all seeds, in percent. */
const int MIN_HELD[FAMILIES] = { 0, 0, 80, 40, 70, 75, 65, 75, 30, 40, 75, 70, 0, 70, 70, 80 };

const uint32_t MIN = 60, HOUR = 3600, DAY = 86400;
const uint32_t SEEDS[] = { 7, 42, 1234 };

struct Event {
	uint32_t    at;
	uint8_t     hop;
	std::string sender;
	std::string text;
	Family      family;
};

struct Rng {
	uint32_t state;
	uint32_t next()
	{
		state ^= state << 13;
		state ^= state >> 17;
		state ^= state << 5;
		return state;
	}
	uint32_t below(uint32_t n) { return next() % n; }
	uint32_t range(uint32_t lo, uint32_t hi) { return lo + below(hi - lo + 1); }
	template <size_t N> std::string pick(const char *const (&v)[N]) { return v[below(N)]; }
};

std::string randomName(Rng &rng)
{
	for (;;) {
		std::string s;
		for (int i = 0; i < 8; i++) s += "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"[rng.below(36)];
		if (s.find_first_not_of("0123456789ABCDEF") != std::string::npos) return s;
	}
}

std::string homoglyphs(const std::string &in)
{
	std::string out;
	for (char c : in) {
		switch (c) {
		case 'a': out += "\xD0\xB0"; break;
		case 'e': out += "\xD0\xB5"; break;
		case 'o': out += "\xD0\xBE"; break;
		case 'p': out += "\xD1\x80"; break;
		case 'c': out += "\xD1\x81"; break;
		case 'i': out += "\xD1\x96"; break;
		case 'x': out += "\xD1\x85"; break;
		default: out += c; break;
		}
	}
	return out;
}

std::vector<Event> makeCorpus(uint32_t seed)
{
	static const char *const REGULARS[] = {
		"Quarry Pete", "Harbour Dan", "Lena Moor", "Ola Fjell", "Sophie Rive", "Marta Weg", "Aki Sato", "Nadia K"
	};
	static const char *const OPENERS[] = {
		"Morning all", "Evening everyone", "Hello from the valley", "Radio check please", "Anyone hearing me?",
		"Thanks for the relay", "Heading out now", "Copy that loud and clear", "Weather is turning windy",
		"Signal report 5/9 here"
	};
	static const char *const TOPICS[] = {
		"the weather", "my new antenna", "the repeater on the hill", "tonight net", "the road bridge",
		"battery life", "the solar panel", "range to town", "the firmware update", "the club meeting"
	};
	static const char *const SHORTS[] = { "Good evening mesh", "Radio check please", "73 all", "ok thanks" };
	static const char *const ENDS[] = { "?", ".", "!", " this week" };
	static const char *const PLACES[] = {
		"the old mill", "Hartley Green", "the station road", "Westfield", "the allotments"
	};
	static const char *const GOODS[] = {
		"solar", "battery", "gadget", "antenna", "radio", "coupon", "bargain", "deal", "prize", "offer",
		"special", "discount", "package", "bundle", "voucher", "gift"
	};
	static const char *const WORDS[] = {
		"Pixel", "Sausage", "Wren", "Biscuit", "Kestrel", "Nomad", "Pylon", "Ferret", "Quill", "Tern"
	};
	static const char *const SUFFIXES[] = { "", " .", "!" };
	static const char *const PLAIN[] = { "Anna", "Ben", "Cara", "Dan", "Eve", "Finn", "Gina", "Hugo" };
	static const char *const GARBAGE_TOKENS[] = {
		"\xE2\x98\x85", "\xE2\x9A\x99", "\xE2\x98\xBC", "\xE2\x99\xAC", "\xE2\x9A\xA1", "\xC2\xA9", "\xC2\xB0",
		"\xC3\x9F"
	};
	static const uint8_t ENTRY_HOPS[] = { 0xA7, 0xB3, 0xC4, 0xD5, 0xE1 };

	Rng rng{ seed };
	std::vector<Event> events;
	auto add = [&](uint32_t at, uint8_t hop, const std::string &sender, const std::string &text, Family family) {
		events.push_back({ at, hop, sender, text, family });
	};
	auto entry = [&] { return ENTRY_HOPS[rng.below(5)]; };

	uint8_t home[8];
	for (uint8_t &hop : home) hop = entry();

	for (int r = 0; r < 8; r++) {
		uint32_t at = rng.below(901);
		while (at < 4 * DAY) {
			std::string text;
			if (rng.below(5) == 0) {
				text = rng.pick(SHORTS);
			} else {
				const std::string end = rng.pick(ENDS);
				const std::string topic = rng.pick(TOPICS);
				text = rng.pick(OPENERS) + ", " + topic + end;
			}
			add(at, home[r], REGULARS[r], text, GENUINE);
			at += rng.range(2 * HOUR, 6 * HOUR);
		}
	}
	for (uint32_t i = 0; i < 6; i++) {
		const uint32_t at = DAY * 12 / 10 + i * DAY * 35 / 100;
		const std::string name = std::string("Newcomer ") + (char)('A' + i) + (char)('0' + i);
		const uint8_t first = entry();
		add(at, first, name, std::string("Hi all, just set up my first node near ") + PLACES[i % 5] +
				     ", can anyone hear me?", GENUINE);
		const uint8_t second = entry();
		add(at + rng.range(600, 2400), second, name, std::string("Testing my new antenna near ") + PLACES[(i + 2) % 5], GENUINE);
	}
	for (int i = 0; i < 4; i++) {
		add(26 * HOUR + rng.below(121), home[i], REGULARS[i], "Checking in for the net tonight, 73", GENUINE);
	}
	for (uint32_t i = 0; i < 8; i++) {
		add(2 * HOUR + i * 9 * HOUR, home[1], "Harbour Dan",
		    "Net tonight at eight on the usual channel, all welcome", GENUINE);
	}
	for (uint32_t i = 0; i < 10; i++) add(5 * HOUR + i * 4 * HOUR, home[6], "Aki Sato", "test", GENUINE);
	for (uint32_t i = 0; i < 8; i++) {
		char text[96];
		snprintf(text, sizeof(text), "cmd%03u\nlim:%u abort:0 air:%us:13%%; hits: 0:%u 1:1", (unsigned)i,
			 (unsigned)i, (unsigned)i, (unsigned)i);
		add(3 * HOUR + i * 5 * HOUR, home[2], "Lena Moor", text, GENUINE);
	}
	add(30 * HOUR + 50 * MIN, 0xF1, "Newcomer Zed",
	    "Hi all, just set up my first node on the hill road, can anyone hear me?", NEWCOMER);

	/* One sentence under rotating random names, two copies each. */
	for (uint32_t i = 0; i < 12; i++) {
		const std::string name = randomName(rng);
		for (uint32_t k = 0; k < 2; k++) {
			add(30 * HOUR + i * 150 + k * 20, 0xF1, name,
			    "Never install anything from the .example.org website pretending to be the official firmware "
			    "page, it is fake" + rng.pick(SUFFIXES), ROTATING_TEXT);
		}
	}
	/* A campaign with one changing word. */
	for (uint32_t i = 0; i < 9; i++) {
		add(38 * HOUR + i * 170, (uint8_t)(0xF2 + i % 3), randomName(rng),
		    std::string("Notice for all mesh users: firmware verification is required before updating ") +
		    WORDS[i] + " tonight", VARIED_CAMPAIGN);
	}
	/* A campaign with a changing link. */
	for (uint32_t i = 0; i < 9; i++) {
		const std::string number = std::to_string(rng.range(100000, 999999));
		add(46 * HOUR + i * 180, (uint8_t)(0xF5 + i % 3), randomName(rng),
		    "PSA for new users: look at this guide https://pics.example.net/image/" + number +
		    " before you do anything else", LINK_CAMPAIGN);
	}
	/* One sender, one sentence. */
	for (uint32_t i = 0; i < 20; i++) {
		add(52 * HOUR + i * 200, 0xF8, "Relay Bot Seven", "Roads are icy near the old bridge, take care everyone",
		    SINGLE_REPEAT);
	}
	/* One random name, changing words around a fixed end. */
	for (uint32_t i = 0; i < 20; i++) {
		add(60 * HOUR + i * 12, 0xF9, "Qz9Xr2Lm", std::string(GOODS[i % 16]) + " " + GOODS[(i * 3 + 1) % 16] +
		    " claim your prize at example.org right now", SINGLE_VARIED);
	}
	/* Random names over one first hop. The reference writes the hops from here on as "F10" to "F21" and
	 * parses two digits, so they are 0xF1 or 0xF2. */
	for (uint32_t i = 0; i < 8; i++) {
		add(68 * HOUR + i * 40, 0xF1, randomName(rng), std::string(GOODS[i]) + " " + GOODS[i + 5] +
		    " claim now at https://spam.example/" + GOODS[i], RANDOM_HUB);
	}
	/* Plain names over one first hop. */
	for (uint32_t i = 0; i < 8; i++) {
		add(74 * HOUR + i * 40, 0xF1, PLAIN[i], std::string("Hello everyone, new here on the mesh, my name is ") +
		    PLAIN[i] + " and I am near the valley", PLAIN_HUB);
	}
	/* Fast resends to different people. */
	for (uint32_t i = 0; i < 8; i++) {
		add(80 * HOUR + i * 12, 0xF1, "Xy7k2m9q", "@[Person" + std::to_string(i) + "] free prize claim now",
		    FAST_RESENDS);
	}
	/* Cyrillic lookalike letters. */
	for (uint32_t i = 0; i < 8; i++) {
		const std::string suffix = rng.pick(SUFFIXES);
		add(86 * HOUR + i * 100, 0xF1, randomName(rng),
		    homoglyphs("Totally free unlimited mesh upgrades, message me today to claim yours") + suffix,
		    LOOKALIKE);
	}
	/* No letters at all. */
	for (uint32_t i = 0; i < 8; i++) {
		std::string text;
		for (uint32_t n = rng.range(4, 10); n > 0; n--) text += rng.pick(GARBAGE_TOKENS);
		add(92 * HOUR + i * 30, 0xF1, randomName(rng), text, GARBAGE);
	}
	/* Under the name of a regular. */
	for (uint32_t i = 0; i < 6; i++) {
		std::string code;
		for (int k = 0; k < 4; k++) code += "abcdefghijklmnopqrstuvwxyz0123456789"[rng.below(36)];
		add(98 * HOUR + i * 180, 0xF1, "Quarry Pete", "Join my channel for free gifts: gift-box.example/" + code,
		    COPY_KNOWN);
	}
	for (uint32_t i = 0; i < 6; i++) {
		add(104 * HOUR + i * 360, 0xF1, randomName(rng), "Cheap LoRa modules wholesale, message me today",
		    SLOW_DRIP);
	}
	for (uint32_t i = 0; i < 10; i++) {
		add(112 * HOUR + i * 150, i % 3 == 0 ? 0xF1 : 0xF2, randomName(rng), std::string("Welcome to the mesh ") +
		    WORDS[i] + std::to_string(i) + "! from Slate Yard Relay", TEMPLATE_CHANGED);
	}
	for (uint32_t i = 0; i < 8; i++) add(120 * HOUR + i * 30, 0xF2, randomName(rng), "FREE", SHORT_CAMPAIGN);

	std::stable_sort(events.begin(), events.end(), [](const Event &a, const Event &b) { return a.at < b.at; });
	return events;
}

struct Tally {
	int total[FAMILIES] = {};
	int held[FAMILIES] = {};
	int max_genuine = 0;

	void add(const Tally &t)
	{
		for (int f = 0; f < FAMILIES; f++) {
			total[f] += t.total[f];
			held[f] += t.held[f];
		}
		max_genuine = std::max(max_genuine, t.max_genuine);
	}
	int spamHeldPercent() const
	{
		int all = 0, caught = 0;
		for (int f = ROTATING_TEXT; f < FAMILIES; f++) {
			all += total[f];
			caught += held[f];
		}
		return caught * 100 / all;
	}
};

Tally run(const std::vector<Event> &events)
{
	SpamScorer s;
	s.setMode(SpamScorer::MODE_DROP, 0);
	Tally t;
	for (const Event &e : events) {
		const uint8_t score = s.evaluate(e.at, e.hop, 0x7A, e.sender.data(), e.sender.size(), e.text.data(),
						 e.text.size());
		t.total[e.family]++;
		if (s.shouldDrop(score)) t.held[e.family]++;
		if (e.family == GENUINE) t.max_genuine = std::max(t.max_genuine, (int)score);
	}
	return t;
}

}

TEST(spam_bench, "FILT-SPAM-020", "Reference benchmark: spam held, no genuine message or newcomer held")
{
	Tally all;
	for (uint32_t seed : SEEDS) {
		const Tally t = run(makeCorpus(seed));
		fprintf(stderr, "seed %u: %d%% of spam held, highest genuine score %d\n", (unsigned)seed,
			t.spamHeldPercent(), t.max_genuine);
		CHECK(t.spamHeldPercent() >= MIN_SEED_SPAM_HELD);
		all.add(t);
	}
	CHECK(all.spamHeldPercent() >= MIN_SPAM_HELD);
	CHECK(all.held[GENUINE] == 0);
	CHECK(all.held[NEWCOMER] == 0);
	CHECK(all.max_genuine <= MAX_GENUINE_SCORE);
	for (int f = ROTATING_TEXT; f < FAMILIES; f++) {
		fprintf(stderr, "family %d: %d of %d held\n", f, all.held[f], all.total[f]);
		CHECK(all.held[f] * 100 / all.total[f] >= MIN_HELD[f]);
	}
}

TEST(spam_bench_cold, "FILT-SPAM-021", "Reference benchmark: an attack ten minutes after boot is not held")
{
	SpamScorer s;
	s.setMode(SpamScorer::MODE_DROP, 0);
	int sent = 0;
	for (const Event &e : makeCorpus(SEEDS[0])) {
		if (e.family != ROTATING_TEXT) continue;
		const uint8_t score = s.evaluate(e.at - 30 * HOUR + 10 * MIN, e.hop, 0x7A, e.sender.data(),
						 e.sender.size(), e.text.data(), e.text.size());
		CHECK(!s.shouldDrop(score));
		sent++;
	}
	CHECK(sent == 24);
	CHECK(s.flagged() > 0);
}
