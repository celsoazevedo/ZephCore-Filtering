/*
 * SPDX-License-Identifier: MIT
 * Random and adversarial message sequences for the spam scorer, the same on every compiler: used by
 * spam_recorded_tests.cpp and by ../spam/compare.cpp, which records what the reference answers.
 *
 * Every sequence has its own mix of names, lines, first hops, and pace, and its own start: at boot, just
 * before a wrap of the 16-bit tick, its 8-bit epoch, or the 32-bit second, or anywhere. Every draw is a
 * statement of its own, because the order of evaluation inside an expression is up to the compiler.
 */

#pragma once

#include <stdint.h>
#include <string.h>

#include <string>
#include <vector>

#include "spam_testing.h"

namespace spam_test {

class SpamStream {
public:
	enum Op : uint8_t { SAY, SET_MODE, SET_THRESHOLD, RESET_COUNTERS, RESET_ALL };

	struct Step {
		Op          op;
		uint8_t     value;       /* of SET_MODE and SET_THRESHOLD */
		uint32_t    now_s;
		uint8_t     first_hop;   /* the rest is of SAY */
		uint8_t     chash;
		std::string sender;
		std::string text;
	};

	explicit SpamStream(uint32_t seed) : _rng(seed * 0x9E3779B97F4A7C15ull + 1)
	{
		const uint32_t start = below(5);
		_now = start == 0 ? below(60) : start == 1 ? (1u << 18) - below(43200) : start == 2 ? (1u << 26) - below(3 * DAY)
				  : start == 3 ? 0u - below(12 * DAY) : random();
		const bool many_names = oneIn(3);
		const uint32_t names = 1 + below(many_names ? 400 : 12);
		while (_names.size() < names) _names.push_back(name());
		if (oneIn(8)) _names = collidingNames();
		const bool many_lines = oneIn(3);
		const uint32_t lines = 1 + below(many_lines ? 120 : 6);
		while (_lines.size() < lines) _lines.push_back(text());
		const bool many_hops = oneIn(3);
		_hops = 1 + below(many_hops ? 256 : 4);
		_new_name_in = 2 + below(30);
		_new_line_in = 2 + below(30);
		static const uint32_t PACES[] = { 1, 5, 21, 60, 240, 900, 3700, 22000, 90000 };
		_pace = PACES[below(9)];
		_own_threshold = oneIn(2);
	}

	/* The first step switches the scorer on. */
	Step next()
	{
		Step s = { SAY, 0, _now, 0, 0, "", "" };
		if (!_on) {
			s.op = SET_MODE;
			s.value = (uint8_t)(1 + below(2));
			_on = true;
			return s;
		}
		if (_own_threshold) {
			s.op = SET_THRESHOLD;
			s.value = (uint8_t)random();
			_own_threshold = false;
			return s;
		}
		if (oneIn(400)) {
			s.op = SET_MODE;
			s.value = (uint8_t)below(5);
			_on = s.value == 1 || s.value == 2;
			return s;
		}
		if (oneIn(2000)) {
			s.op = RESET_COUNTERS;
			return s;
		}
		if (oneIn(4000)) {
			s.op = RESET_ALL;
			_on = false;
			return s;
		}

		/* Most waits are up to `_pace`; some reach or pass the end of one of the scorer's windows. */
		if (oneIn(60)) {
			static const uint32_t ENDS[] = { 0, 4, 20, 24, 600, 900, 904, 3600, 21600, 21604, 262144, 604800,
							 1209600, 1u << 26 };
			_now += ENDS[below(14)];
			_now += below(3);
		} else {
			_now += below(_pace + 1);
		}
		s.now_s = _now;
		if (!oneIn(40)) s.sender = oneIn(_new_name_in) ? name() : _names[below((uint32_t)_names.size())];
		s.text = oneIn(_new_line_in) ? text() : variant(_lines[below((uint32_t)_lines.size())]);
		s.first_hop = (uint8_t)(oneIn(50) ? 0xFF * below(2) : below(_hops));
		s.chash = (uint8_t)(oneIn(10) ? 0xFF * below(2) : 0x7A);
		return s;
	}

	uint32_t random()
	{
		_rng ^= _rng << 13;
		_rng ^= _rng >> 7;
		_rng ^= _rng << 17;
		return (uint32_t)(_rng >> 16);
	}
	uint32_t below(uint32_t n) { return random() % n; }
	bool oneIn(uint32_t n) { return below(n) == 0; }

	/* A name of one of the shapes the scorer tells apart, or none it knows. */
	std::string name()
	{
		static const char ALNUM[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
		static const char DIGITS[] = "0123456789";
		static const char *const NATIVE[] = { "Иван", "Σοφία", "山田", "محمد", "José", "Zoë", "\xF0\x9F\xA6\x8A" };
		const char *letters;
		std::string s;
		switch (below(13)) {
		case 0:
			add(s, ALNUM, 8);
			break;
		case 1:
			add(s, "ABCDEFGHJKLMNPQRSTUVWXYZ0123456789", 5 + below(13));
			break;
		case 2:
			add(s, ALNUM, 1);
			add(s, "aeiourstn", 1 + below(8));
			add(s, DIGITS, below(6));
			break;
		case 3:
			add(s, oneIn(4) ? DIGITS : "ABKMWx", 1);
			add(s, "ABKMW3", below(2));
			add(s, DIGITS, 1 + below(2));
			letters = oneIn(8) ? "aBcDe" : "ABCDEFGHIJ";
			add(s, letters, 1 + below(5));
			add(s, DIGITS, below(3));
			break;
		case 4:
			add(s, "0123456789ABCDEF", 8);
			break;
		case 5:
			add(s, "0123456789abcdef", 8);
			break;
		case 6:
			add(s, "abdeiost0134572", 6 + below(8));
			break;
		case 7:
			s = NATIVE[below(7)];
			if (oneIn(2)) s += ' ';
			add(s, ALNUM, below(10));
			break;
		case 8:
			add(s, " \t", below(3));
			add(s, ALNUM, 6 + below(4));
			add(s, " \r\n\v\f", below(3));
			break;
		case 9:
			addBytes(s, 1 + below(184));
			break;
		case 10:
			add(s, ALNUM, 1 + below(oneIn(4) ? 184 : 20));
			break;
		case 11:
			s = word();
			s += ' ';
			s += word();
			break;
		default:
			add(s, "Aa1 -_@[]", 1 + below(20));
			break;
		}
		return s;
	}

	std::string text()
	{
		std::string s;
		const uint32_t kind = below(8);
		if (kind == 0) return s;
		if (kind == 1) {
			addBytes(s, below(185));
			return s;
		}
		if (kind == 2) {
			add(s, "aB1 ,.@[]\xD0\xB0", below(185));
			return s;
		}
		for (uint32_t n = 1 + below(12); n > 0; n--) {
			s += word();
			s += oneIn(6) ? ", " : " ";
		}
		return s;
	}

	/* The same line as somebody else might send it. */
	std::string variant(std::string s)
	{
		switch (below(8)) {
		case 0:
			s = "@[" + name() + "] " + s;
			break;
		case 1:
			s = "@[] " + s;
			break;
		case 2:
			s = "@[never closed " + s;
			break;
		case 3:
			for (char &c : s) {
				if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
			}
			break;
		case 4:
			s += std::to_string(below(1000));
			break;
		case 5:
			s += " !";
			break;
		default:
			break;
		}
		return s.substr(0, 184);
	}

private:
	const char *word()
	{
		static const char *const WORDS[] = {
			"mesh", "node", "hello", "anyone", "hear", "the", "new", "antenna", "test", "from", "Weather",
			"Wind", "12C", "km", "on", "is", "a", "5", "1013", "repeater", "battery", "prize", "Straße",
			"ação", "привет", "погода", "天気", "\xF0\x9F\x93\xA1", "www.example.org/x", "73", "de", "QTH",
			"ok", "3rd", "net", "tonight",
		};
		return WORDS[below(36)];
	}

	void add(std::string &s, const char *set, uint32_t n)
	{
		const uint32_t size = (uint32_t)strlen(set);
		for (; n > 0; n--) s += set[below(size)];
	}
	void addBytes(std::string &s, uint32_t n)
	{
		for (; n > 0; n--) s += (char)random();
	}

	/* Names that share one key with each other, and names that share the key of a missing sender. */
	std::vector<std::string> collidingNames()
	{
		std::vector<std::string> out;
		const uint16_t key = (uint16_t)(2 + below(65534));
		uint32_t same = 0, none = 0;
		for (uint32_t i = below(1u << 30); same < 5 || none < 3; i++) {
			const std::string name = "c" + std::to_string(i);
			const uint16_t k = nameKey(name);
			if (k == key && same < 5) same++;
			else if (k == 1 && none < 3) none++;
			else continue;
			out.push_back(name);
		}
		return out;
	}

	uint64_t _rng;
	uint32_t _now;
	uint32_t _pace;
	uint32_t _hops;
	uint32_t _new_name_in;
	uint32_t _new_line_in;
	bool     _own_threshold;
	bool     _on = false;
	std::vector<std::string> _names;
	std::vector<std::string> _lines;
};

/* The recorded part: these many sequences of these many steps, seeds from 1. */
const uint32_t RECORDED_SEQUENCES = 64;
const uint32_t RECORDED_STEPS = 2500;

/* One number for everything a caller can see of a sequence: each score, whether it says to drop, the flag
 * count, and the warm-up left. `Scorer` has SpamScorer's methods. */
template <typename Scorer> uint32_t digestOf(Scorer &s, uint32_t seed)
{
	SpamStream stream(seed);
	uint32_t digest = 2166136261u;
	auto mix = [&](uint32_t v) {
		for (int i = 0; i < 4; i++) digest = (digest ^ ((v >> (8 * i)) & 0xFF)) * 16777619u;
	};
	for (uint32_t i = 0; i < RECORDED_STEPS; i++) {
		const SpamStream::Step step = stream.next();
		switch (step.op) {
		case SpamStream::SET_MODE:
			s.setMode(step.value, step.now_s);
			break;
		case SpamStream::SET_THRESHOLD:
			s.setThreshold(step.value);
			break;
		case SpamStream::RESET_COUNTERS:
			s.resetCounters();
			break;
		case SpamStream::RESET_ALL:
			s.resetAll();
			break;
		case SpamStream::SAY:
			const uint8_t score = s.evaluate(step.now_s, step.first_hop, step.chash, step.sender.data(),
							 step.sender.size(), step.text.data(), step.text.size());
			mix(score);
			mix(s.shouldDrop(score));
			break;
		}
		mix(s.mode());
		mix(s.threshold());
		mix(s.scored());
		mix(s.flagged());
		mix(s.warmRemainingSeconds(step.now_s));
	}
	return digest;
}

/* The same for the shape of names, which shows in the score of a sender's fifth sentence in five seconds. */
const uint32_t RECORDED_NAMES = 60000;

template <typename Scorer> uint32_t digestOfNames(Scorer &s)
{
	SpamStream random(0);
	uint32_t digest = 2166136261u;
	for (uint32_t i = 0; i < RECORDED_NAMES; i++) {
		std::string name;
		if (i % 4 == 0) {
			name = random.name();
		} else {
			for (uint32_t n = 3 + random.below(8); n > 0; n--) name += "AKTexz123-"[random.below(i % 4 == 1 ? 10 : 9)];
		}
		s.resetAll();
		s.setMode(1, 0);
		uint8_t score = 0;
		for (int k = 0; k < 5; k++) {
			const std::string text = sentence(k);
			score = s.evaluate((uint32_t)k, 1, 2, name.data(), name.size(), text.data(), text.size());
		}
		digest = (digest ^ score) * 16777619u;
	}
	return digest;
}

}
