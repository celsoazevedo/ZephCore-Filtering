/*
 * SPDX-License-Identifier: MIT
 * Spam scorer: odd input, limits, clock wraps, and full tables. Expected values come from the reference's
 * guide (SPAM.md) and source (jhuebert/MeshCore @ 06cfe802); ../spam/compare.py checks the same behaviour
 * against the reference itself.
 */

#include "test.h"

#include <string.h>

#include "spam_testing.h"

using namespace spam_test;

namespace {

/* Whether five copies within 15 minutes are recognized as one repeated sentence. */
bool isRepeat(const std::vector<std::string> &copies)
{
	Channel c;
	c.meet({ "Tom" });
	uint8_t score = 0;
	for (const std::string &text : copies) score = c.after(2 * MIN, "Tom", text);
	return score == 100;
}

bool isSentence(const std::string &text)
{
	return isRepeat({ text, text, text, text, text });
}

/* n names whose key is `key` modulo `modulus`. */
std::vector<std::string> namesWithKey(uint32_t key, uint32_t modulus, size_t n)
{
	std::vector<std::string> out;
	for (uint32_t i = 0; out.size() < n; i++) {
		const std::string name = "Anna B" + std::to_string(i);
		if (nameKey(name) % modulus == key) out.push_back(name);
	}
	return out;
}

/* A line convicted by one sender's five copies. */
void convictLine(Channel &c, const std::string &line, const std::string &sender)
{
	for (int i = 0; i < 4; i++) CHECK(c.after(1 * MIN, sender, line) < 100);
	CHECK(c.after(1 * MIN, sender, line) == 100);
}

}

TEST(spam_missing, "FILT-SPAM-030", "A missing sender or text, as NULL or as length 0, scores like an empty one")
{
	SpamScorer a, b;
	a.setMode(SpamScorer::MODE_DROP, 0);
	b.setMode(SpamScorer::MODE_DROP, 0);
	const char *line = "four words make sentences";
	for (uint32_t i = 0; i < 40; i++) {
		const uint32_t at = 22000 + i * 50;
		const uint8_t kind = i % 4;
		const uint8_t x = a.evaluate(at, 1, 2, kind & 1 ? NULL : "Tom", kind & 1 ? 9 : 3, kind & 2 ? NULL : line,
					     kind & 2 ? 9 : strlen(line));
		const uint8_t y = b.evaluate(at, 1, 2, "Tom", kind & 1 ? 0 : 3, line, kind & 2 ? 0 : strlen(line));
		CHECK(x == y);
	}
	CHECK(a.scored() == 40 && b.scored() == 40);
	CHECK(a.flagged() == b.flagged());
}

TEST(spam_any_bytes, "FILT-SPAM-031", "Any byte at any length a packet can carry, without reading past the end")
{
	Channel c;
	uint32_t sent = 0;
	uint32_t seed = 1;
	for (int fill = 0; fill < 256; fill++) {
		const std::string unit(1, (char)fill);
		c.after(1, unit, unit);
		c.after(1, unit + unit + unit, "@[" + unit);
		c.after(1, "@[" + unit, "@[" + unit + "]");
		sent += 3;
	}
	for (size_t len = 0; len <= 184; len++) {
		std::string bytes, brackets = "@[", spaces(len, ' '), letters(len, 'K');
		while (bytes.size() < len) bytes += (char)(nextRandom(seed) >> 24);
		brackets.resize(len, '[');
		for (const std::string &x : { bytes, brackets, spaces, letters }) {
			c.after(1, x, bytes);
			c.after(1, bytes, x);
			sent += 2;
		}
	}
	CHECK(c.s.scored() == sent);
	CHECK(c.highest <= 100);
}

TEST(spam_sentences, "FILT-SPAM-032", "What counts as a sentence, and as the same one")
{
	CHECK(isSentence("four words make sentences"));
	CHECK(isSentence("the cat sat too"));
	CHECK(isSentence("one two 3rd 4th"));
	CHECK(!isSentence("three words only"));
	CHECK(!isSentence("on or in at to by we go"));         /* two letters each */
	CHECK(!isSentence("one two three 1234 5678 9012"));    /* a number is not a word */
	CHECK(!isSentence("test"));
	CHECK(!isSentence(""));

	/* Case, punctuation, order, numbers, short words, and emoji do not make another line. */
	CHECK(isRepeat({ "Meet at the old mill tonight", "MEET AT THE OLD MILL, TONIGHT!", "tonight meet: the old mill",
			 "Meet the old mill tonight 73", "\xF0\x9F\x98\x80 meet at the old mill tonight" }));
	/* Another word does. */
	CHECK(!isRepeat({ "Meet at the old mill tonight", "Meet at the old mill tomorrow", "Meet at the old mill tonight",
			  "Meet at the old mill tonight", "Meet at the old mill tonight" }));
}

TEST(spam_mentions, "FILT-SPAM-033", "Only a closed mention at the start is left out of a line")
{
	const std::string text = "thanks for your report";
	CHECK(isRepeat({ "@[Anna] " + text, "@[Ben] " + text, "@[Cara] " + text, text, "@[] " + text }));
	/* Unclosed, or later in the text, the name is a word like any other. */
	CHECK(!isRepeat({ "@[Anna " + text, "@[Ben " + text, "@[Cara " + text, "@[Dan " + text, "@[Eve " + text }));
	CHECK(!isRepeat({ text + " @[Anna]", text + " @[Ben]", text + " @[Cara]", text + " @[Dan]", text + " @[Eve]" }));
	/* The mention ends at its first ']': a name with one leaves the rest behind. */
	CHECK(!isRepeat({ "@[x]Anna] " + text, "@[x]Ben] " + text, "@[x]Cara] " + text, "@[x]Dan] " + text,
			  "@[x]Eve] " + text }));
	/* A mention alone is an empty line: never a sentence. */
	CHECK(!isSentence("@[four words make sentences]"));
}

TEST(spam_threshold_edge, "FILT-SPAM-034", "A score at the threshold is flagged and dropped, one below it is not")
{
	/* The second copy of a sentence after a minute: 6 points for the copy, 0.8 and 0.3 for the rate. */
	for (int threshold : { 7, 8 }) {
		Channel c;
		c.meet({ "Tom" });
		c.s.resetCounters();
		c.s.setThreshold((uint8_t)threshold);
		CHECK(c.after(1 * MIN, "Tom", sentence(1)) == 0);
		CHECK(c.after(1 * MIN, "Tom", sentence(1)) == 7);
		CHECK(c.s.flagged() == (threshold == 7 ? 1 : 0));
		CHECK(c.drops == (threshold == 7 ? 1 : 0));
		CHECK(c.s.scored() == 2);
	}
}

TEST(spam_off, "FILT-SPAM-035", "While off nothing is scored or learned, and switching off forgets everything")
{
	Channel c;
	c.meet({ "Tom" });
	convictLine(c, sentence(1), "Tom");
	CHECK(c.say("Newcomer", sentence(1)) == 100);

	c.s.setMode(SpamScorer::MODE_OFF, c.now);
	const uint32_t scored = c.s.scored(), flagged = c.s.flagged();
	for (int i = 0; i < 10; i++) CHECK(c.after(1, "Tom", sentence(1)) == 0);
	CHECK(c.s.scored() == scored && c.s.flagged() == flagged);

	c.s.setMode(SpamScorer::MODE_DROP, c.now);
	CHECK(c.s.warmRemainingSeconds(c.now) == 6 * HOUR);
	CHECK(c.after(1, "Tom", sentence(1)) == 0);
	CHECK(c.after(1, "Other Newcomer", sentence(1)) < 100);
	CHECK(!c.s.shouldDrop(100));
}

TEST(spam_clock_wraps, "FILT-SPAM-036", "Counts go on across the wraps of the 16-bit tick (3 days) and of its epoch (776 days)")
{
	for (uint32_t wrap : { 1u << 18, 1u << 26 }) {
		/* Five copies in 5 minutes on both sides of it. */
		Channel c;
		c.now = wrap - 11 * HOUR;
		c.meet({ "Tom" });
		c.now = wrap - 3 * MIN;
		convictLine(c, sentence(1), "Tom");
		CHECK(c.now > wrap);

		/* 32 messages in 2 minutes. */
		Channel d;
		d.now = wrap - 11 * HOUR;
		d.meet({ "Tom" });
		d.now = wrap - 60;
		for (int i = 0; i < 31; i++) CHECK(d.after(4, "Tom", "ok") == 0);
		CHECK(d.after(4, "Tom", "ok") == 100);
	}
}

TEST(spam_two_year_tick, "FILT-SPAM-037", "Reference behaviour: after exactly 776 days an old entry looks fresh again")
{
	Channel c;
	c.meet({ "Tom" });
	for (int i = 0; i < 4; i++) CHECK(c.after(1 * MIN, "Tom", sentence(1)) < 100);
	Channel later = c;
	CHECK(later.after(700 * DAY, "Tom", sentence(1)) == 0);
	CHECK(c.after(1u << 26, "Tom", sentence(1)) == 100);
}

TEST(spam_sender_eviction, "FILT-SPAM-038", "A fourth sender in a set replaces the one idle longest, the first on a tie")
{
	const std::vector<std::string> names = namesWithKey(5, 16, 4);
	for (int tie = 0; tie < 2; tie++) {
		Channel c;
		c.meet({ names[0], names[1], names[2] });
		/* 30 messages each: two more reach the rate floor, unless the sender was forgotten. */
		for (int n = 0; n < 30; n++) {
			for (int who = 0; who < 3; who++) CHECK(c.say(names[who], "ok") < 100);
		}
		if (!tie) {
			c.after(4, names[0], "ok");
			c.after(4, names[2], "ok");
		}
		c.after(4, names[3], "ok");
		/* Asked about the kept ones first: each question about a forgotten one would push out another. */
		const int gone = tie ? 0 : 1;
		for (int who = 0; who < 3; who++) {
			if (who == gone) continue;
			c.say(names[who], "ok");
			CHECK(c.say(names[who], "ok") == 100);
		}
		c.say(names[gone], "ok");
		CHECK(c.say(names[gone], "ok") < 100);
	}
}

TEST(spam_shared_key, "FILT-SPAM-039", "Reference behaviour: names with one 16-bit hash share a rate budget")
{
	const std::vector<std::string> names = namesWithKey(nameKey("Tom"), 65536, 1);
	Channel c;
	c.meet({ "Tom", names[0], "Ben" });
	for (int i = 0; i < 31; i++) CHECK(c.say("Tom", "ok") < 100);
	CHECK(c.say("Ben", "ok") == 0);
	CHECK(c.say(names[0], "ok") == 100);
}

TEST(spam_hub_keys, "FILT-SPAM-040", "New names are counted per first hop and channel; hop 0 channel 0 shares FF/FF")
{
	Channel c;
	int n = 0;
	auto newcomer = [&](uint8_t hop, uint8_t chash) {
		return c.say("Visitor " + std::string(1, (char)('A' + n++)), "hi", hop, chash);
	};
	for (int i = 0; i < 5; i++) CHECK(newcomer(1, 0x7A) == 0);
	for (int i = 0; i < 5; i++) CHECK(newcomer(2, 0x7A) == 0);
	for (int i = 0; i < 5; i++) CHECK(newcomer(1, 0x7B) == 0);
	CHECK(newcomer(1, 0x7A) == 100);

	for (int i = 0; i < 5; i++) CHECK(newcomer(0, 0) == 0);
	CHECK(newcomer(0xFF, 0xFF) == 100);
	CHECK(newcomer(0, 0xFF) == 0);
}

TEST(spam_conviction, "FILT-SPAM-041", "A convicted line stays so for 7 days from its last flood, hits not counted")
{
	Channel c;
	c.meet({ "Tom", "Anna", "Ben" });
	convictLine(c, sentence(1), "Tom");
	const uint32_t convicted = c.now;

	/* A regular may say it once in 6 h; a new name not at all. */
	CHECK(c.after(1 * MIN, "Anna", sentence(1)) < 80);
	CHECK(c.after(1 * MIN, "Anna", sentence(1)) == 100);
	c.now = convicted + 7 * DAY - 1;
	CHECK(c.say("Visitor A", sentence(1)) == 100);
	c.now = convicted + 7 * DAY;
	CHECK(c.say("Visitor B", sentence(1)) < 80);
}

TEST(spam_conviction_ring, "FILT-SPAM-042", "The 33rd convicted line replaces the first")
{
	Channel c;
	c.meet({ "Tom" });
	for (int i = 0; i < 32; i++) convictLine(c, sentence(i), "Tom");
	c.now += 6 * HOUR + 1 * MIN;
	Channel full = c;
	CHECK(full.say("Visitor A", sentence(0)) == 100);
	convictLine(c, sentence(32), "Tom");
	c.now += 6 * HOUR + 1 * MIN;
	CHECK(c.say("Visitor A", sentence(0)) < 100);
	CHECK(c.say("Visitor B", sentence(1)) == 100);
	CHECK(c.say("Visitor C", sentence(32)) == 100);
}

TEST(spam_line_window, "FILT-SPAM-043", "A line's 6 h run from its first copy, not from its last")
{
	Channel c;
	c.meet({ "Tom" });
	/* Nine copies in just under 6 h, then the tenth just inside or just outside the window. */
	for (int i = 0; i < 9; i++) CHECK(c.after(i ? 40 * MIN : 1 * MIN, "Tom", sentence(1)) < 80);
	Channel late = c;
	CHECK(c.after(40 * MIN, "Tom", sentence(1)) == 100);
	CHECK(late.after(40 * MIN + 4, "Tom", sentence(1)) == 0);
}

TEST(spam_every_copy, "FILT-SPAM-044", "Every copy from the tenth on scores 100, however many there are")
{
	Channel c;
	c.meet({ "Tom", "Anna" });
	for (int i = 1; i <= 36; i++) {
		const uint8_t score = c.after(10 * MIN, "Tom", sentence(1));
		CHECK(i < 10 ? score < 80 : score == 100);
	}
}

TEST(spam_fast_floor, "FILT-SPAM-045", "Five fast resends in an hour score 100, also when no 15 minutes hold five copies")
{
	Channel c;
	c.meet({ "Tom" });
	for (int i = 0; i < 4; i++) CHECK(c.after(20, "Tom", sentence(1)) < 80);       /* 3 fast ones */
	CHECK(c.after(16 * MIN, "Tom", sentence(1)) < 80);
	Channel slow = c;
	CHECK(c.after(20, "Tom", sentence(1)) < 80);                                   /* the 4th */
	CHECK(c.after(20, "Tom", sentence(1)) == 100);
	/* 24 s after the last one is not fast. */
	CHECK(slow.after(24, "Tom", sentence(1)) < 80);
	CHECK(slow.after(24, "Tom", sentence(1)) < 80);
}
