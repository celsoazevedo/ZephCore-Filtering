/*
 * SPDX-License-Identifier: MIT
 * Spam scorer: the reference's own tests, transcribed from test/test_spam_scorer/test_spam_scorer.cpp and
 * vectors.h (jhuebert/MeshCore @ 06cfe802). Expected values are the reference's. Its isWarming() is not in
 * this class: in drop mode shouldDrop(100) is its opposite.
 */

#include "test.h"

#include <stdio.h>
#include <string.h>

#include "SpamScorer.h"
#include "spam_vectors.h"

namespace {

uint8_t say(SpamScorer &s, uint32_t now_s, uint8_t first_hop, uint8_t chash, const char *sender, const char *text)
{
	return s.evaluate(now_s, first_hop, chash, sender, strlen(sender), text, strlen(text));
}

/* 130 names over 40 first hops: ends the warm-up. */
void warmUp(SpamScorer &s, uint32_t from_s)
{
	for (uint32_t i = 0; i < 130; i++) {
		char name[16];
		snprintf(name, sizeof(name), "Warm%03u", (unsigned)i);
		say(s, from_s + i * 10, (uint8_t)(1 + i % 40), 0x7A, name, "Hi");
	}
}

const char *const PRIZE = "Free solar panel quote today visit example.com now";
const char *const RANDOM_NAMES[3] = { "Xy7k2m9q", "Qz9Xr2Lm", "p3Vn8Kt4" };
const char *const ICY = "Roads are icy near the old bridge, take care everyone";

}

TEST(spam_vectors, "FILT-SPAM-001", "Reference vectors: every score of the recorded sequence")
{
	SpamScorer s;
	s.setMode(SpamScorer::MODE_SHADOW, SPAM_VECTORS[0].now_s);
	uint32_t messages = 0, flagged = 0;
	for (const SpamVector &v : SPAM_VECTORS) {
		const uint8_t score = say(s, v.now_s, v.first_hop, v.chash, v.sender, v.text);
		if (score != v.score) {
			fprintf(stderr, "vector %u: got %u, want %u\n", (unsigned)messages, score, v.score);
		}
		CHECK(score == v.score);
		messages++;
		if (score >= 80) flagged++;
		CHECK(!s.shouldDrop(score));
	}
	CHECK(messages > 300);
	CHECK(flagged > 30);
	CHECK(s.scored() == messages);
	CHECK(s.flagged() == flagged);
	CHECK(s.dropped() == 0);
}

TEST(spam_defaults, "FILT-SPAM-002", "Defaults, mode and threshold ranges, and the state's size")
{
	SpamScorer s;
	CHECK(s.mode() == SpamScorer::MODE_OFF);
	CHECK(s.threshold() == 80);
	CHECK(s.scored() == 0 && s.flagged() == 0 && s.dropped() == 0);
	CHECK(!s.shouldDrop(100));
	CHECK(s.warmRemainingSeconds(1000) == 6 * 3600);

	s.setMode(SpamScorer::MODE_SHADOW, 0);
	CHECK(s.mode() == SpamScorer::MODE_SHADOW);
	s.setMode(99, 0);
	CHECK(s.mode() == SpamScorer::MODE_OFF);
	s.setMode(SpamScorer::MODE_DROP, 0);
	CHECK(s.mode() == SpamScorer::MODE_DROP);
	s.setThreshold(0);
	CHECK(s.threshold() == 1);
	s.setThreshold(255);
	CHECK(s.threshold() == 100);
	s.setThreshold(70);
	CHECK(s.threshold() == 70);

	/* The reference's 4,048 bytes of state, and its handle's fields. */
	CHECK(sizeof(SpamScorer) <= 4096);
}

TEST(spam_warmup_names, "FILT-SPAM-003", "The warm-up flags but never drops, and ends at 128 learned names")
{
	SpamScorer s;
	s.setMode(SpamScorer::MODE_DROP, 0);
	uint8_t score = 0;
	for (uint32_t i = 0; i < 3; i++) score = say(s, 1000 + i * 30, (uint8_t)(10 + i), 0x7A, RANDOM_NAMES[i], PRIZE);
	CHECK(score == 100);
	CHECK(s.flagged() == 1);
	CHECK(!s.shouldDrop(score));

	/* Three names are known already: 124 more leave one to go. */
	for (uint32_t i = 0; i < 125; i++) {
		char name[16];
		snprintf(name, sizeof(name), "Warm%03u", (unsigned)i);
		CHECK(!s.shouldDrop(100));
		say(s, 5000 + i * 10, (uint8_t)(1 + i % 40), 0x7A, name, "Hi");
	}
	CHECK(s.shouldDrop(100));
	CHECK(s.warmRemainingSeconds(6300) == 0);
	score = say(s, 9000, 20, 0x7A, "NewName", PRIZE);
	CHECK(score == 100);
	CHECK(s.shouldDrop(score));
	CHECK(s.dropped() == 0);
	s.noteDropped();
	CHECK(s.dropped() == 1);
}

TEST(spam_warmup_time, "FILT-SPAM-004", "The warm-up runs from switching on, needs no traffic, and restarts after off")
{
	SpamScorer s;
	s.setMode(SpamScorer::MODE_DROP, 0);
	CHECK(s.warmRemainingSeconds(1000) == 6 * 3600 - 1000);
	CHECK(s.warmRemainingSeconds(6 * 3600 + 1) == 0);
	uint8_t score = 0;
	for (uint32_t i = 0; i < 3; i++) {
		score = say(s, 6 * 3600 + 60 + i * 30, (uint8_t)(10 + i), 0x7A, RANDOM_NAMES[i], PRIZE);
	}
	CHECK(score == 100);
	CHECK(s.shouldDrop(score));

	SpamScorer r;
	r.setMode(SpamScorer::MODE_DROP, 100000);
	CHECK(r.warmRemainingSeconds(100000 + 3600) == 5 * 3600);
	say(r, 100000 + 6 * 3600 - 1, 1, 0x7A, "Warm001", "Hi");
	CHECK(!r.shouldDrop(100));
	say(r, 100000 + 6 * 3600, 1, 0x7A, "Warm001", "Hi");
	CHECK(r.shouldDrop(100));

	/* Shadow and drop share one warm-up. */
	r.setMode(SpamScorer::MODE_SHADOW, 150000);
	CHECK(!r.shouldDrop(100));
	CHECK(r.warmRemainingSeconds(150000) == 0);
	r.setMode(SpamScorer::MODE_DROP, 150001);
	CHECK(r.shouldDrop(100));

	r.setMode(SpamScorer::MODE_OFF, 160000);
	CHECK(!r.shouldDrop(100));
	CHECK(r.warmRemainingSeconds(160000) == 6 * 3600);
	r.setMode(SpamScorer::MODE_SHADOW, 200000);
	CHECK(r.warmRemainingSeconds(200100) == 6 * 3600 - 100);
}

TEST(spam_dense, "FILT-SPAM-005", "The fifth copy of a sentence within 15 minutes scores 100")
{
	SpamScorer s;
	s.setMode(SpamScorer::MODE_DROP, 0);
	warmUp(s, 1000);
	for (uint32_t i = 0; i < 4; i++) CHECK(say(s, 9000 + i * 200, 55, 0x7A, "Xy7k2m9q", ICY) < 100);
	const uint8_t score = say(s, 9000 + 4 * 200, 55, 0x7A, "Xy7k2m9q", ICY);
	CHECK(score == 100);
	CHECK(s.shouldDrop(score));
}

TEST(spam_dense_window, "FILT-SPAM-006", "A copy from hours earlier is not part of the 15 minute burst")
{
	SpamScorer s;
	s.setMode(SpamScorer::MODE_DROP, 0);
	warmUp(s, 1000);
	CHECK(say(s, 9000, 55, 0x7A, "Warm001", ICY) < 100);
	for (uint32_t i = 0; i < 5; i++) {
		const uint8_t score = say(s, 9000 + 5 * 3600 + i * 120, 55, 0x7A, "Warm001", ICY);
		CHECK(i < 4 ? score < 100 : score == 100);
	}
}

TEST(spam_fast_per_line, "FILT-SPAM-007", "Fast resends of one line do not count against the next line")
{
	SpamScorer s;
	s.setMode(SpamScorer::MODE_DROP, 0);
	warmUp(s, 1000);
	for (uint32_t i = 0; i < 4; i++) {
		CHECK(say(s, 9000 + i * 8, 30, 0x7B, "Warm002", "First message about the weather today") < 100);
	}
	for (uint32_t i = 0; i < 3; i++) {
		CHECK(say(s, 9032 + i * 8, 30, 0x7B, "Warm002", "Second message about the radio today") < 100);
	}
}

TEST(spam_fast_decay, "FILT-SPAM-008", "Fast resends fade over an hour")
{
	SpamScorer s;
	s.setMode(SpamScorer::MODE_DROP, 0);
	warmUp(s, 1000);
	const char *line = "Fast resend decay check with enough words here";
	for (uint32_t i = 0; i < 4; i++) CHECK(say(s, 9000 + i * 8, 30, 0x7B, "Warm004", line) < 100);
	CHECK(say(s, 12000, 30, 0x7B, "Warm004", line) < 100);
	CHECK(say(s, 15000, 30, 0x7B, "Warm004", line) < 100);
	for (uint32_t i = 0; i < 3; i++) CHECK(say(s, 16200 + i * 8, 30, 0x7B, "Warm004", line) < 100);
}

TEST(spam_tick_wrap, "FILT-SPAM-009", "An entry three days old does not look recent when the 16-bit tick wraps")
{
	SpamScorer s;
	s.setMode(SpamScorer::MODE_DROP, 0);
	warmUp(s, 1000);
	const char *line = "Wrap check message with enough words here";
	for (uint32_t i = 0; i < 4; i++) CHECK(say(s, 100000 + i * 8, 20, 0x7B, "Warm003", line) < 100);
	CHECK(say(s, 100000 + 65536 * 4, 20, 0x7B, "Warm003", line) < 100);
}

TEST(spam_hub_random, "FILT-SPAM-010", "The second new random-looking name over one first hop scores 100")
{
	SpamScorer s;
	s.setMode(SpamScorer::MODE_DROP, 0);
	warmUp(s, 1000);
	CHECK(say(s, 9000, 60, 0x7A, "Xy7k2m9q", "solar battery claim your prize at example.org right now") < 100);
	CHECK(say(s, 9030, 60, 0x7A, "Qz9Xr2Lm", "gadget antenna claim now at https://spam.example/deal") == 100);
}

TEST(spam_shadow, "FILT-SPAM-011", "Shadow mode scores and flags but never drops")
{
	SpamScorer s;
	s.setMode(SpamScorer::MODE_SHADOW, 0);
	warmUp(s, 1000);
	uint8_t score = 0;
	for (uint32_t i = 0; i < 12; i++) {
		score = say(s, 9000 + i * 15, 30, 0x7B, "Xy7k2m9q", "Repeat the same line over and over again");
	}
	CHECK(score == 100);
	CHECK(s.flagged() > 0);
	CHECK(!s.shouldDrop(score));
	CHECK(s.dropped() == 0);
}

TEST(spam_resets, "FILT-SPAM-012", "Resetting the counters keeps the history and settings; resetAll clears everything")
{
	SpamScorer s;
	s.setMode(SpamScorer::MODE_DROP, 0);
	s.setThreshold(90);
	warmUp(s, 1000);
	for (uint32_t i = 0; i < 5; i++) say(s, 9000 + i * 60, 55, 0x7A, "Warm001", ICY);
	s.noteDropped();
	CHECK(s.scored() == 135 && s.flagged() == 1 && s.dropped() == 1);

	s.resetCounters();
	CHECK(s.scored() == 0 && s.flagged() == 0 && s.dropped() == 0);
	CHECK(s.mode() == SpamScorer::MODE_DROP && s.threshold() == 90);
	/* Still warm, still knows the line. */
	CHECK(s.shouldDrop(say(s, 9300, 55, 0x7A, "Warm001", ICY)));
	CHECK(s.scored() == 1);

	s.resetAll();
	CHECK(s.mode() == SpamScorer::MODE_OFF && s.threshold() == 80);
	CHECK(s.scored() == 0 && s.flagged() == 0 && s.dropped() == 0);
	s.setMode(SpamScorer::MODE_DROP, 9400);
	CHECK(s.warmRemainingSeconds(9400) == 6 * 3600);
	CHECK(say(s, 9400, 55, 0x7A, "Warm001", ICY) == 0);
}
