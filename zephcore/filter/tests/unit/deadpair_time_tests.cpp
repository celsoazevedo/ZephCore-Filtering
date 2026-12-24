/*
 * SPDX-License-Identifier: MIT
 * DeadPairs over long uptimes: slot times are 16-bit minutes, which wrap after 65536 (45.5 days), so no idle gap,
 * switched-off spell or uptime may make an old time look recent.
 *
 * Expectations are the documented rule, worked out in 64-bit minutes.
 */

#include "test.h"

#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>

#include "DeadPairs.h"
#include "packet_builder.h"

using namespace filter_test;

typedef DeadPairs D;
static const uint64_t MIN = 60000;
static const uint8_t SELF = 0x42;
static const uint64_t WEEK = 7 * 24 * 60;   /* minutes */
static const uint64_t WRAP = 65536;         /* minutes */

static mesh::Packet req(uint8_t dst, uint8_t src)
{
	return makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, Bytes{ dst, src, 1, 2, 3 });
}

static mesh::Packet reply(uint8_t to, uint8_t from)
{
	return makePacket(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_RESPONSE, Bytes{ to, from, 1, 2, 3 });
}

/* Uptimes in minutes to start at: boot, just before the 16-bit wrap and its multiples, just before 2^32 ms, and
 * 35 years. */
static std::vector<uint64_t> starts()
{
	const uint64_t ms32 = (1ull << 32) / MIN;
	return { 0, WRAP - 1, WRAP - 100, WRAP - 121, WRAP - WEEK, 2 * WRAP - 130, 7 * WRAP - 60, ms32 - 100, ms32 - WEEK,
		 (1ull << 40) / MIN };
}

/* ---------------------------------------------------------------- one pair over a gap */

/* Four histories, each heard first at start + firstOf() and last at start + LAST. */
enum State { DEAD, UNANSWERED_8, UNANSWERED_3, ANSWERED, STATES };
static const uint64_t LAST = 135;

static uint64_t firstOf(State state)
{
	return state == DEAD ? 0 : state == UNANSWERED_8 ? LAST - 7 : state == UNANSWERED_3 ? LAST - 2 : LAST - 9;
}

/* The gap after LAST that ends on the first hour at or after a week; the hours count from the first request. */
static uint64_t forgottenAfter(State state)
{
	return WEEK + 60 - (LAST - firstOf(state)) % 60;
}

static D history(State state, uint64_t start)
{
	const mesh::Packet p = req(0x80, 0xB1);
	D d;
	d.setEnabled(true);
	auto ask = [&](uint64_t t) { CHECK(d.refusesRequest(&p, (start + t) * MIN, SELF) == (state == DEAD && t >= 120)); };
	switch (state) {
	case DEAD:           /* every 15 min: let through to 105, refused at 120 and 135 */
		for (int i = 0; i < 10; i++) ask(15 * i);
		break;
	case UNANSWERED_8:
		for (int i = 0; i < 8; i++) ask(LAST - 7 + i);
		break;
	case UNANSWERED_3:
		for (int i = 0; i < 3; i++) ask(LAST - 2 + i);
		break;
	default:
		for (int i = 0; i < 10; i++) ask(LAST - 9 + i);
		const mesh::Packet r = reply(0xB1, 0x80);
		d.noteReply(&r, (start + LAST) * MIN);
		break;
	}
	return d;
}

/* Requests one a minute from LAST + gap on: how many are let through before the first refusal, at most 9. */
static int passedAfter(D &d, uint64_t start, uint64_t gap)
{
	const mesh::Packet p = req(0x80, 0xB1);
	int n = 0;
	while (n < 9 && !d.refusesRequest(&p, (start + LAST + gap + n) * MIN, SELF)) n++;
	return n;
}

/* What passedAfter() must be: a forgotten pair is new, and a new one is not refused within 9 minutes. */
static int passesDue(State state, uint64_t gap, bool forgotten)
{
	if (forgotten || state == ANSWERED) return 9;
	if (state == DEAD) return gap + 30 >= 60 ? 1 : 0;   /* last let through 30 min before LAST */
	/* the first of the 9 is this far into the streak; those before minute 120 pass, and enough to make 8 */
	const uint64_t into = gap + (state == UNANSWERED_8 ? 7 : 2);
	const uint64_t before = into < 120 ? 120 - into : 0;
	const uint64_t missing = state == UNANSWERED_8 ? 0 : 5;
	/* with 8 there already, the one that finds the pair dead is let through too: the last was an hour ago */
	const uint64_t passes = before == 0 && missing == 0 ? 1 : before > missing ? before : missing;
	return passes < 9 ? (int)passes : 9;
}

/* The gaps of interest in minutes: hours, days, a week and its edges, and the wrap and its multiples, where an
 * old time could pass for one of the last hour. */
static std::vector<uint64_t> gaps()
{
	std::vector<uint64_t> g = { 1, 29, 30, 59, 60, 61, 104, 112, 113, 23 * 60, WEEK - 60, WEEK - 1, WEEK, WEEK + 1,
				    WEEK + 59, WEEK + 60, WEEK + 61, 45 * 1440, 46 * 1440, 100 * 1440 };
	for (int s = 0; s < STATES; s++) {
		g.push_back(forgottenAfter((State)s) - 1);
		g.push_back(forgottenAfter((State)s));
	}
	for (uint64_t k = 1; k <= 3; k++) {
		const uint64_t near_by[] = { 0, 1, 29, 59, 120, WEEK - 1 };
		for (uint64_t near : near_by) {
			g.push_back(k * WRAP + near);
			g.push_back(k * WRAP - near);
		}
	}
	return g;
}

TEST(idleGaps, "FILT-DEADPAIR-020", "After any idle gap, across the minute clock's wrap too, a pair is as it was or, from the hour after 7 days on, forgotten")
{
	for (uint64_t start : starts()) {
		for (int s = 0; s < STATES; s++) {
			const D before = history((State)s, start);
			for (uint64_t gap : gaps()) {
				D d = before;
				const bool forgotten = gap >= forgottenAfter((State)s);
				const int got = passedAfter(d, start, gap);
				const int due = passesDue((State)s, gap, forgotten);
				if (got != due) {
					fprintf(stderr, "start %llu, state %d, gap %llu: %d passed, %d due\n",
						(unsigned long long)start, s, (unsigned long long)gap, got, due);
				}
				CHECK(got == due);
				CHECK(d.timedOut() == (forgotten ? 1u : 0u) && d.numUsed() == 1);

				/* the rate has halved on every hour since the first request */
				const uint64_t first = firstOf((State)s);
				const uint64_t hours = (LAST + gap - first) / 60 - (LAST - first) / 60;
				const int rate = before.slot(0).rate;
				D e = before;
				e.advance((start + LAST + gap) * MIN);
				if (forgotten) CHECK(e.numUsed() == 0 && e.numDead() == 0);
				else CHECK(e.slot(0).rate == (hours < 8 ? rate >> hours : 0));
			}
		}
	}
}

TEST(everyGap, "FILT-DEADPAIR-021", "Every gap from 1 minute to three wraps: a dead pair is refused in the hold only, probed for a week, and new after it")
{
	const mesh::Packet p = req(0x80, 0xB1);
	const uint64_t start = WRAP - 3000;
	const D dead = history(DEAD, start);
	const D live = history(UNANSWERED_8, start);
	const uint64_t dead_gone = forgottenAfter(DEAD), live_gone = forgottenAfter(UNANSWERED_8);
	for (uint64_t gap = 1; gap < 3 * WRAP + 200; gap++) {
		const uint64_t now = (start + LAST + gap) * MIN;
		D d = dead;
		CHECK(d.refusesRequest(&p, now, SELF) == (gap < 30));
		CHECK(d.refusesRequest(&p, now, SELF) == (gap < dead_gone));
		D l = live;
		CHECK(!l.refusesRequest(&p, now, SELF));
		CHECK(l.refusesRequest(&p, now, SELF) == (gap + 7 >= 120 && gap < live_gone));
	}
}

TEST(switchedOff, "FILT-DEADPAIR-022", "A table switched off for a gap ages as if idle, but after 7 days off is emptied at once; whatever arrives meanwhile, no old time looks recent")
{
	const mesh::Packet p = req(0x80, 0xB1);
	const mesh::Packet r = reply(0xB1, 0x80);
	for (uint64_t start : starts()) {
		for (int s = 0; s < STATES; s++) {
			const D before = history((State)s, start);
			for (uint64_t gap : gaps()) {
				/* off at once, traffic while off, on again just before the next request */
				D d = before;
				d.setEnabled(false);
				for (int i = 1; i < 10; i++) {
					const uint64_t t = (start + LAST) * MIN + gap * MIN * i / 10;
					CHECK(!d.refusesRequest(&p, t, SELF));
					d.noteReply(&r, t);
				}
				CHECK(memcmp(&d.slot(0), &before.slot(0), sizeof(D::Slot)) == 0);
				D early = d;
				d.setEnabled(true);
				d.resume((start + LAST + gap) * MIN);
				CHECK(passedAfter(d, start, gap) == passesDue((State)s, gap, gap >= WEEK));

				/* on again half way: as a table that was never off, if that was within 7 days */
				early.setEnabled(true);
				early.resume((start + LAST) * MIN + gap * MIN / 2);
				CHECK(passedAfter(early, start, gap) ==
				      passesDue((State)s, gap, gap >= forgottenAfter((State)s)));
			}
		}
	}
	/* off and on again and again, for a year, 6 days at a time: forgotten in the second spell */
	D d = history(DEAD, 0);
	for (uint64_t t = LAST; t < 365 * 1440; t += 6 * 1440) {
		d.setEnabled(false);
		d.setEnabled(true);
		d.resume(t * MIN);
		CHECK(d.numUsed() == (t < LAST + WEEK ? 1 : 0) && d.numDead() == d.numUsed());
	}
	CHECK(d.timedOut() == 1);
}

/* ---------------------------------------------------------------- pairs in use for months */

TEST(monthsOfPolling, "FILT-DEADPAIR-023", "A poller nobody answers gets one request through per hold for 200 days, whatever its period")
{
	const mesh::Packet p = req(0x80, 0xB1);
	const uint64_t from[] = { 0, WRAP - 100, (1ull << 32) / MIN - 100 };
	const uint64_t periods[] = { 7, 10, 59, 60, 61, 1440, WEEK - 1 };
	for (uint64_t start : from) {
		for (uint64_t period : periods) {
			D d;
			d.setEnabled(true);
			uint64_t last = 0;
			uint32_t passed = 0, asked = 0, probes = 0;
			for (uint64_t t = 0; t < 200 * 1440; t += period, asked++) {
				const bool dead = passed >= 8 && t >= 120;
				const bool due = !dead || t - last >= 60;
				CHECK(d.refusesRequest(&p, (start + t) * MIN, SELF) == !due);
				if (!due) continue;
				last = t;
				passed++;
				probes += dead ? 1 : 0;
			}
			CHECK(d.refusedReq() == asked - passed && d.probes() == probes && d.timedOut() == 0);
			CHECK(d.numUsed() == 1 && d.numDead() == 1);
		}
	}
}

TEST(staleTimes, "FILT-DEADPAIR-024", "Months of replies without a request keep a pair, and its old streak times count for nothing afterwards")
{
	const mesh::Packet p = req(0x80, 0xB1);
	const mesh::Packet r = reply(0xB1, 0x80);
	for (int s = 0; s < STATES; s++) {
		for (uint64_t days : { 1, 8, 44, 45, 46, 47, 90, 91, 92, 137 }) {
			D d = history((State)s, 0);
			uint64_t t = LAST;
			for (uint64_t day = 0; day < days; day++, t += 1440) d.noteReply(&r, t * MIN);
			CHECK(d.numUsed() == 1 && d.timedOut() == 0 && d.numDead() == 0);
			/* from here a streak of its own: 8 requests, and 120 min from the first of them */
			for (uint64_t k = 0; k < 120; k++) CHECK(!d.refusesRequest(&p, (t + k) * MIN, SELF));
			CHECK(d.numDead() == 0);
			CHECK(d.refusesRequest(&p, (t + 120) * MIN, SELF) && d.numDead() == 1);
		}
	}
	/* a live pair answered now and then, for 200 days: never dead */
	D d;
	d.setEnabled(true);
	for (uint64_t t = 0; t < 200 * 1440; t += 25) {
		CHECK(!d.refusesRequest(&p, t * MIN, SELF));
		if (t % 175 == 0) d.noteReply(&r, t * MIN);
	}
	CHECK(d.numDead() == 0 && d.timedOut() == 0 && d.numUsed() == 1);
}

/* ---------------------------------------------------------------- the same traffic at any uptime */

/* 60 days of random requests, replies, quiet spells and switching, from minute `start`, one request in five of a
 * random pair so that the table overflows: every answer, count and slot, with times as ages. */
static std::string script(uint64_t start, uint32_t seed)
{
	uint32_t rng = seed;
	auto below = [&](uint32_t n) { return (nextRandom(rng) >> 8) % n; };
	D d;
	d.setEnabled(true);
	std::string out;
	uint64_t ms = 0;
	while (ms < 60 * 1440 * MIN) {
		const uint32_t dice = below(1000);
		if (dice < 3) ms += below(12 * 1440) * MIN;
		else if (dice < 50) ms += below(600) * MIN;
		else ms += below(20 * MIN);
		const uint64_t now = start * MIN + ms;
		const uint8_t src = (uint8_t)(1 + below(12));
		if (below(400) == 0) {
			d.setEnabled(!d.isEnabled());
			if (d.isEnabled()) d.resume(now);
		}
		if (below(12) == 0) {
			const mesh::Packet r = reply(src, 0x80);
			d.noteReply(&r, now);
			out += 'r';
		} else {
			const mesh::Packet p = below(5) == 0 ? req((uint8_t)(0x81 + below(100)), (uint8_t)below(256)) :
							       req(0x80, src);
			out += d.refusesRequest(&p, now, SELF) ? 'X' : '.';
		}
		if (below(20) != 0) continue;
		out += "\n" + std::to_string(d.numUsed()) + " " + std::to_string(d.numDead()) + " " +
		       std::to_string(d.refusedReq()) + " " + std::to_string(d.probes()) + " " +
		       std::to_string(d.timedOut());
		if (!d.isEnabled()) continue;
		d.advance(now);
		for (int i = 0; i < D::SLOTS; i++) {
			const D::Slot &s = d.slot(i);
			if (!(s.flags & D::F_USED)) continue;
			const uint16_t minute = (uint16_t)(now / MIN);
			out += " " + std::to_string(s.key[0]) + "/" + std::to_string(s.flags) + "/" +
			       std::to_string(s.streak) + "/" + std::to_string(s.rate) + "/" +
			       std::to_string((uint16_t)(minute - s.t_use));
			if (s.streak > 0) {
				out += "/" + std::to_string((uint16_t)(minute - s.t_streak)) + "/" +
				       std::to_string((uint16_t)(minute - s.t_fwd));
			}
		}
	}
	return out;
}

TEST(anyUptime, "FILT-DEADPAIR-025", "The same traffic gets the same answers and the same table at any uptime")
{
	for (uint32_t seed = 1; seed <= 3; seed++) {
		const std::string want = script(0, seed);
		CHECK(want.find('.') != std::string::npos);
		CHECK(D::SLOTS == 1 || want.find('X') != std::string::npos);   /* one slot: every new pair takes it */
		for (uint64_t start : starts()) CHECK(script(start, seed) == want);
		/* the wrap somewhere in the middle, at several places */
		for (uint64_t at = 5000; at < WRAP; at += 9001) CHECK(script(5 * WRAP - at, seed) == want);
	}
}
