/*
 * SPDX-License-Identifier: MIT
 * Advert limiter: per-origin flood advert window, through PacketFilter and on its own; and the dead-pair
 * back-off as PacketFilter gates and bills it (the table itself: deadpair_*_tests.cpp).
 *
 * Expectations are transcribed from the reference's test/test_packet_filter/test_packet_filter.cpp
 * (jhuebert/MeshCore v1.19.0-dev.6 @ 06cfe802; those with the rules off: v1.19.0-r3 @ 72694598) or follow
 * from its AdvertRateLimiter.h: a ring of 8 buckets, one per slice of the window, so an origin admitted in
 * slice k is held to the end of slice k + 7. The reference's 32-bit millis() fold is not ported: its wrap
 * tests run on the equivalent 64-bit times.
 */

#include "test.h"

#include <math.h>
#include <stdio.h>
#include <string.h>
#include <algorithm>
#include <array>
#include <map>
#include <string>
#include <utility>
#include <vector>

#include "AdvertLimiter.h"
#include "PacketFilter.h"
#include "mem_stream.h"
#include "packet_builder.h"

using namespace filter_test;

/* ---------------------------------------------------------------- helpers (reference FilterTestHelpers.h) */

static const uint64_t MIN = 60000;
static const uint64_t HOUR = 60 * MIN;
static const uint64_t DAY = 24 * HOUR;

/* The key bytes the reference's makeAdvert() varies, out of the 32 the limiter reads. */
static const uint8_t ADV_KEY_OFFSETS[4] = { 8, 14, 20, 26 };

static mesh::Packet pkt(uint8_t route, uint8_t type, uint16_t payload_len = 10, uint8_t hops = 0)
{
	mesh::Packet p;
	clearPacket(p);
	p.header = (uint8_t)((route & PH_ROUTE_MASK) | ((type & PH_TYPE_MASK) << PH_TYPE_SHIFT));
	p.setPathHashSizeAndCount(1, hops);
	p.payload_len = payload_len;
	for (unsigned e = 0; e < hops; e++) p.path[e] = pathPatternByte(e, 0);
	return p;
}

static mesh::Packet advert(const uint8_t key[4])
{
	mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 2);
	for (int i = 0; i < 4; i++) p.payload[ADV_KEY_OFFSETS[i]] = key[i];
	return p;
}

/* A fresh node, no rules, filter on (here a fresh node starts off, PARITY #13). */
static void fixture(PacketFilter &f)
{
	f.resetFresh();
	f.clearRules();
	f.setEnabled(true);
}

static int addRule(PacketFilter &f, uint16_t type_mask, uint8_t action = FILTER_ACT_DROP, uint16_t throttle = 0)
{
	FilterRule r;
	memset(&r, 0, sizeof(r));
	r.enabled = true;
	r.action = action;
	r.type_mask = type_mask;
	r.throttle = throttle;
	int idx = f.addRule();
	CHECK(idx >= 0 && f.updateRule(idx, r));
	return idx;
}

/* The reference's forwardPacket(): the check, then the commit at the end of allowPacketForward(). */
static uint8_t forward(PacketFilter &f, const mesh::Packet &p, uint64_t now, uint32_t air = 0)
{
	uint8_t a = f.checkPacket(&p, now, NULL, air);
	if (a != FILTER_ACT_DROP) f.onForwardAllowed(&p, now);
	return a;
}

/* A window and its slice in minutes, ceil(60 * hours / 7), worked out by hand. */
struct Window {
	uint16_t hours;
	uint32_t slice;
};
static const Window WINDOWS[] = { { 1, 9 }, { 7, 60 }, { 48, 412 }, { 720, 6172 } };
static const uint32_t BUCKETS = 8;

/* One origin per i, as the reference's makeOriginAdvert(). */
static mesh::Packet origin(uint32_t i)
{
	const uint8_t key[4] = { (uint8_t)i, (uint8_t)(i >> 8), (uint8_t)(i >> 16), 0x5A };
	return advert(key);
}

typedef std::array<uint8_t, PUB_KEY_SIZE> Key;

static Key randomKey(uint32_t &rng)
{
	Key k;
	for (uint8_t &b : k) b = (uint8_t)(nextRandom(rng) >> 24);
	return k;
}

static mesh::Packet advertOf(const Key &k)
{
	mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 101);
	memcpy(p.payload, k.data(), k.size());
	return p;
}

/* One advert through the limiter: true when it was relayed. */
static bool relay(AdvertLimiter &lim, const mesh::Packet &p, uint64_t now)
{
	if (lim.wouldDrop(&p, now)) return false;
	lim.recordForward(&p, now);
	return true;
}

static bool held(AdvertLimiter &lim, const mesh::Packet &p, uint64_t now)
{
	return lim.wouldDrop(&p, now);
}

/* Chance that a bucket holding n origins looks as if it held another one: 8 hashes over its bits. */
static double bloomRate(double n)
{
	const double bits = FILTER_ADVERT_BUCKET_BYTES * 8.0;
	return pow(1.0 - pow(1.0 - 1.0 / bits, 8.0 * n), 8.0);
}

/* ---------------------------------------------------------------- tests */

TEST(limiterWindow, "FILT-CORE-050", "A relayed origin is refused within the window, allowed after it, and restarts it")
{
	/* FirstAdvertRecordedRepeatDropped */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 0xDE, 0xAD, 0xBE, 0xEF };
		mesh::Packet p = advert(key);
		CHECK(forward(f, p, 1000) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(1000) == 1 && f.limiterDrops() == 0);
		p.transport_codes[0] = 0x4242;
		CHECK(forward(f, p, 5000) == FILTER_ACT_DROP);
		CHECK(f.limiterDrops() == 1 && f.advertCacheCount(5000) == 1);
	}
	/* DistinctOriginsTrackedIndependently */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t k1[4] = { 1, 2, 3, 4 };
		const uint8_t k2[4] = { 5, 6, 7, 8 };
		CHECK(forward(f, advert(k1), 1000) == FILTER_ACT_ALLOW);
		CHECK(forward(f, advert(k2), 1100) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(1100) == 2);
		CHECK(forward(f, advert(k1), 2000) == FILTER_ACT_DROP);
		CHECK(forward(f, advert(k2), 2100) == FILTER_ACT_DROP);
	}
	/* WindowExpiryAllowsAndRefreshes: 1 h is 7 slices of 9 min, so an origin is held 63 to 72 min */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(1);
		const uint8_t key[4] = { 9, 9, 9, 9 };
		mesh::Packet p = advert(key);
		const uint64_t t0 = 1000;
		CHECK(forward(f, p, t0) == FILTER_ACT_ALLOW);
		CHECK(forward(f, p, t0 + 59 * MIN) == FILTER_ACT_DROP);
		CHECK(forward(f, p, t0 + 61 * MIN) == FILTER_ACT_DROP);
		CHECK(forward(f, p, t0 + 73 * MIN) == FILTER_ACT_ALLOW);
		CHECK(forward(f, p, t0 + 73 * MIN + 500) == FILTER_ACT_DROP);
	}
	/* TimingIsWrapSafe: 0xFFFFFFF0, then 16 016 ms and 73 min later */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(1);
		const uint8_t key[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
		mesh::Packet p = advert(key);
		const uint64_t t0 = 0xFFFFFFF0ull;
		CHECK(forward(f, p, t0) == FILTER_ACT_ALLOW);
		CHECK(forward(f, p, (1ull << 32) + 16000) == FILTER_ACT_DROP);
		CHECK(forward(f, p, t0 + 73 * MIN) == FILTER_ACT_ALLOW);
	}
	/* LongIdleBeyondOneMillisWrapIsStillTimedCorrectly (limiter part) */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 0xA1, 0xA2, 0xA3, 0xA4 };
		const uint64_t t = 50 * DAY + 2000;
		CHECK(forward(f, advert(key), t) == FILTER_ACT_ALLOW);
		mesh::Packet later = advert(key);
		later.transport_codes[0] = 3;
		CHECK(forward(f, later, t + 50 * DAY) == FILTER_ACT_ALLOW);
		CHECK(f.limiterDrops() == 0);
		CHECK(forward(f, later, t + 50 * DAY + 1000) == FILTER_ACT_DROP);
	}
	/* WindowEdgeIsNeverShorterThanTheLimit: 48 h is 7 slices of 412 min */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint64_t slice = 412 * MIN;
		uint64_t t0 = 0;
		for (uint64_t phase : { (uint64_t)0, slice / 2, slice - 1 }) {
			f.clearAdvertCache();
			t0 += 9 * slice;
			mesh::Packet p = origin(0);
			CHECK(forward(f, p, t0 + phase) == FILTER_ACT_ALLOW);
			CHECK(forward(f, p, t0 + phase + 48 * HOUR - 1) == FILTER_ACT_DROP);
			CHECK(forward(f, p, t0 + 8 * slice - 1) == FILTER_ACT_DROP);
			CHECK(forward(f, p, t0 + 8 * slice) == FILTER_ACT_ALLOW);
		}
	}
	/* WindowExpiresAfterTheLongestSliceRound: 54 h 56 min, and re-recorded a minute later */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 0x42, 0x42, 0x42, 0x42 };
		CHECK(forward(f, advert(key), 0) == FILTER_ACT_ALLOW);
		CHECK(forward(f, advert(key), (8 * 412 + 1) * MIN) == FILTER_ACT_ALLOW);
		CHECK(forward(f, advert(key), (8 * 412 + 1) * MIN) == FILTER_ACT_DROP);
	}
	/* DefaultCadenceSuppressedEveryOtherAdvert: every 47 h against a 48 h window */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 0x47, 0x47, 0x47, 0x47 };
		for (int n = 0; n < 8; n++) {
			CHECK(forward(f, advert(key), n * 47 * HOUR) == (n % 2 ? FILTER_ACT_DROP : FILTER_ACT_ALLOW));
		}
	}
	/* LongJumpClearsTheWholeWindow: a week on, the count starts over */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		CHECK(forward(f, origin(0), 1000) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(1000) == 1);
		CHECK(forward(f, origin(0), 7 * DAY) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(7 * DAY) == 1 && f.limiterDrops() == 0);
	}
}

TEST(limiterCommit, "FILT-CORE-051", "Only a relayed flood advert starts a window: a check, a rule drop or a refused relay does not")
{
	/* RefusedAdvertDoesNotSpendTheOriginBudget */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 0x5A, 0x5B, 0x5C, 0x5D };
		mesh::Packet p = advert(key);
		CHECK(f.checkPacket(&p, 1000, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(1000) == 0);
		p.transport_codes[0] = 1;
		CHECK(f.checkPacket(&p, 2000, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.limiterDrops() == 0);
		p.transport_codes[0] = 2;
		CHECK(forward(f, p, 3000) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(3000) == 1);
		p.transport_codes[0] = 3;
		CHECK(forward(f, p, 4000) == FILTER_ACT_DROP);
		CHECK(f.limiterDrops() == 1);
	}
	/* RepeatedCommitDoesNotDoubleCount: the same advert committed again, a slice later too */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const mesh::Packet p = origin(0);
		f.onForwardAllowed(&p, 1000);
		CHECK(f.advertCacheCount(1000) == 1);
		f.onForwardAllowed(&p, 412 * MIN + 1000);
		CHECK(f.advertCacheCount(412 * MIN + 1000) == 1);
	}
	/* RuleDropNeverCommitsAnAdvertWindow */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		addRule(f, FILTER_TYPE_ADVERT, FILTER_ACT_DROP);
		const uint8_t key[4] = { 0x6A, 0x6B, 0x6C, 0x6D };
		CHECK(forward(f, advert(key), 1000) == FILTER_ACT_DROP);
		CHECK(f.advertCacheCount(1000) == 0 && f.limiterDrops() == 0);
	}
	/* ForwardVerdictStillCommitsTheWindow; ForwardAdvertStillHitsLimiter; LimiterStillAppliesAfterForward */
	{
		PacketFilter f;
		fixture(f);
		addRule(f, FILTER_TYPE_ADVERT, FILTER_ACT_FORWARD);
		f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 0x7A, 0x7B, 0x7C, 0x7D };
		mesh::Packet p = advert(key);
		CHECK(forward(f, p, 1000) == FILTER_ACT_FORWARD);
		CHECK(f.advertCacheCount(1000) == 1 && f.ruleStats(0).hits == 1);
		p.transport_codes[0] = 9;
		CHECK(forward(f, p, 2000) == FILTER_ACT_DROP);
		CHECK(f.limiterDrops() == 1 && f.ruleStats(0).hits == 2);
	}
	/* AdvertLimiterRunsWhileRulesOff */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 0x8A, 0x8B, 0x8C, 0x8D };
		mesh::Packet p = advert(key);
		f.setEnabled(false);
		CHECK(f.checkPacket(&p, 1000, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(1000) == 0);
		f.onForwardAllowed(&p, 1000);
		CHECK(f.advertCacheCount(1000) == 1);
		p.transport_codes[0] = 9;
		CHECK(f.checkPacket(&p, 2000, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.limiterDrops() == 1);
	}
	/* CheckAloneRepeatedlyNeverSpendsTheBudget */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 0x9A, 0x9B, 0x9C, 0x9D };
		for (int i = 0; i < 5; i++) {
			mesh::Packet p = advert(key);
			p.transport_codes[0] = (uint16_t)i;
			CHECK(f.checkPacket(&p, 1000, NULL, 0) == FILTER_ACT_ALLOW);
		}
		CHECK(f.limiterDrops() == 0 && f.advertCacheCount(1000) == 0);
	}
	/* OnlyFloodAdvertsAreLimited; LimiterUnaffectedByForwardOnGroupPackets */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 0x11, 0x22, 0x33, 0x44 };
		mesh::Packet d = pkt(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_ADVERT, 64);
		for (int i = 0; i < 4; i++) d.payload[ADV_KEY_OFFSETS[i]] = key[i];
		CHECK(forward(f, d, 1000) == FILTER_ACT_ALLOW);
		CHECK(forward(f, d, 1001) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(1001) == 0);
		mesh::Packet txt = advert(key);
		txt.header = (uint8_t)((ROUTE_TYPE_FLOOD & PH_ROUTE_MASK) | (PAYLOAD_TYPE_GRP_TXT << PH_TYPE_SHIFT));
		CHECK(forward(f, txt, 1100) == FILTER_ACT_ALLOW);
		CHECK(forward(f, txt, 1101) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(1101) == 0);
		/* transport flood is flood */
		mesh::Packet tf = advert(key);
		tf.header = (uint8_t)((ROUTE_TYPE_TRANSPORT_FLOOD & PH_ROUTE_MASK) | (PAYLOAD_TYPE_ADVERT << PH_TYPE_SHIFT));
		CHECK(forward(f, tf, 1200) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(1200) == 1);
		CHECK(forward(f, advert(key), 1300) == FILTER_ACT_DROP);
		/* a refused direct advert of the same origin is not limited either */
		CHECK(forward(f, d, 1400) == FILTER_ACT_ALLOW);
	}
	/* ThrottleOnPacketRulesViaCheckPacket: a rule drop pre-empts the limiter, a slip-past still meets it */
	{
		PacketFilter f;
		fixture(f);
		addRule(f, FILTER_TYPE_ADVERT, FILTER_ACT_DROP, 10);
		f.setAdvertRatelimit(1);
		const uint8_t key[4] = { 0x31, 0x32, 0x33, 0x34 };
		CHECK(forward(f, advert(key), 0) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(0) == 1);
		mesh::Packet a2 = advert(key);
		a2.payload[40] = 0x99;   /* the same origin: the rule comes first */
		CHECK(forward(f, a2, 5000) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 1 && f.limiterDrops() == 0);
		CHECK(forward(f, advert(key), 10000) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 1 && f.limiterDrops() == 1);
	}
}

TEST(limiterHistory, "FILT-CORE-052", "The history clears without touching counters, starts over when the window changes, and is off at 0 h")
{
	/* ClearEmptiesCacheButNotCounters; RatelimitClearCliClearsCacheNotCounters */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 7, 7, 7, 7 };
		mesh::Packet p = advert(key);
		forward(f, p, 1000);
		p.transport_codes[0] = 1;
		forward(f, p, 2000);
		CHECK(f.limiterDrops() == 1);
		f.takeEdited();
		f.clearAdvertCache();
		CHECK(!f.takeEdited());   /* not an edit */
		CHECK(f.advertCacheCount(2000) == 0 && f.limiterDrops() == 1 && f.advertRatelimit() == 48);
		CHECK(forward(f, advert(key), 3000) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(3000) == 1);
	}
	/* RatelimitZeroIsOff */
	{
		PacketFilter f;
		fixture(f);
		const uint8_t key[4] = { 3, 1, 4, 1 };
		mesh::Packet p = advert(key);
		CHECK(forward(f, p, 1000) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(1000) == 0);
		p.transport_codes[0] = 2;
		CHECK(forward(f, p, 2000) == FILTER_ACT_ALLOW);
		CHECK(f.limiterDrops() == 0);
	}
	/* ChangingTheWindowClearsHistory */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 0x91, 0x92, 0x93, 0x94 };
		CHECK(forward(f, advert(key), 1000) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(1000) == 1);
		f.setAdvertRatelimit(48);
		CHECK(f.advertCacheCount(1000) == 1);
		CHECK(forward(f, advert(key), 1500) == FILTER_ACT_DROP);
		f.setAdvertRatelimit(24);
		CHECK(f.advertCacheCount(1500) == 0 && f.limiterDrops() == 1);   /* the drops stay */
		CHECK(forward(f, advert(key), 2000) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(2000) == 1);
		/* off and back on is two changes */
		f.setAdvertRatelimit(0);
		CHECK(f.advertCacheCount(2000) == 0);
		CHECK(forward(f, advert(key), 2500) == FILTER_ACT_ALLOW);
		f.setAdvertRatelimit(24);
		CHECK(f.advertCacheCount(3000) == 0);
		CHECK(forward(f, advert(key), 3000) == FILTER_ACT_ALLOW);
		CHECK(forward(f, advert(key), 3500) == FILTER_ACT_DROP);
	}
	/* StatsResetClearsCountersButKeepsRateState (limiter part) */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 0x11, 0x22, 0x33, 0x44 };
		CHECK(forward(f, advert(key), 1000) == FILTER_ACT_ALLOW);
		CHECK(forward(f, advert(key), 2000) == FILTER_ACT_DROP);
		f.resetStats();
		CHECK(f.limiterDrops() == 0 && f.advertCacheCount(2000) == 1 && f.advertRatelimit() == 48);
		CHECK(forward(f, advert(key), 3000) == FILTER_ACT_DROP);
		CHECK(f.limiterDrops() == 1);
	}
	/* a filter put back to its fresh state has no window, no drops and no history */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		CHECK(forward(f, origin(1), 1000) == FILTER_ACT_ALLOW);
		CHECK(forward(f, origin(1), 2000) == FILTER_ACT_DROP);
		fixture(f);
		CHECK(f.advertRatelimit() == 0 && f.limiterDrops() == 0 && f.advertCacheCount(2000) == 0);
		f.setAdvertRatelimit(48);
		CHECK(f.advertCacheCount(2000) == 0);
		CHECK(forward(f, origin(1), 3000) == FILTER_ACT_ALLOW);
	}
	/* the rules' switch changes neither the history nor what it decides */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(1);
		CHECK(forward(f, origin(1), 0) == FILTER_ACT_ALLOW);
		f.setEnabled(false);
		CHECK(f.advertCacheCount(0) == 1);
		CHECK(forward(f, origin(1), 10 * MIN) == FILTER_ACT_DROP);
		CHECK(f.limiterDrops() == 1 && f.advertCacheCount(10 * MIN) == 1);
		f.setEnabled(true);
		CHECK(f.advertCacheCount(10 * MIN) == 1);
		CHECK(forward(f, origin(1), 72 * MIN - 1) == FILTER_ACT_DROP);
		CHECK(forward(f, origin(1), 72 * MIN) == FILTER_ACT_ALLOW);
	}
}

TEST(limiterUnit, "FILT-CORE-053", "AdvertLimiter on its own: the whole key and nothing else, minute stamps, resets, a clock that steps back")
{
	AdvertLimiter lim;
	CHECK(lim.hours() == 0 && lim.cacheCount(0) == 0 && lim.drops() == 0);
	const uint8_t key[4] = { 1, 2, 3, 4 };
	const mesh::Packet p = advert(key);
	lim.recordForward(&p, 0);
	CHECK(lim.cacheCount(0) == 0);   /* off: no history */
	CHECK(!lim.wouldDrop(&p, 0) && lim.drops() == 0);

	/* 2 h: slices of 18 min (7 * 18 = 126), so minute 5 is held to minute 143 */
	lim.setHours(2);
	CHECK(lim.cacheCount(0) == 0);   /* what came while off left nothing */
	lim.recordForward(&p, 5 * MIN + 59999);
	CHECK(lim.cacheCount(5 * MIN + 59999) == 1);
	CHECK(lim.wouldDrop(&p, 144 * MIN - 1));
	CHECK(!lim.wouldDrop(&p, 144 * MIN));
	CHECK(lim.drops() == 1);

	/* an origin recorded twice, at once or slices later, counts once, and its window is not extended */
	const uint64_t t0 = 180 * MIN;   /* slice 10 */
	lim.recordForward(&p, t0);
	lim.recordForward(&p, t0);
	lim.recordForward(&p, t0 + 18 * MIN);
	lim.recordForward(&p, t0 + 7 * 18 * MIN);
	CHECK(lim.cacheCount(t0 + 7 * 18 * MIN) == 1);
	CHECK(lim.wouldDrop(&p, t0 + 8 * 18 * MIN - 1));
	CHECK(!lim.wouldDrop(&p, t0 + 8 * 18 * MIN));

	/* every bit of the 32 key bytes is part of the key */
	const uint64_t t1 = 1000 * MIN;
	lim.recordForward(&p, t1);
	for (int bit = 0; bit < PUB_KEY_SIZE * 8; bit++) {
		mesh::Packet q = p;
		q.payload[bit / 8] ^= (uint8_t)(1 << (bit % 8));
		CHECK(!lim.wouldDrop(&q, t1));
	}
	/* nothing after the key is, nor the route, path, codes or signal */
	for (int b = PUB_KEY_SIZE; b < MAX_PACKET_PAYLOAD; b++) {
		mesh::Packet q = p;
		q.payload[b] ^= 0xFF;
		CHECK(lim.wouldDrop(&q, t1));
	}
	mesh::Packet other = p;
	other.header ^= 0xC3;
	other.path_len = 7;
	other.path[0] ^= 0xFF;
	other.payload_len = 33;
	other.transport_codes[0] = 9;
	other._snr = -20;
	CHECK(lim.wouldDrop(&other, t1));

	/* a clock that steps back within the slice changes nothing; into an earlier one it empties the history */
	const uint64_t t2 = 100 * 18 * MIN;
	lim.clearCache();
	lim.recordForward(&p, t2 + 5 * MIN);
	CHECK(lim.wouldDrop(&p, t2));
	CHECK(!lim.wouldDrop(&p, t2 - 1));
	CHECK(lim.cacheCount(t2 - 1) == 0);
	CHECK(!lim.wouldDrop(&p, t2 + 5 * MIN));
	lim.recordForward(&p, t2 + 5 * MIN);
	CHECK(lim.wouldDrop(&p, t2 + 5 * MIN));

	const uint32_t drops = lim.drops();
	CHECK(drops > 0);
	lim.clearCache();
	CHECK(lim.cacheCount(t2 + 5 * MIN) == 0 && lim.hours() == 2 && lim.drops() == drops);
	lim.recordForward(&p, t2 + 5 * MIN);
	lim.resetDrops();
	CHECK(lim.drops() == 0 && lim.cacheCount(t2 + 5 * MIN) == 1 && lim.hours() == 2);
	CHECK(lim.wouldDrop(&p, t2 + 5 * MIN));
	lim.reset();
	CHECK(lim.hours() == 0 && lim.cacheCount(t2 + 5 * MIN) == 0 && lim.drops() == 0);
	lim.setHours(2);
	CHECK(!lim.wouldDrop(&p, t2 + 5 * MIN));
}

TEST(limiterEdges, "FILT-CORE-054", "An origin is held for the window and to the end of the ring's eighth slice, to the minute")
{
	for (const Window &w : WINDOWS) {
		CHECK(7 * w.slice >= 60u * w.hours && 7 * (w.slice - 1) < 60u * w.hours);
		std::vector<uint32_t> phases;   /* minute of the slice the origin is admitted in */
		if (w.slice <= 60) {
			for (uint32_t p = 0; p < w.slice; p++) phases.push_back(p);
		} else {
			phases = { 0, 1, w.slice / 2, w.slice - 2, w.slice - 1 };
		}
		AdvertLimiter lim;
		lim.setHours(w.hours);
		uint32_t slice = 0;
		for (uint32_t phase : phases) {
			const mesh::Packet p = origin(phase);
			const uint32_t start = slice * w.slice + phase;
			const uint32_t end = (slice + BUCKETS) * w.slice;
			CHECK(end - start > 60u * w.hours);
			CHECK(relay(lim, p, start * MIN + MIN - 1));   /* stamped with the minute it falls in */
			CHECK(lim.wouldDrop(&p, start * MIN + MIN - 1));
			for (uint32_t m = start + 1; m < end; m++) CHECK(lim.wouldDrop(&p, m * MIN));
			CHECK(lim.wouldDrop(&p, end * MIN - 1) && lim.cacheCount(end * MIN - 1) == 1);
			CHECK(!lim.wouldDrop(&p, end * MIN) && lim.cacheCount(end * MIN) == 0);
			slice += BUCKETS + phase % 3;   /* each phase starts on another bucket */
		}
	}
	/* every window the console takes: the slice is the shortest that covers the window with 7 buckets */
	for (uint32_t hours = 1; hours <= 720; hours++) {
		uint32_t slice = 1;
		while (7 * slice < 60 * hours) slice++;
		AdvertLimiter lim;
		lim.setHours((uint16_t)hours);
		CHECK(relay(lim, origin(hours), 0));
		CHECK(held(lim, origin(hours), 0));
		CHECK(!relay(lim, origin(hours), 8 * slice * MIN - 1));
		CHECK(relay(lim, origin(hours), 8 * slice * MIN));
	}
}

TEST(limiterRotation, "FILT-CORE-055", "The ring turns bucket by bucket, over gaps of 7, 8 and many slices, and the count ages without traffic")
{
	for (const Window &w : WINDOWS) {
		const uint64_t slice = w.slice * MIN;
		/* i + 1 origins in slice i, so the count tells which bucket went; every start bucket */
		for (uint32_t start = 0; start < BUCKETS + 3; start++) {
			AdvertLimiter lim;
			lim.setHours(w.hours);
			int n[BUCKETS] = { 0 };
			int total = 0;
			for (uint32_t i = 0; i < BUCKETS; i++) {
				for (uint32_t k = 0; k <= i; k++) {
					n[i] += relay(lim, origin(100 * i + k), (start + i) * slice + k) ? 1 : 0;
				}
				CHECK(n[i] > 0);
				total += n[i];
				CHECK(lim.cacheCount((start + i) * slice + i) == total);
			}
			for (uint32_t i = 0; i < BUCKETS; i++) {
				const uint64_t turn = (start + BUCKETS + i) * slice;
				CHECK(lim.cacheCount(turn - 1) == total);
				for (uint32_t k = 0; k <= i; k++) CHECK(held(lim, origin(100 * i + k), turn - 1));
				total -= n[i];
				CHECK(lim.cacheCount(turn) == total);
				if (i + 1 < BUCKETS) CHECK(held(lim, origin(100 * (i + 1)), turn));
				CHECK(!held(lim, origin(100 * i), turn));
			}
			CHECK(total == 0);
		}
		/* one origin, then nothing for `gap` slices, asked at both ends of the slice */
		for (uint32_t start : { 0u, 1u, 7u, 8u, 13u, 1000u }) {
			for (uint32_t gap : { 1u, 6u, 7u, 8u, 9u, 15u, 16u, 17u, 100u, 4096u, 100003u }) {
				for (uint64_t at : { (uint64_t)0, slice - 1 }) {
					AdvertLimiter lim;
					lim.setHours(w.hours);
					CHECK(relay(lim, origin(gap), start * slice + slice - 1));
					const uint64_t t = (start + gap) * slice + at;
					CHECK(lim.cacheCount(t) == (gap < BUCKETS ? 1 : 0));
					CHECK(relay(lim, origin(gap), t) == (gap >= BUCKETS));
					CHECK(relay(lim, origin(gap + 1), t));
					CHECK(lim.cacheCount(t) == 2);
					/* both leave when their own slices do */
					const uint64_t first = (start + (gap < BUCKETS ? 0 : gap) + BUCKETS) * slice;
					const uint64_t last = (start + gap + BUCKETS) * slice;
					CHECK(lim.cacheCount(first - 1) == 2 && lim.cacheCount(last - 1) >= 1);
					CHECK(held(lim, origin(gap + 1), last - 1));
					CHECK(lim.cacheCount(last) == 0);
				}
			}
		}
	}
	/* LiveCountFollowsBucketRotation */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint64_t slice = 412 * MIN;
		CHECK(forward(f, origin(0), 0) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(0) == 1);
		CHECK(forward(f, origin(1), 3 * slice) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(3 * slice) == 2);
		CHECK(forward(f, origin(2), 8 * slice + MIN) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(8 * slice + MIN) == 2);
		CHECK(forward(f, origin(3), 11 * slice + MIN) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(11 * slice + MIN) == 2);
	}
	/* RatelimitStatusExpiresAdmissionsWithoutNewAdverts; no count while the window is 0 */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(1);
		CHECK(forward(f, origin(0), 0) == FILTER_ACT_ALLOW);
		CHECK(forward(f, origin(1), 9 * MIN) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(9 * MIN) == 2);
		CHECK(f.advertCacheCount(8 * 9 * MIN) == 1);
		CHECK(f.advertCacheCount(9 * 9 * MIN) == 0);
		CHECK(forward(f, origin(1), 9 * 9 * MIN) == FILTER_ACT_ALLOW);
		f.setAdvertRatelimit(0);
		CHECK(f.advertCacheCount(9 * 9 * MIN) == 0);
	}
}

TEST(limiterMany, "FILT-CORE-056", "Many origins are held without eviction, and origins that share the old four key bytes are told apart")
{
	/* BloomTracksManyOriginsWithoutEviction: 1600 origins in 512-byte buckets, and as many per byte in others */
	{
		const int N = FILTER_ADVERT_BUCKET_BYTES * 1600 / 512;
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint64_t span = 47 * HOUR;
		std::vector<int> admitted;
		for (int i = 0; i < N; i++) {
			if (forward(f, origin((uint32_t)i), span * i / N) != FILTER_ACT_DROP) admitted.push_back(i);
		}
		CHECK((int)admitted.size() >= N - 20 && (int)admitted.size() >= N * 9 / 10);
		CHECK(f.advertCacheCount(span) == (int)admitted.size());
		for (int i : admitted) CHECK(forward(f, origin((uint32_t)i), span) == FILTER_ACT_DROP);
		CHECK(f.limiterDrops() == (uint32_t)N);
	}
	/* FullKeyIdentityBeatsTheOldFourByteSample */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t sample[4] = { 0x81, 0x82, 0x83, 0x84 };
		mesh::Packet a = advert(sample);
		mesh::Packet b = advert(sample);
		a.payload[0] = 0xA1; a.payload[5] = 0xB1; a.payload[31] = 0xC1;
		b.payload[0] = 0xD2; b.payload[5] = 0xE2; b.payload[31] = 0xF2;
		CHECK(forward(f, a, 1000) == FILTER_ACT_ALLOW);
		CHECK(forward(f, b, 1000) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount(1000) == 2);
		CHECK(forward(f, a, 2000) == FILTER_ACT_DROP);
		CHECK(forward(f, b, 2000) == FILTER_ACT_DROP);
	}
	/* a bucket offered far more than its load holds every origin it took: no false negative, whatever the load */
	{
		AdvertLimiter lim;
		lim.setHours(48);
		uint32_t rng = 0x056;
		std::vector<Key> admitted;
		for (int i = 0; i < FILTER_ADVERT_BUCKET_BYTES * 8; i++) {
			const Key k = randomKey(rng);
			const bool room = admitted.size() < FILTER_ADVERT_BUCKET_ORIGINS;
			if (relay(lim, advertOf(k), 0) && room) admitted.push_back(k);
			CHECK(lim.cacheCount(0) == (int)admitted.size());
		}
		for (const Key &k : admitted) CHECK(held(lim, advertOf(k), 48 * HOUR));
	}
}

TEST(limiterFalsePositives, "FILT-CORE-057", "Origins never relayed are refused as often as a Bloom filter predicts, for random and for similar keys")
{
	uint32_t rng = 0x057;
	const uint64_t slice = 412 * MIN;
	/* half the bits of a bucket set, where the rate is 1 in 256 per bucket; or a small bucket full */
	const int load = std::min((int)lround(FILTER_ADVERT_BUCKET_BYTES * 8 * log(2.0) / 8.0), FILTER_ADVERT_BUCKET_ORIGINS);
	const int trials = FILTER_ADVERT_BUCKET_BYTES >= 256 ? 10 : 80;
	const int queries = 160000 / trials;
	for (uint32_t buckets : { 1u, BUCKETS }) {
		for (bool similar : { false, true }) {
			double expected = 0;
			int refused = 0;
			for (int t = 0; t < trials; t++) {
				/* similar: one random key with a counter in its last bytes */
				Key base = randomKey(rng);
				uint32_t counter = 0;
				auto next = [&]() {
					if (!similar) return randomKey(rng);
					Key k = base;
					k[31] = (uint8_t)counter;
					k[30] = (uint8_t)(counter >> 8);
					k[29] = (uint8_t)(counter++ >> 16);
					return k;
				};
				AdvertLimiter lim;
				lim.setHours(48);
				double pass = 1.0;
				std::vector<Key> admitted;
				for (uint32_t b = 0; b < buckets; b++) {
					int n = 0;
					for (int i = 0; i < load; i++) {
						const Key k = next();
						if (!relay(lim, advertOf(k), b * slice)) continue;
						admitted.push_back(k);
						n++;
					}
					pass *= 1.0 - bloomRate(n);
				}
				const uint64_t now = (buckets - 1) * slice;
				for (const Key &k : admitted) CHECK(held(lim, advertOf(k), now));
				for (int q = 0; q < queries; q++) refused += held(lim, advertOf(next()), now) ? 1 : 0;
				expected += queries * (1.0 - pass);
			}
			const double ratio = refused / expected;
			if (ratio < 0.7 || ratio > 1.4) {
				fprintf(stderr, "%u buckets, %s keys: %d refused, %.1f predicted\n", (unsigned)buckets,
					similar ? "similar" : "random", refused, expected);
			}
			CHECK(ratio >= 0.7 && ratio <= 1.4);
		}
	}
	/* One origin per bucket: 200 000 others must all pass (128 bits: under 1 in 10^8 each). An offset sequence
	 * that a few key bits decide would collide here. */
	AdvertLimiter lim;
	lim.setHours(48);
	for (uint32_t b = 0; b < BUCKETS; b++) CHECK(relay(lim, advertOf(randomKey(rng)), b * slice));
	for (int q = 0; q < 200000; q++) CHECK(!held(lim, advertOf(randomKey(rng)), 7 * slice));
}

/* The minute each origin was recorded, against the limiter, over five windows or more of traffic. Adds the new
 * origins refused, and how many a Bloom filter would refuse, to all_wrong and all_predicted. */
static void compareWithMap(const Window &w, uint32_t seed, uint64_t start_ms, int &all_wrong, double &all_predicted)
{
	uint32_t rng = seed;
	auto below = [&](uint64_t n) {
		const uint64_t r = ((uint64_t)nextRandom(rng) << 32) | nextRandom(rng);
		return (r >> 8) % n;
	};
	AdvertLimiter lim;
	lim.setHours(w.hours);

	/* Regular origins, 3 per bucket byte, advert 3 times a window; one advert in 8 is of an origin seen once.
	 * Together they set about 40 % of a bucket's bits. */
	std::vector<Key> regular;
	for (int i = 0; i < 3 * FILTER_ADVERT_BUCKET_BYTES; i++) regular.push_back(randomKey(rng));
	const uint64_t mean_ms = w.hours * HOUR / (3 * regular.size());
	/* a full small bucket holds back few by mistake: more events for enough of them */
	const int events = (FILTER_ADVERT_BUCKET_BYTES < 512 ? 40000 : 20000) + 20 * (int)regular.size();

	const uint64_t NEVER = UINT64_MAX;
	std::vector<uint64_t> admitted(regular.size(), NEVER);   /* minute; an origin seen once is not asked about again */
	std::map<uint64_t, int> per_slice;    /* slice -> origins admitted in it */
	uint64_t now = start_ms;
	uint32_t drops = 0;
	int known = 0, fresh = 0, wrong = 0;
	double predicted = 0;
	for (int e = 0; e < events; e++) {
		if (below(6 * regular.size()) == 0) now += below(12 * w.slice * MIN);   /* a quiet spell */
		else if (below(4) == 0) now += below(200);                              /* a burst */
		else now += below(2 * mean_ms + 1);
		const uint64_t minute = now / MIN;
		const uint64_t slice = minute / w.slice;

		const bool once = below(8) == 0;
		const size_t who = once ? 0 : below(regular.size());
		const mesh::Packet p = advertOf(once ? randomKey(rng) : regular[who]);
		const uint64_t since = once ? NEVER : admitted[who];
		const bool must_drop = since != NEVER && slice - since / w.slice < BUCKETS;
		/* the documented window: held for all of it, gone after the window rounded up to slices plus one */
		if (since != NEVER && minute - since <= 60u * w.hours) CHECK(must_drop);
		if (since != NEVER && minute - since >= 8 * w.slice) CHECK(!must_drop);

		int live = 0;
		double pass = 1.0;
		const uint64_t oldest = slice < BUCKETS - 1 ? 0 : slice - (BUCKETS - 1);
		for (auto n = per_slice.lower_bound(oldest); n != per_slice.end(); ++n) {
			live += n->second;
			if (once) pass *= 1.0 - bloomRate(n->second);
		}
		const bool dropped = lim.wouldDrop(&p, now);
		drops += dropped ? 1 : 0;
		if (must_drop) {
			known++;
			CHECK(dropped);
		} else if (once) {
			/* only a new key is a fair draw: a regular one refused by mistake asks again and is refused again */
			fresh++;
			predicted += 1.0 - pass;
			wrong += dropped ? 1 : 0;
		}
		if (!dropped && below(10) != 0) {   /* one in ten is refused by a later check */
			lim.recordForward(&p, now);
			if (below(4) == 0) lim.recordForward(&p, now);
			if (per_slice[slice] < FILTER_ADVERT_BUCKET_ORIGINS) {
				if (!once) admitted[who] = minute;
				per_slice[slice]++;
				live++;
			}
		}
		if (e % 16 == 0) CHECK(lim.cacheCount(now) == live);
		CHECK(lim.drops() == drops);
		if (below(20000) == 0) {
			lim.clearCache();
			admitted.assign(regular.size(), NEVER);
			per_slice.clear();
		}
		if (below(5000) == 0) lim.setHours(w.hours);   /* the same window changes nothing */
	}
	CHECK(known > events / 4 && fresh > events / 10);
	const double slack = 4.0 * sqrt(predicted);
	if (fabs(wrong - predicted) > 0.1 * predicted + slack) {
		fprintf(stderr, "%u h: %d of %d new origins refused, %.1f predicted\n", (unsigned)w.hours, wrong, fresh,
			predicted);
	}
	CHECK(predicted > 10.0 && fabs(wrong - predicted) <= 0.1 * predicted + slack);
	all_wrong += wrong;
	all_predicted += predicted;
}

TEST(limiterModel, "FILT-CORE-058", "Long random traffic agrees with a map of origin to minute, but for the predicted false positives")
{
	uint32_t seed = 0x058;
	int wrong = 0;
	double predicted = 0;
	for (const Window &w : WINDOWS) {
		compareWithMap(w, seed++, 0, wrong, predicted);
		/* across 2^32 ms, and from 40 years up */
		const uint64_t before = w.hours * HOUR * 2;
		compareWithMap(w, seed++, before < (1ull << 32) ? (1ull << 32) - before : 0, wrong, predicted);
		compareWithMap(w, seed++, (1ull << 40) + 12345678, wrong, predicted);
	}
	/* one run of a small history predicts too few to tell none from enough; all of them do not */
	CHECK(predicted > 100.0 && fabs(wrong - predicted) <= 0.1 * predicted + 4.0 * sqrt(predicted));
}

TEST(limiterLongUptime, "FILT-CORE-059", "The same adverts get the same answers at any uptime, across 2^32 ms and its multiples")
{
	for (const Window &w : WINDOWS) {
		const uint64_t slice = w.slice * MIN;
		const uint64_t ring = BUCKETS * slice;
		/* 40 origins, each every 2 to 4 slices, over 10 rings; answers and counts in one string */
		auto run = [&](uint64_t offset) {
			AdvertLimiter lim;
			lim.setHours(w.hours);
			uint32_t rng = 0x059;
			std::string out;
			uint64_t now = 0;
			while (now < 10 * ring) {
				out += relay(lim, origin(nextRandom(rng) >> 27), offset + now) ? 'F' : 'D';
				out += std::to_string(lim.cacheCount(offset + now));
				now += (nextRandom(rng) >> 8) % (slice / 8);
			}
			return out;
		};
		const std::string want = run(0);
		CHECK(want.find('F') != std::string::npos && want.find('D') != std::string::npos);
		for (uint64_t mark : { 1ull << 32, 2ull << 32, 3ull << 32, 1ull << 40, 1ull << 44 }) {
			/* on a ring boundary, with the mark in the middle of the traffic where it fits */
			const uint64_t rings = mark / ring;
			CHECK(run((rings > 5 ? rings - 5 : rings) * ring) == want);
		}
	}
}

TEST(limiterReferenceBits, "FILT-CORE-181", "The origins held by mistake are the very ones the reference's limiter holds")
{
	/* from the reference's AdvertRateLimiter, fed as below: at 512 bytes with more origins than the buckets can tell
	 * apart, at 64 with as many as ours records */
	const struct {
		int bucket_bytes, fed, asked, count, held;
		uint32_t digest;
	} recorded[] = { { 512, 4096, 4000, 3133, 1290, 0x9a86aac7 }, { 64, 136, 100000, 136, 131, 0xd0f75a4c } };
	for (const auto &want : recorded) {
		if (want.bucket_bytes != FILTER_ADVERT_BUCKET_BYTES) continue;
		AdvertLimiter lim;
		lim.setHours(48);
		uint32_t rng = 1;
		auto next = [&] {
			Key k;
			for (uint8_t &b : k) b = (uint8_t)(nextRandom(rng) >> 16);
			return advertOf(k);
		};
		for (int i = 0; i < want.fed; i++) {   /* over 2000 minutes */
			const mesh::Packet p = next();
			lim.recordForward(&p, (uint64_t)i * MIN * 2000 / want.fed);
		}
		int count = 0;
		uint32_t digest = 0x811c9dc5;   /* FNV-1a over the answers for origins never relayed */
		for (int i = 0; i < want.asked; i++) {
			const bool d = held(lim, next(), 2000 * MIN);
			count += d;
			digest = (digest ^ (uint32_t)d) * 0x01000193;
		}
		CHECK(lim.cacheCount(2000 * MIN) == want.count);
		CHECK(count == want.held && digest == want.digest);
		return;
	}
	fprintf(stderr, "note: nothing recorded for %d bytes a bucket\n", FILTER_ADVERT_BUCKET_BYTES);
}

TEST(limiterFullBucket, "FILT-CORE-182",
     "A small bucket that is full relays further origins and forgets none it holds; the next slice takes origins again; 512 bytes has no limit")
{
	const uint64_t slice = 412 * MIN;
	/* six times a small bucket's limit; twice what it would be at 512 bytes */
	const uint32_t offered = FILTER_ADVERT_BUCKET_BYTES * (FILTER_ADVERT_BUCKET_BYTES < 512 ? 3 : 1);
	PacketFilter f;
	fixture(f);
	f.setAdvertRatelimit(48);
	std::vector<mesh::Packet> recorded;
	int over = 0;
	for (uint32_t i = 0; i < offered; i++) {
		const mesh::Packet p = origin(i);
		const int before = f.advertCacheCount(0);
		const bool relayed = forward(f, p, 0) != FILTER_ACT_DROP;
		const bool room = FILTER_ADVERT_BUCKET_BYTES >= 512 || before < FILTER_ADVERT_BUCKET_BYTES / 2;
		CHECK(f.advertCacheCount(0) == before + (relayed && room ? 1 : 0));
		if (relayed && room) recorded.push_back(p);
		if (relayed && !room) {   /* and once more: nothing holds it */
			over++;
			CHECK(forward(f, p, MIN) == FILTER_ACT_ALLOW);
		}
	}
	if (FILTER_ADVERT_BUCKET_BYTES < 512) {
		CHECK(f.advertCacheCount(0) == FILTER_ADVERT_BUCKET_BYTES / 2 && over > (int)offered / 2);
	} else {
		CHECK(f.advertCacheCount(0) > (int)offered * 9 / 10 && over == 0);
	}
	const int full = f.advertCacheCount(0);

	/* the next slice has room, for an origin that does not look like a held one */
	mesh::Packet late = origin(0x123456);
	for (uint32_t i = 0x123457; f.checkPacket(&late, slice, NULL, 0) == FILTER_ACT_DROP; i++) late = origin(i);
	CHECK(forward(f, late, slice) == FILTER_ACT_ALLOW && f.advertCacheCount(slice) == full + 1);
	CHECK(forward(f, late, slice + MIN) == FILTER_ACT_DROP);
	for (const mesh::Packet &p : recorded) CHECK(forward(f, p, 48 * HOUR) == FILTER_ACT_DROP);
	CHECK(f.advertCacheCount(8 * slice) == 1);
	CHECK(forward(f, recorded[0], 8 * slice) == FILTER_ACT_ALLOW && f.advertCacheCount(8 * slice) == 2);
}

/* 28 days of adverts, each of `nodes` nodes every period_h hours from a random minute, window 48 h. */
struct Month {
	int adverts;   /* heard */
	int wrong;     /* held back although nothing was recorded for their origin */
	int silent;    /* nodes with more than 7 days between two relayed adverts */
};
static Month month(int nodes, uint32_t period_h, uint32_t &rng)
{
	const uint32_t end = 28 * 24 * 60, week = 7 * 24 * 60, slice = 412;
	struct Node {
		Key key;
		uint32_t relayed = 0;
		uint32_t slice = 0;      /* recorded in; valid when recorded */
		bool recorded = false, silent = false;
	};
	std::vector<Node> node(nodes);
	std::vector<std::pair<uint32_t, int>> heard;   /* minute, node */
	for (int i = 0; i < nodes; i++) {
		node[i].key = randomKey(rng);
		for (uint32_t t = (nextRandom(rng) >> 8) % (period_h * 60); t < end; t += period_h * 60) heard.push_back({ t, i });
	}
	std::sort(heard.begin(), heard.end());

	AdvertLimiter lim;
	lim.setHours(48);
	Month m = { (int)heard.size(), 0, 0 };
	for (const auto &h : heard) {
		Node &n = node[h.second];
		const mesh::Packet p = advertOf(n.key);
		const uint64_t now = h.first * MIN;
		const bool must_hold = n.recorded && h.first / slice - n.slice < BUCKETS;
		if (lim.wouldDrop(&p, now)) {
			if (!must_hold) m.wrong++;
			continue;
		}
		CHECK(!must_hold);   /* a recorded origin is held for its window */
		const int before = lim.cacheCount(now);
		lim.recordForward(&p, now);
		n.recorded = lim.cacheCount(now) > before;
		n.slice = h.first / slice;
		if (h.first - n.relayed > week) n.silent = true;
		n.relayed = h.first;
	}
	for (const Node &n : node) m.silent += n.silent || end - n.relayed > week;
	return m;
}

TEST(limiterMonth, "FILT-CORE-183",
     "28 days of 200 to 2000 nodes: a small history holds back few adverts by mistake and silences no more nodes than 512 bytes")
{
	uint32_t rng = 0x183;
	Month all = { 0, 0, 0 };
	for (uint32_t period_h : { 47u, 12u }) {
		for (int nodes : { 200, 400, 700, 1000, 2000 }) {
			const Month m = month(nodes, period_h, rng);
			fprintf(stderr, "every %u h, %d nodes: %d of %d adverts held by mistake, %d nodes silent over 7 days\n",
				(unsigned)period_h, nodes, m.wrong, m.adverts, m.silent);
			if (FILTER_ADVERT_BUCKET_BYTES < 512) CHECK(m.wrong * 1000.0 <= 6.0 * m.adverts);
			all.adverts += m.adverts;
			all.wrong += m.wrong;
			all.silent += m.silent;
		}
	}
	/* 512 bytes, with no limit, on the same traffic: the reference's history */
	const Month at_512 = { 302298, 8901, 110 };
	CHECK(all.adverts == at_512.adverts);
	if (FILTER_ADVERT_BUCKET_BYTES == 512) CHECK(all.wrong == at_512.wrong && all.silent == at_512.silent);
	if (FILTER_ADVERT_BUCKET_BYTES < 512) CHECK(all.wrong <= at_512.wrong && all.silent <= at_512.silent);
}

/* ---------------------------------------------------------------- dead pairs through PacketFilter */

static mesh::Packet deadPairReq(uint8_t dst, uint8_t src)
{
	mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, 20);
	p.payload[0] = dst;
	p.payload[1] = src;
	return p;
}

TEST(filterDeadPairs, "FILT-CORE-180", "Dead pairs in PacketFilter: off at first, gated by their own switch alone, refusals billed, counters reset with the stats")
{
	const mesh::Packet p = deadPairReq(0x80, 0xB1);
	mesh::Packet r = pkt(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_RESPONSE, 20);
	r.payload[0] = 0xB1;
	r.payload[1] = 0x80;

	/* DeadPairCliDefaultsAndToggle, without the CLI; only a change of the switch is an edit */
	{
		PacketFilter f;
		fixture(f);
		CHECK(!f.deadPairEnabled());
		f.takeEdited();
		f.setDeadPairEnabled(false);
		CHECK(!f.takeEdited());
		f.setDeadPairEnabled(true);
		CHECK(f.deadPairEnabled() && f.takeEdited());
		f.setDeadPairEnabled(true);
		CHECK(!f.takeEdited());
		f.resetFresh();
		CHECK(!f.deadPairEnabled());
	}
	/* DeadPairRefusesAfterTwoHoursAndBillsAirtime */
	{
		PacketFilter f;
		fixture(f);
		f.setDeadPairEnabled(true);
		f.takeEdited();
		for (int i = 0; i < 8; i++) CHECK(!f.refusesRequest(&p, i * 5 * MIN, 0x42, 100));
		CHECK(f.deadPairs(35 * MIN).numDead() == 0);
		CHECK(!f.refusesRequest(&p, 120 * MIN, 0x42, 100));   /* the hour's probe */
		CHECK(f.deadPairs(120 * MIN).numDead() == 1 && f.deadPairs(120 * MIN).probes() == 1);
		CHECK(f.airSavedMs() == 0);
		CHECK(f.refusesRequest(&p, 121 * MIN, 0x42, 250));
		CHECK(f.refusesRequest(&p, 122 * MIN, 0x42, 0));
		CHECK(f.deadPairs(122 * MIN).refusedReq() == 2);
		CHECK(f.airSavedMs() == 250 && f.airEvaluatedMs() == 0);   /* checkPacket() counts what was evaluated */

		f.resetStats();
		const DeadPairs &d = f.deadPairs(122 * MIN);
		CHECK(d.numUsed() == 1 && d.numDead() == 1);
		CHECK(d.refusedReq() == 0 && d.refusedAnon() == 0 && d.probes() == 0 && d.timedOut() == 0);
		CHECK(f.airSavedMs() == 0);
		CHECK(f.refusesRequest(&p, 123 * MIN, 0x42, 7));
		f.clearDeadPairs();
		CHECK(d.numUsed() == 0 && d.refusedReq() == 0 && f.deadPairEnabled());
		CHECK(f.airSavedMs() == 7);
		CHECK(!f.takeEdited());   /* none of this is an edit */
	}
	/* DeadPairReplyRevivesThroughFilterHook */
	{
		PacketFilter f;
		fixture(f);
		f.setDeadPairEnabled(true);
		for (int i = 0; i < 10; i++) f.refusesRequest(&p, i * 15 * MIN, 0x42, 0);
		CHECK(f.deadPairs(135 * MIN).numDead() == 1);
		f.noteReply(&r, 170 * MIN);
		CHECK(f.deadPairs(170 * MIN).numDead() == 0);
		CHECK(!f.refusesRequest(&p, 170 * MIN, 0x42, 0));
	}
	/* DeadPairRunsWhileRulesOff */
	{
		PacketFilter f;
		fixture(f);
		for (int i = 0; i < 10; i++) CHECK(!f.refusesRequest(&p, i * 15 * MIN, 0x42, 0));
		CHECK(f.deadPairs(135 * MIN).numUsed() == 0);
		f.setDeadPairEnabled(true);
		f.setEnabled(false);
		CHECK(f.deadPairEnabled());
		for (int i = 0; i < 10; i++) f.refusesRequest(&p, (200 + i * 15) * MIN, 0x42, 0);
		CHECK(f.deadPairs(335 * MIN).numUsed() == 1);
		f.setEnabled(true);
		CHECK(f.deadPairEnabled());
		f.setDeadPairEnabled(false);
		const uint8_t streak = f.deadPairs(335 * MIN).slot(0).streak;
		CHECK(streak == 8);
		CHECK(!f.refusesRequest(&p, 400 * MIN, 0x42, 0));
		CHECK(f.deadPairs(400 * MIN).slot(0).streak == streak);
	}
	/* The rules' switch changes nothing: a dead pair stays refused, billed, and revived by a reply. While the pairs'
	 * own switch is off it is neither refused nor revived, and is still dead after. */
	{
		PacketFilter f;
		fixture(f);
		f.setDeadPairEnabled(true);
		for (int i = 0; i < 8; i++) CHECK(!f.refusesRequest(&p, i * 15 * MIN, 0x42, 0));
		CHECK(f.refusesRequest(&p, 121 * MIN, 0x42, 10));
		f.setEnabled(false);
		CHECK(f.refusesRequest(&p, 122 * MIN, 0x42, 10));
		CHECK(f.airSavedMs() == 20);
		PacketFilter revived = f;
		revived.noteReply(&r, 123 * MIN);
		CHECK(!revived.refusesRequest(&p, 124 * MIN, 0x42, 10));
		f.setEnabled(true);
		CHECK(f.deadPairs(124 * MIN).numDead() == 1);
		f.setDeadPairEnabled(false);
		CHECK(!f.refusesRequest(&p, 125 * MIN, 0x42, 10));
		f.noteReply(&r, 126 * MIN);
		f.setDeadPairEnabled(true);
		CHECK(f.refusesRequest(&p, 127 * MIN, 0x42, 10));
		CHECK(f.airSavedMs() == 30);
		/* the status reading ages the table: unheard for 7 days, it is forgotten */
		CHECK(f.deadPairs(127 * MIN + 7 * DAY - 1).numUsed() == 1);
		CHECK(f.deadPairs(127 * MIN + 7 * DAY + HOUR).numUsed() == 0);
		CHECK(f.deadPairs(127 * MIN + 7 * DAY + HOUR).timedOut() == 1);
	}
	/* from a file with the dead pairs on, the hours that forget a pair count from the boot, the rules on or off;
	 * with them off, from when they are switched on */
	for (int i = 0; i < 4; i++) {
		const bool rules = i & 1, on = i & 2;
		PacketFilter saved, f;
		fixture(saved);
		saved.setDeadPairEnabled(on);
		saved.setEnabled(rules);
		CHECK(loadBytes(f, saveBytes(saved)) == FilterLoadResult::Loaded);
		CHECK(f.deadPairEnabled() == on && f.isEnabled() == rules);
		const uint64_t start = on ? 0 : 20 * MIN;
		if (!on) {
			f.setDeadPairEnabled(true);
			f.resumeDeadPairs(start);
		}
		CHECK(!f.refusesRequest(&p, 30 * MIN, 0x42, 0));
		const uint64_t due = start + 7 * DAY + HOUR;   /* the first hour that finds minute 30 a week ago */
		CHECK(f.deadPairs(due - 1).numUsed() == 1);
		CHECK(f.deadPairs(due).numUsed() == 0);
	}
}
