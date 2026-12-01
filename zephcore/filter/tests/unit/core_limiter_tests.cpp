/*
 * SPDX-License-Identifier: MIT
 * Advert limiter: per-origin flood advert window, through PacketFilter and on its own.
 *
 * Expectations are transcribed from the reference's test/test_packet_filter/test_packet_filter.cpp
 * (jhuebert/MeshCore repeater-filter @ 602d3f4b) and FILTER.md; each block names its source. The
 * reference's 32-bit millis() fold is not ported: its wrap tests run on the equivalent 64-bit times.
 */

#include "test.h"

#include <string.h>

#include "AdvertLimiter.h"
#include "PacketFilter.h"
#include "packet_builder.h"

using namespace filter_test;

/* ---------------------------------------------------------------- helpers (reference FilterTestHelpers.h) */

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

static const uint64_t MIN = 60000;
static const uint64_t HOUR = 60 * MIN;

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
		CHECK(f.advertCacheCount() == 1 && f.limiterDrops() == 0);
		p.transport_codes[0] = 0x4242;
		CHECK(forward(f, p, 5000) == FILTER_ACT_DROP);
		CHECK(f.limiterDrops() == 1 && f.advertCacheCount() == 1);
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
		if (FILTER_ADVERT_CACHE_SIZE >= 2) {
			CHECK(f.advertCacheCount() == 2);
			CHECK(forward(f, advert(k1), 2000) == FILTER_ACT_DROP);
		} else {
			/* one entry: each new origin overwrites the other, so both are relayed again */
			CHECK(f.advertCacheCount() == 1);
			CHECK(forward(f, advert(k1), 2000) == FILTER_ACT_ALLOW);
			CHECK(forward(f, advert(k2), 2050) == FILTER_ACT_ALLOW);
			CHECK(f.advertCacheCount() == 1 && f.limiterDrops() == 0);
		}
		/* only the four key bytes identify an origin */
		mesh::Packet other = advert(k2);
		other.payload[0] = 0x77;
		other.payload[31] = 0x77;
		CHECK(forward(f, other, 2100) == FILTER_ACT_DROP);
		other.payload[ADV_KEY_OFFSETS[3]] ^= 1;
		CHECK(forward(f, other, 2200) == FILTER_ACT_ALLOW);
	}
	/* WindowExpiryAllowsAndRefreshes */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(1);
		const uint8_t key[4] = { 9, 9, 9, 9 };
		mesh::Packet p = advert(key);
		const uint64_t t0 = 1000;
		CHECK(forward(f, p, t0) == FILTER_ACT_ALLOW);
		CHECK(forward(f, p, t0 + 59 * MIN) == FILTER_ACT_DROP);
		CHECK(forward(f, p, t0 + 61 * MIN) == FILTER_ACT_ALLOW);
		CHECK(forward(f, p, t0 + 61 * MIN + 500) == FILTER_ACT_DROP);
	}
	/* TimingIsWrapSafe: 0xFFFFFFF0, then 16 016 ms and 1 h 16 016 ms later */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(1);
		const uint8_t key[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
		mesh::Packet p = advert(key);
		CHECK(forward(f, p, 0xFFFFFFF0ull) == FILTER_ACT_ALLOW);
		CHECK(forward(f, p, (1ull << 32) + 16000) == FILTER_ACT_DROP);
		CHECK(forward(f, p, (1ull << 32) + HOUR + 16000) == FILTER_ACT_ALLOW);
	}
	/* LongIdleBeyondOneMillisWrapIsStillTimedCorrectly (limiter part) */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 0xA1, 0xA2, 0xA3, 0xA4 };
		const uint64_t t = 50ull * 24 * HOUR + 2000;
		CHECK(forward(f, advert(key), t) == FILTER_ACT_ALLOW);
		mesh::Packet later = advert(key);
		later.transport_codes[0] = 3;
		CHECK(forward(f, later, t + 50ull * 24 * HOUR) == FILTER_ACT_ALLOW);
		CHECK(f.limiterDrops() == 0);
		CHECK(forward(f, later, t + 50ull * 24 * HOUR + 1000) == FILTER_ACT_DROP);
	}
	/* FILTER.md: the window edge is minute-granular, at most a minute early */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(1);
		const uint8_t key[4] = { 4, 4, 4, 4 };
		mesh::Packet p = advert(key);
		CHECK(forward(f, p, MIN - 1) == FILTER_ACT_ALLOW);   /* stamped in minute 0 */
		CHECK(f.checkPacket(&p, HOUR - 1, NULL, 0) == FILTER_ACT_DROP);   /* minute 59 */
		CHECK(f.checkPacket(&p, HOUR, NULL, 0) == FILTER_ACT_ALLOW);       /* minute 60: 59 min 0.001 s later */
		/* 720 h, the longest window */
		f.setAdvertRatelimit(720);
		const uint8_t key2[4] = { 5, 5, 5, 5 };
		mesh::Packet q = advert(key2);
		CHECK(forward(f, q, HOUR) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&q, HOUR + 720 * HOUR - MIN, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&q, HOUR + 720 * HOUR, NULL, 0) == FILTER_ACT_ALLOW);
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
		CHECK(f.advertCacheCount() == 0);
		p.transport_codes[0] = 1;
		CHECK(f.checkPacket(&p, 2000, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.limiterDrops() == 0);
		p.transport_codes[0] = 2;
		CHECK(forward(f, p, 3000) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount() == 1);
		p.transport_codes[0] = 3;
		CHECK(forward(f, p, 4000) == FILTER_ACT_DROP);
		CHECK(f.limiterDrops() == 1);
	}
	/* RuleDropNeverCommitsAnAdvertWindow */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		addRule(f, FILTER_TYPE_ADVERT, FILTER_ACT_DROP);
		const uint8_t key[4] = { 0x6A, 0x6B, 0x6C, 0x6D };
		CHECK(forward(f, advert(key), 1000) == FILTER_ACT_DROP);
		CHECK(f.advertCacheCount() == 0 && f.limiterDrops() == 0);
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
		CHECK(f.advertCacheCount() == 1 && f.ruleStats(0).hits == 1);
		p.transport_codes[0] = 9;
		CHECK(forward(f, p, 2000) == FILTER_ACT_DROP);
		CHECK(f.limiterDrops() == 1 && f.ruleStats(0).hits == 2);
	}
	/* DisabledFilterKeepsNoAdvertHistory */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 0x8A, 0x8B, 0x8C, 0x8D };
		mesh::Packet p = advert(key);
		f.setEnabled(false);
		CHECK(f.checkPacket(&p, 1000, NULL, 0) == FILTER_ACT_ALLOW);
		f.onForwardAllowed(&p, 1000);
		CHECK(f.advertCacheCount() == 0);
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
		CHECK(f.limiterDrops() == 0 && f.advertCacheCount() == 0);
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
		CHECK(f.advertCacheCount() == 0);
		mesh::Packet txt = advert(key);
		txt.header = (uint8_t)((ROUTE_TYPE_FLOOD & PH_ROUTE_MASK) | (PAYLOAD_TYPE_GRP_TXT << PH_TYPE_SHIFT));
		CHECK(forward(f, txt, 1100) == FILTER_ACT_ALLOW);
		CHECK(forward(f, txt, 1101) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount() == 0);
		/* transport flood is flood */
		mesh::Packet tf = advert(key);
		tf.header = (uint8_t)((ROUTE_TYPE_TRANSPORT_FLOOD & PH_ROUTE_MASK) | (PAYLOAD_TYPE_ADVERT << PH_TYPE_SHIFT));
		CHECK(forward(f, tf, 1200) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount() == 1);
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
		CHECK(f.advertCacheCount() == 1);
		mesh::Packet a2 = advert(key);
		a2.payload[0] = 0x99;
		CHECK(forward(f, a2, 5000) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 1 && f.limiterDrops() == 0);
		CHECK(forward(f, advert(key), 10000) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 1 && f.limiterDrops() == 1);
	}
}

TEST(limiterCache, "FILT-CORE-052", "The cache evicts its oldest entry when full, clears without touching counters, and is off at 0 h")
{
	/* RingCacheEvictsOldestOrigin */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		uint8_t key[4] = { 0, 0x55, 0, 0 };
		mesh::Packet p = advert(key);
		for (int i = 0; i < FILTER_ADVERT_CACHE_SIZE; i++) {
			p.payload[ADV_KEY_OFFSETS[0]] = (uint8_t)i;
			p.payload[ADV_KEY_OFFSETS[1]] = 0x55;
			p.payload[ADV_KEY_OFFSETS[2]] = (uint8_t)(i >> 8);
			p.payload[ADV_KEY_OFFSETS[3]] = (uint8_t)(i >> 16);
			CHECK(forward(f, p, 1000 + i) == FILTER_ACT_ALLOW);
		}
		CHECK(f.advertCacheCount() == FILTER_ADVERT_CACHE_SIZE);
		const uint8_t extra[4] = { 0xAA, 0xBB, 0xCC, 0xDD };
		CHECK(forward(f, advert(extra), 5000) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount() == FILTER_ADVERT_CACHE_SIZE);
		p.payload[ADV_KEY_OFFSETS[0]] = 0;
		p.payload[ADV_KEY_OFFSETS[1]] = 0x55;
		p.payload[ADV_KEY_OFFSETS[2]] = 0;
		p.payload[ADV_KEY_OFFSETS[3]] = 0;
		CHECK(forward(f, p, 5100) == FILTER_ACT_ALLOW);
		CHECK(f.limiterDrops() == 0);
		/* origin 1 was evicted by that re-entry; origin 2 is still held */
		p.payload[ADV_KEY_OFFSETS[0]] = 1;
		CHECK(f.checkPacket(&p, 5200, NULL, 0) == FILTER_ACT_ALLOW);
		if (FILTER_ADVERT_CACHE_SIZE >= 3) {
			p.payload[ADV_KEY_OFFSETS[0]] = 2;
			CHECK(f.checkPacket(&p, 5300, NULL, 0) == FILTER_ACT_DROP);
		} else {
			/* fewer than 3 entries hold the last origins entered: origin 0, and extra from 2 entries */
			mesh::Packet e = advert(extra);
			CHECK(f.checkPacket(&e, 5300, NULL, 0) ==
			      (FILTER_ADVERT_CACHE_SIZE >= 2 ? FILTER_ACT_DROP : FILTER_ACT_ALLOW));
			p.payload[ADV_KEY_OFFSETS[0]] = 0;
			CHECK(f.checkPacket(&p, 5400, NULL, 0) == FILTER_ACT_DROP);
		}
	}
	/* eviction is by first entry: refreshing an origin's window does not protect it */
	{
		AdvertLimiter lim;
		lim.setHours(48);
		const uint8_t zero[4] = { 0, 0, 0, 0 };
		const uint8_t fresh[4] = { 0xEE, 0xEE, 0xEE, 0xEE };
		mesh::Packet p = advert(zero);
		for (int i = 0; i < FILTER_ADVERT_CACHE_SIZE; i++) {
			p.payload[ADV_KEY_OFFSETS[0]] = (uint8_t)i;
			p.payload[ADV_KEY_OFFSETS[1]] = (uint8_t)(i >> 8);
			lim.recordForward(&p, 0);
		}
		p.payload[ADV_KEY_OFFSETS[0]] = 0;
		p.payload[ADV_KEY_OFFSETS[1]] = 0;
		lim.recordForward(&p, 10 * HOUR);   /* origin 0 refreshed */
		CHECK(lim.wouldDrop(&p, 10 * HOUR + 1));
		mesh::Packet n = advert(fresh);
		lim.recordForward(&n, 10 * HOUR + 2);   /* evicts origin 0, the first entered */
		CHECK(!lim.wouldDrop(&p, 10 * HOUR + 3));
		if (FILTER_ADVERT_CACHE_SIZE >= 2) {
			p.payload[ADV_KEY_OFFSETS[0]] = 1;
			CHECK(lim.wouldDrop(&p, 10 * HOUR + 4));
		} else {
			CHECK(lim.wouldDrop(&n, 10 * HOUR + 4));   /* one entry: the fresh origin holds it */
		}
		CHECK(lim.cacheCount() == FILTER_ADVERT_CACHE_SIZE && lim.drops() == 2);
	}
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
		CHECK(f.advertCacheCount() == 0 && f.limiterDrops() == 1 && f.advertRatelimit() == 48);
		CHECK(forward(f, advert(key), 3000) == FILTER_ACT_ALLOW);
	}
	/* RatelimitZeroIsOff */
	{
		PacketFilter f;
		fixture(f);
		const uint8_t key[4] = { 3, 1, 4, 1 };
		mesh::Packet p = advert(key);
		CHECK(forward(f, p, 1000) == FILTER_ACT_ALLOW);
		CHECK(f.advertCacheCount() == 0);
		p.transport_codes[0] = 2;
		CHECK(forward(f, p, 2000) == FILTER_ACT_ALLOW);
	}
	/* changing the window keeps the cache: at 0 h nothing is refused or recorded, back on it applies */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 0x42, 0x42, 0x42, 0x42 };
		CHECK(forward(f, advert(key), 1000) == FILTER_ACT_ALLOW);
		f.setAdvertRatelimit(0);
		CHECK(f.advertCacheCount() == 1);
		CHECK(forward(f, advert(key), 2000) == FILTER_ACT_ALLOW);
		f.setAdvertRatelimit(48);
		CHECK(forward(f, advert(key), 3000) == FILTER_ACT_DROP);
		f.setAdvertRatelimit(1);
		CHECK(forward(f, advert(key), 1000 + HOUR) == FILTER_ACT_ALLOW);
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
		CHECK(f.limiterDrops() == 0 && f.advertCacheCount() == 1 && f.advertRatelimit() == 48);
		CHECK(forward(f, advert(key), 3000) == FILTER_ACT_DROP);
		CHECK(f.limiterDrops() == 1);
	}
}

TEST(limiterUnit, "FILT-CORE-053", "AdvertLimiter on its own: key offsets, minute stamps, reset, a clock that steps back")
{
	AdvertLimiter lim;
	CHECK(lim.hours() == 0 && lim.cacheCount() == 0 && lim.drops() == 0);
	const uint8_t key[4] = { 1, 2, 3, 4 };
	mesh::Packet p = advert(key);
	lim.recordForward(&p, 0);
	CHECK(lim.cacheCount() == 0);   /* off: no history */
	CHECK(!lim.wouldDrop(&p, 0));

	lim.setHours(2);
	lim.recordForward(&p, 5 * MIN + 59999);   /* minute 5 */
	CHECK(lim.cacheCount() == 1);
	CHECK(lim.wouldDrop(&p, 125 * MIN - 1));   /* minute 124 */
	CHECK(!lim.wouldDrop(&p, 125 * MIN));      /* minute 125 */
	CHECK(lim.drops() == 1);

	/* a reading before the stamp (now < stamp) is inside the window */
	lim.recordForward(&p, 200 * MIN);
	CHECK(lim.wouldDrop(&p, 100 * MIN));
	CHECK(lim.drops() == 2);

	/* each of the four key bytes is part of the key; no other payload byte is */
	for (int k = 0; k < 4; k++) {
		mesh::Packet q = p;
		q.payload[ADV_KEY_OFFSETS[k]] ^= 0x80;
		CHECK(!lim.wouldDrop(&q, 200 * MIN));
	}
	for (int b = 0; b < MAX_PACKET_PAYLOAD; b++) {
		if (b == 8 || b == 14 || b == 20 || b == 26) continue;
		mesh::Packet q = p;
		q.payload[b] ^= 0xFF;
		CHECK(lim.wouldDrop(&q, 200 * MIN));
	}

	lim.resetDrops();
	CHECK(lim.drops() == 0 && lim.cacheCount() == 1);
	lim.reset();
	CHECK(lim.hours() == 0 && lim.cacheCount() == 0 && lim.drops() == 0);
}
