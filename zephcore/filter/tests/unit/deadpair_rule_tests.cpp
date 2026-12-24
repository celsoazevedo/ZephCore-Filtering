/*
 * SPDX-License-Identifier: MIT
 * DeadPairs: when a pair dies, what is refused, what revives it, what is tracked, and which pair a full table
 * gives up.
 *
 * Expectations are the rule in DEADPAIR.md and the numbers in PacketFilterConfig.h of the reference
 * (jhuebert/MeshCore v1.19.0-dev.6 @ 06cfe802), and the vectors of ZephCore's own filter
 * (tests/unit/filter_tests.cpp, named by their IDs) and of the reference's test_packet_filter.cpp.
 */

#include "test.h"

#include <stdio.h>
#include <string.h>

#include "DeadPairs.h"
#include "packet_builder.h"

using namespace filter_test;

/* ---------------------------------------------------------------- helpers */

static const uint64_t MIN = 60000;
static const uint8_t SELF = 0x42;
typedef DeadPairs D;

static mesh::Packet packet(uint8_t type, uint8_t b0, uint8_t b1, uint8_t route, size_t len = 20)
{
	Bytes payload(len, 0);
	if (len > 0) payload[0] = b0;
	if (len > 1) payload[1] = b1;
	return makePacket(route, type, payload);
}

static mesh::Packet req(uint8_t dst, uint8_t src, uint8_t route = ROUTE_TYPE_FLOOD, size_t len = 20)
{
	return packet(PAYLOAD_TYPE_REQ, dst, src, route, len);
}

/* key: the first four bytes of the sender's key, most significant first; the rest is `fill`. */
static mesh::Packet anon(uint8_t dst, uint32_t key, uint8_t fill = 0, size_t len = 1 + PUB_KEY_SIZE + 2 + 16)
{
	Bytes payload(len, fill);
	payload[0] = dst;
	for (int i = 0; i < 4; i++) payload[1 + i] = (uint8_t)(key >> (24 - 8 * i));
	return makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ANON_REQ, payload);
}

static mesh::Packet reply(uint8_t type, uint8_t to, uint8_t from, uint8_t route = ROUTE_TYPE_DIRECT, size_t len = 20)
{
	return packet(type, to, from, route, len);
}

/* A request in minute t: true when refused. */
static bool ask(D &d, const mesh::Packet &p, uint32_t t)
{
	return d.refusesRequest(&p, t * MIN, SELF);
}

static void hear(D &d, const mesh::Packet &p, uint32_t t)
{
	d.noteReply(&p, t * MIN);
}

/* n requests, gap minutes apart, from t on, which is left one gap past the last; returns how many were refused. */
static int burst(D &d, const mesh::Packet &p, uint32_t &t, int n, uint32_t gap)
{
	int refused = 0;
	for (int i = 0; i < n; i++, t += gap) refused += ask(d, p, t) ? 1 : 0;
	return refused;
}

static void on(D &d)
{
	d.reset();
	d.setEnabled(true);
}

/* Index of the pair (first key byte, target), or -1. */
static int indexOf(const D &d, uint8_t key0, uint8_t dst)
{
	for (int i = 0; i < D::SLOTS; i++) {
		if ((d.slot(i).flags & D::F_USED) && d.slot(i).key[0] == key0 && d.slot(i).dst == dst) return i;
	}
	return -1;
}

/* True when the table holds `pairs` pairs; otherwise notes on stderr that `part` is skipped. */
static bool slotsFit(const char *part, int pairs)
{
	if (pairs <= D::SLOTS) return true;
	fprintf(stderr, "note: %s needs %d dead-pair slots, this build has %d: part skipped\n", part, pairs, D::SLOTS);
	return false;
}

/* ---------------------------------------------------------------- the rule */

TEST(deadRule, "FILT-DEADPAIR-001", "A pair is dead after 8 unanswered requests over 2 h, and then one request an hour passes")
{
	CHECK(D::DEAD_AFTER == 8 && D::SPAN_MIN == 120 && D::HOLD_MIN == 60);
	CHECK(D::TIMEOUT_MIN == 7 * 24 * 60 && D::KEEP_DEAD_MIN == 360 && D::STREAK_MAX == 31);
	/* UNIT-FILTER-001 */
	{
		D d;
		on(d);
		const mesh::Packet p = req(0x80, 0xB1);
		uint32_t t = 0;
		CHECK(burst(d, p, t, 8, 5) == 0 && d.numDead() == 0);   /* many, but all within an hour */
		CHECK(!ask(d, p, 120) && d.numDead() == 1 && d.probes() == 1);
		CHECK(ask(d, p, 150));
		CHECK(ask(d, p, 179));
		CHECK(!ask(d, p, 180) && d.probes() == 2);
		CHECK(ask(d, p, 181));
		CHECK(d.refusedReq() == 3 && d.refusedAnon() == 0);
	}
	{
		D d;
		on(d);
		uint32_t t = 0;
		CHECK(burst(d, req(0x15, 0xB1), t, 7, 60) == 0 && d.numDead() == 0);   /* seven, over many hours */
	}
	/* DeadPairRefusesAfterTwoHoursAndBillsAirtime (the table's part) */
	{
		D d;
		on(d);
		const mesh::Packet p = req(0x80, 0xB1);
		for (int i = 0; i < 8; i++) CHECK(!ask(d, p, i * 5));
		CHECK(d.numDead() == 0);
		CHECK(!ask(d, p, 120) && d.numDead() == 1 && d.probes() == 1);
		CHECK(ask(d, p, 121) && ask(d, p, 122));
		CHECK(d.refusedReq() == 2 && d.numUsed() == 1 && d.timedOut() == 0);
	}
}

TEST(deadEdges, "FILT-DEADPAIR-002", "Streak, span and hold at their limits and one below, and both saturating counts")
{
	const mesh::Packet p = req(0x80, 0xB1);
	/* the ninth request finds 8 unanswered ones: dead. The eighth finds 7: not, however old the streak. */
	{
		D d;
		on(d);
		uint32_t t = 0;
		CHECK(burst(d, p, t, 7, 1) == 0);
		CHECK(!ask(d, p, 1000) && d.numDead() == 0 && d.slot(0).streak == 8);
		CHECK(ask(d, p, 1001) && d.numDead() == 1);
	}
	/* a span of 119 min is not enough, one of 120 is; it runs from the first unanswered request */
	{
		D d;
		on(d);
		uint32_t t = 10;
		CHECK(burst(d, p, t, 8, 1) == 0);
		CHECK(!ask(d, p, 10 + 119) && d.numDead() == 0 && d.slot(0).streak == 9);
		CHECK(ask(d, p, 10 + 120) && d.numDead() == 1);
	}
	/* the hold runs 60 min from the last request let through, and refusals do not extend it */
	{
		D d;
		on(d);
		uint32_t t = 0;
		CHECK(burst(d, p, t, 9, 14) == 0);    /* the last at 112 */
		for (t = 120; t < 112 + 60; t++) CHECK(ask(d, p, t));
		CHECK(!ask(d, p, 112 + 60) && d.probes() == 1);
		CHECK(ask(d, p, 172));                /* the same minute */
		CHECK(ask(d, p, 172 + 59));
		CHECK(!ask(d, p, 172 + 60) && d.probes() == 2);
		CHECK(!ask(d, p, 232 + 60 + 300) && d.probes() == 3);
	}
	/* times are the minutes of the clock: 59 min 0.001 s from the end of one to the start of another is 60 */
	{
		D d;
		on(d);
		for (int i = 0; i < 8; i++) CHECK(!d.refusesRequest(&p, MIN - 1, SELF));
		CHECK(!d.refusesRequest(&p, 120 * MIN - 1, SELF) && d.numDead() == 0);
		CHECK(d.refusesRequest(&p, 120 * MIN, SELF));
		CHECK(d.refusesRequest(&p, (119 + 60) * MIN - 1, SELF));
		CHECK(!d.refusesRequest(&p, (119 + 60) * MIN, SELF));
	}
	/* the streak stops at 31 and the rate at 255; both keep the pair as it is */
	{
		D d;
		on(d);
		for (int i = 0; i < 31; i++) CHECK(!ask(d, p, 0) && d.slot(0).streak == i + 1 && d.slot(0).rate == i + 1);
		for (int i = 31; i < 300; i++) CHECK(!ask(d, p, 1) && d.slot(0).streak == 31);
		CHECK(d.slot(0).rate == 255);
		CHECK(!ask(d, p, 120) && ask(d, p, 121) && !ask(d, p, 180));
		CHECK(d.slot(0).streak == 31 && d.numDead() == 1);
	}
}

TEST(revival, "FILT-DEADPAIR-003", "A RESPONSE, PATH or TXT_MSG from the target to the requester revives the pair, on any route; nothing else does")
{
	const uint8_t routes[] = { ROUTE_TYPE_TRANSPORT_FLOOD, ROUTE_TYPE_FLOOD, ROUTE_TYPE_DIRECT,
				   ROUTE_TYPE_TRANSPORT_DIRECT };
	const mesh::Packet p = req(0x80, 0xB1);
	for (uint8_t type = 0; type <= PH_TYPE_MASK; type++) {
		const bool revives = type == PAYLOAD_TYPE_RESPONSE || type == PAYLOAD_TYPE_PATH ||
				     type == PAYLOAD_TYPE_TXT_MSG;
		for (uint8_t route : routes) {
			D d;
			on(d);
			uint32_t t = 0;
			CHECK(burst(d, p, t, 10, 15) == 2 && d.numDead() == 1);
			hear(d, reply(type, 0xB1, 0x80, route), t);
			CHECK(d.numDead() == (revives ? 0 : 1));
			CHECK(ask(d, p, t) == !revives);
			CHECK(d.slot(0).streak == (revives ? 1 : 8));
			CHECK(d.numUsed() == 1);   /* a reply never adds a pair */
			/* once more it takes 8 requests and 2 h */
			if (revives) {
				CHECK(burst(d, p, ++t, 7, 1) == 0);
				CHECK(!ask(d, p, 150 + 119) && d.numDead() == 0);
				CHECK(ask(d, p, 150 + 120) && d.numDead() == 1);
			}
		}
	}
	/* the wrong way round, another requester, another target, and one byte of payload */
	{
		D d;
		on(d);
		uint32_t t = 0;
		burst(d, p, t, 10, 15);
		hear(d, reply(PAYLOAD_TYPE_RESPONSE, 0x80, 0xB1), t);
		hear(d, reply(PAYLOAD_TYPE_RESPONSE, 0xB2, 0x80), t);
		hear(d, reply(PAYLOAD_TYPE_RESPONSE, 0xB1, 0x81), t);
		mesh::Packet cut = reply(PAYLOAD_TYPE_RESPONSE, 0xB1, 0x80);
		cut.payload_len = 1;
		hear(d, cut, t);
		cut.payload_len = 0;
		hear(d, cut, t);
		CHECK(d.numDead() == 1 && ask(d, p, t));
		cut.payload_len = 2;
		hear(d, cut, t);
		CHECK(d.numDead() == 0 && !ask(d, p, t));
	}
	/* a pair answered before it dies starts its streak over, so a healthy pair never dies */
	{
		D d;
		on(d);
		for (uint32_t t = 0; t < 3000; t += 10) {
			CHECK(!ask(d, p, t));
			if (t % 70 == 0) hear(d, reply(PAYLOAD_TYPE_RESPONSE, 0xB1, 0x80), t);
		}
		CHECK(d.numDead() == 0 && d.probes() == 0);
	}
	/* the span starts at the first request after the reply, not at the reply or before it */
	{
		D d;
		on(d);
		uint32_t t = 0;
		burst(d, p, t, 3, 10);
		hear(d, reply(PAYLOAD_TYPE_PATH, 0xB1, 0x80), 30);
		CHECK((d.slot(0).flags & (D::F_DEAD | D::F_SPAN)) == 0 && d.slot(0).streak == 0);
		CHECK(d.slot(0).t_use == 30 && d.slot(0).rate == 3);   /* heard, and its rate stays */
		t = 200;
		CHECK(burst(d, p, t, 8, 1) == 0);
		CHECK(!ask(d, p, 319) && ask(d, p, 320));
	}
}

TEST(anonKeys, "FILT-DEADPAIR-004", "ANON_REQ pairs are keyed by four key bytes, REQ pairs by one, and a reply revives all it could answer")
{
	if (!slotsFit("many senders to one target", 8)) return;
	/* UNIT-FILTER-002, the ANON_REQ part */
	{
		D d;
		on(d);
		const mesh::Packet a1 = anon(0xAF, 0x3E2FC4FF);
		const mesh::Packet a2 = anon(0xAF, 0x3E000001);
		uint32_t t = 0;
		burst(d, a1, t, 10, 15);
		CHECK(d.numDead() == 1);
		CHECK(!ask(d, a2, t));
		CHECK(ask(d, a1, t) && d.refusedAnon() == 3 && d.refusedReq() == 0);
		hear(d, reply(PAYLOAD_TYPE_RESPONSE, 0x3E, 0xAF), t);
		CHECK(d.numDead() == 0);
	}
	/* each of the four bytes tells senders apart, the rest of the key and the target's own byte do not */
	{
		D d;
		on(d);
		uint32_t t = 0;
		burst(d, anon(0xAF, 0x11223344, 0x00), t, 10, 15);
		CHECK(ask(d, anon(0xAF, 0x11223344, 0xFF), t) && d.numUsed() == 1);
		const uint8_t want[4] = { 0x11, 0x22, 0x33, 0x44 };
		CHECK(memcmp(d.slot(0).key, want, 4) == 0 && d.slot(0).dst == 0xAF);
		CHECK(d.slot(0).flags == (D::F_USED | D::F_ANON | D::F_DEAD | D::F_SPAN));
		int used = 1;
		for (int bit = 0; bit < 32; bit += 7) {
			CHECK(!ask(d, anon(0xAF, 0x11223344u ^ (1u << bit)), t));
			CHECK(d.numUsed() == ++used);
		}
		CHECK(!ask(d, anon(0xAE, 0x11223344), t) && d.numUsed() == ++used);
	}
	/* a REQ and an ANON_REQ of the same first byte are two pairs, even when the key goes on in zeros */
	{
		D d;
		on(d);
		const mesh::Packet r = req(0x80, 0xB1);
		const mesh::Packet a = anon(0x80, 0xB1000000);
		uint32_t t = 0;
		burst(d, r, t, 10, 15);
		CHECK(d.numUsed() == 1 && d.slot(0).flags == (D::F_USED | D::F_DEAD | D::F_SPAN));
		CHECK(!ask(d, a, t) && d.numUsed() == 2);
		for (uint32_t u = t + 1; u < t + 125; u += 5) ask(d, a, u);
		CHECK(d.numDead() == 2);
		const uint32_t refused_req = d.refusedReq();
		CHECK(ask(d, a, t + 125) && d.refusedReq() == refused_req && d.refusedAnon() > 0);
		/* both could be who the reply is for, and so could any other key of that first byte */
		CHECK(!ask(d, anon(0x80, 0xB1FFFFFF), t + 125));
		CHECK(!ask(d, anon(0x80, 0xB2000000), t + 125));
		hear(d, reply(PAYLOAD_TYPE_TXT_MSG, 0xB1, 0x80), t + 126);
		CHECK(d.numDead() == 0);
		CHECK(d.slot(0).streak == 0 && d.slot(1).streak == 0 && d.slot(2).streak == 0);
		CHECK(d.slot(3).streak == 1);
	}
	/* two requesters with the same byte are one REQ pair; the payload after the two hashes does not matter */
	{
		D d;
		on(d);
		uint32_t t = 0;
		mesh::Packet p = req(0x80, 0xB1);
		for (int i = 0; i < 10; i++, t += 15) {
			p.payload[2 + i] ^= 0xFF;
			ask(d, p, t);
		}
		CHECK(d.numUsed() == 1 && d.numDead() == 1);
	}
}

TEST(untracked, "FILT-DEADPAIR-005", "Only a flood REQ or ANON_REQ to another node is tracked, from its shortest valid length on")
{
	const uint8_t routes[] = { ROUTE_TYPE_TRANSPORT_FLOOD, ROUTE_TYPE_FLOOD, ROUTE_TYPE_DIRECT,
				   ROUTE_TYPE_TRANSPORT_DIRECT };
	/* every type on every route, long enough for both request types */
	for (uint8_t type = 0; type <= PH_TYPE_MASK; type++) {
		for (uint8_t route : routes) {
			const bool tracked = (type == PAYLOAD_TYPE_REQ || type == PAYLOAD_TYPE_ANON_REQ) &&
					     (route == ROUTE_TYPE_FLOOD || route == ROUTE_TYPE_TRANSPORT_FLOOD);
			D d;
			on(d);
			uint32_t t = 0;
			const int refused = burst(d, packet(type, 0x80, 0xB1, route, 60), t, 20, 15);
			CHECK(d.numUsed() == (tracked ? 1 : 0) && d.numDead() == (tracked ? 1 : 0));
			/* dead from the ninth, at 120; the probes pass at 165, 225 and 285 */
			CHECK(refused == (tracked ? 9 : 0));
			/* addressed to this node: it answers, so nothing is learned */
			on(d);
			t = 0;
			CHECK(burst(d, packet(type, SELF, 0xB1, route, 60), t, 20, 15) == 0 && d.numUsed() == 0);
		}
	}
	/* from this node's hash byte to another is another node's request, or our own coming back: tracked */
	{
		D d;
		on(d);
		CHECK(!ask(d, req(0x80, SELF), 0) && d.numUsed() == 1);
	}
	/* lengths: a REQ has two hash bytes, an ANON_REQ a hash byte and a whole key */
	for (size_t len = 0; len <= 4; len++) {
		D d;
		on(d);
		mesh::Packet p = req(0x80, 0xB1);
		p.payload_len = (uint16_t)len;
		CHECK(!ask(d, p, 0) && d.numUsed() == (len >= 2 ? 1 : 0));
	}
	for (size_t len = 0; len <= 40; len++) {
		D d;
		on(d);
		mesh::Packet p = anon(0x80, 0xB1B2B3B4);
		p.payload_len = (uint16_t)len;
		CHECK(!ask(d, p, 0) && d.numUsed() == (len >= 33 ? 1 : 0));
	}
}

/* ---------------------------------------------------------------- switch, resets, counters */

TEST(switchAndClear, "FILT-DEADPAIR-006", "Off learns, refuses and revives nothing and keeps the table; clear, reset and resetCounters")
{
	if (!slotsFit("two dead pairs", 2)) return;
	const mesh::Packet p = req(0x80, 0xB1);
	const mesh::Packet r = reply(PAYLOAD_TYPE_RESPONSE, 0xB1, 0x80);
	D d;
	CHECK(!d.isEnabled() && d.numUsed() == 0 && d.numDead() == 0);
	CHECK(d.refusedReq() == 0 && d.refusedAnon() == 0 && d.probes() == 0 && d.timedOut() == 0);
	/* DeadPairFilterOffAndDeadPairSwitchGateLearning (the table's part) */
	uint32_t t = 0;
	CHECK(burst(d, p, t, 10, 15) == 0 && d.numUsed() == 0);

	d.setEnabled(true);
	CHECK(d.isEnabled());
	t = 0;
	CHECK(burst(d, p, t, 10, 15) == 2 && d.numDead() == 1);
	d.setEnabled(false);
	CHECK(!d.isEnabled() && d.numUsed() == 1 && d.numDead() == 1 && d.refusedReq() == 2);
	const D::Slot before = d.slot(0);
	CHECK(!ask(d, p, 151));
	CHECK(!ask(d, req(0x81, 0xB1), 151));
	hear(d, r, 152);
	CHECK(memcmp(&before, &d.slot(0), sizeof(before)) == 0 && d.numUsed() == 1);
	d.setEnabled(true);
	CHECK(ask(d, p, 153) && d.refusedReq() == 3);

	/* the counters alone */
	t = 160;
	CHECK(burst(d, anon(0x80, 1), t, 10, 15) == 2);
	CHECK(!ask(d, p, 300) && d.probes() == 1 && d.refusedAnon() == 2);
	d.resetCounters();
	CHECK(d.refusedReq() == 0 && d.refusedAnon() == 0 && d.probes() == 0 && d.timedOut() == 0);
	CHECK(d.numUsed() == 2 && d.numDead() == 2 && d.isEnabled());
	CHECK(ask(d, p, 301) && d.refusedReq() == 1);

	/* the table and the counters; the switch stays */
	d.clear();
	CHECK(d.numUsed() == 0 && d.numDead() == 0 && d.refusedReq() == 0 && d.isEnabled());
	CHECK(!ask(d, p, 302) && d.slot(0).streak == 1 && d.slot(0).rate == 1);
	d.setEnabled(false);
	d.clear();
	CHECK(!d.isEnabled() && d.numUsed() == 0);

	/* everything, the clock included: time may start over */
	d.setEnabled(true);
	t = 100000;
	burst(d, p, t, 10, 15);
	d.reset();
	CHECK(!d.isEnabled() && d.numUsed() == 0 && d.refusedReq() == 0);
	d.setEnabled(true);
	t = 0;
	CHECK(burst(d, p, t, 10, 15) == 2 && d.numDead() == 1 && d.timedOut() == 0);

	/* the reference: a clock that runs back leaves nothing to age, so the table starts over */
	CHECK(!d.refusesRequest(&p, 5 * MIN, SELF));
	CHECK(d.numUsed() == 1 && d.numDead() == 0 && d.slot(0).streak == 1);
}

TEST(counters, "FILT-DEADPAIR-007", "Refusals count by request type, probes and timeouts on their own, and each pair on its own")
{
	if (!slotsFit("four pairs", 4)) return;
	D d;
	on(d);
	const mesh::Packet a = req(0x80, 0xB1), b = req(0x80, 0xB2), c = req(0x81, 0xB1), k = anon(0x80, 0xB1000001);
	/* a and k every 10 min, b every 10 min and always answered, c twice */
	for (uint32_t t = 0; t < 600; t += 10) {
		/* dead from minute 120; let through at 170, 230, ... (60 min after the last, at 110) */
		const bool refused = t >= 120 && (t - 110) % 60 != 0;
		CHECK(ask(d, a, t) == refused);
		CHECK(ask(d, k, t) == refused);
		CHECK(!ask(d, b, t));
		hear(d, reply(PAYLOAD_TYPE_RESPONSE, 0xB2, 0x80), t);
		if (t == 0 || t == 590) CHECK(!ask(d, c, t));
	}
	/* 48 requests from 120 on, 8 of them probes (170 to 590) */
	CHECK(d.refusedReq() == 40 && d.refusedAnon() == 40 && d.probes() == 16 && d.timedOut() == 0);
	CHECK(d.numUsed() == 4 && d.numDead() == 2);
	d.advance((590 + 7 * 24 * 60 + 60) * MIN);
	CHECK(d.timedOut() == 4 && d.numUsed() == 0 && d.numDead() == 0);
	CHECK(d.refusedReq() == 40 && d.refusedAnon() == 40 && d.probes() == 16);
}

/* ---------------------------------------------------------------- upkeep */

TEST(upkeep, "FILT-DEADPAIR-008", "Hourly: rates halve and spans are latched; a pair goes at the first hour that finds it unheard for 7 days")
{
	if (!slotsFit("three pairs", 3)) return;
	const mesh::Packet p = req(0x80, 0xB1);
	const mesh::Packet other = req(0x81, 0xB2);
	/* the hour starts with the first packet; the rate halves on each hour, rounding down */
	{
		D d;
		on(d);
		uint32_t t = 7;
		CHECK(burst(d, p, t, 45, 1) == 0 && d.slot(0).rate == 45);
		d.advance(67 * MIN - 1);
		CHECK(d.slot(0).rate == 45);
		d.advance(67 * MIN);
		CHECK(d.slot(0).rate == 22);
		d.advance(127 * MIN);
		CHECK(d.slot(0).rate == 11 && (d.slot(0).flags & D::F_SPAN));
		d.advance((127 + 5 * 60) * MIN);   /* 5, 2, 1, 0, 0: late hours are made up */
		CHECK(d.slot(0).rate == 0 && d.numUsed() == 1 && d.slot(0).streak == 31);
		CHECK(!(d.slot(0).flags & D::F_DEAD));   /* only a request finds a pair dead */
	}
	/* the span is latched at the first hour that is 120 min past the streak's start, and only for a streak */
	{
		D d;
		on(d);
		CHECK(!ask(d, other, 0));
		CHECK(!ask(d, p, 1));
		CHECK(!ask(d, req(0x82, 0xB3), 2));
		hear(d, reply(PAYLOAD_TYPE_RESPONSE, 0xB3, 0x82), 2);
		d.advance(120 * MIN);
		CHECK((d.slot(0).flags & D::F_SPAN) && !(d.slot(1).flags & D::F_SPAN));
		d.advance(180 * MIN);
		CHECK((d.slot(1).flags & D::F_SPAN) && !(d.slot(2).flags & D::F_SPAN));
	}
	/* in a table in use */
	for (uint32_t heard : { 0u, 1u, 59u, 60u }) {
		D d;
		on(d);
		CHECK(!ask(d, other, 0));
		CHECK(!ask(d, p, heard));
		uint32_t hour = 0;
		while (hour < heard + 10080) hour += 60;
		for (uint32_t t = 60; t < hour; t += 60) {
			CHECK(!ask(d, other, t));
			hear(d, reply(PAYLOAD_TYPE_RESPONSE, 0xB2, 0x81), t);
			CHECK(d.numUsed() == 2);
		}
		d.advance(hour * MIN - 1);
		CHECK(d.numUsed() == 2 && d.timedOut() == 0);
		d.advance(hour * MIN);
		CHECK(d.numUsed() == 1 && d.timedOut() == 1);
		CHECK(indexOf(d, 0xB1, 0x80) == -1 && indexOf(d, 0xB2, 0x81) == 0);
	}
	/* in a table idle since minute 30, all the same: a week and 30 min later. The hours go on as they were,
	 * also after the longer gaps that are not walked hour by hour. */
	{
		D d;
		on(d);
		const uint64_t t0 = 30 * MIN + 500, week = 7 * 24 * 60 * MIN, hour = 60 * MIN;
		CHECK(!d.refusesRequest(&other, 0, SELF));
		CHECK(!d.refusesRequest(&p, t0, SELF));
		for (uint64_t t : { t0 + week - 1, t0 + week, week + hour - 1 }) {
			D e = d;
			e.advance(t);
			CHECK(e.numUsed() == 1 && e.timedOut() == 1);   /* `other` at its hour, p not yet */
		}
		for (uint64_t t : { week + hour, week + hour + 1, t0 + week + hour - 1, t0 + week + hour, week + 2 * hour - 1,
				    week + 2 * hour, week + 2 * hour + 1, 500 * week + 17 * MIN }) {
			D e = d;
			e.advance(t);
			CHECK(e.numUsed() == 0 && e.timedOut() == 2);
			CHECK(!e.refusesRequest(&p, t, SELF) && !e.refusesRequest(&p, t, SELF));
			const uint64_t next = (t / hour + 1) * hour;
			e.advance(next - 1);
			CHECK(e.slot(0).rate == 2);
			e.advance(next);
			CHECK(e.slot(0).rate == 1);
		}
	}
	/* a table switched on after 7 days off is emptied at once, to the millisecond, and its hours start over */
	{
		D d;
		on(d);
		const uint64_t t0 = 30 * MIN + 500, week = 7 * 24 * 60 * MIN;
		CHECK(!d.refusesRequest(&other, 0, SELF));
		CHECK(!d.refusesRequest(&p, t0, SELF));
		D e = d;
		e.resume(t0 + week - 1);
		CHECK(e.numUsed() == 1 && e.timedOut() == 1);
		d.resume(t0 + week);
		CHECK(d.numUsed() == 0 && d.timedOut() == 2);
		CHECK(!d.refusesRequest(&p, t0 + week, SELF) && !d.refusesRequest(&p, t0 + week, SELF));
		d.advance(t0 + week + 60 * MIN - 1);
		CHECK(d.slot(0).rate == 2);
		d.advance(t0 + week + 60 * MIN);
		CHECK(d.slot(0).rate == 1);
		/* the first time a table is switched on, its hours start there, whatever the uptime */
		D n;
		on(n);
		n.resume(3 * week + MIN);
		CHECK(!n.refusesRequest(&p, 3 * week + 40 * MIN, SELF) && !n.refusesRequest(&p, 3 * week + 40 * MIN, SELF));
		n.advance(3 * week + 61 * MIN - 1);
		CHECK(n.slot(0).rate == 2);
		n.advance(3 * week + 61 * MIN);
		CHECK(n.slot(0).rate == 1 && n.timedOut() == 0);
	}
	/* UNIT-FILTER-005: a reply keeps the pair past the timeout */
	{
		D d;
		on(d);
		CHECK(!ask(d, p, 0));
		hear(d, reply(PAYLOAD_TYPE_PATH, 0xB1, 0x80), 5000);
		d.advance((10080 + 60) * MIN);
		CHECK(d.numUsed() == 1);
		d.advance((5000 + 10080 + 60) * MIN);
		CHECK(d.numUsed() == 0);
	}
	/* so does a refused request: the pair is still being asked for */
	{
		D d;
		on(d);
		uint32_t t = 0;
		CHECK(burst(d, p, t, 10, 15) == 2);
		CHECK(d.slot(0).t_use == 135 && d.slot(0).t_fwd == 105);
	}
}

/* ---------------------------------------------------------------- a full table */

/* Distinct pairs, none of them (0xFF, 0xFF). */
static mesh::Packet pairReq(int i)
{
	return req((uint8_t)(0x43 + i / 128), (uint8_t)(i % 128));
}
static mesh::Packet pairReply(int i)
{
	return reply(PAYLOAD_TYPE_RESPONSE, (uint8_t)(i % 128), (uint8_t)(0x43 + i / 128));
}
static const int N = DeadPairs::SLOTS;

/* Pair i, asked for `asked` times in minute t, and answered at the end if so wished. */
static void use(D &d, int i, uint32_t t, int asked, bool answered)
{
	const mesh::Packet p = pairReq(i);
	for (int k = 0; k < asked; k++) ask(d, p, t);
	if (answered) hear(d, pairReply(i), t);
}

/* A new pair in minute t: the index it takes, whose former owner is gone. */
static int newcomer(D &d, uint32_t t)
{
	const int used = d.numUsed();
	CHECK(!ask(d, req(0xFF, 0xFF), t));
	const int i = indexOf(d, 0xFF, 0xFF);
	CHECK(i >= 0 && d.slot(i).streak == 1 && d.slot(i).rate == 1 && d.slot(i).flags == D::F_USED);
	CHECK(d.slot(i).t_streak == (uint16_t)t && d.slot(i).t_fwd == (uint16_t)t && d.slot(i).t_use == (uint16_t)t);
	CHECK(d.numUsed() == (used < N ? used + 1 : N));
	return i;
}

TEST(evictionOrder, "FILT-DEADPAIR-009", "A full table gives up, in order: a free slot, live before recently dead, the lowest streak plus rate, the longest unheard, the first")
{
	if (!slotsFit("the eviction order", 4)) return;
	const int spots[] = { 0, 1, N / 2, N - 1 };
	for (int v : spots) {
		const int w = v == 0 ? N - 1 : 0;   /* a second odd one out, on the other side of v */
		/* equal in everything: the first */
		{
			D d;
			on(d);
			for (int i = 0; i < N; i++) use(d, i, 0, 2, false);
			CHECK(newcomer(d, 5) == 0);
		}
		/* equal streak plus rate (4): the longest unheard, wherever it is; then the first of equals */
		{
			D d;
			on(d);
			for (int i = 0; i < N; i++) use(d, i, 0, i == v ? 2 : 1, false);
			use(d, w, 11, 1, false);
			for (int i = 0; i < N; i++) if (i != v && i != w) use(d, i, 12, 1, false);
			CHECK(newcomer(d, 20) == v);
			for (int k = 0; k < 4; k++) ask(d, req(0xFF, 0xFF), 21);   /* out of the running */
			CHECK(!ask(d, req(0xFE, 0xFF), 22) && indexOf(d, 0xFF, 0xFE) == w);
		}
		/* the lowest sum goes, though it is the last heard and has not the lowest streak or rate */
		{
			D d;
			on(d);
			for (int i = 0; i < N; i++) use(d, i, 0, i == v ? 1 : 7, i != v);   /* 0 + 7 */
			use(d, v, 3, 2, false);                                             /* 3 + 3 */
			CHECK(newcomer(d, 5) == v);
		}
		{
			D d;
			on(d);
			for (int i = 0; i < N; i++) use(d, i, 0, i == v ? 5 : 3, i == v);   /* 0 + 5 against 3 + 3 */
			CHECK(newcomer(d, 5) == v);
		}
		/* the sum goes past 255: 31 + 255 is the most worth keeping, not the least */
		{
			D d;
			on(d);
			for (int i = 0; i < N; i++) use(d, i, 0, i == v ? 255 : i == w ? 50 : 60, i != v);
			CHECK(d.slot(v).streak + d.slot(v).rate == 286);
			CHECK(newcomer(d, 5) == w);
		}
		/* on the hour the rates halve: 4 + 4 against 0 + 11 becomes 4 + 2 against 0 + 5 */
		{
			D d;
			on(d);
			for (int i = 0; i < N; i++) use(d, i, 0, i == v ? 11 : 4, i == v);
			CHECK(newcomer(d, 60) == v);
		}
	}
	/* a free slot is taken before any other, the first of them */
	{
		D d;
		on(d);
		for (int i = 0; i < N; i++) use(d, i, 0, 1, false);
		for (int i = 0; i < N; i++) if (i != 2 && i != 3) use(d, i, 5000, 1, false);
		d.advance(10080 * MIN);
		CHECK(d.numUsed() == N - 2 && d.timedOut() == 2);
		CHECK(newcomer(d, 10080) == 2);
		CHECK(!ask(d, req(0xFE, 0xFF), 10080) && indexOf(d, 0xFF, 0xFE) == 3 && d.numUsed() == N);
	}
}

TEST(evictionDead, "FILT-DEADPAIR-010", "A dead pair outranks any live one for 6 hours after it was last heard, and then no longer")
{
	if (!slotsFit("the eviction order", 4)) return;
	for (int v : { 0, 1, N / 2, N - 1 }) {
		/* all dead but one, which is far busier: the live one goes */
		{
			D d;
			on(d);
			for (int k = 0; k < 8; k++) {
				for (int i = 0; i < N; i++) use(d, i, 15 * k, 1, i == v);
			}
			for (int i = 0; i < N; i++) use(d, i, 125, i == v ? 200 : 1, i == v);
			CHECK(d.numDead() == N - 1 && d.slot(v).rate >= 200);
			CHECK(newcomer(d, 126) == v);
		}
		/* all dead and recent: the lowest streak plus rate among them */
		{
			D d;
			on(d);
			for (int k = 0; k < 8; k++) {
				for (int i = 0; i < N; i++) use(d, i, 15 * k, i == v ? 1 : 2, false);
			}
			for (int i = 0; i < N; i++) use(d, i, 125, 1, false);
			CHECK(d.numDead() == N);
			CHECK(newcomer(d, 126) == v);
		}
		/* UNIT-FILTER-004: one dead pair, last heard at 135, against busier live ones */
		for (uint32_t later : { 135u + 359u, 135u + 360u }) {
			D d;
			on(d);
			for (int i = 0; i < N; i++) use(d, i, 0, 1, i != v);
			for (uint32_t t = 15; t <= 135; t += 15) use(d, v, t, 1, false);
			for (int i = 0; i < N; i++) if (i != v) use(d, i, later, 30, true);
			CHECK(d.numUsed() == N && d.numDead() == 1);
			const int spot = newcomer(d, later);
			CHECK((spot == v) == (later == 135u + 360u));
			CHECK(d.numDead() == (later == 135u + 360u ? 0 : 1));
		}
	}
	/* UNIT-FILTER-004: a busy and a dead pair outlive any number of one-off requests */
	{
		D d;
		on(d);
		const mesh::Packet dead = req(0x80, 0xB1);
		uint32_t t = 0;
		burst(d, dead, t, 10, 15);
		for (int i = 0; i < 20; i++) {
			ask(d, req(0x67, 0x22), t);
			hear(d, reply(PAYLOAD_TYPE_RESPONSE, 0x22, 0x67), t);
		}
		for (int i = 0; i < 4 * N; i++) ask(d, req((uint8_t)(0x90 + (i >> 8)), (uint8_t)i), t + 1);
		CHECK(d.numUsed() == N && d.numDead() == 1);
		CHECK(indexOf(d, 0xB1, 0x80) == 0 && indexOf(d, 0x22, 0x67) == 1);
		CHECK(ask(d, dead, t + 2));
		CHECK(d.timedOut() == 0);   /* an evicted pair did not time out */
	}
}
