/*
 * SPDX-License-Identifier: MIT
 * PacketFilter evaluation: packet-level and content rules, first match, the content-verdict stash, prob=,
 * throttle= and the airtime counters.
 *
 * Expectations are transcribed from the reference's test/test_packet_filter/test_packet_filter.cpp
 * (jhuebert/MeshCore repeater-filter @ 602d3f4b); each block names its reference test. The reference
 * builds rules with its CLI; here the same rules are written field by field, as its parser stores them.
 * The reference's 32-bit millis() fold is not ported: its wrap tests run on the equivalent 64-bit times.
 */

#include "test.h"

#include <math.h>
#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>

#include "FilterPattern.h"
#include "PacketFilter.h"
#include "capacity_fit.h"
#include "mem_stream.h"
#include "packet_builder.h"
#include "third_party/tinyregex/TinyRegex.h"

using namespace filter_test;

/* ---------------------------------------------------------------- helpers (reference FilterTestHelpers.h) */

static const uint8_t ADV_KEY_OFFSETS[4] = { 8, 14, 20, 26 };

/* makePacket(route, type, payload_len, hsz, hops, snr_qdb): zero payload, path entry e byte b =
 * ((e + 1) << 4) | b. */
static mesh::Packet pkt(uint8_t route, uint8_t type, uint16_t payload_len = 10, uint8_t hsz = 1,
			uint8_t hops = 0, int8_t snr_qdb = 0)
{
	mesh::Packet p;
	clearPacket(p);
	p.header = (uint8_t)((route & PH_ROUTE_MASK) | ((type & PH_TYPE_MASK) << PH_TYPE_SHIFT));
	if (payload_len > MAX_PACKET_PAYLOAD) payload_len = MAX_PACKET_PAYLOAD;
	if (hops * hsz > MAX_PATH_SIZE) hops = (uint8_t)(MAX_PATH_SIZE / hsz);
	p.setPathHashSizeAndCount(hsz, hops);
	p.payload_len = payload_len;
	p._snr = snr_qdb;
	for (unsigned e = 0; e < hops; e++) {
		for (unsigned b = 0; b < hsz; b++) p.path[e * hsz + b] = pathPatternByte(e, b);
	}
	return p;
}

static mesh::Packet advert(const uint8_t key[4])
{
	mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 1, 2);
	for (int i = 0; i < 4; i++) p.payload[ADV_KEY_OFFSETS[i]] = key[i];
	return p;
}

/* Decrypted GRP_TXT body: ts(4) = 12345 | TXT_TYPE_PLAIN | "<sender>:" [" " "<text>"] */
static Bytes groupText(const char *sender, const char *text)
{
	Bytes b;
	uint32_t ts = 12345;
	for (int i = 0; i < 4; i++) b.push_back((uint8_t)(ts >> (8 * i)));
	b.push_back(TXT_TYPE_PLAIN);
	b.insert(b.end(), sender, sender + strlen(sender));
	b.push_back(':');
	if (text[0]) b.push_back(' ');
	b.insert(b.end(), text, text + strlen(text));
	return b;
}

static mesh::GroupChannel chanOf(const PacketFilter &f, int idx)
{
	mesh::GroupChannel c;
	memset(&c, 0, sizeof(c));
	c.hash[0] = f.channel(idx).hash;
	memcpy(c.secret, f.channel(idx).secret, sizeof(c.secret));
	return c;
}

/* The reference fixture: a fresh node (Public provisioned), no rules, filter on (the reference's default;
 * here a fresh node starts off, PARITY #13). */
static void fixture(PacketFilter &f)
{
	f.resetFresh();
	f.clearRules();
	f.setEnabled(true);
}

static FilterRule R()
{
	FilterRule r;
	memset(&r, 0, sizeof(r));
	r.enabled = true;
	r.action = FILTER_ACT_DROP;
	return r;
}

static FilterInterval iv(int lo, int hi, uint8_t flags)
{
	FilterInterval v;
	v.lo = (uint16_t)(int16_t)lo;
	v.hi = (uint16_t)(int16_t)hi;
	v.flags = flags;
	return v;
}

#define INC (FILTER_IV_LO_INC | FILTER_IV_HI_INC)

static FilterInterval exact(int v)
{
	return iv(v, v, INC);
}

/* chan=<names>: stored names resolve to their index, a missing '#' name is added with its derived key */
static void setChans(PacketFilter &f, FilterRule &r, std::initializer_list<const char *> names)
{
	uint32_t mask = 0;
	for (const char *n : names) {
		int idx = f.indexOfChannel(n);
		if (idx < 0 && n[0] == '#') idx = f.addChannel(n, NULL);
		CHECK(idx >= 0);
		mask |= 1u << idx;
	}
	r.chan_mask = mask;
	r.chan_flags |= FILTER_CHANFLG_MASK_SET;
}

static void setPath(FilterRule &r, uint8_t pos, std::initializer_list<std::initializer_list<uint8_t>> entries)
{
	memset(&r.path, 0, sizeof(r.path));
	r.path.pos = pos;
	for (auto e : entries) {
		int k = 0;
		for (uint8_t b : e) r.path.bytes[r.path.count][k++] = b;
		r.path.len[r.path.count++] = (uint8_t)k;
	}
}

/* Append r through the API the CLI uses. */
static int add(PacketFilter &f, const FilterRule &r)
{
	int idx = f.addRule();
	CHECK(idx >= 0);
	CHECK(f.updateRule(idx, r));
	return idx;
}

static int addType(PacketFilter &f, uint16_t type_mask, uint8_t action = FILTER_ACT_DROP)
{
	FilterRule r = R();
	r.type_mask = type_mask;
	r.action = action;
	return add(f, r);
}

static int idxOf(const PacketFilter &f, const char *name)
{
	int i = f.indexOfChannel(name);
	CHECK(i >= 0);
	return i;
}

/* The reference's forwardPacket(): the check, then the commit when the packet survives it. */
static uint8_t forward(PacketFilter &f, const mesh::Packet &p, uint64_t now, const char *region = NULL,
		       uint32_t air = 0)
{
	uint8_t a = f.checkPacket(&p, now, region, air);
	if (a != FILTER_ACT_DROP) f.onForwardAllowed(&p, now);
	return a;
}

/* checkContent() on a decrypted group text delivered on channel `name`, the packet written into p. */
static uint8_t content(PacketFilter &f, mesh::Packet &p, const char *name, const char *sender, const char *text,
		       uint64_t now = 0, uint32_t air = 0)
{
	Bytes body = groupText(sender, text);
	p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, (uint16_t)body.size());
	return f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, chanOf(f, idxOf(f, name)), body.data(), body.size(), now,
			      NULL, air);
}

static uint8_t contentRaw(PacketFilter &f, const mesh::Packet &p, int chan, const uint8_t *data, size_t len,
			  uint8_t type = PAYLOAD_TYPE_GRP_TXT)
{
	return f.checkContent(&p, type, chanOf(f, chan), data, len, 0, NULL, 0);
}

/* ---------------------------------------------------------------- baseline and actions */

TEST(evalBaseline, "FILT-CORE-020", "No rules, filter off, the empty rule, disabled rules, forward and first match")
{
	/* NoRulesAllowsEverything */
	{
		PacketFilter f;
		fixture(f);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);
	}
	/* DisabledFilterAllowsEverything: filter off, then add chanhash=AA */
	{
		PacketFilter f;
		fixture(f);
		f.setEnabled(false);
		FilterRule r = R();
		r.chan_hash = 0xAA;
		r.chan_flags = FILTER_CHANFLG_HASH_SET;
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 0, 0);
		p.payload[0] = 0xAA;
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).hits == 0);
	}
	/* EmptyRuleMatchesEverything */
	{
		PacketFilter f;
		fixture(f);
		add(f, R());
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_DROP);
	}
	/* DisabledRuleIgnored: add type=advert; disable 0 */
	{
		PacketFilter f;
		fixture(f);
		addType(f, FILTER_TYPE_ADVERT);
		FilterRule r = f.rule(0);
		r.enabled = false;
		CHECK(f.updateRule(0, r));
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);
	}
	/* ForwardActionCountsButForwards */
	{
		PacketFilter f;
		fixture(f);
		addType(f, FILTER_TYPE_ADVERT, FILTER_ACT_FORWARD);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_FORWARD);
		CHECK(f.ruleStats(0).hits == 1);
	}
	/* FirstMatchWins */
	if (fits("FirstMatchWins", 2, 1)) {
		PacketFilter f;
		fixture(f);
		addType(f, FILTER_TYPE_ADVERT, FILTER_ACT_FORWARD);
		addType(f, FILTER_TYPE_ADVERT, FILTER_ACT_DROP);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_FORWARD);
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(1).hits == 0);
	}
	/* HitsCounterAccumulates */
	{
		PacketFilter f;
		fixture(f);
		addType(f, FILTER_TYPE_ADVERT);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
		f.checkPacket(&p, 0, NULL, 0);
		f.checkPacket(&p, 0, NULL, 0);
		CHECK(f.ruleStats(0).hits == 2);
	}
}

/* ---------------------------------------------------------------- type, route */

TEST(evalTypeRoute, "FILT-CORE-021", "type= across all sixteen payload types, route= flood/direct/transport")
{
	/* TypePredicate: type=advert,txt */
	{
		PacketFilter f;
		fixture(f);
		addType(f, FILTER_TYPE_ADVERT | FILTER_TYPE_GRP_TXT);
		mesh::Packet adv = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
		mesh::Packet txt = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
		mesh::Packet dat = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA);
		CHECK(f.checkPacket(&adv, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&txt, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&dat, 0, NULL, 0) == FILTER_ACT_ALLOW);
	}
	/* TypePredicateMatchesEncryptedPayloadTypes: type=req,response,msg,ack,anonreq */
	{
		PacketFilter f;
		fixture(f);
		addType(f, FILTER_TYPE_REQ | FILTER_TYPE_RESPONSE | FILTER_TYPE_TXT_MSG | FILTER_TYPE_ACK |
			   FILTER_TYPE_ANON_REQ);
		const uint8_t hit[] = { PAYLOAD_TYPE_REQ, PAYLOAD_TYPE_RESPONSE, PAYLOAD_TYPE_TXT_MSG, PAYLOAD_TYPE_ACK,
					PAYLOAD_TYPE_ANON_REQ };
		for (uint8_t t : hit) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, t);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_DROP);
		}
		mesh::Packet adv = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
		CHECK(f.checkPacket(&adv, 0, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).hits == 5);
	}
	/* HighPayloadTypesRoundTripAndMatch (matching part): type=path,trace,multipart,control,raw */
	{
		PacketFilter f;
		fixture(f);
		addType(f, FILTER_TYPE_PATH | FILTER_TYPE_TRACE | FILTER_TYPE_MULTIPART | FILTER_TYPE_CONTROL |
			   FILTER_TYPE_RAW);
		const uint8_t hit[] = { PAYLOAD_TYPE_PATH, PAYLOAD_TYPE_TRACE, PAYLOAD_TYPE_MULTIPART,
					PAYLOAD_TYPE_CONTROL, PAYLOAD_TYPE_RAW_CUSTOM };
		for (uint8_t t : hit) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, t);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_DROP);
		}
		mesh::Packet txt = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
		CHECK(f.checkPacket(&txt, 0, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).hits == 5);
	}
	/* every nameable single type matches exactly its own type, over all 16 type values; the undefined
	 * types 12..14 cannot be named (the reference's validRule() refuses those bits) */
	for (int want = 0; want < 16; want++) {
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.type_mask = FILTER_TYPE_BIT(want);
		CHECK(f.addRule() == 0);
		if (want >= 12 && want <= 14) {
			CHECK(!f.updateRule(0, r));
			continue;
		}
		CHECK(f.updateRule(0, r));
		for (int t = 0; t < 16; t++) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, (uint8_t)t);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == (t == want ? FILTER_ACT_DROP : FILTER_ACT_ALLOW));
		}
	}
	/* RoutePredicate: route=direct; TransportFloodCountsAsFlood: route=flood */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.route_mask = FILTER_ROUTE_DIRECT;
		add(f, r);
		const struct { uint8_t route; uint8_t want; } cases[] = {
			{ ROUTE_TYPE_FLOOD, FILTER_ACT_ALLOW }, { ROUTE_TYPE_DIRECT, FILTER_ACT_DROP },
			{ ROUTE_TYPE_TRANSPORT_FLOOD, FILTER_ACT_ALLOW }, { ROUTE_TYPE_TRANSPORT_DIRECT, FILTER_ACT_DROP },
		};
		for (auto c : cases) {
			mesh::Packet p = pkt(c.route, PAYLOAD_TYPE_GRP_TXT);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == c.want);
		}
		r.route_mask = FILTER_ROUTE_FLOOD;
		CHECK(f.updateRule(0, r));
		for (auto c : cases) {
			mesh::Packet p = pkt(c.route, PAYLOAD_TYPE_GRP_TXT);
			CHECK(f.checkPacket(&p, 0, NULL, 0) ==
			      (c.want == FILTER_ACT_DROP ? FILTER_ACT_ALLOW : FILTER_ACT_DROP));
		}
	}
	/* GenericPredicatesCoverNonAdvertTypes: add hops=[2,*]; add type=advert */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.hops = iv(2, 0, INC | FILTER_IV_HI_ANY);
		add(f, r);
		const uint8_t types[] = { PAYLOAD_TYPE_ACK, PAYLOAD_TYPE_TRACE, PAYLOAD_TYPE_RAW_CUSTOM };
		for (uint8_t t : types) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, t, 10, 1, 3);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_DROP);
		}
		if (fits("GenericPredicatesCoverNonAdvertTypes, second rule", 2, 1)) {
			addType(f, FILTER_TYPE_ADVERT);
			mesh::Packet ack = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ACK, 10, 1, 0);
			CHECK(f.checkPacket(&ack, 0, NULL, 0) == FILTER_ACT_ALLOW);
			CHECK(f.ruleStats(1).hits == 0);
		}
	}
}

/* ---------------------------------------------------------------- hops, len, snr, hsize, chanhash */

TEST(evalIntervals, "FILT-CORE-022", "Interval forms at their boundaries: hops (flood only), len, signed SNR in quarter dB")
{
	/* HopsExactAndRange: add hops=3; add hops=[2,4] */
	if (fits("HopsExactAndRange", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		a.hops = exact(3);
		add(f, a);
		FilterRule b = R();
		b.hops = iv(2, 4, INC);
		add(f, b);
		const uint8_t want[] = { FILTER_ACT_ALLOW, FILTER_ACT_DROP, FILTER_ACT_DROP, FILTER_ACT_DROP,
					 FILTER_ACT_ALLOW };
		const uint8_t order[] = { 1, 3, 2, 4, 5 };
		for (int i = 0; i < 5; i++) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, order[i]);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == want[order[i] - 1]);
		}
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(1).hits == 2);
	}
	/* HopsExclusiveBounds: hops=(2,4) */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.hops = iv(2, 4, FILTER_IV_SET);
		add(f, r);
		for (uint8_t h = 1; h <= 5; h++) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, h);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == (h == 3 ? FILTER_ACT_DROP : FILTER_ACT_ALLOW));
		}
	}
	/* half-open forms: (2,4] and [2,4) */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.hops = iv(2, 4, FILTER_IV_HI_INC);
		add(f, r);
		for (uint8_t h = 1; h <= 5; h++) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, h);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == ((h == 3 || h == 4) ? FILTER_ACT_DROP : FILTER_ACT_ALLOW));
		}
		r.hops = iv(2, 4, FILTER_IV_LO_INC);
		CHECK(f.updateRule(0, r));
		for (uint8_t h = 1; h <= 5; h++) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, h);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == ((h == 2 || h == 3) ? FILTER_ACT_DROP : FILTER_ACT_ALLOW));
		}
	}
	/* HopsUnboundedBelowAndAbove: hops=[*,2]; hops=[5,*] */
	if (fits("HopsUnboundedBelowAndAbove", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		a.hops = iv(0, 2, INC | FILTER_IV_LO_ANY);
		add(f, a);
		FilterRule b = R();
		b.hops = iv(5, 0, INC | FILTER_IV_HI_ANY);
		add(f, b);
		const struct { uint8_t hops; uint8_t want; } cases[] = {
			{ 0, FILTER_ACT_DROP }, { 1, FILTER_ACT_DROP }, { 2, FILTER_ACT_DROP }, { 3, FILTER_ACT_ALLOW },
			{ 4, FILTER_ACT_ALLOW }, { 5, FILTER_ACT_DROP }, { 6, FILTER_ACT_DROP }, { 63, FILTER_ACT_DROP },
		};
		for (auto c : cases) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, c.hops);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == c.want);
		}
	}
	/* HopsIgnoredForDirectTraffic: hops=[2,4]; FILTER.md: direct never matches, even hops=[0,*] */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.hops = iv(2, 4, INC);
		add(f, r);
		mesh::Packet d = pkt(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_GRP_TXT, 10, 1, 2);
		CHECK(f.checkPacket(&d, 0, NULL, 0) == FILTER_ACT_ALLOW);
		r.hops = iv(0, 0, INC | FILTER_IV_HI_ANY);
		CHECK(f.updateRule(0, r));
		mesh::Packet d0 = pkt(ROUTE_TYPE_TRANSPORT_DIRECT, PAYLOAD_TYPE_GRP_TXT, 10, 1, 0);
		CHECK(f.checkPacket(&d0, 0, NULL, 0) == FILTER_ACT_ALLOW);
		mesh::Packet f0 = pkt(ROUTE_TYPE_TRANSPORT_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 0);
		CHECK(f.checkPacket(&f0, 0, NULL, 0) == FILTER_ACT_DROP);
	}
	/* LenInterval: len=[180,*] */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.len = iv(180, 0, INC | FILTER_IV_HI_ANY);
		add(f, r);
		const struct { uint16_t len; uint8_t want; } cases[] = {
			{ 20, FILTER_ACT_ALLOW }, { 179, FILTER_ACT_ALLOW }, { 180, FILTER_ACT_DROP },
			{ MAX_PACKET_PAYLOAD, FILTER_ACT_DROP },
		};
		for (auto c : cases) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, c.len);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == c.want);
		}
	}
	/* LenBoundaries: len=[0,3]; len=184 */
	if (fits("LenBoundaries", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		a.len = iv(0, 3, INC);
		add(f, a);
		FilterRule b = R();
		b.len = exact(184);
		add(f, b);
		for (uint16_t l = 0; l <= 4; l++) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, l);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == (l <= 3 ? FILTER_ACT_DROP : FILTER_ACT_ALLOW));
		}
		mesh::Packet m = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, MAX_PACKET_PAYLOAD);
		CHECK(f.checkPacket(&m, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 4 && f.ruleStats(1).hits == 1);
	}
	/* SnrPredicate: snr=-2.25 (quarter-dB -9) */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.snr = exact(-9);
		add(f, r);
		mesh::Packet weak = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 0, -9);
		mesh::Packet strong = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 0, 8);
		CHECK(f.checkPacket(&weak, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&strong, 0, NULL, 0) == FILTER_ACT_ALLOW);
	}
	/* SnrRangeWithOpenEnds: snr=[*,-8.5] (quarter-dB -34) */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.snr = iv(0, -34, INC | FILTER_IV_LO_ANY);
		add(f, r);
		mesh::Packet fringe = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 0, -34);
		mesh::Packet edge = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 0, -33);
		mesh::Packet floor = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 0, -128);
		CHECK(f.checkPacket(&fringe, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&edge, 0, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&floor, 0, NULL, 0) == FILTER_ACT_DROP);
	}
	/* FILTER.md snr=(-8.5,0]: signed, exclusive low end; every quarter-dB value of the radio */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.snr = iv(-34, 0, FILTER_IV_HI_INC);
		add(f, r);
		for (int q = -128; q <= 127; q++) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 0, (int8_t)q);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == ((q > -34 && q <= 0) ? FILTER_ACT_DROP : FILTER_ACT_ALLOW));
		}
	}
}

TEST(evalHashSize, "FILT-CORE-023", "hsize= mask over hash sizes 1..4, chanhash= on group payloads only")
{
	/* HashSizePredicate: hsize=2,3 */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.hash_size_mask = 0x06;
		add(f, r);
		for (uint8_t hsz = 1; hsz <= 4; hsz++) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, hsz, 2);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == ((hsz == 2 || hsz == 3) ? FILTER_ACT_DROP : FILTER_ACT_ALLOW));
		}
	}
	/* each single size */
	for (int want = 1; want <= 4; want++) {
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.hash_size_mask = (uint8_t)(1 << (want - 1));
		add(f, r);
		for (uint8_t hsz = 1; hsz <= 4; hsz++) {
			mesh::Packet p = pkt(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_ACK, 10, hsz, 0);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == (hsz == want ? FILTER_ACT_DROP : FILTER_ACT_ALLOW));
		}
	}
	/* ChanHashPredicateOnGroupPayload: chanhash=E6 */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.chan_hash = 0xE6;
		r.chan_flags = FILTER_CHANFLG_HASH_SET;
		add(f, r);
		mesh::Packet txt = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
		txt.payload[0] = 0xE6;
		mesh::Packet dat = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA);
		dat.payload[0] = 0xE6;
		mesh::Packet other = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
		other.payload[0] = 0x11;
		mesh::Packet adv = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
		adv.payload[0] = 0xE6;
		mesh::Packet empty = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 0);
		empty.payload[0] = 0xE6;   /* payload_len 0: the hash byte is not there */
		CHECK(f.checkPacket(&txt, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&dat, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&other, 0, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&adv, 0, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&empty, 0, NULL, 0) == FILTER_ACT_ALLOW);
	}
}

/* ---------------------------------------------------------------- path */

TEST(evalPath, "FILT-CORE-024", "path=: anchors, chains, windows, 1- to 3-byte hashes, flood only")
{
	/* PathPrefixAnywhere: path=20 */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		setPath(r, FILTER_PATH_ANY, { { 0x20 } });
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 4);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_DROP);
	}
	/* PathAnchors: path=30$; path=^10 */
	{
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		setPath(a, FILTER_PATH_LAST, { { 0x30 } });
		add(f, a);
		mesh::Packet three = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 3);
		mesh::Packet four = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 4);
		CHECK(f.checkPacket(&three, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&four, 0, NULL, 0) == FILTER_ACT_ALLOW);
		if (fits("PathAnchors, second rule", 2, 1)) {
			FilterRule b = R();
			setPath(b, FILTER_PATH_FIRST, { { 0x10 } });
			add(f, b);
			mesh::Packet two = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 2);
			CHECK(f.checkPacket(&two, 0, NULL, 0) == FILTER_ACT_DROP);
		}
	}
	/* PathChainWindowMatching: path=20>30, then anchored first */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		setPath(r, FILTER_PATH_ANY, { { 0x20 }, { 0x30 } });
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 4);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_DROP);
		r.path.pos = FILTER_PATH_FIRST;
		CHECK(f.updateRule(0, r));
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);
	}
	/* PathLongerThanPathNoMatch (engine part): path=10>20 on a 1-hop path */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		setPath(r, FILTER_PATH_ANY, { { 0x10 }, { 0x20 } });
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 1);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);
	}
	/* PathPrefixLengthClampedToPacketHashSize: path=10111213 against 1-byte hashes */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		setPath(r, FILTER_PATH_ANY, { { 0x10, 0x11, 0x12, 0x13 } });
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 2);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_DROP);
	}
	/* PathNotMatchedOnDirectTraffic, PathNeverMatchesRoutedDirectOrTrace: path=10 */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		setPath(r, FILTER_PATH_ANY, { { 0x10 } });
		add(f, r);
		mesh::Packet d0 = pkt(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_GRP_TXT, 10, 1, 0);
		CHECK(f.checkPacket(&d0, 0, NULL, 0) == FILTER_ACT_ALLOW);
		mesh::Packet d = pkt(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_GRP_TXT, 10, 1, 2);
		CHECK(d.path[0] == 0x10);
		CHECK(f.checkPacket(&d, 0, NULL, 0) == FILTER_ACT_ALLOW);
		mesh::Packet td = pkt(ROUTE_TYPE_TRANSPORT_DIRECT, PAYLOAD_TYPE_GRP_TXT, 10, 1, 2);
		CHECK(f.checkPacket(&td, 0, NULL, 0) == FILTER_ACT_ALLOW);
		mesh::Packet tr = pkt(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_TRACE, 10, 1, 2);
		CHECK(f.checkPacket(&tr, 0, NULL, 0) == FILTER_ACT_ALLOW);
		mesh::Packet fl = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 2);
		CHECK(f.checkPacket(&fl, 0, NULL, 0) == FILTER_ACT_DROP);
		mesh::Packet tf = pkt(ROUTE_TYPE_TRANSPORT_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 2);
		CHECK(f.checkPacket(&tf, 0, NULL, 0) == FILTER_ACT_DROP);
		mesh::Packet f0 = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 0);
		CHECK(f.checkPacket(&f0, 0, NULL, 0) == FILTER_ACT_ALLOW);   /* 0-hop never matches */
	}
	/* PathChainOutOfOrderNoMatch: path=20>30 against 10 30 20 40 */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		setPath(r, FILTER_PATH_ANY, { { 0x20 }, { 0x30 } });
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 4);
		p.path[1] = 0x30;
		p.path[2] = 0x20;
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);
	}
	/* PathPrefixCompareWithHashSize2: path=10; path=2011 */
	{
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		setPath(a, FILTER_PATH_ANY, { { 0x10 } });
		add(f, a);
		mesh::Packet hit = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 2, 2);
		CHECK(f.checkPacket(&hit, 0, NULL, 0) == FILTER_ACT_DROP);
		if (fits("PathPrefixCompareWithHashSize2, second rule", 2, 1)) {
			FilterRule b = R();
			setPath(b, FILTER_PATH_ANY, { { 0x20, 0x11 } });
			add(f, b);
			mesh::Packet miss = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 2, 2);
			miss.path[0] = 0x20;
			miss.path[1] = 0x21;
			miss.path[2] = 0x30;
			miss.path[3] = 0x31;
			CHECK(f.checkPacket(&miss, 0, NULL, 0) == FILTER_ACT_ALLOW);
		}
	}
	/* PathBothAnchorsMatchWholePath: path=^10$; path=^10>20$ */
	{
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		setPath(a, FILTER_PATH_FIRST | FILTER_PATH_LAST, { { 0x10 } });
		add(f, a);
		mesh::Packet one = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 1);
		mesh::Packet two = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 2);
		CHECK(f.checkPacket(&one, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&two, 0, NULL, 0) == FILTER_ACT_ALLOW);
		if (fits("PathBothAnchorsMatchWholePath, second rule", 2, 1)) {
			FilterRule b = R();
			setPath(b, FILTER_PATH_FIRST | FILTER_PATH_LAST, { { 0x10 }, { 0x20 } });
			add(f, b);
			mesh::Packet exact2 = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 2);
			mesh::Packet longer = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 3);
			CHECK(f.checkPacket(&exact2, 0, NULL, 0) == FILTER_ACT_DROP);
			CHECK(f.checkPacket(&longer, 0, NULL, 0) == FILTER_ACT_ALLOW);
		}
	}
	/* SaveLoadRoundtripPreservesPathAndIntervals (matching part): path=^A1B2>CC$ hsize=1,2 len=[10,20]
	 * chanhash=AA snr=[-3,0.5] on a 2-byte-hash packet */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		setPath(r, FILTER_PATH_FIRST | FILTER_PATH_LAST, { { 0xA1, 0xB2 }, { 0xCC } });
		r.hash_size_mask = 0x03;
		r.len = iv(10, 20, INC);
		r.chan_hash = 0xAA;
		r.chan_flags = FILTER_CHANFLG_HASH_SET;
		r.snr = iv(-12, 2, INC);
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 15, 2, 2);
		p.path[0] = 0xA1;
		p.path[1] = 0xB2;
		p.path[2] = 0xCC;
		p.payload[0] = 0xAA;
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_DROP);
	}
	/* windows over 3-byte hashes: a 4-entry chain, anchored last, prefix lengths 1..3 */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		/* entries of a 3-byte-hash packet with 6 hops: 10 11 12 / 20 21 22 / ... / 60 61 62 */
		setPath(r, FILTER_PATH_LAST, { { 0x30 }, { 0x40, 0x41 }, { 0x50, 0x51, 0x52 }, { 0x60, 0x61, 0x62, 0x99 } });
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 3, 6);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_DROP);
		mesh::Packet q = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 3, 7);   /* last entry 70 71 72 */
		CHECK(f.checkPacket(&q, 0, NULL, 0) == FILTER_ACT_ALLOW);
		mesh::Packet s = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 3, 6);
		s.path[3 * 4 + 1] = 0x42;   /* entry 4's second byte differs: 2-byte prefix fails */
		CHECK(f.checkPacket(&s, 0, NULL, 0) == FILTER_ACT_ALLOW);
		r.path.pos = FILTER_PATH_ANY;
		CHECK(f.updateRule(0, r));
		CHECK(f.checkPacket(&q, 0, NULL, 0) == FILTER_ACT_DROP);
		r.path.pos = FILTER_PATH_FIRST;
		CHECK(f.updateRule(0, r));
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);
	}
}

/* ---------------------------------------------------------------- region */

TEST(evalRegion, "FILT-CORE-025", "region=: exact names, lists, unscoped, no region on direct or unknown codes")
{
	/* RegionPredicate: region=TestNorth */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.regions, "TestNorth");
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
		CHECK(f.checkPacket(&p, 0, "TestNorth", 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&p, 0, "TestSouth", 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);
		/* RegionExactNameMatchOnly */
		CHECK(f.checkPacket(&p, 0, "TestNorthEast", 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&p, 0, "TestNort", 0) == FILTER_ACT_ALLOW);
		/* RegionPredicateIgnoresTransportFloodWithoutRegion */
		mesh::Packet t = pkt(ROUTE_TYPE_TRANSPORT_FLOOD, PAYLOAD_TYPE_GRP_TXT);
		CHECK(f.checkPacket(&t, 0, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&t, 0, "unscoped", 0) == FILTER_ACT_ALLOW);
	}
	/* RegionListAndUnscoped: region=TestSouth,unscoped */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.regions, "TestSouth,unscoped");
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
		CHECK(f.checkPacket(&p, 0, "TestSouth", 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&p, 0, "unscoped", 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&p, 0, "TestNorth", 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);
	}
	/* a list of names longer than either alone: no prefix or substring match */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.regions, "unscoped,TestNorthEast,unscoped");
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
		CHECK(f.checkPacket(&p, 0, "TestNorthEast", 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&p, 0, "TestNorth", 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&p, 0, "East", 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&p, 0, "", 0) == FILTER_ACT_ALLOW);
	}
}

/* ---------------------------------------------------------------- deferral and content */

TEST(evalDeferral, "FILT-CORE-026", "Rules with chan=/sender=/text= are skipped by checkPacket and decided by checkContent")
{
	/* ContentRulesAreDeferredNotDroppedAtPacketLevel */
	if (fits("ContentRulesAreDeferredNotDroppedAtPacketLevel", 3, 2)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		setChans(f, a, { "#defer" });
		add(f, a);
		FilterRule b = R();
		strcpy(b.sender, "^Bob");
		add(f, b);
		FilterRule c = R();
		strcpy(c.text, "spam");
		add(f, c);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20, 1, 3);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);
		for (int i = 0; i < 3; i++) CHECK(f.ruleStats(i).hits == 0);
	}

	/* UndecryptedGroupPacketSkipsContentRules */
	mesh::Packet txt = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20);
	if (fits("UndecryptedGroupPacketSkipsContentRules", 3, 2)) {
		PacketFilter g;
		fixture(g);
		FilterRule n = R();
		setChans(g, n, { "#neverseen" });
		add(g, n);
		addType(g, FILTER_TYPE_GRP_TXT, FILTER_ACT_FORWARD);
		addType(g, FILTER_TYPE_ADVERT);
		CHECK(g.checkPacket(&txt, 0, NULL, 0) == FILTER_ACT_FORWARD);
		CHECK(g.ruleStats(0).hits == 0 && g.ruleStats(1).hits == 1);
		mesh::Packet adv = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 1, 2);
		CHECK(g.checkPacket(&adv, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(g.ruleStats(2).hits == 1 && g.ruleStats(0).hits == 0);
	}

	/* an empty chan= mask (MASK_SET, no bit) is still deferred and matches nothing */
	PacketFilter h;
	fixture(h);
	FilterRule e = R();
	e.chan_flags = FILTER_CHANFLG_MASK_SET;
	add(h, e);
	CHECK(h.checkPacket(&txt, 0, NULL, 0) == FILTER_ACT_ALLOW);
	mesh::Packet q;
	CHECK(content(h, q, "Public", "a", "b") == FILTER_ACT_ALLOW);
	CHECK(h.ruleStats(0).hits == 0);
}

TEST(evalGroupText, "FILT-CORE-027", "sender=/text= see the parsed group text: separator, NUL padding, missing fields, long names")
{
	/* SenderAndTextExtractedFromPayload */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^Alice$");
		add(f, r);
		mesh::Packet p;
		CHECK(content(f, p, "Public", "Alice", "hello world") == FILTER_ACT_DROP);
	}
	/* SenderNameMayContainColon: sender=^........$ text=^hi$ */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^........$");
		strcpy(r.text, "^hi$");
		add(f, r);
		const char *names[] = { "DF)EQ4X:", "XNC:Q-C/", "XE:P0AMN" };
		for (const char *name : names) {
			mesh::Packet p;
			CHECK(content(f, p, "Public", name, "hi") == FILTER_ACT_DROP);
		}
	}
	/* TextColonSpaceDoesNotSplitSender */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^Alice$");
		strcpy(r.text, "^note: hi$");
		add(f, r);
		mesh::Packet p;
		CHECK(content(f, p, "Public", "Alice", "note: hi") == FILTER_ACT_DROP);
		f.clearRules();
		strcpy(r.text, "^hi$");
		add(f, r);
		uint8_t raw[MAX_PACKET_PAYLOAD] = { 0 };
		raw[4] = TXT_TYPE_PLAIN;
		memcpy(raw + 5, "Alice:hi", 8);
		mesh::Packet q = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20);
		CHECK(contentRaw(f, q, 0, raw, sizeof(raw)) == FILTER_ACT_DROP);
	}
	/* SenderNameWithColonSpaceSplitsAtFirstDelimiter */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^some$");
		strcpy(r.text, "^name: test: this is");
		add(f, r);
		mesh::Packet p;
		CHECK(content(f, p, "Public", "some: name: test", "this is a test: hello") == FILTER_ACT_DROP);
		f.clearRules();
		FilterRule s = R();
		strcpy(s.sender, "^some: name: test$");
		add(f, s);
		CHECK(content(f, p, "Public", "some: name: test", "this is a test: hello") == FILTER_ACT_ALLOW);
	}
	/* SenderPatternDotCountsUtf8Bytes */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		setChans(f, r, { "Public" });
		strcpy(r.sender, "^........$");
		add(f, r);
		mesh::Packet p;
		CHECK(content(f, p, "Public", "58D6>AF5", "hi") == FILTER_ACT_DROP);
		f.clearRules();
		FilterRule s = R();
		strcpy(s.sender, "^........$");
		add(f, s);
		CHECK(content(f, p, "Public", "P/M\xC2\xA3<$\xC2\xA3H", "hi") == FILTER_ACT_ALLOW);
		f.clearRules();
		strcpy(s.sender, "^..........$");
		add(f, s);
		CHECK(content(f, p, "Public", "P/M\xC2\xA3<$\xC2\xA3H", "hi") == FILTER_ACT_DROP);
	}
	/* SenderRegexIsUnanchoredByDefault */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "Spam");
		add(f, r);
		mesh::Packet p;
		CHECK(content(f, p, "Public", "theSpamBot", "hi") == FILTER_ACT_DROP);
	}
	/* NoColonMeansAllText */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.text, "^BEACON");
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20);
		const uint8_t raw[] = { 0, 0, 0, 0, TXT_TYPE_PLAIN, 'B', 'E', 'A', 'C', 'O', 'N', '!' };
		CHECK(contentRaw(f, p, 0, raw, sizeof(raw)) == FILTER_ACT_DROP);
	}
	/* GroupTextParsingStopsAtFirstNul */
	{
		PacketFilter f;
		fixture(f);
		uint8_t raw[MAX_PACKET_PAYLOAD] = { 0 };
		raw[4] = TXT_TYPE_PLAIN;
		memcpy(raw + 5, "Alice: hello", 12);
		raw[40] = ':';
		raw[41] = 'Z';
		FilterRule r = R();
		strcpy(r.sender, "^Alice$");
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20);
		CHECK(contentRaw(f, p, 0, raw, sizeof(raw)) == FILTER_ACT_DROP);
		f.clearRules();
		FilterRule t = R();
		strcpy(t.text, "^hello$");
		add(f, t);
		CHECK(contentRaw(f, p, 0, raw, sizeof(raw)) == FILTER_ACT_DROP);
	}
	/* MissingSenderFieldIsNotAnEmptySender */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^$");
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20);
		uint8_t raw[MAX_PACKET_PAYLOAD] = { 0 };
		raw[4] = TXT_TYPE_PLAIN;
		memcpy(raw + 5, "no sender here", 14);
		CHECK(contentRaw(f, p, 0, raw, sizeof(raw)) == FILTER_ACT_ALLOW);
		if (fits("MissingSenderFieldIsNotAnEmptySender, two rules", 2, 1)) {
			f.clearRules();
			add(f, r);
			FilterRule t = R();
			strcpy(t.text, "^$");
			add(f, t);
			uint8_t colon[MAX_PACKET_PAYLOAD] = { 0 };
			colon[4] = TXT_TYPE_PLAIN;
			colon[5] = ':';
			CHECK(contentRaw(f, p, 0, colon, sizeof(colon)) == FILTER_ACT_DROP);
		}
	}
	/* SenderBeyondSixtyFourBytesIsVisible */
	{
		PacketFilter f;
		fixture(f);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20);
		std::string body = std::string(100, 'a') + std::string(10, 'Z') + ": hi";
		uint8_t raw[MAX_PACKET_PAYLOAD] = { 0 };
		raw[4] = TXT_TYPE_PLAIN;
		memcpy(raw + 5, body.c_str(), body.size());
		FilterRule r = R();
		strcpy(r.sender, "ZZZZZZZZZZ$");
		add(f, r);
		CHECK(contentRaw(f, p, 0, raw, sizeof(raw)) == FILTER_ACT_DROP);
		f.clearRules();
		FilterRule s = R();
		strcpy(s.sender, "^a+Z+$");
		add(f, s);
		CHECK(contentRaw(f, p, 0, raw, sizeof(raw)) == FILTER_ACT_DROP);
		f.clearRules();
		add(f, r);
		uint8_t r2[MAX_PACKET_PAYLOAD] = { 0 };
		r2[4] = TXT_TYPE_PLAIN;
		std::string b2 = std::string(110, 'a') + ": hi";
		memcpy(r2 + 5, b2.c_str(), b2.size());
		CHECK(contentRaw(f, p, 0, r2, sizeof(r2)) == FILTER_ACT_ALLOW);
	}
	/* ShortPayloadParsesToEmpty: sender=.* ; text=.* against a 3-byte body */
	if (fits("ShortPayloadParsesToEmpty", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		strcpy(a.sender, ".*");
		add(f, a);
		FilterRule b = R();
		strcpy(b.text, ".*");
		add(f, b);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20);
		const uint8_t raw[] = { 1, 2, 3 };
		CHECK(contentRaw(f, p, 0, raw, sizeof(raw)) == FILTER_ACT_ALLOW);
		CHECK(contentRaw(f, p, 0, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).hits == 0 && f.ruleStats(1).hits == 0);
	}
	/* a body that fills the whole decrypted buffer with no NUL: text up to its end */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.text, "yz$");
		add(f, r);
		uint8_t raw[MAX_PACKET_PAYLOAD];
		memset(raw, 'x', sizeof(raw));
		raw[4] = TXT_TYPE_PLAIN;
		raw[sizeof(raw) - 2] = 'y';
		raw[sizeof(raw) - 1] = 'z';
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20);
		CHECK(contentRaw(f, p, 0, raw, sizeof(raw)) == FILTER_ACT_DROP);
	}
}

TEST(evalKeyedChannels, "FILT-CORE-028", "chan= is proven by the decrypting key; packet predicates still apply; GRP_DATA has no sender/text")
{
	/* ChanPredicateMatchesDeliveredChannelSecret */
	if (fits("ChanPredicateMatchesDeliveredChannelSecret", 1, 2)) {
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		setChans(f, r, { "#defer" });
		add(f, r);
		int d = idxOf(f, "#defer");
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20);
		CHECK(contentRaw(f, p, d, NULL, 0) == FILTER_ACT_DROP);
		CHECK(contentRaw(f, p, 0, NULL, 0) == FILTER_ACT_ALLOW);
	}
	/* ChanPredicateMultiChannel: chan=#a,#b */
	if (fits("ChanPredicateMultiChannel", 1, 3)) {
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		setChans(f, r, { "#a", "#b" });
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20);
		CHECK(contentRaw(f, p, idxOf(f, "#b"), NULL, 0) == FILTER_ACT_DROP);
		CHECK(contentRaw(f, p, idxOf(f, "#a"), NULL, 0) == FILTER_ACT_DROP);
		CHECK(contentRaw(f, p, 0, NULL, 0) == FILTER_ACT_ALLOW);
	}
	/* a channel matches by secret: an unstored key with a stored hash does not, an alias name does */
	if (fits("chan= alias matches by secret", 1, 2)) {
		PacketFilter f;
		fixture(f);
		CHECK(f.addChannel("alias", "8b3387e9c5cdea6ac9e5edbaa115cd72") == 1);
		FilterRule r = R();
		setChans(f, r, { "alias" });
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20);
		CHECK(contentRaw(f, p, 0, NULL, 0) == FILTER_ACT_DROP);   /* Public: same secret */
		mesh::GroupChannel other = chanOf(f, 0);
		other.secret[31] ^= 1;
		CHECK(f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, other, NULL, 0, 0, NULL, 0) == FILTER_ACT_ALLOW);
	}
	/* ContentRuleAlsoRequiresPacketPredicates: chan=#defer hops=[5,9] on 2 hops */
	if (fits("ContentRuleAlsoRequiresPacketPredicates", 1, 2)) {
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		setChans(f, r, { "#defer" });
		r.hops = iv(5, 9, INC);
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20, 1, 2);
		CHECK(contentRaw(f, p, idxOf(f, "#defer"), NULL, 0) == FILTER_ACT_ALLOW);
		/* the content phase judges type= by the decrypted type it is given */
		if (fits("ContentRuleAlsoRequiresPacketPredicates, type= rule", 2, 2)) {
			FilterRule t = R();
			t.type_mask = FILTER_TYPE_GRP_DATA;
			add(f, t);
			CHECK(contentRaw(f, p, 0, NULL, 0, PAYLOAD_TYPE_GRP_DATA) == FILTER_ACT_DROP);
			CHECK(contentRaw(f, p, 0, NULL, 0, PAYLOAD_TYPE_GRP_TXT) == FILTER_ACT_ALLOW);
		}
	}
	/* GrpDataSkipsSenderTextButHonoursChan: chan=#defer ; sender=^Alice$ */
	if (fits("GrpDataSkipsSenderTextButHonoursChan", 2, 2)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		setChans(f, a, { "#defer" });
		add(f, a);
		FilterRule b = R();
		strcpy(b.sender, "^Alice$");
		add(f, b);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA, 20);
		const uint8_t raw[] = { 0, 0, 0, 0, TXT_TYPE_PLAIN, 'x' };
		CHECK(contentRaw(f, p, idxOf(f, "#defer"), raw, sizeof(raw), PAYLOAD_TYPE_GRP_DATA) == FILTER_ACT_DROP);
		CHECK(contentRaw(f, p, 0, raw, sizeof(raw), PAYLOAD_TYPE_GRP_DATA) == FILTER_ACT_ALLOW);
	}
	/* GrpDataForwardRuleHonoursChanIgnoresSenderText */
	if (fits("GrpDataForwardRuleHonoursChanIgnoresSenderText", 1, 2)) {
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		setChans(f, r, { "#foo" });
		strcpy(r.sender, "^Alice$");
		r.action = FILTER_ACT_FORWARD;
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA, 20);
		const uint8_t raw[] = { 0, 0, 0, 0, 'x' };
		CHECK(contentRaw(f, p, idxOf(f, "#foo"), raw, sizeof(raw), PAYLOAD_TYPE_GRP_DATA) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).hits == 0);
	}
	/* NonGroupPayloadTypesBypassContentRules */
	if (fits("NonGroupPayloadTypesBypassContentRules", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^Alice$");
		add(f, r);
		add(f, R());
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, 20);
		const uint8_t raw[] = { 0 };
		CHECK(contentRaw(f, p, 0, raw, sizeof(raw), PAYLOAD_TYPE_TXT_MSG) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(1).hits == 0);
	}
	/* CombinedChanAndSenderMustBothMatch */
	if (fits("CombinedChanAndSenderMustBothMatch", 1, 2)) {
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		setChans(f, r, { "#defer" });
		strcpy(r.sender, "^Alice$");
		add(f, r);
		mesh::Packet p;
		CHECK(content(f, p, "#defer", "Alice", "hi") == FILTER_ACT_DROP);
		CHECK(content(f, p, "#defer", "Bob", "hi") == FILTER_ACT_ALLOW);
		CHECK(content(f, p, "Public", "Alice", "hi") == FILTER_ACT_ALLOW);
	}
}

TEST(evalPatterns, "FILT-CORE-029", "Alternation, first match against overlapping rules, a budget abort fails open and counts once")
{
	/* ContentFirstMatchWinsAndForwardCounts */
	if (fits("ContentFirstMatchWinsAndForwardCounts", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		strcpy(a.sender, "^Alice");
		a.action = FILTER_ACT_FORWARD;
		add(f, a);
		FilterRule b = R();
		strcpy(b.sender, "^Alice");
		add(f, b);
		mesh::Packet p;
		CHECK(content(f, p, "Public", "Alice", "hi") == FILTER_ACT_FORWARD);
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(1).hits == 0);
	}
	/* AlternationSenderAndText */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^Alice$|^Bob$");
		strcpy(r.text, "^PING$|^PONG$");
		add(f, r);
		const struct { const char *s; const char *t; uint8_t want; } cases[] = {
			{ "Alice", "PING", FILTER_ACT_DROP }, { "Bob", "PONG", FILTER_ACT_DROP },
			{ "Carol", "PING", FILTER_ACT_ALLOW }, { "Alice", "HELLO", FILTER_ACT_ALLOW },
		};
		for (auto c : cases) {
			mesh::Packet p;
			CHECK(content(f, p, "Public", c.s, c.t) == c.want);
		}
		CHECK(f.ruleStats(0).hits == 2);
	}
	/* AlternationFirstMatchWinsAgainstOverlappingRule */
	if (fits("AlternationFirstMatchWinsAgainstOverlappingRule", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		strcpy(a.text, "^PING$|^PONG$");
		add(f, a);
		FilterRule b = R();
		strcpy(b.text, "PING");
		add(f, b);
		mesh::Packet p;
		CHECK(content(f, p, "Public", "S", "PING") == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(1).hits == 0);
	}
	/* RegexBudgetAbortFailsOpenAndCounts; AlternationBudgetAbortFailsOpenAndCountsOnce */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.text, "a*a*a*a*a*a*b");
		add(f, r);
		re_set_step_budget(10);
		mesh::Packet p;
		CHECK(content(f, p, "Public", "S", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == FILTER_ACT_ALLOW);
		CHECK(f.budgetAborts() == 1);
		f.clearRules();
		strcpy(r.text, "a*a*a*a*a*b|^PING$");
		add(f, r);
		CHECK(content(f, p, "Public", "S", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == FILTER_ACT_ALLOW);
		CHECK(f.budgetAborts() == 2);
		/* a later rule still decides the packet the aborted one let past */
		if (fits("budget abort then a later rule", 2, 1)) {
			add(f, R());
			CHECK(content(f, p, "Public", "S", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") == FILTER_ACT_DROP);
			CHECK(f.budgetAborts() == 3 && f.ruleStats(1).hits == 1);
		}
		re_set_step_budget(5000);
		f.resetStats();
		CHECK(f.budgetAborts() == 0);
	}
}

/* ---------------------------------------------------------------- stash */

TEST(evalStash, "FILT-CORE-030", "Verdict stash: same packet object only, gone once cleared, consumed once, any verdict")
{
	/* PointerMismatchInvalidatesAStashedVerdict */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^Alice$");
		add(f, r);
		Bytes body = groupText("Alice", "hello");
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, (uint16_t)body.size());
		mesh::Packet other = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, (uint16_t)body.size());
		CHECK(f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, chanOf(f, 0), body.data(), body.size(), 0, NULL, 0) ==
		      FILTER_ACT_DROP);
		uint32_t after = f.ruleStats(0).hits;
		CHECK(forward(f, other, 0) == FILTER_ACT_ALLOW);
		CHECK(forward(f, p, 0) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).hits == after);
	}
	/* UnconsumedVerdictIsClearedByTheNextPacketScan */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^Alice$");
		add(f, r);
		mesh::Packet p;
		CHECK(content(f, p, "Public", "Alice", "hello") == FILTER_ACT_DROP);
		uint32_t after = f.ruleStats(0).hits;
		mesh::Packet adv = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 1, 0);
		CHECK(forward(f, adv, 0) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).hits == after);
	}
	/* BracketingClearsAVerdictThatNeverReachesTheHook */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^Alice$");
		add(f, r);
		mesh::Packet p;
		f.clearContentVerdict();
		CHECK(content(f, p, "Public", "Alice", "hi") == FILTER_ACT_DROP);
		f.clearContentVerdict();
		f.clearContentVerdict();
		forward(f, p, 0);
		f.clearContentVerdict();
		CHECK(f.ruleStats(0).hits == 1);
	}
	/* PairedContentAndPacketStillCountsExactlyOnce */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^Alice$");
		add(f, r);
		mesh::Packet p;
		f.clearContentVerdict();
		CHECK(content(f, p, "Public", "Alice", "hi", 0, 10) == FILTER_ACT_DROP);
		CHECK(forward(f, p, 0, NULL, 10) == FILTER_ACT_DROP);
		f.clearContentVerdict();
		CHECK(f.ruleStats(0).hits == 1);
		CHECK(f.airSavedMs() == 10 && f.airEvaluatedMs() == 10);
	}
	/* SamePointerNewPathAfterACompletedReceiveIsRescanned: path=^10$ */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		setPath(r, FILTER_PATH_FIRST | FILTER_PATH_LAST, { { 0x10 } });
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 10, 1, 1);
		const uint8_t body[] = { 0, 0, 0, 0, TXT_TYPE_PLAIN, 'h', 'i' };
		f.clearContentVerdict();
		contentRaw(f, p, 0, body, sizeof(body));
		CHECK(forward(f, p, 0) == FILTER_ACT_DROP);
		f.clearContentVerdict();
		uint32_t after = f.ruleStats(0).hits;
		p.setPathHashSizeAndCount(1, 1);
		p.path[0] = 0x20;
		f.clearContentVerdict();
		CHECK(forward(f, p, 0) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).hits == after);
	}
	/* StashConsumedOnceNoDoubleHits; StashCarriesAllowVerdict */
	{
		PacketFilter f;
		fixture(f);
		addType(f, FILTER_TYPE_GRP_TXT);
		mesh::Packet p;
		CHECK(content(f, p, "Public", "Alice", "hi") == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 1);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 1);
		/* consumed: the next check of the same packet scans again */
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 2);

		PacketFilter g;
		fixture(g);
		addType(g, FILTER_TYPE_ADVERT);
		CHECK(content(g, p, "Public", "Alice", "hi") == FILTER_ACT_ALLOW);
		CHECK(g.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(g.ruleStats(0).hits == 0);
	}
	/* DropVerdictStashLingers */
	if (fits("DropVerdictStashLingers", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^Alice");
		add(f, r);
		addType(f, FILTER_TYPE_ADVERT);
		mesh::Packet a;
		CHECK(content(f, a, "Public", "Alice", "hi") == FILTER_ACT_DROP);
		mesh::Packet adv = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 1, 2);
		CHECK(f.checkPacket(&adv, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(1).hits == 1);
	}
	/* StashStaleByPointerAndHash. The reference also compares the packet's hash; here a packet object reused for
	 * another packet is told apart by clearContentVerdict(), which the repeater calls before each reception. */
	if (fits("StashStaleByPointerAndHash", 2, 2)) {
		PacketFilter f;
		fixture(f);
		FilterRule c = R();
		setChans(f, c, { "#foo" });
		strcpy(c.sender, "^Alice$");
		c.action = FILTER_ACT_FORWARD;
		add(f, c);
		FilterRule h = R();
		h.chan_hash = 0xAA;
		h.chan_flags = FILTER_CHANFLG_HASH_SET;
		add(f, h);
		mesh::Packet a, b;
		CHECK(content(f, a, "#foo", "Alice", "hi") == FILTER_ACT_FORWARD);
		CHECK(f.ruleStats(0).hits == 1);
		b = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20);
		b.payload[0] = 0xAA;
		CHECK(f.checkPacket(&b, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(1).hits == 1);
		CHECK(content(f, a, "#foo", "Alice", "hi") == FILTER_ACT_FORWARD);
		CHECK(f.checkPacket(&a, 123456789, NULL, 0) == FILTER_ACT_FORWARD);
		CHECK(f.ruleStats(1).hits == 1);
		CHECK(content(f, a, "#foo", "Alice", "hi") == FILTER_ACT_FORWARD);
		a.payload[0] = 0xAA;
		f.clearContentVerdict();
		CHECK(f.checkPacket(&a, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(1).hits == 2);
	}
	/* StashClearedOnNewSequence */
	if (fits("StashClearedOnNewSequence", 2, 2)) {
		PacketFilter f;
		fixture(f);
		FilterRule a0 = R();
		setChans(f, a0, { "#foo" });
		strcpy(a0.sender, "^Alice$");
		a0.action = FILTER_ACT_FORWARD;
		add(f, a0);
		FilterRule a1 = R();
		setChans(f, a1, { "#foo" });
		add(f, a1);
		mesh::Packet a, b;
		CHECK(content(f, a, "#foo", "Alice", "hi") == FILTER_ACT_FORWARD);
		CHECK(content(f, b, "#foo", "Bob", "hi") == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&b, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(content(f, a, "#foo", "Bob", "hi") == FILTER_ACT_DROP);
		CHECK(content(f, b, "#foo", "Alice", "hi") == FILTER_ACT_FORWARD);
		CHECK(f.checkPacket(&b, 0, NULL, 0) == FILTER_ACT_FORWARD);
		CHECK(f.ruleStats(0).hits == 2 && f.ruleStats(1).hits == 2);
	}
	/* checkContent with no rules, filter off, or a non-group type stashes nothing (and drops a stash) */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^Alice$");
		add(f, r);
		mesh::Packet p;
		CHECK(content(f, p, "Public", "Alice", "hi") == FILTER_ACT_DROP);
		CHECK(contentRaw(f, p, 0, NULL, 0, PAYLOAD_TYPE_ADVERT) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);   /* rescanned: sender rule deferred */
		CHECK(f.ruleStats(0).hits == 1);
	}
}

TEST(evalStashMutations, "FILT-CORE-031", "Every config change drops the stash; counters, cache and save do not")
{
	/* EnableToggleInvalidatesAStashedVerdict, RuleMutationInvalidatesAStashedVerdict,
	 * ReloadInvalidatesAStashedVerdict, extended to every mutator: after each config change the stashed
	 * verdict is not served and the packet is rescanned. */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^Alice$");
		add(f, r);
		mesh::Packet p;
		CHECK(content(f, p, "Public", "Alice", "hi") == FILTER_ACT_DROP);
		uint32_t after = f.ruleStats(0).hits;
		f.setEnabled(false);
		f.setEnabled(true);
		CHECK(forward(f, p, 0) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).hits == after);

		CHECK(content(f, p, "Public", "Alice", "hi") == FILTER_ACT_DROP);
		f.delRule(0);
		CHECK(forward(f, p, 0) == FILTER_ACT_ALLOW);

		add(f, r);
		const std::vector<uint8_t> saved_on = saveBytes(f);
		CHECK(content(f, p, "Public", "Alice", "hi") == FILTER_ACT_DROP);
		CHECK(loadBytes(f, saved_on) == FilterLoadResult::Loaded && f.isEnabled());
		CHECK(forward(f, p, 0) == FILTER_ACT_ALLOW);   /* rescanned: the sender rule is deferred */
		CHECK(content(f, p, "Public", "Alice", "hi") == FILTER_ACT_DROP);
		const std::vector<uint8_t> nothing;
		MemReader none(nothing);
		CHECK(f.load(none) == FilterLoadResult::Damaged);
		/* the empty state a damaged file loads is off here (PARITY #13): this ALLOW holds with or without
		 * the stash, which the reload above shows is dropped */
		CHECK(forward(f, p, 0) == FILTER_ACT_ALLOW);
		CHECK(!f.isEnabled());
	}
	enum Op {
		OP_SET_ENABLED_SAME, OP_TOGGLE, OP_ADD_RULE, OP_UPDATE, OP_DEL_OTHER, OP_MOVE, OP_CLEAR, OP_ADD_CHAN,
		OP_DEL_CHAN, OP_RATELIMIT, OP_ENABLE_ALL, OP_LOAD, OP_RESET_EMPTY,
		/* not config changes: the stash survives */
		OP_RESET_STATS, OP_CLEAR_CACHE, OP_SAVE, OP_TAKE_EDITED, OP_MARK_SAVED, OP_SEARCH, OP_COUNT
	};
	for (int op = 0; op < OP_COUNT; op++) {
		/* the ops on the spare rule or channel need it stored; an add needs a free slot */
		const bool on_rule = op == OP_ADD_RULE || op == OP_UPDATE || op == OP_DEL_OTHER || op == OP_MOVE;
		const bool on_chan = op == OP_ADD_CHAN || op == OP_DEL_CHAN;
		if (on_rule && !fits("stash mutator on a second rule", 2, 1)) continue;
		if (on_chan && !fits("stash mutator on a second channel", 1, 2)) continue;
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^Alice$");
		add(f, r);
		FilterRule spare = R();
		spare.type_mask = FILTER_TYPE_ADVERT;
		if (FILTER_MAX_RULES > 2 || (FILTER_MAX_RULES == 2 && op != OP_ADD_RULE)) add(f, spare);
		const bool chan_spare = FILTER_MAX_CHANNELS > 2 || (FILTER_MAX_CHANNELS == 2 && op != OP_ADD_CHAN);
		if (chan_spare) CHECK(f.addChannel("#spare", NULL) == 1);
		mesh::Packet p;
		CHECK(content(f, p, "Public", "Alice", "hi") == FILTER_ACT_DROP);
		std::vector<uint8_t> saved = saveBytes(f);
		mesh::GroupChannel dest[4];
		switch (op) {
		case OP_SET_ENABLED_SAME: f.setEnabled(true); break;
		case OP_TOGGLE: f.setEnabled(false); f.setEnabled(true); break;
		case OP_ADD_RULE: f.addRule(); break;
		case OP_UPDATE: CHECK(f.updateRule(1, f.rule(1))); break;
		case OP_DEL_OTHER: f.delRule(1); break;
		case OP_MOVE: f.moveRule(1, 0); break;
		case OP_CLEAR: f.clearRules(); break;
		case OP_ADD_CHAN: CHECK(f.addChannel("#more", NULL) == (chan_spare ? 2 : 1)); break;
		case OP_DEL_CHAN: f.delChannel(1); break;
		case OP_RATELIMIT: f.setAdvertRatelimit(f.advertRatelimit()); break;
		case OP_ENABLE_ALL: f.enableAllRules(); break;
		case OP_LOAD: CHECK(loadBytes(f, saved) == FilterLoadResult::Loaded); break;
		case OP_RESET_EMPTY: f.resetEmpty(); break;
		case OP_RESET_STATS: f.resetStats(); break;
		case OP_CLEAR_CACHE: f.clearAdvertCache(); break;
		case OP_SAVE: saveBytes(f); break;
		case OP_TAKE_EDITED: f.takeEdited(); break;
		case OP_MARK_SAVED: f.markSaved(); break;
		case OP_SEARCH: f.searchChannelsByHash(&f.channel(0).hash, dest, 4); break;
		}
		/* a served DROP stash bills no evaluated airtime (checkContent did); a rescan bills it. resetEmpty()
		 * leaves the filter off (PARITY #13), so nothing is judged or billed and whether it dropped the stash
		 * does not show here; OP_LOAD (load() starts with resetEmpty()) shows that it does. */
		const bool survives = op >= OP_RESET_STATS;
		const bool off = op == OP_RESET_EMPTY;
		const uint64_t before = f.airEvaluatedMs();
		const uint8_t v = f.checkPacket(&p, 0, NULL, 7);
		CHECK(f.airEvaluatedMs() - before == (survives || off ? 0u : 7u));
		if (survives) CHECK(v == FILTER_ACT_DROP);
		if (off) CHECK(v == FILTER_ACT_ALLOW && !f.isEnabled());
	}
}

/* ---------------------------------------------------------------- single pass, forward, move */

TEST(evalSinglePass, "FILT-CORE-032", "One ordered list across both phases: forward is terminal, packet rules pre-empt content rules")
{
	/* ForwardTerminalBeforeDrop */
	if (fits("ForwardTerminalBeforeDrop", 2, 2)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		setChans(f, a, { "#foo" });
		strcpy(a.sender, "^Alice$");
		a.action = FILTER_ACT_FORWARD;
		add(f, a);
		FilterRule b = R();
		setChans(f, b, { "#foo" });
		add(f, b);
		mesh::Packet p;
		CHECK(content(f, p, "#foo", "Alice", "hi") == FILTER_ACT_FORWARD);
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(1).hits == 0);
		CHECK(content(f, p, "#foo", "Bob", "hi") == FILTER_ACT_DROP);
		CHECK(f.ruleStats(1).hits == 1);
		/* DisabledForwardRuleSkipped */
		FilterRule off = f.rule(0);
		off.enabled = false;
		CHECK(f.updateRule(0, off));
		CHECK(content(f, p, "#foo", "Alice", "hi") == FILTER_ACT_DROP);
		/* MoveChangesVerdicts */
		off.enabled = true;
		CHECK(f.updateRule(0, off));
		CHECK(content(f, p, "#foo", "Alice", "hi") == FILTER_ACT_FORWARD);
		f.moveRule(0, 1);
		CHECK(content(f, p, "#foo", "Alice", "hi") == FILTER_ACT_DROP);
	}
	/* DropBeforeForwardDropsEvenAlice */
	if (fits("DropBeforeForwardDropsEvenAlice", 2, 2)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		setChans(f, a, { "#foo" });
		add(f, a);
		FilterRule b = R();
		setChans(f, b, { "#foo" });
		strcpy(b.sender, "^Alice$");
		b.action = FILTER_ACT_FORWARD;
		add(f, b);
		mesh::Packet p;
		CHECK(content(f, p, "#foo", "Alice", "hi") == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(1).hits == 0);
	}
	/* ForwardShieldsPacketLevelRules */
	if (fits("ForwardShieldsPacketLevelRules", 2, 2)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		setChans(f, a, { "#foo" });
		strcpy(a.sender, "^Alice$");
		a.action = FILTER_ACT_FORWARD;
		add(f, a);
		addType(f, FILTER_TYPE_GRP_TXT);
		mesh::Packet p;
		CHECK(content(f, p, "#foo", "Alice", "hi") == FILTER_ACT_FORWARD);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_FORWARD);
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(1).hits == 0);
	}
	/* PacketRuleBeforeContentRulePreempts */
	if (fits("PacketRuleBeforeContentRulePreempts", 2, 1)) {
		PacketFilter f;
		fixture(f);
		addType(f, FILTER_TYPE_GRP_TXT);
		FilterRule b = R();
		strcpy(b.sender, "^Alice");
		b.action = FILTER_ACT_FORWARD;
		add(f, b);
		mesh::Packet p;
		CHECK(content(f, p, "Public", "Alice", "hi") == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(1).hits == 0);
	}
	/* FirstMatchWinsMixedList */
	if (fits("FirstMatchWinsMixedList", 3, 1)) {
		PacketFilter f;
		fixture(f);
		addType(f, FILTER_TYPE_ADVERT);
		FilterRule b = R();
		strcpy(b.sender, "^Alice");
		b.action = FILTER_ACT_FORWARD;
		add(f, b);
		addType(f, FILTER_TYPE_GRP_TXT);
		mesh::Packet p;
		CHECK(content(f, p, "Public", "Alice", "hi") == FILTER_ACT_FORWARD);
		CHECK(f.ruleStats(0).hits == 0 && f.ruleStats(1).hits == 1 && f.ruleStats(2).hits == 0);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_FORWARD);
	}
	/* ProbeBeforeDropCountsWhatDropWouldCatch */
	if (fits("ProbeBeforeDropCountsWhatDropWouldCatch", 2, 2)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		setChans(f, a, { "#foo" });
		a.action = FILTER_ACT_FORWARD;
		add(f, a);
		FilterRule b = R();
		setChans(f, b, { "#foo" });
		add(f, b);
		mesh::Packet p;
		CHECK(content(f, p, "#foo", "Bob", "hi") == FILTER_ACT_FORWARD);
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(1).hits == 0);
		f.delRule(0);
		CHECK(content(f, p, "#foo", "Bob", "hi") == FILTER_ACT_DROP);
	}
	/* TrailingCatchAllProbeCountsOnlyUnmatched */
	if (fits("TrailingCatchAllProbeCountsOnlyUnmatched", 2, 2)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		setChans(f, a, { "#memes" });
		add(f, a);
		addType(f, FILTER_TYPE_GRP_TXT, FILTER_ACT_FORWARD);
		mesh::Packet p;
		CHECK(content(f, p, "#memes", "Bob", "hi") == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(1).hits == 0);
		CHECK(content(f, p, "Public", "Alice", "hi") == FILTER_ACT_FORWARD);
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(1).hits == 1);
	}
	/* DisabledFilterForwardMoot */
	if (fits("DisabledFilterForwardMoot", 2, 2)) {
		PacketFilter f;
		fixture(f);
		f.setEnabled(false);
		FilterRule a = R();
		setChans(f, a, { "#foo" });
		strcpy(a.sender, "^Alice$");
		a.action = FILTER_ACT_FORWARD;
		add(f, a);
		addType(f, FILTER_TYPE_GRP_TXT);
		mesh::Packet p;
		CHECK(content(f, p, "#foo", "Alice", "hi") == FILTER_ACT_ALLOW);
		f.setEnabled(true);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(1).hits == 1);
	}
	/* PacketOnlyForwardOnAdvertAndDirect */
	if (fits("PacketOnlyForwardOnAdvertAndDirect", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		a.type_mask = FILTER_TYPE_ADVERT;
		a.route_mask = FILTER_ROUTE_FLOOD;
		a.action = FILTER_ACT_FORWARD;
		add(f, a);
		FilterRule b = R();
		b.route_mask = FILTER_ROUTE_DIRECT;
		b.action = FILTER_ACT_FORWARD;
		add(f, b);
		mesh::Packet adv = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 1, 2);
		CHECK(f.checkPacket(&adv, 1000, NULL, 0) == FILTER_ACT_FORWARD);
		CHECK(f.ruleStats(0).hits == 1);
		mesh::Packet d = pkt(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_TXT_MSG, 10);
		CHECK(f.checkPacket(&d, 1000, NULL, 0) == FILTER_ACT_FORWARD);
		CHECK(f.ruleStats(1).hits == 1);
	}
}

TEST(evalRuleList, "FILT-CORE-033", "addRule defaults and capacity, delete and move shift rules with their counters")
{
	/* AddRuleDefaultsAndCapacity */
	{
		PacketFilter f;
		fixture(f);
		for (int i = 0; i < FILTER_MAX_RULES; i++) {
			CHECK(f.addRule() == i);
			CHECK(f.rule(i).enabled && f.rule(i).action == FILTER_ACT_DROP);
			CHECK(!filterRuleIsDeferred(f.rule(i)));
		}
		CHECK(f.numRules() == FILTER_MAX_RULES);
		f.takeEdited();
		CHECK(f.addRule() == -1);
		CHECK(!f.takeEdited());
	}
	/* DelRuleShiftsLaterRules */
	if (fits("DelRuleShiftsLaterRules", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		a.hops = exact(11);
		add(f, a);
		FilterRule b = R();
		b.hops = exact(22);
		add(f, b);
		f.delRule(0);
		CHECK(f.numRules() == 1 && f.rule(0).hops.lo == 22);
	}
	/* ClearRulesKeepsChannels */
	if (fits("ClearRulesKeepsChannels", 1, 2)) {
		PacketFilter f;
		fixture(f);
		CHECK(f.addChannel("#keepme", NULL) >= 0);
		f.addRule();
		f.clearRules();
		CHECK(f.numRules() == 0 && f.indexOfChannel("#keepme") >= 0);
	}
	/* MoveForwardAndBackward */
	if (fits("MoveForwardAndBackward", 3, 1)) {
		PacketFilter f;
		fixture(f);
		const int v[] = { 11, 22, 33 };
		for (int x : v) {
			FilterRule r = R();
			r.hops = exact(x);
			add(f, r);
		}
		f.moveRule(0, 2);
		CHECK(f.rule(0).hops.lo == 22 && f.rule(1).hops.lo == 33 && f.rule(2).hops.lo == 11);
		f.moveRule(2, 0);
		CHECK(f.rule(0).hops.lo == 11 && f.rule(1).hops.lo == 22 && f.rule(2).hops.lo == 33);
	}
	/* MoveRejects (engine part): out-of-range or same index changes nothing and is not an edit */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.hops = exact(1);
		add(f, r);
		f.takeEdited();
		const int bad[][2] = { { 0, 0 }, { 0, 1 }, { 1, 0 }, { -1, 0 }, { 0, -1 }, { 0, 99999 } };
		for (auto b : bad) f.moveRule(b[0], b[1]);
		f.delRule(1);
		f.delRule(-1);
		CHECK(!f.takeEdited());
		CHECK(f.numRules() == 1 && f.rule(0).hops.lo == 1);
		CHECK(!f.updateRule(1, r) && !f.updateRule(-1, r));
	}
	/* MoveCarriesHits */
	if (fits("MoveCarriesHits", 2, 1)) {
		PacketFilter f;
		fixture(f);
		addType(f, FILTER_TYPE_ADVERT);
		addType(f, FILTER_TYPE_GRP_TXT);
		mesh::Packet adv = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
		f.checkPacket(&adv, 0, NULL, 0);
		CHECK(f.ruleStats(0).hits == 1);
		f.moveRule(0, 1);
		CHECK(f.ruleStats(1).hits == 1 && f.ruleStats(0).hits == 0);
		f.resetStats();
		CHECK(f.ruleStats(0).hits == 0 && f.ruleStats(1).hits == 0);
	}
	/* updateRule keeps counters and throttle state; refuses a rule the matcher cannot walk */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.type_mask = FILTER_TYPE_ADVERT;
		r.throttle = 60;
		add(f, r);
		mesh::Packet adv = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT);
		CHECK(f.checkPacket(&adv, 0, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&adv, 1000, NULL, 0) == FILTER_ACT_DROP);
		r.action = FILTER_ACT_FORWARD;
		CHECK(f.updateRule(0, r));
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(0).throttle_pass == 1);
		CHECK(f.checkPacket(&adv, 2000, NULL, 0) == FILTER_ACT_FORWARD);   /* window kept */
		FilterRule bad = r;
		bad.path.count = FILTER_PATH_SLOTS + 1;
		CHECK(!f.updateRule(0, bad));
		bad = r;
		memset(bad.text, 'x', sizeof(bad.text));
		CHECK(!f.updateRule(0, bad));
		CHECK(f.rule(0).action == FILTER_ACT_FORWARD && f.rule(0).path.count == 0 && f.rule(0).text[0] == 0);

		/* replaceRule refuses the same, and then changes nothing; else the counters and the window start over */
		f.takeEdited();
		CHECK(!f.replaceRule(0, bad) && !f.replaceRule(1, r) && !f.replaceRule(-1, r) && !f.takeEdited());
		CHECK(f.rule(0).action == FILTER_ACT_FORWARD && f.ruleStats(0).hits == 2);
		CHECK(f.replaceRule(0, r) && f.takeEdited());
		CHECK(f.ruleStats(0).hits == 0 && f.ruleStats(0).throttle_pass == 0);
		CHECK(f.checkPacket(&adv, 3000, NULL, 0) == FILTER_ACT_ALLOW && f.ruleStats(0).throttle_pass == 1);
	}
}

/* ---------------------------------------------------------------- airtime */

static const uint8_t AIR_KEY[4] = { 0x55, 0x66, 0x77, 0x88 };
static const uint32_t EST_AIR = 337;

TEST(evalAirtime, "FILT-CORE-034", "Airtime: drops bill saved, every scanned packet bills evaluated exactly once")
{
	/* AirSavedBillsRuleDrops */
	{
		PacketFilter f;
		fixture(f);
		addType(f, FILTER_TYPE_ADVERT);
		mesh::Packet adv = advert(AIR_KEY);
		CHECK(f.checkPacket(&adv, 0, NULL, EST_AIR) == FILTER_ACT_DROP);
		CHECK(f.airSavedMs() == EST_AIR && f.ruleStats(0).air_ms == EST_AIR);
		mesh::Packet adv2 = advert(AIR_KEY);
		adv2.payload[0] = 0x99;
		CHECK(f.checkPacket(&adv2, 0, NULL, EST_AIR) == FILTER_ACT_DROP);
		CHECK(f.airSavedMs() == 2 * EST_AIR && f.ruleStats(0).air_ms == 2 * EST_AIR);
	}
	/* AirSavedBillsContentDrops */
	{
		PacketFilter f;
		fixture(f);
		/* "#t", or Public where the store holds only Public */
		const char *t = FILTER_MAX_CHANNELS >= 2 ? "#t" : "Public";
		if (FILTER_MAX_CHANNELS >= 2) CHECK(f.addChannel("#t", NULL) == 1);
		FilterRule r = R();
		setChans(f, r, { t });
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20);
		CHECK(f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, chanOf(f, idxOf(f, t)), NULL, 0, 0, NULL, EST_AIR) ==
		      FILTER_ACT_DROP);
		CHECK(f.airSavedMs() == EST_AIR && f.ruleStats(0).air_ms == EST_AIR);
		CHECK(f.checkPacket(&p, 0, NULL, EST_AIR) == FILTER_ACT_DROP);
		CHECK(f.airSavedMs() == EST_AIR && f.airEvaluatedMs() == EST_AIR);
	}
	/* AirSavedNotBilledForForwardAllowLimiterPass */
	{
		PacketFilter f;
		fixture(f);
		addType(f, FILTER_TYPE_ADVERT, FILTER_ACT_FORWARD);
		mesh::Packet adv = advert(AIR_KEY);
		CHECK(f.checkPacket(&adv, 0, NULL, EST_AIR) == FILTER_ACT_FORWARD);
		CHECK(f.airSavedMs() == 0 && f.ruleStats(0).air_ms == 0);
		f.clearRules();
		CHECK(f.checkPacket(&adv, 0, NULL, EST_AIR) == FILTER_ACT_ALLOW);
		CHECK(f.airSavedMs() == 0);
		f.setAdvertRatelimit(1);
		CHECK(forward(f, adv, 0, NULL, EST_AIR) == FILTER_ACT_ALLOW);
		CHECK(f.airSavedMs() == 0);
		CHECK(forward(f, adv, 0, NULL, EST_AIR) == FILTER_ACT_DROP);
		CHECK(f.airSavedMs() == EST_AIR);
		CHECK(f.airEvaluatedMs() == 4 * EST_AIR);
		CHECK(f.airSavedPercent() == 25);
		CHECK(f.checkPacket(&adv, 72 * 60000, NULL, EST_AIR) == FILTER_ACT_ALLOW);   /* the window is over */
		CHECK(f.airSavedMs() == EST_AIR);
	}
	/* AirSavedPercentageWeightsAirtimeAndRounds */
	{
		PacketFilter f;
		fixture(f);
		CHECK(f.airSavedPercent() == 0);
		mesh::Packet adv = advert(AIR_KEY);
		f.checkPacket(&adv, 0, NULL, 1800);
		CHECK(f.airSavedPercent() == 0);
		addType(f, FILTER_TYPE_ADVERT);
		f.checkPacket(&adv, 0, NULL, 1000);
		CHECK(f.airEvaluatedMs() == 2800 && f.airSavedPercent() == 36);
		f.checkPacket(&adv, 0, NULL, 0);
		CHECK(f.airSavedPercent() == 36);
		f.setEnabled(false);
		f.checkPacket(&adv, 0, NULL, 1000);
		CHECK(f.airEvaluatedMs() == 2800);
		f.resetStats();
		CHECK(f.airEvaluatedMs() == 0 && f.airSavedPercent() == 0);
	}
	/* AirSavedPercentageUsesWideCounters */
	{
		PacketFilter f;
		fixture(f);
		mesh::Packet adv = advert(AIR_KEY);
		f.checkPacket(&adv, 0, NULL, UINT32_MAX);
		addType(f, FILTER_TYPE_ADVERT);
		f.checkPacket(&adv, 0, NULL, UINT32_MAX);
		f.checkPacket(&adv, 0, NULL, UINT32_MAX);
		CHECK(f.airSavedMs() == (uint64_t)UINT32_MAX * 2);
		CHECK(f.airEvaluatedMs() == (uint64_t)UINT32_MAX * 3);
		CHECK(f.ruleStats(0).air_ms == (uint64_t)UINT32_MAX * 2);
		CHECK(f.airSavedPercent() == 67);
		CHECK(f.airSavedMs() / 1000 == 8589934);
	}
	/* AirSavedPercentageCountsContentOnce */
	{
		PacketFilter f;
		fixture(f);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
		mesh::GroupChannel ch;
		memset(&ch, 0, sizeof(ch));
		f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, ch, NULL, 0, 0, NULL, EST_AIR);
		CHECK(f.airEvaluatedMs() == 0);
		f.checkPacket(&p, 0, NULL, EST_AIR);
		CHECK(f.airEvaluatedMs() == EST_AIR);
		FilterRule fw = R();
		fw.action = FILTER_ACT_FORWARD;
		add(f, fw);
		f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, ch, NULL, 0, 0, NULL, EST_AIR);
		f.checkPacket(&p, 0, NULL, EST_AIR);
		CHECK(f.airEvaluatedMs() == 2 * EST_AIR);
		f.clearRules();
		add(f, R());
		f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, ch, NULL, 0, 0, NULL, EST_AIR);
		CHECK(f.airEvaluatedMs() == 3 * EST_AIR);
		f.checkPacket(&p, 0, NULL, EST_AIR);
		CHECK(f.airEvaluatedMs() == 3 * EST_AIR);
		CHECK(f.airSavedPercent() == 33);
		f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, ch, NULL, 0, 0, NULL, EST_AIR);
		f.resetStats();
		f.checkPacket(&p, 0, NULL, EST_AIR);
		CHECK(f.airEvaluatedMs() == 0);
	}
	/* AirSavedPercentageIgnoresStaleContentVerdicts */
	{
		PacketFilter f;
		fixture(f);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 1);
		mesh::GroupChannel ch;
		memset(&ch, 0, sizeof(ch));
		add(f, R());
		f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, ch, NULL, 0, 0, NULL, EST_AIR);
		p.payload[0] ^= 1;   /* the object holds another packet: a new reception */
		f.clearContentVerdict();
		f.checkPacket(&p, 0, NULL, EST_AIR);
		CHECK(f.airEvaluatedMs() == 2 * EST_AIR);
		f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, ch, NULL, 0, 0, NULL, EST_AIR);
		mesh::Packet other = p;
		f.checkPacket(&other, 0, NULL, EST_AIR);
		CHECK(f.airEvaluatedMs() == 4 * EST_AIR);
		CHECK(f.airSavedPercent() == 100);
	}
	/* a failed prob roll and a throttle slip-past bill nothing saved; the packet is still evaluated */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.throttle = 60;
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ACK, 8);
		CHECK(f.checkPacket(&p, 0, NULL, EST_AIR) == FILTER_ACT_ALLOW);
		CHECK(f.airSavedMs() == 0 && f.airEvaluatedMs() == EST_AIR && f.ruleStats(0).air_ms == 0);
		CHECK(f.checkPacket(&p, 1, NULL, EST_AIR) == FILTER_ACT_DROP);
		CHECK(f.airSavedMs() == EST_AIR && f.airEvaluatedMs() == 2 * EST_AIR);
		f.clearRules();
		r.throttle = 0;
		r.prob = 1;
		add(f, r);
		uint64_t saved = 0;
		for (int i = 0; i < 50; i++) {
			mesh::Packet q = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ACK, 8);
			q.payload[0] = (uint8_t)i;
			if (f.checkPacket(&q, 0, NULL, EST_AIR) == FILTER_ACT_DROP) saved += EST_AIR;
		}
		CHECK(f.airSavedMs() == EST_AIR + saved && f.ruleStats(0).air_ms == saved);
		CHECK(f.airEvaluatedMs() == 52 * EST_AIR);
	}
	/* AirSavedRamOnly (counters part); ResetStatsClearsCounters */
	{
		PacketFilter f;
		fixture(f);
		addType(f, FILTER_TYPE_ADVERT);
		mesh::Packet adv = advert(AIR_KEY);
		CHECK(f.checkPacket(&adv, 0, NULL, EST_AIR) == FILTER_ACT_DROP);
		f.takeEdited();
		f.resetStats();
		CHECK(!f.takeEdited());   /* not an edit */
		CHECK(f.airSavedMs() == 0 && f.ruleStats(0).air_ms == 0 && f.ruleStats(0).hits == 0);
		CHECK(f.limiterDrops() == 0);
	}
}

/* ---------------------------------------------------------------- prob= */

static const uint8_t PROB_KEY[4] = { 0x11, 0x22, 0x33, 0x44 };

static mesh::Packet probAdvert(int i)
{
	mesh::Packet p = advert(PROB_KEY);
	p.payload[0] = (uint8_t)i;
	return p;
}

TEST(evalProb, "FILT-CORE-035", "prob=: 100 always decides, the roll is stable per packet, fails fall through, content rolls once")
{
	/* ProbAlwaysDecides */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.type_mask = FILTER_TYPE_ADVERT;
		r.prob = 100;
		add(f, r);
		for (int i = 0; i < 10; i++) {
			mesh::Packet adv = probAdvert(i);
			CHECK(f.checkPacket(&adv, 0, NULL, 0) == FILTER_ACT_DROP);
		}
		CHECK(f.ruleStats(0).hits == 10);
	}
	/* ProbRollStablePerPacket */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.type_mask = FILTER_TYPE_ADVERT;
		r.action = FILTER_ACT_FORWARD;
		r.prob = 50;
		add(f, r);
		for (int i = 0; i < 50; i++) {
			mesh::Packet adv = probAdvert(i);
			uint8_t v1 = f.checkPacket(&adv, 0, NULL, 0);
			uint8_t v2 = f.checkPacket(&adv, 0, NULL, 0);
			CHECK(v1 == v2);
		}
	}
	/* ProbRollDistribution */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.type_mask = FILTER_TYPE_ADVERT;
		r.prob = 50;
		add(f, r);
		uint32_t drops = 0;
		for (int i = 0; i < 200; i++) {
			mesh::Packet adv = probAdvert(i);
			if (f.checkPacket(&adv, 0, NULL, 0) == FILTER_ACT_DROP) drops++;
		}
		CHECK(drops >= 80 && drops <= 120);
		CHECK(f.ruleStats(0).hits == drops);
	}
	/* ProbFailFallsThroughToLaterRule */
	if (fits("ProbFailFallsThroughToLaterRule", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.type_mask = FILTER_TYPE_ADVERT;
		r.prob = 1;
		add(f, r);
		addType(f, FILTER_TYPE_ADVERT);
		for (int i = 0; i < 200; i++) {
			mesh::Packet adv = probAdvert(i);
			CHECK(f.checkPacket(&adv, 0, NULL, 0) == FILTER_ACT_DROP);
		}
		CHECK(f.ruleStats(0).hits <= 20 && f.ruleStats(1).hits >= 180);
		CHECK(f.ruleStats(0).hits + f.ruleStats(1).hits == 200);
	}
	/* ProbContentPathRollsOnce */
	{
		PacketFilter f;
		fixture(f);
		/* "#t", or Public where the store holds only Public */
		const char *t = FILTER_MAX_CHANNELS >= 2 ? "#t" : "Public";
		if (FILTER_MAX_CHANNELS >= 2) CHECK(f.addChannel("#t", NULL) == 1);
		FilterRule r = R();
		setChans(f, r, { t });
		r.prob = 50;
		add(f, r);
		for (int i = 0; i < 20; i++) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 20);
			p.payload[0] = (uint8_t)i;
			uint32_t before = f.ruleStats(0).hits;
			uint8_t v = f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, chanOf(f, idxOf(f, t)), NULL, 0, 0, NULL, 0);
			CHECK(f.checkPacket(&p, 0, NULL, 0) == v);
			CHECK(f.ruleStats(0).hits - before == (v == FILTER_ACT_DROP ? 1u : 0u));
		}
	}
	/* distribution over many packets: each prob value decides close to its share */
	{
		const uint8_t probs[] = { 1, 10, 25, 50, 75, 99 };
		for (uint8_t prob : probs) {
			PacketFilter f;
			fixture(f);
			FilterRule r = R();
			r.prob = prob;
			add(f, r);
			const int n = 4000;
			int drops = 0;
			for (int i = 0; i < n; i++) {
				mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA, 8);
				for (int k = 0; k < 4; k++) p.payload[k] = (uint8_t)(i >> (8 * k));
				if (f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_DROP) drops++;
			}
			/* binomial: 5 standard deviations either side of n * prob / 100 */
			double mean = n * prob / 100.0;
			double sd = sqrt(mean * (1 - prob / 100.0));
			CHECK(drops >= mean - 5 * sd - 1 && drops <= mean + 5 * sd + 1);
		}
	}
	/* editing a prob rule re-rolls it (the salt is the rule's bytes); an identical rule rolls identically */
	{
		/* the three rules as stored: in one list when it holds three, else each in a list of its own */
		FilterRule stored[3];
		FilterRule r = R();
		r.prob = 50;
		if (fits("three prob= rules in one list", 3, 1)) {
			PacketFilter f;
			fixture(f);
			add(f, r);
			add(f, r);
			r.text[20] = 'q';   /* stale byte after the NUL: same predicates, other salt */
			f.addRule();
			CHECK(f.updateRule(2, r));
			for (int k = 0; k < 3; k++) stored[k] = f.rule(k);
		} else {
			for (int k = 0; k < 3; k++) {
				if (k == 2) r.text[20] = 'q';
				PacketFilter s;
				fixture(s);
				add(s, r);
				stored[k] = s.rule(0);
			}
		}
		int differ01 = 0, differ02 = 0;
		for (int i = 0; i < 200; i++) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 8);
			p.payload[0] = (uint8_t)i;
			p.payload[1] = (uint8_t)(i >> 8);
			uint8_t v[3];
			for (int k = 0; k < 3; k++) {
				PacketFilter one;
				fixture(one);
				add(one, stored[k]);
				v[k] = one.checkPacket(&p, 0, NULL, 0);
			}
			differ01 += v[0] != v[1];
			differ02 += v[0] != v[2];
		}
		CHECK(differ01 == 0 && differ02 > 50);
	}
}

/* Reference golden (see core_codec_tests.cpp for the build): the generator's packet i. */
static mesh::Packet goldenPacket(int i, int type_override = -1)
{
	mesh::Packet p;
	clearPacket(p);
	uint8_t type = type_override >= 0 ? (uint8_t)type_override : (uint8_t)(i % 16);
	uint8_t route = (uint8_t)((i / 16) % 4);
	p.header = (uint8_t)((route & PH_ROUTE_MASK) | ((type & PH_TYPE_MASK) << PH_TYPE_SHIFT));
	uint8_t hsz = (uint8_t)(1 + (i % 3));
	uint8_t cnt = (uint8_t)((i * 5) % (MAX_PATH_SIZE / hsz + 1));
	p.setPathHashSizeAndCount(hsz, cnt);
	for (int j = 0; j < MAX_PATH_SIZE; j++) p.path[j] = (uint8_t)(i * 13 + j * 3);
	p.payload_len = (uint16_t)(1 + (i * 37) % MAX_PACKET_PAYLOAD);
	for (int j = 0; j < MAX_PACKET_PAYLOAD; j++) p.payload[j] = (uint8_t)(i * 31 + j * 7 + (i >> 3));
	p._snr = (int8_t)((i * 11) % 256 - 128);
	return p;
}

static void hexTo(uint8_t *dst, size_t n, const char *hex)
{
	CHECK(strlen(hex) == 2 * n);
	for (size_t i = 0; i < n; i++) {
		unsigned v = 0;
		for (int k = 0; k < 2; k++) {
			char c = hex[2 * i + k];
			v = v * 16 + (unsigned)(c <= '9' ? c - '0' : c - 'a' + 10);
		}
		dst[i] = (uint8_t)v;
	}
}

/*
 * Golden prob verdicts from the reference (commit and build as in core_codec_tests.cpp): a fresh node,
 * `filter clear`, one rule from the command shown, then checkPacket(goldenPacket(i), i * 1000 ms, no
 * region) — or for P4 checkContent(goldenPacket(i, GRP_TXT), Public, body "\0\0\0\0\0a: b") — for each i.
 * P2 is all TRACE packets: the roll hashes the path length as upstream's 16-bit field.
 */
/* P1_PROB50: one rule from `filter add prob=50`; verdicts of checkPacket(goldenPacket(i)) */
static const uint32_t P1_PROB50_DIGEST = 0xcf15258eu;
static const uint8_t P1_PROB50_VERDICT[256] = {
	1,1,0,0,1,0,0,1,1,0,0,1,0,1,0,1,0,0,0,0,0,1,0,1,1,1,0,1,1,1,0,1,
	0,1,0,1,1,1,0,0,0,0,1,0,1,1,0,0,0,0,0,1,1,1,0,1,1,1,0,1,0,1,0,0,
	1,0,1,0,0,0,0,1,0,0,0,0,0,0,0,1,1,0,1,1,0,0,1,1,0,1,1,0,0,1,1,1,
	0,0,0,1,1,1,0,0,0,0,0,1,1,1,0,0,0,0,1,0,1,0,0,1,0,0,0,0,1,1,0,1,
	1,0,0,0,1,0,0,0,1,1,1,0,0,0,1,1,0,0,0,0,0,0,0,0,1,0,1,1,1,0,0,1,
	0,1,0,0,0,1,1,1,1,1,1,0,1,1,0,1,1,1,1,0,0,1,1,1,0,0,0,0,1,0,0,0,
	1,0,0,1,0,1,1,1,0,1,0,0,0,0,0,1,1,1,1,1,0,1,0,0,1,1,0,1,0,0,0,0,
	0,0,0,1,1,0,0,0,1,1,0,0,0,0,1,0,0,0,1,1,1,1,1,1,1,1,1,1,0,0,0,1,
};
static void P1_PROB50_r0(FilterRule &r)
{
	memset(&r, 0, sizeof(r));
	r.enabled = true;
	r.action = 1;
	r.type_mask = 0x0000;
	r.route_mask = 0x00;
	r.hops.lo = 0x0000; r.hops.hi = 0x0000; r.hops.flags = 0x00;
	r.len.lo = 0x0000; r.len.hi = 0x0000; r.len.flags = 0x00;
	r.snr.lo = 0x0000; r.snr.hi = 0x0000; r.snr.flags = 0x00;
	hexTo(r.path.bytes[0], 16, "00000000000000000000000000000000");
	hexTo(r.path.len, 4, "00000000");
	r.path.count = 0; r.path.pos = 0;
	r.hash_size_mask = 0x00;
	r.chan_mask = 0x00000000; r.chan_hash = 0x00; r.chan_flags = 0x00;
	hexTo((uint8_t *)r.sender, 32, "0000000000000000000000000000000000000000000000000000000000000000");
	hexTo((uint8_t *)r.text, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
	hexTo((uint8_t *)r.regions, 32, "0000000000000000000000000000000000000000000000000000000000000000");
	r.prob = 50; r.throttle = 0;
}

/* P2_TRACE_PROB30: one rule from `filter add type=trace prob=30`; verdicts of checkPacket(goldenPacket(i, type)) */
static const uint32_t P2_TRACE_PROB30_DIGEST = 0x244991f0u;
static const uint8_t P2_TRACE_PROB30_VERDICT[64] = {
	0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,1,0,0,1,0,1,0,0,1,0,1,0,1,1,0,0,0,
	0,0,1,0,0,0,0,0,1,0,0,0,1,0,0,0,0,1,0,1,0,1,1,0,0,1,1,0,1,0,0,0,
};
static void P2_TRACE_PROB30_r0(FilterRule &r)
{
	memset(&r, 0, sizeof(r));
	r.enabled = true;
	r.action = 1;
	r.type_mask = 0x0200;
	r.route_mask = 0x00;
	r.hops.lo = 0x0000; r.hops.hi = 0x0000; r.hops.flags = 0x00;
	r.len.lo = 0x0000; r.len.hi = 0x0000; r.len.flags = 0x00;
	r.snr.lo = 0x0000; r.snr.hi = 0x0000; r.snr.flags = 0x00;
	hexTo(r.path.bytes[0], 16, "00000000000000000000000000000000");
	hexTo(r.path.len, 4, "00000000");
	r.path.count = 0; r.path.pos = 0;
	r.hash_size_mask = 0x00;
	r.chan_mask = 0x00000000; r.chan_hash = 0x00; r.chan_flags = 0x00;
	hexTo((uint8_t *)r.sender, 32, "0000000000000000000000000000000000000000000000000000000000000000");
	hexTo((uint8_t *)r.text, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
	hexTo((uint8_t *)r.regions, 32, "0000000000000000000000000000000000000000000000000000000000000000");
	r.prob = 30; r.throttle = 0;
}

/* P3_PROB73_HOPS: one rule from `filter add prob=73 hops=[0,*] action=forward`; verdicts of checkPacket(goldenPacket(i)) */
static const uint32_t P3_PROB73_HOPS_DIGEST = 0x33167ff7u;
static const uint8_t P3_PROB73_HOPS_VERDICT[128] = {
	0,2,2,2,2,2,2,2,0,2,2,0,2,2,2,2,2,2,2,2,2,0,2,2,2,2,2,2,2,2,2,2,
	0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
	2,2,2,2,2,0,2,2,2,2,0,0,2,2,0,0,2,0,0,2,0,2,2,0,0,0,2,0,2,0,2,2,
	0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,
};
static void P3_PROB73_HOPS_r0(FilterRule &r)
{
	memset(&r, 0, sizeof(r));
	r.enabled = true;
	r.action = 2;
	r.type_mask = 0x0000;
	r.route_mask = 0x00;
	r.hops.lo = 0x0000; r.hops.hi = 0x0000; r.hops.flags = 0x0b;
	r.len.lo = 0x0000; r.len.hi = 0x0000; r.len.flags = 0x00;
	r.snr.lo = 0x0000; r.snr.hi = 0x0000; r.snr.flags = 0x00;
	hexTo(r.path.bytes[0], 16, "00000000000000000000000000000000");
	hexTo(r.path.len, 4, "00000000");
	r.path.count = 0; r.path.pos = 0;
	r.hash_size_mask = 0x00;
	r.chan_mask = 0x00000000; r.chan_hash = 0x00; r.chan_flags = 0x00;
	hexTo((uint8_t *)r.sender, 32, "0000000000000000000000000000000000000000000000000000000000000000");
	hexTo((uint8_t *)r.text, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
	hexTo((uint8_t *)r.regions, 32, "0000000000000000000000000000000000000000000000000000000000000000");
	r.prob = 73; r.throttle = 0;
}

/* P4_CHAN_PROB50: `filter add chan=Public prob=50`; verdicts of checkContent(goldenPacket(i, GRP_TXT), Public) */
static const uint32_t P4_CHAN_PROB50_DIGEST = 0x24dfa780u;
static const uint8_t P4_CHAN_PROB50_VERDICT[64] = {
	1,0,0,0,0,1,1,1,1,0,0,1,1,1,1,0,1,0,0,0,0,0,0,0,1,1,1,0,1,1,1,0,
	0,1,0,1,0,1,0,1,1,1,0,1,1,1,1,1,0,1,1,0,0,0,1,1,0,0,0,1,0,0,1,1,
};
static void P4_CHAN_PROB50_r0(FilterRule &r)
{
	memset(&r, 0, sizeof(r));
	r.enabled = true;
	r.action = 1;
	r.type_mask = 0x0000;
	r.route_mask = 0x00;
	r.hops.lo = 0x0000; r.hops.hi = 0x0000; r.hops.flags = 0x00;
	r.len.lo = 0x0000; r.len.hi = 0x0000; r.len.flags = 0x00;
	r.snr.lo = 0x0000; r.snr.hi = 0x0000; r.snr.flags = 0x00;
	hexTo(r.path.bytes[0], 16, "00000000000000000000000000000000");
	hexTo(r.path.len, 4, "00000000");
	r.path.count = 0; r.path.pos = 0;
	r.hash_size_mask = 0x00;
	r.chan_mask = 0x00000001; r.chan_hash = 0x00; r.chan_flags = 0x01;
	hexTo((uint8_t *)r.sender, 32, "0000000000000000000000000000000000000000000000000000000000000000");
	hexTo((uint8_t *)r.text, 64, "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000");
	hexTo((uint8_t *)r.regions, 32, "0000000000000000000000000000000000000000000000000000000000000000");
	r.prob = 50; r.throttle = 0;
}

static void checkProbGolden(void (*rule)(FilterRule &), uint32_t digest, const uint8_t *verdicts, int n,
			    int type_override)
{
	FilterRule r;
	rule(r);
	CHECK(filterRuleDigest(r) == digest);
	PacketFilter f;
	fixture(f);
	add(f, r);
	for (int i = 0; i < n; i++) {
		mesh::Packet p = goldenPacket(i, type_override);
		CHECK(f.checkPacket(&p, (uint64_t)i * 1000, NULL, 0) == verdicts[i]);
	}
}

TEST(evalProbGolden, "FILT-CORE-036", "prob= decides exactly the packets the reference decides (golden verdicts)")
{
	checkProbGolden(P1_PROB50_r0, P1_PROB50_DIGEST, P1_PROB50_VERDICT, 256, -1);
	checkProbGolden(P2_TRACE_PROB30_r0, P2_TRACE_PROB30_DIGEST, P2_TRACE_PROB30_VERDICT, 64, PAYLOAD_TYPE_TRACE);
	checkProbGolden(P3_PROB73_HOPS_r0, P3_PROB73_HOPS_DIGEST, P3_PROB73_HOPS_VERDICT, 128, -1);

	FilterRule r;
	P4_CHAN_PROB50_r0(r);
	CHECK(filterRuleDigest(r) == P4_CHAN_PROB50_DIGEST);
	PacketFilter f;
	fixture(f);
	add(f, r);
	const uint8_t body[] = { 0, 0, 0, 0, 0, 'a', ':', ' ', 'b' };
	for (int i = 0; i < 64; i++) {
		mesh::Packet p = goldenPacket(i, PAYLOAD_TYPE_GRP_TXT);
		CHECK(f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, chanOf(f, 0), body, sizeof(body), 0, NULL, 0) ==
		      P4_CHAN_PROB50_VERDICT[i]);
	}

	/* the digest is refreshed by every change: a rule moved, re-masked by a channel delete, or loaded
	 * rolls as a fresh rule with the same bytes */
	if (!fits("digest refresh on move, channel delete and load", 2, 2)) return;
	PacketFilter g;
	fixture(g);
	CHECK(g.addChannel("#x", NULL) == 1);
	FilterRule m;
	P4_CHAN_PROB50_r0(m);
	m.chan_mask = 0x3;   /* Public and #x */
	add(g, m);
	add(g, R());
	g.moveRule(0, 1);
	g.delChannel(1);     /* mask back to Public alone: the golden rule's bytes */
	CHECK(g.rule(1).chan_mask == 0x1);
	std::vector<uint8_t> bytes = saveBytes(g);
	PacketFilter h;
	CHECK(loadBytes(h, bytes) == FilterLoadResult::Loaded);
	h.delRule(0);
	g.delRule(0);
	for (int i = 0; i < 64; i++) {
		mesh::Packet p = goldenPacket(i, PAYLOAD_TYPE_GRP_TXT);
		CHECK(g.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, chanOf(g, 0), body, sizeof(body), 0, NULL, 0) ==
		      P4_CHAN_PROB50_VERDICT[i]);
		CHECK(h.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, chanOf(h, 0), body, sizeof(body), 0, NULL, 0) ==
		      P4_CHAN_PROB50_VERDICT[i]);
	}
}

/* ---------------------------------------------------------------- throttle= */

static const uint32_t THROTTLE_AIR = 250;

/* The reference's throttleMsg(): a group text on channel `name`, its timestamp ts stamped into the packet
 * payload so each ts is a distinct packet. */
static uint8_t throttleMsg(PacketFilter &f, mesh::Packet &p, const char *name, const char *sender, const char *text,
			   uint64_t now, uint32_t air = 0, uint32_t ts = 12345)
{
	Bytes body = groupText(sender, text);
	p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, (uint16_t)body.size());
	memcpy(p.payload, body.data(), body.size());
	memcpy(p.payload, &ts, 4);
	return f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, chanOf(f, idxOf(f, name)), body.data(), body.size(), now,
			      NULL, air);
}

/* The throttle scenarios' channel: "#test", or Public where the store holds only Public. */
static const char *const TCHAN = FILTER_MAX_CHANNELS >= 2 ? "#test" : "Public";

/* chan=<chan> sender=<sender> throttle=<secs> [action] [prob] */
static void addThrottle(PacketFilter &f, const char *chan, const char *sender, uint16_t secs,
			uint8_t action = FILTER_ACT_DROP, uint8_t prob = 0)
{
	FilterRule r = R();
	if (chan) setChans(f, r, { chan });
	if (sender) strcpy(r.sender, sender);
	r.throttle = secs;
	r.action = action;
	r.prob = prob;
	add(f, r);
}

TEST(evalThrottle, "FILT-CORE-037", "throttle=: free first pass, one pass per window, drops do not extend it, per-rule budgets")
{
	/* ThrottlePassesWithinBudgetAndFiresOverRate */
	{
		PacketFilter f;
		fixture(f);
		addThrottle(f, TCHAN, "^bob", 60);
		mesh::Packet p;
		CHECK(throttleMsg(f, p, TCHAN, "bob", "hi", 0, THROTTLE_AIR) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).throttle_pass == 1 && f.ruleStats(0).hits == 0);
		CHECK(throttleMsg(f, p, TCHAN, "bob", "hi 2", 20000, THROTTLE_AIR) == FILTER_ACT_DROP);
		CHECK(throttleMsg(f, p, TCHAN, "bob", "hi 3", 59999, THROTTLE_AIR) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 2 && f.ruleStats(0).air_ms == 2 * THROTTLE_AIR);
		CHECK(f.ruleStats(0).throttle_pass == 1);
		CHECK(throttleMsg(f, p, TCHAN, "bob", "hi 4", 60000, THROTTLE_AIR) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).throttle_pass == 2 && f.ruleStats(0).hits == 2);
		CHECK(f.ruleStats(0).air_ms == 2 * THROTTLE_AIR && f.airSavedMs() == 2 * THROTTLE_AIR);
	}
	/* ThrottleDropsDoNotExtendWindow */
	{
		PacketFilter f;
		fixture(f);
		addThrottle(f, TCHAN, "^bob", 60);
		mesh::Packet p;
		CHECK(throttleMsg(f, p, TCHAN, "bob", "m0", 0) == FILTER_ACT_ALLOW);
		for (uint64_t t = 1000; t < 60000; t += 1000) {
			CHECK(throttleMsg(f, p, TCHAN, "bob", "mf", t) == FILTER_ACT_DROP);
		}
		CHECK(f.ruleStats(0).throttle_pass == 1 && f.ruleStats(0).hits == 59);
		CHECK(throttleMsg(f, p, TCHAN, "bob", "m60", 60000) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).throttle_pass == 2);
	}
	/* ThrottleFirstMatchAlwaysPasses */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.type_mask = FILTER_TYPE_ADVERT;
		r.throttle = 60;
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 1, 2);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).throttle_pass == 1);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_DROP);
	}
	/* ThrottleStateTravelsOnMoveAndDel, observed through decisions instead of poked fields */
	if (fits("ThrottleStateTravelsOnMoveAndDel", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		a.type_mask = FILTER_TYPE_ADVERT;
		a.throttle = 30;
		add(f, a);
		FilterRule b = R();
		b.type_mask = FILTER_TYPE_ACK;
		b.throttle = 90;
		add(f, b);
		mesh::Packet adv = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 1, 2);
		mesh::Packet ack = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ACK, 8);
		CHECK(f.checkPacket(&adv, 0, NULL, 0) == FILTER_ACT_ALLOW);   /* a: pass stamped at 0 */
		f.moveRule(0, 1);
		CHECK(f.rule(1).throttle == 30 && f.ruleStats(1).throttle_pass == 1);
		CHECK(f.checkPacket(&adv, 1000, NULL, 0) == FILTER_ACT_DROP);   /* a's window moved with it */
		f.delRule(1);
		CHECK(f.rule(0).throttle == 90 && f.ruleStats(0).throttle_pass == 0);
		CHECK(f.checkPacket(&ack, 2000, NULL, 0) == FILTER_ACT_ALLOW);   /* b still unstamped */
		CHECK(f.checkPacket(&ack, 3000, NULL, 0) == FILTER_ACT_DROP);
	}
	/* ThrottleFallsThroughToLaterRules */
	if (fits("ThrottleFallsThroughToLaterRules", 2, 1)) {
		PacketFilter f;
		fixture(f);
		addThrottle(f, TCHAN, "^bob", 60);
		FilterRule d = R();
		setChans(f, d, { TCHAN });
		add(f, d);
		mesh::Packet p;
		CHECK(throttleMsg(f, p, TCHAN, "bob", "m0", 0) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 0 && f.ruleStats(1).hits == 1 && f.ruleStats(0).throttle_pass == 1);
		CHECK(throttleMsg(f, p, TCHAN, "bob", "m1", 1000) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(1).hits == 1);
	}
	/* ThrottleBudgetIsPerRule */
	if (fits("ThrottleBudgetIsPerRule", 2, 1)) {
		PacketFilter f;
		fixture(f);
		addThrottle(f, NULL, "^alice", 60);
		addThrottle(f, NULL, "^bob", 60);
		mesh::Packet p;
		CHECK(throttleMsg(f, p, "Public", "alice", "m", 0) == FILTER_ACT_ALLOW);
		CHECK(throttleMsg(f, p, "Public", "bob", "m", 1000) == FILTER_ACT_ALLOW);
		CHECK(throttleMsg(f, p, "Public", "alice", "m", 2000) == FILTER_ACT_DROP);
		CHECK(throttleMsg(f, p, "Public", "bob", "m", 3000) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).throttle_pass == 1 && f.ruleStats(1).throttle_pass == 1);
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(1).hits == 1);
	}
	/* ThrottleForwardShadowCountsExcess */
	{
		PacketFilter f;
		fixture(f);
		addThrottle(f, TCHAN, "^bob", 60, FILTER_ACT_FORWARD);
		mesh::Packet p;
		CHECK(throttleMsg(f, p, TCHAN, "bob", "m0", 0) == FILTER_ACT_ALLOW);
		CHECK(throttleMsg(f, p, TCHAN, "bob", "m1", 1000) == FILTER_ACT_FORWARD);
		CHECK(throttleMsg(f, p, TCHAN, "bob", "m2", 2000) == FILTER_ACT_FORWARD);
		CHECK(throttleMsg(f, p, TCHAN, "bob", "m3", 61000) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).hits == 2 && f.ruleStats(0).throttle_pass == 2 && f.ruleStats(0).air_ms == 0);
	}
	/* ResetStatsClearsPassButNotBudget; StatsResetClearsCountersButKeepsRateState (rule part) */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.type_mask = FILTER_TYPE_ADVERT;
		r.throttle = 60;
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 1, 2);
		CHECK(f.checkPacket(&p, 1000, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&p, 5000, NULL, 0) == FILTER_ACT_DROP);
		f.resetStats();
		CHECK(f.ruleStats(0).throttle_pass == 0 && f.ruleStats(0).hits == 0);
		CHECK(f.checkPacket(&p, 5000, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).throttle_pass == 0 && f.ruleStats(0).hits == 1);
		CHECK(f.checkPacket(&p, 61000, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).throttle_pass == 1 && f.ruleStats(0).hits == 1);
	}
	/* the boundary is exact for throttle=1 and throttle=65535 */
	if (fits("the boundary is exact for throttle=1 and throttle=65535", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.throttle = 1;
		add(f, r);
		r.throttle = 65535;
		r.type_mask = FILTER_TYPE_ACK;
		CHECK(f.addRule() == 1);
		CHECK(f.updateRule(1, r));
		f.moveRule(1, 0);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 8);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&p, 999, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&p, 1000, NULL, 0) == FILTER_ACT_ALLOW);
		mesh::Packet a = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ACK, 8);
		CHECK(f.checkPacket(&a, 0, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&a, 65535ull * 1000 - 1, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&a, 65535ull * 1000, NULL, 0) == FILTER_ACT_ALLOW);
	}
}

TEST(evalThrottleProb, "FILT-CORE-038", "throttle= with prob=: the roll runs first, a failed roll never touches the budget")
{
	/* ThrottleWithProbProbGatesFirst. The reference finds a failing and a passing packet by poking the
	 * gate state; here an identical rule in a second filter classifies them by its counters. */
	PacketFilter oracle;
	fixture(oracle);
	addThrottle(oracle, TCHAN, "^bob", 60, FILTER_ACT_DROP, 50);
	int fail_ts = -1, pass_ts = -1;
	for (uint32_t ts = 1; (fail_ts < 0 || pass_ts < 0) && ts < 1000; ts++) {
		mesh::Packet p;
		const FilterRuleStats before = oracle.ruleStats(0);
		throttleMsg(oracle, p, TCHAN, "bob", "probe", 1000, 0, ts);
		const FilterRuleStats &after = oracle.ruleStats(0);
		const bool rolled = after.hits != before.hits || after.throttle_pass != before.throttle_pass;
		if (rolled && pass_ts < 0) pass_ts = (int)ts;
		if (!rolled && fail_ts < 0) fail_ts = (int)ts;
	}
	CHECK(fail_ts >= 0 && pass_ts >= 0);

	PacketFilter f;
	fixture(f);
	addThrottle(f, TCHAN, "^bob", 60, FILTER_ACT_DROP, 50);
	mesh::Packet p;
	CHECK(throttleMsg(f, p, TCHAN, "bob", "probe", 0, 0, (uint32_t)fail_ts) == FILTER_ACT_ALLOW);
	CHECK(f.ruleStats(0).throttle_pass == 0);
	CHECK(throttleMsg(f, p, TCHAN, "bob", "probe", 1000, 0, (uint32_t)pass_ts) == FILTER_ACT_ALLOW);
	CHECK(f.ruleStats(0).throttle_pass == 1);
	CHECK(throttleMsg(f, p, TCHAN, "bob", "probe", 2000, 0, (uint32_t)fail_ts) == FILTER_ACT_ALLOW);
	CHECK(f.ruleStats(0).throttle_pass == 1);
	CHECK(throttleMsg(f, p, TCHAN, "bob", "probe", 3000, 0, (uint32_t)pass_ts) == FILTER_ACT_DROP);
	CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(0).throttle_pass == 1);
}

TEST(evalThrottleClock, "FILT-CORE-039", "throttle= on the 64-bit clock: across 2^32 ms, long idles, both phases share one window")
{
	/* ThrottleWrapAround: 0xFFFFFFF0, then 16 016 ms and 46 016 ms later */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.type_mask = FILTER_TYPE_ADVERT;
		r.throttle = 30;
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 1, 2);
		const uint64_t t0 = 0xFFFFFFF0ull;
		CHECK(f.checkPacket(&p, t0, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&p, (1ull << 32) + 16000, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.checkPacket(&p, (1ull << 32) + 46000, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).throttle_pass == 2);
	}
	/* LongIdleBeyondOneMillisWrapIsStillTimedCorrectly (throttle part) */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.type_mask = FILTER_TYPE_ADVERT;
		r.throttle = 60;
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 1, 2);
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);
		const uint64_t fifty_days = 50ull * 24 * 3600 * 1000;
		CHECK(f.checkPacket(&p, fifty_days + 1000, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.ruleStats(0).throttle_pass == 2);
	}
	/* ContentThrottleTimesRealElapsedTimeAcrossTheWrap: 0xFFFFFFF0 then 32 ms later */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.text, "hello");
		r.throttle = 60;
		add(f, r);
		Bytes body = groupText("Alice", "hello");
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, (uint16_t)body.size());
		CHECK(f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, chanOf(f, 0), body.data(), body.size(), 0xFFFFFFF0ull,
				     NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, chanOf(f, 0), body.data(), body.size(),
				     (1ull << 32) + 16, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(0).throttle_pass == 1);
	}
	/* ThrottleWindowIsSharedByBothPhases */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.throttle = 60;
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT);
		Bytes body = groupText("Alice", "hello");
		CHECK(f.checkPacket(&p, 0xFFFFFFF0ull, NULL, 0) == FILTER_ACT_ALLOW);
		CHECK(f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, chanOf(f, 0), body.data(), body.size(),
				     (1ull << 32) + 16, NULL, 0) == FILTER_ACT_DROP);
		CHECK(f.ruleStats(0).hits == 1);
	}
}
