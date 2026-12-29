/*
 * SPDX-License-Identifier: MIT
 * PacketFilter properties over generated rule sets and packet sequences: an empty list forwards
 * everything, a filter that is off is inert and learns nothing, and the persisted form carries every verdict.
 */

#include "test.h"

#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>

#include "PacketFilter.h"
#include "mem_stream.h"
#include "packet_builder.h"

using namespace filter_test;

static uint32_t pick(uint32_t &seed, uint32_t n)
{
	return (nextRandom(seed) >> 16) % n;   /* an LCG: its low bits repeat after a few draws */
}

static const char *const NAMES[] = { "alice", "bob", "Bot7", "x", "" };
static const char *const TEXTS[] = { "hi", "PING", "spam spam", "", "a: b" };
static const char *const PATTERNS[] = { "^a", "b$", "alice|bob", "^[A-Za-z]+\\d$", "PING", "s.*m", "^$" };
static const char *const REGIONS[] = { "", "unscoped", "North", "North,unscoped", "South,North" };
static const char *const ARRIVAL[] = { NULL, "unscoped", "North", "South", "NorthEast" };
static const uint8_t PATH_BYTES[] = { 0x10, 0x20, 0x30, 0xAB };

static FilterInterval randomInterval(uint32_t &seed, int range, bool is_signed)
{
	FilterInterval v;
	int lo = (int)pick(seed, (uint32_t)range) - (is_signed ? range / 2 : 0);
	int hi = (int)pick(seed, (uint32_t)range) - (is_signed ? range / 2 : 0);
	v.lo = (uint16_t)(int16_t)lo;
	v.hi = (uint16_t)(int16_t)hi;
	v.flags = (uint8_t)pick(seed, 0x20);
	return v;
}

/* A rule with the field values the CLI can store, each predicate set with some probability. */
static FilterRule randomRule(uint32_t &seed, int num_channels)
{
	FilterRule r;
	memset(&r, 0, sizeof(r));
	r.enabled = pick(seed, 8) != 0;
	r.action = pick(seed, 3) ? FILTER_ACT_DROP : FILTER_ACT_FORWARD;
	if (pick(seed, 3) == 0) r.type_mask = (uint16_t)(nextRandom(seed) & FILTER_TYPE_MASK_ALL);
	if (pick(seed, 4) == 0) r.route_mask = (uint8_t)(1 + pick(seed, 2));
	if (pick(seed, 4) == 0) r.hops = randomInterval(seed, 8, false);
	if (pick(seed, 4) == 0) r.len = randomInterval(seed, 64, false);
	if (pick(seed, 4) == 0) r.snr = randomInterval(seed, 64, true);
	if (pick(seed, 5) == 0) {
		r.path.count = (uint8_t)(1 + pick(seed, 2));
		r.path.pos = (uint8_t)pick(seed, 4);
		for (int e = 0; e < r.path.count; e++) {
			r.path.len[e] = (uint8_t)(1 + pick(seed, 2));
			for (int b = 0; b < r.path.len[e]; b++) r.path.bytes[e][b] = PATH_BYTES[pick(seed, 4)];
		}
	}
	if (pick(seed, 5) == 0) r.hash_size_mask = (uint8_t)(1 + pick(seed, 15));
	if (pick(seed, 4) == 0) {
		r.chan_flags |= FILTER_CHANFLG_MASK_SET;
		r.chan_mask = nextRandom(seed) & ((1u << num_channels) - 1);
	}
	if (pick(seed, 6) == 0) {
		r.chan_flags |= FILTER_CHANFLG_HASH_SET;
		r.chan_hash = (uint8_t)pick(seed, 4);
	}
	if (pick(seed, 4) == 0) strcpy(r.sender, PATTERNS[pick(seed, 7)]);
	if (pick(seed, 4) == 0) strcpy(r.text, PATTERNS[pick(seed, 7)]);
	if (pick(seed, 4) == 0) strcpy(r.regions, REGIONS[pick(seed, 5)]);
	if (pick(seed, 3) == 0) r.prob = (uint8_t)pick(seed, 101);
	if (pick(seed, 4) == 0) r.throttle = (uint16_t)(1 + pick(seed, 5));
	if (pick(seed, 5) == 0) {
		r.src_count = (uint8_t)(1 + pick(seed, FILTER_SRC_MAX));
		for (int i = 0; i < r.src_count; i++) r.src[i] = (uint8_t)pick(seed, 6);
	}
	if (pick(seed, 5) == 0) {
		r.rssi = randomInterval(seed, 80, true);
		r.rssi.lo = (uint16_t)(r.rssi.lo - 80);
		r.rssi.hi = (uint16_t)(r.rssi.hi - 80);
	}
	CHECK(filterRuleValid(r));
	return r;
}

/* A generated config holds 1 + pick(RULE_SPAN) rules: (1 + RULE_SPAN) / 2 on average. */
#define RULE_SPAN (FILTER_MAX_RULES < 12 ? FILTER_MAX_RULES : 12)

/* A fresh node with random channels, rules and advert window, filter on (a fresh node starts off here,
 * PARITY #13). */
static void randomConfig(PacketFilter &f, uint32_t &seed)
{
	f.resetFresh();
	f.setEnabled(true);
	/* three channels besides Public, as many as fit; a full store refuses the rest */
	const char *keys[] = { "#one", "#two", "#three" };
	for (const char *k : keys) {
		const int want = f.numChannels() < FILTER_MAX_CHANNELS ? f.numChannels() : -1;
		CHECK(f.addChannel(k, NULL) == want);
	}
	int n = 1 + (int)pick(seed, RULE_SPAN);
	for (int i = 0; i < n; i++) {
		int idx = f.addRule();
		CHECK(idx == i && f.updateRule(idx, randomRule(seed, f.numChannels())));
	}
	f.setAdvertRatelimit((uint16_t)pick(seed, 3));
	f.setSpamThreshold((uint8_t)(20 + pick(seed, 60)));
	f.setSpamMode((uint8_t)pick(seed, 3), 0);
}

struct Step {
	mesh::Packet pkt;
	Bytes body;            /* decrypted body for a group packet that "decrypts" */
	int channel;           /* store index the body decrypted with, -1 when it does not decrypt */
	uint64_t now;
	const char *region;
	uint32_t air;
	float rssi;
	bool relayed;          /* the stock checks after the filter pass */
};

static Step randomStep(uint32_t &seed, uint64_t now, int num_channels)
{
	Step s;
	PacketSpec spec;
	spec.route = (uint8_t)pick(seed, 4);
	const uint8_t types[] = { PAYLOAD_TYPE_GRP_TXT, PAYLOAD_TYPE_GRP_DATA, PAYLOAD_TYPE_ADVERT, PAYLOAD_TYPE_ACK,
				  PAYLOAD_TYPE_TRACE, PAYLOAD_TYPE_REQ, PAYLOAD_TYPE_RAW_CUSTOM, PAYLOAD_TYPE_TXT_MSG };
	spec.type = types[pick(seed, 8)];
	spec.hash_size = (uint8_t)(1 + pick(seed, 3));
	spec.hops = (uint8_t)pick(seed, 5);
	for (int i = 0; i < spec.hops * spec.hash_size; i++) spec.path.push_back(PATH_BYTES[pick(seed, 4)]);
	size_t len = pick(seed, 60);
	for (size_t i = 0; i < len; i++) spec.payload.push_back((uint8_t)nextRandom(seed));
	if (spec.type == PAYLOAD_TYPE_ADVERT) {
		spec.payload.resize(64);
		for (int k : { 8, 14, 20, 26 }) spec.payload[k] = (uint8_t)pick(seed, 3);   /* few origins */
	}
	if (!spec.payload.empty() && pick(seed, 2)) spec.payload[0] = (uint8_t)pick(seed, 4);
	if (spec.payload.size() > 1 && pick(seed, 2)) spec.payload[1] = (uint8_t)pick(seed, 6);   /* a src= byte */
	spec.snr_qdb = (int8_t)(pick(seed, 80) - 40);
	if (spec.route == ROUTE_TYPE_TRANSPORT_FLOOD || spec.route == ROUTE_TYPE_TRANSPORT_DIRECT) {
		spec.transport_codes[0] = (uint16_t)nextRandom(seed);
	}
	s.pkt = makePacket(spec);
	s.channel = -1;
	if ((spec.type == PAYLOAD_TYPE_GRP_TXT || spec.type == PAYLOAD_TYPE_GRP_DATA) && pick(seed, 3)) {
		s.channel = (int)pick(seed, (uint32_t)num_channels);
		s.body = groupTextPlaintext(nextRandom(seed), NAMES[pick(seed, 5)], TEXTS[pick(seed, 5)]);
		if (pick(seed, 4) == 0) s.body.resize(pick(seed, 6));
	}
	s.now = now;
	s.region = ARRIVAL[pick(seed, 5)];
	s.air = pick(seed, 500);
	s.rssi = -40.0f - (float)pick(seed, 900) / 10.0f;
	s.relayed = pick(seed, 4) != 0;
	return s;
}

/* One received packet as RepeaterMesh drives the filter: its RSSI recorded, bracket, content check for a decrypted group
 * packet, the forwarding check unless the content check dropped it, the commit when relayed. */
static uint8_t receive(PacketFilter &f, Step &s)
{
	f.noteRxRssi(&s.pkt, s.rssi);
	f.clearContentVerdict();
	uint8_t v = FILTER_ACT_ALLOW;
	bool stop = false;
	if (s.channel >= 0) {
		mesh::GroupChannel ch;
		memset(&ch, 0, sizeof(ch));
		ch.hash[0] = f.channel(s.channel).hash;
		memcpy(ch.secret, f.channel(s.channel).secret, sizeof(ch.secret));
		v = f.checkContent(&s.pkt, s.pkt.getPayloadType(), ch, s.body.data(), s.body.size(), s.now, s.region, s.air);
		stop = v == FILTER_ACT_DROP;
	}
	if (!stop) {
		v = f.checkPacket(&s.pkt, s.now, s.region, s.air);
		if (v != FILTER_ACT_DROP && s.relayed) f.onForwardAllowed(&s.pkt, s.now);
	}
	f.clearContentVerdict();
	return v;
}

/* receive() with the dead pairs asked where RepeaterMesh does: an answer first of all, a request last. */
static uint8_t receiveWithPairs(PacketFilter &f, Step &s)
{
	f.noteReply(&s.pkt, s.now);
	const uint8_t v = receive(f, s);
	if (v != FILTER_ACT_DROP && s.relayed && f.refusesRequest(&s.pkt, s.now, 0x42, s.air)) return FILTER_ACT_DROP;
	return v;
}

TEST(propEmpty, "FILT-CORE-090", "Property: with no rules every packet is allowed and nothing is counted but airtime")
{
	uint32_t seed = 0x1234;
	PacketFilter f;
	f.resetFresh();
	f.setEnabled(true);
	for (int i = 0; i < 2000; i++) {
		Step s = randomStep(seed, (uint64_t)i * 1000, 1);
		CHECK(receive(f, s) == FILTER_ACT_ALLOW);
	}
	CHECK(f.airSavedMs() == 0 && f.limiterDrops() == 0 && f.budgetAborts() == 0 && f.advertCacheCount(0) == 0);
	CHECK(f.airEvaluatedMs() > 0);
}

/* Every part of the filter on, over whatever randomConfig() drew. */
static void setEveryPart(PacketFilter &f)
{
	f.setAdvertRatelimit(1);
	f.setDeadPairEnabled(true);
	f.setSpamMode(SpamScorer::MODE_DROP, 0);
	f.setSpamThreshold(20);
}

/* A packet as randomStep() draws it, an advert from one of a few nodes, a line many send, or a request or an answer
 * between a few nodes. */
static Step randomTraffic(uint32_t &seed, uint64_t now, int num_channels)
{
	Step s = randomStep(seed, now, num_channels);
	const uint32_t kind = pick(seed, 6);
	if (kind < 3) return s;
	if (kind == 3) {
		s.pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, Bytes(110, (uint8_t)pick(seed, 9)));
		s.channel = -1;
		return s;
	}
	if (kind == 4) {
		const std::string who = "User" + std::to_string(pick(seed, 5000));
		s.pkt = makeGroupText(publicChannel(), nextRandom(seed), who.c_str(), "Free solar panel quote today");
		s.channel = 0;
		s.body = groupTextPlaintext(0, who.c_str(), "Free solar panel quote today");
		return s;
	}
	const uint8_t dst = (uint8_t)(0x80 + pick(seed, 2)), src = (uint8_t)(0xB0 + pick(seed, 2));
	const bool answer = pick(seed, 30) == 0;
	s.pkt = makePacket(ROUTE_TYPE_FLOOD, answer ? PAYLOAD_TYPE_RESPONSE : PAYLOAD_TYPE_REQ,
			   answer ? Bytes{ src, dst, 1, 2 } : Bytes{ dst, src, 1, 2 });
	s.channel = -1;
	return s;
}

TEST(propDisabled, "FILT-CORE-091", "Property: a filter that is off allows everything, offers no channels, and counts and learns nothing, with every part of it set")
{
	uint32_t seed = 0xBEEF;
	for (int cfg = 0; cfg < 40; cfg++) {
		PacketFilter f;
		randomConfig(f, seed);
		setEveryPart(f);
		f.setEnabled(false);
		uint64_t now = 0;
		for (int i = 0; i < 300; i++, now += 1000ull * pick(seed, 240)) {
			Step s = randomTraffic(seed, now, f.numChannels());
			CHECK(receiveWithPairs(f, s) == FILTER_ACT_ALLOW);
			mesh::GroupChannel dest[4];
			for (int c = 0; c < f.numChannels(); c++) {
				CHECK(f.searchChannelsByHash(&f.channel(c).hash, dest, 4) == 0);
			}
		}
		CHECK(f.airSavedMs() == 0 && f.airEvaluatedMs() == 0 && f.limiterDrops() == 0);
		CHECK(f.budgetAborts() == 0 && f.advertCacheCount(now) == 0);
		CHECK(f.deadPairs(now).numUsed() == 0 && f.deadPairs(now).refusedReq() == 0);
#if FILTER_SPAM
		CHECK(f.spam().scored() == 0);
#endif
		for (int r = 0; r < f.numRules(); r++) {
			CHECK(f.ruleStats(r).hits == 0 && f.ruleStats(r).throttle_pass == 0 && f.ruleStats(r).air_ms == 0);
		}
	}
}

/* Two filters that decided and learned the same. */
static void checkSame(PacketFilter &a, PacketFilter &b, uint64_t now)
{
	for (int r = 0; r < a.numRules(); r++) {
		CHECK(a.ruleStats(r).hits == b.ruleStats(r).hits && a.ruleStats(r).air_ms == b.ruleStats(r).air_ms);
		CHECK(a.ruleStats(r).throttle_pass == b.ruleStats(r).throttle_pass);
	}
	CHECK(a.airSavedMs() == b.airSavedMs() && a.airEvaluatedMs() == b.airEvaluatedMs());
	CHECK(a.limiterDrops() == b.limiterDrops() && a.advertCacheCount(now) == b.advertCacheCount(now));
	CHECK(a.budgetAborts() == b.budgetAborts());
	const DeadPairs &p = a.deadPairs(now), &q = b.deadPairs(now);
	CHECK(p.numUsed() == q.numUsed() && p.numDead() == q.numDead() && p.refusedReq() == q.refusedReq());
	CHECK(p.probes() == q.probes() && p.timedOut() == q.timedOut());
#if FILTER_SPAM
	CHECK(a.spam().scored() == b.spam().scored() && a.spam().flagged() == b.spam().flagged());
	CHECK(a.spam().dropped() == b.spam().dropped());
#endif
	CHECK(saveBytes(a) == saveBytes(b));
}

TEST(propOffLeavesNoTrace, "FILT-CORE-096", "Property: switched on again, a filter decides and counts as one that heard nothing while they were both off")
{
	uint32_t seed = 0x0FF096;
	int missed = 0;
	uint32_t limited = 0, refused = 0, spam = 0;
	for (int cfg = 0; cfg < 30; cfg++) {
		PacketFilter a;
		randomConfig(a, seed);
		setEveryPart(a);
		PacketFilter b = a;
		uint64_t now = 0;
		for (int phase = 0; phase < 6; phase++) {
			const bool on = phase % 2 == 0;
			for (PacketFilter *f : { &a, &b }) {   /* as `filter on` and `filter off` do */
				const bool switched_on = on && !f->isEnabled();
				f->setEnabled(on);
				f->resumeDeadPairs(now);
				if (switched_on) f->restartSpamScorer((uint32_t)(now / 1000));
			}
			PacketFilter still_on = a;
			still_on.setEnabled(true);
			for (int i = 0; i < 300; i++, now += 1000ull * pick(seed, 240)) {   /* about 10 hours */
				Step s = randomTraffic(seed, now, a.numChannels());
				Step t = s;
				const uint8_t v = receiveWithPairs(a, s);
				if (on) {
					CHECK(receiveWithPairs(b, t) == v);
				} else {
					CHECK(v == FILTER_ACT_ALLOW);
					missed += receiveWithPairs(still_on, t) == FILTER_ACT_DROP;
				}
			}
			checkSame(a, b, now);
			if (!on && pick(seed, 4) == 0) now += 8ull * 24 * 3600 * 1000;   /* the pairs time out */
		}
		limited += a.limiterDrops();
		refused += a.deadPairs(now).refusedReq();
#if FILTER_SPAM
		spam += a.spam().dropped();
#endif
	}
	/* each part had work to do, and so would a filter left on have had */
	fprintf(stderr, "dropped while on: %u adverts, %u requests, %u texts; let through while off: %d\n", (unsigned)limited,
		(unsigned)refused, (unsigned)spam, missed);
	CHECK(limited > 100 && refused > 100 && (spam > 100 || !FILTER_SPAM) && missed > 1000);
}

TEST(propPersist, "FILT-CORE-092", "Property: save then load preserves every verdict and counter over a packet sequence")
{
	uint32_t seed = 0xC0FFEE;
	int decided = 0;
	/* as many rules in total as 60 configs at RULE_SPAN 12: spread over more configs of 150 packets they
	 * decide at least as many packets in expectation, so the threshold below holds at every capacity */
	const int configs = (60 * 13 + RULE_SPAN) / (1 + RULE_SPAN);
	for (int cfg = 0; cfg < configs; cfg++) {
		PacketFilter a;
		randomConfig(a, seed);
		const std::vector<uint8_t> bytes = saveBytes(a);
		PacketFilter b;
		CHECK(loadBytes(b, bytes) == FilterLoadResult::Loaded);
		CHECK(b.numRules() == a.numRules() && b.numChannels() == a.numChannels());

		uint64_t now = 1000;
		for (int i = 0; i < 150; i++) {
			now += pick(seed, 4000);
			Step s = randomStep(seed, now, a.numChannels());
			Step t = s;
			const uint8_t va = receive(a, s);
			const uint8_t vb = receive(b, t);
			CHECK(va == vb);
			if (va != FILTER_ACT_ALLOW) decided++;
		}
		for (int r = 0; r < a.numRules(); r++) {
			CHECK(a.ruleStats(r).hits == b.ruleStats(r).hits);
			CHECK(a.ruleStats(r).throttle_pass == b.ruleStats(r).throttle_pass);
			CHECK(a.ruleStats(r).air_ms == b.ruleStats(r).air_ms);
		}
		CHECK(a.airSavedMs() == b.airSavedMs() && a.airEvaluatedMs() == b.airEvaluatedMs());
		CHECK(a.limiterDrops() == b.limiterDrops() && a.budgetAborts() == b.budgetAborts());
		CHECK(a.advertCacheCount(now) == b.advertCacheCount(now));
		CHECK(saveBytes(b) == bytes);
	}
	CHECK(decided > 500);   /* the generated rules do decide packets */
}

TEST(propUnreadContent, "FILT-CORE-095",
     "Property: with no key offered, as when nothing reads content, everything comes out as with the message decrypted")
{
	if (FILTER_MAX_RULES < 3) {
		fprintf(stderr, "note: no room for a rule set and the rule that forces decryption: case skipped\n");
		return;
	}
	uint32_t seed = 0x5EED;
	int unread = 0, read = 0, dropped = 0;
	for (int cfg = 0; cfg < 400; cfg++) {
		PacketFilter a, b;
		randomConfig(a, seed);
		if (a.numRules() == FILTER_MAX_RULES) a.delRule(0);
		if (pick(seed, 4)) a.setSpamMode(SpamScorer::MODE_OFF, 0);
		const bool only_others = pick(seed, 4) != 0;
		for (int i = 0; i < a.numRules() && only_others; i++) {
			FilterRule r = a.rule(i);
			r.type_mask &= (uint16_t)~(FILTER_TYPE_GRP_TXT | FILTER_TYPE_GRP_DATA);
			if (r.type_mask == 0) r.type_mask = FILTER_TYPE_BIT(1 + pick(seed, 4));
			if (pick(seed, 8) == 0) {
				r.enabled = false;
				r.type_mask = 0;
			}
			CHECK(a.updateRule(i, r));
		}
		/* b is a and one rule more, last, that takes a group text of more hops than there are: it decides
		 * nothing, but has every message decrypted */
		CHECK(loadBytes(b, saveBytes(a)) == FilterLoadResult::Loaded);
		FilterRule never;
		filterInitRule(never);
		never.type_mask = FILTER_TYPE_GRP_TXT;
		never.hops = { 64, 0, FILTER_IV_LO_INC | FILTER_IV_HI_ANY };
		CHECK(b.updateRule(b.addRule(), never));

		uint64_t now = 1000;
		for (int i = 0; i < 100; i++) {
			now += pick(seed, 4000);
			Step s = randomStep(seed, now, a.numChannels());
			Step t = s;
			if (s.channel >= 0) {
				/* the core decrypts with the keys it is offered */
				mesh::GroupChannel dest[4];
				const uint8_t hash = a.channel(s.channel).hash;
				CHECK(b.searchChannelsByHash(&hash, dest, 4) > 0);
				if (a.searchChannelsByHash(&hash, dest, 4) == 0) s.channel = -1;
				(s.channel < 0 ? unread : read)++;
			}
			const uint8_t v = receive(a, s);
			CHECK(receive(b, t) == v);
			dropped += v == FILTER_ACT_DROP;
			CHECK(a.airSavedMs() == b.airSavedMs() && a.airEvaluatedMs() == b.airEvaluatedMs());
			CHECK(a.budgetAborts() == b.budgetAborts() && a.limiterDrops() == b.limiterDrops());
			CHECK(a.advertCacheCount(now) == b.advertCacheCount(now));
		}
		CHECK(b.ruleStats(b.numRules() - 1).hits == 0);
		for (int r = 0; r < a.numRules(); r++) {
			CHECK(a.ruleStats(r).hits == b.ruleStats(r).hits && a.ruleStats(r).air_ms == b.ruleStats(r).air_ms);
			CHECK(a.ruleStats(r).throttle_pass == b.ruleStats(r).throttle_pass);
		}
#if FILTER_SPAM
		CHECK(a.spam().scored() == b.spam().scored() && a.spam().flagged() == b.spam().flagged());
		CHECK(a.spam().dropped() == b.spam().dropped());
#endif
	}
	CHECK(unread > 1000 && read > 1000 && dropped > 1000);
}

TEST(propSearch, "FILT-CORE-093", "Property: searchChannelsByHash offers each distinct stored key with the hash once, in store order")
{
	uint32_t seed = 99;
	for (int round = 0; round < 50; round++) {
		PacketFilter f;
		f.resetFresh();
		f.setEnabled(true);
		CHECK(f.addRule() == 0);   /* any type: content is read */
		const char *keys[] = { "00112233445566778899aabbccddeeff", "ffeeddccbbaa99887766554433221100",
				       "8b3387e9c5cdea6ac9e5edbaa115cd72" };
		/* 1 to capacity - 1 channels besides Public; a store that holds only Public refuses any */
		int n = FILTER_MAX_CHANNELS > 1 ? 1 + (int)pick(seed, FILTER_MAX_CHANNELS - 1) : 0;
		if (n == 0) {
			CHECK(f.addChannel("k0", keys[0]) == -1 && f.addChannel("#t0", NULL) == -1 && f.numChannels() == 1);
			if (round == 0) fprintf(stderr, "note: the channel store holds only Public: Public alone searched\n");
		}
		for (int i = 0; i < n; i++) {
			char name[16];
			snprintf(name, sizeof(name), "k%d", i);
			if (pick(seed, 2)) {
				snprintf(name, sizeof(name), "#t%u", pick(seed, 6));
				f.addChannel(name, NULL);
			} else {
				f.addChannel(name, keys[pick(seed, 3)]);
			}
		}
		for (int h = 0; h < 256; h++) {
			const uint8_t hash = (uint8_t)h;
			mesh::GroupChannel dest[4];
			int got = f.searchChannelsByHash(&hash, dest, 4);
			/* expected: stored channels with this hash, first occurrence of each secret, at most 4 */
			int want = 0;
			for (int i = 0; i < f.numChannels() && want < 4; i++) {
				if (f.channel(i).hash != hash) continue;
				bool seen = false;
				for (int j = 0; j < i; j++) {
					if (f.channel(j).hash == hash &&
					    memcmp(f.channel(j).secret, f.channel(i).secret, PUB_KEY_SIZE) == 0) seen = true;
				}
				if (seen) continue;
				CHECK(want < got && memcmp(dest[want].secret, f.channel(i).secret, PUB_KEY_SIZE) == 0);
				CHECK(dest[want].hash[0] == hash);
				want++;
			}
			CHECK(got == want);
		}
	}
}

namespace {

/* An extension block (layout in FilterCodec.h) of random fields, known and unknown, with a sound length and CRC. */
void appendRandomBlock(uint32_t &seed, std::vector<uint8_t> &b)
{
	std::vector<uint8_t> body;
	for (uint32_t n = pick(seed, 6); n > 0; n--) {
		const uint8_t id = (uint8_t)pick(seed, 5);
		std::vector<uint8_t> value(pick(seed, 12));
		for (uint8_t &x : value) x = (uint8_t)pick(seed, 8);
		if (id == FILTER_EXT_RULE && pick(seed, 2)) {
			/* rule, enabled, src= with one entry, rssi= with a lower limit */
			value = { (uint8_t)pick(seed, 2), 1, 1, 1, (uint8_t)nextRandom(seed), 2, 5, (uint8_t)nextRandom(seed),
				  0xFF, 0, 0, 1 };
		}
		body.push_back(id);
		body.push_back((uint8_t)value.size());
		body.insert(body.end(), value.begin(), value.end());
	}
	uint8_t hdr[FILTER_EXT_HEADER_BYTES];
	filterEncodeExtHeader((uint16_t)body.size(), hdr);
	const uint16_t crc = filterCrc16(body.data(), body.size(), filterCrc16(hdr, sizeof(hdr)));
	b.insert(b.end(), hdr, hdr + sizeof(hdr));
	b.insert(b.end(), body.begin(), body.end());
	b.push_back((uint8_t)crc);
	b.push_back((uint8_t)(crc >> 8));
}

}

TEST(propLoadAnything, "FILT-CORE-094", "Property: any byte string loads to a valid state that saves and reloads unchanged")
{
	/* Random files: random bytes, then the same with a version-7 header in range and rule records whose
	 * CRC is made valid, so the field checks behind the CRC are reached. */
	uint32_t seed = 0x5EED;
	int outcomes[4] = { 0, 0, 0, 0 };
	int adopted_rules = 0;
	int extended_rules = 0;
	for (int round = 0; round < 3000; round++) {
		std::vector<uint8_t> b(pick(seed, 7 + 6 * 190 + 6 * 50));
		for (uint8_t &x : b) x = (uint8_t)nextRandom(seed);
		if (round % 3 != 0 && b.size() >= 7) {
			b[0] = FILTER_FILE_VERSION;
			b[1] = (uint8_t)pick(seed, 2);
			b[2] = (uint8_t)pick(seed, 7);
			b[3] = (uint8_t)pick(seed, 7);
			b[5] = (uint8_t)pick(seed, 0xD1);
			b[6] = (uint8_t)pick(seed, 3);
			const size_t records = 7 + 190u * b[2] + 50u * b[3];
			if (round % 3 == 2) {   /* a file whole to its last record, and maybe a block after it */
				while (b.size() < records) b.push_back((uint8_t)nextRandom(seed));
				b.resize(records);
				if (pick(seed, 2)) appendRandomBlock(seed, b);
			}
			for (size_t off = 7; off + 190 <= b.size() && off < 7 + 190u * b[2]; off += 190) {
				uint8_t *rec = &b[off];
				/* plausible field values, so some records pass every check */
				rec[0] = (uint8_t)pick(seed, 2);
				rec[1] = (uint8_t)(1 + pick(seed, 2));
				rec[3] &= 3;
				rec[8] &= 0x1F;
				rec[14] &= 0x1F;
				rec[20] &= 0x1F;
				rec[42] = (uint8_t)pick(seed, 5);
				for (int e = 0; e < 4; e++) rec[38 + e] = (uint8_t)(1 + pick(seed, 4));
				rec[43] &= 3;
				rec[44] &= 0x0F;
				rec[53] &= 3;
				rec[54 + pick(seed, 32)] = 0;
				rec[86 + pick(seed, 64)] = 0;
				rec[150 + pick(seed, 32)] = 0;
				rec[182] = (uint8_t)pick(seed, 120);
				rec[186] &= 0x8F;
				rec[187] = pick(seed, 8) ? 0 : 1;
				uint16_t crc = filterCrc16(rec, 188);
				rec[188] = (uint8_t)crc;
				rec[189] = (uint8_t)(crc >> 8);
			}
		}
		PacketFilter f;
		f.resetFresh();
		f.setEnabled(true);   /* so that a load to the empty state is what turns it off */
		FilterLoadResult res = loadBytes(f, b);
		outcomes[(int)res]++;
		adopted_rules += f.numRules();
		CHECK(!f.isDirty());
		CHECK(f.numRules() >= 0 && f.numRules() <= FILTER_MAX_RULES);
		CHECK(f.numChannels() >= 0 && f.numChannels() <= FILTER_MAX_CHANNELS);
		if (res == FilterLoadResult::Damaged || res == FilterLoadResult::UnknownVersion) {
			/* the empty state, off here and on in the reference (PARITY #13) */
			CHECK(f.numRules() == 0 && f.numChannels() == 0 && !f.isEnabled() && f.advertRatelimit() == 0);
		}
		CHECK(f.advertRatelimit() <= FILTER_ADVERT_HOURS_MAX);
		for (int i = 0; i < f.numRules(); i++) {
			CHECK(filterRuleValid(f.rule(i)));
			if (f.rule(i).enabled && filterRuleIsExtended(f.rule(i))) extended_rules++;
			CHECK((f.rule(i).chan_mask >> f.numChannels()) == 0 || f.numChannels() >= 32);
		}
		for (int i = 0; i < f.numChannels(); i++) {
			const FilterChannel &c = f.channel(i);
			CHECK(c.name[0] != 0 && memchr(c.name, 0, sizeof(c.name)) != NULL);
			CHECK(c.secret_len == 16 || c.secret_len == 32);
		}
		const std::vector<uint8_t> saved = saveBytes(f);
		PacketFilter g;
		CHECK(loadBytes(g, saved) == FilterLoadResult::Loaded);
		CHECK(saveBytes(g) == saved);
		/* and it evaluates without fault */
		Step s = randomStep(seed, (uint64_t)round * 1000, f.numChannels() ? f.numChannels() : 1);
		if (f.numChannels() == 0) s.channel = -1;
		receive(f, s);
	}
	/* every outcome was reached, and records got past the CRC into the field checks */
	for (int o = 0; o < 4; o++) CHECK(outcomes[o] > 0);
	CHECK(adopted_rules > 100 && extended_rules > 10);
}
