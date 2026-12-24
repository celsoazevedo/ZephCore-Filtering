/*
 * SPDX-License-Identifier: MIT
 * PacketFilter: behaviour no earlier test pinned, found by mutation testing (tests/tools/mutate.py).
 *
 * Expected values are the reference's: the oracle's replies (tests/oracle, jhuebert/MeshCore repeater-filter
 * @ 602d3f4b) for the same rules and packets, or the reference source where the oracle protocol cannot reach
 * the call (cited per test). Sizes derive from FILTER_MAX_*; a part that needs more rules or channels than
 * the build holds checks that the next one is refused instead.
 */

#include "test.h"

#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>

#include "FilterCodec.h"
#include "PacketFilter.h"
#include "capacity_fit.h"
#include "mem_stream.h"
#include "packet_builder.h"

using namespace filter_test;

namespace {

mesh::Packet pkt(uint8_t route, uint8_t type, uint16_t payload_len = 10, uint8_t hsz = 1, uint8_t hops = 1,
		 int8_t snr_qdb = 0)
{
	mesh::Packet p;
	clearPacket(p);
	p.header = (uint8_t)((route & PH_ROUTE_MASK) | ((type & PH_TYPE_MASK) << PH_TYPE_SHIFT));
	p.setPathHashSizeAndCount(hsz, hops);
	p.payload_len = payload_len;
	p._snr = snr_qdb;
	for (unsigned e = 0; e < hops; e++) {
		for (unsigned b = 0; b < hsz; b++) p.path[e * hsz + b] = pathPatternByte(e, b);
	}
	return p;
}

/* A flood packet whose path is exactly `path` (1-byte hashes). */
mesh::Packet pathPkt(const Bytes &path)
{
	mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, 10, 1, (uint8_t)path.size());
	memcpy(p.path, path.data(), path.size());
	return p;
}

FilterRule R()
{
	FilterRule r;
	memset(&r, 0, sizeof(r));
	r.enabled = true;
	r.action = FILTER_ACT_DROP;
	return r;
}

/* A fresh node (Public stored), no rules, filter on (here a fresh node starts off, PARITY #13). */
void fixture(PacketFilter &f)
{
	f.resetFresh();
	f.clearRules();
	f.setEnabled(true);
}

int add(PacketFilter &f, const FilterRule &r)
{
	const int idx = f.addRule();
	CHECK(idx >= 0);
	CHECK(f.updateRule(idx, r));
	return idx;
}

mesh::GroupChannel chanOf(const PacketFilter &f, int idx)
{
	mesh::GroupChannel c;
	memset(&c, 0, sizeof(c));
	c.hash[0] = f.channel(idx).hash;
	memcpy(c.secret, f.channel(idx).secret, sizeof(c.secret));
	return c;
}

/* Decrypted group body: ts(4) | txt_type 0 | the `len` bytes of `text` (NULs allowed), zero-padded to whole
 * AES blocks as the core's decryption leaves it. */
Bytes body(const char *text, size_t len, uint8_t txt_type = 0)
{
	Bytes b = { 0x39, 0x30, 0, 0, txt_type };
	b.insert(b.end(), text, text + len);
	while (b.size() % 16) b.push_back(0);
	return b;
}

Bytes body(const char *text)
{
	return body(text, strlen(text));
}

/* checkContent for a flood group packet decrypted with channel 0 (Public), then checkPacket on it. */
uint8_t content(PacketFilter &f, uint8_t type, const Bytes &plain, uint64_t now_ms = 0)
{
	mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, type, (uint16_t)(plain.size() + 3));
	p.payload[0] = f.channel(0).hash;
	const uint8_t c = f.checkContent(&p, type, chanOf(f, 0), plain.data(), plain.size(), now_ms, "unscoped", 0);
	CHECK(f.checkPacket(&p, now_ms, "unscoped", 0) == c);
	return c;
}

/* The verdict of one rule with this sender= and/or text= pattern on a GRP_TXT body. */
uint8_t textRule(const char *sender, const char *text, const Bytes &plain, uint8_t type = PAYLOAD_TYPE_GRP_TXT)
{
	PacketFilter f;
	fixture(f);
	FilterRule r = R();
	strcpy(r.sender, sender);
	strcpy(r.text, text);
	add(f, r);
	return content(f, type, plain);
}

const uint8_t DROP = FILTER_ACT_DROP;
const uint8_t ALLOW = FILTER_ACT_ALLOW;

}

/* Oracle: rx of a Public GRP_TXT with each body, one rule each. */
TEST(TextParseSeparators, "FILT-CORE-101",
     "Group text: parsing stops at the first NUL, the bare-colon fallback takes the first colon, the ': ' search spans the body")
{
	const Bytes nul = body("NoColon\0Fake: txt", 17);
	CHECK(textRule("^NoColon$", "", nul) == ALLOW);
	CHECK(textRule("", "^txt$", nul) == ALLOW);
	CHECK(textRule("", "^NoColon$", nul) == DROP);

	const Bytes colons = body("a:b:c");
	CHECK(textRule("^a$", "", colons) == DROP);
	CHECK(textRule("", "^b:c$", colons) == DROP);
	CHECK(textRule("^a:b$", "", colons) == ALLOW);

	/* ": " at the very start (empty sender) and at the very end (empty text) */
	CHECK(textRule("", "^a:", body(": a: b")) == DROP);
	CHECK(textRule("", "^b$", body(": a: b")) == ALLOW);
	CHECK(textRule("^a:b$", "", body("a:b: ")) == DROP);

	/* a plaintext too short to have a body has no text, which is not an empty text */
	CHECK(textRule("", "^$", Bytes(4, 0)) == ALLOW);
	CHECK(textRule("", "^$", Bytes(5, 0)) == DROP);
}

TEST(TextParseTrims, "FILT-CORE-102",
     "Group text: trailing spaces and tabs end the sender, leading space/tab/CR/LF is dropped from the text")
{
	CHECK(textRule("^Bob$", "^hi$", body("Bob \t:\r\n\thi")) == DROP);
	CHECK(textRule("^Bob$", "", body("Bob\t: hi")) == DROP);
	CHECK(textRule("^Bob$", "", body("Bob  : hi")) == DROP);
	CHECK(textRule("", "^hi$", body("A:\rhi")) == DROP);
	CHECK(textRule("", "^hi$", body("A:\nhi")) == DROP);
	CHECK(textRule("", "^hi$", body("A:\thi")) == DROP);
	CHECK(textRule("", "^hi$", body("A: \t\r\nhi")) == DROP);
	/* a sender or text of whitespace only is trimmed to nothing */
	CHECK(textRule(".", "", body(" : x")) == ALLOW);
	CHECK(textRule(".", "", body("\t : x")) == ALLOW);
	CHECK(textRule("", ".", body("a: ")) == ALLOW);
	CHECK(textRule("", ".", body("a:\t\r\n")) == ALLOW);
	/* the trim stops at the start of the body, whatever the txt_type byte before it holds */
	CHECK(textRule(".", "", body(" : x", 4, ' ')) == ALLOW);
	CHECK(textRule("", "^x$", body(" : x", 4, ' ')) == DROP);
	CHECK(textRule(".", "", body(" : x", 4, '\t')) == ALLOW);
}

/* Oracle: GRP_DATA whose plaintext reads "Alice: hi". */
TEST(GroupDataHasNoText, "FILT-CORE-103", "GRP_DATA has no sender or text even when its plaintext reads like a group text")
{
	const Bytes plain = body("Alice: hi");
	CHECK(textRule("^Alice$", "", plain, PAYLOAD_TYPE_GRP_DATA) == ALLOW);
	CHECK(textRule("", "hi", plain, PAYLOAD_TYPE_GRP_DATA) == ALLOW);
	PacketFilter f;
	fixture(f);
	FilterRule r = R();
	r.chan_mask = 1;
	r.chan_flags = FILTER_CHANFLG_MASK_SET;
	add(f, r);
	CHECK(content(f, PAYLOAD_TYPE_GRP_DATA, plain) == DROP);
}

/* Oracle: add sender=Z / text=Z / sender=e / text=i on "Alice: hi". */
TEST(OneCharPatterns, "FILT-CORE-104", "A one-character sender= or text= pattern is a predicate like any other")
{
	const Bytes plain = body("Alice: hi");
	CHECK(textRule("Z", "", plain) == ALLOW);
	CHECK(textRule("", "Z", plain) == ALLOW);
	CHECK(textRule("e", "", plain) == DROP);
	CHECK(textRule("", "i", plain) == DROP);
}

/* Oracle: dump abort=0 and status "aborted 0" after both rules failed to match. */
TEST(MismatchIsNoAbort, "FILT-CORE-105", "A pattern that does not match is not a budget abort")
{
	PacketFilter f;
	fixture(f);
	if (!fits("MismatchIsNoAbort", 2, 1)) return;
	FilterRule a = R();
	strcpy(a.sender, "^Bob$");
	add(f, a);
	FilterRule b = R();
	strcpy(b.text, "^zzz$");
	add(f, b);
	CHECK(content(f, PAYLOAD_TYPE_GRP_TXT, body("Alice: hi")) == ALLOW);
	CHECK(f.budgetAborts() == 0);
}

/* Oracle: path=^10>00 on [10], path=00 on [10 20], path=00>10$ on [10]: allow. The slot is zero-filled, as
 * the oracle's, so a window that read past the path or before it would find 00. */
TEST(PathNeverLeavesThePath, "FILT-CORE-106",
     "path=: a chain longer than the path never matches at either anchor, and no window reads outside the path")
{
	struct {
		uint8_t pos;
		Bytes entries;
		Bytes path;
	} cases[] = {
		{ FILTER_PATH_FIRST, { 0x10, 0x00 }, { 0x10 } },
		{ FILTER_PATH_ANY, { 0x00 }, { 0x10, 0x20 } },
		{ FILTER_PATH_LAST, { 0x00, 0x10 }, { 0x10 } },
	};
	for (const auto &c : cases) {
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.path.pos = c.pos;
		r.path.count = (uint8_t)c.entries.size();
		for (size_t e = 0; e < c.entries.size(); e++) {
			r.path.bytes[e][0] = c.entries[e];
			r.path.len[e] = 1;
		}
		add(f, r);
		mesh::Packet p = pathPkt(c.path);
		CHECK(f.checkPacket(&p, 0, "unscoped", 0) == ALLOW);
	}
}

/* Oracle: len=[0,10) on payloads 9/10/20, snr=[-5,5) on -21/-20/19/20/40 quarter-dB. */
TEST(HalfOpenIntervals, "FILT-CORE-107", "Half-open len= and snr= intervals keep their exclusive end")
{
	PacketFilter f;
	fixture(f);
	FilterRule r = R();
	r.len.lo = 0;
	r.len.hi = 10;
	r.len.flags = FILTER_IV_LO_INC;
	add(f, r);
	const struct {
		uint16_t len;
		uint8_t want;
	} lens[] = { { 9, DROP }, { 10, ALLOW }, { 20, ALLOW } };
	for (const auto &c : lens) {
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, c.len);
		CHECK(f.checkPacket(&p, 0, "unscoped", 0) == c.want);
	}

	PacketFilter g;
	fixture(g);
	FilterRule s = R();
	s.snr.lo = (uint16_t)(int16_t)-20;
	s.snr.hi = 20;
	s.snr.flags = FILTER_IV_LO_INC;
	add(g, s);
	const struct {
		int8_t snr;
		uint8_t want;
	} snrs[] = { { -21, ALLOW }, { -20, DROP }, { 19, DROP }, { 20, ALLOW }, { 40, ALLOW } };
	for (const auto &c : snrs) {
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, 10, 1, 1, c.snr);
		CHECK(g.checkPacket(&p, 0, "unscoped", 0) == c.want);
	}
}

/* Oracle: regions X and Y defined, add region=X; a packet arriving in Y is allowed, in X dropped. Region
 * names compare case-sensitively (regions North and north, add region=North: north is allowed). */
TEST(OneCharRegion, "FILT-CORE-108", "A one-character region list is a predicate like any other; names are case-sensitive")
{
	PacketFilter f;
	fixture(f);
	FilterRule r = R();
	strcpy(r.regions, "X");
	add(f, r);
	mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
	CHECK(f.checkPacket(&p, 0, "Y", 0) == ALLOW);
	CHECK(f.checkPacket(&p, 0, "X", 0) == DROP);
	CHECK(f.checkPacket(&p, 0, "x", 0) == ALLOW);
}

/* Oracle: add chanhash=11; a direct GRP_TXT addressed to the node (path [ee]) with payload [11] is dropped,
 * with payload [12] allowed. */
TEST(ChanHashOneBytePayload, "FILT-CORE-109", "chanhash= judges a group payload of a single byte")
{
	PacketFilter f;
	fixture(f);
	FilterRule r = R();
	r.chan_hash = 0x11;
	r.chan_flags = FILTER_CHANFLG_HASH_SET;
	add(f, r);
	mesh::Packet p = pkt(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_GRP_TXT, 1);
	p.path[0] = 0xEE;
	p.payload[0] = 0x11;
	CHECK(f.checkPacket(&p, 0, NULL, 0) == DROP);
	p.payload[0] = 0x12;
	CHECK(f.checkPacket(&p, 0, NULL, 0) == ALLOW);
}

/* Oracle: add throttle=60; a Public GRP_TXT: content=allow check=allow, then dump hits=0 tpass=1. */
TEST(StashedThrottlePass, "FILT-CORE-110",
     "A throttle pass decided in checkContent is stashed: checkPacket does not evaluate the rule again")
{
	PacketFilter f;
	fixture(f);
	FilterRule r = R();
	r.throttle = 60;
	add(f, r);
	CHECK(content(f, PAYLOAD_TYPE_GRP_TXT, body("A: x")) == ALLOW);
	CHECK(f.ruleStats(0).hits == 0);
	CHECK(f.ruleStats(0).throttle_pass == 1);
}

/* Oracle: add throttle=60; a packet at 0 and at 2^32 + 1000 ms: both allowed, tpass=2 hits=0. */
TEST(ThrottleElapsed64, "FILT-CORE-111", "throttle= measures elapsed time in 64 bits")
{
	PacketFilter f;
	fixture(f);
	FilterRule r = R();
	r.throttle = 60;
	add(f, r);
	mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
	CHECK(f.checkPacket(&p, 0, "unscoped", 0) == ALLOW);
	CHECK(f.checkPacket(&p, (1ull << 32) + 1000, "unscoped", 0) == ALLOW);
	CHECK(f.ruleStats(0).throttle_pass == 2);
	CHECK(f.ruleStats(0).hits == 0);
}

/* Oracle: hops=3 and hops=[3,3] drop three 2-byte hashes, hops=6 does not. */
TEST(HopsCountsHashes, "FILT-CORE-112", "hops= counts path hashes, not path bytes")
{
	const struct {
		uint16_t lo, hi;
		uint8_t want;
	} cases[] = { { 3, 3, DROP }, { 6, 6, ALLOW } };
	for (const auto &c : cases) {
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.hops.lo = c.lo;
		r.hops.hi = c.hi;
		r.hops.flags = FILTER_IV_LO_INC | FILTER_IV_HI_INC;
		add(f, r);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG, 10, 2, 3);
		CHECK(f.checkPacket(&p, 0, "unscoped", 0) == c.want);
	}
}

namespace {

/* Advert origin key k at the limiter's payload offsets. */
mesh::Packet advertOf(uint32_t k, uint8_t route = ROUTE_TYPE_FLOOD, uint8_t type = PAYLOAD_TYPE_ADVERT)
{
	mesh::Packet p = pkt(route, type, 100);
	const uint8_t key[4] = { (uint8_t)(1 + (k >> 16) % 250), (uint8_t)(k >> 8), (uint8_t)k, 0x5A };
	const int off[4] = { 8, 14, 20, 26 };
	for (int i = 0; i < 4; i++) p.payload[off[i]] = k ? key[i] : 0;
	return p;
}

/* What the repeater does with an advert it may relay: check, then record the relay when allowed. */
uint8_t relay(PacketFilter &f, const mesh::Packet &p, uint64_t now_ms)
{
	const uint8_t v = f.checkPacket(&p, now_ms, "unscoped", 0);
	if (v != DROP) f.onForwardAllowed(&p, now_ms);
	return v;
}

}

/* Oracle: ratelimit advert 2, an advert relayed, then 1 s later: the advert again drop, a TXT_MSG with the same
 * payload allow, the advert as transport flood drop, off/on then the advert drop; dump lim=3. */
TEST(LimiterJudgesFloodAdverts, "FILT-CORE-113",
     "The advert limiter judges flood adverts only, transport flood included; off/on keeps its cache")
{
	PacketFilter f;
	fixture(f);
	f.setAdvertRatelimit(2);
	const mesh::Packet a = advertOf(0x010203);
	CHECK(relay(f, a, 0) == ALLOW);
	CHECK(f.checkPacket(&a, 1000, "unscoped", 0) == DROP);
	mesh::Packet msg = advertOf(0x010203, ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
	CHECK(f.checkPacket(&msg, 1000, "unscoped", 0) == ALLOW);
	mesh::Packet tf = advertOf(0x010203, ROUTE_TYPE_TRANSPORT_FLOOD);
	CHECK(f.checkPacket(&tf, 1000, "unscoped", 0) == DROP);
	f.setEnabled(false);
	f.setEnabled(true);
	CHECK(f.checkPacket(&a, 1000, "unscoped", 0) == DROP);
	CHECK(f.limiterDrops() == 3);
}

/* The reference held 512 origins before 06cfe802; its Bloom history has no such limit, and a build with smaller
 * buckets takes FILTER_ADVERT_BUCKET_ORIGINS a slice (FILT-CORE-182). An advert held back for
 * an origin never relayed (a false positive) is not relayed, and counts among those held back below. */
TEST(LimiterNoOriginLimit, "FILT-CORE-114",
     "The advert history forgets no origin it took within the window, however many it takes; an all-zero key is no special case")
{
	PacketFilter f;
	fixture(f);
	f.setAdvertRatelimit(2);
	const uint32_t origins = FILTER_ADVERT_BUCKET_ORIGINS < 545 ? FILTER_ADVERT_BUCKET_ORIGINS : 545;
	for (uint32_t k = 1; k <= origins; k++) relay(f, advertOf(k), 0);
	for (uint32_t k = 1; k <= origins; k++) {
		const mesh::Packet p = advertOf(k);
		CHECK(f.checkPacket(&p, 1000, "unscoped", 0) == DROP);
	}

	PacketFilter g;
	fixture(g);
	g.setAdvertRatelimit(2);
	const mesh::Packet zero = advertOf(0);
	CHECK(relay(g, advertOf(1), 0) == ALLOW);
	CHECK(g.advertCacheCount(0) == 1);
	CHECK(relay(g, zero, 1000) == ALLOW);
	CHECK(g.advertCacheCount(1000) == 2);
	CHECK(g.checkPacket(&zero, 2000, "unscoped", 0) == DROP);
}

/* Reference AdvertRateLimiter: slices of ceil(60 / 7) minutes, a bucket cleared when its slice is 8 old. */
TEST(LimiterWindowEnd, "FILT-CORE-115", "A one-hour advert window relayed at boot ends exactly 72 minutes later: seven slices of 9 minutes, and one more")
{
	PacketFilter f;
	fixture(f);
	f.setAdvertRatelimit(1);
	const mesh::Packet a = advertOf(7);
	CHECK(relay(f, a, 0) == ALLOW);
	CHECK(f.checkPacket(&a, 72 * 60000 - 1, "unscoped", 0) == DROP);
	CHECK(f.checkPacket(&a, 72 * 60000, "unscoped", 0) == ALLOW);
}

/* Oracle: rules type=ack, throttle=60; TXT_MSG air=7 at 0 (pass) and 1000 (drop); dump rule 1 air=7 tseen=1
 * tlast=0 hits=1; del 0; the same as rule 0; at 2000 drop, hits=2 tpass=1. */
TEST(DeleteKeepsState, "FILT-CORE-116", "Rules that move down on delete keep their throttle window and airtime")
{
	if (!fits("DeleteKeepsState", 2, 1)) return;
	PacketFilter f;
	fixture(f);
	FilterRule a = R();
	a.type_mask = FILTER_TYPE_ACK;
	add(f, a);
	FilterRule b = R();
	b.throttle = 60;
	add(f, b);
	mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_TXT_MSG);
	CHECK(f.checkPacket(&p, 0, "unscoped", 7) == ALLOW);
	CHECK(f.checkPacket(&p, 1000, "unscoped", 7) == DROP);
	f.delRule(0);
	CHECK(f.ruleStats(0).air_ms == 7);
	CHECK(f.ruleStats(0).hits == 1);
	CHECK(f.ruleStats(0).throttle_pass == 1);
	CHECK(f.checkPacket(&p, 2000, "unscoped", 7) == DROP);
	CHECK(f.ruleStats(0).hits == 2);
	CHECK(f.ruleStats(0).throttle_pass == 1);
}

namespace {

/* Public as the oracle dumps it: 8b3387e9c5cdea6ac9e5edbaa115cd72, 16 bytes, hash 11. */
void checkPublic(const FilterChannel &c)
{
	const Bytes key = fromHex("8b3387e9c5cdea6ac9e5edbaa115cd72");
	CHECK(strcmp(c.name, "Public") == 0);
	CHECK(c.secret_len == 16 && c.hash == 0x11);
	CHECK(memcmp(c.secret, key.data(), 16) == 0);
	for (int i = 16; i < FILTER_CHAN_SECRET_LEN; i++) CHECK(c.secret[i] == 0);
}

/* A '#name' channel: key sha256(name)[0..15], hash as the oracle printed it. */
void checkHashtag(const FilterChannel &c, const char *name, uint8_t hash)
{
	const mesh::GroupChannel want = hashtagChannel(name);
	CHECK(strcmp(c.name, name) == 0);
	CHECK(c.secret_len == 16 && c.hash == hash);
	CHECK(memcmp(c.secret, want.secret, sizeof(c.secret)) == 0);
}

}

/* Oracle: 32 rules, chan add #k; del 31 then del 0: rules 31/32 then 30/32, chan list 0:Public:11 1:#k:94. */
TEST(DeleteFromFullList, "FILT-CORE-117", "Deleting from a full rule list leaves the other rules and the channels intact")
{
	PacketFilter f;
	fixture(f);
	const bool two = FILTER_MAX_CHANNELS >= 2;
	if (two) CHECK(f.addChannel("#k", NULL) == 1);
	FilterRule r = R();
	r.type_mask = FILTER_TYPE_ACK;
	while (f.numRules() < FILTER_MAX_RULES) add(f, r);
	f.delRule(FILTER_MAX_RULES - 1);
	CHECK(f.numRules() == FILTER_MAX_RULES - 1);
	if (FILTER_MAX_RULES >= 2) {
		f.delRule(0);
		CHECK(f.numRules() == FILTER_MAX_RULES - 2);
	}
	for (int i = 0; i < f.numRules(); i++) CHECK(f.rule(i).type_mask == FILTER_TYPE_ACK);
	CHECK(f.numChannels() == (two ? 2 : 1));
	checkPublic(f.channel(0));
	if (two) checkHashtag(f.channel(1), "#k", 0x94);
}

/* Oracle: chan add #a, #b; 31 rules type=ack and rule 31 chan=#b; chan del #a: chan list 0:Public:11 1:#b:F3,
 * rule 31 cmask 00000002, rules 32/32. Up to six more '#' channels (keys and hashes by the companion
 * convention) fill the store behind them, so a write past the rule array would land in one. */
TEST(DeleteChannelFullList, "FILT-CORE-118", "Deleting a channel with a full rule list remaps the last rule and corrupts nothing")
{
	if (!fits("DeleteChannelFullList", 1, 3)) return;
	PacketFilter f;
	fixture(f);
	CHECK(f.addChannel("#a", NULL) == 1);
	CHECK(f.addChannel("#b", NULL) == 2);
	std::vector<std::string> more;
	for (int i = 0; i < 6 && f.numChannels() < FILTER_MAX_CHANNELS; i++) {
		more.push_back("#more" + std::to_string(i));
		CHECK(f.addChannel(more.back().c_str(), NULL) == 3 + i);
	}
	FilterRule r = R();
	r.type_mask = FILTER_TYPE_ACK;
	while (f.numRules() < FILTER_MAX_RULES - 1) add(f, r);
	FilterRule c = R();
	c.chan_mask = 1u << 2;
	c.chan_flags = FILTER_CHANFLG_MASK_SET;
	add(f, c);
	f.delChannel(1);
	CHECK(f.numRules() == FILTER_MAX_RULES);
	CHECK(f.numChannels() == 2 + (int)more.size());
	checkPublic(f.channel(0));
	checkHashtag(f.channel(1), "#b", 0xF3);
	for (size_t i = 0; i < more.size(); i++) {
		checkHashtag(f.channel(2 + (int)i), more[i].c_str(), hashtagChannel(more[i].c_str()).hash[0]);
	}
	CHECK(f.rule(FILTER_MAX_RULES - 1).chan_mask == (1u << 1));
	for (int i = 0; i < FILTER_MAX_RULES - 1; i++) CHECK(f.rule(i).chan_mask == 0 && f.rule(i).type_mask == FILTER_TYPE_ACK);
}

/* Oracle (32 channels, j = 5): rules chan=#c31, chan=#c05; chan del #c30: get 0 chan=#c31, get 1 chan=#c05;
 * chan del #c31: cmask 00000000 and 00000020. A new store, rule chan=#c05, chan del #c31: cmask 00000020. */
TEST(DeleteTopChannels, "FILT-CORE-119", "Deleting one of the top two channels of a full store remaps every mask")
{
	const int C = FILTER_MAX_CHANNELS;
	if (!fits("DeleteTopChannels", 2, 4)) return;
	const int j = C - 3 < 5 ? C - 3 : 5;
	PacketFilter f;
	fixture(f);
	for (int i = 1; i < C; i++) CHECK(f.addChannel(("#c" + std::to_string(i)).c_str(), NULL) == i);
	FilterRule a = R();
	a.chan_mask = 1u << (C - 1);
	a.chan_flags = FILTER_CHANFLG_MASK_SET;
	add(f, a);
	FilterRule b = R();
	b.chan_mask = 1u << j;
	b.chan_flags = FILTER_CHANFLG_MASK_SET;
	add(f, b);
	f.delChannel(C - 2);
	CHECK(f.rule(0).chan_mask == (1u << (C - 2)));
	CHECK(strcmp(f.channel(C - 2).name, ("#c" + std::to_string(C - 1)).c_str()) == 0);
	CHECK(f.rule(1).chan_mask == (1u << j));
	f.delChannel(C - 2);
	CHECK(f.rule(0).chan_mask == 0);
	CHECK(f.rule(1).chan_mask == (1u << j));

	PacketFilter g;
	fixture(g);
	for (int i = 1; i < C; i++) CHECK(g.addChannel(("#c" + std::to_string(i)).c_str(), NULL) == i);
	add(g, b);
	g.delChannel(C - 1);
	CHECK(g.rule(0).chan_mask == (1u << j));
}

namespace {

uint16_t crc16(const uint8_t *data, size_t len)
{
	uint16_t crc = 0xFFFF;
	for (size_t i = 0; i < len; i++) {
		crc ^= (uint16_t)(data[i] << 8);
		for (int b = 0; b < 8; b++) crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
	}
	return crc;
}

/* A drop rule record (reference v7 layout, hand-built): chan mask at 48, chan flags at 53, path bytes at 22,
 * entry lengths at 38, count at 42; CRC-16/CCITT-FALSE little-endian at 188. */
Bytes ruleRecord(uint32_t chan_mask, uint8_t chan_flags, uint8_t path_count = 0, Bytes path_len = { 0, 0, 0, 0 })
{
	Bytes p(188, 0);
	p[0] = 1;
	p[1] = FILTER_ACT_DROP;
	for (int i = 0; i < 16; i++) p[22 + i] = 0x10;
	for (int i = 0; i < 4; i++) p[38 + i] = path_len[i];
	p[42] = path_count;
	for (int i = 0; i < 4; i++) p[48 + i] = (uint8_t)(chan_mask >> (8 * i));
	p[53] = chan_flags;
	const uint16_t crc = crc16(p.data(), p.size());
	p.push_back((uint8_t)crc);
	p.push_back((uint8_t)(crc >> 8));
	return p;
}

/* A channel record: name (16), secret (32, zero-padded), length, hash. */
Bytes channelRecord(const char *name, const mesh::GroupChannel &ch, uint8_t secret_len = 16)
{
	Bytes c(50, 0);
	memcpy(c.data(), name, strlen(name));
	memcpy(&c[16], ch.secret, 16);
	c[48] = secret_len;
	c[49] = ch.hash[0];
	return c;
}

}

/* Oracle: a file with one rule (chan= mask 80000001) and 32 channel records, the last with key length 0, loads
 * 31 channels and cmask 00000001; with only the 31 good records, also cmask 00000001. */
TEST(LoadConfinesTopBit, "FILT-CORE-120", "A rule mask naming channel 31 is confined when 31 channels are adopted")
{
	for (int records = 31; records <= 32; records++) {
		Bytes file = { FILTER_FILE_VERSION, 1, 1, (uint8_t)records, 0, 0, 0 };
		const Bytes rule = ruleRecord(0x80000001u, FILTER_CHANFLG_MASK_SET);
		file.insert(file.end(), rule.begin(), rule.end());
		const Bytes pub = channelRecord("Public", publicChannel());
		file.insert(file.end(), pub.begin(), pub.end());
		for (int i = 1; i < records; i++) {
			const std::string name = "#c" + std::to_string(i);
			const Bytes c = channelRecord(name.c_str(), hashtagChannel(name.c_str()), i == 31 ? 0 : 16);
			file.insert(file.end(), c.begin(), c.end());
		}
		PacketFilter f;
		const FilterLoadResult res = loadBytes(f, file);
		const int adopted = FILTER_MAX_CHANNELS < 31 ? FILTER_MAX_CHANNELS : 31;
		CHECK(res == (records == 31 && FILTER_MAX_CHANNELS >= 31 ? FilterLoadResult::Loaded : FilterLoadResult::Salvaged));
		CHECK(f.numRules() == 1);
		CHECK(f.numChannels() == adopted);
		CHECK(f.rule(0).chan_mask == 0x00000001u);
	}
}

/* Oracle: one-rule files with path count 1 and entry length 0 or 5, count 2 with lengths 1,0 and count 4 with
 * lengths 1,1,1,0 load no rule; count 1 length 1, count 2 lengths 1,1 and count 4 lengths 1,1,1,1 load it. */
TEST(PathEntryLength, "FILT-CORE-121", "A rule record whose path entry length is 0 or above 4 is refused")
{
	const struct {
		uint8_t count;
		Bytes len;
		bool ok;
	} cases[] = {
		{ 1, { 0, 0, 0, 0 }, false }, { 1, { 5, 0, 0, 0 }, false }, { 1, { 1, 0, 0, 0 }, true },
		{ 2, { 1, 0, 0, 0 }, false }, { 2, { 1, 1, 0, 0 }, true },  { 4, { 1, 1, 1, 1 }, true },
		{ 4, { 1, 1, 1, 0 }, false },
	};
	for (const auto &c : cases) {
		const Bytes rec = ruleRecord(0, 0, c.count, c.len);
		FilterRule r;
		CHECK(filterDecodeRule(rec.data(), &r) == c.ok);
	}
}

/* Oracle: edits (a rule, a channel, ratelimit 3, off), then wipe: enabled=1 rl=0 lim=0 cache=0 abort=0 saved=0
 * eval=0 rules=0 chans=1, Public. Here the first boot's state is off (PARITY #13), so the edits end with the
 * filter on. */
TEST(ResetFreshAfterEdits, "FILT-CORE-122", "resetFresh() after edits leaves exactly a first boot's state")
{
	PacketFilter f;
	fixture(f);
	FilterRule r = R();
	r.type_mask = FILTER_TYPE_ACK;
	add(f, r);
	if (FILTER_MAX_CHANNELS >= 2) CHECK(f.addChannel("#x", NULL) == 1);
	f.setAdvertRatelimit(3);
	mesh::Packet ack = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ACK);
	CHECK(f.checkPacket(&ack, 0, "unscoped", 5) == DROP);
	f.resetFresh();
	CHECK(!f.isEnabled());   /* PARITY #13: on in the reference */
	CHECK(f.numRules() == 0);
	CHECK(f.numChannels() == 1);
	checkPublic(f.channel(0));
	CHECK(f.advertRatelimit() == 0 && f.advertCacheCount(0) == 0 && f.limiterDrops() == 0);
	CHECK(f.budgetAborts() == 0 && f.airSavedMs() == 0 && f.airEvaluatedMs() == 0);
}

/* Reference KeyedChannel.h:54-60 (parseChannelSpec, not reachable through the oracle's CLI, which refuses these
 * values earlier): a '#' value is 2..15 bytes and a valid name; anything else is 32 or 64 hex digits. */
TEST(AddChannelKeyForms, "FILT-CORE-123",
     "addChannel refuses a 48-digit key, a '#' value over 15 bytes and a '#' value that is no valid name")
{
	PacketFilter f;
	fixture(f);
	if (!fits("AddChannelKeyForms", 0, 2)) return;
	const std::string hex48(48, 'a');
	const std::string long16 = "#" + std::string(15, 'k');
	const std::string ok15 = "#" + std::string(14, 'k');
	f.takeEdited();
	CHECK(f.addChannel("x", hex48.c_str()) == -1);
	CHECK(f.addChannel("x", long16.c_str()) == -1);
	CHECK(f.addChannel("x", "#a,b") == -1);
	CHECK(f.numChannels() == 1 && !f.takeEdited());
	CHECK(f.addChannel("x", ok15.c_str()) == 1);
	CHECK(memcmp(f.channel(1).secret, hashtagChannel(ok15.c_str()).secret, 16) == 0);
}

namespace {

/* Accepts writes until call number fail_on (1-based), which it refuses; later calls are accepted again. */
class FailingWriter : public FilterWriter {
public:
	explicit FailingWriter(int fail_on) : _fail_on(fail_on) {}

	bool write(const uint8_t *, size_t) override { return ++_calls != _fail_on; }

private:
	int _fail_on;
	int _calls = 0;
};

}

/* Reference PacketFilter.cpp:814-829: the save body returns false at the first short write, header included. */
TEST(SaveFailures, "FILT-CORE-124", "save() fails when the header, a rule record or a channel record cannot be written")
{
	PacketFilter empty;
	empty.resetEmpty();
	FailingWriter header(1);
	CHECK(!empty.save(header));

	PacketFilter one;
	one.resetEmpty();
	CHECK(one.addRule() == 0);
	FailingWriter rule(2);
	CHECK(!one.save(rule));

	PacketFilter chan;
	chan.resetFresh();
	FailingWriter channel(2);
	CHECK(!chan.save(channel));
}

/* Oracle: no rules, a Public GRP_TXT: content=allow. */
TEST(ContentNoRules, "FILT-CORE-125", "checkContent with no rules answers ALLOW")
{
	PacketFilter f;
	fixture(f);
	CHECK(content(f, PAYLOAD_TYPE_GRP_TXT, body("A: x")) == ALLOW);
	CHECK(content(f, PAYLOAD_TYPE_GRP_DATA, body("A: x")) == ALLOW);
}

/* Oracle: one-rule files whose interval flags carry bit 0x20 or 0x40 in two intervals (hops and len, len and snr,
 * hops and snr) load no rule; all flags zero loads it. Reference validRule() checks each interval's flags. */
TEST(IntervalFlagsEach, "FILT-CORE-126", "An unknown interval flag bit is refused in every interval, also when two intervals carry it")
{
	const struct {
		uint8_t hops, len, snr;
		bool ok;
	} cases[] = {
		{ 0x20, 0x20, 0, false }, { 0, 0x20, 0x20, false }, { 0x20, 0, 0x20, false },
		{ 0x40, 0x40, 0, false }, { 0x20, 0, 0, false },    { 0, 0, 0, true },
	};
	for (const auto &c : cases) {
		Bytes rec = ruleRecord(0, 0);
		rec[4 + 4] = c.hops;
		rec[10 + 4] = c.len;
		rec[16 + 4] = c.snr;
		const uint16_t crc = crc16(rec.data(), 188);
		rec[188] = (uint8_t)crc;
		rec[189] = (uint8_t)(crc >> 8);
		FilterRule r;
		CHECK(filterDecodeRule(rec.data(), &r) == c.ok);
	}
}

/* Oracle: a header announcing two rules and no channel, followed by one rule record, loads rules=1 chans=0 (the
 * reference returns true either way, PacketFilter.cpp:782). That some records were not adopted is reported as
 * Salvaged (PacketFilter.h, FilterLoadResult), which the firmware logs. */
TEST(TruncatedNoChannels, "FILT-CORE-127", "A file cut among its rules loads the whole records before the cut and reports Salvaged, with no channel announced too")
{
	Bytes file = { FILTER_FILE_VERSION, 1, 2, 0, 0, 0, 0 };
	const Bytes rule = ruleRecord(0, 0);
	file.insert(file.end(), rule.begin(), rule.end());
	PacketFilter f;
	CHECK(loadBytes(f, file) == FilterLoadResult::Salvaged);
	CHECK(f.numRules() == 1 && f.numChannels() == 0);
}
