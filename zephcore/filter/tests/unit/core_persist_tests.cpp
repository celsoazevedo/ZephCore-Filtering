/*
 * SPDX-License-Identifier: MIT
 * PacketFilter persistence: save/load over streams, what each kind of damaged file loads as, capacity,
 * fault injection, and the dirty/edit tracking the firmware glue saves by.
 *
 * Expectations are transcribed from the reference's test/test_packet_filter/test_packet_filter.cpp
 * (jhuebert/MeshCore repeater-filter @ 602d3f4b) or are golden outcomes produced by the reference itself;
 * each block names its source. The reference's v3..v6 fixtures are rewritten at v7 offsets.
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

/* A fresh node, no rules, filter on (here a fresh node starts off, PARITY #13), nothing unsaved. */
static void fixture(PacketFilter &f)
{
	f.resetFresh();
	f.clearRules();
	f.setEnabled(true);
	f.markSaved();
	f.takeEdited();
}

static FilterRule R()
{
	FilterRule r;
	memset(&r, 0, sizeof(r));
	r.enabled = true;
	r.action = FILTER_ACT_DROP;
	return r;
}

static int add(PacketFilter &f, const FilterRule &r)
{
	int idx = f.addRule();
	CHECK(idx >= 0 && f.updateRule(idx, r));
	return idx;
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

static mesh::Packet pkt(uint8_t route, uint8_t type, uint16_t payload_len = 10, uint8_t hsz = 1, uint8_t hops = 0)
{
	mesh::Packet p;
	clearPacket(p);
	p.header = (uint8_t)((route & PH_ROUTE_MASK) | ((type & PH_TYPE_MASK) << PH_TYPE_SHIFT));
	p.setPathHashSizeAndCount(hsz, hops);
	p.payload_len = payload_len;
	for (unsigned e = 0; e < hops; e++) {
		for (unsigned b = 0; b < hsz; b++) p.path[e * hsz + b] = pathPatternByte(e, b);
	}
	return p;
}

static uint32_t fnv(const std::vector<uint8_t> &b)
{
	uint32_t h = 2166136261u;
	for (uint8_t x : b) {
		h ^= x;
		h *= 16777619u;
	}
	return h;
}

static bool sameBytes(const std::vector<uint8_t> &a, const std::vector<uint8_t> &b)
{
	return a.size() == b.size() && (a.empty() || memcmp(a.data(), b.data(), a.size()) == 0);
}

/* Field-by-field equality (the struct has padding). */
static bool sameRule(const FilterRule &a, const FilterRule &b)
{
	uint8_t x[FILTER_RULE_PAYLOAD_BYTES], y[FILTER_RULE_PAYLOAD_BYTES];
	return a.enabled == b.enabled && a.action == b.action && a.type_mask == b.type_mask &&
	       a.route_mask == b.route_mask && a.hops.lo == b.hops.lo && a.hops.hi == b.hops.hi &&
	       a.hops.flags == b.hops.flags && a.len.lo == b.len.lo && a.len.hi == b.len.hi &&
	       a.len.flags == b.len.flags && a.snr.lo == b.snr.lo && a.snr.hi == b.snr.hi &&
	       a.snr.flags == b.snr.flags && memcmp(&a.path, &b.path, sizeof(a.path)) == 0 &&
	       a.hash_size_mask == b.hash_size_mask && a.chan_mask == b.chan_mask && a.chan_hash == b.chan_hash &&
	       a.chan_flags == b.chan_flags && memcmp(a.sender, b.sender, sizeof(a.sender)) == 0 &&
	       memcmp(a.text, b.text, sizeof(a.text)) == 0 && memcmp(a.regions, b.regions, sizeof(a.regions)) == 0 &&
	       a.prob == b.prob && a.throttle == b.throttle &&
	       (filterEncodeRulePayload(a, x), filterEncodeRulePayload(b, y), memcmp(x, y, sizeof(x)) == 0);
}

/* the reference test's oldRuleRecord() content at v7: enabled, drop, type=advert, hops=[2,4],
 * sender="Bot", text="hi", region=TestNorth, prob=50, throttle=1000 */
static FilterRule refRule()
{
	FilterRule r = R();
	r.type_mask = FILTER_TYPE_ADVERT;
	r.hops = iv(2, 4, INC);
	strcpy(r.sender, "Bot");
	strcpy(r.text, "hi");
	strcpy(r.regions, "TestNorth");
	r.prob = 50;
	r.throttle = 1000;
	return r;
}

/* header + rules + channels, encoded by hand from the record functions */
static std::vector<uint8_t> fileOf(uint8_t enabled, uint16_t hours, const std::vector<FilterRule> &rules,
				   const std::vector<FilterChannel> &chans)
{
	std::vector<uint8_t> f;
	FilterFileHeader h = { enabled, (uint8_t)rules.size(), (uint8_t)chans.size(), hours };
	uint8_t hdr[FILTER_FILE_HEADER_BYTES];
	filterEncodeHeader(h, hdr);
	f.insert(f.end(), hdr, hdr + sizeof(hdr));
	for (const FilterRule &r : rules) {
		uint8_t rec[FILTER_RULE_RECORD_BYTES];
		filterEncodeRule(r, rec);
		f.insert(f.end(), rec, rec + sizeof(rec));
	}
	for (const FilterChannel &c : chans) {
		uint8_t rec[FILTER_CHANNEL_RECORD_BYTES];
		filterEncodeChannel(c, rec);
		f.insert(f.end(), rec, rec + sizeof(rec));
	}
	return f;
}

static FilterChannel publicRecord()
{
	FilterChannel c;
	memset(&c, 0, sizeof(c));
	strcpy(c.name, "Public");
	memcpy(c.secret, PUBLIC_CHANNEL_PSK, sizeof(PUBLIC_CHANNEL_PSK));
	c.secret_len = 16;
	c.hash = 0x11;
	return c;
}

static FilterChannel namedRecord(const char *name)
{
	FilterChannel c;
	memset(&c, 0, sizeof(c));
	strcpy(c.name, name);
	memset(c.secret, 0xAB, 16);
	c.secret_len = 16;
	c.hash = 0x22;
	return c;
}

/* patch one byte of rule record `rule` and re-attach a valid CRC (reference patchRule0Byte()) */
static void patchRule(std::vector<uint8_t> &f, int rule, size_t off, uint8_t v)
{
	uint8_t *rec = &f[FILTER_FILE_HEADER_BYTES + rule * FILTER_RULE_RECORD_BYTES];
	rec[off] = v;
	uint16_t crc = filterCrc16(rec, FILTER_RULE_PAYLOAD_BYTES);
	rec[188] = (uint8_t)crc;
	rec[189] = (uint8_t)(crc >> 8);
}

/* ---------------------------------------------------------------- round trips */

TEST(persistRoundTrip, "FILT-CORE-070", "Save then load keeps every setting; counters and rate state are RAM only")
{
	/* SaveLoadRoundtripPreservesConfig; DisabledStatePersists */
	if (fits("SaveLoadRoundtripPreservesConfig", 1, 2)) {
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(5);
		CHECK(f.addChannel("#chan32", "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899") == 1);
		FilterRule r = R();
		r.chan_mask = 0x2;
		r.chan_flags = FILTER_CHANFLG_MASK_SET;
		r.hops = iv(2, 0, INC | FILTER_IV_HI_ANY);
		r.type_mask = FILTER_TYPE_GRP_TXT | FILTER_TYPE_GRP_DATA;
		strcpy(r.regions, "TestNorth,unscoped");
		r.action = FILTER_ACT_FORWARD;
		strcpy(r.sender, "^X");
		strcpy(r.text, "^y");
		add(f, r);
		std::vector<uint8_t> bytes = saveBytes(f);
		PacketFilter g;
		CHECK(loadBytes(g, bytes) == FilterLoadResult::Loaded);
		CHECK(g.advertRatelimit() == 5 && g.isEnabled() && g.numRules() == 1 && g.numChannels() == 2);
		CHECK(sameRule(g.rule(0), f.rule(0)));
		CHECK(memcmp(&g.channel(1), &f.channel(1), sizeof(FilterChannel)) == 0);
		CHECK(sameBytes(saveBytes(g), bytes));
		f.setEnabled(false);
		CHECK(loadBytes(g, saveBytes(f)) == FilterLoadResult::Loaded);
		CHECK(!g.isEnabled());
	}
	/* SaveLoadRoundtripPreservesPathAndIntervals */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.path.bytes[0][0] = 0xA1;
		r.path.bytes[0][1] = 0xB2;
		r.path.bytes[1][0] = 0xCC;
		r.path.len[0] = 2;
		r.path.len[1] = 1;
		r.path.count = 2;
		r.path.pos = FILTER_PATH_FIRST | FILTER_PATH_LAST;
		r.hash_size_mask = 0x03;
		r.len = iv(10, 20, INC);
		r.chan_hash = 0xAA;
		r.chan_flags = FILTER_CHANFLG_HASH_SET;
		r.snr = iv(-12, 2, INC);
		add(f, r);
		PacketFilter g;
		CHECK(loadBytes(g, saveBytes(f)) == FilterLoadResult::Loaded);
		const FilterRule &b = g.rule(0);
		CHECK(b.path.count == 2 && b.path.pos == (FILTER_PATH_FIRST | FILTER_PATH_LAST));
		CHECK(b.path.len[0] == 2 && b.path.bytes[0][0] == 0xA1 && b.path.bytes[0][1] == 0xB2);
		CHECK(b.path.len[1] == 1 && b.path.bytes[1][0] == 0xCC);
		CHECK(b.hash_size_mask == 0x03 && b.len.lo == 10 && b.len.hi == 20);
		CHECK(b.chan_flags == FILTER_CHANFLG_HASH_SET && b.chan_hash == 0xAA);
		CHECK(b.snr.lo == (uint16_t)(int16_t)-12 && b.snr.hi == 2);
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, 15, 2, 2);
		p.path[0] = 0xA1;
		p.path[1] = 0xB2;
		p.path[2] = 0xCC;
		p.payload[0] = 0xAA;
		CHECK(g.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_DROP);
	}
	/* StatsAreNeverPersisted; ThrottleV6RoundTrip; StatsAndRateStateStayRamOnlyAcrossAStagedSave;
	 * AirSavedRamOnly */
	if (fits("StatsAreNeverPersisted", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		a.type_mask = FILTER_TYPE_ADVERT;
		a.throttle = 60;
		add(f, a);
		a.throttle = 65535;
		add(f, a);
		f.setAdvertRatelimit(12);
		mesh::Packet adv = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 1, 2);
		CHECK(f.checkPacket(&adv, 0, NULL, 100) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&adv, 1, NULL, 100) == FILTER_ACT_DROP);
		f.onForwardAllowed(&adv, 1);
		CHECK(f.ruleStats(0).hits == 1 && f.ruleStats(0).throttle_pass == 1 && f.airSavedMs() == 100);
		PacketFilter g;
		CHECK(loadBytes(g, saveBytes(f)) == FilterLoadResult::Loaded);
		CHECK(g.rule(0).throttle == 60 && g.rule(1).throttle == 65535 && g.advertRatelimit() == 12);
		for (int i = 0; i < 2; i++) {
			CHECK(g.ruleStats(i).hits == 0 && g.ruleStats(i).air_ms == 0 && g.ruleStats(i).throttle_pass == 0);
		}
		CHECK(g.airSavedMs() == 0 && g.airEvaluatedMs() == 0 && g.airSavedPercent() == 0);
		CHECK(g.advertCacheCount(1) == 0 && g.limiterDrops() == 0 && g.budgetAborts() == 0);
		CHECK(g.checkPacket(&adv, 2, NULL, 0) == FILTER_ACT_ALLOW);   /* a free pass again */
	}
	/* NewPayloadTypesRoundTrip; HighPayloadTypesRoundTripAndMatch (persistence part) */
	if (fits("NewPayloadTypesRoundTrip", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.type_mask = FILTER_TYPE_REQ | FILTER_TYPE_ANON_REQ | FILTER_TYPE_TXT_MSG;
		add(f, r);
		r.type_mask = FILTER_TYPE_PATH | FILTER_TYPE_TRACE | FILTER_TYPE_MULTIPART | FILTER_TYPE_CONTROL |
			      FILTER_TYPE_RAW;
		add(f, r);
		std::vector<uint8_t> bytes = saveBytes(f);
		CHECK(bytes[7 + 2] == 0x85 && bytes[7 + 186] == 0x00);
		CHECK(bytes[7 + 190 + 2] == 0x00 && bytes[7 + 190 + 186] == 0x8F);
		PacketFilter g;
		CHECK(loadBytes(g, bytes) == FilterLoadResult::Loaded);
		CHECK(g.rule(0).type_mask == (FILTER_TYPE_REQ | FILTER_TYPE_ANON_REQ | FILTER_TYPE_TXT_MSG));
		CHECK(g.rule(1).type_mask == r.type_mask);
	}
	/* V7PatternLengthsRoundTrip */
	if (fits("V7PatternLengthsRoundTrip", 2, 1)) {
		PacketFilter f;
		fixture(f);
		std::string s31;
		while (s31.size() + 3 <= 31) s31 += "[a]";
		s31 += "a";
		std::string t63;
		while (t63.size() + 3 <= 57) t63 += "[b]";
		t63 += "\\d\\dab";
		CHECK(s31.size() == 31 && t63.size() == 63);
		FilterRule a = R();
		strcpy(a.sender, s31.c_str());
		add(f, a);
		FilterRule b = R();
		strcpy(b.text, t63.c_str());
		add(f, b);
		PacketFilter g;
		CHECK(loadBytes(g, saveBytes(f)) == FilterLoadResult::Loaded);
		CHECK(strcmp(g.rule(0).sender, s31.c_str()) == 0 && strcmp(g.rule(1).text, t63.c_str()) == 0);
	}
	/* ProbPersistsRoundtrip; ProbShownInGetAndPersists (bytes part) */
	if (fits("ProbPersistsRoundtrip", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		r.type_mask = FILTER_TYPE_ADVERT;
		add(f, r);
		r.prob = 75;
		add(f, r);
		std::vector<uint8_t> bytes = saveBytes(f);
		CHECK(memcmp(&bytes[7], &bytes[7 + 190], 190) != 0);
		PacketFilter g;
		CHECK(loadBytes(g, bytes) == FilterLoadResult::Loaded);
		CHECK(g.rule(1).prob == 75);
		CHECK(sameBytes(saveBytes(g), bytes));
	}
	/* MovePersistsOrder */
	if (fits("MovePersistsOrder", 2, 1)) {
		PacketFilter f;
		fixture(f);
		FilterRule a = R();
		a.hops = iv(11, 11, INC);
		add(f, a);
		a.hops = iv(22, 22, INC);
		add(f, a);
		f.moveRule(1, 0);
		std::vector<uint8_t> bytes = saveBytes(f);
		CHECK(bytes[0] == FILTER_FILE_VERSION);
		PacketFilter g;
		CHECK(loadBytes(g, bytes) == FilterLoadResult::Loaded);
		CHECK(g.rule(0).hops.lo == 22 && g.rule(1).hops.lo == 11);
	}
	/* LegacyByteLoadsAsForward: the action byte of a forward rule is 2, at file offset 8 */
	{
		PacketFilter f;
		fixture(f);
		FilterRule r = R();
		strcpy(r.sender, "^Alice");
		r.action = FILTER_ACT_FORWARD;
		add(f, r);
		std::vector<uint8_t> bytes = saveBytes(f);
		CHECK(bytes[8] == 2);
		PacketFilter g;
		CHECK(loadBytes(g, bytes) == FilterLoadResult::Loaded);
		CHECK(g.rule(0).action == FILTER_ACT_FORWARD);
	}
}

TEST(persistCapacity, "FILT-CORE-071", "A configuration at capacity, every field varied, round-trips byte for byte")
{
	/* V7CapacityRoundTrip, extended to vary every field */
	PacketFilter f;
	fixture(f);
	for (int i = 1; i < FILTER_MAX_CHANNELS; i++) {
		char name[16];
		char psk[65];
		snprintf(name, sizeof(name), (i & 1) ? "#c%d" : "named %d", i);
		snprintf(psk, sizeof(psk), "%02x112233445566778899aabbccddee%02x%s", i, (i * 7) & 0xff,
			 (i % 3 == 0) ? "00112233445566778899aabbccddeeff" : "");
		CHECK(f.addChannel(name, (i & 1) ? NULL : psk) == i);
	}
	uint32_t seed = 7;
	for (int i = 0; i < FILTER_MAX_RULES; i++) {
		FilterRule r = R();
		r.enabled = (i % 5) != 1;
		r.action = (i % 3) ? FILTER_ACT_DROP : FILTER_ACT_FORWARD;
		r.type_mask = (uint16_t)(nextRandom(seed) & FILTER_TYPE_MASK_ALL);
		r.route_mask = (uint8_t)(i % 4);
		r.hops = iv(i % 7, 30 - i % 9, (uint8_t)(nextRandom(seed) & 0x1F));
		r.len = iv(i, 184 - i, (uint8_t)(nextRandom(seed) & 0x1F));
		r.snr = iv(-(i * 4), i * 3, (uint8_t)(nextRandom(seed) & 0x1F));
		r.path.count = (uint8_t)(i % 5);
		r.path.pos = (uint8_t)(i % 4);
		for (int e = 0; e < r.path.count; e++) {
			r.path.len[e] = (uint8_t)(1 + (e + i) % 4);
			for (int b = 0; b < r.path.len[e]; b++) r.path.bytes[e][b] = (uint8_t)nextRandom(seed);
		}
		r.hash_size_mask = (uint8_t)(i % 16);
		r.chan_mask = nextRandom(seed) & (FILTER_MAX_CHANNELS >= 32 ? 0xFFFFFFFFu : (1u << FILTER_MAX_CHANNELS) - 1);
		r.chan_hash = (uint8_t)i;
		r.chan_flags = (uint8_t)(i % 4);
		snprintf(r.sender, sizeof(r.sender), "^s%d", i);
		snprintf(r.text, sizeof(r.text), "t%d$", i * 3);
		snprintf(r.regions, sizeof(r.regions), (i & 1) ? "unscoped" : "R%d,unscoped", i);
		r.prob = (uint8_t)(i * 3 % 101);
		r.throttle = (uint16_t)(i * 2047);
		add(f, r);
	}
	CHECK(f.addRule() == -1);
	f.setAdvertRatelimit(FILTER_ADVERT_HOURS_MAX);
	f.setEnabled(false);
	std::vector<uint8_t> bytes = saveBytes(f);
	CHECK(bytes.size() == (size_t)(7 + FILTER_MAX_RULES * 190 + FILTER_MAX_CHANNELS * 50));

	PacketFilter g;
	CHECK(loadBytes(g, bytes) == FilterLoadResult::Loaded);
	CHECK(g.numRules() == FILTER_MAX_RULES && g.numChannels() == FILTER_MAX_CHANNELS);
	CHECK(!g.isEnabled() && g.advertRatelimit() == FILTER_ADVERT_HOURS_MAX);
	for (int i = 0; i < FILTER_MAX_RULES; i++) {
		CHECK(sameRule(g.rule(i), f.rule(i)));
	}
	for (int i = 0; i < FILTER_MAX_CHANNELS; i++) {
		CHECK(memcmp(&g.channel(i), &f.channel(i), sizeof(FilterChannel)) == 0);
	}
	CHECK(sameBytes(saveBytes(g), bytes));

	/* the restored rules decide as the originals, prob rolls included */
	f.setEnabled(true);
	g.setEnabled(true);
	for (int i = 0; i < 300; i++) {
		mesh::Packet p = pkt((uint8_t)(i % 4), (uint8_t)(i % 12), (uint16_t)(i % 185), (uint8_t)(1 + i % 3),
				     (uint8_t)(i % 6));
		p.payload[0] = (uint8_t)i;
		p._snr = (int8_t)(i - 128);
		const char *region = (i % 3 == 0) ? NULL : (i % 3 == 1) ? "unscoped" : "R4";
		CHECK(f.checkPacket(&p, (uint64_t)i * 700, region, 0) == g.checkPacket(&p, (uint64_t)i * 700, region, 0));
	}
}

/* ---------------------------------------------------------------- damaged files */

TEST(persistHeader, "FILT-CORE-072", "Header damage, an unknown version and a missing file each leave a defined state")
{
	/* The empty state they load is off, where the reference's is on (PARITY #13). The file is saved on and
	 * each target filter is switched on first, so that off can only come from the load ignoring the file. */
	PacketFilter f;
	fixture(f);
	add(f, R());
	f.setAdvertRatelimit(9);
	const std::vector<uint8_t> good = saveBytes(f);

	/* UnknownConfigVersionDiscarded: every version but 7, including the unported 3..6 */
	for (int ver = 0; ver < 256; ver++) {
		if (ver == FILTER_FILE_VERSION) continue;
		std::vector<uint8_t> b = good;
		b[0] = (uint8_t)ver;
		PacketFilter g;
		g.resetFresh();
		g.setEnabled(true);
		CHECK(loadBytes(g, b) == FilterLoadResult::UnknownVersion);
		CHECK(g.numRules() == 0 && g.numChannels() == 0 && !g.isEnabled() && g.advertRatelimit() == 0);
		CHECK(!g.isDirty());
	}

	/* BadHeaderRejectsTheWholeFile; a count above 32 is damage at every capacity */
	struct Case { size_t off; uint8_t val; };
	const Case cases[] = {
		{ 1, 2 }, { 1, 0xFF },                                  /* enabled above 1 */
		{ 2, 33 }, { 2, 0xFF },
		{ 3, 33 }, { 3, 0xFF },
		{ 5, 0xD1 },                                            /* window 721 h */
		{ 6, 0x03 },
	};
	for (const Case &c : cases) {
		std::vector<uint8_t> b = good;
		b[c.off] = c.val;
		if (c.off == 5) b[6] = 0x02;
		PacketFilter g;
		g.resetFresh();
		g.setEnabled(true);
		CHECK(loadBytes(g, b) == FilterLoadResult::Damaged);
		CHECK(g.numRules() == 0 && g.numChannels() == 0 && !g.isEnabled() && g.advertRatelimit() == 0);
	}
	/* 720 h is the largest window loaded */
	{
		std::vector<uint8_t> b = good;
		b[5] = 0xD0;
		b[6] = 0x02;
		PacketFilter g;
		CHECK(loadBytes(g, b) == FilterLoadResult::Loaded);
		CHECK(g.advertRatelimit() == 720);
	}
	/* the spare header byte is ignored */
	{
		std::vector<uint8_t> b = good;
		b[4] = 0x5A;
		PacketFilter g;
		CHECK(loadBytes(g, b) == FilterLoadResult::Loaded);
		CHECK(g.numRules() == 1 && g.isEnabled());
	}
	/* short headers; an empty file */
	for (size_t n = 0; n < FILTER_FILE_HEADER_BYTES; n++) {
		PacketFilter g;
		g.resetFresh();
		g.setEnabled(true);
		CHECK(loadBytes(g, good.data(), n) == FilterLoadResult::Damaged);
		CHECK(g.numRules() == 0 && g.numChannels() == 0 && !g.isEnabled() && g.advertRatelimit() == 0);
	}
	/* LoadResetsStateTheFileCannotCarry; ReloadCancelsPendingEdits */
	{
		PacketFilter g;
		g.setAdvertRatelimit(9);
		g.setEnabled(true);
		g.addRule();
		g.addChannel("#x", NULL);
		CHECK(g.isDirty());
		const std::vector<uint8_t> nothing;
		CHECK(loadBytes(g, nothing) == FilterLoadResult::Damaged);
		CHECK(g.advertRatelimit() == 0 && !g.isEnabled() && g.numRules() == 0 && g.numChannels() == 0);
		CHECK(!g.isDirty() && !g.takeEdited());
	}
	/* bytes after the last record that are no extension block: reported, and nothing else changes */
	{
		std::vector<uint8_t> b = good;
		b.push_back(0xFF);
		b.push_back(0x00);
		PacketFilter g;
		CHECK(loadBytes(g, b) == FilterLoadResult::Salvaged);
		CHECK(g.numRules() == 1 && g.rule(0).enabled);
		CHECK(saveBytes(g) == good);
	}
}

TEST(persistRecords, "FILT-CORE-073", "A bad rule record ends the rule list, later records are consumed, masks are confined")
{
	const FilterChannel pub = publicRecord();
	/* V7CrcDetectsCorruptedRecords */
	{
		FilterRule a = R();
		a.type_mask = FILTER_TYPE_ADVERT;
		FilterRule b = R();
		b.type_mask = FILTER_TYPE_GRP_TXT;
		const std::vector<uint8_t> good = fileOf(1, 0, { a, b }, { pub });
		const size_t R0 = 7, R1 = 7 + 190;
		std::vector<uint8_t> x = good;
		x[R1 + 2] ^= 0x01;
		PacketFilter g;
		CHECK(loadBytes(g, x) == FilterLoadResult::Salvaged);
		CHECK(g.numRules() == 1 && g.rule(0).type_mask == FILTER_TYPE_ADVERT && g.numChannels() == 1);
		x = good;
		x[R1 + 188] ^= 0xFF;
		CHECK(loadBytes(g, x) == FilterLoadResult::Salvaged && g.numRules() == 1);
		x = good;
		x[R0 + 100] ^= 0xFF;
		CHECK(loadBytes(g, x) == FilterLoadResult::Salvaged && g.numRules() == 0 && g.numChannels() == 1);
		CHECK(!g.isDirty());
	}
	/* MalformedRuleRecordsAreRejectedNotSanitised; V7RejectsNonzeroPadByte; V7RejectsUndefinedHighTypeBits
	 * (v7 offsets, valid CRC) */
	{
		struct Case { size_t off; uint8_t val; };
		const Case cases[] = {
			{ 0, 2 }, { 1, 0 }, { 3, 0x80 }, { 8, 0x20 }, { 42, FILTER_PATH_SLOTS + 1 }, { 43, 0x80 },
			{ 44, 0x80 }, { 53, 0x80 }, { 182, 200 }, { 186, 0x70 }, { 187, 1 },
		};
		for (const Case &c : cases) {
			std::vector<uint8_t> x = fileOf(1, 0, { refRule(), refRule() }, { pub });
			patchRule(x, 0, c.off, c.val);
			PacketFilter g;
			CHECK(loadBytes(g, x) == FilterLoadResult::Salvaged);
			CHECK(g.numRules() == 0 && g.numChannels() == 1);   /* RejectedRuleRecordDoesNotShiftTheChannelRecords */
			x = fileOf(1, 0, { refRule(), refRule() }, { pub });
			patchRule(x, 1, c.off, c.val);
			CHECK(loadBytes(g, x) == FilterLoadResult::Salvaged);
			CHECK(g.numRules() == 1 && g.numChannels() == 1);
		}
	}
	/* UnterminatedStoredStringRejectsTheRecord (v7 widths) */
	{
		const size_t strs[][2] = { { 54, 32 }, { 86, 64 }, { 150, 32 } };
		for (const auto &s : strs) {
			std::vector<uint8_t> x = fileOf(1, 0, { refRule() }, { pub });
			for (size_t i = 0; i < s[1]; i++) patchRule(x, 0, s[0] + i, 'x');
			PacketFilter g;
			CHECK(loadBytes(g, x) == FilterLoadResult::Salvaged && g.numRules() == 0);
		}
	}
	/* MalformedChannelRecordIsRejected: the channel list ends at the bad record */
	{
		FilterChannel empty = pub;
		empty.name[0] = 0;
		FilterChannel badlen = pub;
		badlen.secret_len = 17;
		PacketFilter g;
		CHECK(loadBytes(g, fileOf(1, 0, { refRule() }, { empty })) == FilterLoadResult::Salvaged);
		CHECK(g.numRules() == 1 && g.numChannels() == 0);
		CHECK(loadBytes(g, fileOf(1, 0, { refRule() }, { pub, badlen, namedRecord("c2") })) ==
		      FilterLoadResult::Salvaged);
		CHECK(g.numChannels() == 1);
		/* a stored hash byte, name tail and key tail are kept as stored and used */
		FilterChannel odd = namedRecord("odd");
		odd.name[10] = 'z';
		odd.secret[20] = 0x5A;
		odd.hash = 0x77;
		CHECK(loadBytes(g, fileOf(1, 0, {}, { odd })) == FilterLoadResult::Loaded);
		CHECK(memcmp(&g.channel(0), &odd, sizeof(odd)) == 0);
		mesh::GroupChannel dest[4];
		uint8_t h[1] = { 0x77 };
		CHECK(g.addRule() == 0);   /* any type: content is read */
		CHECK(g.searchChannelsByHash(h, dest, 4) == 1 && memcmp(dest[0].secret, odd.secret, 32) == 0);
	}
	/* RuleReferencingAnAbsentChannelIsConfinedNotWidened */
	{
		FilterRule r = refRule();
		r.chan_mask = 0xFFFFFFFF;
		r.chan_flags = FILTER_CHANFLG_MASK_SET;
		PacketFilter g;
		CHECK(loadBytes(g, fileOf(1, 0, { r }, { pub })) == FilterLoadResult::Loaded);
		CHECK(g.numRules() == 1 && g.rule(0).chan_mask == 0x01);
		CHECK(loadBytes(g, fileOf(1, 0, { r }, {})) == FilterLoadResult::Loaded);
		CHECK(g.rule(0).chan_mask == 0 && (g.rule(0).chan_flags & FILTER_CHANFLG_MASK_SET));
		/* a truncated rule region reads no channels, so every mask is confined to nothing; both whole
		 * records load where 2 rules fit */
		std::vector<uint8_t> x = fileOf(1, 0, { r, r }, { pub });
		x[2] = 3;
		CHECK(loadBytes(g, x) == FilterLoadResult::Salvaged);
		CHECK(g.numRules() == (FILTER_MAX_RULES < 2 ? FILTER_MAX_RULES : 2) && g.numChannels() == 0 &&
		      g.rule(0).chan_mask == 0);
	}
	/* TruncatedConfigAdoptsOnlyCompleteRecords */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(3);
		std::vector<uint8_t> blob;
		if (FILTER_MAX_RULES >= 2) {
			f.addRule();
			f.addRule();
			blob = saveBytes(f);
		} else {
			/* the bytes a build with room for two rules saves */
			CHECK(f.addRule() == 0 && f.addRule() == -1);
			blob = fileOf(1, 3, { R(), R() }, { publicRecord() });
		}
		blob.resize(7 + 190);
		PacketFilter g;
		CHECK(loadBytes(g, blob) == FilterLoadResult::Salvaged);
		CHECK(g.numRules() == 1 && g.numChannels() == 0 && g.advertRatelimit() == 3);
	}
	/* TruncatedConfigNeverYieldsAHalfRecordAtAnyLength */
	{
		PacketFilter f;
		fixture(f);
		f.setAdvertRatelimit(5);
		FilterRule r = R();
		r.type_mask = FILTER_TYPE_ADVERT;
		r.hops = iv(1, 2, INC);
		r.path.count = 2;
		r.path.len[0] = r.path.len[1] = 1;
		r.path.bytes[0][0] = 0x10;
		r.path.bytes[1][0] = 0x20;
		r.prob = 50;
		add(f, r);
		/* Public and "#x", or Public alone where one channel fits */
		const size_t chans = FILTER_MAX_CHANNELS < 2 ? 1 : 2;
		CHECK(f.addChannel("#x", "aabbccddeeff00112233445566778899") == (chans == 2 ? 1 : -1));
		const std::vector<uint8_t> full = saveBytes(f);
		const size_t HDR = 7, REC = 190, CHAN = 50;
		for (size_t len = 0; len < full.size(); len++) {
			PacketFilter g;
			FilterLoadResult res = loadBytes(g, full.data(), len);
			size_t want_rules = (len >= HDR + REC) ? 1 : 0;
			size_t want_chans = (len > HDR + REC) ? (len - HDR - REC) / CHAN : 0;
			if (want_chans > chans) want_chans = chans;
			CHECK((size_t)g.numRules() == want_rules && (size_t)g.numChannels() == want_chans);
			CHECK(res == (len < HDR ? FilterLoadResult::Damaged : FilterLoadResult::Salvaged));
			if (want_rules) {
				CHECK(g.rule(0).prob == 50 && g.rule(0).hops.lo == 1 && g.rule(0).path.count == 2);
			}
		}
		PacketFilter g;
		CHECK(loadBytes(g, full) == FilterLoadResult::Loaded);
		CHECK(g.numRules() == 1 && (size_t)g.numChannels() == chans && g.advertRatelimit() == 5);
	}
}

TEST(persistInverted, "FILT-CORE-074", "Inverted exclusive intervals the CLI stores survive save and load (deliberate difference)")
{
	/* Pins a deliberate difference from the reference: its validRule() refuses these records (a
	 * both-exclusive pair with lo > hi compared unsigned), so it cannot save such a config and a file
	 * holding one loses that rule and every rule after it. Field values are what the reference's
	 * parseInterval() stores: snr=(-1,1), snr=(-0.25,0), hops=(3,2), len=(5,5). */
	FilterRule first = R();
	first.type_mask = FILTER_TYPE_ADVERT;
	FilterRule a = R();
	a.snr = iv(-4, 4, FILTER_IV_SET);
	FilterRule b = R();
	b.snr = iv(-1, 0, FILTER_IV_SET);
	FilterRule c = R();
	c.hops = iv(3, 2, FILTER_IV_SET);
	FilterRule d = R();
	d.len = iv(5, 5, FILTER_IV_SET);
	FilterRule last = R();
	last.type_mask = FILTER_TYPE_ACK;
	const FilterRule all[6] = { first, a, b, c, d, last };

	/* the six rules in lists of up to FILTER_MAX_RULES (one list at the default capacities); a full
	 * list refuses the next rule */
	for (int start = 0; start < 6; start += FILTER_MAX_RULES) {
		const int n = 6 - start < FILTER_MAX_RULES ? 6 - start : FILTER_MAX_RULES;
		PacketFilter f;
		fixture(f);
		for (int i = 0; i < n; i++) add(f, all[start + i]);
		if (start + n < 6) CHECK(f.addRule() == -1);

		std::vector<uint8_t> bytes = saveBytes(f);
		PacketFilter g;
		CHECK(loadBytes(g, bytes) == FilterLoadResult::Loaded);
		CHECK(g.numRules() == n && g.numChannels() == 1);
		for (int i = 0; i < n; i++) CHECK(sameRule(g.rule(i), f.rule(i)));
		CHECK(sameBytes(saveBytes(g), bytes));

		/* (-1,1) dB matches -0.75..0.75; (-0.25,0) and the inverted pairs match nothing. Rule k of `all`
		 * sits at index k - base once `first` is deleted. */
		int base = start;
		if (start == 0) {
			g.delRule(0);
			base = 1;
		}
		const bool has_a = start <= 1 && 1 < start + n;
		for (int q = -8; q <= 8; q++) {
			mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_DATA, 5, 1, 2);
			p._snr = (int8_t)q;
			CHECK(g.checkPacket(&p, 0, NULL, 0) ==
			      ((has_a && q > -4 && q < 4) ? FILTER_ACT_DROP : FILTER_ACT_ALLOW));
		}
		for (int k = 2; k <= 4; k++) {
			if (k >= start && k < start + n) CHECK(g.ruleStats(k - base).hits == 0);
		}
		const bool has_last = start + n == 6;
		mesh::Packet ack = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ACK, 5, 1, 2);
		ack._snr = 40;
		CHECK(g.checkPacket(&ack, 0, NULL, 0) == (has_last ? FILTER_ACT_DROP : FILTER_ACT_ALLOW));
		if (has_last) CHECK(g.ruleStats(5 - base).hits == 1);
	}
}

TEST(persistOverCapacity, "FILT-CORE-075", "A file with more rules or channels than this build holds loads the prefix that fits")
{
	/* A header announcing at most 32 rules and 32 channels loads the first FILTER_MAX_RULES rules and
	 * FILTER_MAX_CHANNELS channels (Salvaged when that is fewer); above 32 the header is damaged. At the
	 * default capacities nothing is cut and this checks the limits themselves. */
	std::vector<FilterRule> rules;
	for (int i = 0; i < 32; i++) {
		FilterRule r = R();
		r.hops = iv(i, i, INC);
		r.chan_mask = 0x80000001u;
		r.chan_flags = FILTER_CHANFLG_MASK_SET;
		rules.push_back(r);
	}
	std::vector<FilterChannel> chans;
	for (int i = 0; i < 32; i++) {
		char name[16];
		snprintf(name, sizeof(name), "c%d", i);
		chans.push_back(namedRecord(name));
	}
	PacketFilter g;
	FilterLoadResult res = loadBytes(g, fileOf(1, 0, rules, chans));
	const bool fits = FILTER_MAX_RULES >= 32 && FILTER_MAX_CHANNELS >= 32;
	CHECK(res == (fits ? FilterLoadResult::Loaded : FilterLoadResult::Salvaged));
	CHECK(g.numRules() == (FILTER_MAX_RULES < 32 ? FILTER_MAX_RULES : 32));
	CHECK(g.numChannels() == FILTER_MAX_CHANNELS);
	CHECK(g.rule(g.numRules() - 1).hops.lo == g.numRules() - 1);
	CHECK(g.rule(0).chan_mask == (FILTER_MAX_CHANNELS >= 32 ? 0x80000001u : 0x1u));

	/* 33 rules, or 33 channels: damaged */
	rules.push_back(rules[0]);
	CHECK(loadBytes(g, fileOf(1, 0, rules, chans)) == FilterLoadResult::Damaged);
	CHECK(g.numRules() == 0 && g.numChannels() == 0);
	rules.pop_back();
	chans.push_back(namedRecord("c32"));
	CHECK(loadBytes(g, fileOf(1, 0, rules, chans)) == FilterLoadResult::Damaged);
}

/* ---------------------------------------------------------------- golden damaged-load outcomes
 *
 * L1 was produced by the reference (build as in core_codec_tests.cpp) from a fresh node and:
 *   filter chan add #x aabbccddeeff00112233445566778899
 *   filter chan add k32 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff
 *   filter add type=advert hops=[1,2] path=10>20 prob=50
 *   filter add chan=#x,k32 sender=^bob throttle=60
 *   filter add route=direct snr=[*,-3] action=forward
 *   filter ratelimit advert 5
 * Each outcome is the reference's state after load() of the damaged bytes on a filesystem holding only
 * that file: rule count, channel count, enabled, advert window, and FNV-1a 32 of what its save() then
 * writes.
 */
/* L1: base file for the damaged-load outcomes */
static const uint8_t L1_BASE[727] = {
	0x07, 0x01, 0x03, 0x03, 0x00, 0x05, 0x00, 0x01, 0x01, 0x10, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00,
	0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01, 0x00,
	0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x32, 0x00, 0x00,
	0x00, 0x00, 0x00, 0xa4, 0x17, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x06, 0x00, 0x00, 0x00, 0x00, 0x01, 0x5e, 0x62, 0x6f, 0x62, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3c, 0x00, 0x00,
	0x00, 0xcd, 0xd0, 0x01, 0x02, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0xf4, 0xff, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0xab, 0x50, 0x75, 0x62, 0x6c, 0x69, 0x63, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a, 0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd,
	0x72, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x10, 0x11, 0x23, 0x78, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
	0x77, 0x88, 0x99, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x10, 0x6e, 0x6b, 0x33, 0x32, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
	0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
	0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x20, 0x47,
};
struct LoadOutcome { int rules; int channels; int enabled; unsigned ratelimit; uint32_t resaved_fnv; };
/* L1_TRUNC[n]: reference state after loading the first n bytes of L1_BASE */
static const LoadOutcome L1_TRUNC[728] = {
	{0,0,1,0,0xa5805d2fu},{0,0,1,0,0xa5805d2fu},{0,0,1,0,0xa5805d2fu},{0,0,1,0,0xa5805d2fu},
	{0,0,1,0,0xa5805d2fu},{0,0,1,0,0xa5805d2fu},{0,0,1,0,0xa5805d2fu},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},{0,0,1,5,0xe773f922u},
	{0,0,1,5,0xe773f922u},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},
	{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{1,0,1,5,0x339cb4dcu},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},{2,0,1,5,0xc9419637u},
	{2,0,1,5,0xc9419637u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},
	{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},
	{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},
	{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},
	{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},
	{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},
	{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},
	{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},
	{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},
	{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},
	{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},
	{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},
	{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,0,1,5,0x70d5c952u},{3,1,1,5,0x8d459a9du},
	{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},
	{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},
	{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},
	{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},
	{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},
	{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},
	{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},
	{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},
	{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},
	{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},
	{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},
	{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},{3,1,1,5,0x8d459a9du},
	{3,1,1,5,0x8d459a9du},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},
	{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},
	{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},
	{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},
	{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},
	{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},
	{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},
	{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},
	{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},
	{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},
	{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},
	{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},
	{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,2,1,5,0x501d252bu},{3,3,1,5,0xe3b30032u},
};
/* L1_XOR01[i]: reference state after loading L1_BASE with byte i XOR 0x01 */
static const LoadOutcome L1_XOR01[727] = {
	{1,0,1,5,0x14d8f83au},{3,3,0,5,0x05d6410bu},{2,0,1,5,0xc9419637u},{3,2,1,5,0x501d252bu},
	{3,3,1,5,0xe3b30032u},{3,3,1,4,0xce8c1143u},{3,3,1,261,0x4fcdc97du},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{3,3,1,5,0x6aa765bbu},{3,3,1,5,0x98b272b9u},{3,3,1,5,0x2c31cbd7u},
	{3,3,1,5,0x789a8f2du},{3,3,1,5,0x645f86efu},{3,3,1,5,0x8e2546f1u},{3,3,1,5,0x0d328cb7u},
	{3,3,1,5,0x3864f989u},{3,3,1,5,0x0ff8a9dfu},{3,3,1,5,0x51fa5aa1u},{3,3,1,5,0x8b319507u},
	{3,3,1,5,0x02cf6ef9u},{3,3,1,5,0x473a6cafu},{3,3,1,5,0xa8d28551u},{3,3,1,5,0xc4b6a4d7u},
	{3,3,1,5,0xd78435e9u},{3,3,1,5,0xafb69fffu},{3,3,1,5,0xefd339d9u},{3,3,1,5,0x2c08eb6fu},
	{3,3,1,5,0x54a06e31u},{3,3,1,5,0xda14c41bu},{3,3,1,5,0x87ab3df5u},{3,3,1,5,0x7081bc6fu},
	{3,3,1,5,0xd474ab31u},{3,3,1,5,0xf42d4483u},{3,3,1,5,0xbd88aafdu},{3,3,1,5,0xa86f8797u},
	{3,3,1,5,0x7322f519u},{3,3,1,5,0x94802823u},{3,3,1,5,0x4242011du},{3,3,1,5,0x4fa96e3fu},
	{3,3,1,5,0xcce44999u},{3,3,1,5,0x2fa3fb73u},{3,3,1,5,0x7230d6c1u},{3,3,1,5,0x8d475c8bu},
	{3,3,1,5,0xc553f449u},{3,3,1,5,0x17b6d303u},{3,3,1,5,0xc2835fb1u},{3,3,1,5,0x08b3715bu},
	{3,3,1,5,0x103ab139u},{3,3,1,5,0x7d28bcd3u},{3,3,1,5,0x53f2b3e1u},{3,3,1,5,0x6687d8ebu},
	{3,3,1,5,0xc20add69u},{3,3,1,5,0xd524a563u},{3,3,1,5,0x511c46d1u},{3,3,1,5,0x947b663bu},
	{3,3,1,5,0x8387a559u},{3,0,1,5,0x70d5c952u},{3,3,1,5,0x4e3f6981u},{3,3,1,5,0x3d37bce7u},
	{3,3,1,5,0x687e6e91u},{3,3,1,5,0x1857538fu},{3,3,1,5,0x1e0bcc49u},{3,3,1,5,0x0292ab77u},
	{3,3,1,5,0x92643761u},{3,3,1,5,0xa4b68c3fu},{3,3,1,5,0x42cae899u},{3,3,1,5,0x60e91a27u},
	{3,3,1,5,0x84b29731u},{3,3,1,5,0x25e0adefu},{3,3,1,5,0x78f32769u},{3,3,1,5,0x1bfaa957u},
	{3,3,1,5,0x07015001u},{3,3,1,5,0x3076d31fu},{3,3,1,5,0xee710639u},{3,3,1,5,0x9519b607u},
	{3,3,1,5,0xb696faa5u},{3,3,1,5,0xe813a9f7u},{3,3,1,5,0xd3435d75u},{3,3,1,5,0xa36e9ccbu},
	{3,3,1,5,0xe3817d91u},{3,3,1,5,0xf929b223u},{3,3,1,5,0xf577ba79u},{3,3,1,5,0xdcb89d9fu},
	{3,3,1,5,0x05c82d45u},{3,3,1,5,0x0c1c990fu},{3,3,1,5,0x21f88a55u},{3,3,1,5,0xd2dc4ad3u},
	{3,3,1,5,0xcf5d5091u},{3,3,1,5,0xe8c63d9bu},{3,3,1,5,0x16e28c49u},{3,3,1,5,0x30de4aa7u},
	{3,3,1,5,0x3e489da1u},{3,3,1,5,0x90521defu},{3,3,1,5,0x26c617d9u},{3,3,1,5,0xbe73f9d7u},
	{3,3,1,5,0x72220f31u},{3,3,1,5,0xe8f4129fu},{3,3,1,5,0x4fe58369u},{3,3,1,5,0x22588487u},
	{3,3,1,5,0x706d3141u},{3,3,1,5,0x9b6955cfu},{3,3,1,5,0xcba2b479u},{3,3,1,5,0x0ad5e1b7u},
	{3,3,1,5,0xf4e11bd1u},{3,3,1,5,0x983a57ffu},{3,3,1,5,0x99d85789u},{3,1,1,5,0x8d459a9du},
	{3,3,1,5,0x3744bfe1u},{3,3,1,5,0xcbaaa72bu},{3,3,1,5,0xc77b7b29u},{3,3,1,5,0x06e9b7b3u},
	{3,3,1,5,0xaa3b677du},{3,3,1,5,0x3de12ddbu},{3,3,1,5,0x00f4a6b5u},{3,3,1,5,0x84170343u},
	{3,3,1,5,0x2c8983adu},{3,3,1,5,0x4b25eaebu},{3,3,1,5,0xf6404265u},{3,3,1,5,0x48bcd793u},
	{3,3,1,5,0x705aae9du},{3,3,1,5,0x86e981bbu},{3,3,1,5,0x88fa4d55u},{3,3,1,5,0x9c734ca3u},
	{3,3,1,5,0xc54c5fcdu},{3,3,1,5,0x70d85fcbu},{3,3,1,5,0xaa641b85u},{3,3,1,5,0x41b5a687u},
	{3,3,1,5,0xec875a39u},{3,3,1,5,0x9c6b0517u},{3,3,1,5,0xc22a2db1u},{3,3,1,5,0xa7fc2adbu},
	{3,3,1,5,0xefccb63du},{3,3,1,5,0xf3f04f93u},{3,3,1,5,0x6c270605u},{3,3,1,5,0x55441fefu},
	{3,3,1,5,0x39db0079u},{3,3,1,5,0x3f88b8efu},{3,3,1,5,0xec0cb701u},{3,3,1,5,0x071a8863u},
	{3,3,1,5,0xca41f92du},{3,3,1,5,0xfe2f5c2bu},{3,3,1,5,0xa68a4565u},{3,3,1,5,0xa32da1e7u},
	{3,3,1,5,0x754ffa39u},{3,3,1,5,0xe25313f7u},{3,3,1,5,0x16091931u},{3,3,1,5,0x5838b43bu},
	{3,3,1,5,0x99877d9du},{3,3,1,5,0xd9bc16d3u},{3,3,1,5,0xe7479be5u},{3,3,1,5,0x2679a76fu},
	{3,3,1,5,0x299bc179u},{3,3,1,5,0xdebc0a6fu},{3,3,1,5,0x77c36301u},{3,3,1,5,0xbaf1ae23u},
	{3,3,1,5,0xa6cc500du},{3,2,1,5,0x501d252bu},{3,3,1,5,0xe4b301c5u},
};
/* L1_XOR80[i]: reference state after loading L1_BASE with byte i XOR 0x80 */
static const LoadOutcome L1_XOR80[727] = {
	{0,0,1,0,0xa5805d2fu},{0,0,1,0,0xa5805d2fu},{0,0,1,0,0xa5805d2fu},{0,0,1,0,0xa5805d2fu},
	{3,3,1,5,0xe3b30032u},{3,3,1,133,0x72e01fb2u},{0,0,1,0,0xa5805d2fu},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{3,3,1,5,0xf51b6ab2u},{3,3,1,5,0x84ac0cb2u},{3,3,1,5,0x7511f6b2u},
	{3,3,1,5,0x3d3548b2u},{3,3,1,5,0xb60aa2b2u},{3,3,1,5,0xde1777b2u},{3,3,1,5,0x949c2db2u},
	{3,3,1,5,0xe9e9fbb2u},{3,3,1,5,0xd5f65ab2u},{3,3,1,5,0xf85cbcb2u},{3,3,1,5,0x3a5766b2u},
	{3,3,1,5,0x1a6a78b2u},{3,3,1,5,0x80f609b2u},{3,3,1,5,0x05fad4b2u},{3,3,1,5,0x5d3edeb2u},
	{3,3,1,5,0x8aa7cbb2u},{3,3,1,5,0x54234ab2u},{3,3,1,5,0x24a165b2u},{3,3,1,5,0x1558cfb2u},
	{3,3,1,5,0xc754b2b2u},{3,3,1,5,0x69e9d8b2u},{3,3,1,5,0xd5e76db2u},{3,3,1,5,0x4bca36b2u},
	{3,3,1,5,0x1babe8b2u},{3,3,1,5,0x7b0549b2u},{3,3,1,5,0xb82f2bb2u},{3,3,1,5,0x989301b2u},
	{3,3,1,5,0xbe047eb2u},{3,3,1,5,0x171618b2u},{3,3,1,5,0xfa8223b2u},{3,3,1,5,0x13d8ccb2u},
	{3,3,1,5,0x0fbe3eb2u},{3,3,1,5,0xa9b07fb2u},{3,3,1,5,0xd4a1dab2u},{3,3,1,5,0x664ac4b2u},
	{3,3,1,5,0x0c5da1b2u},{3,3,1,5,0x487d70b2u},{3,3,1,5,0x46bbc5b2u},{3,3,1,5,0x910d3cb2u},
	{3,3,1,5,0xb7fc49b2u},{3,3,1,5,0x150d8fb2u},{3,3,1,5,0x7d002db2u},{3,3,1,5,0xf81834b2u},
	{3,3,1,5,0xa5ba46b2u},{3,3,1,5,0x7fd160b2u},{3,3,1,5,0x78eca2b2u},{3,3,1,5,0x2fe3acb2u},
	{3,3,1,5,0xb1a89eb2u},{3,0,1,5,0x70d5c952u},{3,3,1,5,0x8a2d3ab2u},{3,3,1,5,0xf567a4b2u},
	{3,3,1,5,0xece176b2u},{3,3,1,5,0xc25750b2u},{3,3,1,5,0x6d2665b2u},{3,3,1,5,0xa61c1cb2u},
	{3,3,1,5,0xdfbcceb2u},{3,3,1,5,0xf711afb2u},{3,3,1,5,0xbf39eab2u},{3,3,1,5,0x9341a3b2u},
	{3,3,1,5,0xbd12a6b2u},{3,3,1,5,0x676b77b2u},{3,3,1,5,0x4c84b5b2u},{3,3,1,5,0x19c42bb2u},
	{3,3,1,5,0xba3afeb2u},{3,3,1,5,0xc501f8b2u},{3,3,1,5,0x0c209ab2u},{3,3,1,5,0x218c84b2u},
	{3,3,1,5,0x5c0b32b2u},{3,3,1,5,0x403ee3b2u},{3,3,1,5,0xcdd765b2u},{3,3,1,5,0x43b61bb2u},
	{3,3,1,5,0xb1e64db2u},{3,3,1,5,0xae5c93b2u},{3,3,1,5,0xe4300eb2u},{3,3,1,5,0x0870b8b2u},
	{3,3,1,5,0x5021cab2u},{3,3,1,5,0xbd345bb2u},{3,3,1,5,0x11f626b2u},{3,3,1,5,0x132030b2u},
	{3,3,1,5,0x88541db2u},{3,3,1,5,0xb5b89cb2u},{3,3,1,5,0x0e667ab2u},{3,3,1,5,0xd06bd3b2u},
	{3,3,1,5,0x15c301b2u},{3,3,1,5,0xe9c227b2u},{3,3,1,5,0xa02e25b2u},{3,3,1,5,0x51bc5cb2u},
	{3,3,1,5,0x1d73a9b2u},{3,3,1,5,0xf52c6fb2u},{3,3,1,5,0x6b5b2ab2u},{3,3,1,5,0x575263b2u},
	{3,3,1,5,0x69e9d1b2u},{3,3,1,5,0xe70237b2u},{3,3,1,5,0x80eb42b2u},{3,3,1,5,0x4bf0ebb2u},
	{3,3,1,5,0x51cd79b2u},{3,3,1,5,0x5f8438b2u},{3,3,1,5,0x9be5ddb2u},{3,1,1,5,0x8d459a9du},
	{3,3,1,5,0x9146a1b2u},{3,3,1,5,0xaa9047b2u},{3,3,1,5,0xa2e0c5b2u},{3,3,1,5,0xe6633cb2u},
	{3,3,1,5,0xf1fd49b2u},{3,3,1,5,0xcfb728b2u},{3,3,1,5,0xb4928ab2u},{3,3,1,5,0xe15983b2u},
	{3,3,1,5,0x93f646b2u},{3,3,1,5,0x30ac57b2u},{3,3,1,5,0xcb6ca2b2u},{3,3,1,5,0x45c60bb2u},
	{3,3,1,5,0xf14319b2u},{3,3,1,5,0x5cd39fb2u},{3,3,1,5,0xd6553ab2u},{3,3,1,5,0xbe15a4b2u},
	{3,3,1,5,0xb86d76b2u},{3,3,1,5,0xd97950b2u},{3,3,1,5,0xd96452b2u},{3,3,1,5,0xc57d9bb2u},
	{3,3,1,5,0xec30ceb2u},{3,3,1,5,0xfed308b2u},{3,3,1,5,0xbfddcdb2u},{3,3,1,5,0x89b714b2u},
	{3,3,1,5,0x4beea6b2u},{3,3,1,5,0x0d8e77b2u},{3,3,1,5,0x2ce339b2u},{3,3,1,5,0xe0bcafb2u},
	{3,3,1,5,0x8dd0dcb2u},{3,3,1,5,0xfaa59db2u},{3,3,1,5,0xbb523fb2u},{3,3,1,5,0x4485a6b2u},
	{3,3,1,5,0x0fa654b2u},{3,3,1,5,0xa54105b2u},{3,3,1,5,0x3afa83b2u},{3,3,1,5,0x863339b2u},
	{3,3,1,5,0x028507b2u},{3,3,1,5,0x7a454db2u},{3,3,1,5,0x3e42ebb2u},{3,3,1,5,0x7a2c72b2u},
	{3,3,1,5,0x5b7b84b2u},{3,3,1,5,0x701515b2u},{3,3,1,5,0x87d557b2u},{3,3,1,5,0x94246eb2u},
	{3,3,1,5,0x1a2581b2u},{3,3,1,5,0x1a7300b2u},{3,3,1,5,0xf1cb1bb2u},{3,3,1,5,0xb446c2b2u},
	{3,3,1,5,0x570ca5b2u},{3,2,1,5,0x501d252bu},{3,3,1,5,0x63b3c9b2u},
};
/* L1_XORFF[i]: reference state after loading L1_BASE with byte i XOR 0xFF */
static const LoadOutcome L1_XORFF[727] = {
	{0,0,1,0,0xa5805d2fu},{0,0,1,0,0xa5805d2fu},{0,0,1,0,0xa5805d2fu},{0,0,1,0,0xa5805d2fu},
	{3,3,1,5,0xe3b30032u},{3,3,1,250,0x6137be01u},{0,0,1,0,0xa5805d2fu},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},{0,3,1,5,0x03095ed7u},
	{0,3,1,5,0x03095ed7u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},
	{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{1,3,1,5,0xb1068b95u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},{2,3,1,5,0xedc9aee3u},
	{2,3,1,5,0xedc9aee3u},{3,3,1,5,0x2eab49fdu},{3,3,1,5,0x9c372dbfu},{3,3,1,5,0x41d5e965u},
	{3,3,1,5,0x8400ff3bu},{3,3,1,5,0x0ea70975u},{3,3,1,5,0x12dc0f53u},{3,3,1,5,0x36f28de9u},
	{3,3,1,5,0x47ccabebu},{3,3,1,5,0x713bd071u},{3,3,1,5,0x9f529cc3u},{3,3,1,5,0xebffd2b9u},
	{3,3,1,5,0x85e8735bu},{3,3,1,5,0x0b2d0181u},{3,3,1,5,0xc08779b3u},{3,3,1,5,0xa5de3909u},
	{3,3,1,5,0x959ef3cbu},{3,3,1,5,0x58c80091u},{3,3,1,5,0x8c8a5e97u},{3,3,1,5,0x1158534du},
	{3,3,1,5,0x48e107bbu},{3,3,1,5,0xeb653495u},{3,3,1,5,0x144a03bbu},{3,3,1,5,0xd6da6485u},
	{3,3,1,5,0x07d2843fu},{3,3,1,5,0xe4cf30c1u},{3,3,1,5,0x48ed32d7u},{3,3,1,5,0xad56c7a9u},
	{3,3,1,5,0xc07b2167u},{3,3,1,5,0xb17a2f3du},{3,3,1,5,0x4e1363ffu},{3,3,1,5,0x262e4dddu},
	{3,3,1,5,0x4a00418fu},{3,3,1,5,0x90f1eb19u},{3,3,1,5,0xd7b0da57u},{3,3,1,5,0x091a4eb1u},
	{3,3,1,5,0x5d5f40bfu},{3,3,1,5,0x90e58469u},{3,3,1,5,0x50acd947u},{3,3,1,5,0x236a8501u},
	{3,3,1,5,0x15e3f1afu},{3,3,1,5,0x5dfc9079u},{3,3,1,5,0x75ad83f7u},{3,3,1,5,0x9e04ea91u},
	{3,3,1,5,0xf64ebe5fu},{3,3,1,5,0x8e12f5c9u},{3,3,1,5,0x5a3c2067u},{3,3,1,5,0xde86fbe1u},
	{3,3,1,5,0x0949aa4fu},{3,0,1,5,0x70d5c952u},{3,3,1,5,0x13267317u},{3,3,1,5,0x3fac38f1u},
	{3,3,1,5,0x45a6fc43u},{3,3,1,5,0x1693c1c9u},{3,3,1,5,0x9d0ae65bu},{3,3,1,5,0x019103f1u},
	{3,3,1,5,0x8aea0253u},{3,3,1,5,0x0c5e99b9u},{3,3,1,5,0xf5dd602bu},{3,3,1,5,0xec2e3a61u},
	{3,3,1,5,0x39a3f4e3u},{3,3,1,5,0xe011ed29u},{3,3,1,5,0x25c7d77bu},{3,3,1,5,0x22490bd1u},
	{3,3,1,5,0x8f108c73u},{3,3,1,5,0xf5d19d99u},{3,3,1,5,0x48237ecbu},{3,3,1,5,0xd58c7241u},
	{3,3,1,5,0x9812f31fu},{3,3,1,5,0xa35bcb0du},{3,3,1,5,0x39a43f8fu},{3,3,1,5,0x4922891du},
	{3,3,1,5,0xf149a4fbu},{3,3,1,5,0x02bb5f09u},{3,3,1,5,0xb2044ab3u},{3,3,1,5,0x345e3b91u},
	{3,3,1,5,0x0e0d0387u},{3,3,1,5,0x10ed25fdu},{3,3,1,5,0x31ed55b7u},{3,3,1,5,0x9f257b0du},
	{3,3,1,5,0x081c8ea3u},{3,3,1,5,0x2d1e2ad9u},{3,3,1,5,0xf1d6bd6bu},{3,3,1,5,0x791a6411u},
	{3,3,1,5,0x4c44cd63u},{3,3,1,5,0xe2ece719u},{3,3,1,5,0xcfe3ffbbu},{3,3,1,5,0x70c162c1u},
	{3,3,1,5,0xe9f0fd73u},{3,3,1,5,0xd9a438c9u},{3,3,1,5,0xea8d528bu},{3,3,1,5,0xe00e62f1u},
	{3,3,1,5,0x2b16bc83u},{3,3,1,5,0x4c7452f9u},{3,3,1,5,0xc3dfd9dbu},{3,3,1,5,0x99296ea1u},
	{3,3,1,5,0x3b0e4693u},{3,3,1,5,0x732f1e29u},{3,3,1,5,0x9f5f73abu},{3,1,1,5,0x8d459a9du},
	{3,3,1,5,0x0e371643u},{3,3,1,5,0xdb430195u},{3,3,1,5,0x49dbea37u},{3,3,1,5,0xbd6a8399u},
	{3,3,1,5,0xc0683f33u},{3,3,1,5,0xb6499401u},{3,3,1,5,0x61b9e4ebu},{3,3,1,5,0x84490329u},
	{3,3,1,5,0x777466a3u},{3,3,1,5,0xb22e5f51u},{3,3,1,5,0xe825771bu},{3,3,1,5,0x99bcff79u},
	{3,3,1,5,0x365f0dd3u},{3,3,1,5,0x471868e1u},{3,3,1,5,0x23602c8bu},{3,3,1,5,0x6d213589u},
	{3,3,1,5,0x6581a8c3u},{3,3,1,5,0x03a08eb1u},{3,3,1,5,0x7604c6bbu},{3,3,1,5,0x3ab002b9u},
	{3,3,1,5,0x6c6d1107u},{3,3,1,5,0xfde202c5u},{3,3,1,5,0xdafcb407u},{3,3,1,5,0x366c8a8du},
	{3,3,1,5,0x3b8fddabu},{3,3,1,5,0x6949a7a1u},{3,3,1,5,0xb34239d3u},{3,3,1,5,0x2c008b09u},
	{3,3,1,5,0x6286257fu},{3,3,1,5,0x16999e65u},{3,3,1,5,0x8eee6b4fu},{3,3,1,5,0xeabc194du},
	{3,3,1,5,0xbc852603u},{3,3,1,5,0x1ddbc8b1u},{3,3,1,5,0xaee5059bu},{3,3,1,5,0xf6987539u},
	{3,3,1,5,0xab0c46e7u},{3,3,1,5,0x31897725u},{3,3,1,5,0x7c5b99e7u},{3,3,1,5,0x5284d16du},
	{3,3,1,5,0xe248918bu},{3,3,1,5,0xc5d6db21u},{3,3,1,5,0x69f8ae93u},{3,3,1,5,0xd2e34389u},
	{3,3,1,5,0x9cff097fu},{3,3,1,5,0x9f5f4d45u},{3,3,1,5,0xa9a348cfu},{3,3,1,5,0x7023b82du},
	{3,3,1,5,0xfec2e743u},{3,2,1,5,0x501d252bu},{3,3,1,5,0x56b3b53bu},
};

/* What save() writes after load() adopted the first nr rule records and nc channel records of x: the
 * header counts to match, each rule's mask confined to the nc channels (the CRC redone where that
 * changes it, chan_mask at record offset 48 as FILT-CORE-001 pins), every record otherwise as stored. */
static std::vector<uint8_t> resavedPrefix(const std::vector<uint8_t> &x, const LoadOutcome &w, int nr, int nc)
{
	std::vector<uint8_t> out = { FILTER_FILE_VERSION, (uint8_t)w.enabled, (uint8_t)nr, (uint8_t)nc, 0,
				     (uint8_t)w.ratelimit, (uint8_t)(w.ratelimit >> 8) };
	const uint32_t held = nc >= 32 ? 0xFFFFFFFFu : (1u << nc) - 1;
	for (int i = 0; i < nr; i++) {
		const size_t off = FILTER_FILE_HEADER_BYTES + (size_t)i * FILTER_RULE_RECORD_BYTES;
		uint8_t rec[FILTER_RULE_RECORD_BYTES];
		memcpy(rec, &x[off], sizeof(rec));
		const uint32_t mask = rec[48] | (rec[49] << 8) | (rec[50] << 16) | ((uint32_t)rec[51] << 24);
		if ((mask & held) != mask) {
			for (int k = 0; k < 4; k++) rec[48 + k] = (uint8_t)((mask & held) >> (8 * k));
			const uint16_t crc = filterCrc16(rec, FILTER_RULE_PAYLOAD_BYTES);
			rec[188] = (uint8_t)crc;
			rec[189] = (uint8_t)(crc >> 8);
		}
		out.insert(out.end(), rec, rec + sizeof(rec));
	}
	const size_t coff = FILTER_FILE_HEADER_BYTES + (size_t)x[2] * FILTER_RULE_RECORD_BYTES;
	out.insert(out.end(), x.begin() + coff, x.begin() + coff + (size_t)nc * FILTER_CHANNEL_RECORD_BYTES);
	return out;
}

/* The reference's outcome (want, from its 32-rule, 32-channel build) at this build's capacities. */
struct Expected {
	LoadOutcome w;
	int rules;
	int channels;
	bool rebuilt;                   /* compare the resaved file to `resaved`, not w.resaved_fnv */
	std::vector<uint8_t> resaved;
	bool empty_state = false;       /* the reference loaded its empty state */
};

static Expected expectAtCapacity(const std::vector<uint8_t> &x, const LoadOutcome &want)
{
	Expected e;
	e.w = want;
	e.rebuilt = false;
	/* PARITY.md #7: the first min(count, capacity) records of each list */
	e.rules = e.w.rules < FILTER_MAX_RULES ? e.w.rules : FILTER_MAX_RULES;
	e.channels = e.w.channels < FILTER_MAX_CHANNELS ? e.w.channels : FILTER_MAX_CHANNELS;
	if (e.rules != e.w.rules || e.channels != e.w.channels) {
		/* the rebuild reproduces the reference's own resaved file from its counts */
		CHECK(fnv(resavedPrefix(x, e.w, e.w.rules, e.w.channels)) == e.w.resaved_fnv);
		e.rebuilt = true;
	}
	if (e.rebuilt) e.resaved = resavedPrefix(x, e.w, e.rules, e.channels);
	/* Where the reference fell back to its empty state (a refused header: no rules or channels, window 0,
	 * resaved as the bare header 07 01 00 00 00 00 00), this port's empty state is off: the same header with
	 * the enabled byte 0 (PARITY #13). */
	std::vector<uint8_t> empty = { FILTER_FILE_VERSION, 1, 0, 0, 0, 0, 0 };
	if (want.rules == 0 && want.channels == 0 && want.ratelimit == 0 && fnv(empty) == want.resaved_fnv) {
		CHECK(want.enabled == 1);
		empty[1] = 0;
		e.w.enabled = 0;
		e.rebuilt = true;
		e.resaved = empty;
		e.empty_state = true;
	}
	return e;
}

static void checkResaved(const PacketFilter &g, const Expected &e)
{
	if (e.rebuilt) {
		CHECK(sameBytes(saveBytes(g), e.resaved));
	} else {
		CHECK(fnv(saveBytes(g)) == e.w.resaved_fnv);
	}
}

static void checkOutcome(const std::vector<uint8_t> &bytes, const LoadOutcome &want)
{
	const Expected e = expectAtCapacity(bytes, want);
	PacketFilter g;
	g.resetFresh();
	g.setEnabled(true);   /* so that a load to the empty state is what turns it off */
	const FilterLoadResult res = loadBytes(g, bytes);
	if (e.empty_state) CHECK(res == FilterLoadResult::Damaged || res == FilterLoadResult::UnknownVersion);
	CHECK(g.numRules() == e.rules && g.numChannels() == e.channels);
	CHECK((g.isEnabled() ? 1 : 0) == e.w.enabled && g.advertRatelimit() == e.w.ratelimit);
	checkResaved(g, e);
	CHECK(!g.isDirty());
}

TEST(persistGoldenTrunc, "FILT-CORE-076", "Golden: a file cut at every length loads to the reference's state")
{
	const std::vector<uint8_t> base(L1_BASE, L1_BASE + sizeof(L1_BASE));
	for (size_t n = 0; n <= base.size(); n++) {
		checkOutcome(std::vector<uint8_t>(base.begin(), base.begin() + n), L1_TRUNC[n]);
	}
	/* the same through a reader that stops returning bytes (an I/O error) instead of a short file */
	for (size_t n = 0; n <= base.size(); n += 7) {
		const Expected e = expectAtCapacity(std::vector<uint8_t>(base.begin(), base.begin() + n), L1_TRUNC[n]);
		PacketFilter g;
		MemReader r(base);
		r.fail_after = n;
		g.load(r);
		CHECK(g.numRules() == e.rules && g.numChannels() == e.channels);
		checkResaved(g, e);
	}
}

TEST(persistGoldenFlip, "FILT-CORE-077", "Golden: a single corrupted byte at every offset loads to the reference's state")
{
	const std::vector<uint8_t> base(L1_BASE, L1_BASE + sizeof(L1_BASE));
	const struct { uint8_t pattern; const LoadOutcome *want; } sets[] = {
		{ 0x01, L1_XOR01 }, { 0x80, L1_XOR80 }, { 0xFF, L1_XORFF },
	};
	for (auto set : sets) {
		for (size_t i = 0; i < base.size(); i++) {
			std::vector<uint8_t> x = base;
			x[i] ^= set.pattern;
			if (i == 0 && x[0] >= 3 && x[0] <= 6) {
				/* version 6: the reference migrates a v6 file; versions below 7 are not ported */
				PacketFilter g;
				CHECK(loadBytes(g, x) == FilterLoadResult::UnknownVersion);
				continue;
			}
			checkOutcome(x, set.want[i]);
		}
	}
}

/* ---------------------------------------------------------------- writer faults */

TEST(persistWriter, "FILT-CORE-078", "A writer that fails at any offset makes save() fail; save() never touches the dirty state")
{
	/* FailedWriteKeepsTheEditPending (engine part): a failed save leaves the config dirty */
	PacketFilter f;
	const std::vector<uint8_t> base(L1_BASE, L1_BASE + sizeof(L1_BASE));
	/* L1's 3 rules and 3 channels, or the first that fit */
	const bool fits_l1 = FILTER_MAX_RULES >= 3 && FILTER_MAX_CHANNELS >= 3;
	CHECK(loadBytes(f, base) == (fits_l1 ? FilterLoadResult::Loaded : FilterLoadResult::Salvaged));
	if (f.numRules() < FILTER_MAX_RULES) {
		f.addRule();
	} else {
		/* a full list refuses the rule without an edit; another edit makes the config dirty */
		CHECK(f.addRule() == -1 && !f.isDirty());
		f.setAdvertRatelimit(6);
	}
	CHECK(f.isDirty());
	const std::vector<uint8_t> good = saveBytes(f);
	for (size_t n = 0; n < good.size(); n++) {
		MemWriter w;
		w.fail_after = n;
		CHECK(!f.save(w));
		CHECK(w.bytes.size() == n && (n == 0 || memcmp(w.bytes.data(), good.data(), n) == 0));
		CHECK(f.isDirty());
	}
	MemWriter ok;
	ok.fail_after = good.size();
	CHECK(f.save(ok) && sameBytes(ok.bytes, good) && f.isDirty());

	/* writes: the 7-byte header, then one call per rule and per channel record */
	CHECK(ok.writes == (size_t)(1 + f.numRules() + f.numChannels()));
}

/* ---------------------------------------------------------------- dirty tracking */

TEST(persistDirty, "FILT-CORE-079", "Edits mark the config dirty exactly where the reference calls markDirty()")
{
	/* LazySave: the reference saves LAZY_SAVE_DELAY_MS after the latest markDirty(). Each case is one call
	 * and whether the reference marks dirty for it (PacketFilter.cpp, PacketFilter.h). The engine parts
	 * of LazySaveAfterDelay, LoopSavesOnceWhenClean and ReloadCancelsPendingEdits; the timer is the glue's. */
	enum Op {
		ADD_RULE, ADD_RULE_FULL, UPDATE, UPDATE_BAD, DEL_RULE, DEL_RULE_BAD, MOVE, MOVE_SAME, MOVE_BAD,
		CLEAR_RULES, CLEAR_EMPTY, ADD_CHAN, ADD_CHAN_BAD, DEL_CHAN, DEL_CHAN_BAD, ENABLE_SAME, ENABLE_CHANGE,
		ENABLE_ALL, ENABLE_ALL_EMPTY, RATELIMIT, RATELIMIT_SAME, CLEAR_CACHE, RESET_STATS, CHECK_PACKET, CHECK_CONTENT, FORWARDED, SEARCH,
		SAVE, CLEAR_STASH, OP_COUNT
	};
	const bool edits[OP_COUNT] = {
		true, false, true, false, true, false, true, false, false,
		true, true, true, false, true, false, false, true,
		true, true, true, true, false, false, false, false, false, false,
		false, false,
	};
	for (int op = 0; op < OP_COUNT; op++) {
		if (op == MOVE && !fits("MOVE, a move between two rules", 2, 1)) continue;
		PacketFilter f;
		fixture(f);
		/* two rules and "#a", as many as fit; an add that is to succeed gets a free slot */
		for (int i = 0; i < 2 && i < FILTER_MAX_RULES; i++) add(f, R());
		if (FILTER_MAX_CHANNELS >= 2) CHECK(f.addChannel("#a", NULL) == 1);
		if (op == ADD_RULE && f.numRules() == FILTER_MAX_RULES) f.delRule(f.numRules() - 1);
		if (op == ADD_CHAN && f.numChannels() == FILTER_MAX_CHANNELS) f.delChannel(f.numChannels() - 1);
		if (op == ADD_RULE_FULL) {
			while (f.addRule() >= 0) {}
		}
		if (op == CLEAR_EMPTY || op == ENABLE_ALL_EMPTY) f.clearRules();
		f.setAdvertRatelimit(4);
		f.markSaved();
		f.takeEdited();
		CHECK(!f.isDirty());
		mesh::Packet p = pkt(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, 64, 1, 2);
		mesh::GroupChannel dest[4];
		memset(dest, 0, sizeof(dest));
		FilterRule bad = R();
		bad.action = 7;
		switch (op) {
		case ADD_RULE: case ADD_RULE_FULL: f.addRule(); break;
		case UPDATE: f.updateRule(0, f.rule(0)); break;
		case UPDATE_BAD: f.updateRule(0, bad); break;
		case DEL_RULE: f.delRule(f.numRules() - 1); break;
		case DEL_RULE_BAD: f.delRule(2); break;
		case MOVE: f.moveRule(0, 1); break;
		case MOVE_SAME: f.moveRule(f.numRules() - 1, f.numRules() - 1); break;
		case MOVE_BAD: f.moveRule(0, 2); break;
		case CLEAR_RULES: case CLEAR_EMPTY: f.clearRules(); break;
		case ADD_CHAN: f.addChannel("#b", NULL); break;
		case ADD_CHAN_BAD: f.addChannel("#a", NULL); break;
		case DEL_CHAN: f.delChannel(f.numChannels() - 1); break;
		case DEL_CHAN_BAD: f.delChannel(2); break;
		case ENABLE_SAME: f.setEnabled(true); break;
		case ENABLE_CHANGE: f.setEnabled(false); break;
		case ENABLE_ALL: case ENABLE_ALL_EMPTY: f.enableAll(); break;   /* all of it enabled already */
		case RATELIMIT: f.setAdvertRatelimit(5); break;
		case RATELIMIT_SAME: f.setAdvertRatelimit(4); break;
		case CLEAR_CACHE: f.clearAdvertCache(); break;
		case RESET_STATS: f.resetStats(); break;
		case CHECK_PACKET: f.checkPacket(&p, 0, NULL, 0); break;
		case CHECK_CONTENT: f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, dest[0], NULL, 0, 0, NULL, 0); break;
		case FORWARDED: f.onForwardAllowed(&p, 0); break;
		case SEARCH: f.searchChannelsByHash(&f.channel(0).hash, dest, 4); break;
		case SAVE: saveBytes(f); break;
		case CLEAR_STASH: f.clearContentVerdict(); break;
		}
		CHECK(f.isDirty() == edits[op]);
		CHECK(f.takeEdited() == edits[op]);
		CHECK(!f.takeEdited());
		CHECK(f.isDirty() == edits[op]);
	}

	/* every edit re-reports, so the caller re-arms its deadline from the latest one; markSaved() ends
	 * the dirty state, a later edit starts it again */
	PacketFilter f;
	fixture(f);
	f.addRule();
	CHECK(f.isDirty() && f.takeEdited());
	CHECK(f.isDirty() && !f.takeEdited());
	if (FILTER_MAX_RULES >= 2) {
		f.addRule();
	} else {
		CHECK(f.addRule() == -1 && !f.takeEdited());   /* a full list: no edit, so delete instead */
		f.delRule(0);
	}
	CHECK(f.takeEdited());
	MemWriter w;
	CHECK(f.save(w));
	CHECK(f.isDirty());   /* LazySave::clear() runs only once the file is committed */
	f.markSaved();
	CHECK(!f.isDirty() && !f.takeEdited());
	f.setAdvertRatelimit(1);
	CHECK(f.isDirty() && f.takeEdited());

	/* a fresh node is an edit; an empty state, a load (any outcome) is not */
	PacketFilter g;
	CHECK(!g.isDirty() && !g.takeEdited());
	g.resetFresh();
	CHECK(g.isDirty() && g.takeEdited());
	CHECK(loadBytes(g, saveBytes(g)) == FilterLoadResult::Loaded);
	CHECK(!g.isDirty() && !g.takeEdited());
	g.addRule();
	g.resetEmpty();
	CHECK(!g.isDirty() && !g.takeEdited());
}
