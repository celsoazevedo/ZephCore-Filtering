/*
 * SPDX-License-Identifier: MIT
 * Keyed channel store: Public on a fresh node, '#name' key derivation, PSK forms, refusals, the mask remap
 * on delete, and the keys offered to the mesh core.
 *
 * Expectations are transcribed from the reference's test/test_packet_filter/test_packet_filter.cpp
 * (jhuebert/MeshCore repeater-filter @ 602d3f4b) and FILTER.md; each block names its source. Key and hash
 * values are computed here with packet_builder.h (real SHA-256, written independently of the filter).
 */

#include "test.h"

#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>

#include "PacketFilter.h"
#include "capacity_fit.h"
#include "mem_stream.h"
#include "packet_builder.h"

using namespace filter_test;

/* A fresh node (Public stored), no rules, filter on (here a fresh node starts off, PARITY #13). */
static void fixture(PacketFilter &f)
{
	f.resetFresh();
	f.clearRules();
	f.setEnabled(true);
}

static FilterRule chanRule(uint32_t mask)
{
	FilterRule r;
	memset(&r, 0, sizeof(r));
	r.enabled = true;
	r.action = FILTER_ACT_DROP;
	r.chan_mask = mask;
	r.chan_flags = FILTER_CHANFLG_MASK_SET;
	return r;
}

static int add(PacketFilter &f, const FilterRule &r)
{
	int idx = f.addRule();
	CHECK(idx >= 0 && f.updateRule(idx, r));
	return idx;
}

static mesh::GroupChannel chanOf(const PacketFilter &f, int idx)
{
	mesh::GroupChannel c;
	memset(&c, 0, sizeof(c));
	c.hash[0] = f.channel(idx).hash;
	memcpy(c.secret, f.channel(idx).secret, sizeof(c.secret));
	return c;
}

static uint8_t contentOn(PacketFilter &f, const mesh::GroupChannel &ch)
{
	mesh::Packet p = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, Bytes(20, 0));
	return f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, ch, NULL, 0, 0, NULL, 0);
}

static bool sameKey(const FilterChannel &c, const mesh::GroupChannel &g, uint8_t len)
{
	return memcmp(c.secret, g.secret, sizeof(c.secret)) == 0 && c.hash == g.hash[0] && c.secret_len == len;
}

/* Leaves room for one more channel in f: a full store refuses the add, changing nothing, and is then
 * emptied (resetEmpty()) so the next add is judged on its own name and key. */
static void makeRoom(PacketFilter &f)
{
	if (f.numChannels() < FILTER_MAX_CHANNELS) return;
	const std::vector<uint8_t> before = saveBytes(f);
	f.takeEdited();
	CHECK(f.addChannel("#room", NULL) == -1 && f.addChannel("room", "00112233445566778899aabbccddeeff") == -1);
	CHECK(!f.takeEdited() && saveBytes(f) == before);
	fprintf(stderr, "note: channel store full at %d, continuing in an empty store\n", FILTER_MAX_CHANNELS);
	f.resetEmpty();
}

/* A different 16-byte key whose on-air hash is `tag` (reference findKeyWithTag()). */
static std::string findKeyWithTag(uint8_t tag, std::string *exclude_hex)
{
	for (uint32_t n = 0; n < 200000u; n++) {
		uint8_t key[16] = { 0 };
		key[0] = (uint8_t)n;
		key[1] = (uint8_t)(n >> 8);
		uint8_t h[32];
		mesh::Utils::sha256(h, sizeof(h), key, sizeof(key));
		std::string hex = toHex(key, sizeof(key));
		if (h[0] == tag && (exclude_hex == NULL || hex != *exclude_hex)) return hex;
	}
	return "";
}

TEST(chanFresh, "FILT-CORE-060", "A fresh node stores Public with its well-known key; the empty state stores nothing")
{
	/* BeginProvisionsPublicChannelOnFreshNode */
	PacketFilter f;
	/* off, where the reference starts on (PARITY #13) */
	CHECK(f.numChannels() == 0 && f.numRules() == 0 && !f.isEnabled() && !f.isDirty());
	f.resetFresh();
	CHECK(f.numChannels() == 1);
	CHECK(strcmp(f.channel(0).name, "Public") == 0);
	CHECK(sameKey(f.channel(0), publicChannel(), 16));
	CHECK(f.channel(0).hash == 0x11);   /* KeyedChannel.h: sha256(Public PSK)[0] is 0x11 */
	for (int i = 6; i < FILTER_CHAN_NAME_LEN; i++) CHECK(f.channel(0).name[i] == 0);
	CHECK(f.isDirty() && f.takeEdited());   /* the reference saves a fresh node's store */
	f.resetFresh();
	CHECK(f.numChannels() == 1);
	f.resetEmpty();
	CHECK(f.numChannels() == 0 && !f.isDirty() && !f.takeEdited());
}

TEST(chanKeys, "FILT-CORE-061", "'#name' derives sha256(name)[0..15]; explicit keys are 32 or 64 hex digits; hash = sha256(key)[0]")
{
	/* AddChanAutoProvisionsHashChannels; ChanAddNamedRequiresPsk; SaveLoadRoundtripPreservesConfig */
	PacketFilter f;
	fixture(f);
	const char *tags[] = { "#fresh", "#other", "#a", "#fifteenchars-x" };
	for (const char *t : tags) {
		makeRoom(f);
		int i = f.addChannel(t, NULL);
		CHECK(i >= 0);
		CHECK(sameKey(f.channel(i), hashtagChannel(t), 16));
		CHECK(strcmp(f.channel(i).name, t) == 0);
	}
	/* an empty key string derives too */
	makeRoom(f);
	int e = f.addChannel("#empty", "");
	CHECK(e >= 0 && sameKey(f.channel(e), hashtagChannel("#empty"), 16));

	const Bytes k16 = fromHex("00112233445566778899aabbccddeeff");
	const Bytes k32 = fromHex("aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899");
	makeRoom(f);
	int a = f.addChannel("backup", "00112233445566778899aabbccddeeff");
	CHECK(a >= 0 && sameKey(f.channel(a), makeChannel(k16), 16));
	makeRoom(f);
	int b = f.addChannel("#chan32", "AABBCCDDEEFF00112233445566778899aabbccddeeff00112233445566778899");
	CHECK(b >= 0 && sameKey(f.channel(b), makeChannel(k32), 32));   /* a '#' name with a key uses the key */

	/* ChanAddRejectsBadPskLength (engine part): wrong length, not hex, a '#' value too long to derive; with
	 * room in the store, so only the key refuses */
	makeRoom(f);
	const char *bad[] = {
		"0011", "001122334455667788990011223344556677", "00112233445566778899001122334455667788",
		"0011223344556677889900112233445566778899aabb", "zz112233445566778899001122334455",
		"00112233445566778899aabbccddeeg0", "#aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "00112233445566778899aabbccddeef",
	};
	const int before = f.numChannels();
	f.takeEdited();
	for (const char *k : bad) CHECK(f.addChannel("bad", k) == -1);
	CHECK(f.addChannel("nodata", NULL) == -1);   /* a key is required for a non-'#' name */
	CHECK(f.addChannel("nodata", "") == -1);
	CHECK(f.numChannels() == before && !f.takeEdited());
}

TEST(chanRefusals, "FILT-CORE-062", "addChannel refuses full, empty, long, duplicate and unrepresentable names, changing nothing")
{
	/* ChanNameValidationIsSharedByEveryCreationPath; ChanNameRejectsUnrepresentableChars, ChanAddErrors and
	 * ChanAddKeepsStoreIntactAfterRejectedKey (engine parts) */
	PacketFilter f;
	fixture(f);
	const char *KEY = "00112233445566778899aabbccddeeff";
	/* the refusals are judged with room left: Public, "keep" and a free slot */
	if (fits("duplicate-name refusals with room left", 0, 3)) {
		CHECK(f.addChannel("keep", KEY) == 1);
		const FilterChannel keep = f.channel(1);
		f.takeEdited();

		CHECK(f.addChannel("a,b", KEY) == -1);
		CHECK(f.addChannel("a=b", KEY) == -1);
		CHECK(f.addChannel("a\"b", KEY) == -1);
		CHECK(f.addChannel("a\tb", KEY) == -1);
		CHECK(f.addChannel("ctrl\x01", KEY) == -1);
		CHECK(f.addChannel("del\x7f", KEY) == -1);
		CHECK(f.addChannel("#a,b", NULL) == -1);
		CHECK(f.addChannel("", KEY) == -1);
		CHECK(f.addChannel("#", NULL) == -1);
		CHECK(f.addChannel(std::string(FILTER_CHAN_NAME_LEN, 'n').c_str(), KEY) == -1);
		CHECK(f.addChannel("Public", KEY) == -1);
		CHECK(f.addChannel("keep", "ffeeddccbbaa99887766554433221100") == -1);
		CHECK(f.addChannel("bad", "00112233445566778899aabbccddeeff0011") == -1);
		CHECK(f.numChannels() == 2 && !f.takeEdited());
		CHECK(memcmp(&f.channel(1), &keep, sizeof(keep)) == 0);
	} else {
		/* the names refused for their form or key, in an empty store with room */
		f.resetEmpty();
		CHECK(f.addChannel("a,b", KEY) == -1 && f.addChannel("a=b", KEY) == -1);
		CHECK(f.addChannel("a\"b", KEY) == -1 && f.addChannel("a\tb", KEY) == -1);
		CHECK(f.addChannel("ctrl\x01", KEY) == -1 && f.addChannel("del\x7f", KEY) == -1);
		CHECK(f.addChannel("#a,b", NULL) == -1 && f.addChannel("", KEY) == -1 && f.addChannel("#", NULL) == -1);
		CHECK(f.addChannel(std::string(FILTER_CHAN_NAME_LEN, 'n').c_str(), KEY) == -1);
		CHECK(f.addChannel("bad", "00112233445566778899aabbccddeeff0011") == -1);
		CHECK(f.numChannels() == 0 && !f.takeEdited());
	}

	/* a space is fine; 15 bytes is the longest name; UTF-8 bytes are fine (indexes 2, 3, 4 when they fit) */
	const std::string fine[] = { "a b", std::string(FILTER_CHAN_NAME_LEN - 1, 'n'), "caf\xC3\xA9" };
	for (const std::string &name : fine) {
		makeRoom(f);
		const int want = f.numChannels();
		CHECK(f.addChannel(name.c_str(), KEY) == want);
	}
	CHECK(f.takeEdited());

	CHECK(filterChannelNameValid("plain name 123"));
	CHECK(filterChannelNameValid(""));
	for (int c = 1; c < 256; c++) {
		char name[2] = { (char)c, 0 };
		const bool want = !(c < 0x20 || c == 0x7f || c == ',' || c == '=' || c == '"');
		CHECK(filterChannelNameValid(name) == want);
	}

	/* ChanStoreFull, AddChanAutoProvisionStoreFull */
	PacketFilter g;
	fixture(g);
	for (int i = 0; g.numChannels() < FILTER_MAX_CHANNELS; i++) {
		CHECK(g.addChannel(("#full" + std::to_string(i)).c_str(), NULL) >= 0);
	}
	CHECK(g.addChannel("#onemore", NULL) == -1);
	CHECK(g.addChannel("onemore", KEY) == -1);
	CHECK(g.numChannels() == FILTER_MAX_CHANNELS);

	/* indexOfChannel is an exact match */
	CHECK(g.indexOfChannel("Public") == 0);
	CHECK(g.indexOfChannel("Publi") == -1 && g.indexOfChannel("public") == -1 && g.indexOfChannel("") == -1);
}

TEST(chanDelete, "FILT-CORE-063", "Deleting a channel remaps every rule's mask; an emptied chan= matches nothing")
{
	/* ChanDelRemapsRuleMasks */
	if (fits("ChanDelRemapsRuleMasks", 1, 4)) {
		PacketFilter f;
		fixture(f);
		CHECK(f.addChannel("#a", NULL) == 1);
		CHECK(f.addChannel("#b", NULL) == 2);
		CHECK(f.addChannel("#c", NULL) == 3);
		add(f, chanRule(0x0E));
		f.takeEdited();
		f.delChannel(1);
		CHECK(f.takeEdited());
		CHECK(f.numChannels() == 3 && f.rule(0).chan_mask == 0x06);
		CHECK(strcmp(f.channel(1).name, "#b") == 0 && strcmp(f.channel(2).name, "#c") == 0);
		CHECK(contentOn(f, chanOf(f, 1)) == FILTER_ACT_DROP);
		CHECK(contentOn(f, chanOf(f, 0)) == FILTER_ACT_ALLOW);
		/* out of range: nothing, not an edit */
		f.delChannel(3);
		f.delChannel(-1);
		CHECK(f.numChannels() == 3 && !f.takeEdited());
	}
	/* ChanDelRemapsMasksAtTheWidenedStoreEdge (the last index is not index 0 from 2 channels up) */
	{
		if (fits("ChanDelRemapsMasksAtTheWidenedStoreEdge, last index", 1, 2)) {
			PacketFilter f;
			fixture(f);
			for (int i = 0; f.numChannels() < FILTER_MAX_CHANNELS; i++) {
				CHECK(f.addChannel(("#c" + std::to_string(i)).c_str(), NULL) >= 0);
			}
			const int last = FILTER_MAX_CHANNELS - 1;
			add(f, chanRule(1u | (1u << last)));
			f.delChannel(last);
			CHECK(f.rule(0).chan_mask == 1u);
			CHECK(contentOn(f, chanOf(f, 0)) == FILTER_ACT_DROP);
		}
		/* deleting index 0 of a full store shifts every bit down by one */
		PacketFilter g;
		fixture(g);
		for (int i = 0; g.numChannels() < FILTER_MAX_CHANNELS; i++) {
			CHECK(g.addChannel(("#c" + std::to_string(i)).c_str(), NULL) >= 0);
		}
		const uint32_t all = FILTER_MAX_CHANNELS >= 32 ? 0xFFFFFFFFu : (1u << FILTER_MAX_CHANNELS) - 1;
		add(g, chanRule(all & ~1u));
		g.delChannel(0);
		CHECK(g.rule(0).chan_mask == all >> 1);
	}
	/* FILTER.md: deleting the last channel a rule names leaves it inert, never a catch-all */
	if (fits("deleting the last channel a rule names", 1, 2)) {
		PacketFilter f;
		fixture(f);
		CHECK(f.addChannel("#only", NULL) == 1);
		add(f, chanRule(0x02));
		f.delChannel(1);
		CHECK(f.rule(0).chan_mask == 0 && (f.rule(0).chan_flags & FILTER_CHANFLG_MASK_SET));
		CHECK(filterRuleIsDeferred(f.rule(0)));
		CHECK(contentOn(f, chanOf(f, 0)) == FILTER_ACT_ALLOW);
		mesh::Packet p = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, Bytes(20, 0));
		CHECK(f.checkPacket(&p, 0, NULL, 0) == FILTER_ACT_ALLOW);
	}
	/* MoveLeavesChanMasksAlone */
	if (fits("MoveLeavesChanMasksAlone", 2, 4)) {
		PacketFilter f;
		fixture(f);
		CHECK(f.addChannel("#a", NULL) == 1);
		CHECK(f.addChannel("#b", NULL) == 2);
		CHECK(f.addChannel("#c", NULL) == 3);
		add(f, chanRule(0x0E));
		add(f, chanRule(0x04));
		f.delChannel(1);
		f.moveRule(0, 1);
		CHECK(f.rule(0).chan_mask == 0x02 && f.rule(1).chan_mask == 0x06);
		CHECK(contentOn(f, chanOf(f, f.indexOfChannel("#b"))) == FILTER_ACT_DROP);
	}
}

TEST(chanMasks, "FILT-CORE-064", "A chan= list can name every stored channel; masks index the store")
{
	/* ChanListNamesEveryStoredChannel */
	PacketFilter f;
	fixture(f);
	for (int i = 0; i < FILTER_MAX_CHANNELS - 1; i++) {
		char name[16];
		snprintf(name, sizeof(name), "#c%02d", i);
		CHECK(f.addChannel(name, NULL) == i + 1);
	}
	const uint32_t all = FILTER_MAX_CHANNELS >= 32 ? 0xFFFFFFFFu : (1u << FILTER_MAX_CHANNELS) - 1;
	add(f, chanRule(all & ~1u));
	CHECK(__builtin_popcount(f.rule(0).chan_mask) == FILTER_MAX_CHANNELS - 1);
	for (int i = 0; i < FILTER_MAX_CHANNELS; i++) {
		CHECK(contentOn(f, chanOf(f, i)) == (i == 0 ? FILTER_ACT_ALLOW : FILTER_ACT_DROP));
	}
}

TEST(chanSearch, "FILT-CORE-065", "searchChannelsByHash: keys on the hash, aliases offered once, capacity, and only when something reads content")
{
	/* SearchChannelsByHash */
	if (fits("SearchChannelsByHash", 0, 2)) {
		PacketFilter f;
		fixture(f);
		CHECK(f.addRule() == 0);   /* any type: content is read */
		int z = f.addChannel("#zpx", NULL);
		CHECK(z >= 0);
		mesh::GroupChannel dest[4];
		uint8_t hit[1] = { f.channel(z).hash };
		CHECK(f.searchChannelsByHash(hit, dest, 4) == 1);
		CHECK(dest[0].hash[0] == f.channel(z).hash);
		CHECK(memcmp(dest[0].secret, f.channel(z).secret, sizeof(dest[0].secret)) == 0);
		uint8_t miss[1] = { (uint8_t)(f.channel(z).hash ^ 0xFF) };
		if (miss[0] != f.channel(0).hash) CHECK(f.searchChannelsByHash(miss, dest, 4) == 0);
		/* SearchChannelsByHashDisabledWhenFilterOff; the scorer is off too */
		f.setEnabled(false);
		CHECK(f.searchChannelsByHash(hit, dest, 4) == 0);
	}
#if FILTER_SPAM
	/* SearchChannelsWithSpamOnWhileRulesOff */
	{
		PacketFilter f;
		fixture(f);
		CHECK(f.addChannel("c0", "00112233445566778899aabbccddeeff") == 1);
		const uint8_t h[1] = { f.channel(1).hash };
		mesh::GroupChannel dest[4];
		f.setEnabled(false);
		CHECK(f.searchChannelsByHash(h, dest, 4) == 0);
		f.setSpamMode(SpamScorer::MODE_SHADOW, 0);
		CHECK(f.searchChannelsByHash(h, dest, 4) == 1);
		CHECK(memcmp(dest[0].secret, f.channel(1).secret, sizeof(dest[0].secret)) == 0);
	}
#endif
	/* SearchChannelsSkipsAliasKeys: up to four aliases, leaving room for "other" */
	if (fits("SearchChannelsSkipsAliasKeys", 0, 4)) {
		PacketFilter f;
		fixture(f);
		CHECK(f.addRule() == 0);
		const char *KEY = "00112233445566778899aabbccddeeff";
		CHECK(f.addChannel("base", KEY) == 1);
		uint8_t h[1] = { f.channel(1).hash };
		const int aliases = FILTER_MAX_CHANNELS - 3 < 4 ? FILTER_MAX_CHANNELS - 3 : 4;
		for (int i = 0; i < aliases; i++) CHECK(f.addChannel(("alias" + std::to_string(i)).c_str(), KEY) >= 0);
		mesh::GroupChannel dest[4];
		CHECK(f.searchChannelsByHash(h, dest, 4) == 1);
		std::string key = KEY;
		std::string other = findKeyWithTag(h[0], &key);
		CHECK(!other.empty());
		CHECK(f.addChannel("other", other.c_str()) >= 0);
		int n = f.searchChannelsByHash(h, dest, 4);
		CHECK(n == 2);
		Bytes os = fromHex(other);
		uint8_t secret[PUB_KEY_SIZE] = { 0 };
		memcpy(secret, os.data(), os.size());
		CHECK(memcmp(dest[0].secret, f.channel(1).secret, PUB_KEY_SIZE) == 0);   /* store order */
		CHECK(memcmp(dest[1].secret, secret, PUB_KEY_SIZE) == 0);
	}
	/* SearchChannelsRespectsCapacityAndFilterOff: up to three copies of one key, leaving room for "d" */
	if (fits("SearchChannelsRespectsCapacityAndFilterOff", 0, 3)) {
		PacketFilter f;
		fixture(f);
		CHECK(f.addRule() == 0);
		const char *KEY = "00112233445566778899aabbccddeeff";
		const int copies = FILTER_MAX_CHANNELS - 2 < 3 ? FILTER_MAX_CHANNELS - 2 : 3;
		for (int i = 0; i < copies; i++) CHECK(f.addChannel(("c" + std::to_string(i)).c_str(), KEY) >= 0);
		uint8_t h[1] = { f.channel(1).hash };
		mesh::GroupChannel dest[4];
		CHECK(f.searchChannelsByHash(h, dest, 0) == 0);
		CHECK(f.searchChannelsByHash(h, dest, 1) == 1);
		std::string key = KEY;
		std::string k2 = findKeyWithTag(h[0], &key);
		CHECK(f.addChannel("d", k2.c_str()) >= 0);
		CHECK(f.searchChannelsByHash(h, dest, 1) == 1);   /* the list stops at max_matches */
		CHECK(f.searchChannelsByHash(h, dest, 2) == 2);
		f.setEnabled(false);
		CHECK(f.searchChannelsByHash(h, dest, 4) == 0);
	}
	/* the Public channel answers the hash 0x11 with the Public key */
	{
		PacketFilter f;
		fixture(f);
		CHECK(f.addRule() == 0);
		mesh::GroupChannel dest[4];
		uint8_t pub[1] = { 0x11 };
		CHECK(f.searchChannelsByHash(pub, dest, 4) == 1);
		CHECK(memcmp(dest[0].secret, publicChannel().secret, PUB_KEY_SIZE) == 0);
	}
	/* offered only for the scorer, or while the rules are on and an enabled one takes a group type (the reference:
	 * while the scorer or the rules are on) */
	if (fits("offered for one rule of two", 2, 1)) {
		PacketFilter f;
		fixture(f);
		const uint8_t pub[1] = { 0x11 };
		mesh::GroupChannel dest[4];
		const auto offered = [&] { return f.searchChannelsByHash(pub, dest, 4) == 1; };
		CHECK(!offered());
		CHECK(f.addRule() == 0 && f.addRule() == 1);
		const uint16_t others = (uint16_t)(FILTER_TYPE_MASK_ALL & ~(FILTER_TYPE_GRP_TXT | FILTER_TYPE_GRP_DATA));
		const struct {
			uint16_t mask;
			bool reads;
		} cases[] = { { 0, true }, { FILTER_TYPE_MASK_ALL, true }, { FILTER_TYPE_GRP_TXT, true },
			      { FILTER_TYPE_GRP_DATA, true }, { FILTER_TYPE_GRP_DATA | FILTER_TYPE_ADVERT, true },
			      { FILTER_TYPE_ADVERT, false }, { others, false } };
		for (const auto &c : cases) {
			for (int which = 0; which < 2; which++) {
				FilterRule r = f.rule(0);
				r.enabled = true;
				r.type_mask = FILTER_TYPE_ACK;
				CHECK(f.updateRule(1 - which, r));
				r.type_mask = c.mask;
				CHECK(f.updateRule(which, r) && offered() == c.reads);
				f.setEnabled(false);
				CHECK(!offered());
				f.setEnabled(true);
				r.enabled = false;
				CHECK(f.updateRule(which, r) && !offered());
			}
		}
#if FILTER_SPAM
		for (uint8_t mode : { SpamScorer::MODE_SHADOW, SpamScorer::MODE_DROP }) {
			f.setSpamMode(mode, 0);
			CHECK(offered());
			f.setEnabled(false);
			CHECK(offered());
			f.setEnabled(true);
		}
		f.setSpamMode(SpamScorer::MODE_OFF, 0);
		CHECK(!offered());
#else
		/* a mode saved by a build with the scorer reads nothing here */
		f.setSpamMode(SpamScorer::MODE_DROP, 0);
		CHECK(!offered());
#endif
		/* the advert limit and the dead pairs read no content */
		f.setAdvertRatelimit(1);
		f.setDeadPairEnabled(true);
		CHECK(!offered());
	}
}
