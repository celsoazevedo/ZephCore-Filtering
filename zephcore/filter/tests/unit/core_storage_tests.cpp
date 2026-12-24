/*
 * SPDX-License-Identifier: MIT
 * The filter file across versions: files of 1.18.2-f1 to 1.19.1-f1 read by this build, this build's files read by
 * them (support/f1_loader.h, a copy of the released code), and the extension block (layout in FilterCodec.h).
 *
 * The rule the block must keep: no rule is ever enabled without a condition it was written with, whatever has
 * happened to the file and whichever firmware reads it. CRCs in the golden blocks are Python's
 * binascii.crc_hqx(data, 0xFFFF).
 */

#include "test.h"

#include <stdio.h>
#include <string.h>
#include <vector>

#include "PacketFilter.h"
#include "capacity_fit.h"
#include "f1_loader.h"
#include "mem_stream.h"
#include "packet_builder.h"

using namespace filter_test;

namespace {

uint32_t pick(uint32_t &seed, uint32_t n)
{
	return (nextRandom(seed) >> 16) % n;   /* an LCG: its low bits repeat after a few draws */
}

int smaller(int a, int b)
{
	return a < b ? a : b;
}

/* ---- files of the released firmware */

filter_f1::FilterInterval oldInterval(uint32_t &seed)
{
	filter_f1::FilterInterval v = { 0, 0, 0 };
	if (pick(seed, 3)) return v;
	v.lo = (uint16_t)nextRandom(seed);
	v.hi = (uint16_t)nextRandom(seed);
	v.flags = (uint8_t)pick(seed, 0x20);
	return v;
}

/* Any rule the released firmware can hold, every field of it. */
filter_f1::FilterRule oldRule(uint32_t &seed)
{
	filter_f1::FilterRule r = {};
	r.enabled = pick(seed, 4) != 0;
	r.action = pick(seed, 2) ? FILTER_ACT_DROP : FILTER_ACT_FORWARD;
	r.type_mask = pick(seed, 2) ? (uint16_t)(nextRandom(seed) & FILTER_TYPE_MASK_ALL) : 0;
	r.route_mask = (uint8_t)pick(seed, 4);
	r.hops = oldInterval(seed);
	r.len = oldInterval(seed);
	r.snr = oldInterval(seed);
	r.path.count = (uint8_t)pick(seed, FILTER_PATH_SLOTS + 1);
	r.path.pos = (uint8_t)pick(seed, 4);
	for (int e = 0; e < r.path.count; e++) {
		r.path.len[e] = (uint8_t)(1 + pick(seed, FILTER_PATH_ENTRY_LEN));
		for (int b = 0; b < FILTER_PATH_ENTRY_LEN; b++) r.path.bytes[e][b] = (uint8_t)nextRandom(seed);
	}
	r.hash_size_mask = (uint8_t)pick(seed, 16);
	r.chan_mask = nextRandom(seed);
	r.chan_hash = (uint8_t)nextRandom(seed);
	r.chan_flags = (uint8_t)pick(seed, 4);
	for (uint32_t i = 0, n = pick(seed, sizeof(r.sender)); i < n; i++) r.sender[i] = (char)(1 + pick(seed, 255));
	for (uint32_t i = 0, n = pick(seed, sizeof(r.text)); i < n; i++) r.text[i] = (char)(1 + pick(seed, 255));
	for (uint32_t i = 0, n = pick(seed, sizeof(r.regions)); i < n; i++) r.regions[i] = (char)(1 + pick(seed, 255));
	r.prob = (uint8_t)pick(seed, 101);
	r.throttle = (uint16_t)nextRandom(seed);
	return r;
}

filter_f1::Loaded oldConfig(uint32_t &seed, int rules, int channels)
{
	filter_f1::Loaded c;
	c._enabled = pick(seed, 2) != 0;
	c._hours = (uint16_t)pick(seed, FILTER_ADVERT_HOURS_MAX + 1);
	c._num_rules = rules;
	c._num_channels = channels;
	const uint32_t stored = channels >= 32 ? 0xFFFFFFFFu : (1u << channels) - 1;
	for (int i = 0; i < rules; i++) {
		c._rules[i] = oldRule(seed);
		c._rules[i].chan_mask &= stored;
	}
	for (int i = 0; i < channels; i++) {
		filter_f1::FilterChannel &ch = c._channels[i];
		snprintf(ch.name, sizeof(ch.name), "#c%d", i);
		for (uint8_t &b : ch.secret) b = (uint8_t)nextRandom(seed);
		ch.secret_len = pick(seed, 2) ? 16 : 32;
		ch.hash = (uint8_t)nextRandom(seed);
	}
	return c;
}

std::vector<uint8_t> oldSave(const filter_f1::Loaded &c)
{
	MemWriter w;
	CHECK(c.save(w));
	return w.bytes;
}

filter_f1::Loaded oldLoad(const std::vector<uint8_t> &bytes, FilterLoadResult want)
{
	filter_f1::Loaded c;
	MemReader r(bytes);
	CHECK(c.load(r) == want);
	return c;
}

bool sameInterval(const FilterInterval &a, const filter_f1::FilterInterval &b)
{
	return a.lo == b.lo && a.hi == b.hi && a.flags == b.flags;
}

/* Every field but the enabled one. */
bool sameConditions(const FilterRule &a, const filter_f1::FilterRule &b)
{
	return a.action == b.action && a.type_mask == b.type_mask && a.route_mask == b.route_mask &&
	       sameInterval(a.hops, b.hops) && sameInterval(a.len, b.len) && sameInterval(a.snr, b.snr) &&
	       memcmp(a.path.bytes, b.path.bytes, sizeof(a.path.bytes)) == 0 &&
	       memcmp(a.path.len, b.path.len, sizeof(a.path.len)) == 0 && a.path.count == b.path.count &&
	       a.path.pos == b.path.pos && a.hash_size_mask == b.hash_size_mask && a.chan_mask == b.chan_mask &&
	       a.chan_hash == b.chan_hash && a.chan_flags == b.chan_flags &&
	       memcmp(a.sender, b.sender, sizeof(a.sender)) == 0 && memcmp(a.text, b.text, sizeof(a.text)) == 0 &&
	       memcmp(a.regions, b.regions, sizeof(a.regions)) == 0 && a.prob == b.prob && a.throttle == b.throttle;
}

bool sameChannel(const FilterChannel &a, const filter_f1::FilterChannel &b)
{
	return memcmp(a.name, b.name, sizeof(a.name)) == 0 && memcmp(a.secret, b.secret, sizeof(a.secret)) == 0 &&
	       a.secret_len == b.secret_len && a.hash == b.hash;
}

/* ---- rules with src= and rssi= */

FilterRule plainRule(uint8_t action)
{
	FilterRule r;
	filterInitRule(r);
	r.action = action;
	return r;
}

FilterRule srcRule(std::vector<uint8_t> src, uint8_t action = FILTER_ACT_DROP)
{
	FilterRule r = plainRule(action);
	r.src_count = (uint8_t)src.size();
	memcpy(r.src, src.data(), src.size());
	return r;
}

FilterRule rssiRule(int lo, int hi, uint8_t flags, uint8_t action = FILTER_ACT_DROP)
{
	FilterRule r = plainRule(action);
	r.rssi.lo = (uint16_t)(int16_t)lo;
	r.rssi.hi = (uint16_t)(int16_t)hi;
	r.rssi.flags = flags;
	return r;
}

bool sameExtension(const FilterRule &a, const FilterRule &b)
{
	return a.src_count == b.src_count && memcmp(a.src, b.src, sizeof(a.src)) == 0 && a.rssi.lo == b.rssi.lo &&
	       a.rssi.hi == b.rssi.hi && a.rssi.flags == b.rssi.flags;
}

bool sameRule(const FilterRule &a, const FilterRule &b)
{
	uint8_t pa[FILTER_RULE_PAYLOAD_BYTES];
	uint8_t pb[FILTER_RULE_PAYLOAD_BYTES];
	filterEncodeRulePayload(a, pa);
	filterEncodeRulePayload(b, pb);
	return memcmp(pa, pb, sizeof(pa)) == 0 && a.enabled == b.enabled && sameExtension(a, b);
}

void addTo(PacketFilter &f, const FilterRule &r)
{
	const int i = f.addRule();
	CHECK(i >= 0 && f.updateRule(i, r));
}

/* ---- blocks made by hand */

typedef std::vector<uint8_t> Field;

/* A version 7 file of these rules and Public, then a block of these fields with a right length and CRC. */
std::vector<uint8_t> fileWith(const std::vector<FilterRule> &rules, const std::vector<Field> &fields,
			      uint8_t version = FILTER_EXT_VERSION)
{
	std::vector<uint8_t> out(FILTER_FILE_HEADER_BYTES);
	const FilterFileHeader h = { 1, (uint8_t)rules.size(), 1, 0 };
	filterEncodeHeader(h, out.data());
	for (const FilterRule &r : rules) {
		uint8_t rec[FILTER_RULE_RECORD_BYTES];
		filterEncodeRule(r, rec);
		out.insert(out.end(), rec, rec + sizeof(rec));
	}
	PacketFilter pub;
	pub.resetFresh();
	uint8_t crec[FILTER_CHANNEL_RECORD_BYTES];
	filterEncodeChannel(pub.channel(0), crec);
	out.insert(out.end(), crec, crec + sizeof(crec));

	std::vector<uint8_t> body;
	for (const Field &f : fields) body.insert(body.end(), f.begin(), f.end());
	std::vector<uint8_t> block = { 'J', 'F', 'X', 0x1A, version, (uint8_t)body.size(), (uint8_t)(body.size() >> 8) };
	block.insert(block.end(), body.begin(), body.end());
	const uint16_t crc = filterCrc16(block.data(), block.size());
	out.insert(out.end(), block.begin(), block.end());
	out.push_back((uint8_t)crc);
	out.push_back((uint8_t)(crc >> 8));
	return out;
}

/* A rule field's value after id and length, for srcRule({ 0xA7 }). */
Field srcField(uint8_t idx, uint8_t enabled, uint8_t src = 0xA7)
{
	return { FILTER_EXT_RULE, 5, idx, enabled, FILTER_EXT_COND_SRC, 1, src };
}

/* A configuration that uses everything the block holds: plain rules between ones with src= and rssi=, both
 * actions, one of them disabled, the dead pairs and the scorer. */
void everything(PacketFilter &f)
{
	f.resetFresh();
	f.setEnabled(true);
	f.setAdvertRatelimit(12);
	addTo(f, srcRule({ 0xA7, 0x11 }, FILTER_ACT_FORWARD));
	FilterRule r = plainRule(FILTER_ACT_DROP);
	r.type_mask = FILTER_TYPE_ADVERT;
	addTo(f, r);
	r = srcRule({ 1, 2, 3, 4 });
	r.rssi.lo = (uint16_t)-90;
	r.rssi.flags = FILTER_IV_LO_INC | FILTER_IV_HI_ANY;
	addTo(f, r);
	r = rssiRule(0, -70, FILTER_IV_LO_ANY | FILTER_IV_HI_INC, FILTER_ACT_FORWARD);
	r.enabled = false;
	addTo(f, r);
	f.setDeadPairEnabled(true);
	f.setSpamMode(SpamScorer::MODE_DROP, 0);
	f.setSpamThreshold(65);
}

/* The rule of the file's head comment, for a filter loaded from a damaged copy of what `was` saved. */
void checkNoneWider(const PacketFilter &got, const PacketFilter &was)
{
	for (int i = 0; i < got.numRules(); i++) {
		const FilterRule &r = got.rule(i);
		if (!r.enabled) continue;
		CHECK(i < was.numRules());
		CHECK(sameRule(r, was.rule(i)));
	}
}

}

TEST(StoreReadsOldFiles, "FILT-CORE-140",
     "Any file 1.18.2-f1 to 1.19.1-f1 can write loads whole, with every field, and saves back byte for byte")
{
	uint32_t seed = 0xF1;
	for (int round = 0; round < 400; round++) {
		const filter_f1::Loaded was = oldConfig(seed, (int)pick(seed, FILTER_MAX_RULES + 1),
							(int)pick(seed, FILTER_MAX_CHANNELS + 1));
		const std::vector<uint8_t> file = oldSave(was);
		PacketFilter f;
		CHECK(loadBytes(f, file) == FilterLoadResult::Loaded);
		CHECK(!f.isDirty() && !f.takeEdited());
		CHECK(f.isEnabled() == was._enabled && f.advertRatelimit() == was._hours);
		CHECK(f.numRules() == was._num_rules && f.numChannels() == was._num_channels);
		for (int i = 0; i < f.numRules(); i++) {
			CHECK(f.rule(i).enabled == was._rules[i].enabled && sameConditions(f.rule(i), was._rules[i]));
			CHECK(!filterRuleIsExtended(f.rule(i)));
		}
		for (int i = 0; i < f.numChannels(); i++) CHECK(sameChannel(f.channel(i), was._channels[i]));
		CHECK(!f.deadPairEnabled());
		CHECK(f.spamMode() == SpamScorer::MODE_OFF && f.spamThreshold() == SpamScorer::DEFAULT_THRESHOLD);
		CHECK(saveBytes(f) == file);
	}
}

TEST(StoreBlockOnlyWhenNeeded, "FILT-CORE-141",
     "Only a new setting that is not at its default adds a block; set back, the file is the old one again")
{
	const auto check = [](const PacketFilter &f, const std::vector<uint8_t> &old_bytes, const char *block) {
		std::vector<uint8_t> want = old_bytes;
		const Bytes b = fromHex(block);
		want.insert(want.end(), b.begin(), b.end());
		CHECK(toHex(saveBytes(f)) == toHex(want));
	};
	PacketFilter f;
	f.resetFresh();
	f.setEnabled(true);
	addTo(f, plainRule(FILTER_ACT_DROP));
	const std::vector<uint8_t> plain = saveBytes(f);
	CHECK(plain.size() == 7 + 190 + 50);

	f.setDeadPairEnabled(true);
	check(f, plain, "4a46581a01 0300 010101 6aac");
	f.setDeadPairEnabled(false);
	CHECK(saveBytes(f) == plain);

	f.setSpamMode(SpamScorer::MODE_SHADOW, 0);
	check(f, plain, "4a46581a01 0400 02020150 5e4e");
	f.setSpamThreshold(70);
	f.setSpamMode(SpamScorer::MODE_DROP, 0);
	check(f, plain, "4a46581a01 0400 02020246 fa69");
	/* a threshold set while the scorer is off is kept */
	f.setSpamMode(SpamScorer::MODE_OFF, 0);
	f.setSpamThreshold(81);
	check(f, plain, "4a46581a01 0400 02020051 4e6d");
	f.setSpamThreshold(SpamScorer::DEFAULT_THRESHOLD);
	CHECK(saveBytes(f) == plain);

	/* a rule's src= and rssi= go to its field, and its record says disabled */
	PacketFilter g;
	g.resetFresh();
	addTo(g, srcRule({ 0xA7, 0x11 }));
	FilterRule off = rssiRule(0, -70, FILTER_IV_LO_ANY | FILTER_IV_HI_INC);
	off.enabled = false;
	addTo(g, off);
	const std::vector<uint8_t> two = saveBytes(g);
	std::vector<uint8_t> old_part(two.begin(), two.begin() + 7 + 2 * 190 + 50);
	CHECK(old_part[7] == 0 && old_part[7 + 190] == 0);
	check(g, old_part, "4a46581a01 1300 0306 0001 0102a711 0309 0100 0205 0000baff06 9b99");
	CHECK(g.updateRule(0, plainRule(FILTER_ACT_DROP)) && g.updateRule(1, plainRule(FILTER_ACT_DROP)));
	CHECK(saveBytes(g).size() == old_part.size());
}

TEST(StoreRoundTrip, "FILT-CORE-142",
     "Dead pairs, scorer mode and threshold, and every form of src= and rssi= survive save and load, on or off")
{
	PacketFilter f;
	if (fits("StoreRoundTrip", 4, 1)) {
		everything(f);
		PacketFilter g;
		CHECK(loadBytes(g, saveBytes(f)) == FilterLoadResult::Loaded);
		CHECK(!g.isDirty() && !g.takeEdited());
		CHECK(g.isEnabled() && g.advertRatelimit() == 12 && g.numRules() == 4 && g.numChannels() == 1);
		for (int i = 0; i < 4; i++) CHECK(sameRule(g.rule(i), f.rule(i)));
		CHECK(g.rule(0).enabled && g.rule(1).enabled && g.rule(2).enabled && !g.rule(3).enabled);
		CHECK(g.deadPairEnabled() && g.spamMode() == SpamScorer::MODE_DROP && g.spamThreshold() == 65);
		CHECK(saveBytes(g) == saveBytes(f));
	}

	/* every count of src= entries, with every set of interval flags a rule can hold */
	for (int count = 0; count <= FILTER_SRC_MAX; count++) {
		for (int flags = 0; flags < 0x20; flags++) {
			for (int on = 0; on < 2; on++) {
				PacketFilter a;
				FilterRule r = rssiRule(flags ? -32768 : 0, flags ? 32767 : 0, (uint8_t)flags);
				r.src_count = (uint8_t)count;
				for (int i = 0; i < count; i++) r.src[i] = (uint8_t)(0xFF - i);
				r.enabled = on != 0;
				addTo(a, r);
				PacketFilter b;
				CHECK(loadBytes(b, saveBytes(a)) == FilterLoadResult::Loaded);
				CHECK(b.numRules() == 1 && sameRule(b.rule(0), r));
			}
		}
	}

	/* the last rule of a full list */
	PacketFilter full;
	for (int i = 0; i < FILTER_MAX_RULES; i++) addTo(full, srcRule({ (uint8_t)i, 0xEE }));
	PacketFilter back;
	CHECK(loadBytes(back, saveBytes(full)) == FilterLoadResult::Loaded);
	CHECK(back.numRules() == FILTER_MAX_RULES);
	for (int i = 0; i < FILTER_MAX_RULES; i++) CHECK(sameRule(back.rule(i), full.rule(i)));

	/* loading a file replaces the new settings too, whatever it is */
	if (fits("StoreRoundTrip", 4, 1)) {
		PacketFilter plain;
		plain.resetFresh();
		const std::vector<uint8_t> plain_file = saveBytes(plain);
		CHECK(loadBytes(f, plain_file) == FilterLoadResult::Loaded);
		CHECK(!f.deadPairEnabled() && f.spamMode() == SpamScorer::MODE_OFF &&
		      f.spamThreshold() == SpamScorer::DEFAULT_THRESHOLD);
		CHECK(saveBytes(f) == plain_file);
		everything(f);
		CHECK(loadBytes(f, std::vector<uint8_t>()) == FilterLoadResult::Damaged);
		CHECK(!f.deadPairEnabled() && f.spamMode() == SpamScorer::MODE_OFF &&
		      f.spamThreshold() == SpamScorer::DEFAULT_THRESHOLD && f.numRules() == 0);
	}
}

TEST(StoreCutAnywhere, "FILT-CORE-143",
     "A file with a block cut at any length: no rule enabled without its conditions, and rules before the cut kept")
{
	if (!fits("StoreCutAnywhere", 4, 1)) return;
	PacketFilter f;
	everything(f);
	const std::vector<uint8_t> file = saveBytes(f);
	const size_t block = 7 + 4 * 190 + 50;
	CHECK(file.size() > block);
	for (size_t len = 0; len < file.size(); len++) {
		PacketFilter g;
		g.setDeadPairEnabled(true);
		const FilterLoadResult res = loadBytes(g, file.data(), len);
		checkNoneWider(g, f);
		CHECK(!g.deadPairEnabled() && g.spamMode() == SpamScorer::MODE_OFF &&
		      g.spamThreshold() == SpamScorer::DEFAULT_THRESHOLD);
		if (len < 7) {
			CHECK(res == FilterLoadResult::Damaged && g.numRules() == 0);
			continue;
		}
		CHECK(res == (len == block ? FilterLoadResult::Loaded : FilterLoadResult::Salvaged));
		const int rules = smaller((int)((len - 7) / 190), 4);
		CHECK(g.numRules() == rules && g.numChannels() == (len >= block ? 1 : 0));
		CHECK(g.isEnabled() && g.advertRatelimit() == 12);
		for (int i = 0; i < rules; i++) {
			CHECK(!filterRuleIsExtended(g.rule(i)));
			CHECK(g.rule(i).enabled == (i == 1));   /* the one rule with neither condition */
		}
		/* and what is saved from that state enables nothing either */
		PacketFilter again;
		CHECK(loadBytes(again, saveBytes(g)) == FilterLoadResult::Loaded);
		checkNoneWider(again, f);
	}
}

TEST(StoreByteChanged, "FILT-CORE-144",
     "A file with a block, any one byte changed to any value: no rule enabled without its conditions")
{
	if (!fits("StoreByteChanged", 4, 1)) return;
	PacketFilter f;
	everything(f);
	const std::vector<uint8_t> file = saveBytes(f);
	const size_t block = 7 + 4 * 190 + 50;
	PacketFilter g;
	for (size_t at = 0; at < file.size(); at++) {
		const bool record = at >= 7 && at < block;   /* a CRC each: single bits, and a few values, are enough */
		for (int x = 1; x < 256; x++) {
			if (record && (x & (x - 1)) != 0 && x % 51 != 0) continue;
			std::vector<uint8_t> b = file;
			b[at] ^= (uint8_t)x;
			const FilterLoadResult res = loadBytes(g, b);
			checkNoneWider(g, f);
			if (at < block) continue;
			/* in the block: the records stand, and nothing of the block does */
			CHECK(res == FilterLoadResult::Salvaged && g.numRules() == 4 && g.numChannels() == 1);
			CHECK(!g.rule(0).enabled && g.rule(1).enabled && !g.rule(2).enabled && !g.rule(3).enabled);
			for (int i = 0; i < 4; i++) CHECK(!filterRuleIsExtended(g.rule(i)));
			CHECK(!g.deadPairEnabled() && g.spamMode() == SpamScorer::MODE_OFF &&
			      g.spamThreshold() == SpamScorer::DEFAULT_THRESHOLD);
		}
	}
}

TEST(StoreOldFirmwareReads, "FILT-CORE-145",
     "1.19.1-f1 reads a file with a block: every rule in its place, those with src= or rssi= disabled; after it "
     "has saved, they stay disabled here")
{
	if (!fits("StoreOldFirmwareReads", 4, 1)) return;
	PacketFilter f;
	everything(f);
	const filter_f1::Loaded old = oldLoad(saveBytes(f), FilterLoadResult::Loaded);
	CHECK(old._enabled && old._hours == 12 && old._num_rules == 4 && old._num_channels == 1);
	for (int i = 0; i < 4; i++) {
		CHECK(old._rules[i].enabled == (i == 1));
		CHECK(sameConditions(f.rule(i), old._rules[i]));
	}
	CHECK(sameChannel(f.channel(0), old._channels[0]));

	PacketFilter back;
	CHECK(loadBytes(back, oldSave(old)) == FilterLoadResult::Loaded);
	CHECK(back.numRules() == 4);
	checkNoneWider(back, f);
	for (int i = 0; i < 4; i++) CHECK(!filterRuleIsExtended(back.rule(i)) && back.rule(i).enabled == (i == 1));
	CHECK(!back.deadPairEnabled() && back.spamMode() == SpamScorer::MODE_OFF);

	/* generated rules: whatever is not extended is read as it is */
	uint32_t seed = 0xD0;
	for (int round = 0; round < 200; round++) {
		const int n = 1 + (int)pick(seed, FILTER_MAX_RULES);
		PacketFilter g;
		CHECK(loadBytes(g, oldSave(oldConfig(seed, n, 1))) == FilterLoadResult::Loaded);
		for (int i = 0; i < n; i++) {
			if (pick(seed, 2)) continue;
			FilterRule r = g.rule(i);
			r.src_count = (uint8_t)pick(seed, FILTER_SRC_MAX + 1);
			for (int s = 0; s < r.src_count; s++) r.src[s] = (uint8_t)nextRandom(seed);
			if (pick(seed, 2)) r.rssi = rssiRule(-80, -20, FILTER_IV_SET).rssi;
			CHECK(g.updateRule(i, r));
		}
		const filter_f1::Loaded o = oldLoad(saveBytes(g), FilterLoadResult::Loaded);
		CHECK(o._num_rules == n);
		for (int i = 0; i < n; i++) {
			CHECK(sameConditions(g.rule(i), o._rules[i]));
			CHECK(o._rules[i].enabled == (g.rule(i).enabled && !filterRuleIsExtended(g.rule(i))));
		}
		PacketFilter h;
		CHECK(loadBytes(h, saveBytes(g)) == FilterLoadResult::Loaded);
		for (int i = 0; i < n; i++) CHECK(sameRule(h.rule(i), g.rule(i)));
	}
}

TEST(StoreFutureFields, "FILT-CORE-146",
     "Fields of a later version: unknown ones are skipped and the known ones around them hold")
{
	const std::vector<FilterRule> two = { srcRule({ 0xA7 }), plainRule(FILTER_ACT_FORWARD) };
	PacketFilter f;
	for (int id = 0; id < 256; id++) {
		if (id >= FILTER_EXT_DEADPAIR && id <= FILTER_EXT_RULE) continue;
		Field other(2 + id, 0x5A);   /* a value of every length up to the longest */
		other[0] = (uint8_t)id;
		other[1] = (uint8_t)id;
		CHECK(loadBytes(f, fileWith(two, { other, { FILTER_EXT_DEADPAIR, 1, 1 }, other,
						   { FILTER_EXT_SPAM, 2, 1, 33 }, srcField(0, 1), other })) ==
		      FilterLoadResult::Loaded);
		CHECK(f.numRules() == 2 && f.rule(0).enabled && f.rule(1).enabled);
		CHECK(sameExtension(f.rule(0), two[0]) && !filterRuleIsExtended(f.rule(1)));
		CHECK(f.deadPairEnabled() && f.spamMode() == SpamScorer::MODE_SHADOW && f.spamThreshold() == 33);
	}

	/* an empty block; one that only says what is the default anyway */
	CHECK(loadBytes(f, fileWith(two, {})) == FilterLoadResult::Loaded);
	CHECK(!f.rule(0).enabled && f.rule(1).enabled && !f.deadPairEnabled());
	CHECK(loadBytes(f, fileWith(two, { { FILTER_EXT_DEADPAIR, 1, 0 }, { FILTER_EXT_SPAM, 2, 0, 80 },
					   srcField(0, 0) })) == FilterLoadResult::Loaded);
	CHECK(!f.rule(0).enabled && sameExtension(f.rule(0), two[0]) && !f.deadPairEnabled() &&
	      f.spamMode() == SpamScorer::MODE_OFF);

	/* a known field of another length is an unknown one; a value out of range leaves the default */
	CHECK(loadBytes(f, fileWith(two, { { FILTER_EXT_DEADPAIR, 2, 1, 1 }, { FILTER_EXT_SPAM, 3, 2, 50, 1 },
					   { FILTER_EXT_DEADPAIR, 0 }, { FILTER_EXT_SPAM, 1, 2 }, { FILTER_EXT_RULE, 0 },
					   srcField(0, 1) })) == FilterLoadResult::Loaded);
	CHECK(f.rule(0).enabled && !f.deadPairEnabled() && f.spamMode() == SpamScorer::MODE_OFF &&
	      f.spamThreshold() == SpamScorer::DEFAULT_THRESHOLD);
	CHECK(loadBytes(f, fileWith(two, { { FILTER_EXT_DEADPAIR, 1, 2 }, { FILTER_EXT_SPAM, 2, 3, 50 } })) ==
	      FilterLoadResult::Loaded);
	CHECK(!f.deadPairEnabled() && f.spamMode() == SpamScorer::MODE_OFF && f.spamThreshold() == 50);
	for (int threshold : { 0, 101, 255 }) {
		CHECK(loadBytes(f, fileWith(two, { { FILTER_EXT_SPAM, 2, 2, (uint8_t)threshold } })) ==
		      FilterLoadResult::Loaded);
		CHECK(f.spamMode() == SpamScorer::MODE_DROP && f.spamThreshold() == SpamScorer::DEFAULT_THRESHOLD);
	}
	for (int threshold : { 1, 100 }) {
		CHECK(loadBytes(f, fileWith(two, { { FILTER_EXT_SPAM, 2, 2, (uint8_t)threshold } })) ==
		      FilterLoadResult::Loaded);
		CHECK(f.spamThreshold() == threshold);
	}

	/* a rule field with nothing in it names no rule, whatever came before it */
	CHECK(loadBytes(f, fileWith(two, { { FILTER_EXT_DEADPAIR, 1, 1 }, { FILTER_EXT_RULE, 0 }, srcField(0, 1) })) ==
	      FilterLoadResult::Loaded);
	CHECK(f.rule(0).enabled && f.rule(1).enabled && f.deadPairEnabled());

	/* a last field whose value runs past the body, under a CRC that matches: nothing of the block counts */
	for (const Field &cut : { Field{ 0x7F, 1 }, Field{ FILTER_EXT_RULE, 5 }, Field{ 0x7F, 4, 1, 2, 3 }, Field{ 0x7F } }) {
		CHECK(loadBytes(f, fileWith(two, { { FILTER_EXT_DEADPAIR, 1, 1 }, srcField(0, 1), cut })) ==
		      FilterLoadResult::Salvaged);
		CHECK(!f.rule(0).enabled && f.rule(1).enabled && !f.deadPairEnabled());
		CHECK(!filterRuleIsExtended(f.rule(0)));
	}

	/* another version of the whole block, or bytes after its CRC: nothing of it counts */
	CHECK(loadBytes(f, fileWith(two, { { FILTER_EXT_DEADPAIR, 1, 1 }, srcField(0, 1) }, 2)) ==
	      FilterLoadResult::Salvaged);
	CHECK(!f.rule(0).enabled && f.rule(1).enabled && !f.deadPairEnabled() && !filterRuleIsExtended(f.rule(0)));
	std::vector<uint8_t> longer = fileWith(two, { { FILTER_EXT_DEADPAIR, 1, 1 }, srcField(0, 1) });
	CHECK(loadBytes(f, longer) == FilterLoadResult::Loaded && f.rule(0).enabled);
	longer.push_back(0);
	CHECK(loadBytes(f, longer) == FilterLoadResult::Salvaged);
	CHECK(!f.rule(0).enabled && f.rule(1).enabled && !f.deadPairEnabled() && !filterRuleIsExtended(f.rule(0)));
}

TEST(StoreConditionUnknown, "FILT-CORE-147",
     "A rule field that is not wholly understood, or that names a rule a second time, leaves that rule disabled")
{
	const std::vector<FilterRule> two = { srcRule({ 0xA7 }), srcRule({ 0xB8 }, FILTER_ACT_FORWARD) };
	const Field good1 = srcField(1, 1, 0xB8);
	const auto refused = [&](const std::vector<Field> &fields) {
		PacketFilter f;
		CHECK(loadBytes(f, fileWith(two, fields)) == FilterLoadResult::Salvaged);
		CHECK(f.numRules() == 2 && !f.rule(0).enabled);
		CHECK(f.rule(1).enabled && sameExtension(f.rule(1), two[1]));   /* the other rule is not affected */
		PacketFilter again;   /* nor does saving it lose that */
		CHECK(loadBytes(again, saveBytes(f)) == FilterLoadResult::Loaded);
		CHECK(!again.rule(0).enabled && again.rule(1).enabled);
	};
	const uint8_t R = FILTER_EXT_RULE, SRC = FILTER_EXT_COND_SRC, RSSI = FILTER_EXT_COND_RSSI;
	const Field good0 = srcField(0, 1);

	/* an unknown condition, before, after or instead of known ones */
	refused({ { R, 8, 0, 1, SRC, 1, 0xA7, 3, 1, 9 }, good1 });
	refused({ good1, { R, 8, 0, 1, 3, 1, 9, SRC, 1, 0xA7 } });
	refused({ { R, 5, 0, 1, 0x80, 1, 0 }, good1 });
	refused({ { R, 4, 0, 1, 3, 0 }, good1 });
	/* no condition, no enabled byte, an enabled byte of neither value */
	refused({ { R, 2, 0, 1 }, good1 });
	refused({ { R, 1, 0 }, good1 });
	refused({ { R, 5, 0, 2, SRC, 1, 0xA7 }, good1 });
	/* conditions of a wrong size, or running past the field */
	refused({ { R, 4, 0, 1, SRC, 0 }, good1 });
	refused({ { R, 9, 0, 1, SRC, 5, 1, 2, 3, 4, 5 }, good1 });
	refused({ { R, 5, 0, 1, SRC, 2, 0xA7 }, good1 });
	refused({ { R, 6, 0, 1, SRC, 1, 0xA7, RSSI }, good1 });
	refused({ { R, 8, 0, 1, RSSI, 4, 0, 0, 0, 0 }, good1 });
	refused({ { R, 10, 0, 1, RSSI, 6, 0, 0, 0, 0, 3, 0 }, good1 });
	/* no src= bytes next to an rssi= that is fine: both or neither */
	refused({ { R, 11, 0, 1, SRC, 0, RSSI, 5, 0, 0, 0, 0, 3 }, good1 });
	refused({ { R, 11, 0, 1, RSSI, 5, 0, 0, 0, 0, 3, SRC, 0 }, good1 });
	/* an interval that is no condition, or has a flag we do not know */
	refused({ { R, 9, 0, 1, RSSI, 5, 0, 0, 0, 0, 0 }, good1 });
	refused({ { R, 9, 0, 1, RSSI, 5, 0, 0, 0, 0, 0x21 }, good1 });
	/* named twice: whichever came first, and however often */
	refused({ good0, good0, good1 });
	refused({ { R, 5, 0, 1, 3, 1, 9 }, good0, good1 });
	refused({ good0, { R, 5, 0, 1, 3, 1, 9 }, good1 });
	refused({ good0, good1, srcField(0, 0) });
	refused({ srcField(0, 0), good0, good1 });
	refused({ good0, good0, good0, good1 });

	/* a record that says enabled, which this firmware never writes for such a rule, does not win over the field */
	std::vector<uint8_t> file = fileWith(two, { { R, 5, 0, 1, 3, 1, 9 }, good1 });
	file[7] = 1;
	const uint16_t crc = filterCrc16(&file[7], 188);
	file[7 + 188] = (uint8_t)crc;
	file[7 + 189] = (uint8_t)(crc >> 8);
	PacketFilter f;
	CHECK(loadBytes(f, file) == FilterLoadResult::Salvaged);
	CHECK(!f.rule(0).enabled && f.rule(1).enabled);

	/* a rule named twice says nothing about another one that is disabled */
	CHECK(loadBytes(f, fileWith(two, { good0, good0, srcField(1, 0, 0xB8) })) == FilterLoadResult::Salvaged);
	CHECK(!f.rule(0).enabled && !f.rule(1).enabled && sameExtension(f.rule(1), two[1]));

	/* the decoder reads nothing past the field: a condition whose bytes are there, but outside it */
	const uint8_t value[] = { 1, SRC, 1, 0xA7, RSSI, 5, 0, 0, 0, 0, 3 };
	for (size_t len = 0; len <= sizeof(value); len++) {
		FilterRule r = plainRule(FILTER_ACT_DROP);
		bool on = false;
		CHECK(filterDecodeRuleExt(value, len, &r, &on) == (len == 4 || len == sizeof(value)));
	}

	/* a rule past the list is nobody's */
	CHECK(loadBytes(f, fileWith(two, { good0, good1, srcField(2, 1), srcField(31, 1), srcField(32, 1),
					   srcField(255, 1) })) == FilterLoadResult::Loaded);
	CHECK(f.rule(0).enabled && f.rule(1).enabled);
}

TEST(StoreBiggerBuild, "FILT-CORE-148",
     "A file of 32 rules and channels, a condition on each rule: a smaller build keeps the first ones with theirs")
{
	uint32_t seed = 0x32;
	filter_f1::Loaded big = oldConfig(seed, 32, 32);
	for (filter_f1::FilterRule &r : big._rules) r.enabled = false;
	std::vector<uint8_t> file = oldSave(big);
	std::vector<uint8_t> body = { FILTER_EXT_DEADPAIR, 1, 1, FILTER_EXT_SPAM, 2, 2, 60 };
	for (int i = 0; i < 32; i++) {
		const Field f = srcField((uint8_t)i, 1, (uint8_t)(0x40 + i));
		body.insert(body.end(), f.begin(), f.end());
	}
	std::vector<uint8_t> block = { 'J', 'F', 'X', 0x1A, 1, (uint8_t)body.size(), (uint8_t)(body.size() >> 8) };
	block.insert(block.end(), body.begin(), body.end());
	const uint16_t crc = filterCrc16(block.data(), block.size());
	block.push_back((uint8_t)crc);
	block.push_back((uint8_t)(crc >> 8));
	file.insert(file.end(), block.begin(), block.end());

	PacketFilter f;
	const bool whole = FILTER_MAX_RULES == 32 && FILTER_MAX_CHANNELS == 32;
	CHECK(loadBytes(f, file) == (whole ? FilterLoadResult::Loaded : FilterLoadResult::Salvaged));
	CHECK(f.numRules() == FILTER_MAX_RULES && f.numChannels() == FILTER_MAX_CHANNELS);
	for (int i = 0; i < f.numRules(); i++) {
		CHECK(f.rule(i).enabled && f.rule(i).src_count == 1 && f.rule(i).src[0] == 0x40 + i);
	}
	CHECK(f.deadPairEnabled() && f.spamMode() == SpamScorer::MODE_DROP && f.spamThreshold() == 60);

	/* a field for the rule after the last one a full table holds */
	const std::vector<FilterRule> full(FILTER_MAX_RULES, plainRule(FILTER_ACT_DROP));
	CHECK(loadBytes(f, fileWith(full, { srcField(FILTER_MAX_RULES, 1) })) == FilterLoadResult::Loaded);
	CHECK(f.numRules() == FILTER_MAX_RULES && f.numChannels() == 1);
	for (int i = 0; i < f.numRules(); i++) CHECK(f.rule(i).enabled && !filterRuleIsExtended(f.rule(i)));

	/* a channel record in the middle that does not load ends the channels, and the block still counts */
	file[7 + 32 * 190 + 50 + 48] = 5;   /* secret_len of channel 1 */
	CHECK(loadBytes(f, file) == FilterLoadResult::Salvaged);
	CHECK(f.numChannels() == 1 && f.numRules() == FILTER_MAX_RULES);
	CHECK(f.rule(0).enabled && f.rule(0).src_count == 1 && f.deadPairEnabled());

	/* a rule record that does not load ends the rules; the ones before it have their conditions */
	file[7 + 190 + 60] ^= 1;
	CHECK(loadBytes(f, file) == FilterLoadResult::Salvaged);
	CHECK(f.numRules() == 1 && f.rule(0).enabled && f.rule(0).src[0] == 0x40);
}

TEST(StoreFaults, "FILT-CORE-149",
     "A block that cannot be read, or written, whole: the load keeps the records, the save reports failure")
{
	if (!fits("StoreFaults", 4, 1)) return;
	PacketFilter f;
	everything(f);
	const std::vector<uint8_t> file = saveBytes(f);
	for (size_t n = 0; n < file.size(); n++) {
		MemWriter w;
		w.fail_after = n;
		CHECK(!f.save(w));
		MemReader r(file);
		r.fail_after = n;
		PacketFilter g;
		g.load(r);
		checkNoneWider(g, f);
		CHECK(!g.deadPairEnabled());
	}
	MemWriter w;
	w.fail_after = file.size();
	CHECK(f.save(w) && w.bytes == file);
}
