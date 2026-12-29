/*
 * SPDX-License-Identifier: MIT
 * PacketFilter: a node with no saved configuration has the filter off (PARITY.md #13).
 *
 * Pins a deliberate difference from the reference, whose empty and fresh states are on. The persisted bytes
 * are the reference's recorded files (tests/differential/sessions/10-persistence.session: a first boot saves
 * 07 01 00 01 00 00 00 and the Public record) with the enabled byte (offset 1) 0, written out by hand.
 */

#include "test.h"

#include <string.h>
#include <vector>

#include "FilterCodec.h"
#include "PacketFilter.h"
#include "capacity_fit.h"
#include "mem_stream.h"
#include "packet_builder.h"

using namespace filter_test;

namespace {

/* The reference's Public channel record: name, 32-byte secret, length 16, hash 11. */
const char *const PUBLIC_RECORD_HEX =
	"5075626c696300000000000000000000"
	"8b3387e9c5cdea6ac9e5edbaa115cd7200000000000000000000000000000000"
	"1011";

/* A first boot's file: no rules, the Public record, window 0, enabled byte `on`. */
Bytes freshFile(uint8_t on)
{
	Bytes b = { 7, on, 0, 1, 0, 0, 0 };
	const Bytes pub = fromHex(PUBLIC_RECORD_HEX);
	b.insert(b.end(), pub.begin(), pub.end());
	return b;
}

/* A loadable file: enabled byte `on`, one default rule (drop, everything), the Public record, window 3. */
std::vector<uint8_t> oneRuleFile(uint8_t on)
{
	std::vector<uint8_t> b = { 7, on, 1, 1, 0, 3, 0 };
	FilterRule r;
	memset(&r, 0, sizeof(r));
	r.enabled = true;
	r.action = FILTER_ACT_DROP;
	uint8_t rec[FILTER_RULE_RECORD_BYTES];
	filterEncodeRule(r, rec);
	b.insert(b.end(), rec, rec + sizeof(rec));
	const Bytes pub = fromHex(PUBLIC_RECORD_HEX);
	b.insert(b.end(), pub.begin(), pub.end());
	return b;
}

/* Load `file` into a filter switched to the opposite of `want_on` first, so the load is what sets it. */
FilterLoadResult loadInto(PacketFilter &f, const std::vector<uint8_t> &file, bool want_on)
{
	f.resetFresh();
	f.setEnabled(!want_on);
	return loadBytes(f, file);
}

}

TEST(defaultEmptyOff, "FILT-CORE-130", "A new filter and the empty state are off, with nothing unsaved, and save enabled byte 0")
{
	PacketFilter f;
	CHECK(!f.isEnabled() && !f.isDirty() && !f.takeEdited());
	CHECK(f.numRules() == 0 && f.numChannels() == 0 && f.advertRatelimit() == 0);
	const std::vector<uint8_t> empty_off = { 7, 0, 0, 0, 0, 0, 0 };
	CHECK(saveBytes(f) == empty_off);

	/* resetEmpty() from an edited, switched-on state */
	f.resetFresh();
	f.setEnabled(true);
	CHECK(f.addRule() == 0);
	f.setAdvertRatelimit(2);
	f.resetEmpty();
	CHECK(!f.isEnabled() && !f.isDirty() && !f.takeEdited());
	CHECK(f.numRules() == 0 && f.numChannels() == 0 && f.advertRatelimit() == 0);
	CHECK(saveBytes(f) == empty_off);
}

TEST(defaultFreshOff, "FILT-CORE-131", "A fresh node (resetFresh) is off, stores Public, counts as an edit and saves enabled byte 0")
{
	PacketFilter f;
	f.resetFresh();
	CHECK(!f.isEnabled());
	CHECK(f.isDirty() && f.takeEdited() && !f.takeEdited());   /* still saved about 3 s later */
	CHECK(f.numRules() == 0 && f.numChannels() == 1 && strcmp(f.channel(0).name, "Public") == 0);
	CHECK(toHex(saveBytes(f)) == toHex(freshFile(0)));

	/* from a switched-on, edited state: off again */
	f.markSaved();
	f.setEnabled(true);
	CHECK(f.addRule() == 0);
	f.resetFresh();
	CHECK(!f.isEnabled() && f.numRules() == 0 && f.isDirty() && f.takeEdited());
	CHECK(toHex(saveBytes(f)) == toHex(freshFile(0)));

	/* switched on, it saves the reference's own first-boot file */
	f.setEnabled(true);
	CHECK(toHex(saveBytes(f)) == toHex(freshFile(1)));
}

TEST(defaultLoadFlag, "FILT-CORE-132", "load(): a whole or salvaged file keeps its enabled flag both ways; an unknown version or damaged header loads off")
{
	for (uint8_t on = 0; on <= 1; on++) {
		const std::vector<uint8_t> file = oneRuleFile(on);
		PacketFilter f;
		CHECK(loadInto(f, file, on) == FilterLoadResult::Loaded);
		CHECK(f.isEnabled() == (on == 1) && !f.isDirty() && !f.takeEdited());
		CHECK(f.numRules() == 1 && f.numChannels() == 1 && f.advertRatelimit() == 3);

		/* salvaged: a file cut inside its channel record, or a rule record with a broken CRC */
		std::vector<uint8_t> cut(file.begin(), file.end() - 10);
		CHECK(loadInto(f, cut, on) == FilterLoadResult::Salvaged);
		CHECK(f.isEnabled() == (on == 1) && f.numRules() == 1 && f.numChannels() == 0 && !f.isDirty());
		std::vector<uint8_t> bad = file;
		bad[7 + 100] ^= 0xFF;
		CHECK(loadInto(f, bad, on) == FilterLoadResult::Salvaged);
		CHECK(f.isEnabled() == (on == 1) && f.numRules() == 0 && f.numChannels() == 1 && !f.isDirty());
	}

	/* a file saved on: an unknown version or a damaged header loads the empty state, which is off */
	const std::vector<uint8_t> file = oneRuleFile(1);
	for (uint8_t ver : { 0, 6, 8, 255 }) {
		std::vector<uint8_t> x = file;
		x[0] = ver;
		PacketFilter f;
		CHECK(loadInto(f, x, false) == FilterLoadResult::UnknownVersion);
		CHECK(!f.isEnabled() && !f.isDirty() && f.numRules() == 0 && f.numChannels() == 0);
	}
	const struct { size_t len; size_t off; uint8_t val; } damaged[] = {
		{ 0, 0, 7 }, { 2, 0, 7 }, { 6, 0, 7 },      /* cut inside the header */
		{ SIZE_MAX, 1, 2 },                         /* enabled above 1 */
		{ SIZE_MAX, 2, 33 },                        /* more than 32 rules */
	};
	for (const auto &d : damaged) {
		std::vector<uint8_t> x = file;
		x[d.off] = d.val;
		if (d.len != SIZE_MAX) x.resize(d.len);
		PacketFilter f;
		CHECK(loadInto(f, x, false) == FilterLoadResult::Damaged);
		CHECK(!f.isEnabled() && !f.isDirty() && f.numRules() == 0 && f.numChannels() == 0);
	}
}

TEST(defaultOffJudgesNothing, "FILT-CORE-133",
     "While off, with a drop rule, the advert limit, dead pairs, and the scorer all set: no channel is offered, every packet is allowed, and nothing is counted, billed, or learned")
{
	const uint64_t MIN = 60000;
	PacketFilter f;
	f.resetFresh();
	CHECK(f.addRule() == 0);   /* drop, matching everything */
	f.setAdvertRatelimit(48);
	f.setDeadPairEnabled(true);
	f.setSpamMode(SpamScorer::MODE_DROP, 0);
	CHECK(!f.isEnabled());
	uint8_t key[PUB_KEY_SIZE];
	memset(key, 0x33, sizeof(key));
	const mesh::Packet adv = makeAdvert(key);
	const mesh::Packet txt = makeGroupText(publicChannel(), 1, "Alice", "hi");
	const Bytes plain = groupTextPlaintext(1, "Alice", "hi");
	const mesh::Packet req = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, Bytes{ 0x80, 0xB1, 1, 2 });
	const uint8_t pub_hash = publicChannel().hash[0];
	mesh::GroupChannel dest[4];

	/* 10 hours: enough for a dead pair, and for the scorer's warm-up */
	uint64_t now = 0;
	for (int i = 0; i < 40; i++, now += 15 * MIN) {
		CHECK(f.searchChannelsByHash(&pub_hash, dest, 4) == 0);
		CHECK(f.checkPacket(&adv, now, "unscoped", 50) == FILTER_ACT_ALLOW);
		f.onForwardAllowed(&adv, now);
		CHECK(f.checkContent(&txt, PAYLOAD_TYPE_GRP_TXT, publicChannel(), plain.data(), plain.size(), now,
				     "unscoped", 50) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&txt, now, "unscoped", 50) == FILTER_ACT_ALLOW);
		CHECK(f.checkPacket(&req, now, "unscoped", 50) == FILTER_ACT_ALLOW);
		CHECK(!f.refusesRequest(&req, now, 0x42, 50));
	}
	CHECK(f.ruleStats(0).hits == 0 && f.ruleStats(0).air_ms == 0 && f.ruleStats(0).throttle_pass == 0);
	CHECK(f.airSavedMs() == 0 && f.airEvaluatedMs() == 0 && f.budgetAborts() == 0);
	CHECK(f.limiterDrops() == 0 && f.advertCacheCount(now) == 0);
	CHECK(f.deadPairs(now).numUsed() == 0 && f.deadPairs(now).refusedReq() == 0);
#if FILTER_SPAM
	CHECK(f.spam().scored() == 0);
#endif

	/* switched on, the same calls are judged: Public is offered, and the catch-all drops */
	f.setEnabled(true);
	CHECK(f.searchChannelsByHash(&pub_hash, dest, 4) == 1);
	CHECK(memcmp(dest[0].secret, publicChannel().secret, PUB_KEY_SIZE) == 0);
	CHECK(f.checkPacket(&adv, now, "unscoped", 50) == FILTER_ACT_DROP);
	CHECK(f.checkContent(&txt, PAYLOAD_TYPE_GRP_TXT, publicChannel(), plain.data(), plain.size(), now,
			     "unscoped", 50) == FILTER_ACT_DROP);
	CHECK(f.ruleStats(0).hits == 2 && f.airSavedMs() == 100 && f.airEvaluatedMs() == 100);
	f.onForwardAllowed(&adv, now);
	CHECK(f.advertCacheCount(now) == 1);
	CHECK(!f.refusesRequest(&req, now, 0x42, 50) && f.deadPairs(now).numUsed() == 1);
#if FILTER_SPAM
	CHECK(f.spam().scored() == 1);
#endif
}

TEST(defaultSwitchOnIsEdit, "FILT-CORE-134", "From the default, setEnabled(true) is an edit and setEnabled(false) is not")
{
	PacketFilter f;
	f.setEnabled(false);
	CHECK(!f.isDirty() && !f.takeEdited());
	f.setEnabled(true);
	CHECK(f.isEnabled() && f.isDirty() && f.takeEdited() && !f.takeEdited());
	const std::vector<uint8_t> empty_on = { 7, 1, 0, 0, 0, 0, 0 };
	CHECK(saveBytes(f) == empty_on);

	/* a fresh node, its own edit saved */
	f.resetFresh();
	f.takeEdited();
	f.markSaved();
	f.setEnabled(false);
	CHECK(!f.isDirty() && !f.takeEdited());
	f.setEnabled(true);
	CHECK(f.isDirty() && f.takeEdited());

	/* the empty state a damaged file loads */
	const std::vector<uint8_t> damaged = { 7, 1, 0 };
	CHECK(loadBytes(f, damaged) == FilterLoadResult::Damaged);
	CHECK(!f.isDirty() && !f.takeEdited());
	f.setEnabled(true);
	CHECK(f.isDirty() && f.takeEdited());
	CHECK(saveBytes(f) == empty_on);
}

TEST(defaultOffStopsLimiter, "FILT-CORE-135", "Switching off stops the advert limit, also for an origin already cached, and starts no window; switched on again, the old window still holds and ends on time")
{
	const uint64_t MIN = 60000;
	PacketFilter f;
	f.resetFresh();
	f.setEnabled(true);
	f.setAdvertRatelimit(1);
	uint8_t key[PUB_KEY_SIZE];
	memset(key, 0x44, sizeof(key));
	const mesh::Packet adv = makeAdvert(key);
	CHECK(f.checkPacket(&adv, 0, "unscoped", 50) == FILTER_ACT_ALLOW);
	f.onForwardAllowed(&adv, 0);   /* held for the hour, as 7 slices of 9 minutes, and one slice more: minutes 0 to 71 */
	CHECK(f.advertCacheCount(0) == 1);

	f.setEnabled(false);
	CHECK(f.checkPacket(&adv, 30 * MIN, "unscoped", 50) == FILTER_ACT_ALLOW);
	f.onForwardAllowed(&adv, 30 * MIN);
	CHECK(f.limiterDrops() == 0 && f.advertCacheCount(30 * MIN) == 1 && f.airSavedMs() == 0);

	f.setEnabled(true);
	CHECK(f.checkPacket(&adv, 45 * MIN, "unscoped", 50) == FILTER_ACT_DROP);
	CHECK(f.limiterDrops() == 1);
	CHECK(f.checkPacket(&adv, 71 * MIN, "unscoped", 50) == FILTER_ACT_DROP);
	CHECK(f.checkPacket(&adv, 72 * MIN, "unscoped", 50) == FILTER_ACT_ALLOW);   /* not restarted at 30 */
}

TEST(defaultEnableAllRules, "FILT-CORE-137", "enableAllRules() enables every rule, is always an edit, and leaves the switch as it was")
{
	uint8_t key[PUB_KEY_SIZE];
	memset(key, 0x33, sizeof(key));
	const mesh::Packet adv = makeAdvert(key);
	for (bool on : { false, true }) {
		PacketFilter f;
		f.resetFresh();
		f.setEnabled(on);
		for (int i = 0; i < FILTER_MAX_RULES; i++) {
			CHECK(f.addRule() == i);
			FilterRule r = f.rule(i);
			r.enabled = i % 2 != 0;
			CHECK(f.updateRule(i, r));
		}
		for (int again = 0; again < 2; again++) {
			f.takeEdited();
			f.markSaved();
			f.enableAllRules();
			CHECK(f.isEnabled() == on && f.isDirty() && f.takeEdited());
			for (int i = 0; i < FILTER_MAX_RULES; i++) CHECK(f.rule(i).enabled);
		}
		CHECK(f.checkPacket(&adv, 0, "unscoped", 50) == (on ? FILTER_ACT_DROP : FILTER_ACT_ALLOW));
		CHECK(f.ruleStats(0).hits == (on ? 1u : 0u));
	}
}
