/*
 * SPDX-License-Identifier: MIT
 * Fuzz target: arbitrary bytes as the saved filter file.
 *
 * Input: a u16 cut position k, a u8 (bit 0: give the file's records and extension block their checksums), then
 * the file. Checks: load() reads within its buffers (ASan), the state invariants hold, the loaded state saves
 * and reloads to itself, a load does not depend on the state it replaces, the result matches the header, a
 * failed header leaves the empty state, no rule is enabled without the conditions the file gave it
 * (checkLoadedExtension()), a read that stops at k loads like the file cut at k, a cut file keeps a prefix of
 * the whole file's rules and channels, and one wrong bit in a saved file never enables a changed rule.
 */

#include "fuzz_common.h"

namespace {

PacketFilter fa, fb, fc;

/* A state with something in every part that load() must clear. */
void populate(PacketFilter &f)
{
	f.resetFresh();
	f.addRule();
	f.addChannel("#busy", NULL);
	f.setAdvertRatelimit(5);
	f.setEnabled(true);
	f.setDeadPairEnabled(true);
	f.setSpamMode(SpamScorer::MODE_DROP, 1);
	f.setSpamThreshold(7);
	mesh::Packet p;
	memset((void *)&p, 0, sizeof(p));
	p.header = (PAYLOAD_TYPE_ADVERT << PH_TYPE_SHIFT) | ROUTE_TYPE_FLOOD;
	p.payload_len = 100;
	f.noteRxRssi(&p, -70);
	f.onForwardAllowed(&p, 0);
	f.checkPacket(&p, 1, NULL, 7);
	p.header = (PAYLOAD_TYPE_REQ << PH_TYPE_SHIFT) | ROUTE_TYPE_FLOOD;
	f.refusesRequest(&p, 400000000, 0xEE, 0);
	mesh::GroupChannel ch;
	memset(&ch, 0, sizeof(ch));
	static const uint8_t text[] = "\0\0\0\0\0Alice: hello";
	f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, ch, text, sizeof(text) - 1, 400000000, NULL, 7);
}

std::vector<uint8_t> records(const std::vector<uint8_t> &saved, size_t from, size_t count, size_t size)
{
	return std::vector<uint8_t>(saved.begin() + (long)(from), saved.begin() + (long)(from + count * size));
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	fuzz::Input in(data, size);
	const size_t cut = in.u16();
	const bool fix = (in.u8() & 1) != 0;
	std::vector<uint8_t> file = in.rest();
	if (fix) fuzz::fixChecksums(file);

	fa.resetEmpty();
	const FilterLoadResult ra = fuzz::loadBytes(fa, file);
	fuzz::checkState(fa);
	fuzz::checkRoundTrip(fa);
	FUZZ_CHECK(!fa.isDirty());
	FUZZ_CHECK(!fa.takeEdited());
	FUZZ_CHECK(fa.limiterDrops() == 0 && fa.budgetAborts() == 0 && fa.airEvaluatedMs() == 0);
	FUZZ_CHECK(PacketFilter(fa).advertCacheCount(0) == 0);
	FUZZ_CHECK(PacketFilter(fa).deadPairs(0).numUsed() == 0);
	if (ra == FilterLoadResult::Loaded || ra == FilterLoadResult::Salvaged) fuzz::checkLoadedExtension(fa, file, ra);
	const std::vector<uint8_t> sa = fuzz::saveBytes(fa);

	/* load() starts from the empty state whatever it replaces */
	populate(fb);
	FUZZ_CHECK(fuzz::loadBytes(fb, file) == ra);
	FUZZ_CHECK(fuzz::fingerprint(fb) == fuzz::fingerprint(fa));

	switch (ra) {
	case FilterLoadResult::Loaded:
		FUZZ_CHECK(file.size() >= FILTER_FILE_HEADER_BYTES);
		FUZZ_CHECK(fa.numRules() == file[2] && fa.numChannels() == file[3]);
		FUZZ_CHECK(fa.isEnabled() == (file[1] == 1));
		break;
	case FilterLoadResult::Salvaged:
		FUZZ_CHECK(file.size() >= FILTER_FILE_HEADER_BYTES);
		FUZZ_CHECK(fa.numRules() <= file[2] && fa.numChannels() <= file[3]);
		FUZZ_CHECK(fa.isEnabled() == (file[1] == 1));
		break;
	case FilterLoadResult::UnknownVersion:
		FUZZ_CHECK(!file.empty() && file[0] != FILTER_FILE_VERSION);
		/* fall through */
	case FilterLoadResult::Damaged: {
		static PacketFilter empty;
		empty.resetEmpty();
		FUZZ_CHECK(sa == fuzz::saveBytes(empty));
		break;
	}
	default:
		FUZZ_CHECK(false);
	}

	/* a read that stops at the cut is the file cut there */
	const size_t k = file.empty() ? 0 : cut % (file.size() + 1);
	const std::vector<uint8_t> head(file.begin(), file.begin() + (long)k);
	fb.resetFresh();
	const FilterLoadResult rb = fuzz::loadBytes(fb, file, k);
	fc.resetFresh();
	const FilterLoadResult rc = fuzz::loadBytes(fc, head);
	FUZZ_CHECK(rb == rc);
	FUZZ_CHECK(fuzz::fingerprint(fb) == fuzz::fingerprint(fc));
	fuzz::checkState(fc);
	if (rc == FilterLoadResult::Loaded || rc == FilterLoadResult::Salvaged) fuzz::checkLoadedExtension(fc, head, rc);

	/* the cut file keeps a prefix of the whole file's records */
	if ((ra == FilterLoadResult::Loaded || ra == FilterLoadResult::Salvaged) &&
	    (rc == FilterLoadResult::Loaded || rc == FilterLoadResult::Salvaged)) {
		const std::vector<uint8_t> sc = fuzz::saveBytes(fc);
		FUZZ_CHECK(fc.numRules() <= fa.numRules());
		FUZZ_CHECK(fc.numChannels() <= fa.numChannels());
		/* a chan= mask keeps only the channels the cut file still stores */
		const uint32_t stored = fc.numChannels() >= 32 ? 0xFFFFFFFFu : (1u << fc.numChannels()) - 1;
		for (int i = 0; i < fc.numRules(); i++) {
			FilterRule r = fa.rule(i);
			r.chan_mask &= stored;
			uint8_t want[FILTER_RULE_RECORD_BYTES], got[FILTER_RULE_RECORD_BYTES];
			filterEncodeRule(r, want);
			r = fc.rule(i);
			filterEncodeRule(r, got);
			/* the enabled byte and the CRC over it: a lost block can change it (checkLoadedExtension()) */
			want[0] = got[0] = 0;
			memset(&want[FILTER_RULE_PAYLOAD_BYTES], 0, 2);
			memset(&got[FILTER_RULE_PAYLOAD_BYTES], 0, 2);
			FUZZ_CHECK(memcmp(want, got, sizeof(want)) == 0);
		}
		const size_t rules_at = FILTER_FILE_HEADER_BYTES;
		const size_t chans_c = rules_at + (size_t)fc.numRules() * FILTER_RULE_RECORD_BYTES;
		const size_t chans_a = rules_at + (size_t)fa.numRules() * FILTER_RULE_RECORD_BYTES;
		FUZZ_CHECK(records(sc, chans_c, (size_t)fc.numChannels(), FILTER_CHANNEL_RECORD_BYTES) ==
			   records(sa, chans_a, (size_t)fc.numChannels(), FILTER_CHANNEL_RECORD_BYTES));
	}

	/* one wrong bit in a file this filter wrote: a rule that is still enabled is one that was, unchanged */
	std::vector<uint8_t> hurt = sa;
	hurt[(cut >> 3) % hurt.size()] ^= (uint8_t)(1u << (cut & 7));
	fuzz::loadBytes(fc, hurt);
	fuzz::checkState(fc);
	for (int i = 0; i < fc.numRules(); i++) {
		if (!fc.rule(i).enabled) continue;
		FUZZ_CHECK(i < fa.numRules() && fa.rule(i).enabled);
		FilterRule r = fa.rule(i);
		r.chan_mask = fc.rule(i).chan_mask;
		FUZZ_CHECK((r.chan_mask & ~fa.rule(i).chan_mask) == 0);
		FUZZ_CHECK(fuzz::sameConfig(fc.rule(i), r));
	}
	return 0;
}
