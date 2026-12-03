/*
 * SPDX-License-Identifier: MIT
 * Fuzz target: arbitrary bytes as the saved filter file.
 *
 * Input: a u16 cut position k, then the file. Checks: load() reads within its buffers (ASan), the state
 * invariants hold, the loaded state saves and reloads to itself, a load does not depend on the state it
 * replaces, the result matches the header, a failed header leaves the empty state, a read that stops at k
 * loads like the file cut at k, and a cut file keeps a prefix of the whole file's rules and channels.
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
	mesh::Packet p;
	memset((void *)&p, 0, sizeof(p));
	p.header = (PAYLOAD_TYPE_ADVERT << PH_TYPE_SHIFT) | ROUTE_TYPE_FLOOD;
	p.payload_len = 100;
	f.onForwardAllowed(&p, 0);
	f.checkPacket(&p, 1, NULL, 7);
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
	const std::vector<uint8_t> file = in.rest();

	fa.resetEmpty();
	const FilterLoadResult ra = fuzz::loadBytes(fa, file);
	fuzz::checkState(fa);
	fuzz::checkRoundTrip(fa);
	FUZZ_CHECK(!fa.isDirty());
	FUZZ_CHECK(!fa.takeEdited());
	FUZZ_CHECK(fa.limiterDrops() == 0 && fa.budgetAborts() == 0 && fa.airEvaluatedMs() == 0);
	FUZZ_CHECK(fa.advertCacheCount() == 0);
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
			filterEncodeRule(fc.rule(i), got);
			FUZZ_CHECK(memcmp(want, got, sizeof(want)) == 0);
		}
		const size_t rules_at = FILTER_FILE_HEADER_BYTES;
		const size_t chans_c = rules_at + (size_t)fc.numRules() * FILTER_RULE_RECORD_BYTES;
		const size_t chans_a = rules_at + (size_t)fa.numRules() * FILTER_RULE_RECORD_BYTES;
		FUZZ_CHECK(records(sc, chans_c, (size_t)fc.numChannels(), FILTER_CHANNEL_RECORD_BYTES) ==
			   records(sa, chans_a, (size_t)fc.numChannels(), FILTER_CHANNEL_RECORD_BYTES));
	}
	return 0;
}
