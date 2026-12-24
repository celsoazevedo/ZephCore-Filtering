/*
 * SPDX-License-Identifier: MIT
 * Builds the reference's own SpamScorer.cpp, unmodified, from the include path compare.py passes. Its class
 * is renamed and its internals are opened by macro only.
 */

#include "ref_scorer.h"

#include <new>
#include <string.h>

#define SpamScorer ReferenceSpamScorer
#define private public
#include "SpamScorer.cpp"
#undef private

struct RefScorer {
	ReferenceSpamScorer s;
};

RefScorer *refCreate() { return new RefScorer; }
void refDestroy(RefScorer *r) { delete r; }
void refResetAll(RefScorer *r) { r->s.resetAll(); }
void refResetCounters(RefScorer *r) { r->s.resetCounters(); }
void refSetMode(RefScorer *r, uint8_t m, uint32_t now_s) { r->s.setMode(m, now_s); }
void refSetThreshold(RefScorer *r, uint8_t t) { r->s.setThreshold(t); }
bool refShouldDrop(RefScorer *r, uint8_t score) { return r->s.shouldDrop(score); }
void refNoteDropped(RefScorer *r) { r->s.noteDropped(); }
uint32_t refWarmRemaining(RefScorer *r, uint32_t now_s) { return r->s.warmRemainingSeconds(now_s); }

uint8_t refEvaluate(RefScorer *r, uint32_t now_s, uint8_t first_hop, uint8_t chash, const char *sender,
		    size_t sender_len, const char *text, size_t text_len)
{
	return r->s.evaluate(now_s, first_hop, chash, sender, sender_len, text, text_len);
}

void refStatus(RefScorer *r, uint32_t out[5])
{
	out[0] = r->s.getMode();
	out[1] = r->s.getThreshold();
	out[2] = r->s.getScored();
	out[3] = r->s.getFlagged();
	out[4] = r->s.getDropped();
}

bool refTables(RefScorer *r, TableDump *out, const uint8_t **bloom)
{
	memset(out, 0, sizeof(*out));
	if (r->s.state_ == NULL) return false;
	const SpamData &d = r->s.state_->d;
	for (int i = 0; i < 48; i++) {
		const SpamSenderEntry &e = d.senders[i];
		const uint32_t row[11] = { e.hash, e.last_tick, e.last_line, e.line_first_tick,
					   e.dense_first_tick, e.win10, e.last_epoch, e.counts & 0x0Fu,
					   (uint32_t)(e.counts >> 4), e.flags & 7u, (uint32_t)(e.flags >> 3) };
		memcpy(out->senders[i], row, sizeof(row));
	}
	for (int i = 0; i < 32; i++) {
		const SpamHubEntry &h = d.hubs[i];
		const uint32_t hub[7] = { h.key, h.last_tick, h.msgs10, h.new10, h.rand10, h.new1h, h.last_epoch };
		memcpy(out->hubs[i], hub, sizeof(hub));
		const SpamLineEntry &l = d.lines[i];
		const uint32_t line[9] = { l.fp, l.s1, l.s2, l.s3, l.first_tick, l.last_tick, l.distinct,
					   l.new_posts, l.last_epoch };
		memcpy(out->lines[i], line, sizeof(line));
		out->convicted[i][0] = d.convicted[i].fp;
		out->convicted[i][1] = d.convicted[i].until_s;
	}
	const uint32_t misc[7] = { d.warm_start, d.bloom_rotate_at, d.learned_names, d.bloom_cur,
				   d.bloom_rotate_set, d.warm_done, d.conv_next };
	memcpy(out->misc, misc, sizeof(misc));
	*bloom = &d.bloom[0][0];
	return true;
}

uint8_t refNameScore(const char *name, size_t len) { return randomNameScore(name, len); }

uint32_t refLine(const char *text, size_t len, bool *sentence)
{
	uint32_t fp = 0;
	lineFingerprint(text, len, fp, *sentence);
	return fp;
}
