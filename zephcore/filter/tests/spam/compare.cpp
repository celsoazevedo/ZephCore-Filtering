/*
 * SPDX-License-Identifier: MIT
 * Feeds the same message sequences (../unit/spam_stream.h) to this directory's SpamScorer and to the
 * reference's (ref_scorer.cpp), and stops at the first difference in a score, a flag, a counter, or a stored
 * table entry.
 *
 *   compare SEED MESSAGES
 *   compare record        print the table of ../unit/spam_recorded_tests.cpp from the reference
 *
 * Built and run by compare.py.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <string>
#include <vector>

#include "ref_scorer.h"

#define private public
#include "SpamScorer.cpp"
#undef private

#include "../unit/spam_stream.h"

using spam_test::SpamStream;

/* ---------------------------------------------------------------- comparison */

struct Pair {
	RefScorer *ref = refCreate();
	SpamScorer ours;
	uint32_t   now = 0;
	uint64_t   step = 0;
	~Pair() { refDestroy(ref); }
};

static uint64_t buckets[4];   /* scores 0, below 80, 80..99, 100 */
static uint64_t drops, flags, sequences, messages;

[[noreturn]] static void differ(const Pair &p, const char *what, uint32_t ref, uint32_t ours)
{
	fprintf(stderr, "DIFFERENT after %llu sequences, step %llu, now %lu s: %s: reference %lu, ours %lu\n",
		(unsigned long long)sequences, (unsigned long long)p.step, (unsigned long)p.now, what,
		(unsigned long)ref, (unsigned long)ours);
	exit(1);
}

static void same(const Pair &p, const char *what, uint32_t ref, uint32_t ours)
{
	if (ref != ours) differ(p, what, ref, ours);
}

static void oursTables(const SpamScorer &s, TableDump *out)
{
	memset(out, 0, sizeof(*out));
	for (int i = 0; i < 48; i++) {
		const SpamScorer::Sender &e = s._h.senders[i];
		const uint32_t row[11] = { e.key, e.tick, e.line, e.line_first_tick, e.dense_first_tick,
					   e.msgs10, e.epoch, e.copies, e.fast, e.dense, e.fresh };
		memcpy(out->senders[i], row, sizeof(row));
	}
	for (int i = 0; i < 32; i++) {
		const SpamScorer::Hub &h = s._h.hubs[i];
		const uint32_t hub[7] = { h.key, h.tick, h.msgs10, h.new10, h.random10, h.new1h, h.epoch };
		memcpy(out->hubs[i], hub, sizeof(hub));
		const SpamScorer::Line &l = s._h.lines[i];
		const uint32_t line[9] = { l.key, l.senders[0], l.senders[1], l.senders[2], l.first_tick, l.tick,
					   l.distinct, l.new_posts, l.epoch };
		memcpy(out->lines[i], line, sizeof(line));
		out->convicted[i][0] = s._h.convicted[i].line;
		out->convicted[i][1] = s._h.convicted[i].until_s;
	}
	const uint32_t misc[7] = { s._h.warm_start_s, s._h.bloom_rotate_s, s._h.learned_names, s._h.bloom_cur,
				   s._h.bloom_rotate_set, s._h.warm, s._h.convicted_next };
	memcpy(out->misc, misc, sizeof(misc));
}

static void compareState(const Pair &p)
{
	uint32_t status[5];
	refStatus(p.ref, status);
	same(p, "mode", status[0], p.ours.mode());
	same(p, "threshold", status[1], p.ours.threshold());
	same(p, "scored", status[2], p.ours.scored());
	same(p, "flagged", status[3], p.ours.flagged());
	same(p, "dropped", status[4], p.ours.dropped());
	for (uint32_t at : { p.now, p.now + 1, p.now - 1, p.now + 21600, 0u }) {
		same(p, "warm-up remaining", refWarmRemaining(p.ref, at), p.ours.warmRemainingSeconds(at));
	}
	for (int score : { 0, 1, 79, 80, 100 }) {
		same(p, "should drop", refShouldDrop(p.ref, (uint8_t)score), p.ours.shouldDrop((uint8_t)score));
	}

	static const uint8_t EMPTY[2048] = {};
	TableDump ref, ours;
	const uint8_t *bloom = EMPTY;
	refTables(p.ref, &ref, &bloom);
	oursTables(p.ours, &ours);
	const uint32_t *a = &ref.senders[0][0], *b = &ours.senders[0][0];
	for (size_t i = 0; i < sizeof(ref) / 4; i++) {
		if (a[i] == b[i]) continue;
		char what[32];
		snprintf(what, sizeof(what), "table word %u", (unsigned)i);
		differ(p, what, a[i], b[i]);
	}
	same(p, "name memory", 0, memcmp(bloom, p.ours._h.bloom, sizeof(EMPTY)) != 0);
}

static void message(Pair &p, const SpamStream::Step &m, bool null_when_empty)
{
	/* Exact-size copies, so that reading past the end is a sanitizer error. */
	const std::vector<char> s(m.sender.begin(), m.sender.end()), t(m.text.begin(), m.text.end());
	const char *sp = s.empty() && null_when_empty ? NULL : s.data();
	const char *tp = t.empty() && null_when_empty ? NULL : t.data();
	const uint8_t want = refEvaluate(p.ref, p.now, m.first_hop, m.chash, sp, s.size(), tp, t.size());
	const uint32_t flagged = p.ours.flagged();
	const uint8_t got = p.ours.evaluate(p.now, m.first_hop, m.chash, sp, s.size(), tp, t.size());
	same(p, "score", want, got);
	same(p, "drop", refShouldDrop(p.ref, want), p.ours.shouldDrop(got));
	if (p.ours.shouldDrop(got)) {
		refNoteDropped(p.ref);
		p.ours.noteDropped();
		drops++;
	}
	flags += p.ours.flagged() - flagged;
	buckets[got == 0 ? 0 : got < 80 ? 1 : got < 100 ? 2 : 3]++;
	messages++;
}

static void sequence(uint32_t seed)
{
	Pair p;
	SpamStream stream(seed);
	const uint32_t steps = 50 + stream.below(3000);
	for (p.step = 0; p.step < steps; p.step++) {
		const SpamStream::Step m = stream.next();
		p.now = m.now_s;
		switch (m.op) {
		case SpamStream::SET_MODE:
			refSetMode(p.ref, m.value, p.now);
			p.ours.setMode(m.value, p.now);
			break;
		case SpamStream::SET_THRESHOLD:
			refSetThreshold(p.ref, m.value);
			p.ours.setThreshold(m.value);
			break;
		case SpamStream::RESET_COUNTERS:
			refResetCounters(p.ref);
			p.ours.resetCounters();
			break;
		case SpamStream::RESET_ALL:
			refResetAll(p.ref);
			p.ours.resetAll();
			break;
		case SpamStream::SAY:
			message(p, m, p.step & 1);
			break;
		}
		compareState(p);
	}
	sequences++;
}

/* The reference with SpamScorer's method names, for digestOf(). */
struct Reference {
	RefScorer *r = refCreate();
	~Reference() { refDestroy(r); }
	uint32_t status(int i) const
	{
		uint32_t s[5];
		refStatus(r, s);
		return s[i];
	}
	void resetAll() { refResetAll(r); }
	void resetCounters() { refResetCounters(r); }
	void setMode(uint8_t m, uint32_t now_s) { refSetMode(r, m, now_s); }
	void setThreshold(uint8_t t) { refSetThreshold(r, t); }
	uint8_t evaluate(uint32_t now_s, uint8_t first_hop, uint8_t chash, const char *sender, size_t sender_len,
			 const char *text, size_t text_len)
	{
		return refEvaluate(r, now_s, first_hop, chash, sender, sender_len, text, text_len);
	}
	bool shouldDrop(uint8_t score) const { return refShouldDrop(r, score); }
	uint32_t warmRemainingSeconds(uint32_t now_s) const { return refWarmRemaining(r, now_s); }
	uint32_t mode() const { return status(0); }
	uint32_t threshold() const { return status(1); }
	uint32_t scored() const { return status(2); }
	uint32_t flagged() const { return status(3); }
};

static int record()
{
	for (uint32_t i = 0; i < spam_test::RECORDED_SEQUENCES; i++) {
		Reference r;
		printf("%s0x%08lx,%s", i % 8 ? " " : "\t", (unsigned long)spam_test::digestOf(r, i + 1),
		       i % 8 == 7 ? "\n" : "");
	}
	Reference names;
	printf("names: 0x%08lx\n", (unsigned long)spam_test::digestOfNames(names));
	return 0;
}

/* Every name up to 7 characters over one character of each kind the shape rules tell apart. */
static uint64_t allShapes()
{
	static const char KINDS[] = { 'A', 'K', 'e', 'x', '1', '2', '-', ' ' };
	uint64_t count = 0;
	Pair none;
	for (size_t len = 0; len <= 7; len++) {
		for (uint32_t code = 0; code < (1u << (3 * len)); code++) {
			char name[8];
			for (size_t i = 0; i < len; i++) name[i] = KINDS[(code >> (3 * i)) & 7];
			same(none, "name shape", refNameScore(name, len), nameRandomness(name, len));
			count++;
		}
	}
	return count;
}

int main(int argc, char **argv)
{
	if (argc == 2 && strcmp(argv[1], "record") == 0) return record();
	if (argc != 3) {
		fprintf(stderr, "usage: compare SEED MESSAGES | compare record\n");
		return 2;
	}
	const uint64_t want = strtoull(argv[2], NULL, 10);
	/* Seeds of one run never meet those of another. */
	uint32_t seed = (uint32_t)strtoul(argv[1], NULL, 10) << 16;
	SpamStream random(seed);
	uint64_t shapes = allShapes();
	Pair none;
	for (uint64_t i = 0; i < want / 2; i++) {
		const std::string name = random.name(), text = random.variant(random.text());
		same(none, "name shape", refNameScore(name.data(), name.size()), nameRandomness(name.data(), name.size()));
		bool sentence = false;
		const uint32_t fp = refLine(text.data(), text.size(), &sentence);
		const uint32_t got = lineFingerprint(text.data(), text.size());
		same(none, "line", fp, got);
		same(none, "sentence", sentence, (got & SENTENCE_BIT) != 0);
		shapes++;
	}
	while (messages < want) sequence(++seed);
	printf("equal: %llu messages in %llu sequences (score 0: %llu, 1-79: %llu, 80-99: %llu, 100: %llu; "
	       "flagged %llu, dropped %llu), %llu names\n",
	       (unsigned long long)messages, (unsigned long long)sequences, (unsigned long long)buckets[0],
	       (unsigned long long)buckets[1], (unsigned long long)buckets[2], (unsigned long long)buckets[3],
	       (unsigned long long)flags, (unsigned long long)drops, (unsigned long long)shapes);
	return 0;
}
