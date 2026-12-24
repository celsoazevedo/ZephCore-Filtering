/*
 * SPDX-License-Identifier: MIT
 * Feeds the same message sequences to this directory's SpamScorer and to the reference's (ref_scorer.cpp)
 * and stops at the first difference in a score, a flag, a counter, or a stored table entry.
 *
 *   compare SEED MESSAGES
 *
 * Every sequence has its own mix of names, lines, first hops, and pace, and its own start: at boot, on the
 * wrap of the 24-bit tick counter, on the wrap of the 32-bit second counter, or anywhere. Built and run by
 * compare.py.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <algorithm>
#include <string>
#include <vector>

#include "ref_scorer.h"

#define private public
#include "../../SpamScorer.cpp"
#undef private

/* ---------------------------------------------------------------- random input */

static uint64_t rng_state;

static uint32_t rnd()
{
	rng_state ^= rng_state << 13;
	rng_state ^= rng_state >> 7;
	rng_state ^= rng_state << 17;
	return (uint32_t)(rng_state >> 16);
}

static uint32_t below(uint32_t n) { return rnd() % n; }
static bool oneIn(uint32_t n) { return below(n) == 0; }

static std::string fromSet(const char *set, size_t len)
{
	std::string s;
	const size_t n = strlen(set);
	while (s.size() < len) s += set[below((uint32_t)n)];
	return s;
}

static std::string rawBytes(size_t len)
{
	std::string s;
	while (s.size() < len) s += (char)rnd();
	return s;
}

static const char *const WORDS[] = {
	"mesh", "node", "hello", "anyone", "hear", "the", "new", "antenna", "test", "from", "Weather", "Wind",
	"12C", "km", "on", "is", "a", "5", "1013", "repeater", "battery", "prize", "Straße", "ação", "привет",
	"погода", "天気", "\xF0\x9F\x93\xA1", "www.example.org/x", "73", "de", "QTH", "ok", "3rd", "net", "tonight",
};

static std::string randomName()
{
	static const char ALNUM[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
	static const char *const NATIVE[] = { "Иван", "Σοφία", "山田", "محمد", "José", "Zoë", "\xF0\x9F\xA6\x8A" };
	switch (below(13)) {
	case 0: return fromSet(ALNUM, 8);
	case 1: return fromSet("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789", 5 + below(13));
	case 2: return fromSet(ALNUM, 1) + fromSet("aeiourstn", 1 + below(8)) + fromSet("0123456789", below(6));
	case 3: return fromSet("ABKMW", 1 + below(2)) + fromSet("0123456789", 1 + below(2)) +
		       fromSet("ABCDEFGHIJ", 1 + below(5)) + fromSet("0123456789", below(2));
	case 4: return fromSet("0123456789ABCDEF", 8);
	case 5: return fromSet("0123456789abcdef", 8);
	case 6: return fromSet("abdeiost0134572", 6 + below(8));
	case 7: return std::string(NATIVE[below(7)]) + (oneIn(2) ? " " : "") + fromSet(ALNUM, below(10));
	case 8: return fromSet(" \t", below(3)) + fromSet(ALNUM, 6 + below(4)) + fromSet(" \r\n\v\f", below(3));
	case 9: return rawBytes(1 + below(184));
	case 10: return fromSet(ALNUM, 1 + below(184));
	case 11: return std::string(WORDS[below(36)]) + " " + WORDS[below(36)];
	default: return fromSet("Aa1 -_@[]", 1 + below(20));
	}
}

/* Names that share one 16-bit key, so one table entry: with each other, and with a missing sender (key 1,
 * which also stands in for a hash of 0). */
static std::vector<std::string> collidingNames()
{
	std::vector<std::string> out;
	const uint32_t want = below(65536);
	uint32_t same = 0, zero = 0, one = 0;
	for (uint32_t i = below(1u << 30); same < 5 || zero < 1 || one < 1; i++) {
		char name[16];
		snprintf(name, sizeof(name), "c%x", (unsigned)i);
		uint32_t h = FNV_BASIS;
		for (const char *p = name; *p; p++) h = fnv(h, (uint8_t)*p);
		const uint16_t key = (uint16_t)((h >> 16) ^ h);
		uint32_t *left = key == want ? &same : key == 0 ? &zero : key == 1 ? &one : NULL;
		if (left == NULL || *left >= 5) continue;
		(*left)++;
		out.push_back(name);
	}
	return out;
}

static std::string randomText()
{
	switch (below(8)) {
	case 0: return "";
	case 1: return rawBytes(below(185));
	case 2: return fromSet("aB1 ,.@[]\xD0\xB0", below(185));
	default: break;
	}
	std::string s;
	for (uint32_t n = 1 + below(12); n > 0; n--) {
		s += WORDS[below(36)];
		s += oneIn(6) ? ", " : " ";
	}
	return s;
}

/* The same line as somebody else might send it. */
static std::string variant(const std::string &line)
{
	std::string s = line;
	switch (below(8)) {
	case 0: s = "@[" + randomName() + "] " + s; break;
	case 1: s = "@[] " + s; break;
	case 2: s = "@[never closed " + s; break;
	case 3: for (char &c : s) c = toLower(c); break;
	case 4: s += std::to_string(below(1000)); break;
	case 5: s += " !"; break;
	default: break;
	}
	return s.substr(0, 184);
}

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

static void message(Pair &p, uint8_t hop, uint8_t chash, const std::string &sender, const std::string &text)
{
	/* Exact-size copies, so that reading past the end is a sanitizer error. NULL stands for some of the
	 * empty ones. */
	const std::vector<char> s(sender.begin(), sender.end()), t(text.begin(), text.end());
	const char *sp = s.empty() && oneIn(2) ? NULL : s.data();
	const char *tp = t.empty() && oneIn(2) ? NULL : t.data();
	const uint8_t want = refEvaluate(p.ref, p.now, hop, chash, sp, s.size(), tp, t.size());
	const uint32_t flagged = p.ours.flagged();
	const uint8_t got = p.ours.evaluate(p.now, hop, chash, sp, s.size(), tp, t.size());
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

static void setMode(Pair &p, uint8_t m)
{
	refSetMode(p.ref, m, p.now);
	p.ours.setMode(m, p.now);
}

static void sequence()
{
	Pair p;
	switch (below(5)) {
	case 0: p.now = below(60); break;
	case 1: p.now = (1u << 26) - below(3 * 86400); break;      /* the 24-bit tick wraps */
	case 2: p.now = 0u - below(12 * 86400); break;             /* the 32-bit second wraps */
	case 3: p.now = (1u << 18) - below(43200); break;          /* the 16-bit tick wraps */
	default: p.now = rnd(); break;
	}

	std::vector<std::string> names, lines;
	for (uint32_t n = 1 + below(oneIn(3) ? 400 : 12); n > 0; n--) names.push_back(randomName());
	if (oneIn(8)) names = collidingNames();
	for (uint32_t n = 1 + below(oneIn(3) ? 120 : 6); n > 0; n--) lines.push_back(randomText());
	const uint32_t hops = 1 + below(oneIn(3) ? 256 : 4);
	const uint32_t fresh_names = 2 + below(30), fresh_lines = 2 + below(30);

	/* Most steps are short of `pace`; some jump to or over one of the windows' ends. */
	static const uint32_t PACES[] = { 1, 5, 21, 60, 240, 900, 3700, 22000, 90000 };
	static const uint32_t EDGES[] = { 0, 4, 20, 24, 600, 900, 904, 3600, 21600, 21604, 262144, 604800, 1209600,
					  1u << 26 };
	const uint32_t pace = PACES[below(9)];

	setMode(p, (uint8_t)(1 + below(2)));
	if (oneIn(2)) {
		const uint8_t t = (uint8_t)rnd();
		refSetThreshold(p.ref, t);
		p.ours.setThreshold(t);
	}
	const uint32_t length = 50 + below(3000);
	for (p.step = 0; p.step < length; p.step++) {
		p.now += oneIn(60) ? EDGES[below(14)] + below(3) : below(pace + 1);
		if (oneIn(400)) setMode(p, (uint8_t)(oneIn(2) ? 1 + below(2) : below(5)));
		if (oneIn(2000)) {
			refResetCounters(p.ref);
			p.ours.resetCounters();
		}
		if (oneIn(4000)) {
			refResetAll(p.ref);
			p.ours.resetAll();
		}
		if (p.ours.mode() == SpamScorer::MODE_OFF) {
			compareState(p);
			setMode(p, (uint8_t)(1 + below(2)));
		}
		const std::string name = oneIn(40) ? "" : oneIn(fresh_names) ? randomName()
								: names[below((uint32_t)names.size())];
		const std::string line = oneIn(fresh_lines) ? randomText()
							   : variant(lines[below((uint32_t)lines.size())]);
		const uint8_t hop = (uint8_t)(oneIn(50) ? 0xFF * below(2) : below(hops));
		const uint8_t chash = (uint8_t)(oneIn(10) ? 0xFF * below(2) : 0x7A);
		message(p, hop, chash, name, line);
		compareState(p);
	}
	sequences++;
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
	if (argc != 3) {
		fprintf(stderr, "usage: compare SEED MESSAGES\n");
		return 2;
	}
	const uint64_t want = strtoull(argv[2], NULL, 10);
	rng_state = strtoull(argv[1], NULL, 10) * 0x9E3779B97F4A7C15ull + 1;
	uint64_t shapes = allShapes();
	Pair none;
	for (uint64_t i = 0; i < want / 2; i++) {
		const std::string name = randomName(), text = variant(randomText());
		same(none, "name shape", refNameScore(name.data(), name.size()), nameRandomness(name.data(), name.size()));
		bool sentence = false;
		const uint32_t fp = refLine(text.data(), text.size(), &sentence);
		const uint32_t got = lineFingerprint(text.data(), text.size());
		same(none, "line", fp, got);
		same(none, "sentence", sentence, (got & SENTENCE_BIT) != 0);
		shapes++;
	}
	while (messages < want) sequence();
	printf("equal: %llu messages in %llu sequences (score 0: %llu, 1-79: %llu, 80-99: %llu, 100: %llu; "
	       "flagged %llu, dropped %llu), %llu names\n",
	       (unsigned long long)messages, (unsigned long long)sequences, (unsigned long long)buckets[0],
	       (unsigned long long)buckets[1], (unsigned long long)buckets[2], (unsigned long long)buckets[3],
	       (unsigned long long)flags, (unsigned long long)drops, (unsigned long long)shapes);
	return 0;
}
