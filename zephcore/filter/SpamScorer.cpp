/*
 * SPDX-License-Identifier: MIT
 * SpamScorer - behaviour score for decrypted group text. See SpamScorer.h.
 * Ported from the reference's examples/simple_repeater/SpamScorer.cpp: the same integer arithmetic, so the
 * same messages at the same times get the same scores.
 */

#include "SpamScorer.h"

#include <string.h>

/* ---------------------------------------------------------------- windows, floors, weights */

#define TICK_S             4u
#define WIN_10M_S          600u
#define WIN_1H_S           3600u
#define LINE_WIN_TICKS     5400u   /* 6 h */
#define FAST_TICKS         5u      /* 20 s */
#define DENSE_WIN_TICKS    225u    /* 15 min */
#define BLOOM_ROTATE_S     (7u * 86400u)
#define CONVICTED_S        (7u * 86400u)

/* Caps of the per-sender counts, which also keep them inside their bit fields. */
#define FAST_MAX           8u
#define COPIES_MAX         12u
#define DENSE_MAX          5u

/* A message that reaches one of these scores 100. */
#define FLOOR_COPIES       10u     /* copies of a sentence by one sender in 6 h */
#define FLOOR_DENSE        5u      /* the same within 15 min */
#define FLOOR_FAST         5u      /* fast resends of a sentence, decayed over 1 h */
#define FLOOR_LINE_NAMES   3u      /* senders of one sentence in 6 h, with... */
#define FLOOR_LINE_NEW     2u      /* ...this many posts by new names */
#define FLOOR_MSGS10       32u     /* messages by one sender in 10 min */
#define FLOOR_HUB_NEW10    6u      /* messages by new names over one first hop and channel in 10 min */
#define FLOOR_HUB_RANDOM10 2u      /* the same, with random-looking names */

/* A name with at least this nameRandomness() looks random. */
#define RANDOM_NAME_MIN    3u

/* A sentence has at least this many words; a word has at least WORD_LEN_MIN letters and digits, and a letter. */
#define SENTENCE_WORDS     4u
#define WORD_LEN_MIN       3u
#define SENTENCE_BIT       0x80000000u

#define BLOOM_K            3

/* ---------------------------------------------------------------- time */

/* 24-bit count of 4 s ticks, stored as a 16-bit tick and an 8-bit epoch. It wraps after 776 days. */
static uint32_t ticksOf(uint32_t now_s)
{
	return (now_s / TICK_S) & 0x00FFFFFFu;
}

static uint32_t ticksSince(uint32_t now_ticks, uint8_t epoch, uint16_t tick)
{
	return (now_ticks - (((uint32_t)epoch << 16) | tick)) & 0x00FFFFFFu;
}

/* count, faded linearly to 0 over window_s since it was stored; rounds up. */
static uint8_t decayed(uint8_t count, uint32_t window_s, uint32_t age_s)
{
	if (age_s >= window_s) return 0;
	return (uint8_t)((count * (window_s - age_s) + window_s - 1) / window_s);
}

static uint8_t toByte(uint32_t v)
{
	return v > 255 ? 255 : (uint8_t)v;
}

/* v - 1 limited to max; 0 for 0. The score counts what goes beyond the first message. */
static int32_t beyondFirst(uint32_t v, uint32_t max)
{
	if (v <= 1) return 0;
	return (int32_t)(v - 1 > max ? max : v - 1);
}

/* ---------------------------------------------------------------- characters and hashing */

static bool isUpper(char c) { return c >= 'A' && c <= 'Z'; }
static bool isLower(char c) { return c >= 'a' && c <= 'z'; }
static bool isLetter(char c) { return isUpper(c) || isLower(c); }
static bool isDigit(char c) { return c >= '0' && c <= '9'; }
static bool isSpace(char c) { return c == ' ' || (c >= '\t' && c <= '\r'); }
static char toLower(char c) { return isUpper(c) ? (char)(c + 32) : c; }

static bool isVowel(char lower)
{
	return lower == 'a' || lower == 'e' || lower == 'i' || lower == 'o' || lower == 'u' || lower == 'y';
}

#define FNV_BASIS 0x811C9DC5u

static uint32_t fnv(uint32_t h, uint8_t b)
{
	return (h ^ b) * 0x01000193u;
}

/* ---------------------------------------------------------------- name shape */

/* A word and a number, as in "Anna12": an optional capital, two or more small letters, 1 to 4 digits. */
static bool isWordNumber(const char *p, size_t n)
{
	size_t i = 0;
	if (i < n && isUpper(p[i])) i++;
	const size_t lower = i;
	while (i < n && isLower(p[i])) i++;
	if (i - lower < 2) return false;
	const size_t digits = i;
	while (i < n && isDigit(p[i])) i++;
	return i == n && i - digits >= 1 && i - digits <= 4;
}

/* An amateur radio callsign in one case: a prefix of a letter, two letters, or a letter and a digit in
 * either order, then 1 or 2 digits, 1 to 4 letters, and an optional digit. */
static bool isCallsign(const char *p, size_t n)
{
	bool upper = false, lower = false;
	for (size_t i = 0; i < n; i++) {
		if (isUpper(p[i])) upper = true;
		if (isLower(p[i])) lower = true;
	}
	if (upper == lower) return false;

	for (size_t prefix = 1; prefix <= 2; prefix++) {
		if (n < prefix) continue;
		if (prefix == 1 && !isLetter(p[0])) continue;
		if (prefix == 2 && !(isLetter(p[0]) && (isLetter(p[1]) || isDigit(p[1]))) &&
		    !(isDigit(p[0]) && isLetter(p[1]))) continue;
		for (size_t digits = 1; digits <= 2; digits++) {
			size_t i = prefix;
			while (i < n && i - prefix < digits && isDigit(p[i])) i++;
			if (i - prefix != digits) break;
			const size_t letters = i;
			while (i < n && i - letters < 4 && isLetter(p[i])) i++;
			if (i == letters) continue;
			if (i == n || (i + 1 == n && isDigit(p[i]))) return true;
		}
	}
	return false;
}

/* Eight hex digits in one case. */
static bool isHex8(const char *p, size_t n)
{
	if (n != 8) return false;
	bool upper = false, lower = false;
	for (size_t i = 0; i < n; i++) {
		if (isDigit(p[i])) continue;
		if (p[i] >= 'A' && p[i] <= 'F') upper = true;
		else if (p[i] >= 'a' && p[i] <= 'f') lower = true;
		else return false;
	}
	return !(upper && lower);
}

/* A word with digits for letters, as in "sp1der": pronounceable once they are read as letters, and with no
 * capital after the first character. */
static bool isLeetWord(const char *p, size_t n)
{
	static const char LETTER_OF[10] = { 'o', 'i', 0, 'e', 'a', 's', 0, 't', 0, 0 };
	bool digit = false;
	size_t vowels = 0;
	int run = 0;
	for (size_t i = 0; i < n; i++) {
		char c = p[i];
		if (i > 0 && isUpper(c)) return false;
		if (isDigit(c)) {
			digit = true;
			c = LETTER_OF[c - '0'];
		}
		c = toLower(c);
		if (!isLower(c)) return false;
		if (isVowel(c)) {
			vowels++;
			run = 0;
		} else if (++run > 3) {
			return false;
		}
	}
	return digit && vowels * 4 >= n;
}

/* How random a name looks, 0..6, by its ASCII characters without surrounding white space. */
static uint8_t nameRandomness(const char *name, size_t len)
{
	char ascii[191];   /* longer than any name a packet can carry */
	size_t n = 0;
	for (size_t i = 0; i < len && n < sizeof(ascii); i++) {
		if ((uint8_t)name[i] < 0x80) ascii[n++] = name[i];
	}
	const char *p = ascii;
	while (n > 0 && isSpace(p[0])) p++, n--;
	while (n > 0 && isSpace(p[n - 1])) n--;

	if (isWordNumber(p, n)) return 1;
	if (n <= 7 && isCallsign(p, n)) return 1;
	if (n < 6 || n > 16) return 0;

	size_t letters = 0, vowels = 0;
	bool digit = false, upper = false, lower = false, last_upper = false;
	int run = 0, max_run = 0, case_changes = 0, class_changes = 0;
	for (size_t i = 0; i < n; i++) {
		const char c = p[i];
		if (!isLetter(c) && !isDigit(c)) return 0;
		if (i > 0 && isDigit(c) != isDigit(p[i - 1])) class_changes++;
		if (isDigit(c)) {
			digit = true;
			continue;
		}
		if (letters > 0 && isUpper(c) != last_upper) case_changes++;
		last_upper = isUpper(c);
		(last_upper ? upper : lower) = true;
		letters++;
		if (isVowel(toLower(c))) {
			vowels++;
			run = 0;
		} else if (++run > max_run) {
			max_run = run;
		}
	}
	if (isLeetWord(p, n)) return 1;

	uint8_t score = 0;
	if (n == 8 && digit && letters > 0) score += 2;
	if (digit && letters > 0) score++;
	if (class_changes >= 3) score++;
	if (letters >= 4 && vowels * 20 < letters * 3) score++;
	if (max_run >= 4) score++;
	if ((upper && !lower && letters >= 5) || case_changes >= 4) score++;

	/* Hex and all-capital names are common on a mesh: they never look random. */
	const bool hex = isHex8(p, n) && digit && letters > 0;
	const bool capitals = !digit && upper && !lower;
	const uint8_t cap = hex || capitals ? 2 : 6;
	return score > cap ? cap : score;
}

/* ---------------------------------------------------------------- line identity */

/* Length of a leading "@[name]", the mention a reply starts with; 0 without one. */
static size_t mentionLength(const char *text, size_t len)
{
	if (len < 3 || text[0] != '@' || text[1] != '[' || text[2] == ']') return 0;
	for (size_t i = 3; i < len; i++) {
		if (text[i] == ']') return i + 1;
	}
	return 0;
}

/* Fingerprint of a text after its leading mention, never 0. A sentence gets SENTENCE_BIT and the sum of its
 * word hashes, so word order, case, punctuation, and shorter words do not count; other text gets a hash of
 * its letters, digits, and non-ASCII bytes. */
static uint32_t lineFingerprint(const char *text, size_t len)
{
	const size_t start = mentionLength(text, len);
	uint32_t sum = 0, words = 0, all = FNV_BASIS;
	uint32_t word = FNV_BASIS, word_len = 0;
	bool letter = false;
	for (size_t i = start; i <= len; i++) {
		const char c = i < len ? toLower(text[i]) : ' ';
		if (isLetter(c) || isDigit(c)) {
			word = fnv(word, (uint8_t)c);
			all = fnv(all, (uint8_t)c);
			word_len++;
			if (isLetter(c)) letter = true;
			continue;
		}
		if ((uint8_t)c >= 0x80) all = fnv(all, (uint8_t)c);
		if (word_len >= WORD_LEN_MIN && letter) {
			sum += word;
			words++;
		}
		word = FNV_BASIS;
		word_len = 0;
		letter = false;
	}
	const bool sentence = words >= SENTENCE_WORDS;
	uint32_t fp = (sentence ? sum : all) & ~SENTENCE_BIT;
	if (fp == 0) fp = 1;
	return sentence ? fp | SENTENCE_BIT : fp;
}

/* ---------------------------------------------------------------- tables */

/* The entry for key in its set: the one that has it, else the first unused one, else the one idle longest
 * (the first of those on a tie). */
template <typename Entry, typename Key>
static Entry *entryFor(Entry *set, uint8_t ways, Key key, uint32_t now_ticks)
{
	Entry *oldest = set;
	uint32_t oldest_age = 0;
	for (Entry *e = set; e < set + ways; e++) {
		if (e->key == key || e->key == 0) return e;
		const uint32_t age = ticksSince(now_ticks, e->epoch, e->tick);
		if (age > oldest_age) {
			oldest_age = age;
			oldest = e;
		}
	}
	return oldest;
}

void SpamScorer::clearHistory()
{
	memset(&_h, 0, sizeof(_h));
}

static void bloomBits(uint32_t hash, uint32_t mask, uint32_t bits[BLOOM_K])
{
	const uint32_t step = (((hash >> 16) | (hash << 16)) * 0x9E3779B1u) | 1u;
	for (uint32_t k = 0; k < BLOOM_K; k++) bits[k] = (hash + k * step) & mask;
}

/* True when the name is in either generation. Rotates them first when that is due. */
bool SpamScorer::nameKnown(uint32_t hash, uint32_t now_s)
{
	if (!_h.bloom_rotate_set) {
		_h.bloom_rotate_set = true;
		_h.bloom_rotate_s = now_s + BLOOM_ROTATE_S;
	} else if (now_s >= _h.bloom_rotate_s) {
		if (now_s - _h.bloom_rotate_s >= BLOOM_ROTATE_S) {
			memset(_h.bloom, 0, sizeof(_h.bloom));
			_h.bloom_cur = 0;
		} else {
			_h.bloom_cur ^= 1;
			memset(_h.bloom[_h.bloom_cur], 0, BLOOM_BYTES);
		}
		_h.bloom_rotate_s = now_s + BLOOM_ROTATE_S;
	}

	uint32_t bits[BLOOM_K];
	bloomBits(hash, BLOOM_BYTES * 8 - 1, bits);
	for (const auto &generation : _h.bloom) {
		int set = 0;
		for (uint32_t bit : bits) set += (generation[bit >> 3] >> (bit & 7)) & 1;
		if (set == BLOOM_K) return true;
	}
	return false;
}

void SpamScorer::learnName(uint32_t hash)
{
	uint32_t bits[BLOOM_K];
	bloomBits(hash, BLOOM_BYTES * 8 - 1, bits);
	for (uint32_t bit : bits) _h.bloom[_h.bloom_cur][bit >> 3] |= (uint8_t)(1u << (bit & 7));
	if (_h.learned_names < UINT16_MAX) _h.learned_names++;
}

bool SpamScorer::isConvicted(uint32_t line, uint32_t now_s) const
{
	for (const Convicted &c : _h.convicted) {
		if (c.line == line && now_s < c.until_s) return true;
	}
	return false;
}

void SpamScorer::convict(uint32_t line, uint32_t now_s)
{
	const uint32_t until_s = now_s + CONVICTED_S;
	for (Convicted &c : _h.convicted) {
		if (c.line == line) {
			if (until_s > c.until_s) c.until_s = until_s;
			return;
		}
	}
	_h.convicted[_h.convicted_next] = { line, until_s };
	_h.convicted_next = (uint8_t)((_h.convicted_next + 1) % CONVICTED_MAX);
}

/* ---------------------------------------------------------------- configuration and counters */

void SpamScorer::resetAll()
{
	clearHistory();
	resetCounters();
	_mode = MODE_OFF;
	_threshold = DEFAULT_THRESHOLD;
}

void SpamScorer::resetCounters()
{
	_scored = 0;
	_flagged = 0;
	_dropped = 0;
}

void SpamScorer::setMode(uint8_t m, uint32_t now_s)
{
	if (m > MODE_DROP) m = MODE_OFF;
	if (m == MODE_OFF) clearHistory();
	else if (_mode == MODE_OFF) _h.warm_start_s = now_s;
	_mode = m;
}

void SpamScorer::setThreshold(uint8_t t)
{
	_threshold = t < 1 ? 1 : t > 100 ? 100 : t;
}

uint32_t SpamScorer::warmRemainingSeconds(uint32_t now_s) const
{
	if (_h.warm) return 0;
	if (_mode == MODE_OFF || now_s < _h.warm_start_s) return WARMUP_S;
	const uint32_t elapsed = now_s - _h.warm_start_s;
	return elapsed >= WARMUP_S ? 0 : WARMUP_S - elapsed;
}

bool SpamScorer::shouldDrop(uint8_t score) const
{
	return _mode == MODE_DROP && _h.warm && score >= _threshold;
}

/* ---------------------------------------------------------------- scoring */

uint8_t SpamScorer::evaluate(uint32_t now_s, uint8_t first_hop, uint8_t chash, const char *sender,
			     size_t sender_len, const char *text, size_t text_len)
{
	if (_mode == MODE_OFF) return 0;
	_scored++;
	if (sender == NULL) sender_len = 0;
	if (text == NULL) text_len = 0;

	const uint32_t now_ticks = ticksOf(now_s);
	const uint16_t tick = (uint16_t)now_ticks;
	const uint8_t epoch = (uint8_t)(now_ticks >> 16);

	const uint32_t line = lineFingerprint(text, text_len);
	const bool sentence = (line & SENTENCE_BIT) != 0;

	/* A message without a sender counts as one from a new name each time. */
	uint32_t name = FNV_BASIS;
	for (size_t i = 0; i < sender_len; i++) name = fnv(name, (uint8_t)sender[i]);
	uint16_t name_key = sender_len > 0 ? (uint16_t)((name >> 16) ^ name) : 1;
	if (name_key == 0) name_key = 1;
	const bool is_new = sender_len == 0 || !nameKnown(name, now_s);
	const uint8_t randomness = sender_len > 0 && (is_new || sentence) ? nameRandomness(sender, sender_len) : 0;
	const bool new_random = is_new && randomness >= RANDOM_NAME_MIN;

	/* The sender's rate and repeats. An entry idle for 6 h counts as none. */
	Sender *s = entryFor(&_h.senders[(name_key % SENDER_SETS) * SENDER_WAYS], SENDER_WAYS, name_key, now_ticks);
	const uint32_t s_age = ticksSince(now_ticks, s->epoch, s->tick);
	const bool active = s->key == name_key && s_age <= LINE_WIN_TICKS;
	uint32_t msgs10 = 1, copies = 1, dense = 1, fast = 0;
	uint16_t line_first_tick = tick, dense_first_tick = tick;
	bool fresh = is_new && _h.warm;
	if (active) {
		msgs10 += decayed(s->msgs10, WIN_10M_S, s_age * TICK_S);
		fresh = s->fresh;
		const uint32_t line_age = s_age + (uint16_t)(s->tick - s->line_first_tick);
		if (s->line == line && line_age <= LINE_WIN_TICKS) {
			line_first_tick = s->line_first_tick;
			copies += s->copies;
			if (copies > COPIES_MAX) copies = COPIES_MAX;
			fast = decayed(s->fast, WIN_1H_S, s_age * TICK_S) + (s_age <= FAST_TICKS ? 1 : 0);
			if (fast > FAST_MAX) fast = FAST_MAX;
			if ((uint16_t)(tick - s->dense_first_tick) <= DENSE_WIN_TICKS) {
				dense_first_tick = s->dense_first_tick;
				dense += s->dense;
				if (dense > DENSE_MAX) dense = DENSE_MAX;
			}
		}
	}

	/* What came over the same first hop on the same channel. */
	uint16_t hub_key = (uint16_t)((first_hop << 8) | chash);
	if (hub_key == 0) hub_key = 0xFFFF;
	Hub *h = entryFor(&_h.hubs[(hub_key % HUB_SETS) * HUB_WAYS], HUB_WAYS, hub_key, now_ticks);
	uint32_t hub_msgs10 = 1, hub_new10 = is_new, hub_random10 = new_random, hub_new1h = is_new;
	if (h->key == hub_key) {
		const uint32_t age_s = ticksSince(now_ticks, h->epoch, h->tick) * TICK_S;
		hub_msgs10 += decayed(h->msgs10, WIN_10M_S, age_s);
		hub_new10 += decayed(h->new10, WIN_10M_S, age_s);
		hub_random10 += decayed(h->random10, WIN_10M_S, age_s);
		hub_new1h += decayed(h->new1h, WIN_1H_S, age_s);
	}

	/* Who else sent this sentence, in the 6 h from its first post. */
	Line *l = NULL;
	if (sentence) {
		l = entryFor(&_h.lines[(line % LINE_SETS) * LINE_WAYS], LINE_WAYS, line, now_ticks);
		if (l->key != line || ticksSince(now_ticks, l->epoch, l->tick) +
				      (uint16_t)(l->tick - l->first_tick) > LINE_WIN_TICKS) {
			memset(l, 0, sizeof(*l));
			l->key = line;
			l->first_tick = tick;
		}
		bool listed = false;
		for (int i = 0; i < l->distinct; i++) listed = listed || l->senders[i] == name_key;
		if (!listed && l->distinct < 3) l->senders[l->distinct++] = name_key;
		l->new_posts = toByte(l->new_posts + (is_new ? 1u : 0u));
		l->tick = tick;
		l->epoch = epoch;
	}

	const bool flood = sentence && (dense >= FLOOR_DENSE || copies >= FLOOR_COPIES);
	const bool repeats_convicted = sentence && (is_new || copies >= 2) && isConvicted(line, now_s);
	const bool resends = sentence && copies >= 2 && fast >= FLOOR_FAST;
	const bool campaign = sentence && l->distinct >= FLOOR_LINE_NAMES && l->new_posts >= FLOOR_LINE_NEW;

	uint8_t score = 0;
	if (flood || repeats_convicted || resends || campaign || msgs10 >= FLOOR_MSGS10 ||
	    (is_new && hub_new10 >= FLOOR_HUB_NEW10) || (new_random && hub_random10 >= FLOOR_HUB_RANDOM10)) {
		score = 100;
	} else if (sentence) {
		/* Weights in 1/256 of a point. */
		const int32_t rate = beyondFirst(msgs10, 29);
		int32_t sum = 205 * rate;
		sum += 1536 * beyondFirst(copies, COPIES_MAX);
		sum += 2304 * (int32_t)fast;
		sum += 1280 * beyondFirst(l->distinct, 2);
		sum += 1024 * beyondFirst(l->new_posts, 4);
		sum += 77 * beyondFirst(hub_msgs10, 29);
		sum += 768 * beyondFirst(hub_new10, 11);
		sum += 2304 * beyondFirst(hub_random10, 7);
		sum += 128 * beyondFirst(hub_new1h, 19);
		if (randomness >= RANDOM_NAME_MIN) sum += 461 * randomness * (rate < 16 ? rate : 16);
		if (fresh) sum += 614 * rate;
		sum >>= 8;
		score = sum > 100 ? 100 : (uint8_t)sum;
	}
	if (score >= _threshold) _flagged++;

	s->key = name_key;
	s->tick = tick;
	s->epoch = epoch;
	s->line = line;
	s->line_first_tick = line_first_tick;
	s->dense_first_tick = dense_first_tick;
	s->msgs10 = toByte(msgs10);
	s->copies = copies & 0x0F;
	s->fast = fast & 0x0F;
	s->dense = dense & 0x07;
	s->fresh = fresh;

	h->key = hub_key;
	h->tick = tick;
	h->epoch = epoch;
	h->msgs10 = toByte(hub_msgs10);
	h->new10 = toByte(hub_new10);
	h->random10 = toByte(hub_random10);
	h->new1h = toByte(hub_new1h);

	/* A convicted sentence scored for that alone keeps its expiry. */
	if (flood || (campaign && !repeats_convicted && !resends)) convict(line, now_s);
	if (sender_len > 0 && is_new) learnName(name);
	if (_h.learned_names >= WARMUP_NAMES || (now_s >= _h.warm_start_s && now_s - _h.warm_start_s >= WARMUP_S)) {
		_h.warm = true;
	}
	return score;
}
