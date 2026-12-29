/*
 * SPDX-License-Identifier: MIT
 * FilterCli - the `filter ...` console commands. See FilterCli.h.
 * Ported from the reference's examples/simple_repeater/PacketFilter.cpp (CLI) and CliUtil.h.
 */

#include "FilterCli.h"

#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "FilterPattern.h"

#define PRINTF_LIKE(fmt, args) __attribute__((format(printf, fmt, args)))

/* On handlers that own a large buffer: out of line, only the running command's buffers are on the stack. */
#define OUT_OF_LINE __attribute__((noinline))

/* Longest command accepted, NUL included: the reference's MAX_PACKET_PAYLOAD + 1. */
#define CMD_BUF_LEN 185

/* Longest value accepted by type= and region= (80) and hsize= (12), NUL included. */
#define LIST_VALUE_LEN  80
#define HSIZE_VALUE_LEN 12

/* Room a `filter list` page keeps free for its "\n..." line and the NUL. */
#define LIST_MARKER_ROOM 5

#define USAGE "Err - usage: on|off|add|insert|replace|list|get|enable|disable|move|del|clear|chan|ratelimit|stats|" \
	      "deadpair|spam"

/* type= names, in the order `filter get` prints them. */
static const struct {
	const char *name;
	uint8_t type;
} TYPE_NAMES[] = {
	{ "advert",    PAYLOAD_TYPE_ADVERT },
	{ "txt",       PAYLOAD_TYPE_GRP_TXT },
	{ "data",      PAYLOAD_TYPE_GRP_DATA },
	{ "req",       PAYLOAD_TYPE_REQ },
	{ "response",  PAYLOAD_TYPE_RESPONSE },
	{ "msg",       PAYLOAD_TYPE_TXT_MSG },
	{ "ack",       PAYLOAD_TYPE_ACK },
	{ "anonreq",   PAYLOAD_TYPE_ANON_REQ },
	{ "path",      PAYLOAD_TYPE_PATH },
	{ "trace",     PAYLOAD_TYPE_TRACE },
	{ "multipart", PAYLOAD_TYPE_MULTIPART },
	{ "control",   PAYLOAD_TYPE_CONTROL },
	{ "raw",       PAYLOAD_TYPE_RAW_CUSTOM },
};
#define TYPE_NAME_COUNT (sizeof(TYPE_NAMES) / sizeof(TYPE_NAMES[0]))

/* ---------------------------------------------------------------- reply writers */

/* Whole reply of FILTER_CLI_REPLY_MAX bytes. */
static void replyf(char *reply, const char *fmt, ...) PRINTF_LIKE(2, 3);

static void replyf(char *reply, const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(reply, FILTER_CLI_REPLY_MAX, fmt, ap);
	va_end(ap);
}

static void replys(char *reply, const char *text)
{
	replyf(reply, "%s", text);
}

namespace {

/* Bounded appender over a buffer of `cap` bytes, NUL included (the reference's CliBuf). An append that
 * does not fit is cut at the end of the buffer and leaves no room for any later one. */
class ReplyBuf {
public:
	ReplyBuf(char *buf, size_t cap) : _out(buf), _remain((int)cap) {}

	void add(const char *fmt, ...) PRINTF_LIKE(2, 3)
	{
		if (_remain <= 0) return;
		va_list ap;
		va_start(ap, fmt);
		const int n = vsnprintf(_out, (size_t)_remain, fmt, ap);
		va_end(ap);
		if (n < 0) {
			_remain = 0;
		} else if (n >= _remain) {
			_out += _remain - 1;
			_remain = 0;
		} else {
			_out += n;
			_remain -= n;
		}
	}

	void str(const char *text) { add("%s", text); }

	/* Room left, NUL included. */
	int remain() const { return _remain; }

private:
	char *_out;
	int _remain;
};

/* One predicate field of a rule body, built whole before it is appended (the reference's appendField()).
 * A field longer than a reply cannot be appended anyway, so overflowing this buffer ends the body exactly
 * where appending it would. */
class Field {
public:
	Field() : _used(0) { _buf[0] = 0; }

	/* Append; false, leaving the field unusable, when it does not fit. */
	bool add(const char *fmt, ...) PRINTF_LIKE(2, 3)
	{
		va_list ap;
		va_start(ap, fmt);
		const int n = vsnprintf(_buf + _used, sizeof(_buf) - (size_t)_used, fmt, ap);
		va_end(ap);
		if (n < 0 || (size_t)_used + (size_t)n >= sizeof(_buf)) return false;
		_used += n;
		return true;
	}

	void clear()
	{
		_used = 0;
		_buf[0] = 0;
	}

	const char *text() const { return _buf; }

private:
	char _buf[FILTER_CLI_REPLY_MAX];
	int _used;
};

}

/* ---------------------------------------------------------------- tokens and numbers */

/* Split the next space-separated token off in place. Double quotes are removed and keep spaces inside
 * the token. NULL at the end of the line. */
static char *nextToken(char **p)
{
	char *s = *p;
	while (*s == ' ') s++;
	if (*s == 0) {
		*p = s;
		return NULL;
	}
	char *t = s;
	char *w = s;
	bool quoted = false;
	while (*s) {
		if (*s == '"') {
			quoted = !quoted;
			s++;
			continue;
		}
		if (*s == ' ' && !quoted) break;
		*w++ = *s++;
	}
	if (*s) s++;
	*w = 0;
	*p = s;
	return t;
}

/* True when nothing follows; otherwise the usage line is the reply. */
static bool noExtra(char *p, char *reply, const char *usage)
{
	if (nextToken(&p) != NULL) {
		replys(reply, usage);
		return false;
	}
	return true;
}

static bool isDigit(char c)
{
	return (unsigned char)c >= '0' && (unsigned char)c <= '9';
}

/* The whole token is a decimal number in [lo, hi], as strtol(tok, &end, 10) reads it in the C locale:
 * leading whitespace, an optional sign, at least one digit, nothing after. Magnitudes above 10^8 are
 * clamped; every bound passed here is far below that. */
static bool parseIntRange(const char *tok, long lo, long hi, long *out)
{
	if (tok == NULL || tok[0] == 0) return false;
	const unsigned char *s = (const unsigned char *)tok;
	while (*s == ' ' || (*s >= '\t' && *s <= '\r')) s++;
	bool neg = false;
	if (*s == '+' || *s == '-') {
		neg = *s == '-';
		s++;
	}
	if (*s < '0' || *s > '9') return false;
	long mag = 0;
	for (; *s >= '0' && *s <= '9'; s++) {
		if (mag <= 100000000L) mag = mag * 10 + (*s - '0');
	}
	if (*s != 0) return false;
	const long v = neg ? -mag : mag;
	if (v < lo || v > hi) return false;
	*out = v;
	return true;
}

/* A rule index: digits only (no sign, no space). -1 when it does not start with one; an index with anything else
 * after it, or too large for an int, is INT_MAX. */
static int parseRuleIndex(const char *arg)
{
	if (arg == NULL || !isDigit(arg[0])) return -1;
	long v = 0;
	const char *s = arg;
	for (; isDigit(*s); s++) {
		if (v <= 100000000L) v = v * 10 + (*s - '0');
	}
	return *s != 0 ? INT_MAX : (int)v;
}

/* The index of an existing rule. */
static bool ruleIndex(const PacketFilter &filter, const char *arg, int *idx, char *reply)
{
	*idx = parseRuleIndex(arg);
	if (*idx < 0) {
		replys(reply, "Err - rule index required");
		return false;
	}
	if (*idx >= filter.numRules()) {
		replys(reply, "Err - no such rule");
		return false;
	}
	return true;
}

/* ---------------------------------------------------------------- intervals, hashes, paths */

/* How an interval's endpoints are written. */
enum class Unit : uint8_t {
	Count,   /* hops, len: a decimal 0..32767 */
	Snr,     /* signed dB, rounded to the nearest quarter */
	Dbm,     /* rssi: a signed whole number */
};

static bool parseEndpoint(const char *s, Unit unit, uint16_t *out)
{
	if (unit != Unit::Snr) {
		long v;
		if (!parseIntRange(s, unit == Unit::Dbm ? -32768 : 0, 32767, &v)) return false;
		*out = (uint16_t)v;
		return true;
	}
	char *end;
	const float f = strtof(s, &end);
	if (end == s || *end != 0) return false;
	/* lroundf() lands in int16 exactly inside this range; NaN and infinities fail the test */
	const float qdb = f * 4.0f;
	if (!(qdb > -32768.5f && qdb < 32767.5f)) return false;
	*out = (uint16_t)(int16_t)lroundf(qdb);
	return true;
}

/* "[a,b]", "(a,*]", ... (bracket inclusive, parenthesis exclusive, '*' open) or a bare exact value.
 * "(*,*)" leaves the predicate unset. */
static bool parseInterval(const char *tok, Unit unit, FilterInterval *iv)
{
	memset(iv, 0, sizeof(*iv));
	if (tok[0] != '[' && tok[0] != '(') {
		if (!parseEndpoint(tok, unit, &iv->lo)) return false;
		iv->hi = iv->lo;
		iv->flags = FILTER_IV_LO_INC | FILTER_IV_HI_INC;
		return true;
	}

	uint8_t flags = tok[0] == '[' ? FILTER_IV_LO_INC : 0;
	const char *comma = strchr(tok, ',');
	if (comma == NULL) return false;
	const char *hend = tok + strlen(tok) - 1;
	if (*hend != ']' && *hend != ')') return false;
	if (*hend == ']') flags |= FILTER_IV_HI_INC;

	char los[24];
	char his[24];
	const size_t llen = (size_t)(comma - tok) - 1;
	const size_t hlen = (size_t)(hend - (comma + 1));
	if (llen == 0 || llen >= sizeof(los) || hlen == 0 || hlen >= sizeof(his)) return false;
	memcpy(los, tok + 1, llen);
	los[llen] = 0;
	memcpy(his, comma + 1, hlen);
	his[hlen] = 0;

	if (strcmp(los, "*") == 0) {
		flags |= FILTER_IV_LO_ANY;
	} else if (!parseEndpoint(los, unit, &iv->lo)) {
		return false;
	}
	if (strcmp(his, "*") == 0) {
		flags |= FILTER_IV_HI_ANY;
	} else if (!parseEndpoint(his, unit, &iv->hi)) {
		return false;
	}
	if ((flags & FILTER_IV_LO_ANY) && (flags & FILTER_IV_HI_ANY)) return true;
	iv->flags = flags ? flags : FILTER_IV_SET;
	return true;
}

static int hexNibble(unsigned char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

/* 2..8 hex digits, at most max_bytes bytes. */
static bool parseHexHash(const char *s, uint8_t *out, size_t max_bytes, uint8_t *out_len)
{
	const size_t n = strlen(s);
	if (n < 2 || n > 8 || (n & 1) || n / 2 > max_bytes) return false;
	for (size_t i = 0; i < n; i += 2) {
		const int hi = hexNibble((unsigned char)s[i]);
		const int lo = hexNibble((unsigned char)s[i + 1]);
		if (hi < 0 || lo < 0) return false;
		out[i / 2] = (uint8_t)((hi << 4) | lo);
	}
	*out_len = (uint8_t)(n / 2);
	return true;
}

/* [^]HEX>HEX>...[$]: up to FILTER_PATH_SLOTS adjacent hashes; '^' anchors the first, '$' the last. */
static bool parsePath(const char *tok, FilterPath *path)
{
	memset(path, 0, sizeof(*path));
	path->pos = FILTER_PATH_ANY;
	const char *s = tok;
	if (*s == '^') {
		path->pos = FILTER_PATH_FIRST;
		s++;
	}

	char buf[FILTER_PATH_SLOTS * 9];
	const size_t tlen = strlen(s);
	if (tlen == 0 || tlen >= sizeof(buf)) return false;
	memcpy(buf, s, tlen + 1);
	if (buf[tlen - 1] == '$') {
		path->pos |= FILTER_PATH_LAST;
		buf[tlen - 1] = 0;
	}

	for (char *seg = buf;;) {
		char *gt = strchr(seg, '>');
		if (gt != NULL) *gt = 0;
		if (path->count >= FILTER_PATH_SLOTS) return false;
		uint8_t len;
		if (!parseHexHash(seg, path->bytes[path->count], FILTER_PATH_ENTRY_LEN, &len)) return false;
		path->len[path->count] = len;
		path->count++;
		if (gt == NULL) break;
		seg = gt + 1;
	}
	return true;
}

/* ---------------------------------------------------------------- filter add */

/* strcpy(): the bytes after the new NUL keep what an earlier value left, as the reference stores them. */
static void copyString(char *dest, const char *src)
{
	memcpy(dest, src, strlen(src) + 1);
}

/* sender=/text=: refuse a value too long for its storage or one the pattern checker refuses. */
static bool setPattern(char *dest, size_t dest_sz, const char *pattern, const char *field, char *reply)
{
	char why[FILTER_PATTERN_ERR_MAX] = { 0 };
	if (strlen(pattern) < dest_sz && filterPatternValid(pattern, why, sizeof(why))) {
		copyString(dest, pattern);
		return true;
	}
	if (why[0]) {
		replyf(reply, "Err - %s in %s regex", why, field);
	} else {
		replyf(reply, "Err - bad/long %s regex", field);
	}
	return false;
}

/* chan=: comma list of stored names; a missing '#' name is provisioned with its derived key. */
static bool setChannels(PacketFilter &filter, FilterRule &r, const char *val, char *reply)
{
	uint32_t mask = 0;
	const char *np = val;
	for (;;) {
		const char *comma = strchr(np, ',');
		const size_t n = comma ? (size_t)(comma - np) : strlen(np);
		if (n == 0 || (n == 1 && np[0] == '#')) {
			replys(reply, "Err - empty chan name");
			return false;
		}
		int idx = -1;
		if (n < FILTER_CHAN_NAME_LEN) {
			char nm[FILTER_CHAN_NAME_LEN];
			memcpy(nm, np, n);
			nm[n] = 0;
			idx = filter.indexOfChannel(nm);
			if (idx < 0 && nm[0] == '#') idx = filter.addChannel(nm, NULL);
		}
		if (idx < 0) {
			if (np[0] == '#' && filter.numChannels() >= FILTER_MAX_CHANNELS) {
				replys(reply, "Err - chan store full");
			} else {
				replyf(reply, "Err - unknown chan '%.*s'", (int)n, np);
			}
			return false;
		}
		mask |= 1u << idx;
		if (comma == NULL) break;
		np = comma + 1;
	}
	r.chan_mask = mask;
	r.chan_flags |= FILTER_CHANFLG_MASK_SET;
	return true;
}

/* type=: comma list of names; "any" anywhere in it clears the predicate. */
static bool setTypes(FilterRule &r, char *val, char *reply)
{
	if (strlen(val) >= LIST_VALUE_LEN) {
		replys(reply, "Err - bad type");
		return false;
	}
	uint16_t mask = 0;
	bool any = false;
	for (char *t = val;;) {
		char *comma = strchr(t, ',');
		if (comma != NULL) *comma = 0;
		if (strcmp(t, "any") == 0) {
			any = true;
		} else {
			size_t i = 0;
			while (i < TYPE_NAME_COUNT && strcmp(t, TYPE_NAMES[i].name) != 0) i++;
			if (i == TYPE_NAME_COUNT) {
				replyf(reply, "Err - unknown type '%s'", t);
				return false;
			}
			mask |= FILTER_TYPE_BIT(TYPE_NAMES[i].type);
		}
		if (comma == NULL) break;
		t = comma + 1;
	}
	r.type_mask = any ? 0 : mask;
	return true;
}

/* region=: comma list of region names (resolved to their canonical names), "unscoped" or "*". */
static bool setRegions(FilterRegionResolver &regions, FilterRule &r, char *val, char *reply)
{
	if (strlen(val) >= LIST_VALUE_LEN) {
		replys(reply, "Err - region list too long");
		return false;
	}
	char list[FILTER_REGIONS_LEN];
	list[0] = 0;
	size_t used = 0;
	for (char *t = val;;) {
		char *comma = strchr(t, ',');
		if (comma != NULL) *comma = 0;
		if (t[0] == 0) {
			replys(reply, "Err - empty region name");
			return false;
		}
		const char *canon;
		if (strcmp(t, "unscoped") == 0 || strcmp(t, "*") == 0) {
			canon = "unscoped";
		} else {
			canon = regions.resolveRegion(t);
			if (canon == NULL) {
				replyf(reply, "Err - unknown region '%s'", t);
				return false;
			}
		}
		const size_t clen = strlen(canon);
		if (used + clen + 2 > sizeof(list)) {
			replys(reply, "Err - region list too long");
			return false;
		}
		if (used) list[used++] = ',';
		memcpy(&list[used], canon, clen + 1);
		used += clen;
		if (comma == NULL) break;
		t = comma + 1;
	}
	copyString(r.regions, list);
	return true;
}

/* hsize=: comma list of hash sizes 1..4. */
static bool setHashSizes(FilterRule &r, char *val, char *reply)
{
	if (strlen(val) >= HSIZE_VALUE_LEN) {
		replys(reply, "Err - bad hsize");
		return false;
	}
	uint8_t mask = 0;
	for (char *t = val;;) {
		char *comma = strchr(t, ',');
		if (comma != NULL) *comma = 0;
		long v;
		if (!parseIntRange(t, 1, 4, &v)) {
			replys(reply, "Err - hsize values are 1..4");
			return false;
		}
		mask |= (uint8_t)(1u << (v - 1));
		if (comma == NULL) break;
		t = comma + 1;
	}
	r.hash_size_mask = mask;
	return true;
}

/* src=: comma list of up to FILTER_SRC_MAX source hash bytes, 2 hex digits each. */
static bool setSources(FilterRule &r, const char *val, char *reply)
{
	uint8_t list[FILTER_SRC_MAX] = { 0 };
	uint8_t count = 0;
	for (const char *p = val;;) {
		const int hi = hexNibble((unsigned char)p[0]);
		const int lo = hi < 0 ? -1 : hexNibble((unsigned char)p[1]);
		if (lo < 0 || (p[2] != 0 && p[2] != ',')) {
			replys(reply, "Err - src entries must be 2 hex chars");
			return false;
		}
		if (count == FILTER_SRC_MAX) {
			replyf(reply, "Err - src takes at most %d entries", FILTER_SRC_MAX);
			return false;
		}
		list[count++] = (uint8_t)((hi << 4) | lo);
		if (p[2] == 0) break;
		p += 3;
	}
	r.src_count = count;
	memcpy(r.src, list, sizeof(r.src));
	return true;
}

/* One key=value of a rule; a repeated key replaces the earlier value. */
static bool addParam(PacketFilter &filter, FilterRegionResolver &regions, FilterRule &r, const char *key,
		     char *val, char *reply)
{
	if (strcmp(key, "chan") == 0) return setChannels(filter, r, val, reply);
	if (strcmp(key, "chanhash") == 0) {
		uint8_t len;
		if (!parseHexHash(val, &r.chan_hash, 1, &len)) {
			replys(reply, "Err - chanhash must be 2 hex chars");
			return false;
		}
		r.chan_flags |= FILTER_CHANFLG_HASH_SET;
		return true;
	}
	if (strcmp(key, "src") == 0) return setSources(r, val, reply);
	if (strcmp(key, "type") == 0) return setTypes(r, val, reply);
	if (strcmp(key, "route") == 0) {
		if (strcmp(val, "flood") == 0) {
			r.route_mask = FILTER_ROUTE_FLOOD;
		} else if (strcmp(val, "direct") == 0) {
			r.route_mask = FILTER_ROUTE_DIRECT;
		} else {
			replys(reply, "Err - route must be flood|direct");
			return false;
		}
		return true;
	}
	const bool snr = strcmp(key, "snr") == 0;
	const bool rssi = strcmp(key, "rssi") == 0;
	if (snr || rssi || strcmp(key, "hops") == 0 || strcmp(key, "len") == 0) {
		FilterInterval *iv = snr ? &r.snr : rssi ? &r.rssi : key[0] == 'h' ? &r.hops : &r.len;
		if (!parseInterval(val, snr ? Unit::Snr : rssi ? Unit::Dbm : Unit::Count, iv)) {
			replyf(reply, "Err - bad %s interval", key);
			return false;
		}
		return true;
	}
	if (strcmp(key, "path") == 0) {
		if (!parsePath(val, &r.path) || r.path.count == 0) {
			replys(reply, "Err - bad path spec");
			return false;
		}
		return true;
	}
	if (strcmp(key, "region") == 0) return setRegions(regions, r, val, reply);
	if (strcmp(key, "hsize") == 0) return setHashSizes(r, val, reply);
	if (strcmp(key, "sender") == 0 || strcmp(key, "text") == 0) {
		if (val[0] == 0) {
			replys(reply, "Err - empty regex");
			return false;
		}
		if (strcmp(key, "sender") == 0) return setPattern(r.sender, sizeof(r.sender), val, key, reply);
		return setPattern(r.text, sizeof(r.text), val, key, reply);
	}
	if (strcmp(key, "action") == 0) {
		if (strcmp(val, "drop") == 0) {
			r.action = FILTER_ACT_DROP;
		} else if (strcmp(val, "forward") == 0) {
			r.action = FILTER_ACT_FORWARD;
		} else {
			replys(reply, "Err - action must be drop|forward");
			return false;
		}
		return true;
	}
	if (strcmp(key, "prob") == 0) {
		long v;
		if (!parseIntRange(val, 1, 100, &v)) {
			replys(reply, "Err - prob must be 1..100 (omit for 100%)");
			return false;
		}
		r.prob = (uint8_t)v;
		return true;
	}
	if (strcmp(key, "throttle") == 0) {
		long v;
		if (!parseIntRange(val, 1, 65535, &v)) {
			replys(reply, "Err - throttle must be 1..65535 s (omit for no limit)");
			return false;
		}
		r.throttle = (uint16_t)v;
		return true;
	}
	replyf(reply, "Err - unknown param '%s'", key);
	return false;
}

/* Read the key=value conditions left on the line into r. A refused line takes back the channels its chan=
 * provisioned, which are the last ones of the store. */
static bool parseRule(PacketFilter &filter, FilterRegionResolver &regions, FilterRule &r, char *p, char *reply)
{
	const int chans_before = filter.numChannels();
	bool ok = true;
	char *tok;
	while (ok && (tok = nextToken(&p)) != NULL) {
		char *eq = strchr(tok, '=');
		if (eq == NULL) {
			replyf(reply, "Err - expected key=value, got '%s'", tok);
			ok = false;
		} else {
			*eq = 0;
			ok = addParam(filter, regions, r, tok, eq + 1, reply);
		}
	}
	const bool content = filterRuleIsDeferred(r);
	if (ok && content && r.type_mask != 0 && !(r.type_mask & (FILTER_TYPE_GRP_TXT | FILTER_TYPE_GRP_DATA))) {
		replys(reply, "Err - sender=/text=/chan= only match group traffic");
		ok = false;
	}
	if (ok && r.src_count != 0 &&
	    (content || (r.chan_flags & FILTER_CHANFLG_HASH_SET) ||
	     (r.type_mask != 0 && !(r.type_mask & FILTER_TYPE_SRC_MASK)))) {
		replys(reply, "Err - src= only matches req/response/msg/path traffic");
		ok = false;
	}
	if (ok && !filterRuleValid(r)) {
		replys(reply, "Err - invalid rule");
		ok = false;
	}
	if (!ok) {
		for (int i = filter.numChannels(); i > chans_before; i--) filter.delChannel(i - 1);
	}
	return ok;
}

/* Append a rule built from the line; its index, or -1 when refused. The rule is appended before parsing, so a
 * refused one still counts as an edit, as in the reference. */
static int appendRule(PacketFilter &filter, FilterRegionResolver &regions, char *p, char *reply)
{
	const int idx = filter.addRule();
	if (idx < 0) {
		replys(reply, "Err - rule list full");
		return -1;
	}
	FilterRule r = filter.rule(idx);
	if (!parseRule(filter, regions, r, p, reply)) {
		filter.delRule(idx);
		return -1;
	}
	filter.updateRule(idx, r);
	return idx;
}

static OUT_OF_LINE void cmdAdd(PacketFilter &filter, FilterRegionResolver &regions, char *p, char *reply)
{
	const int idx = appendRule(filter, regions, p, reply);
	if (idx >= 0) replyf(reply, "OK - rule %d added", idx);
}

static OUT_OF_LINE void cmdInsert(PacketFilter &filter, FilterRegionResolver &regions, char *p, char *reply)
{
	const int idx = parseRuleIndex(nextToken(&p));
	if (idx < 0) {
		replys(reply, "Err - rule index required");
		return;
	}
	if (idx > filter.numRules()) {
		replyf(reply, "Err - insert index must be 0..%d", filter.numRules());
		return;
	}
	const int at = appendRule(filter, regions, p, reply);
	if (at < 0) return;
	filter.moveRule(at, idx);
	replyf(reply, "OK - rule %d inserted", idx);
}

static OUT_OF_LINE void cmdReplace(PacketFilter &filter, FilterRegionResolver &regions, char *p, char *reply)
{
	int idx = 0;
	if (!ruleIndex(filter, nextToken(&p), &idx, reply)) return;
	FilterRule r;
	filterInitRule(r);
	if (!parseRule(filter, regions, r, p, reply)) return;
	filter.replaceRule(idx, r);
	replyf(reply, "OK - rule %d replaced", idx);
}

/* ---------------------------------------------------------------- rule display */

/* Append a built field only when it fits with its NUL. */
static bool addField(ReplyBuf &buf, const Field &field)
{
	if ((int)strlen(field.text()) + 1 > buf.remain()) return false;
	buf.str(field.text());
	return true;
}

/* End a body that was cut at a field boundary. */
static bool cutBody(ReplyBuf &buf)
{
	buf.str("..");
	return false;
}

/* One interval endpoint: '*' when open; counts and dBm as stored; SNR in dB with two decimals, the reference's
 * "%.2f" of qdb / 4 computed in integers. */
static bool addEndpoint(Field &f, uint16_t v, bool open, Unit unit)
{
	if (open) return f.add("*");
	if (unit == Unit::Count) return f.add("%u", (unsigned)v);
	if (unit == Unit::Dbm) return f.add("%d", (int)(int16_t)v);
	const int q = (int16_t)v;
	const unsigned mag = (unsigned)(q < 0 ? -q : q);
	return f.add("%s%u.%02u", q < 0 ? "-" : "", mag / 4, (mag % 4) * 25);
}

/* Interval field " <key>=<interval>": bracket inclusive, parenthesis exclusive. */
static bool addIntervalField(ReplyBuf &buf, Field &f, const char *key, const FilterInterval &iv, Unit unit)
{
	f.clear();
	return f.add(" %s=%c", key, (iv.flags & FILTER_IV_LO_INC) ? '[' : '(') &&
	       addEndpoint(f, iv.lo, (iv.flags & FILTER_IV_LO_ANY) != 0, unit) && f.add(",") &&
	       addEndpoint(f, iv.hi, (iv.flags & FILTER_IV_HI_ANY) != 0, unit) &&
	       f.add("%c", (iv.flags & FILTER_IV_HI_INC) ? ']' : ')') && addField(buf, f);
}

/* " sender=..." or " text=...", quoted when the pattern holds a space. */
static bool addPatternField(ReplyBuf &buf, Field &f, const char *key, const char *pattern)
{
	f.clear();
	const bool ok = strchr(pattern, ' ') ? f.add(" %s=\"%s\"", key, pattern) : f.add(" %s=%s", key, pattern);
	return ok && addField(buf, f);
}

static bool addChannelsField(ReplyBuf &buf, Field &f, const PacketFilter &filter, uint32_t mask)
{
	/* quoted as a whole when a named channel holds a space */
	bool quote = false;
	for (int c = 0; c < filter.numChannels(); c++) {
		if ((mask & (1u << c)) && strchr(filter.channel(c).name, ' ')) quote = true;
	}
	f.clear();
	if (!f.add(" chan=%s", quote ? "\"" : "")) return false;
	const char *sep = "";
	for (int c = 0; c < filter.numChannels(); c++) {
		if (!(mask & (1u << c))) continue;
		if (!f.add("%s%s", sep, filter.channel(c).name)) return false;
		sep = ",";
	}
	return f.add("%s", quote ? "\"" : "") && addField(buf, f);
}

/* "[disabled ]<drop|forward> <predicates>" in `filter add` syntax. True when it all fit; otherwise it
 * stops before the first field that does not, appends "..", and returns false. */
static OUT_OF_LINE bool formatRuleBody(const PacketFilter &filter, const FilterRule &r, ReplyBuf &buf)
{
	buf.add("%s%s", r.enabled ? "" : "disabled ", r.action == FILTER_ACT_DROP ? "drop" : "forward");

	Field f;
	if (r.type_mask) {
		f.clear();
		if (!f.add(" type=")) return cutBody(buf);
		const char *sep = "";
		for (size_t i = 0; i < TYPE_NAME_COUNT; i++) {
			if (!(r.type_mask & FILTER_TYPE_BIT(TYPE_NAMES[i].type))) continue;
			if (!f.add("%s%s", sep, TYPE_NAMES[i].name)) return cutBody(buf);
			sep = ",";
		}
		if (!addField(buf, f)) return cutBody(buf);
	}
	if (r.route_mask) {
		f.clear();
		if (!f.add(" route=%s", (r.route_mask & FILTER_ROUTE_FLOOD) ? "flood" : "direct") ||
		    !addField(buf, f)) {
			return cutBody(buf);
		}
	}
	if (r.hops.flags && !addIntervalField(buf, f, "hops", r.hops, Unit::Count)) return cutBody(buf);
	if (r.len.flags && !addIntervalField(buf, f, "len", r.len, Unit::Count)) return cutBody(buf);
	if (r.snr.flags && !addIntervalField(buf, f, "snr", r.snr, Unit::Snr)) return cutBody(buf);
	if (r.path.count) {
		f.clear();
		if (!f.add(" path=%s", (r.path.pos & FILTER_PATH_FIRST) ? "^" : "")) return cutBody(buf);
		for (int e = 0; e < r.path.count; e++) {
			if (!f.add("%s", e ? ">" : "")) return cutBody(buf);
			for (int b = 0; b < r.path.len[e]; b++) {
				if (!f.add("%02X", r.path.bytes[e][b])) return cutBody(buf);
			}
		}
		if (!f.add("%s", (r.path.pos & FILTER_PATH_LAST) ? "$" : "") || !addField(buf, f)) {
			return cutBody(buf);
		}
	}
	if (r.hash_size_mask) {
		f.clear();
		if (!f.add(" hsize=")) return cutBody(buf);
		const char *sep = "";
		for (int s = 1; s <= 4; s++) {
			if (!(r.hash_size_mask & (1u << (s - 1)))) continue;
			if (!f.add("%s%d", sep, s)) return cutBody(buf);
			sep = ",";
		}
		if (!addField(buf, f)) return cutBody(buf);
	}
	if ((r.chan_flags & FILTER_CHANFLG_MASK_SET) && !addChannelsField(buf, f, filter, r.chan_mask)) {
		return cutBody(buf);
	}
	if (r.chan_flags & FILTER_CHANFLG_HASH_SET) {
		f.clear();
		if (!f.add(" chanhash=%02X", r.chan_hash) || !addField(buf, f)) return cutBody(buf);
	}
	if (r.src_count) {
		f.clear();
		for (int i = 0; i < r.src_count; i++) f.add("%s%02X", i ? "," : " src=", r.src[i]);
		if (!addField(buf, f)) return cutBody(buf);
	}
	if (r.rssi.flags && !addIntervalField(buf, f, "rssi", r.rssi, Unit::Dbm)) return cutBody(buf);
	if (r.regions[0]) {
		f.clear();
		if (!f.add(" region=%s", r.regions) || !addField(buf, f)) return cutBody(buf);
	}
	if (r.sender[0] && !addPatternField(buf, f, "sender", r.sender)) return cutBody(buf);
	if (r.text[0] && !addPatternField(buf, f, "text", r.text)) return cutBody(buf);
	if (r.prob) {
		f.clear();
		if (!f.add(" prob=%u", (unsigned)r.prob) || !addField(buf, f)) return cutBody(buf);
	}
	if (r.throttle) {
		f.clear();
		if (!f.add(" throttle=%u", (unsigned)r.throttle) || !addField(buf, f)) return cutBody(buf);
	}
	return true;
}

/* ---------------------------------------------------------------- commands */

static void cmdStatus(PacketFilter &filter, char *reply, uint64_t now_ms)
{
	ReplyBuf buf(reply, FILTER_CLI_REPLY_MAX);
	buf.add("%s; rules %d/%d; chans %d/%d; ratelimit advert %uh; cache %d", filter.isEnabled() ? "on" : "off",
		filter.numRules(), FILTER_MAX_RULES, filter.numChannels(), FILTER_MAX_CHANNELS,
		(unsigned)filter.advertRatelimit(), filter.advertCacheCount(now_ms));
	buf.add("; limiter %lu; aborted %lu", (unsigned long)filter.limiterDrops(),
		(unsigned long)filter.budgetAborts());
}

/* "idx:name:HH" entries from `start`. When they do not all fit, the page is rebuilt with room for
 * "; next=N", N being the first index not shown. */
static void cmdChanList(const PacketFilter &filter, int start, char *reply)
{
	const int n = filter.numChannels();
	if (n == 0) {
		replys(reply, "no channels");
		return;
	}
	if (start >= n) {
		replyf(reply, "Err - start index %d is past the last channel (%d)", start, n - 1);
		return;
	}

	char entry[FILTER_CHAN_NAME_LEN + 16];
	ReplyBuf buf(reply, FILTER_CLI_REPLY_MAX);
	bool complete = true;
	for (int i = start; i < n; i++) {
		snprintf(entry, sizeof(entry), "%s%d:%s:%02X", i > start ? " " : "", i, filter.channel(i).name,
			 filter.channel(i).hash);
		if ((int)strlen(entry) >= buf.remain()) {
			complete = false;
			break;
		}
		buf.str(entry);
	}
	if (complete) return;

	ReplyBuf page(reply, FILTER_CLI_REPLY_MAX);
	int i = start;
	for (; i < n; i++) {
		snprintf(entry, sizeof(entry), "%s%d:%s:%02X", i > start ? " " : "", i, filter.channel(i).name,
			 filter.channel(i).hash);
		if ((int)strlen(entry) + 10 >= page.remain()) break;
		page.str(entry);
	}
	page.add("; next=%d", i);
}

/* Stored channels with this on-air hash, aliases of one key counted once. */
static int distinctKeysOnHash(const PacketFilter &filter, uint8_t hash)
{
	int n = 0;
	for (int i = 0; i < filter.numChannels(); i++) {
		const FilterChannel &c = filter.channel(i);
		if (c.hash != hash) continue;
		bool seen = false;
		for (int j = 0; j < i; j++) {
			const FilterChannel &o = filter.channel(j);
			if (o.hash == hash && memcmp(o.secret, c.secret, sizeof(c.secret)) == 0) {
				seen = true;
				break;
			}
		}
		if (!seen) n++;
	}
	return n;
}

static void cmdChanAdd(PacketFilter &filter, char *p, char *reply)
{
	static const char usage[] = "Err - usage: " FILTER_CLI_WORD " chan add <name> [<psk-hex>]";
	char *name = nextToken(&p);
	char *psk = nextToken(&p);
	if (name == NULL) {
		replys(reply, usage);
		return;
	}
	if (!noExtra(p, reply, usage)) return;
	if (strlen(name) >= FILTER_CHAN_NAME_LEN) {
		replys(reply, "Err - name too long");
		return;
	}
	if (name[0] == '#' && name[1] == 0) {
		replys(reply, "Err - empty chan name");
		return;
	}
	if (!filterChannelNameValid(name)) {
		replys(reply, "Err - chan name must not contain , = \" or control chars");
		return;
	}
	if (filter.indexOfChannel(name) >= 0) {
		replys(reply, "Err - channel exists");
		return;
	}
	if (psk != NULL && psk[0]) {
		const size_t hex_len = strlen(psk);
		if (hex_len != 32 && hex_len != 64) {
			replys(reply, "Err - psk must be 32 or 64 hex chars");
			return;
		}
	} else if (name[0] != '#') {
		replys(reply, "Err - psk required for non-# names");
		return;
	}
	const int idx = filter.addChannel(name, psk);
	if (idx < 0) {
		replys(reply, "Err - bad psk or store full");
		return;
	}
	const FilterChannel &ch = filter.channel(idx);
	replyf(reply, "OK - chan %s h=%02X%s%s", ch.name, ch.hash, psk == NULL ? " (derived)" : "",
	       distinctKeysOnHash(filter, ch.hash) > 1 ? " (multiple keys on this hash; core tries 4)" : "");
}

static void cmdChanDel(PacketFilter &filter, char *p, char *reply)
{
	static const char usage[] = "Err - usage: " FILTER_CLI_WORD " chan del <name>";
	char *name = nextToken(&p);
	if (name == NULL) {
		replys(reply, usage);
		return;
	}
	if (!noExtra(p, reply, usage)) return;
	const int idx = filter.indexOfChannel(name);
	if (idx < 0) {
		replys(reply, "Err - unknown channel");
		return;
	}
	filter.delChannel(idx);
	replyf(reply, "OK - chan %s deleted", name);
}

static void cmdChan(PacketFilter &filter, char *p, char *reply)
{
	char *sub = nextToken(&p);
	if (sub == NULL || strcmp(sub, "list") == 0) {
		char *tok = nextToken(&p);
		long start = 0;
		if (tok != NULL && !parseIntRange(tok, 0, FILTER_MAX_CHANNELS - 1, &start)) {
			replyf(reply, "Err - chan list start index must be 0..%d", FILTER_MAX_CHANNELS - 1);
			return;
		}
		if (!noExtra(p, reply, "Err - usage: chan list [<start-idx>]")) return;
		cmdChanList(filter, (int)start, reply);
	} else if (strcmp(sub, "add") == 0) {
		cmdChanAdd(filter, p, reply);
	} else if (strcmp(sub, "del") == 0) {
		cmdChanDel(filter, p, reply);
	} else {
		replys(reply, "Err - usage: chan list [<start-idx>]|add <name> [<psk-hex>]|del <name>");
	}
}

/* "<idx>: <body>" in entry_sz bytes, NUL included. False when the body was cut. */
static bool formatListEntry(const PacketFilter &filter, int idx, char *entry, size_t entry_sz)
{
	const int pfx = snprintf(entry, entry_sz, "%d: ", idx);
	ReplyBuf buf(entry + pfx, entry_sz - (size_t)pfx);
	return formatRuleBody(filter, filter.rule(idx), buf);
}

/* One line per rule from `start`. A page that runs out of room ends with a "..." line; a first rule too
 * long for the page is shown cut at a field boundary, so a walk always advances. */
static OUT_OF_LINE void cmdList(const PacketFilter &filter, int start, char *reply)
{
	const int n = filter.numRules();
	if (n == 0) {
		replys(reply, "no rules");
		return;
	}
	if (start >= n) {
		replyf(reply, "Err - start index %d is past the last rule (%d)", start, n - 1);
		return;
	}

	char entry[FILTER_CLI_REPLY_MAX];
	ReplyBuf buf(reply, FILTER_CLI_REPLY_MAX);
	int i = start;
	for (; i < n; i++) {
		const int sep = i > start ? 1 : 0;
		const int cap = buf.remain() - sep - LIST_MARKER_ROOM;
		if (cap < 8) break;
		const bool whole = formatListEntry(filter, i, entry, (size_t)cap + 1);
		if (!whole && i != start) break;
		buf.add("%s%s", sep ? "\n" : "", entry);
		if (!whole) {
			i++;
			break;
		}
	}
	if (i < n) buf.str("\n...");
}

static void cmdGet(const PacketFilter &filter, int idx, char *reply)
{
	const FilterRule &r = filter.rule(idx);
	const FilterRuleStats &st = filter.ruleStats(idx);
	ReplyBuf buf(reply, FILTER_CLI_REPLY_MAX);
	formatRuleBody(filter, r, buf);
	if (buf.remain() > 0) {
		buf.str(" ");
		buf.add("hits=%lu", (unsigned long)st.hits);
		if (r.throttle) buf.add(" pass=%lu", (unsigned long)st.throttle_pass);
		buf.add(" air=%lus", (unsigned long)(st.air_ms / 1000));
	}
}

/* Totals first: a cut reply loses per-rule hits (also shown by `filter get`) before them. */
static void cmdStats(const PacketFilter &filter, char *reply)
{
	ReplyBuf buf(reply, FILTER_CLI_REPLY_MAX);
	buf.add("lim:%lu abort:%lu air:%lus:%u%%; hits:", (unsigned long)filter.limiterDrops(),
		(unsigned long)filter.budgetAborts(), (unsigned long)(filter.airSavedMs() / 1000),
		filter.airSavedPercent());
	for (int i = 0; i < filter.numRules(); i++) {
		buf.add(" %d:%lu", i, (unsigned long)filter.ruleStats(i).hits);
	}
}

static void cmdRatelimit(PacketFilter &filter, char *p, char *reply, uint64_t now_ms)
{
	char *sub = nextToken(&p);
	if (sub == NULL) {
		replyf(reply, "ratelimit advert %uh; cache %d", (unsigned)filter.advertRatelimit(),
		       filter.advertCacheCount(now_ms));
	} else if (strcmp(sub, "advert") == 0) {
		long v;
		if (!parseIntRange(nextToken(&p), 0, FILTER_ADVERT_HOURS_MAX, &v)) {
			replyf(reply, "Err - hours must be 0..%d (0=off)", FILTER_ADVERT_HOURS_MAX);
		} else if (noExtra(p, reply, "Err - usage: ratelimit advert <hours>")) {
			filter.setAdvertRatelimit((uint16_t)v);
			replyf(reply, "OK - advert ratelimit %ldh", v);
		}
	} else if (strcmp(sub, "clear") == 0) {
		if (!noExtra(p, reply, "Err - usage: ratelimit clear")) return;
		filter.clearAdvertCache();
		replys(reply, "OK - advert cache cleared");
	} else {
		replys(reply, "Err - usage: ratelimit [advert <hours>|clear]");
	}
}

static void cmdStatsOrReset(PacketFilter &filter, char *p, char *reply)
{
	char *sub = nextToken(&p);
	if (sub == NULL) {
		cmdStats(filter, reply);
	} else if (strcmp(sub, "reset") == 0) {
		if (!noExtra(p, reply, "Err - usage: stats [reset]")) return;
		filter.resetStats();
		replys(reply, "OK - filter stats reset");
	} else {
		replys(reply, "Err - usage: stats [reset]");
	}
}

static void cmdDeadPair(PacketFilter &filter, char *p, char *reply, uint64_t now_ms)
{
	static const char usage[] = "Err - usage: deadpair [on|off|status|clear]";
	char *sub = nextToken(&p);
	if (!noExtra(p, reply, usage)) return;
	if (sub == NULL || strcmp(sub, "status") == 0) {
		const DeadPairs &dp = filter.deadPairs(now_ms);
		replyf(reply, "%s; pairs %d/%d; dead %d; refused req %lu anon %lu; probes %lu; timed out %lu",
		       dp.isEnabled() ? "on" : "off", dp.numUsed(), DeadPairs::SLOTS, dp.numDead(),
		       (unsigned long)dp.refusedReq(), (unsigned long)dp.refusedAnon(), (unsigned long)dp.probes(),
		       (unsigned long)dp.timedOut());
	} else if (strcmp(sub, "on") == 0 || strcmp(sub, "off") == 0) {
		filter.setDeadPairEnabled(strcmp(sub, "on") == 0);
		filter.resumeDeadPairs(now_ms);
		replyf(reply, "OK - deadpair %s", sub);
	} else if (strcmp(sub, "clear") == 0) {
		filter.clearDeadPairs();
		replys(reply, "OK - deadpair cleared");
	} else {
		replys(reply, usage);
	}
}

#if FILTER_SPAM
static void cmdSpam(PacketFilter &filter, char *p, char *reply, uint64_t now_ms)
{
	static const char usage[] = "Err - usage: spam [off|shadow|drop|threshold <1..100>|reset]";
	static const char *const MODES[] = { "off", "shadow", "drop" };   /* by SpamScorer::Mode */
	const uint32_t now_s = (uint32_t)(now_ms / 1000u);
	char *sub = nextToken(&p);
	if (sub == NULL) {
		const SpamScorer &spam = filter.spam();
		ReplyBuf buf(reply, FILTER_CLI_REPLY_MAX);
		buf.add("spam %s; threshold %u; scored %lu; flagged %lu; dropped %lu", MODES[spam.mode()],
			(unsigned)spam.threshold(), (unsigned long)spam.scored(), (unsigned long)spam.flagged(),
			(unsigned long)spam.dropped());
		if (spam.mode() == SpamScorer::MODE_OFF) return;
		const unsigned long left_s = spam.warmRemainingSeconds(now_s);
		if (left_s > 0) buf.add("; warming up %luh", (left_s + 3599) / 3600);
		else buf.str("; warmed up");
		return;
	}
	if (strcmp(sub, "threshold") == 0) {
		long v;
		if (!parseIntRange(nextToken(&p), 1, 100, &v)) {
			replys(reply, "Err - threshold must be 1..100");
		} else if (noExtra(p, reply, usage)) {
			filter.setSpamThreshold((uint8_t)v);
			replyf(reply, "OK - spam threshold %ld", v);
		}
		return;
	}
	if (!noExtra(p, reply, usage)) return;
	if (strcmp(sub, "reset") == 0) {
		filter.resetSpamCounters();
		replys(reply, "OK - spam counters reset");
		return;
	}
	for (uint8_t mode = 0; mode < sizeof(MODES) / sizeof(MODES[0]); mode++) {
		if (strcmp(sub, MODES[mode]) != 0) continue;
		filter.setSpamMode(mode, now_s);
		replyf(reply, "OK - spam %s", sub);
		return;
	}
	replys(reply, usage);
}
#else
static void cmdSpam(PacketFilter &, char *, char *reply, uint64_t)
{
	replys(reply, "Err - no spam scorer in this build");
}
#endif

/* The whole filter. What was learned before it was off ages by that time, and the scorer starts afresh. */
static void switchFilter(PacketFilter &filter, bool on, uint64_t now_ms)
{
	const bool switched_on = on && !filter.isEnabled();
	filter.setEnabled(on);
	filter.resumeDeadPairs(now_ms);
	if (switched_on) filter.restartSpamScorer((uint32_t)(now_ms / 1000u));
}

static OUT_OF_LINE void cmdEnable(PacketFilter &filter, char *p, bool on, char *reply, uint64_t now_ms)
{
	static const char usage[] = "Err - usage: enable <idx>|all, disable <idx>";
	const char *which = nextToken(&p);
	int idx = 0;
	if (which != NULL && strcmp(which, "all") == 0) {
		if (!on) {
			replys(reply, usage);
		} else if (noExtra(p, reply, usage)) {
			filter.enableAllRules();
			switchFilter(filter, true, now_ms);
			replys(reply, "OK - all rules enabled");
		}
		return;
	}
	if (!ruleIndex(filter, which, &idx, reply)) return;
	if (!noExtra(p, reply, usage)) return;
	FilterRule r = filter.rule(idx);
	r.enabled = on;
	if (!filter.updateRule(idx, r)) {
		replys(reply, "Err - invalid rule");
		return;
	}
	replyf(reply, "OK - rule %d %s", idx, on ? "enabled" : "disabled");
}

static bool quotesBalanced(const char *s)
{
	int n = 0;
	for (; *s; s++) {
		if (*s == '"') n++;
	}
	return (n % 2) == 0;
}

const char *filterCliArgs(const char *line)
{
	static const char *const WORDS[] = { FILTER_CLI_WORD, FILTER_CLI_OLD_WORD };
	for (const char *word : WORDS) {
		const size_t len = strlen(word);
		if (strncmp(line, word, len) != 0 || (line[len] != ' ' && line[len] != 0)) continue;
		line += len;
		while (*line == ' ') line++;
		return line;
	}
	return NULL;
}

/* A command with unbalanced quotes or too long for the tokenizer's copy is refused before anything
 * changes. */
void filterCli(PacketFilter &filter, FilterRegionResolver &regions, const char *args, char *reply, uint64_t now_ms)
{
	if (!quotesBalanced(args)) {
		replys(reply, "Err - unbalanced quotes");
		return;
	}
	const size_t len = strlen(args);
	if (len >= CMD_BUF_LEN) {
		replys(reply, "Err - command too long");
		return;
	}
	char scratch[CMD_BUF_LEN];
	memcpy(scratch, args, len + 1);
	char *p = scratch;
	char *cmd = nextToken(&p);
	int idx = 0;

	filter.deadPairs(now_ms);   /* pairs that timed out go before a switch or a counter changes */

	if (cmd == NULL) {
		cmdStatus(filter, reply, now_ms);
	} else if (strcmp(cmd, "on") == 0 || strcmp(cmd, "off") == 0) {
		const bool on = strcmp(cmd, "on") == 0;
		if (!noExtra(p, reply, on ? "Err - usage: on" : "Err - usage: off")) return;
		switchFilter(filter, on, now_ms);
		replys(reply, on ? "OK - filter on" : "OK - filter off");
	} else if (strcmp(cmd, "chan") == 0) {
		cmdChan(filter, p, reply);
	} else if (strcmp(cmd, "add") == 0) {
		cmdAdd(filter, regions, p, reply);
	} else if (strcmp(cmd, "insert") == 0) {
		cmdInsert(filter, regions, p, reply);
	} else if (strcmp(cmd, "replace") == 0) {
		cmdReplace(filter, regions, p, reply);
	} else if (strcmp(cmd, "list") == 0) {
		char *tok = nextToken(&p);
		long start = 0;
		if (tok != NULL && !parseIntRange(tok, 0, FILTER_MAX_RULES - 1, &start)) {
			replys(reply, "Err - usage: list [<start-idx>]");
			return;
		}
		if (!noExtra(p, reply, "Err - usage: list [<start-idx>]")) return;
		cmdList(filter, (int)start, reply);
	} else if (strcmp(cmd, "get") == 0) {
		if (!ruleIndex(filter, nextToken(&p), &idx, reply)) return;
		if (!noExtra(p, reply, "Err - usage: get <idx>")) return;
		cmdGet(filter, idx, reply);
	} else if (strcmp(cmd, "enable") == 0 || strcmp(cmd, "disable") == 0) {
		cmdEnable(filter, p, strcmp(cmd, "enable") == 0, reply, now_ms);
	} else if (strcmp(cmd, "move") == 0) {
		int to = 0;
		if (!ruleIndex(filter, nextToken(&p), &idx, reply)) return;
		if (!ruleIndex(filter, nextToken(&p), &to, reply)) return;
		if (!noExtra(p, reply, "Err - usage: move <from> <to>")) return;
		if (idx == to) {
			replys(reply, "Err - move: source and target are the same rule");
			return;
		}
		filter.moveRule(idx, to);
		replyf(reply, "OK - rule %d moved to %d", idx, to);
	} else if (strcmp(cmd, "del") == 0) {
		if (!ruleIndex(filter, nextToken(&p), &idx, reply)) return;
		if (!noExtra(p, reply, "Err - usage: del <idx>")) return;
		filter.delRule(idx);
		replyf(reply, "OK - rule %d deleted", idx);
	} else if (strcmp(cmd, "clear") == 0) {
		if (!noExtra(p, reply, "Err - usage: clear")) return;
		filter.clearRules();
		replys(reply, "OK - rules cleared (chans kept)");
	} else if (strcmp(cmd, "ratelimit") == 0) {
		cmdRatelimit(filter, p, reply, now_ms);
	} else if (strcmp(cmd, "stats") == 0) {
		cmdStatsOrReset(filter, p, reply);
	} else if (strcmp(cmd, "deadpair") == 0) {
		cmdDeadPair(filter, p, reply, now_ms);
	} else if (strcmp(cmd, "spam") == 0) {
		cmdSpam(filter, p, reply, now_ms);
	} else {
		replys(reply, USAGE);
	}
}
