/*
 * SPDX-License-Identifier: MIT
 * Fuzz harness support: an input reader, a filter state built from the input, the filter's state
 * invariants, and the save/load round trip. A failed check prints its condition and aborts, so libFuzzer
 * keeps the input.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <string>
#include <vector>

#include "AdvertLimiter.h"
#include "DeadPairs.h"
#include "FilterCli.h"
#include "FilterCodec.h"
#include "FilterPattern.h"
#include "PacketFilter.h"
#include "SpamScorer.h"

#define FUZZ_CHECK(cond) \
	do { \
		if (!(cond)) fuzz::fail(__FILE__, __LINE__, #cond); \
	} while (0)

namespace fuzz {

[[noreturn]] inline void fail(const char *file, int line, const char *what)
{
	fprintf(stderr, "invariant failed: %s:%d: %s\n", file, line, what);
	abort();
}

/* FUZZ_TRACE set in the environment: harnesses print what they run on stderr. */
inline bool trace()
{
	static const bool on = getenv("FUZZ_TRACE") != NULL;
	return on;
}

/* ---------------------------------------------------------------- private state */

/* Read access to private members for the invariants: an explicit instantiation may name them. */
template <class Tag, auto Member> struct Expose {
	friend constexpr auto get(Tag) { return Member; }
};
struct SlotsOf {
	friend constexpr auto get(SlotsOf);
};
struct LimiterOf {
	friend constexpr auto get(LimiterOf);
};
struct DeadPairsOf {
	friend constexpr auto get(DeadPairsOf);
};
struct BitsOf {
	friend constexpr auto get(BitsOf);
};
struct InsertsOf {
	friend constexpr auto get(InsertsOf);
};
struct SliceOf {
	friend constexpr auto get(SliceOf);
};
struct HeadOf {
	friend constexpr auto get(HeadOf);
};
struct LastMsOf {
	friend constexpr auto get(LastMsOf);
};
struct NextHourOf {
	friend constexpr auto get(NextHourOf);
};
struct StartedOf {
	friend constexpr auto get(StartedOf);
};
template struct Expose<SlotsOf, &PacketFilter::_rules>;
template struct Expose<LimiterOf, &PacketFilter::_limiter>;
template struct Expose<DeadPairsOf, &PacketFilter::_dead_pairs>;
template struct Expose<BitsOf, &AdvertLimiter::_bits>;
template struct Expose<InsertsOf, &AdvertLimiter::_inserts>;
template struct Expose<SliceOf, &AdvertLimiter::_slice>;
template struct Expose<HeadOf, &AdvertLimiter::_head>;
template struct Expose<LastMsOf, &DeadPairs::_last_ms>;
template struct Expose<NextHourOf, &DeadPairs::_next_hour_ms>;
template struct Expose<StartedOf, &DeadPairs::_clock_started>;
#if FILTER_SPAM
struct HistoryOf {
	friend constexpr auto get(HistoryOf);
};
template struct Expose<HistoryOf, &SpamScorer::_h>;
#endif

/* ---------------------------------------------------------------- input */

/* Consumes the input from the front; a read past the end gives zeros. */
class Input {
public:
	Input(const uint8_t *data, size_t size) : _p(data), _end(data + size) {}

	size_t left() const { return (size_t)(_end - _p); }
	bool empty() const { return _p >= _end; }

	uint8_t u8() { return _p < _end ? *_p++ : 0; }

	uint16_t u16()
	{
		const uint16_t lo = u8();
		return (uint16_t)(lo | (uint16_t)(u8() << 8));
	}

	uint32_t u32()
	{
		const uint32_t lo = u16();
		return lo | ((uint32_t)u16() << 16);
	}

	std::vector<uint8_t> bytes(size_t n)
	{
		if (n > left()) n = left();
		std::vector<uint8_t> v(_p, _p + n);
		_p += n;
		return v;
	}

	/* A u8 length, then that many bytes. */
	std::vector<uint8_t> blob() { return bytes(u8()); }

	/* Bytes up to the next `sep` (consumed) or the end. */
	std::string line(uint8_t sep)
	{
		const uint8_t *e = left() ? (const uint8_t *)memchr(_p, sep, left()) : NULL;
		const uint8_t *stop = e ? e : _end;
		std::string s((const char *)_p, (size_t)(stop - _p));
		_p = e ? e + 1 : _end;
		return s;
	}

	std::vector<uint8_t> rest() { return bytes(left()); }

private:
	const uint8_t *_p;
	const uint8_t *_end;
};

/* ---------------------------------------------------------------- streams */

class VecReader final : public FilterReader {
public:
	/* The data ends after `limit` bytes. */
	VecReader(const std::vector<uint8_t> &data, size_t limit = SIZE_MAX) : _data(data), _limit(limit) {}

	size_t read(uint8_t *buf, size_t len) override
	{
		const size_t end = _data.size() < _limit ? _data.size() : _limit;
		const size_t n = _pos >= end ? 0 : (end - _pos < len ? end - _pos : len);
		if (n) memcpy(buf, _data.data() + _pos, n);
		_pos += n;
		return n;
	}

private:
	const std::vector<uint8_t> &_data;
	size_t _limit;
	size_t _pos = 0;
};

class VecWriter final : public FilterWriter {
public:
	std::vector<uint8_t> bytes;

	bool write(const uint8_t *buf, size_t len) override
	{
		bytes.insert(bytes.end(), buf, buf + len);
		return true;
	}
};

inline std::vector<uint8_t> saveBytes(const PacketFilter &f)
{
	VecWriter w;
	FUZZ_CHECK(f.save(w));
	return w.bytes;
}

inline FilterLoadResult loadBytes(PacketFilter &f, const std::vector<uint8_t> &bytes, size_t limit = SIZE_MAX)
{
	VecReader r(bytes, limit);
	return f.load(r);
}

/* ---------------------------------------------------------------- regions */

/* RegionMap::findByNamePrefix() over a name list: one leading '#' ignored on both sides, an exact name
 * wins, else the last name `typed` is a prefix of. */
class Regions final : public FilterRegionResolver {
public:
	std::vector<std::string> names;

	void reset()
	{
		names = { "eu", "#uk", "europe", "#nl-north", "region-name-of-thirty-chars-xx" };
	}

	/* helpers/RegionMap.cpp is_name_char(), length 1..30. */
	void addFromInput(const std::vector<uint8_t> &raw)
	{
		std::string n;
		for (uint8_t c : raw) {
			if (c == '-' || c == '$' || c == '#' || (c >= '0' && c <= '9') || c >= 'A') n += (char)c;
		}
		if (!n.empty() && n.size() <= 30) names.push_back(n);
	}

	const char *resolveRegion(const char *typed) override
	{
		if (*typed == '#') typed++;
		const char *partial = NULL;
		const size_t n = strlen(typed);
		for (const std::string &s : names) {
			const char *name = s.c_str();
			if (*name == '#') name++;
			if (strcmp(typed, name) == 0) return s.c_str();
			if (strncmp(typed, name, n) == 0) partial = s.c_str();
		}
		return partial;
	}
};

/* ---------------------------------------------------------------- starting state */

/* Offsets in the version 7 rule payload and channel record (FilterCodec.cpp). */
enum : size_t {
	RP_ENABLED = 0, RP_ACTION = 1, RP_TYPE_LO = 2, RP_ROUTE = 3, RP_HOPS_FLAGS = 8, RP_LEN_FLAGS = 14,
	RP_SNR_FLAGS = 20, RP_PATH_LEN = 38, RP_PATH_COUNT = 42, RP_PATH_POS = 43, RP_HSIZE = 44,
	RP_CHAN_FLAGS = 53, RP_SENDER = 54, RP_TEXT = 86, RP_REGIONS = 150, RP_PROB = 182, RP_TYPE_HI = 186,
	RP_RESERVED = 187, CR_NAME = 0, CR_SECRET_LEN = 48,
};

/* Make a rule payload pass filterRuleValid(). */
inline void fixRulePayload(uint8_t *p)
{
	p[RP_ENABLED] &= 1;
	p[RP_ACTION] = (p[RP_ACTION] & 1) ? FILTER_ACT_FORWARD : FILTER_ACT_DROP;
	const uint16_t type = (uint16_t)((p[RP_TYPE_LO] | (p[RP_TYPE_HI] << 8)) & FILTER_TYPE_MASK_ALL);
	p[RP_TYPE_LO] = (uint8_t)type;
	p[RP_TYPE_HI] = (uint8_t)(type >> 8);
	p[RP_ROUTE] &= FILTER_ROUTE_FLOOD | FILTER_ROUTE_DIRECT;
	p[RP_HOPS_FLAGS] &= 0x1f;
	p[RP_LEN_FLAGS] &= 0x1f;
	p[RP_SNR_FLAGS] &= 0x1f;
	p[RP_PATH_COUNT] %= FILTER_PATH_SLOTS + 1;
	p[RP_PATH_POS] &= FILTER_PATH_FIRST | FILTER_PATH_LAST;
	for (int i = 0; i < p[RP_PATH_COUNT]; i++) {
		p[RP_PATH_LEN + i] = (uint8_t)(1 + p[RP_PATH_LEN + i] % FILTER_PATH_ENTRY_LEN);
	}
	p[RP_HSIZE] &= 0x0f;
	p[RP_CHAN_FLAGS] &= FILTER_CHANFLG_MASK_SET | FILTER_CHANFLG_HASH_SET;
	p[RP_SENDER + FILTER_SENDER_LEN - 1] = 0;
	p[RP_TEXT + FILTER_TEXT_LEN - 1] = 0;
	p[RP_REGIONS + FILTER_REGIONS_LEN - 1] = 0;
	p[RP_PROB] %= 101;
	p[RP_RESERVED] = 0;
}

/* Make a channel record pass filterDecodeChannel(). */
inline void fixChannelRecord(uint8_t *c)
{
	if (c[CR_NAME] == 0) c[CR_NAME] = 'c';
	c[CR_NAME + FILTER_CHAN_NAME_LEN - 1] = 0;
	c[CR_SECRET_LEN] = (c[CR_SECRET_LEN] & 1) ? 32 : 16;
}

/* Append an extension block with this body to a file. */
inline void addExtension(std::vector<uint8_t> &file, const std::vector<uint8_t> &body)
{
	std::vector<uint8_t> block(FILTER_EXT_HEADER_BYTES);
	filterEncodeExtHeader((uint16_t)body.size(), block.data());
	block.insert(block.end(), body.begin(), body.end());
	const uint16_t crc = filterCrc16(block.data(), block.size());
	block.push_back((uint8_t)crc);
	block.push_back((uint8_t)(crc >> 8));
	file.insert(file.end(), block.begin(), block.end());
}

/* Where the extension block of a file starts, by the counts in its header; past the end when it is cut short. */
inline size_t extensionAt(const std::vector<uint8_t> &file)
{
	if (file.size() < FILTER_FILE_HEADER_BYTES) return SIZE_MAX;
	return FILTER_FILE_HEADER_BYTES + (size_t)file[2] * FILTER_RULE_RECORD_BYTES +
	       (size_t)file[3] * FILTER_CHANNEL_RECORD_BYTES;
}

/* Give every whole rule record its CRC, and the extension block its length and CRC. */
inline void fixChecksums(std::vector<uint8_t> &file)
{
	if (file.size() < FILTER_FILE_HEADER_BYTES) return;
	for (size_t i = 0; i < file[2]; i++) {
		const size_t at = FILTER_FILE_HEADER_BYTES + i * FILTER_RULE_RECORD_BYTES;
		if (at + FILTER_RULE_RECORD_BYTES > file.size()) return;
		const uint16_t crc = filterCrc16(&file[at], FILTER_RULE_PAYLOAD_BYTES);
		file[at + FILTER_RULE_PAYLOAD_BYTES] = (uint8_t)crc;
		file[at + FILTER_RULE_PAYLOAD_BYTES + 1] = (uint8_t)(crc >> 8);
	}
	const size_t at = extensionAt(file);
	const size_t least = FILTER_EXT_HEADER_BYTES + 2;
	if (at > file.size() || file.size() - at < least) return;
	const size_t body = file.size() - at - least;
	file[at + 5] = (uint8_t)body;
	file[at + 6] = (uint8_t)(body >> 8);
	const uint16_t crc = filterCrc16(&file[at], file.size() - at - 2);
	file[file.size() - 2] = (uint8_t)crc;
	file[file.size() - 1] = (uint8_t)(crc >> 8);
}

/*
 * Starting state from the front of the input.
 *   mode (u8): bits 0-1 kind; bit 2 records as given (no fix-ups); bit 3 switch the rules on afterwards;
 *              bits 4-6 region names that follow (u8 length, bytes), added to the defaults; bit 7 (kind 3)
 *              an extension block.
 *   kind 0: resetEmpty(). 1: resetFresh(). 2: load() of a file (u16 length, bytes).
 *   kind 3: load() of a file assembled here: flags (u8: bit 0 enabled), window hours (u16, mod 721), rule
 *           count (u8, mod 33), channel count (u8, mod 33), then 188 payload bytes per rule (CRC added here)
 *           and 50 bytes per channel, each fixed up to be valid unless bit 2 is set. With bit 7, then the
 *           body of the extension block (u8 length, bytes; its header and CRC are added here).
 * Leaves no unsaved changes.
 */
inline void buildState(Input &in, PacketFilter &f, Regions &regions)
{
	const uint8_t mode = in.u8();
	regions.reset();
	for (int i = 0; i < ((mode >> 4) & 7); i++) regions.addFromInput(in.blob());

	switch (mode & 3) {
	case 0:
		f.resetEmpty();
		break;
	case 1:
		f.resetFresh();
		break;
	case 2: {
		const std::vector<uint8_t> file = in.bytes(in.u16());
		loadBytes(f, file);
		break;
	}
	default: {
		const bool raw = (mode & 4) != 0;
		std::vector<uint8_t> file;
		FilterFileHeader h;
		h.enabled = in.u8() & 1;
		h.ratelimit_hours = (uint16_t)(in.u16() % (FILTER_ADVERT_HOURS_MAX + 1));
		h.num_rules = (uint8_t)(in.u8() % 33);
		h.num_channels = (uint8_t)(in.u8() % 33);
		uint8_t hdr[FILTER_FILE_HEADER_BYTES];
		filterEncodeHeader(h, hdr);
		file.insert(file.end(), hdr, hdr + sizeof(hdr));
		for (int i = 0; i < h.num_rules; i++) {
			uint8_t rec[FILTER_RULE_RECORD_BYTES] = { 0 };
			const std::vector<uint8_t> b = in.bytes(FILTER_RULE_PAYLOAD_BYTES);
			if (!b.empty()) memcpy(rec, b.data(), b.size());
			if (!raw) fixRulePayload(rec);
			const uint16_t crc = filterCrc16(rec, FILTER_RULE_PAYLOAD_BYTES);
			rec[FILTER_RULE_PAYLOAD_BYTES] = (uint8_t)crc;
			rec[FILTER_RULE_PAYLOAD_BYTES + 1] = (uint8_t)(crc >> 8);
			file.insert(file.end(), rec, rec + sizeof(rec));
		}
		for (int i = 0; i < h.num_channels; i++) {
			uint8_t rec[FILTER_CHANNEL_RECORD_BYTES] = { 0 };
			const std::vector<uint8_t> b = in.bytes(FILTER_CHANNEL_RECORD_BYTES);
			if (!b.empty()) memcpy(rec, b.data(), b.size());
			if (!raw) fixChannelRecord(rec);
			file.insert(file.end(), rec, rec + sizeof(rec));
		}
		if (mode & 0x80) addExtension(file, in.blob());
		loadBytes(f, file);
		break;
	}
	}
	if (mode & 8) f.setEnabled(true);
	f.takeEdited();
	f.markSaved();
}

/* ---------------------------------------------------------------- invariants */

inline bool sameInterval(const FilterInterval &a, const FilterInterval &b)
{
	return a.lo == b.lo && a.hi == b.hi && a.flags == b.flags;
}

/* The conditions that only the extension block holds. */
inline bool sameExtension(const FilterRule &a, const FilterRule &b)
{
	return a.src_count == b.src_count && memcmp(a.src, b.src, sizeof(a.src)) == 0 && sameInterval(a.rssi, b.rssi);
}

/* Every persisted byte of a rule but its enabled flag. */
inline bool sameConfig(const FilterRule &a, const FilterRule &b)
{
	uint8_t pa[FILTER_RULE_PAYLOAD_BYTES], pb[FILTER_RULE_PAYLOAD_BYTES];
	filterEncodeRulePayload(a, pa);
	filterEncodeRulePayload(b, pb);
	return memcmp(pa + 1, pb + 1, sizeof(pa) - 1) == 0 && sameExtension(a, b);
}

/* What must hold of the state after any sequence of calls. */
inline bool advertSliceFull(const PacketFilter &f)
{
	const AdvertLimiter &lim = f.*get(LimiterOf());
	return (lim.*get(InsertsOf()))[lim.*get(HeadOf())] >= FILTER_ADVERT_BUCKET_ORIGINS;
}

/* Nothing here acts on a packet that checkPacket() sees, or counts its airtime: the rules, the window, and the scorer
 * are off. The dead pairs may still be on. */
inline bool idle(const PacketFilter &f)
{
	return !f.isEnabled() && f.advertRatelimit() == 0 && !(FILTER_SPAM && f.spamMode() != SpamScorer::MODE_OFF);
}

/* refused_idle: the dead pairs have refused a request while idle(), which counts as saved and not as evaluated. */
inline void checkState(const PacketFilter &f, bool refused_idle = false)
{
	FUZZ_CHECK(f.numRules() >= 0 && f.numRules() <= FILTER_MAX_RULES);
	FUZZ_CHECK(f.numChannels() >= 0 && f.numChannels() <= FILTER_MAX_CHANNELS);
	FUZZ_CHECK(f.advertRatelimit() <= FILTER_ADVERT_HOURS_MAX);

	const uint32_t stored = f.numChannels() >= 32 ? 0xFFFFFFFFu : (1u << f.numChannels()) - 1;
	const auto &slots = f.*get(SlotsOf());
	uint64_t rule_air = 0;
	for (int i = 0; i < f.numRules(); i++) {
		const FilterRule &r = f.rule(i);
		FUZZ_CHECK(filterRuleValid(r));
		/* a chan= mask names stored channels only */
		FUZZ_CHECK((r.chan_mask & ~stored) == 0);
		/* the prob= salt is refreshed on every change */
		FUZZ_CHECK(slots[i].digest == filterRuleDigest(r));
		rule_air += f.ruleStats(i).air_ms;
	}
	for (int i = 0; i < f.numChannels(); i++) {
		const FilterChannel &c = f.channel(i);
		FUZZ_CHECK(c.name[0] != 0);
		FUZZ_CHECK(memchr(c.name, 0, sizeof(c.name)) != NULL);
		FUZZ_CHECK(c.secret_len == 16 || c.secret_len == 32);
	}
	/* every saved millisecond was also evaluated, and every rule's drops are in the total */
	if (!refused_idle) {
		FUZZ_CHECK(f.airSavedMs() <= f.airEvaluatedMs());
		FUZZ_CHECK(f.airSavedPercent() <= 100);
	}
	FUZZ_CHECK(rule_air <= f.airSavedMs());

	/* a window of 0 holds no origins, and no slice more than its limit */
	const AdvertLimiter &lim = f.*get(LimiterOf());
	const auto &inserts = lim.*get(InsertsOf());
	FUZZ_CHECK(lim.*get(HeadOf()) < FILTER_ADVERT_BUCKETS);
	for (int b = 0; b < FILTER_ADVERT_BUCKETS; b++) {
		FUZZ_CHECK(inserts[b] <= (lim.hours() != 0 ? FILTER_ADVERT_BUCKET_ORIGINS : 0));
	}

	/* one slot per pair, a dead one has the unanswered requests for it, and none is kept past its time */
	const DeadPairs &dp = f.*get(DeadPairsOf());
	const uint16_t last_min = (uint16_t)(dp.*get(LastMsOf()) / 60000u);
	for (int i = 0; i < DeadPairs::SLOTS; i++) {
		const DeadPairs::Slot &s = dp.slot(i);
		if (!(s.flags & DeadPairs::F_USED)) {
			FUZZ_CHECK(s.flags == 0);
			continue;
		}
		FUZZ_CHECK(s.streak <= DeadPairs::STREAK_MAX);
		if (s.flags & DeadPairs::F_DEAD) {
			FUZZ_CHECK(s.streak >= DeadPairs::DEAD_AFTER && (s.flags & DeadPairs::F_SPAN));
		}
		FUZZ_CHECK((uint16_t)(last_min - s.t_use) < DeadPairs::TIMEOUT_MIN + 60);
		for (int j = 0; j < i; j++) {
			const DeadPairs::Slot &o = dp.slot(j);
			if (!(o.flags & DeadPairs::F_USED) || ((o.flags ^ s.flags) & DeadPairs::F_ANON)) continue;
			FUZZ_CHECK(o.dst != s.dst || memcmp(o.key, s.key, sizeof(s.key)) != 0);
		}
	}

	FUZZ_CHECK(f.spamMode() <= SpamScorer::MODE_DROP);
	FUZZ_CHECK(f.spamThreshold() >= 1 && f.spamThreshold() <= 100);
#if FILTER_SPAM
	FUZZ_CHECK(f.spam().flagged() <= f.spam().scored());
	FUZZ_CHECK(f.spam().dropped() <= f.spam().flagged());
#endif
}

/* The size of the saved file, counted from the format's description (FilterCodec.h). */
inline size_t savedSize(const PacketFilter &f)
{
	size_t body = f.deadPairEnabled() ? 3 : 0;
	if (f.spamMode() != SpamScorer::MODE_OFF || f.spamThreshold() != SpamScorer::DEFAULT_THRESHOLD) body += 4;
	for (int i = 0; i < f.numRules(); i++) {
		const FilterRule &r = f.rule(i);
		if (r.src_count == 0 && r.rssi.flags == 0) continue;
		body += 4 + (r.src_count ? 2 + (size_t)r.src_count : 0) + (r.rssi.flags ? 7 : 0);
	}
	return FILTER_FILE_HEADER_BYTES + (size_t)f.numRules() * FILTER_RULE_RECORD_BYTES +
	       (size_t)f.numChannels() * FILTER_CHANNEL_RECORD_BYTES +
	       (body ? FILTER_EXT_HEADER_BYTES + body + 2 : 0);
}

/* save(), then load() into a second filter: the file loads whole, holds everything that is persisted, and saves
 * to the same bytes. A rule with src= or rssi= is disabled in its own record. */
inline void checkRoundTrip(const PacketFilter &f)
{
	static PacketFilter g;
	const std::vector<uint8_t> a = saveBytes(f);
	FUZZ_CHECK(a.size() == savedSize(f));
	FUZZ_CHECK(loadBytes(g, a) == FilterLoadResult::Loaded);
	FUZZ_CHECK(saveBytes(g) == a);
	FUZZ_CHECK(g.isEnabled() == f.isEnabled());
	FUZZ_CHECK(g.advertRatelimit() == f.advertRatelimit());
	FUZZ_CHECK(g.deadPairEnabled() == f.deadPairEnabled());
	FUZZ_CHECK(g.spamMode() == f.spamMode() && g.spamThreshold() == f.spamThreshold());
	FUZZ_CHECK(g.numRules() == f.numRules() && g.numChannels() == f.numChannels());
	for (int i = 0; i < f.numRules(); i++) {
		const FilterRule &r = f.rule(i);
		FUZZ_CHECK(g.rule(i).enabled == r.enabled && sameConfig(g.rule(i), r));
		const uint8_t recorded = a[FILTER_FILE_HEADER_BYTES + (size_t)i * FILTER_RULE_RECORD_BYTES];
		FUZZ_CHECK(recorded == (r.enabled && r.src_count == 0 && r.rssi.flags == 0 ? 1 : 0));
	}
	FUZZ_CHECK(!g.isDirty());
	FUZZ_CHECK(!g.takeEdited());
}

/* ---------------------------------------------------------------- the extension block, read a second time */

/* What a file's extension block says, read here from the description in FilterCodec.h. */
struct Extension {
	bool present = false;   /* bytes follow the channel records */
	bool sound = false;     /* they are one block: magic, version, length, whole fields, CRC, nothing after */
	bool dead_pairs = false;
	uint8_t spam_mode = SpamScorer::MODE_OFF;
	uint8_t spam_threshold = SpamScorer::DEFAULT_THRESHOLD;
	struct Named {
		int times = 0;
		bool understood = true;   /* named once, with one or more conditions, all known and well-formed */
		bool enabled = false;
		FilterRule cond = {};     /* src and rssi only */
	} rules[256];
};

inline Extension readExtension(const std::vector<uint8_t> &file)
{
	Extension x;
	const size_t at = extensionAt(file);
	if (at >= file.size()) return x;
	x.present = true;
	const uint8_t *p = &file[at];
	const size_t size = file.size() - at;
	if (size < 9 || memcmp(p, "JFX\x1A\x01", 5) != 0) return x;
	const size_t body = (size_t)p[5] | ((size_t)p[6] << 8);
	if (size != 7 + body + 2) return x;
	const uint16_t crc = filterCrc16(p, 7 + body);
	if (p[7 + body] != (uint8_t)crc || p[8 + body] != (uint8_t)(crc >> 8)) return x;

	Extension y;
	y.present = true;
	for (size_t i = 0; i < body;) {
		if (body - i < 2 || p[7 + i + 1] > body - i - 2) return x;
		const uint8_t id = p[7 + i], len = p[7 + i + 1];
		const uint8_t *v = &p[7 + i + 2];
		i += 2 + (size_t)len;
		if (id == 1 && len == 1) y.dead_pairs = v[0] == 1;
		if (id == 2 && len == 2) {
			if (v[0] <= 2) y.spam_mode = v[0];
			if (v[1] >= 1 && v[1] <= 100) y.spam_threshold = v[1];
		}
		if (id != 3 || len < 1) continue;
		Extension::Named &n = y.rules[v[0]];
		if (n.times++ > 0 || len < 2 || v[1] > 1) {
			n.understood = false;
			continue;
		}
		n.enabled = v[1] == 1;
		if (len == 2) n.understood = false;
		for (size_t j = 2; j < len;) {
			const uint8_t *c = &v[j + 2];
			if (len - j < 2 || v[j + 1] > len - j - 2) {
				n.understood = false;
				break;
			}
			const uint8_t cl = v[j + 1];
			if (v[j] == 1 && cl >= 1 && cl <= 4) {
				n.cond.src_count = cl;
				memset(n.cond.src, 0, sizeof(n.cond.src));
				memcpy(n.cond.src, c, cl);
			} else if (v[j] == 2 && cl == 5 && c[4] != 0 && c[4] <= 0x1f) {
				n.cond.rssi.lo = (uint16_t)(c[0] | (c[1] << 8));
				n.cond.rssi.hi = (uint16_t)(c[2] | (c[3] << 8));
				n.cond.rssi.flags = c[4];
			} else {
				n.understood = false;
				break;
			}
			j += 2 + (size_t)cl;
		}
	}
	y.sound = true;
	return y;
}

/*
 * What load() must leave of a version 7 file as far as the extension block decides it. A rule is enabled only with
 * every condition the file gave it: one the block names, when its field is understood and says so, with exactly
 * that field's src= and rssi=; any other, when its own record says so, with neither.
 */
inline void checkLoadedExtension(const PacketFilter &f, const std::vector<uint8_t> &file, FilterLoadResult result)
{
	const Extension x = readExtension(file);
	bool understood = !x.present || x.sound;
	for (int i = 0; i < f.numRules(); i++) {
		const FilterRule &r = f.rule(i);
		const uint8_t recorded = file[FILTER_FILE_HEADER_BYTES + (size_t)i * FILTER_RULE_RECORD_BYTES];
		const Extension::Named &n = x.rules[i];
		if (n.times == 0) {
			FUZZ_CHECK(r.enabled == (recorded == 1));
			FUZZ_CHECK(r.src_count == 0 && r.rssi.flags == 0);
			continue;
		}
		FUZZ_CHECK(r.enabled == (n.understood && n.enabled));
		if (n.understood) FUZZ_CHECK(sameExtension(r, n.cond));
		else understood = false;
	}
	FUZZ_CHECK(f.deadPairEnabled() == x.dead_pairs);
	FUZZ_CHECK(f.spamMode() == x.spam_mode);
	FUZZ_CHECK(f.spamThreshold() == x.spam_threshold);
	FUZZ_CHECK((result == FilterLoadResult::Loaded) ==
		   (f.numRules() == file[2] && f.numChannels() == file[3] && understood));
}

/* ---------------------------------------------------------------- whole state */

/* Everything the filter keeps, persisted or not, as bytes: equal fingerprints behave alike from here on. The
 * limiter's buckets are read from the one being filled on, since where the ring stands does not matter. */
inline std::vector<uint8_t> fingerprint(const PacketFilter &f)
{
	std::vector<uint8_t> out = saveBytes(f);
	auto put = [&out](const void *p, size_t n) {
		out.insert(out.end(), (const uint8_t *)p, (const uint8_t *)p + n);
	};
	const bool flags[2] = { f.isEnabled(), f.isDirty() };
	put(flags, sizeof(flags));
	const uint64_t counters[4] = { f.limiterDrops(), f.budgetAborts(), f.airSavedMs(), f.airEvaluatedMs() };
	put(counters, sizeof(counters));
	const auto &slots = f.*get(SlotsOf());
	for (int i = 0; i < f.numRules(); i++) {
		const FilterRuleStats &st = f.ruleStats(i);
		const uint64_t v[5] = { st.air_ms, st.hits, st.throttle_pass, slots[i].throttle_last_ms,
					slots[i].throttle_seen ? 1u : 0u };
		put(v, sizeof(v));
	}
	const AdvertLimiter &lim = f.*get(LimiterOf());
	const auto &bits = lim.*get(BitsOf());
	const auto &inserts = lim.*get(InsertsOf());
	const uint32_t slice = lim.*get(SliceOf());
	put(&slice, sizeof(slice));
	for (int i = 0; i < FILTER_ADVERT_BUCKETS; i++) {
		const int b = (lim.*get(HeadOf()) + i) % FILTER_ADVERT_BUCKETS;
		put(bits[b], sizeof(bits[b]));
		put(&inserts[b], sizeof(inserts[b]));
	}
	const DeadPairs &dp = f.*get(DeadPairsOf());
	for (int i = 0; i < DeadPairs::SLOTS; i++) put(&dp.slot(i), sizeof(DeadPairs::Slot));
	const uint64_t pairs[7] = { dp.*get(LastMsOf()), dp.*get(NextHourOf()), dp.*get(StartedOf()) ? 1u : 0u,
				    dp.refusedReq(), dp.refusedAnon(), dp.probes(), dp.timedOut() };
	put(pairs, sizeof(pairs));
#if FILTER_SPAM
	const uint32_t spam[3] = { f.spam().scored(), f.spam().flagged(), f.spam().dropped() };
	put(spam, sizeof(spam));
	const auto &history = f.spam().*get(HistoryOf());
	put(&history, sizeof(history));
#endif
	return out;
}

/* Copy of a byte string into an allocation of exactly its size, so ASan sees any read past it. */
class ExactBuf {
public:
	explicit ExactBuf(const std::vector<uint8_t> &v) : _n(v.size())
	{
		_p = (uint8_t *)malloc(_n ? _n : 1);
		if (_n) memcpy(_p, v.data(), _n);
	}
	~ExactBuf() { free(_p); }
	ExactBuf(const ExactBuf &) = delete;
	ExactBuf &operator=(const ExactBuf &) = delete;

	uint8_t *data() { return _p; }
	size_t size() const { return _n; }

private:
	uint8_t *_p;
	size_t _n;
};

/* One command, the text after the command word, into a reply buffer of exactly FILTER_CLI_REPLY_MAX bytes; the
 * reply must end there. Both command words must lead to the same arguments. */
inline std::string runCli(PacketFilter &f, Regions &regions, const std::string &args, uint64_t now_ms)
{
	const std::string line = "filter " + args, old = "jfilter " + args;
	const char *a = filterCliArgs(line.c_str());
	const char *b = filterCliArgs(old.c_str());
	const size_t first = args.find_first_not_of(' ');
	FUZZ_CHECK(a != NULL && b != NULL && strcmp(a, b) == 0);
	FUZZ_CHECK(first == std::string::npos ? *a == 0 : strcmp(a, args.c_str() + first) == 0);
	char *reply = (char *)malloc(FILTER_CLI_REPLY_MAX);
	memset(reply, 0xA5, FILTER_CLI_REPLY_MAX);
	filterCli(f, regions, a, reply, now_ms);
	FUZZ_CHECK(memchr(reply, 0, FILTER_CLI_REPLY_MAX) != NULL);
	std::string out(reply);
	free(reply);
	return out;
}

}
