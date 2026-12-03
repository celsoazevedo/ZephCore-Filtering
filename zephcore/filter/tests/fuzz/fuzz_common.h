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
#include "FilterCli.h"
#include "FilterCodec.h"
#include "FilterPattern.h"
#include "PacketFilter.h"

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
struct CacheOf {
	friend constexpr auto get(CacheOf);
};
struct HeadOf {
	friend constexpr auto get(HeadOf);
};
template struct Expose<SlotsOf, &PacketFilter::_rules>;
template struct Expose<LimiterOf, &PacketFilter::_limiter>;
template struct Expose<CacheOf, &AdvertLimiter::_cache>;
template struct Expose<HeadOf, &AdvertLimiter::_head>;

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

/*
 * Starting state from the front of the input.
 *   mode (u8): bits 0-1 kind; bit 2 records as given (no fix-ups); bit 3 switch the filter on afterwards;
 *              bits 4-6 region names that follow (u8 length, bytes), added to the defaults.
 *   kind 0: resetEmpty(). 1: resetFresh(). 2: load() of a file (u16 length, bytes).
 *   kind 3: load() of a file assembled here: flags (u8: bit 0 enabled), window hours (u16, mod 721), rule
 *           count (u8, mod 33), channel count (u8, mod 33), then 188 payload bytes per rule (CRC added here)
 *           and 50 bytes per channel, each fixed up to be valid unless bit 2 is set.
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
		loadBytes(f, file);
		break;
	}
	}
	if (mode & 8) f.setEnabled(true);
	f.takeEdited();
	f.markSaved();
}

/* ---------------------------------------------------------------- invariants */

/* What must hold of the state after any sequence of calls. */
inline void checkState(const PacketFilter &f)
{
	FUZZ_CHECK(f.numRules() >= 0 && f.numRules() <= FILTER_MAX_RULES);
	FUZZ_CHECK(f.numChannels() >= 0 && f.numChannels() <= FILTER_MAX_CHANNELS);
	FUZZ_CHECK(f.advertCacheCount() >= 0 && f.advertCacheCount() <= FILTER_ADVERT_CACHE_SIZE);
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
	FUZZ_CHECK(f.airSavedMs() <= f.airEvaluatedMs());
	FUZZ_CHECK(f.airSavedPercent() <= 100);
	FUZZ_CHECK(rule_air <= f.airSavedMs());
}

/* save(), then load() into a second filter: the file loads whole and saves to the same bytes. */
inline void checkRoundTrip(const PacketFilter &f)
{
	static PacketFilter g;
	const std::vector<uint8_t> a = saveBytes(f);
	FUZZ_CHECK(a.size() == FILTER_FILE_HEADER_BYTES + (size_t)f.numRules() * FILTER_RULE_RECORD_BYTES +
				       (size_t)f.numChannels() * FILTER_CHANNEL_RECORD_BYTES);
	FUZZ_CHECK(loadBytes(g, a) == FilterLoadResult::Loaded);
	FUZZ_CHECK(saveBytes(g) == a);
	FUZZ_CHECK(g.isEnabled() == f.isEnabled());
	FUZZ_CHECK(g.advertRatelimit() == f.advertRatelimit());
	FUZZ_CHECK(!g.isDirty());
	FUZZ_CHECK(!g.takeEdited());
}

/* Everything the filter keeps, persisted or not, as bytes: equal fingerprints behave alike from here on. */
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
	const auto &cache = lim.*get(CacheOf());
	const int head = lim.*get(HeadOf());
	const int count = lim.cacheCount();
	put(&count, sizeof(count));
	put(&head, sizeof(head));
	for (int i = 0; i < count; i++) {
		put(cache[i].key, sizeof(cache[i].key));
		put(&cache[i].stamp_min, sizeof(cache[i].stamp_min));
	}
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

/* One `filter` command into a reply buffer of exactly FILTER_CLI_REPLY_MAX bytes; the reply must end there. */
inline std::string runCli(PacketFilter &f, Regions &regions, const std::string &args)
{
	char *reply = (char *)malloc(FILTER_CLI_REPLY_MAX);
	memset(reply, 0xA5, FILTER_CLI_REPLY_MAX);
	filterCli(f, regions, args.c_str(), reply);
	FUZZ_CHECK(memchr(reply, 0, FILTER_CLI_REPLY_MAX) != NULL);
	std::string out(reply);
	free(reply);
	return out;
}

}
