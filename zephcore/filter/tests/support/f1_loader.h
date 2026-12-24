/*
 * SPDX-License-Identifier: MIT
 * How 1.19.1-zephcore-f1 reads and writes <base>/jfilter: its records, codec, load() and save(), copied from
 * that release (commit 55cee59f, FilterRule.h, FilterCodec.cpp and PacketFilter.cpp) into a namespace of their
 * own. The releases before it have the same codec and load(). Changed: load() fills plain arrays, its
 * capacities are members, and what it computes for evaluation (the prob= digests) is left out.
 * A record of released code: do not change it with the engine.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "FilterCodec.h"
#include "PacketFilter.h"

namespace filter_f1 {

/* Numeric predicate over hops, payload length or SNR. lo/hi are compared as int16; SNR is in
 * quarter-dB. */
struct FilterInterval {
	uint16_t lo;
	uint16_t hi;
	uint8_t  flags;
};

/* Chain of up to FILTER_PATH_SLOTS adjacent repeater-hash prefixes; count == 0 = unset. */
struct FilterPath {
	uint8_t bytes[FILTER_PATH_SLOTS][FILTER_PATH_ENTRY_LEN];
	uint8_t len[FILTER_PATH_SLOTS];   /* bytes compared per entry, 1..FILTER_PATH_ENTRY_LEN */
	uint8_t count;
	uint8_t pos;                      /* FILTER_PATH_* */
};

/* One rule's configuration: everything that is persisted. String arrays keep every byte, including
 * bytes after the NUL, because the persisted record and the prob= salt carry them. */
struct FilterRule {
	bool           enabled;
	uint8_t        action;           /* FILTER_ACT_DROP or FILTER_ACT_FORWARD */
	uint16_t       type_mask;        /* FILTER_TYPE_* */
	uint8_t        route_mask;       /* FILTER_ROUTE_* */
	FilterInterval hops;             /* flood path hash count */
	FilterInterval len;              /* payload length */
	FilterInterval snr;              /* quarter-dB */
	FilterPath     path;
	uint8_t        hash_size_mask;   /* bit n = path hash size n + 1; 0 = any */
	uint32_t       chan_mask;        /* bit n = channel store index n */
	uint8_t        chan_hash;        /* on-air channel hash, valid with FILTER_CHANFLG_HASH_SET */
	uint8_t        chan_flags;       /* FILTER_CHANFLG_* */
	char           sender[FILTER_SENDER_LEN];    /* pattern over the sender name; "" = any */
	char           text[FILTER_TEXT_LEN];        /* pattern over the message text; "" = any */
	char           regions[FILTER_REGIONS_LEN];  /* comma list of region names and/or "unscoped"; "" = any */
	uint8_t        prob;             /* percent of matches the rule decides; 0 = always */
	uint16_t       throttle;         /* seconds per within-budget pass; 0 = no limit */
};

/* One keyed channel, stored as persisted: name and secret keep every byte of their arrays. */
struct FilterChannel {
	char    name[FILTER_CHAN_NAME_LEN];       /* "Public", "#test": NUL-terminated, never empty */
	uint8_t secret[FILTER_CHAN_SECRET_LEN];   /* 16 or 32 key bytes, zero-padded when created here */
	uint8_t secret_len;                       /* 16 or 32 */
	uint8_t hash;                             /* on-air channel hash, sha256(secret)[0] when created here */
};

/* The header fields after the version byte. */
struct FilterFileHeader {
	uint8_t  enabled;
	uint8_t  num_rules;
	uint8_t  num_channels;
	uint16_t ratelimit_hours;
};

/* Rule payload offsets. These are the reference's FilterRule field offsets (offsetof on the
 * reference's struct); bytes 9, 15, 21, 45..47, 183 and 187 are its padding. */
#define R_ENABLED      0
#define R_ACTION       1
#define R_TYPE_LO      2
#define R_ROUTE        3
#define R_HOPS         4    /* lo +0, hi +2, flags +4 */
#define R_LEN          10
#define R_SNR          16
#define R_PATH_BYTES   22
#define R_PATH_LEN     38
#define R_PATH_COUNT   42
#define R_PATH_POS     43
#define R_HSIZE        44
#define R_CHAN_MASK    48
#define R_CHAN_HASH    52
#define R_CHAN_FLAGS   53
#define R_SENDER       54
#define R_TEXT         86
#define R_REGIONS      150
#define R_PROB         182
#define R_THROTTLE     184
#define R_TYPE_HI      186
#define R_RESERVED     187  /* must be zero */
#define R_CRC          188

/* Channel record offsets. */
#define C_NAME         0
#define C_SECRET       16
#define C_SECRET_LEN   48
#define C_HASH         49

inline void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

inline void put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

inline uint16_t get16(const uint8_t *p)
{
	return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

inline uint32_t get32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

inline void putInterval(uint8_t *p, const FilterInterval &iv)
{
	put16(p, iv.lo);
	put16(p + 2, iv.hi);
	p[4] = iv.flags;
}

inline void getInterval(const uint8_t *p, FilterInterval *iv)
{
	iv->lo = get16(p);
	iv->hi = get16(p + 2);
	iv->flags = p[4];
}

inline uint16_t filterCrc16(const uint8_t *data, size_t len)
{
	uint16_t crc = 0xFFFF;
	for (size_t i = 0; i < len; i++) {
		crc ^= (uint16_t)data[i] << 8;
		for (uint8_t b = 0; b < 8; b++) {
			crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
		}
	}
	return crc;
}

inline void filterEncodeHeader(const FilterFileHeader &h, uint8_t out[FILTER_FILE_HEADER_BYTES])
{
	out[0] = FILTER_FILE_VERSION;
	out[1] = h.enabled;
	out[2] = h.num_rules;
	out[3] = h.num_channels;
	out[4] = 0;
	put16(&out[5], h.ratelimit_hours);
}

inline void filterDecodeHeader(const uint8_t in[FILTER_FILE_HEADER_BYTES], FilterFileHeader *h)
{
	h->enabled = in[1];
	h->num_rules = in[2];
	h->num_channels = in[3];
	h->ratelimit_hours = get16(&in[5]);
}

inline void filterEncodeRulePayload(const FilterRule &r, uint8_t out[FILTER_RULE_PAYLOAD_BYTES])
{
	memset(out, 0, FILTER_RULE_PAYLOAD_BYTES);
	out[R_ENABLED] = r.enabled ? 1 : 0;
	out[R_ACTION] = r.action;
	out[R_TYPE_LO] = (uint8_t)r.type_mask;
	out[R_ROUTE] = r.route_mask;
	putInterval(&out[R_HOPS], r.hops);
	putInterval(&out[R_LEN], r.len);
	putInterval(&out[R_SNR], r.snr);
	memcpy(&out[R_PATH_BYTES], r.path.bytes, sizeof(r.path.bytes));
	memcpy(&out[R_PATH_LEN], r.path.len, sizeof(r.path.len));
	out[R_PATH_COUNT] = r.path.count;
	out[R_PATH_POS] = r.path.pos;
	out[R_HSIZE] = r.hash_size_mask;
	put32(&out[R_CHAN_MASK], r.chan_mask);
	out[R_CHAN_HASH] = r.chan_hash;
	out[R_CHAN_FLAGS] = r.chan_flags;
	memcpy(&out[R_SENDER], r.sender, sizeof(r.sender));
	memcpy(&out[R_TEXT], r.text, sizeof(r.text));
	memcpy(&out[R_REGIONS], r.regions, sizeof(r.regions));
	out[R_PROB] = r.prob;
	put16(&out[R_THROTTLE], r.throttle);
	out[R_TYPE_HI] = (uint8_t)(r.type_mask >> 8);
}

inline void filterEncodeRule(const FilterRule &r, uint8_t out[FILTER_RULE_RECORD_BYTES])
{
	filterEncodeRulePayload(r, out);
	put16(&out[R_CRC], filterCrc16(out, FILTER_RULE_PAYLOAD_BYTES));
}

inline bool filterRuleValid(const FilterRule &r)
{
	if (r.action != FILTER_ACT_DROP && r.action != FILTER_ACT_FORWARD) return false;
	if (r.type_mask & (uint16_t)~FILTER_TYPE_MASK_ALL) return false;
	if (r.route_mask & ~(FILTER_ROUTE_FLOOD | FILTER_ROUTE_DIRECT)) return false;

	const uint8_t iv_bits = FILTER_IV_LO_INC | FILTER_IV_HI_INC | FILTER_IV_LO_ANY | FILTER_IV_HI_ANY |
				FILTER_IV_SET;
	if ((r.hops.flags | r.len.flags | r.snr.flags) & ~iv_bits) return false;

	if (r.path.count > FILTER_PATH_SLOTS) return false;
	if (r.path.pos & ~(FILTER_PATH_FIRST | FILTER_PATH_LAST)) return false;
	for (uint8_t i = 0; i < r.path.count; i++) {
		if (r.path.len[i] == 0 || r.path.len[i] > FILTER_PATH_ENTRY_LEN) return false;
	}
	if (r.hash_size_mask & ~0x0F) return false;

	if (r.chan_flags & ~(FILTER_CHANFLG_MASK_SET | FILTER_CHANFLG_HASH_SET)) return false;

	if (memchr(r.sender, 0, sizeof(r.sender)) == NULL) return false;
	if (memchr(r.text, 0, sizeof(r.text)) == NULL) return false;
	if (memchr(r.regions, 0, sizeof(r.regions)) == NULL) return false;

	if (r.prob > 100) return false;
	return true;
}

inline bool filterDecodeRule(const uint8_t in[FILTER_RULE_RECORD_BYTES], FilterRule *r)
{
	if (in[R_ENABLED] > 1) return false;
	if (in[R_RESERVED] != 0) return false;
	if (filterCrc16(in, FILTER_RULE_PAYLOAD_BYTES) != get16(&in[R_CRC])) return false;

	r->enabled = in[R_ENABLED] != 0;
	r->action = in[R_ACTION];
	r->type_mask = (uint16_t)(in[R_TYPE_LO] | ((uint16_t)in[R_TYPE_HI] << 8));
	r->route_mask = in[R_ROUTE];
	getInterval(&in[R_HOPS], &r->hops);
	getInterval(&in[R_LEN], &r->len);
	getInterval(&in[R_SNR], &r->snr);
	memcpy(r->path.bytes, &in[R_PATH_BYTES], sizeof(r->path.bytes));
	memcpy(r->path.len, &in[R_PATH_LEN], sizeof(r->path.len));
	r->path.count = in[R_PATH_COUNT];
	r->path.pos = in[R_PATH_POS];
	r->hash_size_mask = in[R_HSIZE];
	r->chan_mask = get32(&in[R_CHAN_MASK]);
	r->chan_hash = in[R_CHAN_HASH];
	r->chan_flags = in[R_CHAN_FLAGS];
	memcpy(r->sender, &in[R_SENDER], sizeof(r->sender));
	memcpy(r->text, &in[R_TEXT], sizeof(r->text));
	memcpy(r->regions, &in[R_REGIONS], sizeof(r->regions));
	r->prob = in[R_PROB];
	r->throttle = get16(&in[R_THROTTLE]);
	return filterRuleValid(*r);
}

inline void filterEncodeChannel(const FilterChannel &c, uint8_t out[FILTER_CHANNEL_RECORD_BYTES])
{
	memcpy(&out[C_NAME], c.name, sizeof(c.name));
	memcpy(&out[C_SECRET], c.secret, sizeof(c.secret));
	out[C_SECRET_LEN] = c.secret_len;
	out[C_HASH] = c.hash;
}

inline bool filterDecodeChannel(const uint8_t in[FILTER_CHANNEL_RECORD_BYTES], FilterChannel *c)
{
	memcpy(c->name, &in[C_NAME], sizeof(c->name));
	memcpy(c->secret, &in[C_SECRET], sizeof(c->secret));
	c->secret_len = in[C_SECRET_LEN];
	c->hash = in[C_HASH];
	if (c->name[0] == 0) return false;
	if (memchr(c->name, 0, sizeof(c->name)) == NULL) return false;
	return c->secret_len == 16 || c->secret_len == 32;
}

struct Loaded {
	int max_rules = 32;
	int max_channels = 32;

	bool          _enabled = false;
	uint16_t      _hours = 0;
	int           _num_rules = 0;
	int           _num_channels = 0;
	FilterRule    _rules[32] = {};
	FilterChannel _channels[32] = {};

	FilterLoadResult load(FilterReader &in);
	bool save(FilterWriter &out) const;
};

inline FilterLoadResult Loaded::load(FilterReader &in)
{
	const int rules_cap = max_rules, channels_cap = max_channels;
	*this = Loaded();
	max_rules = rules_cap;
	max_channels = channels_cap;

	uint8_t hdr[FILTER_FILE_HEADER_BYTES];
	if (in.read(hdr, 1) != 1) return FilterLoadResult::Damaged;
	if (hdr[0] != FILTER_FILE_VERSION) return FilterLoadResult::UnknownVersion;
	if (in.read(&hdr[1], FILTER_FILE_HEADER_BYTES - 1) != FILTER_FILE_HEADER_BYTES - 1) {
		return FilterLoadResult::Damaged;
	}
	FilterFileHeader h;
	filterDecodeHeader(hdr, &h);
	if (h.enabled > 1 || h.num_rules > 32 || h.num_channels > 32 ||
	    h.ratelimit_hours > FILTER_ADVERT_HOURS_MAX) {
		return FilterLoadResult::Damaged;
	}

	/* A bad record ends the rule list; the records after it are still read so that the channel
	 * records are found at their offset. A short read leaves that offset unknown: no channels. */
	bool salvaged = false;
	bool truncated = false;
	uint8_t rec[FILTER_RULE_RECORD_BYTES];
	for (int i = 0; i < h.num_rules; i++) {   /* at most 32 records */
		if (in.read(rec, sizeof(rec)) != sizeof(rec)) {
			truncated = true;
			break;
		}
		if (salvaged) continue;
		FilterRule r;
		if (i >= max_rules || !filterDecodeRule(rec, &r)) {
			salvaged = true;
			continue;
		}
		_rules[_num_rules++] = r;
	}

	if (truncated) {
		salvaged = true;
	} else {
		uint8_t crec[FILTER_CHANNEL_RECORD_BYTES];
		for (int i = 0; i < h.num_channels; i++) {   /* at most 32 records */
			FilterChannel c;
			if (in.read(crec, sizeof(crec)) != sizeof(crec) || i >= max_channels ||
			    !filterDecodeChannel(crec, &c)) {
				salvaged = true;
				break;
			}
			_channels[_num_channels++] = c;
		}
	}

	_enabled = h.enabled != 0;
	_hours = h.ratelimit_hours;

	/* a mask bit naming a channel that was not adopted is dropped; MASK_SET with no bits matches nothing */
	const uint32_t stored = _num_channels >= 32 ? 0xFFFFFFFFu : (1u << _num_channels) - 1;
	for (int i = 0; i < _num_rules; i++) {
		_rules[i].chan_mask &= stored;
	}

	return salvaged ? FilterLoadResult::Salvaged : FilterLoadResult::Loaded;
}

inline bool Loaded::save(FilterWriter &out) const
{
	FilterFileHeader h;
	h.enabled = _enabled ? 1 : 0;
	h.num_rules = (uint8_t)_num_rules;
	h.num_channels = (uint8_t)_num_channels;
	h.ratelimit_hours = _hours;
	uint8_t hdr[FILTER_FILE_HEADER_BYTES];
	filterEncodeHeader(h, hdr);
	if (!out.write(hdr, sizeof(hdr))) return false;

	uint8_t rec[FILTER_RULE_RECORD_BYTES];
	for (int i = 0; i < _num_rules; i++) {
		filterEncodeRule(_rules[i], rec);
		if (!out.write(rec, sizeof(rec))) return false;
	}
	uint8_t crec[FILTER_CHANNEL_RECORD_BYTES];
	for (int i = 0; i < _num_channels; i++) {
		filterEncodeChannel(_channels[i], crec);
		if (!out.write(crec, sizeof(crec))) return false;
	}
	return true;
}

}

/* the codec's offsets, not for other files */
#undef R_ENABLED
#undef R_ACTION
#undef R_TYPE_LO
#undef R_ROUTE
#undef R_HOPS
#undef R_LEN
#undef R_SNR
#undef R_PATH_BYTES
#undef R_PATH_LEN
#undef R_PATH_COUNT
#undef R_PATH_POS
#undef R_HSIZE
#undef R_CHAN_MASK
#undef R_CHAN_HASH
#undef R_CHAN_FLAGS
#undef R_SENDER
#undef R_TEXT
#undef R_REGIONS
#undef R_PROB
#undef R_THROTTLE
#undef R_TYPE_HI
#undef R_RESERVED
#undef R_CRC
#undef C_NAME
#undef C_SECRET
#undef C_SECRET_LEN
#undef C_HASH
