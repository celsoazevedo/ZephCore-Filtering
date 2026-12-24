/*
 * SPDX-License-Identifier: MIT
 * FilterCodec - the packet filter's persisted byte format. See FilterCodec.h.
 * Ported from the reference's examples/simple_repeater/PacketFilter.cpp (persistence) and PersistUtil.h.
 */

#include "FilterCodec.h"

#include <string.h>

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

/* Every bit an interval's flags may carry. */
#define INTERVAL_FLAGS (FILTER_IV_LO_INC | FILTER_IV_HI_INC | FILTER_IV_LO_ANY | FILTER_IV_HI_ANY | FILTER_IV_SET)

static_assert(R_PATH_LEN == R_PATH_BYTES + sizeof(FilterPath::bytes), "path.bytes size");
static_assert(R_PATH_COUNT == R_PATH_LEN + sizeof(FilterPath::len), "path.len size");
static_assert(R_TEXT == R_SENDER + sizeof(FilterRule::sender), "sender size");
static_assert(R_REGIONS == R_TEXT + sizeof(FilterRule::text), "text size");
static_assert(R_PROB == R_REGIONS + sizeof(FilterRule::regions), "regions size");
static_assert(R_CRC == FILTER_RULE_PAYLOAD_BYTES && R_CRC + 2 == FILTER_RULE_RECORD_BYTES, "rule record size");
static_assert(C_SECRET == C_NAME + sizeof(FilterChannel::name), "channel name size");
static_assert(C_SECRET_LEN == C_SECRET + sizeof(FilterChannel::secret), "channel secret size");
static_assert(C_HASH + 1 == FILTER_CHANNEL_RECORD_BYTES, "channel record size");
static_assert(sizeof(FILTER_EXT_MAGIC) - 1 == FILTER_EXT_MAGIC_BYTES, "extension magic size");
static_assert(FILTER_EXT_RULE_BYTES == 4 + 2 + FILTER_SRC_MAX + 2 + 5, "rule field size");

static void put16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
}

static void put32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)v;
	p[1] = (uint8_t)(v >> 8);
	p[2] = (uint8_t)(v >> 16);
	p[3] = (uint8_t)(v >> 24);
}

static uint16_t get16(const uint8_t *p)
{
	return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t get32(const uint8_t *p)
{
	return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void putInterval(uint8_t *p, const FilterInterval &iv)
{
	put16(p, iv.lo);
	put16(p + 2, iv.hi);
	p[4] = iv.flags;
}

static void getInterval(const uint8_t *p, FilterInterval *iv)
{
	iv->lo = get16(p);
	iv->hi = get16(p + 2);
	iv->flags = p[4];
}

uint16_t filterCrc16(const uint8_t *data, size_t len, uint16_t crc)
{
	for (size_t i = 0; i < len; i++) {
		crc ^= (uint16_t)data[i] << 8;
		for (uint8_t b = 0; b < 8; b++) {
			crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
		}
	}
	return crc;
}

void filterEncodeHeader(const FilterFileHeader &h, uint8_t out[FILTER_FILE_HEADER_BYTES])
{
	out[0] = FILTER_FILE_VERSION;
	out[1] = h.enabled;
	out[2] = h.num_rules;
	out[3] = h.num_channels;
	out[4] = 0;
	put16(&out[5], h.ratelimit_hours);
}

void filterDecodeHeader(const uint8_t in[FILTER_FILE_HEADER_BYTES], FilterFileHeader *h)
{
	h->enabled = in[1];
	h->num_rules = in[2];
	h->num_channels = in[3];
	h->ratelimit_hours = get16(&in[5]);
}

void filterEncodeRulePayload(const FilterRule &r, uint8_t out[FILTER_RULE_PAYLOAD_BYTES])
{
	memset(out, 0, FILTER_RULE_PAYLOAD_BYTES);
	out[R_ENABLED] = r.enabled && !filterRuleIsExtended(r) ? 1 : 0;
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

void filterEncodeRule(const FilterRule &r, uint8_t out[FILTER_RULE_RECORD_BYTES])
{
	filterEncodeRulePayload(r, out);
	put16(&out[R_CRC], filterCrc16(out, FILTER_RULE_PAYLOAD_BYTES));
}

bool filterRuleValid(const FilterRule &r)
{
	if (r.action != FILTER_ACT_DROP && r.action != FILTER_ACT_FORWARD) return false;
	if (r.type_mask & (uint16_t)~FILTER_TYPE_MASK_ALL) return false;
	if (r.route_mask & ~(FILTER_ROUTE_FLOOD | FILTER_ROUTE_DIRECT)) return false;

	if ((r.hops.flags | r.len.flags | r.snr.flags | r.rssi.flags) & ~INTERVAL_FLAGS) return false;
	if (r.src_count > FILTER_SRC_MAX) return false;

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

bool filterDecodeRule(const uint8_t in[FILTER_RULE_RECORD_BYTES], FilterRule *r)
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
	r->src_count = 0;
	memset(r->src, 0, sizeof(r->src));
	memset(&r->rssi, 0, sizeof(r->rssi));
	return filterRuleValid(*r);
}

uint32_t filterRuleDigest(const FilterRule &r)
{
	uint8_t payload[FILTER_RULE_PAYLOAD_BYTES];
	filterEncodeRulePayload(r, payload);
	uint32_t h = 2166136261u;
	for (size_t i = R_ACTION; i < FILTER_RULE_PAYLOAD_BYTES; i++) {
		h ^= payload[i];
		h *= 16777619u;
	}
	return h;
}

void filterEncodeChannel(const FilterChannel &c, uint8_t out[FILTER_CHANNEL_RECORD_BYTES])
{
	memcpy(&out[C_NAME], c.name, sizeof(c.name));
	memcpy(&out[C_SECRET], c.secret, sizeof(c.secret));
	out[C_SECRET_LEN] = c.secret_len;
	out[C_HASH] = c.hash;
}

bool filterDecodeChannel(const uint8_t in[FILTER_CHANNEL_RECORD_BYTES], FilterChannel *c)
{
	memcpy(c->name, &in[C_NAME], sizeof(c->name));
	memcpy(c->secret, &in[C_SECRET], sizeof(c->secret));
	c->secret_len = in[C_SECRET_LEN];
	c->hash = in[C_HASH];
	if (c->name[0] == 0) return false;
	if (memchr(c->name, 0, sizeof(c->name)) == NULL) return false;
	return c->secret_len == 16 || c->secret_len == 32;
}

void filterEncodeExtHeader(uint16_t body_len, uint8_t out[FILTER_EXT_HEADER_BYTES])
{
	memcpy(out, FILTER_EXT_MAGIC, FILTER_EXT_MAGIC_BYTES);
	out[4] = FILTER_EXT_VERSION;
	put16(&out[5], body_len);
}

int filterDecodeExtHeader(const uint8_t in[FILTER_EXT_HEADER_BYTES])
{
	if (memcmp(in, FILTER_EXT_MAGIC, FILTER_EXT_MAGIC_BYTES) != 0 || in[4] != FILTER_EXT_VERSION) return -1;
	return get16(&in[5]);
}

size_t filterEncodeRuleExt(uint8_t idx, const FilterRule &r, uint8_t out[FILTER_EXT_RULE_BYTES])
{
	size_t n = 0;
	out[n++] = FILTER_EXT_RULE;
	n++;   /* value length, below */
	out[n++] = idx;
	out[n++] = r.enabled ? 1 : 0;
	if (r.src_count != 0) {
		out[n++] = FILTER_EXT_COND_SRC;
		out[n++] = r.src_count;
		memcpy(&out[n], r.src, r.src_count);
		n += r.src_count;
	}
	if (r.rssi.flags != 0) {
		out[n++] = FILTER_EXT_COND_RSSI;
		out[n++] = 5;
		putInterval(&out[n], r.rssi);
		n += 5;
	}
	out[1] = (uint8_t)(n - 2);
	return n;
}

bool filterDecodeRuleExt(const uint8_t *value, size_t len, FilterRule *r, bool *enabled)
{
	if (len < 1 || value[0] > 1) return false;
	for (size_t i = 1; i < len;) {
		if (len - i < 2 || value[i + 1] > len - i - 2) return false;
		const uint8_t id = value[i];
		const uint8_t n = value[i + 1];
		const uint8_t *v = &value[i + 2];
		if (id == FILTER_EXT_COND_SRC && n >= 1 && n <= FILTER_SRC_MAX) {
			r->src_count = n;
			memset(r->src, 0, sizeof(r->src));
			memcpy(r->src, v, n);
		} else if (id == FILTER_EXT_COND_RSSI && n == 5 && v[4] != 0 && !(v[4] & ~INTERVAL_FLAGS)) {
			getInterval(v, &r->rssi);
		} else {
			return false;
		}
		i += 2 + (size_t)n;
	}
	*enabled = value[0] != 0;
	return filterRuleIsExtended(*r);
}
