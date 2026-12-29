/*
 * SPDX-License-Identifier: MIT
 * PacketFilter - the repeater packet filter. See PacketFilter.h.
 * Ported from the reference's examples/simple_repeater/PacketFilter.cpp, KeyedChannel.h and the
 * parseGroupText() of CliUtil.h.
 */

#include "PacketFilter.h"

#include <math.h>
#include <string.h>
#include <mesh/Utils.h>

#include "FilterPattern.h"

/* The well-known MeshCore Public channel key. */
#define PUBLIC_PSK_HEX "8b3387e9c5cdea6ac9e5edbaa115cd72"

/* The format's limits: a header announcing more is damaged. A build with smaller capacities loads the
 * records that fit. */
#define FILE_MAX_RULES     32
#define FILE_MAX_CHANNELS  32

static_assert(sizeof(mesh::GroupChannel::secret) == FILTER_CHAN_SECRET_LEN,
	      "a stored secret is compared with and copied to mesh::GroupChannel::secret");

/* ---------------------------------------------------------------- packet hash */

/* The packet hash the reference rolls prob= on: SHA-256 over the payload type,
 * for TRACE the path length as upstream's 16-bit field (low byte, then 0), and the payload. */
class PacketFilter::HashCache {
public:
	explicit HashCache(const mesh::Packet *pkt) : _pkt(pkt), _valid(false) {}

	const uint8_t *get()
	{
		if (!_valid) {
			uint8_t head[3];
			int n = 0;
			head[n++] = _pkt->getPayloadType();
			if (head[0] == PAYLOAD_TYPE_TRACE) {
				head[n++] = _pkt->path_len;
				head[n++] = 0;
			}
			mesh::Utils::sha256(_hash, MAX_HASH_SIZE, head, n, _pkt->payload, _pkt->payload_len);
			_valid = true;
		}
		return _hash;
	}

private:
	const mesh::Packet *_pkt;
	uint8_t _hash[MAX_HASH_SIZE];
	bool _valid;
};

/* ---------------------------------------------------------------- channel keys */

static int hexNibble(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

bool filterChannelNameValid(const char *name)
{
	for (const unsigned char *c = (const unsigned char *)name; *c; c++) {
		if (*c < 0x20 || *c == 0x7f) return false;
		if (*c == ',' || *c == '=' || *c == '"') return false;
	}
	return true;
}

/* Key spec to secret (zero-padded to 32 bytes), length and on-air hash. "#name" derives the 16-byte key
 * as sha256(name)[0..15], as the companion apps do; anything else must be 32 or 64 hex digits. */
static bool parseChannelSpec(const char *spec, uint8_t secret[FILTER_CHAN_SECRET_LEN], uint8_t *len,
			     uint8_t *hash)
{
	memset(secret, 0, FILTER_CHAN_SECRET_LEN);
	if (spec[0] == '#') {
		size_t n = strlen(spec);
		if (n < 2 || n > 15 || !filterChannelNameValid(spec)) return false;
		uint8_t digest[32];
		mesh::Utils::sha256(digest, sizeof(digest), (const uint8_t *)spec, (int)n);
		memcpy(secret, digest, 16);
		mesh::Utils::sha256(hash, 1, secret, 16);
		*len = 16;
		return true;
	}
	size_t hex_len = strlen(spec);
	if (hex_len != 32 && hex_len != 64) return false;
	for (size_t i = 0; i < hex_len; i += 2) {
		int hi = hexNibble(spec[i]);
		int lo = hexNibble(spec[i + 1]);
		if (hi < 0 || lo < 0) return false;
		secret[i / 2] = (uint8_t)((hi << 4) | lo);
	}
	*len = (uint8_t)(hex_len / 2);
	mesh::Utils::sha256(hash, 1, secret, *len);
	return true;
}

/* ---------------------------------------------------------------- group text */

/* Split a decrypted group-text body (ts(4) txt_type(1) "<sender>: <text>") into sender and text, up to
 * the first NUL. The separator is the first ": ", else the first ':'; without either there is text but
 * no sender. Trailing spaces/tabs end the sender; leading whitespace is dropped from the text. */
static void parseGroupText(const uint8_t *data, size_t len, char *sender, size_t sender_sz, char *text,
			   size_t text_sz, bool *has_text, bool *has_sender)
{
	sender[0] = 0;
	text[0] = 0;
	*has_text = false;
	*has_sender = false;
	if (len < 5) return;

	const uint8_t *p = data + 5;
	const uint8_t *term = (const uint8_t *)memchr(p, 0, len - 5);
	size_t n = term != NULL ? (size_t)(term - p) : len - 5;

	const uint8_t *colon = NULL;
	for (size_t i = 0; i + 1 < n; i++) {
		if (p[i] == ':' && p[i + 1] == ' ') {
			colon = &p[i];
			break;
		}
	}
	if (colon == NULL) {
		for (size_t i = 0; i < n; i++) {
			if (p[i] == ':') {
				colon = &p[i];
				break;
			}
		}
	}

	if (colon == NULL) {
		*has_text = true;
		size_t cpy = n < text_sz - 1 ? n : text_sz - 1;
		memcpy(text, p, cpy);
		text[cpy] = 0;
		return;
	}

	size_t slen = (size_t)(colon - p);
	while (slen > 0 && (p[slen - 1] == ' ' || p[slen - 1] == '\t')) slen--;
	size_t cpy = slen < sender_sz - 1 ? slen : sender_sz - 1;
	memcpy(sender, p, cpy);
	sender[cpy] = 0;
	*has_sender = true;

	const uint8_t *tp = colon + 1;
	size_t tlen = n - (size_t)(tp - p);
	while (tlen > 0 && (*tp == ' ' || *tp == '\t' || *tp == '\r' || *tp == '\n')) {
		tp++;
		tlen--;
	}
	*has_text = true;
	cpy = tlen < text_sz - 1 ? tlen : text_sz - 1;
	memcpy(text, tp, cpy);
	text[cpy] = 0;
}

/* ---------------------------------------------------------------- matching */

/* A set interval (flags != 0) against v. */
static bool intervalMatches(const FilterInterval &iv, int32_t v)
{
	if (!(iv.flags & FILTER_IV_LO_ANY)) {
		int32_t lo = (int16_t)iv.lo;
		if (v < lo || (v == lo && !(iv.flags & FILTER_IV_LO_INC))) return false;
	}
	if (!(iv.flags & FILTER_IV_HI_ANY)) {
		int32_t hi = (int16_t)iv.hi;
		if (v > hi || (v == hi && !(iv.flags & FILTER_IV_HI_INC))) return false;
	}
	return true;
}

/* Flood relay history only: a direct path is an itinerary and a TRACE path holds SNRs. rp has at least one
 * entry, so a 0-hop path never matches. Each entry is a prefix compare of min(entry length, path hash
 * size) bytes, over at most 64 window positions of up to FILTER_PATH_SLOTS entries. */
static bool pathMatches(const FilterPath &rp, const mesh::Packet *pkt)
{
	if (!pkt->isRouteFlood()) return false;
	const uint8_t hsz = pkt->getPathHashSize();
	const uint8_t n = pkt->getPathHashCount();
	if (rp.count > n) return false;

	int start_min = 0;
	int start_max = n - rp.count;
	switch (rp.pos) {
	case FILTER_PATH_FIRST:
		start_max = 0;
		break;
	case FILTER_PATH_LAST:
		start_min = n - rp.count;
		break;
	case FILTER_PATH_FIRST | FILTER_PATH_LAST:
		if (n != rp.count) return false;
		break;
	default:
		break;
	}
	for (int w = start_min; w <= start_max; w++) {
		bool ok = true;
		for (int e = 0; e < rp.count; e++) {
			const uint8_t cmp = rp.len[e] < hsz ? rp.len[e] : hsz;
			if (memcmp(&pkt->path[(w + e) * hsz], rp.bytes[e], cmp) != 0) {
				ok = false;
				break;
			}
		}
		if (ok) return true;
	}
	return false;
}

/* Exact match of name against one comma-separated token of list. */
static bool regionListContains(const char *list, const char *name)
{
	const size_t nlen = strlen(name);
	while (*list) {
		const char *comma = strchr(list, ',');
		const size_t tlen = comma ? (size_t)(comma - list) : strlen(list);
		if (tlen == nlen && memcmp(list, name, tlen) == 0) return true;
		if (!comma) break;
		list = comma + 1;
	}
	return false;
}

/* The packet-level predicates of one rule; `type` is the payload type to judge, `rssi` NULL when the packet's
 * is not known. */
static bool ruleMatchesPacket(const FilterRule &r, const mesh::Packet *pkt, uint8_t type, const char *region,
			      const int16_t *rssi)
{
	if (r.type_mask != 0 && !(r.type_mask & (1u << type))) return false;

	if (r.route_mask != 0) {
		const uint8_t bit = pkt->isRouteFlood() ? FILTER_ROUTE_FLOOD : FILTER_ROUTE_DIRECT;
		if (!(r.route_mask & bit)) return false;
	}

	if (r.regions[0]) {
		if (region == NULL) return false;
		if (!regionListContains(r.regions, region)) return false;
	}

	if (r.hops.flags != 0) {
		if (!pkt->isRouteFlood()) return false;
		if (!intervalMatches(r.hops, pkt->getPathHashCount())) return false;
	}

	if (r.len.flags != 0 && !intervalMatches(r.len, pkt->payload_len)) return false;

	/* _snr is quarter-dB: equal to the reference's lroundf(getSNR() * 4) for every value */
	if (r.snr.flags != 0 && !intervalMatches(r.snr, pkt->_snr)) return false;

	if (r.rssi.flags != 0 && (rssi == NULL || !intervalMatches(r.rssi, *rssi))) return false;

	if (r.src_count > 0) {
		if (!(FILTER_TYPE_SRC_MASK & (1u << type)) || pkt->payload_len < 2) return false;
		if (memchr(r.src, pkt->payload[1], r.src_count) == NULL) return false;
	}

	if (r.hash_size_mask != 0 && !(r.hash_size_mask & (1u << (pkt->getPathHashSize() - 1)))) return false;

	if (r.chan_flags & FILTER_CHANFLG_HASH_SET) {
		if (type != PAYLOAD_TYPE_GRP_TXT && type != PAYLOAD_TYPE_GRP_DATA) return false;
		if (pkt->payload_len < 1 || pkt->payload[0] != r.chan_hash) return false;
	}

	if (r.path.count > 0 && !pathMatches(r.path, pkt)) return false;

	return true;
}

/* prob= roll: FNV-1a over the packet hash, salted with the rule digest. Same packet, same rule bytes,
 * same answer. */
static bool probDecides(uint8_t prob, uint32_t digest, const uint8_t *pkt_hash)
{
	uint32_t x = digest ^ 2166136261u;
	for (int i = 0; i < MAX_HASH_SIZE; i++) {
		x ^= pkt_hash[i];
		x *= 16777619u;
	}
	return (x % 100) < prob;
}

/* Gates, then commit: a failed prob roll or a within-budget throttle pass lets the packet past the rule
 * (false); otherwise the rule decides (true), its hit is counted, a drop bills airtime, and out is set to
 * its action. A within-budget pass stamps the window; an over-rate decision does not extend it. */
bool PacketFilter::decideMatch(RuleSlot &s, HashCache &hash, uint64_t now_ms, uint32_t est_air_ms, uint8_t &out)
{
	const FilterRule &r = s.rule;
	if (r.prob > 0 && r.prob < 100 && !probDecides(r.prob, s.digest, hash.get())) return false;
	if (r.throttle != 0 &&
	    !(s.throttle_seen && now_ms - s.throttle_last_ms < (uint64_t)r.throttle * 1000u)) {
		s.throttle_last_ms = now_ms;
		s.throttle_seen = true;
		s.stats.throttle_pass++;
		return false;
	}
	s.stats.hits++;
	if (r.action == FILTER_ACT_DROP) {
		s.stats.air_ms += est_air_ms;
		billSaved(est_air_ms);
	}
	out = r.action;
	return true;
}

bool PacketFilter::patternMatches(const char *pattern, const char *subject)
{
	bool aborted = false;
	if (filterPatternMatches(pattern, subject, &aborted)) return true;
	if (aborted) _budget_aborts++;
	return false;
}

/* The decrypting channel is one of the stored channels the mask names (same secret). */
bool PacketFilter::channelInMask(uint32_t mask, const mesh::GroupChannel &channel) const
{
	for (int i = 0; i < _num_channels; i++) {
		if (!(mask & (1u << i))) continue;
		if (memcmp(_channels[i].secret, channel.secret, sizeof(channel.secret)) == 0) return true;
	}
	return false;
}

/* ---------------------------------------------------------------- state */

PacketFilter::PacketFilter()
{
	resetEmpty();
}

void PacketFilter::resetEmpty()
{
	memset(_rules, 0, sizeof(_rules));
	_num_rules = 0;
	memset(_channels, 0, sizeof(_channels));
	_num_channels = 0;
	_limiter.reset();
	_dead_pairs.reset();
#if FILTER_SPAM
	_spam.resetAll();
#else
	_spam_mode = SpamScorer::MODE_OFF;
	_spam_threshold = SpamScorer::DEFAULT_THRESHOLD;
#endif
	_air_saved_ms = 0;
	_air_evaluated_ms = 0;
	_budget_aborts = 0;
	memset(&_stash, 0, sizeof(_stash));
	memset(&_rx_rssi, 0, sizeof(_rx_rssi));
	_enabled = false;
	_dirty = false;
	_edited = false;
}

void PacketFilter::resetFresh()
{
	resetEmpty();
	addChannel("Public", PUBLIC_PSK_HEX);
}

void PacketFilter::markEdited()
{
	clearContentVerdict();
	_dirty = true;
	_edited = true;
}

bool PacketFilter::takeEdited()
{
	const bool edited = _edited;
	_edited = false;
	return edited;
}

void PacketFilter::setEnabled(bool on)
{
	clearContentVerdict();
	if (_enabled != on) {
		_enabled = on;
		markEdited();
	}
}

/* ---------------------------------------------------------------- rules */

void PacketFilter::enableAllRules()
{
	for (int i = 0; i < _num_rules; i++) _rules[i].rule.enabled = true;
	markEdited();
}

int PacketFilter::addRule()
{
	if (_num_rules >= FILTER_MAX_RULES) return -1;
	RuleSlot &s = _rules[_num_rules];
	memset(&s, 0, sizeof(s));
	filterInitRule(s.rule);
	s.digest = filterRuleDigest(s.rule);
	markEdited();
	return _num_rules++;
}

bool PacketFilter::updateRule(int idx, const FilterRule &r)
{
	if (idx < 0 || idx >= _num_rules || !filterRuleValid(r)) return false;
	_rules[idx].rule = r;
	_rules[idx].digest = filterRuleDigest(r);
	markEdited();
	return true;
}

bool PacketFilter::replaceRule(int idx, const FilterRule &r)
{
	if (idx < 0 || idx >= _num_rules || !filterRuleValid(r)) return false;
	memset(&_rules[idx], 0, sizeof(RuleSlot));
	return updateRule(idx, r);
}

void PacketFilter::delRule(int idx)
{
	if (idx < 0 || idx >= _num_rules) return;
	for (int i = idx; i < _num_rules - 1; i++) _rules[i] = _rules[i + 1];
	memset(&_rules[_num_rules - 1], 0, sizeof(RuleSlot));
	_num_rules--;
	markEdited();
}

void PacketFilter::moveRule(int from, int to)
{
	if (from < 0 || from >= _num_rules || to < 0 || to >= _num_rules || from == to) return;
	const RuleSlot moving = _rules[from];
	if (from < to) {
		for (int i = from; i < to; i++) _rules[i] = _rules[i + 1];
	} else {
		for (int i = from; i > to; i--) _rules[i] = _rules[i - 1];
	}
	_rules[to] = moving;
	markEdited();
}

void PacketFilter::clearRules()
{
	memset(_rules, 0, sizeof(_rules));
	_num_rules = 0;
	markEdited();
}

/* ---------------------------------------------------------------- channels */

int PacketFilter::indexOfChannel(const char *name) const
{
	for (int i = 0; i < _num_channels; i++) {
		if (strcmp(_channels[i].name, name) == 0) return i;
	}
	return -1;
}

int PacketFilter::addChannel(const char *name, const char *psk_hex)
{
	if (_num_channels >= FILTER_MAX_CHANNELS) return -1;
	if (name[0] == 0 || strlen(name) >= FILTER_CHAN_NAME_LEN) return -1;
	if (indexOfChannel(name) >= 0) return -1;
	if (!filterChannelNameValid(name)) return -1;

	const bool derive = psk_hex == NULL || psk_hex[0] == 0;
	if (derive && name[0] != '#') return -1;

	FilterChannel c;
	memset(&c, 0, sizeof(c));
	if (!parseChannelSpec(derive ? name : psk_hex, c.secret, &c.secret_len, &c.hash)) return -1;
	memcpy(c.name, name, strlen(name));
	_channels[_num_channels] = c;
	markEdited();
	return _num_channels++;
}

void PacketFilter::delChannel(int idx)
{
	if (idx < 0 || idx >= _num_channels) return;
	for (int i = idx; i < _num_channels - 1; i++) _channels[i] = _channels[i + 1];
	memset(&_channels[_num_channels - 1], 0, sizeof(FilterChannel));
	_num_channels--;
	for (int i = 0; i < _num_rules; i++) {
		FilterRule &r = _rules[i].rule;
		const uint32_t lo = r.chan_mask & ((1u << idx) - 1);
		const uint32_t hi = (idx + 1 < FILTER_MAX_CHANNELS) ? ((r.chan_mask >> (idx + 1)) << idx) : 0;
		r.chan_mask = lo | hi;
		_rules[i].digest = filterRuleDigest(r);
	}
	markEdited();
}

bool PacketFilter::readsContent() const
{
	if (!_enabled) return false;
	if (FILTER_SPAM && spamMode() != SpamScorer::MODE_OFF) return true;
	for (int i = 0; i < _num_rules; i++) {
		const FilterRule &r = _rules[i].rule;
		if (r.enabled && (r.type_mask == 0 || (r.type_mask & (FILTER_TYPE_GRP_TXT | FILTER_TYPE_GRP_DATA)))) return true;
	}
	return false;
}

int PacketFilter::searchChannelsByHash(const uint8_t *hash, mesh::GroupChannel dest[], int max_matches) const
{
	if (!readsContent()) return 0;
	int n = 0;
	for (int i = 0; i < _num_channels && n < max_matches; i++) {
		const FilterChannel &c = _channels[i];
		if (c.hash != hash[0]) continue;
		bool offered = false;
		for (int j = 0; j < n; j++) {
			if (memcmp(dest[j].secret, c.secret, sizeof(dest[j].secret)) == 0) {
				offered = true;
				break;
			}
		}
		if (offered) continue;
		dest[n].hash[0] = c.hash;
		memcpy(dest[n].secret, c.secret, sizeof(dest[n].secret));
		n++;
	}
	return n;
}

/* ---------------------------------------------------------------- dead pairs and spam scorer */

void PacketFilter::setDeadPairEnabled(bool on)
{
	if (_dead_pairs.isEnabled() == on) return;
	_dead_pairs.setEnabled(on);
	markEdited();
}

const DeadPairs &PacketFilter::deadPairs(uint64_t now_ms)
{
	if (deadPairActive()) _dead_pairs.advance(now_ms);
	return _dead_pairs;
}

void PacketFilter::noteReply(const mesh::Packet *pkt, uint64_t now_ms)
{
	if (deadPairActive()) _dead_pairs.noteReply(pkt, now_ms);
}

bool PacketFilter::refusesRequest(const mesh::Packet *pkt, uint64_t now_ms, uint8_t self_hash, uint32_t est_air_ms)
{
	if (!deadPairActive() || !_dead_pairs.refusesRequest(pkt, now_ms, self_hash)) return false;
	billSaved(est_air_ms);
	return true;
}

#if FILTER_SPAM
uint8_t PacketFilter::spamMode() const
{
	return _spam.mode();
}

uint8_t PacketFilter::spamThreshold() const
{
	return _spam.threshold();
}

void PacketFilter::setSpamMode(uint8_t mode, uint32_t now_s)
{
	_spam.setMode(mode, now_s);
	markEdited();
}

void PacketFilter::setSpamThreshold(uint8_t threshold)
{
	_spam.setThreshold(threshold);
	markEdited();
}

void PacketFilter::restartSpamScorer(uint32_t now_s)
{
	const uint8_t mode = _spam.mode();
	_spam.setMode(SpamScorer::MODE_OFF, now_s);
	_spam.setMode(mode, now_s);
}
#else
uint8_t PacketFilter::spamMode() const
{
	return _spam_mode;
}

uint8_t PacketFilter::spamThreshold() const
{
	return _spam_threshold;
}

void PacketFilter::setSpamMode(uint8_t mode, uint32_t)
{
	_spam_mode = mode;
	markEdited();
}

void PacketFilter::setSpamThreshold(uint8_t threshold)
{
	_spam_threshold = threshold;
	markEdited();
}

void PacketFilter::restartSpamScorer(uint32_t) {}
#endif

/* ---------------------------------------------------------------- limiter and counters */

void PacketFilter::setAdvertRatelimit(uint16_t hours)
{
	_limiter.setHours(hours);
	markEdited();
}

unsigned PacketFilter::airSavedPercent() const
{
	if (_air_evaluated_ms == 0) return 0;
	return (unsigned)((_air_saved_ms * 100 + _air_evaluated_ms / 2) / _air_evaluated_ms);
}

void PacketFilter::resetStats()
{
	_limiter.resetDrops();
	_dead_pairs.resetCounters();
	_budget_aborts = 0;
	_air_saved_ms = 0;
	_air_evaluated_ms = 0;
	for (int i = 0; i < _num_rules; i++) {
		_rules[i].stats.hits = 0;
		_rules[i].stats.air_ms = 0;
		_rules[i].stats.throttle_pass = 0;
	}
}

/* ---------------------------------------------------------------- evaluation */

void PacketFilter::noteRxRssi(const mesh::Packet *pkt, float rssi_dbm)
{
	const long dbm = lroundf(rssi_dbm);
	_rx_rssi.pkt = pkt;
	_rx_rssi.dbm = (int16_t)(dbm < INT16_MIN ? INT16_MIN : dbm > INT16_MAX ? INT16_MAX : dbm);
}

/* Work per call: at most FILTER_MAX_RULES rule matches, one SHA-256 (for prob=), and one
 * advert-history test. */
uint8_t PacketFilter::checkPacket(const mesh::Packet *pkt, uint64_t now_ms, const char *region, uint32_t est_air_ms)
{
	if (!_enabled) return FILTER_ACT_ALLOW;

	const bool stashed = _stash.pkt == pkt;
	clearContentVerdict();
	if (stashed) {
		if (_stash.verdict != FILTER_ACT_DROP) billEvaluated(est_air_ms);
		return _stash.verdict;
	}

	billEvaluated(est_air_ms);
	const uint8_t type = pkt->getPayloadType();
	uint8_t action = FILTER_ACT_ALLOW;
	HashCache hash(pkt);
	for (int i = 0; i < _num_rules; i++) {
		RuleSlot &s = _rules[i];
		if (!s.rule.enabled || filterRuleIsDeferred(s.rule)) continue;
		if (!ruleMatchesPacket(s.rule, pkt, type, region, rssiOf(pkt))) continue;
		if (decideMatch(s, hash, now_ms, est_air_ms, action)) break;
	}
	if (action == FILTER_ACT_DROP) return FILTER_ACT_DROP;

	if (type == PAYLOAD_TYPE_ADVERT && pkt->isRouteFlood() && _limiter.wouldDrop(pkt, now_ms)) {
		billSaved(est_air_ms);
		return FILTER_ACT_DROP;
	}
	return action;
}

void PacketFilter::onForwardAllowed(const mesh::Packet *pkt, uint64_t now_ms)
{
	if (!_enabled) return;
	if (pkt->getPayloadType() != PAYLOAD_TYPE_ADVERT) return;
	if (!pkt->isRouteFlood()) return;
	_limiter.recordForward(pkt, now_ms);
}

/* Work per call: at most FILTER_MAX_RULES rule matches, each with a channel scan of at most
 * FILTER_MAX_CHANNELS and two pattern evaluations (bounded by FilterPattern's step budget), plus one
 * SHA-256 (for prob=) and one message for the spam scorer. */
uint8_t PacketFilter::checkContent(const mesh::Packet *pkt, uint8_t type, const mesh::GroupChannel &channel,
				   const uint8_t *data, size_t len, uint64_t now_ms, const char *region,
				   uint32_t est_air_ms)
{
	clearContentVerdict();
	if (type != PAYLOAD_TYPE_GRP_TXT && type != PAYLOAD_TYPE_GRP_DATA) return FILTER_ACT_ALLOW;
	if (!readsContent()) return FILTER_ACT_ALLOW;

	char sender[MAX_PACKET_PAYLOAD + 1];
	char text[MAX_PACKET_PAYLOAD + 1];
	bool has_text = false;
	bool has_sender = false;
	const bool parsed = type == PAYLOAD_TYPE_GRP_TXT;
	if (parsed) parseGroupText(data, len, sender, sizeof(sender), text, sizeof(text), &has_text, &has_sender);

	uint8_t verdict = FILTER_ACT_ALLOW;
	bool decided = false;
	HashCache hash(pkt);
	for (int i = 0; i < _num_rules && !decided; i++) {
		RuleSlot &s = _rules[i];
		const FilterRule &r = s.rule;
		if (!r.enabled) continue;
		if (!ruleMatchesPacket(r, pkt, type, region, rssiOf(pkt))) continue;
		if ((r.chan_flags & FILTER_CHANFLG_MASK_SET) && !channelInMask(r.chan_mask, channel)) continue;
		if (r.sender[0] && (!parsed || !has_sender || !patternMatches(r.sender, sender))) continue;
		if (r.text[0] && (!parsed || !has_text || !patternMatches(r.text, text))) continue;
		decided = decideMatch(s, hash, now_ms, est_air_ms, verdict);
	}

#if FILTER_SPAM
	/* every text feeds the scorer's history, and it decides the ones no rule did */
	if (parsed && _spam.mode() != SpamScorer::MODE_OFF) {
		const uint8_t first_hop = pkt->isRouteFlood() && pkt->getPathHashCount() > 0 ? pkt->path[0] : 0;
		const uint8_t chash = pkt->payload_len > 0 ? pkt->payload[0] : 0;
		const uint8_t score = _spam.evaluate((uint32_t)(now_ms / 1000u), first_hop, chash, sender,
						     strlen(sender), text, strlen(text));
		if (!decided && _spam.shouldDrop(score)) {
			verdict = FILTER_ACT_DROP;
			_spam.noteDropped();
			billSaved(est_air_ms);
		}
	}
#endif

	/* a content drop never reaches checkPacket(), so it is counted as evaluated here */
	if (verdict == FILTER_ACT_DROP) billEvaluated(est_air_ms);

	_stash.pkt = pkt;
	_stash.verdict = verdict;
	return verdict;
}

/* ---------------------------------------------------------------- persistence */

namespace {

/* The extension block's body: at most `left` bytes, all of them in the CRC. */
struct ExtReader {
	FilterReader &in;
	uint16_t crc;
	size_t left;

	bool read(uint8_t *buf, size_t len)
	{
		if (len > left || in.read(buf, len) != len) return false;
		crc = filterCrc16(buf, len, crc);
		left -= len;
		return true;
	}
};

struct ExtWriter {
	FilterWriter &out;
	uint16_t crc;

	bool write(const uint8_t *buf, size_t len)
	{
		crc = filterCrc16(buf, len, crc);
		return out.write(buf, len);
	}
};

}

/* The extension block, if the file has one. Nothing it says takes effect before its CRC has matched and the
 * file has ended: until then the conditions are put on rules that their records keep disabled, and they are
 * taken off again if it does not. False when there are bytes that are not a sound block, or a rule stays
 * disabled for a condition this build does not know. */
bool PacketFilter::loadExtension(FilterReader &in)
{
	uint8_t hdr[FILTER_EXT_HEADER_BYTES];
	const size_t got = in.read(hdr, sizeof(hdr));
	if (got == 0) return true;
	const int body = got == sizeof(hdr) ? filterDecodeExtHeader(hdr) : -1;
	if (body < 0) return false;

	ExtReader block = { in, filterCrc16(hdr, sizeof(hdr)), (size_t)body };
	bool dead_pairs = false;
	uint8_t spam_mode = SpamScorer::MODE_OFF;
	uint8_t spam_threshold = SpamScorer::DEFAULT_THRESHOLD;
	uint32_t named = 0;    /* bit n: a field named rule n */
	uint32_t enable = 0;   /* bit n: rule n is enabled: named once, every condition understood */
	bool known = true;
	bool sound = true;
	while (block.left > 0) {   /* at least 2 bytes a pass */
		uint8_t head[2];
		uint8_t value[FILTER_EXT_VALUE_MAX];
		if (!block.read(head, sizeof(head)) || !block.read(value, head[1])) {
			sound = false;
			break;
		}
		const uint8_t len = head[1];
		if (head[0] == FILTER_EXT_DEADPAIR && len == 1) {
			dead_pairs = value[0] == 1;
		} else if (head[0] == FILTER_EXT_SPAM && len == 2) {
			if (value[0] <= SpamScorer::MODE_DROP) spam_mode = value[0];
			if (value[1] >= 1 && value[1] <= 100) spam_threshold = value[1];
		} else if (head[0] == FILTER_EXT_RULE && len >= 1 && value[0] < _num_rules) {
			const uint32_t bit = 1u << value[0];
			bool on = false;
			if (!filterDecodeRuleExt(&value[1], len - 1u, &_rules[value[0]].rule, &on) || (named & bit)) {
				known = false;
				enable &= ~bit;
			} else if (on) {
				enable |= bit;
			}
			named |= bit;
		}
	}

	uint8_t end[3];   /* the CRC, and nothing after it */
	if (!sound || in.read(end, sizeof(end)) != 2 || (end[0] | (end[1] << 8)) != block.crc) {
		for (int i = 0; i < _num_rules; i++) {
			FilterRule &r = _rules[i].rule;
			r.src_count = 0;
			memset(r.src, 0, sizeof(r.src));
			memset(&r.rssi, 0, sizeof(r.rssi));
		}
		return false;
	}

	for (int i = 0; i < _num_rules; i++) {
		if (named & (1u << i)) _rules[i].rule.enabled = (enable & (1u << i)) != 0;
	}
	_dead_pairs.setEnabled(dead_pairs);
#if FILTER_SPAM
	_spam.setThreshold(spam_threshold);
	_spam.setMode(spam_mode, 0);
#else
	_spam_mode = spam_mode;
	_spam_threshold = spam_threshold;
#endif
	return known;
}

/* The extension block, when something in it is not at its default. */
bool PacketFilter::saveExtension(FilterWriter &out) const
{
	const bool spam = spamMode() != SpamScorer::MODE_OFF || spamThreshold() != SpamScorer::DEFAULT_THRESHOLD;
	uint8_t buf[FILTER_EXT_RULE_BYTES];
	size_t body = (deadPairEnabled() ? 3 : 0) + (spam ? 4 : 0);
	for (int i = 0; i < _num_rules; i++) {
		if (filterRuleIsExtended(_rules[i].rule)) body += filterEncodeRuleExt((uint8_t)i, _rules[i].rule, buf);
	}
	if (body == 0) return true;

	uint8_t hdr[FILTER_EXT_HEADER_BYTES];
	filterEncodeExtHeader((uint16_t)body, hdr);
	ExtWriter block = { out, 0xFFFF };
	if (!block.write(hdr, sizeof(hdr))) return false;
	if (deadPairEnabled()) {
		const uint8_t field[] = { FILTER_EXT_DEADPAIR, 1, 1 };
		if (!block.write(field, sizeof(field))) return false;
	}
	if (spam) {
		const uint8_t field[] = { FILTER_EXT_SPAM, 2, spamMode(), spamThreshold() };
		if (!block.write(field, sizeof(field))) return false;
	}
	for (int i = 0; i < _num_rules; i++) {
		if (!filterRuleIsExtended(_rules[i].rule)) continue;
		if (!block.write(buf, filterEncodeRuleExt((uint8_t)i, _rules[i].rule, buf))) return false;
	}
	const uint8_t end[2] = { (uint8_t)block.crc, (uint8_t)(block.crc >> 8) };
	return out.write(end, sizeof(end));
}

FilterLoadResult PacketFilter::load(FilterReader &in)
{
	resetEmpty();

	uint8_t hdr[FILTER_FILE_HEADER_BYTES];
	if (in.read(hdr, 1) != 1) return FilterLoadResult::Damaged;
	if (hdr[0] != FILTER_FILE_VERSION) return FilterLoadResult::UnknownVersion;
	if (in.read(&hdr[1], FILTER_FILE_HEADER_BYTES - 1) != FILTER_FILE_HEADER_BYTES - 1) {
		return FilterLoadResult::Damaged;
	}
	FilterFileHeader h;
	filterDecodeHeader(hdr, &h);
	if (h.enabled > 1 || h.num_rules > FILE_MAX_RULES || h.num_channels > FILE_MAX_CHANNELS ||
	    h.ratelimit_hours > FILTER_ADVERT_HOURS_MAX) {
		return FilterLoadResult::Damaged;
	}

	/* A bad record ends the rule list; the records after it are still read so that the channel
	 * records are found at their offset. A short read leaves that offset unknown: no channels. */
	bool salvaged = false;
	bool truncated = false;
	uint8_t rec[FILTER_RULE_RECORD_BYTES];
	for (int i = 0; i < h.num_rules; i++) {   /* at most FILE_MAX_RULES records */
		if (in.read(rec, sizeof(rec)) != sizeof(rec)) {
			truncated = true;
			break;
		}
		if (salvaged) continue;
		FilterRule r;
		if (i >= FILTER_MAX_RULES || !filterDecodeRule(rec, &r)) {
			salvaged = true;
			continue;
		}
		_rules[_num_rules++].rule = r;
	}

	/* likewise for the channels, so that the extension block is found */
	bool bad_channel = false;
	uint8_t crec[FILTER_CHANNEL_RECORD_BYTES];
	for (int i = 0; i < h.num_channels && !truncated; i++) {   /* at most FILE_MAX_CHANNELS records */
		if (in.read(crec, sizeof(crec)) != sizeof(crec)) {
			truncated = true;
			break;
		}
		if (bad_channel) continue;
		FilterChannel c;
		if (i >= FILTER_MAX_CHANNELS || !filterDecodeChannel(crec, &c)) {
			bad_channel = true;
			continue;
		}
		_channels[_num_channels++] = c;
	}

	if (truncated || !loadExtension(in) || bad_channel) salvaged = true;

	_enabled = h.enabled != 0;
	deadPairs(0);   /* starts their hours at boot */
	_limiter.setHours(h.ratelimit_hours);

	/* a mask bit naming a channel that was not adopted is dropped; MASK_SET with no bits matches nothing */
	const uint32_t stored = _num_channels >= 32 ? 0xFFFFFFFFu : (1u << _num_channels) - 1;
	for (int i = 0; i < _num_rules; i++) {
		_rules[i].rule.chan_mask &= stored;
		_rules[i].digest = filterRuleDigest(_rules[i].rule);
	}

	return salvaged ? FilterLoadResult::Salvaged : FilterLoadResult::Loaded;
}

bool PacketFilter::save(FilterWriter &out) const
{
	FilterFileHeader h;
	h.enabled = _enabled ? 1 : 0;
	h.num_rules = (uint8_t)_num_rules;
	h.num_channels = (uint8_t)_num_channels;
	h.ratelimit_hours = _limiter.hours();
	uint8_t hdr[FILTER_FILE_HEADER_BYTES];
	filterEncodeHeader(h, hdr);
	if (!out.write(hdr, sizeof(hdr))) return false;

	uint8_t rec[FILTER_RULE_RECORD_BYTES];
	for (int i = 0; i < _num_rules; i++) {
		filterEncodeRule(_rules[i].rule, rec);
		if (!out.write(rec, sizeof(rec))) return false;
	}
	uint8_t crec[FILTER_CHANNEL_RECORD_BYTES];
	for (int i = 0; i < _num_channels; i++) {
		filterEncodeChannel(_channels[i], crec);
		if (!out.write(crec, sizeof(crec))) return false;
	}
	return saveExtension(out);
}
