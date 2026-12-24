/*
 * SPDX-License-Identifier: MIT
 * DeadPairs - back-off for flood requests whose target never answers. See DeadPairs.h.
 * Ported from the reference's examples/simple_repeater/DeadPairFilter.cpp.
 */

#include "DeadPairs.h"

#include <string.h>

#define MINUTE_MS  60000u
#define HOUR_MS    (60u * MINUTE_MS)
#define TIMEOUT_MS ((uint64_t)DeadPairs::TIMEOUT_MIN * MINUTE_MS)

static_assert(sizeof(DeadPairs::Slot) == 14, "a slot is 14 bytes of RAM");

static uint16_t minuteOf(uint64_t ms)
{
	return (uint16_t)(ms / MINUTE_MS);
}

/* Minutes from t to now on the 16-bit clock. */
static uint16_t age(uint16_t now, uint16_t t)
{
	return (uint16_t)(now - t);
}

void DeadPairs::reset()
{
	clear();
	_enabled = false;
	_clock_started = false;
	_last_ms = 0;
	_next_hour_ms = 0;
}

void DeadPairs::clear()
{
	memset(_slots, 0, sizeof(_slots));
	resetCounters();
}

void DeadPairs::resetCounters()
{
	_refused_req = 0;
	_refused_anon = 0;
	_probes = 0;
	_timed_out = 0;
}

void DeadPairs::forgetAll()
{
	_timed_out += (uint32_t)numUsed();
	memset(_slots, 0, sizeof(_slots));
}

void DeadPairs::resume(uint64_t now_ms)
{
	if (_clock_started && now_ms - _last_ms >= TIMEOUT_MS) {
		forgetAll();
		_clock_started = false;
	}
	advance(now_ms);
}

/* At most TIMEOUT_MIN / 60 + 1 walks of the table: after a longer gap the last hour due forgets every pair. */
void DeadPairs::advance(uint64_t now_ms)
{
	if (!_clock_started) {
		_clock_started = true;
		_next_hour_ms = now_ms + HOUR_MS;
	} else if (now_ms - _last_ms >= TIMEOUT_MS + HOUR_MS) {
		forgetAll();
		_next_hour_ms += ((now_ms - _next_hour_ms) / HOUR_MS + 1) * HOUR_MS;
	} else {
		while (now_ms >= _next_hour_ms) {
			hourly(minuteOf(_next_hour_ms));
			_next_hour_ms += HOUR_MS;
		}
	}
	_last_ms = now_ms;
}

/* Forget the pairs unheard for TIMEOUT_MIN, halve the rates, and latch the spans that are long enough. */
void DeadPairs::hourly(uint16_t now)
{
	for (int i = 0; i < SLOTS; i++) {
		Slot &s = _slots[i];
		if (!(s.flags & F_USED)) continue;
		if (age(now, s.t_use) >= TIMEOUT_MIN) {
			memset(&s, 0, sizeof(s));
			_timed_out++;
			continue;
		}
		s.rate >>= 1;
		if (s.streak > 0 && age(now, s.t_streak) >= SPAN_MIN) s.flags |= F_SPAN;
	}
}

DeadPairs::Slot *DeadPairs::find(bool anon, const uint8_t key[4], uint8_t dst)
{
	const uint8_t want = anon ? F_USED | F_ANON : F_USED;
	for (int i = 0; i < SLOTS; i++) {
		Slot &s = _slots[i];
		if ((s.flags & (F_USED | F_ANON)) == want && s.dst == dst && memcmp(s.key, key, sizeof(s.key)) == 0) {
			return &s;
		}
	}
	return NULL;
}

/* A free slot, else the pair least worth keeping: live pairs and dead ones unheard for KEEP_DEAD_MIN before
 * other dead ones, then the lowest streak plus rate, then the longest unheard. */
DeadPairs::Slot *DeadPairs::allocate(uint16_t now)
{
	int victim = -1;
	bool v_keep = false;
	unsigned v_score = 0;
	uint16_t v_age = 0;
	for (int i = 0; i < SLOTS; i++) {
		const Slot &s = _slots[i];
		if (!(s.flags & F_USED)) {
			victim = i;
			break;
		}
		const uint16_t a = age(now, s.t_use);
		const bool keep = (s.flags & F_DEAD) && a < KEEP_DEAD_MIN;
		const unsigned score = (unsigned)s.streak + s.rate;
		if (victim < 0 || keep < v_keep ||
		    (keep == v_keep && (score < v_score || (score == v_score && a > v_age)))) {
			victim = i;
			v_keep = keep;
			v_score = score;
			v_age = a;
		}
	}
	memset(&_slots[victim], 0, sizeof(Slot));
	return &_slots[victim];
}

/* Work per call: two scans of the table, plus advance()'s upkeep when an hour has passed. */
bool DeadPairs::refusesRequest(const mesh::Packet *pkt, uint64_t now_ms, uint8_t self_hash)
{
	if (!_enabled || !pkt->isRouteFlood()) return false;

	const uint8_t type = pkt->getPayloadType();
	const bool anon = type == PAYLOAD_TYPE_ANON_REQ;
	uint8_t key[4] = { 0 };
	if (type == PAYLOAD_TYPE_REQ && pkt->payload_len >= 2) {
		key[0] = pkt->payload[1];
	} else if (anon && pkt->payload_len >= 1 + PUB_KEY_SIZE) {
		memcpy(key, &pkt->payload[1], sizeof(key));
	} else {
		return false;
	}
	const uint8_t dst = pkt->payload[0];
	if (dst == self_hash) return false;

	advance(now_ms);
	const uint16_t now = minuteOf(now_ms);
	Slot *s = find(anon, key, dst);
	if (s == NULL) {
		s = allocate(now);
		memcpy(s->key, key, sizeof(key));
		s->dst = dst;
		s->flags = anon ? F_USED | F_ANON : F_USED;
	}
	s->t_use = now;
	if (s->rate < 255) s->rate++;

	if (s->streak > 0 && age(now, s->t_streak) >= SPAN_MIN) s->flags |= F_SPAN;
	if (s->streak >= DEAD_AFTER && (s->flags & F_SPAN)) {
		s->flags |= F_DEAD;
		if (age(now, s->t_fwd) < HOLD_MIN) {
			if (anon) _refused_anon++;
			else _refused_req++;
			return true;
		}
		_probes++;
	}
	s->t_fwd = now;
	if (s->streak == 0) s->t_streak = now;
	if (s->streak < STREAK_MAX) s->streak++;
	return false;
}

/* Work per reply: one scan of the table, plus advance()'s upkeep when an hour has passed. */
void DeadPairs::noteReply(const mesh::Packet *pkt, uint64_t now_ms)
{
	if (!_enabled || pkt->payload_len < 2) return;
	const uint8_t type = pkt->getPayloadType();
	if (type != PAYLOAD_TYPE_RESPONSE && type != PAYLOAD_TYPE_PATH && type != PAYLOAD_TYPE_TXT_MSG) return;

	advance(now_ms);
	const uint8_t requester = pkt->payload[0];
	const uint8_t target = pkt->payload[1];
	for (int i = 0; i < SLOTS; i++) {
		Slot &s = _slots[i];
		if (!(s.flags & F_USED) || s.key[0] != requester || s.dst != target) continue;
		s.flags &= ~(F_DEAD | F_SPAN);
		s.streak = 0;
		s.t_use = minuteOf(now_ms);
	}
}

int DeadPairs::numUsed() const
{
	int n = 0;
	for (int i = 0; i < SLOTS; i++) n += (_slots[i].flags & F_USED) ? 1 : 0;
	return n;
}

int DeadPairs::numDead() const
{
	int n = 0;
	for (int i = 0; i < SLOTS; i++) n += (_slots[i].flags & F_DEAD) ? 1 : 0;
	return n;
}
