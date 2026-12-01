/*
 * SPDX-License-Identifier: MIT
 * AdvertLimiter - per-origin flood advert window. See AdvertLimiter.h.
 * Ported from the reference's examples/simple_repeater/AdvertRateLimiter.cpp.
 */

#include "AdvertLimiter.h"

#include <string.h>

/* Origin key: public-key bytes (payload[0..31]) clear of the vanity-grinding zones at both ends. */
static const uint8_t KEY_OFFSETS[4] = { 8, 14, 20, 26 };

static void keyOf(const mesh::Packet *pkt, uint8_t key[4])
{
	for (int i = 0; i < 4; i++) key[i] = pkt->payload[KEY_OFFSETS[i]];
}

static uint32_t minutesOf(uint64_t now_ms)
{
	return (uint32_t)(now_ms / 60000u);
}

AdvertLimiter::AdvertLimiter()
{
	reset();
}

void AdvertLimiter::reset()
{
	clearCache();
	_hours = 0;
	_drops = 0;
}

void AdvertLimiter::clearCache()
{
	memset(_cache, 0, sizeof(_cache));
	_count = 0;
	_head = 0;
}

/* Linear scan: at most FILTER_ADVERT_CACHE_SIZE key compares per call. */
int AdvertLimiter::findOrigin(const uint8_t key[4]) const
{
	for (int i = 0; i < _count; i++) {
		if (memcmp(_cache[i].key, key, 4) == 0) return i;
	}
	return -1;
}

bool AdvertLimiter::wouldDrop(const mesh::Packet *pkt, uint64_t now_ms)
{
	if (_hours == 0) return false;
	const uint32_t now_min = minutesOf(now_ms);
	const uint32_t window_min = (uint32_t)_hours * 60;
	uint8_t key[4];
	keyOf(pkt, key);
	const int idx = findOrigin(key);
	if (idx < 0) return false;
	if (now_min >= _cache[idx].stamp_min && now_min - _cache[idx].stamp_min >= window_min) return false;
	_drops++;
	return true;
}

void AdvertLimiter::recordForward(const mesh::Packet *pkt, uint64_t now_ms)
{
	if (_hours == 0) return;
	const uint32_t now_min = minutesOf(now_ms);
	uint8_t key[4];
	keyOf(pkt, key);
	const int idx = findOrigin(key);
	if (idx >= 0) {
		_cache[idx].stamp_min = now_min;
		return;
	}
	Entry *e;
	if (_count < FILTER_ADVERT_CACHE_SIZE) {
		e = &_cache[_count++];
	} else {
		e = &_cache[_head];
		_head = (_head + 1) % FILTER_ADVERT_CACHE_SIZE;
	}
	memcpy(e->key, key, 4);
	e->stamp_min = now_min;
}
