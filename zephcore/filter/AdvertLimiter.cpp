/*
 * SPDX-License-Identifier: MIT
 * AdvertLimiter - per-origin flood advert window. See AdvertLimiter.h.
 * Ported from the reference's examples/simple_repeater/AdvertRateLimiter.cpp.
 */

#include "AdvertLimiter.h"

#include <string.h>

/* splitmix64's finalizer. */
static uint64_t mix64(uint64_t z)
{
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
	return z ^ (z >> 31);
}

/* The origin's bit offsets in a bucket, the same in every bucket: a splitmix64 sequence seeded with the
 * mixed FNV-1a hash of the whole public key. */
static void makeOffsets(const mesh::Packet *pkt, uint32_t out[FILTER_ADVERT_HASHES])
{
	uint64_t h = 0xcbf29ce484222325ull;
	for (int i = 0; i < PUB_KEY_SIZE; i++) {
		h ^= pkt->payload[i];
		h *= 0x100000001b3ull;
	}
	h = mix64(h);
	for (int i = 0; i < FILTER_ADVERT_HASHES; i++) {
		h += 0x9e3779b97f4a7c15ull;
		out[i] = (uint32_t)mix64(h) & (FILTER_ADVERT_BUCKET_BYTES * 8u - 1u);
	}
}

void AdvertLimiter::reset()
{
	clearCache();
	_hours = 0;
	_drops = 0;
}

void AdvertLimiter::clearCache()
{
	memset(_bits, 0, sizeof(_bits));
	memset(_inserts, 0, sizeof(_inserts));
	_slice = 0;
	_head = 0;
}

void AdvertLimiter::setHours(uint16_t hours)
{
	if (hours == _hours) return;
	clearCache();
	_hours = hours;
}

/* The window over all buckets but the one being filled, rounded up. Not called with a window of 0. */
uint32_t AdvertLimiter::sliceMinutes() const
{
	return ((uint32_t)_hours * 60 + FILTER_ADVERT_BUCKETS - 2) / (FILTER_ADVERT_BUCKETS - 1);
}

/* Turn the ring to now_ms, clearing the buckets that fell out of the window. */
void AdvertLimiter::advance(uint64_t now_ms)
{
	const uint32_t slice = (uint32_t)(now_ms / 60000u) / sliceMinutes();
	if (slice - _slice >= FILTER_ADVERT_BUCKETS) {
		clearCache();
	} else {
		for (; _slice != slice; _slice++) {
			_head = (uint8_t)((_head + 1) % FILTER_ADVERT_BUCKETS);
			memset(_bits[_head], 0, sizeof(_bits[_head]));
			_inserts[_head] = 0;
		}
	}
	_slice = slice;
}

/* True when some bucket has all of the origin's bits. At most FILTER_ADVERT_BUCKETS * FILTER_ADVERT_HASHES
 * bit tests. */
bool AdvertLimiter::present(const uint32_t offsets[FILTER_ADVERT_HASHES]) const
{
	for (int b = 0; b < FILTER_ADVERT_BUCKETS; b++) {
		int i = 0;
		while (i < FILTER_ADVERT_HASHES && (_bits[b][offsets[i] / 32] & (1u << (offsets[i] % 32)))) i++;
		if (i == FILTER_ADVERT_HASHES) return true;
	}
	return false;
}

int AdvertLimiter::cacheCount(uint64_t now_ms)
{
	if (_hours == 0) return 0;
	advance(now_ms);
	int n = 0;
	for (int b = 0; b < FILTER_ADVERT_BUCKETS; b++) n += _inserts[b];
	return n;
}

bool AdvertLimiter::wouldDrop(const mesh::Packet *pkt, uint64_t now_ms)
{
	if (_hours == 0) return false;
	advance(now_ms);
	uint32_t offsets[FILTER_ADVERT_HASHES];
	makeOffsets(pkt, offsets);
	if (!present(offsets)) return false;
	_drops++;
	return true;
}

void AdvertLimiter::recordForward(const mesh::Packet *pkt, uint64_t now_ms)
{
	if (_hours == 0) return;
	advance(now_ms);
	if (_inserts[_head] == FILTER_ADVERT_BUCKET_ORIGINS) return;
	uint32_t offsets[FILTER_ADVERT_HASHES];
	makeOffsets(pkt, offsets);
	if (present(offsets)) return;
	for (int i = 0; i < FILTER_ADVERT_HASHES; i++) _bits[_head][offsets[i] / 32] |= 1u << (offsets[i] % 32);
	_inserts[_head]++;
}
