/*
 * SPDX-License-Identifier: MIT
 * AdvertLimiter - per-origin flood advert window: each origin's advert is relayed at most once every N hours.
 * Ported from the reference's examples/simple_repeater/AdvertRateLimiter.{h,cpp}.
 *
 * An origin is keyed by four public-key bytes at fixed offsets and has at most one cache entry. A window
 * starts when the repeater decides to relay an advert (recordForward), not when one is seen. Stamps are
 * minutes of the caller's monotonic clock. RAM only. Callers pass whole adverts: the key reads payload[8..26],
 * and the mesh core refuses adverts shorter than that before they reach the filter.
 */

#pragma once

#include <stdint.h>
#include <mesh/Packet.h>

#include "FilterConfig.h"

class AdvertLimiter {
public:
	AdvertLimiter();

	/* Empty cache, window off, drop counter zero. */
	void reset();

	uint16_t hours() const { return _hours; }
	void setHours(uint16_t hours) { _hours = hours; }
	int cacheCount() const { return _count; }
	uint32_t drops() const { return _drops; }
	void resetDrops() { _drops = 0; }

	/* Forget every origin; the window and the drop counter are kept. */
	void clearCache();

	/* True, and the drop counted, when this advert's origin was admitted for relay less than the window
	 * ago. Records nothing. Always false while the window is 0. */
	bool wouldDrop(const mesh::Packet *pkt, uint64_t now_ms);

	/* The advert was admitted for relay: start (or restart) its origin's window. A new origin in a full
	 * cache replaces the one entered longest ago (a restart does not count as entering). Does nothing
	 * while the window is 0. */
	void recordForward(const mesh::Packet *pkt, uint64_t now_ms);

private:
	struct Entry {
		uint8_t  key[4];
		uint32_t stamp_min;
	};

	int findOrigin(const uint8_t key[4]) const;

	Entry    _cache[FILTER_ADVERT_CACHE_SIZE];
	int      _count;   /* used entries */
	int      _head;    /* entry overwritten next once the cache is full: the oldest entered */
	uint16_t _hours;
	uint32_t _drops;
};
