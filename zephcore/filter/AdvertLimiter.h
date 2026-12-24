/*
 * SPDX-License-Identifier: MIT
 * AdvertLimiter - per-origin flood advert window: each origin's advert is relayed at most once every N hours.
 * Ported from the reference's examples/simple_repeater/AdvertRateLimiter.{h,cpp}.
 *
 * The history is a time-bucketed Bloom filter over the origin's whole public key: a ring of
 * FILTER_ADVERT_BUCKETS bit arrays, each holding the origins admitted in one slice of the window. A bucket is
 * cleared when the ring comes back to it, so an origin is held for the window, rounded up to whole slices, and
 * at most one slice more. The more origins there are, the likelier one that was never relayed is taken for one
 * that was; so a small bucket takes FILTER_ADVERT_BUCKET_ORIGINS and leaves the others of its slice unrecorded.
 *
 * A window starts when the repeater decides to relay an advert (recordForward), not when one is seen. Time is
 * minutes of the caller's monotonic clock. RAM only. Callers pass whole adverts: the mesh core refuses one
 * shorter than its public key before it reaches the filter.
 */

#pragma once

#include <stdint.h>
#include <mesh/Packet.h>

#include "FilterConfig.h"

class AdvertLimiter {
public:
	AdvertLimiter() { reset(); }

	/* Empty history, window off, drop counter zero. */
	void reset();

	uint16_t hours() const { return _hours; }

	/* A window that differs from the current one starts with an empty history. */
	void setHours(uint16_t hours);

	/* Origins admitted and not yet forgotten at now_ms; 0 while the window is 0. */
	int cacheCount(uint64_t now_ms);

	uint32_t drops() const { return _drops; }
	void resetDrops() { _drops = 0; }

	/* Forget every origin; the window and the drop counter are kept. */
	void clearCache();

	/* True, and the drop counted, when this advert's origin was admitted for relay within the window (or
	 * looks as if it was). Records nothing. Always false while the window is 0. */
	bool wouldDrop(const mesh::Packet *pkt, uint64_t now_ms);

	/* The advert was admitted for relay: start its origin's window, unless the history already holds it or
	 * the current bucket is full. Does nothing while the window is 0. */
	void recordForward(const mesh::Packet *pkt, uint64_t now_ms);

private:
	uint32_t sliceMinutes() const;
	void advance(uint64_t now_ms);
	bool present(const uint32_t offsets[FILTER_ADVERT_HASHES]) const;

	uint32_t _bits[FILTER_ADVERT_BUCKETS][FILTER_ADVERT_BUCKET_BYTES / 4];
	uint16_t _inserts[FILTER_ADVERT_BUCKETS];   /* origins admitted into each bucket */
	uint32_t _slice;    /* time slice of the current bucket, counted from boot */
	uint32_t _drops;
	uint16_t _hours;
	uint8_t  _head;     /* bucket new origins go into */
};
