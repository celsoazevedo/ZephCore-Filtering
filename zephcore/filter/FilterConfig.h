/*
 * SPDX-License-Identifier: MIT
 * FilterConfig - packet filter capacities: Kconfig values, with host-build fallbacks.
 * Ported from the reference's examples/simple_repeater/PacketFilterConfig.h.
 *
 * Lengths that are part of the persisted record are not here: they are literals in FilterRule.h.
 */

#pragma once

#ifdef CONFIG_ZEPHCORE_FILTER_MAX_RULES
	#define FILTER_MAX_RULES  CONFIG_ZEPHCORE_FILTER_MAX_RULES
#else
	#define FILTER_MAX_RULES  32
#endif

#ifdef CONFIG_ZEPHCORE_FILTER_MAX_CHANNELS
	#define FILTER_MAX_CHANNELS  CONFIG_ZEPHCORE_FILTER_MAX_CHANNELS
#else
	#define FILTER_MAX_CHANNELS  32
#endif

/* Advert limiter: FILTER_ADVERT_BUCKETS bit arrays of this many bytes, FILTER_ADVERT_HASHES bits per origin. */
#ifdef CONFIG_ZEPHCORE_FILTER_ADVERT_BUCKET_BYTES
	#define FILTER_ADVERT_BUCKET_BYTES  CONFIG_ZEPHCORE_FILTER_ADVERT_BUCKET_BYTES
#else
	#define FILTER_ADVERT_BUCKET_BYTES  512
#endif
#define FILTER_ADVERT_BUCKETS  8
#define FILTER_ADVERT_HASHES   8

/* Origins one bucket takes. One smaller than the reference's 512 bytes stops with at most half of its bits set:
 * further origins are relayed and not remembered, where a fuller bucket would hold back ones never relayed. */
#if FILTER_ADVERT_BUCKET_BYTES < 512
	#define FILTER_ADVERT_BUCKET_ORIGINS  (FILTER_ADVERT_BUCKET_BYTES / 2)
#else
	#define FILTER_ADVERT_BUCKET_ORIGINS  0xFFFF   /* never reached: every origin sets a bit no other had */
#endif

#ifdef CONFIG_ZEPHCORE_FILTER_DEADPAIR_SLOTS
	#define FILTER_DEADPAIR_SLOTS  CONFIG_ZEPHCORE_FILTER_DEADPAIR_SLOTS
#else
	#define FILTER_DEADPAIR_SLOTS  128
#endif

/* The spam scorer: left out only by a Kconfig that says so. */
#if defined(CONFIG_ZEPHCORE_PACKET_FILTER) && !defined(CONFIG_ZEPHCORE_FILTER_SPAM)
	#define FILTER_SPAM  0
#else
	#define FILTER_SPAM  1
#endif

static_assert(FILTER_MAX_RULES >= 2 && FILTER_MAX_RULES <= 32,
	      "a filter file holds at most 32 rules");
static_assert(FILTER_MAX_CHANNELS >= 2 && FILTER_MAX_CHANNELS <= 32,
	      "a rule names channels by bit in a 32-bit mask; a fresh node stores Public");
static_assert(FILTER_ADVERT_BUCKET_BYTES >= 4 &&
	      (FILTER_ADVERT_BUCKET_BYTES & (FILTER_ADVERT_BUCKET_BYTES - 1)) == 0,
	      "an advert bucket is a power of two of bytes: bit offsets are masked");
static_assert(FILTER_DEADPAIR_SLOTS >= 1, "the dead-pair table needs at least one slot");
