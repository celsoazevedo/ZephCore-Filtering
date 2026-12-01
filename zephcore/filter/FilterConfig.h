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

#ifdef CONFIG_ZEPHCORE_FILTER_ADVERT_CACHE_SIZE
	#define FILTER_ADVERT_CACHE_SIZE  CONFIG_ZEPHCORE_FILTER_ADVERT_CACHE_SIZE
#else
	#define FILTER_ADVERT_CACHE_SIZE  512
#endif

static_assert(FILTER_MAX_RULES >= 2 && FILTER_MAX_RULES <= 32,
	      "a filter file holds at most 32 rules");
static_assert(FILTER_MAX_CHANNELS >= 2 && FILTER_MAX_CHANNELS <= 32,
	      "a rule names channels by bit in a 32-bit mask; a fresh node stores Public");
static_assert(FILTER_ADVERT_CACHE_SIZE >= 1, "the advert limiter needs at least one cache entry");
