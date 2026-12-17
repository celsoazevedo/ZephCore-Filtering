/*
 * SPDX-License-Identifier: MIT
 * FilterCli - the `jfilter ...` console commands of the repeater packet filter.
 * Ported from the reference's examples/simple_repeater/PacketFilter.cpp (CLI) and CliUtil.h.
 *
 * Every reply is the reference's text byte for byte, apart from the command word in the two `chan` usage
 * replies. Main thread only: it edits the filter and validates patterns with TinyRegex, which compiles
 * into static buffers.
 */

#pragma once

#include <stddef.h>

#include "PacketFilter.h"

#define FILTER_CLI_REPLY_MAX 157   /* the reference's reply limit, NUL included */

/* The command word; the reference's is `filter`, which ZephCore's own filter answers. */
#define FILTER_CLI_WORD "jfilter"

class FilterRegionResolver {
public:
	/* Canonical name of the region `typed` names, by the rule of RegionMap::findByNamePrefix() (an exact
	 * name wins, else the last region whose name `typed` is a prefix of; a leading '#' is ignored);
	 * NULL when there is none. */
	virtual const char *resolveRegion(const char *typed) = 0;

protected:
	~FilterRegionResolver() = default;
};

/* Run one command. `args` is the text after FILTER_CLI_WORD with leading spaces removed.
 * `reply` has room for FILTER_CLI_REPLY_MAX bytes; a NUL-terminated reply of at most that many bytes is
 * always written. */
void filterCli(PacketFilter &filter, FilterRegionResolver &regions, const char *args, char *reply);
