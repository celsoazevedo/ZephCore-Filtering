/*
 * SPDX-License-Identifier: MIT
 * FilterCli - the `filter ...` console commands of the repeater packet filter.
 * Ported from the reference's examples/simple_repeater/PacketFilter.cpp (CLI) and CliUtil.h.
 *
 * Every reply but an error is the reference's text byte for byte; its errors are shorter ("Err - value").
 * Main thread only: it edits the filter and validates patterns with TinyRegex, which compiles into static
 * buffers.
 */

#pragma once

#include <stddef.h>

#include "PacketFilter.h"

#define FILTER_CLI_REPLY_MAX 157   /* the reference's reply limit, NUL included */

/* The command word, and the one of 1.19.1-zephcore-f1, which means exactly the same. */
#define FILTER_CLI_WORD      "filter"
#define FILTER_CLI_OLD_WORD  "jfilter"

class FilterRegionResolver {
public:
	/* Canonical name of the region `typed` names, by the rule of RegionMap::findByNamePrefix() (an exact
	 * name wins, else the last region whose name `typed` is a prefix of; a leading '#' is ignored);
	 * NULL when there is none. */
	virtual const char *resolveRegion(const char *typed) = 0;

protected:
	~FilterRegionResolver() = default;
};

/* The arguments of a filter command line: the text after either command word and the spaces that follow it.
 * NULL when the line is some other command. */
const char *filterCliArgs(const char *line);

/* Run one command. `args` is what filterCliArgs() returned; now_ms is the monotonic uptime the packet hooks
 * pass to the filter. `reply` has room for FILTER_CLI_REPLY_MAX bytes; a NUL-terminated reply of at most that
 * many bytes is always written. */
void filterCli(PacketFilter &filter, FilterRegionResolver &regions, const char *args, char *reply, uint64_t now_ms);
