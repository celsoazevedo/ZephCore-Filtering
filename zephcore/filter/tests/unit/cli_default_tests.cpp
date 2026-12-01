/*
 * SPDX-License-Identifier: MIT
 * The console on a node with no saved configuration, whose filter is off (PARITY.md #13).
 *
 * Pins a deliberate difference from the reference: its fresh node answers `filter` with `on; ...` and treats
 * `filter on` as a no-op. The status line is otherwise the reference's format (its FILTER.md and status reply,
 * as FILT-CLI-001 has it), and the file `filter on` leads to is the reference's recorded first-boot file
 * (tests/differential/sessions/10-persistence.session).
 */

#include "test.h"

#include <stdio.h>
#include <string.h>
#include <string>

#include "FilterCli.h"
#include "PacketFilter.h"
#include "mem_stream.h"
#include "packet_builder.h"

using namespace filter_test;

namespace {

struct NoRegions : public FilterRegionResolver {
	const char *resolveRegion(const char *) override { return NULL; }
};

/* A first boot (Public stored, no rules, off) and its console. */
struct FreshNode {
	PacketFilter f;
	NoRegions regions;

	FreshNode() { f.resetFresh(); }

	std::string cli(const std::string &cmd)
	{
		char buf[FILTER_CLI_REPLY_MAX + 1];
		memset(buf, 0xA5, sizeof(buf));
		filterCli(f, regions, cmd.c_str(), buf);
		CHECK((uint8_t)buf[FILTER_CLI_REPLY_MAX] == 0xA5);
		CHECK(memchr(buf, 0, FILTER_CLI_REPLY_MAX) != NULL);
		return std::string(buf);
	}

	void expect(const std::string &cmd, const std::string &want)
	{
		const std::string got = cli(cmd);
		if (got != want) fprintf(stderr, "command:  '%s'\nreply:    '%s'\nexpected: '%s'\n", cmd.c_str(), got.c_str(), want.c_str());
		CHECK(got == want);
	}
};

/* The reference's status line for a node with no rules and Public stored. */
std::string status(const char *state)
{
	char want[FILTER_CLI_REPLY_MAX];
	snprintf(want, sizeof(want), "%s; rules 0/%d; chans 1/%d; ratelimit advert 0h; cache 0/%d; limiter 0; aborted 0",
		 state, FILTER_MAX_RULES, FILTER_MAX_CHANNELS, FILTER_ADVERT_CACHE_SIZE);
	return want;
}

}

TEST(cliFreshOff, "FILT-CLI-120", "A fresh node's status line says off; filter on and filter off switch it, the rest of the line unchanged")
{
	FreshNode n;
	n.expect("", status("off"));
	n.expect("list", "no rules");
	n.expect("chan list", "0:Public:11");
	n.expect("on", "OK - filter on");
	n.expect("", status("on"));
	n.expect("off", "OK - filter off");
	n.expect("", status("off"));
}

TEST(cliFreshOnIsEdit, "FILT-CLI-121", "On a fresh node filter on is an edit and filter off is not; after filter on it saves the reference's first-boot file")
{
	FreshNode n;
	CHECK(n.f.takeEdited());   /* the first boot's own edit: Public is saved */
	n.f.markSaved();
	n.expect("off", "OK - filter off");
	CHECK(!n.f.isDirty() && !n.f.takeEdited());
	n.expect("on", "OK - filter on");
	CHECK(n.f.isDirty() && n.f.takeEdited());
	n.f.markSaved();
	n.expect("on", "OK - filter on");
	CHECK(!n.f.isDirty() && !n.f.takeEdited());
	CHECK(toHex(saveBytes(n.f)) ==
	      "070100010000005075626c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd72000000000000000000000000000000001011");
}
