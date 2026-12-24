/*
 * SPDX-License-Identifier: MIT
 * FilterCli: paths no earlier test reached at every capacity, found by coverage measurement
 * (tests/fuzz/README.md).
 *
 * Every expected reply is the oracle's (tests/oracle: the reference, jhuebert/MeshCore repeater-filter
 * @ 602d3f4b) for the same commands on a first boot, with 32 rules and channels and with 8 of each. None depends on the
 * size of the advert history, so they hold at the small preset.
 */

#include "test.h"

#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>

#include "FilterCli.h"
#include "PacketFilter.h"
#include "capacity_fit.h"
#include "mem_stream.h"

using namespace filter_test;

namespace {

const char ALL_TYPES[] = "advert,txt,data,req,response,msg,ack,anonreq,path,trace,multipart,control,raw";
const char LONG_REGION[] = "region-name-of-thirty-chars-xx";

class Regions : public FilterRegionResolver {
public:
	const char *resolveRegion(const char *typed) override
	{
		return strcmp(typed, LONG_REGION) == 0 ? LONG_REGION : NULL;
	}
};

/* A first boot (Public stored, no rules), on as the oracle boots, and its console. */
struct Node {
	PacketFilter f;
	Regions regions;

	Node()
	{
		f.resetFresh();
		f.clearRules();
		f.setEnabled(true);
	}

	std::string cli(const std::string &cmd)
	{
		char buf[FILTER_CLI_REPLY_MAX + 1];
		memset(buf, 0xA5, sizeof(buf));
		filterCli(f, regions, cmd.c_str(), buf, 0);
		CHECK((uint8_t)buf[FILTER_CLI_REPLY_MAX] == 0xA5);
		CHECK(memchr(buf, 0, FILTER_CLI_REPLY_MAX) != NULL);
		return std::string(buf);
	}

	void expect(const std::string &cmd, const std::string &want)
	{
		const std::string got = cli(cmd);
		if (got != want) {
			fprintf(stderr, "command:  '%s'\nreply:    '%s'\nexpected: '%s'\n", cmd.c_str(), got.c_str(),
				want.c_str());
		}
		CHECK(got == want);
	}
};

/* type= of every payload type, route, and two 5-digit intervals: 136 bytes of body, 21 left in a reply. */
std::string longHead()
{
	return std::string("type=") + ALL_TYPES + " route=flood hops=[10000,20000] len=[10000,20000]";
}

std::string longHeadShown()
{
	return std::string("drop type=") + ALL_TYPES + " route=flood hops=[10000,20000] len=[10000,20000]";
}

} /* namespace */

TEST(hexRefusals, "FILT-CLI-122", "Keys, chanhash= and path= refuse non-hex bytes on either nibble; intervals need both ends")
{
	Node n;
	const std::vector<uint8_t> before = saveBytes(n.f);
	n.expect("chan add bad1 " + std::string(32, '-'), "Err - bad psk or store full");
	n.expect("chan add bad2 0g" + std::string(30, '0'), "Err - bad psk or store full");
	n.expect("chan add bad3 ::" + std::string(30, '0'), "Err - bad psk or store full");
	n.expect("add hops=[,3]", "Err - bad hops interval");
	n.expect("add hops=[1,]", "Err - bad hops interval");
	n.expect("add chanhash=-1", "Err - chanhash must be 2 hex chars");
	n.expect("add chanhash=0g", "Err - chanhash must be 2 hex chars");
	n.expect("add path=ABC", "Err - bad path spec");
	n.expect("add path=01>02>03>04>05", "Err - bad path spec");
	n.expect("add path=:A", "Err - bad path spec");
	n.expect("list", "no rules");
	CHECK(n.f.numChannels() == 1);
	CHECK(saveBytes(n.f) == before);
}

TEST(fieldPastReply, "FILT-CLI-123", "An snr=, path= or region= field past the reply's end cuts the body there")
{
	const std::string cut = longHeadShown() + "..";
	const char *tails[] = { " snr=[-1000.25,-1000.75]", " path=^010203>040506>070809>0A0B0C$" };
	for (const char *tail : tails) {
		Node n;
		n.expect("add " + longHead() + tail, "OK - rule 0 added");
		n.expect("get 0", cut + " hits=0 air=0s");
		n.expect("list", "0: " + cut);
	}
	Node n;
	n.expect("add " + longHead() + " region=" + LONG_REGION, "OK - rule 0 added");
	n.expect("get 0", cut + " hits=0 air=0s");
	n.expect("list", "0: " + cut);
}

TEST(bodyFillsReply, "FILT-CLI-124", "A body that fills the reply leaves no room for get's counters; a chan= field cut at its closing quote")
{
	Node n;
	n.expect(std::string("add type=") + ALL_TYPES +
			 " route=flood hops=[10000,20000] len=[1,2] sender=abcdefghijklmnopqrst text=abc",
		 "OK - rule 0 added");
	const std::string head = std::string("drop type=") + ALL_TYPES + " route=flood hops=[10000,20000] len=[1,2]";
	n.expect("get 0", head + " sender=abcdefghijklmnopqrst");
	n.expect("list", "0: " + head + "..");

	/* ten channels whose names, with commas and the opening quote, fill the field to its last byte */
	Node q;
	std::string list;
	for (int i = 1; i <= 10; i++) {
		const std::string name = i < 10 ? "#aaaaaa bbbbbb" + std::to_string(i) : "#c d0";
		list += (list.empty() ? "" : ",") + name;
	}
	if (!fitsCli("chan= of ten stored channels", 1, 11)) return;
	for (int i = 1; i <= 10; i++) {
		const std::string name = i < 10 ? "#aaaaaa bbbbbb" + std::to_string(i) : "#c d0";
		CHECK(q.cli("chan add \"" + name + "\"").compare(0, 5, "OK - ") == 0);
	}
	q.expect("add \"chan=" + list + "\"", "OK - rule 0 added");
	q.expect("get 0", "drop.. hits=0 air=0s");
	q.expect("list", "0: drop..");
}
