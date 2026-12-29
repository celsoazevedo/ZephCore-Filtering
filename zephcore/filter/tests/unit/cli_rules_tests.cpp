/*
 * SPDX-License-Identifier: MIT
 * FilterCli and PacketFilter: src=, rssi=, insert and replace, which the reference has since 06cfe802
 * (test/test_packet_filter/test_packet_filter.cpp there; a case that transcribes its tests names them), and
 * enable all, which it has since 72694598. Error texts are this firmware's (PARITY #15).
 */

#include "test.h"

#include <math.h>
#include <string>
#include <vector>

#include "cli_node.h"

using namespace filter_test;

namespace {

const uint8_t DROP = FILTER_ACT_DROP;
const uint8_t ALLOW = FILTER_ACT_ALLOW;

mesh::Packet packet(uint8_t type, const Bytes &payload, uint8_t route = ROUTE_TYPE_FLOOD)
{
	return makePacket(route, type, payload);
}

/* A packet as logRx() records it: with its RSSI. */
uint8_t checkAt(CliNode &n, float dbm)
{
	const mesh::Packet p = packet(PAYLOAD_TYPE_GRP_TXT, Bytes(10, 1));
	n.f.noteRxRssi(&p, dbm);
	return n.check(p);
}

const char SRC_HEX[] = "Err - src entries must be 2 hex chars";
const char SRC_MANY[] = "Err - src takes at most 4 entries";
const char SRC_TYPES[] = "Err - src= only matches req/response/msg/path traffic";
const char RSSI_BAD[] = "Err - bad rssi interval";

}

TEST(CliSrcMatches, "FILT-CLI-130",
     "src= matches the source hash byte of req, response, msg and path packets, and nothing else")
{
	/* SrcPredicateMatchesApplicableTypes, SrcPredicateRequiresApplicableType, SrcPredicateShortPayloadDoesNotMatch */
	CliNode n;
	n.add("src=A7,11");
	for (uint8_t type = 0; type <= PH_TYPE_MASK; type++) {
		const bool has_src = type == PAYLOAD_TYPE_REQ || type == PAYLOAD_TYPE_RESPONSE ||
				     type == PAYLOAD_TYPE_TXT_MSG || type == PAYLOAD_TYPE_PATH;
		for (uint8_t route : { ROUTE_TYPE_FLOOD, ROUTE_TYPE_DIRECT }) {
			CHECK(n.check(packet(type, { 0x00, 0xA7 }, route)) == (has_src ? DROP : ALLOW));
			CHECK(n.check(packet(type, { 0xA7, 0x11, 0x00 }, route)) == (has_src ? DROP : ALLOW));
			CHECK(n.check(packet(type, { 0xA7, 0x22, 0xA7 }, route)) == ALLOW);
		}
		/* too short to have one; the byte left in the buffer does not count */
		mesh::Packet cut = packet(type, { 0xA7, 0xA7 });
		cut.payload_len = 1;
		CHECK(n.check(cut) == ALLOW);
	}
	CHECK(n.f.ruleStats(0).hits == 16);

	/* each of four entries, and a zero one only when it was given */
	n.expect("clear", "OK - rules cleared (chans kept)");
	n.add("src=01,02,03,04");
	for (int b = 0; b < 256; b++) {
		CHECK(n.check(packet(PAYLOAD_TYPE_REQ, { 9, (uint8_t)b })) == (b >= 1 && b <= 4 ? DROP : ALLOW));
	}
	n.expect("clear", "OK - rules cleared (chans kept)");
	n.add("src=05");
	CHECK(n.check(packet(PAYLOAD_TYPE_REQ, { 5, 0 })) == ALLOW);
	n.add("src=00");
	CHECK(n.check(packet(PAYLOAD_TYPE_REQ, { 5, 0 })) == DROP);

	/* with other conditions: all must hold */
	n.expect("clear", "OK - rules cleared (chans kept)");
	n.add("src=A7 type=msg,advert route=direct");
	CHECK(n.check(packet(PAYLOAD_TYPE_TXT_MSG, { 0, 0xA7 }, ROUTE_TYPE_DIRECT)) == DROP);
	CHECK(n.check(packet(PAYLOAD_TYPE_TXT_MSG, { 0, 0xA7 })) == ALLOW);
	CHECK(n.check(packet(PAYLOAD_TYPE_REQ, { 0, 0xA7 }, ROUTE_TYPE_DIRECT)) == ALLOW);
	CHECK(n.check(packet(PAYLOAD_TYPE_ADVERT, { 0, 0xA7 }, ROUTE_TYPE_DIRECT)) == ALLOW);
}

TEST(CliSrcParses, "FILT-CLI-131",
     "src= takes one to four 2-digit hex bytes, a repeat replaces the list, and a rule it can never match is refused")
{
	CliNode n;
	/* SrcRepeatedReplacesEarlierList */
	n.add("src=a7,11 src=22");
	CHECK(n.f.rule(0).src_count == 1 && n.f.rule(0).src[0] == 0x22 && n.f.rule(0).src[1] == 0);
	n.expect("clear", "OK - rules cleared (chans kept)");
	n.add("src=00,fF,Ab,9c");
	const uint8_t want[4] = { 0x00, 0xFF, 0xAB, 0x9C };
	CHECK(n.f.rule(0).src_count == 4 && memcmp(n.f.rule(0).src, want, 4) == 0);
	n.expect("get 0", "drop src=00,FF,AB,9C hits=0 air=0s");

	for (const char *bad : { "", "A", "A7B", "A7,", ",A7", "A7,,11", "G7", "7G", "A7 11", "0xA7", "A7;11", "*", "A7,1" }) {
		const std::string line = std::string("add src=\"") + bad + "\"";
		n.refused(line, SRC_HEX);
	}
	n.refused("add src=01,02,03,04,05", SRC_MANY);
	n.refused("add src=01,02,03,04,", SRC_HEX);

	/* SrcGuardRejectsImpossibleCombinations */
	n.refused("add src=A7 sender=^Bot$", SRC_TYPES);
	n.refused("add src=A7 text=hi", SRC_TYPES);
	n.refused("add src=A7 chan=#test", SRC_TYPES);
	n.refused("add chanhash=AA src=A7", SRC_TYPES);
	n.refused("add src=A7 type=txt", SRC_TYPES);
	n.refused("add type=anonreq,advert src=A7", SRC_TYPES);
	/* group traffic only wins when both are wrong, as the reference checks it first */
	n.refused("add type=req text=hi src=A7", "Err - sender=/text=/chan= only match group traffic");
	CHECK(n.f.numChannels() == 1 && n.f.indexOfChannel("#test") < 0);
	n.expect("clear", "OK - rules cleared (chans kept)");
	n.add("src=A7 type=msg,advert");
	n.add("type=any src=A7");
	if (!fitsCli("CliSrcParses", 6, 1)) return;
	n.add("src=A7 type=req,response");
	n.add("src=A7 type=path");
	n.add("src=A7 type=msg");
	n.add("src=A7");
}

TEST(CliRssiMatches, "FILT-CLI-132",
     "rssi= compares the packet's recorded RSSI, rounded to a dBm, with each kind of interval")
{
	/* RssiPredicateExact, RssiRangeWithOpenEnds, RssiSpanningZero, RssiRoundsRadioReading */
	struct Case {
		const char *arg;
		int lo, hi;   /* the range that matches */
	};
	const Case cases[] = {
		{ "-50", -50, -50 },          { "[*,-70]", -999, -70 },     { "[*,-70)", -999, -71 },
		{ "[-75,-55]", -75, -55 },    { "(-75,-55)", -74, -56 },    { "(-75,-55]", -74, -55 },
		{ "[-75,-55)", -75, -56 },    { "(-80,0)", -79, -1 },       { "[-70,*]", -70, 999 },
		{ "(-70,*]", -69, 999 },      { "[-5,5]", -5, 5 },          { "0", 0, 0 },
		{ "[-32768,32767]", -999, 999 },
	};
	for (const Case &c : cases) {
		CliNode n;
		n.add(std::string("rssi=") + c.arg);
		for (int dbm = -150; dbm <= 20; dbm++) {
			CHECK(checkAt(n, (float)dbm) == (dbm >= c.lo && dbm <= c.hi ? DROP : ALLOW));
		}
	}
	CliNode n;
	n.add("rssi=-71");
	CHECK(checkAt(n, -70.6f) == DROP && checkAt(n, -70.5f) == DROP && checkAt(n, -71.4f) == DROP);
	CHECK(checkAt(n, -70.4f) == ALLOW && checkAt(n, -71.6f) == ALLOW);

	/* a reading no radio gives ends at the limits of what a rule can name */
	n.expect("clear", "OK - rules cleared (chans kept)");
	n.add("rssi=-32768");
	n.add("rssi=32767");
	CHECK(checkAt(n, -1e6f) == DROP && checkAt(n, 1e6f) == DROP && checkAt(n, -32767.0f) == ALLOW);
	CHECK(n.f.ruleStats(0).hits == 1 && n.f.ruleStats(1).hits == 1);

	/* an interval that is empty matches nothing */
	n.expect("clear", "OK - rules cleared (chans kept)");
	n.add("rssi=(-60,-59)");
	CHECK(checkAt(n, -60) == ALLOW && checkAt(n, -59) == ALLOW && checkAt(n, -59.5f) == ALLOW);
}

TEST(CliRssiPerPacket, "FILT-CLI-133",
     "rssi= matches only the packet whose RSSI was recorded last, in checkPacket() and in checkContent()")
{
	/* RssiUsesPerPacketReceiveReading, RssiContentUsesRecordedReading. The reference remembers several packets and
	 * forgets one by clearRxRssi(); here one is remembered, the one now being handled (PARITY #19). */
	CliNode n;
	n.add("rssi=[-75,-55]");
	const mesh::Packet a = packet(PAYLOAD_TYPE_REQ, { 1, 2 });
	const mesh::Packet b = packet(PAYLOAD_TYPE_REQ, { 1, 2 });
	CHECK(n.check(a) == ALLOW);   /* nothing recorded yet */
	n.f.noteRxRssi(&a, -65);
	CHECK(n.check(a) == DROP && n.check(b) == ALLOW);
	n.f.noteRxRssi(&b, -40);
	CHECK(n.check(a) == ALLOW && n.check(b) == ALLOW);
	n.f.noteRxRssi(&a, -40);
	CHECK(n.check(a) == ALLOW);

	/* recorded while the filter is off, it counts once it is on */
	n.expect("off", "OK - filter off");
	n.f.noteRxRssi(&a, -65);
	CHECK(n.check(a) == ALLOW);
	n.expect("on", "OK - filter on");
	CHECK(n.check(a) == DROP);

	/* a rule on content */
	n.expect("clear", "OK - rules cleared (chans kept)");
	n.add("text=hello rssi=[*,-70]");
	const Bytes plain = groupTextPlaintext(0, "Alice", "hello world");
	const mesh::GroupChannel pub = publicChannel();
	const mesh::Packet p = makeGroupText(pub, 0, "Alice", "hello world");
	const auto content = [&] {
		return n.f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, pub, plain.data(), plain.size(), 0, NULL, 0);
	};
	CHECK(content() == ALLOW);
	n.f.noteRxRssi(&p, -75);
	CHECK(content() == DROP);
	n.f.noteRxRssi(&p, -60);
	CHECK(content() == ALLOW);
	n.f.noteRxRssi(&a, -75);
	CHECK(content() == ALLOW);
}

TEST(CliRssiParses, "FILT-CLI-134",
     "rssi= takes whole dBm from -32768 to 32767, is shown as an interval, and is refused in any other form")
{
	const char *const shown[][2] = {
		{ "-50", "[-50,-50]" },   { "0", "[0,0]" },                 { "[*,-70]", "[*,-70]" },
		{ "(*,-70)", "(*,-70)" }, { "[-70,*]", "[-70,*]" },         { "(-120,-32)", "(-120,-32)" },
		{ "[-0,5]", "[0,5]" },    { "[-32768,32767)", "[-32768,32767)" },
	};
	for (const auto &c : shown) {
		CliNode n;
		n.add(std::string("rssi=") + c[0]);
		n.expect("list", std::string("0: drop rssi=") + c[1]);
	}
	CliNode n;
	for (const char *bad : { "", "x", "-70dBm", "-70.5", "[-70.5,*]", "[-70]", "[-70,-60", "-70,-60]", "[,-60]", "[-70,]",
				 "[a,b]", "32768", "-32769", "[-99999,0]", "{-70,-60}", "*" }) {
		n.refused(std::string("add rssi=\"") + bad + "\"", RSSI_BAD);
	}
	/* an end of an interval has at most 23 characters */
	const std::string end23 = "-0" + std::string(19, '0') + "70";
	{
		CliNode m;
		m.add("rssi=[" + end23 + "," + end23 + "]");
		m.expect("list", "0: drop rssi=[-70,-70]");
	}
	n.refused("add rssi=[-0" + end23.substr(1) + ",*]", RSSI_BAD);
	n.refused("add rssi=[*,-0" + end23.substr(1) + "]", RSSI_BAD);
	/* unset, and so an ordinary rule in the file */
	n.add("rssi=[*,*]");
	n.expect("list", "0: drop");
	CHECK(!filterRuleIsExtended(n.f.rule(0)));
	/* the last of several counts */
	n.add("rssi=-50 rssi=[-70,*]");
	n.expect("list", "0: drop\n1: drop rssi=[-70,*]");
}

TEST(CliNewFieldOrder, "FILT-CLI-135", "get and list show src= then rssi=, after chanhash= and before region=")
{
	/* SrcRssiCliEchoAndFieldOrder */
	CliNode n;
	n.add("region=TestNorth rssi=-40 src=a7");
	n.expect("get 0", "drop src=A7 rssi=[-40,-40] region=TestNorth hits=0 air=0s");
	n.add("rssi=[-90,*] region=TestSouth chanhash=AA");
	n.expect("get 1", "drop chanhash=AA rssi=[-90,*] region=TestSouth hits=0 air=0s");
	n.expect("list", "0: drop src=A7 rssi=[-40,-40] region=TestNorth\n1: drop chanhash=AA rssi=[-90,*] region=TestSouth");
}

TEST(CliInsert, "FILT-CLI-136",
     "insert puts a rule at an index; the rules it moves down keep their counters and throttle windows")
{
	/* InsertAtPosition, InsertWithoutConditionsIsCatchAllDrop */
	CliNode n;
	if (fitsCli("CliInsert", 6, 1)) {
		n.add("hops=11");
		n.add("hops=22");
		n.add("hops=33");
		n.expect("insert 1 hops=15", "OK - rule 1 inserted");
		n.expect("insert 4 hops=44", "OK - rule 4 inserted");
		n.expect("insert 0 hops=0", "OK - rule 0 inserted");
		CHECK(n.f.numRules() == 6);
		const int want[] = { 0, 11, 15, 22, 33, 44 };
		for (int i = 0; i < 6; i++) CHECK(n.f.rule(i).hops.lo == want[i]);
	}
	n.expect("clear", "OK - rules cleared (chans kept)");
	n.expect("insert 0", "OK - rule 0 inserted");
	CHECK(n.f.numRules() == 1 && n.check(packet(PAYLOAD_TYPE_ADVERT, Bytes(40, 1))) == DROP);

	/* InsertPlacesRuleBeforeExisting */
	n.expect("clear", "OK - rules cleared (chans kept)");
	n.add("chan=#foo");
	n.expect("insert 0 chan=#foo sender=^Alice$ action=forward", "OK - rule 0 inserted");
	const int foo = n.f.indexOfChannel("#foo");
	CHECK(foo == 1);
	CHECK(n.text(foo, groupTextPlaintext(0, "Alice", "hi")) == FILTER_ACT_FORWARD);
	CHECK(n.text(foo, groupTextPlaintext(0, "Bob", "hi")) == DROP);
	CHECK(n.f.ruleStats(0).hits == 1 && n.f.ruleStats(1).hits == 1);

	/* InsertCarriesStateWithShiftedRules: hits, airtime, and a throttle window half gone */
	if (!fitsCli("CliInsert", 3, 1)) return;
	n.expect("clear", "OK - rules cleared (chans kept)");
	n.add("type=advert");
	n.add("type=msg throttle=60");
	const mesh::Packet adv = packet(PAYLOAD_TYPE_ADVERT, Bytes(40, 1));
	const mesh::Packet msg = packet(PAYLOAD_TYPE_TXT_MSG, { 1, 2 });
	CHECK(n.check(adv, 100) == DROP);
	CHECK(n.check(msg, 7) == ALLOW && n.check(msg, 7) == DROP);
	n.expect("insert 0 type=data", "OK - rule 0 inserted");
	CHECK(n.f.ruleStats(0).hits == 0 && n.f.ruleStats(0).air_ms == 0);
	CHECK(n.f.ruleStats(1).hits == 1 && n.f.ruleStats(1).air_ms == 100);
	CHECK(n.f.ruleStats(2).hits == 1 && n.f.ruleStats(2).throttle_pass == 1);
	n.now_ms = 59000;
	CHECK(n.check(msg) == DROP);
	n.now_ms = 60000;
	CHECK(n.check(msg) == ALLOW);
	CHECK(n.f.rule(1).type_mask == FILTER_TYPE_ADVERT && n.f.rule(2).throttle == 60);
}

TEST(CliInsertRefuses, "FILT-CLI-137",
     "insert refuses a bad index, a bad condition, and a full list, and leaves rules and channels as they were")
{
	/* InsertRejects */
	const char INDEX[] = "Err - rule index required";
	CliNode n;
	n.refused("insert 1 type=advert", "Err - insert index must be 0..0");
	for (const char *c : { "insert", "insert abc type=advert", "insert -1 type=advert",
			       "insert type=advert", "insert \"\" type=advert" }) {
		n.refused(c, INDEX);
	}
	for (const char *c : { "insert 99999 type=advert", "insert 0x1 type=advert", "insert 0, type=advert" }) {
		n.refused(c, "Err - insert index must be 0..0");
	}
	n.add("hops=7");
	n.refused("insert 2", "Err - insert index must be 0..1");
	n.refused("insert 0 chan=#leaky type=wat", "Err - unknown type 'wat'");
	CHECK(n.f.numChannels() == 1 && n.f.indexOfChannel("#leaky") < 0);
	n.refused("insert 0 type=advert junk", "Err - expected key=value, got 'junk'");
	n.refused("insert 0 type=advert text=hi", "Err - sender=/text=/chan= only match group traffic");
	CHECK(n.f.numRules() == 1 && n.f.rule(0).hops.lo == 7);

	/* InsertRejectsWhenFull */
	while (n.f.numRules() < FILTER_MAX_RULES) n.add("hops=1");
	n.refused("insert 0 type=advert", "Err - rule list full");
	n.refused("insert " + std::to_string(FILTER_MAX_RULES) + " type=advert", "Err - rule list full");
	n.refused("insert " + std::to_string(FILTER_MAX_RULES + 1),
		  "Err - insert index must be 0.." + std::to_string(FILTER_MAX_RULES));
}

TEST(CliReplace, "FILT-CLI-138",
     "replace writes a new rule at an index: nothing of the old one stays, and its counters start again")
{
	/* ReplaceInPlace */
	CliNode n;
	if (fitsCli("CliReplace", 3, 3)) {
		n.add("chan=#foo sender=^Alice$ action=forward");
		n.add("type=txt,msg src=A7 rssi=[*,0] route=flood hsize=1 throttle=60 prob=100 region=TestNorth");
		n.add("type=advert");
		n.expect("disable 1", "OK - rule 1 disabled");
		CHECK(n.text(1, groupTextPlaintext(0, "Alice", "hi")) == FILTER_ACT_FORWARD);
		n.expect("replace 1 chan=#bar sender=^Bob$ throttle=30", "OK - rule 1 replaced");
		CHECK(n.f.numRules() == 3);
		n.expect("get 1", "drop chan=#bar sender=^Bob$ throttle=30 hits=0 pass=0 air=0s");
		FilterRule fresh;
		filterInitRule(fresh);
		FilterRule r = n.f.rule(1);
		CHECK(r.enabled && r.type_mask == 0 && r.route_mask == 0 && r.src_count == 0 && r.rssi.flags == 0 &&
		      r.hash_size_mask == 0 && r.regions[0] == 0 && r.prob == fresh.prob);
		CHECK(n.f.indexOfChannel("#bar") == 2);
		CHECK(n.f.ruleStats(0).hits == 1 && n.f.rule(2).type_mask == FILTER_TYPE_ADVERT);
	}

	/* counters, airtime, and the throttle window of the old rule are gone */
	n.expect("clear", "OK - rules cleared (chans kept)");
	n.add("type=msg throttle=60");
	const mesh::Packet msg = packet(PAYLOAD_TYPE_TXT_MSG, { 1, 2 });
	CHECK(n.check(msg, 5) == ALLOW && n.check(msg, 5) == DROP);
	CHECK(n.f.ruleStats(0).hits == 1 && n.f.ruleStats(0).air_ms == 5 && n.f.ruleStats(0).throttle_pass == 1);
	n.expect("replace 0 type=msg throttle=60", "OK - rule 0 replaced");
	CHECK(n.f.ruleStats(0).hits == 0 && n.f.ruleStats(0).air_ms == 0 && n.f.ruleStats(0).throttle_pass == 0);
	CHECK(n.check(msg) == ALLOW && n.check(msg) == DROP);

	/* ReplaceWithoutConditionsIsCatchAllDrop, ReplaceChangesVerdict */
	n.expect("replace 0", "OK - rule 0 replaced");
	n.expect("list", "0: drop");
	CHECK(n.check(packet(PAYLOAD_TYPE_ADVERT, Bytes(40, 1))) == DROP);
	n.expect("replace 0 action=forward", "OK - rule 0 replaced");
	CHECK(n.check(packet(PAYLOAD_TYPE_ADVERT, Bytes(40, 1))) == FILTER_ACT_FORWARD);

	/* ReplaceWorksWhenFull */
	while (n.f.numRules() < FILTER_MAX_RULES) n.add("hops=1");
	const int last = FILTER_MAX_RULES - 1;
	n.expect("replace " + std::to_string(last) + " hops=9", "OK - rule " + std::to_string(last) + " replaced");
	CHECK(n.f.numRules() == FILTER_MAX_RULES && n.f.rule(last).hops.lo == 9);

	/* a rule that prob= rolls on: the new rule's own roll, as if it had been added */
	CliNode a, b;
	a.add("type=msg");
	a.expect("replace 0 type=req prob=50", "OK - rule 0 replaced");
	b.add("type=req prob=50");
	int drops = 0;
	for (int i = 0; i < 400; i++) {
		const mesh::Packet p = packet(PAYLOAD_TYPE_REQ, { (uint8_t)i, (uint8_t)(i >> 8) });
		const uint8_t va = a.check(p);
		CHECK(va == b.check(p));
		drops += va == DROP;
	}
	CHECK(drops > 100 && drops < 300);
}

TEST(CliReplaceRefuses, "FILT-CLI-139",
     "A refused replace changes neither the rule nor its counters, and takes back the channel it stored")
{
	/* ReplaceRejects */
	const char INDEX[] = "Err - rule index required";
	CliNode n;
	n.refused("replace 0 type=advert", "Err - no such rule");
	n.add("type=advert");
	const mesh::Packet adv = packet(PAYLOAD_TYPE_ADVERT, Bytes(40, 1));
	CHECK(n.check(adv, 100) == DROP);
	for (const char *c : { "replace", "replace abc type=txt", "replace -1 type=txt", "replace type=txt" }) {
		n.refused(c, INDEX);
	}
	n.refused("replace 1 type=txt", "Err - no such rule");
	n.refused("replace 0x1 type=txt", "Err - no such rule");
	n.refused("replace 0 chan=#leaky type=wat", "Err - unknown type 'wat'");
	n.refused("replace 0 chan=#leaky chan=#two,#three src=A7",
		  FILTER_MAX_CHANNELS < 4 ? "Err - chan store full" : SRC_TYPES);
	n.refused("replace 0 type=advert sender=^Bot$", "Err - sender=/text=/chan= only match group traffic");
	n.refused("replace 0 src=A7 type=ack", SRC_TYPES);
	n.refused("replace 0 junk", "Err - expected key=value, got 'junk'");
	CHECK(n.f.numChannels() == 1 && n.f.indexOfChannel("#leaky") < 0);
	CHECK(n.f.ruleStats(0).hits == 1 && n.f.ruleStats(0).air_ms == 100);

	/* a channel that was there before the refused line stays */
	CHECK(n.cli("chan add #kept").compare(0, 5, "OK - ") == 0);
	n.refused("replace 0 chan=#kept type=wat", "Err - unknown type 'wat'");
	CHECK(n.f.indexOfChannel("#kept") == 1);
}

TEST(CliNewRulesSaved, "FILT-CLI-140",
     "insert, replace, src= and rssi= mark the configuration edited, and what they made is what loads")
{
	/* InsertReplacePersistOrderAndContent */
	CliNode n;
	n.add("hops=11");
	n.saved();
	n.expect("insert 1 src=A7,11 rssi=[*,-70]", "OK - rule 1 inserted");
	CHECK(n.f.isDirty() && n.f.takeEdited());
	n.saved();
	n.expect("replace 0 hops=44 action=forward", "OK - rule 0 replaced");
	CHECK(n.f.isDirty() && n.f.takeEdited());
	n.expect("disable 1", "OK - rule 1 disabled");

	CliNode m;
	CHECK(loadBytes(m.f, saveBytes(n.f)) == FilterLoadResult::Loaded);
	m.expect("list", "0: forward hops=[44,44]\n1: disabled drop src=A7,11 rssi=[*,-70]");
	m.expect("enable 1", "OK - rule 1 enabled");
	CHECK(loadBytes(n.f, saveBytes(m.f)) == FilterLoadResult::Loaded);
	n.expect("get 1", "drop src=A7,11 rssi=[*,-70] hits=0 air=0s");
	m.saved();
	m.expect("list", "0: forward hops=[44,44]\n1: drop src=A7,11 rssi=[*,-70]");
	CHECK(!m.f.isDirty() && !m.f.takeEdited());
}

TEST(CliCommandWord, "FILT-CLI-141", "filterCliArgs() takes `filter` and `jfilter` as whole words and returns what follows")
{
	const char *const ours[][2] = {
		{ "filter", "" },          { "jfilter", "" },        { "filter list", "list" },
		{ "jfilter list", "list" }, { "filter   add a=b ", "add a=b " }, { "jfilter ", "" },
		{ "filter jfilter", "jfilter" },
	};
	for (const auto &c : ours) {
		const char *args = filterCliArgs(c[0]);
		CHECK(args != NULL && strcmp(args, c[1]) == 0);
		CHECK(args >= c[0] && args <= c[0] + strlen(c[0]));
	}
	for (const char *c : { "", "f", "filte", "filters", "filter\t", "filter\n", "Filter", " filter", "jfilters", "jfilte",
			       "jjfilter", "kfilter", "xfilter list", "j filter", "get filter" }) {
		CHECK(filterCliArgs(c) == NULL);
	}
}

TEST(CliListRange, "FILT-CLI-151", "list starts at any rule of a full list, and refuses the index after it")
{
	CliNode n;
	for (int i = 0; i < FILTER_MAX_RULES; i++) n.add("hops=" + std::to_string(i));
	const std::string last = std::to_string(FILTER_MAX_RULES - 1);
	n.expect("list " + last, last + ": drop hops=[" + last + "," + last + "]");
	n.expect("list " + std::to_string(FILTER_MAX_RULES), "Err - usage: list [<start-idx>]");
}

TEST(CliEnableAll, "FILT-CLI-152",
     "enable all is always an edit: rules enabled, the filter on, their counters, throttle windows, and all other settings kept; its refused forms change nothing")
{
	const char USAGE[] = "Err - usage: enable <idx>|all, disable <idx>";
	const char OK[] = "OK - all rules enabled";

	/* no rules: it turns the filter on, and leaves the reference's first-boot file */
	CliNode n;
	n.expect("off", "OK - filter off");
	n.saved();
	n.expect("enable all", OK);
	CHECK(n.f.isEnabled() && n.f.numRules() == 0 && n.f.isDirty() && n.f.takeEdited());
	CHECK(toHex(saveBytes(n.f)) ==
	      "070100010000005075626c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd72000000000000000000000000000000001011");

	/* on, with every rule enabled: the same bytes, but an edit all the same, as `enable <idx>` is */
	n.saved();
	n.expect("enable all", OK);
	CHECK(n.f.isDirty() && n.f.takeEdited());

	/* two rules, one with conditions the file's block holds; hits, airtime, and a throttle window half gone */
	n.add("type=msg throttle=60");
	n.add("src=A7 rssi=[*,-70]");
	n.expect("ratelimit advert 5", "OK - advert ratelimit 5h");
	n.expect("deadpair on", "OK - deadpair on");
	const mesh::Packet msg = packet(PAYLOAD_TYPE_TXT_MSG, { 1, 2 });
	CHECK(n.check(msg, 100) == ALLOW && n.check(msg, 100) == DROP);
	CliNode one = n;
	for (const char *state : { "on", "off" }) {
		for (const char *rule : { "disable 0", "disable 1", "disable 0" }) {
			n.expect(rule, std::string("OK - rule ") + rule[8] + " disabled");
			n.expect(state, std::string("OK - filter ") + state);
			n.saved();
			for (const char *c : { "disable all", "disable all 0", "enable all junk", "enable all all", "enable 0 all" }) {
				n.refused(c, USAGE);
			}
			CHECK(!n.f.isDirty() && !n.f.takeEdited());
			n.expect("enable all", OK);
			CHECK(n.f.isEnabled() && n.f.isDirty() && n.f.takeEdited());
			/* the file is the one from before either rule was disabled */
			CHECK(saveBytes(n.f) == saveBytes(one.f));
		}
	}
	CHECK(n.f.ruleStats(0).hits == 1 && n.f.ruleStats(0).air_ms == 100 && n.f.ruleStats(0).throttle_pass == 1);
	CHECK(n.f.advertRatelimit() == 5 && n.f.deadPairEnabled());
	n.now_ms = 59000;
	CHECK(n.check(msg) == DROP);
	n.now_ms = 60000;
	CHECK(n.check(msg) == ALLOW);
	CliNode back;
	CHECK(loadBytes(back.f, saveBytes(n.f)) == FilterLoadResult::Loaded && back.f.isEnabled());
	back.expect("list", "0: drop type=msg throttle=60\n1: drop src=A7 rssi=[*,-70]");

	/* a full list, every rule disabled */
	CliNode full;
	for (int i = 0; i < FILTER_MAX_RULES; i++) full.add("hops=" + std::to_string(i));
	const std::vector<uint8_t> enabled = saveBytes(full.f);
	for (int i = 0; i < FILTER_MAX_RULES; i++) full.cli("disable " + std::to_string(i));
	CHECK(saveBytes(full.f) != enabled);
	full.expect("enable all", OK);
	CHECK(full.f.numRules() == FILTER_MAX_RULES && saveBytes(full.f) == enabled);
}
