/*
 * SPDX-License-Identifier: MIT
 * The filter's hooks in the repeater's receive path (support/filter_mesh.h, a copy of the firmware's wiring) for
 * what the reference has since 06cfe802: the RSSI record, the dead pairs, and the spam scorer; and, since 72694598,
 * what works with the rules off.
 */

#include "test.h"
#include "mesh_fixture.h"
#include "filter_mesh.h"

#include <string>
#include <vector>

using namespace filter_test;

namespace {

const uint32_t TS = 1700000000;
const int64_t MIN = 60000;

struct NoRegions final : FilterRegionResolver {
	const char *resolveRegion(const char *) override { return NULL; }
};

/* A node whose filter is on; floods arrive unscoped. */
struct Node : BasicMeshFixture<FilterMesh> {
	FilterFileStore store;
	NoRegions regions;
	FilterMeshRegion wildcard{0, "*"};
	uint8_t next = 0;

	Node()
	{
		mesh.attach(store, regions);
		mesh.recv_pkt_region = &wildcard;
		CHECK(cli("on") == "OK - filter on");
	}

	std::string cli(const char *args)
	{
		char reply[CLI_REPLY_SIZE] = { 0 };
		const std::string command = std::string("filter ") + args;
		CHECK(mesh.handlePacketFilterCommand(command.c_str(), reply));
		return reply;
	}

	PacketFilter &filter() { return mesh._packet_filter; }

	/* Received at that uptime; true when it is relayed. */
	bool relays(const mesh::Packet &p, int64_t at)
	{
		mesh.uptime_ms = at;
		receive(p);
		const size_t n = transmitAll().size();
		CHECK(n <= 1);
		return n == 1;
	}

	/* A request or reply between two other nodes, unlike any before it. */
	mesh::Packet between(uint8_t type, uint8_t dst, uint8_t src, uint8_t route = ROUTE_TYPE_FLOOD)
	{
		PacketSpec spec;
		spec.route = route;
		spec.type = type;
		spec.payload = Bytes(20, ++next);
		spec.payload[0] = dst;
		spec.payload[1] = src;
		spec.hops = 1;
		if (route == ROUTE_TYPE_DIRECT) spec.path = { selfHash() };
		return makePacket(spec);
	}
};

const DeadPairs &pairs(Node &n)
{
	return n.filter().deadPairs((uint64_t)n.mesh.uptime_ms);
}

}

TEST(mesh_hook_rssi, "FILT-MESH-032", "An rssi= rule sees each packet at the RSSI the radio had for it, on its envelope and on its content")
{
	Node n;
	CHECK(n.cli("add rssi=[*,-100] type=req") == "OK - rule 0 added");
	n.radio.rssi = -101;
	CHECK(!n.relays(n.between(PAYLOAD_TYPE_REQ, 1, 2), 0));
	n.radio.rssi = -99;
	CHECK(n.relays(n.between(PAYLOAD_TYPE_REQ, 1, 2), 0));
	n.radio.rssi = -100.4f;
	CHECK(!n.relays(n.between(PAYLOAD_TYPE_REQ, 1, 2), 0));
	CHECK(n.filter().ruleStats(0).hits == 2);

	CHECK(n.cli("replace 0 text=hello rssi=[-60,*]") == "OK - rule 0 replaced");
	n.radio.rssi = -50;
	CHECK(!n.relays(makeGroupText(publicChannel(), TS, "Alice", "hello"), 0));
	CHECK(n.mesh.seen.content == FILTER_ACT_DROP);
	n.radio.rssi = -61;
	CHECK(n.relays(makeGroupText(publicChannel(), TS + 1, "Alice", "hello"), 0));
	CHECK(n.mesh.seen.content == FILTER_ACT_ALLOW);
}

TEST(mesh_hook_deadpair, "FILT-MESH-033",
     "Dead pairs: a request whose target never answers is no longer relayed, a reply heard on any route brings it back")
{
	Node n;
	CHECK(n.cli("deadpair on") == "OK - deadpair on");
	int64_t t = 0;
	const auto kill = [&](uint8_t dst, uint8_t src) {
		for (int i = 0; i < 8; i++, t += 15 * MIN) CHECK(n.relays(n.between(PAYLOAD_TYPE_REQ, dst, src), t));
		t += 60 * MIN;   /* the hold after the last one relayed is over */
		CHECK(n.relays(n.between(PAYLOAD_TYPE_REQ, dst, src), t));
		CHECK(!n.relays(n.between(PAYLOAD_TYPE_REQ, dst, src), t + 1));
		CHECK(n.mesh.seen.check == FILTER_ACT_ALLOW && n.mesh.seen.hook == 0);
	};
	const auto refused = [&] { return !n.relays(n.between(PAYLOAD_TYPE_REQ, 0x80, 0xB1), t + 2); };
	kill(0x80, 0xB1);
	CHECK(refused());
	CHECK(n.filter().airSavedMs() == 200);   /* the scripted radio's estimate, twice */
	CHECK(n.relays(n.between(PAYLOAD_TYPE_REQ, 0x80, 0xB1, ROUTE_TYPE_DIRECT), t + 2));

	/* a reply counts whether or not it is relayed: here a rule drops it, and here it is a direct one for others */
	CHECK(n.cli("add type=response") == "OK - rule 0 added");
	CHECK(!n.relays(n.between(PAYLOAD_TYPE_RESPONSE, 0xB1, 0x80), t + 3));
	CHECK(!refused());
	kill(0x80, 0xB1);
	CHECK(refused());
	mesh::Packet direct = n.between(PAYLOAD_TYPE_PATH, 0xB1, 0x80, ROUTE_TYPE_DIRECT);
	direct.path[0] = (uint8_t)(n.selfHash() ^ 0xFF);
	CHECK(!n.relays(direct, t + 3));
	CHECK(!refused());

	/* a request this node does not relay for another reason is no unanswered one, and starts no pair */
	CHECK(n.cli("deadpair clear") == "OK - deadpair cleared");
	n.mesh.stock_checks_pass = false;
	CHECK(refused());
	CHECK(pairs(n).numUsed() == 0);
	n.mesh.stock_checks_pass = true;
	CHECK(n.cli("replace 0 type=req") == "OK - rule 0 replaced");
	CHECK(refused());
	CHECK(pairs(n).numUsed() == 0);
	CHECK(n.cli("clear") == "OK - rules cleared (chans kept)");

	/* nor does one addressed to this node, relayed or not, or a copy the seen table stops */
	n.relays(n.between(PAYLOAD_TYPE_REQ, n.selfHash(), 0xB1), t + 3);
	CHECK(pairs(n).numUsed() == 0);
	const mesh::Packet once = n.between(PAYLOAD_TYPE_REQ, 0x80, 0xB1);
	CHECK(n.relays(once, t + 3) && !n.relays(once, t + 3));
	CHECK(pairs(n).numUsed() == 1 && pairs(n).slot(0).streak == 1);

	/* the rules off: refused as ever; dead pairs off: relayed */
	kill(0x81, 0xB2);
	CHECK(n.cli("off") == "OK - filter off");
	CHECK(!n.relays(n.between(PAYLOAD_TYPE_REQ, 0x81, 0xB2), t + 2));
	CHECK(n.cli("deadpair off") == "OK - deadpair off");
	CHECK(n.relays(n.between(PAYLOAD_TYPE_REQ, 0x81, 0xB2), t + 3));
}

TEST(mesh_hook_spam, "FILT-MESH-034",
     "Spam scorer: a message is scored once however many copies are heard, a flagged one is not relayed, a forward rule keeps one")
{
	Node n;
#if FILTER_SPAM
	const char *const LINE = "Free solar panel quote today visit example.com now";
	CHECK(n.cli("spam drop") == "OK - spam drop");
	int64_t t = 0;
	int sent = 0;
	/* one message of its own first hop, then a copy of it over another way */
	const auto relays = [&](const char *sender, const char *text, uint8_t hop) {
		PacketSpec spec;
		spec.hops = 1;
		spec.path = { hop };
		const bool relayed = n.relays(makeGroupText(publicChannel(), TS + (uint32_t)sent, sender, text, spec), t);
		CHECK(n.filter().spam().scored() == (uint32_t)++sent);
		spec.hops = 2;
		spec.path = { hop, (uint8_t)(hop + 1) };
		CHECK(!n.relays(makeGroupText(publicChannel(), TS + (uint32_t)sent - 1, sender, text, spec), t));
		CHECK(n.filter().spam().scored() == (uint32_t)sent);
		return relayed;
	};
	for (int i = 0; i < 130; i++) {
		char name[16];
		snprintf(name, sizeof(name), "Warm%03d", i);
		CHECK(relays(name, "Hi", (uint8_t)(1 + i % 40)));
	}
	t = 100000;
	CHECK(relays("AliceNew", LINE, 9));
	CHECK(relays("BobNew", LINE, 9));
	CHECK(!relays("CaraNew", LINE, 9));
	CHECK(n.mesh.seen.hook == -1);
	CHECK(n.cli("add sender=^DanNew$ action=forward") == "OK - rule 0 added");
	CHECK(relays("DanNew", LINE, 9));
	CHECK(!relays("EveNew", LINE, 9));
	CHECK(n.filter().spam().dropped() == 2);
#else
	CHECK(n.cli("spam drop") == "Err - no spam scorer in this build");
	CHECK(n.relays(makeGroupText(publicChannel(), TS, "Alice", "hello"), 0));
	fprintf(stderr, "note: this build has no spam scorer: part skipped\n");
#endif
}

TEST(mesh_hook_rules_off, "FILT-MESH-036",
     "With the rules off, the advert limit, dead pairs, and the scorer each still refuse a packet and bill its airtime, one at a time")
{
	Node n;
	CHECK(n.cli("add") == "OK - rule 0 added");   /* drops everything while the rules are on */
	CHECK(!n.relays(n.between(PAYLOAD_TYPE_REQ, 0x80, 0xB1), 0));
	CHECK(n.cli("off") == "OK - filter off" && n.cli("stats reset") == "OK - filter stats reset");
	uint64_t saved = 0, evaluated = 0;
	const auto billed = [&](uint64_t save, uint64_t evaluate) {   /* since the last call */
		const bool same = n.filter().airSavedMs() == saved + save && n.filter().airEvaluatedMs() == evaluated + evaluate;
		saved = n.filter().airSavedMs();
		evaluated = n.filter().airEvaluatedMs();
		return same;
	};
	uint32_t ts = TS;
	PacketSpec spec;
	spec.hops = 1;
	const auto advert = [&] { return makeSignedAdvert(identityFromSeed(0x33), ts++, fromHex("81"), spec); };
	const auto text = [&](const char *sender) {
		return makeGroupText(publicChannel(), ts++, sender, "Free solar panel quote today visit example.com now", spec);
	};

	/* all four off: nothing is counted */
	CHECK(n.relays(advert(), 0) && n.relays(advert(), 0) && n.relays(text("Alice"), 0));
	CHECK(n.mesh.seen.cand == 0 && billed(0, 0));

	/* the advert limit; no message is decrypted for it */
	CHECK(n.cli("ratelimit advert 1") == "OK - advert ratelimit 1h");
	CHECK(n.relays(advert(), 0));
	CHECK(!n.relays(advert(), 0) && n.mesh.seen.check == FILTER_ACT_DROP);
	CHECK(billed(100, 200) && n.filter().limiterDrops() == 1);
	CHECK(n.relays(text("Alice"), 0) && n.mesh.seen.cand == 0 && billed(0, 100));
	CHECK(n.cli("ratelimit advert 0") == "OK - advert ratelimit 0h");
	CHECK(n.relays(advert(), 0) && billed(0, 0));

	/* dead pairs: the ninth request in two hours; what checkPacket() lets by is not counted for them */
	CHECK(n.cli("deadpair on") == "OK - deadpair on");
	for (int i = 0; i < 9; i++) CHECK(n.relays(n.between(PAYLOAD_TYPE_REQ, 0x80, 0xB1), i * 16 * MIN) == (i < 8));
	CHECK(n.mesh.seen.check == FILTER_ACT_ALLOW && n.mesh.seen.hook == 0);
	CHECK(billed(100, 0) && pairs(n).refusedReq() == 1);
	CHECK(n.relays(text("Alice"), 128 * MIN) && n.mesh.seen.cand == 0);
	CHECK(n.cli("deadpair off") == "OK - deadpair off");
	CHECK(n.relays(n.between(PAYLOAD_TYPE_REQ, 0x80, 0xB1), 129 * MIN) && billed(0, 0));

#if FILTER_SPAM
	/* the scorer, six hours on: messages are decrypted for it */
	CHECK(n.cli("spam drop") == "OK - spam drop");
	const int64_t late = (129 + 6 * 60) * MIN;
	int refused = 0;
	for (const char *who : { "AliceNew", "BobNew", "CaraNew", "DanNew" }) {
		const bool relayed = n.relays(text(who), late);
		CHECK(n.mesh.seen.cand == 1 && n.mesh.seen.dec == 1);
		CHECK(n.mesh.seen.content == (relayed ? FILTER_ACT_ALLOW : FILTER_ACT_DROP) && n.mesh.seen.hook == (relayed ? 1 : -1));
		refused += !relayed;
	}
	CHECK(refused > 0 && n.filter().spam().dropped() == (uint32_t)refused && billed(100 * (uint64_t)refused, 400));
	CHECK(n.cli("spam off") == "OK - spam off");
	CHECK(n.relays(text("EveNew"), late) && n.mesh.seen.cand == 0 && billed(0, 0));
#else
	fprintf(stderr, "note: this build has no spam scorer: part skipped\n");
#endif

	CHECK(n.filter().ruleStats(0).hits == 0);
	CHECK(n.cli("on") == "OK - filter on");
	CHECK(!n.relays(n.between(PAYLOAD_TYPE_REQ, 0x80, 0xB1), 600 * MIN) && n.filter().ruleStats(0).hits == 1);
}
