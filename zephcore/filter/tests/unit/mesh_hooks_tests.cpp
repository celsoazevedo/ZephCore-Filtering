/*
 * SPDX-License-Identifier: MIT
 * The filter's hooks in the repeater's receive path (support/filter_mesh.h, a copy of the firmware's wiring) for
 * what the reference has since 06cfe802: the RSSI record, the dead pairs, and the spam scorer; and what `filter off`
 * stops, which is everything (PARITY #30).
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

	/* the filter or dead pairs off: relayed as ever */
	kill(0x81, 0xB2);
	for (const char *word : { "", "deadpair " }) {
		n.cli((std::string(word) + "off").c_str());
		CHECK(n.relays(n.between(PAYLOAD_TYPE_REQ, 0x81, 0xB2), t + 2));
		n.cli((std::string(word) + "on").c_str());
		CHECK(!n.relays(n.between(PAYLOAD_TYPE_REQ, 0x81, 0xB2), t + 2));
	}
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

TEST(mesh_hook_filter_off, "FILT-MESH-036",
     "With the filter off, a drop rule, the advert limit, dead pairs, and the scorer, all at work before, refuse, bill, and decrypt nothing; on or enable all brings each back")
{
	for (const char *turn_on : { "on", "enable all" }) {
		Node n;
		uint32_t ts = TS;
		int people = 0;
		PacketSpec spec;
		spec.hops = 1;
		const auto advert = [&] { return makeSignedAdvert(identityFromSeed(0x33), ts++, fromHex("81"), spec); };
		const auto request = [&] { return n.between(PAYLOAD_TYPE_REQ, 0x80, 0xB1); };
		const auto message = [&] { return n.between(PAYLOAD_TYPE_TXT_MSG, 0x70, 0xA1); };
		const auto refusedTexts = [&](int64_t at) {   /* of one line from four new names */
			int refused = 0;
			for (int i = 0; i < 4; i++) {
				const std::string who = "NewName" + std::to_string(people++);
				refused += !n.relays(makeGroupText(publicChannel(), ts++, who.c_str(),
								   "Free solar panel quote today visit example.com now", spec), at);
			}
			return refused;
		};
		uint64_t saved = 0, evaluated = 0;
		const auto billed = [&](uint64_t save, uint64_t evaluate) {   /* since the last call */
			const bool same = n.filter().airSavedMs() == saved + save && n.filter().airEvaluatedMs() == evaluated + evaluate;
			saved = n.filter().airSavedMs();
			evaluated = n.filter().airEvaluatedMs();
			return same;
		};

		/* on: each refuses a packet, and is billed for it (100 ms a packet) */
		CHECK(n.cli("add type=msg") == "OK - rule 0 added");
		CHECK(n.cli("ratelimit advert 48") == "OK - advert ratelimit 48h");
		CHECK(n.cli("deadpair on") == "OK - deadpair on");
#if FILTER_SPAM
		CHECK(n.cli("spam drop") == "OK - spam drop");
#endif
		CHECK(!n.relays(message(), 0) && billed(100, 100));
		CHECK(n.relays(advert(), 0) && !n.relays(advert(), 0) && billed(100, 200));
		const int64_t START = 6 * 60 * MIN;   /* the scorer has warmed up */
		for (int i = 0; i < 9; i++) CHECK(n.relays(request(), START + i * 16 * MIN) == (i < 8));
		CHECK(billed(100, 900) && pairs(n).numDead() == 1);
		int refused = refusedTexts(START + 128 * MIN);
		CHECK((refused > 0) == (FILTER_SPAM != 0) && n.mesh.seen.cand == (FILTER_SPAM ? 1 : 0));
		CHECK(billed(100 * (uint64_t)refused, 400));

		/* off: everything is relayed; nothing is decrypted, counted, or learned */
		CHECK(n.cli("off") == "OK - filter off");
		const std::string stats = n.cli("stats"), dead = n.cli("deadpair"), spam = n.cli("spam");
		const int64_t OFF = START + 129 * MIN;
		for (int i = 0; i < 9; i++) {
			const int64_t at = OFF + i * MIN;
			CHECK(n.relays(message(), at) && n.relays(advert(), at) && n.relays(request(), at));
			CHECK(n.mesh.seen.check == FILTER_ACT_ALLOW && n.mesh.seen.hook == 1);
			CHECK(refusedTexts(at) == 0);
			CHECK(n.mesh.seen.cand == 0 && n.mesh.seen.dec == 0 && n.mesh.seen.content == -1);
			CHECK(n.relays(n.between(PAYLOAD_TYPE_RESPONSE, 0xB1, 0x80), at));   /* revives no pair */
			CHECK(n.relays(n.between(PAYLOAD_TYPE_REQ, 0x90, 0xC1), at));
		}
		CHECK(n.relays(makeSignedAdvert(identityFromSeed(0x44), ts++, fromHex("81"), spec), OFF + 9 * MIN));
		CHECK(billed(0, 0) && n.cli("stats") == stats && n.cli("deadpair") == dead && n.cli("spam") == spam);
		CHECK(n.filter().advertCacheCount((uint64_t)n.mesh.uptime_ms) == 1 && pairs(n).numUsed() == 1);

		/* on again: as before, but for the scorer's new warm-up */
		const int64_t ON = OFF + 10 * MIN;
		n.mesh.uptime_ms = ON;
		CHECK(n.cli(turn_on).compare(0, 5, "OK - ") == 0);
		CHECK(!n.relays(message(), ON) && !n.relays(advert(), ON) && !n.relays(request(), ON) && billed(300, 300));
		CHECK(n.relays(makeSignedAdvert(identityFromSeed(0x44), ts++, fromHex("81"), spec), ON) && billed(0, 100));
		CHECK(refusedTexts(ON) == 0 && n.mesh.seen.cand == (FILTER_SPAM ? 1 : 0) && billed(0, 400));
		refused = refusedTexts(ON + 6 * 60 * MIN);
		CHECK((refused > 0) == (FILTER_SPAM != 0) && billed(100 * (uint64_t)refused, 400));
	}
#if !FILTER_SPAM
	fprintf(stderr, "note: this build has no spam scorer: part skipped\n");
#endif
}
