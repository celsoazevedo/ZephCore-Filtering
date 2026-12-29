/*
 * SPDX-License-Identifier: MIT
 * The filter through ZephCore's real receive path: frames go through the scripted radio into Dispatcher and
 * Mesh (real Mesh.cpp, SimpleMeshTables, Ed25519 adverts, Utils.cpp crypto) and reach a PacketFilter
 * attached as the repeater attaches it (support/filter_mesh.h). Expected values come from the reference's
 * user guide (FILTER.md) and the oracle, not from this code.
 */

#include "test.h"
#include "mesh_fixture.h"
#include "filter_mesh.h"

#include <string.h>

#include <string>

using namespace filter_test;

namespace {

const uint32_t TS = 1700000000;

/* No regions defined: a region= condition names nothing. */
struct NoRegions final : FilterRegionResolver {
	const char *resolveRegion(const char *) override { return NULL; }
};

/* The node under test: a fresh filter (Public stored) switched on with `filter on`, as the reference boots (a
 * fresh node starts off here, PARITY #13); floods arrive unscoped. */
struct Node : BasicMeshFixture<FilterMesh> {
	FilterFileStore store;
	NoRegions regions;
	FilterMeshRegion wildcard{0, "*"};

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
};

mesh::Packet groupText(const mesh::GroupChannel &ch, const char *sender, const char *text, uint8_t hops = 2,
		       uint32_t ts = TS)
{
	PacketSpec spec;
	spec.hops = hops;
	return makeGroupText(ch, ts, sender, text, spec);
}

/* A relayed flood packet: the received payload, our hash appended to the path. */
void checkRelayed(Node &n, const mesh::Packet &in)
{
	const std::vector<Bytes> tx = n.transmitAll();
	CHECK(tx.size() == 1);
	const mesh::Packet out = fromWire(tx[0]);
	CHECK(payloadOf(out) == payloadOf(in));
	CHECK(out.getPathHashCount() == in.getPathHashCount() + 1);
	CHECK(out.path[in.getPathByteLen()] == n.selfHash());
}

}

TEST(mesh_filter_content_drop, "FILT-MESH-005", "A content rule drops a matching encrypted group message, which is not retransmitted; a non-matching one is")
{
	/* FILTER.md: "filter add sender=^SpamBot$" drops that sender's group text, decided on the decrypted message */
	Node n;
	CHECK(n.cli("add sender=^Alice$") == "OK - rule 0 added");

	const mesh::Packet alice = groupText(publicChannel(), "Alice", "hello world");
	n.receive(alice);
	CHECK(n.mesh.seen.cand == 1 && n.mesh.seen.dec == 1);
	CHECK(n.mesh.seen.content == FILTER_ACT_DROP);
	CHECK(n.mesh.seen.hook == -1);   /* a content drop never reaches the forward hook */
	CHECK(n.transmitAll().empty());
	CHECK(n.filter().ruleStats(0).hits == 1);

	const mesh::Packet bob = groupText(publicChannel(), "Bob", "hello world");
	n.receive(bob);
	CHECK(n.mesh.seen.content == FILTER_ACT_ALLOW);
	CHECK(n.mesh.seen.check == FILTER_ACT_ALLOW && n.mesh.seen.hook == 1);
	checkRelayed(n, bob);
	CHECK(n.filter().ruleStats(0).hits == 1);
}

TEST(mesh_filter_direct_group, "FILT-MESH-006", "A group packet on a direct route is not decrypted and content rules do not match it")
{
	/* FILTER.md: "A packet addressed directly to this repeater is never decrypted ... chan=, sender= and
	 * text= cannot match it here even when you have the key. Use packet-level conditions" */
	Node n;
	CHECK(n.cli("add sender=^Alice$") == "OK - rule 0 added");
	PacketSpec spec;
	spec.route = ROUTE_TYPE_DIRECT;
	spec.hops = 2;
	spec.path = Bytes({ n.selfHash(), 0x42 });
	const mesh::Packet direct = makeGroupText(publicChannel(), TS, "Alice", "hi", spec);
	n.mesh.recv_pkt_region = NULL;   /* direct packets arrive with no region */
	n.receive(direct);
	CHECK(n.mesh.seen.cand == -1 && n.mesh.seen.dec == -1 && n.mesh.seen.content == -1);
	CHECK(n.mesh.seen.check == FILTER_ACT_ALLOW && n.mesh.seen.hook == 1);
	const std::vector<Bytes> tx = n.transmitAll();
	CHECK(tx.size() == 1);   /* relayed with this node removed from the path */
	CHECK(pathOf(fromWire(tx[0])) == Bytes({ 0x42 }));
	CHECK(n.filter().ruleStats(0).hits == 0);

	/* a packet-level rule in its place does decide it (one rule at a time: any capacity holds it) */
	CHECK(n.cli("del 0") == "OK - rule 0 deleted");
	CHECK(n.cli("add type=txt route=direct") == "OK - rule 0 added");
	const mesh::Packet again = makeGroupText(publicChannel(), TS + 1, "Alice", "hi", spec);
	n.receive(again);
	CHECK(n.mesh.seen.check == FILTER_ACT_DROP && n.mesh.seen.hook == 0);
	CHECK(n.transmitAll().empty());
	CHECK(n.filter().ruleStats(0).hits == 1);
}

TEST(mesh_filter_addressed_to_us, "FILT-MESH-007", "Traffic addressed to the repeater itself is handled and never filtered")
{
	/* FILTER.md: "Traffic addressed to this repeater is handled, not filtered ... The filter never gates your
	 * ability to log in or read status." A catch-all drop rule is in place. */
	Node n;
	CHECK(n.cli("add") == "OK - rule 0 added");

	/* an ANON_REQ (a login) to this node: ECDH with the node's key, decrypted by the core and consumed */
	const mesh::LocalIdentity client = identityFromSeed(0x61);
	uint8_t secret[PUB_KEY_SIZE];
	client.calcSharedSecret(secret, n.mesh.self_id.pub_key);
	const Bytes request = bytesOf("....password");
	uint8_t enc[MAX_PACKET_PAYLOAD];
	const int enc_len = mesh::Utils::encryptThenMAC(secret, enc, request.data(), (int)request.size());
	CHECK(enc_len > 0);
	PacketSpec spec;
	spec.type = PAYLOAD_TYPE_ANON_REQ;
	spec.hops = 1;
	spec.payload = Bytes({ n.selfHash() });
	spec.payload.insert(spec.payload.end(), client.pub_key, client.pub_key + PUB_KEY_SIZE);
	spec.payload.insert(spec.payload.end(), enc, enc + enc_len);
	n.receive(makePacket(spec));
	CHECK(n.mesh.seen.hook == -1 && n.mesh.seen.check == -1);
	CHECK(n.transmitAll().empty());

	/* a direct request with an empty path: it has arrived */
	n.mesh.recv_pkt_region = NULL;
	n.receive(makePacket(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_REQ, Bytes({ n.selfHash(), 1, 2, 3, 4, 5, 6, 7 })));
	CHECK(n.mesh.seen.hook == -1 && n.mesh.seen.check == -1);

	CHECK(n.filter().ruleStats(0).hits == 0);
	CHECK(n.filter().airEvaluatedMs() == 0);

	/* the same ANON_REQ shape for another node is relay traffic, and the rule drops it */
	n.mesh.recv_pkt_region = &n.wildcard;
	spec.payload[0] = (uint8_t)(n.selfHash() ^ 0xFF);
	n.receive(makePacket(spec));
	CHECK(n.mesh.seen.check == FILTER_ACT_DROP);
	CHECK(n.filter().ruleStats(0).hits == 1);
}

TEST(mesh_filter_verdict_scope, "FILT-MESH-008", "A content verdict never carries over to the next packet in the same slot")
{
	/* FILTER.md / the reference's MyMesh::onRecvPacket: the stashed verdict belongs to one receive. Packet A
	 * is dropped by content (its verdict is never consumed by the forward hook); packet B, in the same slot
	 * with the same type and payload, arrives on a direct route via us (no decrypt step) and must be judged
	 * by the packet-level scan, where the chan= rule does not apply. */
	Node n;
	CHECK(n.cli("add chan=Public") == "OK - rule 0 added");
	const mesh::Packet a = groupText(publicChannel(), "Alice", "hello");
	mesh::Packet slot = a;
	n.mesh.receive(&slot);
	CHECK(n.mesh.seen.content == FILTER_ACT_DROP && n.mesh.seen.hook == -1);

	PacketSpec spec;
	spec.route = ROUTE_TYPE_DIRECT;
	spec.type = PAYLOAD_TYPE_GRP_TXT;
	spec.hops = 2;
	spec.path = Bytes({ n.selfHash(), 0x42 });
	spec.payload = payloadOf(a);
	slot = makePacket(spec);
	n.mesh.recv_pkt_region = NULL;
	n.mesh.receive(&slot);
	CHECK(n.mesh.seen.check == FILTER_ACT_ALLOW && n.mesh.seen.hook == 1);
	CHECK(n.filter().ruleStats(0).hits == 1);
}

TEST(mesh_filter_off, "FILT-MESH-009", "With the rules, the advert limit, dead pairs, and the scorer off, nothing is decrypted, nothing is evaluated, and everything is relayed")
{
	/* FILTER.md: "filter off" stops the rules; the other three are off on a fresh node. The reference offers no channel
	 * keys while the rules and the scorer are off. */
	Node n;
	CHECK(n.cli("add") == "OK - rule 0 added");
	CHECK(n.cli("off") == "OK - filter off");
	const mesh::Packet msg = groupText(publicChannel(), "Alice", "hello");
	n.receive(msg);
	CHECK(n.mesh.seen.cand == 0 && n.mesh.seen.dec == 0 && n.mesh.seen.content == -1);
	CHECK(n.mesh.seen.check == FILTER_ACT_ALLOW && n.mesh.seen.hook == 1);
	checkRelayed(n, msg);

	PacketSpec spec;
	spec.hops = 1;
	const mesh::Packet adv = makeSignedAdvert(identityFromSeed(0x33), TS, fromHex("81"), spec);
	n.receive(adv);
	CHECK(n.mesh.seen.check == FILTER_ACT_ALLOW);
	checkRelayed(n, adv);
	CHECK(n.filter().ruleStats(0).hits == 0 && n.filter().airEvaluatedMs() == 0);
}

TEST(mesh_filter_advert_limiter, "FILT-MESH-010", "The advert limiter relays an origin's first signed advert, refuses the next within the window; a refused advert starts no window")
{
	/* FILTER.md: "each node's advert is forwarded at most once every N hours ... An advert refused afterwards
	 * (by set off, a hop limit, an unknown region, loop detection ...) does not use up the node's budget" */
	Node n;
	CHECK(n.cli("ratelimit advert 1") == "OK - advert ratelimit 1h");
	const mesh::LocalIdentity x = identityFromSeed(0x33);
	const mesh::LocalIdentity y = identityFromSeed(0x44);
	PacketSpec spec;
	spec.hops = 1;

	n.mesh.uptime_ms = 1000;
	const mesh::Packet x1 = makeSignedAdvert(x, TS, fromHex("81"), spec);
	n.receive(x1);
	CHECK(n.mesh.seen.check == FILTER_ACT_ALLOW && n.mesh.seen.hook == 1);
	checkRelayed(n, x1);

	n.mesh.uptime_ms = 5000;
	n.receive(makeSignedAdvert(x, TS + 60, fromHex("81"), spec));   /* a new advert, not a duplicate */
	CHECK(n.mesh.seen.check == FILTER_ACT_DROP && n.mesh.seen.hook == 0);
	CHECK(n.transmitAll().empty());
	CHECK(n.filter().limiterDrops() == 1);

	/* refused by the stock checks (forwarding off): no window starts */
	n.mesh.stock_checks_pass = false;
	n.receive(makeSignedAdvert(y, TS, fromHex("81"), spec));
	CHECK(n.mesh.seen.check == FILTER_ACT_ALLOW && n.mesh.seen.hook == 0);
	CHECK(n.transmitAll().empty());
	CHECK(n.filter().advertCacheCount(0) == 1);
	n.mesh.stock_checks_pass = true;
	const mesh::Packet y2 = makeSignedAdvert(y, TS + 1, fromHex("81"), spec);
	n.receive(y2);
	CHECK(n.mesh.seen.check == FILTER_ACT_ALLOW && n.mesh.seen.hook == 1);
	checkRelayed(n, y2);

	/* the window of an hour and one slice of 9 minutes after x's relay (minute 0), x is relayed again */
	n.mesh.uptime_ms = 72 * 60000;
	const mesh::Packet x3 = makeSignedAdvert(x, TS + 3600, fromHex("81"), spec);
	n.receive(x3);
	CHECK(n.mesh.seen.check == FILTER_ACT_ALLOW);
	checkRelayed(n, x3);
}

TEST(mesh_filter_duplicate, "FILT-MESH-011", "A duplicate of an already seen packet is dropped by the core before the filter, and counted once")
{
	/* the seen-table runs before the forward hook: a repeat costs no hit, no throttle pass and no airtime */
	Node n;
	CHECK(n.cli("add type=advert action=forward") == "OK - rule 0 added");
	PacketSpec spec;
	spec.hops = 1;
	const mesh::Packet adv = makeSignedAdvert(identityFromSeed(0x33), TS, fromHex("81"), spec);
	n.receive(adv);
	CHECK(n.mesh.seen.check == FILTER_ACT_FORWARD);
	checkRelayed(n, adv);
	n.receive(adv);
	CHECK(n.mesh.seen.check == -1 && n.mesh.seen.hook == -1);
	CHECK(n.transmitAll().empty());
	CHECK(n.filter().ruleStats(0).hits == 1);
	CHECK(n.filter().airEvaluatedMs() == 100);   /* the scripted radio's estimate, once */
}

TEST(mesh_filter_deferred_save, "FILT-MESH-012", "An edit is saved once, 3 s after the latest edit of a burst; an erase cancels a pending save, also when it fails")
{
	/* FILTER.md: "An edit is written to flash about 3 seconds after you make it (a burst of commands costs one
	 * write)"; RepeaterMesh::formatFileSystem() cancels a pending filter save before it formats (PARITY.md #8).
	 * One rule and the Public channel: any capacity holds them. */
	Node n;
	CHECK(n.mesh._packet_filter_save_at == 3000);   /* first boot (Public), and Node's `filter on` at 0: saved at 3 s */
	n.mesh.uptime_ms = 3000;
	n.mesh.runPacketFilterSave();
	CHECK(n.store.save_attempts == 1 && n.store.exists);

	n.mesh.uptime_ms = 10000;
	CHECK(n.cli("add type=advert") == "OK - rule 0 added");
	n.mesh.uptime_ms = 11000;
	CHECK(n.cli("ratelimit advert 5") == "OK - advert ratelimit 5h");
	CHECK(n.mesh.msUntilPacketFilterSave() == 3000);
	n.mesh.uptime_ms = 13999;
	n.mesh.runPacketFilterSave();
	CHECK(n.store.save_attempts == 1);
	n.mesh.uptime_ms = 14000;
	n.mesh.runPacketFilterSave();
	n.mesh.runPacketFilterSave();
	CHECK(n.store.save_attempts == 2);
	CHECK(n.store.bytes.size() == 7 + 190 + 50);

	/* an erase that fails still cancels the pending save; the file is left as it was */
	n.cli("off");
	n.store.format_fails = true;
	CHECK(!n.mesh.formatFileSystem());
	CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
	CHECK(n.filter().numRules() == 0 && n.filter().advertRatelimit() == 0);   /* what an erase leaves in RAM */
	n.mesh.uptime_ms = 18000;
	n.mesh.runPacketFilterSave();
	CHECK(n.store.save_attempts == 2 && n.store.exists);

	n.store.format_fails = false;
	n.cli("on");
	CHECK(n.mesh.formatFileSystem());
	CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
	n.mesh.uptime_ms = 30000;
	n.mesh.runPacketFilterSave();
	CHECK(n.store.save_attempts == 2 && !n.store.exists);
}
