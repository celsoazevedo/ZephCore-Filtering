/*
 * SPDX-License-Identifier: MIT
 * Smoke tests for the real ZephCore receive path on the host: raw frames go
 * through the scripted radio into Dispatcher and Mesh (real Mesh.cpp,
 * SimpleMeshTables, Utils.cpp crypto). No filter code involved.
 */

#include "test.h"
#include "mesh_fixture.h"

#include <string.h>

using namespace filter_test;

namespace {

const uint32_t TS = 1700000000;

/* A GRP_TXT on the Public channel, heard after 2 hops at -2.25 dB. */
mesh::Packet publicMessage()
{
	PacketSpec spec;
	spec.hops = 2;
	spec.snr_qdb = -9;
	return makeGroupText(publicChannel(), TS, "alice", "hello", spec);
}

}

TEST(mesh_group_decrypt_then_forward, "FILT-MESH-001", "Public channel GRP_TXT is decrypted to its exact plaintext, then offered for forwarding")
{
	MeshFixture f;
	f.mesh.channels.push_back(publicChannel());
	const mesh::Packet sent = publicMessage();
	f.receive(sent);

	CHECK(f.mesh.events == "SGF");
	CHECK(f.mesh.channel_searches.size() == 1 && f.mesh.channel_searches[0] == Bytes({0x11}));

	CHECK(f.mesh.group_deliveries.size() == 1);
	const GroupDelivery &d = f.mesh.group_deliveries[0];
	CHECK(d.type == PAYLOAD_TYPE_GRP_TXT);
	CHECK(d.channel.hash[0] == 0x11);
	CHECK(memcmp(d.channel.secret, publicChannel().secret, PUB_KEY_SIZE) == 0);
	/* 17 plaintext bytes arrive padded with zeros to two cipher blocks. */
	const Bytes plain = groupTextPlaintext(TS, "alice", "hello");
	CHECK(d.data.size() == 32);
	CHECK(Bytes(d.data.begin(), d.data.begin() + (std::ptrdiff_t)plain.size()) == plain);
	CHECK(Bytes(d.data.begin() + (std::ptrdiff_t)plain.size(), d.data.end()) == Bytes(32 - plain.size(), 0));
	CHECK(d.packet._snr == -9);

	CHECK(f.mesh.forward_queries.size() == 1);
	const mesh::Packet &q = f.mesh.forward_queries[0].packet;
	CHECK(q.getPayloadType() == PAYLOAD_TYPE_GRP_TXT && q.isRouteFlood());
	CHECK(q.getPathHashCount() == 2 && pathOf(q) == pathOf(sent));
	CHECK(payloadOf(q) == payloadOf(sent));
	CHECK(q._snr == -9);

	/* Forward allowed: the same payload goes out once, with this node's hash appended. */
	const std::vector<Bytes> tx = f.transmitAll();
	CHECK(tx.size() == 1);
	const mesh::Packet out = fromWire(tx[0]);
	CHECK(out.getPathHashCount() == 3);
	CHECK(out.path[0] == sent.path[0] && out.path[1] == sent.path[1] && out.path[2] == f.selfHash());
	CHECK(payloadOf(out) == payloadOf(sent));
}

TEST(mesh_group_wrong_key, "FILT-MESH-002", "GRP_TXT with no usable key: no group delivery, forward still consulted")
{
	MeshFixture f;
	mesh::GroupChannel wrong = publicChannel();	/* hash 0x11, different secret */
	wrong.secret[0] ^= 0x01;
	f.mesh.channels.push_back(wrong);
	f.mesh.allow_forward = false;
	f.receive(publicMessage());

	CHECK(f.mesh.events == "SF");	/* candidate offered, MAC failed, then the forward hook */
	CHECK(f.mesh.group_deliveries.empty());
	CHECK(f.mesh.forward_queries.size() == 1);
	CHECK(f.mesh.forward_queries[0].packet.getPayloadType() == PAYLOAD_TYPE_GRP_TXT);
	CHECK(!f.mesh.forward_queries[0].allowed);
	CHECK(f.transmitAll().empty());

	/* No key at all for the hash: the same outcome. */
	MeshFixture g;
	g.receive(makeGroupText(hashtagChannel("#test"), TS, "bob", "hi"));
	CHECK(g.mesh.events == "SF");
	CHECK(g.mesh.channel_searches[0] == Bytes({hashtagChannel("#test").hash[0]}));

	/* The right key stored under another hash byte is not offered. */
	MeshFixture h;
	mesh::GroupChannel rehashed = publicChannel();
	rehashed.hash[0] = 0x12;
	h.mesh.channels.push_back(rehashed);
	h.receive(publicMessage());
	CHECK(h.mesh.events == "SF");
	CHECK(h.mesh.group_deliveries.empty());
}

TEST(mesh_duplicate_dropped, "FILT-MESH-003", "A repeated frame is dropped by the real seen-table before any hook")
{
	MeshFixture f;
	f.mesh.channels.push_back(publicChannel());
	const mesh::Packet p = publicMessage();
	f.receive(p);
	f.receive(p);
	CHECK(f.mesh.events == "SGF");

	/* The same payload via a different path is still the same packet hash. */
	PacketSpec spec;
	spec.hops = 4;
	spec.payload = payloadOf(p);
	spec.type = PAYLOAD_TYPE_GRP_TXT;
	f.receive(makePacket(spec));
	CHECK(f.mesh.events == "SGF");
	CHECK(f.transmitAll().size() == 1);
}

TEST(mesh_advert_signature, "FILT-MESH-004", "A signed advert reaches the forward hook; an unsigned builder advert does not")
{
	MeshFixture f;
	const mesh::LocalIdentity node = identityFromSeed(0x33);
	PacketSpec spec;
	spec.hops = 1;
	f.receive(makeSignedAdvert(node, TS, fromHex("81"), spec));
	CHECK(f.mesh.events == "F");
	CHECK(f.mesh.forward_queries[0].packet.getPayloadType() == PAYLOAD_TYPE_ADVERT);
	CHECK(memcmp(f.mesh.forward_queries[0].packet.payload, node.pub_key, PUB_KEY_SIZE) == 0);

	MeshFixture g;
	g.receive(makeAdvert(identityFromSeed(0x44).pub_key, TS, fromHex("81"), spec));
	CHECK(g.mesh.events.empty());
	CHECK(g.mesh.forward_queries.empty());
}
