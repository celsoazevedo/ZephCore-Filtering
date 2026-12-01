/*
 * SPDX-License-Identifier: MIT
 * Self-tests for support/packet_builder.h. Wire vectors are written by hand
 * from the header layout (Packet.h); the group vector comes from OpenSSL and
 * Python hashlib/hmac.
 */

#include "test.h"
#include "packet_builder.h"

#include <stdexcept>
#include <string.h>
#include <string>

using namespace filter_test;

namespace {

bool throws(void (*fn)())
{
	try {
		fn();
	} catch (const std::runtime_error &) {
		return true;
	}
	return false;
}

}

TEST(builder_wire_vectors, "FILT-SUPPORT-011", "Packet builder header, path and transport codes match hand-written wire bytes")
{
	PacketSpec spec;
	spec.route = ROUTE_TYPE_TRANSPORT_FLOOD;
	spec.type = PAYLOAD_TYPE_TXT_MSG;
	spec.hash_size = 2;
	spec.hops = 2;
	spec.transport_codes[0] = 0x1234;
	spec.transport_codes[1] = 0xABCD;
	spec.payload = fromHex("dead");
	/* header 0x08 | codes LE | path_len (1<<6)|2 | pattern path | payload */
	CHECK(toHex(toWire(makePacket(spec))) == "083412cdab4210112021dead");

	CHECK(toHex(toWire(makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, fromHex("0102"), 1, 3))) ==
	      "1503102030" "0102");

	spec = PacketSpec();
	spec.route = ROUTE_TYPE_DIRECT;
	spec.type = PAYLOAD_TYPE_ADVERT;
	spec.hash_size = 3;
	spec.hops = 1;
	spec.path = fromHex("aabbcc");
	spec.payload = fromHex("ff");
	CHECK(toHex(toWire(makePacket(spec))) == "1281aabbccff");

	spec = PacketSpec();
	spec.route = ROUTE_TYPE_TRANSPORT_DIRECT;
	spec.type = PAYLOAD_TYPE_ACK;
	spec.transport_codes[0] = 1;
	spec.transport_codes[1] = 2;
	spec.payload = fromHex("01020304");
	CHECK(toHex(toWire(makePacket(spec))) == "0f010002000001020304");

	mesh::Packet p = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, fromHex("01"), 1, 0, -9);
	CHECK(p._snr == -9 && p.getSNR() == -2.25f);
	CHECK(p.getPayloadType() == PAYLOAD_TYPE_GRP_TXT && p.getRouteType() == ROUTE_TYPE_FLOOD);

	/* Transport codes on a non-transport route are a test-authoring error. */
	CHECK(throws([] {
		PacketSpec bad;
		bad.transport_codes[0] = 7;
		makePacket(bad);
	}));
	CHECK(throws([] { makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, Bytes(), 4, 1); }));
	CHECK(throws([] { makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, Bytes(), 2, 33); }));
}

TEST(builder_round_trip, "FILT-SUPPORT-012", "Every route, hash size and hop count round-trips through writeTo and readFrom")
{
	const uint8_t routes[] = {ROUTE_TYPE_TRANSPORT_FLOOD, ROUTE_TYPE_FLOOD, ROUTE_TYPE_DIRECT,
				  ROUTE_TYPE_TRANSPORT_DIRECT};
	for (uint8_t route : routes) {
		for (uint8_t hs = 1; hs <= 3; hs++) {
			const uint8_t max_hops = (uint8_t)(MAX_PATH_SIZE / hs < 63 ? MAX_PATH_SIZE / hs : 63);
			const uint8_t hop_counts[] = {0, 1, max_hops};
			for (uint8_t hops : hop_counts) {
				PacketSpec spec;
				spec.route = route;
				spec.type = PAYLOAD_TYPE_GRP_DATA;
				spec.hash_size = hs;
				spec.hops = hops;
				spec.payload = Bytes((size_t)(1 + hops), (uint8_t)(0xA0 + hs));
				if (route == ROUTE_TYPE_TRANSPORT_FLOOD || route == ROUTE_TYPE_TRANSPORT_DIRECT) {
					spec.transport_codes[0] = 0x0102;
					spec.transport_codes[1] = 0xFEFF;
				}
				const mesh::Packet p = makePacket(spec);
				const Bytes wire = toWire(p);
				CHECK((int)wire.size() == p.getRawLength());
				const mesh::Packet q = fromWire(wire);
				CHECK(q.header == p.header && q.path_len == p.path_len);
				CHECK(q.getPathHashSize() == hs && q.getPathHashCount() == hops);
				CHECK(pathOf(q) == pathOf(p) && payloadOf(q) == payloadOf(p));
				CHECK(q.transport_codes[0] == p.transport_codes[0]);
				CHECK(q.transport_codes[1] == p.transport_codes[1]);
				for (unsigned e = 0; e < hops; e++) {
					CHECK(q.path[e * hs] == pathPatternByte(e, 0));
				}
			}
		}
	}
	mesh::Packet out;
	CHECK(!tryFromWire(fromHex("15"), out));	/* header only */
	CHECK(!tryFromWire(fromHex("1503102030"), out));	/* path but no payload */
}

TEST(builder_advert, "FILT-SUPPORT-013", "Advert payload is laid out as Mesh::createAdvert")
{
	uint8_t pub[PUB_KEY_SIZE];
	for (int i = 0; i < PUB_KEY_SIZE; i++) {
		pub[i] = (uint8_t)(0xC0 + i);
	}
	const Bytes app = fromHex("81aabb");
	const Bytes payload = advertPayload(pub, 0x01020304, app);
	CHECK(payload.size() == 32 + 4 + 64 + 3);
	CHECK(Bytes(payload.begin(), payload.begin() + 32) == Bytes(pub, pub + 32));
	CHECK(toHex(payload.data() + ADVERT_TIMESTAMP_OFFSET, 4) == "04030201");
	CHECK(Bytes(payload.begin() + ADVERT_SIGNATURE_OFFSET, payload.begin() + ADVERT_APP_DATA_OFFSET) ==
	      Bytes(SIGNATURE_SIZE, 0));
	CHECK(Bytes(payload.begin() + ADVERT_APP_DATA_OFFSET, payload.end()) == app);

	uint8_t sig[SIGNATURE_SIZE];
	memset(sig, 0x5A, sizeof(sig));
	CHECK(advertPayload(pub, 0, Bytes(), sig)[ADVERT_SIGNATURE_OFFSET + 63] == 0x5A);

	PacketSpec spec;
	spec.hops = 2;
	const mesh::Packet p = makeAdvert(pub, 0x01020304, app, spec);
	CHECK(p.getPayloadType() == PAYLOAD_TYPE_ADVERT && p.getRouteType() == ROUTE_TYPE_FLOOD);
	CHECK(p.getPathHashCount() == 2 && payloadOf(p) == payload);
	CHECK(throws([] {
		uint8_t key[PUB_KEY_SIZE] = {0};
		advertPayload(key, 0, Bytes(MAX_ADVERT_DATA_SIZE + 1, 0));
	}));
}

TEST(builder_group_plaintext, "FILT-SUPPORT-014", "Group plaintext is laid out as BaseChatMesh sendGroupMessage and sendGroupData")
{
	/* ts LE | TXT_TYPE_PLAIN | "alice: hello" */
	CHECK(toHex(groupTextPlaintext(1700000000, "alice", "hello")) == "00f1536500616c6963653a2068656c6c6f");
	CHECK(groupTextPlaintext(1, "a", "b", TXT_TYPE_SIGNED_PLAIN)[4] == TXT_TYPE_SIGNED_PLAIN);
	CHECK(toHex(groupTextPlaintext(0, "bob", "")) == "0000000000" "626f623a20");

	/* Prefix + text is cut at MAX_TEXT_LEN (160), as the companion does. */
	const std::string text(200, 'x');
	const Bytes long_msg = groupTextPlaintext(0, "bob", text.c_str());
	CHECK(long_msg.size() == 5 + 160);
	CHECK(long_msg.back() == 'x' && long_msg[5 + 4] == ' ');

	CHECK(toHex(groupDataPlaintext(0xFFFF, fromHex("010203"))) == "ffff03010203");
	CHECK(toHex(groupDataPlaintext(0x1234, Bytes())) == "341200");
}

TEST(builder_group_packet, "FILT-SUPPORT-015", "Group packet matches an independent Public-channel vector and decrypts")
{
	const mesh::GroupChannel pub = publicChannel();
	CHECK(pub.hash[0] == 0x11);
	for (int i = 16; i < PUB_KEY_SIZE; i++) {
		CHECK(pub.secret[i] == 0);
	}

	const mesh::Packet p = makeGroupText(pub, 1700000000, "alice", "hello");
	CHECK(p.getPayloadType() == PAYLOAD_TYPE_GRP_TXT && p.getRouteType() == ROUTE_TYPE_FLOOD);
	CHECK(p.getPathHashCount() == 0);
	CHECK(toHex(payloadOf(p)) == "111b8148f4884524f1fdd7ead13790fca6e1eca10f37a224f5064d772354633c4c1f22");

	Bytes plain;
	CHECK(decryptGroupPayload(pub, payloadOf(p), plain));
	const Bytes expect = groupTextPlaintext(1700000000, "alice", "hello");
	CHECK(plain.size() == 32);
	CHECK(Bytes(plain.begin(), plain.begin() + (std::ptrdiff_t)expect.size()) == expect);
	CHECK(Bytes(plain.begin() + (std::ptrdiff_t)expect.size(), plain.end()) == Bytes(32 - expect.size(), 0));

	mesh::GroupChannel wrong = pub;
	wrong.secret[5] ^= 0x40;
	CHECK(!decryptGroupPayload(wrong, payloadOf(p), plain));

	PacketSpec spec;
	spec.route = ROUTE_TYPE_TRANSPORT_FLOOD;
	spec.transport_codes[0] = 0x4242;
	spec.hops = 3;
	spec.snr_qdb = 20;
	const Bytes data = fromHex("000102030405060708090a0b0c0d0e0f10");
	const mesh::Packet d = makeGroupData(pub, data, spec);
	CHECK(d.getPayloadType() == PAYLOAD_TYPE_GRP_DATA && d.getRouteType() == ROUTE_TYPE_TRANSPORT_FLOOD);
	CHECK(d.transport_codes[0] == 0x4242 && d.getPathHashCount() == 3 && d._snr == 20);
	CHECK(d.payload[0] == 0x11 && d.payload_len == 1 + CIPHER_MAC_SIZE + 32);
	CHECK(decryptGroupPayload(pub, payloadOf(d), plain));
	CHECK(Bytes(plain.begin(), plain.begin() + (std::ptrdiff_t)data.size()) == data);
}

TEST(builder_channels, "FILT-SUPPORT-016", "Hashtag and 32-byte channels derive key and hash as the companion does")
{
	/* Python: psk = sha256(b"#test")[:16]; hash = sha256(psk)[0] */
	const mesh::GroupChannel t = hashtagChannel("#test");
	CHECK(toHex(t.secret, 16) == "9cd8fcf22a47333b591d96a2b848b73f");
	CHECK(t.hash[0] == 0xd9);
	CHECK(Bytes(t.secret + 16, t.secret + 32) == Bytes(16, 0));
	CHECK(hashtagChannel("#zephcore").hash[0] == 0xb2);

	/* A 256-bit key is hashed over all 32 bytes. */
	Bytes key32(32);
	for (size_t i = 0; i < key32.size(); i++) {
		key32[i] = (uint8_t)i;
	}
	uint8_t digest[32];
	mesh::Utils::sha256(digest, sizeof(digest), key32.data(), 32);
	CHECK(makeChannel(key32).hash[0] == digest[0]);
	CHECK(throws([] { makeChannel(Bytes(20, 1)); }));
}

TEST(builder_hex, "FILT-SUPPORT-017", "Hex helpers round-trip and reject malformed input")
{
	CHECK(fromHex("0aFf 10") == Bytes({0x0a, 0xff, 0x10}));
	CHECK(toHex(fromHex("0AFF10")) == "0aff10");
	CHECK(fromHex("").empty());
	CHECK(bytesOf("ab") == Bytes({'a', 'b'}));
	CHECK(throws([] { fromHex("abc"); }));
	CHECK(throws([] { fromHex("zz"); }));
}
