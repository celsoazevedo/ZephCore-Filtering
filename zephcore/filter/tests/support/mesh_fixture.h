/*
 * SPDX-License-Identifier: MIT
 * Host fixture: a real mesh::Mesh (Mesh.cpp, Dispatcher.cpp, the static packet
 * pool, SimpleMeshTables) fed raw frames through the radio receive path:
 * Radio::recvRaw -> Dispatcher::checkRecv -> Mesh::onRecvPacket.
 * Needs the mesh core sources (the `mesh` area links them).
 *
 * The packet pool is static (StaticPoolPacketManager.cpp): fixtures in one test
 * case share it; each case runs in its own process.
 */

#pragma once

#include "test.h"
#include "dispatcher_fixture.h"	/* upstream tests/support: scripted Radio, fake Clock */
#include "packet_builder.h"

#include <mesh/Identity.h>
#include <mesh/Mesh.h>
#include <mesh/SimpleMeshTables.h>
#include <mesh/StaticPoolPacketManager.h>

#include <cstddef>
#include <string>
#include <vector>

namespace filter_test {

/* Deterministic byte stream (test.h's LCG); not entropy. */
struct TestRng : mesh::RNG {
	uint32_t state = 0x5EED1234u;
	void random(uint8_t *dest, size_t len) override
	{
		for (size_t i = 0; i < len; i++) {
			dest[i] = (uint8_t)(nextRandom(state) >> 24);
		}
	}
};

struct TestRtc : mesh::RTCClock {
	uint32_t now = 1700000000;
	uint32_t getCurrentTime() override { return now; }
	void setCurrentTime(uint32_t t) override { now = t; }
};

/* Upstream's scripted radio with a settable SNR/RSSI for received frames. */
struct TestRadio : test_support::Radio {
	float snr = 0.0f;
	float rssi = -90.0f;
	float getLastSNR() const override { return snr; }
	float getLastRSSI() const override { return rssi; }
};

/* Ed25519 identity from a seed of 32 copies of one byte (Identity::fromSeed). */
inline mesh::LocalIdentity identityFromSeed(uint8_t seed_byte)
{
	uint8_t seed[SEED_SIZE];
	memset(seed, seed_byte, sizeof(seed));
	mesh::LocalIdentity id;
	id.fromSeed(seed);
	return id;
}

/* An advert signed by id exactly as Mesh::createAdvert signs: over
 * pub_key | timestamp | app_data. spec gives route, path and SNR. */
inline mesh::Packet makeSignedAdvert(const mesh::LocalIdentity &id, uint32_t timestamp,
				     const Bytes &app_data = Bytes(), PacketSpec spec = PacketSpec())
{
	CHECK(app_data.size() <= MAX_ADVERT_DATA_SIZE);
	Bytes message(id.pub_key, id.pub_key + PUB_KEY_SIZE);
	for (int i = 0; i < 4; i++) {
		message.push_back((uint8_t)(timestamp >> (8 * i)));
	}
	message.insert(message.end(), app_data.begin(), app_data.end());
	uint8_t sig[SIGNATURE_SIZE];
	id.sign(sig, message.data(), (int)message.size());
	spec.type = PAYLOAD_TYPE_ADVERT;
	spec.payload = advertPayload(id.pub_key, timestamp, app_data, sig);
	return makePacket(spec);
}

/* What onGroupDataRecv received. data is the decrypted payload as the core
 * hands it over: the plaintext plus the zero padding of its final block. */
struct GroupDelivery {
	mesh::Packet packet;
	uint8_t type;
	mesh::GroupChannel channel;
	Bytes data;
};

/* One allowPacketForward call and the answer given. */
struct ForwardQuery {
	mesh::Packet packet;
	bool allowed;
};

/* Mesh that offers configured channel keys and records what the core calls.
 * events holds one letter per hook call, in order: 'S' searchChannelsByHash,
 * 'G' onGroupDataRecv, 'F' allowPacketForward.
 * To attach code under test, subclass and override decideForward() (the
 * forward verdict), or the Mesh hooks themselves, calling the base to keep
 * the record. */
class RecordingMesh : public mesh::Mesh {
public:
	RecordingMesh(mesh::Radio &radio, mesh::MillisecondClock &ms, mesh::RNG &rng, mesh::RTCClock &rtc,
		      mesh::PacketManager &mgr, mesh::MeshTables &tables)
		: mesh::Mesh(radio, ms, rng, rtc, mgr, tables)
	{
	}

	std::vector<mesh::GroupChannel> channels;	/* offered when their hash byte matches */
	bool allow_forward = true;			/* decideForward() default */

	std::string events;
	std::vector<Bytes> channel_searches;		/* hash byte asked for, per search */
	std::vector<GroupDelivery> group_deliveries;
	std::vector<ForwardQuery> forward_queries;

protected:
	virtual bool decideForward(const mesh::Packet *packet)
	{
		(void)packet;
		return allow_forward;
	}

	int searchChannelsByHash(const uint8_t *hash, mesh::GroupChannel dest[], int max_matches) override
	{
		events.push_back('S');
		channel_searches.push_back(Bytes(hash, hash + PATH_HASH_SIZE));
		int n = 0;
		for (const mesh::GroupChannel &ch : channels) {
			if (n < max_matches && ch.hash[0] == hash[0]) {
				dest[n++] = ch;
			}
		}
		return n;
	}

	void onGroupDataRecv(mesh::Packet *packet, uint8_t type, const mesh::GroupChannel &channel, uint8_t *data,
			     size_t len) override
	{
		events.push_back('G');
		group_deliveries.push_back(GroupDelivery{*packet, type, channel, Bytes(data, data + len)});
	}

	bool allowPacketForward(const mesh::Packet *packet) override
	{
		events.push_back('F');
		bool allowed = decideForward(packet);
		forward_queries.push_back(ForwardQuery{*packet, allowed});
		return allowed;
	}
};

/* The fixture, parameterised on the mesh class (constructed with the same
 * arguments as mesh::Mesh). The node's identity comes from self_seed. */
template <class MeshT>
struct BasicMeshFixture {
	test_support::Clock clock;
	TestRadio radio;
	StaticPoolPacketManager pool;
	TestRng rng;
	TestRtc rtc;
	SimpleMeshTables tables;
	MeshT mesh{radio, clock, rng, rtc, pool, tables};
	size_t tx_taken = 0;	/* radio.sent entries already returned by transmitAll() */

	explicit BasicMeshFixture(uint8_t self_seed = 0x52)
	{
		mesh.self_id = identityFromSeed(self_seed);
		mesh.begin();
	}

	uint8_t selfHash() const { return mesh.self_id.pub_key[0]; }

	/* One raw frame through the radio receive path, with the given SNR. The
	 * radio is half-duplex and Dispatcher::loop() skips receive while a
	 * transmit is in flight, so one in flight completes first. */
	void receive(const Bytes &wire, float snr = 0.0f)
	{
		completeTx();
		radio.snr = snr;
		radio.incoming.push_back(wire);
		mesh.loop();
		CHECK(radio.incoming.empty());
	}

	/* p's wire bytes, received at p's SNR (Packet::_snr survives the trip). */
	void receive(const mesh::Packet &p) { receive(toWire(p), p.getSNR()); }

	void completeTx()
	{
		if (radio.active) {
			radio.completion = true;
			mesh.loop();
		}
	}

	/* Advance the clock in steps, completing each transmit, until nothing is
	 * queued or in flight. Returns every frame sent since the previous call
	 * (or since the fixture was made), including any sent during receive(). */
	std::vector<Bytes> transmitAll(uint32_t max_ms = 30000, uint32_t step_ms = 10)
	{
		for (uint32_t t = 0;; t += step_ms) {
			mesh.loop();
			completeTx();
			if (pool.getOutboundTotal() == 0 && !radio.active) {
				break;
			}
			CHECK(t < max_ms);
			clock.now += step_ms;
		}
		std::vector<Bytes> out(radio.sent.begin() + (std::ptrdiff_t)tx_taken, radio.sent.end());
		tx_taken = radio.sent.size();
		return out;
	}
};

typedef BasicMeshFixture<RecordingMesh> MeshFixture;

}
