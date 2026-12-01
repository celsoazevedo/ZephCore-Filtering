/*
 * SPDX-License-Identifier: MIT
 * Test helpers: mesh::Packet values, their wire bytes, adverts and encrypted
 * group packets. Link deps: zephcore/src/Packet.cpp and mesh::Utils (the
 * common host crypto); mesh/Mesh.h is included only for mesh::GroupChannel.
 * Invalid arguments fail the test through CHECK.
 */

#pragma once

#include "test.h"

#include <mesh/Mesh.h>
#include <mesh/Packet.h>
#include <mesh/Utils.h>
#include <TxtDataHelpers.h>

#include <string.h>
#include <string>
#include <vector>

namespace filter_test {

typedef std::vector<uint8_t> Bytes;

/* ---- hex ---- */

/* Lower-case hex, no separators. */
inline std::string toHex(const uint8_t *data, size_t len)
{
	static const char digits[] = "0123456789abcdef";
	std::string out;
	out.reserve(len * 2);
	for (size_t i = 0; i < len; i++) {
		out.push_back(digits[data[i] >> 4]);
		out.push_back(digits[data[i] & 0x0f]);
	}
	return out;
}

inline std::string toHex(const Bytes &b)
{
	return toHex(b.data(), b.size());
}

/* Either case; spaces are ignored. An odd digit count or a non-hex character fails the test. */
inline Bytes fromHex(const std::string &hex)
{
	Bytes out;
	int hi = -1;
	for (char c : hex) {
		int v;
		if (c >= '0' && c <= '9') {
			v = c - '0';
		} else if (c >= 'a' && c <= 'f') {
			v = c - 'a' + 10;
		} else if (c >= 'A' && c <= 'F') {
			v = c - 'A' + 10;
		} else {
			CHECK(c == ' ');
			continue;
		}
		if (hi < 0) {
			hi = v;
		} else {
			out.push_back((uint8_t)((hi << 4) | v));
			hi = -1;
		}
	}
	CHECK(hi < 0);
	return out;
}

/* The characters of s, without the terminating NUL. */
inline Bytes bytesOf(const char *s)
{
	return Bytes(s, s + strlen(s));
}

/* ---- packets ---- */

/* Every field defined: Packet's constructor sets only header, path_len and payload_len. */
inline void clearPacket(mesh::Packet &p)
{
	p.header = 0;
	p.path_len = 0;
	p.payload_len = 0;
	p.transport_codes[0] = p.transport_codes[1] = 0;
	memset(p.path, 0, sizeof(p.path));
	memset(p.payload, 0, sizeof(p.payload));
	p._snr = 0;
}

/* Default path fill: entry e, byte b = ((e + 1) << 4) | b, so hash size 1 gives
 * 10 20 30 ... and size 2 gives 10 11 20 21 ... (as the reference's tests). */
inline uint8_t pathPatternByte(unsigned entry, unsigned byte)
{
	return (uint8_t)(((entry + 1) << 4) | byte);
}

struct PacketSpec {
	uint8_t route = ROUTE_TYPE_FLOOD;	/* ROUTE_TYPE_* */
	uint8_t type = PAYLOAD_TYPE_RAW_CUSTOM;	/* PAYLOAD_TYPE_* */
	uint8_t version = PAYLOAD_VER_1;
	uint8_t hash_size = 1;			/* path hash size, 1..3 */
	uint8_t hops = 0;			/* path entries */
	Bytes path;				/* hops * hash_size bytes; empty: pathPatternByte fill */
	Bytes payload;
	int8_t snr_qdb = 0;			/* Packet::_snr: SNR in quarter dB */
	uint16_t transport_codes[2] = {0, 0};	/* transport routes only */
};

inline mesh::Packet makePacket(const PacketSpec &spec)
{
	CHECK(spec.route <= ROUTE_TYPE_TRANSPORT_DIRECT);
	CHECK(spec.type <= PH_TYPE_MASK);
	CHECK(spec.version <= PH_VER_MASK);
	CHECK(spec.hash_size >= 1 && spec.hash_size <= 3);
	CHECK(spec.hops <= 63 && spec.hops * spec.hash_size <= MAX_PATH_SIZE);
	CHECK(spec.path.empty() || spec.path.size() == (size_t)spec.hops * spec.hash_size);
	CHECK(spec.payload.size() <= MAX_PACKET_PAYLOAD);

	mesh::Packet p;
	clearPacket(p);
	p.header = (uint8_t)((spec.version << PH_VER_SHIFT) | (spec.type << PH_TYPE_SHIFT) | spec.route);
	p.setPathHashSizeAndCount(spec.hash_size, spec.hops);
	for (unsigned e = 0; e < spec.hops; e++) {
		for (unsigned b = 0; b < spec.hash_size; b++) {
			size_t i = e * spec.hash_size + b;
			p.path[i] = spec.path.empty() ? pathPatternByte(e, b) : spec.path[i];
		}
	}
	if (!spec.payload.empty()) {
		memcpy(p.payload, spec.payload.data(), spec.payload.size());
	}
	p.payload_len = (uint16_t)spec.payload.size();
	p._snr = spec.snr_qdb;
	CHECK(p.hasTransportCodes() || (spec.transport_codes[0] == 0 && spec.transport_codes[1] == 0));
	p.transport_codes[0] = spec.transport_codes[0];
	p.transport_codes[1] = spec.transport_codes[1];
	return p;
}

inline mesh::Packet makePacket(uint8_t route, uint8_t type, const Bytes &payload, uint8_t hash_size = 1,
			       uint8_t hops = 0, int8_t snr_qdb = 0)
{
	PacketSpec spec;
	spec.route = route;
	spec.type = type;
	spec.payload = payload;
	spec.hash_size = hash_size;
	spec.hops = hops;
	spec.snr_qdb = snr_qdb;
	return makePacket(spec);
}

/* Wire bytes from the real Packet::writeTo. */
inline Bytes toWire(const mesh::Packet &p)
{
	uint8_t buf[MAX_TRANS_UNIT + 1];
	CHECK(p.getRawLength() <= MAX_TRANS_UNIT);
	uint8_t len = p.writeTo(buf);
	CHECK(len == p.getRawLength());
	return Bytes(buf, buf + len);
}

/* Packet::readFrom; false for an encoding it rejects. */
inline bool tryFromWire(const Bytes &wire, mesh::Packet &out)
{
	if (wire.size() > MAX_TRANS_UNIT) {
		return false;
	}
	clearPacket(out);
	return out.readFrom(wire.data(), (uint8_t)wire.size());
}

inline mesh::Packet fromWire(const Bytes &wire)
{
	mesh::Packet p;
	CHECK(tryFromWire(wire, p));
	return p;
}

inline Bytes payloadOf(const mesh::Packet &p)
{
	return Bytes(p.payload, p.payload + p.payload_len);
}

inline Bytes pathOf(const mesh::Packet &p)
{
	return Bytes(p.path, p.path + p.getPathByteLen());
}

/* ---- adverts ---- */

static const size_t ADVERT_PUB_KEY_OFFSET = 0;
static const size_t ADVERT_TIMESTAMP_OFFSET = PUB_KEY_SIZE;
static const size_t ADVERT_SIGNATURE_OFFSET = ADVERT_TIMESTAMP_OFFSET + 4;
static const size_t ADVERT_APP_DATA_OFFSET = ADVERT_SIGNATURE_OFFSET + SIGNATURE_SIZE;

/* Laid out as Mesh::createAdvert: pub_key(32) | timestamp(4, LE) | signature(64) |
 * app_data(<= 32). The signature is zero unless given; Mesh's receive path drops
 * an advert whose signature does not verify (see makeSignedAdvert in mesh_fixture.h). */
inline Bytes advertPayload(const uint8_t pub_key[PUB_KEY_SIZE], uint32_t timestamp = 0,
			   const Bytes &app_data = Bytes(), const uint8_t *signature = nullptr)
{
	CHECK(app_data.size() <= MAX_ADVERT_DATA_SIZE);
	Bytes out(pub_key, pub_key + PUB_KEY_SIZE);
	for (int i = 0; i < 4; i++) {
		out.push_back((uint8_t)(timestamp >> (8 * i)));
	}
	if (signature) {
		out.insert(out.end(), signature, signature + SIGNATURE_SIZE);
	} else {
		out.insert(out.end(), SIGNATURE_SIZE, 0);
	}
	out.insert(out.end(), app_data.begin(), app_data.end());
	return out;
}

/* An advert packet; spec gives route, path and SNR (type and payload are set here). */
inline mesh::Packet makeAdvert(const uint8_t pub_key[PUB_KEY_SIZE], uint32_t timestamp = 0,
			       const Bytes &app_data = Bytes(), PacketSpec spec = PacketSpec())
{
	spec.type = PAYLOAD_TYPE_ADVERT;
	spec.payload = advertPayload(pub_key, timestamp, app_data);
	return makePacket(spec);
}

/* ---- group channels ---- */

/* MeshCore's Public channel PSK, base64 "izOH6cXN6mrJ5e26oRXNcg==". */
inline constexpr uint8_t PUBLIC_CHANNEL_PSK[16] = {
	0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a,
	0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72,
};

/* As BaseChatMesh::addChannel: a 16- or 32-byte PSK, zero-padded to the
 * 32-byte secret, hash = SHA-256(psk)[0]. */
inline mesh::GroupChannel makeChannel(const uint8_t *psk, size_t psk_len)
{
	CHECK(psk_len == 16 || psk_len == 32);
	mesh::GroupChannel ch;
	memset(&ch, 0, sizeof(ch));
	memcpy(ch.secret, psk, psk_len);
	mesh::Utils::sha256(ch.hash, sizeof(ch.hash), ch.secret, (int)psk_len);
	return ch;
}

inline mesh::GroupChannel makeChannel(const Bytes &psk)
{
	return makeChannel(psk.data(), psk.size());
}

inline mesh::GroupChannel publicChannel()
{
	return makeChannel(PUBLIC_CHANNEL_PSK, sizeof(PUBLIC_CHANNEL_PSK));
}

/* A hashtag channel ("#name"): PSK = SHA-256(name)[0..15], the companion-app convention. */
inline mesh::GroupChannel hashtagChannel(const char *name)
{
	uint8_t digest[32];
	mesh::Utils::sha256(digest, sizeof(digest), (const uint8_t *)name, (int)strlen(name));
	return makeChannel(digest, 16);
}

/* Max text a companion puts in a channel message, BaseChatMesh.h MAX_TEXT_LEN. */
static const int COMPANION_MAX_TEXT_LEN = 10 * CIPHER_BLOCK_SIZE;

/* As BaseChatMesh::sendGroupMessage: timestamp(4, LE) | txt_type(1) | "<sender>: <text>",
 * no NUL; the text is cut so that prefix + text <= COMPANION_MAX_TEXT_LEN. */
inline Bytes groupTextPlaintext(uint32_t timestamp, const char *sender, const char *text,
				uint8_t txt_type = TXT_TYPE_PLAIN)
{
	Bytes out;
	for (int i = 0; i < 4; i++) {
		out.push_back((uint8_t)(timestamp >> (8 * i)));
	}
	out.push_back(txt_type);
	std::string prefix = std::string(sender) + ": ";
	int prefix_len = (int)prefix.size();
	CHECK(prefix_len <= COMPANION_MAX_TEXT_LEN);
	int text_len = (int)strlen(text);
	if (text_len + prefix_len > COMPANION_MAX_TEXT_LEN) {
		text_len = COMPANION_MAX_TEXT_LEN - prefix_len;
	}
	out.insert(out.end(), prefix.begin(), prefix.end());
	out.insert(out.end(), text, text + text_len);
	return out;
}

/* As BaseChatMesh::sendGroupData: data_type(2, LE) | data_len(1) | data. */
inline Bytes groupDataPlaintext(uint16_t data_type, const Bytes &data)
{
	CHECK(data.size() <= MAX_GROUP_DATA_LENGTH);
	Bytes out;
	out.push_back((uint8_t)(data_type & 0xff));
	out.push_back((uint8_t)(data_type >> 8));
	out.push_back((uint8_t)data.size());
	out.insert(out.end(), data.begin(), data.end());
	return out;
}

/* As Mesh::createGroupDatagram: channel hash(1) | MAC(2) | AES-128-ECB(plaintext, zero-padded). */
inline Bytes groupPayload(const mesh::GroupChannel &ch, const Bytes &plaintext)
{
	CHECK(plaintext.size() + 1 + CIPHER_BLOCK_SIZE - 1 <= MAX_PACKET_PAYLOAD);
	uint8_t buf[MAX_PACKET_PAYLOAD + CIPHER_BLOCK_SIZE];
	int len = mesh::Utils::encryptThenMAC(ch.secret, buf, plaintext.data(), (int)plaintext.size());
	CHECK(len > 0);
	Bytes out(ch.hash, ch.hash + PATH_HASH_SIZE);
	out.insert(out.end(), buf, buf + len);
	return out;
}

/* MAC check and decrypt of a group payload (hash byte first), as Mesh's receive
 * path does it. plaintext keeps the zero padding of the final block. */
inline bool decryptGroupPayload(const mesh::GroupChannel &ch, const Bytes &payload, Bytes &plaintext)
{
	if (payload.size() <= PATH_HASH_SIZE + CIPHER_MAC_SIZE || payload[0] != ch.hash[0]) {
		return false;
	}
	uint8_t buf[MAX_PACKET_PAYLOAD];
	int len = mesh::Utils::MACThenDecrypt(ch.secret, buf, payload.data() + PATH_HASH_SIZE,
					      (int)payload.size() - PATH_HASH_SIZE);
	if (len <= 0) {
		return false;
	}
	plaintext.assign(buf, buf + len);
	return true;
}

/* A group text packet, flood by default; spec gives route, path and SNR. */
inline mesh::Packet makeGroupText(const mesh::GroupChannel &ch, uint32_t timestamp, const char *sender,
				  const char *text, PacketSpec spec = PacketSpec())
{
	spec.type = PAYLOAD_TYPE_GRP_TXT;
	spec.payload = groupPayload(ch, groupTextPlaintext(timestamp, sender, text));
	return makePacket(spec);
}

/* A group data packet carrying plaintext as given (see groupDataPlaintext for the companion layout). */
inline mesh::Packet makeGroupData(const mesh::GroupChannel &ch, const Bytes &plaintext,
				  PacketSpec spec = PacketSpec())
{
	spec.type = PAYLOAD_TYPE_GRP_DATA;
	spec.payload = groupPayload(ch, plaintext);
	return makePacket(spec);
}

}
