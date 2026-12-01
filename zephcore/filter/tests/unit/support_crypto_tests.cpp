/*
 * SPDX-License-Identifier: MIT
 * Known-answer tests for the host crypto: the real zephcore/src/Utils.cpp and
 * helpers/compat/SHA256.cpp over the host PSA layer, and its primitives.
 * Expected values are the published vectors (FIPS 180-4 examples, RFC 4231,
 * FIPS 197) or were computed with Python hashlib/hmac and OpenSSL.
 */

#include "test.h"
#include "packet_builder.h"
#include "host_crypto.h"

#include <psa/crypto.h>
#include <SHA256.h>
#include <mesh/Utils.h>

#include <string.h>
#include <string>

using filter_test::Bytes;
using filter_test::bytesOf;
using filter_test::fromHex;
using filter_test::toHex;

namespace {

std::string utilsSha256(const Bytes &msg)
{
	uint8_t out[32];
	mesh::Utils::sha256(out, sizeof(out), msg.data(), (int)msg.size());
	return toHex(out, sizeof(out));
}

std::string classHmac(const Bytes &key, const Bytes &data, size_t out_len = 32)
{
	SHA256 sha;
	sha.resetHMAC(key.data(), key.size());
	sha.update(data.data(), data.size());
	uint8_t out[32];
	sha.finalizeHMAC(key.data(), key.size(), out, out_len);
	return toHex(out, out_len);
}

std::string primitiveHmac(const Bytes &key, const Bytes &data)
{
	uint8_t out[32];
	host_crypto::hmacSha256(key.data(), key.size(), data.data(), data.size(), out);
	return toHex(out, sizeof(out));
}

/* The 32-byte secret a 16-byte channel PSK becomes (zero-padded). */
Bytes paddedSecret(const Bytes &psk16)
{
	Bytes s = psk16;
	s.resize(PUB_KEY_SIZE, 0);
	return s;
}

}

TEST(sha256_fips_vectors, "FILT-SUPPORT-001", "SHA-256 FIPS 180-4 vectors through Utils::sha256, with truncation")
{
	CHECK(utilsSha256(Bytes()) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
	CHECK(utilsSha256(bytesOf("abc")) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
	CHECK(utilsSha256(bytesOf("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")) ==
	      "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
	CHECK(utilsSha256(bytesOf("abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqr"
				  "lmnopqrsmnopqrstnopqrstu")) ==
	      "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1");

	/* hash_len < 32 truncates; bytes past hash_len are not written. */
	uint8_t out[10];
	memset(out, 0xEE, sizeof(out));
	const Bytes abc = bytesOf("abc");
	mesh::Utils::sha256(out, 8, abc.data(), (int)abc.size());
	CHECK(toHex(out, 8) == "ba7816bf8f01cfea");
	CHECK(out[8] == 0xEE && out[9] == 0xEE);
	mesh::Utils::sha256(out, 1, abc.data(), (int)abc.size());
	CHECK(out[0] == 0xba && out[1] == 0x78);
}

TEST(sha256_incremental, "FILT-SUPPORT-002", "SHA-256 incremental paths: million-a vector, SHA256 class, two-fragment Utils")
{
	/* FIPS 180-4 example: one million 'a', fed in uneven chunks through the SHA256 class. */
	SHA256 sha;
	const Bytes chunk(997, 'a');
	size_t fed = 0;
	while (fed < 1000000) {
		size_t n = (1000000 - fed < chunk.size()) ? 1000000 - fed : chunk.size();
		sha.update(chunk.data(), n);
		fed += n;
	}
	uint8_t out[32];
	sha.finalize(out, sizeof(out));
	CHECK(toHex(out, 32) == "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");

	/* reset() starts over; finalize truncates. */
	sha.reset();
	sha.update("abc", 3);
	uint8_t short_out[4];
	sha.finalize(short_out, sizeof(short_out));
	CHECK(toHex(short_out, 4) == "ba7816bf");

	/* The two-fragment overload equals one hash over the concatenation, for
	 * every split of a 130-byte message (crosses two block boundaries). */
	Bytes msg(130);
	for (size_t i = 0; i < msg.size(); i++) {
		msg[i] = (uint8_t)(i * 7 + 3);
	}
	const std::string whole = utilsSha256(msg);
	for (size_t split = 0; split <= msg.size(); split++) {
		uint8_t two[32];
		mesh::Utils::sha256(two, sizeof(two), msg.data(), (int)split, msg.data() + split,
				    (int)(msg.size() - split));
		CHECK(toHex(two, 32) == whole);
	}
}

TEST(hmac_rfc4231, "FILT-SUPPORT-003", "HMAC-SHA-256 RFC 4231 test cases 1-7 via the SHA256 class and the primitive")
{
	struct Case {
		Bytes key, data;
		const char *mac;
	};
	const Case cases[] = {
		{Bytes(20, 0x0b), bytesOf("Hi There"),
		 "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"},
		{bytesOf("Jefe"), bytesOf("what do ya want for nothing?"),
		 "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"},
		{Bytes(20, 0xaa), Bytes(50, 0xdd),
		 "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"},
		{fromHex("0102030405060708090a0b0c0d0e0f10111213141516171819"), Bytes(50, 0xcd),
		 "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"},
		{Bytes(131, 0xaa), bytesOf("Test Using Larger Than Block-Size Key - Hash Key First"),
		 "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"},
		{Bytes(131, 0xaa),
		 bytesOf("This is a test using a larger than block-size key and a larger than block-size data. "
			 "The key needs to be hashed before being used by the HMAC algorithm."),
		 "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"},
	};
	for (const Case &c : cases) {
		CHECK(classHmac(c.key, c.data) == c.mac);
		CHECK(primitiveHmac(c.key, c.data) == c.mac);
	}
	/* Test case 5: output truncated to 128 bits. */
	CHECK(classHmac(Bytes(20, 0x0c), bytesOf("Test With Truncation"), 16) == "a3b6167473100ee06e0c796c2955552b");
	CHECK(host_psa_live_keys() == 0);
}

TEST(aes128_fips197, "FILT-SUPPORT-004", "AES-128 FIPS 197 Appendix B and C.1 in both directions via Utils")
{
	struct Case {
		const char *key, *plain, *cipher;
	};
	const Case cases[] = {
		{"000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff",
		 "69c4e0d86a7b0430d8cdb78070b4c55a"},
		{"2b7e151628aed2a6abf7158809cf4f3c", "3243f6a8885a308d313198a2e0370734",
		 "3925841d02dc09fbdc118597196a0b32"},
	};
	for (const Case &c : cases) {
		const Bytes key = fromHex(c.key), plain = fromHex(c.plain), cipher = fromHex(c.cipher);
		uint8_t out[16];
		CHECK(mesh::Utils::encrypt(key.data(), out, plain.data(), 16) == 16);
		CHECK(Bytes(out, out + 16) == cipher);
		CHECK(mesh::Utils::decrypt(key.data(), out, cipher.data(), 16) == 16);
		CHECK(Bytes(out, out + 16) == plain);

		host_crypto::Aes128Key rk;
		host_crypto::aes128ExpandKey(rk, key.data());
		host_crypto::aes128EncryptBlock(rk, plain.data(), out);
		CHECK(Bytes(out, out + 16) == cipher);
		host_crypto::aes128DecryptBlock(rk, cipher.data(), out);
		CHECK(Bytes(out, out + 16) == plain);
	}
	/* ECB: equal blocks give equal ciphertext blocks. */
	const Bytes key = fromHex("000102030405060708090a0b0c0d0e0f");
	const Bytes two = fromHex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
	uint8_t out[32];
	CHECK(mesh::Utils::encrypt(key.data(), out, two.data(), 32) == 32);
	CHECK(toHex(out, 32) == "69c4e0d86a7b0430d8cdb78070b4c55a69c4e0d86a7b0430d8cdb78070b4c55a");
	CHECK(host_psa_live_keys() == 0);
}

TEST(utils_padding, "FILT-SUPPORT-005", "Utils::encrypt zero-pads the final block; decrypt needs whole blocks")
{
	const Bytes key = fromHex("000102030405060708090a0b0c0d0e0f");
	/* 17 bytes encrypt to two blocks; block 2 is AES(byte 16 then 15 zero bytes). */
	Bytes plain(17);
	for (size_t i = 0; i < plain.size(); i++) {
		plain[i] = (uint8_t)(0x11 * i);
	}
	uint8_t out[48];
	CHECK(mesh::Utils::encrypt(key.data(), out, plain.data(), 17) == 32);
	Bytes block2(16, 0);
	block2[0] = plain[16];
	uint8_t expect2[16];
	CHECK(mesh::Utils::encrypt(key.data(), expect2, block2.data(), 16) == 16);
	CHECK(memcmp(out + 16, expect2, 16) == 0);

	uint8_t back[48];
	CHECK(mesh::Utils::decrypt(key.data(), back, out, 32) == 32);
	CHECK(memcmp(back, plain.data(), 17) == 0);
	for (int i = 17; i < 32; i++) {
		CHECK(back[i] == 0);
	}

	/* Nothing to encrypt, or a ragged ciphertext: 0. */
	CHECK(mesh::Utils::encrypt(key.data(), out, plain.data(), 0) == 0);
	CHECK(mesh::Utils::decrypt(key.data(), back, out, 31) == 0);
	CHECK(mesh::Utils::decrypt(key.data(), back, out, 0) == 0);
	CHECK(host_psa_live_keys() == 0);
}

TEST(encrypt_then_mac, "FILT-SUPPORT-006", "encryptThenMAC layout matches an independent Public-channel vector and round-trips")
{
	/* Vector from OpenSSL AES-128-ECB and Python HMAC: plaintext is a companion
	 * channel message (ts 1700000000, TXT_TYPE_PLAIN, "alice: hello"); the MAC
	 * is HMAC-SHA-256 keyed with the 32-byte zero-padded secret, first 2 bytes. */
	const Bytes secret = paddedSecret(fromHex("8b3387e9c5cdea6ac9e5edbaa115cd72"));
	const Bytes plain = fromHex("00f1536500616c6963653a2068656c6c6f");
	uint8_t out[64];
	int n = mesh::Utils::encryptThenMAC(secret.data(), out, plain.data(), (int)plain.size());
	CHECK(n == CIPHER_MAC_SIZE + 32);
	CHECK(toHex(out, (size_t)n) ==
	      "1b8148f4884524f1fdd7ead13790fca6e1eca10f37a224f5064d772354633c4c1f22");

	uint8_t back[64];
	CHECK(mesh::Utils::MACThenDecrypt(secret.data(), back, out, n) == 32);
	CHECK(memcmp(back, plain.data(), plain.size()) == 0);

	/* Round trips at every length up to two blocks: output is 2 + padded length. */
	for (int len = 1; len <= 32; len++) {
		Bytes p((size_t)len);
		for (int i = 0; i < len; i++) {
			p[(size_t)i] = (uint8_t)(len + i);
		}
		int padded = (len + 15) / 16 * 16;
		CHECK(mesh::Utils::encryptThenMAC(secret.data(), out, p.data(), len) == CIPHER_MAC_SIZE + padded);
		CHECK(mesh::Utils::MACThenDecrypt(secret.data(), back, out, CIPHER_MAC_SIZE + padded) == padded);
		CHECK(memcmp(back, p.data(), (size_t)len) == 0);
	}
	CHECK(mesh::Utils::encryptThenMAC(secret.data(), out, plain.data(), 0) == 0);
	/* Each call imports and destroys its keys. */
	CHECK(host_psa_live_keys() == 0);
}

TEST(mac_then_decrypt_rejects, "FILT-SUPPORT-007", "MACThenDecrypt rejects a tampered MAC or ciphertext, a wrong key and bad lengths")
{
	const Bytes secret = paddedSecret(fromHex("8b3387e9c5cdea6ac9e5edbaa115cd72"));
	const Bytes plain = bytesOf("tamper test: two blocks of text");
	uint8_t sealed[64];
	const int n = mesh::Utils::encryptThenMAC(secret.data(), sealed, plain.data(), (int)plain.size());
	CHECK(n == CIPHER_MAC_SIZE + 32);
	uint8_t back[64];

	for (int i = 0; i < n; i++) {
		for (uint8_t bit = 1; bit; bit = (uint8_t)(bit << 1)) {
			uint8_t bad[64];
			memcpy(bad, sealed, (size_t)n);
			bad[i] ^= bit;
			CHECK(mesh::Utils::MACThenDecrypt(secret.data(), back, bad, n) == 0);
		}
	}

	Bytes other = secret;
	other[0] ^= 0x01;
	CHECK(mesh::Utils::MACThenDecrypt(other.data(), back, sealed, n) == 0);
	/* The MAC key is all 32 bytes: a change in the zero tail also fails. */
	other = secret;
	other[31] = 0x01;
	CHECK(mesh::Utils::MACThenDecrypt(other.data(), back, sealed, n) == 0);

	CHECK(mesh::Utils::MACThenDecrypt(secret.data(), back, sealed, CIPHER_MAC_SIZE) == 0);
	CHECK(mesh::Utils::MACThenDecrypt(secret.data(), back, sealed, CIPHER_MAC_SIZE + 15) == 0);
	CHECK(mesh::Utils::MACThenDecrypt(secret.data(), back, sealed, n - 1) == 0);
	CHECK(mesh::Utils::MACThenDecrypt(secret.data(), back, sealed, n) == 32);
	CHECK(host_psa_live_keys() == 0);
}

TEST(public_channel_hash, "FILT-SUPPORT-008", "Public channel hash byte is 0x11, computed as BaseChatMesh does")
{
	/* base64 "izOH6cXN6mrJ5e26oRXNcg==" */
	const Bytes psk = fromHex("8b3387e9c5cdea6ac9e5edbaa115cd72");
	CHECK(Bytes(filter_test::PUBLIC_CHANNEL_PSK, filter_test::PUBLIC_CHANNEL_PSK + 16) == psk);
	CHECK(utilsSha256(psk) == "1155f1870f91778646972b7bde747d989cf9f95416b50829666036563365424d");

	/* BaseChatMesh::addChannel / setChannel: a 128-bit key (secret[16..31]
	 * zero) is hashed over its 16 bytes into GroupChannel::hash. */
	mesh::GroupChannel ch;
	memset(&ch, 0, sizeof(ch));
	memcpy(ch.secret, psk.data(), psk.size());
	mesh::Utils::sha256(ch.hash, sizeof(ch.hash), ch.secret, 16);
	CHECK(sizeof(ch.hash) == 1 && ch.hash[0] == 0x11);
	CHECK(filter_test::publicChannel().hash[0] == 0x11);
	CHECK(memcmp(filter_test::publicChannel().secret, ch.secret, PUB_KEY_SIZE) == 0);
}

TEST(utils_hex, "FILT-SUPPORT-009", "Utils hex helpers: upper-case toHex, exact-length fromHex")
{
	const Bytes b = fromHex("00 7f 80 ff 1A");
	CHECK(b == Bytes({0x00, 0x7f, 0x80, 0xff, 0x1a}));
	char hex[11];
	mesh::Utils::toHex(hex, b.data(), b.size());
	CHECK(std::string(hex) == "007F80FF1A");
	uint8_t back[5];
	CHECK(mesh::Utils::fromHex(back, 5, "007f80FF1a"));
	CHECK(Bytes(back, back + 5) == b);
	CHECK(!mesh::Utils::fromHex(back, 5, "007f80ff1"));
	CHECK(!mesh::Utils::fromHex(back, 4, "007f80ff1a"));
	CHECK(mesh::Utils::isHexChar('f') && mesh::Utils::isHexChar('F') && !mesh::Utils::isHexChar('g'));
	CHECK(toHex(b) == "007f80ff1a");
}

TEST(psa_policy, "FILT-SUPPORT-010", "Host PSA layer enforces key type, usage, algorithm and buffer sizes")
{
	const uint8_t key[16] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16};
	psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
	psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
	psa_set_key_bits(&attr, 128);
	psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
	psa_set_key_algorithm(&attr, PSA_ALG_ECB_NO_PADDING);
	psa_key_id_t id;
	CHECK(psa_import_key(&attr, key, 15, &id) == PSA_ERROR_INVALID_ARGUMENT);
	CHECK(psa_import_key(&attr, key, sizeof(key), &id) == PSA_SUCCESS);

	uint8_t in[32] = {0}, out[32];
	size_t len = 0;
	CHECK(psa_cipher_encrypt(id, PSA_ALG_ECB_NO_PADDING, in, 32, out, 32, &len) == PSA_SUCCESS && len == 32);
	CHECK(psa_cipher_encrypt(id, PSA_ALG_ECB_NO_PADDING, in, 17, out, 32, &len) == PSA_ERROR_INVALID_ARGUMENT);
	CHECK(psa_cipher_encrypt(id, PSA_ALG_ECB_NO_PADDING, in, 32, out, 16, &len) == PSA_ERROR_BUFFER_TOO_SMALL);
	CHECK(psa_cipher_decrypt(id, PSA_ALG_ECB_NO_PADDING, in, 16, out, 16, &len) == PSA_ERROR_NOT_PERMITTED);
	CHECK(psa_mac_compute(id, PSA_ALG_HMAC(PSA_ALG_SHA_256), in, 16, out, 32, &len) ==
	      PSA_ERROR_INVALID_ARGUMENT);
	CHECK(psa_destroy_key(id) == PSA_SUCCESS);
	CHECK(psa_cipher_encrypt(id, PSA_ALG_ECB_NO_PADDING, in, 16, out, 16, &len) == PSA_ERROR_INVALID_HANDLE);

	/* A failed multi-part call leaves the operation in the error state. */
	psa_hash_operation_t op = PSA_HASH_OPERATION_INIT;
	CHECK(psa_hash_update(&op, in, 1) == PSA_ERROR_BAD_STATE);
	CHECK(psa_hash_setup(&op, PSA_ALG_SHA_256) == PSA_SUCCESS);
	CHECK(psa_hash_finish(&op, out, 32, &len) == PSA_SUCCESS && len == 32);
	CHECK(toHex(out, 32) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
	CHECK(psa_hash_finish(&op, out, 32, &len) == PSA_ERROR_BAD_STATE);
	CHECK(psa_hash_setup(&op, PSA_ALG_SHA_256) == PSA_SUCCESS);
	CHECK(psa_hash_finish(&op, out, 31, &len) == PSA_ERROR_BUFFER_TOO_SMALL);
	CHECK(psa_hash_finish(&op, out, 32, &len) == PSA_ERROR_BAD_STATE);
	CHECK(psa_hash_setup(&op, PSA_ALG_SHA_256) == PSA_SUCCESS);
	CHECK(psa_hash_setup(&op, PSA_ALG_SHA_256) == PSA_ERROR_BAD_STATE);
	CHECK(psa_hash_update(&op, in, 1) == PSA_ERROR_BAD_STATE);
	CHECK(psa_hash_abort(&op) == PSA_SUCCESS);
	CHECK(host_psa_live_keys() == 0);
}
