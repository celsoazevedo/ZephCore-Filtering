/*
 * SPDX-License-Identifier: MIT
 * Host crypto primitives for the filter tests: SHA-256 (FIPS 180-4),
 * HMAC-SHA-256 (RFC 2104) and AES-128 (FIPS 197). Written from the standards;
 * the host PSA layer (psa/crypto.h) is built on these.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

namespace host_crypto {

static const size_t SHA256_BLOCK_SIZE = 64;
static const size_t SHA256_DIGEST_SIZE = 32;
static const size_t AES_BLOCK_SIZE = 16;
static const size_t AES128_KEY_SIZE = 16;

struct Sha256Ctx {
	uint32_t h[8];
	uint64_t total;			/* bytes hashed so far */
	uint8_t buf[SHA256_BLOCK_SIZE];
	size_t buf_len;
};

void sha256Init(Sha256Ctx &ctx);
void sha256Update(Sha256Ctx &ctx, const void *data, size_t len);
void sha256Final(Sha256Ctx &ctx, uint8_t out[SHA256_DIGEST_SIZE]);
void sha256(const void *data, size_t len, uint8_t out[SHA256_DIGEST_SIZE]);

struct HmacSha256Ctx {
	Sha256Ctx inner;
	uint8_t outer_pad[SHA256_BLOCK_SIZE];	/* key XOR 0x5c */
};

/* Keys longer than the block size are hashed first (RFC 2104 section 2). */
void hmacSha256Init(HmacSha256Ctx &ctx, const void *key, size_t key_len);
void hmacSha256Update(HmacSha256Ctx &ctx, const void *data, size_t len);
void hmacSha256Final(HmacSha256Ctx &ctx, uint8_t out[SHA256_DIGEST_SIZE]);
void hmacSha256(const void *key, size_t key_len, const void *data, size_t len,
		uint8_t out[SHA256_DIGEST_SIZE]);

struct Aes128Key {
	uint8_t round_keys[11 * AES_BLOCK_SIZE];
};

void aes128ExpandKey(Aes128Key &key, const uint8_t raw[AES128_KEY_SIZE]);
void aes128EncryptBlock(const Aes128Key &key, const uint8_t in[AES_BLOCK_SIZE],
			uint8_t out[AES_BLOCK_SIZE]);
void aes128DecryptBlock(const Aes128Key &key, const uint8_t in[AES_BLOCK_SIZE],
			uint8_t out[AES_BLOCK_SIZE]);

}
