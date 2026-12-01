/*
 * SPDX-License-Identifier: MIT
 * Host crypto primitives, written from FIPS 180-4 (SHA-256), RFC 2104 (HMAC)
 * and FIPS 197 (AES-128). Test-only: no side-channel hardening.
 */

#include "host_crypto.h"

#include <string.h>

namespace host_crypto {

/* ---- SHA-256 (FIPS 180-4 sections 4.1.2, 4.2.2, 5.1.1, 6.2) ---- */

static const uint32_t K256[64] = {
	0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
	0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
	0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
	0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
	0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
	0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
	0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
	0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

static inline uint32_t rotr(uint32_t x, unsigned n)
{
	return (x >> n) | (x << (32 - n));
}

static void sha256Block(uint32_t h[8], const uint8_t block[SHA256_BLOCK_SIZE])
{
	uint32_t w[64];
	for (int t = 0; t < 16; t++) {
		w[t] = ((uint32_t)block[4 * t] << 24) | ((uint32_t)block[4 * t + 1] << 16) |
		       ((uint32_t)block[4 * t + 2] << 8) | (uint32_t)block[4 * t + 3];
	}
	for (int t = 16; t < 64; t++) {
		uint32_t s0 = rotr(w[t - 15], 7) ^ rotr(w[t - 15], 18) ^ (w[t - 15] >> 3);
		uint32_t s1 = rotr(w[t - 2], 17) ^ rotr(w[t - 2], 19) ^ (w[t - 2] >> 10);
		w[t] = w[t - 16] + s0 + w[t - 7] + s1;
	}

	uint32_t a = h[0], b = h[1], c = h[2], d = h[3];
	uint32_t e = h[4], f = h[5], g = h[6], hh = h[7];
	for (int t = 0; t < 64; t++) {
		uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
		uint32_t ch = (e & f) ^ (~e & g);
		uint32_t t1 = hh + S1 + ch + K256[t] + w[t];
		uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
		uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
		uint32_t t2 = S0 + maj;
		hh = g;
		g = f;
		f = e;
		e = d + t1;
		d = c;
		c = b;
		b = a;
		a = t1 + t2;
	}
	h[0] += a;
	h[1] += b;
	h[2] += c;
	h[3] += d;
	h[4] += e;
	h[5] += f;
	h[6] += g;
	h[7] += hh;
}

void sha256Init(Sha256Ctx &ctx)
{
	static const uint32_t H0[8] = {
		0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
		0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
	};
	memcpy(ctx.h, H0, sizeof(H0));
	ctx.total = 0;
	ctx.buf_len = 0;
}

void sha256Update(Sha256Ctx &ctx, const void *data, size_t len)
{
	const uint8_t *p = (const uint8_t *)data;
	ctx.total += len;
	while (len > 0) {
		size_t n = SHA256_BLOCK_SIZE - ctx.buf_len;
		if (n > len) {
			n = len;
		}
		memcpy(ctx.buf + ctx.buf_len, p, n);
		ctx.buf_len += n;
		p += n;
		len -= n;
		if (ctx.buf_len == SHA256_BLOCK_SIZE) {
			sha256Block(ctx.h, ctx.buf);
			ctx.buf_len = 0;
		}
	}
}

void sha256Final(Sha256Ctx &ctx, uint8_t out[SHA256_DIGEST_SIZE])
{
	uint64_t bits = ctx.total * 8;
	uint8_t pad = 0x80;
	sha256Update(ctx, &pad, 1);
	pad = 0;
	while (ctx.buf_len != SHA256_BLOCK_SIZE - 8) {
		sha256Update(ctx, &pad, 1);
	}
	uint8_t len_be[8];
	for (int i = 0; i < 8; i++) {
		len_be[i] = (uint8_t)(bits >> (56 - 8 * i));
	}
	sha256Update(ctx, len_be, sizeof(len_be));
	for (int i = 0; i < 8; i++) {
		out[4 * i] = (uint8_t)(ctx.h[i] >> 24);
		out[4 * i + 1] = (uint8_t)(ctx.h[i] >> 16);
		out[4 * i + 2] = (uint8_t)(ctx.h[i] >> 8);
		out[4 * i + 3] = (uint8_t)ctx.h[i];
	}
}

void sha256(const void *data, size_t len, uint8_t out[SHA256_DIGEST_SIZE])
{
	Sha256Ctx ctx;
	sha256Init(ctx);
	sha256Update(ctx, data, len);
	sha256Final(ctx, out);
}

/* ---- HMAC-SHA-256 (RFC 2104) ---- */

void hmacSha256Init(HmacSha256Ctx &ctx, const void *key, size_t key_len)
{
	uint8_t k[SHA256_BLOCK_SIZE] = {0};
	if (key_len > SHA256_BLOCK_SIZE) {
		sha256(key, key_len, k);
	} else if (key_len > 0) {
		memcpy(k, key, key_len);
	}
	uint8_t inner_pad[SHA256_BLOCK_SIZE];
	for (size_t i = 0; i < SHA256_BLOCK_SIZE; i++) {
		inner_pad[i] = (uint8_t)(k[i] ^ 0x36);
		ctx.outer_pad[i] = (uint8_t)(k[i] ^ 0x5c);
	}
	sha256Init(ctx.inner);
	sha256Update(ctx.inner, inner_pad, sizeof(inner_pad));
}

void hmacSha256Update(HmacSha256Ctx &ctx, const void *data, size_t len)
{
	sha256Update(ctx.inner, data, len);
}

void hmacSha256Final(HmacSha256Ctx &ctx, uint8_t out[SHA256_DIGEST_SIZE])
{
	uint8_t inner[SHA256_DIGEST_SIZE];
	sha256Final(ctx.inner, inner);
	Sha256Ctx outer;
	sha256Init(outer);
	sha256Update(outer, ctx.outer_pad, sizeof(ctx.outer_pad));
	sha256Update(outer, inner, sizeof(inner));
	sha256Final(outer, out);
}

void hmacSha256(const void *key, size_t key_len, const void *data, size_t len,
		uint8_t out[SHA256_DIGEST_SIZE])
{
	HmacSha256Ctx ctx;
	hmacSha256Init(ctx, key, key_len);
	hmacSha256Update(ctx, data, len);
	hmacSha256Final(ctx, out);
}

/* ---- AES-128 (FIPS 197) ----
 * The S-box is derived as in section 5.1.1: multiplicative inverse in
 * GF(2^8) mod x^8+x^4+x^3+x+1, then the affine transform with 0x63. The state
 * is column-major: byte r of column c is s[r + 4c]. */

static uint8_t gmul(uint8_t a, uint8_t b)
{
	uint8_t p = 0;
	while (b) {
		if (b & 1) {
			p ^= a;
		}
		uint8_t hi = a & 0x80;
		a = (uint8_t)(a << 1);
		if (hi) {
			a ^= 0x1b;
		}
		b >>= 1;
	}
	return p;
}

static inline uint8_t rotl8(uint8_t x, unsigned n)
{
	return (uint8_t)((x << n) | (x >> (8 - n)));
}

struct AesTables {
	uint8_t sbox[256];
	uint8_t inv_sbox[256];
};

static const AesTables &aesTables()
{
	static const AesTables tables = [] {
		AesTables t;
		for (int x = 0; x < 256; x++) {
			/* x^254 is the inverse of x for x != 0, and 0 for x == 0. */
			uint8_t inv = 1, base = (uint8_t)x;
			for (unsigned e = 254; e; e >>= 1) {
				if (e & 1) {
					inv = gmul(inv, base);
				}
				base = gmul(base, base);
			}
			if (x == 0) {
				inv = 0;
			}
			uint8_t s = (uint8_t)(inv ^ rotl8(inv, 1) ^ rotl8(inv, 2) ^ rotl8(inv, 3) ^
					      rotl8(inv, 4) ^ 0x63);
			t.sbox[x] = s;
			t.inv_sbox[s] = (uint8_t)x;
		}
		return t;
	}();
	return tables;
}

void aes128ExpandKey(Aes128Key &key, const uint8_t raw[AES128_KEY_SIZE])
{
	const AesTables &t = aesTables();
	uint8_t *w = key.round_keys;
	memcpy(w, raw, AES128_KEY_SIZE);
	uint8_t rcon = 1;
	for (int i = 4; i < 44; i++) {
		uint8_t temp[4];
		memcpy(temp, &w[4 * (i - 1)], 4);
		if (i % 4 == 0) {
			uint8_t first = temp[0];
			temp[0] = (uint8_t)(t.sbox[temp[1]] ^ rcon);
			temp[1] = t.sbox[temp[2]];
			temp[2] = t.sbox[temp[3]];
			temp[3] = t.sbox[first];
			rcon = gmul(rcon, 2);
		}
		for (int j = 0; j < 4; j++) {
			w[4 * i + j] = (uint8_t)(w[4 * (i - 4) + j] ^ temp[j]);
		}
	}
}

static void addRoundKey(uint8_t s[16], const uint8_t *rk)
{
	for (int i = 0; i < 16; i++) {
		s[i] ^= rk[i];
	}
}

static void shiftRows(uint8_t s[16], bool inverse)
{
	uint8_t o[16];
	memcpy(o, s, 16);
	for (int r = 1; r < 4; r++) {
		for (int c = 0; c < 4; c++) {
			if (inverse) {
				s[r + 4 * ((c + r) % 4)] = o[r + 4 * c];
			} else {
				s[r + 4 * c] = o[r + 4 * ((c + r) % 4)];
			}
		}
	}
}

static void mixColumns(uint8_t s[16], bool inverse)
{
	/* Rows of the circulant matrix: {02 03 01 01}, inverse {0e 0b 0d 09}. */
	const uint8_t m[4] = {
		(uint8_t)(inverse ? 0x0e : 0x02), (uint8_t)(inverse ? 0x0b : 0x03),
		(uint8_t)(inverse ? 0x0d : 0x01), (uint8_t)(inverse ? 0x09 : 0x01),
	};
	for (int c = 0; c < 4; c++) {
		uint8_t a[4];
		memcpy(a, &s[4 * c], 4);
		for (int r = 0; r < 4; r++) {
			s[4 * c + r] = (uint8_t)(gmul(m[(4 - r) % 4], a[0]) ^ gmul(m[(5 - r) % 4], a[1]) ^
						 gmul(m[(6 - r) % 4], a[2]) ^ gmul(m[(7 - r) % 4], a[3]));
		}
	}
}

void aes128EncryptBlock(const Aes128Key &key, const uint8_t in[AES_BLOCK_SIZE],
			uint8_t out[AES_BLOCK_SIZE])
{
	const AesTables &t = aesTables();
	uint8_t s[16];
	memcpy(s, in, 16);
	addRoundKey(s, key.round_keys);
	for (int round = 1; round <= 10; round++) {
		for (int i = 0; i < 16; i++) {
			s[i] = t.sbox[s[i]];
		}
		shiftRows(s, false);
		if (round != 10) {
			mixColumns(s, false);
		}
		addRoundKey(s, key.round_keys + 16 * round);
	}
	memcpy(out, s, 16);
}

void aes128DecryptBlock(const Aes128Key &key, const uint8_t in[AES_BLOCK_SIZE],
			uint8_t out[AES_BLOCK_SIZE])
{
	const AesTables &t = aesTables();
	uint8_t s[16];
	memcpy(s, in, 16);
	addRoundKey(s, key.round_keys + 16 * 10);
	for (int round = 9; round >= 0; round--) {
		shiftRows(s, true);
		for (int i = 0; i < 16; i++) {
			s[i] = t.inv_sbox[s[i]];
		}
		addRoundKey(s, key.round_keys + 16 * round);
		if (round != 0) {
			mixColumns(s, true);
		}
	}
	memcpy(out, s, 16);
}

}
