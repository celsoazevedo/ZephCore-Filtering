/*
 * SPDX-License-Identifier: MIT
 * Filter oracle: real SHA-256 and HMAC-SHA-256 behind the API of the Arduino
 * Crypto SHA256 class that the reference's Utils.cpp and Packet.cpp call.
 * Shadows the reference's test/mocks/SHA256.h, which is not a real hash.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

class SHA256 {
public:
	SHA256() { reset(); }

	size_t hashSize() const { return 32; }
	size_t blockSize() const { return 64; }

	void reset()
	{
		static const uint32_t iv[8] = {
			0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
			0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
		};
		memcpy(_h, iv, sizeof(_h));
		_total = 0;
		_fill = 0;
	}

	void update(const void *data, size_t len)
	{
		const uint8_t *p = (const uint8_t *)data;
		_total += len;
		while (len > 0) {
			size_t n = 64 - _fill;
			if (n > len) {
				n = len;
			}
			memcpy(_buf + _fill, p, n);
			_fill += n;
			p += n;
			len -= n;
			if (_fill == 64) {
				block(_buf);
				_fill = 0;
			}
		}
	}

	/* Writes min(len, 32) bytes of the digest. */
	void finalize(void *hash, size_t len)
	{
		uint64_t bits = _total * 8;
		uint8_t pad = 0x80;
		update(&pad, 1);
		pad = 0;
		while (_fill != 56) {
			update(&pad, 1);
		}
		uint8_t lenbuf[8];
		for (int i = 0; i < 8; i++) {
			lenbuf[i] = (uint8_t)(bits >> (56 - 8 * i));
		}
		update(lenbuf, 8);
		uint8_t out[32];
		for (int i = 0; i < 8; i++) {
			out[4 * i] = (uint8_t)(_h[i] >> 24);
			out[4 * i + 1] = (uint8_t)(_h[i] >> 16);
			out[4 * i + 2] = (uint8_t)(_h[i] >> 8);
			out[4 * i + 3] = (uint8_t)_h[i];
		}
		memcpy(hash, out, len < 32 ? len : 32);
	}

	void clear() { reset(); }

	void resetHMAC(const void *key, size_t keyLen)
	{
		uint8_t k[64];
		formatKey(k, key, keyLen, 0x36);
		reset();
		update(k, 64);
	}

	void finalizeHMAC(const void *key, size_t keyLen, void *hash, size_t hashLen)
	{
		uint8_t inner[32];
		finalize(inner, 32);
		uint8_t k[64];
		formatKey(k, key, keyLen, 0x5c);
		reset();
		update(k, 64);
		update(inner, 32);
		finalize(hash, hashLen);
	}

private:
	uint32_t _h[8];
	uint8_t _buf[64];
	size_t _fill;
	uint64_t _total;

	static uint32_t ror(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

	/* HMAC key block: hashed when longer than a block, zero-padded, xored. */
	static void formatKey(uint8_t *out, const void *key, size_t keyLen, uint8_t x)
	{
		memset(out, 0, 64);
		if (keyLen > 64) {
			SHA256 h;
			h.update(key, keyLen);
			h.finalize(out, 32);
		} else {
			memcpy(out, key, keyLen);
		}
		for (int i = 0; i < 64; i++) {
			out[i] ^= x;
		}
	}

	void block(const uint8_t *p)
	{
		static const uint32_t k[64] = {
			0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
			0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
			0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
			0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
			0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
			0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
			0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
			0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
			0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
			0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
			0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
		};
		uint32_t w[64];
		for (int i = 0; i < 16; i++) {
			w[i] = ((uint32_t)p[4 * i] << 24) | ((uint32_t)p[4 * i + 1] << 16) |
			       ((uint32_t)p[4 * i + 2] << 8) | (uint32_t)p[4 * i + 3];
		}
		for (int i = 16; i < 64; i++) {
			uint32_t s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
			uint32_t s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
			w[i] = w[i - 16] + s0 + w[i - 7] + s1;
		}
		uint32_t a = _h[0], b = _h[1], c = _h[2], d = _h[3];
		uint32_t e = _h[4], f = _h[5], g = _h[6], h = _h[7];
		for (int i = 0; i < 64; i++) {
			uint32_t t1 = h + (ror(e, 6) ^ ror(e, 11) ^ ror(e, 25)) + ((e & f) ^ (~e & g)) +
				      k[i] + w[i];
			uint32_t t2 = (ror(a, 2) ^ ror(a, 13) ^ ror(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
			h = g;
			g = f;
			f = e;
			e = d + t1;
			d = c;
			c = b;
			b = a;
			a = t1 + t2;
		}
		_h[0] += a;
		_h[1] += b;
		_h[2] += c;
		_h[3] += d;
		_h[4] += e;
		_h[5] += f;
		_h[6] += g;
		_h[7] += h;
	}
};
