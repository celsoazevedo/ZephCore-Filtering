/*
 * SPDX-License-Identifier: MIT
 * Host stand-in for the PSA Crypto API subset that zephcore/src/Utils.cpp and
 * zephcore/helpers/compat/SHA256.cpp use: SHA-256, HMAC-SHA-256 and
 * AES-128-ECB with volatile keys. Built on host_crypto.h. Argument, policy and
 * state checks return the PSA status codes the PSA Crypto 1.x spec names.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

#include "../host_crypto.h"

typedef int32_t psa_status_t;
typedef uint32_t psa_key_id_t;
typedef uint32_t psa_algorithm_t;
typedef uint16_t psa_key_type_t;
typedef uint32_t psa_key_usage_t;
typedef size_t psa_key_bits_t;

#define PSA_SUCCESS			((psa_status_t)0)
#define PSA_ERROR_NOT_PERMITTED		((psa_status_t)-133)
#define PSA_ERROR_NOT_SUPPORTED		((psa_status_t)-134)
#define PSA_ERROR_INVALID_ARGUMENT	((psa_status_t)-135)
#define PSA_ERROR_INVALID_HANDLE	((psa_status_t)-136)
#define PSA_ERROR_BAD_STATE		((psa_status_t)-137)
#define PSA_ERROR_BUFFER_TOO_SMALL	((psa_status_t)-138)
#define PSA_ERROR_INSUFFICIENT_MEMORY	((psa_status_t)-141)

#define PSA_KEY_ID_NULL			((psa_key_id_t)0)

#define PSA_ALG_SHA_256			((psa_algorithm_t)0x02000009)
#define PSA_ALG_HMAC(hash_alg)		((psa_algorithm_t)(0x03800000 | ((hash_alg) & 0xff)))
#define PSA_ALG_ECB_NO_PADDING		((psa_algorithm_t)0x04404400)

#define PSA_KEY_TYPE_HMAC		((psa_key_type_t)0x1100)
#define PSA_KEY_TYPE_AES		((psa_key_type_t)0x2400)

#define PSA_KEY_USAGE_ENCRYPT		((psa_key_usage_t)0x00000100)
#define PSA_KEY_USAGE_DECRYPT		((psa_key_usage_t)0x00000200)
#define PSA_KEY_USAGE_SIGN_MESSAGE	((psa_key_usage_t)0x00000400)

struct psa_key_attributes_t {
	psa_key_type_t type;
	psa_key_bits_t bits;
	psa_key_usage_t usage;
	psa_algorithm_t alg;
};

struct psa_hash_operation_t {
	host_crypto::Sha256Ctx ctx;
	bool active;
};

struct psa_mac_operation_t {
	host_crypto::HmacSha256Ctx ctx;
	bool active;
};

/* Value-initialised: all zero, operations inactive. */
#define PSA_KEY_ATTRIBUTES_INIT		psa_key_attributes_t()
#define PSA_HASH_OPERATION_INIT		psa_hash_operation_t()
#define PSA_MAC_OPERATION_INIT		psa_mac_operation_t()

inline void psa_set_key_type(psa_key_attributes_t *attr, psa_key_type_t type) { attr->type = type; }
inline void psa_set_key_bits(psa_key_attributes_t *attr, size_t bits) { attr->bits = bits; }
inline void psa_set_key_usage_flags(psa_key_attributes_t *attr, psa_key_usage_t usage) { attr->usage = usage; }
inline void psa_set_key_algorithm(psa_key_attributes_t *attr, psa_algorithm_t alg) { attr->alg = alg; }

psa_status_t psa_crypto_init(void);

psa_status_t psa_import_key(const psa_key_attributes_t *attr, const uint8_t *data, size_t data_length,
			    psa_key_id_t *key);
psa_status_t psa_destroy_key(psa_key_id_t key);

psa_status_t psa_hash_compute(psa_algorithm_t alg, const uint8_t *input, size_t input_length,
			      uint8_t *hash, size_t hash_size, size_t *hash_length);
psa_status_t psa_hash_setup(psa_hash_operation_t *op, psa_algorithm_t alg);
psa_status_t psa_hash_update(psa_hash_operation_t *op, const uint8_t *input, size_t input_length);
psa_status_t psa_hash_finish(psa_hash_operation_t *op, uint8_t *hash, size_t hash_size, size_t *hash_length);
psa_status_t psa_hash_abort(psa_hash_operation_t *op);

psa_status_t psa_cipher_encrypt(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input,
				size_t input_length, uint8_t *output, size_t output_size, size_t *output_length);
psa_status_t psa_cipher_decrypt(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input,
				size_t input_length, uint8_t *output, size_t output_size, size_t *output_length);

psa_status_t psa_mac_compute(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input, size_t input_length,
			     uint8_t *mac, size_t mac_size, size_t *mac_length);
psa_status_t psa_mac_sign_setup(psa_mac_operation_t *op, psa_key_id_t key, psa_algorithm_t alg);
psa_status_t psa_mac_update(psa_mac_operation_t *op, const uint8_t *input, size_t input_length);
psa_status_t psa_mac_sign_finish(psa_mac_operation_t *op, uint8_t *mac, size_t mac_size, size_t *mac_length);
psa_status_t psa_mac_abort(psa_mac_operation_t *op);

/* Test hook: number of volatile keys currently imported (0 when every import was destroyed). */
int host_psa_live_keys(void);
