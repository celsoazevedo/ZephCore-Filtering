/*
 * SPDX-License-Identifier: MIT
 * Host PSA Crypto subset over host_crypto: a small volatile key table, SHA-256,
 * HMAC-SHA-256 and AES-128-ECB without padding.
 */

#include <psa/crypto.h>

#include <string.h>

namespace {

const size_t MAX_KEYS = 16;

struct KeySlot {
	bool used;
	psa_key_attributes_t attr;
	uint8_t data[host_crypto::SHA256_BLOCK_SIZE];	/* AES key, or HMAC key (pre-hashed if long) */
	size_t len;
};

KeySlot slots[MAX_KEYS];

KeySlot *lookup(psa_key_id_t key)
{
	if (key == PSA_KEY_ID_NULL || key > MAX_KEYS || !slots[key - 1].used) {
		return nullptr;
	}
	return &slots[key - 1];
}

/* Policy check shared by the one-shot and multi-part operations. */
psa_status_t checkKey(psa_key_id_t key, psa_key_type_t type, psa_algorithm_t alg, psa_key_usage_t usage,
		      KeySlot **out)
{
	KeySlot *slot = lookup(key);
	if (slot == nullptr) {
		return PSA_ERROR_INVALID_HANDLE;
	}
	if (slot->attr.type != type) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (slot->attr.alg != alg || (slot->attr.usage & usage) != usage) {
		return PSA_ERROR_NOT_PERMITTED;
	}
	*out = slot;
	return PSA_SUCCESS;
}

const psa_algorithm_t HMAC_SHA256 = PSA_ALG_HMAC(PSA_ALG_SHA_256);

psa_status_t aesEcb(psa_key_id_t key, psa_algorithm_t alg, psa_key_usage_t usage, const uint8_t *input,
		    size_t input_length, uint8_t *output, size_t output_size, size_t *output_length)
{
	KeySlot *slot;
	psa_status_t status = checkKey(key, PSA_KEY_TYPE_AES, alg, usage, &slot);
	if (status != PSA_SUCCESS) {
		return status;
	}
	if (alg != PSA_ALG_ECB_NO_PADDING) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	if (input_length % host_crypto::AES_BLOCK_SIZE != 0) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (output_size < input_length) {
		return PSA_ERROR_BUFFER_TOO_SMALL;
	}
	host_crypto::Aes128Key round_keys;
	host_crypto::aes128ExpandKey(round_keys, slot->data);
	for (size_t off = 0; off < input_length; off += host_crypto::AES_BLOCK_SIZE) {
		uint8_t block[host_crypto::AES_BLOCK_SIZE];
		if (usage == PSA_KEY_USAGE_ENCRYPT) {
			host_crypto::aes128EncryptBlock(round_keys, input + off, block);
		} else {
			host_crypto::aes128DecryptBlock(round_keys, input + off, block);
		}
		memcpy(output + off, block, sizeof(block));
	}
	*output_length = input_length;
	return PSA_SUCCESS;
}

}

psa_status_t psa_crypto_init(void)
{
	return PSA_SUCCESS;
}

int host_psa_live_keys(void)
{
	int n = 0;
	for (const KeySlot &slot : slots) {
		n += slot.used ? 1 : 0;
	}
	return n;
}

psa_status_t psa_import_key(const psa_key_attributes_t *attr, const uint8_t *data, size_t data_length,
			    psa_key_id_t *key)
{
	*key = PSA_KEY_ID_NULL;
	if (data_length == 0 || (attr->bits != 0 && attr->bits != data_length * 8)) {
		return PSA_ERROR_INVALID_ARGUMENT;
	}
	if (attr->type == PSA_KEY_TYPE_AES) {
		if (data_length == 24 || data_length == 32) {
			return PSA_ERROR_NOT_SUPPORTED;
		}
		if (data_length != host_crypto::AES128_KEY_SIZE) {
			return PSA_ERROR_INVALID_ARGUMENT;
		}
	} else if (attr->type != PSA_KEY_TYPE_HMAC) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	for (size_t i = 0; i < MAX_KEYS; i++) {
		KeySlot &slot = slots[i];
		if (slot.used) {
			continue;
		}
		slot.used = true;
		slot.attr = *attr;
		slot.attr.bits = data_length * 8;
		/* An HMAC key longer than the block is replaced by its digest (RFC 2104). */
		if (data_length > sizeof(slot.data)) {
			host_crypto::sha256(data, data_length, slot.data);
			slot.len = host_crypto::SHA256_DIGEST_SIZE;
		} else {
			memcpy(slot.data, data, data_length);
			slot.len = data_length;
		}
		*key = (psa_key_id_t)(i + 1);
		return PSA_SUCCESS;
	}
	return PSA_ERROR_INSUFFICIENT_MEMORY;
}

psa_status_t psa_destroy_key(psa_key_id_t key)
{
	if (key == PSA_KEY_ID_NULL) {
		return PSA_SUCCESS;
	}
	KeySlot *slot = lookup(key);
	if (slot == nullptr) {
		return PSA_ERROR_INVALID_HANDLE;
	}
	memset(slot, 0, sizeof(*slot));
	return PSA_SUCCESS;
}

psa_status_t psa_hash_compute(psa_algorithm_t alg, const uint8_t *input, size_t input_length,
			      uint8_t *hash, size_t hash_size, size_t *hash_length)
{
	if (alg != PSA_ALG_SHA_256) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	if (hash_size < host_crypto::SHA256_DIGEST_SIZE) {
		return PSA_ERROR_BUFFER_TOO_SMALL;
	}
	host_crypto::sha256(input, input_length, hash);
	*hash_length = host_crypto::SHA256_DIGEST_SIZE;
	return PSA_SUCCESS;
}

/* As in the PSA spec, a failed multi-part call leaves the operation inactive
 * (error state): later calls return PSA_ERROR_BAD_STATE until set up again. */
psa_status_t psa_hash_setup(psa_hash_operation_t *op, psa_algorithm_t alg)
{
	if (op->active) {
		op->active = false;
		return PSA_ERROR_BAD_STATE;
	}
	if (alg != PSA_ALG_SHA_256) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	host_crypto::sha256Init(op->ctx);
	op->active = true;
	return PSA_SUCCESS;
}

psa_status_t psa_hash_update(psa_hash_operation_t *op, const uint8_t *input, size_t input_length)
{
	if (!op->active) {
		return PSA_ERROR_BAD_STATE;
	}
	host_crypto::sha256Update(op->ctx, input, input_length);
	return PSA_SUCCESS;
}

psa_status_t psa_hash_finish(psa_hash_operation_t *op, uint8_t *hash, size_t hash_size, size_t *hash_length)
{
	if (!op->active) {
		return PSA_ERROR_BAD_STATE;
	}
	if (hash_size < host_crypto::SHA256_DIGEST_SIZE) {
		op->active = false;
		return PSA_ERROR_BUFFER_TOO_SMALL;
	}
	host_crypto::sha256Final(op->ctx, hash);
	*hash_length = host_crypto::SHA256_DIGEST_SIZE;
	op->active = false;
	return PSA_SUCCESS;
}

psa_status_t psa_hash_abort(psa_hash_operation_t *op)
{
	op->active = false;
	return PSA_SUCCESS;
}

psa_status_t psa_cipher_encrypt(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input,
				size_t input_length, uint8_t *output, size_t output_size, size_t *output_length)
{
	return aesEcb(key, alg, PSA_KEY_USAGE_ENCRYPT, input, input_length, output, output_size, output_length);
}

psa_status_t psa_cipher_decrypt(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input,
				size_t input_length, uint8_t *output, size_t output_size, size_t *output_length)
{
	return aesEcb(key, alg, PSA_KEY_USAGE_DECRYPT, input, input_length, output, output_size, output_length);
}

psa_status_t psa_mac_sign_setup(psa_mac_operation_t *op, psa_key_id_t key, psa_algorithm_t alg)
{
	if (op->active) {
		op->active = false;
		return PSA_ERROR_BAD_STATE;
	}
	KeySlot *slot;
	psa_status_t status = checkKey(key, PSA_KEY_TYPE_HMAC, alg, PSA_KEY_USAGE_SIGN_MESSAGE, &slot);
	if (status != PSA_SUCCESS) {
		return status;
	}
	if (alg != HMAC_SHA256) {
		return PSA_ERROR_NOT_SUPPORTED;
	}
	host_crypto::hmacSha256Init(op->ctx, slot->data, slot->len);
	op->active = true;
	return PSA_SUCCESS;
}

psa_status_t psa_mac_update(psa_mac_operation_t *op, const uint8_t *input, size_t input_length)
{
	if (!op->active) {
		return PSA_ERROR_BAD_STATE;
	}
	host_crypto::hmacSha256Update(op->ctx, input, input_length);
	return PSA_SUCCESS;
}

psa_status_t psa_mac_sign_finish(psa_mac_operation_t *op, uint8_t *mac, size_t mac_size, size_t *mac_length)
{
	if (!op->active) {
		return PSA_ERROR_BAD_STATE;
	}
	if (mac_size < host_crypto::SHA256_DIGEST_SIZE) {
		op->active = false;
		return PSA_ERROR_BUFFER_TOO_SMALL;
	}
	host_crypto::hmacSha256Final(op->ctx, mac);
	*mac_length = host_crypto::SHA256_DIGEST_SIZE;
	op->active = false;
	return PSA_SUCCESS;
}

psa_status_t psa_mac_abort(psa_mac_operation_t *op)
{
	op->active = false;
	return PSA_SUCCESS;
}

psa_status_t psa_mac_compute(psa_key_id_t key, psa_algorithm_t alg, const uint8_t *input, size_t input_length,
			     uint8_t *mac, size_t mac_size, size_t *mac_length)
{
	psa_mac_operation_t op = PSA_MAC_OPERATION_INIT;
	psa_status_t status = psa_mac_sign_setup(&op, key, alg);
	if (status != PSA_SUCCESS) {
		return status;
	}
	psa_mac_update(&op, input, input_length);
	status = psa_mac_sign_finish(&op, mac, mac_size, mac_length);
	psa_mac_abort(&op);
	return status;
}
