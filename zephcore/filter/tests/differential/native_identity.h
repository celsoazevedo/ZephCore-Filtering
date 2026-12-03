/*
 * SPDX-License-Identifier: MIT
 * Native driver: the mesh::Identity members the mesh core links against, without Ed25519, as the oracle's
 * shim/IdentityShim.cpp has them (PROTOCOL.md section 7): every advert signature verifies, the node signs
 * nothing, and its shared secret with any peer is all zeroes. isSmallOrder() is ZephCore's own, which the
 * reference does not have (README.md, CORE#2).
 *
 * Defines non-inline functions: include it in exactly one translation unit of a program that does not link
 * zephcore/src/Identity.cpp.
 */

#pragma once

#include <string.h>

#include <mesh/Identity.h>
#include <monocypher.h>

namespace mesh {

Identity::Identity()
{
	memset(pub_key, 0, sizeof(pub_key));
}

/* zephcore/src/Identity.cpp Identity::isSmallOrder(). */
bool Identity::isSmallOrder(const uint8_t *pub)
{
	uint8_t sig[SIGNATURE_SIZE] = {0};
	const uint8_t zero_h[32] = {0};

	memcpy(sig, pub, PUB_KEY_SIZE);
	return crypto_eddsa_check_equation(sig, pub, zero_h) == 0;
}

bool Identity::verify(const uint8_t *sig, const uint8_t *message, int msg_len) const
{
	(void)sig;
	(void)message;
	(void)msg_len;
	return true;
}

LocalIdentity::LocalIdentity()
{
	memset(prv_key, 0, sizeof(prv_key));
}

void LocalIdentity::sign(uint8_t *sig, const uint8_t *message, int msg_len) const
{
	(void)message;
	(void)msg_len;
	memset(sig, 0, SIGNATURE_SIZE);
}

void LocalIdentity::calcSharedSecret(uint8_t *secret, const uint8_t *other_pub_key) const
{
	(void)other_pub_key;
	memset(secret, 0, PUB_KEY_SIZE);
}

}
