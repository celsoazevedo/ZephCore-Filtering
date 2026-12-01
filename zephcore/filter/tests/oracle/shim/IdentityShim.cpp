/*
 * SPDX-License-Identifier: MIT
 * Filter oracle: the Identity members src/Mesh.cpp links against, without
 * Ed25519. Every advert signature verifies; the node signs nothing and its
 * shared secret with any peer is all zeroes (only an ANON_REQ addressed to
 * this node reaches it).
 */

#include <Identity.h>

#include <string.h>

namespace mesh {

Identity::Identity()
{
	memset(pub_key, 0, sizeof(pub_key));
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

} /* namespace mesh */
