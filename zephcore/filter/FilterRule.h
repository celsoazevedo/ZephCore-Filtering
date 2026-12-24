/*
 * SPDX-License-Identifier: MIT
 * FilterRule - the packet filter's rule and channel records and their constants.
 * Ported from the reference's examples/simple_repeater/PacketFilter.h.
 *
 * A rule is a conjunction of optional predicates; an unset predicate is a wildcard. The layout here is
 * this firmware's own; FilterCodec maps it to the persisted bytes.
 */

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <mesh/Packet.h>

/* Rule actions (the persisted action byte) and the verdicts PacketFilter returns. */
#define FILTER_ACT_ALLOW    0
#define FILTER_ACT_DROP     1
#define FILTER_ACT_FORWARD  2

/* FilterRule::type_mask bits, one per payload type; 0 = any type. */
#define FILTER_TYPE_BIT(t)    ((uint16_t)(1u << (t)))
#define FILTER_TYPE_REQ       FILTER_TYPE_BIT(PAYLOAD_TYPE_REQ)
#define FILTER_TYPE_RESPONSE  FILTER_TYPE_BIT(PAYLOAD_TYPE_RESPONSE)
#define FILTER_TYPE_TXT_MSG   FILTER_TYPE_BIT(PAYLOAD_TYPE_TXT_MSG)
#define FILTER_TYPE_ACK       FILTER_TYPE_BIT(PAYLOAD_TYPE_ACK)
#define FILTER_TYPE_ADVERT    FILTER_TYPE_BIT(PAYLOAD_TYPE_ADVERT)
#define FILTER_TYPE_GRP_TXT   FILTER_TYPE_BIT(PAYLOAD_TYPE_GRP_TXT)
#define FILTER_TYPE_GRP_DATA  FILTER_TYPE_BIT(PAYLOAD_TYPE_GRP_DATA)
#define FILTER_TYPE_ANON_REQ  FILTER_TYPE_BIT(PAYLOAD_TYPE_ANON_REQ)
#define FILTER_TYPE_PATH      FILTER_TYPE_BIT(PAYLOAD_TYPE_PATH)
#define FILTER_TYPE_TRACE     FILTER_TYPE_BIT(PAYLOAD_TYPE_TRACE)
#define FILTER_TYPE_MULTIPART FILTER_TYPE_BIT(PAYLOAD_TYPE_MULTIPART)
#define FILTER_TYPE_CONTROL   FILTER_TYPE_BIT(PAYLOAD_TYPE_CONTROL)
#define FILTER_TYPE_RAW       FILTER_TYPE_BIT(PAYLOAD_TYPE_RAW_CUSTOM)
/* Every bit a rule may carry: the payload types Packet.h defines (bits 12..14 are not). */
#define FILTER_TYPE_MASK_ALL  ((uint16_t)(FILTER_TYPE_REQ | FILTER_TYPE_RESPONSE | FILTER_TYPE_TXT_MSG | \
	FILTER_TYPE_ACK | FILTER_TYPE_ADVERT | FILTER_TYPE_GRP_TXT | FILTER_TYPE_GRP_DATA | \
	FILTER_TYPE_ANON_REQ | FILTER_TYPE_PATH | FILTER_TYPE_TRACE | FILTER_TYPE_MULTIPART | \
	FILTER_TYPE_CONTROL | FILTER_TYPE_RAW))
/* The payload types whose payload[1] is a source hash byte: the ones src= can match. */
#define FILTER_TYPE_SRC_MASK  ((uint16_t)(FILTER_TYPE_REQ | FILTER_TYPE_RESPONSE | FILTER_TYPE_TXT_MSG | \
	FILTER_TYPE_PATH))

/* FilterRule::route_mask bits; 0 = any route. */
#define FILTER_ROUTE_FLOOD   0x01
#define FILTER_ROUTE_DIRECT  0x02

/* FilterPath::pos anchor bits. */
#define FILTER_PATH_ANY    0
#define FILTER_PATH_FIRST  1
#define FILTER_PATH_LAST   2

/* FilterRule::chan_flags bits. */
#define FILTER_CHANFLG_MASK_SET  0x01   /* chan= is set; an empty mask then matches nothing */
#define FILTER_CHANFLG_HASH_SET  0x02   /* chanhash= is set */

/* FilterInterval::flags; flags == 0 means the predicate is unset. A missing *_INC bit is an exclusive
 * endpoint, so a both-exclusive interval "(a,b)" stores FILTER_IV_SET alone. */
#define FILTER_IV_LO_INC  0x01
#define FILTER_IV_HI_INC  0x02
#define FILTER_IV_LO_ANY  0x04
#define FILTER_IV_HI_ANY  0x08
#define FILTER_IV_SET     0x10

/* Advert rate-limit window bound, hours. */
#define FILTER_ADVERT_HOURS_MAX  720

/* Storage lengths inside the persisted records (NUL included for strings). Not configurable. */
#define FILTER_PATH_SLOTS      4
#define FILTER_PATH_ENTRY_LEN  4
#define FILTER_SENDER_LEN      32
#define FILTER_TEXT_LEN        64
#define FILTER_REGIONS_LEN     32
#define FILTER_CHAN_NAME_LEN   16
#define FILTER_CHAN_SECRET_LEN 32
#define FILTER_SRC_MAX         4

/* Numeric predicate over hops, payload length, SNR or RSSI. lo/hi are compared as int16; SNR is in
 * quarter-dB, RSSI in dBm. */
struct FilterInterval {
	uint16_t lo;
	uint16_t hi;
	uint8_t  flags;
};

/* Chain of up to FILTER_PATH_SLOTS adjacent repeater-hash prefixes; count == 0 = unset. */
struct FilterPath {
	uint8_t bytes[FILTER_PATH_SLOTS][FILTER_PATH_ENTRY_LEN];
	uint8_t len[FILTER_PATH_SLOTS];   /* bytes compared per entry, 1..FILTER_PATH_ENTRY_LEN */
	uint8_t count;
	uint8_t pos;                      /* FILTER_PATH_* */
};

/* One rule's configuration: everything that is persisted. String arrays keep every byte, including
 * bytes after the NUL, because the persisted record and the prob= salt carry them. */
struct FilterRule {
	bool           enabled;
	uint8_t        action;           /* FILTER_ACT_DROP or FILTER_ACT_FORWARD */
	uint16_t       type_mask;        /* FILTER_TYPE_* */
	uint8_t        route_mask;       /* FILTER_ROUTE_* */
	FilterInterval hops;             /* flood path hash count */
	FilterInterval len;              /* payload length */
	FilterInterval snr;              /* quarter-dB */
	FilterPath     path;
	uint8_t        hash_size_mask;   /* bit n = path hash size n + 1; 0 = any */
	uint32_t       chan_mask;        /* bit n = channel store index n */
	uint8_t        chan_hash;        /* on-air channel hash, valid with FILTER_CHANFLG_HASH_SET */
	uint8_t        chan_flags;       /* FILTER_CHANFLG_* */
	char           sender[FILTER_SENDER_LEN];    /* pattern over the sender name; "" = any */
	char           text[FILTER_TEXT_LEN];        /* pattern over the message text; "" = any */
	char           regions[FILTER_REGIONS_LEN];  /* comma list of region names and/or "unscoped"; "" = any */
	uint8_t        prob;             /* percent of matches the rule decides; 0 = always */
	uint16_t       throttle;         /* seconds per within-budget pass; 0 = no limit */

	/* Not in the rule's version 7 record: persisted in the extension block (FilterCodec.h). */
	uint8_t        src_count;        /* entries in src; 0 = any source */
	uint8_t        src[FILTER_SRC_MAX];          /* source hash bytes; unused ones are 0 */
	FilterInterval rssi;             /* dBm at reception */
};

/* A new rule: enabled, drop, every predicate unset, every other byte zero. */
inline void filterInitRule(FilterRule &r)
{
	memset(&r, 0, sizeof(r));
	r.enabled = true;
	r.action = FILTER_ACT_DROP;
}

/* One keyed channel, stored as persisted: name and secret keep every byte of their arrays. */
struct FilterChannel {
	char    name[FILTER_CHAN_NAME_LEN];       /* "Public", "#test": NUL-terminated, never empty */
	uint8_t secret[FILTER_CHAN_SECRET_LEN];   /* 16 or 32 key bytes, zero-padded when created here */
	uint8_t secret_len;                       /* 16 or 32 */
	uint8_t hash;                             /* on-air channel hash, sha256(secret)[0] when created here */
};

/* True when the rule has a predicate (chan=, sender=, text=) that needs a decrypted group payload. Such a
 * rule is skipped by PacketFilter::checkPacket and decided by PacketFilter::checkContent. */
inline bool filterRuleIsDeferred(const FilterRule &r)
{
	return (r.chan_flags & FILTER_CHANFLG_MASK_SET) || r.sender[0] != 0 || r.text[0] != 0;
}

/* True when the rule has a predicate (src=, rssi=) that its version 7 record cannot hold. */
inline bool filterRuleIsExtended(const FilterRule &r)
{
	return r.src_count != 0 || r.rssi.flags != 0;
}
