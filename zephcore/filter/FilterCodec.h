/*
 * SPDX-License-Identifier: MIT
 * FilterCodec - the packet filter's persisted byte format (the reference's version 7 file) and the
 * stream interfaces it is read from and written to.
 * Ported from the reference's examples/simple_repeater/PacketFilter.{h,cpp} (persistence) and PersistUtil.h.
 *
 * File: header (7 bytes), then one 190-byte record per rule, then one 50-byte record per channel.
 * Header: version, enabled, rule count, channel count, spare (0), advert window hours (u16).
 * Rule record: 188 payload bytes, then a CRC-16/CCITT-FALSE over them. Multi-byte fields are
 * little-endian. Every field is encoded and decoded at a fixed offset; padding bytes are written as zero.
 */

#pragma once

#include "FilterRule.h"

#define FILTER_FILE_VERSION          7
#define FILTER_FILE_HEADER_BYTES     7
#define FILTER_RULE_PAYLOAD_BYTES    188
#define FILTER_RULE_RECORD_BYTES     190
#define FILTER_CHANNEL_RECORD_BYTES  50

/* Source of a persisted file. */
class FilterReader {
public:
	/* Copy up to len bytes into buf and return how many were copied. Returns fewer than len only when
	 * the data has ended or cannot be read. */
	virtual size_t read(uint8_t *buf, size_t len) = 0;

protected:
	~FilterReader() = default;
};

/* Sink of a persisted file. */
class FilterWriter {
public:
	/* Append len bytes; true when all of them were accepted. */
	virtual bool write(const uint8_t *buf, size_t len) = 0;

protected:
	~FilterWriter() = default;
};

/* The header fields after the version byte. */
struct FilterFileHeader {
	uint8_t  enabled;
	uint8_t  num_rules;
	uint8_t  num_channels;
	uint16_t ratelimit_hours;
};

/* CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection, no final xor. */
uint16_t filterCrc16(const uint8_t *data, size_t len);

/* Header <-> bytes. The encoder writes FILTER_FILE_VERSION and a spare byte of 0; the decoder ignores
 * both. */
void filterEncodeHeader(const FilterFileHeader &h, uint8_t out[FILTER_FILE_HEADER_BYTES]);
void filterDecodeHeader(const uint8_t in[FILTER_FILE_HEADER_BYTES], FilterFileHeader *h);

/* The 188 payload bytes of a rule record, padding zero. */
void filterEncodeRulePayload(const FilterRule &r, uint8_t out[FILTER_RULE_PAYLOAD_BYTES]);

/* A whole rule record: payload, then its CRC-16, low byte first. */
void filterEncodeRule(const FilterRule &r, uint8_t out[FILTER_RULE_RECORD_BYTES]);

/* Decode a rule record. False, leaving *r unspecified, unless the record is one this format's writer
 * produces: enabled byte 0 or 1, byte 187 zero, CRC matching, and filterRuleValid(). Padding bytes are
 * not checked and not kept. */
bool filterDecodeRule(const uint8_t in[FILTER_RULE_RECORD_BYTES], FilterRule *r);

/* True when every field holds a value the CLI can store: action drop or forward, known type, route,
 * interval-flag, anchor, hash-size and chan-flag bits, at most 4 path entries of 1..4 bytes each,
 * NUL-terminated strings, prob <= 100. Interval endpoints are not compared: an inverted interval is
 * stored and never matches. */
bool filterRuleValid(const FilterRule &r);

/* FNV-1a over payload bytes 1..187 of the rule's record: the reference's per-rule prob= salt. */
uint32_t filterRuleDigest(const FilterRule &r);

/* Channel <-> 50-byte record: name (16), secret (32), secret_len, hash, as stored. */
void filterEncodeChannel(const FilterChannel &c, uint8_t out[FILTER_CHANNEL_RECORD_BYTES]);

/* False, leaving *c unspecified, unless the name is non-empty and NUL-terminated within its 16 bytes and
 * secret_len is 16 or 32. */
bool filterDecodeChannel(const uint8_t in[FILTER_CHANNEL_RECORD_BYTES], FilterChannel *c);
