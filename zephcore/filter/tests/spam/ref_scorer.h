/*
 * SPDX-License-Identifier: MIT
 * The reference's SpamScorer behind plain functions, for compare.cpp: the two classes share a name.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

/* What the two implementations keep per entry, in one layout. */
struct TableDump {
	uint32_t senders[48][11];
	uint32_t hubs[32][7];
	uint32_t lines[32][9];
	uint32_t convicted[32][2];
	uint32_t misc[7];
};

struct RefScorer;

RefScorer *refCreate();
void refDestroy(RefScorer *r);
void refResetAll(RefScorer *r);
void refResetCounters(RefScorer *r);
void refSetMode(RefScorer *r, uint8_t m, uint32_t now_s);
void refSetThreshold(RefScorer *r, uint8_t t);
uint8_t refEvaluate(RefScorer *r, uint32_t now_s, uint8_t first_hop, uint8_t chash, const char *sender,
		    size_t sender_len, const char *text, size_t text_len);
bool refShouldDrop(RefScorer *r, uint8_t score);
void refNoteDropped(RefScorer *r);
uint32_t refWarmRemaining(RefScorer *r, uint32_t now_s);
/* mode, threshold, scored, flagged, dropped */
void refStatus(RefScorer *r, uint32_t out[5]);
/* False while the scorer has no state (off). bloom: 2048 bytes. */
bool refTables(RefScorer *r, TableDump *out, const uint8_t **bloom);

uint8_t refNameScore(const char *name, size_t len);
uint32_t refLine(const char *text, size_t len, bool *sentence);
