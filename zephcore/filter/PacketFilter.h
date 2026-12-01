/*
 * SPDX-License-Identifier: MIT
 * PacketFilter - the repeater packet filter: rule list, keyed channel store, advert limiter, evaluation,
 * counters, and load/save over streams.
 * Ported from the reference's examples/simple_repeater/PacketFilter.{h,cpp}.
 *
 * Enabled rules are evaluated in list order and the first whose predicates all match, and whose prob=
 * and throttle= gates admit the packet, decides it (drop, or forward: stop the list and relay). For a
 * decrypted group packet checkContent() evaluates the whole list and stashes the verdict, which
 * checkPacket() then returns for that same packet; every other packet gets checkPacket()'s scan, which
 * skips rules that need decrypted content (filterRuleIsDeferred).
 *
 * Pure logic: time, estimated airtime, the arrival region and file I/O are passed in. Main thread only.
 * Region names: NULL when the packet has no region (direct route or unknown transport code),
 * "unscoped" for the wildcard region, otherwise the region's canonical name.
 */

#pragma once

#include <stdint.h>
#include <stddef.h>
#include <mesh/Packet.h>
#include <mesh/Mesh.h>

#include "FilterConfig.h"
#include "FilterRule.h"
#include "FilterCodec.h"
#include "AdvertLimiter.h"

/* Counters of one rule. RAM only; they travel with the rule when it moves. */
struct FilterRuleStats {
	uint64_t air_ms;          /* estimated airtime of the packets this rule dropped */
	uint32_t hits;            /* packets this rule decided */
	uint32_t throttle_pass;   /* matches let past by the throttle= budget */
};

enum class FilterLoadResult : uint8_t {
	Loaded,          /* every record the header announced was adopted */
	Salvaged,        /* header adopted, some records not: a bad rule record, or one beyond this build's
			  * capacity, ends the rule list (the channels still load); a bad or surplus channel
			  * record ends the channel list; a file cut short keeps the whole records before the
			  * cut, and no channels when the cut is among the rules. A header announcing at most
			  * 32 rules and 32 channels loads the records that fit this build. */
	UnknownVersion,  /* version byte is not FILTER_FILE_VERSION: empty state */
	Damaged,         /* header missing or short, or out of range (more than 32 rules or channels,
			  * enabled above 1, window above FILTER_ADVERT_HOURS_MAX): empty state */
};

/* True when a channel name can be stored and named in a chan= list: no control character, DEL, ',', '='
 * or '"'. Length and emptiness are checked by addChannel(). */
bool filterChannelNameValid(const char *name);

class PacketFilter {
public:
	/* Starts in the empty state (resetEmpty()). */
	PacketFilter();

	/* ---- whole-state transitions */

	/* Empty state: no rules, no channels, filter off, advert window 0, limiter cache and every counter
	 * cleared, no stashed verdict, no unsaved changes. What load() leaves when it fails. A filter only
	 * runs once switched on (setEnabled(true)), which a loaded file can carry. */
	void resetEmpty();

	/* State of a node with no saved file: resetEmpty() plus the Public channel. Counts as an edit
	 * (isDirty(), takeEdited()), so the new store gets saved. */
	void resetFresh();

	/* Replace the whole state from a persisted file. Starts from resetEmpty(), then adopts the header
	 * and the valid prefix of the records (see FilterLoadResult). Never leaves unsaved changes. */
	FilterLoadResult load(FilterReader &in);

	/* Write the persisted file; false if a write fails. Does not change the dirty state. */
	bool save(FilterWriter &out) const;

	/* ---- unsaved changes */

	/* True from the first edit until markSaved(). */
	bool isDirty() const { return _dirty; }

	/* True when an edit happened since the previous call. The caller arms (or re-arms) its save
	 * deadline on true: the reference saves a fixed delay after the latest edit. */
	bool takeEdited();

	/* The state as of the last save() has been committed to storage. */
	void markSaved() { _dirty = false; }

	/* ---- filter on/off */

	bool isEnabled() const { return _enabled; }

	/* Turn the filter on or off. An actual change is an edit; any call drops a stashed verdict. */
	void setEnabled(bool on);

	/* ---- rules (idx: 0 <= idx < numRules()) */

	int numRules() const { return _num_rules; }
	const FilterRule &rule(int idx) const { return _rules[idx].rule; }
	const FilterRuleStats &ruleStats(int idx) const { return _rules[idx].stats; }

	/* Append a default rule (enabled, drop, every predicate unset, every byte zero) and return its
	 * index, or -1 when the list is full. An edit when it succeeds. */
	int addRule();

	/* Replace rule idx's configuration; its counters and throttle state are kept. Always an edit when it
	 * succeeds. False, changing nothing, when idx is out of range or filterRuleValid(r) is false (a rule
	 * the CLI cannot produce). */
	bool updateRule(int idx, const FilterRule &r);

	/* Delete rule idx; later rules move down one index. An edit; out of range does nothing. */
	void delRule(int idx);

	/* Move rule from to index to, shifting the rules between; counters and throttle state travel with
	 * it. An edit; does nothing when either index is out of range or from == to. */
	void moveRule(int from, int to);

	/* Delete every rule; channels are kept. Always an edit. */
	void clearRules();

	/* ---- channels (idx: 0 <= idx < numChannels(); the index is the rule chan_mask bit) */

	int numChannels() const { return _num_channels; }
	const FilterChannel &channel(int idx) const { return _channels[idx]; }

	/* Index of the channel with exactly this name, or -1. */
	int indexOfChannel(const char *name) const;

	/* Append a channel and return its index; -1, changing nothing, when the store is full, the name is
	 * empty, 16 or more bytes, already stored or fails filterChannelNameValid(), or the key is bad.
	 * psk_hex NULL or "" derives the key of a '#' name from the name (2..15 bytes); otherwise it is the
	 * key as 32 or 64 hex digits (a value starting with '#' is derived from that value instead). An edit
	 * when it succeeds. */
	int addChannel(const char *name, const char *psk_hex);

	/* Delete channel idx; later channels move down and every rule's chan_mask is remapped to keep
	 * naming the same channels (the deleted one's bit is dropped). An edit; out of range does nothing. */
	void delChannel(int idx);

	/* ---- advert limiter */

	uint16_t advertRatelimit() const { return _limiter.hours(); }

	/* Set the per-origin advert window in hours, 0 = off. hours is at most FILTER_ADVERT_HOURS_MAX (the
	 * CLI enforces it; load() refuses a larger one). Always an edit. */
	void setAdvertRatelimit(uint16_t hours);

	int advertCacheCount() const { return _limiter.cacheCount(); }

	/* Forget every advert origin. Not an edit. */
	void clearAdvertCache() { _limiter.clearCache(); }

	/* ---- counters (RAM only) */

	uint32_t limiterDrops() const { return _limiter.drops(); }
	uint32_t budgetAborts() const { return _budget_aborts; }
	uint64_t airSavedMs() const { return _air_saved_ms; }
	uint64_t airEvaluatedMs() const { return _air_evaluated_ms; }

	/* airSavedMs() as a rounded percentage of airEvaluatedMs(); 0 when nothing was evaluated. */
	unsigned airSavedPercent() const;

	/* Zero the counters: per-rule hits, airtime and throttle passes, limiter drops, regex aborts and
	 * the airtime totals. Throttle windows and the advert cache are kept. Not an edit. */
	void resetStats();

	/* ---- evaluation */

	/* Forwarding check for a received packet; returns FILTER_ACT_ALLOW, _DROP or _FORWARD. A verdict
	 * stashed by checkContent() for this same packet (pointer and content hash) is returned as is;
	 * otherwise the non-deferred enabled rules are scanned and, unless that drops, a flood advert is
	 * checked against the advert window. The stash is consumed either way. est_air_ms is the
	 * estimated airtime of relaying the packet: added to airEvaluatedMs() and, on a drop, to
	 * airSavedMs(). Always ALLOW while the filter is off. */
	uint8_t checkPacket(const mesh::Packet *pkt, uint64_t now_ms, const char *region, uint32_t est_air_ms);

	/* Call when the repeater has decided to relay the packet (the end of allowPacketForward): starts a
	 * flood advert's origin window. Does nothing while the filter is off. */
	void onForwardAllowed(const mesh::Packet *pkt, uint64_t now_ms);

	/* Content check for a group packet decrypted with `channel` (data/len: the decrypted payload). Scans
	 * every enabled rule, stashes the verdict for checkPacket() and returns it; on a drop the caller
	 * stops the packet. Drops any earlier stash first. Returns ALLOW without stashing while the filter
	 * is off, for a type other than GRP_TXT/GRP_DATA, or with no rules. */
	uint8_t checkContent(const mesh::Packet *pkt, uint8_t type, const mesh::GroupChannel &channel,
			     const uint8_t *data, size_t len, uint64_t now_ms, const char *region,
			     uint32_t est_air_ms);

	/* Forget the stashed verdict. Call before each received packet. */
	void clearContentVerdict() { _stash.pkt = NULL; }

	/* Write to dest[0..] the stored channels whose on-air hash is hash[0], in store order, for the mesh
	 * core's decryption; a key already written by this call is skipped (aliases of one key take one
	 * slot). Returns the number written, at most max_matches; 0 while the filter is off. */
	int searchChannelsByHash(const uint8_t *hash, mesh::GroupChannel dest[], int max_matches) const;

private:
	struct RuleSlot {
		FilterRule      rule;
		uint32_t        digest;             /* filterRuleDigest(rule), refreshed on every change */
		FilterRuleStats stats;
		uint64_t        throttle_last_ms;   /* last within-budget pass */
		bool            throttle_seen;      /* a pass has been stamped */
	};

	class HashCache;

	void markEdited();
	void billSaved(uint32_t est_air_ms) { _air_saved_ms += est_air_ms; }
	void billEvaluated(uint32_t est_air_ms) { _air_evaluated_ms += est_air_ms; }
	bool decideMatch(RuleSlot &s, HashCache &hash, uint64_t now_ms, uint32_t est_air_ms, uint8_t &out);
	bool patternMatches(const char *pattern, const char *subject);
	bool channelInMask(uint32_t mask, const mesh::GroupChannel &channel) const;

	RuleSlot      _rules[FILTER_MAX_RULES];
	int           _num_rules;
	FilterChannel _channels[FILTER_MAX_CHANNELS];
	int           _num_channels;
	AdvertLimiter _limiter;
	uint64_t      _air_saved_ms;
	uint64_t      _air_evaluated_ms;
	uint32_t      _budget_aborts;
	struct {
		const mesh::Packet *pkt;           /* NULL = nothing stashed */
		uint8_t             hash[MAX_HASH_SIZE];
		uint8_t             verdict;
	} _stash;
	bool          _enabled;
	bool          _dirty;
	bool          _edited;
};
