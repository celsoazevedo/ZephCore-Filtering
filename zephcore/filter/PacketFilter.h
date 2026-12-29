/*
 * SPDX-License-Identifier: MIT
 * PacketFilter - the repeater packet filter: rule list, keyed channel store, advert limiter, dead-pair
 * back-off, spam scorer, evaluation, counters, and load/save over streams.
 * Ported from the reference's examples/simple_repeater/PacketFilter.{h,cpp}.
 *
 * Enabled rules are evaluated in list order and the first whose predicates all match, and whose prob=
 * and throttle= gates admit the packet, decides it (drop, or forward: stop the list and relay). For a
 * decrypted group packet checkContent() evaluates the whole list and stashes the verdict, which
 * checkPacket() then returns for that same packet; every other packet gets checkPacket()'s scan, which
 * skips rules that need decrypted content (filterRuleIsDeferred). The spam scorer sees every decrypted group
 * text and decides the ones no rule did. The dead-pair back-off is asked last, about requests that would
 * otherwise be relayed. Both follow their own switches, whether the rules are on or off.
 *
 * rssi= needs the signal strength a packet arrived with. The mesh core finishes each packet before it reads the
 * next, so one recorded value is enough where the reference keeps a slot per queued packet.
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
#include "DeadPairs.h"
#include "SpamScorer.h"

/* Counters of one rule. RAM only; they travel with the rule when it moves. */
struct FilterRuleStats {
	uint64_t air_ms;          /* estimated airtime of the packets this rule dropped */
	uint32_t hits;            /* packets this rule decided */
	uint32_t throttle_pass;   /* matches let past by the throttle= budget */
};

enum class FilterLoadResult : uint8_t {
	Loaded,          /* everything in the file was adopted */
	Salvaged,        /* header adopted, some records not: a bad rule record, or one beyond this build's
			  * capacity, ends the rule list (the channels still load); a bad or surplus channel
			  * record ends the channel list; a file cut short keeps the whole records before the
			  * cut, and no channels when the cut is among the rules. A header announcing at most
			  * 32 rules and 32 channels loads the records that fit this build. Bytes after the
			  * channels that are not a sound extension block count as none: dead pairs and spam
			  * scorer at their defaults, and the rules that had src= or rssi= without them and
			  * disabled. A rule with a condition this build does not know is disabled too. */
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

	/* Empty state: no rules, no channels, rules off, advert window 0, dead pairs and spam scorer off with
	 * nothing learned, spam threshold at its default, limiter cache and every counter cleared, no stashed
	 * verdict, no recorded RSSI, no unsaved changes. What load() leaves when it fails. Rules
	 * only run once switched on (setEnabled(true)), which a loaded file can carry. */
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
	 * deadline on true, so a save follows the latest edit (PARITY #2). */
	bool takeEdited();

	/* The state as of the last save() has been committed to storage. */
	void markSaved() { _dirty = false; }

	/* ---- rules on/off: the advert limiter, the dead pairs and the scorer have their own switches */

	bool isEnabled() const { return _enabled; }

	/* Turn the rules on or off. An actual change is an edit; any call drops a stashed verdict. */
	void setEnabled(bool on);

	/* Enable every rule and turn the rules on. Always an edit. */
	void enableAll();

	/* False when no part of the filter can act on a packet or count its airtime. */
	bool isActive() const { return _enabled || _limiter.hours() != 0 || scores() || _dead_pairs.isEnabled(); }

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

	/* As updateRule(), but the counters and throttle state start afresh, as a new rule's. */
	bool replaceRule(int idx, const FilterRule &r);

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

	/* Origins the limiter holds at now_ms; 0 while the window is 0. */
	int advertCacheCount(uint64_t now_ms) { return _limiter.cacheCount(now_ms); }

	/* Forget every advert origin. Not an edit. */
	void clearAdvertCache() { _limiter.clearCache(); }

	/* ---- dead-pair back-off */

	bool deadPairEnabled() const { return _dead_pairs.isEnabled(); }

	/* An actual change is an edit. Known pairs and counters are kept either way. */
	void setDeadPairEnabled(bool on);

	/* The table and its counters, brought up to now_ms while the back-off works. */
	const DeadPairs &deadPairs(uint64_t now_ms);

	/* Call after setDeadPairEnabled(): the pairs age by the time they were switched off. */
	void resumeDeadPairs(uint64_t now_ms) { if (deadPairEnabled()) _dead_pairs.resume(now_ms); }

	/* Forget every pair and zero the dead-pair counters. Not an edit. */
	void clearDeadPairs() { _dead_pairs.clear(); }

	/* ---- spam scorer. A build without it (FILTER_SPAM 0) keeps the two settings and scores nothing. */

	uint8_t spamMode() const;        /* SpamScorer::Mode */
	uint8_t spamThreshold() const;   /* 1..100 */

	/* Always an edit. Switching on from off starts the warm-up at now_s, seconds of uptime. */
	void setSpamMode(uint8_t mode, uint32_t now_s);
	void setSpamThreshold(uint8_t threshold);

#if FILTER_SPAM
	const SpamScorer &spam() const { return _spam; }

	/* Zero the scorer's counters. Not an edit. */
	void resetSpamCounters() { _spam.resetCounters(); }
#endif

	/* ---- counters (RAM only) */

	uint32_t limiterDrops() const { return _limiter.drops(); }
	uint32_t budgetAborts() const { return _budget_aborts; }
	uint64_t airSavedMs() const { return _air_saved_ms; }
	uint64_t airEvaluatedMs() const { return _air_evaluated_ms; }

	/* airSavedMs() as a rounded percentage of airEvaluatedMs(); 0 when nothing was evaluated. */
	unsigned airSavedPercent() const;

	/* Zero the counters: per-rule hits, airtime and throttle passes, limiter drops, dead-pair counters,
	 * regex aborts and the airtime totals. Throttle windows, the advert cache, the known pairs and the
	 * spam scorer's counters are kept. Not an edit. */
	void resetStats();

	/* ---- evaluation */

	/* The signal strength in dBm the packet arrived with, for rssi=. Call for every received packet, before
	 * it is processed. checkPacket() and checkContent() use it for this packet only: an rssi= condition
	 * does not match any other. */
	void noteRxRssi(const mesh::Packet *pkt, float rssi_dbm);

	/* Forwarding check for a received packet; returns FILTER_ACT_ALLOW, _DROP or _FORWARD. A verdict
	 * stashed by checkContent() for this same packet object is returned as is; otherwise the
	 * non-deferred enabled rules are scanned and, unless that drops, a flood advert is checked
	 * against the advert window. The stash is consumed either way. est_air_ms is the estimated
	 * airtime of relaying the packet: added to airEvaluatedMs() and, on a drop, to airSavedMs().
	 * While the rules are off none is scanned; with the advert window and the scorer off too, always ALLOW
	 * and nothing is counted. */
	uint8_t checkPacket(const mesh::Packet *pkt, uint64_t now_ms, const char *region, uint32_t est_air_ms);

	/* Call when the repeater has decided to relay the packet (the end of allowPacketForward): starts a
	 * flood advert's origin window. Does nothing while the advert window is 0. */
	void onForwardAllowed(const mesh::Packet *pkt, uint64_t now_ms);

	/* Any received packet, before duplicates are dropped, flood or direct: a reply revives the dead pairs it
	 * answers. Does nothing unless the dead-pair back-off is on. */
	void noteReply(const mesh::Packet *pkt, uint64_t now_ms);

	/* Ask last, once per packet that would otherwise be relayed: true when it is a request of a dead pair
	 * and must not be. self_hash is this node's own hash byte. est_air_ms: as in checkPacket(). Always
	 * false unless the dead-pair back-off is on. */
	bool refusesRequest(const mesh::Packet *pkt, uint64_t now_ms, uint8_t self_hash, uint32_t est_air_ms);

	/* Content check for a group packet decrypted with `channel` (data/len: the decrypted payload). Scans
	 * every enabled rule unless the rules are off, gives a group text to the spam scorer, stashes the verdict
	 * for checkPacket() and returns it; on a drop the caller stops the packet. Drops any earlier stash first. Returns ALLOW
	 * without stashing for a type other than GRP_TXT/GRP_DATA, or while no content is read (as in
	 * searchChannelsByHash()). */
	uint8_t checkContent(const mesh::Packet *pkt, uint8_t type, const mesh::GroupChannel &channel,
			     const uint8_t *data, size_t len, uint64_t now_ms, const char *region,
			     uint32_t est_air_ms);

	/* Forget the stashed verdict. Call before each received packet: the pool reuses packet objects, and a
	 * dropped message leaves its verdict behind. */
	void clearContentVerdict() { _stash.pkt = NULL; }

	/* Write to dest[0..] the stored channels whose on-air hash is hash[0], in store order, for the mesh
	 * core's decryption; a key already written by this call is skipped (aliases of one key take one
	 * slot). Returns the number written, at most max_matches. 0 while no content is read, so that nothing is
	 * decrypted: the scorer off, and the rules off or no enabled rule that takes a group type. */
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

	/* Whether a group packet's content can matter: the scorer is on, or the rules are and one is enabled whose
	 * types include a group type. If not, checkPacket() alone comes to the same as checkContent() first. */
	bool readsContent() const;

	/* The build has the scorer, and it is on. */
	bool scores() const { return FILTER_SPAM && spamMode() != 0; }
	const int16_t *rssiOf(const mesh::Packet *pkt) const { return _rx_rssi.pkt == pkt ? &_rx_rssi.dbm : NULL; }
	bool loadExtension(FilterReader &in);
	bool saveExtension(FilterWriter &out) const;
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
	DeadPairs     _dead_pairs;
#if FILTER_SPAM
	SpamScorer    _spam;
#else
	uint8_t       _spam_mode;
	uint8_t       _spam_threshold;
#endif
	uint64_t      _air_saved_ms;
	uint64_t      _air_evaluated_ms;
	uint32_t      _budget_aborts;
	struct {
		const mesh::Packet *pkt;           /* NULL = nothing stashed */
		uint8_t             verdict;
	} _stash;
	struct {
		const mesh::Packet *pkt;           /* NULL = nothing recorded */
		int16_t             dbm;
	} _rx_rssi;
	bool          _enabled;
	bool          _dirty;
	bool          _edited;
};
