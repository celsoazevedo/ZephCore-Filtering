/*
 * SPDX-License-Identifier: MIT
 * DeadPairs - back-off for flood requests whose target never answers.
 * Ported from the reference's examples/simple_repeater/DeadPairFilter.{h,cpp}, itself from ZephCore's
 * helpers/FwdFilter.*.
 *
 * Tracks flood REQ by (source byte, target byte) and flood ANON_REQ by (first 4 bytes of the sender key,
 * target byte). After DEAD_AFTER unanswered requests spread over at least SPAN_MIN the pair is dead: one
 * request per HOLD_MIN is let through, the rest are refused, until a RESPONSE, PATH or TXT_MSG from the
 * target to the requester is heard. RAM only.
 *
 * Slot times are minutes of the caller's 64-bit uptime, cut to 16 bits (they wrap after 45 days). Every entry
 * point that takes a time first runs the hourly upkeep that is due, which forgets a pair unheard for
 * TIMEOUT_MIN and latches F_SPAN, so no age is ever read across a wrap, however long the table was idle or
 * switched off. A pair is thus forgotten on the first of those hours at or after TIMEOUT_MIN. A table that is
 * off is frozen, and ages when it is switched on again.
 */

#pragma once

#include <stdint.h>
#include <mesh/Packet.h>

#include "FilterConfig.h"

class DeadPairs {
public:
	static constexpr int SLOTS = FILTER_DEADPAIR_SLOTS;
	static constexpr uint8_t DEAD_AFTER = 8;              /* unanswered requests */
	static constexpr uint16_t SPAN_MIN = 120;             /* ... spread over at least this */
	static constexpr uint16_t HOLD_MIN = 60;              /* a dead pair: one probe per hold */
	static constexpr uint16_t TIMEOUT_MIN = 7 * 24 * 60;  /* forgotten when unheard this long */
	static constexpr uint16_t KEEP_DEAD_MIN = 6 * 60;     /* a dead pair outranks live ones this long */
	static constexpr uint8_t STREAK_MAX = 31;

	struct Slot {
		uint8_t  key[4];     /* REQ: source byte, then zeros; ANON_REQ: sender key prefix */
		uint8_t  dst;        /* target hash byte */
		uint8_t  flags;      /* F_* */
		uint8_t  streak;     /* forwarded requests since the last reply, at most STREAK_MAX */
		uint8_t  rate;       /* requests, halved every hour */
		uint16_t t_streak;   /* streak start */
		uint16_t t_fwd;      /* last forward */
		uint16_t t_use;      /* last heard */
	};
	enum : uint8_t { F_USED = 1, F_ANON = 2, F_DEAD = 4, F_SPAN = 8 };

	DeadPairs() { reset(); }

	/* Off, no pairs, counters zero, clock not started. */
	void reset();

	/* Forget every pair and zero the counters. */
	void clear();
	void resetCounters();

	bool isEnabled() const { return _enabled; }

	/* Pairs and counters are kept either way. */
	void setEnabled(bool on) { _enabled = on; }

	/* A flood REQ or ANON_REQ this node would relay: tracks its pair and returns true if it is refused.
	 * One addressed to this node (self_hash) is not tracked. Call once per distinct packet. Does
	 * nothing while off. */
	bool refusesRequest(const mesh::Packet *pkt, uint64_t now_ms, uint8_t self_hash);

	/* Any received packet: a RESPONSE, PATH or TXT_MSG revives the pairs it answers. Does nothing while
	 * off. */
	void noteReply(const mesh::Packet *pkt, uint64_t now_ms);

	/* Run the hourly upkeep due by now_ms. The hours count from the first call. */
	void advance(uint64_t now_ms);

	/* advance() for a table that was switched off until now: after TIMEOUT_MIN without an advance() every pair
	 * is forgotten at once and the hours start over. */
	void resume(uint64_t now_ms);

	int numUsed() const;
	int numDead() const;
	const Slot &slot(int i) const { return _slots[i]; }
	uint32_t refusedReq() const { return _refused_req; }
	uint32_t refusedAnon() const { return _refused_anon; }
	uint32_t probes() const { return _probes; }
	uint32_t timedOut() const { return _timed_out; }

private:
	void forgetAll();
	Slot *find(bool anon, const uint8_t key[4], uint8_t dst);
	Slot *allocate(uint16_t now);
	void hourly(uint16_t now);

	Slot     _slots[SLOTS];
	uint64_t _last_ms;        /* the last advance() */
	uint64_t _next_hour_ms;   /* the next hourly upkeep */
	uint32_t _refused_req;
	uint32_t _refused_anon;
	uint32_t _probes;
	uint32_t _timed_out;
	bool     _enabled;
	bool     _clock_started;
};
