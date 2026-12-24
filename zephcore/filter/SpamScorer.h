/*
 * SPDX-License-Identifier: MIT
 * SpamScorer - scores decrypted group text 0..100 by how it is sent: new names, sending rate, repeated lines.
 * Ported from the reference's examples/simple_repeater/SpamScorer.{h,cpp}.
 *
 * Every message feeds the history, whatever happens to it afterwards. The history is RAM only and has a
 * fixed size: names in two Bloom generations that rotate weekly; small set-associative tables of senders,
 * first hops, and lines, in which a new entry replaces the one of its set idle longest; and the last
 * convicted lines. Text is kept only as a 32-bit fingerprint. The cost of a message is bounded by its length.
 *
 * Pure logic: times are seconds of the caller's monotonic uptime. Main thread only.
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

class SpamScorer {
public:
	enum Mode : uint8_t { MODE_OFF = 0, MODE_SHADOW = 1, MODE_DROP = 2 };

	static constexpr uint8_t DEFAULT_THRESHOLD = 80;

	/* Warm-up: nothing is dropped until this long after switching on, or until WARMUP_NAMES names have
	 * been learned, whichever comes first. */
	static constexpr uint32_t WARMUP_S = 6 * 3600;
	static constexpr uint16_t WARMUP_NAMES = 128;

	/* Off, default threshold, no history, counters zero. */
	SpamScorer() { resetAll(); }
	void resetAll();

	/* Zero scored(), flagged(), and dropped(); mode, threshold, and history stay. */
	void resetCounters();

	/* A mode above MODE_DROP counts as MODE_OFF. Switching off forgets the history; switching on from
	 * off starts the warm-up at now_s. Between shadow and drop the history and the warm-up go on. */
	void setMode(uint8_t m, uint32_t now_s);
	uint8_t mode() const { return _mode; }

	/* Clamped to 1..100. */
	void setThreshold(uint8_t t);
	uint8_t threshold() const { return _threshold; }

	/* Observe one decrypted group text and return its score; counts it in scored(), and in flagged() when
	 * the score reaches the threshold, warming up or not. first_hop: first path byte of a flood, 0 without
	 * one. chash: the packet's channel hash byte. A missing sender or text has length 0 and may be NULL;
	 * neither needs a terminator. Does nothing and returns 0 while the mode is off. */
	uint8_t evaluate(uint32_t now_s, uint8_t first_hop, uint8_t chash, const char *sender, size_t sender_len,
			 const char *text, size_t text_len);

	/* True when the score evaluate() just returned says to drop: drop mode, warmed up, at the threshold. */
	bool shouldDrop(uint8_t score) const;

	/* The caller dropped the packet on shouldDrop(). */
	void noteDropped() { _dropped++; }

	/* Time left of the warm-up; WARMUP_S while the mode is off. 0 does not wait for the next message, which
	 * is what ends the warm-up. */
	uint32_t warmRemainingSeconds(uint32_t now_s) const;

	uint32_t scored() const { return _scored; }
	uint32_t flagged() const { return _flagged; }
	uint32_t dropped() const { return _dropped; }

private:
	static constexpr uint16_t BLOOM_BYTES = 1024;
	static constexpr uint8_t SENDER_SETS = 16;
	static constexpr uint8_t SENDER_WAYS = 3;
	static constexpr uint8_t HUB_SETS = 8;
	static constexpr uint8_t HUB_WAYS = 4;
	static constexpr uint8_t LINE_SETS = 16;
	static constexpr uint8_t LINE_WAYS = 2;
	static constexpr uint8_t CONVICTED_MAX = 32;

	/* In every table: key 0 marks an unused entry; tick and epoch are the low 16 and high 8 bits of the
	 * 4 s tick the entry was last written. Counts named *10 and *1h decay over 10 minutes and 1 hour. */
	struct Sender {
		uint16_t key;              /* name hash */
		uint16_t tick;
		uint32_t line;             /* fingerprint of the last message */
		uint16_t line_first_tick;  /* first copy of that line */
		uint16_t dense_first_tick; /* start of the 15 minute repeat window */
		uint8_t  msgs10;
		uint8_t  epoch;
		uint8_t  copies : 4;       /* of that line, in 6 h from the first */
		uint8_t  fast : 4;         /* copies sent within 20 s of the previous one */
		uint8_t  dense : 3;        /* copies in the 15 minute window */
		uint8_t  fresh : 1;        /* first heard after the warm-up */
	};

	struct Hub {
		uint16_t key;              /* first hop << 8 | channel hash; 0xFFFF for 0 */
		uint16_t tick;
		uint8_t  msgs10;
		uint8_t  new10;            /* messages from new names */
		uint8_t  random10;         /* messages from new names that look random */
		uint8_t  new1h;
		uint8_t  epoch;
	};

	struct Line {
		uint32_t key;              /* fingerprint of a sentence */
		uint16_t senders[3];       /* the first three distinct name hashes, 0 when fewer */
		uint16_t first_tick;       /* start of the line's 6 h window */
		uint16_t tick;
		uint8_t  distinct;         /* used senders[] */
		uint8_t  new_posts;        /* posts by new names */
		uint8_t  epoch;
	};

	struct Convicted {
		uint32_t line;
		uint32_t until_s;
	};

	struct History {
		uint8_t   bloom[2][BLOOM_BYTES];
		Sender    senders[SENDER_SETS * SENDER_WAYS];
		Hub       hubs[HUB_SETS * HUB_WAYS];
		Line      lines[LINE_SETS * LINE_WAYS];
		Convicted convicted[CONVICTED_MAX];
		uint32_t  warm_start_s;
		uint32_t  bloom_rotate_s;  /* when bloom_rotate_set */
		uint16_t  learned_names;
		uint8_t   bloom_cur;       /* generation new names are added to */
		uint8_t   convicted_next;  /* entry overwritten next */
		bool      bloom_rotate_set;
		bool      warm;            /* the warm-up is over */
	};

	void clearHistory();
	bool nameKnown(uint32_t hash, uint32_t now_s);
	void learnName(uint32_t hash);
	bool isConvicted(uint32_t line, uint32_t now_s) const;
	void convict(uint32_t line, uint32_t now_s);

	History  _h;
	uint32_t _scored;
	uint32_t _flagged;
	uint32_t _dropped;
	uint8_t  _mode;
	uint8_t  _threshold;
};
