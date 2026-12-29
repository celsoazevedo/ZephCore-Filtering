/*
 * SPDX-License-Identifier: MIT
 * DeadPairs against two others, over months of the same random traffic: a model of the documented rule on a 64-bit
 * clock, and ZephCore's own FwdFilter, which the rule comes from. Since ZephCore 1.19.2 that has two rules more, which
 * the reference does not and this filter leaves out: see "ZephCore's own filter" below.
 */

#include "test.h"

#include <algorithm>
#include <map>
#include <stdio.h>
#include <string.h>
#include <tuple>
#include <vector>

#include "DeadPairs.h"
#include "FwdFilter.h"
#include "packet_builder.h"

using namespace filter_test;

typedef DeadPairs D;
static const uint64_t MIN = 60000;
static const uint64_t HOUR = 60 * MIN;
static const uint64_t DAY = 24 * HOUR;
static const uint64_t WEEK = 7 * DAY;
static const uint8_t SELF = 0x42;

/* ---------------------------------------------------------------- traffic */

struct Pair {
	bool     anon;
	uint32_t key;   /* anon: four key bytes, most significant first; else the source byte in the top one */
	uint8_t  dst;
	uint8_t source() const { return (uint8_t)(key >> 24); }
};

struct Event {
	enum Kind { REQUEST, REPLY, OTHER } kind;
	uint64_t     ms;
	Pair         pair;   /* REQUEST: the pair; REPLY: the source and target it answers */
	mesh::Packet pkt;
};

/* A repeater's day: `regular` pairs that keep asking, whose targets come and go for days; `once` in 100 requests
 * from a pair picked at random; replies, some of them to nobody; packets that are none of the filter's business;
 * bursts, quiet nights, and now and then a silence of days or months, or of a week and minutes. */
class Traffic {
public:
	Traffic(uint32_t seed, uint64_t start_ms, int regular, int once) : _rng(seed), _now(start_ms), _once(once)
	{
		for (int i = 0; i < regular; i++) {
			Regular r;
			r.pair.anon = i % 3 == 0;
			/* few targets and few first bytes: replies answer several pairs at once */
			r.pair.dst = (uint8_t)(0x80 + i % 7);
			r.pair.key = r.pair.anon ? ((uint32_t)(0x10 + i % 11) << 24) | (uint32_t)i :
						   (uint32_t)(0x10 + i % 128) << 24;
			r.answers = below(2) == 0;
			_regular.push_back(r);
		}
	}

	uint32_t below(uint32_t n) { return (nextRandom(_rng) >> 8) % n; }

	Event next()
	{
		Event e;
		step();
		e.ms = _now;
		if (_pending) {   /* the answer to the last request */
			_pending = false;
			e.kind = Event::REPLY;
			e.pair = _asked;
			e.pkt = reply(e.pair);
			return e;
		}
		const uint32_t dice = below(100);
		if (dice < 4) {
			e.kind = Event::OTHER;
			e.pair = Pair();
			e.pkt = other();
			return e;
		}
		if (dice < 7) {
			e.kind = Event::REPLY;
			e.pair = _regular[below((uint32_t)_regular.size())].pair;
			e.pkt = reply(e.pair);
			return e;
		}
		e.kind = Event::REQUEST;
		if ((int)below(100) < _once) {
			e.pair.anon = below(2) == 0;
			e.pair.key = e.pair.anon ? below(1 << 24) << 8 : below(256) << 24;
			e.pair.dst = (uint8_t)(0x43 + below(180));
		} else {
			/* the first ones ask most */
			const uint32_t n = (uint32_t)_regular.size();
			Regular &r = _regular[std::min(std::min(below(n), below(n)), below(n))];
			if (below(300) == 0) r.answers = !r.answers;
			e.pair = r.pair;
			if (r.answers && below(10) != 0) {
				_pending = true;
				_asked = r.pair;
			}
		}
		Bytes p(e.pair.anon ? 1 + PUB_KEY_SIZE + 18 : 20, (uint8_t)below(256));
		p[0] = e.pair.dst;
		p[1] = e.pair.source();
		if (e.pair.anon) for (int i = 0; i < 4; i++) p[1 + i] = (uint8_t)(e.pair.key >> (24 - 8 * i));
		e.pkt = makePacket(below(2) ? ROUTE_TYPE_FLOOD : ROUTE_TYPE_TRANSPORT_FLOOD,
				   e.pair.anon ? PAYLOAD_TYPE_ANON_REQ : PAYLOAD_TYPE_REQ, p);
		return e;
	}

private:
	struct Regular {
		Pair pair;
		bool answers;
	};

	void step()
	{
		if (below(500) == 0) _mean_ms = below(8) == 0 ? 60 * MIN : below(2) == 0 ? (1 + below(12)) * MIN :
									   (5 + below(55)) * 1000;
		if (_pending) _now += below(20000);
		else if (below(4000) == 0) _now += (uint64_t)below(110 * 1440) * MIN + below(MIN);
		else if (below(1500) == 0) _now += (uint64_t)below(10 * 1440) * MIN + below(MIN);
		else if (below(4000) == 0) _now += WEEK + below(HOUR);
		else if (below(5) == 0) _now += below(3000);
		else _now += below(2 * _mean_ms);
	}

	mesh::Packet reply(const Pair &p)
	{
		static const uint8_t types[] = { PAYLOAD_TYPE_RESPONSE, PAYLOAD_TYPE_PATH, PAYLOAD_TYPE_TXT_MSG };
		return makePacket((uint8_t)below(4), types[below(3)], Bytes{ p.source(), p.dst, 1, 2, 3 });
	}

	/* Nothing here may be tracked: to this node, direct, cut short, or another type. */
	mesh::Packet other()
	{
		const Pair &p = _regular[below((uint32_t)_regular.size())].pair;
		const Bytes pay = { p.dst, p.source(), 1, 2 };
		switch (below(5)) {
		case 0:  return makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, Bytes{ SELF, p.source(), 1, 2 });
		case 1:  return makePacket(ROUTE_TYPE_DIRECT, PAYLOAD_TYPE_REQ, pay);
		case 2:  return makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ANON_REQ, pay);
		case 3:  return makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ACK, Bytes{ p.source(), p.dst, 1, 2 });
		default: return makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_RESPONSE, Bytes{ p.source() });
		}
	}

	uint32_t             _rng;
	uint64_t             _now;
	int                  _once;
	uint64_t             _mean_ms = 5 * MIN;
	std::vector<Regular> _regular;
	bool                 _pending = false;
	Pair                 _asked;
};

/* ---------------------------------------------------------------- the model */

/* The rule as documented, on 64-bit minutes, an hour at a time. */
class Model {
public:
	struct Entry {
		bool    used = false, dead = false, span = false;
		Pair    pair = Pair();
		int     streak = 0, rate = 0;
		int64_t streak_at = 0, fwd_at = 0, heard_at = 0;
	};

	bool     enabled = true;
	uint32_t refused_req = 0, refused_anon = 0, probes = 0, timed_out = 0;
	int64_t  oldest_read = 0;   /* the largest age any decision used, in minutes */
	std::vector<Entry> table = std::vector<Entry>(D::SLOTS);

	void advance(uint64_t ms)
	{
		if (!_started) {
			_started = true;
			_hour = ms + HOUR;
		}
		for (; _hour <= ms; _hour += HOUR) {
			for (Entry &e : table) {
				if (!e.used) continue;
				if (age((int64_t)(_hour / MIN), e.heard_at) >= 10080) {
					e = Entry();
					timed_out++;
					continue;
				}
				e.rate /= 2;
				if (e.streak > 0 && !e.span) e.span = age((int64_t)(_hour / MIN), e.streak_at) >= 120;
			}
		}
		_last = ms;
	}

	/* Switched on: a table that did nothing for a week is emptied, and its hours start over. */
	void resume(uint64_t ms)
	{
		if (_started && ms - _last >= WEEK) {
			for (Entry &e : table) {
				timed_out += e.used ? 1 : 0;
				e = Entry();
			}
			_started = false;
		}
		advance(ms);
	}

	bool request(const Pair &p, uint64_t ms)
	{
		if (!enabled) return false;
		advance(ms);
		const int64_t now = (int64_t)(ms / MIN);
		Entry *e = NULL;
		for (Entry &t : table) {
			if (t.used && t.pair.anon == p.anon && t.pair.key == p.key && t.pair.dst == p.dst) e = &t;
		}
		if (!e) {
			e = &*std::min_element(table.begin(), table.end(), [&](const Entry &a, const Entry &b) {
				return worth(a, now) < worth(b, now);   /* the first of equals */
			});
			*e = Entry();
			e->used = true;
			e->pair = p;
		}
		e->heard_at = now;
		e->rate = std::min(e->rate + 1, 255);
		if (e->streak > 0 && !e->span) e->span = age(now, e->streak_at) >= 120;
		if (e->streak >= 8 && e->span) {
			e->dead = true;
			if (age(now, e->fwd_at) < 60) {
				(p.anon ? refused_anon : refused_req)++;
				return true;
			}
			probes++;
		}
		e->fwd_at = now;
		if (e->streak == 0) e->streak_at = now;
		e->streak = std::min(e->streak + 1, 31);
		return false;
	}

	void reply(uint8_t to, uint8_t from, uint64_t ms)
	{
		if (!enabled) return;
		advance(ms);
		for (Entry &e : table) {
			if (!e.used || e.pair.source() != to || e.pair.dst != from) continue;
			e.dead = e.span = false;
			e.streak = 0;
			e.heard_at = (int64_t)(ms / MIN);
		}
	}

	void resetCounters() { refused_req = refused_anon = probes = timed_out = 0; }
	void clear()
	{
		table.assign(D::SLOTS, Entry());
		resetCounters();
	}

private:
	int64_t age(int64_t now, int64_t then)
	{
		CHECK(now >= then);
		oldest_read = std::max(oldest_read, now - then);
		return now - then;
	}

	/* What is worth least goes first. */
	std::tuple<bool, bool, int, int64_t> worth(const Entry &e, int64_t now)
	{
		if (!e.used) return std::make_tuple(false, false, 0, (int64_t)0);
		const int64_t unheard = age(now, e.heard_at);
		return std::make_tuple(true, e.dead && unheard < 360, e.streak + e.rate, -unheard);
	}

	bool     _started = false;
	uint64_t _hour = 0, _last = 0;
};

static void compareTables(const D &d, const Model &m)
{
	for (int i = 0; i < D::SLOTS; i++) {
		const D::Slot &s = d.slot(i);
		const Model::Entry &e = m.table[i];
		const uint8_t flags = (uint8_t)((e.used ? D::F_USED : 0) | (e.pair.anon ? D::F_ANON : 0) |
						(e.dead ? D::F_DEAD : 0) | (e.span ? D::F_SPAN : 0));
		CHECK(s.flags == flags);
		if (!e.used) continue;
		for (int k = 0; k < 4; k++) CHECK(s.key[k] == (uint8_t)(e.pair.key >> (24 - 8 * k)));
		CHECK(s.dst == e.pair.dst && s.streak == e.streak && s.rate == e.rate);
		CHECK(s.t_use == (uint16_t)e.heard_at && s.t_fwd == (uint16_t)e.fwd_at);
		CHECK(s.t_streak == (uint16_t)e.streak_at);
	}
}

static void compareCounts(const D &d, const Model &m)
{
	int used = 0, dead = 0;
	for (const Model::Entry &e : m.table) {
		used += e.used ? 1 : 0;
		dead += e.dead ? 1 : 0;
	}
	CHECK(d.numUsed() == used && d.numDead() == dead);
	CHECK(d.refusedReq() == m.refused_req && d.refusedAnon() == m.refused_anon);
	CHECK(d.probes() == m.probes && d.timedOut() == m.timed_out);
}

/* `events` packets from `start` on, some while the switch is off, with the console's commands in between. Returns
 * how many were refused. */
static uint32_t againstModel(uint32_t seed, uint64_t start, int regular, int once, int events)
{
	Traffic traffic(seed, start, regular, once);
	D d;
	d.setEnabled(true);
	Model m;
	uint32_t refused = 0;
	auto turn = [&](bool on, uint64_t ms) {
		m.enabled = on;
		d.setEnabled(on);
		if (!on) return;
		m.resume(ms);
		d.resume(ms);
	};
	for (int i = 0; i < events; i++) {
		const Event e = traffic.next();
		switch (traffic.below(8000)) {
		case 0: case 1: case 2:
			turn(!m.enabled, e.ms);
			break;
		case 3:
			if (traffic.below(8) == 0) {
				m.clear();
				d.clear();
			}
			break;
		case 4:
			m.resetCounters();
			d.resetCounters();
			break;
		case 5: case 6: case 7: case 8:   /* the status command */
			if (m.enabled) {
				m.advance(e.ms);
				d.advance(e.ms);
			}
			break;
		default:
			break;
		}
		if (i % 5000 == 0 && !m.enabled) {   /* never off for the rest of the run */
			turn(true, e.ms);
		}

		/* every packet is offered to both hooks, as the repeater does */
		if (e.kind == Event::REPLY) m.reply(e.pair.source(), e.pair.dst, e.ms);
		d.noteReply(&e.pkt, e.ms);
		const bool want = e.kind == Event::REQUEST && m.request(e.pair, e.ms);
		const bool got = d.refusesRequest(&e.pkt, e.ms, SELF);
		if (got != want) {
			fprintf(stderr, "seed %u, packet %d at %llu ms: %srefused\n", (unsigned)seed, i,
				(unsigned long long)e.ms, got ? "" : "not ");
		}
		CHECK(got == want);
		refused += got ? 1 : 0;
		if (i % 8 == 0) compareTables(d, m);
		if (i % 8 == 0) compareCounts(d, m);
	}
	compareTables(d, m);
	compareCounts(d, m);
	/* no age a decision reads comes near the 65536 minutes the slots can tell apart */
	CHECK(m.oldest_read < 10080 + 120);
	return refused;
}

TEST(modelSmall, "FILT-DEADPAIR-040", "Months of random traffic agree with a 64-bit model of the rule: a table with room")
{
	for (uint32_t seed = 1; seed <= 10; seed++) {
		CHECK(againstModel(seed, seed % 2 ? 0 : (1ull << 32) - 3 * DAY, std::min(30, D::SLOTS), 0, 20000) > 0);
	}
}

TEST(modelFull, "FILT-DEADPAIR-041", "Months of random traffic agree with a 64-bit model of the rule: a table that overflows all the time")
{
	/* from a few newcomers a day to nothing else, and more regular pairs than slots */
	uint32_t refused = 0;
	refused += againstModel(11, 0, 60, 10, 20000);
	refused += againstModel(12, 65536 * MIN - DAY, 30, 40, 20000);
	refused += againstModel(13, (1ull << 40), 2 * D::SLOTS, 5, 20000);
	refused += againstModel(14, 12345, 5, 90, 20000);
	refused += againstModel(15, 3 * 65536 * MIN - 30 * MIN, D::SLOTS + 1, 0, 20000);
	CHECK(D::SLOTS == 1 || refused > 0);   /* one slot: every new pair takes it */
}

/* ---------------------------------------------------------------- ZephCore's own filter */

/* FwdFilter's two further rules, both kept out of the comparison:
 * - The sweeper rule, for one requester asking many targets, is switched off: onRequest(..., sweep = false).
 * - A pair that was once answered (F_ANSWERED) dies only after 7 days without a reply, not 2 h. forgetAnswers() takes
 *   the flag off after every reply, which leaves such a pair to the 2 h of any other. The runs without replies need
 *   none of that and compare FwdFilter as it is.
 * FILT-DEADPAIR-053 shows what each of the two changes. */

static_assert(D::F_USED == FwdFilter::F_USED && D::F_ANON == FwdFilter::F_ANON && D::F_DEAD == FwdFilter::F_DEAD,
	      "the flags compared as they are; F_SPAN has another bit");
static_assert(D::DEAD_AFTER == FwdFilter::DEAD_AFTER && D::SPAN_MIN == FwdFilter::SPAN_MIN &&
	      D::HOLD_MIN == FwdFilter::HOLD_MIN && D::TIMEOUT_MIN == FwdFilter::TIMEOUT_MIN &&
	      D::KEEP_DEAD_MIN == FwdFilter::KEEP_DEAD_MIN && D::STREAK_MAX == FwdFilter::STREAK_MAX,
	      "the same numbers");

static uint16_t minuteOf(uint64_t ms)
{
	return (uint16_t)(ms / MIN);
}

static bool upstreamRefuses(FwdFilter &f, const mesh::Packet &p, uint64_t ms)
{
	return f.onRequest(&p, minuteOf(ms), true, SELF, false);
}

static void forgetAnswers(FwdFilter &f)
{
	for (int i = 0; i < FwdFilter::SLOTS; i++) {
		const_cast<FwdFilter::Slot &>(f.slot(i)).flags &= (uint8_t)~FwdFilter::F_ANSWERED;
	}
}

static void compareSlots(const D &d, const FwdFilter &f)
{
	for (int i = 0; i < std::min(D::SLOTS, FwdFilter::SLOTS); i++) {
		const D::Slot &a = d.slot(i);
		const FwdFilter::Slot &b = f.slot(i);
		CHECK(!(b.flags & FwdFilter::F_ANSWERED));
		const uint8_t flags = (uint8_t)((b.flags & (D::F_USED | D::F_ANON | D::F_DEAD)) |
						(b.flags & FwdFilter::F_SPAN ? D::F_SPAN : 0));
		CHECK(a.flags == flags && memcmp(a.key, b.key, 4) == 0 && a.dst == b.dst);
		CHECK(a.streak == b.streak && a.rate == b.rate);
		CHECK(a.t_streak == b.t_streak && a.t_fwd == b.t_fwd && a.t_use == b.t_use);
	}
}

static void compareCounts(const D &d, const FwdFilter &f)
{
	CHECK(d.numUsed() == f.numUsed() && d.numDead() == f.numDead());
	CHECK(d.refusedReq() == f.refusedReq() && d.refusedAnon() == f.refusedAnon());
	CHECK(d.probes() == f.probes() && d.timedOut() == f.timedOut());
	CHECK(f.refusedSweep() == 0);
}

/* The same packets through DeadPairs and FwdFilter, whose hourly() the harness calls as RepeaterMesh's
 * filterTick() does; without `replies` those are left out of the traffic, and FwdFilter is not touched. Returns how
 * many packets found a pair unheard for a week and not yet forgotten. */
static int againstUpstream(uint32_t seed, uint64_t start, int regular, int once, int events, bool replies)
{
	Traffic traffic(seed, start, regular, once);
	D d;
	d.setEnabled(true);
	FwdFilter f;
	uint64_t tick = 0;
	bool started = false;
	uint32_t refused = 0;
	int overdue = 0;
	for (int i = 0; i < events; i++) {
		const Event e = traffic.next();
		if (e.kind == Event::REPLY && !replies) continue;
		if (e.kind != Event::OTHER) {
			/* The hours of both count from the first packet here. */
			if (!started) tick = e.ms + HOUR;
			for (; tick <= e.ms; tick += HOUR) f.hourly(minuteOf(tick));
			started = true;
			for (int k = 0; k < FwdFilter::SLOTS; k++) {
				const FwdFilter::Slot &s = f.slot(k);
				if ((s.flags & FwdFilter::F_USED) && (uint16_t)(minuteOf(e.ms) - s.t_use) >= 10080) {
					overdue++;
					break;
				}
			}
		}
		f.noteReply(&e.pkt, minuteOf(e.ms));
		if (replies) forgetAnswers(f);
		d.noteReply(&e.pkt, e.ms);
		const bool want = upstreamRefuses(f, e.pkt, e.ms);
		const bool got = d.refusesRequest(&e.pkt, e.ms, SELF);
		if (got != want) {
			fprintf(stderr, "seed %u, packet %d at %llu ms: %srefused, FwdFilter differs\n", (unsigned)seed, i,
				(unsigned long long)e.ms, got ? "" : "not ");
		}
		CHECK(got == want);
		refused += got ? 1 : 0;
		if (i % 8 == 0) {
			compareSlots(d, f);
			compareCounts(d, f);
		}
	}
	compareSlots(d, f);
	compareCounts(d, f);
	CHECK(refused > 0 && d.timedOut() > 0);
	return overdue;
}

TEST(upstreamRoom, "FILT-DEADPAIR-050", "The same decisions, slots, and counters as ZephCore's own filter, less its two further rules, over months: a table with room")
{
	int overdue = 0;
	for (uint32_t seed = 101; seed <= 120; seed++) {
		overdue += againstUpstream(seed, seed % 2 ? 0 : 65536 * MIN - DAY, std::min(D::SLOTS, 40), 0, 15000, true);
	}
	for (uint32_t seed = 121; seed <= 126; seed++) {
		againstUpstream(seed, seed % 2 ? 0 : 65536 * MIN - DAY, std::min(D::SLOTS, 40), 0, 15000, false);
	}
	CHECK(overdue > 0);   /* the hour between the 7 days and the upkeep did occur */
}

TEST(upstreamFull, "FILT-DEADPAIR-051", "The same decisions, slots, and counters as ZephCore's own filter, less its two further rules, over months: a table that overflows")
{
	if (D::SLOTS != FwdFilter::SLOTS) {
		fprintf(stderr, "note: ZephCore's table has %d slots, this build %d: what each evicts is not compared\n",
			FwdFilter::SLOTS, D::SLOTS);
		return;
	}
	againstUpstream(31, 0, 60, 10, 20000, true);
	againstUpstream(32, (1ull << 32) - 5 * DAY, 30, 40, 20000, true);
	againstUpstream(33, 2 * 65536 * MIN - HOUR, 256, 5, 20000, true);
	againstUpstream(34, 777, 5, 90, 20000, true);
	againstUpstream(35, 1ull << 40, 129, 0, 20000, true);
	againstUpstream(36, 0, 60, 10, 20000, false);
	againstUpstream(37, 777, 5, 90, 20000, false);
}

/* With room for every pair, the phase of FwdFilter's hours is seen only in the rates and in the last hour before a
 * pair is forgotten, which this traffic leaves out. */
static void anyPhase(uint32_t seed, int events)
{
	const int regular = std::min(std::min(D::SLOTS, FwdFilter::SLOTS), 60);
	Traffic traffic(seed, seed * DAY, regular, 0);
	D d;
	d.setEnabled(true);
	FwdFilter f;
	uint64_t tick = seed * DAY - traffic.below(HOUR);
	std::map<std::tuple<bool, uint32_t, uint8_t>, uint64_t> heard;   /* pair -> last heard, ms */
	uint32_t refused = 0, forgotten = 0, skipped = 0;
	for (int i = 0; i < events; i++) {
		const Event e = traffic.next();
		bool last_hour = false;
		for (const auto &h : heard) {
			const bool hit = e.kind == Event::REQUEST ?
				h.first == std::make_tuple(e.pair.anon, e.pair.key, e.pair.dst) :
				e.kind == Event::REPLY && (std::get<1>(h.first) >> 24) == e.pair.source() &&
				std::get<2>(h.first) == e.pair.dst;
			const uint64_t unheard = e.ms - h.second;
			if (hit && unheard >= WEEK - MIN && unheard < WEEK + HOUR + 2 * MIN) last_hour = true;
			if (hit && unheard >= WEEK + HOUR + 2 * MIN) forgotten++;
		}
		if (last_hour) {
			skipped++;
			continue;
		}
		/* the firmware sets the next hour when the loop gets round to this one, a little late */
		while (tick <= e.ms) {
			const uint64_t late = traffic.below(50);
			f.hourly(minuteOf(tick + late));
			tick += late + HOUR;
		}
		f.noteReply(&e.pkt, minuteOf(e.ms));
		forgetAnswers(f);
		d.noteReply(&e.pkt, e.ms);
		const bool want = upstreamRefuses(f, e.pkt, e.ms);
		CHECK(d.refusesRequest(&e.pkt, e.ms, SELF) == want);
		refused += want ? 1 : 0;
		CHECK(d.refusedReq() == f.refusedReq() && d.refusedAnon() == f.refusedAnon() && d.probes() == f.probes());

		for (auto &h : heard) {
			if (e.kind == Event::REPLY && (std::get<1>(h.first) >> 24) == e.pair.source() &&
			    std::get<2>(h.first) == e.pair.dst) {
				h.second = e.ms;
			}
		}
		if (e.kind == Event::REQUEST) heard[std::make_tuple(e.pair.anon, e.pair.key, e.pair.dst)] = e.ms;
	}
	CHECK(refused > 0 && forgotten > 0 && skipped < (uint32_t)events / 20);
}

TEST(upstreamPhase, "FILT-DEADPAIR-052", "The hour ZephCore's filter happens to tick at changes no decision, less its two further rules, and short of a full table and a pair's last hour")
{
	for (uint32_t seed = 41; seed <= 50; seed++) anyPhase(seed, 10000);
}

TEST(upstreamFurtherRules, "FILT-DEADPAIR-053", "What the comparison leaves out of ZephCore's own filter: its 7 days for a pair that was once answered, and its sweeper rule")
{
	const auto request = [](uint8_t dst) {
		return makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, Bytes{ dst, 0xB1, 1, 2 });
	};

	/* Answered at minute 0, then asked every 30 minutes: dead at the ninth request, or after 7 days from the first. */
	const mesh::Packet ask = request(0x80);
	const mesh::Packet reply = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_RESPONSE, Bytes{ 0xB1, 0x80, 1, 2 });
	D d;
	d.setEnabled(true);
	FwdFilter as_is, compared;
	uint64_t d_first = 0, as_is_first = 0, compared_first = 0;
	for (uint64_t t = 0; t <= 8 * DAY; t += 30 * MIN) {
		if (t % HOUR == 0) {
			as_is.hourly(minuteOf(t));
			compared.hourly(minuteOf(t));
		}
		if (d.refusesRequest(&ask, t, SELF) && !d_first) d_first = t;
		if (upstreamRefuses(as_is, ask, t) && !as_is_first) as_is_first = t;
		if (upstreamRefuses(compared, ask, t) && !compared_first) compared_first = t;
		if (t == 0) {
			d.noteReply(&reply, t);
			as_is.noteReply(&reply, minuteOf(t));
			compared.noteReply(&reply, minuteOf(t));
			forgetAnswers(compared);
		}
	}
	CHECK(d_first == 270 * MIN && compared_first == d_first);
	CHECK(as_is_first == 30 * MIN + WEEK);

	/* One requester, another target every 10 minutes, no answer: a sweeper from the seventeenth on. */
	D e;
	e.setEnabled(true);
	FwdFilter with, without;
	int swept = 0;
	for (int i = 0; i < 20; i++) {
		const uint64_t t = i * 10 * MIN;
		const mesh::Packet p = request((uint8_t)(0x80 + i));
		const bool refused = with.onRequest(&p, minuteOf(t), true, SELF, true);
		CHECK(refused == (i >= 16));
		swept += refused;
		CHECK(!upstreamRefuses(without, p, t) && !e.refusesRequest(&p, t, SELF));
	}
	CHECK(with.refusedSweep() == (uint32_t)swept && without.refusedSweep() == 0);
}
