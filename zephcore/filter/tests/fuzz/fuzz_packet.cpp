/*
 * SPDX-License-Identifier: MIT
 * Fuzz target: the packet path. PacketFilter::noteRxRssi(), noteReply(), checkPacket(), refusesRequest(),
 * onForwardAllowed(), checkContent(), and searchChannelsByHash(), on wire bytes parsed by Packet::readFrom() and
 * rules from the input.
 *
 * Input: the starting state (fuzz_common.h buildState()), the clock's start in seconds (u32), then
 * operations until the input ends; see run() for each one's bytes. Every operation runs on two copies of the
 * filter whose packet slots differ only in the bytes past the parsed path and payload: both must give the same
 * answers and keep the same state.
 * Checks after each operation: verdicts are ALLOW, DROP or FORWARD; with the rules off none of them decides or counts
 * a hit, and with the window and the scorer off too everything passes and nothing is counted; a content verdict is
 * what checkPacket() then returns for the same reception, and it never
 * reaches the next packet received into the same slot; an advert admitted for relay is dropped when it comes
 * back within its window, whether the rules are on or not, unless its time slice took no more origins; only a flood request to another node is refused as a dead pair's, never one whose
 * target has just answered, and a dead pair gets one request through per hold; asking for the tables earlier
 * than needed changes nothing; the channels offered for a hash are distinct stored keys with that hash, and all
 * of them when a rule or the scorer could use the content; the state invariants hold; a load of the saved state
 * reproduces it.
 */

#include "fuzz_common.h"

namespace {

struct Twin {
	PacketFilter f;
	mesh::Packet pkt;   /* the slot every received packet is parsed into, as the packet pool reuses one */
};

Twin ta, tb;
Twin tf;           /* a copy that receives the same packet into a slot of its own */
const uint8_t SELF_HASH = 0xEE;
fuzz::Regions regions;
uint64_t now_ms;
bool have_pkt;
bool refused_idle;   /* fuzz::checkState() */

struct Counters {
	uint32_t lim, abort, pairs, scored;
	uint64_t saved, eval;
	std::vector<uint32_t> hits;

	explicit Counters(const PacketFilter &f)
		: lim(f.limiterDrops()), abort(f.budgetAborts()), pairs(0), scored(0), saved(f.airSavedMs()),
		  eval(f.airEvaluatedMs())
	{
		const DeadPairs &dp = f.*get(fuzz::DeadPairsOf());
		pairs = (uint32_t)dp.numUsed() + dp.refusedReq() + dp.refusedAnon() + dp.probes();
#if FILTER_SPAM
		scored = f.spam().scored();
#endif
		for (int i = 0; i < f.numRules(); i++) hits.push_back(f.ruleStats(i).hits);
	}

	bool operator==(const Counters &o) const
	{
		return lim == o.lim && abort == o.abort && pairs == o.pairs && scored == o.scored && saved == o.saved &&
		       eval == o.eval && hits == o.hits;
	}
};

/* Advance the clock: u16 steps of 1 ms, 1 s, 1 min or 1 h, by the top two bits of `sel`. */
void advance(fuzz::Input &in)
{
	static const uint64_t unit[4] = { 1, 1000, 60000, 3600000 };
	const uint8_t sel = in.u8();
	now_ms += (uint64_t)in.u16() * unit[sel >> 6];
}

/* NULL, "unscoped", one of the region names, or a string from the input. */
const char *region(fuzz::Input &in, std::string &scratch)
{
	const uint8_t s = in.u8();
	switch (s & 3) {
	case 0:
		return NULL;
	case 1:
		return "unscoped";
	case 2:
		return regions.names[(s >> 2) % regions.names.size()].c_str();
	default: {
		const std::vector<uint8_t> b = in.blob();
		scratch.assign(b.begin(), b.end());
		return scratch.c_str();
	}
	}
}

/* Parse the same wire bytes into both slots: zeros past the parsed bytes in one, 0xFF in the other. A
 * flood advert shorter than public key, timestamp and signature is refused, as Mesh::onRecvPacket()
 * refuses it before any forwarding check: the advert limiter hashes the public key unchecked. */
bool parse(const std::vector<uint8_t> &wire, int8_t snr)
{
	memset((void *)&ta.pkt, 0x00, sizeof(ta.pkt));
	memset((void *)&tb.pkt, 0xFF, sizeof(tb.pkt));
	const uint8_t n = (uint8_t)(wire.size() > 255 ? 255 : wire.size());
	bool oka = n > 0 && ta.pkt.readFrom(wire.data(), n);
	const bool okb = n > 0 && tb.pkt.readFrom(wire.data(), n);
	FUZZ_CHECK(oka == okb);
	if (oka && ta.pkt.getPayloadType() == PAYLOAD_TYPE_ADVERT && ta.pkt.isRouteFlood() &&
	    ta.pkt.payload_len < PUB_KEY_SIZE + 4 + SIGNATURE_SIZE) {
		oka = false;
	}
	have_pkt = oka;
	if (!oka) return false;
	ta.pkt._snr = tb.pkt._snr = snr;
	return true;
}

/* Stored keys with this hash, aliases of one key counted once. */
int distinctKeys(const PacketFilter &f, uint8_t hash)
{
	int n = 0;
	for (int i = 0; i < f.numChannels(); i++) {
		if (f.channel(i).hash != hash) continue;
		bool dup = false;
		for (int j = 0; j < i; j++) {
			if (f.channel(j).hash == hash &&
			    memcmp(f.channel(j).secret, f.channel(i).secret, FILTER_CHAN_SECRET_LEN) == 0) {
				dup = true;
			}
		}
		if (!dup) n++;
	}
	return n;
}

/* Whether checkContent() could do anything with a decrypted packet. */
bool contentMatters(const PacketFilter &f)
{
	if (FILTER_SPAM && f.spamMode() != SpamScorer::MODE_OFF) return true;
	if (!f.isEnabled()) return false;
	for (int i = 0; i < f.numRules(); i++) {
		const FilterRule &r = f.rule(i);
		if (r.enabled && (r.type_mask == 0 || (r.type_mask & (FILTER_TYPE_GRP_TXT | FILTER_TYPE_GRP_DATA)))) {
			return true;
		}
	}
	return false;
}

/* What a check with the rules off may have done: no rule decided, and nothing happened at all where nothing works. */
void checkRulesOff(const PacketFilter &f, const Counters &before, uint8_t verdict, bool nothing_works)
{
	FUZZ_CHECK(verdict != FILTER_ACT_FORWARD);
	const Counters now(f);
	FUZZ_CHECK(now.hits == before.hits && now.abort == before.abort);
	if (nothing_works) FUZZ_CHECK(verdict == FILTER_ACT_ALLOW && now == before);
}

/* RepeaterMesh::packetFilterReceives(), for the packet in both slots. */
void receiveBoth(float rssi)
{
	for (Twin *t : { &ta, &tb }) {
		t->f.noteRxRssi(&t->pkt, rssi);
		t->f.noteReply(&t->pkt, now_ms);
		t->f.clearContentVerdict();
	}
}

uint8_t checkBoth(uint64_t t, const char *rgn, uint32_t air);

/* A reception that reaches the forwarding check without being decrypted. The same packet received into another
 * slot, where no stashed verdict can apply, must get the same verdict and leave the same state. */
uint8_t receiveAndCheck(float rssi, const char *rgn, uint32_t air)
{
	tf.f = ta.f;
	tf.pkt = ta.pkt;
	tf.f.noteRxRssi(&tf.pkt, rssi);
	tf.f.noteReply(&tf.pkt, now_ms);
	const uint8_t want = tf.f.checkPacket(&tf.pkt, now_ms, rgn, air);
	receiveBoth(rssi);
	const uint8_t v = checkBoth(now_ms, rgn, air);
	FUZZ_CHECK(v == want);
	FUZZ_CHECK(fuzz::fingerprint(tf.f) == fuzz::fingerprint(ta.f));
	return v;
}

/* RepeaterMesh::packetFilterCommits(): the filter's last word on a packet it did not drop, true when it relays. */
bool commitBoth(uint32_t air)
{
	const mesh::Packet &p = ta.pkt;
	const Counters c0(ta.f);
	const bool ra = ta.f.refusesRequest(&ta.pkt, now_ms, SELF_HASH, air);
	const bool rb = tb.f.refusesRequest(&tb.pkt, now_ms, SELF_HASH, air);
	FUZZ_CHECK(ra == rb);
	if (!ta.f.deadPairEnabled()) FUZZ_CHECK(!ra && Counters(ta.f) == c0);
	if (ra) {
		if (fuzz::idle(ta.f)) refused_idle = true;
		const uint8_t type = p.getPayloadType();
		FUZZ_CHECK(p.isRouteFlood() && (type == PAYLOAD_TYPE_REQ || type == PAYLOAD_TYPE_ANON_REQ));
		FUZZ_CHECK(p.payload[0] != SELF_HASH);
		FUZZ_CHECK(ta.f.airSavedMs() == c0.saved + air);
		return false;
	}
	ta.f.onForwardAllowed(&ta.pkt, now_ms);
	tb.f.onForwardAllowed(&tb.pkt, now_ms);
	return true;
}

uint8_t checkBoth(uint64_t t, const char *rgn, uint32_t air)
{
	const Counters c0(ta.f);
	const uint8_t va = ta.f.checkPacket(&ta.pkt, t, rgn, air);
	const uint8_t vb = tb.f.checkPacket(&tb.pkt, t, rgn, air);
	FUZZ_CHECK(va == vb);
	FUZZ_CHECK(va == FILTER_ACT_ALLOW || va == FILTER_ACT_DROP || va == FILTER_ACT_FORWARD);
	if (!ta.f.isEnabled()) checkRulesOff(ta.f, c0, va, fuzz::idle(ta.f));
	return va;
}

void run(fuzz::Input &in)
{
	const uint8_t op = in.u8();
	std::string scratch;

	switch (op & 15) {
	case 0: {
		/* a received packet: wire (blob), snr, rssi (i8, only with op bit 7, else -80), region, time, airtime
		 * (u16); relayed when op bit 4 is set and the filter did not drop it */
		const std::vector<uint8_t> wire = in.blob();
		const int8_t snr = (int8_t)in.u8();
		const float rssi = (op & 0x80) ? (float)(int8_t)in.u8() : -80.0f;
		const char *rgn = region(in, scratch);
		advance(in);
		const uint32_t air = in.u16();
		if (!parse(wire, snr)) break;
		const uint8_t v = receiveAndCheck(rssi, rgn, air);
		if (v != FILTER_ACT_DROP && (op & 0x10)) commitBoth(air);
		break;
	}
	case 1: {
		/* a decrypted group packet: wire, snr, rssi (as above), region, time, airtime, type (u8; the packet's
		 * own unless op bit 4), channel (u8: a stored channel's key, else 32 bytes follow), decrypted data
		 * (blob). Then the forwarding check on the same packet, unless the content dropped it (op bit 5
		 * asks anyway); with op bit 6, instead, a packet that differs in one payload byte is received into
		 * the same slot. */
		const std::vector<uint8_t> wire = in.blob();
		const int8_t snr = (int8_t)in.u8();
		const float rssi = (op & 0x80) ? (float)(int8_t)in.u8() : -80.0f;
		const char *rgn = region(in, scratch);
		advance(in);
		const uint32_t air = in.u16();
		const uint8_t type_in = in.u8();
		const uint8_t sel = in.u8();
		mesh::GroupChannel ch;
		memset(&ch, 0, sizeof(ch));
		if (sel < ta.f.numChannels()) {
			ch.hash[0] = ta.f.channel(sel).hash;
			memcpy(ch.secret, ta.f.channel(sel).secret, sizeof(ch.secret));
		} else {
			const std::vector<uint8_t> s = in.bytes(sizeof(ch.secret));
			if (!s.empty()) memcpy(ch.secret, s.data(), s.size());
			ch.hash[0] = sel;
		}
		const std::vector<uint8_t> plain = in.blob();
		if (!parse(wire, snr)) break;
		const uint8_t type = (op & 0x10) ? (uint8_t)(type_in & 0x0f) : ta.pkt.getPayloadType();

		receiveBoth(rssi);
		const Counters c0(ta.f);
		fuzz::ExactBuf da(plain), db(plain);
		const uint8_t ca = ta.f.checkContent(&ta.pkt, type, ch, da.data(), da.size(), now_ms, rgn, air);
		const uint8_t cb = tb.f.checkContent(&tb.pkt, type, ch, db.data(), db.size(), now_ms, rgn, air);
		FUZZ_CHECK(ca == cb);
		FUZZ_CHECK(ca == FILTER_ACT_ALLOW || ca == FILTER_ACT_DROP || ca == FILTER_ACT_FORWARD);
		if (!ta.f.isEnabled()) checkRulesOff(ta.f, c0, ca, !contentMatters(ta.f));
		if (ca == FILTER_ACT_DROP && !(op & 0x20)) break;

		const bool stashed = (type == PAYLOAD_TYPE_GRP_TXT || type == PAYLOAD_TYPE_GRP_DATA) && contentMatters(ta.f);
		if (op & 0x40) {
			const size_t i = in.u8() % ta.pkt.payload_len;
			ta.pkt.payload[i] ^= 0x01;
			tb.pkt.payload[i] ^= 0x01;
			receiveAndCheck(rssi, rgn, air);
		} else {
			const uint8_t k = checkBoth(now_ms, rgn, air);
			if (stashed) FUZZ_CHECK(k == ca);
		}
		break;
	}
	case 2: {
		/* the last packet admitted for relay, then heard again at the same time */
		if (!have_pkt) break;
		receiveBoth(-80.0f);
		ta.f.onForwardAllowed(&ta.pkt, now_ms);
		tb.f.onForwardAllowed(&tb.pkt, now_ms);
		ta.f.clearContentVerdict();
		tb.f.clearContentVerdict();
		const uint8_t v = checkBoth(now_ms, NULL, 0);
		if (ta.f.advertRatelimit() > 0 && !fuzz::advertSliceFull(ta.f) &&
		    ta.pkt.getPayloadType() == PAYLOAD_TYPE_ADVERT && ta.pkt.isRouteFlood()) {
			FUZZ_CHECK(v == FILTER_ACT_DROP);
		}
		break;
	}
	case 3: {
		/* channel candidates: hash (u8), most matches (u8, mod 6) */
		const uint8_t hash = in.u8();
		const int max = in.u8() % 6;
		std::vector<mesh::GroupChannel> da((size_t)(max ? max : 1)), db((size_t)(max ? max : 1));
		const int na = ta.f.searchChannelsByHash(&hash, da.data(), max);
		const int nb = tb.f.searchChannelsByHash(&hash, db.data(), max);
		FUZZ_CHECK(na == nb);
		const int want = distinctKeys(ta.f, hash);
		FUZZ_CHECK(na == (!contentMatters(ta.f) ? 0 : want < max ? want : max));
		for (int i = 0; i < na; i++) {
			FUZZ_CHECK(da[(size_t)i].hash[0] == hash);
			bool stored = false;
			for (int c = 0; c < ta.f.numChannels(); c++) {
				if (ta.f.channel(c).hash == hash &&
				    memcmp(ta.f.channel(c).secret, da[(size_t)i].secret, FILTER_CHAN_SECRET_LEN) == 0) {
					stored = true;
				}
			}
			FUZZ_CHECK(stored);
			for (int j = 0; j < i; j++) {
				const uint8_t *a = da[(size_t)j].secret, *b = da[(size_t)i].secret;
				FUZZ_CHECK(memcmp(a, b, FILTER_CHAN_SECRET_LEN) != 0);
			}
		}
		break;
	}
	case 4:
		/* the rules on or off (op bit 4), or every rule on (bit 5) */
		for (PacketFilter *f : { &ta.f, &tb.f }) {
			if (op & 0x20) f->enableAll();
			else f->setEnabled((op & 0x10) != 0);
		}
		if (op & 0x20) {
			FUZZ_CHECK(ta.f.isEnabled() && ta.f.isDirty());
			for (int i = 0; i < ta.f.numRules(); i++) FUZZ_CHECK(ta.f.rule(i).enabled);
		}
		break;
	case 5:
		if (op & 0x10) {
			const int cache = ta.f.advertCacheCount(now_ms);
			ta.f.resetStats();
			tb.f.resetStats();
			tb.f.advertCacheCount(now_ms);
			FUZZ_CHECK(ta.f.limiterDrops() == 0 && ta.f.budgetAborts() == 0);
			FUZZ_CHECK(ta.f.airSavedMs() == 0 && ta.f.airEvaluatedMs() == 0);
			FUZZ_CHECK(ta.f.advertCacheCount(now_ms) == cache);
		}
		if (op & 0x20) {
			ta.f.clearAdvertCache();
			tb.f.clearAdvertCache();
			FUZZ_CHECK(ta.f.advertCacheCount(now_ms) == 0 && tb.f.advertCacheCount(now_ms) == 0);
		}
		if (op & 0x40) {
			ta.f.clearContentVerdict();
			tb.f.clearContentVerdict();
		}
		break;
	case 6: {
		/* a console command (blob) */
		const std::vector<uint8_t> b = in.blob();
		const std::string cmd(std::string(b.begin(), b.end()).c_str());
		FUZZ_CHECK(fuzz::runCli(ta.f, regions, cmd, now_ms) == fuzz::runCli(tb.f, regions, cmd, now_ms));
		break;
	}
	case 8: {
		/* one request heard again and again: wire (blob), times (u8, mod 40), minutes between (u8), airtime
		 * (u16). With op bit 4 its target then answers, and the next one passes. */
		const std::vector<uint8_t> wire = in.blob();
		const int times = in.u8() % 40;
		const uint64_t step = (uint64_t)in.u8() * 60000u;
		const uint32_t air = in.u16();
		uint64_t passed_ms = 0;
		bool dead = false;
		for (int i = 0; i < times; i++) {
			now_ms += step;
			if (!parse(wire, 0)) break;
			if (receiveAndCheck(-80.0f, "unscoped", air) == FILTER_ACT_DROP) break;
			if (commitBoth(air)) {
				/* after a refusal, the next one through is a hold after the last one through */
				if (dead) FUZZ_CHECK(now_ms / 60000 - passed_ms / 60000 >= DeadPairs::HOLD_MIN);
				passed_ms = now_ms;
			} else {
				dead = true;
			}
		}
		if (!(op & 0x10) || !have_pkt || ta.pkt.payload_len < 2) break;
		const uint8_t requester = ta.pkt.payload[1], target = ta.pkt.payload[0];
		const uint8_t reply[4] = { (PAYLOAD_TYPE_RESPONSE << PH_TYPE_SHIFT) | ROUTE_TYPE_DIRECT, 0, requester,
					   target };
		if (!parse(std::vector<uint8_t>(reply, reply + sizeof(reply)), 0)) break;
		receiveBoth(-80.0f);
		if (!parse(wire, 0)) break;
		if (receiveAndCheck(-80.0f, "unscoped", air) != FILTER_ACT_DROP) FUZZ_CHECK(commitBoth(air));
		break;
	}
	case 9: {
		/* the switches: dead pairs (op bits 4-5: off, on, forget all, both), the scorer's mode (u8, mod 3)
		 * with op bit 6, its threshold (u8) with op bit 7 */
		const int pairs = (op >> 4) & 3;
		const uint8_t mode = (op & 0x40) ? in.u8() % 3 : 0;
		const uint8_t threshold = (op & 0x80) ? (uint8_t)(1 + in.u8() % 100) : 0;
		for (PacketFilter *f : { &ta.f, &tb.f }) {
			f->deadPairs(now_ms);
			f->setDeadPairEnabled((pairs & 1) != 0);
			f->resumeDeadPairs(now_ms);
			if (pairs & 2) f->clearDeadPairs();
			if (op & 0x40) f->setSpamMode(mode, (uint32_t)(now_ms / 1000));
			if (op & 0x80) f->setSpamThreshold(threshold);
		}
		if (pairs & 2) FUZZ_CHECK(ta.f.deadPairs(now_ms).numUsed() == 0);
		break;
	}
	case 10: {
		/* time passes twice; one copy is asked for its tables in between */
		advance(in);
		ta.f.deadPairs(now_ms);
		ta.f.advertCacheCount(now_ms);
		advance(in);
		const int na = ta.f.deadPairs(now_ms).numUsed(), nb = tb.f.deadPairs(now_ms).numUsed();
		FUZZ_CHECK(na == nb);
		FUZZ_CHECK(ta.f.advertCacheCount(now_ms) == tb.f.advertCacheCount(now_ms));
		break;
	}
	default: {
		/* a reboot: the saved state loads whole */
		const std::vector<uint8_t> saved = fuzz::saveBytes(ta.f);
		FUZZ_CHECK(fuzz::loadBytes(ta.f, saved) == FilterLoadResult::Loaded);
		FUZZ_CHECK(fuzz::loadBytes(tb.f, saved) == FilterLoadResult::Loaded);
		FUZZ_CHECK(fuzz::saveBytes(ta.f) == saved);
		now_ms = 0;
		refused_idle = false;
		break;
	}
	}
	fuzz::checkState(ta.f, refused_idle);
	FUZZ_CHECK(fuzz::fingerprint(ta.f) == fuzz::fingerprint(tb.f));
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	fuzz::Input in(data, size);
	fuzz::buildState(in, ta.f, regions);
	tb.f = ta.f;
	now_ms = (uint64_t)in.u32() * 1000u;
	have_pkt = false;
	refused_idle = false;
	fuzz::checkState(ta.f);

	for (int ops = 0; !in.empty() && ops < 256; ops++) run(in);
	fuzz::checkRoundTrip(ta.f);
	return 0;
}
