/*
 * SPDX-License-Identifier: MIT
 * Fuzz target: the packet path, PacketFilter::checkPacket(), onForwardAllowed(), checkContent() and
 * searchChannelsByHash(), on wire bytes parsed by Packet::readFrom() and rules from the input.
 *
 * Input: the starting state (fuzz_common.h buildState()), the clock's start in seconds (u32), then
 * operations until the input ends; see run() for each one's bytes. Every operation runs on two copies of the filter whose packet slots differ only in
 * the bytes past the parsed path and payload: both must give the same answers and keep the same state.
 * Checks after each operation: verdicts are ALLOW, DROP or FORWARD; a filter that is off allows everything
 * and counts nothing; a content verdict is what checkPacket() then returns for the same packet, and only
 * for that packet; an advert admitted for relay is dropped when it comes back within its window; the
 * channels offered for a hash are the distinct stored keys with that hash; the state invariants hold; a
 * load of the saved state reproduces it.
 */

#include "fuzz_common.h"

namespace {

struct Twin {
	PacketFilter f;
	mesh::Packet pkt;   /* the slot every received packet is parsed into, as the packet pool reuses one */
};

Twin ta, tb;
fuzz::Regions regions;
uint64_t now_ms;
bool have_pkt;

struct Counters {
	uint32_t lim, abort;
	uint64_t saved, eval;
	std::vector<uint32_t> hits;

	explicit Counters(const PacketFilter &f)
		: lim(f.limiterDrops()), abort(f.budgetAborts()), saved(f.airSavedMs()), eval(f.airEvaluatedMs())
	{
		for (int i = 0; i < f.numRules(); i++) hits.push_back(f.ruleStats(i).hits);
	}

	bool operator==(const Counters &o) const
	{
		return lim == o.lim && abort == o.abort && saved == o.saved && eval == o.eval && hits == o.hits;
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
 * refuses it before any forwarding check: the advert limiter keys on payload bytes 8..26 unchecked. */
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

uint8_t checkBoth(uint64_t t, const char *rgn, uint32_t air)
{
	const bool on = ta.f.isEnabled();
	const Counters c0(ta.f);
	const uint8_t va = ta.f.checkPacket(&ta.pkt, t, rgn, air);
	const uint8_t vb = tb.f.checkPacket(&tb.pkt, t, rgn, air);
	FUZZ_CHECK(va == vb);
	FUZZ_CHECK(va == FILTER_ACT_ALLOW || va == FILTER_ACT_DROP || va == FILTER_ACT_FORWARD);
	if (!on) {
		FUZZ_CHECK(va == FILTER_ACT_ALLOW);
		FUZZ_CHECK(Counters(ta.f) == c0);
	}
	return va;
}

void run(fuzz::Input &in)
{
	const uint8_t op = in.u8();
	std::string scratch;

	switch (op % 8) {
	case 0: {
		/* a received packet: wire (blob), snr, region, time, airtime (u16); relayed when op bit 4 is set
		 * and the filter did not drop it */
		const std::vector<uint8_t> wire = in.blob();
		const int8_t snr = (int8_t)in.u8();
		const char *rgn = region(in, scratch);
		advance(in);
		const uint32_t air = in.u16();
		if (!parse(wire, snr)) break;
		const uint8_t v = checkBoth(now_ms, rgn, air);
		if (v != FILTER_ACT_DROP && (op & 0x10)) {
			ta.f.onForwardAllowed(&ta.pkt, now_ms);
			tb.f.onForwardAllowed(&tb.pkt, now_ms);
		}
		break;
	}
	case 1: {
		/* a decrypted group packet: wire, snr, region, time, airtime, type (u8; the packet's own unless op
		 * bit 4), channel (u8: a stored channel's key, else 32 bytes follow), decrypted data (blob). Then
		 * the forwarding check on the same packet, unless the content dropped it (op bit 5 asks anyway);
		 * op bit 6 changes a payload byte first, so the content verdict must not apply. */
		const std::vector<uint8_t> wire = in.blob();
		const int8_t snr = (int8_t)in.u8();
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

		const bool on = ta.f.isEnabled();
		const Counters c0(ta.f);
		fuzz::ExactBuf da(plain), db(plain);
		const uint8_t ca = ta.f.checkContent(&ta.pkt, type, ch, da.data(), da.size(), now_ms, rgn, air);
		const uint8_t cb = tb.f.checkContent(&tb.pkt, type, ch, db.data(), db.size(), now_ms, rgn, air);
		FUZZ_CHECK(ca == cb);
		FUZZ_CHECK(ca == FILTER_ACT_ALLOW || ca == FILTER_ACT_DROP || ca == FILTER_ACT_FORWARD);
		if (!on) {
			FUZZ_CHECK(ca == FILTER_ACT_ALLOW);
			FUZZ_CHECK(Counters(ta.f) == c0);
		}
		if (ca == FILTER_ACT_DROP && !(op & 0x20)) break;

		const bool stashed = on && (type == PAYLOAD_TYPE_GRP_TXT || type == PAYLOAD_TYPE_GRP_DATA) &&
				     ta.f.numRules() > 0;
		if (op & 0x40) {
			const size_t i = in.u8() % ta.pkt.payload_len;
			ta.pkt.payload[i] ^= 0x01;
			tb.pkt.payload[i] ^= 0x01;
			/* a fresh evaluation, which the changed packet must get */
			static PacketFilter fresh;
			fresh = ta.f;
			fresh.clearContentVerdict();
			const uint8_t want = fresh.checkPacket(&ta.pkt, now_ms, rgn, air);
			const uint8_t k = checkBoth(now_ms, rgn, air);
			FUZZ_CHECK(k == want);
			FUZZ_CHECK(fuzz::fingerprint(fresh) == fuzz::fingerprint(ta.f));
		} else {
			const uint8_t k = checkBoth(now_ms, rgn, air);
			if (stashed) FUZZ_CHECK(k == ca);
		}
		break;
	}
	case 2: {
		/* the last packet admitted for relay, then heard again at the same time */
		if (!have_pkt) break;
		ta.f.onForwardAllowed(&ta.pkt, now_ms);
		tb.f.onForwardAllowed(&tb.pkt, now_ms);
		ta.f.clearContentVerdict();
		tb.f.clearContentVerdict();
		const uint8_t v = checkBoth(now_ms, NULL, 0);
		if (ta.f.isEnabled() && ta.f.advertRatelimit() > 0 &&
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
		if (!ta.f.isEnabled()) {
			FUZZ_CHECK(na == 0);
			break;
		}
		const int want = distinctKeys(ta.f, hash);
		FUZZ_CHECK(na == (want < max ? want : max));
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
		ta.f.setEnabled((op & 0x10) != 0);
		tb.f.setEnabled((op & 0x10) != 0);
		break;
	case 5:
		if (op & 0x10) {
			const int cache = ta.f.advertCacheCount();
			ta.f.resetStats();
			tb.f.resetStats();
			FUZZ_CHECK(ta.f.limiterDrops() == 0 && ta.f.budgetAborts() == 0);
			FUZZ_CHECK(ta.f.airSavedMs() == 0 && ta.f.airEvaluatedMs() == 0);
			FUZZ_CHECK(ta.f.advertCacheCount() == cache);
		}
		if (op & 0x20) {
			ta.f.clearAdvertCache();
			tb.f.clearAdvertCache();
			FUZZ_CHECK(ta.f.advertCacheCount() == 0);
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
		FUZZ_CHECK(fuzz::runCli(ta.f, regions, cmd) == fuzz::runCli(tb.f, regions, cmd));
		break;
	}
	default: {
		/* a reboot: the saved state loads whole */
		const std::vector<uint8_t> saved = fuzz::saveBytes(ta.f);
		FUZZ_CHECK(fuzz::loadBytes(ta.f, saved) == FilterLoadResult::Loaded);
		FUZZ_CHECK(fuzz::loadBytes(tb.f, saved) == FilterLoadResult::Loaded);
		FUZZ_CHECK(fuzz::saveBytes(ta.f) == saved);
		break;
	}
	}
	fuzz::checkState(ta.f);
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
	fuzz::checkState(ta.f);

	for (int ops = 0; !in.empty() && ops < 256; ops++) run(in);
	fuzz::checkRoundTrip(ta.f);
	return 0;
}
