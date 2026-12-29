/*
 * SPDX-License-Identifier: MIT
 * Filter oracle: the reference repeater filter (jhuebert/MeshCore at the commit
 * in PIN), driven over the line protocol in PROTOCOL.md.
 */

#include <Arduino.h>
#include <AES.h>
#include <Mesh.h>
#include <SHA256.h>
#include <helpers/RegionMap.h>

#include "CliUtil.h"
#include "DeadPairFilter.h"
#include "ForkConfig.h"
#include "KeyedChannel.h"
#include "PacketFilter.h"
#include "PersistUtil.h"
#include "SpamScorer.h"

#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <iostream>
#include <string>
#include <vector>

#ifndef ORACLE_PIN
#error "ORACLE_PIN must name the pinned reference commit"
#endif

/* The reference's version 7 file (FILTER_CFG_FILE in PacketFilter.cpp), which it imports at boot, and its
 * fork store (FORK_CFG_FILE), which it saves to. */
#define CFG_PATH "/filter_cfg"

/* A version 7 file: FILTER_RULE_V7_BYTES and the header, both private to PacketFilter.cpp. */
#define V7_HEADER 7
#define V7_RULE 190
#define V7_RULE_PAYLOAD 188

/* rssi= of an rx without the field, in quarter-dBm. */
#define RSSI_DEFAULT 0
/* Beyond the int16 dBm range on both sides, so the clamp can be reached. */
#define RSSI_LIMIT 400000

/* Reply buffer of the repeater's serial console (main.cpp). */
#define REPLY_BUF 160

typedef std::vector<std::string> Args;

/* ---------------------------------------------------------------- text */

static std::string esc(const uint8_t *p, size_t n, bool space)
{
	std::string out;
	for (size_t i = 0; i < n; i++) {
		uint8_t c = p[i];
		if (c == '\\') {
			out += "\\\\";
		} else if (c == '\n') {
			out += "\\n";
		} else if (c == '\r') {
			out += "\\r";
		} else if (c < 0x20 || c > 0x7e || (space && c == ' ')) {
			char b[5];
			snprintf(b, sizeof(b), "\\x%02x", c);
			out += b;
		} else {
			out += (char)c;
		}
	}
	return out;
}

static std::string esc(const char *s, bool space)
{
	return esc((const uint8_t *)s, strlen(s), space);
}

static int hexval(char c)
{
	if (c >= '0' && c <= '9') {
		return c - '0';
	}
	if (c >= 'a' && c <= 'f') {
		return c - 'a' + 10;
	}
	if (c >= 'A' && c <= 'F') {
		return c - 'A' + 10;
	}
	return -1;
}

static bool unesc(const std::string &in, std::string &out)
{
	out.clear();
	for (size_t i = 0; i < in.size(); i++) {
		char c = in[i];
		if (c != '\\') {
			out += c;
			continue;
		}
		if (++i >= in.size()) {
			return false;
		}
		c = in[i];
		if (c == '\\') {
			out += '\\';
		} else if (c == 'n') {
			out += '\n';
		} else if (c == 'r') {
			out += '\r';
		} else if (c == 'x' && i + 2 < in.size() && hexval(in[i + 1]) >= 0 &&
			   hexval(in[i + 2]) >= 0) {
			out += (char)(hexval(in[i + 1]) * 16 + hexval(in[i + 2]));
			i += 2;
		} else {
			return false;
		}
	}
	return true;
}

static std::string toHex(const uint8_t *p, size_t n)
{
	static const char d[] = "0123456789abcdef";
	std::string out;
	for (size_t i = 0; i < n; i++) {
		out += d[p[i] >> 4];
		out += d[p[i] & 15];
	}
	return out;
}

static bool fromHex(const std::string &s, std::vector<uint8_t> &out)
{
	out.clear();
	if (s.size() % 2) {
		return false;
	}
	for (size_t i = 0; i < s.size(); i += 2) {
		int hi = hexval(s[i]), lo = hexval(s[i + 1]);
		if (hi < 0 || lo < 0) {
			return false;
		}
		out.push_back((uint8_t)(hi * 16 + lo));
	}
	return true;
}

/* Unsigned decimal, at most hi. */
static bool parseU64(const std::string &s, uint64_t hi, uint64_t *out)
{
	if (s.empty()) {
		return false;
	}
	uint64_t v = 0;
	for (char c : s) {
		if (c < '0' || c > '9') {
			return false;
		}
		uint64_t d = (uint64_t)(c - '0');
		if (v > (UINT64_MAX - d) / 10) {
			return false;
		}
		v = v * 10 + d;
	}
	if (v > hi) {
		return false;
	}
	*out = v;
	return true;
}

/* Decimal with an optional leading '-', within [lo, hi]. */
static bool parseInt(const std::string &s, int32_t lo, int32_t hi, int32_t *out)
{
	bool neg = !s.empty() && s[0] == '-';
	uint64_t v;
	if (!parseU64(neg ? s.substr(1) : s, 1ull << 32, &v)) {
		return false;
	}
	int64_t x = neg ? -(int64_t)v : (int64_t)v;
	if (x < lo || x > hi) {
		return false;
	}
	*out = (int32_t)x;
	return true;
}

static const char *actName(int a)
{
	switch (a) {
	case FILTER_ACT_ALLOW:
		return "allow";
	case FILTER_ACT_DROP:
		return "drop";
	case FILTER_ACT_FORWARD:
		return "forward";
	default:
		return "?";
	}
}

/* ---------------------------------------------------------------- the mesh around the filter */

class OracleClock : public mesh::MillisecondClock {
public:
	unsigned long getMillis() override { return millis(); }
};

class OracleRadio : public mesh::Radio {
public:
	int recvRaw(uint8_t *, int) override { return 0; }
	uint32_t getEstAirtimeFor(int) override { return 0; }
	float packetScore(float, int) override { return 0; }
	bool startSendRaw(const uint8_t *, int) override { return false; }
	bool isSendComplete() override { return true; }
	void onSendFinished() override {}
	bool isInRecvMode() const override { return true; }
};

class OracleRng : public mesh::RNG {
public:
	void random(uint8_t *dest, size_t sz) override { memset(dest, 0, sz); }
};

class OracleRtc : public mesh::RTCClock {
public:
	uint32_t getCurrentTime() override { return 0; }
	void setCurrentTime(uint32_t) override {}
};

/* No packet to spare: anything the core would originate (ACKs, path returns) is not sent. */
class OraclePool : public mesh::PacketManager {
public:
	mesh::Packet *allocNew() override { return NULL; }
	void free(mesh::Packet *) override {}
	void queueOutbound(mesh::Packet *, uint8_t, uint32_t) override {}
	mesh::Packet *peekNextOutbound(uint32_t) override { return NULL; }
	mesh::Packet *getNextOutbound(uint32_t) override { return NULL; }
	int getOutboundCount(uint32_t) const override { return 0; }
	int getOutboundTotal() const override { return 0; }
	int getFreeCount() const override { return 0; }
	mesh::Packet *getOutboundByIdx(int) override { return NULL; }
	mesh::Packet *removeOutboundByIdx(int) override { return NULL; }
	void queueInbound(mesh::Packet *, uint32_t) override {}
	mesh::Packet *getNextInbound(uint32_t) override { return NULL; }
};

/* Every packet is a first reception. */
class OracleTables : public mesh::MeshTables {
public:
	bool wasSeen(const mesh::Packet *) override { return false; }
	void markSeen(const mesh::Packet *) override {}
	void clear(const mesh::Packet *) override {}
};

static OracleClock g_clock;
static OracleRadio g_radio;
static OracleRng g_rng;
static OracleRtc g_rtc;
static OraclePool g_pool;
static OracleTables g_tables;

/* `switch whole` (PROTOCOL.md section 5): while the reference's rules are off, the driver calls none of its hooks. */
static bool g_whole_switch;

static bool stopped(const FilterRules &f)
{
	return g_whole_switch && !f.isEnabled();
}

static bool pairsRun(const FilterRules &f)
{
	return f.deadPairActive() && !stopped(f);
}

/*
 * The reference's mesh core (src/Mesh.cpp) with the filter attached the way
 * MyMesh attaches it, minus radio2, fleet, bot and the battery gate.
 */
class OracleMesh : public mesh::Mesh {
public:
	OracleMesh() : mesh::Mesh(g_radio, g_clock, g_rng, g_rtc, g_pool, g_tables) {}

	FilterRules *filter = NULL;
	const RegionEntry *region = NULL;
	uint32_t air = 0;
	bool stock = true;
	float rssi = 0;

	/* -1 = not reached */
	int hook, check, content, cand, dec;

	/* MyMesh::logRx, then MyMesh::onRecvPacket: one receive, bracketed by verdict clears. */
	mesh::DispatcherAction receive(mesh::Packet *pkt)
	{
		hook = check = content = cand = dec = -1;
		if (filter->needsRssi()) {
			filter->noteRxRssi(pkt, rssi);
		}
		if (pairsRun(*filter)) {
			filter->noteDeadPairReply(pkt, millis());
		}
		filter->clearContentVerdict();
		mesh::DispatcherAction action = mesh::Mesh::onRecvPacket(pkt);
		filter->clearContentVerdict();
		filter->clearRxRssi(pkt);
		return action;
	}

protected:
	/* MyMesh::allowPacketForward */
	bool allowPacketForward(const mesh::Packet *packet) override
	{
		const uint32_t filter_air_ms = filter->needsAirtime() ? air : 0;
		const bool off = stopped(*filter);
		check = off ? FILTER_ACT_ALLOW : filter->checkPacket(packet, millis(), region, filter_air_ms);
		hook = 0;
		if (check == FILTER_ACT_DROP) {
			return false;
		}
		/* disable_fwd, hop limit and loop detect come from the caller; region is ours */
		if (!stock) {
			return false;
		}
		if (packet->isRouteFlood() && region == NULL) {
			return false;
		}
		if (pairsRun(*filter) &&
		    filter->checkDeadPairRequest(packet, millis(), self_id.pub_key[0], filter_air_ms)) {
			return false;
		}
		if (!off) {
			filter->onForwardAllowed(packet, millis());
		}
		hook = 1;
		return true;
	}

	/* MyMesh::searchChannelsByHash: the filter's store only */
	int searchChannelsByHash(const uint8_t *hash, mesh::GroupChannel channels[],
				 int max_matches) override
	{
		cand = stopped(*filter) ? 0 : filter->searchChannelsByHash(hash, channels, max_matches);
		dec = 0;
		return cand;
	}

	/* MyMesh::onGroupDataRecv */
	void onGroupDataRecv(mesh::Packet *packet, uint8_t type, const mesh::GroupChannel &channel,
			     uint8_t *data, size_t len) override
	{
		dec = 1;
		const uint32_t filter_air_ms = filter->needsAirtime() ? air : 0;
		content = filter->checkContent(packet, type, channel, data, len, region, filter_air_ms);
		if (content == FILTER_ACT_DROP) {
			packet->markDoNotRetransmit();
		}
	}
};

/* ---------------------------------------------------------------- state */

static NativeFS g_fs;
static FilterRules *g_filter;
static OracleMesh *g_mesh;
static TransportKeyStore g_keys;
static RegionMap g_regions(g_keys);
static uint64_t g_now;

/* What the last save stored, in the terms of `cfg get`: the reference's version 7 bytes, and the settings
 * those bytes have no room for. */
static std::string g_saved_v7;
static std::string g_saved_more;

#define HOUR_MS 3600000ull
#define DAY_MS (24 * HOUR_MS)
#define PAIR_TIMEOUT_MS (DEADPAIR_TIMEOUT_MIN * 60000ull)

/* The dead-pair table's own clock: running, its latest tick, and its hourly phase (DeadPairFilter::advance). */
static bool g_pairs_ticked;
static uint64_t g_pairs_last, g_pairs_phase;

/* One pass of FilterRules::loop()'s dead-pair part. */
static void tickPairs()
{
	if (!pairsRun(*g_filter)) {
		return;
	}
	if (!g_pairs_ticked || g_now - g_pairs_last >= PAIR_TIMEOUT_MS) {
		g_pairs_phase = g_now % HOUR_MS;
	}
	g_pairs_ticked = true;
	g_pairs_last = g_now;
	g_filter->deadPairs().loop(g_filter->uptimeMillis(millis()));
}

/* Fold a clock step into the reference's 64-bit uptime, at most 2^31 ms at a time. */
static void foldTo(uint64_t t)
{
	while (g_now < t) {
		uint64_t step = t - g_now;
		if (step > 0x80000000ull) {
			step = 0x80000000ull;
		}
		g_now += step;
		g_mock_millis = (uint32_t)g_now;
		g_filter->uptimeMillis(millis());
	}
}

/*
 * Move the clock to t as the repeater's main loop would see it pass: the dead-pair table ages every hour, on
 * the phase it started with. Day-long steps give the same result while it holds pairs; once it is empty, one
 * jump that lands on the phase does.
 */
static void clockTo(uint64_t t)
{
	while (pairsRun(*g_filter) && g_filter->deadPairs().numUsed() > 0 && t - g_now > DAY_MS) {
		foldTo(g_now + DAY_MS);
		tickPairs();
	}
	if (pairsRun(*g_filter) && t - g_now > DAY_MS) {
		foldTo(t - (t - g_pairs_phase) % HOUR_MS);
		tickPairs();
	}
	foldTo(t);
	tickPairs();
}

/* ---- the fork store: ForkConfig's container (ForkConfig.h) holding the filter's message alone */

static bool writeContainer(File &f, void *)
{
	ForkSinkWriter size;
	if (!g_filter->forkWrite(size) || size.count() > 0xFFFF) {
		return false;
	}
	ForkFileWriter head(f);
	ForkFileWriter body(f);
	uint8_t crc[2];
	if (!head.emitRaw((const uint8_t *)"FRK1", 4) ||
	    !head.header(FORK_FIELD_FILTER, (uint16_t)size.count()) || !g_filter->forkWrite(body)) {
		return false;
	}
	putU16le(crc, body.crc());
	return f.write(crc, 2) == 2;
}

static bool readContainer(File &f, FilterRules &into, bool apply)
{
	ForkReader in(f);
	uint8_t head[8], crc[2];
	if (!in.readRaw(head, sizeof(head)) || memcmp(head, "FRK1", 4) != 0 ||
	    getU16le(head + 4) != FORK_FIELD_FILTER) {
		return false;
	}
	in.crcBegin();
	const uint32_t end = in.position() + getU16le(head + 6);
	const bool ok = into.forkRead(in, end, apply) && in.skipTo(end);
	in.crcEnd();
	return ok && in.readRaw(crc, 2) && getU16le(crc) == in.crc();
}

static bool usableContainer(File &f, void *)
{
	static FilterRules scratch;
	return readContainer(f, scratch, false);
}

/* A power cycle: uptime restarts at 0, the filesystem stays. ForkConfig::begin(): the fork store when it is
 * usable, else the version 7 file. */
static void powerCycle()
{
	delete g_filter;
	g_now = 0;
	g_mock_millis = 0;
	g_pairs_ticked = false;
	g_filter = new FilterRules();
	char path[64];
	const PersistLoadSource src =
		chooseConfigToLoad(&g_fs, FORK_CFG_FILE, usableContainer, NULL, path, sizeof(path));
	if (src == PERSIST_LOAD_NONE) {
		g_filter->begin(&g_fs);
	} else {
		File f = fsOpenRead(&g_fs, path);
		readContainer(f, *g_filter, true);
		g_filter->forkClearDirty();
		if (src == PERSIST_LOAD_RECOVERED) {
			g_filter->markDirty();
		}
	}
	tickPairs();
}

/* validRule()'s test of one interval: both ends exclusive, and lo above hi. */
static bool inverted(const Interval &iv)
{
	return !(iv.flags & (FILTER_IV_LO_ANY | FILTER_IV_LO_INC)) &&
	       !(iv.flags & (FILTER_IV_HI_ANY | FILTER_IV_HI_INC)) && (int16_t)iv.lo > (int16_t)iv.hi;
}

/* The reference's version 7 bytes for the live state. Its save() refuses a rule with an inverted interval,
 * so such an interval is written open-ended and its flags are put back afterwards. */
static std::string v7Image()
{
	static const size_t flag_at[3] = { 8, 14, 20 };   /* of hops, len and snr in a rule record */
	struct Fix {
		uint8_t *live;
		uint8_t flags;
		int rule;
		size_t at;
	};
	std::vector<Fix> fixes;
	for (int i = 0; i < g_filter->getNumRules(); i++) {
		FilterRule *r = g_filter->getRule(i);
		Interval *ivs[3] = { &r->hops, &r->len, &r->snr };
		for (int k = 0; k < 3; k++) {
			if (inverted(*ivs[k])) {
				fixes.push_back({ &ivs[k]->flags, ivs[k]->flags, i, flag_at[k] });
				ivs[k]->flags |= FILTER_IV_LO_ANY | FILTER_IV_HI_ANY;
			}
		}
	}
	NativeFS fs;
	g_filter->save(&fs);
	std::vector<uint8_t> bytes = fs.files[CFG_PATH];
	for (const Fix &x : fixes) {
		*x.live = x.flags;
		const size_t rec = V7_HEADER + (size_t)x.rule * V7_RULE;
		bytes[rec + x.at] = x.flags;
		putU16le(&bytes[rec + V7_RULE_PAYLOAD], crc16_ccitt(&bytes[rec], V7_RULE_PAYLOAD));
	}
	return toHex(bytes.data(), bytes.size());
}

static std::string ivText(const Interval &iv, bool sign)
{
	char b[40];
	if (sign) {
		snprintf(b, sizeof(b), "%d:%d:%02x", (int16_t)iv.lo, (int16_t)iv.hi, iv.flags);
	} else {
		snprintf(b, sizeof(b), "%u:%u:%02x", iv.lo, iv.hi, iv.flags);
	}
	return b;
}

/* ` src=<hex> rssi=<interval>` of a rule. */
static std::string moreOfRule(const FilterRule &r)
{
	return " src=" + toHex(r.src, r.src_count) + " rssi=" + ivText(r.rssi, true);
}

/* The settings a version 7 file cannot hold, "" when all of them are the defaults. */
static std::string savedMore()
{
	std::string out;
	if (g_filter->isDeadPairEnabled() || g_filter->getSpamMode() != SpamScorer::defaultMode() ||
	    g_filter->getSpamThreshold() != SpamScorer::defaultThreshold()) {
		out = " dp=" + std::to_string(g_filter->isDeadPairEnabled() ? 1 : 0) +
		      " spam=" + std::to_string(g_filter->getSpamMode()) + ":" +
		      std::to_string(g_filter->getSpamThreshold());
	}
	for (int i = 0; i < g_filter->getNumRules(); i++) {
		const FilterRule &r = *g_filter->getRule(i);
		if (r.src_count != 0 || r.rssi.flags != 0) {
			out += " more=" + std::to_string(i) + moreOfRule(r);
		}
	}
	return out;
}

/* Config version byte the reference writes, read off a scratch save. */
static int cfgVersion()
{
	NativeFS fs;
	FilterRules *f = new FilterRules();
	f->save(&fs);
	delete f;
	auto it = fs.files.find(CFG_PATH);
	return (it == fs.files.end() || it->second.empty()) ? -1 : it->second[0];
}

static const RegionEntry *regionByName(const std::string &name)
{
	for (int i = 0; i < g_regions.getCount(); i++) {
		if (name == g_regions.getByIdx(i)->name) {
			return g_regions.getByIdx(i);
		}
	}
	return NULL;
}

/* ---------------------------------------------------------------- selftest */

static bool sameHex(const uint8_t *got, const char *want_hex)
{
	std::vector<uint8_t> want;
	fromHex(want_hex, want);
	return memcmp(got, want.data(), want.size()) == 0;
}

static bool hmacKat(const std::string &key, const std::string &msg, const char *want)
{
	SHA256 sha;
	uint8_t out[32];
	sha.resetHMAC(key.data(), key.size());
	sha.update(msg.data(), msg.size());
	sha.finalizeHMAC(key.data(), key.size(), out, sizeof(out));
	return sameHex(out, want);
}

static bool aesKat(const char *key_hex, const char *pt_hex, const char *ct_hex)
{
	std::vector<uint8_t> key, pt;
	fromHex(key_hex, key);
	fromHex(pt_hex, pt);
	AES128 aes;
	uint8_t ct[16], back[16];
	aes.setKey(key.data(), 16);
	aes.encryptBlock(ct, pt.data());
	aes.decryptBlock(back, ct);
	return sameHex(ct, ct_hex) && memcmp(back, pt.data(), 16) == 0;
}

/* Known-answer tests: FIPS 180-2, RFC 4231, FIPS-197 / SP 800-38A, MeshCore. */
static const char *selftest()
{
	uint8_t h[32];
	const char *abc448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
	mesh::Utils::sha256(h, 32, (const uint8_t *)"", 0);
	if (!sameHex(h, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")) {
		return "sha256";
	}
	mesh::Utils::sha256(h, 32, (const uint8_t *)"abc", 3);
	if (!sameHex(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) {
		return "sha256";
	}
	mesh::Utils::sha256(h, 32, (const uint8_t *)abc448, (int)strlen(abc448));
	if (!sameHex(h, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")) {
		return "sha256";
	}
	mesh::Utils::sha256(h, 32, (const uint8_t *)"ab", 2, (const uint8_t *)"c", 1);
	if (!sameHex(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) {
		return "sha256";
	}
	if (!hmacKat(std::string(20, '\x0b'), "Hi There",
		     "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7") ||
	    !hmacKat("Jefe", "what do ya want for nothing?",
		     "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843") ||
	    !hmacKat(std::string(131, '\xaa'), "Test Using Larger Than Block-Size Key - Hash Key First",
		     "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54")) {
		return "hmac";
	}
	if (!aesKat("000102030405060708090a0b0c0d0e0f", "00112233445566778899aabbccddeeff",
		    "69c4e0d86a7b0430d8cdb78070b4c55a") ||
	    !aesKat("2b7e151628aed2a6abf7158809cf4f3c", "6bc1bee22e409f96e93d7e117393172a",
		    "3ad77bb40d7a3660a89ecaf32466ef97")) {
		return "aes";
	}
	/* Public channel: hash 0x11; group crypto round trip; a bad MAC is refused */
	uint8_t secret[32] = { 0 };
	std::vector<uint8_t> psk;
	fromHex(MESHCORE_PUBLIC_PSK_HEX, psk);
	memcpy(secret, psk.data(), 16);
	mesh::Utils::sha256(h, 1, secret, 16);
	if (h[0] != 0x11) {
		return "mesh";
	}
	const char *msg = "....\0Alice: hello";
	uint8_t enc[64], dec[64];
	int n = mesh::Utils::encryptThenMAC(secret, enc, (const uint8_t *)msg, 17);
	int m = mesh::Utils::MACThenDecrypt(secret, dec, enc, n);
	if (n != 2 + 32 || m != 32 || memcmp(dec, msg, 17) != 0) {
		return "mesh";
	}
	enc[0] ^= 1;
	if (mesh::Utils::MACThenDecrypt(secret, dec, enc, n) != 0) {
		return "mesh";
	}
	return NULL;
}

/* ---------------------------------------------------------------- commands */

static std::string err(const std::string &why)
{
	return "err " + why;
}

static std::string cmdTime(const Args &a, bool relative)
{
	if (a.size() == 1 && !relative) {
		return "ok t=" + std::to_string(g_now);
	}
	uint64_t v;
	if (a.size() != 2 || !parseU64(a[1], UINT64_MAX, &v)) {
		return err("usage");
	}
	uint64_t t = v;
	if (relative) {
		if (v > UINT64_MAX - g_now) {
			return err("clock overflow");
		}
		t = g_now + v;
	} else if (t < g_now) {
		return err("time goes backwards");
	}
	clockTo(t);
	return "ok t=" + std::to_string(g_now);
}

static std::string cmdCli(const std::string &rest)
{
	std::string text;
	if (!unesc(rest, text)) {
		return err("bad escape");
	}
	if (text.find('\0') != std::string::npos) {
		return err("NUL in command");
	}
	/* MyMesh::handleCommand: skip the spaces after the "filter" word */
	const char *sub = text.c_str();
	while (*sub == ' ') {
		sub++;
	}
	char reply[256];
	memset(reply, 0, sizeof(reply));
	const bool was_stopped = stopped(*g_filter);
	filterCLI(*g_filter, sub, reply, &g_regions);
	const uint8_t mode = g_filter->getSpamMode();
	if (was_stopped && !stopped(*g_filter) && mode != SpamScorer::MODE_OFF) {   /* it starts afresh (PARITY #27) */
		g_filter->setSpamMode(SpamScorer::MODE_OFF);
		g_filter->setSpamMode(mode);
	}
	size_t n = strnlen(reply, sizeof(reply));
	if (n >= REPLY_BUF) {
		fprintf(stderr, "oracle: reply of %zu bytes overruns the %d-byte buffer\n", n, REPLY_BUF);
	}
	tickPairs();
	return "ok " + esc((const uint8_t *)reply, n, false);
}

static std::string cmdRegion(const Args &a)
{
	std::string name;
	if (a.size() != 2 || !unesc(a[1], name)) {
		return err("usage");
	}
	if (name.empty() || name.size() >= sizeof(RegionEntry::name) || name == "none" ||
	    name.find('\0') != std::string::npos) {
		return err("bad region name");
	}
	if (g_regions.putRegion(name.c_str(), 0) == NULL) {
		return err("region rejected");
	}
	return "ok";
}

static std::string cmdSwitch(const Args &a)
{
	if (a.size() != 2 || (a[1] != "whole" && a[1] != "rules")) {
		return err("usage: switch whole|rules");
	}
	g_whole_switch = a[1] == "whole";
	return "ok";
}

static std::string cmdSelf(const Args &a)
{
	std::vector<uint8_t> key;
	if (a.size() != 2 || !fromHex(a[1], key) || key.empty() || key.size() > PUB_KEY_SIZE) {
		return err("usage");
	}
	memset(g_mesh->self_id.pub_key, 0, PUB_KEY_SIZE);
	memcpy(g_mesh->self_id.pub_key, key.data(), key.size());
	return "ok";
}

static std::string cmdRx(const Args &a)
{
	std::string hex, snr, reg, air, stock, rssi;
	std::string *slot[6] = { &hex, &snr, &reg, &air, &stock, &rssi };
	static const char *const keys[6] = { "hex", "snr", "region", "air", "stock", "rssi" };
	bool seen[6] = { false };
	for (size_t i = 1; i < a.size(); i++) {
		size_t eq = a[i].find('=');
		int k = -1;
		for (int j = 0; j < 6 && eq != std::string::npos; j++) {
			if (a[i].compare(0, eq, keys[j]) == 0 && eq == strlen(keys[j])) {
				k = j;
			}
		}
		if (k < 0 || seen[k]) {
			return err("bad field '" + a[i].substr(0, eq) + "'");
		}
		seen[k] = true;
		*slot[k] = a[i].substr(eq + 1);
	}
	for (int j = 0; j < 5; j++) {   /* rssi is optional */
		if (!seen[j]) {
			return err(std::string("missing ") + keys[j]);
		}
	}
	std::vector<uint8_t> raw;
	int32_t snr_q, rssi_q = RSSI_DEFAULT;
	uint64_t air_ms, stock_v;
	if (!fromHex(hex, raw) || raw.empty() || raw.size() > MAX_TRANS_UNIT) {
		return err("hex must be 1..255 bytes");
	}
	if (!parseInt(snr, -128, 127, &snr_q)) {
		return err("snr must be -128..127");
	}
	if (seen[5] && !parseInt(rssi, -RSSI_LIMIT, RSSI_LIMIT, &rssi_q)) {
		return err("rssi must be -400000..400000");
	}
	if (!parseU64(air, UINT32_MAX, &air_ms)) {
		return err("air must be 0..4294967295");
	}
	if (!parseU64(stock, 1, &stock_v)) {
		return err("stock must be 0|1");
	}
	const RegionEntry *region = NULL;
	if (reg == "*") {
		region = &g_regions.getWildcard();
	} else if (reg != "none") {
		std::string name;
		if (!unesc(reg, name) || (region = regionByName(name)) == NULL) {
			return err("unknown region");
		}
	}

	/* Dispatcher::checkRecv: one pool slot, parsed by the core's own parser */
	static mesh::Packet pkt;
	memset(&pkt, 0, sizeof(pkt));
	uint8_t buf[MAX_TRANS_UNIT + 1];
	memset(buf, 0, sizeof(buf));
	memcpy(buf, raw.data(), raw.size());
	if (!g_mesh->tryParsePacket(&pkt, buf, (int)raw.size())) {
		return "ok badpkt";
	}
	pkt._snr = (int8_t)snr_q;

	g_mesh->filter = g_filter;
	g_mesh->region = region;
	g_mesh->air = (uint32_t)air_ms;
	g_mesh->stock = stock_v != 0;
	g_mesh->rssi = rssi_q / 4.0f;
	mesh::DispatcherAction action = g_mesh->receive(&pkt);

	char out[160];
	snprintf(out, sizeof(out), "ok relay=%d hook=%s check=%s content=%s cand=%s dec=%s",
		 action != ACTION_RELEASE ? 1 : 0,
		 g_mesh->hook < 0 ? "-" : (g_mesh->hook ? "1" : "0"),
		 g_mesh->check < 0 ? "-" : actName(g_mesh->check),
		 g_mesh->content < 0 ? "-" : actName(g_mesh->content),
		 g_mesh->cand < 0 ? "-" : std::to_string(g_mesh->cand).c_str(),
		 g_mesh->dec < 0 ? "-" : (g_mesh->dec ? "1" : "0"));
	return out;
}

static void removeConfigFiles()
{
	static const char *const suffixes[3] = { "", PERSIST_TMP_SUFFIX, PERSIST_BAK_SUFFIX };
	for (const char *suffix : suffixes) {
		g_fs.files.erase(std::string(CFG_PATH) + suffix);
		g_fs.files.erase(std::string(FORK_CFG_FILE) + suffix);
	}
}

/* filter.loop(); reports whether it wrote the config. Its lazy save writes a version 7 file, here to a scratch
 * filesystem: only the attempt counts. What it stores is ForkConfig::saveNow()'s container. */
static std::string runLoop()
{
	NativeFS scratch;
	DeadPairFilter &pairs = g_filter->deadPairs();
	const bool pairs_on = pairs.isEnabled();
	pairs.setEnabled(pairsRun(*g_filter));   /* the loop ages them */
	g_filter->loop(&scratch);
	pairs.setEnabled(pairs_on);
	if (scratch.write_open_attempts == 0) {
		return "save=0";
	}
	g_saved_v7 = v7Image();
	g_saved_more = savedMore();
	if (!saveStaged(&g_fs, FORK_CFG_FILE, writeContainer, NULL, usableContainer, NULL, usableContainer, NULL)) {
		fprintf(stderr, "oracle: the fork store did not save\n");
		abort();
	}
	g_fs.files.erase(CFG_PATH);
	g_filter->forkClearDirty();
	return "save=1";
}

static std::string fileReply(const std::string &path)
{
	auto it = g_fs.files.find(path);
	if (it == g_fs.files.end()) {
		return "ok none";
	}
	return "ok hex=" + toHex(it->second.data(), it->second.size());
}

static std::string cmdCfg(const Args &a)
{
	if (a.size() == 2 && a[1] == "get") {
		if (g_fs.exists(FORK_CFG_FILE)) {
			return "ok hex=" + g_saved_v7 + g_saved_more;
		}
		return fileReply(CFG_PATH);
	}
	if (a.size() == 2 && a[1] == "rm") {
		removeConfigFiles();
		return "ok";
	}
	if ((a.size() == 2 || a.size() == 3) && a[1] == "put") {
		std::vector<uint8_t> bytes;
		if (a.size() == 3 && !fromHex(a[2], bytes)) {
			return err("bad hex");
		}
		removeConfigFiles();
		g_fs.files[CFG_PATH] = bytes;
		return "ok";
	}
	return err("usage: cfg get|put [<hex>]|rm");
}

static std::string cmdFs(const Args &a)
{
	if (a.size() == 2 && a[1] == "ls") {
		std::string out = "ok";
		for (auto &f : g_fs.files) {
			out += " " + esc(f.first.c_str(), true) + "=" + std::to_string(f.second.size());
		}
		return out;
	}
	std::string path;
	if (a.size() < 3 || !unesc(a[2], path) || path.empty()) {
		return err("usage: fs ls|get <path>|put <path> [<hex>]|rm <path>");
	}
	if (a.size() == 3 && a[1] == "get") {
		return fileReply(path);
	}
	if (a.size() == 3 && a[1] == "rm") {
		g_fs.files.erase(path);
		return "ok";
	}
	if ((a.size() == 3 || a.size() == 4) && a[1] == "put") {
		std::vector<uint8_t> bytes;
		if (a.size() == 4 && !fromHex(a[3], bytes)) {
			return err("bad hex");
		}
		g_fs.files[path] = bytes;
		return "ok";
	}
	return err("usage: fs ls|get <path>|put <path> [<hex>]|rm <path>");
}

static std::string cmdDump()
{
	FilterRules &f = *g_filter;
	char b[256];
	snprintf(b, sizeof(b),
		 "ok enabled=%d rl=%u lim=%" PRIu32 " cache=%d abort=%" PRIu32 " saved=%" PRIu64
		 " eval=%" PRIu64 " rules=%d chans=%d",
		 f.isEnabled() ? 1 : 0, f.getAdvertRatelimit(), f.getLimiterDrops(),
		 f.getAdvertCacheCount(), f.getBudgetAborts(), f.getAirSavedMs(), f.getAirEvaluatedMs(),
		 f.getNumRules(), f.getNumChannels());
	std::string out = b;
	for (int i = 0; i < f.getNumRules(); i++) {
		const FilterRule *r = f.getRule(i);
		std::string path = std::to_string(r->path.count) + ":" + std::to_string(r->path.pos) + ":";
		for (int e = 0; e < r->path.count && e < FILTER_PATH_HASH_SLOTS; e++) {
			path += (e ? "," : "") + toHex(r->path.bytes[e], r->path.len[e] <= 4 ? r->path.len[e] : 4);
		}
		snprintf(b, sizeof(b),
			 " rule=%d en=%d act=%s type=%04x route=%u hops=%s len=%s snr=%s path=%s hsize=%x"
			 " cmask=%08" PRIx32 " chash=%02x cflags=%x",
			 i, r->enabled ? 1 : 0, actName(r->action),
			 (unsigned)(r->type_mask | (r->type_mask_hi << 8)), r->route_mask,
			 ivText(r->hops, false).c_str(), ivText(r->len, false).c_str(),
			 ivText(r->snr, true).c_str(), path.c_str(), r->hash_size_mask, r->chan_mask,
			 r->chan_hash, r->chan_flags);
		out += b;
		out += " sender=" + esc(r->sender, true);
		out += " text=" + esc(r->text, true);
		out += " region=" + esc(r->regions, true);
		snprintf(b, sizeof(b),
			 " prob=%u thr=%u hits=%" PRIu32 " air=%" PRIu64 " tpass=%" PRIu32 " tseen=%d"
			 " tlast=%" PRIu64,
			 r->prob, r->throttle, r->hits, r->air_ms, r->throttle_pass,
			 r->throttle_seen ? 1 : 0, r->throttle_last_ms);
		out += b;
	}
	for (int i = 0; i < f.getNumChannels(); i++) {
		const FilterChannel *c = f.getChannel(i);
		out += " chan=" + std::to_string(i) + " name=" + esc(c->name, true);
		out += " secret=" + toHex(c->secret, sizeof(c->secret));
		snprintf(b, sizeof(b), " slen=%u hash=%02x", c->secret_len, c->hash);
		out += b;
	}
	return out;
}

/* The state of what a version 7 file does not hold: dead pairs, the spam scorer, src= and rssi=. */
static std::string cmdMore()
{
	FilterRules &f = *g_filter;
	const DeadPairFilter &d = f.deadPairs();
	char b[256];
	snprintf(b, sizeof(b),
		 "ok dp=%d pairs=%d dead=%d refreq=%" PRIu32 " refanon=%" PRIu32 " probes=%" PRIu32
		 " timedout=%" PRIu32 " spam=%u:%u scored=%" PRIu32 " flagged=%" PRIu32 " dropped=%" PRIu32
		 " warm=%" PRIu32,
		 d.isEnabled() ? 1 : 0, d.numUsed(), d.numDead(), d.refusedReq(), d.refusedAnon(), d.probes(),
		 d.timedOut(), f.getSpamMode(), f.getSpamThreshold(), f.getSpamScored(), f.getSpamFlagged(),
		 f.getSpamDropped(), f.spamWarmRemaining());
	std::string out = b;
	for (int i = 0; i < f.getNumRules(); i++) {
		const FilterRule &r = *f.getRule(i);
		if (r.src_count != 0 || r.rssi.flags != 0) {
			out += " rule=" + std::to_string(i) + moreOfRule(r);
		}
	}
	return out;
}

static std::string dispatch(const std::string &line)
{
	if (line.empty()) {
		return err("empty line");
	}
	for (unsigned char c : line) {
		if (c < 0x20 || c > 0x7e) {
			return err("raw byte outside printable ASCII");
		}
	}
	size_t sp = line.find(' ');
	std::string verb = line.substr(0, sp);
	if (verb == "cli" || verb == "jcli") {   /* the reference has one command word */
		return cmdCli(sp == std::string::npos ? "" : line.substr(sp + 1));
	}
	Args a;
	size_t start = 0;
	while (true) {
		size_t e = line.find(' ', start);
		a.push_back(line.substr(start, e - start));
		if (e == std::string::npos) {
			break;
		}
		start = e + 1;
	}
	for (auto &t : a) {
		if (t.empty()) {
			return err("empty field");
		}
	}
	if (verb == "version" && a.size() == 1) {
		return "ok pin=" ORACLE_PIN " cfgver=" + std::to_string(cfgVersion());
	}
	if (verb == "selftest" && a.size() == 1) {
		const char *bad = selftest();
		return bad ? err(std::string("selftest ") + bad) : "ok sha256 hmac aes mesh";
	}
	if (verb == "time") {
		return cmdTime(a, false);
	}
	if (verb == "adv") {
		return cmdTime(a, true);
	}
	if (verb == "region") {
		return cmdRegion(a);
	}
	if (verb == "self") {
		return cmdSelf(a);
	}
	if (verb == "switch") {
		return cmdSwitch(a);
	}
	if (verb == "rx") {
		return cmdRx(a);
	}
	if (verb == "loop" && a.size() == 1) {
		return "ok " + runLoop();
	}
	if (verb == "flush" && a.size() == 1) {
		clockTo(g_now + LAZY_SAVE_DELAY_MS);
		std::string s = runLoop();
		return "ok t=" + std::to_string(g_now) + " " + s;
	}
	if (verb == "cfg") {
		return cmdCfg(a);
	}
	if (verb == "fs") {
		return cmdFs(a);
	}
	if (verb == "reboot" && a.size() == 1) {
		powerCycle();
		return "ok";
	}
	if (verb == "wipe" && a.size() == 1) {
		g_fs.files.clear();
		powerCycle();
		return "ok";
	}
	if (verb == "dump" && a.size() == 1) {
		return cmdDump();
	}
	if (verb == "more" && a.size() == 1) {
		return cmdMore();
	}
	return err("unknown command");
}

int main()
{
	const char *bad = selftest();
	if (bad) {
		fprintf(stderr, "oracle: crypto selftest failed: %s\n", bad);
		return 2;
	}
	/* The build's capacities (PacketFilterConfig.h), for a harness comparing two drivers. */
	fprintf(stderr, "capacity rules=%d channels=%d bucket=%d pairs=%d\n", FILTER_MAX_RULES,
		FILTER_MAX_CHANNELS, FILTER_ADVERT_BUCKET_BYTES, DEADPAIR_SLOTS);
	static OracleMesh mesh;
	static const uint8_t default_self[PUB_KEY_SIZE] = {
		0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee,
		0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee,
		0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee, 0xee,
	};
	memcpy(mesh.self_id.pub_key, default_self, PUB_KEY_SIZE);
	g_mesh = &mesh;
	powerCycle();

	std::string line;
	while (std::getline(std::cin, line)) {
		std::string reply = dispatch(line);
		fputs(reply.c_str(), stdout);
		fputc('\n', stdout);
		fflush(stdout);
	}
	delete g_filter;
	return 0;
}
