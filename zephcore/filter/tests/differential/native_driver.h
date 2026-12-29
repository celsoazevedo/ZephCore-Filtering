/*
 * SPDX-License-Identifier: MIT
 * Native driver: ZephCore's packet filter on ZephCore's mesh core, attached as the repeater attaches it
 * (support/filter_mesh.h), behind the line protocol of tests/oracle/PROTOCOL.md.
 *
 * NativeDriver::handle() takes one command line and returns its response line, without the LF. The
 * stdin/stdout program (native_main.cpp) and the in-process session replayer (unit/vectors_*_tests.cpp)
 * share it. Header-only; needs the mesh core, the cli-area filter sources, and the Identity members of
 * native_identity.h (every signature verifies, the shared secret is zero: PROTOCOL.md section 7).
 */

#pragma once

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <map>
#include <memory>
#include <string>
#include <vector>

#include <SHA256.h>
#include <mesh/Mesh.h>
#include <mesh/Utils.h>

#include "FilterCli.h"
#include "FilterCodec.h"
#include "PacketFilter.h"
#include "filter_mesh.h"

#ifndef NATIVE_DRIVER_PIN
#define NATIVE_DRIVER_PIN "unknown"
#endif

namespace native {

using filter_test::FilterFileStore;
using filter_test::FilterMesh;
using filter_test::FilterMeshRegion;

/* ---------------------------------------------------------------- text (PROTOCOL.md section 2) */

inline std::string esc(const uint8_t *p, size_t n, bool space)
{
	std::string out;
	for (size_t i = 0; i < n; i++) {
		const uint8_t c = p[i];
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

inline std::string escStr(const char *s, size_t cap, bool space)
{
	return esc((const uint8_t *)s, strnlen(s, cap), space);
}

inline int hexVal(char c)
{
	if (c >= '0' && c <= '9') return c - '0';
	if (c >= 'a' && c <= 'f') return c - 'a' + 10;
	if (c >= 'A' && c <= 'F') return c - 'A' + 10;
	return -1;
}

inline bool unesc(const std::string &in, std::string &out)
{
	out.clear();
	for (size_t i = 0; i < in.size(); i++) {
		char c = in[i];
		if (c != '\\') {
			out += c;
			continue;
		}
		if (++i >= in.size()) return false;
		c = in[i];
		if (c == '\\') {
			out += '\\';
		} else if (c == 'n') {
			out += '\n';
		} else if (c == 'r') {
			out += '\r';
		} else if (c == 'x' && i + 2 < in.size() && hexVal(in[i + 1]) >= 0 && hexVal(in[i + 2]) >= 0) {
			out += (char)(hexVal(in[i + 1]) * 16 + hexVal(in[i + 2]));
			i += 2;
		} else {
			return false;
		}
	}
	return true;
}

inline std::string toHex(const uint8_t *p, size_t n)
{
	static const char d[] = "0123456789abcdef";
	std::string out;
	for (size_t i = 0; i < n; i++) {
		out += d[p[i] >> 4];
		out += d[p[i] & 15];
	}
	return out;
}

inline bool fromHex(const std::string &s, std::vector<uint8_t> &out)
{
	out.clear();
	if (s.size() % 2) return false;
	for (size_t i = 0; i < s.size(); i += 2) {
		const int hi = hexVal(s[i]);
		const int lo = hexVal(s[i + 1]);
		if (hi < 0 || lo < 0) return false;
		out.push_back((uint8_t)(hi * 16 + lo));
	}
	return true;
}

/* Unsigned decimal, at most hi. */
inline bool parseU64(const std::string &s, uint64_t hi, uint64_t *out)
{
	if (s.empty()) return false;
	uint64_t v = 0;
	for (char c : s) {
		if (c < '0' || c > '9') return false;
		const uint64_t d = (uint64_t)(c - '0');
		if (v > (UINT64_MAX - d) / 10) return false;
		v = v * 10 + d;
	}
	if (v > hi) return false;
	*out = v;
	return true;
}

/* Decimal with an optional leading '-', within [lo, hi]. */
inline bool parseInt(const std::string &s, int32_t lo, int32_t hi, int32_t *out)
{
	const bool neg = !s.empty() && s[0] == '-';
	uint64_t v;
	if (!parseU64(neg ? s.substr(1) : s, 1ull << 32, &v)) return false;
	const int64_t x = neg ? -(int64_t)v : (int64_t)v;
	if (x < lo || x > hi) return false;
	*out = (int32_t)x;
	return true;
}

inline const char *actName(int a)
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

/* ---------------------------------------------------------------- regions */

/* The repeater's region map as the protocol uses it: `region put <name>` (RegionMap::putRegion with the root
 * as parent), the wildcard, a defined region by its exact stored name (rx region=), and the CLI's name
 * resolution (RegionMap::findByNamePrefix through RepeaterFilter.cpp's RegionResolver). */
class RegionTable : public FilterRegionResolver {
public:
	virtual bool put(const char *name) = 0;
	virtual const FilterMeshRegion *wildcard() = 0;
	virtual const FilterMeshRegion *byStoredName(const char *name) = 0;

protected:
	~RegionTable() = default;
};

/* helpers/RegionMap.cpp restated: putRegion(), findByName(), findByNamePrefix(), is_name_char(). Used where
 * the real file cannot be compiled (it needs the Zephyr fs headers); native_main.cpp checks it against the
 * real RegionMap on every call. */
class RuleRegionTable final : public RegionTable {
public:
	static const int MAX_ENTRIES = 32;   /* MAX_REGION_ENTRIES */

	RuleRegionTable()
	{
		memset(_entries, 0, sizeof(_entries));
		memset(&_wild, 0, sizeof(_wild));
		strcpy(_wild.name, "*");
	}

	static bool isNameChar(uint8_t c)
	{
		return c == '-' || c == '$' || c == '#' || (c >= '0' && c <= '9') || c >= 'A';
	}

	bool put(const char *name) override
	{
		for (const char *sp = name; *sp; sp++) {
			if (!isNameChar((uint8_t)*sp)) return false;
		}
		FilterMeshRegion *r = findByName(name);
		if (r != NULL) return r->id != 0;   /* re-parenting under the root; the root itself is refused */
		if (_count >= MAX_ENTRIES) return false;
		r = &_entries[_count++];
		r->id = _next_id++;
		size_t i = 0;
		while (i < sizeof(r->name) - 1 && name[i]) {
			r->name[i] = name[i];
			i++;
		}
		r->name[i] = 0;
		return true;
	}

	const FilterMeshRegion *wildcard() override { return &_wild; }

	const FilterMeshRegion *byStoredName(const char *name) override
	{
		for (int i = 0; i < _count; i++) {
			if (strcmp(name, _entries[i].name) == 0) return &_entries[i];
		}
		return NULL;
	}

	const char *resolveRegion(const char *typed) override
	{
		const FilterMeshRegion *r = findByNamePrefix(typed);
		return r ? r->name : NULL;
	}

	FilterMeshRegion *findByName(const char *name)
	{
		if (strcmp(name, "*") == 0) return &_wild;
		if (*name == '#') name++;
		for (int i = 0; i < _count; i++) {
			if (strcmp(name, skipHash(_entries[i].name)) == 0) return &_entries[i];
		}
		return NULL;
	}

	FilterMeshRegion *findByNamePrefix(const char *prefix)
	{
		if (strcmp(prefix, "*") == 0) return &_wild;
		if (*prefix == '#') prefix++;
		FilterMeshRegion *partial = NULL;
		const size_t n = strlen(prefix);
		for (int i = 0; i < _count; i++) {
			const char *name = skipHash(_entries[i].name);
			if (strcmp(prefix, name) == 0) return &_entries[i];
			if (strncmp(prefix, name, n) == 0) partial = &_entries[i];
		}
		return partial;
	}

	int count() const { return _count; }
	const FilterMeshRegion &entry(int i) const { return _entries[i]; }

private:
	static const char *skipHash(const char *name) { return *name == '#' ? name + 1 : name; }

	FilterMeshRegion _entries[MAX_ENTRIES];
	FilterMeshRegion _wild;
	int _count = 0;
	uint16_t _next_id = 1;
};

/* ---------------------------------------------------------------- the mesh around the filter */

class HostClock : public mesh::MillisecondClock {
public:
	uint64_t now = 0;
	unsigned long getMillis() override { return (uint32_t)now; }
};

/* The airtime estimate and the RSSI are the rx command's air= and rssi= fields. */
class HostRadio : public mesh::Radio {
public:
	uint32_t air = 0;
	float rssi = 0;
	float getLastRSSI() const override { return rssi; }
	int recvRaw(uint8_t *, int) override { return 0; }
	uint32_t getEstAirtimeFor(int) override { return air; }
	float packetScore(float, int) override { return 0; }
	bool startSendRaw(const uint8_t *, int) override { return false; }
	bool isSendComplete() override { return true; }
	void onSendFinished() override {}
	bool isInRecvMode() const override { return true; }
};

class HostRng : public mesh::RNG {
public:
	void random(uint8_t *dest, size_t sz) override { memset(dest, 0, sz); }
};

class HostRtc : public mesh::RTCClock {
public:
	uint32_t getCurrentTime() override { return 0; }
	void setCurrentTime(uint32_t) override {}
};

/* No packet to spare: anything the core would originate (ACKs, path returns) is not sent. */
class HostPool : public mesh::PacketManager {
public:
	mesh::Packet *allocNew() override { return NULL; }
	void free(mesh::Packet *) override {}
	void queueOutbound(mesh::Packet *, uint8_t, uint32_t) override {}
	mesh::Packet *getNextOutbound(uint32_t) override { return NULL; }
	int getOutboundCount(uint32_t) const override { return 0; }
	int getOutboundTotal() const override { return 0; }
	int getFreeCount() const override { return 0; }
	mesh::Packet *getOutboundByIdx(int) override { return NULL; }
	mesh::Packet *removeOutboundByIdx(int) override { return NULL; }
	uint32_t getOutboundSchedule(int) const override { return 0; }
	uint8_t getOutboundPriority(int) const override { return 0; }
	uint8_t peekNextOutboundPriority(uint32_t) const override { return 0; }
};

/* Every packet is a first reception. */
class HostTables : public mesh::MeshTables {
public:
	bool wasSeen(const mesh::Packet *) override { return false; }
	void markSeen(const mesh::Packet *) override {}
	void clear(const mesh::Packet *) override {}
};

/* RuleSlot's throttle fields, which PacketFilter keeps private: dump reports them as the oracle does. An
 * explicit instantiation may name private members; get(RulesOf) then returns &PacketFilter::_rules. */
struct RulesOf {
	friend constexpr auto get(RulesOf);
};
template <class Tag, auto Member> struct Expose {
	friend constexpr auto get(Tag) { return Member; }
};
template struct Expose<RulesOf, &PacketFilter::_rules>;

/* ---------------------------------------------------------------- driver */

/* The repeater's config file (RepeaterDataStore::BASE_PATH + "/jfilter"), and the older ones that a boot without
 * it migrates (FilterFile.cpp): that of 1.18.3-f1 to 1.19.0-f1, and that of f1 and f2. */
static const char CFG_PATH[] = "/lfs/repeater/jfilter";
static const char PREV_PATH[] = "/lfs/repeater/filter_cfg";
static const char LEGACY_PATH[] = "/lfs/repeater/filter";

/* Largest clock value: k_uptime_get() is int64_t and the save deadline adds 3000 ms to it. */
static const uint64_t CLOCK_MAX = (uint64_t)INT64_MAX - (1ull << 32);

/* rx rssi=, in quarter-dBm: beyond the int16 dBm range on both sides, so the clamp can be reached. */
static const int32_t RSSI_LIMIT = 400000;

/* What the driver saw across the session, for the fuzzer's coverage summary (native_main.cpp prints it to
 * stderr). Not part of the protocol. */
struct Tally {
	unsigned long boots_fresh = 0, boots_loaded = 0, boots_salvaged = 0, boots_unknown = 0, boots_damaged = 0;
	unsigned long limiter_drops = 0, budget_aborts = 0, throttle_passes = 0, saves = 0;
};

class NativeDriver {
public:
	Tally tally;

	explicit NativeDriver(RegionTable &regions) : _regions(regions)
	{
		memset(_self, 0xee, sizeof(_self));
		powerCycle();
	}

	std::string handle(const std::string &line)
	{
		if (line.empty()) return err("empty line");
		for (unsigned char c : line) {
			if (c < 0x20 || c > 0x7e) return err("raw byte outside printable ASCII");
		}
		const size_t sp = line.find(' ');
		const std::string verb = line.substr(0, sp);
		if (verb == "cli" || verb == "jcli") {
			return cmdCli(verb == "cli" ? FILTER_CLI_WORD : FILTER_CLI_OLD_WORD,
				      sp == std::string::npos ? "" : line.substr(sp + 1));
		}

		std::vector<std::string> a;
		size_t start = 0;
		while (true) {
			const size_t e = line.find(' ', start);
			a.push_back(line.substr(start, e == std::string::npos ? std::string::npos : e - start));
			if (e == std::string::npos) break;
			start = e + 1;
		}
		for (const std::string &t : a) {
			if (t.empty()) return err("empty field");
		}
		if (verb == "version" && a.size() == 1) {
			return std::string("ok pin=") + NATIVE_DRIVER_PIN + " cfgver=" + std::to_string(cfgVersion());
		}
		if (verb == "selftest" && a.size() == 1) {
			const char *bad = selftest();
			return bad ? err(std::string("selftest ") + bad) : "ok sha256 hmac aes mesh";
		}
		if (verb == "time") return cmdTime(a, false);
		if (verb == "adv") return cmdTime(a, true);
		if (verb == "region") return cmdRegion(a);
		if (verb == "self") return cmdSelf(a);
		if (verb == "switch") return cmdSwitch(a);
		if (verb == "rx") return cmdRx(a);
		if (verb == "loop" && a.size() == 1) return "ok " + runLoop();
		if (verb == "flush" && a.size() == 1) {
			if (_clock.now > CLOCK_MAX - 3000) return err("clock beyond the int64 uptime");
			clockTo(_clock.now + 3000);
			const std::string s = runLoop();
			return "ok t=" + std::to_string(_clock.now) + " " + s;
		}
		if (verb == "cfg") return cmdCfg(a);
		if (verb == "fs") return cmdFs(a);
		if (verb == "reboot" && a.size() == 1) {
			powerCycle();
			return "ok";
		}
		if (verb == "wipe" && a.size() == 1) {
			_mesh->formatFileSystem();
			_other_files.clear();
			powerCycle();
			return "ok";
		}
		if (verb == "dump" && a.size() == 1) return cmdDump();
		if (verb == "more" && a.size() == 1) return cmdMore();
		return err("unknown command");
	}

	FilterMesh &mesh() { return *_mesh; }
	FilterFileStore &store() { return _store; }
	uint64_t now() const { return _clock.now; }

private:
	typedef std::vector<std::string> Args;

	RegionTable &_regions;
	HostClock _clock;
	HostRadio _radio;
	HostRng _rng;
	HostRtc _rtc;
	HostPool _pool;
	HostTables _tables;
	FilterFileStore _store;
	std::map<std::string, std::vector<uint8_t>> _other_files;   /* fs put of any other path */
	std::unique_ptr<FilterMesh> _mesh;
	uint8_t _self[PUB_KEY_SIZE];
	mesh::Packet _pkt;

	static std::string err(const std::string &why) { return "err " + why; }

	void clockTo(uint64_t t)
	{
		_clock.now = t;
		_mesh->uptime_ms = (int64_t)t;
	}

	/* A power cycle: a new RepeaterMesh on the same storage, uptime 0, then the filter part of begin(). */
	void powerCycle()
	{
		_mesh.reset();
		_mesh.reset(new FilterMesh(_radio, _clock, _rng, _rtc, _pool, _tables));
		memcpy(_mesh->self_id.pub_key, _self, PUB_KEY_SIZE);
		_mesh->begin();
		clockTo(0);
		_mesh->attach(_store, _regions);
		if (!_store.loaded) {
			tally.boots_fresh++;
		} else if (_store.last_load == FilterLoadResult::Loaded) {
			tally.boots_loaded++;
		} else if (_store.last_load == FilterLoadResult::Salvaged) {
			tally.boots_salvaged++;
		} else if (_store.last_load == FilterLoadResult::UnknownVersion) {
			tally.boots_unknown++;
		} else {
			tally.boots_damaged++;
		}
	}

	unsigned long throttlePasses() const
	{
		unsigned long n = 0;
		for (int i = 0; i < _mesh->_packet_filter.numRules(); i++) n += _mesh->_packet_filter.ruleStats(i).throttle_pass;
		return n;
	}

	/* The config version byte this implementation writes, read off a scratch save. */
	static int cfgVersion()
	{
		static PacketFilter f;
		f.resetEmpty();
		std::vector<uint8_t> bytes;
		filter_test::FilterMemWriter out(bytes);
		if (!f.save(out) || bytes.empty()) return -1;
		return bytes[0];
	}

	std::string cmdTime(const Args &a, bool relative)
	{
		if (a.size() == 1 && !relative) return "ok t=" + std::to_string(_clock.now);
		uint64_t v;
		if (a.size() != 2 || !parseU64(a[1], UINT64_MAX, &v)) return err("usage");
		uint64_t t = v;
		if (relative) {
			if (v > UINT64_MAX - _clock.now) return err("clock overflow");
			t = _clock.now + v;
		} else if (t < _clock.now) {
			return err("time goes backwards");
		}
		if (t > CLOCK_MAX) return err("clock beyond the int64 uptime");
		clockTo(t);
		return "ok t=" + std::to_string(_clock.now);
	}

	/* word: the command word the operator types. Both do the same. */
	std::string cmdCli(const char *word, const std::string &rest)
	{
		std::string text;
		if (!unesc(rest, text)) return err("bad escape");
		if (text.find('\0') != std::string::npos) return err("NUL in command");
		/* the serial console's line */
		const std::string command = std::string(word) + " " + text;
		char reply[filter_test::CLI_REPLY_SIZE];
		memset(reply, 0, sizeof(reply));
		if (!_mesh->handlePacketFilterCommand(command.c_str(), reply)) return err("not a filter command");
		return "ok " + escStr(reply, sizeof(reply), false);
	}

	std::string cmdRegion(const Args &a)
	{
		std::string name;
		if (a.size() != 2 || !unesc(a[1], name)) return err("usage");
		if (name.empty() || name.size() >= sizeof(FilterMeshRegion::name) || name == "none" ||
		    name.find('\0') != std::string::npos) {
			return err("bad region name");
		}
		if (!_regions.put(name.c_str())) return err("region rejected");
		return "ok";
	}

	std::string cmdSelf(const Args &a)
	{
		std::vector<uint8_t> key;
		if (a.size() != 2 || !fromHex(a[1], key) || key.empty() || key.size() > PUB_KEY_SIZE) {
			return err("usage");
		}
		memset(_self, 0, sizeof(_self));
		memcpy(_self, key.data(), key.size());
		memcpy(_mesh->self_id.pub_key, _self, PUB_KEY_SIZE);
		return "ok";
	}

	/* The filter has one switch, for all of it (PARITY #30). */
	static std::string cmdSwitch(const Args &a)
	{
		if (a.size() != 2 || (a[1] != "whole" && a[1] != "rules")) return err("usage: switch whole|rules");
		return a[1] == "whole" ? "ok" : err("the switch is for the whole filter");
	}

	std::string cmdRx(const Args &a)
	{
		static const char *const keys[6] = { "hex", "snr", "region", "air", "stock", "rssi" };
		std::string val[6];
		bool seen[6] = { false, false, false, false, false, false };
		for (size_t i = 1; i < a.size(); i++) {
			const size_t eq = a[i].find('=');
			int k = -1;
			for (int j = 0; j < 6 && eq != std::string::npos; j++) {
				if (a[i].compare(0, eq, keys[j]) == 0 && eq == strlen(keys[j])) k = j;
			}
			if (k < 0 || seen[k]) return err("bad field '" + a[i].substr(0, eq) + "'");
			seen[k] = true;
			val[k] = a[i].substr(eq + 1);
		}
		for (int j = 0; j < 5; j++) {   /* rssi is optional */
			if (!seen[j]) return err(std::string("missing ") + keys[j]);
		}
		std::vector<uint8_t> raw;
		int32_t snr_q, rssi_q = 0;
		uint64_t air_ms, stock_v;
		if (!fromHex(val[0], raw) || raw.empty() || raw.size() > MAX_TRANS_UNIT) {
			return err("hex must be 1..255 bytes");
		}
		if (!parseInt(val[1], -128, 127, &snr_q)) return err("snr must be -128..127");
		if (seen[5] && !parseInt(val[5], -RSSI_LIMIT, RSSI_LIMIT, &rssi_q)) {
			return err("rssi must be -400000..400000");
		}
		if (!parseU64(val[3], UINT32_MAX, &air_ms)) return err("air must be 0..4294967295");
		if (!parseU64(val[4], 1, &stock_v)) return err("stock must be 0|1");
		const FilterMeshRegion *region = NULL;
		if (val[2] == "*") {
			region = _regions.wildcard();
		} else if (val[2] != "none") {
			std::string name;
			if (!unesc(val[2], name) || (region = _regions.byStoredName(name.c_str())) == NULL) {
				return err("unknown region");
			}
		}

		/* Dispatcher::checkRecv(): one zero-filled packet slot, parsed by the core's own parser */
		memset(&_pkt, 0, sizeof(_pkt));
		uint8_t buf[MAX_TRANS_UNIT + 1];
		memset(buf, 0, sizeof(buf));
		memcpy(buf, raw.data(), raw.size());
		if (!_mesh->tryParsePacket(&_pkt, buf, (int)raw.size())) return "ok badpkt";
		_pkt._snr = (int8_t)snr_q;

		/* RepeaterMesh::onRecvPacket() derives the region; here it is given */
		_radio.air = (uint32_t)air_ms;
		_radio.rssi = rssi_q / 4.0f;
		_mesh->recv_pkt_region = region;
		_mesh->stock_checks_pass = stock_v != 0;
		const PacketFilter &f = _mesh->_packet_filter;
		const uint32_t lim0 = f.limiterDrops(), ab0 = f.budgetAborts();
		const unsigned long tp0 = throttlePasses();
		const mesh::DispatcherAction action = _mesh->receive(&_pkt);
		tally.limiter_drops += f.limiterDrops() - lim0;
		tally.budget_aborts += f.budgetAborts() - ab0;
		tally.throttle_passes += throttlePasses() - tp0;
		const filter_test::FilterMeshObserved &s = _mesh->seen;

		char out[160];
		snprintf(out, sizeof(out), "ok relay=%d hook=%s check=%s content=%s cand=%s dec=%s",
			 action != ACTION_RELEASE ? 1 : 0, s.hook < 0 ? "-" : (s.hook ? "1" : "0"),
			 s.check < 0 ? "-" : actName(s.check), s.content < 0 ? "-" : actName(s.content),
			 s.cand < 0 ? "-" : std::to_string(s.cand).c_str(), s.dec < 0 ? "-" : (s.dec ? "1" : "0"));
		return out;
	}

	/* RepeaterMesh::loop()'s filter part; reports whether it wrote the config. */
	std::string runLoop()
	{
		const unsigned before = _store.save_attempts;
		_mesh->runPacketFilterSave();
		tally.saves += _store.save_attempts - before;
		return std::string("save=") + (_store.save_attempts != before ? "1" : "0");
	}

	static std::string fileReply(bool exists, const std::vector<uint8_t> &bytes)
	{
		if (!exists) return "ok none";
		return "ok hex=" + toHex(bytes.data(), bytes.size());
	}

	std::string cmdCfg(const Args &a)
	{
		if (a.size() == 2 && a[1] == "get") return fileReply(_store.exists, _store.bytes);
		if (a.size() == 2 && a[1] == "rm") {
			_store.exists = false;
			_store.bytes.clear();
			removeOlder();
			return "ok";
		}
		if ((a.size() == 2 || a.size() == 3) && a[1] == "put") {
			std::vector<uint8_t> bytes;
			if (a.size() == 3 && !fromHex(a[2], bytes)) return err("bad hex");
			_store.bytes = bytes;
			_store.exists = true;
			removeOlder();
			return "ok";
		}
		return err("usage: cfg get|put [<hex>]|rm");
	}

	/* The older files are among the files `cfg put` and `cfg rm` remove (PROTOCOL.md section 4). */
	void removeOlder()
	{
		_store.prev_exists = false;
		_store.prev_bytes.clear();
		_store.legacy_exists = false;
		_store.legacy_bytes.clear();
	}

	/* Every file: the config file at CFG_PATH, the older ones at PREV_PATH and LEGACY_PATH, and whatever fs put
	 * stored elsewhere. */
	std::string cmdFs(const Args &a)
	{
		if (a.size() == 2 && a[1] == "ls") {
			std::map<std::string, size_t> all;
			for (const auto &f : _other_files) all[f.first] = f.second.size();
			if (_store.exists) all[CFG_PATH] = _store.bytes.size();
			if (_store.prev_exists) all[PREV_PATH] = _store.prev_bytes.size();
			if (_store.legacy_exists) all[LEGACY_PATH] = _store.legacy_bytes.size();
			std::string out = "ok";
			for (const auto &f : all) {
				out += " " + esc((const uint8_t *)f.first.data(), f.first.size(), true) + "=" +
				       std::to_string(f.second);
			}
			return out;
		}
		std::string path;
		if (a.size() < 3 || !unesc(a[2], path) || path.empty()) {
			return err("usage: fs ls|get <path>|put <path> [<hex>]|rm <path>");
		}
		const bool cfg = path == CFG_PATH;
		const bool prev = path == PREV_PATH;
		const bool legacy = path == LEGACY_PATH;
		if (a.size() == 3 && a[1] == "get") {
			if (cfg) return fileReply(_store.exists, _store.bytes);
			if (prev) return fileReply(_store.prev_exists, _store.prev_bytes);
			if (legacy) return fileReply(_store.legacy_exists, _store.legacy_bytes);
			const auto it = _other_files.find(path);
			return it == _other_files.end() ? "ok none" : fileReply(true, it->second);
		}
		if (a.size() == 3 && a[1] == "rm") {
			if (cfg) {
				_store.exists = false;
				_store.bytes.clear();
			} else if (prev) {
				_store.prev_exists = false;
				_store.prev_bytes.clear();
			} else if (legacy) {
				_store.legacy_exists = false;
				_store.legacy_bytes.clear();
			} else {
				_other_files.erase(path);
			}
			return "ok";
		}
		if ((a.size() == 3 || a.size() == 4) && a[1] == "put") {
			std::vector<uint8_t> bytes;
			if (a.size() == 4 && !fromHex(a[3], bytes)) return err("bad hex");
			if (cfg) {
				_store.bytes = bytes;
				_store.exists = true;
			} else if (prev) {
				_store.prev_bytes = bytes;
				_store.prev_exists = true;
			} else if (legacy) {
				_store.legacy_bytes = bytes;
				_store.legacy_exists = true;
			} else {
				_other_files[path] = bytes;
			}
			return "ok";
		}
		return err("usage: fs ls|get <path>|put <path> [<hex>]|rm <path>");
	}

	static std::string ivText(const FilterInterval &iv, bool sign)
	{
		char b[40];
		if (sign) {
			snprintf(b, sizeof(b), "%d:%d:%02x", (int16_t)iv.lo, (int16_t)iv.hi, iv.flags);
		} else {
			snprintf(b, sizeof(b), "%u:%u:%02x", iv.lo, iv.hi, iv.flags);
		}
		return b;
	}

	/* The state of what a version 7 file does not hold: dead pairs, the spam scorer, src= and rssi=. A build
	 * without the scorer has scored nothing. */
	std::string cmdMore()
	{
		PacketFilter &f = _mesh->_packet_filter;
		const DeadPairs &d = f.deadPairs(_clock.now);
		char b[256];
		snprintf(b, sizeof(b),
			 "ok dp=%d pairs=%d dead=%d refreq=%" PRIu32 " refanon=%" PRIu32 " probes=%" PRIu32
			 " timedout=%" PRIu32 " spam=%u:%u",
			 d.isEnabled() ? 1 : 0, d.numUsed(), d.numDead(), d.refusedReq(), d.refusedAnon(), d.probes(),
			 d.timedOut(), f.spamMode(), f.spamThreshold());
		std::string out = b;
#if FILTER_SPAM
		const SpamScorer &s = f.spam();
		snprintf(b, sizeof(b), " scored=%" PRIu32 " flagged=%" PRIu32 " dropped=%" PRIu32 " warm=%" PRIu32,
			 s.scored(), s.flagged(), s.dropped(), s.warmRemainingSeconds((uint32_t)(_clock.now / 1000)));
		out += b;
#else
		out += " scored=0 flagged=0 dropped=0 warm=21600";
#endif
		for (int i = 0; i < f.numRules(); i++) {
			const FilterRule &r = f.rule(i);
			if (r.src_count == 0 && r.rssi.flags == 0) continue;
			out += " rule=" + std::to_string(i) + " src=" + toHex(r.src, r.src_count) +
			       " rssi=" + ivText(r.rssi, true);
		}
		return out;
	}

	std::string cmdDump()
	{
		PacketFilter &f = _mesh->_packet_filter;
		auto &slots = f.*get(RulesOf());
		char b[256];
		snprintf(b, sizeof(b),
			 "ok enabled=%d rl=%u lim=%" PRIu32 " cache=%d abort=%" PRIu32 " saved=%" PRIu64
			 " eval=%" PRIu64 " rules=%d chans=%d",
			 f.isEnabled() ? 1 : 0, f.advertRatelimit(), f.limiterDrops(), f.advertCacheCount(_clock.now),
			 f.budgetAborts(), f.airSavedMs(), f.airEvaluatedMs(), f.numRules(), f.numChannels());
		std::string out = b;
		for (int i = 0; i < f.numRules(); i++) {
			const FilterRule &r = f.rule(i);
			const FilterRuleStats &st = f.ruleStats(i);
			std::string path = std::to_string(r.path.count) + ":" + std::to_string(r.path.pos) + ":";
			for (int e = 0; e < r.path.count && e < FILTER_PATH_SLOTS; e++) {
				path += (e ? "," : "") +
					toHex(r.path.bytes[e], r.path.len[e] <= 4 ? r.path.len[e] : 4);
			}
			snprintf(b, sizeof(b),
				 " rule=%d en=%d act=%s type=%04x route=%u hops=%s len=%s snr=%s path=%s hsize=%x"
				 " cmask=%08" PRIx32 " chash=%02x cflags=%x",
				 i, r.enabled ? 1 : 0, actName(r.action), (unsigned)r.type_mask, r.route_mask,
				 ivText(r.hops, false).c_str(), ivText(r.len, false).c_str(),
				 ivText(r.snr, true).c_str(), path.c_str(), r.hash_size_mask, r.chan_mask, r.chan_hash,
				 r.chan_flags);
			out += b;
			out += " sender=" + escStr(r.sender, sizeof(r.sender), true);
			out += " text=" + escStr(r.text, sizeof(r.text), true);
			out += " region=" + escStr(r.regions, sizeof(r.regions), true);
			snprintf(b, sizeof(b),
				 " prob=%u thr=%u hits=%" PRIu32 " air=%" PRIu64 " tpass=%" PRIu32 " tseen=%d"
				 " tlast=%" PRIu64,
				 r.prob, r.throttle, st.hits, st.air_ms, st.throttle_pass,
				 slots[i].throttle_seen ? 1 : 0, slots[i].throttle_last_ms);
			out += b;
		}
		for (int i = 0; i < f.numChannels(); i++) {
			const FilterChannel &c = f.channel(i);
			out += " chan=" + std::to_string(i) + " name=" + escStr(c.name, sizeof(c.name), true);
			out += " secret=" + toHex(c.secret, sizeof(c.secret));
			snprintf(b, sizeof(b), " slen=%u hash=%02x", c.secret_len, c.hash);
			out += b;
		}
		return out;
	}

	/* ---- selftest: FIPS 180-2, RFC 4231, FIPS-197 / SP 800-38A, MeshCore */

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

	/* One block through Utils::encrypt and back through Utils::decrypt (AES-128-ECB, the key's first 16 bytes). */
	static bool aesKat(const char *key_hex, const char *pt_hex, const char *ct_hex)
	{
		std::vector<uint8_t> key, pt;
		fromHex(key_hex, key);
		fromHex(pt_hex, pt);
		uint8_t secret[PUB_KEY_SIZE] = { 0 };
		memcpy(secret, key.data(), 16);
		uint8_t ct[16], back[16];
		if (mesh::Utils::encrypt(secret, ct, pt.data(), 16) != 16) return false;
		if (mesh::Utils::decrypt(secret, back, ct, 16) != 16) return false;
		return sameHex(ct, ct_hex) && memcmp(back, pt.data(), 16) == 0;
	}

	static const char *selftest()
	{
		uint8_t h[32];
		const char *abc448 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
		mesh::Utils::sha256(h, 32, (const uint8_t *)"", 0);
		if (!sameHex(h, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")) return "sha256";
		mesh::Utils::sha256(h, 32, (const uint8_t *)"abc", 3);
		if (!sameHex(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) return "sha256";
		mesh::Utils::sha256(h, 32, (const uint8_t *)abc448, (int)strlen(abc448));
		if (!sameHex(h, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1")) return "sha256";
		mesh::Utils::sha256(h, 32, (const uint8_t *)"ab", 2, (const uint8_t *)"c", 1);
		if (!sameHex(h, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")) return "sha256";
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
		uint8_t secret[32] = { 0 };
		std::vector<uint8_t> psk;
		fromHex("8b3387e9c5cdea6ac9e5edbaa115cd72", psk);
		memcpy(secret, psk.data(), 16);
		mesh::Utils::sha256(h, 1, secret, 16);
		if (h[0] != 0x11) return "mesh";
		const char *msg = "....\0Alice: hello";
		uint8_t enc[64], dec[64];
		const int n = mesh::Utils::encryptThenMAC(secret, enc, (const uint8_t *)msg, 17);
		const int m = mesh::Utils::MACThenDecrypt(secret, dec, enc, n);
		if (n != 2 + 32 || m != 32 || memcmp(dec, msg, 17) != 0) return "mesh";
		enc[0] ^= 1;
		if (mesh::Utils::MACThenDecrypt(secret, dec, enc, n) != 0) return "mesh";
		return NULL;
	}
};

}
