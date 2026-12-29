/*
 * SPDX-License-Identifier: MIT
 * Host mirror of the repeater's packet filter wiring: a mesh::Mesh that attaches a PacketFilter with the
 * calls, order and arguments of filter/RepeaterFilter.cpp and the filter hooks in app/RepeaterMesh.cpp, and
 * filter/FilterFile.cpp's load, migration and save decisions over an in-memory filesystem.
 *
 * What the firmware reads from its surroundings is an input here: the clock (k_uptime_get()), the arrival
 * region (recv_pkt_region), the radio's last RSSI and airtime estimate (the Radio passed in) and whether the
 * stock forwarding checks pass. Each mirrored piece names the firmware function it follows; keep it textually
 * close so the two can be compared line by line.
 *
 * Needs the mesh core (Mesh.cpp, Dispatcher.cpp, ContentionTracker.cpp) and the cli-area filter sources.
 */

#pragma once

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <string>
#include <vector>

#include <mesh/Mesh.h>

#include "FilterCli.h"
#include "PacketFilter.h"

namespace filter_test {

/* helpers/CommonCLI.h */
static const size_t CLI_REPLY_SIZE = 256;
static const size_t CLI_REMOTE_REPLY_SIZE = 161;

/* RepeaterFilter.cpp: a save follows the latest edit by this much. */
static const int64_t PACKET_FILTER_SAVE_DELAY_MS = 3000;

/* RepeaterFilter.cpp: handleCommand()'s smallest reply buffer: a remote reply after its 3-byte "xx|" header. */
static_assert(CLI_REMOTE_REPLY_SIZE - 3 >= FILTER_CLI_REPLY_MAX, "a filter reply needs FILTER_CLI_REPLY_MAX bytes");

/* The RegionEntry fields packetFilterRegion() reads (helpers/RegionMap.h): id 0 is the wildcard. */
struct FilterMeshRegion {
	uint16_t id;
	char name[31];

	bool isWildcard() const { return id == 0; }
};

/* RepeaterFilter.cpp packetFilterRegion(): the arrival region as the filter names it. */
inline const char *packetFilterRegion(const FilterMeshRegion *r)
{
	if (r == NULL) return NULL;
	return r->isWildcard() ? "unscoped" : r->name;
}

/* FilterFile.cpp: this filter's file, the one of 1.18.3-f1 to 1.19.0-f1, and the one of f1 and f2. */
static const char FILTER_FILE_NAME[] = "jfilter";
static const char FILTER_PREV_FILE_NAME[] = "filter_cfg";
static const char FILTER_LEGACY_FILE_NAME[] = "filter";

/* <base>/jfilter, <base>/filter_cfg, and the old <base>/filter of f1 and f2 (which upstream's FwdFilter now
 * writes), on an in-memory filesystem. The fault switches stand in for Zephyr fs errors. */
struct FilterFileStore {
	bool exists = false;          /* <base>/jfilter */
	std::vector<uint8_t> bytes;
	bool stat_fails = false;      /* fs_stat() fails with an error other than -ENOENT */
	bool open_fails = false;      /* fs_open() of the existing file fails */
	size_t read_fails_at = SIZE_MAX;   /* an fs_read() reaching this offset fails */
	bool write_fails = false;     /* zephcore_fs_atomic_write() fails: writer, sync or rename */
	bool format_fails = false;    /* RepeaterDataStore::formatFileSystem() fails */

	bool prev_exists = false;     /* <base>/filter_cfg */
	std::vector<uint8_t> prev_bytes;
	bool prev_stat_fails = false;
	bool prev_open_fails = false;
	size_t prev_read_fails_at = SIZE_MAX;
	bool prev_unlink_fails = false;   /* fs_unlink() of it fails */

	bool legacy_exists = false;
	std::vector<uint8_t> legacy_bytes;
	bool legacy_stat_fails = false;   /* fs_stat() of the old file fails with an error other than -ENOENT */
	bool legacy_open_fails = false;   /* fs_open() of the old file fails */
	bool legacy_read_fails = false;   /* its first fs_read(), or the fs_seek() back, fails */
	size_t legacy_read_fails_at = SIZE_MAX;   /* an fs_read() reaching this offset of the old file fails */

	/* Observations, not part of the firmware. */
	unsigned save_attempts = 0;   /* filterFileSave() calls */
	bool loaded = false;          /* the last filterFileLoad() reached PacketFilter::load() */
	bool migrated = false;        /* ... and read an older file */
	bool moved_prev = false;      /* ... which was filter_cfg */
	std::vector<std::string> unlinked;   /* every name passed to fs_unlink() */
	FilterLoadResult last_load = FilterLoadResult::Loaded;

	/* fs_unlink(<base>/name). The filter deletes filter_cfg and nothing else: any other name aborts. */
	int unlink(const char *name)
	{
		unlinked.push_back(name);
		if (strcmp(name, FILTER_PREV_FILE_NAME) != 0) abort();
		if (prev_unlink_fails) return -EIO;
		prev_exists = false;
		prev_bytes.clear();
		return 0;
	}

	/* RepeaterDataStore::formatFileSystem(): every file goes. */
	bool formatFileSystem()
	{
		if (format_fails) return false;
		exists = false;
		bytes.clear();
		prev_exists = false;
		prev_bytes.clear();
		legacy_exists = false;
		legacy_bytes.clear();
		return true;
	}
};

/* FilterFile.cpp FsReader over the stored bytes; a read reaching fail_at fails as fs_read() does. */
class FilterMemReader final : public FilterReader {
public:
	explicit FilterMemReader(const std::vector<uint8_t> &bytes, size_t fail_at = SIZE_MAX)
		: _bytes(bytes), _pos(0), _fail_at(fail_at)
	{
	}

	size_t read(uint8_t *buf, size_t len) override
	{
		if (len > 0 && _pos + len > _fail_at) {
			_failed = true;
			return 0;
		}
		const size_t left = _bytes.size() - _pos;
		const size_t n = len < left ? len : left;
		if (n > 0) memcpy(buf, _bytes.data() + _pos, n);
		_pos += n;
		return n;
	}

	bool failed() const { return _failed; }

private:
	const std::vector<uint8_t> &_bytes;
	size_t _pos;
	size_t _fail_at;
	bool _failed = false;
};

/* FilterFile.cpp FsWriter into the temp file's bytes. */
class FilterMemWriter final : public FilterWriter {
public:
	explicit FilterMemWriter(std::vector<uint8_t> &out) : _out(out) {}

	bool write(const uint8_t *buf, size_t len) override
	{
		_out.insert(_out.end(), buf, buf + len);
		return true;
	}

private:
	std::vector<uint8_t> &_out;
};

inline bool filterFileSave(const PacketFilter &filter, FilterFileStore &store);

/* FilterFile.cpp loadFrom(). */
inline bool loadFrom(PacketFilter &filter, const std::vector<uint8_t> &file, FilterFileStore &store,
		     size_t fail_at = SIZE_MAX)
{
	FilterMemReader in(file, fail_at);
	store.last_load = filter.load(in);
	store.loaded = true;
	return !in.failed();
}

/* FilterFile.cpp removePrev(). */
inline void removePrev(FilterFileStore &store)
{
	int rc = store.prev_stat_fails ? -EIO : (store.prev_exists ? 0 : -ENOENT);   /* fs_stat() */
	if (rc == -ENOENT) return;
	if (rc == 0) rc = store.unlink(FILTER_PREV_FILE_NAME);
	(void)rc;   /* a failure is only logged */
}

/* FilterFile.cpp migrateFrom(), for FILTER_PREV_FILE_NAME or FILTER_LEGACY_FILE_NAME. */
inline bool migrateFrom(PacketFilter &filter, FilterFileStore &store, const char *name, bool legacy)
{
	const bool prev = strcmp(name, FILTER_PREV_FILE_NAME) == 0;
	const std::vector<uint8_t> &file = prev ? store.prev_bytes : store.legacy_bytes;
	const size_t fail_at = prev ? store.prev_read_fails_at : store.legacy_read_fails_at;
	const bool exists = prev ? store.prev_exists : store.legacy_exists;
	const int rc = (prev ? store.prev_stat_fails : store.legacy_stat_fails) ? -EIO : (exists ? 0 : -ENOENT);
	if (rc == -ENOENT) return false;
	if (rc < 0) {
		filter.resetEmpty();
		return true;
	}
	if (prev ? store.prev_open_fails : store.legacy_open_fails) {   /* fs_open(&file, path, FS_O_READ) < 0 */
		filter.resetEmpty();
		return true;
	}
	bool read_ok;
	if (legacy) {
		/* fs_read(&file, &version, 1) */
		const bool read_fails = (!prev && store.legacy_read_fails) || fail_at == 0;
		const long n = read_fails ? -1 : (file.empty() ? 0 : 1);
		const uint8_t version = n == 1 ? file[0] : 0;
		if (n >= 0 && !(n == 1 && version == FILTER_FILE_VERSION)) {
			return false;
		}
		store.migrated = n == 1;
		/* n == 1 && fs_seek(&file, 0, FS_SEEK_SET) == 0 && loadFrom(...) */
		read_ok = n == 1 && loadFrom(filter, file, store, fail_at);
	} else {
		store.migrated = true;
		read_ok = loadFrom(filter, file, store, fail_at);
	}
	store.moved_prev = prev;
	if (!read_ok) {
		filter.resetEmpty();
		return true;
	}

	if (filterFileSave(filter, store)) {
		filter.markSaved();
		if (!legacy) removePrev(store);
	} else {
		/* An edit that changes nothing, so the deferred save tries once more. */
		filter.setAdvertRatelimit(filter.advertRatelimit());
	}
	return true;
}

/* FilterFile.cpp filterFileLoad(). */
inline void filterFileLoad(PacketFilter &filter, FilterFileStore &store)
{
	store.loaded = false;
	store.migrated = false;
	store.moved_prev = false;
	const int rc = store.stat_fails ? -EIO : (store.exists ? 0 : -ENOENT);   /* fs_stat(path, &ent) */
	if (rc == -ENOENT) {
		if (migrateFrom(filter, store, FILTER_PREV_FILE_NAME, false)) return;
		if (migrateFrom(filter, store, FILTER_LEGACY_FILE_NAME, true)) return;
		filter.resetFresh();
		return;
	}
	if (rc < 0) {
		filter.resetEmpty();
		return;
	}
	if (store.open_fails) {              /* fs_open(&file, path, FS_O_READ) < 0 */
		filter.resetEmpty();
		return;
	}
	const bool read_ok = loadFrom(filter, store.bytes, store, store.read_fails_at);
	if (!read_ok) return;   /* only logged: what was read is kept */
	removePrev(store);
}

/* FilterFile.cpp filterFileSave(): zephcore_fs_atomic_write() of save()'s bytes to <base>/jfilter, which
 * writes a temp file and renames it over the old one; on any failure the old file is left as it was. */
inline bool filterFileSave(const PacketFilter &filter, FilterFileStore &store)
{
	store.save_attempts++;
	std::vector<uint8_t> tmp;
	FilterMemWriter out(tmp);
	const bool write_ok = filter.save(out);
	if (!write_ok || store.write_fails) return false;
	store.bytes = tmp;
	store.exists = true;
	return true;
}

/* What the hooks saw during the last receive; -1 = not reached. Not part of the firmware. */
struct FilterMeshObserved {
	int check = -1;     /* checkPacket() verdict */
	int content = -1;   /* checkContent() verdict */
	int cand = -1;      /* searchChannelsByHash() result */
	int dec = -1;       /* 0 once candidates were asked for, 1 once onGroupDataRecv() ran */
	int hook = -1;      /* allowPacketForward() result */
};

class FilterMesh final : public mesh::Mesh {
public:
	FilterMesh(mesh::Radio &radio, mesh::MillisecondClock &ms, mesh::RNG &rng, mesh::RTCClock &rtc,
		   mesh::PacketManager &mgr, mesh::MeshTables &tables)
		: mesh::Mesh(radio, ms, rng, rtc, mgr, tables)
	{
	}

	/* ---- RepeaterMesh state (RepeaterMesh.h) */
	PacketFilter _packet_filter;
	int64_t _packet_filter_save_at = 0;   /* k_uptime_get() deadline of the pending save; 0 = none */

	/* ---- inputs: what the firmware reads from its surroundings */
	int64_t uptime_ms = 0;                           /* k_uptime_get() */
	const FilterMeshRegion *recv_pkt_region = NULL;  /* RepeaterMesh::onRecvPacket() derives it */
	/* allowPacketForward()'s stock refusals, between packetFilterDrops() and packetFilterCommits():
	 * repeatOff(), the flood hop limits, loop detection, the twin guard and roleAllowsForward(). */
	bool stock_checks_pass = true;

	FilterMeshObserved seen;

	/* The filter part of RepeaterMesh::begin(): the store and region map it uses, then loadPacketFilter(). */
	void attach(FilterFileStore &store, FilterRegionResolver &regions)
	{
		_store = &store;
		_regions = &regions;
		loadPacketFilter();
	}

	/* RepeaterFilter.cpp RepeaterMesh::handlePacketFilterCommand(); _regions stands for
	 * PacketFilterRegionResolver(region_map). */
	bool handlePacketFilterCommand(const char *command, char *reply)
	{
		const char *args = filterCliArgs(command);
		if (args == NULL) return false;

		filterCli(_packet_filter, *_regions, args, reply, k_uptime_get());

		if (_packet_filter.takeEdited()) _packet_filter_save_at = k_uptime_get() + PACKET_FILTER_SAVE_DELAY_MS;
		return true;
	}

	/* RepeaterFilter.cpp RepeaterMesh::loadPacketFilter(), from RepeaterMesh::begin(). */
	void loadPacketFilter()
	{
		filterFileLoad(_packet_filter, *_store);
		if (_packet_filter.takeEdited()) _packet_filter_save_at = k_uptime_get() + PACKET_FILTER_SAVE_DELAY_MS;
	}

	/* RepeaterFilter.cpp RepeaterMesh::runPacketFilterSave(), from RepeaterMesh::loop(). */
	void runPacketFilterSave()
	{
		if (_packet_filter_save_at != 0 && k_uptime_get() >= _packet_filter_save_at) flushPacketFilterSave();
	}

	/* RepeaterFilter.cpp RepeaterMesh::flushPacketFilterSave(), also from RepeaterMesh::flushPendingWrites(). */
	void flushPacketFilterSave()
	{
		if (_packet_filter_save_at == 0) return;
		_packet_filter_save_at = 0;
		if (_packet_filter.isDirty() && filterFileSave(_packet_filter, *_store)) {
			_packet_filter.markSaved();
		}
	}

	/* RepeaterFilter.cpp RepeaterMesh::msUntilPacketFilterSave(), folded into msUntilNextMaintenance(). */
	uint32_t msUntilPacketFilterSave() const
	{
		if (_packet_filter_save_at == 0) return mesh::MAINTENANCE_IDLE;
		const int64_t left = _packet_filter_save_at - k_uptime_get();
		return left > 0 ? (uint32_t)left : 0;
	}

	/* RepeaterFilter.cpp RepeaterMesh::erasePacketFilter(). */
	void erasePacketFilter()
	{
		_packet_filter_save_at = 0;
		_packet_filter.resetEmpty();
	}

	/* RepeaterMesh::formatFileSystem(): an erase cancels a pending filter save, whatever its outcome. */
	bool formatFileSystem()
	{
		erasePacketFilter();  // ZEPHCORE: the erased filter config is not written back before the reboot
		return _store->formatFileSystem();
	}

	/* One received packet through RepeaterMesh::onRecvPacket(), outside the radio path. */
	mesh::DispatcherAction receive(mesh::Packet *pkt) { return onRecvPacket(pkt); }

protected:
	/* RepeaterMesh::onRecvPacket(); recv_pkt_region, which the firmware sets in between, is an input here. */
	mesh::DispatcherAction onRecvPacket(mesh::Packet *pkt) override
	{
		seen = FilterMeshObserved();   /* observation, not firmware */
		packetFilterReceives(pkt);  // ZEPHCORE: first, while the radio's last RSSI is this packet's
		return Mesh::onRecvPacket(pkt);
	}

	/* RepeaterMesh::allowPacketForward(); the result is recorded. */
	bool allowPacketForward(const mesh::Packet *packet) override
	{
		return observeHook(repeaterAllowPacketForward(packet));
	}

	bool repeaterAllowPacketForward(const mesh::Packet *packet)
	{
		// ZEPHCORE: the packet filter is consulted before the stock checks.
		if (packetFilterDrops(packet)) return false;
		if (!stock_checks_pass) return false;  /* every stock refusal: see stock_checks_pass */
		if (packet->isRouteFlood() && recv_pkt_region == NULL) {
			return false;
		}
		// ZEPHCORE: the packet filter's dead pairs, in place of upstream's; its last word, so also the commit.
		if (!packetFilterCommits(packet)) return false;
		return true;
	}

	/* RepeaterFilter.cpp RepeaterMesh::packetFilterReceives(). */
	void packetFilterReceives(const mesh::Packet *packet)
	{
		_packet_filter.noteRxRssi(packet, _radio->getLastRSSI());
		_packet_filter.noteReply(packet, k_uptime_get());
		_packet_filter.clearContentVerdict();
	}

	/* RepeaterFilter.cpp RepeaterMesh::packetFilterCommits(). */
	bool packetFilterCommits(const mesh::Packet *packet)
	{
		const uint64_t now = k_uptime_get();
		const uint32_t air_ms = _packet_filter.isEnabled() ? _radio->getEstAirtimeFor(packet->getRawLength()) : 0;
		if (_packet_filter.refusesRequest(packet, now, self_id.pub_key[0], air_ms)) return false;
		_packet_filter.onForwardAllowed(packet, now);
		return true;
	}

	/* RepeaterFilter.cpp RepeaterMesh::packetFilterDrops(); the verdict is recorded. */
	bool packetFilterDrops(const mesh::Packet *packet)
	{
		const uint32_t air_ms = _packet_filter.isEnabled() ? _radio->getEstAirtimeFor(packet->getRawLength()) : 0;
		return observeCheck(_packet_filter.checkPacket(packet, k_uptime_get(),
							       packetFilterRegion(recv_pkt_region), air_ms)) == FILTER_ACT_DROP;
	}

	/* RepeaterFilter.cpp RepeaterMesh::searchChannelsByHash(); the count is recorded. */
	int searchChannelsByHash(const uint8_t *hash, mesh::GroupChannel channels[], int max_matches) override
	{
		return observeCandidates(_packet_filter.searchChannelsByHash(hash, channels, max_matches));
	}

	/* RepeaterFilter.cpp RepeaterMesh::onGroupDataRecv(); the verdict is recorded. */
	void onGroupDataRecv(mesh::Packet *packet, uint8_t type, const mesh::GroupChannel &channel, uint8_t *data,
			     size_t len) override
	{
		const uint32_t air_ms = _packet_filter.isEnabled() ? _radio->getEstAirtimeFor(packet->getRawLength()) : 0;
		if (observeContent(_packet_filter.checkContent(packet, type, channel, data, len, k_uptime_get(),
							       packetFilterRegion(recv_pkt_region), air_ms)) ==
		    FILTER_ACT_DROP) {
			packet->markDoNotRetransmit();
		}
	}

private:
	FilterFileStore _own_store;
	FilterFileStore *_store = &_own_store;   /* RepeaterMesh::_store (the datastore) */
	FilterRegionResolver *_regions = NULL;   /* RepeaterMesh::region_map, through RegionResolver */

	int64_t k_uptime_get() const { return uptime_ms; }

	uint8_t observeCheck(uint8_t v)
	{
		seen.check = v;
		return v;
	}

	uint8_t observeContent(uint8_t v)
	{
		seen.content = v;
		seen.dec = 1;
		return v;
	}

	int observeCandidates(int n)
	{
		seen.cand = n;
		seen.dec = 0;
		return n;
	}

	bool observeHook(bool v)
	{
		seen.hook = v ? 1 : 0;
		return v;
	}
};

}
