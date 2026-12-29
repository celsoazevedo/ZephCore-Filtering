/*
 * SPDX-License-Identifier: MIT
 * RepeaterFilter - the RepeaterMesh members that attach the packet filter (hooks in app/RepeaterMesh.cpp).
 * Ported from the filter hooks of the reference's examples/simple_repeater/MyMesh.cpp.
 *
 * Compiled only with CONFIG_ZEPHCORE_PACKET_FILTER. Main thread only.
 */

#include "RepeaterMesh.h"

#include <zephyr/kernel.h>

#include "FilterCli.h"
#include "FilterFile.h"

/* A save follows the latest edit by this much. */
#define PACKET_FILTER_SAVE_DELAY_MS 3000

/* handleCommand()'s smallest reply buffer: a remote reply after its 3-byte "xx|" header. */
static_assert(CLI_REMOTE_REPLY_SIZE - 3 >= FILTER_CLI_REPLY_MAX, "a filter reply needs FILTER_CLI_REPLY_MAX bytes");

namespace {

/* `filter ... region=` names, resolved as RegionMap::findByNamePrefix() does. */
class PacketFilterRegionResolver final : public FilterRegionResolver {
public:
	explicit PacketFilterRegionResolver(RegionMap &map) : _map(map) {}

	const char *resolveRegion(const char *typed) override
	{
		RegionEntry *r = _map.findByNamePrefix(typed);
		return r ? r->name : NULL;
	}

private:
	RegionMap &_map;
};

} /* namespace */

/* The arrival region as the filter names it: none, "unscoped" (the wildcard) or the region's name. */
static const char *packetFilterRegion(const RegionEntry *r)
{
	if (r == NULL) return NULL;
	return r->isWildcard() ? "unscoped" : r->name;
}

bool RepeaterMesh::packetFilterDrops(const mesh::Packet *packet)
{
	const uint32_t air_ms = _packet_filter.isEnabled() ? _radio->getEstAirtimeFor(packet->getRawLength()) : 0;
	return _packet_filter.checkPacket(packet, k_uptime_get(), packetFilterRegion(recv_pkt_region), air_ms) ==
	       FILTER_ACT_DROP;
}

/* Once per reception, before the seen table: the RSSI is the radio's last, which is this packet's unless another
 * one finished in the short gap since (as with the SNR); a reply revives its pairs, and the content verdict covers
 * one packet. */
void RepeaterMesh::packetFilterReceives(const mesh::Packet *packet)
{
	_packet_filter.noteRxRssi(packet, _radio->getLastRSSI());
	_packet_filter.noteReply(packet, k_uptime_get());
	_packet_filter.clearContentVerdict();
}

/* Asked when every other check has passed. False refuses a request to a dead pair; otherwise the packet is relayed. */
bool RepeaterMesh::packetFilterCommits(const mesh::Packet *packet)
{
	const uint64_t now = k_uptime_get();
	const uint32_t air_ms = _packet_filter.isEnabled() ? _radio->getEstAirtimeFor(packet->getRawLength()) : 0;
	if (_packet_filter.refusesRequest(packet, now, self_id.pub_key[0], air_ms)) return false;
	_packet_filter.onForwardAllowed(packet, now);
	return true;
}

int RepeaterMesh::searchChannelsByHash(const uint8_t *hash, mesh::GroupChannel channels[], int max_matches)
{
	return _packet_filter.searchChannelsByHash(hash, channels, max_matches);
}

void RepeaterMesh::onGroupDataRecv(mesh::Packet *packet, uint8_t type, const mesh::GroupChannel &channel,
				   uint8_t *data, size_t len)
{
	const uint32_t air_ms = _packet_filter.isEnabled() ? _radio->getEstAirtimeFor(packet->getRawLength()) : 0;
	if (_packet_filter.checkContent(packet, type, channel, data, len, k_uptime_get(),
					packetFilterRegion(recv_pkt_region), air_ms) == FILTER_ACT_DROP) {
		packet->markDoNotRetransmit();
	}
}

bool RepeaterMesh::handlePacketFilterCommand(const char *command, char *reply)
{
	const char *args = filterCliArgs(command);
	if (args == NULL) return false;

	PacketFilterRegionResolver regions(region_map);
	filterCli(_packet_filter, regions, args, reply, k_uptime_get());

	if (_packet_filter.takeEdited()) _packet_filter_save_at = k_uptime_get() + PACKET_FILTER_SAVE_DELAY_MS;
	return true;
}

void RepeaterMesh::loadPacketFilter()
{
	filterFileLoad(_packet_filter, _store->getBasePath());
	if (_packet_filter.takeEdited()) _packet_filter_save_at = k_uptime_get() + PACKET_FILTER_SAVE_DELAY_MS;
}

void RepeaterMesh::runPacketFilterSave()
{
	if (_packet_filter_save_at != 0 && k_uptime_get() >= _packet_filter_save_at) flushPacketFilterSave();
}

/* The pending save, if there is one, without waiting for its time. */
void RepeaterMesh::flushPacketFilterSave()
{
	if (_packet_filter_save_at == 0) return;
	_packet_filter_save_at = 0;
	if (_packet_filter.isDirty() && filterFileSave(_packet_filter, _store->getBasePath())) {
		_packet_filter.markSaved();
	}
}

/* Before the filesystem is erased: neither a pending save nor one of an edit before the reboot brings the erased
 * configuration back. */
void RepeaterMesh::erasePacketFilter()
{
	_packet_filter_save_at = 0;
	_packet_filter.resetEmpty();
}

uint32_t RepeaterMesh::msUntilPacketFilterSave() const
{
	if (_packet_filter_save_at == 0) return mesh::MAINTENANCE_IDLE;
	const int64_t left = _packet_filter_save_at - k_uptime_get();
	return left > 0 ? (uint32_t)left : 0;
}
