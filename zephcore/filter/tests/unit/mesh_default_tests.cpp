/*
 * SPDX-License-Identifier: MIT
 * A node with no saved filter configuration, through ZephCore's real receive path and the repeater's load and
 * save decisions (support/filter_mesh.h): the filter is off until `filter on` (PARITY.md #13).
 *
 * Pins a deliberate difference from the reference, whose fresh node is on and decrypts Public. The saved files
 * are the reference's recorded first-boot file (tests/differential/sessions/10-persistence.session) and the
 * same with the enabled byte (offset 1) 0.
 */

#include "test.h"
#include "mesh_fixture.h"
#include "filter_mesh.h"

#include <string.h>

#include <string>

using namespace filter_test;

namespace {

const uint32_t TS = 1700000000;
const char *const FRESH_ON_HEX =
	"070100010000005075626c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd72000000000000000000000000000000001011";
const char *const FRESH_OFF_HEX =
	"070000010000005075626c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd72000000000000000000000000000000001011";

struct NoRegions final : FilterRegionResolver {
	const char *resolveRegion(const char *) override { return NULL; }
};

/* One power-on of the repeater on `store`, as begin() loads the filter; floods arrive unscoped. */
struct Boot : BasicMeshFixture<FilterMesh> {
	NoRegions regions;
	FilterMeshRegion wildcard{0, "*"};

	explicit Boot(FilterFileStore &store)
	{
		mesh.attach(store, regions);
		mesh.recv_pkt_region = &wildcard;
	}

	std::string cli(const char *args)
	{
		char reply[CLI_REPLY_SIZE] = { 0 };
		const std::string command = std::string("filter") + (args[0] ? " " : "") + args;
		CHECK(mesh.handlePacketFilterCommand(command.c_str(), reply));
		return reply;
	}

	/* runPacketFilterSave() at uptime t, as loop() calls it */
	void loopAt(int64_t t)
	{
		mesh.uptime_ms = t;
		mesh.runPacketFilterSave();
	}
};

std::string status(const char *state)
{
	char want[FILTER_CLI_REPLY_MAX];
	snprintf(want, sizeof(want), "%s; rules 0/%d; chans 1/%d; ratelimit advert 0h; cache 0; limiter 0; aborted 0",
		 state, FILTER_MAX_RULES, FILTER_MAX_CHANNELS);
	return want;
}

/* A relayed flood packet: the received payload, our hash appended to the path. */
void checkRelayed(Boot &n, const mesh::Packet &in)
{
	const std::vector<Bytes> tx = n.transmitAll();
	CHECK(tx.size() == 1);
	const mesh::Packet out = fromWire(tx[0]);
	CHECK(payloadOf(out) == payloadOf(in));
	CHECK(out.path[in.getPathByteLen()] == n.selfHash());
}

mesh::Packet publicText(const char *sender, uint32_t ts)
{
	PacketSpec spec;
	spec.hops = 2;
	return makeGroupText(publicChannel(), ts, sender, "hello", spec);
}

}

TEST(mesh_fresh_off, "FILT-MESH-013", "A fresh node decrypts nothing and relays everything, rules included; after filter on it decrypts Public and judges")
{
	FilterFileStore store;
	Boot n(store);
	CHECK(n.cli("") == status("off"));

	/* Public is stored, but no key is offered while off */
	const mesh::Packet a = publicText("Alice", TS);
	n.receive(a);
	CHECK(n.mesh.seen.cand == 0 && n.mesh.seen.dec == 0 && n.mesh.seen.content == -1);
	CHECK(n.mesh.seen.check == FILTER_ACT_ALLOW && n.mesh.seen.hook == 1);
	checkRelayed(n, a);

	/* a rule stored while off decides nothing */
	CHECK(n.cli("add sender=^Alice$") == "OK - rule 0 added");
	const mesh::Packet b = publicText("Alice", TS + 1);
	n.receive(b);
	CHECK(n.mesh.seen.cand == 0 && n.mesh.seen.content == -1 && n.mesh.seen.hook == 1);
	checkRelayed(n, b);
	PacketSpec spec;
	spec.hops = 1;
	const mesh::Packet adv = makeSignedAdvert(identityFromSeed(0x33), TS, fromHex("81"), spec);
	n.receive(adv);
	CHECK(n.mesh.seen.check == FILTER_ACT_ALLOW && n.mesh.seen.hook == 1);
	checkRelayed(n, adv);
	CHECK(n.mesh._packet_filter.ruleStats(0).hits == 0 && n.mesh._packet_filter.airEvaluatedMs() == 0);

	/* switched on: Public decrypts, the rule drops Alice and lets Bob through */
	CHECK(n.cli("on") == "OK - filter on");
	n.receive(publicText("Alice", TS + 2));
	CHECK(n.mesh.seen.cand == 1 && n.mesh.seen.dec == 1 && n.mesh.seen.content == FILTER_ACT_DROP);
	CHECK(n.mesh.seen.hook == -1 && n.transmitAll().empty());
	const mesh::Packet bob = publicText("Bob", TS + 3);
	n.receive(bob);
	CHECK(n.mesh.seen.cand == 1 && n.mesh.seen.dec == 1 && n.mesh.seen.content == FILTER_ACT_ALLOW);
	CHECK(n.mesh.seen.check == FILTER_ACT_ALLOW && n.mesh.seen.hook == 1);
	checkRelayed(n, bob);
	CHECK(n.mesh._packet_filter.ruleStats(0).hits == 1);
}

TEST(mesh_fresh_persist, "FILT-MESH-014", "A fresh node saves its store off; filter on survives a reboot, filter off too; an erase or a damaged header brings back off")
{
	FilterFileStore store;
	{
		/* first boot: Public saved 3 s later, with the filter off */
		Boot n(store);
		CHECK(n.mesh._packet_filter_save_at == 3000);
		n.loopAt(3000);
		CHECK(store.save_attempts == 1 && toHex(store.bytes) == FRESH_OFF_HEX);
		/* filter on is an edit: saved 3 s later, the reference's first-boot file */
		n.mesh.uptime_ms = 5000;
		CHECK(n.cli("on") == "OK - filter on");
		CHECK(n.mesh.msUntilPacketFilterSave() == 3000);
		n.loopAt(8000);
		CHECK(store.save_attempts == 2 && toHex(store.bytes) == FRESH_ON_HEX);
	}
	{
		/* reboot: on, nothing to save */
		Boot n(store);
		CHECK(store.loaded && store.last_load == FilterLoadResult::Loaded);
		CHECK(n.cli("") == status("on"));
		CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
		/* on and judging: the message is billed, and with no rule to read it not decrypted */
		n.radio.airtime = 7;
		n.receive(publicText("Alice", TS));
		CHECK(n.mesh.seen.cand == 0 && n.mesh.seen.check == FILTER_ACT_ALLOW);
		CHECK(n.mesh._packet_filter.airEvaluatedMs() == 7);
		/* filter off is saved too */
		CHECK(n.cli("off") == "OK - filter off");
		n.loopAt(3000);
		CHECK(store.save_attempts == 3 && toHex(store.bytes) == FRESH_OFF_HEX);
	}
	{
		Boot n(store);
		CHECK(store.last_load == FilterLoadResult::Loaded && n.cli("") == status("off"));
		CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
		/* on, then an erase before the save: the next boot is a first boot again */
		CHECK(n.cli("on") == "OK - filter on");
		CHECK(n.mesh.formatFileSystem());
		n.loopAt(3000);
		CHECK(store.save_attempts == 3 && !store.exists);
	}
	{
		Boot n(store);
		CHECK(!store.loaded && n.cli("") == status("off"));
		CHECK(n.mesh._packet_filter_save_at == 3000);
		n.loopAt(3000);
		CHECK(store.save_attempts == 4 && toHex(store.bytes) == FRESH_OFF_HEX);
	}
	{
		/* a file saved on whose header is damaged (cut short) loads the empty state: off, nothing to save */
		store.bytes = fromHex(FRESH_ON_HEX);
		store.bytes.resize(5);
		Boot n(store);
		CHECK(store.loaded && store.last_load == FilterLoadResult::Damaged);
		CHECK(!n.mesh._packet_filter.isEnabled() && n.mesh._packet_filter.numChannels() == 0);
		CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
	}
}

TEST(mesh_file_unreadable, "FILT-MESH-015", "A config file that exists but cannot be opened boots the empty state: off, no channels, nothing to save, the file kept")
{
	FilterFileStore store;
	store.exists = true;
	store.bytes = fromHex(FRESH_ON_HEX);
	store.open_fails = true;
	Boot n(store);
	CHECK(!store.loaded);
	CHECK(!n.mesh._packet_filter.isEnabled() && n.mesh._packet_filter.numChannels() == 0 && n.mesh._packet_filter.numRules() == 0);
	CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
	const mesh::Packet txt = publicText("Alice", TS);
	n.receive(txt);
	CHECK(n.mesh.seen.cand == 0 && n.mesh.seen.dec == 0 && n.mesh.seen.check == FILTER_ACT_ALLOW);
	checkRelayed(n, txt);
	n.loopAt(3000);
	CHECK(store.save_attempts == 0 && toHex(store.bytes) == FRESH_ON_HEX);
}

TEST(mesh_command_word, "FILT-MESH-025", "The hook takes filter, and jfilter as the same command, alone or before a space; other words pass on untouched")
{
	FilterFileStore store;
	Boot n(store);
	const char *const not_ours[] = { "filters", "filterx on", "filter\ton", "FILTER", "Filter on", "filte", "xfilter",
					 "jfilters list", "jfilterx", "jfilter\tlist", "JFILTER", "jjfilter", "jfilte", "j",
					 " filter", "" };
	for (const char *c : not_ours) {
		char reply[CLI_REPLY_SIZE];
		memset(reply, 0x5a, sizeof(reply));
		CHECK(!n.mesh.handlePacketFilterCommand(c, reply));
		CHECK(reply[0] == 0x5a);
	}
	CHECK(!n.mesh._packet_filter.isEnabled() && n.mesh._packet_filter_save_at == 3000);

	CHECK(n.cli("") == status("off"));
	CHECK(n.cli("on") == "OK - filter on");
	char reply[CLI_REPLY_SIZE] = { 0 };
	for (const char *word : { "filter", "jfilter" }) {
		const std::string w = word;
		CHECK(n.mesh.handlePacketFilterCommand((w + " on").c_str(), reply) && std::string(reply) == "OK - filter on");
		CHECK(n.mesh.handlePacketFilterCommand(w.c_str(), reply) && reply == status("on"));
		CHECK(n.mesh.handlePacketFilterCommand((w + "   ").c_str(), reply) && reply == status("on"));
		CHECK(n.mesh.handlePacketFilterCommand((w + "   off").c_str(), reply) &&
		      std::string(reply) == "OK - filter off");
		CHECK(n.mesh.handlePacketFilterCommand((w + " chan add").c_str(), reply) &&
		      std::string(reply) == "Err - usage: filter chan add <name> [<psk-hex>]");
	}
	CHECK(n.cli("chan add") == "Err - usage: filter chan add <name> [<psk-hex>]");
	CHECK(n.cli("chan del") == "Err - usage: filter chan del <name>");
}
