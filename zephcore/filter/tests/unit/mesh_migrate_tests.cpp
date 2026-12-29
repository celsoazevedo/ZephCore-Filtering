/*
 * SPDX-License-Identifier: MIT
 * The move of the filter's file to <base>/jfilter from <base>/filter (versions f1 and f2) and from
 * <base>/filter_cfg (1.18.3-f1 to 1.19.0-f1), through the repeater's boot load (support/filter_mesh.h's copy of
 * FilterFile.cpp): what an upgraded node keeps, what it writes, and what it deletes or leaves alone.
 *
 * Fixtures are independent of the code under test: the reference's recorded files from
 * tests/differential/sessions/10-persistence.session (a two-rule, two-channel file and the first-boot file),
 * variants of them derived by hand from the format (header: version, enabled, rules, channels, spare, window
 * u16 LE; 190-byte rule records closed by a CRC; 50-byte channel records), and upstream FwdFilter files
 * written by hand from FwdFilter::save() of ZephCore 1.18.3 (version 1) and 1.19.1 (version 2).
 */

#include "test.h"
#include "mesh_fixture.h"
#include "f1_loader.h"
#include "filter_mesh.h"

#include <stdio.h>

#include <string>
#include <vector>

using namespace filter_test;

namespace {

/* 10-persistence.session, the file after "A round trip of every field through the file": on, window 0,
 * rules 0 and 1, channels Public and #chan32. */
const char *const TWO_RULES_HEX =
	"0701020200000001026000020000000b00000000000000000000000000000000000000000000000000000000000000000000"
	"00000000000200000000015e580000000000000000000000000000000000000000000000000000000000005e790000000000"
	"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	"00000000000000546573744e6f7274682c756e73636f70656400000000000000000000000000000000000000005a94000100"
	"02000000000000040009001000f3ff00000b00a1000000b2c300000000000000000000010200000203060000000000000011"
	"0200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	"0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	"0000000000000000000000000000000000000000000000000000000000070009000000bf655075626c696300000000000000"
	"0000008b3387e9c5cdea6ac9e5edbaa115cd72000000000000000000000000000000001011236368616e3332000000000000"
	"000000aabbccddeeff00112233445566778899aabbccddeeff001122334455667788992013";
/* 10-persistence.session, the reference's first-boot file: on, Public. Version f1 wrote the same. */
const char *const F1_FIRST_BOOT_HEX =
	"070100010000005075626c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd72000000000000000000000000000000001011";
/* The same with the enabled byte 0: what a fresh node saves here. */
const char *const FRESH_OFF_HEX =
	"070000010000005075626c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd72000000000000000000000000000000001011";
/* FwdFilter::save(): 'F', version 1, enabled, req.limit 5, one repeater (ab), one source rule (12 > 34). */
const char *const FWD_FILTER_HEX = "46010105010101ab00001201340000000000";
/* 1.19.1's FwdFilter::save(): 'F', version 2, no pairs; what its boot load writes over a file it cannot read. */
const char *const FWD_TABLE_EMPTY_HEX = "46020000";
/* The same with one pair, 12 > 34: dead after 8 unanswered requests, 3 refused. */
const char *const FWD_TABLE_HEX = "4602010012000000344605030000c80000000000";

const char *const RULE0 =
	"forward type=txt,data hops=[2,*] chan=#chan32 region=TestNorth,unscoped sender=^X text=^y hits=0 air=0s";
const char *const RULE1 =
	"disabled drop route=direct len=(4,9) snr=[-3.25,*] path=^A1>B2C3$ hsize=2,3 chanhash=11 prob=7 throttle=9 "
	"hits=0 pass=0 air=0s";

const size_t HDR = FILTER_FILE_HEADER_BYTES;
const size_t RULE = FILTER_RULE_RECORD_BYTES;

struct NoRegions final : FilterRegionResolver {
	const char *resolveRegion(const char *) override { return NULL; }
};

/* One power-on of the repeater on `store`, as begin() loads the filter. */
struct Boot : BasicMeshFixture<FilterMesh> {
	NoRegions regions;

	explicit Boot(FilterFileStore &store) { mesh.attach(store, regions); }

	std::string cli(const char *args)
	{
		char reply[CLI_REPLY_SIZE] = { 0 };
		const std::string command = std::string("filter") + (args[0] ? " " : "") + args;
		CHECK(mesh.handlePacketFilterCommand(command.c_str(), reply));
		return reply;
	}

	PacketFilter &filter() { return mesh._packet_filter; }

	void loopAt(int64_t t)
	{
		mesh.uptime_ms = t;
		mesh.runPacketFilterSave();
	}
};

std::string status(const char *state, int rules, int chans, int hours)
{
	char want[FILTER_CLI_REPLY_MAX];
	snprintf(want, sizeof(want), "%s; rules %d/%d; chans %d/%d; ratelimit advert %dh; cache 0; limiter 0; aborted 0",
		 state, rules, FILTER_MAX_RULES, chans, FILTER_MAX_CHANNELS, hours);
	return want;
}

/* TWO_RULES_HEX with the enabled byte and the advert window (hours) set. */
Bytes twoRules(bool on, uint16_t hours)
{
	Bytes b = fromHex(TWO_RULES_HEX);
	b[1] = on ? 1 : 0;
	b[5] = (uint8_t)(hours & 0xff);
	b[6] = (uint8_t)(hours >> 8);
	return b;
}

/* A node that last ran f1 or f2: only the old file. */
FilterFileStore oldNode(const Bytes &file)
{
	FilterFileStore store;
	store.legacy_exists = true;
	store.legacy_bytes = file;
	return store;
}

/* A node that last ran 1.18.3-f1 to 1.19.0-f1: only filter_cfg. */
FilterFileStore prevNode(const Bytes &file)
{
	FilterFileStore store;
	store.prev_exists = true;
	store.prev_bytes = file;
	return store;
}

const std::vector<std::string> PREV_ONLY = { "filter_cfg" };

/* The two-rule state: every rule, both channels, the status line. */
void checkTwoRules(Boot &n, const char *state, int hours)
{
	CHECK(n.cli("") == status(state, 2, 2, hours));
	CHECK(n.cli("get 0") == RULE0);
	CHECK(n.cli("get 1") == RULE1);
	CHECK(n.cli("chan list") == "0:Public:11 1:#chan32:13");
}

}

TEST(mesh_migrate_f2, "FILT-MESH-016", "An f2 file at the old name, on or off, with rules, channels and a window: same state, jfilter written at boot with the same bytes, old file untouched")
{
	for (int on = 0; on <= 1; on++) {
		const Bytes old = twoRules(on != 0, 48);
		FilterFileStore store = oldNode(old);
		{
			Boot n(store);
			/* written during the load itself, before any command or loop */
			CHECK(store.migrated && store.last_load == FilterLoadResult::Loaded);
			CHECK(store.save_attempts == 1 && store.exists && store.bytes == old);
			CHECK(store.legacy_exists && store.legacy_bytes == old);
			CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
			checkTwoRules(n, on ? "on" : "off", 48);
		}
		{
			/* the next boot reads jfilter and writes nothing */
			Boot n(store);
			CHECK(store.loaded && !store.migrated && store.last_load == FilterLoadResult::Loaded);
			CHECK(store.save_attempts == 1);
			checkTwoRules(n, on ? "on" : "off", 48);
			/* an edit is saved to jfilter; the old file stays as f2 left it */
			n.mesh.uptime_ms = 1000;
			CHECK(n.cli("ratelimit advert 2") == "OK - advert ratelimit 2h");
			n.loopAt(4000);
			Bytes want = old;
			want[5] = 2;
			want[6] = 0;
			CHECK(store.save_attempts == 2 && store.bytes == want && store.legacy_bytes == old);
		}
	}
}

TEST(mesh_migrate_f1, "FILT-MESH-017", "The first-boot file of f1 (on, Public) at the old name stays on, and is written to jfilter at boot")
{
	FilterFileStore store = oldNode(fromHex(F1_FIRST_BOOT_HEX));
	Boot n(store);
	CHECK(store.migrated && store.last_load == FilterLoadResult::Loaded && store.save_attempts == 1);
	CHECK(toHex(store.bytes) == F1_FIRST_BOOT_HEX && toHex(store.legacy_bytes) == F1_FIRST_BOOT_HEX);
	CHECK(n.cli("") == status("on", 0, 1, 0));
	CHECK(n.cli("chan list") == "0:Public:11");
	CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
}

TEST(mesh_migrate_not_ours, "FILT-MESH-018", "An upstream FwdFilter file (1.18.3 or 1.19.1) or an empty file at the old name: a fresh node, the old file left alone")
{
	const Bytes inputs[] = { fromHex(FWD_FILTER_HEX), fromHex(FWD_TABLE_EMPTY_HEX), fromHex(FWD_TABLE_HEX), Bytes() };
	for (const Bytes &old : inputs) {
		FilterFileStore store = oldNode(old);
		Boot n(store);
		CHECK(!store.loaded && !store.migrated && store.save_attempts == 0 && !store.exists);
		CHECK(n.cli("") == status("off", 0, 1, 0));
		CHECK(n.mesh._packet_filter_save_at == 3000);
		n.loopAt(3000);
		CHECK(store.save_attempts == 1 && toHex(store.bytes) == FRESH_OFF_HEX);
		CHECK(store.legacy_exists && store.legacy_bytes == old);
	}
}

TEST(mesh_migrate_damaged, "FILT-MESH-019", "A damaged old file loads as it would from jfilter (header cut: empty and off; bad rule record: the rules before it) and that state is written at boot")
{
	{
		const Bytes old = fromHex("070102");
		FilterFileStore store = oldNode(old);
		Boot n(store);
		CHECK(store.migrated && store.last_load == FilterLoadResult::Damaged);
		CHECK(store.save_attempts == 1 && toHex(store.bytes) == "07000000000000" && store.legacy_bytes == old);
		CHECK(!n.mesh._packet_filter.isEnabled() && n.mesh._packet_filter.numChannels() == 0);
		CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
	}
	{
		/* rule 1's record fails its CRC: rule 0 and both channels load */
		Bytes old = twoRules(true, 0);
		old[HDR + RULE + 10] ^= 0x01;
		FilterFileStore store = oldNode(old);
		Boot n(store);
		CHECK(store.migrated && store.last_load == FilterLoadResult::Salvaged && store.save_attempts == 1);
		Bytes want(old.begin(), old.begin() + HDR + RULE);
		want[2] = 1;
		want.insert(want.end(), old.begin() + HDR + 2 * RULE, old.end());
		CHECK(store.bytes == want && store.legacy_bytes == old);
		CHECK(n.cli("") == status("on", 1, 2, 0));
		CHECK(n.cli("get 0") == RULE0);
		CHECK(n.cli("chan list") == "0:Public:11 1:#chan32:13");
	}
}

TEST(mesh_migrate_cfg_wins, "FILT-MESH-020", "With jfilter present the old file is ignored; a later FwdFilter save to the old name changes nothing here")
{
	FilterFileStore store = oldNode(twoRules(true, 48));
	store.exists = true;
	store.bytes = fromHex(F1_FIRST_BOOT_HEX);
	{
		Boot n(store);
		CHECK(store.loaded && !store.migrated && store.save_attempts == 0);
		CHECK(n.cli("") == status("on", 0, 1, 0));
	}
	/* migrated, then upstream's boot load writes its table over the old name */
	FilterFileStore up = oldNode(twoRules(false, 48));
	{
		Boot n(up);
		CHECK(up.migrated && up.save_attempts == 1);
	}
	up.legacy_bytes = fromHex(FWD_TABLE_EMPTY_HEX);
	{
		Boot n(up);
		CHECK(up.loaded && !up.migrated && up.save_attempts == 1);
		CHECK(up.bytes == twoRules(false, 48) && toHex(up.legacy_bytes) == FWD_TABLE_EMPTY_HEX);
		checkTwoRules(n, "off", 48);
	}
}

TEST(mesh_migrate_power_cut, "FILT-MESH-021", "A power cut before jfilter is in place, or an old file that cannot be read, leaves the old file for the next boot to migrate; a cut after it changes nothing")
{
	const Bytes old = twoRules(true, 48);
	{
		/* the atomic write fails (cut before the rename): state loaded, the deferred save armed, then the cut */
		FilterFileStore store = oldNode(old);
		store.write_fails = true;
		{
			Boot n(store);
			CHECK(store.migrated && store.save_attempts == 1 && !store.exists);
			CHECK(n.mesh.msUntilPacketFilterSave() == 3000);
			checkTwoRules(n, "on", 48);
		}
		store.write_fails = false;
		Boot n(store);
		CHECK(store.migrated && store.save_attempts == 2 && store.bytes == old && store.legacy_bytes == old);
		checkTwoRules(n, "on", 48);
	}
	{
		/* cut right after the write: the next boot loads jfilter */
		FilterFileStore store = oldNode(old);
		{ Boot n(store); }
		Boot n(store);
		CHECK(store.loaded && !store.migrated && store.save_attempts == 1 && store.bytes == old);
		checkTwoRules(n, "on", 48);
	}
	for (int fault = 0; fault < 2; fault++) {
		/* the old file cannot be opened, or its first byte read: empty, nothing written or pending */
		FilterFileStore store = oldNode(old);
		(fault ? store.legacy_read_fails : store.legacy_open_fails) = true;
		{
			Boot n(store);
			CHECK(!store.loaded && store.save_attempts == 0 && !store.exists);
			CHECK(!n.mesh._packet_filter.isEnabled() && n.mesh._packet_filter.numChannels() == 0);
			CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
		}
		store.legacy_open_fails = store.legacy_read_fails = false;
		Boot n(store);
		CHECK(store.migrated && store.save_attempts == 1 && store.bytes == old);
		checkTwoRules(n, "on", 48);
	}
}

TEST(mesh_migrate_read_error, "FILT-MESH-022", "A read error part-way through the old file: empty and off, nothing written, the old file kept for the next boot; a file that is only short still moves what it holds")
{
	const Bytes old = twoRules(true, 48);
	{
		/* the read of rule 1's record fails: not taken for a short file */
		FilterFileStore store = oldNode(old);
		store.legacy_read_fails_at = HDR + RULE + 10;
		{
			Boot n(store);
			CHECK(store.loaded && store.save_attempts == 0 && !store.exists);
			CHECK(!n.mesh._packet_filter.isEnabled() && n.mesh._packet_filter.numRules() == 0 &&
			      n.mesh._packet_filter.numChannels() == 0);
			CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
			CHECK(store.legacy_bytes == old);
		}
		store.legacy_read_fails_at = SIZE_MAX;
		Boot n(store);
		CHECK(store.migrated && store.last_load == FilterLoadResult::Loaded && store.save_attempts == 1);
		CHECK(store.bytes == old && store.legacy_bytes == old);
		checkTwoRules(n, "on", 48);
	}
	{
		/* the same cut as a file that ends there, with no read error: rule 0 moves, without channels, as
		 * the same file at jfilter loads (then saved by an edit that changes nothing) */
		const Bytes cut(old.begin(), old.begin() + HDR + RULE + 10);
		FilterFileStore store = oldNode(cut);
		Boot n(store);
		CHECK(store.migrated && store.last_load == FilterLoadResult::Salvaged && store.save_attempts == 1);
		CHECK(store.legacy_bytes == cut && store.bytes.size() == HDR + RULE);
		CHECK(toHex(Bytes(store.bytes.begin(), store.bytes.begin() + HDR)) == "07010100003000");
		CHECK(n.cli("") == status("on", 1, 0, 48));

		FilterFileStore direct;
		direct.exists = true;
		direct.bytes = cut;
		Boot d(direct);
		CHECK(direct.last_load == FilterLoadResult::Salvaged && d.cli("") == n.cli(""));
		CHECK(d.cli("ratelimit advert 48") == "OK - advert ratelimit 48h");
		d.loopAt(3000);
		CHECK(direct.bytes == store.bytes);
	}
}

TEST(mesh_migrate_write_fails, "FILT-MESH-023", "A failed write of jfilter at boot leaves the state edited: the save 3 s later writes it, even after upstream has written over the old file")
{
	const Bytes old = twoRules(false, 48);
	FilterFileStore store = oldNode(old);
	store.write_fails = true;
	{
		Boot n(store);
		CHECK(store.migrated && store.save_attempts == 1 && !store.exists);
		CHECK(n.mesh.msUntilPacketFilterSave() == 3000);
		checkTwoRules(n, "off", 48);
		/* upstream's boot load, before the save: its table replaces the old file */
		store.legacy_bytes = fromHex(FWD_TABLE_EMPTY_HEX);
		store.write_fails = false;
		n.loopAt(3000);
		CHECK(store.save_attempts == 2 && store.bytes == old);
		CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
	}
	{
		Boot n(store);
		CHECK(store.loaded && !store.migrated && store.save_attempts == 2);
		checkTwoRules(n, "off", 48);
	}
	{
		/* the deferred save fails too: one more attempt, then nothing until an edit */
		FilterFileStore again = oldNode(old);
		again.write_fails = true;
		Boot n(again);
		n.loopAt(3000);
		CHECK(again.save_attempts == 2 && !again.exists);
		n.loopAt(6000);
		CHECK(again.save_attempts == 2 && n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
	}
}

TEST(mesh_migrate_stat_error, "FILT-MESH-024", "A stat error other than -ENOENT on jfilter or on the old file: empty and off, nothing written, both files kept for the next boot")
{
	const Bytes old = twoRules(true, 48);
	for (int which = 0; which < 3; which++) {
		/* 0: jfilter absent, its stat fails; 1: the old file's stat fails; 2: jfilter present, its stat fails */
		FilterFileStore store = oldNode(old);
		if (which == 2) {
			store.exists = true;
			store.bytes = old;
		}
		(which == 1 ? store.legacy_stat_fails : store.stat_fails) = true;
		{
			Boot n(store);
			CHECK(!store.loaded && store.save_attempts == 0);
			CHECK(store.exists == (which == 2) && store.legacy_bytes == old);
			CHECK(!n.mesh._packet_filter.isEnabled() && n.mesh._packet_filter.numRules() == 0 &&
			      n.mesh._packet_filter.numChannels() == 0);
			CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
		}
		store.stat_fails = store.legacy_stat_fails = false;
		Boot n(store);
		CHECK(store.loaded && store.migrated == (which != 2) && store.bytes == old && store.legacy_bytes == old);
		checkTwoRules(n, "on", 48);
	}
}

TEST(mesh_move_prev, "FILT-MESH-026", "filter_cfg of 1.18.3-f1 to 1.19.0-f1, on or off, damaged or not: the state it loads is written to jfilter at boot, then filter_cfg is deleted; the next boot loads jfilter")
{
	for (int on = 0; on <= 1; on++) {
		const Bytes cfg = twoRules(on != 0, 48);
		FilterFileStore store = prevNode(cfg);
		{
			Boot n(store);
			CHECK(store.migrated && store.moved_prev && store.last_load == FilterLoadResult::Loaded);
			CHECK(store.save_attempts == 1 && store.exists && store.bytes == cfg);
			CHECK(!store.prev_exists && store.unlinked == PREV_ONLY);
			CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
			checkTwoRules(n, on ? "on" : "off", 48);
		}
		Boot n(store);
		CHECK(store.loaded && !store.migrated && store.save_attempts == 1 && store.unlinked == PREV_ONLY);
		checkTwoRules(n, on ? "on" : "off", 48);
	}
	/* a header cut short: empty and off, as the same file at jfilter loads, and that is what is written */
	FilterFileStore store = prevNode(fromHex("070102"));
	Boot n(store);
	CHECK(store.moved_prev && store.last_load == FilterLoadResult::Damaged);
	CHECK(toHex(store.bytes) == "07000000000000" && !store.prev_exists && store.unlinked == PREV_ONLY);
}

TEST(mesh_move_prev_wins, "FILT-MESH-027", "filter_cfg and the old file of f1 and f2 both present (a node moved by 1.18.3-f1 or 1.19.0-f1): filter_cfg is moved, the old file is not read or touched")
{
	const Bytes olds[] = { twoRules(false, 2), fromHex(FWD_TABLE_HEX) };
	for (const Bytes &old : olds) {
		FilterFileStore store = prevNode(twoRules(true, 48));
		store.legacy_exists = true;
		store.legacy_bytes = old;
		Boot n(store);
		CHECK(store.moved_prev && store.bytes == twoRules(true, 48) && !store.prev_exists);
		CHECK(store.legacy_exists && store.legacy_bytes == old && store.unlinked == PREV_ONLY);
		checkTwoRules(n, "on", 48);
	}
}

TEST(mesh_move_stale_prev, "FILT-MESH-028", "jfilter with a filter_cfg left by a downgrade: jfilter loads, then filter_cfg is deleted; a read error on jfilter, a stat error on filter_cfg, or a failed delete leaves it for the next boot")
{
	for (int fault = -1; fault < 3; fault++) {
		/* -1: none; 0: a read of jfilter fails part-way; 1: filter_cfg's stat fails; 2: its delete fails */
		FilterFileStore store;
		store.exists = true;
		store.bytes = twoRules(true, 48);
		store.prev_exists = true;
		store.prev_bytes = fromHex(FRESH_OFF_HEX);   /* what 1.19.0-f1 saves on a node it finds no file of */
		store.legacy_exists = true;
		store.legacy_bytes = fromHex(FWD_TABLE_EMPTY_HEX);
		if (fault == 0) store.read_fails_at = HDR + RULE + 10;
		if (fault == 1) store.prev_stat_fails = true;
		if (fault == 2) store.prev_unlink_fails = true;
		{
			Boot n(store);
			CHECK(store.loaded && !store.migrated && store.save_attempts == 0);
			CHECK(store.prev_exists == (fault >= 0));
			CHECK(store.unlinked.size() == (fault == -1 || fault == 2 ? 1u : 0u));
			CHECK(toHex(store.legacy_bytes) == FWD_TABLE_EMPTY_HEX && store.bytes == twoRules(true, 48));
			if (fault == 0) {
				CHECK(n.cli("") == status("on", 1, 0, 48));   /* what was read is kept, as before */
			} else {
				checkTwoRules(n, "on", 48);
			}
		}
		if (fault < 0) continue;
		store.read_fails_at = SIZE_MAX;
		store.prev_stat_fails = store.prev_unlink_fails = false;
		Boot n(store);
		CHECK(!store.prev_exists && store.save_attempts == 0);
		checkTwoRules(n, "on", 48);
	}
}

TEST(mesh_move_prev_write_fails, "FILT-MESH-029", "A failed write of jfilter while moving filter_cfg deletes nothing: the save 3 s later writes jfilter and the next boot deletes filter_cfg; a power cut before that save moves filter_cfg again")
{
	const Bytes cfg = twoRules(false, 48);
	FilterFileStore store = prevNode(cfg);
	store.write_fails = true;
	{
		Boot n(store);
		CHECK(store.moved_prev && store.save_attempts == 1 && !store.exists);
		CHECK(store.prev_exists && store.prev_bytes == cfg && store.unlinked.empty());
		CHECK(n.mesh.msUntilPacketFilterSave() == 3000);
		checkTwoRules(n, "off", 48);
		store.write_fails = false;
		n.loopAt(3000);
		CHECK(store.save_attempts == 2 && store.bytes == cfg && store.prev_exists && store.unlinked.empty());
	}
	{
		Boot n(store);
		CHECK(store.loaded && !store.migrated && !store.prev_exists && store.unlinked == PREV_ONLY);
		checkTwoRules(n, "off", 48);
	}
	FilterFileStore again = prevNode(cfg);
	again.write_fails = true;
	{
		Boot n(again);
	}
	again.write_fails = false;
	Boot n(again);
	CHECK(again.moved_prev && again.bytes == cfg && !again.prev_exists && again.unlinked == PREV_ONLY);
	checkTwoRules(n, "off", 48);
}

TEST(mesh_move_prev_errors, "FILT-MESH-030", "A stat error on jfilter or filter_cfg, or an open or read error on filter_cfg: empty and off, nothing written or deleted, the old file of f1 and f2 not read; the next boot moves filter_cfg")
{
	const Bytes cfg = twoRules(true, 48);
	for (int which = 0; which < 4; which++) {
		/* 0: jfilter's stat fails; 1: filter_cfg's stat fails; 2: its open fails; 3: a read part-way fails */
		FilterFileStore store = prevNode(cfg);
		store.legacy_exists = true;
		store.legacy_bytes = twoRules(false, 2);
		if (which == 0) store.stat_fails = true;
		if (which == 1) store.prev_stat_fails = true;
		if (which == 2) store.prev_open_fails = true;
		if (which == 3) store.prev_read_fails_at = HDR + RULE + 10;
		{
			Boot n(store);
			CHECK(store.save_attempts == 0 && !store.exists && store.unlinked.empty());
			CHECK(store.prev_exists && store.prev_bytes == cfg && store.legacy_bytes == twoRules(false, 2));
			CHECK(!n.mesh._packet_filter.isEnabled() && n.mesh._packet_filter.numRules() == 0 &&
			      n.mesh._packet_filter.numChannels() == 0);
			CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
		}
		store.stat_fails = store.prev_stat_fails = store.prev_open_fails = false;
		store.prev_read_fails_at = SIZE_MAX;
		Boot n(store);
		CHECK(store.moved_prev && store.bytes == cfg && !store.prev_exists && store.unlinked == PREV_ONLY);
		checkTwoRules(n, "on", 48);
	}
}

TEST(mesh_move_never_lost, "FILT-MESH-031", "Every combination of the three files and their faults: a boot deletes only filter_cfg, never touches the old file of f1 and f2, rewrites no jfilter it found, and deletes filter_cfg only when jfilter loads to the state in RAM")
{
	const Bytes a = twoRules(true, 48), b = twoRules(false, 2), c = twoRules(true, 5);
	const Bytes damaged = fromHex("070102");
	int boots = 0;
	for (int j = 0; j < 6; j++) {
		for (int p = 0; p < 7; p++) {
			for (int l = 0; l < 6; l++) {
				for (int wf = 0; wf <= 1; wf++) {
					/* jfilter: absent, valid, damaged, stat, open or read error */
					FilterFileStore store;
					store.exists = j > 0;
					store.bytes = j == 2 ? damaged : a;
					if (j == 0) store.bytes.clear();
					store.stat_fails = j == 3;
					store.open_fails = j == 4;
					if (j == 5) store.read_fails_at = HDR + 10;
					/* filter_cfg: absent, valid, damaged, stat, open or read error, failed delete */
					store.prev_exists = p > 0;
					store.prev_bytes = p == 2 ? damaged : b;
					if (p == 0) store.prev_bytes.clear();
					store.prev_stat_fails = p == 3;
					store.prev_open_fails = p == 4;
					if (p == 5) store.prev_read_fails_at = HDR + 10;
					store.prev_unlink_fails = p == 6;
					/* the old file: absent, this filter's, upstream's table, stat, open or read error */
					store.legacy_exists = l > 0;
					store.legacy_bytes = l == 2 ? fromHex(FWD_TABLE_HEX) : c;
					if (l == 0) store.legacy_bytes.clear();
					store.legacy_stat_fails = l == 3;
					store.legacy_open_fails = l == 4;
					if (l == 5) store.legacy_read_fails_at = HDR + 10;
					store.write_fails = wf != 0;

					const FilterFileStore before = store;
					Boot n(store);
					boots++;
					for (const std::string &name : store.unlinked) CHECK(name == "filter_cfg");
					CHECK(store.legacy_exists == before.legacy_exists && store.legacy_bytes == before.legacy_bytes);
					if (before.exists) CHECK(store.exists && store.bytes == before.bytes && store.save_attempts == 0);
					if (before.prev_exists && !store.prev_exists) {
						/* deleted: jfilter loads to the state now in RAM */
						CHECK(store.exists);
						PacketFilter again;
						FilterMemReader in(store.bytes);
						again.load(in);
						FilterFileStore want, got;
						filterFileSave(again, want);
						filterFileSave(n.mesh._packet_filter, got);
						CHECK(want.bytes == got.bytes);
					}
					if (!before.exists && store.migrated && !store.exists) {
						/* not written: the file it came from is still there for the next boot */
						CHECK(store.moved_prev ? store.prev_exists && store.prev_bytes == before.prev_bytes
								       : store.legacy_exists);
					}
				}
			}
		}
	}
	CHECK(boots == 6 * 7 * 6 * 2);
}

TEST(mesh_upgrade_new_settings, "FILT-MESH-035",
     "Upgraded from any release or from plain ZephCore, then given dead pairs, the scorer and a src= rule: all of it is there after a reboot, and after a trip to 1.19.1-f1 the old settings are")
{
	/* 0: 1.18.2-f1 and -f2, 1: 1.18.3-f1 to 1.19.0-f1, 2: 1.19.1-f1 with ZephCore's own table beside it, 3: ZephCore */
	for (int from = 0; from < 4; from++) {
		FilterFileStore store;
		if (from == 0) store = oldNode(twoRules(true, 48));
		if (from == 1) store = prevNode(twoRules(true, 48));
		if (from >= 2) store = oldNode(fromHex(FWD_TABLE_HEX));
		if (from == 2) {
			store.exists = true;
			store.bytes = twoRules(true, 48);
		}
		const Bytes at_filter = store.legacy_bytes;
		const bool ours = from < 3;
		{
			Boot n(store);
			if (ours) checkTwoRules(n, "on", 48);
			else CHECK(n.cli("") == status("off", 0, 1, 0));
			CHECK(!n.filter().deadPairEnabled() && n.filter().spamMode() == SpamScorer::MODE_OFF);
			CHECK(n.cli("deadpair on") == "OK - deadpair on");
			/* what `spam drop` and `spam threshold 65` do, in a build that has the scorer or not */
			n.filter().setSpamMode(SpamScorer::MODE_DROP, 0);
			n.filter().setSpamThreshold(65);
			if (!ours) CHECK(n.cli("add type=advert") == "OK - rule 0 added");
			CHECK(n.cli("insert 1 src=A7 rssi=[*,-90]") == "OK - rule 1 inserted" || FILTER_MAX_RULES < 3);
			CHECK(n.mesh.msUntilPacketFilterSave() == 3000);
			n.loopAt(3000);
		}
		CHECK(store.legacy_exists == (from != 1) && store.legacy_bytes == at_filter && !store.prev_exists);
		if (FILTER_MAX_RULES < 3) continue;
		const char *const SRC_RULE = "drop src=A7 rssi=[*,-90] hits=0 air=0s";
		{
			Boot n(store);
			CHECK(store.last_load == FilterLoadResult::Loaded && !store.migrated);
			CHECK(n.cli("") == (ours ? status("on", 3, 2, 48) : status("off", 2, 1, 0)));
			CHECK(n.cli("get 0") == (ours ? RULE0 : "drop type=advert hits=0 air=0s"));
			CHECK(n.cli("get 1") == SRC_RULE);
			if (ours) CHECK(n.cli("get 2") == RULE1);
			CHECK(n.filter().deadPairEnabled() && n.filter().spamMode() == SpamScorer::MODE_DROP &&
			      n.filter().spamThreshold() == 65);
			CHECK(store.legacy_bytes == at_filter);
		}
		/* down to 1.19.1-f1, which reads the file and saves it after an edit, and up again */
		filter_f1::Loaded f1;
		FilterMemReader in(store.bytes);
		CHECK(f1.load(in) == FilterLoadResult::Loaded);
		CHECK(f1._num_rules == (ours ? 3 : 2) && !f1._rules[1].enabled);
		Bytes bytes;
		FilterMemWriter out(bytes);
		CHECK(f1.save(out));
		store.bytes = bytes;
		Boot n(store);
		CHECK(n.cli("") == (ours ? status("on", 3, 2, 48) : status("off", 2, 1, 0)));
		CHECK(n.cli("get 0") == (ours ? RULE0 : "drop type=advert hits=0 air=0s"));
		CHECK(n.cli("get 1") == "disabled drop hits=0 air=0s");
		if (ours) CHECK(n.cli("get 2") == RULE1);
	}
}

TEST(mesh_upgrade_filter_off, "FILT-MESH-037",
     "Upgraded with the filter off and an advert window, dead pairs, or the scorer set: nothing runs, over a reboot too, until filter on starts all of it")
{
	/* off, one rule that drops everything, Public, then the block of 1.19.1-f2 (CRC: Python's binascii.crc_hqx).
	 * 1.19.2-f1 wrote the same file, but there an advert window, dead pairs, and the scorer ran with the filter off. */
	const char *const PAIRS_BLOCK = "4a46581a010300 010101 6aac";
	const char *const SPAM_BLOCK = "4a46581a010400 02020250 0d1b";
	const char *const BOTH_BLOCK = "4a46581a010700 010101 02020250 9eda";
	enum Name { JFILTER, FILTER_CFG, FILTER };
	const struct {
		Name name;   /* the file of 1.19.1-f1 to 1.19.2-f1, of 1.18.3-f1 to 1.19.0-f1, or of 1.18.2-f1 and -f2 */
		uint8_t hours;
		bool pairs, spam;
		const char *block;
	} cases[] = {
		{ JFILTER, 0, false, false, "" }, { JFILTER, 5, false, false, "" }, { JFILTER, 0, true, false, PAIRS_BLOCK },
		{ JFILTER, 0, false, true, SPAM_BLOCK }, { JFILTER, 5, true, true, BOTH_BLOCK },
		{ FILTER_CFG, 5, false, false, "" }, { FILTER, 5, false, false, "" },
	};
	FilterRule rule;
	memset(&rule, 0, sizeof(rule));
	rule.enabled = true;
	rule.action = FILTER_ACT_DROP;
	uint8_t rec[FILTER_RULE_RECORD_BYTES];
	filterEncodeRule(rule, rec);
	const Bytes fresh = fromHex(FRESH_OFF_HEX);
	const int64_t MIN = 60000;
	for (const auto &c : cases) {
		Bytes file = { 7, 0, 1, 1, 0, c.hours, 0 };
		file.insert(file.end(), rec, rec + sizeof(rec));
		file.insert(file.end(), fresh.begin() + (long)HDR, fresh.end());
		const Bytes block = fromHex(c.block);
		file.insert(file.end(), block.begin(), block.end());
		FilterFileStore store;
		if (c.name == FILTER_CFG) store = prevNode(file);
		if (c.name == FILTER) store = oldNode(file);
		if (c.name == JFILTER) {
			store.exists = true;
			store.bytes = file;
		}
		/* the boot after the upgrade, and the one after that, which `filter on` ends */
		for (int boot = 0; boot < 2; boot++) {
			Boot n(store);
			FilterMeshRegion wildcard{0, "*"};
			n.mesh.recv_pkt_region = &wildcard;
			CHECK(store.last_load == FilterLoadResult::Loaded && store.exists && store.bytes == file);
			CHECK(store.save_attempts == (c.name == JFILTER ? 0u : 1u));
			CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
			CHECK(n.cli("") == status("off", 1, 1, c.hours));
			CHECK(n.filter().deadPairEnabled() == c.pairs);
			CHECK(n.filter().spamMode() == (c.spam ? SpamScorer::MODE_DROP : SpamScorer::MODE_OFF));

			uint32_t ts = 1700000000;
			PacketSpec spec;
			spec.hops = 1;
			const auto relays = [&](const mesh::Packet &p, int64_t at) {
				n.mesh.uptime_ms = at;
				n.receive(p);
				return n.transmitAll().size() == 1;
			};
			/* What is refused in eight hours from `at`, whose last two begin with the scorer warmed up: a second
			 * advert, the ninth request without an answer, and one line from new names. */
			const auto refusals = [&](int64_t at) {
				int adverts = 0, requests = 0, texts = 0;
				for (int i = 0; i < 2; i++) {
					adverts += !relays(makeSignedAdvert(identityFromSeed(0x33), ts++, fromHex("81"), spec), at + 1000);
				}
				for (int i = 0; i < 9; i++) {
					Bytes payload(20, (uint8_t)ts++);
					payload[0] = 0x80;
					payload[1] = 0xB1;
					const mesh::Packet req = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_REQ, payload);
					requests += !relays(req, at + i * 16 * MIN);
				}
				for (const char *who : { "AliceNew", "BobNew", "CaraNew", "DanNew" }) {
					const std::string name = who + std::to_string(ts);
					texts += !relays(makeGroupText(publicChannel(), ts++, name.c_str(),
								       "Free solar panel quote today visit example.com now", spec),
							 at + 6 * 60 * MIN);
				}
				return std::vector<int>{ adverts, requests, texts > 0 };
			};
			CHECK(refusals(0) == std::vector<int>({ 0, 0, 0 }));
			CHECK(n.mesh.seen.cand == 0 && n.mesh.seen.check == FILTER_ACT_ALLOW);
			CHECK(n.filter().ruleStats(0).hits == 0 && n.filter().airEvaluatedMs() == 0);
			const uint64_t now = (uint64_t)n.mesh.uptime_ms;
			CHECK(n.filter().advertCacheCount(now) == 0 && n.filter().deadPairs(now).numUsed() == 0);
			CHECK(store.bytes == file && n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
			FilterFileStore again;
			CHECK(filterFileSave(n.filter(), again) && again.bytes == file);
			if (boot == 0) continue;

			/* the rule, and with it out of the way each of the others that is set */
			CHECK(n.cli("on") == "OK - filter on");
			CHECK(!relays(makeGroupText(publicChannel(), ts++, "Alice", "hi", spec), n.mesh.uptime_ms));
			CHECK(n.filter().ruleStats(0).hits == 1);
			CHECK(n.cli("clear") == "OK - rules cleared (chans kept)");
			CHECK(refusals(8 * 60 * MIN) == std::vector<int>({ c.hours ? 1 : 0, c.pairs ? 1 : 0, c.spam && FILTER_SPAM }));
		}
	}
}
