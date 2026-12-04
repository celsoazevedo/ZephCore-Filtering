/*
 * SPDX-License-Identifier: MIT
 * The move of the filter's file from <base>/filter (versions f1 and f2) to <base>/filter_cfg, through the
 * repeater's boot load (support/filter_mesh.h's copy of FilterFile.cpp): what an upgraded node keeps, what it
 * writes, and what it leaves alone.
 *
 * Fixtures are independent of the code under test: the reference's recorded files from
 * tests/differential/sessions/10-persistence.session (a two-rule, two-channel file and the first-boot file),
 * variants of them derived by hand from the format (header: version, enabled, rules, channels, spare, window
 * u16 LE; 190-byte rule records closed by a CRC; 50-byte channel records), and an upstream FwdFilter blob
 * written by hand from FwdFilter::save().
 */

#include "test.h"
#include "mesh_fixture.h"
#include "filter_mesh.h"

#include <stdio.h>

#include <string>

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

	void loopAt(int64_t t)
	{
		mesh.uptime_ms = t;
		mesh.runPacketFilterSave();
	}
};

std::string status(const char *state, int rules, int chans, int hours)
{
	char want[FILTER_CLI_REPLY_MAX];
	snprintf(want, sizeof(want), "%s; rules %d/%d; chans %d/%d; ratelimit advert %dh; cache 0/%d; limiter 0; aborted 0",
		 state, rules, FILTER_MAX_RULES, chans, FILTER_MAX_CHANNELS, hours, FILTER_ADVERT_CACHE_SIZE);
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

/* The two-rule state: every rule, both channels, the status line. */
void checkTwoRules(Boot &n, const char *state, int hours)
{
	CHECK(n.cli("") == status(state, 2, 2, hours));
	CHECK(n.cli("get 0") == RULE0);
	CHECK(n.cli("get 1") == RULE1);
	CHECK(n.cli("chan list") == "0:Public:11 1:#chan32:13");
}

}

TEST(mesh_migrate_f2, "FILT-MESH-016", "An f2 file at the old name, on or off, with rules, channels and a window: same state, filter_cfg written at boot with the same bytes, old file untouched")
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
			/* the next boot reads filter_cfg and writes nothing */
			Boot n(store);
			CHECK(store.loaded && !store.migrated && store.last_load == FilterLoadResult::Loaded);
			CHECK(store.save_attempts == 1);
			checkTwoRules(n, on ? "on" : "off", 48);
			/* an edit is saved to filter_cfg; the old file stays as f2 left it */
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

TEST(mesh_migrate_f1, "FILT-MESH-017", "The first-boot file of f1 (on, Public) at the old name stays on, and is written to filter_cfg at boot")
{
	FilterFileStore store = oldNode(fromHex(F1_FIRST_BOOT_HEX));
	Boot n(store);
	CHECK(store.migrated && store.last_load == FilterLoadResult::Loaded && store.save_attempts == 1);
	CHECK(toHex(store.bytes) == F1_FIRST_BOOT_HEX && toHex(store.legacy_bytes) == F1_FIRST_BOOT_HEX);
	CHECK(n.cli("") == status("on", 0, 1, 0));
	CHECK(n.cli("chan list") == "0:Public:11");
	CHECK(n.mesh.msUntilPacketFilterSave() == mesh::MAINTENANCE_IDLE);
}

TEST(mesh_migrate_not_ours, "FILT-MESH-018", "An upstream FwdFilter blob or an empty file at the old name: a fresh node, the old file left alone")
{
	const Bytes inputs[] = { fromHex(FWD_FILTER_HEX), Bytes() };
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

TEST(mesh_migrate_damaged, "FILT-MESH-019", "A damaged old file loads as it would from filter_cfg (header cut: empty and off; bad rule record: the rules before it) and that state is written at boot")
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

TEST(mesh_migrate_cfg_wins, "FILT-MESH-020", "With filter_cfg present the old file is ignored; a later FwdFilter save to the old name changes nothing here")
{
	FilterFileStore store = oldNode(twoRules(true, 48));
	store.exists = true;
	store.bytes = fromHex(F1_FIRST_BOOT_HEX);
	{
		Boot n(store);
		CHECK(store.loaded && !store.migrated && store.save_attempts == 0);
		CHECK(n.cli("") == status("on", 0, 1, 0));
	}
	/* migrated, then upstream's `idkfa` saves its blob over the old name */
	FilterFileStore up = oldNode(twoRules(false, 48));
	{
		Boot n(up);
		CHECK(up.migrated && up.save_attempts == 1);
	}
	up.legacy_bytes = fromHex(FWD_FILTER_HEX);
	{
		Boot n(up);
		CHECK(up.loaded && !up.migrated && up.save_attempts == 1);
		CHECK(up.bytes == twoRules(false, 48) && toHex(up.legacy_bytes) == FWD_FILTER_HEX);
		checkTwoRules(n, "off", 48);
	}
}

TEST(mesh_migrate_power_cut, "FILT-MESH-021", "A power cut before filter_cfg is in place, or an old file that cannot be read, leaves the old file for the next boot to migrate; a cut after it changes nothing")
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
		/* cut right after the write: the next boot loads filter_cfg */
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
		 * the same file at filter_cfg loads (then saved by an edit that changes nothing) */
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

TEST(mesh_migrate_write_fails, "FILT-MESH-023", "A failed write of filter_cfg at boot leaves the state edited: the save 3 s later writes it, even after upstream has written over the old file")
{
	const Bytes old = twoRules(false, 48);
	FilterFileStore store = oldNode(old);
	store.write_fails = true;
	{
		Boot n(store);
		CHECK(store.migrated && store.save_attempts == 1 && !store.exists);
		CHECK(n.mesh.msUntilPacketFilterSave() == 3000);
		checkTwoRules(n, "off", 48);
		/* `idkfa` before the save: upstream's blob replaces the old file */
		store.legacy_bytes = fromHex(FWD_FILTER_HEX);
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

TEST(mesh_migrate_stat_error, "FILT-MESH-024", "A stat error other than -ENOENT on filter_cfg or on the old file: empty and off, nothing written, both files kept for the next boot")
{
	const Bytes old = twoRules(true, 48);
	for (int which = 0; which < 3; which++) {
		/* 0: filter_cfg absent, its stat fails; 1: the old file's stat fails; 2: filter_cfg present, its stat fails */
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
