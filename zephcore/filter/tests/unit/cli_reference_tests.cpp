/*
 * SPDX-License-Identifier: MIT
 * FilterCli: the reference's CLI-surface tests, transcribed.
 *
 * Expectations are the reference's test/test_packet_filter/test_packet_filter.cpp (jhuebert/MeshCore
 * repeater-filter @ 602d3f4b; FILT-CLI-033 and -034: @ 72694598); each block names its reference test. The
 * reference fixture boots a filter on an empty store (Public provisioned) and clears the rules; its region
 * stub resolves a prefix to the first of TestNorth, TestSouth, TestNorthEast. Where the reference sets a
 * counter directly (hits, throttle_pass), the counter is produced here by evaluating packets, which this
 * engine's API requires.
 * Channel hashes are the real SHA-256 values (the reference suite builds with fake SHA-256); where a
 * test printed one, the value is the oracle's (tests/oracle).
 */

#include "test.h"

#include <stdio.h>
#include <string.h>
#include <string>
#include <vector>

#include "FilterCli.h"
#include "PacketFilter.h"
#include "capacity_fit.h"
#include "mem_stream.h"
#include "packet_builder.h"

using namespace filter_test;

namespace {

/* The reference fixture's RegionMapStub. */
class StubRegions : public FilterRegionResolver {
public:
	const char *resolveRegion(const char *typed) override
	{
		static const char *const names[] = { "TestNorth", "TestSouth", "TestNorthEast" };
		for (const char *n : names) {
			if (strncmp(n, typed, strlen(typed)) == 0) return n;
		}
		return NULL;
	}
};

/* The reference fixture: a booted filter (Public stored) with no rules, on (the reference's default; here a
 * fresh node starts off, PARITY #13). */
struct Fixture {
	PacketFilter f;
	StubRegions regions;

	Fixture()
	{
		f.resetFresh();
		f.clearRules();
		f.setEnabled(true);
	}

	/* One command into a canaried reply buffer of the reference's size. */
	std::string cli(const std::string &cmd)
	{
		char buf[FILTER_CLI_REPLY_MAX + 1];
		memset(buf, 0xA5, sizeof(buf));
		filterCli(f, regions, cmd.c_str(), buf, 0);
		CHECK((uint8_t)buf[FILTER_CLI_REPLY_MAX] == 0xA5);
		CHECK(memchr(buf, 0, FILTER_CLI_REPLY_MAX) != NULL);
		return std::string(buf);
	}

	void ok(const std::string &cmd)
	{
		const std::string r = cli(cmd);
		if (r.compare(0, 3, "OK ") != 0) fprintf(stderr, "%s -> %s\n", cmd.c_str(), r.c_str());
		CHECK(r.compare(0, 3, "OK ") == 0);
	}
};

void expectReply(const std::string &got, const std::string &want)
{
	if (got != want) fprintf(stderr, "reply:    '%s'\nexpected: '%s'\n", got.c_str(), want.c_str());
	CHECK(got == want);
}

bool has(const std::string &s, const std::string &part)
{
	return s.find(part) != std::string::npos;
}

bool startsWith(const std::string &s, const std::string &prefix)
{
	return s.compare(0, prefix.size(), prefix) == 0;
}

bool endsWith(const std::string &s, const std::string &suffix)
{
	return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

std::vector<std::string> splitOn(const std::string &s, char sep)
{
	std::vector<std::string> out;
	std::string cur;
	for (char c : s) {
		if (c == sep) {
			out.push_back(cur);
			cur.clear();
		} else {
			cur += c;
		}
	}
	out.push_back(cur);
	return out;
}

/* The reference's makeAdvert(): flood, 2 hops, 64-byte payload carrying the origin key at 8/14/20/26. */
mesh::Packet advert(const uint8_t key[4])
{
	Bytes payload(64, 0);
	static const uint8_t offs[4] = { 8, 14, 20, 26 };
	for (int i = 0; i < 4; i++) payload[offs[i]] = key[i];
	return makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, payload, 1, 2);
}

/* The reference's makeGroupText(): ts(4) = 12345 | plain | "<sender>:" [" " "<text>"]. */
Bytes groupText(const char *sender, const char *text)
{
	Bytes b = { 0x39, 0x30, 0x00, 0x00, 0x00 };
	b.insert(b.end(), sender, sender + strlen(sender));
	b.push_back(':');
	if (text[0]) b.push_back(' ');
	b.insert(b.end(), text, text + strlen(text));
	return b;
}

mesh::GroupChannel storeChannel(const PacketFilter &f, int idx)
{
	mesh::GroupChannel c;
	memset(&c, 0, sizeof(c));
	c.hash[0] = f.channel(idx).hash;
	memcpy(c.secret, f.channel(idx).secret, sizeof(c.secret));
	return c;
}

uint8_t content(PacketFilter &f, int chan_idx, const char *sender, const char *text, uint64_t now_ms = 0)
{
	const Bytes body = groupText(sender, text);
	mesh::Packet pkt = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_GRP_TXT, Bytes(20, 0));
	return f.checkContent(&pkt, PAYLOAD_TYPE_GRP_TXT, storeChannel(f, chan_idx), body.data(), body.size(),
			      now_ms, NULL, 0);
}

std::string hexKey(const uint8_t *k, size_t n)
{
	std::string s;
	char t[3];
	for (size_t i = 0; i < n; i++) {
		snprintf(t, sizeof(t), "%02x", k[i]);
		s += t;
	}
	return s;
}

/* The reference's findKeyWithTag(): a 16-byte key whose on-air hash is `tag`. */
std::string findKeyWithTag(uint8_t tag)
{
	uint8_t key[16];
	for (uint32_t n = 0; n < 200000u; n++) {
		memset(key, 0, sizeof(key));
		key[0] = n & 0xff;
		key[1] = (n >> 8) & 0xff;
		uint8_t h[32];
		mesh::Utils::sha256(h, sizeof(h), key, sizeof(key));
		if (h[0] == tag) return hexKey(key, sizeof(key));
	}
	return "";
}

std::vector<uint8_t> ruleRecord(const std::vector<uint8_t> &file, int idx)
{
	const size_t off = FILTER_FILE_HEADER_BYTES + (size_t)idx * FILTER_RULE_RECORD_BYTES;
	CHECK(file.size() >= off + FILTER_RULE_RECORD_BYTES);
	return std::vector<uint8_t>(file.begin() + (long)off, file.begin() + (long)(off + FILTER_RULE_RECORD_BYTES));
}

const char *const KEY = "00112233445566778899aabbccddeeff";

}

TEST(cliStatusOnOff, "FILT-CLI-001", "Reference: status line, on/off keep the rules, unknown subcommand prints usage")
{
	{
		/* StatusLineFormat, with this build's capacities */
		Fixture t;
		char want[FILTER_CLI_REPLY_MAX];
		snprintf(want, sizeof(want), "on; rules 0/%d; chans 1/%d; ratelimit advert 0h; cache 0; limiter 0; aborted 0",
			 FILTER_MAX_RULES, FILTER_MAX_CHANNELS);
		expectReply(t.cli(""), want);
	}
	{
		/* OnOffTogglesAndKeepsConfig */
		Fixture t;
		expectReply(t.cli("add type=advert"), "OK - rule 0 added");
		expectReply(t.cli("off"), "OK - filter off");
		CHECK(!t.f.isEnabled());
		expectReply(t.cli("on"), "OK - filter on");
		CHECK(t.f.isEnabled());
		CHECK(t.f.numRules() == 1);
	}
	{
		/* UnknownSubcommandPrintsUsage */
		Fixture t;
		expectReply(t.cli("bogus"),
			    "Err - usage: on|off|add|insert|replace|list|get|enable|disable|move|del|clear|chan|ratelimit|stats|deadpair|spam");
	}
}

TEST(cliTypes, "FILT-CLI-002", "Reference: type= names, every payload type, render order, a repeat replaces, any")
{
	{
		/* AddTypePredicate */
		Fixture t;
		expectReply(t.cli("add type=advert,txt,data"), "OK - rule 0 added");
		CHECK(t.f.rule(0).type_mask == (FILTER_TYPE_ADVERT | FILTER_TYPE_GRP_TXT | FILTER_TYPE_GRP_DATA));
	}
	{
		/* AddTypePredicateNewPayloadTypes */
		Fixture t;
		expectReply(t.cli("add type=req,anonreq"), "OK - rule 0 added");
		CHECK(t.f.rule(0).type_mask == (FILTER_TYPE_REQ | FILTER_TYPE_ANON_REQ));
		if (fitsCli("AddTypePredicateNewPayloadTypes", 2, 1)) {
			t.ok("add type=msg");
			CHECK(t.f.rule(1).type_mask == FILTER_TYPE_TXT_MSG);
			CHECK(has(t.cli("get 1"), " type=msg"));
		}
	}
	{
		/* TypeRenderOrderKeepsOldNamesFirst */
		Fixture t;
		t.ok("add type=advert,txt,data");
		CHECK(has(t.cli("get 0"), " type=advert,txt,data"));
		if (fitsCli("TypeRenderOrderKeepsOldNamesFirst", 2, 1)) {
			t.ok("add type=data,anonreq,advert,req");
			CHECK(has(t.cli("get 1"), " type=advert,data,req,anonreq"));
		}
	}
	{
		/* RepeatedListPredicateReplaces */
		Fixture t;
		expectReply(t.cli("add type=advert,txt type=txt"), "OK - rule 0 added");
		CHECK(t.f.rule(0).type_mask == FILTER_TYPE_GRP_TXT);
		if (fitsCli("RepeatedListPredicateReplaces", 5, 1)) {
			expectReply(t.cli("add hsize=1,2,3 hsize=4"), "OK - rule 1 added");
			CHECK(t.f.rule(1).hash_size_mask == 1 << 3);
			expectReply(t.cli("add type=advert,any"), "OK - rule 2 added");
			CHECK(t.f.rule(2).type_mask == 0);
			expectReply(t.cli("add type=advert type=any"), "OK - rule 3 added");
			CHECK(t.f.rule(3).type_mask == 0);
			expectReply(t.cli("add type=any type=data"), "OK - rule 4 added");
			CHECK(t.f.rule(4).type_mask == FILTER_TYPE_GRP_DATA);
			CHECK(startsWith(t.cli("add type=advert type=bogus"), "Err -"));
			CHECK(t.f.numRules() == 5);
			CHECK(startsWith(t.cli("add type=advert,type="), "Err -"));
			CHECK(t.f.numRules() == 5);
		}
	}
	{
		/* HighPayloadTypesRoundTripAndMatch (the CLI half) */
		Fixture t;
		expectReply(t.cli("add type=path,trace,multipart,control,raw"), "OK - rule 0 added");
		CHECK(t.f.rule(0).type_mask == (FILTER_TYPE_PATH | FILTER_TYPE_TRACE | FILTER_TYPE_MULTIPART |
						FILTER_TYPE_CONTROL | FILTER_TYPE_RAW));
		CHECK((t.f.rule(0).type_mask & 0xFF) == 0);
		CHECK(has(t.cli("get 0"), " type=path,trace,multipart,control,raw"));
	}
}

TEST(cliContentGuard, "FILT-CLI-003", "Reference: sender=/text=/chan= with only non-group types is refused and rolled back")
{
	/* ContentGuardRejectsTypesThatNeverDecrypt */
	Fixture t;
	expectReply(t.cli("add type=advert sender=^Bot$"), "Err - sender=/text=/chan= only match group traffic");
	expectReply(t.cli("add type=req,anonreq text=hi"), "Err - sender=/text=/chan= only match group traffic");
	/* a store without room refuses the chan= value before the types are checked */
	expectReply(t.cli("add type=msg chan=#x"), FILTER_MAX_CHANNELS > 1 ?
		    "Err - sender=/text=/chan= only match group traffic" : "Err - chan store full");
	CHECK(t.f.numRules() == 0);
	CHECK(t.f.indexOfChannel("#x") < 0);
	t.ok("add type=txt sender=^Bot$");
	if (!fitsCli("ContentGuardRejectsTypesThatNeverDecrypt", 2, 2)) return;
	t.ok("add type=advert,txt chan=#x");
	if (!fitsCli("ContentGuardRejectsTypesThatNeverDecrypt", 4, 2)) return;
	t.ok("add sender=^Bot$");
	t.ok("add type=any sender=^Bot$");
}

TEST(cliRepeats, "FILT-CLI-004", "Reference: a repeated chan= or path= replaces the earlier value; chanhash= survives")
{
	{
		/* RepeatedChanPredicateReplaces */
		Fixture t;
		if (fitsCli("RepeatedChanPredicateReplaces", 3, 3)) {
			CHECK(startsWith(t.cli("chan add #a 00112233445566778899aabbccddeeff"), "OK "));
			CHECK(startsWith(t.cli("chan add #b 00112233445566778899aabbccddee00"), "OK "));
			expectReply(t.cli("add chan=#a chan=#b"), "OK - rule 0 added");
			CHECK(t.f.rule(0).chan_mask == 1u << t.f.indexOfChannel("#b"));
			expectReply(t.cli("add chanhash=E6 chan=#a"), "OK - rule 1 added");
			CHECK(t.f.rule(1).chan_mask == 1u << t.f.indexOfChannel("#a"));
			CHECK((t.f.rule(1).chan_flags & FILTER_CHANFLG_HASH_SET) != 0);
			expectReply(t.cli("add chan=#a chanhash=E6"), "OK - rule 2 added");
			CHECK(t.f.rule(2).chan_mask == 1u << t.f.indexOfChannel("#a"));
			CHECK((t.f.rule(2).chan_flags & FILTER_CHANFLG_HASH_SET) != 0);
		}
	}
	{
		/* RepeatedPathPredicateReplacesWholesale: the saved records are byte-identical */
		Fixture t;
		expectReply(t.cli("add path=^11223344>55667788$ path=^11$"), "OK - rule 0 added");
		if (fitsCli("RepeatedPathPredicateReplacesWholesale", 2, 1)) {
			expectReply(t.cli("add path=^11$"), "OK - rule 1 added");
			const std::vector<uint8_t> file = saveBytes(t.f);
			CHECK(ruleRecord(file, 0) == ruleRecord(file, 1));
		}
	}
}

TEST(cliAutoProvision, "FILT-CLI-005", "Reference: chan=#name provisions the derived key; a refused add removes it again")
{
	{
		/* FailedLaterValueRollsBackAutoProvisionedChan */
		Fixture t;
		CHECK(startsWith(t.cli("add chan=#keep chan=#drop type=bogus"), "Err -"));
		CHECK(t.f.numRules() == 0);
		CHECK(t.f.indexOfChannel("#keep") < 0);
		CHECK(t.f.indexOfChannel("#drop") < 0);
		CHECK(t.f.numChannels() == 1);
		if (fitsCli("FailedLaterValueRollsBackAutoProvisionedChan", 1, 3)) {
			CHECK(startsWith(t.cli("add chan=#keep chan=#drop"), "OK "));
			CHECK(t.f.numChannels() == 3);
		}
	}
	{
		/* AddChanAutoProvisionsHashChannels */
		Fixture t;
		if (fitsCli("AddChanAutoProvisionsHashChannels", 1, 3)) {
			t.ok("add chan=#fresh,#other");
			const int a = t.f.indexOfChannel("#fresh");
			CHECK(a >= 0);
			CHECK(t.f.indexOfChannel("#other") >= 0);
			CHECK(t.f.channel(a).secret_len == 16);
			uint8_t digest[32];
			mesh::Utils::sha256(digest, sizeof(digest), (const uint8_t *)"#fresh", 6);
			CHECK(memcmp(t.f.channel(a).secret, digest, 16) == 0);
			CHECK(t.f.rule(0).chan_flags == FILTER_CHANFLG_MASK_SET);
		}
	}
	{
		/* AddRollsBackAutoProvisionedChannels; a store without room refuses chan= before type= is read */
		Fixture t;
		expectReply(t.cli("add chan=#leaky type=wat"), FILTER_MAX_CHANNELS > 1 ? "Err - unknown type 'wat'" :
			    "Err - chan store full");
		CHECK(t.f.numRules() == 0);
		CHECK(t.f.numChannels() == 1);
		CHECK(t.f.indexOfChannel("#leaky") < 0);
		if (fitsCli("AddRollsBackAutoProvisionedChannels", 1, 2)) {
			t.ok("add chan=#fresh");
			CHECK(t.f.indexOfChannel("#fresh") >= 0);
			CHECK(t.f.numChannels() == 2);
		}
	}
}

TEST(cliPredicates, "FILT-CLI-006", "Reference: route=, intervals, bare values, (*,*), path=, hsize= store what they say")
{
	{
		/* AddRoutePredicate */
		Fixture t;
		t.ok("add route=flood");
		CHECK(t.f.rule(0).route_mask == FILTER_ROUTE_FLOOD);
		if (fitsCli("AddRoutePredicate", 2, 1)) {
			t.ok("add route=direct");
			CHECK(t.f.rule(1).route_mask == FILTER_ROUTE_DIRECT);
		}
	}
	{
		/* AddIntervalPredicates */
		Fixture t;
		t.ok("add hops=[2,*] len=(10,100] snr=[-3.25,0.5]");
		const FilterRule &r = t.f.rule(0);
		CHECK(r.hops.flags == (FILTER_IV_LO_INC | FILTER_IV_HI_INC | FILTER_IV_HI_ANY));
		CHECK(r.hops.lo == 2);
		CHECK(r.len.flags == FILTER_IV_HI_INC);
		CHECK(r.len.lo == 10);
		CHECK(r.len.hi == 100);
		CHECK(r.snr.flags == (FILTER_IV_LO_INC | FILTER_IV_HI_INC));
		CHECK(r.snr.lo == (uint16_t)(int16_t)-13);
		CHECK(r.snr.hi == 2);
	}
	{
		/* AddBareValueIsExactInterval */
		Fixture t;
		t.ok("add hops=3");
		CHECK(t.f.rule(0).hops.flags == (FILTER_IV_LO_INC | FILTER_IV_HI_INC));
		CHECK(t.f.rule(0).hops.lo == 3);
		CHECK(t.f.rule(0).hops.hi == 3);
	}
	{
		/* AddAsteriskAsteriskLeavesPredicateUnset */
		Fixture t;
		t.ok("add hops=(*,*)");
		CHECK(t.f.rule(0).hops.flags == 0);
	}
	{
		/* AddPathPredicate */
		Fixture t;
		t.ok("add path=^A1B2>CC$");
		const FilterRule &r = t.f.rule(0);
		CHECK(r.path.count == 2);
		CHECK(r.path.pos == (FILTER_PATH_FIRST | FILTER_PATH_LAST));
		CHECK(r.path.len[0] == 2);
		CHECK(r.path.bytes[0][0] == 0xA1);
		CHECK(r.path.bytes[0][1] == 0xB2);
		CHECK(r.path.len[1] == 1);
		CHECK(r.path.bytes[1][0] == 0xCC);
		if (fitsCli("AddPathPredicate", 2, 1)) {
			t.ok("add path=BB$");
			CHECK(t.f.rule(1).path.pos == FILTER_PATH_LAST);
			if (fitsCli("AddPathPredicate", 3, 1)) {
				t.ok("add path=^CC");
				CHECK(t.f.rule(2).path.pos == FILTER_PATH_FIRST);
			}
		}
	}
	{
		/* AddHsizePredicate */
		Fixture t;
		t.ok("add hsize=1,2,4");
		CHECK(t.f.rule(0).hash_size_mask == 0x0B);
	}
	{
		/* SaveLoadRoundtripPreservesPathAndIntervals (the CLI half) */
		Fixture t;
		expectReply(t.cli("add path=^A1B2>CC$ hsize=1,2 len=[10,20] chanhash=AA snr=[-3,0.5]"), "OK - rule 0 added");
		PacketFilter restored;
		CHECK(loadBytes(restored, saveBytes(t.f)) == FilterLoadResult::Loaded);
		const FilterRule &r = restored.rule(0);
		CHECK(r.path.count == 2);
		CHECK(r.hash_size_mask == 0x03);
		CHECK(r.len.lo == 10 && r.len.hi == 20);
		CHECK(r.chan_flags == FILTER_CHANFLG_HASH_SET);
		CHECK(r.chan_hash == 0xAA);
		CHECK(r.snr.lo == (uint16_t)(int16_t)-12);
		CHECK(r.snr.hi == 2);
	}
}

TEST(cliRegions, "FILT-CLI-007", "Reference: region= stores canonical names from the resolver; * means unscoped")
{
	/* AddRegionPredicateCanonicalizesViaPrefix */
	Fixture t;
	t.ok("add region=TestN");
	CHECK(strcmp(t.f.rule(0).regions, "TestNorth") == 0);
	if (!fitsCli("AddRegionPredicateCanonicalizesViaPrefix", 2, 1)) return;
	t.ok("add region=*,TestS");
	CHECK(strcmp(t.f.rule(1).regions, "unscoped,TestSouth") == 0);
}

TEST(cliPatterns, "FILT-CLI-008", "Reference: sender=/text= store the pattern; a quoted value keeps its spaces and get quotes it")
{
	{
		/* AddSenderAndTextPatterns */
		Fixture t;
		t.ok("add sender=^SpamBot$ text=^BEACON");
		CHECK(strcmp(t.f.rule(0).sender, "^SpamBot$") == 0);
		CHECK(strcmp(t.f.rule(0).text, "^BEACON") == 0);
	}
	{
		/* AddQuotedTextWithSpaces */
		Fixture t;
		t.ok("add text=\"^RX in place\"");
		CHECK(strcmp(t.f.rule(0).text, "^RX in place") == 0);
		CHECK(content(t.f, 0, "Alice", "RX in place now") == FILTER_ACT_DROP);
	}
	{
		/* SenderAndTextPredicatesCombine */
		Fixture t;
		t.ok("add sender=^SpamBot text=\"^RX in place\"");
		CHECK(content(t.f, 0, "SpamBot", "RX in place") == FILTER_ACT_DROP);
		CHECK(content(t.f, 0, "OtherGuy", "RX in place") == FILTER_ACT_ALLOW);
	}
	{
		/* GetQuotesValuesContainingSpaces */
		Fixture t;
		t.ok("add sender=^SpamBot text=\"^RX in place\"");
		CHECK(has(t.cli("get 0"), "sender=^SpamBot text=\"^RX in place\""));
	}
}

TEST(cliForward, "FILT-CLI-009", "Reference: action=forward stores 2, logonly is refused, list and get say forward")
{
	{
		/* AddForwardAction */
		Fixture t;
		t.ok("add sender=x action=forward");
		CHECK(t.f.rule(0).action == FILTER_ACT_FORWARD);
		CHECK(t.f.rule(0).action == 2);
	}
	{
		/* LogonlyKeywordRejected */
		Fixture t;
		expectReply(t.cli("add sender=x action=logonly"), "Err - action must be drop|forward");
		CHECK(t.f.numRules() == 0);
	}
	{
		/* ListAndGetShowForward */
		Fixture t;
		t.ok("add sender=^Alice action=forward");
		expectReply(t.cli("list"), "0: forward sender=^Alice");
		CHECK(t.cli("get 0").find("forward sender=^Alice") == 0);
	}
	{
		/* LegacyByteLoadsAsForward (the CLI half): the record's action byte is 2 and a reloaded rule says forward */
		Fixture t;
		expectReply(t.cli("add sender=^Alice action=forward"), "OK - rule 0 added");
		const std::vector<uint8_t> file = saveBytes(t.f);
		CHECK(file[8] == 2);
		Fixture back;
		CHECK(loadBytes(back.f, file) == FilterLoadResult::Loaded);
		CHECK(back.cli("get 0").find("forward sender=^Alice") == 0);
	}
}

TEST(cliAddRejects, "FILT-CLI-010", "Reference: every malformed add value is refused with its message and leaves no rule")
{
	/* AddRejectsBadValues */
	static const struct {
		const char *cmd;
		const char *err_fragment;
	} cases[] = {
		{ "add foo=bar", "Err - unknown param" },
		{ "add nokeyvalue", "Err - expected key=value" },
		{ "add type=wat", "Err - unknown type" },
		{ "add route=sideways", "Err - route must be flood|direct" },
		{ "add hops=[2", "Err - bad hops interval" },
		{ "add hops=[a,b]", "Err - bad hops interval" },
		{ "add hops=70000", "Err - bad hops interval" },
		{ "add len=[2,*", "Err - bad len interval" },
		{ "add snr=abc", "Err - bad snr interval" },
		{ "add path=zz", "Err - bad path spec" },
		{ "add path=A", "Err - bad path spec" },
		{ "add hsize=5", "Err - hsize values are 1..4" },
		{ "add hsize=2x", "Err - hsize values are 1..4" },
		{ "add chanhash=ABCD", "Err - chanhash must be 2 hex chars" },
		{ "add chanhash=11223344", "Err - chanhash must be 2 hex chars" },
		{ "add chan=nosuchchan", "Err - unknown chan" },
		{ "add region=Nowhere", "Err - unknown region" },
		{ "add action=ban", "Err - action must be drop|forward" },
		{ "add action=logonly", "Err - action must be drop|forward" },
		{ "add sender=[a", "Err - bad/long sender regex" },
		{ "add text=[a", "Err - bad/long text regex" },
		{ "add text=", "Err - empty regex" },
		{ "add sender=", "Err - empty regex" },
		{ "add chan=#", "Err - empty chan name" },
		{ "add text=\"unterminated", "Err - unbalanced quotes" },
	};
	Fixture t;
	for (const auto &c : cases) {
		const std::string r = t.cli(c.cmd);
		if (r.find(c.err_fragment) != 0) fprintf(stderr, "%s -> %s\n", c.cmd, r.c_str());
		CHECK(r.find(c.err_fragment) == 0);
		CHECK(t.f.numRules() == 0);
	}
}

TEST(cliThrottle, "FILT-CLI-011", "Reference: throttle= is shown with pass= in get, persisted, and range-checked")
{
	{
		/* ThrottleCliRoundTrip */
		Fixture t;
		t.ok("add type=advert");
		if (fitsCli("ThrottleCliRoundTrip", 2, 1)) {
			t.ok("add type=advert throttle=60");
			const std::string g0 = t.cli("get 0");
			const std::string g1 = t.cli("get 1");
			CHECK(!has(g0, " throttle="));
			CHECK(!has(g0, " pass="));
			CHECK(has(g1, " throttle=60"));
			CHECK(has(g1, " pass=0"));
			const std::vector<uint8_t> file = saveBytes(t.f);
			CHECK(ruleRecord(file, 0) != ruleRecord(file, 1));
		}

		/* the reference sets throttle_pass = 3; here three within-budget passes, 60 s apart, on a filter
		 * whose only rule is the throttled one */
		Fixture u;
		u.ok("add type=advert throttle=60");
		const uint8_t key[4] = { 1, 2, 3, 4 };
		for (uint64_t s = 0; s < 3; s++) {
			mesh::Packet a = advert(key);
			CHECK(u.f.checkPacket(&a, s * 60000, NULL, 0) == FILTER_ACT_ALLOW);
		}
		const std::string g = u.cli("get 0");
		CHECK(has(g, " throttle=60"));
		CHECK(has(g, " pass=3"));
	}
	{
		/* ThrottleCliRejects */
		Fixture t;
		const char *msg = "Err - throttle must be 1..65535 s (omit for no limit)";
		expectReply(t.cli("add throttle=0"), msg);
		expectReply(t.cli("add throttle=65536"), msg);
		expectReply(t.cli("add throttle=abc"), msg);
		expectReply(t.cli("add throttle=60s"), msg);
		expectReply(t.cli("add throttle=-1"), msg);
		expectReply(t.cli("add throttle="), msg);
		CHECK(t.f.numRules() == 0);
	}
}

TEST(cliProb, "FILT-CLI-012", "Reference: prob= is range-checked, shown only when set, and persisted")
{
	{
		/* ProbParseRejectsInvalid */
		Fixture t;
		CHECK(startsWith(t.cli("add prob=0"), "Err -"));
		CHECK(startsWith(t.cli("add prob=101"), "Err -"));
		CHECK(startsWith(t.cli("add prob=abc"), "Err -"));
		CHECK(startsWith(t.cli("add prob="), "Err -"));
		CHECK(startsWith(t.cli("add prob=5x"), "Err -"));
		CHECK(t.f.numRules() == 0);
	}
	{
		/* ProbShownInGetAndPersists */
		Fixture t;
		t.ok("add type=advert");
		if (fitsCli("ProbShownInGetAndPersists", 2, 1)) {
			t.ok("add type=advert prob=50");
			CHECK(!has(t.cli("get 0"), " prob="));
			CHECK(has(t.cli("get 1"), " prob=50"));
			const std::vector<uint8_t> file = saveBytes(t.f);
			CHECK(ruleRecord(file, 0) != ruleRecord(file, 1));
		}
	}
	{
		/* ProbPersistsRoundtrip */
		Fixture t;
		t.ok("add type=advert prob=75");
		const std::vector<uint8_t> saved = saveBytes(t.f);
		PacketFilter restored;
		CHECK(loadBytes(restored, saved) == FilterLoadResult::Loaded);
		CHECK(restored.numRules() == 1);
		CHECK(restored.rule(0).prob == 75);
		CHECK(saveBytes(restored) == saved);
	}
}

TEST(cliFullRule, "FILT-CLI-013", "Reference: a rule with every predicate: get stops at the reply bound, list cuts at a field")
{
	const char *add = "add type=txt route=flood hops=1 len=1 snr=0 path=^10$ hsize=1 chan=#t chanhash=AA "
			  "region=TestNorth sender=\"^X\" text=\"^y\" prob=50 throttle=65535";
	{
		/* ThrottleGetFullyLoadedRuleTruncatesAtReplyBuffer */
		Fixture t;
		if (fitsCli("ThrottleGetFullyLoadedRuleTruncatesAtReplyBuffer", 1, 2)) {
			expectReply(t.cli(add), "OK - rule 0 added");
			const std::string reply = t.cli("get 0");
			CHECK(reply.size() == (size_t)FILTER_CLI_REPLY_MAX - 1);
			CHECK(has(reply, "prob=50"));
			CHECK(!has(reply, "air="));
		}
	}
	{
		/* ListAbbreviatesOversizedRuleAtFieldBoundary */
		Fixture t;
		if (fitsCli("ListAbbreviatesOversizedRuleAtFieldBoundary", 1, 2)) {
			expectReply(t.cli(add), "OK - rule 0 added");
			const std::string page = t.cli("list");
			CHECK(has(page, "prob=50"));
			CHECK(!has(page, "throttle=65535"));
			CHECK(endsWith(page, ".."));
			const std::string full = t.cli("get 0");
			CHECK(full.size() == (size_t)FILTER_CLI_REPLY_MAX - 1);
			CHECK(has(full, "prob=50.."));
			CHECK(!has(full, "air="));
		}
	}
}

TEST(cliPatternLimits, "FILT-CLI-014", "Reference: pattern length limits, alternation accepted and shown verbatim, structure refused")
{
	{
		/* AddRejectsOverlongRegexWithoutTruncating */
		Fixture t;
		expectReply(t.cli("add sender=" + std::string(40, 'a')), "Err - bad/long sender regex");
		CHECK(t.f.numRules() == 0);
	}
	{
		/* AddAcceptsAlternationAndGetRoundTrips */
		Fixture t;
		expectReply(t.cli("add sender=^Alice$|^Bob$ text=^PING$|^PONG$"), "OK - rule 0 added");
		const std::string got = t.cli("get 0");
		CHECK(has(got, "sender=^Alice$|^Bob$"));
		CHECK(has(got, "text=^PING$|^PONG$"));
		CHECK(strcmp(t.f.rule(0).sender, "^Alice$|^Bob$") == 0);
		CHECK(strcmp(t.f.rule(0).text, "^PING$|^PONG$") == 0);
	}
	{
		/* AddAcceptsGroupedSpellingButItDoesNotMatchAlice */
		Fixture t;
		expectReply(t.cli("add sender=^(Alice|Bob)$"), "OK - rule 0 added");
		CHECK(content(t.f, 0, "Alice", "hi") == FILTER_ACT_ALLOW);
		CHECK(t.f.ruleStats(0).hits == 0);
	}
	{
		/* AddRejectsAlternationStructure */
		Fixture t;
		expectReply(t.cli("add sender=A|"), "Err - empty alternative in sender regex");
		expectReply(t.cli("add text=|A"), "Err - empty alternative in text regex");
		expectReply(t.cli("add sender=A||B"), "Err - empty alternative in sender regex");
		expectReply(t.cli("add text=a|b|c|d|e|f|g|h|i"), "Err - too many alternatives (max 8) in text regex");
		CHECK(t.f.numRules() == 0);
		expectReply(t.cli("add sender=A|[a"), "Err - bad/long sender regex");
		expectReply(t.cli("add sender=Alice\\|Bob"), "OK - rule 0 added");
		CHECK(has(t.cli("get 0"), "sender=Alice\\|Bob"));
	}
	{
		/* V7PatternLengthsRoundTrip (the CLI half): 31 and 63 characters fit, one more is refused */
		Fixture t;
		std::string s31;
		while (s31.size() + 3 <= 31) s31 += "[a]";
		s31 += "a";
		std::string t63;
		while (t63.size() + 3 <= 57) t63 += "[b]";
		t63 += "\\d\\dab";
		CHECK(s31.size() == 31 && t63.size() == 63);
		CHECK(startsWith(t.cli("add sender=" + s31), "OK "));
		CHECK(startsWith(t.cli("add sender=" + s31 + "a"), "Err "));
		if (fitsCli("V7PatternLengthsRoundTrip", 2, 1)) {
			CHECK(startsWith(t.cli("add text=" + t63), "OK "));
			CHECK(startsWith(t.cli("add text=" + t63 + "b"), "Err "));
			CHECK(t.f.numRules() == 2);
			CHECK(strcmp(t.f.rule(0).sender, s31.c_str()) == 0);
			CHECK(strcmp(t.f.rule(1).text, t63.c_str()) == 0);
		}
	}
}

TEST(cliAddLimits, "FILT-CLI-015", "Reference: empty path segments, long commands and tokens, a full rule list")
{
	{
		/* AddPathRejectsEmptySegments */
		Fixture t;
		expectReply(t.cli("add path=10>"), "Err - bad path spec");
		expectReply(t.cli("add path=>10"), "Err - bad path spec");
		expectReply(t.cli("add path=10>>20"), "Err - bad path spec");
		CHECK(t.f.numRules() == 0);
	}
	{
		/* LongCommandIsTruncatedSafely */
		Fixture t;
		const std::string reply = t.cli("add text=" + std::string(300, 'a'));
		CHECK(startsWith(reply, "Err -"));
		CHECK(reply.size() <= (size_t)MAX_PACKET_PAYLOAD);
		CHECK(t.f.numRules() == 0);
	}
	{
		/* AddRejectsWhenFull */
		Fixture t;
		for (int i = 0; i < FILTER_MAX_RULES; i++) CHECK(t.f.addRule() == i);
		expectReply(t.cli("add type=advert"), "Err - rule list full");
	}
	{
		/* LongTokenErrorsStayWithinReplyBuffer */
		Fixture t;
		const std::string long_tok(150, 'a');
		std::string reply = t.cli("add " + long_tok);
		CHECK(reply.size() <= (size_t)FILTER_CLI_REPLY_MAX - 1);
		CHECK(reply.find("Err - expected key=value") == 0);
		reply = t.cli("add " + long_tok + "=x");
		CHECK(reply.size() <= (size_t)FILTER_CLI_REPLY_MAX - 1);
		CHECK(reply.find("Err - unknown param") == 0);
		CHECK(t.f.numRules() == 0);
	}
	{
		/* V7CapacityRoundTrip (the CLI half): a full store, a chan= bit above 16 (the top bit in a smaller
		 * store), a full rule list */
		Fixture t;
		for (int i = 0; i < FILTER_MAX_CHANNELS - 1; i++) {
			CHECK(startsWith(t.cli("chan add #c" + std::to_string(i)), "OK "));
		}
		CHECK(t.f.numChannels() == FILTER_MAX_CHANNELS);
		const std::string high = FILTER_MAX_CHANNELS > 21 ? "#c20" :
			FILTER_MAX_CHANNELS > 1 ? "#c" + std::to_string(FILTER_MAX_CHANNELS - 2) : "Public";
		expectReply(t.cli("add chan=" + high), "OK - rule 0 added");
		CHECK(t.f.rule(0).chan_mask == 1u << t.f.indexOfChannel(high.c_str()));
		for (int i = 1; i < FILTER_MAX_RULES; i++) CHECK(startsWith(t.cli("add type=advert"), "OK "));
		expectReply(t.cli("add type=advert"), "Err - rule list full");
		PacketFilter restored;
		CHECK(loadBytes(restored, saveBytes(t.f)) == FilterLoadResult::Loaded);
		CHECK(restored.numRules() == FILTER_MAX_RULES);
		CHECK(restored.rule(0).chan_mask == 1u << restored.indexOfChannel(high.c_str()));
	}
}

TEST(cliRuleIndex, "FILT-CLI-016", "Reference: rule indexes refuse non-digits, signs, hex and out-of-range values")
{
	{
		/* RuleIdxRejectsNonNumeric */
		Fixture t;
		t.ok("add type=advert");
		CHECK(startsWith(t.cli("get abc"), "Err -"));
		CHECK(startsWith(t.cli("disable abc"), "Err -"));
		CHECK(startsWith(t.cli("enable 1x"), "Err -"));
		CHECK(t.f.rule(0).enabled);
	}
	{
		/* RuleIdxRejectsNegativeHexAndHuge */
		Fixture t;
		t.ok("add type=advert");
		CHECK(startsWith(t.cli("get -1"), "Err -"));
		CHECK(startsWith(t.cli("del -1"), "Err -"));
		CHECK(startsWith(t.cli("get 0x10"), "Err -"));
		CHECK(startsWith(t.cli("get 99999"), "Err -"));
		CHECK(startsWith(t.cli("disable 99999999999999"), "Err -"));
		CHECK(t.cli("get 0").find("drop type=advert") == 0);
	}
}

TEST(cliBookkeeping, "FILT-CLI-017", "Reference: get, enable, disable, del, clear")
{
	/* GetEnableDisableDelClear */
	Fixture t;
	t.ok("add type=advert");
	CHECK(t.cli("get 0").find("drop type=advert") == 0);
	expectReply(t.cli("disable 0"), "OK - rule 0 disabled");
	CHECK(!t.f.rule(0).enabled);
	CHECK(t.cli("get 0").find("disabled drop type=advert") == 0);
	expectReply(t.cli("enable 0"), "OK - rule 0 enabled");
	CHECK(t.f.rule(0).enabled);
	CHECK(t.cli("get 0").find("drop type=advert") == 0);
	expectReply(t.cli("get 5"), "Err - no such rule");
	expectReply(t.cli("del 5"), "Err - no such rule");
	expectReply(t.cli("del"), "Err - rule index required");
	if (!fitsCli("GetEnableDisableDelClear", 2, 1)) return;
	t.ok("add type=txt");
	expectReply(t.cli("del 0"), "OK - rule 0 deleted");
	CHECK(t.f.numRules() == 1);
	expectReply(t.cli("clear"), "OK - rules cleared (chans kept)");
	CHECK(t.f.numRules() == 0);
}

TEST(cliListStats, "FILT-CLI-018", "Reference: list lines carry no counters; stats carries the totals and hits")
{
	{
		/* ListAndStatsOutput: three hits (the reference sets hits = 3) */
		Fixture t;
		t.ok("add type=advert");
		const uint8_t key[4] = { 9, 9, 9, 9 };
		for (int i = 0; i < 3; i++) {
			mesh::Packet a = advert(key);
			CHECK(t.f.checkPacket(&a, 0, NULL, 0) == FILTER_ACT_DROP);
		}
		expectReply(t.cli("list"), "0: drop type=advert");
		CHECK(t.cli("stats").find("lim:0 abort:0 air:0s:0%; hits: 0:3") == 0);
	}
	{
		/* ListEmpty */
		Fixture t;
		expectReply(t.cli("list"), "no rules");
	}
	{
		/* ListRejectsBadStart; with one rule slot, start index 1 is out of range */
		Fixture t;
		t.ok("add type=advert");
		expectReply(t.cli("list 1"), FILTER_MAX_RULES > 1 ? "Err - start index 1 is past the last rule (0)" :
			    "Err - usage: list [<start-idx>]");
		CHECK(startsWith(t.cli("list 99"), "Err -"));
		CHECK(startsWith(t.cli("list -1"), "Err -"));
		expectReply(t.cli("list junk"), "Err - usage: list [<start-idx>]");
	}
	{
		/* ListOmitsEnabledAndShowsDisabled */
		Fixture t;
		t.ok("add type=advert");
		expectReply(t.cli("list"), "0: drop type=advert");
		t.ok("disable 0");
		expectReply(t.cli("list"), "0: disabled drop type=advert");
	}
	{
		/* ListEntryBodyMatchesGetBody: the reference sets hits = 5 and throttle_pass = 12; here one pass and
		 * five hits come from #test messages by bob */
		Fixture t;
		if (fitsCli("ListEntryBodyMatchesGetBody", 1, 2)) {
			t.ok("add chan=#test sender=^bob throttle=60");
			const int test = t.f.indexOfChannel("#test");
			CHECK(content(t.f, test, "bob", "hi", 0) == FILTER_ACT_ALLOW);
			for (int i = 0; i < 5; i++) CHECK(content(t.f, test, "bob", "hi", 1000) == FILTER_ACT_DROP);
			const std::string list = t.cli("list");
			const std::string get = t.cli("get 0");
			expectReply(get, "drop chan=#test sender=^bob throttle=60 hits=5 pass=1 air=0s");
			CHECK(list.substr(0, 3) == "0: ");
			CHECK(list.substr(3) == get.substr(0, get.find(" hits=")));
			CHECK(!has(list, "hits="));
		}
	}
}

TEST(cliListPages, "FILT-CLI-019", "Reference: a long rule list pages with a ... line and every rule is shown once")
{
	/* ListPaginatesAndTerminates */
	Fixture t;
	if (!fitsCli("ListPaginatesAndTerminates", 5, 1)) return;
	const std::string s(20, 'a');
	const std::string b(20, 'b');
	for (int i = 0; i < 5; i++) t.ok("add sender=" + s + " text=" + b);
	std::string page = t.cli("list");
	CHECK(endsWith(page, "..."));
	std::vector<int> seen;
	std::vector<std::string> pages{ page };
	for (;;) {
		const size_t marker = page.rfind("\n...");
		if (marker == std::string::npos) break;
		const size_t last_nl = page.rfind('\n', marker - 1);
		const int resume = atoi(page.substr(last_nl + 1, marker - last_nl - 1).c_str()) + 1;
		page = t.cli("list " + std::to_string(resume));
		pages.push_back(page);
		CHECK(pages.size() < 20);
	}
	for (std::string body : pages) {
		if (endsWith(body, "...")) body.resize(body.size() - 3);
		while (!body.empty() && body.back() == '\n') body.pop_back();
		for (const std::string &line : splitOn(body, '\n')) {
			const size_t colon = line.find(": ");
			CHECK(colon != std::string::npos);
			const int idx = atoi(line.substr(0, colon).c_str());
			for (int s2 : seen) CHECK(s2 != idx);
			seen.push_back(idx);
		}
	}
	CHECK(seen.size() == 5);
	for (int i = 0; i < 5; i++) CHECK(seen[i] == i);
	CHECK(!has(pages.back(), "..."));
}

TEST(cliChanAdd, "FILT-CLI-020", "Reference: chan add: usage, bare '#', keys, duplicates, long names; a refused key stores nothing")
{
	{
		/* ChanAddRejectsBareHash */
		Fixture t;
		expectReply(t.cli("chan add #"), "Err - empty chan name");
		expectReply(t.cli("chan add"), "Err - usage: filter chan add <name> [<psk-hex>]");
	}
	{
		/* ChanAddNamedRequiresPsk */
		Fixture t;
		expectReply(t.cli("chan add nodata"), "Err - psk required for non-# names");
		if (fitsCli("ChanAddNamedRequiresPsk", 0, 2)) {
			CHECK(t.cli("chan add backup 00112233445566778899aabbccddeeff").find("OK - chan backup h=") == 0);
			const int idx = t.f.indexOfChannel("backup");
			CHECK(idx >= 0);
			CHECK(t.f.channel(idx).secret_len == 16);
		}
	}
	{
		/* ChanAddErrors */
		Fixture t;
		CHECK(t.cli("chan") == t.cli("chan list"));
		expectReply(t.cli("chan add"), "Err - usage: filter chan add <name> [<psk-hex>]");
		expectReply(t.cli("chan add Public"), "Err - channel exists");
		expectReply(t.cli("chan add #x deadbeef"), "Err - psk must be 32 or 64 hex chars");
		expectReply(t.cli("chan add " + std::string(FILTER_CHAN_NAME_LEN, 'n')), "Err - name too long");
		expectReply(t.cli("chan del nosuch"), "Err - unknown channel");
	}
	{
		/* ChanAddRejectsBadPskLength */
		Fixture t;
		const char *len_msg = "Err - psk must be 32 or 64 hex chars";
		expectReply(t.cli("chan add bad1 0011"), len_msg);
		expectReply(t.cli("chan add bad2 001122334455667788990011223344556677"), len_msg);
		expectReply(t.cli("chan add bad3 00112233445566778899001122334455667788"), len_msg);
		expectReply(t.cli("chan add bad4 0011223344556677889900112233445566778899aabb"), len_msg);
		expectReply(t.cli("chan add bad5 zz112233445566778899001122334455"), "Err - bad psk or store full");
		CHECK(t.f.numChannels() == 1);
	}
	{
		/* ChanAddKeepsStoreIntactAfterRejectedKey */
		Fixture t;
		if (fitsCli("ChanAddKeepsStoreIntactAfterRejectedKey", 0, 2)) {
			CHECK(startsWith(t.cli("chan add keep 00112233445566778899aabbccddeeff"), "OK "));
			const FilterChannel before0 = t.f.channel(0);
			const FilterChannel before1 = t.f.channel(1);
			expectReply(t.cli("chan add bad 00112233445566778899aabbccddeeff0011"), "Err - psk must be 32 or 64 hex chars");
			expectReply(t.cli("chan add bad 00112233445566778899aabbccddeeff00"), "Err - psk must be 32 or 64 hex chars");
			CHECK(t.f.numChannels() == 2);
			CHECK(memcmp(&before0, &t.f.channel(0), sizeof(before0)) == 0);
			CHECK(memcmp(&before1, &t.f.channel(1), sizeof(before1)) == 0);
			CHECK(t.f.indexOfChannel("bad") < 0);
		}
	}
}

TEST(cliChanNames, "FILT-CLI-021", "Reference: channel names refuse , = \" and control characters; a quoted name with a space round-trips")
{
	{
		/* ChanNameRejectsUnrepresentableChars */
		Fixture t;
		const char *msg = "Err - chan name must not contain , = \" or control chars";
		expectReply(t.cli("chan add \"a,b\" 00112233445566778899aabbccddeeff"), msg);
		expectReply(t.cli("chan add \"a=b\" 00112233445566778899aabbccddeeff"), msg);
		CHECK(t.f.numChannels() == 1);
		if (fitsCli("ChanNameRejectsUnrepresentableChars", 0, 2)) {
			CHECK(startsWith(t.cli("chan add \"two words\" 00112233445566778899aabbccddeeff"), "OK "));
			CHECK(t.f.indexOfChannel("two words") >= 0);
		}
	}
	{
		/* ChanNameValidationIsSharedByEveryCreationPath (the CLI half) */
		Fixture t;
		if (fitsCli("ChanNameValidationIsSharedByEveryCreationPath", 1, 2)) {
			CHECK(t.f.addChannel("a b", KEY) >= 0);
			expectReply(t.cli("add chan=\"a b\""), "OK - rule 0 added");
		}
	}
	{
		/* QuotedChanNameSurvivesRuleRoundTrip */
		Fixture t;
		if (fitsCli("QuotedChanNameSurvivesRuleRoundTrip", 2, 2)) {
			CHECK(startsWith(t.cli("chan add \"two words\" 00112233445566778899aabbccddeeff"), "OK "));
			expectReply(t.cli("add chan=\"two words\""), "OK - rule 0 added");
			CHECK(has(t.cli("get 0"), "chan=\"two words\""));
			expectReply(t.cli("add chan=\"two words\""), "OK - rule 1 added");
		}
	}
}

TEST(cliSharedHash, "FILT-CLI-022", "Reference: chan add says when a second distinct key shares an on-air hash; aliases do not count")
{
	{
		/* ChanAddNotesSharedHashKeys */
		Fixture t;
		if (fitsCli("ChanAddNotesSharedHashKeys", 0, 3)) {
			const std::string first = t.cli(std::string("chan add one ") + KEY);
			CHECK(has(first, "OK - chan one h="));
			CHECK(!has(first, "multiple keys"));
			const std::string alias = t.cli(std::string("chan add two ") + KEY);
			CHECK(has(alias, "OK - chan two h="));
			CHECK(!has(alias, "multiple keys"));
			if (fitsCli("ChanAddNotesSharedHashKeys", 0, 4)) {
				const std::string other = findKeyWithTag(t.f.channel(t.f.indexOfChannel("one")).hash);
				CHECK(!other.empty());
				const std::string collide = t.cli("chan add three " + other);
				CHECK(has(collide, "OK - chan three h="));
				CHECK(has(collide, "multiple keys on this hash; core tries 4"));
			}
		}
	}
	{
		/* SearchChannelsSkipsAliasKeys (the CLI half): aliases and a collision are all accepted */
		Fixture t;
		if (fitsCli("SearchChannelsSkipsAliasKeys", 0, 7)) {
			CHECK(startsWith(t.cli(std::string("chan add base ") + KEY), "OK "));
			const uint8_t tag = t.f.channel(t.f.indexOfChannel("base")).hash;
			for (int i = 0; i < 4; i++) {
				const std::string r = t.cli("chan add alias" + std::to_string(i) + " " + KEY);
				CHECK(startsWith(r, "OK ") && !has(r, "multiple keys"));
			}
			const std::string other = findKeyWithTag(tag);
			CHECK(startsWith(t.cli("chan add other " + other), "OK "));
			CHECK(startsWith(t.cli("add"), "OK "));   /* keys are offered while a rule reads content */
			mesh::GroupChannel dest[4];
			CHECK(t.f.searchChannelsByHash(&tag, dest, 4) == 2);
		}
	}
}

TEST(cliStoreFull, "FILT-CLI-023", "Reference: a full channel store refuses chan add and an auto-provisioning chan=")
{
	{
		/* ChanStoreFull */
		Fixture t;
		for (int i = 0; i < FILTER_MAX_CHANNELS - 1; i++) {
			CHECK(startsWith(t.cli("chan add #full" + std::to_string(i)), "OK "));
		}
		expectReply(t.cli("chan add #onemore"), "Err - bad psk or store full");
	}
	{
		/* AddChanAutoProvisionStoreFull */
		Fixture t;
		for (int i = 0; i < FILTER_MAX_CHANNELS - 1; i++) {
			CHECK(startsWith(t.cli("chan add #full" + std::to_string(i)), "OK "));
		}
		expectReply(t.cli("add chan=#overflow"), "Err - chan store full");
	}
}

TEST(cliChanDelete, "FILT-CLI-024", "Reference: chan del remaps rule masks, also at the top of a full store")
{
	{
		/* ChanDelRemapsRuleMasks */
		Fixture t;
		if (fitsCli("ChanDelRemapsRuleMasks", 1, 4)) {
			t.ok("chan add #a");
			t.ok("chan add #b");
			t.ok("chan add #c");
			expectReply(t.cli("add chan=#a,#b,#c"), "OK - rule 0 added");
			CHECK(t.f.rule(0).chan_mask == 0x0E);
			expectReply(t.cli("chan del #a"), "OK - chan #a deleted");
			CHECK(t.f.numChannels() == 3);
			CHECK(t.f.rule(0).chan_mask == 0x06);
			CHECK(content(t.f, t.f.indexOfChannel("#b"), "x", "y") == FILTER_ACT_DROP);
		}
	}
	{
		/* ChanDelRemapsMasksAtTheWidenedStoreEdge: the top channel of a full store */
		Fixture t;
		for (int i = 0; i < FILTER_MAX_CHANNELS - 1; i++) {
			CHECK(startsWith(t.cli("chan add #c" + std::to_string(i)), "OK "));
		}
		if (fitsCli("ChanDelRemapsMasksAtTheWidenedStoreEdge", 1, 2)) {
			const std::string top = "#c" + std::to_string(FILTER_MAX_CHANNELS - 2);
			const int last = t.f.indexOfChannel(top.c_str());
			CHECK(last == FILTER_MAX_CHANNELS - 1);
			CHECK(t.f.indexOfChannel("Public") == 0);
			expectReply(t.cli("add chan=Public," + top), "OK - rule 0 added");
			CHECK(t.f.rule(0).chan_mask == (1u | (1u << last)));
			expectReply(t.cli("chan del " + top), "OK - chan " + top + " deleted");
			CHECK(t.f.rule(0).chan_mask == 1u);
			CHECK(content(t.f, 0, "x", "y") == FILTER_ACT_DROP);
		}
	}
}

TEST(cliChanList, "FILT-CLI-025", "Reference: chan list format, bounded reply, continuation with next=N, short stores unchanged")
{
	{
		/* ChanListStaysWithinReplyBuffer */
		Fixture t;
		for (int i = 0; i < FILTER_MAX_CHANNELS - 1; i++) {
			CHECK(startsWith(t.cli("chan add #c" + std::to_string(i)), "OK "));
		}
		const std::string reply = t.cli("chan list");
		CHECK(reply.size() <= (size_t)FILTER_CLI_REPLY_MAX - 1);
		CHECK(has(reply, "0:Public"));
	}
	{
		/* ChanListCompactFormat: Public's real hash is 11 */
		Fixture t;
		std::string reply = t.cli("chan list");
		CHECK(has(reply, "0:Public:11"));
		CHECK(!has(reply, "k"));
		if (fitsCli("ChanListCompactFormat", 0, 2)) {
			CHECK(startsWith(t.cli("chan add #derived"), "OK "));
			reply = t.cli("chan list");
			CHECK(has(reply, "#derived:"));
		}
	}
	{
		/* ChanListContinuesWhereItWasCut; a store that fits one reply is listed whole (this key's hash is A8) */
		Fixture t;
		std::string whole = "0:Public:11";
		for (int i = 0; i < FILTER_MAX_CHANNELS - 1; i++) {
			const std::string add = t.cli("chan add longchannel" + std::to_string(i) +
						      " 00112233445566778899aabbccddeeff");
			CHECK(startsWith(add, "OK "));
			whole += " " + std::to_string(i + 1) + ":longchannel" + std::to_string(i) + ":A8";
		}
		CHECK(t.f.numChannels() == FILTER_MAX_CHANNELS);
		std::string page = t.cli("chan list");
		const size_t next_at = page.find("; next=");
		if (whole.size() < (size_t)FILTER_CLI_REPLY_MAX) {
			expectReply(page, whole);
		} else {
			CHECK(next_at != std::string::npos);
			const int start = atoi(page.substr(next_at + 7).c_str());
			CHECK(start > 0 && start < t.f.numChannels());
		}
		std::vector<std::string> pages{ page };
		for (;;) {
			const size_t nxt = page.find("; next=");
			if (nxt == std::string::npos) break;
			page = t.cli("chan list " + std::to_string(atoi(page.substr(nxt + 7).c_str())));
			pages.push_back(page);
			CHECK(pages.size() < 20);
		}
		std::vector<int> seen;
		for (const std::string &p : pages) {
			for (const std::string &tok : splitOn(p, ' ')) {
				if (tok.empty() || tok[0] < '0' || tok[0] > '9') continue;
				int colons = 0;
				for (char c : tok) colons += c == ':';
				CHECK(colons == 2);
				const int idx = atoi(tok.substr(0, tok.find(':')).c_str());
				for (int s : seen) CHECK(s != idx);
				seen.push_back(idx);
			}
		}
		CHECK(seen.size() == (size_t)t.f.numChannels());
		for (int i = 0; i < t.f.numChannels(); i++) CHECK(seen[i] == i);
		CHECK(!has(pages.back(), "; next="));
		CHECK(startsWith(t.cli("chan list " + std::to_string(t.f.numChannels())), "Err -"));
	}
	{
		/* ShortStoreListsWithoutAContinuation */
		Fixture t;
		if (fitsCli("ShortStoreListsWithoutAContinuation", 0, 2)) {
			CHECK(startsWith(t.cli("chan add #one 00112233445566778899aabbccddeeff"), "OK "));
			const std::string all = t.cli("chan list");
			CHECK(!has(all, "; next="));
			CHECK(has(all, "0:Public"));
			CHECK(has(all, "1:#one"));
		}
	}
}

TEST(cliChanLists, "FILT-CLI-026", "Reference: a chan= list can name every stored channel; empty and unknown names are refused")
{
	{
		/* ChanListNamesEveryStoredChannel */
		Fixture t;
		std::string names;
		for (int i = 0; i < FILTER_MAX_CHANNELS - 1; i++) {
			char name[16];
			snprintf(name, sizeof(name), "#c%02d", i);
			CHECK(startsWith(t.cli(std::string("chan add ") + name), "OK "));
			if (!names.empty()) names += ",";
			names += name;
		}
		/* past the 80 characters of a type= or region= list, where the store holds that many names */
		if (FILTER_MAX_CHANNELS >= 18) CHECK(names.size() > 80);
		if (fitsCli("ChanListNamesEveryStoredChannel", 1, 2)) {
			expectReply(t.cli("add chan=" + names), "OK - rule 0 added");
			CHECK(t.f.rule(0).chan_mask == ((0xFFFFFFFFu >> (32 - FILTER_MAX_CHANNELS)) & ~1u));
		}
	}
	{
		/* ChanListRejectsEmptyAndUnknownNames; a full store refuses a '#' name before the rest is read */
		Fixture t;
		const bool room = FILTER_MAX_CHANNELS > 1;
		expectReply(t.cli("add chan=#a,,#b"), room ? "Err - empty chan name" : "Err - chan store full");
		expectReply(t.cli("add chan=#a,"), room ? "Err - empty chan name" : "Err - chan store full");
		expectReply(t.cli("add chan=#"), "Err - empty chan name");
		expectReply(t.cli("add chan=nosuchchan"), "Err - unknown chan 'nosuchchan'");
		const std::string longname = "#" + std::string(20, 'y');
		expectReply(t.cli("add chan=" + longname), room ? "Err - unknown chan '" + longname + "'" :
			    "Err - chan store full");
	}
}

TEST(cliRatelimit, "FILT-CLI-027", "Reference: ratelimit show/advert/clear; clear empties the cache, not the counters")
{
	{
		/* RatelimitCommands */
		Fixture t;
		expectReply(t.cli("ratelimit"), "ratelimit advert 0h; cache 0");
		expectReply(t.cli("ratelimit advert 48"), "OK - advert ratelimit 48h");
		CHECK(t.f.advertRatelimit() == 48);
		expectReply(t.cli("ratelimit advert 721"), "Err - hours must be 0..720 (0=off)");
		expectReply(t.cli("ratelimit advert -1"), "Err - hours must be 0..720 (0=off)");
		expectReply(t.cli("ratelimit advert 0"), "OK - advert ratelimit 0h");
		CHECK(t.f.advertRatelimit() == 0);
		expectReply(t.cli("ratelimit bogus"), "Err - usage: ratelimit [advert <hours>|clear]");
		expectReply(t.cli("ratelimit advert abc"), "Err - hours must be 0..720 (0=off)");
		expectReply(t.cli("ratelimit advert 12x"), "Err - hours must be 0..720 (0=off)");
		expectReply(t.cli("ratelimit advert"), "Err - hours must be 0..720 (0=off)");
		CHECK(t.f.advertRatelimit() == 0);
	}
	{
		/* RatelimitClearCliClearsCacheNotCounters */
		Fixture t;
		t.f.setAdvertRatelimit(48);
		const uint8_t key[4] = { 7, 7, 7, 7 };
		mesh::Packet a = advert(key);
		CHECK(t.f.checkPacket(&a, 1000, NULL, 0) == FILTER_ACT_ALLOW);
		t.f.onForwardAllowed(&a, 1000);
		a.transport_codes[0] = 1;
		CHECK(t.f.checkPacket(&a, 2000, NULL, 0) == FILTER_ACT_DROP);
		CHECK(t.f.limiterDrops() == 1);
		expectReply(t.cli("ratelimit clear"), "OK - advert cache cleared");
		CHECK(t.f.advertCacheCount(2000) == 0);
		CHECK(t.f.limiterDrops() == 1);
	}
}

TEST(cliStatsReset, "FILT-CLI-028", "Reference: stats reset zeroes counters and keeps the advert history and throttle windows")
{
	/* StatsResetClearsCountersButKeepsRateState: the free throttle pass is spent by a first match instead of
	 * setting throttle_seen */
	Fixture t;
	t.f.setAdvertRatelimit(48);
	const uint8_t key[4] = { 0x11, 0x22, 0x33, 0x44 };
	mesh::Packet relayed = advert(key);
	CHECK(t.f.checkPacket(&relayed, 1000, NULL, 0) == FILTER_ACT_ALLOW);
	t.f.onForwardAllowed(&relayed, 1000);
	CHECK(t.f.advertCacheCount(2000) == 1);

	expectReply(t.cli("add type=advert throttle=60"), "OK - rule 0 added");
	const uint8_t other_key[4] = { 0x55, 0x66, 0x77, 0x88 };
	mesh::Packet dropped = advert(other_key);
	CHECK(t.f.checkPacket(&dropped, 1000, NULL, 0) == FILTER_ACT_ALLOW);
	CHECK(t.f.checkPacket(&dropped, 1000, NULL, 0) == FILTER_ACT_DROP);
	CHECK(t.f.ruleStats(0).hits > 0);
	CHECK(t.f.ruleStats(0).throttle_pass == 1);

	expectReply(t.cli("stats reset"), "OK - filter stats reset");
	CHECK(t.f.ruleStats(0).hits == 0);
	CHECK(t.f.ruleStats(0).air_ms == 0);
	CHECK(t.f.limiterDrops() == 0);
	CHECK(t.f.ruleStats(0).throttle_pass == 0);
	CHECK(t.f.advertCacheCount(2000) == 1);
	CHECK(t.f.advertRatelimit() == 48);
	CHECK(startsWith(t.cli("stats"), "lim:"));
	mesh::Packet within = advert(other_key);
	CHECK(t.f.checkPacket(&within, 2000, NULL, 0) == FILTER_ACT_DROP);
	CHECK(t.f.ruleStats(0).hits == 1);
	mesh::Packet after = advert(other_key);
	CHECK(t.f.checkPacket(&after, 62000, NULL, 0) == FILTER_ACT_ALLOW);
	CHECK(t.f.ruleStats(0).hits == 1);
	CHECK(t.f.ruleStats(0).throttle_pass == 1);
}

TEST(cliAirtime, "FILT-CLI-029", "Reference: saved airtime in stats (seconds and rounded percent) and per rule in get")
{
	const uint8_t air_key[4] = { 0x55, 0x66, 0x77, 0x88 };
	{
		/* AirSavedShownInCli */
		Fixture t;
		t.ok("add type=advert");
		mesh::Packet a = advert(air_key);
		t.f.checkPacket(&a, 0, NULL, 1337);
		CHECK(has(t.cli("stats"), " air:1s:100%;"));
		CHECK(has(t.cli("get 0"), " air=1s"));
	}
	{
		/* AirSavedPercentageWeightsAirtimeAndRounds */
		Fixture t;
		CHECK(has(t.cli("stats"), "air:0s:0%;"));
		mesh::Packet a = advert(air_key);
		t.f.checkPacket(&a, 0, NULL, 1800);
		t.ok("add type=advert");
		t.f.checkPacket(&a, 0, NULL, 1000);
		CHECK(t.f.airEvaluatedMs() == 2800);
		CHECK(has(t.cli("stats"), "air:1s:36%;"));
	}
	{
		/* AirSavedPercentageUsesWideCounters */
		Fixture t;
		mesh::Packet a = advert(air_key);
		t.f.checkPacket(&a, 0, NULL, UINT32_MAX);
		t.ok("add type=advert");
		t.f.checkPacket(&a, 0, NULL, UINT32_MAX);
		t.f.checkPacket(&a, 0, NULL, UINT32_MAX);
		CHECK(has(t.cli("stats"), "air:8589934s:67%;"));
		CHECK(has(t.cli("get 0"), "air=8589934s"));
	}
	{
		/* AirSavedPercentageSummarySurvivesHitTruncation: 32 rules; the reference then sets every rule's hits to
		 * UINT32_MAX, which this engine does not expose; the 32 hit fields overflow the reply anyway. A rule
		 * list too short to overflow it is shown whole: rule 0 matched both packets. */
		Fixture t;
		std::string whole = "lim:0 abort:0 air:8589934s:100%; hits: 0:2";
		for (int i = 0; i < FILTER_MAX_RULES; i++) {
			t.ok("add");
			if (i) whole += " " + std::to_string(i) + ":0";
		}
		mesh::Packet a = advert(air_key);
		t.f.checkPacket(&a, 0, NULL, UINT32_MAX);
		t.f.checkPacket(&a, 0, NULL, UINT32_MAX);
		char reply[FILTER_CLI_REPLY_MAX + 1] = {};
		reply[FILTER_CLI_REPLY_MAX] = '!';
		filterCli(t.f, t.regions, "stats", reply, 0);
		CHECK(reply[FILTER_CLI_REPLY_MAX] == '!');
		if (whole.size() < (size_t)FILTER_CLI_REPLY_MAX) {
			expectReply(reply, whole);
		} else {
			CHECK(strlen(reply) == (size_t)FILTER_CLI_REPLY_MAX - 1);
			CHECK(has(reply, "air:8589934s:100%; hits:"));
		}
	}
}

TEST(cliExtraTokens, "FILT-CLI-030", "Reference: a trailing token is refused with the form's usage line before anything changes")
{
	{
		/* ExtraTokensAreRejectedBeforeAnythingChanges; with one rule slot, "move 0 1" finds no rule 1 */
		Fixture t;
		const bool two = FILTER_MAX_RULES > 1;
		expectReply(t.cli("add type=advert"), "OK - rule 0 added");
		expectReply(t.cli("add type=txt"), two ? "OK - rule 1 added" : "Err - rule list full");
		static const struct {
			const char *cmd;
			const char *usage;
		} cases[] = {
			{ "on junk", "Err - usage: on" },
			{ "off junk", "Err - usage: off" },
			{ "list junk", "Err - usage: list [<start-idx>]" },
			{ "clear junk", "Err - usage: clear" },
			{ "get 0 junk", "Err - usage: get <idx>" },
			{ "enable 0 junk", "Err - usage: enable <idx>|all, disable <idx>" },
			{ "del 0 junk", "Err - usage: del <idx>" },
			{ "move 0 1 junk", "Err - usage: move <from> <to>" },
			{ "ratelimit advert 48 junk", "Err - usage: ratelimit advert <hours>" },
			{ "ratelimit clear junk", "Err - usage: ratelimit clear" },
			{ "stats junk", "Err - usage: stats [reset]" },
			{ "chan list 0 junk", "Err - usage: chan list [<start-idx>]" },
			{ "chan add #x 00112233445566778899aabbccddeeff junk", "Err - usage: filter chan add <name> [<psk-hex>]" },
			{ "chan del Public junk", "Err - usage: filter chan del <name>" },
		};
		for (const auto &c : cases) {
			expectReply(t.cli(c.cmd), two || strncmp(c.cmd, "move", 4) != 0 ? c.usage : "Err - no such rule");
		}
	}
	{
		/* RejectedTailsLeaveTheConfigUntouched */
		Fixture t;
		expectReply(t.cli("add type=advert"), "OK - rule 0 added");
		t.f.setEnabled(true);
		t.f.setAdvertRatelimit(48);
		t.f.clearAdvertCache();
		CHECK(startsWith(t.cli("off junk"), "Err -"));
		CHECK(t.f.isEnabled());
		CHECK(startsWith(t.cli("clear junk"), "Err -"));
		CHECK(t.f.numRules() == 1);
		CHECK(startsWith(t.cli("del 0 junk"), "Err -"));
		CHECK(t.f.numRules() == 1);
		CHECK(startsWith(t.cli("move 0 0 junk"), "Err -"));
		CHECK(startsWith(t.cli("ratelimit advert 0 junk"), "Err -"));
		CHECK(t.f.advertRatelimit() == 48);
	}
	{
		/* RejectedChanTailsLeaveTheStoreUntouched */
		Fixture t;
		expectReply(t.cli("chan add #new 00112233445566778899aabbccddeeff junk"),
			    "Err - usage: filter chan add <name> [<psk-hex>]");
		CHECK(t.f.indexOfChannel("#new") < 0);
		CHECK(t.f.indexOfChannel("Public") >= 0);
		expectReply(t.cli("chan del Public junk"), "Err - usage: filter chan del <name>");
		CHECK(t.f.indexOfChannel("Public") >= 0);
		CHECK(t.f.numChannels() == 1);
		if (fitsCli("RejectedChanTailsLeaveTheStoreUntouched", 0, 2)) {
			CHECK(startsWith(t.cli("chan add #new 00112233445566778899aabbccddeeff"), "OK "));
			expectReply(t.cli("chan del Public"), "OK - chan Public deleted");
			CHECK(t.f.numChannels() == 1);
		}
	}
}

TEST(cliRefusedWhole, "FILT-CLI-031", "Reference: an over-long command and unbalanced quotes are refused whole")
{
	/* OversizedAndUnbalancedCommandsAreRefusedWhole */
	Fixture t;
	expectReply(t.cli("add sender=" + std::string(300, 'a')), "Err - command too long");
	CHECK(t.f.numRules() == 0);
	expectReply(t.cli("off \"unterminated"), "Err - unbalanced quotes");
	CHECK(t.f.isEnabled());
	expectReply(t.cli("chan add \"a b 00112233445566778899aabbccddeeff"), "Err - unbalanced quotes");
	CHECK(t.f.indexOfChannel("a b 00112233445566778899aabbccddeeff") < 0);
}

TEST(cliMove, "FILT-CLI-032", "Reference: move puts a rule at the target index with its hits; same or missing indexes are refused")
{
	{
		/* MoveForwardAndBackward */
		Fixture t;
		if (fitsCli("MoveForwardAndBackward", 3, 1)) {
			t.ok("add hops=11");
			t.ok("add hops=22");
			t.ok("add hops=33");
			expectReply(t.cli("move 0 2"), "OK - rule 0 moved to 2");
			CHECK(t.f.rule(0).hops.lo == 22 && t.f.rule(1).hops.lo == 33 && t.f.rule(2).hops.lo == 11);
			expectReply(t.cli("move 2 0"), "OK - rule 2 moved to 0");
			CHECK(t.f.rule(0).hops.lo == 11 && t.f.rule(1).hops.lo == 22 && t.f.rule(2).hops.lo == 33);
		}
	}
	{
		/* MoveRejects */
		Fixture t;
		expectReply(t.cli("move 0 1"), "Err - no such rule");
		t.ok("add hops=1");
		expectReply(t.cli("move 0 0"), "Err - move: source and target are the same rule");
		expectReply(t.cli("move 0 1"), "Err - no such rule");
		expectReply(t.cli("move 1 0"), "Err - no such rule");
		CHECK(startsWith(t.cli("move -1 0"), "Err -"));
		CHECK(startsWith(t.cli("move 0 -1"), "Err -"));
		CHECK(startsWith(t.cli("move 0x1 0"), "Err -"));
		CHECK(startsWith(t.cli("move 0 99999"), "Err -"));
		CHECK(startsWith(t.cli("move 99999999999999 0"), "Err -"));
		CHECK(startsWith(t.cli("move"), "Err -"));
		CHECK(startsWith(t.cli("move 0"), "Err -"));
		CHECK(t.f.rule(0).hops.lo == 1);
		CHECK(t.f.numRules() == 1);
	}
	{
		/* MoveCarriesHits */
		Fixture t;
		if (fitsCli("MoveCarriesHits", 2, 1)) {
			t.ok("add type=advert");
			t.ok("add type=txt");
			mesh::Packet adv = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, Bytes(10, 0));
			t.f.checkPacket(&adv, 0, NULL, 0);
			CHECK(t.f.ruleStats(0).hits == 1);
			expectReply(t.cli("move 0 1"), "OK - rule 0 moved to 1");
			CHECK(t.f.ruleStats(1).hits == 1);
			CHECK(t.f.ruleStats(0).hits == 0);
		}
	}
	{
		/* MovePersistsOrder */
		Fixture t;
		if (fitsCli("MovePersistsOrder", 2, 1)) {
			t.ok("add hops=11");
			t.ok("add hops=22");
			expectReply(t.cli("move 1 0"), "OK - rule 1 moved to 0");
			const std::vector<uint8_t> file = saveBytes(t.f);
			CHECK(file[0] == FILTER_FILE_VERSION);
			PacketFilter restored;
			CHECK(loadBytes(restored, file) == FilterLoadResult::Loaded);
			CHECK(restored.rule(0).hops.lo == 22 && restored.rule(1).hops.lo == 11);
		}
	}
	{
		/* MoveLeavesChanMasksAlone */
		Fixture t;
		if (fitsCli("MoveLeavesChanMasksAlone", 2, 4)) {
			t.ok("chan add #a");
			t.ok("chan add #b");
			t.ok("chan add #c");
			expectReply(t.cli("add chan=#a,#b,#c"), "OK - rule 0 added");
			expectReply(t.cli("add chan=#b"), "OK - rule 1 added");
			expectReply(t.cli("chan del #a"), "OK - chan #a deleted");
			expectReply(t.cli("move 0 1"), "OK - rule 0 moved to 1");
			CHECK(t.f.rule(0).chan_mask == 0x02);
			CHECK(t.f.rule(1).chan_mask == 0x06);
			CHECK(content(t.f, t.f.indexOfChannel("#b"), "x", "y") == FILTER_ACT_DROP);
		}
	}
	{
		/* MoveChangesVerdicts */
		Fixture t;
		if (fitsCli("MoveChangesVerdicts", 2, 2)) {
			t.ok("add chan=#foo sender=^Alice$ action=forward");
			t.ok("add chan=#foo");
			const int foo = t.f.indexOfChannel("#foo");
			CHECK(content(t.f, foo, "Alice", "hi") == FILTER_ACT_FORWARD);
			expectReply(t.cli("move 0 1"), "OK - rule 0 moved to 1");
			CHECK(content(t.f, foo, "Alice", "hi") == FILTER_ACT_DROP);
		}
	}
}

TEST(cliRulesSwitchKeepsMix, "FILT-CLI-033", "Reference: off and on keep each rule's own state; enable all enables every rule, turns the rules on, and is saved")
{
	/* RulesOffPreservesMixAndEnableAllEnablesEverything */
	if (!fitsCli("RulesOffPreservesMixAndEnableAllEnablesEverything", 3, 1)) return;
	Fixture t;
	const auto mix = [&](bool a, bool b, bool c) {
		return t.f.rule(0).enabled == a && t.f.rule(1).enabled == b && t.f.rule(2).enabled == c;
	};
	t.ok("add type=advert");
	t.ok("add type=txt");
	t.ok("add type=data");
	expectReply(t.cli("disable 1"), "OK - rule 1 disabled");
	expectReply(t.cli("off"), "OK - filter off");
	CHECK(!t.f.isEnabled() && mix(true, false, true));
	expectReply(t.cli("on"), "OK - filter on");
	CHECK(t.f.isEnabled() && mix(true, false, true));

	expectReply(t.cli("off"), "OK - filter off");
	t.f.takeEdited();
	expectReply(t.cli("enable all"), "OK - all rules enabled");
	CHECK(t.f.isEnabled() && mix(true, true, true) && t.f.takeEdited());
	PacketFilter restored;
	CHECK(loadBytes(restored, saveBytes(t.f)) == FilterLoadResult::Loaded);
	CHECK(restored.isEnabled() && restored.numRules() == 3 && restored.rule(1).enabled);

	/* the reference's reply is "Err - usage" (PARITY #15) */
	expectReply(t.cli("disable all"), "Err - usage: enable <idx>|all, disable <idx>");
	expectReply(t.cli("enable all junk"), "Err - usage: enable <idx>|all, disable <idx>");
	CHECK(t.f.isEnabled() && mix(true, true, true));
}

TEST(cliActive, "FILT-CLI-034", "Reference: the filter is active, and wants an airtime estimate, while the rules, the scorer, dead pairs, or the advert limit is on")
{
	/* NeedsAirtimeFollowsEachSubfeature */
	Fixture t;
	t.f.setEnabled(false);
	CHECK(!t.f.isActive());
#if FILTER_SPAM
	expectReply(t.cli("spam shadow"), "OK - spam shadow");
	CHECK(t.f.isActive());
	expectReply(t.cli("spam off"), "OK - spam off");
	CHECK(!t.f.isActive());
#else
	/* a mode saved by a build with the scorer */
	t.f.setSpamMode(SpamScorer::MODE_DROP, 0);
	CHECK(!t.f.isActive());
#endif
	expectReply(t.cli("deadpair on"), "OK - deadpair on");
	CHECK(t.f.isActive());
	expectReply(t.cli("deadpair off"), "OK - deadpair off");
	CHECK(!t.f.isActive());
	expectReply(t.cli("ratelimit advert 48"), "OK - advert ratelimit 48h");
	CHECK(t.f.isActive());
	expectReply(t.cli("ratelimit advert 0"), "OK - advert ratelimit 0h");
	CHECK(!t.f.isActive());
	expectReply(t.cli("on"), "OK - filter on");
	CHECK(t.f.isActive());
}
