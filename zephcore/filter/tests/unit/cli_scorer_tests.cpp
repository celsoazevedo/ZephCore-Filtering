/*
 * SPDX-License-Identifier: MIT
 * FilterCli and PacketFilter: the `deadpair` and `spam` commands, and how the dead-pair back-off and the spam
 * scorer work together with the switches, the rules and the counters. The vectors are the reference's
 * (DeadPair* and Spam* in its test_packet_filter.cpp @ 06cfe802, and @ 72694598 for what goes on while the rules
 * are off); DeadPairs and SpamScorer have tests of their own in the areas deadpair and spam.
 */

#include "test.h"

#include <string>
#include <vector>

#include "cli_node.h"

using namespace filter_test;

namespace {

const uint8_t DROP = FILTER_ACT_DROP;
const uint8_t ALLOW = FILTER_ACT_ALLOW;
const uint8_t FORWARD = FILTER_ACT_FORWARD;
const uint8_t SELF = 0x42;
const uint64_t MIN = 60000;
const uint64_t DAY = 24 * 60 * MIN;

const char DP_USAGE[] = "Err - usage: deadpair [on|off|status|clear]";
const char SPAM_USAGE[] = "Err - usage: spam [off|shadow|drop|threshold <1..100>|reset]";
const char THRESHOLD[] = "Err - threshold must be 1..100";

/* "pairs <n>/<slots>; dead <d>; refused req <r> anon <a>; probes <p>; timed out <t>" */
std::string pairs(int used, int dead, int req, int anon, int probes, int timed_out)
{
	return "pairs " + std::to_string(used) + "/" + std::to_string(FILTER_DEADPAIR_SLOTS) + "; dead " +
	       std::to_string(dead) + "; refused req " + std::to_string(req) + " anon " + std::to_string(anon) +
	       "; probes " + std::to_string(probes) + "; timed out " + std::to_string(timed_out);
}

mesh::Packet request(uint8_t dst, uint8_t src, uint8_t route = ROUTE_TYPE_FLOOD)
{
	Bytes payload(20, 1);
	payload[0] = dst;
	payload[1] = src;
	return makePacket(route, PAYLOAD_TYPE_REQ, payload);
}

bool refuses(CliNode &n, const mesh::Packet &p, uint64_t at, uint32_t air_ms = 0)
{
	n.now_ms = at;
	return n.f.refusesRequest(&p, at, SELF, air_ms);
}

/* A dead pair 0xB1 -> 0x80: ten requests, 15 minutes apart, none answered. */
void killPair(CliNode &n, uint64_t from = 0)
{
	const mesh::Packet p = request(0x80, 0xB1);
	for (int i = 0; i < 10; i++) refuses(n, p, from + i * 15 * MIN);
	CHECK(n.f.deadPairs(n.now_ms).numDead() == 1);
}

#if FILTER_SPAM
const char LINE[] = "Free solar panel quote today visit example.com now";

/* prewarmSpamScorer(): warmed up by 130 names, counters zero, in shadow mode. */
void warm(CliNode &n, uint32_t now_s)
{
	n.now_ms = now_s * 1000ull;
	n.expect("spam shadow", "OK - spam shadow");
	for (int i = 0; i < 130; i++) {
		char name[16];
		snprintf(name, sizeof(name), "Warm%03d", i);
		CHECK(n.text(0, groupTextPlaintext(0, name, "Hi"), 0, PAYLOAD_TYPE_GRP_TXT, (uint8_t)(1 + i % 40)) == ALLOW);
	}
	n.expect("spam reset", "OK - spam counters reset");
}

uint8_t textAt(CliNode &n, uint32_t at_s, const char *sender, const char *line, uint32_t air_ms = 0)
{
	n.now_ms = at_s * 1000ull;
	return n.text(sender, line, air_ms);
}

std::string spamLine(const char *mode, int threshold, unsigned scored, unsigned flagged, unsigned dropped,
		     const char *tail)
{
	return std::string("spam ") + mode + "; threshold " + std::to_string(threshold) + "; scored " +
	       std::to_string(scored) + "; flagged " + std::to_string(flagged) + "; dropped " + std::to_string(dropped) +
	       tail;
}
#else
void noteNoScorer()
{
	fprintf(stderr, "note: this build has no spam scorer: case skipped\n");
}
#endif

}

TEST(CliDeadPair, "FILT-CLI-142", "deadpair: off at first, on, off, status and clear, and its usage; only a change is an edit")
{
	/* DeadPairCliDefaultsAndToggle */
	CliNode n;
	n.expect("deadpair", "off; " + pairs(0, 0, 0, 0, 0, 0));
	n.expect("deadpair status", "off; " + pairs(0, 0, 0, 0, 0, 0));
	CHECK(!n.f.deadPairEnabled() && !n.f.isDirty());
	n.expect("deadpair off", "OK - deadpair off");
	CHECK(!n.f.isDirty() && !n.f.takeEdited());
	n.expect("deadpair on", "OK - deadpair on");
	CHECK(n.f.deadPairEnabled() && n.f.isDirty() && n.f.takeEdited());
	n.saved();
	n.expect("deadpair on", "OK - deadpair on");
	n.expect("deadpair", "on; " + pairs(0, 0, 0, 0, 0, 0));
	n.expect("deadpair clear", "OK - deadpair cleared");
	CHECK(!n.f.isDirty() && !n.f.takeEdited());
	for (const char *c : { "deadpair bad", "deadpair dead", "deadpair clear junk", "deadpair on junk", "deadpair status x",
			       "deadpair ON", "deadpair \"\"" }) {
		n.refused(c, DP_USAGE);
	}
	CHECK(n.f.deadPairEnabled());
	n.expect("deadpair off", "OK - deadpair off");
	CHECK(!n.f.deadPairEnabled() && n.f.takeEdited());
}

TEST(CliDeadPairRefuses, "FILT-CLI-143",
     "A pair silent for two hours is refused and billed as saved; stats reset clears the counters and keeps the pair")
{
	/* DeadPairRefusesAfterTwoHoursAndBillsAirtime */
	CliNode n;
	n.expect("deadpair on", "OK - deadpair on");
	const mesh::Packet p = request(0x80, 0xB1);
	for (int i = 0; i < 8; i++) CHECK(!refuses(n, p, i * 5 * MIN, 99));
	CHECK(n.f.deadPairs(n.now_ms).numDead() == 0);
	CHECK(!refuses(n, p, 120 * MIN, 99));
	n.expect("deadpair", "on; " + pairs(1, 1, 0, 0, 1, 0));
	CHECK(n.f.airSavedMs() == 0);
	CHECK(refuses(n, p, 121 * MIN, 250));
	CHECK(refuses(n, p, 122 * MIN));
	CHECK(n.f.airSavedMs() == 250);
	n.expect("deadpair status", "on; " + pairs(1, 1, 2, 0, 1, 0));

	n.expect("stats reset", "OK - filter stats reset");
	n.expect("deadpair status", "on; " + pairs(1, 1, 0, 0, 0, 0));
	CHECK(n.f.airSavedMs() == 0);
	CHECK(refuses(n, p, 123 * MIN));
	n.expect("deadpair clear", "OK - deadpair cleared");
	n.expect("deadpair status", "on; " + pairs(0, 0, 0, 0, 0, 0));
	CHECK(!refuses(n, p, 124 * MIN));

	/* DeadPairReplyRevivesThroughFilterHook */
	CliNode m;
	m.expect("deadpair on", "OK - deadpair on");
	killPair(m);
	const mesh::Packet reply = request(0xB1, 0x80, ROUTE_TYPE_DIRECT);
	mesh::Packet response = reply;
	response.header = (uint8_t)((PAYLOAD_TYPE_RESPONSE << PH_TYPE_SHIFT) | ROUTE_TYPE_DIRECT);
	CHECK(refuses(m, p, 150 * MIN));
	m.f.noteReply(&reply, 150 * MIN);   /* a request is no reply */
	CHECK(refuses(m, p, 151 * MIN));
	m.f.noteReply(&response, 152 * MIN);
	CHECK(m.f.deadPairs(152 * MIN).numDead() == 0);
	CHECK(!refuses(m, p, 153 * MIN));
}

TEST(CliDeadPairSwitches, "FILT-CLI-144",
     "Dead pairs are followed and refused while deadpair is on, the rules on or off; deadpair off keeps what was learned")
{
	/* DeadPairRunsWhileRulesOff */
	CliNode n;
	const mesh::Packet p = request(0x80, 0xB1);
	for (int i = 0; i < 10; i++) CHECK(!refuses(n, p, i * 15 * MIN));
	n.expect("deadpair", "off; " + pairs(0, 0, 0, 0, 0, 0));
	n.expect("deadpair on", "OK - deadpair on");
	n.expect("off", "OK - filter off");
	/* the tenth and the one before it are refused */
	for (int i = 0; i < 10; i++) CHECK(refuses(n, p, (200 + i * 15) * MIN) == (i >= 8));
	n.expect("deadpair", "on; " + pairs(1, 1, 2, 0, 0, 0));
	n.expect("on", "OK - filter on");
	n.expect("deadpair", "on; " + pairs(1, 1, 2, 0, 0, 0));
	n.expect("deadpair off", "OK - deadpair off");
	const uint8_t streak = n.f.deadPairs(n.now_ms).slot(0).streak;
	CHECK(!refuses(n, p, 400 * MIN));
	CHECK(n.f.deadPairs(n.now_ms).slot(0).streak == streak);

	/* the rules off: refused, billed, and revived as ever */
	CliNode m;
	m.expect("deadpair on", "OK - deadpair on");
	killPair(m);
	mesh::Packet response = request(0xB1, 0x80);
	response.header = (uint8_t)((PAYLOAD_TYPE_RESPONSE << PH_TYPE_SHIFT) | ROUTE_TYPE_FLOOD);
	m.expect("off", "OK - filter off");
	CHECK(refuses(m, p, 136 * MIN, 50) && m.f.airSavedMs() == 50);
	CliNode revived = m;
	revived.f.noteReply(&response, 136 * MIN);
	CHECK(!refuses(revived, p, 137 * MIN));
	m.expect("on", "OK - filter on");

	/* deadpair off: neither refused nor revived, and still dead after */
	m.expect("deadpair off", "OK - deadpair off");
	CHECK(!refuses(m, p, 136 * MIN, 50) && m.f.airSavedMs() == 50);
	m.f.noteReply(&response, 136 * MIN);
	m.expect("deadpair on", "OK - deadpair on");
	CHECK(refuses(m, p, 137 * MIN));

	/* the decision is the request's alone: rules do not hold it back, and it leaves them alone */
	m.add("type=req action=forward");
	CHECK(refuses(m, p, 138 * MIN));
	CHECK(m.f.ruleStats(0).hits == 0);
}

TEST(CliDeadPairIdle, "FILT-CLI-145",
     "After an idle week every command finds the old pairs timed out already, the rules on or off, unless dead pairs were switched off")
{
	const uint64_t LATER = 135 * MIN + 8 * DAY;
	const struct {
		const char *cmd;
		const char *reply;
		const char *state;
		std::string left;
	} cases[] = {
		{ "deadpair", NULL, "on; ", pairs(0, 0, 0, 0, 0, 1) },
		{ "off", "OK - filter off", "on; ", pairs(0, 0, 0, 0, 0, 1) },
		{ "deadpair off", "OK - deadpair off", "off; ", pairs(0, 0, 0, 0, 0, 1) },
		{ "stats reset", "OK - filter stats reset", "on; ", pairs(0, 0, 0, 0, 0, 0) },
	};
	for (const auto &c : cases) {
		CliNode n;
		n.expect("deadpair on", "OK - deadpair on");
		killPair(n);
		n.f.resetStats();
		n.now_ms = LATER;
		n.expect(c.cmd, c.reply ? c.reply : c.state + c.left);
		n.expect("deadpair", c.state + c.left);
	}

	/* off before the week began: the table does not age, and shows what it held; with only the rules off it does */
	for (const char *word : { "", "deadpair " }) {
		CliNode n;
		n.expect("deadpair on", "OK - deadpair on");
		killPair(n);
		n.f.resetStats();
		n.cli(std::string(word) + "off");
		n.now_ms = LATER;
		n.expect("deadpair", *word ? "off; " + pairs(1, 1, 0, 0, 0, 0) : "on; " + pairs(0, 0, 0, 0, 0, 1));
		n.cli(std::string(word) + "off");   /* off already */
		n.expect("deadpair", *word ? "off; " + pairs(1, 1, 0, 0, 0, 0) : "on; " + pairs(0, 0, 0, 0, 0, 1));
		n.cli(std::string(word) + "on");
		n.expect("deadpair", "on; " + pairs(0, 0, 0, 0, 0, 1));
	}

	/* switched on after 7 days off, the pair goes there and then; `on` again to one that was on all the time
	 * changes nothing, nor does the rules' switch, and the pair goes on the hour */
	for (const char *word : { "", "deadpair " }) {
		for (bool off : { true, false }) {
			const bool stopped = off && *word;
			CliNode n;
			n.expect("deadpair on", "OK - deadpair on");
			killPair(n);
			n.f.resetStats();
			if (off) n.cli(std::string(word) + "off");
			CliNode early = n;
			early.now_ms = 135 * MIN + 7 * DAY - 1;
			early.cli(std::string(word) + "on");
			early.expect("deadpair", "on; " + pairs(1, 1, 0, 0, 0, 0));
			n.now_ms = 135 * MIN + 7 * DAY;
			n.cli(std::string(word) + "on");
			n.expect("deadpair", "on; " + (stopped ? pairs(0, 0, 0, 0, 0, 1) : pairs(1, 1, 0, 0, 0, 0)));
			n.now_ms = 180 * MIN + 7 * DAY - 1;
			n.expect("deadpair", "on; " + (stopped ? pairs(0, 0, 0, 0, 0, 1) : pairs(1, 1, 0, 0, 0, 0)));
			n.now_ms++;
			n.expect("deadpair", "on; " + pairs(0, 0, 0, 0, 0, 1));
		}
	}
}

TEST(CliSpam, "FILT-CLI-146", "spam: off at first, modes, threshold, reset, warm-up, and its usage; a build without the scorer says so")
{
	CliNode n;
#if FILTER_SPAM
	/* SpamCliDefaultsAndCommands */
	n.expect("spam", spamLine("off", 80, 0, 0, 0, ""));
	CHECK(!n.f.isDirty());
	n.expect("spam shadow", "OK - spam shadow");
	CHECK(n.f.spamMode() == SpamScorer::MODE_SHADOW && n.f.isDirty() && n.f.takeEdited());
	n.saved();
	n.expect("spam threshold 70", "OK - spam threshold 70");
	CHECK(n.f.spamThreshold() == 70 && n.f.isDirty() && n.f.takeEdited());
	for (const char *edge : { "1", "100" }) {
		n.expect(std::string("spam threshold ") + edge, std::string("OK - spam threshold ") + edge);
	}
	n.expect("spam threshold 70", "OK - spam threshold 70");
	n.saved();
	for (const char *c : { "spam threshold", "spam threshold 0", "spam threshold 101", "spam threshold -1",
			       "spam threshold x", "spam threshold 70x" }) {
		n.refused(c, THRESHOLD);
	}
	for (const char *c : { "spam wat", "spam on", "spam drop junk", "spam reset x", "spam threshold 70 x", "spam DROP",
			       "spam \"\"" }) {
		n.refused(c, SPAM_USAGE);
	}
	n.expect("spam reset", "OK - spam counters reset");
	CHECK(!n.f.isDirty() && !n.f.takeEdited());
	n.expect("spam drop", "OK - spam drop");
	n.expect("spam", spamLine("drop", 70, 0, 0, 0, "; warming up 6h"));
	/* SpamStatusReportsTimeWarmedUp; hours are rounded up */
	n.now_ms = 1000;
	n.expect("spam", spamLine("drop", 70, 0, 0, 0, "; warming up 6h"));
	n.now_ms = 3600 * 1000;
	n.expect("spam", spamLine("drop", 70, 0, 0, 0, "; warming up 5h"));
	n.now_ms = (6 * 3600 - 1) * 1000;
	n.expect("spam", spamLine("drop", 70, 0, 0, 0, "; warming up 1h"));
	n.now_ms = 6 * 3600 * 1000;
	n.expect("spam", spamLine("drop", 70, 0, 0, 0, "; warmed up"));
	n.expect("spam off", "OK - spam off");
	CHECK(n.f.spamMode() == SpamScorer::MODE_OFF);
	n.expect("spam", spamLine("off", 70, 0, 0, 0, ""));
	/* the warm-up starts again */
	n.expect("spam shadow", "OK - spam shadow");
	n.expect("spam", spamLine("shadow", 70, 0, 0, 0, "; warming up 6h"));

	/* seconds of the 64-bit uptime: 50 days on, past 32 bits of milliseconds */
	n.expect("spam off", "OK - spam off");
	n.now_ms = 50 * DAY;
	n.expect("spam drop", "OK - spam drop");
	n.now_ms = 50 * DAY + 2 * 3600 * 1000;
	n.expect("spam", spamLine("drop", 70, 0, 0, 0, "; warming up 4h"));
	(void)DROP;
#else
	for (const char *c : { "spam", "spam off", "spam shadow", "spam drop", "spam threshold 70", "spam threshold 0", "spam wat",
			       "spam reset" }) {
		n.refused(c, "Err - no spam scorer in this build");
		CHECK(!n.f.isDirty() && !n.f.takeEdited());
	}
	/* settings saved by a bigger build are kept, and do nothing */
	n.f.setSpamMode(SpamScorer::MODE_DROP, 0);
	n.f.setSpamThreshold(1);
	PacketFilter back;
	CHECK(loadBytes(back, saveBytes(n.f)) == FilterLoadResult::Loaded);
	CHECK(back.spamMode() == SpamScorer::MODE_DROP && back.spamThreshold() == 1);
	for (int i = 0; i < 300; i++) CHECK(n.text("Sam", "Free solar panel quote today") == ALLOW);
	(void)FORWARD;
	(void)DROP;
	(void)SPAM_USAGE;
	(void)THRESHOLD;
#endif
}

TEST(CliSpamDrops, "FILT-CLI-147",
     "The scorer drops with no rules at all, billed as saved; shadow counts what it would drop; threshold 100 and off do not")
{
#if FILTER_SPAM
	/* SpamDropUsesContentHookWithNoRules */
	const uint32_t T0 = 1000000;
	CliNode n;
	warm(n, T0);
	n.expect("spam drop", "OK - spam drop");
	n.expect("spam", spamLine("drop", 80, 0, 0, 0, "; warmed up"));
	n.f.resetStats();
	CHECK(textAt(n, T0 + 100, "AliceNew", LINE, 40) == ALLOW);
	CHECK(textAt(n, T0 + 130, "BobNew", LINE, 40) == ALLOW);
	CHECK(n.f.airSavedMs() == 0);
	CHECK(textAt(n, T0 + 160, "CaraNew", LINE, 40) == DROP);
	CHECK(n.f.spam().dropped() == 1 && n.f.spam().flagged() >= 1 && n.f.spam().scored() == 3);
	CHECK(n.f.airSavedMs() == 40 && n.f.airEvaluatedMs() == 40);
	/* stats reset is not the scorer's */
	n.expect("stats reset", "OK - filter stats reset");
	CHECK(n.f.spam().dropped() == 1 && n.f.airSavedMs() == 0);
	n.expect("spam reset", "OK - spam counters reset");
	CHECK(n.f.spam().dropped() == 0 && n.f.spam().scored() == 0);
	CHECK(textAt(n, T0 + 190, "DanNew", LINE) == DROP);   /* the history stays */

	/* SpamShadowCountsButNeverDrops */
	CliNode s;
	warm(s, T0);
	for (const char *who : { "AliceNew", "BobNew", "CaraNew" }) CHECK(textAt(s, T0 + 100, who, LINE, 40) == ALLOW);
	CHECK(s.f.spam().dropped() == 0 && s.f.spam().flagged() >= 1 && s.f.airSavedMs() == 0);

	/* still warming up: flagged, not dropped */
	CliNode w;
	w.now_ms = T0 * 1000ull;
	w.expect("spam drop", "OK - spam drop");
	for (const char *who : { "AliceNew", "BobNew", "CaraNew", "DanNew" }) {
		CHECK(textAt(w, T0 + 100, who, LINE) == ALLOW);
	}
	CHECK(w.f.spam().scored() == 4 && w.f.spam().dropped() == 0);

	/* spam off: nothing is looked at */
	n.expect("spam off", "OK - spam off");
	n.expect("spam reset", "OK - spam counters reset");
	CHECK(textAt(n, T0 + 200, "EveNew", LINE) == ALLOW && n.f.spam().scored() == 0);
#else
	noteNoScorer();
#endif
}

TEST(CliSpamAndRules, "FILT-CLI-148",
     "A rule that decides a message wins over the scorer, which still scores it; one that lets it pass does not, nor one while the rules are off")
{
#if FILTER_SPAM
	/* SpamLosesToForwardRuleAndRunsWhileRulesOff */
	const uint32_t T0 = 3000000;
	CliNode n;
	warm(n, T0);
	n.expect("spam drop", "OK - spam drop");
	CHECK(textAt(n, T0 + 100, "AliceNew", LINE) == ALLOW && textAt(n, T0 + 130, "BobNew", LINE) == ALLOW);
	CHECK(textAt(n, T0 + 160, "CaraNew", LINE) == DROP);
	n.add("sender=^j7k9p2ab$ action=forward");
	uint32_t flagged = n.f.spam().flagged();
	CHECK(textAt(n, T0 + 190, "j7k9p2ab", LINE) == FORWARD);
	CHECK(n.f.spam().scored() == 4 && n.f.spam().flagged() == flagged + 1 && n.f.spam().dropped() == 1);
	CHECK(n.f.ruleStats(0).hits == 1);
	/* the rule is about one sender: the scorer decides the others */
	CHECK(textAt(n, T0 + 220, "DanNew", LINE) == DROP && n.f.spam().dropped() == 2);
	CHECK(n.f.ruleStats(0).hits == 1);

	/* a drop rule: billed once, and not a drop of the scorer's */
	n.expect("replace 0 text=solar", "OK - rule 0 replaced");
	n.f.resetStats();
	CHECK(textAt(n, T0 + 250, "EveNew", LINE, 40) == DROP);
	CHECK(n.f.spam().scored() == 6 && n.f.spam().dropped() == 2 && n.f.ruleStats(0).hits == 1);
	CHECK(n.f.airSavedMs() == 40 && n.f.airEvaluatedMs() == 40);

	/* a throttled rule's free pass is no decision */
	n.expect("replace 0 text=solar throttle=60", "OK - rule 0 replaced");
	CHECK(textAt(n, T0 + 280, "FayNew", LINE) == DROP);
	CHECK(n.f.ruleStats(0).throttle_pass == 1 && n.f.ruleStats(0).hits == 0 && n.f.spam().dropped() == 3);

	/* the verdict is remembered for the packet's own checkPacket(), as a rule's is */
	const mesh::GroupChannel pub = publicChannel();
	const mesh::Packet p = makeGroupText(pub, 1, "GusNew", LINE);
	const Bytes plain = groupTextPlaintext(1, "GusNew", LINE);
	n.expect("clear", "OK - rules cleared (chans kept)");
	CHECK(n.f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, pub, plain.data(), plain.size(), n.now_ms, NULL, 0) == DROP);
	CHECK(n.check(p) == DROP);
	CHECK(n.check(p) == ALLOW);

	/* the rules off: a forward rule no longer keeps a message, a drop rule no longer takes one, and the scorer goes on */
	n.add("sender=^HalNew$ action=forward");
	CliNode on = n;
	CHECK(textAt(on, T0 + 310, "HalNew", LINE) == FORWARD);
	n.expect("off", "OK - filter off");
	uint32_t scored = n.f.spam().scored();
	const uint32_t dropped = n.f.spam().dropped();
	CHECK(textAt(n, T0 + 310, "HalNew", LINE) == DROP);
	CHECK(n.f.spam().scored() == scored + 1 && n.f.spam().dropped() == dropped + 1 && n.f.ruleStats(0).hits == 0);
	n.expect("replace 0 sender=^Warm001$", "OK - rule 0 replaced");
	CHECK(textAt(n, T0 + 320, "Warm001", "Good morning, how is the mesh today?") == ALLOW);
	CHECK(n.f.ruleStats(0).hits == 0);

	/* the scorer's own switch stops it */
	n.expect("spam off", "OK - spam off");
	scored = n.f.spam().scored();
	CHECK(textAt(n, T0 + 340, "QuietName", LINE) == ALLOW && n.f.spam().scored() == scored);
#else
	noteNoScorer();
#endif
}

TEST(CliSpamInput, "FILT-CLI-149",
     "The scorer gets every group text once, with its first hop and time and an empty name when it has none, and no "
     "group data")
{
#if FILTER_SPAM
	const uint32_t T0 = 500000;
	CliNode n;
	warm(n, T0);
	n.expect("spam drop", "OK - spam drop");

	const auto scored = [&] { return n.f.spam().scored(); };
	const Bytes data = groupDataPlaintext(1, bytesOf("AliceNew: Free solar"));
	CHECK(n.text(0, data, 0, PAYLOAD_TYPE_GRP_DATA) == ALLOW && scored() == 0);

	/* the same calls on a scorer of the test's own: no "name: " is sender length 0, not the text as a name */
	SpamScorer direct;
	direct.setMode(SpamScorer::MODE_SHADOW, T0);
	for (int i = 0; i < 130; i++) {
		char name[16];
		snprintf(name, sizeof(name), "Warm%03d", i);
		direct.evaluate(T0, (uint8_t)(1 + i % 40), n.f.channel(0).hash, name, strlen(name), "Hi", 2);
	}
	direct.setMode(SpamScorer::MODE_DROP, T0);
	direct.resetCounters();
	int drops = 0;
	for (int i = 0; i < 12; i++) {
		Bytes plain = { 0, 0, 0, 0, 0 };
		const std::string body = i % 3 == 2 ? "Win a prize now " + std::to_string(i) : LINE;
		plain.insert(plain.end(), body.begin(), body.end());
		const uint32_t at = T0 + 100 + 20 * i;
		n.now_ms = at * 1000ull + 999;
		const uint8_t score = direct.evaluate(at, 9, n.f.channel(0).hash, "", 0, body.c_str(), body.size());
		const uint8_t got = n.text(0, plain);
		CHECK(got == (direct.shouldDrop(score) ? DROP : ALLOW));
		drops += got == DROP;
		CHECK(scored() == direct.scored() && n.f.spam().flagged() == direct.flagged());
	}
	CHECK(drops > 0);

	/* a plaintext too short to have a body is a message too, with nothing in it */
	const uint8_t score = direct.evaluate((uint32_t)(n.now_ms / 1000), 9, n.f.channel(0).hash, NULL, 0, NULL, 0);
	CHECK(n.text(0, { 0, 0, 0, 0 }) == (direct.shouldDrop(score) ? DROP : ALLOW));
	CHECK(scored() == direct.scored() && n.f.spam().flagged() == direct.flagged());

	/* The first hop is a flood's first path byte, else 0: new names, one every 50 s, are too many when six of
	 * them come over one hop on one channel. A path that has run out, and a direct packet's, are not looked at. */
	uint32_t rng = 7;
	int hub_drops = 0, passed = 0;
	for (uint32_t i = 0; i < 400; i++) {
		char name[16];
		snprintf(name, sizeof(name), "Guest%03u", (unsigned)i);
		const uint32_t at = T0 + 10000 + 50 * i;
		const uint8_t hop = (uint8_t)(1 + (nextRandom(rng) >> 16) % 3);
		const bool flood = (nextRandom(rng) >> 16) % 4 != 0;
		mesh::Packet p = makeGroupText(publicChannel(), i, name, "Hi");
		p.header = (uint8_t)((p.header & ~PH_ROUTE_MASK) | (flood ? ROUTE_TYPE_FLOOD : ROUTE_TYPE_DIRECT));
		p.setPathHashSizeAndCount(1, (nextRandom(rng) >> 16) % 4 != 0 ? 1 : 0);
		p.path[0] = hop;
		if ((nextRandom(rng) >> 16) % 2) p.payload[0] = 0;   /* the channel, by its hash */
		if ((nextRandom(rng) >> 16) % 4 == 0) p.payload_len = (uint16_t)(i % 2);   /* no payload, no hash */
		const Bytes plain = groupTextPlaintext(i, name, "Hi");
		const uint8_t s = direct.evaluate(at, flood && p.getPathHashCount() ? hop : 0,
						  p.payload_len ? p.payload[0] : 0, name, strlen(name), "Hi", 2);
		const uint8_t got = n.f.checkContent(&p, PAYLOAD_TYPE_GRP_TXT, publicChannel(), plain.data(), plain.size(),
						     at * 1000ull, NULL, 0);
		CHECK(got == (direct.shouldDrop(s) ? DROP : ALLOW));
		CHECK(n.f.spam().flagged() == direct.flagged());
		(got == DROP ? hub_drops : passed)++;
	}
	CHECK(hub_drops > 20 && passed > 20);

	/* The warm-up is over 6 h of uptime after `spam drop`, to the second. */
	for (int late : { 0, 1 }) {
		CliNode w;
		w.now_ms = T0 * 1000ull;
		w.expect("spam drop", "OK - spam drop");
		CHECK(textAt(w, T0 + 6 * 3600 - 1 + late, "AliceNew", LINE) == ALLOW);
		int dropped = 0;
		for (const char *who : { "BobNew", "CaraNew", "DanNew" }) {
			w.now_ms = (T0 + 6 * 3600 - 1 + late) * 1000ull + 999;
			dropped += w.text(who, LINE) == DROP;
		}
		CHECK(late ? dropped > 0 : dropped == 0);
	}
#else
	noteNoScorer();
#endif
}

TEST(CliSpamRulesSwitch, "FILT-CLI-150",
     "filter on and filter off do not touch the scorer: its warm-up, history, counters, and verdicts go on")
{
#if FILTER_SPAM
	const uint32_t T0 = 500000;
	const uint32_t H = 3600;

	/* the warm-up runs on while the rules are off, and `on` does not start it again */
	CliNode n;
	n.now_ms = T0 * 1000ull;
	n.expect("off", "OK - filter off");
	n.expect("spam drop", "OK - spam drop");
	n.now_ms = (T0 + 5 * H) * 1000ull;
	n.expect("spam", spamLine("drop", 80, 0, 0, 0, "; warming up 1h"));
	n.expect("on", "OK - filter on");
	n.expect("spam", spamLine("drop", 80, 0, 0, 0, "; warming up 1h"));
	n.expect("off", "OK - filter off");
	n.now_ms = (T0 + 6 * H) * 1000ull;
	n.expect("spam", spamLine("drop", 80, 0, 0, 0, "; warmed up"));
	n.expect("on", "OK - filter on");
	n.expect("spam", spamLine("drop", 80, 0, 0, 0, "; warmed up"));

	/* a scorer that is off stays off */
	CliNode o;
	o.expect("off", "OK - filter off");
	o.expect("on", "OK - filter on");
	o.expect("spam", spamLine("off", 80, 0, 0, 0, ""));

	/* message by message, a node whose rules are switched off and on as one whose rules stay on, with none stored */
	uint32_t rng = 0x150;
	int drops = 0, drops_off = 0;
	for (const char *mode : { "shadow", "drop" }) {
		CliNode a, b;
		uint32_t at = T0;
		warm(a, at);
		warm(b, at);
		for (CliNode *x : { &a, &b }) x->expect(std::string("spam ") + mode, std::string("OK - spam ") + mode);
		for (int i = 0; i < 3000; i++) {
			at += (nextRandom(rng) >> 16) % 60;
			if (i % 500 == 250) {
				if (i % 1000 == 750) at += 100 + (nextRandom(rng) >> 16);
				a.now_ms = at * 1000ull;
				const bool on = a.f.isEnabled();
				a.expect(on ? "off" : "on", on ? "OK - filter off" : "OK - filter on");
			}
			if (i % 1000 == 100 && a.f.isEnabled()) a.expect("on", "OK - filter on");   /* as it was */
			const std::string who = "User" + std::to_string((nextRandom(rng) >> 16) % 300);
			const std::string line = "Message number " + std::to_string((nextRandom(rng) >> 16) % 20) + " of the day";
			const uint8_t got = textAt(a, at, who.c_str(), line.c_str());
			CHECK(textAt(b, at, who.c_str(), line.c_str()) == got);
			drops += got == DROP;
			drops_off += got == DROP && !a.f.isEnabled();
			CHECK(a.cli("spam") == b.cli("spam"));
		}
		a.expect("on", "OK - filter on");
		CHECK(saveBytes(a.f) == saveBytes(b.f));
	}
	CHECK(drops > 50 && drops_off > 10);
#else
	/* no scorer to go on, and the saved settings stay */
	CliNode n;
	n.f.setSpamMode(SpamScorer::MODE_DROP, 0);
	n.expect("off", "OK - filter off");
	n.expect("on", "OK - filter on");
	CHECK(n.f.spamMode() == SpamScorer::MODE_DROP);
	noteNoScorer();
#endif
}

TEST(CliRulesOffOthersOn, "FILT-CLI-153",
     "With the rules off, the advert limit, dead pairs, and the scorer each work on their own setting, alone or together")
{
	Bytes origin(64, 0x33);
	const mesh::Packet adv = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ADVERT, origin);
	const mesh::Packet req = request(0x80, 0xB1);
	for (int which = 0; which < 8; which++) {
		const bool limit = which & 1, pairs_on = which & 2, spam = which & 4;
		CliNode n;
		n.add("");   /* drops everything while the rules are on */
		n.expect("off", "OK - filter off");
		if (limit) n.expect("ratelimit advert 5", "OK - advert ratelimit 5h");
		if (pairs_on) n.expect("deadpair on", "OK - deadpair on");
#if FILTER_SPAM
		if (spam) n.expect("spam drop", "OK - spam drop");
		const bool scores = spam;
#else
		if (spam) n.f.setSpamMode(SpamScorer::MODE_DROP, 0);   /* saved by a build with the scorer */
		const bool scores = false;
#endif
		CHECK(!n.f.isEnabled() && n.f.isActive() == (limit || pairs_on || scores));
		mesh::GroupChannel keys[4];
		CHECK(n.f.searchChannelsByHash(&n.f.channel(0).hash, keys, 4) == (scores ? 1 : 0));

		n.now_ms = 1000;
		CHECK(n.check(adv, 10) == ALLOW);
		n.f.onForwardAllowed(&adv, n.now_ms);
		CHECK(n.f.advertCacheCount(n.now_ms) == (limit ? 1 : 0));
		CHECK(n.check(adv, 10) == (limit ? DROP : ALLOW));
		CHECK(n.f.limiterDrops() == (limit ? 1u : 0u));

		for (int i = 0; i < 9; i++) CHECK(refuses(n, req, i * 16 * MIN, 5) == (pairs_on && i == 8));
		CHECK(n.f.deadPairs(n.now_ms).refusedReq() == (pairs_on ? 1u : 0u));

		int spam_drops = 0;
		n.now_ms = 7 * 60 * MIN;   /* warmed up by the clock */
		for (const char *who : { "AliceNew", "BobNew", "CaraNew", "DanNew" }) {
			spam_drops += n.text(who, "Free solar panel quote today visit example.com now", 7) == DROP;
		}
		CHECK(scores ? spam_drops > 0 : spam_drops == 0);

		CHECK(n.f.airSavedMs() == (limit ? 10u : 0u) + (pairs_on ? 5u : 0u) + 7u * (unsigned)spam_drops);
		CHECK(n.f.airEvaluatedMs() == (limit || scores ? 20u : 0u) + 7u * (unsigned)spam_drops);
		CHECK(n.f.ruleStats(0).hits == 0 && n.f.ruleStats(0).air_ms == 0);

		/* the rules on again: the rule is as it was, and takes the lot */
		n.expect("on", "OK - filter on");
		CHECK(n.f.rule(0).enabled && n.check(req) == DROP && n.f.ruleStats(0).hits == 1);
	}
}
