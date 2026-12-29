/*
 * SPDX-License-Identifier: MIT
 * FilterCli: every command, reply text, limit and listing cut, pinned to the reference.
 *
 * The session tables are the replies of the reference oracle (tests/oracle, reference @ 602d3f4b) to the
 * same commands, starting from a first boot (Public stored) with the listed regions defined; "@flush" is
 * whether the reference then wrote its config (an edit happened), "@cfg" the bytes it wrote. The
 * exhaustive tests compare against the reference's own formulas (strtol, strtof + lroundf, "%.2f").
 * `cache <n>` and the list of commands in the usage reply are those of the reference @ 06cfe802, and
 * `enable all` is that of 72694598, its usage line in the longer form kept here (PARITY #15).
 */

#include "test.h"

#include <algorithm>
#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <vector>

#include "FilterCli.h"
#include "PacketFilter.h"
#include "capacity_fit.h"
#include "mem_stream.h"

using namespace filter_test;

namespace {

struct Step {
	const char *cmd;
	const char *reply;
};

/* RegionMap::findByNamePrefix() over regions defined in order: an exact name wins, else the last region
 * the typed text is a prefix of; one leading '#' is ignored on both sides. */
class MapRegions : public FilterRegionResolver {
public:
	std::vector<std::string> names;
	std::vector<std::string> asked;

	const char *resolveRegion(const char *typed) override
	{
		asked.push_back(typed);
		if (*typed == '#') typed++;
		const char *partial = NULL;
		for (const std::string &n : names) {
			const char *name = n.c_str();
			if (*name == '#') name++;
			if (strcmp(typed, name) == 0) return n.c_str();
			if (strncmp(typed, name, strlen(typed)) == 0) partial = n.c_str();
		}
		return partial;
	}
};

std::string run(PacketFilter &f, FilterRegionResolver &r, const std::string &cmd)
{
	char buf[FILTER_CLI_REPLY_MAX + 1];
	memset(buf, 0xA5, sizeof(buf));
	filterCli(f, r, cmd.c_str(), buf, 0);
	CHECK((uint8_t)buf[FILTER_CLI_REPLY_MAX] == 0xA5);
	CHECK(memchr(buf, 0, FILTER_CLI_REPLY_MAX) != NULL);
	return std::string(buf);
}

std::string hexOf(const std::vector<uint8_t> &b)
{
	static const char d[] = "0123456789abcdef";
	std::string s;
	for (uint8_t c : b) {
		s += d[c >> 4];
		s += d[c & 15];
	}
	return s;
}

void expectReply(const std::string &cmd, const std::string &got, const std::string &want)
{
	if (got != want) {
		fprintf(stderr, "command:  '%s'\nreply:    '%s'\nexpected: '%s'\n", cmd.c_str(), got.c_str(),
			want.c_str());
	}
	CHECK(got == want);
}

/* The reference's parseIntRange() (CliUtil.h), below. */
bool refParseIntRange(const char *tok, long lo, long hi, long *out);

/* The capacities the oracle was built with: the reference's defaults. */
#define REF_RULES    32
#define REF_CHANNELS 32
#define REF_CAPACITY (FILTER_MAX_RULES == REF_RULES && FILTER_MAX_CHANNELS == REF_CHANNELS)

bool startsWith(const std::string &s, const char *prefix)
{
	return s.compare(0, strlen(prefix), prefix) == 0;
}

/* A command split as FilterCli's nextToken() splits it: at spaces outside double quotes, quotes removed. */
std::vector<std::string> tokens(const std::string &cmd)
{
	std::vector<std::string> out;
	size_t i = 0;
	for (;;) {
		while (i < cmd.size() && cmd[i] == ' ') i++;
		if (i == cmd.size()) return out;
		std::string tok;
		for (bool quoted = false; i < cmd.size() && (quoted || cmd[i] != ' '); i++) {
			if (cmd[i] == '"') {
				quoted = !quoted;
			} else {
				tok += cmd[i];
			}
		}
		out.push_back(tok);
	}
}

/* A channel store by name, in store order. */
struct Store {
	std::vector<std::string> names;
	size_t cap;

	bool has(const std::string &name) const { return std::find(names.begin(), names.end(), name) != names.end(); }
	bool full() const { return names.size() >= cap; }
};

/* Every name of `a` is in `b`, in the same order. */
bool inOrder(const std::vector<std::string> &a, const std::vector<std::string> &b)
{
	size_t j = 0;
	for (const std::string &name : a) {
		while (j < b.size() && b[j] != name) j++;
		if (j == b.size()) return false;
		j++;
	}
	return true;
}

/* The reference's setChannels() over each chan= value of an add, provisioning '#' names into `store`:
 * "" when every name resolves, else the refusal, with the index of the refused token in *at. */
std::string chanValues(Store &store, const std::vector<std::string> &toks, size_t *at)
{
	*at = std::string::npos;
	for (size_t i = 1; i < toks.size(); i++) {
		if (!startsWith(toks[i], "chan=")) continue;
		const std::string list = toks[i].substr(5);
		for (size_t b = 0, e;; b = e + 1) {
			e = list.find(',', b);
			const std::string name = list.substr(b, e == std::string::npos ? e : e - b);
			std::string err;
			if (name.empty() || name == "#") {
				err = "Err - empty chan name";
			} else if (!store.has(name)) {
				bool valid = name.size() < FILTER_CHAN_NAME_LEN;
				for (unsigned char c : name) valid = valid && c >= 0x20 && c != 0x7f && c != '=' && c != '"';
				if (name[0] == '#' && valid && !store.full()) {
					store.names.push_back(name);
				} else {
					err = name[0] == '#' && store.full() ? "Err - chan store full" :
						"Err - unknown chan '" + name + "'";
				}
			}
			if (!err.empty()) {
				*at = i;
				return err;
			}
			if (e == std::string::npos) break;
		}
	}
	return "";
}

/* A session replayed on this build. The oracle's replies are a build's with 32 rules, 32 channels and 512
 * advert origins; each step here expects the reference's reply at this build's capacities: the capacities
 * it prints, the start indexes it takes, its refusals when the rule list or channel store is full. Both
 * states are followed as far as the replies show them; a step that shows a rule or channel only one build
 * holds is not sent. */
struct Replay {
	PacketFilter &f;
	MapRegions &r;
	int ref_rules = 0;		/* the oracle's rule count */
	int rules = 0;			/* this build's */
	Store ref_chans{ { "Public" }, REF_CHANNELS };
	Store chans{ { "Public" }, FILTER_MAX_CHANNELS };
	bool rules_differ = false;	/* one build stored a rule the other refused, until clear */
	bool lost_edit = false;		/* since the last @flush a step edited the oracle's config, not this one */
	size_t skipped = 0;

	Replay(PacketFilter &filter, MapRegions &regions) : f(filter), r(regions) {}

	/* A step not sent; an edit it made to the oracle's config is one this build lacks. */
	bool skip(const Step &s)
	{
		if (startsWith(s.reply, "OK - ")) lost_edit = true;
		skipped++;
		return false;
	}

	/* The reply this build must give in *want; false when the step is not sent. */
	bool expect(const Step &s, std::string *want);
	bool add(const std::vector<std::string> &t, const Step &s, std::string *want);
	bool chan(const std::vector<std::string> &t, const Step &s, std::string *want);
};

bool Replay::expect(const Step &s, std::string *want)
{
	const std::string cmd = s.cmd;
	const std::vector<std::string> t = tokens(cmd);
	*want = s.reply;
	/* refused whole at any capacity */
	if (std::count(cmd.begin(), cmd.end(), '"') % 2 || cmd.size() >= 185) return true;
	if (t.empty()) {
		/* the status line with this build's counts and capacities */
		char state[4];
		int nr, mr, nc, mc, cache;
		unsigned hours;
		unsigned long lim, aborted;
		CHECK(sscanf(s.reply, "%3[^;]; rules %d/%d; chans %d/%d; ratelimit advert %uh; cache %d; limiter %lu; "
			     "aborted %lu", state, &nr, &mr, &nc, &mc, &hours, &cache, &lim, &aborted) == 9);
		CHECK(nr == ref_rules && nc == (int)ref_chans.names.size());
		char b[FILTER_CLI_REPLY_MAX];
		snprintf(b, sizeof(b), "%s; rules %d/%d; chans %d/%d; ratelimit advert %uh; cache %d; limiter %lu; "
			 "aborted %lu", state, rules, FILTER_MAX_RULES, (int)chans.names.size(), FILTER_MAX_CHANNELS, hours,
			 cache, lim, aborted);
		*want = b;
		return true;
	}
	const std::string &c = t[0];
	if (c == "add") return add(t, s, want);
	if (c == "chan") return chan(t, s, want);
	if (c == "list") {
		long start = 0;
		if (t.size() > 1 && !refParseIntRange(t[1].c_str(), 0, FILTER_MAX_RULES - 1, &start)) {
			*want = "Err - usage: list [<start-idx>]";
		} else if (t.size() <= 2) {
			if (rules_differ) return skip(s);
			/* a start index the oracle refused and this build takes */
			if (start >= REF_RULES) {
				*want = rules ? "Err - start index " + std::to_string(start) + " is past the last rule (" +
					std::to_string(rules - 1) + ")" : "no rules";
			}
		}
		return true;
	}
	if (c == "get" || c == "enable" || c == "disable" || c == "move" || c == "del") {
		const bool deleted = c == "del" && startsWith(s.reply, "OK - ");
		if (deleted) ref_rules--;
		if (rules_differ) return skip(s);
		if (deleted) rules--;
		return true;
	}
	if (c == "stats" && t.size() == 1 && rules_differ) return skip(s);
	if (c == "clear" && startsWith(s.reply, "OK - ")) {
		ref_rules = rules = 0;
		rules_differ = false;
	}
	return true;
}

bool Replay::add(const std::vector<std::string> &t, const Step &s, std::string *want)
{
	int n = -1;
	const bool ref_ok = sscanf(s.reply, "OK - rule %d added", &n) == 1;
	const bool ref_full = strcmp(s.reply, "Err - rule list full") == 0;
	Store ref_after = ref_chans;
	Store after = chans;
	size_t ref_at, at;
	const std::string ref_err = chanValues(ref_after, t, &ref_at);
	const std::string err = chanValues(after, t, &at);
	if (ref_ok) {
		CHECK(n == ref_rules && ref_err.empty());
		ref_rules++;
		ref_chans = ref_after;
	}
	if (ref_full) CHECK(ref_rules == REF_RULES);
	if (rules == FILTER_MAX_RULES) {
		*want = "Err - rule list full";
	} else if (ref_full) {
		/* this build has room left: the refusal is checked on a copy filled to capacity */
		PacketFilter full = f;
		for (int i = rules; i < FILTER_MAX_RULES; i++) {
			expectReply("add", run(full, r, "add"), "OK - rule " + std::to_string(i) + " added");
		}
		full.markSaved();
		expectReply(s.cmd, run(full, r, s.cmd), s.reply);
		CHECK(!full.isDirty());
		return false;
	} else if (ref_ok) {
		*want = err.empty() ? "OK - rule " + std::to_string(rules) + " added" : err;
	} else if (!ref_err.empty() && ref_err == s.reply) {
		/* the oracle refused a chan= value: this build refuses that one or an earlier one */
		CHECK(!err.empty() && at <= ref_at);
		*want = err;
	} else {
		/* refused at another value, which both reach before any chan= value they resolve differently */
		CHECK(at == ref_at);
	}
	const bool ok = startsWith(*want, "OK - ");
	if (ok) {
		rules++;
		chans = after;
	}
	if (ok != ref_ok) rules_differ = true;
	if (!ref_full && *want == "Err - rule list full") lost_edit = true;
	return true;
}

bool Replay::chan(const std::vector<std::string> &t, const Step &s, std::string *want)
{
	if (t.size() == 1 || t[1] == "list") {
		long start = 0;
		if (t.size() > 2 && !refParseIntRange(t[2].c_str(), 0, FILTER_MAX_CHANNELS - 1, &start)) {
			*want = "Err - chan list start index must be 0.." + std::to_string(FILTER_MAX_CHANNELS - 1);
			return true;
		}
		if (t.size() <= 3 && chans.names != ref_chans.names) return skip(s);
		return true;
	}
	if (t.size() < 3) return true;
	const std::string &name = t[2];
	const bool ok = startsWith(s.reply, "OK - chan ");
	if (t[1] == "add" && ok) {
		const bool same = chans.names == ref_chans.names;
		CHECK(!ref_chans.has(name) && !ref_chans.full() && !chans.has(name));
		ref_chans.names.push_back(name);
		if (chans.full()) {
			*want = "Err - bad psk or store full";
			lost_edit = true;
			return true;
		}
		/* the note counts the other keys on the hash, which only the same store tells */
		CHECK(same || strstr(s.reply, "multiple keys") == NULL);
		chans.names.push_back(name);
	} else if (t[1] == "add" && strcmp(s.reply, "Err - channel exists") == 0 && !chans.has(name)) {
		/* stored by the oracle, refused here: a '#' name without a key reaches the full store */
		CHECK(chans.full() && t.size() == 3 && name[0] == '#');
		*want = "Err - bad psk or store full";
	} else if (t[1] == "add" && strcmp(s.reply, "Err - bad psk or store full") == 0) {
		CHECK(!ref_chans.full() || chans.full());
	} else if (t[1] == "del" && ok) {
		CHECK(ref_chans.has(name));
		ref_chans.names.erase(std::find(ref_chans.names.begin(), ref_chans.names.end(), name));
		const auto it = std::find(chans.names.begin(), chans.names.end(), name);
		if (it == chans.names.end()) {
			*want = "Err - unknown channel";
			lost_edit = true;
		} else {
			chans.names.erase(it);
		}
	}
	return true;
}

/* Replay a session from a first boot, checking every reply, edit mark and saved file. The sessions were
 * recorded from the oracle, whose first boot is on; here a first boot is off (PARITY #13), so it is switched
 * on, which leaves the first boot's pending save as it was. */
void runSession(const char *const *regions, size_t nregions, const Step *steps, size_t nsteps)
{
	PacketFilter f;
	f.resetFresh();
	f.setEnabled(true);
	MapRegions r;
	for (size_t i = 0; i < nregions; i++) {
		if (regions[i]) r.names.push_back(regions[i]);
	}
	Replay replay(f, r);
	size_t since_flush = 0;
	for (size_t i = 0; i < nsteps; i++) {
		const Step &s = steps[i];
		if (strcmp(s.cmd, "@flush") == 0) {
			bool want = strcmp(s.reply, "save=1") == 0;
			if (replay.lost_edit) {
				CHECK(since_flush == 1);
				want = false;
			}
			if (f.isDirty() != want) fprintf(stderr, "step %zu: dirty %d, reference saved %d\n", i, f.isDirty(), want);
			CHECK(f.isDirty() == want);
			if (want) {
				saveBytes(f);
				f.markSaved();
			}
			replay.lost_edit = false;
			since_flush = 0;
			continue;
		}
		if (strcmp(s.cmd, "@cfg") == 0) {
			if (replay.rules_differ || replay.chans.names != replay.ref_chans.names) {
				replay.skipped++;
			} else {
				expectReply("@cfg", hexOf(saveBytes(f)), s.reply);
			}
			continue;
		}
		since_flush++;
		std::string want;
		const bool send = replay.expect(s, &want);
		/* at the oracle's capacities the replay is the oracle's session */
		if (REF_CAPACITY) CHECK(send && want == s.reply);
		if (send) expectReply(s.cmd, run(f, r, s.cmd), want);
		/* a rule shows its chan= names in store order, the same in both stores while they share an order */
		CHECK(inOrder(replay.chans.names, replay.ref_chans.names));
	}
	if (replay.skipped) {
		fprintf(stderr, "note: %zu steps show rules or channels beyond this build's %d rules and %d channels: "
			"their refusals were checked, the steps skipped\n", replay.skipped, FILTER_MAX_RULES,
			FILTER_MAX_CHANNELS);
	}
}

#define SESSION(name) runSession(name##_REGIONS, sizeof(name##_REGIONS) / sizeof(name##_REGIONS[0]), name, \
				 sizeof(name) / sizeof(name[0]))

static const char *const DOC_REGIONS[] = { "Foo", "Bar", "XX" };
static const Step DOC[] = {
	{ "", "on; rules 0/32; chans 1/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0" },
	{ "on", "OK - filter on" },
	{ "off", "OK - filter off" },
	{ "", "off; rules 0/32; chans 1/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0" },
	{ "on", "OK - filter on" },
	{ "add chan=#memes", "OK - rule 0 added" },
	{ "", "on; rules 1/32; chans 2/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0" },
	{ "list", "0: drop chan=#memes" },
	{ "list 0", "0: drop chan=#memes" },
	{ "stats", "lim:0 abort:0 air:0s:0%; hits: 0:0" },
	{ "stats reset", "OK - filter stats reset" },
	{ "get 0", "drop chan=#memes hits=0 air=0s" },
	{ "disable 0", "OK - rule 0 disabled" },
	{ "list", "0: disabled drop chan=#memes" },
	{ "enable 0", "OK - rule 0 enabled" },
	{ "add type=advert", "OK - rule 1 added" },
	{ "move 1 0", "OK - rule 1 moved to 0" },
	{ "list", "0: drop type=advert\n1: drop chan=#memes" },
	{ "del 1", "OK - rule 1 deleted" },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "chan", "0:Public:11 1:#memes:1F" },
	{ "chan list", "0:Public:11 1:#memes:1F" },
	{ "chan list 0", "0:Public:11 1:#memes:1F" },
	{ "chan add backup 00112233445566778899aabbccddeeff", "OK - chan backup h=A8" },
	{ "chan add #weather", "OK - chan #weather h=03 (derived)" },
	{ "chan add big 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff", "OK - chan big h=47" },
	{ "chan", "0:Public:11 1:#memes:1F 2:backup:A8 3:#weather:03 4:big:47" },
	{ "chan del backup", "OK - chan backup deleted" },
	{ "chan", "0:Public:11 1:#memes:1F 2:#weather:03 3:big:47" },
	{ "ratelimit", "ratelimit advert 0h; cache 0" },
	{ "ratelimit advert 48", "OK - advert ratelimit 48h" },
	{ "ratelimit", "ratelimit advert 48h; cache 0" },
	{ "ratelimit clear", "OK - advert cache cleared" },
	{ "ratelimit advert 0", "OK - advert ratelimit 0h" },
	{ "stats", "lim:0 abort:0 air:0s:0%; hits:" },
	{ "frobnicate", "Err - usage: on|off|add|insert|replace|list|get|enable|disable|move|del|clear|chan|ratelimit|stats|deadpair|spam" },
	{ "add chan=#test sender=^SpamBot$ text=^BEACON hops=[2,*]", "OK - rule 0 added" },
	{ "add chan=#test sender=^SpamBot$", "OK - rule 1 added" },
	{ "add chan=#test text=^BEACON", "OK - rule 2 added" },
	{ "add chan=#wardriving hops=[2,*]", "OK - rule 3 added" },
	{ "add chan=#local,#weather sender=^BotName$", "OK - rule 4 added" },
	{ "add chan=#local,#weather sender=BotName", "OK - rule 5 added" },
	{ "add chan=#local sender=^BotName$ text=\"^RX in place\"", "OK - rule 6 added" },
	{ "list", "0: drop hops=[2,*] chan=#test sender=^SpamBot$ text=^BEACON\n1: drop chan=#test sender=^SpamBot$\n2: drop chan=#test text=^BEACON\n..." },
	{ "list 3", "3: drop hops=[2,*] chan=#wardriving\n4: drop chan=#weather,#local sender=^BotName$\n5: drop chan=#weather,#local sender=BotName\n..." },
	{ "list 6", "6: drop chan=#local sender=^BotName$ text=\"^RX in place\"" },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "add chan=#test sender=\"^bob\" throttle=60", "OK - rule 0 added" },
	{ "get 0", "drop chan=#test sender=^bob throttle=60 hits=0 pass=0 air=0s" },
	{ "add route=flood path=^A1B2C3", "OK - rule 1 added" },
	{ "add type=advert route=flood path=^A1B2C3", "OK - rule 2 added" },
	{ "add chan=#mychan region=unscoped", "OK - rule 3 added" },
	{ "add chan=#mychan region=Foo", "OK - rule 4 added" },
	{ "add chan=#foo sender=^Alice$ action=forward", "OK - rule 5 added" },
	{ "add chan=#foo", "OK - rule 6 added" },
	{ "list", "0: drop chan=#test sender=^bob throttle=60\n1: drop route=flood path=^A1B2C3\n2: drop type=advert route=flood path=^A1B2C3\n..." },
	{ "move 6 5", "OK - rule 6 moved to 5" },
	{ "list 5", "5: drop chan=#foo\n6: forward chan=#foo sender=^Alice$" },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "add type=advert", "OK - rule 0 added" },
	{ "add type=txt", "OK - rule 1 added" },
	{ "add type=data route=flood", "OK - rule 2 added" },
	{ "add type=txt,data snr=[*,-8.5]", "OK - rule 3 added" },
	{ "add type=req", "OK - rule 4 added" },
	{ "add type=response", "OK - rule 5 added" },
	{ "add type=anonreq", "OK - rule 6 added" },
	{ "add type=msg", "OK - rule 7 added" },
	{ "add type=ack", "OK - rule 8 added" },
	{ "add type=req,anonreq", "OK - rule 9 added" },
	{ "add type=path", "OK - rule 10 added" },
	{ "add type=trace", "OK - rule 11 added" },
	{ "add type=control", "OK - rule 12 added" },
	{ "add type=raw", "OK - rule 13 added" },
	{ "add type=multipart", "OK - rule 14 added" },
	{ "add type=any", "OK - rule 15 added" },
	{ "list", "0: drop type=advert\n1: drop type=txt\n2: drop type=data route=flood\n3: drop type=txt,data snr=[*,-8.50]\n4: drop type=req\n5: drop type=response\n..." },
	{ "list 7", "7: drop type=msg\n8: drop type=ack\n9: drop type=req,anonreq\n10: drop type=path\n11: drop type=trace\n12: drop type=control\n13: drop type=raw\n..." },
	{ "list 14", "14: drop type=multipart\n15: drop" },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "add route=flood", "OK - rule 0 added" },
	{ "add route=direct", "OK - rule 1 added" },
	{ "add route=flood len=[180,*]", "OK - rule 2 added" },
	{ "add hops=0", "OK - rule 3 added" },
	{ "add hops=3", "OK - rule 4 added" },
	{ "add hops=(2,5)", "OK - rule 5 added" },
	{ "add len=100", "OK - rule 6 added" },
	{ "add len=[180,*]", "OK - rule 7 added" },
	{ "add type=txt len=[*,80]", "OK - rule 8 added" },
	{ "add snr=[*,-8.5]", "OK - rule 9 added" },
	{ "add snr=(-8.5,0]", "OK - rule 10 added" },
	{ "add type=advert snr=[5,*]", "OK - rule 11 added" },
	{ "add snr=-8.6", "OK - rule 12 added" },
	{ "add snr=-8.5", "OK - rule 13 added" },
	{ "list", "0: drop route=flood\n1: drop route=direct\n2: drop route=flood len=[180,*]\n3: drop hops=[0,0]\n4: drop hops=[3,3]\n5: drop hops=(2,5)\n6: drop len=[100,100]\n..." },
	{ "list 6", "6: drop len=[100,100]\n7: drop len=[180,*]\n8: drop type=txt len=[*,80]\n9: drop snr=[*,-8.50]\n10: drop snr=(-8.50,0.00]\n11: drop type=advert snr=[5.00,*]\n..." },
	{ "list 12", "12: drop snr=[-8.50,-8.50]\n13: drop snr=[-8.50,-8.50]" },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "add route=flood path=A1", "OK - rule 0 added" },
	{ "add route=flood path=^A1", "OK - rule 1 added" },
	{ "add route=flood path=A1$", "OK - rule 2 added" },
	{ "add route=flood path=A1>B2", "OK - rule 3 added" },
	{ "add route=flood path=^A1>B2$", "OK - rule 4 added" },
	{ "add route=flood path=^A1$", "OK - rule 5 added" },
	{ "add hsize=1", "OK - rule 6 added" },
	{ "add hsize=1,2", "OK - rule 7 added" },
	{ "add hsize=3,4", "OK - rule 8 added" },
	{ "add chan=Public", "OK - rule 9 added" },
	{ "add chan=#noisy", "OK - rule 10 added" },
	{ "add chan=#local,#weather", "OK - rule 11 added" },
	{ "add chan=#test sender=^Bot$ text=^BEACON", "OK - rule 12 added" },
	{ "add chanhash=7A", "OK - rule 13 added" },
	{ "add type=txt chanhash=7A", "OK - rule 14 added" },
	{ "list", "0: drop route=flood path=A1\n1: drop route=flood path=^A1\n2: drop route=flood path=A1$\n3: drop route=flood path=A1>B2\n4: drop route=flood path=^A1>B2$\n..." },
	{ "list 6", "6: drop hsize=1\n7: drop hsize=1,2\n8: drop hsize=3,4\n9: drop chan=Public\n10: drop chan=#noisy\n11: drop chan=#weather,#local\n..." },
	{ "list 12", "12: drop chan=#test sender=^Bot$ text=^BEACON\n13: drop chanhash=7A\n14: drop type=txt chanhash=7A" },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "add region=unscoped", "OK - rule 0 added" },
	{ "add region=Foo", "OK - rule 1 added" },
	{ "add region=Foo,Bar", "OK - rule 2 added" },
	{ "add chan=#local region=Foo,unscoped", "OK - rule 3 added" },
	{ "add region=*", "OK - rule 4 added" },
	{ "add sender=SpamBot", "OK - rule 5 added" },
	{ "add sender=^SpamBot$", "OK - rule 6 added" },
	{ "add chan=#test sender=^Bot[0-9]+$", "OK - rule 7 added" },
	{ "add sender=\"^Test Bot$\"", "OK - rule 8 added" },
	{ "add sender=^Alice$|^Bob$", "OK - rule 9 added" },
	{ "add text=BEACON", "OK - rule 10 added" },
	{ "add text=^BEACON", "OK - rule 11 added" },
	{ "add text=^BEACON$", "OK - rule 12 added" },
	{ "add text=\"^RX in place\"", "OK - rule 13 added" },
	{ "add chan=#test text=^ID:\\s*\\d\\d\\d$", "OK - rule 14 added" },
	{ "add text=^PING$|^PONG$", "OK - rule 15 added" },
	{ "list", "0: drop region=unscoped\n1: drop region=Foo\n2: drop region=Foo,Bar\n3: drop chan=#local region=Foo,unscoped\n4: drop region=unscoped\n5: drop sender=SpamBot\n..." },
	{ "list 5", "5: drop sender=SpamBot\n6: drop sender=^SpamBot$\n7: drop chan=#test sender=^Bot[0-9]+$\n8: drop sender=\"^Test Bot$\"\n9: drop sender=^Alice$|^Bob$\n..." },
	{ "list 10", "10: drop text=BEACON\n11: drop text=^BEACON\n12: drop text=^BEACON$\n13: drop text=\"^RX in place\"\n14: drop chan=#test text=^ID:\\s*\\d\\d\\d$\n..." },
	{ "list 14", "14: drop chan=#test text=^ID:\\s*\\d\\d\\d$\n15: drop text=^PING$|^PONG$" },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "add chan=#chat sender=\"^Bot\" prob=50", "OK - rule 0 added" },
	{ "add hsize=1 prob=75", "OK - rule 1 added" },
	{ "add chan=#auction prob=70", "OK - rule 2 added" },
	{ "add type=advert action=forward prob=10", "OK - rule 3 added" },
	{ "add chan=#test sender=\"^bob\" throttle=60", "OK - rule 4 added" },
	{ "add sender=\"^Bot\" throttle=10", "OK - rule 5 added" },
	{ "add type=data throttle=600", "OK - rule 6 added" },
	{ "add type=advert region=XX throttle=3600", "OK - rule 7 added" },
	{ "add chan=#test sender=\"^bob\" action=forward throttle=60", "OK - rule 8 added" },
	{ "add chan=#test action=forward", "OK - rule 9 added" },
	{ "add type=txt action=forward", "OK - rule 10 added" },
	{ "add chan=#test sender=^BotA$|^WeatherBot$", "OK - rule 11 added" },
	{ "add chan=#test sender=^BotA$|^BotB$|^BotC$", "OK - rule 12 added" },
	{ "add chan=#test sender=^Bot", "OK - rule 13 added" },
	{ "add sender=^Alice|Bob$", "OK - rule 14 added" },
	{ "add sender=^Alice$|^Bob$", "OK - rule 15 added" },
	{ "add text=^BOT$", "OK - rule 16 added" },
	{ "add text=\"^BOT \"", "OK - rule 17 added" },
	{ "add text=\" BOT$\"", "OK - rule 18 added" },
	{ "add text=\" BOT \"", "OK - rule 19 added" },
	{ "add text=RX.*OK", "OK - rule 20 added" },
	{ "add text=OK.*RX", "OK - rule 21 added" },
	{ "add text=\"^RX in place$\"", "OK - rule 22 added" },
	{ "add text=^RX\\s+in\\s+place$", "OK - rule 23 added" },
	{ "add text=^v1\\.2$", "OK - rule 24 added" },
	{ "add text=^say.OK.$", "OK - rule 25 added" },
	{ "add chan=#test sender=^Bot[0-9]+$ text=^BEACON action=forward", "OK - rule 26 added" },
	{ "list", "0: drop chan=#chat sender=^Bot prob=50\n1: drop hsize=1 prob=75\n2: drop chan=#auction prob=70\n3: forward type=advert prob=10\n..." },
	{ "list 5", "5: drop sender=^Bot throttle=10\n6: drop type=data throttle=600\n7: drop type=advert region=XX throttle=3600\n8: forward chan=#test sender=^bob throttle=60\n..." },
	{ "list 10", "10: forward type=txt\n11: drop chan=#test sender=^BotA$|^WeatherBot$\n12: drop chan=#test sender=^BotA$|^BotB$|^BotC$\n13: drop chan=#test sender=^Bot\n..." },
	{ "list 15", "15: drop sender=^Alice$|^Bob$\n16: drop text=^BOT$\n17: drop text=\"^BOT \"\n18: drop text=\" BOT$\"\n19: drop text=\" BOT \"\n20: drop text=RX.*OK\n..." },
	{ "list 20", "20: drop text=RX.*OK\n21: drop text=OK.*RX\n22: drop text=\"^RX in place$\"\n23: drop text=^RX\\s+in\\s+place$\n24: drop text=^v1\\.2$\n25: drop text=^say.OK.$\n..." },
	{ "list 25", "25: drop text=^say.OK.$\n26: forward chan=#test sender=^Bot[0-9]+$ text=^BEACON" },
	{ "get 0", "drop chan=#chat sender=^Bot prob=50 hits=0 air=0s" },
	{ "get 8", "forward chan=#test sender=^bob throttle=60 hits=0 pass=0 air=0s" },
	{ "get 26", "forward chan=#test sender=^Bot[0-9]+$ text=^BEACON hits=0 air=0s" },
	{ "", "on; rules 27/32; chans 12/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0" },
};

static const char *const REPLIES_REGIONS[] = { "Foo", "FooBar", "#Baz" };
static const Step REPLIES[] = {
	{ "\"on", "Err - unbalanced quotes" },
	{ "off \"x", "Err - unbalanced quotes" },
	{ "on junk", "Err - usage: on" },
	{ "off junk", "Err - usage: off" },
	{ "\"on\"", "OK - filter on" },
	{ "o\"n\"", "OK - filter on" },
	{ "\"\"", "Err - usage: on|off|add|insert|replace|list|get|enable|disable|move|del|clear|chan|ratelimit|stats|deadpair|spam" },
	{ "ON", "Err - usage: on|off|add|insert|replace|list|get|enable|disable|move|del|clear|chan|ratelimit|stats|deadpair|spam" },
	{ "add text=\"", "Err - unbalanced quotes" },
	{ "chan bogus", "Err - usage: chan list [<start-idx>]|add <name> [<psk-hex>]|del <name>" },
	{ "chan list x", "Err - chan list start index must be 0..31" },
	{ "chan list 32", "Err - chan list start index must be 0..31" },
	{ "chan list -1", "Err - chan list start index must be 0..31" },
	{ "chan list 0 junk", "Err - usage: chan list [<start-idx>]" },
	{ "chan add", "Err - usage: filter chan add <name> [<psk-hex>]" },
	{ "chan add #", "Err - empty chan name" },
	{ "chan add nnnnnnnnnnnnnnnn", "Err - name too long" },
	{ "chan add nnnnnnnnnnnnnnn", "Err - psk required for non-# names" },
	{ "chan add \"a,b\" 00112233445566778899aabbccddeeff", "Err - chan name must not contain , = \" or control chars" },
	{ "chan add \"a=b\" 00112233445566778899aabbccddeeff", "Err - chan name must not contain , = \" or control chars" },
	{ "chan add a\001b 00112233445566778899aabbccddeeff", "Err - chan name must not contain , = \" or control chars" },
	{ "chan add a\177b 00112233445566778899aabbccddeeff", "Err - chan name must not contain , = \" or control chars" },
	{ "chan add Public 00112233445566778899aabbccddeeff", "Err - channel exists" },
	{ "chan add x 0011", "Err - psk must be 32 or 64 hex chars" },
	{ "chan add x zz112233445566778899aabbccddeeff", "Err - bad psk or store full" },
	{ "chan add x #a12233445566778899aabbccddeeff00", "Err - psk must be 32 or 64 hex chars" },
	{ "chan add x #a12233445566778899aabbccddeeff0", "Err - bad psk or store full" },
	{ "chan add #x \"\"", "OK - chan #x h=4C" },
	{ "chan add #y 00112233445566778899aabbccddeeff", "OK - chan #y h=A8" },
	{ "chan add x 00112233445566778899aabbccddeeff extra", "Err - usage: filter chan add <name> [<psk-hex>]" },
	{ "chan add plain", "Err - psk required for non-# names" },
	{ "chan del", "Err - usage: filter chan del <name>" },
	{ "chan del nosuch", "Err - unknown channel" },
	{ "chan del Public junk", "Err - usage: filter chan del <name>" },
	{ "chan del #x", "OK - chan #x deleted" },
	{ "chan del #y", "OK - chan #y deleted" },
	{ "chan list 1", "Err - start index 1 is past the last channel (0)" },
	{ "chan del Public", "OK - chan Public deleted" },
	{ "chan list", "no channels" },
	{ "chan", "no channels" },
	{ "chan add #z", "OK - chan #z h=56 (derived)" },
	{ "add =x", "Err - unknown param ''" },
	{ "add x", "Err - expected key=value, got 'x'" },
	{ "add type=bogus", "Err - unknown type 'bogus'" },
	{ "add type=", "Err - unknown type ''" },
	{ "add type=advert,", "Err - unknown type ''" },
	{ "add type=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "Err - bad type" },
	{ "add route=", "Err - route must be flood|direct" },
	{ "add route=Flood", "Err - route must be flood|direct" },
	{ "add hops=", "Err - bad hops interval" },
	{ "add hops=[1,2", "Err - bad hops interval" },
	{ "add hops=32768", "Err - bad hops interval" },
	{ "add len=-1", "Err - bad len interval" },
	{ "add snr=", "Err - bad snr interval" },
	{ "add snr=[1,x]", "Err - bad snr interval" },
	{ "add path=", "Err - bad path spec" },
	{ "add path=^", "Err - bad path spec" },
	{ "add path=$", "Err - bad path spec" },
	{ "add path=1", "Err - bad path spec" },
	{ "add path=123456789a", "Err - bad path spec" },
	{ "add chanhash=", "Err - chanhash must be 2 hex chars" },
	{ "add chanhash=1", "Err - chanhash must be 2 hex chars" },
	{ "add chanhash=zz", "Err - chanhash must be 2 hex chars" },
	{ "add region=", "Err - empty region name" },
	{ "add region=Nope", "Err - unknown region 'Nope'" },
	{ "add region=Foo,", "Err - empty region name" },
	{ "add region=,Foo", "Err - empty region name" },
	{ "add region=Foo,FooBar,Foo", "OK - rule 0 added" },
	{ "add region=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "Err - region list too long" },
	{ "add hsize=", "Err - hsize values are 1..4" },
	{ "add hsize=0", "Err - hsize values are 1..4" },
	{ "add hsize=1,2,3,4,1,23", "Err - bad hsize" },
	{ "add sender=", "Err - empty regex" },
	{ "add text=", "Err - empty regex" },
	{ "add sender=\\", "Err - bad/long sender regex" },
	{ "add text=[", "Err - bad/long text regex" },
	{ "add sender=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Err - bad/long sender regex" },
	{ "add text=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Err - bad/long text regex" },
	{ "add sender=a|b|c|d|e|f|g|h|i", "Err - too many alternatives (max 8) in sender regex" },
	{ "add text=a||b", "Err - empty alternative in text regex" },
	{ "add action=", "Err - action must be drop|forward" },
	{ "add action=Drop", "Err - action must be drop|forward" },
	{ "add prob=0", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=101", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add throttle=0", "Err - throttle must be 1..65535 s (omit for no limit)" },
	{ "add throttle=65536", "Err - throttle must be 1..65535 s (omit for no limit)" },
	{ "add chan=", "Err - empty chan name" },
	{ "add chan=#", "Err - empty chan name" },
	{ "add chan=,", "Err - empty chan name" },
	{ "add chan=nosuch", "Err - unknown chan 'nosuch'" },
	{ "add chan=#a=b", "Err - unknown chan '#a=b'" },
	{ "add chan=#yyyyyyyyyyyyyyy", "Err - unknown chan '#yyyyyyyyyyyyyyy'" },
	{ "add type=ack chan=#z", "Err - sender=/text=/chan= only match group traffic" },
	{ "add type=advert text=x", "Err - sender=/text=/chan= only match group traffic" },
	{ "add type=raw,control sender=x", "Err - sender=/text=/chan= only match group traffic" },
	{ "add Type=advert", "Err - unknown param 'Type'" },
	{ "add snr", "Err - expected key=value, got 'snr'" },
	{ "add region=#", "OK - rule 1 added" },
	{ "add region=Fo", "OK - rule 2 added" },
	{ "add region=FooBar,#Baz,Baz,Foo", "OK - rule 3 added" },
	{ "add region=*,unscoped", "OK - rule 4 added" },
	{ "list", "0: drop region=Foo,FooBar,Foo\n1: drop region=#Baz\n2: drop region=FooBar\n3: drop region=FooBar,#Baz,#Baz,Foo\n4: drop region=unscoped,unscoped" },
	{ "get", "Err - rule index required" },
	{ "get x", "Err - rule index required" },
	{ "get 0x0", "Err - no such rule" },
	{ "get 99", "Err - no such rule" },
	{ "get 0 junk", "Err - usage: get <idx>" },
	{ "enable", "Err - rule index required" },
	{ "enable 99", "Err - no such rule" },
	{ "enable 0 junk", "Err - usage: enable <idx>|all, disable <idx>" },
	{ "disable 0 junk", "Err - usage: enable <idx>|all, disable <idx>" },
	{ "enable all", "OK - all rules enabled" },
	{ "enable \"all\"", "OK - all rules enabled" },
	{ "enable all junk", "Err - usage: enable <idx>|all, disable <idx>" },
	{ "enable all 0", "Err - usage: enable <idx>|all, disable <idx>" },
	{ "disable all", "Err - usage: enable <idx>|all, disable <idx>" },
	{ "disable all junk", "Err - usage: enable <idx>|all, disable <idx>" },
	{ "enable ALL", "Err - rule index required" },
	{ "enable alls", "Err - rule index required" },
	{ "disable", "Err - rule index required" },
	{ "move", "Err - rule index required" },
	{ "move 0", "Err - rule index required" },
	{ "move 0 0", "Err - move: source and target are the same rule" },
	{ "move 0 1 junk", "Err - usage: move <from> <to>" },
	{ "move 1 0 2", "Err - usage: move <from> <to>" },
	{ "del 99", "Err - no such rule" },
	{ "del 0 junk", "Err - usage: del <idx>" },
	{ "clear junk", "Err - usage: clear" },
	{ "list x", "Err - usage: list [<start-idx>]" },
	{ "list 0 junk", "Err - usage: list [<start-idx>]" },
	{ "list 32", "Err - usage: list [<start-idx>]" },
	{ "list 5", "Err - start index 5 is past the last rule (4)" },
	{ "ratelimit x", "Err - usage: ratelimit [advert <hours>|clear]" },
	{ "ratelimit advert", "Err - hours must be 0..720 (0=off)" },
	{ "ratelimit advert 721", "Err - hours must be 0..720 (0=off)" },
	{ "ratelimit advert 720 junk", "Err - usage: ratelimit advert <hours>" },
	{ "ratelimit advert 720", "OK - advert ratelimit 720h" },
	{ "ratelimit clear junk", "Err - usage: ratelimit clear" },
	{ "ratelimit", "ratelimit advert 720h; cache 0" },
	{ "stats junk", "Err - usage: stats [reset]" },
	{ "stats reset junk", "Err - usage: stats [reset]" },
	{ "stats", "lim:0 abort:0 air:0s:0%; hits: 0:0 1:0 2:0 3:0 4:0" },
};

static const char *const PAGES_REGIONS[] = { "Foo", "Region-Number-One-Is-Long" };
static const Step PAGES[] = {
	{ "chan add longchannel0 00112233445566778899aabbccddeeff", "OK - chan longchannel0 h=A8" },
	{ "chan add longchannel1 00112233445566778899aabbccddeeff", "OK - chan longchannel1 h=A8" },
	{ "chan add longchannel2 00112233445566778899aabbccddeeff", "OK - chan longchannel2 h=A8" },
	{ "chan add longchannel3 00112233445566778899aabbccddeeff", "OK - chan longchannel3 h=A8" },
	{ "chan add longchannel4 00112233445566778899aabbccddeeff", "OK - chan longchannel4 h=A8" },
	{ "chan add longchannel5 00112233445566778899aabbccddeeff", "OK - chan longchannel5 h=A8" },
	{ "chan add longchannel6 00112233445566778899aabbccddeeff", "OK - chan longchannel6 h=A8" },
	{ "chan add longchannel7 00112233445566778899aabbccddeeff", "OK - chan longchannel7 h=A8" },
	{ "chan add longchannel8 00112233445566778899aabbccddeeff", "OK - chan longchannel8 h=A8" },
	{ "chan add longchannel9 00112233445566778899aabbccddeeff", "OK - chan longchannel9 h=A8" },
	{ "chan add longchannel10 00112233445566778899aabbccddeeff", "OK - chan longchannel10 h=A8" },
	{ "chan add longchannel11 00112233445566778899aabbccddeeff", "OK - chan longchannel11 h=A8" },
	{ "chan add longchannel12 00112233445566778899aabbccddeeff", "OK - chan longchannel12 h=A8" },
	{ "chan add longchannel13 00112233445566778899aabbccddeeff", "OK - chan longchannel13 h=A8" },
	{ "chan add longchannel14 00112233445566778899aabbccddeeff", "OK - chan longchannel14 h=A8" },
	{ "chan add longchannel15 00112233445566778899aabbccddeeff", "OK - chan longchannel15 h=A8" },
	{ "chan add longchannel16 00112233445566778899aabbccddeeff", "OK - chan longchannel16 h=A8" },
	{ "chan add longchannel17 00112233445566778899aabbccddeeff", "OK - chan longchannel17 h=A8" },
	{ "chan add longchannel18 00112233445566778899aabbccddeeff", "OK - chan longchannel18 h=A8" },
	{ "chan add longchannel19 00112233445566778899aabbccddeeff", "OK - chan longchannel19 h=A8" },
	{ "chan add longchannel20 00112233445566778899aabbccddeeff", "OK - chan longchannel20 h=A8" },
	{ "chan add longchannel21 00112233445566778899aabbccddeeff", "OK - chan longchannel21 h=A8" },
	{ "chan add longchannel22 00112233445566778899aabbccddeeff", "OK - chan longchannel22 h=A8" },
	{ "chan add longchannel23 00112233445566778899aabbccddeeff", "OK - chan longchannel23 h=A8" },
	{ "chan add longchannel24 00112233445566778899aabbccddeeff", "OK - chan longchannel24 h=A8" },
	{ "chan add longchannel25 00112233445566778899aabbccddeeff", "OK - chan longchannel25 h=A8" },
	{ "chan add longchannel26 00112233445566778899aabbccddeeff", "OK - chan longchannel26 h=A8" },
	{ "chan add longchannel27 00112233445566778899aabbccddeeff", "OK - chan longchannel27 h=A8" },
	{ "chan add longchannel28 00112233445566778899aabbccddeeff", "OK - chan longchannel28 h=A8" },
	{ "chan add longchannel29 00112233445566778899aabbccddeeff", "OK - chan longchannel29 h=A8" },
	{ "chan add longchannel30 00112233445566778899aabbccddeeff", "OK - chan longchannel30 h=A8" },
	{ "chan", "0:Public:11 1:longchannel0:A8 2:longchannel1:A8 3:longchannel2:A8 4:longchannel3:A8 5:longchannel4:A8 6:longchannel5:A8 7:longchannel6:A8; next=8" },
	{ "chan list 7", "7:longchannel6:A8 8:longchannel7:A8 9:longchannel8:A8 10:longchannel9:A8 11:longchannel10:A8 12:longchannel11:A8 13:longchannel12:A8; next=14" },
	{ "chan list 8", "8:longchannel7:A8 9:longchannel8:A8 10:longchannel9:A8 11:longchannel10:A8 12:longchannel11:A8 13:longchannel12:A8 14:longchannel13:A8; next=15" },
	{ "chan list 14", "14:longchannel13:A8 15:longchannel14:A8 16:longchannel15:A8 17:longchannel16:A8 18:longchannel17:A8 19:longchannel18:A8 20:longchannel19:A8; next=21" },
	{ "chan list 15", "15:longchannel14:A8 16:longchannel15:A8 17:longchannel16:A8 18:longchannel17:A8 19:longchannel18:A8 20:longchannel19:A8 21:longchannel20:A8; next=22" },
	{ "chan list 23", "23:longchannel22:A8 24:longchannel23:A8 25:longchannel24:A8 26:longchannel25:A8 27:longchannel26:A8 28:longchannel27:A8 29:longchannel28:A8; next=30" },
	{ "chan list 24", "24:longchannel23:A8 25:longchannel24:A8 26:longchannel25:A8 27:longchannel26:A8 28:longchannel27:A8 29:longchannel28:A8 30:longchannel29:A8; next=31" },
	{ "chan list 25", "25:longchannel24:A8 26:longchannel25:A8 27:longchannel26:A8 28:longchannel27:A8 29:longchannel28:A8 30:longchannel29:A8 31:longchannel30:A8" },
	{ "chan list 30", "30:longchannel29:A8 31:longchannel30:A8" },
	{ "chan list 31", "31:longchannel30:A8" },
	{ "chan add #more", "Err - bad psk or store full" },
	{ "add chan=#more", "Err - chan store full" },
	{ "chan del longchannel0", "OK - chan longchannel0 deleted" },
	{ "chan list", "0:Public:11 1:longchannel1:A8 2:longchannel2:A8 3:longchannel3:A8 4:longchannel4:A8 5:longchannel5:A8 6:longchannel6:A8 7:longchannel7:A8; next=8" },
	{ "chan list 15", "15:longchannel15:A8 16:longchannel16:A8 17:longchannel17:A8 18:longchannel18:A8 19:longchannel19:A8 20:longchannel20:A8 21:longchannel21:A8; next=22" },
	{ "chan del longchannel1", "OK - chan longchannel1 deleted" },
	{ "chan list", "0:Public:11 1:longchannel2:A8 2:longchannel3:A8 3:longchannel4:A8 4:longchannel5:A8 5:longchannel6:A8 6:longchannel7:A8 7:longchannel8:A8; next=8" },
	{ "chan list 16", "16:longchannel17:A8 17:longchannel18:A8 18:longchannel19:A8 19:longchannel20:A8 20:longchannel21:A8 21:longchannel22:A8 22:longchannel23:A8; next=23" },
	{ "chan del longchannel11", "OK - chan longchannel11 deleted" },
	{ "chan del longchannel12", "OK - chan longchannel12 deleted" },
	{ "chan del longchannel13", "OK - chan longchannel13 deleted" },
	{ "chan del longchannel14", "OK - chan longchannel14 deleted" },
	{ "chan del longchannel15", "OK - chan longchannel15 deleted" },
	{ "chan del longchannel16", "OK - chan longchannel16 deleted" },
	{ "chan list", "0:Public:11 1:longchannel2:A8 2:longchannel3:A8 3:longchannel4:A8 4:longchannel5:A8 5:longchannel6:A8 6:longchannel7:A8 7:longchannel8:A8; next=8" },
	{ "chan list 8", "8:longchannel9:A8 9:longchannel10:A8 10:longchannel17:A8 11:longchannel18:A8 12:longchannel19:A8 13:longchannel20:A8 14:longchannel21:A8; next=15" },
	{ "add chan=longchannel2,longchannel3,longchannel4,longchannel5,longchannel6,longchannel7,longchannel8,longchannel9", "OK - rule 0 added" },
	{ "get 0", "drop chan=longchannel2,longchannel3,longchannel4,longchannel5,longchannel6,longchannel7,longchannel8,longchannel9 hits=0 air=0s" },
	{ "list", "0: drop chan=longchannel2,longchannel3,longchannel4,longchannel5,longchannel6,longchannel7,longchannel8,longchannel9" },
	{ "add chan=longchannel2,longchannel3,longchannel4,longchannel5,longchannel6,longchannel7,longchannel8,longchannel9,longchannel10 sender=x", "OK - rule 1 added" },
	{ "get 1", "drop chan=longchannel2,longchannel3,longchannel4,longchannel5,longchannel6,longchannel7,longchannel8,longchannel9,longchannel10 sender=x hits=0 air=0s" },
	{ "list", "0: drop chan=longchannel2,longchannel3,longchannel4,longchannel5,longchannel6,longchannel7,longchannel8,longchannel9\n..." },
	{ "list 1", "1: drop chan=longchannel2,longchannel3,longchannel4,longchannel5,longchannel6,longchannel7,longchannel8,longchannel9,longchannel10 sender=x" },
	{ "add type=advert,txt,data,req,response,msg,ack,anonreq,path,trace,multipart,control,raw route=direct hops=[32767,32767] len=(*,32767] snr=[-8192,8191.75]", "OK - rule 2 added" },
	{ "get 2", "drop type=advert,txt,data,req,response,msg,ack,anonreq,path,trace,multipart,control,raw route=direct hops=[32767,32767] len=(*,32767] snr=[-8192.00,8191.75]" },
	{ "list 2", "2: drop type=advert,txt,data,req,response,msg,ack,anonreq,path,trace,multipart,control,raw route=direct hops=[32767,32767] len=(*,32767].." },
	{ "add path=^11223344>55667788>99AABBCC>DDEEFF00 hsize=1,2,3,4 chanhash=00 snr=(-0.25,-0.75) prob=100 throttle=1", "OK - rule 3 added" },
	{ "get 3", "drop snr=(-0.25,-0.75) path=^11223344>55667788>99AABBCC>DDEEFF00 hsize=1,2,3,4 chanhash=00 prob=100 throttle=1 hits=0 pass=0 air=0s" },
	{ "list 3", "3: drop snr=(-0.25,-0.75) path=^11223344>55667788>99AABBCC>DDEEFF00 hsize=1,2,3,4 chanhash=00 prob=100 throttle=1" },
	{ "add type=txt route=flood hops=1 len=1 snr=0 path=^10$ hsize=1 chan=Public chanhash=AA region=Foo sender=\"^X\" text=\"^y\" prob=50 throttle=65535", "OK - rule 4 added" },
	{ "get 4", "drop type=txt route=flood hops=[1,1] len=[1,1] snr=[0.00,0.00] path=^10$ hsize=1 chan=Public chanhash=AA region=Foo sender=^X text=^y prob=50 throttle=65535" },
	{ "list 4", "4: drop type=txt route=flood hops=[1,1] len=[1,1] snr=[0.00,0.00] path=^10$ hsize=1 chan=Public chanhash=AA region=Foo sender=^X text=^y prob=50.." },
	{ "disable 4", "OK - rule 4 disabled" },
	{ "get 4", "disabled drop type=txt route=flood hops=[1,1] len=[1,1] snr=[0.00,0.00] path=^10$ hsize=1 chan=Public chanhash=AA region=Foo sender=^X text=^y prob=50.. hit" },
	{ "list 4", "4: disabled drop type=txt route=flood hops=[1,1] len=[1,1] snr=[0.00,0.00] path=^10$ hsize=1 chan=Public chanhash=AA region=Foo sender=^X text=^y.." },
	{ "add sender=\"a b c d e f g h i j\" text=\"k l m n o p q r s t u\" region=Region-Number-One-Is-Long", "OK - rule 5 added" },
	{ "get 5", "drop region=Region-Number-One-Is-Long sender=\"a b c d e f g h i j\" text=\"k l m n o p q r s t u\" hits=0 air=0s" },
	{ "list 5", "5: drop region=Region-Number-One-Is-Long sender=\"a b c d e f g h i j\" text=\"k l m n o p q r s t u\"" },
	{ "list 4", "4: disabled drop type=txt route=flood hops=[1,1] len=[1,1] snr=[0.00,0.00] path=^10$ hsize=1 chan=Public chanhash=AA region=Foo sender=^X text=^y..\n..." },
	{ "add text=[b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b]\\d\\dab", "OK - rule 6 added" },
	{ "add sender=[a][a][a][a][a][a][a][a][a][a]a text=[b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b]\\d\\dab throttle=65535", "OK - rule 7 added" },
	{ "get 6", "drop text=[b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b]\\d\\dab hits=0 air=0s" },
	{ "list 6", "6: drop text=[b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b]\\d\\dab\n..." },
	{ "get 7", "drop sender=[a][a][a][a][a][a][a][a][a][a]a text=[b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b]\\d\\dab throttle=65535 hits=0 pass=0 air=0s" },
	{ "list 7", "7: drop sender=[a][a][a][a][a][a][a][a][a][a]a text=[b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b]\\d\\dab throttle=65535" },
	{ "list", "0: drop chan=longchannel2,longchannel3,longchannel4,longchannel5,longchannel6,longchannel7,longchannel8,longchannel9\n..." },
	{ "list 1", "1: drop chan=longchannel2,longchannel3,longchannel4,longchannel5,longchannel6,longchannel7,longchannel8,longchannel9,longchannel10 sender=x\n..." },
	{ "list 2", "2: drop type=advert,txt,data,req,response,msg,ack,anonreq,path,trace,multipart,control,raw route=direct hops=[32767,32767] len=(*,32767]..\n..." },
	{ "list 3", "3: drop snr=(-0.25,-0.75) path=^11223344>55667788>99AABBCC>DDEEFF00 hsize=1,2,3,4 chanhash=00 prob=100 throttle=1\n..." },
	{ "list 4", "4: disabled drop type=txt route=flood hops=[1,1] len=[1,1] snr=[0.00,0.00] path=^10$ hsize=1 chan=Public chanhash=AA region=Foo sender=^X text=^y..\n..." },
	{ "list 5", "5: drop region=Region-Number-One-Is-Long sender=\"a b c d e f g h i j\" text=\"k l m n o p q r s t u\"\n..." },
	{ "list 7", "7: drop sender=[a][a][a][a][a][a][a][a][a][a]a text=[b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b]\\d\\dab throttle=65535" },
	{ "stats", "lim:0 abort:0 air:0s:0%; hits: 0:0 1:0 2:0 3:0 4:0 5:0 6:0 7:0" },
	{ "add hops=8", "OK - rule 8 added" },
	{ "add hops=9", "OK - rule 9 added" },
	{ "add hops=10", "OK - rule 10 added" },
	{ "add hops=11", "OK - rule 11 added" },
	{ "add hops=12", "OK - rule 12 added" },
	{ "add hops=13", "OK - rule 13 added" },
	{ "add hops=14", "OK - rule 14 added" },
	{ "add hops=15", "OK - rule 15 added" },
	{ "add hops=16", "OK - rule 16 added" },
	{ "add hops=17", "OK - rule 17 added" },
	{ "add hops=18", "OK - rule 18 added" },
	{ "add hops=19", "OK - rule 19 added" },
	{ "add hops=20", "OK - rule 20 added" },
	{ "add hops=21", "OK - rule 21 added" },
	{ "add hops=22", "OK - rule 22 added" },
	{ "add hops=23", "OK - rule 23 added" },
	{ "add hops=24", "OK - rule 24 added" },
	{ "add hops=25", "OK - rule 25 added" },
	{ "add hops=26", "OK - rule 26 added" },
	{ "add hops=27", "OK - rule 27 added" },
	{ "add hops=28", "OK - rule 28 added" },
	{ "add hops=29", "OK - rule 29 added" },
	{ "add hops=30", "OK - rule 30 added" },
	{ "add hops=31", "OK - rule 31 added" },
	{ "add hops=32", "Err - rule list full" },
	{ "list 8", "8: drop hops=[8,8]\n9: drop hops=[9,9]\n10: drop hops=[10,10]\n11: drop hops=[11,11]\n12: drop hops=[12,12]\n13: drop hops=[13,13]\n14: drop hops=[14,14]\n..." },
	{ "list 14", "14: drop hops=[14,14]\n15: drop hops=[15,15]\n16: drop hops=[16,16]\n17: drop hops=[17,17]\n18: drop hops=[18,18]\n19: drop hops=[19,19]\n..." },
	{ "list 20", "20: drop hops=[20,20]\n21: drop hops=[21,21]\n22: drop hops=[22,22]\n23: drop hops=[23,23]\n24: drop hops=[24,24]\n25: drop hops=[25,25]\n..." },
	{ "list 26", "26: drop hops=[26,26]\n27: drop hops=[27,27]\n28: drop hops=[28,28]\n29: drop hops=[29,29]\n30: drop hops=[30,30]\n31: drop hops=[31,31]" },
	{ "list 31", "31: drop hops=[31,31]" },
	{ "stats", "lim:0 abort:0 air:0s:0%; hits: 0:0 1:0 2:0 3:0 4:0 5:0 6:0 7:0 8:0 9:0 10:0 11:0 12:0 13:0 14:0 15:0 16:0 17:0 18:0 19:0 20:0 21:0 22:0 23:0 24:0 25:0 26:0 " },
	{ "disable 8", "OK - rule 8 disabled" },
	{ "disable 9", "OK - rule 9 disabled" },
	{ "disable 10", "OK - rule 10 disabled" },
	{ "disable 11", "OK - rule 11 disabled" },
	{ "disable 12", "OK - rule 12 disabled" },
	{ "disable 13", "OK - rule 13 disabled" },
	{ "disable 14", "OK - rule 14 disabled" },
	{ "disable 15", "OK - rule 15 disabled" },
	{ "disable 16", "OK - rule 16 disabled" },
	{ "disable 17", "OK - rule 17 disabled" },
	{ "disable 18", "OK - rule 18 disabled" },
	{ "disable 19", "OK - rule 19 disabled" },
	{ "disable 20", "OK - rule 20 disabled" },
	{ "list 8", "8: disabled drop hops=[8,8]\n9: disabled drop hops=[9,9]\n10: disabled drop hops=[10,10]\n11: disabled drop hops=[11,11]\n12: disabled drop hops=[12,12]\n..." },
	{ "list 13", "13: disabled drop hops=[13,13]\n14: disabled drop hops=[14,14]\n15: disabled drop hops=[15,15]\n16: disabled drop hops=[16,16]\n..." },
	{ "move 31 8", "OK - rule 31 moved to 8" },
	{ "list 8", "8: drop hops=[31,31]\n9: disabled drop hops=[8,8]\n10: disabled drop hops=[9,9]\n11: disabled drop hops=[10,10]\n12: disabled drop hops=[11,11]\n..." },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "list", "no rules" },
	{ "stats", "lim:0 abort:0 air:0s:0%; hits:" },
};

static const char *const LIMITS_REGIONS[] = { "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "BBBBBBBBBBBBBBB", "#Hash", "Foo" };
static const Step LIMITS[] = {
	{ "add text=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Err - bad/long text regex" },
	{ "add text=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Err - bad/long text regex" },
	{ "add text=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Err - command too long" },
	{ "add text=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Err - command too long" },
	{ "list                                                                                                                                                                                  0", "no rules" },
	{ "list                                                                                                                                                                                   0", "no rules" },
	{ "list                                                                                                                                                                                    0", "Err - command too long" },
	{ "add chan=Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public", "Err - command too long" },
	{ "add chan=Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public,Public", "Err - command too long" },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "add sender=[a][a][a][a][a][a][a][a][a][a]a", "OK - rule 0 added" },
	{ "add sender=[a][a][a][a][a][a][a][a][a][a]aa", "Err - bad/long sender regex" },
	{ "add text=[b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b]\\d\\dab", "OK - rule 1 added" },
	{ "add text=[b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b]\\d\\dabb", "Err - bad/long text regex" },
	{ "add sender=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Err - bad/long sender regex" },
	{ "add sender=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Err - bad/long sender regex" },
	{ "add text=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Err - bad/long text regex" },
	{ "add text=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Err - bad/long text regex" },
	{ "add sender=a|b|c|d|e|f|g|h", "OK - rule 2 added" },
	{ "add sender=a|b|c|d|e|f|g|h|i", "Err - too many alternatives (max 8) in sender regex" },
	{ "add text=a\\|b|c", "OK - rule 3 added" },
	{ "add sender=[|]|x", "OK - rule 4 added" },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "add region=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "OK - rule 0 added" },
	{ "add region=AAAAA", "OK - rule 1 added" },
	{ "add region=BBBBBBBBBBBBBBB,Hash", "OK - rule 2 added" },
	{ "add region=BBBBBBBBBBBBBBB,Hash,Foo", "OK - rule 3 added" },
	{ "add region=Hash,Hash,Hash,Hash,Hash", "OK - rule 4 added" },
	{ "add region=Hash,Hash,Hash,Hash,Hash,Foo", "Err - region list too long" },
	{ "add region=Foo,Foo,Foo,Foo,Foo,Foo,Foo", "OK - rule 5 added" },
	{ "add region=Foo,Foo,Foo,Foo,Foo,Foo,Foo,Foo", "OK - rule 6 added" },
	{ "add region=*,*,*", "OK - rule 7 added" },
	{ "add region=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "Err - unknown region 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'" },
	{ "add region=xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", "Err - region list too long" },
	{ "add region=unscoped,unscoped,unscoped", "OK - rule 8 added" },
	{ "add region=#", "OK - rule 9 added" },
	{ "add region=A,B", "Err - region list too long" },
	{ "list", "0: drop region=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n1: drop region=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n2: drop region=BBBBBBBBBBBBBBB,#Hash\n..." },
	{ "list 6", "6: drop region=Foo,Foo,Foo,Foo,Foo,Foo,Foo,Foo\n7: drop region=unscoped,unscoped,unscoped\n8: drop region=unscoped,unscoped,unscoped\n9: drop region=Foo" },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "add path=10", "OK - rule 0 added" },
	{ "add path=^10", "OK - rule 1 added" },
	{ "add path=10$", "OK - rule 2 added" },
	{ "add path=^10$", "OK - rule 3 added" },
	{ "add path=1011", "OK - rule 4 added" },
	{ "add path=101112", "OK - rule 5 added" },
	{ "add path=10111213", "OK - rule 6 added" },
	{ "add path=1011121314", "Err - bad path spec" },
	{ "add path=10>20>30>40", "OK - rule 7 added" },
	{ "add path=10>20>30>40>50", "Err - bad path spec" },
	{ "add path=11223344>55667788>99aabbcc>ddeeff00", "OK - rule 8 added" },
	{ "add path=11223344>55667788>99aabbcc>ddeeff00$", "Err - bad path spec" },
	{ "add path=^11223344>55667788>99aabbcc>ddeeff00", "OK - rule 9 added" },
	{ "add path=^11223344>55667788>99aabbcc>ddeeff0$", "Err - bad path spec" },
	{ "add path=^^10", "Err - bad path spec" },
	{ "add path=10$$", "Err - bad path spec" },
	{ "add path=$", "Err - bad path spec" },
	{ "add path=^$", "Err - bad path spec" },
	{ "add path=1$", "Err - bad path spec" },
	{ "add path=10>$", "Err - bad path spec" },
	{ "add path=^>10", "Err - bad path spec" },
	{ "add path=aB>Cd", "OK - rule 10 added" },
	{ "add path=0x10", "Err - bad path spec" },
	{ "add path=\"10 20\"", "Err - bad path spec" },
	{ "add path=1g", "Err - bad path spec" },
	{ "add path=-10", "Err - bad path spec" },
	{ "add path=+10", "Err - bad path spec" },
	{ "list", "0: drop path=10\n1: drop path=^10\n2: drop path=10$\n3: drop path=^10$\n4: drop path=1011\n5: drop path=101112\n6: drop path=10111213\n7: drop path=10>20>30>40\n..." },
	{ "list 4", "4: drop path=1011\n5: drop path=101112\n6: drop path=10111213\n7: drop path=10>20>30>40\n8: drop path=11223344>55667788>99AABBCC>DDEEFF00\n..." },
	{ "list 9", "9: drop path=^11223344>55667788>99AABBCC>DDEEFF00\n10: drop path=AB>CD" },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "add hops=3", "OK - rule 0 added" },
	{ "add hops=[2,*]", "OK - rule 1 added" },
	{ "add hops=(2,5)", "OK - rule 2 added" },
	{ "add hops=[*,4]", "OK - rule 3 added" },
	{ "add hops=(*,4)", "OK - rule 4 added" },
	{ "add hops=[*,*]", "OK - rule 5 added" },
	{ "add hops=(*,*)", "OK - rule 6 added" },
	{ "add hops=(*,*]", "OK - rule 7 added" },
	{ "add hops=[2,5)", "OK - rule 8 added" },
	{ "add hops=(2,5]", "OK - rule 9 added" },
	{ "add hops=[5,2]", "OK - rule 10 added" },
	{ "add hops=(5,2)", "OK - rule 11 added" },
	{ "add hops=0", "OK - rule 12 added" },
	{ "add hops=32767", "OK - rule 13 added" },
	{ "add hops=32768", "Err - bad hops interval" },
	{ "add hops=-0", "OK - rule 14 added" },
	{ "add hops=+5", "OK - rule 15 added" },
	{ "add hops=05", "OK - rule 16 added" },
	{ "add hops=[0,32767]", "OK - rule 17 added" },
	{ "add hops=(32767,*]", "OK - rule 18 added" },
	{ "add hops=[,]", "Err - bad hops interval" },
	{ "add hops=[1,]", "Err - bad hops interval" },
	{ "add hops=[,1]", "Err - bad hops interval" },
	{ "add hops=[1]", "Err - bad hops interval" },
	{ "add hops=(1)", "Err - bad hops interval" },
	{ "add hops=[1,2,3]", "Err - bad hops interval" },
	{ "add hops=1,2", "Err - bad hops interval" },
	{ "add hops=[1,2", "Err - bad hops interval" },
	{ "add hops=1,2]", "Err - bad hops interval" },
	{ "add hops=[11111111111111111111111,2]", "Err - bad hops interval" },
	{ "add hops=[00000000000000000000001,2]", "OK - rule 19 added" },
	{ "add hops=[000000000000000000000001,2]", "Err - bad hops interval" },
	{ "add hops=[1,00000000000000000000002]", "OK - rule 20 added" },
	{ "add hops=[1,000000000000000000000002]", "Err - bad hops interval" },
	{ "add hops=[*,]", "Err - bad hops interval" },
	{ "add hops=(,*)", "Err - bad hops interval" },
	{ "add hops=[a,b]", "Err - bad hops interval" },
	{ "add hops=[1;2]", "Err - bad hops interval" },
	{ "add hops=x", "Err - bad hops interval" },
	{ "add hops=", "Err - bad hops interval" },
	{ "add hops=*", "Err - bad hops interval" },
	{ "list", "0: drop hops=[3,3]\n1: drop hops=[2,*]\n2: drop hops=(2,5)\n3: drop hops=[*,4]\n4: drop hops=(*,4)\n5: drop\n6: drop\n7: drop\n8: drop hops=[2,5)\n..." },
	{ "list 0", "0: drop hops=[3,3]\n1: drop hops=[2,*]\n2: drop hops=(2,5)\n3: drop hops=[*,4]\n4: drop hops=(*,4)\n5: drop\n6: drop\n7: drop\n8: drop hops=[2,5)\n..." },
	{ "list 4", "4: drop hops=(*,4)\n5: drop\n6: drop\n7: drop\n8: drop hops=[2,5)\n9: drop hops=(2,5]\n10: drop hops=[5,2]\n11: drop hops=(5,2)\n12: drop hops=[0,0]\n..." },
	{ "list 8", "8: drop hops=[2,5)\n9: drop hops=(2,5]\n10: drop hops=[5,2]\n11: drop hops=(5,2)\n12: drop hops=[0,0]\n13: drop hops=[32767,32767]\n14: drop hops=[0,0]\n..." },
	{ "list 12", "12: drop hops=[0,0]\n13: drop hops=[32767,32767]\n14: drop hops=[0,0]\n15: drop hops=[5,5]\n16: drop hops=[5,5]\n17: drop hops=[0,32767]\n..." },
	{ "list 16", "16: drop hops=[5,5]\n17: drop hops=[0,32767]\n18: drop hops=(32767,*]\n19: drop hops=[1,2]\n20: drop hops=[1,2]" },
	{ "list 20", "20: drop hops=[1,2]" },
	{ "list 24", "Err - start index 24 is past the last rule (20)" },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "add snr=0", "OK - rule 0 added" },
	{ "add snr=-3.25", "OK - rule 1 added" },
	{ "add snr=[*,-8.5]", "OK - rule 2 added" },
	{ "add snr=(-8.5,0]", "OK - rule 3 added" },
	{ "add snr=8191.75", "OK - rule 4 added" },
	{ "add snr=8191.875", "Err - bad snr interval" },
	{ "add snr=8191.874", "OK - rule 5 added" },
	{ "add snr=-8192", "OK - rule 6 added" },
	{ "add snr=-8192.125", "Err - bad snr interval" },
	{ "add snr=-8192.12", "OK - rule 7 added" },
	{ "add snr=-8192.13", "Err - bad snr interval" },
	{ "add snr=0.125", "OK - rule 8 added" },
	{ "add snr=-0.125", "OK - rule 9 added" },
	{ "add snr=0.124", "OK - rule 10 added" },
	{ "add snr=-0.124", "OK - rule 11 added" },
	{ "add snr=0.375", "OK - rule 12 added" },
	{ "add snr=-0.375", "OK - rule 13 added" },
	{ "add snr=0.625", "OK - rule 14 added" },
	{ "add snr=-0.625", "OK - rule 15 added" },
	{ "add snr=1e1", "OK - rule 16 added" },
	{ "add snr=-2.5E-1", "OK - rule 17 added" },
	{ "add snr=0x1p-2", "OK - rule 18 added" },
	{ "add snr=-0x1.8p1", "OK - rule 19 added" },
	{ "add snr=0X1P3", "OK - rule 20 added" },
	{ "add snr=+3.25", "OK - rule 21 added" },
	{ "add snr=.5", "OK - rule 22 added" },
	{ "add snr=-.25", "OK - rule 23 added" },
	{ "add snr=5.", "OK - rule 24 added" },
	{ "list", "0: drop snr=[0.00,0.00]\n1: drop snr=[-3.25,-3.25]\n2: drop snr=[*,-8.50]\n3: drop snr=(-8.50,0.00]\n4: drop snr=[8191.75,8191.75]\n..." },
	{ "list 7", "7: drop snr=[-8192.00,-8192.00]\n8: drop snr=[0.25,0.25]\n9: drop snr=[-0.25,-0.25]\n10: drop snr=[0.00,0.00]\n11: drop snr=[0.00,0.00]\n..." },
	{ "list 14", "14: drop snr=[0.75,0.75]\n15: drop snr=[-0.75,-0.75]\n16: drop snr=[10.00,10.00]\n17: drop snr=[-0.25,-0.25]\n18: drop snr=[0.25,0.25]\n..." },
	{ "list 21", "21: drop snr=[3.25,3.25]\n22: drop snr=[0.50,0.50]\n23: drop snr=[-0.25,-0.25]\n24: drop snr=[5.00,5.00]" },
	{ "list 27", "Err - start index 27 is past the last rule (24)" },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "add snr=1e-50", "OK - rule 0 added" },
	{ "add snr=123456.75", "Err - bad snr interval" },
	{ "add snr=1e", "Err - bad snr interval" },
	{ "add snr=1.2.3", "Err - bad snr interval" },
	{ "add snr=--1", "Err - bad snr interval" },
	{ "add snr=0x", "Err - bad snr interval" },
	{ "add snr=(-1,1)", "OK - rule 1 added" },
	{ "add snr=[-0.25,-0.75]", "OK - rule 2 added" },
	{ "add snr=(-0.75,-0.25)", "OK - rule 3 added" },
	{ "add snr=[-1,-1]", "OK - rule 4 added" },
	{ "add snr=8.6", "OK - rule 5 added" },
	{ "add snr=-8.6", "OK - rule 6 added" },
	{ "add snr=0.1", "OK - rule 7 added" },
	{ "add snr=-0.1", "OK - rule 8 added" },
	{ "add snr=2.62", "OK - rule 9 added" },
	{ "add snr=-2.63", "OK - rule 10 added" },
	{ "add snr=1.0001", "OK - rule 11 added" },
	{ "add snr=8191.8749999", "Err - bad snr interval" },
	{ "add snr=-8192.1249999", "Err - bad snr interval" },
	{ "add snr=[*,0]", "OK - rule 12 added" },
	{ "add snr=(0,*)", "OK - rule 13 added" },
	{ "add snr=[*, 1]", "Err - bad snr interval" },
	{ "add snr=\"[ 1,2]\"", "OK - rule 14 added" },
	{ "add snr=\" 5\"", "OK - rule 15 added" },
	{ "add snr=\"\0115\"", "OK - rule 16 added" },
	{ "list", "0: drop snr=[0.00,0.00]\n1: drop snr=(-1.00,1.00)\n2: drop snr=[-0.25,-0.75]\n3: drop snr=(-0.75,-0.25)\n4: drop snr=[-1.00,-1.00]\n5: drop snr=[8.50,8.50]\n..." },
	{ "list 0", "0: drop snr=[0.00,0.00]\n1: drop snr=(-1.00,1.00)\n2: drop snr=[-0.25,-0.75]\n3: drop snr=(-0.75,-0.25)\n4: drop snr=[-1.00,-1.00]\n5: drop snr=[8.50,8.50]\n..." },
	{ "list 4", "4: drop snr=[-1.00,-1.00]\n5: drop snr=[8.50,8.50]\n6: drop snr=[-8.50,-8.50]\n7: drop snr=[0.00,0.00]\n8: drop snr=[0.00,0.00]\n9: drop snr=[2.50,2.50]\n..." },
	{ "list 8", "8: drop snr=[0.00,0.00]\n9: drop snr=[2.50,2.50]\n10: drop snr=[-2.75,-2.75]\n11: drop snr=[1.00,1.00]\n12: drop snr=[*,0.00]\n13: drop snr=(0.00,*)\n..." },
	{ "list 12", "12: drop snr=[*,0.00]\n13: drop snr=(0.00,*)\n14: drop snr=[1.00,2.00]\n15: drop snr=[5.00,5.00]\n16: drop snr=[5.00,5.00]" },
	{ "list 16", "16: drop snr=[5.00,5.00]" },
	{ "list 20", "Err - start index 20 is past the last rule (16)" },
	{ "list 24", "Err - start index 24 is past the last rule (16)" },
	{ "list 28", "Err - start index 28 is past the last rule (16)" },
	{ "list 32", "Err - usage: list [<start-idx>]" },
	{ "list 36", "Err - usage: list [<start-idx>]" },
	{ "list 40", "Err - usage: list [<start-idx>]" },
	{ "list 44", "Err - usage: list [<start-idx>]" },
	{ "list 48", "Err - usage: list [<start-idx>]" },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "add prob=\"+5\"", "OK - rule 0 added" },
	{ "add prob=\"-0\"", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=\"05\"", "OK - rule 1 added" },
	{ "add prob=\"5x\"", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=\"0x5\"", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=\" 7\"", "OK - rule 2 added" },
	{ "add prob=\"\0117\"", "OK - rule 3 added" },
	{ "add prob=\"\0137\"", "OK - rule 4 added" },
	{ "add prob=\"\0347\"", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=\"\2407\"", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=\"7 \"", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=\"1e1\"", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=\"100\"", "OK - rule 5 added" },
	{ "add prob=\"101\"", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=\"99999999999999999999\"", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=\"-99999999999999999999\"", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=\"4294967297\"", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=\"+\"", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=\"-\"", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=\"\"", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=\"+-1\"", "Err - prob must be 1..100 (omit for 100%)" },
	{ "add prob=\"007\"", "OK - rule 6 added" },
	{ "add throttle=\"+65535\"", "OK - rule 7 added" },
	{ "add throttle=\"65535\"", "OK - rule 8 added" },
	{ "add throttle=\"65536\"", "Err - throttle must be 1..65535 s (omit for no limit)" },
	{ "add throttle=\"-0\"", "Err - throttle must be 1..65535 s (omit for no limit)" },
	{ "add throttle=\" 1\"", "OK - rule 9 added" },
	{ "add throttle=\"60s\"", "Err - throttle must be 1..65535 s (omit for no limit)" },
	{ "add throttle=\"0001\"", "OK - rule 10 added" },
	{ "add hsize=\"+1\"", "OK - rule 11 added" },
	{ "add hsize=\"-0\"", "Err - hsize values are 1..4" },
	{ "add hsize=\"01\"", "OK - rule 12 added" },
	{ "add hsize=\"+0\"", "Err - hsize values are 1..4" },
	{ "add hsize=\"1,2\"", "OK - rule 13 added" },
	{ "add hsize=\"1,+2,03\"", "OK - rule 14 added" },
	{ "add hsize=\" 1\"", "OK - rule 15 added" },
	{ "add hsize=\"1 \"", "Err - hsize values are 1..4" },
	{ "add hsize=\"5\"", "Err - hsize values are 1..4" },
	{ "add hsize=\"0\"", "Err - hsize values are 1..4" },
	{ "list", "0: drop prob=5\n1: drop prob=5\n2: drop prob=7\n3: drop prob=7\n4: drop prob=7\n5: drop prob=100\n6: drop prob=7\n7: drop throttle=65535\n8: drop throttle=65535\n..." },
	{ "list 0", "0: drop prob=5\n1: drop prob=5\n2: drop prob=7\n3: drop prob=7\n4: drop prob=7\n5: drop prob=100\n6: drop prob=7\n7: drop throttle=65535\n8: drop throttle=65535\n..." },
	{ "list 5", "5: drop prob=100\n6: drop prob=7\n7: drop throttle=65535\n8: drop throttle=65535\n9: drop throttle=1\n10: drop throttle=1\n11: drop hsize=1\n12: drop hsize=1\n..." },
	{ "list 10", "10: drop throttle=1\n11: drop hsize=1\n12: drop hsize=1\n13: drop hsize=1,2\n14: drop hsize=1,2,3\n15: drop hsize=1" },
	{ "list 15", "15: drop hsize=1" },
	{ "list 20", "Err - start index 20 is past the last rule (15)" },
	{ "list 25", "Err - start index 25 is past the last rule (15)" },
	{ "list +1", "1: drop prob=5\n2: drop prob=7\n3: drop prob=7\n4: drop prob=7\n5: drop prob=100\n6: drop prob=7\n7: drop throttle=65535\n8: drop throttle=65535\n..." },
	{ "list -0", "0: drop prob=5\n1: drop prob=5\n2: drop prob=7\n3: drop prob=7\n4: drop prob=7\n5: drop prob=100\n6: drop prob=7\n7: drop throttle=65535\n8: drop throttle=65535\n..." },
	{ "list 01", "1: drop prob=5\n2: drop prob=7\n3: drop prob=7\n4: drop prob=7\n5: drop prob=100\n6: drop prob=7\n7: drop throttle=65535\n8: drop throttle=65535\n..." },
	{ "list \" 2\"", "2: drop prob=7\n3: drop prob=7\n4: drop prob=7\n5: drop prob=100\n6: drop prob=7\n7: drop throttle=65535\n8: drop throttle=65535\n9: drop throttle=1\n..." },
	{ "list \"\0112\"", "2: drop prob=7\n3: drop prob=7\n4: drop prob=7\n5: drop prob=100\n6: drop prob=7\n7: drop throttle=65535\n8: drop throttle=65535\n9: drop throttle=1\n..." },
	{ "list +31", "Err - start index 31 is past the last rule (15)" },
	{ "list 31", "Err - start index 31 is past the last rule (15)" },
	{ "list 32", "Err - usage: list [<start-idx>]" },
	{ "list 0x1", "Err - usage: list [<start-idx>]" },
	{ "list 1e0", "Err - usage: list [<start-idx>]" },
	{ "chan list +1", "Err - start index 1 is past the last channel (0)" },
	{ "chan list -0", "0:Public:11" },
	{ "chan list 01", "Err - start index 1 is past the last channel (0)" },
	{ "chan list \" 0\"", "0:Public:11" },
	{ "chan list 31", "Err - start index 31 is past the last channel (0)" },
	{ "chan list 32", "Err - chan list start index must be 0..31" },
	{ "chan list -1", "Err - chan list start index must be 0..31" },
	{ "ratelimit advert +720", "OK - advert ratelimit 720h" },
	{ "ratelimit advert -0", "OK - advert ratelimit 0h" },
	{ "ratelimit advert 0720", "OK - advert ratelimit 720h" },
	{ "ratelimit advert \" 48\"", "OK - advert ratelimit 48h" },
	{ "ratelimit advert 721", "Err - hours must be 0..720 (0=off)" },
	{ "ratelimit advert 48.0", "Err - hours must be 0..720 (0=off)" },
	{ "ratelimit advert 1e2", "Err - hours must be 0..720 (0=off)" },
	{ "get +1", "Err - rule index required" },
	{ "get 01", "drop prob=5 hits=0 air=0s" },
	{ "get 00", "drop prob=5 hits=0 air=0s" },
	{ "get 1 ", "drop prob=5 hits=0 air=0s" },
	{ "get \"1\"", "drop prob=5 hits=0 air=0s" },
	{ "get 0x1", "Err - no such rule" },
	{ "get \" 1\"", "Err - rule index required" },
	{ "get 1.0", "Err - no such rule" },
};

static const char *const EDITS_REGIONS[] = { "Region-Number-One-Is-Long", "Foo" };
static const Step EDITS[] = {
	{ "@flush", "save=1" },
	{ "", "on; rules 0/32; chans 1/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0" },
	{ "@flush", "save=0" },
	{ "list", "no rules" },
	{ "@flush", "save=0" },
	{ "stats", "lim:0 abort:0 air:0s:0%; hits:" },
	{ "@flush", "save=0" },
	{ "chan", "0:Public:11" },
	{ "@flush", "save=0" },
	{ "ratelimit", "ratelimit advert 0h; cache 0" },
	{ "@flush", "save=0" },
	{ "get 0", "Err - no such rule" },
	{ "@flush", "save=0" },
	{ "frobnicate", "Err - usage: on|off|add|insert|replace|list|get|enable|disable|move|del|clear|chan|ratelimit|stats|deadpair|spam" },
	{ "@flush", "save=0" },
	{ "add x", "Err - expected key=value, got 'x'" },
	{ "@flush", "save=1" },
	{ "on", "OK - filter on" },
	{ "@flush", "save=0" },
	{ "off", "OK - filter off" },
	{ "@flush", "save=1" },
	{ "off", "OK - filter off" },
	{ "@flush", "save=0" },
	{ "on", "OK - filter on" },
	{ "@flush", "save=1" },
	{ "on junk", "Err - usage: on" },
	{ "@flush", "save=0" },
	{ "ratelimit advert 0", "OK - advert ratelimit 0h" },
	{ "@flush", "save=1" },
	{ "ratelimit advert 0", "OK - advert ratelimit 0h" },
	{ "@flush", "save=1" },
	{ "ratelimit advert 48", "OK - advert ratelimit 48h" },
	{ "@flush", "save=1" },
	{ "ratelimit clear", "OK - advert cache cleared" },
	{ "@flush", "save=0" },
	{ "stats reset", "OK - filter stats reset" },
	{ "@flush", "save=0" },
	{ "add type=advert", "OK - rule 0 added" },
	{ "@flush", "save=1" },
	{ "enable 0", "OK - rule 0 enabled" },
	{ "@flush", "save=1" },
	{ "enable all", "OK - all rules enabled" },
	{ "@flush", "save=1" },
	{ "enable all", "OK - all rules enabled" },
	{ "@flush", "save=1" },
	{ "disable 0", "OK - rule 0 disabled" },
	{ "@flush", "save=1" },
	{ "disable 0", "OK - rule 0 disabled" },
	{ "@flush", "save=1" },
	{ "enable 0 junk", "Err - usage: enable <idx>|all, disable <idx>" },
	{ "@flush", "save=0" },
	{ "enable all junk", "Err - usage: enable <idx>|all, disable <idx>" },
	{ "@flush", "save=0" },
	{ "disable all", "Err - usage: enable <idx>|all, disable <idx>" },
	{ "@flush", "save=0" },
	{ "move 0 0", "Err - move: source and target are the same rule" },
	{ "@flush", "save=0" },
	{ "add type=txt", "OK - rule 1 added" },
	{ "@flush", "save=1" },
	{ "move 0 1", "OK - rule 0 moved to 1" },
	{ "@flush", "save=1" },
	{ "move 1 0", "OK - rule 1 moved to 0" },
	{ "@flush", "save=1" },
	{ "del 5", "Err - no such rule" },
	{ "@flush", "save=0" },
	{ "del 1", "OK - rule 1 deleted" },
	{ "@flush", "save=1" },
	{ "chan add #a", "OK - chan #a h=25 (derived)" },
	{ "@flush", "save=1" },
	{ "chan add #a", "Err - channel exists" },
	{ "@flush", "save=0" },
	{ "chan add x 00", "Err - psk must be 32 or 64 hex chars" },
	{ "@flush", "save=0" },
	{ "chan del nosuch", "Err - unknown channel" },
	{ "@flush", "save=0" },
	{ "chan del #a", "OK - chan #a deleted" },
	{ "@flush", "save=1" },
	{ "@cfg",
	  "070101010030000001100000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "0000009d9b5075626c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd720000000000000000000000"
	  "00000000001011"
	},
	{ "add chan=#auto type=bogus", "Err - unknown type 'bogus'" },
	{ "@flush", "save=1" },
	{ "@cfg",
	  "070101010030000001100000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "0000009d9b5075626c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd720000000000000000000000"
	  "00000000001011"
	},
	{ "add chan=Public", "OK - rule 1 added" },
	{ "@flush", "save=1" },
	{ "add type=wat", "Err - unknown type 'wat'" },
	{ "@flush", "save=1" },
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "@flush", "save=1" },
	{ "@cfg",
	  "070100010030005075626c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd72000000000000000000"
	  "000000000000001011"
	},
	{ "clear", "OK - rules cleared (chans kept)" },
	{ "@flush", "save=1" },
	{ "@cfg",
	  "070100010030005075626c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd72000000000000000000"
	  "000000000000001011"
	},
	{ "add sender=abcdefghij sender=xy text=0123456789abcdef text=ab region=Region-Number-One-Is-Long region=Foo prob=50", "OK - rule 0 added" },
	{ "@flush", "save=1" },
	{ "@cfg",
	  "070101010030000101000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000007879006465666768696a00000000000000000000000000000000000000000000616200"
	  "333435363738396162636465660000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000466f6f006f6e2d4e756d6265722d4f6e652d49732d4c6f6e6700000000000000320000"
	  "0000001e795075626c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd720000000000000000000000"
	  "00000000001011"
	},
	{ "add path=^11223344>55667788$ path=^11$ hops=[1,2] hops=3 type=advert,txt type=data chanhash=12 chanhash=34", "OK - rule 1 added" },
	{ "@flush", "save=1" },
	{ "@cfg",
	  "070102010030000101000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000007879006465666768696a00000000000000000000000000000000000000000000616200"
	  "333435363738396162636465660000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000466f6f006f6e2d4e756d6265722d4f6e652d49732d4c6f6e6700000000000000320000"
	  "0000001e7901014000030003000300000000000000000000000000110000000000000000000000000000000100000001"
	  "030000000000000000340200000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "0008355075626c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd7200000000000000000000000000"
	  "0000001011"
	},
	{ "add chan=#a,#b,#c chan=#c snr=(-1.25,2] snr=7.5 action=forward action=drop throttle=9 throttle=600", "OK - rule 2 added" },
	{ "@flush", "save=1" },
	{ "@cfg",
	  "070103040030000101000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000007879006465666768696a00000000000000000000000000000000000000000000616200"
	  "333435363738396162636465660000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000466f6f006f6e2d4e756d6265722d4f6e652d49732d4c6f6e6700000000000000320000"
	  "0000001e7901014000030003000300000000000000000000000000110000000000000000000000000000000100000001"
	  "030000000000000000340200000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000835010100000000000000000000000000001e001e0003000000000000000000000000000000000000000000000000"
	  "000000080000000001000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000005802000013"
	  "b05075626c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd72000000000000000000000000000000"
	  "00101123610000000000000000000000000000302d59c4f9e75750166105ea1d8b367300000000000000000000000000"
	  "000000102523620000000000000000000000000000dd883973c3c017ed51c9e10fba7bca0b0000000000000000000000"
	  "000000000010f3236300000000000000000000000000003732c64f873466d50e0badb3f8d79faf000000000000000000"
	  "0000000000000010ed"
	},
	{ "chan del #a", "OK - chan #a deleted" },
	{ "@flush", "save=1" },
	{ "@cfg",
	  "070103030030000101000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000007879006465666768696a00000000000000000000000000000000000000000000616200"
	  "333435363738396162636465660000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000466f6f006f6e2d4e756d6265722d4f6e652d49732d4c6f6e6700000000000000320000"
	  "0000001e7901014000030003000300000000000000000000000000110000000000000000000000000000000100000001"
	  "030000000000000000340200000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000835010100000000000000000000000000001e001e0003000000000000000000000000000000000000000000000000"
	  "000000040000000001000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000058020000ae"
	  "ae5075626c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd72000000000000000000000000000000"
	  "00101123620000000000000000000000000000dd883973c3c017ed51c9e10fba7bca0b00000000000000000000000000"
	  "00000010f3236300000000000000000000000000003732c64f873466d50e0badb3f8d79faf0000000000000000000000"
	  "000000000010ed"
	},
	{ "add hsize=1,2 hsize=4 route=flood route=direct len=(*,5) len=[6,*]", "OK - rule 3 added" },
	{ "@flush", "save=1" },
	{ "@cfg",
	  "070104030030000101000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000007879006465666768696a00000000000000000000000000000000000000000000616200"
	  "333435363738396162636465660000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000466f6f006f6e2d4e756d6265722d4f6e652d49732d4c6f6e6700000000000000320000"
	  "0000001e7901014000030003000300000000000000000000000000110000000000000000000000000000000100000001"
	  "030000000000000000340200000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000835010100000000000000000000000000001e001e0003000000000000000000000000000000000000000000000000"
	  "000000040000000001000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000058020000ae"
	  "ae01010002000000000000060000000b0000000000000000000000000000000000000000000000000000000000080000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000998550"
	  "75626c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd720000000000000000000000000000000010"
	  "1123620000000000000000000000000000dd883973c3c017ed51c9e10fba7bca0b000000000000000000000000000000"
	  "0010f3236300000000000000000000000000003732c64f873466d50e0badb3f8d79faf00000000000000000000000000"
	  "00000010ed"
	},
	{ "add sender=\"long pattern 123\" sender=x text=\"0123 456 789 abcde\" text=\"a b\"", "OK - rule 4 added" },
	{ "@flush", "save=1" },
	{ "@cfg",
	  "070105030030000101000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000007879006465666768696a00000000000000000000000000000000000000000000616200"
	  "333435363738396162636465660000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000466f6f006f6e2d4e756d6265722d4f6e652d49732d4c6f6e6700000000000000320000"
	  "0000001e7901014000030003000300000000000000000000000000110000000000000000000000000000000100000001"
	  "030000000000000000340200000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000835010100000000000000000000000000001e001e0003000000000000000000000000000000000000000000000000"
	  "000000040000000001000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000058020000ae"
	  "ae01010002000000000000060000000b0000000000000000000000000000000000000000000000000000000000080000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000998501"
	  "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000078006e67207061747465726e20313233000000000000000000000000000000006120620020343536203738"
	  "392061626364650000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000006fd9507562"
	  "6c6963000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd7200000000000000000000000000000000101123"
	  "620000000000000000000000000000dd883973c3c017ed51c9e10fba7bca0b0000000000000000000000000000000010"
	  "f3236300000000000000000000000000003732c64f873466d50e0badb3f8d79faf000000000000000000000000000000"
	  "0010ed"
	},
	{ "add region=Foo,Region-Number-One-Is-Long region=Foo", "OK - rule 5 added" },
	{ "@flush", "save=1" },
	{ "@cfg",
	  "070106030030000101000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000007879006465666768696a00000000000000000000000000000000000000000000616200"
	  "333435363738396162636465660000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000466f6f006f6e2d4e756d6265722d4f6e652d49732d4c6f6e6700000000000000320000"
	  "0000001e7901014000030003000300000000000000000000000000110000000000000000000000000000000100000001"
	  "030000000000000000340200000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000835010100000000000000000000000000001e001e0003000000000000000000000000000000000000000000000000"
	  "000000040000000001000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000058020000ae"
	  "ae01010002000000000000060000000b0000000000000000000000000000000000000000000000000000000000080000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000998501"
	  "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000078006e67207061747465726e20313233000000000000000000000000000000006120620020343536203738"
	  "392061626364650000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000006fd9010100"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000466f6f00526567696f6e2d4e756d6265722d4f6e652d49732d4c6f6e67000000000000000000d1b75075626c69"
	  "63000000000000000000008b3387e9c5cdea6ac9e5edbaa115cd72000000000000000000000000000000001011236200"
	  "00000000000000000000000000dd883973c3c017ed51c9e10fba7bca0b0000000000000000000000000000000010f323"
	  "6300000000000000000000000000003732c64f873466d50e0badb3f8d79faf0000000000000000000000000000000010"
	  "ed"
	},
	{ "add text=[b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b][b]\\d\\dab text=x", "OK - rule 6 added" },
	{ "@flush", "save=1" },
	{ "@cfg",
	  "070107030030000101000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000007879006465666768696a00000000000000000000000000000000000000000000616200"
	  "333435363738396162636465660000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000466f6f006f6e2d4e756d6265722d4f6e652d49732d4c6f6e6700000000000000320000"
	  "0000001e7901014000030003000300000000000000000000000000110000000000000000000000000000000100000001"
	  "030000000000000000340200000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000835010100000000000000000000000000001e001e0003000000000000000000000000000000000000000000000000"
	  "000000040000000001000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000058020000ae"
	  "ae01010002000000000000060000000b0000000000000000000000000000000000000000000000000000000000080000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000998501"
	  "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000078006e67207061747465726e20313233000000000000000000000000000000006120620020343536203738"
	  "392061626364650000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000006fd9010100"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000466f6f00526567696f6e2d4e756d6265722d4f6e652d49732d4c6f6e67000000000000000000d1b70101000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000000000000000000000000000000000000000000078005d5b625d5b625d5b625d5b625d"
	  "5b625d5b625d5b625d5b625d5b625d5b625d5b625d5b625d5b625d5b625d5b625d5b625d5b625d5b625d5c645c646162"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000d41f5075626c696300"
	  "0000000000000000008b3387e9c5cdea6ac9e5edbaa115cd720000000000000000000000000000000010112362000000"
	  "0000000000000000000000dd883973c3c017ed51c9e10fba7bca0b0000000000000000000000000000000010f3236300"
	  "000000000000000000000000003732c64f873466d50e0badb3f8d79faf0000000000000000000000000000000010ed"
	},
	{ "add hops=0", "OK - rule 7 added" },
	{ "@flush", "save=1" },
	{ "add hops=1", "OK - rule 8 added" },
	{ "@flush", "save=1" },
	{ "add hops=2", "OK - rule 9 added" },
	{ "@flush", "save=1" },
	{ "add hops=3", "OK - rule 10 added" },
	{ "@flush", "save=1" },
	{ "add hops=4", "OK - rule 11 added" },
	{ "@flush", "save=1" },
	{ "add hops=5", "OK - rule 12 added" },
	{ "@flush", "save=1" },
	{ "add hops=6", "OK - rule 13 added" },
	{ "@flush", "save=1" },
	{ "add hops=7", "OK - rule 14 added" },
	{ "@flush", "save=1" },
	{ "add hops=8", "OK - rule 15 added" },
	{ "@flush", "save=1" },
	{ "add hops=9", "OK - rule 16 added" },
	{ "@flush", "save=1" },
	{ "add hops=10", "OK - rule 17 added" },
	{ "@flush", "save=1" },
	{ "add hops=11", "OK - rule 18 added" },
	{ "@flush", "save=1" },
	{ "add hops=12", "OK - rule 19 added" },
	{ "@flush", "save=1" },
	{ "add hops=13", "OK - rule 20 added" },
	{ "@flush", "save=1" },
	{ "add hops=14", "OK - rule 21 added" },
	{ "@flush", "save=1" },
	{ "add hops=15", "OK - rule 22 added" },
	{ "@flush", "save=1" },
	{ "add hops=16", "OK - rule 23 added" },
	{ "@flush", "save=1" },
	{ "add hops=17", "OK - rule 24 added" },
	{ "@flush", "save=1" },
	{ "add hops=18", "OK - rule 25 added" },
	{ "@flush", "save=1" },
	{ "add hops=19", "OK - rule 26 added" },
	{ "@flush", "save=1" },
	{ "add hops=20", "OK - rule 27 added" },
	{ "@flush", "save=1" },
	{ "add hops=21", "OK - rule 28 added" },
	{ "@flush", "save=1" },
	{ "add hops=22", "OK - rule 29 added" },
	{ "@flush", "save=1" },
	{ "add hops=23", "OK - rule 30 added" },
	{ "@flush", "save=1" },
	{ "add hops=24", "OK - rule 31 added" },
	{ "@flush", "save=1" },
	{ "add hops=25", "Err - rule list full" },
	{ "@flush", "save=0" },
	{ "add type=advert", "Err - rule list full" },
	{ "@flush", "save=0" },
	{ "add bogus", "Err - rule list full" },
	{ "@flush", "save=0" },
	{ "@cfg",
	  "070120030030000101000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000007879006465666768696a00000000000000000000000000000000000000000000616200"
	  "333435363738396162636465660000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000466f6f006f6e2d4e756d6265722d4f6e652d49732d4c6f6e6700000000000000320000"
	  "0000001e7901014000030003000300000000000000000000000000110000000000000000000000000000000100000001"
	  "030000000000000000340200000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000835010100000000000000000000000000001e001e0003000000000000000000000000000000000000000000000000"
	  "000000040000000001000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "0000000000000000000000000000000000000000000000000000000000000000000000000000000000000058020000ae"
	  "ae01010002000000000000060000000b0000000000000000000000000000000000000000000000000000000000080000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000998501"
	  "010000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000078006e67207061747465726e20313233000000000000000000000000000000006120620020343536203738"
	  "392061626364650000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000006fd9010100"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000466f6f00526567696f6e2d4e756d6265722d4f6e652d49732d4c6f6e67000000000000000000d1b70101000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000000000000000000000000000000000000000000078005d5b625d5b625d5b625d5b625d"
	  "5b625d5b625d5b625d5b625d5b625d5b625d5b625d5b625d5b625d5b625d5b625d5b625d5b625d5b625d5c645c646162"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000d41f01010000000000"
	  "000300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000004b53010100000100010003"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000000000000000000000000000000000000000000000004aec0101000002000200030000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000683d01010000030003000300000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000006982010100000400040003000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000000000000000000000000000000000000d8f0101000005000500030000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "0000000000000000000000000000000000000000000000000000000c3001010000060006000300000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000002ee1010100000700070003000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000000000000000000000002f5e0101000008000800030000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000e6fb01010000090009000300000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000000000000000e744010100000a000a0003000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "0000000000000000000000000000000000c595010100000b000b00030000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000c42a010100000c000c000300000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000a027010100000d000d0003000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "0000000000000000000000a198010100000e000e00030000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "0000000000000000008349010100000f000f000300000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "0000000000000082f6010100001000100003000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000030120101000011001100030000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000031ad01010000120012000300000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "00137c010100001300130003000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000012"
	  "c30101000014001400030000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000076ce01"
	  "010000150015000300000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000007771010100"
	  "001600160003000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000055a00101000017"
	  "001700030000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000541f01010000180018"
	  "000300000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
	  "000000000000000000000000000000000000000000000000000000000000000000000000009dba5075626c6963000000"
	  "000000000000008b3387e9c5cdea6ac9e5edbaa115cd7200000000000000000000000000000000101123620000000000"
	  "000000000000000000dd883973c3c017ed51c9e10fba7bca0b0000000000000000000000000000000010f32363000000"
	  "00000000000000000000003732c64f873466d50e0badb3f8d79faf0000000000000000000000000000000010ed"
	},
};

/* The reference's parseIntRange() (CliUtil.h). */
bool refParseIntRange(const char *tok, long lo, long hi, long *out)
{
	if (tok == NULL || tok[0] == 0) return false;
	errno = 0;
	char *end;
	const long v = strtol(tok, &end, 10);
	if (end == tok || *end != 0 || errno == ERANGE || v < lo || v > hi) return false;
	*out = v;
	return true;
}

/* The reference's snr endpoint parse (PacketFilter.cpp parseIvNum), on the inputs whose result it
 * defines on every platform. 0: accepted as *q; -1: refused; 1: NaN, infinite or |dB * 4| >= 2^31, where
 * the reference's lroundf()/int32 conversion is platform-specific. */
int refSnr(const char *s, int32_t *q)
{
	char *end;
	const float f = strtof(s, &end);
	if (end == s || *end != 0) return -1;
	const float x = f * 4.0f;
	if (!isfinite(x) || fabsf(x) >= 2147483648.0f) return 1;
	const int32_t v = (int32_t)lroundf(x);
	if (v < -32768 || v > 32767) return -1;
	*q = v;
	return 0;
}

/* Every string of up to `maxlen` bytes over `alphabet`. */
std::vector<std::string> allStrings(const std::string &alphabet, size_t maxlen)
{
	std::vector<std::string> out{ "" };
	size_t from = 0;
	for (size_t len = 1; len <= maxlen; len++) {
		const size_t to = out.size();
		for (size_t i = from; i < to; i++) {
			for (char c : alphabet) out.push_back(out[i] + c);
		}
		from = to;
	}
	return out;
}

std::string fmt(const char *f, double v)
{
	char b[64];
	snprintf(b, sizeof(b), f, v);
	return b;
}

}

TEST(cliDocCommands, "FILT-CLI-040", "FILTER.md: every command of the command reference and every example, with the reference's replies")
{
	SESSION(DOC);
}

TEST(cliEveryReply, "FILT-CLI-041", "Every reply text the CLI has, errors included, and which error wins when several apply")
{
	SESSION(REPLIES);
}

TEST(cliPagesAndCuts, "FILT-CLI-042", "Listing: channel and rule pages, continuation indexes, field cuts, exact reply bounds")
{
	SESSION(PAGES);
}

TEST(cliLimitsAndNumbers, "FILT-CLI-043", "Limits and number forms: command length, patterns, regions, paths, intervals, SNR rounding")
{
	SESSION(LIMITS);
}

TEST(cliEdits, "FILT-CLI-044", "Edit marks after every command class, and the saved bytes after repeated keys")
{
	SESSION(EDITS);
}

TEST(cliSnrDisplay, "FILT-CLI-045", "SNR endpoints print as the reference's \"%.2f\" of qdb / 4 for every int16 value")
{
	PacketFilter f;
	f.resetFresh();
	MapRegions r;
	CHECK(f.addRule() == 0);
	for (int32_t q = -32768; q <= 32767; q += 2) {
		FilterRule rule = f.rule(0);
		rule.snr.lo = (uint16_t)(int16_t)q;
		rule.snr.hi = (uint16_t)(int16_t)(q + 1);
		rule.snr.flags = FILTER_IV_LO_INC | FILTER_IV_HI_INC;
		CHECK(f.updateRule(0, rule));
		char want[80];
		snprintf(want, sizeof(want), "drop snr=[%.2f,%.2f] hits=0 air=0s", (float)(int16_t)q / 4.0f,
			 (float)(int16_t)(q + 1) / 4.0f);
		expectReply("get 0", run(f, r, "get 0"), want);
	}
}

TEST(cliIntegers, "FILT-CLI-046", "Decimal values and rule indexes parse exactly as the reference's strtol() checks")
{
	PacketFilter f;
	f.resetFresh();
	MapRegions r;
	std::vector<std::string> inputs = allStrings(std::string("017+- \t\v\r\x1cx\xa0", 12), 4);
	for (const char *s : { "720", "0720", "+720", "721", "-0", "99999999999999999999", "-99999999999999999999",
			       "4294967296", "4294967297", "2147483648", "-2147483649", "000000000000000000001",
			       "1e2", "\n5", "\f5", "5\n", "65535", "65536", "100", "101" }) {
		inputs.push_back(s);
	}
	for (const std::string &s : inputs) {
		long v = 0;
		std::string want = refParseIntRange(s.c_str(), 0, FILTER_ADVERT_HOURS_MAX, &v) ?
			"OK - advert ratelimit " + std::to_string(v) + "h" : "Err - hours must be 0..720 (0=off)";
		const std::string cmd = "ratelimit advert \"" + s + "\"";
		expectReply(cmd, run(f, r, cmd), want);

		want = refParseIntRange(s.c_str(), 1, 65535, &v) ? "OK - rule 0 added" :
			"Err - throttle must be 1..65535 s (omit for no limit)";
		const std::string add = "add throttle=\"" + s + "\"";
		expectReply(add, run(f, r, add), want);
		if (f.numRules()) CHECK(f.rule(0).throttle == v);
		f.clearRules();
	}

	/* rule indexes: digits only, then strtol(); the reference does not check errno here. 12 rules, or as many
	 * as this build holds. */
	const int n = FILTER_MAX_RULES < 12 ? FILTER_MAX_RULES : 12;
	for (int i = 0; i < n; i++) CHECK(f.addRule() == i);
	for (const std::string &s : inputs) {
		std::string want;
		if (s.empty() || s[0] < '0' || s[0] > '9') {
			want = "Err - rule index required";
		} else {
			char *end;
			const long v = strtol(s.c_str(), &end, 10);
			want = (*end != 0 || v < 0 || v >= n) ? "Err - no such rule" : "OK - rule " + std::to_string(v) + " enabled";
		}
		const std::string cmd = "enable \"" + s + "\"";
		expectReply(cmd, run(f, r, cmd), want);
	}
}

TEST(cliSnrParse, "FILT-CLI-047", "snr= endpoints: every finite input the reference defines gives its quarter-dB value or refusal")
{
	PacketFilter f;
	f.resetFresh();
	MapRegions r;
	std::vector<std::string> inputs;
	for (int32_t q = -32768; q <= 32767; q++) {
		inputs.push_back(fmt("%.2f", q / 4.0));
		if (q % 7 == 0) inputs.push_back(fmt("%g", q / 4.0));
		if (q % 11 == 0) inputs.push_back(fmt("%.3e", q / 4.0));
		if (q % 13 == 0) inputs.push_back(fmt("%a", q / 4.0));
	}
	/* the rounding edges: a value half a step from a quarter, and the floats either side of it */
	for (int32_t k = -32775; k <= 32775; k += (k > -40 && k < 40) ? 1 : 97) {
		const float edge = ((float)k + 0.5f) / 4.0f;
		for (float v : { edge, nextafterf(edge, -INFINITY), nextafterf(edge, INFINITY) }) {
			inputs.push_back(fmt("%.9g", v));
			inputs.push_back(fmt("%.12f", v));
		}
	}
	for (const char *s : { "0", "-0", "+0", ".5", "-.25", "5.", "1e1", "2.5E-1", "-2.5e+0", "1e-50", "0x1p-2",
			       "-0x1.8p1", "0X1P3", " 5", "\t-3", "1e", "1e+", "--1", "+-1", "1.2.3", "abc", "0x", "0xg",
			       "1d", "1f", "1.0L", "8191.875", "-8192.125", "8191.8749999", "-8192.1249999", "1e4",
			       "-1e4", "8.191875e3", "123456.75", "1e5", "0.000000000000000000000000000000000000000000001",
			       "100000000", "-100000000", "536870911.75" }) {
		inputs.push_back(s);
	}
	uint32_t seed = 0x5eed;
	for (int i = 0; i < 20000; i++) {
		const double mant = (double)(nextRandom(seed) % 2000001) / 1000.0 - 1000.0;
		const int ex = (int)(nextRandom(seed) % 9) - 4;
		char b[48];
		snprintf(b, sizeof(b), (nextRandom(seed) & 1) ? "%.*fe%d" : "%.*fE%+d", (int)(nextRandom(seed) % 6), mant, ex);
		inputs.push_back(b);
	}

	size_t checked = 0;
	for (const std::string &s : inputs) {
		int32_t q = 0;
		const int ref = refSnr(s.c_str(), &q);
		if (ref == 1) continue;
		checked++;
		const std::string cmd = "add snr=\"" + s + "\"";
		const std::string got = run(f, r, cmd);
		if (ref < 0) {
			expectReply(cmd, got, "Err - bad snr interval");
			continue;
		}
		expectReply(cmd, got, "OK - rule 0 added");
		CHECK(f.rule(0).snr.lo == (uint16_t)(int16_t)q && f.rule(0).snr.hi == (uint16_t)(int16_t)q);
		CHECK(f.rule(0).snr.flags == (FILTER_IV_LO_INC | FILTER_IV_HI_INC));
		f.clearRules();
	}
	CHECK(checked > 100000);
}

TEST(cliSnrHardening, "FILT-CLI-048", "Deliberate difference: snr= refuses NaN, infinities and |dB * 4| >= 2^31")
{
	/* The reference's (int32_t)lroundf(f * 4) is platform-specific here: on the oracle's host "inf" is
	 * accepted as -0.25 dB, "nan" and "1073741824" as 0 dB; a 32-bit MCU gives other values. */
	PacketFilter f;
	f.resetFresh();
	MapRegions r;
	for (const char *s : { "nan", "NaN", "-nan", "nan(1)", "inf", "-inf", "INF", "infinity", "-Infinity", "1e39",
			       "-1e39", "3.4e38", "1e10", "-1e10", "536870912", "1073741824", "-1073741824",
			       "4294967296", "0x1p30", "-0x1p40", "[nan,1]", "[1,inf]", "(*,inf)", "(-inf,*]",
			       "[0,1073741824]" }) {
		int32_t q;
		if (s[0] != '[' && s[0] != '(') CHECK(refSnr(s, &q) == 1);
		const std::string cmd = std::string("add snr=") + s;
		expectReply(cmd, run(f, r, cmd), "Err - bad snr interval");
	}
	CHECK(f.numRules() == 0);
}

namespace {

/* A random well-formed rule: 1..7 distinct predicates with valid values. */
std::string randomRule(uint32_t &seed)
{
	auto pick = [&](uint32_t n) { return nextRandom(seed) % n; };
	static const char *const types[] = { "advert", "txt", "data", "req", "response", "msg", "ack",
					     "anonreq", "path", "trace", "multipart", "control", "raw" };
	static const char *const chans[] = { "Public", "#a", "#b", "two words", "Big-Key" };
	static const char *const regions[] = { "Foo", "Bar", "#Hash", "Region-Number-One-Is-Long", "unscoped" };
	static const char *const patterns[] = { "^Alice$", "Bot", "^RX in place", "a b", " lead", "trail ",
						"^Alice$|^Bob$", "Alice\\|Bob", "[|]", "\\d+", "a=b", "a,b", "^$",
						"[a-z0-9_]+", "50%", "%s", "\xc3\xa9t\xc3\xa9", ".*", "x?y*z+" };
	auto ep = [&](bool snr) -> std::string {
		if (pick(6) == 0) return "*";
		if (snr) return fmt("%.2f", ((double)(int32_t)pick(65536) - 32768) / 4.0);
		return std::to_string(pick(3) ? pick(300) : pick(32768));
	};
	auto interval = [&](bool snr) -> std::string {
		if (pick(3) == 0) {
			std::string v = ep(snr);
			return v == "*" ? "7" : v;
		}
		return std::string(pick(2) ? "[" : "(") + ep(snr) + "," + ep(snr) + (pick(2) ? "]" : ")");
	};
	auto hex = [&](int bytes) {
		std::string s;
		for (int i = 0; i < bytes; i++) {
			s += "0123456789ABCDEF"[pick(16)];
			s += "0123456789abcdef"[pick(16)];
		}
		return s;
	};
	auto quoted = [](const std::string &key, const std::string &v) {
		return v.find(' ') != std::string::npos ? key + "=\"" + v + "\"" : key + "=" + v;
	};

	std::string out;
	const uint32_t want = 1 + pick(7);
	uint32_t used = 0;
	for (uint32_t n = 0; n < want; n++) {
		const uint32_t k = pick(14);
		if (used & (1u << k)) continue;
		used |= 1u << k;
		std::string tok;
		switch (k) {
		case 0: {
			std::string v;
			for (int i = 0, c = 1 + (int)pick(4); i < c; i++) v += std::string(i ? "," : "") + types[pick(13)];
			tok = "type=" + v;
			break;
		}
		case 1: tok = std::string("route=") + (pick(2) ? "flood" : "direct"); break;
		case 2: tok = "hops=" + interval(false); break;
		case 3: tok = "len=" + interval(false); break;
		case 4: tok = "snr=" + interval(true); break;
		case 5: {
			std::string v = pick(2) ? "^" : "";
			const int entries = 1 + (int)pick(4);
			for (int i = 0; i < entries; i++) v += std::string(i ? ">" : "") + hex(1 + (int)pick(entries == 4 ? 3 : 4));
			if (pick(2)) v += "$";
			tok = "path=" + v;
			break;
		}
		case 6: {
			std::string v;
			for (int s = 1; s <= 4; s++) {
				if (pick(2) || (s == 4 && v.empty())) v += std::string(v.empty() ? "" : ",") + std::to_string(s);
			}
			tok = "hsize=" + v;
			break;
		}
		case 7: {
			std::string v;
			for (int i = 0, c = 1 + (int)pick(3); i < c; i++) v += std::string(i ? "," : "") + chans[pick(5)];
			tok = quoted("chan", v);
			break;
		}
		case 8: tok = "chanhash=" + hex(1); break;
		case 9: {
			std::string v = regions[pick(5)];
			if (pick(2)) v += std::string(",") + regions[pick(5)];
			tok = "region=" + v;
			break;
		}
		case 10: tok = quoted("sender", patterns[pick(19)]); break;
		case 11: tok = quoted("text", patterns[pick(19)]); break;
		case 12: tok = "prob=" + std::to_string(1 + pick(100)); break;
		default: tok = "throttle=" + std::to_string(1 + pick(65535)); break;
		}
		out += " " + tok;
	}
	if (pick(3) == 0) out += pick(2) ? " action=forward" : " action=drop";
	return out;
}

bool sameRecord(const FilterRule &a, const FilterRule &b)
{
	uint8_t ra[FILTER_RULE_RECORD_BYTES];
	uint8_t rb[FILTER_RULE_RECORD_BYTES];
	filterEncodeRule(a, ra);
	filterEncodeRule(b, rb);
	return memcmp(ra, rb, sizeof(ra)) == 0;
}

}

TEST(cliRoundTrip, "FILT-CLI-049", "Round trip: a get body fed back to add (action as action=) gives a byte-identical rule")
{
	/* The reference prints a rule "in filter add syntax" (formatRuleBody), the action as a bare word; its
	 * tests feed the predicates back (QuotedChanNameSurvivesRuleRoundTrip, AddAcceptsAlternationAndGet-
	 * RoundTrips). A body cut with ".." is not a whole rule and is not fed back. */
	static const char *const corpus[] = {
		" type=advert,txt,data,req,response,msg,ack,anonreq,path,trace,multipart,control,raw",
		" route=flood hops=[2,*] len=(10,100] snr=[-3.25,0.5]",
		" hops=(*,*] len=(*,5) snr=(-0.25,-0.75)",
		" snr=[-8192,8191.75] hops=[0,32767]",
		" path=^A1B2>CC$ hsize=1,2,4 chanhash=0f",
		" path=11223344>55667788>99aabbcc>ddeeff00 hsize=3",
		" chan=\"two words,#a,Public\" sender=\"^Test Bot$\" text=\"^RX in place\"",
		" chan=Big-Key,#b region=Foo,#Hash,unscoped",
		" region=Region-Number-One-Is-Long prob=1 throttle=65535",
		" sender=Alice\\|Bob text=^PING$|^PONG$ action=forward",
		" text=[a-z0-9_]+ prob=100 action=drop",
		"",
	};
	MapRegions r;
	r.names = { "Foo", "Bar", "#Hash", "Region-Number-One-Is-Long" };
	if (!fitsCli("Round trip", 2, 1)) return;
	/* the channels the rules name, those this build has room for */
	static const char *const chans[][2] = {
		{ "#a", NULL }, { "#b", NULL }, { "two words", "00112233445566778899aabbccddeeff" },
		{ "Big-Key", "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff" },
	};
	Store store{ { "Public" }, FILTER_MAX_CHANNELS };
	for (const auto &c : chans) {
		if (!store.full()) store.names.push_back(c[0]);
	}
	uint32_t seed = 0xC11;
	size_t round_trips = 0;
	for (size_t i = 0; i < 3000; i++) {
		const std::string preds = i < sizeof(corpus) / sizeof(corpus[0]) ? corpus[i] : randomRule(seed);
		PacketFilter f;
		f.resetFresh();
		for (int k = 0; k < 4; k++) {
			CHECK(f.addChannel(chans[k][0], chans[k][1]) == (k + 1 < FILTER_MAX_CHANNELS ? k + 1 : -1));
		}
		const std::string added = run(f, r, "add" + preds);
		if (i < sizeof(corpus) / sizeof(corpus[0])) {
			/* a corpus rule naming a channel this build has no room for gets the reference's refusal */
			Store s = store;
			size_t at;
			const std::string err = chanValues(s, tokens("add" + preds), &at);
			expectReply("add" + preds, added, err.empty() ? "OK - rule 0 added" : err);
		}
		if (added != "OK - rule 0 added") continue;
		const bool disabled = (i % 4) == 3;
		if (disabled) expectReply("disable 0", run(f, r, "disable 0"), "OK - rule 0 disabled");

		const std::string get = run(f, r, "get 0");
		const size_t tail = get.rfind(" hits=");
		if (tail == std::string::npos) continue;
		std::string body = get.substr(0, tail);
		if (body.size() >= 2 && body.compare(body.size() - 2, 2, "..") == 0) continue;
		const std::string list = run(f, r, "list");
		if (list.compare(list.size() - 2, 2, "..") != 0) expectReply("list", list, "0: " + body);

		if (disabled) {
			CHECK(body.compare(0, 9, "disabled ") == 0);
			body = body.substr(9);
		}
		const size_t sp = body.find(' ');
		const std::string action = body.substr(0, sp);
		const std::string rest = sp == std::string::npos ? "" : body.substr(sp);
		CHECK(action == "drop" || action == "forward");
		const std::string again = "add" + rest + " action=" + action;
		expectReply(again, run(f, r, again), "OK - rule 1 added");
		if (disabled) run(f, r, "disable 1");
		if (!sameRecord(f.rule(0), f.rule(1))) fprintf(stderr, "add%s\nadd%s\n", preds.c_str(), rest.c_str());
		CHECK(sameRecord(f.rule(0), f.rule(1)));
		round_trips++;
	}
	CHECK(round_trips > 2000);
}

TEST(cliRegionResolver, "FILT-CLI-050", "region=: keywords never reach the resolver; each other element is passed as typed, in order")
{
	/* The reference's region= loop (PacketFilter.cpp:1165-1179): "unscoped" and "*" first, then
	 * findByNamePrefix() on the element, then the length check; the first refusal ends the add. */
	PacketFilter f;
	f.resetFresh();
	MapRegions r;
	r.names = { "Foo", "#Bar", "Foobar" };
	expectReply("", run(f, r, "add region=unscoped,*,Foo,#Bar"), "OK - rule 0 added");
	CHECK((r.asked == std::vector<std::string>{ "Foo", "#Bar" }));
	CHECK(strcmp(f.rule(0).regions, "unscoped,unscoped,Foo,#Bar") == 0);
	r.asked.clear();
	if (!fitsCli("region= rule 1", 2, 1)) return;
	expectReply("", run(f, r, "add region=Fo,Bar"), "OK - rule 1 added");
	CHECK((r.asked == std::vector<std::string>{ "Fo", "Bar" }));
	CHECK(strcmp(f.rule(1).regions, "Foobar,#Bar") == 0);
	r.asked.clear();
	/* the refusals need a free slot: a full list refuses an add before region= is read */
	if (!fitsCli("region= refusals and rule 2", 3, 1)) return;
	expectReply("", run(f, r, "add region=Foo,Nope,Bar"), "Err - unknown region 'Nope'");
	CHECK((r.asked == std::vector<std::string>{ "Foo", "Nope" }));
	r.asked.clear();
	expectReply("", run(f, r, "add region=\"Foo,Foo bar\""), "Err - unknown region 'Foo bar'");
	CHECK((r.asked == std::vector<std::string>{ "Foo", "Foo bar" }));
	r.asked.clear();
	expectReply("", run(f, r, "add region=Foobar,Foobar,Foobar,Foobar,Foo"), "OK - rule 2 added");
	CHECK(strcmp(f.rule(2).regions, "Foobar,Foobar,Foobar,Foobar,Foo") == 0);
	r.asked.clear();
	if (!fitsCli("region list too long", 4, 1)) return;
	expectReply("", run(f, r, "add region=Foobar,Foobar,Foobar,Foobar,Foobar"), "Err - region list too long");
	CHECK(r.asked.size() == 5);
	CHECK(f.numRules() == 3);
}
