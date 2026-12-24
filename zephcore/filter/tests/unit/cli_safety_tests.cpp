/*
 * SPDX-License-Identifier: MIT
 * FilterCli: arbitrary input, long lines and the reply bound. Meant to run under ASan + UBSan
 * (run.py --sanitize): commands and replies live in heap blocks of exactly their size, so a read past a
 * command's NUL or a write past the reply's FILTER_CLI_REPLY_MAX bytes is reported.
 */

#include "test.h"

#include <string.h>
#include <string>
#include <vector>

#include "FilterCli.h"
#include "PacketFilter.h"
#include "mem_stream.h"

using namespace filter_test;

namespace {

class Regions : public FilterRegionResolver {
public:
	const char *resolveRegion(const char *typed) override
	{
		static const char *const names[] = { "Foo", "#Bar", "Region-Number-One-Is-Long" };
		const char *partial = NULL;
		if (*typed == '#') typed++;
		for (const char *n : names) {
			const char *name = *n == '#' ? n + 1 : n;
			if (strcmp(typed, name) == 0) return n;
			if (strncmp(typed, name, strlen(typed)) == 0) partial = n;
		}
		return partial;
	}
};

/* Run `cmd` (bytes up to its first NUL) with a reply block of exactly FILTER_CLI_REPLY_MAX bytes. */
std::string runCli(PacketFilter &f, Regions &r, const std::string &cmd)
{
	const size_t len = strnlen(cmd.data(), cmd.size());
	char *c = new char[len + 1];
	memcpy(c, cmd.data(), len);
	c[len] = 0;
	char *reply = new char[FILTER_CLI_REPLY_MAX];
	memset(reply, 0xA5, FILTER_CLI_REPLY_MAX);
	filterCli(f, r, c, reply, 0);
	const void *nul = memchr(reply, 0, FILTER_CLI_REPLY_MAX);
	CHECK(nul != NULL);
	std::string out(reply);
	delete[] reply;
	delete[] c;
	return out;
}

std::string randomCommand(uint32_t &seed)
{
	static const char *const heads[] = { "", "add ", "add type=", "add chan=", "add region=", "add snr=",
					     "add hops=", "add path=", "add sender=", "add text=", "chan add ",
					     "chan del ", "chan list ", "list ", "get ", "enable ", "disable ", "move ",
					     "del ", "ratelimit advert ", "stats ", "clear", "on", "off", "\"" };
	static const char *const pieces[] = { "=", ",", "\"", " ", "*", "[", "]", "(", ")", "^", "$", ">", "#", "|",
					      "\\", "%s", "%n", "0", "1", "31", "32", "-", "+", "x", "Foo", "#a",
					      "Public", "advert", "txt", "drop", "forward", "add", "chan", "\xff", "\x80",
					      "\x01", "\t", "\n", "\x7f", "unscoped", "00112233445566778899aabbccddeeff" };
	std::string s = heads[nextRandom(seed) % (sizeof(heads) / sizeof(heads[0]))];
	const uint32_t n = nextRandom(seed) % 24;
	for (uint32_t i = 0; i < n; i++) {
		const uint32_t k = nextRandom(seed) % 10;
		if (k < 6) {
			s += pieces[nextRandom(seed) % (sizeof(pieces) / sizeof(pieces[0]))];
		} else if (k < 9) {
			s += (char)(1 + nextRandom(seed) % 255);
		} else {
			s += std::string(nextRandom(seed) % 200, (char)('a' + nextRandom(seed) % 26));
		}
	}
	if (nextRandom(seed) % 8 == 0) {
		s.insert(s.begin() + (long)(nextRandom(seed) % (s.size() + 1)), '\0');
		s += "junk after the NUL";
	}
	return s;
}

/* Every stored rule and channel is one the persisted format takes back unchanged. */
void checkStateSaves(const PacketFilter &f)
{
	const std::vector<uint8_t> bytes = saveBytes(f);
	PacketFilter back;
	CHECK(loadBytes(back, bytes) == FilterLoadResult::Loaded);
	CHECK(saveBytes(back) == bytes);
	CHECK(back.numRules() == f.numRules() && back.numChannels() == f.numChannels());
}

}

TEST(cliArbitraryBytes, "FILT-CLI-060", "Arbitrary bytes, NULs inside the buffer: bounded replies, bytes after a NUL ignored, valid state")
{
	PacketFilter f;
	f.resetFresh();
	f.setEnabled(true);   /* as the reference boots: on (a fresh node starts off here, PARITY #13) */
	Regions r;
	uint32_t seed = 0xF00D;
	for (int i = 0; i < 30000; i++) {
		const std::string cmd = randomCommand(seed);
		const size_t len = strnlen(cmd.data(), cmd.size());
		if (len < cmd.size()) {
			/* the same command cut at its NUL gives the same reply and the same state */
			PacketFilter twin = f;
			const std::string a = runCli(f, r, cmd);
			const std::string b = runCli(twin, r, cmd.substr(0, len));
			CHECK(a == b);
			CHECK(saveBytes(f) == saveBytes(twin));
		} else {
			runCli(f, r, cmd);
		}
		if (i % 500 == 0) checkStateSaves(f);
		if (f.numRules() == FILTER_MAX_RULES && nextRandom(seed) % 4 == 0) f.clearRules();
	}
	checkStateSaves(f);
}

TEST(cliLongLines, "FILT-CLI-061", "Long lines: 185 bytes or more are refused whole; quotes are counted over the whole line")
{
	PacketFilter f;
	f.resetFresh();
	f.setEnabled(true);
	Regions r;
	uint32_t seed = 0x10C;
	for (size_t len = 180; len < 4200; len += (len < 200 ? 1 : 37)) {
		std::string cmd = "add text=";
		while (cmd.size() < len) cmd += (char)(1 + nextRandom(seed) % 255);
		size_t quotes = 0;
		for (char c : cmd) quotes += c == '"';
		f.markSaved();
		const std::vector<uint8_t> before = saveBytes(f);
		const std::string reply = runCli(f, r, cmd);
		const size_t real = strnlen(cmd.data(), cmd.size());
		if (real < 185) continue;
		size_t real_quotes = 0;
		for (size_t i = 0; i < real; i++) real_quotes += cmd[i] == '"';
		CHECK(reply == (real_quotes % 2 ? "Err - unbalanced quotes" : "Err - command too long"));
		CHECK(saveBytes(f) == before);
		CHECK(!f.isDirty());
	}
	CHECK(runCli(f, r, "list" + std::string(179, ' ') + "0") == "no rules");
	CHECK(runCli(f, r, "list" + std::string(180, ' ') + "0") == "Err - command too long");
	CHECK(runCli(f, r, "\"" + std::string(3000, 'x')) == "Err - unbalanced quotes");
}

TEST(cliReplyBound, "FILT-CLI-063", "A reply ends within 157 bytes, NUL included: guard bytes after a 157-byte buffer stay untouched")
{
	/* a full rule list and channel store, a rule with every predicate: the longest replies there are */
	PacketFilter full;
	full.resetFresh();
	full.setEnabled(true);
	Regions r;
	runCli(full, r, "add type=txt route=flood hops=1 len=1 snr=0 path=^10$ hsize=1 chan=Public chanhash=AA "
			"region=Foo sender=\"^X\" text=\"^y\" prob=50 throttle=65535");
	for (int i = 1; i < FILTER_MAX_RULES; i++) {
		runCli(full, r, "add sender=aaaaaaaaaaaaaaaaaaa" + std::to_string(i) + " text=bbbbbbbbbbbbbbbbbbbb");
	}
	for (int i = 1; i < FILTER_MAX_CHANNELS; i++) {
		runCli(full, r, "chan add longchannel" + std::to_string(i) + " 00112233445566778899aabbccddeeff");
	}
	CHECK(full.numRules() == FILTER_MAX_RULES && full.numChannels() == FILTER_MAX_CHANNELS);

	const std::string cmds[] = {
		"", "list", "list 1", "list 30", "get 0", "get 5", "chan", "chan list 9", "stats", "bogus", "ratelimit",
		"chan add", "add " + std::string(150, 'k'), "add " + std::string(150, 'k') + "=v", "del 3",
		"chan del longchannel4", "disable 0", "move 0 31", "ratelimit advert 720", "chan list 31 x",
		"add chan=#" + std::string(100, 'z'),
	};
	uint32_t seed = 0xB0D;
	for (int i = 0; i < 4000; i++) {
		const size_t nc = sizeof(cmds) / sizeof(cmds[0]);
		PacketFilter f = full;
		const std::string cmd = (size_t)i < nc ? cmds[i] : (i % 2 ? randomCommand(seed) :
			std::string(i % 4 ? "list " : "stats") + (i % 4 ? std::to_string(nextRandom(seed) % 32) : ""));
		char buf[FILTER_CLI_REPLY_MAX + 64];
		memset(buf, 0x5A, sizeof(buf));
		const std::string c = cmd.substr(0, strnlen(cmd.data(), cmd.size()));
		filterCli(f, r, c.c_str(), buf, 0);
		CHECK(memchr(buf, 0, FILTER_CLI_REPLY_MAX) != NULL);
		for (size_t k = FILTER_CLI_REPLY_MAX; k < sizeof(buf); k++) CHECK((uint8_t)buf[k] == 0x5A);
	}
}
