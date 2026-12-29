/*
 * SPDX-License-Identifier: MIT
 * Recorded sessions (differential/sessions/): each command replayed in-process against ZephCore's filter on
 * ZephCore's mesh core, attached as the repeater attaches it (differential/native_driver.h). Every response
 * must equal the one the oracle (the reference at the pinned commit) recorded, compared as PROTOCOL.md
 * section 8 says, or the session's '!' line where a documented difference applies (format: sessions.py).
 * Region names resolve by RuleRegionTable, which native_main.cpp checks against the real RegionMap.
 *
 * A session is a recording of the reference built with the capacities its "#! capacity" line names. It is
 * replayed only by a build with the same capacities; any other build checks that the file parses and that
 * the capacities differ, and says on stderr that replay does not apply.
 */

#include "test.h"

#include "tests/differential/native_driver.h"
#include "tests/differential/native_identity.h"

#include <algorithm>
#include <filesystem>
#include <fstream>
#include <memory>
#include <stdio.h>
#include <regex>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

/* capacity.py's five numbers. */
struct Capacity {
	int rules, channels, bucket, pairs, spam;

	bool operator==(const Capacity &o) const
	{
		return rules == o.rules && channels == o.channels && bucket == o.bucket && pairs == o.pairs &&
		       spam == o.spam;
	}
	std::string text() const
	{
		return std::to_string(rules) + "/" + std::to_string(channels) + "/" + std::to_string(bucket) + "/" +
		       std::to_string(pairs) + "/" + std::to_string(spam);
	}
};

#ifndef FILTER_TEST_SMALL_CAPACITY
#error "configure with run.py: it passes the small preset of capacity.py"
#endif

const Capacity BUILD = { FILTER_MAX_RULES, FILTER_MAX_CHANNELS, FILTER_ADVERT_BUCKET_BYTES, FILTER_DEADPAIR_SLOTS,
			 FILTER_SPAM };
const Capacity DEFAULT_CAPACITY = { 32, 32, 512, 128, 1 };
const Capacity SMALL_CAPACITY = { FILTER_TEST_SMALL_CAPACITY };

struct Step {
	int line = 0;
	std::string cmd;
	bool has_ref = false;
	std::string ref;
	bool has_expect = false;
	std::string tag;
	std::string expect;
};

std::string sessionsDir()
{
	const std::filesystem::path here = std::filesystem::path(__FILE__).parent_path();
	const std::filesystem::path dir = here / ".." / "differential" / "sessions";
	if (std::filesystem::is_directory(dir)) return dir.lexically_normal().string();
	return "zephcore/filter/tests/differential/sessions";
}

struct Session {
	Capacity capacity = { 0, 0, 0, 0, 0 };
	std::vector<Step> steps;
};

Session parseSession(const std::string &where, const std::string &text)
{
	static const std::regex tag_re("^(PARITY#[0-9]+|CORE#[0-9]+)$");
	static const std::regex cap_re("^#! capacity ([0-9]+) ([0-9]+) ([0-9]+) ([0-9]+) ([01])$");
	Session session;
	std::vector<Step> &steps = session.steps;
	size_t pos = 0;
	int n = 0;
	while (pos < text.size()) {
		size_t end = text.find('\n', pos);
		if (end == std::string::npos) end = text.size();
		const std::string line = text.substr(pos, end - pos);
		pos = end + 1;
		n++;
		const std::string at = where + ":" + std::to_string(n) + ": ";
		std::smatch m;
		if (line.compare(0, 11, "#! capacity") == 0) {
			if (session.capacity.rules != 0 || !std::regex_match(line, m, cap_re)) {
				throw std::runtime_error(at + "bad or second capacity line");
			}
			session.capacity = { std::stoi(m[1]), std::stoi(m[2]), std::stoi(m[3]), std::stoi(m[4]),
					     std::stoi(m[5]) };
			continue;
		}
		if (line.empty() || line[0] == '#') continue;
		if (line.compare(0, 2, "> ") == 0) {
			Step s;
			s.line = n;
			s.cmd = line.substr(2);
			steps.push_back(s);
		} else if (line.compare(0, 2, "< ") == 0) {
			if (steps.empty() || steps.back().has_ref) throw std::runtime_error(at + "stray '<' line");
			steps.back().has_ref = true;
			steps.back().ref = line.substr(2);
		} else if (line.compare(0, 2, "! ") == 0) {
			const size_t sp = line.find(' ', 2);
			const std::string tag = line.substr(2, sp == std::string::npos ? std::string::npos : sp - 2);
			if (steps.empty() || steps.back().has_expect) throw std::runtime_error(at + "stray '!' line");
			if (!std::regex_match(tag, tag_re)) throw std::runtime_error(at + "'!' needs a PARITY#n or CORE#n tag");
			steps.back().has_expect = true;
			steps.back().tag = tag;
			steps.back().expect = sp == std::string::npos ? "" : line.substr(sp + 1);
		} else {
			throw std::runtime_error(at + "unrecognised line");
		}
	}
	for (const Step &s : steps) {
		if (!s.has_ref) throw std::runtime_error(where + ":" + std::to_string(s.line) + ": command without '<'");
	}
	if (session.capacity.rules == 0) throw std::runtime_error(where + ": no '#! capacity R C B P S' line");
	return session;
}

std::string field(const std::string &s, const std::string &key)
{
	const size_t at = s.find(key);
	return at == std::string::npos ? "" : s.substr(at + key.size());
}

/* PROTOCOL.md section 8 for a recorded response. */
bool sectionEight(const std::string &cmd, const std::string &want, const std::string &ours)
{
	const std::string verb = cmd.substr(0, cmd.find(' '));
	if (want.compare(0, 3, "err") == 0) return ours.compare(0, 3, "err") == 0;
	if (verb == "version") return ours.compare(0, 3, "ok ") == 0 && field(want, "cfgver=") == field(ours, "cfgver=");
	if (verb == "fs") return true;
	return want == ours;
}

/* Replays the steps; returns "" or what went wrong at the first divergence. */
std::string replaySteps(const std::string &where, const std::vector<Step> &steps)
{
	native::RuleRegionTable regions;
	std::unique_ptr<native::NativeDriver> driver(new native::NativeDriver(regions));
	for (const Step &s : steps) {
		const std::string ours = driver->handle(s.cmd);
		const bool ok = s.has_expect ? ours == s.expect : sectionEight(s.cmd, s.ref, ours);
		if (!ok) {
			return where + ":" + std::to_string(s.line) + ": `" + s.cmd.substr(0, 160) + "`\n  want " +
			       (s.has_expect ? "! " + s.tag + " " + s.expect : "< " + s.ref) + "\n  ours " + ours;
		}
	}
	return "";
}

std::string readFile(const std::string &path)
{
	std::ifstream in(path, std::ios::binary);
	if (!in) throw std::runtime_error("cannot read " + path);
	return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

/* Replay one file recorded at `want` (the capacity its directory holds), or, at another build capacity, say
 * why it cannot be replayed. */
void replayFile(const std::string &path, const Capacity &want)
{
	const Session s = parseSession(path, readFile(path));
	CHECK(s.capacity == want);
	CHECK(!s.steps.empty());
	if (!(s.capacity == BUILD)) {
		fprintf(stderr, "note: %s records the reference at capacity %s; this build holds %s, so replay does not "
			"apply (checked that its %zu commands parse)\n", path.c_str(), s.capacity.text().c_str(),
			BUILD.text().c_str(), s.steps.size());
		return;
	}
	const std::string why = replaySteps(path, s.steps);
	if (!why.empty()) throw std::runtime_error(why);
}

void replay(const std::string &name)
{
	replayFile(sessionsDir() + "/" + name + ".session", DEFAULT_CAPACITY);
}

/* Every .session file in a directory, sorted. */
std::vector<std::string> sessionFiles(const std::string &dir)
{
	std::vector<std::string> files;
	for (const auto &e : std::filesystem::directory_iterator(dir)) {
		if (e.path().extension() == ".session") files.push_back(e.path().string());
	}
	std::sort(files.begin(), files.end());
	return files;
}

/* The curated sessions, each replayed by its own case below. */
const char *const CURATED[] = {
	"01-status-and-usage", "02-add-conditions", "03-matching-packets", "04-content-rules",
	"05-shadow-mode-airtime", "06-advert-limiter", "07-throttle-prob", "08-channels",
	"09-list-pagination", "10-persistence", "11-damaged-files", "12-deliberate-differences",
	"13-core-path", "14-default-off", "15-src-rssi", "16-insert-replace",
	"17-dead-pairs", "18-dead-pair-clock", "19-spam", "20-rules-switch",
	"21-filter-off",
};

}

TEST(vectors_status_usage, "FILT-VECTORS-001", "Recorded session: status line, on/off, usage and protocol framing")
{
	replay(CURATED[0]);
}

TEST(vectors_add_conditions, "FILT-VECTORS-002", "Recorded session: every filter add condition, accepted and refused, as list/get print it")
{
	replay(CURATED[1]);
}

TEST(vectors_matching_packets, "FILT-VECTORS-003", "Recorded session: packet-level conditions on matching and non-matching packets")
{
	replay(CURATED[2]);
}

TEST(vectors_content_rules, "FILT-VECTORS-004", "Recorded session: chan=, sender= and text= on really encrypted group traffic")
{
	replay(CURATED[3]);
}

TEST(vectors_shadow_airtime, "FILT-VECTORS-005", "Recorded session: shadow mode, hit counters and airtime figures")
{
	replay(CURATED[4]);
}

TEST(vectors_advert_limiter, "FILT-VECTORS-006", "Recorded session: the advert limiter across its window and the stock checks")
{
	replay(CURATED[5]);
}

TEST(vectors_throttle_prob, "FILT-VECTORS-007", "Recorded session: throttle= boundaries and prob= rolls")
{
	replay(CURATED[6]);
}

TEST(vectors_channels, "FILT-VECTORS-008", "Recorded session: channel store, shared tags, the 4-key limit, deletion and paging")
{
	replay(CURATED[7]);
}

TEST(vectors_list_pagination, "FILT-VECTORS-009", "Recorded session: filter list pages and cut rule lines")
{
	replay(CURATED[8]);
}

TEST(vectors_persistence, "FILT-VECTORS-010", "Recorded session: lazy save, reboots, first boot, wipe and cfg rm")
{
	replay(CURATED[9]);
}

TEST(vectors_damaged_files, "FILT-VECTORS-011", "Recorded session: loading damaged and hand-made config files")
{
	replay(CURATED[10]);
}

TEST(vectors_deliberate_differences, "FILT-VECTORS-012", "Recorded session: each documented difference, with the reference's and ours' answers")
{
	replay(CURATED[11]);
}

TEST(vectors_core_path, "FILT-VECTORS-013", "Recorded session: what the mesh core lets reach the filter")
{
	replay(CURATED[12]);
}

TEST(vectors_default_off, "FILT-VECTORS-018", "Recorded session: the filter off with no usable config file, filter on saved, and nothing done until then, against the reference's on (PARITY #13)")
{
	replay(CURATED[13]);
}

TEST(vectors_src_rssi, "FILT-VECTORS-019", "Recorded session: src= and rssi=, on each packet's own reading, and kept over a restart")
{
	replay(CURATED[14]);
}

TEST(vectors_insert_replace, "FILT-VECTORS-020", "Recorded session: insert and replace, their bounds, and the counters of the rules around them")
{
	replay(CURATED[15]);
}

TEST(vectors_dead_pairs, "FILT-VECTORS-021", "Recorded session: dead pairs are refused, probed once an hour, and revived by an answer")
{
	replay(CURATED[16]);
}

TEST(vectors_dead_pair_clock, "FILT-VECTORS-022", "Recorded session: a dead pair is forgotten on the hour after seven days, idle or busy, and over a restart")
{
	replay(CURATED[17]);
}

TEST(vectors_spam, "FILT-VECTORS-023", "Recorded session: what reaches the spam scorer, and what its verdict does")
{
	replay(CURATED[18]);
}

TEST(vectors_rules_switch, "FILT-VECTORS-024", "Recorded session: filter off and enable all switch the whole filter, against the reference's switch for its rules alone (PARITY #30), and the scorer starts afresh (PARITY #27)")
{
	replay(CURATED[19]);
}

TEST(vectors_filter_off, "FILT-VECTORS-025", "Recorded session: filter off stops the rules and every part, off for days and over a restart, and what is left when it is on again")
{
	replay(CURATED[20]);
}

TEST(vectors_found_sessions, "FILT-VECTORS-014", "Every fuzz-found session in sessions/found/ replays")
{
	const std::vector<std::string> files = sessionFiles(sessionsDir() + "/found");
	CHECK(!files.empty());
	for (const std::string &f : files) replayFile(f, DEFAULT_CAPACITY);
}

TEST(vectors_all_listed, "FILT-VECTORS-015", "Every curated session file is replayed by one of the cases above")
{
	std::vector<std::string> files;
	for (const auto &e : std::filesystem::directory_iterator(sessionsDir())) {
		if (e.path().extension() == ".session") files.push_back(e.path().stem().string());
	}
	std::sort(files.begin(), files.end());
	std::vector<std::string> listed(std::begin(CURATED), std::end(CURATED));
	std::sort(listed.begin(), listed.end());
	CHECK(files == listed);
}

TEST(vectors_replayer_rejects, "FILT-VECTORS-016", "The replayer fails on a wrong recorded response, a wrong '!' line and a bad file")
{
	/* section 8: an err response compares the token; anything else exactly. The replies used here are the
	 * same at every capacity. */
	const std::string cap = "#! capacity 2 2 16 16 1\n";
	CHECK(replaySteps("t", parseSession("t", cap + "> bogus\n< err anything\n> cli on\n< ok OK - filter on\n").steps)
		      .empty());
	CHECK(!replaySteps("t", parseSession("t", cap + "> cli on\n< ok OK - filter off\n").steps).empty());
	CHECK(!replaySteps("t", parseSession("t", cap + "> cli on\n< err x\n").steps).empty());
	CHECK(replaySteps("t", parseSession("t", cap + "> version\n< ok pin=x cfgver=7\n").steps).empty());
	CHECK(!replaySteps("t", parseSession("t", cap + "> version\n< ok pin=x cfgver=6\n").steps).empty());
	/* a '!' line is compared exactly, and replaces the recorded response */
	CHECK(replaySteps("t", parseSession("t", cap + "> cli on\n< ok X\n! PARITY#1 ok OK - filter on\n").steps).empty());
	CHECK(!replaySteps("t", parseSession("t", cap + "> cli on\n< ok OK - filter on\n! PARITY#1 ok Y\n").steps).empty());
	CHECK((parseSession("t", "#! capacity 8 7 64 128 0\n> cli on\n< ok\n").capacity == Capacity{ 8, 7, 64, 128, 0 }));
	for (const std::string &bad : { cap + "> cli on\n< ok\n! PARITY ok\n", cap + "> cli on\n",
					std::string("> cli on\n< ok\n"), std::string("#! capacity 8 8 32\n> cli on\n< ok\n"),
					cap + cap + "> cli on\n< ok\n" }) {
		bool threw = false;
		try {
			parseSession("t", bad);
		} catch (const std::runtime_error &) {
			threw = true;
		}
		CHECK(threw);
	}
}

TEST(vectors_small_capacity, "FILT-VECTORS-017", "Every session recorded at the small capacity in sessions/cap-small/ replays in a build of that capacity")
{
	const std::vector<std::string> files = sessionFiles(sessionsDir() + "/cap-small");
	CHECK(!files.empty());
	for (const std::string &f : files) replayFile(f, SMALL_CAPACITY);
}
