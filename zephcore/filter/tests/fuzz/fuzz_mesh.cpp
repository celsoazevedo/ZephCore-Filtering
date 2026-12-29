/*
 * SPDX-License-Identifier: MIT
 * Fuzz target: the full receive path, ZephCore's mesh core (Mesh.cpp) with the filter attached as the
 * repeater attaches it (support/filter_mesh.h), driven by the line protocol of tests/oracle/PROTOCOL.md
 * through differential/native_driver.h.
 *
 * Input: lines separated by '\n'. Every protocol command is accepted (cli, jcli, rx, time, adv, region, loop,
 * flush, cfg, fs, reboot, wipe, dump, more), plus one of this harness's own, which encrypts a group payload
 * with a stored channel's key so that it decrypts:
 *   grp <channel index> <hex: header, transport codes, path_len, path> <hex: plaintext> <snr> <region> <air> <stock>
 *       [<rssi>]
 * Checks after every line: a console reply fits FILTER_CLI_REPLY_MAX; the hooks agree (a filter drop is
 * never relayed, a content drop never reaches the forwarding hook, a relay passed the hook, the forwarding
 * check returns the content verdict of the same packet; with the rules off nothing is let through by a rule, with
 * the scorer off too no key is offered, and without a window either everything is allowed); unsaved changes always have a save pending; a flush leaves nothing unsaved; a state that was saved
 * comes back unchanged after a reboot, and a second reboot finds what the first left; the state invariants
 * hold. FUZZ_TRACE=1 prints each line and response on stderr.
 */

#include "fuzz_common.h"

#include "tests/differential/native_driver.h"
#include "tests/differential/native_identity.h"

namespace {

std::vector<std::string> split(const std::string &s)
{
	std::vector<std::string> out;
	size_t start = 0;
	while (true) {
		const size_t e = s.find(' ', start);
		out.push_back(s.substr(start, e == std::string::npos ? std::string::npos : e - start));
		if (e == std::string::npos) break;
		start = e + 1;
	}
	return out;
}

/* "grp ..." as an "rx ..." line, or "" when the line does not make one. */
std::string grpToRx(native::NativeDriver &d, const std::string &line)
{
	const std::vector<std::string> a = split(line);
	if (a.size() != 8 && a.size() != 9) return "";
	const PacketFilter &f = d.mesh()._packet_filter;
	if (f.numChannels() == 0) return "";
	uint64_t idx;
	std::vector<uint8_t> head, plain;
	if (!native::parseU64(a[1], 255, &idx) || !native::fromHex(a[2], head) || !native::fromHex(a[3], plain)) {
		return "";
	}
	if (plain.empty() || plain.size() > MAX_GROUP_DATA_LENGTH) return "";
	const FilterChannel &ch = f.channel((int)(idx % (uint64_t)f.numChannels()));
	uint8_t secret[PUB_KEY_SIZE] = { 0 };
	memcpy(secret, ch.secret, sizeof(ch.secret));
	uint8_t enc[MAX_PACKET_PAYLOAD];
	const int n = mesh::Utils::encryptThenMAC(secret, enc, plain.data(), (int)plain.size());
	std::vector<uint8_t> wire = head;
	wire.push_back(ch.hash);
	wire.insert(wire.end(), enc, enc + n);
	if (wire.size() > MAX_TRANS_UNIT) return "";
	return "rx hex=" + native::toHex(wire.data(), wire.size()) + " snr=" + a[4] + " region=" + a[5] + " air=" +
	       a[6] + " stock=" + a[7] + (a.size() == 9 ? " rssi=" + a[8] : "");
}

/* "ok relay=R hook=H check=C content=T cand=N dec=D"; before: the filter the packet met. */
void checkRx(const std::string &resp, bool rules, bool scores, bool idle)
{
	if (resp.compare(0, 9, "ok relay=") != 0) return;
	char hook[8], check[8], content[8], cand[8], dec[8];
	int relay;
	FUZZ_CHECK(sscanf(resp.c_str(), "ok relay=%d hook=%7s check=%7s content=%7s cand=%7s dec=%7s", &relay, hook,
			  check, content, cand, dec) == 6);
	const std::string h(hook), c(check), t(content), n(cand), e(dec);
	if (c == "drop") FUZZ_CHECK(h == "0" && relay == 0);
	if (t == "drop") FUZZ_CHECK(c == "-" && h == "-" && relay == 0);
	if (relay) FUZZ_CHECK(h == "1");
	if (h == "1") FUZZ_CHECK(c == "allow" || c == "forward");
	if (t != "-" && t != "drop" && c != "-") FUZZ_CHECK(c == t);
	if (e == "1") FUZZ_CHECK(n != "-" && n != "0");
	if (!rules) FUZZ_CHECK(c != "forward" && t != "forward");
	if (!rules && !scores) FUZZ_CHECK(t == "-" && (n == "-" || n == "0"));
	if (idle) FUZZ_CHECK(c == "-" || c == "allow");
}

}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	native::RuleRegionTable regions;
	std::unique_ptr<native::NativeDriver> d(new native::NativeDriver(regions));
	fuzz::Input in(data, size);
	bool refused_idle = false;   /* fuzz::checkState() */

	for (int lines = 0; !in.empty() && lines < 512; lines++) {
		std::string line = in.line('\n');
		if (!line.empty() && line.back() == '\r') line.pop_back();
		if (line.compare(0, 4, "grp ") == 0) {
			line = grpToRx(*d, line);
			if (line.empty()) continue;
		}

		const PacketFilter &before = d->mesh()._packet_filter;
		const bool rules = before.isEnabled(), idle = fuzz::idle(before);
		const bool scores = FILTER_SPAM && before.spamMode() != SpamScorer::MODE_OFF;
		const uint64_t saved_ms = before.airSavedMs();
		const std::vector<uint8_t> saved = fuzz::saveBytes(before);
		const bool on_disk = d->store().exists && d->store().bytes == saved;

		const std::string resp = d->handle(line);
		if (fuzz::trace()) fprintf(stderr, "> %s\n< %s\n", line.c_str(), resp.c_str());

		const filter_test::FilterMesh &m = d->mesh();
		const PacketFilter &f = m._packet_filter;
		const std::string verb = line.substr(0, line.find(' '));
		if ((verb == "cli" || verb == "jcli") && resp.compare(0, 3, "ok ") == 0) {
			std::string reply;
			FUZZ_CHECK(native::unesc(resp.substr(3), reply));
			FUZZ_CHECK(reply.size() < FILTER_CLI_REPLY_MAX);
		} else if (verb == "rx") {
			checkRx(resp, rules, scores, idle);
			if (idle && f.airSavedMs() != saved_ms) refused_idle = true;
		} else if ((line == "flush" || line == "loop") && resp.compare(0, 3, "ok ") == 0) {
			if (line == "flush") FUZZ_CHECK(!f.isDirty());
			if (resp.find("save=1") != std::string::npos) {
				FUZZ_CHECK(d->store().exists && d->store().bytes == fuzz::saveBytes(f));
			}
		} else if (line == "reboot") {
			refused_idle = false;
			if (on_disk) FUZZ_CHECK(fuzz::saveBytes(f) == saved);
			/* a second boot finds what the first left */
			const std::vector<uint8_t> booted = fuzz::saveBytes(f);
			FUZZ_CHECK(d->handle("reboot") == "ok");
			FUZZ_CHECK(fuzz::saveBytes(d->mesh()._packet_filter) == booted);
		}
		/* a reboot above made a new mesh */
		const filter_test::FilterMesh &now = d->mesh();
		if (now._packet_filter.isDirty()) FUZZ_CHECK(now._packet_filter_save_at != 0);
		fuzz::checkState(now._packet_filter, refused_idle);
	}
	fuzz::checkRoundTrip(d->mesh()._packet_filter);
	return 0;
}
