/*
 * SPDX-License-Identifier: MIT
 * Test helpers: a repeater's filter at its first boot (Public stored, no rules), switched on, with its console, a
 * clock and the regions TestNorth, TestSouth and TestNorthEast (the reference suite's).
 */

#pragma once

#include "test.h"

#include <stdio.h>
#include <string.h>
#include <string>

#include "FilterCli.h"
#include "PacketFilter.h"
#include "capacity_fit.h"
#include "mem_stream.h"
#include "packet_builder.h"

namespace filter_test {

struct CliNode : FilterRegionResolver {
	PacketFilter f;
	uint64_t now_ms = 0;

	CliNode()
	{
		f.resetFresh();
		f.setEnabled(true);
		saved();
	}

	const char *resolveRegion(const char *typed) override
	{
		static const char *const NAMES[] = { "TestNorth", "TestSouth", "TestNorthEast" };
		for (const char *n : NAMES) {
			if (strncmp(n, typed, strlen(typed)) == 0) return n;
		}
		return NULL;
	}

	/* One command (without its `filter` word) into a canaried buffer. */
	std::string cli(const std::string &cmd)
	{
		char buf[FILTER_CLI_REPLY_MAX + 1];
		memset(buf, 0xA5, sizeof(buf));
		filterCli(f, *this, cmd.c_str(), buf, now_ms);
		CHECK((uint8_t)buf[FILTER_CLI_REPLY_MAX] == 0xA5);
		CHECK(memchr(buf, 0, FILTER_CLI_REPLY_MAX) != NULL);
		return std::string(buf);
	}

	void expect(const std::string &cmd, const std::string &want)
	{
		const std::string got = cli(cmd);
		if (got != want) {
			fprintf(stderr, "command:  '%s'\nreply:    '%s'\nexpected: '%s'\n", cmd.c_str(), got.c_str(),
				want.c_str());
		}
		CHECK(got == want);
	}

	/* `add <conditions>`, which must be accepted. */
	void add(const std::string &conditions)
	{
		const std::string cmd = conditions.empty() ? "add" : "add " + conditions;
		expect(cmd, "OK - rule " + std::to_string(f.numRules()) + " added");
	}

	/* What the firmware does once an edit is on flash. */
	void saved()
	{
		f.takeEdited();
		f.markSaved();
	}

	/* A refused command: the reply, and not one byte of the configuration changed. */
	void refused(const std::string &cmd, const std::string &want)
	{
		const std::vector<uint8_t> before = saveBytes(f);
		expect(cmd, want);
		CHECK(saveBytes(f) == before);
	}

	uint8_t check(const mesh::Packet &p, uint32_t air_ms = 0) { return f.checkPacket(&p, now_ms, NULL, air_ms); }

	/* checkContent() of a group text on stored channel `chan`, as a packet from first hop `hop`. */
	uint8_t text(int chan, const Bytes &plain, uint32_t air_ms = 0, uint8_t type = PAYLOAD_TYPE_GRP_TXT, uint8_t hop = 9)
	{
		PacketSpec spec;
		spec.type = type;
		spec.payload = Bytes(20 + plain.size(), 0x33);
		spec.payload[0] = f.channel(chan).hash;
		spec.payload[1] = (uint8_t)++sent;   /* another packet each time */
		spec.hops = 1;
		spec.path = { hop };
		const mesh::Packet p = makePacket(spec);
		mesh::GroupChannel ch;
		ch.hash[0] = f.channel(chan).hash;
		memcpy(ch.secret, f.channel(chan).secret, sizeof(ch.secret));
		return f.checkContent(&p, type, ch, plain.data(), plain.size(), now_ms, NULL, air_ms);
	}
	uint8_t text(const char *sender, const char *body, uint32_t air_ms = 0)
	{
		return text(0, groupTextPlaintext(0, sender, body), air_ms);
	}

private:
	int sent = 0;
};

}
