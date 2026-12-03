/*
 * SPDX-License-Identifier: MIT
 * PacketFilter: paths no earlier test reached, found by coverage measurement (tests/fuzz/README.md).
 *
 * Every expected verdict is the oracle's (tests/oracle: the reference, jhuebert/MeshCore repeater-filter
 * @ 602d3f4b) for the same rule, loaded from a saved file, and the same packets.
 */

#include "test.h"

#include <string.h>

#include "PacketFilter.h"
#include "packet_builder.h"

using namespace filter_test;

TEST(regionListTrailingComma, "FILT-CORE-136", "A stored region list may end in a comma: the names before it match, nothing else does")
{
	PacketFilter f;
	f.setEnabled(true);
	CHECK(f.addRule() == 0);
	FilterRule r = f.rule(0);
	strcpy(r.regions, "eu,");
	CHECK(f.updateRule(0, r));

	/* a flood ACK: the core asks the forwarding hook for it */
	mesh::Packet p = makePacket(ROUTE_TYPE_FLOOD, PAYLOAD_TYPE_ACK, Bytes{ 1, 2, 3, 4 });
	CHECK(f.checkPacket(&p, 0, "zz", 10) == FILTER_ACT_ALLOW);
	CHECK(f.checkPacket(&p, 0, "eu", 10) == FILTER_ACT_DROP);
	CHECK(f.checkPacket(&p, 0, "unscoped", 10) == FILTER_ACT_ALLOW);
	CHECK(f.airSavedMs() == 10 && f.airEvaluatedMs() == 30);
}
