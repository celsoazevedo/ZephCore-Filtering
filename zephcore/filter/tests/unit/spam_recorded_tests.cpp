/*
 * SPDX-License-Identifier: MIT
 * Spam scorer: the reference's answers to 160,000 random and adversarial messages, one number per sequence,
 * and to 60,000 names.
 * Recorded from the reference's own file at jhuebert/MeshCore @ 06cfe802 with `../spam/compare.py --record`.
 * On a failure, `../spam/compare.py` names the first message that differs.
 */

#include "test.h"

#include "spam_stream.h"

using namespace spam_test;

namespace {

const uint32_t RECORDED[RECORDED_SEQUENCES] = {
	0x2c8e41c9, 0x4d13c45d, 0xe9cc32ee, 0xfeb81ede, 0x6d9751ec, 0xb212a605, 0x14c77d68, 0xec666707,
	0x9118caa2, 0x2b3c1abe, 0x9027cdaf, 0x87ad4b63, 0xc0fb0463, 0xa22e327d, 0xdd91d002, 0xc984aa57,
	0x29470c36, 0x4115d79d, 0xfd7a5a5a, 0xd2153ee9, 0x70b8de77, 0x598bcfe3, 0x3424f49a, 0xcdf7bcee,
	0xaec7e388, 0x04c88436, 0x4316cd95, 0x11121806, 0x523e7ae5, 0xffda7623, 0xebd34e29, 0x9146a1dc,
	0x80db5018, 0xebd56c66, 0x472b1c01, 0xca1e4ac0, 0xc0f025cc, 0x4da35499, 0xafe21b7e, 0x0cb3cc4f,
	0x29e87e95, 0x82e7934c, 0x37871d33, 0x7115136d, 0x7db12b05, 0x1fabf4ad, 0x4f168f51, 0x2393c6dc,
	0xb2239eeb, 0x886f48a8, 0x49d99942, 0x33603cde, 0xf6126524, 0x311f0261, 0x45382dcd, 0xdd72871f,
	0x4874fc1a, 0xed372d38, 0x469acc1e, 0x19ebaeb1, 0xeace2e95, 0x862a49ee, 0x511cb319, 0x50409802,
};

}

TEST(spam_recorded, "FILT-SPAM-013", "The reference's recorded answers to random and adversarial sequences")
{
	uint32_t wrong = 0;
	for (uint32_t i = 0; i < RECORDED_SEQUENCES; i++) {
		SpamScorer s;
		if (digestOf(s, i + 1) == RECORDED[i]) continue;
		fprintf(stderr, "sequence %u differs\n", (unsigned)(i + 1));
		wrong++;
	}
	CHECK(wrong == 0);
}

TEST(spam_recorded_names, "FILT-SPAM-014", "The reference's recorded answers to names of every shape")
{
	SpamScorer s;
	CHECK(digestOfNames(s) == 0x7b5301f9);
}
