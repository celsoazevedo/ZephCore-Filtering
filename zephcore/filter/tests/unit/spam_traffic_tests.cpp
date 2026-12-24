/*
 * SPDX-License-Identifier: MIT
 * Spam scorer: which ordinary traffic is dropped at the default threshold, and which is not.
 *
 * The scoring is the reference's (jhuebert/MeshCore @ 06cfe802) and is not tuned here. The cases marked
 * "Dropped:" are genuine messages it holds; the user guide names them, so a change shows up here first.
 */

#include "test.h"

#include "spam_testing.h"

using namespace spam_test;

TEST(traffic_conversation, "FILT-SPAM-050", "A channel at 30 messages in 10 minutes stays far below the threshold")
{
	const std::vector<std::string> names = people(10);
	Channel c;
	c.meet(names);
	for (int i = 0; i < 360; i++) c.after(20, names[i % 10], sentence(i));
	CHECK(c.drops == 0);
	CHECK(c.highest < 20);

	/* The same between two people, 15 messages each in 10 minutes. */
	Channel d;
	d.meet(names);
	for (int i = 0; i < 360; i++) d.after(20, names[i % 2], sentence(i));
	CHECK(d.drops == 0);
	CHECK(d.highest < 30);
}

TEST(traffic_rate, "FILT-SPAM-051", "Dropped: from the 32nd message in 10 minutes, and a newcomer's 24th sentence")
{
	Channel c;
	c.meet({ "Tom" });
	for (int i = 1; i < 32; i++) CHECK(c.after(10, "Tom", sentence(i)) < 80);
	CHECK(c.after(10, "Tom", sentence(40)) == 100);
	/* Slowing down helps: 10 minutes of silence clear it. */
	CHECK(c.after(10 * MIN, "Tom", sentence(41)) == 0);

	Channel d;
	for (int i = 1; i < 24; i++) CHECK(d.after(10, "Visitor", sentence(i)) < 80);
	CHECK(d.after(10, "Visitor", sentence(40)) >= 80);
	/* One every 30 s is fine, for as long as it goes on. */
	Channel e;
	for (int i = 0; i < 100; i++) CHECK(e.after(30, "Visitor", sentence(i)) < 80);
}

TEST(traffic_replies, "FILT-SPAM-052", "Dropped: the same reply to a fifth person within 15 minutes, not a fourth")
{
	Channel c;
	c.meet({ "Tom" });
	for (const char *to : { "Anna", "Ben", "Cara", "Dan" }) {
		CHECK(c.after(2 * MIN, "Tom", "@[" + std::string(to) + "] thanks for the signal report") < 30);
	}
	Channel own_words = c;
	CHECK(c.after(2 * MIN, "Tom", "@[Eve] thanks for the signal report") == 100);

	for (int i = 0; i < 20; i++) {
		CHECK(own_words.after(1 * MIN, "Tom", "@[Person " + std::to_string(i) + "] " + sentence(i)) < 30);
	}
}

TEST(traffic_ping_bot, "FILT-SPAM-053", "Dropped: a bot's fifth fixed answer in 15 minutes, then all but one in 6 h for 7 days")
{
	Channel c;
	c.meet({ "Ping Bot" });
	auto answer = [&](uint32_t wait, int to) {
		return c.after(wait, "Ping Bot", "@[Person " + std::to_string(to) + "] got your test, " +
			       std::to_string(to % 5) + " hops, thanks");
	};
	for (int i = 0; i < 4; i++) CHECK(answer(3 * MIN, i) < 80);
	CHECK(answer(3 * MIN, 5) == 100);
	/* The next day one answer passes, the next within 6 h does not. */
	CHECK(answer(1 * DAY, 6) < 80);
	CHECK(answer(5 * HOUR, 7) == 100);

	/* An answer with fewer than four words of three letters passes at any rate below 32 in 10 minutes. */
	Channel d;
	d.meet({ "Ping Bot" });
	for (int i = 0; i < 200; i++) d.after(30, "Ping Bot", "@[Person " + std::to_string(i) + "] pong, 3 hops");
	CHECK(d.drops == 0);
}

TEST(traffic_weather_bot, "FILT-SPAM-054", "A bot's hourly weather line passes; dropped: one every 40 minutes or less")
{
	auto week = [](uint32_t every_s, int *first) {
		Channel c;
		c.meet({ "WX Bot" });
		int sent = 0;
		*first = 0;
		for (uint32_t t = 0; t < 7 * DAY; t += every_s) {
			const std::string line = "Weather: temp " + std::to_string(sent % 30) + " C, wind " +
						 std::to_string(sent % 17) + " km/h, humidity " +
						 std::to_string(40 + sent % 50) + "%";
			sent++;
			if (c.after(every_s, "WX Bot", line) >= 80 && *first == 0) *first = sent;
		}
		return c.drops * 100 / sent;
	};
	int first;
	CHECK(week(60 * MIN, &first) == 0);
	CHECK(week(41 * MIN, &first) == 0);
	CHECK(week(40 * MIN, &first) > 80);
	CHECK(first == 10);
	CHECK(week(10 * MIN, &first) > 90);
}

TEST(traffic_newcomers, "FILT-SPAM-055", "Dropped: the first message of a sixth newcomer in 10 minutes over one hop")
{
	const std::vector<std::string> names = people(5);
	Channel c;
	c.meet(names);
	for (int i = 0; i < 5; i++) {
		CHECK(c.after(1 * MIN, "Visitor " + std::string(1, (char)('A' + i)), sentence(i)) < 80);
	}
	Channel elsewhere = c;
	CHECK(c.after(1 * MIN, "Visitor F", "hi") == 100);
	/* Only the first: the name is known now. Regulars and other first hops are not affected. */
	CHECK(c.after(1 * MIN, "Visitor F", "hello?") == 0);
	CHECK(c.after(1 * MIN, names[0], sentence(20)) < 80);
	CHECK(elsewhere.after(1 * MIN, "Visitor F", "hi", 0x22) == 0);
}

TEST(traffic_newcomers_slow, "FILT-SPAM-056", "Dropped: a sixth newcomer hours later, while the channel never pauses for 2 minutes")
{
	/* Reference behaviour: the 10-minute counts round up at every message, so on a busy channel they do not
	 * fade as the guide says. */
	for (uint32_t gap_s : { 100u, 124u }) {
		const std::vector<std::string> names = people(8);
		Channel c;
		c.meet(names);
		uint8_t score = 0;
		for (int visitor = 0; visitor < 6; visitor++) {
			score = c.after(gap_s, "Visitor " + std::string(1, (char)('A' + visitor)), "hi all");
			if (visitor < 5) CHECK(score == 0);
			for (uint32_t t = 0; visitor < 5 && t < 2 * HOUR; t += gap_s) {
				CHECK(c.after(gap_s, names[(t / gap_s) % 8], "ok") == 0);
			}
		}
		CHECK(score == (gap_s == 100 ? 100 : 0));
	}
}

TEST(traffic_random_names, "FILT-SPAM-057", "Dropped: a second new name that looks random; which ordinary names do")
{
	auto looksRandom = [](const std::string &name) {
		Channel c;
		c.say("Xy7k2m9q", "hi");
		return c.after(1 * MIN, name, "hi") == 100;
	};
	for (const char *name : { "Tom", "Harbour Dan", "Base Camp", "3FA2B1C9", "deadbeef", "G4ABC", "KD9XYZ", "KD9XYZ-1",
				  "M7ABC 868", "Heltec V3", "T1000-E", "T1000E", "RAK4631", "Rptr7", "Node42", "LoRa868",
				  "BASECAMP", "sp1der", "\xF0\x9F\xA6\x8A Fox" }) {
		CHECK(!looksRandom(name));
	}
	for (const char *name : { "HeltecV3", "iPhone12", "RAK4631A", "NRF52840", "KD9XYZ12", "KD9XYZT1000", "TTGO1234" }) {
		CHECK(looksRandom(name));
	}

	/* Two of them half a day apart, as long as the channel is never quiet for 10 minutes. */
	for (uint32_t gap_s : { 9 * MIN, 10 * MIN }) {
		Channel c;
		c.meet({ "Tom" });
		CHECK(c.after(gap_s, "HeltecV3", "hi") == 0);
		for (uint32_t t = 0; t < 12 * HOUR; t += gap_s) CHECK(c.after(gap_s, "Tom", "ok") == 0);
		CHECK(c.after(gap_s, "iPhone12", "hi") == (gap_s == 9 * MIN ? 100 : 0));
	}

	/* A regular with such a name has less room in a chat: 8 sentences in 10 minutes, or 13. */
	Channel c, d;
	c.meet({ "KD9XYZ12" });
	d.meet({ "HeltecV3" });
	for (int i = 0; i < 8; i++) CHECK(c.after(60, "KD9XYZ12", sentence(i)) < 80);
	CHECK(c.after(60, "KD9XYZ12", sentence(20)) >= 80);
	for (int i = 0; i < 13; i++) CHECK(d.after(30, "HeltecV3", sentence(i)) < 80);
	CHECK(d.after(30, "HeltecV3", sentence(20)) >= 80);
}

TEST(traffic_greetings, "FILT-SPAM-058", "Dropped: a greeting three newcomers share, and from newcomers for 7 days")
{
	Channel c;
	CHECK(c.after(1 * HOUR, "Visitor A", "Hello, can anyone hear me?", 1) < 80);
	CHECK(c.after(1 * HOUR, "Visitor B", "hello can anyone hear me", 2) < 80);
	CHECK(c.after(1 * HOUR, "Visitor C", "Hello! Can anyone hear me???", 3) == 100);
	CHECK(c.after(6 * DAY, "Visitor D", "Hello, can anyone hear me?", 4) == 100);
	CHECK(c.after(1 * MIN, "Visitor D", "I just put up my first node", 4) < 80);
	/* Three words are not a sentence, and known people may agree with each other. */
	for (int i = 0; i < 5; i++) CHECK(c.after(1 * HOUR, "Visitor E" + std::to_string(i), "Can anyone hear me?") == 0);
	const std::vector<std::string> names = people(8);
	Channel d;
	d.meet(names);
	for (const std::string &name : names) CHECK(d.after(1 * MIN, name, "Good evening everyone from the hill") < 80);
}

TEST(traffic_forgotten, "FILT-SPAM-059", "Dropped: regulars the name memory forgets every second week, however active")
{
	/* Reference behaviour: a name is stored when it is new, not again while it is known. Ten people greet the
	 * channel over one first hop every morning, a minute apart. */
	const std::vector<std::string> names = people(10);
	Channel c;
	const uint32_t start = c.now;
	int held[30] = {};
	for (int day = 0; day < 30; day++) {
		for (int i = 0; i < 10; i++) {
			c.now = start + day * DAY + i * MIN;
			if (c.say(names[i], "good morning") == 100) held[day]++;
		}
	}
	for (int day = 1; day < 30; day++) CHECK(held[day] == (day == 14 || day == 28 ? 5 : 0));
}

TEST(traffic_one_hop, "FILT-SPAM-060", "A mesh behind one first hop is hit more than the same mesh behind eight")
{
	/* 200 people, 1000 messages a day for two weeks, from switching on. */
	int held[2];
	for (int spread = 0; spread < 2; spread++) {
		const std::vector<std::string> names = people(200);
		Channel c;
		c.s.resetAll();
		c.s.setMode(SpamScorer::MODE_DROP, 0);
		c.now = 0;
		uint32_t seed = 7;
		for (int i = 0; i < 14000; i++) {
			/* Some talk much more than others. */
			const uint32_t a = (nextRandom(seed) >> 16) % 200, b = (nextRandom(seed) >> 16) % 200;
			const uint32_t who = a * b / 200;
			c.after(86, names[who], who % 2 ? sentence(i) : "ok", (uint8_t)(spread ? 1 + who % 8 : 1));
		}
		held[spread] = c.drops;
	}
	fprintf(stderr, "one hop: %d of 14000 held, eight hops: %d\n", held[0], held[1]);
	CHECK(held[0] > 20 && held[0] < 200);
	CHECK(held[1] == 0);
}

TEST(traffic_no_name, "FILT-SPAM-061", "Dropped: texts without a \"name: \" in front, each of which counts as a new name")
{
	Channel c;
	for (int i = 0; i < 5; i++) CHECK(c.after(1 * MIN, "", "ok " + std::to_string(i)) == 0);
	CHECK(c.after(1 * MIN, "", "ok") == 100);
	CHECK(c.after(1 * MIN, "", "ok") == 100);
	/* They use up what newcomers have. */
	CHECK(c.after(1 * MIN, "Visitor", "hi") == 100);
}

TEST(traffic_languages, "FILT-SPAM-062", "Text in other alphabets is never a sentence: only rate and new names count")
{
	const char *const lines[] = {
		"Доброе утро всем, кто меня слышит на этом канале?",
		"Καλημέρα σε όλους, με ακούει κανείς σήμερα;",
		"おはようございます、誰か聞こえますか",
		"صباح الخير للجميع هل يسمعني أحد",
	};
	const std::vector<std::string> names = { "Иван", "Γιώργος", "山田太郎", "محمد", "\xF0\x9F\xA6\x8A" };
	Channel c;
	c.meet(names);
	for (int i = 0; i < 400; i++) CHECK(c.after(20, names[i % 5], lines[i % 4]) == 0);
	/* Names in other alphabets never look random; five new ones pass, the sixth is held, as in Latin. */
	for (const char *name : { "Мария", "Ольга", "Сергей", "Нина", "Пётр" }) CHECK(c.after(1 * MIN, name, "привет") == 0);
	CHECK(c.after(1 * MIN, "Юрий", "привет") == 100);

	/* Accented letters end a word, so such text is a sentence less often; what is left must still repeat. */
	Channel d;
	d.meet({ "João" });
	for (int i = 0; i < 4; i++) CHECK(d.after(2 * MIN, "João", "Olá a todos, não há notícias da estação") < 80);
	CHECK(d.after(2 * MIN, "João", "Olá a todos, não há notícias da estação") == 100);
	for (int i = 0; i < 40; i++) CHECK(d.after(30, "João", "Não há ninguém aí") == 0);
}

TEST(traffic_other_name, "FILT-SPAM-063", "Reference behaviour: the name decides, so a flood under Tom's name silences Tom")
{
	Channel c;
	c.meet({ "Tom" });
	for (int i = 0; i < 40; i++) c.after(5, "Tom", "ok", 0x99);
	CHECK(c.after(5, "Tom", "It is me, somebody uses my name", 0x11) == 100);
}

TEST(traffic_collateral, "FILT-SPAM-064", "Dropped: regulars' sentences where eight new random names just spoke")
{
	/* By the reference's weights the ninth message scores 7 x (9 + 3 + 0.5) + 8 x 0.3 = 89.9. Text that is not
	 * a sentence passes, and so does everything over another first hop. */
	static const char *const RANDOM[] = {
		"Xy7k2m9q", "Qz9Xr2Lm", "p3Vn8Kt4", "j7k9p2ab", "W4q8Zt6r", "n2Hx5Vb9", "K8rT3wPz", "h5Gq9XcM", "D2vL7nRk"
	};
	const int want[] = { 77, 89, 93 };
	for (int spammers = 7; spammers <= 9; spammers++) {
		Channel c;
		c.meet({ "Tom" });
		for (int i = 0; i < spammers; i++) c.say(RANDOM[i], "hi");
		Channel elsewhere = c, brief = c;
		CHECK(c.say("Tom", sentence(1)) == want[spammers - 7]);
		CHECK(elsewhere.say("Tom", sentence(1), 0x22) == 0);
		CHECK(brief.say("Tom", "see you at eight") == 0);
	}
	/* The channel being busy, it stays like that: two hours later Tom is still cut off. */
	Channel c;
	c.meet({ "Tom", "Anna" });
	for (const char *name : RANDOM) c.after(10, name, "hi");
	for (int i = 0; i < 120; i++) c.after(60, "Anna", "ok");
	CHECK(c.after(60, "Tom", sentence(1)) >= 80);
}
