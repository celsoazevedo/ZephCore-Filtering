/*
 * SPDX-License-Identifier: MIT
 * FilterPattern against the pattern language as the reference's FILTER.md documents it
 * ("Writing sender/text patterns" and the sender/text sections).
 */

#include "test.h"

#include <FilterPattern.h>

#include <string>

namespace {

bool matches(const char *pattern, const char *subject)
{
	return filterPatternMatches(pattern, subject, nullptr);
}

bool valid(const char *pattern)
{
	char err[FILTER_PATTERN_ERR_MAX];
	bool ok = filterPatternValid(pattern, err, sizeof(err));
	CHECK(!ok || err[0] == '\0');
	return ok;
}

std::string reason(const char *pattern)
{
	char err[FILTER_PATTERN_ERR_MAX];
	CHECK(!filterPatternValid(pattern, err, sizeof(err)));
	return err;
}

} /* namespace */

TEST(supportedSyntax, "FILT-PATTERN-019", "FILTER.md supported syntax table")
{
	CHECK(matches("Bot", "MyBot2"));
	CHECK(!matches("Bot", "bot"));
	CHECK(matches("^Bot", "Bot2"));
	CHECK(!matches("^Bot", "MyBot"));
	CHECK(matches("Bot$", "MyBot"));
	CHECK(!matches("Bot$", "Bot2"));
	CHECK(matches("^Bot$", "Bot"));
	CHECK(!matches("^Bot$", "Bot2"));
	CHECK(!matches("^Bot$", "MyBot"));
	CHECK(matches("^B.t$", "Bot"));
	CHECK(matches("^B.t$", "B7t"));
	CHECK(!matches("^B.t$", "Bt"));
	CHECK(matches("^ab*c$", "ac"));
	CHECK(matches("^ab*c$", "abc"));
	CHECK(matches("^ab*c$", "abbbc"));
	CHECK(matches("^Bot\\d+$", "Bot1"));
	CHECK(matches("^Bot\\d+$", "Bot42"));
	CHECK(!matches("^Bot\\d+$", "Bot"));
	CHECK(matches("^colou?r$", "color"));
	CHECK(matches("^colou?r$", "colour"));
	CHECK(matches("^Bot[ABC]$", "BotA"));
	CHECK(matches("^Bot[ABC]$", "BotB"));
	CHECK(matches("^Bot[ABC]$", "BotC"));
	CHECK(matches("^[A-Z][0-9]$", "A7"));
	CHECK(!matches("^[A-Z][0-9]$", "a7"));
	CHECK(matches("^[^0-9]+$", "abc"));
	CHECK(!matches("^[^0-9]+$", "abc2"));
	CHECK(matches("^\\d\\d$", "42"));
	CHECK(!matches("^\\d\\d$", "4"));
	CHECK(matches("^\\w+$", "Bot_42"));
	CHECK(!matches("^\\w+$", "Bot-42"));
	CHECK(matches("^RX\\s+OK$", "RX OK"));
	CHECK(matches("^RX\\s+OK$", "RX  OK"));
	CHECK(matches("^v1\\.2$", "v1.2"));
	CHECK(!matches("^v1\\.2$", "v1x2"));
	CHECK(matches("^Alice$|^Bob$", "Alice"));
	CHECK(matches("^Alice$|^Bob$", "Bob"));
	CHECK(!matches("^Alice$|^Bob$", "Alice2"));
}

TEST(syntaxTips, "FILT-PATTERN-020", "FILTER.md rules of thumb and tips")
{
	/* type the pattern as-is, not /.../i */
	CHECK(!matches("/^Bot$/i", "Bot"));
	/* a quantifier repeats only the item before it */
	CHECK(matches("^ab+$", "abbb"));
	CHECK(!matches("^ab+$", "abab"));
	/* nothing to repeat, or an anchor away from an edge: accepted, matches nothing */
	CHECK(valid("*Bot"));
	CHECK(valid("a**"));
	CHECK(valid("A^B"));
	CHECK(!matches("*Bot", "Bot"));
	CHECK(!matches("*Bot", "*Bot"));
	CHECK(!matches("a**", "a"));
	CHECK(!matches("a**", "aaa"));
	CHECK(!matches("A^B", "A^B"));
	CHECK(!matches("A^B", "AB"));
	CHECK(matches("Bot\\d*", "Bot"));
	CHECK(matches("^A.*B$", "AxyB"));
	/* [Bot] is one character */
	CHECK(matches("^[Bot]$", "B"));
	CHECK(matches("^[Bot]$", "o"));
	CHECK(matches("^[Bot]$", "t"));
	CHECK(!matches("^[Bot]$", "Bot"));
	/* \s includes tabs and line breaks */
	CHECK(matches("^RX\\sOK$", "RX\tOK"));
	CHECK(matches("^RX\\sOK$", "RX\nOK"));
	CHECK(matches("^RX OK$", "RX OK"));
	CHECK(!matches("^RX OK$", "RX\tOK"));
	/* a backslash makes punctuation literal */
	CHECK(matches("^a\\.b$", "a.b"));
	CHECK(!matches("^a\\.b$", "axb"));
	CHECK(matches("^\\[$", "["));
	CHECK(matches("^\\\\$", "\\"));
}

TEST(alternationSection, "FILT-PATTERN-021", "FILTER.md alternation section")
{
	CHECK(valid("^BotA$|^WeatherBot$"));
	CHECK(matches("^BotA$|^WeatherBot$", "WeatherBot"));
	CHECK(!matches("^BotA$|^WeatherBot$", "BotAB"));
	/* anchors bind to their own alternative */
	CHECK(matches("^Alice|Bob$", "Alice2"));
	CHECK(matches("^Alice|Bob$", "xxBob"));
	CHECK(matches("^Alice|Bob$", "AliceBob"));
	/* no groups */
	CHECK(!matches("^(Alice|Bob)$", "Alice"));
	CHECK(!matches("^(Alice|Bob)$", "Bob"));
	CHECK(matches("^(Alice\\|Bob)$", "(Alice|Bob)"));
	CHECK(!matches("^(Alice\\|Bob)$", "Alice"));
	/* at most 8 alternatives, no empty one */
	CHECK(valid("^A$|^B$|^C$|^D$|^E$|^F$|^G$|^H$"));
	CHECK(reason("^A$|^B$|^C$|^D$|^E$|^F$|^G$|^H$|^I$") == "too many alternatives (max 8)");
	CHECK(reason("A|") == "empty alternative");
	CHECK(reason("|A") == "empty alternative");
	CHECK(reason("A||B") == "empty alternative");
	/* a literal pipe needs an escape or a class */
	CHECK(matches("a\\|b", "a|b"));
	CHECK(!matches("a\\|b", "a"));
	CHECK(matches("[|]", "a|b"));
	CHECK(!matches("[|]", "ab"));
	CHECK(matches("PING|PONG", "PONG"));
	/* the first alternative that matches decides; the rest are not tried */
	const std::string as(30, 'a');
	bool aborted = true;
	CHECK(filterPatternMatches("^a|a*a*a*a*a*a*b", as.c_str(), &aborted));
	CHECK(!aborted);
}

TEST(unsupported, "FILT-PATTERN-022", "FILTER.md what doesn't work table")
{
	/* groups */
	CHECK(!matches("^(Alice|Bob)$", "Alice"));
	CHECK(matches("^(Alice|Bob)$", "(Alice"));
	CHECK(matches("^(Alice|Bob)$", "Bob)"));
	/* quantifier with nothing to repeat, anchor away from an edge */
	CHECK(valid("*Bot") && !matches("*Bot", "Bot"));
	CHECK(valid("a**") && !matches("a**", "a"));
	CHECK(valid("A^B") && !matches("A^B", "A^B"));
	/* counted repeat matches the literal braces */
	CHECK(matches("\\d{3}", "5{3}"));
	CHECK(!matches("\\d{3}", "555"));
	CHECK(matches("^\\d\\d\\d$", "555"));
	/* no case-insensitive flag */
	CHECK(!matches("(?i)bot", "BOT"));
	CHECK(matches("^[Bb][Oo][Tt]$", "BOT"));
	/* \b is the letter b */
	CHECK(!matches("\\bBOT\\b", "a BOT here"));
	CHECK(matches("\\bBOT\\b", "bBOTb"));
	/* no lookahead */
	CHECK(!matches("RX(?=OK)", "RXOK"));
	CHECK(matches("RX.*OK", "RXOK"));
	/* \n and \t are the letters n and t */
	CHECK(matches("a\\nb", "anb"));
	CHECK(!matches("a\\nb", "a\nb"));
	CHECK(matches("a\\tb", "atb"));
	CHECK(!matches("a\\tb", "a\tb"));
	/* no multiline mode: anchors see the whole field */
	CHECK(!matches("^b", "a\nb"));
	CHECK(!matches("a$", "a\nb"));
}

TEST(recipes, "FILT-PATTERN-023", "FILTER.md recipes and sender/text examples")
{
	CHECK(matches("BEACON", "xBEACONx"));
	CHECK(matches("^BEACON", "BEACON 123"));
	CHECK(!matches("^BEACON", "x BEACON"));
	CHECK(matches("BEACON$", "x BEACON"));
	CHECK(!matches("^BEACON$", "BEACON 123"));
	CHECK(matches("^[Bb][Oo][Tt]$", "bot"));
	CHECK(matches("^[Bb][Oo][Tt]$", "bOt"));
	CHECK(matches("^\\d\\d\\d$", "123"));
	CHECK(!matches("^\\d\\d\\d$", "12"));
	CHECK(!matches("^\\d\\d\\d$", "1234"));
	CHECK(matches("^\\d\\d\\d?\\d?$", "12"));
	CHECK(matches("^\\d\\d\\d?\\d?$", "1234"));
	CHECK(!matches("^\\d\\d\\d?\\d?$", "1"));
	CHECK(!matches("^\\d\\d\\d?\\d?$", "12345"));
	CHECK(matches("^-?\\d+\\.?\\d*$", "-12"));
	CHECK(matches("^-?\\d+\\.?\\d*$", "12.5"));
	CHECK(matches("^-?\\d+\\.?\\d*$", "12."));
	CHECK(matches("^\\[TEST\\]$", "[TEST]"));
	CHECK(matches("^[A-Za-z0-9_]+$", "Bot_42"));
	CHECK(!matches("^[A-Za-z0-9_]+$", "Bot-42"));
	CHECK(matches("RX.*OK", "RX then OK"));
	CHECK(!matches("RX.*OK", "OK then RX"));
	CHECK(matches("OK.*RX", "OK then RX"));
	CHECK(matches("\\[[^\\]]*\\]", "x [abc] y"));
	CHECK(!matches("\\[[^\\]]*\\]", "x [abc y"));
	/* OR between names */
	CHECK(matches("^BotA$|^BotB$|^BotC$", "BotC"));
	CHECK(matches("^Bot", "BotZ"));
	/* word boundaries */
	CHECK(matches("^BOT$", "BOT"));
	CHECK(matches("^BOT ", "BOT now"));
	CHECK(!matches("^BOT ", "BOTS now"));
	CHECK(matches(" BOT$", "a BOT"));
	CHECK(matches(" BOT ", "a BOT b"));
	CHECK(!matches(" BOT ", "a BOTS b"));
	/* sender section */
	CHECK(matches("SpamBot", "MySpamBot2"));
	CHECK(matches("^SpamBot", "SpamBot2"));
	CHECK(matches("^SpamBot$", "SpamBot"));
	CHECK(!matches("^SpamBot$", "SpamBot2"));
	CHECK(!matches("^SpamBot$", "spambot"));
	CHECK(matches("^Bot[0-9]+$", "Bot1"));
	CHECK(matches("^Bot[0-9]+$", "Bot42"));
	CHECK(!matches("^Bot[0-9]+$", "Bot"));
	CHECK(matches("^Test Bot$", "Test Bot"));
	/* text section */
	CHECK(matches("^RX in place", "RX in place now"));
	CHECK(matches("^ID:\\s*\\d\\d\\d$", "ID:123"));
	CHECK(matches("^ID:\\s*\\d\\d\\d$", "ID: 042"));
	CHECK(!matches("^ID:\\s*\\d\\d\\d$", "ID:12"));
	CHECK(!matches("^ID:\\s*\\d\\d\\d$", "ID:1234"));
	/* spaces and quotes */
	CHECK(matches("^RX in place$", "RX in place"));
	CHECK(matches("^RX\\s+in\\s+place$", "RX  in\tplace"));
	CHECK(matches("^say.OK.$", "say\"OK\""));
	CHECK(matches("^say.OK.$", "say!OK!"));
	/* limits: four exact names fit a sender pattern */
	CHECK(valid("^Alice$|^Bob$|^Carol$|^Dan$"));
	CHECK(matches("^Alice$|^Bob$|^Carol$|^Dan$", "Dan"));
}

TEST(unicodeNotes, "FILT-PATTERN-024", "FILTER.md Unicode notes: patterns work on bytes")
{
	const char *john = "John\xF0\x9F\x98\x80";
	CHECK(valid("^John\xF0\x9F\x98\x80$"));
	CHECK(matches("^John\xF0\x9F\x98\x80$", john));
	CHECK(!matches("^John.$", john));
	CHECK(matches("^John....$", john));
	const char *pm = "P/M\xC2\xA3<$\xC2\xA3H";
	CHECK(!matches("^........$", pm));
	CHECK(matches("^..........$", pm));
}
