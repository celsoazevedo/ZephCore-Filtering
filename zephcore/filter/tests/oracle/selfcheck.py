#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Drive the filter oracle through cases taken from the reference's own test
suite (test/test_packet_filter/test_packet_filter.cpp at the pin) and check
that the protocol gives the result each test asserts.

    selfcheck.py [--exe PATH] [--sanitize]

Without --exe the oracle is built first (build.py). Each case runs in a fresh
oracle process (first boot, empty filesystem: the reference fixture's state).
Packets go through `rx`, so they carry what the core needs to reach the
filter (an advert is 100+ bytes, a direct packet names this node as next hop,
a flood packet arrives in a region); where that changes a test's packet, the
case says so. Exits non-zero on a mismatch or on any sanitizer report.
"""

import argparse
import hashlib
import hmac
import os
import pathlib
import random
import sys
import tempfile

import errkinds
from oracle_client import (PUBLIC_PSK, ROUTE_DIRECT, ROUTE_FLOOD, T_ADVERT, T_GRP_DATA, T_GRP_TXT, T_TRACE,
                           Oracle, advert_payload, channel_hash, group_payload, group_text,
                           hashtag_secret, packet, test_path)

HERE = pathlib.Path(__file__).resolve().parent
SELF = 0xEE   # default first byte of the oracle's node key
T_REQ, T_RESPONSE, T_TXT_MSG, T_PATH, T_ANON_REQ = 0, 1, 2, 8, 7
MIN = 60000

CASES = []


def case(ref):
    """Register a case; `ref` names the reference TEST_F it reproduces."""
    def wrap(fn):
        CASES.append((fn.__name__, ref, fn))
        return fn
    return wrap


class Mismatch(Exception):
    pass


def eq(got, want, what):
    if got != want:
        raise Mismatch("%s: got %r, want %r" % (what, got, want))


def starts(got, prefix, what):
    if not got.startswith(prefix):
        raise Mismatch("%s: got %r, want prefix %r" % (what, got, prefix))


def refused(o, command, kind):
    """The command fails with the reference's short error, or in our driver with a text of that kind (PARITY #15)."""
    got = o.cli(command)
    if o.ours:
        if not errkinds.same_kind(command, "Err - " + kind, got):
            raise Mismatch("%s: %r is not an error of the kind %r" % (command, got, kind))
    else:
        eq(got, "Err - " + kind, command)


def dump(o):
    """Parse `dump` into (globals, rules, chans)."""
    glob, rules, chans, cur = {}, [], [], None
    for tok in o.ok("dump").split(" "):
        k, v = tok.split("=", 1)
        if k == "rule":
            cur = {}
            rules.append(cur)
        elif k == "chan":
            cur = {}
            chans.append(cur)
        (glob if cur is None else cur)[k] = v
    return glob, rules, chans


def hits(o):
    return [int(r["hits"]) for r in dump(o)[1]]


def plain(route, ptype, plen=10, hops=0, hsz=1):
    """makePacket(): zero payload, the test path pattern."""
    return packet(route, ptype, bytes(plen), path=test_path(hops, hsz), hash_size=hsz)


def grp(o, psk, sender, text, ts=12345, air=0, region="*", route=ROUTE_FLOOD):
    pl = group_payload(psk, group_text(sender, text, ts))
    return o.rx(packet(route, T_GRP_TXT, pl), air=air, region=region)


def advert(key4, fill=0):
    """makeAdvert(): flood, two hops; 100+ bytes so the core accepts it."""
    return packet(ROUTE_FLOOD, T_ADVERT, advert_payload(key4, fill), path=test_path(2))


def regions(o, *names):
    for n in names:
        o.ok("region " + n)


# ---------------------------------------------------------------- CLI replies

@case("StatusLineFormat")
def status_line(o):
    eq(o.cli(""), "on; rules 0/32; chans 1/32; ratelimit advert 0h; cache 0; limiter 0; aborted 0",
       "status")


@case("UnknownSubcommandPrintsUsage")
def unknown_sub(o):
    refused(o, "bogus", "usage")


@case("AddRejectsBadValues")
def add_rejects(o):
    regions(o, "TestNorth", "TestSouth", "TestNorthEast")
    cases = [
        ("add foo=bar", "not found"),
        ("add nokeyvalue", "value"),
        ("add type=wat", "not found"),
        ("add route=sideways", "value"),
        ("add hops=[2", "value"),
        ("add hops=[a,b]", "value"),
        ("add hops=70000", "value"),
        ("add len=[2,*", "value"),
        ("add snr=abc", "value"),
        ("add src=A", "value"),
        ("add src=01,02,03,04,05", "range"),
        ("add src=A7 type=advert", "value"),
        ("add rssi=abc", "value"),
        ("add path=zz", "value"),
        ("add path=A", "value"),
        ("add hsize=5", "range"),
        ("add hsize=2x", "range"),
        ("add chanhash=ABCD", "value"),
        ("add chanhash=11223344", "value"),
        ("add chan=nosuchchan", "not found"),
        ("add region=Nowhere", "not found"),
        ("add action=ban", "value"),
        ("add action=logonly", "value"),
        ("add sender=[a", "value"),
        ("add text=[a", "value"),
        ("add text=", "value"),
        ("add sender=", "value"),
        ("add chan=#", "name"),
        ('add text="unterminated', "usage"),
    ]
    for cmd, kind in cases:
        refused(o, cmd, kind)
        eq(o.cli("list"), "no rules", "rolled back after " + cmd)


@case("GetEnableDisableDelClear")
def get_enable_disable(o):
    eq(o.cli("add type=advert"), "OK - rule 0 added", "add")
    starts(o.cli("get 0"), "drop type=advert", "get")
    eq(o.cli("disable 0"), "OK - rule 0 disabled", "disable")
    starts(o.cli("get 0"), "disabled drop type=advert", "get disabled")
    eq(o.cli("enable 0"), "OK - rule 0 enabled", "enable")
    starts(o.cli("get 0"), "drop type=advert", "get enabled")
    refused(o, "get 5", "not found")
    refused(o, "del 5", "not found")
    refused(o, "del", "value")
    eq(o.cli("add type=txt"), "OK - rule 1 added", "add txt")
    eq(o.cli("del 0"), "OK - rule 0 deleted", "del 0")
    eq(len(dump(o)[1]), 1, "rules left")
    eq(o.cli("clear"), "OK - rules cleared (chans kept)", "clear")
    eq(len(dump(o)[1]), 0, "rules after clear")


@case("ListAndStatsOutput (hits made by three adverts instead of a direct write)")
def list_and_stats(o):
    eq(o.cli("add type=advert"), "OK - rule 0 added", "add")
    for i in range(3):
        eq(o.rx(advert([1, 2, 3, i]))["check"], "drop", "advert %d" % i)
    eq(o.cli("list"), "0: drop type=advert", "list")
    starts(o.cli("stats"), "lim:0 abort:0 air:0s:0%; hits: 0:3", "stats")


@case("ChanAddNotesSharedHashKeys")
def chan_shared_hash(o):
    key = "00112233445566778899aabbccddeeff"
    first = o.cli("chan add one " + key)
    starts(first, "OK - chan one h=%02X" % channel_hash(bytes.fromhex(key)), "first")
    eq("multiple keys" in first, False, "first is alone")
    alias = o.cli("chan add two " + key)
    starts(alias, "OK - chan two h=", "alias")
    eq("multiple keys" in alias, False, "alias is free")
    tag = channel_hash(bytes.fromhex(key))
    other = next(k for k in (i.to_bytes(16, "big") for i in range(1, 100000))
                 if channel_hash(k) == tag and k.hex() != key)
    collide = o.cli("chan add three " + other.hex())
    starts(collide, "OK - chan three h=", "collide")
    eq(collide.endswith("(multiple keys on this hash; core tries 4)"), True, "collide note")


# ---------------------------------------------------------------- packet verdicts

@case("ForwardActionCountsButForwards + FirstMatchWins")
def first_match_forward(o):
    eq(o.cli("add type=advert action=forward"), "OK - rule 0 added", "add 0")
    eq(o.cli("add type=advert action=drop"), "OK - rule 1 added", "add 1")
    r = o.rx(advert([9, 8, 7, 6]))
    eq((r["check"], r["relay"]), ("forward", "1"), "verdict")
    eq(hits(o), [1, 0], "hits")


@case("HopsExactAndRange")
def hops_exact_range(o):
    eq(o.cli("add hops=3"), "OK - rule 0 added", "add 0")
    eq(o.cli("add hops=[2,4]"), "OK - rule 1 added", "add 1")
    want = {1: "allow", 3: "drop", 2: "drop", 4: "drop", 5: "allow"}
    for h in (1, 3, 2, 4, 5):
        r = o.rx(plain(ROUTE_FLOOD, T_GRP_TXT, 10, h))
        eq(r["check"], want[h], "%d hops" % h)
    eq(hits(o), [1, 2], "hits")


@case("PathAnchors")
def path_anchors(o):
    eq(o.cli("add path=30$"), "OK - rule 0 added", "add 0")
    eq(o.rx(plain(ROUTE_FLOOD, T_GRP_TXT, 10, 3))["check"], "drop", "three hops")
    eq(o.rx(plain(ROUTE_FLOOD, T_GRP_TXT, 10, 4))["check"], "allow", "four hops")
    eq(o.cli("add path=^10"), "OK - rule 1 added", "add 1")
    eq(o.rx(plain(ROUTE_FLOOD, T_GRP_TXT, 10, 2))["check"], "drop", "two hops")


@case("RoutePredicate (the direct packet names this node as its next hop)")
def route_predicate(o):
    eq(o.cli("add route=direct"), "OK - rule 0 added", "add")
    eq(o.rx(plain(ROUTE_FLOOD, T_GRP_TXT))["check"], "allow", "flood")
    r = o.rx(packet(ROUTE_DIRECT, T_GRP_TXT, bytes(10), path=bytes([SELF])), region="none")
    eq((r["check"], r["relay"]), ("drop", "0"), "direct")


@case("RegionPredicate + RegionListAndUnscoped + RegionExactNameMatchOnly")
def region_predicate(o):
    regions(o, "TestNorth", "TestSouth", "TestNorthEast")
    eq(o.cli("add region=TestNorth"), "OK - rule 0 added", "add")
    pkt = plain(ROUTE_FLOOD, T_GRP_TXT)
    eq(o.rx(pkt, region="TestNorth")["check"], "drop", "north")
    eq(o.rx(pkt, region="TestSouth")["check"], "allow", "south")
    eq(o.rx(pkt, region="none")["check"], "allow", "no region")
    eq(o.rx(pkt, region="TestNorthEast")["check"], "allow", "exact name only")
    eq(o.cli("clear"), "OK - rules cleared (chans kept)", "clear")
    eq(o.cli("add region=TestSouth,unscoped"), "OK - rule 0 added", "add list")
    eq(o.rx(pkt, region="TestSouth")["check"], "drop", "south listed")
    eq(o.rx(pkt, region="*")["check"], "drop", "unscoped")
    eq(o.rx(pkt, region="TestNorth")["check"], "allow", "north unlisted")


@case("AddRegionPredicateCanonicalizesViaPrefix (regions defined so the real lookup agrees)")
def region_prefix(o):
    # The real RegionMap::findByNamePrefix takes an exact name, else the LAST
    # prefix match; the reference test's stub takes the first. With
    # TestNorthEast defined first both answer TestNorth.
    regions(o, "TestNorthEast", "TestNorth", "TestSouth")
    eq(o.cli("add region=TestN"), "OK - rule 0 added", "add 0")
    eq(o.cli("get 0"), "drop region=TestNorth hits=0 air=0s", "canonical 0")
    eq(o.cli("add region=*,TestS"), "OK - rule 1 added", "add 1")
    eq(o.cli("get 1"), "drop region=unscoped,TestSouth hits=0 air=0s", "canonical 1")


@case("(divergence) region prefix in the stub's table order: the real lookup picks the last match")
def region_prefix_real(o):
    regions(o, "TestNorth", "TestSouth", "TestNorthEast")
    eq(o.cli("add region=TestN"), "OK - rule 0 added", "add")
    eq(o.cli("get 0"), "drop region=TestNorthEast hits=0 air=0s", "real RegionMap")


# ---------------------------------------------------------------- content rules, real encryption

@case("SenderAndTextExtractedFromPayload")
def sender_text(o):
    eq(o.cli("add sender=^Alice$"), "OK - rule 0 added", "add")
    r = grp(o, PUBLIC_PSK, "Alice", "hello world")
    eq((r["cand"], r["dec"], r["content"], r["hook"], r["relay"]), ("1", "1", "drop", "-", "0"),
       "Alice")
    r = grp(o, PUBLIC_PSK, "Bob", "hello world")
    eq((r["content"], r["check"], r["relay"]), ("allow", "allow", "1"), "Bob")


@case("ChanPredicateMatchesDeliveredChannelSecret")
def chan_predicate(o):
    starts(o.cli("add chan=#defer"), "OK ", "add")
    eq(grp(o, hashtag_secret("#defer"), "S", "x")["content"], "drop", "#defer")
    eq(grp(o, PUBLIC_PSK, "S", "x")["content"], "allow", "Public")


@case("CombinedChanAndSenderMustBothMatch")
def chan_and_sender(o):
    starts(o.cli("add chan=#defer sender=^Alice$"), "OK ", "add")
    defer = hashtag_secret("#defer")
    eq(grp(o, defer, "Alice", "hi")["content"], "drop", "Alice on #defer")
    eq(grp(o, defer, "Bob", "hi")["content"], "allow", "Bob on #defer")


@case("AddQuotedTextWithSpaces")
def quoted_text(o):
    eq(o.cli('add text="^RX in place"'), "OK - rule 0 added", "add")
    eq(o.cli("get 0"), 'drop text="^RX in place" hits=0 air=0s', "get")
    eq(grp(o, PUBLIC_PSK, "Alice", "RX in place now")["content"], "drop", "text")


@case("RegexBudgetAbortFailsOpenAndCounts (compiled-in budget of 5000 steps, longer subject)")
def budget_abort(o):
    eq(o.cli("add text=a*a*a*a*a*a*b"), "OK - rule 0 added", "add")
    r = grp(o, PUBLIC_PSK, "S", "a" * 60)
    eq(r["content"], "allow", "fail-open")
    eq(dump(o)[0]["abort"], "1", "budget aborts")
    eq(o.cli("").endswith("; aborted 1"), True, "status")


@case("PairedContentAndPacketStillCountsExactlyOnce / StashConsumedOnceNoDoubleHits")
def stash_once(o):
    eq(o.cli("add type=txt action=forward"), "OK - rule 0 added", "add")
    r = grp(o, PUBLIC_PSK, "Alice", "hi")
    eq((r["content"], r["check"], r["relay"]), ("forward", "forward", "1"), "verdicts")
    eq(hits(o), [1], "hits")


@case("ThrottlePassesWithinBudgetAndFiresOverRate")
def throttle(o):
    eq(o.cli('add chan=#test sender="^bob" throttle=60'), "OK - rule 0 added", "add")
    test = hashtag_secret("#test")
    air = 250
    for t, text, want in ((0, "hi", "allow"), (20000, "hi 2", "drop"), (59999, "hi 3", "drop")):
        o.ok("time %d" % t)
        eq(grp(o, test, "bob", text, air=air)["content"], want, "t=%d" % t)
    _, rules, _ = dump(o)
    eq((rules[0]["hits"], rules[0]["air"], rules[0]["tpass"]), ("2", "500", "1"), "after drops")
    o.ok("time 60000")
    eq(grp(o, test, "bob", "hi 4", air=air)["content"], "allow", "t=60000")
    glob, rules, _ = dump(o)
    eq((rules[0]["hits"], rules[0]["air"], rules[0]["tpass"], glob["saved"]),
       ("2", "500", "2", "500"), "after next pass")


@case("ThrottleFirstMatchAlwaysPasses")
def throttle_first(o):
    eq(o.cli("add type=advert throttle=60"), "OK - rule 0 added", "add")
    eq(o.rx(advert([1, 1, 1, 1]))["check"], "allow", "first")
    r = dump(o)[1][0]
    eq((r["tpass"], r["tseen"]), ("1", "1"), "stamped")
    eq(o.rx(advert([1, 1, 1, 1]))["check"], "drop", "second")


@case("(core path) direct TRACE reaches the filter only when this node is the next hop")
def trace_next_hop(o):
    eq(o.cli("add type=trace"), "OK - rule 0 added", "add")
    # tag(4) auth(4) flags(1, hash size 1) then the hashes to visit
    body = bytes(8) + b"\x00" + bytes([SELF, 0x42])
    eq(o.rx(packet(ROUTE_DIRECT, T_TRACE, body), region="none")["check"], "drop", "next hop")
    body = bytes(8) + b"\x00" + bytes([0x41, 0x42])
    eq(o.rx(packet(ROUTE_DIRECT, T_TRACE, body), region="none")["check"], "-", "not next hop")


# ---------------------------------------------------------------- advert limiter

@case("FirstAdvertRecordedRepeatDropped")
def limiter_repeat(o):
    eq(o.cli("ratelimit advert 48"), "OK - advert ratelimit 48h", "ratelimit")
    pkt = advert([0xDE, 0xAD, 0xBE, 0xEF])
    o.ok("time 1000")
    eq(o.rx(pkt)["check"], "allow", "first")
    g = dump(o)[0]
    eq((g["cache"], g["lim"]), ("1", "0"), "recorded")
    o.ok("time 5000")
    eq(o.rx(pkt)["check"], "drop", "repeat")
    g = dump(o)[0]
    eq((g["cache"], g["lim"]), ("1", "1"), "dropped")


@case("WindowExpiryAllowsAndRefreshes")
def limiter_window(o):
    eq(o.cli("ratelimit advert 1"), "OK - advert ratelimit 1h", "ratelimit")
    pkt = advert([9, 9, 9, 9])
    t0 = 1000
    # 7 slices of 9 minutes: held for 63 to 72 minutes
    for t, want in ((t0, "allow"), (t0 + 59 * MIN, "drop"), (t0 + 61 * MIN, "drop"), (t0 + 73 * MIN, "allow"),
                    (t0 + 73 * MIN + 500, "drop")):
        o.ok("time %d" % t)
        eq(o.rx(pkt)["check"], want, "t=%d" % t)


@case("RefusedAdvertDoesNotSpendTheOriginBudget (refusal by the stock checks: stock=0)")
def limiter_refused(o):
    eq(o.cli("ratelimit advert 48"), "OK - advert ratelimit 48h", "ratelimit")
    pkt = advert([0x5A, 0x5B, 0x5C, 0x5D])
    for t, stock, want_check, want_cache, want_lim in ((1000, 0, "allow", "0", "0"),
                                                       (2000, 0, "allow", "0", "0"),
                                                       (3000, 1, "allow", "1", "0"),
                                                       (4000, 1, "drop", "1", "1")):
        o.ok("time %d" % t)
        r = o.rx(pkt, stock=stock)
        g = dump(o)[0]
        eq((r["check"], g["cache"], g["lim"]), (want_check, want_cache, want_lim), "t=%d" % t)


@case("AdvertLimiterRunsWhileRulesOff")
def limiter_rules_off(o):
    eq(o.cli("ratelimit advert 48"), "OK - advert ratelimit 48h", "ratelimit")
    eq(o.cli("off"), "OK - filter off", "off")
    pkt = advert([0x8A, 0x8B, 0x8C, 0x8D])
    for t, want, lim in ((1000, "allow", "0"), (2000, "drop", "1")):
        o.ok("time %d" % t)
        eq(o.rx(pkt)["check"], want, "t=%d" % t)
        g = dump(o)[0]
        eq((g["enabled"], g["cache"], g["lim"]), ("0", "1", lim), "t=%d" % t)


# ---------------------------------------------------------------- the rules switch

def switches(o):
    """The rules switch, then each rule's own."""
    g, rs, _ = dump(o)
    return g["enabled"] + ":" + "".join(r["en"] for r in rs)


@case("RulesOffPreservesMixAndEnableAllEnablesEverything")
def enable_all(o):
    for i, t in enumerate(("advert", "txt", "data")):
        eq(o.cli("add type=" + t), "OK - rule %d added" % i, "add")
    eq(o.cli("disable 1"), "OK - rule 1 disabled", "disable")
    for cmd, reply, want in (("off", "OK - filter off", "0:101"), ("on", "OK - filter on", "1:101"),
                             ("off", "OK - filter off", "0:101"), ("enable all", "OK - all rules enabled", "1:111")):
        eq((o.cli(cmd), switches(o)), (reply, want), cmd)
    o.ok("flush")
    o.ok("reboot")
    eq(switches(o), "1:111", "restored")
    eq(o.cli("disable 0"), "OK - rule 0 disabled", "disable")
    eq(o.cli("off"), "OK - filter off", "off")
    for cmd in ("disable all", "enable all junk", "disable all junk"):
        refused(o, cmd, "usage")
        eq(switches(o), "0:011", "unchanged by " + cmd)


@case("NeedsAirtimeFollowsEachSubfeature (the airtime counted as evaluated)")
def airtime_parts(o):
    pkt = plain(ROUTE_FLOOD, T_GRP_DATA)
    total = 0
    for cmd, counted in (("off", False), ("spam shadow", True), ("spam off", False), ("deadpair on", False),
                         ("deadpair off", False), ("ratelimit advert 48", True), ("ratelimit advert 0", False),
                         ("on", True)):
        starts(o.cli(cmd), "OK - ", cmd)
        eq(o.rx(pkt, air=100)["check"], "allow", cmd)
        total += 100 * counted
        eq(dump(o)[0]["eval"], str(total), "evaluated after " + cmd)


@case("SearchChannelsWithSpamOnWhileRulesOff")
def keys_rules_off(o):
    eq(o.cli("off"), "OK - filter off", "off")
    for cmd, want in ((None, ("0", "0", "-")), ("spam shadow", ("1", "1", "allow")), ("spam off", ("0", "0", "-"))):
        if cmd:
            starts(o.cli(cmd), "OK - ", cmd)
        r = grp(o, PUBLIC_PSK, "Alice", "hi")
        eq((r["cand"], r["dec"], r["content"]), want, cmd or "scorer off")


# ---------------------------------------------------------------- src= and rssi=

@case("SrcPredicateMatchesApplicableTypes + SrcPredicateRequiresApplicableType")
def src_predicate(o):
    eq(o.cli("add src=A7,11"), "OK - rule 0 added", "add")
    for ptype, src, want in ((T_REQ, 0xA7, "drop"), (T_RESPONSE, 0x11, "drop"), (T_TXT_MSG, 0xA7, "drop"),
                             (T_PATH, 0x11, "drop"), (T_TXT_MSG, 0x22, "allow"), (T_ANON_REQ, 0xA7, "allow"),
                             (T_GRP_DATA, 0xA7, "allow")):
        body = bytes([0x01, src]) + bytes(40)
        eq(o.rx(packet(ROUTE_FLOOD, ptype, body))["check"], want, "type %d src %02X" % (ptype, src))


@case("SrcRssiCliEchoAndFieldOrder + SrcRepeatedReplacesEarlierList")
def src_rssi_echo(o):
    regions(o, "TestNorth")
    eq(o.cli("add region=TestNorth rssi=-40 src=a7"), "OK - rule 0 added", "add 0")
    eq(o.cli("get 0"), "drop src=A7 rssi=[-40,-40] region=TestNorth hits=0 air=0s", "get 0")
    eq(o.cli("add src=a7,11 src=22"), "OK - rule 1 added", "add 1")
    eq(o.cli("get 1"), "drop src=22 hits=0 air=0s", "get 1")


@case("RssiPredicateExact + RssiRangeWithOpenEnds + RssiSpanningZero + RssiRoundsRadioReading (radio readings)")
def rssi_predicate(o):
    pkt = plain(ROUTE_FLOOD, T_GRP_TXT)
    for spec, readings in (("-50", ((-50, "drop"), (-49, "allow"), (-51, "allow"))),
                           ("[*,-70]", ((-70, "drop"), (-80, "drop"), (-69, "allow"))),
                           ("(-80,0)", ((-80, "allow"), (-40, "drop"), (0, "allow"))),
                           ("-71", ((-70.75, "drop"), (-70.25, "allow")))):
        eq(o.cli("add rssi=" + spec), "OK - rule 0 added", spec)
        for dbm, want in readings:
            eq(o.rx(pkt, rssi=int(dbm * 4))["check"], want, "rssi=%s at %s dBm" % (spec, dbm))
        o.cli("clear")


@case("RssiGatesContentRules + RssiContentUsesRecordedReading")
def rssi_content(o):
    eq(o.cli("add text=hello rssi=[*,-70]"), "OK - rule 0 added", "add")
    wire = packet(ROUTE_FLOOD, T_GRP_TXT, group_payload(PUBLIC_PSK, group_text("Alice", "hello world", 1)))
    for dbm, want in ((-75, "drop"), (-60, "allow"), (-70, "drop"), (-69, "allow")):
        eq(o.rx(wire, rssi=dbm * 4)["content"], want, "%d dBm" % dbm)


# ---------------------------------------------------------------- insert and replace

def rules(o):
    return [o.cli("get %d" % i).split(" hits=")[0] for i in range(len(dump(o)[1]))]


@case("InsertAtPosition + InsertCarriesStateWithShiftedRules + InsertPlacesRuleBeforeExisting")
def insert_position(o):
    for h in (3, 7):
        starts(o.cli("add hops=%d" % h), "OK - rule ", "add")
    eq(o.rx(plain(ROUTE_FLOOD, T_GRP_TXT, 10, 7))["check"], "drop", "a hit on rule 1")
    eq(o.cli("insert 1 hops=5"), "OK - rule 1 inserted", "in the middle")
    eq(o.cli("insert 3 hops=9"), "OK - rule 3 inserted", "at the end")
    eq(o.cli("insert 0"), "OK - rule 0 inserted", "at the start, no condition")
    eq(rules(o), ["drop", "drop hops=[3,3]", "drop hops=[5,5]", "drop hops=[7,7]", "drop hops=[9,9]"], "order")
    eq(hits(o), [0, 0, 0, 1, 0], "a rule keeps its count")
    eq(o.rx(plain(ROUTE_FLOOD, T_GRP_TXT, 10, 7))["check"], "drop", "second packet")
    eq(hits(o), [1, 0, 0, 1, 0], "the first rule matches first")


@case("InsertRejects + InsertRejectsWhenFull")
def insert_rejects(o):
    for cmd, kind in (("insert 1 type=advert", "range"), ("insert", "value"), ("insert abc type=advert", "value"),
                      ("insert -1 type=advert", "value"), ("insert 0x1 type=advert", "value"),
                      ("insert 99999 type=advert", "range")):
        refused(o, cmd, kind)
        eq(len(dump(o)[1]), 0, "no rule after " + cmd)
    eq(o.cli("add hops=7"), "OK - rule 0 added", "add")
    refused(o, "insert 0 chan=#leaky type=wat", "not found")
    refused(o, "insert 0 type=advert junk", "value")
    eq((rules(o), o.cli("chan list")), (["drop hops=[7,7]"], "0:Public:11"), "nothing changed")
    for i in range(31):
        starts(o.cli("add hops=1"), "OK - rule ", "fill")
    refused(o, "insert 0 type=advert", "full")
    eq((len(rules(o)), rules(o)[0]), (32, "drop hops=[7,7]"), "still full, still first")


@case("ReplaceInPlace + ReplaceWithoutConditionsIsCatchAllDrop + ReplaceChangesVerdict + ReplaceWorksWhenFull")
def replace_in_place(o):
    eq(o.cli("add type=advert"), "OK - rule 0 added", "add 0")
    eq(o.cli("add hops=2 action=forward"), "OK - rule 1 added", "add 1")
    pkt = plain(ROUTE_FLOOD, T_GRP_TXT, 10, 2)
    eq(o.rx(pkt)["check"], "forward", "before")
    eq(o.cli("disable 1"), "OK - rule 1 disabled", "disable")
    eq(o.cli("replace 1 hops=2 chan=#bar"), "OK - rule 1 replaced", "replace")
    eq((rules(o), hits(o)), (["drop type=advert", "drop hops=[2,2] chan=#bar"], [0, 0]), "a new rule, enabled")
    eq(o.cli("chan list").startswith("0:Public:11 1:#bar:"), True, "its channel is added")
    eq(o.cli("replace 1"), "OK - rule 1 replaced", "replace by a rule without conditions")
    eq(o.rx(pkt)["check"], "drop", "after")
    for i in range(30):
        starts(o.cli("add hops=1"), "OK - rule ", "fill")
    eq(o.cli("replace 31 hops=9"), "OK - rule 31 replaced", "in a full list")


@case("ReplaceRejects")
def replace_rejects(o):
    refused(o, "replace 0 type=advert", "not found")
    eq(o.cli("add type=advert"), "OK - rule 0 added", "add")
    for cmd, kind in (("replace", "value"), ("replace abc type=txt", "value"), ("replace 1 type=txt", "not found"),
                      ("replace -1 type=txt", "value"), ("replace 0x1 type=txt", "value"),
                      ("replace 0 chan=#leaky type=wat", "not found"), ("replace 0 type=advert sender=^Bot$", "value")):
        refused(o, cmd, kind)
        eq((rules(o), o.cli("chan list")), (["drop type=advert"], "0:Public:11"), "unchanged by " + cmd)


# ---------------------------------------------------------------- dead pairs

def request(o, src=0xB1, dst=0x80, n=[0], air=0):
    n[0] += 1   # another packet every time
    return o.rx(packet(ROUTE_FLOOD, T_REQ, bytes([dst, src]) + n[0].to_bytes(4, "big")), air=air)["relay"]


@case("DeadPairCliDefaultsAndToggle")
def deadpair_cli(o):
    eq(o.cli("deadpair"), "off; pairs 0/128; dead 0; refused req 0 anon 0; probes 0; timed out 0", "default")
    eq(o.cli("deadpair on"), "OK - deadpair on", "on")
    starts(o.cli("deadpair status"), "on; ", "status")
    eq(o.cli("deadpair off"), "OK - deadpair off", "off")
    for cmd in ("deadpair bad", "deadpair dead", "deadpair clear junk"):
        refused(o, cmd, "usage")


@case("DeadPairRefusesAfterTwoHoursAndBillsAirtime")
def deadpair_refuses(o):
    eq(o.cli("deadpair on"), "OK - deadpair on", "on")
    for m in list(range(0, 40, 5)) + [120]:
        o.ok("time %d" % (m * MIN))
        eq(request(o), "1", "minute %d" % m)
    for m, air in ((121, 250), (122, 0)):
        o.ok("time %d" % (m * MIN))
        eq(request(o, air=air), "0", "minute %d" % m)
    eq(dump(o)[0]["saved"], "250", "airtime saved")
    eq(o.cli("deadpair status"), "on; pairs 1/128; dead 1; refused req 2 anon 0; probes 1; timed out 0", "status")
    eq(o.cli("stats reset"), "OK - filter stats reset", "reset")
    eq(o.cli("deadpair status"), "on; pairs 1/128; dead 1; refused req 0 anon 0; probes 0; timed out 0", "pair kept")
    eq(o.cli("deadpair clear"), "OK - deadpair cleared", "clear")
    eq(o.cli("deadpair status"), "on; pairs 0/128; dead 0; refused req 0 anon 0; probes 0; timed out 0", "cleared")


@case("DeadPairReplyRevivesThroughFilterHook")
def deadpair_reply(o):
    eq(o.cli("deadpair on"), "OK - deadpair on", "on")
    for i in range(10):
        o.ok("time %d" % (i * 15 * MIN))
        request(o)
    starts(o.cli("deadpair"), "on; pairs 1/128; dead 1;", "dead")
    o.ok("time %d" % (140 * MIN))
    eq(request(o), "0", "refused")
    o.rx(packet(ROUTE_DIRECT, T_RESPONSE, bytes([0xB1, 0x80]) + bytes(8), path=bytes([0x42])), region="none")
    starts(o.cli("deadpair"), "on; pairs 1/128; dead 0;", "revived by a reply that is not for this node")
    eq(request(o), "1", "relayed again")


@case("DeadPairRunsWhileRulesOff (and it refuses then)")
def deadpair_rules_off(o):
    for src, (before, want) in enumerate(((("deadpair off",), 0), (("deadpair on", "off"), 1), (("on",), 2),
                                          (("deadpair off",), 2), (("off", "deadpair on"), 3))):
        for cmd in before:
            starts(o.cli(cmd), "OK - ", cmd)
        request(o, src=src)
        eq(o.cli("deadpair").split("; ")[1], "pairs %d/128" % want, "after " + ", ".join(before))
    for i in range(1, 9):
        o.ok("time %d" % (i * 15 * MIN))
        eq(request(o), "1", "request %d" % i)
    o.ok("time %d" % (136 * MIN))
    eq(request(o, air=250), "0" , "refused with the rules off")
    eq((dump(o)[0]["saved"], dump(o)[0]["eval"]), ("250", "0"), "saved, though nothing counts as evaluated")


# ---------------------------------------------------------------- spam

SPAM = "Free solar panel quote today visit example.com now"


def say(o, t, sender, text, hop=1):
    """A Public message at second t; returns (content verdict, relay)."""
    o.ok("time %d" % (t * 1000))
    wire = packet(ROUTE_FLOOD, T_GRP_TXT, group_payload(PUBLIC_PSK, group_text(sender, text, t)), path=bytes([hop]))
    r = o.rx(wire)
    return r["content"], r["relay"]


def warm_up(o):
    """prewarmSpamScorer() through rx: 130 names, past the warm-up; returns the second it ends at."""
    eq(o.cli("spam shadow"), "OK - spam shadow", "shadow")
    for i in range(130):
        eq(say(o, 1 + i * 200, "Warm%03d" % i, "Hi", 1 + i % 40)[1], "1", "warm-up %d" % i)
    eq(o.cli("spam reset"), "OK - spam counters reset", "reset")
    return 1 + 130 * 200


def spam_counts(o):
    return [int(p.rsplit(" ", 1)[1]) for p in o.cli("spam").split("; ")[2:5]]


@case("SpamCliDefaultsAndCommands + SpamStatusReportsTimeWarmedUp")
def spam_cli(o):
    eq(o.cli("spam"), "spam off; threshold 80; scored 0; flagged 0; dropped 0", "default")
    eq(o.cli("spam shadow"), "OK - spam shadow", "shadow")
    eq(o.cli("spam threshold 70"), "OK - spam threshold 70", "threshold")
    for cmd, kind in (("spam threshold 0", "range"), ("spam threshold 101", "range"), ("spam wat", "usage"),
                      ("spam drop junk", "usage")):
        refused(o, cmd, kind)
    eq(o.cli("spam drop"), "OK - spam drop", "drop")
    starts(o.cli("spam"), "spam drop; threshold 70;", "status")
    eq("warming up" in o.cli("spam"), True, "warming up")
    o.ok("time %d" % ((6 * 3600 + 60) * 1000))
    eq("warmed up" in o.cli("spam"), True, "warmed up")
    eq(o.cli("spam off"), "OK - spam off", "off")
    eq("warm" in o.cli("spam"), False, "off says nothing about it")


@case("SpamShadowCountsButNeverDrops + SpamDropUsesContentHookWithNoRules")
def spam_shadow_drop(o):
    t = warm_up(o)
    for i, who in enumerate(("AliceNew", "BobNew", "CaraNew")):
        eq(say(o, t + 30 * i, who, SPAM), ("allow", "1"), "shadow " + who)
    scored, flagged, dropped = spam_counts(o)
    eq((scored, flagged >= 1, dropped), (3, True, 0), "shadow counters")
    eq(o.cli("spam drop"), "OK - spam drop", "drop")
    eq(say(o, t + 90, "DaveNew", SPAM), ("drop", "0"), "drop")
    eq(say(o, t + 120, "Warm001", "good morning all"), ("allow", "1"), "ordinary talk")
    eq((spam_counts(o)[2], len(dump(o)[1])), (1, 0), "dropped, with no rule")


@case("SpamLosesToForwardRuleAndRunsWhileRulesOff")
def spam_forward_and_off(o):
    t = warm_up(o)
    eq(o.cli("spam drop"), "OK - spam drop", "drop")
    for i, (who, want) in enumerate((("AliceNew", "allow"), ("BobNew", "allow"), ("CaraNew", "drop"))):
        eq(say(o, t + 30 * i, who, SPAM)[0], want, who)
    eq(o.cli("add sender=^j7k9p2ab$ action=forward"), "OK - rule 0 added", "add")
    eq(say(o, t + 90, "j7k9p2ab", SPAM), ("forward", "1"), "the rule wins")
    eq(spam_counts(o)[2], 1, "dropped")
    eq(o.cli("off"), "OK - filter off", "off")
    before = spam_counts(o)
    eq(say(o, t + 120, "j7k9p2ab", SPAM), ("drop", "0"), "the rules are off, the scorer is not")
    eq(spam_counts(o)[0], before[0] + 1, "scored")
    eq(o.cli("spam off"), "OK - spam off", "spam off")
    before = spam_counts(o)
    eq(say(o, t + 150, "EveNew", SPAM), ("-", "1"), "scorer off")
    eq(spam_counts(o), before, "nothing scored")


# ---------------------------------------------------------------- `switch whole`

@case("(driver) switch whole: off stops every part, and nothing is learned")
def whole_off(o):
    o.ok("switch whole")
    for cmd in ("ratelimit advert 48", "deadpair on", "spam drop", "add", "off"):
        starts(o.cli(cmd), "OK - ", cmd)
    pkt = advert([0x8A, 0x8B, 0x8C, 0x8D])
    for i in range(12):
        o.ok("time %d" % (i * 15 * MIN))
        eq(o.rx(pkt, air=100)["relay"], "1", "advert %d" % i)
        eq(request(o, air=100), "1", "request %d" % i)
        r = grp(o, PUBLIC_PSK, "Eve", SPAM, i, air=100)
        eq((r["cand"], r["dec"], r["content"], r["relay"]), ("0", "0", "-", "1"), "message %d" % i)
    g = dump(o)[0]
    eq((g["cache"], g["lim"], g["saved"], g["eval"]), ("0", "0", "0", "0"), "counted")
    eq(o.cli("deadpair").split("; ")[1], "pairs 0/128", "pairs")
    eq(spam_counts(o), [0, 0, 0], "scored")
    eq(o.cli("on"), "OK - filter on", "on")
    eq(o.rx(pkt)["check"], "drop", "the rule works again")
    if not o.ours:   # the reference alone has a switch for its rules
        o.ok("switch rules")
        for cmd in ("off", "deadpair clear"):
            starts(o.cli(cmd), "OK - ", cmd)
        eq((o.rx(pkt)["check"], o.rx(pkt)["check"]), ("allow", "drop"), "the limiter works with the rules off")
        request(o)
        eq(o.cli("deadpair").split("; ")[1], "pairs 1/128", "and so do the dead pairs")


@case("(driver) switch whole: the dead pairs learn only while both switches are on, and age while off")
def whole_deadpair(o):
    o.ok("switch whole")
    for before, want in ((("deadpair off",), 0), (("deadpair on", "off"), 0), (("on",), 1), (("deadpair off",), 1)):
        for cmd in before:
            starts(o.cli(cmd), "OK - ", cmd)
        request(o)
        eq(o.cli("deadpair").split("; ")[1], "pairs %d/128" % want, "after " + ", ".join(before))
    for cmd in ("deadpair on", "off"):
        starts(o.cli(cmd), "OK - ", cmd)
    o.ok("time %d" % (8 * 24 * 60 * MIN))
    o.ok("loop")
    eq(o.cli("deadpair").split("; ")[1], "pairs 1/128", "eight days off")
    eq(o.cli("on"), "OK - filter on", "on")
    eq(o.cli("deadpair").split("; ")[1], "pairs 0/128", "on again")


@case("(driver) switch whole: the scorer warms up again when the filter is switched on, and only then")
def whole_scorer(o):
    o.ok("switch whole")
    warm = lambda: int(o.ok("more").split(" warm=")[1].split(" ")[0])
    eq(o.cli("spam shadow"), "OK - spam shadow", "shadow")
    for on in ("on", "enable all"):
        o.ok("adv %d" % (6 * 3600 * 1000))
        for cmd in ("on", "enable all", "off"):
            starts(o.cli(cmd), "OK - ", cmd)
            eq(warm(), 0, cmd)
        starts(o.cli(on), "OK - ", on)
        eq(warm(), 6 * 3600, "off, then " + on)


# ---------------------------------------------------------------- persistence

@case("LazySaveAfterDelay + LoopSavesOnceWhenClean")
def lazy_save(o):
    eq(o.cli("add"), "OK - rule 0 added", "add")
    eq(o.ok("loop"), "save=0", "t=0")
    eq(o.ok("cfg get"), "none", "no file yet")
    o.ok("time 3000")
    eq(o.ok("loop"), "save=1", "t=3000")
    saved = o.ok("cfg get")
    starts(saved, "hex=07", "saved v7")
    o.ok("time 6000")
    eq(o.ok("loop"), "save=0", "clean")
    eq(o.ok("cfg get"), saved, "unchanged")


@case("SaveLoadRoundtripPreservesConfig (via save, power cycle and the CLI)")
def roundtrip(o):
    regions(o, "TestNorth", "TestSouth", "TestNorthEast")
    eq(o.cli("ratelimit advert 5"), "OK - advert ratelimit 5h", "ratelimit")
    starts(o.cli("chan add #chan32 " + "aabbccddeeff00112233445566778899" * 2), "OK ", "chan add")
    eq(o.cli("add chan=#chan32 hops=[2,*] type=txt,data region=TestNorth,unscoped action=forward "
             "sender=^X text=^y"), "OK - rule 0 added", "add")
    before = (o.cli("get 0"), o.cli("chan list"))
    o.ok("flush")
    o.ok("reboot")
    eq(o.cli("ratelimit"), "ratelimit advert 5h; cache 0", "ratelimit restored")
    starts(o.cli(""), "on;", "enabled restored")
    eq((o.cli("get 0"), o.cli("chan list")), before, "rule and channels restored")


@case("DisabledStatePersists")
def disabled_persists(o):
    eq(o.cli("off"), "OK - filter off", "off")
    o.ok("flush")
    o.ok("reboot")
    starts(o.cli(""), "off;", "restored off")


@case("InsertReplacePersistOrderAndContent, with src=, rssi=, deadpair and spam (their settings, not what was learned)")
def new_settings_persist(o):
    for cmd in ("add hops=11", "add src=A7,11 rssi=[*,-70]", "insert 1 rssi=(-80,0) type=txt", "replace 0 hops=44",
                "disable 2", "deadpair on", "spam drop", "spam threshold 65"):
        starts(o.cli(cmd), "OK - ", cmd)
    request(o)
    before = rules(o)
    o.ok("flush")
    o.ok("reboot")
    eq(rules(o), before, "rules")
    eq(o.cli("deadpair"), "on; pairs 0/128; dead 0; refused req 0 anon 0; probes 0; timed out 0", "deadpair")
    starts(o.cli("spam"), "spam drop; threshold 65; scored 0; flagged 0; dropped 0; warming up", "spam")


@case("BeginProvisionsPublicChannelOnFreshNode")
def fresh_node(o):
    o.ok("wipe")
    eq(o.cli("chan list"), "0:Public:11", "provisioned")
    o.ok("reboot")   # nothing saved yet: provisioned again, once
    eq(o.cli("chan list"), "0:Public:11", "no duplicate")
    o.ok("flush")
    o.ok("reboot")   # loaded from the file
    eq(o.cli("chan list"), "0:Public:11", "loaded")


@case("RecoveryFromBackupSchedulesARepairSave")
def backup_repair(o):
    eq(o.cli("add type=advert"), "OK - rule 0 added", "add 0")
    o.ok("flush")
    eq(o.cli("add type=txt"), "OK - rule 1 added", "add 1")
    o.ok("flush")
    eq(o.ok("fs ls"), "/fork_cfg=450 /fork_cfg.bak=260", "canonical and backup")
    o.ok("fs rm /fork_cfg")
    o.ok("reboot")
    eq(o.cli("list"), "0: drop type=advert", "loaded the backup")
    eq(o.ok("flush"), "t=3000 save=1", "repair save")
    o.ok("reboot")
    eq(o.cli("list"), "0: drop type=advert", "repaired canonical")


# ---------------------------------------------------------------- the receive sequence (PROTOCOL.md section 5)

def _verifies(secret32, src):
    """Utils::MACThenDecrypt success: 2-byte HMAC-SHA-256 tag over block-aligned ciphertext."""
    if len(src) <= 2 or (len(src) - 2) % 16:
        return False
    return hmac.new(secret32, src[2:], hashlib.sha256).digest()[:2] == src[:2]


def model_rx(wire, snr, region, stock, node, store, ours):
    """PROTOCOL.md section 5 for a filter with no rules (every verdict is allow).
    `store` lists the filter's channels in store order as (32-byte padded key, used length). ours: our core
    refuses a login whose sender key is all zeros before it decrypts it (CORE#3), and does not relay a flood
    that already names 63 hops (PARITY #28)."""
    hdr = wire[0]
    route, ptype = hdr & 3, (hdr >> 2) & 15
    i = 1 + (4 if route in (0, 3) else 0)
    if hdr >> 6 or len(wire) < i + 1:
        return "badpkt"
    plen = wire[i]
    i += 1
    hs, cnt = (plen >> 6) + 1, plen & 63
    if plen >> 6 == 3 or cnt * hs > 64 or i + cnt * hs > len(wire) or len(wire) - i - cnt * hs > 184:
        return "badpkt"
    path = wire[i:i + cnt * hs]
    pay = wire[i + cnt * hs:]
    flood, direct = route in (0, 1), route in (2, 3)
    padded = pay + bytes(184 - len(pay)) + bytes([snr & 0xFF]) + bytes(8)
    hook = check = content = cand = dec = "-"
    consumed = False
    reach = False
    if direct and ptype == T_TRACE:
        if plen < 64:
            s = padded[8] & 3
            off, ln = plen << s, (len(pay) - 9) % 256
            reach = off < ln and padded[9 + off:9 + off + (1 << s)] == node[:1 << s]
    elif direct and ptype == 11 and pay[:1] and pay[0] & 0x80:
        pass
    elif direct and cnt > 0:
        reach = path[:hs] == node[:hs]
    else:
        if ptype in (T_GRP_TXT, T_GRP_DATA) and len(pay) >= 4:
            keys = []
            for k, used in store:
                if len(keys) < 4 and hashlib.sha256(k[:used]).digest()[0] == pay[0] and k not in keys:
                    keys.append(k)
            cand = str(len(keys))
            dec = "1" if any(_verifies(k, pay[1:]) for k in keys) else "0"
            if dec == "1":
                content = "allow"
        if (ptype == 7 and len(pay) >= 36 and pay[0] == node[0] and _verifies(bytes(32), pay[33:]) and
                not (ours and pay[1:33] == bytes(32))):
            consumed = True
        need = {3: 4, 8: 5, 0: 5, 1: 5, 2: 5, 7: 36, T_GRP_TXT: 4, T_GRP_DATA: 4, T_ADVERT: 100}
        if flood and ptype in need and len(pay) >= need[ptype] and (cnt + 1) * hs <= 64 and not consumed and not (
                ours and cnt == 63):
            reach = not (ptype == T_ADVERT and pay[:32] == node)
    relay = 0
    if reach:
        check = "allow"
        ok = stock == 1 and not (flood and region == "none")
        hook = "1" if ok else "0"
        relay = 1 if ok and not (direct and ptype in (3, 10)) else 0
    return "relay=%d hook=%s check=%s content=%s cand=%s dec=%s" % (relay, hook, check, content, cand, dec)


def _random_packet(rnd, node, keys):
    route = rnd.choice([0, 1, 1, 2, 2, 3])
    ptype = rnd.choice([0, 1, 2, 3, 4, 5, 5, 6, 7, 8, 9, 9, 10, 11, 12, 15])
    hs = rnd.choice([1, 1, 2, 3])
    cnt = rnd.choice([0, 0, 1, 2, 3, 64 // hs, 64 // hs - 1, rnd.randint(0, 64 // hs)])
    path = bytes(rnd.randrange(256) for _ in range(cnt * hs))
    if route >= 2 and cnt and rnd.random() < 0.6:
        path = node[:hs] + path[hs:]
    n = rnd.choice([0, 1, 3, 4, 5, 8, 9, 10, 35, 36, 37, 99, 100, 101, 184, rnd.randint(0, 184)])
    pay = bytearray(rnd.randrange(256) for _ in range(n))
    if ptype in (5, 6) and rnd.random() < 0.7:
        k = rnd.choice(keys)
        pay = bytearray(group_payload(k, bytes(rnd.randrange(256) for _ in range(rnd.randint(1, 60)))))
    elif ptype == 7 and rnd.random() < 0.3:
        pay = bytearray([node[0]]) + bytearray(32) + group_payload(bytes(32), b"x" * 20)[1:]
    elif ptype == 9 and len(pay) >= 9 and rnd.random() < 0.6:
        s = rnd.randint(0, 3)
        pay[8] = s | (rnd.randrange(64) << 2)
        off = cnt << s if hs == 1 else 0
        if 9 + off + (1 << s) <= len(pay):
            pay[9 + off:9 + off + (1 << s)] = node[:1 << s]
    elif ptype == 4 and rnd.random() < 0.1 and len(pay) >= 32:
        pay[:32] = node
    ver = 1 if rnd.random() < 0.05 else 0
    wire = packet(route, ptype, bytes(pay), path=path, hash_size=hs,
                  codes=(rnd.randrange(65536), rnd.randrange(65536)), ver=ver)
    if rnd.random() < 0.05:
        wire = wire[:rnd.randint(1, len(wire))]
    return wire


@case("(protocol) section 5 restated in Python agrees with the core on random packets")
def core_model(o):
    rnd = random.Random(20261201)
    node = bytes([SELF]) * 32
    starts(o.cli("chan add #a"), "OK ", "#a")
    starts(o.cli("chan add k32 " + "5a" * 32), "OK ", "k32")
    starts(o.cli("add text=^never$"), "OK ", "0")   # ours decrypts only for a rule that reads messages (PARITY #20)
    keys = [PUBLIC_PSK, hashtag_secret("#a"), bytes([0x5A]) * 32]
    store = [(k + bytes(32 - len(k)), len(k)) for k in keys]
    for n in range(3000):
        wire = _random_packet(rnd, node, keys)
        snr = rnd.randint(-128, 127)
        region = rnd.choice(["*", "none"])
        stock = rnd.randint(0, 1)
        got = o.ok("rx hex=%s snr=%d region=%s air=0 stock=%d" % (wire.hex(), snr, region, stock))
        eq(got, model_rx(wire, snr, region, stock, node, store, o.ours), "packet %d %s" % (n, wire.hex()))
    o.ok("cli off")
    pl = group_payload(PUBLIC_PSK, group_text("A", "b"))
    eq(o.ok("rx hex=%s snr=0 region=* air=0 stock=1" % packet(ROUTE_FLOOD, T_GRP_TXT, pl).hex()),
       "relay=1 hook=1 check=allow content=- cand=0 dec=0", "rules off, scorer off: no keys")


def run(exe, prelude=(), ours=False):
    """Runs every case; returns {name: problem} for the cases that failed. ours: exe is our driver, whose error
    texts are longer. prelude: commands sent first in each case, to bring it to the reference fixture's state."""
    failed = {}
    for name, ref, fn in CASES:
        with tempfile.TemporaryFile() as err:
            o = Oracle(str(exe), stderr=err)
            o.ours = ours
            problem = None
            try:
                for line in prelude:
                    o.ok(line)
                fn(o)
            except Exception as e:   # a mismatch or a protocol failure
                problem = "%s: %s" % (type(e).__name__, e)
            rc = o.close()
            err.seek(0)
            text = err.read().decode("utf-8", "replace")
            if problem is None and rc != 0:
                problem = "oracle exited with %d" % rc
            if problem is None and ("runtime error" in text or "Sanitizer" in text):
                problem = "sanitizer report"
        print("%s  %-28s %s" % ("FAIL" if problem else "ok  ", name, ref))
        if problem:
            failed[name] = problem
            print("      " + problem)
            if text.strip():
                print("      stderr:\n" + "\n".join("        " + l for l in text.splitlines()[:40]))
    print("%d/%d cases passed" % (len(CASES) - len(failed), len(CASES)))
    return failed


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--exe", help="oracle executable (default: build it)")
    ap.add_argument("--sanitize", action="store_true", help="build and use the ASan+UBSan oracle")
    args = ap.parse_args()
    exe = args.exe
    if exe is None:
        import build
        exe = build.build(sanitize=args.sanitize)
    os.environ.setdefault("ASAN_OPTIONS", "detect_leaks=0")
    os.environ.setdefault("UBSAN_OPTIONS", "print_stacktrace=1")
    return 1 if run(exe) else 0


if __name__ == "__main__":
    sys.exit(main())
