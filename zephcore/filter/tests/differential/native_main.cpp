/*
 * SPDX-License-Identifier: MIT
 * Native driver: ZephCore's packet filter on ZephCore's mesh core behind the line protocol of
 * tests/oracle/PROTOCOL.md, reading commands from stdin and writing one response line per command.
 *
 * Region names resolve through the real helpers/RegionMap.cpp. The restatement native_driver.h carries for
 * builds without it (RuleRegionTable) runs beside it, and any disagreement aborts the program.
 */

#include "native_driver.h"
#include "native_identity.h"

#include <helpers/RegionMap.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <iostream>
#include <string>

namespace {

using filter_test::FilterMeshRegion;

/* The real RegionMap, with each entry mirrored as the FilterMeshRegion the mesh reads. */
class RealRegionTable final : public native::RegionTable {
public:
	bool put(const char *name) override
	{
		const bool ok = _map.putRegion(name, 0) != NULL;
		refresh();
		return ok;
	}

	const FilterMeshRegion *wildcard() override { return &_wild; }

	const FilterMeshRegion *byStoredName(const char *name) override
	{
		for (int i = 0; i < _map.getCount(); i++) {
			if (strcmp(name, _map.getByIdx(i)->name) == 0) return &_copy[i];
		}
		return NULL;
	}

	/* RepeaterFilter.cpp RegionResolver::resolveRegion() */
	const char *resolveRegion(const char *typed) override
	{
		RegionEntry *r = _map.findByNamePrefix(typed);
		return r ? r->name : NULL;
	}

private:
	TransportKeyStore _keys;
	RegionMap _map{_keys};
	FilterMeshRegion _copy[MAX_REGION_ENTRIES];
	FilterMeshRegion _wild = mirror(_map.getWildcard());

	static FilterMeshRegion mirror(const RegionEntry &e)
	{
		FilterMeshRegion r;
		r.id = e.id;
		memcpy(r.name, e.name, sizeof(r.name));
		return r;
	}

	void refresh()
	{
		for (int i = 0; i < _map.getCount(); i++) _copy[i] = mirror(*_map.getByIdx(i));
		_wild = mirror(_map.getWildcard());
	}
};

/* Both tables, compared on every call. */
class CheckedRegionTable final : public native::RegionTable {
public:
	bool put(const char *name) override
	{
		const bool a = _real.put(name);
		const bool b = _rule.put(name);
		if (a != b) fail("put", name);
		return a;
	}

	const FilterMeshRegion *wildcard() override
	{
		same("wildcard", "*", _real.wildcard(), _rule.wildcard());
		return _real.wildcard();
	}

	const FilterMeshRegion *byStoredName(const char *name) override
	{
		const FilterMeshRegion *a = _real.byStoredName(name);
		same("byStoredName", name, a, _rule.byStoredName(name));
		return a;
	}

	const char *resolveRegion(const char *typed) override
	{
		const char *a = _real.resolveRegion(typed);
		const char *b = _rule.resolveRegion(typed);
		if ((a == NULL) != (b == NULL) || (a != NULL && strcmp(a, b) != 0)) fail("resolveRegion", typed);
		return a;
	}

private:
	RealRegionTable _real;
	native::RuleRegionTable _rule;

	[[noreturn]] static void fail(const char *what, const char *arg)
	{
		fprintf(stderr, "native: RegionMap and its restatement disagree on %s(\"%s\")\n", what, arg);
		abort();
	}

	static void same(const char *what, const char *arg, const FilterMeshRegion *a, const FilterMeshRegion *b)
	{
		if ((a == NULL) != (b == NULL)) fail(what, arg);
		if (a != NULL && (a->id != b->id || strcmp(a->name, b->name) != 0)) fail(what, arg);
	}
};

}

int main()
{
	/* The build's capacities (FilterConfig.h), for a harness comparing two drivers. */
	fprintf(stderr, "capacity rules=%d channels=%d bucket=%d pairs=%d spam=%d\n", FILTER_MAX_RULES,
		FILTER_MAX_CHANNELS, FILTER_ADVERT_BUCKET_BYTES, FILTER_DEADPAIR_SLOTS, FILTER_SPAM);
	static CheckedRegionTable regions;
	static native::NativeDriver driver(regions);
	const std::string bad = driver.handle("selftest");
	if (bad.compare(0, 3, "ok ") != 0) {
		fprintf(stderr, "native: crypto selftest failed: %s\n", bad.c_str());
		return 2;
	}

	std::string line;
	while (std::getline(std::cin, line)) {
		const std::string reply = driver.handle(line);
		fputs(reply.c_str(), stdout);
		fputc('\n', stdout);
		fflush(stdout);
	}
	const native::Tally &t = driver.tally;
	fprintf(stderr,
		"native-tally fresh=%lu loaded=%lu salvaged=%lu unknownver=%lu damaged=%lu limdrops=%lu aborts=%lu "
		"tpass=%lu saves=%lu\n",
		t.boots_fresh, t.boots_loaded, t.boots_salvaged, t.boots_unknown, t.boots_damaged, t.limiter_drops,
		t.budget_aborts, t.throttle_passes, t.saves);
	return 0;
}
