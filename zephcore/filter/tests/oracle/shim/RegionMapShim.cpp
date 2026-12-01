/*
 * SPDX-License-Identifier: MIT
 * Filter oracle: the RegionMap members the filter and the oracle use, with the
 * semantics of the reference's src/helpers/RegionMap.cpp at the pinned commit.
 * The real file is not linked: it needs transport keys, Stream::printf and a
 * file format the oracle has no use for. The reference's own test stub
 * (RegionMapStub.cpp) is not used either: it resolves prefixes differently.
 */

#include <helpers/RegionMap.h>
#include <helpers/TxtDataHelpers.h>

#include <string.h>

RegionMap::RegionMap(TransportKeyStore &store) : _store(&store)
{
	next_id = 1;
	num_regions = 0;
	default_id = home_id = 0;
	wildcard.id = wildcard.parent = 0;
	wildcard.flags = 0;
	strcpy(wildcard.name, "*");
}

bool RegionMap::is_name_char(uint8_t c)
{
	return c == '-' || c == '$' || c == '#' || (c >= '0' && c <= '9') || c >= 'A';
}

static const char *skipHash(const char *name)
{
	return *name == '#' ? name + 1 : name;
}

RegionEntry *RegionMap::findByName(const char *name)
{
	if (strcmp(name, "*") == 0) {
		return &wildcard;
	}
	if (*name == '#') {
		name++;
	}
	for (int i = 0; i < num_regions; i++) {
		if (strcmp(name, skipHash(regions[i].name)) == 0) {
			return &regions[i];
		}
	}
	return NULL;
}

/* An exact name wins; otherwise the last region the prefix matches. */
RegionEntry *RegionMap::findByNamePrefix(const char *prefix)
{
	if (strcmp(prefix, "*") == 0) {
		return &wildcard;
	}
	if (*prefix == '#') {
		prefix++;
	}
	RegionEntry *partial = NULL;
	for (int i = 0; i < num_regions; i++) {
		const char *name = skipHash(regions[i].name);
		if (strcmp(prefix, name) == 0) {
			return &regions[i];
		}
		if (strncmp(prefix, name, strlen(prefix)) == 0) {
			partial = &regions[i];
		}
	}
	return partial;
}

RegionEntry *RegionMap::putRegion(const char *name, uint16_t parent_id, uint16_t id)
{
	for (const char *sp = name; *sp; sp++) {
		if (!is_name_char(*sp)) {
			return NULL;
		}
	}
	RegionEntry *region = findByName(name);
	if (region) {
		if (region->id == parent_id) {
			return NULL;
		}
		region->parent = parent_id;
	} else {
		if (id == 0 && num_regions >= MAX_REGION_ENTRIES) {
			return NULL;
		}
		region = &regions[num_regions++];
		region->flags = REGION_DENY_FLOOD;
		region->id = id == 0 ? next_id++ : id;
		StrHelper::strncpy(region->name, name, sizeof(region->name));
		region->parent = parent_id;
	}
	return region;
}
