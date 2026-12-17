/*
 * SPDX-License-Identifier: MIT
 * FilterFile - the packet filter's file on the Zephyr filesystem. See FilterFile.h.
 * Replaces the reference's PersistUtil.h staged save with ZephCore's atomic replace.
 */

#include "FilterFile.h"

#include <errno.h>
#include <stdio.h>
#include <zephyr/fs/fs.h>
#include <zephyr/logging/log.h>

#include <adapters/datastore/ZephyrFsUtil.h>

LOG_MODULE_REGISTER(zephcore_filter_file, CONFIG_ZEPHCORE_DATASTORE_LOG_LEVEL);

namespace {

class FsReader final : public FilterReader {
public:
	explicit FsReader(struct fs_file_t *file) : _file(file) {}

	size_t read(uint8_t *buf, size_t len) override
	{
		ssize_t n = fs_read(_file, buf, len);
		if (n < 0) {
			_failed = true;
			return 0;
		}
		return (size_t)n;
	}

	/* An fs_read() failed: what load() took for the end of the file may not be. */
	bool failed() const { return _failed; }

private:
	struct fs_file_t *_file;
	bool _failed = false;
};

class FsWriter final : public FilterWriter {
public:
	explicit FsWriter(struct fs_file_t *file) : _file(file) {}

	bool write(const uint8_t *buf, size_t len) override
	{
		ssize_t n = fs_write(_file, buf, len);
		return n >= 0 && (size_t)n == len;
	}

private:
	struct fs_file_t *_file;
};

} /* namespace */

/* This filter's file; the one of 1.18.3-f1 to 1.19.0-f1; and the one of f1 and f2, which upstream's FwdFilter
 * now saves to. */
#define FILTER_FILE_NAME        "jfilter"
#define FILTER_PREV_FILE_NAME   "filter_cfg"
#define FILTER_LEGACY_FILE_NAME "filter"

static void filterPath(char *path, size_t cap, const char *base_path, const char *name)
{
	snprintf(path, cap, "%s/%s", base_path, name);
}

/* fs_stat() of path: 0, -ENOENT when absent, or another error. Not inlined, so one fs_dirent is on the stack
 * at a time. */
static __noinline int statFile(const char *path)
{
	struct fs_dirent ent;

	return fs_stat(path, &ent);
}

/* load() from an open file, logging what was lost. False when an fs_read() failed, for the caller to log. */
static bool loadFrom(PacketFilter &filter, struct fs_file_t *file, const char *path)
{
	FsReader in(file);
	FilterLoadResult res = filter.load(in);

	if (in.failed()) return false;
	switch (res) {
	case FilterLoadResult::Loaded:
		break;
	case FilterLoadResult::Salvaged:
		LOG_WRN("%s damaged: kept %d rules, %d channels", path, filter.numRules(),
			filter.numChannels());
		break;
	case FilterLoadResult::UnknownVersion:
		LOG_WRN("%s has an unknown version, filter empty", path);
		break;
	case FilterLoadResult::Damaged:
		LOG_WRN("%s header damaged, filter empty", path);
		break;
	}
	return true;
}

/* Delete <base>/filter_cfg once <base>/jfilter holds the settings. A failure leaves it for the next boot. */
static void removePrev(const char *base_path)
{
	char path[48];
	filterPath(path, sizeof(path), base_path, FILTER_PREV_FILE_NAME);

	int rc = statFile(path);
	if (rc == -ENOENT) return;
	if (rc == 0) rc = fs_unlink(path);
	if (rc < 0) {
		LOG_ERR("remove %s failed: %d", path, rc);
		return;
	}
	LOG_INF("Removed %s", path);
}

/* An older file `name`: loaded, then written to the new name; then deleted, unless it is the old file of f1
 * and f2 (`legacy`). False when there is none, or a legacy one is not this filter's (upstream's FwdFilter table
 * starts with 'F'). */
static bool migrateFrom(PacketFilter &filter, const char *base_path, const char *name, bool legacy)
{
	char path[48];
	filterPath(path, sizeof(path), base_path, name);

	int rc = statFile(path);
	if (rc == -ENOENT) return false;
	if (rc < 0) {
		LOG_ERR("stat %s failed: %d, filter empty", path, rc);
		filter.resetEmpty();
		return true;
	}

	struct fs_file_t file;
	fs_file_t_init(&file);
	rc = fs_open(&file, path, FS_O_READ);
	if (rc < 0) {
		LOG_ERR("open %s failed: %d, filter empty", path, rc);
		filter.resetEmpty();
		return true;
	}
	bool read_ok;
	if (legacy) {
		uint8_t version = 0;
		ssize_t n = fs_read(&file, &version, 1);
		if (n >= 0 && !(n == 1 && version == FILTER_FILE_VERSION)) {
			fs_close(&file);
			LOG_INF("%s is not this filter's, left alone", path);
			return false;
		}
		read_ok = n == 1 && fs_seek(&file, 0, FS_SEEK_SET) == 0 && loadFrom(filter, &file, path);
	} else {
		read_ok = loadFrom(filter, &file, path);
	}
	fs_close(&file);
	if (!read_ok) {
		LOG_ERR("read %s failed, filter empty", path);
		filter.resetEmpty();
		return true;
	}

	if (filterFileSave(filter, base_path)) {
		filter.markSaved();
		LOG_INF("Moved filter config from %s", path);
		if (!legacy) removePrev(base_path);
	} else {
		/* An edit that changes nothing, so the deferred save tries once more. */
		filter.setAdvertRatelimit(filter.advertRatelimit());
	}
	return true;
}

void filterFileLoad(PacketFilter &filter, const char *base_path)
{
	char path[48];
	filterPath(path, sizeof(path), base_path, FILTER_FILE_NAME);

	/* Probe first: fs_open() of a missing path is logged at ERR by the FS layer. Only a file known to be
	 * absent moves an older one; any other error leaves them all alone for the next boot. */
	int rc = statFile(path);
	if (rc == -ENOENT) {
		if (migrateFrom(filter, base_path, FILTER_PREV_FILE_NAME, false)) return;
		if (migrateFrom(filter, base_path, FILTER_LEGACY_FILE_NAME, true)) return;
		LOG_DBG("No filter file at %s, starting fresh", path);
		filter.resetFresh();
		return;
	}
	if (rc < 0) {
		LOG_ERR("stat %s failed: %d, filter empty", path, rc);
		filter.resetEmpty();
		return;
	}

	struct fs_file_t file;
	fs_file_t_init(&file);
	rc = fs_open(&file, path, FS_O_READ);
	if (rc < 0) {
		LOG_ERR("open %s failed: %d, filter empty", path, rc);
		filter.resetEmpty();
		return;
	}
	bool read_ok = loadFrom(filter, &file, path);
	fs_close(&file);
	if (!read_ok) {
		LOG_ERR("read %s failed: kept %d rules, %d channels", path, filter.numRules(), filter.numChannels());
		return;
	}
	/* left by a downgrade to 1.19.0-f1 or older and an upgrade again */
	removePrev(base_path);
}

static bool writeFilter(struct fs_file_t *file, void *ctx)
{
	FsWriter out(file);
	return static_cast<const PacketFilter *>(ctx)->save(out);
}

bool filterFileSave(const PacketFilter &filter, const char *base_path)
{
	char path[48];
	filterPath(path, sizeof(path), base_path, FILTER_FILE_NAME);

	if (!zephcore_fs_atomic_write(path, writeFilter, const_cast<PacketFilter *>(&filter), "filter")) {
		return false;
	}
	LOG_INF("Saved filter to %s", path);
	return true;
}
