/*
 * SPDX-License-Identifier: MIT
 * FilterFile - the packet filter's file on the Zephyr filesystem. See FilterFile.h.
 * Replaces the reference's PersistUtil.h staged save with ZephCore's atomic replace.
 */

#include "FilterFile.h"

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
		return n < 0 ? 0 : (size_t)n;
	}

private:
	struct fs_file_t *_file;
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

static void filterPath(char *path, size_t cap, const char *base_path)
{
	snprintf(path, cap, "%s/filter", base_path);
}

void filterFileLoad(PacketFilter &filter, const char *base_path)
{
	char path[48];
	filterPath(path, sizeof(path), base_path);

	/* Probe first: fs_open() of a missing path is logged at ERR by the FS layer. */
	if (!zephcore_fs_exists(path)) {
		LOG_DBG("No filter file at %s, starting fresh", path);
		filter.resetFresh();
		return;
	}

	struct fs_file_t file;
	fs_file_t_init(&file);
	int rc = fs_open(&file, path, FS_O_READ);
	if (rc < 0) {
		LOG_ERR("open %s failed: %d, filter empty", path, rc);
		filter.resetEmpty();
		return;
	}
	FsReader in(&file);
	FilterLoadResult res = filter.load(in);
	fs_close(&file);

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
}

static bool writeFilter(struct fs_file_t *file, void *ctx)
{
	FsWriter out(file);
	return static_cast<const PacketFilter *>(ctx)->save(out);
}

bool filterFileSave(const PacketFilter &filter, const char *base_path)
{
	char path[48];
	filterPath(path, sizeof(path), base_path);

	if (!zephcore_fs_atomic_write(path, writeFilter, const_cast<PacketFilter *>(&filter), "filter")) {
		return false;
	}
	LOG_INF("Saved filter to %s", path);
	return true;
}
