/*
 * SPDX-License-Identifier: MIT
 * FilterFile - the packet filter's file, <base>/jfilter, on the Zephyr filesystem.
 * Replaces the reference's PersistUtil.h staged save with ZephCore's atomic replace.
 */

#pragma once

#include "PacketFilter.h"

/* Boot load. A file counts as absent only when fs_stat() says so (-ENOENT); any other stat error gives
 * resetEmpty(), and nothing is written or deleted, so the next boot tries again.
 * With <base>/jfilter: load() it, or resetEmpty() when it cannot be opened; once it is read whole, delete a
 * <base>/filter_cfg left by a downgrade. Without it, move an older file: <base>/filter_cfg (1.18.3-f1 to
 * 1.19.0-f1) if there is one, else <base>/filter (f1 and f2) if it is this filter's (first byte
 * FILTER_FILE_VERSION). load() it and write <base>/jfilter at once; only then delete filter_cfg. The old file
 * of f1 and f2 is never touched: upstream's FwdFilter replaces it at its own boot load, which must come after
 * this one. If the write fails, nothing is deleted and the state counts as an edit, so the deferred save
 * tries again. An old file of f1 and f2 that is not this filter's is left alone and the filter starts as
 * resetFresh(); an older file that cannot be opened, or fails a read, gives resetEmpty(), and nothing is
 * written or deleted. */
void filterFileLoad(PacketFilter &filter, const char *base_path);

/* Write <base>/jfilter by atomic replace (temp, sync, rename), record by record. True when the new file
 * is in place; the caller then calls markSaved(). */
bool filterFileSave(const PacketFilter &filter, const char *base_path);
