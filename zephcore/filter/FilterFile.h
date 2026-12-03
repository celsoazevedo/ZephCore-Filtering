/*
 * SPDX-License-Identifier: MIT
 * FilterFile - the packet filter's file, <base>/filter_cfg, on the Zephyr filesystem.
 * Replaces the reference's PersistUtil.h staged save with ZephCore's atomic replace.
 */

#pragma once

#include "PacketFilter.h"

/* Boot load. With <base>/filter_cfg: load() it, or resetEmpty() when it cannot be opened. Without it, the
 * file of versions f1 and f2, <base>/filter, if it is this filter's (first byte FILTER_FILE_VERSION): load()
 * it and write <base>/filter_cfg at once, leaving the old file as it is. Upstream's FwdFilter saves to that
 * old name, so the copy must exist before any command runs. An old file that is not this filter's is left
 * alone and the filter starts as resetFresh(); one that cannot be opened or read gives resetEmpty(). */
void filterFileLoad(PacketFilter &filter, const char *base_path);

/* Write <base>/filter_cfg by atomic replace (temp, sync, rename), record by record. True when the new file
 * is in place; the caller then calls markSaved(). */
bool filterFileSave(const PacketFilter &filter, const char *base_path);
