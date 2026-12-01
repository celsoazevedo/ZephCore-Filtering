/*
 * SPDX-License-Identifier: MIT
 * FilterFile - the packet filter's file, <base>/filter, on the Zephyr filesystem.
 * Replaces the reference's PersistUtil.h staged save with ZephCore's atomic replace.
 */

#pragma once

#include "PacketFilter.h"

/* Boot load: resetFresh() when the file does not exist, resetEmpty() when it exists but cannot be
 * opened, otherwise load(). */
void filterFileLoad(PacketFilter &filter, const char *base_path);

/* Write the file by atomic replace (temp, sync, rename), record by record. True when the new file is in
 * place; the caller then calls markSaved(). */
bool filterFileSave(const PacketFilter &filter, const char *base_path);
