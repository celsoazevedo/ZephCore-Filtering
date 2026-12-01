/*
 * SPDX-License-Identifier: MIT
 * Native driver: the slice of Zephyr's fs API that helpers/compat/ZephyrFS.h declares with, so the real
 * helpers/RegionMap.cpp compiles on the host. Nothing here touches a filesystem (see host_fs.cpp).
 */

#pragma once

#include <stdint.h>

struct fs_file_t {
	void *filep;
};

typedef uint8_t fs_mode_t;

#define FS_O_READ   0x01
#define FS_O_WRITE  0x02
#define FS_O_CREATE 0x10

static inline void fs_file_t_init(struct fs_file_t *zfp)
{
	zfp->filep = 0;
}
