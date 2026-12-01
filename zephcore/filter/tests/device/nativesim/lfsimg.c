/*
 * SPDX-License-Identifier: MIT
 * lfsimg - read and change files in a native_sim flash image offline, with the littlefs the firmware
 * links. Test tool only: never run it on an image a running firmware has mapped.
 *
 *   lfsimg IMAGE ls                  every file: "<path> <size>"
 *   lfsimg IMAGE get PATH            file bytes to stdout (exit 2 if absent)
 *   lfsimg IMAGE put PATH            file bytes from stdin (replaces)
 *   lfsimg IMAGE rm PATH
 *   lfsimg IMAGE df                  "used=<blocks> total=<blocks> block=<bytes>"
 *
 * Geometry (env, defaults are the linux_common.overlay partition and filesystem.dtsi):
 *   LFS_OFFSET=0x100000 LFS_SIZE=0x80000 LFS_BLOCK=4096
 */

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "lfs.h"

static int img_fd;
static long long img_off;

static int bd_read(const struct lfs_config *c, lfs_block_t b, lfs_off_t off, void *buf, lfs_size_t n)
{
	ssize_t r = pread(img_fd, buf, n, img_off + (long long)b * c->block_size + off);
	return r == (ssize_t)n ? 0 : LFS_ERR_IO;
}

static int bd_prog(const struct lfs_config *c, lfs_block_t b, lfs_off_t off, const void *buf, lfs_size_t n)
{
	ssize_t r = pwrite(img_fd, buf, n, img_off + (long long)b * c->block_size + off);
	return r == (ssize_t)n ? 0 : LFS_ERR_IO;
}

static int bd_erase(const struct lfs_config *c, lfs_block_t b)
{
	static unsigned char ff[65536];
	memset(ff, 0xff, c->block_size);
	return pwrite(img_fd, ff, c->block_size, img_off + (long long)b * c->block_size) ==
		       (ssize_t)c->block_size ? 0 : LFS_ERR_IO;
}

static int bd_sync(const struct lfs_config *c)
{
	(void)c;
	return fsync(img_fd) == 0 ? 0 : LFS_ERR_IO;
}

static long long envnum(const char *name, long long def)
{
	const char *v = getenv(name);
	return v ? strtoll(v, NULL, 0) : def;
}

static int walk(lfs_t *lfs, const char *dir)
{
	lfs_dir_t d;
	struct lfs_info info;
	if (lfs_dir_open(lfs, &d, dir) < 0) return 1;
	while (lfs_dir_read(lfs, &d, &info) > 0) {
		if (!strcmp(info.name, ".") || !strcmp(info.name, "..")) continue;
		char path[512];
		snprintf(path, sizeof(path), "%s%s%s", dir, strcmp(dir, "/") ? "/" : "", info.name);
		if (info.type == LFS_TYPE_DIR) {
			printf("%s/ dir\n", path);
			walk(lfs, path);
		} else {
			printf("%s %lu\n", path, (unsigned long)info.size);
		}
	}
	lfs_dir_close(lfs, &d);
	return 0;
}

int main(int argc, char **argv)
{
	if (argc < 3) {
		fprintf(stderr, "usage: lfsimg IMAGE ls|get PATH|put PATH|rm PATH|df\n");
		return 64;
	}
	const char *cmd = argv[2];
	int writing = !strcmp(cmd, "put") || !strcmp(cmd, "rm");
	img_fd = open(argv[1], writing ? O_RDWR : O_RDONLY);
	if (img_fd < 0) {
		perror(argv[1]);
		return 1;
	}
	img_off = envnum("LFS_OFFSET", 0x100000);
	const long long size = envnum("LFS_SIZE", 0x80000);
	const long long block = envnum("LFS_BLOCK", 4096);

	static unsigned char rbuf[64], pbuf[64], lbuf[32];
	struct lfs_config cfg = {
		.read = bd_read, .prog = bd_prog, .erase = bd_erase, .sync = bd_sync,
		.read_size = 16, .prog_size = 16, .block_size = (lfs_size_t)block,
		.block_count = (lfs_size_t)(size / block), .block_cycles = 512,
		.cache_size = 64, .lookahead_size = 32,
		.read_buffer = rbuf, .prog_buffer = pbuf, .lookahead_buffer = lbuf,
	};
	lfs_t lfs;
	int rc = lfs_mount(&lfs, &cfg);
	if (rc < 0) {
		fprintf(stderr, "mount failed: %d\n", rc);
		return 1;
	}

	int ret = 0;
	if (!strcmp(cmd, "ls")) {
		ret = walk(&lfs, "/");
	} else if (!strcmp(cmd, "df")) {
		lfs_ssize_t used = lfs_fs_size(&lfs);
		printf("used=%ld total=%lu block=%lu\n", (long)used, (unsigned long)cfg.block_count,
		       (unsigned long)cfg.block_size);
	} else if (argc >= 4 && !strcmp(cmd, "get")) {
		lfs_file_t f;
		static unsigned char fbuf[64];
		struct lfs_file_config fc = {.buffer = fbuf};
		if (lfs_file_opencfg(&lfs, &f, argv[3], LFS_O_RDONLY, &fc) < 0) {
			ret = 2;
		} else {
			unsigned char buf[4096];
			lfs_ssize_t n;
			while ((n = lfs_file_read(&lfs, &f, buf, sizeof(buf))) > 0) fwrite(buf, 1, n, stdout);
			lfs_file_close(&lfs, &f);
		}
	} else if (argc >= 4 && !strcmp(cmd, "put")) {
		lfs_file_t f;
		static unsigned char fbuf[64];
		struct lfs_file_config fc = {.buffer = fbuf};
		if (lfs_file_opencfg(&lfs, &f, argv[3], LFS_O_WRONLY | LFS_O_CREAT | LFS_O_TRUNC, &fc) < 0) {
			ret = 1;
		} else {
			unsigned char buf[4096];
			size_t n;
			while ((n = fread(buf, 1, sizeof(buf), stdin)) > 0) {
				if (lfs_file_write(&lfs, &f, buf, n) != (lfs_ssize_t)n) ret = 1;
			}
			if (lfs_file_close(&lfs, &f) < 0) ret = 1;
		}
	} else if (argc >= 4 && !strcmp(cmd, "rm")) {
		rc = lfs_remove(&lfs, argv[3]);
		ret = (rc < 0 && rc != LFS_ERR_NOENT) ? 1 : 0;
	} else {
		fprintf(stderr, "bad command\n");
		ret = 64;
	}
	lfs_unmount(&lfs);
	close(img_fd);
	return ret;
}
