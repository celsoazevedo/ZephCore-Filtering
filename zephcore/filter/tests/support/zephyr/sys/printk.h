/*
 * SPDX-License-Identifier: MIT
 * Host stand-in for Zephyr's printk: formats to stderr.
 */

#pragma once

#include <stdarg.h>
#include <stdio.h>

__attribute__((format(printf, 1, 2))) inline void printk(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
}
