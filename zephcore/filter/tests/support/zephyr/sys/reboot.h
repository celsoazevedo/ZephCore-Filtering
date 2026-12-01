/*
 * SPDX-License-Identifier: MIT
 * Host stand-in for Zephyr's sys_reboot: a reboot request ends the test case
 * with an exception (Utils::cryptoPanicReboot reaches it).
 */

#pragma once

#include <stdexcept>

#define SYS_REBOOT_WARM 0
#define SYS_REBOOT_COLD 1

[[noreturn]] inline void sys_reboot(int type)
{
	throw std::runtime_error(type == SYS_REBOOT_COLD ? "sys_reboot(SYS_REBOOT_COLD)" : "sys_reboot(SYS_REBOOT_WARM)");
}
