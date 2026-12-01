#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Make the native build look like a board on a serial port, to run check.py's --port path.

    serial_harness.py --exe EXE --workdir DIR --link /tmp/filter-tty

Keeps the native repeater running on one flash image and points the symlink --link at its PTY. When
the firmware reboots (`reboot`, `erase`: the native_sim reboot stub ends the process) it is started
again and the link moves to the new PTY, as a USB serial port disappears and comes back. Runs until
killed. The process output goes to DIR/harness.log.
"""

import argparse
import os
import pathlib
import re
import signal
import subprocess
import sys
import time


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--exe", required=True)
    ap.add_argument("--workdir", required=True)
    ap.add_argument("--link", required=True)
    ap.add_argument("--fresh", action="store_true", help="start from an empty flash image")
    args = ap.parse_args()
    wd = pathlib.Path(args.workdir)
    wd.mkdir(parents=True, exist_ok=True)
    flash = wd / "flash.bin"
    if args.fresh and flash.exists():
        flash.unlink()
    log = open(wd / "harness.log", "a", buffering=1)
    proc = None

    def stop(*_):
        if proc and proc.poll() is None:
            proc.kill()
        try:
            os.unlink(args.link)
        except OSError:
            pass
        sys.exit(0)

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    boots = 0
    while True:
        proc = subprocess.Popen([args.exe, "--flash=%s" % flash, "--wait_uart"], cwd=str(wd),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        boots += 1
        log.write("=== boot %d at %.3f\n" % (boots, time.time()))
        for raw in proc.stdout:
            line = raw.decode("latin-1").rstrip("\n")
            log.write(line + "\n")
            m = re.search(r"connected to pseudotty: (/dev/pts/\d+)", line)
            if m:
                tmp = args.link + ".new"
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                os.symlink(m.group(1), tmp)
                os.replace(tmp, args.link)
        proc.wait()
        log.write("=== exit %s\n" % proc.returncode)
        try:
            os.unlink(args.link)
        except OSError:
            pass
        time.sleep(0.5)


if __name__ == "__main__":
    main()
