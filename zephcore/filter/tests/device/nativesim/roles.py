#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Other roles answer `jfilter` and `filter` exactly as the unmodified firmware does (native_sim builds).

    roles.py --out /work/build/filter-device [--log FILE]

Room server: the serial console (PTY). Companion: CMD_RUN_CLI_COMMAND over its TCP transport
(port 5000; the native companion has no text console). Each command goes to this tree's build and to
the unmodified tree's build (build.sh room-up/comp-up); the replies must be identical. The repeater
built with CONFIG_ZEPHCORE_PACKET_FILTER=n must answer `jfilter` with `Unknown command`, and `filter` as
ZephCore's own filter does: its status line, and its usage for `filter list`.
"""

import argparse
import pathlib
import socket
import struct
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import devlib  # noqa: E402

CMDS = ["jfilter", "jfilter list", "jfilter add type=advert", "jfilter chan list", "jfilter on", "jfilter   ",
        "jfilterx", "JFILTER", "ab|jfilter", "ab|jfilter list", "filter", "filter list", "filter add type=advert",
        "filter   ", "filterx", "FILTER", "ab|filter", "ab|filter list"]
UP_STATUS_RE = devlib.re.compile(r"> (on|off), pairs \d+/\d+, dead \d+, refused req:\d+ anon:\d+, probes \d+, "
                                 r"timed out \d+")
UP_USAGE = "Err - filter [on|off|status|dead|top|clear]"

CMD_RUN_CLI_COMMAND = 0x42
PACKET_CLI_REPLY = 0x1D


def console_replies(exe, log):
    with tempfile.TemporaryDirectory() as d:
        t = devlib.NativeTarget(exe, d, log, None)
        con = t.boot()
        out = [con.cmd(c).s for c in CMDS]
        t.stop()
    return out


def companion_replies(exe, log):
    with tempfile.TemporaryDirectory() as d:
        t = devlib.NativeTarget(exe, d, log, None)
        # NativeTarget.boot() waits for the server roles' console; start the companion by hand
        import subprocess
        import threading
        p = subprocess.Popen([exe, "--flash=%s/flash.bin" % d], cwd=d, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL)
        t.proc = p
        threading.Thread(target=t._reader, args=(p,), daemon=True).start()
        if not t.wait_out("TCP companion transport listening", 0, 20):
            t.stop()
            raise devlib.CheckError("companion did not start its TCP transport")
        s = None
        for _ in range(50):
            try:
                s = socket.create_connection(("127.0.0.1", 5000), timeout=2)
                break
            except OSError:
                time.sleep(0.1)
        if s is None:
            t.stop()
            raise devlib.CheckError("cannot connect to the companion on :5000")
        s.settimeout(3)
        buf = b""
        out = []
        for c in CMDS:
            body = bytes([CMD_RUN_CLI_COMMAND]) + c.encode()
            s.sendall(b"<" + struct.pack("<H", len(body)) + body)
            log.write("send", "companion " + c)
            reply = None
            end = time.monotonic() + 3
            while reply is None and time.monotonic() < end:
                while len(buf) >= 3 and buf[0:1] == b">":
                    n = struct.unpack("<H", buf[1:3])[0]
                    if len(buf) < 3 + n:
                        break
                    frame, buf = buf[3:3 + n], buf[3 + n:]
                    log.write("recv", "companion frame %s" % frame.hex())
                    if frame[:1] == bytes([PACKET_CLI_REPLY]):
                        reply = frame[1:].decode("latin-1")
                        break
                if reply is None:
                    try:
                        data = s.recv(4096)
                    except socket.timeout:
                        continue
                    if not data:
                        break
                    buf += data
            out.append(reply)
        s.close()
        t.stop()
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default="/work/build/filter-device", help="build.sh output directory")
    ap.add_argument("--log", default="roles.log")
    args = ap.parse_args()
    out = pathlib.Path(args.out)
    log = devlib.RunLog(args.log)
    exe = lambda v: out / v / "zephyr" / "zephcore_native_linux.exe"  # noqa: E731
    fails = 0

    def report(ok, text):
        nonlocal fails
        fails += 0 if ok else 1
        print("%s roles     %s" % ("PASS" if ok else "FAIL", text), flush=True)

    for role, ours, up, fn in (("room server", "room", "room-up", console_replies),
                               ("companion", "comp", "comp-up", companion_replies)):
        if not exe(ours).exists():
            print("SKIP roles     %s: %s not built" % (role, ours))
            continue
        a = fn(str(exe(ours)), log)
        if not exe(up).exists():
            print("SKIP roles     %s: no unmodified build (%s); replies here: %r" % (role, up, a))
            continue
        b = fn(str(exe(up)), log)
        for c, x, y in zip(CMDS, a, b):
            report(x == y and x is not None, "%s %r: %r (unmodified: %r)" % (role, c, x, y))
    if exe("rep-nofilter").exists():
        a = console_replies(str(exe("rep-nofilter")), log)
        report(a[0] == "Unknown command", "repeater without the filter answers `jfilter` with %r" % a[0])
        i = CMDS.index("filter")
        report(UP_STATUS_RE.fullmatch(a[i] or "") is not None,
               "repeater without the filter answers `filter` with ZephCore's filter status: %r" % a[i])
        i = CMDS.index("filter list")
        report(a[i] == UP_USAGE, "repeater without the filter answers `filter list` with ZephCore's usage: %r" % a[i])
    log.close()
    print("%s: %d failures" % ("FAIL" if fails else "PASS", fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
