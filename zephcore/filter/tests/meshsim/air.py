# SPDX-License-Identifier: MIT
"""The simulated air: connects native firmware processes that use the lora_inject test radio.

Each firmware node has its own lora_inject files: the air tails the node's transmit log
(--lora-inject-tx) and appends receptions to the rx file of every node in range (--lora-inject-rx).
Virtual nodes are Python objects that transmit given bytes and keep what reaches them.

Models (all simple, and stated in README.md):
- Range: an undirected link list with a fixed SNR and RSSI per link; links can be switched at runtime.
- Airtime: the Semtech SX127x/SX126x time-on-air formula lora_inject uses (explicit header, CRC on).
  A reception is delivered at the end of the sender's airtime.
- Loss: per link, a probability; each decision is a hash of the seed, sender, receiver, packet bytes
  and how often that sender has sent those bytes, so it does not depend on event order.
- Collisions: two receptions that overlap in time at one receiver are both lost; with capture_db set,
  the stronger survives if it is at least that many dB above the other.
- Half duplex: a node that transmits at any time during a reception loses it (the firmware is also
  deaf while its own transmit runs, and logs that).

Standard library only.
"""

import hashlib
import json
import os
import threading
import time


def airtime_ms(length, sf=7, bw_khz=62.5, cr=5, preamble=None):
    """lora_inject.c inject_airtime(): Semtech time on air, explicit header, CRC on, in ms (rounded up)."""
    bw_hz = int(bw_khz * 1000)
    cr_idx = cr - 4                      # 4/5 -> 1 (Zephyr's CR_4_5)
    if preamble is None:
        preamble = 32 if sf <= 8 else 16     # LoRaRadio.cpp preambleLengthForSF()
    de = 1 if (sf >= 11 and bw_hz <= 125000) else 0
    t_sym_us = (1 << sf) * 1000000 // bw_hz
    num = 8 * length - 4 * sf + 28 + 16
    den = 4 * (sf - 2 * de)
    payload_sym = 8
    if num > 0:
        payload_sym += ((num + den - 1) // den) * (cr_idx + 4)
    us = t_sym_us * (4 * preamble + 17) // 4 + t_sym_us * payload_sym
    return max(1, (us + 999) // 1000)


class Tx:
    __slots__ = ("id", "sender", "t0", "t1", "wire", "nth")

    def __init__(self, id_, sender, t0, t1, wire, nth):
        self.id, self.sender, self.t0, self.t1, self.wire, self.nth = id_, sender, t0, t1, wire, nth


class Delivery:
    __slots__ = ("tx", "receiver", "t", "status")

    def __init__(self, tx, receiver, t, status):
        self.tx, self.receiver, self.t, self.status = tx, receiver, t, status


class Port:
    """One node's radio as the air sees it."""

    def __init__(self, name, rx_path=None, tx_path=None):
        self.name = name
        self.rx_path = rx_path
        self.tx_path = tx_path
        self.virtual = rx_path is None
        self.tx_off = 0
        self.partial = b""
        self.inbox = []           # virtual nodes: (t, wire, snr)
        self.fw_rx = []           # firmware nodes: (t, wire, "ok"|"deaf") as lora_inject logged them


class Air:
    def __init__(self, seed, log_path=None, sf=7, bw_khz=62.5, cr=5, capture_db=None, collisions=True,
                 poll_s=0.002):
        self.seed = seed
        self.sf, self.bw_khz, self.cr = sf, bw_khz, cr
        self.capture_db = capture_db
        self.collisions = collisions
        self.poll_s = poll_s
        self.ports = {}
        self.links = {}
        self.txs = []
        self.pending = []
        self.deliveries = []
        self.sent_count = {}
        self.lock = threading.RLock()
        self.t0 = time.monotonic()
        self.log = open(log_path, "w") if log_path else None
        self.stop_ev = threading.Event()
        self.thread = None
        self.last_activity = time.monotonic()

    # ------------------------------------------------------------ topology

    def add_firmware(self, name, rx_path, tx_path):
        with self.lock:
            p = Port(name, str(rx_path), str(tx_path))
            p.tx_off = os.path.getsize(tx_path) if os.path.exists(tx_path) else 0
            self.ports[name] = p

    def add_virtual(self, name):
        with self.lock:
            self.ports[name] = Port(name)

    def link(self, a, b, snr=8, rssi=-80, loss=0.0, up=True):
        with self.lock:
            self.links[frozenset((a, b))] = {"snr": snr, "rssi": rssi, "loss": loss, "up": up}

    def set_up(self, a, b, up):
        with self.lock:
            self.links[frozenset((a, b))]["up"] = up
            self._event({"ev": "link", "a": a, "b": b, "up": up})

    def set_loss(self, loss):
        with self.lock:
            for l in self.links.values():
                l["loss"] = loss
            self._event({"ev": "loss", "p": loss})

    def neighbours(self, name):
        out = []
        for k, l in self.links.items():
            if name in k and l["up"]:
                (other,) = k - {name}
                out.append((other, l))
        return out

    def in_range(self, a, b):
        l = self.links.get(frozenset((a, b)))
        return l if l and l["up"] else None

    # ------------------------------------------------------------ running

    def start(self):
        self.thread = threading.Thread(target=self._run, name="air", daemon=True)
        self.thread.start()

    def stop(self):
        self.stop_ev.set()
        if self.thread:
            self.thread.join(2)
        if self.log:
            self.log.close()
            self.log = None

    def now(self):
        return time.monotonic() - self.t0

    def _event(self, d):
        if self.log:
            d["t"] = round(self.now(), 4)
            self.log.write(json.dumps(d) + "\n")
            self.log.flush()

    def transmit(self, sender, wire):
        """A virtual node starts transmitting now."""
        with self.lock:
            self._start_tx(sender, wire)

    def _start_tx(self, sender, wire):
        t0 = self.now()
        key = (sender, wire)
        nth = self.sent_count.get(key, 0)
        self.sent_count[key] = nth + 1
        tx = Tx(len(self.txs), sender, t0, t0 + airtime_ms(len(wire), self.sf, self.bw_khz, self.cr) / 1000.0,
                wire, nth)
        self.txs.append(tx)
        self.pending.append(tx)
        self.last_activity = time.monotonic()
        self._event({"ev": "tx", "id": tx.id, "from": sender, "air_ms": round((tx.t1 - tx.t0) * 1000),
                     "hex": wire.hex()})

    def _poll_files(self):
        for p in self.ports.values():
            if p.virtual:
                continue
            try:
                with open(p.tx_path, "rb") as f:
                    f.seek(p.tx_off)
                    data = f.read()
            except FileNotFoundError:
                continue
            if not data:
                continue
            p.tx_off += len(data)
            data = p.partial + data
            lines = data.split(b"\n")
            p.partial = lines.pop()
            for line in lines:
                f = line.decode("latin-1").split()
                if len(f) >= 3 and f[0] == "tx":
                    self._start_tx(p.name, bytes.fromhex(f[2]))
                elif len(f) >= 4 and f[0] == "rx":
                    p.fw_rx.append((self.now(), bytes.fromhex(f[2]), f[3]))
                    if f[3] != "ok":
                        self._event({"ev": "fw-deaf", "node": p.name, "hex": f[2]})

    def _lost(self, tx, rx, link):
        if link["loss"] > 0:
            h = hashlib.sha256(("%d|%s|%s|%s|%d" % (self.seed, tx.sender, rx, tx.wire.hex(), tx.nth)).encode())
            if int.from_bytes(h.digest()[:8], "big") / 2.0 ** 64 < link["loss"]:
                return "loss"
        for o in self.txs[-64:]:
            if o is tx or o.t1 <= tx.t0 or o.t0 >= tx.t1:
                continue
            if o.sender == rx:
                return "halfduplex"
            if not self.collisions or o.sender == tx.sender:
                continue
            ol = self.in_range(o.sender, rx)
            if ol is None:
                continue
            if self.capture_db is not None and link["snr"] >= ol["snr"] + self.capture_db:
                continue
            return "collision"
        return None

    def _deliver(self, tx):
        for rx, link in self.neighbours(tx.sender):
            if rx not in self.ports:
                continue
            why = self._lost(tx, rx, link)
            d = Delivery(tx, rx, self.now(), why or "ok")
            self.deliveries.append(d)
            self._event({"ev": "rx", "id": tx.id, "to": rx, "status": d.status})
            if why:
                continue
            p = self.ports[rx]
            if p.virtual:
                p.inbox.append((self.now(), tx.wire, link["snr"]))
            else:
                with open(p.rx_path, "a") as f:
                    f.write("rx %s %d %d\n" % (tx.wire.hex(), link["snr"], link["rssi"]))

    def _run(self):
        while not self.stop_ev.is_set():
            with self.lock:
                self._poll_files()
                now = self.now()
                due = [t for t in self.pending if t.t1 <= now]
                if due:
                    self.pending = [t for t in self.pending if t.t1 > now]
                    for t in sorted(due, key=lambda t: t.t1):
                        self._deliver(t)
            time.sleep(self.poll_s)

    # ------------------------------------------------------------ queries

    def mark(self):
        with self.lock:
            return len(self.txs)

    def quiet_for(self):
        with self.lock:
            if self.pending:
                return 0.0
            return time.monotonic() - self.last_activity

    def settle(self, quiet=3.0, limit=40.0, min_wait=0.0):
        """Wait until nothing has been on air for `quiet` seconds (at most `limit`)."""
        end = time.monotonic() + limit
        start = time.monotonic()
        while time.monotonic() < end:
            if time.monotonic() - start >= min_wait and self.quiet_for() >= quiet:
                return True
            time.sleep(0.05)
        return False

    def txs_since(self, mark, sender=None):
        with self.lock:
            return [t for t in self.txs[mark:] if sender is None or t.sender == sender]

    def delivered(self, payload, receiver, since=0):
        """Receptions of a packet with this payload at `receiver` that the air delivered."""
        with self.lock:
            return [d for d in self.deliveries if d.tx.id >= since and d.receiver == receiver and d.status == "ok"
                    and payload_of(d.tx.wire) == payload]

    def transmitted(self, payload, sender, since=0):
        with self.lock:
            return [t for t in self.txs[since:] if t.sender == sender and payload_of(t.wire) == payload]

    def losses(self, since=0):
        with self.lock:
            out = {}
            for d in self.deliveries:
                if d.tx.id >= since and d.status != "ok":
                    out[d.status] = out.get(d.status, 0) + 1
            return out


def parse_wire(b):
    """(header, transport codes, path bytes, hash size, payload) of a wire packet, or None."""
    if len(b) < 2:
        return None
    hdr = b[0]
    i = 1
    codes = None
    if hdr & 3 in (0, 3):
        codes = b[1:5]
        i = 5
    if i >= len(b):
        return None
    pl = b[i]
    hs = (pl >> 6) + 1
    n = (pl & 63) * hs
    return hdr, codes, b[i + 1:i + 1 + n], hs, b[i + 1 + n:]


def ptype_of(b):
    return (b[0] >> 2) & 15


def route_of(b):
    """'flood' or 'direct'."""
    return "flood" if b[0] & 3 in (0, 1) else "direct"


def payload_of(b):
    p = parse_wire(b)
    return p[4] if p else b""


def path_of(b):
    p = parse_wire(b)
    if not p:
        return []
    return [p[2][i:i + p[3]].hex() for i in range(0, len(p[2]), p[3])]
