#!/usr/bin/env python3
"""R41 watcher: poll UDP 9898 (solana-validator-failover QUIC) and sweep UDP 8000-8050
for new QUIC responders on the three PL validator hosts for WATCH_MIN minutes.

- 9898: every POLL_S send a QUIC v1 Initial (ALPN solana-validator-failover/7).
  On any reply -> run quic_spoof_bin --mode reply (read-only handshake; reads
  PassiveNodeInfo; no state transfer) against that host and record JSON.
- 8000-8050: every SWEEP_EVERY_S sweep with ALPN list
  ["solana-validator-failover/7","alpenglow-v1","solana-tpu","h3"]; baseline
  responders are .14:8004, .71:8004, .20:8002/8003/8004/8010 (+ stateless
  resets on .20:8013/8015/8016). New long-header QUIC responders -> also try
  quic_spoof --mode reply.
- watch_status.json is committed/pushed to the repo periodically and on any hit.
"""
import json
import os
import select
import socket
import ssl
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
HOSTS = {
    "86.105.224.20": {"sweep": list(range(8000, 8051))},
    "155.254.22.14": {"sweep": list(range(8000, 8051))},
    "45.154.33.71": {"sweep": list(range(8000, 8051))},
}
HOST_ORDER = ["86.105.224.20", "155.254.22.14", "45.154.33.71"]
BASELINE = {
    "155.254.22.14": {8004},
    "45.154.33.71": {8004},
    "86.105.224.20": {8002, 8003, 8004, 8010},
}

DURATION_MIN = float(os.environ.get("WATCH_MIN", "180"))
POLL_S = float(os.environ.get("POLL_S", "45"))
SWEEP_EVERY_S = float(os.environ.get("SWEEP_EVERY_S", "720"))
SWEEP_WAIT = float(os.environ.get("SWEEP_WAIT", "0.5"))
START = time.time()
STATUS_PATH = os.path.join(HERE, "watch_status.json")
STATUS = {
    "start_ts": START, "start_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(START)),
    "host": socket.gethostname(), "duration_min": DURATION_MIN, "poll_s": POLL_S,
    "polls": 0, "replies_9898": [], "spoof_runs": [], "sweeps": [],
    "state": "running", "last_check_utc": None,
}


def utc():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def classify(data: bytes) -> dict:
    r = {"len": len(data), "first": data[0] if data else None, "hex": data[:48].hex()}
    if data and (data[0] & 0x80) and len(data) >= 5:
        r["version"] = data[1:5].hex()
        if data[1:5] == b"\x00\x00\x00\x00":
            r["kind"] = "VN"
        else:
            r["kind"] = ["Initial", "0-RTT", "Handshake", "Retry"][(data[0] >> 4) & 3]
    elif data:
        r["kind"] = "short"
    return r


def make_initial(ip, port, alpn_list):
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    cfg = QuicConfiguration(is_client=True, alpn_protocols=list(alpn_list))
    cfg.server_name = "promptlogic.systems"
    cfg.verify_mode = ssl.CERT_NONE
    conn = QuicConnection(configuration=cfg)
    conn.connect((ip, port), now=time.time())
    ds = conn.datagrams_to_send(now=time.time())
    out = []
    for item in ds:
        out.append(bytes(item[0]) if isinstance(item, tuple) else bytes(item))
    return out[0]


def vn_probe(size=1200, version=0x0A0A0A0A):
    dcid = os.urandom(8)
    scid = os.urandom(8)
    hdr = bytes([0xC0]) + struct.pack(">I", version) + bytes([len(dcid)]) + dcid + \
        bytes([len(scid)]) + scid + bytes([0])
    rem = size - len(hdr) - 2
    return hdr + struct.pack(">H", 0x4000 | rem) + b"\x00" * rem


def probe_one(ip, port, payload, wait, label):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.25)
    pk = []
    try:
        t0 = time.time()
        s.sendto(payload, (ip, port))
        while time.time() - t0 < wait:
            try:
                data, addr = s.recvfrom(65535)
            except socket.timeout:
                continue
            except ConnectionRefusedError:
                break
            r = classify(data)
            r["dt"] = round(time.time() - t0, 3)
            r["from"] = "%s:%d" % addr
            r["label"] = label
            pk.append(r)
    except Exception as e:
        pk.append({"err": repr(e)[:120], "label": label})
    finally:
        s.close()
    return pk


def run_spoof(host, port=9898):
    binp = os.path.join(HERE, "quic_spoof_bin")
    outj = os.path.join(HERE, "watch_spoof_%s_%d.json" % (host, port))
    cmd = [binp, "--addr", "%s:%d" % (host, port),
           "--active-ip", "155.254.22.14",
           "--active-pubkey", "FwnWx7x99rGwLmipzz8ii15NqcHkKRo2oS1Y7j6LivgZ",
           "--genesis-slot", "459652999",
           "--version", "0.2.0-pl.3",
           "--rollback=false", "--family", "agave",
           "--vote-account", "9f7dqiYNBZbgPesAnLeWnKCtxYHSfMg5x1EMZCJwVwG7",
           "--hostname", "active-claimed",
           "--mode", "reply", "--timeout", "25s", "--json-out", outj]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=45)
        rc, so, se = p.returncode, p.stdout, p.stderr
    except Exception as e:
        rc, so, se = -1, "", repr(e)
    rec = {"host": host, "port": port, "ts_utc": utc(), "rc": rc,
           "stdout_tail": so[-3000:], "stderr_tail": se[-1500:]}
    if os.path.exists(outj):
        try:
            rec["parsed"] = json.load(open(outj))
        except Exception as e:
            rec["parsed_err"] = repr(e)
    return rec


def git_push(msg):
    cmds = [
        ["git", "config", "user.email", "r41-bot@users.noreply.github.com"],
        ["git", "config", "user.name", "r41-watcher"],
        ["git", "add", "-A"],
        ["git", "commit", "-m", msg],
        ["git", "push", "origin", "HEAD:main"],
    ]
    for c in cmds:
        try:
            p = subprocess.run(c, cwd=HERE, capture_output=True, text=True, timeout=60)
            if c[1] == "commit" and p.returncode != 0 and "nothing to commit" in (p.stdout + p.stderr):
                return False
        except Exception:
            pass
    return True


def save_push(msg):
    STATUS["last_check_utc"] = utc()
    STATUS["elapsed_s"] = round(time.time() - START, 1)
    with open(STATUS_PATH, "w") as f:
        json.dump(STATUS, f, indent=1)
    git_push(msg)


def sweep_host(host, ports):
    out = {}
    for port in ports:
        try:
            pkt = make_initial(host, port, ["solana-validator-failover/7", "alpenglow-v1", "solana-tpu", "h3"])
            pk = probe_one(host, port, pkt, SWEEP_WAIT, "sweep")
        except Exception as e:
            pk = [{"err": repr(e)[:120], "label": "sweep"}]
        longhdr = [x for x in pk if x.get("kind") in ("Initial", "Retry", "Handshake", "0-RTT", "VN")]
        if longhdr:
            out[str(port)] = longhdr
    return out


def main():
    last_sweep = 0.0
    last_push = time.time()
    print("# watcher start", utc(), "duration_min", DURATION_MIN, flush=True)
    save_push("watch start")
    while time.time() - START < DURATION_MIN * 60:
        now = time.time()
        # ---- 9898 poll
        for host in HOST_ORDER:
            try:
                pk = probe_one(host, 9898, make_initial(host, 9898, ["solana-validator-failover/7"]), 3.0, "initial")
                pk += probe_one(host, 9898, vn_probe(), 1.5, "vn")
            except Exception as e:
                pk = [{"err": repr(e)[:120], "label": "initial"}]
            hits = [x for x in pk if x.get("kind")]
            if hits:
                rec = {"ts_utc": utc(), "host": host, "port": 9898, "packets": hits}
                print("# 9898 HIT", rec, flush=True)
                srec = run_spoof(host, 9898)
                rec["spoof"] = srec
                STATUS["replies_9898"].append(rec)
                STATUS["spoof_runs"].append({k: srec.get(k) for k in ("host", "port", "ts_utc", "rc")})
                save_push("watch: 9898 hit on %s" % host)
                last_push = time.time()
            time.sleep(0.3)
        STATUS["polls"] += 1
        # ---- periodic sweep
        if now - last_sweep >= SWEEP_EVERY_S:
            last_sweep = time.time()
            sw = {}
            newports = []
            for host in HOST_ORDER:
                try:
                    r = sweep_host(host, HOSTS[host]["sweep"])
                except Exception as e:
                    r = {"err": repr(e)[:200]}
                sw[host] = {"responders": sorted(int(p) for p in r.keys()),
                            "detail": r}
                for p in r:
                    pi = int(p)
                    if pi not in BASELINE.get(host, set()):
                        newports.append((host, pi))
            STATUS["sweeps"].append({"ts_utc": utc(), "result": sw, "new_ports": newports})
            STATUS["sweeps"] = STATUS["sweeps"][-12:]
            print("# sweep", utc(), "new_ports", newports, flush=True)
            for host, pi in newports:
                srec = run_spoof(host, pi)
                STATUS["spoof_runs"].append({"host": host, "port": pi, "ts_utc": utc(), "rc": srec.get("rc"),
                                             "parsed_ok": bool(srec.get("parsed"))})
                STATUS.setdefault("spoof_on_new_ports", []).append(srec)
            save_push("watch: sweep %s new=%s" % (utc(), newports))
            last_push = time.time()
        elif time.time() - last_push >= 900:
            save_push("watch: heartbeat polls=%d" % STATUS["polls"])
            last_push = time.time()
        # ---- sleep until next poll
        dt = POLL_S - ((time.time() - now))
        if dt > 0:
            time.sleep(dt)
    STATUS["state"] = "completed"
    save_push("watch: completed polls=%d hits=%d" % (STATUS["polls"], len(STATUS["replies_9898"])))
    print("# watcher done", utc(), flush=True)


if __name__ == "__main__":
    main()
