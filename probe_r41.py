#!/usr/bin/env python3
"""R41 probe (GitHub Actions runner ubuntu-latest; real UDP egress).

A) UDP 9898 QUIC reachability for the three PL validator hosts
   (86.105.224.20, 155.254.22.14, 45.154.33.71):
   each round sends, per host, a QUIC v1 Initial with ALPN
   "solana-validator-failover/7" (the solana-validator-failover v0.2.0 ALPN),
   a control Initial with ALPN "h3", and a raw unknown-version (0x0a0a0a0a)
   1200-byte long-header packet (expect Version Negotiation from any QUIC v1
   server).  3 rounds, >=12 s between round starts.
B) QUIC Initial sweep: 155.254.22.14 UDP 8000-8050, 45.154.33.71 UDP 8000-8050,
   86.105.224.20 UDP 8031-8050 (ALPN ["alpenglow-v1","solana-tpu","h3"]),
   plus gossip PING liveness control (signed PING -> expect signed PONG).
C) TCP 8010 Firedancer failover pre-auth probe (fd_failover_probe.py) on all 3.
Output: JSON between R41_JSON_BEGIN / R41_JSON_END (also written to
probe_r41_result.json).
"""
import hashlib
import json
import os
import select
import socket
import ssl
import struct
import subprocess
import sys
import time
import traceback

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

OUT = {"meta": {"ts": time.time(), "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "host": socket.gethostname()}}

B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    s = ""
    while n:
        n, r = divmod(n, 58)
        s = B58[r] + s
    pad = len(b) - len(b.lstrip(b"\x00"))
    return "1" * pad + (s or "")


def b58decode(s: str) -> bytes:
    n = 0
    for c in s:
        n = n * 58 + B58.index(c)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + b


HOSTS = {
    "86.105.224.20": {
        "pub": "gXrJqGTx9BD5TomyQW48C3u5K5SpCsua873cFR9sbFy",
        "gossip_port": 8000,
        "sweep": list(range(8031, 8051)),
        "known_responders": {"8010": "agave votor-transport quinn (R37/R39)"},
    },
    "155.254.22.14": {
        "pub": "FwnWx7x99rGwLmipzz8ii15NqcHkKRo2oS1Y7j6LivgZ",
        "gossip_port": 8001,
        "sweep": list(range(8000, 8051)),
        "known_responders": {"8004": "firedancer votor QUIC (R31/R37)"},
    },
    "45.154.33.71": {
        "pub": "4b8FiVKh36NtY3KfB2JdGfLd29nodid1uyNzHhCbk3CR",
        "gossip_port": 8001,
        "sweep": list(range(8000, 8051)),
        "known_responders": {"8004": "firedancer votor QUIC (R37)"},
    },
}
HOST_ORDER = ["86.105.224.20", "155.254.22.14", "45.154.33.71"]


# ---------------------------------------------------------------- helpers
def classify_quic(data: bytes) -> dict:
    r = {"len": len(data), "first": data[0] if data else None,
         "hex": data[:64].hex()}
    if not data:
        return r
    if data[0] & 0x80:  # long header
        if len(data) >= 5:
            r["version"] = data[1:5].hex()
            if data[1:5] == b"\x00\x00\x00\x00":
                r["kind"] = "VN"
                return r
            t = (data[0] >> 4) & 0x03
            r["kind"] = ["Initial", "0-RTT", "Handshake", "Retry"][t]
            try:
                i = 5
                dcil = data[i]
                r["dcid"] = data[i + 1:i + 1 + dcil].hex()
                i += 1 + dcil
                scil = data[i]
                r["scid"] = data[i + 1:i + 1 + scil].hex()
            except Exception:
                pass
        else:
            r["kind"] = "short-long"
    else:
        r["kind"] = "short"
    return r


def make_initial_datagrams(ip, port, alpn_list, server_name="promptlogic.systems"):
    from aioquic.quic.configuration import QuicConfiguration
    from aioquic.quic.connection import QuicConnection
    cfg = QuicConfiguration(is_client=True, alpn_protocols=list(alpn_list))
    cfg.server_name = server_name
    cfg.verify_mode = ssl.CERT_NONE
    conn = QuicConnection(configuration=cfg)
    conn.connect((ip, port), now=time.time())
    ds = conn.datagrams_to_send(now=time.time())
    out = []
    for item in ds:
        if isinstance(item, tuple):
            out.append(bytes(item[0]))
        else:
            out.append(bytes(item))
    return out


def vn_probe_packet(size=1200, version=0x0A0A0A0A):
    """Unknown-version 1200-byte long-header packet; a QUIC v1 server answers VN."""
    dcid = os.urandom(8)
    scid = os.urandom(8)
    hdr = bytes([0xC0]) + struct.pack(">I", version) + bytes([len(dcid)]) + dcid + \
        bytes([len(scid)]) + scid + bytes([0])  # token length 0
    rem = size - len(hdr) - 2
    length = struct.pack(">H", 0x4000 | rem)  # 2-byte varint
    pkt = hdr + length + b"\x00" * rem
    assert len(pkt) == size, len(pkt)
    return pkt


def quic9898_round(round_idx, wait=4.0):
    """Send failover-ALPN Initial, h3 Initial and VN probe to all 3 hosts."""
    jobs = []  # (host, kind, sock, payload_desc)
    for ip in HOST_ORDER:
        specs = [
            ("failover_alpn", ["solana-validator-failover/7"], None),
            ("h3_alpn", ["h3"], None),
            ("vn_probe", None, vn_probe_packet()),
        ]
        for kind, alpn, raw in specs:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.setblocking(False)
            try:
                if raw is not None:
                    payloads = [raw]
                else:
                    payloads = make_initial_datagrams(ip, 9898, alpn)
                    if not payloads:
                        payloads = [b""]
                # send only the first datagram (the Initial); keep it single-packet
                pkt = payloads[0]
                s.sendto(pkt, (ip, 9898))
                jobs.append({"host": ip, "kind": kind, "sock": s, "sent_len": len(pkt),
                             "sent_hex": pkt[:32].hex(), "packets": [], "sent_ts": time.time()})
            except Exception as e:
                jobs.append({"host": ip, "kind": kind, "sock": s, "sent_len": 0,
                             "err": repr(e)[:160], "packets": []})
    t0 = time.time()
    socks = [j["sock"] for j in jobs if j.get("sent_len")]
    by_fd = {j["sock"].fileno(): j for j in jobs if j.get("sent_len")}
    end = t0 + wait
    while socks:
        rem = end - time.time()
        if rem <= 0:
            break
        try:
            r, _, _ = select.select(socks, [], [], rem)
        except Exception:
            break
        for s in r:
            j = by_fd.get(s.fileno())
            try:
                data, addr = s.recvfrom(65535)
            except Exception as e:
                continue
            if j is None:
                continue
            rec = classify_quic(data)
            rec["dt"] = round(time.time() - t0, 3)
            rec["from"] = f"{addr[0]}:{addr[1]}"
            j["packets"].append(rec)
            # drain socket
            while True:
                try:
                    d2, a2 = s.recvfrom(65535)
                except Exception:
                    break
                r2 = classify_quic(d2)
                r2["dt"] = round(time.time() - t0, 3)
                r2["from"] = f"{a2[0]}:{a2[1]}"
                j["packets"].append(r2)
    out = {}
    for j in jobs:
        try:
            j["sock"].close()
        except Exception:
            pass
        key = f"{j['host']}|{j['kind']}"
        jj = {k: v for k, v in j.items() if k not in ("sock",)}
        out[key] = jj
    return {"round": round_idx, "ts": time.time(), "t_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "sent": len(jobs), "results": out}


def quic_initial_sweep(ip, ports, wait=0.55, gap=0.04):
    from aioquic.quic.configuration import QuicConfiguration  # noqa: F401
    out = {}
    for port in ports:
        rec = {"port": port}
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(wait)
        try:
            ds = make_initial_datagrams(ip, port, ["alpenglow-v1", "solana-tpu", "h3"])
            pkt = ds[0]
            rec["sent_len"] = len(pkt)
            t0 = time.time()
            s.sendto(pkt, (ip, port))
            pk = []
            while time.time() - t0 < wait:
                try:
                    data, addr = s.recvfrom(65535)
                except socket.timeout:
                    break
                except ConnectionRefusedError:
                    rec["icmp_refused"] = round(time.time() - t0, 3)
                    break
                r = classify_quic(data)
                r["dt"] = round(time.time() - t0, 3)
                r["from"] = f"{addr[0]}:{addr[1]}"
                pk.append(r)
                s.settimeout(max(0.05, wait - (time.time() - t0)))
            if pk:
                rec["packets"] = pk
                rec["reply"] = True
        except Exception as e:
            rec["err"] = repr(e)[:160]
        finally:
            s.close()
        out[str(port)] = rec
        time.sleep(gap)
    return out


# ---------------------------------------------------------------- gossip PING -> PONG
def gossip_ping(ip, port, expected_pubkey, timeout=5.0):
    sk = ed25519.Ed25519PrivateKey.generate()
    pub = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    token = os.urandom(32)
    sig = sk.sign(token)
    msg = struct.pack("<I", 4) + pub + token + sig
    res = {"sent_len": len(msg), "token_hex": token.hex(), "pong": None}
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        t0 = time.time()
        s.sendto(msg, (ip, port))
        while time.time() - t0 < timeout:
            try:
                data, addr = s.recvfrom(4096)
            except socket.timeout:
                break
            r = {"rx_len": len(data), "from": f"{addr[0]}:{addr[1]}", "t": round(time.time() - t0, 3),
                 "hex": data[:200].hex()}
            if len(data) >= 4:
                tag = struct.unpack("<I", data[:4])[0]
                r["tag"] = tag
                if tag == 5 and len(data) >= 132:
                    frm = data[4:36]
                    h = data[36:68]
                    psig = data[68:132]
                    r["from_b58"] = b58encode(frm)
                    r["hash_hex"] = h.hex()
                    r["hash_matches"] = (h == hashlib.sha256(b"SOLANA_PING_PONG" + token).digest())
                    try:
                        pk = ed25519.Ed25519PublicKey.from_public_bytes(b58decode(expected_pubkey))
                        pk.verify(psig, h)
                        r["sig_valid_expected_identity"] = True
                    except Exception:
                        r["sig_valid_expected_identity"] = False
                    res["pong"] = r
                    break
            res.setdefault("other", []).append(r)
    except Exception as e:
        res["err"] = repr(e)[:200]
    finally:
        s.close()
    return res


# ---------------------------------------------------------------- TCP 8010
def tcp8010_probe(ip, pubkey, timeout=3.0):
    script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fd_failover_probe.py")
    rec = {"ip": ip, "port": 8010, "pubkey": pubkey}
    if not os.path.exists(script):
        rec["err"] = "fd_failover_probe.py missing"
        return rec
    try:
        t0 = time.time()
        p = subprocess.run([sys.executable, "-I", script, "--host", ip, "--port", "8010",
                            "--pubkey", pubkey, "--timeout", str(timeout)],
                           capture_output=True, text=True, timeout=timeout + 12)
        rec["rc"] = p.returncode
        rec["dt"] = round(time.time() - t0, 3)
        rec["stdout"] = p.stdout[-2000:]
        rec["stderr"] = p.stderr[-1000:]
    except Exception as e:
        rec["err"] = repr(e)[:200]
    return rec


# ---------------------------------------------------------------- main
def main():
    # ---- A: 9898 rounds
    rounds = []
    round_starts = []
    for i in range(3):
        if i > 0:
            # ensure >=12 s between round starts
            wait_left = 12.5 - (time.time() - round_starts[-1])
            if wait_left > 0:
                time.sleep(wait_left)
        round_starts.append(time.time())
        try:
            rr = quic9898_round(i, wait=4.0)
        except Exception:
            rr = {"round": i, "err": traceback.format_exc()[-400:]}
        rounds.append(rr)
        nrep = 0
        if "results" in rr:
            for k, v in rr["results"].items():
                if v.get("packets"):
                    nrep += 1
                    print(f"# 9898 round{i} {k} REPLY {v['packets']}", flush=True)
        print(f"# 9898 round {i} done replies={nrep} t={round_starts[-1]:.0f}", flush=True)
    OUT["quic9898_rounds"] = rounds

    # ---- B1: gossip PING liveness controls
    gp = {}
    for ip in HOST_ORDER:
        cfg = HOSTS[ip]
        gkey = "%s:%d" % (ip, cfg["gossip_port"])
        gp[gkey] = gossip_ping(ip, cfg["gossip_port"], cfg["pub"])
        print("# gossip %s pong=%s" % (gkey, bool(gp[gkey].get("pong"))), flush=True)
        time.sleep(0.3)
    OUT["gossip_ping"] = gp

    # ---- B2: UDP sweep
    sweeps = {}
    for ip in HOST_ORDER:
        cfg = HOSTS[ip]
        try:
            sw = quic_initial_sweep(ip, cfg["sweep"])
        except Exception:
            sw = {"err": traceback.format_exc()[-400:]}
        responders = [p for p, r in sw.items() if r.get("reply")]
        sweeps[f"{ip}"] = {"ports": cfg["sweep"], "results": sw,
                           "responders": responders,
                           "known_responders": cfg.get("known_responders", {})}
        print(f"# sweep {ip} ports={cfg['sweep'][0]}-{cfg['sweep'][-1]} responders={responders}", flush=True)
        time.sleep(0.3)
    OUT["udp_sweep"] = sweeps

    # ---- C: TCP 8010
    tcp = {}
    for ip in HOST_ORDER:
        tcp[ip] = tcp8010_probe(ip, HOSTS[ip]["pub"])
        print(f"# tcp8010 {ip} rc={tcp[ip].get('rc')} out={tcp[ip].get('stdout','')[:200]!r}", flush=True)
        time.sleep(0.3)
    OUT["tcp8010"] = tcp

    OUT["meta"]["done_ts"] = time.time()
    OUT["meta"]["done_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with open("probe_r41_result.json", "w") as f:
        json.dump(OUT, f, indent=1)
    print("R41_JSON_BEGIN")
    print(json.dumps(OUT, indent=1))
    print("R41_JSON_END")


if __name__ == "__main__":
    main()
