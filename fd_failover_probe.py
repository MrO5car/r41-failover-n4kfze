#!/usr/bin/env python3
"""
fd_failover_probe.py - harmless pre-authentication probe for the Firedancer
failover tile (upstream v26.11.5 == harmonic/samba v26.11.5-harmonic,
src/discof/failover/fd_failover_channel.c).

It sends exactly one admission_start + one minimal TLS 1.3 ClientHello (with
ALPN "fd-failover/on-demand/1"), reads the listener's 104-byte admission
challenge and decodes it.  It does NOT send the Ed25519 client proof, so the
server's candidate slot is dropped after its 2 s admission timer with no
warning logged on the validator (see refuse_hello(): only *wrong* proofs log,
and only once per 60 s).

Protocol (packed, little-endian unless noted):
  client -> server:
    fd_failover_admission_start (106 bytes)
      u64   magic            = 0x314d44414c494146  ("FAILADM1" on the wire)
      hello (64 bytes):
        u16  version         = 1
        u8   staked_pubkey[32]
        u8   holds           (0/1: this host currently runs staked_pubkey)
        u8   mode            = 1 (FD_FAILOVER_MODE_ALPENGLOW)
        u64  boot_id         (random non-zero per boot)
        u8   commit[20]      (FD git commit, 20 raw bytes, or zero)
      u8     nonce[32]
      u16    client_hello_sz
    TLS record: 16 03 01 <len:2 BE> 01 <ClientHello ...>   (<= 1029 bytes)

  server -> client (only after hello_check passes, before any proof):
    fd_failover_admission_challenge (104 bytes)
      u64   magic
      hello (64 bytes)   <- server's own hello: identity, holds, boot_id, commit
      u8    nonce[32]    <- server challenge nonce

  After the challenge the server waits up to 2 s for a 64-byte Ed25519 proof
  (FD_KEYGUARD_FAILOVER_CLIENT_DOMAIN || sha256(start||clienthello||challenge))
  signed by the staked identity key.  Without the private key we simply close.

Usage:
  python3 -I fd_failover_probe.py --host 155.254.22.14 --port 8010 \
      --pubkey FwnWx7x99rGwLmipzz8ii15NqcHkKRo2oS1Y7j6LivgZ
  python3 -I fd_failover_probe.py --pubkey ... --build-only   # print hex only
"""
import argparse
import os
import socket
import struct
import sys
import time

MAGIC = 0x314D44414C494146
VERSION = 1
MODE_ALPENGLOW = 1
ALPN = b"fd-failover/on-demand/1"
B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + B58.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(s) - len(s.lstrip("1"))
    return b"\x00" * pad + raw


def b58encode(b: bytes) -> str:
    n = int.from_bytes(b, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = B58[r] + out
    pad = len(b) - len(b.lstrip(b"\x00"))
    return "1" * pad + out


def ext(typ: int, data: bytes) -> bytes:
    return struct.pack(">HH", typ, len(data)) + data


def build_client_hello() -> bytes:
    """A minimal but valid TLS 1.3 ClientHello that fd_tls would accept.
    Only the record header and the first payload byte (0x01) are checked by
    the failover channel before the challenge is sent."""
    random = os.urandom(32)
    session_id = os.urandom(32)
    x25519_pub = os.urandom(32)

    exts = b""
    # supported_versions: TLS 1.3 (0x0304)
    exts += ext(0x002B, b"\x02\x03\x04")
    # supported_groups: x25519
    exts += ext(0x000A, b"\x00\x02\x00\x1D")
    # signature_algorithms: ed25519 + ecdsa_secp256r1_sha256
    exts += ext(0x000D, b"\x00\x04\x08\x07\x04\x03")
    # key_share: x25519 32-byte share
    key_share = b"\x00\x1D\x00\x20" + x25519_pub
    exts += ext(0x0033, struct.pack(">H", len(key_share)) + key_share)
    # ALPN: "fd-failover/on-demand/1"
    proto = bytes([len(ALPN)]) + ALPN
    exts += ext(0x0010, struct.pack(">H", len(proto)) + proto)

    body = b"\x03\x03" + random + bytes([len(session_id)]) + session_id
    body += b"\x00\x04\x13\x01\x13\x03"      # cipher suites: 0x1301 (required), 0x1303
    body += b"\x01\x00"                      # compression: null
    body += struct.pack(">H", len(exts)) + exts

    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    rec = b"\x16\x03\x01" + struct.pack(">H", len(hs)) + hs
    assert len(rec) <= 1029, len(rec)
    return rec


def build_start(pubkey: bytes, holds: int, boot_id: int, commit: bytes,
                client_hello: bytes) -> bytes:
    assert len(pubkey) == 32 and len(commit) == 20
    hello = struct.pack("<H", VERSION) + pubkey + bytes([holds]) + bytes([MODE_ALPENGLOW])
    hello += struct.pack("<Q", boot_id) + commit
    assert len(hello) == 64
    start = struct.pack("<Q", MAGIC) + hello + os.urandom(32) + struct.pack("<H", len(client_hello))
    assert len(start) == 106
    return start + client_hello


def decode_challenge(buf: bytes) -> dict:
    if len(buf) != 104:
        raise ValueError("expected 104 bytes, got %d" % len(buf))
    magic = struct.unpack_from("<Q", buf, 0)[0]
    version = struct.unpack_from("<H", buf, 8)[0]
    pubkey = buf[10:42]
    holds = buf[42]
    mode = buf[43]
    boot_id = struct.unpack_from("<Q", buf, 44)[0]
    commit = buf[52:72]
    nonce = buf[72:104]
    return {
        "magic": magic,
        "magic_ok": magic == MAGIC,
        "version": version,
        "staked_pubkey": b58encode(pubkey),
        "staked_pubkey_b58": b58encode(pubkey),
        "holds": holds,
        "mode": mode,
        "boot_id": boot_id,
        "commit_hex": commit.hex(),
        "nonce_hex": nonce.hex(),
    }


def recv_exact(sock: socket.socket, n: int, deadline: float):
    data = b""
    while len(data) < n:
        remain = deadline - time.monotonic()
        if remain <= 0:
            break
        sock.settimeout(remain)
        try:
            chunk = sock.recv(n - len(data))
        except (socket.timeout, TimeoutError):
            break
        except ConnectionResetError:
            break
        if not chunk:
            break
        data += chunk
    return data


def main() -> int:
    ap = argparse.ArgumentParser(description="Firedancer failover pre-auth probe")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8010)
    ap.add_argument("--pubkey", required=True, help="identity pubkey (base58) the node hands off")
    ap.add_argument("--holds", type=int, default=0, choices=(0, 1),
                    help="our claimed holds flag (use 0: always passes hello_check)")
    ap.add_argument("--boot-id", type=lambda s: int(s, 0), default=0x5A5A000000000001)
    ap.add_argument("--commit", default="00" * 20, help="20-byte hex commit field")
    ap.add_argument("--timeout", type=float, default=3.0)
    ap.add_argument("--build-only", action="store_true")
    ap.add_argument("--raw-out", default="", help="write the request bytes to this file")
    args = ap.parse_args()

    pk = b58decode(args.pubkey)
    if len(pk) != 32:
        print("bad pubkey length %d" % len(pk), file=sys.stderr)
        return 2
    commit = bytes.fromhex(args.commit)
    if len(commit) != 20:
        print("commit must be 20 bytes hex", file=sys.stderr)
        return 2

    ch = build_client_hello()
    req = build_start(pk, args.holds, args.boot_id, commit, ch)
    if args.raw_out:
        with open(args.raw_out, "wb") as f:
            f.write(req)
    if args.build_only:
        print(req.hex())
        print("len=%d client_hello_sz=%d" % (len(req), len(ch)), file=sys.stderr)
        return 0

    t0 = time.monotonic()
    try:
        sock = socket.create_connection((args.host, args.port), timeout=args.timeout)
    except OSError as e:
        print("connect failed: %s" % e)
        return 1
    try:
        sock.sendall(req)
        buf = recv_exact(sock, 104, time.monotonic() + args.timeout)
    finally:
        sock.close()
    dt = time.monotonic() - t0
    print("recv %d bytes in %.3fs" % (len(buf), dt))
    if not buf:
        print("no response (failover listener absent, bound elsewhere, paired, or wrong pubkey)")
        return 1
    print("raw:", buf.hex())
    try:
        d = decode_challenge(buf[:104])
    except ValueError as e:
        print("decode error: %s" % e)
        return 1
    for k, v in d.items():
        if k == "staked_pubkey_b58":
            continue
        print("%-14s %s" % (k, hex(v) if isinstance(v, int) else v))
    print("hold_role      %s" % ("primary (runs staked identity)" if d["holds"] == 1 else "standby (junk key)"))
    return 0 if d["magic_ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
