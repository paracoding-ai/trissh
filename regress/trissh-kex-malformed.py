#!/usr/bin/env python3
"""
trissh: hostile-client tests for the three-family key exchange.

Speaks just enough raw SSH (version exchange + KEXINIT, all unencrypted) to
select mceliece348864-mlkem768-x25519-sha512@paracoding.ai, then sends the
client key pieces wrong in every way and checks that the server never
completes the exchange (never sends SSH2_MSG_KEX_ECDH_REPLY).

Usage: trissh-kex-malformed.py HOST PORT SSHD_LOG
The sshd must log at DEBUG1 to SSHD_LOG (used for the two positive checks).
"""
import os
import socket
import struct
import sys
import time

KEX = b"mceliece348864-mlkem768-x25519-sha512@paracoding.ai"
PART = 32640          # one of eight McEliece key pieces
NPARTS = 8
BIG_PART = 130560     # an oversized piece: four pieces' worth in one message
SMALL = 1216
MSG_DISCONNECT, MSG_UNIMPLEMENTED, MSG_KEXINIT = 1, 3, 20
MSG_INIT, MSG_REPLY, MSG_PART, MSG_OTHER33 = 30, 31, 32, 33


def sshstr(b):
    return struct.pack(">I", len(b)) + b


def packet(payload):
    padlen = 8 - ((5 + len(payload)) % 8)
    if padlen < 4:
        padlen += 8
    return struct.pack(">IB", 1 + len(payload) + padlen, padlen) + \
        payload + os.urandom(padlen)


def recv_exact(s, n):
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise EOFError
        buf += chunk
    return buf


def recv_packet(s):
    plen, padlen = struct.unpack(">IB", recv_exact(s, 5))
    body = recv_exact(s, plen - 1)
    return body[:plen - 1 - padlen]


def connect(host, port, strict=False):
    s = socket.create_connection((host, port), timeout=10)
    banner = b""
    while not banner.endswith(b"\n"):
        banner += s.recv(1)
    s.sendall(b"SSH-2.0-trissh_malformed_test\r\n")
    kexlist = KEX + (b",kex-strict-c-v00@openssh.com" if strict else b"")
    lists = [kexlist,
             b"ssh-tripod-p384-mldsa87-slhdsa128f@paracoding.ai,ssh-ed25519",
             b"aes128-ctr", b"aes128-ctr", b"hmac-sha2-256", b"hmac-sha2-256",
             b"none", b"none", b"", b""]
    kexinit = bytes([MSG_KEXINIT]) + os.urandom(16) + \
        b"".join(sshstr(x) for x in lists) + b"\x00" + struct.pack(">I", 0)
    s.sendall(packet(kexinit))
    while True:
        p = recv_packet(s)
        if p[0] == MSG_KEXINIT:
            break
    return s


def outcome(s, wait=2.0):
    """Return the message types the server sends back, plus 'closed'."""
    seen = []
    s.settimeout(wait)
    try:
        while True:
            p = recv_packet(s)
            seen.append(p[0])
            if p[0] == MSG_DISCONNECT:
                break
    except (EOFError, ConnectionResetError, BrokenPipeError):
        seen.append("closed")
    except socket.timeout:
        seen.append("open")
    return seen


def msg(t, body):
    return packet(bytes([t]) + body)


def piece(n=PART):
    return sshstr(os.urandom(n))


def pieces(k=NPARTS):
    return [msg(MSG_PART, piece()) for _ in range(k)]


def small(n=SMALL):
    return sshstr(os.urandom(n))


CASES = [
    # name, strict, list of raw packets
    ("INIT before any piece", False, [msg(MSG_INIT, small())]),
    ("INIT before any piece (strict kex)", True, [msg(MSG_INIT, small())]),
    ("INIT after seven pieces", False, pieces(7) + [msg(MSG_INIT, small())]),
    ("INIT after seven pieces (strict kex)", True, pieces(7) + [msg(MSG_INIT, small())]),
    ("first piece one byte short", False, [msg(MSG_PART, piece(PART - 1))]),
    ("first piece one byte long", False, [msg(MSG_PART, piece(PART + 1))]),
    ("first piece empty", False, [msg(MSG_PART, piece(0))]),
    ("first piece with trailing data", False, [msg(MSG_PART, piece() + b"\x00")]),
    ("piece length field lies (claims more than sent)", False,
     [msg(MSG_PART, struct.pack(">I", PART) + os.urandom(100))]),
    ("fifth piece one byte short", False, pieces(4) + [msg(MSG_PART, piece(PART - 1))]),
    ("nine pieces, then INIT", False, pieces(9) + [msg(MSG_INIT, small())]),
    ("nine pieces (strict kex)", True, pieces(9)),
    ("INIT one byte short", False, pieces() + [msg(MSG_INIT, small(SMALL - 1))]),
    ("INIT one byte long", False, pieces() + [msg(MSG_INIT, small(SMALL + 1))]),
    ("INIT carrying the whole 262336-byte key (oversized packet)", False,
     [msg(MSG_INIT, sshstr(os.urandom(NPARTS * PART + SMALL)))]),
    ("two oversized 130560-byte pieces (as 32, then 33)", False,
     [msg(MSG_PART, piece(BIG_PART)), msg(MSG_OTHER33, piece(BIG_PART)), msg(MSG_INIT, small())]),
    ("pieces in order, INIT skipped, a ninth piece", False, pieces() + [msg(MSG_PART, piece())]),
    ("right sizes, garbage ML-KEM/X25519 keys", False, pieces() + [msg(MSG_INIT, small())]),
]


def main():
    host, port, log = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    failed = 0

    # Positive control for the state machine: eight well-sized pieces move the
    # server to "expecting SSH2_MSG_KEX_ECDH_INIT".
    before = open(log, errors="replace").read().count(
        "expecting SSH2_MSG_KEX_ECDH_INIT")
    s = connect(host, port)
    s.sendall(b"".join(pieces()))
    time.sleep(1.0)
    after = open(log, errors="replace").read().count(
        "expecting SSH2_MSG_KEX_ECDH_INIT")
    s.close()
    if after == before + 1:
        print("ok   eight well-sized pieces are accepted and INIT is expected next")
    else:
        print("FAIL positive control (server did not reach INIT state)")
        failed += 1

    for name, strict, packets in CASES:
        try:
            s = connect(host, port, strict)
            try:
                for p in packets:
                    s.sendall(p)
            except (BrokenPipeError, ConnectionResetError):
                pass
            seen = outcome(s)
            s.close()
        except Exception as e:  # noqa: BLE001
            print("FAIL %s (test error: %r)" % (name, e))
            failed += 1
            continue
        if MSG_REPLY in seen:
            print("FAIL %s: server completed the exchange %r" % (name, seen))
            failed += 1
        else:
            how = "closed" if ("closed" in seen or MSG_DISCONNECT in seen) \
                else "ignored, no state change"
            print("ok   %-58s -> %s" % (name, how))

    print("\n%d cases, %d failed" % (len(CASES) + 1, failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
