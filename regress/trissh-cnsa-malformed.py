#!/usr/bin/env python3
"""Hostile peers against CNSAMode (mlkem1024-sha384, ssh-mldsa-87).

Usage:
  trissh-cnsa-malformed.py server HOST PORT VECTORS.json
      Act as a hostile client against an sshd running with CNSAMode yes.
      Every bad case must end without the server completing the exchange
      (no SSH_MSG_KEX_KEM_REPLY); the two controls must complete it.

  trissh-cnsa-malformed.py client SSH PORT KNOWN_HOSTS HOSTKEY.pub
      Act as a hostile server against the ssh client in CNSAMode. The fake
      server shows the host key the client already trusts (it has the
      public half only), so every case must end with the client refusing.

VECTORS.json is regress/misc/cnsa-vectors/acvp-mlkem1024-mldsa87.json; it
supplies encapsulation keys that NIST marks valid and invalid.
"""
import base64
import json
import os
import socket
import struct
import subprocess
import sys
import threading

KEX = b"mlkem1024-sha384"
HOSTKEY = b"ssh-mldsa-87"
CIPHER = b"aes256-gcm@openssh.com"
PKLEN = 1568
CTLEN = 1568
MSG_DISCONNECT, MSG_KEXINIT, MSG_INIT, MSG_REPLY = 1, 20, 30, 31
KEX_FAILED = 3  # SSH_DISCONNECT_KEY_EXCHANGE_FAILED


def keycheck(name):
    """Cases where a well-formed SSH_MSG_KEX_KEM_INIT or REPLY carries a
    key or ciphertext that fails the length or FIPS 203 checks: the profile
    requires a disconnect with KEY_EXCHANGE_FAILED for these."""
    return (name.startswith(("client key one byte", "client key empty",
                             "client key fails", "client key all ones",
                             "client key of random", "ML-KEM-768 sized",
                             "hybrid sized", "NIST invalid", "ciphertext")))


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


def read_banner(s):
    banner = b""
    while not banner.endswith(b"\n"):
        c = s.recv(1)
        if not c:
            raise EOFError
        banner += c
    return banner


def kexinit(kex=KEX, hostkey=HOSTKEY, cipher=CIPHER, mac=b""):
    lists = [kex, hostkey, cipher, cipher, mac, mac, b"none", b"none",
             b"", b""]
    return bytes([MSG_KEXINIT]) + os.urandom(16) + \
        b"".join(sshstr(x) for x in lists) + b"\x00" + struct.pack(">I", 0)


def outcome(s, wait=3.0):
    """Message types the peer sends back, plus 'closed' or 'open'."""
    seen = []
    s.settimeout(wait)
    try:
        while True:
            p = recv_packet(s)
            if p[0] == MSG_DISCONNECT:
                # reason code, so callers can check KEY_EXCHANGE_FAILED (3)
                seen.append((MSG_DISCONNECT, struct.unpack(">I", p[1:5])[0]))
                break
            seen.append(p[0])
            if p[0] == MSG_REPLY:
                break
    except (EOFError, ConnectionResetError, BrokenPipeError):
        seen.append("closed")
    except socket.timeout:
        seen.append("open")
    return seen


# ---------------------------------------------------------------- server

def against_server(host, port, vectors):
    with open(vectors) as f:
        v = json.load(f)
    good = [bytes.fromhex(t["ek"]) for t in v["mlkem1024_ekcheck"]
            if t["testPassed"]]
    nist_bad = [bytes.fromhex(t["ek"]) for t in v["mlkem1024_ekcheck"]
                if not t["testPassed"]]
    ek = good[0]
    over = bytearray(ek)
    over[0] = 0xff
    over[1] |= 0x0f      # first coefficient 0xfff, not reduced mod 3329

    def init(body):
        return packet(bytes([MSG_INIT]) + body)

    # name, KEXINIT overrides, packets after KEXINIT, must complete?
    cases = [
        ("control: a valid client key completes the exchange", {},
         [init(sshstr(ek))], True),
        ("control: a client that also lists a MAC completes it",
         {"mac": b"hmac-sha2-512"}, [init(sshstr(good[1]))], True),
        ("client key one byte short", {}, [init(sshstr(ek[:-1]))], False),
        ("client key one byte long", {}, [init(sshstr(ek + b"\x00"))], False),
        ("client key empty", {}, [init(sshstr(b""))], False),
        ("client key with trailing data", {},
         [init(sshstr(ek) + b"\x00")], False),
        ("client key length field lies", {},
         [init(struct.pack(">I", PKLEN) + ek[:100])], False),
        ("client key fails the modulus check (one coefficient)", {},
         [init(sshstr(bytes(over)))], False),
        ("client key all ones", {}, [init(sshstr(b"\xff" * PKLEN))], False),
        ("client key of random bytes", {},
         [init(sshstr(os.urandom(PKLEN)))], False),
        ("ML-KEM-768 sized client key", {},
         [init(sshstr(os.urandom(1184)))], False),
        ("hybrid sized client key (ML-KEM-1024 + P-384 point)", {},
         [init(sshstr(ek + os.urandom(97)))], False),
        ("offers only mlkem768x25519-sha256",
         {"kex": b"mlkem768x25519-sha256"}, [], False),
        ("offers only curve25519-sha256",
         {"kex": b"curve25519-sha256"}, [], False),
        ("offers only the three-family exchange",
         {"kex": b"mceliece348864-mlkem768-x25519-sha512@paracoding.ai"},
         [], False),
        ("accepts only an ssh-ed25519 host key",
         {"hostkey": b"ssh-ed25519"}, [init(sshstr(ek))], False),
        ("accepts only an ssh-mldsa87-p384 host key",
         {"hostkey": b"ssh-mldsa87-p384"}, [init(sshstr(ek))], False),
        ("offers only chacha20-poly1305",
         {"cipher": b"chacha20-poly1305@openssh.com"},
         [init(sshstr(ek))], False),
        ("offers only aes128-gcm",
         {"cipher": b"aes128-gcm@openssh.com"}, [init(sshstr(ek))], False),
        ("offers only aes256-ctr",
         {"cipher": b"aes256-ctr", "mac": b"hmac-sha2-512"},
         [init(sshstr(ek))], False),
    ]
    for i, bad in enumerate(nist_bad):
        cases.append(("NIST invalid encapsulation key %d" % (i + 1), {},
                      [init(sshstr(bad))], False))

    failed = 0
    for name, over_kexinit, packets, complete in cases:
        try:
            s = socket.create_connection((host, port), timeout=10)
            read_banner(s)
            s.sendall(b"SSH-2.0-trissh_cnsa_test\r\n")
            s.sendall(packet(kexinit(**over_kexinit)))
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
        if (MSG_REPLY in seen) != complete:
            print("FAIL %s: server sent %r" % (name, seen))
            failed += 1
        elif keycheck(name) and (MSG_DISCONNECT, KEX_FAILED) not in seen:
            # draft-becker-cnsa2-ssh-profile-08 A.1.2
            print("FAIL %s: no disconnect with KEY_EXCHANGE_FAILED (%r)" % (
                name, seen))
            failed += 1
        else:
            print("ok   %-58s -> %s" % (
                name, "completed" if complete else "refused"))
    print("\n%d cases, %d failed" % (len(cases), failed))
    return 1 if failed else 0


# ---------------------------------------------------------------- client

def fake_server(lsock, hostkey_blob, reply_ct, results, kexinit_over):
    try:
        s, _ = lsock.accept()
        s.settimeout(10)
        s.sendall(b"SSH-2.0-trissh_cnsa_fake_server\r\n")
        read_banner(s)
        s.sendall(packet(kexinit(**kexinit_over)))
        got_init = None
        while True:
            p = recv_packet(s)
            if p[0] == MSG_INIT:
                got_init = len(p) - 5
                break
            if p[0] == MSG_DISCONNECT:
                break
        results["init_len"] = got_init
        if got_init is not None and reply_ct is not None:
            sig = sshstr(HOSTKEY) + sshstr(os.urandom(4627))
            s.sendall(packet(bytes([MSG_REPLY]) + sshstr(hostkey_blob) +
                             sshstr(reply_ct) + sshstr(sig)))
            try:
                while True:
                    q = recv_packet(s)
                    if q[0] == MSG_DISCONNECT:
                        results["disconnect"] = struct.unpack(">I", q[1:5])[0]
                        break
            except Exception:  # noqa: BLE001
                pass
        s.close()
    except Exception as e:  # noqa: BLE001
        results["error"] = repr(e)


def against_client(ssh, port, known_hosts, hostkey_pub):
    with open(hostkey_pub) as f:
        blob = base64.b64decode(f.read().split()[1])
    cases = [
        ("ciphertext one byte short", os.urandom(CTLEN - 1), {}, True),
        ("ciphertext one byte long", os.urandom(CTLEN + 1), {}, True),
        ("ciphertext empty", b"", {}, True),
        ("ML-KEM-768 sized ciphertext", os.urandom(1088), {}, True),
        ("right-sized ciphertext, signature not from the host key",
         os.urandom(CTLEN), {}, True),
        ("server offers only mlkem768x25519-sha256", None,
         {"kex": b"mlkem768x25519-sha256"}, False),
        ("server offers only the three-family exchange", None,
         {"kex": b"mceliece348864-mlkem768-x25519-sha512@paracoding.ai"},
         False),
        ("server has only an ssh-ed25519 host key", None,
         {"hostkey": b"ssh-ed25519"}, False),
        ("server offers only chacha20-poly1305", None,
         {"cipher": b"chacha20-poly1305@openssh.com"}, False),
        ("server offers only aes256-ctr", None,
         {"cipher": b"aes256-ctr", "mac": b"hmac-sha2-512"}, False),
    ]
    failed = 0
    for name, ct, over, expect_init in cases:
        lsock = socket.socket()
        lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        lsock.bind(("127.0.0.1", port))
        lsock.listen(1)
        results = {}
        th = threading.Thread(target=fake_server,
                              args=(lsock, blob, ct, results, over))
        th.start()
        p = subprocess.run(
            [ssh, "-F", "none", "-p", str(port), "-o", "CNSAMode=yes",
             "-o", "BatchMode=yes", "-o", "UserKnownHostsFile=" + known_hosts,
             "-o", "ConnectTimeout=10", "127.0.0.1", "true"],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            universal_newlines=True, timeout=60)
        th.join(15)
        lsock.close()
        got_init = results.get("init_len") is not None
        if p.returncode == 0:
            print("FAIL %s: the client did not refuse" % name)
            failed += 1
        elif got_init != expect_init:
            print("FAIL %s: client %s its key (%r)" % (
                name, "sent" if got_init else "did not send", results))
            failed += 1
        elif keycheck(name) and results.get("disconnect") != KEX_FAILED:
            # draft-becker-cnsa2-ssh-profile-08 A.1.2
            print("FAIL %s: no disconnect with KEY_EXCHANGE_FAILED (%r)" % (
                name, results))
            failed += 1
        elif got_init and results.get("init_len") != PKLEN:
            print("FAIL %s: client key was %r bytes" % (
                name, results.get("init_len")))
            failed += 1
        else:
            why = p.stderr.strip().splitlines()[-1:] or [""]
            print("ok   %-56s -> refused (%s)" % (name, why[0][:60]))
    print("\n%d cases, %d failed" % (len(cases), failed))
    return 1 if failed else 0


if __name__ == "__main__":
    if sys.argv[1] == "server":
        sys.exit(against_server(sys.argv[2], int(sys.argv[3]), sys.argv[4]))
    sys.exit(against_client(sys.argv[2], int(sys.argv[3]), sys.argv[4],
                            sys.argv[5]))
