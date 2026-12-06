#!/usr/bin/env python3
"""Random-mutation fuzzer for trissh's three-family key exchange receive path.

Negotiates mceliece348864-mlkem768-x25519-sha512@paracoding.ai, then sends random sequences of
key pieces / INIT / other message types with boundary and random sizes, lying length fields,
truncated packets and early closes. After every 50 iterations it checks the listener still
answers. Uses connect/msg/packet/outcome from regress/trissh-kex-malformed.py (same directory).

Usage: kexfuzz.py HOST PORT ITERATIONS [SEED]
Exit 1 if the server ever completes an exchange from a sequence that is not exactly
eight PK_PART(32640) then INIT(1216), or stops answering.
"""
import os, random, socket, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import importlib.util
spec = importlib.util.spec_from_file_location(
    "malformed", os.path.join(os.path.dirname(os.path.abspath(__file__)), "trissh-kex-malformed.py"))
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

PART, SMALL = m.PART, m.SMALL
SIZES = [0, 1, 4, 31, 32, 33, SMALL - 1, SMALL, SMALL + 1, 4096, PART - 1, PART, PART + 1, m.BIG_PART, 8 * PART]
TYPES = [m.MSG_PART, m.MSG_PART, m.MSG_PART, m.MSG_OTHER33, m.MSG_INIT, m.MSG_REPLY, 2, 4, 20, 21, 34, 50, 94, 255]

def body(rng):
    n = rng.choice(SIZES) if rng.random() < 0.7 else rng.randrange(0, 200000)
    mode = rng.random()
    data = os.urandom(n)
    if mode < 0.6:
        return m.sshstr(data)                                   # proper length prefix
    if mode < 0.8:                                              # lying length prefix
        return struct.pack(">I", rng.choice([0, n + 1, max(0, n - 1), 0xffffffff, PART, SMALL])) + data
    return data                                                 # raw, no prefix

def alive(host, port):
    try:
        s = socket.create_connection((host, port), timeout=10)
        b = s.recv(64); s.close()
        return b.startswith(b"SSH-2.0")
    except Exception:
        return False

def main():
    host, port, n = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
    seed = int(sys.argv[4]) if len(sys.argv) > 4 else int(time.time())
    rng = random.Random(seed)
    print("seed", seed, flush=True)
    bad = 0; replies = 0; errors = 0
    for i in range(1, n + 1):
        seq = []
        for _ in range(rng.randint(1, 12)):
            t = rng.choice(TYPES)
            seq.append((t, body(rng)))
        valid = (len(seq) == 9 and [t for t, _ in seq] == [m.MSG_PART] * 8 + [m.MSG_INIT]
                 and [len(b) for _, b in seq] == [4 + PART] * 8 + [4 + SMALL]
                 and all(struct.unpack(">I", b[:4])[0] == len(b) - 4 for _, b in seq))
        try:
            s = m.connect(host, port, rng.random() < 0.5)
            try:
                for t, b in seq:
                    pkt = m.msg(t, b)
                    if rng.random() < 0.05:
                        pkt = pkt[:rng.randrange(1, len(pkt))]      # truncated packet, then close
                        s.sendall(pkt); break
                    s.sendall(pkt)
            except (BrokenPipeError, ConnectionResetError):
                pass
            seen = m.outcome(s, wait=1.0)
            s.close()
            if m.MSG_REPLY in seen:
                replies += 1
                if not valid:
                    bad += 1
                    print("FAIL iteration %d: REPLY to invalid sequence %r" %
                          (i, [(t, len(b)) for t, b in seq]), flush=True)
        except Exception as e:  # noqa: BLE001
            errors += 1
            if errors <= 5:
                print("note iteration %d: %r" % (i, e), flush=True)
        if i % 50 == 0 and not alive(host, port):
            print("FAIL listener stopped answering after iteration %d" % i, flush=True)
            bad += 1
            break
    print("iterations %d, replies %d, client-side errors %d, failures %d" % (i, replies, errors, bad))
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
