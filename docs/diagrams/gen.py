#!/usr/bin/env python3
"""Generates the trissh architecture diagrams as standalone SVG (README and website).
Usage: gen.py <outdir>. Colors encode the math family of each component."""
import sys, os
from xml.sax.saxutils import escape

FONT = "Inter, -apple-system, 'Segoe UI', Helvetica, Arial, sans-serif"
INK, MUTED, RULE, BG = "#14181f", "#5b6472", "#d4d9e1", "#ffffff"
FAM = {
    "curve":   ("#2563eb", "#e9f0ff", "Elliptic curves"),
    "lattice": ("#0d9467", "#e2f6ee", "Lattices"),
    "code":    ("#d06a10", "#fff0e1", "Error-correcting codes"),
    "hash":    ("#7445d6", "#f1ebff", "Hash functions"),
}

class S:
    def __init__(self, w, h, title):
        self.w, self.h, self.p = w, h, []
        self.p.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}" viewBox="0 0 {w} {h}" role="img" aria-label="{escape(title)}">')
        self.p.append(f'<title>{escape(title)}</title>')
        self.p.append('<defs>' + "".join(
            f'<marker id="a{k}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="{c}"/></marker>'
            for k, c in [("ink", INK)] + [(k, v[0]) for k, v in FAM.items()]) + '</defs>')
        self.p.append(f'<rect width="{w}" height="{h}" rx="18" fill="{BG}"/>')
        self.p.append(f'<g font-family="{FONT}" style="font-feature-settings:\'calt\' 0">')
    def rect(self, x, y, w, h, fill, stroke=None, rx=10, dash=False, sw=1.5):
        st = f' stroke="{stroke}" stroke-width="{sw}"' if stroke else ''
        if dash: st += ' stroke-dasharray="6 5"'
        self.p.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" fill="{fill}"{st}/>')
    def text(self, x, y, s, size=15, weight=400, fill=INK, anchor="start"):
        self.p.append(f'<text x="{x}" y="{y}" font-size="{size}" font-weight="{weight}" fill="{fill}" text-anchor="{anchor}">{escape(s)}</text>')
    def line(self, x1, y1, x2, y2, color=INK, arrow=None, sw=2, dash=False, both=False):
        a = f' marker-end="url(#a{arrow})"' if arrow else ''
        if both and arrow: a += f' marker-start="url(#a{arrow})"'
        d = ' stroke-dasharray="6 5"' if dash else ''
        self.p.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" stroke="{color}" stroke-width="{sw}"{a}{d}/>')
    def path(self, d, color=INK, arrow=None, sw=2):
        a = f' marker-end="url(#a{arrow})"' if arrow else ''
        self.p.append(f'<path d="{d}" fill="none" stroke="{color}" stroke-width="{sw}"{a}/>')
    def chip(self, x, y, w, h, fam, name, sub=None, extra=None):
        c, bg, _ = FAM[fam]
        self.rect(x, y, w, h, bg, c, rx=10)
        self.rect(x, y, 6, h, c, rx=3)
        self.text(x + 18, y + 27, name, 16, 700)
        if sub: self.text(x + 18, y + 49, sub, 13.5, 400, MUTED)
        if extra: self.text(x + 18, y + 69, extra, 13.5, 600, c)
    def legend(self, x, y, fams):
        for f in fams:
            c, bg, label = FAM[f]
            self.rect(x, y - 12, 14, 14, bg, c, rx=3)
            self.text(x + 22, y, label, 13.5, 500, MUTED)
            x += 34 + len(label) * 7.6
    def done(self):
        self.p.append('</g></svg>')
        return "\n".join(self.p) + "\n"

def overview():
    s = S(1200, 780, "trissh architecture: three families of math behind both halves of SSH")
    s.text(40, 58, "trissh at a glance", 28, 750)
    s.text(40, 88, "Both halves of SSH rest on three unrelated families of math. An attacker has to break all three at once.", 16, 400, MUTED)
    for x, who, prog, key in [(40, "Client", "ssh, built from trissh", "~/.ssh/id_tripod"), (960, "Server", "sshd, built from trissh", "ssh_host_tripod_key")]:
        s.rect(x, 124, 200, 556, "#f6f7f9", RULE, rx=14)
        s.text(x + 100, 162, who, 20, 750, anchor="middle")
        s.text(x + 100, 186, prog, 14, 500, MUTED, anchor="middle")
        s.rect(x + 20, 600, 160, 56, BG, RULE, rx=8)
        s.text(x + 100, 624, "tripod key", 13.5, 700, anchor="middle")
        s.text(x + 100, 644, key, 12.5, 400, MUTED, anchor="middle")
    L, R = 242, 958
    s.text(280, 160, "1   Key exchange: agree on a secret session key", 18, 750)
    s.line(L, 196, R, 196, INK, "ink")
    s.text(600, 186, "public keys from all three (262 KB: eight McEliece key pieces, then INIT)", 13.5, 500, MUTED, "middle")
    chips = [(280, "curve", "X25519", "elliptic curve"), (493, "lattice", "ML-KEM-768", "lattice (FIPS 203)"), (706, "code", "Classic McEliece", "code-based (348864)")]
    for x, f, n, sub in chips:
        s.chip(x, 218, 214 - 14, 62, f, n, sub)
    for x, f, _, _ in chips:
        s.path(f"M{x+100} 280 C {x+100} 300, 600 296, 600 314", FAM[f][0], None, 2)
    s.rect(400, 314, 400, 44, INK, rx=10)
    s.text(600, 342, "K = SHA-512( McEliece ‖ ML-KEM ‖ X25519 )", 15.5, 650, BG, "middle")
    s.line(R, 392, L, 392, INK, "ink")
    s.text(600, 382, "ciphertexts + reply signed with the server's tripod host key", 13.5, 500, MUTED, "middle")
    s.text(280, 446, "2   Authentication: each side proves who it is", 18, 750)
    s.line(R, 480, L, 480, INK, "ink")
    s.text(600, 470, "server proves itself with its tripod host key", 13.5, 500, MUTED, "middle")
    chips2 = [(280, "curve", "ECDSA P-384", "elliptic curve"), (493, "lattice", "ML-DSA-87", "lattice (FIPS 204)"), (706, "hash", "SLH-DSA-128f", "hash-based (FIPS 205)")]
    for x, f, n, sub in chips2:
        s.chip(x, 502, 200, 62, f, n, sub)
    s.text(600, 590, "one tripod signature = all three; it verifies only if every one of them does", 13.5, 600, INK, "middle")
    s.line(L, 632, R, 632, INK, "ink")
    s.text(600, 622, "you prove yourself with your tripod user key", 13.5, 500, MUTED, "middle")
    s.legend(40, 728, ["curve", "lattice", "code", "hash"])
    s.text(1160, 728, "With a stock OpenSSH peer, both sides fall back to upstream algorithms.", 13.5, 400, MUTED, "end")
    return s.done()

def tripod():
    s = S(1200, 820, "tripod signature: one signature made of three")
    s.text(40, 58, "Tripod: one signature made of three", 28, 750)
    s.text(40, 88, "ssh-tripod-p384-mldsa87-slhdsa128f@paracoding.ai. Forging one means breaking lattices, hash functions and elliptic curves together.", 15, 400, MUTED)
    s.rect(40, 124, 170, 58, "#f6f7f9", RULE)
    s.text(125, 159, "Message M", 16, 700, anchor="middle")
    s.line(212, 153, 286, 153, INK, "ink")
    s.rect(290, 124, 620, 58, INK, rx=10)
    s.text(600, 150, "M′ = Prefix ‖ Label ‖ 0x00 ‖ SHA-512(M)", 16, 650, BG, "middle")
    s.text(600, 171, "the composite prefix and label bind every part to this exact composite", 12.5, 400, "#c9cfd8", "middle")
    s.text(930, 150, "Label = TRIPSIG-MLDSA87-SLHDSA-", 12.5, 500, MUTED)
    s.text(930, 168, "SHA2-128F-ECDSA-P384-SHA512", 12.5, 500, MUTED)
    lanes = [(40, "lattice", "ML-DSA-87", ["signs M′, context = Label", "randomized"], "4,627 bytes", "Verify before release"),
             (440, "hash", "SLH-DSA-SHA2-128f", ["signs M′, context = Label", "randomized, about 27 ms"], "17,088 bytes", "Verify before release"),
             (840, "curve", "ECDSA P-384", ["signs M′ with SHA-384", "minimal r and s"], "r, s: about 100 bytes", "Normalize to low-S (s ≤ n/2)")]
    for x, f, n, lines, size, check in lanes:
        c = FAM[f][0]
        s.path(f"M600 184 C 600 206, {x+160} 204, {x+160} 224", c, f, 2)
        s.rect(x, 228, 320, 128, FAM[f][1], c, rx=12)
        s.rect(x, 228, 6, 128, c, rx=3)
        s.text(x + 22, 260, n, 18, 750)
        s.text(x + 22, 286, lines[0], 14, 400, MUTED)
        s.text(x + 22, 306, lines[1], 14, 400, MUTED)
        s.text(x + 22, 336, size, 14, 700, c)
        s.line(x + 160, 358, x + 160, 384, c, f)
        s.rect(x + 30, 388, 260, 40, BG, c, rx=8, dash=True)
        s.text(x + 160, 413, check, 13.5, 600, c, "middle")
    s.text(40, 484, "Signature blob, drawn to scale: about 21,876 bytes", 16, 700)
    X0, WB = 40, 1120
    parts = [("lattice", 4627, "ML-DSA-87"), ("hash", 17088, "SLH-DSA-SHA2-128f"), ("curve", 104, "ECDSA")]
    tot = sum(p[1] for p in parts)
    widths = [max(30, round(WB * p[1] / tot)) for p in parts]
    widths[1] = WB - widths[0] - widths[2]
    x = X0
    for (f, n, label), w in zip(parts, widths):
        s.rect(x, 500, w, 46, FAM[f][0], rx=4)
        if w > 120:
            s.text(x + 14, 529, f"{label}  {n:,} bytes", 14, 650, BG)
        x += w
    s.text(1160, 572, "ECDSA r and s (about 100 bytes) widened so they show", 12.5, 400, MUTED, "end")
    s.text(40, 640, "Verifying", 18, 750)
    vx = 40
    for i, (f, label) in enumerate([("lattice", "ML-DSA-87 verifies"), ("hash", "SLH-DSA verifies"), ("curve", "ECDSA verifies, one encoding")]):
        s.rect(vx, 660, 250, 50, FAM[f][1], FAM[f][0], rx=10)
        s.text(vx + 125, 691, label, 14, 650, INK, "middle")
        if i < 2:
            s.text(vx + 270, 692, "and", 15, 700, MUTED, "middle")
        vx += 290
    s.line(912, 685, 946, 685, INK, "ink")
    s.rect(950, 660, 210, 50, INK, rx=10)
    s.text(1055, 691, "accept", 16, 700, BG, "middle")
    s.text(40, 760, "Public key 2,781 bytes: ML-DSA-87 2,592 + SLH-DSA 32 + P-384 point 97, plus framing. Loading a private key re-derives", 13.5, 400, MUTED)
    s.text(40, 782, "all three public keys and refuses the key if any half does not match.", 13.5, 400, MUTED)
    s.legend(840, 640, [])
    return s.done()

def kex():
    s = S(1200, 1060, "trissh three-family key exchange")
    s.text(40, 58, "The three-family key exchange", 28, 750)
    s.text(40, 88, "mceliece348864-mlkem768-x25519-sha512@paracoding.ai. Same shape as OpenSSH's mlkem768x25519-sha256, with a third KEM.", 15, 400, MUTED)
    C, V = 200, 1000
    for x, who in [(C, "Client"), (V, "Server")]:
        s.rect(x - 90, 116, 180, 50, INK, rx=10)
        s.text(x, 148, who, 18, 700, BG, "middle")
        s.line(x, 166, x, 1000, RULE, None, 3)
    def note(cx, y, w, lines, h=None):
        h = h or 24 + 22 * len(lines)
        s.rect(cx - w / 2, y, w, h, "#f6f7f9", RULE, rx=10)
        for i, (t, col, wt) in enumerate(lines):
            s.text(cx - w / 2 + 16, y + 30 + 22 * i, t, 14, wt, col)
    note(C, 186, 330, [("Generate three key pairs:", INK, 700),
                       ("Classic McEliece (78 ms)", FAM["code"][0], 600),
                       ("ML-KEM-768", FAM["lattice"][0], 600),
                       ("X25519", FAM["curve"][0], 600)])
    c = FAM["code"][0]
    for i in range(8):
        s.line(C + 2, 340 + 13 * i, V - 4, 340 + 13 * i, c, "code", 2)
    s.text(C + 24, 330, "PK_PART (32) x 8", 14.5, 750, c)
    s.text(C + 170, 330, "McEliece public key, in eight pieces", 14, 500, INK)
    s.text(V - 24, 330, "exactly 32,640 bytes each", 14, 600, MUTED, "end")
    msgs = [(482, None, "INIT (30)", "ML-KEM-768 key 1,184 + X25519 key 32", "exactly 1,216 bytes")]
    for y, f, tag, what, size in msgs:
        c = FAM[f][0] if f else INK
        s.line(C + 2, y, V - 4, y, c, f or "ink", 2.5)
        s.text(C + 24, y - 10, tag, 14.5, 750, c)
        s.text(C + 130, y - 10, what, 14, 500, INK)
        s.text(V - 24, y - 10, size, 14, 600, MUTED, "end")
    note(V, 520, 330, [("Only the next expected message", INK, 700),
                       ("has a handler. Anything else", MUTED, 400),
                       ("ends the key exchange.", MUTED, 400)])
    note(V, 632, 330, [("Encapsulate McEliece (0.1 ms)", FAM["code"][0], 600),
                       ("Encapsulate ML-KEM-768", FAM["lattice"][0], 600),
                       ("X25519 shared secret", FAM["curve"][0], 600),
                       ("K = SHA-512(three secrets)", INK, 700),
                       ("Sign the exchange hash with", INK, 400),
                       ("the tripod host key", INK, 400)])
    note(600, 552, 360, [("Why eight pieces?", INK, 700),
                         ("The McEliece key is 261,120 bytes; every", MUTED, 400),
                         ("SSH peer must accept 32,768-byte messages.", MUTED, 400),
                         ("Sizes are fixed by the algorithm name:", MUTED, 400),
                         ("no lengths or offsets are negotiated.", MUTED, 400)])
    y = 830
    s.line(V - 2, y, C + 4, y, INK, "ink", 2.5)
    s.text(C + 24, y - 10, "REPLY (31)", 14.5, 750, INK)
    s.text(C + 130, y - 10, "tripod host key, ciphertexts (96 + 1,088) and X25519 key (32), tripod signature", 14, 500, INK)
    note(C, 852, 330, [("Verify all three signatures", INK, 700),
                       ("Decapsulate McEliece (16 ms), ML-KEM", MUTED, 400),
                       ("X25519: the same K", MUTED, 400)])
    y = 978
    s.line(C + 4, y, V - 4, y, INK, "ink", 2.5, both=True)
    s.text(600, y - 10, "NEWKEYS: encrypted session keyed by K", 14.5, 700, INK, "middle")
    s.text(40, 1035, "Only the client generates a McEliece key pair. The server only encapsulates, so an unauthenticated client cannot make it do the expensive work.", 13.5, 400, MUTED)
    return s.done()

if __name__ == "__main__":
    out = sys.argv[1] if len(sys.argv) > 1 else "."
    os.makedirs(out, exist_ok=True)
    for name, fn in [("trissh-overview.svg", overview), ("trissh-tripod.svg", tripod), ("trissh-kex.svg", kex)]:
        open(os.path.join(out, name), "w").write(fn())
        print(name)
