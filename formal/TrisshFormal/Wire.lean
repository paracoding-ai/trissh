/-!
# Wire encoding of the ECDSA leg of a tripod signature

A tripod signature carries ECDSA's `r` and `s` as SSH mpints (RFC 4251). OpenSSH reads them with
`sshbuf_get_bignum2_bytes_direct` (sshbuf-getput-basic.c), modeled exactly here: refuse a set top
bit (negative), refuse more than 2049 bytes (or 2049 with a nonzero first byte), then trim leading
zero bytes. Bytes are modeled as naturals below 256.
-/
namespace Trissh

def bytesToNat (bs : List Nat) : Nat := bs.foldl (fun acc b => acc * 256 + b) 0

/-- `sshbuf_get_bignum2_bytes_direct` followed by `BN_bin2bn` -/
def decodeMpint (b : List Nat) : Option Nat :=
  match b with
  | [] => some 0
  | h :: _ =>
    if h ≥ 128 then none
    else if b.length > 2049 ∨ (b.length = 2049 ∧ h ≠ 0) then none
    else some (bytesToNat (b.dropWhile (· == 0)))

/-- FINDING: the decoder accepts more than one encoding of the same number. -/
theorem mpint_not_canonical : decodeMpint [0, 1] = decodeMpint [1] ∧ ([0, 1] : List Nat) ≠ [1] := by
  decide

/-- Any accepted encoding stays accepted, with the same value, behind one more zero byte
    (while it stays under the length limit). So every r and s has many wire forms. -/
theorem mpint_zero_prefix (h : Nat) (t : List Nat) (hh : h < 128) (hlen : (h :: t).length < 2048) :
    decodeMpint (0 :: h :: t) = decodeMpint (h :: t) := by
  simp only [decodeMpint]
  have h1 : ¬ (0 ≥ 128) := by omega
  have h2 : ¬ (h ≥ 128) := by omega
  simp only [List.length_cons] at hlen
  simp only [h1, h2, ite_false, List.length_cons]
  have h3 : ¬ (t.length + 1 + 1 > 2049 ∨ (t.length + 1 + 1 = 2049 ∧ (0 : Nat) ≠ 0)) := by omega
  have h4 : ¬ (t.length + 1 > 2049 ∨ (t.length + 1 = 2049 ∧ h ≠ 0)) := by omega
  simp only [h3, h4, ite_false]
  simp [List.dropWhile]

/-- minimal big-endian bytes -/
def natToBytes (n : Nat) : List Nat :=
  if h : n = 0 then [] else natToBytes (n / 256) ++ [n % 256]
termination_by n
decreasing_by omega

/-- the RFC 4251 encoding: minimal, with one zero byte only when the top bit would be set -/
def encodeMpint (n : Nat) : List Nat :=
  match natToBytes n with
  | [] => []
  | h :: t => if h ≥ 128 then 0 :: h :: t else h :: t

/-- A strict decoder: accept only the one RFC 4251 encoding of the value. -/
def decodeMpintStrict (b : List Nat) : Option Nat :=
  match decodeMpint b with
  | some n => if encodeMpint n = b then some n else none
  | none => none

theorem strict_spec (b : List Nat) (n : Nat) (h : decodeMpintStrict b = some n) :
    encodeMpint n = b := by
  unfold decodeMpintStrict at h
  split at h
  · rename_i m _
    by_cases he : encodeMpint m = b
    · rw [if_pos he] at h
      cases h
      exact he
    · rw [if_neg he] at h
      cases h
  · cases h

/-- With the strict decoder, a value has exactly one accepted encoding. -/
theorem strict_canonical (a b : List Nat) (n : Nat)
    (ha : decodeMpintStrict a = some n) (hb : decodeMpintStrict b = some n) : a = b := by
  rw [← strict_spec a n ha, ← strict_spec b n hb]

/-! ## What tripod verification now enforces (ssh-tripod.c, after the hardening fix) -/

/-- `tripod_get_bignum2_canonical`: refuse a leading zero byte unless it is needed to keep the
    top bit of the next byte clear. -/
def cCanonical : List Nat → Bool
  | [] => true
  | 0 :: [] => false
  | 0 :: x :: _ => decide (x ≥ 128)
  | _ => true

/-- The C rule refuses every redundant zero prefix the upstream reader would have accepted. -/
theorem cCanonical_rejects_zero_prefix (h : Nat) (t : List Nat) (hh : h < 128) :
    cCanonical (0 :: h :: t) = false := by
  simp [cCanonical]; omega

theorem cCanonical_rejects_lone_zero : cCanonical [0] = false := by decide

/-- The upstream finding, closed: the two encodings of 1 that `mpint_not_canonical` exhibits
    are not both accepted any more. -/
theorem zero_padded_one_refused : cCanonical [0, 1] = false ∧ cCanonical [1] = true := by decide

/-- Low-S: the group order n of P-384 is odd (it is prime). For every s in (0, n) exactly one of
    s and n - s is at most n / 2, so of the two valid ECDSA forms (r, s) and (r, n - s), tripod
    accepts exactly one, and signing always emits that one. -/
theorem lowS_exactly_one (n s : Nat) (hn : n % 2 = 1) (h0 : 0 < s) (h1 : s < n) :
    (s ≤ n / 2 ∧ ¬ (n - s ≤ n / 2)) ∨ (¬ (s ≤ n / 2) ∧ n - s ≤ n / 2) := by
  omega

end Trissh
