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

end Trissh
