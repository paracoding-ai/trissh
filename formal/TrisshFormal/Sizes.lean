/-!
# Sizes in trissh's three-family key exchange

The constants below are the ones kex.h and kexmceliecemlkem768x25519.c fix at compile time. The
theorems are checked by Lean's kernel, not by running code.
-/
namespace Trissh

/-- Classic McEliece 348864 public key, bytes (KEX_TRISSH_MCELIECE_PKLEN) -/
def mcePk : Nat := 261120
/-- the number of pieces the client sends it in (KEX_TRISSH_NPARTS) -/
def nParts : Nat := 8
/-- each piece (KEX_TRISSH_PART_LEN) -/
def partLen : Nat := 32640
def mlkemPk : Nat := 1184
def x25519Len : Nat := 32
/-- the string carried by SSH2_MSG_KEX_ECDH_INIT: ML-KEM-768 and X25519 public keys -/
def smallLen : Nat := mlkemPk + x25519Len
/-- OpenSSH PACKET_MAX_SIZE -/
def packetMax : Nat := 262144
/-- the uncompressed payload every implementation must accept (RFC 4253 6.1) -/
def rfcPayloadMin : Nat := 32768

/-- padding added to an unencrypted packet whose payload (type byte included) is `n` bytes:
    total length is a multiple of 8 and padding is at least 4 bytes -/
def padLen (n : Nat) : Nat :=
  if 8 - (5 + n) % 8 < 4 then 8 - (5 + n) % 8 + 8 else 8 - (5 + n) % 8

/-- the packet_length field for a payload of `n` bytes -/
def packLen (n : Nat) : Nat := 1 + n + padLen n

theorem pieces_cover_key : nParts * partLen = mcePk := by decide
theorem client_blob_size : mcePk + smallLen = 262336 := by decide

/-- Why the McEliece key is split at all: the whole client blob as one SSH string does not fit
    in one packet. -/
theorem whole_blob_does_not_fit : packLen (1 + 4 + (mcePk + smallLen)) > packetMax := by decide

/-- The McEliece key alone, as one SSH string, exceeds what RFC 4253 requires a peer to accept. -/
theorem key_exceeds_rfc_minimum : 1 + 4 + mcePk > rfcPayloadMin := by decide

/-- Each piece, as a message type byte plus one SSH string, is within RFC 4253's 32768-byte
    payload minimum, so any conforming peer accepts it. -/
theorem piece_fits_rfc_minimum : 1 + 4 + partLen ≤ rfcPayloadMin := by decide

/-- ... and so also within OpenSSH's packet limit. -/
theorem piece_fits : packLen (1 + 4 + partLen) ≤ packetMax := by decide

theorem init_fits_rfc_minimum : 1 + 4 + smallLen ≤ rfcPayloadMin := by decide

theorem init_fits : packLen (1 + 4 + smallLen) ≤ packetMax := by decide

theorem padLen_bounds (n : Nat) : 4 ≤ padLen n ∧ padLen n ≤ 11 := by
  unfold padLen
  split <;> omega

theorem packLen_aligned (n : Nat) : (4 + packLen n) % 8 = 0 := by
  unfold packLen padLen
  split <;> omega

end Trissh
