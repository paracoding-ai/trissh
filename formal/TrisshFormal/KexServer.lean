import TrisshFormal.Sizes
/-!
# The server's receive path for the three-family key exchange

A model of `input_kex_trissh_part` and `input_kex_gen_init` in kexgen.c, together with what the
packet layer and `kex_protocol_error` (kex.c) do around them:

* the packet layer refuses any packet whose length field exceeds PACKET_MAX_SIZE (fatal);
* the client sends the McEliece public key as eight SSH2_MSG_KEX_MCELIECE_PK_PART (32) messages of
  exactly `partLen` bytes, then SSH2_MSG_KEX_ECDH_INIT (30);
* at every step exactly one message type has a handler: the piece handler until the eighth piece,
  then INIT. Every other key-exchange message reaches `kex_protocol_error`, which ignores it
  (replies SSH2_MSG_UNIMPLEMENTED) or, under strict KEX, ends the connection;
* a handler that receives a message which is not exactly one SSH string of exactly the expected
  size ends the connection;
* the INIT handler encapsulates only if the ML-KEM-768 public key in THAT message passes the
  FIPS 203 check. (The flag belongs to each message: differential fuzzing found that a
  per-connection flag was wrong for an ignored early INIT followed by a good one.)

`AMsg` abstracts a message to the facts the code branches on. `classify` (below) derives them from
what is actually on the wire, and the executable model uses `classify`.
-/
namespace Trissh

inductive Phase where
  | awaitPiece | awaitInit | replied | dead
  deriving DecidableEq, Repr, Inhabited

/-- the message type, as the dispatch table sees it -/
inductive Kind where
  | part    -- SSH2_MSG_KEX_MCELIECE_PK_PART (32)
  | init    -- SSH2_MSG_KEX_ECDH_INIT (30)
  | other   -- any other key-exchange message type
  deriving DecidableEq, Repr, Inhabited

structure AMsg where
  kind  : Kind
  /-- the payload is exactly one SSH string of the size this kind requires, and nothing else -/
  exact : Bool
  /-- the packet's length field exceeds PACKET_MAX_SIZE -/
  big   : Bool
  /-- INIT only: the ML-KEM-768 public key in this message passes the FIPS 203 modulus check -/
  kemOk : Bool
  deriving DecidableEq, Repr, Inhabited

structure St where
  phase    : Phase
  /-- bytes held in kex->trissh_parts -/
  buffered : Nat
  strict   : Bool
  deriving DecidableEq, Repr, Inhabited

def St.init (strict : Bool) : St := ⟨.awaitPiece, 0, strict⟩

/-- fatal error: the connection ends and kex->trissh_parts is freed -/
def kill (s : St) : St := { s with phase := .dead, buffered := 0 }

/-- reply sent; the pieces were moved into the client blob and freed with it -/
def finish (s : St) : St := { s with phase := .replied, buffered := 0 }

/-- kex_protocol_error -/
def unexpected (s : St) : St := if s.strict then kill s else s

def stepPiece (s : St) (m : AMsg) : St :=
  match m.kind with
  | .part =>
      if m.exact && decide (s.buffered + partLen ≤ mcePk) then
        { s with phase := if s.buffered + partLen = mcePk then .awaitInit else .awaitPiece,
                 buffered := s.buffered + partLen }
      else kill s
  | _ => unexpected s

def stepInit (s : St) (m : AMsg) : St :=
  match m.kind with
  | .init => if m.exact && s.buffered == mcePk && m.kemOk then finish s else kill s
  | _ => unexpected s

def step (s : St) (m : AMsg) : St :=
  match s.phase with
  | .replied => s
  | .dead => s
  | .awaitPiece => if m.big then kill s else stepPiece s m
  | .awaitInit => if m.big then kill s else stepInit s m

def run (s : St) (ms : List AMsg) : St := ms.foldl step s

/-! ## Basic facts -/

@[simp] theorem run_nil (s : St) : run s [] = s := rfl
@[simp] theorem run_cons (s : St) (m : AMsg) (ms : List AMsg) :
    run s (m :: ms) = run (step s m) ms := rfl

theorem run_absorbing (s : St) (ms : List AMsg)
    (h : s.phase = .dead ∨ s.phase = .replied) : run s ms = s := by
  induction ms generalizing s with
  | nil => rfl
  | cons m ms ih =>
    have hs : step s m = s := by
      rcases h with h | h <;> simp [step, h]
    rw [run_cons, hs]
    exact ih s h

@[simp] theorem run_kill (s : St) (ms : List AMsg) : run (kill s) ms = kill s :=
  run_absorbing _ ms (Or.inl rfl)

@[simp] theorem run_finish (s : St) (ms : List AMsg) : run (finish s) ms = finish s :=
  run_absorbing _ ms (Or.inr rfl)

/-! ## The buffer never exceeds one McEliece key, and is exactly one key when INIT is armed -/

def Inv (s : St) : Prop :=
  s.buffered ≤ mcePk ∧
  (s.phase = .awaitPiece → s.buffered < mcePk ∧ s.buffered % partLen = 0) ∧
  (s.phase = .awaitInit → s.buffered = mcePk)

theorem init_inv (a : Bool) : Inv (St.init a) := by
  simp [Inv, St.init, mcePk]

theorem step_inv (s : St) (m : AMsg) (h : Inv s) : Inv (step s m) := by
  obtain ⟨phase, buf, strict⟩ := s
  obtain ⟨kind, exact, big, ok⟩ := m
  simp only [Inv] at h ⊢
  cases phase <;> cases kind <;> cases exact <;> cases big <;> cases strict <;> cases ok <;>
    simp_all [step, stepPiece, stepInit, kill, finish, unexpected, partLen, mcePk] <;>
    (try split) <;> (try split) <;> simp_all <;> omega

theorem run_inv (s : St) (ms : List AMsg) (h : Inv s) : Inv (run s ms) := by
  induction ms generalizing s with
  | nil => simpa using h
  | cons m ms ih => exact ih _ (step_inv s m h)

/-- No input sequence makes the server hold more than one McEliece public key of pieces. -/
theorem buffer_bounded (strict : Bool) (ms : List AMsg) :
    (run (St.init strict) ms).buffered ≤ mcePk :=
  (run_inv _ ms (init_inv strict)).1

/-! ## Under strict KEX the server replies exactly for eight pieces, then INIT -/

def vP (m : AMsg) : Bool := m.kind == .part && m.exact && !m.big
def vI (m : AMsg) : Bool := m.kind == .init && m.exact && !m.big && m.kemOk

/-- the strict-KEX state after `n` valid pieces -/
def sP (n : Nat) : St := ⟨if n = nParts then .awaitInit else .awaitPiece, partLen * n, true⟩

theorem strict_piece (n : Nat) (hn : n < nParts) (m : AMsg) :
    step (sP n) m = if vP m then sP (n + 1) else kill (sP n) := by
  obtain ⟨kind, exact, big, ok⟩ := m
  have h1 : n ≠ nParts := by omega
  have h2 : partLen * n + partLen ≤ mcePk := by simp only [nParts] at hn; simp only [partLen, mcePk]; omega
  have h3 : partLen * (n + 1) = partLen * n + partLen := by simp only [partLen]; omega
  have h4 : (partLen * n + partLen = mcePk) ↔ (n + 1 = nParts) := by
    simp only [partLen, mcePk, nParts]; omega
  cases kind <;> cases exact <;> cases big <;>
    simp [step, sP, stepPiece, unexpected, kill, vP, h1, h2, h3, h4]

theorem strict_init (m : AMsg) :
    step (sP nParts) m = if vI m then finish (sP nParts) else kill (sP nParts) := by
  obtain ⟨kind, exact, big, ok⟩ := m
  have h : partLen * nParts = mcePk := by decide
  cases kind <;> cases exact <;> cases big <;> cases ok <;>
    simp [step, sP, stepInit, unexpected, kill, finish, vI, h]

theorem strict_from (k : Nat) : ∀ (n : Nat) (ms : List AMsg), n + k = nParts →
    ((run (sP n) ms).phase = .replied ↔
      ∃ ps c rest, ms = ps ++ c :: rest ∧ ps.length = k ∧ (∀ p ∈ ps, vP p = true) ∧
        vI c = true) := by
  induction k with
  | zero =>
    intro n ms hn
    simp only [Nat.add_zero] at hn
    subst hn
    rcases ms with _ | ⟨m, rest⟩
    · simp [sP]
    · rw [run_cons, strict_init]
      by_cases hv : vI m = true
      · rw [if_pos hv, run_finish]
        exact ⟨fun _ => ⟨[], m, rest, rfl, rfl, by simp, hv⟩, fun _ => rfl⟩
      · rw [if_neg hv, run_kill]
        constructor
        · intro h; simp [kill] at h
        · rintro ⟨ps, c, r, heq, hl, -, hc⟩
          rw [List.length_eq_zero_iff] at hl
          subst hl
          simp only [List.nil_append, List.cons.injEq] at heq
          obtain ⟨rfl, -⟩ := heq
          exact absurd hc hv
  | succ k ih =>
    intro n ms hn
    have hlt : n < nParts := by omega
    rcases ms with _ | ⟨m, rest⟩
    · constructor
      · intro h
        have : n ≠ nParts := by omega
        simp [sP, this] at h
      · rintro ⟨ps, c, r, heq, -⟩
        exact absurd heq (by simp)
    · rw [run_cons, strict_piece n hlt]
      by_cases hv : vP m = true
      · rw [if_pos hv, ih (n + 1) rest (by omega)]
        constructor
        · rintro ⟨ps, c, r, heq, hl, hp, hc⟩
          refine ⟨m :: ps, c, r, by simp [heq], by simp [hl], ?_, hc⟩
          intro p hp'
          simp only [List.mem_cons] at hp'
          rcases hp' with rfl | hp'
          · exact hv
          · exact hp p hp'
        · rintro ⟨ps, c, r, heq, hl, hp, hc⟩
          rcases ps with _ | ⟨p, ps⟩
          · simp at hl
          · simp only [List.cons_append, List.cons.injEq] at heq
            obtain ⟨rfl, rfl⟩ := heq
            exact ⟨ps, c, r, rfl, by simpa using hl,
              fun q hq => hp q (List.mem_cons_of_mem _ hq), hc⟩
      · rw [if_neg hv, run_kill]
        constructor
        · intro h; simp [kill] at h
        · rintro ⟨ps, c, r, heq, hl, hp, -⟩
          rcases ps with _ | ⟨p, ps⟩
          · simp at hl
          · simp only [List.cons_append, List.cons.injEq] at heq
            obtain ⟨rfl, -⟩ := heq
            exact absurd (hp _ (List.mem_cons_self ..)) hv

/-- Under strict KEX the server replies if and only if the first nine messages are exactly eight
    valid pieces and then a valid INIT. -/
theorem strict_reply_iff (ms : List AMsg) :
    (run (St.init true) ms).phase = .replied ↔
      ∃ ps c rest, ms = ps ++ c :: rest ∧ ps.length = nParts ∧ (∀ p ∈ ps, vP p = true) ∧
        vI c = true := by
  have h : St.init true = sP 0 := by simp [St.init, sP, nParts]
  rw [h]
  exact strict_from nParts 0 ms (by simp)

/-! ## Without strict KEX, an unexpected message changes nothing -/

def armed : Phase → Option Kind
  | .awaitPiece => some .part
  | .awaitInit => some .init
  | _ => none

theorem nonstrict_unexpected_is_noop (s : St) (m : AMsg)
    (hs : s.strict = false) (hb : m.big = false) (hk : armed s.phase ≠ some m.kind) :
    step s m = s := by
  obtain ⟨phase, buf, strict⟩ := s
  obtain ⟨kind, exact, big, ok⟩ := m
  simp only at hs hb hk
  subst hs; subst hb
  cases phase <;> cases kind <;> simp_all [step, stepPiece, stepInit, unexpected, armed]

/-- Under strict KEX, every unexpected message ends the connection. -/
theorem strict_unexpected_kills (s : St) (m : AMsg)
    (hs : s.strict = true) (hk : armed s.phase ≠ some m.kind) (hp : armed s.phase ≠ none) :
    (step s m).phase = .dead := by
  obtain ⟨phase, buf, strict⟩ := s
  obtain ⟨kind, exact, big, ok⟩ := m
  simp only at hs hk hp
  subst hs
  cases phase <;> cases kind <;> cases big <;> simp_all [step, stepPiece, stepInit, unexpected, kill, armed]

/-! ## From the wire to the model -/

def needFor : Kind → Nat
  | .part => partLen
  | .init => smallLen
  | .other => 0

def kindOf (ty : Nat) : Kind :=
  if ty = 32 then .part else if ty = 30 then .init else .other

/-- `ty`: message type. `payload`: bytes after the type byte. `declared`: the big-endian value of
    the first four payload bytes, if there are four. `sshpkt_get_string_direct` followed by
    `sshpkt_get_end` succeeds exactly when declared = payload - 4. -/
def classify (ty payload : Nat) (declared : Option Nat) (kemOk : Bool := true) : AMsg :=
  let k := kindOf ty
  { kind := k
    exact := k != .other && declared == some (needFor k) && payload == needFor k + 4
    big := decide (packLen (payload + 1) > packetMax)
    kemOk := kemOk }

/-- A message that is exactly right is never too big for a packet. -/
theorem exact_not_big (ty payload : Nat) (d : Option Nat) (k : Bool)
    (h : (classify ty payload d k).exact = true) : (classify ty payload d k).big = false := by
  unfold classify at *
  simp only [Bool.and_eq_true, bne_iff_ne, ne_eq, beq_iff_eq] at h
  obtain ⟨⟨hk, _⟩, hp⟩ := h
  simp only [decide_eq_false_iff_not, Nat.not_lt]
  subst hp
  unfold kindOf at *
  split <;> (try split) <;> simp_all [needFor] <;> decide

end Trissh
