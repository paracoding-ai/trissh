import TrisshFormal.Sizes
/-!
# The server's receive path for the three-family key exchange

A model of `input_kex_trissh_part` and `input_kex_gen_init` in kexgen.c, together with what the
packet layer and `kex_protocol_error` (kex.c) do around them:

* the packet layer refuses any packet whose length field exceeds PACKET_MAX_SIZE (fatal);
* at every step exactly one message type has a handler: PART1 (32), then PART2 (33), then
  KEX_ECDH_INIT (30). Every other key-exchange message reaches `kex_protocol_error`, which
  ignores it (replies SSH2_MSG_UNIMPLEMENTED) or, under strict KEX, ends the connection;
* a handler that receives a message which is not exactly one SSH string of exactly the expected
  size ends the connection;
* the INIT handler encapsulates only if the ML-KEM-768 public key in THAT message passes the
  FIPS 203 check. (Until 6 Dec 2026 the model carried one flag per connection; differential
  fuzzing found a non-strict case it got wrong: an early, ignored INIT with a bad key followed by
  a good one. The flag now belongs to each message.)

`AMsg` abstracts a message to the three facts the code branches on. `classify` (below) derives
them from what is actually on the wire, and the executable model uses `classify`.
-/
namespace Trissh

inductive Phase where
  | awaitPart1 | awaitPart2 | awaitInit | replied | dead
  deriving DecidableEq, Repr, Inhabited

/-- the message type, as the dispatch table sees it -/
inductive Kind where
  | part1   -- SSH2_MSG_KEX_TRISSH_PART1 (32)
  | part2   -- SSH2_MSG_KEX_TRISSH_PART2 (33)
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

def St.init (strict : Bool) : St := ⟨.awaitPart1, 0, strict⟩

/-- fatal error: the connection ends and kex->trissh_parts is freed -/
def kill (s : St) : St := { s with phase := .dead, buffered := 0 }

/-- reply sent; the pieces were moved into the client blob and freed with it -/
def finish (s : St) : St := { s with phase := .replied, buffered := 0 }

/-- kex_protocol_error -/
def unexpected (s : St) : St := if s.strict then kill s else s

def stepP1 (s : St) (m : AMsg) : St :=
  match m.kind with
  | .part1 => if m.exact then { s with phase := .awaitPart2, buffered := partLen } else kill s
  | _ => unexpected s

def stepP2 (s : St) (m : AMsg) : St :=
  match m.kind with
  | .part2 =>
      if m.exact && s.buffered == partLen then
        { s with phase := .awaitInit, buffered := s.buffered + partLen }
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
  | .awaitPart1 => if m.big then kill s else stepP1 s m
  | .awaitPart2 => if m.big then kill s else stepP2 s m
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
  (s.phase = .awaitPart1 → s.buffered = 0) ∧
  (s.phase = .awaitPart2 → s.buffered = partLen) ∧
  (s.phase = .awaitInit → s.buffered = mcePk)

theorem init_inv (a : Bool) : Inv (St.init a) := by
  simp [Inv, St.init]

theorem step_inv (s : St) (m : AMsg) (h : Inv s) : Inv (step s m) := by
  obtain ⟨phase, buf, strict⟩ := s
  obtain ⟨kind, exact, big, ok⟩ := m
  simp only [Inv] at h ⊢
  cases phase <;> cases kind <;> cases exact <;> cases big <;> cases strict <;> cases ok <;>
    simp_all [step, stepP1, stepP2, stepInit, kill, finish, unexpected, partLen, mcePk] <;>
    (try split) <;> simp_all <;> omega

theorem run_inv (s : St) (ms : List AMsg) (h : Inv s) : Inv (run s ms) := by
  induction ms generalizing s with
  | nil => simpa using h
  | cons m ms ih => exact ih _ (step_inv s m h)

/-- No input sequence makes the server hold more than one McEliece public key of pieces. -/
theorem buffer_bounded (strict : Bool) (ms : List AMsg) :
    (run (St.init strict) ms).buffered ≤ mcePk :=
  (run_inv _ ms (init_inv strict)).1

/-! ## Under strict KEX the server replies exactly for PART1, PART2, INIT -/

def v1 (m : AMsg) : Bool := m.kind == .part1 && m.exact && !m.big
def v2 (m : AMsg) : Bool := m.kind == .part2 && m.exact && !m.big
def vI (m : AMsg) : Bool := m.kind == .init && m.exact && !m.big && m.kemOk

theorem strict_p1 (m : AMsg) :
    step ⟨.awaitPart1, 0, true⟩ m =
      if v1 m then ⟨.awaitPart2, partLen, true⟩ else kill ⟨.awaitPart1, 0, true⟩ := by
  obtain ⟨kind, exact, big, ok⟩ := m
  cases kind <;> cases exact <;> cases big <;> cases ok <;> rfl

theorem strict_p2 (m : AMsg) :
    step ⟨.awaitPart2, partLen, true⟩ m =
      if v2 m then ⟨.awaitInit, mcePk, true⟩ else kill ⟨.awaitPart2, partLen, true⟩ := by
  obtain ⟨kind, exact, big, ok⟩ := m
  cases kind <;> cases exact <;> cases big <;> cases ok <;> rfl

theorem strict_init (m : AMsg) :
    step ⟨.awaitInit, mcePk, true⟩ m =
      if vI m then finish ⟨.awaitInit, mcePk, true⟩ else kill ⟨.awaitInit, mcePk, true⟩ := by
  obtain ⟨kind, exact, big, ok⟩ := m
  cases kind <;> cases exact <;> cases big <;> cases ok <;> rfl

theorem strict_reply_iff (ms : List AMsg) :
    (run (St.init true) ms).phase = .replied ↔
      ∃ a b c rest, ms = a :: b :: c :: rest ∧ v1 a = true ∧ v2 b = true ∧ vI c = true := by
  rcases ms with _ | ⟨a, _ | ⟨b, _ | ⟨c, rest⟩⟩⟩
  · constructor
    · intro h; simp [St.init] at h
    · rintro ⟨a', b', c', rest', heq, -⟩; simp at heq
  · rw [run_cons, run_nil, St.init, strict_p1]
    constructor
    · intro h; split at h <;> simp [kill] at h
    · rintro ⟨a', b', c', rest', heq, -⟩; simp at heq
  · rw [run_cons, St.init, strict_p1]
    constructor
    · intro h
      by_cases h1 : v1 a = true
      · rw [if_pos h1, run_cons, run_nil, strict_p2] at h
        split at h <;> simp [kill] at h
      · rw [if_neg h1, run_kill] at h; simp [kill] at h
    · rintro ⟨a', b', c', rest', heq, -⟩; simp at heq
  · rw [run_cons, St.init, strict_p1]
    by_cases h1 : v1 a = true
    · rw [if_pos h1, run_cons, strict_p2]
      by_cases h2 : v2 b = true
      · rw [if_pos h2, run_cons, strict_init]
        by_cases h3 : vI c = true
        · rw [if_pos h3, run_finish]
          exact ⟨fun _ => ⟨a, b, c, rest, rfl, h1, h2, h3⟩, fun _ => rfl⟩
        · rw [if_neg h3, run_kill]
          constructor
          · intro h; simp [kill] at h
          · rintro ⟨a', b', c', rest', heq, _, _, hc⟩
            simp only [List.cons.injEq] at heq
            obtain ⟨rfl, rfl, rfl, rfl⟩ := heq
            exact absurd hc h3
      · rw [if_neg h2, run_kill]
        constructor
        · intro h; simp [kill] at h
        · rintro ⟨a', b', c', rest', heq, _, hb, _⟩
          simp only [List.cons.injEq] at heq
          obtain ⟨rfl, rfl, rfl, rfl⟩ := heq
          exact absurd hb h2
    · rw [if_neg h1, run_kill]
      constructor
      · intro h; simp [kill] at h
      · rintro ⟨a', b', c', rest', heq, ha, _, _⟩
        simp only [List.cons.injEq] at heq
        obtain ⟨rfl, rfl, rfl, rfl⟩ := heq
        exact absurd ha h1

/-! ## Without strict KEX, an unexpected message changes nothing -/

def armed : Phase → Option Kind
  | .awaitPart1 => some .part1
  | .awaitPart2 => some .part2
  | .awaitInit => some .init
  | _ => none

theorem nonstrict_unexpected_is_noop (s : St) (m : AMsg)
    (hs : s.strict = false) (hb : m.big = false) (hk : armed s.phase ≠ some m.kind) :
    step s m = s := by
  obtain ⟨phase, buf, strict⟩ := s
  obtain ⟨kind, exact, big, ok⟩ := m
  simp only at hs hb hk
  subst hs; subst hb
  cases phase <;> cases kind <;> simp_all [step, stepP1, stepP2, stepInit, unexpected, armed]

/-- Under strict KEX, every unexpected message ends the connection. -/
theorem strict_unexpected_kills (s : St) (m : AMsg)
    (hs : s.strict = true) (hk : armed s.phase ≠ some m.kind) (hp : armed s.phase ≠ none) :
    (step s m).phase = .dead := by
  obtain ⟨phase, buf, strict⟩ := s
  obtain ⟨kind, exact, big, ok⟩ := m
  simp only at hs hk hp
  subst hs
  cases phase <;> cases kind <;> cases big <;> simp_all [step, stepP1, stepP2, stepInit, unexpected, kill, armed]

/-! ## From the wire to the model -/

def needFor : Kind → Nat
  | .part1 => partLen
  | .part2 => partLen
  | .init => smallLen
  | .other => 0

def kindOf (ty : Nat) : Kind :=
  if ty = 32 then .part1 else if ty = 33 then .part2 else if ty = 30 then .init else .other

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
  split <;> (try split) <;> (try split) <;> simp_all [needFor] <;> decide

end Trissh
