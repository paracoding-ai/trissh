/-!
# The session-key combiner

K = SHA-512(mceliece_ss || mlkem768_ss || x25519_shared), each component exactly 32 bytes. Because
the components have fixed lengths, the concatenation is unambiguous: two different triples of
secrets can never produce the same input to SHA-512.
-/
namespace Trissh

theorem concat3_injective {α : Type} (a b c a' b' c' : List α)
    (ha : a.length = 32) (ha' : a'.length = 32) (hb : b.length = 32) (hb' : b'.length = 32)
    (h : a ++ b ++ c = a' ++ b' ++ c') : a = a' ∧ b = b' ∧ c = c' := by
  have hab : (a ++ b).length = (a' ++ b').length := by simp [ha, ha', hb, hb']
  obtain ⟨h1, h2⟩ := List.append_inj h hab
  obtain ⟨h3, h4⟩ := List.append_inj h1 (by rw [ha, ha'])
  exact ⟨h3, h4, h2⟩

end Trissh
