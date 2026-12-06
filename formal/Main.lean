import TrisshFormal
open Trissh

/-!
`trissh_model`: the executable form of the receive-path model, for differential testing against a
real sshd. One case per input line:

    <strict 0|1> <mlkem-ok 0|1> <type>:<payload-bytes>:<first-four-bytes-as-number or ->  ...

and one output line per case: `reply`, `closed` or `open`. `--selftest` runs fixed cases.
-/

def parseMsg (t : String) : Option AMsg :=
  match t.splitOn ":" with
  | [ty, pl, dc] => do
    let ty ← ty.toNat?
    let pl ← pl.toNat?
    let d : Option Nat := if dc == "-" then none else dc.toNat?
    pure (classify ty pl d)
  | _ => none

def verdict (s : St) : String :=
  match s.phase with
  | .replied => "reply"
  | .dead => "closed"
  | _ => "open"

def runLine (line : String) : Option String :=
  match (line.splitOn " ").filter (· ≠ "") with
  | st :: ok :: msgs => do
    let ms ← msgs.mapM parseMsg
    pure (verdict (run (St.init (st == "1") (ok == "1")) ms))
  | _ => none

partial def loop (i o : IO.FS.Stream) : IO Unit := do
  let line ← i.getLine
  if line.isEmpty then return
  o.putStrLn ((runLine ((line.replace "\n" "").replace "\r" "")).getD "error")
  o.flush
  loop i o

def cases : List (String × String) := [
  ("1 1 32:130564:130560 33:130564:130560 30:1220:1216", "reply"),
  ("0 1 32:130564:130560 33:130564:130560 30:1220:1216", "reply"),
  ("1 0 32:130564:130560 33:130564:130560 30:1220:1216", "closed"),
  ("1 1 33:130564:130560 32:130564:130560 30:1220:1216", "closed"),
  ("0 1 33:130564:130560 32:130564:130560 30:1220:1216", "open"),
  ("0 1 34:10:6 32:130564:130560 31:5:1 33:130564:130560 30:1220:1216", "reply"),
  ("1 1 32:130563:130559", "closed"),
  ("1 1 32:130565:130561", "closed"),
  ("1 1 32:130565:130560", "closed"),
  ("1 1 32:104:130560", "closed"),
  ("0 1 32:130564:130560 32:130564:130560 33:130564:130560 30:1220:1216", "reply"),
  ("1 1 32:130564:130560 32:130564:130560", "closed"),
  ("1 1 30:262340:262336", "closed"),
  ("0 1 30:262340:262336", "closed"),
  ("0 1 32:130564:130560 33:130564:130560", "open"),
  ("0 1 32:130564:130560 33:130564:130560 30:1219:1215", "closed"),
  ("0 1 32:130564:130560 33:130564:130560 30:1221:1217", "closed")
]

def selftest : IO UInt32 := do
  let mut bad := 0
  for (c, want) in cases do
    let got := (runLine c).getD "error"
    if got == want then IO.println s!"ok   {c} -> {got}"
    else
      IO.println s!"FAIL {c} -> {got}, expected {want}"
      bad := bad + 1
  IO.println s!"{cases.length} cases, {bad} failed"
  return (if bad == 0 then 0 else 1)

def main (args : List String) : IO UInt32 := do
  if args == ["--selftest"] then selftest
  else
    loop (← IO.getStdin) (← IO.getStdout)
    return 0
