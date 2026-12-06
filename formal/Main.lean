import TrisshFormal
open Trissh

/-!
`trissh_model`: the executable form of the receive-path model, for differential testing against a
real sshd. One case per input line:

    <strict 0|1> <type>:<payload-bytes>:<first-four-bytes-as-number or ->[:0]  ...

A trailing `:0` marks a message (INIT) whose ML-KEM-768 key fails the FIPS 203 check.

and one output line per case: `reply`, `closed` or `open`. `--selftest` runs fixed cases.
-/

def parseMsg (t : String) : Option AMsg :=
  match t.splitOn ":" with
  | [ty, pl, dc] => go ty pl dc true
  | [ty, pl, dc, k] => if k == "0" then go ty pl dc false else if k == "1" then go ty pl dc true else none
  | _ => none
where
  go (ty pl dc : String) (k : Bool) : Option AMsg := do
    let ty ← ty.toNat?
    let pl ← pl.toNat?
    let d : Option Nat := if dc == "-" then none else dc.toNat?
    pure (classify ty pl d k)

def verdict (s : St) : String :=
  match s.phase with
  | .replied => "reply"
  | .dead => "closed"
  | _ => "open"

def runLine (line : String) : Option String :=
  match (line.splitOn " ").filter (· ≠ "") with
  | st :: msgs => do
    let ms ← msgs.mapM parseMsg
    pure (verdict (run (St.init (st == "1")) ms))
  | _ => none

partial def loop (i o : IO.FS.Stream) : IO Unit := do
  let line ← i.getLine
  if line.isEmpty then return
  o.putStrLn ((runLine ((line.replace "\n" "").replace "\r" "")).getD "error")
  o.flush
  loop i o

def cases : List (String × String) := [
  ("1 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 30:1220:1216", "reply"),
  ("0 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 30:1220:1216", "reply"),
  ("1 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 30:1220:1216:0", "closed"),
  ("1 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 30:1220:1216", "closed"),
  ("0 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 30:1220:1216", "open"),
  ("0 34:10:6 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 31:5:1 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 30:1220:1216", "reply"),
  ("1 32:32643:32639", "closed"),
  ("1 32:32645:32641", "closed"),
  ("1 32:32645:32640", "closed"),
  ("1 32:104:32640", "closed"),
  ("0 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 30:1220:1216", "reply"),
  ("1 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640", "closed"),
  ("1 30:262340:262336", "closed"),
  ("0 30:262340:262336", "closed"),
  ("0 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640", "open"),
  ("0 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 30:1219:1215", "closed"),
  ("0 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 30:1221:1217", "closed"),
  ("0 32:130564:130560 33:130564:130560 30:1220:1216", "closed"),
  ("0 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 30:1220:1216:0 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 30:1220:1216", "reply"),
  ("1 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 30:1220:1216:0 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 30:1220:1216", "closed"),
  ("0 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 30:1220:1216:0", "closed"),
  ("0 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 32:32644:32640 30:1220:1216:0 30:1220:1216", "closed")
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
