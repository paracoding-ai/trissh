#!/usr/bin/env bash
# Install the pinned Lean 4 toolchain (no elan) into a per-user cache, verified by SHA-256.
# Prints the bin directory to put on PATH.
set -euo pipefail
V=4.36.0
SHA=2b7ab1ed8b92d2e6abfaf41344823b510064dbc9c0260cac73eb496ab2dea6eb
D="${LEAN_CACHE:-$HOME/.cache/trissh-lean}"
T="$D/lean-$V-linux"
if [ ! -x "$T/bin/lean" ]; then
  mkdir -p "$D"
  curl -fsSL -o "$D/lean-$V.tar.zst" "https://github.com/leanprover/lean4/releases/download/v$V/lean-$V-linux.tar.zst"
  echo "$SHA  $D/lean-$V.tar.zst" | sha256sum -c - >&2
  tar --zstd -xf "$D/lean-$V.tar.zst" -C "$D"
  rm -f "$D/lean-$V.tar.zst"
fi
"$T/bin/lean" --version >&2
echo "$T/bin"
