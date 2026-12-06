#!/usr/bin/env bash
# Build one root/trissh revision the way upstream's Valgrind CI does (.github/configs): no sandbox,
# no hardening, no _FORTIFY_SOURCE, unstripped. Valgrind cannot run the preauth child under the
# rlimit/seccomp sandbox; the sandbox itself is exercised by the production build in CI and the labs.
# Usage: plain-build.sh <revision>   -> $W/inst (default W=$LAB/plain-<revision>)
# Then: P=$W/inst valgrind.sh. Run as a user with a login shell.
set -euo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
REV="${1:?revision}"; HERE="$(cd "$(dirname "$0")" && pwd)"; TOP="${TOP:-$(cd "$HERE/../.." && pwd)}"
LAB="${LAB:-$HOME/trissh-lab}"
W="${W:-$LAB/plain-$REV}"
rm -rf "$W"; mkdir -p "$W/src"
git -c safe.directory="$TOP" -C "$TOP" archive "$REV" | tar -x -C "$W/src"
cd "$W/src"
{ autoreconf
  CFLAGS="-O2 -g" CPPFLAGS="-D_FORTIFY_SOURCE=0" ./configure --prefix="$W/inst" --sysconfdir="$W/inst/etc" \
    --with-privsep-path="$W/empty" --without-sandbox --without-hardening
  make -j"$(nproc)"
  make install-nokeys STRIP_OPT=; } > "$W/build.log" 2>&1
mkdir -p "$W/empty"
echo "built $REV into $W/inst"
