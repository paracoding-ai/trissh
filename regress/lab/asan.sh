#!/usr/bin/env bash
# Build one root/trissh revision with AddressSanitizer + UndefinedBehaviorSanitizer (non-root
# prefix under the lab dir) and run upstream's unit tests and every trissh test under it.
# Usage: asan.sh <revision>    (revision must exist in this git repository)
# Output: $W/summary.txt, sanitizer reports in $W/san/, full log in $W/run.log
set -uo pipefail
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
REV="${1:?revision}"
HERE="$(cd "$(dirname "$0")" && pwd)"; TOP="${TOP:-$(cd "$HERE/../.." && pwd)}"
LAB="${LAB:-$HOME/trissh-lab}"
W="${W:-$LAB/asan}"
rm -rf "$W"; mkdir -p "$W/src" "$W/san" "$W/empty"
exec > "$W/run.log" 2>&1
# Run as a user with a login shell: the e2e test logs in as the running user, and an account whose
# shell is nologin fails it ("This account is currently not available").
git -c safe.directory="$TOP" -C "$TOP" archive "$REV" | tar -x -C "$W/src"
cd "$W/src"
SAN="-fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer"
# Some configure probes lower RLIMIT_NOFILE to 0 and run a test program; an ASan-instrumented
# program then spins forever (measured 2026-12-05). Kill any probe older than 60 s, which makes
# configure record the conservative "no".
( while sleep 20; do pkill -u "$(id -un)" -x conftest --older 60 2>/dev/null; done ) & WD=$!
autoreconf
# Upstream's own sanitizer recipe (.github/configs): flags through the environment, chroot -> chdir
# so a non-root privsep child can read /proc, explicit_bzero -> bzero, no _FORTIFY_SOURCE.
# LIBS=-lresolv: measured 2026-12-06 on GCC 13.3 / glibc 2.39, a program calling b64_ntop without
# -lresolv FAILS to link normally but LINKS under -fsanitize=address and then calls address 0 at run
# time. configure's __b64_ntop probe is fooled the same way, so every ASan binary crashed in
# sshbuf_dtob64. A toolchain defect, not a trissh one; production builds fail loudly instead.
CFLAGS="-O1 -g $SAN" LDFLAGS="$SAN" LIBS="-lresolv" \
CPPFLAGS='-Dchroot=chdir -Dexplicit_bzero=bzero -D_FORTIFY_SOURCE=0' \
# --with-sandbox=no: the ASan runtime calls sigaltstack (syscall 131) in the preauth child, which the
# seccomp filter rightly kills with SIGSYS (measured 2026-12-06: every login failed, audit type=1326).
# The sandbox itself is exercised by the production build in CI and on the lab VMs.
./configure --prefix="$W/inst" --sysconfdir="$W/inst/etc" --with-privsep-path="$W/empty" --with-sandbox=no \
  || { echo CONFIGURE-FAILED; exit 1; }
grep -n 'HAVE___B64_NTOP\|HAVE_B64_NTOP' config.h
kill "$WD" 2>/dev/null
make -j"$(nproc)" || { echo BUILD-FAILED; exit 1; }
make install-nokeys || { echo INSTALL-FAILED; exit 1; }
export ASAN_OPTIONS="log_path=$W/san/asan:detect_leaks=1:strict_string_checks=1:detect_stack_use_after_return=1:check_initialization_order=1"
export UBSAN_OPTIONS="log_path=$W/san/ubsan:print_stacktrace=1:halt_on_error=1"
# Upstream's own unit tests leak in test code (test_sshkey.c reuses a buffer without freeing it);
# upstream's sanitizer CI runs them with detect_leaks=0 (.github/configs), and so do we. Leak
# detection stays ON for every trissh test and for the sshd those tests start.
rc_unit=0; ASAN_OPTIONS="${ASAN_OPTIONS/detect_leaks=1/detect_leaks=0}" make unit || rc_unit=$?
rc_tri=0; TRISSH_TEST_CFLAGS="-O1 -g $SAN" TRISSH_TEST_LDFLAGS="$SAN" \
  STOCK_SSH=/usr/bin/ssh regress/trissh-tests.sh "$W/inst" 22990 || rc_tri=$?
{
  echo "revision $REV"
  echo "make unit exit $rc_unit"
  echo "trissh-tests exit $rc_tri"
  echo "sanitizer report files: $(ls "$W/san" | wc -l)"
  grep -h -E '^(==[0-9]+==ERROR|SUMMARY|.*runtime error)' "$W/san"/* 2>/dev/null | sort | uniq -c | sort -rn | head -40
} > "$W/summary.txt"
echo DONE
