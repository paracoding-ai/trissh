#!/bin/sh
#       Placed in the Public Domain.
#
# trissh: generate libcrux_mlkem1024_internal.h, the portable ML-KEM-1024
# implementation, from the same libcrux revision that mlkem_mldsa.sh uses
# for ML-KEM-768 and ML-DSA. That revision's combined extraction has no
# ML-KEM-1024, so this uses the per-algorithm C extraction of the same
# verified Rust source (libcrux-ml-kem/extracts/c/generated).
#
# Usage: sh mlkem1024.sh > libcrux_mlkem1024_internal.h

WANT_LIBCRUX_REVISION="c46481ce3cd1cc8315e90db114581d8c992c3d7d"

BASE="libcrux/libcrux-ml-kem/extracts/c/generated"
FILES="
	$BASE/eurydice_glue.h
	$BASE/libcrux_core.h
	$BASE/internal/libcrux_core.h
	$BASE/libcrux_core.c
	$BASE/libcrux_sha3_portable.h
	$BASE/libcrux_sha3_portable.c
	$BASE/libcrux_mlkem_portable.h
	$BASE/internal/libcrux_mlkem_portable.h
	$BASE/libcrux_mlkem_portable.c
	$BASE/libcrux_mlkem1024.h
	$BASE/libcrux_mlkem1024_portable.h
	$BASE/internal/libcrux_mlkem1024_portable.h
	$BASE/libcrux_mlkem1024_portable.c
"

START="$PWD"
die() {
	echo "$@" 1>&2
	exit 1
}

set -eu
test -d libcrux || git clone https://github.com/cryspen/libcrux 1>&2
cd libcrux
test `git diff | wc -l` -ne 0 && die "tree has unstaged changes"
git checkout -q $WANT_LIBCRUX_REVISION 1>&2
LIBCRUX_REVISION=`git rev-parse HEAD`
test "$LIBCRUX_REVISION" = "$WANT_LIBCRUX_REVISION" || die "wrong revision"
cd $START

echo "/* Extracted from libcrux revision $LIBCRUX_REVISION */"
echo "/* by mlkem1024.sh; do not edit */"
echo
echo '/*'
cat libcrux/LICENSE-MIT | sed 's/^/ * /;s/ *$//'
echo ' */'
echo

cat << '_EOF'
#if !defined(__GNUC__) || (__GNUC__ < 2)
# define __attribute__(x)
#endif
#define KRML_MUSTINLINE inline
#define KRML_NOINLINE __attribute__((noinline, unused))
#define KRML_HOST_EPRINTF(...)
#define KRML_HOST_EXIT(x) fatal_f("internal error")
#define KRML_UNION_CONSTRUCTOR(T)

static inline void
store64_le(uint8_t dst[8], uint64_t src)
{
	dst[0] = src & 0xff;
	dst[1] = (src >> 8) & 0xff;
	dst[2] = (src >> 16) & 0xff;
	dst[3] = (src >> 24) & 0xff;
	dst[4] = (src >> 32) & 0xff;
	dst[5] = (src >> 40) & 0xff;
	dst[6] = (src >> 48) & 0xff;
	dst[7] = (src >> 56) & 0xff;
}

static inline void
store32_le(uint8_t dst[4], uint32_t src)
{
	dst[0] = src & 0xff;
	dst[1] = (src >> 8) & 0xff;
	dst[2] = (src >> 16) & 0xff;
	dst[3] = (src >> 24) & 0xff;
}

static inline void
store16_le(uint8_t dst[2], uint16_t src)
{
	dst[0] = src & 0xff;
	dst[1] = (src >> 8) & 0xff;
}

static inline void
store32_be(uint8_t dst[4], uint32_t src)
{
	dst[0] = (src >> 24) & 0xff;
	dst[1] = (src >> 16) & 0xff;
	dst[2] = (src >> 8) & 0xff;
	dst[3] = src & 0xff;
}

static inline uint64_t
load64_le(uint8_t src[8])
{
	return (uint64_t)(src[0]) |
	    ((uint64_t)(src[1]) << 8) |
	    ((uint64_t)(src[2]) << 16) |
	    ((uint64_t)(src[3]) << 24) |
	    ((uint64_t)(src[4]) << 32) |
	    ((uint64_t)(src[5]) << 40) |
	    ((uint64_t)(src[6]) << 48) |
	    ((uint64_t)(src[7]) << 56);
}

static inline uint32_t
load32_le(uint8_t src[4])
{
	return (uint32_t)(src[0]) |
	    ((uint32_t)(src[1]) << 8) |
	    ((uint32_t)(src[2]) << 16) |
	    ((uint32_t)(src[3]) << 24);
}

static inline uint16_t
load16_le(uint8_t src[2])
{
	return (uint16_t)(src[0]) |
	    ((uint16_t)(src[1]) << 8);
}

#ifdef MISSING_BUILTIN_POPCOUNT
static inline unsigned int
__builtin_popcount(unsigned int num)
{
  const int v[16] = { 0, 1, 1, 2, 1, 2, 2, 3, 1, 2, 2, 3, 2, 3, 3, 4 };
  return v[num & 0xf] + v[(num >> 4) & 0xf];
}
#endif

_EOF

# The loop macros come from karamel's target.h; the rest of that header is
# platform glue that the definitions above replace.
echo "/* from $BASE/karamel/include/krml/internal/target.h (loop macros) */"
sed -n '/Macros for prettier unrolling of loops/,$p' \
    $BASE/karamel/include/krml/internal/target.h | sed '$d'
echo

for i in $FILES; do
	echo "/* from $i */"
	# remove all includes (everything needed is inlined here) and
	# trailing whitespace
	sed -e "/#include/d" -e 's/[	 ]*$//' $i | \
	case "$i" in
	*/eurydice_glue.h)
		# htobe32() is not portable; use the helper defined above,
		# as mlkem_mldsa.sh does for the other extraction.
		perl -0777 -pe 's/(static inline Eurydice_array_u8x4 core_num__u32__to_be_bytes\(uint32_t src\) \{\n)[^}]*\}/$1  Eurydice_array_u8x4 a;\n  store32_be(a.data, src);\n  return a;\n}/'
		;;
	*)
		cat
		;;
	esac
	echo
done
