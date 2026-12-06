#ifndef PQCLEAN_CRYPTO_DECLASSIFY
#define PQCLEAN_CRYPTO_DECLASSIFY

#ifdef TRISSH_MCELIECE_CT_TEST
/*
 * trissh: constant-time test build (regress/unittests/tripod/test_mceliece_ct.c).
 * Secrets are marked undefined for Valgrind; a value the algorithm deliberately
 * makes public (a rejection-sampling decision) is marked defined here, as in
 * SUPERCOP's TIMECOP. Valgrind then reports any branch or memory index that
 * still depends on a secret.
 */
#include <valgrind/memcheck.h>
#define crypto_declassify(x, y) VALGRIND_MAKE_MEM_DEFINED((x), (y))
#else
/* EMPTY MACRO DEFINITION */
#define crypto_declassify(x, y)
#endif

#endif
