/*
 * Vendored Classic McEliece 348864f from PQClean (public domain; reference
 * commit in mceliece/UPSTREAM-COMMIT), built as two translation units (see mceliece.c).
 * All external symbols carry PQClean's PQCLEAN_MCELIECE348864F_CLEAN_ prefix.
 * SHAKE256 comes from slhdsa.c and randomness from arc4random_buf(); see
 * mceliece/crypto_hash.h and mceliece/randombytes.h.
 */

#include "includes.h"

/*
 * This code is arithmetic-heavy and gains a lot from -O3 (decapsulation is
 * about twice as fast); OpenSSH builds at -O2. Ask GCC for -O3 here only.
 */
#if defined(__GNUC__) && !defined(__clang__)
#pragma GCC optimize ("O3")
#endif

#include "mceliece/pk_gen.c"
#include "mceliece/controlbits.c"	/* last: it defines short macro names */
