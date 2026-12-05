/*
 * Vendored Classic McEliece 348864f from PQClean (public domain; reference
 * commit in mceliece/UPSTREAM-COMMIT), built as two translation units (this file and mceliece-cbits.c,
 * because controlbits.c and pk_gen.c reuse static names found in
 * benes.c and encrypt.c).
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

#include "mceliece/crypto_int16.c"
#include "mceliece/crypto_int32.c"
#include "mceliece/crypto_uint16.c"
#include "mceliece/crypto_uint32.c"
#include "mceliece/crypto_uint64.c"
#include "mceliece/util.c"
#include "mceliece/gf.c"
#include "mceliece/transpose.c"
#include "mceliece/benes.c"
#include "mceliece/bm.c"
#include "mceliece/root.c"
#include "mceliece/synd.c"
#include "mceliece/sk_gen.c"
#include "mceliece/decrypt.c"
#include "mceliece/encrypt.c"
#include "mceliece/operations.c"
