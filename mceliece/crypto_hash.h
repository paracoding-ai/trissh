#ifndef PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_HASH_H
#define PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_HASH_H
/*
 * trissh: SHAKE256 comes from the SLH-DSA import (slhdsa.c), which passes the
 * NIST ACVP vectors, instead of a second copy of Keccak.
 */
#include <stddef.h>
#include <stdint.h>

void tripssh_shake(uint8_t *md, size_t md_sz, const void *in, size_t in_sz,
    size_t r_sz);

#define crypto_hash_32b(out, in, inlen) \
    tripssh_shake(out, 32, in, inlen, 32)

#define shake(out,outlen,in,inlen) \
    tripssh_shake(out, outlen, in, inlen, 32)

#endif
