#ifndef TRISSH_MCELIECE_RANDOMBYTES_H
#define TRISSH_MCELIECE_RANDOMBYTES_H
/* trissh: Classic McEliece draws its randomness from arc4random_buf(). */
#include <stddef.h>
#include <stdint.h>
#ifdef TRISSH_MCELIECE_TEST_RNG
int randombytes(uint8_t *buf, size_t n);
#else
void arc4random_buf(void *, size_t);
#define randombytes(buf, n) arc4random_buf((buf), (n))
#endif
#endif
