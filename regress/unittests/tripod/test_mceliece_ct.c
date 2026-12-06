/*
 * trissh: constant-time check for the vendored Classic McEliece 348864f.
 *
 * Every random byte is marked undefined (secret) for Valgrind's memcheck, so
 * every value derived from it is secret too. The public key and ciphertext are
 * marked defined before they are used, because they are public. Run under
 *   valgrind --error-exitcode=1 test_mceliece_ct
 * any conditional branch or memory address that depends on a secret is an
 * error. Values the algorithm intentionally reveals (whether rejection
 * sampling retries) pass through crypto_declassify(), as in SUPERCOP's TIMECOP.
 *
 * Limits: this finds secret-dependent branches and table lookups, not
 * instructions whose own timing varies with their operands (such as division
 * on some CPUs).
 *
 * Build: see regress/trissh-tests.sh. Placed in the Public Domain.
 */

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <valgrind/memcheck.h>

#include "mceliece/api.h"

#define PKLEN PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_PUBLICKEYBYTES
#define SKLEN PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_SECRETKEYBYTES
#define CTLEN PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_CIPHERTEXTBYTES
#define SSLEN PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_BYTES

void tripssh_shake(uint8_t *md, size_t md_sz, const void *in, size_t in_sz,
    size_t r_sz);
int randombytes(uint8_t *buf, size_t n);

static uint64_t counter;

int
randombytes(uint8_t *buf, size_t n)
{
	uint8_t in[16 + 8];

	memcpy(in, "trissh ct check", 16);
	memcpy(in + 16, &counter, 8);
	counter++;
	tripssh_shake(buf, n, in, sizeof(in), 32);
	VALGRIND_MAKE_MEM_UNDEFINED(buf, n);	/* secret from here on */
	return 0;
}

int
main(void)
{
	static uint8_t pk[PKLEN], sk[SKLEN];
	uint8_t ct[CTLEN], ss_e[SSLEN], ss_d[SSLEN], bad[CTLEN];
	int round;

	for (round = 0; round < 2; round++) {
		if (PQCLEAN_MCELIECE348864F_CLEAN_crypto_kem_keypair(pk, sk) != 0)
			return 2;
		VALGRIND_MAKE_MEM_DEFINED(pk, sizeof(pk));	/* public */
		if (PQCLEAN_MCELIECE348864F_CLEAN_crypto_kem_enc(ct, ss_e, pk) != 0)
			return 2;
		VALGRIND_MAKE_MEM_DEFINED(ct, sizeof(ct));	/* public */
		if (PQCLEAN_MCELIECE348864F_CLEAN_crypto_kem_dec(ss_d, ct, sk) != 0)
			return 2;
		/* a ciphertext that is not valid: decapsulation must not branch on it either */
		memcpy(bad, ct, sizeof(bad));
		bad[0] ^= 1;
		if (PQCLEAN_MCELIECE348864F_CLEAN_crypto_kem_dec(ss_d, bad, sk) != 0)
			return 2;
	}
	/* outside the measured code: the two secrets must agree */
	VALGRIND_MAKE_MEM_DEFINED(ss_e, sizeof(ss_e));
	if (PQCLEAN_MCELIECE348864F_CLEAN_crypto_kem_dec(ss_d, ct, sk) != 0)
		return 2;
	VALGRIND_MAKE_MEM_DEFINED(ss_d, sizeof(ss_d));
	if (memcmp(ss_e, ss_d, SSLEN) != 0) {
		printf("FAIL: decapsulation mismatch\n");
		return 1;
	}
	printf("ok: mceliece348864f keygen, encaps, decaps (valid and invalid) "
	    "ran with secrets marked; see Valgrind's error count\n");
	return 0;
}
