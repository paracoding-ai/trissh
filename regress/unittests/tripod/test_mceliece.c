/*
 * trissh: pin test for the vendored Classic McEliece 348864f.
 *
 * The vendored code (with trissh's changes: SHAKE256 from slhdsa.c, the
 * word-wise elimination in pk_gen.c) was checked against PQClean's NIST
 * known-answer test and reproduces the official digest
 *   9b17b21becc1d3acf9df0a6d87875790259c075abeb50f97ea254c8d29395a41
 * That harness needs PQClean's AES-based DRBG, which is not in this tree, so
 * this test pins the same code to a digest produced with a small
 * deterministic generator instead. Unmodified PQClean sources, built with
 * PQClean's own SHAKE, produce the same digest. If the McEliece code ever
 * changes behaviour, this digest changes.
 *
 * Build and run from the top of a configured tree (regress/trissh-tests.sh
 * does this):
 *   cc -O2 -I. -Iopenbsd-compat -D_GNU_SOURCE -DHAVE_CONFIG_H \
 *      -DTRISSH_MCELIECE_TEST_RNG -o test_mceliece \
 *      regress/unittests/tripod/test_mceliece.c mceliece.c mceliece-cbits.c \
 *      slhdsa.c
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "mceliece/api.h"

#define PKLEN PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_PUBLICKEYBYTES
#define SKLEN PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_SECRETKEYBYTES
#define CTLEN PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_CIPHERTEXTBYTES
#define SSLEN PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_BYTES

#define EXPECT \
    "ace902e2c30cf67dadc4f0dfdb266d7a17b115ca7bf113115279fb91e7fc68c8"

void tripssh_shake(uint8_t *md, size_t md_sz, const void *in, size_t in_sz,
    size_t r_sz);
int randombytes(uint8_t *buf, size_t n);

/* deterministic generator: SHAKE256("trissh mceliece pin" || counter) */
static uint64_t rng_counter;

int
randombytes(uint8_t *buf, size_t n)
{
	uint8_t in[19 + 8];

	memcpy(in, "trissh mceliece pin", 19);
	memcpy(in + 19, &rng_counter, 8);	/* little-endian hosts only */
	rng_counter++;
	tripssh_shake(buf, n, in, sizeof(in), 32);
	return 0;
}

int
main(void)
{
	static uint8_t pk[PKLEN], sk[SKLEN], all[3 * (PKLEN + SKLEN + CTLEN + SSLEN)];
	uint8_t ct[CTLEN], k1[SSLEN], k2[SSLEN], k3[SSLEN], md[32];
	char hex[65];
	size_t off = 0;
	int i, fail = 0;

	if (PKLEN != 261120 || SKLEN != 6492 || CTLEN != 96 || SSLEN != 32) {
		printf("FAIL unexpected parameter sizes\n");
		return 1;
	}
	for (i = 0; i < 3; i++) {
		if (PQCLEAN_MCELIECE348864F_CLEAN_crypto_kem_keypair(pk, sk) ||
		    PQCLEAN_MCELIECE348864F_CLEAN_crypto_kem_enc(ct, k1, pk) ||
		    PQCLEAN_MCELIECE348864F_CLEAN_crypto_kem_dec(k2, ct, sk)) {
			printf("FAIL kem operation returned an error\n");
			return 1;
		}
		if (memcmp(k1, k2, SSLEN) != 0) {
			printf("FAIL round %d: decapsulated secret differs\n", i);
			fail = 1;
		}
		/* a damaged ciphertext must give an unrelated secret */
		ct[5] ^= 0x20;
		PQCLEAN_MCELIECE348864F_CLEAN_crypto_kem_dec(k3, ct, sk);
		ct[5] ^= 0x20;
		if (memcmp(k1, k3, SSLEN) == 0) {
			printf("FAIL round %d: damaged ciphertext accepted\n", i);
			fail = 1;
		}
		memcpy(all + off, pk, PKLEN); off += PKLEN;
		memcpy(all + off, sk, SKLEN); off += SKLEN;
		memcpy(all + off, ct, CTLEN); off += CTLEN;
		memcpy(all + off, k1, SSLEN); off += SSLEN;
	}
	tripssh_shake(md, sizeof(md), all, off, 32);
	for (i = 0; i < 32; i++)
		snprintf(hex + 2 * i, 3, "%02x", md[i]);
	if (strcmp(hex, EXPECT) != 0) {
		printf("FAIL digest %s\n     expected %s\n", hex, EXPECT);
		fail = 1;
	}
	if (!fail)
		printf("ok   mceliece348864f: 3 keypair/encaps/decaps rounds, "
		    "implicit rejection, pinned digest\n");
	return fail;
}
