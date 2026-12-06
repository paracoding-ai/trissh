/*
 * trissh: NIST known-answer test for the vendored Classic McEliece 348864f.
 *
 * Reproduces PQClean's test/crypto_kem/nistkat.c byte for byte, with NIST's
 * AES-256 CTR DRBG (from NIST's rng.c, as in PQClean's test/common/
 * nistkatrng.c) on top of OpenSSL's AES-256, and compares the SHA-256 of the
 * output with the official digest in PQClean's META.yml for mceliece348864f:
 *   9b17b21becc1d3acf9df0a6d87875790259c075abeb50f97ea254c8d29395a41
 * Any change in the behavior of key generation, encapsulation or
 * decapsulation changes the digest.
 *
 *   test_mceliece_kat [file]   also writes the .rsp text to file
 *
 * Build: see regress/trissh-tests.sh. Placed in the Public Domain, except
 * the DRBG, which follows NIST's public-domain rng.c.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/sha.h>

#include "mceliece/api.h"

#define PKLEN PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_PUBLICKEYBYTES
#define SKLEN PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_SECRETKEYBYTES
#define CTLEN PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_CIPHERTEXTBYTES
#define SSLEN PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_BYTES

#define EXPECT \
    "9b17b21becc1d3acf9df0a6d87875790259c075abeb50f97ea254c8d29395a41"

int randombytes(uint8_t *buf, size_t n);

/* ---- NIST AES-256 CTR DRBG ---- */

static struct {
	uint8_t key[32];
	uint8_t v[16];
} drbg;

static void
aes256_ecb(const uint8_t *key, const uint8_t *in, uint8_t *out)
{
	EVP_CIPHER_CTX *c;
	int len;

	if ((c = EVP_CIPHER_CTX_new()) == NULL ||
	    EVP_EncryptInit_ex(c, EVP_aes_256_ecb(), NULL, key, NULL) != 1 ||
	    EVP_CIPHER_CTX_set_padding(c, 0) != 1 ||
	    EVP_EncryptUpdate(c, out, &len, in, 16) != 1 || len != 16) {
		fprintf(stderr, "AES failed\n");
		exit(2);
	}
	EVP_CIPHER_CTX_free(c);
}

static void
v_increment(uint8_t *v)
{
	int j;

	for (j = 15; j >= 0; j--) {
		if (v[j] == 0xff)
			v[j] = 0x00;
		else {
			v[j]++;
			break;
		}
	}
}

static void
drbg_update(const uint8_t *provided)
{
	uint8_t temp[48];
	int i;

	for (i = 0; i < 3; i++) {
		v_increment(drbg.v);
		aes256_ecb(drbg.key, drbg.v, temp + 16 * i);
	}
	if (provided != NULL)
		for (i = 0; i < 48; i++)
			temp[i] ^= provided[i];
	memcpy(drbg.key, temp, 32);
	memcpy(drbg.v, temp + 32, 16);
}

static void
drbg_init(const uint8_t entropy[48])
{
	memset(drbg.key, 0, sizeof(drbg.key));
	memset(drbg.v, 0, sizeof(drbg.v));
	drbg_update(entropy);
}

int
randombytes(uint8_t *buf, size_t n)
{
	uint8_t block[16];
	size_t i = 0;

	while (n > 0) {
		v_increment(drbg.v);
		aes256_ecb(drbg.key, drbg.v, block);
		if (n > 15) {
			memcpy(buf + i, block, 16);
			i += 16;
			n -= 16;
		} else {
			memcpy(buf + i, block, n);
			n = 0;
		}
	}
	drbg_update(NULL);
	return 0;
}

/* ---- the .rsp text, as PQClean's nistkat.c prints it ---- */

static char *out;
static size_t outlen, outcap;

static void
emit(const char *label, const uint8_t *a, size_t l)
{
	size_t need = strlen(label) + 2 * l + 2, i;

	if (outlen + need + 1 > outcap) {
		outcap = (outlen + need + 1) * 2;
		if ((out = realloc(out, outcap)) == NULL)
			exit(2);
	}
	outlen += sprintf(out + outlen, "%s", label);
	for (i = 0; i < l; i++)
		outlen += sprintf(out + outlen, "%02X", a[i]);
	outlen += sprintf(out + outlen, "\n");
}

int
main(int argc, char **argv)
{
	static uint8_t pk[PKLEN], sk[SKLEN];
	uint8_t entropy[48], seed[48], ct[CTLEN], ss_e[SSLEN], ss_d[SSLEN];
	uint8_t md[SHA256_DIGEST_LENGTH];
	char hex[2 * SHA256_DIGEST_LENGTH + 1];
	FILE *f;
	int i;

	for (i = 0; i < 48; i++)
		entropy[i] = (uint8_t)i;
	drbg_init(entropy);
	if ((out = malloc(outcap = 1 << 20)) == NULL)
		return 2;
	outlen = sprintf(out, "count = 0\n");
	randombytes(seed, 48);
	emit("seed = ", seed, 48);
	drbg_init(seed);
	if (PQCLEAN_MCELIECE348864F_CLEAN_crypto_kem_keypair(pk, sk) != 0) {
		fprintf(stderr, "keypair failed\n");
		return 1;
	}
	emit("pk = ", pk, PKLEN);
	emit("sk = ", sk, SKLEN);
	if (PQCLEAN_MCELIECE348864F_CLEAN_crypto_kem_enc(ct, ss_e, pk) != 0) {
		fprintf(stderr, "enc failed\n");
		return 1;
	}
	emit("ct = ", ct, CTLEN);
	emit("ss = ", ss_e, SSLEN);
	if (PQCLEAN_MCELIECE348864F_CLEAN_crypto_kem_dec(ss_d, ct, sk) != 0 ||
	    memcmp(ss_e, ss_d, SSLEN) != 0) {
		fprintf(stderr, "decapsulation does not match\n");
		return 1;
	}
	if (argc > 1) {
		if ((f = fopen(argv[1], "w")) == NULL ||
		    fwrite(out, 1, outlen, f) != outlen || fclose(f) != 0) {
			perror(argv[1]);
			return 2;
		}
	}
	SHA256((const uint8_t *)out, outlen, md);
	for (i = 0; i < SHA256_DIGEST_LENGTH; i++)
		sprintf(hex + 2 * i, "%02x", md[i]);
	if (strcmp(hex, EXPECT) != 0) {
		printf("FAIL: NIST KAT digest %s, expected %s\n", hex, EXPECT);
		return 1;
	}
	printf("ok: mceliece348864f NIST known-answer test (%s)\n", EXPECT);
	return 0;
}
