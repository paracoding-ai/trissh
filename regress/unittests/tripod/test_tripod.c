/*
 * Standalone tests for the tripod composite signature (ssh-tripod.c).
 *
 * 1. sign/verify round trip
 * 2. a flipped byte in EACH component (ML-DSA, SLH-DSA, ECDSA r, ECDSA s)
 *    and in the algorithm name makes verification fail
 * 3. a signature from a different key fails; a different message fails
 * 4. public and private serialisation round trips
 * 5. a private key whose halves do not belong together is refused
 *    (one test per component: ML-DSA seed, SLH-DSA key, ECDSA scalar)
 * 6. truncated and over-long signatures are refused
 */

#include "includes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/ec.h>

#include "sshbuf.h"
#include "ssherr.h"
#define SSHKEY_INTERNAL
#include "sshkey.h"
#include "crypto_api.h"

#define MLDSA_SIG	4627
#define SLH_SIG		17088
#define ALG		"ssh-tripod-p384-mldsa87-slhdsa128f@paracoding.ai"

static int failures, tests;

#define CHECK(cond, msg) do { \
	tests++; \
	if (cond) printf("ok   %s\n", msg); \
	else { printf("FAIL %s\n", msg); failures++; } \
} while (0)

static int
verify(const struct sshkey *k, const u_char *sig, size_t slen,
    const u_char *m, size_t mlen)
{
	return sshkey_verify(k, sig, slen, m, mlen, NULL, 0, NULL);
}

/* offset of the inner composite blob: string alg || string(composite) */
static size_t
inner_off(void)
{
	return 4 + strlen(ALG) + 4;
}

static void
flip(const struct sshkey *k, const u_char *sig, size_t slen,
    const u_char *m, size_t mlen, size_t off, const char *what)
{
	u_char *t = malloc(slen);
	char msg[128];

	memcpy(t, sig, slen);
	t[off] ^= 0x01;
	snprintf(msg, sizeof(msg), "flipped byte in %s is rejected", what);
	CHECK(verify(k, t, slen, m, mlen) == SSH_ERR_SIGNATURE_INVALID ||
	    verify(k, t, slen, m, mlen) == SSH_ERR_KEY_TYPE_MISMATCH ||
	    verify(k, t, slen, m, mlen) == SSH_ERR_INVALID_FORMAT ||
	    verify(k, t, slen, m, mlen) == SSH_ERR_LIBCRYPTO_ERROR, msg);
	free(t);
}

/* serialise k's private key, then reload it with one component swapped */
static int
reload_with(struct sshkey *a, struct sshkey *b, int which)
{
	struct sshkey *mix = NULL, *out = NULL;
	struct sshbuf *buf = sshbuf_new();
	EC_KEY *eca = NULL, *ecb = NULL;
	int r;

	if ((r = sshkey_from_private(a, &mix)) != 0) {
		/* public copy only; graft private parts below */
	}
	/* sshkey_from_private copies the public half; build a frankenkey */
	mix->mldsa87_sk = malloc(MLDSA87_SEEDBYTES);
	mix->tripod_slh_sk = malloc(64);
	memcpy(mix->mldsa87_sk, (which == 0 ? b : a)->mldsa87_sk,
	    MLDSA87_SEEDBYTES);
	memcpy(mix->tripod_slh_sk, (which == 1 ? b : a)->tripod_slh_sk, 64);
	eca = EVP_PKEY_get1_EC_KEY(mix->pkey);
	ecb = EVP_PKEY_get1_EC_KEY((which == 2 ? b : a)->pkey);
	EC_KEY_set_private_key(eca, EC_KEY_get0_private_key(ecb));
	EVP_PKEY_set1_EC_KEY(mix->pkey, eca);
	if ((r = sshkey_private_serialize(mix, buf)) != 0) {
		printf("     (serialise failed: %s)\n", ssh_err(r));
		goto done;
	}
	r = sshkey_private_deserialize(buf, &out);
 done:
	EC_KEY_free(eca);
	EC_KEY_free(ecb);
	sshkey_free(mix);
	sshkey_free(out);
	sshbuf_free(buf);
	return r;
}

int
main(void)
{
	struct sshkey *k = NULL, *k2 = NULL, *pub = NULL, *back = NULL;
	struct sshbuf *b = NULL;
	u_char *sig = NULL, *sig2 = NULL, *t;
	size_t slen = 0, slen2 = 0, off;
	const u_char msg[] = "the quick brown fox";
	const u_char msg2[] = "the quick brown fax";
	int r;

	CHECK(sshkey_generate(KEY_TRIPOD, 0, &k) == 0, "generate key");
	CHECK(sshkey_generate(KEY_TRIPOD, 0, &k2) == 0, "generate second key");
	CHECK(strcmp(sshkey_ssh_name(k), ALG) == 0, "algorithm name");

	r = sshkey_sign(k, &sig, &slen, msg, sizeof(msg), NULL, NULL, NULL, 0);
	CHECK(r == 0, "sign");
	printf("     signature is %zu bytes\n", slen);
	CHECK(verify(k, sig, slen, msg, sizeof(msg)) == 0, "verify good signature");
	CHECK(verify(k, sig, slen, msg2, sizeof(msg2)) != 0,
	    "different message is rejected");
	CHECK(verify(k2, sig, slen, msg, sizeof(msg)) != 0,
	    "different key is rejected");

	/* two signatures of the same message differ (hedged signing) */
	r = sshkey_sign(k, &sig2, &slen2, msg, sizeof(msg), NULL, NULL, NULL, 0);
	CHECK(r == 0 && (slen != slen2 || memcmp(sig, sig2, slen) != 0),
	    "signing is randomised");

	off = inner_off();
	flip(k, sig, slen, msg, sizeof(msg), 6, "algorithm name");
	flip(k, sig, slen, msg, sizeof(msg), off + 10, "ML-DSA-87 component");
	flip(k, sig, slen, msg, sizeof(msg), off + MLDSA_SIG - 1,
	    "last byte of ML-DSA-87");
	flip(k, sig, slen, msg, sizeof(msg), off + MLDSA_SIG + 5,
	    "SLH-DSA component (randomiser R)");
	flip(k, sig, slen, msg, sizeof(msg), off + MLDSA_SIG + 9000,
	    "SLH-DSA component (hypertree)");
	flip(k, sig, slen, msg, sizeof(msg), off + MLDSA_SIG + SLH_SIG - 1,
	    "last byte of SLH-DSA");
	flip(k, sig, slen, msg, sizeof(msg), off + MLDSA_SIG + SLH_SIG + 10,
	    "ECDSA r");
	flip(k, sig, slen, msg, sizeof(msg), slen - 3, "ECDSA s");

	/* truncated / extended */
	CHECK(verify(k, sig, slen - 1, msg, sizeof(msg)) != 0,
	    "truncated signature is rejected");
	t = malloc(slen + 1);
	memcpy(t, sig, slen);
	t[slen] = 0;
	CHECK(verify(k, t, slen + 1, msg, sizeof(msg)) != 0,
	    "signature with trailing byte is rejected");
	free(t);

	/* public round trip */
	b = sshbuf_new();
	CHECK(sshkey_putb(k, b) == 0 && sshkey_fromb(b, &pub) == 0 &&
	    sshkey_equal(k, pub), "public key round trip");
	CHECK(verify(pub, sig, slen, msg, sizeof(msg)) == 0,
	    "verify with deserialised public key");
	CHECK(!sshkey_equal(k, k2), "different keys compare unequal");

	/* private round trip */
	sshbuf_reset(b);
	CHECK(sshkey_private_serialize(k, b) == 0 &&
	    sshkey_private_deserialize(b, &back) == 0 &&
	    sshkey_equal(k, back), "private key round trip");
	free(sig2);
	sig2 = NULL;
	CHECK(sshkey_sign(back, &sig2, &slen2, msg, sizeof(msg),
	    NULL, NULL, NULL, 0) == 0 &&
	    verify(k, sig2, slen2, msg, sizeof(msg)) == 0,
	    "reloaded private key signs verifiably");

	/* mismatched halves */
	CHECK(reload_with(k, k, 0) == 0, "control: matching halves load");
	CHECK(reload_with(k, k2, 0) != 0,
	    "key with foreign ML-DSA seed is refused");
	CHECK(reload_with(k, k2, 1) != 0,
	    "key with foreign SLH-DSA key is refused");
	CHECK(reload_with(k, k2, 2) != 0,
	    "key with foreign P-384 scalar is refused");

	printf("\n%d/%d passed\n", tests - failures, tests);
	sshkey_free(k);
	sshkey_free(k2);
	sshkey_free(pub);
	sshkey_free(back);
	sshbuf_free(b);
	free(sig);
	free(sig2);
	return failures ? 1 : 0;
}
