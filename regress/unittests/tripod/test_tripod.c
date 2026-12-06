/*
 * Standalone tests for the tripod composite signature (ssh-tripod.c).
 *
 * 1. sign/verify round trip
 * 2. a flipped byte in EACH component (ML-DSA, SLH-DSA, ECDSA r, ECDSA s)
 *    and in the algorithm name makes verification fail
 * 3. a signature from a different key fails; a different message fails
 * 4. public and private serialization round trips
 * 5. a private key whose halves do not belong together is refused
 *    (one test per component: ML-DSA seed, SLH-DSA key, ECDSA scalar)
 * 6. truncated and over-long signatures are refused
 * 7. the ECDSA leg has exactly one accepted encoding: r and s must be minimal
 *    mpints and s must be in low-S form (s <= n/2); signing always emits low-S
 */

#include "includes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/ec.h>
#include <openssl/bn.h>
#include <openssl/obj_mac.h>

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

/* order n of the P-384 group */
static const BIGNUM *
p384_order(void)
{
	static EC_GROUP *g;

	if (g == NULL)
		g = EC_GROUP_new_by_curve_name(NID_secp384r1);
	return g == NULL ? NULL : EC_GROUP_get0_order(g);
}

/* append BIGNUM v as an SSH mpint string, optionally with one redundant 0x00 byte */
static int
put_mpint(struct sshbuf *out, const BIGNUM *v, int pad)
{
	struct sshbuf *t = sshbuf_new(), *p = sshbuf_new();
	const u_char *d;
	size_t len;
	int r = -1;

	if (t == NULL || p == NULL || sshbuf_put_bignum2(t, v) != 0 ||
	    sshbuf_get_string_direct(t, &d, &len) != 0)
		goto done;
	if ((pad && sshbuf_put_u8(p, 0) != 0) || sshbuf_put(p, d, len) != 0)
		goto done;
	r = sshbuf_put_stringb(out, p);
 done:
	sshbuf_free(t);
	sshbuf_free(p);
	return r;
}

/*
 * Re-encode a tripod signature: same ML-DSA and SLH-DSA parts, ECDSA r and s
 * re-written (optionally with a redundant leading zero, or s -> n - s).
 * If sp is not NULL, also return s as read.
 */
static int
rebuild(const u_char *sig, size_t slen, int pad_r, int pad_s, int flip_s,
    u_char **out, size_t *olen, BIGNUM **sp)
{
	struct sshbuf *b = sshbuf_from(sig, slen), *inner = NULL;
	struct sshbuf *ni = sshbuf_new(), *no = sshbuf_new();
	char *name = NULL;
	BIGNUM *r = NULL, *s = NULL;
	int ret = -1;

	*out = NULL;
	if (b == NULL || ni == NULL || no == NULL ||
	    sshbuf_get_cstring(b, &name, NULL) != 0 ||
	    sshbuf_froms(b, &inner) != 0 ||
	    sshbuf_put(ni, sshbuf_ptr(inner), MLDSA_SIG + SLH_SIG) != 0 ||
	    sshbuf_consume(inner, MLDSA_SIG + SLH_SIG) != 0 ||
	    sshbuf_get_bignum2(inner, &r) != 0 ||
	    sshbuf_get_bignum2(inner, &s) != 0)
		goto done;
	if (flip_s && !BN_sub(s, p384_order(), s))
		goto done;
	if (put_mpint(ni, r, pad_r) != 0 || put_mpint(ni, s, pad_s) != 0 ||
	    sshbuf_put_cstring(no, name) != 0 || sshbuf_put_stringb(no, ni) != 0)
		goto done;
	if ((*out = malloc(sshbuf_len(no))) == NULL)
		goto done;
	memcpy(*out, sshbuf_ptr(no), sshbuf_len(no));
	*olen = sshbuf_len(no);
	if (sp != NULL) {
		*sp = s;
		s = NULL;
	}
	ret = 0;
 done:
	free(name);
	BN_free(r);
	BN_free(s);
	sshbuf_free(b);
	sshbuf_free(inner);
	sshbuf_free(ni);
	sshbuf_free(no);
	return ret;
}

/* serialize k's private key, then reload it with one component swapped */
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
		printf("     (serialize failed: %s)\n", ssh_err(r));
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
	    "signing is randomized");

	off = inner_off();
	flip(k, sig, slen, msg, sizeof(msg), 6, "algorithm name");
	flip(k, sig, slen, msg, sizeof(msg), off + 10, "ML-DSA-87 component");
	flip(k, sig, slen, msg, sizeof(msg), off + MLDSA_SIG - 1,
	    "last byte of ML-DSA-87");
	flip(k, sig, slen, msg, sizeof(msg), off + MLDSA_SIG + 5,
	    "SLH-DSA component (randomizer R)");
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

	/* 7. one accepted encoding of the ECDSA leg */
	{
		u_char *e = NULL;
		size_t elen = 0;
		BIGNUM *sv = NULL, *half = BN_dup(p384_order());
		int i, low = 1;

		BN_rshift1(half, half);
		CHECK(rebuild(sig, slen, 0, 0, 0, &e, &elen, NULL) == 0 &&
		    verify(k, e, elen, msg, sizeof(msg)) == 0,
		    "control: canonical re-encoding still verifies");
		free(e);
		CHECK(rebuild(sig, slen, 1, 0, 0, &e, &elen, NULL) == 0 &&
		    verify(k, e, elen, msg, sizeof(msg)) != 0,
		    "ECDSA r with a redundant leading zero byte is rejected");
		free(e);
		CHECK(rebuild(sig, slen, 0, 1, 0, &e, &elen, NULL) == 0 &&
		    verify(k, e, elen, msg, sizeof(msg)) != 0,
		    "ECDSA s with a redundant leading zero byte is rejected");
		free(e);
		CHECK(rebuild(sig, slen, 0, 0, 1, &e, &elen, NULL) == 0 &&
		    verify(k, e, elen, msg, sizeof(msg)) != 0,
		    "high-S twin (r, n - s) of a valid signature is rejected");
		free(e);
		for (i = 0; i < 24; i++) {
			u_char *s2 = NULL;
			size_t l2 = 0;

			if (sshkey_sign(k, &s2, &l2, msg, sizeof(msg),
			    NULL, NULL, NULL, 0) != 0 ||
			    rebuild(s2, l2, 0, 0, 0, &e, &elen, &sv) != 0 ||
			    BN_cmp(sv, half) > 0)
				low = 0;
			free(s2);
			free(e);
			BN_free(sv);
			sv = NULL;
		}
		CHECK(low, "24 fresh signatures are all in low-S form");
		BN_free(half);
	}

	/* public round trip */
	b = sshbuf_new();
	CHECK(sshkey_putb(k, b) == 0 && sshkey_fromb(b, &pub) == 0 &&
	    sshkey_equal(k, pub), "public key round trip");
	CHECK(verify(pub, sig, slen, msg, sizeof(msg)) == 0,
	    "verify with deserialized public key");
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
