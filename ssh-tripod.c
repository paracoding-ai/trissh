/*
 * Copyright (c) 2026 Paracoding / Seaside Mushrooms LLC
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * "Tripod" composite signatures: ECDSA P-384 + ML-DSA-87 + SLH-DSA-SHA2-128f.
 *
 * Three signatures over the same message, each resting on an unrelated
 * hardness assumption (elliptic-curve discrete log, module lattices, and
 * hash functions alone). A verifier accepts only if all three verify, so a
 * forgery requires breaking all three families.
 *
 * The construction follows draft-ietf-sshm-composite-sigs-01 (as used by
 * OpenSSH's ssh-mldsa87-p384) with a third component and its own label:
 *
 *   M'  = Prefix || Label || len(ctx) || ctx || SHA512(M)   (ctx empty)
 *   sig = ML-DSA-87.Sign(sk1, M', ctx=Label)
 *      || SLH-DSA-SHA2-128f.Sign(sk2, M', ctx=Label, hedged)
 *      || ECDSA-P384-SHA384.Sign(sk3, M')
 *
 * Wire formats (all inside the usual SSH string framing):
 *   public key : byte[2592] mldsa_pk || byte[32] slhdsa_pk || string Q
 *   signature  : byte[4627] mldsa_sig || byte[17088] slhdsa_sig ||
 *                mpint r || mpint s
 *   private key: byte[32] mldsa_seed || byte[64] slhdsa_sk || mpint d
 *
 * Unlike the upstream composites, loading a private key re-derives every
 * component public key and refuses a key whose halves do not match.
 *
 * The ECDSA leg has exactly one accepted encoding: r and s are minimal mpints
 * and s is in low-S form (s <= n/2); signing normalizes s. Each post-quantum
 * component is verified right after signing, before it is released.
 */

#include "includes.h"

#ifdef WITH_OPENSSL

#include <sys/types.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/bn.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>

#include "crypto_api.h"
#include "sshbuf.h"
#include "ssherr.h"
#include "digest.h"
#define SSHKEY_INTERNAL
#include "sshkey.h"
#include "log.h"

#include "slhdsa/tripssh_rename.h"
#include "slhdsa/slh_dsa.h"

#define TRIPOD_LABEL	"TRIPSIG-MLDSA87-SLHDSA-SHA2-128F-ECDSA-P384-SHA512"
#define TRIPOD_ALG_NAME	"ssh-tripod-p384-mldsa87-slhdsa128f@paracoding.ai"

#define TRIPOD_SLH	(&slh_dsa_sha2_128f)
#define TRIPOD_SLH_N		16	/* security parameter n, bytes */
#define TRIPOD_SLH_PK_SZ	32
#define TRIPOD_SLH_SK_SZ	64
#define TRIPOD_SLH_SIG_SZ	17088

static int
tripod_rbg(uint8_t *x, size_t xlen)
{
	arc4random_buf(x, xlen);
	return 0;
}

static int
tripod_slh_sizes_ok(void)
{
	return slh_pk_sz(TRIPOD_SLH) == TRIPOD_SLH_PK_SZ &&
	    slh_sk_sz(TRIPOD_SLH) == TRIPOD_SLH_SK_SZ &&
	    slh_sig_sz(TRIPOD_SLH) == TRIPOD_SLH_SIG_SZ;
}

/*
 * The ECDSA leg has exactly one accepted encoding. OpenSSH's mpint reader
 * (sshbuf_get_bignum2) also accepts redundant leading zero bytes, and ECDSA
 * accepts (r, n - s) as well as (r, s), so without these checks one tripod
 * signature had many byte-different valid forms. Shown by the Lean model
 * (formal/TrisshFormal/Wire.lean) and checked by regress/unittests/tripod.
 */

/* read an mpint that must be in its minimal RFC 4251 form */
static int
tripod_get_bignum2_canonical(struct sshbuf *b, BIGNUM **bnp)
{
	const u_char *d;
	size_t len;
	int r;

	*bnp = NULL;
	if ((r = sshbuf_peek_string_direct(b, &d, &len)) != 0)
		return r;
	if (len > 0 && d[0] == 0 && (len == 1 || (d[1] & 0x80) == 0))
		return SSH_ERR_INVALID_FORMAT;
	return sshbuf_get_bignum2(b, bnp);
}

/*
 * The order n of the key's P-384 group, as a new BIGNUM the caller frees.
 * EC_GROUP_get_order() rather than EC_GROUP_get0_order(): LibreSSL has
 * only the former.
 */
static BIGNUM *
tripod_p384_order(const EVP_PKEY *pkey)
{
	const EC_KEY *ec;
	const EC_GROUP *g;
	BIGNUM *n;

	if ((ec = EVP_PKEY_get0_EC_KEY(pkey)) == NULL ||
	    (g = EC_KEY_get0_group(ec)) == NULL ||
	    (n = BN_new()) == NULL)
		return NULL;
	if (!EC_GROUP_get_order(g, n, NULL)) {
		BN_free(n);
		return NULL;
	}
	return n;
}

/* 1 if s <= n/2 (low-S), 0 if not, -1 on error */
static int
tripod_s_is_low(const BIGNUM *n, const BIGNUM *s)
{
	BIGNUM *half;
	int ret;

	if ((half = BN_dup(n)) == NULL || !BN_rshift1(half, half)) {
		BN_free(half);
		return -1;
	}
	ret = BN_cmp(s, half) <= 0;
	BN_free(half);
	return ret;
}

/* sshkey integration */

static void
ssh_tripod_cleanup(struct sshkey *k)
{
	freezero(k->mldsa87_pk, MLDSA87_PUBLICKEYBYTES);
	freezero(k->mldsa87_sk, MLDSA87_SEEDBYTES);
	freezero(k->tripod_slh_pk, TRIPOD_SLH_PK_SZ);
	freezero(k->tripod_slh_sk, TRIPOD_SLH_SK_SZ);
	k->mldsa87_pk = k->mldsa87_sk = NULL;
	k->tripod_slh_pk = k->tripod_slh_sk = NULL;
	EVP_PKEY_free(k->pkey);
	k->pkey = NULL;
}

static int
ssh_tripod_equal(const struct sshkey *a, const struct sshkey *b)
{
	if (a->mldsa87_pk == NULL || b->mldsa87_pk == NULL ||
	    a->tripod_slh_pk == NULL || b->tripod_slh_pk == NULL ||
	    a->pkey == NULL || b->pkey == NULL)
		return 0;
	if (memcmp(a->mldsa87_pk, b->mldsa87_pk, MLDSA87_PUBLICKEYBYTES) != 0)
		return 0;
	if (memcmp(a->tripod_slh_pk, b->tripod_slh_pk, TRIPOD_SLH_PK_SZ) != 0)
		return 0;
	if (EVP_PKEY_cmp(a->pkey, b->pkey) != 1)
		return 0;
	return 1;
}

static int
ssh_tripod_serialize_public(const struct sshkey *key, struct sshbuf *b,
    enum sshkey_serialize_rep opts)
{
	struct sshbuf *pkbuf = NULL;
	int r;

	if (key->mldsa87_pk == NULL || key->tripod_slh_pk == NULL ||
	    key->pkey == NULL)
		return SSH_ERR_INVALID_ARGUMENT;
	if ((pkbuf = sshbuf_new()) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	if ((r = sshbuf_put(pkbuf, key->mldsa87_pk,
	    MLDSA87_PUBLICKEYBYTES)) != 0 ||
	    (r = sshbuf_put(pkbuf, key->tripod_slh_pk,
	    TRIPOD_SLH_PK_SZ)) != 0 ||
	    (r = sshbuf_put_ec_pkey(pkbuf, key->pkey)) != 0 ||
	    (r = sshbuf_put_stringb(b, pkbuf)) != 0)
		goto out;
	r = 0;
 out:
	sshbuf_free(pkbuf);
	return r;
}

static int
ssh_tripod_serialize_private(const struct sshkey *key, struct sshbuf *b,
    enum sshkey_serialize_rep opts)
{
	struct sshbuf *skbuf = NULL;
	const EC_KEY *ec;
	const BIGNUM *priv;
	int r;

	if (key->mldsa87_sk == NULL || key->tripod_slh_sk == NULL ||
	    key->pkey == NULL ||
	    (ec = EVP_PKEY_get0_EC_KEY(key->pkey)) == NULL ||
	    (priv = EC_KEY_get0_private_key(ec)) == NULL)
		return SSH_ERR_INVALID_ARGUMENT;
	if (!sshkey_is_cert(key)) {
		if ((r = ssh_tripod_serialize_public(key, b, opts)) != 0)
			return r;
	}
	if ((skbuf = sshbuf_new()) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	if ((r = sshbuf_put(skbuf, key->mldsa87_sk, MLDSA87_SEEDBYTES)) != 0 ||
	    (r = sshbuf_put(skbuf, key->tripod_slh_sk,
	    TRIPOD_SLH_SK_SZ)) != 0 ||
	    (r = sshbuf_put_bignum2(skbuf, priv)) != 0 ||
	    (r = sshbuf_put_stringb(b, skbuf)) != 0)
		goto out;
	r = 0;
 out:
	sshbuf_free(skbuf);
	return r;
}

static int
ssh_tripod_deserialize_public(const char *ktype, struct sshbuf *b,
    struct sshkey *key)
{
	struct sshbuf *pkbuf = NULL;
	u_char *mldsa_pk = NULL, *slh_pk = NULL;
	EC_KEY *ec = NULL;
	EVP_PKEY *pkey = NULL;
	int r;

	if ((r = sshbuf_froms(b, &pkbuf)) != 0)
		return r;
	if (sshbuf_len(pkbuf) < MLDSA87_PUBLICKEYBYTES + TRIPOD_SLH_PK_SZ) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	if ((mldsa_pk = malloc(MLDSA87_PUBLICKEYBYTES)) == NULL ||
	    (slh_pk = malloc(TRIPOD_SLH_PK_SZ)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if ((r = sshbuf_get(pkbuf, mldsa_pk, MLDSA87_PUBLICKEYBYTES)) != 0 ||
	    (r = sshbuf_get(pkbuf, slh_pk, TRIPOD_SLH_PK_SZ)) != 0)
		goto out;
	if ((ec = EC_KEY_new_by_curve_name(NID_secp384r1)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if ((r = sshbuf_get_eckey(pkbuf, ec)) != 0)
		goto out;
	if (sshbuf_len(pkbuf) != 0) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	if (sshkey_ec_validate_public(EC_KEY_get0_group(ec),
	    EC_KEY_get0_public_key(ec)) != 0) {
		r = SSH_ERR_KEY_INVALID_EC_VALUE;
		goto out;
	}
	if ((pkey = EVP_PKEY_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if (EVP_PKEY_set1_EC_KEY(pkey, ec) != 1) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	freezero(key->mldsa87_pk, MLDSA87_PUBLICKEYBYTES);
	key->mldsa87_pk = mldsa_pk;
	mldsa_pk = NULL;
	freezero(key->tripod_slh_pk, TRIPOD_SLH_PK_SZ);
	key->tripod_slh_pk = slh_pk;
	slh_pk = NULL;
	EVP_PKEY_free(key->pkey);
	key->pkey = pkey;
	pkey = NULL;
	/* success */
	r = 0;
 out:
	sshbuf_free(pkbuf);
	freezero(mldsa_pk, MLDSA87_PUBLICKEYBYTES);
	freezero(slh_pk, TRIPOD_SLH_PK_SZ);
	EC_KEY_free(ec);
	EVP_PKEY_free(pkey);
	return r;
}

/*
 * Check that every private component matches the public key it was loaded
 * with: re-derive the ML-DSA-87 public key from its seed, the SLH-DSA public
 * key from its secret seeds, and the P-384 point from the private scalar.
 */
static int
ssh_tripod_check_consistency(const struct sshkey *key,
    const u_char *mldsa_seed, const u_char *slh_sk, EC_KEY *ec)
{
	uint8_t mldsa_pk[MLDSA87_PUBLICKEYBYTES];
	uint8_t mldsa_sk[MLDSA87_SECRETKEYBYTES];
	uint8_t slh_sk2[TRIPOD_SLH_SK_SZ], slh_pk2[TRIPOD_SLH_PK_SZ];
	const size_t n = TRIPOD_SLH_N;
	int r = SSH_ERR_INVALID_FORMAT;	/* halves of the key do not match */

	if (crypto_sign_mldsa87_keypair_seeded(mldsa_pk, mldsa_sk,
	    mldsa_seed) != 0) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}
	if (timingsafe_bcmp(mldsa_pk, key->mldsa87_pk,
	    MLDSA87_PUBLICKEYBYTES) != 0)
		goto out;
	/* slh_sk = SK.seed || SK.prf || PK.seed || PK.root */
	if (slh_keygen_internal(slh_sk2, slh_pk2, slh_sk, slh_sk + n,
	    slh_sk + 2 * n, TRIPOD_SLH) != 0) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}
	if (timingsafe_bcmp(slh_pk2, key->tripod_slh_pk,
	    TRIPOD_SLH_PK_SZ) != 0 ||
	    timingsafe_bcmp(slh_sk2, slh_sk, TRIPOD_SLH_SK_SZ) != 0)
		goto out;
	if (EC_KEY_check_key(ec) != 1)
		goto out;
	r = 0;
 out:
	explicit_bzero(mldsa_sk, sizeof(mldsa_sk));
	explicit_bzero(slh_sk2, sizeof(slh_sk2));
	return r;
}

static int
ssh_tripod_deserialize_private(const char *ktype, struct sshbuf *b,
    struct sshkey *key)
{
	struct sshbuf *skbuf = NULL;
	u_char *mldsa_sk = NULL, *slh_sk = NULL;
	BIGNUM *exponent = NULL;
	EC_KEY *ec = NULL;
	int r;

	if (!sshkey_is_cert(key)) {
		if ((r = ssh_tripod_deserialize_public(ktype, b, key)) != 0)
			return r;
	}
	if (key->mldsa87_pk == NULL || key->tripod_slh_pk == NULL ||
	    key->pkey == NULL)
		return SSH_ERR_INVALID_ARGUMENT;
	if ((r = sshbuf_froms(b, &skbuf)) != 0)
		goto out;
	if (sshbuf_len(skbuf) < MLDSA87_SEEDBYTES + TRIPOD_SLH_SK_SZ) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	if ((mldsa_sk = malloc(MLDSA87_SEEDBYTES)) == NULL ||
	    (slh_sk = malloc(TRIPOD_SLH_SK_SZ)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if ((r = sshbuf_get(skbuf, mldsa_sk, MLDSA87_SEEDBYTES)) != 0 ||
	    (r = sshbuf_get(skbuf, slh_sk, TRIPOD_SLH_SK_SZ)) != 0 ||
	    (r = sshbuf_get_bignum2(skbuf, &exponent)) != 0)
		goto out;
	if (sshbuf_len(skbuf) != 0) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	if ((ec = EVP_PKEY_get1_EC_KEY(key->pkey)) == NULL) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	if (EC_KEY_set_private_key(ec, exponent) != 1) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	if ((r = sshkey_ec_validate_private(ec)) != 0)
		goto out;
	if ((r = ssh_tripod_check_consistency(key, mldsa_sk, slh_sk, ec)) != 0)
		goto out;
	if (EVP_PKEY_set1_EC_KEY(key->pkey, ec) != 1) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	freezero(key->mldsa87_sk, MLDSA87_SEEDBYTES);
	key->mldsa87_sk = mldsa_sk;
	mldsa_sk = NULL; /* transferred */
	freezero(key->tripod_slh_sk, TRIPOD_SLH_SK_SZ);
	key->tripod_slh_sk = slh_sk;
	slh_sk = NULL; /* transferred */
	/* success */
	r = 0;
 out:
	sshbuf_free(skbuf);
	freezero(mldsa_sk, MLDSA87_SEEDBYTES);
	freezero(slh_sk, TRIPOD_SLH_SK_SZ);
	BN_clear_free(exponent);
	EC_KEY_free(ec);
	return r;
}

static int
ssh_tripod_generate(struct sshkey *k, int bits)
{
	uint8_t mldsa_sk_expanded[MLDSA87_SECRETKEYBYTES];
	EC_KEY *ec = NULL;
	EVP_PKEY *pkey = NULL;
	int r = SSH_ERR_INTERNAL_ERROR;

	if (!tripod_slh_sizes_ok())
		return SSH_ERR_INTERNAL_ERROR;
	ssh_tripod_cleanup(k);
	if ((k->mldsa87_pk = malloc(MLDSA87_PUBLICKEYBYTES)) == NULL ||
	    (k->mldsa87_sk = malloc(MLDSA87_SEEDBYTES)) == NULL ||
	    (k->tripod_slh_pk = malloc(TRIPOD_SLH_PK_SZ)) == NULL ||
	    (k->tripod_slh_sk = malloc(TRIPOD_SLH_SK_SZ)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	/* ML-DSA-87 from a fresh seed */
	arc4random_buf(k->mldsa87_sk, MLDSA87_SEEDBYTES);
	if (crypto_sign_mldsa87_keypair_seeded(k->mldsa87_pk,
	    mldsa_sk_expanded, k->mldsa87_sk) != 0) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}
	/* SLH-DSA-SHA2-128f */
	if (slh_keygen(k->tripod_slh_sk, k->tripod_slh_pk, tripod_rbg,
	    TRIPOD_SLH) != 0) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}
	/* ECDSA P-384 */
	if ((ec = EC_KEY_new_by_curve_name(NID_secp384r1)) == NULL ||
	    (pkey = EVP_PKEY_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if (EC_KEY_generate_key(ec) != 1 ||
	    EVP_PKEY_set1_EC_KEY(pkey, ec) != 1) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	k->pkey = pkey;
	pkey = NULL;
	r = 0;
 out:
	explicit_bzero(mldsa_sk_expanded, sizeof(mldsa_sk_expanded));
	EC_KEY_free(ec);
	EVP_PKEY_free(pkey);
	if (r != 0)
		ssh_tripod_cleanup(k);
	return r;
}

static int
ssh_tripod_copy_public(const struct sshkey *from, struct sshkey *to)
{
	const EC_KEY *ec_from;
	EC_KEY *ec_to = NULL;
	EVP_PKEY *pkey = NULL;
	int r = SSH_ERR_INTERNAL_ERROR;

	if (from->mldsa87_pk == NULL || from->tripod_slh_pk == NULL ||
	    from->pkey == NULL)
		return SSH_ERR_INVALID_ARGUMENT;
	if ((ec_from = EVP_PKEY_get0_EC_KEY(from->pkey)) == NULL)
		return SSH_ERR_LIBCRYPTO_ERROR;

	ssh_tripod_cleanup(to);
	if ((to->mldsa87_pk = malloc(MLDSA87_PUBLICKEYBYTES)) == NULL ||
	    (to->tripod_slh_pk = malloc(TRIPOD_SLH_PK_SZ)) == NULL ||
	    (ec_to = EC_KEY_new_by_curve_name(NID_secp384r1)) == NULL ||
	    (pkey = EVP_PKEY_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	memcpy(to->mldsa87_pk, from->mldsa87_pk, MLDSA87_PUBLICKEYBYTES);
	memcpy(to->tripod_slh_pk, from->tripod_slh_pk, TRIPOD_SLH_PK_SZ);
	if (EC_KEY_set_public_key(ec_to,
	    EC_KEY_get0_public_key(ec_from)) != 1 ||
	    EVP_PKEY_set1_EC_KEY(pkey, ec_to) != 1) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	to->pkey = pkey;
	pkey = NULL;
	r = 0;
 out:
	EC_KEY_free(ec_to);
	EVP_PKEY_free(pkey);
	if (r != 0)
		ssh_tripod_cleanup(to);
	return r;
}

static int
ssh_tripod_sign(struct sshkey *key,
    u_char **sigp, size_t *lenp, const u_char *data, size_t datalen,
    const char *alg, const char *sk_provider, const char *sk_pin,
    u_int compat)
{
	uint8_t *m_prime = NULL;
	size_t m_prime_len = 0;
	uint8_t mldsa_sk[MLDSA87_SECRETKEYBYTES];
	uint8_t mldsa_pk_dummy[MLDSA87_PUBLICKEYBYTES];
	uint8_t mldsa_sig[MLDSA87_SIGBYTES];
	uint8_t *slh_sig = NULL, addrnd[TRIPOD_SLH_N];
	ECDSA_SIG *esig = NULL;
	u_char *ecdsa_sig = NULL;
	const u_char *psig;
	size_t ecdsa_sig_len = 0;
	const BIGNUM *sig_r, *sig_s;
	BIGNUM *order = NULL, *s_low = NULL;
	struct sshbuf *b = NULL, *csig = NULL;
	int low, r = SSH_ERR_INTERNAL_ERROR;

	if (lenp != NULL)
		*lenp = 0;
	if (sigp != NULL)
		*sigp = NULL;

	if (key == NULL ||
	    sshkey_type_plain(key->type) != KEY_TRIPOD ||
	    key->mldsa87_sk == NULL || key->tripod_slh_sk == NULL ||
	    key->pkey == NULL || !tripod_slh_sizes_ok())
		return SSH_ERR_INVALID_ARGUMENT;

	if ((r = ssh_mldsa_composite_m_prime(&m_prime, &m_prime_len,
	    TRIPOD_LABEL, data, datalen, NULL, 0)) != 0)
		goto out;

	/* 1. ML-DSA-87: expand key from seed and sign */
	if (crypto_sign_mldsa87_keypair_seeded(mldsa_pk_dummy, mldsa_sk,
	    key->mldsa87_sk) != 0) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}
	if (crypto_sign_mldsa87(mldsa_sig, m_prime, m_prime_len,
	    (const uint8_t *)TRIPOD_LABEL, sizeof(TRIPOD_LABEL) - 1,
	    mldsa_sk) != 0) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}
	/*
	 * Verify each post-quantum component before releasing it: a fault during
	 * signing (glitch, bit flip) must not produce a signature, because faulty
	 * hash-based and lattice signatures can leak key material.
	 */
	if (crypto_sign_mldsa87_verify(mldsa_sig, m_prime, m_prime_len,
	    (const uint8_t *)TRIPOD_LABEL, sizeof(TRIPOD_LABEL) - 1,
	    key->mldsa87_pk) != 0) {
		error_f("ML-DSA-87 signature failed its own check");
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}

	/* 2. SLH-DSA-SHA2-128f, hedged with fresh randomness */
	if ((slh_sig = malloc(TRIPOD_SLH_SIG_SZ)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	arc4random_buf(addrnd, sizeof(addrnd));
	if (slh_sign(slh_sig, m_prime, m_prime_len,
	    (const uint8_t *)TRIPOD_LABEL, sizeof(TRIPOD_LABEL) - 1,
	    key->tripod_slh_sk, addrnd, TRIPOD_SLH) != TRIPOD_SLH_SIG_SZ) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}
	if (slh_verify(m_prime, m_prime_len, slh_sig, TRIPOD_SLH_SIG_SZ,
	    (const uint8_t *)TRIPOD_LABEL, sizeof(TRIPOD_LABEL) - 1,
	    key->tripod_slh_pk, TRIPOD_SLH) != 1) {
		error_f("SLH-DSA signature failed its own check");
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}

	/* 3. ECDSA-P384 (SHA-384) */
	if ((r = sshkey_pkey_digest_sign(key->pkey, SSH_DIGEST_SHA384,
	    &ecdsa_sig, &ecdsa_sig_len, m_prime, m_prime_len)) != 0)
		goto out;
	psig = ecdsa_sig;
	if ((esig = d2i_ECDSA_SIG(NULL, &psig, ecdsa_sig_len)) == NULL) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	ECDSA_SIG_get0(esig, &sig_r, &sig_s);
	/* emit the low-S form: (r, n - s) is equally valid ECDSA, only one is accepted */
	if ((order = tripod_p384_order(key->pkey)) == NULL ||
	    (low = tripod_s_is_low(order, sig_s)) < 0) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	if (!low) {
		if ((s_low = BN_new()) == NULL || !BN_sub(s_low, order, sig_s)) {
			r = SSH_ERR_LIBCRYPTO_ERROR;
			goto out;
		}
		sig_s = s_low;
	}

	if ((csig = sshbuf_new()) == NULL || (b = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if ((r = sshbuf_put(csig, mldsa_sig, sizeof(mldsa_sig))) != 0 ||
	    (r = sshbuf_put(csig, slh_sig, TRIPOD_SLH_SIG_SZ)) != 0 ||
	    (r = sshbuf_put_bignum2(csig, sig_r)) != 0 ||
	    (r = sshbuf_put_bignum2(csig, sig_s)) != 0)
		goto out;
	if ((r = sshbuf_put_cstring(b, TRIPOD_ALG_NAME)) != 0 ||
	    (r = sshbuf_put_stringb(b, csig)) != 0)
		goto out;

	if (sigp != NULL) {
		if ((*sigp = malloc(sshbuf_len(b))) == NULL) {
			r = SSH_ERR_ALLOC_FAIL;
			goto out;
		}
		memcpy(*sigp, sshbuf_ptr(b), sshbuf_len(b));
	}
	if (lenp != NULL)
		*lenp = sshbuf_len(b);
	r = 0;
 out:
	free(m_prime);
	explicit_bzero(mldsa_sk, sizeof(mldsa_sk));
	explicit_bzero(mldsa_sig, sizeof(mldsa_sig));
	explicit_bzero(addrnd, sizeof(addrnd));
	freezero(slh_sig, TRIPOD_SLH_SIG_SZ);
	freezero(ecdsa_sig, ecdsa_sig_len);
	BN_clear_free(s_low);
	BN_free(order);
	ECDSA_SIG_free(esig);
	sshbuf_free(csig);
	sshbuf_free(b);
	return r;
}

static int
ssh_tripod_verify(const struct sshkey *key,
    const u_char *sig, size_t siglen, const u_char *data, size_t dlen,
    const char *alg, u_int compat, struct sshkey_sig_details **detailsp)
{
	struct sshbuf *b = NULL, *sigbuf = NULL;
	char *ktype = NULL;
	const u_char *mldsa_sig, *slh_sig;
	BIGNUM *sig_r = NULL, *sig_s = NULL;
	ECDSA_SIG *esig = NULL;
	u_char *sigb = NULL, *cp;
	int derlen = 0;
	uint8_t *m_prime = NULL;
	size_t m_prime_len = 0;
	BIGNUM *order = NULL;
	int low, r = SSH_ERR_INTERNAL_ERROR;

	if (key == NULL ||
	    sshkey_type_plain(key->type) != KEY_TRIPOD ||
	    key->mldsa87_pk == NULL || key->tripod_slh_pk == NULL ||
	    key->pkey == NULL || sig == NULL || siglen == 0 ||
	    !tripod_slh_sizes_ok())
		return SSH_ERR_INVALID_ARGUMENT;

	if ((b = sshbuf_from(sig, siglen)) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	if ((r = sshbuf_get_cstring(b, &ktype, NULL)) != 0 ||
	    (r = sshbuf_froms(b, &sigbuf)) != 0)
		goto out;
	if (strcmp(TRIPOD_ALG_NAME, ktype) != 0) {
		r = SSH_ERR_KEY_TYPE_MISMATCH;
		goto out;
	}
	if (sshbuf_len(b) != 0) {
		r = SSH_ERR_UNEXPECTED_TRAILING_DATA;
		goto out;
	}

	if (sshbuf_len(sigbuf) < MLDSA87_SIGBYTES + TRIPOD_SLH_SIG_SZ) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	mldsa_sig = sshbuf_ptr(sigbuf);
	slh_sig = mldsa_sig + MLDSA87_SIGBYTES;
	if ((r = sshbuf_consume(sigbuf,
	    MLDSA87_SIGBYTES + TRIPOD_SLH_SIG_SZ)) != 0 ||
	    (r = tripod_get_bignum2_canonical(sigbuf, &sig_r)) != 0 ||
	    (r = tripod_get_bignum2_canonical(sigbuf, &sig_s)) != 0)
		goto out;
	if (sshbuf_len(sigbuf) != 0) {
		r = SSH_ERR_UNEXPECTED_TRAILING_DATA;
		goto out;
	}
	if ((order = tripod_p384_order(key->pkey)) == NULL ||
	    (low = tripod_s_is_low(order, sig_s)) < 0) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	if (!low) {
		debug3_f("ECDSA s is not in low-S form");
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}

	if ((r = ssh_mldsa_composite_m_prime(&m_prime, &m_prime_len,
	    TRIPOD_LABEL, data, dlen, NULL, 0)) != 0)
		goto out;

	/* All three components must verify. */

	/* 1. ML-DSA-87 */
	if (crypto_sign_mldsa87_verify(mldsa_sig, m_prime, m_prime_len,
	    (const uint8_t *)TRIPOD_LABEL, sizeof(TRIPOD_LABEL) - 1,
	    key->mldsa87_pk) != 0) {
		debug3_f("ML-DSA-87 component failed");
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}

	/* 2. SLH-DSA-SHA2-128f */
	if (slh_verify(m_prime, m_prime_len, slh_sig, TRIPOD_SLH_SIG_SZ,
	    (const uint8_t *)TRIPOD_LABEL, sizeof(TRIPOD_LABEL) - 1,
	    key->tripod_slh_pk, TRIPOD_SLH) != 1) {
		debug3_f("SLH-DSA component failed");
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}

	/* 3. ECDSA-P384 (SHA-384) */
	if ((esig = ECDSA_SIG_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if (!ECDSA_SIG_set0(esig, sig_r, sig_s)) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	sig_r = sig_s = NULL; /* transferred */

	if ((derlen = i2d_ECDSA_SIG(esig, NULL)) <= 0) {
		derlen = 0;
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	if ((sigb = calloc(1, derlen)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	cp = sigb; /* ASN1_item_i2d increments the pointer past the object */
	if (i2d_ECDSA_SIG(esig, &cp) != derlen) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	if ((r = sshkey_pkey_digest_verify(key->pkey, SSH_DIGEST_SHA384,
	    m_prime, m_prime_len, sigb, derlen)) != 0) {
		debug3_f("ECDSA-P384 component failed");
		goto out;
	}

	r = 0;
 out:
	free(m_prime);
	freezero(sigb, derlen);
	ECDSA_SIG_free(esig);
	BN_clear_free(sig_r);
	BN_clear_free(sig_s);
	BN_free(order);
	sshbuf_free(sigbuf);
	sshbuf_free(b);
	free(ktype);
	return r;
}

const struct sshkey_impl_funcs sshkey_tripod_funcs = {
	/* .size = */		NULL,
	/* .alloc = */		NULL,
	/* .cleanup = */	ssh_tripod_cleanup,
	/* .equal = */		ssh_tripod_equal,
	/* .ssh_serialize_public = */ ssh_tripod_serialize_public,
	/* .ssh_deserialize_public = */ ssh_tripod_deserialize_public,
	/* .ssh_serialize_private = */ ssh_tripod_serialize_private,
	/* .ssh_deserialize_private = */ ssh_tripod_deserialize_private,
	/* .generate = */	ssh_tripod_generate,
	/* .copy_public = */	ssh_tripod_copy_public,
	/* .sign = */		ssh_tripod_sign,
	/* .verify = */		ssh_tripod_verify,
};

const struct sshkey_impl sshkey_tripod_impl = {
	/* .name = */		TRIPOD_ALG_NAME,
	/* .shortname = */	"TRIPOD",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_TRIPOD,
	/* .nid = */		0,
	/* .cert = */		0,
	/* .sigonly = */	0,
	/* .keybits = */	1152, /* size of the private key */
	/* .funcs = */		&sshkey_tripod_funcs,
};

const struct sshkey_impl sshkey_tripod_cert_impl = {
	/* .name = */	"ssh-tripod-p384-mldsa87-slhdsa128f-cert@paracoding.ai",
	/* .shortname = */	"TRIPOD-CERT",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_TRIPOD_CERT,
	/* .nid = */		0,
	/* .cert = */		1,
	/* .sigonly = */	0,
	/* .keybits = */	1152, /* size of the private key */
	/* .funcs = */		&sshkey_tripod_funcs,
};
#endif /* WITH_OPENSSL */
