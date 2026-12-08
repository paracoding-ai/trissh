/*
 * Standalone tests for the two CNSAMode algorithms as trissh frames them:
 * the ssh-mldsa-87 key type (ssh-mldsa87.c) and the mlkem1024-sha384 key
 * exchange (kexmlkem1024.c). NIST's vectors for the primitives underneath
 * are checked separately (regress/misc/cnsa-vectors).
 *
 * ssh-mldsa-87
 *  1. names, sizes, sign/verify round trip, signatures are randomized
 *  2. a flipped byte anywhere in the signature or its name is rejected
 *  3. a different key or a different message is rejected
 *  4. short, long, and trailing-data signatures are rejected
 *  5. a signature made with a non-empty context string is rejected
 *  6. an ML-DSA-87 signature is not accepted under the composite key
 *     types' names, nor theirs under this one
 *  7. public and private serialization round trips
 *  8. a private key whose seed does not match its public key is refused
 *  9. public keys of the wrong length are refused
 *
 * mlkem1024-sha384
 * 10. client and server derive the same K; K is a 32-byte SSH string
 * 11. message sizes are the FIPS 203 sizes
 * 12. the server refuses a client key of the wrong length or one that
 *     fails the modulus check
 * 13. the client refuses a ciphertext of the wrong length
 * 14. a modified ciphertext gives a different K (implicit rejection),
 *     never an error the server could use as an oracle
 */

#include "includes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sshbuf.h"
#include "ssherr.h"
#define SSHKEY_INTERNAL
#include "sshkey.h"
#include "kex.h"
#include "digest.h"
#include "crypto_api.h"

#define ALG	"ssh-mldsa-87"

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

/* string alg || string sig */
static u_char *
frame(const char *alg, const u_char *raw, size_t rawlen, size_t *lenp)
{
	struct sshbuf *b = sshbuf_new();
	u_char *out;

	if (b == NULL || sshbuf_put_cstring(b, alg) != 0 ||
	    sshbuf_put_string(b, raw, rawlen) != 0)
		exit(2);
	*lenp = sshbuf_len(b);
	if ((out = malloc(*lenp)) == NULL)
		exit(2);
	memcpy(out, sshbuf_ptr(b), *lenp);
	sshbuf_free(b);
	return out;
}

/* reload k's private key, with the seed taken from seedfrom */
static int
reload_with(const struct sshkey *k, const struct sshkey *seedfrom)
{
	struct sshbuf *b = sshbuf_new();
	struct sshkey *out = NULL;
	int r;

	if (b == NULL || sshbuf_put_cstring(b, ALG) != 0 ||
	    sshbuf_put_string(b, k->mldsa87_pk, MLDSA87_PUBLICKEYBYTES) != 0 ||
	    sshbuf_put_string(b, seedfrom->mldsa87_sk, MLDSA87_SEEDBYTES) != 0)
		exit(2);
	r = sshkey_private_deserialize(b, &out);
	sshkey_free(out);
	sshbuf_free(b);
	return r;
}

static void
mldsa87_tests(void)
{
	struct sshkey *k = NULL, *k2 = NULL, *pub = NULL, *back = NULL;
	struct sshkey *comp = NULL;
	struct sshbuf *b;
	u_char *sig = NULL, *sig2 = NULL, *t, *f;
	size_t slen = 0, slen2 = 0, flen, off, i;
	const size_t raw_off = 4 + strlen(ALG) + 4;
	u_char msg[] = "the quick brown fox", msg2[] = "the quick brown fix";
	u_char expanded[MLDSA87_SECRETKEYBYTES], pkd[MLDSA87_PUBLICKEYBYTES];
	u_char rawsig[MLDSA87_SIGBYTES];
	char name[80];
	int r;

	CHECK(sshkey_generate(KEY_MLDSA87, 0, &k) == 0, "generate key");
	CHECK(sshkey_generate(KEY_MLDSA87, 0, &k2) == 0, "generate second key");
	CHECK(strcmp(sshkey_ssh_name(k), ALG) == 0, "algorithm name");
	CHECK(sshkey_type_from_name(ALG) == KEY_MLDSA87, "name maps to type");
	CHECK(sshkey_type_from_shortname("mldsa-87") == KEY_MLDSA87,
	    "ssh-keygen -t mldsa-87 maps to type");

	r = sshkey_sign(k, &sig, &slen, msg, sizeof(msg), NULL, NULL, NULL, 0);
	CHECK(r == 0, "sign");
	CHECK(slen == raw_off + MLDSA87_SIGBYTES,
	    "signature is name + 4627 bytes");
	CHECK(verify(k, sig, slen, msg, sizeof(msg)) == 0,
	    "verify good signature");
	CHECK(verify(k, sig, slen, msg2, sizeof(msg2)) != 0,
	    "different message is rejected");
	CHECK(verify(k2, sig, slen, msg, sizeof(msg)) != 0,
	    "different key is rejected");
	r = sshkey_sign(k, &sig2, &slen2, msg, sizeof(msg), NULL, NULL,
	    NULL, 0);
	CHECK(r == 0 && slen == slen2 && memcmp(sig, sig2, slen) != 0,
	    "two signatures of one message differ (randomized signing)");
	CHECK(verify(k, sig2, slen2, msg, sizeof(msg)) == 0,
	    "second signature verifies");

	/* a flipped byte: in the name, and at 16 places across the body */
	if ((t = malloc(slen + 1)) == NULL)
		exit(2);
	memcpy(t, sig, slen);
	t[5] ^= 0x01;
	CHECK(verify(k, t, slen, msg, sizeof(msg)) != 0,
	    "flipped byte in the algorithm name is rejected");
	r = 1;
	for (i = 0; i < 16; i++) {
		off = raw_off + (i * (MLDSA87_SIGBYTES - 1)) / 15;
		memcpy(t, sig, slen);
		t[off] ^= 0x01;
		if (verify(k, t, slen, msg, sizeof(msg)) == 0)
			r = 0;
	}
	CHECK(r, "flipped byte at 16 places across the signature is rejected");

	/* lengths */
	CHECK(verify(k, sig, slen - 1, msg, sizeof(msg)) != 0,
	    "truncated signature is rejected");
	memcpy(t, sig, slen);
	t[slen] = 0;
	CHECK(verify(k, t, slen + 1, msg, sizeof(msg)) != 0,
	    "signature with trailing data is rejected");
	f = frame(ALG, sig + raw_off, MLDSA87_SIGBYTES - 1, &flen);
	CHECK(verify(k, f, flen, msg, sizeof(msg)) != 0,
	    "well-framed signature one byte short is rejected");
	free(f);
	memcpy(t, sig + raw_off, MLDSA87_SIGBYTES);
	t[MLDSA87_SIGBYTES] = 0;
	f = frame(ALG, t, MLDSA87_SIGBYTES + 1, &flen);
	CHECK(verify(k, f, flen, msg, sizeof(msg)) != 0,
	    "well-framed signature one byte long is rejected");
	free(f);
	free(t);

	/* context string: SSH uses the empty one, and only that */
	CHECK(crypto_sign_mldsa87_keypair_seeded(pkd, expanded,
	    k->mldsa87_sk) == 0 &&
	    memcmp(pkd, k->mldsa87_pk, sizeof(pkd)) == 0,
	    "public key is the one the seed generates");
	CHECK(crypto_sign_mldsa87(rawsig, msg, sizeof(msg),
	    (const uint8_t *)"ctx", 3, expanded) == 0, "sign with a context");
	f = frame(ALG, rawsig, sizeof(rawsig), &flen);
	CHECK(verify(k, f, flen, msg, sizeof(msg)) != 0,
	    "signature made with a non-empty context is rejected");
	free(f);
	CHECK(crypto_sign_mldsa87(rawsig, msg, sizeof(msg), NULL, 0,
	    expanded) == 0, "sign with the empty context");
	f = frame(ALG, rawsig, sizeof(rawsig), &flen);
	CHECK(verify(k, f, flen, msg, sizeof(msg)) == 0,
	    "a plain FIPS 204 signature with the empty context is accepted");
	free(f);

	/* no crossing over to the composite types that also hold ML-DSA-87 */
	f = frame("ssh-mldsa87-p384", sig + raw_off, MLDSA87_SIGBYTES, &flen);
	CHECK(verify(k, f, flen, msg, sizeof(msg)) != 0,
	    "signature under a composite type's name is rejected");
	free(f);
#ifdef WITH_OPENSSL
	if (sshkey_generate(KEY_MLDSA87_P384, 0, &comp) == 0) {
		u_char *csig = NULL;
		size_t cslen = 0;

		CHECK(sshkey_sign(comp, &csig, &cslen, msg, sizeof(msg),
		    NULL, NULL, NULL, 0) == 0 &&
		    verify(k, csig, cslen, msg, sizeof(msg)) != 0,
		    "a composite key's signature is rejected");
		CHECK(verify(comp, sig, slen, msg, sizeof(msg)) != 0,
		    "the composite key rejects an ssh-mldsa-87 signature");
		free(csig);
	}
#endif

	/* serialization */
	if ((b = sshbuf_new()) == NULL)
		exit(2);
	CHECK(sshkey_putb(k, b) == 0 &&
	    sshbuf_len(b) == raw_off + MLDSA87_PUBLICKEYBYTES &&
	    sshkey_fromb(b, &pub) == 0 && sshkey_equal(k, pub),
	    "public key round trip (name + 2592 bytes)");
	CHECK(pub != NULL && verify(pub, sig, slen, msg, sizeof(msg)) == 0,
	    "reloaded public key verifies");
	CHECK(!sshkey_equal(k, k2), "different keys compare unequal");
	sshbuf_reset(b);
	free(sig2);
	sig2 = NULL;
	CHECK(sshkey_private_serialize(k, b) == 0 &&
	    sshkey_private_deserialize(b, &back) == 0 &&
	    sshkey_equal(k, back), "private key round trip");
	CHECK(back != NULL && sshkey_sign(back, &sig2, &slen2, msg,
	    sizeof(msg), NULL, NULL, NULL, 0) == 0 &&
	    verify(k, sig2, slen2, msg, sizeof(msg)) == 0,
	    "reloaded private key signs");
	CHECK(reload_with(k, k) == 0, "control: matching seed loads");
	CHECK(reload_with(k, k2) != 0,
	    "private key with another key's seed is refused");

	/* wrong-length public keys */
	for (i = 0; i < 2; i++) {
		struct sshkey *bad = NULL;
		u_char longpk[MLDSA87_PUBLICKEYBYTES + 1];

		memcpy(longpk, k->mldsa87_pk, MLDSA87_PUBLICKEYBYTES);
		longpk[MLDSA87_PUBLICKEYBYTES] = 0;
		sshbuf_reset(b);
		if (sshbuf_put_cstring(b, ALG) != 0 ||
		    sshbuf_put_string(b, longpk,
		    MLDSA87_PUBLICKEYBYTES - 1 + 2 * i) != 0)
			exit(2);
		snprintf(name, sizeof(name),
		    "public key one byte %s is refused", i ? "long" : "short");
		CHECK(sshkey_fromb(b, &bad) != 0, name);
		sshkey_free(bad);
	}

	explicit_bzero(expanded, sizeof(expanded));
	sshbuf_free(b);
	free(sig);
	free(sig2);
	sshkey_free(k);
	sshkey_free(k2);
	sshkey_free(pub);
	sshkey_free(back);
	sshkey_free(comp);
}

static void
mlkem1024_tests(void)
{
	struct kex *ck = calloc(1, sizeof(*ck)), *sk = calloc(1, sizeof(*sk));
	struct sshbuf *sblob = NULL, *ks = NULL, *kc = NULL, *bad, *kc2 = NULL;
	u_char *t;
	size_t n;

	if (ck == NULL || sk == NULL || (bad = sshbuf_new()) == NULL)
		exit(2);
	ck->hash_alg = sk->hash_alg = SSH_DIGEST_SHA384;

	CHECK(kex_type_from_name("mlkem1024-sha384") ==
	    KEX_KEM_MLKEM1024_SHA384, "kex name maps to type");
	CHECK(kex_hash_from_name("mlkem1024-sha384") == SSH_DIGEST_SHA384,
	    "exchange hash is SHA-384");
	CHECK(kex_is_pq_from_name("mlkem1024-sha384"),
	    "marked as post-quantum");

	CHECK(kex_kem_mlkem1024_keypair(ck) == 0 && ck->client_pub != NULL &&
	    sshbuf_len(ck->client_pub) == 1568, "C_INIT is 1568 bytes");
	CHECK(kex_kem_mlkem1024_enc(sk, ck->client_pub, &sblob, &ks) == 0 &&
	    sblob != NULL && sshbuf_len(sblob) == 1568,
	    "S_REPLY is 1568 bytes");
	CHECK(kex_kem_mlkem1024_dec(ck, sblob, &kc) == 0, "client decapsulates");
	CHECK(ks != NULL && kc != NULL && sshbuf_len(ks) == 36 &&
	    sshbuf_equals(ks, kc) == 0, "both sides hold the same K");
	CHECK(ks != NULL && sshbuf_len(ks) == 36 &&
	    memcmp(sshbuf_ptr(ks), "\0\0\0\x20", 4) == 0,
	    "K is encoded as a 32-byte string");

	/* server side: bad client keys */
	n = sshbuf_len(ck->client_pub);
	if ((t = malloc(n + 1)) == NULL)
		exit(2);
	memcpy(t, sshbuf_ptr(ck->client_pub), n);
	t[n] = 0;
#define TRY_ENC(len, what) do { \
	struct sshbuf *o1 = NULL, *o2 = NULL; \
	sshbuf_reset(bad); \
	if (sshbuf_put(bad, t, len) != 0) \
		exit(2); \
	CHECK(kex_kem_mlkem1024_enc(sk, bad, &o1, &o2) != 0 && \
	    o1 == NULL && o2 == NULL, what); \
	sshbuf_free(o1); \
	sshbuf_free(o2); \
} while (0)
	TRY_ENC(n - 1, "server refuses a client key one byte short");
	TRY_ENC(n + 1, "server refuses a client key one byte long");
	TRY_ENC(0, "server refuses an empty client key");
	/* a coefficient of 0xfff is not reduced mod 3329 */
	t[0] = 0xff;
	t[1] |= 0x0f;
	TRY_ENC(n, "server refuses a client key that fails the modulus check");
	memset(t, 0xff, n);
	TRY_ENC(n, "server refuses an all-ones client key");
#undef TRY_ENC
	free(t);

	/* client side: bad ciphertexts */
	n = sshbuf_len(sblob);
	if ((t = malloc(n + 1)) == NULL)
		exit(2);
	memcpy(t, sshbuf_ptr(sblob), n);
	t[n] = 0;
#define TRY_DEC(len, what) do { \
	struct sshbuf *o = NULL; \
	sshbuf_reset(bad); \
	if (sshbuf_put(bad, t, len) != 0) \
		exit(2); \
	CHECK(kex_kem_mlkem1024_dec(ck, bad, &o) != 0 && o == NULL, what); \
	sshbuf_free(o); \
} while (0)
	TRY_DEC(n - 1, "client refuses a ciphertext one byte short");
	TRY_DEC(n + 1, "client refuses a ciphertext one byte long");
	TRY_DEC(0, "client refuses an empty ciphertext");
#undef TRY_DEC
	t[100] ^= 0x01;
	sshbuf_reset(bad);
	if (sshbuf_put(bad, t, n) != 0)
		exit(2);
	CHECK(kex_kem_mlkem1024_dec(ck, bad, &kc2) == 0 && kc2 != NULL &&
	    sshbuf_len(kc2) == 36 && sshbuf_equals(kc2, kc) != 0,
	    "a modified ciphertext gives a different K, not an error");
	free(t);

	sshbuf_free(ck->client_pub);
	sshbuf_free(sblob);
	sshbuf_free(ks);
	sshbuf_free(kc);
	sshbuf_free(kc2);
	sshbuf_free(bad);
	free(ck);
	free(sk);
}

int
main(void)
{
	mldsa87_tests();
	mlkem1024_tests();
	printf("\n%d tests, %d failed\n", tests, failures);
	return failures != 0;
}
