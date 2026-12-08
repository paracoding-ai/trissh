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
 * trissh: "ssh-mldsa-87", ML-DSA-87 on its own (draft-sfluhrer-ssh-mldsa),
 * as the CNSA 2.0 profile for SSH (draft-becker-cnsa2-ssh-profile) requires.
 *
 *   public key:  string "ssh-mldsa-87", string pk (2592 bytes)
 *   signature:   string "ssh-mldsa-87", string sig (4627 bytes)
 *
 * Signatures are pure ML-DSA (FIPS 204 algorithms 2 and 3) with an empty
 * context string. The private key is kept as its 32-byte seed, as the
 * other ML-DSA key types here do.
 */

#include "includes.h"

#ifdef USE_MLDSA

#include <sys/types.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "crypto_api.h"
#include "sshbuf.h"
#include "ssherr.h"
#define SSHKEY_INTERNAL
#include "sshkey.h"
#include "log.h"

#define SSH_MLDSA87_ALG_NAME	"ssh-mldsa-87"

static void
ssh_mldsa87_cleanup(struct sshkey *k)
{
	freezero(k->mldsa87_pk, MLDSA87_PUBLICKEYBYTES);
	freezero(k->mldsa87_sk, MLDSA87_SEEDBYTES);
	k->mldsa87_pk = NULL;
	k->mldsa87_sk = NULL;
}

static int
ssh_mldsa87_equal(const struct sshkey *a, const struct sshkey *b)
{
	if (a->mldsa87_pk == NULL || b->mldsa87_pk == NULL)
		return 0;
	if (memcmp(a->mldsa87_pk, b->mldsa87_pk, MLDSA87_PUBLICKEYBYTES) != 0)
		return 0;
	return 1;
}

static int
ssh_mldsa87_serialize_public(const struct sshkey *key, struct sshbuf *b,
    enum sshkey_serialize_rep opts)
{
	if (key->mldsa87_pk == NULL)
		return SSH_ERR_INVALID_ARGUMENT;
	return sshbuf_put_string(b, key->mldsa87_pk, MLDSA87_PUBLICKEYBYTES);
}

static int
ssh_mldsa87_serialize_private(const struct sshkey *key, struct sshbuf *b,
    enum sshkey_serialize_rep opts)
{
	int r;

	if (key->mldsa87_sk == NULL)
		return SSH_ERR_INVALID_ARGUMENT;
	if (!sshkey_is_cert(key)) {
		if ((r = ssh_mldsa87_serialize_public(key, b, opts)) != 0)
			return r;
	}
	return sshbuf_put_string(b, key->mldsa87_sk, MLDSA87_SEEDBYTES);
}

static int
ssh_mldsa87_deserialize_public(const char *ktype, struct sshbuf *b,
    struct sshkey *key)
{
	u_char *pk = NULL;
	size_t len = 0;
	int r;

	if ((r = sshbuf_get_string(b, &pk, &len)) != 0)
		return r;
	if (len != MLDSA87_PUBLICKEYBYTES) {
		freezero(pk, len);
		return SSH_ERR_INVALID_FORMAT;
	}
	freezero(key->mldsa87_pk, MLDSA87_PUBLICKEYBYTES);
	key->mldsa87_pk = pk;
	return 0;
}

static int
ssh_mldsa87_deserialize_private(const char *ktype, struct sshbuf *b,
    struct sshkey *key)
{
	uint8_t sk_expanded[MLDSA87_SECRETKEYBYTES];
	uint8_t pk_check[MLDSA87_PUBLICKEYBYTES];
	u_char *seed = NULL;
	size_t len = 0;
	int r;

	if (!sshkey_is_cert(key)) {
		if ((r = ssh_mldsa87_deserialize_public(ktype, b, key)) != 0)
			return r;
	}
	if ((r = sshbuf_get_string(b, &seed, &len)) != 0)
		goto out;
	if (len != MLDSA87_SEEDBYTES || key->mldsa87_pk == NULL) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	/* the public key must be the one this seed generates */
	if (crypto_sign_mldsa87_keypair_seeded(pk_check, sk_expanded,
	    seed) != 0) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}
	if (memcmp(pk_check, key->mldsa87_pk, MLDSA87_PUBLICKEYBYTES) != 0) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	freezero(key->mldsa87_sk, MLDSA87_SEEDBYTES);
	key->mldsa87_sk = seed;
	seed = NULL; /* transferred */
	r = 0;
 out:
	explicit_bzero(sk_expanded, sizeof(sk_expanded));
	freezero(seed, len);
	return r;
}

static int
ssh_mldsa87_generate(struct sshkey *k, int bits)
{
	uint8_t sk_expanded[MLDSA87_SECRETKEYBYTES];
	int r = SSH_ERR_INTERNAL_ERROR;

	ssh_mldsa87_cleanup(k);
	if ((k->mldsa87_pk = malloc(MLDSA87_PUBLICKEYBYTES)) == NULL ||
	    (k->mldsa87_sk = malloc(MLDSA87_SEEDBYTES)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	arc4random_buf(k->mldsa87_sk, MLDSA87_SEEDBYTES);
	if (crypto_sign_mldsa87_keypair_seeded(k->mldsa87_pk, sk_expanded,
	    k->mldsa87_sk) != 0) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}
	r = 0;
 out:
	explicit_bzero(sk_expanded, sizeof(sk_expanded));
	if (r != 0)
		ssh_mldsa87_cleanup(k);
	return r;
}

static int
ssh_mldsa87_copy_public(const struct sshkey *from, struct sshkey *to)
{
	if (from->mldsa87_pk == NULL)
		return SSH_ERR_INVALID_ARGUMENT;
	ssh_mldsa87_cleanup(to);
	if ((to->mldsa87_pk = malloc(MLDSA87_PUBLICKEYBYTES)) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	memcpy(to->mldsa87_pk, from->mldsa87_pk, MLDSA87_PUBLICKEYBYTES);
	return 0;
}

static int
ssh_mldsa87_verify(const struct sshkey *key,
    const u_char *sig, size_t siglen,
    const u_char *data, size_t dlen, const char *alg, u_int compat,
    struct sshkey_sig_details **detailsp)
{
	struct sshbuf *b = NULL;
	char *ktype = NULL;
	const u_char *sigblob;
	size_t slen;
	int r;

	if (key == NULL ||
	    sshkey_type_plain(key->type) != KEY_MLDSA87 ||
	    key->mldsa87_pk == NULL ||
	    sig == NULL || siglen == 0)
		return SSH_ERR_INVALID_ARGUMENT;

	if ((b = sshbuf_from(sig, siglen)) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	if ((r = sshbuf_get_cstring(b, &ktype, NULL)) != 0 ||
	    (r = sshbuf_get_string_direct(b, &sigblob, &slen)) != 0)
		goto out;
	if (strcmp(SSH_MLDSA87_ALG_NAME, ktype) != 0) {
		r = SSH_ERR_KEY_TYPE_MISMATCH;
		goto out;
	}
	if (sshbuf_len(b) != 0) {
		r = SSH_ERR_UNEXPECTED_TRAILING_DATA;
		goto out;
	}
	/* the length is checked before anything else is done with it */
	if (slen != MLDSA87_SIGBYTES) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	if (crypto_sign_mldsa87_verify(sigblob, data, dlen, NULL, 0,
	    key->mldsa87_pk) != 0) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	/* success */
	r = 0;
 out:
	sshbuf_free(b);
	free(ktype);
	return r;
}

static int
ssh_mldsa87_sign(struct sshkey *key,
    u_char **sigp, size_t *lenp, const u_char *data, size_t datalen,
    const char *alg, const char *sk_provider, const char *sk_pin,
    u_int compat)
{
	uint8_t sk_expanded[MLDSA87_SECRETKEYBYTES];
	uint8_t pk_dummy[MLDSA87_PUBLICKEYBYTES];
	uint8_t mldsa_sig[MLDSA87_SIGBYTES];
	struct sshbuf *b = NULL;
	int r = SSH_ERR_INTERNAL_ERROR;

	if (lenp != NULL)
		*lenp = 0;
	if (sigp != NULL)
		*sigp = NULL;
	if (key == NULL ||
	    sshkey_type_plain(key->type) != KEY_MLDSA87 ||
	    key->mldsa87_sk == NULL || key->mldsa87_pk == NULL)
		return SSH_ERR_INVALID_ARGUMENT;

	/* Expand the key from its seed and sign */
	if (crypto_sign_mldsa87_keypair_seeded(pk_dummy, sk_expanded,
	    key->mldsa87_sk) != 0) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}
	if (crypto_sign_mldsa87(mldsa_sig, data, datalen, NULL, 0,
	    sk_expanded) != 0) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}
	if ((b = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if ((r = sshbuf_put_cstring(b, SSH_MLDSA87_ALG_NAME)) != 0 ||
	    (r = sshbuf_put_string(b, mldsa_sig, sizeof(mldsa_sig))) != 0)
		goto out;
	/*
	 * Verify the finished signature before releasing it, as tripod
	 * does: a fault during signing must not leave the process.
	 */
	if ((r = ssh_mldsa87_verify(key, sshbuf_ptr(b), sshbuf_len(b),
	    data, datalen, alg, compat, NULL)) != 0) {
		error_fr(r, "signature failed its own check");
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}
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
	explicit_bzero(sk_expanded, sizeof(sk_expanded));
	explicit_bzero(mldsa_sig, sizeof(mldsa_sig));
	sshbuf_free(b);
	return r;
}

const struct sshkey_impl_funcs sshkey_mldsa87_funcs = {
	/* .size = */		NULL,
	/* .alloc = */		NULL,
	/* .cleanup = */	ssh_mldsa87_cleanup,
	/* .equal = */		ssh_mldsa87_equal,
	/* .ssh_serialize_public = */ ssh_mldsa87_serialize_public,
	/* .ssh_deserialize_public = */ ssh_mldsa87_deserialize_public,
	/* .ssh_serialize_private = */ ssh_mldsa87_serialize_private,
	/* .ssh_deserialize_private = */ ssh_mldsa87_deserialize_private,
	/* .generate = */	ssh_mldsa87_generate,
	/* .copy_public = */	ssh_mldsa87_copy_public,
	/* .sign = */		ssh_mldsa87_sign,
	/* .verify = */		ssh_mldsa87_verify,
};

const struct sshkey_impl sshkey_mldsa87_impl = {
	/* .name = */		"ssh-mldsa-87",
	/* .shortname = */	"MLDSA-87",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_MLDSA87,
	/* .nid = */		0,
	/* .cert = */		0,
	/* .sigonly = */	0,
	/* .keybits = */	256, /* size of the private seed */
	/* .funcs = */		&sshkey_mldsa87_funcs,
};

const struct sshkey_impl sshkey_mldsa87_cert_impl = {
	/* .name = */		"ssh-mldsa-87-cert@paracoding.ai",
	/* .shortname = */	"MLDSA-87-CERT",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_MLDSA87_CERT,
	/* .nid = */		0,
	/* .cert = */		1,
	/* .sigonly = */	0,
	/* .keybits = */	256, /* size of the private seed */
	/* .funcs = */		&sshkey_mldsa87_funcs,
};
#endif /* USE_MLDSA */
