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
 * trissh three-family key exchange:
 *   mceliece348864-mlkem768-x25519-sha512@paracoding.ai
 *
 * Classic McEliece 348864 (error-correcting codes) + ML-KEM-768 (module
 * lattices) + X25519 (elliptic curve). The session key is derived from all
 * three shared secrets, so recorded traffic stays secret unless all three
 * families are broken.
 *
 *   client blob C = mceliece_pk[261120] || mlkem768_pk[1184] || x25519_pk[32]
 *   server blob S = mceliece_ct[96]     || mlkem768_ct[1088] || x25519_pk[32]
 *   K = SHA512(mceliece_ss[32] || mlkem768_ss[32] || x25519_shared[32])
 *
 * This follows the shape of OpenSSH's mlkem768x25519-sha256, with one more
 * KEM. K is encoded as a string, and C and S are both covered by the exchange
 * hash that the server's host key signs.
 *
 * Only the client ever generates a McEliece key pair (tens of milliseconds);
 * the server only encapsulates (about a tenth of a millisecond), so an
 * unauthenticated peer cannot make the server do the expensive operation.
 *
 * C is larger than the 32768-byte payload every SSH implementation must
 * accept (RFC 4253 6.1), so kexgen.c sends the McEliece public key as eight
 * fixed-size pieces of 32640 bytes ahead of the usual KEX_ECDH_INIT message.
 *
 * mceliece348864 public keys have no padding bits, so every 261120-byte
 * string is a well-formed public key and there is nothing to validate.
 */

#include "includes.h"

#include <sys/types.h>

#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <signal.h>

#include "sshkey.h"
#include "kex.h"
#include "sshbuf.h"
#include "digest.h"
#include "ssherr.h"
#include "log.h"

#include "crypto_api.h"

#ifdef USE_MLKEM768X25519

#include "mceliece/api.h"

#define MCE_PK	PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_PUBLICKEYBYTES
#define MCE_SK	PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_SECRETKEYBYTES
#define MCE_CT	PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_CIPHERTEXTBYTES
#define MCE_SS	PQCLEAN_MCELIECE348864F_CLEAN_CRYPTO_BYTES

/* The sizes that kex.h and kexgen.c hard-code must match the KEM. */
typedef char trissh_mce_pk_size_check[
    (MCE_PK == KEX_TRISSH_MCELIECE_PKLEN) ? 1 : -1];
typedef char trissh_mce_sk_size_check[
    (MCE_SK == KEX_TRISSH_MCELIECE_SKLEN) ? 1 : -1];
typedef char trissh_small_size_check[
    (MLKEM768_PUBLICKEYBYTES + CURVE25519_SIZE ==
    KEX_TRISSH_SMALL_LEN) ? 1 : -1];
/* the pieces cover the key exactly, and each piece's payload fits RFC 4253's
   32768-byte minimum (1 type byte + 4 length bytes + the piece) */
typedef char trissh_pieces_cover_key_check[
    (KEX_TRISSH_PART_LEN * KEX_TRISSH_NPARTS ==
    KEX_TRISSH_MCELIECE_PKLEN) ? 1 : -1];
typedef char trissh_piece_fits_rfc4253_check[
    (1 + 4 + KEX_TRISSH_PART_LEN <= 32768) ? 1 : -1];

int
kex_kem_mceliece_mlkem768x25519_keypair(struct kex *kex)
{
	struct sshbuf *buf = NULL;
	u_char *cp = NULL;
	size_t need;
	int r = SSH_ERR_INTERNAL_ERROR;

	if ((buf = sshbuf_new()) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	need = MCE_PK + MLKEM768_PUBLICKEYBYTES + CURVE25519_SIZE;
	if ((r = sshbuf_reserve(buf, need, &cp)) != 0)
		goto out;
	if (PQCLEAN_MCELIECE348864F_CLEAN_crypto_kem_keypair(cp,
	    kex->mceliece_client_key) != 0) {
		r = SSH_ERR_INTERNAL_ERROR;
		goto out;
	}
	cp += MCE_PK;
	if (crypto_kem_mlkem768_keypair(cp, kex->mlkem768_client_key) != 0) {
		r = SSH_ERR_INTERNAL_ERROR;
		goto out;
	}
	cp += MLKEM768_PUBLICKEYBYTES;
	kexc25519_keygen(kex->c25519_client_key, cp);
	/* success */
	r = 0;
	kex->client_pub = buf;
	buf = NULL;
 out:
	sshbuf_free(buf);
	return r;
}

int
kex_kem_mceliece_mlkem768x25519_enc(struct kex *kex,
   const struct sshbuf *client_blob, struct sshbuf **server_blobp,
   struct sshbuf **shared_secretp)
{
	struct sshbuf *server_blob = NULL;
	struct sshbuf *buf = NULL;
	const u_char *client_pub;
	u_char server_pub[CURVE25519_SIZE], server_key[CURVE25519_SIZE];
	u_char hash[SSH_DIGEST_MAX_LENGTH];
	u_char mce_ct[MCE_CT], mce_ss[MCE_SS];
	u_char mlkem_ct[MLKEM768_CIPHERTEXTBYTES], mlkem_ss[MLKEM768_BYTES];
	size_t need;
	int r = SSH_ERR_INTERNAL_ERROR;

	*server_blobp = NULL;
	*shared_secretp = NULL;

	/* client_blob holds the McEliece, ML-KEM and X25519 public keys */
	need = MCE_PK + MLKEM768_PUBLICKEYBYTES + CURVE25519_SIZE;
	if (sshbuf_len(client_blob) != need) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	client_pub = sshbuf_ptr(client_blob);

	/* buf: concatenated shared secrets, hashed to give the final secret */
	if ((buf = sshbuf_new()) == NULL ||
	    (server_blob = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	/* 1. Classic McEliece: encapsulate to the client's key */
	if (PQCLEAN_MCELIECE348864F_CLEAN_crypto_kem_enc(mce_ct, mce_ss,
	    client_pub) != 0) {
		r = SSH_ERR_INTERNAL_ERROR;
		goto out;
	}
	client_pub += MCE_PK;
	/* 2. ML-KEM-768 */
	if (crypto_kem_mlkem768_enc(mlkem_ct, mlkem_ss, client_pub) != 0) {
		r = SSH_ERR_INTERNAL_ERROR;
		goto out;
	}
	client_pub += MLKEM768_PUBLICKEYBYTES;
	/* 3. X25519: fresh server key pair */
	kexc25519_keygen(server_key, server_pub);
	if ((r = sshbuf_put(buf, mce_ss, sizeof(mce_ss))) != 0 ||
	    (r = sshbuf_put(buf, mlkem_ss, sizeof(mlkem_ss))) != 0 ||
	    (r = sshbuf_put(server_blob, mce_ct, sizeof(mce_ct))) != 0 ||
	    (r = sshbuf_put(server_blob, mlkem_ct, sizeof(mlkem_ct))) != 0 ||
	    (r = sshbuf_put(server_blob, server_pub, sizeof(server_pub))) != 0)
		goto out;
	/* append the raw X25519 shared key */
	if ((r = kexc25519_shared_key_ext(server_key, client_pub, buf, 1)) < 0)
		goto out;
	if ((r = ssh_digest_buffer(kex->hash_alg, buf,
	    hash, sizeof(hash))) != 0)
		goto out;
	/* string-encoded hash is the resulting shared secret */
	sshbuf_reset(buf);
	if ((r = sshbuf_put_string(buf, hash,
	    ssh_digest_bytes(kex->hash_alg))) != 0)
		goto out;
	/* success */
	r = 0;
	*server_blobp = server_blob;
	*shared_secretp = buf;
	server_blob = NULL;
	buf = NULL;
 out:
	explicit_bzero(hash, sizeof(hash));
	explicit_bzero(server_key, sizeof(server_key));
	explicit_bzero(mce_ss, sizeof(mce_ss));
	explicit_bzero(mlkem_ss, sizeof(mlkem_ss));
	sshbuf_free(server_blob);
	sshbuf_free(buf);
	return r;
}

int
kex_kem_mceliece_mlkem768x25519_dec(struct kex *kex,
    const struct sshbuf *server_blob, struct sshbuf **shared_secretp)
{
	struct sshbuf *buf = NULL;
	u_char mce_ss[MCE_SS], mlkem_ss[MLKEM768_BYTES];
	const u_char *mce_ct, *mlkem_ct, *server_pub;
	u_char hash[SSH_DIGEST_MAX_LENGTH];
	size_t need;
	int r;

	*shared_secretp = NULL;

	need = MCE_CT + MLKEM768_CIPHERTEXTBYTES + CURVE25519_SIZE;
	if (sshbuf_len(server_blob) != need) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	mce_ct = sshbuf_ptr(server_blob);
	mlkem_ct = mce_ct + MCE_CT;
	server_pub = mlkem_ct + MLKEM768_CIPHERTEXTBYTES;
	if ((buf = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	/*
	 * Classic McEliece decapsulation never fails visibly: a bad
	 * ciphertext yields an unrelated secret (implicit rejection), and the
	 * exchange then fails at the host key signature check.
	 */
	if (PQCLEAN_MCELIECE348864F_CLEAN_crypto_kem_dec(mce_ss, mce_ct,
	    kex->mceliece_client_key) != 0) {
		r = SSH_ERR_INTERNAL_ERROR;
		goto out;
	}
	if (crypto_kem_mlkem768_dec(mlkem_ss, mlkem_ct,
	    kex->mlkem768_client_key) != 0) {
		r = SSH_ERR_INTERNAL_ERROR;
		goto out;
	}
	if ((r = sshbuf_put(buf, mce_ss, sizeof(mce_ss))) != 0 ||
	    (r = sshbuf_put(buf, mlkem_ss, sizeof(mlkem_ss))) != 0)
		goto out;
	if ((r = kexc25519_shared_key_ext(kex->c25519_client_key, server_pub,
	    buf, 1)) < 0)
		goto out;
	if ((r = ssh_digest_buffer(kex->hash_alg, buf,
	    hash, sizeof(hash))) != 0)
		goto out;
	sshbuf_reset(buf);
	if ((r = sshbuf_put_string(buf, hash,
	    ssh_digest_bytes(kex->hash_alg))) != 0)
		goto out;
	/* success */
	r = 0;
	*shared_secretp = buf;
	buf = NULL;
 out:
	explicit_bzero(hash, sizeof(hash));
	explicit_bzero(mce_ss, sizeof(mce_ss));
	explicit_bzero(mlkem_ss, sizeof(mlkem_ss));
	sshbuf_free(buf);
	return r;
}
#else /* USE_MLKEM768X25519 */
int
kex_kem_mceliece_mlkem768x25519_keypair(struct kex *kex)
{
	return SSH_ERR_SIGN_ALG_UNSUPPORTED;
}

int
kex_kem_mceliece_mlkem768x25519_enc(struct kex *kex,
   const struct sshbuf *client_blob, struct sshbuf **server_blobp,
   struct sshbuf **shared_secretp)
{
	return SSH_ERR_SIGN_ALG_UNSUPPORTED;
}

int
kex_kem_mceliece_mlkem768x25519_dec(struct kex *kex,
    const struct sshbuf *server_blob, struct sshbuf **shared_secretp)
{
	return SSH_ERR_SIGN_ALG_UNSUPPORTED;
}
#endif /* USE_MLKEM768X25519 */
