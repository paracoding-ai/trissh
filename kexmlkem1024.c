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
 * trissh: the mlkem1024-sha384 key exchange (draft-harrison-sshm-mlkem),
 * ML-KEM-1024 on its own, as the CNSA 2.0 profile for SSH
 * (draft-becker-cnsa2-ssh-profile) requires.
 *
 *   C_INIT  = the client's ML-KEM-1024 public key (1568 bytes)
 *   S_REPLY = the ML-KEM-1024 ciphertext (1568 bytes)
 *   K       = the 32-byte ML-KEM shared secret, encoded as a string
 *
 * The messages are the generic KEM ones (30 and 31) that kexgen.c already
 * sends, and the exchange hash is SHA-384 over the usual fields.
 */

#include "includes.h"

#include <sys/types.h>

#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <string.h>
#include <signal.h>

#include "sshkey.h"
#include "kex.h"
#include "sshbuf.h"
#include "digest.h"
#include "ssherr.h"
#include "log.h"

#ifdef USE_MLKEM1024

int
kex_kem_mlkem1024_keypair(struct kex *kex)
{
	struct sshbuf *buf = NULL;
	u_char *cp = NULL;
	int r;

	if ((buf = sshbuf_new()) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	if ((r = sshbuf_reserve(buf, crypto_kem_mlkem1024_PUBLICKEYBYTES,
	    &cp)) != 0)
		goto out;
	if (crypto_kem_mlkem1024_keypair(cp, kex->mlkem1024_client_key) != 0) {
		r = SSH_ERR_INTERNAL_ERROR;
		goto out;
	}
	/* success */
	r = 0;
	kex->client_pub = buf;
	buf = NULL;
 out:
	sshbuf_free(buf);
	return r;
}

int
kex_kem_mlkem1024_enc(struct kex *kex, const struct sshbuf *client_blob,
    struct sshbuf **server_blobp, struct sshbuf **shared_secretp)
{
	struct sshbuf *server_blob = NULL;
	struct sshbuf *buf = NULL;
	u_char ct[crypto_kem_mlkem1024_CIPHERTEXTBYTES];
	u_char shared_secret[crypto_kem_mlkem1024_BYTES];
	int r = SSH_ERR_INTERNAL_ERROR;

	*server_blobp = NULL;
	*shared_secretp = NULL;

	/* FIPS 203 7.2: the encapsulation key must have the right length */
	if (sshbuf_len(client_blob) != crypto_kem_mlkem1024_PUBLICKEYBYTES) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	if ((buf = sshbuf_new()) == NULL ||
	    (server_blob = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	/* fails if the key does not pass the FIPS 203 7.2 modulus check */
	if (crypto_kem_mlkem1024_enc(ct, shared_secret,
	    sshbuf_ptr(client_blob)) != 0) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	if ((r = sshbuf_put(server_blob, ct, sizeof(ct))) != 0 ||
	    (r = sshbuf_put_string(buf, shared_secret,
	    sizeof(shared_secret))) != 0)
		goto out;
	/* success */
	r = 0;
	*server_blobp = server_blob;
	*shared_secretp = buf;
	server_blob = NULL;
	buf = NULL;
 out:
	explicit_bzero(shared_secret, sizeof(shared_secret));
	sshbuf_free(server_blob);
	sshbuf_free(buf);
	return r;
}

int
kex_kem_mlkem1024_dec(struct kex *kex, const struct sshbuf *server_blob,
    struct sshbuf **shared_secretp)
{
	struct sshbuf *buf = NULL;
	u_char shared_secret[crypto_kem_mlkem1024_BYTES];
	int r;

	*shared_secretp = NULL;

	/* FIPS 203 7.3: the ciphertext must have the right length */
	if (sshbuf_len(server_blob) != crypto_kem_mlkem1024_CIPHERTEXTBYTES) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}
	if ((buf = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	/* fails if our own key does not pass the FIPS 203 7.3 hash check */
	if (crypto_kem_mlkem1024_dec(shared_secret, sshbuf_ptr(server_blob),
	    kex->mlkem1024_client_key) != 0) {
		r = SSH_ERR_INTERNAL_ERROR;
		goto out;
	}
	if ((r = sshbuf_put_string(buf, shared_secret,
	    sizeof(shared_secret))) != 0)
		goto out;
	/* success */
	r = 0;
	*shared_secretp = buf;
	buf = NULL;
 out:
	explicit_bzero(shared_secret, sizeof(shared_secret));
	sshbuf_free(buf);
	return r;
}
#else /* USE_MLKEM1024 */
int
kex_kem_mlkem1024_keypair(struct kex *kex)
{
	return SSH_ERR_SIGN_ALG_UNSUPPORTED;
}

int
kex_kem_mlkem1024_enc(struct kex *kex, const struct sshbuf *client_blob,
    struct sshbuf **server_blobp, struct sshbuf **shared_secretp)
{
	return SSH_ERR_SIGN_ALG_UNSUPPORTED;
}

int
kex_kem_mlkem1024_dec(struct kex *kex, const struct sshbuf *server_blob,
    struct sshbuf **shared_secretp)
{
	return SSH_ERR_SIGN_ALG_UNSUPPORTED;
}
#endif /* USE_MLKEM1024 */
