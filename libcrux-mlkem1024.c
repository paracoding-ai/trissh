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
 * trissh: ML-KEM-1024 (FIPS 203), for the mlkem1024-sha384 key exchange.
 *
 * The implementation is libcrux's portable C extraction, from the same
 * libcrux revision as the ML-KEM-768 and ML-DSA code in libcrux_internal.h
 * (see mlkem1024.sh). It lives in its own translation unit because that
 * revision's combined extraction does not include ML-KEM-1024, and the two
 * extractions name their types independently.
 */

#include "includes.h"

#ifdef USE_MLKEM1024

#include <sys/types.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdbool.h>
#include <string.h>

#include "log.h"
#include "crypto_api.h"
#include "libcrux_mlkem1024_internal.h"

int
crypto_kem_mlkem1024_keypair_seeded(
    uint8_t pk[crypto_kem_mlkem1024_PUBLICKEYBYTES],
    uint8_t sk[crypto_kem_mlkem1024_SECRETKEYBYTES],
    const uint8_t seed[crypto_kem_mlkem1024_KEYPAIRSEEDBYTES])
{
	libcrux_ml_kem_mlkem1024_MlKem1024KeyPair keypair;
	Eurydice_arr_c7 rnd;

	memcpy(rnd.data, seed, sizeof(rnd.data));
	keypair = libcrux_ml_kem_mlkem1024_portable_generate_key_pair(rnd);
	memcpy(pk, keypair.pk.data, crypto_kem_mlkem1024_PUBLICKEYBYTES);
	memcpy(sk, keypair.sk.data, crypto_kem_mlkem1024_SECRETKEYBYTES);

	explicit_bzero(&keypair, sizeof(keypair));
	explicit_bzero(&rnd, sizeof(rnd));
	return 0;
}

int
crypto_kem_mlkem1024_keypair(uint8_t pk[crypto_kem_mlkem1024_PUBLICKEYBYTES],
    uint8_t sk[crypto_kem_mlkem1024_SECRETKEYBYTES])
{
	uint8_t rnd[crypto_kem_mlkem1024_KEYPAIRSEEDBYTES];
	int r;

	arc4random_buf(rnd, sizeof(rnd));
	r = crypto_kem_mlkem1024_keypair_seeded(pk, sk, rnd);
	explicit_bzero(rnd, sizeof(rnd));
	return r;
}

/*
 * Encapsulate to pk. Fails if pk does not pass the FIPS 203 section 7.2
 * encapsulation key check (the modulus check; the length is fixed by the
 * argument type and checked by the caller).
 */
int
crypto_kem_mlkem1024_enc_seeded(
    uint8_t ct[crypto_kem_mlkem1024_CIPHERTEXTBYTES],
    uint8_t shared_secret[crypto_kem_mlkem1024_BYTES],
    const uint8_t pk[crypto_kem_mlkem1024_PUBLICKEYBYTES],
    const uint8_t seed[crypto_kem_mlkem1024_ENCSEEDBYTES])
{
	tuple_25 enc;
	Eurydice_arr_d1 pk_internal;
	Eurydice_arr_ec rnd;

	memcpy(pk_internal.data, pk, crypto_kem_mlkem1024_PUBLICKEYBYTES);
	if (!libcrux_ml_kem_mlkem1024_portable_validate_public_key(
	    &pk_internal))
		return -1;
	memcpy(rnd.data, seed, sizeof(rnd.data));
	enc = libcrux_ml_kem_mlkem1024_portable_encapsulate(&pk_internal,
	    rnd);
	memcpy(ct, enc.fst.data, crypto_kem_mlkem1024_CIPHERTEXTBYTES);
	memcpy(shared_secret, enc.snd.data, crypto_kem_mlkem1024_BYTES);

	explicit_bzero(&enc, sizeof(enc));
	explicit_bzero(&rnd, sizeof(rnd));
	return 0;
}

int
crypto_kem_mlkem1024_enc(uint8_t ct[crypto_kem_mlkem1024_CIPHERTEXTBYTES],
    uint8_t shared_secret[crypto_kem_mlkem1024_BYTES],
    const uint8_t pk[crypto_kem_mlkem1024_PUBLICKEYBYTES])
{
	uint8_t rnd[crypto_kem_mlkem1024_ENCSEEDBYTES];
	int r;

	arc4random_buf(rnd, sizeof(rnd));
	r = crypto_kem_mlkem1024_enc_seeded(ct, shared_secret, pk, rnd);
	explicit_bzero(rnd, sizeof(rnd));
	return r;
}

/*
 * Decapsulate ct with sk. Fails if sk does not pass the FIPS 203 section
 * 7.3 decapsulation key check (the hash check; the two length checks are
 * fixed by the argument types and checked by the caller).
 */
int
crypto_kem_mlkem1024_dec(uint8_t shared_secret[crypto_kem_mlkem1024_BYTES],
    const uint8_t ct[crypto_kem_mlkem1024_CIPHERTEXTBYTES],
    const uint8_t sk[crypto_kem_mlkem1024_SECRETKEYBYTES])
{
	Eurydice_arr_a8 sk_internal;
	Eurydice_arr_d1 ct_internal;
	Eurydice_arr_ec ss;
	int r = -1;

	memcpy(sk_internal.data, sk, crypto_kem_mlkem1024_SECRETKEYBYTES);
	memcpy(ct_internal.data, ct, crypto_kem_mlkem1024_CIPHERTEXTBYTES);
	if (!libcrux_ml_kem_mlkem1024_portable_validate_private_key(
	    &sk_internal, &ct_internal))
		goto out;
	ss = libcrux_ml_kem_mlkem1024_portable_decapsulate(&sk_internal,
	    &ct_internal);
	memcpy(shared_secret, ss.data, crypto_kem_mlkem1024_BYTES);
	r = 0;
 out:
	explicit_bzero(&sk_internal, sizeof(sk_internal));
	explicit_bzero(&ss, sizeof(ss));
	return r;
}

#endif /* USE_MLKEM1024 */
