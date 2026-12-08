/*
 * trissh: run the CNSAMode primitives on inputs given on stdin, for
 * check.py to compare against NIST's ACVP sample vectors.
 *
 * One request per line, fields in hex ("-" for an empty field):
 *   kg   <d||z>                 -> ek dk
 *   enc  <ek> <m>               -> c k        | FAIL
 *   dec  <dk> <c>               -> k          | FAIL
 *   sv   <pk> <msg> <ctx> <sig> -> OK | BAD   (ML-DSA-87 verify, FIPS 204)
 *   sshv <pk> <msg> <sig>       -> OK | BAD   (as an ssh-mldsa-87 signature)
 */

#include "includes.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "sshbuf.h"
#include "ssherr.h"
#include "sshkey.h"
#include "crypto_api.h"

#define MAXF	5

static u_char *
unhex(const char *s, size_t *lenp)
{
	size_t i, n = strlen(s);
	u_char *out;
	unsigned int v;

	if (strcmp(s, "-") == 0)
		n = 0;
	if (n % 2 != 0 || (out = malloc(n / 2 + 1)) == NULL)
		exit(2);
	for (i = 0; i < n / 2; i++) {
		if (sscanf(s + 2 * i, "%2x", &v) != 1)
			exit(2);
		out[i] = (u_char)v;
	}
	*lenp = n / 2;
	return out;
}

static void
puthex(const u_char *p, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		printf("%02x", p[i]);
}

static int
ssh_verify(const u_char *pk, size_t pklen, const u_char *msg, size_t msglen,
    const u_char *sig, size_t siglen)
{
	struct sshbuf *kb = sshbuf_new(), *sb = sshbuf_new();
	struct sshkey *key = NULL;
	int r = -1;

	if (kb == NULL || sb == NULL)
		exit(2);
	if (sshbuf_put_cstring(kb, "ssh-mldsa-87") != 0 ||
	    sshbuf_put_string(kb, pk, pklen) != 0 ||
	    sshbuf_put_cstring(sb, "ssh-mldsa-87") != 0 ||
	    sshbuf_put_string(sb, sig, siglen) != 0)
		exit(2);
	if (sshkey_fromb(kb, &key) == 0)
		r = sshkey_verify(key, sshbuf_ptr(sb), sshbuf_len(sb),
		    msg, msglen, NULL, 0, NULL);
	sshkey_free(key);
	sshbuf_free(kb);
	sshbuf_free(sb);
	return r;
}

int
main(void)
{
	static char line[1 << 17];
	static u_char ek[crypto_kem_mlkem1024_PUBLICKEYBYTES];
	static u_char dk[crypto_kem_mlkem1024_SECRETKEYBYTES];
	static u_char ct[crypto_kem_mlkem1024_CIPHERTEXTBYTES];
	u_char k[crypto_kem_mlkem1024_BYTES];
	char *f[MAXF], *cp;
	u_char *b[MAXF];
	size_t l[MAXF];
	int i, n;

	while (fgets(line, sizeof(line), stdin) != NULL) {
		line[strcspn(line, "\r\n")] = '\0';
		n = 0;
		for (cp = strtok(line, " "); cp != NULL && n < MAXF;
		    cp = strtok(NULL, " "))
			f[n++] = cp;
		if (n == 0)
			continue;
		for (i = 1; i < n; i++)
			b[i] = unhex(f[i], &l[i]);
		if (strcmp(f[0], "kg") == 0 && n == 2 && l[1] == 64) {
			if (crypto_kem_mlkem1024_keypair_seeded(ek, dk,
			    b[1]) != 0)
				printf("FAIL");
			else {
				puthex(ek, sizeof(ek));
				printf(" ");
				puthex(dk, sizeof(dk));
			}
		} else if (strcmp(f[0], "enc") == 0 && n == 3 &&
		    l[1] == sizeof(ek) && l[2] == 32) {
			if (crypto_kem_mlkem1024_enc_seeded(ct, k, b[1],
			    b[2]) != 0)
				printf("FAIL");
			else {
				puthex(ct, sizeof(ct));
				printf(" ");
				puthex(k, sizeof(k));
			}
		} else if (strcmp(f[0], "dec") == 0 && n == 3 &&
		    l[1] == sizeof(dk) && l[2] == sizeof(ct)) {
			if (crypto_kem_mlkem1024_dec(k, b[2], b[1]) != 0)
				printf("FAIL");
			else
				puthex(k, sizeof(k));
		} else if (strcmp(f[0], "sv") == 0 && n == 5 &&
		    l[1] == MLDSA87_PUBLICKEYBYTES) {
			printf("%s", l[4] == MLDSA87_SIGBYTES &&
			    crypto_sign_mldsa87_verify(b[4], b[2], l[2],
			    b[3], l[3], b[1]) == 0 ? "OK" : "BAD");
		} else if (strcmp(f[0], "sshv") == 0 && n == 4) {
			printf("%s", ssh_verify(b[1], l[1], b[2], l[2],
			    b[3], l[3]) == 0 ? "OK" : "BAD");
		} else
			printf("ERROR");
		printf("\n");
		fflush(stdout);
		for (i = 1; i < n; i++)
			free(b[i]);
	}
	return 0;
}
