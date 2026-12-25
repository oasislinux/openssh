/* $OpenBSD: ssh-mldsa-ecdsa.c,v 1.2 2026/12/05 12:43:57 naddy Exp $ */
/*
 * Copyright (c) 2026 Damien Miller <djm@mindrot.org>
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

/* draft-ietf-sshm-composite-sigs-01 */

#include "includes.h"

#ifdef WITH_BEARSSL

#include <sys/types.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <bearssl.h>

#include "crypto_api.h"
#include "sshbuf.h"
#include "ssherr.h"
#include "digest.h"
#define SSHKEY_INTERNAL
#include "sshkey.h"
#include "log.h"
#include "misc.h"

#define COMPOSITE_LABEL			"COMPSIG-MLDSA87-ECDSA-P384-SHA512"
#define SSH_MLDSA87_P384_ALG_NAME	"ssh-mldsa87-p384"

/* Reuse some ECDSA internals */
extern struct sshkey_impl_funcs sshkey_ecdsa_funcs;

/* sshkey integration */

static void
ssh_mldsa87_p384_cleanup(struct sshkey *k)
{
	freezero(k->mldsa87_pk, MLDSA87_PUBLICKEYBYTES);
	freezero(k->mldsa87_sk, MLDSA87_SEEDBYTES);
	k->mldsa87_pk = NULL;
	k->mldsa87_sk = NULL;
	sshkey_ecdsa_funcs.cleanup(k);
}

static int
ssh_mldsa87_p384_equal(const struct sshkey *a, const struct sshkey *b)
{
	if (a->mldsa87_pk == NULL || b->mldsa87_pk == NULL)
		return 0;
	if (memcmp(a->mldsa87_pk, b->mldsa87_pk,
	    MLDSA87_PUBLICKEYBYTES) != 0)
		return 0;
	if (!sshkey_ecdsa_funcs.equal(a, b))
		return 0;
	return 1;
}

static int
ssh_mldsa87_p384_serialize_public(const struct sshkey *key, struct sshbuf *b,
    enum sshkey_serialize_rep opts)
{
	struct sshbuf *pkbuf = NULL;
	int r;

	if (key->mldsa87_pk == NULL || key->ecdsa_pk == NULL)
		return SSH_ERR_INVALID_ARGUMENT;
	if ((pkbuf = sshbuf_new()) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	if ((r = sshbuf_put(pkbuf, key->mldsa87_pk,
	    MLDSA87_PUBLICKEYBYTES)) != 0 ||
	    (r = sshbuf_put_ec_bytes(pkbuf, key->ecdsa_pk->key.q,
	    key->ecdsa_pk->key.qlen)) != 0 ||
	    (r = sshbuf_put_stringb(b, pkbuf)) != 0)
		goto out;
	r = 0;
 out:
	sshbuf_free(pkbuf);
	return r;
}

static int
ssh_mldsa87_p384_serialize_private(const struct sshkey *key, struct sshbuf *b,
    enum sshkey_serialize_rep opts)
{
	struct sshbuf *skbuf = NULL;
	int r;

	if (key->mldsa87_sk == NULL || key->ecdsa_sk == NULL)
		return SSH_ERR_INVALID_ARGUMENT;
	if (!sshkey_is_cert(key)) {
		if ((r = ssh_mldsa87_p384_serialize_public(key,
		    b, opts)) != 0)
			return r;
	}
	if ((skbuf = sshbuf_new()) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	if ((r = sshbuf_put(skbuf, key->mldsa87_sk,
	    MLDSA87_SEEDBYTES)) != 0 ||
	    (r = sshbuf_put_bignum2_bytes(skbuf, key->ecdsa_sk->key.x,
	    key->ecdsa_sk->key.xlen)) != 0 ||
	    (r = sshbuf_put_stringb(b, skbuf)) != 0)
		goto out;
	r = 0;
 out:
	sshbuf_free(skbuf);
	return r;
}

static int
ssh_mldsa87_p384_deserialize_public(const char *ktype, struct sshbuf *b,
    struct sshkey *key)
{
	struct sshbuf *pkbuf = NULL;
	u_char *mldsa_pk = NULL;
	struct sshkey_ecdsa_pk *ecdsa_pk = NULL;
	const u_char *ecdsa_q;
	size_t ecdsa_qlen;
	int r;

	if ((r = sshbuf_froms(b, &pkbuf)) != 0)
		return r;
	if (sshbuf_len(pkbuf) < MLDSA87_PUBLICKEYBYTES) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	if ((mldsa_pk = malloc(MLDSA87_PUBLICKEYBYTES)) == NULL ||
	    (ecdsa_pk = calloc(1, sizeof(*ecdsa_pk))) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	memcpy(mldsa_pk, sshbuf_ptr(pkbuf), MLDSA87_PUBLICKEYBYTES);
	if ((r = sshbuf_consume(pkbuf, MLDSA87_PUBLICKEYBYTES)) != 0 ||
	    (r = sshbuf_get_ec_bytes_direct(pkbuf, &ecdsa_q, &ecdsa_qlen)) != 0)
		goto out;
	if (sshbuf_len(pkbuf) != 0) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	if (ecdsa_qlen > sizeof(ecdsa_pk->data)) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	ecdsa_pk->key.curve = BR_EC_secp384r1;
	ecdsa_pk->key.q = ecdsa_pk->data;
	ecdsa_pk->key.qlen = ecdsa_qlen;
	memcpy(ecdsa_pk->key.q, ecdsa_q, ecdsa_qlen);
	if (sshkey_ec_validate_public(ecdsa_pk->key.curve, ecdsa_q,
	    ecdsa_qlen) != 0) {
		r = SSH_ERR_KEY_INVALID_EC_VALUE;
		goto out;
	}
	freezero(key->mldsa87_pk, MLDSA87_PUBLICKEYBYTES);
	key->mldsa87_pk = mldsa_pk;
	mldsa_pk = NULL;
	freezero(key->ecdsa_pk, sizeof(*key->ecdsa_pk));
	key->ecdsa_pk = ecdsa_pk;
	ecdsa_pk = NULL;
	/* success */
	r = 0;
 out:
	sshbuf_free(pkbuf);
	freezero(mldsa_pk, MLDSA87_PUBLICKEYBYTES);
	freezero(ecdsa_pk, sizeof(*ecdsa_pk));
	return r;
}

static int
ssh_mldsa87_p384_deserialize_private(const char *ktype, struct sshbuf *b,
    struct sshkey *key)
{
	struct sshbuf *skbuf = NULL;
	u_char *mldsa_sk = NULL;
	struct sshkey_ecdsa_sk *ecdsa_sk = NULL;
	const u_char *ecdsa_x;
	size_t ecdsa_xlen;
	int r;

	if (!sshkey_is_cert(key)) {
		if ((r = ssh_mldsa87_p384_deserialize_public(ktype,
		    b, key)) != 0)
			return r;
	}
	if ((r = sshbuf_froms(b, &skbuf)) != 0)
		goto out;
	if (sshbuf_len(skbuf) < MLDSA87_SEEDBYTES) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	if ((mldsa_sk = malloc(MLDSA87_SEEDBYTES)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	memcpy(mldsa_sk, sshbuf_ptr(skbuf), MLDSA87_SEEDBYTES);
	if ((r = sshbuf_consume(skbuf, MLDSA87_SEEDBYTES)) != 0 ||
	    (r = sshbuf_get_bignum2_bytes_direct(skbuf, &ecdsa_x,
	    &ecdsa_xlen)) != 0)
		goto out;
	if (sshbuf_len(skbuf) != 0) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	if ((ecdsa_sk = calloc(1, sizeof(*ecdsa_sk))) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if (ecdsa_xlen > sizeof(ecdsa_sk->data)) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	ecdsa_sk->key.curve = key->ecdsa_pk->key.curve;
	ecdsa_sk->key.x = ecdsa_sk->data;
	ecdsa_sk->key.xlen = ecdsa_xlen;
	memcpy(ecdsa_sk->key.x, ecdsa_x, ecdsa_xlen);
	if ((r = sshkey_ec_validate_private(ecdsa_sk->key.curve,
	    ecdsa_sk->key.x, ecdsa_sk->key.xlen)) != 0)
		goto out;
	freezero(key->mldsa87_sk, MLDSA87_SEEDBYTES);
	key->mldsa87_sk = mldsa_sk;
	mldsa_sk = NULL; /* transferred */
	key->ecdsa_sk = ecdsa_sk;
	ecdsa_sk = NULL; /* transferred */
	/* success */
	r = 0;
 out:
	sshbuf_free(skbuf);
	freezero(mldsa_sk, MLDSA87_SEEDBYTES);
	freezero(ecdsa_sk, sizeof(*ecdsa_sk));
	return r;
}

static int
ssh_mldsa87_p384_generate(struct sshkey *k, int bits)
{
	uint8_t mldsa_sk_expanded[MLDSA87_SECRETKEYBYTES];
	struct sshkey_ecdsa_pk *ecdsa_pk = NULL;
	struct sshkey_ecdsa_sk *ecdsa_sk = NULL;
	const br_prng_class *rng = &arc4random_prng;
	int r = SSH_ERR_INTERNAL_ERROR;

	ssh_mldsa87_p384_cleanup(k);
	if ((k->mldsa87_pk = malloc(MLDSA87_PUBLICKEYBYTES)) == NULL ||
	    (k->mldsa87_sk = malloc(MLDSA87_SEEDBYTES)) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	arc4random_buf(k->mldsa87_sk, MLDSA87_SEEDBYTES);
	if (crypto_sign_mldsa87_keypair_seeded(k->mldsa87_pk,
	    mldsa_sk_expanded, k->mldsa87_sk) != 0) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}

	if ((ecdsa_pk = calloc(1, sizeof(*ecdsa_pk))) == NULL ||
	    (ecdsa_sk = calloc(1, sizeof(*ecdsa_sk))) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if (br_ec_keygen(&rng, br_ec_get_default(), &ecdsa_sk->key,
	    ecdsa_sk->data, BR_EC_secp384r1) == 0 ||
	    br_ec_compute_pub(br_ec_get_default(), &ecdsa_pk->key,
	    ecdsa_pk->data, &ecdsa_sk->key) == 0) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}
	k->ecdsa_pk = ecdsa_pk;
	ecdsa_pk = NULL;
	k->ecdsa_sk = ecdsa_sk;
	ecdsa_sk = NULL;
	r = 0;
 out:
	explicit_bzero(mldsa_sk_expanded, sizeof(mldsa_sk_expanded));
	freezero(ecdsa_pk, sizeof(*ecdsa_pk));
	freezero(ecdsa_sk, sizeof(*ecdsa_sk));
	if (r != 0)
		ssh_mldsa87_p384_cleanup(k);
	return r;
}

static int
ssh_mldsa87_p384_copy_public(const struct sshkey *from, struct sshkey *to)
{
	struct sshkey_ecdsa_pk *ecdsa_pk = NULL;
	int r = SSH_ERR_INTERNAL_ERROR;

	if (from->mldsa87_pk == NULL || from->ecdsa_pk == NULL)
		return SSH_ERR_INVALID_ARGUMENT;

	ssh_mldsa87_p384_cleanup(to);
	if ((to->mldsa87_pk = malloc(MLDSA87_PUBLICKEYBYTES)) == NULL ||
	    (ecdsa_pk = malloc(sizeof(*ecdsa_pk))) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	memcpy(to->mldsa87_pk, from->mldsa87_pk, MLDSA87_PUBLICKEYBYTES);
	ecdsa_pk->key.curve = from->ecdsa_pk->key.curve;
	ecdsa_pk->key.q = ecdsa_pk->data;
	ecdsa_pk->key.qlen = from->ecdsa_pk->key.qlen;
	memcpy(ecdsa_pk->key.q, from->ecdsa_pk->key.q, from->ecdsa_pk->key.qlen);
	to->ecdsa_pk = ecdsa_pk;
	ecdsa_pk = NULL;
	r = 0;
 out:
	freezero(ecdsa_pk, sizeof(*ecdsa_pk));
	if (r != 0)
		ssh_mldsa87_p384_cleanup(to);
	return r;
}

static int
ssh_mldsa87_p384_sign(struct sshkey *key,
    u_char **sigp, size_t *lenp, const u_char *data, size_t datalen,
    const char *alg, const char *sk_provider, const char *sk_pin,
    u_int compat)
{
	uint8_t *m_prime = NULL;
	size_t m_prime_len = 0;
	uint8_t mldsa_sk[MLDSA87_SECRETKEYBYTES];
	uint8_t mldsa_pk_dummy[MLDSA87_PUBLICKEYBYTES];
	uint8_t mldsa_sig[MLDSA87_SIGBYTES];
	u_char digest[br_sha384_SIZE];
	u_char rawsig[96];
	size_t rslen;
	struct sshbuf *b = NULL, *csig = NULL;
	int r = SSH_ERR_INTERNAL_ERROR;

	if (lenp != NULL)
		*lenp = 0;
	if (sigp != NULL)
		*sigp = NULL;

	if (key == NULL ||
	    sshkey_type_plain(key->type) != KEY_MLDSA87_P384 ||
	    key->mldsa87_sk == NULL || key->ecdsa_sk == NULL)
		return SSH_ERR_INVALID_ARGUMENT;

	if ((r = ssh_mldsa_composite_m_prime(&m_prime, &m_prime_len,
	    COMPOSITE_LABEL, data, datalen, NULL, 0)) != 0)
		goto out;

	/* Expand ML-DSA-87 key from seed and sign */
	if (crypto_sign_mldsa87_keypair_seeded(mldsa_pk_dummy, mldsa_sk,
	    key->mldsa87_sk) != 0) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}
	if (crypto_sign_mldsa87(mldsa_sig, m_prime, m_prime_len,
	    (const uint8_t *)COMPOSITE_LABEL, sizeof(COMPOSITE_LABEL) - 1,
	    mldsa_sk) != 0) {
		r = SSH_ERR_CRYPTO_ERROR;
		goto out;
	}

	/* Sign with ECDSA-P384 (SHA-384) */
	if ((r = ssh_digest_memory(SSH_DIGEST_SHA384, m_prime, m_prime_len,
	    digest, sizeof(digest))) != 0)
		goto out;
	if ((rslen = br_ecdsa_sign_raw_get_default()(br_ec_get_default(),
	    &br_sha384_vtable, digest, &key->ecdsa_sk->key, rawsig)) == 0 ||
	    rslen % 2 != 0) {
		r = SSH_ERR_LIBCRYPTO_ERROR;
		goto out;
	}

	if ((csig = sshbuf_new()) == NULL || (b = sshbuf_new()) == NULL) {
		r = SSH_ERR_ALLOC_FAIL;
		goto out;
	}
	if ((r = sshbuf_put(csig, mldsa_sig, sizeof(mldsa_sig))) != 0 ||
	    (r = sshbuf_put_bignum2_bytes(csig, rawsig, rslen / 2)) != 0 ||
	    (r = sshbuf_put_bignum2_bytes(csig, rawsig + rslen / 2,
	    rslen / 2)) != 0)
		goto out;
	if ((r = sshbuf_put_cstring(b, SSH_MLDSA87_P384_ALG_NAME)) != 0 ||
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
	explicit_bzero(digest, sizeof(digest));
	explicit_bzero(rawsig, sizeof(rawsig));
	sshbuf_free(csig);
	sshbuf_free(b);
	return r;
}

static int
ssh_mldsa87_p384_verify(const struct sshkey *key,
    const u_char *sig, size_t siglen, const u_char *data, size_t dlen,
    const char *alg, u_int compat, struct sshkey_sig_details **detailsp)
{
	struct sshbuf *b = NULL, *sigbuf = NULL;
	char *ktype = NULL;
	const u_char *mldsa_sig;
	const u_char *sig_r, *sig_s;
	size_t sig_rlen, sig_slen;
	u_char rawsig[96];
	u_char digest[br_sha384_SIZE];
	size_t rslen;
	uint8_t *m_prime = NULL;
	size_t m_prime_len = 0;
	int r = SSH_ERR_INTERNAL_ERROR;

	if (key == NULL ||
	    sshkey_type_plain(key->type) != KEY_MLDSA87_P384 ||
	    key->mldsa87_pk == NULL || key->ecdsa_pk == NULL ||
	    sig == NULL || siglen == 0)
		return SSH_ERR_INVALID_ARGUMENT;

	if ((b = sshbuf_from(sig, siglen)) == NULL)
		return SSH_ERR_ALLOC_FAIL;
	if ((r = sshbuf_get_cstring(b, &ktype, NULL)) != 0 ||
	    (r = sshbuf_froms(b, &sigbuf)) != 0)
		goto out;
	if (strcmp(SSH_MLDSA87_P384_ALG_NAME, ktype) != 0) {
		r = SSH_ERR_KEY_TYPE_MISMATCH;
		goto out;
	}
	if (sshbuf_len(b) != 0) {
		r = SSH_ERR_UNEXPECTED_TRAILING_DATA;
		goto out;
	}

	if (sshbuf_len(sigbuf) < MLDSA87_SIGBYTES) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	mldsa_sig = sshbuf_ptr(sigbuf);
	if ((r = sshbuf_consume(sigbuf, MLDSA87_SIGBYTES)) != 0 ||
	    (r = sshbuf_get_bignum2_bytes_direct(sigbuf, &sig_r,
	    &sig_rlen)) != 0 ||
	    (r = sshbuf_get_bignum2_bytes_direct(sigbuf, &sig_s,
	    &sig_slen)) != 0)
		goto out;
	if (sig_rlen > sizeof(rawsig) / 2 || sig_slen > sizeof(rawsig) / 2) {
		r = SSH_ERR_INVALID_FORMAT;
		goto out;
	}
	if (sshbuf_len(sigbuf) != 0) {
		r = SSH_ERR_UNEXPECTED_TRAILING_DATA;
		goto out;
	}

	if ((r = ssh_mldsa_composite_m_prime(&m_prime, &m_prime_len,
	    COMPOSITE_LABEL, data, dlen, NULL, 0)) != 0)
		goto out;

	/* Verify ML-DSA-87 */
	if (crypto_sign_mldsa87_verify(mldsa_sig, m_prime, m_prime_len,
	    (const uint8_t *)COMPOSITE_LABEL, sizeof(COMPOSITE_LABEL) - 1,
	    key->mldsa87_pk) != 0) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}

	/* Verify ECDSA-P384 (SHA-384) */
	rslen = MAXIMUM(sig_rlen, sig_slen) * 2;
	memset(rawsig, 0, rslen / 2 - sig_rlen);
	memcpy(rawsig + (rslen / 2 - sig_rlen), sig_r, sig_rlen);
	memset(rawsig + rslen / 2, 0, rslen / 2 - sig_slen);
	memcpy(rawsig + (rslen - sig_slen), sig_s, sig_slen);
	if ((r = ssh_digest_memory(SSH_DIGEST_SHA384, m_prime, m_prime_len,
	    digest, sizeof(digest))) != 0)
		goto out;
	if (br_ecdsa_vrfy_raw_get_default()(br_ec_get_default(), digest,
	    sizeof(digest), &key->ecdsa_pk->key, rawsig, rslen) != 1) {
		r = SSH_ERR_SIGNATURE_INVALID;
		goto out;
	}

	r = 0;
 out:
	free(m_prime);
	explicit_bzero(digest, sizeof(digest));
	explicit_bzero(rawsig, sizeof(rawsig));
	sshbuf_free(sigbuf);
	sshbuf_free(b);
	free(ktype);
	return r;
}

const struct sshkey_impl_funcs sshkey_mldsa87_p384_funcs = {
	/* .size = */		NULL,
	/* .alloc = */		NULL,
	/* .cleanup = */	ssh_mldsa87_p384_cleanup,
	/* .equal = */		ssh_mldsa87_p384_equal,
	/* .ssh_serialize_public = */ ssh_mldsa87_p384_serialize_public,
	/* .ssh_deserialize_public = */ ssh_mldsa87_p384_deserialize_public,
	/* .ssh_serialize_private = */ ssh_mldsa87_p384_serialize_private,
	/* .ssh_deserialize_private = */ ssh_mldsa87_p384_deserialize_private,
	/* .generate = */	ssh_mldsa87_p384_generate,
	/* .copy_public = */	ssh_mldsa87_p384_copy_public,
	/* .sign = */		ssh_mldsa87_p384_sign,
	/* .verify = */		ssh_mldsa87_p384_verify,
};

const struct sshkey_impl sshkey_mldsa87_p384_impl = {
	/* .name = */		"ssh-mldsa87-p384",
	/* .shortname = */	"MLDSA87-P384",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_MLDSA87_P384,
	/* .nid = */		0,
	/* .cert = */		0,
	/* .sigonly = */	0,
	/* .keybits = */	640, /* size of the private key */
	/* .funcs = */		&sshkey_mldsa87_p384_funcs,
};

const struct sshkey_impl sshkey_mldsa87_p384_cert_impl = {
	/* .name = */		"ssh-mldsa87-p384-cert",
	/* .shortname = */	"MLDSA87-P384-CERT",
	/* .sigalg = */		NULL,
	/* .type = */		KEY_MLDSA87_P384_CERT,
	/* .nid = */		0,
	/* .cert = */		1,
	/* .sigonly = */	0,
	/* .keybits = */	640, /* size of the private key */
	/* .funcs = */		&sshkey_mldsa87_p384_funcs,
};

#endif /* WITH_BEARSSL */
