// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_efs_key_test.c - tests of the OpenSSL decryptor (spec 017 T005;
 * F-FEAT-043 to F-FEAT-045). Every key is invented here: an RSA-2048 key
 * and a self-signed certificate made by the test, written as a PFX with an
 * invented password. Built only with OpenSSL (REFS_HAVE_EFS).
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <openssl/evp.h>
#include <openssl/pkcs12.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>

#include <kunit/test.h>

#include "refs_efs_key.h"
#include "refs_le.h"
#include "refs_util.h"
#include "tests/refs_build.h"

#define PASSWORD	"invented-test-password"
#define KEYLEN		256	/* RSA-2048 */

/* Room for any TMPDIR (make test may run with a long one) */
#define FIXTURE_PATH	4096

struct fixture {
	EVP_PKEY *pkey;
	X509 *cert;
	u8 thumb[REFS_EFS_THUMB_LEN];
	char dir[FIXTURE_PATH];
	char pfx[FIXTURE_PATH + 16];
	char pass[FIXTURE_PATH + 16];
	char wrong[FIXTURE_PATH + 16];
};

static int write_file(const char *path, const void *p, size_t n)
{
	FILE *f = fopen(path, "wb");

	if (!f)
		return -1;
	if (fwrite(p, 1, n, f) != n) {
		fclose(f);
		return -1;
	}
	return fclose(f);
}

/* An invented key, its certificate and a PFX in a temporary directory */
static int fixture_make(struct fixture *fx)
{
	PKCS12 *p12 = NULL;
	X509_NAME *name;
	unsigned int n;
	BIO *bio;
	int ret = -1;

	memset(fx, 0, sizeof(*fx));
	if ((size_t)snprintf(fx->dir, sizeof(fx->dir), "%s/refs-efs-XXXXXX",
			     getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp") >=
	    sizeof(fx->dir) || !mkdtemp(fx->dir))
		return -1;
	snprintf(fx->pfx, sizeof(fx->pfx), "%s/key.pfx", fx->dir);
	snprintf(fx->pass, sizeof(fx->pass), "%s/pass", fx->dir);
	snprintf(fx->wrong, sizeof(fx->wrong), "%s/wrong", fx->dir);
	fx->pkey = EVP_RSA_gen(2048);
	fx->cert = X509_new();
	if (!fx->pkey || !fx->cert)
		goto out;
	ASN1_INTEGER_set(X509_get_serialNumber(fx->cert), 1);
	X509_gmtime_adj(X509_getm_notBefore(fx->cert), 0);
	X509_gmtime_adj(X509_getm_notAfter(fx->cert), 3600);
	X509_set_pubkey(fx->cert, fx->pkey);
	/*
	 * the name built on its own: OpenSSL 4 returns the certificate's
	 * subject name const, so it cannot be filled in place
	 */
	name = X509_NAME_new();
	if (!name || !X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC,
						 (const u8 *)"invented test user",
						 -1, -1, 0) ||
	    !X509_set_subject_name(fx->cert, name) ||
	    !X509_set_issuer_name(fx->cert, name)) {
		X509_NAME_free(name);
		goto out;
	}
	X509_NAME_free(name);
	if (!X509_sign(fx->cert, fx->pkey, EVP_sha256()) ||
	    !X509_digest(fx->cert, EVP_sha1(), fx->thumb, &n))
		goto out;
	p12 = PKCS12_create(PASSWORD, "test", fx->pkey, fx->cert, NULL, 0, 0,
			    0, 0, 0);
	bio = p12 ? BIO_new_file(fx->pfx, "wb") : NULL;
	if (!bio)
		goto out;
	ret = i2d_PKCS12_bio(bio, p12) ? 0 : -1;
	BIO_free(bio);
	if (!ret)
		ret = write_file(fx->pass, PASSWORD "\n", strlen(PASSWORD) + 1) |
		      write_file(fx->wrong, "not-it\n", 7);
out:
	PKCS12_free(p12);
	return ret;
}

static void fixture_free(struct fixture *fx)
{
	unlink(fx->pfx);
	unlink(fx->pass);
	unlink(fx->wrong);
	rmdir(fx->dir);
	EVP_PKEY_free(fx->pkey);
	X509_free(fx->cert);
}

/* The wrapped key of a file key block: RSA PKCS#1 v1.5, byte-reversed */
static int wrap_len(EVP_PKEY *pkey, const u8 *in, size_t inlen, u8 *out)
{
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pkey, NULL);
	size_t n = KEYLEN, i;
	u8 tmp[KEYLEN];
	int ret = -1;

	if (ctx && EVP_PKEY_encrypt_init(ctx) > 0 &&
	    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) > 0 &&
	    EVP_PKEY_encrypt(ctx, tmp, &n, in, inlen) > 0 &&
	    n == KEYLEN) {
		for (i = 0; i < n; i++)
			out[i] = tmp[n - 1 - i];
		ret = 0;
	}
	EVP_PKEY_CTX_free(ctx);
	return ret;
}

static int wrap(EVP_PKEY *pkey, const u8 *fek, u8 *out)
{
	return wrap_len(pkey, fek, REFS_EFS_FEK_LEN, out);
}

/* RFC 3394 AES key wrap of @len bytes under @kek (Windows' side) */
static int aes_wrap(const u8 *kek, const u8 *in, int len, u8 *out)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int n = 0, m = 0, ok;

	EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
	ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_wrap(), NULL, kek, NULL) &&
	     EVP_EncryptUpdate(ctx, out, &n, in, len) &&
	     EVP_EncryptFinal_ex(ctx, out + n, &m) && n + m == len + 8;
	EVP_CIPHER_CTX_free(ctx);
	return ok ? 0 : -1;
}

/* AES-256-CBC per unit with the IV from start values @iv0, @iv1 */
static int encrypt_units_from(const u8 *aes, u64 iv0, u64 iv1, u64 off,
			      u8 *buf, u32 len)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	u8 iv[16];
	u32 i;
	int n, ret = 0;

	for (i = 0; i < len && !ret; i += REFS_EFS_UNIT) {
		refs_efs_iv_from(iv0, iv1, off + i, iv);
		if (!EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, aes, iv) ||
		    !EVP_CIPHER_CTX_set_padding(ctx, 0) ||
		    !EVP_EncryptUpdate(ctx, buf + i, &n, buf + i, REFS_EFS_UNIT))
			ret = -1;
	}
	EVP_CIPHER_CTX_free(ctx);
	return ret;
}

static void fek_block(u8 *fek, u32 alg, const u8 *aes)
{
	memset(fek, 0, REFS_EFS_FEK_LEN);
	fek[0] = 32;
	fek[4] = 32;
	fek[8] = alg;
	fek[9] = alg >> 8;
	memcpy(fek + 16, aes, 32);
}

/* AES-256-CBC per unit with the IV of F-FEAT-045, as Windows writes it */
static int encrypt_units(const u8 *aes, u64 off, u8 *buf, u32 len)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	u8 iv[16];
	u32 i;
	int n, ret = 0;

	for (i = 0; i < len && !ret; i += REFS_EFS_UNIT) {
		refs_efs_iv(off + i, iv);
		if (!EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, aes, iv) ||
		    !EVP_CIPHER_CTX_set_padding(ctx, 0) ||
		    !EVP_EncryptUpdate(ctx, buf + i, &n, buf + i, REFS_EFS_UNIT))
			ret = -1;
	}
	EVP_CIPHER_CTX_free(ctx);
	return ret;
}

static void efs_key_iv(struct kunit *test)
{
	static const u8 iv0[16] = {
		0x12, 0x13, 0x16, 0xE9, 0x7B, 0x65, 0x16, 0x58,
		0x61, 0x89, 0x91, 0x44, 0xBE, 0xAD, 0x89, 0x19,
	};
	u8 iv[16];

	refs_efs_iv(0, iv);
	KUNIT_EXPECT_MEMEQ(test, iv, iv0, 16);
	refs_efs_iv(512, iv);
	KUNIT_EXPECT_EQ(test, refs_le64(iv), 0x5816657BE9161312ULL + 512);
	KUNIT_EXPECT_EQ(test, refs_le64(iv + 8), 0x1989ADBE44918961ULL + 512);
	/* the addition wraps modulo 2^64 */
	refs_efs_iv(0xFFFFFFFFFFFFFE00ULL, iv);
	KUNIT_EXPECT_EQ(test, refs_le64(iv), 0x5816657BE9161312ULL - 512);
}

static void efs_key_fek(struct kunit *test)
{
	u8 aes[32], fek[REFS_EFS_FEK_LEN];
	const u8 *k;

	memset(aes, 0x5A, sizeof(aes));
	fek_block(fek, 0x6610, aes);
	KUNIT_EXPECT_EQ(test, refs_efs_fek_parse(fek, sizeof(fek), &k), 0);
	KUNIT_EXPECT_PTR_EQ(test, k, (const u8 *)fek + 16);
	KUNIT_EXPECT_EQ(test, refs_efs_fek_parse(fek, sizeof(fek) - 1, &k),
			-REFS_EFSCORRUPTED);
	fek_block(fek, 0x6603, aes);	/* 3DES: not in the facts (Q-013) */
	KUNIT_EXPECT_EQ(test, refs_efs_fek_parse(fek, sizeof(fek), &k),
			-EOPNOTSUPP);
	fek_block(fek, 0x6610, aes);
	fek[0] = 16;
	KUNIT_EXPECT_EQ(test, refs_efs_fek_parse(fek, sizeof(fek), &k),
			-REFS_EFSCORRUPTED);
	fek_block(fek, 0x6610, aes);
	fek[12] = 1;
	KUNIT_EXPECT_EQ(test, refs_efs_fek_parse(fek, sizeof(fek), &k),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_NULL(test, k);
}

static void efs_key_load(struct kunit *test)
{
	struct refs_efs_pass pass = { .fd = -1 };
	struct refs_efs_key *key;
	struct fixture fx;
	char err[512];

	KUNIT_ASSERT_EQ(test, fixture_make(&fx), 0);
	pass.file = fx.pass;
	KUNIT_EXPECT_EQ(test, refs_efs_key_load(fx.pfx, &pass, &key, err,
						sizeof(err)), 0);
	refs_efs_key_free(key);
	/* a wrong password: refused, and the message holds no password */
	pass.file = fx.wrong;
	KUNIT_EXPECT_EQ(test, refs_efs_key_load(fx.pfx, &pass, &key, err,
						sizeof(err)), -EACCES);
	KUNIT_EXPECT_NULL(test, key);
	KUNIT_EXPECT_NULL(test, strstr(err, "not-it"));
	KUNIT_EXPECT_NULL(test, strstr(err, PASSWORD));
	/* not a PFX */
	pass.file = fx.pass;
	KUNIT_EXPECT_NE(test, refs_efs_key_load(fx.pass, &pass, &key, err,
						sizeof(err)), 0);
	fixture_free(&fx);
}

static void efs_key_decrypt(struct kunit *test)
{
	static const u32 sizes[] = { 0, 100, 511, 512, 513, 4097 };
	static u8 val[RB_EFS_VAL_LEN(KEYLEN)], plain[8192], buf[8192];
	struct refs_efs_pass pass = { .fd = -1 };
	u8 aes[32], fek[REFS_EFS_FEK_LEN], wrapped[KEYLEN];
	const struct refs_efs_ops *ops;
	struct refs_efs_key *key;
	struct refs_efs efs;
	struct fixture fx;
	void *fkey = NULL;
	char err[512];
	size_t i;

	KUNIT_ASSERT_EQ(test, fixture_make(&fx), 0);
	pass.file = fx.pass;
	KUNIT_ASSERT_EQ(test, refs_efs_key_load(fx.pfx, &pass, &key, err,
						sizeof(err)), 0);
	ops = refs_efs_key_ops(key);
	for (i = 0; i < sizeof(aes); i++)
		aes[i] = 0x30 + i;
	fek_block(fek, 0x6610, aes);
	KUNIT_ASSERT_EQ(test, wrap(fx.pkey, fek, wrapped), 0);
	rb_efs_value(val, fx.thumb, wrapped, KEYLEN);
	KUNIT_ASSERT_EQ(test, refs_efs_parse(val, sizeof(val), &efs), 0);
	KUNIT_ASSERT_EQ(test, ops->open(ops, &efs, &fkey), 0);

	/* sizes around the unit: whole units, zero-padded (F-FEAT-045) */
	for (i = 0; i < ARRAY_SIZE(sizes); i++) {
		u32 n = sizes[i], units = (n + 511) / 512 * 512;
		u32 k;

		memset(plain, 0, sizeof(plain));
		for (k = 0; k < n; k++)
			plain[k] = k * 7 + n;
		memcpy(buf, plain, units);
		KUNIT_ASSERT_EQ(test, encrypt_units(aes, 0, buf, units), 0);
		if (n)
			KUNIT_EXPECT_NE(test, memcmp(buf, plain, n), 0);
		KUNIT_EXPECT_EQ(test, ops->decrypt(ops, fkey, 0, buf, units), 0);
		KUNIT_EXPECT_MEMEQ(test, buf, plain, units);
	}
	/* a later offset uses its own IV */
	memcpy(buf, plain, 1024);
	KUNIT_ASSERT_EQ(test, encrypt_units(aes, 1 << 20, buf, 1024), 0);
	KUNIT_EXPECT_EQ(test, ops->decrypt(ops, fkey, 1 << 20, buf, 1024), 0);
	KUNIT_EXPECT_MEMEQ(test, buf, plain, 1024);
	/* only whole units */
	KUNIT_EXPECT_EQ(test, ops->decrypt(ops, fkey, 0, buf, 100), -EINVAL);
	KUNIT_EXPECT_EQ(test, ops->decrypt(ops, fkey, 100, buf, 512), -EINVAL);
	ops->close(ops, fkey);
	refs_efs_free(&efs);

	/* an entry for another certificate: no matching key */
	fx.thumb[0] ^= 1;
	rb_efs_value(val, fx.thumb, wrapped, KEYLEN);
	fx.thumb[0] ^= 1;
	KUNIT_ASSERT_EQ(test, refs_efs_parse(val, sizeof(val), &efs), 0);
	KUNIT_EXPECT_EQ(test, ops->open(ops, &efs, &fkey), -EACCES);
	KUNIT_EXPECT_NULL(test, fkey);
	refs_efs_free(&efs);

	/* the right thumbprint, a damaged wrapped key: damaged, no key */
	wrapped[10] ^= 0x40;
	rb_efs_value(val, fx.thumb, wrapped, KEYLEN);
	wrapped[10] ^= 0x40;
	KUNIT_ASSERT_EQ(test, refs_efs_parse(val, sizeof(val), &efs), 0);
	KUNIT_EXPECT_EQ(test, ops->open(ops, &efs, &fkey),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_NULL(test, fkey);
	refs_efs_free(&efs);

	/* not byte-reversed: refused as damaged */
	for (i = 0; i < KEYLEN / 2; i++) {
		u8 t = wrapped[i];

		wrapped[i] = wrapped[KEYLEN - 1 - i];
		wrapped[KEYLEN - 1 - i] = t;
	}
	rb_efs_value(val, fx.thumb, wrapped, KEYLEN);
	KUNIT_ASSERT_EQ(test, refs_efs_parse(val, sizeof(val), &efs), 0);
	KUNIT_EXPECT_EQ(test, ops->open(ops, &efs, &fkey),
			-REFS_EFSCORRUPTED);
	refs_efs_free(&efs);

	/* another algorithm in the file key block: not supported */
	fek_block(fek, 0x6603, aes);
	KUNIT_ASSERT_EQ(test, wrap(fx.pkey, fek, wrapped), 0);
	rb_efs_value(val, fx.thumb, wrapped, KEYLEN);
	KUNIT_ASSERT_EQ(test, refs_efs_parse(val, sizeof(val), &efs), 0);
	KUNIT_EXPECT_EQ(test, ops->open(ops, &efs, &fkey), -EOPNOTSUPP);
	refs_efs_free(&efs);

	refs_efs_key_free(key);
	fixture_free(&fx);
}

/*
 * A recovery agent (F-FEAT-066) and version 4 (F-FEAT-068), with keys made
 * here: our key only in the DRF list of a version 2 file, then as the RSA
 * recovery agent of a version 4 file whose user is an ECC key
 */
static void efs_key_drf_v4(struct kunit *test)
{
	static u8 val[RB_EFS_MAX], plain[2048], buf[2048];
	struct refs_efs_pass pass = { .fd = -1 };
	u8 aes[32], fek[REFS_EFS_FEK_LEN], wrapped[KEYLEN], other[20];
	u8 mk[32], kdbm[REFS_EFS_V4_MASTER_LEN], iv16[16];
	u8 wfek[REFS_EFS_V4_WFEK_LEN], wiv[REFS_EFS_V4_WIV_LEN];
	const u64 iv0 = 0x1122334455667788ULL, iv1 = 0x99AABBCCDDEEFF00ULL;
	const struct refs_efs_ops *ops;
	struct rb_efs_ent e[2];
	struct refs_efs_key *key;
	struct refs_efs efs;
	struct fixture fx;
	void *fkey = NULL;
	char err[512];
	u32 len, i;

	KUNIT_ASSERT_EQ(test, fixture_make(&fx), 0);
	pass.file = fx.pass;
	KUNIT_ASSERT_EQ(test, refs_efs_key_load(fx.pfx, &pass, &key, err,
						sizeof(err)), 0);
	ops = refs_efs_key_ops(key);
	memset(other, 0x77, sizeof(other));
	for (i = 0; i < sizeof(aes); i++)
		aes[i] = 0x60 + i;
	for (i = 0; i < sizeof(plain); i++)
		plain[i] = i * 3 + 1;

	/* version 2: a user we do not have, our key as the recovery agent */
	fek_block(fek, 0x6610, aes);
	KUNIT_ASSERT_EQ(test, wrap(fx.pkey, fek, wrapped), 0);
	e[0] = (struct rb_efs_ent){ other, wrapped, KEYLEN, 0, false };
	e[1] = (struct rb_efs_ent){ fx.thumb, wrapped, KEYLEN, 0, true };
	len = rb_efs_value_v2(val, e, 2);
	KUNIT_ASSERT_EQ(test, refs_efs_parse(val, len, &efs), 0);
	KUNIT_ASSERT_EQ(test, ops->open(ops, &efs, &fkey), 0);
	memcpy(buf, plain, sizeof(buf));
	KUNIT_ASSERT_EQ(test, encrypt_units_from(aes, 0x5816657BE9161312ULL,
						 0x1989ADBE44918961ULL, 0, buf,
						 sizeof(buf)), 0);
	KUNIT_EXPECT_EQ(test, ops->decrypt(ops, fkey, 0, buf, sizeof(buf)), 0);
	KUNIT_EXPECT_MEMEQ(test, buf, plain, sizeof(buf));
	ops->close(ops, fkey);
	refs_efs_free(&efs);

	/* version 4: the master key block, the wrapped file key and IV */
	for (i = 0; i < sizeof(mk); i++)
		mk[i] = 0xA0 + i;
	memset(kdbm, 0, sizeof(kdbm));
	kdbm[0] = 0x2C;
	kdbm[4] = 0x2C;
	memset(kdbm + 8, 0xFF, 4);
	memcpy(kdbm + 16, "KDBM", 4);
	kdbm[20] = 1;
	kdbm[24] = 32;
	memcpy(kdbm + 28, mk, 32);
	KUNIT_ASSERT_EQ(test, wrap_len(fx.pkey, kdbm, sizeof(kdbm), wrapped), 0);
	for (i = 0; i < 8; i++) {
		iv16[i] = iv0 >> (8 * i);
		iv16[8 + i] = iv1 >> (8 * i);
	}
	KUNIT_ASSERT_EQ(test, aes_wrap(mk, aes, 32, wfek), 0);
	KUNIT_ASSERT_EQ(test, aes_wrap(mk, iv16, 16, wiv), 0);
	e[0] = (struct rb_efs_ent){ other, wiv, 24, 1, false };	/* ECC user */
	e[1] = (struct rb_efs_ent){ fx.thumb, wrapped, KEYLEN, 2, true };
	len = rb_efs_value_v4(val, 0x6610, wfek, wiv, e, 2);
	KUNIT_ASSERT_EQ(test, refs_efs_parse(val, len, &efs), 0);
	KUNIT_ASSERT_EQ(test, ops->open(ops, &efs, &fkey), 0);
	memcpy(buf, plain, sizeof(buf));
	KUNIT_ASSERT_EQ(test, encrypt_units_from(aes, iv0, iv1, 4096, buf,
						 sizeof(buf)), 0);
	KUNIT_EXPECT_EQ(test, ops->decrypt(ops, fkey, 4096, buf, sizeof(buf)),
			0);
	KUNIT_EXPECT_MEMEQ(test, buf, plain, sizeof(buf));
	ops->close(ops, fkey);
	refs_efs_free(&efs);

	/* the same file when our key is only the ECC user: refused */
	e[0] = (struct rb_efs_ent){ fx.thumb, wiv, 24, 1, false };
	e[1] = (struct rb_efs_ent){ other, wrapped, KEYLEN, 2, true };
	len = rb_efs_value_v4(val, 0x6610, wfek, wiv, e, 2);
	KUNIT_ASSERT_EQ(test, refs_efs_parse(val, len, &efs), 0);
	KUNIT_EXPECT_EQ(test, ops->open(ops, &efs, &fkey), -EOPNOTSUPP);
	refs_efs_free(&efs);

	/* a damaged wrapped file key: the unwrap integrity check fails */
	wfek[5] ^= 1;
	e[0] = (struct rb_efs_ent){ fx.thumb, wrapped, KEYLEN, 2, false };
	len = rb_efs_value_v4(val, 0x6610, wfek, wiv, e, 1);
	KUNIT_ASSERT_EQ(test, refs_efs_parse(val, len, &efs), 0);
	KUNIT_EXPECT_EQ(test, ops->open(ops, &efs, &fkey), -REFS_EFSCORRUPTED);
	refs_efs_free(&efs);

	refs_efs_key_free(key);
	fixture_free(&fx);
}

static struct kunit_case refs_efs_key_test_cases[] = {
	KUNIT_CASE(efs_key_iv),
	KUNIT_CASE(efs_key_fek),
	KUNIT_CASE(efs_key_load),
	KUNIT_CASE(efs_key_decrypt),
	KUNIT_CASE(efs_key_drf_v4),
	{}
};

static struct kunit_suite refs_efs_key_test_suite = {
	.name = "refs_efs_key",
	.test_cases = refs_efs_key_test_cases,
};

kunit_test_suite(refs_efs_key_test_suite);
