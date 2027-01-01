// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_strict_old_test.c - the strict checker on ReFS 3.1, 3.2 and 3.3
 * (spec 049 T001 to T009, Story 2): the version table against FR-003, the
 * clean mkfs.refs test-build volumes of the three versions (spec 047), and
 * one planted fault per rule on copies of them, each found under its rule
 * with no other new finding. Userspace only; invented data; image files in
 * TMPDIR.
 *
 * A fault in a root page is planted with the page digest repaired in both
 * checkpoints (and both checkpoints sealed again), so that only the
 * planted value is wrong. Not planted here (each needs a page below a
 * record or a new object row, left to the lab sets): a record of another
 * version's schema, objects 0x30/0x40, S19's leaf page faults.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_cont.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_mkfs.h"
#include "refs_ref.h"
#include "refs_strict.h"
#include "refs_user.h"
#include "refs_vbr.h"
#include "refs_volume.h"

#define CONT	0x4000000ULL
#define MAXP	32

struct res {
	const char *check[MAXP];
	const char *fact[MAXP];
	int sev[MAXP];
	u32 n;
	u32 errors;
	u32 warnings;
};

/* Make a test-build volume of @ver at @cs with @n containers in TMPDIR */
static void mkvol(struct kunit *test, const char *ver, u32 cs, u32 n,
		  char *path, size_t plen)
{
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in;
	char err[512], c[16], z[32];
	const char *argv[16];
	const char *dir = getenv("TMPDIR");
	int fd, k = 0;

	snprintf(path, plen, "%s/strict-old-XXXXXX", dir ? dir : "/tmp");
	fd = mkstemp(path);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	close(fd);
	unlink(path);
	snprintf(c, sizeof(c), "%u", cs);
	snprintf(z, sizeof(z), "%llu", (unsigned long long)(n * CONT));
	argv[k++] = "mkfs.refs";
	argv[k++] = "-V";
	argv[k++] = ver;
	argv[k++] = "-c";
	argv[k++] = c;
	argv[k++] = "--size";
	argv[k++] = z;
	argv[k++] = "--seed";
	argv[k++] = "7";
	argv[k++] = "-q";
	argv[k++] = path;
	argv[k] = NULL;
	refs_mkfs_testvals_enable();
	KUNIT_ASSERT_EQ(test, refs_mkfs_opts_parse(k, (char *const *)argv, &o,
						   err, sizeof(err)), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_dev_check(&o, NULL, &t, err,
						  sizeof(err)), 0);
	in.minor = o.minor;
	in.target_bytes = t.bytes;
	in.cluster_size = o.cluster_size;
	in.sector_size = t.sector_size;
	in.min_containers = 0;
	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_compute(&in, &l), 0);
	if (refs_mkfs_build(&o, &t, &l, err, sizeof(err)))
		printf("        # mkfs %s: %s\n", ver, err);
	refs_mkfs_layout_free(&l);
}

static void run(struct kunit *test, const char *path, struct res *r)
{
	struct refs_strict_report sr = {};
	struct refs_volume *vol;
	struct refs_dev *d;
	u32 i, j;

	memset(r, 0, sizeof(*r));
	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &d), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(d, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_strict_run(vol, &sr), 0);
	r->errors = sr.errors;
	r->warnings = sr.warnings;
	for (i = 0; i < sr.n; i++) {
		if (sr.f[i].sev == REFS_STRICT_INFO)
			continue;
		for (j = 0; j < r->n; j++)
			if (!strcmp(r->check[j], sr.f[i].check) &&
			    !strcmp(r->fact[j], sr.f[i].fact))
				break;
		if (j == r->n && r->n < MAXP) {
			r->check[r->n] = sr.f[i].check;	/* static strings */
			r->fact[r->n] = sr.f[i].fact;
			r->sev[r->n] = sr.f[i].sev;
			r->n++;
		}
		if (sr.f[i].sev != REFS_STRICT_INFO)
			printf("        # %s %s %s\n", sr.f[i].check, sr.f[i].fact,
			       sr.f[i].text);
	}
	refs_strict_free(&sr);
	refs_volume_close(vol);
	refs_dev_put(d);
}

/* Exactly one new finding: @check/@fact at severity @sev (on a clean base) */
static void expect_only(struct kunit *test, const struct res *r,
			const char *check, const char *fact, int sev)
{
	KUNIT_EXPECT_EQ(test, r->n, 1);
	if (r->n != 1)
		return;
	KUNIT_EXPECT_TRUE(test, !strcmp(r->check[0], check));
	KUNIT_EXPECT_TRUE(test, !strcmp(r->fact[0], fact));
	KUNIT_EXPECT_EQ(test, r->sev[0], sev);
}

/* ---- raw edits ---- */

static void file_rw(struct kunit *test, const char *path, u64 off, void *buf,
		    size_t len, bool wr)
{
	int fd = open(path, O_RDWR);

	KUNIT_ASSERT_TRUE(test, fd >= 0);
	if (wr)
		KUNIT_EXPECT_EQ(test, pwrite(fd, buf, len, off), (ssize_t)len);
	else
		KUNIT_EXPECT_EQ(test, pread(fd, buf, len, off), (ssize_t)len);
	close(fd);
}

/* Set a VBR field (u32 at @off, or u64 with @wide) and its checksum */
static void vbr_put(struct kunit *test, const char *path, u32 off, u64 v,
		    bool wide)
{
	u8 s[512];

	file_rw(test, path, 0, s, sizeof(s), false);
	if (wide)
		refs_put_le64(s + off, v);
	else
		refs_put_le32(s + off, (u32)v);
	refs_put_le16(s + REFS_VBR_CSUM_OFF,
		      refs_vbr_checksum(s, refs_le16(s + REFS_VBR_LEN_OFF)));
	file_rw(test, path, 0, s, sizeof(s), true);
}

struct geo {
	u32 cs;
	u32 cpp;
	u64 ck[2];
	u32 ref_size;
};

static void geo_of(struct kunit *test, const char *path, struct geo *g)
{
	struct refs_volume *vol;
	struct refs_dev *d;

	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &d), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(d, NULL, &vol), 0);
	g->cs = vol->vbr.cluster_size;
	g->cpp = vol->vbr.clusters_per_page;
	g->ck[0] = vol->sb.ckpt_lcn[0];
	g->ck[1] = vol->sb.ckpt_lcn[1];
	g->ref_size = vol->ck.ref_size;
	refs_volume_close(vol);
	refs_dev_put(d);
}

/* Patch a u32 of both checkpoints, or replace @old by @new in them; reseal */
static void ckpt_edit(struct kunit *test, const char *path, u32 off, u32 v,
		      const u8 *old, const u8 *new, u32 len)
{
	struct geo g;
	u8 *c;
	int i, ret;

	geo_of(test, path, &g);
	c = malloc(g.cs);
	KUNIT_ASSERT_NOT_NULL(test, c);
	for (i = 0; i < 2; i++) {
		file_rw(test, path, g.ck[i] * g.cs, c, g.cs, false);
		if (old) {
			u8 *p = memmem(c, g.cs, old, len);

			KUNIT_ASSERT_NOT_NULL(test, p);
			memcpy(p, new, len);
		} else {
			refs_put_le32(c + off, v);
		}
		ret = refs_self_csum_seal(c, g.cs,
					  refs_le32(c + REFS_CKPT_SELF_REF_OFF),
					  refs_le32(c + REFS_CKPT_REF_SIZE_OFF),
					  g.ck[i],
					  (u8)refs_wr_self_csum_type(g.cs));
		KUNIT_ASSERT_EQ(test, ret, 0);
		file_rw(test, path, g.ck[i] * g.cs, c, g.cs, true);
	}
	free(c);
}

typedef void (*edit_fn)(struct kunit *test, u8 *page, u32 size, void *ctx);

/* Edit the root page of global root @idx; repair its digest in the checkpoints */
static void root_edit(struct kunit *test, const char *path, int idx,
		      edit_fn fn, void *ctx)
{
	struct refs_pageref ref, nref;
	struct refs_volume *vol;
	struct refs_dev *d;
	u64 real[REFS_REF_LCNS];
	u8 ob[0x68], nb[0x68], *pg;
	u32 cs, cpp, rs, i;
	bool r;

	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &d), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(d, NULL, &vol), 0);
	ref = vol->ck.roots[idx];
	r = vol->ck.groots[idx].real;
	cs = vol->vbr.cluster_size;
	cpp = vol->vbr.clusters_per_page;
	rs = vol->ck.ref_size;
	for (i = 0; i < cpp; i++) {
		u64 cnt;
		u32 ci;

		real[i] = ref.lcn[i];
		if (!r)
			KUNIT_ASSERT_EQ(test, refs_vlcn_map(&vol->cmap, ref.lcn[i],
							    1, &real[i], &cnt,
							    &ci), 0);
	}
	refs_volume_close(vol);
	refs_dev_put(d);
	pg = malloc(cs * cpp);
	KUNIT_ASSERT_NOT_NULL(test, pg);
	for (i = 0; i < cpp; i++)
		file_rw(test, path, real[i] * cs, pg + i * cs, cs, false);
	fn(test, pg, cs * cpp, ctx);
	for (i = 0; i < cpp; i++)
		file_rw(test, path, real[i] * cs, pg + i * cs, cs, true);
	KUNIT_ASSERT_EQ(test, refs_pageref_build(&nref, ref.csum_type, ref.lcn,
						 cpp, pg, cs * cpp), 0);
	KUNIT_ASSERT_EQ(test, refs_pageref_put(ob, rs, &ref), 0);
	KUNIT_ASSERT_EQ(test, refs_pageref_put(nb, rs, &nref), 0);
	ckpt_edit(test, path, 0, 0, ob, nb, rs);
	free(pg);
}

/* The value of the row whose key (16 bytes) is @key: the last occurrence */
static u8 *row_val(struct kunit *test, u8 *page, u32 size, const u8 *key)
{
	u8 *p = NULL, *q = page;

	while ((q = memmem(q, size - (q - page), key, 16)) != NULL) {
		p = q;
		q++;
	}
	KUNIT_ASSERT_NOT_NULL(test, p);
	return p;
}

/* ---- the edits ---- */

static void ed_root11_count(struct kunit *test, u8 *pg, u32 size, void *ctx)
{
	u8 *ir = pg + REFS_HDR_SIZE;

	refs_put_le64(ir + REFS_IROOT_ROW_COUNT_OFF,
		      refs_le64(ir + REFS_IROOT_ROW_COUNT_OFF) + 1);
}

/* table 0x21's area +@off (u64) += *(u64 *)ctx */
static void ed_sum21(struct kunit *test, u8 *pg, u32 size, void *ctx)
{
	const u64 *a = ctx;
	u8 *w = pg + REFS_HDR_SIZE + REFS_IROOT_MIN_FIXED + a[0];

	refs_put_le64(w, refs_le64(w) + a[1]);
}

static void ed_cont_flags(struct kunit *test, u8 *pg, u32 size, void *ctx)
{
	refs_put_le64(pg + REFS_HDR_SIZE + REFS_IROOT_MIN_FIXED + 0x28, 0x5);
}

/* container ID 2 (the first container): +0x20 one higher */
static void ed_cont_alloc(struct kunit *test, u8 *pg, u32 size, void *ctx)
{
	u8 key[16] = { 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0 };
	u8 *v = row_val(test, pg, size, key);

	refs_put_le64(v + 0x20, refs_le64(v + 0x20) + 1);
}

/* container ID 2 (the first container): +0x28 one higher */
static void ed_cont_28(struct kunit *test, u8 *pg, u32 size, void *ctx)
{
	u8 key[16] = { 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0 };
	u8 *v = row_val(test, pg, size, key);

	refs_put_le64(v + 0x28, refs_le64(v + 0x28) + 1);
}

/* container ID 2 (the first container): +0x28 one above +0x20 */
static void ed_cont_28_over(struct kunit *test, u8 *pg, u32 size, void *ctx)
{
	u8 key[16] = { 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0 };
	u8 *v = row_val(test, pg, size, key);

	refs_put_le64(v + 0x28, refs_le64(v + 0x20) + 1);
}

/* table 0x21's row at cluster 0: free count one lower */
static void ed_row_free(struct kunit *test, u8 *pg, u32 size, void *ctx)
{
	u8 key[16] = {};
	u8 *v;

	refs_put_le64(key + 8, *(const u64 *)ctx);
	v = row_val(test, pg, size, key);
	refs_put_le16(v + 0x10, refs_le16(v + 0x10) - 1);
}

/* table 0x20's first row: one padding bit set after the length */
static void ed_row_pad(struct kunit *test, u8 *pg, u32 size, void *ctx)
{
	const u64 *k = ctx;
	u8 key[16];
	u8 *v;

	refs_put_le64(key, k[0]);
	refs_put_le64(key + 8, k[1]);
	v = row_val(test, pg, size, key);
	v[0x18 + k[1] / 8] |= 1 << (k[1] % 8);
}

/* table 0x21's row (start, length): flags 0x6 (reserved, no bitmap, all free) */
static void ed_row_resv6(struct kunit *test, u8 *pg, u32 size, void *ctx)
{
	const u64 *k = ctx;
	u8 key[16];
	u8 *v;

	refs_put_le64(key, k[0]);
	refs_put_le64(key + 8, k[1]);
	v = row_val(test, pg, size, key);
	refs_put_le16(v + 0x10, k[1]);
	refs_put_le16(v + 0x12, 0x6);
	refs_put_le16(v + 0x14, 0);
}

/* the first schema row of root 3 only: a changed zero word */
static void ed_schema(struct kunit *test, u8 *pg, u32 size, void *ctx)
{
	static const u8 head[8] = { 0x50, 0, 0, 0, 0x18, 0, 0, 0 };
	u8 *v = memmem(pg + REFS_HDR_SIZE, size - REFS_HDR_SIZE, head, 8);

	KUNIT_ASSERT_NOT_NULL(test, v);
	v[0x08] ^= 1;
}

/* ---- the cases ---- */

/* T001: the table against FR-003 */
static void ver_table(struct kunit *test)
{
	const struct refs_strict_ver *v1 = refs_strict_ver_get(1);
	const struct refs_strict_ver *v2 = refs_strict_ver_get(2);
	const struct refs_strict_ver *v3 = refs_strict_ver_get(3);

	KUNIT_ASSERT_TRUE(test, v1 && v2 && v3);
	KUNIT_EXPECT_NULL(test, refs_strict_ver_get(4));
	KUNIT_EXPECT_EQ(test, v1->vbr_flags, 0x0A);
	KUNIT_EXPECT_EQ(test, v2->vbr_flags, 0x0A);
	KUNIT_EXPECT_EQ(test, v3->vbr_flags, 0x06);
	KUNIT_EXPECT_EQ(test, v1->vbr_cont, 0);
	KUNIT_EXPECT_EQ(test, v3->vbr_cont, 0x4000000);
	KUNIT_EXPECT_EQ(test, v1->ck_flags, 0);
	KUNIT_EXPECT_EQ(test, v2->ck_flags, 2);
	KUNIT_EXPECT_EQ(test, v3->ck_flags, 2);
	KUNIT_EXPECT_EQ(test, v1->nschemas, 24);
	KUNIT_EXPECT_EQ(test, v2->nschemas, 24);
	KUNIT_EXPECT_EQ(test, v3->nschemas, 27);
	KUNIT_EXPECT_EQ(test, v1->file_schema, 0x110);
	KUNIT_EXPECT_EQ(test, v2->dir_schema, 0x170);
	KUNIT_EXPECT_EQ(test, v3->file_schema, 0x180);
	KUNIT_EXPECT_EQ(test, v3->stream_schema, 0x1A0);
	KUNIT_EXPECT_EQ(test, v1->sum_word, 0);
	KUNIT_EXPECT_EQ(test, v3->sum_word, 1);
	KUNIT_EXPECT_TRUE(test, v1->root11_upper);
	KUNIT_EXPECT_FALSE(test, v2->root11_upper);
	KUNIT_EXPECT_TRUE(test, v1->leaf_pages && v2->leaf_pages);
	KUNIT_EXPECT_FALSE(test, v3->leaf_pages);
	KUNIT_EXPECT_TRUE(test, v3->newer_objs);
	KUNIT_EXPECT_FALSE(test, v1->newer_objs);
	KUNIT_EXPECT_EQ(test, v3->cont_flags, 7);
	KUNIT_EXPECT_FALSE(test, v1->live28);
}

/* T002 and Story 3: every version and cluster size made by mkfs is clean */
static void clean_volumes(struct kunit *test)
{
	static const char *const vers[] = { "3.1", "3.2", "3.3" };
	char path[256];
	struct res r;
	u32 v, cs;

	for (v = 0; v < 3; v++)
		for (cs = 4096; cs <= 65536; cs *= 16) {
			mkvol(test, vers[v], cs, 31, path, sizeof(path));
			run(test, path, &r);
			KUNIT_EXPECT_EQ(test, r.errors, 0);
			KUNIT_EXPECT_EQ(test, r.warnings, 0);
			unlink(path);
		}
}

/* T003: S18, the VBR and checkpoint form */
static void s18_vbr_ckpt(struct kunit *test)
{
	char path[256];
	struct res r;

	mkvol(test, "3.1", 4096, 31, path, sizeof(path));
	vbr_put(test, path, REFS_VBR_FLAGS_OFF, 0x06, false);
	run(test, path, &r);
	expect_only(test, &r, "S18", "F-V32-003", REFS_STRICT_ERR);
	unlink(path);

	mkvol(test, "3.2", 4096, 31, path, sizeof(path));
	vbr_put(test, path, REFS_VBR_CONT_SIZE_OFF, CONT, true);
	run(test, path, &r);
	expect_only(test, &r, "S18", "F-V31-004", REFS_STRICT_ERR);
	unlink(path);

	mkvol(test, "3.1", 4096, 31, path, sizeof(path));
	ckpt_edit(test, path, REFS_CKPT_FLAGS_OFF, 0x2, NULL, NULL, 0);
	run(test, path, &r);
	expect_only(test, &r, "S18", "F-V31-009", REFS_STRICT_ERR);
	unlink(path);
}

/* T003: S18, root 11's row count, the schema table copies */
static void s18_tables(struct kunit *test)
{
	char path[256];
	struct res r;

	mkvol(test, "3.2", 4096, 31, path, sizeof(path));
	root_edit(test, path, REFS_ROOT_INTEGRITY, ed_root11_count, NULL);
	run(test, path, &r);
	expect_only(test, &r, "S18", "F-V32-006", REFS_STRICT_ERR);
	unlink(path);

	/* 3.1: a count above the rows is accepted (F-V31-014) */
	mkvol(test, "3.1", 4096, 31, path, sizeof(path));
	root_edit(test, path, REFS_ROOT_INTEGRITY, ed_root11_count, NULL);
	run(test, path, &r);
	KUNIT_EXPECT_EQ(test, r.n, 0);
	unlink(path);

	mkvol(test, "3.3", 4096, 31, path, sizeof(path));
	root_edit(test, path, REFS_ROOT_SCHEMA, ed_schema, NULL);
	run(test, path, &r);
	expect_only(test, &r, "S18", "F-WR-127", REFS_STRICT_ERR);
	unlink(path);
}

/* T003: S18, table 0x21's summary words (a warning) */
static void s18_summary(struct kunit *test)
{
	u64 p31[2] = { 0x40, 0x4000 }, z33[2] = { 0x38 + 8, 0x4000 };
	char path[256];
	struct res r;

	mkvol(test, "3.1", 4096, 31, path, sizeof(path));
	root_edit(test, path, REFS_ROOT_ALLOC_MEDIUM, ed_sum21, p31);
	run(test, path, &r);
	expect_only(test, &r, "S18", "F-WR-103", REFS_STRICT_WARN);
	unlink(path);

	mkvol(test, "3.3", 4096, 31, path, sizeof(path));
	root_edit(test, path, REFS_ROOT_ALLOC_MEDIUM, ed_sum21, z33);
	run(test, path, &r);
	expect_only(test, &r, "S18", "F-WR-103", REFS_STRICT_WARN);
	unlink(path);
}

/* T005, T006, T007: S6, S9 and S16 on the three versions */
static void s6_s9_s16(struct kunit *test)
{
	static const char *const vers[] = { "3.1", "3.2", "3.3" };
	u64 len0 = 0x4000;
	char path[256];
	struct res r;
	u32 v;

	for (v = 0; v < 3; v++) {
		mkvol(test, vers[v], 4096, 31, path, sizeof(path));
		root_edit(test, path, REFS_ROOT_CONTAINER, ed_cont_alloc, NULL);
		root_edit(test, path, REFS_ROOT_CONTAINER2, ed_cont_alloc, NULL);
		run(test, path, &r);
		expect_only(test, &r, "S9", "F-WR-130", REFS_STRICT_ERR);
		unlink(path);

		/* +0x28: live on 3.2 and 3.3 (C-6 = M-9), fixed on 3.1 */
		mkvol(test, vers[v], 4096, 31, path, sizeof(path));
		root_edit(test, path, REFS_ROOT_CONTAINER, ed_cont_28, NULL);
		root_edit(test, path, REFS_ROOT_CONTAINER2, ed_cont_28, NULL);
		run(test, path, &r);
		expect_only(test, &r, "S9", "F-WR-130", REFS_STRICT_ERR);
		unlink(path);

		mkvol(test, vers[v], 4096, 31, path, sizeof(path));
		root_edit(test, path, REFS_ROOT_ALLOC_MEDIUM, ed_row_free,
			  &len0);
		run(test, path, &r);
		expect_only(test, &r, "S6", "F-WR-016", REFS_STRICT_ERR);
		unlink(path);
	}
	/* 3.3: the root data block's flags word (C-2) */
	mkvol(test, "3.3", 4096, 31, path, sizeof(path));
	root_edit(test, path, REFS_ROOT_CONTAINER, ed_cont_flags, NULL);
	root_edit(test, path, REFS_ROOT_CONTAINER2, ed_cont_flags, NULL);
	run(test, path, &r);
	expect_only(test, &r, "S16", "F-WR-130", REFS_STRICT_WARN);
	unlink(path);
}

/* T005: a padding bit of table 0x20's row (C-4: a warning) */
static void s6_padding(struct kunit *test)
{
	/* 3.1 at 2 GiB, 4 KiB: table 0x20's row (0x2868, 0xA2C) (F-WR-103) */
	u64 k[2] = { 0x2868, 0xA2C };
	char path[256];
	struct res r;

	mkvol(test, "3.1", 4096, 31, path, sizeof(path));
	root_edit(test, path, REFS_ROOT_ALLOC_CONTAINER, ed_row_pad, k);
	run(test, path, &r);
	expect_only(test, &r, "S6", "F-WR-130", REFS_STRICT_WARN);
	unlink(path);
}

/* A flags 0x6 row on 3.4 (Server 2019 from 3.3, F-WR-126), not on 3.7 */
static void s6_resv6_34(struct kunit *test)
{
	u64 k[2] = { 0x8000, 0x4000 };
	char path[256];
	struct res r;

	mkvol(test, "3.4", 4096, 31, path, sizeof(path));
	root_edit(test, path, REFS_ROOT_ALLOC_MEDIUM, ed_row_resv6, k);
	run(test, path, &r);
	KUNIT_EXPECT_EQ(test, r.errors, 0);
	KUNIT_EXPECT_EQ(test, r.warnings, 0);
	unlink(path);

	mkvol(test, "3.7", 4096, 31, path, sizeof(path));
	root_edit(test, path, REFS_ROOT_ALLOC_MEDIUM, ed_row_resv6, k);
	run(test, path, &r);
	/* the row's clusters are used on 3.7, so S7 and S8 follow the S6 */
	KUNIT_ASSERT_TRUE(test, r.n >= 1);
	KUNIT_EXPECT_TRUE(test, !strcmp(r.check[0], "S6"));
	KUNIT_EXPECT_TRUE(test, !strcmp(r.fact[0], "F-WR-016"));
	KUNIT_EXPECT_EQ(test, r.sev[0], REFS_STRICT_WARN);
	unlink(path);
}

/* A sparse copy of a lab volume in TMPDIR */
static void lab_copy(struct kunit *test, const char *name, char *path,
		     size_t plen)
{
	const char *dir = getenv("TMPDIR");
	off_t at = 0, end, size;
	static u8 buf[65536];
	char src[512];
	int in, out;

	snprintf(src, sizeof(src), "%s/%s", getenv("REFS_FSCK_DIR"), name);
	snprintf(path, plen, "%s/strict-old-XXXXXX", dir ? dir : "/tmp");
	in = open(src, O_RDONLY);
	KUNIT_ASSERT_TRUE(test, in >= 0);
	out = mkstemp(path);
	KUNIT_ASSERT_TRUE(test, out >= 0);
	size = lseek(in, 0, SEEK_END);
	KUNIT_ASSERT_EQ(test, ftruncate(out, size), 0);
	while ((at = lseek(in, at, SEEK_DATA)) >= 0) {
		end = lseek(in, at, SEEK_HOLE);
		while (at < end) {
			size_t len = end - at < (off_t)sizeof(buf) ?
				     (size_t)(end - at) : sizeof(buf);
			ssize_t n = pread(in, buf, len, at);

			KUNIT_ASSERT_TRUE(test, n > 0);
			KUNIT_ASSERT_EQ(test, pwrite(out, buf, n, at), n);
			at += n;
		}
	}
	close(in);
	close(out);
}

/*
 * S9 on 3.4 volumes upgraded by Windows (F-WR-078): one from 3.2 follows the
 * rule for +0x28 to the cluster, one from 3.1 only stays within +0x20
 */
static void s9_upgraded(struct kunit *test)
{
	static const struct {
		const char *name;
		bool exact;
	} v[] = {
		{ "upgrade31/exp050_after.raw", false },
		{ "upgrade32/exp126_after.raw", true },
	};
	char path[256];
	struct res r;
	u32 i;

	if (!getenv("REFS_FSCK_DIR"))
		kunit_skip(test, "REFS_FSCK_DIR not set");
	for (i = 0; i < ARRAY_SIZE(v); i++) {
		lab_copy(test, v[i].name, path, sizeof(path));
		run(test, path, &r);
		KUNIT_EXPECT_EQ(test, r.n, 0);

		root_edit(test, path, REFS_ROOT_CONTAINER, ed_cont_28, NULL);
		root_edit(test, path, REFS_ROOT_CONTAINER2, ed_cont_28, NULL);
		run(test, path, &r);
		if (v[i].exact)
			expect_only(test, &r, "S9", "F-WR-078",
				    REFS_STRICT_ERR);
		else
			KUNIT_EXPECT_EQ(test, r.n, 0);

		root_edit(test, path, REFS_ROOT_CONTAINER, ed_cont_28_over,
			  NULL);
		root_edit(test, path, REFS_ROOT_CONTAINER2, ed_cont_28_over,
			  NULL);
		run(test, path, &r);
		expect_only(test, &r, "S9", "F-WR-078", REFS_STRICT_ERR);
		unlink(path);
	}
}

static struct kunit_case refs_strict_old_test_cases[] = {
	KUNIT_CASE(ver_table),
	KUNIT_CASE(clean_volumes),
	KUNIT_CASE(s18_vbr_ckpt),
	KUNIT_CASE(s18_tables),
	KUNIT_CASE(s18_summary),
	KUNIT_CASE(s6_s9_s16),
	KUNIT_CASE(s6_padding),
	KUNIT_CASE(s6_resv6_34),
	KUNIT_CASE(s9_upgraded),
	{}
};

static struct kunit_suite refs_strict_old_test_suite = {
	.name = "refs_strict_old",
	.test_cases = refs_strict_old_test_cases,
};

kunit_test_suite(refs_strict_old_test_suite);
