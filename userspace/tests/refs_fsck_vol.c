// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_vol.c - complete fresh volumes with one thing damaged (see
 * refs_fsck_vol.h). 64 KiB clusters: there every global table is one page.
 * Userspace only; invented data.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "refs_ckpt.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_mkfs.h"
#include "refs_page.h"
#include "refs_ref.h"
#include "refs_user.h"
#include "tests/refs_build.h"
#include "tests/refs_fsck_vol.h"

#define CS	65536U

void fvol_reopen(struct kunit *test, struct refs_fvol *f)
{
	struct refs_open_opts oo = {};

	if (f->vol)
		refs_volume_close(f->vol);
	f->vol = NULL;
	KUNIT_ASSERT_EQ(test, refs_volume_open(f->dev, &oo, &f->vol), 0);
}

/* A fresh volume of version @ver, "3.4", "3.7" or "3.14" */
void fvol_make(struct kunit *test, struct refs_fvol *f, const char *ver)
{
	const char *const argv[] = {
		"mkfs.refs", "-V", ver, "-c", "65536", "--size", "2147483648",
		"--seed", "9", "--time", "133000000000000000", "-q",
		"--min-containers", "18", f->path, NULL
	};
	struct refs_mkfs_layout l;
	struct refs_mkfs_target t;
	struct refs_mkfs_opts o;
	struct refs_mkfs_in in;
	char err[512];
	int fd;

	memset(f, 0, sizeof(*f));
	snprintf(f->path, sizeof(f->path), "/tmp/fsck-vol-XXXXXX");
	fd = mkstemp(f->path);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	close(fd);
	unlink(f->path);
	refs_mkfs_testvals_enable();
	KUNIT_ASSERT_EQ(test, refs_mkfs_opts_parse(ARRAY_SIZE(argv) - 1,
						   (char *const *)argv, &o,
						   err, sizeof(err)), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_dev_check(&o, NULL, &t, err,
						  sizeof(err)), 0);
	in.minor = o.minor;
	in.target_bytes = t.bytes;
	in.cluster_size = o.cluster_size;
	in.sector_size = t.sector_size;
	in.min_containers = o.min_containers;
	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_compute(&in, &l), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_build(&o, &t, &l, err, sizeof(err)), 0);
	refs_mkfs_layout_free(&l);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(f->path, &f->dev), 0);
	fvol_reopen(test, f);
}

void fvol_free(struct refs_fvol *f)
{
	if (f->vol)
		refs_volume_close(f->vol);
	if (f->dev)
		refs_dev_put(f->dev);
	unlink(f->path);
}

/* The byte offset of global root @root's page */
static u64 root_off(struct kunit *test, struct refs_fvol *f, unsigned int root)
{
	u64 lcn = f->vol->ck.roots[root].lcn[0];

	if (!f->vol->ck.groots[root].real)
		KUNIT_ASSERT_EQ(test, refs_vlcn_to_lcn(&f->vol->cmap, lcn, &lcn),
				0);
	return lcn * CS;
}

/* The page of global root @root; freed with the test */
u8 *fvol_root(struct kunit *test, struct refs_fvol *f, unsigned int root)
{
	u8 *p = kunit_kzalloc(test, CS, GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, p);
	KUNIT_ASSERT_EQ(test, refs_dev_read(f->dev, root_off(test, f, root), p,
					    CS), 0);
	return p;
}

/*
 * Write the page back. With @seal its digest is put right in the
 * checkpoints that refer to it (both on a fresh volume, else the newest),
 * found there by the old one; without it the page is one with a bad
 * checksum.
 */
void fvol_put_root(struct kunit *test, struct refs_fvol *f, unsigned int root,
		   const u8 *page, bool seal)
{
	struct refs_pageref ref = f->vol->ck.roots[root];
	u8 was[8], now[8];
	u8 *ck, *p;
	int i, n = 0;

	KUNIT_ASSERT_EQ(test, refs_dev_write(f->dev, root_off(test, f, root),
					     page, CS), 0);
	if (!seal)
		return;
	refs_put_le64(was, ref.digest);
	KUNIT_ASSERT_EQ(test, refs_pageref_build(&ref, ref.csum_type, ref.lcn,
						 1, page, CS), 0);
	refs_put_le64(now, ref.digest);
	ck = kunit_kzalloc(test, CS, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, ck);
	for (i = 0; i < 2; i++) {
		u64 off = f->vol->sb.ckpt_lcn[i] * CS;

		KUNIT_ASSERT_EQ(test, refs_dev_read(f->dev, off, ck, CS), 0);
		p = memmem(ck, CS, was, ref.digest_len);
		if (!p)
			continue;
		n++;
		memcpy(p, now, ref.digest_len);
		rb_ckpt_fix_csum(ck, CS);
		KUNIT_ASSERT_EQ(test, refs_dev_write(f->dev, off, ck, CS), 0);
	}
	KUNIT_ASSERT_TRUE(test, n);
}

struct row_find {
	bool (*want)(const struct refs_row *row);
	const u8 *page;
	u8 *at;
	u32 len;
	u8 *edit;
};

static int row_find(void *ctx, const struct refs_row *row)
{
	struct row_find *w = ctx;
	const u8 *p;

	if (w->at || !w->want(row))
		return 0;
	p = memmem(w->page, CS, row->val, row->val_len);
	if (p) {
		w->at = w->edit + (p - w->page);
		w->len = row->val_len;
	}
	return 0;
}

/* The value, in @page, of the first row of root @root that @want takes */
u8 *fvol_row(struct kunit *test, struct refs_fvol *f, unsigned int root,
	     u8 *page, bool (*want)(const struct refs_row *row), u32 *len)
{
	struct row_find w = { .want = want, .page = page, .edit = page };
	const struct refs_global_root *g = &f->vol->ck.groots[root];
	struct refs_tree t = {
		.pc = &f->vol->pc,
		.cmap = g->real ? NULL : &f->vol->cmap,
		.root = &f->vol->ck.roots[root],
		.table_id = g->table_id,
	};

	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, row_find, &w, NULL), 0);
	KUNIT_ASSERT_NOT_NULL(test, w.at);
	*len = w.len;
	return w.at;
}

/* Open again and run the strict checker; refs_strict_free() */
void fvol_strict(struct kunit *test, struct refs_fvol *f,
		 struct refs_strict_report *r)
{
	fvol_reopen(test, f);
	KUNIT_ASSERT_EQ(test, refs_strict_run(f->vol, r), 0);
}
