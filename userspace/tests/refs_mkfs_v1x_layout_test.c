// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_v1x_layout_test.c - where mkfs.refs puts everything on ReFS 1.1
 * and 1.2 (spec 059 T002). The expected numbers are those of formats by
 * Windows Server 2012 and 2012 R2 (F-WR-088, F-V1X-059, F-V1X-068). With
 * REFS_FMT1X_DIR (a folder of EXP-NNN/step00.raw) the tables are compared
 * with the formats themselves, bit for bit.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_le.h"
#include "refs_mkfs_v1x.h"
#include "refs_obj.h"
#include "refs_upcase.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wver.h"

static int make(struct refs_mkfs_v1x_layout *l, u32 vkey, u64 bytes, u32 sector,
		enum refs_mkfs_why *why)
{
	const struct refs_mkfs_in in = {
		.minor = vkey, .target_bytes = bytes, .cluster_size = 65536,
		.sector_size = sector,
	};

	return refs_mkfs_v1x_layout(&in, l, why);
}

static u64 set_bits(const struct refs_w1x_atab *t)
{
	u64 n = 0;
	u32 i;

	for (i = 0; i < t->n; i++)
		n += t->rows[i].bits - t->rows[i].clear;
	return n;
}

/* F-WR-088: checkpoints, reserve and marked clusters at every size seen */
static void v1x_numbers(struct kunit *test)
{
	static const struct {
		u64 n, ck0, ck1, reserve;
		u32 rows_0e;
		u32 used;	/* set bits of table 0x0D, 0 where not stated */
	} c[] = {
		{ 32768, 0x167, 0xF7C, 44, 1, 0 },
		{ 45056, 0x1E2, 0x153E, 60, 1, 0 },
		{ 61440, 0x286, 0x1CEC, 76, 1, 0 },
		{ 126976, 0x515, 0x3BA5, 140, 1, 0 },
		{ 651264, 0x1990, 0x13167, 664, 1, 0 },
		{ 2609152, 0x660B, 0x4C72A, 2624, 3, 679 },
		{ 6541312, 0xFFA5, 0xBFA5D, 6556, 7, 1662 },
		{ 67096576, 0xA3D15, 0x7ADBA5, 67108, 64, 16800 },
		{ 251645952, 0x26660B, 0x1CCC72A, 251660, 240, 62938 },
	};
	unsigned int i, v;

	for (i = 0; i < ARRAY_SIZE(c); i++)
		for (v = REFS_WVER_11; v <= REFS_WVER_12; v++) {
			struct refs_mkfs_v1x_layout l;
			enum refs_mkfs_why why;

			/* 5 MiB more: the volume is whole 64 MiB */
			KUNIT_ASSERT_EQ(test, make(&l, v, c[i].n * 16384 +
						   (5 << 20), 512, &why), 0);
			KUNIT_EXPECT_EQ(test, l.nblocks, c[i].n);
			KUNIT_EXPECT_EQ(test, l.sb[1], c[i].n - 3);
			KUNIT_EXPECT_EQ(test, l.sb[2], c[i].n - 2);
			KUNIT_EXPECT_EQ(test, l.ck[0], c[i].ck0);
			KUNIT_EXPECT_EQ(test, l.ck[1], c[i].ck1);
			KUNIT_EXPECT_EQ(test, l.nreserve, c[i].reserve);
			KUNIT_EXPECT_EQ(test, l.al.tab[REFS_W1X_0E].n,
					c[i].rows_0e);
			if (c[i].used)
				KUNIT_EXPECT_EQ(test,
						set_bits(&l.al.tab[REFS_W1X_0D]),
						c[i].used);
			/* F-V1X-025: the volume's end on 1.2, the target's on 1.1 */
			KUNIT_EXPECT_EQ(test, l.backup_sector,
					(c[i].n * 16384 + (v == REFS_WVER_11 ?
					 5 << 20 : 0)) / 512 - 1);
			refs_mkfs_v1x_layout_free(&l);
		}
}

static void v1x_refusals(struct kunit *test)
{
	struct refs_mkfs_v1x_layout l;
	enum refs_mkfs_why why;

	KUNIT_EXPECT_EQ(test, make(&l, REFS_WVER_12, (512ULL << 20) - 1, 512,
				   &why), -ERANGE);
	KUNIT_EXPECT_EQ(test, why, REFS_MKFS_WHY_MIN);
	KUNIT_EXPECT_EQ(test, make(&l, 4, 1ULL << 30, 512, &why), -ENOTSUP);
	KUNIT_EXPECT_EQ(test, why, REFS_MKFS_WHY_VERSION);
	KUNIT_EXPECT_EQ(test, make(&l, REFS_WVER_12, 1ULL << 30, 1024, &why),
			-ENOTSUP);
	KUNIT_EXPECT_EQ(test, why, REFS_MKFS_WHY_SECTOR);
	/* what two levels of table 0x0E or 0x0C do not hold any more */
	KUNIT_EXPECT_EQ(test, make(&l, REFS_WVER_12, 1ULL << 50, 512, &why),
			-ENOTSUP);
	KUNIT_EXPECT_EQ(test, why, REFS_MKFS_WHY_MAX_1X);
	refs_mkfs_v1x_layout_free(&l);
	KUNIT_EXPECT_EQ(test, make(&l, REFS_WVER_12, ~0ULL, 512, &why), -ENOTSUP);
	refs_mkfs_v1x_layout_free(&l);
}

/* What has to hold at any size: rows in order, no overlap, pages covered */
static void v1x_any_size(struct kunit *test)
{
	static const u64 mib[] = {
		512, 576, 640, 1000, 4096, 30000, 61440, 63488, 65536, 70000,
		102400, 500000, 2400000, 2500000, 3932160, 5242880, 20971520,
	};
	unsigned int i, k;
	int t;

	for (i = 0; i < ARRAY_SIZE(mib); i++) {
		struct refs_mkfs_v1x_layout l;
		enum refs_mkfs_why why;
		u64 end = 0, sum = 0;

		KUNIT_ASSERT_EQ(test, make(&l, REFS_WVER_12, mib[i] << 20, 4096,
					   &why), 0);
		for (t = 0; t < REFS_W1X_TABS; t++) {
			const struct refs_w1x_atab *a = &l.al.tab[t];
			u32 shift = t == REFS_W1X_0E ? 12 : t == REFS_W1X_0D ? 2 : 0;

			for (k = 0, end = 0; k < a->n; k++) {
				KUNIT_EXPECT_GE(test, a->rows[k].start, end);
				end = a->rows[k].start +
				      ((u64)a->rows[k].bits << shift);
			}
			KUNIT_EXPECT_LE(test, end, l.nblocks);
			KUNIT_EXPECT_EQ(test, !!l.nleaf[t],
					a->n > (t == REFS_W1X_0E ? 150 : 79));
			if (l.nleaf[t])
				KUNIT_EXPECT_EQ(test,
						refs_mkfs_v1x_leaf_first(&l, t,
									 l.nleaf[t]),
						a->n);
			sum += l.nleaf[t];
		}
		/* fixed blocks, 0x0D's and 0x0C's roots, the leaves, 3 clusters */
		KUNIT_EXPECT_EQ(test, set_bits(&l.al.tab[REFS_W1X_0C]),
				38 + 2 + sum + 12);
		KUNIT_EXPECT_EQ(test, set_bits(&l.al.tab[REFS_W1X_0E]),
				l.al.tab[REFS_W1X_0D].n);
		refs_mkfs_v1x_layout_free(&l);
	}
}

static bool same_tab(const struct refs_w1x_atab *a, const struct refs_w1x_atab *b,
		     char *why, size_t len)
{
	u32 i;

	if (a->n != b->n) {
		snprintf(why, len, "%u rows, Windows %u", a->n, b->n);
		return false;
	}
	for (i = 0; i < a->n; i++)
		if (a->rows[i].start != b->rows[i].start ||
		    a->rows[i].bits != b->rows[i].bits ||
		    a->rows[i].clear != b->rows[i].clear ||
		    memcmp(a->rows[i].bm, b->rows[i].bm,
			   (a->rows[i].bits + 63) / 64 * 8)) {
			snprintf(why, len, "row %u at 0x%llx", i,
				 (unsigned long long)b->rows[i].start);
			return false;
		}
	return true;
}

/* The table against those of Windows' formats, read as any volume's */
static void v1x_upcase(struct kunit *test)
{
	static const int exps[] = { 492, 501 };	/* 1.2 and 1.1 */
	const char *dir = getenv("REFS_FMT1X_DIR");
	u16 *ours = calloc(0x10000, sizeof(u16)), *theirs;
	unsigned int i, c, changed = 0;

	KUNIT_ASSERT_NOT_NULL(test, ours);
	refs_mkfs_v1x_upcase(ours);
	for (c = 0; c < 0x10000; c++)
		changed += ours[c] != c;
	KUNIT_EXPECT_EQ(test, changed, 973);
	KUNIT_EXPECT_EQ(test, ours['z'], 'Z');
	KUNIT_EXPECT_EQ(test, ours[0xFF], 0x178);
	for (i = 0; dir && i < ARRAY_SIZE(exps); i++) {
		struct refs_volume *vol;
		struct refs_dev *dev;
		char path[512];

		snprintf(path, sizeof(path), "%s/EXP-%d/step00.raw", dir, exps[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_upcase_load(vol, &theirs), 0);
		KUNIT_EXPECT_EQ(test, memcmp(ours, theirs, 0x20000), 0);
		refs_upcase_free(theirs);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	free(ours);
}

/* Windows' own formats: every table equal, where Windows has one form */
static void v1x_windows(struct kunit *test)
{
	static const int exps[] = {
		636, 637, 549, 550, 501, 502, 492, 493, 494, 764, 768, 769, 770,
		936, 937,	/* 5 TiB: Windows varies the places (F-V1X-068) */
	};
	const char *dir = getenv("REFS_FMT1X_DIR");
	unsigned int i, seen = 0;

	if (!dir)
		kunit_skip(test, "REFS_FMT1X_DIR not set");
	for (i = 0; i < ARRAY_SIZE(exps); i++) {
		struct refs_mkfs_v1x_layout l;
		struct refs_w1x_alloc a = {};
		struct refs_volume *vol;
		enum refs_mkfs_why why;
		struct refs_dev *dev;
		char path[512], what[128];
		int t;

		snprintf(path, sizeof(path), "%s/EXP-%d/step00.raw", dir, exps[i]);
		if (refs_filedev_open(path, &dev))
			continue;
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_w1x_alloc_load(&a, vol), 0);
		KUNIT_ASSERT_EQ(test, make(&l, refs_wver_key(&vol->vbr),
					   dev->size, 512, &why), 0);
		KUNIT_EXPECT_EQ(test, l.nblocks, a.nblocks);
		KUNIT_EXPECT_EQ(test, l.ck[0], vol->sb.ckpt_lcn[0]);
		KUNIT_EXPECT_EQ(test, l.ck[1], vol->sb.ckpt_lcn[1]);
		if (exps[i] == 936 || exps[i] == 937) {
			KUNIT_EXPECT_EQ(test, l.al.tab[0].n, a.tab[0].n);
			/* the page of table 0x0D that finds no free block */
			KUNIT_EXPECT_EQ(test, set_bits(&l.al.tab[2]) + 1,
					set_bits(&a.tab[2]));
			goto next;
		}
		for (t = 0; t < REFS_W1X_TABS; t++) {
			KUNIT_EXPECT_EQ_MSG(test,
					    same_tab(&l.al.tab[t], &a.tab[t],
						     what, sizeof(what)), true,
					    "EXP-%d table %d: %s", exps[i], t,
					    what);
			KUNIT_EXPECT_EQ(test, l.root[t],
					vol->ck.roots[1 + t].lcn[0]);
		}
		KUNIT_EXPECT_EQ(test, l.page[REFS_MKFS_V1X_OBJ],
				vol->ck.roots[0].lcn[0]);
		KUNIT_EXPECT_EQ(test, l.page[REFS_MKFS_V1X_SCHEMA],
				vol->ck.roots[4].lcn[0]);
		KUNIT_EXPECT_EQ(test, l.page[REFS_MKFS_V1X_PARENT],
				vol->ck.roots[5].lcn[0]);
next:
		refs_w1x_alloc_release(&a);
		refs_mkfs_v1x_layout_free(&l);
		refs_volume_close(vol);
		refs_dev_put(dev);
		seen++;
	}
	KUNIT_EXPECT_GE(test, seen, 6);
}

/* ---- the rows ---- */

struct cmp {
	const struct refs_mkfs_v1x_rows *ours;
	u64 filetime;
	u32 at;
	u32 bad;
	u32 page;
	int exp;
};

/* Bytes Windows leaves uninitialised (F-V1X-067), and a record's times */
static bool open_byte(u32 page, u32 row, const struct refs_row *r, u32 off)
{
	bool dir = page == REFS_MKFS_V1X_ROOTDIR || page == REFS_MKFS_V1X_SYSDIR;

	if (dir && r->flags & 0x8 && off >= 0x28 && off < 0x48)
		return true;
	if (dir && !row)
		return (off >= 0x1C4 && off <= 0x1FB) ||
		       (off >= 0x1FF && off <= 0x201);
	return page == REFS_MKFS_V1X_SYSDIR && row == 1 &&
	       (off == 0x36 || off == 0x37);
}

/*
 * A record's four times: ours are the time of the format, those of Windows
 * the same or, in 4 of 64 formats, of a moment later
 */
static bool times_ok(const u8 *ours, const u8 *win, u64 filetime)
{
	u64 w = refs_le64(win + 0x28);
	int i;

	for (i = 0; i < 4; i++)
		if (refs_le64(ours + 0x28 + 8 * i) != filetime ||
		    refs_le64(win + 0x28 + 8 * i) != w)
			return false;
	return w >= filetime && w - filetime < 10000000;	/* 1 s */
}

static int cmp_row(void *ctx, const struct refs_row *r)
{
	struct cmp *c = ctx;
	const struct refs_row *o = &c->ours->rows[c->at];
	u32 i;

	if (c->at >= c->ours->n) {
		c->bad++;
		c->at++;
		return 0;
	}
	if (o->key_len != r->key_len || memcmp(o->key, r->key, r->key_len) ||
	    o->val_len != r->val_len || (o->flags ^ r->flags) & 0x8) {
		printf("        # EXP-%d page %u row %u: key %u value %u/%u flags 0x%x/0x%x\n",
		       c->exp, c->page, c->at, r->key_len, o->val_len,
		       r->val_len, o->flags, r->flags);
		c->bad++;
	} else {
		if (r->val_len == 0x410 &&
		    !times_ok(o->val, r->val, c->filetime)) {
			printf("        # EXP-%d page %u row %u: the times\n",
			       c->exp, c->page, c->at);
			c->bad++;
		}
		for (i = 0; i < r->val_len; i++) {
			if (o->val[i] == r->val[i] ||
			    open_byte(c->page, c->at, r, i))
				continue;
			printf("        # EXP-%d page %u row %u +0x%x: %02x, Windows %02x\n",
			       c->exp, c->page, c->at, i, o->val[i], r->val[i]);
			c->bad++;
			break;
		}
	}
	c->at++;
	return 0;
}

#define LABEL_MAX	512

/* The time and the label of a format, from object 0x500 */
static int take_volinfo(void *ctx, const struct refs_row *r)
{
	struct refs_mkfs_v1x_rin *in = ctx;
	u64 key = refs_le64(r->key);

	if (key == 0x520) {
		in->filetime = refs_le64(r->val + 0xA0);
		in->filetime_90 = refs_le64(r->val + 0x90);
	}
	if (key == 0x510 && r->val_len <= LABEL_MAX) {
		memcpy((u8 *)in->label, r->val, r->val_len);
		in->label_len = r->val_len / 2;
	}
	return 0;
}

static const u8 *sb_guid(struct kunit *test, struct refs_dev *dev)
{
	static u8 sb[16384];

	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, 0x1E * 16384, sb, sizeof(sb)), 0);
	return sb + 0x30;
}

static void differ(struct kunit *test, int exp, const char *what, u64 block,
		   const u8 *ours, const u8 *win, u32 from, u32 to)
{
	u32 i;

	for (i = from; i < to && ours[i] == win[i]; i++)
		;
	if (i < to)
		printf("        # EXP-%d %s block 0x%llx +0x%x: %02x, Windows %02x\n",
		       exp, what, (unsigned long long)block, i, ours[i], win[i]);
	KUNIT_EXPECT_GE(test, i, to);
}

static int cmp_off(const void *a, const void *b)
{
	return memcmp(a, b, sizeof(u32));
}

/*
 * A page of a table, all but its rows (those are compared by the reader): the
 * header, the index root and the index header, everything behind the key index
 * (the second index root), and the sizes of the rows in any order
 */
static void cmp_page(struct kunit *test, int exp, u64 block, const u8 *ours,
		     const u8 *win)
{
	u32 h = 0x30 + refs_le32(ours + 0x30), end, idx, n, i, k;
	u32 size[2][256];

	differ(test, exp, "page", block, ours, win, 0, h + 0x20);
	idx = h + refs_le32(ours + h + 0x10);
	n = refs_le32(ours + h + 0x14);
	end = h + refs_le32(ours + h + 0x18);
	KUNIT_ASSERT_TRUE(test, n <= 256);
	KUNIT_ASSERT_TRUE(test, end <= 16384);
	differ(test, exp, "second root", block, ours, win, end, 16384);
	if (refs_le32(win + h + 0x14) != n)
		return;
	for (k = 0; k < 2; k++) {
		const u8 *p = k ? win : ours;

		for (i = 0; i < n; i++)
			size[k][i] = refs_le32(p + h + refs_le32(p + idx + 4 * i));
		qsort(size[k], n, sizeof(u32), cmp_off);
	}
	KUNIT_EXPECT_EQ(test, memcmp(size[0], size[1], n * sizeof(u32)), 0);
}

/* Zero the checksums in the seven references of a checkpoint */
static void no_sums(u8 *ck)
{
	int i;

	for (i = 0; i < 7; i++)
		memset(ck + 0x90 + 0x18 * i, 0, 8);
}

/*
 * The blocks of ours against those of Windows. With a label and integrity on
 * Windows has written the object table and the root folder once more, one
 * block further on: those two pages and what names them are left out
 */
static void cmp_image(struct kunit *test, struct refs_dev *dev,
		      const struct refs_mkfs_v1x_layout *l,
		      const struct refs_mkfs_v1x_image *img, bool both, int exp)
{
	static u8 w[16384], o[16384];
	u32 i, tables = 0;

	for (i = 0; i < img->n; i++) {
		u64 b = img->b[i].block;

		if (both && (b == l->page[REFS_MKFS_V1X_OBJ] ||
			     b == l->page[REFS_MKFS_V1X_ROOTDIR]))
			continue;
		KUNIT_ASSERT_EQ(test, refs_dev_read(dev, b * 16384, w, 16384), 0);
		if ((b >= l->upcase && b < l->upcase + 8) ||
		    (b >= l->stream && b < l->stream + 4)) {
			differ(test, exp, "stream", b, img->b[i].data, w, 0,
			       16384);
			continue;
		}
		tables++;
		cmp_page(test, exp, b, img->b[i].data, w);
	}
	KUNIT_EXPECT_EQ(test, tables, both ? 8 : 10);
	for (i = 0; i < 2 && !both; i++) {
		KUNIT_ASSERT_EQ(test, refs_dev_read(dev, l->ck[i] * 16384, w,
						    16384), 0);
		memcpy(o, img->ck[i], 16384);
		no_sums(o);
		no_sums(w);
		differ(test, exp, "checkpoint", l->ck[i], o, w, 0, 16384);
	}
	for (i = 0; i < 3; i++) {
		KUNIT_ASSERT_EQ(test, refs_dev_read(dev, l->sb[i] * 16384, w,
						    16384), 0);
		differ(test, exp, "superblock", l->sb[i], img->sb[i], w, 0,
		       16384);
	}
	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, 0, w, 512), 0);
	differ(test, exp, "boot sector", 0, img->vbr, w, 0, 512);
}

/*
 * Every row of every table against formats by Windows: the time, the label
 * and the setting of integrity are taken from the format, nothing else
 */
static void v1x_rows_windows(struct kunit *test)
{
	static const int exps[] = {
		636, 637, 549, 550, 501, 502, 492, 493, 494, 764, 768, 769, 770,
		498, 507,	/* a label, integrity on */
	};
	static const u64 obj[REFS_MKFS_V1X_PAGES] = {
		[REFS_MKFS_V1X_VOLINFO] = 0x500, [REFS_MKFS_V1X_ROOTDIR] = 0x600,
		[REFS_MKFS_V1X_SYSDIR] = 0x520, [REFS_MKFS_V1X_SECURITY] = 0x530,
	};
	const char *dir = getenv("REFS_FMT1X_DIR");
	u16 *map = calloc(0x10000, sizeof(u16));
	unsigned int i, p, seen = 0, labels = 0;

	if (!dir) {
		free(map);
		kunit_skip(test, "REFS_FMT1X_DIR not set");
	}
	KUNIT_ASSERT_NOT_NULL(test, map);
	refs_mkfs_v1x_upcase(map);
	for (i = 0; i < ARRAY_SIZE(exps); i++) {
		struct refs_mkfs_v1x_rin in = { .upcase = map };
		struct refs_mkfs_v1x_layout l;
		static u8 label[LABEL_MAX], ours[16384], theirs[16384];
		struct refs_mkfs_v1x_image img;
		struct refs_tree t;
		enum refs_mkfs_why why;
		struct refs_volume *vol;
		struct refs_dev *dev;
		struct refs_object o;
		char path[512];

		snprintf(path, sizeof(path), "%s/EXP-%d/step00.raw", dir, exps[i]);
		if (refs_filedev_open(path, &dev))
			continue;
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		in.vkey = refs_wver_key(&vol->vbr);
		KUNIT_ASSERT_EQ(test, make(&l, in.vkey, dev->size, 512, &why), 0);
		in.nblocks = l.nblocks;
		in.integrity = exps[i] == 498 || exps[i] == 507;
		in.upcase_at = l.upcase;
		in.stream_at = l.stream;
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, 0x500, &o), 0);
		t = (struct refs_tree){ .pc = &vol->pc, .root = &o.root,
					.table_id = o.id };
		in.label = label;
		KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, take_volinfo, &in, NULL),
				0);
		labels += !!in.label_len;
		for (p = REFS_MKFS_V1X_PARENT; p < REFS_MKFS_V1X_PAGES; p++) {
			struct cmp c = {
				.page = p, .exp = exps[i],
				.filetime = in.filetime,
			};
			struct refs_mkfs_v1x_rows r;
			int g = p == REFS_MKFS_V1X_SCHEMA ? 4 : 5;

			t = (struct refs_tree){
				.pc = &vol->pc, .root = &vol->ck.roots[g],
				.table_id = vol->ck.groots[g].table_id,
			};
			if (obj[p]) {
				KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, obj[p],
								      &o), 0);
				t.root = &o.root;
				t.table_id = o.id;
			}
			KUNIT_ASSERT_EQ(test, refs_mkfs_v1x_rows(&in, p, &r), 0);
			c.ours = &r;
			KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, cmp_row, &c,
							     NULL), 0);
			KUNIT_EXPECT_EQ(test, c.at, r.n);
			KUNIT_EXPECT_EQ(test, c.bad, 0);
			refs_mkfs_v1x_rows_free(&r);
		}
		refs_mkfs_v1x_stream(&in, ours);
		KUNIT_ASSERT_EQ(test, refs_dev_read(dev, l.stream * 16384, theirs,
						    16384), 0);
		KUNIT_EXPECT_EQ(test, memcmp(ours, theirs, 16384), 0);
		KUNIT_ASSERT_EQ(test, refs_mkfs_v1x_image(&l, &in,
							  vol->vbr.serial,
							  sb_guid(test, dev), &img),
				0);
		cmp_image(test, dev, &l, &img, in.integrity, exps[i]);
		refs_mkfs_v1x_image_free(&img);
		refs_mkfs_v1x_layout_free(&l);
		refs_volume_close(vol);
		refs_dev_put(dev);
		seen++;
	}
	free(map);
	KUNIT_EXPECT_GE(test, seen, 6);
	KUNIT_EXPECT_GE(test, labels, 2);
}

static struct kunit_case refs_mkfs_v1x_layout_cases[] = {
	KUNIT_CASE(v1x_numbers),
	KUNIT_CASE(v1x_refusals),
	KUNIT_CASE(v1x_any_size),
	KUNIT_CASE(v1x_upcase),
	KUNIT_CASE(v1x_windows),
	KUNIT_CASE(v1x_rows_windows),
	{}
};

static struct kunit_suite refs_mkfs_v1x_layout_suite = {
	.name = "refs_mkfs_v1x_layout",
	.test_cases = refs_mkfs_v1x_layout_cases,
};

kunit_test_suite(refs_mkfs_v1x_layout_suite);
