// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_place_test.c - the repair class and place of the strict
 * checker's findings (spec 058 T001): one value changed on a complete fresh
 * volume of 3.4, 3.7 and 3.14 (the records of files: on Windows-made ones,
 * REFS_FSCK_DIR), and the finding must name exactly it.
 * Userspace only; invented data.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_alloc.h"
#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_replay.h"
#include "refs_user.h"
#include "refs_util.h"
#include "refs_volume.h"
#include "refs_wobj.h"
#include "refs_wtx.h"
#include "tests/refs_fsck_vol.h"

#define ROW_FREE	0x10	/* F-WR-016 */
#define ROW_FLAGS	0x12
#define ROW_BITMAP	0x18
#define ROOT_FREE	(0x50 + 0x28 + 0x10)	/* F-BTREE-014, F-WR-018 */

static const char *const vers[] = { "3.4", "3.7", "3.14" };

/* A bitmap row with used and free clusters */
static bool mixed_row(const struct refs_row *row)
{
	u16 cnt;

	if (row->key_len < 16 || row->val_len <= ROW_BITMAP ||
	    refs_le16(row->val + ROW_FLAGS) != 1)
		return false;
	cnt = refs_le16(row->val + ROW_FREE);
	return cnt > 1 && cnt < refs_le64(row->key + 8) - 1;
}

static void add16(u8 *p, int n)
{
	refs_put_le16(p, refs_le16(p) + n);
}

static void add64(u8 *p, int n)
{
	refs_put_le64(p, refs_le64(p) + n);
}

/*
 * The one finding of class @cls; no other finding may have a class but @also,
 * which follows from the same damage
 */
static struct refs_strict_place only_but(struct kunit *test,
					 const struct refs_strict_report *r,
					 enum refs_strict_cls cls,
					 enum refs_strict_cls also)
{
	struct refs_strict_place at = {};
	u32 i, n = 0;

	for (i = 0; i < r->n; i++) {
		if (r->f[i].at.cls == REFS_CLS_NONE || r->f[i].at.cls == also)
			continue;
		n++;
		at = r->f[i].at;
		KUNIT_EXPECT_EQ(test, r->f[i].at.cls, cls);
	}
	KUNIT_EXPECT_EQ(test, n, 1);
	return at;
}

static struct refs_strict_place only(struct kunit *test,
				     const struct refs_strict_report *r,
				     enum refs_strict_cls cls)
{
	return only_but(test, r, cls, REFS_CLS_NONE);
}

/* An undamaged volume has no finding with a class */
static void place_clean(struct kunit *test)
{
	unsigned int v;

	for (v = 0; v < ARRAY_SIZE(vers); v++) {
		struct refs_strict_report r = {};
		struct refs_fvol f;
		u32 i;

		fvol_make(test, &f, vers[v]);
		fvol_strict(test, &f, &r);
		KUNIT_EXPECT_EQ(test, r.errors + r.warnings, 0);
		for (i = 0; i < r.n; i++)
			KUNIT_EXPECT_EQ(test, r.f[i].at.cls, REFS_CLS_NONE);
		refs_strict_free(&r);
		fvol_free(&f);
	}
}

/* R10: the free count of a row, then the sum in the table's root */
static void place_count(struct kunit *test)
{
	unsigned int v;

	for (v = 0; v < 2 * ARRAY_SIZE(vers); v++) {
		struct refs_strict_report r = {};
		struct refs_strict_place at;
		struct refs_fvol f;
		u64 start, was;
		u8 *pg, *val;
		u32 len;

		fvol_make(test, &f, vers[v / 2]);
		pg = fvol_root(test, &f, REFS_ROOT_ALLOC_MEDIUM);
		val = fvol_row(test, &f, REFS_ROOT_ALLOC_MEDIUM, pg, mixed_row,
			       &len);
		start = refs_le64(val);
		if (v % 2) {
			was = refs_le64(pg + ROOT_FREE);
			add64(pg + ROOT_FREE, 5);
		} else {
			was = refs_le16(val + ROW_FREE);
			add16(val + ROW_FREE, 1);
		}
		fvol_put_root(test, &f, REFS_ROOT_ALLOC_MEDIUM, pg, true);
		fvol_strict(test, &f, &r);
		at = only(test, &r, REFS_CLS_COUNT);
		KUNIT_EXPECT_EQ(test, at.obj, 0x21);
		KUNIT_EXPECT_EQ(test, at.want, was);
		KUNIT_EXPECT_EQ(test, at.have, was + (v % 2 ? 5 : 1));
		KUNIT_EXPECT_EQ(test, at.lcn, v % 2 ? 0 : start);
		refs_strict_free(&r);
		fvol_free(&f);
	}
}

/*
 * R8 and R9: one bit of the bitmap turned over, with the counts to match:
 * the first used cluster made free, or the last free one made used
 */
static void place_bits(struct kunit *test)
{
	unsigned int v;

	for (v = 0; v < 2 * ARRAY_SIZE(vers); v++) {
		struct refs_strict_report r = {};
		bool leak = v % 2;
		struct refs_strict_place at;
		struct refs_fvol f;
		u64 start, n, c;
		u8 *pg, *val;
		u32 len;

		fvol_make(test, &f, vers[v / 2]);
		pg = fvol_root(test, &f, REFS_ROOT_ALLOC_MEDIUM);
		val = fvol_row(test, &f, REFS_ROOT_ALLOC_MEDIUM, pg, mixed_row,
			       &len);
		start = refs_le64(val);
		n = refs_le64(val + 8);
		for (c = leak ? n - 1 : 0; ; c += leak ? -1 : 1) {
			KUNIT_ASSERT_TRUE(test, c < n);
			if (!!(val[ROW_BITMAP + c / 8] & (1 << (c % 8))) != leak)
				break;
		}
		val[ROW_BITMAP + c / 8] ^= 1 << (c % 8);
		add16(val + ROW_FREE, leak ? -1 : 1);
		add64(pg + ROOT_FREE, leak ? -1 : 1);
		fvol_put_root(test, &f, REFS_ROOT_ALLOC_MEDIUM, pg, true);
		fvol_strict(test, &f, &r);
		/* 3.4 counts the clusters of a container once more */
		at = only_but(test, &r, leak ? REFS_CLS_LEAK : REFS_CLS_INUSE,
			      v / 2 ? REFS_CLS_NONE : REFS_CLS_CONT);
		KUNIT_EXPECT_EQ(test, at.lcn, start + c);
		KUNIT_EXPECT_EQ(test, at.len, 1);
		refs_strict_free(&r);
		fvol_free(&f);
	}
}

/* R3: the second object table copy has a bad checksum */
static void place_objtab(struct kunit *test)
{
	unsigned int v;

	for (v = 0; v < ARRAY_SIZE(vers); v++) {
		struct refs_strict_report r = {};
		struct refs_fvol f;
		u32 i, n;
		u8 *pg;

		fvol_make(test, &f, vers[v]);
		pg = fvol_root(test, &f, REFS_ROOT_OBJECT2);
		pg[0x8000] ^= 1;
		fvol_put_root(test, &f, REFS_ROOT_OBJECT2, pg, false);
		fvol_strict(test, &f, &r);
		/* the comparison and the walk over all tables both meet it */
		for (i = 0, n = 0; i < r.n; i++) {
			if (r.f[i].at.cls != REFS_CLS_OBJTAB)
				continue;
			KUNIT_EXPECT_EQ(test, r.f[i].at.obj, REFS_ROOT_OBJECT2);
			n++;
		}
		KUNIT_EXPECT_EQ(test, n, 2);
		refs_strict_free(&r);
		fvol_free(&f);
	}
}

/* All findings of class @cls name @obj, and there is one; none is of another */
static void all_of(struct kunit *test, const struct refs_strict_report *r,
		   enum refs_strict_cls cls, u64 obj)
{
	u32 i, n = 0;

	for (i = 0; i < r->n; i++) {
		if (r->f[i].at.cls == REFS_CLS_NONE)
			continue;
		KUNIT_EXPECT_EQ(test, r->f[i].at.cls, cls);
		KUNIT_EXPECT_EQ(test, r->f[i].at.obj, obj);
		n++;
	}
	KUNIT_EXPECT_NE(test, n, 0);
}

static void flip(struct kunit *test, struct refs_dev *dev, u64 off)
{
	u8 b;

	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, off, &b, 1), 0);
	b ^= 0x10;
	KUNIT_ASSERT_EQ(test, refs_dev_write(dev, off, &b, 1), 0);
}

/* R4, R5: the root page of a system table with a bad checksum */
static void place_twin(struct kunit *test)
{
	static const struct {
		u64 id;
		enum refs_strict_cls cls;
	} t[] = {
		{ 0x500, REFS_CLS_SYSTWIN }, { 0x501, REFS_CLS_SYSTWIN },
		{ 0x7, REFS_CLS_UPCASE }, { 0x8, REFS_CLS_UPCASE },
	};
	unsigned int v, i;

	for (v = 0; v < ARRAY_SIZE(vers) * ARRAY_SIZE(t); v++) {
		struct refs_strict_report r = {};
		struct refs_object o;
		struct refs_fvol f;
		u64 lcn, n;
		u32 k;

		i = v % ARRAY_SIZE(t);
		fvol_make(test, &f, vers[v / ARRAY_SIZE(t)]);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(f.vol, t[i].id, &o), 0);
		KUNIT_ASSERT_EQ(test, refs_vlcn_map(&f.vol->cmap, o.root.lcn[0],
						    1, &lcn, &n, &k), 0);
		flip(test, f.dev, lcn * f.vol->vbr.cluster_size + 0x7F);
		fvol_strict(test, &f, &r);
		all_of(test, &r, t[i].cls, t[i].id);
		refs_strict_free(&r);
		fvol_free(&f);
	}
}

/* R6: the integrity state table, which only 3.7 and 3.14 open without */
static void place_integ(struct kunit *test)
{
	unsigned int v;

	for (v = 1; v < ARRAY_SIZE(vers); v++) {
		struct refs_strict_report r = {};
		struct refs_fvol f;
		u8 *pg;

		fvol_make(test, &f, vers[v]);
		pg = fvol_root(test, &f, REFS_ROOT_INTEGRITY);
		pg[0x7F] ^= 0x10;
		fvol_put_root(test, &f, REFS_ROOT_INTEGRITY, pg, false);
		fvol_strict(test, &f, &r);
		all_of(test, &r, REFS_CLS_INTEG, REFS_ROOT_INTEGRITY);
		refs_strict_free(&r);
		fvol_free(&f);
	}
}

/* R1, R2, R14: the copies at fixed places, by their number and cluster */
static void place_copies(struct kunit *test)
{
	unsigned int v;

	for (v = 0; v < ARRAY_SIZE(vers) * 4; v++) {
		struct refs_strict_report r = {};
		struct refs_strict_place at;
		enum refs_strict_cls cls;
		struct refs_fvol f;
		u64 lcn, cs, off;
		u32 num;

		fvol_make(test, &f, vers[v / 4]);
		cs = f.vol->vbr.cluster_size;
		num = v % 4;
		if (num == 3) {
			cls = REFS_CLS_VBR;
			num = 1;
			off = (f.vol->vbr.sectors - 1) * f.vol->vbr.sector_size;
			lcn = off / cs;
			off += 0x18;
		} else if (num) {
			cls = REFS_CLS_SUPB;
			lcn = f.vol->vbr.clusters -
			      (num == 1 ? REFS_SUPB_BACKUP1_FROM_END :
			       REFS_SUPB_BACKUP2_FROM_END);
			off = lcn * cs + 0xC1;
		} else {
			cls = REFS_CLS_CKPT;
			num = 1 - f.vol->ck.copy;
			lcn = f.vol->sb.ckpt_lcn[num];
			off = lcn * cs + 0x71;
		}
		flip(test, f.dev, off);
		fvol_reopen(test, &f);
		KUNIT_ASSERT_EQ(test, refs_fsck_look(f.vol, &r), 0);
		at = only(test, &r, cls);
		KUNIT_EXPECT_EQ(test, at.num, num);
		KUNIT_EXPECT_EQ(test, at.lcn, lcn);
		refs_strict_free(&r);
		fvol_free(&f);
	}
}

/* R7, R11: rows changed through a commit */
enum row_how { ROWS, CONT, PARENT, ROW_HOWS };

struct row_job {
	enum row_how how;
	u64 cont;
	u64 was;
};

static int hurt_row(struct refs_ns *ns, struct refs_wtx *tx,
		    const struct refs_strict_report *map, void *ctx)
{
	const struct refs_alloc *al = tx->al_ctx;
	struct row_job *j = ctx;

	(void)ns;
	(void)map;
	if (j->how == ROWS)
		return refs_fsck_set_rows(tx, 0x600, 0, 1000);
	if (j->how == PARENT)
		return refs_pc_add(tx, 0x600, 0x7FFF0);
	j->cont = al->cont[al->ncont - 1].id;
	j->was = al->cont[al->ncont - 1].alloc;
	return refs_fsck_set_cont(tx, j->cont, 0x20, j->was + 5);
}

static void place_rows(struct kunit *test)
{
	unsigned int v;

	for (v = 0; v < ARRAY_SIZE(vers) * ROW_HOWS; v++) {
		struct row_job j = { .how = v % ROW_HOWS };
		struct refs_strict_report r = {};
		struct refs_strict_place at;
		struct refs_fvol f;

		/* from 3.7 on nothing keeps the counters of a container */
		if (j.how == CONT && v / ROW_HOWS)
			continue;
		fvol_make(test, &f, vers[v / ROW_HOWS]);
		KUNIT_ASSERT_EQ(test, refs_fsck_commit(f.dev, NULL, NULL,
						       hurt_row, &j), 0);
		fvol_reopen(test, &f);
		KUNIT_ASSERT_EQ(test, refs_fsck_look(f.vol, &r), 0);
		if (j.how == ROWS) {
			at = only(test, &r, REFS_CLS_ROWS);
			KUNIT_EXPECT_EQ(test, at.obj, 0x600);
			KUNIT_EXPECT_EQ(test, at.have, 1000);
		} else if (j.how == CONT) {
			at = only(test, &r, REFS_CLS_CONT);
			KUNIT_EXPECT_EQ(test, at.obj, j.cont);
			KUNIT_EXPECT_EQ(test, at.num, 0x20);
			KUNIT_EXPECT_EQ(test, at.have, j.was + 5);
			KUNIT_EXPECT_EQ(test, at.want, j.was);
		} else {
			at = only(test, &r, REFS_CLS_PARENT);
			KUNIT_EXPECT_EQ(test, at.obj, 0x7FFF0);
		}
		refs_strict_free(&r);
		fvol_free(&f);
	}
}

/* R12, R13: a field in the record of a file, on Windows-made volumes */
static const char *const lab[] = {
	"4kn/exp136_after.raw", "forensics/exp140_step03.raw",
	"w20steps/exp188_step04.raw", "forensics/exp144_step03.raw",
};

struct rec_job {
	bool links;
	struct refs_ns *ns;
	u64 dir;
	u64 was;
	u8 key[4 + 2 * 255];
	u16 klen;
};

static int pick_name(void *ctx, const struct refs_entry *e)
{
	struct rec_job *j = ctx;

	if (j->klen || e->is_dir || e->rec_err || !e->rec.size ||
	    e->subtype == 2)
		return 0;
	j->dir = e->dir_id;
	j->was = j->links ? e->rec.link_count : e->rec.size;
	refs_put_le32(j->key, 0x00010030);
	memcpy(j->key + 4, e->name, 2 * e->name_len);
	j->klen = 4 + 2 * e->name_len;
	return 0;
}

static int pick_dir(void *ctx, const struct refs_object *o)
{
	struct rec_job *j = ctx;
	u32 schema;
	int ret;

	if (o->id < 0x600 || j->klen)
		return 0;
	ret = refs_obj_schema(j->ns->vol, o, &schema);
	if (ret || schema != REFS_SCHEMA_DIRECTORY)
		return ret;
	return refs_ns_list(j->ns, o->id, REFS_NS_INFO, pick_name, j);
}

static int hurt_rec(struct refs_ns *ns, struct refs_wtx *tx,
		    const struct refs_strict_report *map, void *ctx)
{
	struct rec_job *j = ctx;
	int ret;

	(void)map;
	j->ns = ns;
	ret = refs_obj_iter(ns->vol, pick_dir, j);
	if (ret < 0)
		return ret;
	if (!j->klen)
		return -ENOENT;
	return refs_fsck_set_field(ns, tx, j->dir, j->key, j->klen, j->links ?
				   REFS_WREC_F_LINKS : REFS_WREC_F_SIZE,
				   j->was + 3);
}

static void place_records(struct kunit *test)
{
	const char *dir = getenv("REFS_FSCK_DIR");
	unsigned int v;

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	for (v = 0; v < 2 * ARRAY_SIZE(lab); v++) {
		struct refs_strict_report r = {};
		struct rec_job j = { .links = v % 2 };
		struct refs_dev *dev, *ovl;
		struct refs_strict_place at;
		struct refs_volume *vol;
		char path[512];

		snprintf(path, sizeof(path), "%s/%s", dir, lab[v / 2]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, 64ULL << 20,
						       &ovl), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_commit(ovl, NULL, NULL,
						       hurt_rec, &j), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(ovl, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_strict_run(vol, &r), 0);
		at = only(test, &r, j.links ? REFS_CLS_LINKS : REFS_CLS_SIZE);
		KUNIT_EXPECT_EQ(test, at.obj, j.dir);
		KUNIT_EXPECT_EQ(test, at.have, j.was + 3);
		KUNIT_EXPECT_EQ(test, at.want, j.was);
		refs_strict_free(&r);
		refs_volume_close(vol);
		refs_dev_put(ovl);
		refs_dev_put(dev);
	}
}

static struct kunit_case refs_fsck_place_cases[] = {
	KUNIT_CASE(place_clean),
	KUNIT_CASE(place_count),
	KUNIT_CASE(place_bits),
	KUNIT_CASE(place_objtab),
	KUNIT_CASE(place_twin),
	KUNIT_CASE(place_integ),
	KUNIT_CASE(place_copies),
	KUNIT_CASE(place_rows),
	KUNIT_CASE(place_records),
	{}
};

static struct kunit_suite refs_fsck_place_suite = {
	.name = "refs_fsck_place",
	.test_cases = refs_fsck_place_cases,
};

kunit_test_suite(refs_fsck_place_suite);
