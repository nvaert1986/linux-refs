// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wobj_grid_test.c - the format set of spec 033 against the Windows
 * format captures (spec 033 part H, T003 to T005, T035, T036, SC-001).
 * Userspace only. The image list comes from REFS_LAB_LIST (lines of the lab
 * list; the step00 captures of the format grid have a dataset name that
 * starts with "fmt"); without it the cases are skipped. The images are only
 * read, and only serve as expected values: nothing here ever feeds shipped
 * code.
 *
 * What is compared, field by field, against the capture (3.4, 3.7, 3.14, 4
 * and 64 KiB, 1 to 40 GiB):
 *  - the object IDs of the object table, in both copies, and that both
 *    copies hold the same rows;
 *  - every object table row: the value built from the format set equals the
 *    capture's byte for byte, except +0x18 (the LSN) and the root
 *    reference at +0x20, which are page places and log positions;
 *  - the parent-child table: one row, 0x600 to 0x520, the bytes equal;
 *  - +0x70, +0x78 and +0x88 of both object table roots, and the counters of
 *    0x520 and 0x600 (the payload of their rows; with the directory record's
 *    +0x58 on 3.4 and 3.7);
 *  - +0x70 against the exact row count of the tree, on every image of the
 *    list of the supported versions (T005).
 * Round trip (T036): the ID source and the file numbers are taken from the
 * capture without any row being added; the device is read-only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_le.h"
#include "refs_ns.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wobj.h"
#include "tests/refs_wobj_fix.h"

#define MAX_IMAGES	64

struct image {
	char path[4096];
	u64 offset;
	unsigned int minor;
	u32 cluster_size;
	char dataset[32];
};

static struct image images[MAX_IMAGES];
static int nimages = -1;

static int load_list(void)
{
	const char *list = getenv("REFS_LAB_LIST");
	char line[8400], ver[16], rest1[4096], rest2[4096];
	FILE *f;

	if (nimages >= 0)
		return nimages;
	nimages = 0;
	if (!list)
		return 0;
	f = fopen(list, "r");
	if (!f)
		return 0;
	while (nimages < MAX_IMAGES && fgets(line, sizeof(line), f)) {
		struct image *im = &images[nimages];
		unsigned long long off;
		unsigned int major, cs;

		rest1[0] = 0;
		rest2[0] = 0;
		if (sscanf(line, "%4095s %llu %15s %u %31s %4095s %4095s",
			   im->path, &off, ver, &cs, im->dataset, rest1,
			   rest2) >= 5 &&
		    sscanf(ver, "%u.%u", &major, &im->minor) == 2 &&
		    major == 3 && (im->minor == 4 || im->minor == 7 ||
				   im->minor == 14)) {
			im->offset = off;
			im->cluster_size = cs;
			nimages++;
		}
	}
	fclose(f);
	return nimages;
}

static struct refs_volume *open_image(struct kunit *test, const struct image *im,
				      struct refs_dev **file, struct refs_dev **dev)
{
	struct refs_volume *vol = NULL;

	KUNIT_ASSERT_EQ(test, refs_filedev_open(im->path, file), 0);
	KUNIT_ASSERT_EQ(test, refs_slicedev_create(*file, im->offset, dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(*dev, NULL, &vol), 0);
	return vol;
}

static void close_image(struct refs_volume *vol, struct refs_dev *file,
			struct refs_dev *dev)
{
	/* the slice holds the file device */
	refs_volume_close(vol);
	refs_dev_put(dev);
}

struct pcrows {
	u8 key[32];
	u8 val[32];
	u16 flags;
	u32 n;
};

static int collect_pc(void *ctx, const struct refs_row *row)
{
	struct pcrows *p = ctx;
	struct refs_pc pc;

	if (p->n || refs_pc_parse(row, &pc))
		return -EUCLEAN;
	memcpy(p->key, row->key, 32);
	memcpy(p->val, row->val, 32);
	p->flags = row->flags;
	p->n++;
	return 0;
}

struct rows {
	struct {
		u8 key[16];
		u8 val[256];
		u32 vlen;
		u16 flags;
		u64 id;
	} r[32];
	u32 n;
	u32 other;
};

static int collect_row(void *ctx, const struct refs_row *row)
{
	struct rows *rs = ctx;

	if (rs->n >= 32 || row->val_len > 256 || row->key_len != 16) {
		rs->other++;
		return 0;
	}
	memcpy(rs->r[rs->n].key, row->key, 16);
	memcpy(rs->r[rs->n].val, row->val, row->val_len);
	rs->r[rs->n].vlen = row->val_len;
	rs->r[rs->n].flags = row->flags;
	rs->r[rs->n].id = refs_le64(row->key + 8);
	rs->n++;
	return 0;
}

static const char *vname(const struct image *im, char *buf, size_t n)
{
	snprintf(buf, n, "%s 3.%u %uK", im->dataset, im->minor,
		 im->cluster_size / 1024);
	return buf;
}

static int is_fmt(const struct image *im)
{
	return !strncmp(im->dataset, "fmt", 3);
}

/* Nonzero bytes of a root's table-specific area, except the three fields */
static void tsa_report(struct kunit *test, const char *nm, struct refs_volume *vol,
		       const struct refs_pageref *root, u64 tid)
{
	struct refs_page *pg;
	u32 tl, i, n = 0;

	KUNIT_ASSERT_EQ(test, refs_page_read(&vol->pc, &vol->cmap, root, tid,
					     REFS_PAGE_ROOT, &pg), 0);
	tl = pg->ihdr - 0x50 - 0x28;
	for (i = 0; i < tl; i++) {
		u32 pgoff = 0x78 + i;

		if (tid == REFS_TID_OBJECT && ((pgoff >= 0x78 && pgoff < 0x80) ||
					       (pgoff >= 0x88 && pgoff < 0x90)))
			continue;
		if (pg->data[pgoff]) {
			if (n++ < 16)
				printf("        # %s: table 0x%llx area +0x%x = 0x%02x\n",
				       nm, (unsigned long long)tid, pgoff,
				       pg->data[pgoff]);
		}
	}
	printf("        # %s: table 0x%llx: area %u bytes, %u nonzero outside the fields; "
	       "index root +0x14 %u +0x16 %u\n", nm, (unsigned long long)tid, tl, n,
	       refs_le16(pg->data + 0x50 + 0x14), refs_le16(pg->data + 0x50 + 0x16));
	refs_page_put(pg);
}

struct recctx {
	u64 counter;
	bool found;
	u32 len;
};

static int rec_row(void *ctx, const struct refs_row *row)
{
	struct recctx *r = ctx;

	r->found = true;
	r->len = row->val_len;
	if (row->val_len >= 0x28 + 0x58 + 8)
		r->counter = refs_le64(row->val + 0x28 + 0x58);
	return 0;
}

/* The own record of 0x520 and 0x600: +0x58 equals the payload on 3.4, 3.7 */
static void own_record(struct kunit *test, const char *nm, struct refs_volume *vol,
		       const struct refs_wfmt_set *set)
{
	struct refs_ns *ns;
	u32 i;

	KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
	for (i = 0; i < set->nobj; i++) {
		const struct refs_wfmt_row *fr = &set->obj[i];
		struct refs_object o;
		struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
				       .cmp = refs_ns_key_cmp, .cmp_ctx = ns->upcase };
		struct recctx rc = {};
		u8 key[4] = { 0x10, 0, 0, 0 };

		if (!fr->has_payload)
			continue;
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, fr->id, &o), 0);
		t.root = &o.root;
		t.table_id = fr->id;
		KUNIT_ASSERT_EQ(test, refs_tree_lookup(&t, key, 4, rec_row, &rc, NULL), 0);
		KUNIT_ASSERT_TRUE(test, rc.found);
		printf("        # %s: record of 0x%llx: %u bytes, +0x58 = 0x%llx, payload 0x%llx\n",
		       nm, (unsigned long long)fr->id, rc.len,
		       (unsigned long long)rc.counter, (unsigned long long)fr->payload);
		KUNIT_EXPECT_EQ(test, rc.counter, fr->rec_counter);
	}
	refs_ns_close(ns);
}

static void one_fmt(struct kunit *test, const struct image *im)
{
	struct refs_dev *file = NULL, *dev = NULL;
	struct refs_volume *vol = open_image(test, im, &file, &dev);
	const struct refs_wobj_policy *pol;
	struct refs_wfmt_set set;
	struct rows *a = calloc(1, sizeof(*a)), *b = calloc(1, sizeof(*b));
	struct refs_tree t0, t5, tp;
	struct refs_wobjroot f0, f5;
	struct refs_tree_info info = {};
	char nm[64];
	u32 i, j, bad = 0;

	vname(im, nm, sizeof(nm));
	KUNIT_ASSERT_TRUE(test, a && b);
	KUNIT_ASSERT_EQ(test, refs_wobj_policy_get(im->minor, &pol), 0);
	KUNIT_ASSERT_EQ(test, refs_wfmt_set(pol, NULL, &set), 0);
	t0 = (struct refs_tree){ .pc = &vol->pc, .cmap = &vol->cmap,
				 .root = &vol->ck.roots[REFS_ROOT_OBJECT],
				 .table_id = REFS_TID_OBJECT, .cmp = refs_cmp_obj_key };
	t5 = t0;
	t5.root = &vol->ck.roots[REFS_ROOT_OBJECT2];
	t5.table_id = REFS_TID_OBJECT2;
	tp = (struct refs_tree){ .pc = &vol->pc, .cmap = &vol->cmap,
				 .root = &vol->ck.roots[REFS_ROOT_PARENT_CHILD],
				 .table_id = 3, .cmp = refs_cmp_pc_key };
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t0, collect_row, a, NULL), 0);
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t5, collect_row, b, NULL), 0);
	/* both copies hold the same rows */
	KUNIT_EXPECT_EQ(test, a->n, b->n);
	KUNIT_EXPECT_EQ(test, a->other + b->other, 0U);
	KUNIT_EXPECT_EQ(test, refs_wobj_verify_pair(&vol->pc, &vol->cmap,
						    &vol->ck.roots[REFS_ROOT_OBJECT],
						    &vol->ck.roots[REFS_ROOT_OBJECT2]), 0);
	/* the object IDs, and every value but the LSN and the root reference */
	KUNIT_ASSERT_EQ(test, a->n, set.nobj);
	for (i = 0; i < set.nobj; i++) {
		const struct refs_wfmt_row *fr = &set.obj[i];
		struct refs_wobjrow r = { .id = fr->id, .has_payload = fr->has_payload,
					  .payload = fr->payload };
		u8 val[256];
		u32 len;

		KUNIT_EXPECT_EQ(test, a->r[i].id, fr->id);
		KUNIT_EXPECT_EQ(test, a->r[i].flags, 0);
		KUNIT_ASSERT_EQ(test, refs_pageref_parse(a->r[i].val + 0x20,
							 a->r[i].vlen - 0x20, 0x30,
							 vol->vbr.clusters_per_page,
							 &r.root), 0);
		r.lsn = refs_le64(a->r[i].val + 0x18);
		KUNIT_ASSERT_EQ(test, refs_wobj_build(pol, &r, val, sizeof(val), &len), 0);
		KUNIT_EXPECT_EQ(test, len, a->r[i].vlen);
		/* every LSN is at or below the checkpoint's log position */
		KUNIT_EXPECT_LE(test, r.lsn, vol->ck.log_lsn);
		for (j = 0; j < len && j < a->r[i].vlen; j++) {
			/* the last 40 bytes of 3.4 and 3.7 rows are stale memory */
			if (im->minor != 14 && j >= len - 40)
				continue;
			if (val[j] == a->r[i].val[j])
				continue;
			if (bad++ < 12)
				printf("        # %s: id 0x%llx +0x%x: image 0x%02x ours 0x%02x\n",
				       nm, (unsigned long long)fr->id, j,
				       a->r[i].val[j], val[j]);
		}
	}
	KUNIT_EXPECT_EQ(test, bad, 0U);
	/* the root page fields of both copies */
	KUNIT_ASSERT_EQ(test, refs_wobjroot_read(&vol->pc, &vol->cmap, t0.root,
						 REFS_TID_OBJECT, &f0), 0);
	KUNIT_ASSERT_EQ(test, refs_wobjroot_read(&vol->pc, &vol->cmap, t5.root,
						 REFS_TID_OBJECT2, &f5), 0);
	KUNIT_EXPECT_MEMEQ(test, &f0, &f5, sizeof(f0));
	KUNIT_EXPECT_EQ(test, f0.rows, set.off70);
	KUNIT_EXPECT_EQ(test, f0.one, set.root_one);
	KUNIT_EXPECT_EQ(test, f0.last_id, set.last_id);
	/* the parent-child table: one row, the bytes equal, flags as ours */
	{
		struct pcrows p = {};
		u8 key[32];

		info = (struct refs_tree_info){};
		KUNIT_ASSERT_EQ(test, refs_tree_iter(&tp, collect_pc, &p, &info), 0);
		KUNIT_EXPECT_EQ(test, info.rows, 1ULL);
		KUNIT_ASSERT_EQ(test, p.n, 1U);
		refs_pc_key(key, set.pc.parent, set.pc.child);
		KUNIT_EXPECT_MEMEQ(test, key, p.key, 32);
		KUNIT_EXPECT_MEMEQ(test, key, p.val, 32);
		KUNIT_EXPECT_EQ(test, p.flags, 0);
	}
	/* the bytes of the table-specific areas that no fact states */
	tsa_report(test, nm, vol, t0.root, REFS_TID_OBJECT);
	tsa_report(test, nm, vol, tp.root, 3);
	own_record(test, nm, vol, &set);
	free(a);
	free(b);
	close_image(vol, file, dev);
}

/* T035: every format capture */
static void wobj_grid_fmt(struct kunit *test)
{
	int i, n = 0;

	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set or empty");
	for (i = 0; i < nimages; i++) {
		if (!is_fmt(&images[i]))
			continue;
		one_fmt(test, &images[i]);
		n++;
	}
	if (!n)
		kunit_skip(test, "no format capture in the list");
	printf("        # %d format captures compared\n", n);
}

/* T003 to T005: the three fields on every image; +0x70 is the row count */
static void wobj_grid_root_fields(struct kunit *test)
{
	int i;
	u32 seen = 0, off = 0;

	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set or empty");
	for (i = 0; i < nimages; i++) {
		const struct image *im = &images[i];
		struct refs_dev *file = NULL, *dev = NULL;
		struct refs_volume *vol = open_image(test, im, &file, &dev);
		struct refs_wobjroot a, b;
		struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
				       .root = &vol->ck.roots[REFS_ROOT_OBJECT],
				       .table_id = REFS_TID_OBJECT,
				       .cmp = refs_cmp_obj_key };
		struct refs_tree_info info = {};
		u32 missing = 0, extra = 0;
		char nm[64];

		vname(im, nm, sizeof(nm));
		KUNIT_ASSERT_EQ(test, vol_fields(vol, REFS_ROOT_OBJECT, &a), 0);
		KUNIT_ASSERT_EQ(test, vol_fields(vol, REFS_ROOT_OBJECT2, &b), 0);
		/* both copies equal */
		KUNIT_EXPECT_MEMEQ(test, &a, &b, sizeof(a));
		KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, count_cb, NULL, &info), 0);
		/* 3.4 has no +0x78 and +0x88; 3.7 and 3.14 have 1 and a last ID */
		KUNIT_EXPECT_EQ(test, a.one, im->minor == 4 ? 0ULL : 1ULL);
		if (im->minor == 4)
			KUNIT_EXPECT_EQ(test, a.last_id, 0ULL);
		else
			KUNIT_EXPECT_GE(test, a.last_id, 0x700ULL);
		if (im->minor != 4)
			KUNIT_EXPECT_GE(test, a.last_id, a.highest >= 0x700 ? a.highest : 0);
		/* T005: +0x70 against the exact count of the leaf rows */
		if (a.rows != info.rows) {
			off++;
			printf("        # %s: +0x70 = %llu, leaf rows %llu\n", nm,
			       (unsigned long long)a.rows, (unsigned long long)info.rows);
		}
		/* T021: every directory has its parent-child row, and back */
		KUNIT_ASSERT_EQ(test, refs_pc_verify(&vol->pc, &vol->cmap,
						     &vol->ck.roots[REFS_ROOT_OBJECT],
						     &vol->ck.roots[REFS_ROOT_PARENT_CHILD],
						     &missing, &extra), 0);
		if (missing || extra)
			printf("        # %s: parent-child: %u missing, %u extra\n", nm,
			       missing, extra);
		KUNIT_EXPECT_EQ(test, missing, 0U);
		KUNIT_EXPECT_EQ(test, extra, 0U);
		seen++;
		close_image(vol, file, dev);
	}
	printf("        # %u images, +0x70 differs from the row count on %u\n", seen,
	       off);
	KUNIT_EXPECT_EQ(test, off, 0U);
}

/* T036: IDs and numbers taken from the capture without writing anything */
static void wobj_grid_dry_run(struct kunit *test)
{
	int i;

	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set or empty");
	for (i = 0; i < nimages; i++) {
		const struct image *im = &images[i];
		struct refs_dev *file = NULL, *dev = NULL;
		struct refs_volume *vol;
		const struct refs_wobj_policy *pol;
		struct refs_wids ids;
		struct refs_wobjroot a;
		u64 id, number, next;
		struct refs_object o;
		u8 key[16];
		struct rows *rs;
		struct refs_tree t;

		if (!is_fmt(im))
			continue;
		vol = open_image(test, im, &file, &dev);
		KUNIT_ASSERT_EQ(test, refs_wobj_policy_get(im->minor, &pol), 0);
		KUNIT_ASSERT_EQ(test, vol_ids(vol, &ids), 0);
		KUNIT_ASSERT_EQ(test, refs_wids_next_dir(&ids, &id), 0);
		/* the first new directory gets 0x701 on every version (F-WR-025) */
		KUNIT_EXPECT_EQ(test, id, 0x701ULL);
		refs_wids_abort(&ids);
		KUNIT_ASSERT_EQ(test, vol_fields(vol, REFS_ROOT_OBJECT, &a), 0);
		KUNIT_EXPECT_EQ(test, a.last_id, im->minor == 4 ? 0ULL : 0x700ULL);
		/* the first file of the root directory (F-WR-026) */
		rs = calloc(1, sizeof(*rs));
		KUNIT_ASSERT_NOT_NULL(test, rs);
		t = (struct refs_tree){ .pc = &vol->pc, .cmap = &vol->cmap,
					.root = &vol->ck.roots[REFS_ROOT_OBJECT],
					.table_id = REFS_TID_OBJECT, .cmp = refs_cmp_obj_key };
		refs_wobj_key(key, 0x600);
		KUNIT_ASSERT_EQ(test, refs_tree_lookup(&t, key, 16, collect_row, rs, NULL),
				0);
		KUNIT_ASSERT_EQ(test, rs->n, 1U);
		{
			u64 counter = 0;
			bool has;

			KUNIT_ASSERT_EQ(test, refs_wobj_fields(rs->r[0].val, rs->r[0].vlen,
							       NULL, &has, &counter), 0);
			KUNIT_ASSERT_TRUE(test, has);
			KUNIT_EXPECT_EQ(test, counter, 1ULL);
			KUNIT_ASSERT_EQ(test, refs_wids_next_file(pol, counter, &number,
								  &next), 0);
			KUNIT_EXPECT_EQ(test, number, im->minor == 4 ? 1ULL : 2ULL);
			KUNIT_EXPECT_EQ(test, next, 2ULL);
		}
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, 0x520, &o), 0);
		free(rs);
		close_image(vol, file, dev);
	}
}

static struct kunit_case refs_wobj_grid_test_cases[] = {
	KUNIT_CASE(wobj_grid_fmt),
	KUNIT_CASE(wobj_grid_root_fields),
	KUNIT_CASE(wobj_grid_dry_run),
	{}
};

static struct kunit_suite refs_wobj_grid_test_suite = {
	.name = "refs_wobj_grid",
	.test_cases = refs_wobj_grid_test_cases,
};

kunit_test_suite(refs_wobj_grid_test_suite);
