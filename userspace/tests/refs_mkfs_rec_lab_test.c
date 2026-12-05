// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_rec_lab_test.c - the rows of object 0x600 and object 0x520 that
 * refs_mkfs_rec_rows() builds against those of Windows' format grid (spec
 * 040 part G, F-WR-037, F-WR-043, F-WR-069, F-WR-095). Userspace only. The
 * image list comes from REFS_LAB_LIST (lines: path offset version
 * cluster-size dataset ...); without it the case is skipped. The images are
 * only read, and are expected values here: nothing of them feeds shipped
 * code.
 *
 * Every row built here must equal Windows' row: key, flags and value, down
 * to the fields of the embedded roots, the standard information and index
 * root +0x14 and +0x16. The build takes the time of Windows' own directory
 * record. Not compared: the bytes of the free gap of a
 * record (Windows leaves what was there).
 *
 * Bytes the facts call free are counted by kind and printed as "# FREE"
 * lines: the leftover bytes of the 3.4 0x38 value (data +0x10 to +0x47 and
 * +0x4A to +0x4D, F-WR-110), the padding of a 0x20 value (F-NS-004) and a
 * record whose times differ from those of the directory's own record (free
 * within the format run, F-WR-110); they do not fail the test. Every other
 * difference prints "# DIFF" and fails it.
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_le.h"
#include "refs_mkfs_rec.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_page.h"
#include "refs_user.h"
#include "refs_util.h"
#include "refs_volume.h"

#define MAX_IMAGES	32
#define MAX_FOUND	16
#define MAX_VAL		1024

struct image {
	char path[4096];
	u64 offset;
	unsigned int minor;
	unsigned int cs;
};

static struct image images[MAX_IMAGES];
static int nimages = -1;

static int load_list(void)
{
	const char *list = getenv("REFS_LAB_LIST");
	char line[8400], ver[16], ds[32], r1[4096], r2[4096];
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
		unsigned int major;

		r1[0] = 0;
		r2[0] = 0;
		if (sscanf(line, "%4095s %llu %15s %u %31s %4095s %4095s", im->path,
			   &off, ver, &im->cs, ds, r1, r2) >= 5 &&
		    sscanf(ver, "%u.%u", &major, &im->minor) == 2) {
			im->offset = off;
			nimages++;
		}
	}
	fclose(f);
	return nimages;
}

/* Bytes the facts call free: different on every capture */
enum gap {
	FREE_NAME34,	/* 3.4 0x38 data +0x10 to +0x47, +0x4A to +0x4D (F-WR-110) */
	FREE_PAD,	/* padding of a 0x20 value (F-NS-004) */
	FREE_TIME,	/* the four times of a record (F-WR-079, F-WR-110) */
	GAP_COUNT
};

static const char * const gap_what[GAP_COUNT] = {
	"leftover bytes of the 3.4 0x38 value (F-WR-110: free)",
	"padding of a 0x20 value (F-NS-004: free)",
	"a record time other than that of the directory's own record (F-WR-110: free within the format run)",
};

struct found_row {
	u8 key[64];
	u16 key_len;
	u8 val[MAX_VAL];
	u32 val_len;
	u16 flags;
};

struct found {
	struct found_row row[MAX_FOUND];
	u32 n;
	bool toobig;
};

struct lab {
	struct kunit *test;
	const char *label;
	u32 gaps[GAP_COUNT];
	u32 diffs;
	u32 rows;
	u32 records;
};

static void diff(struct lab *L, const char *fmt, ...) __printf(2, 3);

static void diff(struct lab *L, const char *fmt, ...)
{
	va_list ap;

	L->diffs++;
	printf("        # DIFF %s: ", L->label);
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	printf("\n");
}

static char gap_first[GAP_COUNT][160];

static void gap(struct lab *L, enum gap k, const char *where)
{
	if (!gap_first[k][0])
		snprintf(gap_first[k], sizeof(gap_first[k]), "%.60s of %.60s", where,
			 L->label);
	L->gaps[k]++;
}

static int row_cb(void *ctx, const struct refs_row *row)
{
	struct found *f = ctx;
	struct found_row *r;

	if (f->n >= MAX_FOUND || row->key_len > sizeof(r->key) ||
	    row->val_len > MAX_VAL) {
		f->toobig = true;
		return 0;
	}
	r = &f->row[f->n++];
	r->key_len = row->key_len;
	memcpy(r->key, row->key, row->key_len);
	r->val_len = row->val_len;
	memcpy(r->val, row->val, row->val_len);
	r->flags = row->flags;
	return 0;
}

static bool plausible(const u8 *val, u32 len)
{
	return len >= 0xF8 && refs_le16(val + 4) == 0x28 &&
	       refs_le32(val) > 0x30 && refs_le32(val) < 0x300;
}

static bool is_name_attr(const u8 *key, u16 len, u32 minor)
{
	if (len < 8 + 6)
		return false;
	if (minor == 4)
		return refs_le16(key + 8) == 0x38;
	return len >= 8 + 8 && refs_le16(key + 8 + 4) == 0x39;
}

static void cmp_emb(struct lab *L, const char *path, const u8 *bv, u32 blen,
		    const u8 *fv, u32 flen, u32 minor, int depth);

/* One row of a record's table: key, flags, value, nested roots */
static void cmp_attr(struct lab *L, const char *path, const struct refs_row *b,
		     const struct refs_row *f, u32 minor, int depth)
{
	if (b->key_len != f->key_len || memcmp(b->key, f->key, b->key_len)) {
		diff(L, "%s: key differs (len %u / %u)", path, b->key_len, f->key_len);
		return;
	}
	if (b->flags != f->flags) {
		diff(L, "%s: flags 0x%x / 0x%x", path, b->flags, f->flags);
		return;
	}
	if (plausible(b->val, b->val_len) && plausible(f->val, f->val_len)) {
		if (depth < 3)
			cmp_emb(L, path, b->val, b->val_len, f->val, f->val_len,
				minor, depth + 1);
		return;
	}
	if (b->val_len != f->val_len) {
		diff(L, "%s: value length %u / %u", path, b->val_len, f->val_len);
		return;
	}
	if (minor == 4 && is_name_attr(b->key, b->key_len, minor) &&
	    b->val_len >= 12 + 0x50) {
		/* the 0x38 value: header, data +0x00 to +0x0F, +0x48, +0x50 on */
		const u32 d = 12;

		u32 k;

		for (k = 0; k < b->val_len; k++) {
			bool fr = (k >= d + 0x10 && k < d + 0x48) ||
				  (k >= d + 0x4A && k < d + 0x4E);

			if (!fr && b->val[k] != f->val[k])
				break;
		}
		if (k < b->val_len)
			diff(L, "%s: 0x38 value byte +0x%x: built 0x%x, found 0x%x",
			     path, k, b->val[k], f->val[k]);
		else if (memcmp(b->val + d + 0x10, f->val + d + 0x10, 0x38) ||
			 memcmp(b->val + d + 0x4A, f->val + d + 0x4A, 4))
			gap(L, FREE_NAME34, path);
		return;
	}
	if (memcmp(b->val, f->val, b->val_len))
		diff(L, "%s: value bytes differ", path);
}

/* The standard information of a record (F-REC-009 to F-REC-026, F-WR-110) */
static void cmp_std(struct lab *L, const char *path, const u8 *bv, const u8 *fv)
{
	const u8 *b = bv + 0x28, *f = fv + 0x28;
	u32 off;

	/* the build takes the time of Windows' own directory record */
	if (memcmp(b, f, 0x20))
		gap(L, FREE_TIME, path);
	for (off = 0x20; off < 0x80; off += 4) {
		u32 x = refs_le32(b + off), y = refs_le32(f + off);

		if (x != y)
			diff(L, "%s: std +0x%x: built 0x%x, found 0x%x", path, off, x, y);
	}
}

static void cmp_emb(struct lab *L, const char *path, const u8 *bv, u32 blen,
		    const u8 *fv, u32 flen, u32 minor, int depth)
{
	struct refs_page *bp = refs_zalloc(sizeof(*bp)), *fp = refs_zalloc(sizeof(*fp));
	bool same_shape = true, record;
	u32 i;

	KUNIT_ASSERT_TRUE(L->test, bp && fp);
	L->records++;
	if (blen != flen) {
		diff(L, "%s: size %u / %u", path, blen, flen);
		goto out;
	}
	if (refs_node_embedded(bp, bv, blen, 0, 0) ||
	    refs_node_embedded(fp, fv, flen, 0, 0)) {
		diff(L, "%s: an embedded root does not parse", path);
		goto out;
	}
	if (bp->schema != fp->schema || bp->nrows != fp->nrows ||
	    bp->node_flags != fp->node_flags || bp->ihdr != fp->ihdr ||
	    bp->level != fp->level || bp->pages_below != fp->pages_below ||
	    bp->tree_rows != fp->tree_rows ||
	    refs_le16(bv + 0x14) != refs_le16(fv + 0x14) ||
	    refs_le16(bv + 0x04) != refs_le16(fv + 0x04) ||
	    refs_le16(bv + 0x06) != refs_le16(fv + 0x06) ||
	    refs_le32(bv) != refs_le32(fv)) {
		diff(L, "%s: schema %x/%x rows %u/%u flags %x/%x ihdr %x/%x pb %llu/%llu",
		     path, bp->schema, fp->schema, bp->nrows, fp->nrows,
		     bp->node_flags, fp->node_flags, bp->ihdr, fp->ihdr,
		     (unsigned long long)bp->pages_below,
		     (unsigned long long)fp->pages_below);
		goto out;
	}
	if (refs_le16(bv + 0x16) != refs_le16(fv + 0x16))
		diff(L, "%s: root +0x16 %u / %u", path, refs_le16(bv + 0x16),
		     refs_le16(fv + 0x16));
	record = bp->schema != 0x1A0 && bp->schema != 0x200;
	if (record)
		cmp_std(L, path, bv, fv);
	else if (memcmp(bv + 0x28, fv + 0x28, bp->ihdr - 0x28))
		diff(L, "%s: stream table summary differs", path);
	for (i = 0; i < bp->nrows; i++) {
		struct refs_row b, f;

		refs_page_row(bp, i, &b);
		refs_page_row(fp, i, &f);
		if (b.key_len != f.key_len || b.val_len != f.val_len)
			same_shape = false;
	}
	if (same_shape && (refs_le32(bv + bp->ihdr + 8) != refs_le32(fv + bp->ihdr + 8) ||
			   bp->kidx != fp->kidx))
		diff(L, "%s: free gap %u / %u", path, refs_le32(bv + bp->ihdr + 8),
		     refs_le32(fv + bp->ihdr + 8));
	for (i = 0; i < bp->nrows; i++) {
		struct refs_row b, f;
		char sub[96];

		refs_page_row(bp, i, &b);
		refs_page_row(fp, i, &f);
		snprintf(sub, sizeof(sub), "%s/row%u", path, i);
		cmp_attr(L, sub, &b, &f, minor, depth);
	}
out:
	refs_page_put(bp);
	refs_page_put(fp);
}

/* The padding of a 0x20 value behind the name (F-NS-004) */
static void cmp_id_value(struct lab *L, const char *path, const struct refs_row *b,
			 const struct found_row *f)
{
	u32 name_end;

	if (b->val_len != f->val_len) {
		diff(L, "%s: value length %u / %u", path, b->val_len, f->val_len);
		return;
	}
	name_end = 12 + refs_le16(b->val + 10);
	if (name_end > b->val_len || memcmp(b->val, f->val, name_end)) {
		diff(L, "%s: 0x20 value differs", path);
		return;
	}
	if (memcmp(b->val + name_end, f->val + name_end, b->val_len - name_end))
		gap(L, FREE_PAD, path);
}

static void cmp_table(struct lab *L, u64 obj, const struct refs_mkfs_recrows *rr,
		      const struct found *fd, u32 minor)
{
	u32 i;

	if (rr->n != fd->n) {
		diff(L, "obj 0x%llx: %u rows built, %u found", (unsigned long long)obj,
		     rr->n, fd->n);
		return;
	}
	for (i = 0; i < rr->n; i++) {
		const struct refs_row *b = &rr->rows[i];
		const struct found_row *f = &fd->row[i];
		char path[64];
		struct refs_row fr = { .key = f->key, .key_len = f->key_len,
				       .val = f->val, .val_len = f->val_len,
				       .flags = f->flags };

		L->rows++;
		snprintf(path, sizeof(path), "0x%llx/key%04x/%u",
			 (unsigned long long)obj, refs_le16(b->key), i);
		if (b->key_len != f->key_len || memcmp(b->key, f->key, b->key_len)) {
			diff(L, "%s: key differs (len %u / %u)", path, b->key_len,
			     f->key_len);
			continue;
		}
		if (b->flags != f->flags) {
			diff(L, "%s: flags 0x%x / 0x%x", path, b->flags, f->flags);
			continue;
		}
		if (refs_le16(b->key) == 0x20)
			cmp_id_value(L, path, b, f);
		else
			cmp_emb(L, path, b->val, b->val_len, fr.val, fr.val_len,
				minor, refs_le16(b->key) == 0x10 ? 0 : 1);
	}
}

static void lab_rows_against_grid(struct kunit *test)
{
	static const u64 objs[] = { 0x600, 0x520 };
	struct lab tot = { .test = test };
	u32 k;
	int im, bad_images = 0, done = 0;

	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set (make itest)");
	for (im = 0; im < nimages; im++) {
		struct refs_dev *file = NULL, *slice = NULL;
		struct refs_volume *vol = NULL;
		struct refs_ns *ns = NULL;
		struct image *img = &images[im];
		u32 o;
		u8 vbr[512];
		int ret;

		if (img->minor != 4 && img->minor != 7 && img->minor != 14)
			continue;
		KUNIT_ASSERT_EQ(test, refs_filedev_open(img->path, &file), 0);
		/* a list entry may name the partition offset of a disk image */
		ret = refs_dev_read(file, img->offset, vbr, sizeof(vbr));
		if (ret || memcmp(vbr + 3, "ReFS", 4))
			img->offset = 0;
		ret = refs_slicedev_create(file, img->offset, &slice);
		if (!ret)
			ret = refs_volume_open(slice, NULL, &vol);
		if (ret) {
			printf("        # %s: not opened (%d), skipped\n", img->path, ret);
			bad_images++;
			continue;
		}
		KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
		for (o = 0; o < ARRAY_SIZE(objs); o++) {
			struct lab L = { .test = test };
			struct refs_object obj;
			struct refs_tree t = {};
			struct found *fd = refs_zalloc(sizeof(*fd));
			struct refs_mkfs_recrows rr;
			struct refs_mkfs_rec_in in = { .v = &vol->vbr };
			char label[160];
			struct refs_page *rp = NULL;

			KUNIT_ASSERT_NOT_NULL(test, fd);
			snprintf(label, sizeof(label), "%.100s 3.%u c%u obj 0x%llx", img->path,
				 img->minor, vol->vbr.cluster_size,
				 (unsigned long long)objs[o]);
			L.label = label;
			if (refs_obj_lookup(vol, objs[o], &obj)) {
				diff(&L, "object not found");
				goto next;
			}
			/* the table root page's +0x14 and +0x16 (F-WR-037) */
			if (refs_page_read(&vol->pc, &vol->cmap, &obj.root, objs[o],
					   REFS_PAGE_ROOT, &rp)) {
				diff(&L, "table root not read");
				goto next;
			}
			if (refs_le16(rp->data + REFS_HDR_SIZE + 0x14) != 2 ||
			    refs_le16(rp->data + REFS_HDR_SIZE + 0x16) !=
			    refs_mkfs_rec_table16(&vol->vbr, objs[o], in.integrity))
				diff(&L, "table root +0x14 %u, +0x16 %u: built 2, %u",
				     refs_le16(rp->data + REFS_HDR_SIZE + 0x14),
				     refs_le16(rp->data + REFS_HDR_SIZE + 0x16),
				     refs_mkfs_rec_table16(&vol->vbr, objs[o], in.integrity));
			refs_page_put(rp);
			t.pc = &vol->pc;
			t.cmap = &vol->cmap;
			t.root = &obj.root;
			t.table_id = objs[o];
			t.cmp = refs_ns_key_cmp;
			t.cmp_ctx = ns->upcase;
			KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, row_cb, fd, NULL), 0);
			if (fd->toobig || !fd->n) {
				diff(&L, "table not read (%u rows)", fd->n);
				goto next;
			}
			/* the time and -I of Windows' own record */
			in.filetime = refs_le64(fd->row[0].val + 0x28);
			in.integrity = refs_le32(fd->row[0].val + 0x28 + 0x20) & 0x8000;
			ret = refs_mkfs_rec_rows(&in, objs[o], &rr);
			if (ret) {
				diff(&L, "refs_mkfs_rec_rows() = %d", ret);
				goto next;
			}
			cmp_table(&L, objs[o], &rr, fd, img->minor);
			refs_mkfs_rec_free(&rr);
			done++;
next:
			for (k = 0; k < GAP_COUNT; k++)
				tot.gaps[k] += L.gaps[k];
			tot.diffs += L.diffs;
			tot.rows += L.rows;
			tot.records += L.records;
			refs_free(fd);
		}
		refs_ns_close(ns);
		refs_volume_close(vol);
		refs_dev_put(slice);
	}
	for (k = 0; k < GAP_COUNT; k++)
		if (tot.gaps[k])
			printf("        # FREE %u x: %s (first at %s)\n", tot.gaps[k],
			       gap_what[k], gap_first[k]);
	printf("        # %d tables built, %u rows, %u embedded roots compared\n",
	       done, tot.rows, tot.records);
	printf("        # %u differences, %d images not opened\n", tot.diffs,
	       bad_images);
	if (!done)
		kunit_skip(test, "no image opened");
	KUNIT_EXPECT_EQ(test, tot.diffs, 0);
}

static struct kunit_case refs_mkfs_rec_lab_test_cases[] = {
	KUNIT_CASE(lab_rows_against_grid),
	{}
};

static struct kunit_suite refs_mkfs_rec_lab_test_suite = {
	.name = "refs_mkfs_rec_lab",
	.test_cases = refs_mkfs_rec_lab_test_cases,
};

kunit_test_suite(refs_mkfs_rec_lab_test_suite);
