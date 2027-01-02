// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wns_grid_test.c - the namespace writer against Windows volumes
 * (spec 034): the key order of the EXP-015 names with the upcase table of
 * a real 3.14 volume (T008, F-NS-027, F-NS-028, F-NS-034, F-NS-035); new
 * file and directory records against records Windows wrote on the base
 * images (T009, T010: every stated field, times, the USN fields and a
 * directory's counter masked); the directory rows rebuilt from what they
 * name (T011: keys, named and forwarding 0x20 values, reference values
 * equal to the records they name); create on copies of the base images
 * (T017: number, counter, parent times, the reference row of the parent,
 * EEXIST, the strict checker).
 * Userspace only; skipped without REFS_LAB_LIST.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>

#include <kunit/test.h>

#include "refs_alloc.h"
#include "refs_cont.h"
#include "refs_wext.h"
#include "refs_wgate.h"
#include "refs_wnode.h"
#include "refs_alloc_load.h"
#include "refs_btree.h"
#include "refs_le.h"
#include "refs_obj.h"
#include "refs_attr.h"
#include "refs_ns.h"
#include "refs_stream.h"
#include "refs_strict.h"
#include "refs_user.h"
#include "refs_wckpt.h"
#include "refs_wobj.h"
#include "refs_wpend.h"
#include "refs_wtx.h"
#include "refs_format.h"
#include "refs_wdirrow.h"
#include "refs_wname.h"
#include "refs_wns.h"
#include "refs_wrec.h"
#include "refs_wsd.h"
#include "refs_mkfs.h"
#include "refs_upgrade.h"

#define MAX_IMAGES	64

struct nimage {
	char path[4096];
	unsigned long long offset;
	unsigned int major, minor, cs;
	char dataset[32];
};

static struct nimage nimages[MAX_IMAGES];
static int nnimages = -1;

static int load_list(void)
{
	const char *list = getenv("REFS_LAB_LIST");
	char line[8400], ver[16];
	FILE *f;

	if (nnimages >= 0)
		return nnimages;
	nnimages = 0;
	if (!list)
		return 0;
	f = fopen(list, "r");
	if (!f)
		return 0;
	while (nnimages < MAX_IMAGES && fgets(line, sizeof(line), f)) {
		struct nimage *im = &nimages[nnimages];

		if (sscanf(line, "%4095s %llu %15s %u %31s", im->path,
			   &im->offset, ver, &im->cs, im->dataset) == 5 &&
		    sscanf(ver, "%u.%u", &im->major, &im->minor) == 2)
			nnimages++;
	}
	fclose(f);
	return nnimages;
}

/* An opened image: device, volume and namespace */
struct nopen {
	struct refs_dev *dev;
	struct refs_volume *vol;
	struct refs_ns *ns;
};

static int nopen(const struct nimage *im, struct nopen *o)
{
	struct refs_dev *file = NULL;
	int ret;

	memset(o, 0, sizeof(*o));
	ret = refs_filedev_open(im->path, &file);
	if (ret)
		return ret;
	ret = refs_slicedev_create(file, im->offset, &o->dev);
	if (ret)
		return ret;
	ret = refs_volume_open(o->dev, NULL, &o->vol);
	if (!ret)
		ret = refs_ns_open(o->vol, &o->ns);
	return ret;
}

static void nclose(struct nopen *o)
{
	refs_ns_close(o->ns);
	refs_volume_close(o->vol);
	refs_dev_put(o->dev);
}

/* The first image of 3.@minor with cluster size @cs and dataset @ds */
static const struct nimage *find_image(u32 minor, u32 cs, const char *ds)
{
	int i, n = load_list();

	for (i = 0; i < n; i++)
		if (nimages[i].major == 3 && nimages[i].minor == minor &&
		    nimages[i].cs == cs && !strcmp(nimages[i].dataset, ds))
			return &nimages[i];
	return NULL;
}

/* ---- T008: key order of the EXP-015 names ---------------------------- */

#define NK_MAX	8

struct nkey {
	u16 u[NK_MAX];
	u8 n;
};

/* F-NS-034: the case-insensitive directory of EXP-015, in key order */
static const struct nkey order_034[] = {
	{ { 'a' }, 1 }, { { 'a', '_' }, 2 }, { { 'c', 's' }, 2 },
	{ { 'h', '1' }, 2 }, { { 'h', '1', '-', 'l', 'i', 'n', 'k' }, 7 },
	{ { 'h', '2' }, 2 }, { { 'h', '2', '-', 'l', 'i', 'n', 'k' }, 7 },
	{ { 'h', '3' }, 2 }, { { 'h', '3', '-', 'l', 'i', 'n', 'k' }, 7 },
	{ { 'q', 0xD83D, 0xDE00 }, 3 }, { { 'q', 0xE000 }, 2 },
	{ { 'x' }, 1 }, { { 'x', '0' }, 2 }, { { 'x', '0', '0' }, 3 },
	{ { 'z' }, 1 }, { { '[' }, 1 }, { { '_' }, 1 }, { { 0xE4 }, 1 },
	{ { 0xFF }, 1 }, { { 0x100 }, 1 }, { { 0xD83D, 0xDE00 }, 2 },
	{ { 0xE000 }, 1 }, { { 0xFF41 }, 1 },
};

/* F-NS-035: the case-sensitive subdirectory of EXP-015, in key order */
static const struct nkey order_035[] = {
	{ { 'A' }, 1 }, { { 'a' }, 1 }, { { 'A', 'B' }, 2 },
	{ { 'A', 'b' }, 2 }, { { 'a', 'B' }, 2 }, { { 'a', 'b' }, 2 },
	{ { 'a', '_' }, 2 }, { { 0xC4 }, 1 }, { { 0xE4 }, 1 },
	{ { 0xFF21 }, 1 }, { { 0xFF41 }, 1 },
};

/* A 0x30 name row key: u16 0x30, u16 sub-type 1, the name (F-NS-003) */
static u16 name_key(const struct nkey *k, u8 *out)
{
	u32 i;

	refs_put_le16(out, 0x30);
	refs_put_le16(out + 2, 1);
	for (i = 0; i < k->n; i++)
		refs_put_le16(out + 4 + 2 * i, k->u[i]);
	return 4 + 2 * k->n;
}

static void check_order(struct kunit *test, const u16 *up,
			const struct nkey *keys, u32 n, bool cs)
{
	u8 a[4 + 2 * NK_MAX], b[4 + 2 * NK_MAX];
	u32 i;

	for (i = 0; i + 1 < n; i++) {
		u16 al = name_key(&keys[i], a), bl = name_key(&keys[i + 1], b);
		bool eq_ci = refs_wname_equal(up, a + 4, keys[i].n, b + 4,
					      keys[i + 1].n, false);
		int res = 0;

		/* the stored order is the reader's comparator (F-NS-027) */
		KUNIT_ASSERT_EQ(test, refs_ns_key_cmp(up, a, al, b, bl, &res), 0);
		KUNIT_EXPECT_EQ_MSG(test, res < 0, true, "pair %u (%s)", i,
				    cs ? "F-NS-035" : "F-NS-034");
		/* no two names of a directory are one name to the writer */
		KUNIT_EXPECT_FALSE(test, refs_wname_equal(up, a + 4,
							  keys[i].n, b + 4,
							  keys[i + 1].n, true));
		if (!cs) {
			KUNIT_EXPECT_EQ_MSG(test, eq_ci, false, "pair %u", i);
			continue;
		}
		/* ties after upcasing sort by raw units (F-NS-028) */
		KUNIT_ASSERT_EQ(test, refs_ns_key_cmp_nocase(up, a, al, b, bl,
							     &res), 0);
		KUNIT_EXPECT_EQ(test, res == 0, eq_ci);
	}
}

/*
 * F-BTREE-070 (corrected 2026-12-06): the 0x39 name rows of one parent in
 * the order Windows stored them (3.14, a case-sensitive folder), names as
 * little-endian u32 words; named streams (sub-key 0x05) as UTF-16 units
 */
static const char * const order_070[] = {
	"x", "aB", "aaaaaaaab", "aaaaaaaba", "ba", "bac", "baaaaaaaa", "Ab",
	"ab", "abc", "abdc", "abcd", "abcde", "abcdz", "bbcda", "cba", "acb",
	"dcba", "zzzzb",
};

static u16 n39_key(const char *nm, u64 parent, u8 *buf, u32 room)
{
	struct refs_row r;
	u8 name[64];
	u16 n;

	for (n = 0; nm[n]; n++)
		refs_put_le16(name + 2 * n, (u8)nm[n]);
	if (refs_wrec_name_row(14, parent, name, n, NULL, &r, buf, room))
		return 0;
	return r.key_len;
}

/* A compact composite key with a name sub-key 0x05 (type 0xB0) */
static u16 n05_key(const char *nm, u8 *k)
{
	u16 n;

	memset(k, 0, 16);
	refs_put_le16(k + 8, 2);
	refs_put_le16(k + 10, 0x8000);
	refs_put_le16(k + 12, 0xB0);
	refs_put_le16(k + 14, 0x05);
	for (n = 0; nm[n]; n++)
		refs_put_le16(k + 16 + 2 * n, (u8)nm[n]);
	return 16 + 2 * n;
}

static void rec_order(struct kunit *test)
{
	static const char * const s05[] = { "Ab", "a", "aB", "ab", "abc", "b" };
	u8 *a = malloc(REFS_WREC_ROWBUF), *b = malloc(REFS_WREC_ROWBUF);
	u16 al, bl;
	u32 i;
	int res;

	KUNIT_ASSERT_TRUE(test, a && b);
	for (i = 0; i + 1 < ARRAY_SIZE(order_070); i++) {
		al = n39_key(order_070[i], 0x705, a, REFS_WREC_ROWBUF);
		bl = n39_key(order_070[i + 1], 0x705, b, REFS_WREC_ROWBUF);
		KUNIT_ASSERT_TRUE(test, al && bl);
		res = 0;
		KUNIT_ASSERT_EQ(test, refs_wns_rec_key_cmp(NULL, a, al, b, bl,
							   &res), 0);
		KUNIT_EXPECT_EQ_MSG(test, res < 0, true, "0x39 %s, %s", order_070[i],
				    order_070[i + 1]);
	}
	/* the parent first */
	al = n39_key("zzzzb", 0x704, a, REFS_WREC_ROWBUF);
	bl = n39_key("x", 0x705, b, REFS_WREC_ROWBUF);
	KUNIT_ASSERT_EQ(test, refs_wns_rec_key_cmp(NULL, a, al, b, bl, &res), 0);
	KUNIT_EXPECT_LT(test, res, 0);
	for (i = 0; i + 1 < ARRAY_SIZE(s05); i++) {
		al = n05_key(s05[i], a);
		bl = n05_key(s05[i + 1], b);
		KUNIT_ASSERT_EQ(test, refs_wns_rec_key_cmp(NULL, a, al, b, bl,
							   &res), 0);
		KUNIT_EXPECT_EQ_MSG(test, res < 0, true, "0x05 %s, %s", s05[i],
				    s05[i + 1]);
	}
	free(a);
	free(b);
}

static void wns_key_order(struct kunit *test)
{
	const struct nimage *im = find_image(14, 4096, "base");
	struct nopen o;

	rec_order(test);
	if (!im)
		kunit_skip(test, "no 3.14 base image in REFS_LAB_LIST");
	KUNIT_ASSERT_EQ(test, nopen(im, &o), 0);
	/* the volume's table keeps U+00FF as it is (F-NS-034) */
	KUNIT_EXPECT_EQ(test, o.ns->upcase[0xFF], 0xFF);
	check_order(test, o.ns->upcase, order_034, ARRAY_SIZE(order_034),
		    false);
	check_order(test, o.ns->upcase, order_035, ARRAY_SIZE(order_035), true);
	/* the ties of F-NS-035 are one name in a case-insensitive directory */
	KUNIT_EXPECT_TRUE(test, o.ns->upcase['a'] == 'A' &&
			  o.ns->upcase[0xE4] == 0xC4 &&
			  o.ns->upcase[0xFF41] == 0xFF21);
	nclose(&o);
}

/* ---- T009, T010: new records against Windows' records ----------------- */

#define SI0	0x28	/* the standard information in a record (F-REC-009) */

/*
 * Equal but for: the times and the USN fields (operation values), a
 * directory's counter at +0x58 (F-REC-022), the free gap (free space,
 * F-BTREE-062), the delta-key form Windows 3.14 uses on some nodes (node
 * flag 0x08, the key index high halves and the base key, F-BTREE-060; the
 * writer writes plain nodes, F-WR-077), and where in the row area a row
 * sits: the rows are compared in key-index order (Windows placed the
 * `$I30` row of a 3.7 directory before its name row; the writer places
 * them in key order, F-WR-095). Returns the first differing offset of
 * ours, or -1.
 */
static long rec_diff(const u8 *ours, const u8 *theirs, u32 len, bool dir)
{
	u8 *a = malloc(len), *b = malloc(len);
	u32 ih = REFS_REC_IHDR_OFF, n, i, k;
	long at = -1;

	if (!a || !b)
		goto out;
	memcpy(a, ours, len);
	memcpy(b, theirs, len);
	memset(a + SI0, 0, 0x20);
	memset(b + SI0, 0, 0x20);
	memset(a + SI0 + REFS_WREC_SI_USN, 0, 0x10);
	memset(b + SI0 + REFS_WREC_SI_USN, 0, 0x10);
	if (dir) {
		memset(a + SI0 + REFS_WREC_SI_NUMBER, 0, 8);
		memset(b + SI0 + REFS_WREC_SI_NUMBER, 0, 8);
	}
	b[ih + REFS_IHDR_NODE_FLAGS_OFF] &= ~0x08;
	memset(b + ih + 0x18, 0, 8);
	/* the index root and header, the standard information */
	for (i = 0; i < ih + REFS_IHDR_SIZE; i++)
		if (a[i] != b[i]) {
			at = i;
			goto out;
		}
	n = refs_le32(a + ih + REFS_IHDR_ROW_COUNT_OFF);
	k = ih + refs_le32(a + ih + REFS_IHDR_KIDX_START_OFF);
	for (i = 0; i < n; i++) {
		u32 ka = k + 4 * i, kb = ih + refs_le32(b + ih +
					REFS_IHDR_KIDX_START_OFF) + 4 * i;
		u32 ra, rb, la, lb;

		if (ka + 4 > len || kb + 4 > len) {
			at = ka;
			goto out;
		}
		ra = ih + refs_le16(a + ka);
		rb = ih + refs_le16(b + kb);
		la = ra + 4 <= len ? refs_le32(a + ra) : 0;
		lb = rb + 4 <= len ? refs_le32(b + rb) : 0;
		if (la && la == lb && ra + la <= len && rb + lb <= len &&
		    la >= 0x10) {
			/* 3.4 0x38 +0x4A to +0x4D: leftover bytes (F-WR-043) */
			u32 ko = refs_le16(a + ra + REFS_ROW_KEY_OFF_OFF);
			u32 vo = refs_le16(a + ra + REFS_ROW_VAL_OFF_OFF);
			u32 vl = refs_le32(a + ra + REFS_ROW_VAL_LEN_OFF);

			if (refs_le16(a + ra + REFS_ROW_KEY_LEN_OFF) == 0x0E &&
			    ko + 0x0E <= la &&
			    refs_le16(a + ra + ko + 8) == 0x38 &&
			    vo + vl <= la && vl >= 12 + 0x4E &&
			    refs_le16(b + rb + REFS_ROW_VAL_OFF_OFF) == vo) {
				memset(a + ra + vo + 12 + 0x4A, 0, 4);
				memset(b + rb + vo + 12 + 0x4A, 0, 4);
			}
		}
		if (!la || la != lb || ra + la > len || rb + lb > len ||
		    memcmp(a + ra, b + rb, la)) {
			at = ra;
			if (getenv("WNS_DEBUG")) {
				u32 j = 0;

				while (la && j < la && j < lb && a[ra + j] == b[rb + j])
					j++;
				printf("        # row %u: %u %u bytes, diff +0x%x: %02x %02x\n",
				       i, la, lb, j, j < la ? a[ra + j] : 0,
				       j < lb ? b[rb + j] : 0);
				for (j = 0; j + 8 <= lb; j += 8)
					printf("        #  +%02x %016llx %016llx\n", j,
					       (unsigned long long)refs_le64(a + ra + j),
					       (unsigned long long)refs_le64(b + rb + j));
				for (j = 0; j < 0x20; j += 8)
					printf("        #  si+%02x %016llx\n", j,
					       (unsigned long long)refs_le64(theirs + SI0 + j));
			}
			goto out;
		}
	}
out:
	free(a);
	free(b);
	return at;
}

/* Resolve an ASCII path (refs_ns_resolve() takes UTF-16LE) */
static int resolve(struct nopen *o, const char *path, struct refs_entry *e,
		   u8 *nb)
{
	u8 p[128];
	u32 i, n = strlen(path);

	if (n > sizeof(p) / 2)
		return -EINVAL;
	for (i = 0; i < n; i++)
		refs_put_le16(p + 2 * i, (u8)path[i]);
	return refs_ns_resolve(o->ns, p, n, e, nb);
}

static int found_rec(struct nopen *o, const char *path, struct refs_entry *e,
		     u8 *nb, struct refs_recval *rv)
{
	int ret = resolve(o, path, e, nb);

	return ret ? ret : refs_ns_record(o->ns, e, rv);
}

/* sizes/size-0.bin: an empty file Windows made, never written */
static void rec_file(struct kunit *test, struct nopen *o, u32 minor)
{
	struct refs_wrec_new in = {};
	struct refs_recval rv;
	struct refs_entry e;
	u8 nb[512], *ours = malloc(REFS_WREC_MAX);
	u32 len = 0;
	long at;

	KUNIT_ASSERT_NOT_NULL(test, ours);
	KUNIT_ASSERT_EQ(test, found_rec(o, "sizes/size-0.bin", &e, nb, &rv),
			0);
	in.holder = rv.holder;
	in.time = rv.rec.t.creation;
	in.sd_hash = refs_le32(rv.val + SI0 + REFS_WREC_SI_SEC);
	in.sd_index = refs_le32(rv.val + SI0 + REFS_WREC_SI_SEC + 4);
	in.number = e.file_number;
	KUNIT_ASSERT_EQ(test, refs_wrec_new_file(&o->vol->vbr, &in, ours,
						 REFS_WREC_MAX, &len), 0);
	KUNIT_EXPECT_EQ(test, len, rv.len);
	KUNIT_EXPECT_EQ(test, len, minor == 4 ? 640u : minor == 7 ? 800u :
			312u);
	if (len == rv.len) {
		at = rec_diff(ours, rv.val, len, false);
		KUNIT_EXPECT_EQ_MSG(test, at, -1L, "3.%u file record at %ld",
				    minor, at);
	}
	refs_recval_free(&rv);
	free(ours);
}

/* deep/d01: a directory Windows made, against our new directory record */
static void rec_dir(struct kunit *test, struct nopen *o, u32 minor)
{
	static const u8 d01[6] = { 'd', 0, '0', 0, '1', 0 };
	struct refs_wrec_new in = {};
	struct refs_recval rv;
	struct refs_entry e, pe;
	u8 nb[512], *ours = malloc(REFS_WREC_MAX);
	u32 len = 0;
	long at;
	int ret;

	KUNIT_ASSERT_NOT_NULL(test, ours);
	KUNIT_ASSERT_EQ(test, resolve(o, "deep", &pe, nb), 0);
	KUNIT_ASSERT_EQ(test, found_rec(o, "deep/d01", &e, nb, &rv), 0);
	in.holder = rv.holder;
	in.parent = pe.dir_id;
	in.time = rv.rec.t.creation;
	in.sd_hash = refs_le32(rv.val + SI0 + REFS_WREC_SI_SEC);
	in.sd_index = refs_le32(rv.val + SI0 + REFS_WREC_SI_SEC + 4);
	in.name = d01;
	in.name_units = 3;
	if (minor == 4) {
		/*
		 * The base image's folders had their times set after they
		 * were made: the 0x38 row keeps the moment they were made
		 * (F-WR-043), the standard information times are masked
		 */
		u32 ih = REFS_REC_IHDR_OFF;
		const u8 *row = rv.val + ih + refs_le16(rv.val + ih +
				refs_le32(rv.val + ih + REFS_IHDR_KIDX_START_OFF));

		in.time = refs_le64(row + refs_le16(row + REFS_ROW_VAL_OFF_OFF) + 12 + 0x10);
	}
	ret = refs_wrec_new_dir(&o->vol->vbr, &in, ours, REFS_WREC_MAX, &len);
	KUNIT_ASSERT_EQ(test, ret, 0);
	KUNIT_EXPECT_EQ(test, len, rv.len);
	if (minor == 4 && len == rv.len) {
		/* +0x4A to +0x4D: leftover bytes of the base image's folders */
		u32 ih = REFS_REC_IHDR_OFF;
		u32 ro = ih + refs_le16(ours + ih +
				refs_le32(ours + ih + REFS_IHDR_KIDX_START_OFF));
		u32 rt = ih + refs_le16(rv.val + ih +
				refs_le32(rv.val + ih + REFS_IHDR_KIDX_START_OFF));

		memcpy(ours + ro + refs_le16(ours + ro + REFS_ROW_VAL_OFF_OFF) + 12 + 0x4A,
		       rv.val + rt + refs_le16(rv.val + rt + REFS_ROW_VAL_OFF_OFF) + 12 + 0x4A, 4);
	}
	/*
	 * 0x10000000: written at mkdir on 3.4/3.7, dropped when Windows
	 * rewrote the record (F-WR-043); the base image's folder was
	 * rewritten after it was made (its times were set, it got content)
	 */
	if (len == rv.len && minor != 14 &&
	    !(refs_le32(rv.val + SI0 + REFS_WREC_SI_ATTR) &
	      REFS_WREC_ATTR_DIR_FORM))
		refs_put_le32(ours + SI0 + REFS_WREC_SI_ATTR,
			      refs_le32(ours + SI0 + REFS_WREC_SI_ATTR) &
			      ~REFS_WREC_ATTR_DIR_FORM);
	if (len == rv.len) {
		at = rec_diff(ours, rv.val, len, true);
		KUNIT_EXPECT_EQ_MSG(test, at, -1L, "3.%u directory record at %ld",
				    minor, at);
	}
	refs_recval_free(&rv);
	free(ours);
}

static void wns_records(struct kunit *test)
{
	static const u32 minors[] = { 4, 7, 14 };
	u32 i, seen = 0;

	for (i = 0; i < ARRAY_SIZE(minors); i++) {
		const struct nimage *im = find_image(minors[i], 4096, "base");
		struct nopen o;

		if (!im)
			continue;
		KUNIT_ASSERT_EQ(test, nopen(im, &o), 0);
		rec_file(test, &o, minors[i]);
		rec_dir(test, &o, minors[i]);
		nclose(&o);
		seen++;
	}
	if (!seen)
		kunit_skip(test, "no 3.4, 3.7 or 3.14 base image in REFS_LAB_LIST");
}

/* ---- T011: directory rows rebuilt ------------------------------------- */

struct drow {
	u8 *key;
	u16 klen;
	u8 *val;
	u32 vlen;
};

struct dtab {
	struct drow *r;
	u32 n, max;
};

static int keep_row(void *ctx, const struct refs_row *row)
{
	struct dtab *t = ctx;
	struct drow *d;

	if (t->n == t->max) {
		u32 m = t->max ? 2 * t->max : 256;
		struct drow *nr = realloc(t->r, m * sizeof(*nr));

		if (!nr)
			return -ENOMEM;
		t->r = nr;
		t->max = m;
	}
	d = &t->r[t->n];
	d->key = malloc(row->key_len);
	d->val = malloc(row->val_len ? row->val_len : 1);
	if (!d->key || !d->val)
		return -ENOMEM;
	memcpy(d->key, row->key, row->key_len);
	memcpy(d->val, row->val, row->val_len);
	d->klen = row->key_len;
	d->vlen = row->val_len;
	t->n++;
	return 0;
}

static void dtab_free(struct dtab *t)
{
	u32 i;

	for (i = 0; i < t->n; i++) {
		free(t->r[i].key);
		free(t->r[i].val);
	}
	free(t->r);
}

static int dir_rows(struct nopen *o, u64 dir, struct dtab *t)
{
	struct refs_object obj;
	struct refs_tree tr = {};
	int ret = refs_obj_lookup(o->vol, dir, &obj);

	if (ret)
		return ret;
	tr.pc = &o->vol->pc;
	tr.cmap = &o->vol->cmap;
	tr.root = &obj.root;
	tr.table_id = dir;
	tr.cmp = refs_ns_key_cmp;
	tr.cmp_ctx = o->ns->upcase;
	return refs_tree_iter(&tr, keep_row, t, NULL);
}

struct rstat {
	u32 named, fwd, refs, keys;
};

/* A reference row against the record it names (F-NS-010 to F-NS-017) */
static void one_ref(struct kunit *test, struct nopen *o, u64 dir,
		    const struct drow *d, u32 rlen, struct rstat *st)
{
	const struct refs_row row = { .key = d->key, .key_len = d->klen,
				      .val = d->val, .val_len = d->vlen };
	struct refs_wdir_ref r = {};
	struct refs_recval rv;
	struct refs_entry e;
	u8 ours[REFS_WDIR_REF_MAX];

	KUNIT_ASSERT_EQ(test, refs_ns_row_entry(&row, dir, &e), 0);
	if (refs_ns_record(o->ns, &e, &rv))
		return;
	r.number = refs_le64(d->val);
	r.dir = refs_le64(d->val + 8);
	r.times[0] = rv.rec.t.creation;
	r.times[1] = rv.rec.t.write;
	r.times[2] = rv.rec.t.change;
	r.times[3] = rv.rec.t.access;
	r.alloc = rv.rec.is_dir ? 0 : rv.rec.alloc_size;
	r.size = rv.rec.is_dir ? 0 : rv.rec.size;
	r.attr = rv.rec.attributes_raw |
		 (rv.rec.is_dir ? REFS_WREC_ATTR_DIR_FORM : 0);
	r.reparse = refs_le32(d->val + 0x44);
	KUNIT_ASSERT_EQ(test, refs_wdir_ref_val(rlen, &r, ours), 0);
	KUNIT_EXPECT_EQ(test, d->vlen, rlen);
	/* the EA size of 3.14 rows is copied, not built (F-NS-017) */
	if (rlen == REFS_WDIR_REF_MAX)
		memcpy(ours + 0x48, d->val + 0x48, 12);
	KUNIT_EXPECT_EQ_MSG(test, d->vlen == rlen && !memcmp(ours, d->val, rlen),
			    true, "reference row of dir 0x%llx",
			    (unsigned long long)dir);
	st->refs++;
	refs_recval_free(&rv);
}

static void one_row(struct kunit *test, struct nopen *o, u64 dir,
		    const struct drow *d, const struct refs_wns_policy *pol,
		    struct rstat *st)
{
	u8 k[REFS_WDIR_NAME_KEY_MAX], v[REFS_WDIR_NAMED_MAX];
	u16 type = refs_le16(d->key), kl;
	u32 vl;

	switch (type) {
	case REFS_WDIR_KEY_OWN:
		refs_wdir_own_key(k);
		KUNIT_EXPECT_EQ(test, d->klen, REFS_WDIR_OWN_KEY_LEN);
		KUNIT_EXPECT_EQ(test, memcmp(k, d->key, 4), 0);
		break;
	case REFS_WDIR_KEY_ID:
		refs_wdir_id_key(refs_le64(d->key + 8), k);
		KUNIT_EXPECT_EQ(test, memcmp(k, d->key, REFS_WDIR_ID_KEY_LEN),
				0);
		if (d->vlen == REFS_WDIR_FWD_LEN && refs_le64(d->val)) {
			refs_wdir_id_fwd(refs_le64(d->val),
					 refs_le64(d->val + 8),
					 refs_le64(d->val + 16), v);
			KUNIT_EXPECT_EQ(test, memcmp(v, d->val, 24), 0);
			st->fwd++;
			break;
		}
		/* the named form; the padding after the name is free */
		KUNIT_ASSERT_EQ(test, refs_wdir_id_named(d->val + 12,
							 refs_le16(d->val + 10) / 2,
							 v, &vl), 0);
		KUNIT_EXPECT_EQ(test, vl, d->vlen);
		KUNIT_EXPECT_EQ(test, memcmp(v, d->val, 12 + refs_le16(d->val +
								       10)), 0);
		st->named++;
		break;
	case REFS_WDIR_KEY_NAME:
		KUNIT_ASSERT_EQ(test, refs_wdir_name_key(refs_le16(d->key + 2),
							 d->key + 4,
							 (d->klen - 4) / 2, k,
							 &kl), 0);
		KUNIT_EXPECT_EQ(test, kl, d->klen);
		KUNIT_EXPECT_EQ(test, memcmp(k, d->key, kl), 0);
		if (refs_le16(d->key + 2) == REFS_WDIR_SUB_REF)
			one_ref(test, o, dir, d, pol->ref_row_len, st);
		break;
	case REFS_WDIR_KEY_REC40:
		refs_wdir_rec40_key(refs_le64(d->key + 8), dir, k);
		KUNIT_EXPECT_EQ(test, memcmp(k, d->key, REFS_WDIR_REC40_KEY_LEN),
				0);
		break;
	default:
		KUNIT_EXPECT_EQ_MSG(test, type, 0, "key type 0x%x", type);
	}
	st->keys++;
}

static void wns_dirrows(struct kunit *test)
{
	static const u32 minors[] = { 4, 7, 14 };
	static const char *const dirs[] = { "", "hardlinks", "sizes" };
	struct rstat st = {};
	u32 i, j, k, seen = 0;

	for (i = 0; i < ARRAY_SIZE(minors); i++) {
		const struct nimage *im = find_image(minors[i], 4096, "base");
		const struct refs_wns_policy *pol;
		struct nopen o;

		if (!im)
			continue;
		KUNIT_ASSERT_EQ(test, refs_wns_policy_get(minors[i], &pol), 0);
		KUNIT_ASSERT_EQ(test, nopen(im, &o), 0);
		for (j = 0; j < ARRAY_SIZE(dirs); j++) {
			struct refs_entry e;
			struct dtab t = {};
			u8 nb[512];
			u64 dir = REFS_NS_ROOT;

			if (*dirs[j]) {
				KUNIT_ASSERT_EQ(test, resolve(&o, dirs[j], &e, nb),
						0);
				dir = e.dir_id;
			}
			KUNIT_ASSERT_EQ(test, dir_rows(&o, dir, &t), 0);
			for (k = 0; k < t.n; k++)
				one_row(test, &o, dir, &t.r[k], pol, &st);
			dtab_free(&t);
		}
		nclose(&o);
		seen++;
	}
	if (!seen)
		kunit_skip(test, "no 3.4, 3.7 or 3.14 base image in REFS_LAB_LIST");
	printf("        # %u rows: %u named, %u forwarding, %u references\n",
	       st.keys, st.named, st.fwd, st.refs);
	KUNIT_EXPECT_GT(test, st.refs, 0u);
	KUNIT_EXPECT_GT(test, st.fwd, 0u);
}

/* ---- T017: create on copies of the base images ------------------------ */

/* The volume of @src from @off on, as a sparse file of its own */
static int copy_image(const char *src, unsigned long long off, char *dst,
		      size_t n)
{
	const char *dir = getenv("REFS_LAB_TMP");
	char cmd[9000];
	int fd;

	if (!dir)
		dir = getenv("TMPDIR");
	if (!dir)
		dir = "/tmp";
	snprintf(dst, n, "%s/refs-wns-XXXXXX", dir);
	fd = mkstemp(dst);
	if (fd < 0)
		return -1;
	close(fd);
	snprintf(cmd, sizeof(cmd),
		 "dd if='%s' of='%s' bs=1M iflag=skip_bytes skip=%llu conv=sparse status=none",
		 src, dst, off);
	return system(cmd);
}

/* The roots a checkpoint must carry anew (F-WR-022), untouched ones */
static int touch_required(struct refs_volume *vol, struct refs_wtx *tx)
{
	const struct refs_ver_rules *vr = refs_ver_rules(vol->vbr.minor);
	u32 need = refs_wckpt_required(vol->vbr.minor), i;
	int ret = 0;

	for (i = 0; !ret && i < REFS_CKPT_ROOT_COUNT; i++) {
		struct refs_wtx_tbl tbl;
		struct refs_wnode n;
		struct refs_pageref old, nw;

		if (!(need & REFS_WCKPT_ROOT(i)) || (vr->roots & (1U << i)) ||
		    (tx->changed & REFS_WCKPT_ROOT(i)))
			continue;
		ret = refs_wtx_global_tbl(i, &tbl);
		old = *refs_wtx_root(tx, i);
		if (!ret)
			ret = refs_wtx_load(tx, &tbl, &old, true, &n);
		if (!ret) {
			ret = refs_wtx_put(tx, &n, &old, &nw);
			if (ret)
				refs_wnode_release(&n);
		}
		if (!ret)
			ret = refs_wtx_set_root(tx, i, &nw);
	}
	return ret;
}

static u32 strict_errors(struct kunit *test, struct refs_volume *vol)
{
	struct refs_strict_report r = {};
	u32 e;

	KUNIT_ASSERT_EQ(test, refs_strict_run(vol, &r), 0);
	e = r.errors;
	refs_strict_free(&r);
	return e;
}

/* The checker's warnings: leaked clusters among them (S8, F-WR-038) */
static u32 strict_warnings(struct kunit *test, struct refs_volume *vol)
{
	struct refs_strict_report r = {};
	u32 w;

	KUNIT_ASSERT_EQ(test, refs_strict_run(vol, &r), 0);
	w = r.warnings;
	refs_strict_free(&r);
	return w;
}

static u16 asc16(const char *s, u8 *out)
{
	u16 n = 0;

	for (; *s; s++, n++)
		refs_put_le16(out + 2 * n, (u8)*s);
	return n;
}

#define T_CTIME	(op_time ? op_time : 0x01DB2C3D4E5F6071ULL)
#define T_RTIME	(op_time ? op_time : 0x01DB2C3D4E5F7182ULL)

/* The step replays run an operation at the time Windows did it */
static u64 op_time;

static int op_once(struct kunit *test, struct refs_dev *dev, const char *path,
		   const char *name, bool mkdir, struct refs_wns_new *nw,
		   u64 *dir);

enum wop { OP_CREATE, OP_MKDIR, OP_RENAME, OP_UNLINK, OP_RMDIR, OP_MOVE,
	   OP_LINK, OP_SETTIMES, OP_SETATTR, OP_SWRITE, OP_SDEL, OP_WRITE,
	   OP_SETSIZE, OP_TXVIEW, OP_SETCTR };

/* OP_WRITE: offset, bytes, length; OP_SETSIZE: the size (op_off) */
static u64 op_off;
static const u8 *op_wdata;
static u32 op_wlen;

/* OP_SWRITE: the stream's content (its name is the op's "to") */
static u8 op_sdata[140 * 1024];
static u32 op_ssize;

/* op_run(): a setattr of the same entry follows in the same transaction */
static bool op_then_setattr;

/* OP_TXVIEW: the folder it made */
static u64 op_txdir;

/* The pending deletes op_run() hands over (NULL: a fresh empty set) */
static struct refs_wpend *op_pend;

/* OP_SETCTR: the file number counter the folder @path gets */
static u64 op_ctr;

/* OP_SETTIMES: creation, write, access; OP_SETATTR: the attributes */
static u64 op_times[3];
static u32 op_attr;

/* OP_MOVE, OP_LINK: the directory moved or linked to (path) */
static const char *op_to_dir;

/*
 * A 3.4 volume upgraded to 3.7 or 3.14 (F-WR-125), simulated: boot sector
 * flag 0x20 cleared in memory after each open (F-VBR-022)
 */
static bool op_up34;

/* One transaction: one operation on @name in @path (rename: to @to) */
static int op_run(struct kunit *test, struct refs_dev *dev, const char *path,
		  const char *name, enum wop op, const char *to,
		  struct refs_wns_new *nw, u64 *dir)
{
	u8 nm2[128];
	u16 units2 = to ? asc16(to, nm2) : 0;
	struct refs_wids ids;
	struct refs_volume *vol = NULL;
	struct refs_alloc *al = calloc(1, sizeof(*al));
	struct refs_wtx *tx = calloc(1, sizeof(*tx));
	struct refs_walloc_ops ops;
	struct refs_wtx_opts opts = {};
	struct refs_wpend pend;
	struct refs_wns_ctx ns;
	struct refs_ns *rns = NULL;
	struct refs_entry e;
	u8 nb[512], nm[128];
	u16 units = asc16(name, nm);
	int ret;

	KUNIT_ASSERT_TRUE(test, al && tx);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	if (op_up34)
		vol->vbr.flags &= ~REFS_VBR_FLAG_LINKS;
	KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &rns), 0);
	{
		struct nopen o = { .vol = vol, .ns = rns };

		KUNIT_ASSERT_EQ(test, resolve(&o, path, &e, nb), 0);
	}
	*dir = e.dir_id;
	KUNIT_ASSERT_EQ(test, refs_alloc_open(vol, NULL, al), 0);
	refs_alloc_walloc_ops(&ops);
	KUNIT_ASSERT_EQ(test, refs_wtx_begin(tx, &vol->pc, &vol->cmap, &vol->sb,
					     &ops, al, &opts), 0);
	refs_wpend_init(&pend);
	memset(&ns, 0, sizeof(ns));
	ns.upcase = rns->upcase;
	ns.pend = op_pend ? op_pend : &pend;
	ns.vol = vol;
	KUNIT_ASSERT_EQ(test, refs_wids_open(&ids, &vol->pc, &vol->cmap,
					     &vol->ck.roots[REFS_ROOT_OBJECT],
					     &vol->ck.roots[REFS_ROOT_OBJECT2]),
			0);
	switch (op) {
	case OP_MKDIR:
		ret = refs_wns_mkdir(tx, &ns, &ids, *dir, nm, units, T_CTIME,
				     &nw->number);
		break;
	case OP_RENAME:
		ret = refs_wns_rename(tx, &ns, *dir, nm, units, nm2, units2,
				      T_RTIME);
		break;
	case OP_UNLINK:
		ret = refs_wns_unlink(tx, &ns, *dir, nm, units, T_RTIME);
		break;
	case OP_RMDIR:
		ret = refs_wns_rmdir(tx, &ns, *dir, nm, units, T_RTIME);
		break;
	case OP_MOVE: {
		struct nopen o = { .vol = vol, .ns = rns };
		struct refs_entry te;
		u8 tb[512];

		ret = resolve(&o, op_to_dir, &te, tb);
		if (!ret)
			ret = refs_wns_move(tx, &ns, *dir, nm, units, te.dir_id,
					    nm2, units2, T_RTIME);
		break;
	}
	case OP_SETCTR:
		ret = refs_wobj_set_counter(tx, *dir, op_ctr, ns.upcase);
		break;
	case OP_SETTIMES:
		ret = refs_wns_settimes(tx, &ns, *dir, nm, units, &op_times[0],
					&op_times[1], &op_times[2], T_RTIME);
		break;
	case OP_SETATTR:
		ret = refs_wns_setattr(tx, &ns, *dir, nm, units, op_attr,
				       T_RTIME);
		break;
	case OP_WRITE:
		ret = refs_wns_write(tx, &ns, *dir, nm, units, op_off, op_wdata,
				     op_wlen, T_RTIME);
		break;
	case OP_SETSIZE:
		ret = refs_wns_setsize(tx, &ns, *dir, nm, units, op_off, T_RTIME);
		break;
	case OP_SWRITE:
		ret = refs_wns_stream_write(tx, &ns, *dir, nm, units, nm2, units2,
					    op_sdata, op_ssize, T_RTIME);
		break;
	case OP_SDEL:
		ret = refs_wns_stream_delete(tx, &ns, *dir, nm, units, nm2,
					     units2, T_RTIME);
		break;
	case OP_LINK: {
		struct nopen o = { .vol = vol, .ns = rns };
		struct refs_entry te;
		u8 tb[512];

		ret = resolve(&o, op_to_dir, &te, tb);
		if (!ret)
			ret = refs_wns_link(tx, &ns, *dir, nm, units, te.dir_id,
					    nm2, units2, T_RTIME);
		break;
	}
	case OP_TXVIEW: {
		/*
		 * spec 038: names made and removed in the open transaction
		 * are looked up in its view (refs_wns_lookup()); a check-only
		 * unlink changes nothing
		 */
		struct refs_record r;
		struct refs_entry le;
		u8 lb[512];
		u32 nd;
		bool ch = false;

		ret = refs_wns_create(tx, &ns, *dir, nm, units, T_CTIME, nw);
		KUNIT_EXPECT_EQ(test, ret, 0);
		if (!ret)
			ret = refs_wns_mkdir(tx, &ns, &ids, *dir, nm2, units2,
					     T_CTIME, &op_txdir);
		KUNIT_EXPECT_EQ(test, ret, 0);
		if (ret)
			break;
		KUNIT_EXPECT_EQ(test, refs_wns_lookup(tx, &ns, *dir, nm, units,
						      &le, lb, &ch), 0);
		KUNIT_EXPECT_TRUE(test, ch);
		KUNIT_EXPECT_FALSE(test, le.is_dir);
		KUNIT_EXPECT_EQ(test, le.rec_err, 0);
		KUNIT_EXPECT_EQ(test, le.file_number, nw->number);
		KUNIT_EXPECT_EQ(test, refs_wns_lookup(tx, &ns, *dir, nm2, units2,
						      &le, lb, &ch), 0);
		KUNIT_EXPECT_TRUE(test, le.is_dir);
		KUNIT_EXPECT_EQ(test, le.dir_id, op_txdir);
		KUNIT_EXPECT_EQ(test, le.rec_err, 0);
		KUNIT_EXPECT_TRUE(test, ch);
		KUNIT_EXPECT_EQ(test, refs_wns_stat_dir(tx, &ns, op_txdir, &r),
				0);
		KUNIT_EXPECT_TRUE(test, r.is_dir);
		/* the reader does not see them before the commit */
		KUNIT_EXPECT_EQ(test, refs_ns_lookup(rns, *dir, nm, units, &le,
						     lb), -ENOENT);
		/* a check of the delete: nothing changes */
		nd = tx->ndirty;
		ns.check_only = true;
		KUNIT_EXPECT_EQ(test, refs_wns_unlink(tx, &ns, *dir, nm, units,
						      T_RTIME), 0);
		ns.check_only = false;
		KUNIT_EXPECT_EQ(test, tx->ndirty, nd);
		KUNIT_EXPECT_EQ(test, refs_wns_lookup(tx, &ns, *dir, nm, units,
						      &le, lb, &ch), 0);
		ret = refs_wns_unlink(tx, &ns, *dir, nm, units, T_RTIME);
		KUNIT_EXPECT_EQ(test, ret, 0);
		KUNIT_EXPECT_EQ(test, refs_wns_lookup(tx, &ns, *dir, nm, units,
						      &le, lb, &ch), -ENOENT);
		/* a folder made in this transaction: rmdir asks for a commit */
		KUNIT_EXPECT_EQ(test, refs_wns_rmdir(tx, &ns, *dir, nm2, units2,
						     T_RTIME), -EAGAIN);
		break;
	}
	default:
		ret = refs_wns_create(tx, &ns, *dir, nm, units, T_CTIME, nw);
		break;
	}
	/* a second operation in the same transaction: setattr on @name */
	if (!ret && op_then_setattr)
		ret = refs_wns_setattr(tx, &ns, *dir, nm, units, op_attr,
				       T_RTIME);
	if (!ret)
		ret = touch_required(vol, tx);
	if (!ret)
		ret = refs_wtx_commit(tx, true);
	else
		refs_wtx_abort(tx);
	if (!ret)
		refs_wids_commit(&ids);
	else
		refs_wids_abort(&ids);
	refs_wtx_release(tx);
	refs_alloc_release(al);
	refs_ns_close(rns);
	refs_volume_close(vol);
	free(al);
	free(tx);
	return ret;
}

static int op_once(struct kunit *test, struct refs_dev *dev, const char *path,
		   const char *name, bool mkdir, struct refs_wns_new *nw,
		   u64 *dir)
{
	return op_run(test, dev, path, name, mkdir ? OP_MKDIR : OP_CREATE,
		      NULL, nw, dir);
}

/* T020, T025: renames in a directory, read back */
/* The bytes of a file's unnamed data (up to @max), through the reader */
static int file_bytes(struct nopen *o, const char *path, u8 *buf, u32 max,
		      u32 *len, u32 *links)
{
	struct refs_stream *st = NULL;
	struct refs_stream_info si;
	struct refs_recval rv;
	struct refs_entry e;
	u8 nb[512];
	int ret = found_rec(o, path, &e, nb, &rv);

	if (ret)
		return ret;
	*links = refs_le32(rv.val + SI0 + REFS_WREC_SI_LINKS);
	refs_recval_free(&rv);
	ret = refs_stream_open(o->ns, &e, REFS_S_DATA_RAW, NULL, 0, &st);
	if (ret)
		return ret;
	refs_stream_stat(st, &si);
	*len = si.size < max ? (u32)si.size : max;
	ret = *len ? refs_stream_read(st, 0, buf, *len, len) : 0;
	refs_stream_close(st);
	return ret;
}

/*
 * T029, T030, T023 (3.7, 3.14): a first link, a later link in another
 * folder, a rename and a move of names that are references, then every
 * name deleted; 3.4 refuses the link (F-NS-019). Every name reads the
 * same bytes and link count; after the last delete the file is gone.
 */
static void link_on(struct kunit *test, struct refs_dev *dev, u32 minor)
{
	static const char *const names[] = { "sizes/size-4097.bin",
					     "sizes/lnk-c.bin",
					     "sizes/lnk-d.bin" };
	struct refs_wns_new nw = {};
	struct nopen o = { .dev = dev };
	u8 *ref = malloc(8192), *got = malloc(8192);
	u32 rlen = 0, glen = 0, links = 0, i;
	u64 dir;

	KUNIT_ASSERT_TRUE(test, ref && got);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_ASSERT_EQ(test, file_bytes(&o, names[0], ref, 8192, &rlen, &links),
			0);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	op_to_dir = "sizes";
	if (minor == 4) {
		KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "size-4097.bin",
					     OP_LINK, "lnk-a.bin", &nw, &dir),
				-EPERM);
		goto out;
	}
	KUNIT_ASSERT_EQ(test, op_run(test, dev, "sizes", "size-4097.bin",
				     OP_LINK, "lnk-a.bin", &nw, &dir), 0);
	op_to_dir = "deep/d01";
	KUNIT_ASSERT_EQ(test, op_run(test, dev, "sizes", "lnk-a.bin", OP_LINK,
				     "lnk-b.bin", &nw, &dir), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "lnk-a.bin", OP_LINK,
				     "lnk-b.bin", &nw, &dir), -EEXIST);
	KUNIT_ASSERT_EQ(test, op_run(test, dev, "sizes", "lnk-a.bin", OP_RENAME,
				     "lnk-c.bin", &nw, &dir), 0);
	op_to_dir = "sizes";
	KUNIT_ASSERT_EQ(test, op_run(test, dev, "deep/d01", "lnk-b.bin", OP_MOVE,
				     "lnk-d.bin", &nw, &dir), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	for (i = 0; i < ARRAY_SIZE(names); i++) {
		KUNIT_ASSERT_EQ(test, file_bytes(&o, names[i], got, 8192, &glen,
						 &links), 0);
		KUNIT_EXPECT_EQ(test, links, 3u);
		KUNIT_EXPECT_EQ(test, glen, rlen);
		KUNIT_EXPECT_EQ(test, memcmp(got, ref, rlen), 0);
	}
	KUNIT_EXPECT_EQ(test, file_bytes(&o, "deep/d01/lnk-b.bin", got, 8192,
					 &glen, &links), -ENOENT);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	/* every name goes; with the last one the file */
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "lnk-c.bin", OP_UNLINK,
				     NULL, &nw, &dir), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "size-4097.bin",
				     OP_UNLINK, NULL, &nw, &dir), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_EXPECT_EQ(test, file_bytes(&o, names[2], got, 8192, &glen, &links),
			0);
	KUNIT_EXPECT_EQ(test, links, 1u);
	KUNIT_EXPECT_EQ(test, memcmp(got, ref, rlen), 0);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	/*
	 * the last name frees the data: refused while the volume has shared
	 * clusters (root 6 not empty, F-WR-046), as on the base images
	 */
	i = op_run(test, dev, "sizes", "lnk-d.bin", OP_UNLINK, NULL, &nw, &dir);
	KUNIT_EXPECT_TRUE(test, i == 0 || (int)i == -EOPNOTSUPP);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_EXPECT_EQ(test, file_bytes(&o, names[2], got, 8192, &glen,
					 &links), i ? 0 : -ENOENT);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	/* a name of the base image's three-name file renamed */
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "hardlinks", "hl-a.bin",
				     OP_RENAME, "hl-z.bin", &nw, &dir), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_EXPECT_EQ(test, file_bytes(&o, "hardlinks/hl-z.bin", got, 8192,
					 &glen, &links), 0);
	KUNIT_EXPECT_EQ(test, links, 3u);
	KUNIT_EXPECT_EQ(test, glen, 5000u);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
out:
	op_to_dir = NULL;
	free(ref);
	free(got);
}

/*
 * T031, T032 on a base image: times before 1970 and odd values stored
 * exactly; a directory's attributes (0x100 refused, ignored bits without
 * effect, the stored directory form kept, the reference row's copy with
 * 0x10000000)
 */
static void attr_on(struct kunit *test, struct refs_dev *dev)
{
	struct refs_wns_new nw = {};
	struct nopen o = { .dev = dev };
	struct refs_recval rv;
	struct refs_entry e;
	u8 nb[512];
	u64 dir;
	u32 before = 0;

	op_times[0] = 100000000000000001ULL;	/* 1917 */
	op_times[1] = 0x01DB2C3D4E5F0001ULL;
	op_times[2] = 1ULL;
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "size-2.bin",
				     OP_SETTIMES, NULL, &nw, &dir), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_ASSERT_EQ(test, found_rec(&o, "sizes/size-2.bin", &e, nb, &rv), 0);
	KUNIT_EXPECT_EQ(test, rv.rec.t.creation, op_times[0]);
	KUNIT_EXPECT_EQ(test, rv.rec.t.write, op_times[1]);
	KUNIT_EXPECT_EQ(test, rv.rec.t.access, op_times[2]);
	KUNIT_EXPECT_EQ(test, rv.rec.t.change, T_RTIME);
	refs_recval_free(&rv);
	KUNIT_ASSERT_EQ(test, found_rec(&o, "deep", &e, nb, &rv), 0);
	before = rv.rec.attributes_raw;
	refs_recval_free(&rv);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	op_attr = 0x100;
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "", "deep", OP_SETATTR, NULL,
				     &nw, &dir), -EINVAL);
	op_attr = 0x2 | 0x8000 | 0x80;
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "", "deep", OP_SETATTR, NULL,
				     &nw, &dir), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_ASSERT_EQ(test, found_rec(&o, "deep", &e, nb, &rv), 0);
	KUNIT_EXPECT_EQ(test, rv.rec.attributes_raw,
			(before & ~0x1A3027u) | 0x2u);
	KUNIT_EXPECT_EQ(test, rv.rec.t.change, T_RTIME);
	{
		struct dtab t = {};
		u32 k, seen = 0;

		KUNIT_ASSERT_EQ(test, dir_rows(&o, REFS_NS_ROOT, &t), 0);
		for (k = 0; k < t.n; k++)
			if (refs_le16(t.r[k].key) == 0x30 &&
			    refs_le16(t.r[k].key + 2) == 2 &&
			    refs_le64(t.r[k].val + 8) == e.dir_id) {
				seen++;
				KUNIT_EXPECT_EQ(test, refs_le32(t.r[k].val + 0x40),
						rv.rec.attributes_raw |
						0x10000000u);
				KUNIT_EXPECT_EQ(test, refs_le64(t.r[k].val + 0x20),
						T_RTIME);
			}
		KUNIT_EXPECT_EQ(test, seen, 1u);
		dtab_free(&t);
	}
	refs_recval_free(&rv);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
}

/*
 * T030a on a base image's `links` folder: renames keep the record bytes
 * (a symlink file, a junction), a symlink file is deleted as any file
 * (F-WR-114), a junction removed as a folder with its target untouched;
 * a folder symlink's delete is not stated and refused
 */
static int rec_page_map(struct nopen *o, const char *path,
			struct refs_wext_map *m);
static void clusters_freed(struct kunit *test, struct nopen *win,
			   struct nopen *ours, const struct refs_wext_map *m,
			   u32 *total, u32 *freed);

static void reparse_on(struct kunit *test, struct refs_dev *dev, u32 minor,
		       const struct nimage *im)
{
	/* 3.4: the junction's record is multi-level: its rename is refused */
	const char *jn = minor == 4 ? "junction-sizes" : "junction2";
	struct refs_wns_new nw = {};
	struct nopen o = { .dev = dev };
	struct refs_recval a, b;
	struct refs_entry e;
	u8 nb[512];
	u64 dir;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_ASSERT_EQ(test, found_rec(&o, "links/file-rel", &e, nb, &a), 0);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "links", "file-rel", OP_RENAME,
				     "file-rel2", &nw, &dir), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "links", "junction-sizes",
				     OP_RENAME, "junction2", &nw, &dir),
			minor == 4 ? -EOPNOTSUPP : 0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "links", "dangling", OP_UNLINK,
				     NULL, &nw, &dir), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "links", jn, OP_RMDIR, NULL,
				     &nw, &dir), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "links", "dir-rel", OP_RMDIR,
				     NULL, &nw, &dir), -EOPNOTSUPP);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_ASSERT_EQ(test, found_rec(&o, "links/file-rel2", &e, nb, &b), 0);
	/* the same record but the change time */
	KUNIT_EXPECT_EQ(test, a.len, b.len);
	if (a.len == b.len) {
		refs_put_le64(b.val + SI0 + REFS_WREC_SI_CHTIME,
			      refs_le64(a.val + SI0 + REFS_WREC_SI_CHTIME));
		KUNIT_EXPECT_EQ(test, memcmp(a.val, b.val, a.len), 0);
	}
	KUNIT_EXPECT_EQ(test, b.rec.reparse_tag, 0xA000000Cu);
	KUNIT_EXPECT_EQ(test, resolve(&o, "links/dangling", &e, nb), -ENOENT);
	KUNIT_EXPECT_EQ(test, resolve(&o, "links/junction2", &e, nb), -ENOENT);
	KUNIT_EXPECT_EQ(test, resolve(&o, "links/junction-sizes", &e, nb),
			-ENOENT);
	KUNIT_EXPECT_EQ(test, resolve(&o, "links/dir-rel", &e, nb), 0);
	KUNIT_EXPECT_EQ(test, resolve(&o, "sizes/size-100.bin", &e, nb), 0);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	{
		/* the junction's own record pages (3.4: one level) are free */
		struct nopen base = {};
		struct refs_wext_map pm;
		u32 ct = 0, cf = 0;

		KUNIT_ASSERT_EQ(test, nopen(im, &base), 0);
		KUNIT_ASSERT_EQ(test, rec_page_map(&base, "links/junction-sizes",
						   &pm), 0);
		clusters_freed(test, &base, &o, &pm, &ct, &cf);
		printf("        # 3.%u: the junction's record pages %u of %u clusters freed\n",
		       minor, cf, ct);
		KUNIT_EXPECT_EQ(test, cf, ct);
		refs_wext_free(&pm);
		nclose(&base);
	}
	refs_recval_free(&a);
	refs_recval_free(&b);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
}

/*
 * T027 (FR-027): a file unlinked while open keeps its row until the last
 * close; its name gives EBUSY to a create, a rename and a link meanwhile;
 * at the release the unlink goes through and the name is free again
 */
static void pend_on(struct kunit *test, struct refs_dev *dev, u32 minor)
{
	struct refs_wns_new nw = {};
	struct nopen o = { .dev = dev };
	struct refs_wpend pend;
	struct refs_entry e, d;
	u8 nb[512], nm[64], back[512];
	u16 units = asc16("size-0.bin", nm), bu = 0;
	u64 dir, bd = 0;

	refs_wpend_init(&pend);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_ASSERT_EQ(test, resolve(&o, "sizes", &d, nb), 0);
	KUNIT_ASSERT_EQ(test, resolve(&o, "sizes/size-0.bin", &e, nb), 0);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	KUNIT_ASSERT_EQ(test, refs_wpend_add(&pend, d.dir_id, nm, units,
					     d.dir_id, e.file_number), 0);
	op_pend = &pend;
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "size-0.bin",
				     OP_CREATE, NULL, &nw, &dir), -EBUSY);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "SIZE-0.BIN",
				     OP_CREATE, NULL, &nw, &dir), -EBUSY);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "size-1000.bin",
				     OP_RENAME, "size-0.bin", &nw, &dir), -EBUSY);
	op_to_dir = "sizes";
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "size-1000.bin",
				     OP_LINK, "size-0.bin", &nw, &dir),
			minor == 4 ? -EPERM : -EBUSY);
	op_to_dir = NULL;
	/* the last close */
	KUNIT_EXPECT_EQ(test, refs_wpend_drop(&pend, d.dir_id, e.file_number,
					      &bd, back, &bu), 0);
	KUNIT_EXPECT_EQ(test, bd, d.dir_id);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "size-0.bin",
				     OP_UNLINK, NULL, &nw, &dir), 0);
	/* the name is free again (a create there would change the counter) */
	KUNIT_EXPECT_EQ(test, refs_wpend_check_new(&pend, NULL, true, d.dir_id,
						   nm, units), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_EXPECT_EQ(test, resolve(&o, "sizes/size-0.bin", &e, nb), -ENOENT);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	op_pend = NULL;
	refs_wpend_free(&pend);
}

/* A named stream's bytes through the reader; -ENOENT when there is none */
static int stream_bytes(struct nopen *o, const char *path, const char *sname,
			u8 *buf, u32 max, u32 *len)
{
	struct refs_stream *st = NULL;
	struct refs_stream_info si;
	struct refs_entry e;
	u8 nb[512], sn[128];
	u16 su = asc16(sname, sn);
	int ret = resolve(o, path, &e, nb);

	if (!ret)
		ret = refs_stream_open(o->ns, &e, REFS_S_NAMED, sn, su, &st);
	if (ret)
		return ret;
	refs_stream_stat(st, &si);
	*len = si.size < max ? (u32)si.size : max;
	ret = *len ? refs_stream_read(st, 0, buf, *len, len) : 0;
	refs_stream_close(st);
	return ret;
}

/*
 * 035 T027, T029 on a base image: a large resident stream (70,000 bytes in
 * parts on 3.4 and 3.7: the fixed-size record becomes multi-level; 2,000
 * bytes on 3.14) written, read back, deleted; the size limits
 */
static void stream_on(struct kunit *test, struct refs_dev *dev, u32 minor)
{
	struct refs_wns_new nw = {};
	struct nopen o = { .dev = dev };
	u32 size = minor == 14 ? 2000 : 70000, i, len = 0;
	u8 *got = malloc(140 * 1024);
	u64 dir;

	KUNIT_ASSERT_NOT_NULL(test, got);
	for (i = 0; i < size; i++)
		op_sdata[i] = (u8)(i * 7 + 3);
	op_ssize = size;
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "size-100.bin",
				     OP_SWRITE, "big", &nw, &dir), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_EXPECT_EQ(test, stream_bytes(&o, "sizes/size-100.bin", "big", got,
					   140 * 1024, &len), 0);
	KUNIT_EXPECT_EQ(test, len, size);
	KUNIT_EXPECT_EQ(test, memcmp(got, op_sdata, size), 0);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	/* 3.4/3.7: above 128 KiB refused; 3.14: 2,048 bytes become a reference */
	op_ssize = minor == 14 ? 2048 : 131073;
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "size-100.bin",
				     OP_SWRITE, "big2", &nw, &dir),
			minor == 14 ? 0 : -EFBIG);
	if (minor == 14) {
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
		KUNIT_EXPECT_EQ(test, stream_bytes(&o, "sizes/size-100.bin",
						   "big2", got, 140 * 1024, &len),
				0);
		KUNIT_EXPECT_EQ(test, len, 2048u);
		KUNIT_EXPECT_EQ(test, memcmp(got, op_sdata, 2048), 0);
		KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
		refs_ns_close(o.ns);
		refs_volume_close(o.vol);
		/*
		 * a rewrite of the reference writes its clusters in place:
		 * refused while the volume shares clusters (F-WR-046), as
		 * on the base images (wns_streams14 rewrites one)
		 */
		KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "size-100.bin",
					     OP_SWRITE, "big2", &nw, &dir),
				-EOPNOTSUPP);
		i = op_run(test, dev, "sizes", "size-100.bin", OP_SDEL, "big2",
			   &nw, &dir);
		/* its clusters on a volume with shared ones (F-WR-046) */
		KUNIT_EXPECT_TRUE(test, i == 0 || (int)i == -EOPNOTSUPP);
	}
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "size-100.bin", OP_SDEL,
				     "big", &nw, &dir), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "size-100.bin", OP_SDEL,
				     "big", &nw, &dir), -ENOENT);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_EXPECT_NE(test, stream_bytes(&o, "sizes/size-100.bin", "big", got,
					   140 * 1024, &len), 0);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	free(got);
}

static void rename_on(struct kunit *test, struct refs_dev *dev, u32 minor)
{
	struct refs_wns_new nw = {};
	struct refs_recval a, b;
	struct refs_entry e, f;
	struct nopen o = { .dev = dev };
	u8 nb[512];
	u64 dir, num, ct;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_ASSERT_EQ(test, found_rec(&o, "sizes/size-1.bin", &e, nb, &a), 0);
	num = e.file_number;
	ct = a.rec.t.creation;
	refs_recval_free(&a);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "SIZE-1.BIN", OP_RENAME,
				     "renamed.bin", &nw, &dir), 0);
	/* a case-only rename, then onto an existing name (T021: refused) */
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "renamed.bin",
				     OP_RENAME, "Renamed.BIN", &nw, &dir), 0);
	/* a target with clusters while the volume shares some (F-WR-046) */
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "renamed.bin",
				     OP_RENAME, "size-4096.bin", &nw, &dir),
			-EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "sizes", "no-such", OP_RENAME,
				     "x", &nw, &dir), -ENOENT);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "", "times", OP_RENAME,
				     "times-renamed", &nw, &dir), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_EXPECT_EQ(test, resolve(&o, "sizes/size-1.bin", &f, nb), -ENOENT);
	KUNIT_ASSERT_EQ(test, found_rec(&o, "sizes/Renamed.BIN", &f, nb, &b), 0);
	KUNIT_EXPECT_EQ(test, f.file_number, num);
	KUNIT_EXPECT_EQ(test, memcmp(f.name, "R\0e\0n\0", 6), 0);
	KUNIT_EXPECT_EQ(test, b.rec.t.change, T_RTIME);
	KUNIT_EXPECT_EQ(test, b.rec.t.creation, ct);
	KUNIT_EXPECT_NE(test, b.rec.t.write, T_RTIME);
	refs_recval_free(&b);
	{
		KUNIT_EXPECT_EQ(test, resolve(&o, "times", &f, nb), -ENOENT);
		KUNIT_ASSERT_EQ(test, found_rec(&o, "times-renamed", &f, nb, &b),
				0);
		/*
		 * F-WR-113: the folder's own record keeps its times on 3.4
		 * and 3.7; on 3.14 it takes the rename's change time, the
		 * same as its reference row (F-WR-129), and 0 at +0x58
		 */
		KUNIT_EXPECT_EQ(test, b.rec.t.change == T_RTIME, minor == 14);
		if (minor == 14) {
			u64 n58 = U64_MAX;

			KUNIT_EXPECT_EQ(test, refs_wrec_get_si(4, b.val, b.len,
							       REFS_WREC_F_NUMBER,
							       &n58), 0);
			KUNIT_EXPECT_EQ(test, n58, 0ULL);
		}
		{
			/* its reference row: 3.14 the change time, else kept */
			struct dtab t = {};
			u32 k, seen = 0;

			KUNIT_ASSERT_EQ(test, dir_rows(&o, REFS_NS_ROOT, &t), 0);
			for (k = 0; k < t.n; k++)
				if (refs_le16(t.r[k].key) == 0x30 &&
				    refs_le16(t.r[k].key + 2) == 2 &&
				    refs_le64(t.r[k].val + 8) == f.dir_id) {
					u64 ch = refs_le64(t.r[k].val + 0x20);
					u64 wr = refs_le64(t.r[k].val + 0x18);

					seen++;
					KUNIT_EXPECT_EQ(test, ch == T_RTIME,
							minor == 14);
					if (minor == 14)
						KUNIT_EXPECT_EQ(test, ch,
								b.rec.t.change);
					KUNIT_EXPECT_EQ(test, wr, b.rec.t.write);
				}
			KUNIT_EXPECT_EQ(test, seen, 1u);
			dtab_free(&t);
		}
		KUNIT_EXPECT_EQ(test, resolve(&o, "times-renamed/epoch.txt", &e,
					      nb), 0);
		refs_recval_free(&b);
	}
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
}

static void create_on(struct kunit *test, const struct nimage *im)
{
	struct refs_dev *dev = NULL;
	struct refs_wns_new nw = {}, nw2 = {}, nd = {}, nd2 = {};
	struct refs_recval rv, pv;
	struct refs_entry e;
	struct nopen o = {};
	char tmp[4200];
	u8 nb[512];
	u32 before, after;
	u64 dir, dir2;

	KUNIT_ASSERT_EQ(test, copy_image(im->path, im->offset, tmp, sizeof(tmp)),
			0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	{
		struct refs_volume *vol = NULL;

		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		before = strict_errors(test, vol);
		refs_volume_close(vol);
	}
	KUNIT_ASSERT_EQ(test, op_once(test, dev, "sizes", "new-file.txt", false,
				      &nw, &dir), 0);
	/* a case-only duplicate: refused, nothing written */
	KUNIT_EXPECT_EQ(test, op_once(test, dev, "sizes", "NEW-FILE.TXT", false,
				      &nw2, &dir2), -EEXIST);
	/* a name Win32 cannot open */
	KUNIT_EXPECT_EQ(test, op_once(test, dev, "sizes", "aux.txt", false, &nw2,
				      &dir2), -EINVAL);
	/* T018: mkdir in the root (3.4: the 0x38 row of F-WR-043) */
	KUNIT_EXPECT_EQ(test, op_once(test, dev, "", "new-dir", true, &nd, &dir2),
			0);
	KUNIT_EXPECT_EQ(test, op_once(test, dev, "", "NEW-DIR", true, &nw2,
				      &dir2), -EEXIST);
	{
		/*
		 * T014: no sibling; a directory elsewhere whose parent has
		 * new-dir's reference gives it (deep/d01 under deep)
		 */
		KUNIT_EXPECT_EQ(test, op_once(test, dev, "new-dir", "inner",
					      true, &nw2, &dir2), 0);
		/* and a file in it: a file under such a parent (deep/...) */
		KUNIT_EXPECT_EQ(test, op_once(test, dev, "new-dir/inner", "f.txt",
					      false, &nw2, &dir2), 0);
		KUNIT_EXPECT_EQ(test, op_once(test, dev, "", "new-dir2", true,
					      &nd2, &dir2), 0);
	}
	/* T024: a move below itself; a move, then a create in the moved one */
	op_to_dir = "new-dir/inner";
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "", "new-dir", OP_MOVE,
				     "new-dir", &nw2, &dir2), -EINVAL);
	op_to_dir = "new-dir";
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "", "new-dir2", OP_MOVE,
				     "new-dir2", &nw2, &dir2), 0);
	KUNIT_EXPECT_EQ(test, op_once(test, dev, "new-dir/new-dir2", "moved.txt",
				      false, &nw2, &dir2), 0);
	/* spec 038: the open transaction's view; then the folder after it */
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "", "txview.txt", OP_TXVIEW,
				     "txview-dir", &nw2, &dir2), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "", "txview-dir", OP_RMDIR,
				     NULL, &nw2, &dir2), 0);
	link_on(test, dev, im->minor);
	attr_on(test, dev);
	reparse_on(test, dev, im->minor, im);
	pend_on(test, dev, im->minor);
	stream_on(test, dev, im->minor);
	rename_on(test, dev, im->minor);
	o.dev = dev;
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	after = strict_errors(test, o.vol);
	/* both object table copies equal, every directory has its row */
	{
		const struct refs_pageref *r = o.vol->ck.roots;
		u32 miss = 0, extra = 0;
		int v1, v2;

		v1 = refs_wobj_verify_pair(&o.vol->pc, &o.vol->cmap,
					   &r[REFS_ROOT_OBJECT],
					   &r[REFS_ROOT_OBJECT2]);
		v2 = refs_pc_verify(&o.vol->pc, &o.vol->cmap,
				    &r[REFS_ROOT_OBJECT],
				    &r[REFS_ROOT_PARENT_CHILD], &miss, &extra);
		KUNIT_EXPECT_EQ(test, v1, 0);
		KUNIT_EXPECT_EQ(test, v2, 0);
		KUNIT_EXPECT_EQ(test, miss + extra, 0u);
	}
	KUNIT_EXPECT_LE(test, after, before);
	KUNIT_ASSERT_EQ(test, found_rec(&o, "sizes/new-file.txt", &e, nb, &rv),
			0);
	KUNIT_EXPECT_EQ(test, e.file_number, nw.number);
	KUNIT_EXPECT_EQ(test, rv.rec.size, 0ull);
	KUNIT_EXPECT_EQ(test, rv.rec.t.creation, T_CTIME);
	KUNIT_EXPECT_EQ(test, rv.rec.attributes_raw, 0x20u);
	/*
	 * the directory: times (FR-006: the renames in it came last),
	 * counter at +0x58 on 3.4 and 3.7
	 */
	KUNIT_ASSERT_EQ(test, found_rec(&o, "sizes", &e, nb, &pv), 0);
	KUNIT_EXPECT_EQ(test, pv.rec.t.write, T_RTIME);
	KUNIT_EXPECT_EQ(test, pv.rec.t.change, T_RTIME);
	KUNIT_EXPECT_EQ(test, pv.rec.t.access, T_RTIME);
	KUNIT_EXPECT_NE(test, pv.rec.t.creation, T_CTIME);
	KUNIT_EXPECT_EQ(test, refs_le64(pv.val + SI0 + REFS_WREC_SI_NUMBER),
			im->minor == 14 ? 0 : nw.counter);
	/* the reference row of `sizes` in the root carries the same times */
	{
		struct dtab t = {};
		u32 k;
		bool seen = false;

		KUNIT_ASSERT_EQ(test, dir_rows(&o, REFS_NS_ROOT, &t), 0);
		for (k = 0; k < t.n; k++) {
			const struct drow *d = &t.r[k];

			if (refs_le16(d->key) != 0x30 || refs_le16(d->key + 2) != 2 ||
			    refs_le64(d->val + 8) != dir)
				continue;
			seen = true;
			KUNIT_EXPECT_EQ(test, refs_le64(d->val + 0x18), T_RTIME);
			KUNIT_EXPECT_EQ(test, refs_le64(d->val + 0x20), T_RTIME);
			KUNIT_EXPECT_EQ(test, refs_le64(d->val + 0x28), T_RTIME);
			KUNIT_EXPECT_EQ(test, refs_le64(d->val + 0x10),
					pv.rec.t.creation);
		}
		KUNIT_EXPECT_TRUE(test, seen);
		dtab_free(&t);
	}
	{
		struct refs_entry de, ie;
		struct refs_recval dv;

		KUNIT_ASSERT_EQ(test, found_rec(&o, "new-dir", &de, nb, &dv), 0);
		KUNIT_EXPECT_TRUE(test, de.is_dir);
		KUNIT_EXPECT_EQ(test, de.dir_id, nd.number);
		KUNIT_EXPECT_EQ(test, dv.rec.t.creation, T_CTIME);
		KUNIT_EXPECT_EQ(test, dv.rec.attributes_raw, 0u);
		KUNIT_EXPECT_EQ(test, dv.len, im->minor != 14 ? 640u : dv.len);
		KUNIT_EXPECT_EQ(test, resolve(&o, "new-dir/inner/f.txt", &ie, nb),
				0);
		{
			/* T014: the references of a like object elsewhere */
			struct refs_recval iv, jv;

			KUNIT_ASSERT_EQ(test, found_rec(&o, "new-dir/inner", &ie,
							nb, &iv), 0);
			KUNIT_ASSERT_EQ(test, found_rec(&o, "deep/d01", &ie, nb,
							&jv), 0);
			KUNIT_EXPECT_EQ(test,
					refs_le64(iv.val + SI0 + REFS_WREC_SI_SEC),
					refs_le64(jv.val + SI0 + REFS_WREC_SI_SEC));
			refs_recval_free(&iv);
			refs_recval_free(&jv);
		}
		KUNIT_EXPECT_EQ(test, resolve(&o, "new-dir/new-dir2/moved.txt",
					      &ie, nb), 0);
		KUNIT_EXPECT_EQ(test, resolve(&o, "new-dir2", &ie, nb), -ENOENT);
		KUNIT_EXPECT_EQ(test, resolve(&o, "new-dir/new-dir2", &ie, nb),
				0);
		KUNIT_EXPECT_EQ(test, ie.dir_id, nd2.number);
		/* inner took the ID between them */
		KUNIT_EXPECT_EQ(test, nd2.number, nd.number + 2);
		refs_recval_free(&dv);
	}
	printf("        # 3.%u: file number %llu, counter %llu, strict errors %u -> %u\n",
	       im->minor, (unsigned long long)nw.number,
	       (unsigned long long)nw.counter, before, after);
	refs_recval_free(&rv);
	refs_recval_free(&pv);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	refs_dev_put(dev);
	unlink(tmp);
}

/*
 * Byte replays against Windows' own steps (REFS_W20_DIR, the w20steps
 * export of plain step images; skipped without it): the operation of step
 * K is run on a copy of step K - 1 at the moment Windows ran it (taken
 * from the step K image), and every row of the directories it touched is
 * compared with step K: keys and values byte for byte, record values as
 * rec_diff() does (the embedded layout and the standard information times
 * of untouched fields are not compared).
 */
struct wstep {
	u16 exp;
	u8 minor;
	u8 step;
	enum wop op;
	const char *dir;	/* the directory, '/' between names */
	const char *name;
	const char *to;
	const char *timeof;	/* the path whose record gives the time */
	int tfield;		/* REFS_WREC_F_* of that record */
	const char *other;	/* a second directory to compare, or NULL */
	int refused;		/* the refusal expected, 0 for none */
};

static const struct wstep wsteps[] = {
	/*
	 * Q-054 s1 (the first file, a new 0x530 row) is not replayed: the
	 * group comes from Windows' token (the machine's None, F-WR-116) and
	 * no row of step 0 holds it, so our group (Administrators) differs;
	 * wns_sdinherit compares the computed descriptor with Windows' group.
	 */
	/*
	 * Q-054 s3: an empty folder in the root; no other directory exists
	 * to take the descriptor from: the computed descriptor of T014a
	 * (F-WR-116 below the root) in a new 0x530 row (F-WR-044, F-BTREE-071)
	 */
	{ 200, 4, 3, OP_MKDIR, "", "newdir", NULL, "newdir",
	  REFS_WREC_F_CTIME, NULL, 0 },
	{ 201, 7, 3, OP_MKDIR, "", "newdir", NULL, "newdir",
	  REFS_WREC_F_CTIME, NULL, 0 },
	{ 202, 14, 3, OP_MKDIR, "", "newdir", NULL, "newdir",
	  REFS_WREC_F_CTIME, NULL, 0 },
	/* Q-055 s2: rename in place, s3: case-only rename */
	{ 203, 4, 2, OP_RENAME, "A", "f100", "g100", "A/g100",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	{ 204, 7, 2, OP_RENAME, "A", "f100", "g100", "A/g100",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	{ 205, 14, 2, OP_RENAME, "A", "f100", "g100", "A/g100",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	{ 203, 4, 3, OP_RENAME, "A", "g100", "G100", "A/G100",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	{ 204, 7, 3, OP_RENAME, "A", "g100", "G100", "A/G100",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	{ 205, 14, 3, OP_RENAME, "A", "g100", "G100", "A/G100",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	/* s4: rename over an existing file (T021) */
	{ 203, 4, 4, OP_RENAME, "A", "f0", "G100", "A/G100",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	{ 204, 7, 4, OP_RENAME, "A", "f0", "G100", "A/G100",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	{ 205, 14, 4, OP_RENAME, "A", "f0", "G100", "A/G100",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	/* s5: move a file (T022, T023) */
	{ 203, 4, 5, OP_MOVE, "A", "f1m", "f1m", "B/f1m",
	  REFS_WREC_F_CHTIME, "B", 0 },
	{ 204, 7, 5, OP_MOVE, "A", "f1m", "f1m", "B/f1m",
	  REFS_WREC_F_CHTIME, "B", 0 },
	{ 205, 14, 5, OP_MOVE, "A", "f1m", "f1m", "B/f1m",
	  REFS_WREC_F_CHTIME, "B", 0 },
	/* s6: move a directory with content (T024) */
	{ 203, 4, 6, OP_MOVE, "A", "C", "C", "A",
	  REFS_WREC_F_CHTIME, "B", 0 },
	{ 204, 7, 6, OP_MOVE, "A", "C", "C", "A",
	  REFS_WREC_F_CHTIME, "B", 0 },
	{ 205, 14, 6, OP_MOVE, "A", "C", "C", "A",
	  REFS_WREC_F_CHTIME, "B", 0 },
	/* s7: delete a file; s8: one with a named stream (T026) */
	{ 203, 4, 7, OP_UNLINK, "B", "target.txt", NULL, "B",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	{ 204, 7, 7, OP_UNLINK, "B", "target.txt", NULL, "B",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	{ 205, 14, 7, OP_UNLINK, "B", "target.txt", NULL, "B",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	{ 203, 4, 8, OP_UNLINK, "A", "fs", NULL, "A",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	{ 204, 7, 8, OP_UNLINK, "A", "fs", NULL, "A",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	{ 205, 14, 8, OP_UNLINK, "A", "fs", NULL, "A",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	/* s9: rmdir of an empty directory; s10: of a non-empty one (T028) */
	{ 203, 4, 9, OP_RMDIR, "A", "E", NULL, "A",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	{ 204, 7, 9, OP_RMDIR, "A", "E", NULL, "A",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	{ 205, 14, 9, OP_RMDIR, "A", "E", NULL, "A",
	  REFS_WREC_F_CHTIME, NULL, 0 },
	{ 203, 4, 10, OP_RMDIR, "", "B", NULL, "B",
	  REFS_WREC_F_CHTIME, NULL, -ENOTEMPTY },
	{ 204, 7, 10, OP_RMDIR, "", "B", NULL, "B",
	  REFS_WREC_F_CHTIME, NULL, -ENOTEMPTY },
	{ 205, 14, 10, OP_RMDIR, "", "B", NULL, "B",
	  REFS_WREC_F_CHTIME, NULL, -ENOTEMPTY },
};

static int step_path(u16 exp, u8 step, char *out, size_t n)
{
	const char *d = getenv("REFS_W20_DIR");
	struct stat st;

	if (!d)
		return -ENOENT;
	snprintf(out, n, "%s/exp%03u_step%02u.raw", d, exp, step);
	return stat(out, &st) ? -ENOENT : 0;
}

static int step_open(const char *path, struct nopen *o)
{
	struct nimage im = { .offset = 0 };

	snprintf(im.path, sizeof(im.path), "%s", path);
	return nopen(&im, o);
}

/* The directory @path of an opened image: its object ID */
static int step_dir(struct nopen *o, const char *path, u64 *id)
{
	struct refs_entry e;
	u8 nb[512];
	int ret;

	if (!*path) {
		*id = REFS_NS_ROOT;
		return 0;
	}
	ret = resolve(o, path, &e, nb);
	if (!ret && !e.is_dir)
		ret = -ENOTDIR;
	if (!ret)
		*id = e.dir_id;
	return ret;
}

/*
 * T014a against Windows: on EXP-200 to EXP-202 s3 the first file (s1,
 * empty.txt) and the first folder (s3, newdir) each got a new descriptor
 * row (F-WR-044) whose owner is Administrators (F-WR-116). The root's
 * descriptor there is not marked auto-inherited (control 0x8004): F-WR-116
 * extended (control 0x8004, no 0x10 flag, no merge; 3.14 drops a file's
 * byte-identical duplicate) must give Windows' bytes with Windows' owner
 * and group (any parent without 0x0400 since Q-104 part 2).
 */
static const u8 *sd_of(const struct dtab *t, const u8 *rec, u32 len,
		       u32 *sl)
{
	u32 h, ix, i;

	if (len < SI0 + REFS_WREC_SI_SEC + 8)
		return NULL;
	h = refs_le32(rec + SI0 + REFS_WREC_SI_SEC);
	ix = refs_le32(rec + SI0 + REFS_WREC_SI_SEC + 4);
	for (i = 0; i < t->n; i++)
		if (t->r[i].vlen >= 32 && refs_le32(t->r[i].val) == h &&
		    refs_le32(t->r[i].val + 4) == ix &&
		    refs_le32(t->r[i].val + 8) <= t->r[i].vlen) {
			*sl = refs_le32(t->r[i].val + 8) - 12;
			return t->r[i].val + 12;
		}
	return NULL;
}

/* The rows of object 0x530 through the reader (read only, no order) */
static int sd_rows(struct nopen *o, struct dtab *t)
{
	struct refs_object obj;
	struct refs_tree tr = {};
	int ret = refs_obj_lookup(o->vol, 0x530, &obj);

	if (ret)
		return ret;
	tr.pc = &o->vol->pc;
	tr.cmap = &o->vol->cmap;
	tr.root = &obj.root;
	tr.table_id = 0x530;
	return refs_tree_iter(&tr, keep_row, t, NULL);
}

static void wns_sdinherit(struct kunit *test)
{
	static const u16 exps[] = { 200, 201, 202 };
	static const char * const names[] = { "empty.txt", "newdir" };
	u32 i, k, seen = 0;

	for (i = 0; i < ARRAY_SIZE(exps); i++) {
		struct dtab sdt = {}, root = {};
		struct nopen o = {};
		u8 okey[REFS_WDIR_OWN_KEY_LEN], path[512], got[REFS_WSD_MAX];
		const u8 *psd = NULL;
		u32 psl = 0, j, ex;

		if (step_path(exps[i], 3, (char *)path, sizeof(path)) ||
		    step_open((char *)path, &o))
			continue;
		refs_wdir_own_key(okey);
		KUNIT_ASSERT_EQ(test, sd_rows(&o, &sdt), 0);
		KUNIT_ASSERT_EQ(test, dir_rows(&o, REFS_NS_ROOT, &root), 0);
		for (j = 0; j < root.n && !psd; j++)
			if (root.r[j].klen == sizeof(okey) &&
			    !memcmp(root.r[j].key, okey, sizeof(okey)))
				psd = sd_of(&sdt, root.r[j].val, root.r[j].vlen,
					    &psl);
		KUNIT_ASSERT_NOT_NULL(test, psd);
		/*
		 * F-WR-044 with its 3.7 exception: every row Windows wrote
		 * carries the hash refs_wsd_hash_ver() gives, and no two
		 * rows hold the same bytes
		 */
		for (j = 0, ex = 0; j < sdt.n; j++) {
			const u8 *rv = sdt.r[j].val;
			u32 rl = sdt.r[j].vlen >= 12 ? refs_le32(rv + 8) : 0, q;

			KUNIT_ASSERT_TRUE(test, rl >= 32 && rl <= sdt.r[j].vlen);
			KUNIT_EXPECT_EQ(test, refs_le32(rv),
					refs_wsd_hash_ver(rv + 12, rl - 12,
							  o.vol->vbr.minor));
			ex += refs_wsd_hash(rv + 12, rl - 12) != refs_le32(rv);
			for (q = 0; q < j; q++)
				KUNIT_EXPECT_FALSE(test,
						   refs_le32(sdt.r[q].val + 8) == rl &&
						   !memcmp(sdt.r[q].val + 12, rv + 12,
							   rl - 12));
		}
		printf("        # EXP-%u s3: %u descriptor rows, %u hashed by the 3.7 exception\n",
		       exps[i], sdt.n, ex);
		if (o.vol->vbr.minor == 7)
			KUNIT_EXPECT_GT(test, ex, 0u);
		for (k = 0; k < ARRAY_SIZE(names); k++) {
			struct refs_entry e;
			struct refs_recval rv;
			const u8 *wsd;
			u32 wl = 0, gl = 0;
			u8 nb[512];

			KUNIT_ASSERT_EQ(test, found_rec(&o, names[k], &e, nb, &rv),
					0);
			wsd = sd_of(&sdt, rv.val, rv.len, &wl);
			KUNIT_ASSERT_NOT_NULL(test, wsd);
			KUNIT_ASSERT_TRUE(test, wl >= 20 &&
					  refs_le32(wsd + 4) + 16 <= wl &&
					  refs_le32(wsd + 8) + 8 <= wl);
			KUNIT_EXPECT_EQ(test, memcmp(wsd + refs_le32(wsd + 4),
						     refs_wsd_sid_admins, 16), 0);
			KUNIT_EXPECT_EQ(test, refs_le16(psd + 2) & 0x0400, 0);
			/* F-WR-116 below the root: Windows' bytes exactly */
			KUNIT_EXPECT_EQ(test,
					refs_wsd_inherit_ex(psd, psl, k == 1,
							    exps[i] == 202 ?
							    REFS_WSD_DROP_DUP : 0,
							    wsd + refs_le32(wsd + 4),
							    wsd + refs_le32(wsd + 8),
							    got, sizeof(got), &gl),
					0);
			KUNIT_EXPECT_EQ(test, gl, wl);
			KUNIT_EXPECT_TRUE(test, gl == wl && !memcmp(got, wsd, wl));
			printf("        # EXP-%u s3 %s: computed descriptor %s\n",
			       exps[i], names[k],
			       gl == wl && !memcmp(got, wsd, wl) ? "equal" :
			       "differs");
			refs_recval_free(&rv);
			seen++;
		}
		dtab_free(&sdt);
		dtab_free(&root);
		nclose(&o);
	}
	if (!seen)
		kunit_skip(test, "REFS_W20_DIR not set or without the step images");
}

/* The leaf rows of a record, through the reader (multi-level ones too) */
struct mlrows {
	u8 *buf;
	u32 used, n;
};

static int mlrows_cb(void *ctx, const struct refs_row *row)
{
	struct mlrows *m = ctx;
	u32 need = 8 + row->key_len + row->val_len;

	if (m->used + need > 65536)
		return -ENOSPC;
	memset(m->buf + m->used, 0, 8);
	refs_put_le16(m->buf + m->used, row->key_len);
	refs_put_le32(m->buf + m->used + 2, row->val_len);
	memcpy(m->buf + m->used + 8, row->key, row->key_len);
	memcpy(m->buf + m->used + 8 + row->key_len, row->val, row->val_len);
	m->used += need;
	m->n++;
	return 0;
}

/*
 * A multi-level record (the one-row root of F-WR-054 over pages): the root
 * as rec_diff() compares it with the page references' LCNs and digests
 * left out (they name each side's own pages), then every leaf row in
 * order. Returns -1 when equal, else an offset of ours (0 for a leaf row).
 */
static long rec_ml_diff(struct nopen *a, u64 ha, const u8 *x, struct nopen *b,
			u64 hb, const u8 *y, u32 len)
{
	u8 *xa = malloc(len), *yb = malloc(len);
	struct mlrows ma = { .buf = malloc(65536) }, mb = { .buf = malloc(65536) };
	struct refs_tree t = {};
	u32 ih = REFS_REC_IHDR_OFF, i, n, k;
	long at = -1;

	if (!xa || !yb || !ma.buf || !mb.buf) {
		at = 0;
		goto out;
	}
	memcpy(xa, x, len);
	memcpy(yb, y, len);
	n = refs_le32(xa + ih + REFS_IHDR_ROW_COUNT_OFF);
	for (i = 0; i < n; i++) {
		u8 *r[2] = { xa, yb };
		int j;

		for (j = 0; j < 2; j++) {
			u32 kx = ih + refs_le32(r[j] + ih + REFS_IHDR_KIDX_START_OFF);
			u32 ro, vo;

			if (kx + 4 * i + 4 > len)
				continue;
			ro = ih + refs_le16(r[j] + kx + 4 * i);
			if (ro + 12 > len)
				continue;
			vo = ro + refs_le16(r[j] + ro + REFS_ROW_VAL_OFF_OFF);
			if (vo + 0x30 <= len) {
				memset(r[j] + vo, 0, 0x20);	/* LCNs */
				memset(r[j] + vo + 0x28, 0, 8);	/* digest */
			}
		}
	}
	/*
	 * the root's shape (rows, pages below) is the tree writer's split
	 * choice (F-WR-050): only the standard information but its times
	 * and USN (compared apart) and the leaf rows
	 */
	memset(xa + SI0, 0, 0x20);
	memset(yb + SI0, 0, 0x20);
	memset(xa + SI0 + REFS_WREC_SI_USN, 0, 0x10);
	memset(yb + SI0 + REFS_WREC_SI_USN, 0, 0x10);
	if (memcmp(xa + SI0, yb + SI0, REFS_WREC_SI_LEN)) {
		at = SI0;
		goto out;
	}
	t.pc = &a->vol->pc;
	t.cmap = &a->vol->cmap;
	t.table_id = ha;
	t.emb = x;
	t.emb_len = len;
	k = refs_tree_iter(&t, mlrows_cb, &ma, NULL);
	if (k) {
		if (getenv("WNS_DEBUG"))
			printf("        # ours: iter %d\n", (int)k);
		at = 0;
		goto out;
	}
	t.pc = &b->vol->pc;
	t.cmap = &b->vol->cmap;
	t.table_id = hb;
	t.emb = y;
	k = refs_tree_iter(&t, mlrows_cb, &mb, NULL);
	if (k) {
		if (getenv("WNS_DEBUG"))
			printf("        # Windows: iter %d\n", (int)k);
		at = 0;
		goto out;
	}
	if (ma.n != mb.n || ma.used != mb.used) {
		if (getenv("WNS_DEBUG"))
			printf("        # rows %u/%u bytes %u/%u\n", ma.n, mb.n,
			       ma.used, mb.used);
		at = 0;
		goto out;
	}
	for (k = 0; k < ma.used; k++)
		if (ma.buf[k] != mb.buf[k]) {
			if (getenv("WNS_DEBUG")) {
				u32 q;

				printf("        # leaf rows differ at byte %u:", k);
				for (q = k & ~31u; q < k + 32 && q < ma.used; q++)
					printf(" %02x/%02x", ma.buf[q], mb.buf[q]);
				printf("\n");
			}
			at = 0;
			break;
		}
out:
	free(xa);
	free(yb);
	free(ma.buf);
	free(mb.buf);
	return at;
}

/*
 * When set: compare only the 0x40 rows, the forwarding 0x20 rows (24
 * bytes, form 2) and the 0x30 rows whose name is listed ('|' between
 * ASCII names): for a step that changed other files of the directory too
 */
static const char *cmp_only;

static bool only_keeps(const struct drow *d)
{
	const char *p = cmp_only;
	u16 t = d->klen >= 2 ? refs_le16(d->key) : 0;
	bool names = *p == '=';	/* the named rows only */

	if (names)
		p++;
	if (t == 0x40)
		return !names;
	if (t == 0x20)
		return !names && d->vlen == 24 && refs_le64(d->val) == 2;
	if (t != 0x30 || d->klen < 4)
		return false;
	while (*p) {
		const char *e = strchr(p, '|');
		u32 n = e ? (u32)(e - p) : (u32)strlen(p), k;
		bool same = d->klen == 4 + 2 * n;

		for (k = 0; same && k < n; k++)
			if (refs_le16(d->key + 4 + 2 * k) != (u8)p[k])
				same = false;
		if (same)
			return true;
		if (!e)
			break;
		p = e + 1;
	}
	return false;
}

/*
 * F-WR-121: a file move sets the old folder's write, change and access
 * time to the move moment on every version; Windows' 3.4 capture of
 * EXP-203 s5 was taken before that lazy update reached the disk (H in
 * F-WR-121, F-WR-087), so for that step the old folder's own record is
 * checked against the move moment instead of Windows' times
 */
static u64 si_move_time;

static void dtab_only(struct dtab *t)
{
	u32 i, k = 0;

	if (!cmp_only)
		return;
	for (i = 0; i < t->n; i++) {
		if (only_keeps(&t->r[i])) {
			t->r[k++] = t->r[i];
		} else {
			free(t->r[i].key);
			free(t->r[i].val);
		}
	}
	t->n = k;
}

/* Compare every row of directory @path; returns the rows that differ */
static u32 step_cmp_dir(struct kunit *test, struct nopen *a, struct nopen *b,
			const char *path, const char *what)
{
	struct dtab ta = {}, tb = {};
	u64 ia, ib;
	u32 i, bad = 0;

	KUNIT_ASSERT_EQ(test, step_dir(a, path, &ia), 0);
	KUNIT_ASSERT_EQ(test, step_dir(b, path, &ib), 0);
	KUNIT_ASSERT_EQ(test, dir_rows(a, ia, &ta), 0);
	KUNIT_ASSERT_EQ(test, dir_rows(b, ib, &tb), 0);
	dtab_only(&ta);
	dtab_only(&tb);
	if (ta.n != tb.n) {
		printf("        # %s '%s': %u rows, Windows %u\n", what, path,
		       ta.n, tb.n);
		bad++;
	}
	for (i = 0; i < ta.n && i < tb.n; i++) {
		const struct drow *x = &ta.r[i], *y = &tb.r[i];
		long at = -1;

		if (x->klen != y->klen || memcmp(x->key, y->key, x->klen)) {
			printf("        # %s '%s' row %u: keys differ\n", what,
			       path, i);
			bad++;
			continue;
		}
		if (x->vlen != y->vlen) {
			at = 0;
		} else if (x->vlen >= REFS_REC_IHDR_OFF + REFS_IHDR_SIZE &&
			   refs_le32(x->val) == REFS_REC_IHDR_OFF &&
			   (x->val[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF] ||
			    y->val[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF]) &&
			   memcmp(x->val, y->val, x->vlen)) {
			at = rec_ml_diff(a, ia, x->val, b, ib, y->val, x->vlen);
			if (at < 0 && memcmp(x->val + SI0, y->val + SI0, 0x20))
				at = SI0;
		} else if (x->vlen >= REFS_REC_IHDR_OFF &&
			   refs_le32(x->val) == REFS_REC_IHDR_OFF) {
			at = rec_diff(x->val, y->val, x->vlen,
				      refs_le16(x->key) == 0x10);
			if (at < 0 && si_move_time && refs_le16(x->key) == 0x10 &&
			    (refs_le64(x->val + SI0 + 8) != si_move_time ||
			     refs_le64(x->val + SI0 + 0x10) != si_move_time ||
			     refs_le64(x->val + SI0 + 0x18) != si_move_time ||
			     refs_le64(x->val + SI0) != refs_le64(y->val + SI0)))
				at = SI0;
			/* the standard information times are compared too */
			if (at < 0 && !(si_move_time && refs_le16(x->key) == 0x10) &&
			    memcmp(x->val + SI0, y->val + SI0, 0x20)) {
				at = SI0;
				if (getenv("WNS_DEBUG")) {
					u32 j;

					for (j = 0; j < 0x20; j += 8)
						printf("        #  si+%02x %016llx %016llx\n",
						       j, (unsigned long long)
						       refs_le64(x->val + SI0 + j),
						       (unsigned long long)
						       refs_le64(y->val + SI0 + j));
				}
			}
		} else {
			u32 j = 0, n = x->vlen;

			/* F-NS-004: the padding of a named 0x20 row is free */
			if (refs_le16(x->key) == 0x20 && n >= 12 &&
			    !refs_le64(x->val) && 12u + refs_le16(x->val + 10) <= n)
				n = 12u + refs_le16(x->val + 10);
			while (j < n && x->val[j] == y->val[j])
				j++;
			if (j < n)
				at = j;
		}
		if (at >= 0) {
			printf("        # %s '%s' row %u (%04x/%04x): differs at %ld (%u, %u)\n",
			       what, path, i, refs_le16(x->key),
			       x->klen > 2 ? refs_le16(x->key + 2) : 0, at,
			       x->vlen, y->vlen);
			if (getenv("WNS_DUMP")) {
				u32 j;

				for (j = 0; j < x->vlen; j++)
					printf("%s%02x", j % 32 ? "" : "\n        #o ",
					       x->val[j]);
				for (j = 0; j < y->vlen; j++)
					printf("%s%02x", j % 32 ? "" : "\n        #w ",
					       y->val[j]);
				printf("\n");
			}
			if (getenv("WNS_DEBUG") && x->vlen <= 128) {
				u32 j;

				for (j = 0; j < x->vlen && j < y->vlen; j++)
					printf("%s%02x/%02x", j % 16 ? " " : "\n        #  ",
					       x->val[j], y->val[j]);
				printf("\n");
			}
			bad++;
		}
	}
	dtab_free(&ta);
	dtab_free(&tb);
	return bad;
}

static int data_map(struct nopen *o, const char *path,
		    struct refs_wext_map *m);
static int rec_page_map(struct nopen *o, const char *path,
			struct refs_wext_map *m);
static void clusters_freed(struct kunit *test, struct nopen *win,
			   struct nopen *ours, const struct refs_wext_map *m,
			   u32 *total, u32 *freed);

/* Object 0x530 row for row in stored order (F-WR-044, F-BTREE-071) */
static u32 step_cmp_sd(struct kunit *test, struct nopen *a, struct nopen *b,
		       const char *what)
{
	struct dtab x = {}, y = {};
	u32 i, bad = 0;

	KUNIT_EXPECT_EQ(test, sd_rows(a, &x), 0);
	KUNIT_EXPECT_EQ(test, sd_rows(b, &y), 0);
	if (x.n != y.n) {
		printf("        # %s: 0x530 rows %u, Windows %u\n", what, x.n,
		       y.n);
		bad++;
	}
	for (i = 0; i < x.n && i < y.n; i++)
		if (x.r[i].klen != y.r[i].klen || x.r[i].vlen != y.r[i].vlen ||
		    memcmp(x.r[i].key, y.r[i].key, x.r[i].klen) ||
		    memcmp(x.r[i].val, y.r[i].val, x.r[i].vlen)) {
			printf("        # %s: 0x530 row %u differs\n", what, i);
			bad++;
		}
	dtab_free(&x);
	dtab_free(&y);
	return bad;
}

static void step_one(struct kunit *test, const struct wstep *w)
{
	char prev[4000], next[4000], tmp[4200], what[64];
	struct refs_wext_map dm = {}, pm = {};
	struct nopen pv = {};
	bool pv_open = false;
	struct refs_wns_new nw = {};
	struct refs_recval rv;
	struct refs_entry e;
	struct refs_dev *dev = NULL;
	struct nopen win, ours = {};
	u8 nb[512];
	u64 dir, t = 0;
	u32 bad;
	int ret;

	snprintf(what, sizeof(what), "EXP-%u s%u", w->exp, w->step);
	if (step_path(w->exp, w->step - 1, prev, sizeof(prev)) ||
	    step_path(w->exp, w->step, next, sizeof(next)))
		return;
	KUNIT_ASSERT_EQ(test, step_open(next, &win), 0);
	KUNIT_ASSERT_EQ(test, found_rec(&win, w->timeof, &e, nb, &rv), 0);
	KUNIT_ASSERT_EQ(test, refs_wrec_get_si(4, rv.val, rv.len, w->tfield, &t),
			0);
	refs_recval_free(&rv);
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	if (w->op == OP_MKDIR) {
		/*
		 * The new folder's own record built from Windows' values
		 * (parent, time, descriptor reference) against Windows' own
		 */
		struct refs_wrec_new in = {};
		u8 *mine = malloc(REFS_WREC_MAX), nm[128];
		u32 len = 0;
		long at;

		KUNIT_ASSERT_NOT_NULL(test, mine);
		KUNIT_ASSERT_EQ(test, found_rec(&win, w->timeof, &e, nb, &rv), 0);
		KUNIT_ASSERT_EQ(test, step_dir(&win, w->dir, &in.parent), 0);
		in.holder = e.dir_id;
		in.time = t;
		in.sd_hash = refs_le32(rv.val + SI0 + REFS_WREC_SI_SEC);
		in.sd_index = refs_le32(rv.val + SI0 + REFS_WREC_SI_SEC + 4);
		in.name = nm;
		in.name_units = asc16(w->name, nm);
		KUNIT_ASSERT_EQ(test, refs_wrec_new_dir(&win.vol->vbr, &in, mine,
							REFS_WREC_MAX, &len), 0);
		KUNIT_EXPECT_EQ(test, len, rv.len);
		if (w->minor == 4 && len == rv.len) {
			/* 0x38 +0x4A to +0x4D: leftover bytes, written 0 (F-WR-043) */
			u32 ih = REFS_REC_IHDR_OFF;
			u32 ro = ih + refs_le16(mine + ih +
					refs_le32(mine + ih + REFS_IHDR_KIDX_START_OFF));
			u32 rt = ih + refs_le16(rv.val + ih +
					refs_le32(rv.val + ih + REFS_IHDR_KIDX_START_OFF));

			memcpy(mine + ro + refs_le16(mine + ro + REFS_ROW_VAL_OFF_OFF) +
			       12 + 0x4A, rv.val + rt +
			       refs_le16(rv.val + rt + REFS_ROW_VAL_OFF_OFF) + 12 + 0x4A,
			       4);
		}
		at = len == rv.len ? rec_diff(mine, rv.val, len, true) : 0;
		if (at < 0 && memcmp(mine + SI0, rv.val + SI0, 0x20))
			at = SI0;
		printf("        # %s (3.%u): the new folder's record %s\n", what,
		       w->minor, at < 0 ? "equal" : "differs");
		if (at >= 0 && getenv("WNS_DEBUG"))
			printf("        #  at %ld: %02x, Windows %02x\n", at,
			       mine[at], rv.val[at]);
		KUNIT_EXPECT_EQ(test, at, -1L);
		refs_recval_free(&rv);
		free(mine);
	}
	if (w->op == OP_UNLINK) {
		/* the file's clusters on step K - 1, for the check below */
		char fp[256];

		snprintf(fp, sizeof(fp), "%s%s%s", w->dir, *w->dir ? "/" : "",
			 w->name);
		KUNIT_ASSERT_EQ(test, step_open(prev, &pv), 0);
		pv_open = true;
		KUNIT_ASSERT_EQ(test, data_map(&pv, fp, &dm), 0);
		KUNIT_ASSERT_EQ(test, rec_page_map(&pv, fp, &pm), 0);
	}
	op_time = t;
	op_to_dir = w->other;
	ret = op_run(test, dev, w->dir, w->name, w->op, w->to, &nw, &dir);
	op_time = 0;
	if (ret == w->refused && ret) {
		printf("        # %s (3.%u): refused as expected (%d)\n", what,
		       w->minor, ret);
		goto out;
	}
	if (ret) {
		printf("        # %s (3.%u): refused: %d\n", what, w->minor, ret);
		KUNIT_EXPECT_EQ(test, ret, 0);
		goto out;
	}
	ours.dev = dev;
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &ours.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(ours.vol, &ours.ns), 0);
	if (w->op == OP_MOVE && w->minor == 4 && w->step == 5)
		si_move_time = t ? t : T_RTIME;
	bad = step_cmp_dir(test, &ours, &win, w->dir, what);
	si_move_time = 0;
	if (w->op == OP_MKDIR) {
		char sub[256];

		snprintf(sub, sizeof(sub), "%s%s%s", w->dir, *w->dir ? "/" : "",
			 w->name);
		bad += step_cmp_dir(test, &ours, &win, sub, what);
	}
	if (w->other)
		bad += step_cmp_dir(test, &ours, &win, w->other, what);
	bad += step_cmp_sd(test, &ours, &win, what);
	if (w->op == OP_MOVE) {
		char sub[256];
		struct refs_entry me;

		/* the moved directory's own table (its 0x39 row, F-WR-045) */
		snprintf(sub, sizeof(sub), "%s/%s", w->other, w->to);
		if (!resolve(&win, sub, &me, nb) && me.is_dir)
			bad += step_cmp_dir(test, &ours, &win, sub, what);
	}
	{
		/* the object tables, the parent-child table, the checker */
		const struct refs_pageref *r = ours.vol->ck.roots;
		u32 miss = 0, extra = 0, eo, ew;

		KUNIT_EXPECT_EQ(test, refs_wobj_verify_pair(&ours.vol->pc,
							    &ours.vol->cmap,
							    &r[REFS_ROOT_OBJECT],
							    &r[REFS_ROOT_OBJECT2]), 0);
		KUNIT_EXPECT_EQ(test, refs_pc_verify(&ours.vol->pc, &ours.vol->cmap,
						     &r[REFS_ROOT_OBJECT],
						     &r[REFS_ROOT_PARENT_CHILD],
						     &miss, &extra), 0);
		KUNIT_EXPECT_EQ(test, miss + extra, 0u);
		eo = strict_errors(test, ours.vol);
		ew = strict_errors(test, win.vol);
		if (eo > ew)
			printf("        # %s: strict errors %u, Windows %u\n", what,
			       eo, ew);
		KUNIT_EXPECT_LE(test, eo, ew);
	}
	if (pv_open) {
		/* F-WR-019: every cluster of the deleted file is free */
		u32 ct = 0, cf = 0;

		clusters_freed(test, &pv, &ours, &dm, &ct, &cf);
		printf("        # %s: %u of %u clusters freed", what, cf, ct);
		KUNIT_EXPECT_EQ(test, cf, ct);
		/* the record's own pages too (a multi-level record) */
		clusters_freed(test, &pv, &ours, &pm, &ct, &cf);
		printf(", record pages %u of %u clusters\n", cf, ct);
		KUNIT_EXPECT_EQ(test, cf, ct);
	}
	printf("        # %s (3.%u): %s\n", what, w->minor,
	       bad ? "rows differ" : "every row equal");
	KUNIT_EXPECT_EQ(test, bad, 0u);
	refs_ns_close(ours.ns);
	refs_volume_close(ours.vol);
out:
	if (pv_open) {
		refs_wext_free(&dm);
		refs_wext_free(&pm);
		nclose(&pv);
	}
	nclose(&win);
	refs_dev_put(dev);
	unlink(tmp);
}

static void wns_steps(struct kunit *test)
{
	char p[4000];
	u32 i, seen = 0;

	for (i = 0; i < ARRAY_SIZE(wsteps); i++) {
		if (step_path(wsteps[i].exp, wsteps[i].step, p, sizeof(p)))
			continue;
		step_one(test, &wsteps[i]);
		seen++;
	}
	if (!seen)
		kunit_skip(test, "REFS_W20_DIR not set or without the step images");
}

/*
 * Replays of steps that ran several operations (EXP-232 to EXP-234, lib
 * q06y): the operations of one step run in turn on a copy of step K - 1,
 * each in its own transaction at its own moment (from Windows' step K
 * image), then the named directories are compared row by row with step K.
 * Directories the step changed in other ways are left out.
 */
struct wmop {
	enum wop op;
	const char *dir;
	const char *name;
	const char *to;		/* new name */
	const char *todir;	/* OP_MOVE, OP_LINK: the target directory */
	const char *timeof;	/* the path whose record gives the time */
	int tfield;
};

struct wmulti {
	u16 exp;
	u8 minor;
	u8 step;
	struct wmop ops[3];
	const char *cmp[3];
	int refused;
	const char *only;	/* see cmp_only, NULL: every row */
};

static const struct wmulti wmultis[] = {
	/*
	 * EXP-234 s2 (3.14): x2.txt's name deleted, then 100 bytes appended
	 * through hl\\x3.txt (035 T016 on a 0x40 record: the resident value
	 * exact after the append, F-REC-049; every reference row synced)
	 */
	{ 234, 14, 2, { { OP_UNLINK, "hm", "x2.txt", NULL, NULL, "hm",
			  REFS_WREC_F_WTIME },
			{ OP_WRITE, "hl", "x3.txt", "100", NULL, "hl/x3.txt",
			  REFS_WREC_F_WTIME } }, { "hl", "hm" }, 0, NULL },
	/*
	 * EXP-191 (3.7, lib q06x) st.bin: s2 stream s1 grown from 100 to
	 * 5,000 bytes (two parts) and the 70,000-byte s2 deleted; s3 a new
	 * 300-byte s3 (035 T027, T029)
	 */
	{ 191, 7, 2, { { OP_SWRITE, "", "st.bin", "s1", NULL, "st.bin",
			 REFS_WREC_F_WTIME },
		       { OP_SDEL, "", "st.bin", "s2", NULL, "st.bin",
			 REFS_WREC_F_CHTIME } }, { "" }, 0, "=st.bin" },
	{ 191, 7, 3, { { OP_SWRITE, "", "st.bin", "s3", NULL, "st.bin",
			 REFS_WREC_F_WTIME } }, { "" }, 0, "=st.bin" },
	{ 192, 14, 3, { { OP_SWRITE, "", "st.bin", "s3", NULL, "st.bin",
			  REFS_WREC_F_WTIME } }, { "" }, 0, "=st.bin" },
	/*
	 * EXP-232 to 234 s2: a new 200-byte stream on tm\\t3.txt (035 T029:
	 * times, archive); ns\\multi.bin: stream m2 deleted, m4 added (T027)
	 */
	{ 232, 4, 2, { { OP_SWRITE, "tm", "t3.txt", "s", NULL, "tm/t3.txt",
			 REFS_WREC_F_WTIME } }, { "tm" }, 0, "t3.txt" },
	{ 233, 7, 2, { { OP_SWRITE, "tm", "t3.txt", "s", NULL, "tm/t3.txt",
			 REFS_WREC_F_WTIME } }, { "tm" }, 0, "t3.txt" },
	{ 234, 14, 2, { { OP_SWRITE, "tm", "t3.txt", "s", NULL, "tm/t3.txt",
			  REFS_WREC_F_WTIME } }, { "tm" }, 0, "t3.txt" },
	{ 232, 4, 2, { { OP_SDEL, "ns", "multi.bin", "m2", NULL, "ns/multi.bin",
			 REFS_WREC_F_CHTIME },
		       { OP_SWRITE, "ns", "multi.bin", "m4", NULL,
			 "ns/multi.bin", REFS_WREC_F_WTIME } }, { "ns" }, 0,
	  "multi.bin" },
	{ 233, 7, 2, { { OP_SDEL, "ns", "multi.bin", "m2", NULL, "ns/multi.bin",
			 REFS_WREC_F_CHTIME },
		       { OP_SWRITE, "ns", "multi.bin", "m4", NULL,
			 "ns/multi.bin", REFS_WREC_F_WTIME } }, { "ns" }, 0,
	  "multi.bin" },
	{ 234, 14, 2, { { OP_SDEL, "ns", "multi.bin", "m2", NULL,
			  "ns/multi.bin", REFS_WREC_F_CHTIME },
			{ OP_SWRITE, "ns", "multi.bin", "m4", NULL,
			  "ns/multi.bin", REFS_WREC_F_WTIME } }, { "ns" }, 0,
	  "multi.bin" },
	/* s3: the stream of tm\\t3.txt deleted, then tm renamed to tn */
	{ 232, 4, 3, { { OP_SDEL, "tm", "t3.txt", "s", NULL, "tn/t3.txt",
			 REFS_WREC_F_CHTIME },
		       { OP_RENAME, "", "tm", "tn", NULL, "tn",
			 REFS_WREC_F_CHTIME } }, { "tn" }, 0, "t3.txt" },
	{ 233, 7, 3, { { OP_SDEL, "tm", "t3.txt", "s", NULL, "tn/t3.txt",
			 REFS_WREC_F_CHTIME },
		       { OP_RENAME, "", "tm", "tn", NULL, "tn",
			 REFS_WREC_F_CHTIME } }, { "tn" }, 0, "t3.txt" },
	{ 234, 14, 3, { { OP_SDEL, "tm", "t3.txt", "s", NULL, "tn/t3.txt",
			  REFS_WREC_F_CHTIME },
			{ OP_RENAME, "", "tm", "tn", NULL, "tn",
			  REFS_WREC_F_CHTIME } }, { "tn" }, 0, "t3.txt" },
	/*
	 * EXP-232 to 234 s2 (lib q06y): SetFileTime on tm\\t1.txt (odd
	 * values, dates in the past), attributes 3 on tm\\t2.txt (T031,
	 * T032); t3 took a stream write in the same step: t1 and t2 only
	 */
	{ 232, 4, 2, { { OP_SETTIMES, "tm", "t1.txt", NULL, NULL, "tm/t1.txt",
			 REFS_WREC_F_CHTIME },
		       { OP_SETATTR, "tm", "t2.txt", NULL, NULL, "tm/t2.txt",
			 REFS_WREC_F_CHTIME } }, { "tm" }, 0, "t1.txt|t2.txt" },
	{ 233, 7, 2, { { OP_SETTIMES, "tm", "t1.txt", NULL, NULL, "tm/t1.txt",
			 REFS_WREC_F_CHTIME },
		       { OP_SETATTR, "tm", "t2.txt", NULL, NULL, "tm/t2.txt",
			 REFS_WREC_F_CHTIME } }, { "tm" }, 0, "t1.txt|t2.txt" },
	{ 234, 14, 2, { { OP_SETTIMES, "tm", "t1.txt", NULL, NULL, "tm/t1.txt",
			  REFS_WREC_F_CHTIME },
			{ OP_SETATTR, "tm", "t2.txt", NULL, NULL, "tm/t2.txt",
			  REFS_WREC_F_CHTIME } }, { "tm" }, 0,
	  "t1.txt|t2.txt" },
	/*
	 * EXP-191/192 (lib q06x): a file with three names in the root and
	 * hl; s2 deletes h1.txt, s3 h2.txt (the root's other files changed
	 * too: only the file's rows are compared)
	 */
	{ 191, 7, 2, { { OP_UNLINK, "", "h1.txt", NULL, NULL, "hl/h3.txt",
			 REFS_WREC_F_CHTIME } }, { "", "hl" }, 0,
	  "h1.txt|h2.txt|h3.txt" },
	{ 192, 14, 2, { { OP_UNLINK, "", "h1.txt", NULL, NULL, "hl/h3.txt",
			  REFS_WREC_F_CHTIME } }, { "", "hl" }, 0,
	  "h1.txt|h2.txt|h3.txt" },
	{ 191, 7, 3, { { OP_UNLINK, "", "h2.txt", NULL, NULL, "hl/h3.txt",
			 REFS_WREC_F_CHTIME } }, { "", "hl" }, 0,
	  "h1.txt|h2.txt|h3.txt" },
	{ 192, 14, 3, { { OP_UNLINK, "", "h2.txt", NULL, NULL, "hl/h3.txt",
			  REFS_WREC_F_CHTIME } }, { "", "hl" }, 0,
	  "h1.txt|h2.txt|h3.txt" },
	/* s2: one name of three deleted (T030); hl also took an append */
	{ 233, 7, 2, { { OP_UNLINK, "hm", "x2.txt", NULL, NULL, "hm",
			 REFS_WREC_F_WTIME } }, { "hm" }, 0, NULL },
	{ 234, 14, 2, { { OP_UNLINK, "hm", "x2.txt", NULL, NULL, "hm",
			  REFS_WREC_F_WTIME } }, { "hm" }, 0, NULL },
	/* s3: a new link (T029), then the first name deleted (T030) */
	{ 233, 7, 3, { { OP_LINK, "hl", "x.txt", "y.txt", "hm", "hm",
			 REFS_WREC_F_WTIME },
		       { OP_UNLINK, "hl", "x.txt", NULL, NULL, "hl",
			 REFS_WREC_F_WTIME } }, { "hl", "hm" }, 0, NULL },
	{ 234, 14, 3, { { OP_LINK, "hl", "x.txt", "y.txt", "hm", "hm",
			  REFS_WREC_F_WTIME },
			{ OP_UNLINK, "hl", "x.txt", NULL, NULL, "hl",
			  REFS_WREC_F_WTIME } }, { "hl", "hm" }, 0, NULL },
	/* 3.4 has no hard links (F-NS-019): the same link is refused */
	{ 232, 4, 3, { { OP_LINK, "hl", "x.txt", "y.txt", "hm", "hm",
			 REFS_WREC_F_WTIME } }, { NULL }, -EPERM, NULL },
};

static void multi_one(struct kunit *test, const struct wmulti *w)
{
	char prev[4000], next[4000], tmp[4200], what[64];
	struct refs_wns_new nw = {};
	struct refs_dev *dev = NULL;
	struct nopen win, ours = {};
	u32 bad = 0, i;
	int ret = 0;

	snprintf(what, sizeof(what), "EXP-%u s%u", w->exp, w->step);
	if (step_path(w->exp, w->step - 1, prev, sizeof(prev)) ||
	    step_path(w->exp, w->step, next, sizeof(next)))
		return;
	KUNIT_ASSERT_EQ(test, step_open(next, &win), 0);
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	for (i = 0; i < ARRAY_SIZE(w->ops) && w->ops[i].dir && !ret; i++) {
		const struct wmop *o = &w->ops[i];
		struct refs_recval rv;
		struct refs_entry e;
		u8 nb[512];
		u64 dir, t = 0;

		KUNIT_ASSERT_EQ(test, found_rec(&win, o->timeof, &e, nb, &rv), 0);
		KUNIT_ASSERT_EQ(test, refs_wrec_get_si(4, rv.val, rv.len, o->tfield,
						       &t), 0);
		/* the values Windows stored (F-WR-056, F-WR-063) */
		op_times[0] = rv.rec.t.creation;
		op_times[1] = rv.rec.t.write;
		op_times[2] = rv.rec.t.access;
		op_attr = rv.rec.attributes_raw;
		refs_recval_free(&rv);
		if (o->op == OP_WRITE) {
			/*
			 * a write from offset "to" (decimal) to the end of
			 * the file as Windows' step K holds it
			 */
			static u8 wbuf[1 << 20];
			char fp[256];
			u32 wl = 0, lk = 0;

			snprintf(fp, sizeof(fp), "%s/%s", o->dir, o->name);
			KUNIT_ASSERT_EQ(test, file_bytes(&win, fp, wbuf,
							 sizeof(wbuf), &wl, &lk),
					0);
			op_off = strtoull(o->to, NULL, 10);
			KUNIT_ASSERT_TRUE(test, op_off < wl);
			op_wdata = wbuf + op_off;
			op_wlen = wl - (u32)op_off;
		}
		if (o->op == OP_SWRITE) {
			/* the stream's content as Windows wrote it */
			char fp[256];
			u8 sn[128];
			u16 su = asc16(o->to, sn);
			struct refs_stream *st = NULL;
			struct refs_stream_info si;
			u32 done = 0;

			snprintf(fp, sizeof(fp), "%s/%s", o->dir, o->name);
			KUNIT_ASSERT_EQ(test, resolve(&win, fp, &e, nb), 0);
			KUNIT_ASSERT_EQ(test, refs_stream_open(win.ns, &e,
							       REFS_S_NAMED, sn,
							       su, &st), 0);
			refs_stream_stat(st, &si);
			KUNIT_ASSERT_TRUE(test, si.size <= sizeof(op_sdata));
			op_ssize = (u32)si.size;
			if (op_ssize)
				KUNIT_ASSERT_EQ(test, refs_stream_read(st, 0,
								       op_sdata,
								       op_ssize,
								       &done),
						0);
			refs_stream_close(st);
		}
		op_time = t;
		op_to_dir = o->todir;
		ret = op_run(test, dev, o->dir, o->name, o->op, o->to, &nw, &dir);
		op_time = 0;
	}
	if (w->refused) {
		printf("        # %s (3.%u): %d, expected %d\n", what, w->minor,
		       ret, w->refused);
		KUNIT_EXPECT_EQ(test, ret, w->refused);
		goto out;
	}
	if (ret) {
		printf("        # %s (3.%u): refused: %d\n", what, w->minor, ret);
		KUNIT_EXPECT_EQ(test, ret, 0);
		goto out;
	}
	ours.dev = dev;
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &ours.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(ours.vol, &ours.ns), 0);
	cmp_only = w->only;
	for (i = 0; i < ARRAY_SIZE(w->cmp) && w->cmp[i]; i++)
		bad += step_cmp_dir(test, &ours, &win, w->cmp[i], what);
	cmp_only = NULL;
	{
		const struct refs_pageref *r = ours.vol->ck.roots;
		u32 miss = 0, extra = 0, eo, ew;

		KUNIT_EXPECT_EQ(test, refs_wobj_verify_pair(&ours.vol->pc,
							    &ours.vol->cmap,
							    &r[REFS_ROOT_OBJECT],
							    &r[REFS_ROOT_OBJECT2]), 0);
		KUNIT_EXPECT_EQ(test, refs_pc_verify(&ours.vol->pc, &ours.vol->cmap,
						     &r[REFS_ROOT_OBJECT],
						     &r[REFS_ROOT_PARENT_CHILD],
						     &miss, &extra), 0);
		KUNIT_EXPECT_EQ(test, miss + extra, 0u);
		eo = strict_errors(test, ours.vol);
		ew = strict_errors(test, win.vol);
		if (eo > ew)
			printf("        # %s: strict errors %u, Windows %u\n", what,
			       eo, ew);
		KUNIT_EXPECT_LE(test, eo, ew);
	}
	printf("        # %s (3.%u): %s\n", what, w->minor,
	       bad ? "rows differ" : "every row equal");
	KUNIT_EXPECT_EQ(test, bad, 0u);
	refs_ns_close(ours.ns);
	refs_volume_close(ours.vol);
out:
	nclose(&win);
	refs_dev_put(dev);
	unlink(tmp);
}

static void wns_multi(struct kunit *test)
{
	char p[4000];
	u32 i, seen = 0;

	for (i = 0; i < ARRAY_SIZE(wmultis); i++) {
		if (step_path(wmultis[i].exp, wmultis[i].step, p, sizeof(p)))
			continue;
		multi_one(test, &wmultis[i]);
		seen++;
	}
	if (!seen)
		kunit_skip(test, "REFS_W20_DIR not set or without the step images");
}

static int stream_map_row(void *ctx, const struct refs_row *row);

/*
 * The clusters of a map @m of Windows' image @win: how many are used
 * there and how many of those are free on @ours (after a delete)
 */
static void clusters_freed(struct kunit *test, struct nopen *win,
			   struct nopen *ours, const struct refs_wext_map *m,
			   u32 *total, u32 *freed)
{
	struct refs_alloc *al = calloc(1, sizeof(*al));
	struct refs_alloc *wal = calloc(1, sizeof(*wal));
	u32 r, k;

	*total = 0;
	*freed = 0;
	KUNIT_ASSERT_TRUE(test, al && wal);
	KUNIT_ASSERT_EQ(test, refs_alloc_open(ours->vol, NULL, al), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_open(win->vol, NULL, wal), 0);
	for (r = 0; r < m->n; r++)
		for (k = 0; k < m->r[r].n; k++) {
			u64 lcn;

			if (refs_vlcn_to_lcn(&win->vol->cmap, m->r[r].vlcn + k,
					     &lcn) || refs_alloc_is_free(wal, lcn))
				continue;
			(*total)++;
			*freed += refs_alloc_is_free(al, lcn);
		}
	refs_alloc_release(al);
	refs_alloc_release(wal);
	free(al);
	free(wal);
}

/*
 * The pages below a record's embedded root (one level), as a map of one
 * run per page (virtual LCNs, F-REC-008): for the freed-cluster check
 */
static int rec_page_map(struct nopen *o, const char *path,
			struct refs_wext_map *m)
{
	u32 ih = REFS_REC_IHDR_OFF, kidx, n, i, cpp;
	struct refs_wext_geom g;
	struct refs_recval rv;
	struct refs_entry e;
	u8 nb[512];
	int ret = refs_wext_geom_get(&o->vol->vbr, &g);

	refs_wext_init(m, &g);
	if (!ret)
		ret = found_rec(o, path, &e, nb, &rv);
	if (ret)
		return ret;
	cpp = o->vol->vbr.clusters_per_page;
	if (rv.len > ih + REFS_IHDR_SIZE && rv.val[ih + REFS_IHDR_LEVEL_OFF]) {
		kidx = ih + refs_le32(rv.val + ih + REFS_IHDR_KIDX_START_OFF);
		n = refs_le32(rv.val + ih + REFS_IHDR_ROW_COUNT_OFF);
		for (i = 0; !ret && i < n; i++) {
			struct refs_pageref ref;
			struct refs_wext x = {};
			u32 ro = ih + refs_le16(rv.val + kidx + 4 * i);
			u32 vo = ro + refs_le16(rv.val + ro + REFS_ROW_VAL_OFF_OFF);

			if (vo + REFS_REF_ROW_SIZE > rv.len ||
			    refs_pageref_parse(rv.val + vo, REFS_REF_ROW_SIZE,
					       REFS_REF_ROW_SIZE, cpp, &ref))
				break;
			x.vcn = (u64)i * cpp;
			x.n = cpp;
			x.vlcn = ref.lcn[0];
			x.flags = REFS_WEXT_WRITTEN;
			ret = refs_wext_add(m, &x);
		}
	}
	refs_recval_free(&rv);
	return ret;
}

static int data_map(struct nopen *o, const char *path,
		    struct refs_wext_map *m)
{
	struct refs_stream *st = NULL;
	struct refs_stream_info si;
	struct refs_wext_geom g;
	struct refs_entry e;
	u8 nb[512];
	int ret = refs_wext_geom_get(&o->vol->vbr, &g);

	refs_wext_init(m, &g);
	if (!ret)
		ret = resolve(o, path, &e, nb);
	if (!ret)
		ret = refs_stream_open(o->ns, &e, REFS_S_DATA_RAW, NULL, 0, &st);
	if (ret)
		return ret;
	refs_stream_stat(st, &si);
	if (!si.resident)
		ret = refs_stream_rows(st, stream_map_row, m);
	refs_stream_close(st);
	return ret;
}

/*
 * T030, F-WR-114: both remaining names of EXP-233/234 s3's linked file
 * deleted on a copy (no capture holds this): the 0x40 row and its 0x20 row
 * go with the last name, the data is freed, the names are gone, the
 * object and parent-child tables verify and the checker finds no more
 * than on Windows' image
 */
static void wns_lastname(struct kunit *test)
{
	static const u16 exps[] = { 233, 234 };
	u32 k, seen = 0;

	for (k = 0; k < ARRAY_SIZE(exps); k++) {
		char prev[4000], tmp[4200];
		struct refs_wns_new nw = {};
		struct refs_dev *dev = NULL;
		struct nopen o = {}, win;
		struct refs_entry e;
		u8 nb[512];
		u64 dir;
		u32 miss = 0, extra = 0, eo, ew, ct = 0, cf = 0;
		struct refs_wext_map dm;

		if (step_path(exps[k], 3, prev, sizeof(prev)))
			continue;
		seen++;
		KUNIT_ASSERT_EQ(test, step_open(prev, &win), 0);
		KUNIT_ASSERT_EQ(test, data_map(&win, "hl/x3.txt", &dm), 0);
		KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
		KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
		KUNIT_EXPECT_EQ(test, op_run(test, dev, "hm", "y.txt", OP_UNLINK,
					     NULL, &nw, &dir), 0);
		KUNIT_EXPECT_EQ(test, op_run(test, dev, "hl", "x3.txt", OP_UNLINK,
					     NULL, &nw, &dir), 0);
		o.dev = dev;
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
		KUNIT_EXPECT_EQ(test, resolve(&o, "hm/y.txt", &e, nb), -ENOENT);
		KUNIT_EXPECT_EQ(test, resolve(&o, "hl/x3.txt", &e, nb), -ENOENT);
		{
			struct dtab t = {};
			u64 hl = 0;
			u32 i, r40 = 0;

			KUNIT_ASSERT_EQ(test, step_dir(&o, "hl", &hl), 0);
			KUNIT_ASSERT_EQ(test, dir_rows(&o, hl, &t), 0);
			for (i = 0; i < t.n; i++)
				r40 += refs_le16(t.r[i].key) == 0x40 ||
				       (refs_le16(t.r[i].key) == 0x20 &&
					t.r[i].vlen == 24);
			KUNIT_EXPECT_EQ(test, r40, 0u);
			dtab_free(&t);
		}
		KUNIT_EXPECT_EQ(test,
				refs_wobj_verify_pair(&o.vol->pc, &o.vol->cmap,
						      &o.vol->ck.roots[REFS_ROOT_OBJECT],
						      &o.vol->ck.roots[REFS_ROOT_OBJECT2]),
				0);
		KUNIT_EXPECT_EQ(test, refs_pc_verify(&o.vol->pc, &o.vol->cmap,
						     &o.vol->ck.roots[REFS_ROOT_OBJECT],
						     &o.vol->ck.roots[REFS_ROOT_PARENT_CHILD],
						     &miss, &extra), 0);
		KUNIT_EXPECT_EQ(test, miss + extra, 0u);
		eo = strict_errors(test, o.vol);
		ew = strict_errors(test, win.vol);
		KUNIT_EXPECT_LE(test, eo, ew);
		clusters_freed(test, &win, &o, &dm, &ct, &cf);
		KUNIT_EXPECT_EQ(test, cf, ct);
		refs_wext_free(&dm);
		printf("        # EXP-%u s3 + both names deleted: ", exps[k]);
		printf("strict errors %u (Windows' s3 %u), ", eo, ew);
		printf("%u of %u clusters freed\n", cf, ct);
		refs_ns_close(o.ns);
		refs_volume_close(o.vol);
		nclose(&win);
		refs_dev_put(dev);
		unlink(tmp);
	}
	if (!seen)
		kunit_skip(test, "REFS_W20_DIR not set or without the step images");
}

/* chmod and chown as the owner decided (2026-12-06) */
static void wns_modes(struct kunit *test)
{
	u32 a;

	KUNIT_EXPECT_EQ(test, refs_wns_chmod_attr(false, 0x20, 0644, 0444, &a),
			0);
	KUNIT_EXPECT_EQ(test, a, 0x21u);
	KUNIT_EXPECT_EQ(test, refs_wns_chmod_attr(false, 0x21, 0444, 0644, &a),
			0);
	KUNIT_EXPECT_EQ(test, a, 0x20u);
	KUNIT_EXPECT_EQ(test, refs_wns_chmod_attr(false, 0x20, 0644, 0644, &a),
			0);
	KUNIT_EXPECT_EQ(test, a, 0x20u);
	KUNIT_EXPECT_EQ(test, refs_wns_chmod_attr(false, 0x20, 0644, 0755, &a),
			-EPERM);
	KUNIT_EXPECT_EQ(test, refs_wns_chmod_attr(false, 0x20, 0644, 04644, &a),
			-EPERM);
	KUNIT_EXPECT_EQ(test, refs_wns_chmod_attr(true, 0, 0755, 0555, &a),
			-EPERM);
	KUNIT_EXPECT_EQ(test, refs_wns_chmod_attr(true, 0, 0755, 0755, &a), 0);
	KUNIT_EXPECT_EQ(test, refs_wns_chown_ok(0, 0, 0, 0), 0);
	KUNIT_EXPECT_EQ(test, refs_wns_chown_ok(0, 0, 1000, 0), -EPERM);
	KUNIT_EXPECT_EQ(test, refs_wns_chown_ok(0, 0, 0, 100), -EPERM);
}

/* @path split into its folder and name ('/' between components) */
static void path_split(const char *path, char *dir, size_t n,
		       const char **name)
{
	const char *sl = strrchr(path, '/');

	if (!sl) {
		dir[0] = 0;
		*name = path;
		return;
	}
	snprintf(dir, n, "%.*s", (int)(sl - path), path);
	*name = sl + 1;
}

/* A write or a SetLength on the file at @path */
static int op_write(struct kunit *test, struct refs_dev *dev, const char *path,
		    u64 off, const u8 *data, u32 len)
{
	struct refs_wns_new nw = {};
	const char *name;
	char d[256];
	u64 dir;

	path_split(path, d, sizeof(d), &name);
	op_off = off;
	op_wdata = data;
	op_wlen = len;
	return op_run(test, dev, d, name, OP_WRITE, NULL, &nw, &dir);
}

static int op_size(struct kunit *test, struct refs_dev *dev, const char *path,
		   u64 size)
{
	struct refs_wns_new nw = {};
	const char *name;
	char d[256];
	u64 dir;

	path_split(path, d, sizeof(d), &name);
	op_off = size;
	return op_run(test, dev, d, name, OP_SETSIZE, NULL, &nw, &dir);
}

/*
 * 035 T016: the record side of data writes against Windows' q058 steps
 * (EXP-187 to EXP-189): the change of one file between two steps is found
 * from the bytes (a truncate or SetLength, else a write of the changed
 * range) and run through refs_wns_write() / refs_wns_setsize() at
 * Windows' last write time; then the file's standard information (times,
 * attributes, size, allocated size), its bytes, and the stream table's
 * summary (or the resident value) equal Windows'. The clusters' places are
 * the allocator's (not compared).
 */
struct wdat {
	u16 exp;
	u8 minor;
	u8 step;
	const char *path;
	u8 writes;	/* the write split in this many pieces (as Windows) */
};

static const struct wdat wdats[] = {
	{ 187, 4, 2, "app.bin", 1 }, { 188, 7, 2, "app.bin", 1 },
	{ 189, 14, 2, "app.bin", 1 },
	{ 187, 4, 3, "ov.bin", 1 }, { 188, 7, 3, "ov.bin", 1 },
	{ 189, 14, 3, "ov.bin", 1 },
	{ 187, 4, 3, "app.bin", 255 }, { 188, 7, 3, "app.bin", 255 },
	{ 189, 14, 3, "app.bin", 255 },
	{ 187, 4, 4, "ov.bin", 1 }, { 188, 7, 4, "ov.bin", 1 },
	{ 189, 14, 4, "ov.bin", 1 },
	{ 187, 4, 4, "sz005000.bin", 1 }, { 188, 7, 4, "sz005000.bin", 1 },
	{ 189, 14, 4, "sz005000.bin", 1 },
	{ 187, 4, 4, "sz000100.bin", 1 }, { 188, 7, 4, "sz000100.bin", 1 },
	{ 189, 14, 4, "sz000100.bin", 1 },
	/*
	 * EXP-230/231 s2 (3.14, 4 and 64 KiB): 500 bytes appended to resident
	 * files (F-REC-049: exact afterwards) and to integrity files (one
	 * cluster each, copy on write, F-WR-053)
	 */
	{ 230, 14, 2, "plain/p100", 1 }, { 230, 14, 2, "plain/p1000", 1 },
	{ 230, 14, 2, "int/i100", 1 }, { 230, 14, 2, "int/i1000", 1 },
	{ 231, 14, 2, "plain/p100", 1 }, { 231, 14, 2, "plain/p1000", 1 },
	{ 231, 14, 2, "int/i100", 1 }, { 231, 14, 2, "int/i1000", 1 },
	/*
	 * EXP-209 to EXP-214 (integrity files, 3.4, 3.7, 3.14 at 4 and 64
	 * KiB): s2 100 bytes appended, s3 1 KiB overwritten inside a unit,
	 * s4 one unit overwritten (copy on write, F-WR-048)
	 */
	{ 209, 4, 2, "int/a20k", 1 }, { 210, 4, 2, "int/a20k", 1 },
	{ 211, 7, 2, "int/a20k", 1 }, { 212, 7, 2, "int/a20k", 1 },
	{ 213, 14, 2, "int/a20k", 1 }, { 214, 14, 2, "int/a20k", 1 },
	{ 209, 4, 3, "int/a20k", 1 }, { 210, 4, 3, "int/a20k", 1 },
	{ 211, 7, 3, "int/a20k", 1 }, { 212, 7, 3, "int/a20k", 1 },
	{ 213, 14, 3, "int/a20k", 1 }, { 214, 14, 3, "int/a20k", 1 },
	{ 209, 4, 4, "int/a20k", 1 }, { 210, 4, 4, "int/a20k", 1 },
	{ 211, 7, 4, "int/a20k", 1 }, { 212, 7, 4, "int/a20k", 1 },
	{ 213, 14, 4, "int/a20k", 1 }, { 214, 14, 4, "int/a20k", 1 },
	/* s3: 3,000 bytes more: resident files convert (F-WR-057) */
	{ 230, 14, 3, "plain/p100", 1 }, { 230, 14, 3, "int/i1000", 1 },
	{ 231, 14, 3, "plain/p100", 1 }, { 231, 14, 3, "int/i1000", 1 },
};

/* The data value of a record: the stream table or the resident value */
struct dval {
	u8 val[4096];
	u32 len;
	bool table;
	u8 minor;
};

static int dval_cb(void *ctx, const struct refs_attr *a)
{
	struct dval *d = ctx;

	if (a->type != 0x80 || a->len > sizeof(d->val))
		return 0;
	if (d->minor == 4 || (a->has_elem && a->elem[0] == 0x1000)) {
		memcpy(d->val, a->val, a->len);
		d->len = a->len;
		d->table = true;
	} else if (!a->has_elem) {
		memcpy(d->val, a->val, a->len);
		d->len = a->len;
	}
	return 0;
}

static void data_one(struct kunit *test, const struct wdat *w)
{
	char prev[4000], next[4000], tmp[4200], what[64];
	struct nopen pa, pb, ours = {};
	struct refs_recval ra, rb;
	struct refs_entry e;
	struct refs_dev *dev = NULL;
	struct dval *da = calloc(1, sizeof(*da)), *db = calloc(1, sizeof(*db));
	u8 *a = malloc(4u << 20), *b = malloc(4u << 20), nb[512];
	u32 la = 0, lb = 0, links, i, bad = 0;
	u64 d0 = U64_MAX, d1 = 0, k, t;
	int ret = 0;

	KUNIT_ASSERT_TRUE(test, a && b && da && db);
	snprintf(what, sizeof(what), "EXP-%u s%u %s", w->exp, w->step, w->path);
	if (step_path(w->exp, w->step - 1, prev, sizeof(prev)) ||
	    step_path(w->exp, w->step, next, sizeof(next)))
		goto done;
	KUNIT_ASSERT_EQ(test, step_open(prev, &pa), 0);
	KUNIT_ASSERT_EQ(test, step_open(next, &pb), 0);
	KUNIT_ASSERT_EQ(test, file_bytes(&pa, w->path, a, 4u << 20, &la, &links),
			0);
	KUNIT_ASSERT_EQ(test, file_bytes(&pb, w->path, b, 4u << 20, &lb, &links),
			0);
	KUNIT_ASSERT_EQ(test, found_rec(&pb, w->path, &e, nb, &rb), 0);
	t = rb.rec.t.write;
	nclose(&pa);
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	for (k = 0; k < la && k < lb; k++)
		if (a[k] != b[k]) {
			if (d0 == U64_MAX)
				d0 = k;
			d1 = k + 1;
		}
	for (k = la; k < lb; k++)
		if (b[k]) {
			if (d0 == U64_MAX)
				d0 = k;
			d1 = k + 1;
		}
	op_time = t;
	if (d0 == U64_MAX) {
		/* a truncate, or a SetLength up (zeros) */
		ret = op_size(test, dev, w->path, lb);
	} else {
		u64 n = d1 - d0, piece = (n + w->writes - 1) / w->writes;

		for (k = d0; !ret && k < d1; k += piece)
			ret = op_write(test, dev, w->path, k, b + k,
				       (u32)(d1 - k < piece ? d1 - k : piece));
		if (!ret && lb > d1)
			ret = op_size(test, dev, w->path, lb);
	}
	op_time = 0;
	if (ret) {
		printf("        # %s (3.%u): refused: %d\n", what, w->minor, ret);
		KUNIT_EXPECT_EQ(test, ret, 0);
		goto out;
	}
	ours.dev = dev;
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &ours.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(ours.vol, &ours.ns), 0);
	if (getenv("WNS_DUMP")) {
		cmp_only = w->path;
		step_cmp_dir(test, &ours, &pb, "", what);
		cmp_only = NULL;
	}
	KUNIT_ASSERT_EQ(test, file_bytes(&ours, w->path, a, 4u << 20, &la,
					 &links), 0);
	if (la != lb || memcmp(a, b, lb)) {
		printf("        # %s: bytes differ\n", what);
		bad++;
	}
	KUNIT_ASSERT_EQ(test, found_rec(&ours, w->path, &e, nb, &ra), 0);
	/* times, attributes, size, allocated size */
	for (i = 0; i < 0x40; i += 8) {
		if (i == 0x28)
			continue;	/* the security reference */
		/*
		 * a 3.14 truncate: Windows' change time a few milliseconds
		 * after its last write time (two moments); the writer gives
		 * both the one operation time
		 */
		if (i == 0x10 && refs_le64(ra.val + SI0 + i) == t &&
		    refs_le64(rb.val + SI0 + i) > t &&
		    refs_le64(rb.val + SI0 + i) - t < 1000000)
			continue;
		if (memcmp(ra.val + SI0 + i, rb.val + SI0 + i, 8)) {
			printf("        # %s: standard information +0x%x ", what,
			       i);
			printf("%016llx, Windows %016llx\n",
			       (unsigned long long)refs_le64(ra.val + SI0 + i),
			       (unsigned long long)refs_le64(rb.val + SI0 + i));
			bad++;
		}
	}
	da->minor = w->minor;
	db->minor = w->minor;
	refs_attr_iter(ours.vol, &ra, dval_cb, da);
	refs_attr_iter(pb.vol, &rb, dval_cb, db);
	if (da->table != db->table) {
		printf("        # %s: table %d, Windows %d\n", what, da->table,
		       db->table);
		bad++;
	} else if (da->table) {
		if (da->len < 0x28 + 96 || db->len < 0x28 + 96 ||
		    memcmp(da->val + 0x28, db->val + 0x28, 96)) {
			printf("        # %s: table summary differs\n", what);
			bad++;
		}
	} else if (da->len != db->len || memcmp(da->val, db->val, da->len)) {
		printf("        # %s: resident value differs (%u, %u)\n", what,
		       da->len, db->len);
		bad++;
	}
	KUNIT_EXPECT_LE(test, strict_errors(test, ours.vol),
			strict_errors(test, pb.vol));
	{
		/*
		 * F-WR-019, F-WR-048: a cluster of the old map that the new
		 * one no longer holds is free (copy on write, truncate)
		 */
		struct refs_wext_map om, nm;
		struct refs_alloc *al = calloc(1, sizeof(*al));
		u32 r, q, lost = 0, gone = 0;

		KUNIT_ASSERT_NOT_NULL(test, al);
		KUNIT_ASSERT_EQ(test, step_open(prev, &pa), 0);
		KUNIT_ASSERT_EQ(test, data_map(&pa, w->path, &om), 0);
		KUNIT_ASSERT_EQ(test, data_map(&ours, w->path, &nm), 0);
		KUNIT_ASSERT_EQ(test, refs_alloc_open(ours.vol, NULL, al), 0);
		for (r = 0; r < om.n; r++)
			for (k = 0; k < om.r[r].n; k++) {
				u64 v = om.r[r].vlcn + k, lcn;
				bool kept = false;

				for (q = 0; q < nm.n && !kept; q++)
					kept = v >= nm.r[q].vlcn &&
					       v < nm.r[q].vlcn + nm.r[q].n;
				if (kept || refs_vlcn_to_lcn(&ours.vol->cmap, v,
							     &lcn))
					continue;
				gone++;
				lost += !refs_alloc_is_free(al, lcn);
			}
		if (lost)
			printf("        # %s: %u of %u released clusters not free\n",
			       what, lost, gone);
		KUNIT_EXPECT_EQ(test, lost, 0u);
		refs_alloc_release(al);
		free(al);
		refs_wext_free(&om);
		refs_wext_free(&nm);
		nclose(&pa);
	}
	printf("        # %s (3.%u): %s\n", what, w->minor,
	       bad ? "differs" : "record and bytes equal");
	KUNIT_EXPECT_EQ(test, bad, 0u);
	refs_recval_free(&ra);
	refs_ns_close(ours.ns);
	refs_volume_close(ours.vol);
out:
	refs_recval_free(&rb);
	nclose(&pb);
	refs_dev_put(dev);
	unlink(tmp);
done:
	free(a);
	free(b);
	free(da);
	free(db);
}

static void wns_data(struct kunit *test)
{
	char p[4000];
	u32 i, seen = 0;

	for (i = 0; i < ARRAY_SIZE(wdats); i++) {
		if (step_path(wdats[i].exp, wdats[i].step, p, sizeof(p)))
			continue;
		data_one(test, &wdats[i]);
		seen++;
	}
	if (!seen)
		kunit_skip(test, "REFS_W20_DIR not set or without the step images");
}

/* The 0xB0 rows of a record, joined in key order, for a compare */
struct srows {
	u8 buf[8192];
	u32 used;
};

static int srows_cb(void *ctx, const struct refs_attr *a)
{
	struct srows *r = ctx;

	if (a->type != 0xB0 || r->used + a->len + 2 * a->name_len > 8192)
		return 0;
	memcpy(r->buf + r->used, a->name, 2u * a->name_len);
	r->used += 2u * a->name_len;
	memcpy(r->buf + r->used, a->val, a->len);
	r->used += a->len;
	return 0;
}

/*
 * 035 T026/T027 with 034 on 3.14 (EXP-192 s2, st.bin): stream s1 grows
 * from 100 to 5,000 bytes (a resident stream becomes a reference with a
 * new stream ID, F-STRM-017, F-STRM-018) and the non-resident 70,000-byte
 * s2 is deleted (its clusters freed, its 0x200 rows gone). Compared with
 * Windows' s2: the standard information (times, attributes, flags, the
 * last stream ID at +0x74), every 0xB0 row byte for byte, s1's bytes;
 * the checker finds no more than on Windows' image. (The stream tables'
 * extents name our own clusters.)
 */
static void wns_streams14(struct kunit *test)
{
	char prev[4000], next[4000], tmp[4200];
	struct nopen win, ours = {};
	struct refs_recval ra, rb;
	struct refs_entry e;
	struct refs_dev *dev = NULL;
	struct refs_wns_new nw = {};
	struct srows *sa = calloc(1, sizeof(*sa)), *sb = calloc(1, sizeof(*sb));
	u8 *got = malloc(140 * 1024), nb[512];
	u32 len = 0, blen = 0, i;
	u64 dir;

	KUNIT_ASSERT_TRUE(test, sa && sb && got);
	if (step_path(192, 1, prev, sizeof(prev)) ||
	    step_path(192, 2, next, sizeof(next))) {
		free(sa);
		free(sb);
		free(got);
		kunit_skip(test, "REFS_W20_DIR not set or without EXP-192");
	}
	KUNIT_ASSERT_EQ(test, step_open(next, &win), 0);
	KUNIT_ASSERT_EQ(test, found_rec(&win, "st.bin", &e, nb, &rb), 0);
	KUNIT_ASSERT_EQ(test, stream_bytes(&win, "st.bin", "s1", op_sdata,
					   sizeof(op_sdata), &blen), 0);
	op_ssize = blen;
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	op_time = rb.rec.t.write;
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "", "st.bin", OP_SWRITE, "s1",
				     &nw, &dir), 0);
	op_time = rb.rec.t.change;
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "", "st.bin", OP_SDEL, "s2",
				     &nw, &dir), 0);
	op_time = 0;
	ours.dev = dev;
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &ours.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(ours.vol, &ours.ns), 0);
	KUNIT_ASSERT_EQ(test, found_rec(&ours, "st.bin", &e, nb, &ra), 0);
	for (i = 0; i < 0x78; i += 8)
		if (i != 0x28 && i != 0x40 && i != 0x48)
			KUNIT_EXPECT_EQ(test, refs_le64(ra.val + SI0 + i),
					refs_le64(rb.val + SI0 + i));
	refs_attr_iter(ours.vol, &ra, srows_cb, sa);
	refs_attr_iter(win.vol, &rb, srows_cb, sb);
	KUNIT_EXPECT_EQ(test, sa->used, sb->used);
	KUNIT_EXPECT_EQ(test, memcmp(sa->buf, sb->buf, sa->used), 0);
	KUNIT_EXPECT_EQ(test, stream_bytes(&ours, "st.bin", "s1", got,
					   140 * 1024, &len), 0);
	KUNIT_EXPECT_EQ(test, len, blen);
	KUNIT_EXPECT_EQ(test, memcmp(got, op_sdata, blen), 0);
	KUNIT_EXPECT_NE(test, stream_bytes(&ours, "st.bin", "s2", got,
					   140 * 1024, &len), 0);
	KUNIT_EXPECT_LE(test, strict_errors(test, ours.vol),
			strict_errors(test, win.vol));
	printf("        # EXP-192 s2 st.bin (3.14): stream ID +0x74 %x ",
	       refs_le32(ra.val + SI0 + 0x74));
	printf("(Windows %x), 0xB0 rows %s\n", refs_le32(rb.val + SI0 + 0x74),
	       sa->used == sb->used && !memcmp(sa->buf, sb->buf, sa->used) ?
	       "equal" : "differ");
	refs_recval_free(&ra);
	refs_recval_free(&rb);
	refs_ns_close(ours.ns);
	refs_volume_close(ours.vol);
	/*
	 * the reference rewritten: 3,000 bytes, then 100 (it stays a
	 * reference, F-STRM-018); the ID stays (F-STRM-017)
	 */
	for (i = 0; i < 2; i++) {
		u32 sz = i ? 100 : 3000, k;

		for (k = 0; k < sz; k++)
			op_sdata[k] = (u8)(k * 11 + i);
		op_ssize = sz;
		KUNIT_EXPECT_EQ(test, op_run(test, dev, "", "st.bin", OP_SWRITE,
					     "s1", &nw, &dir), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &ours.vol), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_open(ours.vol, &ours.ns), 0);
		KUNIT_EXPECT_EQ(test, stream_bytes(&ours, "st.bin", "s1", got,
						   140 * 1024, &len), 0);
		KUNIT_EXPECT_EQ(test, len, sz);
		KUNIT_EXPECT_EQ(test, memcmp(got, op_sdata, sz), 0);
		KUNIT_ASSERT_EQ(test, found_rec(&ours, "st.bin", &e, nb, &ra), 0);
		KUNIT_EXPECT_EQ(test, refs_le32(ra.val + SI0 + 0x74), 0xF001u);
		refs_recval_free(&ra);
		KUNIT_EXPECT_LE(test, strict_errors(test, ours.vol),
				strict_errors(test, win.vol));
		refs_ns_close(ours.ns);
		refs_volume_close(ours.vol);
	}
	nclose(&win);
	refs_dev_put(dev);
	unlink(tmp);
	free(sa);
	free(sb);
	free(got);
}

static int stream_map_row(void *ctx, const struct refs_row *row)
{
	return refs_wext_load_row(ctx, row->val, row->val_len);
}

/*
 * T026 rest (F-WR-045, F-WR-035): a 3.14 file with a non-resident named
 * stream deleted (EXP-192 s1 st.bin: s1 resident, s2 a 70,000-byte
 * reference): the file and every stream gone, their clusters freed, the
 * checker finding no more than on Windows' image
 */
static void wns_delstreams(struct kunit *test)
{
	char prev[4000], tmp[4200];
	struct nopen win, o = {};
	struct refs_wns_new nw = {};
	struct refs_dev *dev = NULL;
	struct refs_entry e;
	u8 nb[512];
	u64 dir;

	struct refs_wext_geom g;
	struct refs_wext_map m;
	struct refs_alloc *al = calloc(1, sizeof(*al));
	u32 r, k, busy = 0, freed = 0, total = 0;

	KUNIT_ASSERT_NOT_NULL(test, al);
	if (step_path(192, 1, prev, sizeof(prev))) {
		free(al);
		kunit_skip(test, "REFS_W20_DIR not set or without EXP-192");
	}
	KUNIT_ASSERT_EQ(test, step_open(prev, &win), 0);
	/* s2's clusters on Windows' image */
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&win.vol->vbr, &g), 0);
	refs_wext_init(&m, &g);
	{
		struct refs_stream *st = NULL;
		u8 sn[8];
		u16 su = asc16("s2", sn);

		KUNIT_ASSERT_EQ(test, resolve(&win, "st.bin", &e, nb), 0);
		KUNIT_ASSERT_EQ(test, refs_stream_open(win.ns, &e, REFS_S_NAMED,
						       sn, su, &st), 0);
		KUNIT_ASSERT_EQ(test, refs_stream_rows(st, stream_map_row, &m),
				0);
		refs_stream_close(st);
	}
	KUNIT_ASSERT_NE(test, m.n, 0u);
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "", "st.bin", OP_UNLINK, NULL,
				     &nw, &dir), 0);
	o.dev = dev;
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_EXPECT_EQ(test, resolve(&o, "st.bin", &e, nb), -ENOENT);
	KUNIT_EXPECT_LE(test, strict_errors(test, o.vol),
			strict_errors(test, win.vol));
	/* every cluster of s2: used on Windows' image, free on ours */
	KUNIT_ASSERT_EQ(test, refs_alloc_open(o.vol, NULL, al), 0);
	{
		struct refs_alloc *wal = calloc(1, sizeof(*wal));

		KUNIT_ASSERT_NOT_NULL(test, wal);
		KUNIT_ASSERT_EQ(test, refs_alloc_open(win.vol, NULL, wal), 0);
		for (r = 0; r < m.n; r++)
			for (k = 0; k < m.r[r].n; k++) {
				u64 lcn;

				if (refs_vlcn_to_lcn(&win.vol->cmap,
						     m.r[r].vlcn + k, &lcn))
					continue;
				total++;
				busy += !refs_alloc_is_free(wal, lcn);
				freed += refs_alloc_is_free(al, lcn);
			}
		refs_alloc_release(wal);
		free(wal);
	}
	printf("        # EXP-192 s1 st.bin deleted: s2's %u clusters, ", total);
	printf("%u used on Windows' image, %u free after\n", busy, freed);
	KUNIT_EXPECT_GT(test, total, 0u);
	KUNIT_EXPECT_EQ(test, busy, total);
	KUNIT_EXPECT_EQ(test, freed, total);
	refs_alloc_release(al);
	free(al);
	refs_wext_free(&m);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	nclose(&win);
	refs_dev_put(dev);
	unlink(tmp);
}

/*
 * T015: the per-entry gate on every entry of the base and feature images,
 * against what the reader sees of each entry (the attributes 0x400,
 * 0x40000, 0x4000, the reparse tag, snapshot streams): the gate refuses
 * exactly those, a plain entry passes
 */
struct gent {
	u8 name[512];
	u16 len;
	u8 subtype;
	u64 fno;
	u64 dir;
	bool is_dir;
};

struct glist {
	struct gent *e;
	u32 n, cap;
};

static int gcollect(void *ctx, const struct refs_entry *e)
{
	struct glist *l = ctx;

	if (l->n == l->cap) {
		struct gent *ne = realloc(l->e, (l->cap + 256) * sizeof(*ne));

		if (!ne)
			return -ENOMEM;
		l->e = ne;
		l->cap += 256;
	}
	if (e->name_len > 255)
		return 0;
	memcpy(l->e[l->n].name, e->name, 2u * e->name_len);
	l->e[l->n].len = e->name_len;
	l->e[l->n].subtype = e->subtype;
	l->e[l->n].fno = e->file_number;
	l->e[l->n].dir = e->dir_id;
	l->e[l->n].is_dir = e->is_dir;
	l->n++;
	return 0;
}

static int gsnap(void *ctx, const struct refs_stream_ent *se)
{
	if (se->snapshot)
		*(bool *)ctx = true;
	return 0;
}

static void gate_image(struct kunit *test, const struct nimage *im)
{
	struct nopen o = {};
	u64 *todo = calloc(8192, sizeof(u64));
	u32 nt = 1, t, i, seen = 0, refused = 0, plain = 0, bad = 0;
	u32 by[6] = {};

	KUNIT_ASSERT_NOT_NULL(test, todo);
	KUNIT_ASSERT_EQ(test, nopen(im, &o), 0);
	todo[0] = REFS_NS_ROOT;
	for (t = 0; t < nt; t++) {
		struct glist l = {};

		if (refs_ns_list(o.ns, todo[t], 0, gcollect, &l)) {
			free(l.e);
			continue;
		}
		for (i = 0; i < l.n; i++) {
			struct refs_entry e = { .name = l.e[i].name,
						.name_len = l.e[i].len,
						.subtype = l.e[i].subtype,
						.file_number = l.e[i].fno,
						.dir_id = l.e[i].dir,
						.is_dir = l.e[i].is_dir };
			struct refs_recval rv;
			const char *feat = NULL;
			unsigned int want = 0;
			bool snap = false;
			u32 attr;
			int ret;

			if (e.is_dir && nt < 8192)
				todo[nt++] = e.dir_id;
			if (refs_ns_record(o.ns, &e, &rv))
				continue;
			seen++;
			attr = rv.rec.attributes_raw;
			if ((attr & 0x400) || rv.rec.reparse_tag)
				want |= REFS_WGATE_F_REPARSE;
			/* EAs are written on 3.14 (spec 050 FR-002) */
			if ((attr & 0x40000) && im->minor != 14)
				want |= REFS_WGATE_F_EA;
			if (attr & 0x4000)
				want |= REFS_WGATE_F_EFS;
			if (!e.is_dir &&
			    !refs_stream_list(o.ns, &e, gsnap, &snap) && snap)
				want |= REFS_WGATE_F_SNAPSHOT;
			ret = refs_wgate_entry(&o.vol->pc, &o.vol->cmap, rv.holder,
					       rv.val, rv.len, e.is_dir, 0, &feat);
			/* 3.14 refuses EFS for want of a key (054 FR-004) */
			if (ret == -EACCES &&
			    (im->minor != 14 ||
			     feat != refs_wgate_feature(REFS_WGATE_F_EFS)))
				bad++;
			if (ret == -EOPNOTSUPP || ret == -EACCES) {
				u32 b;

				refused++;
				for (b = 0; b < 6; b++)
					if (feat == refs_wgate_feature(1u << b))
						by[b]++;
			} else if (!ret) {
				plain++;
			}
			/* every feature the reader sees is refused */
			if (want && ret != -EOPNOTSUPP && ret != -EACCES)
				bad++;
			if (!want && ret && getenv("WNS_DEBUG"))
				printf("        #  refused beyond the reader: %s\n",
				       feat ? feat : "error");
			refs_recval_free(&rv);
		}
		free(l.e);
	}
	printf("        # %s (3.%u %s): %u entries, %u pass, %u refused ",
	       strrchr(im->path, '/') + 1, im->minor, im->dataset, seen, plain,
	       refused);
	printf("(reparse %u, EA %u, EFS %u, snapshots %u, schema %u)\n",
	       by[0], by[1], by[2], by[3], by[4]);
	KUNIT_EXPECT_EQ(test, bad, 0u);
	KUNIT_EXPECT_GT(test, plain, 0u);
	nclose(&o);
	free(todo);
}

static void wns_gate(struct kunit *test)
{
	static const char *const sets[] = { "base", "features" };
	static const u32 minors[] = { 4, 7, 14 };
	u32 i, k, seen = 0;

	for (i = 0; i < ARRAY_SIZE(minors); i++)
		for (k = 0; k < ARRAY_SIZE(sets); k++) {
			const struct nimage *im = find_image(minors[i], 4096,
							     sets[k]);

			if (!im)
				continue;
			gate_image(test, im);
			seen++;
		}
	/* EXP-726 s2 (3.14): entries with extended attributes */
	{
		static struct nimage ea;
		char p[4000], tmp[4200];

		if (!step_path(726, 2, p, sizeof(p))) {
			struct refs_wns_new nw = {};
			struct refs_dev *dev = NULL;
			u64 dir;

			snprintf(ea.path, sizeof(ea.path), "%s", p);
			ea.major = 3;
			ea.minor = 14;
			ea.cs = 4096;
			snprintf(ea.dataset, sizeof(ea.dataset), "w20");
			gate_image(test, &ea);
			seen++;
			/* entries with EAs change like the others */
			KUNIT_ASSERT_EQ(test, copy_image(p, 0, tmp, sizeof(tmp)),
					0);
			KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
			op_attr = 0x2;
			KUNIT_EXPECT_EQ(test, op_run(test, dev, "e", "lower.txt",
						     OP_SETATTR, NULL, &nw, &dir),
					0);
			KUNIT_EXPECT_EQ(test, op_run(test, dev, "e", "lower.txt",
						     OP_RENAME, "x.txt", &nw, &dir),
					0);
			KUNIT_EXPECT_EQ(test, op_run(test, dev, "e", "mixed.txt",
						     OP_UNLINK, NULL, &nw, &dir),
					0);
			op_off = 1;
			op_wdata = (const u8 *)"z";
			op_wlen = 1;
			KUNIT_EXPECT_EQ(test, op_run(test, dev, "e", "space.txt",
						     OP_WRITE, NULL, &nw, &dir),
					0);
			/* an entry without EAs next to them changes */
			KUNIT_EXPECT_EQ(test, op_run(test, dev, "e", "n255.txt",
						     OP_SETATTR, NULL, &nw, &dir),
					0);
			refs_dev_put(dev);
			unlink(tmp);
		}
	}
	/* the 3.14 feature image: a file with stream snapshots stays as it is */
	{
		const struct nimage *im = find_image(14, 4096, "features");

		if (im) {
			struct refs_wns_new nw = {};
			struct refs_dev *dev = NULL;
			char tmp[4200];
			u64 dir;

			KUNIT_ASSERT_EQ(test, copy_image(im->path, im->offset, tmp,
							 sizeof(tmp)), 0);
			KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
			op_off = 0;
			op_wdata = (const u8 *)"z";
			op_wlen = 1;
			KUNIT_EXPECT_EQ(test, op_run(test, dev, "snapshots",
						     "two-snaps.bin", OP_WRITE,
						     NULL, &nw, &dir),
					-EOPNOTSUPP);
			KUNIT_EXPECT_EQ(test, op_run(test, dev, "snapshots",
						     "two-snaps.bin", OP_RENAME,
						     "y.bin", &nw, &dir),
					-EOPNOTSUPP);
			refs_dev_put(dev);
			unlink(tmp);
		}
	}
	if (!seen)
		kunit_skip(test, "no base or feature image in REFS_LAB_LIST");
}

/*
 * T034: random sequences of the operations against a dictionary model on
 * copies of Windows' EXP-203 to EXP-205 s1 volumes (3.4, 3.7, 3.14): after
 * every operation every name of the file it touched reads the model's
 * bytes and link count, every 20 operations the checker finds nothing and
 * the object table copies are equal. Refusals the code states (3.4 moves
 * and links) leave the model as it is; any other error fails.
 */
#define MODEL_FILES	24
#define MODEL_OPS	1000

struct mname {
	char path[32];		/* "A/m12.bin" */
	int grp;		/* the file, -1 for a free slot */
};

struct mfile {
	u8 *data;
	u32 size;
	u32 links;
	u32 slen;		/* its stream "s", 0 for none */
};

struct model {
	struct mname n[MODEL_FILES * 2];
	struct mfile f[MODEL_FILES];
	u32 seed;
};

static u32 mrand(struct model *m)
{
	m->seed = m->seed * 1103515245u + 12345u;
	return m->seed >> 8;
}

static int mfree_name(struct model *m)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(m->n); i++)
		if (m->n[i].grp < 0)
			return i;
	return -1;
}

static int mfree_file(struct model *m)
{
	u32 i;

	for (i = 0; i < MODEL_FILES; i++)
		if (!m->f[i].links)
			return i;
	return -1;
}

static int mpick(struct model *m)
{
	u32 i, k, live = 0;

	for (i = 0; i < ARRAY_SIZE(m->n); i++)
		live += m->n[i].grp >= 0;
	if (!live)
		return -1;
	k = mrand(m) % live;
	for (i = 0; i < ARRAY_SIZE(m->n); i++)
		if (m->n[i].grp >= 0 && !k--)
			return i;
	return -1;
}

static bool mexists(struct model *m, const char *path)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(m->n); i++)
		if (m->n[i].grp >= 0 && !strcmp(m->n[i].path, path))
			return true;
	return false;
}

/* Every name of file @g reads its bytes and link count */
static u32 mverify(struct kunit *test, struct refs_dev *dev, struct model *m,
		   int g, u8 *buf)
{
	struct nopen o = { .dev = dev };
	u32 i, bad = 0, len, links;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	for (i = 0; i < ARRAY_SIZE(m->n); i++) {
		if (m->n[i].grp != g)
			continue;
		if (file_bytes(&o, m->n[i].path, buf, 1 << 20, &len, &links) ||
		    len != m->f[g].size || memcmp(buf, m->f[g].data, len) ||
		    links != m->f[g].links) {
			printf("        #  %s: size %u, model %u, links %u/%u\n",
			       m->n[i].path, len, m->f[g].size, links,
			       m->f[g].links);
			bad++;
		}
		if (m->f[g].slen &&
		    (stream_bytes(&o, m->n[i].path, "s", buf, 1 << 20, &len) ||
		     len != m->f[g].slen)) {
			printf("        #  %s:s size %u, model %u\n",
			       m->n[i].path, len, m->f[g].slen);
			bad++;
		}
	}
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	return bad;
}

static void model_run(struct kunit *test, u16 exp, u8 minor)
{
	char prev[4000], tmp[4200];
	struct model *m = calloc(1, sizeof(*m));
	u8 *buf = malloc(1 << 20), *wb = malloc(8192);
	struct refs_wns_new nw = {};
	struct refs_dev *dev = NULL;
	u32 i, done = 0, refused = 0, bad = 0, k;
	u32 count[13] = {}, nref[13] = {}, big = 0;
	char dirs[8][16];
	u32 ndirs = 0;
	u64 dir;

	KUNIT_ASSERT_TRUE(test, m && buf && wb);
	if (step_path(exp, 1, prev, sizeof(prev)))
		goto out;
	for (i = 0; i < ARRAY_SIZE(m->n); i++)
		m->n[i].grp = -1;
	m->seed = 0x5EED0000u + exp;
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	for (i = 0; i < MODEL_OPS && !bad; i++) {
		u32 op = mrand(m) % 13, t;
		int ni = mpick(m), g = ni >= 0 ? m->n[ni].grp : -1, ret = 0;
		char d[4], nm[16], np[32];
		const char *slash;

		if (op == 11 || op == 12) {
			/*
			 * empty folders: made in A or B, moved between them
			 * (3.7, 3.14), removed (FR-014, FR-023, FR-026)
			 */
			char dn[16], *dp;

			if (op == 11 && ndirs < ARRAY_SIZE(dirs) &&
			    (ndirs < 2 || mrand(m) & 1)) {
				snprintf(d, sizeof(d), "%s", mrand(m) & 1 ? "A" : "B");
				snprintf(dn, sizeof(dn), "d%u", i);
				ret = op_run(test, dev, d, dn, OP_MKDIR, NULL, &nw,
					     &dir);
				if (!ret)
					snprintf(dirs[ndirs++], sizeof(dirs[0]),
						 "%.1s/%.12s", d, dn);
			} else if (op == 11 && ndirs) {
				k = mrand(m) % ndirs;
				dp = dirs[k];
				snprintf(d, sizeof(d), "%.1s", dp);
				snprintf(dn, sizeof(dn), "%s", dp + 2);
				op_to_dir = d[0] == 'A' ? "B" : "A";
				ret = op_run(test, dev, d, dn, OP_MOVE, dn, &nw,
					     &dir);
				if (!ret)
					dp[0] = op_to_dir[0];
				op_to_dir = NULL;
			} else if (op == 12 && ndirs) {
				k = mrand(m) % ndirs;
				dp = dirs[k];
				snprintf(d, sizeof(d), "%.1s", dp);
				snprintf(dn, sizeof(dn), "%s", dp + 2);
				ret = op_run(test, dev, d, dn, OP_RMDIR, NULL, &nw,
					     &dir);
				if (!ret)
					memcpy(dirs[k], dirs[--ndirs], sizeof(dirs[0]));
			} else {
				continue;
			}
			snprintf(nm, sizeof(nm), "%s", dn);
			g = -1;
			goto checked;
		}
		if (ni < 0 || op == 0) {
			/* create */
			int fn = mfree_name(m), ff = mfree_file(m);

			if (fn < 0 || ff < 0)
				continue;
			snprintf(d, sizeof(d), "%s", mrand(m) & 1 ? "A" : "B");
			snprintf(nm, sizeof(nm), "m%u.bin", i);
			ret = op_run(test, dev, d, nm, OP_CREATE, NULL, &nw, &dir);
			if (!ret) {
				snprintf(m->n[fn].path, sizeof(m->n[fn].path),
					 "%s/%s", d, nm);
				m->n[fn].grp = ff;
				free(m->f[ff].data);
				m->f[ff] = (struct mfile){ .data = calloc(1, 1),
							   .links = 1 };
				g = ff;
			}
			op = 0;
		} else {
			snprintf(d, sizeof(d), "%.1s", m->n[ni].path);
			slash = strchr(m->n[ni].path, '/');
			snprintf(nm, sizeof(nm), "%s", slash + 1);
		}
		op_time = 0x01DD000000000000ULL + i * 10000;
		switch (op) {
		case 1: {	/* write */
			struct mfile *f = &m->f[g];
			u32 off = mrand(m) % (f->size + 4096), len = 1 +
				  mrand(m) % 8192, end;

			if (off + len > (1u << 20) - 1)
				break;
			for (k = 0; k < len; k++)
				wb[k] = (u8)mrand(m);
			op_off = off;
			op_wdata = wb;
			op_wlen = len;
			ret = op_run(test, dev, d, nm, OP_WRITE, NULL, &nw, &dir);
			if (!ret) {
				end = off + len > f->size ? off + len : f->size;
				f->data = realloc(f->data, end + 1);
				if (end > f->size)
					memset(f->data + f->size, 0, end - f->size);
				memcpy(f->data + off, wb, len);
				f->size = end;
			}
			break;
		}
		case 2: {	/* SetLength */
			struct mfile *f = &m->f[g];
			u32 ns = mrand(m) % (2 * f->size + 4096);

			op_off = ns;
			ret = op_run(test, dev, d, nm, OP_SETSIZE, NULL, &nw, &dir);
			if (!ret) {
				f->data = realloc(f->data, ns + 1);
				if (ns > f->size)
					memset(f->data + f->size, 0, ns - f->size);
				f->size = ns;
			}
			break;
		}
		case 3:	/* rename in the folder */
		case 4: {	/* move to the other folder */
			const char *td = op == 3 ? d : (d[0] == 'A' ? "B" : "A");
			char nn[16];

			snprintf(nn, sizeof(nn), "r%u.bin", i);
			snprintf(np, sizeof(np), "%s/%s", td, nn);
			if (mexists(m, np))
				break;
			op_to_dir = td;
			ret = op_run(test, dev, d, nm, op == 3 ? OP_RENAME : OP_MOVE,
				     nn, &nw, &dir);
			op_to_dir = NULL;
			if (!ret)
				snprintf(m->n[ni].path, sizeof(m->n[ni].path), "%s",
					 np);
			break;
		}
		case 5: {	/* link */
			int fn = mfree_name(m);
			const char *td = mrand(m) & 1 ? "A" : "B";
			char nn[16];

			snprintf(nn, sizeof(nn), "l%u.bin", i);
			snprintf(np, sizeof(np), "%s/%s", td, nn);
			if (fn < 0)
				break;
			op_to_dir = td;
			ret = op_run(test, dev, d, nm, OP_LINK, nn, &nw, &dir);
			op_to_dir = NULL;
			if (!ret) {
				snprintf(m->n[fn].path, sizeof(m->n[fn].path), "%s",
					 np);
				m->n[fn].grp = g;
				m->f[g].links++;
			}
			break;
		}
		case 6:	/* unlink */
			ret = op_run(test, dev, d, nm, OP_UNLINK, NULL, &nw, &dir);
			if (!ret) {
				m->n[ni].grp = -1;
				if (!--m->f[g].links) {
					free(m->f[g].data);
					m->f[g].data = NULL;
					m->f[g].size = 0;
					m->f[g].slen = 0;
				}
			}
			break;
		case 7: {	/* a stream written as a whole */
			u32 sl = 1 + mrand(m) % 3000;

			for (k = 0; k < sl; k++)
				op_sdata[k] = (u8)mrand(m);
			op_ssize = sl;
			ret = op_run(test, dev, d, nm, OP_SWRITE, "s", &nw, &dir);
			if (!ret)
				m->f[g].slen = sl;
			break;
		}
		case 8:	/* the stream deleted */
			if (!m->f[g].slen)
				break;
			ret = op_run(test, dev, d, nm, OP_SDEL, "s", &nw, &dir);
			if (!ret)
				m->f[g].slen = 0;
			break;
		case 9:	/* attributes and times */
			op_attr = 0x20 | (mrand(m) & 0x6);
			ret = op_run(test, dev, d, nm, OP_SETATTR, NULL, &nw, &dir);
			if (!ret) {
				op_times[0] = 0x01D0000000000000ULL + mrand(m);
				op_times[1] = op_times[0] + mrand(m);
				op_times[2] = op_times[1] + 1;
				ret = op_run(test, dev, d, nm, OP_SETTIMES, NULL, &nw,
					     &dir);
			}
			break;
		case 10: {	/* rename over another file of the folder */
			u32 q;
			int ti = -1;

			for (q = 0; q < ARRAY_SIZE(m->n); q++)
				if (m->n[q].grp >= 0 && (int)q != ni &&
				    m->n[q].grp != g &&
				    !strncmp(m->n[q].path, m->n[ni].path, 2)) {
					ti = q;
					break;
				}
			if (ti < 0)
				break;
			snprintf(np, 16, "%s", strchr(m->n[ti].path, '/') + 1);
			ret = op_run(test, dev, d, nm, OP_RENAME, np, &nw, &dir);
			if (!ret) {
				int tg = m->n[ti].grp;

				m->n[ti].grp = -1;
				snprintf(m->n[ni].path, sizeof(m->n[ni].path),
					 "%.1s/%.15s", d, np);
				if (!--m->f[tg].links) {
					free(m->f[tg].data);
					m->f[tg].data = NULL;
					m->f[tg].size = 0;
					m->f[tg].slen = 0;
				}
			}
			break;
		}
		default:
			break;
		}
		op_time = 0;
checked:
		if (ret == -EOPNOTSUPP || ret == -EPERM) {
			refused++;
			nref[op]++;
			if (getenv("WNS_DEBUG"))
				printf("        #  op %u (%u) on %s/%s refused: %d\n",
				       i, op, d, nm, ret);
			continue;
		}
		if ((ret == -E2BIG || ret == -EOPNOTSUPP) && (op == 1 || op == 2)) {
			/*
			 * a refusal inside the change phase (a stream table or
			 * a 3.14 record past what 032 grows): the transaction
			 * failed after 035's data writes (a plain overwrite may
			 * already be in place, as after a crash); the model
			 * takes the file as it is now
			 */
			struct nopen o = { .dev = dev };
			u32 len = 0, links = 0;

			KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
			KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
			KUNIT_ASSERT_EQ(test, file_bytes(&o, m->n[ni].path, buf,
							 1 << 20, &len, &links), 0);
			refs_ns_close(o.ns);
			refs_volume_close(o.vol);
			m->f[g].data = realloc(m->f[g].data, len + 1);
			memcpy(m->f[g].data, buf, len);
			m->f[g].size = len;
			if (ret == -E2BIG)
				big++;
			else
				nref[op]++;
			continue;
		}
		if (ret) {
			printf("        # EXP-%u op %u (%u) on %s/%s: %d\n", exp, i, op,
			       d, nm, ret);
			bad++;
			break;
		}
		count[op]++;
		done++;
		if (g >= 0 && m->f[g].links)
			bad += mverify(test, dev, m, g, buf);
		if (!(i % 20)) {
			struct nopen o = { .dev = dev };

			KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
			KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
			t = strict_errors(test, o.vol);
			if (t)
				printf("        # EXP-%u op %u: strict errors %u\n",
				       exp, i, t);
			bad += t;
			t = refs_wobj_verify_pair(&o.vol->pc, &o.vol->cmap,
						  &o.vol->ck.roots[REFS_ROOT_OBJECT],
						  &o.vol->ck.roots[REFS_ROOT_OBJECT2]);
			KUNIT_EXPECT_EQ(test, t, 0u);
			refs_ns_close(o.ns);
			refs_volume_close(o.vol);
		}
	}
	printf("        # EXP-%u (3.%u): %u operations done (create %u, ", exp,
	       minor, done, count[0]);
	printf("write %u, setlength %u, rename %u, move %u, link %u, ",
	       count[1], count[2], count[3], count[4], count[5]);
	printf("unlink %u, stream %u/%u, attributes %u, rename over %u, ",
	       count[6], count[7], count[8], count[9], count[10]);
	printf("mkdir or folder move %u, rmdir %u), ", count[11], count[12]);
	printf("%u refused\n", refused);
	printf("        #   %u changes failed on a full stream table; ", big);
	printf("refused per operation:");
	for (k = 0; k < 13; k++)
		printf(" %u", nref[k]);
	printf("\n");
	KUNIT_EXPECT_EQ(test, bad, 0u);
	refs_dev_put(dev);
	unlink(tmp);
out:
	for (i = 0; i < MODEL_FILES; i++)
		free(m->f[i].data);
	free(m);
	free(buf);
	free(wb);
}

static void wns_model(struct kunit *test)
{
	char p[4000];

	if (step_path(203, 1, p, sizeof(p)))
		kunit_skip(test, "REFS_W20_DIR not set or without EXP-203 to 205");
	model_run(test, 203, 4);
	model_run(test, 204, 7);
	model_run(test, 205, 14);
}

/*
 * T019 (FR-016, F-WR-114, F-BTREE-065): a folder made inside the feature
 * images' integrity folder has the integrity attribute and its table root
 * +0x16 = 1 (4 KiB) on all three versions; one made inside the 3.14 base
 * image's case-sensitive folder has +0x24 bit 0x2; files made there
 * inherit the same way
 */
static u16 table_root16(struct nopen *o, u64 dir)
{
	struct refs_object ob;
	struct refs_page *pg = NULL;
	u16 r16 = 0xFFFF;

	if (!refs_obj_lookup(o->vol, dir, &ob) &&
	    !refs_page_read(&o->vol->pc, &o->vol->cmap, &ob.root, dir,
			    REFS_PAGE_ROOT, &pg)) {
		struct refs_wnode n;

		if (!refs_wnode_load(&n, &o->vol->vbr, pg, REFS_SCHEMA_DIRECTORY,
				     refs_ns_key_cmp, o->ns->upcase)) {
			r16 = n.root16;
			refs_wnode_release(&n);
		}
		refs_page_put(pg);
	}
	return r16;
}

static void inherit_one(struct kunit *test, const struct nimage *im,
			const char *parent, bool integ)
{
	struct refs_wns_new nw = {};
	struct refs_dev *dev = NULL;
	struct nopen o = {};
	struct refs_recval rv;
	struct refs_entry e;
	char tmp[4200], path[64];
	u8 nb[512];
	u64 dir;
	int ret, mkd;

	KUNIT_ASSERT_EQ(test, copy_image(im->path, im->offset, tmp, sizeof(tmp)),
			0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	/*
	 * the folder: no folder below a parent with the integrity folder's
	 * descriptor reference exists on the q060 volumes, so its descriptor
	 * would be computed (T014a, not built): refused there
	 */
	mkd = op_once(test, dev, parent, "inh-dir", true, &nw, &dir);
	KUNIT_EXPECT_TRUE(test, !mkd || (integ && mkd == -EOPNOTSUPP));
	ret = op_once(test, dev, parent, "inh-file.bin", false, &nw, &dir);
	KUNIT_EXPECT_EQ(test, ret, 0);
	if (ret)
		goto out;
	o.dev = dev;
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	snprintf(path, sizeof(path), "%s/inh-dir", parent);
	if (!mkd) {
		KUNIT_ASSERT_EQ(test, found_rec(&o, path, &e, nb, &rv), 0);
		if (integ) {
			KUNIT_EXPECT_TRUE(test, rv.rec.attributes_raw & 0x8000);
			KUNIT_EXPECT_EQ(test, table_root16(&o, e.dir_id),
					im->cs == 4096 ? 1 : 2);
		} else {
			KUNIT_EXPECT_EQ(test,
					refs_le32(rv.val + SI0 + REFS_WREC_SI_FLAGS) &
					REFS_WREC_FLAG_CASE,
					(u32)REFS_WREC_FLAG_CASE);
		}
		refs_recval_free(&rv);
	}
	snprintf(path, sizeof(path), "%s/inh-file.bin", parent);
	KUNIT_ASSERT_EQ(test, found_rec(&o, path, &e, nb, &rv), 0);
	if (integ)
		KUNIT_EXPECT_TRUE(test, rv.rec.attributes_raw & 0x8000);
	refs_recval_free(&rv);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	printf("        # 3.%u %s: %s made in %s inherit%s\n", im->minor,
	       im->dataset, mkd ? "a file" : "a folder and a file", parent,
	       mkd ? " (the folder: T014a)" : "");
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
out:
	refs_dev_put(dev);
	unlink(tmp);
}

/*
 * A case-sensitive folder of 3.14 (Windows' own): only the exact name is
 * replaced, a name in another case stays beside it (spec 060 FR-009)
 */
static void case_over(struct kunit *test, const struct nimage *im)
{
	static const char *const dir = "case-sensitive";
	static const struct { const char *name; bool there; } want[] = {
		{ "ov-a", true }, { "OV-A", true }, { "Ov-A", true },
		{ "ov-x", false }, { "ov-y", false },
	};
	struct refs_wns_new nw = {};
	struct refs_dev *dev = NULL;
	struct refs_entry e;
	struct nopen o = {};
	u64 id, y = 0;
	char tmp[4200], path[64];
	u8 nb[2 * REFS_NS_NAME_MAX];
	u32 i;

	KUNIT_ASSERT_EQ(test, copy_image(im->path, im->offset, tmp, sizeof(tmp)),
			0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	unlink(tmp);
	KUNIT_EXPECT_EQ(test, op_once(test, dev, dir, "ov-a", false, &nw, &id), 0);
	KUNIT_EXPECT_EQ(test, op_once(test, dev, dir, "OV-A", false, &nw, &id), 0);
	KUNIT_EXPECT_EQ(test, op_once(test, dev, dir, "ov-x", false, &nw, &id), 0);
	KUNIT_EXPECT_EQ(test, op_once(test, dev, dir, "ov-y", false, &nw, &id), 0);
	y = nw.number;
	KUNIT_EXPECT_EQ(test, op_run(test, dev, dir, "ov-x", OP_RENAME, "Ov-A",
				     &nw, &id), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, dir, "ov-y", OP_RENAME, "OV-A",
				     &nw, &id), 0);
	o.dev = dev;
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	for (i = 0; i < ARRAY_SIZE(want); i++) {
		snprintf(path, sizeof(path), "%s/%s", dir, want[i].name);
		KUNIT_EXPECT_EQ(test, !resolve(&o, path, &e, nb), want[i].there);
		if (i == 1)
			KUNIT_EXPECT_EQ(test, e.file_number, y);
	}
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	refs_dev_put(dev);
}

static void wns_inherit(struct kunit *test)
{
	/* the integrity folders of the q060 runs (attribute 0x8000) */
	static const struct { u16 exp; u8 minor; u32 cs; } runs[] = {
		{ 209, 4, 4096 }, { 210, 4, 65536 }, { 211, 7, 4096 },
		{ 212, 7, 65536 }, { 213, 14, 4096 }, { 214, 14, 65536 } };
	static struct nimage w;
	const struct nimage *im;
	u32 i, seen = 0;

	for (i = 0; i < ARRAY_SIZE(runs); i++) {
		char p[4000];

		if (step_path(runs[i].exp, 1, p, sizeof(p)))
			continue;
		snprintf(w.path, sizeof(w.path), "%s", p);
		w.offset = 0;
		w.major = 3;
		w.minor = runs[i].minor;
		w.cs = runs[i].cs;
		snprintf(w.dataset, sizeof(w.dataset), "w20");
		inherit_one(test, &w, "int", true);
		seen++;
	}
	im = find_image(14, 4096, "base");
	if (im) {
		inherit_one(test, im, "case-sensitive", false);
		case_over(test, im);
		seen++;
	}
	if (!seen)
		kunit_skip(test, "no feature or 3.14 base image in REFS_LAB_LIST");
}

/*
 * -EAGAIN: an operation that would read a multi-level record whose pages
 * changed earlier in the same transaction asks for a commit first; after
 * it the same operation goes through (EXP-204 s1, 3.7: `A/fs` has a
 * multi-level record)
 */
static void wns_again(struct kunit *test)
{
	char prev[4000], tmp[4200];
	struct refs_wns_new nw = {};
	struct refs_dev *dev = NULL;
	u64 dir;
	u32 i;

	if (step_path(204, 1, prev, sizeof(prev)))
		kunit_skip(test, "REFS_W20_DIR not set or without EXP-204");
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	for (i = 0; i < 600; i++)
		op_sdata[i] = (u8)i;
	op_ssize = 600;
	op_attr = 0x20;
	op_then_setattr = true;
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "A", "fs", OP_SWRITE, "big",
				     &nw, &dir), -EAGAIN);
	op_then_setattr = false;
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "A", "fs", OP_SWRITE, "big",
				     &nw, &dir), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "A", "fs", OP_SETATTR, NULL,
				     &nw, &dir), 0);
	refs_dev_put(dev);
	unlink(tmp);
}

/*
 * Many operations in one transaction, as 037 batches them between
 * commits (EXP-204 s1, 3.7; EXP-205 s1, 3.14): creates that split the
 * folder's leaves before and after a link registered its record's page
 * references (rec_slots()), writes through both names; an -EAGAIN commits
 * and runs the operation again in a new transaction (the 037 contract);
 * every file reads back, the checker is clean
 */
struct btx {
	struct kunit *test;
	struct refs_volume *vol;
	struct refs_ns *rns;
	struct refs_alloc *al;
	struct refs_wtx *tx;
	struct refs_walloc_ops ops;
	struct refs_wpend pend;
	struct refs_wns_ctx ns;
	struct refs_wids ids;
	u32 commits;
};

static int btx_begin(struct btx *b, struct refs_dev *dev)
{
	struct refs_wtx_opts opts = {};
	int ret = refs_volume_open(dev, NULL, &b->vol);

	if (!ret)
		ret = refs_ns_open(b->vol, &b->rns);
	if (!ret)
		ret = refs_alloc_open(b->vol, NULL, b->al);
	if (ret)
		return ret;
	refs_alloc_walloc_ops(&b->ops);
	ret = refs_wtx_begin(b->tx, &b->vol->pc, &b->vol->cmap, &b->vol->sb,
			     &b->ops, b->al, &opts);
	if (ret)
		return ret;
	refs_wpend_init(&b->pend);
	memset(&b->ns, 0, sizeof(b->ns));
	b->ns.upcase = b->rns->upcase;
	b->ns.pend = &b->pend;
	b->ns.vol = b->vol;
	return refs_wids_open(&b->ids, &b->vol->pc, &b->vol->cmap,
			      &b->vol->ck.roots[REFS_ROOT_OBJECT],
			      &b->vol->ck.roots[REFS_ROOT_OBJECT2]);
}

static int btx_end(struct btx *b, bool commit)
{
	int ret = 0;

	if (commit) {
		ret = touch_required(b->vol, b->tx);
		if (!ret)
			ret = refs_wtx_commit(b->tx, true);
	}
	if (!commit || ret)
		refs_wtx_abort(b->tx);
	if (commit && !ret) {
		refs_wids_commit(&b->ids);
		b->commits++;
	} else {
		refs_wids_abort(&b->ids);
	}
	refs_wtx_release(b->tx);
	memset(b->tx, 0, sizeof(*b->tx));
	refs_alloc_release(b->al);
	memset(b->al, 0, sizeof(*b->al));
	refs_wpend_free(&b->pend);
	refs_ns_close(b->rns);
	refs_volume_close(b->vol);
	b->rns = NULL;
	b->vol = NULL;
	return ret;
}

/* @ret of an operation: on -EAGAIN commit, begin anew, ask for a retry */
static bool btx_again(struct btx *b, struct refs_dev *dev, int *ret)
{
	if (*ret != -EAGAIN)
		return false;
	*ret = btx_end(b, true);
	if (!*ret)
		*ret = btx_begin(b, dev);
	return !*ret;
}

static void batch_run(struct kunit *test, u16 exp)
{
	char prev[4000], tmp[4200];
	struct refs_dev *dev = NULL;
	struct btx *bt = calloc(1, sizeof(*bt));
	struct refs_wns_new nw;
	struct nopen o = {};
	u8 nm[64], nm2[64], *buf = malloc(1 << 20), *data = malloc(65536);
	u64 a = 0, b = 0, t = 0x01DD100000000000ULL;
	u32 i, len, links, bad = 0;
	u16 u, u2;
	int ret = 0;

	KUNIT_ASSERT_TRUE(test, bt && buf && data);
	bt->al = calloc(1, sizeof(*bt->al));
	bt->tx = calloc(1, sizeof(*bt->tx));
	KUNIT_ASSERT_TRUE(test, bt->al && bt->tx);
	if (step_path(exp, 1, prev, sizeof(prev)))
		goto out;
	for (i = 0; i < 65536; i++)
		data[i] = (u8)(i * 13 + 7);
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	KUNIT_ASSERT_EQ(test, btx_begin(bt, dev), 0);
	o.vol = bt->vol;
	o.ns = bt->rns;
	KUNIT_ASSERT_EQ(test, step_dir(&o, "A", &a), 0);
	KUNIT_ASSERT_EQ(test, step_dir(&o, "B", &b), 0);
	for (i = 0; !ret && i < 40; i++) {
		char n[32];

		snprintf(n, sizeof(n), "b%u.bin", i);
		u = asc16(n, nm);
		do {
			ret = refs_wns_create(bt->tx, &bt->ns, a, nm, u, t + i,
					      &nw);
		} while (btx_again(bt, dev, &ret));
	}
	u = asc16("b0.bin", nm);
	u2 = asc16("bl0.bin", nm2);
	while (!ret) {
		ret = refs_wns_write(bt->tx, &bt->ns, a, nm, u, 0, data, 6000,
				     t + 50);
		if (!btx_again(bt, dev, &ret))
			break;
	}
	while (!ret) {
		ret = refs_wns_link(bt->tx, &bt->ns, a, nm, u, b, nm2, u2,
				    t + 51);
		if (!btx_again(bt, dev, &ret))
			break;
	}
	for (i = 40; !ret && i < 240; i++) {
		char n[32];

		snprintf(n, sizeof(n), "b%u.bin", i);
		u = asc16(n, nm);
		do {
			ret = refs_wns_create(bt->tx, &bt->ns, a, nm, u,
					      t + 60 + i, &nw);
		} while (btx_again(bt, dev, &ret));
	}
	while (!ret) {
		ret = refs_wns_write(bt->tx, &bt->ns, b, nm2, u2, 6000,
				     data + 6000, 30000, t + 400);
		if (!btx_again(bt, dev, &ret))
			break;
	}
	u = asc16("b7.bin", nm);
	while (!ret) {
		ret = refs_wns_write(bt->tx, &bt->ns, a, nm, u, 0, data, 40000,
				     t + 401);
		if (!btx_again(bt, dev, &ret))
			break;
	}
	KUNIT_EXPECT_EQ(test, ret, 0);
	ret = btx_end(bt, !ret) ? -EIO : ret;
	KUNIT_EXPECT_EQ(test, ret, 0);
	if (ret)
		goto done;
	o = (struct nopen){ .dev = dev };
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	for (i = 0; i < 240; i++) {
		char n[32];

		snprintf(n, sizeof(n), "A/b%u.bin", i);
		if (file_bytes(&o, n, buf, 1 << 20, &len, &links))
			bad++;
	}
	KUNIT_EXPECT_EQ(test, file_bytes(&o, "B/bl0.bin", buf, 1 << 20, &len,
					 &links), 0);
	KUNIT_EXPECT_EQ(test, len, 36000u);
	KUNIT_EXPECT_EQ(test, links, 2u);
	KUNIT_EXPECT_EQ(test, memcmp(buf, data, 36000), 0);
	KUNIT_EXPECT_EQ(test, file_bytes(&o, "A/b7.bin", buf, 1 << 20, &len,
					 &links), 0);
	KUNIT_EXPECT_EQ(test, len, 40000u);
	KUNIT_EXPECT_EQ(test, memcmp(buf, data, 40000), 0);
	KUNIT_EXPECT_EQ(test, bad, 0u);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	printf("        # EXP-%u: 240 creates, a link, three writes in %u transactions: %s\n",
	       exp, bt->commits, bad ? "files missing" : "every file reads back");
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
done:
	refs_dev_put(dev);
	unlink(tmp);
out:
	free(bt->al);
	free(bt->tx);
	free(bt);
	free(buf);
	free(data);
}

static void wns_batch(struct kunit *test)
{
	char p[4000];

	if (step_path(204, 1, p, sizeof(p)))
		kunit_skip(test, "REFS_W20_DIR not set or without EXP-204/205");
	batch_run(test, 204);
	batch_run(test, 205);
}

/*
 * The classes of late core errors that poisoned 037's random runs
 * (fuse-fuzz.sh), each an operation that failed after its first change;
 * they now succeed or are refused before it, and the transaction stays
 * usable (EXP-204 s1, 3.7; EXP-205 s1, 3.14):
 *  - a multi-level stream table whose runs an operation leaves as they
 *    are (an overwrite in place, a SetLength inside the last cluster): its
 *    root did not change, table_tree() answered -EIO (seed 60416);
 *  - a named stream added after a write changed that table's pages in the
 *    same transaction: the record moved the table, the commit's patch of
 *    its page reference hit a stale offset (-EINVAL, seed 60141); now
 *    -EAGAIN first;
 *  - 3.14 records that would grow past the writer's limit by a named
 *    stream, a hard link's name row or a write's new runs: refused with
 *    -EOPNOTSUPP before the change (seeds 60042, 60082, 61962).
 */
static bool tx_usable(struct btx *b)
{
	return refs_wtx_state(b->tx) == REFS_WTX_OPEN;
}

static void poison_ml(struct kunit *test)
{
	char prev[4000], tmp[4200];
	struct btx *bt = calloc(1, sizeof(*bt));
	struct refs_dev *dev = NULL;
	struct refs_wns_new nw;
	struct nopen o = {};
	u8 nm[64], sn[16], *data = malloc(65536), *buf = malloc(1 << 21);
	u64 a = 0, t = 0x01DD200000000000ULL, size;
	u32 i, len = 0, links = 0, sz = 0;
	u16 u, su;
	int ret = 0;

	KUNIT_ASSERT_TRUE(test, bt && data && buf);
	bt->al = calloc(1, sizeof(*bt->al));
	bt->tx = calloc(1, sizeof(*bt->tx));
	KUNIT_ASSERT_TRUE(test, bt->al && bt->tx);
	KUNIT_ASSERT_EQ(test, step_path(204, 1, prev, sizeof(prev)), 0);
	for (i = 0; i < 65536; i++)
		data[i] = (u8)(i * 7 + 3);
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	KUNIT_ASSERT_EQ(test, btx_begin(bt, dev), 0);
	o.vol = bt->vol;
	o.ns = bt->rns;
	KUNIT_ASSERT_EQ(test, step_dir(&o, "A", &a), 0);
	u = asc16("pz.bin", nm);
	do {
		ret = refs_wns_create(bt->tx, &bt->ns, a, nm, u, t, &nw);
	} while (btx_again(bt, dev, &ret));
	/* one cluster in every other: a run each, the table goes multi-level */
	for (i = 0; !ret && i < 160; i++)
		do {
			ret = refs_wns_write(bt->tx, &bt->ns, a, nm, u,
					     (u64)i * 8192, data + i * 64, 4096,
					     t + 1 + i);
		} while (btx_again(bt, dev, &ret));
	KUNIT_ASSERT_EQ(test, ret, 0);
	KUNIT_ASSERT_EQ(test, btx_end(bt, true), 0);
	KUNIT_ASSERT_EQ(test, btx_begin(bt, dev), 0);
	/* runs as they are: the table's root stays */
	ret = refs_wns_write(bt->tx, &bt->ns, a, nm, u, 100, data, 300,
			     t + 200);
	KUNIT_EXPECT_EQ(test, ret, 0);
	size = 159ULL * 8192 + 4000;
	if (!ret)
		ret = refs_wns_setsize(bt->tx, &bt->ns, a, nm, u, size, t + 201);
	KUNIT_EXPECT_EQ(test, ret, 0);
	KUNIT_EXPECT_TRUE(test, tx_usable(bt));
	KUNIT_ASSERT_EQ(test, btx_end(bt, !ret), 0);
	/* a write into a hole changes the table; a stream then commits first */
	KUNIT_ASSERT_EQ(test, btx_begin(bt, dev), 0);
	ret = refs_wns_write(bt->tx, &bt->ns, a, nm, u, 4096, data, 4096,
			     t + 300);
	KUNIT_EXPECT_EQ(test, ret, 0);
	su = asc16("s", sn);
	ret = refs_wns_stream_write(bt->tx, &bt->ns, a, nm, u, sn, su, data,
				    500, t + 301);
	KUNIT_EXPECT_EQ(test, ret, -EAGAIN);
	KUNIT_EXPECT_TRUE(test, tx_usable(bt));
	do {
		ret = refs_wns_stream_write(bt->tx, &bt->ns, a, nm, u, sn, su,
					    data, 500, t + 301);
	} while (btx_again(bt, dev, &ret));
	KUNIT_EXPECT_EQ(test, ret, 0);
	KUNIT_ASSERT_EQ(test, btx_end(bt, !ret), 0);
	o = (struct nopen){ .dev = dev };
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_EXPECT_EQ(test, file_bytes(&o, "A/pz.bin", buf, 1 << 21, &len,
					 &links), 0);
	KUNIT_EXPECT_EQ(test, (u64)len, size);
	KUNIT_EXPECT_EQ(test, memcmp(buf + 100, data, 300), 0);
	KUNIT_EXPECT_EQ(test, memcmp(buf + 4096, data, 4096), 0);
	KUNIT_EXPECT_EQ(test, memcmp(buf + 8192, data + 64, 4096), 0);
	KUNIT_EXPECT_EQ(test, stream_bytes(&o, "A/pz.bin", "s", buf, 4096,
					   &sz), 0);
	KUNIT_EXPECT_EQ(test, sz, 500u);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	refs_dev_put(dev);
	unlink(tmp);
	free(bt->al);
	free(bt->tx);
	free(bt);
	free(data);
	free(buf);
}

/*
 * A record grown into pages registers its page references (rec_slots());
 * creates in the same folder then split the folder's leaf and move the
 * record's row to the new page: the commit follows it there (seed 70006)
 */
static void poison_split(struct kunit *test)
{
	char prev[4000], tmp[4200];
	struct btx *bt = calloc(1, sizeof(*bt));
	struct refs_dev *dev = NULL;
	struct refs_wns_new nw;
	struct nopen o = {};
	u8 nm[64], sn[16], *data = malloc(65536), *buf = malloc(65536);
	u64 a = 0, t = 0x01DD400000000000ULL;
	u32 i, sz = 0;
	u16 u, su;
	int ret = 0;

	KUNIT_ASSERT_TRUE(test, bt && data && buf);
	bt->al = calloc(1, sizeof(*bt->al));
	bt->tx = calloc(1, sizeof(*bt->tx));
	KUNIT_ASSERT_TRUE(test, bt->al && bt->tx);
	KUNIT_ASSERT_EQ(test, step_path(204, 1, prev, sizeof(prev)), 0);
	for (i = 0; i < 65536; i++)
		data[i] = (u8)(i * 5 + 1);
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	KUNIT_ASSERT_EQ(test, btx_begin(bt, dev), 0);
	o.vol = bt->vol;
	o.ns = bt->rns;
	KUNIT_ASSERT_EQ(test, step_dir(&o, "A", &a), 0);
	u = asc16("zzz.bin", nm);
	do {
		ret = refs_wns_create(bt->tx, &bt->ns, a, nm, u, t, &nw);
	} while (btx_again(bt, dev, &ret));
	KUNIT_ASSERT_EQ(test, ret, 0);
	KUNIT_ASSERT_EQ(test, btx_end(bt, true), 0);
	KUNIT_ASSERT_EQ(test, btx_begin(bt, dev), 0);
	su = asc16("s", sn);
	ret = refs_wns_stream_write(bt->tx, &bt->ns, a, nm, u, sn, su, data,
				    60000, t + 1);
	KUNIT_ASSERT_EQ(test, ret, 0);
	for (i = 0; !ret && i < 300; i++) {
		char n[32];
		u8 cn[64];
		u16 cu;

		snprintf(n, sizeof(n), "c%03u.bin", i);
		cu = asc16(n, cn);
		ret = refs_wns_create(bt->tx, &bt->ns, a, cn, cu, t + 2 + i,
				      &nw);
	}
	KUNIT_EXPECT_EQ(test, ret, 0);
	KUNIT_EXPECT_EQ(test, btx_end(bt, !ret), 0);
	o = (struct nopen){ .dev = dev };
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_EXPECT_EQ(test, stream_bytes(&o, "A/zzz.bin", "s", buf, 65536,
					   &sz), 0);
	KUNIT_EXPECT_EQ(test, sz, 60000u);
	KUNIT_EXPECT_EQ(test, memcmp(buf, data, 60000), 0);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	refs_dev_put(dev);
	unlink(tmp);
	free(bt->al);
	free(bt->tx);
	free(bt);
	free(data);
	free(buf);
}

static void poison_314(struct kunit *test)
{
	char prev[4000], tmp[4200];
	struct btx *bt = calloc(1, sizeof(*bt));
	struct refs_dev *dev = NULL;
	struct refs_wns_new nw;
	struct nopen o = {};
	u8 nm[64], nm2[64], sn[16], *data = malloc(65536);
	u64 a = 0, b = 0, t = 0x01DD300000000000ULL;
	u32 i, refused = 0, ok = 0;
	u16 u, u2, su;
	int ret = 0;

	KUNIT_ASSERT_TRUE(test, bt && data);
	bt->al = calloc(1, sizeof(*bt->al));
	bt->tx = calloc(1, sizeof(*bt->tx));
	KUNIT_ASSERT_TRUE(test, bt->al && bt->tx);
	KUNIT_ASSERT_EQ(test, step_path(205, 1, prev, sizeof(prev)), 0);
	for (i = 0; i < 65536; i++)
		data[i] = (u8)(i * 11 + 5);
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	KUNIT_ASSERT_EQ(test, btx_begin(bt, dev), 0);
	o.vol = bt->vol;
	o.ns = bt->rns;
	KUNIT_ASSERT_EQ(test, step_dir(&o, "A", &a), 0);
	KUNIT_ASSERT_EQ(test, step_dir(&o, "B", &b), 0);
	u = asc16("pb.bin", nm);
	do {
		ret = refs_wns_create(bt->tx, &bt->ns, a, nm, u, t, &nw);
	} while (btx_again(bt, dev, &ret));
	KUNIT_ASSERT_EQ(test, ret, 0);
	/*
	 * Resident streams: once refused when the record was full, now the
	 * record's table grows into pages (F-WR-122, F-WR-118), so all fit
	 */
	for (i = 0; i < 8 && !ret; i++) {
		char n[8];

		snprintf(n, sizeof(n), "s%u", i);
		su = asc16(n, sn);
		do {
			ret = refs_wns_stream_write(bt->tx, &bt->ns, a, nm, u, sn,
						    su, data + i, 1500,
						    t + 1 + i);
		} while (btx_again(bt, dev, &ret));
	}
	KUNIT_EXPECT_EQ(test, ret, 0);
	/*
	 * a refusal on that grown record, no failure: the rewrite of a
	 * stream with the archive bit clear is not stated (stream_op())
	 */
	do {
		ret = refs_wns_setattr(bt->tx, &bt->ns, a, nm, u, 0, t + 10);
	} while (btx_again(bt, dev, &ret));
	KUNIT_EXPECT_EQ(test, ret, 0);
	su = asc16("s0", sn);
	do {
		ret = refs_wns_stream_write(bt->tx, &bt->ns, a, nm, u, sn, su,
					    data, 1000, t + 11);
	} while (btx_again(bt, dev, &ret));
	KUNIT_EXPECT_EQ(test, ret, -EOPNOTSUPP);
	KUNIT_EXPECT_TRUE(test, tx_usable(bt));
	/* a link's name row, a write's runs: done or refused before a change */
	u2 = asc16("pl.bin", nm2);
	do {
		ret = refs_wns_link(bt->tx, &bt->ns, a, nm, u, b, nm2, u2, t + 20);
	} while (btx_again(bt, dev, &ret));
	KUNIT_EXPECT_TRUE(test, !ret || ret == -EOPNOTSUPP);
	KUNIT_EXPECT_TRUE(test, tx_usable(bt));
	for (i = 0; i < 40; i++) {
		do {
			ret = refs_wns_write(bt->tx, &bt->ns, a, nm, u,
					     (u64)i * 8192, data, 4096,
					     t + 30 + i);
		} while (btx_again(bt, dev, &ret));
		KUNIT_EXPECT_TRUE(test, !ret || ret == -EOPNOTSUPP);
		if (ret)
			refused++;
		else
			ok++;
		KUNIT_ASSERT_TRUE(test, tx_usable(bt));
	}
	KUNIT_EXPECT_EQ(test, btx_end(bt, true), 0);
	o = (struct nopen){ .dev = dev };
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	printf("        # EXP-205: a stream rewrite refused; writes: %u done, %u refused\n",
	       ok, refused);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	refs_dev_put(dev);
	unlink(tmp);
	free(bt->al);
	free(bt->tx);
	free(bt);
	free(data);
}

static void wns_poison(struct kunit *test)
{
	char p[4000];

	if (step_path(204, 1, p, sizeof(p)) || step_path(205, 1, p, sizeof(p)))
		kunit_skip(test, "REFS_W20_DIR not set or without EXP-204/205");
	poison_ml(test);
	poison_split(test);
	poison_314(test);
}

/*
 * T028 rest (F-WR-114): rmdir of a folder that still holds a moved-out
 * file's record (3.7, 3.14) or form-1 row (3.4) keeps the folder's object
 * (its name goes, on 3.7 and 3.14 its parent-child row too); the last
 * delete of that file releases the object on 3.4 and 3.7 and keeps an
 * empty one on 3.14 (part 2). EXP-203 to 205 s1 copies.
 */
static void rmmoved_run(struct kunit *test, u16 exp, u8 minor)
{
	char prev[4000], tmp[4200];
	struct refs_wns_new nw = {}, nd = {};
	struct refs_dev *dev = NULL;
	struct refs_object ob;
	struct refs_entry e;
	struct nopen o = {};
	u8 nb[512];
	u64 dir;
	int ret;

	if (step_path(exp, 1, prev, sizeof(prev)))
		return;
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	KUNIT_ASSERT_EQ(test, op_once(test, dev, "A", "X", true, &nd, &dir), 0);
	KUNIT_ASSERT_EQ(test, op_once(test, dev, "A/X", "f.bin", false, &nw,
				      &dir), 0);
	op_to_dir = "B";
	KUNIT_ASSERT_EQ(test, op_run(test, dev, "A/X", "f.bin", OP_MOVE, "f.bin",
				     &nw, &dir), 0);
	op_to_dir = NULL;
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "A", "X", OP_RMDIR, NULL, &nw,
				     &dir), 0);
	o.dev = dev;
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_EXPECT_EQ(test, resolve(&o, "A/X", &e, nb), -ENOENT);
	KUNIT_EXPECT_EQ(test, resolve(&o, "B/f.bin", &e, nb), 0);
	KUNIT_EXPECT_EQ(test, refs_obj_lookup(o.vol, nd.number, &ob), 0);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "B", "f.bin", OP_UNLINK, NULL,
				     &nw, &dir), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_EXPECT_EQ(test, resolve(&o, "B/f.bin", &e, nb), -ENOENT);
	ret = refs_obj_lookup(o.vol, nd.number, &ob);
	/* released on 3.4 (with its parent-child row) and 3.7, not 3.14 */
	KUNIT_EXPECT_EQ(test, ret, minor == 14 ? 0 : -ENOENT);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	KUNIT_EXPECT_EQ(test, refs_wobj_verify_pair(&o.vol->pc, &o.vol->cmap,
						    &o.vol->ck.roots[REFS_ROOT_OBJECT],
						    &o.vol->ck.roots[REFS_ROOT_OBJECT2]),
			0);
	printf("        # EXP-%u (3.%u): rmdir kept the object of a folder ",
	       exp, minor);
	printf("with a moved-out file; its last delete %s it\n",
	       ret ? "released" : "kept");
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	refs_dev_put(dev);
	unlink(tmp);
}

static void wns_rmmoved(struct kunit *test)
{
	char p[4000];

	if (step_path(204, 1, p, sizeof(p)))
		kunit_skip(test, "REFS_W20_DIR not set or without EXP-204/205");
	rmmoved_run(test, 203, 4);
	rmmoved_run(test, 204, 7);
	rmmoved_run(test, 205, 14);
}

/*
 * 3.4 file moves (F-WR-045 s5, F-WR-026): the record goes to the new
 * folder, and every page below it takes the new folder's table ID
 * (F-REC-008): a data stream table with one level of pages, one with two
 * (more than 828 extents, F-WR-118), and a multi-level record (a
 * 5,000-byte named stream, F-STRM-010) whose data row, with its table,
 * sits in the record's page. The first file then moves on (the
 * forwarding row). Every file and the stream read back, the old names
 * are gone, the strict checker finds nothing (a page that kept the old
 * ID is refused by the reader).
 */
struct m34 {
	const char *name;
	u32 extents;		/* one cluster each, a cluster apart */
	u32 stream;		/* bytes of the named stream "s", 0: none */
	u8 rec_level;		/* the record's root level afterwards */
	u8 table_level;		/* the data stream table's */
};

static const struct m34 m34_files[] = {
	{ "m12.bin", 12, 0, 0, 1 },
	{ "m900.bin", 900, 0, 0, 2 },
	{ "ms.bin", 12, 5000, 1, 1 },
};

static int m34_rows(void *ctx, const struct refs_row *row)
{
	(*(u32 *)ctx)++;
	return 0;
}

/* The expected bytes of @f: cluster i at 2 * i holds pattern + i */
static void m34_expect(const struct m34 *f, const u8 *pat, u8 *buf)
{
	u32 i;

	memset(buf, 0, (size_t)(f->extents - 1) * 8192 + 4096);
	for (i = 0; i < f->extents; i++)
		memcpy(buf + (size_t)i * 8192, pat + (i & 0xFF), 4096);
}

static void m34_check(struct kunit *test, struct nopen *o, const char *path,
		      const struct m34 *f, const u8 *pat, u8 *want, u8 *got)
{
	u32 size = (f->extents - 1) * 8192 + 4096, len = 0, links = 0, n = 0;
	struct refs_stream *st = NULL;
	struct refs_tree_info ti = {};
	struct refs_recval rv;
	struct refs_entry e;
	u8 nb[512];

	KUNIT_ASSERT_EQ(test, file_bytes(o, path, got, size + 1, &len, &links),
			0);
	m34_expect(f, pat, want);
	KUNIT_EXPECT_EQ(test, len, size);
	KUNIT_EXPECT_EQ(test, memcmp(got, want, size), 0);
	KUNIT_ASSERT_EQ(test, found_rec(o, path, &e, nb, &rv), 0);
	KUNIT_EXPECT_EQ(test, rv.val[REFS_REC_IHDR_OFF + REFS_IHDR_LEVEL_OFF],
			f->rec_level);
	refs_recval_free(&rv);
	KUNIT_ASSERT_EQ(test, refs_stream_open(o->ns, &e, REFS_S_DATA_RAW, NULL,
					       0, &st), 0);
	KUNIT_EXPECT_EQ(test, refs_stream_rows_info(st, m34_rows, &n, &ti), 0);
	refs_stream_close(st);
	/* a row per run, the holes between included */
	KUNIT_EXPECT_GE(test, n, f->extents);
	KUNIT_EXPECT_EQ(test, ti.root_level, f->table_level);
	if (f->stream) {
		KUNIT_EXPECT_EQ(test, stream_bytes(o, path, "s", got, 65536,
						   &len), 0);
		KUNIT_EXPECT_EQ(test, len, f->stream);
		KUNIT_EXPECT_EQ(test, memcmp(got, pat + 3, f->stream), 0);
	}
}

/* The 0x20 rows of @dir in the forwarding form @form (F-WR-026) */
static u32 fwd_rows(struct nopen *o, u64 dir, u64 form)
{
	struct dtab t = {};
	u32 i, n = 0;

	if (dir_rows(o, dir, &t))
		n = U32_MAX;
	for (i = 0; n != U32_MAX && i < t.n; i++)
		n += refs_le16(t.r[i].key) == REFS_WDIR_KEY_ID &&
		     t.r[i].vlen == REFS_WDIR_FWD_LEN &&
		     refs_le64(t.r[i].val) == form;
	dtab_free(&t);
	return n;
}

/*
 * A moved-back 3.4 file (F-WR-123): the name form under its original
 * number in @dir, +0x60/+0x68 0, its file ID (number, @dir)
 */
static void back_check(struct kunit *test, struct nopen *o, const char *path,
		       u64 dir, u64 number)
{
	struct refs_recval rv;
	struct refs_file_id id;
	struct refs_entry e;
	u64 v58 = 0, v60 = 1, v68 = 1;
	u8 nb[512];

	KUNIT_ASSERT_EQ(test, found_rec(o, path, &e, nb, &rv), 0);
	refs_wrec_get_si(4, rv.val, rv.len, REFS_WREC_F_NUMBER, &v58);
	refs_wrec_get_si(4, rv.val, rv.len, REFS_WREC_F_ORIG_NUMBER, &v60);
	refs_wrec_get_si(4, rv.val, rv.len, REFS_WREC_F_ORIG_DIR, &v68);
	refs_recval_free(&rv);
	KUNIT_EXPECT_EQ(test, v58, number);
	KUNIT_EXPECT_EQ(test, v60, 0ULL);
	KUNIT_EXPECT_EQ(test, v68, 0ULL);
	KUNIT_EXPECT_EQ(test, e.subtype, REFS_WDIR_SUB_RECORD);
	refs_entry_id(&e, &id);
	KUNIT_EXPECT_EQ(test, id.number, number);
	KUNIT_EXPECT_EQ(test, id.dir, dir);
	KUNIT_EXPECT_FALSE(test, id.moved);
}

static void wns_move34(struct kunit *test)
{
	char prev[4000], tmp[4200], path[64];
	struct btx *bt;
	struct refs_dev *dev = NULL;
	struct refs_wns_new nw;
	struct nopen o = {};
	u8 nm[64], sn[8], *pat, *want, *got;
	u64 a = 0, b = 0, c = 0, dir = 0, t = 0x01DD400000000000ULL;
	u64 nums[ARRAY_SIZE(m34_files)];
	u32 i, k, warn;
	u16 u, su = asc16("s", sn);
	int ret;

	if (step_path(203, 1, prev, sizeof(prev)))
		kunit_skip(test, "REFS_W20_DIR not set or without EXP-203");
	bt = calloc(1, sizeof(*bt));
	pat = malloc(8192 + 256);
	want = malloc(900 * 8192);
	got = malloc(900 * 8192);
	KUNIT_ASSERT_TRUE(test, bt && pat && want && got);
	bt->al = calloc(1, sizeof(*bt->al));
	bt->tx = calloc(1, sizeof(*bt->tx));
	KUNIT_ASSERT_TRUE(test, bt->al && bt->tx);
	for (i = 0; i < 8192 + 256; i++)
		pat[i] = (u8)(i * 13 + 7);
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	KUNIT_ASSERT_EQ(test, op_once(test, dev, "A", "X", true, &nw, &dir), 0);
	KUNIT_ASSERT_EQ(test, btx_begin(bt, dev), 0);
	o.vol = bt->vol;
	o.ns = bt->rns;
	KUNIT_ASSERT_EQ(test, step_dir(&o, "A/X", &a), 0);
	KUNIT_ASSERT_EQ(test, step_dir(&o, "B", &b), 0);
	KUNIT_ASSERT_EQ(test, step_dir(&o, "A/C", &c), 0);
	warn = strict_warnings(test, bt->vol);
	for (k = 0; k < ARRAY_SIZE(m34_files); k++) {
		const struct m34 *f = &m34_files[k];

		u = asc16(f->name, nm);
		do {
			ret = refs_wns_create(bt->tx, &bt->ns, a, nm, u, t++,
					      &nw);
		} while (btx_again(bt, dev, &ret));
		KUNIT_ASSERT_EQ(test, ret, 0);
		nums[k] = nw.number;
		for (i = 0; i < f->extents; i++) {
			do {
				ret = refs_wns_write(bt->tx, &bt->ns, a, nm, u,
						     (u64)i * 8192,
						     pat + (i & 0xFF), 4096,
						     t++);
			} while (btx_again(bt, dev, &ret));
			KUNIT_ASSERT_EQ(test, ret, 0);
		}
		if (!f->stream)
			continue;
		do {
			ret = refs_wns_stream_write(bt->tx, &bt->ns, a, nm, u,
						    sn, su, pat + 3, f->stream,
						    t++);
		} while (btx_again(bt, dev, &ret));
		KUNIT_ASSERT_EQ(test, ret, 0);
	}
	/* the moves: the same transaction as the writes, or after a commit */
	for (k = 0; k < ARRAY_SIZE(m34_files); k++) {
		u = asc16(m34_files[k].name, nm);
		do {
			ret = refs_wns_move(bt->tx, &bt->ns, a, nm, u, b, nm, u,
					    t++);
		} while (btx_again(bt, dev, &ret));
		KUNIT_EXPECT_EQ(test, ret, 0);
	}
	u = asc16(m34_files[0].name, nm);
	do {
		ret = refs_wns_move(bt->tx, &bt->ns, b, nm, u, c, nm, u, t++);
	} while (btx_again(bt, dev, &ret));
	KUNIT_EXPECT_EQ(test, ret, 0);
	KUNIT_ASSERT_EQ(test, btx_end(bt, true), 0);
	o = (struct nopen){ .dev = dev };
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	for (k = 0; k < ARRAY_SIZE(m34_files); k++) {
		struct refs_entry e;
		u8 nb[512];

		snprintf(path, sizeof(path), "A/X/%s", m34_files[k].name);
		KUNIT_EXPECT_EQ(test, resolve(&o, path, &e, nb), -ENOENT);
		snprintf(path, sizeof(path), "%s/%s", k ? "B" : "A/C",
			 m34_files[k].name);
		m34_check(test, &o, path, &m34_files[k], pat, want, got);
	}
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	/* the old pages went back to the allocator: no leak (S8) */
	KUNIT_EXPECT_LE(test, strict_warnings(test, o.vol), warn);
	KUNIT_EXPECT_EQ(test, refs_wobj_verify_pair(&o.vol->pc, &o.vol->cmap,
						    &o.vol->ck.roots[REFS_ROOT_OBJECT],
						    &o.vol->ck.roots[REFS_ROOT_OBJECT2]),
			0);
	printf("        # EXP-203 (3.4): 3 files moved (12 and 900 extents, ");
	printf("a multi-level record), one moved on, %u commits\n",
	       bt->commits);
	KUNIT_EXPECT_EQ(test, fwd_rows(&o, a, REFS_WDIR_FWD_MOVED), 3u);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	/*
	 * back home (F-WR-123): the two-level table's file from B, the first
	 * file from A/C (its third folder) under a new name; their pages take
	 * A/X's ID again, their form-1 rows go
	 */
	op_to_dir = "A/X";
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "B", m34_files[1].name, OP_MOVE,
				     m34_files[1].name, &nw, &dir), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "A/C", m34_files[0].name,
				     OP_MOVE, "m12b.bin", &nw, &dir), 0);
	op_to_dir = NULL;
	/* A/X's counter is not reset: the next file takes the next number */
	KUNIT_EXPECT_EQ(test, op_once(test, dev, "A/X", "h.bin", false, &nw,
				      &dir), 0);
	KUNIT_EXPECT_EQ(test, nw.number, nums[2] + 1);
	o = (struct nopen){ .dev = dev };
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	{
		struct refs_entry e;
		u8 nb[512];

		KUNIT_EXPECT_EQ(test, resolve(&o, "B/m900.bin", &e, nb),
				-ENOENT);
		KUNIT_EXPECT_EQ(test, resolve(&o, "A/C/m12.bin", &e, nb),
				-ENOENT);
		KUNIT_EXPECT_EQ(test, resolve(&o, "A/X/m12.bin", &e, nb),
				-ENOENT);
	}
	m34_check(test, &o, "A/X/m900.bin", &m34_files[1], pat, want, got);
	m34_check(test, &o, "A/X/m12b.bin", &m34_files[0], pat, want, got);
	back_check(test, &o, "A/X/m900.bin", a, nums[1]);
	back_check(test, &o, "A/X/m12b.bin", a, nums[0]);
	/* only the file still in B keeps a form-1 row in A/X */
	KUNIT_EXPECT_EQ(test, fwd_rows(&o, a, REFS_WDIR_FWD_MOVED), 1u);
	KUNIT_EXPECT_EQ(test, fwd_rows(&o, b, REFS_WDIR_FWD_MOVED), 0u);
	KUNIT_EXPECT_EQ(test, fwd_rows(&o, c, REFS_WDIR_FWD_MOVED), 0u);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	KUNIT_EXPECT_LE(test, strict_warnings(test, o.vol), warn);
	printf("        # EXP-203 (3.4): 2 files moved back home (one from a ");
	printf("third folder, under a new name)\n");
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	/*
	 * the deletes take the form-1 rows in A/X with them (F-WR-114): the
	 * moved-back files leave none (F-WR-123 m6), a rename over the third
	 * removes its row; then A/X holds nothing and goes
	 */
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "A/X", "m12b.bin", OP_UNLINK,
				     NULL, &nw, &dir), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "A/X", m34_files[1].name,
				     OP_UNLINK, NULL, &nw, &dir), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "A/X", "h.bin", OP_UNLINK, NULL,
				     &nw, &dir), 0);
	KUNIT_EXPECT_EQ(test, op_once(test, dev, "B", "t.bin", false, &nw, &dir),
			0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "B", "t.bin", OP_RENAME,
				     m34_files[2].name, &nw, &dir), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, dev, "A", "X", OP_RMDIR, NULL, &nw,
				     &dir), 0);
	o = (struct nopen){ .dev = dev };
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	KUNIT_EXPECT_LE(test, strict_warnings(test, o.vol), warn);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	refs_dev_put(dev);
	unlink(tmp);
	free(bt->al);
	free(bt->tx);
	free(bt);
	free(pat);
	free(want);
	free(got);
}

/*
 * F-WR-124: a move over an existing name in another folder deletes the
 * target name (with its form-1 row on 3.4, or only that name when the
 * file has others), then moves the source as an ordinary move; F-WR-123
 * on 3.7/3.14: a file moved back stays a 0x40 record with a sub-type 2
 * name in its folder. EXP-203 to 205 s1 copies; @up34 simulates a 3.4
 * volume upgraded to the version (F-WR-125: 3.4's rules, no links).
 */
struct xm {
	struct kunit *test;
	struct refs_dev *dev;
	struct refs_wns_new nw;
	u64 dir;
	u8 minor;
	bool rules34;
};

static void xm_file(struct xm *x, const char *dir, const char *name, u8 fill)
{
	static u8 buf[3000];

	memset(buf, fill, sizeof(buf));
	KUNIT_ASSERT_EQ(x->test, op_once(x->test, x->dev, dir, name, false,
					 &x->nw, &x->dir), 0);
	op_off = 0;
	op_wdata = buf;
	op_wlen = sizeof(buf);
	KUNIT_ASSERT_EQ(x->test, op_run(x->test, x->dev, dir, name, OP_WRITE,
					NULL, &x->nw, &x->dir), 0);
}

static int xm_move(struct xm *x, const char *from, const char *name,
		   const char *to, const char *nname)
{
	int ret;

	op_to_dir = to;
	ret = op_run(x->test, x->dev, from, name, OP_MOVE, nname, &x->nw,
		     &x->dir);
	op_to_dir = NULL;
	return ret;
}

static int xm_link(struct xm *x, const char *dir, const char *name,
		   const char *nname)
{
	int ret;

	op_to_dir = dir;
	ret = op_run(x->test, x->dev, dir, name, OP_LINK, nname, &x->nw,
		     &x->dir);
	op_to_dir = NULL;
	return ret;
}

/* @path reads @fill, with @links names; -ENOENT for @fill 0 */
static void xm_is(struct xm *x, struct nopen *o, const char *path, u8 fill,
		  u32 links)
{
	u8 got[3000];
	u32 len = 0, n = 0, i, bad = 0;
	int ret = file_bytes(o, path, got, sizeof(got), &len, &n);

	if (!fill) {
		KUNIT_EXPECT_EQ_MSG(x->test, ret, -ENOENT, "%s", path);
		return;
	}
	KUNIT_EXPECT_EQ_MSG(x->test, ret, 0, "%s", path);
	KUNIT_EXPECT_EQ_MSG(x->test, len, (u32)sizeof(got), "%s", path);
	for (i = 0; i < len; i++)
		bad += got[i] != fill;
	KUNIT_EXPECT_EQ_MSG(x->test, bad, 0u, "%s", path);
	KUNIT_EXPECT_EQ_MSG(x->test, n, links, "%s", path);
}

/* the record's +0x58, +0x60, +0x68 */
static void xm_ids(struct xm *x, struct nopen *o, const char *path, u64 *v)
{
	struct refs_recval rv;
	struct refs_entry e;
	u8 nb[512];

	v[0] = U64_MAX;
	v[1] = U64_MAX;
	v[2] = U64_MAX;
	KUNIT_ASSERT_EQ(x->test, found_rec(o, path, &e, nb, &rv), 0);
	refs_wrec_get_si(4, rv.val, rv.len, REFS_WREC_F_NUMBER, &v[0]);
	refs_wrec_get_si(4, rv.val, rv.len, REFS_WREC_F_ORIG_NUMBER, &v[1]);
	refs_wrec_get_si(4, rv.val, rv.len, REFS_WREC_F_ORIG_DIR, &v[2]);
	refs_recval_free(&rv);
}

static void xm_open(struct xm *x, struct nopen *o)
{
	*o = (struct nopen){ .dev = x->dev };
	KUNIT_ASSERT_EQ(x->test, refs_volume_open(x->dev, NULL, &o->vol), 0);
	KUNIT_ASSERT_EQ(x->test, refs_ns_open(o->vol, &o->ns), 0);
}

static void xm_close(struct nopen *o)
{
	refs_ns_close(o->ns);
	refs_volume_close(o->vol);
}

static void xmove_run(struct kunit *test, u16 exp, u8 minor, bool up34)
{
	char prev[4000], tmp[4200];
	struct xm x = { .test = test, .minor = minor,
			.rules34 = minor == 4 || up34 };
	struct refs_entry e;
	struct nopen o;
	u64 p, q, r, v[3], w[3], t1num;
	u32 warn;
	u8 nb[512];

	if (step_path(exp, 1, prev, sizeof(prev)))
		return;
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &x.dev), 0);
	op_up34 = up34;
	KUNIT_ASSERT_EQ(test, op_once(test, x.dev, "A", "P", true, &x.nw, &p), 0);
	KUNIT_ASSERT_EQ(test, op_once(test, x.dev, "A", "Q", true, &x.nw, &q), 0);
	KUNIT_ASSERT_EQ(test, op_once(test, x.dev, "A", "R", true, &x.nw, &r), 0);
	xm_open(&x, &o);
	KUNIT_ASSERT_EQ(test, step_dir(&o, "A/P", &p), 0);
	KUNIT_ASSERT_EQ(test, step_dir(&o, "A/Q", &q), 0);
	KUNIT_ASSERT_EQ(test, step_dir(&o, "A/R", &r), 0);
	warn = strict_warnings(test, o.vol);
	xm_close(&o);

	/* r1: P\s over Q\t */
	xm_file(&x, "A/P", "s1", 0x11);
	xm_file(&x, "A/Q", "t1", 0x12);
	t1num = x.nw.number;
	KUNIT_EXPECT_EQ(test, xm_move(&x, "A/P", "s1", "A/Q", "t1"), 0);
	/* r2: over a t moved R to Q before */
	xm_file(&x, "A/R", "t2", 0x22);
	KUNIT_EXPECT_EQ(test, xm_move(&x, "A/R", "t2", "A/Q", "t2"), 0);
	xm_file(&x, "A/P", "s2", 0x21);
	KUNIT_EXPECT_EQ(test, xm_move(&x, "A/P", "s2", "A/Q", "t2"), 0);
	/* r4: an s moved R to P before, over Q\t */
	xm_file(&x, "A/R", "s4", 0x41);
	KUNIT_EXPECT_EQ(test, xm_move(&x, "A/R", "s4", "A/P", "s4"), 0);
	xm_file(&x, "A/Q", "t4", 0x42);
	KUNIT_EXPECT_EQ(test, xm_move(&x, "A/P", "s4", "A/Q", "t4"), 0);
	/* r7: a t moved R to Q, replaced by R\s */
	xm_file(&x, "A/R", "t7", 0x72);
	KUNIT_EXPECT_EQ(test, xm_move(&x, "A/R", "t7", "A/Q", "t7"), 0);
	xm_file(&x, "A/R", "s7", 0x71);
	KUNIT_EXPECT_EQ(test, xm_move(&x, "A/R", "s7", "A/Q", "t7"), 0);
	/* a folder as target is refused, a name in another case is not */
	KUNIT_ASSERT_EQ(test, op_once(test, x.dev, "A/Q", "d", true, &x.nw,
				      &x.dir), 0);
	xm_file(&x, "A/P", "s8", 0x81);
	KUNIT_EXPECT_EQ(test, xm_move(&x, "A/P", "s8", "A/Q", "d"), -EISDIR);
	xm_file(&x, "A/Q", "t8", 0x82);
	KUNIT_EXPECT_EQ(test, xm_move(&x, "A/P", "s8", "A/Q", "T8"), 0);
	/* a move back home (F-WR-123) */
	xm_file(&x, "A/P", "b1", 0xB1);
	KUNIT_EXPECT_EQ(test, xm_move(&x, "A/P", "b1", "A/Q", "b1"), 0);
	KUNIT_EXPECT_EQ(test, xm_move(&x, "A/Q", "b1", "A/P", "b1"), 0);
	/* hard links: refused on 3.4 and upgraded 3.4 (F-WR-125) */
	xm_file(&x, "A/Q", "t5", 0x52);
	KUNIT_EXPECT_EQ(test, xm_link(&x, "A/Q", "t5", "t5b"),
			x.rules34 ? -EPERM : 0);
	if (!x.rules34) {
		/* r5: a target with a second name keeps it */
		xm_file(&x, "A/P", "s5", 0x51);
		KUNIT_EXPECT_EQ(test, xm_move(&x, "A/P", "s5", "A/Q", "t5"), 0);
		/* r6: a source with a second name keeps it */
		xm_file(&x, "A/P", "s6", 0x61);
		KUNIT_EXPECT_EQ(test, xm_link(&x, "A/P", "s6", "s6b"), 0);
		xm_file(&x, "A/Q", "t6", 0x62);
		KUNIT_EXPECT_EQ(test, xm_move(&x, "A/P", "s6", "A/Q", "t6"), 0);
		/* two names of one file: nothing changes (POSIX) */
		KUNIT_EXPECT_EQ(test, xm_link(&x, "A/P", "s6b", "s6c"), 0);
		KUNIT_EXPECT_EQ(test, xm_move(&x, "A/P", "s6c", "A/Q", "t6"), 0);
		KUNIT_EXPECT_EQ(test, xm_move(&x, "A/P", "s6c", "A/Q", "T6"), 0);
	}

	xm_open(&x, &o);
	xm_is(&x, &o, "A/P/s1", 0, 0);
	xm_is(&x, &o, "A/Q/t1", 0x11, 1);
	xm_is(&x, &o, "A/Q/t2", 0x21, 1);
	xm_is(&x, &o, "A/Q/t4", 0x41, 1);
	xm_is(&x, &o, "A/Q/t7", 0x71, 1);
	xm_is(&x, &o, "A/P/s8", 0, 0);
	xm_is(&x, &o, "A/Q/t8", 0x81, 1);
	KUNIT_EXPECT_EQ(test, resolve(&o, "A/Q/t8", &e, nb), 0);
	KUNIT_EXPECT_EQ(test, refs_le16(e.name), 'T');
	xm_is(&x, &o, "A/P/b1", 0xB1, 1);
	xm_is(&x, &o, "A/Q/b1", 0, 0);
	KUNIT_EXPECT_EQ(test, resolve(&o, "A/Q/d", &e, nb), 0);
	KUNIT_EXPECT_TRUE(test, e.is_dir);
	if (x.rules34) {
		/* r1: Q's next number, t's is not reused (F-WR-124) */
		xm_ids(&x, &o, "A/Q/t1", v);
		KUNIT_EXPECT_GT(test, v[0], t1num);
		KUNIT_EXPECT_EQ(test, v[2], p);
		/* 3.4: s moved under Q's next number, its ID (s's, P) */
		xm_ids(&x, &o, "A/Q/t2", v);
		KUNIT_EXPECT_EQ(test, v[2], p);
		/* r4: s keeps its first original ID (R) */
		xm_ids(&x, &o, "A/Q/t4", w);
		KUNIT_EXPECT_EQ(test, w[2], r);
		KUNIT_EXPECT_NE(test, w[0], v[0]);
		/* the moved-back file holds the name form */
		xm_ids(&x, &o, "A/P/b1", v);
		KUNIT_EXPECT_EQ(test, v[1], 0ULL);
		KUNIT_EXPECT_EQ(test, v[2], 0ULL);
		/* P: s1, s2 (r1, r2), s8; R: s4, s7 (r4, r7) */
		KUNIT_EXPECT_EQ(test, fwd_rows(&o, p, REFS_WDIR_FWD_MOVED), 3u);
		KUNIT_EXPECT_EQ(test, fwd_rows(&o, r, REFS_WDIR_FWD_MOVED), 2u);
		KUNIT_EXPECT_EQ(test, fwd_rows(&o, q, REFS_WDIR_FWD_MOVED), 0u);
		KUNIT_EXPECT_EQ(test, fwd_rows(&o, p, REFS_WDIR_FWD_REC40), 0u);
	} else {
		/* the moved-back file: a 0x40 record named in P */
		KUNIT_EXPECT_EQ(test, resolve(&o, "A/P/b1", &e, nb), 0);
		KUNIT_EXPECT_EQ(test, e.subtype, REFS_WDIR_SUB_REF);
		KUNIT_EXPECT_EQ(test, e.dir_id, p);
		xm_is(&x, &o, "A/Q/t5", 0x51, 1);
		xm_is(&x, &o, "A/Q/t5b", 0x52, 1);
		xm_is(&x, &o, "A/Q/t6", 0x61, 3);
		xm_is(&x, &o, "A/P/s6b", 0x61, 3);
		xm_is(&x, &o, "A/P/s6c", 0x61, 3);
		KUNIT_EXPECT_EQ(test, fwd_rows(&o, p, REFS_WDIR_FWD_MOVED), 0u);
	}
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	KUNIT_EXPECT_LE(test, strict_warnings(test, o.vol), warn);
	KUNIT_EXPECT_EQ(test, refs_wobj_verify_pair(&o.vol->pc, &o.vol->cmap,
						    &o.vol->ck.roots[REFS_ROOT_OBJECT],
						    &o.vol->ck.roots[REFS_ROOT_OBJECT2]),
			0);
	xm_close(&o);
	/* every file deleted again: no form-1 row is left (F-WR-114) */
	KUNIT_EXPECT_EQ(test, op_run(test, x.dev, "A/Q", "t1", OP_UNLINK, NULL,
				     &x.nw, &x.dir), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, x.dev, "A/Q", "t2", OP_UNLINK, NULL,
				     &x.nw, &x.dir), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, x.dev, "A/Q", "t4", OP_UNLINK, NULL,
				     &x.nw, &x.dir), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, x.dev, "A/Q", "t7", OP_UNLINK, NULL,
				     &x.nw, &x.dir), 0);
	KUNIT_EXPECT_EQ(test, op_run(test, x.dev, "A/Q", "t8", OP_UNLINK, NULL,
				     &x.nw, &x.dir), 0);
	xm_open(&x, &o);
	KUNIT_EXPECT_EQ(test, fwd_rows(&o, p, REFS_WDIR_FWD_MOVED), 0u);
	KUNIT_EXPECT_EQ(test, fwd_rows(&o, r, REFS_WDIR_FWD_MOVED), 0u);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	KUNIT_EXPECT_LE(test, strict_warnings(test, o.vol), warn);
	xm_close(&o);
	printf("        # EXP-%u (3.%u%s): moves over names in another folder ",
	       exp, minor, up34 ? ", upgraded 3.4" : "");
	printf("and back home, %s rules\n", x.rules34 ? "3.4's" : "0x40");
	op_up34 = false;
	refs_dev_put(x.dev);
	unlink(tmp);
}

/*
 * The kernel's order (write-itest /mx): the moves back home and over names
 * of a file of 12 extents (a stream table with a page below the record on
 * 3.4 and 3.7) in one transaction after one commit, with creates and
 * writes between; the commit must take every page reference along
 */
struct xtx_step {
	int op;			/* 0 create + write, 1 move */
	const char *dir, *name, *to, *nname;
};

static int xtx_do(struct btx *bt, struct refs_dev *dev, u64 a, u64 b,
		  const struct xtx_step *st, const u8 *pat, u64 *t)
{
	u64 d = *st->dir == 'A' ? a : b;
	u8 nm[64], nn[64];
	u16 u = asc16(st->name, nm), nu;
	struct refs_wns_new nw;
	u32 i, n = !strcmp(st->name, "mx") && !st->op ? 12 : 1;
	int ret;

	if (st->op) {
		nu = asc16(st->nname, nn);
		do {
			ret = refs_wns_move(bt->tx, &bt->ns, d, nm, u,
					    *st->to == 'A' ? a : b, nn, nu,
					    (*t)++);
		} while (btx_again(bt, dev, &ret));
		return ret;
	}
	do {
		ret = refs_wns_create(bt->tx, &bt->ns, d, nm, u, (*t)++, &nw);
	} while (btx_again(bt, dev, &ret));
	for (i = 0; !ret && i < n; i++) {
		do {
			ret = refs_wns_write(bt->tx, &bt->ns, d, nm, u,
					     (u64)i * 131072, pat + i,
					     n > 1 ? 4096 : 1000, (*t)++);
		} while (btx_again(bt, dev, &ret));
	}
	return ret;
}

static void xtx_run(struct kunit *test, u16 exp, u8 minor)
{
	static const struct xtx_step steps[] = {
		{ 0, "A", "mx", NULL, NULL }, { 1, "A", "mx", "B", "mx" },
		{ -1, NULL, NULL, NULL, NULL },
		{ 1, "B", "mx", "A", "mxb" },
		{ 0, "B", "mx", NULL, NULL }, { 1, "A", "mxb", "B", "mx" },
		{ 0, "A", "mxr", NULL, NULL }, { 1, "B", "mx", "A", "mxr" },
		{ 0, "B", "mx", NULL, NULL }, { 1, "A", "mxr", "B", "mx" },
	};
	char prev[4000], tmp[4200];
	struct btx *bt = calloc(1, sizeof(*bt));
	struct refs_dev *dev = NULL;
	struct refs_entry e;
	struct nopen o = {};
	u64 a = 0, b = 0, t = 0x01DD500000000000ULL;
	u8 *pat = malloc(8192), *got = malloc(1 << 21), nb[512];
	u32 i, len = 0, links = 0, bad = 0;

	if (step_path(exp, 1, prev, sizeof(prev)))
		return;
	KUNIT_ASSERT_TRUE(test, bt && pat && got);
	bt->al = calloc(1, sizeof(*bt->al));
	bt->tx = calloc(1, sizeof(*bt->tx));
	KUNIT_ASSERT_TRUE(test, bt->al && bt->tx);
	for (i = 0; i < 8192; i++)
		pat[i] = (u8)(i * 31 + 3);
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	KUNIT_ASSERT_EQ(test, btx_begin(bt, dev), 0);
	o.vol = bt->vol;
	o.ns = bt->rns;
	KUNIT_ASSERT_EQ(test, step_dir(&o, "A", &a), 0);
	KUNIT_ASSERT_EQ(test, step_dir(&o, "B", &b), 0);
	for (i = 0; i < ARRAY_SIZE(steps); i++) {
		int ret;

		if (steps[i].op < 0) {
			ret = btx_end(bt, true);
			if (!ret)
				ret = btx_begin(bt, dev);
		} else {
			ret = xtx_do(bt, dev, a, b, &steps[i], pat, &t);
		}
		KUNIT_EXPECT_EQ_MSG(test, ret, 0, "EXP-%u step %u", exp, i);
		if (ret)
			break;
	}
	KUNIT_EXPECT_EQ(test, btx_end(bt, true), 0);
	o = (struct nopen){ .dev = dev };
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_EXPECT_EQ(test, file_bytes(&o, "B/mx", got, 1 << 21, &len, &links),
			0);
	KUNIT_EXPECT_EQ(test, len, 11u * 131072 + 4096);
	for (i = 0; i < 12 && len == 11u * 131072 + 4096; i++)
		bad += memcmp(got + (size_t)i * 131072, pat + i, 4096) != 0;
	KUNIT_EXPECT_EQ(test, bad, 0u);
	KUNIT_EXPECT_EQ(test, resolve(&o, "A/mxb", &e, nb), -ENOENT);
	KUNIT_EXPECT_EQ(test, resolve(&o, "A/mxr", &e, nb), -ENOENT);
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	printf("        # EXP-%u (3.%u): moves back home and over names in one transaction\n",
	       exp, minor);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
	refs_dev_put(dev);
	unlink(tmp);
	free(bt->al);
	free(bt->tx);
	free(bt);
	free(pat);
	free(got);
}

/*
 * refs_wns_other_name() in the transaction that replaced a name of a
 * linked file (the drivers re-address the target's inode with it): g with
 * names P/g and Q/g3, Q/g3 replaced by a name of k: P/g is found
 */
/*
 * Step @k of xname_run(): g in P linked to Q/g2, Q/g3, Q/g2 deleted, k in
 * Q linked to P/k2, P/k2 moved over Q/g3, then the other names of g
 * (a record changed in this transaction: the caller commits, then again)
 */
static int xname_op(struct btx *bt, u32 k, u64 p, u64 q, u64 *t,
		    struct refs_wns_new *gw, u64 *odir, u8 *got, u16 *ou)
{
	static const struct {
		const char *a, *b;
		u8 from_q, to_q;
	} st[] = {
		{ "g", NULL, 0, 0 }, { "g", "g2", 0, 1 }, { "g2", "g3", 1, 1 },
		{ "g2", NULL, 1, 1 }, { "k", NULL, 1, 1 }, { "k", "k2", 1, 0 },
		{ "k2", "g3", 0, 1 }, { "g3", NULL, 1, 1 }, { "g", NULL, 0, 0 },
	};
	struct refs_wns_new nw;
	u8 n1[16], n2[16];
	u16 u1 = asc16(st[k].a, n1), u2 = st[k].b ? asc16(st[k].b, n2) : 0;
	u64 d1 = st[k].from_q ? q : p, d2 = st[k].to_q ? q : p;

	switch (k) {
	case 0:
		return refs_wns_create(bt->tx, &bt->ns, d1, n1, u1, (*t)++, gw);
	case 4:
		return refs_wns_create(bt->tx, &bt->ns, d1, n1, u1, (*t)++, &nw);
	case 1: case 2: case 5:
		return refs_wns_link(bt->tx, &bt->ns, d1, n1, u1, d2, n2, u2,
				     (*t)++);
	case 3:
		return refs_wns_unlink(bt->tx, &bt->ns, d1, n1, u1, (*t)++);
	case 6:
		return refs_wns_move(bt->tx, &bt->ns, d1, n1, u1, d2, n2, u2,
				     (*t)++);
	default:
		return refs_wns_other_name(bt->tx, &bt->ns, gw->number, p, d1,
					   n1, u1, odir, got, ou);
	}
}

static void xname_run(struct kunit *test, u16 exp, u8 minor)
{
	char prev[4000], tmp[4200];
	struct btx *bt = calloc(1, sizeof(*bt));
	struct refs_dev *dev = NULL;
	struct refs_wns_new gw = {};
	struct nopen o = {};
	u64 p = 0, q = 0, t = 0x01DD600000000000ULL, odir = 0;
	u8 got[2 * REFS_NS_NAME_MAX];
	u16 ou = 0;
	u32 step;
	int ret;

	if (step_path(exp, 1, prev, sizeof(prev)))
		return;
	KUNIT_ASSERT_TRUE(test, bt);
	bt->al = calloc(1, sizeof(*bt->al));
	bt->tx = calloc(1, sizeof(*bt->tx));
	KUNIT_ASSERT_TRUE(test, bt->al && bt->tx);
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &dev), 0);
	KUNIT_ASSERT_EQ(test, btx_begin(bt, dev), 0);
	o.vol = bt->vol;
	o.ns = bt->rns;
	KUNIT_ASSERT_EQ(test, step_dir(&o, "A", &p), 0);
	KUNIT_ASSERT_EQ(test, step_dir(&o, "B", &q), 0);
	for (step = 0; step < 9; step++) {
		do {
			ret = xname_op(bt, step, p, q, &t, &gw, &odir, got, &ou);
		} while (btx_again(bt, dev, &ret));
		KUNIT_ASSERT_EQ(test, ret, step == 8 ? -ENOENT : 0);
		if (step != 7)
			continue;
		KUNIT_EXPECT_EQ(test, odir, p);
		KUNIT_EXPECT_EQ(test, ou, 1);
		KUNIT_EXPECT_EQ(test, memcmp(got, "g\0", 2), 0);
	}
	KUNIT_EXPECT_EQ(test, btx_end(bt, true), 0);
	printf("        # EXP-%u (3.%u): the other name of a replaced target\n",
	       exp, minor);
	refs_dev_put(dev);
	unlink(tmp);
	free(bt->al);
	free(bt->tx);
	free(bt);
}

/*
 * F-WR-125 (Q-109): a file created in or moved into a folder never gets a
 * number a 0x20 row of the folder holds, form-1 rows included. Server
 * 2022 steps the counter back when the newest number leaves; simulated by
 * setting the counter so that its next number is a moved-out file's
 * form-1 row (3.4's rules) or a named row: the next number above every
 * key. A counter whose number is free is taken as it is.
 */
static void ctr_back(struct xm *x, const char *dir, u64 number)
{
	u64 nw = number;

	/* 3.4: the next number; 3.7, 3.14: the last one given (F-WR-026) */
	op_ctr = x->minor == 4 ? number : number - 1;
	KUNIT_ASSERT_EQ(x->test, op_run(x->test, x->dev, dir, "x", OP_SETCTR,
					NULL, &x->nw, &nw), 0);
}

static void taken_run(struct kunit *test, u16 exp, u8 minor, bool up34)
{
	char prev[4000], tmp[4200];
	struct xm x = { .test = test, .minor = minor,
			.rules34 = minor == 4 || up34 };
	struct nopen o;
	u64 p, q, n1, n2, v[3];
	u32 warn;

	if (step_path(exp, 1, prev, sizeof(prev)))
		return;
	KUNIT_ASSERT_EQ(test, copy_image(prev, 0, tmp, sizeof(tmp)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(tmp, &x.dev), 0);
	op_up34 = up34;
	KUNIT_ASSERT_EQ(test, op_once(test, x.dev, "A", "P", true, &x.nw, &p), 0);
	KUNIT_ASSERT_EQ(test, op_once(test, x.dev, "A", "Q", true, &x.nw, &q), 0);
	xm_open(&x, &o);
	KUNIT_ASSERT_EQ(test, step_dir(&o, "A/P", &p), 0);
	KUNIT_ASSERT_EQ(test, step_dir(&o, "A/Q", &q), 0);
	warn = strict_warnings(test, o.vol);
	xm_close(&o);

	xm_file(&x, "A/P", "f1", 0x11);
	n1 = x.nw.number;
	xm_file(&x, "A/P", "f2", 0x12);
	n2 = x.nw.number;
	KUNIT_ASSERT_EQ(test, n2, n1 + 1);
	/*
	 * P keeps a 0x20 row with n1: f1's form-1 row on 3.4 (F-WR-026),
	 * the form-2 row of its 0x40 record on 3.7 and 3.14 (F-NS-042)
	 */
	KUNIT_EXPECT_EQ(test, xm_move(&x, "A/P", "f1", "A/Q", "f1"), 0);
	/* a create: the counter names that row */
	ctr_back(&x, "A/P", n1);
	xm_file(&x, "A/P", "g", 0x21);
	KUNIT_EXPECT_EQ(test, x.nw.number, n2 + 1);
	/* the counter names f2's named row: above every key */
	ctr_back(&x, "A/P", n2);
	xm_file(&x, "A/P", "g2", 0x22);
	KUNIT_EXPECT_EQ(test, x.nw.number, n2 + 2);
	/* the next create follows from the counter stored */
	xm_file(&x, "A/P", "g3", 0x23);
	KUNIT_EXPECT_EQ(test, x.nw.number, n2 + 3);
	if (x.rules34) {
		/* a move in (3.4's rules: a new number in P) */
		ctr_back(&x, "A/P", n1);
		xm_file(&x, "A/Q", "h", 0x31);
		KUNIT_EXPECT_EQ(test, xm_move(&x, "A/Q", "h", "A/P", "h"), 0);
		xm_open(&x, &o);
		xm_ids(&x, &o, "A/P/h", v);
		KUNIT_EXPECT_EQ(test, v[0], n2 + 4);
		KUNIT_EXPECT_EQ(test, v[2], q);
		xm_close(&o);
	}
	/* a free number below the highest key is the counter's */
	KUNIT_EXPECT_EQ(test, op_run(test, x.dev, "A/P", "f2", OP_UNLINK, NULL,
				     &x.nw, &x.dir), 0);
	ctr_back(&x, "A/P", n2);
	xm_file(&x, "A/P", "k", 0x41);
	KUNIT_EXPECT_EQ(test, x.nw.number, n2);
	/* its successor is g's: above every key, the counter as before */
	xm_file(&x, "A/P", "z", 0x42);
	KUNIT_EXPECT_EQ(test, x.nw.number, x.rules34 ? n2 + 5 : n2 + 4);

	xm_open(&x, &o);
	xm_is(&x, &o, "A/Q/f1", 0x11, 1);
	xm_is(&x, &o, "A/P/f2", 0, 0);
	xm_is(&x, &o, "A/P/g", 0x21, 1);
	xm_is(&x, &o, "A/P/g2", 0x22, 1);
	xm_is(&x, &o, "A/P/g3", 0x23, 1);
	xm_is(&x, &o, "A/P/k", 0x41, 1);
	xm_is(&x, &o, "A/P/z", 0x42, 1);
	if (x.rules34) {
		xm_is(&x, &o, "A/P/h", 0x31, 1);
		KUNIT_EXPECT_EQ(test, fwd_rows(&o, p, REFS_WDIR_FWD_MOVED), 1u);
		KUNIT_EXPECT_EQ(test, fwd_rows(&o, q, REFS_WDIR_FWD_MOVED), 1u);
	}
	KUNIT_EXPECT_EQ(test, strict_errors(test, o.vol), 0u);
	KUNIT_EXPECT_LE(test, strict_warnings(test, o.vol), warn);
	xm_close(&o);
	printf("        # EXP-%u (3.%u%s): numbers a 0x20 row holds skipped\n",
	       exp, minor, up34 ? ", upgraded 3.4" : "");
	op_up34 = false;
	refs_dev_put(x.dev);
	unlink(tmp);
}

static void wns_taken(struct kunit *test)
{
	char p[4000];

	if (step_path(204, 1, p, sizeof(p)))
		kunit_skip(test, "REFS_W20_DIR not set or without EXP-204/205");
	/*
	 * no simulated upgrade (@up34): its folders lack the 0x38 name row
	 * an upgraded 3.4 volume has (F-WR-125 Q-107 (1)), so the writer
	 * refuses them; tests/review/q107-upgraded34-rw.sh covers the real
	 * Server 2022 upgrades
	 */
	taken_run(test, 203, 4, false);
	taken_run(test, 204, 7, false);
	taken_run(test, 205, 14, false);
}

static void wns_xmove(struct kunit *test)
{
	char p[4000];

	if (step_path(204, 1, p, sizeof(p)))
		kunit_skip(test, "REFS_W20_DIR not set or without EXP-204/205");
	xmove_run(test, 203, 4, false);
	xmove_run(test, 204, 7, false);
	xmove_run(test, 205, 14, false);
	/*
	 * the simulated upgrades (@up34) are left out since Q-107: their
	 * folders lack the 0x38 name row a real upgraded 3.4 volume has
	 * (F-WR-125 Q-107 (1)), so the writer refuses the mkdir;
	 * tests/review/q107-upgraded34-rw.sh covers the real Server 2022
	 * upgrades
	 */
	xtx_run(test, 203, 4);
	xtx_run(test, 204, 7);
	xtx_run(test, 205, 14);
	xname_run(test, 204, 7);
	xname_run(test, 205, 14);
}

static void wns_create(struct kunit *test)
{
	static const u32 minors[] = { 4, 7, 14 };
	u32 i, seen = 0;

	for (i = 0; i < ARRAY_SIZE(minors); i++) {
		const struct nimage *im = find_image(minors[i], 4096, "base");

		if (!im)
			continue;
		create_on(test, im);
		seen++;
	}
	if (!seen)
		kunit_skip(test, "no 3.4, 3.7 or 3.14 base image in REFS_LAB_LIST");
}

/*
 * F-WR-129 on a 3.7 volume of mkfs.refs' test build upgraded to 3.14 by
 * refs-upgrade: the folders keep the 3.7 file number counter at +0x58
 * (F-REC-022). A folder rename on 3.14 writes 0 there in the renamed
 * folder and in the parent whose times change, puts the same change time
 * in the renamed folder's record and in its reference row, and leaves the
 * counter of a folder it does not touch; a settimes of a folder writes 0
 * too. Before the upgrade a 3.7 rename keeps the record's change time and
 * the counter. Invented names only.
 */
static void up_mkfs(struct kunit *test, char *path, size_t plen,
		    const char *ver)
{
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in;
	char err[512];
	const char *argv[16];
	int fd, n = 0;

	snprintf(path, plen, "%s/wns-up-XXXXXX",
		 getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	fd = mkstemp(path);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	close(fd);
	unlink(path);
	argv[n++] = "mkfs.refs";
	argv[n++] = "-V";
	argv[n++] = ver;
	argv[n++] = "-c";
	argv[n++] = "4096";
	argv[n++] = "--size";
	argv[n++] = "2147483648";
	argv[n++] = "--seed";
	argv[n++] = "11";
	argv[n++] = "--time";
	argv[n++] = "133000000000000000";
	argv[n++] = "-q";
	argv[n++] = path;
	argv[n] = NULL;
	refs_mkfs_testvals_enable();
	KUNIT_ASSERT_EQ(test, refs_mkfs_opts_parse(n, (char *const *)argv, &o,
						   err, sizeof(err)), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_dev_check(&o, NULL, &t, err,
						  sizeof(err)), 0);
	in.minor = o.minor;
	in.target_bytes = t.bytes;
	in.cluster_size = o.cluster_size;
	in.sector_size = t.sector_size;
	in.min_containers = o.min_containers;
	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_compute(&in, &l), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_build(&o, &t, &l, err, sizeof(err)),
			0);
	refs_mkfs_layout_free(&l);
}

/* a folder's +0x58 and change time; the root for @path "" */
struct up_dir {
	u64 n58;
	u64 change;
	u64 row_change;		/* its reference row in the root, or 0 */
};

static void up_dir_get(struct kunit *test, struct refs_dev *dev,
		       const char *path, struct up_dir *d)
{
	struct nopen o = { .dev = dev };
	struct refs_recval rv;
	struct refs_entry e;
	struct dtab t = {};
	u8 nb[512];
	u32 k;

	memset(d, 0, sizeof(*d));
	d->n58 = U64_MAX;
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	if (*path) {
		KUNIT_ASSERT_EQ(test, found_rec(&o, path, &e, nb, &rv), 0);
	} else {
		memset(&e, 0, sizeof(e));
		e.is_dir = true;
		e.dir_id = REFS_NS_ROOT;
		KUNIT_ASSERT_EQ(test, refs_ns_record(o.ns, &e, &rv), 0);
	}
	KUNIT_EXPECT_EQ(test, refs_wrec_get_si(4, rv.val, rv.len,
					       REFS_WREC_F_NUMBER, &d->n58), 0);
	d->change = rv.rec.t.change;
	refs_recval_free(&rv);
	if (*path) {
		KUNIT_ASSERT_EQ(test, dir_rows(&o, REFS_NS_ROOT, &t), 0);
		for (k = 0; k < t.n; k++)
			if (refs_le16(t.r[k].key) == 0x30 &&
			    refs_le16(t.r[k].key + 2) == 2 &&
			    t.r[k].vlen >= 0x30 &&
			    refs_le64(t.r[k].val + 8) == e.dir_id)
				d->row_change = refs_le64(t.r[k].val + 0x20);
		dtab_free(&t);
		KUNIT_EXPECT_NE(test, d->row_change, 0ULL);
	}
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
}

static u32 up_strict(struct kunit *test, struct refs_dev *dev)
{
	struct refs_volume *vol = NULL;
	u32 e;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	e = strict_errors(test, vol);
	refs_volume_close(vol);
	return e;
}

static void wns_upgraded37(struct kunit *test)
{
	static const char *const dirs[] = { "alpha", "beta", "gamma",
					    "delta" };
	struct refs_upg_opts uo = { .to = 14, .yes = true, .target = "img" };
	struct up_dir a, b, g, d, r, x;
	struct refs_wns_new nw = {};
	struct refs_upg_run run = { .opts = &uo };
	struct refs_upg_class c;
	struct refs_dev *dev = NULL;
	char path[4096], err[512], *out = malloc(16384);
	u32 i, e0;
	u64 dir;

	KUNIT_ASSERT_NOT_NULL(test, out);
	up_mkfs(test, path, sizeof(path), "3.7");
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(path, &dev), 0);
	/* each folder holds a file: its counter is set (F-WR-026) */
	KUNIT_ASSERT_EQ(test, op_once(test, dev, "", "top.txt", false, &nw,
				      &dir), 0);
	for (i = 0; i < ARRAY_SIZE(dirs); i++) {
		KUNIT_ASSERT_EQ(test, op_once(test, dev, "", dirs[i], true,
					      &nw, &dir), 0);
		KUNIT_ASSERT_EQ(test, op_once(test, dev, dirs[i], "f.txt",
					      false, &nw, &dir), 0);
	}
	/* 3.7: a rename keeps the record's change time and its counter */
	up_dir_get(test, dev, "gamma", &g);
	KUNIT_EXPECT_NE(test, g.n58, 0ULL);
	KUNIT_ASSERT_EQ(test, op_run(test, dev, "", "gamma", OP_RENAME,
				     "gamma-37", &nw, &dir), 0);
	up_dir_get(test, dev, "gamma-37", &x);
	KUNIT_EXPECT_EQ(test, x.n58, g.n58);
	KUNIT_EXPECT_EQ(test, x.change, g.change);
	KUNIT_EXPECT_EQ(test, x.row_change, g.row_change);

	/* refs-upgrade to 3.14 (spec 043) */
	run.dev = dev;
	KUNIT_ASSERT_EQ(test, refs_upg_plan(dev, &uo, false, &c, out, 16384,
					    err, sizeof(err)), 0);
	KUNIT_ASSERT_EQ(test, refs_upg_apply(&run, &c, err, sizeof(err)), 0);
	up_dir_get(test, dev, "alpha", &a);
	up_dir_get(test, dev, "beta", &b);
	up_dir_get(test, dev, "delta", &d);
	up_dir_get(test, dev, "", &r);
	KUNIT_EXPECT_NE(test, a.n58, 0ULL);
	KUNIT_EXPECT_NE(test, b.n58, 0ULL);
	KUNIT_EXPECT_NE(test, d.n58, 0ULL);
	KUNIT_EXPECT_NE(test, r.n58, 0ULL);
	KUNIT_EXPECT_NE(test, a.change, T_RTIME);
	e0 = up_strict(test, dev);

	/* 3.14: alpha renamed in the root */
	KUNIT_ASSERT_EQ(test, op_run(test, dev, "", "alpha", OP_RENAME,
				     "alpha-314", &nw, &dir), 0);
	up_dir_get(test, dev, "alpha-314", &x);
	KUNIT_EXPECT_EQ(test, x.n58, 0ULL);
	KUNIT_EXPECT_EQ(test, x.change, T_RTIME);
	KUNIT_EXPECT_EQ(test, x.row_change, x.change);
	/* the root's times changed: its record written again */
	up_dir_get(test, dev, "", &x);
	KUNIT_EXPECT_EQ(test, x.n58, 0ULL);
	/* beta and delta untouched: the counter stays */
	up_dir_get(test, dev, "beta", &x);
	KUNIT_EXPECT_EQ(test, x.n58, b.n58);
	up_dir_get(test, dev, "delta", &x);
	KUNIT_EXPECT_EQ(test, x.n58, d.n58);

	/* 3.14: delta's times set (its standard information rewritten) */
	op_times[0] = 0x01DB2C3D4E5F0001ULL;
	op_times[1] = 0x01DB2C3D4E5F0002ULL;
	op_times[2] = 0x01DB2C3D4E5F0003ULL;
	KUNIT_ASSERT_EQ(test, op_run(test, dev, "", "delta", OP_SETTIMES, NULL,
				     &nw, &dir), 0);
	up_dir_get(test, dev, "delta", &x);
	KUNIT_EXPECT_EQ(test, x.n58, 0ULL);
	KUNIT_EXPECT_EQ(test, x.row_change, x.change);
	up_dir_get(test, dev, "beta", &x);
	KUNIT_EXPECT_EQ(test, x.n58, b.n58);
	KUNIT_EXPECT_EQ(test, up_strict(test, dev), e0);

	refs_dev_put(dev);
	unlink(path);
	free(out);
}

/*
 * Spec 046: writing ReFS 3.1 and 3.2 on mkfs.refs test-build volumes (2,048
 * MiB is not a captured size; 1,984 MiB is). A new file's record is 400
 * bytes with its rows in a leaf page of the folder's table (F-WR-087 byte
 * map: level 1, +0x14 2, +0x16 0, +0x18 1 page, +0x20 the rows, the one
 * page reference row at +0xD0, the key index entry 0xFFFF0028 at +0x18C);
 * a write gives the stream table an extent in that page; the pinned bit
 * 0x80000 is refused on 3.1 with EINVAL and kept on 3.2 (F-WR-087 "3.1
 * only"); a folder is made, gets a file and is removed again (F-WR-131
 * W-2b, W-4b); the volume stays strict-clean.
 * Invented names only.
 */
static void w3132_mkfs(struct kunit *test, char *path, size_t plen,
		       const char *ver)
{
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in;
	char err[512];
	const char *argv[16];
	int fd, n = 0;

	snprintf(path, plen, "%s/wns-31-XXXXXX",
		 getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	fd = mkstemp(path);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	close(fd);
	unlink(path);
	argv[n++] = "mkfs.refs";
	argv[n++] = "-V";
	argv[n++] = ver;
	argv[n++] = "--size";
	argv[n++] = "2080374784";
	argv[n++] = "--seed";
	argv[n++] = "31";
	argv[n++] = "--time";
	argv[n++] = "133000000000000000";
	argv[n++] = "-q";
	argv[n++] = path;
	argv[n] = NULL;
	refs_mkfs_testvals_enable();
	KUNIT_ASSERT_EQ(test, refs_mkfs_opts_parse(n, (char *const *)argv, &o,
						   err, sizeof(err)), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_dev_check(&o, NULL, &t, err,
						  sizeof(err)), 0);
	in.minor = o.minor;
	in.target_bytes = t.bytes;
	in.cluster_size = o.cluster_size;
	in.sector_size = t.sector_size;
	in.min_containers = o.min_containers;
	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_compute(&in, &l), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_build(&o, &t, &l, err, sizeof(err)),
			0);
	refs_mkfs_layout_free(&l);
}

static void w3132_rec(struct kunit *test, struct refs_dev *dev,
		      const char *name, u64 rows)
{
	struct nopen o = { .dev = dev };
	struct refs_recval rv;
	struct refs_entry e;
	u8 nb[512];

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &o.vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(o.vol, &o.ns), 0);
	KUNIT_ASSERT_EQ(test, found_rec(&o, name, &e, nb, &rv), 0);
	KUNIT_EXPECT_EQ(test, rv.len, 400U);
	KUNIT_EXPECT_EQ(test, refs_le32(rv.val), 0xA8U);
	KUNIT_EXPECT_EQ(test, refs_le32(rv.val + 0x0C), 0x110U);
	KUNIT_EXPECT_EQ(test, refs_le16(rv.val + 0x14), 2);
	KUNIT_EXPECT_EQ(test, refs_le16(rv.val + 0x16), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(rv.val + 0x18), 1ULL);
	KUNIT_EXPECT_EQ(test, refs_le64(rv.val + 0x20), rows);
	KUNIT_EXPECT_EQ(test, rv.val[0xA8 + REFS_IHDR_LEVEL_OFF], 1);
	KUNIT_EXPECT_EQ(test, refs_le32(rv.val + 0xD0), 0x40U);
	KUNIT_EXPECT_EQ(test, refs_le32(rv.val + 0x18C), 0xFFFF0028U);
	refs_recval_free(&rv);
	refs_ns_close(o.ns);
	refs_volume_close(o.vol);
}

static void wns_w3132(struct kunit *test)
{
	static const char *const vers[] = { "3.1", "3.2" };
	static u8 data[3 * 4096 + 100];
	struct refs_wns_new nw = {};
	char path[4096];
	u32 i, j;
	u64 dir;

	for (j = 0; j < sizeof(data); j++)
		data[j] = (u8)(j * 7 + 3);
	for (i = 0; i < ARRAY_SIZE(vers); i++) {
		struct refs_dev *dev = NULL;
		int want;

		w3132_mkfs(test, path, sizeof(path), vers[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, op_once(test, dev, "", "file-a.txt", false,
					      &nw, &dir), 0);
		w3132_rec(test, dev, "file-a.txt", 1);
		op_off = 0;
		op_wdata = data;
		op_wlen = sizeof(data);
		KUNIT_ASSERT_EQ(test, op_run(test, dev, "", "file-a.txt",
					     OP_WRITE, NULL, &nw, &dir), 0);
		w3132_rec(test, dev, "file-a.txt", 1);
		/* 0x80000 (pinned): 3.1 refuses, 3.2 keeps it */
		want = i ? 0 : -EINVAL;
		op_attr = 0x80020;
		KUNIT_EXPECT_EQ(test, op_run(test, dev, "", "file-a.txt",
					     OP_SETATTR, NULL, &nw, &dir), want);
		/* mkdir and rmdir (F-WR-131 W-2b, W-4b) */
		KUNIT_ASSERT_EQ(test, op_once(test, dev, "", "dir-b", true, &nw,
					      &dir), 0);
		KUNIT_EXPECT_EQ(test, up_strict(test, dev), 0U);
		KUNIT_ASSERT_EQ(test, op_once(test, dev, "dir-b", "file-d.txt",
					      false, &nw, &dir), 0);
		KUNIT_EXPECT_EQ(test, up_strict(test, dev), 0U);
		KUNIT_ASSERT_EQ(test, op_run(test, dev, "dir-b", "file-d.txt",
					     OP_UNLINK, NULL, &nw, &dir), 0);
		KUNIT_ASSERT_EQ(test, op_run(test, dev, "", "dir-b", OP_RMDIR,
					     NULL, &nw, &dir), 0);
		KUNIT_EXPECT_EQ(test, up_strict(test, dev), 0U);
		KUNIT_ASSERT_EQ(test, op_run(test, dev, "", "file-a.txt",
					     OP_RENAME, "file-c.txt", &nw, &dir),
				0);
		w3132_rec(test, dev, "file-c.txt", 1);
		KUNIT_EXPECT_EQ(test, up_strict(test, dev), 0U);
		KUNIT_ASSERT_EQ(test, op_run(test, dev, "", "file-c.txt",
					     OP_UNLINK, NULL, &nw, &dir), 0);
		KUNIT_EXPECT_EQ(test, up_strict(test, dev), 0U);
		refs_dev_put(dev);
		unlink(path);
	}
}

static struct kunit_case refs_wns_grid_test_cases[] = {
	KUNIT_CASE(wns_modes),
	KUNIT_CASE(wns_key_order),
	KUNIT_CASE(wns_records),
	KUNIT_CASE(wns_dirrows),
	KUNIT_CASE(wns_create),
	KUNIT_CASE(wns_steps),
	KUNIT_CASE(wns_multi),
	KUNIT_CASE(wns_lastname),
	KUNIT_CASE(wns_data),
	KUNIT_CASE(wns_streams14),
	KUNIT_CASE(wns_delstreams),
	KUNIT_CASE(wns_gate),
	KUNIT_CASE(wns_model),
	KUNIT_CASE(wns_inherit),
	KUNIT_CASE(wns_again),
	KUNIT_CASE(wns_batch),
	KUNIT_CASE(wns_poison),
	KUNIT_CASE(wns_rmmoved),
	KUNIT_CASE(wns_move34),
	KUNIT_CASE(wns_xmove),
	KUNIT_CASE(wns_taken),
	KUNIT_CASE(wns_sdinherit),
	KUNIT_CASE(wns_w3132),
	KUNIT_CASE_SLOW(wns_upgraded37),
	{}
};

static struct kunit_suite refs_wns_grid_test_suite = {
	.name = "refs_wns_grid",
	.test_cases = refs_wns_grid_test_cases,
};

kunit_test_suite(refs_wns_grid_test_suite);
