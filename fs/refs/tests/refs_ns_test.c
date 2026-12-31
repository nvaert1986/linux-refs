// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_ns_test.c - KUnit tests for directories and their entries
 * (F-NS-002 to F-NS-024, F-OBJ-019 to F-OBJ-024; spec 004 FR-010 to
 * FR-013, FR-030, FR-050, FR-051, T006). Names and metadata are invented.
 */
#include <kunit/test.h>

#include "../refs_le.h"
#include "../refs_ns.h"
#include "../refs_upcase.h"
#include "../refs_util.h"
#include "../refs_wver.h"
#include "refs_build.h"

static struct refs_bparams ns_layout(unsigned int i)
{
	struct refs_bparams bp = rb_layouts[i];

	if (bp.cluster_size == 4096)
		bp.clusters = RB_BIG_CLUSTERS;
	return bp;
}

struct nsvol {
	struct refs_dev *dev;
	struct refs_volume *vol;
	struct refs_ns *ns;
};

static int nsvol_open(struct nsvol *v, const struct refs_bparams *bp,
		      int fault)
{
	struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8, .ns = true,
				 .ns_dirs = true, .ns_fault = fault };
	int ret;

	memset(v, 0, sizeof(*v));
	ret = rb_volume_ex_dev(bp, &o, &v->dev);
	if (!ret)
		ret = refs_volume_open(v->dev, NULL, &v->vol);
	if (!ret)
		ret = refs_ns_open(v->vol, &v->ns);
	return ret;
}

static void nsvol_close(struct nsvol *v)
{
	refs_ns_close(v->ns);
	refs_volume_close(v->vol);
	refs_dev_put(v->dev);
}

/* Collected entries of one listing */
struct got {
	struct rb_nsent *all;
	u32 nall;
	u64 dir;
	u32 n;
	u32 bad;	/* entries that do not match the builder's list */
	u32 rec_errs;
	int stop_at;	/* stop after this many entries (0: never) */
};

static const struct rb_nsent *find(const struct got *g, const u8 *name,
				   u16 len)
{
	u32 i, j;

	for (i = 0; i < g->nall; i++) {
		const struct rb_nsent *e = &g->all[i];

		if (e->parent != g->dir || e->len != len)
			continue;
		for (j = 0; j < len && e->name[j] == refs_le16(name + 2 * j); j++)
			;
		if (j == len)
			return e;
	}
	return NULL;
}

static int check_entry(void *ctx, const struct refs_entry *e)
{
	struct got *g = ctx;
	const struct rb_nsent *x = find(g, e->name, e->name_len);
	struct refs_record want;

	g->n++;
	if (e->rec_err)
		g->rec_errs++;
	if (!x) {
		g->bad++;
		return 0;
	}
	rb_ns_record_info(x, &want);
	if (x->link_dir) {
		/* a hard link: file ID (number, directory of the 0x40 row) */
		if (e->is_dir || e->subtype != 2 || e->file_number != x->file_number ||
		    e->dir_id != x->link_dir)
			g->bad++;
		if (!e->rec_err && (e->rec.link_count != 3 ||
				    e->rec.file_number != x->file_number ||
				    e->rec.size != want.size))
			g->bad++;
	} else if (x->subdir) {
		/* a directory's file ID is (0, its object ID) (F-NS-020) */
		if (!e->is_dir || e->subtype != 2 || e->file_number ||
		    e->dir_id != x->subdir)
			g->bad++;
		if (!e->rec_err && (!e->rec.is_dir ||
				    e->rec.t.creation != want.t.creation ||
				    !(e->rec.attributes & REFS_ATTR_DIRECTORY)))
			g->bad++;
	} else {
		if (e->is_dir || e->subtype != 1 || e->dir_id != g->dir ||
		    (!e->rec_err && e->file_number != x->file_number))
			g->bad++;
		if (!e->rec_err &&
		    (e->rec.size != want.size || e->rec.t.write != want.t.write ||
		     e->rec.attributes_raw != x->attr ||
		     e->rec.attributes != (x->attr ? x->attr : REFS_ATTR_NORMAL)))
			g->bad++;
	}
	if (g->stop_at && (int)g->n == g->stop_at)
		return REFS_ITER_STOP;
	return 0;
}

static u32 expected(const struct got *g)
{
	u32 i, n = 0;

	for (i = 0; i < g->nall; i++)
		n += g->all[i].parent == g->dir;
	return n;
}

static void ns_list_layouts(struct kunit *test)
{
	struct rb_nsent *all = kunit_kzalloc(test, RB_NS_MAX * sizeof(*all),
					     GFP_KERNEL);
	unsigned int i, d;
	u32 nall;

	KUNIT_ASSERT_NOT_NULL(test, all);
	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct refs_bparams bp = ns_layout(i);
		struct nsvol v;

		nall = rb_ns_entries(all, &bp, RB_NS_OK);
		KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_OK), 0);
		for (d = 0; d < RB_NS_NDIRS; d++) {
			struct got g = { .all = all, .nall = nall, .dir = rb_ns_dirs[d] };

			KUNIT_EXPECT_EQ(test, refs_ns_list(v.ns, g.dir, REFS_NS_INFO,
							   check_entry, &g), 0);
			KUNIT_EXPECT_EQ(test, g.n, expected(&g));
			KUNIT_EXPECT_EQ(test, g.bad, 0);
			KUNIT_EXPECT_EQ(test, g.rec_errs, 0);
		}
		nsvol_close(&v);
	}
}

static void ns_list_without_info_and_stop(struct kunit *test)
{
	struct rb_nsent *all = kunit_kzalloc(test, RB_NS_MAX * sizeof(*all),
					     GFP_KERNEL);
	struct refs_bparams bp = ns_layout(2);
	struct got g;
	struct nsvol v;

	KUNIT_ASSERT_NOT_NULL(test, all);
	KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_OK), 0);
	/* without REFS_NS_INFO subdirectory records stay unresolved */
	g = (struct got){ .all = all, .nall = rb_ns_entries(all, &bp, 0),
			  .dir = REFS_NS_ROOT };
	KUNIT_EXPECT_EQ(test, refs_ns_list(v.ns, REFS_NS_ROOT, 0, check_entry,
					   &g), 0);
	KUNIT_EXPECT_EQ(test, g.rec_errs, 4);	/* Docs, Many, Case, hl-c */
	KUNIT_EXPECT_EQ(test, g.bad, 0);
	/* a callback may stop a listing early without an error */
	g = (struct got){ .all = all, .nall = rb_ns_entries(all, &bp, 0),
			  .dir = 0x702 };
	g.stop_at = 5;
	KUNIT_EXPECT_EQ(test, refs_ns_list(v.ns, 0x702, 0, check_entry, &g), 0);
	KUNIT_EXPECT_EQ(test, g.n, 5);
	nsvol_close(&v);
}

static void ns_stat_dir(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct refs_bparams bp = ns_layout(i);
		struct refs_record r;
		struct nsvol v;

		KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_OK), 0);
		KUNIT_EXPECT_EQ(test, refs_ns_stat_dir(v.ns, REFS_NS_ROOT, &r), 0);
		KUNIT_EXPECT_TRUE(test, r.is_dir);
		/* the case-sensitive flag, only on 3.14 (F-NS-024) */
		KUNIT_ASSERT_EQ(test, refs_ns_stat_dir(v.ns, 0x703, &r), 0);
		KUNIT_EXPECT_EQ(test, r.flags_raw, bp.minor >= 14 ? 0x2 : 0);
		/* not a directory (schema 0x150), and no such object */
		KUNIT_EXPECT_EQ(test, refs_ns_stat_dir(v.ns, 0x500, &r), -ENOTDIR);
		KUNIT_EXPECT_EQ(test, refs_ns_list(v.ns, 0x500, 0, check_entry,
						   NULL), -ENOTDIR);
		KUNIT_EXPECT_EQ(test, refs_ns_stat_dir(v.ns, 0x999, &r), -ENOENT);
		nsvol_close(&v);
	}
}

static void ns_faults(struct kunit *test)
{
	struct rb_nsent *all = kunit_kzalloc(test, RB_NS_MAX * sizeof(*all),
					     GFP_KERNEL);
	static const unsigned int layouts[] = { 2, 3 };
	unsigned int i;

	KUNIT_ASSERT_NOT_NULL(test, all);
	for (i = 0; i < ARRAY_SIZE(layouts); i++) {
		struct refs_bparams bp = ns_layout(layouts[i]);
		u32 nall = rb_ns_entries(all, &bp, RB_NS_OK);
		struct refs_record r;
		struct nsvol v;
		struct got g;

		/* no own record: the directory fails, its parent lists on */
		KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_NO_OWN), 0);
		g = (struct got){ .all = all, .nall = nall, .dir = RB_NS_FAULT_DIR };
		KUNIT_EXPECT_EQ(test, refs_ns_list(v.ns, RB_NS_FAULT_DIR, 0,
						   check_entry, &g),
				-REFS_EFSCORRUPTED);
		KUNIT_EXPECT_EQ(test, refs_ns_stat_dir(v.ns, RB_NS_FAULT_DIR, &r),
				-REFS_EFSCORRUPTED);
		g = (struct got){ .all = all, .nall = nall, .dir = REFS_NS_ROOT };
		KUNIT_EXPECT_EQ(test, refs_ns_list(v.ns, REFS_NS_ROOT,
						   REFS_NS_INFO, check_entry, &g), 0);
		KUNIT_EXPECT_EQ(test, g.n, expected(&g));
		KUNIT_EXPECT_EQ(test, g.rec_errs, 1);
		nsvol_close(&v);

		/* two own records */
		KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_TWO_OWN), 0);
		g = (struct got){ .all = all, .nall = nall, .dir = RB_NS_FAULT_DIR };
		KUNIT_EXPECT_EQ(test, refs_ns_list(v.ns, RB_NS_FAULT_DIR, 0,
						   check_entry, &g),
				-REFS_EFSCORRUPTED);
		nsvol_close(&v);

		/* a damaged file record: that entry fails, the listing goes on */
		KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_BAD_REC), 0);
		g = (struct got){ .all = all, .nall = nall, .dir = RB_NS_FAULT_DIR };
		KUNIT_EXPECT_EQ(test, refs_ns_list(v.ns, RB_NS_FAULT_DIR,
						   REFS_NS_INFO, check_entry, &g), 0);
		KUNIT_EXPECT_EQ(test, g.n, expected(&g));
		KUNIT_EXPECT_EQ(test, g.rec_errs, 1);
		nsvol_close(&v);

		/* an unknown name sub-type stops the listing */
		KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_BAD_SUBTYPE), 0);
		g = (struct got){ .all = all, .nall = nall, .dir = RB_NS_FAULT_DIR };
		KUNIT_EXPECT_EQ(test, refs_ns_list(v.ns, RB_NS_FAULT_DIR, 0,
						   check_entry, &g), -EOPNOTSUPP);
		nsvol_close(&v);
	}
}

/* Name rows built by hand (F-NS-003, F-NS-009 to F-NS-017) */
static void ns_row_parser(struct kunit *test)
{
	u8 key[16], val[96];
	struct refs_row row = { key, 0, val, 0, 0 };
	struct refs_entry e;

	memset(key, 0, sizeof(key));
	memset(val, 0, sizeof(val));
	rb_put16(key, 0x30);
	rb_put16(key + 2, 2);
	rb_put16(key + 4, 'x');
	rb_put64(val + 0x08, 0x701);
	rb_put32(val + 0x44, 0xA0000003);

	row.key_len = 6;
	row.val_len = 72;
	KUNIT_ASSERT_EQ(test, refs_ns_row_entry(&row, 0x600, &e), 0);
	KUNIT_EXPECT_TRUE(test, e.is_dir);
	KUNIT_EXPECT_EQ(test, e.dir_id, 0x701);
	KUNIT_EXPECT_EQ(test, e.name_len, 1);
	KUNIT_EXPECT_EQ(test, e.ref_reparse_tag, 0xA0000003);
	row.val_len = 84;
	KUNIT_EXPECT_EQ(test, refs_ns_row_entry(&row, 0x600, &e), 0);
	/* a subdirectory with EAs: its EA size in the tail (F-NS-017) */
	rb_put16(val + 0x48, 30);
	rb_put16(val + 0x4A, 6);
	val[80] = 1;		/* not checked: Windows copies the tail */
	KUNIT_EXPECT_EQ(test, refs_ns_row_entry(&row, 0x600, &e), 0);
	KUNIT_EXPECT_TRUE(test, e.is_dir);
	KUNIT_EXPECT_EQ(test, e.dir_id, 0x701);
	memset(val + 0x48, 0, 12);
	row.val_len = 80;
	KUNIT_EXPECT_EQ(test, refs_ns_row_entry(&row, 0x600, &e),
			-REFS_EFSCORRUPTED);
	/* 255 code units at most (F-NS-038): 256 is corrupt */
	{
		static u8 lkey[4 + 2 * 256];

		memset(lkey, 0, sizeof(lkey));
		rb_put16(lkey, 0x30);
		rb_put16(lkey + 2, 2);
		row.key = lkey;
		row.val_len = 72;
		row.key_len = 4 + 2 * 255;
		KUNIT_EXPECT_EQ(test, refs_ns_row_entry(&row, 0x600, &e), 0);
		row.key_len = 4 + 2 * 256;
		KUNIT_EXPECT_EQ(test, refs_ns_row_entry(&row, 0x600, &e),
				-REFS_EFSCORRUPTED);
		row.key = key;
		row.key_len = 6;
	}
	/* a hard-link reference: a file, not a directory (F-NS-019) */
	row.val_len = 72;
	rb_put64(val, 7);
	KUNIT_ASSERT_EQ(test, refs_ns_row_entry(&row, 0x600, &e), 0);
	KUNIT_EXPECT_FALSE(test, e.is_dir);
	KUNIT_EXPECT_EQ(test, e.file_number, 7);
	/* no directory object */
	rb_put64(val + 0x08, 0);
	KUNIT_EXPECT_EQ(test, refs_ns_row_entry(&row, 0x600, &e),
			-REFS_EFSCORRUPTED);
	/* keys: no name, odd length, another key type */
	row.key_len = 4;
	KUNIT_EXPECT_EQ(test, refs_ns_row_entry(&row, 0x600, &e),
			-REFS_EFSCORRUPTED);
	row.key_len = 7;
	KUNIT_EXPECT_EQ(test, refs_ns_row_entry(&row, 0x600, &e),
			-REFS_EFSCORRUPTED);
	row.key_len = 6;
	rb_put16(key, 0x20);
	KUNIT_EXPECT_EQ(test, refs_ns_row_entry(&row, 0x600, &e),
			-REFS_EFSCORRUPTED);
}

/* UTF-16LE of an ASCII or 16-bit string, for lookups */
static u16 u16s(u8 *buf, const char *ascii)
{
	u16 i;

	for (i = 0; ascii[i]; i++)
		rb_put16(buf + 2 * i, (u8)ascii[i]);
	return i;
}

static int look(struct nsvol *v, u64 dir, const char *name,
		struct refs_entry *e, u8 *nb)
{
	u8 buf[2 * 64];

	return refs_ns_lookup(v->ns, dir, buf, u16s(buf, name), e, nb);
}

/*
 * F-NS-020, F-REC-023: refs_entry_id() from a single row. A file moved to
 * another directory on 3.4 keeps the pair of its first directory (also
 * after an upgrade to 3.14) and is identified by it, as moved; the entry's
 * own (number, directory) pair, the location of the record, does not
 * change.
 */
static void ns_file_id(struct kunit *test)
{
	struct refs_record src = { .link_count = 1, .file_number = 3,
				   .orig_number = 1, .orig_dir = 0x702 };
	u8 key[8], val[RB_REC_LEN];
	struct refs_row row = { key, 6, val, RB_REC_LEN, 0 };
	struct refs_entry e;
	struct refs_file_id id;
	unsigned int i;

	memset(key, 0, sizeof(key));
	rb_put16(key, 0x30);
	rb_put16(key + 2, 1);
	rb_put16(key + 4, 'f');

	/* 3.4: the record's pair */
	rb_record(val, &rb_layouts[0], false, &src);
	KUNIT_ASSERT_EQ(test, refs_ns_row_entry(&row, 0x600, &e), 0);
	KUNIT_ASSERT_EQ(test, e.rec_err, 0);
	KUNIT_EXPECT_EQ(test, e.file_number, 3);
	KUNIT_EXPECT_EQ(test, e.dir_id, 0x600);
	refs_entry_id(&e, &id);
	KUNIT_EXPECT_EQ(test, id.number, 1);
	KUNIT_EXPECT_EQ(test, id.dir, 0x702);
	KUNIT_EXPECT_TRUE(test, id.moved);
	/* a file that never moved */
	src.orig_number = 0;
	src.orig_dir = 0;
	rb_record(val, &rb_layouts[0], false, &src);
	KUNIT_ASSERT_EQ(test, refs_ns_row_entry(&row, 0x600, &e), 0);
	refs_entry_id(&e, &id);
	KUNIT_EXPECT_EQ(test, id.number, 3);
	KUNIT_EXPECT_EQ(test, id.dir, 0x600);
	KUNIT_EXPECT_FALSE(test, id.moved);
	/*
	 * 3.7 and 3.14 records: taken too whenever both halves are nonzero
	 * (a 3.4 volume Server 2025 upgraded keeps them, F-REC-023)
	 */
	src.orig_number = 1;
	src.orig_dir = 0x702;
	rb_record(val, &rb_layouts[1], false, &src);
	KUNIT_ASSERT_EQ(test, refs_ns_row_entry(&row, 0x600, &e), 0);
	refs_entry_id(&e, &id);
	KUNIT_EXPECT_EQ(test, id.number, 1);
	KUNIT_EXPECT_EQ(test, id.dir, 0x702);
	KUNIT_EXPECT_TRUE(test, id.moved);
	rb_record(val, &rb_layouts[2], false, &src);
	KUNIT_ASSERT_EQ(test, refs_ns_row_entry(&row, 0x600, &e), 0);
	refs_entry_id(&e, &id);
	KUNIT_EXPECT_EQ(test, id.number, 1);
	KUNIT_EXPECT_EQ(test, id.dir, 0x702);
	KUNIT_EXPECT_TRUE(test, id.moved);
	/*
	 * every layout, moved and not: 3.1 records have the schema of
	 * 1.x ones, whose identity comes from other fields
	 */
	for (i = 0; i < RB_NLAYOUTS; i++) {
		src.orig_number = 1;
		src.orig_dir = 0x702;
		rb_record(val, &rb_layouts[i], false, &src);
		KUNIT_ASSERT_EQ(test, refs_ns_row_entry(&row, 0x600, &e), 0);
		refs_entry_id(&e, &id);
		KUNIT_EXPECT_EQ(test, id.number, 1);
		KUNIT_EXPECT_EQ(test, id.dir, 0x702);
		KUNIT_EXPECT_TRUE(test, id.moved);
		src.orig_number = 0;
		src.orig_dir = 0;
		rb_record(val, &rb_layouts[i], false, &src);
		KUNIT_ASSERT_EQ(test, refs_ns_row_entry(&row, 0x600, &e), 0);
		refs_entry_id(&e, &id);
		KUNIT_EXPECT_EQ(test, id.number, 3);
		KUNIT_EXPECT_EQ(test, id.dir, 0x600);
		KUNIT_EXPECT_FALSE(test, id.moved);
	}
	src.orig_number = 1;
	/* only one half set: the entry's own pair */
	src.orig_dir = 0;
	rb_record(val, &rb_layouts[2], false, &src);
	KUNIT_ASSERT_EQ(test, refs_ns_row_entry(&row, 0x600, &e), 0);
	refs_entry_id(&e, &id);
	KUNIT_EXPECT_EQ(test, id.number, 3);
	KUNIT_EXPECT_EQ(test, id.dir, 0x600);
	KUNIT_EXPECT_FALSE(test, id.moved);
	/* a directory (reference row): its own ID */
	{
		u8 rval[72];

		memset(rval, 0, sizeof(rval));
		rb_put16(key + 2, 2);
		rb_put64(rval + 0x08, 0x701);
		row.val = rval;
		row.val_len = sizeof(rval);
		KUNIT_ASSERT_EQ(test, refs_ns_row_entry(&row, 0x600, &e), 0);
		refs_entry_id(&e, &id);
		KUNIT_EXPECT_EQ(test, id.number, 0);
		KUNIT_EXPECT_EQ(test, id.dir, 0x701);
		KUNIT_EXPECT_FALSE(test, id.moved);
	}
}

/* Lookup with the case rules (FR-031, FR-033) */
static void ns_lookup(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct refs_bparams bp = ns_layout(i);
		u8 nb[2 * REFS_NS_NAME_MAX], buf[16];
		struct refs_entry e;
		struct nsvol v;

		KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_OK), 0);
		/* exact and other case: the stored case comes back */
		KUNIT_ASSERT_EQ(test, look(&v, REFS_NS_ROOT, "Readme.txt", &e, nb), 0);
		KUNIT_EXPECT_EQ(test, e.file_number, 2);
		KUNIT_EXPECT_EQ(test, e.rec_err, 0);
		KUNIT_ASSERT_EQ(test, look(&v, REFS_NS_ROOT, "README.TXT", &e, nb), 0);
		KUNIT_EXPECT_EQ(test, e.file_number, 2);
		KUNIT_EXPECT_EQ(test, e.name_len, 10);
		KUNIT_EXPECT_EQ(test, refs_le16(e.name + 2), 'e');
		KUNIT_ASSERT_EQ(test, look(&v, REFS_NS_ROOT, "docs", &e, nb), 0);
		KUNIT_EXPECT_TRUE(test, e.is_dir);
		KUNIT_EXPECT_EQ(test, e.dir_id, 0x701);
		KUNIT_EXPECT_EQ(test, e.rec_err, 0);
		KUNIT_EXPECT_TRUE(test, e.rec.is_dir);
		KUNIT_ASSERT_EQ(test, look(&v, 0x701, "A.TXT", &e, nb), 0);
		KUNIT_EXPECT_EQ(test, e.rec.attributes, REFS_ATTR_NORMAL);
		/* non-ASCII through the upcase table: CAFE with E acute */
		u16s(buf, "CAFx.TXT");
		rb_put16(buf + 6, 0xC9);
		KUNIT_EXPECT_EQ(test, refs_ns_lookup(v.ns, REFS_NS_ROOT, buf, 8, &e,
						     NULL), 0);
		KUNIT_EXPECT_EQ(test, e.file_number, 3);
		KUNIT_EXPECT_NULL(test, e.name);
		u16s(buf, "xmega");
		rb_put16(buf, 0x3C9);			/* small omega */
		KUNIT_EXPECT_EQ(test, refs_ns_lookup(v.ns, 0x701, buf, 5, &e, NULL),
				0);
		/* absent names, prefixes, the empty name */
		KUNIT_EXPECT_EQ(test, look(&v, REFS_NS_ROOT, "Readme", &e, nb),
				-ENOENT);
		KUNIT_EXPECT_EQ(test, look(&v, REFS_NS_ROOT, "Readme.txtx", &e, nb),
				-ENOENT);
		KUNIT_EXPECT_EQ(test, look(&v, 0x702, "f100", &e, nb), -ENOENT);
		KUNIT_EXPECT_EQ(test, look(&v, 0x702, "F099", &e, nb), 0);
		KUNIT_EXPECT_EQ(test, look(&v, REFS_NS_ROOT, "", &e, nb), -ENOENT);
		/* case-sensitive on 3.14 (F-NS-024): exact names only */
		if (bp.minor >= 14) {
			KUNIT_ASSERT_EQ(test, look(&v, 0x703, "README.TXT", &e, nb),
					0);
			KUNIT_EXPECT_EQ(test, e.file_number, 2);
			KUNIT_ASSERT_EQ(test, look(&v, 0x703, "ReadMe.txt", &e, nb),
					0);
			KUNIT_EXPECT_EQ(test, e.file_number, 3);
			KUNIT_ASSERT_EQ(test, look(&v, 0x703, "readme.txt", &e, nb),
					0);
			KUNIT_EXPECT_EQ(test, e.file_number, 4);
			KUNIT_EXPECT_EQ(test, look(&v, 0x703, "readMe.TXT", &e, nb),
					-ENOENT);
			KUNIT_EXPECT_EQ(test, look(&v, 0x703, "SOLO.TXT", &e, nb),
					-ENOENT);
		} else {
			KUNIT_ASSERT_EQ(test, look(&v, 0x703, "README-2.TXT", &e,
						   nb), 0);
			KUNIT_EXPECT_EQ(test, e.file_number, 3);
			KUNIT_ASSERT_EQ(test, look(&v, 0x703, "SOLO.TXT", &e, nb),
					0);
			KUNIT_EXPECT_EQ(test, e.file_number, 5);
		}
		KUNIT_ASSERT_EQ(test, look(&v, 0x703, "Solo.txt", &e, nb), 0);
		KUNIT_EXPECT_EQ(test, e.file_number, 5);
		/* not a directory */
		KUNIT_EXPECT_EQ(test, look(&v, 0x500, "x", &e, nb), -ENOTDIR);
		nsvol_close(&v);
	}
}

/* Directory keys from a type and an ASCII or 16-bit name */
static u16 dkey(u8 *k, u16 type, const u16 *name)
{
	u16 n = 0;

	rb_put16(k, type);
	rb_put16(k + 2, 1);
	while (name[n]) {
		rb_put16(k + 4 + 2 * n, name[n]);
		n++;
	}
	return 4 + 2 * n;
}

/* Every list entry sorts before the next, by @cmp */
static void expect_ascending(struct kunit *test, const u16 *map,
			     refs_key_cmp cmp, const u16 (*names)[4], int n,
			     int want)
{
	u8 a[16], b[16];
	int i, c;

	for (i = 1; i < n; i++) {
		u16 al = dkey(a, 0x30, names[i - 1]), bl = dkey(b, 0x30, names[i]);

		KUNIT_ASSERT_EQ(test, cmp(map, a, al, b, bl, &c), 0);
		KUNIT_EXPECT_EQ_MSG(test, c < 0 ? -1 : c > 0, want,
				    "names %d and %d", i - 1, i);
		KUNIT_ASSERT_EQ(test, cmp(map, b, bl, a, al, &c), 0);
		KUNIT_EXPECT_EQ(test, c < 0 ? -1 : c > 0, -want);
	}
}

/* The directory key order (F-NS-025 to F-NS-028, F-NS-034, F-NS-035) */
static void ns_key_order(struct kunit *test)
{
	/* F-NS-034, with the test upcase table (no FF41 mapping) */
	static const u16 ci[][4] = {
		{ 'a' }, { 'a', '_' }, { 'c', 's' }, { 'h', '1' },
		{ 'h', '1', '-' }, { 'q', 0xD83D, 0xDE00 }, { 'q', 0xE000 },
		{ 'x' }, { 'x', '0' }, { 'x', '0', '0' }, { 'z' }, { '[' },
		{ '_' }, { 0xE4 }, { 0xFF }, { 0x100 }, { 0xD83D, 0xDE00 },
		{ 0xE000 }, { 0xFF41 } };
	/* F-NS-035: names equal after upcasing by their raw units */
	static const u16 cs[][4] = {
		{ 'A' }, { 'a' }, { 'A', 'B' }, { 'A', 'b' }, { 'a', 'B' },
		{ 'a', 'b' }, { 'a', '_' }, { 0xC4 }, { 0xE4 }, { 0xFF21 },
		{ 0xFF41 } };
	static const u16 none[1], one[2] = { 'x' };
	static const u16 last[] = { 0xFFFF, 0xFFFF, 0 };
	static const u8 sep[] = { 0x31, 0, 0, 0, 0xff, 0xff };
	u16 *map = kunit_kzalloc(test, 2 * REFS_UPCASE_ENTRIES, GFP_KERNEL);
	u8 a[32], b[32];
	u16 al, bl;
	int c;

	KUNIT_ASSERT_NOT_NULL(test, map);
	rb_upcase_map(map);
	expect_ascending(test, map, refs_ns_key_cmp, ci, ARRAY_SIZE(ci), -1);
	expect_ascending(test, map, refs_ns_key_cmp_nocase, ci, ARRAY_SIZE(ci),
			 -1);
	expect_ascending(test, map, refs_ns_key_cmp, cs, ARRAY_SIZE(cs), -1);
	/* ignoring case, A and a are one name; the sub-type takes no part */
	al = dkey(a, 0x30, cs[0]);
	bl = dkey(b, 0x30, cs[1]);
	rb_put16(b + 2, 2);
	KUNIT_ASSERT_EQ(test, refs_ns_key_cmp_nocase(map, a, al, b, bl, &c), 0);
	KUNIT_EXPECT_EQ(test, c, 0);
	KUNIT_ASSERT_EQ(test, refs_ns_key_cmp(map, a, al, a, al, &c), 0);
	KUNIT_EXPECT_EQ(test, c, 0);

	/* key types first: 0x10 < 0x20 < 0x30 < 0x40 (F-NS-025) */
	memset(a, 0, sizeof(a));
	memset(b, 0, sizeof(b));
	rb_put16(a, 0x10);
	al = dkey(b, 0x30, none);
	KUNIT_ASSERT_EQ(test, refs_ns_key_cmp(map, a, 4, b, al, &c), 0);
	KUNIT_EXPECT_LT(test, c, 0);
	rb_put16(a, 0x20);
	rb_put64(a + 8, ~0ULL);
	KUNIT_ASSERT_EQ(test, refs_ns_key_cmp(map, a, 24, b, al, &c), 0);
	KUNIT_EXPECT_LT(test, c, 0);
	rb_put16(a, 0x40);
	rb_put64(a + 8, 0);
	KUNIT_ASSERT_EQ(test, refs_ns_key_cmp(map, a, 24, b, al, &c), 0);
	KUNIT_EXPECT_GT(test, c, 0);
	/* 0x20 and 0x40 by file number only (F-NS-026) */
	memset(b, 0, 24);
	rb_put16(b, 0x40);
	rb_put64(b + 8, 1);
	rb_put64(a + 16, 0x900);
	KUNIT_ASSERT_EQ(test, refs_ns_key_cmp(map, a, 24, b, 24, &c), 0);
	KUNIT_EXPECT_LT(test, c, 0);
	/* malformed keys and unknown key types */
	KUNIT_EXPECT_EQ(test, refs_ns_key_cmp(map, a, 12, b, 24, &c),
			-REFS_EFSCORRUPTED);
	al = dkey(a, 0x30, one);
	KUNIT_EXPECT_EQ(test, refs_ns_key_cmp(map, a, al - 1, a, al, &c),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_ns_key_cmp(map, a, 2, a, al, &c),
			-REFS_EFSCORRUPTED);
	/* an unknown type orders by its number; two of one type cannot */
	rb_put16(a, 0x50);
	KUNIT_ASSERT_EQ(test, refs_ns_key_cmp(map, a, al, b, 24, &c), 0);
	KUNIT_EXPECT_GT(test, c, 0);
	KUNIT_EXPECT_EQ(test, refs_ns_key_cmp(map, a, al, a, al, &c),
			-EOPNOTSUPP);
	/* a Windows separator after the last name of a leaf (F-BTREE-061) */
	bl = dkey(b, 0x30, last);
	KUNIT_ASSERT_EQ(test, refs_ns_key_cmp(map, b, bl, sep, sizeof(sep), &c),
			0);
	KUNIT_EXPECT_LT(test, c, 0);
	memset(b, 0, 24);
	rb_put16(b, 0x40);
	KUNIT_ASSERT_EQ(test, refs_ns_key_cmp(map, sep, sizeof(sep), b, 24, &c),
			0);
	KUNIT_EXPECT_LT(test, c, 0);
}

/* A 1.x file-ID key (F-V1X-043) */
static void idkey_v1x(u8 *k, u64 dir, u64 number)
{
	memset(k, 0, 24);
	rb_put16(k, 0x20);
	rb_put16(k + 2, 0x8000);
	rb_put64(k + 8, dir);
	rb_put64(k + 16, number);
}

/* The comparator of a volume (spec 057 FR-015), 1.x by F-V1X-043 */
static void ns_key_order_v1x(struct kunit *test)
{
	static const u16 names[][4] = {
		{ 'a' }, { 'a', '_' }, { 'c', 's' }, { 'h', '1' }, { 'x' },
		{ 'x', '0' }, { '[' }, { '_' }, { 0xE4 }, { 0xFF41 } };
	static const u16 ties[][4] = {
		{ 'A' }, { 'a' }, { 'A', 'B' }, { 'A', 'b' }, { 'a', 'B' },
		{ 'a', 'b' } };
	/* (directory, number) ascending as u32 words, low word first */
	static const u64 ids[][2] = {
		{ 0x100000001ULL, 5 },	/* word 1 is below 0x701 */
		{ 0x701, 1 }, { 0x701, 0x100000001ULL }, { 0x701, 2 },
		{ 0x701, 0x10000 }, { 0x701, 0xffffffffULL }, { 0x702, 1 } };
	static const u8 keys[] = { REFS_WVER_11, REFS_WVER_12 };
	static const u8 v3[] = { 1, 2, 3, 4, 7, 14 };
	u16 *map = kunit_kzalloc(test, 2 * REFS_UPCASE_ENTRIES, GFP_KERNEL);
	u8 a[32], b[32];
	u16 al, bl;
	u32 i, j;
	int c;

	KUNIT_ASSERT_NOT_NULL(test, map);
	rb_upcase_map(map);
	for (i = 0; i < ARRAY_SIZE(v3); i++) {
		KUNIT_EXPECT_PTR_EQ(test, refs_ns_cmp_of(v3[i], false),
				    &refs_ns_key_cmp);
		KUNIT_EXPECT_PTR_EQ(test, refs_ns_cmp_of(v3[i], true),
				    &refs_ns_key_cmp_nocase);
	}
	for (i = 0; i < ARRAY_SIZE(keys); i++) {
		refs_key_cmp ex = refs_ns_cmp_of(keys[i], false);
		refs_key_cmp nc = refs_ns_cmp_of(keys[i], true);

		KUNIT_ASSERT_TRUE(test, ex && nc && ex != nc);
		expect_ascending(test, map, ex, names, ARRAY_SIZE(names), -1);
		expect_ascending(test, map, nc, names, ARRAY_SIZE(names), -1);
		expect_ascending(test, map, ex, ties, ARRAY_SIZE(ties), -1);
		/* one name when case does not count; the sub-type never does */
		al = dkey(a, 0x30, ties[0]);
		bl = dkey(b, 0x30, ties[1]);
		rb_put16(b + 2, 2);
		KUNIT_ASSERT_EQ(test, nc(map, a, al, b, bl, &c), 0);
		KUNIT_EXPECT_EQ(test, c, 0);
		KUNIT_ASSERT_EQ(test, ex(map, a, al, b, bl, &c), 0);
		KUNIT_EXPECT_LT(test, c, 0);
		/* file-ID rows: before every name, by words, not by number */
		idkey_v1x(a, ~0ULL, ~0ULL);
		KUNIT_ASSERT_EQ(test, ex(map, a, 24, b, bl, &c), 0);
		KUNIT_EXPECT_LT(test, c, 0);
		for (j = 1; j < ARRAY_SIZE(ids); j++) {
			idkey_v1x(a, ids[j - 1][0], ids[j - 1][1]);
			idkey_v1x(b, ids[j][0], ids[j][1]);
			KUNIT_ASSERT_EQ(test, ex(map, a, 24, b, 24, &c), 0);
			KUNIT_EXPECT_EQ_MSG(test, c < 0, true, "id %u", j);
			KUNIT_ASSERT_EQ(test, nc(map, b, 24, a, 24, &c), 0);
			KUNIT_EXPECT_EQ_MSG(test, c > 0, true, "id %u", j);
		}
	}
}

/* Order faults and case duplicates without the flag are refused */
static void ns_order_faults(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct refs_bparams bp = ns_layout(i);
		u8 nb[2 * REFS_NS_NAME_MAX];
		struct refs_entry e;
		struct got g = {};
		struct nsvol v;

		KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_BAD_ORDER), 0);
		KUNIT_EXPECT_EQ(test, refs_ns_list(v.ns, RB_NS_FAULT_DIR, 0,
						   check_entry, &g),
				-REFS_EFSCORRUPTED);
		KUNIT_EXPECT_EQ(test, look(&v, RB_NS_FAULT_DIR, "B.TXT", &e, nb),
				-REFS_EFSCORRUPTED);
		KUNIT_EXPECT_EQ(test, look(&v, REFS_NS_ROOT, "Docs", &e, nb), 0);
		nsvol_close(&v);

		/*
		 * Names equal without case in a directory without the flag
		 * are not damage (F-V1X-057): each is found by its exact name,
		 * a name that is none of them is not guessed, and the other
		 * names are found as ever
		 */
		KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_CASE_DUP), 0);
		KUNIT_EXPECT_EQ(test, look(&v, 0x703, "SOLO.TXT", &e, nb), 0);
		KUNIT_EXPECT_EQ(test, e.file_number, 5);
		KUNIT_EXPECT_EQ(test, look(&v, 0x703, "Solo.txt", &e, nb), 0);
		KUNIT_EXPECT_EQ(test, look(&v, 0x703, "README.TXT", &e, nb), 0);
		KUNIT_EXPECT_EQ(test, e.file_number, 2);
		KUNIT_EXPECT_EQ(test, look(&v, 0x703, "ReadMe.txt", &e, nb), 0);
		KUNIT_EXPECT_EQ(test, e.file_number, 3);
		KUNIT_EXPECT_EQ(test, look(&v, 0x703, "readme.txt", &e, nb), 0);
		KUNIT_EXPECT_EQ(test, e.file_number, 4);
		KUNIT_EXPECT_EQ(test, look(&v, 0x703, "README.txt", &e, nb),
				-ENOENT);
		KUNIT_EXPECT_EQ(test, look(&v, 0x703, "README.TXU", &e, nb),
				-ENOENT);
		/* the exact key order still holds: a full read lists them */
		KUNIT_EXPECT_EQ(test, refs_ns_lookup_scan(v.ns, 0x703, nb,
							  u16s(nb, "Solo.txt"),
							  &e, NULL), 0);
		KUNIT_EXPECT_EQ(test, e.file_number, 5);
		nsvol_close(&v);
	}
}

/*
 * A separator that equals the next name without case (F-BTREE-061): every
 * name is found in every case, as by reading all rows, and a name that
 * does not exist is just absent
 */
static void ns_lookup_sep_case(struct kunit *test)
{
	unsigned int i, j, k;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct refs_bparams bp = ns_layout(i);
		u8 nb[2 * REFS_NS_NAME_MAX], nm[8];
		struct refs_entry e, s;
		struct nsvol v;
		u16 len;
		int ret;

		KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_SEP_CASE), 0);
		for (j = 0; j < RB_NS_MANY; j++) {
			char name[8] = { 'f', '0' + j / 100, '0' + j / 10 % 10,
					 '0' + j % 10, 0, 0 };

			for (k = 0; k < 2; k++) {
				name[0] = k ? 'F' : 'f';
				KUNIT_EXPECT_EQ_MSG(test, look(&v, 0x702, name,
							       &e, nb), 0,
						    "%s", name);
				KUNIT_EXPECT_EQ(test, e.file_number, 2 + j);
				len = u16s(nm, name);
				ret = refs_ns_lookup_scan(v.ns, 0x702, nm, len,
							  &s, NULL);
				KUNIT_EXPECT_EQ(test, ret, 0);
				KUNIT_EXPECT_EQ(test, s.file_number, 2 + j);
			}
			name[4] = 'X';
			KUNIT_EXPECT_EQ_MSG(test, look(&v, 0x702, name, &e, nb),
					    -ENOENT, "%s", name);
		}
		KUNIT_EXPECT_EQ(test, look(&v, 0x702, "F100", &e, nb), -ENOENT);
		KUNIT_EXPECT_EQ(test, look(&v, 0x702, "E", &e, nb), -ENOENT);
		nsvol_close(&v);
	}
}

static int resolve(struct nsvol *v, const char *path, struct refs_entry *e);

/*
 * The record behind an entry, copied with the ID of the table holding it
 * (spec 005 T005, F-REC-008): a file, a directory, the root, a hard link
 */
static void ns_record_copy(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct refs_bparams bp = ns_layout(i);
		u8 nb[2 * REFS_NS_NAME_MAX];
		struct refs_recval rv;
		struct refs_record r;
		struct refs_entry e;
		struct nsvol v;

		KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_OK), 0);
		/* a file: its 0x30 row in the root */
		KUNIT_ASSERT_EQ(test, look(&v, REFS_NS_ROOT, "README.TXT", &e, nb), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_record(v.ns, &e, &rv), 0);
		KUNIT_EXPECT_EQ(test, rv.holder, REFS_NS_ROOT);
		KUNIT_EXPECT_FALSE(test, rv.rec.is_dir);
		KUNIT_EXPECT_EQ(test, rv.rec.file_number, 2);
		KUNIT_EXPECT_EQ(test, rv.rec.schema, rb_rec_schema(&bp, false));
		KUNIT_EXPECT_EQ(test, refs_record_parse(rv.val, rv.len,
							REFS_REC_FILE, &r), 0);
		refs_recval_free(&rv);
		/* a directory: its own 0x10 row, held by itself (Q-008) */
		KUNIT_ASSERT_EQ(test, look(&v, REFS_NS_ROOT, "docs", &e, nb), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_record(v.ns, &e, &rv), 0);
		KUNIT_EXPECT_EQ(test, rv.holder, 0x701);
		KUNIT_EXPECT_TRUE(test, rv.rec.is_dir);
		KUNIT_EXPECT_EQ(test, rv.rec.schema, rb_rec_schema(&bp, true));
		refs_recval_free(&rv);
		/* the root directory */
		KUNIT_ASSERT_EQ(test, resolve(&v, "/", &e), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_record(v.ns, &e, &rv), 0);
		KUNIT_EXPECT_EQ(test, rv.holder, REFS_NS_ROOT);
		refs_recval_free(&rv);
		/* a hard link: the 0x40 row of the directory holding it */
		if (bp.minor >= 7) {
			KUNIT_ASSERT_EQ(test, look(&v, REFS_NS_ROOT, "hl-c.bin", &e,
						   nb), 0);
			KUNIT_ASSERT_EQ(test, refs_ns_record(v.ns, &e, &rv), 0);
			KUNIT_EXPECT_EQ(test, rv.holder, RB_NS_LINK_DIR);
			KUNIT_EXPECT_EQ(test, rv.rec.file_number, RB_NS_LINK_FNO);
			refs_recval_free(&rv);
		}
		/* a file entry without its stored name cannot be found again */
		KUNIT_ASSERT_EQ(test, look(&v, REFS_NS_ROOT, "Readme.txt", &e,
					   NULL), 0);
		KUNIT_EXPECT_EQ(test, refs_ns_record(v.ns, &e, &rv), -EINVAL);
		KUNIT_EXPECT_NULL(test, rv.val);
		nsvol_close(&v);

		/* a damaged record is not copied */
		KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_BAD_REC), 0);
		KUNIT_ASSERT_EQ(test, look(&v, RB_NS_FAULT_DIR, "A.TXT", &e, nb), 0);
		KUNIT_EXPECT_LT(test, refs_ns_record(v.ns, &e, &rv), 0);
		KUNIT_EXPECT_NULL(test, rv.val);
		nsvol_close(&v);
	}
}

/* Hard links (FR-040, F-NS-005, F-NS-019) */
static void ns_hard_links(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct refs_bparams bp = ns_layout(i);
		static const char *const names[3][2] = {
			{ "hl-a.bin", NULL }, { "hl-b.bin", NULL },
			{ "hl-c.bin", NULL } };
		static const u64 dirs[3] = { 0x701, 0x701, REFS_NS_ROOT };
		struct refs_record r;
		struct refs_entry e;
		struct nsvol v;
		unsigned int j;

		KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_OK), 0);
		for (j = 0; j < 3; j++) {
			int ret = look(&v, dirs[j], names[j][0], &e, NULL);

			if (bp.minor < 7) {	/* 3.4: no hard links (VD-23) */
				KUNIT_EXPECT_EQ(test, ret, -ENOENT);
				continue;
			}
			KUNIT_ASSERT_EQ(test, ret, 0);
			KUNIT_EXPECT_EQ(test, e.rec_err, 0);
			KUNIT_EXPECT_EQ(test, e.file_number, RB_NS_LINK_FNO);
			KUNIT_EXPECT_EQ(test, e.dir_id, RB_NS_LINK_DIR);
			KUNIT_EXPECT_EQ(test, e.rec.link_count, 3);
		}
		if (bp.minor >= 7)
			KUNIT_EXPECT_EQ(test, refs_ns_link_record(v.ns, 99,
								  RB_NS_LINK_DIR, &r),
					-REFS_EFSCORRUPTED);
		nsvol_close(&v);
	}
}

static void ns_hard_link_faults(struct kunit *test)
{
	struct refs_bparams b314 = ns_layout(2), b34 = ns_layout(0);
	struct refs_entry e;
	struct nsvol v;

	/* the 0x40 row is missing: the name fails, its directory lists on */
	KUNIT_ASSERT_EQ(test, nsvol_open(&v, &b314, RB_NS_NO_LINKROW), 0);
	KUNIT_ASSERT_EQ(test, look(&v, REFS_NS_ROOT, "hl-c.bin", &e, NULL), 0);
	KUNIT_EXPECT_EQ(test, e.rec_err, -REFS_EFSCORRUPTED);
	nsvol_close(&v);
	/* a hard-link reference on 3.4 is refused */
	KUNIT_ASSERT_EQ(test, nsvol_open(&v, &b34, RB_NS_LINK_ON_34), 0);
	KUNIT_ASSERT_EQ(test, look(&v, REFS_NS_ROOT, "hl-c.bin", &e, NULL), 0);
	KUNIT_EXPECT_EQ(test, e.rec_err, -EOPNOTSUPP);
	nsvol_close(&v);
}

/* The identity of @name in @dir (refs_entry_id()); its record must read */
static void ident(struct kunit *test, struct nsvol *v, u64 dir,
		  const char *name, struct refs_file_id *id,
		  struct refs_entry *e)
{
	KUNIT_ASSERT_EQ(test, look(v, dir, name, e, NULL), 0);
	KUNIT_EXPECT_EQ(test, e->rec_err, 0);
	refs_entry_id(e, id);
}

static bool same_id(const struct refs_file_id *a, const struct refs_file_id *b)
{
	return a->dir == b->dir && a->number == b->number &&
	       a->moved == b->moved;
}

/*
 * A file moved on 3.4 (F-REC-023, F-NS-042, review finding 21): its
 * identity is its original file ID, in the key space of moved files, so it
 * never meets the unmoved file that holds the same +0x58 in its directory
 * (a.txt) or the same pair in its first directory (Many/f000, f001).
 * Unmoved files keep (holding directory, +0x58), and a record with only
 * one of +0x60 and +0x68 set is not moved. Every 3.x layout: a reader takes the original
 * ID whatever the version.
 */
static void ns_moved_files(struct kunit *test)
{
	struct rb_nsent *all = kunit_kzalloc(test, RB_NS_MAX * sizeof(*all),
					     GFP_KERNEL);
	static const int faults[] = { RB_NS_MOVED, RB_NS_MOVED_2019,
				      RB_NS_MOVED_BACK, RB_NS_ORIG_HALF,
				      RB_NS_ORIG_DIR_ONLY };
	unsigned int i, f;

	KUNIT_ASSERT_NOT_NULL(test, all);
	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct refs_bparams bp = ns_layout(i);

		for (f = 0; f < ARRAY_SIZE(faults); f++) {
			struct refs_file_id m, a, f0, f1, want;
			struct got g = { .all = all, .dir = 0x701 };
			struct refs_entry e;
			struct nsvol v;

			g.nall = rb_ns_entries(all, &bp, faults[f]);
			KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, faults[f]), 0);
			/* the listing: every name once, records as built */
			KUNIT_EXPECT_EQ(test, refs_ns_list(v.ns, 0x701, REFS_NS_INFO,
							   check_entry, &g), 0);
			KUNIT_EXPECT_EQ(test, g.n, expected(&g));
			KUNIT_EXPECT_EQ(test, g.bad, 0);
			KUNIT_EXPECT_EQ(test, g.rec_errs, 0);

			ident(test, &v, 0x701, "moved.bin", &m, &e);
			/* the location is unchanged: holder and +0x58 */
			KUNIT_EXPECT_EQ(test, e.dir_id, 0x701);
			KUNIT_EXPECT_EQ(test, e.file_number,
					faults[f] == RB_NS_MOVED ||
					faults[f] == RB_NS_MOVED_BACK ? 2 :
					RB_NS_MOVED_ROW);
			ident(test, &v, 0x701, "a.txt", &a, &e);
			ident(test, &v, 0x702, "f000", &f0, &e);
			ident(test, &v, 0x702, "f001", &f1, &e);
			/* unmoved files: as before */
			want = (struct refs_file_id){ 0x701, 2, false };
			KUNIT_EXPECT_TRUE(test, same_id(&a, &want));
			want = (struct refs_file_id){ 0x702, 2, false };
			KUNIT_EXPECT_TRUE(test, same_id(&f0, &want));
			want = (struct refs_file_id){ 0x702, 3, false };
			KUNIT_EXPECT_TRUE(test, same_id(&f1, &want));
			switch (faults[f]) {
			case RB_NS_MOVED:
				want = (struct refs_file_id){ 0x702, 2, true };
				break;
			case RB_NS_MOVED_2019:
				want = (struct refs_file_id){ 0x702, 3, true };
				break;
			case RB_NS_MOVED_BACK:
				want = (struct refs_file_id){ 0x701, 2, true };
				break;
			default:	/* +0x60 or +0x68 0: not moved */
				want = (struct refs_file_id){ 0x701,
							      RB_NS_MOVED_ROW,
							      false };
			}
			KUNIT_EXPECT_TRUE(test, same_id(&m, &want));
			KUNIT_EXPECT_FALSE(test, same_id(&m, &a));
			KUNIT_EXPECT_FALSE(test, same_id(&m, &f0));
			KUNIT_EXPECT_FALSE(test, same_id(&m, &f1));
			nsvol_close(&v);
		}
	}
}

/* The file entries of one directory, for ns_find_id() */
struct fid_list {
	struct refs_file_id id[RB_NS_MAX];
	u8 name[RB_NS_MAX][2 * 64];
	u16 len[RB_NS_MAX];
	u32 n;
	u64 dir_id;	/* a subdirectory seen, for the directory case */
};

static int fid_one(void *ctx, const struct refs_entry *e)
{
	struct fid_list *l = ctx;

	if (e->is_dir) {
		l->dir_id = e->dir_id;
		return 0;
	}
	if (e->rec_err || l->n >= RB_NS_MAX || e->name_len > 64)
		return 0;
	refs_entry_id(e, &l->id[l->n]);
	memcpy(l->name[l->n], e->name, 2 * e->name_len);
	l->len[l->n++] = e->name_len;
	return 0;
}

/* Does another name of the listing have the identity of name @j? */
static bool fid_shared(const struct fid_list *l, u32 j)
{
	u32 k;

	for (k = 0; k < l->n; k++)
		if (k != j && same_id(&l->id[k], &l->id[j]))
			return true;
	return false;
}

/*
 * Spec 042 FR-020 (the fifth stale view): a file found again by its
 * identity, as a virtual inode of the stream folder does after a commit.
 * Every file of every builder directory, with no hint, its own name and
 * another file's name as the hint (as after a rename that gave the old
 * name to another file); an identity no name has, and a directory's, give
 * -ENOENT; a moved file on 3.4 (F-REC-023) is found by its moved identity
 * even with the name of the unmoved file that holds its +0x58 as the
 * hint; a hard-linked file (3.7, 3.14) by its references.
 */
static void ns_find_id(struct kunit *test)
{
	struct fid_list *l = kunit_kzalloc(test, sizeof(*l), GFP_KERNEL);
	u8 *nb = kunit_kzalloc(test, 2 * REFS_NS_NAME_MAX, GFP_KERNEL);
	unsigned int i, d, j;

	KUNIT_ASSERT_NOT_NULL(test, l);
	KUNIT_ASSERT_NOT_NULL(test, nb);
	for (i = 0; i < RB_NLAYOUTS; i++) {
		struct refs_bparams bp = ns_layout(i);
		struct refs_file_id none;
		struct refs_entry e;
		struct nsvol v;

		KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_OK), 0);
		for (d = 0; d < RB_NS_NDIRS; d++) {
			memset(l, 0, sizeof(*l));
			KUNIT_ASSERT_EQ(test, refs_ns_list(v.ns, rb_ns_dirs[d],
							   REFS_NS_INFO, fid_one,
							   l), 0);
			for (j = 0; j < l->n; j++) {
				struct refs_file_id got;
				u32 o = (j + 1) % l->n;

				KUNIT_ASSERT_EQ(test,
						refs_ns_find_id(v.ns, rb_ns_dirs[d],
								&l->id[j], NULL, 0,
								&e, nb), 0);
				refs_entry_id(&e, &got);
				KUNIT_EXPECT_TRUE(test, same_id(&got, &l->id[j]));
				KUNIT_EXPECT_EQ(test, e.rec_err, 0);
				/* a linked file's other name in it is as good */
				if (!fid_shared(l, j)) {
					KUNIT_EXPECT_EQ(test, e.name_len, l->len[j]);
					KUNIT_EXPECT_EQ(test,
							memcmp(e.name, l->name[j],
							       2 * l->len[j]), 0);
				}
				/* the name of another file as the hint */
				KUNIT_ASSERT_EQ(test,
						refs_ns_find_id(v.ns, rb_ns_dirs[d],
								&l->id[j],
								l->name[o],
								l->len[o], &e,
								nb), 0);
				refs_entry_id(&e, &got);
				KUNIT_EXPECT_TRUE(test, same_id(&got, &l->id[j]));
				/* its own name */
				KUNIT_ASSERT_EQ(test,
						refs_ns_find_id(v.ns, rb_ns_dirs[d],
								&l->id[j],
								l->name[j],
								l->len[j], &e,
								nb), 0);
				refs_entry_id(&e, &got);
				KUNIT_EXPECT_TRUE(test, same_id(&got, &l->id[j]));
				KUNIT_EXPECT_EQ(test, e.name_len, l->len[j]);
			}
			/* no name has it; a directory is not a file */
			none = (struct refs_file_id){ rb_ns_dirs[d], 0x5000, false };
			KUNIT_EXPECT_EQ(test, refs_ns_find_id(v.ns, rb_ns_dirs[d],
							      &none, NULL, 0, &e,
							      nb), -ENOENT);
			if (l->dir_id) {
				none = (struct refs_file_id){ l->dir_id, 0, false };
				KUNIT_EXPECT_EQ(test,
						refs_ns_find_id(v.ns, rb_ns_dirs[d],
								&none, NULL, 0,
								&e, nb),
						-ENOENT);
			}
		}
		/* a hard-linked file: by its references (F-NS-019) */
		if (bp.minor >= 7) {
			struct refs_file_id hl = { RB_NS_LINK_DIR, RB_NS_LINK_FNO,
						   false };
			u8 h[2 * 64];

			KUNIT_ASSERT_EQ(test,
					refs_ns_find_id(v.ns, 0x701, &hl, h,
							u16s(h, "a.txt"), &e, nb),
					0);
			KUNIT_EXPECT_EQ(test, e.rec_err, 0);
			KUNIT_EXPECT_EQ(test, e.rec.link_count, 3);
		}
		nsvol_close(&v);
		/* 3.4 and later: the moved file, hinted with a.txt */
		if (bp.minor >= 4) {
			struct refs_file_id mv = { 0x702, 2, true }, got;
			u8 h[2 * 64];

			KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_MOVED), 0);
			KUNIT_ASSERT_EQ(test,
					refs_ns_find_id(v.ns, 0x701, &mv, h,
							u16s(h, "a.txt"), &e, nb),
					0);
			refs_entry_id(&e, &got);
			KUNIT_EXPECT_TRUE(test, same_id(&got, &mv));
			KUNIT_EXPECT_EQ(test, e.name_len, 9);	/* moved.bin */
			nsvol_close(&v);
		}
	}
}

static int resolve(struct nsvol *v, const char *path, struct refs_entry *e)
{
	u8 *buf = refs_zalloc(2 * 9000);
	int ret = -ENOMEM;
	u16 n = 0;

	if (buf) {
		while (path[n])
			n++;
		u16s(buf, path);
		ret = refs_ns_resolve(v->ns, buf, n, e, NULL);
		refs_free(buf);
	}
	return ret;
}

/* Path resolution (FR-034) */
static void ns_resolve(struct kunit *test)
{
	struct refs_bparams bp = ns_layout(5);
	struct refs_entry e;
	struct nsvol v;
	char *many;
	int k;

	KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_OK), 0);
	KUNIT_ASSERT_EQ(test, resolve(&v, "/Docs/a.txt", &e), 0);
	KUNIT_EXPECT_EQ(test, e.file_number, 2);
	KUNIT_EXPECT_EQ(test, e.dir_id, 0x701);
	KUNIT_ASSERT_EQ(test, resolve(&v, "docs//./B.txt", &e), 0);
	KUNIT_EXPECT_EQ(test, e.file_number, 3);
	KUNIT_ASSERT_EQ(test, resolve(&v, "/Docs/../Readme.txt", &e), 0);
	KUNIT_EXPECT_EQ(test, e.dir_id, REFS_NS_ROOT);
	/* the root, also through "..", which never goes above it */
	KUNIT_ASSERT_EQ(test, resolve(&v, "", &e), 0);
	KUNIT_EXPECT_TRUE(test, e.is_dir);
	KUNIT_EXPECT_EQ(test, e.dir_id, REFS_NS_ROOT);
	KUNIT_EXPECT_EQ(test, e.rec_err, 0);
	KUNIT_ASSERT_EQ(test, resolve(&v, "/../../Many/..", &e), 0);
	KUNIT_EXPECT_EQ(test, e.dir_id, REFS_NS_ROOT);
	KUNIT_ASSERT_EQ(test, resolve(&v, "/Case/", &e), 0);
	KUNIT_EXPECT_EQ(test, e.dir_id, 0x703);
	KUNIT_EXPECT_EQ(test, e.rec_err, 0);
	KUNIT_EXPECT_EQ(test, resolve(&v, "/Readme.txt/x", &e), -ENOTDIR);
	KUNIT_EXPECT_EQ(test, resolve(&v, "/nope", &e), -ENOENT);
	KUNIT_EXPECT_EQ(test, resolve(&v, "/Docs/nope/x", &e), -ENOENT);
	/* more components than allowed */
	many = refs_zalloc(2 * (REFS_NS_MAX_COMPONENTS + 1) + 1);
	KUNIT_ASSERT_NOT_NULL(test, many);
	for (k = 0; k <= REFS_NS_MAX_COMPONENTS; k++) {
		many[2 * k] = '.';
		many[2 * k + 1] = '/';
	}
	KUNIT_EXPECT_EQ(test, resolve(&v, many, &e), -ENAMETOOLONG);
	refs_free(many);
	nsvol_close(&v);

	/* a reference back to the root is a cycle */
	KUNIT_ASSERT_EQ(test, nsvol_open(&v, &bp, RB_NS_CYCLE), 0);
	KUNIT_EXPECT_EQ(test, resolve(&v, "/Many/loop", &e), -ELOOP);
	KUNIT_EXPECT_EQ(test, resolve(&v, "/Many/f001", &e), 0);
	nsvol_close(&v);
}

static struct kunit_case refs_ns_test_cases[] = {
	KUNIT_CASE(ns_list_layouts),
	KUNIT_CASE(ns_list_without_info_and_stop),
	KUNIT_CASE(ns_stat_dir),
	KUNIT_CASE(ns_faults),
	KUNIT_CASE(ns_row_parser),
	KUNIT_CASE(ns_file_id),
	KUNIT_CASE(ns_lookup),
	KUNIT_CASE(ns_key_order),
	KUNIT_CASE(ns_key_order_v1x),
	KUNIT_CASE(ns_order_faults),
	KUNIT_CASE(ns_lookup_sep_case),
	KUNIT_CASE(ns_record_copy),
	KUNIT_CASE(ns_hard_links),
	KUNIT_CASE(ns_hard_link_faults),
	KUNIT_CASE(ns_moved_files),
	KUNIT_CASE(ns_find_id),
	KUNIT_CASE(ns_resolve),
	{}
};

static struct kunit_suite refs_ns_test_suite = {
	.name = "refs_ns",
	.test_cases = refs_ns_test_cases,
};

kunit_test_suite(refs_ns_test_suite);
