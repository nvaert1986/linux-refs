// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wobj_test.c - KUnit tests for the object table rows, the pair editor
 * and the root page fields (spec 033 parts C and E, T002 to T005, T013 to
 * T019, T022 to T024). The pure row cases need no volume; the others run on
 * the builder volumes (3.4, 3.7, 3.14 at 4 KiB and 64 KiB) through a write
 * transaction. IDs, counters and roots are invented.
 */
#include <kunit/test.h>

#include "../refs_le.h"
#include "../refs_ns.h"
#include "../refs_util.h"
#include "../refs_wgate.h"
#include "../refs_wobj.h"
#include "refs_wchk.h"
#include "refs_wfix.h"
#include "refs_wobj_fix.h"

#define NLAY	6
/* The LSN the tests give a new row (invented) */
#define T_LSN	0x1234ULL
/* the counter of a directory right after format, on every version (Q-094 (4)) */
#define FIRST_COUNTER	1ULL

static const u8 minors[] = { 4, 7, 14 };

static const struct refs_wobj_policy *pol_of(struct kunit *test, u8 minor)
{
	const struct refs_wobj_policy *p;

	KUNIT_ASSERT_EQ(test, refs_wobj_policy_get(minor, &p), 0);
	return p;
}

/* A page reference with @cpp clusters, from invented bytes */
static void mkref(struct kunit *test, struct refs_pageref *ref, u32 cpp, u64 lcn)
{
	u8 data[64];
	u64 lcns[REFS_REF_LCNS] = {};
	u32 i;

	memset(data, (u8)lcn, sizeof(data));
	for (i = 0; i < cpp; i++)
		lcns[i] = lcn + i;
	KUNIT_ASSERT_EQ(test, refs_pageref_build(ref, refs_wr_page_csum_type(),
						 lcns, cpp, data, sizeof(data)), 0);
}

static void row_parse(struct kunit *test, const u8 *key, const u8 *val, u32 len,
		      u32 cpp, struct refs_object *o)
{
	struct refs_row row = { .key = key, .key_len = 16, .val = val,
				.val_len = len };

	KUNIT_ASSERT_EQ(test, refs_obj_parse(&row, cpp, o), 0);
}

/* T013: a built row reads back, every byte outside the fields is zero */
static void wobj_build(struct kunit *test)
{
	unsigned int i, pl;

	for (i = 0; i < ARRAY_SIZE(minors); i++) {
		const struct refs_wobj_policy *p = pol_of(test, minors[i]);

		for (pl = 0; pl < 2; pl++) {
			struct refs_wobjrow r = { .id = 0x702, .lsn = T_LSN,
						  .has_payload = pl, .payload = 7 };
			struct refs_object o;
			u8 val[256], key[16];
			u32 len, j, off = p->payload_off;
			u64 lsn, payload = 0;
			bool has;

			mkref(test, &r.root, 4, 0x4000);
			KUNIT_ASSERT_EQ(test, refs_wobj_build(p, &r, val, sizeof(val),
							      &len), 0);
			KUNIT_EXPECT_EQ(test, len, refs_wobj_val_len(p, pl));
			KUNIT_EXPECT_EQ(test, len, pl ? p->val_len_payload :
							p->val_len_plain);
			refs_wobj_key(key, 0x702);
			row_parse(test, key, val, len, 4, &o);
			KUNIT_EXPECT_EQ(test, o.id, 0x702ULL);
			KUNIT_EXPECT_MEMEQ(test, o.root.lcn, r.root.lcn,
					   sizeof(o.root.lcn));
			KUNIT_EXPECT_EQ(test, o.root.digest, r.root.digest);
			KUNIT_ASSERT_EQ(test, refs_wobj_fields(val, len, &lsn, &has,
							       &payload), 0);
			KUNIT_EXPECT_EQ(test, lsn, T_LSN);
			KUNIT_EXPECT_EQ(test, has, !!pl);
			KUNIT_EXPECT_EQ(test, payload, pl ? 7ULL : 0ULL);
			KUNIT_EXPECT_EQ(test, refs_le32(val + REFS_OBJ_PAYLOAD_OFF), off);
			KUNIT_EXPECT_EQ(test, refs_le32(val + REFS_OBJ_PAYLOAD_LEN),
					pl ? 8U : 0U);
			/* the named fields: 0x00 to 0x0F, +0x10/+0x14, LSN, root */
			for (j = 0x18 + 8 + 0x30; j < len; j++) {
				if (pl && j >= off && j < off + 8)
					continue;
				KUNIT_EXPECT_EQ(test, val[j], 0);
			}
			KUNIT_EXPECT_EQ(test, refs_le32(val + 4), 0U);
			KUNIT_EXPECT_EQ(test, refs_le32(val + 0xC), 0x30U);
		}
	}
}

/* A buffer too small, and a bad reference, are refused */
static void wobj_build_errors(struct kunit *test)
{
	const struct refs_wobj_policy *p = pol_of(test, 7);
	struct refs_wobjrow r = { .id = 1, .has_payload = true };
	u8 val[256];
	u32 len;

	mkref(test, &r.root, 4, 0x4000);
	KUNIT_EXPECT_EQ(test, refs_wobj_build(p, &r, val, 247, &len), -E2BIG);
	r.root.csum_type = 0x55;
	KUNIT_EXPECT_EQ(test, refs_wobj_build(p, &r, val, sizeof(val), &len),
			-EINVAL);
}

/* T014: a patch changes only its own bytes; unknown bytes and length stay */
static void wobj_patch(struct kunit *test)
{
	unsigned int i, pl;

	for (i = 0; i < ARRAY_SIZE(minors); i++) {
		const struct refs_wobj_policy *p = pol_of(test, minors[i]);

		for (pl = 0; pl < 2; pl++) {
			struct refs_wobjrow r = { .id = 5, .lsn = 99,
						  .has_payload = pl, .payload = 3 };
			u8 val[256], old[256], key[16];
			struct refs_pageref nr;
			struct refs_object o;
			u32 len, j, off = p->payload_off;
			u32 rootoff = REFS_OBJ_POS_A + REFS_OBJ_ROOT_FROM_A;
			u64 x = 0x9E3779B97F4A7C15ULL;

			mkref(test, &r.root, 4, 0x4000);
			mkref(test, &nr, 4, 0x8000);
			KUNIT_ASSERT_EQ(test, refs_wobj_build(p, &r, val, sizeof(val),
							      &len), 0);
			/* unknown bytes: random fill (the root reference's tail too) */
			for (j = rootoff + REFS_REF_ROW_SIZE; j < len; j++) {
				if (pl && j >= off && j < off + 8)
					continue;
				x = x * 6364136223846793005ULL + 1;
				val[j] = x >> 56;
			}
			memcpy(old, val, len);
			KUNIT_ASSERT_EQ(test, refs_wobj_patch_root(val, len, &nr), 0);
			for (j = 0; j < len; j++)
				if (j < rootoff || j >= rootoff + REFS_REF_ROW_SIZE)
					KUNIT_EXPECT_EQ(test, val[j], old[j]);
			refs_wobj_key(key, 5);
			row_parse(test, key, val, len, 4, &o);
			KUNIT_EXPECT_EQ(test, o.root.lcn[0], 0x8000ULL);
			memcpy(old, val, len);
			KUNIT_ASSERT_EQ(test, refs_wobj_patch_lsn(val, len, 1234), 0);
			for (j = 0; j < len; j++)
				if (j < REFS_OBJ_LSN_OFF || j >= REFS_OBJ_LSN_OFF + 8)
					KUNIT_EXPECT_EQ(test, val[j], old[j]);
			KUNIT_EXPECT_EQ(test, refs_le64(val + REFS_OBJ_LSN_OFF), 1234ULL);
			memcpy(old, val, len);
			if (pl) {
				KUNIT_ASSERT_EQ(test, refs_wobj_patch_counter(val, len, 77),
						0);
				for (j = 0; j < len; j++)
					if (j < off || j >= off + 8)
						KUNIT_EXPECT_EQ(test, val[j], old[j]);
				KUNIT_EXPECT_EQ(test, refs_le64(val + off), 77ULL);
			} else {
				KUNIT_EXPECT_EQ(test, refs_wobj_patch_counter(val, len, 77),
						-ENODATA);
				KUNIT_EXPECT_MEMEQ(test, val, old, len);
			}
		}
	}
}

/* T015: a row without a payload gains one: 240 to 248, 80 to 88 */
static void wobj_gain(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(minors); i++) {
		const struct refs_wobj_policy *p = pol_of(test, minors[i]);
		struct refs_wobjrow r = { .id = 9, .lsn = 5 };
		u8 old[256], val[256];
		u32 olen, len, off = p->payload_off;
		u64 x = 12345;
		u32 j;

		mkref(test, &r.root, 4, 0x4000);
		KUNIT_ASSERT_EQ(test, refs_wobj_build(p, &r, old, sizeof(old),
						      &olen), 0);
		for (j = 0x50; j < olen; j++) {
			x = x * 6364136223846793005ULL + 1;
			old[j] = x >> 56;
		}
		/* the length and the payload offset field are the row's */
		refs_put_le32(old + REFS_OBJ_PAYLOAD_LEN, 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_gain_payload(p, old, olen,
							     FIRST_COUNTER, val,
							     sizeof(val), &len), 0);
		KUNIT_EXPECT_EQ(test, len, olen + 8);
		KUNIT_EXPECT_EQ(test, len, p->val_len_payload);
		KUNIT_EXPECT_EQ(test, refs_le32(val + REFS_OBJ_PAYLOAD_LEN), 8U);
		KUNIT_EXPECT_EQ(test, refs_le32(val + REFS_OBJ_PAYLOAD_OFF), off);
		KUNIT_EXPECT_EQ(test, refs_le64(val + off), FIRST_COUNTER);
		/* every other byte moved by the insert only */
		KUNIT_EXPECT_MEMEQ(test, val + 0x18, old + 0x18, off - 0x18);
		KUNIT_EXPECT_MEMEQ(test, val + off + 8, old + off, olen - off);
		/* a row that has one: same length, counter replaced */
		KUNIT_ASSERT_EQ(test, refs_wobj_gain_payload(p, val, len, 42, old,
							     sizeof(old), &olen), 0);
		KUNIT_EXPECT_EQ(test, olen, len);
		KUNIT_EXPECT_EQ(test, refs_le64(old + off), 42ULL);
		KUNIT_EXPECT_EQ(test, refs_wobj_gain_payload(p, val, len, 1, old,
							     len - 1, &olen), -E2BIG);
	}
	/* an 80-byte row on a 3.4 volume (written by the 3.14 driver) */
	{
		const struct refs_wobj_policy *p14 = pol_of(test, 14);
		const struct refs_wobj_policy *p4 = pol_of(test, 4);
		struct refs_wobjrow r = { .id = 9, .lsn = 5 };
		u8 old[256], val[256];
		u32 olen, len;

		mkref(test, &r.root, 4, 0x4000);
		KUNIT_ASSERT_EQ(test, refs_wobj_build(p14, &r, old, sizeof(old),
						      &olen), 0);
		KUNIT_EXPECT_EQ(test, olen, 80U);
		KUNIT_ASSERT_EQ(test, refs_wobj_gain_payload(p4, old, olen, 1, val,
							     sizeof(val), &len), 0);
		KUNIT_EXPECT_EQ(test, len, 88U);
		KUNIT_EXPECT_EQ(test, refs_le32(val + REFS_OBJ_PAYLOAD_OFF), 0x50U);
		KUNIT_EXPECT_EQ(test, refs_le64(val + 0x50), 1ULL);
	}
}

/* Rows of another layout are refused, not patched */
static void wobj_bad_rows(struct kunit *test)
{
	const struct refs_wobj_policy *p = pol_of(test, 7);
	struct refs_wobjrow r = { .id = 9 };
	u8 val[256];
	struct refs_pageref ref;
	u64 payload;
	u32 len;
	bool has;

	mkref(test, &r.root, 4, 0x4000);
	ref = r.root;
	KUNIT_ASSERT_EQ(test, refs_wobj_build(p, &r, val, sizeof(val), &len), 0);
	refs_put_le32(val, 3);
	KUNIT_EXPECT_EQ(test, refs_wobj_patch_root(val, len, &ref),
			-REFS_EFSCORRUPTED);
	refs_put_le32(val, 2);
	refs_put_le32(val + REFS_OBJ_PAYLOAD_LEN, 4);
	KUNIT_EXPECT_EQ(test, refs_wobj_fields(val, len, NULL, &has, NULL),
			-REFS_EFSCORRUPTED);
	refs_put_le32(val + REFS_OBJ_PAYLOAD_LEN, 8);
	refs_put_le32(val + REFS_OBJ_PAYLOAD_OFF, len);
	KUNIT_EXPECT_EQ(test, refs_wobj_fields(val, len, NULL, &has, NULL),
			-REFS_EFSCORRUPTED);
	/* a payload that starts inside the root reference is refused */
	refs_put_le32(val + REFS_OBJ_PAYLOAD_OFF,
		      REFS_OBJ_POS_A + REFS_OBJ_ROOT_FROM_A + REFS_REF_ROW_SIZE - 8);
	KUNIT_EXPECT_EQ(test, refs_wobj_fields(val, len, NULL, &has, NULL),
			-REFS_EFSCORRUPTED);
	KUNIT_EXPECT_EQ(test, refs_wobj_patch_counter(val, len, 5),
			-REFS_EFSCORRUPTED);
	refs_put_le32(val + REFS_OBJ_PAYLOAD_OFF,
		      REFS_OBJ_POS_A + REFS_OBJ_ROOT_FROM_A + REFS_REF_ROW_SIZE);
	KUNIT_EXPECT_EQ(test, refs_wobj_fields(val, len, NULL, &has, NULL), 0);
	/* a row without a payload gives 0, never a stale value */
	r.has_payload = false;
	KUNIT_ASSERT_EQ(test, refs_wobj_build(p, &r, val, sizeof(val), &len), 0);
	payload = 0xDEADBEEF;
	KUNIT_EXPECT_EQ(test, refs_wobj_fields(val, len, NULL, &has, &payload), 0);
	KUNIT_EXPECT_FALSE(test, has);
	KUNIT_EXPECT_EQ(test, payload, 0ULL);
	KUNIT_EXPECT_EQ(test, refs_wobj_patch_lsn(val, 0x30, 1),
			-REFS_EFSCORRUPTED);
}

/* T019: LSN policies */
static void wobj_lsn(struct kunit *test)
{
	const struct refs_wobj_policy *p = pol_of(test, 14);
	struct refs_ckpt ck = { .log_lsn = 0x5000 };
	struct refs_wobjrow r = { .id = 9, .lsn = 0x4321 };
	u8 val[256];
	u32 len;
	u64 lsn = 0;

	mkref(test, &r.root, 4, 0x4000);
	KUNIT_ASSERT_EQ(test, refs_wobj_build(p, &r, val, sizeof(val), &len), 0);
	/* KEEP gives what the row has, CKPT the base position */
	KUNIT_ASSERT_EQ(test, refs_wobj_lsn(REFS_WLSN_KEEP, val, len, &ck, &lsn), 0);
	KUNIT_EXPECT_EQ(test, lsn, 0x4321ULL);
	KUNIT_ASSERT_EQ(test, refs_wobj_lsn(REFS_WLSN_CKPT, NULL, 0, &ck, &lsn), 0);
	KUNIT_EXPECT_EQ(test, lsn, 0x5000ULL);
	KUNIT_EXPECT_EQ(test, refs_wobj_lsn(REFS_WLSN_KEEP, NULL, 0, &ck, &lsn),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wobj_lsn(REFS_WLSN_CKPT, val, len, NULL, &lsn),
			-EINVAL);
	/* a value above the base position is refused */
	KUNIT_EXPECT_EQ(test, refs_wobj_lsn_check(&ck, 0x5000), 0);
	KUNIT_EXPECT_EQ(test, refs_wobj_lsn_check(&ck, 0x5001), -EINVAL);
}

/* T002: the parent-child row decoder */
static void wobj_pc_parse(struct kunit *test)
{
	u8 key[32], val[32];
	struct refs_row row = { .key = key, .key_len = 32, .val = val,
				.val_len = 32 };
	struct refs_pc pc;
	int res;
	u8 other[32];

	refs_pc_key(key, 0x600, 0x520);
	memcpy(val, key, 32);
	KUNIT_ASSERT_EQ(test, refs_pc_parse(&row, &pc), 0);
	KUNIT_EXPECT_EQ(test, pc.parent, 0x600ULL);
	KUNIT_EXPECT_EQ(test, pc.child, 0x520ULL);
	/* the key and the value differ */
	val[8] ^= 1;
	KUNIT_EXPECT_EQ(test, refs_pc_parse(&row, &pc), -REFS_EFSCORRUPTED);
	val[8] ^= 1;
	/* a zero word that is not zero */
	key[0] = 1;
	val[0] = 1;
	KUNIT_EXPECT_EQ(test, refs_pc_parse(&row, &pc), -REFS_EFSCORRUPTED);
	key[0] = 0;
	val[0] = 0;
	key[0x10] = 1;
	val[0x10] = 1;
	KUNIT_EXPECT_EQ(test, refs_pc_parse(&row, &pc), -REFS_EFSCORRUPTED);
	key[0x10] = 0;
	val[0x10] = 0;
	row.val_len = 24;
	KUNIT_EXPECT_EQ(test, refs_pc_parse(&row, &pc), -REFS_EFSCORRUPTED);
	/* the order is the order of the four words as numbers */
	refs_pc_key(other, 0x600, 0x701);
	KUNIT_ASSERT_EQ(test, refs_cmp_pc_key(NULL, key, 32, other, 32, &res), 0);
	KUNIT_EXPECT_LT(test, res, 0);
	refs_pc_key(other, 0x701, 0x520);
	KUNIT_ASSERT_EQ(test, refs_cmp_pc_key(NULL, other, 32, key, 32, &res), 0);
	KUNIT_EXPECT_GT(test, res, 0);
	KUNIT_ASSERT_EQ(test, refs_cmp_pc_key(NULL, key, 32, key, 32, &res), 0);
	KUNIT_EXPECT_EQ(test, res, 0);
	/* a key whose little-endian bytes would sort the other way by memcmp */
	refs_pc_key(key, 0x100, 5);
	refs_pc_key(other, 0x2, 5);
	KUNIT_ASSERT_EQ(test, refs_cmp_pc_key(NULL, key, 32, other, 32, &res), 0);
	KUNIT_EXPECT_GT(test, res, 0);
	KUNIT_EXPECT_EQ(test, refs_cmp_pc_key(NULL, key, 16, other, 32, &res),
			-REFS_EFSCORRUPTED);
}

/* T003, T004: the three fields of the roots of every builder volume */
static void wobjroot_read(struct kunit *test)
{
	int lay;

	for (lay = 0; lay < NLAY; lay++) {
		struct wfx *w = make_vol(test, lay, false);
		struct refs_wobjroot a, b;

		KUNIT_ASSERT_EQ(test, root_fields(w, REFS_ROOT_OBJECT, &a), 0);
		KUNIT_ASSERT_EQ(test, root_fields(w, REFS_ROOT_OBJECT2, &b), 0);
		/* the builder writes none of the fields; the copies are equal */
		KUNIT_EXPECT_EQ(test, a.one, 0ULL);
		KUNIT_EXPECT_EQ(test, a.last_id, 0ULL);
		KUNIT_EXPECT_EQ(test, a.rows, 3ULL);
		KUNIT_EXPECT_EQ(test, a.highest, 0x530ULL);
		KUNIT_EXPECT_MEMEQ(test, &a, &b, sizeof(a));
		verify_pair(w);
		wfx_free(w);
	}
}

/* Rows that make the object table two levels deep on this volume */
static u32 nrows(const struct wfx *w)
{
	const struct refs_wobj_policy *p;
	u32 per_leaf;

	refs_wobj_policy_get(w->vol->vbr.minor, &p);
	per_leaf = (w->vol->vbr.page_size - 0x100) / (p->val_len_plain + 32);
	return 2 * per_leaf + 10;
}

/* The roots of both copies are inner nodes, the checker's rules hold */
static void check_levels(struct kunit *test, struct wfx *w)
{
	unsigned int idx;

	for (idx = 0; idx < 6; idx += 5) {
		const struct refs_global_root *g = &refs_global_roots[idx];
		struct refs_wtx_tbl tbl;
		struct refs_tree t = {};
		const char *why = NULL;
		struct refs_page *pg;
		u32 pages = 0;

		refs_wtx_global_tbl(idx, &tbl);
		t.pc = &w->vol->pc;
		t.cmap = &w->vol->cmap;
		t.root = &w->vol->ck.roots[idx];
		t.table_id = g->table_id;
		t.cmp = tbl.cmp;
		KUNIT_ASSERT_EQ(test, refs_page_read(t.pc, t.cmap, t.root,
						     t.table_id, REFS_PAGE_ROOT, &pg), 0);
		KUNIT_EXPECT_GT(test, pg->level, 0);
		refs_page_put(pg);
		KUNIT_EXPECT_EQ_MSG(test, refs_wchk_tree(&t, WCHK_WRITER, &pages, &why),
				    0, "checker: %s", why ? why : "?");
	}
}

/* Rows of invented IDs: the plain value of a directory-less object */
static void add_rows(struct kunit *test, struct wfx *w, u32 first, u32 n,
		     bool payload, const struct refs_pageref *root, u64 *last)
{
	const struct refs_wobj_policy *p = pol_of(test, w->vol->vbr.minor);
	u32 i;

	for (i = 0; i < n; i++) {
		struct refs_wobjrow r = { .id = first + i, .lsn = T_LSN,
					  .root = *root, .has_payload = payload,
					  .payload = first + i };

		KUNIT_ASSERT_EQ(test, refs_wobj_add(&w->tx, &r, last ? first + i : 0),
				0);
		(void)p;
	}
}

/* T016: 400 rows into both copies force splits; roots 0 and 5 move together */
static void wobj_pair_split(struct kunit *test)
{
	int lay;

	for (lay = 0; lay < NLAY; lay++) {
		struct wfx *w = make_vol(test, lay, false);
		struct refs_pageref root, old0, old5;
		struct refs_object o;

		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &o), 0);
		root = o.root;
		old0 = w->vol->ck.roots[REFS_ROOT_OBJECT];
		old5 = w->vol->ck.roots[REFS_ROOT_OBJECT2];
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		add_rows(test, w, 0x1000, nrows(w), false, &root, NULL);
		finish(w);
		KUNIT_EXPECT_NE(test, w->vol->ck.roots[REFS_ROOT_OBJECT].lcn[0],
				old0.lcn[0]);
		KUNIT_EXPECT_NE(test, w->vol->ck.roots[REFS_ROOT_OBJECT2].lcn[0],
				old5.lcn[0]);
		KUNIT_EXPECT_EQ(test, count_tree(w, REFS_ROOT_OBJECT), 3 + nrows(w));
		KUNIT_EXPECT_EQ(test, count_tree(w, REFS_ROOT_OBJECT2), 3 + nrows(w));
		verify_pair(w);
		/* the trees are real trees: two or more levels */
		check_levels(test, w);
		/* every row reads back with its root */
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x1000 + nrows(w) - 1, &o),
				0);
		KUNIT_EXPECT_EQ(test, o.root.lcn[0], root.lcn[0]);
		wfx_free(w);
	}
}

/* Errors: an existing ID, a missing one, a closed editor */
static void wobj_pair_errors(struct kunit *test)
{
	struct wfx *w = make_vol(test, 1, false);
	struct refs_wobj_tx *o = kunit_kzalloc(test, sizeof(*o), GFP_KERNEL);
	struct refs_wobjrow r = { .id = 0x500, .lsn = 1 }, r2;
	struct refs_object ob;
	struct refs_pageref root;
	u8 val[256];
	u32 len;

	KUNIT_ASSERT_NOT_NULL(test, o);
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &ob), 0);
	root = ob.root;
	r.root = root;
	KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
	KUNIT_EXPECT_EQ(test, refs_wobj_add(&w->tx, &r, 0), -EEXIST);
	/* a last ID below the new row's own ID is refused, nothing is added */
	r2 = r;
	r2.id = 0x777;
	KUNIT_EXPECT_EQ(test, refs_wobj_add(&w->tx, &r2, 0x776), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wobj_get(&w->tx, 0x777, val, sizeof(val), &len,
					    NULL), -ENOENT);
	KUNIT_EXPECT_EQ(test, refs_wobj_remove(&w->tx, 0x999), -ENOENT);
	KUNIT_ASSERT_EQ(test, refs_wobj_open(o, &w->tx), 0);
	KUNIT_ASSERT_EQ(test, refs_wobj_build(pol_of(test, 7), &r, val,
					      sizeof(val), &len), 0);
	KUNIT_EXPECT_EQ(test, refs_wobj_apply(o, REFS_WOBJ_UPDATE, 0x777, val,
					      len, 0), -ENOENT);
	KUNIT_EXPECT_EQ(test, refs_wobj_apply(o, 99, 0x777, val, len, 0), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wobj_close(o), 0);
	KUNIT_EXPECT_EQ(test, refs_wobj_close(o), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wobj_apply(o, REFS_WOBJ_DELETE, 0x500, NULL, 0,
					      0), -EINVAL);
	/* a pending last-ID value without any edit */
	KUNIT_ASSERT_EQ(test, refs_wobj_open(o, &w->tx), 0);
	KUNIT_EXPECT_EQ(test, refs_wobjroot_set_last_id(o, 0x700), 0);
	KUNIT_EXPECT_EQ(test, refs_wobj_close(o), -EINVAL);
	/* the transaction stayed usable: nothing was changed */
	KUNIT_EXPECT_EQ(test, refs_wobj_get(&w->tx, 0x500, val, sizeof(val), &len,
					    NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_wobj_get(&w->tx, 0x500, val, 16, &len, NULL),
			-E2BIG);
	KUNIT_EXPECT_EQ(test, refs_wobj_get(&w->tx, 0x501, val, sizeof(val), &len,
					    NULL), -ENOENT);
	wfx_free(w);
}

/* T018: set_root changes the root reference and nothing else, both copies */
static void wobj_set_root(struct kunit *test)
{
	int lay;

	for (lay = 0; lay < 3; lay++) {
		struct wfx *w = make_vol(test, lay, false);
		struct refs_object o, o2;
		struct refs_pageref nr;
		u8 before[256], after[256];
		u32 blen, alen;
		u32 rootoff = REFS_OBJ_POS_A + REFS_OBJ_ROOT_FROM_A;

		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x530, &o), 0);
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_get(&w->tx, 0x530, before,
						    sizeof(before), &blen, NULL), 0);
		/* the object's page, rewritten as it is, has a new place */
		mkref(test, &nr, w->vol->vbr.clusters_per_page, o.root.lcn[0]);
		nr.digest = o.root.digest;
		nr.csum_type = o.root.csum_type;
		nr.digest_len = o.root.digest_len;
		/* a root reference of another page: copy the page's reference */
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &o2), 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_set_root(&w->tx, 0x530, &o2.root), 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_get(&w->tx, 0x530, after,
						    sizeof(after), &alen, NULL), 0);
		KUNIT_ASSERT_EQ(test, alen, blen);
		KUNIT_EXPECT_MEMEQ(test, before, after, rootoff);
		KUNIT_EXPECT_MEMEQ(test, before + rootoff + REFS_REF_ROW_SIZE,
				   after + rootoff + REFS_REF_ROW_SIZE,
				   blen - rootoff - REFS_REF_ROW_SIZE);
		finish(w);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x530, &o), 0);
		KUNIT_EXPECT_EQ(test, o.root.lcn[0], o2.root.lcn[0]);
		verify_pair(w);
		wfx_free(w);
	}
}

/* T022, T024: +0x88 follows the IDs, +0x78 survives, also over a root split */
static void wobjroot_fields(struct kunit *test)
{
	int lay;

	for (lay = 0; lay < NLAY; lay++) {
		struct wfx *w = make_vol(test, lay, false);
		const struct refs_wobj_policy *p = pol_of(test, w->vol->vbr.minor);
		struct refs_object ob;
		struct refs_wobjroot a, b;
		struct refs_wobj_tx *o = kunit_kzalloc(test, sizeof(*o), GFP_KERNEL);
		struct refs_wobjrow r = { .lsn = T_LSN };
		u8 val[256];
		u32 len, i;
		u64 last = 0x700;

		KUNIT_ASSERT_NOT_NULL(test, o);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &ob), 0);
		r.root = ob.root;
		/* seed +0x78 and +0x88 the way a Windows volume has them */
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_open(o, &w->tx), 0);
		r.id = 0x600;
		KUNIT_ASSERT_EQ(test, refs_wobj_build(p, &r, val, sizeof(val), &len), 0);
		for (i = 0; i < 2; i++) {
			o->c[i].hook.set_one = true;
			o->c[i].hook.one = 1;
			o->c[i].hook.set_last = true;
			o->c[i].hook.last_id = last;
		}
		KUNIT_ASSERT_EQ(test, refs_wobj_apply(o, REFS_WOBJ_INSERT, 0x600, val,
						      len, 0), 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_close(o), 0);
		finish(w);
		KUNIT_ASSERT_EQ(test, root_fields(w, REFS_ROOT_OBJECT, &a), 0);
		KUNIT_EXPECT_EQ(test, a.one, 1ULL);
		KUNIT_EXPECT_EQ(test, a.last_id, 0x700ULL);
		/* 50 mkdirs, each in its own transaction */
		for (i = 0; i < 50; i++) {
			last++;
			r.id = last;
			KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
			KUNIT_ASSERT_EQ(test, refs_wobj_add(&w->tx, &r,
							    p->root_fields ? last : 0), 0);
			finish(w);
			KUNIT_ASSERT_EQ(test, root_fields(w, REFS_ROOT_OBJECT, &a), 0);
			KUNIT_ASSERT_EQ(test, root_fields(w, REFS_ROOT_OBJECT2, &b), 0);
			KUNIT_EXPECT_MEMEQ(test, &a, &b, sizeof(a));
			KUNIT_EXPECT_EQ(test, a.one, 1ULL);
			KUNIT_EXPECT_EQ(test, a.last_id, p->root_fields ? last : 0x700);
			KUNIT_EXPECT_EQ(test, a.highest, last);
			/* T023: +0x70 is the exact row count */
			KUNIT_EXPECT_EQ(test, a.rows,
					(u64)count_tree(w, REFS_ROOT_OBJECT));
		}
		KUNIT_EXPECT_EQ(test, a.rows, 54ULL);
		/* a root split, the fields survive on the new root */
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		for (i = 0; i < nrows(w); i++) {
			r.id = 0x2000 + i;
			KUNIT_ASSERT_EQ(test, refs_wobj_add(&w->tx, &r, 0), 0);
		}
		finish(w);
		KUNIT_ASSERT_EQ(test, root_fields(w, REFS_ROOT_OBJECT, &a), 0);
		KUNIT_EXPECT_EQ(test, a.one, 1ULL);
		KUNIT_EXPECT_EQ(test, a.last_id, p->root_fields ? last : 0x700);
		KUNIT_EXPECT_EQ(test, a.rows, 54ULL + nrows(w));
		KUNIT_EXPECT_EQ(test, a.rows, (u64)count_tree(w, REFS_ROOT_OBJECT));
		/* the root is an inner node now: the old halves are plain pages */
		KUNIT_EXPECT_GT(test, root_level(w, REFS_ROOT_OBJECT), 0U);
		verify_pair(w);
		/* the editor: +0x88 never goes down */
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_open(o, &w->tx), 0);
		if (p->root_fields) {
			KUNIT_EXPECT_EQ(test, refs_wobjroot_set_last_id(o, last - 1),
					-EINVAL);
		} else {
			KUNIT_EXPECT_EQ(test, refs_wobjroot_set_last_id(o, last),
					-EOPNOTSUPP);
		}
		refs_wobj_cancel(o);
		if (!p->root_fields) {
			wfx_free(w);
			continue;
		}
		/* the copies of the root page disagree: no new last ID on top */
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_open(o, &w->tx), 0);
		r.id = 0x3000;
		KUNIT_ASSERT_EQ(test, refs_wobj_build(p, &r, val, sizeof(val), &len), 0);
		o->c[0].hook.set_last = true;
		o->c[0].hook.last_id = last + 5;
		KUNIT_ASSERT_EQ(test, refs_wobj_apply(o, REFS_WOBJ_INSERT, 0x3000,
						      val, len, 0), 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_close(o), 0);
		finish(w);
		KUNIT_ASSERT_EQ(test, root_fields(w, REFS_ROOT_OBJECT, &a), 0);
		KUNIT_ASSERT_EQ(test, root_fields(w, REFS_ROOT_OBJECT2, &b), 0);
		KUNIT_ASSERT_NE(test, a.last_id, b.last_id);
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_open(o, &w->tx), 0);
		KUNIT_EXPECT_EQ(test, refs_wobjroot_set_last_id(o, last + 9), -EUCLEAN);
		refs_wobj_cancel(o);
		wfx_free(w);
	}
}

struct getv {
	u8 *val;
	u32 len;
	bool found;
};

static int getv_row(void *ctx, const struct refs_row *row)
{
	struct getv *g = ctx;

	memcpy(g->val, row->val, row->val_len);
	g->len = row->val_len;
	g->found = true;
	return 0;
}

/* The value of an object table row as the committed volume has it */
static int get_vol(struct wfx *w, u64 id, u8 *val, u32 *len)
{
	struct refs_tree t = { .pc = &w->vol->pc, .cmap = &w->vol->cmap,
			       .root = &w->vol->ck.roots[REFS_ROOT_OBJECT],
			       .table_id = REFS_TID_OBJECT, .cmp = refs_cmp_obj_key };
	struct getv g = { .val = val };
	u8 key[16];
	int ret;

	refs_wobj_key(key, id);
	ret = refs_tree_lookup(&t, key, sizeof(key), getv_row, &g, NULL);
	*len = g.len;
	return ret ? ret : g.found ? 0 : -ENOENT;
}

/* +0x58 of the standard information of the directory's own record */
static u64 own_counter(struct kunit *test, struct wfx *w,
		       const struct refs_object *ob, const u16 *upcase)
{
	struct refs_tree t = { .pc = &w->vol->pc, .cmap = &w->vol->cmap,
			       .root = &ob->root, .table_id = ob->id,
			       .cmp = refs_ns_key_cmp, .cmp_ctx = upcase };
	u8 buf[1024], key[4] = { 0x10, 0, 0, 0 };
	struct getv g = { .val = buf };

	KUNIT_ASSERT_EQ(test, refs_tree_lookup(&t, key, sizeof(key), getv_row, &g,
					       NULL), 0);
	KUNIT_ASSERT_TRUE(test, g.found);
	KUNIT_ASSERT_TRUE(test, g.len > 0x28U + 0x58 + 8);
	return refs_le64(buf + 0x28 + 0x58);
}

/* T017, T018: the counter in the payload and at +0x58 of the own record */
static void wobj_counter(struct kunit *test)
{
	int lay;

	/* the 4 KiB namespace volumes leave the fixture too few free clusters */
	for (lay = 3; lay < NLAY; lay++) {
		struct wfx *w = make_vol(test, lay, true);
		const struct refs_wobj_policy *p = pol_of(test, w->vol->vbr.minor);
		struct refs_ns *ns;
		struct refs_object ob;
		u8 val[256];
		u64 counter = 1, number, next, got;
		u32 len, k;
		bool has;

		KUNIT_ASSERT_EQ(test, refs_ns_open(w->vol, &ns), 0);
		/* 20 numbers, five to a transaction */
		for (k = 0; k < 20; k++) {
			if (!(k % 5))
				KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
			KUNIT_ASSERT_EQ(test, refs_wids_next_file(p, counter, &number,
								  &next), 0);
			KUNIT_ASSERT_EQ(test, refs_wobj_set_counter(&w->tx, 0x701, next,
								    ns->upcase), 0);
			counter = next;
			if (k % 5 != 4)
				continue;
			finish(w);
			KUNIT_ASSERT_EQ(test, get_vol(w, 0x701, val, &len), 0);
			KUNIT_ASSERT_EQ(test, refs_wobj_fields(val, len, NULL, &has,
							       &got), 0);
			KUNIT_EXPECT_TRUE(test, has);
			KUNIT_EXPECT_EQ(test, got, counter);
			KUNIT_EXPECT_EQ(test, counter, 1ULL + k + 1);
			/* +0x58 of the own record equals the payload, 0 on 3.14 */
			KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x701, &ob), 0);
			KUNIT_EXPECT_EQ(test, own_counter(test, w, &ob, ns->upcase),
					p->rec_counter ? counter : 0);
		}
		verify_pair(w);
		refs_ns_close(ns);
		wfx_free(w);
	}
}

/* set_root first, then enough rows to split the table, one commit */
static void wobj_set_root_then_split(struct kunit *test)
{
	int lay;

	for (lay = 0; lay < NLAY; lay++) {
		struct wfx *w = make_vol(test, lay, false);
		struct refs_object o, o2;
		struct refs_wobjrow r = { .lsn = T_LSN };
		u32 i;

		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &o2), 0);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x530, &o), 0);
		r.root = o2.root;
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_set_root(&w->tx, 0x530, &o2.root), 0);
		for (i = 0; i < nrows(w); i++) {
			r.id = 0x3000 + i;
			KUNIT_ASSERT_EQ(test, refs_wobj_add(&w->tx, &r, 0), 0);
		}
		wfx_touch_required(w);
		KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true), 0);
		wfx_free(w);
	}
}

/* A row that got a root in this transaction cannot be removed in it */
static void wobj_set_root_then_remove(struct kunit *test)
{
	struct wfx *w = make_vol(test, 3, false);
	struct refs_object o2;

	KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &o2), 0);
	KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
	KUNIT_ASSERT_EQ(test, refs_wobj_set_root(&w->tx, 0x530, &o2.root), 0);
	KUNIT_EXPECT_EQ(test, refs_wobj_remove(&w->tx, 0x530), -EBUSY);
	/* another row goes, and the transaction commits */
	KUNIT_EXPECT_EQ(test, refs_wobj_remove(&w->tx, 0x520), 0);
	wfx_touch_required(w);
	KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true), 0);
	reopen(w);
	KUNIT_EXPECT_EQ(test, refs_obj_lookup(w->vol, 0x520, &o2), -ENOENT);
	KUNIT_EXPECT_EQ(test, refs_obj_lookup(w->vol, 0x530, &o2), 0);
	verify_pair(w);
	wfx_free(w);
}

/*
 * Gate 2026-12-13 segment 3 (fuzz_wobj): an object table row whose key has
 * a high u64 other than 0 (F-OBJ-002: 0 on every row) sorts after every
 * real row, so the rightmost row refs_wids_open() reads is not the highest
 * object ID and a 3.4 ID source would start below rows that exist. The
 * write path never starts the ID source on such a volume: the gate's walk
 * parses every row (refs_obj_parse()) and refuses it. The forged row goes
 * into both copies (the writer keeps them equal); its ID is invented.
 */
static void wobj_key_high_gate(struct kunit *test)
{
	char *msg = kunit_kzalloc(test, REFS_WGATE_MSG_LEN, GFP_KERNEL);
	int lay;

	KUNIT_ASSERT_NOT_NULL(test, msg);
	for (lay = 0; lay < NLAY; lay++) {
		struct wfx *w = make_vol(test, lay, false);
		struct refs_wobj_tx *o = kunit_kzalloc(test, sizeof(*o),
						       GFP_KERNEL);
		struct refs_wobjrow r = { .id = 0x100, .lsn = T_LSN };
		struct refs_wobjroot a, b;
		struct refs_object ob;
		u8 key[REFS_OBJ_KEY_LEN], val[256];
		u32 len, i;

		KUNIT_ASSERT_NOT_NULL(test, o);
		KUNIT_EXPECT_EQ(test, refs_wgate_volume(w->vol, msg,
							REFS_WGATE_MSG_LEN), 0);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(w->vol, 0x500, &ob), 0);
		r.root = ob.root;
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_open(o, &w->tx), 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_build(o->wp, &r, val, sizeof(val),
						      &len), 0);
		refs_wobj_key(key, r.id);
		refs_put_le64(key + REFS_OBJ_KEY_HI_OFF, 0x7E9400);
		for (i = 0; i < 2; i++)
			KUNIT_ASSERT_EQ(test, refs_wtree_insert(&o->c[i].wt, key,
								sizeof(key), val,
								len, 0), 0);
		KUNIT_ASSERT_EQ(test, refs_wobj_close(o), 0);
		finish(w);
		/* the rightmost row of both copies is the forged one */
		KUNIT_ASSERT_EQ(test, root_fields(w, REFS_ROOT_OBJECT, &a), 0);
		KUNIT_ASSERT_EQ(test, root_fields(w, REFS_ROOT_OBJECT2, &b), 0);
		KUNIT_EXPECT_EQ(test, a.highest, 0x100ULL);
		KUNIT_EXPECT_EQ(test, b.highest, 0x100ULL);
		KUNIT_EXPECT_EQ(test, a.rows, 4ULL);
		KUNIT_EXPECT_EQ(test, refs_wgate_volume(w->vol, msg,
							REFS_WGATE_MSG_LEN),
				-REFS_EFSCORRUPTED);
		wfx_free(w);
	}
}

static struct kunit_case refs_wobj_test_cases[] = {
	KUNIT_CASE(wobj_key_high_gate),
	KUNIT_CASE(wobj_set_root_then_remove),
	KUNIT_CASE(wobj_set_root_then_split),
	KUNIT_CASE(wobj_build),
	KUNIT_CASE(wobj_build_errors),
	KUNIT_CASE(wobj_patch),
	KUNIT_CASE(wobj_gain),
	KUNIT_CASE(wobj_bad_rows),
	KUNIT_CASE(wobj_lsn),
	KUNIT_CASE(wobj_pc_parse),
	KUNIT_CASE(wobjroot_read),
	KUNIT_CASE(wobj_pair_split),
	KUNIT_CASE(wobj_pair_errors),
	KUNIT_CASE(wobj_set_root),
	KUNIT_CASE(wobjroot_fields),
	KUNIT_CASE(wobj_counter),
	{}
};

static struct kunit_suite refs_wobj_test_suite = {
	.name = "refs_wobj",
	.test_cases = refs_wobj_test_cases,
};

kunit_test_suite(refs_wobj_test_suite);
