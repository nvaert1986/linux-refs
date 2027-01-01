// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_build.c - the build of a volume (spec 040 part G): the order of
 * the plan (zero, allocator, trees, object tables, allocator tables, log
 * control blocks, checkpoints, superblocks, VBR last, strict check).
 *
 * Choices, not format facts (the facts leave the write order and the page
 * shapes open):
 *  - no transaction: a format has no base checkpoint, so the pages are built
 *    bottom up with final digests and written at once (refs_mkfs_fmt.h);
 *    nothing on the target names them until the checkpoints, the
 *    superblocks and last the VBR are written, and the first sector is
 *    zeroed before the first page, so a failed format leaves no VBR;
 *  - both checkpoints name the same roots (one clean state, F-CKPT-049: the
 *    older copy of a clean volume gives the same files), with the clocks
 *    and allocator clocks of F-WR-105;
 *  - the pages carry a clock one below the lower checkpoint clock (F-WR-023);
 *  - the log area stays empty, both control blocks are written (F-WR-098);
 *  - the container table is built last of the ordinary tables, after every
 *    other page has its place, because the counters of 3.4 count them; the
 *    allocator tables come after the pages they must describe, their own
 *    pages are taken before their rows are emitted and the estimate is
 *    checked against the emitted rows (a mismatch is an internal error);
 *  - the volume label of a test build without -L is the marker of the test
 *    build (refs_mkfs_testvals), so no Windows run accepts such a volume;
 *  - one format time for every time field: row 0x520 +0x90 and +0xA0 and
 *    the four times of the records (F-WR-108 allows the same time).
 *
 * 3.1, 3.2 and 3.3 (spec 047): the pages and rows are written in their 3.4
 * form (F-WR-093, F-WR-127: the same row forms; F-V32-005), so the trees
 * are built with a 3.4 geometry; what differs per version is set apart:
 * the VBR (version, flags 0x0A or 0x06, container size 0 on 3.1/3.2,
 * F-V31-003, F-V31-004, F-V32-003), the checkpoint's version and flags
 * (F-V31-009, F-V32-004), the clocks and the log position (F-WR-089,
 * F-WR-130), the schema table (F-WR-127), the root's descriptor (F-WR-127),
 * the 400-byte records with leaf pages of 3.1/3.2 (F-WR-127), the allocator
 * tables and the container table (refs_mkfs_old.c, F-WR-103, F-WR-130). No
 * mount record at cluster 0x23 (stated for 3.4 only).
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_le.h"
#include "refs_mkfs.h"
#include "refs_mkfs_v1x.h"
#include "refs_mkfs_fmt.h"
#include "refs_mkfs_rec.h"
#include "refs_ns.h"
#include "refs_strict.h"
#include "refs_user.h"
#include "refs_util.h"
#include "refs_volume.h"
#include "refs_wobj.h"

#define LOG_BLOCK	4096
#define MAX_TBL_ROWS	400
#define ALLOC_ROUNDS	4

struct build {
	const struct refs_mkfs_opts *o;
	const struct refs_mkfs_target *t;
	const struct refs_mkfs_layout *l;
	const struct refs_mkfs_content *c;
	struct refs_dev *dev;
	struct refs_mkfs_ids ids;
	struct refs_wformat_geom g;
	struct refs_mkfs_fmt f;
	u64 filetime;
	u8 label[REFS_MKFS_LABEL_MAX * 2];
	u32 label_len;
	struct refs_pageref root[REFS_CKPT_ROOT_COUNT];
	struct refs_wfmt_root objs[REFS_WFMT_MAX_OBJ];
	u32 nobjs;
	struct refs_mkfs_q aq[REFS_AT_COUNT];
	struct refs_mkfs_q cq;
	bool changed;
	u64 clock[2];
	u64 aclock[2];
	u8 *ck[2];
	u8 *mount;
	u8 *attest;
	struct refs_mkfs_ctl ctl[2];
	u8 ctl_blk[2][LOG_BLOCK];
	char *err;
	size_t errlen;
	bool old;			/* 3.1 to 3.3 */
	struct refs_mkfs_oalloc oa;
	struct refs_walloc_place leaf[3];	/* the 3.1/3.2 record pages */
	u32 nleaf;
};

/*
 * A failure before the first write refuses (a value not stated yet) or is an
 * I/O or internal error, and says nothing was written; one after it is an
 * I/O error (exit 3) and says the target was changed
 */
static int fail(struct build *b, const char *what, int ret)
{
	snprintf(b->err, b->errlen, "%s: %s; %s", what,
		 strerror(ret < 0 ? -ret : ret),
		 b->changed ? "the target was changed and holds no valid volume" :
		 "nothing was written");
	if (!b->changed && ret == -EOPNOTSUPP)
		return REFS_MKFS_EXIT_REFUSED;
	return REFS_MKFS_EXIT_IO;
}

static void conv(struct refs_row *r, const struct refs_mkfs_row *m)
{
	memset(r, 0, sizeof(*r));
	r->key = m->key;
	r->key_len = m->klen;
	r->val = m->val;
	r->val_len = m->vlen;
}

/* A system table's root goes to the object list of the set */
static int add_obj(struct build *b, u64 id, const struct refs_pageref *root)
{
	if (b->nobjs >= ARRAY_SIZE(b->objs))
		return -E2BIG;
	b->objs[b->nobjs].id = id;
	b->objs[b->nobjs].root = *root;
	b->nobjs++;
	return 0;
}

static int obj_table(struct build *b, u64 id, u32 schema, refs_key_cmp cmp,
		     const void *ctx, const struct refs_row *rows, u32 n)
{
	struct refs_pageref root;
	int ret;

	ret = refs_mkfs_fmt_table(&b->f, id, schema, cmp, ctx, rows, n, NULL, 0,
				  0,
				  &root);
	if (!ret)
		ret = add_obj(b, id, &root);
	return ret;
}

/* Zero what is not zero in [off, off + len), a chunk at a time (sparse stays) */
static int wipe_range(struct refs_dev *dev, u64 off, u64 len)
{
	static const u8 zero[4096];
	u8 buf[4096];
	u64 p;
	int ret;

	for (p = off; p < off + len; p += sizeof(buf)) {
		size_t n = off + len - p < sizeof(buf) ? off + len - p : sizeof(buf);

		ret = refs_dev_read(dev, p, buf, n);
		if (ret)
			return ret;
		if (memcmp(buf, zero, n)) {
			ret = refs_dev_write(dev, p, zero, n);
			if (ret)
				return ret;
		}
	}
	return 0;
}

/*
 * Step 1, the first write: old signatures go. The first 1 MiB (at 64 KiB
 * clusters the clusters up to 0x1D, F-WR-071) and the last 1 MiB of the
 * target: the VBR cluster and everything after the VBR in it (F-VBR-005: a
 * reader ignores it, so it may be zero), an ext4, F2FS, swap, LVM, md or ZFS
 * label at the start, a backup GPT or an old backup VBR at the end. Only
 * non-zero chunks are written, so an image file stays sparse. The two VBR
 * sectors go first: no VBR from here on. @head is what must be zero at the
 * start at least.
 */
int refs_mkfs_wipe(struct refs_dev *dev, u32 sector_size, u64 bytes, u64 head)
{
	u64 tail = REFS_MKFS_WIPE_LEN;
	u8 *z = calloc(1, sector_size);
	int ret;

	if (!z)
		return -ENOMEM;
	/* the backup VBR sector first, the primary one next: two writes that
	 * leave no VBR of an old volume, whatever follows
	 */
	ret = refs_dev_write(dev, bytes / sector_size * sector_size - sector_size,
			     z, sector_size);
	if (!ret)
		ret = refs_dev_write(dev, 0, z, sector_size);
	free(z);
	if (ret)
		return ret;
	if (head < REFS_MKFS_WIPE_LEN)
		head = REFS_MKFS_WIPE_LEN;
	if (head > bytes)
		head = bytes;
	if (tail > bytes)
		tail = bytes;
	ret = wipe_range(dev, 0, head);
	if (!ret)
		ret = wipe_range(dev, bytes - tail, tail);
	return ret;
}

static int step_wipe(struct build *b)
{
	return refs_mkfs_wipe(b->dev, b->g.sector_size, b->g.target_bytes,
			      (u64)REFS_WFORMAT_ZERO_LAST * b->g.cluster_size +
			      b->g.cluster_size);
}

/*
 * A 3.1 to 3.3 format with integrity streams on (-I) writes one checkpoint
 * more (F-WR-130 "Integrity-on format", M-10, V for the values): clock and
 * allocator clock per slot 3.1 15/11 and 16/12, 3.2 16/12 and 15/11, 3.3
 * 16/12 and 17/13 with a label, 16/12 and 15/11 without (M-10 "Each option
 * alone": the label alone changes no clock, integrity alone equals both on
 * 3.1 and 3.2, the extra checkpoint on 3.3 needs label and integrity)
 */
static void old_integrity_clocks(struct build *b)
{
	static const u64 ck[3][2] = { { 15, 16 }, { 16, 15 }, { 16, 17 } };
	u32 v = b->o->minor - 1;

	b->clock[0] = ck[v][0];
	b->clock[1] = ck[v][1];
	if (v == 2 && !b->o->label_len)
		b->clock[1] = 15;
	b->aclock[0] = b->clock[0] - 4;
	b->aclock[1] = b->clock[1] - 4;
}

/* Steps 2 to 3: ids, geometry, the VBR as the parser sees it, the allocator */
static int step_prepare(struct build *b)
{
	struct refs_mkfs_rng rng;
	u8 *sector;
	u32 i;
	int ret;

	refs_mkfs_rng_init(&rng, b->o);
	ret = refs_mkfs_ids_draw(&rng, &b->ids);
	if (ret)
		return ret;
	/* 3.4: bits 16 to 31 of the low word repeat bits 8 to 23 of the high
	 * word (F-WR-089); no fact covers the form on 3.7 and 3.14
	 */
	if (b->o->minor <= 4) {	/* 3.1 to 3.3 too (F-WR-089) */
		u32 lo = (u32)b->ids.f.serial, hi = (u32)(b->ids.f.serial >> 32);

		lo = (lo & 0xFFFF) | (((hi >> 8) & 0xFFFF) << 16);
		b->ids.f.serial = ((u64)hi << 32) | lo;
	}
	/* F-WR-105 */
	b->clock[0] = b->c->clock[0];
	b->clock[1] = b->c->clock[1];
	b->aclock[0] = b->c->aclock[0];
	b->aclock[1] = b->c->aclock[1];
	if (b->old && b->o->integrity)
		old_integrity_clocks(b);
	b->filetime = refs_mkfs_filetime(b->o);
	/* the pages of 3.1 to 3.3 are built in the 3.4 form (see the head) */
	b->g.minor = b->old ? 4 : b->o->minor;
	b->g.sector_size = b->t->sector_size;
	b->g.cluster_size = b->o->cluster_size;
	b->g.clusters = b->l->al.clusters;
	b->g.target_bytes = b->t->bytes;
	b->g.ckpt[0] = b->l->al.ckpt[0];
	b->g.ckpt[1] = b->l->al.ckpt[1];
	sector = calloc(1, b->g.sector_size);
	if (!sector)
		return -ENOMEM;
	ret = refs_wformat_vbr_build(&b->g, &b->ids.f, sector);
	if (!ret)
		ret = refs_vbr_parse(sector, b->g.sector_size,
				     b->g.clusters * b->g.cluster_size, false,
				     &b->f.v);
	free(sector);
	if (ret)
		return ret;
	b->f.dev = b->dev;
	b->f.volsig = refs_wformat_page_value(b->ids.f.sb_guid);
	b->f.page_clock = (b->clock[0] < b->clock[1] ? b->clock[0] :
			   b->clock[1]) - 1;
	b->label_len = b->o->label_len;
	memcpy(b->label, b->o->label, sizeof(b->label));
	if (!b->label_len && refs_mkfs_testvals && refs_mkfs_testvals->marker) {
		for (i = 0; refs_mkfs_testvals->marker[i] &&
		     i < REFS_MKFS_LABEL_MAX; i++)
			refs_put_le16(b->label + 2 * i,
				      (u8)refs_mkfs_testvals->marker[i]);
		b->label_len = i;
	}
	b->f.upcase = calloc(0x10000, sizeof(u16));
	if (!b->f.upcase)
		return -ENOMEM;
	refs_mkfs_upcase_map(b->f.upcase);	/* F-NS-041 */
	if (b->old) {
		ret = refs_mkfs_oalloc_init(&b->oa, b->l);
		if (!ret)
			b->f.oa = &b->oa;
		return ret;
	}
	return refs_alloc_format(&b->l->al, &b->f.al);
}

/* Step 4: the system tables */
static int step_tables(struct build *b)
{
	struct refs_mkfs_row mrows[400];
	struct refs_row rows[400];
	u8 buf[16 + REFS_MKFS_VOLINFO_LEN], *up;
	u32 n, i;
	int ret;
	const u32 cs = b->o->cluster_size;

	/* upcase 0x7 and its copy 0x8 (F-NS-033, F-NS-041) */
	up = malloc(16 + REFS_MKFS_UPCASE_LEN);
	if (!up)
		return -ENOMEM;
	ret = refs_mkfs_rows_upcase(cs, up, 16 + REFS_MKFS_UPCASE_LEN, mrows,
				    &n);
	for (i = 0; !ret && i < n; i++)
		conv(&rows[i], &mrows[i]);
	if (!ret)
		ret = obj_table(b, 0x7, 0xE090, refs_mkfs_cmp_words, NULL, rows,
				n);
	if (!ret)
		ret = obj_table(b, 0x8, 0xE090, refs_mkfs_cmp_words, NULL, rows, n);
	free(up);
	if (ret)
		return ret;
	/* logfile information 0x9, 0xA */
	ret = refs_mkfs_rows_logfile(&b->l->al, buf, sizeof(buf), mrows);
	if (ret)
		return ret;
	for (i = 0; i < 2; i++)
		conv(&rows[i], &mrows[i]);
	ret = obj_table(b, 0x9, 0xE090, refs_mkfs_cmp_words, NULL, rows, 2);
	if (!ret)
		ret = obj_table(b, 0xA, 0xE090, refs_mkfs_cmp_words, NULL, rows, 2);
	if (ret)
		return ret;
	/* the empty tables */
	ret = obj_table(b, 0xD, 0xE0D0, refs_mkfs_cmp_words, NULL, NULL, 0);
	if (!ret)
		ret = obj_table(b, 0x540, 0x160, refs_mkfs_cmp_words, NULL, NULL, 0);
	if (!ret)
		ret = obj_table(b, 0x541, 0x160, refs_mkfs_cmp_words, NULL, NULL, 0);
	if (!ret && b->o->minor == 14) {
		ret = obj_table(b, 0x30, 0xE130, refs_mkfs_cmp_words, NULL, NULL, 0);
		if (!ret)
			ret = obj_table(b, 0x40, 0xE140, refs_mkfs_cmp_words, NULL,
					NULL, 0);
	}
	if (ret)
		return ret;
	/* volume information 0x500, 0x501 */
	ret = refs_mkfs_rows_volinfo(b->o->minor, b->filetime, b->label,
				     b->label_len, buf, sizeof(buf), mrows);
	if (ret)
		return ret;
	for (i = 0; i < 3; i++)
		conv(&rows[i], &mrows[i]);
	ret = obj_table(b, 0x500, 0x150, refs_mkfs_cmp_words, NULL, rows, 3);
	if (!ret)
		ret = obj_table(b, 0x501, 0x150, refs_mkfs_cmp_words, NULL, rows, 3);
	if (ret)
		return ret;
	/* security 0x530: the root's row by the Windows edition (F-WR-127) */
	ret = refs_mkfs_rows_security_ver(b->o->minor, buf, sizeof(buf), mrows);
	if (ret)
		return ret;
	for (i = 0; i < 2; i++)
		conv(&rows[i], &mrows[i]);
	return obj_table(b, 0x530, 0x140, refs_mkfs_cmp_words, NULL, rows, 2);
}

/* A leaf page of a 3.1/3.2 record, at the next of the places taken */
static int leaf_page(void *ctx, u64 table_id, const struct refs_row *rows,
		     u32 n, struct refs_pageref *ref)
{
	struct build *b = ctx;

	if (b->nleaf >= ARRAY_SIZE(b->leaf))
		return -ENOSPC;
	return refs_mkfs_fmt_leaf(&b->f, &b->leaf[b->nleaf++], table_id,
				  REFS_SCHEMA_DIRREC_31, rows, n, ref);
}

/* The directories 0x600 and 0x520 with their records */
static int step_dirs(struct build *b)
{
	struct refs_mkfs_rec_in in = { .v = &b->f.v, .filetime = b->filetime,
				       .integrity = b->o->integrity,
				       .root_sd = refs_mkfs_root_sd_hash(b->o->minor),
				       .rec31 = b->o->minor == 1 || b->o->minor == 2,
				       .leaf = leaf_page, .leaf_ctx = b };
	static const u64 ids[2] = { 0x600, 0x520 };
	int i, ret = 0;

	/* the three leaf pages 8 clusters apart, 2 at 64 KiB (F-WR-127) */
	if (in.rec31) {
		ret = refs_mkfs_oalloc_take_spaced(&b->oa, ARRAY_SIZE(b->leaf),
						   b->o->cluster_size == 4096 ?
						   8 : 2, b->leaf);
		if (ret)
			return ret;
	}

	for (i = 0; i < 2 && !ret; i++) {
		struct refs_mkfs_recrows rr;
		struct refs_pageref root;
		u16 r16;

		ret = refs_mkfs_rec_rows(&in, ids[i], &rr);
		if (ret)
			return ret;
		r16 = refs_mkfs_rec_table16(&b->f.v, ids[i], b->o->integrity);
		ret = refs_mkfs_fmt_table(&b->f, ids[i], 0x130, refs_ns_key_cmp,
					  b->f.upcase, rr.rows, rr.n, NULL, 0,
					  r16, &root);
		if (!ret)
			ret = add_obj(b, ids[i], &root);
		refs_mkfs_rec_free(&rr);
	}
	return ret;
}

/* Step 5: the object table pair and the parent-child table */
static int step_objects(struct build *b)
{
	struct refs_wfmt_args a = { .v = &b->f.v, .ops = &refs_mkfs_fmt_ops,
				    .ops_ctx = &b->f, .lsn = b->c->log_pos,
				    .roots = b->objs, .nroots = b->nobjs };
	struct refs_wfmt_result res;
	int ret;

	ret = refs_wfmt_objects(&a, &res);
	if (ret)
		return ret;
	b->root[REFS_ROOT_OBJECT] = res.obj[0].root;
	b->root[REFS_ROOT_OBJECT2] = res.obj[1].root;
	b->root[REFS_ROOT_PARENT_CHILD] = res.pc.root;
	return 0;
}

/*
 * The global tables of a new volume: the schema table (roots 3 and 9), the
 * empty roots 6 and 10, and the integrity state table (root 11)
 */
static int step_global(struct build *b)
{
	struct refs_mkfs_row mrows[REFS_MKFS_SCHEMA_MAX];
	struct refs_row srows[REFS_MKFS_SCHEMA_MAX], irow;
	u8 sbuf[REFS_MKFS_SCHEMA_MAX * 0x50], ibuf[REFS_MKFS_INTEGRITY_LEN];
	u32 n, i;
	int ret;

	/* the same rows in roots 3 and 9 (F-WR-109) */
	ret = refs_mkfs_rows_schema(b->o->minor, b->o->cluster_size, sbuf,
				    sizeof(sbuf), mrows, &n);
	if (ret)
		return ret;
	for (i = 0; i < n; i++)
		conv(&srows[i], &mrows[i]);
	ret = refs_mkfs_fmt_table(&b->f, 0x01, 0xE060, refs_mkfs_cmp_words, NULL,
				  srows, n, NULL, 0, 0, &b->root[3]);
	if (!ret)
		ret = refs_mkfs_fmt_table(&b->f, 0x06, 0xE060, refs_mkfs_cmp_words,
					  NULL, srows, n, NULL, 0, 0,
					  &b->root[9]);
	if (!ret)
		ret = refs_mkfs_fmt_table(&b->f, 0x05, 0xE0B0, refs_cmp_u64_pair,
					  NULL, NULL, 0, NULL, 0, 0,
					  &b->root[6]);
	if (!ret)
		ret = refs_mkfs_fmt_table(&b->f, 0x0E, 0xE100, refs_cmp_u64_pair,
					  NULL, NULL, 0, NULL, 0, 0,
					  &b->root[10]);
	if (ret)
		return ret;
	/* one whole-volume row (F-WR-112) */
	refs_mkfs_row_integrity(b->l->al.clusters, ibuf);
	memset(&irow, 0, sizeof(irow));
	irow.key = ibuf;
	irow.key_len = 16;
	irow.val = ibuf;
	irow.val_len = REFS_MKFS_INTEGRITY_LEN;
	/* 3.14 writes it with delta keys: node flags 0x0E, high half 0 */
	b->f.delta_keys = b->o->minor == 14;
	ret = refs_mkfs_fmt_table(&b->f, 0x0F, 0xE080, refs_cmp_u64_pair, NULL,
				  &irow, 1, NULL, 0, 0, &b->root[11]);
	b->f.delta_keys = false;
	return ret;
}

static u32 page_bytes(const struct refs_mkfs_fmt *f)
{
	return f->v.cluster_size * f->v.clusters_per_page;
}

/*
 * The root area of both container table roots (schema 0xE0C0, 512 bytes):
 * the data block of F-CONT-019 at its start, the highest container ID first
 */
static void cont_area(const struct build *b, u8 *area)
{
	u64 hi = 0;
	u32 i;

	for (i = 0; i < b->f.al.ncont; i++)
		if (b->f.al.cont[i].id > hi)
			hi = b->f.al.cont[i].id;
	refs_mkfs_cont_area(b->o->minor, b->o->cluster_size, hi, area,
			    REFS_MKFS_CONT_AREA_LEN);
}

/* The places of the container table pages: count them with a dry run */
static int reserve_cont(struct build *b)
{
	struct refs_row *rows;
	struct refs_pageref root;
	u8 *blob;
	int ret;

	ret = refs_mkfs_fmt_cont_rows(&b->f, &rows, &blob);
	if (ret)
		return ret;
	b->f.count_only = true;
	b->f.counted = 0;
	ret = refs_mkfs_fmt_table(&b->f, REFS_TID_CONTAINER, 0xE0C0,
				  refs_cmp_u64_pair, NULL, rows, b->f.al.ncont,
				  NULL, 0, 0, &root);
	b->f.count_only = false;
	free(rows);
	free(blob);
	if (ret)
		return ret;
	return refs_mkfs_fmt_reserve(&b->f, &b->cq, REFS_WA_PAGE_CONT,
				     2 * b->f.counted);
}

/* The places of the three allocator tables, until the estimate holds */
static int reserve_alloc(struct build *b)
{
	static const enum refs_atab tbl[3] = { REFS_AT_CONTAINER,
					       REFS_AT_MEDIUM, REFS_AT_SMALL };
	static const enum refs_walloc_kind kind[3] = { REFS_WA_PAGE_ALLOC,
						       REFS_WA_PAGE_ALLOC,
						       REFS_WA_PAGE_CONT };
	int round, i, ret;

	for (round = 0; round < ALLOC_ROUNDS; round++) {
		bool done = true;

		for (i = 0; i < 3; i++) {
			u32 need;

			ret = refs_alloc_table_pages(&b->f.al, tbl[i],
						     page_bytes(&b->f),
						     REFS_WBULK_FILL_DEFAULT,
						     &need);
			if (ret)
				return ret;
			if (need > b->aq[tbl[i]].n) {
				done = false;
				ret = refs_mkfs_fmt_reserve(&b->f, &b->aq[tbl[i]],
							    kind[i],
							    need - b->aq[tbl[i]].n);
				if (ret)
					return ret;
			} else if (need < b->aq[tbl[i]].n) {
				return -EDOM;
			}
		}
		if (done)
			return 0;
	}
	return -EDEADLK;
}

static int build_alloc_tbl(struct build *b, enum refs_atab tbl, u64 tid, int idx)
{
	struct refs_aemit em;
	struct refs_row *rows;
	u32 i;
	int ret;

	ret = refs_alloc_emit(&b->f.al, tbl, &em);
	if (ret)
		return ret;
	rows = calloc(em.n ? em.n : 1, sizeof(*rows));
	if (!rows) {
		refs_alloc_emit_release(&em);
		return -ENOMEM;
	}
	for (i = 0; i < em.n; i++) {
		rows[i].key = em.row[i].key;
		rows[i].key_len = REFS_AROW_KEY_LEN;
		rows[i].val = em.row[i].val;
		rows[i].val_len = em.row[i].vlen;
	}
	b->f.cur = &b->aq[tbl];
	ret = refs_mkfs_fmt_table(&b->f, tid, 0xE010, refs_cmp_u64_pair, NULL,
				  rows, em.n, em.area, em.area_len, 0,
				  &b->root[idx]);
	b->f.cur = NULL;
	if (!ret && b->aq[tbl].next != b->aq[tbl].n)
		ret = -EDOM;
	free(rows);
	refs_alloc_emit_release(&em);
	return ret;
}

/* 3.1 to 3.3: the rows from the old allocator (refs_mkfs_old.c) */
static const struct {
	u64 tid;
	int idx;
	enum refs_walloc_kind kind;
} old_tbl[3] = {
	{ 0x20, REFS_ROOT_ALLOC_CONTAINER, REFS_WA_PAGE_ALLOC },
	{ 0x21, REFS_ROOT_ALLOC_MEDIUM, REFS_WA_PAGE_ALLOC },
	{ 0x22, REFS_ROOT_ALLOC_SMALL, REFS_WA_PAGE_CONT },
};

static u32 cont_vlen(const struct build *b)
{
	return b->o->cluster_size == 4096 ? 0xA0 : 0xE0;	/* F-CONT-010 */
}

/* Build table @i of old_tbl into its queue, or count its pages */
static int old_alloc_tbl(struct build *b, int i, bool count)
{
	struct refs_aemit em;
	struct refs_row *rows;
	u32 k;
	int ret;

	ret = refs_mkfs_oalloc_emit(&b->oa, old_tbl[i].tid, &em);
	if (ret)
		return ret;
	rows = calloc(em.n ? em.n : 1, sizeof(*rows));
	if (!rows) {
		refs_alloc_emit_release(&em);
		return -ENOMEM;
	}
	for (k = 0; k < em.n; k++) {
		rows[k].key = em.row[k].key;
		rows[k].key_len = REFS_AROW_KEY_LEN;
		rows[k].val = em.row[k].val;
		rows[k].val_len = em.row[k].vlen;
	}
	b->f.count_only = count;
	b->f.counted = 0;
	b->f.cur = count ? NULL : &b->aq[i];
	ret = refs_mkfs_fmt_table(&b->f, old_tbl[i].tid, 0xE010,
				  refs_cmp_u64_pair, NULL, rows, em.n, em.area,
				  em.area_len, 0, &b->root[old_tbl[i].idx]);
	b->f.count_only = false;
	b->f.cur = NULL;
	if (!ret && !count && b->aq[i].next != b->aq[i].n)
		ret = -EDOM;
	free(rows);
	refs_alloc_emit_release(&em);
	return ret;
}

static int step_alloc_old(struct build *b)
{
	u8 area[REFS_MKFS_CONT_AREA_LEN];
	struct refs_pageref root;
	struct refs_row *rows;
	u8 *blob;
	int ret, i;

	/* the places of the container table pages, both copies */
	ret = refs_mkfs_oalloc_cont_rows(&b->oa, cont_vlen(b), &rows, &blob);
	if (ret)
		return ret;
	b->f.count_only = true;
	b->f.counted = 0;
	ret = refs_mkfs_fmt_table(&b->f, REFS_TID_CONTAINER, 0xE0C0,
				  refs_cmp_u64_pair, NULL, rows, b->l->al.ncont,
				  NULL, 0, 0, &root);
	b->f.count_only = false;
	free(rows);
	free(blob);
	if (!ret)
		ret = refs_mkfs_fmt_reserve(&b->f, &b->cq, REFS_WA_PAGE_CONT,
					    2 * b->f.counted);
	/* the places of the allocator tables: their pages lie in the runs */
	for (i = 0; !ret && i < 3; i++) {
		ret = old_alloc_tbl(b, i, true);
		if (!ret)
			ret = refs_mkfs_fmt_reserve(&b->f, &b->aq[i],
						    old_tbl[i].kind,
						    b->f.counted);
	}
	if (ret)
		return ret;
	/* every page has its place: the final rows */
	ret = refs_mkfs_oalloc_cont_rows(&b->oa, cont_vlen(b), &rows, &blob);
	if (ret)
		return ret;
	refs_mkfs_oalloc_cont_area(&b->oa, area, sizeof(area));
	b->f.cur = &b->cq;
	for (i = 0; i < 2 && !ret; i++)
		ret = refs_mkfs_fmt_table(&b->f, i ? REFS_TID_CONTAINER2 :
					  REFS_TID_CONTAINER, 0xE0C0,
					  refs_cmp_u64_pair, NULL, rows,
					  b->l->al.ncont, area, sizeof(area), 0,
					  &b->root[i ? REFS_ROOT_CONTAINER2 :
						   REFS_ROOT_CONTAINER]);
	b->f.cur = NULL;
	free(rows);
	free(blob);
	if (!ret && b->cq.next != b->cq.n)
		ret = -EDOM;
	for (i = 0; !ret && i < 3; i++)
		ret = old_alloc_tbl(b, i, false);
	return ret;
}

/* Step 6: container table pages, then the allocator tables */
static int step_alloc(struct build *b)
{
	struct refs_row *rows;
	u8 *blob;
	u8 area[REFS_MKFS_CONT_AREA_LEN];
	int ret, i;

	if (b->old)
		return step_alloc_old(b);
	ret = reserve_cont(b);
	if (!ret)
		ret = reserve_alloc(b);
	if (ret)
		return ret;
	ret = refs_mkfs_fmt_cont_rows(&b->f, &rows, &blob);
	if (ret)
		return ret;
	/* the data block of both roots (F-CONT-019) */
	cont_area(b, area);
	b->f.cur = &b->cq;
	for (i = 0; i < 2 && !ret; i++)
		ret = refs_mkfs_fmt_table(&b->f, i ? REFS_TID_CONTAINER2 :
					  REFS_TID_CONTAINER, 0xE0C0,
					  refs_cmp_u64_pair, NULL, rows,
					  b->f.al.ncont, area, sizeof(area), 0,
					  &b->root[i ? REFS_ROOT_CONTAINER2 :
						   REFS_ROOT_CONTAINER]);
	b->f.cur = NULL;
	free(rows);
	free(blob);
	if (!ret && b->cq.next != b->cq.n)
		ret = -EDOM;
	if (ret)
		return ret;
	ret = build_alloc_tbl(b, REFS_AT_CONTAINER, 0x20, REFS_ROOT_ALLOC_CONTAINER);
	if (!ret)
		ret = build_alloc_tbl(b, REFS_AT_MEDIUM, 0x21, REFS_ROOT_ALLOC_MEDIUM);
	if (!ret)
		ret = build_alloc_tbl(b, REFS_AT_SMALL, 0x22, REFS_ROOT_ALLOC_SMALL);
	return ret;
}

/* Step 7: both log control blocks, built here, written later; the log area
 * stays empty (F-WR-098)
 */
static int prep_log(struct build *b)
{
	int i, ret;

	/*
	 * +0x04 of every log block: the volume signature (F-LOG-003); 3.1 to
	 * 3.3 write the blocks exactly as 3.4 (F-WR-089), naming their own
	 * log position
	 */
	u32 form = b->old ? 4 : b->o->minor;

	ret = refs_mkfs_ctl_fill(form, &b->l->al, b->ids.log_guid,
				 b->f.volsig, b->ctl);
	for (i = 0; i < 2 && !ret; i++) {
		b->ctl[i].lsn = b->c->log_pos;
		ret = refs_mkfs_ctl_build(form, &b->ctl[i], b->ctl_blk[i]);
	}
	return ret;
}

static int write_log(struct build *b)
{
	int i, ret = 0;

	for (i = 0; i < 2 && !ret; i++)
		ret = refs_dev_write(b->dev, b->l->al.ctl[i] * b->g.cluster_size,
				     b->ctl_blk[i], LOG_BLOCK);
	return ret;
}

/* The mount record of cluster 0x23 and, on 3.14, the attestation block */
static int prep_fixed(struct build *b)
{
	int ret;

	b->mount = calloc(1, b->g.cluster_size);
	if (!b->mount)
		return -ENOMEM;
	if (b->old)
		return 0;	/* no mount record stated for 3.1 to 3.3 */
	ret = refs_wformat_mount_build(&b->g, b->filetime, b->mount);
	if (!ret && refs_wformat_ver_get(b->o->minor)->attest) {
		b->attest = calloc(1, b->g.cluster_size);
		if (!b->attest)
			return -ENOMEM;
		ret = refs_wformat_attest_build(&b->g, &b->ids.f, b->attest);
	}
	return ret;
}

static int write_fixed(struct build *b)
{
	int ret;

	if (b->old)
		return 0;
	ret = refs_dev_write_clusters(b->dev, &b->f.v, REFS_WFORMAT_MOUNT_LCN,
				      b->mount, 1);

	if (!ret && b->attest)
		ret = refs_dev_write_clusters(b->dev, &b->f.v,
					      REFS_WFORMAT_ATTEST_LCN,
					      b->attest, 1);
	return ret;
}

/* Step 8: the two clean checkpoints are built before the first write and
 * written as the first cluster of each slot only
 */
static int prep_ckpt(struct build *b)
{
	u32 flags = refs_mkfs_ckpt_flags(b->o->minor, b->o->oracle, b->o->dev_drive);
	/* 3.1 to 3.3: built in the 3.4 form, version and flags set after */
	u32 form_flags = b->old ? refs_mkfs_ckpt_flags(4, b->o->oracle, false) :
			 flags;
	int i, ret = 0;

	for (i = 0; i < 2 && !ret; i++) {
		struct refs_wckpt_fmt in = {
			.lcn = b->g.ckpt[i],
			.clock = b->clock[i],
			.alloc_clock = b->aclock[i],
			.log_lsn = b->c->log_pos,
			.flags = form_flags,
			.volsig = b->f.volsig,
			.fmt_major = b->c->fmt_major,
			.fmt_minor = b->c->fmt_minor,
			.roots = b->root,
		};

		b->ck[i] = calloc(1, b->f.v.cluster_size);
		if (!b->ck[i])
			return -ENOMEM;
		ret = refs_wckpt_format(&b->f.v, &in, b->ck[i]);
		/* 3.1 to 3.3: the 3.4 form with the volume's version (F-V32-004) */
		if (!ret && b->old) {
			int type = refs_wr_self_csum_type(b->f.v.cluster_size);

			refs_put_le16(b->ck[i] + REFS_CKPT_MINOR_OFF, b->o->minor);
			refs_put_le32(b->ck[i] + REFS_CKPT_FLAGS_OFF, flags);
			ret = type < 0 ? type :
			      refs_self_csum_seal(b->ck[i], b->f.v.cluster_size,
						  refs_le32(b->ck[i] +
							    REFS_CKPT_SELF_REF_OFF),
						  refs_le32(b->ck[i] +
							    REFS_CKPT_REF_SIZE_OFF),
						  b->g.ckpt[i], (u8)type);
		}
	}
	return ret;
}

static int write_ckpt(struct build *b)
{
	int i, ret = 0;

	for (i = 0; i < 2 && !ret; i++)
		ret = refs_dev_write_clusters(b->dev, &b->f.v, b->g.ckpt[i],
					      b->ck[i], 1);
	return ret;
}

/*
 * The VBR of 3.1 to 3.3: the 3.4 sector with the version, the flags and
 * the container size of the version (F-V31-003, F-V31-004, F-V32-003),
 * checksum again; the copy in the volume's last sector (F-VBR-026)
 */
static int write_vbr_old(struct build *b)
{
	u8 *sector = calloc(1, b->g.sector_size);
	int ret;

	if (!sector)
		return -ENOMEM;
	ret = refs_wformat_vbr_build(&b->g, &b->ids.f, sector);
	if (!ret) {
		sector[REFS_VBR_MINOR_OFF] = (u8)b->o->minor;
		refs_put_le32(sector + REFS_VBR_FLAGS_OFF,
			      b->o->minor == 3 ? 0x06 : 0x0A);
		refs_put_le64(sector + REFS_VBR_CONT_SIZE_OFF,
			      b->o->minor == 3 ? REFS_MKFS_CONT_BYTES : 0);
		refs_put_le16(sector + REFS_VBR_CSUM_OFF,
			      refs_vbr_checksum(sector,
						refs_le16(sector +
							  REFS_VBR_LEN_OFF)));
		ret = refs_dev_write(b->dev, b->g.clusters * b->g.cluster_size -
				     b->g.sector_size, sector, b->g.sector_size);
	}
	if (!ret)
		ret = refs_dev_write(b->dev, 0, sector, b->g.sector_size);
	free(sector);
	return ret;
}

static void build_free(struct build *b)
{
	int i;

	for (i = 0; i < REFS_AT_COUNT; i++)
		refs_mkfs_fmt_q_free(&b->aq[i]);
	refs_mkfs_fmt_q_free(&b->cq);
	refs_alloc_release(&b->f.al);
	refs_mkfs_oalloc_free(&b->oa);
	refs_mkfs_fmt_free(&b->f);
	free(b->ck[0]);
	free(b->ck[1]);
	free(b->mount);
	free(b->attest);
	free(b->f.upcase);
}

/**
 * refs_mkfs_build_dev() - write the volume to an open device (steps 1 to 11
 *	of the plan; the check of step 12 is refs_mkfs_build()'s)
 * @o: the options
 * @t: the target that passed the checks
 * @l: the layout
 * @dev: the writable device (tests pass a recording one)
 * @err: receives the reason of a failure
 * @errlen: its size
 *
 * The order: zero, allocator, tables, object tables, allocator tables, log
 * control blocks, fixed clusters, flush, checkpoints, flush, superblocks,
 * flush, VBR, flush. Before the VBR no sector names a volume.
 *
 * Return: 0, REFS_MKFS_EXIT_REFUSED for a value not stated yet,
 * REFS_MKFS_EXIT_IO.
 */
int refs_mkfs_build_dev(const struct refs_mkfs_opts *o,
			const struct refs_mkfs_target *t,
			const struct refs_mkfs_layout *l, struct refs_dev *dev,
			char *err, size_t errlen)
{
	struct build *b;
	int ret;

	if (l->v1x)
		return refs_mkfs_v1x_build_dev(o, t, l->v1x, dev, err, errlen);
	b = calloc(1, sizeof(*b));
	if (!b)
		return REFS_MKFS_EXIT_IO;
	b->o = o;
	b->t = t;
	b->l = l;
	b->dev = dev;
	b->err = err;
	b->errlen = errlen;
	b->c = refs_mkfs_content_get(o->minor);
	b->old = refs_mkfs_is_old(o->minor);
	if (b->old != l->is_old) {
		free(b);
		return REFS_MKFS_EXIT_IO;
	}
	ret = refs_mkfs_ready(o, err, errlen);
	if (!ret)
		ret = refs_mkfs_ready_layout(l, err, errlen);
	if (ret) {
		free(b);
		return REFS_MKFS_EXIT_REFUSED;
	}
	ret = step_prepare(b);
	if (ret) {
		ret = fail(b, "preparing the volume", ret);
		goto out;
	}
	/* everything that can fail comes before the first write: the pages
	 * stay in memory until the tables, the log, the fixed clusters and the
	 * checkpoints are all built
	 */
	b->f.defer = true;
	ret = step_tables(b);
	if (!ret)
		ret = step_dirs(b);
	if (!ret)
		ret = step_objects(b);
	if (!ret)
		ret = step_global(b);
	if (!ret)
		ret = step_alloc(b);
	if (!ret)
		ret = prep_log(b);
	if (!ret)
		ret = prep_fixed(b);
	if (!ret)
		ret = prep_ckpt(b);
	if (ret) {
		ret = fail(b, "building the volume", ret);
		goto out;
	}
	b->changed = true;
	ret = step_wipe(b);
	if (!ret)
		ret = refs_mkfs_fmt_flush(&b->f);
	if (!ret)
		ret = write_log(b);
	if (!ret)
		ret = write_fixed(b);
	if (!ret)
		ret = refs_dev_flush(dev);
	if (!ret)
		ret = write_ckpt(b);
	if (!ret)
		ret = refs_dev_flush(dev);
	if (!ret)
		ret = refs_wformat_supb_write(dev, &b->g, &b->ids.f);
	if (!ret)
		ret = refs_dev_flush(dev);
	if (!ret)
		ret = b->old ? write_vbr_old(b) :
		      refs_wformat_vbr_write(dev, &b->g, &b->ids.f);
	if (!ret)
		ret = refs_dev_flush(dev);
	if (ret)
		ret = fail(b, "writing the volume", ret);
out:
	build_free(b);
	free(b);
	return ret;
}

/**
 * refs_mkfs_check() - step 12: the strict checker on a fresh read-only handle
 * @t: the target
 * @err: receives the first finding
 * @errlen: its size
 *
 * Return: 0, REFS_MKFS_EXIT_IO when the volume cannot be opened or a finding
 * is a warning or an error.
 */
int refs_mkfs_check(const struct refs_mkfs_target *t, char *err, size_t errlen)
{
	struct refs_open_opts opts = {};
	struct refs_strict_report sr = {};
	struct refs_volume *vol;
	struct refs_dev *dev;
	u32 i;
	int ret;

	ret = refs_filedev_open(t->path, &dev);
	if (ret) {
		snprintf(err, errlen, "check: %s: %s", t->path, strerror(-ret));
		return REFS_MKFS_EXIT_IO;
	}
	ret = refs_volume_open(dev, &opts, &vol);
	if (ret) {
		snprintf(err, errlen,
			 "the volume was written but cannot be opened (%d)", ret);
		refs_dev_put(dev);
		return REFS_MKFS_EXIT_IO;
	}
	ret = refs_strict_run(vol, &sr);
	if (ret || sr.errors || sr.warnings) {
		snprintf(err, errlen, "the volume was written but fails the check");
		for (i = 0; i < sr.n; i++)
			if (sr.f[i].sev != REFS_STRICT_INFO) {
				snprintf(err, errlen,
					 "the volume was written but fails the check: %s (%s): %s",
					 sr.f[i].check, sr.f[i].fact, sr.f[i].text);
				break;
			}
		ret = REFS_MKFS_EXIT_IO;
	}
	refs_strict_free(&sr);
	refs_volume_close(vol);
	refs_dev_put(dev);
	return ret;
}

/**
 * refs_mkfs_build() - write the volume
 * @o: the options
 * @t: the target that passed the checks
 * @l: the layout
 * @err: receives the reason of a failure
 * @errlen: its size
 *
 * Return: 0, or an exit code of REFS_MKFS_EXIT_*.
 */
int refs_mkfs_build(const struct refs_mkfs_opts *o,
		    const struct refs_mkfs_target *t,
		    const struct refs_mkfs_layout *l, char *err, size_t errlen)
{
	struct refs_dev *dev;
	int ret;

	ret = refs_mkfs_ready(o, err, errlen);
	if (!ret)
		ret = refs_mkfs_ready_layout(l, err, errlen);
	if (ret)
		return REFS_MKFS_EXIT_REFUSED;
	ret = refs_mkfs_dev_open(t, &dev, err, errlen);
	if (ret)
		return ret;
	ret = refs_mkfs_build_dev(o, t, l, dev, err, errlen);
	refs_dev_put(dev);
	if (ret)
		return ret;
	if (!o->no_check) {
		ret = refs_mkfs_check(t, err, errlen);
		if (ret)
			return ret;
	}
	if (!o->quiet)
		printf("mkfs.refs: ReFS %s volume written to %s\n",
		       refs_mkfs_ver_by_minor(o->minor)->name, t->path);
	return 0;
}
