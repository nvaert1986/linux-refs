// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_build_v1x.c - test-only builder of ReFS 1.1 and 1.2 volumes (spec
 * 016 T007, spec 057 T011), written from docs/format/v1x-differences.md:
 * the VBR, three superblocks, two checkpoints, the six global tables with
 * real allocator rows (F-WR-092), the object table, the volume table with
 * the upcase stream, the descriptor table, the system folder and three
 * directories with files (plain, sparse, with integrity checksums, with a
 * named stream, with more extents than its record holds), in 16 KiB blocks
 * with 1.x page headers and references. Index roots carry the words of
 * F-V1X-049, records the length of F-V1X-046 and F-V1X-050. Every table but
 * the allocators has its pages in clusters of its own, named by the second
 * root of its root page or file record (F-V1X-051). The strict checker finds
 * nothing on it (refs_strict_v1x_test.c).
 *
 * Not known from any fact, so invented here: the values of the schema rows
 * (zeros). Content (names, data, serials) is invented. Built only into tests.
 */
#include "../refs_crc.h"
#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_util.h"
#include "../refs_upcase.h"
#include "../refs_vbr.h"
#include "refs_build.h"

#define BS		REFS_V1X_BLOCK_SIZE
#define REFLEN		REFS_V1X_REF_SIZE
#define FT		0x01D7000000000000ULL	/* an invented FILETIME */

/* Where the builder puts things (blocks) */
#define B_SUPB		0x1E
#define B_CKPT0		0x20
#define B_CKPT1		0x21
#define B_ALLOC		0x29	/* 0x29 to 0x2B */
/* the tables' pages: one cluster each, behind the runs of table 0x0C */
#define B_OBJTAB	0xC0
#define B_SCHEMA	0xC4
#define B_PARENT	0xC8
#define B_VOLTAB	0xCC
#define B_ROOTDIR	0xD0
#define B_DOCS		0xD4
#define B_SYSTEM	0xD8
#define B_SD		0xDC
#define B_DEEP		0xE0	/* a root over two leaves */
#define B_DEEP1		0xE1
#define B_DEEP2		0xE2
#define B_DEEP_R2	0xE3	/* the leaf of its second root */
#define B_DEEP_SPARE	0xE4	/* a cluster of it without a page */
#define B_MANY		0xE8	/* the leaf of the stream table of many.bin */
#define B_SAFE		0xEC	/* RB_V1X_MORE only */
#define B_GONE		0xF0	/* RB_V1X_RARE only */
#define B_LINK		0xF4	/* the same */
#define B_JOURNAL	0x280	/* 4 blocks, the same */
#define B_KEPT		0x288	/* 4 blocks, the same */
#define B_JOURNAL32	0x400	/* RB_V1X_JOURNAL: 32 MiB (F-V1X-054) */
#define JOURNAL32_LEN	0x800
#define B_UPCASE	0x300	/* 8 blocks */

/* The runs of table 0x0C: format's first, one for metadata, the last four */
#define RUN0_LEN	0x28
/* N / 1000 up to a multiple of 4, and 12 (F-WR-088) */
#define RUN1_LEN(n)	((u32)((n) / 1000 + 3) / 4 * 4 + 12)

#define REC_LEN		1040	/* F-V1X-046, F-V1X-050 */
#define REC_ROOT2	0x320
#define STREAM_LEN	352	/* F-V1X-045 (b) */
#define SD_LEN		28	/* of each descriptor, invented */
/* where the second root starts in a page (F-V1X-051) */
#define ROOT2_OBJECT	0x3698
#define ROOT2_GLOBAL	0x3690
#define ATTR_DIR	0x10000000	/* F-V1X-046 (c), (d) */
#define ATTR_REPARSE	0x400
#define LINK_TAG	0xABCDU
#define ATTR_INTEGRITY	0x8000

#define DEEP_FILES	14	/* f00 to f12 and many.bin */
#define DEEP_LEFT	7	/* of them in the first leaf */
#define MANY_EXT	5	/* one more than a stream table root holds */
#define JOURNAL_FNO	0x500	/* F-V1X-054 (b) */

/* Not written: the key is the start of the value, stored once */
#define ROW_ONCE	0x8000

struct v1x_row {
	const u8 *key;
	u16 klen;
	const u8 *val;
	u32 vlen;
	u16 flags;
};

/* The first words of an index root per table kind (F-V1X-049, F-V1X-046) */
struct v1x_kind {
	u32 size;
	u32 sel;
	u32 w8;
	u32 schema;
	u32 w14;
};

static const struct v1x_kind k_filerec = { 0xA8, 0x10028, 0, 0x110, 2 };
static const struct v1x_kind k_dirrec = { 0xA8, 0x10028, 1, 0x110, 2 };
static const struct v1x_kind k_stream = { 0x88, 0x10028, 1, 0x120, 2 };
static const struct v1x_kind k_dir = { 0xE8, 0x10028, 0, 0x130, 2 };
static const struct v1x_kind k_system = { 0xE8, 0x10028, 0, 0x130, 0x20002 };
static const struct v1x_kind k_voltab = { 0xE8, 0x10028, 0, 0x150, 2 };
static const struct v1x_kind k_sd = { 0xE8, 0x10028, 0, 0x140, 2 };
static const struct v1x_kind k_objtab = { 0xF0, 0x28, 0, 0xE030, 2 };
static const struct v1x_kind k_schema = { 0xF0, 0x28, 0, 0xE060, 2 };
static const struct v1x_kind k_parent = { 0xF0, 0x28, 0, 0xE040, 2 };
static const struct v1x_kind k_alloc = { 0x38, 0xE0100028, 1, 0xE010, 2 };
static const struct v1x_kind k_root2 = { 0x38, 0xE0200028, 1, 6, 0 };

/* The variants with a change journal of 32 MiB */
static bool journal32(int fault)
{
	return fault == RB_V1X_JOURNAL || fault == RB_V1X_JOURNAL_VDL ||
	       fault == RB_V1X_JOURNAL_MAX;
}

/*
 * An index header at @h (0x20 bytes, F-V1X-011), the rows from +0x20,
 * 8-aligned, and the key index (full u32 offsets, F-V1X-034) that ends at
 * @len. Free bytes: between the rows and the key index (F-BTREE-028).
 */
static void v1x_node(u8 *h, u32 len, bool root, u8 level,
		     const struct v1x_row *r, u32 n)
{
	u32 pos = REFS_V1X_IHDR_SIZE, i, kidx = len - 4 * n;

	memset(h, 0, REFS_V1X_IHDR_SIZE);
	for (i = 0; i < n; i++) {
		u32 voff = r[i].flags & ROW_ONCE ? 0x10 : (0x10 + r[i].klen + 7) & ~7U;
		u32 sz = (voff + r[i].vlen + 7) & ~7U;
		u8 *p = h + pos;

		memset(p, 0, sz);
		rb_put32(p, sz);
		rb_put16(p + 4, 0x10);
		rb_put16(p + 6, r[i].klen);
		rb_put16(p + 8, r[i].flags & ~ROW_ONCE);
		rb_put16(p + 10, voff);
		rb_put32(p + 12, r[i].vlen);
		if (r[i].klen)
			memcpy(p + 0x10, r[i].key, r[i].klen);
		if (r[i].vlen)
			memcpy(p + voff, r[i].val, r[i].vlen);
		rb_put32(h + kidx + 4 * i, pos);
		pos += sz;
	}
	rb_put32(h, REFS_V1X_IHDR_SIZE);
	rb_put32(h + 4, pos);
	rb_put32(h + 8, kidx - pos);
	h[REFS_IHDR_LEVEL_OFF] = level;
	h[REFS_IHDR_NODE_FLAGS_OFF] = (root ? REFS_NODE_ROOT : 0) |
				      (level ? REFS_NODE_INNER : 0);
	rb_put32(h + REFS_IHDR_KIDX_START_OFF, kidx);
	rb_put32(h + REFS_IHDR_ROW_COUNT_OFF, n);
	rb_put32(h + REFS_V1X_IHDR_KIDX_END_OFF, kidx + 4 * n);
}

/*
 * An index root at @v and its node, @len bytes in all: @below pages under
 * it, @rows for +0x20 (0 on embedded leaves, F-V1X-045 (b)). The area
 * between the fixed part and the node is left zero.
 */
static void v1x_iroot(u8 *v, u32 len, const struct v1x_kind *k, u32 below,
		      u64 rows, const struct v1x_row *r, u32 n)
{
	memset(v, 0, k->size);
	rb_put32(v, k->size);
	rb_put32(v + 4, k->sel);
	rb_put32(v + 8, k->w8);
	rb_put32(v + REFS_IROOT_SCHEMA_OFF, k->schema);
	rb_put32(v + REFS_V1X_IROOT_SCHEMA2_OFF, k->schema);
	rb_put32(v + 0x14, k->w14);
	rb_put32(v + REFS_IROOT_PAGES_BELOW_OFF, below);
	rb_put64(v + REFS_IROOT_ROW_COUNT_OFF, rows);
	v1x_node(v + k->size, len - k->size, true, below ? 1 : 0, r, n);
}

/* A 1.x reference to @block, the CRC-64 of @page (F-V1X-006) */
static void put_ref(u8 *p, u64 block, const u8 *page)
{
	memset(p, 0, REFLEN);
	rb_put64(p, block);
	p[REFS_V1X_REF_CSUM_TYPE_OFF] = REFS_CSUM_CRC64;
	p[REFS_V1X_REF_DIGEST_POS_OFF] = 8;
	rb_put32(p + REFS_V1X_REF_DIGEST_LEN_OFF, 8);
	if (page)
		rb_put64(p + REFS_V1X_REF_DIGEST_OFF, refs_crc64_nvme(page, BS));
}

/* The header of a page of table @table (F-V1X-005, F-V1X-045 (a)) */
static u8 *page_header(u8 *vol, u64 block, u64 table)
{
	u8 *pg = vol + block * BS;

	memset(pg, 0, BS);
	rb_put64(pg, block);
	rb_put64(pg + 0x08, 2);				/* a clock */
	rb_put64(pg + REFS_V1X_HDR_TABLE_OFF, table);
	pg[REFS_V1X_HDR_BYTE20_OFF] = 1;
	return pg;
}

/* A leaf page below a root: 8 at +0x30, then the node (F-BTREE-014) */
static void leaf_page(u8 *vol, u64 block, u64 table, const struct v1x_row *r,
		      u32 n, u8 *ref)
{
	u8 *pg = page_header(vol, block, table);

	rb_put32(pg + REFS_V1X_HDR_SIZE, 8);
	v1x_node(pg + REFS_V1X_HDR_SIZE + 8, BS - REFS_V1X_HDR_SIZE - 8, false,
		 0, r, n);
	put_ref(ref, block, pg);
}

/* The pages of a table besides its root page, and what its second root has */
struct pages {
	u64 b[4];		/* ascending */
	u32 n;
	u64 spare;		/* a cluster without a page, behind the others */
	u64 leaf;		/* one of @b: the page with the second root's rows */
};

/* A row of a second root: one cluster, a bit per block (F-V1X-051) */
static struct v1x_row root2_row(u8 *v, u64 cluster, const struct pages *p)
{
	u32 i, map = 0, run = 0, best = 0, from = 0, clear = 0;

	for (i = 0; i < p->n; i++)
		if (p->b[i] / 4 * 4 == cluster)
			map |= 1U << (p->b[i] % 4);
	for (i = 0; i < 4; i++) {
		run = map & (1U << i) ? 0 : run + 1;
		clear += !!run;
		if (run > best) {
			best = run;
			from = i + 1 - run;
		}
	}
	memset(v, 0, 0x40);
	rb_put64(v, cluster);
	rb_put64(v + 0x08, 4);
	rb_put32(v + 0x10, 0x40);
	rb_put32(v + 0x14, 4);
	rb_put32(v + 0x1C, clear);
	rb_put32(v + 0x20, from);
	rb_put32(v + 0x24, best);
	rb_put32(v + 0x28, 1);
	rb_put32(v + 0x30, 0x38);
	rb_put32(v + 0x34, 8);
	rb_put64(v + 0x38, map);
	return (struct v1x_row){ v, 16, v, 0x40, ROW_ONCE };
}

/*
 * The second root at @v, @len bytes, of the table @table with the pages @p
 * (F-V1X-051). The one of a file record without pages keeps 0 for its row
 * count: @rec.
 */
static void second_root(u8 *vol, u8 *v, u32 len, u64 table,
			const struct pages *p, bool rec)
{
	struct v1x_row r[5], up;
	u8 vals[5][0x40], ref[REFLEN];
	u32 i, n = 0;

	for (i = 0; i < p->n; i++)
		if (!i || p->b[i] / 4 != p->b[i - 1] / 4) {
			r[n] = root2_row(vals[n], p->b[i] / 4 * 4, p);
			n++;
		}
	if (p->spare) {
		r[n] = root2_row(vals[n], p->spare, p);
		n++;
	}
	if (p->leaf) {
		leaf_page(vol, p->leaf, table, r, n, ref);
		up = (struct v1x_row){ NULL, 0, ref, REFLEN, 0x2 };
		v1x_iroot(v, len, &k_root2, 1, n, &up, 1);
	} else {
		v1x_iroot(v, len, &k_root2, 0, rec ? 0 : n, r, n);
	}
	rb_put64(v + 0x28, 4 * n);
	rb_put64(v + 0x30, 4 * n - p->n);
}

/* An allocator root's area: the blocks of its rows, the clear ones */
static void alloc_totals(u8 *p, const struct v1x_row *r, u32 n)
{
	u64 all = 0, clear = 0;
	u32 i;

	for (i = 0; i < n; i++) {
		all += refs_le64(r[i].val + 8);
		clear += (u64)refs_le32(r[i].val + 0x1C) <<
			 refs_le32(r[i].val + 0x18);
	}
	rb_put64(p, all);
	rb_put64(p + 8, clear);
}

/*
 * A root page of a table, its reference in @ref: the first root over all of
 * the page for an allocator (@p NULL), else up to the second one
 */
static void root_page(u8 *vol, u64 block, u64 table, const struct v1x_kind *k,
		      u32 below, u64 count, const struct v1x_row *r, u32 n,
		      const struct pages *p, u8 *ref)
{
	u8 *pg = page_header(vol, block, table);
	u32 end = !p ? BS : k->size == k_dir.size ? ROOT2_OBJECT : ROOT2_GLOBAL;

	v1x_iroot(pg + REFS_V1X_HDR_SIZE, end - REFS_V1X_HDR_SIZE, k, below,
		  count, r, n);
	if (p)
		second_root(vol, pg + end, BS - end, table, p, false);
	else
		alloc_totals(pg + REFS_V1X_HDR_SIZE + 0x28, r, n);
	put_ref(ref, block, pg);
}

/* The same of a table with one page */
static void small_table(u8 *vol, u64 block, u64 table,
			const struct v1x_kind *k, const struct v1x_row *r,
			u32 n, u8 *ref)
{
	const struct pages p = { .b = { block }, .n = 1 };

	root_page(vol, block, table, k, 0, n, r, n, &p, ref);
}

/* The geometry refs_vbr_parse() gives a volume of @blocks blocks */
void rb_v1x_geom(struct refs_vbr *v, u8 minor, u64 blocks)
{
	memset(v, 0, sizeof(*v));
	v->v1x = true;
	v->major = 1;
	v->minor = minor;
	v->sector_size = 512;
	v->cluster_size = 65536;
	v->sectors = blocks * BS / 512;
	v->clusters = blocks * BS / 65536;
	v->exact_clusters = true;
	v->page_size = BS;
	v->v1x_blocks = blocks;
	v->csum_type = REFS_CSUM_CRC64;
}

/* The 16 KiB blocks of file data the builder writes (invented bytes) */
u8 rb_v1x_data_byte(u64 block, u32 off)
{
	return (u8)(block * 31 + off * 7 + 1);
}

static void fill(u8 *vol, u64 block, u32 count)
{
	u32 b, i;

	for (b = 0; b < count; b++)
		for (i = 0; i < BS; i++)
			vol[(block + b) * BS + i] = rb_v1x_data_byte(block + b, i);
}

/* One extent of the stream table (F-V1X-016, F-V1X-020): value + key */
struct ext {
	u64 vcn, count, block;
};

/* What a stream table holds */
struct stream {
	const struct ext *e;
	u32 n;
	u64 size;
	u64 short_vdl;		/* the valid data length ends this much before */
	bool sparse;
	bool csum;
	bool no_sum;		/* summary left zero (the upcase stream) */
	u64 leaf;		/* the block of its leaf page, or 0 */
	u64 owner;		/* the object whose tree holds the record */
};

/*
 * A stream table value (schema 0x120, the summary at +0x28, F-V1X-014,
 * F-V1X-016, F-V1X-037, F-V1X-046 (f)): allocated size, size, valid data
 * length and, on a sparse file, the bytes its extents hold; one CRC-64 per
 * block with @csum (F-V1X-020). With a leaf page: F-V1X-045 (b). Returns
 * the bytes mapped by the extents.
 */
static u64 stream_table(u8 *v, u8 *vol, const struct stream *s)
{
	struct v1x_row rows[MANY_EXT], up;
	struct v1x_kind k = k_stream;
	u8 vals[MANY_EXT][0x60], ref[REFLEN];
	u64 bytes = 0;
	u32 i, j;

	memset(vals, 0, sizeof(vals));
	for (i = 0; i < s->n; i++) {
		const struct ext *e = &s->e[i];
		u32 dlen = s->csum ? 8 * e->count : 0;
		u8 *x = vals[i];

		rb_put64(x + REFS_V1X_EXT_VCN, e->vcn);
		rb_put64(x + REFS_V1X_EXT_COUNT, e->count);
		rb_put64(x + REFS_V1X_EXT_BLOCK, e->block);
		x[0x18] = s->csum;
		x[REFS_V1X_EXT_CSUM_TYPE] = s->csum ? REFS_CSUM_CRC64 : 0;
		x[0x1B] = 8;
		rb_put32(x + REFS_V1X_EXT_CSUM_LEN, dlen);
		for (j = 0; s->csum && j < e->count; j++)
			rb_put64(x + REFS_V1X_EXT_SIZE + 8 * j,
				 refs_crc64_nvme(vol + (e->block + j) * BS,
						 BS));
		rows[i] = (struct v1x_row){ x, REFS_V1X_EXT_KEY_LEN, x,
					    REFS_V1X_EXT_SIZE + dlen,
					    ROW_ONCE };
		bytes += e->count * BS;
	}
	if (s->csum)
		k.w14 |= REFS_V1X_INTEGRITY_CRC64 << 16;
	memset(v, 0, STREAM_LEN);
	if (s->leaf) {
		leaf_page(vol, s->leaf, s->owner, rows, s->n, ref);
		up = (struct v1x_row){ NULL, 0, ref, REFLEN, 0x2 };
		v1x_iroot(v, STREAM_LEN, &k, 1, s->n, &up, 1);
	} else {
		v1x_iroot(v, STREAM_LEN, &k, 0, 0, rows, s->n);
	}
	if (!s->no_sum) {
		u8 *a = v + 0x28;

		rb_put32(a, 0x1 | (s->sparse ? 0x80000000 : 0));
		rb_put64(a + 0x0C, (s->size + 4 * BS - 1) / (4 * BS) * (4 * BS));
		rb_put64(a + 0x14, s->size);
		rb_put64(a + 0x1C, s->size - s->short_vdl);
		rb_put64(a + 0x24, s->sparse ? bytes : 0);
	}
	return bytes;
}

/* The hash of a descriptor: rotate left by 3, add (F-V1X-054 (c)) */
static u32 sd_hash(const u8 *p)
{
	u32 i, h = 0;

	for (i = 0; i < SD_LEN; i += 4)
		h = (h << 3 | h >> 29) + refs_le32(p + i);
	return h;
}

/*
 * One of two self-relative descriptors without owner and group: an empty
 * DACL, for directories with the bit of an inherited one. Returns its hash.
 */
static u32 sd_build(u8 *p, bool dir)
{
	memset(p, 0, SD_LEN);
	p[0] = 1;			/* revision */
	rb_put16(p + 2, dir ? 0x8404 : 0x8004);	/* self-relative, DACL */
	rb_put32(p + 16, 20);
	p[20] = 2;			/* the ACL: 8 bytes, no entry */
	rb_put16(p + 22, 8);
	return sd_hash(p);
}

/* What the standard information of a record holds (F-V1X-018, F-V1X-037) */
struct sinfo {
	u32 attr;
	u64 dir;		/* the parent (file) or the directory itself */
	u64 fno;
	u64 size;
	u64 alloc;
	u64 next;		/* a directory's next file number */
};

/*
 * A 1.x record of 1,040 bytes (F-V1X-046, F-V1X-050): the index root with
 * the standard information in its area, the attribute rows @r, and in a
 * file's the second root, with the page @leaf of its stream table, or 0;
 * @csum: made in a folder with integrity (F-V1X-052 (a))
 */
static void record(u8 *v, bool dir, bool csum, const struct sinfo *si,
		   const struct v1x_row *r, u32 n, u64 leaf)
{
	const struct pages p = { .b = { leaf }, .n = !!leaf };
	struct v1x_kind k = dir ? k_dirrec : k_filerec;
	u8 *s = v + REFS_REC_STDINFO_OFF, sd[SD_LEN];

	if (csum)
		k.w14 |= REFS_V1X_INTEGRITY_CRC64 << 16;
	memset(v, 0, REC_LEN);
	v1x_iroot(v, REC_ROOT2, &k, 0, 0, r, n);
	if (!dir)
		second_root(NULL, v + REC_ROOT2, REC_LEN - REC_ROOT2, si->dir,
			    &p, true);
	rb_put64(s + REFS_SI_CREATION_OFF, FT + 1);
	rb_put64(s + REFS_SI_WRITE_OFF, FT + 2);
	rb_put64(s + REFS_SI_CHANGE_OFF, FT + 3);
	rb_put64(s + REFS_SI_ACCESS_OFF, FT + 4);
	rb_put32(s + REFS_SI_ATTR_OFF, si->attr);
	rb_put64(s + 0x28, si->dir);
	rb_put64(s + REFS_V1X_SI_FILENO_OFF, si->fno);
	rb_put32(s + 0x38, sd_build(sd, dir));	/* F-V1X-046 (b) */
	rb_put32(s + 0x3C, 1);
	rb_put64(s + REFS_V1X_SI_SIZE_OFF, si->size);
	rb_put64(s + REFS_V1X_SI_ALLOC_OFF, si->alloc);
	rb_put64(s + 0x68, si->next);
	rb_put16(s + REFS_V1X_SI_LINKS_OFF, 1);
}

/**
 * rb_v1x_record() - a 1.x file record without attribute rows, for tests of
 *	the record parser
 * @v: at least RB_V1X_REC_LEN bytes
 * @fno: the file number
 *
 * Return: its length.
 */
u32 rb_v1x_record(u8 *v, u64 fno)
{
	struct sinfo si = { .attr = 0x20, .fno = fno };

	record(v, false, false, &si, NULL, 0, 0);
	return REC_LEN;
}

/* An attribute row key: total length, offset 0, simple key (F-REC-027) */
static u16 akey(u8 *k, u32 vlen, u16 type, const char *name)
{
	u16 i, len = 8 + 4;

	memset(k, 0, 16);
	rb_put32(k, vlen);
	rb_put16(k + 8, type);
	for (i = 0; name && name[i]; i++)
		rb_put16(k + 12 + 2 * i, (u8)name[i]);
	if (!name)
		len += 2;	/* an unnamed one: two zero bytes (F-REC-028) */
	return len + 2 * i;
}

/* A directory row key: 0x30, sub-type, the name (F-V1X-015) */
static u16 nkey(u8 *k, u16 sub, const char *name)
{
	u16 i;

	rb_put16(k, 0x30);
	rb_put16(k + 2, sub);
	for (i = 0; name[i]; i++)
		rb_put16(k + 4 + 2 * i, (u8)name[i]);
	return 4 + 2 * i;
}

/* Work space for keys and values */
struct ws {
	u8 *buf;
	u32 used;
};

#define WS_LEN		(8 * BS)

/* Zeroed room; the builder's fixed content needs under half of WS_LEN */
static u8 *ws_get(struct ws *w, u32 len)
{
	u8 *p = w->buf + w->used;

	w->used += (len + 7) & ~7U;
	return p;
}

/* A file-ID row (F-V1X-043, F-WR-091; the name form of F-V1X-015) */
static struct v1x_row id_row(struct ws *w, u64 dir, u64 fno, const char *name)
{
	u8 *k = ws_get(w, 24), *v = ws_get(w, 64);
	u16 i;

	rb_put16(k, 0x20);
	rb_put16(k + 2, 0x8000);
	rb_put64(k + 8, dir);
	rb_put64(k + 16, fno);
	for (i = 0; name[i]; i++)
		rb_put16(v + 0x0C + 2 * i, (u8)name[i]);
	rb_put16(v + 8, 0x0C);
	rb_put16(v + 0x0A, 2 * i);
	return (struct v1x_row){ k, 24, v, (0x0CU + 2 * i + 7) & ~7U, 0 };
}

/* A subdirectory's row: the 72-byte reference (F-V1X-046 (d)) */
static struct v1x_row dir_row(struct ws *w, u64 id, const char *name, u32 attr)
{
	u8 *k = ws_get(w, 64), *v = ws_get(w, 72);

	rb_put64(v, id);
	rb_put64(v + 0x10, FT + 1);
	rb_put64(v + 0x18, FT + 2);
	rb_put64(v + 0x20, FT + 3);
	rb_put64(v + 0x28, FT + 4);
	rb_put32(v + 0x40, ATTR_DIR | attr);
	if (attr & ATTR_REPARSE)
		rb_put32(v + 0x44, LINK_TAG);
	return (struct v1x_row){ k, nkey(k, 2, name), v, 72, 0 };
}

/* What a file moved from @dir to @to leaves behind (F-V1X-053) */
static struct v1x_row forward_row(struct ws *w, u64 dir, u64 fno, u64 to)
{
	struct v1x_row r = id_row(w, dir, fno, "");
	u8 *v = ws_get(w, 24);

	rb_put64(v, 1);
	rb_put64(v + 8, to);
	r.val = v;
	r.vlen = 24;
	return r;
}

/* The second attribute of a file's record, if any */
enum second_attr {
	A_NONE,
	A_INFO,			/* a named stream */
	A_JOURNAL,		/* 0xF0 of the change journal (F-V1X-054) */
	A_JOURNAL_MAX,		/* the same with twice the maximum */
};

/*
 * A file's row in the table of @s->owner: the record with its stream table.
 * @dir, @fno: its ID; @csum: its folder has integrity
 */
static struct v1x_row file_row(struct ws *w, u8 *vol, u64 dir, u64 fno,
			       const char *name, struct stream *s, bool csum,
			       enum second_attr second)
{
	struct sinfo si = { .attr = 0x20, .dir = dir, .fno = fno,
			    .size = s->size };
	u8 *k = ws_get(w, 64), *v = ws_get(w, REC_LEN);
	u8 *sv = ws_get(w, STREAM_LEN), *ak = ws_get(w, 16);
	struct v1x_row ar[2];
	u64 bytes;
	u32 n = 0;

	if (!s->owner)
		s->owner = dir;
	bytes = stream_table(sv, vol, s);
	si.alloc = s->sparse ? bytes : refs_le64(sv + 0x34);
	if (s->sparse)
		si.attr |= 0x200;
	if (s->csum)
		si.attr |= 0x8000;
	ar[n++] = (struct v1x_row){ ak, akey(ak, STREAM_LEN, 0x80, NULL), sv,
				    STREAM_LEN, 0x8 };
	if (second == A_INFO) {
		u8 data[40], *nv = ws_get(w, 0x100), *nk = ws_get(w, 32);
		u32 nl;

		memset(data, 0x49, sizeof(data));
		nl = rb_value(nv, 0, data, sizeof(data), false);
		ar[n++] = (struct v1x_row){ nk, akey(nk, nl, 0xB0, "info"),
					    nv, nl, 0 };
	} else if (second == A_JOURNAL || second == A_JOURNAL_MAX) {
		u8 *jv = ws_get(w, 44), *jk = ws_get(w, 16);

		rb_put32(jv + 4, 0x20);
		rb_put32(jv + 8, 0x0C);
		rb_put64(jv + 0x0C, s->size << (second == A_JOURNAL_MAX));
		rb_put64(jv + 0x1C, FT);
		ar[n++] = (struct v1x_row){ jk, akey(jk, 44, 0xF0, NULL), jv,
					    44, 0 };
		si.size = 0;
		si.alloc = 0;
	}
	record(v, false, csum, &si, ar, n, s->leaf);
	return (struct v1x_row){ k, nkey(k, 1, name), v, REC_LEN, 0x8 };
}

/*
 * A directory's own row, key 0x10: the record with the 0x38 attribute (the
 * parent and the name) and the constant 0x90 one (F-V1X-050). The value of
 * 0x38 ends as on Windows' volumes: a multiple of 8, plus 4.
 */
static struct v1x_row own_row(struct ws *w, u64 id, u64 next, u64 parent,
			      const char *name, u32 attr)
{
	static const u32 body90[9] = { 0, 0x80, 0xC, 0x30, 0x10240, 0x16, 0x10,
				       0x70, 0x70 };
	struct sinfo si = { .attr = ATTR_DIR | attr, .dir = id, .next = next };
	u8 *k = ws_get(w, 4), *v = ws_get(w, REC_LEN);
	u8 *k38 = ws_get(w, 16), *v38 = ws_get(w, 0x100);
	u8 *k90 = ws_get(w, 32), *v90 = ws_get(w, 0x94);
	u8 *kc = ws_get(w, 16), *vc = ws_get(w, 24);
	struct v1x_row ar[3];
	u32 i, n, len;

	for (n = 0; name[n]; n++)
		rb_put16(v38 + 0x5E + 2 * n, (u8)name[n]);
	len = ((0x5A + 2 * n + 7) & ~7U) + 4;
	rb_put32(v38 + 4, 0x52 + 2 * n);
	rb_put16(v38 + 8, 0x0C);
	rb_put16(v38 + 0x0A, 1);
	rb_put64(v38 + 0x0C, parent);
	for (i = 0; i < 4; i++)
		rb_put64(v38 + 0x1C + 8 * i, FT + 1 + i);
	rb_put32(v38 + 0x4C, ATTR_DIR);
	rb_put32(v38 + 0x54, n);
	rb_put16(v38 + 0x5A, 0x30);
	rb_put16(v38 + 0x5C, 2);
	for (i = 0; i < 9; i++)
		rb_put32(v90 + 4 * i, body90[i]);
	ar[0] = (struct v1x_row){ k38, akey(k38, len, 0x38, NULL), v38, len, 0 };
	ar[1] = (struct v1x_row){ k90, akey(k90, 0x94, 0x90, "$I30"), v90,
				  0x94, 0 };
	n = 2;
	if (attr & ATTR_REPARSE) {
		/* the reparse buffer: the tag, 4 bytes of data */
		rb_put32(vc + 4, 12);
		rb_put32(vc + 8, 0x0C);
		rb_put32(vc + 0x0C, LINK_TAG);
		rb_put16(vc + 0x10, 4);
		rb_put32(vc + 0x14, 0x5A5A5A5A);
		ar[n++] = (struct v1x_row){ kc, akey(kc, 24, 0xC0, NULL), vc,
					    24, 0 };
	}
	record(v, true, false, &si, ar, n, 0);
	if (attr & ATTR_REPARSE) {
		rb_put32(v + REFS_REC_STDINFO_OFF + 0x60, LINK_TAG & 0xFFFF);
		rb_put32(v + REFS_REC_STDINFO_OFF + 0x64, LINK_TAG);
	}
	rb_put16(k, 0x10);
	return (struct v1x_row){ k, 4, v, REC_LEN, 0x8 };
}

/*
 * A row of table 0x0C, 0x0D or 0x0E over @bits bits of 2^@shift blocks from
 * @start, @used one byte per block of the volume: the words of F-WR-092
 */
static struct v1x_row alloc_row(struct ws *w, u64 start, u32 bits, u32 shift,
				const u8 *used)
{
	u32 blen = (bits + 63) / 64 * 8, i, clear = 0, run = 0, best = 0;
	u32 from = 0;
	u8 *v = ws_get(w, 0x38 + blen);
	u64 b;

	for (i = 0; i < bits; i++) {
		bool set = false;

		for (b = 0; b < 1ULL << shift; b++)
			set |= used[start + ((u64)i << shift) + b];
		if (set) {
			v[0x38 + i / 8] |= 1 << (i % 8);
			run = 0;
			continue;
		}
		clear++;
		if (++run > best) {
			best = run;
			from = i + 1 - run;
		}
	}
	rb_put64(v, start);
	rb_put64(v + 8, (u64)bits << shift);
	rb_put32(v + 0x10, 0x38 + blen);
	rb_put32(v + 0x14, bits);
	rb_put32(v + 0x18, shift);
	rb_put32(v + 0x1C, clear);
	rb_put32(v + 0x20, from);
	rb_put32(v + 0x24, best);
	rb_put32(v + 0x30, 0x38);
	rb_put32(v + 0x34, blen);
	return (struct v1x_row){ v, 16, v, 0x38 + blen, ROW_ONCE };
}

/*
 * The three allocators of @n blocks; @used: the blocks in use, one byte each.
 * Only the first and the last range have a row in table 0x0D and a bit in
 * table 0x0E (F-V1X-044)
 */
static void allocators(struct ws *w, u8 *vol, u8 *used, u64 n,
		       u8 refs[3][REFLEN])
{
	u32 rows = n > RB_V1X_BLOCKS ? 2 : 1;
	struct v1x_row r[3];

	r[0] = alloc_row(w, 0, RUN0_LEN, 0, used);
	r[1] = alloc_row(w, RUN0_LEN, RUN1_LEN(n), 0, used);
	r[2] = alloc_row(w, n - 4, 4, 0, used);
	root_page(vol, B_ALLOC + 2, 0x0C, &k_alloc, 0, 3, r, 3, NULL, refs[2]);
	/* the clusters of a run stay in use as a whole (F-V1X-044) */
	memset(used, 1, RUN0_LEN + RUN1_LEN(n));
	r[0] = alloc_row(w, 0, RB_V1X_BLOCKS / 4, 2, used);
	r[1] = alloc_row(w, n - RB_V1X_BLOCKS, RB_V1X_BLOCKS / 4, 2, used);
	root_page(vol, B_ALLOC + 1, 0x0D, &k_alloc, 0, rows, r, rows, NULL,
		  refs[1]);
	r[0] = alloc_row(w, 0, n / 0x1000, 12, used);
	root_page(vol, B_ALLOC, 0x0E, &k_alloc, 0, 1, r, 1, NULL, refs[0]);
}

/* The schema table: the 13 IDs (F-V1X-013), values of zeros */
static void schema_table(struct ws *w, u8 *vol, u8 *ref)
{
	static const u32 ids[13] = { 0x4, 0x6, 0x110, 0x120, 0x130, 0x140,
				     0x150, 0xE010, 0xE030, 0xE040, 0xE050,
				     0xE060, 0xE070 };
	struct v1x_row r[13];
	u8 *v = ws_get(w, 80), *k;
	u32 i;

	for (i = 0; i < 13; i++) {
		k = ws_get(w, 4);
		rb_put32(k, ids[i]);
		r[i] = (struct v1x_row){ k, 4, v, 80, 0 };
	}
	small_table(vol, B_SCHEMA, 0x01, &k_schema, r, 13, ref);
}

/* The parent-child table: a row per directory on 1.2, none on 1.1 */
static void parent_table(struct ws *w, u8 *vol, u8 minor, int fault, u8 *ref)
{
	/* from which kind of volume on each row is there */
	static const struct { u64 parent, child; int from; } all[] = {
		{ 0x600, 0x520, 0 }, { 0x600, 0x701, 0 },
		{ 0x600, 0x703, RB_V1X_MORE }, { 0x600, 0x704, RB_V1X_RARE },
		{ 0x600, 0x705, RB_V1X_RARE }, { 0x701, 0x702, 0 } };
	struct v1x_row r[ARRAY_SIZE(all)];
	u32 i, n = 0;
	u8 *k;

	for (i = 0; minor != REFS_MINOR_V11 && i < ARRAY_SIZE(all); i++) {
		if (fault < all[i].from || (all[i].from && journal32(fault)))
			continue;
		k = ws_get(w, 32);
		rb_put64(k + 8, all[i].parent);
		rb_put64(k + 0x18, all[i].child);
		r[n++] = (struct v1x_row){ k, 32, k, 32, ROW_ONCE };
	}
	small_table(vol, B_PARENT, 0x03, &k_parent, r, n, ref);
}

/* Object 0x530: the two descriptors (F-V1X-046 (b), F-V1X-054 (c)) */
static void sd_table(struct ws *w, u8 *vol, u8 *ref)
{
	struct v1x_row r[2];
	u8 *k, *v, sd[SD_LEN];
	/* in the order of the hashes (F-V1X-054 (c)) */
	bool swap = sd_build(sd, false) > sd_build(sd, true);
	u32 i, hash;

	for (i = 0; i < 2; i++) {
		k = ws_get(w, 16);
		v = ws_get(w, 12 + SD_LEN);
		hash = sd_build(v + 12, (i == 1) != swap);
		rb_put64(k, 12 + SD_LEN);
		rb_put32(k + 8, 1);
		rb_put32(k + 12, hash);
		rb_put32(v, hash);
		rb_put32(v + 4, 1);
		rb_put32(v + 8, 12 + SD_LEN);
		r[i] = (struct v1x_row){ k, 16, v, 12 + SD_LEN, 0 };
	}
	small_table(vol, B_SD, 0x530, &k_sd, r, 2, ref);
}

/*
 * Deep (0x702): two leaves; many.bin has its extents in a page of its own,
 * with @moved written while the file was in Docs: it came back since, and
 * its row has lost the flag 0x8 (F-V1X-045 (a), F-V1X-053)
 */
static void deep_dir(struct ws *w, u8 *vol, bool moved, u8 *ref)
{
	static const struct ext many[MANY_EXT] = {
		{ 0, 4, 0x250 }, { 4, 4, 0x258 }, { 8, 4, 0x260 },
		{ 12, 4, 0x268 }, { 16, 4, 0x270 } };
	/* its second root in a page as well, and a cluster it has kept */
	static const struct pages pages = {
		.b = { B_DEEP, B_DEEP1, B_DEEP2, B_DEEP_R2 }, .n = 4,
		.spare = B_DEEP_SPARE, .leaf = B_DEEP_R2 };
	struct v1x_row left[1 + DEEP_FILES + DEEP_LEFT];
	struct v1x_row right[DEEP_FILES - DEEP_LEFT], up[2];
	u8 refs[2][REFLEN];
	u32 i, n = 0;

	left[n++] = own_row(w, 0x702, DEEP_FILES + 1, 0x701, "Deep", 0);
	for (i = 0; i < 2 * DEEP_FILES; i++) {
		u32 f = i % DEEP_FILES;
		char name[9] = "f00";
		struct stream s = { .size = 0 };
		struct v1x_row r;

		name[1] += f / 10;
		name[2] += f % 10;
		if (f == DEEP_FILES - 1) {
			memcpy(name, "many.bin", 9);
			s = (struct stream){ .e = many, .n = MANY_EXT,
					     .size = 20 * BS, .leaf = B_MANY,
					     .owner = moved ? 0x701 : 0x702 };
		}
		if (i < DEEP_FILES)
			r = id_row(w, 0x702, f + 1, name);
		else
			r = file_row(w, vol, 0x702, f + 1, name, &s, false,
				     A_NONE);
		if (i >= DEEP_FILES && s.leaf && moved)
			r.flags = 0;
		if (n < ARRAY_SIZE(left))
			left[n++] = r;
		else
			right[i - DEEP_FILES - DEEP_LEFT] = r;
	}
	leaf_page(vol, B_DEEP1, 0x702, left, n, refs[0]);
	leaf_page(vol, B_DEEP2, 0x702, right, ARRAY_SIZE(right), refs[1]);
	/* the separator: the last key of the page before it (F-BTREE-056) */
	up[0] = (struct v1x_row){ left[n - 1].key, left[n - 1].klen, refs[0],
				  REFLEN, 0 };
	up[1] = (struct v1x_row){ NULL, 0, refs[1], REFLEN, 0x2 };
	root_page(vol, B_DEEP, 0x702, &k_dir, 2, n + ARRAY_SIZE(right), up, 2, &pages, ref);
}

/* The checksum of block @b changed: a page or data block (faults) */
static void flip(u8 *vol, u64 block, u32 off)
{
	vol[block * BS + off] ^= 0x5A;
}

/* The blocks in use: one byte per block */
static u8 *used_blocks(bool more, bool rare, bool big, u64 blocks)
{
	/* the last two with @rare only, the three before with @more */
	const struct { u32 at, n; } use[] = {
		{ 0, RUN0_LEN }, { B_ALLOC, 3 },
		{ B_OBJTAB, B_MANY - B_OBJTAB + 4 },
		{ 0x200, 4 }, { 0x210, 4 }, { 0x220, 4 }, { 0x230, 4 },
		{ 0x240, 4 }, { 0x250, 4 }, { 0x258, 4 }, { 0x260, 4 },
		{ 0x268, 4 }, { 0x270, 4 }, { B_UPCASE, 8 },
		{ (u32)blocks - 4, 4 },
		{ B_SAFE, 4 }, { B_JOURNAL, 4 }, { B_KEPT, 4 },
		{ B_GONE, 4 }, { B_LINK, 4 } };
	u8 *used = refs_zalloc(blocks);
	u32 i, n = ARRAY_SIZE(use) - (rare ? 0 : more ? 2 : 5);

	for (i = 0; used && i < n; i++)
		memset(used + use[i].at, 1, use[i].n);
	if (used && big)
		memset(used + B_JOURNAL32, 1, JOURNAL32_LEN);
	return used;
}

/* Safe (0x703): a folder with integrity and kept.bin in it (F-V1X-052) */
static void safe_dir(struct ws *w, u8 *vol, u8 *ref)
{
	static const struct ext e = { 0, 4, B_KEPT };
	struct stream st = { .e = &e, .n = 1, .size = 4 * BS - 100,
			     .csum = true };
	struct v1x_row r[3];

	r[0] = own_row(w, 0x703, 2, 0x600, "Safe", ATTR_INTEGRITY);
	r[1] = id_row(w, 0x703, 1, "kept.bin");
	r[2] = file_row(w, vol, 0x703, 1, "kept.bin", &st, true, A_NONE);
	small_table(vol, B_SAFE, 0x703, &k_system, r, 3, ref);
}

/*
 * Gone (0x704): a removed folder a file was moved out of. Its object stays,
 * marked at SI +0x24, for the row that forwards to the file (F-V1X-053).
 */
static void gone_dir(struct ws *w, u8 *vol, u8 *ref)
{
	struct v1x_row r[2];
	u8 *v;

	r[0] = own_row(w, 0x704, 2, 0x600, "Gone", 0);
	v = ws_get(w, REC_LEN);
	memcpy(v, r[0].val, REC_LEN);
	rb_put32(v + REFS_REC_STDINFO_OFF + 0x24, 1);
	r[0].val = v;
	r[1] = forward_row(w, 0x704, 1, 0x701);
	small_table(vol, B_GONE, 0x704, &k_dir, r, 2, ref);
}

/* Link (0x705): a folder with a reparse point of an invented tag (F-V1X-056) */
static void link_dir(struct ws *w, u8 *vol, u8 *ref)
{
	struct v1x_row r = own_row(w, 0x705, 1, 0x600, "Link", ATTR_REPARSE);

	small_table(vol, B_LINK, 0x705, &k_dir, &r, 1, ref);
}

/*
 * The system folder; with @more a change journal, of one cluster or of 32 MiB
 * (journal32())
 */
static void system_dir(struct ws *w, u8 *vol, bool more, int fault, u8 *ref)
{
	static const char name[] = "Change Journal";
	static const struct ext e = { 0, 4, B_JOURNAL };
	static const struct ext big = { 0, JOURNAL32_LEN, B_JOURNAL32 };
	bool j32 = journal32(fault);
	struct stream st = {
		.e = j32 ? &big : &e, .n = 1,
		.size = (j32 ? JOURNAL32_LEN : 4) * BS,
		.short_vdl = fault == RB_V1X_JOURNAL_VDL ? 4 * BS : 0 };
	struct v1x_row r[3];

	r[0] = own_row(w, 0x520, more ? JOURNAL_FNO + 1 : 1, 0x600, "System", 0);
	r[1] = id_row(w, 0x520, JOURNAL_FNO, name);
	r[2] = file_row(w, vol, 0x520, JOURNAL_FNO, name, &st, false,
			fault == RB_V1X_JOURNAL_MAX ? A_JOURNAL_MAX : A_JOURNAL);
	small_table(vol, B_SYSTEM, 0x520, &k_system, r, more ? 3 : 1, ref);
}

/* The object table (F-V1X-013, F-V1X-035, F-V1X-047 (a)) */
static void object_table(struct ws *w, u8 *vol, u8 minor, int fault,
			 u8 oref[][REFLEN], u8 *ref)
{
	static const u64 ids[9] = { 0x500, 0x520, 0x530, 0x600, 0x701,
				    0x702, 0x703, 0x704, 0x705 };
	const bool rare = fault == RB_V1X_RARE;
	const bool more = fault == RB_V1X_MORE || rare;
	const u16 next[9] = { 0, more || journal32(fault) ? JOURNAL_FNO + 1 : 1, 0,
			      5 + more, 2, DEEP_FILES + 1, 2, 2, 1 };
	u32 vl = minor == REFS_MINOR_V11 ? 24 : 48;
	u32 i, nobj = 6 + more + 2 * rare;
	struct v1x_row obr[9];
	u8 *k, *v;

	for (i = 0; i < nobj; i++) {
		k = ws_get(w, 16);
		rb_put64(k + 8, ids[i]);
		v = ws_get(w, 48);
		memcpy(v, oref[i], REFLEN);
		rb_put32(v + 0x20, 8);
		rb_put32(v + 0x24, 8);
		rb_put64(v + 0x28, next[i]);
		obr[i] = (struct v1x_row){ k, 16, v, vl, 0 };
	}
	small_table(vol, B_OBJTAB, 2, &k_objtab, obr, nobj, ref);
	if (fault == RB_V1X_BAD_OBJTAB)
		flip(vol, B_OBJTAB, 0x3000);
}

/**
 * rb_v1x_volume() - a ReFS 1.x volume of RB_V1X_BLOCKS blocks
 * @minor: 1 or 2
 * @fault: enum rb_v1x_fault
 * @bytes: set to the image length
 *
 * The volume: root directory 0x600 with alpha.txt (file 1, 50,000 bytes in
 * one extent), beta.bin (file 2, sparse: 4 blocks, a 4-block hole, 4
 * blocks), integrity.bin (file 3, 4 blocks with CRC-64 per block),
 * streams.txt (file 4, empty, named stream "info" of 40 bytes, 1.2 only)
 * and the subdirectory Docs (0x701) holding note.txt (file 1, 5,000
 * bytes) and the subdirectory Deep (0x702) with 13 empty files and many.bin
 * (5 extents) in a tree of two leaves; the system folder 0x520 without
 * files, two descriptors (0x530), the volume table 0x500 with the upcase
 * stream (an identity table with a to z upper-cased). 1.1: VBR flags 0,
 * 24-byte object values, no named stream, no parent-child rows
 * (F-V1X-025); 1.2: flags 0x0A, 48-byte values.
 *
 * RB_V1X_MORE, no fault, adds moved.txt (file 5 of 0x600, empty) in Docs with
 * what it left in the root directory, the folder Safe (0x703) with integrity
 * and kept.bin in it, and a change journal of one cluster. RB_V1X_RARE, no
 * fault, adds to that left.txt (file 1 of 0x704, empty) in Docs with what is
 * left of its removed first folder, and Link (0x705), a folder with a reparse
 * point. RB_V1X_OLD_FOLDER, no fault either, is the plain volume with the ID
 * of Docs on the page of many.bin.
 * RB_V1X_JOURNAL, no fault, adds only an empty change journal of 32 MiB, as
 * Windows makes it (F-V1X-054 (a)); its two faults are a shorter valid data
 * length and another maximum.
 *
 * Return: the image (refs_free()), or NULL when out of memory.
 */
u8 *rb_v1x_volume(u8 minor, int fault, u64 *bytes)
{
	return rb_v1x_volume_of(minor, fault, 1, bytes);
}

/**
 * rb_v1x_volume_of() - the same volume with more room behind the files
 * @minor: 1 or 2
 * @fault: enum rb_v1x_fault
 * @ranges: its length, in ranges of 64 MiB (RB_V1X_BLOCKS); those between the
 *          first and the last have no allocator row yet (F-V1X-044)
 * @bytes: set to the image length
 *
 * Return: the image (refs_free()), or NULL when out of memory.
 */
u8 *rb_v1x_volume_of(u8 minor, int fault, u32 ranges, u64 *bytes)
{
	const u64 n = (u64)ranges * RB_V1X_BLOCKS, len = n * BS;
	const bool rare = fault == RB_V1X_RARE;
	const bool j32 = journal32(fault);
	const bool more = fault == RB_V1X_MORE || rare;
	u8 *vol = refs_zalloc(len), *used = used_blocks(more, rare, j32, n);
	struct ws w = { refs_zalloc(WS_LEN), 0 };
	struct v1x_row rr[14], dr[8], vr[1];
	u8 oref[9][REFLEN], groot[6][REFLEN], *v, *k;
	u8 *s = vol, *sb, *ck;
	u32 i;
	int c;

	if (!vol || !w.buf || !used) {
		refs_free(vol);
		refs_free(w.buf);
		refs_free(used);
		return NULL;
	}
	*bytes = len;

	/* file data (F-V1X-016: real blocks) and the upcase table */
	for (i = 0x200; i <= 0x240; i += 0x10)
		fill(vol, i, 4);
	for (i = 0x250; i <= 0x270; i += 8)
		fill(vol, i, 4);
	if (more) {
		fill(vol, B_KEPT, 3);
		fill(vol, B_JOURNAL, 4);
	}
	for (i = 0; i < REFS_UPCASE_ENTRIES; i++)
		rb_put16(vol + B_UPCASE * BS + 2 * i,
			 i >= 'a' && i <= 'z' ? i - 0x20 : i);

	/* volume table 0x500: row 0x530, the upcase stream (F-V1X-042) */
	{
		static const struct ext e = { 0, 8, B_UPCASE };
		struct stream st = { .e = &e, .n = 1, .csum = true,
				     .no_sum = true };

		k = ws_get(&w, 8);
		rb_put64(k, 0x530);
		v = ws_get(&w, STREAM_LEN);
		stream_table(v, vol, &st);
		vr[0] = (struct v1x_row){ k, 8, v, STREAM_LEN, 0x8 };
		small_table(vol, B_VOLTAB, 0x500, &k_voltab, vr, 1, oref[0]);
	}
	system_dir(&w, vol, more || j32, fault, oref[1]);
	sd_table(&w, vol, oref[2]);

	/* Docs (0x701): own record, Deep, note.txt */
	{
		static const struct ext e = { 0, 4, 0x240 };
		struct stream st = { .e = &e, .n = 1, .size = 5000 };

		struct stream moved = { .owner = 0x701 };
		struct stream left = { .owner = 0x701 };
		u32 nr = 0;

		dr[nr++] = own_row(&w, 0x701, 2, 0x600, "Docs", 0);
		/* moved here, with the ID of its first folder (F-V1X-053) */
		if (more)
			dr[nr++] = id_row(&w, 0x600, 5, "moved.txt");
		dr[nr++] = id_row(&w, 0x701, 1, "note.txt");
		if (rare)
			dr[nr++] = id_row(&w, 0x704, 1, "left.txt");
		dr[nr++] = dir_row(&w, 0x702, "Deep", 0);
		if (rare) {
			dr[nr] = file_row(&w, vol, 0x704, 1, "left.txt", &left,
					  false, A_NONE);
			dr[nr++].flags = 0;
		}
		if (more) {
			dr[nr] = file_row(&w, vol, 0x600, 5, "moved.txt",
					  &moved, false, A_NONE);
			dr[nr++].flags = 0;
		}
		dr[nr++] = file_row(&w, vol, 0x701, 1, "note.txt", &st, false,
				    A_NONE);
		small_table(vol, B_DOCS, 0x701, &k_dir, dr, nr, oref[4]);
		if (fault == RB_V1X_BAD_DIRPAGE)
			flip(vol, B_DOCS, 0x2000);
	}
	deep_dir(&w, vol, fault == RB_V1X_OLD_FOLDER, oref[5]);
	if (more)
		safe_dir(&w, vol, oref[6]);
	if (rare) {
		gone_dir(&w, vol, oref[7]);
		link_dir(&w, vol, oref[8]);
	}

	/* root directory 0x600 (F-V1X-015): own record, 0x20 rows, names */
	{
		static const struct ext ea = { 0, 4, 0x200 };
		static const struct ext eb[2] = { { 0, 4, 0x210 },
						  { 8, 4, 0x220 } };
		static const struct ext ei = { 0, 4, 0x230 };
		static const char *const names[4] = {
			"alpha.txt", "beta.bin", "integrity.bin",
			"streams.txt" };
		struct stream st[4] = {
			{ .e = &ea, .n = 1, .size = 50000 },
			{ .e = eb, .n = 2, .size = 12 * BS, .sparse = true },
			{ .e = &ei, .n = 1, .size = 4 * BS, .csum = true },
			{ .size = 0 } };
		u32 nr = 0;

		rr[nr++] = own_row(&w, 0x600, 5 + more, 0x600, ".", 0);
		for (i = 0; i < 4; i++)
			rr[nr++] = id_row(&w, 0x600, i + 1, names[i]);
		if (more)
			rr[nr++] = forward_row(&w, 0x600, 5, 0x701);
		for (i = 0; i < 4; i++) {
			if (i == 2)
				rr[nr++] = dir_row(&w, 0x701, "Docs", 0);
			if (i == 3 && rare)
				rr[nr++] = dir_row(&w, 0x705, "Link",
						   ATTR_REPARSE);
			if (i == 3 && more)
				rr[nr++] = dir_row(&w, 0x703, "Safe",
						   ATTR_INTEGRITY);
			rr[nr++] = file_row(&w, vol, 0x600, i + 1, names[i],
					    &st[i], false,
					    i == 3 && minor == REFS_MINOR_V12 ?
					    A_INFO : A_NONE);
		}
		small_table(vol, B_ROOTDIR, 0x600, &k_dir, rr, nr, oref[3]);
	}

	object_table(&w, vol, minor, fault, oref, groot[0]);
	/* the other global tables (F-V1X-010) */
	allocators(&w, vol, used, n, groot + 1);
	schema_table(&w, vol, groot[4]);
	parent_table(&w, vol, minor, more ? fault : 0, groot[5]);

	/* two checkpoints (F-V1X-009, F-V1X-028), the second the newer */
	for (c = 0; c < 2; c++) {
		u64 b = c ? B_CKPT1 : B_CKPT0;

		ck = page_header(vol, b, 0);
		rb_put64(ck + 0x08, 2 + c);
		rb_put16(ck + REFS_V1X_CKPT_MAJOR_OFF, 1);
		rb_put16(ck + REFS_V1X_CKPT_MINOR_OFF, minor);
		rb_put32(ck + REFS_V1X_CKPT_SELF_REF_OFF, 0x80);
		rb_put32(ck + REFS_V1X_CKPT_REF_SIZE_OFF, REFLEN);
		rb_put64(ck + REFS_V1X_CKPT_CLOCK_OFF, 2 + c);
		if (fault != RB_V1X_UNCLEAN) {
			rb_put32(ck + REFS_V1X_CKPT_PAYLOAD_OFF, 0x128);
			rb_put32(ck + REFS_V1X_CKPT_PAYLOAD_LEN, 0x20);
		}
		rb_put32(ck + REFS_V1X_CKPT_ROOT_COUNT_OFF, 6);
		for (i = 0; i < 6; i++) {
			rb_put32(ck + REFS_V1X_CKPT_ROOT_LIST_OFF + 4 * i,
				 0x98 + REFLEN * i);
			memcpy(ck + 0x98 + REFLEN * i, groot[i], REFLEN);
		}
		memset(ck + 0x80, 0, REFLEN);	/* zero while summed */
		{
			u64 crc = refs_crc64_nvme(ck, BS);

			put_ref(ck + 0x80, b, NULL);
			rb_put64(ck + 0x80 + REFS_V1X_REF_DIGEST_OFF, crc);
		}
	}
	if (fault == RB_V1X_BAD_CKPT_NEW)
		flip(vol, B_CKPT1, 0x2000);

	/* superblocks at 0x1E, N - 2, N - 3 (F-V1X-007, F-V1X-031) */
	for (c = 0; c < 3; c++) {
		u64 b = c == 0 ? B_SUPB : n - 1 - c;

		sb = vol + b * BS;
		rb_put64(sb, b);
		sb[0x20] = 1;
		memset(sb + REFS_V1X_SUPB_GUID_OFF, 0x3C, 16);
		rb_put64(sb + REFS_V1X_SUPB_KEY_OFF, 1);
		rb_put32(sb + REFS_V1X_SUPB_CKPT_LIST_OFF, 0xA0);
		rb_put32(sb + REFS_V1X_SUPB_CKPT_COUNT_OFF, 2);
		rb_put32(sb + REFS_V1X_SUPB_SELF_REF_OFF, 0xB0);
		rb_put32(sb + REFS_V1X_SUPB_SELF_REF_LEN, REFLEN);
		rb_put64(sb + 0xA0, B_CKPT0);
		rb_put64(sb + 0xA8, B_CKPT1);
		{
			u64 crc = refs_crc64_nvme(sb, BS);

			put_ref(sb + 0xB0, b, NULL);
			rb_put64(sb + 0xB0 + REFS_V1X_REF_DIGEST_OFF, crc);
		}
	}
	if (fault == RB_V1X_BAD_SUPB0)
		flip(vol, B_SUPB, 0x2000);

	/* the VBR and its backup in the last sector (F-V1X-002, F-V1X-025) */
	memcpy(s + REFS_VBR_FSNAME_OFF, REFS_VBR_FSNAME, REFS_VBR_FSNAME_LEN);
	memcpy(s + REFS_VBR_SIG_OFF, REFS_VBR_SIG, REFS_SIG_LEN);
	rb_put16(s + REFS_VBR_LEN_OFF, REFS_VBR_SECTOR_SIZE);
	rb_put64(s + REFS_VBR_SECTORS_OFF, len / 512);
	rb_put32(s + REFS_VBR_SECTOR_SIZE_OFF, 512);
	rb_put32(s + REFS_VBR_SECT_PER_CLUS_OFF, 128);
	s[REFS_VBR_MAJOR_OFF] = 1;
	s[REFS_VBR_MINOR_OFF] = minor;
	rb_put32(s + REFS_VBR_FLAGS_OFF, minor == REFS_MINOR_V11 ? 0 : 0x0A);
	rb_put64(s + REFS_VBR_SERIAL_OFF, 0x0102030405060708ULL);
	rb_vbr_fix_csum(s);
	memcpy(vol + len - 512, s, 512);
	/* after the checksums were taken: a block that no longer matches */
	if (fault == RB_V1X_BAD_DATA_CSUM)
		flip(vol, 0x231, 100);
	refs_free(w.buf);
	refs_free(used);
	return vol;
}

/**
 * rb_v1x_to_4kn() - turn a builder volume into one on 4096-byte sectors
 * @vol: the image of rb_v1x_volume()
 * @bytes: its length
 *
 * Only the sector fields of the VBR change, and the backup is in the last
 * 4096-byte sector (F-WR-092 "4096-byte sectors", V): 16 sectors per
 * 64 KiB cluster, the volume length in 4096-byte sectors, every block
 * where it was.
 */
void rb_v1x_to_4kn(u8 *vol, u64 bytes)
{
	/* the old backup, in the last 512 bytes, goes with the sector */
	memset(vol + bytes - REFS_VBR_SECTOR_4KN, 0, REFS_VBR_SECTOR_4KN);
	rb_put64(vol + REFS_VBR_SECTORS_OFF, bytes / REFS_VBR_SECTOR_4KN);
	rb_put32(vol + REFS_VBR_SECTOR_SIZE_OFF, REFS_VBR_SECTOR_4KN);
	rb_put32(vol + REFS_VBR_SECT_PER_CLUS_OFF, 16);
	rb_vbr_fix_csum(vol);
	memcpy(vol + bytes - REFS_VBR_SECTOR_4KN, vol, REFS_VBR_SECTOR_SIZE);
}
