// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_build_v1x.c - test-only builder of ReFS 1.1 and 1.2 volumes (spec
 * 016 T007), written from docs/format/v1x-differences.md: the VBR, three
 * superblocks, two checkpoints, the six global tables, the object table,
 * the volume table with the upcase stream, two directories with files
 * (plain, sparse, with integrity checksums, with a named stream) and a
 * subdirectory, in 16 KiB blocks with 1.x page headers and references.
 * Content (names, data, serials) is invented. Built only into tests.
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
#define B_OBJTAB	0x40
#define B_ALLOC		0x41	/* 0x41 to 0x43 */
#define B_SCHEMA	0x44
#define B_PARENT	0x45
#define B_VOLTAB	0x50
#define B_ROOTDIR	0x51
#define B_DOCS		0x52
#define B_NOTE		0x53	/* RB_V1X_OLD_FOLDER only */
#define B_UPCASE	0x300	/* 8 blocks */

struct v1x_row {
	const u8 *key;
	u16 klen;
	const u8 *val;
	u32 vlen;
	u16 flags;
};

/* The root selector of a schema (F-V1X-034) */
static u16 selector(u32 schema)
{
	if (schema == 0xE010)
		return 0xE010;
	return schema >= 0xE000 ? 0 : 1;
}

/*
 * An index header at @base + @ih (0x20 bytes, F-V1X-011), the rows from
 * +0x20, 8-aligned, then the key index (full u32 offsets, F-V1X-034).
 * Returns the end of the key index, from @base.
 */
static u32 v1x_node(u8 *base, u32 ih, bool root, const struct v1x_row *r,
		    u32 n)
{
	u8 *h = base + ih;
	u32 pos = REFS_V1X_IHDR_SIZE, i, kidx;
	u32 *offs = refs_zalloc((n ? n : 1) * sizeof(u32));

	if (!offs)
		return 0;
	memset(h, 0, REFS_V1X_IHDR_SIZE);
	for (i = 0; i < n; i++) {
		u32 sz = (0x10 + r[i].klen + r[i].vlen + 7) & ~7U;
		u8 *p = h + pos;

		memset(p, 0, sz);
		rb_put32(p, sz);
		rb_put16(p + 4, 0x10);
		rb_put16(p + 6, r[i].klen);
		rb_put16(p + 8, r[i].flags);
		rb_put16(p + 10, 0x10 + r[i].klen);
		rb_put32(p + 12, r[i].vlen);
		memcpy(p + 0x10, r[i].key, r[i].klen);
		if (r[i].vlen)
			memcpy(p + 0x10 + r[i].klen, r[i].val, r[i].vlen);
		offs[i] = pos;
		pos += sz;
	}
	kidx = pos;
	for (i = 0; i < n; i++)
		rb_put32(h + kidx + 4 * i, offs[i]);
	rb_put32(h, REFS_V1X_IHDR_SIZE);
	rb_put32(h + 4, pos);
	h[REFS_IHDR_NODE_FLAGS_OFF] = root ? REFS_NODE_ROOT : 0;
	rb_put32(h + REFS_IHDR_KIDX_START_OFF, kidx);
	rb_put32(h + REFS_IHDR_ROW_COUNT_OFF, n);
	rb_put32(h + REFS_V1X_IHDR_KIDX_END_OFF, kidx + 4 * n);
	refs_free(offs);
	return ih + kidx + 4 * n;
}

/*
 * An index root at @v (fixed 0x28, a table area of @area bytes, schema
 * twice, the selector, F-V1X-011, F-V1X-034, F-V1X-035) and its node.
 * Returns the length used.
 */
static u32 v1x_iroot(u8 *v, u32 area, u32 schema, u16 integrity, u64 rows,
		     const struct v1x_row *r, u32 n)
{
	u32 ih = 0x28 + area;

	memset(v, 0, ih);
	rb_put32(v, ih);
	rb_put16(v + 4, 0x28);
	rb_put16(v + REFS_V1X_IROOT_SEL_OFF, selector(schema));
	rb_put32(v + REFS_IROOT_SCHEMA_OFF, schema);
	rb_put32(v + REFS_V1X_IROOT_SCHEMA2_OFF, schema);
	rb_put16(v + REFS_V1X_IROOT_INTEGRITY_OFF, integrity);
	rb_put64(v + REFS_IROOT_ROW_COUNT_OFF, rows);
	return v1x_node(v, ih, true, r, n);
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

/* A root page of table @table at @block (F-V1X-005), its reference */
static void root_page(u8 *vol, u64 block, u64 table, u32 schema,
		      const struct v1x_row *r, u32 n, u8 *ref)
{
	u8 *pg = vol + block * BS;

	memset(pg, 0, BS);
	rb_put64(pg, block);
	rb_put64(pg + 0x08, 3);				/* a clock */
	rb_put64(pg + REFS_V1X_HDR_TABLE_OFF, table);
	pg[0x20] = 1;
	v1x_iroot(pg + REFS_V1X_HDR_SIZE, 0x10, schema, 0, n, r, n);
	put_ref(ref, block, pg);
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

/*
 * A stream table value (schema 0x120, 3.4 summary at +0x28, F-V1X-014,
 * F-V1X-016, F-V1X-037): @size, @alloc and @bytes, sparse flag, the
 * extents (with one CRC-64 per block when @csum, F-V1X-020); @zero_sum
 * leaves the summary all zero (the upcase stream, F-V1X-042). Returns the
 * value length.
 */
static u32 stream_table(u8 *v, const u8 *vol, const struct ext *e, u32 n,
			u64 size, u64 alloc, u64 bytes, bool sparse, bool csum,
			bool zero_sum)
{
	struct v1x_row rows[4];
	u8 *vals = refs_zalloc(4 * 0x200);
	u32 i, j, len;

	if (!vals)
		return 0;
	for (i = 0; i < n; i++) {
		u8 *x = vals + i * 0x200;
		u32 dlen = csum ? 8 * e[i].count : 0;

		rb_put64(x + REFS_V1X_EXT_VCN, e[i].vcn);
		rb_put64(x + REFS_V1X_EXT_COUNT, e[i].count);
		rb_put64(x + REFS_V1X_EXT_BLOCK, e[i].block);
		x[0x18] = csum;
		x[REFS_V1X_EXT_CSUM_TYPE] = csum ? REFS_CSUM_CRC64 : 0;
		x[0x1B] = 8;
		rb_put32(x + REFS_V1X_EXT_CSUM_LEN, dlen);
		for (j = 0; csum && j < e[i].count; j++)
			rb_put64(x + REFS_V1X_EXT_SIZE + 8 * j,
				 refs_crc64_nvme(vol + (e[i].block + j) * BS,
						 BS));
		rows[i] = (struct v1x_row){ x, REFS_V1X_EXT_KEY_LEN, x,
					    REFS_V1X_EXT_SIZE + dlen, 0 };
	}
	len = v1x_iroot(v, 0x30, REFS_SCHEMA_STREAM_120,
			csum ? REFS_V1X_INTEGRITY_CRC64 : 0, n, rows, n);
	if (!zero_sum) {
		u8 *a = v + 0x28;

		rb_put32(a, 0x1 | (sparse ? 0x80000000 : 0));
		rb_put64(a + 0x0C, alloc);
		rb_put64(a + 0x14, size);
		rb_put64(a + 0x1C, size);
		rb_put64(a + 0x24, bytes);
	}
	refs_free(vals);
	return len;
}

/*
 * The extent rows of the stream table @v, @len bytes, moved to a leaf page
 * of their own at @block, with the table ID @table; the root keeps one row,
 * the reference to it. Returns the value length.
 */
static u32 stream_leaf(u8 *v, u32 len, u8 *vol, u64 block, u64 table)
{
	u32 area = 0x30, ih = 0x28 + area;
	u8 ref[REFLEN], *pg = vol + block * BS;
	struct v1x_row up = { ref, 0, ref, REFLEN, 0x2 };

	memset(pg, 0, BS);
	rb_put64(pg, block);
	rb_put64(pg + 0x08, 2);				/* a clock */
	rb_put64(pg + REFS_V1X_HDR_TABLE_OFF, table);
	pg[0x20] = 1;
	rb_put32(pg + REFS_V1X_HDR_SIZE, 8);
	memcpy(pg + REFS_V1X_HDR_SIZE + 8, v + ih, len - ih);
	pg[REFS_V1X_HDR_SIZE + 8 + REFS_IHDR_NODE_FLAGS_OFF] = 0;
	put_ref(ref, block, pg);
	len = v1x_node(v, ih, true, &up, 1);
	v[ih + REFS_IHDR_LEVEL_OFF] = 1;
	v[ih + REFS_IHDR_NODE_FLAGS_OFF] = REFS_NODE_ROOT | 0x1;
	rb_put64(v + 0x18, 1);			/* pages below */
	return len;
}

/*
 * A 1.x record (schema 0x110, standard information at +0x28, F-V1X-017,
 * F-V1X-018, F-V1X-037) with attribute rows @r. Returns its length.
 */
static u32 record(u8 *v, bool dir, u64 parent_or_self, u64 fno, u64 size,
		  u64 alloc, const struct v1x_row *r, u32 n)
{
	u8 si[0x80];
	u32 len;

	memset(si, 0, sizeof(si));
	rb_put64(si + REFS_SI_CREATION_OFF, FT + 1);
	rb_put64(si + REFS_SI_WRITE_OFF, FT + 2);
	rb_put64(si + REFS_SI_CHANGE_OFF, FT + 3);
	rb_put64(si + REFS_SI_ACCESS_OFF, FT + 4);
	rb_put32(si + REFS_SI_ATTR_OFF, dir ? 0 : 0x20);
	rb_put64(si + 0x28, parent_or_self);
	rb_put64(si + REFS_V1X_SI_FILENO_OFF, fno);
	rb_put64(si + REFS_V1X_SI_SIZE_OFF, size);
	rb_put64(si + REFS_V1X_SI_ALLOC_OFF, alloc);
	rb_put16(si + REFS_V1X_SI_LINKS_OFF, 1);
	len = v1x_iroot(v, 0x80, REFS_SCHEMA_REC_V1X, 0, n, r, n);
	memcpy(v + 0x28, si, sizeof(si));
	return len;
}

/*
 * A 1.x file record without attribute rows, file number @fno, for tests
 * of the record parser; @v holds at least 0x200 bytes. Returns its length.
 */
u32 rb_v1x_record(u8 *v, u64 fno)
{
	return record(v, false, 0, fno, 0, 0, NULL, 0);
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
		len += 2;	/* 0x80: six bytes, as rb_seed_record() */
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

/* A file-ID row key (F-V1X-043: u16 0x20, u16 0x8000, u32 0, dir, file) */
static void fkey(u8 *k, u64 dir, u64 fno)
{
	memset(k, 0, 24);
	rb_put16(k, 0x20);
	rb_put16(k + 2, 0x8000);
	rb_put64(k + 8, dir);
	rb_put64(k + 16, fno);
}

/*
 * A directory reference (72 bytes, F-V1X-015, F-V1X-036): the
 * subdirectory's object ID at +0x00, +0x08 zero, times, attributes
 */
static void dirref(u8 *v, u64 id)
{
	memset(v, 0, 72);
	rb_put64(v, id);
	rb_put64(v + 0x10, FT + 1);
	rb_put64(v + 0x18, FT + 2);
	rb_put64(v + 0x20, FT + 3);
	rb_put64(v + 0x28, FT + 4);
	rb_put32(v + 0x40, 0x10000000);
}

/* Work space for the tables: values of up to 16 KiB each */
struct ws {
	u8 *buf;
	u32 used;
};

static u8 *ws_get(struct ws *w, u32 len)
{
	u8 *p = w->buf + w->used;

	w->used += (len + 7) & ~7U;
	return p;
}

/* The checksum of block @b changed: a page or data block (faults) */
static void flip(u8 *vol, u64 block, u32 off)
{
	vol[block * BS + off] ^= 0x5A;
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
 * bytes); the volume table 0x500 with the upcase stream (an identity
 * table with a to z upper-cased). 1.1: VBR flags 0, 24-byte object values,
 * no named stream (F-V1X-025); 1.2: flags 0x0A, 48-byte values.
 * RB_V1X_OLD_FOLDER, no fault, has the extent of note.txt in a page written
 * while the file was in the root directory (F-V1X-005).
 *
 * Return: the image (refs_free()), or NULL when out of memory.
 */
u8 *rb_v1x_volume(u8 minor, int fault, u64 *bytes)
{
	const u64 n = RB_V1X_BLOCKS, len = n * BS;
	u8 *vol = refs_zalloc(len);
	struct ws w = { refs_zalloc(64 * BS), 0 };
	struct v1x_row rr[12], dr[8], obr[3], vr[1];
	u8 refs[9][REFLEN], *v, *k;
	u8 *s = vol, *sb, *ck;
	u32 i, l;
	int c;

	if (!vol || !w.buf) {
		refs_free(vol);
		refs_free(w.buf);
		return NULL;
	}
	*bytes = len;

	/* file data (F-V1X-016: real blocks) and the upcase table */
	fill(vol, 0x200, 4);
	fill(vol, 0x210, 4);
	fill(vol, 0x220, 4);
	fill(vol, 0x230, 4);
	fill(vol, 0x240, 4);
	for (i = 0; i < REFS_UPCASE_ENTRIES; i++)
		rb_put16(vol + B_UPCASE * BS + 2 * i,
			 i >= 'a' && i <= 'z' ? i - 0x20 : i);

	/* volume table 0x500: row 0x530, the upcase stream (F-V1X-042) */
	{
		struct ext e = { 0, 8, B_UPCASE };

		k = ws_get(&w, 8);
		memset(k, 0, 8);
		rb_put64(k, 0x530);
		v = ws_get(&w, BS);
		l = stream_table(v, vol, &e, 1, 0, 0, 0, false, true, true);
		vr[0] = (struct v1x_row){ k, 8, v, l, 0x8 };
		root_page(vol, B_VOLTAB, 0x500, 0x150, vr, 1, refs[0]);
	}

	/* Docs (0x701): own record, note.txt */
	{
		struct ext e = { 0, 4, 0x240 };
		struct v1x_row ar[1];
		u8 *sv = ws_get(&w, BS), *ak = ws_get(&w, 16);

		l = stream_table(sv, vol, &e, 1, 5000, 4 * BS, 4 * BS, false,
				 false, false);
		if (fault == RB_V1X_OLD_FOLDER)
			l = stream_leaf(sv, l, vol, B_NOTE, 0x600);
		ar[0] = (struct v1x_row){ ak, akey(ak, l, 0x80, NULL), sv, l,
					  0x8 };
		k = ws_get(&w, 4);
		rb_put16(k, 0x10);
		rb_put16(k + 2, 0);
		v = ws_get(&w, 0x200);
		dr[0] = (struct v1x_row){ k, 4, v,
					  record(v, true, 0x701, 0, 0, 0, NULL, 0),
					  0x8 };
		k = ws_get(&w, 24);
		fkey(k, 0x701, 1);
		v = ws_get(&w, 48);
		dr[1] = (struct v1x_row){ k, 24, v, 48, 0 };
		k = ws_get(&w, 64);
		v = ws_get(&w, BS);
		dr[2] = (struct v1x_row){ k, nkey(k, 1, "note.txt"), v,
					  record(v, false, 0x701, 1, 5000,
						 4 * BS, ar, 1), 0x8 };
		root_page(vol, B_DOCS, 0x701, 0x130, dr, 3, refs[1]);
		if (fault == RB_V1X_BAD_DIRPAGE)
			flip(vol, B_DOCS, 0x2000);
	}

	/* root directory 0x600 (F-V1X-015): own record, 0x20 rows, names */
	{
		static const char *const names[5] = {
			"alpha.txt", "beta.bin", "Docs", "integrity.bin",
			"streams.txt" };
		static const u64 fno[5] = { 1, 2, 0, 3, 4 };
		struct ext ea = { 0, 4, 0x200 };
		struct ext eb[2] = { { 0, 4, 0x210 }, { 8, 4, 0x220 } };
		struct ext ei = { 0, 4, 0x230 };
		u8 info[40];
		u32 nr = 0;

		k = ws_get(&w, 4);
		rb_put16(k, 0x10);
		rb_put16(k + 2, 0);
		v = ws_get(&w, 0x200);
		rr[nr++] = (struct v1x_row){ k, 4, v,
					     record(v, true, 0x600, 0, 0, 0,
						    NULL, 0), 0x8 };
		for (i = 1; i <= 4; i++) {
			k = ws_get(&w, 24);
			fkey(k, 0x600, i);
			v = ws_get(&w, 48);
			rr[nr++] = (struct v1x_row){ k, 24, v, 48, 0 };
		}
		memset(info, 0x49, sizeof(info));
		for (i = 0; i < 5; i++) {
			struct v1x_row ar[2];
			u8 *sv = ws_get(&w, BS), *ak = ws_get(&w, 16);
			u64 size = 0, alloc = 0;
			u32 na = 1;

			k = ws_get(&w, 64);
			v = ws_get(&w, BS);
			if (i == 2) {			/* Docs */
				dirref(v, 0x701);
				rr[nr++] = (struct v1x_row){ k, nkey(k, 2, names[i]),
							     v, 72, 0 };
				continue;
			}
			switch (i) {
			case 0:
				size = 50000;
				alloc = 4 * BS;
				l = stream_table(sv, vol, &ea, 1, size, alloc,
						 alloc, false, false, false);
				break;
			case 1:
				size = 12 * BS;
				alloc = 12 * BS;
				l = stream_table(sv, vol, eb, 2, size, alloc,
						 8 * BS, true, false, false);
				break;
			case 3:
				size = 4 * BS;
				alloc = 4 * BS;
				l = stream_table(sv, vol, &ei, 1, size, alloc,
						 alloc, false, true, false);
				break;
			default:
				l = stream_table(sv, vol, NULL, 0, 0, 0, 0,
						 false, false, false);
				break;
			}
			ar[0] = (struct v1x_row){ ak, akey(ak, l, 0x80, NULL),
						  sv, l, 0x8 };
			if (i == 4 && minor == REFS_MINOR_V12) {
				u8 *nv = ws_get(&w, 0x100), *nk = ws_get(&w, 32);
				u32 nl = rb_value(nv, 0, info, sizeof(info),
						  false);

				ar[1] = (struct v1x_row){ nk,
							  akey(nk, nl, 0xB0,
							       "info"),
							  nv, nl, 0 };
				na = 2;
			}
			rr[nr++] = (struct v1x_row){ k, nkey(k, 1, names[i]), v,
						     record(v, false, 0x600,
							    fno[i], size, alloc,
							    ar, na), 0x8 };
		}
		root_page(vol, B_ROOTDIR, 0x600, 0x130, rr, nr, refs[2]);
	}

	/* object table (F-V1X-013, F-V1X-035): 0x500, 0x600, 0x701 */
	{
		static const u64 ids[3] = { 0x500, 0x600, 0x701 };
		static const int ri[3] = { 0, 2, 1 };
		u32 vl = minor == REFS_MINOR_V11 ? 24 : 48;

		for (i = 0; i < 3; i++) {
			k = ws_get(&w, 16);
			memset(k, 0, 16);
			rb_put64(k + 8, ids[i]);
			v = ws_get(&w, 48);
			memset(v, 0, 48);
			memcpy(v, refs[ri[i]], REFLEN);
			obr[i] = (struct v1x_row){ k, 16, v, vl, 0 };
		}
		root_page(vol, B_OBJTAB, 2, 0xE030, obr, 3, refs[3]);
		if (fault == RB_V1X_BAD_OBJTAB)
			flip(vol, B_OBJTAB, 0x3000);
	}
	/* the other global tables, empty (F-V1X-010) */
	root_page(vol, B_ALLOC, 0x0E, 0xE010, NULL, 0, refs[4]);
	root_page(vol, B_ALLOC + 1, 0x0D, 0xE010, NULL, 0, refs[5]);
	root_page(vol, B_ALLOC + 2, 0x0C, 0xE010, NULL, 0, refs[6]);
	root_page(vol, B_SCHEMA, 0x01, 0xE060, NULL, 0, refs[7]);
	root_page(vol, B_PARENT, 0x03, 0xE040, NULL, 0, refs[8]);

	/* two checkpoints (F-V1X-009, F-V1X-028), the second the newer */
	for (c = 0; c < 2; c++) {
		u64 b = c ? B_CKPT1 : B_CKPT0;
		static const int order[6] = { 3, 4, 5, 6, 7, 8 };

		ck = vol + b * BS;
		rb_put64(ck, b);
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
			memcpy(ck + 0x98 + REFLEN * i, refs[order[i]], REFLEN);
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
