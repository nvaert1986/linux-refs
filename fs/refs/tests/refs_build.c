// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_build.c - test-only builder of valid ReFS metadata from the facts in
 * docs/format/ (VBR, superblock, checkpoint, page references). Field values
 * that the facts name are used as documented; identifiers such as GUIDs,
 * serial numbers and root LCNs are invented.
 */
#include "../refs_ckpt.h"
#include "../refs_crc.h"
#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_volume.h"
#include "refs_build.h"

void rb_put16(u8 *p, u16 v)
{
	p[0] = v;
	p[1] = v >> 8;
}

void rb_put32(u8 *p, u32 v)
{
	rb_put16(p, v);
	rb_put16(p + 2, v >> 16);
}

void rb_put64(u8 *p, u64 v)
{
	rb_put32(p, v);
	rb_put32(p + 4, v >> 32);
}

static const u8 rb_guid[16] = {
	0x10, 0x32, 0x54, 0x76, 0x98, 0xba, 0xdc, 0xfe,
	0x01, 0x23, 0x45, 0x67, 0x0f, 0x1e, 0x2d, 0x3c,
};

/* Page reference size: 0x68 on 3.4/3.7, 0x30 on 3.14 (F-CSUM-008, VD-05) */
/*
 * The examined layouts: 3.4, 3.7, 3.14 with 4 KiB and 64 KiB clusters, then
 * 3.1 with both (spec 011; appended so layouts 0 to 5 keep their numbers)
 */
const struct refs_bparams rb_layouts[RB_NLAYOUTS] = {
	{ 4, 4096, 128 }, { 7, 4096, 128 }, { 14, 4096, 128 },
	{ 4, 65536, 128 }, { 7, 65536, 128 }, { 14, 65536, 128 },
	{ 1, 4096, 128 }, { 1, 65536, 128 },
};

/* The VBR of a volume from rb_volume(), checked. */
int rb_vbr_of(const u8 *vol, const struct refs_bparams *bp, struct refs_vbr *v)
{
	return refs_vbr_parse(vol, REFS_VBR_SECTOR_SIZE, rb_bytes(bp), false, v);
}

u32 rb_ref_size(const struct refs_bparams *bp)
{
	return bp->minor >= 14 ? REFS_REF_SIZE_SMALL : REFS_REF_SIZE_LARGE;
}

/* Self checksum: CRC-32C on 4 KiB clusters, CRC-64 on 64 KiB (F-CSUM-011) */
u8 rb_self_csum_type(const struct refs_bparams *bp)
{
	return bp->cluster_size == 4096 ? REFS_CSUM_CRC32C : REFS_CSUM_CRC64;
}

u64 rb_bytes(const struct refs_bparams *bp)
{
	return bp->clusters * bp->cluster_size;
}

/* A page reference (F-CSUM-002 to F-CSUM-007). */
void rb_pageref(u8 *p, u32 ref_size, const u64 *lcns, unsigned int n,
		u8 type, u64 digest)
{
	unsigned int i;

	memset(p, 0, ref_size);
	for (i = 0; i < n; i++)
		rb_put64(p + REFS_REF_LCN_OFF + 8 * i, lcns[i]);
	p[REFS_REF_CSUM_TYPE_OFF] = type;
	p[REFS_REF_DIGEST_POS_OFF] = REFS_REF_DIGEST_POS;
	rb_put32(p + REFS_REF_DIGEST_LEN_OFF, type == REFS_CSUM_CRC32C ? 4 : 8);
	if (type == REFS_CSUM_CRC32C)
		rb_put32(p + REFS_REF_DIGEST_OFF, digest);
	else
		rb_put64(p + REFS_REF_DIGEST_OFF, digest);
}

/* Recompute the VBR checksum (F-VBR-019) after a change. */
void rb_vbr_fix_csum(u8 *sector)
{
	u16 len = refs_le16(sector + REFS_VBR_LEN_OFF);
	u16 sum = 0;
	unsigned int i;

	if (len > REFS_VBR_SECTOR_SIZE)
		len = REFS_VBR_SECTOR_SIZE;
	for (i = REFS_VBR_CSUM_START; i < len; i++) {
		if (i == REFS_VBR_CSUM_OFF || i == REFS_VBR_CSUM_OFF + 1)
			continue;
		sum = (u16)((sum >> 1) | (sum << 15));
		sum = (u16)(sum + sector[i]);
	}
	rb_put16(sector + REFS_VBR_CSUM_OFF, sum);
}

/* A VBR (F-VBR-001 to F-VBR-024) in a 512-byte sector. */
void rb_vbr(u8 *sector, const struct refs_bparams *bp)
{
	/* F-VBR-020, F-VBR-021; 3.1: 0x0A, flag 0x04 clear (F-V31-003) */
	u32 flags = 0x02 | (bp->minor == REFS_MINOR_31 ? 0x08 :
			    REFS_VBR_FLAG_OLD_OK);

	memset(sector, 0, REFS_VBR_SECTOR_SIZE);
	memcpy(sector + REFS_VBR_FSNAME_OFF, REFS_VBR_FSNAME,
	       REFS_VBR_FSNAME_LEN);
	memcpy(sector + REFS_VBR_SIG_OFF, REFS_VBR_SIG, REFS_SIG_LEN);
	rb_put16(sector + REFS_VBR_LEN_OFF, REFS_VBR_SECTOR_SIZE);
	rb_put64(sector + REFS_VBR_SECTORS_OFF, rb_bytes(bp) / REFS_VBR_SECTOR_SIZE);
	rb_put32(sector + REFS_VBR_SECTOR_SIZE_OFF, REFS_VBR_SECTOR_SIZE);
	rb_put32(sector + REFS_VBR_SECT_PER_CLUS_OFF,
		 bp->cluster_size / REFS_VBR_SECTOR_SIZE);
	sector[REFS_VBR_MAJOR_OFF] = REFS_MAJOR;
	sector[REFS_VBR_MINOR_OFF] = bp->minor;
	if (bp->minor >= 7)
		flags |= 0x20;				/* F-VBR-022 */
	if (bp->minor >= 14) {
		flags |= 0x40;				/* F-VBR-023 */
		rb_put16(sector + 0x2A, REFS_CSUM_CRC64);	/* F-VBR-012 */
		memcpy(sector + 0x48, rb_guid, 16);	/* F-VBR-017 */
	}
	rb_put32(sector + REFS_VBR_FLAGS_OFF, flags);
	rb_put64(sector + REFS_VBR_SERIAL_OFF, 0x1122334455667788ULL);
	/*
	 * small containers so a small volume holds several (F-VBR-016);
	 * Windows writes only 64 MiB, so the parser is told to accept them
	 */
	rb_put64(sector + REFS_VBR_CONT_SIZE_OFF,
		 (u64)RB_CONT_CLUSTERS * bp->cluster_size);
	refs_vbr_any_container_size = true;
	rb_vbr_fix_csum(sector);
}

/* Self checksum of a superblock or checkpoint (F-CSUM-013). */
void rb_self_csum(u8 *clus, u32 size, u32 ref_off, u32 ref_len)
{
	u8 *ref = clus + ref_off;
	u8 saved[REFS_REF_SIZE_LARGE];
	u8 type = ref[REFS_REF_CSUM_TYPE_OFF];

	memcpy(saved, ref, ref_len);
	memset(ref, 0, ref_len);
	if (type == REFS_CSUM_CRC32C) {
		u32 c = refs_crc32c(clus, size);

		memcpy(ref, saved, ref_len);
		rb_put32(ref + REFS_REF_DIGEST_OFF, c);
	} else {
		u64 c = refs_crc64_nvme(clus, size);

		memcpy(ref, saved, ref_len);
		rb_put64(ref + REFS_REF_DIGEST_OFF, c);
	}
}

void rb_supb_fix_csum(u8 *clus, u32 size)
{
	rb_self_csum(clus, size, refs_le32(clus + REFS_SUPB_SELF_REF_OFF),
		     refs_le32(clus + REFS_SUPB_SELF_REF_LEN));
}

void rb_ckpt_fix_csum(u8 *clus, u32 size)
{
	rb_self_csum(clus, size, refs_le32(clus + REFS_CKPT_SELF_REF_OFF),
		     refs_le32(clus + REFS_CKPT_REF_SIZE_OFF));
}

static void rb_header(u8 *clus, const char *sig, u64 lcn)
{
	memcpy(clus + REFS_HDR_SIG_OFF, sig, REFS_SIG_LEN);
	rb_put32(clus + REFS_HDR_VERSION_OFF, REFS_HDR_VERSION);
	rb_put64(clus + REFS_HDR_SELF_LCN_OFF, lcn);
}

/* A superblock copy at @lcn (F-SUPB-001 to F-SUPB-016). */
void rb_supb(u8 *clus, const struct refs_bparams *bp, u64 lcn)
{
	u32 rs = rb_ref_size(bp);

	memset(clus, 0, bp->cluster_size);
	rb_header(clus, REFS_SIG_SUPB, lcn);
	memcpy(clus + REFS_SUPB_GUID_OFF, rb_guid, 16);
	rb_put64(clus + 0x68, 1);					/* F-SUPB-009 */
	rb_put32(clus + REFS_SUPB_CKPT_LIST_OFF, 0xC0);		/* F-SUPB-010 */
	rb_put32(clus + REFS_SUPB_CKPT_COUNT_OFF, REFS_SUPB_CKPT_COUNT);
	rb_put32(clus + REFS_SUPB_SELF_REF_OFF, 0xD0);		/* F-SUPB-012 */
	rb_put32(clus + REFS_SUPB_SELF_REF_LEN, rs);		/* F-SUPB-013 */
	rb_put64(clus + 0xC0, RB_CKPT_LCN0);			/* F-SUPB-014 */
	rb_put64(clus + 0xC8, RB_CKPT_LCN1);
	rb_pageref(clus + 0xD0, rs, &lcn, 1, rb_self_csum_type(bp), 0);
	rb_supb_fix_csum(clus, bp->cluster_size);
}

/*
 * A checkpoint copy at @lcn (F-CKPT-001 to F-CKPT-028) with the root list
 * layout of the version (F-CKPT-020): direct with 0x68-byte references on
 * 3.4/3.7, indirect with 0x30-byte references on 3.14. The roots name
 * invented LCNs with CRC-64 (F-CSUM-012).
 */
void rb_ckpt(u8 *clus, const struct refs_bparams *bp, u64 lcn, u64 clock)
{
	bool v314 = bp->minor >= 14;
	u32 rs = rb_ref_size(bp), self_off, root0, i, j;
	u32 cpp = bp->cluster_size == 4096 ? 4 : 1;
	u64 lcns[REFS_REF_LCNS];

	memset(clus, 0, bp->cluster_size);
	rb_header(clus, REFS_SIG_CHKP, lcn);
	rb_put64(clus + REFS_HDR_CLOCK_OFF, clock);
	if (v314) {
		rb_put16(clus + REFS_CKPT_FMT_MAJOR_OFF, REFS_MAJOR);
		rb_put16(clus + REFS_CKPT_FMT_MINOR_OFF, bp->minor);
	}
	rb_put16(clus + REFS_CKPT_MAJOR_OFF, REFS_MAJOR);
	rb_put16(clus + REFS_CKPT_MINOR_OFF, bp->minor);
	self_off = v314 ? 0xE8 : 0xD0;				/* F-CKPT-006 */
	rb_put32(clus + REFS_CKPT_SELF_REF_OFF, self_off);
	rb_put32(clus + REFS_CKPT_REF_SIZE_OFF, rs);
	rb_put64(clus + REFS_CKPT_CLOCK_OFF, clock);
	rb_put64(clus + 0x68, clock - 1);				/* F-CKPT-009 */
	/* 3.1: flags 0 (F-V31-009) */
	rb_put32(clus + REFS_CKPT_FLAGS_OFF,
		 v314 ? 0x2 | 0x80 | 0x200 | 0x400 | 0x2000 :
		 bp->minor == REFS_MINOR_31 ? 0 : 0x2);
	rb_put32(clus + REFS_CKPT_PAYLOAD_OFF, v314 ? 0x388 : 0x680);
	rb_put32(clus + REFS_CKPT_PAYLOAD_LEN, 0x20);
	rb_put32(clus + REFS_CKPT_ROOT_COUNT_OFF, REFS_CKPT_ROOT_COUNT);

	root0 = v314 ? 0x118 : 0x138;
	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		u32 off = root0 + i * rs;

		if (v314)
			rb_put32(clus + 0xB0 + 4 * i, off);
		else
			rb_put32(clus + REFS_CKPT_ROOT_LIST_OFF + 4 * i, off);
		for (j = 0; j < cpp; j++)
			lcns[j] = 0x1000 + 0x10 * i + j;
		rb_pageref(clus + off, rs, lcns, cpp, REFS_CSUM_CRC64, 0);
	}
	if (v314) {
		rb_put32(clus + REFS_CKPT_ROOT_LIST_OFF, 0xB0);
		rb_put32(clus + REFS_CKPT_ROOT_ARRAY_LEN_OFF, 0x38);
		rb_put32(clus + 0xA4, 0x3A8);			/* F-CKPT-017 */
		rb_put32(clus + 0xA8, 0x48);
		clus[0x3A8] = 0x48;
	}
	rb_pageref(clus + self_off, rs, &lcn, 1, rb_self_csum_type(bp), 0);
	rb_ckpt_fix_csum(clus, bp->cluster_size);
}

/*
 * A volume holding the metadata up to the checkpoint: VBR and backup VBR
 * (F-VBR-026), three superblocks, two checkpoints. Free with refs_free().
 */
u32 rb_page_size(const struct refs_bparams *bp)
{
	return bp->cluster_size == 4096 ? REFS_PAGE_SIZE_4K : REFS_PAGE_SIZE_64K;
}

u32 rb_cpp(const struct refs_bparams *bp)
{
	return rb_page_size(bp) / bp->cluster_size;
}

/*
 * A root page turned into an embedded root (F-REC-002): the bytes from its
 * index root (+0x50) to the end of its key index. Returns the length.
 */
u32 rb_embed_root(u8 *out, const u8 *page)
{
	const u8 *ir = page + REFS_HDR_SIZE;
	u32 ihdr = refs_le32(ir + REFS_IROOT_IHDR_OFF);
	u32 len = ihdr + refs_le32(ir + ihdr + REFS_IHDR_KIDX_END_OFF);

	memcpy(out, ir, len);
	return len;
}

static u32 align8(u32 x)
{
	return (x + 7) & ~7U;
}

/* Bytes a row takes in the row area (8-aligned) */
static u32 rb_row_size(const struct rb_row *r)
{
	if (r->flags & REFS_ROW_FLAG_COMPACT)
		return align8(r->vlen);
	return align8(align8(REFS_ROW_HDR_SIZE + r->klen) + r->vlen);
}

/*
 * A B+ tree page (F-BTREE-001 to F-BTREE-045): header, index root when @ir
 * is given (root page), index header, rows in the given order and a key
 * index naming the live ones in that order. Returns the free space left.
 */
u32 rb_page(u8 *page, const struct refs_bparams *bp, const u64 *lcns,
	    u64 table_id, u8 level, const struct rb_iroot *ir,
	    const struct rb_row *rows, u32 n)
{
	u32 size = rb_page_size(bp), cpp = rb_cpp(bp);
	u32 h = REFS_HDR_SIZE + (ir ? RB_IROOT_SIZE : 8);
	u32 pos, ks, live = 0, i;
	u8 *ih = page + h;

	memset(page, 0, size);
	memcpy(page + REFS_HDR_SIG_OFF, REFS_SIG_PAGE, REFS_SIG_LEN);
	rb_put32(page + REFS_HDR_VERSION_OFF, REFS_HDR_VERSION);
	rb_put32(page + REFS_HDR_VOLSIG_OFF, RB_VOLSIG);
	rb_put64(page + REFS_HDR_CLOCK_OFF, 1);
	for (i = 0; i < cpp; i++)
		rb_put64(page + REFS_HDR_SELF_LCN_OFF + 8 * i, lcns[i]);
	rb_put64(page + REFS_HDR_TABLE_LO_OFF, table_id);
	rb_put32(page + REFS_PAGE_IHDR_PTR_OFF, h - REFS_HDR_SIZE);

	if (ir) {
		u8 *r = page + REFS_HDR_SIZE;

		rb_put16(r + REFS_IROOT_FIXED_SIZE_OFF, REFS_IROOT_MIN_FIXED);
		rb_put32(r + 0x08, 1);				/* F-BTREE-019 */
		rb_put32(r + REFS_IROOT_SCHEMA_OFF, ir->schema);
		rb_put32(r + 0x10, ir->schema);			/* F-BTREE-021 */
		rb_put32(r + 0x14, 2);				/* F-BTREE-022 */
		rb_put64(r + REFS_IROOT_PAGES_BELOW_OFF, ir->pages_below);
		rb_put64(r + REFS_IROOT_ROW_COUNT_OFF, ir->rows);
	}

	pos = REFS_IHDR_SIZE;
	for (i = 0; i < n; i++) {
		u32 voff = align8(REFS_ROW_HDR_SIZE + rows[i].klen);
		u32 rsize = rb_row_size(&rows[i]);
		u8 *r = ih + pos;

		if (rows[i].flags & REFS_ROW_FLAG_COMPACT) {
			memcpy(r, rows[i].val, rows[i].vlen);
			rb_put16(r + REFS_ROW_FLAGS_OFF, rows[i].flags);
			pos += rsize;
			continue;
		}
		rb_put32(r + REFS_ROW_SIZE_OFF, rsize);
		rb_put16(r + REFS_ROW_KEY_OFF_OFF, REFS_ROW_HDR_SIZE);
		rb_put16(r + REFS_ROW_KEY_LEN_OFF, rows[i].klen);
		rb_put16(r + REFS_ROW_FLAGS_OFF, rows[i].flags);
		rb_put16(r + REFS_ROW_VAL_OFF_OFF, voff);
		rb_put32(r + REFS_ROW_VAL_LEN_OFF, rows[i].vlen);
		if (rows[i].klen)
			memcpy(r + REFS_ROW_HDR_SIZE, rows[i].key, rows[i].klen);
		if (rows[i].vlen)
			memcpy(r + voff, rows[i].val, rows[i].vlen);
		pos += rsize;
	}
	ks = align8(pos);
	pos = REFS_IHDR_SIZE;
	for (i = 0; i < n; i++) {
		u32 rsize = rb_row_size(&rows[i]);

		if (!rows[i].dead)
			rb_put32(ih + ks + 4 * live++, 0xFFFF0000U | pos);
		pos += rsize;
	}
	rb_put32(ih + REFS_IHDR_ROWS_START_OFF, REFS_IHDR_SIZE);
	rb_put32(ih + REFS_IHDR_ROWS_END_OFF, pos);
	rb_put32(ih + 0x08, size - h - ks - 4 * live);	/* F-BTREE-028 */
	ih[REFS_IHDR_LEVEL_OFF] = level;
	ih[REFS_IHDR_NODE_FLAGS_OFF] = (level ? REFS_NODE_INNER : 0) |
				       (ir ? REFS_NODE_ROOT : 0);
	rb_put32(ih + REFS_IHDR_KIDX_START_OFF, ks);
	rb_put32(ih + REFS_IHDR_ROW_COUNT_OFF, live);
	rb_put32(ih + REFS_IHDR_KIDX_END_OFF, ks + 4 * live);
	return size - h - ks - 4 * live;
}

/* A 0x30-byte reference to @page with its CRC-64 (F-CSUM-012, F-CSUM-014) */
void rb_page_ref(u8 *ref, u32 ref_size, const struct refs_bparams *bp,
		 const u8 *page, const u64 *lcns)
{
	rb_pageref(ref, ref_size, lcns, rb_cpp(bp), REFS_CSUM_CRC64,
		   refs_crc64_nvme(page, rb_page_size(bp)));
}

/* Store @page at real LCNs on @vol */
void rb_put_page(u8 *vol, const struct refs_bparams *bp, const u64 *lcns,
		 const u8 *page)
{
	u32 i, cs = bp->cluster_size;

	for (i = 0; i < rb_cpp(bp); i++)
		memcpy(vol + lcns[i] * cs, page + i * cs, cs);
}

/* Replace root @idx of a checkpoint and repair its checksum */
void rb_ckpt_set_root(u8 *clus, const struct refs_bparams *bp,
		      unsigned int idx, const u8 *ref)
{
	u32 rs = rb_ref_size(bp), off;

	if (bp->minor >= 14)
		off = refs_le32(clus + 0xB0 + 4 * idx);
	else
		off = refs_le32(clus + REFS_CKPT_ROOT_LIST_OFF + 4 * idx);
	memcpy(clus + off, ref, REFS_REF_SIZE_SMALL);
	memset(clus + off + REFS_REF_SIZE_SMALL, 0, rs - REFS_REF_SIZE_SMALL);
	rb_ckpt_fix_csum(clus, bp->cluster_size);
}

/* Container table value length: 0xA0 (4 KiB) or 0xE0 (64 KiB) (F-CONT-010) */
u32 rb_cont_vlen(const struct refs_bparams *bp)
{
	return bp->cluster_size == 4096 ? 0xA0 : 0xE0;
}

/* Key and value of a container row (F-CONT-002 to F-CONT-010) */
void rb_cont_row(u8 *key, u8 *val, const struct refs_bparams *bp, u64 id,
		 u64 start, u64 len, u32 nranges)
{
	u32 vlen = rb_cont_vlen(bp);

	memset(key, 0, REFS_CONT_KEY_LEN);
	rb_put64(key + REFS_CONT_KEY_ID_OFF, id);
	memcpy(key + REFS_CONT_KEY_TAIL_OFF, REFS_CONT_KEY_TAIL, 8);
	memset(val, 0, vlen);
	rb_put64(val + REFS_CONT_ID_OFF, id);
	rb_put64(val + 0x08, 0x100000000ULL);			/* F-CONT-004 */
	rb_put64(val + REFS_CONT_CLUSTERS_OFF, RB_CONT_CLUSTERS);
	rb_put32(val + REFS_CONT_RANGE_COUNT_OFF, nranges);
	rb_put64(val + vlen - REFS_CONT_RANGE_SIZE, start);
	rb_put64(val + vlen - REFS_CONT_RANGE_SIZE + 8, len);
}

/* Containers of the synthetic volume: ID, real start, length */
const u64 rb_conts[RB_NCONTS][3] = {
	{ 2, RB_CONT2_START, 8 },
	{ 3, RB_CONT3_START, RB_CONT3_LEN },
};

/* Two more containers in volumes of RB_BIG_CLUSTERS clusters or more */
static const u64 rb_conts_big[2][3] = {
	{ 4, RB_CONT4_START, RB_CONT_CLUSTERS },
	{ 5, RB_CONT5_START, RB_CONT5_LEN },
};

/* Containers of a layout's volume */
u32 rb_nconts(const struct refs_bparams *bp)
{
	return RB_NCONTS + (bp->clusters >= RB_BIG_CLUSTERS ? 2 : 0);
}

static const u64 *rb_cont(const struct refs_bparams *bp, u32 i)
{
	return i < RB_NCONTS ? rb_conts[i] : rb_conts_big[i - RB_NCONTS];
}

/* LCNs of the page at slot @slot of the metadata area (real LCNs) */
void rb_slot_lcns(const struct refs_bparams *bp, u32 slot, u64 *lcns)
{
	u32 i, cpp = rb_cpp(bp);

	for (i = 0; i < REFS_REF_LCNS; i++)
		lcns[i] = i < cpp ? RB_PAGE_AREA + slot * cpp + i : 0;
}

/* Compressed container 4 (spec 013 T004): the laid-out stream and rows */
#define RB_CZ_MAXHDR	64
struct rb_czlay {
	const struct rb_cz *z;
	u8 *stream;
	u64 slen;
	u32 nr;
	u64 rstart[REFS_CONT_MAX_RANGES];
	u64 rlen[REFS_CONT_MAX_RANGES];
	u64 rreal[REFS_CONT_MAX_RANGES];
	u64 roff[REFS_CONT_MAX_RANGES];
	u32 nhdr;
	u8 *hval[RB_CZ_MAXHDR];
	u32 hlen[RB_CZ_MAXHDR];
	u8 bval[0x38];
};

static u32 rb_pop64(u64 x)
{
	u32 n = 0;

	for (; x; x &= x - 1)
		n++;
	return n;
}

static u64 cz_total(const struct refs_bparams *bp, const struct rb_cz *z)
{
	return (u64)rb_pop64(z->bitmap) * bp->cluster_size;
}

static u8 cz_pat(u64 x)
{
	return (u8)(x * 131 + (x >> 8) * 7 + 0x5A);
}

static u32 cz_ulen(u64 total, u64 u)
{
	u64 left = total - u * RB_CZ_UNIT;

	return left < RB_CZ_UNIT ? left : RB_CZ_UNIT;
}

/* Byte @b of the dense data: literals, a run of one byte, five literals */
static u8 cz_dense(u64 total, u64 b)
{
	u64 u = b / RB_CZ_UNIT, off = b % RB_CZ_UNIT;
	u32 ulen = cz_ulen(total, u);

	if (off < 4096 || off + 5 >= ulen)
		return cz_pat(b);
	return cz_pat(u * RB_CZ_UNIT + 4095);
}

/* The byte a reader must return: byte @b of container 4's cluster @coff */
u8 rb_cz_byte(const struct refs_bparams *bp, const struct rb_cz *z, u64 coff,
	      u32 b)
{
	u64 d = rb_pop64(z->bitmap & ((1ULL << coff) - 1));

	return cz_dense(cz_total(bp, z), d * bp->cluster_size + b);
}

static bool cz_compressed(u64 total, u64 u)
{
	return !(u % 2) && cz_ulen(total, u) == RB_CZ_UNIT;
}

/* An LZ4 length beyond the token's nibble (255s, then the rest) */
static u32 lz4_len(u8 *p, u32 n)
{
	u32 k = 0;

	for (; n >= 255; n -= 255)
		p[k++] = 255;
	p[k++] = n;
	return k;
}

/*
 * Unit @u as one raw LZ4 block (F-FEAT-048): 4096 literals, a match of
 * offset 1 up to five bytes before the end, five literals; @cut makes it
 * decode one byte short
 */
static u32 cz_lz4(u8 *out, u64 total, u64 u, bool cut)
{
	u32 ulen = cz_ulen(total, u), m = ulen - 4096 - 5 - cut, k = 0, i;
	u64 b0 = u * RB_CZ_UNIT;

	out[k++] = 0xFF;
	k += lz4_len(out + k, 4096 - 15);
	for (i = 0; i < 4096; i++)
		out[k++] = cz_dense(total, b0 + i);
	out[k++] = 1;
	out[k++] = 0;
	k += lz4_len(out + k, m - 4 - 15);
	out[k++] = 0x50;
	for (i = ulen - 5; i < ulen; i++)
		out[k++] = cz_dense(total, b0 + i);
	return k;
}

static void zblock(u8 *p, u32 size, u32 type, bool last)
{
	u32 h = size << 3 | type << 1 | last;

	p[0] = h;
	p[1] = h >> 8;
	p[2] = h >> 16;
}

/*
 * Unit @u as one ZSTD frame (F-FEAT-048): single segment, 4-byte content
 * size, no checksum; a raw block of 4096 bytes, an RLE block, a raw block
 * of five bytes; @cut makes the blocks one byte short of the content size
 */
static u32 cz_zstd(u8 *out, u64 total, u64 u, bool cut)
{
	u32 ulen = cz_ulen(total, u), m = ulen - 4096 - 5 - cut, k = 0, i;
	u64 b0 = u * RB_CZ_UNIT;

	rb_put32(out, 0xFD2FB528);
	out[4] = 0xA0;
	rb_put32(out + 5, ulen);
	k = 9;
	zblock(out + k, 4096, 0, false);
	k += 3;
	for (i = 0; i < 4096; i++)
		out[k++] = cz_dense(total, b0 + i);
	zblock(out + k, m, 1, false);
	k += 3;
	out[k++] = cz_dense(total, b0 + 4095);
	zblock(out + k, 5, 0, true);
	k += 3;
	for (i = ulen - 5; i < ulen; i++)
		out[k++] = cz_dense(total, b0 + i);
	return k;
}

static void cz_free(struct rb_czlay *l)
{
	u32 i;

	for (i = 0; i < l->nhdr; i++)
		refs_free(l->hval[i]);
	refs_free(l->stream);
	memset(l, 0, sizeof(*l));
}

static void cz_key(u8 *k, u32 idx, u32 type)
{
	memset(k, 0, 16);
	rb_put64(k, 4);
	rb_put32(k + 8, idx);
	rb_put32(k + 12, type);
}

/* The stream, the headers, the bitmap and the ranges of @z */
static int cz_layout(const struct refs_bparams *bp, const struct rb_cz *z,
		     struct rb_czlay *l)
{
	u32 cs = bp->cluster_size, nunits, u, h, r, k;
	u64 total = cz_total(bp, z), pos = 0, sc, at;
	u32 *ends, dsize;
	u64 *csums;
	u16 type;

	memset(l, 0, sizeof(*l));
	l->z = z;
	nunits = (total + RB_CZ_UNIT - 1) / RB_CZ_UNIT;
	type = z->sum == RB_CZ_SUM_NONE ? REFS_CZ_CSUM_NONE :
	       z->sum == RB_CZ_SUM_CRC64 ? REFS_CZ_CSUM_CRC64 :
	       REFS_CZ_CSUM_CRC32C;
	dsize = type == REFS_CZ_CSUM_NONE ? 0 :
		type == REFS_CZ_CSUM_CRC64 ? 8 : 4;
	if (!nunits || !z->uph || !z->nranges ||
	    z->nranges > REFS_CONT_MAX_RANGES)
		return -EINVAL;
	l->nhdr = (nunits + z->uph - 1) / z->uph;
	if (l->nhdr > RB_CZ_MAXHDR)
		return -EINVAL;
	l->stream = refs_zalloc((size_t)RB_CZ_STREAM_MAX * cs);
	ends = refs_zalloc(nunits * 4);
	csums = refs_zalloc(nunits * 8);
	if (!l->stream || !ends || !csums)
		goto nomem;
	for (u = 0; u < nunits; u++) {
		u8 *out = l->stream + pos;
		u32 n;

		if (pos + RB_CZ_UNIT > (u64)RB_CZ_STREAM_MAX * cs)
			goto inval;
		if (cz_compressed(total, u) && z->format == 2)
			n = cz_zstd(out, total, u, !u && z->fault == RB_CZ_DECODE);
		else if (cz_compressed(total, u))
			n = cz_lz4(out, total, u, !u && z->fault == RB_CZ_DECODE);
		else
			for (n = 0; n < cz_ulen(total, u); n++)
				out[n] = cz_dense(total, u * RB_CZ_UNIT + n);
		csums[u] = z->sum == RB_CZ_SUM_CRC64 ? refs_crc64_nvme(out, n) :
			   refs_crc32c(out, n);
		pos += n;
		ends[u] = pos;
	}
	l->slen = pos;
	if (z->fault == RB_CZ_HDR_ODDLEN && cz_ulen(total, nunits - 1) < 1024)
		goto inval;
	if (z->fault == RB_CZ_UNIT_CSUM)
		csums[0] ^= 1;
	if (z->fault == RB_CZ_UNIT_ORDER && nunits > 1)
		ends[1] = ends[0] - 1;

	/* headers (type 7, F-FEAT-035) */
	for (h = 0; h < l->nhdr; h++) {
		u32 u0 = h * z->uph, n = nunits - u0 < z->uph ? nunits - u0 :
								 z->uph;
		u32 vlen = REFS_CZ_HDR_SIZE + (4 + dsize) * n;
		u64 ulen = 0, s0 = u0 ? ends[u0 - 1] : 0;
		bool last = h == l->nhdr - 1;
		u8 *v = refs_zalloc(vlen);

		if (!v)
			goto nomem;
		l->hval[h] = v;
		l->hlen[h] = vlen;
		for (k = 0; k < n; k++)
			ulen += cz_ulen(total, u0 + k);
		cz_key(v, h, REFS_CZ_ROW_HEADER);
		rb_put64(v + REFS_CZ_HDR_USTART_OFF, (u64)u0 * RB_CZ_UNIT +
			 (h == 1 && z->fault == RB_CZ_HDR_GAP ? RB_CZ_UNIT : 0));
		if (last && z->fault == RB_CZ_HDR_ODDLEN)
			ulen -= 512;
		rb_put64(v + REFS_CZ_HDR_ULEN_OFF, ulen);
		rb_put64(v + REFS_CZ_HDR_SSTART_OFF, s0);
		rb_put64(v + REFS_CZ_HDR_SLEN_OFF, ends[u0 + n - 1] - s0);
		rb_put32(v + REFS_CZ_HDR_FLAGS_OFF,
			 (dsize && (h || z->fault != RB_CZ_HDR_FLAGS) ?
			  REFS_CZ_HDR_F_CSUMS : 0) |
			 (last && ulen % RB_CZ_UNIT ? REFS_CZ_HDR_F_SHORT : 0));
		if (!h && z->fault == RB_CZ_HDR_SHORTVAL)
			l->hlen[h] = vlen - 4;
		rb_put32(v + REFS_CZ_HDR_UNITS_OFF, n +
			 (!h && z->fault == RB_CZ_HDR_UNITS));
		rb_put32(v + REFS_CZ_HDR_SIZE_OFF, REFS_CZ_HDR_SIZE);
		rb_put16(v + REFS_CZ_HDR_CSUM_OFF, type);
		for (k = 0; k < n; k++) {
			u8 *d = v + REFS_CZ_HDR_SIZE + 4 * n + dsize * k;

			rb_put32(v + REFS_CZ_HDR_SIZE + 4 * k, ends[u0 + k]);
			if (dsize == 4)
				rb_put32(d, csums[u0 + k]);
			else if (dsize == 8)
				rb_put64(d, csums[u0 + k]);
		}
	}

	/* the bitmap (type 3) */
	cz_key(l->bval, 0, REFS_CZ_ROW_BITMAP);
	l->bval[REFS_CZ_BM_ONE_OFF] = 1;
	rb_put64(l->bval + REFS_CZ_BM_FIRST_OFF, 4ULL * 2 * RB_CONT_CLUSTERS +
		 (z->fault == RB_CZ_BM_FIRST));
	rb_put64(l->bval + REFS_CZ_BM_BITS_OFF, RB_CONT_CLUSTERS);
	l->bval[REFS_CZ_BM_DATA_OFF_OFF] = REFS_CZ_BM_DATA_OFF;
	rb_put64(l->bval + REFS_CZ_BM_DATA_OFF, z->bitmap);

	/* the ranges: pieces of the stream, in reverse order in container 5 */
	sc = (l->slen + cs - 1) / cs;
	l->nr = z->nranges;
	if (sc < l->nr || sc > RB_CZ_STREAM_MAX)
		goto inval;
	for (r = 0, at = 0; r < l->nr; r++) {
		l->rlen[r] = sc / l->nr + (r < sc % l->nr);
		l->roff[r] = at;
		at += l->rlen[r];
	}
	for (r = l->nr, at = RB_CZ_STREAM_START; r-- > 0;) {
		l->rreal[r] = at;
		l->rstart[r] = at + RB_CONT5_VDELTA;
		at += l->rlen[r];
	}
	if (z->fault == RB_CZ_TARGET)
		l->rstart[0] = 4ULL * 2 * RB_CONT_CLUSTERS;
	if (z->fault == RB_CZ_STREAM_LONG) {
		if (l->rlen[l->nr - 1] < 2)
			goto inval;
		l->rlen[l->nr - 1]--;
	}
	refs_free(ends);
	refs_free(csums);
	return 0;
nomem:
	refs_free(ends);
	refs_free(csums);
	cz_free(l);
	return -ENOMEM;
inval:
	refs_free(ends);
	refs_free(csums);
	cz_free(l);
	return -EINVAL;
}

/* Container 4's row as compressed and compacted (F-FEAT-027, F-FEAT-034) */
static void cz_row(u8 *val, const struct refs_bparams *bp,
		   const struct rb_czlay *l)
{
	u32 vlen = rb_cont_vlen(bp), r;

	rb_put32(val + REFS_CONT_FLAGS_OFF,
		 REFS_CONT_FLAG_COMPRESSED | REFS_CONT_FLAG_COMPACTED);
	rb_put16(val + REFS_CONT_CZ_FORMAT_OFF, l->z->format);
	rb_put32(val + REFS_CONT_CZ_UNIT_OFF, RB_CZ_UNIT);
	rb_put16(val + REFS_CONT_CZ_UPH_OFF, l->z->uph);
	rb_put16(val + REFS_CONT_CZ_CSUM_OFF,
		 l->z->fault == RB_CZ_CSUM_TYPE ? 9 :
		 l->z->sum == RB_CZ_SUM_NONE ? REFS_CZ_CSUM_NONE :
		 l->z->sum == RB_CZ_SUM_CRC64 ? REFS_CZ_CSUM_CRC64 :
		 REFS_CZ_CSUM_CRC32C);
	rb_put32(val + REFS_CONT_RANGE_COUNT_OFF, l->nr);
	memset(val + vlen - REFS_CONT_RANGE_SIZE, 0, REFS_CONT_RANGE_SIZE);
	for (r = 0; r < l->nr; r++) {
		u8 *p = val + vlen - (l->nr - r) * REFS_CONT_RANGE_SIZE;

		rb_put64(p, l->rstart[r]);
		rb_put64(p + 8, l->rlen[r]);
	}
}

/* The stream into container 5's clusters */
static void cz_put_stream(u8 *vol, const struct refs_bparams *bp,
			  const struct rb_czlay *l)
{
	u32 cs = bp->cluster_size, r;

	for (r = 0; r < l->nr; r++) {
		u64 from = l->roff[r] * cs, n = l->rlen[r] * cs;

		if (from >= l->slen)
			continue;
		if (n > l->slen - from)
			n = l->slen - from;
		memcpy(vol + l->rreal[r] * cs, l->stream + from, n);
	}
}

/*
 * Root 10's rows for @l: bitmap (type 3), its copy as type 5 (or a second
 * type 3 row, index 1, for RB_CZ_BM_TWICE), headers
 */
static u32 cz_rows(struct rb_czlay *l, struct rb_row *rows, u8 *b5)
{
	int f = l->z->fault;
	u32 n = 0, h;

	memcpy(b5, l->bval, sizeof(l->bval));
	rb_put32(b5 + REFS_CZ_KEY_TYPE_OFF, f == RB_CZ_BM_TWICE ? 3 : 5);
	if (f == RB_CZ_BM_TWICE)
		rb_put32(b5 + REFS_CZ_KEY_INDEX_OFF, 0);
	if (f == RB_CZ_BM_INDEX)
		rb_put32(l->bval + REFS_CZ_KEY_INDEX_OFF, 1);
	if (f != RB_CZ_BM_MISSING)
		rows[n++] = (struct rb_row){ l->bval, 16, l->bval,
					     sizeof(l->bval), 0, false };
	rows[n++] = (struct rb_row){ b5, 16, b5, sizeof(l->bval), 0, false };
	for (h = 0; h < l->nhdr && f != RB_CZ_NO_HDRS; h++) {
		if (!h && f == RB_CZ_HDR_MISSING)
			continue;
		rows[n++] = (struct rb_row){ l->hval[h], 16, l->hval[h],
					     l->hlen[h], 0, false };
		if (!h && f == RB_CZ_HDR_TWICE) {
			rows[n] = rows[n - 1];
			n++;
		}
	}
	return n;
}

/* A container table page at @slot with table ID @tid; its reference */
static void rb_cont_table(u8 *vol, u8 *page, const struct refs_bparams *bp,
			  u32 slot, u64 tid, u8 *ref, u64 ncompressed,
			  u32 cont4_flags, u8 cont4_slot,
			  const struct rb_czlay *cz)
{
	u8 keys[RB_NCONTS + 2][REFS_CONT_KEY_LEN], vals[RB_NCONTS + 2][0xE0];
	struct rb_row rows[RB_NCONTS + 2] = {};
	u32 i, n = rb_nconts(bp);
	struct rb_iroot ir = { REFS_SCHEMA_CONTAINER, 0, n };
	u64 lcns[REFS_REF_LCNS];

	for (i = 0; i < n; i++) {
		const u64 *c = rb_cont(bp, i);

		rb_cont_row(keys[i], vals[i], bp, c[0], c[1], c[2], 1);
		if (c[0] == 4)		/* F-FEAT-027 */
			rb_put32(vals[i] + REFS_CONT_FLAGS_OFF, cont4_flags);
		if (c[0] == 4)		/* F-CONT-010: the slot area */
			vals[i][REFS_CONT_FIXED_SIZE] = cont4_slot;
		if (c[0] == 4 && cz)
			cz_row(vals[i], bp, cz);
		rows[i].key = keys[i];
		rows[i].klen = REFS_CONT_KEY_LEN;
		rows[i].val = vals[i];
		rows[i].vlen = rb_cont_vlen(bp);
	}
	rb_slot_lcns(bp, slot, lcns);
	rb_page(page, bp, lcns, tid, 0, &ir, rows, n);
	/* the root area's compressed-container count (F-FEAT-029) */
	rb_put64(page + REFS_HDR_SIZE + REFS_IROOT_MIN_FIXED +
		 REFS_CONT_AREA_COMPRESSED_OFF, ncompressed);
	rb_put_page(vol, bp, lcns, page);
	rb_page_ref(ref, REFS_REF_SIZE_SMALL, bp, page, lcns);
}

/*
 * A volume holding the metadata up to the checkpoint: VBR and backup VBR
 * (F-VBR-026), three superblocks, two checkpoints, and both container
 * tables (roots 7 and 8, real LCNs, F-CKPT-036, F-CKPT-037). Free with
 * refs_free().
 */
static u8 *rb_volume_base(const struct refs_bparams *bp, u64 ncompressed,
			  u32 cont4_flags, u8 cont4_slot,
			  const struct rb_czlay *cz)
{
	u32 cs = bp->cluster_size;
	u64 bytes = rb_bytes(bp);
	u8 *vol = refs_zalloc(bytes), *page = refs_zalloc(rb_page_size(bp));
	u8 ref7[REFS_REF_SIZE_SMALL], ref8[REFS_REF_SIZE_SMALL];
	unsigned int c;

	if (!vol || !page) {
		refs_free(vol);
		refs_free(page);
		return NULL;
	}
	rb_vbr(vol, bp);
	memcpy(vol + bytes - REFS_VBR_SECTOR_SIZE, vol, REFS_VBR_SECTOR_SIZE);
	rb_supb(vol + REFS_SUPB_LCN * cs, bp, REFS_SUPB_LCN);
	rb_supb(vol + (bp->clusters - 2) * cs, bp, bp->clusters - 2);
	rb_supb(vol + (bp->clusters - 3) * cs, bp, bp->clusters - 3);
	rb_cont_table(vol, page, bp, RB_SLOT_CONT, 0x0B, ref7, ncompressed,
		      cont4_flags, cont4_slot, cz);
	rb_cont_table(vol, page, bp, RB_SLOT_CONT2, 0x0C, ref8, ncompressed,
		      cont4_flags, cont4_slot, cz);
	for (c = 0; c < 2; c++) {
		u64 lcn = c ? RB_CKPT_LCN1 : RB_CKPT_LCN0;
		u8 *ck = vol + lcn * cs;

		rb_ckpt(ck, bp, lcn, c ? RB_CKPT_CLOCK1 : RB_CKPT_CLOCK0);
		rb_ckpt_set_root(ck, bp, REFS_ROOT_CONTAINER, ref7);
		rb_ckpt_set_root(ck, bp, REFS_ROOT_CONTAINER2, ref8);
	}
	refs_free(page);
	return vol;
}

/* A volume from rb_volume() as a memory device. */
int rb_volume_dev(const struct refs_bparams *bp, struct refs_dev **out)
{
	u8 *vol = rb_volume(bp);
	int ret;

	if (!vol)
		return -ENOMEM;
	ret = refs_memdev_create(vol, rb_bytes(bp), out);
	refs_free(vol);
	return ret;
}

/* 16-byte object-table style key: high u64 zero, then the ID (F-OBJ-002) */
void rb_obj_key(u8 *key, u64 id)
{
	memset(key, 0, 16);
	rb_put64(key + 8, id);
}

/* Value of the leaf row for @id in rb_tree() trees */
u64 rb_tree_val(u64 id)
{
	return id ^ 0x5A5A5A5AULL;
}

/*
 * A B+ tree over @n IDs (ascending), built bottom up: leaves of up to
 * @per_leaf rows, inner nodes of up to @per_inner children whose
 * separators are the child's last key and whose last row is the empty
 * key with flag 0x0002 (F-BTREE-046, F-BTREE-055, F-BTREE-056). Pages go
 * to consecutive real LCNs from @first_lcn in build order (leaves first,
 * root last). @fault injects one defect (enum rb_fault). Writes the root
 * reference to @root_ref and the page count to @npages.
 */
int rb_tree_build(u8 *vol, const struct rb_tree_args *a, u8 *root_ref,
		  u32 *npages)
{
	const struct refs_bparams *bp = a->bp;
	u64 first_lcn = a->first_lcn, table_id = a->table_id;
	u32 schema = a->schema, n = a->n, per_leaf = a->per_leaf;
	u32 per_inner = a->per_inner;
	const u64 *ids = a->ids;
	int fault = a->fault;
	u32 cpp = rb_cpp(bp), psize = rb_page_size(bp);
	u32 cnt = (n + per_leaf - 1) / per_leaf, total = 0, i, j, level = 0;
	u8 *page = refs_zalloc(psize);
	u8 (*refs)[REFS_REF_SIZE_SMALL] = refs_zalloc(cnt * REFS_REF_SIZE_SMALL + 1);
	u64 *lastid = refs_zalloc(cnt * sizeof(u64) + 1);
	u8 (*keys)[16] = refs_zalloc(RB_TREE_MAX_ROWS * 16);
	u8 (*vals)[RB_TREE_MAX_VAL] =
		refs_zalloc(RB_TREE_MAX_ROWS * RB_TREE_MAX_VAL);
	struct rb_row *rows = refs_zalloc(RB_TREE_MAX_ROWS * sizeof(*rows));
	u8 leaf0[REFS_REF_SIZE_SMALL];
	int ret = -ENOMEM;

	if (!page || !refs || !lastid || !keys || !vals || !rows || !n ||
	    per_leaf > RB_TREE_MAX_ROWS || per_inner > RB_TREE_MAX_ROWS ||
	    per_inner < 2)
		goto out;

	/* leaves */
	for (i = 0; i < cnt; i++) {
		u32 k = n - i * per_leaf < per_leaf ? n - i * per_leaf : per_leaf;
		bool root = cnt == 1;
		struct rb_iroot ir = { schema, 0, n };
		u64 lcns[REFS_REF_LCNS] = {}, real[REFS_REF_LCNS] = {};

		for (j = 0; j < k; j++) {
			u64 id = ids[i * per_leaf + j];

			u32 vlen = 8;

			rb_obj_key(keys[j], id);
			if (a->val)
				a->val(a->ctx, id, vals[j], &vlen);
			else
				rb_put64(vals[j], rb_tree_val(id));
			rows[j] = (struct rb_row){ keys[j], 16, vals[j], vlen, 0,
						   false };
		}
		if (fault == RB_FAULT_LEAF_FLAG && i == 0)
			rows[0].flags = 0x0004;
		if (fault == RB_FAULT_LEAF_ORDER && i == 0 && k > 1) {
			struct rb_row tmp = rows[0];

			rows[0] = rows[1];
			rows[1] = tmp;
		}
		lastid[i] = ids[i * per_leaf + k - 1];
		if (first_lcn + (total + 1) * cpp >
		    (a->limit_lcn ? a->limit_lcn : bp->clusters)) {
			ret = -ENOSPC;
			goto out;
		}
		for (j = 0; j < cpp; j++) {
			real[j] = first_lcn + total * cpp + j;
			lcns[j] = real[j] + a->vdelta;
		}
		rb_page(page, bp, lcns, table_id, 0, root ? &ir : NULL, rows, k);
		rb_put_page(vol, bp, real, page);
		rb_page_ref(refs[i], REFS_REF_SIZE_SMALL, bp, page, lcns);
		if (!i)
			memcpy(leaf0, refs[0], REFS_REF_SIZE_SMALL);
		total++;
	}

	/* inner levels, until one page is left */
	while (cnt > 1) {
		u32 up = (cnt + per_inner - 1) / per_inner;

		level++;
		for (i = 0; i < up; i++) {
			u32 k = cnt - i * per_inner < per_inner ?
				cnt - i * per_inner : per_inner;
			bool root = up == 1;
			u32 pages_below = 0;
			struct rb_iroot ir = { schema, 0, n };
			u64 lcns[REFS_REF_LCNS] = {}, real[REFS_REF_LCNS] = {};

			for (j = 0; j < k; j++) {
				u32 c = i * per_inner + j;
				bool last = j == k - 1;

				rb_obj_key(keys[j], lastid[c]);
				memcpy(vals[j], refs[c], REFS_REF_SIZE_SMALL);
				rows[j] = (struct rb_row){ keys[j], last ? 0 : 16,
							   vals[j],
							   REFS_REF_SIZE_SMALL,
							   last ? REFS_ROW_FLAG_LAST : 0,
							   false };
			}
			/*
			 * Last row of a non-rightmost node: the parent's
			 * separator for this node, which is the subtree's
			 * last key here (F-BTREE-046, F-BTREE-061).
			 */
			if (a->keyed_last && i < up - 1) {
				u64 id = lastid[i * per_inner + k - 1];

				if (fault == RB_FAULT_LAST_KEY_WRONG && i == 0)
					id--;
				rb_obj_key(keys[k - 1], id);
				rows[k - 1].klen = 16;
			}
			if (fault == RB_FAULT_LAST_KEY_RIGHTMOST && !root &&
			    i == up - 1) {
				rb_obj_key(keys[k - 1], lastid[i * per_inner + k - 1]);
				rows[k - 1].klen = 16;
			}
			if (root) {
				pages_below = total;
				/*
				 * a count below the rows: one above them is
				 * allowed (an upper bound, F-BTREE-024)
				 */
				if (fault == RB_FAULT_ROWS && n)
					n--;
				if (fault == RB_FAULT_PAGES)
					pages_below++;
				if (fault == RB_FAULT_LAST_FLAG)
					rows[k - 1].flags = 0;
				if (fault == RB_FAULT_EARLY_LAST)
					rows[0].flags = REFS_ROW_FLAG_LAST;
				if (fault == RB_FAULT_REF_LEN)
					rows[0].vlen = 0x28;
				if (fault == RB_FAULT_DUP_CHILD && k > 1)
					memcpy(vals[1], vals[0], REFS_REF_SIZE_SMALL);
				if (fault == RB_FAULT_SEPARATOR) {
					/* below the child's last key */
					rb_obj_key(keys[0], lastid[i * per_inner] - 1);
				}
				/* a child two levels down */
				if (fault == RB_FAULT_SKIP_LEVEL && level > 1)
					memcpy(vals[0], leaf0, REFS_REF_SIZE_SMALL);
				ir.pages_below = pages_below;
				ir.rows = n;
			}
			lastid[i] = lastid[i * per_inner + k - 1];
			if (first_lcn + (total + 1) * cpp >
		    (a->limit_lcn ? a->limit_lcn : bp->clusters)) {
				ret = -ENOSPC;
				goto out;
			}
			for (j = 0; j < cpp; j++) {
				real[j] = first_lcn + total * cpp + j;
				lcns[j] = real[j] + a->vdelta;
			}
			rb_page(page, bp, lcns, table_id, level, root ? &ir : NULL,
				rows, k);
			rb_put_page(vol, bp, real, page);
			rb_page_ref(refs[i], REFS_REF_SIZE_SMALL, bp, page, lcns);
			total++;
		}
		cnt = up;
	}
	memcpy(root_ref, refs[0], REFS_REF_SIZE_SMALL);
	*npages = total;
	ret = 0;
out:
	refs_free(page);
	refs_free(refs);
	refs_free(lastid);
	refs_free(keys);
	refs_free(vals);
	refs_free(rows);
	return ret;
}

/* rb_tree_build() with real LCNs and 8-byte values */
int rb_tree(u8 *vol, const struct refs_bparams *bp, u64 first_lcn,
	    u64 table_id, u32 schema, const u64 *ids, u32 n, u32 per_leaf,
	    u32 per_inner, int fault, u8 *root_ref, u32 *npages)
{
	struct rb_tree_args a = {
		.bp = bp, .first_lcn = first_lcn, .table_id = table_id,
		.schema = schema, .ids = ids, .n = n, .per_leaf = per_leaf,
		.per_inner = per_inner, .fault = fault,
		.keyed_last = fault >= RB_FAULT_KEYED,
	};

	return rb_tree_build(vol, &a, root_ref, npages);
}

/* Objects of the synthetic volumes (IDs as in F-OBJ-018 to F-OBJ-023) */
const u64 rb_obj_ids[RB_MAX_OBJ] = {
	0x500, 0x520, 0x530, 0x600, 0x701, 0x702, 0x703, 0x704,
};

/* Schema of an object's table: 0x150, 0x140 or a directory (0x130) */
u32 rb_obj_schema(u64 id)
{
	if (id == 0x7 || id == 0x8)
		return 0xE090;			/* F-OBJ-013 */
	return id == 0x500 ? 0x150 : id == 0x530 ? 0x140 : 0x130;
}

/* Directories carry an 8-byte payload (F-OBJ-011) */
bool rb_obj_has_payload(u64 id)
{
	return rb_obj_schema(id) == 0x130;
}

struct rb_objctx {
	const struct refs_bparams *bp;
	const u64 *ids;
	u32 n;
	u8 refs[RB_MAX_ALLOBJ][REFS_REF_SIZE_SMALL];
};

/* A run of free real LCNs in a container, for rb_place() */
struct rb_region {
	u64 next;
	u64 end;
	u64 vdelta;
};

/* Build a row tree in the first region with room; Return: 0 or errno */
static int rb_place(u8 *vol, struct rb_region *rg, int nrg,
		    struct rb_tree_args *a, const struct rb_row *rows, u32 n,
		    u8 *ref)
{
	u32 np = 0;
	int i, ret = -ENOSPC;

	for (i = 0; i < nrg; i++) {
		a->first_lcn = rg[i].next;
		a->limit_lcn = rg[i].end;
		a->vdelta = rg[i].vdelta;
		ret = rb_tree_rows(vol, a, rows, n, ref, &np);
		if (ret == -ENOSPC)
			continue;
		if (!ret)
			rg[i].next += (u64)np * rb_cpp(a->bp);
		else
			refs_warn("builder: table 0x%llx not built (%d)",
				  (unsigned long long)a->table_id, ret);
		return ret;
	}
	refs_warn("builder: no room for table 0x%llx",
		  (unsigned long long)a->table_id);
	return ret;
}

/*
 * Upcase table objects 0x7 and 0x8 (F-NS-023, F-OBJ-013), each with its
 * fault (enum rb_uc_fault); refs to their roots in @ref7 and @ref8.
 */
static int rb_upcase_objects(u8 *vol, const struct refs_bparams *bp,
			     struct rb_region *rg, int nrg, int f7, int f8,
			     u8 *ref7, u8 *ref8)
{
	u8 *keys = refs_zalloc((RB_UC_ROWS + 1) * 4);
	struct rb_row *rows = refs_zalloc((RB_UC_ROWS + 1) * sizeof(*rows));
	u16 *map = refs_zalloc(RB_UC_BYTES);
	u8 *tab = refs_zalloc(RB_UC_BYTES), cnt[4];
	struct rb_tree_args a = { .bp = bp, .schema = 0xE090, .per_inner = 32 };
	u32 i, n;
	int c, ret = -ENOMEM;

	if (!keys || !rows || !map || !tab)
		goto out;
	/* pieces of 341 on 4 KiB volumes, 5,461 on 64 KiB (F-NS-032) */
	a.per_leaf = rb_page_size(bp) == REFS_PAGE_SIZE_4K ? 40 : 10;
	for (c = 0; c < 2; c++) {
		int f = c ? f8 : f7;

		rb_upcase_map(map);
		if (f == RB_UC_ASCII)
			map['.'] = 'A';
		else if (f == RB_UC_SURR)
			map[0xD800] = 0xD801;
		else if (f == RB_UC_IDEM)
			map[0xE0] = 0xE1;
		else if (f == RB_UC_THREE)
			map[0xE1] = 0xC0;
		else if (f == RB_UC_TO_ASCII)
			map[0x2024] = '.';
		for (i = 0; i < RB_UC_BYTES / 2; i++)
			rb_put16(tab + 2 * i, map[i]);
		n = rb_upcase_rows(keys, rows, tab, cnt, c ? f8 : f7,
				   bp->cluster_size == 4096 ? 341 : 5461);
		a.table_id = c ? 0x8 : 0x7;
		ret = rb_place(vol, rg, nrg, &a, rows, n, c ? ref8 : ref7);
		if (ret)
			goto out;
	}
out:
	refs_free(keys);
	refs_free(rows);
	refs_free(map);
	refs_free(tab);
	return ret;
}

/*
 * Object table value (F-OBJ-003 to F-OBJ-012): 3.4/3.7 layout with the
 * payload at 0xC8 and 240/248 bytes, 3.14 layout with the payload at 0x50
 * and 80/88 bytes.
 */
static void rb_obj_value(void *ctx, u64 id, u8 *buf, u32 *len)
{
	struct rb_objctx *oc = ctx;
	bool v314 = oc->bp->minor >= 14, pl = rb_obj_has_payload(id);
	u32 pl_off = v314 ? 0x50 : 0xC8, i;

	*len = (v314 ? 80 : 240) + (pl ? 8 : 0);
	memset(buf, 0, *len);
	rb_put32(buf + REFS_OBJ_FORMAT_OFF, REFS_OBJ_FORMAT);
	rb_put32(buf + REFS_OBJ_POS_A_OFF, REFS_OBJ_POS_A);
	rb_put32(buf + 0x0C, 0x30);				/* F-OBJ-006 */
	rb_put32(buf + REFS_OBJ_PAYLOAD_OFF, pl_off);
	rb_put32(buf + REFS_OBJ_PAYLOAD_LEN, pl ? 8 : 0);
	rb_put64(buf + 0x18, 0x1234);				/* F-OBJ-009 */
	for (i = 0; i < oc->n; i++)
		if (oc->ids[i] == id)
			memcpy(buf + REFS_OBJ_ROOT_FROM_A + REFS_OBJ_POS_A,
			       oc->refs[i], REFS_REF_SIZE_SMALL);
	if (pl)
		rb_put64(buf + pl_off, id == 0x600 ? 1 : id);
}

/*
 * A volume as rb_volume_base() plus objects: one small tree per object and
 * the object table with its second copy (roots 0 and 5), all virtually
 * addressed inside container 3 (F-CONT-012). Free with refs_free().
 */
static int rb_ns_directories(u8 *vol, const struct refs_bparams *bp,
			     struct rb_region *rg, int nrg, const u64 *ids,
			     u32 nids, u8 (*refs)[48], int fault);

/*
 * Directory objects of namespace volumes: the system directory 0x520
 * (F-OBJ-019, empty here), the root 0x600 and three subdirectories
 */
const u64 rb_ns_dirs[RB_NS_NDIRS] = { 0x520, 0x600, 0x701, 0x702, 0x703 };

bool rb_ns_is_dir(u64 id)
{
	u32 i;

	for (i = 0; i < RB_NS_NDIRS; i++)
		if (rb_ns_dirs[i] == id)
			return true;
	return false;
}

u8 *rb_volume_ex(const struct refs_bparams *bp, const struct rb_vol_opts *o)
{
	static const u64 row_ids[2] = { 1, 2 };
	struct rb_vol_opts def = { .nobj = 3, .per_leaf = 8 };
	struct rb_objctx *oc;
	struct rb_czlay *cz = NULL;
	struct rb_tree_args a = {};
	u8 *vol, ref[2][REFS_REF_SIZE_SMALL];
	u64 next = RB_CONT3_START, ids[RB_MAX_ALLOBJ];
	u32 i, np, nids = 0, ndef, cs = bp->cluster_size;
	int c;

	if (!o)
		o = &def;
	if (o->nobj > RB_MAX_OBJ)
		return NULL;
	if (o->cz) {
		cz = refs_zalloc(sizeof(*cz));
		if (!cz || bp->clusters < RB_BIG_CLUSTERS ||
		    cz_layout(bp, o->cz, cz)) {
			refs_free(cz);
			return NULL;
		}
	}
	vol = rb_volume_base(bp, o->csigns & REFS_VOL_SIGN_COUNT ? 1 : 0,
			     o->cont4_flags, o->cont4_slot, cz);
	oc = refs_zalloc(sizeof(*oc));
	if (!vol || !oc)
		goto fail;
	if (cz)
		cz_put_stream(vol, bp, cz);
	if (o->ns) {
		ids[nids++] = 0x7;
		ids[nids++] = 0x8;
	}
	if (o->ns && o->ns_dirs && o->nobj > 3)
		goto fail;
	for (i = 0; i < o->nobj; i++)
		if (!(o->ns_dirs && rb_ns_is_dir(rb_obj_ids[i])))
			ids[nids++] = rb_obj_ids[i];
	if (o->ns && o->ns_dirs)
		for (i = 0; i < RB_NS_NDIRS; i++)
			ids[nids++] = rb_ns_dirs[i];
	/* the object table is in ID order (F-OBJ-002) */
	for (i = 1; i < nids; i++)
		for (ndef = i; ndef > 0 && ids[ndef - 1] > ids[ndef]; ndef--) {
			u64 t = ids[ndef];

			ids[ndef] = ids[ndef - 1];
			ids[ndef - 1] = t;
		}
	oc->bp = bp;
	oc->ids = ids;
	oc->n = nids;
	a.bp = bp;
	a.vdelta = RB_CONT3_VDELTA;

	/* each other object's own tree: one leaf with two rows */
	for (i = 0; i < nids; i++) {
		if (ids[i] == 0x7 || ids[i] == 0x8 ||
		    (o->ns_dirs && rb_ns_is_dir(ids[i])))
			continue;
		a.first_lcn = next;
		a.table_id = ids[i];
		a.schema = rb_obj_schema(ids[i]);
		a.ids = row_ids;
		a.n = 2;
		a.per_leaf = 8;
		a.per_inner = 8;
		if (rb_tree_build(vol, &a, oc->refs[i], &np))
			goto fail;
		next += np * rb_cpp(bp);
	}
	/* namespace: the upcase table objects, in containers 4 and 5 first */
	if (o->ns) {
		struct rb_region rg[3];
		u64 n2 = 2 * RB_CONT_CLUSTERS;
		int nrg = 0;

		if (bp->clusters >= RB_BIG_CLUSTERS) {
			rg[nrg++] = (struct rb_region){ RB_CONT4_START,
				RB_CONT4_START + RB_CONT_CLUSTERS,
				4 * n2 - RB_CONT4_START };
			rg[nrg++] = (struct rb_region){ RB_CONT5_START,
				RB_CONT5_START + RB_CONT5_LEN,
				5 * n2 - RB_CONT5_START };
		}
		rg[nrg++] = (struct rb_region){ next,
			RB_CONT3_START + RB_CONT3_LEN, RB_CONT3_VDELTA };
		if (rb_upcase_objects(vol, bp, rg, nrg, o->uc_fault,
				      o->uc_fault2, oc->refs[0], oc->refs[1]))
			goto fail;
		if (o->ns_dirs &&
		    rb_ns_directories(vol, bp, rg, nrg, ids, nids, oc->refs,
				      o->ns_fault))
			goto fail;
		next = rg[nrg - 1].next;
	}
	a.limit_lcn = 0;
	a.keyed_last = false;
	/* the object table and its copy */
	for (c = 0; c < 2; c++) {
		a.first_lcn = next;
		a.table_id = c ? REFS_TID_OBJECT2 : REFS_TID_OBJECT;
		a.schema = REFS_SCHEMA_OBJECT;
		a.ids = ids;
		a.n = nids - (c && o->nobj2 ? o->nobj - o->nobj2 : 0);
		/* a namespace volume keeps its object table in one page */
		a.per_leaf = o->ns && o->per_leaf < nids ? nids : o->per_leaf;
		a.per_inner = 8;
		a.val = rb_obj_value;
		a.ctx = oc;
		if (rb_tree_build(vol, &a, ref[c], &np))
			goto fail;
		next += np * rb_cpp(bp);
	}
	/*
	 * The other global tables (F-CKPT-030 to F-CKPT-041): empty leaf
	 * roots with their table ID and schema, root 12 at a real LCN, the
	 * rest virtual in container 3.
	 */
	for (i = 0; !o->no_globals && i < REFS_CKPT_ROOT_COUNT; i++) {
		const struct refs_global_root *g = &refs_global_roots[i];
		struct rb_iroot ir = { g->schema, 0, 0 };
		u64 real[REFS_REF_LCNS], lcns[REFS_REF_LCNS] = {};
		u8 *page, gref[REFS_REF_SIZE_SMALL];
		u32 j, cpp = rb_cpp(bp);

		if (i == REFS_ROOT_OBJECT || i == REFS_ROOT_OBJECT2 ||
		    i == REFS_ROOT_CONTAINER || i == REFS_ROOT_CONTAINER2)
			continue;
		if (g->real) {
			rb_slot_lcns(bp, RB_SLOT_ROOT12, real);
			memcpy(lcns, real, sizeof(lcns));
		} else {
			for (j = 0; j < cpp; j++) {
				real[j] = next + j;
				lcns[j] = real[j] + RB_CONT3_VDELTA;
			}
			next += cpp;
			if (next > RB_CONT3_START + RB_CONT3_LEN)
				goto fail;
		}
		page = refs_zalloc(rb_page_size(bp));
		if (!page)
			goto fail;
		if (i == RB_ROOT_REFCOUNT && o->rc_rows) {
			ir.rows = o->rc_n;
			rb_page(page, bp, lcns, g->table_id, 0, &ir, o->rc_rows,
				o->rc_n);
		} else if (i == RB_ROOT_PARENT && o->pc_rows) {
			ir.rows = o->pc_n;
			rb_page(page, bp, lcns, g->table_id, 0, &ir, o->pc_rows,
				o->pc_n);
		} else if (i == REFS_ROOT_COMPRESSION && cz) {
			struct rb_row *rows;
			u8 b5[sizeof(cz->bval)];

			rows = refs_zalloc((RB_CZ_MAXHDR + 3) * sizeof(*rows));
			if (!rows) {
				refs_free(page);
				goto fail;
			}
			ir.rows = cz_rows(cz, rows, b5);
			rb_page(page, bp, lcns, g->table_id, 0, &ir, rows,
				ir.rows);
			refs_free(rows);
		} else if (i == REFS_ROOT_COMPRESSION &&
			   (o->csigns & REFS_VOL_SIGN_ROOT10)) {
			/* one compression header row (F-FEAT-029): invented */
			static const u8 k[16] = { 3, 0, 0, 0, 0, 0, 0, 0,
						  0, 0, 0, 0, 7 };
			struct rb_row row = { k, sizeof(k), k, 8, 0, false };

			ir.rows = 1;
			rb_page(page, bp, lcns, g->table_id, 0, &ir, &row, 1);
		} else {
			rb_page(page, bp, lcns, g->table_id, 0, &ir, NULL, 0);
		}
		rb_put_page(vol, bp, real, page);
		rb_page_ref(gref, REFS_REF_SIZE_SMALL, bp, page, lcns);
		refs_free(page);
		for (c = 0; c < 2; c++) {
			u64 lcn = c ? RB_CKPT_LCN1 : RB_CKPT_LCN0;

			rb_ckpt_set_root(vol + lcn * cs, bp, i, gref);
		}
	}
	if (next > RB_CONT3_START + RB_CONT3_LEN) {
		refs_warn("builder: container 3 full");
		goto fail;
	}
	for (c = 0; c < 2; c++) {
		u64 lcn = c ? RB_CKPT_LCN1 : RB_CKPT_LCN0;

		rb_ckpt_set_root(vol + lcn * cs, bp, REFS_ROOT_OBJECT, ref[0]);
		rb_ckpt_set_root(vol + lcn * cs, bp, REFS_ROOT_OBJECT2, ref[1]);
	}
	refs_free(oc);
	if (cz)
		cz_free(cz);
	refs_free(cz);
	return vol;
fail:
	refs_free(oc);
	if (cz)
		cz_free(cz);
	refs_free(cz);
	refs_free(vol);
	return NULL;
}

/* The default synthetic volume: three objects in a one-page object table */
u8 *rb_volume(const struct refs_bparams *bp)
{
	return rb_volume_ex(bp, NULL);
}

int rb_volume_ex_dev(const struct refs_bparams *bp,
		     const struct rb_vol_opts *o, struct refs_dev **out)
{
	u8 *vol = rb_volume_ex(bp, o);
	int ret;

	if (!vol)
		return -ENOMEM;
	ret = refs_memdev_create(vol, rb_bytes(bp), out);
	refs_free(vol);
	return ret;
}

/* Record schemas of a layout (F-REC-003, F-REC-004) */
u32 rb_rec_schema(const struct refs_bparams *bp, bool dir)
{
	if (bp->minor >= 14)
		return dir ? REFS_SCHEMA_DIRREC_314 : REFS_SCHEMA_FILE_314;
	if (bp->minor >= 7)
		return dir ? REFS_SCHEMA_DIRREC_37 : REFS_SCHEMA_FILE_37;
	if (bp->minor == REFS_MINOR_31)		/* F-V31-006 */
		return dir ? REFS_SCHEMA_DIRREC_31 : REFS_SCHEMA_FILE_31;
	return dir ? REFS_SCHEMA_DIRREC_34 : REFS_SCHEMA_FILE_34;
}

/*
 * A file or directory record (F-REC-002, F-REC-009 to F-REC-026): an index
 * root of fixed size 0x28 with the schema of the layout, the standard
 * information from @src (raw attributes, times, sizes, reparse tag, file
 * number, link count) and an empty index header at +0xA8. Writes RB_REC_LEN
 * bytes.
 */
void rb_record(u8 *val, const struct refs_bparams *bp, bool dir,
	       const struct refs_record *src)
{
	u8 *si = val + REFS_REC_STDINFO_OFF, *ih = val + REFS_REC_IHDR_OFF;

	memset(val, 0, RB_REC_LEN);
	rb_put32(val + REFS_IROOT_IHDR_OFF, REFS_REC_IHDR_OFF);
	rb_put16(val + REFS_IROOT_FIXED_SIZE_OFF, REFS_IROOT_MIN_FIXED);
	rb_put32(val + 0x08, 1);				/* F-BTREE-019 */
	rb_put32(val + REFS_IROOT_SCHEMA_OFF, rb_rec_schema(bp, dir));
	rb_put32(val + 0x10, rb_rec_schema(bp, dir));		/* F-BTREE-021 */
	rb_put32(val + 0x14, 2);				/* F-BTREE-022 */
	rb_put64(si + REFS_SI_CREATION_OFF, src->t.creation);
	rb_put64(si + REFS_SI_WRITE_OFF, src->t.write);
	rb_put64(si + REFS_SI_CHANGE_OFF, src->t.change);
	rb_put64(si + REFS_SI_ACCESS_OFF, src->t.access);
	rb_put32(si + REFS_SI_ATTR_OFF, src->attributes_raw);
	rb_put32(si + REFS_SI_FLAGS_OFF, src->flags_raw);
	rb_put64(si + 0x28, 0x2A2A);				/* F-REC-016 */
	rb_put64(si + REFS_SI_SIZE_OFF, src->size);
	rb_put64(si + REFS_SI_ALLOC_OFF, src->alloc_size);
	rb_put32(si + REFS_SI_REPARSE_OFF, src->reparse_tag);
	/* directories on 3.4/3.7 hold another counter here (F-REC-022) */
	rb_put64(si + REFS_SI_FILENO_OFF,
		 dir ? (bp->minor < 14 ? 3 : 0) : src->file_number);
	if (!dir) {	/* F-REC-023: 0 except in files moved on 3.4 */
		rb_put64(si + REFS_SI_ORIG_FILENO_OFF, src->orig_number);
		rb_put64(si + REFS_SI_ORIG_DIR_OFF, src->orig_dir);
	}
	rb_put32(si + REFS_SI_LINKS_OFF, src->link_count);
	rb_put32(ih + REFS_IHDR_ROWS_START_OFF, REFS_IHDR_SIZE);
	rb_put32(ih + REFS_IHDR_ROWS_END_OFF, REFS_IHDR_SIZE);
	rb_put32(ih + REFS_IHDR_KIDX_START_OFF, REFS_IHDR_SIZE);
	rb_put32(ih + REFS_IHDR_KIDX_END_OFF, REFS_IHDR_SIZE);
}

/*
 * A record whose table is the node of a root page (spec 005): the record
 * header and standard information of rb_record(), then the page's index
 * header, rows and key index moved to +0xA8 (row offsets are relative to
 * the index header, so they stay valid), with the root's counters. Leaf
 * roots give a one-level record, inner roots a multi-level one whose child
 * pages are those of the page's tree. Returns the value length.
 */
u32 rb_record_from_root(u8 *out, const u8 *page, const struct refs_bparams *bp,
			bool dir, const struct refs_record *src)
{
	const u8 *ir = page + REFS_HDR_SIZE;
	const u8 *ih = ir + refs_le32(ir + REFS_IROOT_IHDR_OFF);
	u32 end = refs_le32(ih + REFS_IHDR_KIDX_END_OFF);

	rb_record(out, bp, dir, src);
	memcpy(out + REFS_REC_IHDR_OFF, ih, end);
	rb_put64(out + REFS_IROOT_PAGES_BELOW_OFF,
		 refs_le64(ir + REFS_IROOT_PAGES_BELOW_OFF));
	rb_put64(out + REFS_IROOT_ROW_COUNT_OFF,
		 refs_le64(ir + REFS_IROOT_ROW_COUNT_OFF));
	return REFS_REC_IHDR_OFF + end;
}

/*
 * An attribute value with the resident layout (F-REC-043 to F-REC-054,
 * F-STRM-006): flags, body length, body offset 0x0C, data offset 0x30,
 * sizes, data at +0x3C. For flags 0x10000000 @size is the stream's size
 * and the stream ID goes in place of data (pass it in @data as 4 bytes;
 * body length 0x68, F-STRM-016). Returns the value length.
 */
u32 rb_value(u8 *v, u32 flags, const u8 *data, u32 size, bool data_attr)
{
	u32 alloc = (size + 7) & ~7U, len;
	bool ref = flags == 0x10000000;

	len = ref ? 0x0C + 0x68 : 0x3C + alloc;
	memset(v, 0, len);
	rb_put32(v, flags);
	rb_put32(v + 0x04, len - 0x0C);
	rb_put16(v + 0x08, 0x0C);
	rb_put32(v + 0x0C, 0x30);
	rb_put64(v + 0x18, alloc);
	rb_put64(v + 0x20, size);
	rb_put64(v + 0x28, size);
	rb_put64(v + 0x30, alloc);
	if (data_attr)
		rb_put32(v + 0x38, 2);			/* F-REC-053 */
	if (ref)
		memcpy(v + 0x3C, data, 4);
	else if (size)
		memcpy(v + 0x3C, data, size);
	return len;
}

/* Byte @off of real cluster @real_lcn in builder data volumes */
u8 rb_data_byte(u64 real_lcn, u32 off)
{
	return (u8)(real_lcn * 151 + off * 7 + (off >> 9) * 3 + 1);
}

/* Fill clusters with the data pattern of rb_data_byte() */
void rb_data_fill(u8 *vol, const struct refs_bparams *bp, u64 real_lcn,
		  u32 count)
{
	u32 cs = bp->cluster_size, i, j;

	for (i = 0; i < count; i++)
		for (j = 0; j < cs; j++)
			vol[(real_lcn + i) * cs + j] = rb_data_byte(real_lcn + i, j);
}

/* "Old data" that unwritten extents must never return (F-REC-085) */
void rb_fill_marker(u8 *vol, const struct refs_bparams *bp, u64 real_lcn,
		    u32 count)
{
	memset(vol + real_lcn * bp->cluster_size, 0xEE,
	       (size_t)count * bp->cluster_size);
}

/*
 * A compact extent row (F-BTREE-049, F-REC-063 to F-REC-067): LCN, flags,
 * length, start VCN, count, then @dlen bytes of digests. Returns its length.
 */
u32 rb_crow(u8 *r, const struct rb_ext *e, const u8 *digests, u32 dlen)
{
	memset(r, 0, 0x18);
	rb_put64(r, e->vlcn);
	rb_put16(r + REFS_ROW_FLAGS_OFF, e->flags);
	rb_put16(r + REFS_CROW_LEN_OFF, 0x18 + dlen);
	rb_put64(r + REFS_CROW_KEY_OFF, e->vcn);
	rb_put32(r + REFS_CROW_KEY_OFF + 8, e->count);
	if (dlen)
		memcpy(r + 0x18, digests, dlen);
	return 0x18 + dlen;
}

/* The summary in a stream table root's area (F-REC-057 to F-REC-062) */
static void rb_summary(u8 *emb, bool form34, const struct rb_sum *s)
{
	u8 *a = emb + REFS_IROOT_MIN_FIXED;

	if (form34) {
		rb_put32(a + 0x00, s->flags);
		rb_put64(a + 0x0C, s->alloc);
		rb_put64(a + 0x14, s->size);
		rb_put64(a + 0x1C, s->vdl);
		rb_put64(a + 0x24, s->bytes);
	} else {
		rb_put32(a + 0x00, 0);
		rb_put32(a + 0x04, 0x28);
		rb_put64(a + 0x08, s->alloc);
		rb_put64(a + 0x10, s->size);
		rb_put64(a + 0x18, s->vdl);
		rb_put64(a + 0x20, s->bytes);
		rb_put32(a + 0x28, s->flags);
	}
}

static u32 rb_stream_schema(const struct refs_bparams *bp)
{
	if (bp->minor == REFS_MINOR_31)		/* F-V31-007 */
		return REFS_SCHEMA_STREAM_120;
	return bp->minor >= 14 ? REFS_SCHEMA_STREAM_200 : REFS_SCHEMA_STREAM_1A0;
}

/* The real LCN of a virtual LCN in a builder volume (F-CONT-011) */
u64 rb_vlcn_real(const struct refs_bparams *bp, u64 vlcn)
{
	u64 n2 = 2 * RB_CONT_CLUSTERS;
	u32 i;

	for (i = 0; i < rb_nconts(bp); i++) {
		const u64 *c = rb_cont(bp, i);

		if (vlcn / n2 == c[0] && vlcn % n2 < c[2])
			return c[1] + vlcn % n2;
	}
	return 0;
}

/*
 * The extent rows of @e as compact rows in @buf: checksummed rows (0x80
 * or 0x100) get one digest per unit (F-FEAT-004 to F-FEAT-008: CRC-32C
 * per 4 KiB on 4 KiB clusters, CRC-64 per 16 KiB on 64 KiB clusters),
 * computed from @vol, or zeros without it; @extra (or NULL) gives per row
 * groups of leftover digests (0xA5 bytes, one group per cluster) after the
 * count's, as 3.14 leaves them after a cut (F-FEAT-025, Q-119). Returns
 * false without room.
 */
static bool rb_ext_rows(const struct refs_bparams *bp, const struct rb_ext *e,
			u32 n, const u8 *vol, const u32 *extra, u8 *buf,
			u32 size, struct rb_row *rows)
{
	u32 cs = bp->cluster_size, unit = cs == 4096 ? 4096 : 16384;
	u32 ds = cs == 4096 ? 4 : 8, used = 0, i, u;
	u8 *dig = refs_zalloc(0x10000);

	if (!dig)
		return false;
	for (i = 0; i < n; i++) {
		u32 dlen = 0;

		if (e[i].flags & 0x180) {
			u32 units = e[i].count * (cs / unit);

			dlen = (units + (extra ? extra[i] * (cs / unit) : 0)) *
			       ds;
			if (dlen > 0xFFFF - 0x18)
				goto fail;
			memset(dig, 0, units * ds);
			memset(dig + units * ds, 0xA5, dlen - units * ds);
			for (u = 0; vol && u < units; u++) {
				u64 c = e[i].vlcn + (u64)u * unit / cs;
				const u8 *p = vol + rb_vlcn_real(bp, c) * cs +
					      (u64)u * unit % cs;

				if (ds == 4)
					rb_put32(dig + 4 * u, refs_crc32c(p, unit));
				else
					rb_put64(dig + 8 * u,
						 refs_crc64_nvme(p, unit));
			}
		}
		if (used + 0x18 + dlen > size)
			goto fail;
		rows[i].vlen = rb_crow(buf + used, &e[i], dig, dlen);
		rows[i].val = buf + used;
		rows[i].key = buf + used + REFS_CROW_KEY_OFF;
		rows[i].klen = REFS_CROW_KEY_LEN;
		rows[i].flags = e[i].flags;
		used += (rows[i].vlen + 7) & ~7U;
	}
	refs_free(dig);
	return true;
fail:
	refs_free(dig);
	return false;
}

/*
 * A one-level stream table as a row value (F-REC-056): an embedded leaf
 * root with the extents as compact rows and the summary in the form
 * @form34 selects; digests of checksummed rows from @vol (zeros when
 * NULL). @out needs a page. Returns its length, 0 when it does not fit.
 */
u32 rb_stream_table_vol(u8 *out, const struct refs_bparams *bp, bool form34,
			const struct rb_ext *e, u32 n, const struct rb_sum *sum,
			const u8 *vol)
{
	return rb_stream_table_extra(out, bp, form34, e, n, sum, vol, NULL);
}

/*
 * rb_stream_table_vol() with @extra[i] groups of leftover digests after
 * row i's (F-FEAT-025, Q-119)
 */
u32 rb_stream_table_extra(u8 *out, const struct refs_bparams *bp, bool form34,
			  const struct rb_ext *e, u32 n,
			  const struct rb_sum *sum, const u8 *vol,
			  const u32 *extra)
{
	static const u64 lcns[4] = { 1, 2, 3, 4 };
	struct rb_iroot ir = { rb_stream_schema(bp), 0, n };
	u32 size = rb_page_size(bp), len = 0;
	u8 *page = refs_zalloc(size), *rv = refs_zalloc(size);
	struct rb_row *rows = refs_zalloc((n ? n : 1) * sizeof(*rows));

	if (page && rv && rows &&
	    rb_ext_rows(bp, e, n, vol, extra, rv, size, rows)) {
		rb_page(page, bp, lcns, 1, 0, &ir, rows, n);
		len = rb_embed_root(out, page);
		rb_summary(out, form34, sum);
	}
	refs_free(page);
	refs_free(rv);
	refs_free(rows);
	return len;
}

/* rb_stream_table_vol() without digests (zeros of the right length) */
u32 rb_stream_table(u8 *out, const struct refs_bparams *bp, bool form34,
		    const struct rb_ext *e, u32 n, const struct rb_sum *sum)
{
	return rb_stream_table_vol(out, bp, form34, e, n, sum, NULL);
}

/*
 * A multi-level stream table (F-REC-074): the extents in leaves of
 * @per_leaf rows placed from @first_lcn (real) below @limit_lcn, child
 * pages of table @table_id with LCNs + @vdelta, the root embedded in @out
 * with the summary. Return: 0 or a negative errno.
 */
int rb_stream_table_ml(u8 *vol, const struct refs_bparams *bp, bool form34,
		       const struct rb_ext *e, u32 n, const struct rb_sum *sum,
		       u64 table_id, u64 first_lcn, u64 limit_lcn, u64 vdelta,
		       u32 per_leaf, u8 *out, u32 *len)
{
	struct rb_tree_args a = { .bp = bp, .first_lcn = first_lcn,
				  .vdelta = vdelta, .table_id = table_id,
				  .schema = rb_stream_schema(bp),
				  .per_leaf = per_leaf, .per_inner = 8,
				  .limit_lcn = limit_lcn };
	u32 size = (n ? n : 1) * 0x20;
	u8 *rv = refs_zalloc(size), ref[REFS_REF_SIZE_SMALL];
	struct rb_row *rows = refs_zalloc((n ? n : 1) * sizeof(*rows));
	u32 np = 0;
	int ret = -ENOMEM;

	if (rv && rows && rb_ext_rows(bp, e, n, vol, NULL, rv, size, rows))
		ret = rb_tree_rows(vol, &a, rows, n, ref, &np);
	if (!ret) {
		u64 root = refs_le64(ref) - vdelta;

		*len = rb_embed_root(out, vol + root * bp->cluster_size);
		rb_summary(out, form34, sum);
	}
	refs_free(rv);
	refs_free(rows);
	return ret;
}

/*
 * A data volume for fuzzing and seeds (spec 005 T016): the base volume of
 * @bp with RB_BIG_CLUSTERS clusters, the data pattern in containers 4 and
 * 5 (real LCNs 128 to 177 and 200 to 207) and "old data" (0xEE) at 178 to
 * 185. Free with refs_free(); its size is rb_bytes() of @bp with
 * RB_BIG_CLUSTERS clusters.
 */
u8 *rb_data_volume(const struct refs_bparams *bp)
{
	struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8 };
	struct refs_bparams b = *bp;
	u8 *vol;

	b.clusters = RB_BIG_CLUSTERS;
	vol = rb_volume_ex(&b, &o);
	if (vol) {
		rb_data_fill(vol, &b, RB_CONT4_START, 50);
		rb_fill_marker(vol, &b, RB_CONT4_START + 50, 8);
		rb_data_fill(vol, &b, RB_CONT5_START + 8, 8);
	}
	return vol;
}

/* Attribute row keys by record form (F-REC-028 to F-REC-034, F-STRM-014) */
static u16 sk_data(u8 *k, bool simple)
{
	memset(k, 0, 8);
	rb_put16(k, simple ? 0x80 : 1);
	if (!simple) {
		rb_put16(k + 2, 0x8000);
		rb_put16(k + 4, 0x80);
	}
	return simple ? 6 : 8;
}

static u16 sk_elem(u8 *k, u64 e0, u64 e1, u64 e2)
{
	memset(k, 0, 32);
	rb_put16(k, 2);
	rb_put16(k + 2, 0x8000);
	rb_put16(k + 4, 0x80);
	rb_put16(k + 6, 0x0E);
	rb_put64(k + 8, e0);
	rb_put64(k + 16, e1);
	rb_put64(k + 24, e2);
	return 32;
}

static u16 sk_stream(u8 *k, bool simple, const char *name)
{
	u16 h = simple ? 4 : 8, i;

	memset(k, 0, h);
	rb_put16(k, simple ? 0xB0 : 2);
	if (!simple) {
		rb_put16(k + 2, 0x8000);
		rb_put16(k + 4, 0xB0);
		rb_put16(k + 6, 5);
	}
	for (i = 0; name[i]; i++)
		rb_put16(k + h + 2 * i, (u8)name[i]);
	return h + 2 * i;
}

static u16 sk_set(u8 *k, u64 sid, u64 e0, u64 e1, u64 e2)
{
	static const u16 sub[3][3] = { { 0x0C, 2, 0x20 }, { 0x01, 8, 0x28 },
				       { 0x0E, 24, 0x30 } };
	int i;

	memset(k, 0, 72);
	rb_put16(k, 3);
	for (i = 0; i < 3; i++) {
		rb_put16(k + 8 * (i + 1) + 2, sub[i][0]);
		rb_put16(k + 8 * (i + 1) + 4, sub[i][1]);
		rb_put16(k + 8 * (i + 1) + 6, sub[i][2]);
	}
	rb_put16(k + 0x20, 0x200);
	rb_put64(k + 0x28, sid);
	rb_put64(k + 0x30, e0);
	rb_put64(k + 0x38, e1);
	rb_put64(k + 0x40, e2);
	return 72;
}

/* Rows of a seed record: each key carries the 8-byte prefix (F-REC-027) */
struct seedrec {
	struct rb_row rows[12];
	u8 keys[12][80];
	u32 n;
};

static void seed_row(struct seedrec *r, const u8 *lkey, u16 klen,
		     const u8 *val, u32 vlen)
{
	u8 *k = r->keys[r->n];

	rb_put32(k, vlen);
	rb_put32(k + 4, 0);
	memcpy(k + 8, lkey, klen);
	r->rows[r->n] = (struct rb_row){ k, 8 + klen, val, vlen, 0, false };
	r->n++;
}

/* A non-resident data set: one table (3.4) or header + one layer */
static void seed_set(struct seedrec *r, bool simple, u8 *hdr, const u8 *tab,
		     u32 tlen)
{
	u8 k[80];
	u16 n;

	if (simple) {
		n = sk_data(k, true);
		seed_row(r, k, n, tab, tlen);
		return;
	}
	memset(hdr, 0, 40);
	rb_put64(hdr, 0x1001);
	rb_put64(hdr + 8, 1);
	n = sk_elem(k, 8, 8, 1);
	seed_row(r, k, n, hdr, 40);
	n = sk_elem(k, 0x1000, 8, 0);
	seed_row(r, k, n, tab, tlen);
}

/*
 * A record value for fuzz seeds (spec 005 T016), built for the volume of
 * rb_data_volume(): kind 0 two extents; 1 sparse with an unwritten range;
 * 2 checksummed extents (digests from @vol); 3 two snapshots (3.7, 3.14;
 * else as 0); 4 named streams (resident everywhere, non-resident 0xF000
 * and resident data on 3.14). @out needs a page. Returns its length.
 */
u32 rb_seed_record(u8 *out, const struct refs_bparams *bp, int kind,
		   const u8 *vol)
{
	static const u64 lcns[4] = { 1, 2, 3, 4 };
	u32 cs = bp->cluster_size, size = 4 * cs, alloc = 4 * cs, len = 0, n;
	u64 c4 = 4ULL * 2 * RB_CONT_CLUSTERS - RB_CONT4_START;
	bool simple = bp->minor < 7;
	struct seedrec *r = refs_zalloc(sizeof(*r));
	u8 *page = refs_zalloc(rb_page_size(bp));
	u8 *tab = refs_zalloc(3 * rb_page_size(bp));
	u8 hdr[40], v[4][128], k[80], sid[4] = { 0, 0xF0, 0, 0 };
	struct refs_record src = { .link_count = 1, .file_number = 2 };
	struct rb_sum sum = { 4 * cs, 4 * cs, 4 * cs, 4 * cs, 0x1 };
	u16 fl = cs == 65536 && bp->minor < 14 ? 0x150 : 0xD0;
	struct rb_ext e[3];
	u32 i, tl;
	u16 kl;

	if (!r || !page || !tab)
		goto out;
	if (kind == 3 && simple)
		kind = 0;
	switch (kind) {
	case 0:
	case 2:
		e[0] = (struct rb_ext){ 0, 3, c4 + 130, kind ? fl : 0x50 };
		e[1] = (struct rb_ext){ 3, 1, c4 + 140, kind ? fl : 0x50 };
		size = 4 * cs - 100;
		sum.size = size;
		sum.vdl = size;
		tl = rb_stream_table_vol(tab, bp, simple, e, 2, &sum,
					 kind ? vol : NULL);
		seed_set(r, simple, hdr, tab, tl);
		break;
	case 1:
		e[0] = (struct rb_ext){ 0, 1, c4 + 150, 0x50 };
		e[1] = (struct rb_ext){ 2, 2, c4 + 178, 0x40 };
		sum = (struct rb_sum){ 6 * cs, 6 * cs, 6 * cs, 3 * cs,
				       0x80000001 };
		size = 6 * cs;
		alloc = 3 * cs;
		tl = rb_stream_table(tab, bp, simple, e, 2, &sum);
		seed_set(r, simple, hdr, tab, tl);
		break;
	case 3: {
		static const u64 el[3][2] = { { 0x1001, 8 }, { 0x1002, 0x1001 },
					      { 0x1000, 0x1002 } };

		e[0] = (struct rb_ext){ 0, 4, c4 + 130, 0x50 };
		e[1] = (struct rb_ext){ 0, 1, c4 + 140, 0x50 };
		e[2] = (struct rb_ext){ 2, 1, c4 + 145, 0x50 };
		memset(hdr, 0, 40);
		rb_put64(hdr, 0x1003);
		rb_put64(hdr + 8, 3);
		kl = sk_elem(k, 8, 8, 1);
		seed_row(r, k, kl, hdr, 40);
		for (i = 0; i < 3; i++) {
			u8 *t = tab + i * rb_page_size(bp);

			tl = rb_stream_table(t, bp, false, &e[i], 1, &sum);
			kl = sk_elem(k, el[i][0], el[i][1], 0);
			seed_row(r, k, kl, t, tl);
		}
		for (i = 0; i < 2; i++) {		/* F-FEAT-016 */
			memset(v[i], 0, 0x54);
			rb_put32(v[i], 0x1C000000);
			rb_put32(v[i] + 4, 0x48);
			rb_put16(v[i] + 8, 0x0C);
			rb_put64(v[i] + 0x18, 4 * cs);
			rb_put64(v[i] + 0x20, 4 * cs);
			rb_put64(v[i] + 0x28, 4 * cs);
			rb_put64(v[i] + 0x44, 0x1001 + i);
			kl = sk_stream(k, false, i ? "snap2" : "snap1");
			seed_row(r, k, kl, v[i], 0x54);
		}
		break;
	}
	default:		/* 4: named streams */
		memset(v[0], 0x5A, 40);
		n = rb_value(v[1], 0, v[0], 40, false);
		kl = sk_stream(k, simple, "s1");
		seed_row(r, k, kl, v[1], n);
		size = 0;
		alloc = 0;
		if (bp->minor >= 14) {
			e[0] = (struct rb_ext){ 0, 1, c4 + 160, 0x50 };
			sum = (struct rb_sum){ cs, cs, cs, cs, 0x1 };
			n = rb_value(v[2], 0x10000000, sid, cs, false);
			kl = sk_stream(k, false, "s2");
			seed_row(r, k, kl, v[2], n);
			memset(hdr, 0, 40);
			rb_put64(hdr, 0x1001);
			rb_put64(hdr + 8, 1);
			kl = sk_set(k, 0xF000, 8, 8, 1);
			seed_row(r, k, kl, hdr, 40);
			tl = rb_stream_table(tab, bp, false, e, 1, &sum);
			kl = sk_set(k, 0xF000, 0x1000, 8, 0);
			seed_row(r, k, kl, tab, tl);
			/* and resident data (F-REC-044) */
			n = rb_value(v[3], 0, v[0], 40, true);
			kl = sk_data(k, false);
			seed_row(r, k, kl, v[3], n);
			size = 40;
			alloc = 40;
		}
		break;
	}
	src.size = size;
	src.alloc_size = alloc;
	{
		struct rb_iroot ir = { rb_rec_schema(bp, false), 0, r->n };

		rb_page(page, bp, lcns, 0x701, 0, &ir, r->rows, r->n);
		len = rb_record_from_root(out, page, bp, false, &src);
	}
out:
	refs_free(r);
	refs_free(page);
	refs_free(tab);
	return len;
}

/* One version 2 entry (F-FEAT-043) at @p; returns its length */
static u32 efs_entry_v2(u8 *p, const struct rb_efs_ent *e)
{
	const u32 cred = 0x14, tb = cred + 0x30, key = 0x80;

	memset(p, 0, key + e->wrapped_len);
	rb_put32(p, key + e->wrapped_len);
	rb_put32(p + 0x04, cred);
	rb_put32(p + 0x08, e->wrapped_len);
	rb_put32(p + 0x0C, key);
	rb_put32(p + cred, 0x30 + 0x28);
	rb_put32(p + cred + 0x04, 0x14);
	rb_put32(p + cred + 0x08, 3);
	rb_put32(p + cred + 0x0C, 0x28);
	rb_put32(p + cred + 0x10, 0x30);
	rb_put32(p + tb, 0x14);
	rb_put32(p + tb + 0x04, 20);
	memcpy(p + tb + 0x14, e->thumb, 20);
	memcpy(p + key, e->wrapped, e->wrapped_len);
	return key + e->wrapped_len;
}

/*
 * A version 2 $EFS value with @n entries (F-FEAT-043, F-FEAT-066): the DDF
 * entries, then a DRF list when any entry has @drf. Returns its length.
 */
u32 rb_efs_value_v2(u8 *v, const struct rb_efs_ent *e, u32 n)
{
	u32 pos = 0x0C + 0x54, i, cnt, list, body;
	int pass;

	memset(v, 0, 0x0C + 0x54);
	rb_put16(v + 0x08, 0x0C);
	rb_put32(v + 0x0C + 0x08, 2);
	for (pass = 0; pass < 2; pass++) {
		for (i = 0, cnt = 0; i < n; i++)
			cnt += e[i].drf == pass;
		if (!cnt)
			continue;
		list = pos;
		rb_put32(v + 0x0C + (pass ? 0x44 : 0x40), list - 0x0C);
		rb_put32(v + list, cnt);
		pos += 4;
		for (i = 0; i < n; i++)
			if (e[i].drf == pass)
				pos += efs_entry_v2(v + pos, &e[i]);
	}
	body = pos - 0x0C;
	rb_put32(v + 0x04, body);
	rb_put32(v + 0x0C, body);
	return pos;
}

/* A version 4 item header (F-FEAT-068) */
static void efs_item(u8 *p, u16 size, u16 role, u16 type, u16 flags)
{
	rb_put16(p, size);
	rb_put16(p + 2, role);
	rb_put16(p + 4, type);
	rb_put16(p + 6, flags);
}

/* A data item: u32 kind, then @len bytes; returns its size */
static u32 efs_data(u8 *p, u16 role, u32 kind, const u8 *d, u32 len)
{
	efs_item(p, 8 + 4 + len, role, 1, 1);
	rb_put32(p + 8, kind);
	memcpy(p + 12, d, len);
	return 8 + 4 + len;
}

/* One version 4 entry (type 3): thumbprint and wrapped key */
static u32 efs_entry_v4(u8 *p, const struct rb_efs_ent *e)
{
	static const u8 point[72] = { 'E', 'C', 'K', '1', 32 };
	u32 pos = 12, g;

	rb_put16(p + 8, e->prot);
	rb_put16(p + 10, e->prot == 2 ? 5 : 2);
	efs_item(p + pos, 8, 0, 4, 3);		/* an empty group */
	pos += 8;
	pos += efs_data(p + pos, 1, 2, e->thumb, 20);
	if (e->prot == 2) {
		pos += efs_data(p + pos, 2, 3, e->wrapped, e->wrapped_len);
	} else {				/* key agreement group */
		g = pos;
		pos += 10;
		rb_put16(p + g + 8, 0);
		pos += efs_data(p + pos, 8, 1, point, sizeof(point));
		pos += efs_data(p + pos, 9, 1, point, sizeof(point));
		pos += efs_data(p + pos, 7, 4, e->wrapped, e->wrapped_len);
		efs_item(p + g, pos - g, 2, 5, 3);
	}
	efs_item(p, pos, 0, 3, 3);
	return pos;
}

/*
 * A version 4 $EFS value (F-FEAT-068): file key info with algorithm @alg
 * and the wrapped file key (@wfek, 40 bytes) and IV (@wiv, 24 bytes), the
 * DDF list, then a DRF list when any entry has @drf. Returns its length.
 */
u32 rb_efs_value_v4(u8 *v, u32 alg, const u8 *wfek, const u8 *wiv,
		    const struct rb_efs_ent *e, u32 n)
{
	const u32 b = 0x0C;
	u32 pos = b + 0x28, ki = pos, i, cnt, list, body;
	int pass;

	memset(v, 0, RB_EFS_MAX);
	rb_put16(v + 0x08, b);
	rb_put32(v + b + 0x08, 4);
	pos += 12;
	rb_put32(v + ki + 8, alg);
	pos += efs_data(v + pos, 0xA, 4, wfek, 40);
	pos += efs_data(v + pos, 0xB, 4, wiv, 24);
	efs_item(v + ki, pos - ki, 0, 6, 3);
	for (pass = 0; pass < 2; pass++) {
		for (i = 0, cnt = 0; i < n; i++)
			cnt += e[i].drf == pass;
		if (!cnt)
			continue;
		list = pos;
		rb_put32(v + b + (pass ? 0x24 : 0x20), list - b);
		rb_put16(v + list + 4, cnt);
		pos += 6;
		for (i = 0; i < n; i++)
			if (e[i].drf == pass)
				pos += efs_entry_v4(v + pos, &e[i]);
		rb_put32(v + list, pos - list);
	}
	body = pos - b;
	rb_put32(v + 0x04, body);
	rb_put32(v + b, body);
	return pos;
}

/*
 * A record value of an EFS-encrypted file for fuzz seeds (spec 017 T008),
 * for the volume of rb_data_volume(): attribute 0x4020, a $EFS row
 * (rb_efs_value(), thumbprint starting 0xA0, an invented 256-byte wrapped
 * key), a sparse stream table with summary word 4, flags 0xC0000001 and
 * two 0x850 extents with a hole between them (F-FEAT-039, F-FEAT-046). The
 * 3.7 table form on every layout (EFS needs 3.11; 3.4 layouts refuse it).
 * @out needs a page. Returns its length.
 */
u32 rb_seed_efs_record(u8 *out, const struct refs_bparams *bp)
{
	static const u64 lcns[4] = { 1, 2, 3, 4 };
	static const char name[4] = { '$', 'E', 'F', 'S' };
	u32 cs = bp->cluster_size, len = 0, tl, i;
	u64 c4 = 4ULL * 2 * RB_CONT_CLUSTERS - RB_CONT4_START;
	struct seedrec *r = refs_zalloc(sizeof(*r));
	u8 *page = refs_zalloc(rb_page_size(bp));
	u8 *tab = refs_zalloc(rb_page_size(bp));
	u8 *efs = refs_zalloc(RB_EFS_VAL_LEN(256));
	u8 hdr[40], k[80], thumb[20], key[256];
	struct refs_record src = { .link_count = 1, .file_number = 2 };
	struct rb_sum sum = { 3 * cs - 100, 3 * cs, 3 * cs - 100, 2 * cs,
			      0xC0000001 };
	struct rb_ext e[2] = {
		{ 0, 1, c4 + 150, 0x850 }, { 2, 1, c4 + 152, 0x850 },
	};
	u16 kl;

	if (!r || !page || !tab || !efs)
		goto out;
	memset(thumb, 0x11, sizeof(thumb));
	thumb[0] = 0xA0;
	for (i = 0; i < sizeof(key); i++)
		key[i] = i * 13;
	rb_efs_value(efs, thumb, key, sizeof(key));
	memset(k, 0, sizeof(k));
	rb_put16(k, 2);			/* F-FEAT-042 */
	rb_put16(k + 2, 0x8000);
	rb_put16(k + 4, 0x100);
	rb_put16(k + 6, 0x05);
	for (i = 0; i < 4; i++)
		rb_put16(k + 8 + 2 * i, name[i]);
	seed_row(r, k, 16, efs, RB_EFS_VAL_LEN(256));
	tl = rb_stream_table(tab, bp, false, e, 2, &sum);
	rb_put32(tab + REFS_IROOT_MIN_FIXED, 4);	/* F-REC-058 */
	memset(hdr, 0, 40);
	rb_put64(hdr, 0x1001);
	rb_put64(hdr + 8, 1);
	kl = sk_elem(k, 8, 8, 1);
	seed_row(r, k, kl, hdr, 40);
	kl = sk_elem(k, 0x1000, 8, 0);
	seed_row(r, k, kl, tab, tl);
	src.size = sum.size;
	src.alloc_size = sum.bytes;
	{
		struct rb_iroot ir = { rb_rec_schema(bp, false), 0, r->n };

		rb_page(page, bp, lcns, 0x701, 0, &ir, r->rows, r->n);
		len = rb_record_from_root(out, page, bp, false, &src);
	}
	if (len)
		rb_put32(out + REFS_REC_STDINFO_OFF + REFS_SI_ATTR_OFF, 0x4020);
out:
	refs_free(r);
	refs_free(page);
	refs_free(tab);
	refs_free(efs);
	return len;
}

/**
 * rb_ea_list() - an EA list (0xE0 value) and its EA information (0xD0
 * value), F-FEAT-054 to F-FEAT-056: 12-byte value headers, entries padded
 * to 4 bytes
 * @in: the EAs
 * @n: their number
 * @list: the 0xE0 value (needs 12 + the padded entries)
 * @info: the 0xD0 value (RB_EA_INFO_LEN bytes)
 *
 * Return: the length of @list.
 */
/*
 * A $EFS value (F-FEAT-043; spec 017): value header, body header (version
 * 2, invented +0x10 bytes), the DDF list with one entry: credential block
 * at 0x14 (SID area of 28 bytes, then the thumbprint block at 0x30 with
 * the thumbprint at 0x14), the wrapped key at RB_EFS_ENT_KEY
 */
u32 rb_efs_value(u8 *v, const u8 *thumb, const u8 *wrapped, u32 wrapped_len)
{
	const u32 body = RB_EFS_BODY_LEN(wrapped_len), ent = 0x0C + 0x58;
	const u32 cred = ent + 0x14, tb = cred + 0x30;
	u32 i;

	memset(v, 0, RB_EFS_VAL_LEN(wrapped_len));
	rb_put32(v + 0x04, body);
	rb_put16(v + 0x08, 0x0C);
	rb_put32(v + 0x0C, body);
	rb_put32(v + 0x0C + 0x08, 2);
	for (i = 0; i < 16; i++)
		v[0x0C + 0x10 + i] = 0x40 + i;
	rb_put32(v + 0x0C + 0x40, 0x54);
	rb_put32(v + 0x0C + 0x54, 1);
	rb_put32(v + ent, RB_EFS_ENT_LEN(wrapped_len));
	rb_put32(v + ent + 0x04, 0x14);
	rb_put32(v + ent + 0x08, wrapped_len);
	rb_put32(v + ent + 0x0C, RB_EFS_ENT_KEY);
	rb_put32(v + cred, 0x30 + 0x28);
	rb_put32(v + cred + 0x04, 0x14);
	rb_put32(v + cred + 0x08, 3);
	rb_put32(v + cred + 0x0C, 0x28);
	rb_put32(v + cred + 0x10, 0x30);
	rb_put32(v + tb, 0x14);
	rb_put32(v + tb + 0x04, 20);
	memcpy(v + tb + 0x14, thumb, 20);
	memcpy(v + ent + RB_EFS_ENT_KEY, wrapped, wrapped_len);
	return RB_EFS_VAL_LEN(wrapped_len);
}

u32 rb_ea_list(const struct rb_ea *in, u32 n, u8 *list, u8 *info)
{
	u32 pos = 12, packed = 0, need = 0, i;

	for (i = 0; i < n; i++) {
		u8 nlen = strlen(in[i].name);
		u32 len = 8 + nlen + 1 + in[i].vlen;
		u32 padded = (len + 3) & ~3U;

		memset(list + pos, 0, padded);
		rb_put32(list + pos, padded);
		list[pos + 4] = in[i].flags;
		list[pos + 5] = nlen;
		rb_put16(list + pos + 6, in[i].vlen);
		memcpy(list + pos + 8, in[i].name, nlen);
		if (in[i].vlen)
			memcpy(list + pos + 9 + nlen, in[i].val, in[i].vlen);
		pos += padded;
		packed += 4 + nlen + 1 + in[i].vlen;
		need += !!(in[i].flags & 0x80);
	}
	rb_put32(list, 0);
	rb_put32(list + 4, pos - 12);
	rb_put32(list + 8, 12);
	memset(info, 0, RB_EA_INFO_LEN);
	rb_put32(info + 4, 8);
	rb_put32(info + 8, 12);
	rb_put16(info + 12, packed);
	rb_put16(info + 14, need);
	rb_put32(info + 16, pos - 12);
	return pos;
}

/* An attribute under a compact one-sub-key key (F-FEAT-054), in @parts */
static void seed_ea_attr(struct seedrec *r, u16 type, const u8 *val, u32 len,
			 u32 parts)
{
	u32 i, step = (len + parts - 1) / parts, off = 0;

	for (i = 0; i < parts && off < len && r->n < 12; i++) {
		u32 n = len - off < step ? len - off : step;
		u8 *k = r->keys[r->n];

		memset(k, 0, 16);
		rb_put32(k, len);
		rb_put32(k + 4, off);
		rb_put16(k + 8, 1);
		rb_put16(k + 10, 0x8000);
		rb_put16(k + 12, type);
		r->rows[r->n] = (struct rb_row){ k, 16, val + off, n, 0, false };
		r->n++;
		off += n;
	}
}

/*
 * A record value with extended attributes for fuzz seeds (spec 015 T006):
 * the four WSL EAs, an EA with FILE_NEED_EA and one of 2,000 bytes
 * (invented values), the list split over @parts rows (1 to 8). Only 3.8
 * and later read them (F-FEAT-054); other layouts give the same record,
 * refused as unsupported. @out needs a page. Returns its length.
 */
u32 rb_seed_ea_record(u8 *out, const struct refs_bparams *bp, u32 parts)
{
	static const u64 lcns[4] = { 1, 2, 3, 4 };
	static const u8 uid[4] = { 0xE8, 0x03 }, mode[4] = { 0xA4, 0x81 };
	static const u8 dev[8] = { 8, 0, 0, 0, 1 }, one[1] = { 'y' };
	struct refs_record src = { .link_count = 1, .file_number = 2 };
	struct seedrec *r = refs_zalloc(sizeof(*r));
	u8 *page = refs_zalloc(rb_page_size(bp));
	u8 *big = refs_zalloc(2000), *list = refs_zalloc(2200);
	u8 info[RB_EA_INFO_LEN];
	struct rb_ea in[6] = {
		{ "$LXUID", 0, uid, 4 }, { "$LXGID", 0, uid, 4 },
		{ "$LXMOD", 0, mode, 4 }, { "$LXDEV", 0, dev, 8 },
		{ "NEEDED", 0x80, one, 1 }, { "USER.NOTE", 0, NULL, 2000 },
	};
	u32 len = 0, ll, i;

	if (!r || !page || !big || !list || !parts || parts > 8)
		goto out;
	for (i = 0; i < 2000; i++)
		big[i] = 'a' + i % 26;
	in[5].val = big;
	ll = rb_ea_list(in, 6, list, info);
	seed_ea_attr(r, 0xD0, info, sizeof(info), 1);
	seed_ea_attr(r, 0xE0, list, ll, parts);
	{
		struct rb_iroot ir = { rb_rec_schema(bp, false), 0, r->n };

		rb_page(page, bp, lcns, 0x701, 0, &ir, r->rows, r->n);
		len = rb_record_from_root(out, page, bp, false, &src);
	}
out:
	refs_free(r);
	refs_free(page);
	refs_free(big);
	refs_free(list);
	return len;
}

/* True when the next page would cross the region limit */
static bool first_lcn_room(const struct rb_tree_args *a, u32 total, u32 cpp,
			   u64 limit)
{
	return a->first_lcn + (u64)(total + 1) * cpp > limit;
}

/* Bytes the rows need in one page, with headers and key index */
static u32 rb_rows_bytes(const struct rb_row *rows, u32 k, bool root)
{
	u32 i, b = REFS_HDR_SIZE + (root ? RB_IROOT_SIZE : 8) + REFS_IHDR_SIZE;

	for (i = 0; i < k; i++)
		b += align8(align8(REFS_ROW_HDR_SIZE + rows[i].klen) +
			    rows[i].vlen) + REFS_KIDX_ENTRY_SIZE;
	return b;
}

struct rb_lastkey {
	const void *key;
	u16 len;
};

/*
 * A B+ tree from caller-built leaf rows in key order (any key layout),
 * bottom up as rb_tree_build(): separators are the child's last key or
 * those of @a->seps, the
 * last row of an inner node has flag 0x0002 and an empty key, or with
 * @a->keyed_last the parent's separator for non-rightmost nodes
 * (F-BTREE-046, F-BTREE-061). Pages go to consecutive real LCNs from
 * @a->first_lcn (below @a->limit_lcn), referenced with @a->vdelta added.
 * @n may be 0 (an empty leaf root). Uses bp, first_lcn, vdelta, limit_lcn,
 * table_id, schema, per_leaf, per_inner, keyed_last of @a.
 * Return: 0, -ENOSPC (no room below the limit), -E2BIG (rows do not fit
 * a page) or -ENOMEM.
 */
int rb_tree_rows(u8 *vol, const struct rb_tree_args *a,
		 const struct rb_row *rows, u32 n, u8 *root_ref, u32 *npages)
{
	const struct refs_bparams *bp = a->bp;
	u32 cpp = rb_cpp(bp), psize = rb_page_size(bp);
	u32 pl = a->per_leaf, pi = a->per_inner;
	u32 cnt = n ? (n + pl - 1) / pl : 1, total = 0, i, j, level = 0;
	u64 limit = a->limit_lcn ? a->limit_lcn : bp->clusters;
	u8 (*refs)[REFS_REF_SIZE_SMALL] = refs_zalloc(cnt * REFS_REF_SIZE_SMALL);
	struct rb_lastkey *last = refs_zalloc(cnt * sizeof(*last));
	struct rb_row *ir = refs_zalloc((pi ? pi : 1) * sizeof(*ir));
	u8 *page = refs_zalloc(psize);
	int ret = -ENOMEM;

	if (!refs || !last || !ir || !page || !pl || pi < 2)
		goto out;
	for (;;) {
		bool leaf = !level;
		u32 up = leaf ? cnt : (cnt + pi - 1) / pi;
		u32 per = leaf ? pl : pi, have = leaf ? n : cnt;

		for (i = 0; i < up; i++) {
			u32 k = have - i * per < per ? have - i * per : per;
			bool root = up == 1;
			struct rb_iroot iroot = { a->schema, total, n };
			u64 lcns[REFS_REF_LCNS] = {}, real[REFS_REF_LCNS] = {};
			const struct rb_row *pr;

			if (!have)
				k = 0;
			if (leaf) {
				pr = rows + i * pl;
			} else {
				for (j = 0; j < k; j++) {
					u32 c = i * pi + j;
					bool lst = j == k - 1;

					ir[j] = (struct rb_row){
						last[c].key, lst ? 0 : last[c].len,
						refs[c], REFS_REF_SIZE_SMALL,
						lst ? REFS_ROW_FLAG_LAST : 0, false };
				}
				if (a->keyed_last && i < up - 1)
					ir[k - 1].klen = last[i * pi + k - 1].len;
				pr = ir;
			}
			if (rb_rows_bytes(pr, k, root) > psize) {
				ret = -E2BIG;
				goto out;
			}
			if (first_lcn_room(a, total, cpp, limit)) {
				ret = -ENOSPC;
				goto out;
			}
			for (j = 0; j < cpp; j++) {
				real[j] = a->first_lcn + total * cpp + j;
				lcns[j] = real[j] + a->vdelta;
			}
			rb_page(page, bp, lcns, a->table_id, level,
				root ? &iroot : NULL, pr, k);
			rb_put_page(vol, bp, real, page);
			if (leaf)
				last[i] = (struct rb_lastkey){
					k ? pr[k - 1].key : NULL,
					k ? pr[k - 1].klen : 0 };
			if (leaf && a->seps && i < up - 1 && a->seps[i].klen)
				last[i] = (struct rb_lastkey){
					a->seps[i].key, a->seps[i].klen };
			if (!leaf)
				last[i] = last[i * pi + k - 1];
			rb_page_ref(refs[i], REFS_REF_SIZE_SMALL, bp, page, lcns);
			total++;
		}
		cnt = up;
		if (cnt == 1)
			break;
		level++;
	}
	memcpy(root_ref, refs[0], REFS_REF_SIZE_SMALL);
	*npages = total;
	ret = 0;
out:
	refs_free(refs);
	refs_free(last);
	refs_free(ir);
	refs_free(page);
	return ret;
}

/*
 * The invented upcase table of the synthetic volumes: identity, with
 * a-z, the Latin-1 letters U+00E0 to U+00FE (not U+00F7) and the Greek
 * letters U+03B1 to U+03C9 (not U+03C2) mapped 0x20 down.
 */
void rb_upcase_map(u16 *map)
{
	u32 c;

	for (c = 0; c < 0x10000; c++)
		map[c] = c;
	for (c = 'a'; c <= 'z'; c++)
		map[c] = c - 0x20;
	for (c = 0xE0; c <= 0xFE; c++)
		if (c != 0xF7)
			map[c] = c - 0x20;
	for (c = 0x3B1; c <= 0x3C9; c++)
		if (c != 0x3C2)
			map[c] = c - 0x20;
}

/*
 * The 113 case pairs of F-V1X-042: runs of lower-case members, and the distance
 * to the upper-case ones
 */
static const struct { u16 first, last, up; } case_pairs[] = {
	{ 0x00FF, 0x00FF, 121 }, { 0x0180, 0x0180, 195 }, { 0x0195, 0x0195, 97 },
	{ 0x019A, 0x019A, 163 }, { 0x019E, 0x019E, 130 }, { 0x01BF, 0x01BF, 56 },
	{ 0x0250, 0x0250, 10783 }, { 0x0251, 0x0251, 10780 },
	{ 0x026B, 0x026B, 10743 }, { 0x0271, 0x0271, 10749 },
	{ 0x027D, 0x027D, 10727 }, { 0x037B, 0x037D, 130 }, { 0x03F2, 0x03F2, 7 },
	{ 0x1D79, 0x1D79, 35332 }, { 0x1D7D, 0x1D7D, 3814 }, { 0x1F00, 0x1F07, 8 },
	{ 0x1F10, 0x1F15, 8 }, { 0x1F20, 0x1F27, 8 }, { 0x1F30, 0x1F37, 8 },
	{ 0x1F40, 0x1F45, 8 }, { 0x1F51, 0x1F51, 8 }, { 0x1F53, 0x1F53, 8 },
	{ 0x1F55, 0x1F55, 8 }, { 0x1F57, 0x1F57, 8 }, { 0x1F60, 0x1F67, 8 },
	{ 0x1F70, 0x1F71, 74 }, { 0x1F72, 0x1F75, 86 }, { 0x1F76, 0x1F77, 100 },
	{ 0x1F78, 0x1F79, 128 }, { 0x1F7A, 0x1F7B, 112 }, { 0x1F7C, 0x1F7D, 126 },
	{ 0x1F80, 0x1F87, 8 }, { 0x1F90, 0x1F97, 8 }, { 0x1FA0, 0x1FA7, 8 },
	{ 0x1FB0, 0x1FB1, 8 }, { 0x1FB3, 0x1FB3, 9 }, { 0x1FC3, 0x1FC3, 9 },
	{ 0x1FD0, 0x1FD1, 8 }, { 0x1FE0, 0x1FE1, 8 }, { 0x1FE5, 0x1FE5, 7 },
	{ 0x1FF3, 0x1FF3, 9 },
};

/**
 * rb_case_pair() - the case pairs that 1.x and 3.x map each to another member
 * @n: the pair, from 0
 * @low: its lower-case member
 * @up: its upper-case (or titlecase) member
 *
 * Return: false when there is no pair @n.
 */
bool rb_case_pair(u32 n, u16 *low, u16 *up)
{
	u32 i, len;

	for (i = 0; i < ARRAY_SIZE(case_pairs); i++, n -= len) {
		len = case_pairs[i].last - case_pairs[i].first + 1;
		if (n < len) {
			*low = case_pairs[i].first + n;
			*up = *low + case_pairs[i].up;
			return true;
		}
	}
	return false;
}

/*
 * Rows of an upcase table (F-NS-023): u32 keys 0, 1, 2, ...; row 0 the
 * text "Upcase Table", row 1 the count 0x10000, then the 131,072 table
 * bytes in pieces of @piece bytes, the last shorter (F-NS-029 to F-NS-032:
 * 341 on 4 KiB volumes, 5,461 on 64 KiB volumes). @fault (enum rb_uc_fault)
 * builds one defect. @keys must hold RB_UC_ROWS + 1 keys of 4 bytes,
 * @tab the table bytes, @cnt 4 bytes. Returns the number of rows.
 */
u32 rb_upcase_rows(u8 *keys, struct rb_row *rows, const u8 *tab, u8 *cnt,
		   int fault, u32 piece)
{
	u32 n = 0, off = 0, k = 0;

	rb_put32(cnt, fault == RB_UC_COUNT ? 0x8000 : 0x10000);
	rows[n++] = (struct rb_row){ keys, 4,
				    fault == RB_UC_TEXT ? "Upcase TABLE" :
							  "Upcase Table", 12, 0,
				    false };
	rows[n++] = (struct rb_row){ keys + 4, 4, cnt, 4, 0, false };
	while (off < RB_UC_BYTES) {
		u32 len = RB_UC_BYTES - off < piece ? RB_UC_BYTES - off : piece;

		if (fault == RB_UC_SHORT && n == 3)
			len = piece - 1;
		rows[n] = (struct rb_row){ keys + 4 * n, 4, tab + off, len, 0,
					  false };
		n++;
		off += len;
	}
	if (fault == RB_UC_EXTRA) {
		rows[n] = (struct rb_row){ keys + 4 * n, 4, tab, 8, 0, false };
		n++;
	}
	for (k = 0; k < n; k++)
		rb_put32(keys + 4 * k, fault == RB_UC_GAP && k >= 7 ? k + 1 : k);
	return n;
}

/* Namespace content: one shared list for the builder and the tests */
static void nsent_ascii(struct rb_nsent *e, u64 parent, const char *name,
			u64 fno, u64 subdir, u32 attr)
{
	u16 i;

	memset(e, 0, sizeof(*e));	/* @out may hold another volume's list */
	e->parent = parent;
	for (i = 0; name[i] && i < RB_NS_NAME_MAX; i++)
		e->name[i] = (u8)name[i];
	e->len = i;
	e->file_number = fno;
	e->subdir = subdir;
	e->attr = attr;
}

/*
 * The entries of a namespace volume: root 0x600 with three files (one
 * non-ASCII, one 120 units long) and subdirectories Docs (0x701), Many
 * (0x702, RB_NS_MANY files: a multi-page table) and Case (0x703: on 3.14
 * case-sensitive, F-NS-024, with three names that differ only in case;
 * below 3.14, where no directory can be case-sensitive, three distinct
 * names; always also Solo.txt).
 * Returns the number of entries written to @out (at most RB_NS_MAX).
 */
u32 rb_ns_entries(struct rb_nsent *out, const struct refs_bparams *bp,
		  int fault)
{
	u32 n = 0, i;

	nsent_ascii(&out[n++], 0x600, "Readme.txt", 2, 0, 0x20);
	nsent_ascii(&out[n++], 0x600, "caf_.txt", 3, 0, 0x20);
	out[n - 1].name[3] = 0xE9;			/* e acute */
	nsent_ascii(&out[n++], 0x600, "L", 4, 0, 0x21);
	for (i = 1; i < 120; i++)
		out[n - 1].name[i] = 'n';
	out[n - 1].len = 120;
	nsent_ascii(&out[n++], 0x600, "Docs", 0, 0x701, 0);
	nsent_ascii(&out[n++], 0x600, "Many", 0, 0x702, 0);
	nsent_ascii(&out[n++], 0x600, "Case", 0, 0x703, 0);
	nsent_ascii(&out[n++], 0x701, "a.txt", 2, 0, 0);	/* stores 0 */
	nsent_ascii(&out[n++], 0x701, "B.TXT", 3, 0, 0x20);
	nsent_ascii(&out[n++], 0x701, "_mega", 4, 0, 0x20);
	out[n - 1].name[0] = 0x3A9;			/* capital omega */
	for (i = 0; i < RB_NS_MANY; i++) {
		char nm[8] = { 'f', '0' + i / 100, '0' + i / 10 % 10,
			       '0' + i % 10, 0 };

		nsent_ascii(&out[n++], 0x702, nm, 2 + i, 0, 0x20);
	}
	nsent_ascii(&out[n++], 0x703, "README.TXT", 2, 0, 0x20);
	if (bp->minor >= 14 || fault == RB_NS_CASE_DUP) {
		nsent_ascii(&out[n++], 0x703, "ReadMe.txt", 3, 0, 0x20);
		nsent_ascii(&out[n++], 0x703, "readme.txt", 4, 0, 0x20);
	} else {
		nsent_ascii(&out[n++], 0x703, "ReadMe-2.txt", 3, 0, 0x20);
		nsent_ascii(&out[n++], 0x703, "readme-3.txt", 4, 0, 0x20);
	}
	nsent_ascii(&out[n++], 0x703, "Solo.txt", 5, 0, 0x20);
	/* a hard-linked file with three names (F-NS-019; not on 3.4) */
	if (bp->minor >= 7 || fault == RB_NS_LINK_ON_34) {
		nsent_ascii(&out[n++], 0x701, "hl-a.bin", RB_NS_LINK_FNO, 0, 0x20);
		out[n - 1].link_dir = RB_NS_LINK_DIR;
		nsent_ascii(&out[n++], 0x701, "hl-b.bin", RB_NS_LINK_FNO, 0, 0x20);
		out[n - 1].link_dir = RB_NS_LINK_DIR;
		nsent_ascii(&out[n++], 0x600, "hl-c.bin", RB_NS_LINK_FNO, 0, 0x20);
		out[n - 1].link_dir = RB_NS_LINK_DIR;
	}
	/* a file moved into Docs on 3.4 (F-REC-023, F-NS-042) */
	if (fault >= RB_NS_MOVED && fault <= RB_NS_ORIG_DIR_ONLY) {
		struct rb_nsent *m = &out[n++];

		nsent_ascii(m, 0x701, "moved.bin", 2, 0, 0x20);
		m->row_number = RB_NS_MOVED_ROW;
		m->orig_number = 2;
		m->orig_dir = 0x702;
		if (fault == RB_NS_MOVED_2019) {
			m->file_number = RB_NS_MOVED_ROW;
			m->row_number = 0;
			m->orig_number = 3;
		} else if (fault == RB_NS_MOVED_BACK) {
			m->orig_dir = 0x701;
		} else if (fault == RB_NS_ORIG_HALF) {
			m->file_number = RB_NS_MOVED_ROW;
			m->row_number = 0;
			m->orig_dir = 0;
		} else if (fault == RB_NS_ORIG_DIR_ONLY) {
			m->file_number = RB_NS_MOVED_ROW;
			m->row_number = 0;
			m->orig_number = 0;
		}
	}
	if (fault == RB_NS_CASE_ROOT)
		nsent_ascii(&out[n++], 0x600, "README.TXT", 1, 0, 0x20);
	/* names no Windows volume holds: they imitate " -> " and a folder level */
	if (fault == RB_NS_SPOOF) {
		nsent_ascii(&out[0], 0x600, "x -> /etc/passwd", 2, 0, 0x20);
		nsent_ascii(&out[3], 0x600, "d>/e", 0, 0x701, 0);
	}
	/* a reference back to the root: a cycle for path resolution */
	if (fault == RB_NS_CYCLE)
		nsent_ascii(&out[n++], 0x702, "loop", 0, 0x600, 0);
	return n;
}

/* The number of an entry's 0x20 row (F-NS-042) */
static u64 ns_row_number(const struct rb_nsent *e)
{
	return e->row_number ? e->row_number : e->file_number;
}

/* Invented metadata of an entry's record (by its 0x20 row number) */
void rb_ns_record_info(const struct rb_nsent *e, struct refs_record *r)
{
	u64 base = 133000000000000000ULL + ns_row_number(e) * 1000 + e->subdir;

	memset(r, 0, sizeof(*r));
	r->t.creation = base;
	r->t.write = base + 1;
	r->t.change = base + 2;
	r->t.access = base + 3;
	r->attributes_raw = e->attr;
	r->size = e->subdir ? 0 : ns_row_number(e) * 100;
	r->alloc_size = e->subdir ? 0 : (r->size + 4095) / 4096 * 4096;
	r->file_number = e->file_number;
	r->orig_number = e->orig_number;
	r->orig_dir = e->orig_dir;
	r->link_count = e->link_dir ? 3 : 1;
}

/* Name order of directory tables (F-NS-027, F-NS-028) */
static int ns_name_cmp(const u16 *map, const struct rb_nsent *a,
		       const struct rb_nsent *b)
{
	u16 i, n = a->len < b->len ? a->len : b->len;

	for (i = 0; i < n; i++)
		if (map[a->name[i]] != map[b->name[i]])
			return map[a->name[i]] < map[b->name[i]] ? -1 : 1;
	if (a->len != b->len)
		return a->len < b->len ? -1 : 1;
	for (i = 0; i < n; i++)
		if (a->name[i] != b->name[i])
			return a->name[i] < b->name[i] ? -1 : 1;
	return 0;
}

static void ns_sort(const u16 *map, const struct rb_nsent **e, u32 n,
		    bool by_number)
{
	u32 i, j;

	for (i = 1; i < n; i++)
		for (j = i; j > 0; j--) {
			const struct rb_nsent *t = e[j];
			bool after = by_number ?
				ns_row_number(e[j - 1]) > ns_row_number(t) :
				ns_name_cmp(map, e[j - 1], t) > 0;

			if (!after)
				break;
			e[j] = e[j - 1];
			e[j - 1] = t;
		}
}

/* Name row key: 0x30, sub-type, UTF-16LE name (F-NS-003); returns length */
static u16 ns_name_key(u8 *k, const struct rb_nsent *e)
{
	u16 i;

	rb_put16(k, 0x30);
	rb_put16(k + 2, e->subdir || e->link_dir ? 2 : 1);
	for (i = 0; i < e->len; i++)
		rb_put16(k + 4 + 2 * i, e->name[i]);
	return 4 + 2 * e->len;
}

/* Subdirectory reference (F-NS-010 to F-NS-017): 72 or 84 bytes */
static u32 ns_dir_ref(u8 *v, const struct refs_bparams *bp,
		      const struct rb_nsent *e)
{
	u32 len = bp->minor >= 14 ? 84 : 72;
	struct refs_record r;

	rb_ns_record_info(e, &r);
	memset(v, 0, len);
	rb_put64(v + 0x00, e->link_dir ? e->file_number : 0);
	rb_put64(v + 0x08, e->link_dir ? e->link_dir : e->subdir);
	rb_put64(v + 0x30, r.alloc_size);
	rb_put64(v + 0x38, r.size);
	rb_put64(v + 0x10, r.t.creation);
	rb_put64(v + 0x18, r.t.write);
	rb_put64(v + 0x20, r.t.change);
	rb_put64(v + 0x28, r.t.access);
	rb_put32(v + 0x40, e->link_dir ? e->attr : REFS_ATTR_REF_DIRECTORY);
	return len;
}

/*
 * Rows of directory @dir in key order (F-NS-025 to F-NS-028): its own
 * record (0x10), file number to name rows (0x20) by file number, name rows
 * (0x30) by upcased name. @keys and @vals hold RB_NS_KEY_MAX and
 * RB_NS_VAL_MAX bytes per row. Returns the number of rows.
 */
static u32 rb_ns_dir_rows(const struct refs_bparams *bp, const u16 *map,
			  const struct rb_nsent *all, u32 nall, u64 dir,
			  struct rb_row *rows, u8 *keys, u8 *vals, int fault)
{
	bool hit = dir == RB_NS_FAULT_DIR;
	const struct rb_nsent **ent = refs_zalloc(2 * RB_NS_MAX * sizeof(*ent));
	const struct rb_nsent **files = ent + RB_NS_MAX;
	struct rb_nsent self = { .subdir = dir };
	u32 n = 0, ne = 0, nf = 0, i, j, first;
	struct refs_record r;
	u8 *k, *v;

	if (!ent)
		return 0;
	for (i = 0; i < nall; i++)
		if (all[i].parent == dir) {
			ent[ne++] = &all[i];
			if (!all[i].subdir && !all[i].link_dir)
				files[nf++] = &all[i];
		}
	ns_sort(map, ent, ne, false);
	ns_sort(map, files, nf, true);

	/* the directory's own record (F-NS-002) */
	k = keys;
	v = vals;
	memset(k, 0, 4);
	rb_put16(k, 0x10);
	rb_ns_record_info(&self, &r);
	if (dir == 0x703 && bp->minor >= 14 && fault != RB_NS_CASE_DUP)
		r.flags_raw = 0x2;			/* F-NS-024 */
	rb_record(v, bp, true, &r);
	if (!(hit && fault == RB_NS_NO_OWN))
		rows[n++] = (struct rb_row){ k, 4, v, RB_REC_LEN, 0, false };
	if (hit && fault == RB_NS_TWO_OWN)
		rows[n++] = (struct rb_row){ k, 4, v, RB_REC_LEN, 0, false };

	/* file number to name (F-NS-004), not entries */
	for (i = 0; i < nf; i++) {
		const struct rb_nsent *e = files[i];

		if (dir == 0x600 && fault == RB_NS_NUM_KEPT_NOID &&
		    e->file_number == 4)
			continue;
		k = keys + n * RB_NS_KEY_MAX;
		v = vals + n * RB_NS_VAL_MAX;
		memset(k, 0, 24);
		rb_put16(k, 0x20);
		rb_put16(k + 2, 0x8000);
		rb_put64(k + 8, ns_row_number(e));
		memset(v, 0, 12);
		rb_put16(v + 8, 0x0C);
		rb_put16(v + 10, 2 * e->len);
		for (j = 0; j < e->len; j++)
			rb_put16(v + 12 + 2 * j, e->name[j]);
		rows[n] = (struct rb_row){ k, 24, v, 12 + 2 * e->len, 0, false };
		n++;
	}

	/* names (F-NS-003, F-NS-008, F-NS-009) */
	first = n;
	for (i = 0; i < ne; i++) {
		const struct rb_nsent *e = ent[i];
		u16 klen;
		u32 vlen;

		k = keys + n * RB_NS_KEY_MAX;
		v = vals + n * RB_NS_VAL_MAX;
		klen = ns_name_key(k, e);
		if (e->subdir || e->link_dir) {
			vlen = ns_dir_ref(v, bp, e);
		} else {
			rb_ns_record_info(e, &r);
			/*
			 * a record moved on 3.4 and upgraded keeps its first
			 * number at +0x58, here the number of another file of
			 * the directory (F-REC-023, F-NS-036)
			 */
			if (dir == 0x600 && e->file_number == 4 &&
			    (fault == RB_NS_NUM_KEPT || fault == RB_NS_NUM_KEPT_NOID))
				r.file_number = 3;
			rb_record(v, bp, false, &r);
			vlen = RB_REC_LEN;
			/* the first file of the fault directory */
			if (hit && i == 0 && fault == RB_NS_BAD_REC)
				rb_put32(v + REFS_IROOT_SCHEMA_OFF,
					 REFS_SCHEMA_DIRECTORY);
		}
		if (hit && i == 0 && fault == RB_NS_BAD_SUBTYPE)
			rb_put16(k + 2, 3);
		rows[n] = (struct rb_row){ k, klen, v, vlen, 0, false };
		n++;
	}
	if (hit && fault == RB_NS_BAD_ORDER && ne >= 2) {
		struct rb_row t = rows[first];

		rows[first] = rows[first + 1];
		rows[first + 1] = t;
	}

	/* the record of the hard-linked file: key type 0x40 (F-NS-005) */
	for (i = 0; i < nall; i++) {
		const struct rb_nsent *e = &all[i];

		if (e->link_dir != dir || fault == RB_NS_NO_LINKROW)
			continue;
		k = keys + n * RB_NS_KEY_MAX;
		v = vals + n * RB_NS_VAL_MAX;
		memset(k, 0, 24);
		rb_put16(k, 0x40);
		rb_put16(k + 2, 0x8000);
		rb_put64(k + 8, e->file_number);
		rb_put64(k + 16, dir);
		rb_ns_record_info(e, &r);
		rb_record(v, bp, false, &r);
		rows[n] = (struct rb_row){ k, 24, v, RB_REC_LEN, 0, false };
		n++;
		break;		/* one row per file */
	}
	refs_free(ent);
	return n;
}

#define RB_NS_MAX_SEPS	8

/* RB_NS_SEP_CASE: the separators of a directory's leaves, short names only */
static const struct rb_row *ns_case_seps(const u16 *map,
					 const struct rb_row *rows, u32 n,
					 u32 per_leaf, struct rb_row *seps,
					 u8 (*keys)[16])
{
	u32 i, j;

	for (i = 0; i < RB_NS_MAX_SEPS && (i + 1) * per_leaf < n; i++) {
		const struct rb_row *l = &rows[(i + 1) * per_leaf - 1];

		if (refs_le16(l->key) != 0x30 || l[1].klen > 16)
			continue;
		memcpy(keys[i], l[1].key, l[1].klen);
		for (j = 4; j < l[1].klen; j += 2)
			rb_put16(keys[i] + j, map[refs_le16(keys[i] + j)]);
		seps[i].key = keys[i];
		seps[i].klen = l[1].klen;
	}
	return seps;
}

/* The directory trees of a namespace volume, largest first (Many) */
static int rb_ns_directories(u8 *vol, const struct refs_bparams *bp,
			     struct rb_region *rg, int nrg, const u64 *ids,
			     u32 nids, u8 (*refs)[48], int fault)
{
	static const int order[RB_NS_NDIRS] = { 3, 0, 1, 2, 4 };	/* Many first */
	struct rb_nsent *all = refs_zalloc(RB_NS_MAX * sizeof(*all));
	struct rb_row *rows = refs_zalloc(2 * RB_NS_MAX * sizeof(*rows));
	u8 *keys = refs_zalloc(2 * RB_NS_MAX * RB_NS_KEY_MAX);
	u8 *vals = refs_zalloc(2 * RB_NS_MAX * RB_NS_VAL_MAX);
	u16 *map = refs_zalloc(RB_UC_BYTES);
	struct rb_row seps[RB_NS_MAX_SEPS] = {};
	u8 sepkeys[RB_NS_MAX_SEPS][16];
	struct rb_tree_args a = { .bp = bp, .schema = REFS_SCHEMA_DIRECTORY,
				  .per_leaf = 60, .per_inner = 16,
				  .keyed_last = true };
	u32 nall, n;
	int i, ret = -ENOMEM;

	if (!all || !rows || !keys || !vals || !map)
		goto out;
	rb_upcase_map(map);
	nall = rb_ns_entries(all, bp, fault);
	for (i = 0; i < RB_NS_NDIRS; i++) {
		int d = order[i];
		u32 k;

		n = rb_ns_dir_rows(bp, map, all, nall, rb_ns_dirs[d], rows, keys,
				   vals, fault);
		for (k = 0; k < nids && ids[k] != rb_ns_dirs[d]; k++)
			;
		if (k == nids) {
			ret = -EINVAL;
			goto out;
		}
		a.table_id = rb_ns_dirs[d];
		a.seps = fault == RB_NS_SEP_CASE && rb_ns_dirs[d] == 0x702 ?
			 ns_case_seps(map, rows, n, a.per_leaf, seps, sepkeys) :
			 NULL;
		ret = rb_place(vol, rg, nrg, &a, rows, n, refs[k]);
		if (ret)
			goto out;
	}
out:
	refs_free(all);
	refs_free(rows);
	refs_free(keys);
	refs_free(vals);
	refs_free(map);
	return ret;
}
