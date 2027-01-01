// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_row.c - the row codec of the allocator tables (spec 031 T003 to
 * T005): schema 0xE010, F-WR-016, leaf rows keyed by the start of their
 * value (F-BTREE-066).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Choices that are not format facts (the facts leave them open; the list
 * covers the allocator files refs_alloc_*.c and is kept current, change a
 * choice only with a fact that says otherwise):
 *  - a bitmap made for an all-free row with a length that is not a multiple
 *    of 8 gets the padding bits of the 12-cluster rows of table 0x22 (set up
 *    to the end of the byte on 3.7 and 3.14, of the u32 on 3.4); the facts
 *    show them on those rows only, and every other short bitmap row is
 *    refused at decode (F-WR-016: a bitmap row is one container or such a
 *    row);
 *  - decode does not check the padding bits, it keeps them as found; the
 *    bits after the row's length never count;
 *  - a row without bitmap is exactly 0x18 bytes of value (every such row of
 *    the images is), bytes behind that are refused;
 *  - the reserve flags 0x5 and 0x9 (H, F-WR-016) pin the row: nothing takes
 *    from it or changes it;
 *  - the rows of a 3.7 or 3.14 data container take the forms of F-WR-100
 *    (full: a used row without bitmap; all free: an all-free row without
 *    bitmap; see refs_alloc_map.c); other bitmap rows are never collapsed;
 *    a free into a used table 0x21 row without bitmap turns it into a
 *    bitmap row in place, +0x16 kept (0xFFFF becomes 0), and a free into a
 *    3.4 range with no 0x21 row adds a bitmap row for its container (Q-115
 *    G-25, F-WR-100: what Windows' replay and ordinary path write); a free
 *    into a used row without bitmap of table 0x20 or 0x22, or into a 3.4
 *    range whose container is not known or that another row overlaps, is
 *    refused (-EOPNOTSUPP, REFS_AQ_FREE_USED and REFS_AQ_FREE_ROWLESS);
 *  - an all-free row without bitmap that is longer than a container (the
 *    rest of the volume) is split on its first allocation: the container
 *    sized piece that holds the clusters becomes a row of its own (then a
 *    bitmap row), the rest stays one all-free row on each side, every
 *    piece keeping flags, +0x15 and +0x16 as found (F-WR-100 says "split
 *    into per-container rows as data arrives", not the row bytes; +0x16 of
 *    the new 3.4 rows is the one the long row had, H); a row not aligned
 *    to the container size is not split and refuses (-EOPNOTSUPP,
 *    REFS_AQ_LONG_ROW), in find as in take;
 *  - +0x16 on a row of format 2 follows the allocated metadata clusters, +1
 *    per metadata cluster set and -1 per one freed (D, F-WR-016 writer rule);
 *    the caller says whether clusters are metadata, the bits do not; data
 *    never moves it (V: 0 after the first data allocation), and it is left
 *    as found on format 1;
 *  - 3.4 container counters: +0x28 follows the metadata clusters taken and
 *    freed in the container (H, "grows with metadata pages only"); table
 *    0x21's summary metadata count (+0x20) follows the same way (V for the
 *    delta); table 0x22's summary is never recomputed (H);
 *  - the hold list, the undo log and the self check are the allocator's own
 *    (F-WR-021 is H); the self check runs after every table call only when
 *    REFS_ALLOC_DEBUG is defined;
 *  - containers (refs_alloc_cls.c): the class comes from the state word
 *    (F-WR-042) and the key ranges together; an unlisted state, a state
 *    that contradicts the key ranges, or 0x2000, 0x4000, 0x4001 and 0x4200
 *    on 3.4 is UNKNOWN; bit 0x40 or 0x400 is RESERVED on every version
 *    (Q-093); the last container is class TAIL; none of these is allocated
 *    from; the rows that cover a container together own it (table 0x20's
 *    range is in two rows, F-WR-017), a row shorter than a quarter
 *    container inside it (the 12 cluster row of table 0x22) is ignored (H);
 *  - pages go to the first metadata container; when it has no run they go
 *    on into the next table 0x21 row with room in key order, data
 *    containers included (F-WR-117, al->next_meta, set at the open);
 *    without al->next_meta the search stops with -EOPNOTSUPP
 *    (REFS_AQ_NEXT_META);
 *  - data never goes into a metadata container (Windows does so in the
 *    format-time one on 3.7 and 3.14, F-WR-100); a container in state
 *    0x2000 takes data and its state word follows its bitmap at the
 *    commit (F-WR-078, F-WR-100, refs_alloc_cls.c); a full data container
 *    row that holds pages keeps its bitmap (refs_alloc_map.c); a free of
 *    data is allowed in a metadata container, a free of a page only in a
 *    metadata container (or a data container with al->next_meta,
 *    F-WR-117), of a table 0x20/0x21 page only in a 0x20 range, of
 *    a container table page only in a 0x22 range (and the live pages in
 *    the 0x22 row at 0x24, which clear in table 0x22 only);
 *  - pages and data are refused (-ENOSPC) when they would dig into the
 *    reserve: n <= free count - Total Reserved - held + the clusters the
 *    transaction freed and holds (F-WR-042: untouchable for net growth of
 *    both, so a delete's copy-on-write pages on a full volume pass; Total
 *    Reserved = R5 + R6 + containers with bit 0x40 or 0x400 + 0x20 or 8
 *    clusters, F-WR-096, Q-093); without a summary area the reserve is not
 *    known and not enforced, at a cluster size other than 4 KiB and 64 KiB
 *    it refuses (REFS_AQ_RESERVE);
 *  - take and free open the transaction when none is open; it ends with
 *    refs_alloc_checkpointed() (or refs_alloc_durable() when no checkpointed
 *    call came) or refs_alloc_abort(); a free holds the run with
 *    sequence seq + 1 unless this transaction took it; durable of
 *    checkpoint M releases sequence M - 1 and below (freed by N, available
 *    once N + 1 is durable); the clock plays no part;
 *  - the free space figure is the free clusters of data containers less
 *    the held ones;
 *  - the fixed set (refs_alloc_fixed.c): control block run of 16 KiB / cluster
 *    size clusters, at least 1, and 1 at the second block (H beyond 4 and
 *    64 KiB); "dual" comes from the bits of the 0x22 row at 0x24;
 *  - a volume opened without Logfile Information (REFS_AOPEN_NO_LOG) takes
 *    and frees nothing (-EROFS): its fixed set is incomplete;
 *  - opening (refs_alloc_load.c): other versions, compacted or compressed
 *    containers, more rows in a table than containers + REFS_AOPEN_MAX_ROWS
 *    and rows
 *    that do not decode, overlap or lie outside the volume refuse; a
 *    summary that disagrees with its rows does not; a volume without
 *    Logfile Information refuses unless REFS_AOPEN_NO_LOG; the summary
 *    area is kept whole and only the V words are written back; the hold is
 *    seeded from the pages of the older checkpoint (tables, objects,
 *    directories, records, streams; not data clusters) that the newest
 *    bitmap shows free, and is unknown (take -EROFS until a checkpoint is
 *    durable) when there is no valid older checkpoint or the walk fails.
 */
#include "refs_alloc.h"
#include "refs_le.h"
#include "refs_shim.h"
#include "refs_util.h"
#include "refs_wver.h"

static const char * const refs_aq_text[REFS_AQ_COUNT] = {
	[REFS_AQ_NONE] = "no open question",
	[REFS_AQ_FREE_USED] =
		"F-WR-100: only a used row of table 0x21 is known to turn back into a bitmap row (Q-115 G-25), not one of table 0x20 or 0x22",
	[REFS_AQ_FREE_ROWLESS] =
		"F-WR-100: a range with no 0x21 row (3.4) whose container is not known, or that another row overlaps, cannot get a bitmap row",
	[REFS_AQ_LONG_ROW] =
		"Q-new (031 plan, unbuildable item 5): a long all-free row that is not aligned to the container size cannot be split for its first allocation",
	[REFS_AQ_NEXT_META] =
		"Q-097 (1): which container Windows names after the first metadata container is not known (H)",
	[REFS_AQ_RESERVE] =
		"F-WR-096: the reserve (Total Reserved) is not known at this cluster size, so no data or page may be taken",
	[REFS_AQ_FORMAT_CS] =
		"F-WR-066, F-WR-096: the layout of a new volume is known for 4 KiB and 64 KiB clusters only",
	[REFS_AQ_RUNS_FULL] =
		"F-WR-130: where pages of tables 0x20 and 0x22 go once their runs on 3.1 to 3.3 are full is not known (W-7 of spec 046)",
	[REFS_AQ_META_CONT0] =
		"3.1 to 3.3: metadata pages stay in the format-time metadata container (real cluster 0) until it is full; no page goes into another container: metadata outside the format-time container (Server 2016 fails, cause open, RE 2026-12-16)",
};

/**
 * refs_alloc_qtext() - the text of an open question
 * @q: the question
 *
 * Return: a message naming the question, for the log.
 */
const char *refs_alloc_qtext(enum refs_aq q)
{
	if ((unsigned int)q >= REFS_AQ_COUNT)
		return refs_aq_text[REFS_AQ_NONE];
	return refs_aq_text[q];
}

/**
 * refs_arow_fmt() - the row format a table has on a version
 * @vkey: version key (refs_wver_key())
 * @tbl: the table
 *
 * Return: 2 for table 0x21 on 3.7 and 3.14, else 1 (D, F-WR-016: the
 * driver reads +0x16 only for 2).
 */
u8 refs_arow_fmt(unsigned int vkey, enum refs_atab tbl)
{
	return tbl == REFS_AT_MEDIUM && refs_wver_3x_from(vkey, 7) ? 2 : 1;
}

/**
 * refs_arow_free_of() - the free count to store in a row (F-WR-016)
 * @len: clusters of the row
 * @set: set bits of the bitmap (rows with a bitmap)
 * @bitmap: the row has a bitmap
 * @used: a row without bitmap is all used
 *
 * With a bitmap: the length minus the set bits. Without one: 0 when all
 * used, the length when all free, 0xFFFF when that does not fit 16 bits.
 *
 * Return: the u16 to store.
 */
u16 refs_arow_free_of(u64 len, u64 set, bool bitmap, bool used)
{
	u64 f;

	if (bitmap)
		f = set >= len ? 0 : len - set;
	else
		f = used ? 0 : len;
	return f > REFS_AROW_FREE_MAX ? REFS_AROW_FREE_MAX : (u16)f;
}

/**
 * refs_arow_bm_bytes() - bytes of bitmap a new bitmap row gets
 * @len: clusters of the row
 *
 * One bit per cluster, ceil(len / 8) bytes rounded up to a multiple of 8
 * bytes (V, F-WR-016): 2,048 bytes for 0x4000 clusters, 128 for 0x400 and 8
 * for the 12-cluster rows of table 0x22.
 *
 * Return: bytes.
 */
u32 refs_arow_bm_bytes(u64 len)
{
	return (u32)(((len + 63) / 64) * 8);
}

/**
 * refs_arow_val_len() - length of the value refs_arow_encode() writes
 * @a: a row
 *
 * Return: 0x18 without a bitmap, 0x18 plus the bitmap bytes with one
 * (2,072 at 4 KiB clusters, 152 at 64 KiB, F-WR-016).
 */
u32 refs_arow_val_len(const struct refs_arow *a)
{
	return REFS_AROW_BM_OFF + (a->bm ? a->bm_len : 0);
}

static u64 popcount_bits(const u8 *bm, u64 nbits)
{
	u64 n = 0, i;

	for (i = 0; i < nbits / 8; i++) {
		u8 v = bm[i];

		while (v) {
			v &= v - 1;
			n++;
		}
	}
	if (nbits % 8) {
		u8 v = bm[i] & (u8)((1u << (nbits % 8)) - 1);

		while (v) {
			v &= v - 1;
			n++;
		}
	}
	return n;
}

/**
 * refs_arow_set_bits() - set bits of a bitmap row, within its length
 * @a: a row
 *
 * Return: the number of allocated clusters of a row with a bitmap, the
 * length for a used row without one, 0 for an all-free row.
 */
u64 refs_arow_set_bits(const struct refs_arow *a)
{
	if (a->bm)
		return popcount_bits(a->bm, a->len);
	return a->free ? 0 : a->len;
}

/*
 * Flags seen (V, F-WR-016): 0x1, 0x2 and 0x5 on 3.4, 3.7 and 3.14, 0x9 on
 * 3.14 only; 0x1, 0x5 and 0x9 go with a bitmap, 0x2 without one. 3.1 to
 * 3.3 (F-WR-130, F-WR-125 Q-110 (3)): only 0x1, 0x2 and 0x6, the last
 * without a bitmap (an all-free reserved range, never used). Anything else
 * is unknown.
 */
static bool flags_known(u16 flags, bool bitmap, unsigned int vkey)
{
	const struct refs_ver_rules *vr = refs_ver_rules(vkey);

	if (vr && vr->old)
		return bitmap ? flags == REFS_AF_BITMAP :
		       flags == REFS_AF_WHOLE ||
		       flags == (REFS_AF_WHOLE | REFS_AF_RESERVE4);
	if (!bitmap)
		return flags == REFS_AF_WHOLE;
	return flags == REFS_AF_BITMAP ||
	       flags == (REFS_AF_BITMAP | REFS_AF_RESERVE4) ||
	       (vkey == 14 && flags == (REFS_AF_BITMAP | REFS_AF_RESERVE8));
}

/**
 * refs_arow_make_bitmap() - give an all-free row without bitmap its bitmap
 * @r: the row, without bitmap; @r->len and @r->vkey set
 *
 * A zeroed bitmap of refs_arow_bm_bytes() bytes. When the length is not a
 * multiple of 8 the bits behind it are set, as Windows writes the
 * 12-cluster rows of table 0x22: up to the end of the byte on 3.7 and 3.14
 * (`00f0 0000 0000 0000`), up to the end of the u32 on 3.4 (`00f0 ffff 0000
 * 0000`), the rest 0 (V for those rows; applied to any such length). On
 * 3.1 to 3.3 only the first row of table 0x22 has padding bits, every
 * other short row none (F-WR-130): no bits are set here. Only the bitmap
 * fields are set; flags and the free count are the caller's.
 *
 * Return: 0 or -ENOMEM; @r is unchanged on failure.
 */
int refs_arow_make_bitmap(struct refs_arow *r)
{
	const struct refs_ver_rules *vr = refs_ver_rules(r->vkey);
	u32 bl = refs_arow_bm_bytes(r->len);
	u64 i, padend = r->len;
	u8 *bm = refs_zalloc(bl);

	if (!bm)
		return -ENOMEM;
	if (r->len % 8 && !(vr && vr->old)) {
		u64 unit = r->vkey == 4 ? 32 : 8;

		padend = (r->len + unit - 1) / unit * unit;
		if (padend > (u64)bl * 8)
			padend = (u64)bl * 8;
	}
	for (i = r->len; i < padend; i++)
		bm[i >> 3] |= 1u << (i & 7);
	r->bm = bm;
	r->bm_len = bl;
	return 0;
}

/**
 * refs_arow_decode() - decode one leaf row of table 0x20, 0x21 or 0x22
 * @row: the row; its value starts with the key (F-BTREE-066)
 * @vkey: version key (refs_wver_key())
 * @cont_clusters: clusters per container, the longest a bitmap row can be
 *	(V, F-WR-016); 0 when not known (REFS_AROW_BM_MAX)
 * @tbl: the table the row is from
 * @out: the decoded row; its bitmap is a copy, release it with
 *	refs_arow_release()
 *
 * Rows without a bitmap may be of any length (a long all-free or merged
 * all-used range). Refuses (-REFS_EFSCORRUPTED) a key that is not 16 bytes,
 * a value that does not repeat the key, a zero length, a bitmap offset other
 * than 0 or 0x18, a bitmap row longer than a container, a bitmap of another
 * length than refs_arow_bm_bytes(), a free count that disagrees with the
 * bitmap, a free count of a row without bitmap that is neither 0 nor the
 * length (0xFFFF when long), a value longer than 0x18 without a bitmap, flags
 * that are not known for the version (flags_known()) and a row format other
 * than the table's (refs_arow_fmt()).
 *
 * Return: 0, -REFS_EFSCORRUPTED, -EOPNOTSUPP for a version without
 * allocator rules (refs_ver_rules()), -EINVAL for a table that does not
 * exist, -ENOMEM.
 */
int refs_arow_decode(const struct refs_row *row, unsigned int vkey,
		     u64 cont_clusters, enum refs_atab tbl,
		     struct refs_arow *out)
{
	const u8 *v;
	u64 start, len, end;
	u32 bm_len;
	bool bitmap;

	memset(out, 0, sizeof(*out));
	if ((unsigned int)tbl >= REFS_AT_COUNT)
		return -EINVAL;
	if (!refs_ver_rules(vkey))
		return -EOPNOTSUPP;
	if (row->key_len != REFS_AROW_KEY_LEN ||
	    row->val_len < REFS_AROW_BM_OFF)
		return -REFS_EFSCORRUPTED;
	v = row->val;
	if (memcmp(row->key, v, REFS_AROW_KEY_LEN))
		return -REFS_EFSCORRUPTED;
	start = refs_le64(v);
	len = refs_le64(v + 8);
	if (!len || check_add_overflow(start, len, &end))
		return -REFS_EFSCORRUPTED;
	if (v[REFS_AROW_FMT_OFF] != refs_arow_fmt(vkey, tbl))
		return -REFS_EFSCORRUPTED;

	out->start = start;
	out->len = len;
	out->free = refs_le16(v + REFS_AROW_FREE_OFF);
	out->flags = refs_le16(v + REFS_AROW_FLAGS_OFF);
	out->bmoff = v[REFS_AROW_BMOFF_OFF];
	out->fmt = v[REFS_AROW_FMT_OFF];
	out->nc = refs_le16(v + REFS_AROW_NC_OFF);
	out->table = tbl;
	out->vkey = vkey;
	out->bmax = cont_clusters > U32_MAX ? 0 : (u32)cont_clusters;

	if (out->bmoff == REFS_AROW_BMOFF_BITMAP) {
		u64 set;

		if (len > refs_arow_bmax(out))
			return -REFS_EFSCORRUPTED;
		bm_len = row->val_len - REFS_AROW_BM_OFF;
		if (bm_len != refs_arow_bm_bytes(len))
			return -REFS_EFSCORRUPTED;
		set = popcount_bits(v + REFS_AROW_BM_OFF, len);
		if (out->free != refs_arow_free_of(len, set, true, false))
			return -REFS_EFSCORRUPTED;
		out->bm = refs_alloc(bm_len);
		if (!out->bm)
			return -ENOMEM;
		memcpy(out->bm, v + REFS_AROW_BM_OFF, bm_len);
		out->bm_len = bm_len;
		bitmap = true;
	} else if (!out->bmoff) {
		if (row->val_len != REFS_AROW_BM_OFF)
			return -REFS_EFSCORRUPTED;
		if (out->free &&
		    out->free != refs_arow_free_of(len, 0, false, false))
			return -REFS_EFSCORRUPTED;
		bitmap = false;
	} else {
		return -REFS_EFSCORRUPTED;
	}
	if (!flags_known(out->flags, bitmap, vkey)) {
		refs_arow_release(out);
		return -REFS_EFSCORRUPTED;
	}
	out->pinned = out->flags != REFS_AF_BITMAP && out->flags != REFS_AF_WHOLE;
	return 0;
}

/**
 * refs_arow_encode() - write a row's value back exactly as decoded
 * @a: the row
 * @val: buffer for the value; its first 16 bytes are the key
 *	(F-BTREE-066), so the key needs no separate copy
 * @cap: size of @val
 * @len: the value length written, refs_arow_val_len()
 *
 * Unknown flag bits and the +0x16 of a row nothing changed are written as
 * held: decode then encode of an untouched row is byte identical.
 *
 * Return: 0, -EINVAL for a row whose bitmap and bitmap offset disagree or
 * whose bitmap covers more than one container (F-WR-016),
 * -ENOSPC when @cap is too small.
 */
int refs_arow_encode(const struct refs_arow *a, u8 *val, u32 cap, u32 *len)
{
	u32 need = refs_arow_val_len(a);

	if (a->bmoff != (a->bm ? REFS_AROW_BMOFF_BITMAP : 0) ||
	    (a->bm && (!refs_arow_bm_ok(a) || a->len > refs_arow_bmax(a))))
		return -EINVAL;
	if (cap < need)
		return -ENOSPC;
	refs_put_le64(val, a->start);
	refs_put_le64(val + 8, a->len);
	refs_put_le16(val + REFS_AROW_FREE_OFF, a->free);
	refs_put_le16(val + REFS_AROW_FLAGS_OFF, a->flags);
	val[REFS_AROW_BMOFF_OFF] = a->bmoff;
	val[REFS_AROW_FMT_OFF] = a->fmt;
	refs_put_le16(val + REFS_AROW_NC_OFF, a->nc);
	if (a->bm)
		memcpy(val + REFS_AROW_BM_OFF, a->bm, a->bm_len);
	*len = need;
	return 0;
}

/**
 * refs_arow_release() - free a row's bitmap
 * @a: a row; zeroed afterwards
 */
void refs_arow_release(struct refs_arow *a)
{
	refs_free(a->bm);
	memset(a, 0, sizeof(*a));
}
