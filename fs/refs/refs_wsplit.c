// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wsplit.c - the split point and the separator keys of the B+ tree
 * writer (spec 032 T009 to T012).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed (docs/format/write-side.md F-WR-050, F-WR-054):
 *  - D, the driver's split calculation (CalculateSplitEntry): the rows in
 *    key order with the new row at its place, each counted as its size plus
 *    4 (its key index slot), against share x (key index offset - 0x28) /
 *    100 of the page being split; the rows up to the target stay left, the
 *    rest go to a new right page (V on 3.4: the first split of F-WR-050
 *    kept 13,892 of 15,996 bytes, 87 % to 91 %);
 *  - V, separators of names: the left page's last key cut one character
 *    after the first position where it differs from the right page's first
 *    key, that last character raised by one ("f00017/" between f00017.txt
 *    and f00018.txt, "f0000:" between f00009.txt and f00010.txt);
 *  - V, separators of stream tables: the last VCN the left page covers
 *    (start VCN + cluster count - 1 of its last extent, F-BTREE-063),
 *    which for extents of one cluster is the left page's last key exactly
 *    (F-WR-118: VCN 0xF70, 1 after 248 rows at a stride of 16), as a
 *    16-byte key (u64 VCN, then 1, F-WR-054). F-WR-054's "right page's
 *    first VCN minus 1" is the same number in tables without holes.
 *
 * Writer choices, not format facts:
 *  - the share is an argument, not fixed here (the policy table,
 *    refs_wpolicy.c, owns it); any split point is valid for a reader;
 *  - at least one row stays on each side, so a row larger than half a page
 *    does not leave an empty page; the first row that crosses the target
 *    goes right, also when the new row is that row; a split whose half would
 *    not fit a page moves to the nearest point where both halves fit, and
 *    is refused when none does;
 *  - "the key index offset" of the target is read as that of the page as it
 *    is, before the new row (space less 4 bytes per existing row);
 *  - the first difference of two names is found on the units the table's
 *    comparator sees (through the upcase table), the last unit is raised
 *    on the stored unit; the result is checked with the table's comparator
 *    (left < separator < right) and the full left key is used when it
 *    fails, when the units are equal up to the shorter name (a prefix), or
 *    when the left name has no unit behind the first difference;
 *  - the check is separator < right key, strict (the task list writes
 *    "<="): a separator equal to the right page's first key would send a
 *    lookup of that key to the left page (F-BTREE-056); for names the
 *    separator is also above the left key (the left key itself is the
 *    fallback), for stream tables at or above it;
 *  - tables without a rule in the facts (every table but directories and
 *    stream tables) take the left page's last key unchanged;
 *  - the second u64 of a VCN separator is 1 as in F-WR-054; the cluster
 *    count is read from a 12-byte extent key only (any other key covers
 *    its first VCN); a separator that is not at or above the left key and
 *    below the right one falls back to the right page's first VCN minus 1,
 *    and that to the left key;
 *  - the allocator tables and second index roots of ReFS 1.x: the last block
 *    of the left page's last range, then 1 (F-V1X-061, V). It does not have
 *    to be raised later: a range above it goes into the page on its right.
 */
#include "refs_le.h"
#include "refs_util.h"
#include "refs_wsplit.h"

/* Directory row key type of a name row (F-NS-025) */
#define REFS_WSEP_KEY_NAME	0x30
/* Name keys: u16 type, u16 sub-type, then UTF-16 units (F-NS-027) */
#define REFS_WSEP_NAME_HDR	4
/* Schemas: directories (F-BTREE-068) and the two stream table schemas */
#define REFS_WSEP_SCHEMA_DIR	0x130
#define REFS_WSEP_SCHEMA_STREAM1	0x1A0
#define REFS_WSEP_SCHEMA_STREAM2	0x200
/* 3.1/3.2 data stream tables: 0x1A0's rows (F-V31-007, F-WR-131 W-3b) */
#define REFS_WSEP_SCHEMA_STREAM31	0x120

/**
 * refs_wsplit_point() - how many rows stay on the left page of a split
 * @n: the node being split; its rows are in key order
 * @new_pos: the index in the combined list where the new row goes: 0 to
 *	@n->nrows; ignored without a new row. On an inner node that has its
 *	last row (flag 0x2) it may not be @n->nrows: the new row would come
 *	behind the last one
 * @new_size: size of the new row as refs_wnode_row_size() gives it, or 0
 *	for a split without a new row
 * @pct: the share of the page that stays left, REFS_WPOL_PCT_MIN to
 *	REFS_WPOL_PCT_MAX (the policy table's, 90 for an insert)
 * @left_rows: set to the number of rows of the combined list (the rows with
 *	the new one at its place) that stay on the left page; the others go to
 *	the new right page
 *
 * The rows are counted from the left, each as its size plus 4 for its key
 * index slot, against @pct x body / 100 where body is refs_wnode_body() of
 * the node as it is; the rows up to the target stay, the first row that
 * crosses it goes right (F-WR-050, D). At least one row stays on each side,
 * and both halves must fit a page: when the share would leave one half
 * above the capacity (a new row of 15 KB on a nearly full page, say) the
 * point moves to the nearest one where both fit.
 *
 * Return: 0, -EINVAL for a share outside the limits, a position that is not
 * allowed, or fewer than two rows to share between two pages, -ENOSPC when no
 * split into two pages makes both fit (the caller needs three pages).
 */
int refs_wsplit_point(const struct refs_wnode *n, u32 new_pos, u32 new_size,
		      u8 pct, u32 *left_rows)
{
	u64 target, acc = 0, total = 0, cap = refs_wnode_cap(n);
	u32 m, i, left = 0, lmin = 0, lmax = 0;

	if (pct < 1 || pct > 99)
		return -EINVAL;
	if (new_size && new_pos > n->nrows)
		return -EINVAL;
	if (new_size && n->level && n->nrows && new_pos == n->nrows &&
	    (n->rows[n->nrows - 1].flags & REFS_ROW_FLAG_LAST))
		return -EINVAL;
	m = n->nrows + (new_size ? 1 : 0);
	if (m < 2)
		return -EINVAL;
	target = (u64)pct * refs_wnode_body(n) / 100;
	for (i = 0; i < m; i++) {
		u32 size;

		if (new_size && i == new_pos)
			size = new_size;
		else
			size = n->rows[new_size && i > new_pos ? i - 1 : i].size;
		total += (u64)size + REFS_WNODE_SLOT;
	}
	/*
	 * the point of the share, then the range of points where both halves
	 * fit: the left sum is at most the capacity, the right one too
	 */
	for (i = 0; i < m - 1; i++) {
		u32 size;

		if (new_size && i == new_pos)
			size = new_size;
		else
			size = n->rows[new_size && i > new_pos ? i - 1 : i].size;
		acc += (u64)size + REFS_WNODE_SLOT;
		if (acc <= target)
			left = i + 1;
		if (acc <= cap)
			lmax = i + 1;
		if (!lmin && total - acc <= cap)
			lmin = i + 1;
	}
	if (left < 1)
		left = 1;
	if (!lmin || !lmax || lmin > lmax)
		return -ENOSPC;
	if (left < lmin)
		left = lmin;
	if (left > lmax)
		left = lmax;
	*left_rows = left;
	return 0;
}

/**
 * refs_wsplit_half_old() - the cut of a 3.1/3.2 record leaf (F-WR-131 W-3a)
 * @n: the full leaf, before the new row is added
 * @new_pos: where the new row goes
 * @new_size: its size (refs_wnode_new_size())
 * @left_rows: set to the rows left of the cut, the new row counted
 *
 * The left page keeps the first of the existing rows up to about half
 * their bytes, the rest and the new row go right (V on Windows' splits;
 * "about half" is a fit, H, and the facts leave the cut free): the prefix
 * of the existing rows whose bytes come nearest to half of theirs, the
 * shorter one on a tie, at least one row on each side. The new row joins
 * the side its key falls in.
 *
 * Return: 0; -EINVAL for fewer than two rows; -ENOSPC when either side
 * would not fit a page (the caller cuts by its own rule then).
 */
int refs_wsplit_half_old(const struct refs_wnode *n, u32 new_pos,
			 u32 new_size, u32 *left_rows)
{
	u64 total = 0, acc = 0, best = U64_MAX, lsum = 0,
	    cap = refs_wnode_cap(n);
	u32 i, k = 0, left;

	if (!new_size || new_pos > n->nrows || n->nrows < 2 || n->level)
		return -EINVAL;
	for (i = 0; i < n->nrows; i++)
		total += (u64)n->rows[i].size + REFS_WNODE_SLOT;
	for (i = 0; i + 1 < n->nrows; i++) {
		u64 d;

		acc += (u64)n->rows[i].size + REFS_WNODE_SLOT;
		d = 2 * acc > total ? 2 * acc - total : total - 2 * acc;
		if (d < best) {
			best = d;
			k = i + 1;
			lsum = acc;
		}
	}
	left = k;
	if (new_pos < k) {
		left++;
		lsum += (u64)new_size + REFS_WNODE_SLOT;
	}
	if (lsum > cap ||
	    total + new_size + REFS_WNODE_SLOT - lsum > cap)
		return -ENOSPC;
	*left_rows = left;
	return 0;
}

/**
 * refs_wsplit_half_index() - the cut of a 3.1/3.2 record index page
 * @n: the overfull index page, its new rows already in it
 * @left_rows: set to the rows left of the cut
 *
 * F-WR-132 (b) states the form of a split record index page (V) but not
 * where Windows cuts it (its pages hold dead copies, so their fill follows
 * page area, H). The writer uses the fit of the leaves
 * (refs_wsplit_half_old(), a free choice): the prefix of the rows whose
 * bytes come nearest to half of all, the shorter one on a tie, at least
 * one row on each side.
 *
 * Return: 0; -EINVAL for fewer than two rows or a leaf; -ENOSPC when
 * either side would not fit a page (the caller cuts by its own rule then).
 */
int refs_wsplit_half_index(const struct refs_wnode *n, u32 *left_rows)
{
	u64 total = 0, acc = 0, best = U64_MAX, lsum = 0,
	    cap = refs_wnode_cap(n);
	u32 i, k = 0;

	if (n->nrows < 2 || !n->level)
		return -EINVAL;
	for (i = 0; i < n->nrows; i++)
		total += (u64)n->rows[i].size + REFS_WNODE_SLOT;
	for (i = 0; i + 1 < n->nrows; i++) {
		u64 d;

		acc += (u64)n->rows[i].size + REFS_WNODE_SLOT;
		d = 2 * acc > total ? 2 * acc - total : total - 2 * acc;
		if (d < best) {
			best = d;
			k = i + 1;
			lsum = acc;
		}
	}
	if (lsum > cap || total - lsum > cap)
		return -ENOSPC;
	*left_rows = k;
	return 0;
}

static u16 fold_unit(const u16 *upcase, const u8 *p, u32 i)
{
	u16 u = refs_le16(p + 2 * i);

	return upcase ? upcase[u] : u;
}

/*
 * left < sep < right under the table's order (@eq: left <= sep); true when
 * no order is known
 */
static bool sep_between(refs_key_cmp cmp, const void *ctx, const u8 *left,
			u16 llen, const u8 *sep, u16 slen, const u8 *right,
			u16 rlen, bool eq)
{
	int c;

	if (!cmp)
		return true;
	if (cmp(ctx, left, llen, sep, slen, &c) || c > (eq ? 0 : -1))
		return false;
	if (cmp(ctx, sep, slen, right, rlen, &c) || c >= 0)
		return false;
	return true;
}

/**
 * refs_wsep_name() - the separator between two name rows
 * @upcase: the volume's upcase table (REFS_UPCASE_ENTRIES units) the
 *	comparator folds with, or NULL to compare raw units
 * @cmp: key order of the table, or NULL to skip the check of the result
 * @cmp_ctx: passed to @cmp
 * @left: the left page's last key: key type, sub-type, UTF-16LE name
 * @llen: its length, even and at least 4
 * @right: the right page's first key, of the same form
 * @rlen: its length
 * @out: gets the separator; room for @llen bytes
 * @outlen: set to its length
 *
 * The left key cut one unit after the first position where the two names
 * differ, with that last unit raised by one (F-WR-050): "f00017/" between
 * f00017.txt and f00018.txt. The key type and sub-type are the left key's.
 * It is checked with @cmp (left < separator < right, F-BTREE-056); the
 * left key itself is used when the check fails, when one name is the
 * prefix of the other, when the left name ends at or before the first
 * difference, or when the last unit is 0xFFFF.
 *
 * Return: 0, -EINVAL for a key that is not a name key form or keys that
 * are not in order (left not below right).
 */
int refs_wsep_name(const u16 *upcase, refs_key_cmp cmp, const void *cmp_ctx,
		   const u8 *left, u16 llen, const u8 *right, u16 rlen,
		   u8 *out, u16 *outlen)
{
	u32 nl, nr, n, p, i, cut;
	int c;

	if (llen < REFS_WSEP_NAME_HDR || rlen < REFS_WSEP_NAME_HDR ||
	    (llen | rlen) & 1)
		return -EINVAL;
	if (cmp && (cmp(cmp_ctx, left, llen, right, rlen, &c) || c >= 0))
		return -EINVAL;
	memcpy(out, left, llen);
	*outlen = llen;

	nl = (llen - REFS_WSEP_NAME_HDR) / 2;
	nr = (rlen - REFS_WSEP_NAME_HDR) / 2;
	n = nl < nr ? nl : nr;
	for (p = 0; p < n; p++)
		if (fold_unit(upcase, left + REFS_WSEP_NAME_HDR, p) !=
		    fold_unit(upcase, right + REFS_WSEP_NAME_HDR, p))
			break;
	if (p == n)		/* a prefix: no difference to cut after */
		return 0;
	cut = p + 2;
	if (cut > nl)		/* nothing behind the first difference */
		return 0;
	i = REFS_WSEP_NAME_HDR + 2 * (cut - 1);
	if (refs_le16(out + i) == 0xFFFF)
		return 0;
	refs_put_le16(out + i, refs_le16(out + i) + 1);
	if (sep_between(cmp, cmp_ctx, left, llen, out,
			REFS_WSEP_NAME_HDR + 2 * cut, right, rlen, false)) {
		*outlen = REFS_WSEP_NAME_HDR + 2 * cut;
		return 0;
	}
	memcpy(out, left, llen);
	return 0;
}

/**
 * refs_wsep_table_of() - how the separators of a table are made
 * @schema: schema ID of the table (F-BTREE-020)
 *
 * Return: REFS_WSEP_DIR for directories (0x130), REFS_WSEP_VCN for stream
 * tables (0x1A0, 0x200; 0x120 on 3.1 and 3.2: 0x1A0's rows, F-V31-007,
 * and leaves after a split based on the VCN of the separator to their
 * left, F-WR-131 W-3b), REFS_WSEP_RANGE for the allocator tables (0xE010),
 * REFS_WSEP_LAST for every other table. The block reference counts (0xE0B0)
 * and the integrity state (0xE080) have separators of ranges too, but the
 * writer never splits a page there: it only updates rows of the same size.
 */
enum refs_wsep_table refs_wsep_table_of(u32 schema)
{
	switch (schema) {
	case REFS_WSEP_SCHEMA_DIR:
		return REFS_WSEP_DIR;
	case REFS_WSEP_SCHEMA_STREAM1:
	case REFS_WSEP_SCHEMA_STREAM2:
	case REFS_WSEP_SCHEMA_STREAM31:
		return REFS_WSEP_VCN;
	case REFS_WSEP_SCHEMA_RANGE:
		return REFS_WSEP_RANGE;
	}
	return REFS_WSEP_LAST;
}

static int sep_last(const u8 *left, u16 llen, u8 *out, u16 outmax, u16 *outlen)
{
	if (llen > outmax)
		return -ENOSPC;
	memcpy(out, left, llen);
	*outlen = llen;
	return 0;
}

/**
 * refs_wsep_vcn_last() - the last VCN a stream table key covers
 * @key: a key of a stream table, at least 8 bytes
 * @klen: its length
 *
 * Of an extent row's 12-byte key the start VCN plus the cluster count less
 * 1 (F-REC-066, F-REC-067, F-BTREE-063); of any other key (a separator, a
 * test's own keys) its first u64.
 *
 * Return: the VCN.
 */
u64 refs_wsep_vcn_last(const u8 *key, u16 klen)
{
	u64 vcn = refs_le64(key);
	u32 n;

	if (klen != REFS_WSEP_EXT_KEY_LEN)
		return vcn;
	n = refs_le32(key + 8);
	if (n && vcn + (n - 1) >= vcn)
		vcn += n - 1;
	return vcn;
}

/*
 * Stream tables: the last VCN the left page covers, then 1 (F-WR-118,
 * F-BTREE-063); else the right page's first VCN minus 1 (F-WR-054)
 */
static int sep_vcn(refs_key_cmp cmp, const void *cmp_ctx, const u8 *left,
		   u16 llen, const u8 *right, u16 rlen, u8 *out, u16 outmax,
		   u16 *outlen)
{
	u64 vcn;

	if (outmax < REFS_WSEP_VCN_KEY_LEN)
		return -ENOSPC;
	if (rlen < 8 || llen < 8)
		return -EINVAL;
	refs_put_le64(out, refs_wsep_vcn_last(left, llen));
	refs_put_le64(out + 8, 1);
	if (sep_between(cmp, cmp_ctx, left, llen, out, REFS_WSEP_VCN_KEY_LEN,
			right, rlen, true)) {
		*outlen = REFS_WSEP_VCN_KEY_LEN;
		return 0;
	}
	vcn = refs_le64(right);
	if (vcn > 0) {
		refs_put_le64(out, vcn - 1);
		refs_put_le64(out + 8, 1);
		if (sep_between(cmp, cmp_ctx, left, llen, out,
				REFS_WSEP_VCN_KEY_LEN, right, rlen, true)) {
			*outlen = REFS_WSEP_VCN_KEY_LEN;
			return 0;
		}
	}
	return sep_last(left, llen, out, outmax, outlen);
}

/**
 * refs_wsep_range_last() - the last block a key of a range table covers
 * @key: a key (first block, blocks), at least 16 bytes; a separator of the
 *	right form (last block, 1) too
 * @klen: its length
 *
 * Return: the block; the first one when the key has no usable length.
 */
u64 refs_wsep_range_last(const u8 *key, u16 klen)
{
	u64 first = refs_le64(key), n;

	if (klen < REFS_WSEP_VCN_KEY_LEN)
		return first;
	n = refs_le64(key + 8);
	return n && first + (n - 1) >= first ? first + (n - 1) : first;
}

/* Ranges (first, count): the last one the left page covers, then 1 */
static int sep_range(const u8 *left, u16 llen, const u8 *right, u16 rlen,
		     u8 *out, u16 outmax, u16 *outlen)
{
	u64 first, n;

	if (llen != REFS_WSEP_VCN_KEY_LEN || rlen != llen)
		return -EINVAL;
	if (outmax < llen)
		return -ENOSPC;
	first = refs_le64(left);
	n = refs_le64(left + 8);
	if (!n || first + (n - 1) < first || first + (n - 1) >= refs_le64(right))
		return -EINVAL;
	refs_put_le64(out, first + (n - 1));
	refs_put_le64(out + 8, 1);
	*outlen = llen;
	return 0;
}

/**
 * refs_wsep_key() - the separator between two pages, by kind of table
 * @kind: from refs_wsep_table_of()
 * @upcase: the volume's upcase table, for names (see refs_wsep_name())
 * @cmp: key order of the table, or NULL to skip checks
 * @cmp_ctx: passed to @cmp
 * @left: the left page's last key
 * @llen: its length
 * @right: the right page's first key
 * @rlen: its length
 * @out: gets the separator
 * @outmax: room in @out; @llen bytes, and at least REFS_WSEP_VCN_KEY_LEN
 *	for a stream table, are enough
 * @outlen: set to its length
 *
 * Names of a directory table (key type 0x30) are cut by refs_wsep_name();
 * a stream table's separator is the last VCN the left page covers, a range
 * table's the last block of its last range; every
 * other key is the left page's last key unchanged (no rule in the facts,
 * and a separator only has to order the children, F-BTREE-056).
 *
 * Return: 0, -ENOSPC for a small @out, or -EINVAL for keys of a form the
 * kind does not take.
 */
int refs_wsep_key(enum refs_wsep_table kind, const u16 *upcase,
		  refs_key_cmp cmp, const void *cmp_ctx, const u8 *left,
		  u16 llen, const u8 *right, u16 rlen, u8 *out, u16 outmax,
		  u16 *outlen)
{
	if (!left || !right || !out || !outlen)
		return -EINVAL;
	switch (kind) {
	case REFS_WSEP_DIR:
		if (llen >= REFS_WSEP_NAME_HDR && rlen >= REFS_WSEP_NAME_HDR &&
		    refs_le16(left) == REFS_WSEP_KEY_NAME &&
		    refs_le16(right) == REFS_WSEP_KEY_NAME) {
			if (outmax < llen)
				return -ENOSPC;
			return refs_wsep_name(upcase, cmp, cmp_ctx, left, llen,
					      right, rlen, out, outlen);
		}
		break;
	case REFS_WSEP_VCN:
		return sep_vcn(cmp, cmp_ctx, left, llen, right, rlen, out,
			       outmax, outlen);
	case REFS_WSEP_RANGE:
		return sep_range(left, llen, right, rlen, out, outmax, outlen);
	case REFS_WSEP_LAST:
		break;
	}
	return sep_last(left, llen, out, outmax, outlen);
}
