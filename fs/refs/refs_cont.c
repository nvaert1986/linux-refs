// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_cont.c - container table and LCN translation (spec 003 FR-060,
 * FR-061). The table is loaded once into a sorted array; translation is a
 * binary search in it.
 */
#include "refs_btree.h"
#include "refs_cont.h"
#include "refs_le.h"
#include "refs_util.h"

static int cont_bad(const char *what)
{
	refs_err_ratelimited("container table: %s", what);
	return -REFS_EFSCORRUPTED;
}

/**
 * refs_cmap_init() - prepare an empty container map
 * @m: the map
 * @v: geometry
 *
 * The room is bounded by the volume size: a volume of C clusters holds at
 * most C / n + 1 plain containers, n = clusters per container, and every
 * compacted container was one of them before its data moved into the
 * compaction reserves (F-FEAT-032, F-FEAT-050; F-CONT-017: one row per
 * container of the volume, plus one per compacted container, on every
 * compressed lab image); twice that bounds the table.
 *
 * Return: 0 or -ENOMEM.
 */
int refs_cmap_init(struct refs_cmap *m, const struct refs_vbr *v)
{
	u64 max = 2 * (v->clusters / v->clusters_per_container + 1);

	memset(m, 0, sizeof(*m));
	if (max > U32_MAX / sizeof(*m->e))
		return -REFS_EFSCORRUPTED;
	m->n = v->clusters_per_container;
	m->vol_clusters = v->clusters;
	m->max = max;
	m->e = refs_zalloc(m->max * sizeof(*m->e));
	return m->e ? 0 : -ENOMEM;
}

/**
 * refs_cmap_init_ident() - the map of a volume without containers
 * @m: the map
 * @count: addresses it translates, from 0: the metadata blocks for a map of
 *	page places, the clusters for a map of data places
 *
 * On ReFS 1.x an address is the place on disk (F-V1X-004), so the map gives
 * back what it gets, below @count. It allocates nothing; refs_cmap_free()
 * may be called on it.
 */
void refs_cmap_init_ident(struct refs_cmap *m, u64 count)
{
	memset(m, 0, sizeof(*m));
	m->ident = count;
}

/**
 * refs_cmap_free() - free a container map
 * @m: the map
 */
void refs_cmap_free(struct refs_cmap *m)
{
	refs_free(m->e);
	m->e = NULL;
	m->count = 0;
	refs_free(m->cz);
	m->cz = NULL;
	m->czcount = 0;
	m->czmax = 0;
}

/* Room for one more compacted row in @m->cz */
static int cz_grow(struct refs_cmap *m)
{
	struct refs_czrow *cz;
	u32 max;

	if (m->czcount < m->czmax)
		return 0;
	max = m->czmax ? 2 * m->czmax : 4;
	if (max > m->max)
		max = m->max;
	if (m->czcount >= max)
		return cont_bad("more containers than the volume can hold");
	cz = refs_zalloc(max * sizeof(*cz));
	if (!cz)
		return -ENOMEM;
	if (m->czcount)
		memcpy(cz, m->cz, m->czcount * sizeof(*cz));
	refs_free(m->cz);
	m->cz = cz;
	m->czmax = max;
	return 0;
}

/*
 * A compacted row (flag 0x8, F-CONT-013): 1 to 4 ranges, the last 16 x
 * count bytes of the value (F-CONT-010), each a virtual LCN range inside
 * one target container (checked when the container is first read), and
 * the compression fields (F-FEAT-034), checked when the container is read
 */
static int add_compacted(struct refs_cmap *m, const struct refs_row *row,
			 struct refs_cont *c, u32 count)
{
	const u8 *val = row->val;
	struct refs_czrow *z;
	u32 i, at;
	int ret;

	if (!count || count > REFS_CONT_MAX_RANGES ||
	    row->val_len < REFS_CONT_FIXED_SIZE + count * REFS_CONT_RANGE_SIZE)
		return cont_bad("compacted range count");
	ret = cz_grow(m);
	if (ret)
		return ret;
	z = &m->cz[m->czcount];
	memset(z, 0, sizeof(*z));
	z->format = refs_le16(val + REFS_CONT_CZ_FORMAT_OFF);
	z->unit = refs_le32(val + REFS_CONT_CZ_UNIT_OFF);
	z->uph = refs_le16(val + REFS_CONT_CZ_UPH_OFF);
	z->csum = refs_le16(val + REFS_CONT_CZ_CSUM_OFF);
	z->nranges = count;
	at = row->val_len - count * REFS_CONT_RANGE_SIZE;
	for (i = 0; i < count; i++, at += REFS_CONT_RANGE_SIZE) {
		u64 end;

		z->rstart[i] = refs_le64(val + at);
		z->rlen[i] = refs_le64(val + at + 8);
		if (!z->rlen[i] || z->rlen[i] > m->n ||
		    check_add_overflow(z->rstart[i], z->rlen[i], &end))
			return cont_bad("compacted range");
	}
	c->start = z->rstart[0];
	c->len = z->rlen[0];
	c->cz = m->czcount++;
	return 0;
}

/**
 * refs_cmap_add_row() - parse a container table row and add it
 * @m: the map
 * @row: a leaf row of the container table, in key order
 *
 * Key: container ID and the fixed second half (F-CONT-002). Value: the
 * same ID (F-CONT-003). A plain row has range count exactly 1 (F-CONT-008;
 * other counts refused, FR-061), the range as the last 16 bytes
 * (F-CONT-009, F-CONT-010), inside the volume and not longer than a
 * container (F-CONT-006). A compacted row (flag 0x8) has 1 to 4 ranges of
 * virtual LCNs (F-CONT-013) and its compression fields (F-FEAT-034). IDs
 * must be strictly ascending.
 *
 * Return: 0, -EOPNOTSUPP, -ENOMEM or -REFS_EFSCORRUPTED.
 */
int refs_cmap_add_row(struct refs_cmap *m, const struct refs_row *row)
{
	const u8 *val = row->val;
	struct refs_cont c;
	u64 end;
	u32 count;
	int ret;

	if (row->key_len != REFS_CONT_KEY_LEN ||
	    memcmp(row->key + REFS_CONT_KEY_TAIL_OFF, REFS_CONT_KEY_TAIL, 8))
		return cont_bad("row key");
	c.id = refs_le64(row->key + REFS_CONT_KEY_ID_OFF);
	if (row->val_len < REFS_CONT_FIXED_SIZE + REFS_CONT_RANGE_SIZE)
		return cont_bad("row value too short");
	if (refs_le64(val + REFS_CONT_ID_OFF) != c.id)
		return cont_bad("key and value IDs differ");
	if (c.id < 2)		/* there are no containers 0 and 1 (F-CONT-002) */
		return cont_bad("container ID below 2");
	if (m->count && c.id <= m->e[m->count - 1].id)
		return cont_bad("IDs not ascending");
	if (m->count == m->max)
		return cont_bad("more containers than the volume can hold");
	count = refs_le32(val + REFS_CONT_RANGE_COUNT_OFF);
	c.flags = refs_le32(val + REFS_CONT_FLAGS_OFF);
	c.cz = U32_MAX;
	if (c.flags & REFS_CONT_FLAG_COMPACTED) {
		ret = add_compacted(m, row, &c, count);
		if (ret)
			return ret;
		m->e[m->count++] = c;
		return 0;
	}
	if (count != 1) {
		refs_err_ratelimited("container %llu has %u ranges; only 1 is supported",
				     (unsigned long long)c.id, count);
		return -EOPNOTSUPP;
	}
	c.start = refs_le64(val + row->val_len - REFS_CONT_RANGE_SIZE);
	c.len = refs_le64(val + row->val_len - REFS_CONT_RANGE_SIZE + 8);
	if (!c.len || c.len > m->n || check_add_overflow(c.start, c.len, &end) ||
	    end > m->vol_clusters)
		return cont_bad("range outside the volume");
	m->e[m->count++] = c;
	return 0;
}

static int cmap_row(void *ctx, const struct refs_row *row)
{
	if (row->flags)
		return cont_bad("row flags");
	return refs_cmap_add_row(ctx, row);
}

/**
 * refs_cmap_load() - load the container table
 * @m: an empty map from refs_cmap_init()
 * @pc: device, geometry and volume signature
 * @root: root reference of the container table (real LCNs, F-CKPT-036)
 * @table_id: its table ID (0x0B or 0x0C)
 *
 * Walks the whole table with the bounded cursor (container IDs in key
 * order, F-BTREE-059) and checks its schema (F-CKPT-036).
 *
 * Return: 0 or a negative errno; @m is left empty on error.
 */
int refs_cmap_load(struct refs_cmap *m, const struct refs_pctx *pc,
		   const struct refs_pageref *root, u64 table_id)
{
	struct refs_tree t = { .pc = pc, .root = root, .table_id = table_id,
			       .cmp = refs_cmp_u64_pair };
	struct refs_tree_info info;
	int ret;

	m->count = 0;
	m->czcount = 0;
	ret = refs_tree_iter(&t, cmap_row, m, &info);
	if (!ret && info.schema != REFS_SCHEMA_CONTAINER)
		ret = cont_bad("schema");
	if (ret) {
		m->count = 0;
		m->czcount = 0;
	}
	return ret;
}

/**
 * refs_cmap_load_pair() - load the container table, first or second copy
 * @m: an empty map from refs_cmap_init()
 * @pc: device, geometry and volume signature
 * @ck: the chosen checkpoint
 * @copy: set to 0 (root 7) or 1 (root 8, F-CKPT-043) for the copy used
 *
 * The second copy is used as a whole when the first fails (plan "Second
 * copies"); a warning is logged.
 *
 * Return: 0, or the first copy's error when both fail.
 */
int refs_cmap_load_pair(struct refs_cmap *m, const struct refs_pctx *pc,
			const struct refs_ckpt *ck, int *copy)
{
	int ret, ret2;

	ret = refs_cmap_load(m, pc, &ck->roots[REFS_ROOT_CONTAINER],
			     REFS_TID_CONTAINER);
	if (!ret) {
		*copy = 0;
		return 0;
	}
	refs_warn("container table (root 7) unreadable (%d), using root 8", ret);
	ret2 = refs_cmap_load(m, pc, &ck->roots[REFS_ROOT_CONTAINER2],
			      REFS_TID_CONTAINER2);
	if (ret2) {
		refs_err("both container tables are unreadable (%d, %d)", ret,
			 ret2);
		return ret;
	}
	*copy = 1;
	return 0;
}

/* Index of container @id in @m, or -1 */
static int cmap_find(const struct refs_cmap *m, u64 id)
{
	u32 lo = 0, hi = m->count;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (m->e[mid].id < id)
			lo = mid + 1;
		else if (m->e[mid].id > id)
			hi = mid;
		else
			return mid;
	}
	return -1;
}

static int xlat_bad(u64 vlcn)
{
	refs_err_ratelimited("virtual LCN %llu cannot be translated",
			     (unsigned long long)vlcn);
	return -REFS_EFSCORRUPTED;
}

/**
 * refs_vlcn_map() - translate a run of virtual LCNs
 * @m: the container map
 * @vlcn: first virtual LCN
 * @n: clusters wanted, at least 1
 * @lcn: the real LCN of @vlcn; for a compressed container its offset in
 *	the container instead
 * @count: clusters from @vlcn the result covers, 1 to @n: cut at the end
 *	of the range, or of the container for a compressed one
 * @ci: for a compressed container, its index in @m->e
 *
 * Container ID = vlcn / (2n), offset = vlcn mod (2n) (F-CONT-011). A plain
 * container translates through its range. A container with flags 0x2
 * and 0x8 (compressed and compacted, F-FEAT-027, F-CONT-016 step 2) goes
 * to the decompression path; its offset must lie inside the container
 * (F-FEAT-037: the bitmap has one bit per cluster). Either flag alone was
 * never seen (F-FEAT-037: format 0, D) and is refused. A map of
 * refs_cmap_init_ident() gives every address below its count itself.
 *
 * Return: 0 (plain), REFS_XLAT_COMPRESSED, -REFS_EFSCORRUPTED (no such
 * container, offset beyond it) or -EOPNOTSUPP.
 */
int refs_vlcn_map(const struct refs_cmap *m, u64 vlcn, u64 n, u64 *lcn,
		  u64 *count, u32 *ci)
{
	u32 both = REFS_CONT_FLAG_COMPRESSED | REFS_CONT_FLAG_COMPACTED;
	const struct refs_cont *c;
	u64 id, off;
	int i;

	if (!m->n) {	/* no containers: ReFS 1.x */
		if (vlcn >= m->ident)
			return xlat_bad(vlcn);
		*lcn = vlcn;
		*count = n < m->ident - vlcn ? n : m->ident - vlcn;
		*ci = 0;
		return 0;
	}
	id = vlcn / (2 * m->n);
	off = vlcn % (2 * m->n);
	i = cmap_find(m, id);
	if (i < 0)
		return xlat_bad(vlcn);
	c = &m->e[i];
	if ((c->flags & both) == both) {
		if (off >= m->n)
			return xlat_bad(vlcn);
		*lcn = off;
		*count = n < m->n - off ? n : m->n - off;
		*ci = i;
		return REFS_XLAT_COMPRESSED;
	}
	if (c->flags & both) {
		refs_err_ratelimited("container %llu is %s but not %s (flags 0x%x); not supported",
				     (unsigned long long)id,
				     c->flags & REFS_CONT_FLAG_COMPRESSED ?
				     "compressed" : "compacted",
				     c->flags & REFS_CONT_FLAG_COMPRESSED ?
				     "compacted" : "compressed", c->flags);
		return -EOPNOTSUPP;
	}
	if (off >= c->len)
		return xlat_bad(vlcn);
	*lcn = c->start + off;
	*count = n < c->len - off ? n : c->len - off;
	return 0;
}

/**
 * refs_vlcn_to_lcn() - translate a virtual LCN of metadata
 * @m: the container map
 * @vlcn: virtual LCN
 * @lcn: the real LCN
 *
 * As refs_vlcn_map() for one cluster; a compressed or compacted container
 * is refused (its clusters have no disk address, F-FEAT-022).
 *
 * Return: 0, -REFS_EFSCORRUPTED (no such container, offset beyond the
 * range) or -EOPNOTSUPP (compressed or compacted container).
 */
int refs_vlcn_to_lcn(const struct refs_cmap *m, u64 vlcn, u64 *lcn)
{
	u64 count;
	u32 ci;
	int ret = refs_vlcn_map(m, vlcn, 1, lcn, &count, &ci);

	if (ret == REFS_XLAT_COMPRESSED) {
		refs_err_ratelimited("container %llu is compressed (flags 0x%x); its clusters have no disk address",
				     (unsigned long long)m->e[ci].id,
				     m->e[ci].flags);
		return -EOPNOTSUPP;
	}
	return ret;
}

/* GF(2^32) reduction polynomial x^32 + x^7 + x^3 + x^2 + 1 (F-CONT-010) */
#define REFS_GF32_POLY	0x8DU

/**
 * refs_gf32_mul() - product in GF(2^32)
 * @a: a field element
 * @b: a field element
 *
 * Carry-less multiplication reduced by x^32 + x^7 + x^3 + x^2 + 1, the
 * field of the 3.1 checksum slots (F-CONT-010).
 *
 * Return: @a times @b.
 */
u32 refs_gf32_mul(u32 a, u32 b)
{
	u32 r = 0;

	while (b) {
		if (b & 1)
			r ^= a;
		b >>= 1;
		a = (a << 1) ^ ((a & 0x80000000U) ? REFS_GF32_POLY : 0);
	}
	return r;
}

/**
 * refs_cslot_add() - add (or remove) one cluster's term to the parity
 * @p: the REFS_CSLOT_WORDS parity words
 * @crc: the CRC32C of the cluster's bytes (F-CSUM-009)
 * @idx: the cluster's index in its container, from 0
 *
 * F-CONT-010, 3.1 at 4 KiB (V): with x = @idx + 1, word k gets @crc times
 * x to the power k in GF(2^32). The sum is an XOR, so adding the same
 * term again removes it (a freed cluster).
 */
void refs_cslot_add(u32 *p, u32 crc, u32 idx)
{
	u32 x = idx + 1, k;

	for (k = 0; k < REFS_CSLOT_WORDS; k++) {
		p[k] ^= crc;
		crc = refs_gf32_mul(crc, x);
	}
}

/**
 * refs_cslot_put() - the parity words as the row stores them
 * @area: REFS_CSLOT_BYTES bytes at row +0x50
 * @p: the REFS_CSLOT_WORDS words
 */
void refs_cslot_put(u8 *area, const u32 *p)
{
	u32 k;

	for (k = 0; k < REFS_CSLOT_WORDS; k++)
		refs_put_le32(area + 4 * k, p[k]);
}

/**
 * refs_cslot_get() - the parity words a row stores
 * @area: REFS_CSLOT_BYTES bytes at row +0x50
 * @p: room for REFS_CSLOT_WORDS words
 */
void refs_cslot_get(const u8 *area, u32 *p)
{
	u32 k;

	for (k = 0; k < REFS_CSLOT_WORDS; k++)
		p[k] = refs_le32(area + 4 * k);
}
