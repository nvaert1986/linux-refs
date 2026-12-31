// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_stream.c - reading file data (spec 005 FR-020 to FR-031, FR-070 to
 * FR-073, plan "Streams").
 *
 * A stream is either resident (its bytes in the record, F-REC-044 to
 * F-REC-054) or a set of stream tables (delta layers, F-REC-056,
 * F-FEAT-011 to F-FEAT-015) whose rows are extents (F-REC-063 to
 * F-REC-067). Opening a stream checks everything once: the attributes, the
 * summary in the form the record's schema gives (F-REC-080, F-REC-082),
 * the sizes (F-REC-084, F-REC-086), the layer chain, and every extent row
 * of every layer (flags, order, overlap, row length, translation). A read
 * then searches the layers along the chain for each run of clusters:
 * mapped data is read from the device, unwritten extents and holes give
 * zeros, nothing past the size is returned.
 */
#include "refs_crc.h"
#include "refs_le.h"
#include "refs_refcount.h"
#include "refs_stream.h"
#include "refs_copy.h"
#include "refs_util.h"
#include "refs_efs.h"

/* Stream table summary (offsets from the root's area at value +0x28) */
#define SUM_AREA		0x28	/* F-BTREE-025 */
#define SUM_NEED		0x2C
#define SUM34_FLAGS		0x00	/* F-REC-057, 3.4 form */
#define SUM34_ALLOC		0x0C	/* F-REC-059 */
#define SUM34_SIZE		0x14	/* F-REC-060 */
#define SUM34_VDL		0x1C	/* F-REC-061 */
#define SUM34_BYTES		0x24	/* F-REC-062 */
#define SUM37_HDR0		0x00	/* F-REC-058: 0, or 4 on EFS files */
#define SUM37_HDR1		0x04	/* F-REC-058: u32 0x28 */
#define SUM37_ALLOC		0x08
#define SUM37_SIZE		0x10
#define SUM37_VDL		0x18
#define SUM37_BYTES		0x20
#define SUM37_FLAGS		0x28
#define SUM_FLAG_ONE		0x1		/* always set (F-REC-057) */
#define SUM_FLAG_SPARSE		0x80000000	/* F-REC-057 */
#define SUM_FLAG_EFS		0x40000000	/* F-FEAT-039 */

/* Stream-set elements (F-REC-056, F-FEAT-012, F-FEAT-013) */
#define ELEM_NONE		8	/* "no parent" / header row key */
#define ELEM_LIVE		0x1000	/* F-FEAT-015 */
#define HDR_LEN			40	/* F-FEAT-013 */

/* Extent rows (compact form, F-REC-063 to F-REC-067, F-REC-081) */
#define EXT_LCN			0x00
#define EXT_FLAGS		0x08
#define EXT_LEN			0x0A
#define EXT_VCN			0x0C
#define EXT_COUNT		0x14
#define EXT_SIZE		0x18
#define EXT_F_WRITTEN		0x10	/* F-REC-064, F-REC-085 */
#define EXT_F_HOLE		0x20	/* F-REC-070 */
#define EXT_F_TOMB		0x08	/* tombstone, F-FEAT-061 */
#define EXT_F_NODATA		(EXT_F_HOLE | EXT_F_TOMB)
#define EXT_F_CSUM		0x180	/* F-FEAT-003 */
#define EXT_EFS_DATA		0x850	/* data of an EFS file (F-FEAT-039) */
#define EXT_EFS_INTEG		0x8D0	/* in an integrity folder (F-FEAT-072) */
#define EXT_EFS_UNWR		0x840	/* unwritten (F-FEAT-072 F-13) */
#define EFS_CHUNK		65536	/* bytes decrypted at a time */
#define UNIT_4K			4096	/* F-FEAT-006 */
#define UNIT_64K		16384	/* F-FEAT-007 */

static u64 min_u64(u64 a, u64 b)
{
	return a < b ? a : b;
}

struct refs_ext {
	u64 lcn;
	u64 vcn;
	u32 count;
	u16 flags;
	u16 len;
};

/* One delta layer: a stream table (embedded in the copied value) */
struct refs_layer {
	u64 elem;
	u64 parent;
	u8 *val;
	u32 len;
};

struct refs_stream {
	struct refs_volume *vol;
	u64 holder;
	u32 cs;
	bool resident;
	bool simple;		/* 3.4-form tables: row count slack */
	u8 *res;		/* resident data, @size bytes */
	u64 size;
	u64 alloc;
	u64 vdl;
	u64 bytes;		/* bytes actually allocated (F-REC-062) */
	bool sparse;
	bool checksummed;
	struct refs_layer *lay;	/* all layers of the set */
	u32 nlay;
	u32 laycap;		/* room in lay */
	u32 *chain;		/* indexes into @lay, start layer first */
	u32 nchain;
	bool have_hdr;
	u64 hdr_count;
	u64 want_sid;		/* the 0x200 set of a named stream */
	u32 unit;		/* data checksum unit, 0: cannot verify */
	u32 dsize;		/* digest size */
	u8 *dbuf;		/* digests of the extent being read */
	u8 *ubuf;		/* one checksum unit */
	bool v1x;		/* ReFS 1.x: @cs is the 16 KiB block (spec 016) */
	const struct refs_efs_ops *efs;	/* opened for decryption (spec 017) */
	void *efs_key;		/* the file key from @efs->open */
	u8 *ebuf;		/* EFS_CHUNK bytes of whole units */
	bool efs_ext;		/* EFS marks taken, bytes never read (054) */
};

static int st_bad(const struct refs_stream *s, const char *what)
{
	refs_err_ratelimited("data in table 0x%llx: %s",
			     (unsigned long long)s->holder, what);
	return -REFS_EFSCORRUPTED;
}

static int st_unsup(const struct refs_stream *s, const char *what)
{
	refs_err_ratelimited("data in table 0x%llx: %s not supported",
			     (unsigned long long)s->holder, what);
	return -EOPNOTSUPP;
}

static u8 *dup_bytes(const u8 *p, u32 len)
{
	u8 *d = refs_zalloc(len ? len : 1);

	if (d && len)
		memcpy(d, p, len);
	return d;
}

static int add_layer(struct refs_stream *s, u64 elem, u64 parent,
		     const u8 *val, u32 len)
{
	struct refs_layer *n;

	/* element 8 is never a layer (F-FEAT-016) */
	if (elem == ELEM_NONE)
		return st_bad(s, "a layer with element ID 8");
	/*
	 * Grown by doubling; duplicates are found after the sort in
	 * sort_layers() (was a copy and a scan per layer, quadratic in a
	 * count only the volume bounds: review finding 13)
	 */
	if (s->nlay == s->laycap) {
		u32 cap = s->laycap ? 2 * s->laycap : 4;

		if (cap <= s->laycap || cap > U32_MAX / sizeof(*n))
			return -ENOMEM;
		n = refs_zalloc((size_t)cap * sizeof(*n));
		if (!n)
			return -ENOMEM;
		if (s->nlay)
			memcpy(n, s->lay, s->nlay * sizeof(*n));
		refs_free(s->lay);
		s->lay = n;
		s->laycap = cap;
	}
	n = &s->lay[s->nlay];
	n->elem = elem;
	n->parent = parent;
	n->len = len;
	n->val = dup_bytes(val, len);
	if (!n->val)
		return -ENOMEM;
	s->nlay++;
	return 0;
}

/*
 * The resolved data checksum type (F-FEAT-031): the VBR's type, where 2
 * means CRC-32C on 4 KiB clusters and CRC-64 otherwise
 */
static u16 data_csum_type(const struct refs_volume *vol)
{
	if (vol->vbr.csum_type != REFS_CSUM_TYPE_DEFAULT)
		return vol->vbr.csum_type;
	return vol->vbr.cluster_size == 4096 ? REFS_CSUM_CRC32C : REFS_CSUM_CRC64;
}

/*
 * A row of a stream set (F-REC-056, F-STRM-012): the header row (element
 * key (8, 8, 1), 40 bytes, F-FEAT-013) or a layer (element, parent, 0)
 */
static int set_row(struct refs_stream *s, const struct refs_attr *a)
{
	if (!a->has_elem)
		return st_bad(s, "stream-set row without an element key");
	if (a->elem[0] == ELEM_NONE && a->elem[1] == ELEM_NONE &&
	    a->elem[2] == 1) {
		if (s->have_hdr || a->len != HDR_LEN)
			return st_bad(s, "stream set header");
		s->have_hdr = true;
		s->hdr_count = refs_le64(a->val + 8);
		return 0;
	}
	if (a->elem[2])
		return st_unsup(s, "stream-set element key");
	return add_layer(s, a->elem[0], a->elem[1], a->val, a->len);
}

/* The data attribute's rows (FR-020, FR-021) */
static int data_attr(void *ctx, const struct refs_attr *a)
{
	struct refs_stream *s = ctx;
	struct refs_value v;
	int ret;

	if (a->type != REFS_ATTR_DATA)
		return 0;
	if (a->form == REFS_AKEY_SIMPLE)	/* 3.4: one stream table */
		return add_layer(s, ELEM_LIVE, ELEM_NONE, a->val, a->len);
	if (a->nsub == 1) {			/* resident (F-REC-044) */
		if (s->resident)
			return st_bad(s, "two resident data values");
		ret = refs_attr_value(a, data_csum_type(s->vol), &v);
		if (ret)
			return ret;
		s->resident = true;
		s->size = v.size;
		s->alloc = v.alloc;
		s->vdl = v.vdl;
		s->res = dup_bytes(v.data, v.size);
		return s->res ? 0 : -ENOMEM;
	}
	return set_row(s, a);
}

/* A 0x200 row of the stream set with the wanted ID (F-STRM-012) */
static int streamset_attr(void *ctx, const struct refs_attr *a)
{
	struct refs_stream *s = ctx;

	if (a->type != REFS_ATTR_STREAMSET || !a->has_sid ||
	    a->stream_id != s->want_sid)
		return 0;
	return set_row(s, a);
}

/* Heapsort of the layers by element ID: no recursion, no allocation */
static void sift_down(struct refs_layer *a, u32 root, u32 end)
{
	struct refs_layer t;
	u32 child;

	while ((child = 2 * root + 1) < end) {
		if (child + 1 < end && a[child + 1].elem > a[child].elem)
			child++;
		if (a[root].elem >= a[child].elem)
			return;
		t = a[root];
		a[root] = a[child];
		a[child] = t;
		root = child;
	}
}

/*
 * All layers are in: sort them by element ID (their order carries no
 * meaning; the chain is built from IDs) and refuse a repeated ID
 */
static int sort_layers(struct refs_stream *s)
{
	struct refs_layer t, *a = s->lay;
	u32 i;

	for (i = s->nlay / 2; i-- > 0;)
		sift_down(a, i, s->nlay);
	for (i = s->nlay; i > 1; i--) {
		t = a[0];
		a[0] = a[i - 1];
		a[i - 1] = t;
		sift_down(a, 0, i - 1);
	}
	for (i = 1; i < s->nlay; i++)
		if (a[i].elem == a[i - 1].elem)
			return st_bad(s, "two layers with one element ID");
	return 0;
}

/* Binary search: the layers are sorted (sort_layers()) */
static int find_layer(const struct refs_stream *s, u64 elem, u32 *i)
{
	u32 lo = 0, hi = s->nlay;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (s->lay[mid].elem == elem) {
			*i = mid;
			return 0;
		}
		if (s->lay[mid].elem < elem)
			lo = mid + 1;
		else
			hi = mid;
	}
	return -ENOENT;
}

/* The layers from @start to the base (F-FEAT-012, F-FEAT-014) */
static int build_chain(struct refs_stream *s, u64 start)
{
	u64 e = start;
	u32 i;

	/* a snapshot naming element 8 names no layer (F-FEAT-016) */
	if (start == ELEM_NONE)
		return st_bad(s, "layer chain starts at element 8");
	s->chain = refs_zalloc(s->nlay * sizeof(*s->chain) + 1);
	if (!s->chain)
		return -ENOMEM;
	while (e != ELEM_NONE) {
		if (s->nchain == s->nlay)
			return st_bad(s, "layer chain longer than the set (cycle)");
		if (find_layer(s, e, &i))
			return st_bad(s, "layer chain names a missing layer");
		s->chain[s->nchain++] = i;
		e = s->lay[i].parent;
	}
	return 0;
}

/* The tree of a layer's stream table (embedded in the value) */
static void layer_tree(const struct refs_stream *s, const struct refs_layer *l,
		       struct refs_tree *t)
{
	memset(t, 0, sizeof(*t));
	t->pc = &s->vol->pc;
	t->cmap = &s->vol->cmap;
	t->emb = l->val;
	t->emb_len = l->len;
	t->table_id = s->holder;
	t->cmp = refs_cmp_extent_key;
	t->compact = true;
	/* 1.x: plain rows, real block numbers (F-V1X-004, F-V1X-016) */
	if (s->v1x) {
		t->cmap = NULL;
		t->compact = false;
	}
}

/* Summary of a stream table in the form the record schema gives */
static int read_summary(struct refs_stream *s, const struct refs_layer *l,
			u64 *size, u64 *alloc, u64 *vdl, u64 *bytes, u32 *flags)
{
	struct refs_iroot ir;
	const u8 *a = l->val + SUM_AREA;

	if (refs_iroot_parse_ex(l->val, l->len, s->v1x, &ir))
		return st_bad(s, "stream table index root");
	if (s->v1x) {
		u16 integ = refs_le16(l->val + REFS_V1X_IROOT_INTEGRITY_OFF);

		/* schema 0x120, 3.4 summary (F-V1X-014, F-V1X-016) */
		if (ir.schema != REFS_SCHEMA_STREAM_120)
			return st_unsup(s, "stream table schema");
		/* checksums from the index root, not the rows (F-V1X-020) */
		if (integ != 0 && integ != REFS_V1X_INTEGRITY_CRC64)
			return st_unsup(s, "integrity type");
		if (integ)
			s->checksummed = true;
	} else if (ir.schema != REFS_SCHEMA_STREAM_1A0 &&
	    ir.schema != REFS_SCHEMA_STREAM_200 &&
	    ir.schema != REFS_SCHEMA_STREAM_120)	/* F-REC-007 */
		return st_unsup(s, "stream table schema");
	if (ir.ihdr_off < SUM_AREA + SUM_NEED)
		return st_bad(s, "stream table summary too short");
	if (s->simple) {			/* 3.4 form (F-REC-080) */
		*flags = refs_le32(a + SUM34_FLAGS);
		*alloc = refs_le64(a + SUM34_ALLOC);
		*size = refs_le64(a + SUM34_SIZE);
		*vdl = refs_le64(a + SUM34_VDL);
		*bytes = refs_le64(a + SUM34_BYTES);
	} else {				/* 3.7 form */
		/* +0x00 is 4 on EFS files: only +0x04 tells the form */
		if (refs_le32(a + SUM37_HDR1) != SUM_AREA)
			return st_bad(s, "summary not in the 3.7 form");
		*flags = refs_le32(a + SUM37_FLAGS);
		*alloc = refs_le64(a + SUM37_ALLOC);
		*size = refs_le64(a + SUM37_SIZE);
		*vdl = refs_le64(a + SUM37_VDL);
		*bytes = refs_le64(a + SUM37_BYTES);
	}
	if ((*alloc | *size | *vdl) >> 63)	/* F-REC-091 */
		return st_bad(s, "size of 2^63 or more");
	/* bit 0x1 is part of both forms (F-REC-080); others are unknown */
	if (!(*flags & SUM_FLAG_ONE))
		return st_bad(s, "summary flags without bit 0x1");
	/* an encrypted file's table has 0x40000000 (F-FEAT-039) */
	if (s->efs || s->efs_ext) {
		if (!(*flags & SUM_FLAG_EFS) || s->simple)
			return st_unsup(s, "summary of an encrypted file");
		*flags &= ~SUM_FLAG_EFS;
	}
	if (*flags & ~(SUM_FLAG_ONE | SUM_FLAG_SPARSE))
		return st_unsup(s, "summary flags");
	return 0;
}

/*
 * A 1.x extent row (F-V1X-016, F-V1X-020, F-V1X-038): a plain row whose
 * 16-byte key is the value's VCN and count; first VCN, count and first
 * block in 16 KiB blocks, real; row flags are never used, every row maps
 * data; when the stream checksums, one CRC-64 per block follows at +0x20.
 * Given in the 3.x form: flags 0x50 (0x1D0 with checksums), @len 0x18
 * plus the checksums' length.
 */
static int get_ext_v1x(const struct refs_stream *s,
		       const struct refs_row *row, struct refs_ext *e)
{
	const u8 *v = row->val;
	u64 count;
	u32 dlen;

	if (row->val_len < REFS_V1X_EXT_SIZE ||
	    row->key_len != REFS_V1X_EXT_KEY_LEN ||
	    memcmp(row->key, v, REFS_V1X_EXT_KEY_LEN))
		return -REFS_EFSCORRUPTED;
	e->vcn = refs_le64(v + REFS_V1X_EXT_VCN);
	count = refs_le64(v + REFS_V1X_EXT_COUNT);
	e->lcn = refs_le64(v + REFS_V1X_EXT_BLOCK);
	dlen = refs_le32(v + REFS_V1X_EXT_CSUM_LEN);
	if (count > U32_MAX)
		return -REFS_EFSCORRUPTED;
	e->count = count;
	e->flags = 0x50;
	e->len = EXT_SIZE;
	if (s->checksummed) {
		if (v[REFS_V1X_EXT_CSUM_TYPE] != REFS_CSUM_CRC64 ||
		    dlen != 8ULL * count ||
		    row->val_len != REFS_V1X_EXT_SIZE + (u64)dlen ||
		    EXT_SIZE + (u64)dlen > U16_MAX)
			return -REFS_EFSCORRUPTED;
		e->flags |= EXT_F_CSUM;
		e->len = EXT_SIZE + dlen;
	}
	return 0;
}

static void get_ext(const struct refs_row *row, struct refs_ext *e)
{
	e->lcn = refs_le64(row->val + EXT_LCN);
	e->flags = refs_le16(row->val + EXT_FLAGS);
	e->len = refs_le16(row->val + EXT_LEN);
	e->vcn = refs_le64(row->val + EXT_VCN);
	e->count = refs_le32(row->val + EXT_COUNT);
}

struct check_ctx {
	struct refs_stream *s;
	u64 next_vcn;		/* first VCN the next extent may start at */
	bool any;
};

/*
 * One extent row at open (FR-022, FR-023): compact form, known flags
 * (F-REC-081), length, in order without overlap (F-REC-075), and for
 * data rows a translation of the first and last cluster into one
 * contiguous range (F-REC-068, F-FEAT-027).
 */
static int check_ext(void *ctx, const struct refs_row *row)
{
	struct check_ctx *c = ctx;
	struct refs_stream *s = c->s;
	struct refs_ext e;
	u64 first, got;
	u32 ci;
	int ret;

	if (s->v1x) {
		if (get_ext_v1x(s, row, &e))
			return st_bad(s, "1.x extent row");
		goto range;
	}
	if (!(row->flags & REFS_ROW_FLAG_COMPACT))
		return st_bad(s, "extent row not in the compact form");
	get_ext(row, &e);
	/*
	 * an encrypted file: 0x850 data (F-FEAT-039), the unwritten 0x840 as
	 * 0x40 and the 0x40 rows of a restored sparse file as they are
	 * (F-FEAT-072 F-13): they read as zeros and are never decrypted
	 */
	if (s->efs && e.flags != 0x40) {
		if (e.flags != EXT_EFS_DATA && e.flags != EXT_EFS_UNWR)
			return st_unsup(s, "extent flags of an encrypted file");
		e.flags &= ~0x800;
	}
	/*
	 * extents only (spec 054): 0x850, or 0x8D0 in an integrity folder
	 * (F-FEAT-072 F-3), and the unwritten 0x840 (F-13), checked as 0x50,
	 * 0xD0 and 0x40; the 0x40 rows of a restored sparse file (one per
	 * cluster, F-FEAT-072 F-9, F-13) as they are
	 */
	if (s->efs_ext && e.flags != 0x40) {
		if (e.flags != EXT_EFS_DATA && e.flags != EXT_EFS_INTEG &&
		    e.flags != EXT_EFS_UNWR)
			return st_unsup(s, "extent flags of an encrypted file");
		e.flags &= ~0x800;
	}
	switch (e.flags) {
	case 0x40:		/* unwritten (F-REC-085) */
	case 0x50:		/* data */
	case 0x60:		/* 3.14 hole marker (F-REC-070) */
	case 0x48:		/* tombstones: 3.14, 3.7 (F-FEAT-061) */
	case 0x58:
	case 0x450:		/* weak copy, read as 0x50 (F-FEAT-061) */
		if (e.len != EXT_SIZE)
			return st_bad(s, "extent row length");
		break;
	case 0xD0:
	case 0x150:		/* with data checksums (F-FEAT-025) */
	/*
	 * a zeroed range of an integrity file (F-WR-135): the old data's
	 * digests are kept, the clusters read as zeros (no 0x10) and the
	 * digests are never verified (find_run())
	 */
	case 0xC0:
		s->checksummed = true;
		if (!s->unit)
			return st_unsup(s, "this data checksum type");
		/*
		 * 0x18 + n groups of units per cluster x digest size, n at
		 * least the count: group i is VCN + i's for i below the count,
		 * the rest are leftovers of a cut on 3.14, never used
		 * (F-FEAT-025, Q-119)
		 */
		if (e.len < EXT_SIZE ||
		    (u32)(e.len - EXT_SIZE) % ((s->cs / s->unit) * s->dsize) ||
		    (u64)e.count * (s->cs / s->unit) * s->dsize >
		    (u32)(e.len - EXT_SIZE))
			return st_bad(s, "checksummed extent row length");
		break;
	default:
		refs_err_ratelimited("data in table 0x%llx: extent flags 0x%x not supported",
				     (unsigned long long)s->holder, e.flags);
		return -EOPNOTSUPP;
	}
range:
	if (!e.count || e.vcn > U64_MAX - e.count ||
	    e.vcn + e.count > U64_MAX / s->cs)
		return st_bad(s, "extent range");
	if (c->any && e.vcn < c->next_vcn)
		return st_bad(s, "extents overlap or out of order");
	c->any = true;
	c->next_vcn = e.vcn + e.count;
	/* never read: no translation (F-REC-085; a tombstone's LCN field
	 * holds a VCN on 3.14 and another layer's clusters on 3.7)
	 */
	if (!(e.flags & EXT_F_WRITTEN) || (e.flags & EXT_F_NODATA))
		return 0;
	/* 1.x: real blocks inside the volume, no translation (F-V1X-004) */
	if (s->v1x)
		return e.lcn > U64_MAX - e.count ||
		       e.lcn + e.count > s->vol->vbr.sectors *
					 s->vol->vbr.sector_size / s->cs ?
		       st_bad(s, "extent outside the volume") : 0;
	if (e.lcn > U64_MAX - e.count)
		return st_bad(s, "extent LCN range");
	ret = refs_vlcn_map(&s->vol->cmap, e.lcn, e.count, &first, &got, &ci);
	if (ret < 0)
		return ret;
	if (got != e.count)
		return st_bad(s, "extent not inside one container");
	/* a compressed container is loaded and checked now (spec 013) */
	return ret == REFS_XLAT_COMPRESSED ? refs_cz_check(s->vol, ci) : 0;
}

/*
 * Sizes against the standard information (FR-024, F-REC-084, F-REC-086,
 * F-FEAT-064)
 */
static int check_sizes(struct refs_stream *s, const struct refs_record *r)
{
	/*
	 * Both record sizes 0 with data in the stream: Windows sets them
	 * when the file is opened (F-LOG-019 "EXP-824", V); the stream's
	 * sizes are the file's (refs_ns.c stream_sizes())
	 */
	if (!s->v1x && !r->size && !r->alloc_size)
		goto vdl;
	if (s->size != r->size)
		return st_bad(s, "size differs from the standard information");
	/*
	 * A snapshot leaves the standard information's allocated size as it
	 * was before the latest snapshot (F-FEAT-064): with more than one
	 * layer it matches no summary and is not checked
	 */
	/* 1.x: the standard information's value serves listings only (F-V1X-037) */
	if (s->nlay <= 1 && !s->v1x &&
	    r->alloc_size != (s->sparse ? s->bytes : s->alloc))
		return st_bad(s, "allocated size differs from the standard information");
	/*
	 * 1.x: a valid data length below the size occurs, and the bytes
	 * after it read as zeros (F-V1X-037; refs_stream_read())
	 */
	if (s->v1x && s->vdl <= s->size)
		return 0;
vdl:
	if (s->vdl != s->size)
		return st_unsup(s, "valid data length below the size");
	return 0;
}

/*
 * The layers of the collected set from @start (live data 0x1000, or a
 * snapshot's layer): chain, the start layer's summary into the stream's
 * sizes, and every extent of every layer of the chain, once
 */
static int finish_set(struct refs_stream *s, u64 start)
{
	u32 flags = 0, i;
	int ret;

	ret = build_chain(s, start);
	if (!ret)
		ret = read_summary(s, &s->lay[s->chain[0]], &s->size, &s->alloc,
				   &s->vdl, &s->bytes, &flags);
	if (ret)
		return ret;
	s->sparse = flags & SUM_FLAG_SPARSE;
	for (i = 0; i < s->nchain; i++) {
		struct check_ctx c = { .s = s };
		struct refs_tree t;
		u64 sz, al, vd, by;
		u32 fl;

		ret = read_summary(s, &s->lay[s->chain[i]], &sz, &al, &vd, &by,
				   &fl);
		if (ret)
			return ret;
		layer_tree(s, &s->lay[s->chain[i]], &t);
		ret = refs_tree_iter(&t, check_ext, &c, NULL);
		if (ret)
			return ret;
	}
	return 0;
}

/* Header and layers of a non-resident set agree (F-FEAT-013) */
static int check_set(struct refs_stream *s)
{
	if (!s->nlay)
		return st_bad(s, "no data attribute");
	if (s->simple ? s->have_hdr || s->nlay != 1 :
			!s->have_hdr || s->hdr_count != s->nlay)
		return st_bad(s, "stream set header and layers disagree");
	return sort_layers(s);
}

static int open_data(struct refs_stream *s, const struct refs_recval *rv,
		     enum refs_stream_kind kind)
{
	bool nosizes = kind != REFS_S_DATA;
	int ret;

	ret = refs_attr_iter(s->vol, rv, data_attr, s);
	if (ret)
		return ret;
	if (s->resident) {			/* FR-020 */
		if (s->nlay || s->have_hdr)
			return st_bad(s, "resident and non-resident data");
		if (rv->rec.schema != REFS_SCHEMA_FILE_314)
			return st_unsup(s, "resident data in this record");
		/* never resident (F-FEAT-040, F-FEAT-072 F-5) */
		if (s->efs || s->efs_ext)
			return st_unsup(s, "resident data of an encrypted file");
		return nosizes ? 0 : check_sizes(s, &rv->rec);
	}
	/* the strict checker tells this case apart (spec 029) */
	if (kind == REFS_S_DATA_RAW && !s->nlay && !s->have_hdr)
		return -ENODATA;
	ret = check_set(s);
	if (!ret)
		ret = finish_set(s, ELEM_LIVE);
	return ret || nosizes ? ret : check_sizes(s, &rv->rec);
}

/* The 0xB0 row of a named stream or snapshot (FR-040 to FR-043) */
struct pick {
	struct refs_stream *s;
	const u8 *name;
	u16 len;
	bool snapshot;
	bool found;
	struct refs_value v;
};

static int pick_b0(void *ctx, const struct refs_attr *a)
{
	struct pick *p = ctx;
	struct refs_stream *s = p->s;
	bool is_snap;
	int ret;

	if (a->type != REFS_ATTR_STREAM || !a->name || a->name_len != p->len ||
	    memcmp(a->name, p->name, 2 * (size_t)p->len))
		return 0;
	/* the encrypted bit only for the extents of an encrypted file (054) */
	if (s->efs_ext)
		ret = refs_attr_value_efs(a, data_csum_type(s->vol), &p->v);
	else
		ret = refs_attr_value(a, data_csum_type(s->vol), &p->v);
	if (ret)
		return ret;
	/* a snapshot is never a named stream, nor the other way (F-FEAT-019) */
	is_snap = p->v.flags == REFS_VAL_SNAPSHOT;
	if (is_snap != p->snapshot)
		return 0;
	if (p->found)
		return st_bad(s, "two rows with one stream name");
	p->found = true;
	if (p->v.flags == REFS_VAL_RESIDENT) {
		s->res = dup_bytes(p->v.data, p->v.size);
		if (!s->res)
			return -ENOMEM;
	}
	return 0;
}

static int open_named(struct refs_stream *s, const struct refs_recval *rv,
		      bool snapshot, const u8 *name, u16 len)
{
	struct pick p = { .s = s, .name = name, .len = len,
			  .snapshot = snapshot };
	int ret;

	if (!name || !len)
		return -EINVAL;
	ret = refs_attr_iter(s->vol, rv, pick_b0, &p);
	if (ret)
		return ret;
	if (!p.found)
		return -ENOENT;
	if (p.v.flags == REFS_VAL_RESIDENT) {	/* F-STRM-006, F-STRM-007 */
		s->resident = true;
		s->size = p.v.size;
		s->alloc = p.v.alloc;
		s->vdl = p.v.vdl;
	} else if (p.v.flags == REFS_VAL_REFERENCE) {
		/* the 0x200 set with that ID, one layer (F-STRM-016, FR-042) */
		s->want_sid = p.v.stream_id;
		ret = refs_attr_iter(s->vol, rv, streamset_attr, s);
		if (!ret)
			ret = check_set(s);
		if (!ret && s->nlay != 1)
			ret = st_unsup(s, "named stream with layers");
		if (!ret)
			ret = finish_set(s, ELEM_LIVE);
		if (!ret && s->size != p.v.size)
			ret = st_bad(s, "stream size differs from its reference");
	} else {
		/* a snapshot: its layer of the data set (F-FEAT-016, F-FEAT-030) */
		ret = refs_attr_iter(s->vol, rv, data_attr, s);
		if (!ret && s->resident)
			ret = st_bad(s, "snapshot of resident data");
		if (!ret)
			ret = check_set(s);
		if (!ret)
			ret = finish_set(s, p.v.snap_elem);
		if (!ret && (s->size != p.v.size || s->alloc != p.v.alloc ||
			     s->vdl != p.v.vdl))
			ret = st_bad(s, "snapshot sizes differ from its layer");
	}
	/* 1.x: below the size, the rest reads as zeros (F-REC-086) */
	if (!ret && (s->v1x ? s->vdl > s->size : s->vdl != s->size))
		ret = st_unsup(s, "valid data length below the size");
	return ret;
}

static int find_efs(void *ctx, const struct refs_attr *a)
{
	bool *found = ctx;

	if (!refs_efs_is_attr(a))
		return 0;
	*found = true;
	return REFS_ITER_STOP;
}

/* With a decryptor: the file key of an encrypted file (spec 017 T003) */
static int efs_key(struct refs_stream *s, const struct refs_recval *rv)
{
	struct refs_efs efs;
	int ret;

	ret = refs_efs_read_rec(s->vol, rv, &efs);
	if (ret == -ENOENT) {
		refs_err_ratelimited("record in table 0x%llx: encrypted without $EFS",
				     (unsigned long long)rv->holder);
		return -EOPNOTSUPP;
	}
	if (ret)
		return ret;
	ret = s->vol->efs->open(s->vol->efs, &efs, &s->efs_key);
	refs_efs_free(&efs);
	if (ret == -EACCES)
		refs_err_ratelimited("record in table 0x%llx: EFS-encrypted, the key does not match",
				     (unsigned long long)rv->holder);
	if (ret)
		return ret;
	s->efs = s->vol->efs;
	s->ebuf = refs_alloc(EFS_CHUNK);
	return s->ebuf ? 0 : -ENOMEM;
}

/*
 * EFS: the extents hold ciphertext and the keys are not on the volume
 * (F-FEAT-040, F-FEAT-041): attribute 0x4000 or a "$EFS" attribute. Without
 * a decryptor (always in the kernel) the data is refused before any read,
 * also when empty; the stream marks (summary flag 0x40000000, extent flag
 * 0x800) are refused as unknown forms too. With one (spec 017), the data
 * stream of an encrypted file is opened for decryption; its other streams
 * stay refused. REFS_S_DATA_EXT and REFS_S_NAMED_EXT (@ext, spec 054)
 * take the marks for the extents and allocation only; refs_stream_read()
 * refuses them, so ciphertext is never returned as plaintext.
 */
static int efs_check(struct refs_stream *s, const struct refs_recval *rv,
		     enum refs_stream_kind kind, bool ext)
{
	bool found = rv->rec.attributes_raw & REFS_ATTR_ENCRYPTED;
	int ret = 0;

	if (!found)
		ret = refs_attr_iter(s->vol, rv, find_efs, &found);
	if (ret || !found)
		return ret;
	/* the writer's delete takes the extents only, never the data (054) */
	if (ext) {
		s->efs_ext = true;
		return 0;
	}
	/* the strict checker reads extents and sizes only, never the data */
	if (kind == REFS_S_DATA_RAW)
		return 0;
	if (s->vol->efs && kind == REFS_S_DATA)
		return efs_key(s, rv);
	refs_err_ratelimited("record in table 0x%llx: EFS-encrypted, its data cannot be read",
			     (unsigned long long)rv->holder);
	return -EOPNOTSUPP;
}

/**
 * refs_stream_open_rec() - open a stream of a record (spec 005 FR-070)
 * @vol: the volume
 * @rv: the record (refs_ns_record()); not kept
 * @kind: which stream
 * @name: the name of a named stream or snapshot (UTF-16LE), else NULL
 * @name_len: its length in code units
 * @out: the stream; close with refs_stream_close()
 *
 * Checks the stream completely (FR-020 to FR-024, FR-030, FR-031); a
 * stream that breaks a rule or uses a form this reader does not know is
 * refused (FR-003).
 *
 * Return: 0, -EISDIR (data of a directory), -EOPNOTSUPP, -ENOENT,
 * -REFS_EFSCORRUPTED or another negative errno.
 */
int refs_stream_open_rec(struct refs_volume *vol,
			 const struct refs_recval *rv,
			 enum refs_stream_kind kind, const u8 *name,
			 u16 name_len, struct refs_stream **out)
{
	struct refs_stream *s;
	bool ext = kind == REFS_S_DATA_EXT || kind == REFS_S_NAMED_EXT;
	int ret;

	*out = NULL;
	/* the extents-only kinds open as their plain ones (spec 054) */
	if (kind == REFS_S_DATA_EXT)
		kind = REFS_S_DATA_RAW;
	else if (kind == REFS_S_NAMED_EXT)
		kind = REFS_S_NAMED;
	if ((kind == REFS_S_DATA || kind == REFS_S_JOURNAL ||
	     kind == REFS_S_DATA_RAW) && rv->rec.is_dir)
		return -EISDIR;
	s = refs_zalloc(sizeof(*s));
	if (!s)
		return -ENOMEM;
	s->vol = vol;
	s->holder = rv->holder;
	ret = efs_check(s, rv, kind, ext);
	if (ret) {
		refs_stream_close(s);
		return ret;
	}
	s->cs = vol->vbr.cluster_size;
	/*
	 * 1.x: extents in 16 KiB blocks, one CRC-64 per block whatever the
	 * cluster size (F-V1X-016, F-V1X-020, F-V1X-038)
	 */
	s->v1x = vol->vbr.v1x;
	if (s->v1x) {
		s->cs = REFS_V1X_BLOCK_SIZE;
		s->unit = REFS_V1X_BLOCK_SIZE;
		s->dsize = 8;
	/*
	 * Data checksums are verified for type 2 only: CRC-32C per 4 KiB on
	 * 4 KiB clusters, CRC-64 per 16 KiB on 64 KiB clusters (F-FEAT-005
	 * to F-FEAT-007, F-FEAT-031); other types refuse checksummed files
	 */
	} else if (vol->vbr.csum_type == REFS_CSUM_TYPE_DEFAULT &&
		   (s->cs == 4096 || s->cs == 65536)) {
		s->unit = s->cs == 4096 ? UNIT_4K : UNIT_64K;
		s->dsize = s->cs == 4096 ? 4 : 8;
	}
	s->simple = refs_attr_simple_keys(rv->rec.schema);
	ret = kind == REFS_S_DATA || kind == REFS_S_JOURNAL ||
	      kind == REFS_S_DATA_RAW ?
	      open_data(s, rv, kind) :
	      open_named(s, rv, kind == REFS_S_SNAPSHOT, name, name_len);
	if (!ret && s->checksummed) {
		s->dbuf = refs_zalloc(U16_MAX);
		s->ubuf = refs_zalloc(s->unit);
		if (!s->dbuf || !s->ubuf)
			ret = -ENOMEM;
	}
	if (ret) {
		refs_stream_close(s);
		return ret;
	}
	*out = s;
	return 0;
}

/**
 * refs_stream_open() - open a stream of an entry
 * @ns: the namespace
 * @e: the entry (refs_ns_record() needs its stored name for files)
 * @kind: which stream
 * @name: the name of a named stream or snapshot, else NULL
 * @name_len: its length in code units
 * @out: the stream; close with refs_stream_close()
 *
 * Return: as refs_ns_record() and refs_stream_open_rec().
 */
int refs_stream_open(struct refs_ns *ns, const struct refs_entry *e,
		     enum refs_stream_kind kind, const u8 *name, u16 name_len,
		     struct refs_stream **out)
{
	struct refs_recval rv;
	int ret;

	ret = refs_ns_record(ns, e, &rv);
	if (ret)
		return ret;
	ret = refs_stream_open_rec(ns->vol, &rv, kind, name, name_len, out);
	refs_recval_free(&rv);
	return ret;
}

/**
 * refs_stream_close() - release a stream
 * @s: the stream, or NULL
 */
void refs_stream_close(struct refs_stream *s)
{
	u32 i;

	if (!s)
		return;
	for (i = 0; i < s->nlay; i++)
		refs_free(s->lay[i].val);
	refs_free(s->lay);
	refs_free(s->chain);
	refs_free(s->res);
	refs_free(s->dbuf);
	refs_free(s->ubuf);
	if (s->efs && s->efs_key)
		s->efs->close(s->efs, s->efs_key);
	/* it held plaintext */
	if (s->ebuf)
		memzero_explicit(s->ebuf, EFS_CHUNK);
	refs_free(s->ebuf);
	refs_free(s);
}

/**
 * refs_stream_stat() - sizes and kind of an open stream
 * @s: the stream
 * @info: result
 */
void refs_stream_stat(const struct refs_stream *s,
		      struct refs_stream_info *info)
{
	info->size = s->size;
	info->alloc_size = s->alloc;
	info->vdl = s->vdl;
	info->resident = s->resident;
	info->sparse = s->sparse;
	info->bytes = s->bytes;
	info->checksummed = s->checksummed;
	info->layers = s->resident ? 0 : s->nchain;
}

struct ext_ctx {
	struct refs_ext e;
	bool found;
	u8 *dig;	/* when set, the row's digests are copied here */
	const struct refs_stream *s;
};

static int take_ext(void *ctx, const struct refs_row *row)
{
	struct ext_ctx *x = ctx;

	if (x->s && x->s->v1x) {		/* checked at open */
		if (get_ext_v1x(x->s, row, &x->e))
			return -REFS_EFSCORRUPTED;
		if (x->dig && (x->e.flags & EXT_F_CSUM))
			memcpy(x->dig, row->val + REFS_V1X_EXT_SIZE,
			       x->e.len - EXT_SIZE);
		x->found = true;
		return REFS_ITER_STOP;
	}
	if (!(row->flags & REFS_ROW_FLAG_COMPACT))
		return -REFS_EFSCORRUPTED;
	get_ext(row, &x->e);
	if (x->dig && (x->e.flags & EXT_F_CSUM)) {
		if (row->val_len < x->e.len || x->e.len < EXT_SIZE)
			return -REFS_EFSCORRUPTED;
		/* the count's groups only, never the leftovers (Q-119) */
		if (x->s && x->s->unit) {
			u64 used = (u64)x->e.count *
				   (x->s->cs / x->s->unit) * x->s->dsize;

			if (used > (u32)(x->e.len - EXT_SIZE))
				return -REFS_EFSCORRUPTED;
			x->e.len = EXT_SIZE + used;
		}
		memcpy(x->dig, row->val + EXT_SIZE, x->e.len - EXT_SIZE);
	}
	x->found = true;
	return REFS_ITER_STOP;
}

/* The run that contains cluster @vcn: data, zeros, or a hole */
struct run {
	bool data;
	bool csum;
	u64 lcn;	/* virtual LCN of @vcn (data runs) */
	u64 end;	/* first VCN after the run */
	u64 ext_vcn;	/* the extent's first VCN and virtual LCN */
	u64 ext_lcn;
	u32 ext_len;	/* its row length (digests after 0x18) */
};

/*
 * Each layer of the chain in turn (F-FEAT-014): the first layer with an
 * extent row covering @vcn decides, whatever the row's flags, and the
 * parents never show through (F-FEAT-060); a layer that does not cover it
 * limits the run to where that layer maps next. A row gives data only
 * with 0x10 and without 0x20 or 0x08: hole markers (F-REC-070), unwritten
 * extents (F-REC-085) and tombstones (F-FEAT-061) give zeros.
 */
static int find_run(struct refs_stream *s, u64 vcn, struct run *r)
{
	u64 limit = U64_MAX;
	u8 key[8];
	u32 i;
	int ret;

	for (i = 0; i < sizeof(key); i++)
		key[i] = vcn >> (8 * i);
	for (i = 0; i < s->nchain; i++) {
		struct ext_ctx x = { .dig = s->dbuf, .s = s };
		struct refs_tree t;

		layer_tree(s, &s->lay[s->chain[i]], &t);
		ret = refs_tree_floor(&t, key, sizeof(key), take_ext, &x, NULL);
		if (ret && ret != -ENOENT)
			return ret;
		if (x.found && vcn - x.e.vcn < x.e.count) {
			r->data = (x.e.flags & EXT_F_WRITTEN) &&
				  !(x.e.flags & EXT_F_NODATA);
			r->csum = x.e.flags & EXT_F_CSUM;
			r->lcn = x.e.lcn + (vcn - x.e.vcn);
			r->end = min_u64(x.e.vcn + x.e.count, limit);
			r->ext_vcn = x.e.vcn;
			r->ext_lcn = x.e.lcn;
			r->ext_len = x.e.len;
			return 0;
		}
		x.found = false;
		x.dig = NULL;
		ret = refs_tree_next(&t, key, sizeof(key), take_ext, &x, NULL);
		if (ret && ret != -ENOENT)
			return ret;
		if (x.found)
			limit = min_u64(limit, x.e.vcn);
	}
	r->data = false;
	r->csum = false;
	r->end = limit;
	return 0;
}

/* Bytes of the run from @pos, not past @end */
static u64 run_bytes(const struct refs_stream *s, const struct run *r, u64 pos,
		     u64 end)
{
	u64 stop = r->end > end / s->cs ? end : r->end * s->cs;

	return stop - pos;
}

/*
 * @n bytes from byte @skip of virtual cluster @vlcn, inside one extent
 * (checked at open to lie in one range or one compressed container): a
 * plain container is read in place, a compressed one through
 * refs_cz_read() (spec 013 T006)
 */
static int read_virt(struct refs_stream *s, u64 vlcn, u32 skip, u8 *out,
		     u64 n)
{
	u64 clusters = (skip + n + s->cs - 1) / s->cs, lcn, got;
	u32 ci;
	int ret;

	if (s->v1x)	/* a real block, inside the volume (checked at open) */
		return refs_dev_read(s->vol->dev, vlcn * s->cs + skip, out, n);

	ret = refs_vlcn_map(&s->vol->cmap, vlcn, clusters, &lcn, &got, &ci);
	if (ret == REFS_XLAT_COMPRESSED)
		return refs_cz_read(s->vol, ci, lcn, skip, out, n);
	if (ret)
		return ret;
	if (got != clusters)
		return st_bad(s, "run not inside one container");
	return refs_dev_read(s->vol->dev, lcn * s->cs + skip, out, n);
}

/*
 * The volume byte offset of a unit that failed its checksum, for the log
 * (spec 056 FR-021: sspaces-check and the per-copy procedure aim at it);
 * 0 when the cluster does not map to one place (a compressed container)
 */
static u64 unit_voff(const struct refs_stream *s, u64 vlcn, u64 ustart)
{
	u64 lcn = vlcn, got;
	u32 ci;

	/*
	 * quietly, as read_virt() maps: refs_vlcn_to_lcn() would log a
	 * compressed container as an error on every mismatch
	 */
	if (!s->v1x && refs_vlcn_map(&s->vol->cmap, vlcn, 1, &lcn, &got, &ci))
		return 0;
	return lcn * s->cs + ustart % s->cs;
}

/* spec 056 FR-023: one checksum unit read from a view of a mirror copy */
struct unit_copy_ctx {
	const struct refs_stream *s;
	u64 off;		/* its volume byte offset */
	u64 u;			/* its index in the extent's digests */
};

static int unit_copy_read(void *ctx, struct refs_dev *dev, u8 *buf)
{
	const struct unit_copy_ctx *p = ctx;

	return refs_dev_read(dev, p->off, buf, p->s->unit);
}

static bool unit_ok(const struct refs_stream *s, const u8 *buf, u64 u)
{
	return s->dsize == 4 ?
	       refs_crc32c(buf, s->unit) == refs_le32(s->dbuf + u * 4) :
	       refs_crc64_nvme(buf, s->unit) == refs_le64(s->dbuf + u * 8);
}

static bool unit_copy_verify(void *ctx, const u8 *buf)
{
	const struct unit_copy_ctx *p = ctx;

	return unit_ok(p->s, buf, p->u);
}

/*
 * The unit from the first view that verifies, into s->ubuf (FR-023,
 * FR-028); only for a unit that maps to one place (not in a compressed
 * container, not on 1.x). 0 or a negative errno.
 */
static int unit_from_copy(struct refs_stream *s, u64 vlcn, u64 ustart, u64 u)
{
	struct unit_copy_ctx p = { s, 0, u };
	struct refs_copy_job j;
	char what[48];

	if (!s->vol->pc.copies || s->v1x)
		return -ENODEV;
	p.off = unit_voff(s, vlcn, ustart);
	if (!p.off)
		return -ENODEV;
	snprintf(what, sizeof(what), "data in table 0x%llx",
		 (unsigned long long)s->holder);
	j.what = what;
	j.voff = p.off;
	j.len = s->unit;
	j.read = unit_copy_read;
	j.verify = unit_copy_verify;
	j.ctx = &p;
	return refs_copy_rescue(s->vol->pc.copies, &j, s->ubuf, NULL);
}

/*
 * Bytes [@pos, @pos + @n) of a checksummed run: every unit they touch is
 * read whole and verified first (F-FEAT-008), then the wanted part copied.
 * A mismatch is an I/O error for this read only (FR-051).
 */
static int read_verified(struct refs_stream *s, const struct run *r, u64 pos,
			 u64 n, u8 *out)
{
	u64 ext0 = r->ext_vcn * s->cs, end = pos + n;
	u64 u = (pos - ext0) / s->unit;
	u32 units = (r->ext_len - EXT_SIZE) / s->dsize;

	while (pos < end) {
		u64 ustart = ext0 + u * s->unit, vlcn, take;
		u32 skip;
		int ret;

		if (u >= units)
			return st_bad(s, "read past the extent's digests");
		vlcn = r->ext_lcn + (ustart - ext0) / s->cs;
		ret = read_virt(s, vlcn, ustart % s->cs, s->ubuf, s->unit);
		/*
		 * spec 056 FR-029: the failure keeps its own line (as without
		 * views); with views the rescue adds a line with each view's
		 * outcome (two lines: see refs_page_read())
		 */
		if (ret == -EIO && s->vol->pc.copies) {
			refs_err_ratelimited("data in table 0x%llx: unit %llu at offset %llu (volume offset %llu) cannot be read (device error)",
					     (unsigned long long)s->holder,
					     (unsigned long long)u,
					     (unsigned long long)ustart,
					     (unsigned long long)
					     unit_voff(s, vlcn, ustart));
			if (!unit_from_copy(s, vlcn, ustart, u))
				ret = 0;	/* served from a mirror copy */
		}
		if (ret)
			return ret;
		if (!unit_ok(s, s->ubuf, u)) {
			refs_err_ratelimited("data in table 0x%llx: checksum mismatch at offset %llu (unit %llu, volume offset %llu)",
					     (unsigned long long)s->holder,
					     (unsigned long long)ustart,
					     (unsigned long long)u,
					     (unsigned long long)
					     unit_voff(s, vlcn, ustart));
			if (unit_from_copy(s, vlcn, ustart, u))
				return -EIO;
		}
		skip = pos - ustart;
		take = min_u64(s->unit - skip, end - pos);
		memcpy(out, s->ubuf + skip, take);
		out += take;
		pos += take;
		u++;
	}
	return 0;
}

/*
 * Bytes [@pos, @end) of a non-resident stream into @out. An encrypted
 * file's data runs are decrypted in place: the caller keeps @pos and @end
 * on unit boundaries, and runs start and end on cluster boundaries, so
 * each piece is whole units (F-FEAT-045); holes stay zeros, never
 * decrypted (F-FEAT-046).
 */
static int read_range(struct refs_stream *s, u64 pos, u64 end, u8 *out,
		      u32 *done)
{
	int ret;

	while (pos < end) {
		struct run r;
		u64 n;

		ret = find_run(s, pos / s->cs, &r);
		if (ret)
			return ret;
		n = run_bytes(s, &r, pos, end);
		/* 1.x: zeros from the valid data length on (check_sizes()) */
		if (s->v1x && pos + n > s->vdl) {
			if (pos >= s->vdl)
				r.data = false;
			else
				n = s->vdl - pos;
		}
		/* nocsum: read as a plain run, structure still checked */
		if (r.data && r.csum && !s->vol->nocsum) {
			ret = read_verified(s, &r, pos, n, out);
			if (ret)
				return ret;
		} else if (!r.data) {
			memset(out, 0, n);
		} else {
			ret = read_virt(s, r.lcn, pos % s->cs, out, n);
			if (ret)
				return ret;
		}
		if (r.data && s->efs) {
			if ((pos | n) % REFS_EFS_UNIT)
				return st_bad(s, "encrypted run not in whole units");
			ret = s->efs->decrypt(s->efs, s->efs_key, pos, out, n);
			if (ret)
				return ret;
		}
		out += n;
		pos += n;
		*done += n;
	}
	return 0;
}

/*
 * An encrypted file (F-FEAT-045): whole units around [@off, @end) are
 * read and decrypted EFS_CHUNK bytes at a time, then the wanted part
 * copied. The last unit lies inside the file's last cluster.
 */
static int read_efs(struct refs_stream *s, u64 off, u64 end, u8 *out,
		    u32 *done)
{
	u64 pos = off - off % REFS_EFS_UNIT;
	u64 stop = (end + REFS_EFS_UNIT - 1) / REFS_EFS_UNIT * REFS_EFS_UNIT;

	while (pos < stop) {
		u64 n = min_u64(stop - pos, EFS_CHUNK), from, to;
		u32 got = 0;
		int ret;

		ret = read_range(s, pos, pos + n, s->ebuf, &got);
		if (ret)
			return ret;
		from = pos < off ? off - pos : 0;
		to = min_u64(n, end - pos);
		memcpy(out, s->ebuf + from, to - from);
		out += to - from;
		*done += to - from;
		pos += n;
	}
	return 0;
}

/**
 * refs_stream_read() - read a byte range of a stream
 * @s: the stream
 * @off: first byte
 * @buf: destination
 * @len: bytes wanted
 * @done: bytes stored in @buf (less than @len only at the end of the
 *	stream)
 *
 * Holes and unwritten extents read as zeros, nothing past the size is
 * returned (FR-023). An encrypted file opened with a decryptor reads as
 * its plaintext (spec 017). On an error @done tells how many bytes before
 * the failing range are valid.
 *
 * Return: 0 or a negative errno.
 */
int refs_stream_read(struct refs_stream *s, u64 off, void *buf, u32 len,
		     u32 *done)
{
	u64 end;

	*done = 0;
	/* opened for its extents only: the bytes are ciphertext (spec 054) */
	if (s->efs_ext) {
		refs_err_ratelimited("record in table 0x%llx: EFS-encrypted, its data cannot be read",
				     (unsigned long long)s->holder);
		return -EOPNOTSUPP;
	}
	if (off >= s->size || !len)
		return 0;
	end = off + min_u64(len, s->size - off);
	if (s->resident) {
		u64 data = off < s->vdl ? min_u64(end, s->vdl) - off : 0;

		/* zeros from the valid data length on (F-REC-086) */
		memcpy(buf, s->res + off, data);
		memset((u8 *)buf + data, 0, end - off - data);
		*done = end - off;
		return 0;
	}
	if (s->efs)
		return read_efs(s, off, end, buf, done);
	return read_range(s, off, end, buf, done);
}

/**
 * refs_stream_map() - the run of a stream that contains a byte offset
 * @s: the stream
 * @off: the offset, below the size
 * @start: set to @off
 * @len: bytes of the run from @off, not past the size
 * @mapped: whether the run holds written data (false for holes and
 *	unwritten extents)
 *
 * For later SEEK_DATA, SEEK_HOLE and FIEMAP (FR-072).
 *
 * Return: 0, -ENXIO at or past the size, or a negative errno.
 */
int refs_stream_map(struct refs_stream *s, u64 off, u64 *start, u64 *len,
		    bool *mapped)
{
	struct run r;
	int ret;

	if (off >= s->size)
		return -ENXIO;
	*start = off;
	if (s->resident) {
		*len = s->size - off;
		*mapped = true;
		return 0;
	}
	ret = find_run(s, off / s->cs, &r);
	if (ret)
		return ret;
	*len = run_bytes(s, &r, off, s->size);
	*mapped = r.data;
	return 0;
}

/**
 * refs_stream_extent() - the piece of a stream that holds a byte offset,
 *	with its place on the disk (release 1.5 F2; spec 090 FIEMAP and the
 *	markers)
 * @s: the stream
 * @off: the offset, below the size
 * @x: filled in (struct refs_extent)
 *
 * Return: 0, -ENXIO at or past the size, or a negative errno.
 */
int refs_stream_extent(struct refs_stream *s, u64 off, struct refs_extent *x)
{
	u64 clusters, first, got;
	struct run r;
	u32 ci;
	int ret;

	memset(x, 0, sizeof(*x));
	x->vlcn = U64_MAX;
	x->lcn = U64_MAX;
	x->phys = U64_MAX;
	if (off >= s->size)
		return -ENXIO;
	if (s->resident) {
		x->len = s->size - off;
		x->mapped = true;
		x->resident = true;
		return 0;
	}
	ret = find_run(s, off / s->cs, &r);
	if (ret)
		return ret;
	x->len = run_bytes(s, &r, off, s->size);
	x->mapped = r.data;
	x->csum = r.data && r.csum && !s->vol->nocsum;
	if (!r.data)
		return 0;
	x->vlcn = r.lcn;
	/* 1.x: real blocks inside the volume, no translation (F-V1X-004) */
	if (s->v1x) {
		x->lcn = r.lcn;
		x->phys = r.lcn * s->cs + off % s->cs;	/* 16 KiB blocks */
		return 0;
	}
	clusters = (off % s->cs + x->len + s->cs - 1) / s->cs;
	ret = refs_vlcn_map(&s->vol->cmap, r.lcn, clusters, &first, &got, &ci);
	if (ret == REFS_XLAT_COMPRESSED) {
		/* one extent lies in one container (checked at open) */
		x->compressed = true;
		return 0;
	}
	if (ret)
		return ret;
	if (got < clusters)
		x->len = got * s->cs - off % s->cs;
	x->lcn = first;
	x->phys = first * s->cs + off % s->cs;
	return 0;
}

/**
 * refs_stream_map_lcn() - like refs_stream_map(), with the run's place on
 *	the disk (release 1.5 F2: telling reused clusters)
 * @s: the stream
 * @off: the offset, below the size
 * @len: bytes from @off in one piece: the run, cut where the clusters stop
 *	being contiguous on the disk
 * @mapped: whether those bytes are written data
 * @lcn: the real LCN of the cluster holding @off; U64_MAX when the data
 *	is not in plain clusters (resident in the record, a compressed
 *	container, or ReFS 1.x) or not mapped
 * @csum: the run's data carries checksums that a read verifies (false
 *	for resident data and for runs without checksums)
 *
 * Return: 0, -ENXIO at or past the size, or a negative errno.
 */
int refs_stream_map_lcn(struct refs_stream *s, u64 off, u64 *len,
			bool *mapped, u64 *lcn, bool *csum)
{
	struct refs_extent x;
	int ret;

	*lcn = U64_MAX;
	*csum = false;
	ret = refs_stream_extent(s, off, &x);
	if (ret)
		return ret;
	*len = x.len;
	*mapped = x.mapped;
	*csum = x.csum;
	if (!s->v1x)
		*lcn = x.lcn;
	return 0;
}

/**
 * refs_stream_markers_init() - set up the totals of a marker walk
 * @s: the stream
 * @m: the totals
 * @shared: count shared bytes too (when the version allows it); without,
 *	the walk reads no reference counts
 */
void refs_stream_markers_init(const struct refs_stream *s,
			      struct refs_markers *m, bool shared)
{
	memset(m, 0, sizeof(*m));
	m->shared_known = shared && !s->v1x && refs_refcount_known(s->vol);
}

/**
 * refs_stream_markers_step() - part of the walk of refs_stream_markers()
 * @s: the stream
 * @m: the totals, set up by refs_stream_markers_init()
 * @off: where to go on; moved past the runs done
 * @max_runs: runs to do in this call, 0 for all (the kernel lets the
 *	volume lock go between calls, as for SEEK_DATA)
 *
 * Return: 1 when runs remain, 0 when the walk is done, or a negative
 * errno.
 */
int refs_stream_markers_step(struct refs_stream *s, struct refs_markers *m,
			     u64 *off, u32 max_runs)
{
	struct refs_extent x;
	u32 runs = 0;
	u64 n;
	int ret;

	while (*off < s->size) {
		if (max_runs && runs++ == max_runs)
			return 1;
		ret = refs_stream_extent(s, *off, &x);
		if (ret)
			return ret;
		if (!x.len)
			return st_bad(s, "empty run");
		if (x.compressed)
			m->compressed += x.len;
		/* the facts do not say how root 6 names compressed clusters */
		if (m->shared_known && x.mapped && !x.resident && !x.compressed) {
			u64 clusters = (*off % s->cs + x.len + s->cs - 1) / s->cs;

			ret = refs_refcount_shared(s->vol, x.vlcn, clusters, &n);
			if (ret)
				return ret;
			m->shared += min_u64(n * s->cs, x.len);
		}
		*off += x.len;
	}
	return 0;
}

/**
 * refs_stream_markers() - how much of a stream's data is compressed or
 *	shared with other files (spec 090)
 * @s: the stream
 * @m: filled in (struct refs_markers)
 *
 * One walk over the runs. Shared bytes count whole clusters of the run
 * that more than one file names (F-WR-046, F-FEAT-020), never more than
 * the run; only on the versions refs_refcount_known() accepts.
 *
 * Return: 0 or a negative errno.
 */
int refs_stream_markers(struct refs_stream *s, struct refs_markers *m)
{
	u64 off = 0;

	refs_stream_markers_init(s, m, true);
	return refs_stream_markers_step(s, m, &off, 0);
}

struct exts_ctx {
	refs_extent_fn fn;
	void *ctx;
	u32 layer;
	bool stop;
};

static int each_ext(void *ctx, const struct refs_row *row)
{
	struct exts_ctx *x = ctx;
	struct refs_ext e;
	int ret;

	if (!(row->flags & REFS_ROW_FLAG_COMPACT))
		return -REFS_EFSCORRUPTED;
	get_ext(row, &e);
	ret = x->fn(x->ctx, x->layer, e.vcn, e.count, e.lcn, e.flags);
	if (ret == REFS_ITER_STOP)
		x->stop = true;
	return ret;
}

/**
 * refs_stream_extents() - every extent row of every layer of a stream, in
 *	key order per layer (the strict checker, spec 029)
 * @s: the stream (3.x)
 * @fn: called per row; returns 0, REFS_ITER_STOP or a negative errno
 * @ctx: passed to @fn
 *
 * Unlike reading, every layer of the set is walked, not only the chain of
 * the opened view, and every row whatever its flags: which rows own
 * clusters is the caller's decision.
 *
 * Return: 0 (also for a resident stream: no rows), -EOPNOTSUPP for ReFS
 * 1.x, or the first error.
 */
int refs_stream_extents(struct refs_stream *s, refs_extent_fn fn, void *ctx)
{
	struct exts_ctx x = { .fn = fn, .ctx = ctx };
	u32 i;
	int ret;

	if (s->v1x)
		return -EOPNOTSUPP;
	if (s->resident)
		return 0;
	for (i = 0; i < s->nlay; i++) {
		struct refs_tree t;

		layer_tree(s, &s->lay[i], &t);
		x.layer = i;
		ret = refs_tree_iter(&t, each_ext, &x, NULL);
		if (ret || x.stop)
			return ret;
	}
	return 0;
}

/**
 * refs_stream_rows() - the extent rows of a stream's only layer, as stored
 *	(the writer's extent map, spec 035 T005)
 * @s: the stream (3.x), non-resident, without snapshot layers
 * @fn: called per row in key order with the whole compact row as value
 *	(F-BTREE-049); returns 0, REFS_ITER_STOP or a negative errno
 * @ctx: passed to @fn
 *
 * Return: 0 (also for a resident stream: no rows), -EOPNOTSUPP for ReFS
 * 1.x or a stream with more than one layer (F-FEAT-016), or the first
 * error.
 */
int refs_stream_rows(struct refs_stream *s, refs_row_fn fn, void *ctx)
{
	return refs_stream_rows_info(s, fn, ctx, NULL);
}

/**
 * refs_stream_rows_info() - refs_stream_rows() with the walk's facts
 * @s: the stream
 * @fn: called for every extent row
 * @ctx: passed to @fn
 * @info: gets the stream table's root level and pages, or NULL; left
 *	zeroed for a resident stream
 *
 * Return: as refs_stream_rows().
 */
int refs_stream_rows_info(struct refs_stream *s, refs_row_fn fn, void *ctx,
			  struct refs_tree_info *info)
{
	struct refs_tree t;
	int ret;

	if (info)
		memset(info, 0, sizeof(*info));
	if (s->v1x || s->nlay > 1)
		return -EOPNOTSUPP;
	if (s->resident || !s->nlay)
		return 0;
	layer_tree(s, &s->lay[0], &t);
	ret = refs_tree_iter(&t, fn, ctx, info);
	return ret == REFS_ITER_STOP ? 0 : ret;
}

/**
 * refs_stream_layers() - the number of layers of a stream's set
 * @s: the stream
 *
 * Return: every layer of the set (not only the opened view's chain), 0 for
 * a resident stream; 1 without stream snapshots (F-FEAT-011, F-FEAT-019).
 */
u32 refs_stream_layers(const struct refs_stream *s)
{
	return s->resident ? 0 : s->nlay;
}

/**
 * refs_stream_layer() - one layer of a stream's set (the writer, spec 052)
 * @s: the stream (3.x), non-resident
 * @i: the layer, below refs_stream_layers(); in element ID order
 * @elem: gets its element ID (F-FEAT-012)
 * @parent: gets its parent's element ID, 8 for none (F-FEAT-012)
 * @val: gets its stream table value as stored (owned by @s), or NULL
 * @len: gets the value's length, or NULL
 *
 * Return: 0, -EINVAL for a layer that does not exist, -EOPNOTSUPP for
 * ReFS 1.x.
 */
int refs_stream_layer(const struct refs_stream *s, u32 i, u64 *elem,
		      u64 *parent, const u8 **val, u32 *len)
{
	if (s->v1x)
		return -EOPNOTSUPP;
	if (s->resident || i >= s->nlay)
		return -EINVAL;
	*elem = s->lay[i].elem;
	*parent = s->lay[i].parent;
	if (val)
		*val = s->lay[i].val;
	if (len)
		*len = s->lay[i].len;
	return 0;
}

/**
 * refs_stream_layer_rows() - the extent rows of one layer, as stored
 * @s: the stream (3.x), non-resident
 * @i: the layer (refs_stream_layer())
 * @fn: called per row in key order with the whole compact row as value
 * @ctx: passed to @fn
 * @info: gets the layer table's root level and pages, or NULL
 *
 * Every row whatever its flags (checked at open, check_ext()), so a
 * writer sees tombstones and weak copies (F-FEAT-061).
 *
 * Return: 0, -EINVAL for a layer that does not exist, -EOPNOTSUPP for
 * ReFS 1.x, or the first error.
 */
int refs_stream_layer_rows(struct refs_stream *s, u32 i, refs_row_fn fn,
			   void *ctx, struct refs_tree_info *info)
{
	struct refs_tree t;
	int ret;

	if (info)
		memset(info, 0, sizeof(*info));
	if (s->v1x)
		return -EOPNOTSUPP;
	if (s->resident || i >= s->nlay)
		return -EINVAL;
	layer_tree(s, &s->lay[i], &t);
	ret = refs_tree_iter(&t, fn, ctx, info);
	return ret == REFS_ITER_STOP ? 0 : ret;
}

struct list_ctx {
	struct refs_volume *vol;
	refs_stream_fn fn;
	void *ctx;
	bool enc;	/* the record is encrypted (F-FEAT-041) */
};

static int list_b0(void *ctx, const struct refs_attr *a)
{
	struct list_ctx *lc = ctx;
	struct refs_stream_ent se = {};
	struct refs_value v;
	int ret;

	if (a->type != REFS_ATTR_STREAM || !a->name)
		return 0;
	if (lc->enc)
		ret = refs_attr_value_efs(a, data_csum_type(lc->vol), &v);
	else
		ret = refs_attr_value(a, data_csum_type(lc->vol), &v);
	if (ret)
		return ret;
	se.efs = v.efs;
	se.name = a->name;
	se.name_len = a->name_len;
	se.snapshot = v.flags == REFS_VAL_SNAPSHOT;
	se.resident = v.flags == REFS_VAL_RESIDENT;
	se.size = v.size;
	se.snap_elem = v.snap_elem;
	se.snap_time = v.snap_time;
	return lc->fn(lc->ctx, &se);
}

/**
 * refs_stream_list_rec() - the named streams and snapshots of a record
 *	(FR-071)
 * @vol: the volume
 * @rv: the record (of a file or a directory, F-STRM-002)
 * @fn: called once per 0xB0 attribute; returns 0, REFS_ITER_STOP or a
 *	negative errno
 * @ctx: passed to @fn
 *
 * Snapshots are reported as such, never as streams (F-FEAT-019). Sizes
 * come from the 0xB0 values (F-STRM-006, F-STRM-011, F-FEAT-016); opening
 * a stream checks them against its data. A named stream of an encrypted
 * file (reference 0x50000000, F-FEAT-072 F-5) is listed with @efs set.
 *
 * Return: 0, @fn's negative return, or a negative errno.
 */
int refs_stream_list_rec(struct refs_volume *vol, const struct refs_recval *rv,
			 refs_stream_fn fn, void *ctx)
{
	struct list_ctx lc = { .vol = vol, .fn = fn, .ctx = ctx };
	int ret = 0;

	lc.enc = rv->rec.attributes_raw & REFS_ATTR_ENCRYPTED;
	if (!lc.enc)
		ret = refs_attr_iter(vol, rv, find_efs, &lc.enc);
	if (ret)
		return ret;
	return refs_attr_iter(vol, rv, list_b0, &lc);
}

/**
 * refs_stream_list() - the named streams and snapshots of an entry
 * @ns: the namespace
 * @e: the entry
 * @fn: as for refs_stream_list_rec()
 * @ctx: passed to @fn
 *
 * Return: as refs_ns_record() and refs_stream_list_rec().
 */
int refs_stream_list(struct refs_ns *ns, const struct refs_entry *e,
		     refs_stream_fn fn, void *ctx)
{
	struct refs_recval rv;
	int ret;

	ret = refs_ns_record(ns, e, &rv);
	if (ret)
		return ret;
	ret = refs_stream_list_rec(ns->vol, &rv, fn, ctx);
	refs_recval_free(&rv);
	return ret;
}

/**
 * refs_stream_read_v1x_table() - read a bare 1.x stream table from 0
 * @vol: a 1.x volume
 * @holder: the table the value belongs to (for messages)
 * @val: the value: an embedded stream table (schema 0x120)
 * @vlen: its length
 * @buf: destination
 * @len: bytes wanted; the extents must map all of them
 *
 * For streams whose summary is not kept, such as the 1.x upcase table
 * (spec 016; F-V1X-042: summary all zero, length from the extents): the
 * index root, every extent row and every checksum are checked as for a
 * file's data (F-V1X-016, F-V1X-020, F-V1X-038); a range no extent maps
 * is refused, not read as zeros.
 *
 * Return: 0, -EINVAL on a 3.x volume, or a negative errno.
 */
int refs_stream_read_v1x_table(struct refs_volume *vol, u64 holder,
			       const u8 *val, u32 vlen, void *buf, u32 len)
{
	struct check_ctx c = {};
	struct refs_stream *s;
	struct refs_iroot ir;
	struct refs_tree t;
	u32 done;
	u64 vcn;
	u16 integ;
	int ret;

	if (!vol->vbr.v1x)
		return -EINVAL;
	s = refs_zalloc(sizeof(*s));
	if (!s)
		return -ENOMEM;
	s->vol = vol;
	s->holder = holder;
	s->v1x = true;
	s->simple = true;
	s->cs = REFS_V1X_BLOCK_SIZE;
	s->unit = REFS_V1X_BLOCK_SIZE;
	s->dsize = 8;
	c.s = s;
	ret = refs_iroot_parse_ex(val, vlen, true, &ir);
	if (ret || ir.schema != REFS_SCHEMA_STREAM_120) {
		ret = st_bad(s, "table stream index root");
		goto out;
	}
	integ = refs_le16(val + REFS_V1X_IROOT_INTEGRITY_OFF);
	if (integ != 0 && integ != REFS_V1X_INTEGRITY_CRC64) {
		ret = st_unsup(s, "integrity type");
		goto out;
	}
	s->checksummed = integ;
	ret = add_layer(s, ELEM_LIVE, ELEM_NONE, val, vlen);
	if (!ret)
		ret = build_chain(s, ELEM_LIVE);
	if (ret)
		goto out;
	layer_tree(s, &s->lay[s->chain[0]], &t);
	ret = refs_tree_iter(&t, check_ext, &c, NULL);
	if (ret)
		goto out;
	s->size = len;
	s->vdl = len;
	for (vcn = 0; vcn * s->cs < len;) {
		struct run r;

		ret = find_run(s, vcn, &r);
		if (ret)
			goto out;
		if (!r.data) {
			ret = st_bad(s, "table stream shorter than wanted");
			goto out;
		}
		vcn = r.end;
	}
	if (s->checksummed) {
		s->dbuf = refs_zalloc(U16_MAX);
		s->ubuf = refs_zalloc(s->unit);
		if (!s->dbuf || !s->ubuf) {
			ret = -ENOMEM;
			goto out;
		}
	}
	ret = refs_stream_read(s, 0, buf, len, &done);
	if (!ret && done != len)
		ret = st_bad(s, "table stream read short");
out:
	refs_stream_close(s);
	return ret;
}
