// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_v1x_build.c - every block of an empty ReFS 1.1 or 1.2 volume
 * (spec 059 FR-008; F-V1X-064, F-V1X-065, F-V1X-068). The blocks are made in
 * memory, so that all that can fail comes before the first write.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_crc.h"
#include "refs_env.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_mkfs_v1x.h"
#include "refs_util.h"
#include "refs_w1x_own.h"
#include "refs_wpage.h"
#include "refs_wver.h"

#define BLOCK		REFS_V1X_BLOCK_SIZE
#define SCHEMA_ALLOC	0xE010u
#define VBR_LEN		0x200u
#define VBR_FLAGS_12	0x0Au
#define SELF_CKPT	0x80u
#define SELF_SUPB	0xB0u
#define PAYLOAD		0x128u
#define ROOT0		0x98u

/* A table outside the allocators: its ID, schema and page clock */
struct tbl {
	u64 id;
	u32 schema;
	u64 clock;
	u16 root16;
};

static const struct tbl tbls[REFS_MKFS_V1X_PAGES] = {
	[REFS_MKFS_V1X_OBJ]	 = { 2, 0xE030, 4, 0 },
	[REFS_MKFS_V1X_PARENT]	 = { 3, 0xE040, 2, 0 },
	[REFS_MKFS_V1X_SCHEMA]	 = { 1, 0xE060, 0, 0 },
	[REFS_MKFS_V1X_VOLINFO]	 = { 0x500, 0x150, 4, 0 },
	[REFS_MKFS_V1X_ROOTDIR]	 = { 0x600, 0x130, 2, 0 },
	[REFS_MKFS_V1X_SYSDIR]	 = { 0x520, 0x130, 2, 2 },
	[REFS_MKFS_V1X_SECURITY] = { 0x530, 0x140, 2, 0 },
};

struct maker {
	const struct refs_mkfs_v1x_layout *l;
	const struct refs_mkfs_v1x_rin *in;
	struct refs_mkfs_v1x_image *img;
	struct refs_vbr v;
	bool both;	/* a label and integrity: Windows commits once more */
	struct refs_pageref page[REFS_MKFS_V1X_PAGES];
	struct refs_pageref alloc[REFS_W1X_TABS];
};

/* Room for one more block; takes over @data, or gives a zeroed one */
static u8 *add_block(struct refs_mkfs_v1x_image *img, u64 block, u8 *data)
{
	if (img->n == img->cap) {
		u32 cap = img->cap ? img->cap * 2 : 64;
		void *p = realloc(img->b, cap * sizeof(*img->b));

		if (!p) {
			free(data);
			return NULL;
		}
		img->b = p;
		img->cap = cap;
	}
	if (!data)
		data = calloc(1, BLOCK);
	if (!data)
		return NULL;
	img->b[img->n].block = block;
	img->b[img->n++].data = data;
	return data;
}

/* Fill, seal and keep the page of @a at @block */
static int page_done(struct maker *m, const struct refs_wpage_args *a,
		     const struct refs_row *rows, u32 n,
		     struct refs_pageref *ref)
{
	struct refs_wpage pg = {};
	u32 i;
	int ret;

	ret = refs_wpage_init(&pg, a);
	for (i = 0; i < n && !ret; i++)
		ret = refs_wpage_add_row(&pg, &rows[i]);
	if (!ret)
		ret = refs_wpage_seal(&pg);
	if (!ret) {
		u8 *d = add_block(m->img, a->lcns[0], NULL);

		*ref = pg.ref;
		if (d)
			memcpy(d, pg.data, BLOCK);
		else
			ret = -ENOMEM;
	}
	refs_wpage_free(&pg);
	return ret;
}

/* The root page of a table that owns one cluster, the one of this page */
static int table(struct maker *m, enum refs_mkfs_v1x_page p,
		 const struct refs_row *rows, u32 n)
{
	const struct tbl *t = &tbls[p];
	const struct refs_wpage_form_v1x *f = refs_wpage_form_v1x(t->schema);
	struct refs_wpage_args a = {
		.v = &m->v, .table_id = t->id, .schema = t->schema,
		.clock = t->clock, .root = true, .lcns = &m->l->page[p],
		.root16 = t->root16, .tree_rows = n,
	};
	struct refs_w1x_own own;
	int ret;

	if (!f)
		return -EINVAL;
	if (p == REFS_MKFS_V1X_PARENT && m->in->vkey == REFS_WVER_11)
		a.clock = 0;
	if (p == REFS_MKFS_V1X_ROOTDIR && m->in->integrity)
		a.root16 = 2;
	if (m->both && (p == REFS_MKFS_V1X_ROOTDIR || p == REFS_MKFS_V1X_OBJ))
		a.clock = 5;
	a.tsa_len = f->root_size - REFS_IROOT_MIN_FIXED;
	ret = refs_w1x_own_init(&own, BLOCK - REFS_V1X_HDR_SIZE - f->root_size -
				      f->kidx_end);
	if (ret)
		return ret;
	own.rows[0].start = a.lcns[0] & ~(u64)(REFS_W1X_CLUSTER - 1);
	own.rows[0].set = 1u << (a.lcns[0] % REFS_W1X_CLUSTER);
	own.n = 1;
	a.own = &own;
	ret = page_done(m, &a, rows, n, &m->page[p]);
	refs_w1x_own_release(&own);
	return ret;
}

/* The object table names the pages of the four objects (F-V1X-065) */
static int objects(struct maker *m)
{
	static const struct {
		enum refs_mkfs_v1x_page p;
		u32 parent;
	} o[] = {
		{ REFS_MKFS_V1X_VOLINFO, 0 },
		{ REFS_MKFS_V1X_SYSDIR, 0x500 },
		{ REFS_MKFS_V1X_SECURITY, 0 },
		{ REFS_MKFS_V1X_ROOTDIR, 1 },
	};
	u8 key[ARRAY_SIZE(o)][16] = {}, val[ARRAY_SIZE(o)][0x30] = {};
	struct refs_row rows[ARRAY_SIZE(o)] = {};
	bool v11 = m->in->vkey == REFS_WVER_11;
	u32 i;
	int ret;

	for (i = 0; i < ARRAY_SIZE(o); i++) {
		refs_put_le64(key[i] + 8, tbls[o[i].p].id);
		ret = refs_pageref_put_v1x(val[i], &m->page[o[i].p]);
		if (ret)
			return ret;
		if (!v11) {
			refs_put_le32(val[i] + 0x20, 8);
			refs_put_le32(val[i] + 0x24, 8);
			refs_put_le32(val[i] + 0x28, o[i].parent);
		}
		rows[i].key = key[i];
		rows[i].key_len = 16;
		rows[i].val = val[i];
		rows[i].val_len = v11 ? REFS_V1X_REF_SIZE : 0x30;
	}
	return table(m, REFS_MKFS_V1X_OBJ, rows, ARRAY_SIZE(o));
}

/* The rows @from to @to of an allocator table as one page */
static int alloc_page(struct maker *m, struct refs_wpage_args *a,
		      enum refs_w1x_tab t, u32 from, u32 to,
		      struct refs_pageref *ref)
{
	const struct refs_w1x_arow *r = m->l->al.tab[t].rows;
	struct refs_row *rows = calloc(to - from, sizeof(*rows));
	u8 *mem = calloc(to - from, 0x100);
	u32 i, size;
	int ret = rows && mem ? 0 : -ENOMEM;

	for (i = from; i < to && !ret; i++) {
		u8 *p = mem + (i - from) * 0x100;

		size = refs_w1x_arow_size(&r[i]);
		ret = refs_w1x_arow_encode(t, &r[i], p, 0x100);
		rows[i - from] = (struct refs_row){
			.key = p, .key_len = 16, .val = p, .val_len = size };
	}
	if (!ret)
		ret = page_done(m, a, rows, to - from, ref);
	free(rows);
	free(mem);
	return ret;
}

/* The leaves of a table that takes more than one page, and their child rows */
static int alloc_leaves(struct maker *m, enum refs_w1x_tab t,
			struct refs_wpage_args *root, struct refs_pageref *ref)
{
	static const u8 shift[REFS_W1X_TABS] = { 12, 2, 0 };
	const struct refs_w1x_atab *tab = &m->l->al.tab[t];
	u32 i, n = m->l->nleaf[t];
	struct refs_row *rows = calloc(n, sizeof(*rows));
	u8 *mem = calloc(n, 0x28);
	int ret = rows && mem ? 0 : -ENOMEM;

	for (i = 0; i < n && !ret; i++) {
		u32 from = refs_mkfs_v1x_leaf_first(m->l, t, i);
		u32 to = refs_mkfs_v1x_leaf_first(m->l, t, i + 1);
		const struct refs_w1x_arow *last = &tab->rows[to - 1];
		u64 at = m->l->leaf[t] + i;
		struct refs_wpage_args a = {
			.v = &m->v, .table_id = root->table_id,
			.schema = root->schema, .lcns = &at,
		};
		struct refs_pageref r;
		u8 *p = mem + i * 0x28;

		ret = alloc_page(m, &a, t, from, to, &r);
		if (ret)
			break;
		refs_put_le64(p, last->start + ((u64)last->bits << shift[t]) - 1);
		refs_put_le64(p + 8, 1);
		ret = refs_pageref_put_v1x(p + 0x10, &r);
		rows[i] = (struct refs_row){
			.key = p, .key_len = i == n - 1 ? 0 : 16,
			.val = p + 0x10, .val_len = REFS_V1X_REF_SIZE,
			.flags = i == n - 1 ? REFS_ROW_FLAG_LAST : 0 };
	}
	if (!ret)
		ret = page_done(m, root, rows, n, ref);
	free(rows);
	free(mem);
	return ret;
}

static int allocators(struct maker *m)
{
	static const u8 id[REFS_W1X_TABS] = { 0x0E, 0x0D, 0x0C };
	static const u8 shift[REFS_W1X_TABS] = { 12, 2, 0 };
	int t, ret = 0;
	u32 i;

	for (t = 0; t < REFS_W1X_TABS && !ret; t++) {
		const struct refs_w1x_atab *tab = &m->l->al.tab[t];
		struct refs_wpage_args a = {
			.v = &m->v, .table_id = id[t], .schema = SCHEMA_ALLOC,
			.clock = t == REFS_W1X_0E ? 0 : 2, .root = true,
			.lcns = &m->l->root[t], .root_flags = REFS_V1X_IROOT_LAST,
			.level = m->l->nleaf[t] ? 1 : 0,
			.pages_below = m->l->nleaf[t], .tree_rows = tab->n,
		};
		u64 blocks = 0, clear = 0;
		u8 area[16];

		for (i = 0; i < tab->n; i++) {
			blocks += (u64)tab->rows[i].bits << shift[t];
			clear += (u64)tab->rows[i].clear << shift[t];
		}
		refs_put_le64(area, blocks);
		refs_put_le64(area + 8, clear);
		a.tsa = area;
		a.tsa_len = sizeof(area);
		ret = m->l->nleaf[t] ?
		      alloc_leaves(m, t, &a, &m->alloc[t]) :
		      alloc_page(m, &a, t, 0, tab->n, &m->alloc[t]);
	}
	return ret;
}

/* The upcase table and the stream of row 0x540, four blocks */
static int streams(struct maker *m)
{
	u8 *d;
	u32 i, k;

	for (i = 0; i < REFS_MKFS_V1X_UPCASE_LEN; i++) {
		d = add_block(m->img, m->l->upcase + i, NULL);
		if (!d)
			return -ENOMEM;
		for (k = 0; k < BLOCK / 2; k++)
			refs_put_le16(d + 2 * k,
				      m->in->upcase[i * (BLOCK / 2) + k]);
	}
	for (i = 0; i < REFS_MKFS_V1X_STREAM_LEN; i++) {
		d = add_block(m->img, m->l->stream + i, NULL);
		if (!d)
			return -ENOMEM;
		if (!i)
			refs_mkfs_v1x_stream(m->in, d);
	}
	return 0;
}

/* The checksum of a block over itself, into its reference at @off */
static int seal_self(u8 *d, u64 block, u32 off)
{
	struct refs_pageref self = { .lcn = { block }, .digest_len = 8,
				     .csum_type = REFS_CSUM_CRC64 };

	memset(d + off, 0, REFS_V1X_REF_SIZE);
	self.digest = refs_crc64_nvme(d, BLOCK);
	return refs_pageref_put_v1x(d + off, &self);
}

/* Slot 0 has the newer clock, but with a label and integrity (F-V1X-064) */
static int checkpoints(struct maker *m)
{
	const struct refs_pageref *root[REFS_V1X_ROOT_COUNT] = {
		&m->page[REFS_MKFS_V1X_OBJ], &m->alloc[REFS_W1X_0E],
		&m->alloc[REFS_W1X_0D], &m->alloc[REFS_W1X_0C],
		&m->page[REFS_MKFS_V1X_SCHEMA], &m->page[REFS_MKFS_V1X_PARENT],
	};
	u32 i, k;
	int ret = 0;

	for (i = 0; i < 2 && !ret; i++) {
		u64 clock = i ? (m->both ? 9 : 7) : 8;
		u8 *d = calloc(1, BLOCK);

		if (!d)
			return -ENOMEM;
		refs_put_le64(d + REFS_V1X_HDR_BLOCK_OFF, m->l->ck[i]);
		refs_put_le64(d + REFS_V1X_HDR_CLOCK_OFF, clock);
		d[REFS_V1X_HDR_BYTE20_OFF] = 1;
		refs_put_le16(d + REFS_V1X_CKPT_MAJOR_OFF, REFS_MAJOR_V1X);
		refs_put_le16(d + REFS_V1X_CKPT_MINOR_OFF, m->v.minor);
		refs_put_le32(d + REFS_V1X_CKPT_SELF_REF_OFF, SELF_CKPT);
		refs_put_le32(d + REFS_V1X_CKPT_REF_SIZE_OFF, REFS_V1X_REF_SIZE);
		refs_put_le64(d + REFS_V1X_CKPT_CLOCK_OFF, clock);
		refs_put_le32(d + REFS_V1X_CKPT_PAYLOAD_OFF, PAYLOAD);
		refs_put_le32(d + REFS_V1X_CKPT_PAYLOAD_LEN, 0x20);
		refs_put_le32(d + REFS_V1X_CKPT_ROOT_COUNT_OFF,
			      REFS_V1X_ROOT_COUNT);
		for (k = 0; k < REFS_V1X_ROOT_COUNT && !ret; k++) {
			u32 at = ROOT0 + k * REFS_V1X_REF_SIZE;

			refs_put_le32(d + REFS_V1X_CKPT_ROOT_LIST_OFF + 4 * k, at);
			ret = refs_pageref_put_v1x(d + at, root[k]);
		}
		if (!ret)
			ret = seal_self(d, m->l->ck[i], SELF_CKPT);
		m->img->ck[i] = d;
	}
	return ret;
}

static int superblocks(struct maker *m, const u8 *guid)
{
	int i, ret = 0;

	for (i = 0; i < 3 && !ret; i++) {
		u8 *d = calloc(1, BLOCK);

		if (!d)
			return -ENOMEM;
		m->img->sb[i] = d;
		refs_put_le64(d + REFS_V1X_HDR_BLOCK_OFF, m->l->sb[i]);
		d[REFS_V1X_HDR_BYTE20_OFF] = 1;
		memcpy(d + REFS_V1X_SUPB_GUID_OFF, guid, 16);
		refs_put_le64(d + REFS_V1X_SUPB_KEY_OFF, 1);
		refs_put_le32(d + REFS_V1X_SUPB_CKPT_LIST_OFF,
			      REFS_V1X_SUPB_LIST_MIN);
		refs_put_le32(d + REFS_V1X_SUPB_CKPT_COUNT_OFF, 2);
		refs_put_le32(d + REFS_V1X_SUPB_SELF_REF_OFF, SELF_SUPB);
		refs_put_le32(d + REFS_V1X_SUPB_SELF_REF_LEN, REFS_V1X_REF_SIZE);
		refs_put_le64(d + REFS_V1X_SUPB_LIST_MIN, m->l->ck[0]);
		refs_put_le64(d + REFS_V1X_SUPB_LIST_MIN + 8, m->l->ck[1]);
		ret = seal_self(d, m->l->sb[i], SELF_SUPB);
	}
	return ret;
}

static void boot_sector(const struct refs_mkfs_v1x_layout *l, u64 serial,
			u8 *d)
{
	bool v11 = l->vkey == REFS_WVER_11;

	memcpy(d + REFS_VBR_FSNAME_OFF, REFS_VBR_FSNAME, REFS_VBR_FSNAME_LEN);
	memcpy(d + REFS_VBR_SIG_OFF, REFS_VBR_SIG, 4);
	refs_put_le16(d + REFS_VBR_LEN_OFF, VBR_LEN);
	refs_put_le64(d + REFS_VBR_SECTORS_OFF, l->nblocks * (BLOCK / l->sector));
	refs_put_le32(d + REFS_VBR_SECTOR_SIZE_OFF, l->sector);
	refs_put_le32(d + REFS_VBR_SECT_PER_CLUS_OFF, 65536 / l->sector);
	d[REFS_VBR_MAJOR_OFF] = REFS_MAJOR_V1X;
	d[REFS_VBR_MINOR_OFF] = v11 ? REFS_MINOR_V11 : REFS_MINOR_V12;
	refs_put_le32(d + REFS_VBR_FLAGS_OFF, v11 ? 0 : VBR_FLAGS_12);
	refs_put_le64(d + REFS_VBR_SERIAL_OFF, serial);
	refs_put_le16(d + REFS_VBR_CSUM_OFF, refs_vbr_checksum(d, VBR_LEN));
}

/**
 * refs_mkfs_v1x_image() - make every block of a new volume
 * @l: the layout
 * @in: what the rows are built from; @in->upcase_at and @in->stream_at are
 *	those of @l
 * @serial: the volume's serial number
 * @guid: the GUID of the superblock, 16 bytes
 * @img: filled; free with refs_mkfs_v1x_image_free(), also after a failure
 *
 * Return: 0 or a negative error.
 */
int refs_mkfs_v1x_image(const struct refs_mkfs_v1x_layout *l,
			const struct refs_mkfs_v1x_rin *in, u64 serial,
			const u8 *guid, struct refs_mkfs_v1x_image *img)
{
	struct maker m = { .l = l, .in = in, .img = img,
			   .both = in->label_len && in->integrity };
	int p, ret;

	memset(img, 0, sizeof(*img));
	if (in->vkey != l->vkey || in->nblocks != l->nblocks ||
	    in->upcase_at != l->upcase || in->stream_at != l->stream ||
	    l->sector > sizeof(img->vbr))
		return -EINVAL;
	boot_sector(l, serial, img->vbr);
	ret = refs_vbr_parse(img->vbr, l->sector, l->nblocks * BLOCK, false,
			     &m.v);
	for (p = REFS_MKFS_V1X_PARENT; p < REFS_MKFS_V1X_PAGES && !ret; p++) {
		struct refs_mkfs_v1x_rows r;

		ret = refs_mkfs_v1x_rows(in, p, &r);
		if (ret)
			break;
		ret = table(&m, p, r.rows, r.n);
		refs_mkfs_v1x_rows_free(&r);
	}
	if (!ret)
		ret = objects(&m);
	if (!ret)
		ret = allocators(&m);
	if (!ret)
		ret = streams(&m);
	if (!ret)
		ret = checkpoints(&m);
	if (!ret)
		ret = superblocks(&m, guid);
	return ret;
}

void refs_mkfs_v1x_image_free(struct refs_mkfs_v1x_image *img)
{
	u32 i;

	for (i = 0; i < img->n; i++)
		free(img->b[i].data);
	free(img->b);
	for (i = 0; i < 2; i++)
		free(img->ck[i]);
	for (i = 0; i < 3; i++)
		free(img->sb[i]);
	memset(img, 0, sizeof(*img));
}

/* The blocks in the order of spec 040: the boot sector is the last write */
static int write_all(struct refs_dev *dev, const struct refs_mkfs_v1x_layout *l,
		     const struct refs_mkfs_v1x_image *img, u64 bytes)
{
	u32 i;
	int ret;

	/* blocks 1 to 0x1D too (F-WR-088) */
	ret = refs_mkfs_wipe(dev, l->sector, bytes, REFS_V1X_SUPB_BLOCK * BLOCK);
	for (i = 0; i < img->n && !ret; i++)
		ret = refs_dev_write(dev, img->b[i].block * BLOCK,
				     img->b[i].data, BLOCK);
	if (!ret)
		ret = refs_dev_flush(dev);
	for (i = 0; i < 2 && !ret; i++)
		ret = refs_dev_write(dev, l->ck[i] * BLOCK, img->ck[i], BLOCK);
	if (!ret)
		ret = refs_dev_flush(dev);
	for (i = 0; i < 3 && !ret; i++)
		ret = refs_dev_write(dev, l->sb[i] * BLOCK, img->sb[i], BLOCK);
	if (!ret)
		ret = refs_dev_flush(dev);
	if (!ret)
		ret = refs_dev_write(dev, l->backup_sector * l->sector, img->vbr,
				     l->sector);
	if (!ret)
		ret = refs_dev_write(dev, 0, img->vbr, l->sector);
	if (!ret)
		ret = refs_dev_flush(dev);
	return ret;
}

/**
 * refs_mkfs_v1x_build_dev() - write a 1.1 or 1.2 volume to an open device
 * @o: the options
 * @t: the target that passed the checks
 * @l: the layout
 * @dev: the writable device
 * @err: receives the reason of a failure
 * @errlen: its size
 *
 * Return: 0 or REFS_MKFS_EXIT_IO; the text says whether the target changed.
 */
int refs_mkfs_v1x_build_dev(const struct refs_mkfs_opts *o,
			    const struct refs_mkfs_target *t,
			    const struct refs_mkfs_v1x_layout *l,
			    struct refs_dev *dev, char *err, size_t errlen)
{
	struct refs_mkfs_v1x_rin in = {
		.vkey = l->vkey, .nblocks = l->nblocks, .label = o->label,
		.label_len = o->label_len, .integrity = o->integrity,
		.upcase_at = l->upcase, .stream_at = l->stream,
	};
	struct refs_mkfs_v1x_image img = {};
	struct refs_mkfs_ids ids = {};
	struct refs_mkfs_rng rng;
	u16 *map = calloc(0x10000, sizeof(u16));
	int ret;

	refs_mkfs_rng_init(&rng, o);
	ret = map ? refs_mkfs_ids_draw(&rng, &ids) : -ENOMEM;
	if (!ret) {
		refs_mkfs_v1x_upcase(map);
		in.upcase = map;
		in.filetime = refs_mkfs_filetime(o);
		in.filetime_90 = in.filetime;
		ret = refs_mkfs_v1x_image(l, &in, ids.f.serial, ids.f.sb_guid,
					  &img);
	}
	if (ret) {
		snprintf(err, errlen, "building the volume: %s; nothing was written",
			 strerror(-ret));
	} else {
		ret = write_all(dev, l, &img, t->bytes);
		if (ret)
			snprintf(err, errlen,
				 "writing the volume: %s; the target was changed and holds no valid volume",
				 strerror(-ret));
	}
	refs_mkfs_v1x_image_free(&img);
	free(map);
	return ret ? REFS_MKFS_EXIT_IO : 0;
}
