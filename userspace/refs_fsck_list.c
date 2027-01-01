// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_list.c - the list of all files and folders with everything a
 * repair may not change (spec 058 FR-020): made before a repair and again
 * after it on the overlay, and compared. Userspace only.
 *
 * An entry is one row of a folder's table. Its hash covers the whole row
 * (names, times, attributes, security, small data) except the two sizes
 * and the link count, which are kept apart since a repair may correct them;
 * for a file or folder record also every attribute and every extent, those
 * on pages of their own too.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_attr.h"
#include "refs_btree.h"
#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_record.h"
#include "refs_stream.h"
#include "refs_volume.h"
#include "refs_wobj.h"

#define KEY_OWN		0x10	/* F-NS-002 */
#define KEY_NAME	0x30	/* F-NS-003 */
#define KEY_REC40	0x40	/* F-NS-005 */
#define SUB_FILE	1

struct walk {
	struct refs_volume *vol;
	struct refs_fsck_list *l;
	struct refs_fsck_ent *e;	/* the entry being filled */
	const struct refs_recval *rv;
	u64 dir;
	int err;
};

static u64 mix(u64 h, const void *p, size_t len)
{
	u8 n[8];

	refs_put_le64(n, len);
	return refs_crc64_update(refs_crc64_update(h, n, sizeof(n)), p, len);
}

static u64 mix64(u64 h, u64 v)
{
	u8 n[8];

	refs_put_le64(n, v);
	return refs_crc64_update(h, n, sizeof(n));
}

static struct refs_fsck_ent *new_ent(struct walk *w)
{
	struct refs_fsck_list *l = w->l;

	if (l->n == l->cap) {
		u64 cap = l->cap ? 2 * l->cap : 256;
		struct refs_fsck_ent *e = realloc(l->e, cap * sizeof(*e));

		if (!e) {
			w->err = -ENOMEM;
			return NULL;
		}
		l->e = e;
		l->cap = cap;
	}
	l->e[l->n] = (struct refs_fsck_ent){ .dir = w->dir };
	return &l->e[l->n++];
}

static int one_attr(void *ctx, const struct refs_attr *a)
{
	struct walk *w = ctx;

	w->e->hash = mix64(w->e->hash, a->type);
	w->e->hash = mix(w->e->hash, a->key, a->key_len);
	w->e->hash = mix(w->e->hash, a->val, a->len);
	return 0;
}

static int one_extent(void *ctx, u32 layer, u64 vcn, u32 count, u64 vlcn,
		      u16 flags)
{
	struct walk *w = ctx;

	w->e->data = mix64(w->e->data, layer);
	w->e->data = mix64(w->e->data, vcn);
	w->e->data = mix64(w->e->data, count);
	w->e->data = mix64(w->e->data, vlcn);
	w->e->data = mix64(w->e->data, flags);
	return 0;
}

/* What went wrong is part of the entry: before and after must be alike */
static void failed(struct walk *w, int ret)
{
	if (!ret)
		return;
	if (ret == -ENOMEM)
		w->err = ret;
	if (!w->e->err)
		w->e->err = ret;
	w->l->bad++;
}

/* ReFS 1.x: piece by piece, the call for whole rows is for 3.x */
static int pieces(struct walk *w, struct refs_stream *s)
{
	struct refs_stream_info si;
	struct refs_extent x;
	u64 off;
	int ret;

	refs_stream_stat(s, &si);
	for (off = 0; off < si.size; off += x.len) {
		ret = refs_stream_extent(s, off, &x);
		if (ret)
			return ret;
		if (!x.len)
			return -EIO;
		w->e->data = mix64(w->e->data, off);
		w->e->data = mix64(w->e->data, x.len);
		w->e->data = mix64(w->e->data, x.lcn);
		w->e->data = mix64(w->e->data, x.mapped);
	}
	return 0;
}

static void stream(struct walk *w, enum refs_stream_kind kind, const u8 *name,
		   u16 len)
{
	struct refs_stream *s;
	int ret;

	ret = refs_stream_open_rec(w->vol, w->rv, kind, name, len, &s);
	if (ret == -ENODATA || ret == -EOPNOTSUPP) {
		w->e->data = mix64(w->e->data, ret);
		return;
	}
	if (!ret) {
		ret = w->vol->vbr.v1x ? pieces(w, s) :
		      refs_stream_extents(s, one_extent, w);
		refs_stream_close(s);
	}
	failed(w, ret);
}

static int one_named(void *ctx, const struct refs_stream_ent *se)
{
	struct walk *w = ctx;

	w->e->data = mix(w->e->data, se->name, 2 * (size_t)se->name_len);
	/* a snapshot is a layer of its stream's set and comes with that */
	if (!se->snapshot && !se->resident)
		stream(w, REFS_S_NAMED_EXT, se->name, se->name_len);
	return w->err;
}

/* The row without the fields a repair may correct */
static int hash_row(struct walk *w, const struct refs_row *row, bool file)
{
	bool v1x = w->vol->vbr.v1x;
	u32 size = REFS_REC_STDINFO_OFF +
		   (v1x ? REFS_V1X_SI_SIZE_OFF : REFS_SI_SIZE_OFF);
	u32 alloc = REFS_REC_STDINFO_OFF +
		    (v1x ? REFS_V1X_SI_ALLOC_OFF : REFS_SI_ALLOC_OFF);
	u32 links = REFS_REC_STDINFO_OFF +
		    (v1x ? REFS_V1X_SI_LINKS_OFF : REFS_SI_LINKS_OFF);
	u8 *val;

	w->e->name = mix(0, row->key, row->key_len);
	if (!file || row->val_len < REFS_REC_IHDR_OFF) {
		w->e->hash = mix(0, row->val, row->val_len);
		return 0;
	}
	val = malloc(row->val_len);
	if (!val)
		return -ENOMEM;
	memcpy(val, row->val, row->val_len);
	w->e->size = refs_le64(val + size);
	w->e->alloc = refs_le64(val + alloc);
	w->e->links = v1x ? refs_le16(val + links) : refs_le32(val + links);
	memset(val + size, 0, 8);
	memset(val + alloc, 0, 8);
	memset(val + links, 0, v1x ? 2 : 4);
	w->e->hash = mix(0, val, row->val_len);
	free(val);
	return 0;
}

static int one_row(void *ctx, const struct refs_row *row)
{
	struct walk *w = ctx;
	struct refs_recval rv = { .val = (u8 *)row->val, .len = row->val_len,
				  .holder = w->dir };
	bool file, own;
	u16 type;
	int ret;

	w->e = new_ent(w);
	if (!w->e)
		return w->err;
	type = row->key_len >= 4 ? refs_le16(row->key) : 0;
	own = type == KEY_OWN;
	file = type == KEY_REC40 ||
	       (type == KEY_NAME && refs_le16(row->key + 2) == SUB_FILE);
	w->err = hash_row(w, row, file);
	if (w->err || (!file && !own))
		return w->err;
	w->l->files += file;
	ret = refs_record_parse_ex(row->val, row->val_len,
				   file ? REFS_REC_FILE : REFS_REC_DIR,
				   w->vol->vbr.v1x, &rv.rec);
	if (ret) {
		failed(w, ret);
		return w->err;
	}
	w->rv = &rv;
	failed(w, refs_attr_iter(w->vol, &rv, one_attr, w));
	/*
	 * The format-time files of the system folder own no cluster and the
	 * small $R of the reparse index is not listed (F-WR-037): their
	 * attributes, above, are all there is
	 */
	if (w->dir == REFS_WFMT_SYSDIR && file && !rv.rec.size &&
	    !rv.rec.alloc_size)
		return w->err;
	if (file && !w->err)
		stream(w, REFS_S_DATA_EXT, NULL, 0);
	if (!w->err) {
		ret = refs_stream_list_rec(w->vol, &rv, one_named, w);
		failed(w, ret == -EOPNOTSUPP ? 0 : ret);
	}
	w->rv = NULL;
	return w->err;
}

/* A folder; one that cannot be read, or only in part, is an entry too */
static int one_object(void *ctx, const struct refs_object *o)
{
	struct walk *w = ctx;
	struct refs_tree t = {
		.pc = &w->vol->pc,
		.cmap = &w->vol->cmap,
		.root = &o->root,
		.table_id = o->id,
	};
	u32 schema = 0;
	int ret;

	/* the twins hold no files, also when they cannot be read (R4, R5) */
	if (o->id == 0x7 || o->id == 0x8 || o->id == 0x500 || o->id == 0x501)
		return 0;
	w->dir = o->id;
	ret = refs_obj_schema(w->vol, o, &schema);
	if (!ret && schema != REFS_SCHEMA_DIRECTORY)
		return 0;
	if (!ret) {
		w->l->dirs++;
		ret = refs_tree_iter(&t, one_row, w, NULL);
	}
	if (w->err || ret >= 0)
		return w->err;
	w->e = new_ent(w);
	if (w->e)
		failed(w, ret);
	return w->err;
}

/**
 * refs_fsck_list_make() - list every file and folder of a volume
 * @vol: the open volume
 * @l: gets the list; release with refs_fsck_list_free(), after an error too
 *
 * What cannot be read is in the list with its error (@l->bad counts it).
 *
 * Return: 0, -ENOMEM, or the error of reading the object table.
 */
int refs_fsck_list_make(struct refs_volume *vol, struct refs_fsck_list *l)
{
	struct walk w = { .vol = vol, .l = l };
	int ret;

	memset(l, 0, sizeof(*l));
	ret = refs_obj_iter(vol, one_object, &w);
	if (w.err)
		return w.err;
	return ret < 0 ? ret : 0;
}

/**
 * refs_fsck_list_free() - release a list
 * @l: the list; may be zeroed
 */
void refs_fsck_list_free(struct refs_fsck_list *l)
{
	free(l->e);
	memset(l, 0, sizeof(*l));
}

static const char *differs(const struct refs_fsck_ent *a,
			   const struct refs_fsck_ent *b, unsigned int allow)
{
	if (a->dir != b->dir || a->name != b->name)
		return "a name";
	if (a->err != b->err)
		return "whether it can be read";
	if (a->hash != b->hash)
		return "its record";
	if (a->data != b->data)
		return "its extents";
	if (!(allow & REFS_FSCK_MAY_SIZE) &&
	    (a->size != b->size || a->alloc != b->alloc))
		return "its size";
	if (!(allow & REFS_FSCK_MAY_LINKS) && a->links != b->links)
		return "its link count";
	return NULL;
}

/**
 * refs_fsck_list_same() - compare the lists from before and after a repair
 * @a: before
 * @b: after
 * @allow: REFS_FSCK_MAY_*: the fields the repair corrects
 * @why: gets the first difference
 * @len: room in @why
 *
 * Return: true when nothing else changed.
 */
bool refs_fsck_list_same(const struct refs_fsck_list *a,
			 const struct refs_fsck_list *b, unsigned int allow,
			 char *why, size_t len)
{
	u64 i;

	for (i = 0; i < a->n && i < b->n; i++) {
		const char *what = differs(&a->e[i], &b->e[i], allow);

		if (!what)
			continue;
		snprintf(why, len, "folder 0x%llx, entry %llu: %s changed",
			 (unsigned long long)a->e[i].dir,
			 (unsigned long long)i, what);
		return false;
	}
	if (a->n != b->n) {
		snprintf(why, len, "%llu entries before, %llu after",
			 (unsigned long long)a->n, (unsigned long long)b->n);
		return false;
	}
	return true;
}
