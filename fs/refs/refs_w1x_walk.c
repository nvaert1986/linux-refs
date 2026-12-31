// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_w1x_walk.c - is the last checkpoint of a ReFS 1.1 or 1.2 volume whole
 * (spec 057 FR-009, constitution I).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * A checkpoint of these versions names no log (F-V1X-009): after a power cut
 * the newest valid one is the volume (F-V1X-026, F-V1X-027, F-V1X-032). A
 * driver that flushes in the right order leaves it whole. The medium may not
 * have kept that order, and a slot that looks torn may be a newest checkpoint
 * that went bad later, whose predecessor's pages were written over since. So
 * before the first write to such a volume every metadata page the checkpoint
 * reaches is read against the checksum in its reference, and what is in use
 * must be marked so.
 *
 * Only for a volume that was not shut down cleanly: a clean one is not walked
 * at the mount (spec 057, Open 5). File data is not read: a plain file has no
 * checksums.
 */
#include "refs_attr.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_record.h"
#include "refs_shim.h"
#include "refs_util.h"
#include "refs_w1x_alloc.h"
#include "refs_w1x_own.h"
#include "refs_w1x_walk.h"
#include "refs_wnode.h"
#include "refs_wtx.h"
#include "refs_wver.h"

#define WALK_KEY_OWN	0x10	/* a folder's own record (F-NS-002) */
#define WALK_KEY_NAME	0x30	/* F-NS-003 */
#define WALK_SUB_FILE	1	/* with the file's record in the row */
#define WALK_NAME_OFF	4
#define WALK_VOLUME	0x500	/* F-V1X-013 */
#define WALK_ROW_UPCASE	0x530
#define WALK_SYSTEM	0x520
#define WALK_ATTR_DATA	0x80
#define WALK_ATTR_NAMED	0xB0
/* Roots 1 to 3 are the allocator tables: refs_w1x_alloc_load() reads them */
#define WALK_ALLOC_LAST	3

struct walk {
	struct refs_volume *vol;
	struct refs_w1x_alloc al;
	refs_page_seen_fn seen;		/* the volume's own observer */
	void *seen_ctx;
	u64 dir;			/* the folder walked */
	int err;
};

/* Every page lies in a cluster that is in use, and in no run of table 0x0C */
static void page_seen(void *ctx, const u64 *lcns, u32 nlcns,
		      const struct refs_page *pg)
{
	struct walk *w = ctx;
	u32 i;

	for (i = 0; i < nlcns && !w->err; i++)
		w->err = refs_w1x_data_check(&w->al, lcns[i] / REFS_W1X_CLUSTER,
					     1);
	if (w->seen)
		w->seen(w->seen_ctx, lcns, nlcns, pg);
}

static int no_row(void *ctx, const struct refs_row *row)
{
	return ((struct walk *)ctx)->err;
}

/* An extent row (F-V1X-016): whole, inside the volume and marked in use */
static int extent_row(void *ctx, const struct refs_row *row)
{
	struct walk *w = ctx;
	u64 block, n;

	if (w->err)
		return w->err;
	if (row->val_len < REFS_V1X_EXT_SIZE)
		return -REFS_EFSCORRUPTED;
	block = refs_le64(row->val + REFS_V1X_EXT_BLOCK);
	n = refs_le64(row->val + REFS_V1X_EXT_COUNT);
	if (!n || n > w->al.nblocks || block > w->al.nblocks - n)
		return -REFS_EFSCORRUPTED;
	n = (block + n - 1) / REFS_W1X_CLUSTER - block / REFS_W1X_CLUSTER + 1;
	return refs_w1x_data_check(&w->al, block / REFS_W1X_CLUSTER, n);
}

/* The value @val is a stream table; -ENOENT when it is none */
static int stream(struct walk *w, const u8 *val, u32 len)
{
	struct refs_tree t = { .pc = &w->vol->pc, .emb = val, .emb_len = len,
			       .table_id = w->dir };
	struct refs_iroot ir;

	if (refs_iroot_parse_ex(val, len, true, &ir) ||
	    ir.schema != REFS_SCHEMA_STREAM_120)
		return -ENOENT;
	return refs_tree_iter(&t, extent_row, w, NULL);
}

static int attr_row(void *ctx, const struct refs_attr *a)
{
	int ret;

	if (a->type != WALK_ATTR_DATA && a->type != WALK_ATTR_NAMED)
		return 0;
	ret = stream(ctx, a->val, a->len);
	if (ret != -ENOENT)
		return ret;
	/* a named stream can lie in the record, or refer to its table */
	return a->type == WALK_ATTR_NAMED ? 0 : -REFS_EFSCORRUPTED;
}

/* The upcase table is a stream in the volume table (F-V1X-042) */
static int volume_row(void *ctx, const struct refs_row *row)
{
	if (row->key_len != 8 || refs_le64(row->key) != WALK_ROW_UPCASE)
		return 0;
	return stream(ctx, row->val, row->val_len);
}

/* The clusters a table or file owns (F-V1X-051), with the pages of the list */
static int owned(struct walk *w, struct refs_w1x_own *o, u64 id, bool file)
{
	int ret = refs_w1x_own_open(o, &w->vol->pc, id, file);

	return ret ? ret : refs_w1x_own_check(o, &w->al);
}

/* A row of a folder: the record in it, with everything that hangs below */
static int folder_row(void *ctx, const struct refs_row *row)
{
	struct walk *w = ctx;
	struct refs_recval rv = { .val = (u8 *)row->val, .len = row->val_len,
				  .holder = w->dir };
	struct refs_w1x_own o = {};
	bool file;
	u16 type;
	int ret;

	if (w->err)
		return w->err;
	refs_cond_resched();
	if (row->key_len < WALK_NAME_OFF)
		return 0;
	type = refs_le16(row->key);
	file = type == WALK_KEY_NAME &&
	       refs_le16(row->key + 2) == WALK_SUB_FILE;
	if (!file && type != WALK_KEY_OWN)
		return 0;
	ret = refs_record_parse_ex(row->val, row->val_len,
				   file ? REFS_REC_FILE : REFS_REC_DIR, true,
				   &rv.rec);
	if (!ret && file) {
		ret = refs_wtx_own_read(&o, row->val, row->val_len,
					w->al.nblocks);
		if (!ret)
			ret = owned(w, &o, w->dir, true);
		refs_w1x_own_release(&o);
	}
	return ret ? ret : refs_attr_iter(w->vol, &rv, attr_row, w);
}

/* A table with its list of clusters; @fn gets the rows */
static int table(struct walk *w, const struct refs_pageref *root, u64 id,
		 refs_row_fn fn)
{
	struct refs_tree t = { .pc = &w->vol->pc, .root = root, .table_id = id };
	struct refs_page *pg = NULL;
	struct refs_wnode *n;
	int ret;

	ret = refs_tree_root(&t, &pg);
	if (ret)
		return ret;
	n = refs_zalloc(sizeof(*n));
	ret = n ? refs_wnode_load(n, &w->vol->vbr, pg, 0, NULL, NULL) : -ENOMEM;
	refs_page_put(pg);
	if (!ret) {
		ret = n->own ? owned(w, n->own, id, false) : -REFS_EFSCORRUPTED;
		refs_wnode_release(n);
	}
	refs_free(n);
	w->dir = id;
	if (!ret)
		ret = refs_tree_iter(&t, fn, w, NULL);
	return ret < 0 ? ret : w->err;
}

static int object(void *ctx, const struct refs_object *o)
{
	refs_row_fn fn = no_row;

	if (o->id == WALK_SYSTEM || o->id >= REFS_NS_ROOT)
		fn = folder_row;
	else if (o->id == WALK_VOLUME)
		fn = volume_row;
	return table(ctx, &o->root, o->id, fn);
}

/**
 * refs_w1x_intact() - is everything the last checkpoint reaches there
 * @vol: an open volume of 1.1 or 1.2, used by nobody else
 *
 * Reads the six global tables, the table of every object, the record of every
 * file and folder with its attributes and stream tables, and the lists of the
 * clusters each of them owns. Every page must match the checksum in its
 * reference; every page and every cluster an extent names must be marked in
 * use. Clusters that are marked and that nothing names are left by a cut and
 * are no fault (F-V1X-051).
 *
 * Return: 0 when it is; the first error otherwise, with a line in the log.
 */
int refs_w1x_intact(struct refs_volume *vol)
{
	struct walk *w;
	u32 i;
	int ret;

	if (!vol || !refs_wver_rf1x(refs_wver_key(&vol->vbr)))
		return -EINVAL;
	w = refs_zalloc(sizeof(*w));
	if (!w)
		return -ENOMEM;
	w->vol = vol;
	ret = refs_w1x_alloc_load(&w->al, vol);
	if (ret) {
		refs_free(w);
		return ret;
	}
	w->seen = vol->pc.seen;
	w->seen_ctx = vol->pc.seen_ctx;
	vol->pc.seen = page_seen;
	vol->pc.seen_ctx = w;
	for (i = 0; i < REFS_V1X_ROOT_COUNT && !ret; i++)
		if (!i || i > WALK_ALLOC_LAST)
			ret = table(w, &vol->ck.roots[i],
				    vol->ck.groots[i].table_id, no_row);
	if (!ret)
		ret = refs_obj_iter(vol, object, w);
	if (!ret)
		ret = w->err;
	vol->pc.seen = w->seen;
	vol->pc.seen_ctx = w->seen_ctx;
	refs_w1x_alloc_release(&w->al);
	refs_free(w);
	return ret;
}

static int journal_row(void *ctx, const struct refs_row *row)
{
	static const char name[] = "Change Journal";
	u32 i, n = sizeof(name) - 1;

	if (row->key_len != WALK_NAME_OFF + 2 * n ||
	    refs_le16(row->key) != WALK_KEY_NAME)
		return 0;
	for (i = 0; i < n; i++)
		if (refs_le16(row->key + WALK_NAME_OFF + 2 * i) != (u8)name[i])
			return 0;
	*(bool *)ctx = true;
	return REFS_ITER_STOP;
}

/**
 * refs_w1x_journal() - does a 1.x volume have an active change journal
 * @vol: the volume
 * @on: set: object 0x520 has the file "Change Journal" (F-USN-001,
 *	F-V1X-054)
 *
 * Return: 0 or the reader's error.
 */
int refs_w1x_journal(struct refs_volume *vol, bool *on)
{
	struct refs_tree t = { .pc = &vol->pc, .table_id = WALK_SYSTEM };
	struct refs_object o;
	int ret;

	*on = false;
	ret = refs_obj_lookup(vol, WALK_SYSTEM, &o);
	if (ret)
		return ret;
	t.root = &o.root;
	ret = refs_tree_iter(&t, journal_row, on, NULL);
	return ret < 0 ? ret : 0;
}
