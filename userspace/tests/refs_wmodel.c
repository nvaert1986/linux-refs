// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wmodel.c - the model harness of the B+ tree writer (spec 032 part
 * F, T040 to T042): the page store, the model and the checks. See
 * refs_wmodel.h. Test code only; the keys and values are invented.
 */
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_upcase.h"
#include "refs_user.h"
#include "refs_util.h"
#include "refs_wbulk.h"
#include "refs_wpage.h"
#include "tests/refs_wchk.h"
#include "tests/refs_wmodel.h"

#define WM_TID		0x22
#define WM_SCHEMA_OBJ	0x140
#define WM_SCHEMA_NAME	0x130
/* A stream table (separators are VCNs, F-BTREE-063) */
#define WM_SCHEMA_STREAM	0x1A0
/* A table whose rows start their value with the key (F-BTREE-066) */
#define WM_SCHEMA_KEYED	0xE080
#define WM_SCHEMA_RANGE	0xE010
#define WM_KEY_MAX	(4 + 2 * WM_NAME_MAX)

/* --- the page store ------------------------------------------------------- */

static bool wm_slot(const struct wm *h, u64 lcn, u32 *slot)
{
	if (lcn < WM_FIRST || (lcn - WM_FIRST) % h->cpp ||
	    (lcn - WM_FIRST) / h->cpp >= h->nslots)
		return false;
	*slot = (lcn - WM_FIRST) / h->cpp;
	return true;
}

static int wm_take(struct wm *h, u32 *slot)
{
	h->ntake++;
	if ((h->fail_take && h->ntake == h->fail_take) ||
	    (!h->nfree && h->next >= h->nslots)) {
		/* refused on purpose, or the store is full */
		h->store_err = -ENOSPC;
		return -ENOSPC;
	}
	if (h->nfree)
		*slot = h->freel[--h->nfree];
	else
		*slot = h->next++;
	h->used[*slot] = 1;
	h->fresh[*slot] = 1;
	h->inuse++;
	return 0;
}

/* A place taken by a put that then failed: back at once, never written */
static void wm_untake(struct wm *h, u32 slot)
{
	h->used[slot] = 0;
	h->fresh[slot] = 0;
	h->inuse--;
	h->freel[h->nfree++] = slot;
}

static int wm_drop(struct wm *h, const struct refs_pageref *old)
{
	u32 slot;

	if (!wm_slot(h, old->lcn[0], &slot) || !h->used[slot])
		return -EINVAL;
	if (h->refused[slot])
		h->edited_refused = true;
	h->used[slot] = 0;
	h->inuse--;
	h->pend[h->npend++] = slot;
	return 0;
}

static int wm_load(void *ctx, const struct refs_tree *t,
		   const struct refs_pageref *ref, unsigned int flags,
		   struct refs_page **pg)
{
	struct wm *h = ctx;
	u32 slot;
	int ret;

	ret = refs_page_read(t->pc, t->cmap, ref, t->table_id, flags, pg);
	if (!ret && h->lax) {
		/* what the writer's node loader refuses counts as refused too */
		struct refs_wnode n;

		if (refs_wnode_load(&n, t->pc->v, *pg, h->wt.schema, t->cmp,
				    t->cmp_ctx))
			ret = 1;
		else
			refs_wnode_release(&n);
	}
	if (ret && wm_slot(h, ref->lcn[0], &slot))
		h->refused[slot] = 1;
	return ret < 0 ? ret : 0;
}

static int wm_put(void *ctx, const struct refs_wnode *n,
		  const struct refs_pageref *old, struct refs_pageref *out)
{
	struct wm *h = ctx;
	struct refs_wpage_args a;
	struct refs_wpage pg;
	u64 lcns[REFS_REF_LCNS] = {};
	u32 slot, j;
	int ret;

	ret = wm_take(h, &slot);
	if (ret)
		return ret;
	for (j = 0; j < h->cpp; j++)
		lcns[j] = WM_FIRST + (u64)slot * h->cpp + j;
	refs_wnode_args(n, &a);
	a.volsig = RB_VOLSIG;
	a.clock = ++h->clock;
	a.lcns = lcns;
	ret = refs_wpage_init(&pg, &a);
	if (!ret)
		ret = refs_wnode_emit(n, &pg);
	if (!ret)
		ret = refs_wpage_seal(&pg);
	if (!ret) {
		h->nwrite++;
		if (h->fail_write && h->nwrite == h->fail_write) {
			h->store_err = -EIO;
			ret = -EIO;
		}
	}
	if (!ret)
		ret = refs_dev_write(h->dev, lcns[0] * h->v.cluster_size,
				     pg.data, pg.size);
	if (!ret)
		*out = pg.ref;
	refs_wpage_free(&pg);
	if (ret) {
		wm_untake(h, slot);
		return ret;
	}
	return old ? wm_drop(h, old) : 0;
}

static int wm_free(void *ctx, const struct refs_pageref *old)
{
	return wm_drop(ctx, old);
}

static const struct refs_wtree_ops wm_ops = {
	.load = wm_load,
	.put = wm_put,
	.free = wm_free,
};

/**
 * wm_commit() - commit the store and the model
 * @h: the harness
 *
 * Places freed since the last commit become usable, the current tree
 * becomes the committed one and the model is saved with it.
 */
void wm_commit(struct wm *h)
{
	while (h->npend)
		h->freel[h->nfree++] = h->pend[--h->npend];
	memset(h->fresh, 0, h->nslots);
	h->croot = h->wt.root;
	if (h->emb && h->wt.emb) {
		memcpy(h->cemb, h->wt.emb, h->wt.emb_len);
		h->cemb_len = h->wt.emb_len;
	}
	memcpy(h->cm, h->m, h->nm * sizeof(*h->m));
	h->ncm = h->nm;
}

static int wm_handle(struct wm *h)
{
	int ret;

	refs_wtree_close(&h->wt);
	if (h->emb) {
		h->t.root = NULL;
		h->t.emb = h->cemb;
		h->t.emb_len = h->cemb_len;
	} else {
		h->t.root = &h->croot;
	}
	ret = refs_wtree_open(&h->wt, &h->t, &h->pol);
	if (ret)
		return ret;
	h->wt.ops = &wm_ops;
	h->wt.ops_ctx = h;
	h->wt.upcase = h->upcase;
	return 0;
}

/**
 * wm_abort() - go back to the committed tree
 * @h: the harness
 *
 * Every place taken since the commit is given back, every place freed
 * since then is in use again, the model is the committed one and a new
 * handle is opened on the committed root.
 *
 * Return: 0, or the error of refs_wtree_open().
 */
int wm_abort(struct wm *h)
{
	u32 i;

	while (h->npend) {
		u32 s = h->pend[--h->npend];

		if (h->fresh[s]) {
			h->freel[h->nfree++] = s;
		} else {
			h->used[s] = 1;
			h->inuse++;
		}
	}
	for (i = 0; i < h->nslots; i++) {
		if (h->fresh[i] && h->used[i]) {
			h->used[i] = 0;
			h->inuse--;
			h->freel[h->nfree++] = i;
		}
		h->fresh[i] = 0;
	}
	memcpy(h->m, h->cm, h->ncm * sizeof(*h->m));
	h->nm = h->ncm;
	h->fail_take = 0;
	h->fail_write = 0;
	return wm_handle(h);
}

/* --- keys, values and the model ------------------------------------------- */

/**
 * wm_key() - the key of a row number
 * @h: the harness
 * @id: the number, below 10^8
 * @k: room for WM_KEY_MAX bytes
 *
 * Object keys, or directory names of @h->namelen units: short names hold
 * the number first, long names last (long separators). Keys sort as their
 * numbers in both.
 *
 * Return: the key length.
 */
u16 wm_key(const struct wm *h, u64 id, u8 *k)
{
	u32 i, nl = h->namelen;
	u64 x = id;

	if (h->kind == WM_KIND_STREAM) {
		/* the start VCN, then 0: only the VCN is compared */
		refs_put_le64(k, id);
		refs_put_le64(k + 8, 0);
		return 16;
	}
	if (h->kind == WM_KIND_RANGE) {
		refs_put_le64(k, 8 * id);
		refs_put_le64(k + 8, h->long_id && id == h->long_id ? 24 : 8);
		return 16;
	}
	if (!h->names) {
		rb_obj_key(k, id);
		return 16;
	}
	refs_put_le16(k, 0x30);
	refs_put_le16(k + 2, 1);
	for (i = 0; i < nl; i++) {
		bool dig = nl <= 16 ? i < 8 : i >= nl - 8;
		u16 u = 'q';

		if (dig) {
			u = '0' + x / 10000000UL % 10;
			x = (x % 10000000UL) * 10;
		}
		refs_put_le16(k + 4 + 2 * i, u);
	}
	return 4 + 2 * nl;
}

/* Keyed rows (F-BTREE-066) start their value with the 16-byte key */
static u32 wm_vbase(const struct wm *h)
{
	return h->kind == WM_KIND_KEYED || h->kind == WM_KIND_RANGE ? 16 : 0;
}

/* Length of the head of a value: the key if keyed, number and generation */
static u32 wm_vhead(const struct wm *h)
{
	return wm_vbase(h) + 9;
}

/**
 * wm_val() - the value of a row
 * @h: the harness
 * @id: its number
 * @gen: its generation
 * @plen: its length, at least the head (9 bytes, 25 for keyed rows)
 * @buf: room for @plen bytes
 *
 * The key of a keyed row, the number and the generation, then one fill byte
 * that depends on both (so that wm_same() checks the tail with one
 * memcmp()).
 *
 * Return: @plen.
 */
u32 wm_val(const struct wm *h, u64 id, u8 gen, u32 plen, u8 *buf)
{
	u32 b = wm_vbase(h);

	if (b)
		wm_key(h, id, buf);
	refs_put_le64(buf + b, id);
	buf[b + 8] = gen;
	memset(buf + b + 9, (u8)(id * 7 + gen * 13 + 1), plen - b - 9);
	return plen;
}

/**
 * wm_plen_max() - the longest value the model test uses
 * @h: the harness
 *
 * A fifth of a page less the longest key: every row fits a page alone.
 *
 * Return: the length.
 */
u32 wm_plen_max(const struct wm *h)
{
	return h->v.page_size / 5 - WM_KEY_MAX;
}

/* A value length the model can hold: the head up to the buffer */
static u32 wm_plen(const struct wm *h, u32 plen)
{
	if (plen < wm_vhead(h))
		return wm_vhead(h);
	return plen > h->v.page_size ? h->v.page_size : plen;
}

/**
 * wm_find() - the place of a number in the model
 * @h: the harness
 * @id: the number
 * @found: set when the model holds it
 *
 * Return: its index, or the index it would get.
 */
u32 wm_find(const struct wm *h, u64 id, bool *found)
{
	u32 lo = 0, hi = h->nm;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (h->m[mid].id < id)
			lo = mid + 1;
		else
			hi = mid;
	}
	*found = lo < h->nm && h->m[lo].id == id;
	return lo;
}

/* The return the model expects, or the store's own failure */
static void wm_note(struct wm *h, int ret, int want, bool was_failed)
{
	h->nops++;
	/* a store error the writer swallowed: the handle must have failed */
	if (h->store_err && !h->wt.failed) {
		h->bad_ret++;
		h->last_bad = ret;
		return;
	}
	if (ret == want || h->lax)
		return;
	/*
	 * a 3.14 embedded root grows in place only (spec 032 T035): an edit
	 * past its room is refused, nothing changed, the handle usable
	 */
	if (h->emb && h->v.minor == 14 && ret == -EOPNOTSUPP &&
	    !h->wt.failed && !h->store_err)
		return;
	/* a handle that had failed refuses every edit */
	if (was_failed && ret == -EIO)
		return;
	/* the store failed this edit: the handle fails with the store's error */
	if (h->store_err && ret == h->store_err && h->wt.failed)
		return;
	h->bad_ret++;
	h->last_bad = ret;
}

/**
 * wm_insert() - insert a row into the tree and the model
 * @h: the harness
 * @id: its number
 * @gen: its generation
 * @plen: its value length (the head at least: shorter ones are raised)
 *
 * Return: the writer's return.
 */
int wm_insert(struct wm *h, u64 id, u8 gen, u32 plen)
{
	u8 k[WM_KEY_MAX];
	u16 kl = wm_key(h, id, k);
	u32 vl, pos;
	bool found, was;
	int ret;

	plen = wm_plen(h, plen);
	vl = wm_val(h, id, gen, plen, h->vbuf);
	pos = wm_find(h, id, &found);
	was = h->wt.failed;
	h->store_err = 0;
	ret = refs_wtree_insert(&h->wt, k, kl, h->vbuf, vl, 0);
	wm_note(h, ret, found ? -EEXIST : 0, was);
	if (!ret && !found) {
		if (h->nm == h->capm) {
			h->bad_ret++;
			return -ENOSPC;
		}
		memmove(&h->m[pos + 1], &h->m[pos], (h->nm - pos) * sizeof(*h->m));
		h->nm++;
		h->m[pos] = (struct wm_row){ id, plen, gen };
	}
	return ret;
}

/**
 * wm_update() - replace the value of a row in the tree and the model
 * @h: the harness
 * @id: its number
 * @gen: the new generation
 * @plen: the new value length
 *
 * Return: the writer's return.
 */
int wm_update(struct wm *h, u64 id, u8 gen, u32 plen)
{
	u8 k[WM_KEY_MAX];
	u16 kl = wm_key(h, id, k);
	u32 vl, pos;
	bool found, was;
	int ret;

	plen = wm_plen(h, plen);
	vl = wm_val(h, id, gen, plen, h->vbuf);
	pos = wm_find(h, id, &found);
	was = h->wt.failed;
	h->store_err = 0;
	ret = refs_wtree_update(&h->wt, k, kl, h->vbuf, vl, 0);
	wm_note(h, ret, found ? 0 : -ENOENT, was);
	if (!ret && found)
		h->m[pos] = (struct wm_row){ id, plen, gen };
	return ret;
}

/**
 * wm_delete() - delete a row from the tree and the model
 * @h: the harness
 * @id: its number
 *
 * Return: the writer's return.
 */
int wm_delete(struct wm *h, u64 id)
{
	u8 k[WM_KEY_MAX];
	u16 kl = wm_key(h, id, k);
	u32 pos;
	bool found, was;
	int ret;

	pos = wm_find(h, id, &found);
	was = h->wt.failed;
	h->store_err = 0;
	ret = refs_wtree_delete(&h->wt, k, kl);
	wm_note(h, ret, found ? 0 : -ENOENT, was);
	if (!ret && found) {
		memmove(&h->m[pos], &h->m[pos + 1],
			(h->nm - pos - 1) * sizeof(*h->m));
		h->nm--;
	}
	return ret;
}

/* --- opening -------------------------------------------------------------- */

/* The work of wm_open() */
static int wm_open_body(struct wm *h, const struct refs_bparams *bp,
			struct refs_dev *dev, enum wm_kind kind, u32 namelen,
			u32 capm, bool cache, u16 root16)
{
	bool names = kind == WM_KIND_NAME;
	u8 sec[REFS_VBR_SECTOR_SIZE];
	const struct refs_wpolicy *pol;
	struct refs_wnode n;
	u32 i;
	int ret;

	memset(h, 0, sizeof(*h));
	if (names && (namelen < 8 || namelen > WM_NAME_MAX))
		return -EINVAL;
	if ((unsigned int)kind > WM_KIND_RANGE)
		return -EINVAL;
	rb_vbr(sec, bp);
	ret = refs_vbr_parse(sec, sizeof(sec), rb_bytes(bp), false, &h->v);
	if (ret)
		return ret;
	if (dev) {
		h->dev = dev;
	} else {
		u8 *zero = refs_zalloc(rb_bytes(bp));

		if (!zero)
			return -ENOMEM;
		ret = refs_memdev_create_rw(zero, rb_bytes(bp), &h->dev);
		refs_free(zero);
		if (ret)
			return ret;
		h->own_dev = true;
	}
	h->pc.dev = h->dev;
	h->pc.v = &h->v;
	h->pc.volsig = RB_VOLSIG;
	if (cache) {
		h->pc.cops = &refs_user_pcache_ops;
		h->pc.cache = h->pc.cops->create((u64)REFS_PCACHE_DEFAULT_MB << 20);
		if (!h->pc.cache)
			return -ENOMEM;
	}
	h->pcs = h->pc;
	h->pcs.seen_ctx = h;
	h->cpp = h->v.clusters_per_page;
	h->nslots = (bp->clusters - WM_FIRST) / h->cpp;
	h->used = refs_zalloc(h->nslots);
	h->fresh = refs_zalloc(h->nslots);
	h->refused = refs_zalloc(h->nslots);
	h->seen = refs_zalloc(h->nslots);
	h->freel = refs_zalloc(h->nslots * sizeof(u32));
	h->pend = refs_zalloc(h->nslots * sizeof(u32));
	h->vbuf = refs_zalloc(h->v.page_size);
	h->capm = capm;
	h->m = refs_zalloc((capm + 1) * sizeof(*h->m));
	h->cm = refs_zalloc((capm + 1) * sizeof(*h->cm));
	if (!h->used || !h->fresh || !h->refused || !h->seen || !h->freel ||
	    !h->pend || !h->vbuf || !h->m || !h->cm)
		return -ENOMEM;
	h->names = names;
	h->kind = kind;
	h->root16 = root16;
	h->namelen = namelen;
	if (names) {
		h->upcase = refs_alloc(REFS_UPCASE_ENTRIES * sizeof(*h->upcase));
		if (!h->upcase)
			return -ENOMEM;
		for (i = 0; i < REFS_UPCASE_ENTRIES; i++)
			h->upcase[i] = i;
		for (i = 'a'; i <= 'z'; i++)
			h->upcase[i] = i - 0x20;
		h->cmp = refs_ns_key_cmp;
		h->cmp_ctx = h->upcase;
		h->schema = WM_SCHEMA_NAME;
	} else if (kind == WM_KIND_STREAM) {
		h->cmp = refs_cmp_extent_key;
		h->schema = WM_SCHEMA_STREAM;
	} else if (kind == WM_KIND_KEYED) {
		h->cmp = refs_cmp_obj_key;
		h->schema = WM_SCHEMA_KEYED;
	} else if (kind == WM_KIND_RANGE) {
		h->cmp = refs_cmp_u64_pair;
		h->schema = WM_SCHEMA_RANGE;
	} else {
		h->cmp = refs_cmp_obj_key;
		h->schema = WM_SCHEMA_OBJ;
	}
	ret = refs_wbulk_tsa_len(h->schema, &h->tsa_len);
	if (ret)
		return ret;
	ret = refs_wpolicy_get(bp->minor, &pol);
	if (ret)
		return ret;
	h->pol = *pol;
	h->t.pc = &h->pc;
	h->t.table_id = WM_TID;
	h->t.cmp = h->cmp;
	h->t.cmp_ctx = h->cmp_ctx;
	/* the empty table: a root leaf */
	ret = refs_wnode_init(&n, &h->v, WM_TID, h->schema, 0, true, NULL,
			      h->tsa_len, h->cmp, h->cmp_ctx);
	if (ret)
		return ret;
	n.root16 = root16;
	ret = wm_put(h, &n, NULL, &h->croot);
	refs_wnode_release(&n);
	if (ret)
		return ret;
	ret = wm_handle(h);
	if (!ret)
		wm_commit(h);
	return ret;
}

/**
 * wm_open() - an empty tree on a store
 * @h: the harness; overwritten
 * @bp: the volume (version, cluster size, clusters)
 * @dev: a writable device of rb_bytes(@bp) bytes to use, or NULL for a new
 *	one; its old contents do not matter (every page is written before it
 *	is read)
 * @names: directory name keys (schema 0x130), else object keys (0x140)
 * @namelen: length of the names, 8 to WM_NAME_MAX units
 * @capm: most rows the model holds
 * @cache: read through the userspace verified-page cache; every page is
 *	still checked whole at its first read and parsed at every read (the
 *	checks read every page after every edit). Not for pages that are
 *	changed in place after they were read.
 *
 * On an error everything allocated is released again and @h is zeroed.
 *
 * On an error everything allocated is released again and @h is zeroed.
 *
 * Return: 0, or a negative error.
 */
int wm_open(struct wm *h, const struct refs_bparams *bp, struct refs_dev *dev,
	    bool names, u32 namelen, u32 capm, bool cache)
{
	return wm_open_kind(h, bp, dev, names ? WM_KIND_NAME : WM_KIND_OBJ,
			    namelen, capm, cache, 0);
}

/**
 * wm_open_kind() - an empty tree of a given kind of table on a store
 * @h: the harness; overwritten
 * @bp: the volume (version, cluster size, clusters)
 * @dev: a writable device, or NULL for a new one, as for wm_open()
 * @kind: the table: object keys (0x140), directory names (0x130), a stream
 *	table with VCN keys (0x1A0, separators as F-BTREE-063 says) or a table
 *	whose rows start their value with the key (0xE080, F-BTREE-066)
 * @namelen: length of the names (WM_KIND_NAME only)
 * @capm: most rows the model holds
 * @cache: read through the verified-page cache, as for wm_open()
 * @root16: index root +0x16 of the root of the empty table (F-BTREE-065),
 *	which the writer must keep as loaded through every edit
 *
 * On an error everything allocated is released again and @h is zeroed.
 *
 * Return: 0, or a negative error.
 */
int wm_open_kind(struct wm *h, const struct refs_bparams *bp,
		 struct refs_dev *dev, enum wm_kind kind, u32 namelen, u32 capm,
		 bool cache, u16 root16)
{
	int ret = wm_open_body(h, bp, dev, kind, namelen, capm, cache, root16);

	/* a failed open leaves nothing allocated and @h zeroed */
	if (ret)
		wm_close(h);
	return ret;
}

/**
 * wm_open_emb() - an empty stream table whose root is embedded in a row
 * @h: the harness; overwritten
 * @bp: the volume (version, cluster size, clusters)
 * @dev: a writable device, or NULL for a new one, as for wm_open()
 * @capm: most rows the model holds
 *
 * The table of a new file's data (schema 0x1A0 on 3.4 and 3.7, 0x200 on
 * 3.14) as refs_wbulk_embedded() builds it with no rows (F-WR-095); its
 * edits grow it into pages below (spec 032 T035, F-WR-054). No page cache.
 *
 * Return: 0, or a negative error (@h is then zeroed).
 */
int wm_open_emb(struct wm *h, const struct refs_bparams *bp,
		struct refs_dev *dev, u32 capm)
{
	struct refs_wbulk a = {};
	u8 *val;
	int ret;

	ret = wm_open_body(h, bp, dev, WM_KIND_STREAM, 0, capm, false, 0);
	if (ret)
		goto fail;
	val = refs_zalloc(REFS_WBULK_EMB_MAX);
	if (!val) {
		ret = -ENOMEM;
		goto fail;
	}
	h->cemb = val;
	if (bp->minor == 14)
		h->schema = 0x200;
	a.v = &h->v;
	a.table_id = WM_TID;
	a.schema = h->schema;
	ret = refs_wbulk_embedded(&a, NULL, 0, h->cemb, REFS_WBULK_EMB_MAX,
				  &h->cemb_len);
	if (ret)
		goto fail;
	/* the empty root page of wm_open_body() is not part of this tree */
	ret = wm_free(h, &h->croot);
	if (ret)
		goto fail;
	h->emb = true;
	h->t.compact = true;
	ret = wm_handle(h);
	if (ret)
		goto fail;
	wm_commit(h);
	return 0;
fail:
	wm_close(h);
	return ret;
}

/**
 * wm_close() - release the harness
 * @h: the harness
 */
void wm_close(struct wm *h)
{
	if (h->pc.cache)
		h->pc.cops->destroy(h->pc.cache);
	refs_wtree_close(&h->wt);
	refs_free(h->cemb);
	if (h->own_dev && h->dev)
		refs_dev_put(h->dev);
	refs_free(h->used);
	refs_free(h->fresh);
	refs_free(h->refused);
	refs_free(h->seen);
	refs_free(h->freel);
	refs_free(h->pend);
	refs_free(h->vbuf);
	refs_free(h->m);
	refs_free(h->cm);
	refs_free(h->upcase);
	memset(h, 0, sizeof(*h));
}

/**
 * wm_bulk() - replace the empty tree by a bulk build
 * @h: the harness, just opened
 * @ids: the numbers, rising
 * @n: their count, at most @h->capm
 * @plen: value length of every row
 * @fill_pct: fill share of the build (0 for the default)
 *
 * The rows are built by refs_wtree_bulk() on the store, the empty root is
 * freed, the handle is opened on the new root and the whole is committed.
 *
 * Return: 0, or a negative error.
 */
int wm_bulk(struct wm *h, const u64 *ids, u32 n, u32 plen, u8 fill_pct)
{
	struct refs_wbulk a = {
		.v = &h->v, .ops = &wm_ops, .ops_ctx = h, .table_id = WM_TID,
		.schema = h->schema, .cmp = h->cmp, .cmp_ctx = h->cmp_ctx,
		.upcase = h->upcase, .fill_pct = fill_pct,
		.root16 = h->root16,
	};
	struct refs_row *rows;
	struct refs_pageref root, old = h->croot;
	u8 *buf;
	u32 i, kl;
	int ret;

	if (h->nm || n > h->capm)
		return -EINVAL;
	plen = wm_plen(h, plen);
	rows = refs_zalloc((n ? n : 1) * sizeof(*rows));
	buf = refs_zalloc((size_t)(n ? n : 1) * (WM_KEY_MAX + plen));
	if (!rows || !buf) {
		refs_free(rows);
		refs_free(buf);
		return -ENOMEM;
	}
	for (i = 0; i < n; i++) {
		u8 *p = buf + (size_t)i * (WM_KEY_MAX + plen);

		kl = wm_key(h, ids[i], p);
		rows[i].key = p;
		rows[i].key_len = kl;
		rows[i].val = p + kl;
		rows[i].val_len = wm_val(h, ids[i], 0, plen, p + kl);
		h->m[i] = (struct wm_row){ ids[i], plen, 0 };
	}
	ret = refs_wtree_bulk(&a, rows, n, &root, NULL, NULL);
	refs_free(rows);
	refs_free(buf);
	if (!ret)
		ret = wm_drop(h, &old);
	if (ret)
		return ret;
	h->nm = n;
	h->croot = root;
	ret = wm_handle(h);
	if (!ret)
		wm_commit(h);
	return ret;
}

/* --- the checks ----------------------------------------------------------- */

static void wm_seen(void *ctx, const u64 *lcns, u32 nlcns,
		    const struct refs_page *pg)
{
	struct wm *h = ctx;
	u32 slot;

	h->walk_pages++;
	if (!wm_slot(h, lcns[0], &slot) || !h->used[slot]) {
		h->walk_bad++;
		return;
	}
	if (h->seen[slot])
		h->walk_dup++;
	h->seen[slot] = 1;
	if (!pg->level && !pg->nrows && !pg->root)
		h->empties++;
	if (pg->level + 1U > h->max_levels)
		h->max_levels = pg->level + 1U;
}

struct wm_itx {
	struct wm *h;
	const struct wm_row *m;
	u32 n;
	u32 i;
	u32 bad;
};

static bool wm_same(struct wm *h, const struct wm_row *r,
		    const struct refs_row *row)
{
	u8 k[WM_KEY_MAX];
	u16 kl = wm_key(h, r->id, k);
	u32 b = wm_vbase(h), hd = wm_vhead(h);
	const u8 *v = row->val + b;

	if (row->key_len != kl || memcmp(row->key, k, kl) ||
	    row->val_len != r->plen || r->plen < hd ||
	    (b && memcmp(row->val, k, kl)) || refs_le64(v) != r->id ||
	    v[8] != r->gen)
		return false;
	/* the tail: one fill byte throughout */
	return r->plen == hd ||
	       (v[9] == (u8)(r->id * 7 + r->gen * 13 + 1) &&
		!memcmp(v + 9, v + 10, r->plen - hd - 1));
}

static int wm_it_row(void *ctx, const struct refs_row *row)
{
	struct wm_itx *c = ctx;

	if (c->i >= c->n || !wm_same(c->h, &c->m[c->i], row))
		c->bad++;
	c->i++;
	return 0;
}

struct wm_fnd {
	struct wm *h;
	const struct wm_row *r;
	bool ok;
};

static int wm_fnd_row(void *ctx, const struct refs_row *row)
{
	struct wm_fnd *f = ctx;

	f->ok = wm_same(f->h, f->r, row);
	return 0;
}

static int wm_fail(const char **why, const char *what)
{
	*why = what;
	return -1;
}

/* The separators of a range table: (last block of the page or above, 1) */
struct wm_sep {
	u64 end;	/* the block after the last row */
	u64 sep;
	bool have;
	bool bad;
};

static int wm_sep_end(struct wm_sep *s)
{
	if (s->have && s->end && s->end - 1 > s->sep)
		s->bad = true;
	s->have = false;
	return 0;
}

static int wm_sep_row(void *ctx, const struct refs_row *row)
{
	struct wm_sep *s = ctx;

	wm_sep_end(s);
	if (row->key_len != 16 || refs_le64(row->key + 8) != 1)
		s->bad = true;
	s->sep = refs_le64(row->key);
	s->have = true;
	return 0;
}

static int wm_range_row(void *ctx, const struct refs_row *row)
{
	struct wm_sep *s = ctx;

	if (s->have && refs_le64(row->key) > s->sep)
		wm_sep_end(s);
	s->end = refs_le64(row->key) + refs_le64(row->key + 8);
	return 0;
}

/* The rows of @root against @m, the F-BTREE-062 checks, the recount */
static int wm_tree(struct wm *h, const struct refs_pageref *root,
		   const struct wm_row *m, u32 n, bool walk, u32 *pages,
		   const char **why)
{
	struct refs_tree t = h->t;
	struct refs_tree_info info = {};
	struct wm_itx c = { h, m, n, 0, 0 };
	const char *cwhy = NULL;
	u64 rpages, rrows;

	t.root = root;
	if (h->emb) {
		/* @root unused: the current value, or the committed one */
		t.root = NULL;
		t.emb = root == &h->croot || !h->wt.emb ? h->cemb : h->wt.emb;
		t.emb_len = root == &h->croot || !h->wt.emb ? h->cemb_len :
			    h->wt.emb_len;
	}
	if (walk) {
		memset(h->seen, 0, h->nslots);
		h->walk_pages = 0;
		h->walk_dup = 0;
		h->walk_bad = 0;
		h->empties = 0;
		h->pcs.seen = wm_seen;
		t.pc = &h->pcs;
	}
	if (refs_tree_iter(&t, wm_it_row, &c, &info))
		return wm_fail(why, "the reader refuses the tree");
	t.pc = &h->pc;
	if (c.i != n || c.bad || info.rows != n)
		return wm_fail(why, "rows differ from the model");
	*pages = 0;
	if (refs_wchk_tree(&t, WCHK_WRITER, pages, &cwhy)) {
		*why = cwhy ? cwhy : "F-BTREE-062 check";
		return -1;
	}
	/* the reader counts an embedded root as a page, as the checker does */
	if (info.pages != *pages)
		return wm_fail(why, "checker and reader count other pages");
	if (h->kind == WM_KIND_RANGE && !h->old_seps) {
		struct wm_sep s = {};

		t.sep = wm_sep_row;
		t.sep_ctx = &s;
		if (refs_tree_iter(&t, wm_range_row, &s, NULL) || s.bad)
			return wm_fail(why, "separator of a range table");
		t.sep = NULL;
	}
	if (refs_wtree_recount(&t, &rpages, &rrows))
		return wm_fail(why, "recount fails");
	if (rrows != n || rpages + 1 != *pages)
		return wm_fail(why, "recount differs");
	return 0;
}

/* Index root +0x16 of a root page, or 0xFFFFFFFF when it cannot be read */
static u32 wm_root16_of(struct wm *h, const struct refs_pageref *root)
{
	struct refs_page *pg;
	u32 v;

	if (refs_page_read(&h->pc, NULL, root, WM_TID, REFS_PAGE_ROOT, &pg))
		return 0xFFFFFFFF;
	v = refs_le16(pg->data + REFS_HDR_SIZE + 0x16);
	refs_page_put(pg);
	return v;
}

/**
 * wm_old_seps() - the separators as the writer up to 2.0.0-beta6 made them
 * @h: the harness, a range table of two levels
 * @ids: gets a row of the page left of each separator
 * @max: room in @ids
 * @n: how many
 *
 * Every separator (last block, 1) of the root becomes a copy of the last
 * row's key. The checks of the separators stop until the caller clears
 * @h->old_seps.
 *
 * Return: 0, or an error.
 */
int wm_old_seps(struct wm *h, u64 *ids, u32 max, u32 *n)
{
	struct refs_pageref ref;
	struct refs_page *pg;
	struct refs_wnode r;
	u8 key[16], val[REFS_REF_ROW_SIZE];
	u32 i;
	int ret;

	*n = 0;
	ret = refs_page_read(&h->pc, NULL, &h->wt.root, WM_TID, REFS_PAGE_ROOT,
			     &pg);
	if (ret)
		return ret;
	ret = refs_wnode_load(&r, &h->v, pg, h->schema, h->cmp, h->cmp_ctx);
	refs_page_put(pg);
	if (ret)
		return ret;
	if (r.level != 1)
		ret = -EINVAL;
	for (i = 0; !ret && i + 1 < r.nrows; i++) {
		u32 vlen = r.rows[i].val_len;
		u64 id = refs_le64(r.rows[i].key) / 8;
		bool found;
		u32 pos = wm_find(h, id, &found);

		if (vlen > sizeof(val) || *n >= max || (!found && !pos)) {
			ret = -EINVAL;
			break;
		}
		/* the page's last row: a separator can lie above it */
		id = h->m[found ? pos : pos - 1].id;
		memcpy(val, r.rows[i].val, vlen);
		wm_key(h, id, key);
		refs_wnode_remove_at(&r, i);
		ret = refs_wnode_add(&r, key, 16, val, vlen, 0);
		ids[(*n)++] = id;
	}
	if (!ret)
		ret = wm_put(h, &r, &h->wt.root, &ref);
	if (!ret) {
		h->wt.root = ref;
		h->old_seps = true;
	}
	refs_wnode_release(&r);
	return ret;
}

/**
 * wm_check() - every check of the current tree
 * @h: the harness
 * @why: set to what failed
 *
 * The writer returned what the model expects; iteration gives the model's
 * rows; every page passes the F-BTREE-062 checks; the handle's counters
 * and the root's equal a recount; no page leaked (the places in use are
 * exactly the pages the tree reaches, each once, none of them freed); no
 * empty leaf below the root, except the one the policy keeps in an
 * emptied table; lookups and floors of a sample agree with the model.
 *
 * Return: 0, or -1 with @why set.
 */
int wm_check(struct wm *h, const char **why)
{
	struct refs_tree t = h->t;
	u32 pages, i, step;
	u8 k[WM_KEY_MAX];
	u16 kl;
	bool present;

	if (h->bad_ret)
		return wm_fail(why, "unexpected return of an edit");
	if (h->edited_refused)
		return wm_fail(why, "a refused page was edited");
	if (h->wt.failed)
		return wm_fail(why, "the handle failed");
	if (wm_tree(h, &h->wt.root, h->m, h->nm, true, &pages, why))
		return -1;
	if (h->walk_pages > h->max_pages)
		h->max_pages = h->walk_pages;
	if (h->walk_bad || h->walk_dup)
		return wm_fail(why, "a page reached twice or not in use");
	/* an embedded root is part of a row, not a place of the store */
	if (h->walk_pages + h->emb != pages || h->inuse + h->emb != pages)
		return wm_fail(why, "leaked page: places in use differ from the tree");
	for (i = 0; i < h->npend; i++)
		if (h->seen[h->pend[i]])
			return wm_fail(why, "a freed page is still in the tree");
	if (refs_wtree_check(&h->wt))
		return wm_fail(why, "counters differ from a recount");
	if (!h->emb && wm_root16_of(h, &h->wt.root) != h->root16)
		return wm_fail(why, "index root +0x16 of the root changed");
	if (h->wt.tree_rows != h->nm || h->wt.pages_below + 1 != pages)
		return wm_fail(why, "handle counters differ from the model");
	if (h->nm || h->pol.empty != REFS_WPOL_EMPTY_KEEP_ROOT) {
		if (h->empties)
			return wm_fail(why, "empty leaf below the root");
	} else if (h->empties > 1) {
		return wm_fail(why, "more than one empty leaf");
	}
	t.root = &h->wt.root;
	if (h->emb) {
		t.root = NULL;
		t.emb = h->wt.emb ? h->wt.emb : h->cemb;
		t.emb_len = h->wt.emb ? h->wt.emb_len : h->cemb_len;
	}
	step = h->nm / 12 + 1;
	for (i = 0; i < h->nm; i += step) {
		struct wm_fnd f = { h, &h->m[i], false };

		kl = wm_key(h, h->m[i].id, k);
		if (refs_tree_lookup(&t, k, kl, wm_fnd_row, &f, NULL) || !f.ok)
			return wm_fail(why, "lookup differs from the model");
		/* an absent key: not found; the floor is the row below */
		wm_find(h, h->m[i].id + 1, &present);
		if (present)
			continue;
		kl = wm_key(h, h->m[i].id + 1, k);
		if (refs_tree_lookup(&t, k, kl, wm_fnd_row, &f, NULL) != -ENOENT)
			return wm_fail(why, "lookup finds an absent key");
		f.ok = false;
		if (refs_tree_floor(&t, k, kl, wm_fnd_row, &f, NULL) || !f.ok)
			return wm_fail(why, "floor differs from the model");
	}
	return 0;
}

/**
 * wm_check_refused() - no refused page in the current tree
 * @h: the harness
 * @why: set to what failed
 *
 * For the corrupted variant, after an edit that returned 0: walks the
 * current tree with the reader as far as it goes (a page the edit never
 * touched may be corrupt, so a refusal by the reader is not an error here)
 * and fails when the walk reaches a place the writer's page loader refused
 * during the edit: the edit must have failed instead of building on it.
 *
 * Return: 0, or -1 with @why set.
 */
int wm_check_refused(struct wm *h, const char **why)
{
	struct refs_tree t = h->t;
	struct refs_tree_info info = {};
	struct wm_itx c = { h, h->m, 0, 0, 0 };
	u32 s;

	memset(h->seen, 0, h->nslots);
	h->walk_pages = 0;
	h->walk_dup = 0;
	h->walk_bad = 0;
	h->empties = 0;
	h->pcs.seen = wm_seen;
	t.pc = &h->pcs;
	t.root = &h->wt.root;
	(void)refs_tree_iter(&t, wm_it_row, &c, &info);
	for (s = 0; s < h->nslots; s++)
		if (h->seen[s] && h->refused[s])
			return wm_fail(why, "the new tree holds a page the writer refused");
	return 0;
}

/**
 * wm_check_committed() - the committed tree is intact
 * @h: the harness
 * @why: set to what failed
 *
 * Return: 0 when the committed root gives the committed model and passes
 * the F-BTREE-062 checks and the recount, or -1 with @why set.
 */
int wm_check_committed(struct wm *h, const char **why)
{
	u32 pages;

	return wm_tree(h, &h->croot, h->cm, h->ncm, false, &pages, why);
}

/**
 * wm_check_failed() - what an edit that the store failed leaves
 * @h: the harness
 * @ret: the edit's return
 * @why: set to what failed
 *
 * The edit returned an error, the handle is failed and refuses the next
 * edit with -EIO, and the committed tree is the old one.
 *
 * Return: 0, or -1 with @why set.
 */
int wm_check_failed(struct wm *h, int ret, const char **why)
{
	u8 k[WM_KEY_MAX];
	u16 kl = wm_key(h, 1, k);

	if (!ret)
		return wm_fail(why, "the failed edit returned 0");
	if (!h->wt.failed)
		return wm_fail(why, "the handle did not fail");
	if (refs_wtree_insert(&h->wt, k, kl, k, 8, 0) != -EIO ||
	    refs_wtree_delete(&h->wt, k, kl) != -EIO)
		return wm_fail(why, "a failed handle accepts edits");
	return wm_check_committed(h, why);
}
