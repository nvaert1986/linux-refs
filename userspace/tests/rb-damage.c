// SPDX-License-Identifier: GPL-2.0-only
/*
 * rb-damage - damage a ReFS volume in one known way, for the tests of
 * fsck.refs and its run on Windows (spec 058 T090). A test tool, never
 * installed. The image is changed in place: give it a copy.
 *
 * Usage: rb-damage KIND IMAGE
 *        rb-damage --list
 *
 * Every kind is damage a repair has one right answer for. Copies and whole
 * pages get one wrong byte, so their checksum fails; fields and rows are
 * changed through a commit of the write core, so everything around them is
 * right. Prints what was done. Exit status: 0 damaged; 1 this volume does not
 * have what the kind needs; 2 usage or an error.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_alloc.h"
#include "refs_btree.h"
#include "refs_ckpt.h"
#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_w1x_alloc.h"
#include "refs_wobj.h"
#include "refs_wtx.h"
#include "refs_wver.h"

#define CLEAR_ROOM	64	/* free clusters a row needs for a lost one */
#define ROOT_FREE	(0x50 + 0x28 + 0x10)	/* F-BTREE-014, F-WR-018 */

struct job {
	const char *kind;
	char what[256];
	struct refs_volume *vol;
	struct refs_ns *ns;
	/* the file whose record is changed */
	bool many;		/* of more than one name */
	u64 dir;
	u8 key[4 + 2 * 255];
	u16 klen;
	u64 size;
	u32 links;
};

static int flip(struct refs_dev *dev, u64 off)
{
	u8 b;
	int ret = refs_dev_read(dev, off, &b, 1);

	b ^= 0x01;
	return ret ? ret : refs_dev_write(dev, off, &b, 1);
}

/* ---- copies and pages: one byte ---- */

static u32 unit(const struct refs_volume *vol)
{
	return vol->vbr.v1x ? REFS_V1X_BLOCK_SIZE : vol->vbr.cluster_size;
}

static int page_of(struct job *j, struct refs_dev *dev, u64 id, int root)
{
	const struct refs_pageref *ref = NULL;
	struct refs_volume *vol = j->vol;
	struct refs_object o;
	u64 lcn, got;
	u32 ci;
	int ret = 0;

	if (vol->vbr.v1x)
		return -ENOENT;
	if (root >= 0) {
		ref = &vol->ck.roots[root];
		lcn = ref->lcn[0];
		if (!vol->ck.groots[root].real)
			ret = refs_vlcn_map(&vol->cmap, lcn, 1, &lcn, &got, &ci);
	} else {
		ret = refs_obj_lookup(vol, id, &o);
		if (!ret)
			ret = refs_vlcn_map(&vol->cmap, o.root.lcn[0], 1, &lcn,
					    &got, &ci);
	}
	if (ret)
		return ret;
	snprintf(j->what, sizeof(j->what), "one byte of the root page at cluster 0x%llx",
		 (unsigned long long)lcn);
	/* in the rows' area or behind it: under the page's checksum */
	return flip(dev, lcn * vol->vbr.cluster_size + 0x71);
}

static int do_supb(struct job *j, struct refs_dev *dev)
{
	const struct refs_vbr *v = &j->vol->vbr;
	u64 at = v->v1x ? v->sectors * v->sector_size / REFS_V1X_BLOCK_SIZE - 3 :
			  v->clusters - REFS_SUPB_BACKUP1_FROM_END;

	snprintf(j->what, sizeof(j->what), "one byte of the superblock copy at 0x%llx",
		 (unsigned long long)at);
	return flip(dev, at * unit(j->vol) + 0xC1);
}

static int do_ckpt(struct job *j, struct refs_dev *dev)
{
	u64 at = j->vol->sb.ckpt_lcn[1 - j->vol->ck.copy];

	snprintf(j->what, sizeof(j->what), "one byte of the older checkpoint at 0x%llx",
		 (unsigned long long)at);
	return flip(dev, at * unit(j->vol) + 0x71);
}

static int do_vbr(struct job *j, struct refs_dev *dev)
{
	snprintf(j->what, sizeof(j->what), "one byte of the boot sector");
	return flip(dev, 0x18);
}

static int do_vbr_copy(struct job *j, struct refs_dev *dev)
{
	const struct refs_vbr *v = &j->vol->vbr;
	u64 at = (v->sectors - 1) * v->sector_size;

	/* 1.1 keeps it elsewhere (F-V1X-025) */
	if (v->v1x && v->minor == 1)
		return -ENOENT;
	snprintf(j->what, sizeof(j->what), "one byte of the boot sector's copy at sector %llu",
		 (unsigned long long)v->sectors - 1);
	return flip(dev, at + 0x18);
}

static int do_objtab(struct job *j, struct refs_dev *dev)
{
	return page_of(j, dev, 0, 5);
}

static int do_systwin(struct job *j, struct refs_dev *dev)
{
	return page_of(j, dev, 0x501, -1);
}

static int do_upcase(struct job *j, struct refs_dev *dev)
{
	return page_of(j, dev, 0x8, -1);
}

static int do_integ(struct job *j, struct refs_dev *dev)
{
	if (j->vol->vbr.minor < 7)
		return -ENOENT;
	return page_of(j, dev, 0, REFS_ROOT_INTEGRITY);
}

static int do_parent_page(struct job *j, struct refs_dev *dev)
{
	return page_of(j, dev, 0, REFS_ROOT_PARENT_CHILD);
}

/*
 * The free clusters in the root of table 0x21. The write core never writes a
 * wrong count, so this one goes to the disk by hand: the page, its checksum in
 * each checkpoint that names it, and that checkpoint's own.
 */
static int do_count(struct job *j, struct refs_dev *dev)
{
	const struct refs_vbr *v = &j->vol->vbr;
	struct refs_volume *vol = j->vol;
	u32 cs = v->cluster_size, n = v->clusters_per_page, i;
	const struct refs_global_root *g;
	struct refs_pageref ref;
	u8 *pg, *ck, *p, was[8], now[8];
	u64 at[REFS_REF_LCNS], got;
	int ret = 0, done = 0;
	u32 ci;

	if (v->v1x)
		return -ENOENT;
	g = &vol->ck.groots[REFS_ROOT_ALLOC_MEDIUM];
	ref = vol->ck.roots[REFS_ROOT_ALLOC_MEDIUM];
	pg = malloc((size_t)n * cs);
	ck = malloc(cs);
	if (!pg || !ck)
		ret = -ENOMEM;
	for (i = 0; !ret && i < n; i++) {
		at[i] = ref.lcn[i];
		if (!g->real)
			ret = refs_vlcn_map(&vol->cmap, at[i], 1, &at[i], &got,
					    &ci);
		if (!ret)
			ret = refs_dev_read(dev, at[i] * cs, pg + i * cs, cs);
	}
	if (ret)
		goto out;
	refs_put_le64(pg + ROOT_FREE, refs_le64(pg + ROOT_FREE) + 3);
	refs_put_le64(was, ref.digest);
	ret = refs_pageref_build(&ref, ref.csum_type, ref.lcn, n, pg, n * cs);
	refs_put_le64(now, ref.digest);
	for (i = 0; !ret && i < n; i++)
		ret = refs_dev_write(dev, at[i] * cs, pg + i * cs, cs);
	for (i = 0; !ret && i < 2; i++) {
		u64 lcn = vol->sb.ckpt_lcn[i];

		ret = refs_dev_read(dev, lcn * cs, ck, cs);
		p = ret ? NULL : memmem(ck, cs, was, ref.digest_len);
		if (!p)
			continue;
		memcpy(p, now, ref.digest_len);
		ret = refs_self_csum_seal(ck, cs,
					  refs_le32(ck + REFS_CKPT_SELF_REF_OFF),
					  vol->ck.ref_size, lcn,
					  refs_wr_self_csum_type(cs));
		if (!ret)
			ret = refs_dev_write(dev, lcn * cs, ck, cs);
		done++;
	}
	if (!ret && !done)
		ret = -EINVAL;
	snprintf(j->what, sizeof(j->what),
		 "the root of table 0x21 counts 3 free clusters too many");
out:
	free(pg);
	free(ck);
	return ret;
}

/*
 * No damage: the checkpoint flag Windows sets when refsutil leak /a repaired
 * something on 3.14 (F-CKPT-051), for tests/lab/flag8-write.sh
 */
static int do_leak_flag(struct job *j, struct refs_dev *dev)
{
	const struct refs_volume *vol = j->vol;
	u32 cs = vol->vbr.cluster_size, i, flags;
	int ret = 0;
	u8 *ck;

	if (vol->vbr.v1x || vol->ck.flags != 0x2682)
		return -ENOENT;
	ck = malloc(cs);
	if (!ck)
		return -ENOMEM;
	for (i = 0; !ret && i < 2; i++) {
		u64 lcn = vol->sb.ckpt_lcn[i];

		ret = refs_dev_read(dev, lcn * cs, ck, cs);
		if (ret)
			break;
		flags = refs_le32(ck + REFS_CKPT_FLAGS_OFF);
		refs_put_le32(ck + REFS_CKPT_FLAGS_OFF, flags | 0x8);
		ret = refs_self_csum_seal(ck, cs,
					  refs_le32(ck + REFS_CKPT_SELF_REF_OFF),
					  vol->ck.ref_size, lcn,
					  refs_wr_self_csum_type(cs));
		if (!ret)
			ret = refs_dev_write(dev, lcn * cs, ck, cs);
	}
	free(ck);
	snprintf(j->what, sizeof(j->what), "checkpoint flag 0x8 set");
	return ret;
}

/* ---- fields and rows: through a commit ---- */

/* The last row of table 0x21 with a bitmap and room: far from the commit */
static const struct refs_arow *roomy(const struct refs_alloc *al, u64 *clear)
{
	const struct refs_atable *t = &al->t[REFS_AT_MEDIUM];
	u32 i;
	u64 k;

	for (i = t->n; i-- > 0;) {
		const struct refs_arow *r = &t->rows[i];

		if (!r->bm || r->free < CLEAR_ROOM || r->pinned)
			continue;
		for (k = r->len; k-- > 0;)
			if (!(r->bm[k / 8] & (1 << (k % 8))))
				break;
		*clear = r->start + k;
		return r;
	}
	return NULL;
}

static int tx_leak(struct refs_ns *ns, struct refs_wtx *tx,
		   const struct refs_strict_report *map, void *ctx)
{
	struct refs_alloc *al = tx->al_ctx;
	struct job *j = ctx;
	u64 at;

	(void)ns;
	(void)map;
	if (!roomy(al, &at))
		return -ENOENT;
	snprintf(j->what, sizeof(j->what), "cluster 0x%llx marked in use, nothing uses it",
		 (unsigned long long)at);
	return refs_atable_set(al, REFS_AT_MEDIUM, at, 1, false);
}

static int tx_inuse(struct refs_ns *ns, struct refs_wtx *tx,
		    const struct refs_strict_report *map, void *ctx)
{
	struct refs_alloc *al = tx->al_ctx;
	const struct refs_atable *t = &al->t[REFS_AT_MEDIUM];
	struct job *j = ctx;
	int ret;
	u32 i;
	u64 k;

	(void)ns;
	for (i = 0; i < t->n; i++) {
		const struct refs_arow *r = &t->rows[i];

		if (!r->bm || r->pinned || !r->free)
			continue;
		for (k = 0; k < r->len; k++) {
			u64 at = r->start + k;

			if (!(r->bm[k / 8] & (1 << (k % 8))) ||
			    !(map->data[at / 8] & (1 << (at % 8))))
				continue;
			snprintf(j->what, sizeof(j->what), "cluster 0x%llx of a file marked free",
				 (unsigned long long)at);
			/* the commit itself must not take it */
			ret = refs_hold_insert(&al->deny, at, 1, 0);
			if (ret)
				return ret;
			refs_alloc_set_deny(al);
			return refs_atable_clear(al, REFS_AT_MEDIUM, at, 1,
						 false);
		}
	}
	return -ENOENT;
}

static int tx_rows(struct refs_ns *ns, struct refs_wtx *tx,
		   const struct refs_strict_report *map, void *ctx)
{
	struct job *j = ctx;
	int ret = refs_fsck_set_rows(tx, 0x600, 0, 1000);

	(void)ns;
	(void)map;
	if (!ret)
		ret = refs_fsck_set_rows(tx, 0x530, 0, 0);
	snprintf(j->what, sizeof(j->what),
		 "the row counts of the root folder and the security table");
	return ret;
}

static int tx_cont(struct refs_ns *ns, struct refs_wtx *tx,
		   const struct refs_strict_report *map, void *ctx)
{
	const struct refs_alloc *al = tx->al_ctx;
	const struct refs_acont *c;
	struct job *j = ctx;

	(void)ns;
	(void)map;
	if (tx->pc->v->minor > 4 || !al->ncont)
		return -ENOENT;
	c = &al->cont[al->ncont - 1];
	snprintf(j->what, sizeof(j->what), "the allocated count of container 0x%llx",
		 (unsigned long long)c->id);
	return refs_fsck_set_cont(tx, c->id, 0x20, c->alloc + 5);
}

/* The last folder of the table, or any below the root folder */
static int tx_parent(struct refs_ns *ns, struct refs_wtx *tx,
		     const struct refs_strict_report *map, void *ctx)
{
	struct refs_fsck_pcs dirs = {}, want = {}, have = {};
	const struct refs_pc *l = NULL;
	struct job *j = ctx;
	int ret, table;
	u32 i;

	(void)map;
	ret = refs_fsck_pcs_make(ns, &dirs, &want, &have, &table);
	for (i = 0; !ret && !table && i < have.n; i++)
		if (have.r[i].child > 0x700 &&
		    (!l || have.r[i].child > l->child))
			l = &have.r[i];
	if (!ret && !l)
		ret = -ENOENT;
	if (!ret) {
		snprintf(j->what, sizeof(j->what),
			 "folder 0x%llx has no row in the parent-child table",
			 (unsigned long long)l->child);
		ret = refs_pc_remove(tx, l->parent, l->child);
	}
	refs_fsck_pcs_free(&dirs);
	refs_fsck_pcs_free(&want);
	refs_fsck_pcs_free(&have);
	return ret;
}

static int pick_name(void *ctx, const struct refs_entry *e)
{
	struct job *j = ctx;
	bool many = e->subtype == 2;

	if (j->klen || e->is_dir || e->rec_err || !e->rec.size || j->many != many)
		return 0;
	j->dir = e->dir_id;
	j->size = e->rec.size;
	j->links = e->rec.link_count;
	if (j->many) {
		/* the record's own row, in the folder that holds it */
		refs_put_le32(j->key, 0x80000040);
		refs_put_le64(j->key + 8, e->file_number);
		refs_put_le64(j->key + 16, e->dir_id);
		j->klen = 24;
	} else {
		refs_put_le32(j->key, 0x00010030);
		memcpy(j->key + 4, e->name, 2 * e->name_len);
		j->klen = 4 + 2 * e->name_len;
	}
	return 0;
}

static int pick_dir(void *ctx, const struct refs_object *o)
{
	struct job *j = ctx;
	u32 schema;
	int ret;

	if (o->id < 0x600 || j->klen)
		return 0;
	ret = refs_obj_schema(j->ns->vol, o, &schema);
	if (ret || (schema != REFS_SCHEMA_DIRECTORY && !j->ns->vol->vbr.v1x))
		return ret;
	return refs_ns_list(j->ns, o->id, REFS_NS_INFO, pick_name, j);
}

static int pick(struct job *j, struct refs_ns *ns)
{
	int ret;

	j->ns = ns;
	j->klen = 0;
	ret = refs_obj_iter(ns->vol, pick_dir, j);
	return ret < 0 ? ret : j->klen ? 0 : -ENOENT;
}

static int tx_size(struct refs_ns *ns, struct refs_wtx *tx,
		   const struct refs_strict_report *map, void *ctx)
{
	struct job *j = ctx;
	int ret = pick(j, ns);

	(void)map;
	if (ret)
		return ret;
	snprintf(j->what, sizeof(j->what), "a file in folder 0x%llx says %llu bytes, not %llu",
		 (unsigned long long)j->dir, (unsigned long long)j->size + 7,
		 (unsigned long long)j->size);
	return refs_fsck_set_field(ns, tx, j->dir, j->key, j->klen,
				   REFS_WREC_F_SIZE, j->size + 7);
}

static int tx_links(struct refs_ns *ns, struct refs_wtx *tx,
		    const struct refs_strict_report *map, void *ctx)
{
	struct job *j = ctx;
	int ret;

	(void)map;
	j->many = true;
	ret = pick(j, ns);
	if (ret == -ENOENT) {
		j->many = false;
		ret = pick(j, ns);
	}
	if (ret)
		return ret;
	snprintf(j->what, sizeof(j->what), "a file in folder 0x%llx says %u names, not %u",
		 (unsigned long long)j->dir, j->links + 1, j->links);
	return refs_fsck_set_field(ns, tx, j->dir, j->key, j->klen,
				   REFS_WREC_F_LINKS, j->links + 1);
}

/* 1.x: the opposite of the repair of one cluster */
static int v1x_bit(struct job *j, struct refs_dev *dev, bool leak)
{
	struct refs_strict_run run = {
		.len = 1, .cls = leak ? REFS_CLS_INUSE : REFS_CLS_LEAK,
	};
	struct refs_strict_report r = { .keep = true };
	const struct refs_strict_report map = { .runs = &run, .nruns = 1 };
	const u32 bpc = 65536 / REFS_V1X_BLOCK_SIZE;
	struct refs_w1x_alloc a;
	int ret;
	u32 i, k;

	ret = refs_strict_run(j->vol, &r);
	if (!ret && !r.exact)
		ret = -ENOENT;
	for (i = 0; !ret && !leak && i < j->vol->vbr.v1x_blocks / bpc &&
	     !run.lcn; i++)
		if (r.data[i / 8] >> (i % 8) & 1)
			run.lcn = i;
	refs_strict_free(&r);
	if (!ret && leak) {
		const struct refs_w1x_atab *t = &a.tab[REFS_W1X_0D];

		ret = refs_w1x_alloc_load(&a, j->vol);
		if (ret)
			return ret;
		for (i = t->n; i-- > 0 && !run.lcn;)
			for (k = t->rows[i].bits; k-- > 0 && !run.lcn;)
				if (!(t->rows[i].bm[k / 8] >> (k % 8) & 1))
					run.lcn = t->rows[i].start / bpc + k;
		refs_w1x_alloc_release(&a);
	}
	if (ret || !run.lcn)
		return ret ? ret : -ENOENT;
	snprintf(j->what, sizeof(j->what), leak ?
		 "cluster 0x%llx marked in use, nothing uses it" :
		 "cluster 0x%llx of a file marked free",
		 (unsigned long long)run.lcn);
	return refs_fsck_commit_v1x(dev, j->vol, &map, run.cls, NULL, NULL);
}

static const struct {
	const char *kind;
	int (*raw)(struct job *j, struct refs_dev *dev);
	refs_fsck_change tx;
	u32 allow;
	bool v1x;	/* also on 1.x */
} kinds[] = {
	{ "supb", do_supb, NULL, 0, true },
	{ "ckpt", do_ckpt, NULL, 0, true },
	{ "vbr", do_vbr, NULL, 0, true },
	{ "vbr-copy", do_vbr_copy, NULL, 0, true },
	{ "objtab", do_objtab, NULL, 0, false },
	{ "systwin", do_systwin, NULL, 0, false },
	{ "upcase", do_upcase, NULL, 0, false },
	{ "integ", do_integ, NULL, 0, false },
	{ "parent-page", do_parent_page, NULL, 0, false },
	{ "parent-row", NULL, tx_parent, 0, false },
	{ "leak", NULL, tx_leak, 0, true },
	{ "inuse", NULL, tx_inuse, 0, true },
	{ "count", do_count, NULL, 0, false },
	{ "leak-flag", do_leak_flag, NULL, 0, false },
	{ "rows", NULL, tx_rows, 0, false },
	{ "cont", NULL, tx_cont, 0, false },
	{ "size", NULL, tx_size, REFS_FSCK_MAY_SIZE, true },
	{ "links", NULL, tx_links, REFS_FSCK_MAY_LINKS, false },
};

/* What is in the files' records may only differ where it was changed */
static int compare(struct refs_dev *dev, const struct refs_fsck_list *was,
		   u32 allow, char *why, size_t len)
{
	struct refs_fsck_list now = {};
	struct refs_volume *vol;
	int ret = refs_volume_open(dev, NULL, &vol);

	if (ret)
		return ret;
	ret = refs_fsck_list_make(vol, &now);
	if (!ret && !refs_fsck_list_same(was, &now, allow, why, len))
		ret = -EINVAL;
	refs_fsck_list_free(&now);
	refs_volume_close(vol);
	return ret;
}

int main(int argc, char **argv)
{
	struct refs_fsck_list was = {};
	struct job j = {};
	struct refs_dev *dev;
	char why[256] = "";
	size_t k;
	int ret;

	if (argc == 2 && !strcmp(argv[1], "--list")) {
		for (k = 0; k < ARRAY_SIZE(kinds); k++)
			if (kinds[k].raw != do_leak_flag)
				printf("%s%s\n", kinds[k].kind,
				       kinds[k].v1x ? " 1.x" : "");
		return 0;
	}
	for (k = 0; argc == 3 && k < ARRAY_SIZE(kinds); k++)
		if (!strcmp(argv[1], kinds[k].kind))
			break;
	if (argc != 3 || k == ARRAY_SIZE(kinds)) {
		fprintf(stderr, "usage: rb-damage KIND IMAGE | --list\n");
		return 2;
	}
	/* a change to 3.1 to 3.3 and 1.x needs no switch of its own here */
	refs_wver_test_old = true;
	ret = refs_filedev_open_rw(argv[2], &dev);
	if (ret) {
		fprintf(stderr, "rb-damage: %s: %s\n", argv[2], strerror(-ret));
		return 2;
	}
	ret = refs_volume_open(dev, NULL, &j.vol);
	if (!ret)
		ret = refs_fsck_list_make(j.vol, &was);
	if (ret)
		goto out;
	if (j.vol->vbr.v1x && !kinds[k].v1x)
		ret = -ENOENT;
	else if (kinds[k].raw)
		ret = kinds[k].raw(&j, dev);
	else if (j.vol->vbr.v1x && kinds[k].tx != tx_size)
		ret = v1x_bit(&j, dev, kinds[k].tx == tx_leak);
	else
		ret = refs_fsck_commit(dev, NULL, NULL, kinds[k].tx, &j);
	if (!ret && !kinds[k].raw)
		ret = compare(dev, &was, kinds[k].allow, why, sizeof(why));
	if (!ret)
		printf("%s: %s\n", kinds[k].kind, j.what);
out:
	refs_fsck_list_free(&was);
	refs_volume_close(j.vol);
	refs_dev_put(dev);
	if (ret == -ENOENT)
		fprintf(stderr, "rb-damage: %s: nothing to damage here\n",
			argv[1]);
	else if (ret)
		fprintf(stderr, "rb-damage: %s: %s (%d)\n", argv[1],
			why[0] ? why : "failed", ret);
	return ret == -ENOENT ? 1 : ret ? 2 : 0;
}
