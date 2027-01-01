// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_parent.c - the parent-child table against the folders (spec 058
 * R7, F-WR-025): one row per folder, its parent and itself. The folders are
 * the original: a name in a folder says where the folder it names belongs.
 * Userspace only.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "refs_btree.h"
#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_volume.h"
#include "refs_wbulk.h"
#include "refs_wobj.h"
#include "refs_wtree.h"
#include "refs_wtx.h"

#define VBR_FLAG_DROPPED	0x10	/* F-VBR-037 */
#define DIR_SYSTEM		0x520	/* F-WR-025 */
#define TID_PARENT		0x03	/* F-CKPT-033 */
#define SCHEMA_PARENT		0xE040
#define LIST_MAX		16	/* findings named of each kind */

struct walk {
	struct refs_volume *vol;
	struct refs_fsck_pcs *out;
	u64 dir;
};

static int add(struct refs_fsck_pcs *p, u64 parent, u64 child)
{
	if (p->n == p->cap) {
		u32 cap = p->cap ? 2 * p->cap : 256;
		void *n = realloc(p->r, cap * sizeof(*p->r));

		if (!n)
			return -ENOMEM;
		p->r = n;
		p->cap = cap;
	}
	p->r[p->n++] = (struct refs_pc){ .parent = parent, .child = child };
	return 0;
}

static int cmp_child(const void *a, const void *b)
{
	const struct refs_pc *x = a, *y = b;

	if (x->child != y->child)
		return x->child < y->child ? -1 : 1;
	return x->parent < y->parent ? -1 : x->parent > y->parent;
}

static int cmp_key(const void *a, const void *b)
{
	const struct refs_pc *x = a, *y = b;

	if (x->parent != y->parent)
		return x->parent < y->parent ? -1 : 1;
	return x->child < y->child ? -1 : x->child > y->child;
}

static const struct refs_pc *find(const struct refs_fsck_pcs *p, u64 child)
{
	u32 lo = 0, hi = p->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (p->r[mid].child < child)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo < p->n && p->r[lo].child == child ? &p->r[lo] : NULL;
}

static int one_name(void *ctx, const struct refs_entry *e)
{
	struct walk *w = ctx;

	return e->is_dir ? add(w->out, w->dir, e->dir_id) : 0;
}

static int one_dir(void *ctx, const struct refs_object *o)
{
	struct walk *w = ctx;
	u32 schema;
	int ret;

	/* never folders, and perhaps repaired in the same commit (R4, R5) */
	if (o->id == 0x7 || o->id == 0x8 || o->id == 0x500 || o->id == 0x501)
		return 0;
	ret = refs_obj_schema(w->vol, o, &schema);
	if (!ret && schema == REFS_SCHEMA_DIRECTORY)
		ret = add(w->out, 0, o->id);
	return ret;
}

static int one_row(void *ctx, const struct refs_row *row)
{
	struct refs_pc pc;
	int ret = refs_pc_parse(row, &pc);

	return ret ? ret : add(ctx, pc.parent, pc.child);
}

/**
 * refs_fsck_pcs_make() - what the parent-child table says and should say
 * @ns: the open namespace
 * @dirs: gets all folders, named or not (parent 0)
 * @want: gets the folders with a name and the one that holds it
 * @have: gets the rows of the table
 * @table: gets why the table cannot be read, or 0; then @have is empty
 *
 * Each list is in the order of the folders. Release with
 * refs_fsck_pcs_free(), after an error too.
 *
 * Return: 0, or the error of a folder or the object table: then @want is
 * not complete and nothing may be built from it.
 */
int refs_fsck_pcs_make(struct refs_ns *ns, struct refs_fsck_pcs *dirs,
		       struct refs_fsck_pcs *want, struct refs_fsck_pcs *have,
		       int *table)
{
	struct refs_volume *vol = ns->vol;
	struct refs_tree t = {
		.pc = &vol->pc, .cmap = &vol->cmap,
		.root = &vol->ck.roots[REFS_ROOT_PARENT_CHILD],
		.table_id = TID_PARENT,
	};
	struct walk w = { .vol = vol, .out = dirs };
	u32 i;
	int ret;

	*table = refs_tree_iter(&t, one_row, have, NULL);
	if (*table == -ENOMEM)
		return -ENOMEM;
	if (*table)
		have->n = 0;
	ret = refs_obj_iter(vol, one_dir, &w);
	w.out = want;
	for (i = 0; !ret && i < dirs->n; i++) {
		w.dir = dirs->r[i].child;
		ret = refs_ns_list(ns, w.dir, 0, one_name, &w);
	}
	if (ret)
		return ret;
	for (i = 0; i < dirs->n; i++)
		if (dirs->r[i].child == DIR_SYSTEM) {
			/* its row is there although no name is (F-WR-025) */
			ret = add(want, REFS_NS_ROOT, DIR_SYSTEM);
			if (ret)
				return ret;
		}
	if (dirs->n)
		qsort(dirs->r, dirs->n, sizeof(*dirs->r), cmp_child);
	if (want->n)
		qsort(want->r, want->n, sizeof(*want->r), cmp_child);
	if (have->n)
		qsort(have->r, have->n, sizeof(*have->r), cmp_child);
	return 0;
}

void refs_fsck_pcs_free(struct refs_fsck_pcs *p)
{
	free(p->r);
	memset(p, 0, sizeof(*p));
}

/*
 * F4: the rows against the names. A folder without a name may keep its row
 * or not (a removed one that a moved file still points at, F-REC-023).
 */
int refs_fsck_look_parent(struct refs_volume *vol, struct refs_strict_report *r)
{
	struct refs_fsck_pcs dirs = {}, want = {}, have = {};
	struct refs_ns *ns;
	u32 i, n = 0;
	int ret, table;

	/* given up by Windows: no table is the right state then */
	if (vol->vbr.flags & VBR_FLAG_DROPPED)
		return 0;
	ret = refs_ns_open(vol, &ns);
	if (ret)
		return ret == -ENOMEM ? ret : 0;	/* reported by the checks */
	ret = refs_fsck_pcs_make(ns, &dirs, &want, &have, &table);
	if (ret || table)
		goto out;
	for (i = 0; i < want.n; i++) {
		const struct refs_pc *w = &want.r[i], *h = find(&have, w->child);
		struct refs_strict_place at = {
			.cls = REFS_CLS_PARENT, .obj = w->child,
			.have = h ? h->parent : 0, .want = w->parent,
		};

		if ((h && h->parent == w->parent) || n++ >= LIST_MAX)
			continue;
		if (h)
			refs_fsck_found(r, &at, "F4", "F-WR-025",
					"folder 0x%llx: the parent-child table says it is in 0x%llx, its name is in 0x%llx",
					(unsigned long long)w->child,
					(unsigned long long)h->parent,
					(unsigned long long)w->parent);
		else
			refs_fsck_found(r, &at, "F4", "F-WR-025",
					"folder 0x%llx in 0x%llx has no row in the parent-child table",
					(unsigned long long)w->child,
					(unsigned long long)w->parent);
	}
	for (i = 0, n = 0; i < have.n; i++) {
		const struct refs_pc *h = &have.r[i];
		struct refs_strict_place at = {
			.cls = REFS_CLS_PARENT, .obj = h->child,
			.have = h->parent,
		};

		if (!find(&dirs, h->child) && n++ < LIST_MAX)
			refs_fsck_found(r, &at, "F4", "F-WR-025",
					"the parent-child table names folder 0x%llx, which does not exist",
					(unsigned long long)h->child);
		else if (i && have.r[i - 1].child == h->child && n++ < LIST_MAX)
			refs_fsck_found(r, &at, "F4", "F-WR-025",
					"folder 0x%llx has more than one row in the parent-child table",
					(unsigned long long)h->child);
	}
out:
	refs_fsck_pcs_free(&dirs);
	refs_fsck_pcs_free(&want);
	refs_fsck_pcs_free(&have);
	refs_ns_close(ns);
	return ret == -ENOMEM ? ret : 0;
}

/**
 * refs_fsck_parent_bad() - does R7 have something to do
 * @vol: the open volume
 * @bad: 0: no; 1: rows are wrong; 2: the table cannot be read
 *
 * Return: 0, or an error when that cannot be told: a folder is bad.
 */
int refs_fsck_parent_bad(struct refs_volume *vol, int *bad)
{
	struct refs_strict_report r = {};
	struct refs_tree t = {
		.pc = &vol->pc, .cmap = &vol->cmap,
		.root = &vol->ck.roots[REFS_ROOT_PARENT_CHILD],
		.table_id = TID_PARENT,
	};
	struct refs_fsck_pcs have = {};
	int ret;

	*bad = 0;
	if (vol->vbr.flags & VBR_FLAG_DROPPED)
		return 0;
	ret = refs_tree_iter(&t, one_row, &have, NULL);
	refs_fsck_pcs_free(&have);
	if (ret == -ENOMEM)
		return ret;
	if (ret) {
		*bad = 2;
		return 0;
	}
	ret = refs_fsck_look_parent(vol, &r);
	*bad = !!r.warnings;
	refs_strict_free(&r);
	return ret;
}

/**
 * refs_fsck_parent_build() - R7: the parent-child table from the folders
 * @ns: the open namespace
 * @tx: the transaction
 *
 * A row per name, and the rows as they are of the folders without one.
 *
 * Return: 0; -EUCLEAN when a folder has two names, so two parents; or an
 * error. After one the transaction is not to be committed.
 */
int refs_fsck_parent_build(struct refs_ns *ns, struct refs_wtx *tx)
{
	struct refs_wtree_tx wt = { .tx = tx, .table_id = TID_PARENT };
	struct refs_wbulk a = {
		.v = &ns->vol->vbr, .ops = &refs_wtree_tx_ops, .ops_ctx = &wt,
		.table_id = TID_PARENT, .schema = SCHEMA_PARENT,
		.cmp = refs_cmp_pc_key,
	};
	struct refs_fsck_pcs dirs = {}, want = {}, have = {};
	struct refs_row *row = NULL;
	struct refs_pageref root;
	u8 (*key)[REFS_PC_KEY_LEN] = NULL;
	int ret, table;
	u32 i, named;

	ret = refs_fsck_pcs_make(ns, &dirs, &want, &have, &table);
	for (i = 1; !ret && i < want.n; i++)
		if (want.r[i].child == want.r[i - 1].child)
			ret = -EUCLEAN;
	named = want.n;
	for (i = 0; !ret && i < have.n; i++) {
		struct refs_fsck_pcs w = { .r = want.r, .n = named };
		u64 child = have.r[i].child;

		if (find(&dirs, child) && !find(&w, child) &&
		    (!i || have.r[i - 1].child != child))
			ret = add(&want, have.r[i].parent, child);
	}
	if (ret)
		goto out;
	ret = -ENOMEM;
	row = calloc(want.n + 1, sizeof(*row));
	key = calloc(want.n + 1, sizeof(*key));
	if (!row || !key)
		goto out;
	if (want.n)
		qsort(want.r, want.n, sizeof(*want.r), cmp_key);
	for (i = 0; i < want.n; i++) {
		refs_pc_key(key[i], want.r[i].parent, want.r[i].child);
		row[i].key = key[i];
		row[i].val = key[i];
		row[i].key_len = REFS_PC_KEY_LEN;
		row[i].val_len = REFS_PC_KEY_LEN;
	}
	ret = refs_wtree_bulk(&a, row, want.n, &root, NULL, NULL);
	if (!ret)
		ret = refs_wtx_set_root(tx, REFS_ROOT_PARENT_CHILD, &root);
out:
	free(row);
	free(key);
	refs_fsck_pcs_free(&dirs);
	refs_fsck_pcs_free(&want);
	refs_fsck_pcs_free(&have);
	return ret;
}
