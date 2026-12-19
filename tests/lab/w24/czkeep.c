// SPDX-License-Identifier: GPL-2.0-only
/*
 * czkeep.c - spec 053 SC-002, SC-003: what a written copy of a volume
 * with compressed containers keeps (test tooling, not installed).
 *
 * Usage: czkeep BEFORE AFTER
 *
 * Compared byte for byte between the two images: every row of both
 * container table copies (roots 7, 8) whose container is compressed or
 * compacted (0x2, 0x8), reserved (0x40, 0x400) or beyond the volume's
 * containers; the area of both container table roots from +0x28 (flags,
 * count, counters, defaults; F-FEAT-029, F-FEAT-051); every row of root
 * 10 (F-FEAT-035); and every allocator row (root 1, table 0x21) that
 * lies in such a container (nothing allocated there, FR-004). Both
 * container table copies of AFTER must be equal (F-WR-078).
 *
 * Story 2 (F-WR-083 (1), spec 053 C-1): the only differences allowed are
 * those of released compressed clusters: bits cleared (never set) in a
 * root 10 type 5 row, the container row's u32 +0x20 lowered by exactly the
 * bits its row lost, the area's u64 +0x48 lowered by their total; type 3,
 * +0x24 and every other byte as before.
 *
 * Build from the top folder: cc -std=gnu11 -D_GNU_SOURCE -Ifs/refs
 *        -Iuserspace -O1 -o czkeep (this file) userspace/build/librefs.a
 *        -llz4 -lzstd -lz -lcrypto -lpthread
 * Exit 0 when everything is kept.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_btree.h"
#include "refs_ckpt.h"
#include "refs_cont.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_page.h"
#include "refs_user.h"
#include "refs_volume.h"

#define MAXROWS	4096

struct rows {
	u32 n;
	u8 *key[MAXROWS];
	u16 klen[MAXROWS];
	u8 *val[MAXROWS];
	u32 vlen[MAXROWS];
};

static int take(void *ctx, const struct refs_row *r)
{
	struct rows *t = ctx;

	if (t->n == MAXROWS)
		return -E2BIG;
	t->key[t->n] = malloc(r->key_len);
	t->val[t->n] = malloc(r->val_len ? r->val_len : 1);
	if (!t->key[t->n] || !t->val[t->n])
		return -ENOMEM;
	memcpy(t->key[t->n], r->key, r->key_len);
	memcpy(t->val[t->n], r->val, r->val_len);
	t->klen[t->n] = r->key_len;
	t->vlen[t->n++] = r->val_len;
	return 0;
}

static int load(struct refs_volume *v, int root, struct rows *t)
{
	const struct refs_global_root *g = &refs_global_roots[root];
	struct refs_tree tr = { .pc = &v->pc, .cmap = g->real ? NULL : &v->cmap,
				.root = &v->ck.roots[root],
				.table_id = g->table_id };

	memset(t, 0, sizeof(*t));
	return refs_tree_iter(&tr, take, t, NULL);
}

/* The flags word of a container ID in @v's map, or ~0 */
static u32 cflags(const struct refs_volume *v, u64 id, u64 *start, u64 *len)
{
	u32 i;

	for (i = 0; i < v->cmap.count; i++)
		if (v->cmap.e[i].id == id) {
			*start = v->cmap.e[i].start;
			*len = v->cmap.e[i].len;
			return v->cmap.e[i].flags;
		}
	return ~0u;
}

static bool kept_class(const struct refs_volume *v, u64 id, u32 f)
{
	u64 last = 1 + (v->cmap.vol_clusters + v->cmap.n - 1) / v->cmap.n;

	return (f & 0x44A) || id > last;
}

static int find(const struct rows *t, const u8 *key, u16 klen)
{
	u32 i;

	for (i = 0; i < t->n; i++)
		if (t->klen[i] == klen && !memcmp(t->key[i], key, klen))
			return (int)i;
	return -1;
}

static int same_row(const struct rows *a, u32 i, const struct rows *b,
		    const char *what)
{
	int j = find(b, a->key[i], a->klen[i]);

	if (j < 0 || a->vlen[i] != b->vlen[j] ||
	    memcmp(a->val[i], b->val[j], a->vlen[i])) {
		printf("FAIL %s row %u changed or gone\n", what, i);
		return 1;
	}
	return 0;
}

/* Released clusters per container ID (root 10 type 5 bits cleared) */
#define MAXC	256
static u64 rel_id[MAXC], rel_n[MAXC];
static u32 nrel;

static void rel_add(u64 id, u64 n)
{
	u32 k;

	for (k = 0; k < nrel && rel_id[k] != id; k++)
		;
	if (k == nrel && nrel < MAXC)
		rel_id[nrel++] = id;
	if (k < MAXC)
		rel_n[k] += n;
}

static u64 rel_of(u64 id)
{
	u32 k;

	for (k = 0; k < nrel; k++)
		if (rel_id[k] == id)
			return rel_n[k];
	return 0;
}

/* A type 5 row: bits only cleared, the rest equal; counts the cleared */
static int bitmap_row(const struct rows *a, u32 i, const struct rows *b)
{
	int j = find(b, a->key[i], a->klen[i]);
	u32 k, n = 0;

	if (j < 0 || a->vlen[i] != b->vlen[j] || a->vlen[i] < 0x30 ||
	    memcmp(a->val[i], b->val[j], 0x30)) {
		printf("FAIL root 10 type 5 row %u changed or gone\n", i);
		return 1;
	}
	for (k = 0x30; k < a->vlen[i]; k++) {
		u8 x = a->val[i][k], y = b->val[j][k];

		if (y & ~x) {
			printf("FAIL root 10 type 5 row %u: a bit set\n", i);
			return 1;
		}
		n += __builtin_popcount(x & ~y);
	}
	rel_add(refs_le64(a->key[i]), n);
	return 0;
}

/* A compressed container row: only +0x20 lower, by its released bits */
static int cont_row(const struct rows *a, u32 i, const struct rows *b)
{
	int j = find(b, a->key[i], a->klen[i]);
	u64 id = refs_le64(a->key[i]);
	u32 u1, u2;

	if (j < 0 || a->vlen[i] != b->vlen[j] || a->vlen[i] < 0x24 ||
	    memcmp(a->val[i], b->val[j], 0x20) ||
	    memcmp(a->val[i] + 0x24, b->val[j] + 0x24, a->vlen[i] - 0x24)) {
		printf("FAIL container table row %u changed or gone\n", i);
		return 1;
	}
	u1 = refs_le32(a->val[i] + 0x20);
	u2 = refs_le32(b->val[j] + 0x20);
	if (u2 > u1 || u1 - u2 != rel_of(id)) {
		printf("FAIL container %llu: +0x20 %u to %u, %llu released\n",
		       (unsigned long long)id, u1, u2,
		       (unsigned long long)rel_of(id));
		return 1;
	}
	return 0;
}

static int area(struct refs_volume *v, int root, u8 *out, u32 *len)
{
	struct refs_page *pg;
	const u8 *ir;
	u32 a;
	int ret = refs_page_read(&v->pc, NULL, &v->ck.roots[root],
				 refs_global_roots[root].table_id,
				 REFS_PAGE_ROOT, &pg);

	if (ret)
		return ret;
	ir = pg->data + REFS_HDR_SIZE;
	a = refs_le16(ir + 4);
	*len = pg->ihdr - REFS_HDR_SIZE > a + 0x28 ?
	       pg->ihdr - REFS_HDR_SIZE - a - 0x28 : 0;
	if (*len > 512)
		*len = 512;
	memcpy(out, ir + a + 0x28, *len);
	refs_page_put(pg);
	return 0;
}

int main(int argc, char **argv)
{
	static struct rows a, b, c;
	struct refs_dev *d1, *d2;
	struct refs_volume *v1, *v2;
	u8 ar1[512], ar2[512];
	u32 l1, l2, i, kept = 0, alloc = 0;
	u64 released = 0;
	int bad = 0, r;

	if (argc != 3 || refs_filedev_open(argv[1], &d1) ||
	    refs_filedev_open(argv[2], &d2) ||
	    refs_volume_open(d1, NULL, &v1) || refs_volume_open(d2, NULL, &v2)) {
		fprintf(stderr, "usage: czkeep BEFORE AFTER\n");
		return 2;
	}
	if (load(v1, REFS_ROOT_COMPRESSION, &a) ||
	    load(v2, REFS_ROOT_COMPRESSION, &b))
		return 2;
	if (a.n != b.n) {
		printf("FAIL root 10: %u rows, now %u\n", a.n, b.n);
		bad++;
	}
	for (i = 0; i < a.n; i++) {
		if (a.klen[i] == 16 && refs_le32(a.key[i] + 12) == 5)
			bad += bitmap_row(&a, i, &b);
		else
			bad += same_row(&a, i, &b, "root 10");
	}
	for (i = 0; i < nrel; i++)
		released += rel_n[i];
	for (r = REFS_ROOT_CONTAINER; r <= REFS_ROOT_CONTAINER2; r++) {
		if (load(v1, r, &a) || load(v2, r, &b))
			return 2;
		for (i = 0; i < a.n; i++) {
			u64 id = refs_le64(a.key[i]), s, l;
			u32 f = cflags(v1, id, &s, &l);

			if (f == ~0u || !kept_class(v1, id, f))
				continue;
			kept++;
			if (f & 0x2)
				bad += cont_row(&a, i, &b);
			else
				bad += same_row(&a, i, &b, "container table");
		}
		if (area(v1, r, ar1, &l1) || area(v2, r, ar2, &l2))
			return 2;
		/* the area from +0x28: +0x48 is at 0x20 here */
		if (l1 != l2 || l1 < 0x28 || memcmp(ar1, ar2, 0x20) ||
		    memcmp(ar1 + 0x28, ar2 + 0x28, l1 - 0x28) ||
		    refs_le64(ar1 + 0x20) - refs_le64(ar2 + 0x20) != released) {
			printf("FAIL container table root %d area changed\n", r);
			bad++;
		}
	}
	/* both copies of AFTER equal */
	if (load(v2, REFS_ROOT_CONTAINER, &b) ||
	    load(v2, REFS_ROOT_CONTAINER2, &c))
		return 2;
	for (i = 0; i < b.n; i++)
		bad += same_row(&b, i, &c, "container table copy");
	/* allocator rows inside kept containers (real LCNs, F-WR-016) */
	if (load(v1, REFS_ROOT_ALLOC_MEDIUM, &a) ||
	    load(v2, REFS_ROOT_ALLOC_MEDIUM, &b))
		return 2;
	for (i = 0; i < a.n; i++) {
		u64 st = refs_le64(a.key[i]);
		u32 k;

		for (k = 0; k < v1->cmap.count; k++) {
			const struct refs_cont *e = &v1->cmap.e[k];

			if ((e->flags & 0xA) || !kept_class(v1, e->id, e->flags))
				continue;
			if (st >= e->start && st < e->start + e->len) {
				alloc++;
				bad += same_row(&a, i, &b, "allocator");
				break;
			}
		}
	}
	printf("czkeep: %u kept container rows, %u allocator rows, ", kept,
	       alloc);
	printf("%llu compressed clusters released; %d changed\n",
	       (unsigned long long)released, bad);
	return bad ? 1 : 0;
}
