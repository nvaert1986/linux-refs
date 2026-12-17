// SPDX-License-Identifier: GPL-2.0-only
/*
 * rb-cslot.c - test helper: the checksum slots of the container rows
 * (F-CONT-010, 3.1 at 4 KiB) as stored and as computed from the clusters
 * table 0x21 marks allocated (refs_alloc_cslot()). Never installed; the
 * acceptance test of the parity against Windows' captures and the report
 * of the writer's images.
 *
 * Usage: rb-cslot [-q | -c] IMAGE [CONTAINER_ID]...
 * Without IDs every container whose stored area is not zero or that holds
 * allocated clusters outside the format-time container is listed. Per
 * container: ID, real start, allocated clusters, then per word the stored
 * and the computed value and "ok" or "DIFF". -q prints one line per
 * container; -c also lists each allocated cluster's index and CRC32C
 * (KUnit vectors). Exit 0 when every listed non-zero area matches, 1 on a
 * mismatch, 2 when the image cannot be read.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_btree.h"
#include "refs_cont.h"
#include "refs_crc.h"
#include "refs_le.h"
#include "refs_user.h"
#include "refs_volume.h"

struct stored {
	u64 id;
	u32 w[REFS_CSLOT_WORDS];
	bool have;
};

struct swalk {
	struct stored *s;
	u32 n;
	u32 cap;
};

static int row_fn(void *ctx, const struct refs_row *row)
{
	struct swalk *w = ctx;
	struct stored *e;
	u32 count;

	if (row->key_len < 8 || row->val_len < REFS_CONT_FIXED_SIZE ||
	    w->n == w->cap)
		return 0;
	e = &w->s[w->n++];
	memset(e, 0, sizeof(*e));
	e->id = refs_le64(row->key);
	count = refs_le32(row->val + REFS_CONT_RANGE_COUNT_OFF);
	if (count <= REFS_CONT_MAX_RANGES &&
	    row->val_len == REFS_CSLOT_OFF + REFS_CSLOT_BYTES +
			    count * REFS_CONT_RANGE_SIZE) {
		refs_cslot_get(row->val + REFS_CSLOT_OFF, e->w);
		e->have = true;
	}
	return 0;
}

static const struct stored *find(const struct swalk *w, u64 id)
{
	u32 i;

	for (i = 0; i < w->n; i++)
		if (w->s[i].id == id)
			return &w->s[i];
	return NULL;
}

static bool zero(const u32 *p)
{
	u32 k;

	for (k = 0; k < REFS_CSLOT_WORDS; k++)
		if (p[k])
			return false;
	return true;
}

/* Index and CRC32C of every allocated cluster of container @k */
static void list_crcs(const struct refs_alloc *al, struct refs_dev *dev,
		      const struct refs_vbr *v, u32 k)
{
	const struct refs_acont *c = &al->cont[k];
	u8 *buf = malloc(v->cluster_size);
	u64 l;

	for (l = c->start; buf && l < c->start + c->len; l++) {
		if (refs_alloc_cont_alloc(al, l, 1) != 1 ||
		    refs_dev_read(dev, l * v->cluster_size, buf,
				  v->cluster_size))
			continue;
		printf("  idx 0x%llx crc 0x%08x\n",
		       (unsigned long long)(l - c->start),
		       refs_crc32c(buf, v->cluster_size));
	}
	free(buf);
}

int main(int argc, char **argv)
{
	struct refs_aopen_opts o = { .flags = REFS_AOPEN_NO_LOG };
	const struct refs_global_root *g;
	struct refs_volume *vol;
	struct refs_alloc al;
	struct refs_dev *dev;
	struct refs_tree t;
	struct swalk w = { 0 };
	bool quiet = false, crcs = false;
	int a = 1, root, bad = 0;
	u32 k, i;

	if (argc > 1 && (!strcmp(argv[1], "-q") || !strcmp(argv[1], "-c"))) {
		quiet = true;
		crcs = argv[1][1] == 'c';
		a++;
	}
	if (a >= argc) {
		fprintf(stderr, "usage: rb-cslot [-q] IMAGE [CONTAINER_ID]...\n");
		return 2;
	}
	if (refs_filedev_open(argv[a], &dev) ||
	    refs_volume_open(dev, NULL, &vol)) {
		fprintf(stderr, "rb-cslot: %s: cannot open\n", argv[a]);
		return 2;
	}
	if (refs_alloc_open(vol, &o, &al)) {
		fprintf(stderr, "rb-cslot: %s: no allocator\n", argv[a]);
		return 2;
	}
	w.cap = vol->cmap.count;
	w.s = calloc(w.cap ? w.cap : 1, sizeof(*w.s));
	root = vol->cont_copy ? REFS_ROOT_CONTAINER2 : REFS_ROOT_CONTAINER;
	g = &vol->ck.groots[root];
	memset(&t, 0, sizeof(t));
	t.pc = &vol->pc;
	t.cmap = g->real ? NULL : &vol->cmap;
	t.root = &vol->ck.roots[root];
	t.table_id = g->table_id;
	if (!w.s || refs_tree_iter(&t, row_fn, &w, NULL)) {
		fprintf(stderr, "rb-cslot: %s: container table\n", argv[a]);
		return 2;
	}
	printf("volume 3.%u, cluster %u, %u containers\n", vol->vbr.minor,
	       vol->vbr.cluster_size, al.ncont);
	for (k = 0; k < al.ncont; k++) {
		const struct refs_acont *c = &al.cont[k];
		const struct stored *s = find(&w, c->id);
		u32 p[REFS_CSLOT_WORDS], diff = 0;
		u64 used = refs_alloc_cont_alloc(&al, c->start, c->len);
		bool want = a + 1 >= argc;
		int j;

		for (j = a + 1; j < argc; j++)
			want |= strtoull(argv[j], NULL, 0) == c->id;
		if (!want || !s || !s->have)
			continue;
		/* without IDs: only areas that are set or could be */
		if (a + 1 >= argc && zero(s->w) &&
		    (!c->start || !used || used == c->len))
			continue;
		if (refs_alloc_cslot(&al, dev, &vol->vbr, k, p)) {
			fprintf(stderr, "rb-cslot: container 0x%llx: read\n",
				(unsigned long long)c->id);
			return 2;
		}
		for (i = 0; i < REFS_CSLOT_WORDS; i++)
			diff += p[i] != s->w[i];
		printf("container 0x%llx real 0x%llx allocated %llu ",
		       (unsigned long long)c->id,
		       (unsigned long long)c->start,
		       (unsigned long long)used);
		printf("stored %s: %u/%u words match%s\n",
		       zero(s->w) ? "zero" : "slots",
		       REFS_CSLOT_WORDS - diff, REFS_CSLOT_WORDS,
		       !zero(s->w) && diff ? " MISMATCH" : "");
		if (!zero(s->w) && diff)
			bad = 1;
		if (crcs)
			list_crcs(&al, dev, &vol->vbr, k);
		for (i = 0; !quiet && i < REFS_CSLOT_WORDS; i++)
			printf("  P%-2u stored 0x%08x computed 0x%08x %s\n", i,
			       s->w[i], p[i], p[i] == s->w[i] ? "ok" : "DIFF");
	}
	free(w.s);
	refs_alloc_release(&al);
	refs_volume_close(vol);
	refs_dev_put(dev);
	return bad;
}
