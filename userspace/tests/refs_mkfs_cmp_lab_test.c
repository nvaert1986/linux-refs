// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_cmp_lab_test.c - the structural compare of a mkfs.refs volume
 * against the Windows format captures (spec 040 T074 to T077). Userspace
 * only. The image list comes from REFS_LAB_LIST (lines whose dataset starts
 * with "fmt"); without it the case is skipped. The Windows images are only
 * read and only serve as expected values, never as a source of any value of
 * mkfs.
 *
 * For every capture a volume of the same version, cluster size and
 * partition size is made by the test build (--seed, --time and
 * --min-containers; its values are the shipped ones, Q-100) and both are
 * opened with the reader. Compared: the VBR's fixed fields, the superblock's
 * checkpoint places, both checkpoints (clocks, flags, versions, log
 * position, payload, reference size; the clock and allocator clock of both
 * slots), the objects, the row count of each object's table and its root's
 * index root +0x14 and +0x16, every row of the small tables (0x7, 0x8, 0x9,
 * 0xA, 0x500, 0x501, 0x530) and of the schema table (roots 3 and 9), the
 * 3.14 attestation block, table 0x20's and 0x22's rows and the rows of table
 * 0x21 without a bitmap, and the summary fields of F-WR-096 that are values.
 * Every difference is printed with its class: "fact" (must be equal),
 * "free" (the F-WR-079 free list and the per-volume values of the facts:
 * random values, times, page places, allocated pages and the free counts
 * that follow them, the page value and digest of the attestation block) or
 * "marker" (the label and the end of row 0x520 of a test build,
 * refs_mkfs_testvals). The test fails on a difference of class fact only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_le.h"
#include "refs_mkfs.h"
#include "refs_obj.h"
#include "refs_log.h"
#include "refs_page.h"
#include "refs_user.h"
#include "refs_volume.h"

#define MAX_IMAGES	32
#define MAX_ROWS	2048

struct image {
	char path[4096];
	u64 offset;
	unsigned int minor;
	u32 cluster_size;
	char dataset[32];
};

static struct image images[MAX_IMAGES];
static int nimages = -1;

static int load_list(void)
{
	const char *list = getenv("REFS_LAB_LIST");
	char line[8400], ver[16], rest1[4096], rest2[4096];
	FILE *f;

	if (nimages >= 0)
		return nimages;
	nimages = 0;
	if (!list)
		return 0;
	f = fopen(list, "r");
	if (!f)
		return 0;
	while (nimages < MAX_IMAGES && fgets(line, sizeof(line), f)) {
		struct image *im = &images[nimages];
		unsigned long long off;
		unsigned int major, cs;

		rest1[0] = 0;
		rest2[0] = 0;
		if (sscanf(line, "%4095s %llu %15s %u %31s %4095s %4095s", im->path,
			   &off, ver, &cs, im->dataset, rest1, rest2) >= 5 &&
		    sscanf(ver, "%u.%u", &major, &im->minor) == 2 &&
		    !strncmp(im->dataset, "fmt", 3)) {
			im->offset = off;
			im->cluster_size = cs;
			nimages++;
		}
	}
	fclose(f);
	return nimages;
}

struct cmp {
	struct kunit *test;
	const char *cell;
	u32 fact, free_, marker, open;
	bool as_open;	/* count fact differences as open (RE) for now */
};

static void diff(struct cmp *c, const char *cls, const char *what,
		 unsigned long long win, unsigned long long ours)
{
	if (!strcmp(cls, "fact") && c->as_open)
		cls = "open";
	if (!strcmp(cls, "fact"))
		c->fact++;
	else if (!strcmp(cls, "free"))
		c->free_++;
	else if (!strcmp(cls, "open"))
		c->open++;
	else
		c->marker++;
	printf("        # %s: DIFF [%s] %s: windows 0x%llx, ours 0x%llx\n", c->cell,
	       cls, what, win, ours);
}

static void eq(struct cmp *c, const char *cls, const char *what,
	       unsigned long long a, unsigned long long b)
{
	if (a != b)
		diff(c, cls, what, a, b);
}

#define EQ(c, cls, what, a, b) eq(c, cls, what, (unsigned long long)(a), \
				  (unsigned long long)(b))

struct rows {
	u32 n;
	struct {
		u8 key[40];
		u16 klen;
		u8 *val;
		u32 vlen;
		u16 flags;
	} r[MAX_ROWS];
};

static int grab(void *ctx, const struct refs_row *row)
{
	struct rows *rs = ctx;

	if (rs->n >= MAX_ROWS || row->key_len > 40)
		return -E2BIG;
	memcpy(rs->r[rs->n].key, row->key, row->key_len);
	rs->r[rs->n].klen = row->key_len;
	rs->r[rs->n].val = malloc(row->val_len ? row->val_len : 1);
	memcpy(rs->r[rs->n].val, row->val, row->val_len);
	rs->r[rs->n].vlen = row->val_len;
	rs->r[rs->n].flags = row->flags;
	rs->n++;
	return 0;
}

static void rows_free(struct rows *rs)
{
	u32 i;

	for (i = 0; i < rs->n; i++)
		free(rs->r[i].val);
	rs->n = 0;
}

static int load_obj(struct refs_volume *vol, u64 id, struct rows *rs,
		    struct refs_tree_info *info)
{
	struct refs_object o;
	struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap };
	int ret = refs_obj_lookup(vol, id, &o);

	if (ret)
		return ret;
	t.root = &o.root;
	t.table_id = id;
	rs->n = 0;
	return refs_tree_iter(&t, grab, rs, info);
}

struct objlist {
	u64 id[32];
	u32 n;
};

static int collect_obj(void *ctx, const struct refs_object *o)
{
	struct objlist *l = ctx;

	if (l->n < 32)
		l->id[l->n++] = o->id;
	return 0;
}

/* Row 0x520 of 0x500/0x501 (F-WR-108): the two times, the test build's marker */
static const char *volinfo_cls(u32 off)
{
	if ((off >= 0x90 && off < 0x98) || (off >= 0xA0 && off < 0xA8))
		return "free";
	if (off >= 448 - 16)
		return "marker";
	return "fact";
}

static void cmp_rows(struct cmp *c, const char *tbl, u64 id, struct rows *a,
		     struct rows *b)
{
	char what[80];
	u32 i, k;

	snprintf(what, sizeof(what), "%s row count", tbl);
	EQ(c, "fact", what, a->n, b->n);
	for (i = 0; i < a->n && i < b->n; i++) {
		/* the label of a test build is its marker */
		bool label = (id == 0x500 || id == 0x501) && i == 0;

		snprintf(what, sizeof(what), "%s row %u key", tbl, i);
		if (a->r[i].klen != b->r[i].klen ||
		    memcmp(a->r[i].key, b->r[i].key, a->r[i].klen))
			diff(c, "fact", what, refs_le64(a->r[i].key),
			     refs_le64(b->r[i].key));
		snprintf(what, sizeof(what), "%s row %u flags", tbl, i);
		EQ(c, "fact", what, a->r[i].flags, b->r[i].flags);
		snprintf(what, sizeof(what), "%s row %u value length", tbl, i);
		EQ(c, label ? "marker" : "fact", what, a->r[i].vlen, b->r[i].vlen);
		if (a->r[i].vlen != b->r[i].vlen ||
		    !memcmp(a->r[i].val, b->r[i].val, a->r[i].vlen))
			continue;
		if (label) {
			snprintf(what, sizeof(what), "%s row %u label", tbl, i);
			diff(c, "marker", what, 0, 0);
			continue;
		}
		/* one line per differing 8-byte word, with its class */
		for (k = 0; k < a->r[i].vlen; k++) {
			const char *cls = (id == 0x500 || id == 0x501) && i == 1 ?
					  volinfo_cls(k) : "fact";

			u32 w = k & ~7U;

			if (a->r[i].val[k] == b->r[i].val[k])
				continue;
			snprintf(what, sizeof(what), "%s row %u value +0x%x", tbl, i, w);
			if (w + 8 <= a->r[i].vlen)
				diff(c, cls, what, refs_le64(a->r[i].val + w),
				     refs_le64(b->r[i].val + w));
			else
				diff(c, cls, what, a->r[i].val[k], b->r[i].val[k]);
			k |= 7;
		}
	}
}

/* The small tables: every row, key, flags and value */
static void cmp_small(struct cmp *c, struct refs_volume *w, struct refs_volume *m,
		      u64 id)
{
	struct rows *a = calloc(1, sizeof(*a)), *b = calloc(1, sizeof(*b));
	char tbl[32];

	snprintf(tbl, sizeof(tbl), "0x%llx", (unsigned long long)id);
	if (load_obj(w, id, a, NULL) || load_obj(m, id, b, NULL))
		diff(c, "fact", "table unreadable", id, id);
	else
		cmp_rows(c, tbl, id, a, b);
	rows_free(a);
	rows_free(b);
	free(a);
	free(b);
}

/* A global table of the checkpoint (roots 3 and 9: the schema table) */
static int load_root(struct refs_volume *vol, u32 idx, struct rows *rs)
{
	struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap };

	if (idx >= vol->ck.nroots || !vol->ck.groots)
		return -EINVAL;
	t.root = &vol->ck.roots[idx];
	t.table_id = vol->ck.groots[idx].table_id;
	rs->n = 0;
	return refs_tree_iter(&t, grab, rs, NULL);
}

static void cmp_schema(struct cmp *c, struct refs_volume *w, struct refs_volume *m)
{
	static const u32 idx[2] = { 3, 9 };
	u32 i;

	for (i = 0; i < 2; i++) {
		struct rows *a = calloc(1, sizeof(*a)), *b = calloc(1, sizeof(*b));
		char tbl[32];

		snprintf(tbl, sizeof(tbl), "root %u", idx[i]);
		if (load_root(w, idx[i], a) || load_root(m, idx[i], b))
			diff(c, "fact", "schema table unreadable", idx[i], idx[i]);
		else
			cmp_rows(c, tbl, 0, a, b);
		rows_free(a);
		rows_free(b);
		free(a);
		free(b);
	}
}

/* The data block of container table roots 7 and 8 (F-CONT-019), byte for byte */
static void cmp_cont_roots(struct cmp *c, struct refs_volume *w,
			   struct refs_volume *m)
{
	static const u32 idx[2] = { 7, 8 };
	u32 i, k;

	for (i = 0; i < 2; i++) {
		struct refs_tree tw = { .pc = &w->pc };
		struct refs_tree tm = { .pc = &m->pc };
		struct refs_page *pw = NULL, *pm = NULL;
		char what[48];

		tw.root = &w->ck.roots[idx[i]];
		tw.table_id = w->ck.groots[idx[i]].table_id;
		tm.root = &m->ck.roots[idx[i]];
		tm.table_id = m->ck.groots[idx[i]].table_id;
		if (refs_tree_root(&tw, &pw) || refs_tree_root(&tm, &pm)) {
			diff(c, "fact", "container table root unreadable", idx[i], 0);
		} else {
			for (k = 0x78; k < 0x78 + 0xC8; k += 8) {
				if (refs_le64(pw->data + k) == refs_le64(pm->data + k))
					continue;
				snprintf(what, sizeof(what),
					 "container root %u block +0x%x", idx[i],
					 k - 0x78);
				diff(c, "fact", what, refs_le64(pw->data + k),
				     refs_le64(pm->data + k));
			}
		}
		if (pw)
			refs_page_put(pw);
		if (pm)
			refs_page_put(pm);
	}
}

/*
 * The other global tables of a fresh volume: root 6 (block reference
 * counts) and root 10 hold no row; root 11 (integrity state, table 0x0F)
 * holds one whole-volume row (F-WR-112): its rows and its root page from
 * the index root on, byte for byte (the page header holds the volume's
 * value, the clock and the places)
 */
static void cmp_globals(struct cmp *c, struct refs_volume *w, struct refs_volume *m)
{
	static const u32 g[] = { 6, 10, 11 };
	/*
	 * 3.4 above 10 GiB: Windows writes three rows at 40 GiB and where the
	 * form starts is H (F-WR-112); mkfs writes the one-row form, open
	 */
	bool big34 = w->vbr.minor == 4 &&
		     w->vbr.clusters * (u64)w->vbr.cluster_size > (10ULL << 30);
	u32 i, k;

	for (i = 0; i < ARRAY_SIZE(g); i++) {
		c->as_open = big34 && g[i] == 11;
		struct rows *a = calloc(1, sizeof(*a)), *b = calloc(1, sizeof(*b));
		char tbl[32];

		snprintf(tbl, sizeof(tbl), "root %u", g[i]);
		if (load_root(w, g[i], a) || load_root(m, g[i], b))
			diff(c, "fact", "global table unreadable", g[i], g[i]);
		else
			cmp_rows(c, tbl, 0, a, b);
		rows_free(a);
		rows_free(b);
		free(a);
		free(b);
	}
	c->as_open = big34;
	{
		struct refs_tree tw = { .pc = &w->pc, .cmap = &w->cmap };
		struct refs_tree tm = { .pc = &m->pc, .cmap = &m->cmap };
		struct refs_page *pw = NULL, *pm = NULL;
		char what[48];

		tw.root = &w->ck.roots[11];
		tw.table_id = 0x0F;
		tm.root = &m->ck.roots[11];
		tm.table_id = 0x0F;
		if (refs_tree_root(&tw, &pw) || refs_tree_root(&tm, &pm)) {
			diff(c, "fact", "root 11 page unreadable", 0, 0);
		} else {
			for (k = REFS_HDR_SIZE; k < pw->size && k < pm->size; k += 4) {
				if (refs_le32(pw->data + k) == refs_le32(pm->data + k))
					continue;
				snprintf(what, sizeof(what), "root 11 page +0x%x", k);
				diff(c, "fact", what, refs_le32(pw->data + k),
				     refs_le32(pm->data + k));
			}
		}
		if (pw)
			refs_page_put(pw);
		if (pm)
			refs_page_put(pm);
	}
	c->as_open = false;
}

/* Index root +0x14 and +0x16 of an object's table root (F-BTREE-065) */
static void cmp_root16(struct cmp *c, struct refs_volume *w, struct refs_volume *m,
		       u64 id)
{
	struct refs_object ow, om;
	struct refs_page *pw = NULL, *pm = NULL;
	char what[64];

	if (refs_obj_lookup(w, id, &ow) || refs_obj_lookup(m, id, &om) ||
	    refs_page_read(&w->pc, &w->cmap, &ow.root, id, REFS_PAGE_ROOT, &pw) ||
	    refs_page_read(&m->pc, &m->cmap, &om.root, id, REFS_PAGE_ROOT, &pm)) {
		diff(c, "fact", "table root unreadable", id, id);
		goto out;
	}
	snprintf(what, sizeof(what), "0x%llx root +0x14", (unsigned long long)id);
	EQ(c, "fact", what, refs_le16(pw->data + REFS_HDR_SIZE + 0x14),
	   refs_le16(pm->data + REFS_HDR_SIZE + 0x14));
	snprintf(what, sizeof(what), "0x%llx root +0x16", (unsigned long long)id);
	EQ(c, "fact", what, refs_le16(pw->data + REFS_HDR_SIZE + 0x16),
	   refs_le16(pm->data + REFS_HDR_SIZE + 0x16));
out:
	if (pw)
		refs_page_put(pw);
	if (pm)
		refs_page_put(pm);
}

/* The clock (+0x60) and allocator clock (+0x68) of both slots (F-WR-105) */
static void cmp_clocks(struct cmp *c, struct refs_volume *w, struct refs_volume *m)
{
	u8 a[16], b[16];
	char what[64];
	int i;

	for (i = 0; i < 2; i++) {
		if (refs_dev_read(w->dev, w->sb.ckpt_lcn[i] * w->vbr.cluster_size + 0x60,
				  a, 16) ||
		    refs_dev_read(m->dev, m->sb.ckpt_lcn[i] * m->vbr.cluster_size + 0x60,
				  b, 16)) {
			diff(c, "fact", "checkpoint unreadable", i, i);
			continue;
		}
		snprintf(what, sizeof(what), "checkpoint slot %d clock", i);
		EQ(c, "fact", what, refs_le64(a), refs_le64(b));
		snprintf(what, sizeof(what), "checkpoint slot %d allocator clock", i);
		EQ(c, "fact", what, refs_le64(a + 8), refs_le64(b + 8));
	}
}

/*
 * The log control blocks (F-LOG-003, F-LOG-004, F-LOG-008, F-LOG-009), the
 * first 4 KiB of each, word by word. Free: +0x04 (the volume signature),
 * the log GUID (+0x10 and in the area), the checksum, the area's two LSNs
 * (the log position, F-WR-079); every other word is a fact (record header
 * +0x34 and the log range in 4 KiB blocks since F-LOG-004 and F-LOG-009 of
 * 2026-12-03)
 */
static const char *ctl_cls(u32 off, u32 area)
{
	if (off == 0x04 || (off >= 0x10 && off < 0x20) ||
	    (off >= 0x80 && off < 0x88) ||
	    (off >= area + 0x18 && off < area + 0x38))
		return "free";
	return "fact";
}

static void cmp_ctl(struct cmp *c, struct refs_volume *w, struct refs_volume *m)
{
	struct refs_log_info lw, lm;
	u8 a[4096], b[4096];
	u32 area = w->vbr.minor == 14 ? 0xB8 : 0xB0, k;
	char what[64];
	int i;

	if (refs_log_find(w, &lw) || refs_log_find(m, &lm)) {
		diff(c, "fact", "log not found", 0, 0);
		return;
	}
	for (i = 0; i < 2; i++) {
		if (refs_dev_read(w->dev, lw.control[i] * w->vbr.cluster_size, a,
				  sizeof(a)) ||
		    refs_dev_read(m->dev, lm.control[i] * m->vbr.cluster_size, b,
				  sizeof(b))) {
			diff(c, "fact", "log control block unreadable", i, i);
			continue;
		}
		for (k = 0; k < sizeof(a); k += 4) {
			if (refs_le32(a + k) == refs_le32(b + k))
				continue;
			snprintf(what, sizeof(what), "log control block %d +0x%x",
				 i, k);
			diff(c, ctl_cls(k, area), what, refs_le32(a + k),
			     refs_le32(b + k));
		}
	}
}

/*
 * The 3.14 attestation block (F-WR-107): every byte but the page value
 * (+0x0C, from the superblock GUID) and the digest (+0x98)
 */
static void cmp_attest(struct cmp *c, struct refs_volume *w, struct refs_volume *m)
{
	u32 cs = w->vbr.cluster_size, k;
	u8 *a = malloc(cs), *b = malloc(cs);
	char what[64];

	if (!a || !b || refs_dev_read(w->dev, 3ULL * cs, a, cs) ||
	    refs_dev_read(m->dev, 3ULL * cs, b, cs)) {
		diff(c, "fact", "attestation block unreadable", 0, 0);
		goto out;
	}
	for (k = 0; k < cs; k++) {
		bool fr = (k >= 0x0C && k < 0x10) || (k >= 0x98 && k < 0xA0);

		if (a[k] == b[k])
			continue;
		snprintf(what, sizeof(what), "attestation +0x%x", k);
		diff(c, fr ? "free" : "fact", what, a[k], b[k]);
		k |= 3;
	}
out:
	free(a);
	free(b);
}

static void cmp_alloc(struct cmp *c, struct refs_volume *w, struct refs_volume *m)
{
	struct refs_alloc *aw = calloc(1, sizeof(*aw)), *am = calloc(1, sizeof(*am));
	int t;
	u32 i;
	char what[80];

	if (refs_alloc_open(w, NULL, aw) || refs_alloc_open(m, NULL, am)) {
		diff(c, "fact", "allocator tables unreadable", 0, 0);
		goto out;
	}
	for (t = 0; t < REFS_AT_COUNT; t++) {
		u32 nw = 0, nm = 0;

		for (i = 0; i < aw->t[t].n; i++)
			nw += t != REFS_AT_MEDIUM || !aw->t[t].rows[i].bm;
		for (i = 0; i < am->t[t].n; i++)
			nm += t != REFS_AT_MEDIUM || !am->t[t].rows[i].bm;
		/*
		 * table 0x21: rows without bitmap (the bitmap rows follow the
		 * free choice of which containers hold pages)
		 */
		snprintf(what, sizeof(what), "table %d rows (no bitmap for 0x21)", t);
		EQ(c, t == REFS_AT_MEDIUM ? "free" : "fact", what, nw, nm);
		if (t != REFS_AT_MEDIUM && nw == nm) {
			for (i = 0; i < nw; i++) {
				const struct refs_arow *x = &aw->t[t].rows[i];
				const struct refs_arow *y = &am->t[t].rows[i];

				snprintf(what, sizeof(what), "table %d row %u start", t, i);
				EQ(c, "fact", what, x->start, y->start);
				snprintf(what, sizeof(what), "table %d row %u len", t, i);
				EQ(c, "fact", what, x->len, y->len);
			}
		}
	}
	/*
	 * the summary values of table 0x21 (F-WR-096): total, reserve bases and
	 * the zone list; the free count and the metadata count follow the pages
	 */
	{
		const u8 *p = aw->area[REFS_AT_MEDIUM].b, *q = am->area[REFS_AT_MEDIUM].b;
		u32 off;

		EQ(c, "fact", "0x21 area length", aw->area[REFS_AT_MEDIUM].len,
		   am->area[REFS_AT_MEDIUM].len);
		for (off = 0; off + 8 <= aw->area[REFS_AT_MEDIUM].len &&
		     off + 8 <= am->area[REFS_AT_MEDIUM].len && off < 0x100; off += 8) {
			bool follow = off == 0x10 || off == 0x20;

			snprintf(what, sizeof(what), "0x21 area +0x%x", off);
			EQ(c, follow ? "free" : "fact", what, refs_le64(p + off),
			   refs_le64(q + off));
		}
	}
out:
	refs_alloc_release(aw);
	refs_alloc_release(am);
	free(aw);
	free(am);
}

static void cmp_vols(struct cmp *c, struct refs_volume *w, struct refs_volume *m)
{
	struct objlist ow = {}, om = {};
	u32 i;
	char what[80];

	EQ(c, "fact", "vbr major", w->vbr.major, m->vbr.major);
	EQ(c, "fact", "vbr minor", w->vbr.minor, m->vbr.minor);
	EQ(c, "fact", "vbr flags", w->vbr.flags, m->vbr.flags);
	EQ(c, "fact", "vbr csum type", w->vbr.csum_type, m->vbr.csum_type);
	EQ(c, "fact", "vbr cluster size", w->vbr.cluster_size, m->vbr.cluster_size);
	EQ(c, "fact", "vbr sector size", w->vbr.sector_size, m->vbr.sector_size);
	EQ(c, "fact", "vbr clusters", w->vbr.clusters, m->vbr.clusters);
	EQ(c, "fact", "vbr container size", w->vbr.container_size, m->vbr.container_size);
	EQ(c, "free", "vbr serial", w->vbr.serial, m->vbr.serial);
	EQ(c, "fact", "superblock checkpoint 0", w->sb.ckpt_lcn[0], m->sb.ckpt_lcn[0]);
	EQ(c, "fact", "superblock checkpoint 1", w->sb.ckpt_lcn[1], m->sb.ckpt_lcn[1]);
	EQ(c, "free", "page value", w->sb.volsig, m->sb.volsig);
	EQ(c, "fact", "checkpoint flags", w->ck.flags, m->ck.flags);
	EQ(c, "fact", "checkpoint fmt major", w->ck.fmt_major, m->ck.fmt_major);
	EQ(c, "fact", "checkpoint fmt minor", w->ck.fmt_minor, m->ck.fmt_minor);
	EQ(c, "fact", "checkpoint ref size", w->ck.ref_size, m->ck.ref_size);
	EQ(c, "fact", "checkpoint clock", w->ck.clock, m->ck.clock);
	EQ(c, "fact", "checkpoint other clock", w->ck.other_clock, m->ck.other_clock);
	cmp_clocks(c, w, m);
	EQ(c, "free", "checkpoint log position", w->ck.log_lsn, m->ck.log_lsn);
	EQ(c, "fact", "checkpoint payload length", w->ck.pl_len, m->ck.pl_len);
	EQ(c, "fact", "checkpoint payload offset", w->ck.pl_off, m->ck.pl_off);
	EQ(c, "fact", "containers", w->cmap.n, m->cmap.n);
	refs_obj_iter(w, collect_obj, &ow);
	refs_obj_iter(m, collect_obj, &om);
	EQ(c, "fact", "object count", ow.n, om.n);
	for (i = 0; i < ow.n && i < om.n; i++) {
		struct rows *a = calloc(1, sizeof(*a)), *b = calloc(1, sizeof(*b));
		struct refs_tree_info ia = {}, ib = {};

		snprintf(what, sizeof(what), "object %u id", i);
		EQ(c, "fact", what, ow.id[i], om.id[i]);
		/* 0x7, 0x8 and 0x530 pieces and the records are compared below */
		if (!load_obj(w, ow.id[i], a, &ia) && !load_obj(m, om.id[i], b, &ib)) {
			snprintf(what, sizeof(what), "0x%llx rows",
				 (unsigned long long)ow.id[i]);
			EQ(c, "fact", what, a->n, b->n);
			snprintf(what, sizeof(what), "0x%llx schema",
				 (unsigned long long)ow.id[i]);
			EQ(c, "fact", what, ia.schema, ib.schema);
		}
		rows_free(a);
		rows_free(b);
		free(a);
		free(b);
		if (ow.id[i] == om.id[i])
			cmp_root16(c, w, m, ow.id[i]);
	}
	{
		static const u64 small[] = { 0x7, 0x8, 0x500, 0x501, 0x530, 0x9, 0xA };

		for (i = 0; i < ARRAY_SIZE(small); i++)
			cmp_small(c, w, m, small[i]);
	}
	cmp_schema(c, w, m);
	cmp_globals(c, w, m);
	cmp_cont_roots(c, w, m);
	if (w->vbr.minor == 14)
		cmp_attest(c, w, m);
	cmp_ctl(c, w, m);
	cmp_alloc(c, w, m);
}

static void one(struct kunit *test, const struct image *im)
{
	struct refs_dev *file = NULL, *dev = NULL;
	struct refs_volume *win = NULL, *mine = NULL;
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in;
	struct refs_dev *out = NULL;
	char path[] = "/tmp/mkfs-cmp-XXXXXX", err[512], sz[32], cs[16];
	char ver[8], mc[8];
	const char *const argv[] = { "mkfs.refs", "-V", ver, "-c", cs, "--size", sz,
			       "--seed", "3", "--time", "133000000000000000", "-q",
			       "--min-containers", mc, path, NULL };
	struct stat st;
	struct cmp c = {};
	char cell[64];
	struct refs_dev *rd = NULL;
	unsigned long long size;
	char *const *av;
	int fd, bret, ret;

	snprintf(cell, sizeof(cell), "3.%u %u %s", im->minor, im->cluster_size,
		 strstr(im->path, "EXP-") ? strstr(im->path, "EXP-") : "");
	c.test = test;
	c.cell = cell;
	KUNIT_ASSERT_EQ(test, stat(im->path, &st), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(im->path, &file), 0);
	KUNIT_ASSERT_EQ(test, refs_slicedev_create(file, 0, &dev), 0);
	if (refs_volume_open(dev, NULL, &win)) {
		refs_dev_put(dev);
		KUNIT_ASSERT_EQ(test, refs_slicedev_create(file, im->offset, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &win), 0);
	}
	fd = mkstemp(path);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	close(fd);
	unlink(path);
	snprintf(ver, sizeof(ver), "3.%u", im->minor);
	snprintf(cs, sizeof(cs), "%u", im->cluster_size);
	size = (unsigned long long)st.st_size - im->offset;
	snprintf(sz, sizeof(sz), "%llu", size);
	snprintf(mc, sizeof(mc), "%llu", (size >> 26) < 18 ? size >> 26 : 18ULL);
	refs_mkfs_testvals_enable();
	av = (char *const *)argv;
	ret = refs_mkfs_opts_parse(15, av, &o, err, sizeof(err));
	KUNIT_ASSERT_EQ(test, ret, 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_dev_check(&o, NULL, &t, err, sizeof(err)), 0);
	in.minor = o.minor;
	in.target_bytes = t.bytes;
	in.cluster_size = o.cluster_size;
	in.sector_size = t.sector_size;
	in.min_containers = o.min_containers;
	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_compute(&in, &l), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_dev_open(&t, &out, err, sizeof(err)), 0);
	bret = refs_mkfs_build_dev(&o, &t, &l, out, err, sizeof(err));
	if (bret)
		printf("        # %s: build failed: %s\n", cell, err);
	KUNIT_ASSERT_EQ(test, bret, 0);
	refs_dev_put(out);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &rd), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(rd, NULL, &mine), 0);
	cmp_vols(&c, win, mine);
	printf("        # %s: %u fact, %u free-list, %u marker, %u open (RE) differences\n",
	       cell, c.fact, c.free_, c.marker, c.open);
	KUNIT_EXPECT_EQ(test, c.fact, 0);
	refs_volume_close(mine);
	refs_dev_put(rd);
	refs_mkfs_layout_free(&l);
	refs_volume_close(win);
	refs_dev_put(dev);
	unlink(path);
	refs_mkfs_testvals_disable();
}

static void cmp_grid(struct kunit *test)
{
	int i;

	if (load_list() <= 0)
		kunit_skip(test, "no REFS_LAB_LIST with fmt images");
	for (i = 0; i < nimages; i++)
		one(test, &images[i]);
}

static struct kunit_case cmp_cases[] = {
	KUNIT_CASE(cmp_grid),
	{}
};

static struct kunit_suite cmp_suite = {
	.name = "refs_mkfs_cmp_lab",
	.test_cases = cmp_cases,
};

kunit_test_suite(cmp_suite);
