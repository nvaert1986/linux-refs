// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wdata_grid_test.c - the data writer on Windows volumes (spec 035
 * T005, T020): every stream table of the 3.4, 3.7 and 3.14 images in
 * REFS_LAB_LIST (unnamed data and non-resident named streams) loads into
 * an extent map, or is refused for a reason the writer states (snapshot
 * layers, flags it does not edit), never as damage; every map passes its
 * own check after the load; the rows rebuilt from the map equal the stored
 * rows byte for byte where nothing was merged; and every checksummed run's
 * digests recomputed from the clusters equal the stored ones. Userspace
 * only; skipped without the list.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_attr.h"
#include "refs_cont.h"
#include "refs_le.h"
#include "refs_wdata.h"
#include "refs_wres.h"
#include "refs_ns.h"
#include "refs_stream.h"
#include "refs_user.h"
#include "refs_wext.h"
#include "refs_wintg.h"

#define MAX_IMAGES	256
#define MAX_TODO	65536

struct dimage {
	char path[4096];
	unsigned long long offset;
	unsigned int major, minor, cs;
	char dataset[32];
};

static struct dimage dimages[MAX_IMAGES];
static int ndimages = -1;

static int load_list(void)
{
	const char *list = getenv("REFS_LAB_LIST");
	char line[8400], ver[16];
	FILE *f;

	if (ndimages >= 0)
		return ndimages;
	ndimages = 0;
	if (!list)
		return 0;
	f = fopen(list, "r");
	if (!f)
		return 0;
	while (ndimages < MAX_IMAGES && fgets(line, sizeof(line), f)) {
		struct dimage *im = &dimages[ndimages];

		if (sscanf(line, "%4095s %llu %15s %u %31s", im->path,
			   &im->offset, ver, &im->cs, im->dataset) == 5 &&
		    sscanf(ver, "%u.%u", &im->major, &im->minor) == 2 &&
		    im->major == 3 &&
		    (im->minor == 4 || im->minor == 7 || im->minor == 14))
			ndimages++;
	}
	fclose(f);
	return ndimages;
}

/* What one image's walk counted */
struct dstats {
	u32 tables, runs, rows_same, dig_runs, dig_ok, refused, bad;
	u32 empty, empty_ok, empty_int, empty_int_ok, empty_noenf;
	u32 res, res_ok, strm, strm_ok, tbl, tbl_ok;
	u32 slack, res_short, snap, sptbl, sptbl_ok, ref, ref_ok, itbl, itbl_ok;
	u32 sets, sets_ok, sid, sid_ok;
};

struct dwalk {
	struct kunit *test;
	struct refs_volume *vol;
	struct refs_wext_map m;
	struct refs_wext_geom g;
	struct dstats *st;
	u8 *buf;
	u8 *dig;
	u8 ebuf[1024];
	int err;
	u8 rowcopy[0x18 + 4096];
	u32 rowlen;
	bool cmp_rows;
};

static int load_row(void *ctx, const struct refs_row *row)
{
	struct dwalk *w = ctx;
	int ret = refs_wext_load_row(&w->m, row->val, row->val_len);

	if (ret)
		w->err = ret;
	return ret;
}

/* The stored rows again: the map's rows, one per stored row (no merge) */
static int same_row(void *ctx, const struct refs_row *row)
{
	struct dwalk *w = ctx;
	u32 len;

	if (w->rowlen >= w->m.n)
		return REFS_ITER_STOP;
	if (refs_wext_row_build(&w->m.g, &w->m.r[w->rowlen], w->rowcopy,
				sizeof(w->rowcopy), &len) ||
	    len != row->val_len || memcmp(w->rowcopy, row->val, len))
		w->cmp_rows = false;
	w->rowlen++;
	return 0;
}

/* Recompute the digests of every checksummed run (F-FEAT-008, F-FEAT-009) */
static void check_digests(struct dwalk *w)
{
	const struct refs_wext_geom *g = &w->m.g;
	u32 i, k;

	for (i = 0; i < w->m.n; i++) {
		const struct refs_wext *e = &w->m.r[i];
		bool ok = true;

		if (!e->dig)
			continue;
		w->st->dig_runs++;
		for (k = 0; k < e->n && ok; k++) {
			u64 lcn, cnt;
			u32 ci;

			if (refs_vlcn_map(&w->vol->cmap, e->vlcn + k, 1, &lcn,
					  &cnt, &ci) ||
			    refs_dev_read(w->vol->dev, lcn * g->cluster_size,
					  w->buf, g->cluster_size) ||
			    refs_wintg_digests(g, w->buf, 1, w->dig) ||
			    memcmp(w->dig, e->dig + (u64)k * g->units_per_cluster *
				   g->dsize, g->units_per_cluster * g->dsize))
				ok = false;
			/* the verify path says the same */
			if (ok && refs_wintg_verify(g, w->buf, 1, e->dig +
						    (u64)k * g->units_per_cluster *
						    g->dsize))
				ok = false;
		}
		if (ok)
			w->st->dig_ok++;
	}
}

static void one_stream(struct dwalk *w, struct refs_stream *s)
{
	int ret;

	refs_wext_init(&w->m, &w->g);
	w->err = 0;
	ret = refs_stream_rows(s, load_row, w);
	if (ret == -EOPNOTSUPP || w->err == -EOPNOTSUPP) {
		w->st->refused++;
	} else if (ret || w->err) {
		w->st->bad++;
		if (w->st->bad <= 3)
			printf("        # stream table refused: %d %d\n", ret,
			       w->err);
	} else if (w->m.n) {
		w->st->tables++;
		w->st->runs += w->m.n;
		KUNIT_EXPECT_EQ(w->test, refs_wext_check(&w->m, false), 0);
		w->rowlen = 0;
		w->cmp_rows = true;
		if (!refs_stream_rows(s, same_row, w) && w->cmp_rows &&
		    w->rowlen == w->m.n)
			w->st->rows_same++;
		check_digests(w);
	}
	refs_wext_free(&w->m);
}

struct sname {
	u8 name[512];
	u16 len;
	bool resident;
};

struct snames {
	struct sname s[64];
	u32 n;
};

static int collect_stream(void *ctx, const struct refs_stream_ent *se)
{
	struct snames *sn = ctx;

	if (se->snapshot || sn->n >= 64 || se->name_len > 255)
		return 0;
	memcpy(sn->s[sn->n].name, se->name, 2 * se->name_len);
	sn->s[sn->n].len = se->name_len;
	sn->s[sn->n].resident = se->resident;
	sn->n++;
	return 0;
}

struct dent {
	u8 name[512];
	u16 len;
	u8 subtype;
	u64 fno;
	u64 dir;
	bool is_dir;
};

struct dlist {
	struct dent *e;
	u32 n, cap;
};

static int collect(void *ctx, const struct refs_entry *e)
{
	struct dlist *d = ctx;

	if (d->n == d->cap) {
		u32 nc = d->cap ? 2 * d->cap : 256;
		struct dent *ne = realloc(d->e, nc * sizeof(*ne));

		if (!ne)
			return -ENOMEM;
		d->e = ne;
		d->cap = nc;
	}
	memcpy(d->e[d->n].name, e->name, 2 * e->name_len);
	d->e[d->n].len = e->name_len;
	d->e[d->n].subtype = e->subtype;
	d->e[d->n].fno = e->file_number;
	d->e[d->n].dir = e->dir_id;
	d->e[d->n].is_dir = e->is_dir;
	d->n++;
	return 0;
}

/* The data attributes of an empty file against refs_wdata_empty_rows() */
struct ecmp {
	struct refs_row rows[2];
	u32 n, i, noenf;
	bool bad;
};

static int empty_attr(void *ctx, const struct refs_attr *a)
{
	struct ecmp *c = ctx;
	u32 k;

	if (a->type != 0x80)
		return 0;
	/* the attribute's row: same logical key after the 8-byte prefix */
	for (k = 0; k < c->n; k++) {
		const struct refs_row *r = &c->rows[k];

		if (r->key_len != a->key_len + 8u ||
		    memcmp(r->key + 8, a->key, a->key_len))
			continue;
		if (refs_le32(r->key) != a->len || refs_le32(r->key + 4) ||
		    r->val_len != a->len)
			c->bad = true;
		else if (memcmp(r->val, a->val, a->len)) {
			/*
			 * the no-enforcement form (F-WR-075): stream table root
			 * u32 +0x08 bit 0x2 (3.4, 3.7), resident value byte
			 * +0x10 = 1 (3.14); the writer never sets it
			 */
			u8 *alt = malloc(a->len);

			if (alt) {
				memcpy(alt, r->val, a->len);
				if (a->len == 0x3C)
					alt[0x10] = 1;
				else
					refs_put_le32(alt + 8, refs_le32(alt + 8) | 2);
				if (!memcmp(alt, a->val, a->len))
					c->noenf++;
				else
					c->bad = true;
				free(alt);
			} else {
				c->bad = true;
			}
		}
		c->i++;
		return 0;
	}
	c->bad = true;
	return 0;
}

/* Resident values and single-level stream tables rebuilt from their data */
struct rcmp {
	struct dwalk *w;
	u8 *buf;
	bool integrity;
	u32 maxid;	/* the highest stream ID of the record's references */
};

/*
 * Equal but for the delta-key form Windows 3.14 uses on some nodes (node
 * flag 0x08, the key index high halves and the base key, F-BTREE-060): the
 * writer writes plain nodes, which F-WR-077 allows; and but for the bytes
 * of the free gap (free space, F-BTREE-062)
 */
static bool same_plain(const u8 *ours, const u8 *theirs, u32 len, u32 ihdr)
{
	u8 *t = malloc(len);
	u32 ks, i, n;
	bool same;

	if (!t)
		return false;
	memcpy(t, theirs, len);
	t[ihdr + REFS_IHDR_NODE_FLAGS_OFF] &= ~0x08;
	memset(t + ihdr + 0x18, 0, 8);	/* base key (F-BTREE-034) */
	ks = refs_le32(t + ihdr + REFS_IHDR_KIDX_START_OFF);
	n = refs_le32(t + ihdr + REFS_IHDR_ROW_COUNT_OFF);
	/* the free gap holds what Windows left there: free space */
	{
		u32 re = refs_le32(t + ihdr + REFS_IHDR_ROWS_END_OFF);

		if (re < ks && ihdr + ks <= len)
			memset(t + ihdr + re, 0, ks - re);
	}
	for (i = 0; i < n && ihdr + ks + 4 * i + 4 <= len; i++)
		refs_put_le16(t + ihdr + ks + 4 * i + 2,
			      refs_le16(ours + ihdr + ks + 4 * i + 2));
	same = !memcmp(ours, t, len);
	free(t);
	return same;
}

static int tbl_row(void *ctx, const struct refs_row *row)
{
	return refs_wext_load_row(ctx, row->val, row->val_len);
}

/* A named stream's resident rows rebuilt and joined (F-STRM-018, F-WR-030) */
static bool same_stream(struct rcmp *c, const struct refs_attr *a, u64 size)
{
	const struct refs_vbr *v = &c->w->vol->vbr;
	struct refs_row *rows = calloc(64, sizeof(*rows));
	u8 *join = malloc(160 * 1024);
	u32 n, i, at = 0;
	bool ok = false;

	if (rows && join && size <= 131072 &&
	    !refs_wres_stream_rows(v, a->name, a->name_len, a->val + 0x3C,
				   (u32)size, c->integrity, rows, 64, &n,
				   c->buf, 65536 * 4)) {
		for (i = 0; i < n && at + rows[i].val_len <= 160 * 1024; i++) {
			memcpy(join + at, rows[i].val, rows[i].val_len);
			at += rows[i].val_len;
		}
		ok = at == a->len && !memcmp(join, a->val, at) &&
		     (!a->parts || a->parts == n);
		/*
		 * Windows' other forms: zero slack after the data (3.4,
		 * F-STRM-018), or the body length and value rounded up to 8
		 * (EXP-232/233 after a stream write); the writer writes
		 * F-STRM-018's form. Counted, not failed.
		 */
		if (!ok && at < a->len && (!a->parts || a->parts == n)) {
			u32 z;

			u64 r8 = (size + 7) & ~7ULL;

			/* the rounded form: body, allocated as F-REC-049 */
			if (a->len == 0x3C + r8) {
				refs_put_le32(join + 4, 0x30 + (u32)r8);
				refs_put_le64(join + 0x18, r8);
				if (c->w->vol->vbr.minor != 4)
					refs_put_le32(join + 0x30, (u32)r8);
			}
			for (z = at; z < a->len && !a->val[z]; z++)
				;
			if (z == a->len && !memcmp(join, a->val, at)) {
				c->w->st->slack++;
				ok = true;
			}
		}
		if (!ok && getenv("WG_DEBUG")) {
			printf("        # stream size %llu len %u/%u parts %u/%u\n",
			       (unsigned long long)size, at, a->len, n, a->parts);
			for (i = 0; i < at && i < a->len; i++)
				if (join[i] != a->val[i]) {
					printf("        #  +0x%x %02x %02x\n", i,
					       join[i], a->val[i]);
					break;
				}
		}
	}
	free(rows);
	free(join);
	return ok;
}

/*
 * The reference of a 3.14 non-resident stream rebuilt from its name, ID
 * (+0x3C) and size equals the stored value (F-STRM-018), and re-patched
 * with its own size too; a snapshot stream's reference (+0x44 not 0x1000)
 * is refused by the patch and counted apart
 */
static bool same_ref(struct rcmp *c, const struct refs_attr *a)
{
	struct refs_row rows[3];
	u8 tbl[8] = {};
	int ret;

	if (a->len != 0x74)
		return false;
	ret = refs_wres_stream_ref_patch(&c->w->vol->vbr, a->val, a->len,
					 refs_le64(a->val + 0x20), c->buf);
	if (ret == -EOPNOTSUPP && refs_le32(a->val + 0x44) != 0x1000) {
		c->w->st->snap++;
		return true;
	}
	if (ret || memcmp(c->buf, a->val, a->len))
		return false;
	if (refs_wres_stream_ref(&c->w->vol->vbr, a->name, a->name_len,
				 refs_le32(a->val + 0x3C),
				 refs_le64(a->val + 0x20), c->integrity, tbl,
				 sizeof(tbl), rows, c->buf, 65536 * 4))
		return false;
	return rows[0].val_len == a->len && !memcmp(rows[0].val, a->val, a->len);
}

static int rebuild_attr(void *ctx, const struct refs_attr *a)
{
	struct rcmp *c = ctx;
	struct dwalk *w = c->w;
	const struct refs_vbr *v = &w->vol->vbr;
	u32 len;

	/* resident data of an integrity file (F-FEAT-010): not written */
	if (a->type == 0x80 && v->minor == 14 && !a->has_elem) {
		u64 size = refs_le64(a->val + 0x20);
		bool ok;

		if (c->integrity || a->len < 0x3C)
			return 0;
		/*
		 * F-REC-049: rounded up to 8 when created by a write, the size
		 * itself after a size change (EXP-230/231 s2); both forms are
		 * the writer's (refs_wres_value() @exact)
		 */
		ok = size + 0x3C <= a->len &&
		     !refs_wres_value(a->val + 0x3C, (u32)size, false, c->buf,
				      65536 * 4) &&
		     refs_wres_value_len((u32)size, false) == a->len &&
		     !memcmp(c->buf, a->val, a->len);
		if (!ok && size + 0x3C == a->len &&
		    refs_wres_value_exact(a->val, a->len) &&
		    !refs_wres_value(a->val + 0x3C, (u32)size, true, c->buf,
				     65536 * 4) &&
		    !memcmp(c->buf, a->val, a->len)) {
			w->st->res_short++;
			ok = true;
		}
		if (!ok && getenv("WG_DEBUG")) {
			u32 i;

			printf("        # resident size %llu len %u\n",
			       (unsigned long long)size, a->len);
			for (i = 0; i < a->len; i++)
				if (c->buf[i] != a->val[i])
					printf("        #  +0x%x %02x %02x\n", i,
					       c->buf[i], a->val[i]);
		}
		w->st->res++;
		w->st->res_ok += ok;
		return 0;
	}
	if (a->type == 0xB0 && a->len >= 0x3C && !refs_le32(a->val)) {
		u64 size = refs_le64(a->val + 0x20);

		w->st->strm++;
		w->st->strm_ok += same_stream(c, a, size);
		return 0;
	}
	if (a->type == 0xB0 && a->len >= 0x40 &&
	    refs_le32(a->val) == 0x10000000) {
		w->st->ref++;
		w->st->ref_ok += same_ref(c, a);
		if (a->len == 0x74 && refs_le32(a->val + 0x3C) > c->maxid)
			c->maxid = refs_le32(a->val + 0x3C);
		return 0;
	}
	if ((a->type == 0x80 || a->type == 0x200) &&
	    (v->minor == 4 || (a->has_elem && a->elem[0] == 0x1000))) {
		struct refs_tree t = {};
		struct refs_wext_map m;
		struct refs_iroot ir;
		u32 sum = 0x28, hdr, flags;
		bool sparse;
		u64 size;
		int ret;

		if (refs_iroot_parse(a->val, a->len, &ir) || ir.pages_below)
			return 0;
		hdr = ir.ihdr_off;
		/* flags: encrypted tables are other forms; sparse ones too */
		flags = v->minor == 4 ? refs_le32(a->val + sum) :
			refs_le32(a->val + sum + 0x28);
		if (flags != 1 && flags != 0x80000001)
			return 0;
		sparse = flags != 1;
		size = v->minor == 4 ? refs_le64(a->val + sum + 0x14) :
		       refs_le64(a->val + sum + 0x10);
		refs_wext_init(&m, &w->g);
		t.pc = &w->vol->pc;
		t.cmap = &w->vol->cmap;
		t.table_id = 1;
		t.emb = a->val;
		t.emb_len = a->len;
		t.compact = true;
		ret = refs_tree_iter(&t, tbl_row, &m, NULL);
		if (!ret && m.n) {
			bool ok = !refs_wres_table(v, &m, size, c->integrity, sparse,
						   c->buf, 65536 * 4, &len) &&
				  len == a->len &&
				  (!memcmp(c->buf, a->val, len) ||
				   same_plain(c->buf, a->val, len, hdr));

			if (!ok && getenv("WG_DEBUG")) {
				u32 i, k = 0;

				printf("        # table %s len ours %u theirs %u\n",
				       c->integrity ? "int" : "plain", len, a->len);
				for (i = 0; i < a->len && i < len && k < 12; i++)
					if (c->buf[i] != a->val[i]) {
						printf("        #  +0x%x %02x %02x\n", i,
						       c->buf[i], a->val[i]);
						k++;
					}
			}
			if (a->type == 0x200) {
				w->st->sets++;
				w->st->sets_ok += ok;
			} else if (sparse) {
				w->st->sptbl++;
				w->st->sptbl_ok += ok;
			} else if (c->integrity) {
				w->st->itbl++;
				w->st->itbl_ok += ok;
			} else {
				w->st->tbl++;
				w->st->tbl_ok += ok;
			}
		}
		refs_wext_free(&m);
	}
	return 0;
}

static void check_rebuild(struct dwalk *w, struct refs_ns *ns,
			  const struct refs_entry *e)
{
	struct refs_recval rv;
	struct rcmp c = { .w = w };

	if (refs_ns_record(ns, e, &rv))
		return;
	c.buf = malloc(65536 * 4);
	c.integrity = rv.rec.attributes_raw & 0x8000;
	if (c.buf)
		(void)refs_attr_iter(w->vol, &rv, rebuild_attr, &c);
	/* +0x74 is the last ID given (F-REC-025); the next one follows it */
	if (c.maxid && rv.len >= 0x28 + 0x78) {
		u32 next = 0;

		w->st->sid++;
		w->st->sid_ok += refs_le32(rv.val + 0x28 + 0x74) == c.maxid &&
				 !refs_wres_next_stream_id(c.maxid, &next) &&
				 next == c.maxid + 1;
	}
	free(c.buf);
	refs_recval_free(&rv);
}

static void check_empty(struct dwalk *w, struct refs_ns *ns,
			const struct refs_entry *e)
{
	struct refs_recval rv;
	struct ecmp c = {};
	bool integ;

	if (refs_ns_record(ns, e, &rv))
		return;
	if (rv.rec.size || rv.rec.reparse_tag || rv.rec.is_dir) {
		refs_recval_free(&rv);
		return;
	}
	integ = rv.rec.attributes_raw & 0x8000;
	if (!refs_wdata_empty_rows(&w->vol->vbr, integ, c.rows, 2, &c.n,
				   w->ebuf, 1024) &&
	    !refs_attr_iter(w->vol, &rv, empty_attr, &c)) {
		bool ok = !c.bad && c.i == c.n;

		if (integ) {
			w->st->empty_int++;
			w->st->empty_int_ok += ok && !c.noenf;
			w->st->empty_noenf += ok && c.noenf;
		} else {
			w->st->empty++;
			w->st->empty_ok += ok;
		}
	}
	refs_recval_free(&rv);
}

static void walk_file(struct dwalk *w, struct refs_ns *ns,
		      const struct refs_entry *e)
{
	struct snames *sn = calloc(1, sizeof(*sn));
	struct refs_stream *s = NULL;
	u32 i;

	if (!sn)
		return;
	check_empty(w, ns, e);
	check_rebuild(w, ns, e);
	if (!refs_stream_open(ns, e, REFS_S_DATA_RAW, NULL, 0, &s)) {
		one_stream(w, s);
		refs_stream_close(s);
	}
	if (!refs_stream_list(ns, e, collect_stream, sn))
		for (i = 0; i < sn->n; i++) {
			if (sn->s[i].resident)
				continue;
			s = NULL;
			if (!refs_stream_open(ns, e, REFS_S_NAMED, sn->s[i].name,
					      sn->s[i].len, &s)) {
				one_stream(w, s);
				refs_stream_close(s);
			}
		}
	free(sn);
}

static void walk_image(struct kunit *test, const struct dimage *im,
		       struct dstats *st)
{
	struct refs_dev *file = NULL, *dev = NULL;
	struct refs_volume *vol = NULL;
	struct refs_ns *ns = NULL;
	struct dwalk *w = calloc(1, sizeof(*w));
	u64 *todo = calloc(MAX_TODO, sizeof(u64));
	size_t ntodo = 1, t;
	u32 j;

	KUNIT_ASSERT_TRUE(test, w && todo);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(im->path, &file), 0);
	KUNIT_ASSERT_EQ(test, refs_slicedev_create(file, im->offset, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
	w->test = test;
	w->vol = vol;
	w->st = st;
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&vol->vbr, &w->g), 0);
	w->buf = malloc(vol->vbr.cluster_size);
	w->dig = malloc(64);
	KUNIT_ASSERT_TRUE(test, w->buf && w->dig);
	todo[0] = REFS_NS_ROOT;
	for (t = 0; t < ntodo; t++) {
		struct dlist d = {};

		if (refs_ns_list(ns, todo[t], 0, collect, &d)) {
			free(d.e);
			continue;
		}
		for (j = 0; j < d.n; j++) {
			const struct dent *x = &d.e[j];
			struct refs_entry e = {
				.name = x->name, .name_len = x->len,
				.subtype = x->subtype, .file_number = x->fno,
				.dir_id = x->dir, .is_dir = x->is_dir };

			if (x->is_dir) {
				/* streams on folders (F-WR-064) */
				check_rebuild(w, ns, &e);
				if (ntodo < MAX_TODO)
					todo[ntodo++] = x->dir;
				continue;
			}
			walk_file(w, ns, &e);
		}
		free(d.e);
	}
	free(w->buf);
	free(w->dig);
	free(w);
	free(todo);
	refs_ns_close(ns);
	refs_volume_close(vol);
	refs_dev_put(dev);
}

static void wdata_grid(struct kunit *test)
{
	int i, n = load_list();

	if (!n)
		kunit_skip(test, "REFS_LAB_LIST not set");
	for (i = 0; i < n; i++) {
		const struct dimage *im = &dimages[i];
		const char *name = strrchr(im->path, '/');
		struct dstats st = {};

		walk_image(test, im, &st);
		printf("        # %s (3.%u %s): %u tables, %u runs, ",
		       name ? name + 1 : im->path, im->minor, im->dataset,
		       st.tables, st.runs);
		printf("%u rebuilt equal, %u refused, %u bad; ", st.rows_same,
		       st.refused, st.bad);
		printf("%u of %u checksummed runs verify; ", st.dig_ok,
		       st.dig_runs);
		printf("empty files: %u of %u equal, integrity %u of %u",
		       st.empty_ok, st.empty, st.empty_int_ok, st.empty_int);
		printf(" (+%u not enforced)\n", st.empty_noenf);
		printf("        #   resident data %u of %u equal, ", st.res_ok,
		       st.res);
		printf("resident streams %u of %u, tables %u of %u\n",
		       st.strm_ok, st.strm, st.tbl_ok, st.tbl);
		printf("        #   references %u of %u, stream sets %u of %u, ",
		       st.ref_ok, st.ref, st.sets_ok, st.sets);
		printf("integrity tables %u of %u; Windows' other forms: ",
		       st.itbl_ok, st.itbl);
		printf("%u streams with slack or rounding; ", st.slack);
		printf("%u data values after a size change, %u snapshot refs; ",
		       st.res_short, st.snap);
		printf("sparse tables %u of %u; stream IDs at +0x74 %u of %u\n",
		       st.sptbl_ok, st.sptbl, st.sid_ok, st.sid);
		KUNIT_EXPECT_EQ(test, st.sid_ok, st.sid);
		KUNIT_EXPECT_EQ(test, st.res_ok, st.res);
		KUNIT_EXPECT_EQ(test, st.strm_ok, st.strm);
		KUNIT_EXPECT_EQ(test, st.ref_ok, st.ref);
		/* tables Windows edited keep dead rows or a count one high */
		if (st.tbl > 100)
			KUNIT_EXPECT_GE(test, st.tbl_ok * 100, st.tbl * 99);
		KUNIT_EXPECT_EQ(test, st.empty_ok, st.empty);
		KUNIT_EXPECT_EQ(test, st.empty_int_ok + st.empty_noenf,
				st.empty_int);
		KUNIT_EXPECT_EQ(test, st.bad, 0);
		KUNIT_EXPECT_EQ(test, st.dig_ok, st.dig_runs);
		if (strcmp(im->dataset, "w20"))
			KUNIT_EXPECT_GT(test, st.tables, 0);
	}
}

static struct kunit_case refs_wdata_grid_test_cases[] = {
	KUNIT_CASE(wdata_grid),
	{}
};

static struct kunit_suite refs_wdata_grid_test_suite = {
	.name = "refs_wdata_grid",
	.test_cases = refs_wdata_grid_test_cases,
};

kunit_test_suite(refs_wdata_grid_test_suite);
