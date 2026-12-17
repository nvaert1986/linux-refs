// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wconv_lab_test.c - the record conversion against Windows' own
 * (spec 045 T008). Userspace only. REFS_CONV_PAIRS names a file of lines
 * "BEFORE AFTER": two images of the same Windows volume (or of two
 * volumes holding the same tree), BEFORE with records Windows left in the
 * older form, AFTER after Windows opened them (F-WR-129's evidence: the
 * upgrade pairs nos34-314, nos37-314, nos34-37 m0 and m1, tr31-314.m2 and
 * up31-314.m1, s31 and up31-37.m1). Without it the case is skipped. The
 * images are only read.
 *
 * Every file and directory record of BEFORE whose form is older than
 * AFTER's version is converted with refs_wconv_record() for AFTER's
 * version and compared with the record at the same path in AFTER when
 * Windows converted that one: the bytes, the length and the holding row's
 * flags. A refused record counts by its reason; a converted one must at
 * least parse as an embedded root of the target schema.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_btree.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_page.h"
#include "refs_user.h"
#include "refs_util.h"
#include "refs_volume.h"
#include "refs_wconv.h"

#define MAX_PAIRS	16
#define MAX_ENT		4096
#define MAX_PATH_B	2048
#define MAX_DEPTH	16

struct pair {
	char before[4096];
	char after[4096];
};

static struct pair pairs[MAX_PAIRS];
static int npairs = -1;

static int load_pairs(void)
{
	const char *list = getenv("REFS_CONV_PAIRS");
	char line[8300];
	FILE *f;

	if (npairs >= 0)
		return npairs;
	npairs = 0;
	if (!list)
		return 0;
	f = fopen(list, "r");
	if (!f)
		return 0;
	while (npairs < MAX_PAIRS && fgets(line, sizeof(line), f))
		if (line[0] != '#' &&
		    sscanf(line, "%4095s %4095s", pairs[npairs].before,
			   pairs[npairs].after) == 2)
			npairs++;
	fclose(f);
	return npairs;
}

/* One record found: its path, kind, holding table, value and row flags */
struct ent {
	u8 path[MAX_PATH_B];
	u32 plen;
	bool dir;
	bool r40;
	u64 holder;
	u8 *rec;
	u32 len;
	u16 flags;
};

struct walk {
	struct refs_volume *vol;
	struct ent *ents;
	u32 n;
	u64 sub[256];
	u8 subname[256][512];
	u16 subnlen[256];
	u32 nsub;
	u8 path[MAX_PATH_B];
	u32 plen;
	u64 dir;
	int err;
};

static void add(struct walk *w, const u8 *name, u32 nlen, bool dir,
		bool r40, const struct refs_row *row)
{
	struct ent *e;

	if (w->n >= MAX_ENT || w->plen + 2 + nlen > MAX_PATH_B) {
		w->err = -ENOSPC;
		return;
	}
	e = &w->ents[w->n++];
	memcpy(e->path, w->path, w->plen);
	e->plen = w->plen;
	if (nlen) {
		e->path[e->plen++] = '/';
		e->path[e->plen++] = 0;
		memcpy(e->path + e->plen, name, nlen);
		e->plen += nlen;
	}
	e->dir = dir;
	e->r40 = r40;
	e->holder = w->dir;
	e->rec = malloc(row->val_len);
	memcpy(e->rec, row->val, row->val_len);
	e->len = row->val_len;
	e->flags = row->flags;
}

static int row_cb(void *ctx, const struct refs_row *row)
{
	struct walk *w = ctx;
	u16 t, sub;

	if (row->key_len < 2)
		return 0;
	t = refs_le16(row->key);
	if (t == 0x10) {
		add(w, NULL, 0, true, false, row);
		return 0;
	}
	/* a hard-linked or moved file's record, keyed by its number (F-NS-005) */
	if (t == 0x40 && row->key_len > 2) {
		add(w, row->key + 2, row->key_len - 2, false, true, row);
		return 0;
	}
	if (t != 0x30 || row->key_len < 6)
		return 0;
	sub = refs_le16(row->key + 2);
	if (sub == 1) {
		add(w, row->key + 4, row->key_len - 4, false, false, row);
	} else if (sub == 2 && row->val_len >= 16 && !refs_le64(row->val) &&
		   w->nsub < ARRAY_SIZE(w->sub) && row->key_len - 4 <= 512) {
		w->sub[w->nsub] = refs_le64(row->val + 8);
		w->subnlen[w->nsub] = row->key_len - 4;
		memcpy(w->subname[w->nsub], row->key + 4, row->key_len - 4);
		w->nsub++;
	}
	return 0;
}

static int walk_dir(struct walk *w, u64 id, int depth)
{
	struct refs_object o;
	struct refs_tree t = {};
	u64 *sub;
	u8 (*names)[512];
	u16 *nlen;
	u32 first, n, i, keep;
	int ret;

	if (depth > MAX_DEPTH || refs_obj_lookup(w->vol, id, &o))
		return 0;
	t.pc = &w->vol->pc;
	t.cmap = &w->vol->cmap;
	t.root = &o.root;
	t.table_id = id;
	w->dir = id;
	first = w->nsub;
	ret = refs_tree_iter(&t, row_cb, w, NULL);
	if (ret < 0)
		return ret;
	if (w->err)
		return w->err;
	n = w->nsub - first;
	sub = malloc(n * sizeof(*sub) + 1);
	names = malloc(n * sizeof(*names) + 1);
	nlen = malloc(n * sizeof(*nlen) + 1);
	memcpy(sub, w->sub + first, n * sizeof(*sub));
	memcpy(names, w->subname + first, n * sizeof(*names));
	memcpy(nlen, w->subnlen + first, n * sizeof(*nlen));
	w->nsub = first;
	keep = w->plen;
	for (i = 0; !ret && i < n; i++) {
		if (keep + 2 + nlen[i] > MAX_PATH_B)
			continue;
		w->path[w->plen++] = '/';
		w->path[w->plen++] = 0;
		memcpy(w->path + w->plen, names[i], nlen[i]);
		w->plen += nlen[i];
		ret = walk_dir(w, sub[i], depth + 1);
		w->plen = keep;
	}
	free(sub);
	free(names);
	free(nlen);
	return ret;
}

struct img {
	struct refs_dev *file;
	struct refs_volume *vol;
	struct ent *ents;
	u32 n;
};

static int img_open(const char *path, struct img *im)
{
	struct walk *w;
	int ret;

	memset(im, 0, sizeof(*im));
	ret = refs_filedev_open(path, &im->file);
	if (!ret)
		ret = refs_volume_open(im->file, NULL, &im->vol);
	if (ret)
		return ret;
	w = calloc(1, sizeof(*w));
	im->ents = calloc(MAX_ENT, sizeof(*im->ents));
	w->vol = im->vol;
	w->ents = im->ents;
	ret = walk_dir(w, 0x600, 0);
	/*
	 * WCONV_SYS520: object 0x520 too, under the path prefix "$520" (its
	 * records are never changed by the writer; Server 2025 converts some
	 * of them on the fifth path, F-WR-126 G-10), numbers only
	 */
	if (!ret && getenv("WCONV_SYS520")) {
		memcpy(w->path, "$520", 4);
		w->plen = 4;
		ret = walk_dir(w, 0x520, 0);
	}
	im->n = w->n;
	free(w);
	return ret;
}

static void img_close(struct img *im)
{
	u32 i;

	for (i = 0; i < im->n; i++)
		free(im->ents[i].rec);
	free(im->ents);
	refs_volume_close(im->vol);
	refs_dev_put(im->file);
}

static const struct ent *find(const struct img *im, const struct ent *e)
{
	u32 i;

	for (i = 0; i < im->n; i++)
		if (im->ents[i].dir == e->dir && im->ents[i].r40 == e->r40 &&
		    im->ents[i].plen == e->plen &&
		    !memcmp(im->ents[i].path, e->path, e->plen))
			return &im->ents[i];
	return NULL;
}

static void show_path(const struct ent *e)
{
	u32 i;

	for (i = 0; i + 1 < e->plen; i += 2)
		putchar(e->path[i] >= 0x20 && e->path[i] < 0x7F && !e->path[i + 1] ?
			e->path[i] : '?');
}

/*
 * The same record apart from where the rows lie and the free bytes: index
 * root, area, level, node flags, every row's key, flags and value in key
 * order (a nested root compared the same way), and the length
 */
static bool same_rows(const u8 *a, u32 alen, const u8 *b, u32 blen,
		      int depth)
{
	struct refs_page pa = {}, pb = {};
	unsigned int fl;
	u32 i;

	if (alen != blen || alen < 0x28 || depth > 2)
		return false;
	fl = refs_le32(a + 0x0C) == 0x1A0 || refs_le32(a + 0x0C) == 0x200 ||
	     refs_le32(a + 0x0C) == 0x120 ? REFS_PAGE_COMPACT : 0;
	if (refs_node_embedded(&pa, a, alen, 0, fl) ||
	    refs_node_embedded(&pb, b, blen, 0, fl))
		return false;
	if (pa.ihdr != pb.ihdr || memcmp(a, b, pa.ihdr) ||
	    pa.level != pb.level || pa.node_flags != pb.node_flags ||
	    pa.nrows != pb.nrows)
		return false;
	for (i = 0; i < pa.nrows; i++) {
		struct refs_row ra, rb;

		refs_page_row(&pa, i, &ra);
		refs_page_row(&pb, i, &rb);
		if (ra.key_len != rb.key_len || ra.flags != rb.flags ||
		    memcmp(ra.key, rb.key, ra.key_len))
			return false;
		if ((ra.flags & REFS_ROW_FLAG_EMBEDDED) && !pa.level) {
			if (!same_rows(ra.val, ra.val_len, rb.val, rb.val_len,
				       depth + 1))
				return false;
		} else if (ra.val_len != rb.val_len ||
			   memcmp(ra.val, rb.val, ra.val_len)) {
			return false;
		}
	}
	return true;
}

struct tally {
	u32 old, converted, refused, compared, bytes, equal, differ, r40;
	const char *why[32];
	u32 whyn[32];
	u32 nwhy;
};

static void count_why(struct tally *t, const char *why)
{
	u32 i;

	for (i = 0; i < t->nwhy; i++)
		if (!strcmp(t->why[i], why)) {
			t->whyn[i]++;
			return;
		}
	if (t->nwhy < ARRAY_SIZE(t->why)) {
		t->why[t->nwhy] = why;
		t->whyn[t->nwhy++] = 1;
	}
}

static void one_pair(struct kunit *test, const struct pair *p,
		     struct tally *tot)
{
	struct img a, b;
	struct tally t = {};
	u8 *out = malloc(REFS_WCONV_MAX);
	u32 i;

	KUNIT_ASSERT_EQ(test, img_open(p->before, &a), 0);
	KUNIT_ASSERT_EQ(test, img_open(p->after, &b), 0);
	for (i = 0; i < a.n; i++) {
		const struct ent *e = &a.ents[i], *f;
		struct refs_page pg = {};
		const char *why = NULL;
		u16 flags = e->flags;
		u32 olen = 0, k;
		u32 schema = refs_le32(e->rec + 0x0C);
		enum refs_wconv_from from;
		int ret;

		from = refs_wconv_kind(b.vol->vbr.minor, schema, e->dir);
		if (from != REFS_WCONV_FROM34 && from != REFS_WCONV_FROM37)
			continue;
		t.old++;
		t.r40 += e->r40;
		ret = refs_wconv_record(&b.vol->vbr, &a.vol->pc, &a.vol->cmap,
					e->rec, e->len, e->dir,
					e->holder, out, REFS_WCONV_MAX, &olen,
					&flags, &why);
		if (ret == -EOPNOTSUPP) {
			t.refused++;
			count_why(&t, why);
			if (getenv("WCONV_REFUSED")) {
				printf("        # refused %s", e->r40 ? "0x40 " : "");
				show_path(e);
				printf(" (%s 0x%x, %u bytes, pages below %llu): %s\n",
				       e->dir ? "dir" : "file", schema, e->len,
				       (unsigned long long)refs_le64(e->rec + 0x18),
				       why);
			}
			continue;
		}
		KUNIT_EXPECT_EQ(test, ret, 0);
		if (ret)
			continue;
		t.converted++;
		KUNIT_EXPECT_EQ(test, refs_node_embedded(&pg, out, olen, 0, 0), 0);
		f = find(&b, e);
		if (!f || refs_wconv_kind(b.vol->vbr.minor,
					  refs_le32(f->rec + 0x0C), f->dir) !=
			  REFS_WCONV_NONE)
			continue;
		t.compared++;
		if (olen == f->len && flags == f->flags &&
		    !memcmp(out, f->rec, olen))
			t.bytes++;
		if (flags == f->flags &&
		    same_rows(out, olen, f->rec, f->len, 0)) {
			t.equal++;
			if (!getenv("WCONV_DUMP_ALL"))
				continue;
		}
		t.differ++;
		printf("        # ");
		show_path(e);
		printf(" (%s 0x%x): len %u/%u, row flags 0x%x/0x%x",
		       e->dir ? "dir" : "file", schema, olen, f->len, flags,
		       f->flags);
		for (k = 0; k < olen && k < f->len; k++)
			if (out[k] != f->rec[k])
				break;
		if (k < olen && k < f->len)
			printf(", first byte apart 0x%x: 0x%02x/0x%02x", k,
			       out[k], f->rec[k]);
		printf("\n");
		if (getenv("WCONV_DUMP")) {
			for (k = 0; k < olen || k < f->len; k += 16) {
				u32 j;

				printf("        #  %04x", k);
				for (j = k; j < k + 16; j++)
					printf(j < olen ? " %02x" : "   ", out[j]);
				printf(" |");
				for (j = k; j < k + 16; j++)
					printf(j < f->len ? " %02x" : "   ",
					       f->rec[j]);
				printf("\n");
			}
		}
	}
	printf("        # %s: %u old records (%u in 0x40 rows), %u converted, %u refused;",
	       p->before, t.old, t.r40, t.converted, t.refused);
	printf(" %u compared with Windows: %u equal (%u byte for byte), %u differ\n",
	       t.compared, t.equal, t.bytes, t.differ);
	for (i = 0; i < t.nwhy; i++) {
		printf("        #   refused %u: %s\n", t.whyn[i], t.why[i]);
		count_why(tot, t.why[i]);
	}
	tot->old += t.old;
	tot->r40 += t.r40;
	tot->converted += t.converted;
	tot->refused += t.refused;
	tot->compared += t.compared;
	tot->equal += t.equal;
	tot->bytes += t.bytes;
	tot->differ += t.differ;
	free(out);
	img_close(&a);
	img_close(&b);
}

static void lab_convert_pairs(struct kunit *test)
{
	struct tally tot = {};
	int i;

	if (!load_pairs())
		kunit_skip(test, "REFS_CONV_PAIRS not set");
	for (i = 0; i < npairs; i++)
		one_pair(test, &pairs[i], &tot);
	printf("        # all pairs: %u old records (%u in 0x40 rows), %u converted, %u refused;",
	       tot.old, tot.r40, tot.converted, tot.refused);
	printf(" %u compared: %u equal (%u byte for byte), %u differ\n",
	       tot.compared, tot.equal, tot.bytes, tot.differ);
	KUNIT_EXPECT_GT(test, tot.compared, 0);
	KUNIT_EXPECT_EQ(test, tot.differ, 0);
}

static struct kunit_case refs_wconv_lab_test_cases[] = {
	KUNIT_CASE(lab_convert_pairs),
	{}
};

static struct kunit_suite refs_wconv_lab_test_suite = {
	.name = "refs_wconv_lab",
	.test_cases = refs_wconv_lab_test_cases,
};

kunit_test_suite(refs_wconv_lab_test_suite);
