// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_lab_test.c - integration tests on the lab images (spec 003 FR-091,
 * FR-092, T018, T019). Userspace only. The image list comes from
 * REFS_LAB_LIST (written by tests/lab/itest-images.sh); without it every
 * case is skipped, so "make test" does not need the lab. The images are
 * only read, through a read-only file device; damage is applied through
 * the overlay device and never reaches the image.
 *
 * Expected values come from the format facts: volume length (F-VBR-025),
 * containers (F-CONT-001), objects on the base images (F-OBJ-001), the
 * global roots (F-CKPT-029 to F-CKPT-042), identical copies (F-CKPT-043).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_attr.h"
#include "refs_sha256.h"
#include "refs_stream.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_reparse.h"
#include "refs_upcase.h"
#include "refs_wpage.h"
#include "refs_user.h"
#include "refs_util.h"
#include "tests/refs_build.h"
#include "tests/refs_overlay.h"

#define MAX_IMAGES	32
#define MAX_OBJECTS	65536

struct image {
	char path[4096];
	u64 offset;
	unsigned int minor;
	u32 cluster_size;
	char dataset[32];
	char paths[4096];	/* manifest-tsv.py output, or empty */
	char data[4096];	/* manifest-data-tsv.py output, or empty */
};

static struct image images[MAX_IMAGES];
static int nimages = -1;

/* Reads REFS_LAB_LIST once; returns the number of images (0: skip) */
static int load_list(void)
{
	const char *list = getenv("REFS_LAB_LIST");
	char line[8400], ver[16];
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

		im->paths[0] = 0;
		im->data[0] = 0;
		if (sscanf(line, "%4095s %llu %15s %u %31s %4095s %4095s", im->path,
			   &off, ver, &cs, im->dataset, im->paths,
			   im->data) >= 5 &&
		    sscanf(ver, "%u.%u", &major, &im->minor) == 2) {
			im->offset = off;
			im->cluster_size = cs;
			nimages++;
		}
	}
	fclose(f);
	return nimages;
}

static void need_images(struct kunit *test)
{
	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set (make itest)");
}

/* Device for image @i, optionally wrapped in an overlay */
static int image_dev(int i, bool overlay, struct refs_dev **out)
{
	struct refs_dev *file = NULL, *slice = NULL;
	int ret;

	ret = refs_filedev_open(images[i].path, &file);
	if (!ret)
		ret = refs_slicedev_create(file, images[i].offset, &slice);
	if (!ret && overlay)
		return refs_overlay_create(slice, out);
	if (!ret)
		*out = slice;
	return ret;
}

/* Object IDs and roots of a volume, in order */
struct objlist {
	u64 n;
	u64 id[MAX_OBJECTS];
	struct refs_pageref root[MAX_OBJECTS];
};

static int add_obj(void *ctx, const struct refs_object *o)
{
	struct objlist *l = ctx;

	if (l->n >= MAX_OBJECTS)
		return -E2BIG;
	l->id[l->n] = o->id;
	l->root[l->n++] = o->root;
	return 0;
}

/* F-OBJ-001: 71, 72, 74 rows; 0 (not checked) for 3.1, not given there */
/* F-OBJ-001: base images of 3.1 to 3.4, 3.7 and 3.14; 0 = no fact */
static unsigned int base_objects(unsigned int minor)
{
	return minor >= 1 && minor <= 4 ? 71 : minor == 7 ? 72 :
	       minor == 14 ? 74 : 0;
}

/* Open, identity and values against the metadata and the facts */
static void lab_open_values(struct kunit *test)
{
	struct objlist *l;
	u32 j;
	int i;

	need_images(test);
	l = calloc(1, sizeof(*l));
	KUNIT_ASSERT_NOT_NULL(test, l);
	for (i = 0; i < nimages; i++) {
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;

		KUNIT_ASSERT_EQ(test, image_dev(i, false, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_EXPECT_EQ(test, vol->vbr.major, 3);
		KUNIT_EXPECT_EQ(test, vol->vbr.minor, images[i].minor);
		KUNIT_EXPECT_EQ(test, vol->vbr.cluster_size, images[i].cluster_size);
		KUNIT_EXPECT_EQ(test, vol->vbr.sector_size, 512);
		KUNIT_EXPECT_EQ(test, vol->vbr.sectors, 4063232);	/* F-VBR-025 */
		KUNIT_EXPECT_EQ(test, vol->cmap.count, 31);		/* F-CONT-001 */
		/* nothing compressed or compacted (F-FEAT-028) */
		KUNIT_EXPECT_EQ(test, vol->compress_signs, 0);
		for (j = 0; j < vol->cmap.count; j++)
			KUNIT_EXPECT_EQ(test, vol->cmap.e[j].flags &
					(REFS_CONT_FLAG_COMPRESSED |
					 REFS_CONT_FLAG_COMPACTED), 0);
		KUNIT_EXPECT_EQ(test, vol->sb.copy, 0);
		KUNIT_EXPECT_TRUE(test, vol->ck.other_valid);
		KUNIT_EXPECT_EQ(test, vol->cont_copy, 0);
		KUNIT_EXPECT_FALSE(test, vol->objtab.first_bad);
		l->n = 0;
		KUNIT_EXPECT_EQ(test, refs_obj_iter(vol, add_obj, l), 0);
		if (!strcmp(images[i].dataset, "base") &&
		    base_objects(images[i].minor))
			KUNIT_EXPECT_EQ(test, l->n,
					base_objects(images[i].minor));
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	free(l);
}

struct hash {
	u64 rows;
	u64 crc;
};

static int hash_row(void *ctx, const struct refs_row *row)
{
	struct hash *h = ctx;

	h->rows++;
	h->crc = refs_crc64_update(h->crc, &row->key_len, sizeof(row->key_len));
	h->crc = refs_crc64_update(h->crc, row->key, row->key_len);
	h->crc = refs_crc64_update(h->crc, &row->val_len, sizeof(row->val_len));
	h->crc = refs_crc64_update(h->crc, row->val, row->val_len);
	return 0;
}

static refs_key_cmp root_cmp(int r)
{
	if (r == REFS_ROOT_OBJECT || r == REFS_ROOT_OBJECT2)
		return refs_cmp_obj_key;
	if (r == REFS_ROOT_CONTAINER || r == REFS_ROOT_CONTAINER2)
		return refs_cmp_u64_pair;
	return NULL;
}

/* Every tree walked with every check; counters; schemas; copies equal */
static void lab_full_walk(struct kunit *test)
{
	struct objlist *l;
	int i, r;
	u64 j;

	need_images(test);
	l = calloc(1, sizeof(*l));
	KUNIT_ASSERT_NOT_NULL(test, l);
	for (i = 0; i < nimages; i++) {
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;
		struct hash h[REFS_CKPT_ROOT_COUNT] = {};

		KUNIT_ASSERT_EQ(test, image_dev(i, false, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		for (r = 0; r < REFS_CKPT_ROOT_COUNT; r++) {
			const struct refs_global_root *g = &refs_global_roots[r];
			struct refs_tree t = {
				.pc = &vol->pc, .cmap = g->real ? NULL : &vol->cmap,
				.root = &vol->ck.roots[r], .table_id = g->table_id,
				.cmp = root_cmp(r) };
			struct refs_tree_info info = {};

			h[r].crc = ~0ULL;
			KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, hash_row, &h[r],
							     &info), 0);
			KUNIT_EXPECT_EQ(test, info.schema, g->schema);
		}
		/* the redundant pairs hold the same rows (F-CKPT-043) */
		KUNIT_EXPECT_TRUE(test, h[0].crc == h[5].crc && h[0].rows == h[5].rows);
		KUNIT_EXPECT_TRUE(test, h[3].crc == h[9].crc && h[3].rows == h[9].rows);
		KUNIT_EXPECT_TRUE(test, h[7].crc == h[8].crc && h[7].rows == h[8].rows);
		KUNIT_EXPECT_EQ(test, h[7].rows, 31);

		l->n = 0;
		KUNIT_ASSERT_EQ(test, refs_obj_iter(vol, add_obj, l), 0);
		for (j = 0; j < l->n; j++) {
			struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
					       .root = &l->root[j],
					       .table_id = l->id[j] };
			struct hash oh = { 0, ~0ULL };

			KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, hash_row, &oh,
							     NULL), 0);
		}
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	free(l);
}

struct found {
	u64 id;
	int n;
};

static int found_obj(void *ctx, const struct refs_row *row)
{
	struct found *f = ctx;

	f->id = refs_le64(row->key + 8);
	f->n++;
	return 0;
}

static int found_cont(void *ctx, const struct refs_row *row)
{
	struct found *f = ctx;

	f->id = refs_le64(row->key);
	f->n++;
	return 0;
}

/* Every lookup equals the full scan; absent keys are not found (FR-054) */
static void lab_lookup_equals_scan(struct kunit *test)
{
	struct objlist *l;
	int i;
	u64 j;

	need_images(test);
	l = calloc(1, sizeof(*l));
	KUNIT_ASSERT_NOT_NULL(test, l);
	for (i = 0; i < nimages; i++) {
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;
		struct refs_tree ct = {};
		u8 key[16];

		KUNIT_ASSERT_EQ(test, image_dev(i, false, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		l->n = 0;
		KUNIT_ASSERT_EQ(test, refs_obj_iter(vol, add_obj, l), 0);
		for (j = 0; j < l->n; j++) {
			struct refs_object o;
			struct found f = {};
			u64 next = l->id[j] + 1;

			KUNIT_EXPECT_EQ(test, refs_obj_lookup(vol, l->id[j], &o), 0);
			KUNIT_EXPECT_EQ(test, o.id, l->id[j]);
			KUNIT_EXPECT_EQ(test, o.root.lcn[0], l->root[j].lcn[0]);
			/* both copies answer the same way */
			memset(key, 0, sizeof(key));
			memcpy(key + 8, &l->id[j], 8);
			KUNIT_EXPECT_EQ(test, refs_tree_lookup(&vol->objtab.t[1], key,
							       16, found_obj, &f,
							       NULL), 0);
			KUNIT_EXPECT_EQ(test, f.id, l->id[j]);
			if (j + 1 < l->n && l->id[j + 1] == next)
				continue;
			KUNIT_EXPECT_EQ(test, refs_obj_lookup(vol, next, &o), -ENOENT);
		}
		{
			struct refs_object o;

			KUNIT_EXPECT_EQ(test, refs_obj_lookup(vol, 0, &o), -ENOENT);
		}

		/* container table (F-CONT-002 keys, F-BTREE-059 order) */
		ct = vol->objtab.t[0];
		ct.cmap = NULL;
		ct.root = &vol->ck.roots[REFS_ROOT_CONTAINER];
		ct.table_id = REFS_TID_CONTAINER;
		ct.cmp = refs_cmp_u64_pair;
		for (j = 0; j < vol->cmap.count; j++) {
			struct found f = {};

			memset(key, 0, sizeof(key));
			memcpy(key, &vol->cmap.e[j].id, 8);
			memcpy(key + 8, REFS_CONT_KEY_TAIL, 8);
			KUNIT_EXPECT_EQ(test, refs_tree_lookup(&ct, key, 16,
							       found_cont, &f,
							       NULL), 0);
			KUNIT_EXPECT_EQ(test, f.id, vol->cmap.e[j].id);
		}
		memset(key, 0, sizeof(key));
		memcpy(key + 8, REFS_CONT_KEY_TAIL, 8);
		KUNIT_EXPECT_EQ(test, refs_tree_lookup(&ct, key, 16, found_cont,
						       NULL, NULL), -ENOENT);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	free(l);
}

/* Damage covered by a second copy (FR-092): same objects, warnings only */
static void lab_fallbacks(struct kunit *test)
{
	struct objlist *ref, *got;
	int i, d;

	need_images(test);
	ref = calloc(1, sizeof(*ref));
	got = calloc(1, sizeof(*got));
	KUNIT_ASSERT_NOT_NULL(test, ref);
	KUNIT_ASSERT_NOT_NULL(test, got);
	for (i = 0; i < nimages; i++) {
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;
		u64 where[4], objroot;
		u32 cs = images[i].cluster_size;
		int ck_copy;

		/* undamaged: where the first copies are */
		KUNIT_ASSERT_EQ(test, image_dev(i, false, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		ref->n = 0;
		KUNIT_ASSERT_EQ(test, refs_obj_iter(vol, add_obj, ref), 0);
		KUNIT_ASSERT_EQ(test, refs_vlcn_to_lcn(&vol->cmap,
						       vol->ck.roots[0].lcn[0],
						       &objroot), 0);
		where[0] = REFS_SUPB_LCN * cs + 0x60;
		where[1] = vol->ck.lcn * cs + 0x7C;
		where[2] = vol->ck.roots[REFS_ROOT_CONTAINER].lcn[0] * cs + 0x200;
		where[3] = objroot * cs + 0x200;
		ck_copy = vol->ck.copy;
		refs_volume_close(vol);
		refs_dev_put(dev);

		for (d = 0; d < 4; d++) {
			KUNIT_ASSERT_EQ(test, image_dev(i, true, &dev), 0);
			KUNIT_ASSERT_EQ(test, rb_overlay_flip(dev, where[d], 1), 0);
			KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
			KUNIT_EXPECT_EQ(test, vol->sb.copy, d == 0 ? 1 : 0);
			KUNIT_EXPECT_EQ(test, vol->ck.copy,
					d == 1 ? 1 - ck_copy : ck_copy);
			KUNIT_EXPECT_EQ(test, vol->ck.other_valid, d != 1);
			KUNIT_EXPECT_EQ(test, vol->cont_copy, d == 2);
			KUNIT_EXPECT_EQ(test, vol->objtab.first_bad, d == 3);
			got->n = 0;
			KUNIT_EXPECT_EQ(test, refs_obj_iter(vol, add_obj, got), 0);
			KUNIT_EXPECT_EQ(test, got->n, ref->n);
			KUNIT_EXPECT_TRUE(test, !memcmp(got->id, ref->id,
							ref->n * sizeof(u64)));
			refs_volume_close(vol);
			refs_dev_put(dev);
		}
	}
	free(ref);
	free(got);
}

/*
 * Every manifest path and its ASCII case variant resolves through the
 * namespace layer to the entry with the manifest's type, file ID and link
 * count (spec 004 SC-002, SC-003: the hard-linked names on 3.7 and 3.14,
 * the case-sensitive directory on 3.14 with its exact names).
 */
static void lab_ns_lookups(struct kunit *test)
{
	static u8 path[8192];
	char *hex;
	int i;

	need_images(test);
	hex = malloc(16400);
	KUNIT_ASSERT_NOT_NULL(test, hex);
	for (i = 0; i < nimages; i++) {
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;
		struct refs_ns *ns = NULL;
		unsigned long long fno, did;
		unsigned int lc;
		int var, isdir, n = 0, bad = 0;
		FILE *f;

		if (!images[i].paths[0])
			continue;
		f = fopen(images[i].paths, "r");
		KUNIT_ASSERT_NOT_NULL(test, f);
		KUNIT_ASSERT_EQ(test, image_dev(i, false, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
		while (fscanf(f, "%d %d %llu %llu %u %16399s", &var, &isdir, &fno,
			      &did, &lc, hex) == 6) {
			size_t len = strlen(hex) / 2, k;
			struct refs_file_id id;
			struct refs_entry e;
			int ret;

			for (k = 0; k < len && k < sizeof(path); k++)
				if (sscanf(hex + 2 * k, "%2hhx", &path[k]) != 1)
					break;
			len = k;
			ret = refs_ns_resolve(ns, path, len / 2, &e, NULL);
			n++;
			/* the file ID Windows reports (F-REC-023, F-NS-020) */
			refs_entry_id(&e, &id);
			if (ret || e.rec_err || e.is_dir != isdir ||
			    id.dir != did ||
			    (!isdir && (id.number != fno ||
					e.rec.link_count != lc))) {
				if (bad++ < 3)
					printf("        # %s: path %s: %d/%d\n",
					       images[i].dataset, hex, ret,
					       e.rec_err);
			}
		}
		fclose(f);
		KUNIT_EXPECT_GT(test, n, 10);
		KUNIT_EXPECT_EQ(test, bad, 0);
		refs_ns_close(ns);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	free(hex);
}

/* One directory's entries, as listed, for the search cross-check */
struct lab_ent {
	u8 name[2 * REFS_NS_NAME_MAX];
	u16 len;
	u16 subtype;
	bool is_dir;
	u64 fno, dir;		/* where the record is (refs_ns_record()) */
	struct refs_file_id id;	/* refs_entry_id() */
};

struct lab_dir {
	struct lab_ent *e;
	size_t n, max;
};

static int lab_collect(void *ctx, const struct refs_entry *e)
{
	struct lab_dir *d = ctx;
	struct lab_ent *x;

	if (d->n == d->max) {
		size_t m = d->max ? 2 * d->max : 64;
		struct lab_ent *ne = realloc(d->e, m * sizeof(*ne));

		if (!ne)
			return -ENOMEM;
		d->e = ne;
		d->max = m;
	}
	if (e->name_len > REFS_NS_NAME_MAX)
		return -ENAMETOOLONG;
	x = &d->e[d->n++];
	memcpy(x->name, e->name, 2 * (size_t)e->name_len);
	x->len = e->name_len;
	x->subtype = e->subtype;
	x->is_dir = e->is_dir;
	x->fno = e->file_number;
	x->dir = e->dir_id;
	refs_entry_id(e, &x->id);
	return 0;
}

/*
 * The ASCII letters in the other case (@k 1), all large (2) or all small
 * (3); false when that is the name itself
 */
static bool lab_recase(const u8 *in, u16 len, int k, u8 *out)
{
	bool any = false;
	u16 i;

	for (i = 0; i < len; i++) {
		u16 c = refs_le16(in + 2 * i);

		if ((k != 3 && c >= 'a' && c <= 'z') ||
		    (k != 2 && c >= 'A' && c <= 'Z')) {
			c ^= 0x20;
			any = true;
		}
		out[2 * i] = c;
		out[2 * i + 1] = c >> 8;
	}
	return any;
}

/* The entry a lookup of @name must give: index into @d, -1 for none */
static int lab_expect(const struct lab_dir *d, const u16 *map, bool cs,
		      const u8 *name, u16 len)
{
	int hit = -1;
	size_t j;

	for (j = 0; j < d->n; j++) {
		const struct lab_ent *x = &d->e[j];

		if (refs_name_eq_exact(x->name, x->len, name, len))
			return j;
		if (!cs && refs_name_eq_nocase(map, x->name, x->len, name, len))
			hit = hit < 0 ? (int)j : -2;
	}
	return hit;
}

static bool same_id(const struct refs_file_id *a, const struct refs_file_id *b)
{
	return a->dir == b->dir && a->number == b->number &&
	       a->moved == b->moved;
}

/* The same entry: kind, place of the record and identity */
static bool lab_same(const struct refs_entry *e, const struct lab_ent *x)
{
	struct refs_file_id id;

	refs_entry_id(e, &id);
	return e->subtype == x->subtype && e->is_dir == x->is_dir &&
	       e->file_number == x->fno && e->dir_id == x->dir &&
	       same_id(&id, &x->id);
}

/* Counters of one image's search cross-check */
struct lab_xc {
	struct refs_ns *ns;
	const char *dataset;
	u64 dir;
	bool cs;
	size_t names, scans;
	int bad;
};

/*
 * One name (@k 0: as stored, else as lab_recase() writes it) of entry @j:
 * the search must give the entry the listing says, and the scan the same
 * as the search
 */
static void lab_check_name(struct lab_xc *xc, const struct lab_dir *d,
			   size_t j, int k)
{
	const struct lab_ent *x = &d->e[j];
	u8 var[2 * REFS_NS_NAME_MAX];
	const u8 *nm = k ? var : x->name;
	struct refs_entry se, ce;
	int want, sret, cret;

	if (k && !lab_recase(x->name, x->len, k, var))
		return;
	xc->names++;
	/*
	 * Listed names are unique, so a name as stored, and its variant
	 * ignoring case, must give this entry; a variant in a case-sensitive
	 * directory only the entry with exactly that name.
	 */
	want = xc->cs && k ? lab_expect(d, xc->ns->upcase, true, nm, x->len) :
	       (int)j;
	sret = refs_ns_lookup(xc->ns, xc->dir, nm, x->len, &se, NULL);
	if (want >= 0 ? sret || !lab_same(&se, &d->e[want]) : sret != -ENOENT) {
		if (xc->bad++ < 3)
			printf("        # %s: dir 0x%llx name %zu/%d: search %d, want %d\n",
			       xc->dataset, (unsigned long long)xc->dir, j, k,
			       sret, want);
		return;
	}
	/* the scan guesses in case-sensitive directories; sample large ones */
	if ((xc->cs && k) || ((d->n > 2000 || k > 1) && j % 50))
		return;
	xc->scans++;
	cret = refs_ns_lookup_scan(xc->ns, xc->dir, nm, x->len, &ce, NULL);
	if (cret != sret || (!sret && !lab_same(&ce, &d->e[want]))) {
		if (xc->bad++ < 3)
			printf("        # %s: dir 0x%llx name %zu/%d: scan %d, search %d\n",
			       xc->dataset, (unsigned long long)xc->dir, j, k,
			       cret, sret);
	}
}

/*
 * Every name of every directory is looked up by search (refs_ns_lookup)
 * as stored and with its ASCII letters in the other case, all large and
 * all small, and the result must be the entry the listing says
 * (case-sensitive directories: exact names only, F-NS-024). The scan
 * (refs_ns_lookup_scan) must agree with the search for every name in
 * directories of up to 2,000 entries and for every 50th name in larger
 * ones; all large and all small for every 50th in all (spec 004 T016,
 * FR-033).
 */
static void lab_ns_search_equals_scan(struct kunit *test)
{
	u64 *todo;
	int i, k;

	need_images(test);
	todo = calloc(65536, sizeof(u64));
	KUNIT_ASSERT_NOT_NULL(test, todo);
	for (i = 0; i < nimages; i++) {
		struct lab_xc xc = { .dataset = images[i].dataset };
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;
		size_t ntodo = 1, t, j, dirs = 0;

		KUNIT_ASSERT_EQ(test, image_dev(i, false, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &xc.ns), 0);
		todo[0] = REFS_NS_ROOT;
		for (t = 0; t < ntodo; t++) {
			struct lab_dir d = {};
			struct refs_record r;

			xc.dir = todo[t];
			KUNIT_ASSERT_EQ(test, refs_ns_stat_dir(xc.ns, xc.dir, &r),
					0);
			xc.cs = r.flags_raw & 0x2;
			KUNIT_ASSERT_EQ(test, refs_ns_list(xc.ns, xc.dir, 0,
							   lab_collect, &d), 0);
			dirs++;
			for (j = 0; j < d.n; j++) {
				if (d.e[j].is_dir && ntodo < 65536)
					todo[ntodo++] = d.e[j].dir;
				for (k = 0; k < 4; k++)
					lab_check_name(&xc, &d, j, k);
			}
			free(d.e);
		}
		printf("        # %s: %zu directories, %zu lookups, %zu scans\n",
		       xc.dataset, dirs, xc.names, xc.scans);
		KUNIT_EXPECT_GT(test, xc.names, 10);
		KUNIT_EXPECT_EQ(test, xc.bad, 0);
		refs_ns_close(xc.ns);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	free(todo);
}

/* Attribute counts of one image (spec 005 T006) */
struct lab_attrs {
	size_t records, attrs, split, data, streams, sets, other, reparse, links;
};

/*
 * The reparse point of a record (spec 006 T005): parsed when the standard
 * information carries a tag, -ENODATA otherwise (F-REC-087)
 */
static int lab_reparse(struct refs_volume *vol, const struct refs_recval *rv,
		       struct lab_attrs *la)
{
	struct refs_reparse r;
	int ret = refs_reparse_read_rec(vol, rv, &r);

	if (ret == -ENODATA && !rv->rec.reparse_tag)
		return 0;
	if (!ret) {
		la->reparse++;
		la->links += r.tag == REFS_TAG_SYMLINK ||
			     r.tag == REFS_TAG_JUNCTION;
	}
	refs_reparse_free(&r);
	return ret;
}

static int lab_count_attr(void *ctx, const struct refs_attr *a)
{
	struct lab_attrs *la = ctx;

	la->attrs++;
	if (a->parts > 1)
		la->split++;
	if (a->type == REFS_ATTR_DATA)
		la->data++;
	else if (a->type == REFS_ATTR_STREAM)
		la->streams++;
	else if (a->type == REFS_ATTR_STREAMSET)
		la->sets++;
	else
		la->other++;
	return 0;
}

/*
 * Every record of every directory on all 12 images is found again
 * (refs_ns_record()) and its attributes read (refs_attr_iter()) without
 * an error: prefixes, key shapes by record schema, split values and
 * multi-level records as on real volumes (F-REC-008, F-REC-027,
 * F-REC-078, F-REC-082, F-STRM-007).
 */
static void lab_attr_all_records(struct kunit *test)
{
	u64 *todo;
	int i;

	need_images(test);
	todo = calloc(65536, sizeof(u64));
	KUNIT_ASSERT_NOT_NULL(test, todo);
	for (i = 0; i < nimages; i++) {
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;
		struct refs_ns *ns = NULL;
		struct lab_attrs la = {};
		size_t ntodo = 1, t, j;
		int bad = 0;

		KUNIT_ASSERT_EQ(test, image_dev(i, false, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
		todo[0] = REFS_NS_ROOT;
		for (t = 0; t < ntodo; t++) {
			struct lab_dir d = {};
			struct refs_entry self = { .is_dir = true,
						   .dir_id = todo[t] };
			struct refs_recval rv;
			int ret;

			/* the directory's own record */
			ret = refs_ns_record(ns, &self, &rv);
			if (!ret) {
				la.records++;
				ret = refs_attr_iter(vol, &rv, lab_count_attr, &la);
				if (!ret)
					ret = lab_reparse(vol, &rv, &la);
				refs_recval_free(&rv);
			}
			if (ret && bad++ < 3)
				printf("        # %s: dir 0x%llx: %d\n",
				       images[i].dataset,
				       (unsigned long long)todo[t], ret);
			KUNIT_ASSERT_EQ(test, refs_ns_list(ns, todo[t], 0,
							   lab_collect, &d), 0);
			for (j = 0; j < d.n; j++) {
				const struct lab_ent *x = &d.e[j];
				struct refs_entry e = {
					.name = x->name, .name_len = x->len,
					.subtype = x->subtype,
					.file_number = x->fno, .dir_id = x->dir,
					.is_dir = x->is_dir };

				if (x->is_dir) {
					if (ntodo < 65536)
						todo[ntodo++] = x->dir;
					continue;	/* read as a directory */
				}
				ret = refs_ns_record(ns, &e, &rv);
				if (!ret) {
					la.records++;
					ret = refs_attr_iter(vol, &rv, lab_count_attr,
							     &la);
					if (!ret)
						ret = lab_reparse(vol, &rv, &la);
					refs_recval_free(&rv);
				}
				if (ret && bad++ < 3)
					printf("        # %s: dir 0x%llx entry %zu: %d\n",
					       images[i].dataset,
					       (unsigned long long)todo[t], j, ret);
			}
			free(d.e);
		}
		printf("        # %s 3.%u: %zu records, %zu attributes",
		       images[i].dataset, images[i].minor, la.records, la.attrs);
		printf(" (%zu data, %zu streams, %zu sets, %zu other), %zu split,",
		       la.data, la.streams, la.sets, la.other, la.split);
		printf(" %zu reparse points (%zu links)\n", la.reparse, la.links);
		/* five links on each base image, none on the features (F-REC-087) */
		KUNIT_EXPECT_EQ(test, la.links,
				strcmp(images[i].dataset, "base") ? 0 : 5);
		KUNIT_EXPECT_EQ(test, bad, 0);
		refs_ns_close(ns);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	free(todo);
}

/* UTF-16LE bytes from hex; returns the length in bytes, or -1 */
static int unhex(const char *hex, u8 *out, size_t max)
{
	size_t n = strlen(hex) / 2, k;

	if (!strcmp(hex, "-"))
		return 0;
	if (n > max || strlen(hex) % 2)
		return -1;
	for (k = 0; k < n; k++)
		if (sscanf(hex + 2 * k, "%2hhx", &out[k]) != 1)
			return -1;
	return n;
}

/* Hash a whole stream in 1 MiB reads */
static int hash_stream(struct refs_stream *s, u8 *buf, u32 bufsz, u64 *size,
		       char hex[65])
{
	struct refs_stream_info si;
	struct refs_sha256 c;
	u8 dig[32];
	u64 off = 0;
	int ret = 0;

	refs_stream_stat(s, &si);
	refs_sha256_init(&c);
	while (off < si.size) {
		u32 done;

		ret = refs_stream_read(s, off, buf, bufsz, &done);
		if (ret || !done)
			break;
		refs_sha256_update(&c, buf, done);
		off += done;
	}
	refs_sha256_final(&c, dig);
	refs_sha256_hex(dig, hex);
	*size = off;
	return ret ? ret : (off == si.size ? 0 : -EIO);
}

/*
 * The unnamed data of every file, every named stream of files and
 * directories and every snapshot of all 12 images, hashed and compared
 * with the manifest (spec 005 SC-001 to SC-003); integrity files with every
 * data checksum verified.
 */
static void lab_data_files(struct kunit *test)
{
	static u8 path[16400], nb[2 * REFS_NS_NAME_MAX], sname[1100];
	u32 bufsz = 1 << 20;
	u8 *buf;
	char *line;
	int i;

	need_images(test);
	buf = malloc(bufsz);
	line = malloc(33000);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	KUNIT_ASSERT_NOT_NULL(test, line);
	for (i = 0; i < nimages; i++) {
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;
		struct refs_ns *ns = NULL;
		size_t files = 0, ok = 0, integ = 0, bad = 0, streams = 0, snaps = 0;
		FILE *f;

		if (!images[i].data[0])
			continue;
		f = fopen(images[i].data, "r");
		KUNIT_ASSERT_NOT_NULL(test, f);
		KUNIT_ASSERT_EQ(test, image_dev(i, false, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
		while (fgets(line, 33000, f)) {
			char kind[4], flags[4], sha[72], phex[16400], nhex[1100];
			char got[65];
			unsigned long long size;
			struct refs_stream *s;
			struct refs_entry e;
			u64 gsize = 0;
			int plen, ret;

			enum refs_stream_kind sk;
			int nlen;

			if (sscanf(line, "%3s %3s %llu %71s %16399s %1099s", kind, flags,
				   &size, sha, phex, nhex) != 6)
				continue;
			sk = kind[0] == 'S' ? REFS_S_NAMED :
			     kind[0] == 'P' ? REFS_S_SNAPSHOT : REFS_S_DATA;
			files += sk == REFS_S_DATA;
			streams += sk == REFS_S_NAMED;
			snaps += sk == REFS_S_SNAPSHOT;
			plen = unhex(phex, path, sizeof(path));
			nlen = unhex(nhex, sname, sizeof(sname));
			ret = plen < 0 || nlen < 0 ? -EINVAL :
			      refs_ns_resolve(ns, path, plen / 2, &e, nb);
			if (!ret)
				ret = refs_stream_open(ns, &e, sk, sname, nlen / 2, &s);
			if (!ret) {
				ret = hash_stream(s, buf, bufsz, &gsize, got);
				refs_stream_close(s);
			}
			if (flags[0] == 'i' && sk == REFS_S_DATA)
				integ++;	/* integrity file: all units verified */
			if (!ret && gsize == size && !strcmp(got, sha)) {
				ok++;
				continue;
			}
			if (bad++ < 4)
				printf("        # %s 3.%u: %s %s %s: %d, size %llu/%llu\n",
				       images[i].dataset, images[i].minor, kind, phex,
				       nhex, ret, (unsigned long long)gsize, size);
		}
		fclose(f);
		printf("        # %s 3.%u: %zu files, %zu streams, %zu snapshots",
		       images[i].dataset, images[i].minor, files, streams, snaps);
		printf(": %zu equal (%zu integrity files), %zu bad\n", ok, integ,
		       bad);
		KUNIT_EXPECT_EQ(test, bad, 0);
		KUNIT_EXPECT_GT(test, ok, 0);
		refs_ns_close(ns);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	free(buf);
	free(line);
}

/* The data set's live stream table (or 3.4's single table) of a record */
struct live_tab {
	u8 *val;
	u32 len;
};

static int find_live(void *ctx, const struct refs_attr *a)
{
	struct live_tab *lt = ctx;

	if (a->type != REFS_ATTR_DATA || lt->val ||
	    (a->form != REFS_AKEY_SIMPLE &&
	     !(a->has_elem && a->elem[0] == 0x1000 && !a->elem[2])))
		return 0;
	lt->val = malloc(a->len);
	if (!lt->val)
		return -ENOMEM;
	memcpy(lt->val, a->val, a->len);
	lt->len = a->len;
	return 0;
}

static int first_row(void *ctx, const struct refs_row *row)
{
	*(u64 *)ctx = refs_le64(row->val);	/* LCN (F-REC-063) */
	return REFS_ITER_STOP;
}

/*
 * The real LCN of a file's first data cluster, through the core's own
 * steps: record, data attribute, stream table, floor search, translation
 */
static int first_cluster(struct refs_volume *vol, struct refs_ns *ns,
			 const struct refs_entry *e, u64 *real)
{
	struct refs_recval rv;
	struct live_tab lt = {};
	struct refs_tree t = {};
	u8 key[8] = {};
	u64 vlcn = 0;
	int ret;

	ret = refs_ns_record(ns, e, &rv);
	if (ret)
		return ret;
	ret = refs_attr_iter(vol, &rv, find_live, &lt);
	if (!ret && !lt.val)
		ret = -ENOENT;
	if (!ret) {
		t.pc = &vol->pc;
		t.cmap = &vol->cmap;
		t.emb = lt.val;
		t.emb_len = lt.len;
		t.table_id = rv.holder;
		t.cmp = refs_cmp_extent_key;
		t.compact = true;
		ret = refs_tree_floor(&t, key, sizeof(key), first_row, &vlcn,
				      NULL);
	}
	if (!ret)
		ret = refs_vlcn_to_lcn(&vol->cmap, vlcn, real);
	free(lt.val);
	refs_recval_free(&rv);
	return ret;
}

/*
 * A flipped byte in the first data cluster of an integrity file (through
 * the overlay, the image is never written): reads of the damaged unit
 * fail with -EIO, the next unit still reads as on the undamaged volume
 * (spec 005 FR-051, FR-092, SC-003)
 */
static void lab_damage_integrity(struct kunit *test)
{
	static u8 path[16400], nb[2 * REFS_NS_NAME_MAX];
	u8 *good, *buf;
	char *line;
	int i, tested = 0, features = 0;

	need_images(test);
	line = malloc(33000);
	good = malloc(2 * 16384);
	buf = malloc(2 * 16384);
	KUNIT_ASSERT_NOT_NULL(test, line);
	KUNIT_ASSERT_NOT_NULL(test, good);
	KUNIT_ASSERT_NOT_NULL(test, buf);
	for (i = 0; i < nimages; i++) {
		struct refs_volume *vol = NULL, *dvol = NULL;
		struct refs_dev *dev = NULL, *ov = NULL;
		struct refs_ns *ns = NULL, *dns = NULL;
		u32 cs = images[i].cluster_size, unit = cs == 4096 ? 4096 : 16384;
		struct refs_stream *s;
		struct refs_entry e;
		bool found = false;
		u64 real = 0;
		int plen = 0;
		u32 done;
		FILE *f;

		if (!images[i].data[0])
			continue;
		f = fopen(images[i].data, "r");
		KUNIT_ASSERT_NOT_NULL(test, f);
		KUNIT_ASSERT_EQ(test, image_dev(i, false, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
		while (!found && fgets(line, 33000, f)) {
			char kind[4], flags[4], sha[72], phex[16400], nhex[1100];
			unsigned long long size;

			if (sscanf(line, "%3s %3s %llu %71s %16399s %1099s", kind, flags,
				   &size, sha, phex, nhex) != 6 || strcmp(kind, "F") ||
			    flags[0] != 'i' || size < 3ULL * unit)
				continue;
			plen = unhex(phex, path, sizeof(path));
			found = plen > 0 &&
				!refs_ns_resolve(ns, path, plen / 2, &e, nb);
		}
		fclose(f);
		if (!found) {		/* base images have no integrity files */
			refs_ns_close(ns);
			refs_volume_close(vol);
			refs_dev_put(dev);
			continue;
		}
		/* the undamaged bytes of the first two units */
		KUNIT_ASSERT_EQ(test, refs_stream_open(ns, &e, REFS_S_DATA, NULL, 0,
						       &s), 0);
		KUNIT_ASSERT_EQ(test, refs_stream_read(s, 0, good, 2 * unit, &done),
				0);
		refs_stream_close(s);
		KUNIT_ASSERT_EQ(test, first_cluster(vol, ns, &e, &real), 0);

		/* the same volume through an overlay with one byte flipped */
		KUNIT_ASSERT_EQ(test, image_dev(i, true, &ov), 0);
		KUNIT_ASSERT_EQ(test, rb_overlay_flip(ov, real * cs + 100, 1), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(ov, NULL, &dvol), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_open(dvol, &dns), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_resolve(dns, path, plen / 2, &e, nb),
				0);
		KUNIT_ASSERT_EQ(test, refs_stream_open(dns, &e, REFS_S_DATA, NULL, 0,
						       &s), 0);
		KUNIT_EXPECT_EQ(test, refs_stream_read(s, 0, buf, 10, &done), -EIO);
		KUNIT_EXPECT_EQ(test, refs_stream_read(s, unit - 4, buf, 8, &done),
				-EIO);
		KUNIT_ASSERT_EQ(test, refs_stream_read(s, unit, buf, unit, &done), 0);
		KUNIT_EXPECT_EQ(test, done, unit);
		KUNIT_EXPECT_TRUE(test, !memcmp(buf, good + unit, unit));
		refs_stream_close(s);
		printf("        # %s 3.%u: damaged unit refused, next unit intact\n",
		       images[i].dataset, images[i].minor);
		tested++;
		refs_ns_close(dns);
		refs_volume_close(dvol);
		refs_dev_put(ov);
		refs_ns_close(ns);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	/* every features image in the list (3.1 to 3.4, 3.7, 3.14, both
	 * cluster sizes in the full cache: 12)
	 */
	for (i = 0; i < nimages; i++)
		features += !strcmp(images[i].dataset, "features");
	KUNIT_EXPECT_GT(test, tested, 0);
	KUNIT_EXPECT_EQ(test, tested, features);
	free(line);
	free(good);
	free(buf);
}

/*
 * Spec 030 T009: the self reference and the root references of both
 * checkpoints of a Windows-made image, rebuilt from their fields with the
 * writers of spec 030 block B and compared with the stored bytes: the whole
 * checkpoint cluster sealed again, every root reference put again, and,
 * for the roots addressed with real LCNs, the digest computed again from
 * the page. 3.4, 3.7 and 3.14 only (the versions the facts of F-CSUM-008
 * describe), at the cluster sizes of the images found.
 */
static void lab_ckpt_rebuild_refs(struct kunit *test)
{
	unsigned int checked = 0, copies = 0;
	int i;

	need_images(test);
	for (i = 0; i < nimages; i++) {
		const struct image *im = &images[i];
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;
		unsigned int c;

		if (im->minor != 4 && im->minor != 7 && im->minor != 14)
			continue;
		KUNIT_ASSERT_EQ(test, image_dev(i, false, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		/* the volume's own checksum type is one the writer accepts */
		KUNIT_EXPECT_EQ(test, refs_wr_vbr_csum_check(&vol->vbr), 0);

		for (c = 0; c < REFS_SUPB_CKPT_COUNT; c++) {
			u32 cs = vol->vbr.cluster_size, ref_off, ref_size, arr, r;
			u64 lcn = vol->sb.ckpt_lcn[c];
			struct refs_pageref self, root, built;
			struct refs_ckpt ck;
			u8 *orig = malloc(cs), *copy = malloc(cs);
			u8 *page = malloc(vol->vbr.page_size);
			u8 refbuf[REFS_REF_SIZE_LARGE];
			int type;

			KUNIT_ASSERT_NOT_NULL(test, orig);
			KUNIT_ASSERT_NOT_NULL(test, copy);
			KUNIT_ASSERT_NOT_NULL(test, page);
			KUNIT_ASSERT_EQ(test, refs_read_cluster(dev, &vol->vbr, lcn,
								orig), 0);
			/* a copy that does not parse (a torn or old one) is skipped */
			if (refs_ckpt_parse(orig, &vol->vbr, lcn, &ck))
				goto next;
			copies++;
			ref_off = refs_le32(orig + REFS_CKPT_SELF_REF_OFF);
			ref_size = refs_le32(orig + REFS_CKPT_REF_SIZE_OFF);

			/* F-CSUM-008 and F-CSUM-011: size and type by the rules */
			KUNIT_EXPECT_EQ(test, (int)ref_size,
					refs_wr_ckpt_ref_size(im->minor, 8));
			type = refs_wr_self_csum_type(cs);
			KUNIT_ASSERT_EQ(test, refs_pageref_parse(orig + ref_off,
								 cs - ref_off,
								 ref_size, 1,
								 &self), 0);
			KUNIT_EXPECT_EQ(test, self.csum_type, type);
			KUNIT_EXPECT_EQ(test, self.lcn[0], lcn);

			/* the whole cluster, sealed again from its fields */
			memcpy(copy, orig, cs);
			memset(copy + ref_off, 0xa5, ref_size);
			KUNIT_ASSERT_EQ(test, refs_self_csum_seal(copy, cs, ref_off,
								  ref_size, lcn,
								  type), 0);
			KUNIT_EXPECT_MEMEQ(test, copy, orig, cs);

			/* every root reference put again from its parsed fields */
			arr = (ck.flags & REFS_CKPT_FLAG_INDIRECT) ?
			      refs_le32(orig + REFS_CKPT_ROOT_LIST_OFF) :
			      REFS_CKPT_ROOT_LIST_OFF;
			for (r = 0; r < REFS_CKPT_ROOT_COUNT; r++) {
				u32 off = refs_le32(orig + arr + 4 * r);
				u32 n = vol->vbr.clusters_per_page, j;

				KUNIT_ASSERT_EQ(test, refs_pageref_parse(orig + off,
									 cs - off,
									 ref_size, n,
									 &root), 0);
				KUNIT_ASSERT_EQ(test, refs_pageref_put(refbuf, ref_size,
								       &root), 0);
				KUNIT_EXPECT_MEMEQ(test, refbuf, orig + off,
						   ref_size);
				/* the digest again from the page, real roots only */
				if (!ck.groots[r].real || root.csum_type !=
				    refs_wr_page_csum_type())
					continue;
				for (j = 0; j < n; j++) {
					int rr = refs_read_cluster(dev, &vol->vbr,
								   root.lcn[j],
								   page + j * cs);

					KUNIT_ASSERT_EQ(test, rr, 0);
				}
				KUNIT_ASSERT_EQ(test,
						refs_pageref_build(&built,
								   root.csum_type,
								   root.lcn, n, page,
								   vol->vbr.page_size),
						0);
				KUNIT_EXPECT_TRUE(test, built.digest == root.digest);
				checked++;
			}
next:
			free(orig);
			free(copy);
			free(page);
		}
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	printf("        # %u checkpoint copies rebuilt, %u root digests recomputed\n",
	       copies, checked);
	if (!checked)
		kunit_skip(test, "no 3.4, 3.7 or 3.14 image in the list");
}

/*
 * Spec 030 T015: every B+ tree page of the global tables and of every
 * object's tree on the Windows-made images, rebuilt with the page builder
 * from what the reader finds in it (rows, flags, counters, table-specific
 * area, the header values passed in). A page laid out the way the builder
 * lays out a page (rows tiling the row area in key order, key index at the
 * end, no delta keys) is compared byte by byte, under a mask over what the
 * facts leave to the writer: the pass count (F-BTREE-006, written as 0) and
 * the free space (F-WR-023, written as zeros); node flags and the key index
 * entries are compared as they are (F-WR-077, F-BTREE-038), except the
 * handful of 3.14 entries whose high 16 bits are not 0xFFFF (left from an
 * earlier delta-coded state, F-BTREE-038), which are counted. Any other
 * page (dead rows, rows in insertion order, delta keys,
 * a key index not at the end: Windows leaves those as they come) is
 * rebuilt too and must read back with the same rows, flags and counters.
 */
struct rebuild {
	struct kunit *test;
	const struct refs_vbr *v;
	u32 volsig;
	u32 schema;		/* schema of the last root seen */
	u8 *a, *b;		/* original and rebuilt, masked */
	unsigned int pages, exact, masked, same_rows, skipped, differ;
	unsigned int layout, stale, loose[4];
	unsigned int shown;
};

/* why a page is not compared byte by byte */
enum { LS_DELTA, LS_DEAD, LS_KIDX };

static u32 rb_al8(u32 v)
{
	return (v + 7) & ~7U;
}

/* mask what the writer is free in (see the comment above) */
static void rebuild_mask(u8 *d, u32 ihdr, u32 ks, u32 re)
{
	memset(d + 0x18, 0, 8);
	memset(d + ihdr + re, 0, ks - re);
}

/* Entries of the original whose high 16 bits are not 0xFFFF: zero in both */
static bool rebuild_stale_high(u8 *orig, u8 *built, u32 ihdr, u32 ks, u32 nrows)
{
	bool any = false;
	u32 i;

	for (i = 0; i < nrows; i++) {
		u8 *e = orig + ihdr + ks + 4 * i;

		if (e[2] == 0xff && e[3] == 0xff)
			continue;
		e[2] = 0;
		e[3] = 0;
		built[ihdr + ks + 4 * i + 2] = 0;
		built[ihdr + ks + 4 * i + 3] = 0;
		any = true;
	}
	return any;
}

/* The rebuilt page @w reads back with the rows and counters of @o */
static bool rebuild_same_rows(const struct rebuild *r, const struct refs_page *o,
			      const struct refs_wpage *w)
{
	struct refs_page p = {};
	u32 i;

	p.data = w->data;
	p.size = w->size;
	if (refs_page_parse(&p, w->self, r->volsig, o->table_id,
			    o->root ? REFS_PAGE_ROOT : 0))
		return false;
	if (p.nrows != o->nrows || p.level != o->level || p.root != o->root ||
	    (p.node_flags & 3) != (o->node_flags & 3))
		return false;
	if (o->root && (p.schema != o->schema || p.pages_below != o->pages_below ||
			p.tree_rows != o->tree_rows))
		return false;
	for (i = 0; i < o->nrows; i++) {
		struct refs_row x, y;

		refs_page_row(o, i, &x);
		refs_page_row(&p, i, &y);
		if (x.key_len != y.key_len || x.val_len != y.val_len ||
		    x.flags != y.flags || memcmp(x.key, y.key, x.key_len) ||
		    memcmp(x.val, y.val, x.val_len))
			return false;
	}
	return true;
}

static void rebuild_seen(void *ctx, const u64 *lcns, u32 nlcns,
			 const struct refs_page *pg)
{
	struct rebuild *r = ctx;
	struct refs_wpage_args a = {};
	struct refs_wpage w;
	const u8 *d = pg->data;
	u32 space = pg->size - pg->ihdr, re, ks, ke, off = REFS_IHDR_SIZE, i, tsa;
	bool layout_diff = false, bytewise = true;
	u64 self[REFS_REF_LCNS];
	int ret;

	r->pages++;
	if (pg->root)
		r->schema = pg->schema;
	if (pg->node_flags & 0x08) {
		bytewise = false;
		r->loose[LS_DELTA]++;
	}
	re = refs_le32(d + pg->ihdr + REFS_IHDR_ROWS_END_OFF);
	ks = refs_le32(d + pg->ihdr + REFS_IHDR_KIDX_START_OFF);
	ke = refs_le32(d + pg->ihdr + REFS_IHDR_KIDX_END_OFF);
	if (ke != space || ks != space - 4 * pg->nrows) {
		bytewise = false;
		r->loose[LS_KIDX]++;
	}
	/* the rows tile the row area in key order: no dead rows */
	for (i = 0; i < pg->nrows; i++) {
		u32 e = refs_le32(d + pg->kidx + 4 * i) &
			0xFFFF;
		const u8 *row = d + pg->ihdr + e;

		if (refs_le16(row + REFS_ROW_FLAGS_OFF) & REFS_ROW_FLAG_COMPACT) {
			r->skipped++;	/* compact rows: stream tables, not built */
			return;
		}
		if (e != off)
			bytewise = false;
		off += refs_le32(row + REFS_ROW_SIZE_OFF);
	}
	if (off != re)
		bytewise = false;
	if (!bytewise && !(pg->node_flags & 0x08))
		r->loose[LS_DEAD]++;
	a.v = r->v;
	a.volsig = r->volsig;
	a.table_id = pg->table_id;
	a.schema = r->schema;
	a.clock = refs_le64(d + REFS_HDR_CLOCK_OFF);
	a.level = pg->level;
	a.root = pg->root;
	for (i = 0; i < REFS_REF_LCNS; i++)
		self[i] = refs_le64(d + REFS_HDR_SELF_LCN_OFF + 8 * i);
	a.lcns = self;
	if (pg->root) {
		tsa = refs_le32(d + REFS_PAGE_IHDR_PTR_OFF) - REFS_IROOT_MIN_FIXED;
		a.tsa = d + REFS_HDR_SIZE + REFS_IROOT_MIN_FIXED;
		a.tsa_len = tsa;
		a.vol_value = refs_le16(d + REFS_HDR_SIZE + 0x14);
		a.pages_below = pg->pages_below;
		a.tree_rows = pg->tree_rows;
	}
	ret = refs_wpage_init(&w, &a);
	if (ret) {
		KUNIT_EXPECT_EQ(r->test, ret, 0);
		r->differ++;
		return;
	}
	for (i = 0; i < pg->nrows && !ret; i++) {
		bool keyed = !pg->level && refs_wpage_schema_keyed(r->schema);
		struct refs_row row;
		const u8 *rr;

		refs_page_row(pg, i, &row);
		rr = d + pg->ihdr + (refs_le32(d + pg->kidx + 4 * i) & 0xFFFF);
		if (refs_le16(rr + REFS_ROW_KEY_OFF_OFF) != REFS_ROW_HDR_SIZE ||
		    refs_le16(rr + REFS_ROW_VAL_OFF_OFF) !=
		    (keyed ? REFS_ROW_HDR_SIZE :
		     rb_al8(REFS_ROW_HDR_SIZE + row.key_len)) ||
		    refs_le32(rr + REFS_ROW_SIZE_OFF) !=
		    (keyed ? refs_wpage_keyed_row_size(row.val_len) :
		     refs_wpage_row_size(row.key_len, row.val_len)))
			layout_diff = true;
		ret = refs_wpage_add_row(&w, &row);
	}
	if (!ret)
		ret = refs_wpage_seal(&w);
	if (ret) {
		if (r->shown++ < 8)
			printf("        # page of table 0x%llx level %u: rebuild failed (%d)\n",
			       (unsigned long long)pg->table_id, pg->level, ret);
		r->differ++;
		refs_wpage_free(&w);
		return;
	}
	if (layout_diff)
		r->layout++;
	if (!bytewise) {
		if (rebuild_same_rows(r, pg, &w)) {
			r->same_rows++;
		} else {
			r->differ++;
			if (r->shown++ < 8)
				printf("        # table 0x%llx level %u: rows differ\n",
				       (unsigned long long)pg->table_id, pg->level);
		}
	} else if (!memcmp(d, w.data, pg->size)) {
		r->exact++;
	} else {
		u32 first = 0;

		memcpy(r->a, d, pg->size);
		memcpy(r->b, w.data, pg->size);
		if (rebuild_stale_high(r->a, r->b, pg->ihdr, ks, pg->nrows))
			r->stale++;
		rebuild_mask(r->a, pg->ihdr, ks, re);
		rebuild_mask(r->b, pg->ihdr, ks, re);
		if (!memcmp(r->a, r->b, pg->size)) {
			r->masked++;
		} else {
			while (r->a[first] == r->b[first])
				first++;
			r->differ++;
			if (r->shown++ < 8)
				printf("        # table 0x%llx level %u: +0x%x %02x vs %02x\n",
				       (unsigned long long)pg->table_id, pg->level,
				       first, r->a[first], r->b[first]);
		}
	}
	refs_wpage_free(&w);
}

static void lab_wpage_rebuild(struct kunit *test)
{
	struct rebuild r = {};
	struct objlist *l;
	unsigned int images_done = 0;
	int i, k;
	u64 j;

	need_images(test);
	l = calloc(1, sizeof(*l));
	KUNIT_ASSERT_NOT_NULL(test, l);
	r.test = test;
	for (i = 0; i < nimages; i++) {
		struct refs_volume *vol = NULL;
		struct refs_dev *dev = NULL;
		unsigned int before[8] = { r.pages, r.exact, r.masked, r.skipped,
					   r.differ, 0, r.layout, r.same_rows };

		if (images[i].minor != 4 && images[i].minor != 7 &&
		    images[i].minor != 14)
			continue;
		KUNIT_ASSERT_EQ(test, image_dev(i, false, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		r.v = &vol->vbr;
		r.volsig = vol->sb.volsig;
		r.a = malloc(vol->vbr.page_size);
		r.b = malloc(vol->vbr.page_size);
		KUNIT_ASSERT_NOT_NULL(test, r.a);
		KUNIT_ASSERT_NOT_NULL(test, r.b);
		vol->pc.seen = rebuild_seen;
		vol->pc.seen_ctx = &r;
		for (k = 0; k < REFS_CKPT_ROOT_COUNT; k++) {
			const struct refs_global_root *g = &refs_global_roots[k];
			struct refs_tree t = {
				.pc = &vol->pc, .cmap = g->real ? NULL : &vol->cmap,
				.root = &vol->ck.roots[k], .table_id = g->table_id,
				.cmp = root_cmp(k) };

			r.schema = g->schema;
			KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, hash_row,
							     &(struct hash){ 0, ~0ULL },
							     NULL), 0);
		}
		l->n = 0;
		KUNIT_ASSERT_EQ(test, refs_obj_iter(vol, add_obj, l), 0);
		for (j = 0; j < l->n; j++) {
			struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
					       .root = &l->root[j],
					       .table_id = l->id[j] };

			KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, hash_row,
							     &(struct hash){ 0, ~0ULL },
							     NULL), 0);
		}
		printf("        # %s 3.%u: %u pages: %u identical, %u under the mask, ",
		       images[i].dataset, images[i].minor, r.pages - before[0],
		       r.exact - before[1], r.masked - before[2]);
		printf("%u same rows, %u compact, %u differ (layout: %u)\n",
		       r.same_rows - before[7], r.skipped - before[3],
		       r.differ - before[4], r.layout - before[6]);
		images_done++;
		vol->pc.seen = NULL;
		vol->pc.seen_ctx = NULL;
		free(r.a);
		free(r.b);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	free(l);
	printf("        # %u pages in %u images: %u byte-identical, %u under the mask, ",
	       r.pages, images_done, r.exact, r.masked);
	printf("%u rebuilt with the same rows (delta keys %u, ",
	       r.same_rows, r.loose[LS_DELTA]);
	printf("dead rows or other order %u, key index not at the end %u), ",
	       r.loose[LS_DEAD], r.loose[LS_KIDX]);
	printf("%u compact (not built), %u differ; %u pages with stale key index high bits\n",
	       r.skipped, r.differ, r.stale);
	if (!images_done)
		kunit_skip(test, "no 3.4, 3.7 or 3.14 image in the list");
	KUNIT_EXPECT_EQ(test, r.differ, 0);
	KUNIT_EXPECT_GT(test, r.exact + r.masked + r.same_rows, 0);
}

static struct kunit_case refs_lab_test_cases[] = {
	KUNIT_CASE(lab_open_values),
	KUNIT_CASE(lab_full_walk),
	KUNIT_CASE(lab_lookup_equals_scan),
	KUNIT_CASE(lab_fallbacks),
	KUNIT_CASE(lab_ns_lookups),
	KUNIT_CASE(lab_ns_search_equals_scan),
	KUNIT_CASE(lab_attr_all_records),
	KUNIT_CASE(lab_data_files),
	KUNIT_CASE(lab_damage_integrity),
	KUNIT_CASE(lab_ckpt_rebuild_refs),
	KUNIT_CASE(lab_wpage_rebuild),
	{}
};

static struct kunit_suite refs_lab_test_suite = {
	.name = "refs_lab",
	.test_cases = refs_lab_test_cases,
};

kunit_test_suite(refs_lab_test_suite);
