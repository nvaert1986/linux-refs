// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_v1x_test.c - fsck.refs on ReFS 1.1 and 1.2 (spec 058 R8, R9,
 * R10, R12): damage in the allocator tables and in a file's record of
 * volumes Windows made, each kind alone and all of them in one run with its
 * undo. In memory. Userspace only; invented damage.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_btree.h"
#include "refs_ckpt.h"
#include "refs_crc.h"
#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_replay.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_w1x_alloc.h"
#include "refs_wdev.h"
#include "refs_wtx.h"

#define LIMIT	(64ULL << 20)
#define BS	REFS_V1X_BLOCK_SIZE
#define BPC	4
#define BIT_OF(c)	(1U << REFS_CLS_##c)
#define REC_LEN	0x410		/* a file's record (F-V1X-045) */
#define ROOT_0D	2

static const char *const lab[] = {
	"4kn1x/v11-4kn-f1_after.raw", "4kn1x/v11-4kn-k3_after.raw",
	"4kn1x/v12-4kn-f1_after.raw", "4kn1x/v12-4kn-k3_after.raw",
	"move1x/exp061_before.raw", "move1x/exp061_after.raw",
	"move1x/exp062_after.raw", "move1x/exp111_before.raw",
};

enum { SIZE, INUSE, COUNT, LEAK, LEAK_RUN, KINDS };

static const struct refs_fsck_step steps[KINDS] = {
	[SIZE] = { "the sizes", BIT_OF(SIZE), REFS_FSCK_MAY_SIZE,
		   refs_fsck_fix_size, NULL },
	[INUSE] = { "clusters in use", BIT_OF(INUSE), 0, refs_fsck_fix_inuse,
		    NULL },
	[COUNT] = { "the counts", BIT_OF(COUNT), 0, refs_fsck_fix_count, NULL },
	[LEAK] = { "lost space", BIT_OF(LEAK), 0, refs_fsck_fix_leak, NULL },
	[LEAK_RUN] = { "lost blocks", BIT_OF(LEAK), 0, refs_fsck_fix_leak,
		       NULL },
};

/* What one volume offers to damage */
struct target {
	u64 data;	/* a cluster of file data */
	u64 clear;	/* a free cluster in a range that has a row */
	u64 block;	/* a free block of the runs */
};

/*
 * All findings but one: Windows may leave the row count of the object table
 * too low (F-V1X-045), and any commit that writes that table puts it right
 */
static u32 all(const struct refs_strict_report *r)
{
	u32 i, n = r->errors + r->warnings;

	for (i = 0; i < r->n; i++)
		n -= r->f[i].sev == REFS_STRICT_WARN &&
		     strstr(r->f[i].text, "rows stored in the object table");
	return n;
}

static u32 count(const struct refs_strict_report *r, u32 classes)
{
	u32 i, n = 0;

	for (i = 0; i < r->n; i++)
		n += r->f[i].sev != REFS_STRICT_INFO &&
		     classes & 1U << r->f[i].at.cls;
	return n;
}

static bool get(const struct refs_w1x_arow *r, u32 i)
{
	return r->bm[i / 8] >> (i % 8) & 1;
}

static void look_for(struct kunit *test, struct refs_volume *vol,
		     struct target *t)
{
	const struct refs_w1x_atab *tab;
	struct refs_w1x_alloc a;
	struct refs_strict_report r = { .keep = true };
	u32 i, k;

	KUNIT_ASSERT_EQ(test, refs_strict_run(vol, &r), 0);
	KUNIT_ASSERT_TRUE(test, r.exact);
	KUNIT_EXPECT_EQ(test, r.nruns, 0U);
	KUNIT_EXPECT_EQ(test, r.nfix, 0U);
	KUNIT_ASSERT_NOT_NULL(test, r.data);
	for (i = 0; i < vol->vbr.v1x_blocks / BPC && !t->data; i++)
		if (r.data[i / 8] >> (i % 8) & 1)
			t->data = i;
	refs_strict_free(&r);
	KUNIT_ASSERT_EQ(test, refs_w1x_alloc_load(&a, vol), 0);
	tab = &a.tab[REFS_W1X_0D];
	/* from the end: far from what a commit takes */
	for (i = tab->n; i-- > 0 && !t->clear;)
		for (k = tab->rows[i].bits; k-- > 0 && !t->clear;)
			if (!get(&tab->rows[i], k))
				t->clear = tab->rows[i].start / BPC + k;
	tab = &a.tab[REFS_W1X_0C];
	for (i = tab->n; i-- > 0 && !t->block;)
		for (k = tab->rows[i].bits; k-- > 0 && !t->block;)
			if (!get(&tab->rows[i], k))
				t->block = tab->rows[i].start + k;
	refs_w1x_alloc_release(&a);
	KUNIT_ASSERT_TRUE(test, t->data && t->clear && t->block);
}

/* The opposite of a repair: a bit cleared or set that was right */
static void wrong_bit(struct kunit *test, struct refs_dev *dev, u64 at,
		      bool blocks, enum refs_strict_cls cls)
{
	struct refs_strict_run run = {
		.lcn = at, .len = 1, .cls = cls, .blocks = blocks,
	};
	const struct refs_strict_report map = { .runs = &run, .nruns = 1 };
	struct refs_volume *vol;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_fsck_commit_v1x(dev, vol, &map, cls, NULL,
						   NULL), 0);
	refs_volume_close(vol);
}

struct one_file {
	struct refs_volume *vol;
	u64 dir;
	u8 key[600];
	u16 klen;
	u64 size;
};

static int file_row(void *ctx, const struct refs_row *row)
{
	struct one_file *f = ctx;

	if (row->key_len < 4 || refs_le32(row->key) != 0x00010030 ||
	    row->val_len != REC_LEN || row->key_len > sizeof(f->key))
		return 0;
	memcpy(f->key, row->key, row->key_len);
	f->klen = row->key_len;
	return REFS_ITER_STOP;
}

static int folder(void *ctx, const struct refs_object *o)
{
	struct one_file *f = ctx;
	struct refs_tree t = { .pc = &f->vol->pc, .cmap = &f->vol->cmap,
			       .root = &o->root, .table_id = o->id };
	int ret;

	if (o->id < 0x600)
		return 0;
	f->dir = o->id;
	ret = refs_tree_iter(&t, file_row, f, NULL);
	return ret < 0 ? ret : f->klen ? REFS_ITER_STOP : 0;
}

static int wrong_size(struct refs_ns *ns, struct refs_wtx *tx,
		      const struct refs_strict_report *map, void *ctx)
{
	struct one_file f = { .vol = ns->vol };
	int ret = refs_obj_iter(ns->vol, folder, &f);

	(void)map;
	(void)ctx;
	if (ret < 0)
		return ret;
	if (!f.klen)
		return -ENOENT;
	return refs_fsck_set_field(ns, tx, f.dir, f.key, f.klen,
				   REFS_WREC_F_SIZE, 0x123456789);
}

static void ref_put(u8 *p, u64 block, u64 digest)
{
	const struct refs_pageref ref = {
		.lcn = { block }, .csum_type = REFS_CSUM_CRC64,
		.digest_len = 8, .digest = digest,
	};

	refs_pageref_put_v1x(p, &ref);
}

/* The free count of the last row of table 0x0D, everything above it right */
static void wrong_count(struct kunit *test, struct refs_dev *dev)
{
	struct refs_volume *vol;
	u8 *pg = malloc(BS), *ck = malloc(BS);
	u32 o, at = 0;
	u64 root;
	int i;

	KUNIT_ASSERT_TRUE(test, pg && ck);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	root = vol->ck.roots[ROOT_0D].lcn[0];
	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, root * BS, pg, BS), 0);
	for (o = 0; o + 0x38 <= BS; o += 8)
		if (refs_le64(pg + o + 8) == 4096 &&
		    refs_le32(pg + o + 0x14) == 1024 &&
		    refs_le32(pg + o + 0x18) == 2 &&
		    refs_le32(pg + o + 0x30) == 0x38)
			at = o;
	KUNIT_ASSERT_NE(test, at, 0U);
	refs_put_le32(pg + at + 0x1C, refs_le32(pg + at + 0x1C) + 5);
	KUNIT_ASSERT_EQ(test, refs_dev_write(dev, root * BS, pg, BS), 0);
	for (i = 0; i < 2; i++) {
		u64 b = vol->sb.ckpt_lcn[i];

		KUNIT_ASSERT_EQ(test, refs_dev_read(dev, b * BS, ck, BS), 0);
		KUNIT_ASSERT_EQ(test, refs_le64(ck + 0x98 + 0x18 * ROOT_0D),
				root);
		ref_put(ck + 0x98 + 0x18 * ROOT_0D, root,
			refs_crc64_nvme(pg, BS));
		memset(ck + 0x80, 0, 0x18);
		ref_put(ck + 0x80, b, refs_crc64_nvme(ck, BS));
		KUNIT_ASSERT_EQ(test, refs_dev_write(dev, b * BS, ck, BS), 0);
	}
	refs_volume_close(vol);
	free(pg);
	free(ck);
}

static void hurt(struct kunit *test, struct refs_dev *dev,
		 const struct target *t, int kind)
{
	switch (kind) {
	case SIZE:
		KUNIT_ASSERT_EQ(test, refs_fsck_commit(dev, NULL, NULL,
						       wrong_size, NULL), 0);
		break;
	case INUSE:
		wrong_bit(test, dev, t->data, false, REFS_CLS_LEAK);
		break;
	case COUNT:
		wrong_count(test, dev);
		break;
	case LEAK:
		wrong_bit(test, dev, t->clear, false, REFS_CLS_INUSE);
		break;
	default:
		wrong_bit(test, dev, t->block, true, REFS_CLS_INUSE);
	}
}

/* One kind of damage: found as such, repaired, nothing else changed */
static void one_kind(struct kunit *test, struct refs_dev *dev,
		     const struct target *t, u32 found, int kind,
		     const char *name)
{
	struct refs_fsck_eng *e;
	enum refs_fsck_try res;
	struct refs_dev *ovl;
	char why[256] = "";

	KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT, &ovl), 0);
	hurt(test, ovl, t, kind);
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(ovl, LIMIT, NULL, &e), 0);
	KUNIT_EXPECT_GT(test, all(refs_fsck_eng_report(e)), found);
	KUNIT_EXPECT_GT(test, count(refs_fsck_eng_report(e),
				    steps[kind].classes), 0U);
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &steps[kind], &res, why,
						sizeof(why)), 0);
	if (res != REFS_FSCK_DONE)
		printf("        # %s: %s: %d %s\n", name, steps[kind].name, res,
		       why);
	KUNIT_EXPECT_EQ(test, res, REFS_FSCK_DONE);
	KUNIT_EXPECT_EQ(test, all(refs_fsck_eng_report(e)), found);
	refs_fsck_eng_free(e);
	refs_dev_put(ovl);
}

static int yes(void *ctx, const char *question)
{
	(void)question;
	++*(u32 *)ctx;
	return 1;
}

/* All kinds at once through the whole run, and the undo */
static void all_kinds(struct kunit *test, struct refs_dev *dev,
		      const struct target *t, u32 found, const char *name)
{
	char undo[] = "/tmp/refs-fsck-v1x-XXXXXX", why[256];
	struct refs_fsck_list was = {}, now = {};
	struct refs_strict_report r = {};
	struct refs_dev *bad, *work;
	struct refs_volume *vol;
	struct refs_fsck_run run = { .ask = yes, .undo_file = undo };
	u8 *a = malloc(BS), *b = malloc(BS);
	u32 asked = 0, i;
	int fd, code;
	u64 at;

	KUNIT_ASSERT_TRUE(test, a && b);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_fsck_list_make(vol, &was), 0);
	refs_volume_close(vol);
	KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT, &bad), 0);
	/* the count last: any commit after it would put it right */
	hurt(test, bad, t, SIZE);
	hurt(test, bad, t, LEAK_RUN);
	hurt(test, bad, t, LEAK);
	hurt(test, bad, t, INUSE);
	hurt(test, bad, t, COUNT);
	KUNIT_ASSERT_EQ(test, refs_rovl_create(bad, false, LIMIT, &work), 0);
	fd = mkstemp(undo);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	close(fd);
	unlink(undo);
	run.dev = work;
	run.ask_ctx = &asked;
	run.out = fopen(getenv("REFS_FSCK_OUT") ? getenv("REFS_FSCK_OUT") :
			"/dev/null", "a");
	KUNIT_ASSERT_NOT_NULL(test, run.out);
	code = refs_fsck_repair(&run);
	KUNIT_EXPECT_TRUE(test, code & REFS_FSCK_EXIT_FIXED);
	KUNIT_EXPECT_EQ(test, code & ~REFS_FSCK_EXIT_FIXED, 0);
	KUNIT_EXPECT_GT(test, asked, 2U);
	KUNIT_ASSERT_EQ(test, refs_volume_open(work, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_fsck_look(vol, &r), 0);
	for (i = 0; all(&r) != found && i < r.n; i++)
		if (r.f[i].sev != REFS_STRICT_INFO)
			printf("        # %s: left: %s %s\n", name,
			       r.f[i].check, r.f[i].text);
	KUNIT_EXPECT_EQ(test, all(&r), found);
	KUNIT_EXPECT_TRUE(test, r.clean);
	refs_strict_free(&r);
	KUNIT_ASSERT_EQ(test, refs_fsck_list_make(vol, &now), 0);
	KUNIT_EXPECT_TRUE(test, refs_fsck_list_same(&was, &now, 0, why,
						    sizeof(why)));
	refs_fsck_list_free(&now);
	refs_volume_close(vol);
	KUNIT_EXPECT_EQ(test, refs_fsck_unrepair(&run), REFS_FSCK_EXIT_OK);
	/* the metadata at the start, and both ends of the volume */
	for (at = 0; at < dev->size; at += BS) {
		if (at == 32ULL << 20)
			at = dev->size - (32ULL << 20);
		KUNIT_ASSERT_EQ(test, refs_dev_read(bad, at, a, BS), 0);
		KUNIT_ASSERT_EQ(test, refs_dev_read(work, at, b, BS), 0);
		KUNIT_ASSERT_EQ(test, memcmp(a, b, BS), 0);
	}
	fclose(run.out);
	unlink(undo);
	refs_fsck_list_free(&was);
	refs_dev_put(work);
	refs_dev_put(bad);
	free(a);
	free(b);
}

static void v1x_lab(struct kunit *test)
{
	const char *dir = getenv("REFS_FSCK_DIR");
	unsigned int i;
	int k;

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	setenv("REFS_TEST_FSCK_ALL", "1", 1);
	for (i = 0; i < ARRAY_SIZE(lab); i++) {
		struct refs_strict_report r = {};
		struct target t = { 0 };
		struct refs_volume *vol;
		struct refs_dev *dev;
		char path[512];
		u32 found;

		snprintf(path, sizeof(path), "%s/%s", dir, lab[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_look(vol, &r), 0);
		found = all(&r);
		refs_strict_free(&r);
		look_for(test, vol, &t);
		refs_volume_close(vol);
		for (k = 0; k < KINDS; k++)
			one_kind(test, dev, &t, found, k, lab[i]);
		all_kinds(test, dev, &t, found, lab[i]);
		refs_dev_put(dev);
	}
	unsetenv("REFS_TEST_FSCK_ALL");
}

/*
 * SC-003: the repair of several kinds cut at every write leaves a volume that
 * opens and is rated no worse than before, and the undo has every byte back
 */
static void cut_one(struct kunit *test, struct refs_dev *dev,
		    const struct target *t, const char *name)
{
	static const int order[] = { INUSE, COUNT, LEAK, LEAK_RUN, SIZE };
	u8 *a = malloc(BS), *b = malloc(BS);
	u32 before, k, i, worse = 0;
	struct refs_fsck_eng *e;
	struct refs_undo *u;
	struct refs_dev *bad;
	bool more = true;
	u64 at;

	KUNIT_ASSERT_TRUE(test, a && b);
	KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT, &bad), 0);
	hurt(test, bad, t, SIZE);
	hurt(test, bad, t, LEAK_RUN);
	hurt(test, bad, t, LEAK);
	hurt(test, bad, t, INUSE);
	hurt(test, bad, t, COUNT);
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(bad, LIMIT, NULL, &e), 0);
	before = all(refs_fsck_eng_report(e));
	for (i = 0; i < ARRAY_SIZE(order); i++) {
		enum refs_fsck_try res;
		char why[256] = "";

		KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, &steps[order[i]],
							&res, why,
							sizeof(why)), 0);
		KUNIT_EXPECT_STREQ(test, why, "");
	}
	KUNIT_EXPECT_GT(test, refs_fsck_eng_steps(e), 1U);
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_undo(e, LIMIT, &u), 0);
	for (k = 0; more; k++) {
		struct refs_strict_report r = {};
		struct refs_volume *vol;
		struct refs_dev *work;
		struct refs_wdev *w;
		int ret;

		KUNIT_ASSERT_EQ(test, refs_rovl_create(bad, false, LIMIT,
						       &work), 0);
		KUNIT_ASSERT_EQ(test, refs_wdev_create(work, &w), 0);
		refs_wdev_cut_at(w, k);
		more = refs_fsck_eng_write(e, &w->dev) != 0;
		refs_wdev_free(w);
		ret = refs_volume_open(work, NULL, &vol);
		KUNIT_EXPECT_EQ(test, ret, 0);
		if (!ret) {
			KUNIT_ASSERT_EQ(test, refs_fsck_look(vol, &r), 0);
			for (i = 0; all(&r) > before && !worse && i < r.n; i++)
				if (r.f[i].sev != REFS_STRICT_INFO)
					printf("        # %s, cut %u: %s %s\n",
					       name, k, r.f[i].check,
					       r.f[i].text);
			worse += all(&r) > before;
			refs_strict_free(&r);
			refs_volume_close(vol);
		}
		KUNIT_ASSERT_EQ(test, refs_undo_apply(u, work), 0);
		for (at = 0; at < dev->size; at += BS) {
			if (at == 32ULL << 20)
				at = dev->size - (32ULL << 20);
			KUNIT_ASSERT_EQ(test, refs_dev_read(bad, at, a, BS), 0);
			KUNIT_ASSERT_EQ(test, refs_dev_read(work, at, b, BS), 0);
			KUNIT_ASSERT_EQ(test, memcmp(a, b, BS), 0);
		}
		refs_dev_put(work);
		KUNIT_ASSERT_TRUE(test, k < 2000);
	}
	printf("        # %s: %u cuts, %u worse than %u findings\n", name, k,
	       worse, before);
	KUNIT_EXPECT_EQ(test, worse, 0U);
	refs_undo_free(u);
	refs_fsck_eng_free(e);
	refs_dev_put(bad);
	free(a);
	free(b);
}

static void v1x_cut(struct kunit *test)
{
	static const char *const some[] = {
		"4kn1x/v11-4kn-f1_after.raw", "move1x/exp061_after.raw",
	};
	const char *dir = getenv("REFS_FSCK_DIR");
	unsigned int i;

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	refs_user_set_log_quiet(true);
	for (i = 0; i < ARRAY_SIZE(some); i++) {
		struct target t = { 0 };
		struct refs_volume *vol;
		struct refs_dev *dev;
		char path[512];

		snprintf(path, sizeof(path), "%s/%s", dir, some[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		look_for(test, vol, &t);
		refs_volume_close(vol);
		cut_one(test, dev, &t, some[i]);
		refs_dev_put(dev);
	}
	refs_user_set_log_quiet(false);
}

static struct kunit_case refs_fsck_v1x_cases[] = {
	KUNIT_CASE(v1x_cut),
	KUNIT_CASE(v1x_lab),
	{}
};

static struct kunit_suite refs_fsck_v1x_suite = {
	.name = "refs_fsck_v1x",
	.test_cases = refs_fsck_v1x_cases,
};

kunit_test_suite(refs_fsck_v1x_suite);
