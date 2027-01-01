// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_rec_test.c - fsck.refs and the fields of a file's record (spec
 * 058 R12, R13): wrong sizes and link counts on Windows-made volumes, put
 * back to what Windows had. Userspace only; invented data.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_replay.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wdev.h"
#include "refs_wtx.h"

#define LIMIT	(64ULL << 20)
#define FILES	3

static const char *const lab[] = {
	"4kn/exp136_after.raw", "w20steps/exp184_step01.raw",
	"w20steps/exp188_step04.raw", "w20steps/exp201_step00.raw",
	"w20steps/exp206_step01.raw", "w20steps/exp210_step02.raw",
	"w20steps/exp213_step04.raw", "w20steps/exp384_step02.raw",
	"forensics/exp140_step05.raw",
	/* with files of more than one name */
	"upgrade/exp034_after.raw",
};

static const struct refs_fsck_step size = {
	"the sizes", 1U << REFS_CLS_SIZE, REFS_FSCK_MAY_SIZE,
	refs_fsck_fix_size, NULL
};

static const struct refs_fsck_step links = {
	"the link counts", 1U << REFS_CLS_LINKS, REFS_FSCK_MAY_LINKS,
	refs_fsck_fix_links, NULL
};

/* Files to break: FILES with one name, and FILES with more */
struct pick {
	struct {
		u64 dir;
		u8 key[4 + 2 * 255];
		u16 klen;
		u32 links;
		u64 size;
		u64 alloc;
	} f[2 * FILES];
	u32 n[2];
	bool count;	/* break the link counts, not the sizes */
};

static int pick_name(void *ctx, const struct refs_entry *e)
{
	struct pick *p = ctx;
	bool many = e->subtype == 2;
	u32 i, k;

	if (e->is_dir || e->rec_err || !e->rec.size || p->n[many] == FILES)
		return 0;
	k = many * FILES + p->n[many];
	p->f[k].dir = e->dir_id;
	memset(p->f[k].key, 0, sizeof(p->f[k].key));
	if (many) {
		refs_put_le32(p->f[k].key, 0x80000040);
		refs_put_le64(p->f[k].key + 8, e->file_number);
		refs_put_le64(p->f[k].key + 16, e->dir_id);
		p->f[k].klen = 24;
		for (i = FILES; i < k; i++)
			if (p->f[i].dir == e->dir_id &&
			    !memcmp(p->f[i].key, p->f[k].key, 24))
				return 0;
	} else {
		refs_put_le32(p->f[k].key, 0x00010030);
		memcpy(p->f[k].key + 4, e->name, 2 * e->name_len);
		p->f[k].klen = 4 + 2 * e->name_len;
	}
	p->f[k].links = e->rec.link_count;
	p->f[k].size = e->rec.size;
	p->f[k].alloc = e->rec.alloc_size;
	p->n[many]++;
	return 0;
}

struct lister {
	struct refs_ns *ns;
	struct pick *p;
};

static int pick_dir(void *ctx, const struct refs_object *o)
{
	struct lister *l = ctx;
	u32 schema;
	int ret = refs_obj_schema(l->ns->vol, o, &schema);

	if (ret || schema != REFS_SCHEMA_DIRECTORY || o->id < 0x600)
		return ret;
	return refs_ns_list(l->ns, o->id, REFS_NS_INFO, pick_name, l->p);
}

static int hurt(struct refs_ns *ns, struct refs_wtx *tx,
		const struct refs_strict_report *map, void *ctx)
{
	struct pick *p = ctx;
	struct lister l = { ns, p };
	int ret = refs_obj_iter(ns->vol, pick_dir, &l);
	u32 i;

	(void)map;
	for (i = 0; !ret && i < 2 * FILES; i++) {
		if (i % FILES >= p->n[i / FILES])
			continue;
		if (p->count) {
			ret = refs_fsck_set_field(ns, tx, p->f[i].dir,
						  p->f[i].key, p->f[i].klen,
						  REFS_WREC_F_LINKS,
						  i < FILES ? 2 + i :
						  p->f[i].links - 1);
			continue;
		}
		if (i % FILES != 1)
			ret = refs_fsck_set_field(ns, tx, p->f[i].dir,
						  p->f[i].key, p->f[i].klen,
						  REFS_WREC_F_SIZE,
						  p->f[i].size + 1 + i);
		if (!ret && i % FILES)
			ret = refs_fsck_set_field(ns, tx, p->f[i].dir,
						  p->f[i].key, p->f[i].klen,
						  REFS_WREC_F_ALLOC,
						  p->f[i].alloc + 65536);
	}
	return ret;
}

static void rec_lab(struct kunit *test, bool count)
{
	const struct refs_fsck_step *st = count ? &links : &size;
	const char *dir = getenv("REFS_FSCK_DIR");
	static struct pick p;
	unsigned int i, done[2] = {};

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	for (i = 0; i < ARRAY_SIZE(lab); i++) {
		struct refs_fsck_list was = {}, now = {};
		struct refs_strict_report r = {};
		struct refs_dev *dev, *ovl;
		enum refs_fsck_try res;
		struct refs_volume *vol;
		struct refs_fsck_eng *e;
		char path[512], why[256] = "";
		u32 found;
		int ret;

		snprintf(path, sizeof(path), "%s/%s", dir, lab[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_list_make(vol, &was), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_look(vol, &r), 0);
		found = r.errors + r.warnings;
		refs_strict_free(&r);
		refs_volume_close(vol);
		KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT, &ovl),
				0);
		memset(&p, 0, sizeof(p));
		p.count = count;
		ret = refs_fsck_commit(ovl, NULL, NULL, hurt, &p);
		if (ret)
			printf("        # %s: not damaged (%d)\n", lab[i], ret);
		KUNIT_EXPECT_EQ(test, ret, 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(ovl, LIMIT, NULL, &e),
				0);
		if (p.n[0] + p.n[1])
			KUNIT_EXPECT_GT(test, refs_fsck_eng_report(e)->errors +
					refs_fsck_eng_report(e)->warnings, found);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, st, &res, why,
							sizeof(why)), 0);
		if (p.n[0] + p.n[1] && res != REFS_FSCK_DONE)
			printf("        # %s: %d %s\n", lab[i], res, why);
		KUNIT_EXPECT_EQ(test, res, p.n[0] + p.n[1] ? REFS_FSCK_DONE :
				REFS_FSCK_NOTHING);
		KUNIT_EXPECT_EQ(test, refs_fsck_eng_report(e)->errors +
				refs_fsck_eng_report(e)->warnings, found);
		if (refs_fsck_eng_steps(e))
			KUNIT_ASSERT_EQ(test, refs_fsck_eng_write(e, ovl), 0);
		/* everything as Windows left it */
		KUNIT_ASSERT_EQ(test, refs_volume_open(ovl, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_list_make(vol, &now), 0);
		if (!refs_fsck_list_same(&was, &now, 0, why, sizeof(why)))
			printf("        # %s: %s\n", lab[i], why);
		KUNIT_EXPECT_TRUE(test, refs_fsck_list_same(&was, &now, 0, why,
							    sizeof(why)));
		done[0] += p.n[0];
		done[1] += p.n[1];
		refs_fsck_list_free(&was);
		refs_fsck_list_free(&now);
		refs_volume_close(vol);
		refs_fsck_eng_free(e);
		refs_dev_put(ovl);
		refs_dev_put(dev);
	}
	printf("        # %u files with one name, %u with more\n", done[0],
	       done[1]);
	KUNIT_EXPECT_TRUE(test, done[0] && done[1]);
}

static void rec_size(struct kunit *test)
{
	rec_lab(test, false);
}

static void rec_links(struct kunit *test)
{
	rec_lab(test, true);
}

static struct kunit_case refs_fsck_rec_cases[] = {
	KUNIT_CASE(rec_size),
	KUNIT_CASE(rec_links),
	{}
};

static struct kunit_suite refs_fsck_rec_suite = {
	.name = "refs_fsck_rec",
	.test_cases = refs_fsck_rec_cases,
};

kunit_test_suite(refs_fsck_rec_suite);
