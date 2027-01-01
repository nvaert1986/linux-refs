// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_refuse_test.c - what keeps fsck.refs from repairing the
 * allocator (spec 058 FR-024): a cluster with two owners, an extent of an
 * unknown form, a page that cannot be read. Each hides who owns a cluster,
 * so nothing may be given back. On Windows-made volumes, in memory.
 * Userspace only; invented data.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_replay.h"
#include "refs_stream.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wtx.h"

#define LIMIT		(64ULL << 20)
#define BIT_OF(c)	(1U << REFS_CLS_##c)
#define ROOT_DIR	0x600
#define FLAGS_ODD	0x2000	/* no fact names it */

static const char *const lab[] = {
	"w20steps/exp188_step04.raw", "w20steps/exp210_step02.raw",
	"w20steps/exp384_step02.raw", "usn/exp152_step02.raw",
};

enum how { TWICE, FORM, PAGE, HOWS };

static const char *const name[] = { "two owners", "unknown form", "bad page" };

static const struct refs_fsck_step steps[] = {
	{ "the lost clusters", BIT_OF(LEAK), 0, refs_fsck_fix_leak, NULL },
	{ "the clusters in use", BIT_OF(INUSE), 0, refs_fsck_fix_inuse, NULL },
};

/* The first file of one name with an extent of written data */
struct pick {
	enum how how;
	struct refs_ns *ns;
	u64 dir;
	u8 key[4 + 2 * 255];
	u16 klen;
	u64 vlcn;
	u16 flags;
	u64 page;	/* a page of the volume, virtual */
	bool found;
	bool patched;
};

static int first_extent(void *ctx, u32 layer, u64 vcn, u32 count, u64 vlcn,
			u16 flags)
{
	struct pick *p = ctx;

	(void)layer;
	(void)vcn;
	if (flags != 0x50 || !count)
		return 0;
	p->vlcn = vlcn;
	p->flags = flags;
	p->found = true;
	return REFS_ITER_STOP;
}

static int pick_name(void *ctx, const struct refs_entry *e)
{
	struct pick *p = ctx;
	struct refs_stream *s;
	int ret;

	if (p->found || e->is_dir || e->subtype == 2 || e->rec_err)
		return 0;
	if (refs_stream_open(p->ns, e, REFS_S_DATA_EXT, NULL, 0, &s))
		return 0;
	ret = refs_stream_extents(s, first_extent, p);
	refs_stream_close(s);
	if (p->found) {
		p->dir = e->dir_id;
		refs_put_le32(p->key, 0x00010030);
		memcpy(p->key + 4, e->name, 2 * e->name_len);
		p->klen = 4 + 2 * e->name_len;
	}
	return ret < 0 ? ret : 0;
}

static int pick_dir(void *ctx, const struct refs_object *o)
{
	struct pick *p = ctx;
	u32 schema;
	int ret = refs_obj_schema(p->ns->vol, o, &schema);

	if (ret || schema != REFS_SCHEMA_DIRECTORY || o->id < ROOT_DIR)
		return ret;
	return refs_ns_list(p->ns, o->id, REFS_NS_INFO, pick_name, p);
}

/* The extent is in the record: its virtual cluster, then its flags */
static int patch(void *ctx, u8 *val, u32 len)
{
	struct pick *p = ctx;
	u32 i, k;

	for (i = 0; i + 24 <= len; i += 4) {
		if (refs_le64(val + i) != p->vlcn)
			continue;
		for (k = 8; k < 16; k += 2) {
			if (refs_le16(val + i + k) != p->flags)
				continue;
			if (p->how == TWICE)
				refs_put_le64(val + i, p->page);
			else
				refs_put_le16(val + i + k,
					      p->flags | FLAGS_ODD);
			p->patched = true;
			return 0;
		}
	}
	return -ENOENT;
}

static int hurt(struct refs_ns *ns, struct refs_wtx *tx,
		const struct refs_strict_report *map, void *ctx)
{
	struct pick *p = ctx;
	struct refs_pageref root;
	int ret;

	(void)map;
	p->ns = ns;
	ret = refs_obj_iter(ns->vol, pick_dir, p);
	if (ret < 0)
		return ret;
	if (!p->found)
		return -ENOENT;
	/* a table this transaction does not write */
	ret = refs_fsck_obj_root(tx, 0x530, &root);
	if (ret)
		return ret;
	p->page = root.lcn[0];
	return refs_fsck_edit_row(ns, tx, p->dir, p->key, p->klen, patch, p);
}

/* One byte of the root page of object 0x530 */
static void bad_page(struct kunit *test, struct refs_dev *dev)
{
	struct refs_volume *vol;
	struct refs_object o;
	u64 lcn, got;
	u32 ci;
	u8 b;

	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, 0x530, &o), 0);
	KUNIT_ASSERT_EQ(test, refs_vlcn_map(&vol->cmap, o.root.lcn[0], 1, &lcn,
					    &got, &ci), 0);
	lcn = lcn * vol->vbr.cluster_size + 0x90;
	refs_volume_close(vol);
	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, lcn, &b, 1), 0);
	b ^= 1;
	KUNIT_ASSERT_EQ(test, refs_dev_write(dev, lcn, &b, 1), 0);
}

/* Clusters nobody seems to own are not called harmless then */
static void says(struct kunit *test, const struct refs_volume *vol,
		 const struct refs_strict_report *r)
{
	char *said = NULL;
	size_t len = 0;
	FILE *out = open_memstream(&said, &len);

	KUNIT_ASSERT_NOT_NULL(test, out);
	refs_fsck_report(out, vol, r, REFS_FSCK_AS_IS, false);
	fclose(out);
	KUNIT_EXPECT_NULL(test, strstr(said, "No file is affected"));
	free(said);
}

static void refuse_lab(struct kunit *test)
{
	const char *dir = getenv("REFS_FSCK_DIR");
	unsigned int i, k;
	enum how how;

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	refs_user_set_log_quiet(true);
	for (i = 0; i < HOWS * ARRAY_SIZE(lab); i++) {
		struct refs_strict_report r = { .keep = true };
		struct refs_dev *dev, *ovl;
		struct refs_volume *vol;
		struct pick p = {};
		char path[512];
		int ret = 0;

		how = i % HOWS;
		p.how = how;
		snprintf(path, sizeof(path), "%s/%s", dir, lab[i / HOWS]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT, &ovl),
				0);
		if (how == PAGE)
			bad_page(test, ovl);
		else
			ret = refs_fsck_commit(ovl, NULL, NULL, hurt, &p);
		if (ret)
			printf("        # %s, %s: not damaged (%d)\n",
			       lab[i / HOWS], name[how], ret);
		KUNIT_ASSERT_EQ(test, ret, 0);

		KUNIT_ASSERT_EQ(test, refs_volume_open(ovl, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_look(vol, &r), 0);
		KUNIT_EXPECT_GT(test, r.errors + r.warnings, 0U);
		if (how == TWICE)
			KUNIT_EXPECT_FALSE(test, r.exact);
		says(test, vol, &r);
		refs_strict_free(&r);
		refs_volume_close(vol);

		for (k = 0; k < ARRAY_SIZE(steps); k++) {
			u64 was = refs_rovl_bytes(ovl);

			/* the step itself, without what the engine adds */
			ret = steps[k].fix(ovl, NULL);
			if (ret != -EBUSY)
				printf("        # %s, %s: %s: %d\n",
				       lab[i / HOWS], name[how], steps[k].name,
				       ret);
			KUNIT_EXPECT_EQ(test, ret, -EBUSY);
			KUNIT_EXPECT_EQ(test, refs_rovl_bytes(ovl), was);
		}
		refs_dev_put(ovl);
		refs_dev_put(dev);
	}
	refs_user_set_log_quiet(false);
}

static struct kunit_case refs_fsck_refuse_cases[] = {
	KUNIT_CASE(refuse_lab),
	{}
};

static struct kunit_suite refs_fsck_refuse_suite = {
	.name = "refs_fsck_refuse",
	.test_cases = refs_fsck_refuse_cases,
};

kunit_test_suite(refs_fsck_refuse_suite);
