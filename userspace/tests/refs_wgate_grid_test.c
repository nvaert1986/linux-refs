// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wgate_grid_test.c - the writer's mount gates on Windows volumes
 * (spec 034 T002, T003, T003a): every format capture (dataset "fmt...")
 * and base image of 3.4, 3.7 and 3.14 in REFS_LAB_LIST passes the gates
 * when writing is asked for; the other images of those versions (feature
 * images) are walked and either pass or are refused with a "not
 * supported yet" message, never with another error; images of other
 * versions are refused naming the version; and every image still opens
 * read-only after a refusal. Userspace only; skipped without the list.
 * Spec 057 T015 to T018: the same for the lab's 1.1 and 1.2 images, with the
 * test switch on.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_btree.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_obj.h"
#include "refs_user.h"
#include "refs_wgate.h"
#include "refs_wns.h"
#include "refs_wver.h"
#include "../../fs/refs/tests/refs_build.h"

#define MAX_IMAGES	128

struct gimage {
	char path[4096];
	unsigned long long offset;
	unsigned int major, minor;
	unsigned int cs;
	char dataset[32];
};

static struct gimage gimages[MAX_IMAGES];
static int ngimages = -1;

static int load_list(void)
{
	const char *list = getenv("REFS_LAB_LIST");
	char line[8400], ver[16];
	FILE *f;

	if (ngimages >= 0)
		return ngimages;
	ngimages = 0;
	if (!list)
		return 0;
	f = fopen(list, "r");
	if (!f)
		return 0;
	while (ngimages < MAX_IMAGES && fgets(line, sizeof(line), f)) {
		struct gimage *im = &gimages[ngimages];

		if (sscanf(line, "%4095s %llu %15s %u %31s", im->path,
			   &im->offset, ver, &im->cs, im->dataset) == 5 &&
		    sscanf(ver, "%u.%u", &im->major, &im->minor) == 2)
			ngimages++;
	}
	fclose(f);
	return ngimages;
}

static bool writable_version(const struct gimage *im)
{
	return im->major == 3 &&
	       (im->minor == 4 || im->minor == 7 || im->minor == 14);
}

/*
 * The format captures and the base images pass, except where a fact refuses
 * them: 3.4 and 3.7 at 64 KiB (030, no write-side fact at that size) and
 * the 3.14 64 KiB base image, whose root 6 rows carry other bits at +0x10
 * (F-WR-046: H, refused by the allow-list)
 */
static bool must_pass(const struct gimage *im)
{
	if (!writable_version(im))
		return false;
	if (!strncmp(im->dataset, "fmt", 3))
		return true;
	return !strcmp(im->dataset, "base") && im->cs == 4096;
}

static void wgate_grid(struct kunit *test)
{
	char msg[REFS_WGATE_MSG_LEN];
	int i, n = load_list(), passed = 0, refused = 0;

	if (!n)
		kunit_skip(test, "REFS_LAB_LIST not set");
	for (i = 0; i < n; i++) {
		const struct gimage *im = &gimages[i];
		const char *name = strrchr(im->path, '/');
		struct refs_dev *file = NULL, *dev = NULL;
		struct refs_volume *vol = NULL;
		int ret;

		name = name ? name + 1 : im->path;
		if (refs_filedev_open(im->path, &file))
			continue;
		KUNIT_ASSERT_EQ(test, refs_slicedev_create(file, im->offset, &dev),
				0);
		ret = refs_volume_open(dev, NULL, &vol);
		if (ret) {
			/* outside what the reader opens without options */
			refs_dev_put(dev);
			continue;
		}
		ret = refs_wgate_mount(vol, REFS_WGATE_RW, msg, sizeof(msg));
		printf("        # %s (%u.%u %s): %s\n", name, im->major,
		       im->minor, im->dataset, ret ? msg : "passes");
		if (must_pass(im)) {
			KUNIT_EXPECT_EQ_MSG(test, ret, 0, "%s: %s", name, msg);
		} else if (writable_version(im)) {
			bool ok = !ret || (ret == -EROFS &&
					   !strncmp(msg, "not supported yet: ", 19));

			KUNIT_EXPECT_EQ_MSG(test, ok, true, "%s: %d %s", name, ret,
					    msg);
		} else {
			KUNIT_EXPECT_EQ(test, ret, -EROFS);
		}
		if (ret)
			refused++;
		else
			passed++;
		/* without the request: rw is named, nothing else read */
		KUNIT_EXPECT_EQ(test, refs_wgate_mount(vol, 0, msg, sizeof(msg)),
				-EROFS);
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "-o rw"));
		refs_volume_close(vol);
		/* a refused volume still opens read-only */
		vol = NULL;
		KUNIT_EXPECT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		if (vol)
			refs_volume_close(vol);
		refs_dev_put(dev);
	}
	printf("        # %d pass the gates, %d refused\n", passed, refused);
}

/*
 * T002: volumes upgraded in place whose records were not all converted
 * (F-REC-083). The list (REFS_WGATE_UPGRADED, same columns) names such
 * captures; skipped without it. Since spec 045 (FR-001) a 3.4 volume
 * upgraded to 3.7 or 3.14 (boot sector flag 0x20 clear) and a 3.7 volume
 * upgraded to 3.14 (flags word 0x26) pass: the writer converts their old
 * records when it changes them (F-WR-129); any other upgraded volume
 * holding an older record (a 3.7 user record on a 3.4 volume upgraded to
 * 3.7 and then to 3.14, the fifth path) is still refused as an upgraded
 * volume.
 */
static void wgate_upgraded(struct kunit *test)
{
	const char *list = getenv("REFS_WGATE_UPGRADED");
	char line[8400], path[4096], ver[16], ds[32], msg[REFS_WGATE_MSG_LEN];
	unsigned long long off;
	unsigned int cs, passed = 0, refused = 0;
	FILE *f;

	if (!list)
		kunit_skip(test, "REFS_WGATE_UPGRADED not set");
	f = fopen(list, "r");
	KUNIT_ASSERT_NOT_NULL(test, f);
	while (fgets(line, sizeof(line), f)) {
		struct refs_dev *file = NULL, *dev = NULL;
		struct refs_volume *vol = NULL;
		int ret;

		if (sscanf(line, "%4095s %llu %15s %u %31s", path, &off, ver, &cs,
			   ds) != 5 || refs_filedev_open(path, &file))
			continue;
		KUNIT_ASSERT_EQ(test, refs_slicedev_create(file, off, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		msg[0] = 0;
		ret = refs_wgate_volume(vol, msg, sizeof(msg));
		if (!(vol->vbr.flags & REFS_VBR_FLAG_LINKS) ||
		    refs_wns_up37(&vol->vbr)) {
			KUNIT_EXPECT_EQ(test, ret, 0);
		} else if (ret) {
			KUNIT_EXPECT_EQ(test, ret, -EROFS);
			KUNIT_EXPECT_EQ(test, strcmp(msg, "not supported yet: upgraded volume"),
					0);
		}
		printf("        # %s: 3.%u flags 0x%x: %s\n", path, vol->vbr.minor,
		       vol->vbr.flags, ret ? msg : "writable");
		if (ret)
			refused++;
		else
			passed++;
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	fclose(f);
	printf("        # %u upgraded volumes writable, %u refused\n", passed,
	       refused);
}

/* Lines of the log that name the backup boot sector */
static unsigned int backup_lines;

static void count_backup(enum refs_log_level level, const char *line)
{
	(void)level;
	backup_lines += !!strstr(line, "backup boot sector");
}

/*
 * Spec 057 FR-054: a volume without its backup boot sector is accepted, one
 * line in the log says so. 1.1 has it at the end of the device: with 32 MiB
 * behind the volume the copy inside it does not count.
 */
static void wgate_v1x_backup(struct kunit *test)
{
	const u64 tail = 32ULL << 20;
	char msg[REFS_WGATE_MSG_LEN];
	const bool was = refs_wver_test_old;
	struct refs_volume *vol;
	struct refs_dev *dev;
	u8 minor, *img, *big;
	unsigned int how;
	u64 bytes;

	refs_wver_test_old = true;
	for (minor = 1; minor <= 2; minor++) {
		img = rb_v1x_volume(minor, RB_V1X_OK, &bytes);
		big = calloc(1, bytes + tail);
		KUNIT_ASSERT_NOT_NULL(test, img);
		KUNIT_ASSERT_NOT_NULL(test, big);
		memcpy(big, img, bytes);
		/* 0: as built; 1: gone; 2: damaged; 3: at the device's end */
		for (how = 0; how < 4; how++) {
			u64 len = how == 3 ? bytes + tail : bytes;

			memcpy(big + bytes - 512, how == 1 ? big + 512 : img, 512);
			if (how == 2)
				big[bytes - 512 + 0x38] ^= 1;
			if (how == 3) {
				memcpy(big + len - 512, img, 512);
				if (minor == 1)
					memset(big + bytes - 512, 0, 512);
			}
			KUNIT_ASSERT_EQ(test, refs_memdev_create(big, len, &dev),
					0);
			KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol),
					0);
			backup_lines = 0;
			refs_user_set_log_quiet(false);
			refs_user_set_log_fn(count_backup);
			KUNIT_EXPECT_EQ_MSG(test,
					    refs_wgate_mount(vol, REFS_WGATE_RW,
							     msg, sizeof(msg)),
					    0, "1.%u, %u: %s", minor, how, msg);
			refs_user_set_log_fn(NULL);
			refs_user_set_log_quiet(!getenv("REFS_TEST_LOG"));
			KUNIT_EXPECT_EQ_MSG(test, backup_lines,
					    how == 1 || how == 2, "1.%u, %u",
					    minor, how);
			refs_volume_close(vol);
			refs_dev_put(dev);
		}
		free(big);
		refs_free(img);
	}
	refs_wver_test_old = was;
}

/* The gate of one entry over every record of a volume */
struct v1x_recs {
	struct refs_volume *vol;
	u64 dir;
	unsigned int seen, other;
	char what[64];
};

static int v1x_rec(void *ctx, const struct refs_row *row)
{
	struct v1x_recs *r = ctx;
	u16 type = refs_le16(row->key);
	const char *feat = NULL;
	int ret;

	if (type != 0x10 && (type != 0x30 || refs_le16(row->key + 2) != 1))
		return 0;
	ret = refs_wgate_entry(&r->vol->pc, &r->vol->cmap, r->dir, row->val,
			       row->val_len, type == 0x10,
			       REFS_WGATE_F_REPARSE | REFS_WGATE_F_NOENFORCE,
			       &feat);
	r->seen++;
	if (ret) {
		r->other++;
		snprintf(r->what, sizeof(r->what), "%d %s", ret,
			 feat ? feat : "");
	}
	return 0;
}

static int v1x_dir(void *ctx, const struct refs_object *o)
{
	struct v1x_recs *r = ctx;
	struct refs_tree t = { .pc = &r->vol->pc, .cmap = &r->vol->cmap,
			       .root = &o->root, .table_id = o->id };

	if (o->id != 0x520 && o->id < 0x600)
		return 0;
	r->dir = o->id;
	return refs_tree_iter(&t, v1x_rec, r, NULL);
}

#define MIXED	"a mixed ReFS 1.1/1.2 volume"

/*
 * T015 to T018 on Windows' own volumes, below $HOME, opened read-only: the
 * native ones pass and so does every record of theirs, but for reparse
 * points and files with enforcement off; so do those Windows did not shut
 * down (T097), whose last checkpoint is whole. What a newer Windows wrote is
 * refused with its message
 */
static void wgate_v1x_lab(struct kunit *test)
{
	static const struct {
		const char *path;
		unsigned long long off;
		const char *says;
	} im[] = {
		{ "refs-1.1/base_c64k_6.2.9200.16384.vhd", 33619968, NULL },
		{ "refs-1.1/features_c64k_6.2.9200.16384.vhd", 33619968, NULL },
		{ "refs-1.2/base_c64k_6.3.9600.17415.vhd", 33619968, NULL },
		{ "refs-1.2/features_c64k_6.3.9600.17415.vhd", 33619968, NULL },
		{ "unclean/exp066_cut.raw", 0, NULL },
		{ "unclean/exp066_live.raw", 0, NULL },
		{ "unclean/exp110_cut.raw", 0, NULL },
		{ "unclean/exp110_live.raw", 0, NULL },
		{ "move1x/exp111_mid.raw", 0, MIXED },
		{ "move1x/exp111_after.raw", 0, MIXED },
	};
	const char *home = getenv("HOME");
	const bool was = refs_wver_test_old;
	char path[4096], msg[REFS_WGATE_MSG_LEN];
	unsigned int i, done = 0;

	refs_wver_test_old = true;
	for (i = 0; home && i < ARRAY_SIZE(im); i++) {
		struct refs_dev *file = NULL, *dev = NULL;
		struct refs_volume *vol = NULL;
		struct v1x_recs r = { 0 };
		int ret;

		snprintf(path, sizeof(path),
			 "%s/Projects/linux-refs-images/cache/%s", home,
			 im[i].path);
		if (refs_filedev_open(path, &file))
			continue;
		KUNIT_ASSERT_EQ(test, refs_slicedev_create(file, im[i].off, &dev),
				0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		ret = refs_wgate_mount(vol, REFS_WGATE_RW, msg, sizeof(msg));
		KUNIT_EXPECT_EQ_MSG(test, ret, im[i].says ? -EROFS : 0, "%s: %s",
				    im[i].path, msg);
		if (im[i].says) {
			KUNIT_EXPECT_EQ_MSG(test, !!strstr(msg, im[i].says), 1,
					    "%s: %s", im[i].path, msg);
		} else {
			r.vol = vol;
			KUNIT_EXPECT_EQ(test, refs_obj_iter(vol, v1x_dir, &r), 0);
			KUNIT_EXPECT_EQ_MSG(test, r.other, 0U, "%s: %s",
					    im[i].path, r.what);
			KUNIT_EXPECT_NE(test, r.seen, 0U);
		}
		printf("        # %s: %s, %u records\n", im[i].path,
		       ret ? msg : "passes", r.seen);
		done++;
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	refs_wver_test_old = was;
	if (!done)
		kunit_skip(test, "no 1.1 or 1.2 image");
}

static struct kunit_case refs_wgate_grid_test_cases[] = {
	KUNIT_CASE(wgate_grid),
	KUNIT_CASE(wgate_upgraded),
	KUNIT_CASE(wgate_v1x_backup),
	KUNIT_CASE(wgate_v1x_lab),
	{}
};

static struct kunit_suite refs_wgate_grid_test_suite = {
	.name = "refs_wgate_grid",
	.test_cases = refs_wgate_grid_test_cases,
};

kunit_test_suite(refs_wgate_grid_test_suite);
