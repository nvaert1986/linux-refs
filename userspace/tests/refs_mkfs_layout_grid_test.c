// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_layout_grid_test.c - the layout of spec 040 against the Windows
 * format captures (T031, T077 for the layout). Userspace only. The image
 * list comes from REFS_LAB_LIST (lines whose dataset starts with "fmt": the
 * step00 captures of the format grid); without it the case is skipped. The
 * images are only read, only here, and only serve as expected values: no
 * number of mkfs comes from them. What the facts fix (F-WR-066, F-WR-017)
 * must be equal: volume size, superblock and checkpoint places, the log
 * area and control blocks, table 0x22's container and table 0x20's ranges.
 * Where the container table pages go (Windows' 3.7 keeps them in the 0x24
 * area) and the classes of the other containers (which one is
 * reserved, which holds metadata) are free choices (F-WR-079): they are
 * counted and printed, not asserted.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <kunit/test.h>

#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_mkfs.h"
#include "refs_user.h"
#include "refs_volume.h"

#define MAX_IMAGES	32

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

static void one_image(struct kunit *test, const struct image *im)
{
	struct refs_dev *file = NULL, *dev = NULL;
	struct refs_volume *vol = NULL;
	struct refs_alloc *win = calloc(1, sizeof(*win));
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in = {};
	struct stat st;
	u32 i, diff = 0, nres = 0, wres = 0;
	char name[64];

	snprintf(name, sizeof(name), "%s 3.%u %uK", im->dataset, im->minor,
		 im->cluster_size / 1024);
	KUNIT_ASSERT_NOT_NULL(test, win);
	KUNIT_ASSERT_EQ(test, stat(im->path, &st), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(im->path, &file), 0);
	KUNIT_ASSERT_EQ(test, refs_slicedev_create(file, im->offset, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_open(vol, NULL, win), 0);
	in.minor = im->minor;
	in.target_bytes = st.st_size - im->offset;
	in.cluster_size = im->cluster_size;
	in.sector_size = vol->vbr.sector_size;
	in.min_containers = 13;
	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_compute(&in, &l), 0);
	KUNIT_EXPECT_EQ(test, l.al.clusters, win->clusters);
	KUNIT_EXPECT_EQ(test, l.al.ncont, win->ncont);
	KUNIT_EXPECT_EQ(test, l.al.ckpt[0], vol->sb.ckpt_lcn[0]);
	KUNIT_EXPECT_EQ(test, l.al.ckpt[1], vol->sb.ckpt_lcn[1]);
	KUNIT_EXPECT_EQ(test, l.al.log_start, win->fixed.log_start);
	KUNIT_EXPECT_EQ(test, l.al.log_end, win->fixed.log_end);
	KUNIT_EXPECT_EQ(test, l.al.ctl[0], win->fixed.part[REFS_FP_CTL0].start);
	KUNIT_EXPECT_EQ(test, l.al.ctl[1], win->fixed.part[REFS_FP_CTL1].start);
	KUNIT_EXPECT_EQ(test, l.al.nr20, win->t[REFS_AT_CONTAINER].n);
	for (i = 0; i < l.al.nr20 && i < win->t[REFS_AT_CONTAINER].n; i++)
		KUNIT_EXPECT_EQ(test, l.al.r20[i],
				win->t[REFS_AT_CONTAINER].rows[i].start);
	for (i = 0; i < win->t[REFS_AT_SMALL].n; i++) {
		const struct refs_arow *r = &win->t[REFS_AT_SMALL].rows[i];

		if (r->len == win->cont_clusters)
			KUNIT_EXPECT_EQ(test, l.al.r22, r->start);
		else if (r->start == REFS_FIXED_LOW && l.al.minor == 7 &&
			 refs_arow_set_bits(r))
			/*
			 * Windows' 3.7 keeps its container table pages at 0x24;
			 * mkfs places them like other pages and leaves the area
			 * to table 0x21 (F-WR-033): a free choice, printed
			 */
			printf("        #   0x24 area live on Windows, not on mkfs (F-WR-033)\n");
		else if (r->start == REFS_FIXED_LOW)
			/* 3.4, 3.14 (and 3.7 elsewhere): no bit in 0x22 (F-WR-033) */
			KUNIT_EXPECT_EQ(test, refs_arow_set_bits(r), 0);
	}
	/* free choices: how many containers have another class than Windows' */
	for (i = 0; i < win->ncont; i++) {
		enum refs_acls w = refs_alloc_class(win, &win->cont[i]);

		diff += w != l.al.cls[i];
		nres += l.al.cls[i] == REFS_ACLS_RESERVED;
		wres += w == REFS_ACLS_RESERVED;
		/* the classes the facts fix: log, tables 0x20 and 0x22, tail */
		if (w == REFS_ACLS_LOG || w == REFS_ACLS_OWN20 ||
		    w == REFS_ACLS_OWN22 || w == REFS_ACLS_TAIL)
			KUNIT_EXPECT_EQ(test, (u32)l.al.cls[i], (u32)w);
	}
	printf("        # %s: layout equals on every fixed item (%s);\n"
	       "        #   %u of %u container classes differ (free choices), reserved %u, Windows %u\n",
	       name, l.from_table ? "log from the table" : "log by our rule",
	       diff, win->ncont, nres, wres);
	refs_mkfs_layout_free(&l);
	refs_alloc_release(win);
	refs_volume_close(vol);
	refs_dev_put(dev);
	free(win);
}

static void layout_vs_capture(struct kunit *test)
{
	int i, done = 0;

	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set or has no fmt images");
	for (i = 0; i < nimages; i++) {
		if (images[i].minor != 4 && images[i].minor != 7 &&
		    images[i].minor != 14)
			continue;
		one_image(test, &images[i]);
		done++;
	}
	if (!done)
		kunit_skip(test, "no 3.4, 3.7 or 3.14 format capture in the list");
}

static struct kunit_case refs_mkfs_layout_grid_test_cases[] = {
	KUNIT_CASE(layout_vs_capture),
	{}
};

static struct kunit_suite refs_mkfs_layout_grid_test_suite = {
	.name = "refs_mkfs_layout_grid",
	.test_cases = refs_mkfs_layout_grid_test_cases,
};

kunit_test_suite(refs_mkfs_layout_grid_test_suite);
