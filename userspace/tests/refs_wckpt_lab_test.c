// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wckpt_lab_test.c - the checkpoint builder against the checkpoints of
 * Windows images (spec 030 T031, T017 on a real image). Userspace only. The
 * image list comes from REFS_LAB_LIST (tests/lab/itest-images.sh); without
 * it every case is skipped. The images are only read.
 *
 * T031: for every image of 3.4, 3.7 and 3.14 with two valid checkpoints of
 * the same layout, the newer one is rebuilt from the older one: the older
 * copy is the base, the newer one's slot, clock, allocator clock, changed
 * roots and payload kind are the inputs, and every byte of the result must
 * equal the newer checkpoint, except the log position (+0x70, kept as found
 * in the base, so it may differ) and the payload bytes when the newer one
 * carries USN values (the builder writes zeros).
 *
 * Q-119 (b): Windows 11's checkpoint layout (F-CKPT-052 "Windows 11's
 * layout") on the Windows 11 after-images of round-trip set 5 (3.14,
 * formatted by Server 2025, last mounted read-write by Windows 11; the
 * list in REFS_Q119_IMAGES, colon-separated, or the lab's four by
 * default; missing ones are skipped): the clean dismount pair Windows 11
 * wrote is rebuilt byte for byte from its older copy, and a commit of
 * ours followed by our clean dismount gives Windows 11's newer checkpoint
 * again, but for the clocks and the self checksum.
 *
 * Spec 057 T027: the same for ReFS 1.1 and 1.2 on the lab's four images, or
 * those in REFS_V1X_IMAGES ("FILE@OFFSET:...").
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_le.h"
#include "refs_ref.h"
#include "refs_user.h"
#include "refs_util.h"
#include "refs_volume.h"
#include "refs_wtx.h"
#include "tests/refs_wbump.h"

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
	char line[8400], ver[16], paths[4096], data[4096];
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

		if (sscanf(line, "%4095s %llu %15s %u %31s %4095s %4095s", im->path,
			   &off, ver, &cs, im->dataset, paths, data) >= 5 &&
		    sscanf(ver, "%u.%u", &major, &im->minor) == 2) {
			im->offset = off;
			im->cluster_size = cs;
			nimages++;
		}
	}
	fclose(f);
	return nimages;
}

static int image_dev(int i, struct refs_dev **out)
{
	struct refs_dev *file = NULL, *slice = NULL;
	int ret = refs_filedev_open(images[i].path, &file);

	if (!ret)
		ret = refs_slicedev_create(file, images[i].offset, &slice);
	if (!ret)
		*out = slice;
	return ret;
}

struct lcn_ck {
	u8 *buf;
	struct refs_ckpt ck;
	bool valid;
};

/* Bytes of a checkpoint payload and extra area that stay out of the compare */
static void mask_payload(u8 *b, const struct refs_ckpt *ck)
{
	if (ck->pl_len && ck->pl_off + ck->pl_len <= 4096)
		memset(b + ck->pl_off, 0, ck->pl_len);
}

static void lab_ckpt_rebuild(struct kunit *test)
{
	unsigned int pairs = 0, same = 0, nozero = 0, clean_pairs = 0, i;
	unsigned int refused = 0, skipped = 0;
	int im;

	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set (make itest)");
	for (im = 0; im < nimages; im++) {
		struct refs_dev *dev = NULL;
		struct refs_volume *vol = NULL;
		struct lcn_ck c[2] = {};
		struct refs_wckpt_in in = {};
		struct refs_pageref roots[REFS_CKPT_ROOT_COUNT];
		u32 cs, j, newer, older;
		u8 *out;
		int ret;

		if (images[im].minor != 4 && images[im].minor != 7 &&
		    images[im].minor != 14)
			continue;
		KUNIT_ASSERT_EQ(test, image_dev(im, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		cs = vol->vbr.cluster_size;
		for (j = 0; j < 2; j++) {
			c[j].buf = malloc(cs);
			KUNIT_ASSERT_NOT_NULL(test, c[j].buf);
			KUNIT_ASSERT_EQ(test, refs_read_cluster(dev, &vol->vbr,
								vol->sb.ckpt_lcn[j],
								c[j].buf), 0);
			c[j].valid = !refs_ckpt_parse(c[j].buf, &vol->vbr,
						      vol->sb.ckpt_lcn[j], &c[j].ck);
		}
		out = malloc(cs);
		KUNIT_ASSERT_NOT_NULL(test, out);
		if (!c[0].valid || !c[1].valid || c[0].ck.clock == c[1].ck.clock) {
			skipped++;
			goto next;
		}
		newer = c[0].ck.clock > c[1].ck.clock ? 0 : 1;
		older = 1 - newer;
		/* the same layout in both (a checkpoint of another driver is another case) */
		if (refs_le32(c[0].buf + REFS_CKPT_SELF_REF_OFF) !=
		    refs_le32(c[1].buf + REFS_CKPT_SELF_REF_OFF) ||
		    c[0].ck.ref_size != c[1].ck.ref_size ||
		    c[0].ck.flags != c[1].ck.flags) {
			skipped++;
			goto next;
		}
		pairs++;
		in.base = c[older].buf;
		in.base_lcn = vol->sb.ckpt_lcn[older];
		in.slots[0] = vol->sb.ckpt_lcn[0];
		in.slots[1] = vol->sb.ckpt_lcn[1];
		in.target_lcn = vol->sb.ckpt_lcn[newer];
		in.clock = c[newer].ck.clock;
		in.alloc_clock = refs_le64(c[newer].buf + REFS_WCKPT_ALLOC_CLOCK_OFF);
		in.roots = roots;
		in.flags = REFS_WCKPT_F_NO_REQUIRED;
		for (j = 0; j < REFS_CKPT_ROOT_COUNT; j++) {
			roots[j] = c[newer].ck.roots[j];
			if (memcmp(&c[newer].ck.roots[j], &c[older].ck.roots[j],
				   sizeof(roots[j])))
				in.changed |= REFS_WCKPT_ROOT(j);
		}
		/* the payload kind of the newer one: none, or the clean mark (F-WR-006) */
		if (c[newer].ck.pl_len) {
			in.payload = REFS_WCKPT_PL_CLEAN;
			clean_pairs++;
		} else {
			in.payload = REFS_WCKPT_PL_NONE;
		}
		ret = refs_wckpt_build(&vol->vbr, &in, out);
		if (ret) {
			refused++;
			printf("        # %s 3.%u: not rebuilt (%d): changed roots 0x%x\n",
			       images[im].dataset, images[im].minor, ret, in.changed);
			KUNIT_EXPECT_EQ(test, ret, 0);
			goto next;
		}
		/* the log position is kept from the base; compare it separately */
		KUNIT_EXPECT_EQ(test, refs_le64(out + REFS_CKPT_LOG_LSN_OFF),
				c[older].ck.log_lsn);
		memset(out + REFS_CKPT_LOG_LSN_OFF, 0, 8);
		memset(c[newer].buf + REFS_CKPT_LOG_LSN_OFF, 0, 8);
		/* the payload offset and length come out as the driver wrote them */
		KUNIT_EXPECT_EQ(test, refs_le32(out + REFS_CKPT_PAYLOAD_OFF),
				refs_le32(c[newer].buf + REFS_CKPT_PAYLOAD_OFF));
		KUNIT_EXPECT_EQ(test, refs_le32(out + REFS_CKPT_PAYLOAD_LEN),
				refs_le32(c[newer].buf + REFS_CKPT_PAYLOAD_LEN));
		/* USN values (a journal) are not ours to build: zeros expected only without one */
		if (c[newer].ck.have_usn &&
		    (c[newer].ck.usn[0] || c[newer].ck.usn[1] || c[newer].ck.usn[2] ||
		     c[newer].ck.usn[3])) {
			mask_payload(out, &c[newer].ck);
			mask_payload(c[newer].buf, &c[newer].ck);
			nozero++;
		}
		/* the self checksum is part of the compare: it follows every other byte */
		if (memcmp(out, c[newer].buf, cs)) {
			for (i = 0; i < cs; i++)
				if (out[i] != c[newer].buf[i])
					break;
			printf("        # %s 3.%u: first difference at +0x%x\n",
			       images[im].dataset, images[im].minor, i);
			printf("        # %s 3.%u: got 0x%02x, wanted 0x%02x\n",
			       images[im].dataset, images[im].minor, out[i],
			       c[newer].buf[i]);
		}
		KUNIT_EXPECT_MEMEQ(test, out, c[newer].buf, cs);
		same++;
next:
		free(out);
		free(c[0].buf);
		free(c[1].buf);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	printf("        # %u checkpoint pairs: %u rebuilt byte for byte\n", pairs, same);
	printf("        # %u with the clean payload, %u with USN values masked\n",
	       clean_pairs, nozero);
	printf("        # %u refused, %u not comparable\n", refused, skipped);
	if (!pairs)
		kunit_skip(test, "no image with two comparable checkpoints");
	KUNIT_EXPECT_EQ(test, same, pairs);
}

#define Q119_DIR	"/mnt/vm/linux-refs-w21/roundtrip-5/"
#define Q119_IMG	"/step-run/win11/after.raw"

static const char *const q119_default[] = {
	Q119_DIR "kernel/3.14-4k" Q119_IMG,
	Q119_DIR "kernel/3.14-64k" Q119_IMG,
	Q119_DIR "fuse/3.14-4k" Q119_IMG,
	Q119_DIR "fuse/3.14-64k" Q119_IMG,
};

/* One Windows 11 after-image: returns 1 when it was compared, 0 when skipped */
static int w11_image(struct kunit *test, const char *path)
{
	struct refs_dev *dev = NULL;
	struct refs_volume *vol = NULL;
	struct refs_wckpt_in in = {};
	struct lcn_ck c[2] = {};
	u8 *out, *mid, *exp;
	u32 cs, j, newer, older;
	int type;

	if (access(path, R_OK))
		return 0;
	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, vol->vbr.minor, 14);
	cs = vol->vbr.cluster_size;
	type = refs_wr_self_csum_type(cs);
	KUNIT_ASSERT_TRUE(test, type >= 0);
	out = malloc(cs);
	mid = malloc(cs);
	exp = malloc(cs);
	KUNIT_ASSERT_TRUE(test, out && mid && exp);
	for (j = 0; j < 2; j++) {
		c[j].buf = malloc(cs);
		KUNIT_ASSERT_NOT_NULL(test, c[j].buf);
		KUNIT_ASSERT_EQ(test, refs_read_cluster(dev, &vol->vbr,
							vol->sb.ckpt_lcn[j],
							c[j].buf), 0);
		KUNIT_ASSERT_EQ(test, refs_ckpt_parse(c[j].buf, &vol->vbr,
						      vol->sb.ckpt_lcn[j],
						      &c[j].ck), 0);
		/* both copies are Windows 11's, clean (F-WR-010) */
		KUNIT_EXPECT_TRUE(test, refs_wckpt_w11_layout(c[j].buf, cs));
		KUNIT_EXPECT_FALSE(test, c[j].ck.unclean);
	}
	newer = c[0].ck.clock > c[1].ck.clock ? 0 : 1;
	older = 1 - newer;
	KUNIT_ASSERT_TRUE(test, c[newer].ck.clock > c[older].ck.clock);
	/* the dismount pair: no root changes, the clean payload */
	in.base = c[older].buf;
	in.base_lcn = vol->sb.ckpt_lcn[older];
	in.slots[0] = vol->sb.ckpt_lcn[0];
	in.slots[1] = vol->sb.ckpt_lcn[1];
	in.target_lcn = vol->sb.ckpt_lcn[newer];
	in.clock = c[newer].ck.clock;
	in.alloc_clock = refs_le64(c[newer].buf + REFS_WCKPT_ALLOC_CLOCK_OFF);
	in.flags = REFS_WCKPT_F_DISMOUNT;
	in.payload = REFS_WCKPT_PL_CLEAN;
	if (c[newer].ck.log_lsn != c[older].ck.log_lsn)
		in.log_pos = c[newer].ck.log_lsn;
	KUNIT_ASSERT_EQ(test, refs_wckpt_build(&vol->vbr, &in, out), 0);
	KUNIT_EXPECT_MEMEQ(test, out, c[newer].buf, cs);

	/* a commit of ours on the newer one, then our clean dismount */
	in.base = c[newer].buf;
	in.base_lcn = vol->sb.ckpt_lcn[newer];
	in.target_lcn = vol->sb.ckpt_lcn[older];
	in.clock = c[newer].ck.clock + 1;
	in.alloc_clock++;
	in.flags = REFS_WCKPT_F_NO_REQUIRED;
	in.payload = REFS_WCKPT_PL_NONE;
	in.log_pos = 0;
	KUNIT_ASSERT_EQ(test, refs_wckpt_build(&vol->vbr, &in, mid), 0);
	KUNIT_EXPECT_TRUE(test, refs_wckpt_w11_layout(mid, cs));
	in.base = mid;
	in.base_lcn = vol->sb.ckpt_lcn[older];
	in.target_lcn = vol->sb.ckpt_lcn[newer];
	in.clock++;
	in.flags = REFS_WCKPT_F_DISMOUNT;
	in.payload = REFS_WCKPT_PL_CLEAN;
	KUNIT_ASSERT_EQ(test, refs_wckpt_build(&vol->vbr, &in, out), 0);
	memcpy(exp, c[newer].buf, cs);
	refs_put_le64(exp + REFS_HDR_CLOCK_OFF, in.clock);
	refs_put_le64(exp + REFS_CKPT_CLOCK_OFF, in.clock);
	refs_put_le64(exp + REFS_WCKPT_ALLOC_CLOCK_OFF, in.alloc_clock);
	KUNIT_ASSERT_EQ(test, refs_self_csum_seal(exp, cs, REFS_WCKPT_W11_SELF,
						  c[newer].ck.ref_size,
						  in.target_lcn, (u8)type), 0);
	KUNIT_EXPECT_MEMEQ(test, out, exp, cs);
	printf("        # %s: Windows 11's layout, flags 0x%x, rebuilt byte for byte\n",
	       path, c[newer].ck.flags);
	free(out);
	free(mid);
	free(exp);
	free(c[0].buf);
	free(c[1].buf);
	refs_volume_close(vol);
	refs_dev_put(dev);
	return 1;
}

static void lab_ckpt_w11(struct kunit *test)
{
	const char *env = getenv("REFS_Q119_IMAGES");
	unsigned int done = 0, i;

	if (env) {
		char *list = strdup(env), *save = NULL, *p;

		KUNIT_ASSERT_NOT_NULL(test, list);
		for (p = strtok_r(list, ":", &save); p;
		     p = strtok_r(NULL, ":", &save))
			done += w11_image(test, p);
		free(list);
	} else {
		for (i = 0; i < ARRAY_SIZE(q119_default); i++)
			done += w11_image(test, q119_default[i]);
	}
	if (!done)
		kunit_skip(test, "no Windows 11 after-image (REFS_Q119_IMAGES)");
}

/* The lab's 1.1 and 1.2 images, below $HOME: NAME@OFFSET */
static const char * const v1x_default[] = {
	"refs-1.1/base_c64k_6.2.9200.16384.vhd@33619968",
	"refs-1.1/features_c64k_6.2.9200.16384.vhd@33619968",
	"refs-1.2/base_c64k_6.3.9600.17415.vhd@33619968",
	"refs-1.2/features_c64k_6.3.9600.17415.vhd@33619968",
};

/*
 * Spec 057 T027: the newer 1.x checkpoint of a Windows volume, rebuilt from
 * the older slot with its own clock, roots and payload: every byte equal.
 * Returns 1 when done, 0 for a missing or mixed volume.
 */
static unsigned int v1x_image(struct kunit *test, char *spec)
{
	struct refs_dev *file = NULL, *dev = NULL;
	struct refs_volume *vol = NULL;
	struct refs_wckpt_in in = {};
	struct refs_ckpt ck[2];
	unsigned int j, older, done = 0;
	u8 *b[2], *out;
	char *at = strrchr(spec, '@');
	u32 i;

	if (at)
		*at++ = 0;
	if (access(spec, R_OK))
		return 0;
	KUNIT_ASSERT_EQ(test, refs_filedev_open(spec, &file), 0);
	KUNIT_ASSERT_EQ(test, refs_slicedev_create(file, at ? strtoull(at, NULL, 0) :
						   0, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_TRUE(test, vol->vbr.v1x);
	out = malloc(REFS_V1X_BLOCK_SIZE);
	KUNIT_ASSERT_NOT_NULL(test, out);
	for (j = 0; j < 2; j++) {
		b[j] = malloc(REFS_V1X_BLOCK_SIZE);
		KUNIT_ASSERT_NOT_NULL(test, b[j]);
		in.slots[j] = vol->sb.ckpt_lcn[j];
		KUNIT_ASSERT_EQ(test, refs_read_v1x_block(dev, &vol->vbr,
							  in.slots[j], b[j]), 0);
		KUNIT_ASSERT_EQ(test, refs_ckpt_parse(b[j], &vol->vbr,
						      in.slots[j], &ck[j]), 0);
		KUNIT_EXPECT_TRUE(test, refs_w1x_ckpt_layout(b[j]));
		KUNIT_EXPECT_TRUE(test, refs_w1x_ckpt_payload_known(b[j]));
	}
	older = ck[0].clock > ck[1].clock;
	/* 1.2 checkpoints on 1.1: ours never writes one */
	if (ck[0].minor == vol->vbr.minor && ck[1].minor == vol->vbr.minor) {
		in.base = b[older];
		in.base_lcn = in.slots[older];
		in.target_lcn = in.slots[1 - older];
		in.clock = ck[1 - older].clock;
		in.roots = ck[1 - older].roots;
		in.payload = REFS_WCKPT_PL_NONE;
		for (i = 0; i < REFS_V1X_ROOT_COUNT; i++)
			if (memcmp(&ck[0].roots[i], &ck[1].roots[i],
				   sizeof(ck[0].roots[i])))
				in.changed |= REFS_WCKPT_ROOT(i);
		if (!ck[1 - older].unclean) {
			in.payload = REFS_WCKPT_PL_CLEAN;
			in.flags = REFS_WCKPT_F_DISMOUNT;
			in.usn = (const u64 *)(b[1 - older] + 0x128);
		}
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&vol->vbr, &in, out), 0);
		KUNIT_EXPECT_MEMEQ(test, out, b[1 - older], REFS_V1X_BLOCK_SIZE);
		printf("        # %s: 1.%u, clock %llu, roots 0x%x, rebuilt byte for byte\n",
		       spec, vol->vbr.minor, (unsigned long long)in.clock,
		       in.changed);
		done = 1;
	}
	free(out);
	free(b[0]);
	free(b[1]);
	refs_volume_close(vol);
	refs_dev_put(dev);
	return done;
}

static void lab_ckpt_v1x(struct kunit *test)
{
	const char *env = getenv("REFS_V1X_IMAGES");
	const char *home = getenv("HOME");
	unsigned int done = 0, i;
	char path[4096];

	if (env) {
		char *list = strdup(env), *save = NULL, *p;

		KUNIT_ASSERT_NOT_NULL(test, list);
		for (p = strtok_r(list, ":", &save); p;
		     p = strtok_r(NULL, ":", &save))
			done += v1x_image(test, p);
		free(list);
	} else {
		for (i = 0; home && i < ARRAY_SIZE(v1x_default); i++) {
			snprintf(path, sizeof(path),
				 "%s/Projects/linux-refs-images/cache/%s", home,
				 v1x_default[i]);
			done += v1x_image(test, path);
		}
	}
	if (!done)
		kunit_skip(test, "no 1.1 or 1.2 image (REFS_V1X_IMAGES)");
}

/* A read-only lab device that lets the transaction look, never write */
static void lab_begin(struct kunit *test)
{
	unsigned int done = 0;
	int im;

	if (!load_list())
		kunit_skip(test, "REFS_LAB_LIST not set (make itest)");
	for (im = 0; im < nimages; im++) {
		struct refs_dev *dev = NULL, view;
		struct refs_volume *vol = NULL;
		struct refs_pctx pc;
		struct refs_wbump b;
		struct refs_wtx tx;
		int ret;

		if (images[im].minor != 4 && images[im].minor != 7 &&
		    images[im].minor != 14)
			continue;
		KUNIT_ASSERT_EQ(test, image_dev(im, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		/* a view marked writable: begin only reads, and nothing writes through it */
		view = *dev;
		view.writable = true;
		view.ops = dev->ops;
		pc = vol->pc;
		pc.dev = &view;
		wbump_init(&b, 0, 0, 0);
		ret = refs_wtx_begin(&tx, &pc, &vol->cmap, &vol->sb, &refs_wbump_ops,
				     &b, NULL);
		/* every version and cluster size starts (64 KiB: F-WR-115) */
		if (ret == -REFS_EFSCORRUPTED) {
			/* a capture not shut down cleanly: refused as it should be */
			KUNIT_EXPECT_TRUE(test, vol->ck.unclean);
		} else {
			KUNIT_EXPECT_EQ(test, ret, 0);
			if (!ret) {
				KUNIT_EXPECT_EQ(test, tx.new_clock, vol->ck.clock + 1);
				KUNIT_EXPECT_NE(test, tx.target_lcn, vol->ck.lcn);
				KUNIT_EXPECT_EQ(test, tx.base.ref_size,
						(u32)refs_wr_ckpt_ref_size(vol->vbr.minor, 8));
			}
		}
		if (!ret)
			refs_wtx_release(&tx);
		done++;
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	if (!done)
		kunit_skip(test, "no 3.4, 3.7 or 3.14 image in the list");
}

static struct kunit_case refs_wckpt_lab_test_cases[] = {
	KUNIT_CASE(lab_ckpt_rebuild),
	KUNIT_CASE(lab_ckpt_w11),
	KUNIT_CASE(lab_ckpt_v1x),
	KUNIT_CASE(lab_begin),
	{}
};

static struct kunit_suite refs_wckpt_lab_test_suite = {
	.name = "refs_wckpt_lab",
	.test_cases = refs_wckpt_lab_test_cases,
};

kunit_test_suite(refs_wckpt_lab_test_suite);
