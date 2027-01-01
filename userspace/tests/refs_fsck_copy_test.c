// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_copy_test.c - fsck.refs and the copies at fixed places (spec
 * 058 R1, R2, R14): each one broken by one byte is found, written again and
 * then as it was; a cut at any write leaves a volume that can be read.
 * Userspace only; invented data.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_replay.h"
#include "refs_user.h"
#include "refs_volume.h"
#include "refs_wdev.h"
#include "refs_wformat.h"
#include "tests/refs_fsck_vol.h"

#define LIMIT	(64ULL << 20)
#define BIT_OF(c)	(1U << REFS_CLS_##c)

static const char *const vers[] = { "3.4", "3.7", "3.14" };

static const struct refs_fsck_step supb = {
	"the superblock", BIT_OF(SUPB), 0, refs_fsck_fix_supb, NULL
};

static const struct refs_fsck_step ckpt = {
	"the checkpoint", BIT_OF(CKPT), 0, refs_fsck_fix_ckpt, NULL
};

static const struct refs_fsck_step vcopy = {
	"the copy of the boot sector", BIT_OF(VBR), 0, refs_fsck_fix_vbr_copy,
	NULL
};

static const struct refs_fsck_step first = {
	"the boot sector", BIT_OF(VBR), 0, refs_fsck_fix_vbr, NULL
};

static void flip(struct kunit *test, struct refs_dev *dev, u64 off)
{
	u8 b;

	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, off, &b, 1), 0);
	b ^= 0x40;
	KUNIT_ASSERT_EQ(test, refs_dev_write(dev, off, &b, 1), 0);
}

static u32 count(const struct refs_strict_report *r, enum refs_strict_cls cls)
{
	u32 i, n = 0;

	for (i = 0; i < r->n; i++)
		n += r->f[i].sev != REFS_STRICT_INFO && r->f[i].at.cls == cls;
	return n;
}

static void try(struct kunit *test, struct refs_fsck_eng *e,
		const struct refs_fsck_step *st, enum refs_fsck_try want)
{
	enum refs_fsck_try res;
	char why[256] = "";

	KUNIT_ASSERT_EQ(test, refs_fsck_eng_try(e, st, &res, why, sizeof(why)),
			0);
	if (res != want || why[0])
		printf("        # %s: %d %s\n", st->name, res, why);
	KUNIT_EXPECT_STREQ(test, why, "");
	KUNIT_EXPECT_EQ(test, res, want);
}

/* Nothing found on sound volumes, and nothing to do */
static void copy_clean(struct kunit *test)
{
	unsigned int v;

	for (v = 0; v < ARRAY_SIZE(vers); v++) {
		struct refs_fsck_eng *e;
		struct refs_fvol f;

		fvol_make(test, &f, vers[v]);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT, &first,
							&e), 0);
		KUNIT_EXPECT_EQ(test, refs_fsck_eng_report(e)->errors +
				refs_fsck_eng_report(e)->warnings, 0);
		KUNIT_EXPECT_EQ(test, refs_fsck_eng_steps(e), 0);
		try(test, e, &supb, REFS_FSCK_NOTHING);
		try(test, e, &vcopy, REFS_FSCK_NOTHING);
		refs_fsck_eng_free(e);
		fvol_free(&f);
	}
}

/* Every set of bad superblocks but all three, back to the same bytes */
static void copy_supb(struct kunit *test)
{
	unsigned int v, set, i;

	for (v = 0; v < ARRAY_SIZE(vers); v++) {
		static u8 was[3][65536], now[65536];
		struct refs_fvol f;
		u64 off[3];

		fvol_make(test, &f, vers[v]);
		off[0] = REFS_SUPB_LCN * 65536ULL;
		off[1] = (f.vol->vbr.clusters - 2) * 65536;
		off[2] = (f.vol->vbr.clusters - 3) * 65536;
		for (i = 0; i < 3; i++)
			KUNIT_ASSERT_EQ(test, refs_dev_read(f.dev, off[i],
							    was[i], 65536), 0);
		for (set = 1; set < 7; set++) {
			struct refs_fsck_eng *e;
			u32 n = 0;

			for (i = 0; i < 3; i++) {
				if (!(set & (1U << i)))
					continue;
				flip(test, f.dev, off[i] + 0xC1);
				n++;
			}
			KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT,
								NULL, &e), 0);
			KUNIT_EXPECT_EQ(test, count(refs_fsck_eng_report(e),
						    REFS_CLS_SUPB), n);
			try(test, e, &supb, REFS_FSCK_DONE);
			KUNIT_ASSERT_EQ(test, refs_fsck_eng_write(e, f.dev), 0);
			refs_fsck_eng_free(e);
			for (i = 0; i < 3; i++) {
				KUNIT_ASSERT_EQ(test, refs_dev_read(f.dev,
								    off[i], now,
								    65536), 0);
				KUNIT_EXPECT_EQ(test, memcmp(now, was[i],
							     65536), 0);
			}
		}
		fvol_free(&f);
	}
}

/* The older slot; the newest one: refs_fsck_replay_test.c */
static void copy_ckpt(struct kunit *test)
{
	unsigned int v;

	for (v = 0; v < ARRAY_SIZE(vers); v++) {
		struct refs_strict_report r = {};
		struct refs_fsck_eng *e;
		struct refs_fvol f;
		u64 clock;

		fvol_make(test, &f, vers[v]);
		clock = f.vol->ck.clock;
		flip(test, f.dev,
		     f.vol->sb.ckpt_lcn[1 - f.vol->ck.copy] * 65536 + 0x71);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT, NULL, &e),
				0);
		KUNIT_EXPECT_EQ(test, count(refs_fsck_eng_report(e),
					    REFS_CLS_CKPT), 1);
		KUNIT_EXPECT_NULL(test, refs_fsck_eng_barred(e));
		try(test, e, &ckpt, REFS_FSCK_DONE);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_write(e, f.dev), 0);
		refs_fsck_eng_free(e);
		fvol_reopen(test, &f);
		KUNIT_EXPECT_TRUE(test, f.vol->ck.other_valid);
		KUNIT_EXPECT_FALSE(test, f.vol->ck.unclean);
		KUNIT_EXPECT_TRUE(test, f.vol->ck.clock > clock);
		KUNIT_ASSERT_EQ(test, refs_fsck_look(f.vol, &r), 0);
		KUNIT_EXPECT_EQ(test, r.errors + r.warnings, 0);
		refs_strict_free(&r);
		fvol_free(&f);
	}
}

/* Either boot sector from the other one */
static void copy_vbr(struct kunit *test)
{
	unsigned int v, k;

	for (v = 0; v < ARRAY_SIZE(vers); v++) {
		u8 was[512], now[512];
		struct refs_fvol f;
		u64 off[2] = {};

		fvol_make(test, &f, vers[v]);
		off[1] = (f.vol->vbr.sectors - 1) * 512;
		KUNIT_ASSERT_EQ(test, refs_dev_read(f.dev, 0, was, 512), 0);
		for (k = 0; k < 2; k++) {
			struct refs_fsck_eng *e;

			flip(test, f.dev, off[k] + 0x18);
			KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT,
								&first, &e), 0);
			KUNIT_EXPECT_EQ(test, count(refs_fsck_eng_report(e),
						    REFS_CLS_VBR), k);
			KUNIT_EXPECT_EQ(test, refs_fsck_eng_steps(e), 1 - k);
			if (k)
				try(test, e, &vcopy, REFS_FSCK_DONE);
			KUNIT_ASSERT_EQ(test, refs_fsck_eng_write(e, f.dev), 0);
			refs_fsck_eng_free(e);
			KUNIT_ASSERT_EQ(test, refs_dev_read(f.dev, off[k], now,
							    512), 0);
			KUNIT_EXPECT_EQ(test, memcmp(now, was, 512), 0);
		}
		fvol_free(&f);
	}
}

/* A copy that is not of this volume is never taken for the boot sector */
static void copy_vbr_other(struct kunit *test)
{
	struct refs_fsck_eng *e;
	struct refs_fvol f;
	u8 sec[512], good[512];
	u64 end;

	fvol_make(test, &f, "3.7");
	end = f.vol->vbr.sectors * 512;
	flip(test, f.dev, 0x18);
	/* another version than the checkpoint's */
	KUNIT_ASSERT_EQ(test, refs_dev_read(f.dev, end - 512, good, 512), 0);
	memcpy(sec, good, 512);
	KUNIT_ASSERT_EQ(test, refs_wformat_vbr_minor(sec, 512, 14), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_write(f.dev, end - 512, sec, 512), 0);
	KUNIT_EXPECT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT, &first, &e),
			-ENOENT);
	/* right again, but no superblock at the end that proves the length */
	KUNIT_ASSERT_EQ(test, refs_dev_write(f.dev, end - 512, good, 512), 0);
	flip(test, f.dev, (f.vol->vbr.clusters - 2) * 65536 + 0xC1);
	flip(test, f.dev, (f.vol->vbr.clusters - 3) * 65536 + 0xC1);
	KUNIT_EXPECT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT, &first, &e),
			-ENOENT);
	flip(test, f.dev, (f.vol->vbr.clusters - 3) * 65536 + 0xC1);
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT, &first, &e), 0);
	KUNIT_EXPECT_EQ(test, count(refs_fsck_eng_report(e), REFS_CLS_SUPB), 1);
	refs_fsck_eng_free(e);
	fvol_free(&f);
}

/* All of them at once, cut at every write: readable, then finished */
static void copy_cut(struct kunit *test)
{
	struct refs_fvol f;
	bool more = true;
	u64 bad[4];
	u32 k;
	int i;

	fvol_make(test, &f, "3.14");
	bad[0] = REFS_SUPB_LCN * 65536ULL + 0xC1;
	bad[1] = (f.vol->vbr.clusters - 2) * 65536 + 0xC1;
	bad[2] = (f.vol->vbr.sectors - 1) * 512 + 0x18;
	for (k = 0; more; k++) {
		struct refs_strict_report r = {};
		struct refs_fsck_eng *e;
		struct refs_wdev *w;

		fvol_reopen(test, &f);
		bad[3] = f.vol->sb.ckpt_lcn[1 - f.vol->ck.copy] * 65536 + 0x71;
		for (i = 0; i < 4; i++)
			flip(test, f.dev, bad[i]);
		for (i = 0; i < 2; i++) {
			KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(f.dev, LIMIT,
								&first, &e), 0);
			if (count(refs_fsck_eng_report(e), REFS_CLS_SUPB))
				try(test, e, &supb, REFS_FSCK_DONE);
			if (count(refs_fsck_eng_report(e), REFS_CLS_VBR))
				try(test, e, &vcopy, REFS_FSCK_DONE);
			if (count(refs_fsck_eng_report(e), REFS_CLS_CKPT))
				try(test, e, &ckpt, REFS_FSCK_DONE);
			KUNIT_ASSERT_EQ(test, refs_wdev_create(f.dev, &w), 0);
			if (!i)
				refs_wdev_cut_at(w, k);
			if (refs_fsck_eng_steps(e))
				more = refs_fsck_eng_write(e, &w->dev) && !i;
			refs_wdev_free(w);
			refs_fsck_eng_free(e);
			if (!i && !more)
				break;
			more = true;
		}
		fvol_reopen(test, &f);
		KUNIT_ASSERT_EQ(test, refs_fsck_look(f.vol, &r), 0);
		KUNIT_EXPECT_EQ(test, r.errors + r.warnings, 0);
		refs_strict_free(&r);
		KUNIT_ASSERT_TRUE(test, k < 100);
	}
	KUNIT_EXPECT_TRUE(test, k > 4);
	fvol_free(&f);
}

/* Windows-made volumes, relative to REFS_FSCK_DIR (the lab's cache) */
static const char *const lab[] = {
	"4kn/exp136_after.raw", "upgrade32/exp126_after.raw",
	"upgrade32/exp127_after.raw", "upgrade32/exp128_after.raw",
	"upgrade32/exp129_after.raw", "upgrade32/exp130_after.raw",
	"upgrade31/exp050_after.raw", "upgrade31/exp051_after.raw",
	"upgrade31/exp052_after.raw", "upgrade/exp034_after.raw",
	"upgrade/exp035_after.raw", "w20steps/exp184_step01.raw",
	"w20steps/exp188_step04.raw", "w20steps/exp201_step00.raw",
	"w20steps/exp204_step00.raw", "w20steps/exp206_step01.raw",
	"w20steps/exp210_step02.raw", "w20steps/exp213_step04.raw",
	"w20steps/exp227_step00.raw", "w20steps/exp232_step03.raw",
	"w20steps/exp384_step02.raw", "forensics/exp140_step05.raw",
	"compression/exp079_after.raw", "unclean/exp044_live.raw",
};

/*
 * One byte of @dev at @off is wrong: @st puts back @len bytes at @back as
 * they were (@len 0: other bytes that are as good)
 */
static void lab_one(struct kunit *test, struct refs_dev *dev, u64 off,
		    const struct refs_fsck_step *st, u64 back, u32 len,
		    u32 found)
{
	const struct refs_strict_report *r;
	struct refs_fsck_eng *e;
	struct refs_dev *ovl;
	u8 *a = malloc(len + 1), *b = malloc(len + 1);

	KUNIT_ASSERT_TRUE(test, a && b);
	KUNIT_ASSERT_EQ(test, refs_rovl_create(dev, false, LIMIT, &ovl), 0);
	flip(test, ovl, off);
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(ovl, LIMIT, &first, &e), 0);
	r = refs_fsck_eng_report(e);
	if (st) {
		KUNIT_EXPECT_EQ(test, r->errors + r->warnings, found + 1);
		try(test, e, st, REFS_FSCK_DONE);
	}
	r = refs_fsck_eng_report(e);
	KUNIT_EXPECT_EQ(test, r->errors + r->warnings, found);
	KUNIT_EXPECT_EQ(test, refs_fsck_eng_steps(e), 1);
	KUNIT_ASSERT_EQ(test, refs_fsck_eng_write(e, ovl), 0);
	if (len) {
		KUNIT_ASSERT_EQ(test, refs_dev_read(dev, back, a, len), 0);
		KUNIT_ASSERT_EQ(test, refs_dev_read(ovl, back, b, len), 0);
		KUNIT_EXPECT_EQ(test, memcmp(a, b, len), 0);
	}
	refs_fsck_eng_free(e);
	refs_dev_put(ovl);
	free(a);
	free(b);
}

static void copy_lab(struct kunit *test)
{
	const char *dir = getenv("REFS_FSCK_DIR");
	unsigned int i, ran = 0;

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	for (i = 0; i < ARRAY_SIZE(lab); i++) {
		u8 v0[512], v1[512];
		struct refs_fsck_eng *e;
		struct refs_volume *vol;
		struct refs_dev *dev;
		char path[512];
		u64 cs, end, n;
		bool barred;
		u32 found;

		snprintf(path, sizeof(path), "%s/%s", dir, lab[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(dev, LIMIT, NULL, &e),
				0);
		found = refs_fsck_eng_report(e)->errors +
			refs_fsck_eng_report(e)->warnings;
		barred = refs_fsck_eng_barred(e);
		if (barred)
			printf("        # %s: no repair: %s\n", lab[i],
			       refs_fsck_eng_barred(e));
		refs_fsck_eng_free(e);
		cs = vol->vbr.cluster_size;
		n = vol->vbr.clusters;
		end = (vol->vbr.sectors - 1) * vol->vbr.sector_size;
		KUNIT_ASSERT_EQ(test, refs_dev_read(dev, 0, v0, 512), 0);
		KUNIT_ASSERT_EQ(test, refs_dev_read(dev, end, v1, 512), 0);
		/* after some upgrades the copy has the old version */
		if (!memcmp(v0, v1, 512))
			lab_one(test, dev, 0x18, NULL, 0, 512, found);
		if (!barred) {
			lab_one(test, dev, end + 0x18, &vcopy, end,
				memcmp(v0, v1, 512) ? 0 : 512, found);
			lab_one(test, dev, REFS_SUPB_LCN * cs + 0xC1, &supb,
				REFS_SUPB_LCN * cs, cs, found);
			lab_one(test, dev, (n - 2) * cs + 0xC1, &supb,
				(n - 2) * cs, cs, found);
			lab_one(test, dev, (n - 3) * cs + 0xC1, &supb,
				(n - 3) * cs, cs, found);
			/* takes clusters: not where an owner is unknown */
			if (!strstr(lab[i], "compression"))
				lab_one(test, dev,
					vol->sb.ckpt_lcn[1 - vol->ck.copy] *
					cs + 0x71, &ckpt, 0, 0, found);
			ran++;
		}
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	printf("        # %u volumes repaired\n", ran);
	KUNIT_EXPECT_TRUE(test, ran > 12);
}

static const char *const lab1[] = {
	"4kn1x/v11-4kn-f1_after.raw", "4kn1x/v11-4kn-k3_after.raw",
	"4kn1x/v12-4kn-f1_after.raw", "4kn1x/v12-4kn-k3_after.raw",
	"move1x/exp061_before.raw", "move1x/exp061_after.raw",
	"move1x/exp062_after.raw", "move1x/exp111_before.raw",
};

/* 0 when sector 0 of @dev is at @off too */
static int same_vbr(struct kunit *test, struct refs_dev *dev, u64 off)
{
	u8 a[512], b[512];

	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, 0, a, 512), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, off, b, 512), 0);
	return memcmp(a, b, 512);
}

/*
 * ReFS 1.1 and 1.2 as Windows shut them down: blocks of 16 KiB, and with the
 * newest checkpoint bad the one after the other is what Windows wrote
 */
static void copy_lab_v1x(struct kunit *test)
{
	const char *dir = getenv("REFS_FSCK_DIR");
	unsigned int i, minors = 0, ends = 0;
	const u32 bs = REFS_V1X_BLOCK_SIZE;

	if (!dir)
		kunit_skip(test, "REFS_FSCK_DIR not set");
	for (i = 0; i < ARRAY_SIZE(lab1); i++) {
		struct refs_volume *vol;
		struct refs_dev *dev;
		char path[512];
		struct refs_fsck_eng *e;
		u64 at[3], end;
		u32 found;
		int k;

		snprintf(path, sizeof(path), "%s/%s", dir, lab1[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_TRUE(test, vol->vbr.v1x && !vol->ck.unclean);
		KUNIT_ASSERT_EQ(test, refs_fsck_eng_new(dev, LIMIT, NULL, &e),
				0);
		found = refs_fsck_eng_report(e)->errors +
			refs_fsck_eng_report(e)->warnings;
		refs_fsck_eng_free(e);
		minors |= 1U << vol->vbr.minor;
		end = vol->vbr.sectors * vol->vbr.sector_size;
		at[0] = REFS_V1X_SUPB_BLOCK;
		at[1] = end / bs - 3;
		at[2] = end / bs - 2;
		for (k = 0; k < 3; k++)
			lab_one(test, dev, at[k] * bs + 0x141, &supb,
				at[k] * bs, bs, found);
		lab_one(test, dev, vol->ck.lcn * bs + 0x71, &ckpt,
			vol->ck.lcn * bs, bs, found);
		lab_one(test, dev, vol->sb.ckpt_lcn[1 - vol->ck.copy] * bs +
			0x71, &ckpt, 0, 0, found);
		end -= vol->vbr.sector_size;
		if (!same_vbr(test, dev, end)) {
			if (vol->vbr.minor == 2)
				lab_one(test, dev, end + 0x18, &vcopy, end,
					512, found);
		} else {
			/* Server 2012: at the end of the partition */
			KUNIT_EXPECT_EQ(test, vol->vbr.minor, 1);
			end = dev->size - vol->vbr.sector_size;
			KUNIT_EXPECT_EQ(test, same_vbr(test, dev, end), 0);
			ends++;
		}
		lab_one(test, dev, 0x18, NULL, 0, 512, found);
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
	printf("        # %u of %u with the copy at the partition's end\n", ends,
	       i);
	KUNIT_EXPECT_EQ(test, minors, 6U);
	KUNIT_EXPECT_TRUE(test, ends > 0);
}

static struct kunit_case refs_fsck_copy_cases[] = {
	KUNIT_CASE(copy_clean),
	KUNIT_CASE(copy_supb),
	KUNIT_CASE(copy_ckpt),
	KUNIT_CASE(copy_vbr),
	KUNIT_CASE(copy_vbr_other),
	KUNIT_CASE(copy_cut),
	KUNIT_CASE(copy_lab),
	KUNIT_CASE(copy_lab_v1x),
	{}
};

static struct kunit_suite refs_fsck_copy_suite = {
	.name = "refs_fsck_copy",
	.test_cases = refs_fsck_copy_cases,
};

kunit_test_suite(refs_fsck_copy_suite);
