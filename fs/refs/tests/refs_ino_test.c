// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_ino_test.c - KUnit tests of the kernel driver's inode numbers (spec
 * 010 T007): computed numbers where the file IDs fit, per-mount numbers
 * from a table otherwise (no collisions, stable while mounted). Kernel
 * only (the table lives in the VFS layer); synthetic IDs, as no lab volume
 * has IDs that large.
 */
#include <kunit/test.h>

#include "../refs_fs.h"

static struct refs_entry ent(bool dir, u64 dir_id, u64 file_number)
{
	struct refs_entry e = {};

	e.is_dir = dir;
	e.dir_id = dir_id;
	e.file_number = file_number;
	return e;
}

static void ino_computed(struct kunit *test)
{
	struct refs_sb_info *sbi = kunit_kzalloc(test, sizeof(*sbi), GFP_KERNEL);
	struct refs_entry e;

	KUNIT_ASSERT_NOT_NULL(test, sbi);
	e = ent(true, 0x701, 0);
	KUNIT_EXPECT_EQ(test, refs_ino_of(sbi, &e), 0x701ULL);
	e = ent(false, 0x701, 5);
	KUNIT_EXPECT_EQ(test, refs_ino_of(sbi, &e),
			BIT_ULL(63) | 0x701ULL << 32 | 5);
	e = ent(false, BIT_ULL(31) - 1, U32_MAX);
	KUNIT_EXPECT_EQ(test, refs_ino_of(sbi, &e),
			BIT_ULL(63) | (BIT_ULL(31) - 1) << 32 | U32_MAX);
	KUNIT_EXPECT_TRUE(test, RB_EMPTY_ROOT(&sbi->ino_map));	/* no table */
}

static void ino_mapped(struct kunit *test)
{
	struct refs_sb_info *sbi = kunit_kzalloc(test, sizeof(*sbi), GFP_KERNEL);
	struct refs_entry a = ent(false, BIT_ULL(40), 5);
	struct refs_entry b = ent(false, BIT_ULL(40), 6);
	struct refs_entry c = ent(false, 0x701, BIT_ULL(33));
	struct refs_entry d = ent(true, BIT_ULL(60), 0);
	struct refs_entry d2 = ent(false, BIT_ULL(60), 0);
	struct refs_entry e2 = ent(false, BIT_ULL(60), U64_MAX);
	u64 ia, ib, ic, id, id2, ie2;

	KUNIT_ASSERT_NOT_NULL(test, sbi);
	ia = refs_ino_of(sbi, &a);
	ib = refs_ino_of(sbi, &b);
	ic = refs_ino_of(sbi, &c);
	id = refs_ino_of(sbi, &d);
	/* files with the directory's ID and file number 0 or the largest */
	id2 = refs_ino_of(sbi, &d2);
	ie2 = refs_ino_of(sbi, &e2);
	/* every one from the table: bit 62, distinct, never 0 */
	KUNIT_EXPECT_EQ(test, ia & (BIT_ULL(63) | BIT_ULL(62) | BIT_ULL(61)),
			BIT_ULL(62));
	KUNIT_EXPECT_NE(test, ia, ib);
	KUNIT_EXPECT_NE(test, ia, ic);
	KUNIT_EXPECT_NE(test, ib, ic);
	KUNIT_EXPECT_NE(test, id, ia);
	KUNIT_EXPECT_NE(test, id, id2);
	KUNIT_EXPECT_NE(test, id, ie2);
	KUNIT_EXPECT_NE(test, id2, ie2);
	KUNIT_EXPECT_NE(test, ia, 0ULL);
	/* stable while mounted: the same ID, the same number */
	KUNIT_EXPECT_EQ(test, refs_ino_of(sbi, &a), ia);
	KUNIT_EXPECT_EQ(test, refs_ino_of(sbi, &d), id);
	KUNIT_EXPECT_EQ(test, refs_ino_of(sbi, &c), ic);
	refs_ino_map_free(sbi);
	KUNIT_EXPECT_TRUE(test, RB_EMPTY_ROOT(&sbi->ino_map));
}

/*
 * Virtual inode numbers (spec 009, spec 014 T003): the kinds of 1.0 keep
 * their numbers (pinned; hash_64() on 64-bit), the snapshot kinds set
 * bit 60 and never meet a stream folder number
 */
static void ino_virtual(struct kunit *test)
{
	static const u8 s1[4] = { 's', 0, '1', 0 };
	struct refs_entry f = ent(false, 0x701, 5), d = ent(true, 0x600, 0);
	u64 sfile = refs_virt_ino(REFS_K_SFILE, &f, s1, 2);
	u64 snap = refs_virt_ino(REFS_K_SNAPFILE, &f, s1, 2);

	KUNIT_EXPECT_EQ(test, refs_virt_ino(REFS_K_MIRROR, &f, NULL, 0),
			0x240000000452da19ULL);
	KUNIT_EXPECT_EQ(test, refs_virt_ino(REFS_K_MIRROR, &d, NULL, 0),
			0x24000000a6c86958ULL);
	KUNIT_EXPECT_EQ(test, refs_virt_ino(REFS_K_SLIST, &f, NULL, 0),
			0x280000000452da19ULL);
	KUNIT_EXPECT_EQ(test, sfile, 0x2c00000062595b86ULL);
	KUNIT_EXPECT_EQ(test, snap, 0x3400000062595b86ULL);
	KUNIT_EXPECT_EQ(test, refs_virt_ino(REFS_K_SNAPLIST, &f, NULL, 0),
			0x300000000452da19ULL);
	KUNIT_EXPECT_NE(test, snap, sfile);
	KUNIT_EXPECT_EQ(test, snap >> 58, 0x8ULL | REFS_K_SNAPFILE);
}

/* A sub-type 1 file whose record holds the original ID (F-REC-023) */
static struct refs_entry moved(u64 dir_id, u64 file_number, u64 orig_number,
			       u64 orig_dir)
{
	struct refs_entry e = ent(false, dir_id, file_number);

	e.subtype = 1;
	e.rec.file_number = file_number;
	e.rec.orig_number = orig_number;
	e.rec.orig_dir = orig_dir;
	return e;
}

/*
 * Files moved on 3.4 (F-REC-023, F-NS-042, review finding 21): on a 3.4
 * volume that Server 2025 upgraded a moved file keeps its original number
 * at +0x58, which an unmoved file of its new directory can hold. Moved
 * files take numbers from the table in their own key space, by their
 * original ID; every unmoved file keeps its computed number.
 */
static void ino_moved(struct kunit *test)
{
	struct refs_sb_info *sbi = kunit_kzalloc(test, sizeof(*sbi), GFP_KERNEL);
	static const u8 s1[4] = { 's', 0, '1', 0 };
	struct refs_entry a = moved(0x701, 2, 0, 0);	/* never moved */
	struct refs_entry f0 = moved(0x702, 2, 0, 0);
	struct refs_entry m = moved(0x701, 2, 2, 0x702);	/* upgraded 3.4 */
	struct refs_entry m19 = moved(0x701, 5, 3, 0x702);	/* Server 2019 */
	struct refs_entry back = moved(0x701, 5, 2, 0x701);	/* moved back */
	struct refs_entry half = moved(0x701, 5, 2, 0);	/* +0x68 0 */
	struct refs_entry bad = moved(0x701, 2, 2, 0x702);
	struct refs_entry hl = moved(0x701, 9, 2, 0x702);
	struct refs_entry u5 = moved(0x701, 5, 0, 0);
	u64 ia, if0, im, im19, iback;

	KUNIT_ASSERT_NOT_NULL(test, sbi);
	ia = refs_ino_of(sbi, &a);
	if0 = refs_ino_of(sbi, &f0);
	KUNIT_EXPECT_EQ(test, ia, BIT_ULL(63) | 0x701ULL << 32 | 2);
	KUNIT_EXPECT_EQ(test, if0, BIT_ULL(63) | 0x702ULL << 32 | 2);
	KUNIT_EXPECT_EQ(test, refs_ino_of(sbi, &half),
			BIT_ULL(63) | 0x701ULL << 32 | 5);
	KUNIT_EXPECT_TRUE(test, RB_EMPTY_ROOT(&sbi->ino_map));

	im = refs_ino_of(sbi, &m);
	im19 = refs_ino_of(sbi, &m19);
	iback = refs_ino_of(sbi, &back);
	KUNIT_EXPECT_EQ(test, im & (BIT_ULL(63) | BIT_ULL(62) | BIT_ULL(61)),
			BIT_ULL(62));
	KUNIT_EXPECT_NE(test, im, ia);
	KUNIT_EXPECT_NE(test, im, if0);
	KUNIT_EXPECT_NE(test, im, im19);
	KUNIT_EXPECT_NE(test, im19, if0);
	KUNIT_EXPECT_NE(test, iback, ia);
	KUNIT_EXPECT_NE(test, iback, im);
	/* stable while mounted; unmoved files unchanged after the moves */
	KUNIT_EXPECT_EQ(test, refs_ino_of(sbi, &m), im);
	KUNIT_EXPECT_EQ(test, refs_ino_of(sbi, &a), ia);

	/*
	 * A damaged record is not read for an original ID, and a hard link's
	 * name keeps its reference pair: both computed as before
	 */
	bad.rec_err = -EIO;
	KUNIT_EXPECT_EQ(test, refs_ino_of(sbi, &bad), ia);
	hl.subtype = 2;
	KUNIT_EXPECT_EQ(test, refs_ino_of(sbi, &hl),
			BIT_ULL(63) | 0x701ULL << 32 | 9);

	/* the stream folders and stream files of a moved file are its own */
	KUNIT_EXPECT_NE(test, refs_virt_ino(REFS_K_SLIST, &m, NULL, 0),
			refs_virt_ino(REFS_K_SLIST, &a, NULL, 0));
	KUNIT_EXPECT_NE(test, refs_virt_ino(REFS_K_SLIST, &m, NULL, 0),
			refs_virt_ino(REFS_K_SLIST, &f0, NULL, 0));
	KUNIT_EXPECT_NE(test, refs_virt_ino(REFS_K_SFILE, &m, s1, 2),
			refs_virt_ino(REFS_K_SFILE, &a, s1, 2));
	KUNIT_EXPECT_NE(test, refs_virt_ino(REFS_K_SFILE, &back, s1, 2),
			refs_virt_ino(REFS_K_SFILE, &a, s1, 2));
	/* an unmoved file's virtual numbers are those of 1.5.1 */
	KUNIT_EXPECT_EQ(test, refs_virt_ino(REFS_K_SFILE, &half, s1, 2),
			refs_virt_ino(REFS_K_SFILE, &u5, s1, 2));
	KUNIT_EXPECT_EQ(test, refs_virt_ino(REFS_K_SFILE, &u5, s1, 2),
			0x2c00000062595b86ULL);
	refs_ino_map_free(sbi);
}

static struct kunit_case refs_ino_cases[] = {
	KUNIT_CASE(ino_computed),
	KUNIT_CASE(ino_mapped),
	KUNIT_CASE(ino_virtual),
	KUNIT_CASE(ino_moved),
	{}
};

static struct kunit_suite refs_ino_suite = {
	.name = "refs_ino",
	.test_cases = refs_ino_cases,
};

kunit_test_suite(refs_ino_suite);
