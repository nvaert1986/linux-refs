// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_undo_test.c - the undo file of fsck.refs (spec 058 T010):
 * written and put back, stopped at every write, a volume used since,
 * another size, damaged and hostile files. Userspace only; invented data.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/mman.h>

#include <kunit/test.h>

#include "refs_crc.h"
#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_wdev.h"

#define BLK	REFS_UNDO_BLK
#define NBLK	16U
#define SIZE	(NBLK * BLK)
#define LIMIT	(1024U * 1024U)
#define SERIAL	0x1122334455667788ULL

/* The blocks the made-up repair changes, not in order, and a witness */
static const u32 changed[] = { 9, 2, 14, 3 };
#define WITNESS	5U

struct env {
	u8 *before;
	u8 *after;
	u8 *now;
	u8 mid[BLK];	/* what changed[0] holds between two commits */
	struct refs_dev *dev;
	struct refs_undo *u;
	int fd;
};

static void put_blocks(struct kunit *test, struct refs_dev *dev, const u8 *img)
{
	u32 i;

	for (i = 0; i < NBLK; i++)
		KUNIT_ASSERT_EQ(test, refs_dev_write(dev, i * BLK, img + i * BLK,
						     BLK), 0);
}

static bool holds(struct env *e, const u8 *img)
{
	return !refs_dev_read(e->dev, 0, e->now, SIZE) &&
	       !memcmp(e->now, img, SIZE);
}

/* A device before the repair, and the undo file saved for it */
static void env_open(struct kunit *test, struct env *e)
{
	u8 *mem = kunit_kzalloc(test, SIZE, GFP_KERNEL);
	u32 i;

	e->before = kunit_kzalloc(test, SIZE, GFP_KERNEL);
	e->after = kunit_kzalloc(test, SIZE, GFP_KERNEL);
	e->now = kunit_kzalloc(test, SIZE, GFP_KERNEL);
	KUNIT_ASSERT_TRUE(test, mem && e->before && e->after && e->now);
	for (i = 0; i < SIZE; i++)
		e->before[i] = (u8)(i * 7 + i / BLK);
	memcpy(e->after, e->before, SIZE);
	memset(e->mid, 0x3C, BLK);
	for (i = 0; i < ARRAY_SIZE(changed); i++)
		memset(e->after + changed[i] * BLK, 0xA0 + (int)i, BLK);
	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(mem, SIZE, &e->dev), 0);
	put_blocks(test, e->dev, e->before);
	KUNIT_ASSERT_EQ(test, refs_undo_new(e->dev, SERIAL, LIMIT, &e->u), 0);
	for (i = 0; i < ARRAY_SIZE(changed); i++)
		KUNIT_ASSERT_EQ(test, refs_undo_add(e->u, changed[i] * BLK,
						    e->after + changed[i] * BLK,
						    false), 0);
	KUNIT_ASSERT_EQ(test, refs_undo_add(e->u, WITNESS * BLK,
					    e->after + WITNESS * BLK, true), 0);
	KUNIT_ASSERT_EQ(test, refs_undo_add_mid(e->u, changed[0] * BLK, e->mid),
			0);
	e->fd = memfd_create("undo", 0);
	KUNIT_ASSERT_TRUE(test, e->fd >= 0);
	KUNIT_ASSERT_EQ(test, refs_undo_save(e->u, e->fd), 0);
	refs_undo_free(e->u);
	e->u = NULL;
	KUNIT_ASSERT_EQ(test, refs_undo_load(e->fd, LIMIT, &e->u), 0);
}

static void env_close(struct env *e)
{
	refs_undo_free(e->u);
	close(e->fd);
	refs_dev_put(e->dev);
}

static enum refs_undo_state state(struct kunit *test, struct env *e, u64 *bad)
{
	enum refs_undo_state st;

	KUNIT_ASSERT_EQ(test, refs_undo_state(e->u, e->dev, &st, bad), 0);
	return st;
}

static void undo_round(struct kunit *test)
{
	struct env e;

	env_open(test, &e);
	KUNIT_EXPECT_EQ(test, refs_undo_blocks(e.u), ARRAY_SIZE(changed) + 1);
	KUNIT_EXPECT_EQ(test, refs_undo_serial(e.u), SERIAL);
	KUNIT_EXPECT_EQ(test, state(test, &e, NULL), REFS_UNDO_NONE);
	put_blocks(test, e.dev, e.after);
	KUNIT_EXPECT_EQ(test, state(test, &e, NULL), REFS_UNDO_DONE);
	KUNIT_EXPECT_EQ(test, refs_undo_apply(e.u, e.dev), 0);
	KUNIT_EXPECT_TRUE(test, holds(&e, e.before));
	/* once more changes nothing */
	KUNIT_EXPECT_EQ(test, refs_undo_apply(e.u, e.dev), 0);
	KUNIT_EXPECT_TRUE(test, holds(&e, e.before));
	env_close(&e);
}

/* The repair stopped after each of its writes, then the undo after each */
static void undo_stopped(struct kunit *test)
{
	u32 i, k;

	for (k = 0; k <= ARRAY_SIZE(changed); k++) {
		struct refs_wdev *w;
		struct env e;

		env_open(test, &e);
		for (i = 0; i < k; i++)
			KUNIT_ASSERT_EQ(test,
					refs_dev_write(e.dev, changed[i] * BLK,
						       e.after + changed[i] * BLK,
						       BLK), 0);
		KUNIT_EXPECT_EQ(test, state(test, &e, NULL),
				!k ? REFS_UNDO_NONE :
				k == ARRAY_SIZE(changed) ? REFS_UNDO_DONE :
				REFS_UNDO_PART);
		put_blocks(test, e.dev, e.after);
		KUNIT_ASSERT_EQ(test, refs_wdev_create(e.dev, &w), 0);
		refs_wdev_cut_at(w, k);
		/* four writes and a flush: every cut is an error */
		KUNIT_EXPECT_EQ(test, refs_undo_apply(e.u, &w->dev), -EIO);
		refs_wdev_free(w);
		KUNIT_EXPECT_EQ(test, refs_undo_apply(e.u, e.dev), 0);
		KUNIT_EXPECT_TRUE(test, holds(&e, e.before));
		env_close(&e);
	}
}

/*
 * A power cut with a block half written, or holding what it has only between
 * two commits, is an interrupted repair; one foreign sector is not
 */
static void undo_torn(struct kunit *test)
{
	u8 *buf = kunit_kzalloc(test, BLK, GFP_KERNEL);
	u64 off = changed[0] * BLK, bad;
	struct env e;

	KUNIT_ASSERT_NOT_NULL(test, buf);
	env_open(test, &e);
	/* sectors 0 and 1 new, 2 and 3 in between, the rest old */
	memcpy(buf, e.before + off, BLK);
	memcpy(buf, e.after + off, 1024);
	memcpy(buf + 1024, e.mid, 1024);
	KUNIT_ASSERT_EQ(test, refs_dev_write(e.dev, off, buf, BLK), 0);
	KUNIT_EXPECT_EQ(test, state(test, &e, NULL), REFS_UNDO_PART);
	buf[2048 + 7] ^= 1;
	KUNIT_ASSERT_EQ(test, refs_dev_write(e.dev, off, buf, BLK), 0);
	KUNIT_EXPECT_EQ(test, state(test, &e, &bad), REFS_UNDO_OTHER);
	KUNIT_EXPECT_EQ(test, bad, off);
	KUNIT_EXPECT_EQ(test, refs_undo_apply(e.u, e.dev), -ESTALE);
	buf[2048 + 7] ^= 1;
	KUNIT_ASSERT_EQ(test, refs_dev_write(e.dev, off, buf, BLK), 0);
	KUNIT_ASSERT_EQ(test, refs_undo_apply(e.u, e.dev), 0);
	KUNIT_EXPECT_TRUE(test, holds(&e, e.before));
	env_close(&e);
}

/* A volume used since, seen at a changed block and at the witness */
static void undo_used(struct kunit *test)
{
	static const u32 at[] = { 14, WITNESS };
	u32 i;

	for (i = 0; i < ARRAY_SIZE(at); i++) {
		struct env e;
		u64 bad = 0;

		env_open(test, &e);
		e.after[at[i] * BLK + 100] ^= 1;
		put_blocks(test, e.dev, e.after);
		KUNIT_EXPECT_EQ(test, state(test, &e, &bad), REFS_UNDO_OTHER);
		KUNIT_EXPECT_EQ(test, bad, (u64)at[i] * BLK);
		KUNIT_EXPECT_EQ(test, refs_undo_apply(e.u, e.dev), -ESTALE);
		KUNIT_EXPECT_TRUE(test, holds(&e, e.after));
		env_close(&e);
	}
}

static void undo_other_size(struct kunit *test)
{
	u8 *mem = kunit_kzalloc(test, SIZE + BLK, GFP_KERNEL);
	struct refs_dev *dev;
	struct env e;

	KUNIT_ASSERT_NOT_NULL(test, mem);
	env_open(test, &e);
	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(mem, SIZE + BLK, &dev), 0);
	KUNIT_EXPECT_EQ(test, refs_undo_apply(e.u, dev), -ESTALE);
	refs_dev_put(dev);
	env_close(&e);
}

static void undo_add_limits(struct kunit *test)
{
	struct refs_undo *u;
	struct env e;

	env_open(test, &e);
	KUNIT_ASSERT_EQ(test, refs_undo_new(e.dev, SERIAL, 2 * BLK, &u), 0);
	/* an empty undo file is a mistake of the caller */
	KUNIT_EXPECT_EQ(test, refs_undo_save(u, e.fd), -EINVAL);
	/* a block the repair does not change needs no room */
	KUNIT_EXPECT_EQ(test, refs_undo_add(u, BLK, e.before + BLK, false), 0);
	KUNIT_EXPECT_EQ(test, refs_undo_blocks(u), 0);
	KUNIT_EXPECT_EQ(test, refs_undo_add(u, 0, e.after, true), 0);
	KUNIT_EXPECT_EQ(test, refs_undo_add(u, 0, e.after, true), -EEXIST);
	KUNIT_EXPECT_EQ(test, refs_undo_add(u, 512, e.after, true), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_undo_add(u, SIZE, e.after, true), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_undo_add(u, ~0ULL - BLK + 1, e.after, true),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_undo_add(u, 3 * BLK, e.after, true), 0);
	KUNIT_EXPECT_EQ(test, refs_undo_add(u, 4 * BLK, e.after, true), -EFBIG);
	KUNIT_EXPECT_EQ(test, refs_undo_blocks(u), 2);
	refs_undo_free(u);
	env_close(&e);
}

/* Load what is left after @len bytes, or with one byte turned over */
static int load_changed(struct kunit *test, struct env *e, off_t len, off_t flip)
{
	struct refs_undo *u = NULL;
	off_t size = lseek(e->fd, 0, SEEK_END);
	int fd = memfd_create("copy", 0), ret;
	u8 *p = kunit_kzalloc(test, size, GFP_KERNEL);

	KUNIT_ASSERT_TRUE(test, fd >= 0);
	KUNIT_ASSERT_NOT_NULL(test, p);
	KUNIT_ASSERT_EQ(test, pread(e->fd, p, size, 0), size);
	if (flip >= 0)
		p[flip] ^= 0x40;
	KUNIT_ASSERT_EQ(test, pwrite(fd, p, len < 0 ? size : len, 0),
			len < 0 ? size : len);
	ret = refs_undo_load(fd, LIMIT, &u);
	if (!ret)
		refs_undo_free(u);
	close(fd);
	return ret;
}

/* A torn or damaged file is never used, wherever the damage is */
static void undo_damaged(struct kunit *test)
{
	struct env e;
	off_t size, i;

	env_open(test, &e);
	size = lseek(e.fd, 0, SEEK_END);
	KUNIT_EXPECT_EQ(test, load_changed(test, &e, -1, -1), 0);
	for (i = 0; i < size; i += 1024)
		KUNIT_EXPECT_EQ(test, load_changed(test, &e, i, -1), -EBADMSG);
	for (i = 0; i < 0x30; i++)
		KUNIT_EXPECT_EQ(test, load_changed(test, &e, -1, i), -EBADMSG);
	for (i = 0x30; i < size; i += 997)
		KUNIT_EXPECT_EQ(test, load_changed(test, &e, -1, i), -EBADMSG);
	env_close(&e);
}

/* Give the header new values and a right checksum: only the checks help */
static int load_forged(struct kunit *test, struct env *e, u32 at, u64 val,
		       u32 len)
{
	off_t size = lseek(e->fd, 0, SEEK_END);
	u8 *p = kunit_kzalloc(test, size, GFP_KERNEL);
	int fd = memfd_create("forged", 0), ret;
	struct refs_undo *u = NULL;
	u32 i;

	KUNIT_ASSERT_TRUE(test, fd >= 0);
	KUNIT_ASSERT_NOT_NULL(test, p);
	KUNIT_ASSERT_EQ(test, pread(e->fd, p, size, 0), size);
	for (i = 0; i < len; i++)
		p[at + i] = (u8)(val >> (8 * i));
	refs_put_le64(p + 0x20, refs_crc64_nvme(p + BLK, BLK));
	refs_put_le64(p + 0x28, 0);
	refs_put_le64(p + 0x28, refs_crc64_nvme(p, BLK));
	KUNIT_ASSERT_EQ(test, pwrite(fd, p, size, 0), size);
	ret = refs_undo_load(fd, LIMIT, &u);
	if (!ret)
		refs_undo_free(u);
	close(fd);
	return ret;
}

static void undo_forged(struct kunit *test)
{
	struct env e;

	env_open(test, &e);
	KUNIT_EXPECT_EQ(test, load_forged(test, &e, 0x18, 1, 8), 0);
	KUNIT_EXPECT_EQ(test, load_forged(test, &e, 0x08, 2, 4), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, load_forged(test, &e, 0x0C, 0, 4), -EBADMSG);
	KUNIT_EXPECT_EQ(test, load_forged(test, &e, 0x0C, 4, 4), -EBADMSG);
	KUNIT_EXPECT_EQ(test, load_forged(test, &e, 0x0C, ~0U, 4), -EFBIG);
	KUNIT_EXPECT_EQ(test, load_forged(test, &e, 0x10, 0, 8), -EBADMSG);
	KUNIT_EXPECT_EQ(test, load_forged(test, &e, 0x10, 4 * BLK, 8), -EBADMSG);
	/* the first entry: not on a block, past the device, behind the next */
	KUNIT_EXPECT_EQ(test, load_forged(test, &e, BLK, 512, 8), -EBADMSG);
	KUNIT_EXPECT_EQ(test, load_forged(test, &e, BLK, ~0ULL << 12, 8),
			-EBADMSG);
	KUNIT_EXPECT_EQ(test, load_forged(test, &e, BLK, 3 * BLK, 8), -EBADMSG);
	env_close(&e);
}

/* A full disk: the error comes back, and the file is not a valid one */
static void undo_no_room(struct kunit *test)
{
	struct refs_undo *u = NULL;
	struct env e;
	int fd;

	env_open(test, &e);
	fd = memfd_create("full", MFD_ALLOW_SEALING);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	KUNIT_ASSERT_EQ(test, ftruncate(fd, 3 * BLK), 0);
	KUNIT_ASSERT_EQ(test, fcntl(fd, F_ADD_SEALS, F_SEAL_GROW), 0);
	KUNIT_EXPECT_TRUE(test, refs_undo_save(e.u, fd) < 0);
	KUNIT_EXPECT_EQ(test, refs_undo_load(fd, LIMIT, &u), -EBADMSG);
	close(fd);
	env_close(&e);
}

static struct kunit_case refs_fsck_undo_cases[] = {
	KUNIT_CASE(undo_round),
	KUNIT_CASE(undo_stopped),
	KUNIT_CASE(undo_torn),
	KUNIT_CASE(undo_used),
	KUNIT_CASE(undo_other_size),
	KUNIT_CASE(undo_add_limits),
	KUNIT_CASE(undo_damaged),
	KUNIT_CASE(undo_forged),
	KUNIT_CASE(undo_no_room),
	{}
};

static struct kunit_suite refs_fsck_undo_suite = {
	.name = "refs_fsck_undo",
	.test_cases = refs_fsck_undo_cases,
};

kunit_test_suite(refs_fsck_undo_suite);
