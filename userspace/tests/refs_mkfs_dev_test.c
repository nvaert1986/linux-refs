// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_dev_test.c - the device checks of mkfs.refs on image files and
 * fake mount tables and sysfs trees (spec 040 T010 to T018). No real block
 * device is touched; everything lives in a temporary directory. Userspace
 * only; the data is invented.
 */
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_mkfs.h"
#include "refs_user.h"

#define MIB	0x100000ULL

struct env {
	char dir[PATH_MAX];
	char img[PATH_MAX + 16];
	char mtab[PATH_MAX + 16];
	char sysdev[PATH_MAX + 16];
	char sysblk[PATH_MAX + 16];
	struct refs_inuse_env e;
};

static void put_file(const char *path, const void *data, size_t len)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);

	if (fd >= 0) {
		if (len && write(fd, data, len) != (ssize_t)len)
			len = 0;
		close(fd);
	}
}

static void put_str(const char *path, const char *s)
{
	put_file(path, s, strlen(s));
}

static void put_at(const char *path, off_t off, const void *data, size_t len)
{
	int fd = open(path, O_WRONLY);

	if (fd >= 0) {
		if (pwrite(fd, data, len, off) != (ssize_t)len)
			len = 0;
		close(fd);
	}
}

static void make_image(const char *path, u64 mib)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0644);

	if (fd >= 0) {
		if (ftruncate(fd, mib * MIB))
			mib = 0;
		close(fd);
	}
}

static int link_path(const char *from, const char *to)
{
	return link(from, to);
}

static void env_open(struct kunit *test, struct env *e)
{
	const char *tmp = getenv("TMPDIR");
	char p[PATH_MAX + 32];

	snprintf(e->dir, sizeof(e->dir), "%s/mkfsdevXXXXXX", tmp ? tmp : "/tmp");
	KUNIT_ASSERT_NOT_NULL(test, mkdtemp(e->dir));
	snprintf(e->img, sizeof(e->img), "%s/img", e->dir);
	snprintf(e->mtab, sizeof(e->mtab), "%s/mountinfo", e->dir);
	snprintf(e->sysdev, sizeof(e->sysdev), "%s/sysdev", e->dir);
	snprintf(e->sysblk, sizeof(e->sysblk), "%s/sysblk", e->dir);
	snprintf(p, sizeof(p), "%s", e->sysdev);
	mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s", e->sysblk);
	mkdir(p, 0755);
	put_file(e->mtab, "", 0);
	e->e.mountinfo = e->mtab;
	e->e.sys_dev_block = e->sysdev;
	e->e.sys_block = e->sysblk;
}

static void env_close(struct env *e)
{
	char cmd[PATH_MAX + 32];

	snprintf(cmd, sizeof(cmd), "rm -rf '%s'", e->dir);
	if (system(cmd))
		return;
}

static int check(struct env *e, struct refs_mkfs_opts *o,
		 struct refs_mkfs_target *t, char *err)
{
	return refs_mkfs_dev_check(o, &e->e, t, err, REFS_MKFS_ERR_LEN);
}

static void opts_for(struct env *e, struct refs_mkfs_opts *o)
{
	memset(o, 0, sizeof(*o));
	o->minor = 7;
	o->cluster_size = 4096;
	o->target = e->img;
}

static void signatures(struct kunit *test)
{
	u8 *b = kunit_kzalloc(test, REFS_MKFS_PROBE_LEN, GFP_KERNEL);
	static const struct {
		enum refs_mkfs_sig sig;
		size_t off;
		const char *bytes;
		size_t n;
	} c[] = {
		{ REFS_MKFS_SIG_NTFS, 3, "NTFS    ", 8 },
		{ REFS_MKFS_SIG_EXFAT, 3, "EXFAT   ", 8 },
		{ REFS_MKFS_SIG_XFS, 0, "XFSB", 4 },
		{ REFS_MKFS_SIG_LUKS, 0, "LUKS\xba\xbe", 6 },
		{ REFS_MKFS_SIG_BTRFS, 0x10040, "_BHRfS_M", 8 },
		{ REFS_MKFS_SIG_EXT, 1080, "\x53\xef", 2 },
		{ REFS_MKFS_SIG_SWAP, 4086, "SWAPSPACE2", 10 },
		{ REFS_MKFS_SIG_GPT, 512, "EFI PART", 8 },
		{ REFS_MKFS_SIG_GPT, 4096, "EFI PART", 8 },
	};
	size_t i;

	KUNIT_ASSERT_NOT_NULL(test, b);
	KUNIT_EXPECT_EQ(test, refs_mkfs_sig_find(b, REFS_MKFS_PROBE_LEN),
			REFS_MKFS_SIG_NONE);
	for (i = 0; i < ARRAY_SIZE(c); i++) {
		memset(b, 0, REFS_MKFS_PROBE_LEN);
		memcpy(b + c[i].off, c[i].bytes, c[i].n);
		KUNIT_EXPECT_EQ(test, refs_mkfs_sig_find(b, REFS_MKFS_PROBE_LEN),
				c[i].sig);
		KUNIT_EXPECT_NOT_NULL(test, refs_mkfs_sig_name(c[i].sig));
	}
	/* ReFS: the name and FSRS */
	memset(b, 0, REFS_MKFS_PROBE_LEN);
	memcpy(b + 3, "ReFS", 4);
	KUNIT_EXPECT_EQ(test, refs_mkfs_sig_find(b, REFS_MKFS_PROBE_LEN),
			REFS_MKFS_SIG_NONE);
	memcpy(b + 0x10, "FSRS", 4);
	KUNIT_EXPECT_EQ(test, refs_mkfs_sig_find(b, REFS_MKFS_PROBE_LEN),
			REFS_MKFS_SIG_REFS);
	/* FAT: boot signature and the name */
	memset(b, 0, REFS_MKFS_PROBE_LEN);
	b[510] = 0x55;
	b[511] = 0xAA;
	KUNIT_EXPECT_EQ(test, refs_mkfs_sig_find(b, REFS_MKFS_PROBE_LEN),
			REFS_MKFS_SIG_NONE);
	memcpy(b + 0x52, "FAT32   ", 8);
	KUNIT_EXPECT_EQ(test, refs_mkfs_sig_find(b, REFS_MKFS_PROBE_LEN),
			REFS_MKFS_SIG_FAT);
	/* MBR: boot signature and a partition entry with a type */
	memset(b, 0, REFS_MKFS_PROBE_LEN);
	b[510] = 0x55;
	b[511] = 0xAA;
	b[446 + 16 + 4] = 0x07;
	KUNIT_EXPECT_EQ(test, refs_mkfs_sig_find(b, REFS_MKFS_PROBE_LEN),
			REFS_MKFS_SIG_MBR);
	/* a short buffer never reads past its end */
	KUNIT_EXPECT_EQ(test, refs_mkfs_sig_find(b, 16), REFS_MKFS_SIG_NONE);
	KUNIT_EXPECT_EQ(test, refs_mkfs_sig_find(b, 0), REFS_MKFS_SIG_NONE);
}

static void mountinfo_parse(struct kunit *test)
{
	static const char tab[] =
		"22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n"
		"37 22 259:3 / /mnt rw - xfs /dev/nvme0n1p3 rw\n"
		"40 22 7:12 / /mnt/x ro - refs /dev/loop12 ro";

	KUNIT_EXPECT_TRUE(test, refs_inuse_mountinfo_has(tab, 8, 1));
	KUNIT_EXPECT_TRUE(test, refs_inuse_mountinfo_has(tab, 259, 3));
	KUNIT_EXPECT_TRUE(test, refs_inuse_mountinfo_has(tab, 7, 12));
	KUNIT_EXPECT_FALSE(test, refs_inuse_mountinfo_has(tab, 8, 2));
	KUNIT_EXPECT_FALSE(test, refs_inuse_mountinfo_has(tab, 7, 1));
	KUNIT_EXPECT_FALSE(test, refs_inuse_mountinfo_has("", 8, 1));
	KUNIT_EXPECT_FALSE(test, refs_inuse_mountinfo_has("garbage\n\n 1\n", 8, 1));
}

static void sector_and_size_rules(struct kunit *test)
{
	char err[REFS_MKFS_ERR_LEN];
	u64 n = 0;

	KUNIT_EXPECT_EQ(test, refs_mkfs_sector_check(512, err, sizeof(err)), 0);
	KUNIT_EXPECT_EQ(test, refs_mkfs_sector_check(4096, err, sizeof(err)), 0);
	KUNIT_EXPECT_EQ(test, refs_mkfs_sector_check(1024, err, sizeof(err)), 1);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "1024"));
	KUNIT_EXPECT_EQ(test, refs_mkfs_sector_check(8192, err, sizeof(err)), 1);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "8192"));
	KUNIT_EXPECT_EQ(test, refs_mkfs_sector_check(0, err, sizeof(err)), 1);
	/* 17 containers refused with the minimum in MiB; 18 pass */
	KUNIT_EXPECT_EQ(test, refs_mkfs_size_check(17 * 64 * MIB, 0, &n, err,
						   sizeof(err)), 1);
	KUNIT_EXPECT_EQ(test, n, 17);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "1152 MiB"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "18 containers"));
	KUNIT_EXPECT_EQ(test, refs_mkfs_size_check(18 * 64 * MIB, 0, &n, err,
						   sizeof(err)), 0);
	KUNIT_EXPECT_EQ(test, n, 18);
	/* rounding down */
	KUNIT_EXPECT_EQ(test, refs_mkfs_size_check(1023 * MIB, 15, &n, err,
						   sizeof(err)), 0);
	KUNIT_EXPECT_EQ(test, n, 15);
	KUNIT_EXPECT_EQ(test, refs_mkfs_size_check(2047 * MIB, 0, &n, err,
						   sizeof(err)), 0);
	KUNIT_EXPECT_EQ(test, n, 31);
	KUNIT_EXPECT_EQ(test, refs_mkfs_size_check(10239 * MIB, 0, &n, err,
						   sizeof(err)), 0);
	KUNIT_EXPECT_EQ(test, n, 159);
	KUNIT_EXPECT_EQ(test, refs_mkfs_size_check(40959 * MIB, 0, &n, err,
						   sizeof(err)), 0);
	KUNIT_EXPECT_EQ(test, n, 639);
	/* a huge size does not overflow; the layout refuses it later */
	KUNIT_EXPECT_EQ(test, refs_mkfs_size_check(~0ULL, 0, &n, err, sizeof(err)), 0);
	KUNIT_EXPECT_EQ(test, n, ~0ULL / (64 * MIB));
	KUNIT_EXPECT_EQ(test, refs_mkfs_size_check(0, 0, &n, err, sizeof(err)), 1);
	/* a lowered minimum, and a tiny error buffer */
	KUNIT_EXPECT_EQ(test, refs_mkfs_size_check(15 * 64 * MIB, 15, &n, NULL, 0), 0);
	KUNIT_EXPECT_EQ(test, refs_mkfs_size_check(14 * 64 * MIB, 15, &n, err, 8), 1);
}

static void file_target(struct kunit *test)
{
	struct env e;
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	char err[REFS_MKFS_ERR_LEN], link[PATH_MAX + 32];

	env_open(test, &e);
	opts_for(&e, &o);
	/* a file: its size and sector size */
	make_image(e.img, 1200);
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), 0);
	KUNIT_EXPECT_TRUE(test, t.exists && !t.is_blk && !t.grow);
	KUNIT_EXPECT_EQ(test, t.bytes, 1200 * MIB);
	KUNIT_EXPECT_EQ(test, t.sector_size, 512);
	KUNIT_EXPECT_EQ(test, t.containers, 18);
	KUNIT_EXPECT_EQ(test, t.sig, REFS_MKFS_SIG_NONE);
	o.sector_size = 4096;
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), 0);
	KUNIT_EXPECT_EQ(test, t.sector_size, 4096);
	/* a symlink is followed */
	snprintf(link, sizeof(link), "%s/link", e.dir);
	KUNIT_ASSERT_EQ(test, symlink(e.img, link), 0);
	o.target = link;
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), 0);
	KUNIT_EXPECT_EQ(test, t.bytes, 1200 * MIB);
	/* a directory is a usage error */
	o.target = e.dir;
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_USAGE);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "directory"));
	/* a missing path is a usage error without --size */
	snprintf(link, sizeof(link), "%s/none", e.dir);
	o.target = link;
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_USAGE);
	/* a character device is no target */
	o.target = "/dev/null";
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_USAGE);
	/* below the minimum */
	o.target = e.img;
	make_image(e.img, 1000);
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "1152 MiB"));
	o.min_containers = 15;
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), 0);
	KUNIT_EXPECT_EQ(test, t.containers, 15);
	env_close(&e);
}

static void size_option(struct kunit *test)
{
	struct env e;
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	char err[REFS_MKFS_ERR_LEN];
	struct stat st;

	env_open(test, &e);
	opts_for(&e, &o);
	/* a missing path with --size: nothing is created by the check */
	o.have_size = true;
	o.size = 2048 * MIB;
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), 0);
	KUNIT_EXPECT_TRUE(test, t.grow && !t.exists);
	KUNIT_EXPECT_EQ(test, t.bytes, 2048 * MIB);
	KUNIT_EXPECT_NE(test, stat(e.img, &st), 0);
	KUNIT_EXPECT_EQ(test, refs_mkfs_dev_grow(&t, err, sizeof(err)), 0);
	KUNIT_ASSERT_EQ(test, stat(e.img, &st), 0);
	KUNIT_EXPECT_EQ(test, (u64)st.st_size, 2048 * MIB);
	KUNIT_EXPECT_EQ(test, (u64)st.st_blocks, 0);	/* sparse */
	/* an existing file grows, after the checks */
	o.size = 3000 * MIB;
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), 0);
	KUNIT_EXPECT_TRUE(test, t.grow && t.exists);
	KUNIT_EXPECT_EQ(test, stat(e.img, &st), 0);
	KUNIT_EXPECT_EQ(test, (u64)st.st_size, 2048 * MIB);
	KUNIT_EXPECT_EQ(test, refs_mkfs_dev_grow(&t, err, sizeof(err)), 0);
	KUNIT_EXPECT_EQ(test, stat(e.img, &st), 0);
	KUNIT_EXPECT_EQ(test, (u64)st.st_size, 3000 * MIB);
	/* smaller than the file: refused, the file is unchanged */
	o.size = 1500 * MIB;
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_REFUSED);
	KUNIT_EXPECT_EQ(test, stat(e.img, &st), 0);
	KUNIT_EXPECT_EQ(test, (u64)st.st_size, 3000 * MIB);
	/* a failed check leaves the size alone: a signature without -f */
	put_at(e.img, 3, "NTFS    ", 8);
	o.size = 4000 * MIB;
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_REFUSED);
	KUNIT_EXPECT_EQ(test, stat(e.img, &st), 0);
	KUNIT_EXPECT_EQ(test, (u64)st.st_size, 3000 * MIB);
	/* a size below the minimum on a missing path creates nothing */
	unlink(e.img);
	o.size = 100 * MIB;
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_REFUSED);
	KUNIT_EXPECT_NE(test, stat(e.img, &st), 0);
	/* nothing to do when the file is big enough */
	make_image(e.img, 1200);
	o.size = 1200 * MIB;
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), 0);
	KUNIT_EXPECT_FALSE(test, t.grow);
	KUNIT_EXPECT_EQ(test, refs_mkfs_dev_grow(&t, err, sizeof(err)), 0);
	env_close(&e);
}

static void signature_refusals(struct kunit *test)
{
	static const struct {
		const char *name;
		off_t off;
		const char *bytes;
		size_t n;
		enum refs_mkfs_sig sig;
	} c[] = {
		{ "NTFS", 3, "NTFS    ", 8, REFS_MKFS_SIG_NTFS },
		{ "ext4", 1080, "\x53\xef", 2, REFS_MKFS_SIG_EXT },
		{ "GPT", 512, "EFI PART", 8, REFS_MKFS_SIG_GPT },
		{ "XFS", 0, "XFSB", 4, REFS_MKFS_SIG_XFS },
		{ "btrfs", 0x10040, "_BHRfS_M", 8, REFS_MKFS_SIG_BTRFS },
		{ "LUKS", 0, "LUKS\xba\xbe", 6, REFS_MKFS_SIG_LUKS },
		{ "BitLocker", 3, "-FVE-FS-", 8, REFS_MKFS_SIG_BITLOCKER },
		{ "LVM", 512, "LABELONE", 8, REFS_MKFS_SIG_LVM },
		{ "md 1.2", 4096, "\xfc\x4e\x2b\xa9", 4, REFS_MKFS_SIG_MD },
		{ "F2FS", 0x400, "\x10\x20\xf5\xf2", 4, REFS_MKFS_SIG_F2FS },
		{ "bcachefs", 0x1018,
		  "\xc6\x85\x73\xf6\x66\xce\x90\xa9\xd9\x6a\x60\xcf\x80\x3d\xf7\xef",
		  16, REFS_MKFS_SIG_BCACHEFS },
		{ "ZFS label", 0x4000, "\x01\x01\x01\x00", 4, REFS_MKFS_SIG_DATA },
		{ "backup GPT", 1200 * MIB - 512, "EFI PART", 8, REFS_MKFS_SIG_GPT },
		{ "old backup VBR", 1200 * MIB - 512 + 3, "ReFS\0\0\0\0", 8,
		  REFS_MKFS_SIG_DATA },
		{ "any byte at the end", 1200 * MIB - 1, "x", 1, REFS_MKFS_SIG_DATA },
	};
	struct env e;
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	char err[REFS_MKFS_ERR_LEN];
	size_t i;

	env_open(test, &e);
	opts_for(&e, &o);
	for (i = 0; i < ARRAY_SIZE(c); i++) {
		make_image(e.img, 1200);
		put_at(e.img, c[i].off, c[i].bytes, c[i].n);
		o.force = false;
		KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_REFUSED);
		KUNIT_EXPECT_NOT_NULL(test, strstr(err, refs_mkfs_sig_name(c[i].sig)));
		KUNIT_EXPECT_NOT_NULL(test, strstr(err, "-f"));
		o.force = true;
		KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), 0);
		KUNIT_EXPECT_EQ(test, t.sig, c[i].sig);
	}
	/* an existing ReFS volume */
	make_image(e.img, 1200);
	put_at(e.img, 3, "ReFS\0\0\0\0", 8);
	put_at(e.img, 0x10, "FSRS", 4);
	o.force = false;
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "ReFS"));
	/* zeros: nothing found */
	make_image(e.img, 1200);
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), 0);
	KUNIT_EXPECT_EQ(test, t.sig, REFS_MKFS_SIG_NONE);
	env_close(&e);
}

/* An unreadable mount table refuses: it is no proof that nothing is mounted */
static void mountinfo_unreadable(struct kunit *test)
{
	struct env e;
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	char err[REFS_MKFS_ERR_LEN];

	env_open(test, &e);
	opts_for(&e, &o);
	make_image(e.img, 1200);
	e.e.mountinfo = "/nonexistent/mountinfo";
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "mount table"));
	o.force = true;
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_REFUSED);
	env_close(&e);
}

/* A loop device is matched to the image by inode, not by path */
static void loop_by_inode(struct kunit *test)
{
	struct env e;
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	char err[REFS_MKFS_ERR_LEN], link[PATH_MAX + 32], p[2 * PATH_MAX];

	env_open(test, &e);
	opts_for(&e, &o);
	make_image(e.img, 1200);
	snprintf(link, sizeof(link), "%s/hardlink", e.dir);
	KUNIT_ASSERT_EQ(test, link_path(e.img, link), 0);
	snprintf(p, sizeof(p), "%s/loop1", e.sysblk);
	mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/loop1/loop", e.sysblk);
	mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/loop1/loop/backing_file", e.sysblk);
	put_file(p, link, strlen(link));
	snprintf(p, sizeof(p), "%s/loop1/dev", e.sysblk);
	put_file(p, "7:1\n", 4);
	put_str(e.mtab, "40 22 7:1 / /mnt/x rw - refs /dev/loop1 rw\n");
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "loop1"));
	/* another file of the same name elsewhere is not the image */
	snprintf(p, sizeof(p), "%s/loop1/loop/backing_file", e.sysblk);
	put_file(p, "/nonexistent/img", 16);
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), 0);
	env_close(&e);
}

/* a loop device that backs the image: mounted, held, a partition mounted */
static void busy_loop_device(struct kunit *test)
{
	struct env e;
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	char err[REFS_MKFS_ERR_LEN], real[PATH_MAX], p[2 * PATH_MAX];

	env_open(test, &e);
	opts_for(&e, &o);
	make_image(e.img, 1200);
	KUNIT_ASSERT_NOT_NULL(test, realpath(e.img, real));
	/* loop3 (7:3) backs the image */
	snprintf(p, sizeof(p), "%s/loop3", e.sysblk);
	mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/loop3/loop", e.sysblk);
	mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/loop3/loop/backing_file", e.sysblk);
	put_file(p, real, strlen(real));
	snprintf(p, sizeof(p), "%s/loop3/dev", e.sysblk);
	put_file(p, "7:3\n", 4);
	/* not mounted, not held: fine */
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), 0);
	/* mounted */
	put_str(e.mtab, "40 22 7:3 / /mnt/x rw - refs /dev/loop3 rw\n");
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "loop3"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "mounted"));
	/* -f never overrides the mount check */
	o.force = true;
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_REFUSED);
	o.force = false;
	/* a partition of it is mounted */
	put_str(e.mtab, "40 22 259:9 / /mnt/y rw - xfs /dev/x rw\n");
	snprintf(p, sizeof(p), "%s/7:3", e.sysdev);
	mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/7:3/loop3p1", e.sysdev);
	mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/7:3/loop3p1/partition", e.sysdev);
	put_file(p, "1\n", 2);
	snprintf(p, sizeof(p), "%s/7:3/loop3p1/dev", e.sysdev);
	put_file(p, "259:9\n", 6);
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "partition"));
	put_file(e.mtab, "", 0);
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), 0);
	/* held by another device */
	snprintf(p, sizeof(p), "%s/7:3/holders", e.sysdev);
	mkdir(p, 0755);
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), 0);	/* empty */
	snprintf(p, sizeof(p), "%s/7:3/holders/dm-0", e.sysdev);
	mkdir(p, 0755);
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "held"));
	/* another image is not affected */
	o.target = e.img;
	snprintf(p, sizeof(p), "%s/other", e.dir);
	make_image(p, 1200);
	o.target = p;
	KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), 0);
	env_close(&e);
}

static void open_after_checks(struct kunit *test)
{
	struct env e;
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_dev *a = NULL, *b = NULL;
	char err[REFS_MKFS_ERR_LEN];

	env_open(test, &e);
	opts_for(&e, &o);
	make_image(e.img, 1200);
	KUNIT_ASSERT_EQ(test, check(&e, &o, &t, err), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_dev_open(&t, &a, err, sizeof(err)), 0);
	KUNIT_EXPECT_TRUE(test, a->writable);
	/* a second writer is refused: busy is exit 1 */
	KUNIT_EXPECT_EQ(test, refs_mkfs_dev_open(&t, &b, err, sizeof(err)),
			REFS_MKFS_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "in use"));
	refs_dev_put(a);
	KUNIT_EXPECT_EQ(test, refs_mkfs_dev_open(&t, &b, err, sizeof(err)), 0);
	refs_dev_put(b);
	env_close(&e);
}

/*
 * Review E (5), (6), (7): the target opened must be the one checked (a file
 * put in its place, or one whose size changed, is refused); an OFD write
 * lock of another opener makes it busy; a mount table above the cap
 * refuses
 */
static void open_rechecks(struct kunit *test)
{
	struct env e;
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_dev *a = NULL;
	char err[REFS_MKFS_ERR_LEN], other[PATH_MAX + 16];
	struct flock lk = { .l_type = F_WRLCK, .l_whence = SEEK_SET };
	int fd;

	env_open(test, &e);
	opts_for(&e, &o);
	make_image(e.img, 1200);
	KUNIT_ASSERT_EQ(test, check(&e, &o, &t, err), 0);
	/* another file renamed over the path after the checks */
	snprintf(other, sizeof(other), "%s/other", e.dir);
	make_image(other, 1200);
	KUNIT_ASSERT_EQ(test, rename(other, e.img), 0);
	KUNIT_EXPECT_EQ(test, refs_mkfs_dev_open(&t, &a, err, sizeof(err)),
			REFS_MKFS_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "changed"));
	/* the same file, another size */
	KUNIT_ASSERT_EQ(test, check(&e, &o, &t, err), 0);
	make_image(e.img, 1300);
	KUNIT_EXPECT_EQ(test, refs_mkfs_dev_open(&t, &a, err, sizeof(err)),
			REFS_MKFS_EXIT_REFUSED);
	/* an OFD write lock held through another open file description */
	make_image(e.img, 1200);
	KUNIT_ASSERT_EQ(test, check(&e, &o, &t, err), 0);
	fd = open(e.img, O_RDWR);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	KUNIT_ASSERT_EQ(test, fcntl(fd, F_OFD_SETLK, &lk), 0);
	KUNIT_EXPECT_EQ(test, refs_mkfs_dev_open(&t, &a, err, sizeof(err)),
			REFS_MKFS_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "in use"));
	close(fd);
	KUNIT_ASSERT_EQ(test, refs_mkfs_dev_open(&t, &a, err, sizeof(err)), 0);
	refs_dev_put(a);
	/* a mount table longer than the cap (1 MiB) is not read in part */
	{
		char *big = malloc((1 << 20) + 100);

		KUNIT_ASSERT_NOT_NULL(test, big);
		memset(big, '#', (1 << 20) + 99);
		big[(1 << 20) + 99] = 0;
		put_file(e.mtab, big, (1 << 20) + 99);
		free(big);
		KUNIT_EXPECT_EQ(test, check(&e, &o, &t, err), REFS_MKFS_EXIT_REFUSED);
		KUNIT_EXPECT_NOT_NULL(test, strstr(err, "mount table"));
	}
	env_close(&e);
}

static struct kunit_case refs_mkfs_dev_test_cases[] = {
	KUNIT_CASE(signatures),
	KUNIT_CASE(mountinfo_parse),
	KUNIT_CASE(sector_and_size_rules),
	KUNIT_CASE(file_target),
	KUNIT_CASE(size_option),
	KUNIT_CASE(signature_refusals),
	KUNIT_CASE(mountinfo_unreadable),
	KUNIT_CASE(loop_by_inode),
	KUNIT_CASE(busy_loop_device),
	KUNIT_CASE(open_after_checks),
	KUNIT_CASE(open_rechecks),
	{}
};

static struct kunit_suite refs_mkfs_dev_test_suite = {
	.name = "refs_mkfs_dev",
	.test_cases = refs_mkfs_dev_test_cases,
};

kunit_test_suite(refs_mkfs_dev_test_suite);
