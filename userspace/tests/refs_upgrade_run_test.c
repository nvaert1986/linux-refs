// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_upgrade_run_test.c - refs-upgrade on volumes of mkfs.refs' test
 * build (spec 043 T006, T007, T010, T011, T014, T016, T022, T024, T027,
 * T028, T030 to T036): the checkpoint form change field by field, the VBR
 * version change, the three steps at 4 and 64 KiB, every --stop-after line
 * and its second run (byte for byte the uninterrupted result), a failed
 * write at every event, the final check, the refusals that need a volume,
 * and what each step writes per F-WR-126 (table 0x21, the container table,
 * the object table roots, row 0x520, the new log). Image files in a
 * temporary directory; invented data only.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_le.h"
#include "refs_log.h"
#include "refs_mkfs.h"
#include "refs_mlog.h"
#include "refs_wobj.h"
#include "refs_btree.h"
#include "refs_obj.h"
#include "refs_upgrade.h"
#include "refs_user.h"
#include "refs_vbr.h"
#include "refs_wdev.h"
#include "refs_wformat.h"
#include "refs_wgate.h"

#define SIZE_2G		(2048ULL << 20)
#define TIME_FIXED	"133000000000000000"

/* A volume of mkfs.refs' test build (label MKFSTEST) in a new file */
static void mkimg_size(struct kunit *test, char *path, size_t plen,
		       const char *ver, u32 cs, u32 sector, u64 size)
{
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in;
	char err[512], c[16], z[32], sec[16];
	const char *argv[24];
	int fd, n = 0;

	snprintf(path, plen, "%s/upg-XXXXXX",
		 getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	fd = mkstemp(path);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	close(fd);
	unlink(path);
	snprintf(c, sizeof(c), "%u", cs);
	snprintf(z, sizeof(z), "%llu", (unsigned long long)size);
	snprintf(sec, sizeof(sec), "%u", sector);
	argv[n++] = "mkfs.refs";
	argv[n++] = "-V";
	argv[n++] = ver;
	argv[n++] = "-c";
	argv[n++] = c;
	argv[n++] = "--size";
	argv[n++] = z;
	argv[n++] = "--sector-size";
	argv[n++] = sec;
	argv[n++] = "--seed";
	argv[n++] = "11";
	argv[n++] = "--time";
	argv[n++] = TIME_FIXED;
	argv[n++] = "-q";
	argv[n++] = path;
	argv[n] = NULL;
	refs_mkfs_testvals_enable();
	KUNIT_ASSERT_EQ(test, refs_mkfs_opts_parse(n, (char *const *)argv, &o,
						   err, sizeof(err)), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_dev_check(&o, NULL, &t, err, sizeof(err)), 0);
	in.minor = o.minor;
	in.target_bytes = t.bytes;
	in.cluster_size = o.cluster_size;
	in.sector_size = t.sector_size;
	in.min_containers = o.min_containers;
	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_compute(&in, &l), 0);
	KUNIT_ASSERT_EQ(test, refs_mkfs_build(&o, &t, &l, err, sizeof(err)), 0);
	refs_mkfs_layout_free(&l);
}

static void mkimg(struct kunit *test, char *path, size_t plen, const char *ver,
		  u32 cs, u32 sector)
{
	mkimg_size(test, path, plen, ver, cs, sector, SIZE_2G);
}

static void copy_file(struct kunit *test, const char *from, char *to, size_t len)
{
	char cmd[1200];
	int fd;

	snprintf(to, len, "%s/upgc-XXXXXX",
		 getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	fd = mkstemp(to);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	close(fd);
	snprintf(cmd, sizeof(cmd), "cp --sparse=always '%s' '%s'", from, to);
	KUNIT_ASSERT_EQ(test, system(cmd), 0);
}

static bool same_file(const char *a, const char *b)
{
	char cmd[1200];

	snprintf(cmd, sizeof(cmd), "cmp -s '%s' '%s'", a, b);
	return system(cmd) == 0;
}

/* plan and apply as the tool does, with -y; @state gets the end state */
static int upgrade(struct refs_dev *dev, u8 to, u32 stop, bool check,
		   enum refs_upg_state *state, char *err, size_t errlen)
{
	struct refs_upg_opts o = { .to = to, .yes = true, .stop_after = stop,
				   .check = check, .target = "img" };
	struct refs_upg_run r = { .dev = dev, .opts = &o };
	struct refs_upg_class c;
	char *out = calloc(1, 16384);
	int ret;

	ret = refs_upg_plan(dev, &o, false, &c, out, 16384, err, errlen);
	free(out);
	if (state)
		*state = c.state;
	if (ret || check || c.state == REFS_UPG_TARGET)
		return ret;
	ret = refs_upg_apply(&r, &c, err, errlen);
	if (state)
		*state = r.state_after;
	return ret;
}

static int upgrade_path(const char *path, u8 to, u32 stop, bool check,
			enum refs_upg_state *state, char *err, size_t errlen)
{
	struct refs_dev *dev;
	int ret;

	ret = check ? refs_filedev_open(path, &dev) :
		      refs_filedev_open_rw(path, &dev);
	if (ret)
		return -1;
	ret = upgrade(dev, to, stop, check, state, err, errlen);
	refs_dev_put(dev);
	return ret;
}

static enum refs_upg_state classify_path(const char *path, u8 to)
{
	struct refs_upg_class c;
	struct refs_dev *dev;

	if (refs_filedev_open(path, &dev))
		return REFS_UPG_OTHER;
	if (refs_upg_classify(dev, to, &c))
		c.state = REFS_UPG_OTHER;
	refs_dev_put(dev);
	return c.state;
}

/* The strict checker with the test values' findings allowed */
static u32 strict_errors(const char *path, u64 *files)
{
	struct refs_strict_report sr;
	struct refs_dev *dev;
	u32 e;

	if (refs_filedev_open(path, &dev))
		return 1000;
	if (refs_upg_final_check(dev, &sr)) {
		refs_dev_put(dev);
		return 1000;
	}
	e = sr.errors;
	if (files)
		*files = sr.files + sr.dirs + sr.names;
	refs_strict_free(&sr);
	refs_dev_put(dev);
	return e;
}

/* ---- the checkpoint form change (T027, T028) and the twin ---- */

struct ckimg {
	struct refs_dev *dev;
	struct refs_vbr v;
	struct refs_supb sb;
	struct refs_ckpt ck;
	u8 *base;
};

static void ck_open(struct kunit *test, const char *path, struct ckimg *k)
{
	u8 sec[REFS_VBR_SECTOR_SIZE];

	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &k->dev), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_read(k->dev, 0, sec, sizeof(sec)), 0);
	KUNIT_ASSERT_EQ(test, refs_vbr_parse(sec, sizeof(sec), k->dev->size, false,
					     &k->v), 0);
	KUNIT_ASSERT_EQ(test, refs_supb_read(k->dev, &k->v, &k->sb), 0);
	KUNIT_ASSERT_EQ(test, refs_ckpt_read(k->dev, &k->v, &k->sb, &k->ck), 0);
	k->base = calloc(1, k->v.cluster_size);
	KUNIT_ASSERT_EQ(test, refs_read_cluster(k->dev, &k->v, k->ck.lcn, k->base), 0);
}

static void ck_close(struct ckimg *k)
{
	free(k->base);
	refs_dev_put(k->dev);
}

static void conv_in(const struct ckimg *k, struct refs_wckpt_conv *in,
		    u8 to, enum refs_wckpt_form form, u32 flags)
{
	memset(in, 0, sizeof(*in));
	in->base = k->base;
	in->base_lcn = k->ck.lcn;
	in->slots[0] = k->sb.ckpt_lcn[0];
	in->slots[1] = k->sb.ckpt_lcn[1];
	in->target_lcn = k->ck.lcn == k->sb.ckpt_lcn[0] ? k->sb.ckpt_lcn[1] :
			 k->sb.ckpt_lcn[0];
	in->clock = k->ck.clock + 1;
	in->alloc_clock = refs_le64(k->base + REFS_WCKPT_ALLOC_CLOCK_OFF) + 1;
	in->form = form;
	in->to_minor = to;
	in->flags = flags;
}

static void conv_314_fields(struct kunit *test, const char *path)
{
	struct refs_wckpt_conv in;
	struct refs_ckpt ck;
	struct refs_vbr tv;
	struct ckimg k;
	u8 *out, *tw;
	u32 i;

	ck_open(test, path, &k);
	out = calloc(1, k.v.cluster_size);
	tw = calloc(1, k.v.cluster_size);
	conv_in(&k, &in, 14, REFS_WCKPT_FORM_314, 0x2602);
	KUNIT_ASSERT_EQ(test, refs_wckpt_convert(&k.v, &in, out), 0);
	KUNIT_EXPECT_MEMEQ(test, out, "CHKP", 4);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x0C), refs_le32(k.base + 0x0C));
	KUNIT_EXPECT_EQ(test, refs_le64(out + 0x10), in.clock);
	KUNIT_EXPECT_EQ(test, refs_le64(out + 0x20), in.target_lcn);
	KUNIT_EXPECT_EQ(test, refs_le16(out + 0x50), refs_le16(k.base + 0x50));
	KUNIT_EXPECT_EQ(test, refs_le16(out + 0x52), refs_le16(k.base + 0x52));
	KUNIT_EXPECT_EQ(test, refs_le16(out + 0x50), 0);
	KUNIT_EXPECT_EQ(test, refs_le16(out + 0x54), 3);
	KUNIT_EXPECT_EQ(test, refs_le16(out + 0x56), 14);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x58), 0xE8);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x5C), 0x30);
	KUNIT_EXPECT_EQ(test, refs_le64(out + 0x60), in.clock);
	KUNIT_EXPECT_EQ(test, refs_le64(out + 0x68), in.alloc_clock);
	KUNIT_EXPECT_EQ(test, refs_le64(out + 0x70), k.ck.log_lsn);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x78), 0x2602);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x88), 0x388);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x8C), 0x20);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x90), 13);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x94), 0xB0);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x98), 0x38);
	KUNIT_EXPECT_EQ(test, refs_le64(out + 0x9C), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0xA4), 0x3A8);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0xA8), 0x48);
	KUNIT_EXPECT_EQ(test, out[0x3A8], 0x48);
	for (i = 1; i < 0x48; i++)
		KUNIT_EXPECT_EQ(test, out[0x3A8 + i], 0);
	/* the four USN values of the base payload */
	KUNIT_EXPECT_MEMEQ(test, out + 0x388, k.base + k.ck.pl_off, 0x20);
	/* the roots: same LCNs and digests in the 0x30 form at 0x118 + 0x30 i */
	for (i = 0; i < 13; i++) {
		struct refs_pageref r;

		KUNIT_EXPECT_EQ(test, refs_le32(out + 0xB0 + 4 * i), 0x118 + 0x30 * i);
		KUNIT_ASSERT_EQ(test, refs_pageref_parse(out + 0x118 + 0x30 * i, 0x30,
							 0x30, 4, &r), 0);
		KUNIT_EXPECT_EQ(test, r.lcn[0], k.ck.roots[i].lcn[0]);
		KUNIT_EXPECT_EQ(test, r.digest, k.ck.roots[i].digest);
		KUNIT_EXPECT_EQ(test, r.csum_type, k.ck.roots[i].csum_type);
	}
	/* the reader takes it with the target version */
	tv = k.v;
	tv.minor = 14;
	KUNIT_EXPECT_EQ(test, refs_ckpt_parse(out, &tv, in.target_lcn, &ck), 0);
	KUNIT_EXPECT_EQ(test, ck.ref_size, 0x30);
	KUNIT_EXPECT_FALSE(test, ck.unclean);
	/* the twin: clock and allocator clock + 1, its own LCN, nothing else */
	KUNIT_ASSERT_EQ(test, refs_wckpt_twin(&tv, out, in.target_lcn, k.ck.lcn, tw), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(tw + 0x60), in.clock + 1);
	KUNIT_EXPECT_EQ(test, refs_le64(tw + 0x68), in.alloc_clock + 1);
	KUNIT_EXPECT_EQ(test, refs_le64(tw + 0x20), k.ck.lcn);
	KUNIT_EXPECT_MEMEQ(test, tw + 0x50, out + 0x50, 0x10);
	KUNIT_EXPECT_MEMEQ(test, tw + 0x70, out + 0x70, 0xE8 - 0x70);
	KUNIT_EXPECT_MEMEQ(test, tw + 0x118, out + 0x118, 0x3F0 - 0x118);
	KUNIT_EXPECT_EQ(test, refs_ckpt_parse(tw, &tv, k.ck.lcn, &ck), 0);
	KUNIT_EXPECT_EQ(test, refs_wckpt_twin(&tv, out, in.target_lcn,
					      in.target_lcn, tw), -EINVAL);
	free(out);
	free(tw);
	ck_close(&k);
}

static void ckpt_convert(struct kunit *test)
{
	struct refs_wckpt_conv in;
	struct refs_vbr tv;
	struct refs_ckpt ck;
	char p34[256], p37[256];
	struct ckimg k;
	u8 *out;
	u32 off, i;
	int type;

	mkimg(test, p34, sizeof(p34), "3.4", 4096, 512);
	mkimg(test, p37, sizeof(p37), "3.7", 4096, 512);
	conv_314_fields(test, p34);
	conv_314_fields(test, p37);

	/* KEEP from 3.4 to 3.7: the version, clocks and own LCN change */
	ck_open(test, p34, &k);
	out = calloc(1, k.v.cluster_size);
	conv_in(&k, &in, 7, REFS_WCKPT_FORM_KEEP, 0x2);
	KUNIT_ASSERT_EQ(test, refs_wckpt_convert(&k.v, &in, out), 0);
	KUNIT_EXPECT_EQ(test, refs_le16(out + 0x56), 7);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x58), 0xD0);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x5C), 0x68);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x78), 0x2);
	KUNIT_EXPECT_EQ(test, refs_le32(out + 0x88), 0x680);
	KUNIT_EXPECT_MEMEQ(test, out + 0x70, k.base + 0x70, 0x8);
	KUNIT_EXPECT_MEMEQ(test, out + 0x78, k.base + 0x78, 0xD0 - 0x78);
	KUNIT_EXPECT_MEMEQ(test, out + 0x138, k.base + 0x138, k.v.cluster_size - 0x138);
	tv = k.v;
	tv.minor = 7;
	KUNIT_EXPECT_EQ(test, refs_ckpt_parse(out, &tv, in.target_lcn, &ck), 0);

	/* steps and flags not of spec 043 */
	conv_in(&k, &in, 7, REFS_WCKPT_FORM_314, 0x2602);
	KUNIT_EXPECT_EQ(test, refs_wckpt_convert(&k.v, &in, out), -EOPNOTSUPP);
	conv_in(&k, &in, 14, REFS_WCKPT_FORM_314, 0x2682);
	KUNIT_EXPECT_EQ(test, refs_wckpt_convert(&k.v, &in, out), -EOPNOTSUPP);
	conv_in(&k, &in, 14, REFS_WCKPT_FORM_KEEP, 0x2);
	KUNIT_EXPECT_EQ(test, refs_wckpt_convert(&k.v, &in, out), -EOPNOTSUPP);
	/* the same slot, a clock that does not rise */
	conv_in(&k, &in, 14, REFS_WCKPT_FORM_314, 0x2602);
	in.target_lcn = in.base_lcn;
	KUNIT_EXPECT_EQ(test, refs_wckpt_convert(&k.v, &in, out), -EINVAL);
	conv_in(&k, &in, 14, REFS_WCKPT_FORM_314, 0x2602);
	in.clock = k.ck.clock;
	KUNIT_EXPECT_EQ(test, refs_wckpt_convert(&k.v, &in, out), -EINVAL);
	/* roots outside F-WR-022 and the schema pair; the pair half changed */
	conv_in(&k, &in, 14, REFS_WCKPT_FORM_314, 0x2602);
	in.changed = REFS_WCKPT_ROOT(REFS_ROOT_SCHEMA);
	in.extra_roots = REFS_WCKPT_ROOT(REFS_ROOT_SCHEMA) |
			 REFS_WCKPT_ROOT(REFS_ROOT_SCHEMA2);
	in.roots = k.ck.roots;
	KUNIT_EXPECT_EQ(test, refs_wckpt_convert(&k.v, &in, out), -EINVAL);
	in.changed = REFS_WCKPT_ROOT(10);
	KUNIT_EXPECT_EQ(test, refs_wckpt_convert(&k.v, &in, out), -EINVAL);
	in.extra_roots = REFS_WCKPT_ROOT(10);
	KUNIT_EXPECT_EQ(test, refs_wckpt_convert(&k.v, &in, out), -EINVAL);

	/* a 0x68 root reference with a non-zero byte in its padding */
	off = refs_le32(k.base + 0x94 + 4 * 6);
	k.base[off + 0x40] = 0x5A;
	type = refs_wr_self_csum_type(k.v.cluster_size);
	KUNIT_ASSERT_EQ(test, refs_self_csum_seal(k.base, k.v.cluster_size, 0xD0,
						  0x68, k.ck.lcn, type), 0);
	conv_in(&k, &in, 14, REFS_WCKPT_FORM_314, 0x2602);
	KUNIT_EXPECT_EQ(test, refs_wckpt_convert(&k.v, &in, out), -EINVAL);
	/* a base without the clean payload */
	k.base[off + 0x40] = 0;
	refs_put_le32(k.base + 0x8C, 0);
	refs_put_le32(k.base + 0x88, 0);
	KUNIT_ASSERT_EQ(test, refs_self_csum_seal(k.base, k.v.cluster_size, 0xD0,
						  0x68, k.ck.lcn, type), 0);
	KUNIT_EXPECT_EQ(test, refs_wckpt_convert(&k.v, &in, out), -EINVAL);
	free(out);
	ck_close(&k);
	for (i = 0; i < 2; i++)
		unlink(i ? p37 : p34);
}

/* T030: only +0x29 and +0x16 change, on both sector sizes */
static void vbr_minor(struct kunit *test)
{
	static const u32 sectors[] = { 512, 4096 };
	char path[256];
	u32 i, j;

	for (i = 0; i < ARRAY_SIZE(sectors); i++) {
		u8 a[4096], b[4096];
		struct refs_dev *dev;

		mkimg(test, path, sizeof(path), "3.4", 4096, sectors[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_dev_read(dev, 0, a, sectors[i]), 0);
		refs_dev_put(dev);
		memcpy(b, a, sectors[i]);
		KUNIT_ASSERT_EQ(test, refs_wformat_vbr_minor(b, sectors[i], 14), 0);
		KUNIT_EXPECT_EQ(test, b[0x29], 14);
		KUNIT_EXPECT_EQ(test, refs_le16(b + 0x16), refs_vbr_checksum(b, 0x200));
		for (j = 0; j < sectors[i]; j++)
			if (j != 0x29 && j != 0x16 && j != 0x17)
				KUNIT_EXPECT_EQ(test, a[j], b[j]);
		/* not above, a damaged VBR, a target that is no step's */
		KUNIT_EXPECT_EQ(test, refs_wformat_vbr_minor(b, sectors[i], 7), -EINVAL);
		memcpy(b, a, sectors[i]);
		KUNIT_EXPECT_EQ(test, refs_wformat_vbr_minor(b, sectors[i], 5), -EINVAL);
		b[0x40] ^= 1;
		KUNIT_EXPECT_EQ(test, refs_wformat_vbr_minor(b, sectors[i], 7), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wformat_vbr_minor(a, 1024, 7), -EINVAL);
		unlink(path);
	}
}

/*
 * Spec 048 T013: refs_wformat_vbr_upgrade() sets +0x29 and, from a 3.1 or
 * 3.2 VBR, the container size +0x40 (0 to 0x4000000, F-WR-086) in the same
 * sector; nothing else but the checksum changes, on both sector sizes
 */
static void vbr_upgrade_old(struct kunit *test)
{
	static const u32 sectors[] = { 512, 4096 };
	char path[256];
	u32 i, j;

	for (i = 0; i < ARRAY_SIZE(sectors); i++) {
		u8 a[4096], b[4096];
		struct refs_dev *dev;

		mkimg(test, path, sizeof(path), "3.1", 4096, sectors[i]);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_dev_read(dev, 0, a, sectors[i]), 0);
		refs_dev_put(dev);
		KUNIT_ASSERT_EQ(test, a[0x29], 1);
		KUNIT_ASSERT_EQ(test, refs_le64(a + 0x40), 0);
		memcpy(b, a, sectors[i]);
		KUNIT_ASSERT_EQ(test, refs_wformat_vbr_upgrade(b, sectors[i], 4,
							       0x4000000), 0);
		KUNIT_EXPECT_EQ(test, b[0x29], 4);
		KUNIT_EXPECT_EQ(test, refs_le64(b + 0x40), 0x4000000);
		KUNIT_EXPECT_EQ(test, refs_le16(b + 0x16), refs_vbr_checksum(b, 0x200));
		for (j = 0; j < sectors[i]; j++)
			if (j != 0x29 && j != 0x16 && j != 0x17 &&
			    (j < 0x40 || j >= 0x48))
				KUNIT_EXPECT_EQ(test, a[j], b[j]);
		/* a set container size is never overwritten */
		KUNIT_EXPECT_EQ(test, refs_wformat_vbr_upgrade(b, sectors[i], 7,
							       0x4000000), -EINVAL);
		/* without it only the version: the 043 helper's result */
		memcpy(b, a, sectors[i]);
		KUNIT_ASSERT_EQ(test, refs_wformat_vbr_upgrade(b, sectors[i], 14, 0), 0);
		KUNIT_EXPECT_EQ(test, refs_le64(b + 0x40), 0);
		memcpy(b, a, sectors[i]);
		KUNIT_EXPECT_EQ(test, refs_wformat_vbr_upgrade(b, sectors[i], 3, 0),
				-EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wformat_vbr_upgrade(b, sectors[i], 5, 0),
				-EINVAL);
		unlink(path);
	}
}

/*
 * Spec 048 FR-015: the writer never takes the result of a step from 3.1 to
 * 3.3 (every row runs in the shipped build since U-8 to U-10): VBR
 * flags 0x0A on 3.4 and later (a 3.1 or 3.2 origin), and the 3.3 results'
 * old allocator layout. Each refusal names its reason; the messages are
 * printed for the implementation notes.
 */
static void old_results_writer_gate(struct kunit *test)
{
	static const char *const vers[] = { "3.1", "3.2", "3.3" };
	static const u8 tos[] = { 4, 7, 14 };
	char path[256], err[1024], msg[REFS_WGATE_MSG_LEN];
	char want[REFS_WGATE_MSG_LEN];
	enum refs_upg_state st;
	u32 i, j;

	refs_upg_testvals_enable();
	for (i = 0; i < ARRAY_SIZE(vers); i++) {
		for (j = 0; j < ARRAY_SIZE(tos); j++) {
			struct refs_open_opts oo = {};
			struct refs_volume *vol;
			struct refs_dev *dev;
			int ret;

			mkimg(test, path, sizeof(path), vers[i], 4096, 512);
			KUNIT_ASSERT_EQ(test, upgrade_path(path, tos[j], 0, false,
							   &st, err, sizeof(err)), 0);
			KUNIT_EXPECT_EQ(test, st, REFS_UPG_TARGET);
			KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
			KUNIT_ASSERT_EQ(test, refs_volume_open(dev, &oo, &vol), 0);
			msg[0] = 0;
			ret = refs_wgate_mount(vol, REFS_WGATE_RW, msg, sizeof(msg));
			printf("        # %s to 3.%u: writer gate %d: %s\n", vers[i],
			       tos[j], ret, msg);
			KUNIT_EXPECT_EQ(test, ret, -EROFS);
			/*
			 * the reason the kernel and refs-fuse print after
			 * "read-write refused: " (write-gate-itest.sh cstate):
			 * 3.3's states are known (F-WR-130), the origin is not
			 * writable yet
			 */
			if (i < 2)
				snprintf(want, sizeof(want),
					 "not supported yet: writing a 3.1 or 3.2 volume upgraded to 3.%u (boot sector flags 0xa)",
					 tos[j]);
			else
				snprintf(want, sizeof(want),
					 "not supported yet: writing a volume upgraded from 3.3 (container state 0x201)");
			KUNIT_EXPECT_EQ(test, strcmp(msg, want), 0);
			refs_volume_close(vol);
			refs_dev_put(dev);
			unlink(path);
		}
	}
	refs_upg_testvals_disable();
}

/* ---- the steps (T031 to T035) ---- */

struct step_case {
	const char *from;
	u8 to;
	u32 sector;
	u32 cs;
};

static const struct step_case steps[] = {
	{ "3.4", 7, 512, 4096 }, { "3.4", 14, 512, 4096 }, { "3.7", 14, 512, 4096 },
	{ "3.4", 14, 4096, 4096 }, { "3.4", 7, 4096, 4096 },
	/* 64 KiB: every rule of 4 KiB holds (F-WR-126, G-7) */
	{ "3.4", 7, 512, 65536 }, { "3.4", 14, 512, 65536 },
	{ "3.7", 14, 512, 65536 },
};

static void run_steps(struct kunit *test)
{
	char src[256], a[256], b[256], err[4096];
	enum refs_upg_state st;
	u32 i, line;

	refs_upg_testvals_enable();
	for (i = 0; i < ARRAY_SIZE(steps); i++) {
		u64 before = 0, after = 0;

		mkimg(test, src, sizeof(src), steps[i].from, steps[i].cs,
		      steps[i].sector);
		KUNIT_EXPECT_EQ(test, strict_errors(src, &before), 0);
		/* check mode: the verdict, and not a byte written (Story 4) */
		copy_file(test, src, a, sizeof(a));
		KUNIT_EXPECT_EQ(test, upgrade_path(a, steps[i].to, 0, true, &st,
						   err, sizeof(err)), 0);
		KUNIT_EXPECT_EQ(test, st, REFS_UPG_SOURCE);
		KUNIT_EXPECT_TRUE(test, same_file(a, src));
		/* the run */
		KUNIT_ASSERT_EQ(test, upgrade_path(a, steps[i].to, 0, false, &st,
						   err, sizeof(err)), 0);
		KUNIT_EXPECT_EQ(test, st, REFS_UPG_TARGET);
		KUNIT_EXPECT_EQ(test, classify_path(a, steps[i].to), REFS_UPG_TARGET);
		KUNIT_EXPECT_EQ(test, strict_errors(a, &after), 0);
		KUNIT_EXPECT_EQ(test, before, after);
		/* a second run: already there, nothing written */
		copy_file(test, a, b, sizeof(b));
		KUNIT_EXPECT_EQ(test, upgrade_path(b, steps[i].to, 0, false, &st,
						   err, sizeof(err)), 0);
		KUNIT_EXPECT_EQ(test, st, REFS_UPG_TARGET);
		KUNIT_EXPECT_TRUE(test, same_file(a, b));
		unlink(b);
		/* every line, then the second run (T032, T033) */
		for (line = 1; line <= 5; line++) {
			static const enum refs_upg_state want[] = {
				REFS_UPG_OTHER, REFS_UPG_SOURCE, REFS_UPG_OTHER,
				REFS_UPG_HALF_VBR, REFS_UPG_HALF_CK, REFS_UPG_TARGET,
			};

			if (line == 2)
				continue;
			copy_file(test, src, b, sizeof(b));
			KUNIT_ASSERT_EQ(test, upgrade_path(b, steps[i].to, line, false,
							   &st, err, sizeof(err)), 0);
			KUNIT_EXPECT_EQ(test, classify_path(b, steps[i].to), want[line]);
			KUNIT_EXPECT_EQ(test, strict_errors(b, NULL), 0);
			KUNIT_EXPECT_EQ(test, upgrade_path(b, steps[i].to, 0, false,
							   &st, err, sizeof(err)), 0);
			KUNIT_EXPECT_EQ(test, st, REFS_UPG_TARGET);
			KUNIT_EXPECT_TRUE(test, same_file(a, b));
			unlink(b);
		}
		unlink(a);
		unlink(src);
	}
	refs_upg_testvals_disable();
}

/* T034: a failed write or flush at every event stops with exit 3 */
static void run_failures(struct kunit *test)
{
	char src[256], ref[256], a[256], err[4096];
	enum refs_upg_state st;
	u32 i, k, nev;

	refs_upg_testvals_enable();
	for (i = 0; i < 3; i++) {
		struct refs_dev *base;
		struct refs_wdev *w;

		mkimg(test, src, sizeof(src), steps[i].from, 4096, 512);
		copy_file(test, src, ref, sizeof(ref));
		KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(ref, &base), 0);
		KUNIT_ASSERT_EQ(test, refs_wdev_create(base, &w), 0);
		KUNIT_ASSERT_EQ(test, upgrade(&w->dev, steps[i].to, 0, false, &st,
					      err, sizeof(err)), 0);
		nev = refs_wdev_nevents(w);
		KUNIT_EXPECT_GT(test, nev, 6);
		refs_wdev_free(w);
		refs_dev_put(base);
		for (k = 0; k < nev; k++) {
			copy_file(test, src, a, sizeof(a));
			KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(a, &base), 0);
			KUNIT_ASSERT_EQ(test, refs_wdev_create(base, &w), 0);
			refs_wdev_fail_at(w, k);
			KUNIT_EXPECT_EQ(test, upgrade(&w->dev, steps[i].to, 0, false,
						      &st, err, sizeof(err)),
					REFS_UPG_EXIT_IO);
			KUNIT_EXPECT_NOT_NULL(test, strstr(err, "the volume is "));
			KUNIT_EXPECT_NE(test, st, REFS_UPG_OTHER);
			refs_wdev_free(w);
			refs_dev_put(base);
			/* a second run finishes it, to the same bytes */
			KUNIT_EXPECT_EQ(test, upgrade_path(a, steps[i].to, 0, false,
							   &st, err, sizeof(err)), 0);
			KUNIT_EXPECT_EQ(test, st, REFS_UPG_TARGET);
			KUNIT_EXPECT_TRUE(test, same_file(a, ref));
			unlink(a);
		}
		unlink(ref);
		unlink(src);
	}
	refs_upg_testvals_disable();
}

/* Reseal checkpoint copy @lcn after @fn changed it */
static void ck_patch(struct kunit *test, const char *path,
		     void (*fn)(u8 *ck, u64 arg), u64 arg, bool both)
{
	struct refs_dev *dev;
	struct refs_vbr v;
	struct refs_supb sb;
	u8 sec[512], *buf;
	int type;
	u32 i;

	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(path, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, 0, sec, sizeof(sec)), 0);
	KUNIT_ASSERT_EQ(test, refs_vbr_parse(sec, sizeof(sec), dev->size, false, &v), 0);
	KUNIT_ASSERT_EQ(test, refs_supb_read(dev, &v, &sb), 0);
	buf = calloc(1, v.cluster_size);
	for (i = 0; i < 2; i++) {
		struct refs_ckpt ck;

		KUNIT_ASSERT_EQ(test, refs_read_cluster(dev, &v, sb.ckpt_lcn[i], buf), 0);
		if (refs_ckpt_parse(buf, &v, sb.ckpt_lcn[i], &ck))
			continue;
		fn(buf, arg);
		type = refs_wr_self_csum_type(v.cluster_size);
		KUNIT_ASSERT_EQ(test, refs_self_csum_seal(buf, v.cluster_size,
							  refs_le32(buf + 0x58),
							  ck.ref_size, sb.ckpt_lcn[i],
							  type), 0);
		KUNIT_ASSERT_EQ(test, refs_dev_write_clusters(dev, &v, sb.ckpt_lcn[i],
							      buf, 1), 0);
		if (!both)
			break;
	}
	free(buf);
	refs_dev_put(dev);
}

static void no_payload(u8 *ck, u64 arg)
{
	memset(ck + refs_le32(ck + 0x88), 0, refs_le32(ck + 0x8C));
	refs_put_le32(ck + 0x88, 0);
	refs_put_le32(ck + 0x8C, 0);
}

static void log_pos(u8 *ck, u64 arg)
{
	refs_put_le64(ck + 0x70, arg);
}

/* T010, T011, T014, T016, T019: the refusals that need a volume */
static void refusals(struct kunit *test)
{
	char src[256], a[256], err[4096];
	struct refs_open_opts oo = {};
	struct refs_volume *vol;
	struct refs_log_info li;
	struct refs_upg_class c;
	struct refs_upg_census cen;
	struct refs_upg_opts o = { .to = 14, .target = "img" };
	struct refs_object obj;
	struct refs_dev *dev;
	enum refs_upg_state st;
	u64 lcn;
	char *out = calloc(1, 16384);

	mkimg(test, src, sizeof(src), "3.4", 4096, 512);
	/* a shipped build takes every step since F-WR-126 (T019) */
	refs_upg_testvals_disable();
	KUNIT_EXPECT_EQ(test, upgrade_path(src, 14, 0, true, &st, err, sizeof(err)),
			0);
	KUNIT_EXPECT_EQ(test, st, REFS_UPG_SOURCE);
	KUNIT_EXPECT_EQ(test, upgrade_path(src, 7, 0, true, &st, err, sizeof(err)),
			0);
	refs_upg_testvals_enable();
	/* the census of a fresh volume: nothing (T012) */
	KUNIT_ASSERT_EQ(test, refs_filedev_open(src, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, &oo, &vol), 0);
	KUNIT_EXPECT_EQ(test, refs_upg_census_run(vol, &cen), 0);
	KUNIT_EXPECT_GT(test, cen.files, 0);
	KUNIT_EXPECT_EQ(test, cen.reparse + cen.ea + cen.efs + cen.snapshot +
			cen.schema, 0);
	KUNIT_EXPECT_EQ(test, refs_log_find(vol, &li), 0);
	KUNIT_EXPECT_GT(test, refs_upg_space_need(refs_upg_step_find(4, 14), vol), 9);
	refs_volume_close(vol);
	/* a read-only device: the writer's message (T016; spec 056 FR-002) */
	KUNIT_EXPECT_EQ(test, refs_upg_plan(dev, &o, true, &c, out, 16384, err,
					    sizeof(err)), REFS_UPG_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "read-only device"));
	refs_dev_put(dev);
	/* not shut down cleanly (T010): no payload; the log position moved */
	copy_file(test, src, a, sizeof(a));
	ck_patch(test, a, no_payload, 0, true);
	KUNIT_EXPECT_EQ(test, upgrade_path(a, 14, 0, true, &st, err, sizeof(err)),
			REFS_UPG_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "not shut down cleanly"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "linux-refs 2.2"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "Server 2019"));
	unlink(a);
	copy_file(test, src, a, sizeof(a));
	ck_patch(test, a, log_pos, li.ctl_lsn[0] - 1, true);
	KUNIT_EXPECT_EQ(test, upgrade_path(a, 14, 0, true, &st, err, sizeof(err)),
			REFS_UPG_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "not shut down cleanly"));
	unlink(a);
	/* a checksum error in the root directory's page (T011) */
	copy_file(test, src, a, sizeof(a));
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(a, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, &oo, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, 0x600, &obj), 0);
	KUNIT_ASSERT_EQ(test, refs_vlcn_to_lcn(&vol->cmap, obj.root.lcn[0], &lcn), 0);
	{
		u8 byte;
		u64 at = lcn * vol->vbr.cluster_size + 0x100;

		KUNIT_ASSERT_EQ(test, refs_dev_read(dev, at, &byte, 1), 0);
		byte ^= 0xFF;
		KUNIT_ASSERT_EQ(test, refs_dev_write(dev, at, &byte, 1), 0);
	}
	refs_volume_close(vol);
	refs_dev_put(dev);
	KUNIT_EXPECT_EQ(test, upgrade_path(a, 14, 0, true, &st, err, sizeof(err)),
			REFS_UPG_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "checksum or consistency errors"));
	unlink(a);
	/* VBR flags the source does not have, re-checksummed (T008 on images) */
	copy_file(test, src, a, sizeof(a));
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(a, &dev), 0);
	{
		u8 sec[512];

		KUNIT_ASSERT_EQ(test, refs_dev_read(dev, 0, sec, 512), 0);
		refs_put_le32(sec + 0x2C, 0x86);
		refs_put_le16(sec + 0x16, refs_vbr_checksum(sec, 0x200));
		KUNIT_ASSERT_EQ(test, refs_dev_write(dev, 0, sec, 512), 0);
		KUNIT_EXPECT_EQ(test, refs_upg_classify(dev, 14, &c), 0);
		KUNIT_EXPECT_EQ(test, c.why, REFS_UPG_WHY_MARKED);
		refs_put_le32(sec + 0x2C, 0x0A);
		refs_put_le16(sec + 0x16, refs_vbr_checksum(sec, 0x200));
		KUNIT_ASSERT_EQ(test, refs_dev_write(dev, 0, sec, 512), 0);
		KUNIT_EXPECT_EQ(test, refs_upg_classify(dev, 14, &c), 0);
		KUNIT_EXPECT_EQ(test, c.why, REFS_UPG_WHY_FROM31);
		sec[0x29] = 5;
		refs_put_le32(sec + 0x2C, 0x26);
		refs_put_le16(sec + 0x16, refs_vbr_checksum(sec, 0x200));
		KUNIT_ASSERT_EQ(test, refs_dev_write(dev, 0, sec, 512), 0);
		KUNIT_EXPECT_EQ(test, refs_upg_classify(dev, 14, &c), 0);
		KUNIT_EXPECT_EQ(test, c.state, REFS_UPG_OTHER);
	}
	refs_dev_put(dev);
	unlink(a);
	unlink(src);
	/* 64 KiB clusters: taken on 512-byte sectors, not on 4096 (G-7, T014) */
	mkimg(test, src, sizeof(src), "3.4", 65536, 512);
	KUNIT_EXPECT_EQ(test, upgrade_path(src, 14, 0, true, &st, err, sizeof(err)),
			0);
	unlink(src);
	mkimg(test, src, sizeof(src), "3.4", 65536, 4096);
	KUNIT_EXPECT_EQ(test, upgrade_path(src, 14, 0, true, &st, err, sizeof(err)),
			REFS_UPG_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "G-7"));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "4096-byte sectors"));
	unlink(src);
	/* a native 3.14 volume: no step to its own version (FR-006) */
	mkimg(test, src, sizeof(src), "3.14", 4096, 512);
	KUNIT_EXPECT_EQ(test, upgrade_path(src, 14, 0, true, &st, err, sizeof(err)),
			REFS_UPG_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "no step from 3.14 to 3.14"));
	KUNIT_EXPECT_EQ(test, upgrade_path(src, 7, 0, true, &st, err, sizeof(err)),
			REFS_UPG_EXIT_REFUSED);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "no step from 3.14 to 3.7"));
	unlink(src);
	refs_upg_testvals_disable();
	free(out);
}

/* T035: a damaged result fails the final check */
static void final_check(struct kunit *test)
{
	char src[256], err[4096];
	struct refs_upg_opts o = { .to = 14, .yes = true, .no_check = true,
				   .target = "img" };
	struct refs_open_opts oo = {};
	struct refs_strict_report sr;
	struct refs_upg_class c;
	struct refs_volume *vol;
	struct refs_object obj;
	struct refs_dev *dev;
	struct refs_upg_run r = {};
	char *out = calloc(1, 16384);
	u64 lcn;
	u8 byte;

	refs_upg_testvals_enable();
	mkimg(test, src, sizeof(src), "3.7", 4096, 512);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(src, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_upg_plan(dev, &o, false, &c, out, 16384, err,
					    sizeof(err)), 0);
	r.dev = dev;
	r.opts = &o;
	KUNIT_ASSERT_EQ(test, refs_upg_apply(&r, &c, err, sizeof(err)), 0);
	KUNIT_ASSERT_EQ(test, refs_upg_final_check(dev, &sr), 0);
	KUNIT_EXPECT_EQ(test, sr.errors, 0);
	refs_strict_free(&sr);
	/* the hook: a byte of the root directory's page after line 5 */
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, &oo, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, 0x600, &obj), 0);
	KUNIT_ASSERT_EQ(test, refs_vlcn_to_lcn(&vol->cmap, obj.root.lcn[0], &lcn), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_read(dev, lcn * 4096 + 0x100, &byte, 1), 0);
	byte ^= 0xFF;
	KUNIT_ASSERT_EQ(test, refs_dev_write(dev, lcn * 4096 + 0x100, &byte, 1), 0);
	refs_volume_close(vol);
	KUNIT_ASSERT_EQ(test, refs_upg_final_check(dev, &sr), 0);
	KUNIT_EXPECT_GT(test, sr.errors, 0);
	refs_strict_free(&sr);
	refs_dev_put(dev);
	unlink(src);
	refs_upg_testvals_disable();
	free(out);
}

/* T006, T007: the in-use checks both tools make */
static void in_use(struct kunit *test)
{
	char dir[200], p[1024], img[256];
	struct refs_inuse_env env;
	struct refs_dev *d1, *d2;
	struct stat st;
	char why[256];
	FILE *f;

	mkimg(test, img, sizeof(img), "3.4", 4096, 512);
	snprintf(dir, sizeof(dir), "%s/upgenv-XXXXXX",
		 getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	KUNIT_ASSERT_NOT_NULL(test, mkdtemp(dir));
	snprintf(p, sizeof(p), "mkdir -p %s/block/loop7/loop %s/devblock", dir, dir);
	KUNIT_ASSERT_EQ(test, system(p), 0);
	snprintf(p, sizeof(p), "%s/block/loop7/loop/backing_file", dir);
	f = fopen(p, "w");
	KUNIT_ASSERT_NOT_NULL(test, f);
	fprintf(f, "%s\n", img);
	fclose(f);
	snprintf(p, sizeof(p), "%s/block/loop7/dev", dir);
	f = fopen(p, "w");
	fprintf(f, "7:7\n");
	fclose(f);
	snprintf(p, sizeof(p), "%s/mountinfo", dir);
	f = fopen(p, "w");
	fprintf(f, "36 25 7:7 / /mnt/x rw - refs /dev/loop7 rw\n");
	fclose(f);
	env.mountinfo = p;
	env.sys_block = NULL;
	env.sys_dev_block = NULL;
	{
		char sb[300], sdb[300];

		snprintf(sb, sizeof(sb), "%s/block", dir);
		snprintf(sdb, sizeof(sdb), "%s/devblock", dir);
		env.sys_block = sb;
		env.sys_dev_block = sdb;
		KUNIT_ASSERT_EQ(test, stat(img, &st), 0);
		KUNIT_EXPECT_EQ(test, refs_inuse_check(&env, &st, why, sizeof(why)), 1);
		KUNIT_EXPECT_NOT_NULL(test, strstr(why, "loop7"));
		/* not mounted: free */
		f = fopen(p, "w");
		fprintf(f, "36 25 8:1 / / rw - ext4 /dev/sda1 rw\n");
		fclose(f);
		KUNIT_EXPECT_EQ(test, refs_inuse_check(&env, &st, why, sizeof(why)), 0);
		/* an unreadable mount table refuses */
		env.mountinfo = "/nonexistent/mountinfo";
		KUNIT_EXPECT_EQ(test, refs_inuse_check(&env, &st, why, sizeof(why)),
				-EIO);
	}
	/* an image another writer holds is refused (T007) */
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(img, &d1), 0);
	KUNIT_EXPECT_EQ(test, refs_filedev_open_rw(img, &d2), -EBUSY);
	refs_dev_put(d1);
	snprintf(p, sizeof(p), "rm -rf '%s'", dir);
	KUNIT_EXPECT_EQ(test, system(p), 0);
	unlink(img);
}

static void has(struct kunit *test, const char *out, const char *want)
{
	KUNIT_EXPECT_NOT_NULL(test, strstr(out, want));
}

/* T020: the change list, generated from the row and the volume */
static void change_list(struct kunit *test)
{
	struct refs_upg_opts o = { .check = true, .target = "img" };
	char src[256], err[4096];
	struct refs_upg_class c;
	struct refs_dev *dev;
	char *out = calloc(1, 16384);

	refs_upg_testvals_enable();
	mkimg(test, src, sizeof(src), "3.4", 4096, 512);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(src, &dev), 0);
	o.to = 14;
	KUNIT_ASSERT_EQ(test, refs_upg_plan(dev, &o, false, &c, out, 16384, err,
					    sizeof(err)), 0);
	has(test, out,
	    "Upgrade 3.4 to 3.14 (U2, as Server 2025 does it):");
	has(test, out,
	    "version +0x29 4 -> 14");
	has(test, out,
	    "flags +0x2C stay 0x06");
	has(test, out,
	    "backup VBR in the last sector: unchanged (3.4, flags 0x06)");
	has(test, out,
	    "self offset 0xD0 -> 0xE8, reference size 0x68 -> 0x30");
	has(test, out,
	    "payload 0x680 -> 0x388");
	has(test, out,
	    "flags 0x2 -> 0x2602");
	has(test, out,
	    "9 rows added: 0x1B0 0x1C0 0x1D0 0x1E0 0x1F0 0x200 0xE120 0xE130 0xE140");
	has(test, out,
	    "records: none converted");
	has(test, out,
	    "(Server 2019 for 3.4) cannot mount the volume afterwards");
	has(test, out,
	    "row 0x520: version +0x80 03 04 03 04 -> 03 0e 03 0e; +0xB0 0 -> 2");
	has(test, out,
	    "object table roots (both copies): +0x78 0 -> 1");
	has(test, out,
	    "log: a new log in the same area, as Server 2025 starts one");
	has(test, out,
	    "generation the old one's + 1");
	has(test, out,
	    "flags word 0x7 -> 0xF in both copies, the 3.14 words");
	has(test, out,
	    "table 0x21: one row per container");
	has(test, out,
	    "change journal, if on: a new journal ID");
	o.to = 7;
	KUNIT_ASSERT_EQ(test, refs_upg_plan(dev, &o, false, &c, out, 16384, err,
					    sizeof(err)), 0);
	has(test, out,
	    "(U1, as Server 2022 does it)");
	has(test, out,
	    "backup VBR in the last sector: the same bytes as sector 0");
	has(test, out,
	    "objects: none added");
	has(test, out,
	    "3 rows added: 0x1B0 0x1C0 0x1D0");
	has(test, out,
	    "layout, payload and flags 0x2 kept");
	has(test, out,
	    "log: kept as it is");
	has(test, out,
	    "change journal, if on: kept");
	has(test, out,
	    "row 0x520: version +0x80 03 04 03 04 -> 03 07 03 07\n");
	refs_dev_put(dev);
	unlink(src);
	refs_upg_testvals_disable();
	free(out);
}

struct srows {
	u32 n;
	u32 id[64];
	u8 val[64][0x100];
	u32 len[64];
};

static int srow(void *ctx, const struct refs_row *row)
{
	struct srows *r = ctx;

	if (r->n >= 64 || row->key_len != 4 || row->val_len > 0x100)
		return -EINVAL;
	r->id[r->n] = refs_le32(row->key);
	memcpy(r->val[r->n], row->val, row->val_len);
	r->len[r->n++] = row->val_len;
	return 0;
}

static void schema_of(struct kunit *test, const char *path, unsigned int idx,
		      struct srows *r)
{
	struct refs_open_opts oo = {};
	struct refs_volume *vol;
	struct refs_dev *dev;
	struct refs_tree t = {};

	memset(r, 0, sizeof(*r));
	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, &oo, &vol), 0);
	t.pc = &vol->pc;
	t.cmap = refs_global_roots[idx].real ? NULL : &vol->cmap;
	t.root = &vol->ck.roots[idx];
	t.table_id = refs_global_roots[idx].table_id;
	KUNIT_EXPECT_GE(test, refs_tree_iter(&t, srow, r, NULL), 0);
	refs_volume_close(vol);
	refs_dev_put(dev);
}

/*
 * T022: both schema copies hold the target's rows (36 on 3.14, 30 on 3.7;
 * F-WR-126), the old ones as they were
 */
static void schema_rows(struct kunit *test)
{
	static const struct { const char *from; u8 to; u32 before, after; } cases[] = {
		{ "3.4", 14, 27, 36 }, { "3.7", 14, 30, 36 }, { "3.4", 7, 27, 30 },
	};
	struct srows *a = calloc(1, sizeof(*a)), *b = calloc(1, sizeof(*b));
	struct srows *c = calloc(1, sizeof(*c));
	char src[256], up[256], err[4096];
	enum refs_upg_state st;
	u32 i, k, j;

	refs_upg_testvals_enable();
	for (i = 0; i < ARRAY_SIZE(cases); i++) {
		mkimg(test, src, sizeof(src), cases[i].from, 4096, 512);
		copy_file(test, src, up, sizeof(up));
		KUNIT_ASSERT_EQ(test, upgrade_path(up, cases[i].to, 0, false, &st,
						   err, sizeof(err)), 0);
		schema_of(test, src, REFS_ROOT_SCHEMA, a);
		KUNIT_EXPECT_EQ(test, a->n, cases[i].before);
		schema_of(test, up, REFS_ROOT_SCHEMA, b);
		schema_of(test, up, REFS_ROOT_SCHEMA2, c);
		KUNIT_EXPECT_EQ(test, b->n, cases[i].after);
		KUNIT_EXPECT_EQ(test, c->n, cases[i].after);
		/* both copies alike, in key order */
		for (k = 0; k < b->n && k < c->n; k++) {
			KUNIT_EXPECT_EQ(test, b->id[k], c->id[k]);
			KUNIT_EXPECT_EQ(test, b->len[k], c->len[k]);
			KUNIT_EXPECT_MEMEQ(test, b->val[k], c->val[k], b->len[k]);
			if (k)
				KUNIT_EXPECT_LT(test, b->id[k - 1], b->id[k]);
		}
		/* every old row byte for byte */
		for (k = 0; k < a->n; k++) {
			for (j = 0; j < b->n && b->id[j] != a->id[k]; j++)
				;
			KUNIT_ASSERT_TRUE(test, j < b->n);
			KUNIT_EXPECT_EQ(test, a->len[k], b->len[j]);
			KUNIT_EXPECT_MEMEQ(test, a->val[k], b->val[j], a->len[k]);
		}
		unlink(up);
		unlink(src);
	}
	refs_upg_testvals_disable();
	free(a);
	free(b);
	free(c);
}

/* ---- what each step writes (T024, T036; F-WR-126) ---- */

#define CROW_MAX	1024

struct crow {
	u32 n;
	u64 id[CROW_MAX];
	u32 flags[CROW_MAX];
	u64 c20[CROW_MAX];
};

static int crow_cb(void *ctx, const struct refs_row *row)
{
	struct crow *c = ctx;

	if (c->n >= CROW_MAX || row->val_len < 0x30)
		return -EINVAL;
	c->id[c->n] = refs_le64(row->key);
	c->flags[c->n] = refs_le32(row->val + 0x14);
	c->c20[c->n++] = refs_le64(row->val + 0x20);
	return 0;
}

static void cont_rows(struct kunit *test, struct refs_volume *vol,
		      unsigned int idx, struct crow *c, u64 area[4])
{
	struct refs_tree t = { .pc = &vol->pc, .root = &vol->ck.roots[idx],
			       .table_id = refs_global_roots[idx].table_id,
			       .cmp = refs_cmp_u64_pair };
	struct refs_page *pg;

	memset(c, 0, sizeof(*c));
	KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, crow_cb, c, NULL), 0);
	KUNIT_ASSERT_EQ(test, refs_page_read(&vol->pc, NULL, t.root, t.table_id,
					     REFS_PAGE_ROOT, &pg), 0);
	/* the data block at index root +0x28 (F-CONT-019, F-FEAT-051) */
	area[0] = refs_le64(pg->data + 0x78 + 0x28);
	area[1] = refs_le64(pg->data + 0x78 + 0x58);
	area[2] = refs_le64(pg->data + 0x78 + 0x78);
	area[3] = refs_le64(pg->data + 0x78 + 0x80);
	refs_page_put(pg);
}

struct vinfo {
	u8 ver[4];
	u64 b0;
	bool found;
};

static int vinfo_cb(void *ctx, const struct refs_row *row)
{
	struct vinfo *v = ctx;

	if (row->key_len == 8 && refs_le64(row->key) == 0x520 &&
	    row->val_len == 448) {
		memcpy(v->ver, row->val + 0x80, 4);
		v->b0 = refs_le64(row->val + 0xB0);
		v->found = true;
	}
	return 0;
}

struct lblk {
	u32 poff;
	u32 form;
	u64 seq;
	u64 start;
	u64 end;
	u8 guid[16];
	u32 gen;
	u32 hgen;
	u32 flags;
	u32 w44;
	u64 range0;
	u64 range1;
};

static void log_blocks(struct kunit *test, struct refs_volume *vol,
		       struct lblk k[2])
{
	struct refs_log_info li;
	u8 *b = calloc(1, vol->vbr.cluster_size);
	int i;

	KUNIT_ASSERT_EQ(test, refs_log_find(vol, &li), 0);
	for (i = 0; i < 2; i++) {
		const u8 *a;

		KUNIT_ASSERT_EQ(test, refs_read_cluster(vol->dev, &vol->vbr,
							li.control[i], b), 0);
		KUNIT_EXPECT_TRUE(test, refs_mlog_csum_ok(b));
		k[i].poff = refs_le32(b + 0x78 + 0x28);
		k[i].form = refs_le32(b + 0x78 + 0x34);
		a = b + 0x78 + k[i].poff;
		k[i].seq = refs_le64(a);
		k[i].range0 = refs_le64(a + 0x08);
		k[i].range1 = refs_le64(a + 0x10);
		k[i].start = refs_le64(a + 0x18);
		k[i].end = refs_le64(a + 0x20);
		memcpy(k[i].guid, a + 0x28, 16);
		k[i].gen = refs_le32(a + 0x38);
		k[i].flags = refs_le32(a + 0x3C);
		k[i].w44 = refs_le32(a + 0x44);
		k[i].hgen = refs_le32(b + 0x20);
	}
	free(b);
}

/* The values the source had that a step's result is compared with */
struct before {
	u64 log_pos;
	u8 usn[32];
	struct lblk lb[2];
};

static void step_check(struct kunit *test, const struct refs_upg_step *s,
		       const char *path, const struct before *bf)
{
	struct refs_open_opts oo = {};
	struct crow *c7 = calloc(1, sizeof(*c7)), *c8 = calloc(1, sizeof(*c8));
	struct refs_alloc *al = calloc(1, sizeof(*al));
	struct refs_volume *vol;
	struct refs_wobjroot w;
	struct refs_dev *dev;
	struct lblk lb[2];
	u64 a7[4], a8[4];
	u32 i, k;

	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, &oo, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_alloc_open(vol, NULL, al), 0);
	/* the allocator's own invariants, +0x16 within the set bits included */
	KUNIT_EXPECT_EQ(test, refs_alloc_check(al, NULL), 0);
	cont_rows(test, vol, REFS_ROOT_CONTAINER, c7, a7);
	cont_rows(test, vol, REFS_ROOT_CONTAINER2, c8, a8);
	KUNIT_ASSERT_EQ(test, c7->n, al->ncont);
	KUNIT_ASSERT_EQ(test, c8->n, al->ncont);
	/* the flags word 0xF in both copies; Server 2025's words (G-2) */
	KUNIT_EXPECT_EQ(test, a7[0], 0xFULL);
	KUNIT_EXPECT_EQ(test, a8[0], 0xFULL);
	if (s->cont_words314) {
		KUNIT_EXPECT_EQ(test, a7[1], 1ULL);
		KUNIT_EXPECT_EQ(test, a7[2], 0x1400069780ULL);
		KUNIT_EXPECT_EQ(test, a7[3], 0x258ULL);
		KUNIT_EXPECT_EQ(test, a8[2], 0x1400069780ULL);
	}
	for (k = 0; s->cont_migrate && k < al->ncont; k++) {
		const struct refs_acont *ct = &al->cont[k];
		u64 alloc = refs_alloc_cont_alloc(al, ct->start, ct->len);
		u32 want = !alloc ? 0x2000 : alloc == ct->len ? 0x4000 : 0;
		u32 row = refs_atable_lookup(&al->t[REFS_AT_MEDIUM], ct->start);

		/* table 0x21: one row per container, +0x15 2 (G-3) */
		KUNIT_EXPECT_EQ(test, al->t[REFS_AT_MEDIUM].rows[row].start,
				ct->start);
		KUNIT_EXPECT_EQ(test, al->t[REFS_AT_MEDIUM].rows[row].len, ct->len);
		/* root 7: the status bits from table 0x21 on every container */
		KUNIT_EXPECT_EQ(test, c7->id[k], ct->id);
		KUNIT_EXPECT_EQ(test, c7->flags[k] & 0x6000, want);
		/* root 8: the same other bits, the status bits where rewritten */
		KUNIT_EXPECT_EQ(test, c8->flags[k] & ~0x6000u,
				c7->flags[k] & ~0x6000u);
		KUNIT_EXPECT_TRUE(test, !(c8->flags[k] & 0x6000) ||
				  (c8->flags[k] & 0x6000) == want);
		/* the counters stay live (F-WR-078 corrected by F-WR-126) */
		KUNIT_EXPECT_EQ(test, c7->c20[k], alloc);
		KUNIT_EXPECT_EQ(test, c8->c20[k], alloc);
	}
	/*
	 * U13 (G-10): the container table as U1 (Server 2022) left it, without
	 * the 3.14 words (U-11: not required); its counters stay live
	 * (F-WR-126 G-10) although the 3.7 rules the step runs with do not
	 * update them: U13's own page moves stay inside their containers on
	 * these volumes
	 */
	if (s->from == 7 && s->src_vbr_flags == 0x06) {
		u32 stale = 0;

		KUNIT_EXPECT_EQ(test, a7[1], 0ULL);
		KUNIT_EXPECT_EQ(test, a7[2], 0ULL);
		KUNIT_EXPECT_EQ(test, a7[3], 0ULL);
		for (k = 0; k < al->ncont; k++)
			stale += c7->c20[k] !=
				 refs_alloc_cont_alloc(al, al->cont[k].start,
						       al->cont[k].len);
		KUNIT_EXPECT_EQ(test, stale, 0);
	}
	KUNIT_EXPECT_EQ(test, al->t[REFS_AT_MEDIUM].n,
			s->cont_migrate ? al->ncont : al->t[REFS_AT_MEDIUM].n);
	for (i = 0; i < al->t[REFS_AT_MEDIUM].n; i++)
		KUNIT_EXPECT_EQ(test, al->t[REFS_AT_MEDIUM].rows[i].fmt, 2);
	refs_alloc_release(al);
	/* the object table roots (G-3) */
	KUNIT_ASSERT_EQ(test, refs_wobjroot_read(&vol->pc, &vol->cmap,
						 &vol->ck.roots[REFS_ROOT_OBJECT],
						 REFS_TID_OBJECT, &w), 0);
	KUNIT_EXPECT_EQ(test, w.one, 1ULL);
	if (s->objroot)
		KUNIT_EXPECT_EQ(test, w.last_id, w.highest);
	/* row 0x520 of objects 0x500 and 0x501 (G-3) */
	for (i = 0; i < 2; i++) {
		struct refs_object o;
		struct refs_tree t = {};
		struct vinfo v = {};

		KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, 0x500 + i, &o), 0);
		t.pc = &vol->pc;
		t.cmap = &vol->cmap;
		t.root = &o.root;
		t.table_id = 0x500 + i;
		KUNIT_EXPECT_EQ(test, refs_tree_iter(&t, vinfo_cb, &v, NULL), 0);
		KUNIT_EXPECT_TRUE(test, v.found);
		KUNIT_EXPECT_EQ(test, v.ver[0], 3);
		KUNIT_EXPECT_EQ(test, v.ver[1], s->to);
		KUNIT_EXPECT_EQ(test, v.ver[2], 3);
		KUNIT_EXPECT_EQ(test, v.ver[3], s->to);
		KUNIT_EXPECT_EQ(test, v.b0, s->vi_b0 ? 2ULL : 0ULL);
	}
	/* the log (G-4) and the checkpoint's position and payload */
	log_blocks(test, vol, lb);
	KUNIT_EXPECT_MEMEQ(test, vol->ck.usn, bf->usn, sizeof(bf->usn));
	if (s->log == REFS_UPG_LOG_KEEP) {
		KUNIT_EXPECT_EQ(test, vol->ck.log_lsn, bf->log_pos);
		KUNIT_EXPECT_MEMEQ(test, lb, bf->lb, sizeof(lb));
	} else {
		u32 gen = s->log_gen_one ? 1 : bf->lb[0].gen + 1;

		KUNIT_EXPECT_EQ(test, vol->ck.log_lsn, bf->log_pos + (1ULL << 32));
		for (i = 0; i < 2; i++) {
			KUNIT_EXPECT_EQ(test, lb[i].poff, 0x40);
			KUNIT_EXPECT_EQ(test, lb[i].form, 1);
			KUNIT_EXPECT_EQ(test, lb[i].seq, i + 1ULL);
			KUNIT_EXPECT_EQ(test, lb[i].flags, i ? 0x1 : 0x3);
			KUNIT_EXPECT_EQ(test, lb[i].w44, 0);
			KUNIT_EXPECT_EQ(test, lb[i].gen, gen);
			KUNIT_EXPECT_EQ(test, lb[i].hgen, gen);
			KUNIT_EXPECT_EQ(test, lb[i].start, vol->ck.log_lsn);
			KUNIT_EXPECT_EQ(test, lb[i].end, vol->ck.log_lsn);
			KUNIT_EXPECT_EQ(test, lb[i].range0, bf->lb[i].range0);
			KUNIT_EXPECT_EQ(test, lb[i].range1, bf->lb[i].range1);
			KUNIT_EXPECT_TRUE(test, memcmp(lb[i].guid, bf->lb[0].guid, 16));
		}
		KUNIT_EXPECT_MEMEQ(test, lb[0].guid, lb[1].guid, 16);
	}
	refs_volume_close(vol);
	refs_dev_put(dev);
	free(al);
	free(c7);
	free(c8);
}

static void before_of(struct kunit *test, const char *path, struct before *bf)
{
	struct refs_open_opts oo = {};
	struct refs_volume *vol;
	struct refs_dev *dev;

	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, &oo, &vol), 0);
	bf->log_pos = vol->ck.log_lsn;
	memcpy(bf->usn, vol->ck.usn, sizeof(bf->usn));
	log_blocks(test, vol, bf->lb);
	refs_volume_close(vol);
	refs_dev_put(dev);
}

/* T024, T036 and G-3: what each step writes, field by field */
static void step_content(struct kunit *test)
{
	char src[256], up[256], err[4096];
	enum refs_upg_state st;
	struct before bf;
	u32 i;

	refs_upg_testvals_enable();
	for (i = 0; i < ARRAY_SIZE(steps); i++) {
		if (steps[i].sector != 512)
			continue;
		mkimg(test, src, sizeof(src), steps[i].from, steps[i].cs, 512);
		before_of(test, src, &bf);
		copy_file(test, src, up, sizeof(up));
		KUNIT_ASSERT_EQ(test, upgrade_path(up, steps[i].to, 0, false, &st,
						   err, sizeof(err)), 0);
		KUNIT_EXPECT_EQ(test, st, REFS_UPG_TARGET);
		step_check(test, refs_upg_step_find(steps[i].from[2] - '0',
						    steps[i].to), up, &bf);
		unlink(up);
		unlink(src);
	}
	/* G-10: U13 on U1's result, at 4 and 64 KiB */
	for (i = 0; i < 2; i++) {
		mkimg(test, src, sizeof(src), "3.4", i ? 65536 : 4096, 512);
		KUNIT_ASSERT_EQ(test, upgrade_path(src, 7, 0, false, &st, err,
						   sizeof(err)), 0);
		before_of(test, src, &bf);
		copy_file(test, src, up, sizeof(up));
		KUNIT_ASSERT_EQ(test, upgrade_path(up, 14, 0, false, &st, err,
						   sizeof(err)), 0);
		KUNIT_EXPECT_EQ(test, st, REFS_UPG_TARGET);
		step_check(test, refs_upg_step_src(7, 14, 0x06), up, &bf);
		unlink(up);
		unlink(src);
	}
	/*
	 * T024: the container table and table 0x21 of larger 3.4 volumes (160
	 * and 640 containers; tables of several pages, two all-free long rows
	 * on 10 GiB)
	 */
	for (i = 0; i < 4; i++) {
		u64 size = (i < 2 ? 10ULL : 40ULL) << 30;
		u8 to = i % 2 ? 14 : 7;

		mkimg_size(test, src, sizeof(src), "3.4", 4096, 512, size);
		before_of(test, src, &bf);
		copy_file(test, src, up, sizeof(up));
		KUNIT_ASSERT_EQ(test, upgrade_path(up, to, 0, false, &st, err,
						   sizeof(err)), 0);
		KUNIT_EXPECT_EQ(test, st, REFS_UPG_TARGET);
		step_check(test, refs_upg_step_find(4, to), up, &bf);
		unlink(up);
		unlink(src);
	}
	refs_upg_testvals_disable();
}

/* What spec 048 U-8 to U-10 read and change in a 3.1 to 3.3 volume */
struct oldcont {
	struct crow c7;
	struct crow c8;
	u64 w10[2];
	u32 flags[2];
	u8 sum[REFS_AAREA_MAX];
	u32 sum_len;
	u32 nres;
	u64 res_start[8];
	u64 res_len[8];
	u64 cstart[CROW_MAX];
	u64 clen[CROW_MAX];
	u64 clusters;
};

/*
 * @alloc: also the reserved rows and the container places through the
 * allocator (the source; the 3.4 results keep 3.1's rows, which the 3.4
 * allocator does not load)
 */
static void oldcont_read(struct kunit *test, const char *path,
			 struct oldcont *o, bool alloc)
{
	static const unsigned int roots[2] = { REFS_ROOT_CONTAINER,
					       REFS_ROOT_CONTAINER2 };
	struct refs_alloc *al = calloc(1, sizeof(*al));
	struct refs_open_opts oo = {};
	struct refs_volume *vol;
	struct refs_dev *dev;
	u64 area[4];
	u32 i, k;

	KUNIT_ASSERT_NOT_NULL(test, al);
	memset(o, 0, sizeof(*o));
	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, &oo, &vol), 0);
	for (i = 0; i < 2; i++) {
		struct refs_page *pg;

		cont_rows(test, vol, roots[i], i ? &o->c8 : &o->c7, area);
		o->flags[i] = (u32)area[0];
		KUNIT_ASSERT_EQ(test, refs_page_read(&vol->pc, NULL,
						     &vol->ck.roots[roots[i]],
						     refs_global_roots[roots[i]].table_id,
						     REFS_PAGE_ROOT, &pg), 0);
		o->w10[i] = refs_le64(pg->data + 0x78 + 0x10);
		refs_page_put(pg);
	}
	/* table 0x21's summary: its index root's table area (F-WR-096) */
	{
		const unsigned int r = REFS_ROOT_ALLOC_MEDIUM;
		struct refs_iroot ir;
		struct refs_page *pg;

		KUNIT_ASSERT_EQ(test, refs_page_read(&vol->pc,
						     refs_global_roots[r].real ?
						     NULL : &vol->cmap,
						     &vol->ck.roots[r],
						     refs_global_roots[r].table_id,
						     REFS_PAGE_ROOT, &pg), 0);
		KUNIT_ASSERT_EQ(test, refs_iroot_parse(pg->data + REFS_HDR_SIZE,
						       pg->size - REFS_HDR_SIZE,
						       &ir), 0);
		o->sum_len = ir.ihdr_off - ir.fixed;
		KUNIT_ASSERT_TRUE(test, o->sum_len <= sizeof(o->sum));
		memcpy(o->sum, pg->data + REFS_HDR_SIZE + ir.fixed, o->sum_len);
		refs_page_put(pg);
	}
	o->clusters = vol->vbr.clusters;
	if (!alloc)
		goto out;
	KUNIT_ASSERT_EQ(test, refs_alloc_open(vol, NULL, al), 0);
	for (i = 0; i < al->t[REFS_AT_MEDIUM].n; i++) {
		const struct refs_arow *r = &al->t[REFS_AT_MEDIUM].rows[i];

		if (!(r->flags & (REFS_AF_RESERVE4 | REFS_AF_RESERVE8)) ||
		    o->nres >= ARRAY_SIZE(o->res_start))
			continue;
		o->res_start[o->nres] = r->start;
		o->res_len[o->nres++] = r->len;
	}
	for (k = 0; k < al->ncont && k < CROW_MAX; k++) {
		for (i = 0; i < o->c7.n && o->c7.id[i] != al->cont[k].id; i++)
			;
		if (i < o->c7.n) {
			o->cstart[i] = al->cont[k].start;
			o->clen[i] = al->cont[k].len;
		}
	}
	refs_alloc_release(al);
out:
	free(al);
	refs_volume_close(vol);
	refs_dev_put(dev);
}

static bool oldcont_reserved(const struct oldcont *o, u32 i)
{
	u32 r;

	for (r = 0; r < o->nres; r++)
		if (o->res_start[r] < o->cstart[i] + o->clen[i] &&
		    o->cstart[i] < o->res_start[r] + o->res_len[r])
			return true;
	return false;
}

/*
 * Spec 048 U-8, U-9, U-10 (F-WR-126 "Container table and table 0x21's
 * summary from 3.1 to 3.3"), from the fact text: on every row from 3.1
 * and 3.2 the reserved containers get 0x0040 in both copies and +0x10
 * grows by the reserved rows' clusters, the flags word becomes 0x5 (3.4)
 * or 0xD, Server 2019's 3.4 adds 0x0100 next to 0x0200; from 3.3 the
 * container table changes only by bit 0x8 of the flags word (3.7, 3.14).
 * Table 0x21's summary: word 2, from 3.1/3.2 the pair (0, P) as the zones
 * [0, P) 0x011 and [P, T) 0x012, from 3.3 the zones kept.
 */
static void old_steps_cont_sum(struct kunit *test)
{
	static const char *const vers[] = { "3.1", "3.2", "3.3" };
	static const u8 tos[] = { 4, 7, 14 };
	struct oldcont *a = calloc(1, sizeof(*a)), *b = calloc(1, sizeof(*b));
	char src[256], up[256], err[4096];
	enum refs_upg_state st;
	u32 v, j, i, cs;

	KUNIT_ASSERT_TRUE(test, a && b);
	refs_upg_testvals_enable();
	/* 2 GiB at 4 KiB on both sector sizes (two reserved rows at 2 GiB) */
	for (cs = 0; cs < 2; cs++) {
		for (v = 0; v < ARRAY_SIZE(vers); v++) {
			bool old12 = v < 2;

			mkimg(test, src, sizeof(src), vers[v], 4096,
			      cs ? 4096 : 512);
			oldcont_read(test, src, a, true);
			KUNIT_EXPECT_GT(test, a->nres, 0);
			for (j = 0; j < ARRAY_SIZE(tos); j++) {
				u64 add = 0, p;
				u32 r;

				copy_file(test, src, up, sizeof(up));
				KUNIT_ASSERT_EQ(test, upgrade_path(up, tos[j], 0, false,
								   &st, err, sizeof(err)), 0);
				KUNIT_EXPECT_EQ(test, st, REFS_UPG_TARGET);
				oldcont_read(test, up, b, false);
				for (r = 0; r < a->nres; r++)
					add += a->res_len[r];
				for (i = 0; i < 2; i++) {
					KUNIT_EXPECT_EQ(test, b->flags[i],
							old12 ? (tos[j] == 4 ? 0x5U : 0xDU) :
							(tos[j] == 4 ? 0x7U : 0xFU));
					KUNIT_EXPECT_EQ(test, b->w10[i],
							a->w10[i] + (old12 ? add : 0));
				}
				KUNIT_ASSERT_EQ(test, a->c7.n, b->c7.n);
				for (i = 0; i < a->c7.n; i++) {
					u32 want = a->c7.flags[i];

					if (old12 && oldcont_reserved(a, i))
						want |= 0x0040;
					if (old12 && tos[j] == 4 && (want & 0x0200))
						want |= 0x0100;
					KUNIT_EXPECT_EQ(test, b->c7.flags[i] & ~0x6000u,
							want);
					KUNIT_EXPECT_EQ(test, b->c8.flags[i] & ~0x6000u,
							want);
				}
				/* the summary (U-9) */
				KUNIT_EXPECT_EQ(test, refs_le64(b->sum), 2ULL);
				KUNIT_ASSERT_EQ(test, a->sum_len, b->sum_len);
				if (old12) {
					const u8 *z = b->sum + 0x38;

					p = refs_le64(a->sum + 0x40);
					KUNIT_EXPECT_EQ(test, refs_le64(a->sum + 0x38), 0ULL);
					KUNIT_EXPECT_EQ(test, refs_le64(z), 0ULL);
					KUNIT_EXPECT_EQ(test, refs_le64(z + 8), p);
					KUNIT_EXPECT_EQ(test, refs_le16(z + 16), 0x011);
					KUNIT_EXPECT_EQ(test, refs_le64(z + 18), p);
					KUNIT_EXPECT_EQ(test, refs_le64(z + 26),
							b->clusters - p);
					KUNIT_EXPECT_EQ(test, refs_le16(z + 34), 0x012);
					KUNIT_EXPECT_EQ(test, refs_le64(z + 36), 0ULL);
				} else {
					KUNIT_EXPECT_MEMEQ(test, a->sum + 0x38,
							   b->sum + 0x38, 36);
				}
				/* +0x08, R5 (+0x28) and R6 (+0x30) stay */
				KUNIT_EXPECT_EQ(test, refs_le64(b->sum + 0x08),
						refs_le64(a->sum + 0x08));
				KUNIT_EXPECT_EQ(test, refs_le64(b->sum + 0x28),
						refs_le64(a->sum + 0x28));
				KUNIT_EXPECT_EQ(test, refs_le64(b->sum + 0x30),
						refs_le64(a->sum + 0x30));
				unlink(up);
			}
			unlink(src);
		}
	}
	refs_upg_testvals_disable();
	free(a);
	free(b);
}

static struct kunit_case refs_upgrade_run_test_cases[] = {
	KUNIT_CASE(ckpt_convert),
	KUNIT_CASE(vbr_minor),
	KUNIT_CASE(vbr_upgrade_old),
	KUNIT_CASE_SLOW(old_results_writer_gate),
	KUNIT_CASE_SLOW(run_steps),
	KUNIT_CASE_SLOW(run_failures),
	KUNIT_CASE(refusals),
	KUNIT_CASE(final_check),
	KUNIT_CASE(in_use),
	KUNIT_CASE(change_list),
	KUNIT_CASE(schema_rows),
	KUNIT_CASE_SLOW(step_content),
	KUNIT_CASE_SLOW(old_steps_cont_sum),
	{}
};

static struct kunit_suite refs_upgrade_run_test_suite = {
	.name = "refs_upgrade_run",
	.test_cases = refs_upgrade_run_test_cases,
};

kunit_test_suite(refs_upgrade_run_test_suite);
