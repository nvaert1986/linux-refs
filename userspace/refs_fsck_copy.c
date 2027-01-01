// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_copy.c - the copies at fixed places (spec 058 R1, R2, R14): the
 * boot sector and its copy, the three superblocks, the two checkpoints. The
 * strict checker reads a volume through the good ones, so they are looked
 * at here. On ReFS 1.x superblocks and checkpoints are 16 KiB blocks and the
 * strict checker looks at them itself. Userspace only.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

#include "refs_ckpt.h"
#include "refs_crc.h"
#include "refs_format.h"
#include "refs_fsck.h"
#include "refs_le.h"
#include "refs_page.h"
#include "refs_util.h"
#include "refs_supb.h"
#include "refs_vbr.h"
#include "refs_wckpt.h"
#include "refs_volume.h"
#include "refs_wformat.h"
#include "refs_ref.h"

#define CONT_BYTES	(64ULL << 20)	/* F-VBR-016, F-VBR-025 */
#define SUPB_COPIES	3

void refs_fsck_found(struct refs_strict_report *r,
		     const struct refs_strict_place *at, const char *check,
		     const char *fact, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	refs_strict_vadd(r, REFS_STRICT_WARN, check, fact, fmt, ap);
	va_end(ap);
	refs_strict_at(r, at);
}

/* What superblocks and checkpoints are counted in: clusters, 1.x: blocks */
static u32 unit(const struct refs_vbr *v)
{
	return v->v1x ? REFS_V1X_BLOCK_SIZE : v->cluster_size;
}

static void supb_places(const struct refs_vbr *v, u64 lcn[SUPB_COPIES])
{
	u64 blocks = v->sectors * v->sector_size / REFS_V1X_BLOCK_SIZE;

	if (v->v1x) {
		/* F-V1X-007 */
		lcn[0] = REFS_V1X_SUPB_BLOCK;
		lcn[1] = blocks - 3;
		lcn[2] = blocks - 2;
		return;
	}
	lcn[0] = REFS_SUPB_LCN;
	lcn[1] = v->clusters - REFS_SUPB_BACKUP1_FROM_END;
	lcn[2] = v->clusters - REFS_SUPB_BACKUP2_FROM_END;
}

/* 0: good; a parse error: bad; -EIO and the like: unreadable, bad too */
static int supb_get(struct refs_dev *dev, const struct refs_vbr *v, u64 lcn,
		    u8 *buf, struct refs_supb *sb)
{
	int ret = v->v1x ? refs_read_v1x_block(dev, v, lcn, buf) :
			   refs_read_cluster(dev, v, lcn, buf);

	return ret ? ret : refs_supb_parse(buf, v, lcn, sb);
}

/* The copies differ in their own place and checksum only (F-SUPB-005) */
static void supb_neutral(u8 *buf)
{
	u32 off = refs_le32(buf + REFS_SUPB_SELF_REF_OFF);
	u32 len = refs_le32(buf + REFS_SUPB_SELF_REF_LEN);

	refs_put_le64(buf + REFS_HDR_SELF_LCN_OFF, 0);
	memset(buf + off, 0, len);
}

static int look_supb(struct refs_volume *vol, struct refs_strict_report *r)
{
	const struct refs_vbr *v = &vol->vbr;
	u32 cs = v->cluster_size;
	u64 lcn[SUPB_COPIES];
	struct refs_supb sb;
	u8 *a = malloc(cs), *b = malloc(cs);
	int i, ret = -ENOMEM;

	if (!a || !b)
		goto out;
	supb_places(v, lcn);
	ret = supb_get(vol->dev, v, vol->sb.lcn, a, &sb);
	if (ret)
		goto out;
	supb_neutral(a);
	for (i = 0; i < SUPB_COPIES; i++) {
		struct refs_strict_place at = {
			.cls = REFS_CLS_SUPB, .num = i, .lcn = lcn[i], .len = 1,
		};
		int bad = supb_get(vol->dev, v, lcn[i], b, &sb);

		if (bad) {
			refs_fsck_found(r, &at, "F1", "F-SUPB-017",
					"superblock copy %d at cluster 0x%llx is bad (%d)",
					i, (unsigned long long)lcn[i], bad);
			continue;
		}
		supb_neutral(b);
		if (!memcmp(a, b, cs))
			continue;
		/* both are good: nothing tells which one is right */
		at.cls = REFS_CLS_NONE;
		refs_fsck_found(r, &at, "F1", "F-SUPB-005",
				"superblock copy %d at cluster 0x%llx does not say the same as the one in use",
				i, (unsigned long long)lcn[i]);
	}
out:
	free(a);
	free(b);
	return ret;
}

static u64 backup_off(const struct refs_vbr *v)
{
	return (v->sectors - 1) * v->sector_size;
}

/* The boot sector at @off, of this very volume? 0, or what is wrong */
static int copy_get(struct refs_volume *vol, u64 off)
{
	const struct refs_vbr *v = &vol->vbr;
	u8 sec[REFS_VBR_SECTOR_SIZE];
	struct refs_vbr b;
	int ret;

	ret = refs_dev_read(vol->dev, off, sec, sizeof(sec));
	if (!ret)
		ret = refs_vbr_parse(sec, sizeof(sec), vol->dev->size, false,
				     &b);
	if (ret)
		return ret;
	return b.v1x != v->v1x || b.sectors != v->sectors ||
	       b.sector_size != v->sector_size ||
	       b.cluster_size != v->cluster_size || b.serial != v->serial ?
	       -ESTALE : 0;
}

/*
 * Server 2012 puts the copy of a 1.1 volume into the last sector of the
 * partition (F-V1X-025 (b)), newer Windows into that of the volume
 * (F-V1X-029). Only the size of the device tells of the partition, and an
 * image may have another one: with no copy at either place nothing says
 * where it has to go.
 */
static int look_vbr_11(struct refs_volume *vol, struct refs_strict_report *r)
{
	const struct refs_vbr *v = &vol->vbr;
	struct refs_strict_place at = {
		.cls = REFS_CLS_NONE, .num = 1,
		.lcn = backup_off(v) / v->cluster_size, .len = 1,
	};
	u64 end = vol->dev->size - vol->dev->size % v->sector_size;
	int ret = copy_get(vol, backup_off(v));

	if (ret && ret != -ENOMEM)
		ret = copy_get(vol, end - v->sector_size);
	if (ret == -ENOMEM)
		return ret;
	if (ret)
		refs_fsck_found(r, &at, "F2", "F-V1X-025",
				"no good copy of the boot sector, neither in the volume's last sector nor in the device's");
	return 0;
}

/*
 * The copy keeps an older version after some upgrades (F-VBR-026), so it
 * only has to be a boot sector of this volume
 */
static int look_vbr(struct refs_volume *vol, struct refs_strict_report *r)
{
	const struct refs_vbr *v = &vol->vbr;
	struct refs_strict_place at = {
		.cls = REFS_CLS_VBR, .num = 1,
		.lcn = backup_off(v) / v->cluster_size, .len = 1,
	};
	int ret;

	if (v->v1x && v->minor == 1)
		return look_vbr_11(vol, r);
	ret = copy_get(vol, backup_off(v));
	if (ret == -ENOMEM)
		return ret;
	if (ret == -ESTALE)
		refs_fsck_found(r, &at, "F2", "F-VBR-026",
				"the copy of the boot sector in the volume's last sector is of another volume");
	else if (ret)
		refs_fsck_found(r, &at, "F2", "F-VBR-026",
				"the copy of the boot sector in the volume's last sector is bad (%d)",
				ret);
	return 0;
}

/**
 * refs_fsck_look() - all findings on a volume
 * @vol: the open volume
 * @r: result, as for refs_strict_run()
 *
 * The strict checker, then the copies at fixed places; on 1.x the checker
 * has looked at all but the boot sector's.
 *
 * Return: 0, -EOPNOTSUPP for a version the checker does not know, or
 * another error when it could not run.
 */
int refs_fsck_look(struct refs_volume *vol, struct refs_strict_report *r)
{
	int ret = refs_strict_run(vol, r);

	if (ret)
		return ret;
	ret = look_vbr(vol, r);
	if (vol->vbr.v1x)
		return ret;
	if (!ret)
		ret = look_supb(vol, r);
	if (!ret && !vol->ck.other_valid) {
		int i = 1 - vol->ck.copy;
		struct refs_strict_place at = {
			.cls = REFS_CLS_CKPT, .num = i,
			.lcn = vol->sb.ckpt_lcn[i], .len = 1,
		};

		refs_fsck_found(r, &at, "F3", "F-SUPB-014",
				"checkpoint %d at cluster 0x%llx is bad", i,
				(unsigned long long)vol->sb.ckpt_lcn[i]);
	}
	if (!ret)
		ret = refs_fsck_look_parent(vol, r);
	return ret;
}

/* The self reference of a 1.x superblock or checkpoint (F-V1X-006) */
static int seal_v1x(u8 *b, u32 off, u64 block)
{
	struct refs_pageref self = { .lcn = { block },
				     .csum_type = REFS_CSUM_CRC64,
				     .digest_len = 8 };

	if (off > REFS_V1X_BLOCK_SIZE - REFS_V1X_REF_SIZE)
		return -REFS_EFSCORRUPTED;
	memset(b + off, 0, REFS_V1X_REF_SIZE);
	self.digest = refs_crc64_nvme(b, REFS_V1X_BLOCK_SIZE);
	return refs_pageref_put_v1x(b + off, &self);
}

/* @b, a good superblock, for the place @lcn */
static int supb_seal(const struct refs_vbr *v, u8 *b, u64 lcn)
{
	int type;

	if (v->v1x) {
		refs_put_le64(b + REFS_V1X_HDR_BLOCK_OFF, lcn);
		return seal_v1x(b, refs_le32(b + REFS_V1X_SUPB_SELF_REF_OFF),
				lcn);
	}
	type = refs_wr_self_csum_type(v->cluster_size);
	if (type < 0)
		return type;
	refs_put_le64(b + REFS_HDR_SELF_LCN_OFF, lcn);
	return refs_self_csum_seal(b, v->cluster_size,
				   refs_le32(b + REFS_SUPB_SELF_REF_OFF),
				   refs_le32(b + REFS_SUPB_SELF_REF_LEN),
				   lcn, (u8)type);
}

/**
 * refs_fsck_fix_supb() - R1: write the bad superblock copies again
 * @dev: the device of a step
 * @ctx: not used
 *
 * Return: 0 or an error.
 */
int refs_fsck_fix_supb(struct refs_dev *dev, void *ctx)
{
	struct refs_volume *vol;
	u64 lcn[SUPB_COPIES];
	struct refs_supb sb;
	u8 *good, *b;
	u32 cs;
	bool wrote = false;
	int i, ret;

	(void)ctx;
	ret = refs_volume_open(dev, NULL, &vol);
	if (ret)
		return ret;
	cs = unit(&vol->vbr);
	good = malloc(cs);
	b = malloc(cs);
	supb_places(&vol->vbr, lcn);
	ret = !good || !b ? -ENOMEM :
	      supb_get(dev, &vol->vbr, vol->sb.lcn, good, &sb);
	for (i = 0; !ret && i < SUPB_COPIES; i++) {
		if (!supb_get(dev, &vol->vbr, lcn[i], b, &sb))
			continue;
		memcpy(b, good, cs);
		ret = supb_seal(&vol->vbr, b, lcn[i]);
		if (!ret)
			ret = refs_dev_write(dev, lcn[i] * cs, b, cs);
		wrote = true;
	}
	free(good);
	free(b);
	refs_volume_close(vol);
	return ret || !wrote ? ret : refs_dev_flush(dev);
}

/* A commit without a change writes the slot that is not in use */
static int no_change(struct refs_ns *ns, struct refs_wtx *tx,
		     const struct refs_strict_report *map, void *ctx)
{
	(void)ns;
	(void)tx;
	(void)map;
	(void)ctx;
	return 0;
}

/*
 * R2 on 1.x: what the next checkpoint would be if nothing changed. The two
 * slots of a volume shut down cleanly say the same, with consecutive clocks
 * (F-V1X-048 (d)); 1.x has no log and no other field that moves.
 */
static int fix_ckpt_v1x(struct refs_volume *vol)
{
	const struct refs_vbr *v = &vol->vbr;
	u64 to = vol->sb.ckpt_lcn[1 - vol->ck.copy];
	u8 *b = malloc(2 * REFS_V1X_BLOCK_SIZE), *out;
	int ret = -ENOMEM;

	if (!b)
		return ret;
	out = b + REFS_V1X_BLOCK_SIZE;
	ret = vol->ck.clock == U64_MAX ? -REFS_EFSCORRUPTED :
	      refs_read_v1x_block(vol->dev, v, vol->ck.lcn, b);
	/* also checks that nothing unknown is in it */
	if (!ret)
		ret = refs_w1x_ckpt_copy(v, b, vol->ck.lcn, to, out);
	if (!ret) {
		refs_put_le64(out + REFS_V1X_HDR_CLOCK_OFF, vol->ck.clock + 1);
		refs_put_le64(out + REFS_V1X_CKPT_CLOCK_OFF, vol->ck.clock + 1);
		ret = seal_v1x(out, refs_le32(out + REFS_V1X_CKPT_SELF_REF_OFF),
			       to);
	}
	if (!ret)
		ret = refs_dev_write(vol->dev, to * REFS_V1X_BLOCK_SIZE, out,
				     REFS_V1X_BLOCK_SIZE);
	if (!ret)
		ret = refs_dev_flush(vol->dev);
	free(b);
	return ret;
}

/**
 * refs_fsck_fix_ckpt() - R2: a new checkpoint into the bad slot
 * @dev: the device of a step
 * @ctx: not used
 *
 * Return: 0 or an error.
 */
int refs_fsck_fix_ckpt(struct refs_dev *dev, void *ctx)
{
	struct refs_volume *vol;
	int ret = refs_volume_open(dev, NULL, &vol);

	if (ret)
		return ret;
	if (vol->vbr.v1x) {
		ret = vol->ck.other_valid ? 0 : fix_ckpt_v1x(vol);
		refs_volume_close(vol);
		return ret;
	}
	refs_volume_close(vol);
	return refs_fsck_commit(dev, NULL, NULL, no_change, ctx);
}

/**
 * refs_fsck_fix_vbr_copy() - R14: the boot sector's copy from the first
 * @dev: the device of a step
 * @ctx: not used
 *
 * Return: 0 or an error.
 */
int refs_fsck_fix_vbr_copy(struct refs_dev *dev, void *ctx)
{
	struct refs_strict_report r = {};
	struct refs_volume *vol;
	u8 *sec = NULL;
	int ret;

	(void)ctx;
	ret = refs_volume_open(dev, NULL, &vol);
	if (ret)
		return ret;
	ret = look_vbr(vol, &r);
	if (ret || !r.warnings || r.f[0].at.cls != REFS_CLS_VBR)
		goto out;
	sec = malloc(vol->vbr.sector_size);
	ret = sec ? refs_dev_read(dev, 0, sec, vol->vbr.sector_size) : -ENOMEM;
	if (!ret)
		ret = refs_dev_write(dev, backup_off(&vol->vbr), sec,
				     vol->vbr.sector_size);
	if (!ret)
		ret = refs_dev_flush(dev);
out:
	free(sec);
	refs_strict_free(&r);
	refs_volume_close(vol);
	return ret;
}

/*
 * Is @v the boot sector of the volume that is on @dev now? A volume made
 * before may have left one behind. The superblocks at the places it gives
 * have to be of one volume, and the checkpoint of its version (F-CKPT-005).
 */
static int vbr_fits(struct refs_dev *dev, const struct refs_vbr *v)
{
	struct refs_supb sb[SUPB_COPIES];
	struct refs_ckpt *ck = calloc(1, sizeof(*ck));
	u8 *buf = malloc(unit(v));
	int i, good = -1, n = 0, ret = -ENOMEM;
	u64 lcn[SUPB_COPIES];

	if (!ck || !buf)
		goto out;
	supb_places(v, lcn);
	ret = -ENOENT;
	for (i = 0; i < SUPB_COPIES; i++) {
		if (supb_get(dev, v, lcn[i], buf, &sb[i]))
			continue;
		if (good >= 0 && (memcmp(sb[i].guid, sb[good].guid, 16) ||
				  memcmp(sb[i].ckpt_lcn, sb[good].ckpt_lcn,
					 sizeof(sb[i].ckpt_lcn))))
			goto out;
		good = i;
		n++;
	}
	/* one at the end at least: only that proves the length */
	if (n < 2)
		goto out;
	ret = refs_ckpt_read(dev, v, &sb[good], ck);
	if (!ret && (ck->major != v->major || ck->minor != v->minor))
		ret = -ENOENT;
out:
	free(ck);
	free(buf);
	return ret;
}

/*
 * The boot sector at @off, of @ss bytes, written to sector 0 if it is that of
 * a volume that ends at @end; 0: a 1.1 volume, whatever its length.
 * -ENOENT: it is not.
 */
static int vbr_from(struct refs_dev *dev, u64 off, u32 ss, u64 end)
{
	u8 sec[REFS_VBR_SECTOR_4KN];
	struct refs_vbr v;
	int ret;

	if (refs_dev_read(dev, off, sec, ss) ||
	    memcmp(sec + REFS_VBR_FSNAME_OFF, REFS_VBR_FSNAME,
		   REFS_VBR_FSNAME_LEN) ||
	    refs_vbr_parse(sec, REFS_VBR_SECTOR_SIZE, dev->size, false, &v) ||
	    v.sector_size != ss)
		return -ENOENT;
	if (end ? v.sectors * v.sector_size != end : !v.v1x || v.minor != 1)
		return -ENOENT;
	ret = vbr_fits(dev, &v);
	if (ret)
		return ret == -ENOMEM ? ret : -ENOENT;
	ret = refs_dev_write(dev, 0, sec, ss);
	return ret ? ret : refs_dev_flush(dev);
}

/**
 * refs_fsck_fix_vbr() - R14: the first boot sector from its copy
 * @dev: the device of a step; the volume on it cannot be opened
 * @ctx: not used
 *
 * The copy is in the last sector of the volume, whose length only the boot
 * sector tells: it is looked for at every length the device has room for,
 * the longest first (a volume is a whole number of 64 MiB, F-VBR-025), then
 * at the end of the device (1.1, F-V1X-025 (b)).
 *
 * Return: 0, also when the first boot sector is good, -ENOENT when there is
 * no copy that fits, or another error.
 */
int refs_fsck_fix_vbr(struct refs_dev *dev, void *ctx)
{
	static const u32 ss[] = { REFS_VBR_SECTOR_SIZE, REFS_VBR_SECTOR_4KN };
	u8 sec[REFS_VBR_SECTOR_SIZE];
	struct refs_vbr v;
	unsigned int i;
	u64 end;
	int ret;

	(void)ctx;
	ret = refs_dev_read(dev, 0, sec, REFS_VBR_SECTOR_SIZE);
	if (!ret && !refs_vbr_parse(sec, REFS_VBR_SECTOR_SIZE, dev->size,
				    false, &v))
		return 0;
	for (end = dev->size - dev->size % CONT_BYTES; end; end -= CONT_BYTES) {
		for (i = 0; i < ARRAY_SIZE(ss); i++) {
			ret = vbr_from(dev, end - ss[i], ss[i], end);
			if (ret != -ENOENT)
				return ret;
		}
	}
	/* 1.1 of Server 2012: the last sector of the partition */
	for (i = 0; i < ARRAY_SIZE(ss); i++) {
		end = dev->size - dev->size % ss[i];
		if (end < ss[i])
			continue;
		ret = vbr_from(dev, end - ss[i], ss[i], 0);
		if (ret != -ENOENT)
			return ret;
	}
	return -ENOENT;
}
