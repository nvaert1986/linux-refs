// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wformat.c - what format writes outside the trees (spec 040 part F):
 * the VBR with its copy, the superblocks, the zeroed start of the volume,
 * the mount record and the 3.14 attestation block.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library, so a later refs-upgrade can share the VBR writer.
 *
 * Choices that are not format facts (change one only with a fact):
 *  - the bytes of sector 0 behind the VBR length are zero (F-VBR-005 says a
 *    reader ignores them; Windows leaves leftover contents there);
 *  - the mount record (cluster 0x23) is written with the F-WR-008 layout on
 *    3.4 only; on 3.7 and 3.14 the layout is not stated and the cluster is
 *    written as zeros (F-WR-008: not checked at mount, F-WR-002);
 *  - the attestation block (F-WR-107) has zero at +0x08 as every page
 *    header (F-BTREE-002, F-BTREE-003); F-WR-107 states every other byte.
 */
#include "refs_wformat.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_ref.h"
#include "refs_util.h"
#include "refs_vbr.h"

#define VBR_LEN		0x200
#define SUPB_GEN_OFF	0x68
#define SUPB_CKPT_OFF	0xC0
#define SUPB_SELF_OFF	0xD0

#define ATTEST_VERSION	2	/* F-WR-107: +0x04 u32 2 */
#define ATTEST_VALUE	0x50
#define ATTEST_SIZE	0x60
#define ATTEST_SELF	0x70
/* F-WR-107: a 0x48-byte self reference */
#define ATTEST_SELF_LEN	0x48
#define ATTEST_FLAGS	0xB8
#define ATTEST_HASHED	0xC0

static const struct refs_wformat_ver vers[] = {
	{ .minor = 4, .vbr_flags = 0x06, .vbr_csum_type = 0,
	  .supb_ref_len = 0x68, .mount_record = true },
	{ .minor = 7, .vbr_flags = 0x26, .vbr_csum_type = 0,
	  .supb_ref_len = 0x68 },
	{ .minor = 14, .vbr_flags = 0x66, .vbr_csum_type = REFS_CSUM_CRC64,
	  .vbr_guid = true, .supb_ref_len = 0x30, .attest = true },
};

/**
 * refs_wformat_ver_get() - the fixed values format gives a version
 * @minor: 4, 7 or 14
 *
 * Return: the entry, or NULL for any other version.
 */
const struct refs_wformat_ver *refs_wformat_ver_get(u8 minor)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(vers); i++)
		if (vers[i].minor == minor)
			return &vers[i];
	return NULL;
}

/**
 * refs_wformat_page_value() - the per-page value of a volume
 * @guid: the superblock volume GUID
 *
 * The XOR of the four 32-bit words of the GUID (F-BTREE-004, F-SUPB-007):
 * the same value goes into every page header and both checkpoints.
 *
 * Return: the value.
 */
u32 refs_wformat_page_value(const u8 guid[16])
{
	return refs_le32(guid) ^ refs_le32(guid + 4) ^ refs_le32(guid + 8) ^
	       refs_le32(guid + 12);
}

/**
 * refs_wformat_geom_check() - is a geometry one format can write
 * @g: the geometry
 *
 * A checkpoint slot is one cluster (F-CKPT-001); the layout keeps a page
 * (16 KiB: 4 clusters at 4 KiB, 1 at 64 KiB) for each, as the allocator's
 * format check does, so the slots are checked as runs of that length.
 *
 * Return: 0, -EOPNOTSUPP for a version, sector size or cluster size not
 * written, -EINVAL for sizes that do not fit (clusters not at least three
 * past the superblock and the checkpoints, a target smaller than the
 * volume, a checkpoint run that starts below 0x1F, ends past clusters - 3
 * (the backup superblocks), covers the mount record at 0x23 or overlaps
 * the other slot).
 */
int refs_wformat_geom_check(const struct refs_wformat_geom *g)
{
	u64 vol, span;
	int i;

	if (!g || !refs_wformat_ver_get(g->minor))
		return -EOPNOTSUPP;
	if (g->sector_size != 512 && g->sector_size != 4096)
		return -EOPNOTSUPP;
	if (g->cluster_size != 4096 && g->cluster_size != 65536)
		return -EOPNOTSUPP;
	if (g->clusters < 0x40 || g->clusters > U64_MAX / g->cluster_size)
		return -EINVAL;
	vol = g->clusters * g->cluster_size;
	if (g->target_bytes < vol)
		return -EINVAL;
	span = g->cluster_size == 4096 ? 4 : 1;
	for (i = 0; i < 2; i++) {
		if (g->ckpt[i] < REFS_SUPB_LCN + 1 ||
		    g->ckpt[i] > g->clusters - REFS_SUPB_BACKUP2_FROM_END - span)
			return -EINVAL;
		/* the run must miss the mount record */
		if (g->ckpt[i] <= REFS_WFORMAT_MOUNT_LCN &&
		    g->ckpt[i] + span > REFS_WFORMAT_MOUNT_LCN)
			return -EINVAL;
	}
	if (g->ckpt[0] < g->ckpt[1] + span && g->ckpt[1] < g->ckpt[0] + span)
		return -EINVAL;
	return 0;
}

/**
 * refs_wformat_vbr_build() - the volume boot record of a new volume
 * @g: the geometry
 * @ids: the random values (serial, the 3.14 VBR GUID)
 * @sector: receives one sector (@g->sector_size bytes), zeroed here
 *
 * The VBR checksum is over the VBR length, not the sector (F-VBR-019).
 *
 * Return: 0, -EINVAL for a missing argument, or the error of
 * refs_wformat_geom_check().
 */
int refs_wformat_vbr_build(const struct refs_wformat_geom *g,
			   const struct refs_wformat_ids *ids, u8 *sector)
{
	const struct refs_wformat_ver *ver;
	int ret;

	ret = refs_wformat_geom_check(g);
	if (ret)
		return ret;
	if (!ids || !sector)
		return -EINVAL;
	ver = refs_wformat_ver_get(g->minor);
	memset(sector, 0, g->sector_size);
	memcpy(sector + REFS_VBR_FSNAME_OFF, REFS_VBR_FSNAME,
	       REFS_VBR_FSNAME_LEN);
	memcpy(sector + REFS_VBR_SIG_OFF, REFS_VBR_SIG, REFS_SIG_LEN);
	refs_put_le16(sector + REFS_VBR_LEN_OFF, VBR_LEN);
	refs_put_le64(sector + REFS_VBR_SECTORS_OFF,
		      g->clusters * g->cluster_size / g->sector_size);
	refs_put_le32(sector + REFS_VBR_SECTOR_SIZE_OFF, g->sector_size);
	refs_put_le32(sector + REFS_VBR_SECT_PER_CLUS_OFF,
		      g->cluster_size / g->sector_size);
	sector[REFS_VBR_MAJOR_OFF] = REFS_MAJOR;
	sector[REFS_VBR_MINOR_OFF] = g->minor;
	refs_put_le16(sector + REFS_VBR_CSUM_TYPE_OFF, ver->vbr_csum_type);
	refs_put_le32(sector + REFS_VBR_FLAGS_OFF, ver->vbr_flags);
	refs_put_le64(sector + REFS_VBR_SERIAL_OFF, ids->serial);
	refs_put_le64(sector + REFS_VBR_CONT_SIZE_OFF, 0x4000000ULL);
	if (ver->vbr_guid)
		memcpy(sector + 0x48, ids->vbr_guid, 16);
	refs_put_le16(sector + REFS_VBR_CSUM_OFF,
		      refs_vbr_checksum(sector, VBR_LEN));
	return 0;
}

/**
 * refs_wformat_vbr_write() - write the VBR and its copy
 * @dev: the target, writable
 * @g: the geometry
 * @ids: the random values
 *
 * Sector 0 and the copy in the volume's last sector (F-VBR-026: the last
 * sector of the volume, not of the target). Format writes this last
 * (spec 040 plan, block G), so an interrupted format leaves no ReFS volume.
 *
 * Return: 0 or a negative errno.
 */
int refs_wformat_vbr_write(struct refs_dev *dev,
			   const struct refs_wformat_geom *g,
			   const struct refs_wformat_ids *ids)
{
	u8 *sector;
	int ret;

	if (!dev)
		return -EINVAL;
	sector = refs_alloc(g ? g->sector_size : 0);
	if (!sector)
		return -ENOMEM;
	ret = refs_wformat_vbr_build(g, ids, sector);
	if (!ret)
		ret = refs_dev_write(dev, g->clusters * g->cluster_size -
				     g->sector_size, sector, g->sector_size);
	if (!ret)
		ret = refs_dev_write(dev, 0, sector, g->sector_size);
	refs_free(sector);
	return ret;
}

/**
 * refs_wformat_vbr_minor() - give a VBR copy another minor version
 * @sector: one sector holding a VBR (sector 0 or the copy in the volume's
 *	last sector), changed in place
 * @sector_size: its length, 512 or 4096
 * @minor: the new minor version (7 or 14: the targets of refs-upgrade)
 *
 * The in-place upgrade of Windows changes only the minor version (+0x29)
 * and the checksum (+0x16) of the VBR it writes (F-WR-067, F-WR-125 Q-107
 * (2), F-VBR-019); the flags, the checksum type and everything else stay.
 * The checksum is over the VBR length, not the sector (F-VBR-019); the
 * bytes behind the VBR length stay as they are, so a 4096-byte sector is
 * written whole with its old tail (F-VBR-035). The VBR must be a valid one
 * of major version 3 with a minor below @minor.
 *
 * Return: 0, -EINVAL for a missing argument, a sector size other than 512
 * or 4096, a target other than 7 or 14, a sector that holds no valid VBR
 * (signature, length, checksum) or a version that is not below @minor.
 */
int refs_wformat_vbr_minor(u8 *sector, u32 sector_size, u8 minor)
{
	if (minor != 7 && minor != 14)
		return -EINVAL;
	return refs_wformat_vbr_upgrade(sector, sector_size, minor, 0);
}

/* The targets of refs-upgrade's steps (spec 043, 048): 3.4, 3.7, 3.14 */
static bool vbr_upg_target(u8 minor)
{
	switch (minor) {
	case 4:
	case 7:
	case 14:
		return true;
	default:
		return false;
	}
}

/**
 * refs_wformat_vbr_upgrade() - a VBR copy as a refs-upgrade step writes it
 * @sector: one sector holding a VBR (sector 0 or the copy in the volume's
 *	last sector), changed in place
 * @sector_size: its length, 512 or 4096
 * @minor: the new minor version (4, 7 or 14: the targets of refs-upgrade)
 * @cont_size: 0 to keep the container size +0x40; else the value it gets
 *	from 0 (the 3.1 and 3.2 default: spec 048 FR-009, F-WR-086,
 *	F-VBR-016: every upgrade of a 3.1 or 3.2 volume writes 0x4000000)
 *
 * As refs_wformat_vbr_minor(), with the container size in the same sector
 * buffer, so that one sector write carries both (spec 048 T013).
 *
 * Return: 0, or -EINVAL as refs_wformat_vbr_minor() and for a container
 * size field that is not 0 when @cont_size is given.
 */
int refs_wformat_vbr_upgrade(u8 *sector, u32 sector_size, u8 minor,
			     u64 cont_size)
{
	if (!sector || (sector_size != 512 && sector_size != 4096) ||
	    !vbr_upg_target(minor))
		return -EINVAL;
	if (memcmp(sector + REFS_VBR_FSNAME_OFF, REFS_VBR_FSNAME,
		   REFS_VBR_FSNAME_LEN) ||
	    memcmp(sector + REFS_VBR_SIG_OFF, REFS_VBR_SIG, REFS_SIG_LEN) ||
	    refs_le16(sector + REFS_VBR_LEN_OFF) != VBR_LEN ||
	    refs_le16(sector + REFS_VBR_CSUM_OFF) !=
	    refs_vbr_checksum(sector, VBR_LEN))
		return -EINVAL;
	if (sector[REFS_VBR_MAJOR_OFF] != REFS_MAJOR ||
	    sector[REFS_VBR_MINOR_OFF] >= minor)
		return -EINVAL;
	if (cont_size && refs_le64(sector + REFS_VBR_CONT_SIZE_OFF))
		return -EINVAL;
	sector[REFS_VBR_MINOR_OFF] = minor;
	if (cont_size)
		refs_put_le64(sector + REFS_VBR_CONT_SIZE_OFF, cont_size);
	refs_put_le16(sector + REFS_VBR_CSUM_OFF,
		      refs_vbr_checksum(sector, VBR_LEN));
	return 0;
}

/**
 * refs_wformat_supb_build() - one superblock copy (F-SUPB-001 to F-SUPB-016)
 * @g: the geometry
 * @ids: the random values (the superblock GUID)
 * @lcn: the cluster the copy goes to (its self LCN)
 * @clus: receives one cluster (@g->cluster_size bytes), sealed
 *
 * Return: 0, -EINVAL for a missing argument, the error of
 * refs_wformat_geom_check() or of the self checksum.
 */
int refs_wformat_supb_build(const struct refs_wformat_geom *g,
			    const struct refs_wformat_ids *ids, u64 lcn,
			    u8 *clus)
{
	const struct refs_wformat_ver *ver;
	int type, ret;

	ret = refs_wformat_geom_check(g);
	if (ret)
		return ret;
	if (!ids || !clus)
		return -EINVAL;
	ver = refs_wformat_ver_get(g->minor);
	type = refs_wr_self_csum_type(g->cluster_size);
	if (type < 0)
		return type;
	memset(clus, 0, g->cluster_size);
	memcpy(clus + REFS_HDR_SIG_OFF, REFS_SIG_SUPB, REFS_SIG_LEN);
	refs_put_le32(clus + REFS_HDR_VERSION_OFF, REFS_HDR_VERSION);
	refs_put_le32(clus + REFS_HDR_VOLSIG_OFF,
		      refs_wformat_page_value(ids->sb_guid));
	refs_put_le64(clus + REFS_HDR_SELF_LCN_OFF, lcn);
	memcpy(clus + REFS_SUPB_GUID_OFF, ids->sb_guid, 16);
	refs_put_le64(clus + SUPB_GEN_OFF, 1);				/* F-SUPB-009 */
	refs_put_le32(clus + REFS_SUPB_CKPT_LIST_OFF, SUPB_CKPT_OFF);	/* F-SUPB-010 */
	refs_put_le32(clus + REFS_SUPB_CKPT_COUNT_OFF, REFS_SUPB_CKPT_COUNT);
	refs_put_le32(clus + REFS_SUPB_SELF_REF_OFF, SUPB_SELF_OFF);	/* F-SUPB-012 */
	refs_put_le32(clus + REFS_SUPB_SELF_REF_LEN, ver->supb_ref_len);
	refs_put_le64(clus + SUPB_CKPT_OFF, g->ckpt[0]);
	refs_put_le64(clus + SUPB_CKPT_OFF + 8, g->ckpt[1]);
	return refs_self_csum_seal(clus, g->cluster_size, SUPB_SELF_OFF,
				   ver->supb_ref_len, lcn, (u8)type);
}

/**
 * refs_wformat_supb_write() - write the three superblocks
 * @dev: the target, writable
 * @g: the geometry
 * @ids: the random values
 *
 * At cluster 0x1E and at clusters - 2 and - 3 (F-SUPB-002 to F-SUPB-004).
 * The copies differ only in the self LCN and so in the checksum (F-SUPB-005).
 *
 * Return: 0 or a negative errno.
 */
int refs_wformat_supb_write(struct refs_dev *dev,
			    const struct refs_wformat_geom *g,
			    const struct refs_wformat_ids *ids)
{
	struct refs_vbr v = {};
	u64 lcn[REFS_WFORMAT_SUPB_COPIES];
	u8 *clus;
	int i, ret = 0;

	if (!dev)
		return -EINVAL;
	ret = refs_wformat_geom_check(g);
	if (ret)
		return ret;
	clus = refs_alloc(g->cluster_size);
	if (!clus)
		return -ENOMEM;
	v.cluster_size = g->cluster_size;
	v.clusters = g->clusters;
	lcn[0] = REFS_SUPB_LCN;
	lcn[1] = g->clusters - REFS_SUPB_BACKUP1_FROM_END;
	lcn[2] = g->clusters - REFS_SUPB_BACKUP2_FROM_END;
	for (i = 0; i < REFS_WFORMAT_SUPB_COPIES && !ret; i++) {
		ret = refs_wformat_supb_build(g, ids, lcn[i], clus);
		if (!ret)
			ret = refs_dev_write_clusters(dev, &v, lcn[i], clus, 1);
	}
	refs_free(clus);
	return ret;
}

/**
 * refs_wformat_zero() - zero what Windows' format zeroes
 * @dev: the target, writable
 * @g: the geometry
 *
 * Clusters 1 to 0x1D (cluster 3 excepted on 3.14, which holds the
 * attestation block) and the target's last sector (F-WR-071). Nothing else
 * is zeroed: unwritten allocated space keeps its old content, as on
 * Windows, and a sparse image stays sparse beyond these ranges. When the
 * target ends at the volume's end the last sector is the one the VBR copy
 * overwrites later.
 *
 * Return: 0 or a negative errno.
 */
int refs_wformat_zero(struct refs_dev *dev, const struct refs_wformat_geom *g)
{
	struct refs_vbr v = {};
	u8 *buf;
	u64 lcn, last;
	int ret;

	if (!dev)
		return -EINVAL;
	ret = refs_wformat_geom_check(g);
	if (ret)
		return ret;
	buf = refs_zalloc(g->cluster_size);
	if (!buf)
		return -ENOMEM;
	v.cluster_size = g->cluster_size;
	v.clusters = g->clusters;
	for (lcn = REFS_WFORMAT_ZERO_FIRST; lcn <= REFS_WFORMAT_ZERO_LAST && !ret;
	     lcn++) {
		if (lcn == REFS_WFORMAT_ATTEST_LCN &&
		    refs_wformat_ver_get(g->minor)->attest)
			continue;
		ret = refs_dev_write_clusters(dev, &v, lcn, buf, 1);
	}
	if (!ret) {
		/* the target's last whole sector */
		last = g->target_bytes / g->sector_size * g->sector_size -
		       g->sector_size;
		ret = refs_dev_write(dev, last, buf, g->sector_size);
	}
	refs_free(buf);
	return ret;
}

/**
 * refs_wformat_mount_build() - the mount record of cluster 0x23 (F-WR-008)
 * @g: the geometry
 * @filetime: the format time as a FILETIME
 * @clus: receives one cluster (@g->cluster_size bytes)
 *
 * 3, 4, 3, 4 and u16 0x180 at +0x80, the format time at +0x90, zero at
 * +0xA0 (never mounted). F-WR-008 states the layout for 3.4 on the 4 KiB
 * volumes only; every other version and 3.4 at 64 KiB get a zero cluster
 * (the record is not checked at mount, F-WR-008, F-WR-002).
 *
 * Return: 0, -EINVAL for a missing buffer, or the error of
 * refs_wformat_geom_check().
 */
int refs_wformat_mount_build(const struct refs_wformat_geom *g, u64 filetime,
			     u8 *clus)
{
	int ret = refs_wformat_geom_check(g);

	if (ret)
		return ret;
	if (!clus)
		return -EINVAL;
	memset(clus, 0, g->cluster_size);
	if (!refs_wformat_ver_get(g->minor)->mount_record ||
	    g->cluster_size != 4096)
		return 0;
	clus[0x80] = 3;
	clus[0x81] = 4;
	clus[0x82] = 3;
	clus[0x83] = 4;
	refs_put_le16(clus + 0x84, 0x180);
	refs_put_le64(clus + 0x90, filetime);
	return 0;
}

/**
 * refs_wformat_mount_write() - write cluster 0x23
 * @dev: the target, writable
 * @g: the geometry
 * @filetime: the format time as a FILETIME
 *
 * Return: 0 or a negative errno.
 */
int refs_wformat_mount_write(struct refs_dev *dev,
			     const struct refs_wformat_geom *g, u64 filetime)
{
	struct refs_vbr v = {};
	u8 *clus;
	int ret;

	if (!dev)
		return -EINVAL;
	ret = refs_wformat_geom_check(g);
	if (ret)
		return ret;
	clus = refs_alloc(g->cluster_size);
	if (!clus)
		return -ENOMEM;
	v.cluster_size = g->cluster_size;
	v.clusters = g->clusters;
	ret = refs_wformat_mount_build(g, filetime, clus);
	if (!ret)
		ret = refs_dev_write_clusters(dev, &v, REFS_WFORMAT_MOUNT_LCN,
					      clus, 1);
	refs_free(clus);
	return ret;
}

/*
 * F-WR-107: the 16 bytes at +0x50, the GUID
 * {2b8d9c37-5bd8-4b50-9ad6-129163ca53cd}, a constant of the 3.14 driver
 */
static const u8 attest_value[16] = {
	0x37, 0x9c, 0x8d, 0x2b, 0xd8, 0x5b, 0x50, 0x4b,
	0x9a, 0xd6, 0x12, 0x91, 0x63, 0xca, 0x53, 0xcd,
};

/**
 * refs_wformat_attest_build() - the 3.14 attestation block (F-WR-107)
 * @g: the geometry; 3.14 only
 * @ids: the random values (the page value comes from the superblock GUID)
 * @clus: receives one cluster
 *
 * One block of one cluster at LCN 3: signature ATST, u32 2 at +0x04, the
 * page value at +0x0C, own LCN 3 at +0x20; the constant of F-WR-107 at
 * +0x50; u32 the cluster size, 0x70 and 0x48 at +0x60; the 0x48-byte self
 * reference at +0x70 with the checksum of the cluster size (CRC32C at 4 KiB,
 * CRC-64 at 64 KiB) over the whole cluster; u64 0 at +0xB8, u64 2 at +0xC0,
 * the rest zero.
 *
 * Return: 0, -EOPNOTSUPP on a version without the block, -EINVAL.
 */
int refs_wformat_attest_build(const struct refs_wformat_geom *g,
			      const struct refs_wformat_ids *ids, u8 *clus)
{
	int ret, type;

	ret = refs_wformat_geom_check(g);
	if (ret)
		return ret;
	if (!ids || !clus)
		return -EINVAL;
	if (!refs_wformat_ver_get(g->minor)->attest)
		return -EOPNOTSUPP;
	type = refs_wr_self_csum_type(g->cluster_size);
	if (type < 0)
		return type;
	memset(clus, 0, g->cluster_size);
	memcpy(clus + REFS_HDR_SIG_OFF, "ATST", REFS_SIG_LEN);
	refs_put_le32(clus + REFS_HDR_VERSION_OFF, ATTEST_VERSION);
	refs_put_le32(clus + REFS_HDR_VOLSIG_OFF,
		      refs_wformat_page_value(ids->sb_guid));
	refs_put_le64(clus + REFS_HDR_SELF_LCN_OFF, REFS_WFORMAT_ATTEST_LCN);
	memcpy(clus + ATTEST_VALUE, attest_value, sizeof(attest_value));
	refs_put_le32(clus + ATTEST_SIZE, g->cluster_size);
	refs_put_le32(clus + ATTEST_SIZE + 4, ATTEST_SELF);
	refs_put_le32(clus + ATTEST_SIZE + 8, ATTEST_SELF_LEN);
	refs_put_le64(clus + ATTEST_FLAGS, 0);
	refs_put_le64(clus + ATTEST_HASHED, 2);
	return refs_self_csum_seal(clus, g->cluster_size, ATTEST_SELF,
				   ATTEST_SELF_LEN, REFS_WFORMAT_ATTEST_LCN,
				   type);
}

/**
 * refs_wformat_attest_write() - write the attestation block at cluster 3
 * @dev: the target, writable
 * @g: the geometry; 3.14 only
 * @ids: the random values
 *
 * Return: 0, -EOPNOTSUPP on a version without the block, or a negative
 * errno.
 */
int refs_wformat_attest_write(struct refs_dev *dev,
			      const struct refs_wformat_geom *g,
			      const struct refs_wformat_ids *ids)
{
	struct refs_vbr v = {};
	u8 *clus;
	int ret;

	if (!dev)
		return -EINVAL;
	ret = refs_wformat_geom_check(g);
	if (ret)
		return ret;
	clus = refs_alloc(g->cluster_size);
	if (!clus)
		return -ENOMEM;
	v.cluster_size = g->cluster_size;
	v.clusters = g->clusters;
	ret = refs_wformat_attest_build(g, ids, clus);
	if (!ret)
		ret = refs_dev_write_clusters(dev, &v, REFS_WFORMAT_ATTEST_LCN,
					      clus, 1);
	refs_free(clus);
	return ret;
}
