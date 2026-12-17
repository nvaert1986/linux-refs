/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wformat.h - what format writes outside the trees (spec 040 part F):
 * the VBR and its copy in the volume's last sector, the three superblocks,
 * the zeroed clusters at the start of the volume and the last sector of
 * the target, the mount record at cluster 0x23 and the Server 2025
 * attestation block at cluster 3 (F-WR-066, F-WR-071, F-VBR-*, F-SUPB-*).
 *
 * The per-version fixed values (VBR flags, checksum type, reference size)
 * live here once: the content tables of mkfs read them from this file.
 */
#ifndef REFS_WFORMAT_H
#define REFS_WFORMAT_H

#include "refs_shim.h"

/* The last clusters before the volume's end hold the backup superblocks */
#define REFS_WFORMAT_SUPB_COPIES	3
/* The first clusters format zeroes: 1 to 0x1D (F-WR-071) */
#define REFS_WFORMAT_ZERO_FIRST		1
#define REFS_WFORMAT_ZERO_LAST		0x1D
/* The attestation block of 3.14 (F-WR-071, F-WR-107) */
#define REFS_WFORMAT_ATTEST_LCN		3
/* The mount record (F-WR-008) */
#define REFS_WFORMAT_MOUNT_LCN		0x23

/**
 * struct refs_wformat_ver - the fixed values format gives one version
 * @minor: 4, 7 or 14
 * @vbr_flags: VBR +0x2C: 0x06 on 3.4, 0x26 on 3.7, 0x66 on 3.14
 *	(F-VBR-020 to F-VBR-024, F-WR-010)
 * @vbr_csum_type: VBR +0x2A: 0 on 3.4 and 3.7, 2 (CRC-64) on 3.14
 *	(F-VBR-012)
 * @vbr_guid: the VBR holds a GUID at +0x48 (3.14 only, F-VBR-017)
 * @supb_ref_len: length of the superblock's self reference: 0x68 on 3.4
 *	and 3.7, 0x30 on 3.14 (F-SUPB-013, F-CSUM-008)
 * @attest: a 3.14 volume has the attestation block (F-WR-071)
 * @mount_record: the mount record's layout is known (3.4 only, F-WR-008)
 */
struct refs_wformat_ver {
	u8 minor;
	u32 vbr_flags;
	u16 vbr_csum_type;
	bool vbr_guid;
	u32 supb_ref_len;
	bool attest;
	bool mount_record;
};

/**
 * struct refs_wformat_geom - the volume being formatted
 * @minor: 4, 7 or 14
 * @sector_size: 512 or 4096 (F-WR-066: the layout is the same, only the
 *	two VBR sector fields differ)
 * @cluster_size: 4096 or 65536
 * @clusters: the volume's clusters, whole containers (F-WR-066)
 * @target_bytes: the target's size in bytes, at least the volume's; the
 *	tail beyond the volume is not formatted, only its last sector is
 *	zeroed (F-WR-071)
 * @ckpt: the two checkpoint LCNs (F-SUPB-014)
 */
struct refs_wformat_geom {
	u8 minor;
	u32 sector_size;
	u32 cluster_size;
	u64 clusters;
	u64 target_bytes;
	u64 ckpt[2];
};

/**
 * struct refs_wformat_ids - the random values of a format (F-WR-079)
 * @serial: VBR serial number, +0x38 (F-VBR-015)
 * @vbr_guid: VBR +0x48, used on 3.14 only
 * @sb_guid: the volume GUID of the superblock, +0x50 (F-SUPB-007)
 *
 * The per-page value at +0x0C is not drawn: it is the XOR of the four
 * words of @sb_guid (refs_wformat_page_value()).
 */
struct refs_wformat_ids {
	u64 serial;
	u8 vbr_guid[16];
	u8 sb_guid[16];
};

const struct refs_wformat_ver *refs_wformat_ver_get(u8 minor);
u32 refs_wformat_page_value(const u8 guid[16]);
int refs_wformat_geom_check(const struct refs_wformat_geom *g);

int refs_wformat_vbr_build(const struct refs_wformat_geom *g,
			   const struct refs_wformat_ids *ids, u8 *sector);
int refs_wformat_vbr_write(struct refs_dev *dev,
			   const struct refs_wformat_geom *g,
			   const struct refs_wformat_ids *ids);
int refs_wformat_vbr_minor(u8 *sector, u32 sector_size, u8 minor);
int refs_wformat_vbr_upgrade(u8 *sector, u32 sector_size, u8 minor,
			     u64 cont_size);
int refs_wformat_supb_build(const struct refs_wformat_geom *g,
			    const struct refs_wformat_ids *ids, u64 lcn,
			    u8 *clus);
int refs_wformat_supb_write(struct refs_dev *dev,
			    const struct refs_wformat_geom *g,
			    const struct refs_wformat_ids *ids);
int refs_wformat_zero(struct refs_dev *dev, const struct refs_wformat_geom *g);
int refs_wformat_mount_build(const struct refs_wformat_geom *g, u64 filetime,
			     u8 *clus);
int refs_wformat_mount_write(struct refs_dev *dev,
			     const struct refs_wformat_geom *g, u64 filetime);
int refs_wformat_attest_build(const struct refs_wformat_geom *g,
			      const struct refs_wformat_ids *ids, u8 *clus);
int refs_wformat_attest_write(struct refs_dev *dev,
			      const struct refs_wformat_geom *g,
			      const struct refs_wformat_ids *ids);

#endif /* REFS_WFORMAT_H */
