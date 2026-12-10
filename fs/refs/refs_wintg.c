// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wintg.c - the integrity digests of file data (spec 035 T020, FR-020):
 * one digest per unit of a run's clusters as stored, including the bytes
 * past the end of the file in the last cluster (F-FEAT-008); CRC-32C per
 * 4 KiB unit with 4-byte digests on 4 KiB clusters (F-FEAT-006,
 * F-CSUM-009), CRC-64/NVME per 16 KiB unit with 8-byte digests on 64 KiB
 * clusters (F-FEAT-007, F-CSUM-010); the geometry comes from
 * refs_wext_geom_get() (F-FEAT-031). V = verified fact.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 */
#include "refs_crc.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_util.h"
#include "refs_wext.h"
#include "refs_wintg.h"

/**
 * refs_wintg_digests() - the digests of whole clusters
 * @g: the volume's checksum geometry
 * @data: @ncl clusters, as they are (or will be) stored
 * @ncl: clusters
 * @out: gets @ncl x units per cluster digests, little-endian, in order
 *
 * Return: 0, or -EINVAL for a geometry without a known digest.
 */
int refs_wintg_digests(const struct refs_wext_geom *g, const u8 *data,
		       u32 ncl, u8 *out)
{
	u64 units, i;

	if (!g || !g->unit || (!data && ncl) || (!out && ncl))
		return -EINVAL;
	units = (u64)ncl * g->units_per_cluster;
	for (i = 0; i < units; i++) {
		const u8 *u = data + i * g->unit;

		if (g->csum_type == REFS_CSUM_CRC32C && g->dsize == 4)
			refs_put_le32(out + i * 4, refs_crc32c(u, g->unit));
		else if (g->csum_type == REFS_CSUM_CRC64 && g->dsize == 8)
			refs_put_le64(out + i * 8, refs_crc64_nvme(u, g->unit));
		else
			return -EINVAL;
	}
	return 0;
}

/**
 * refs_wintg_verify() - do clusters match their digests
 * @g: the volume's checksum geometry
 * @data: @ncl clusters as read
 * @ncl: clusters
 * @dig: their stored digests
 *
 * Before a part of a unit is rewritten its digest is checked (FR-021,
 * F-WR-052): a mismatch is an I/O error and nothing is written.
 *
 * Return: 0, -EIO on a mismatch, -EINVAL for a bad geometry.
 */
int refs_wintg_verify(const struct refs_wext_geom *g, const u8 *data, u32 ncl,
		      const u8 *dig)
{
	u8 d[8];
	u64 units, i;
	int ret;

	if (!g || !g->unit || g->dsize > sizeof(d) || (ncl && (!data || !dig)))
		return -EINVAL;
	units = (u64)ncl * g->units_per_cluster;
	/* one unit at a time, so a mismatch costs no buffer */
	for (i = 0; i < units; i++) {
		if (g->csum_type == REFS_CSUM_CRC32C && g->dsize == 4)
			refs_put_le32(d, refs_crc32c(data + i * g->unit, g->unit));
		else if (g->csum_type == REFS_CSUM_CRC64 && g->dsize == 8)
			refs_put_le64(d, refs_crc64_nvme(data + i * g->unit,
							 g->unit));
		else
			return -EINVAL;
		ret = memcmp(d, dig + i * g->dsize, g->dsize) ? -EIO : 0;
		if (ret)
			return ret;
	}
	return 0;
}
