// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wpolicy_feat.c - the per-version table of the 2.4 feature writers
 * (spec 050 T001, spec 052 T001, spec 053 T001, spec 055 T001). No other
 * file of the writer tests a version for these items. V = verified fact,
 * "owner" = an owner decision, "ours" = a writer choice the facts leave
 * open.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 */
#include "refs_util.h"
#include "refs_wpolicy_feat.h"

static const struct refs_wpolicy_feat feat_pol[] = {
	{
		.minor = 4,
		.ea_write = false,	/* F-WR-080, V: EA calls refused */
		.ea_wsl = false,	/* no EAs (F-WR-080) */
		.rc_flags = false,	/* no deduplication (F-WR-081, V) */
		.rc_flag_dec = false,	/* owner, O-1 not taken */
		.rc_alloc_skip = false,	/* no flag bits to skip */
		.snap_write = false,	/* no snapshots on 3.4, F-WR-076, V */
		.tomb_flags = 0,
		.tomb_lcn = REFS_WFEAT_TOMB_NONE,
		.cz_write = false,	/* compression needs 3.8, F-FEAT-052, V */
		.cz_free_known = false,
		.efs_write = false,	/* no EFS on 3.4, F-WR-084, V */
		.rp_file_move = true,	/* the record moves whole, F-WR-026 */
		.rp_delete = true,	/* +0x50 back to 0, F-WR-134 R-1 (b') */
	},
	{
		.minor = 7,
		.ea_write = false,	/* F-WR-080, V: EA calls refused */
		.ea_wsl = false,	/* no EAs (F-WR-080) */
		.rc_flags = false,	/* no deduplication (F-WR-081, V) */
		.rc_flag_dec = false,	/* owner, O-1 not taken */
		.rc_alloc_skip = false,	/* no flag bits to skip */
		.snap_write = true,	/* F-WR-076, F-FEAT-060, V */
		.tomb_flags = 0x58,	/* F-FEAT-061, V */
		.tomb_lcn = REFS_WFEAT_TOMB_LOWER,	/* F-FEAT-061, F-WR-035, V */
		.cz_write = false,	/* compression needs 3.8, F-FEAT-052, V */
		.cz_free_known = false,
		.efs_write = false,	/* no EFS on 3.7, F-WR-084, V */
		.rp_file_move = true,	/* reference 0x420 + tag, F-WR-134 R-6 */
		.rp_delete = true,	/* +0x50 back to 0, F-WR-134 R-1 (b') */
	},
	{
		.minor = 14,
		.ea_write = true,	/* F-WR-080, F-FEAT-054 to 057, V */
		.ea_wsl = true,		/* owner 2026-12-11; F-FEAT-058 V */
		.rc_flags = true,	/* F-WR-046, F-WR-081, V */
		.rc_flag_dec = false,	/* owner, O-1 not taken */
		.rc_alloc_skip = true,	/* owner, O-2; ours */
		.snap_write = true,	/* F-WR-076, F-FEAT-060, V */
		.tomb_flags = 0x48,	/* F-FEAT-061, V */
		.tomb_lcn = REFS_WFEAT_TOMB_START_VCN,	/* F-FEAT-061, V */
		.cz_write = true,	/* F-WR-083 (1), (4), V */
		.cz_free_known = true,	/* F-WR-083 (1) C-1, V (EXP-456) */
		.efs_write = true,	/* F-FEAT-038, F-WR-084, V */
		.rp_file_move = true,	/* reference 0x420 + tag, F-WR-134 R-6 */
		.rp_delete = true,	/* F-WR-074, F-REC-020: no +0x50 tag */
	},
};

/**
 * refs_wpolicy_feat_get() - the 2.4 feature rules of a version
 * @minor: minor version of the volume
 * @out: set to the entry
 *
 * Return: 0, or -EOPNOTSUPP for any version but 3.4, 3.7 and 3.14.
 */
int refs_wpolicy_feat_get(u8 minor, const struct refs_wpolicy_feat **out)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(feat_pol); i++) {
		if (feat_pol[i].minor == minor) {
			*out = &feat_pol[i];
			return 0;
		}
	}
	return -EOPNOTSUPP;
}
