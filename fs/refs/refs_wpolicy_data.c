// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wpolicy_data.c - the per-version table of the data writer (spec 035
 * T001, plan "Per-version differences"). No other file of the data writer
 * tests a version for these items. V = verified fact, D = driver rule.
 */
#include "refs_util.h"
#include "refs_wdata.h"
#include "refs_wver.h"

static const struct refs_wdata_policy wdata_pol[] = {
	{
		.minor = 1,		/* 3.1: F-WR-087, V */
		.resident_ok = false,		/* F-WR-087, F-REC-055, V */
		.resident_max = 0,
		.table_schema = 0x120,		/* F-V31-007, F-WR-127, V */
		.summary_form = REFS_WDATA_FORM_34,	/* F-WR-127, V */
		.element_row = false,		/* F-WR-087 (rows as 3.4), V */
		.csum_flag_4k = 0xD0,		/* F-V31-012, F-WR-087, V */
		.csum_flag_64k = 0x150,		/* F-V31-012, F-WR-087, V */
		.stream_nonres = false,		/* F-V31-010, F-V32-007, V */
		.stream_max = 131072,		/* F-V31-010, F-STRM-015, V */
		.bytes_alloc_eq_alloc = false,	/* F-WR-087 (as 3.4), V */
		.last_access_on_write = false,	/* F-WR-087 (as 3.4), V */
		.attr_refused = 0x180000,	/* F-WR-087 "3.1 only", V */
	},
	{
		.minor = 2,		/* 3.2: F-WR-087, F-V32-007, V */
		.resident_ok = false,		/* F-WR-087, F-REC-055, V */
		.resident_max = 0,
		.table_schema = 0x120,		/* F-V31-007, F-WR-127, V */
		.summary_form = REFS_WDATA_FORM_34,	/* F-WR-127, V */
		.element_row = false,		/* F-WR-087 (rows as 3.4), V */
		.csum_flag_4k = 0xD0,		/* F-V31-012, F-WR-087, V */
		.csum_flag_64k = 0x150,		/* F-V31-012, F-WR-087, V */
		.stream_nonres = false,		/* F-V31-010, F-V32-007, V */
		.stream_max = 131072,		/* F-V31-010, F-STRM-015, V */
		.bytes_alloc_eq_alloc = false,	/* F-WR-087 (as 3.4), V */
		.last_access_on_write = false,	/* F-WR-087 (as 3.4), V */
		.attr_refused = 0,	/* kept as on 3.4, V */
	},
	{
		.minor = 3,		/* 3.4's: F-WR-087, F-V32-007, V */
		.resident_ok = false,		/* F-REC-055, F-WR-057, V */
		.resident_max = 0,
		.table_schema = 0x1A0,		/* F-REC-005, V */
		.summary_form = REFS_WDATA_FORM_34,	/* F-REC-080, V */
		.element_row = false,		/* F-REC-056, V */
		.csum_flag_4k = 0xD0,		/* F-FEAT-003, V */
		.csum_flag_64k = 0x150,		/* F-FEAT-003, V */
		.stream_nonres = false,		/* F-WR-059, V */
		.stream_max = 131072,		/* F-STRM-015, F-WR-064, V */
		.bytes_alloc_eq_alloc = false,	/* F-REC-062, V */
		.last_access_on_write = false,	/* F-WR-028, V */
	},
	{
		.minor = 4,
		.resident_ok = false,		/* F-REC-055, F-WR-057, V */
		.resident_max = 0,
		.table_schema = 0x1A0,		/* F-REC-005, V */
		.summary_form = REFS_WDATA_FORM_34,	/* F-REC-080, V */
		.element_row = false,		/* F-REC-056, V */
		.csum_flag_4k = 0xD0,		/* F-FEAT-003, V */
		.csum_flag_64k = 0x150,		/* F-FEAT-003, V */
		.stream_nonres = false,		/* F-WR-059, V */
		.stream_max = 131072,		/* F-STRM-015, F-WR-064, V */
		.bytes_alloc_eq_alloc = false,	/* F-REC-062, V */
		.last_access_on_write = false,	/* F-WR-028, V */
	},
	{
		.minor = 7,
		.resident_ok = false,		/* F-REC-055, F-WR-057, V */
		.resident_max = 0,
		.table_schema = 0x1A0,		/* F-REC-005, V */
		.summary_form = REFS_WDATA_FORM_37,	/* F-REC-080, V */
		.element_row = true,		/* F-REC-056, V */
		.csum_flag_4k = 0xD0,		/* F-FEAT-003, V */
		.csum_flag_64k = 0x150,		/* F-FEAT-003, V */
		.stream_nonres = false,		/* F-WR-059, V */
		.stream_max = 131072,		/* F-STRM-015, F-WR-064, V */
		.bytes_alloc_eq_alloc = true,	/* F-REC-062, V */
		.last_access_on_write = false,	/* F-WR-028, V */
	},
	{
		.minor = 14,
		.resident_ok = true,		/* F-WR-057, V */
		.resident_max = 2047,		/* F-WR-057, F-STRM-018, V */
		.table_schema = 0x200,		/* F-REC-005, V */
		.summary_form = REFS_WDATA_FORM_37,	/* F-REC-080, V */
		.element_row = true,		/* F-REC-056, V */
		.csum_flag_4k = 0xD0,		/* F-FEAT-003, V */
		.csum_flag_64k = 0xD0,		/* F-FEAT-003, V */
		.stream_nonres = true,		/* F-WR-059, V */
		.stream_max = 0,		/* no limit at 200,000, F-WR-064, V */
		.bytes_alloc_eq_alloc = true,	/* F-REC-062, V */
		.last_access_on_write = true,	/* F-WR-028, V */
	},
	{
		.minor = REFS_WVER_11,		/* spec 057, FR-036, FR-037 */
		.resident_ok = false,		/* F-V1X-017, V */
		.resident_max = 0,
		.table_schema = 0x120,		/* F-V1X-016, V */
		.summary_form = REFS_WDATA_FORM_34,	/* F-V1X-037, V */
		.element_row = false,		/* F-V1X-046, V */
		/* no row flag on 1.x: how the extent map marks checksums */
		.csum_flag_4k = 0x150,
		.csum_flag_64k = 0x150,
		.stream_nonres = false,		/* F-V1X-021, F-V1X-039, V */
		.stream_max = 131072,		/* none made, FR-042; as 1.2 */
		.bytes_alloc_eq_alloc = false,	/* F-V1X-046 (f), V */
		.last_access_on_write = false,	/* F-WR-091 (as 3.4), V */
		.attr_refused = 0x180000,	/* 057 FR-043, F-WR-092, C */
		.no_streams = true,		/* F-V1X-025 (e), V */
	},
	{
		.minor = REFS_WVER_12,		/* as 1.1, with named streams */
		.resident_ok = false,		/* F-V1X-017, V */
		.resident_max = 0,
		.table_schema = 0x120,		/* F-V1X-016, V */
		.summary_form = REFS_WDATA_FORM_34,	/* F-V1X-037, V */
		.element_row = false,		/* F-V1X-046, V */
		/* no row flag on 1.x: how the extent map marks checksums */
		.csum_flag_4k = 0x150,
		.csum_flag_64k = 0x150,
		.stream_nonres = false,		/* F-V1X-021, F-V1X-039, V */
		.stream_max = 131072,		/* F-V1X-045 (c), V */
		.bytes_alloc_eq_alloc = false,	/* F-V1X-046 (f), V */
		.last_access_on_write = false,	/* F-WR-091 (as 3.4), V */
		.attr_refused = 0x180000,	/* 057 FR-043, F-WR-091, V */
		.sparse_clear = true,		/* F-V1X-052 (b), V; 1.1 refuses */
	},
};

/**
 * refs_wdata_policy_get() - the data writer's table entry of a version
 * @vkey: version key (refs_wver_key())
 * @out: set to the entry
 *
 * Return: 0, or -EOPNOTSUPP for any version but 1.1, 1.2, 3.1, 3.2, 3.3,
 * 3.4, 3.7 and 3.14 (035 FR-002, spec 046, spec 057).
 */
int refs_wdata_policy_get(u8 vkey, const struct refs_wdata_policy **out)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(wdata_pol); i++) {
		if (wdata_pol[i].minor == vkey) {
			*out = &wdata_pol[i];
			return 0;
		}
	}
	return -EOPNOTSUPP;
}

/**
 * refs_wdata_policy_3x() - refs_wdata_policy_get() for what builds or changes
 *	attribute rows and summaries in the form of 3.x
 * @vkey: version key (refs_wver_key())
 * @out: set to the entry
 *
 * The rows of 1.x have a form of their own (refs_w1x_ext.c, spec 057).
 *
 * Return: 0, or -EOPNOTSUPP, for 1.x too.
 */
int refs_wdata_policy_3x(u8 vkey, const struct refs_wdata_policy **out)
{
	return refs_wver_rf1x(vkey) ? -EOPNOTSUPP :
				      refs_wdata_policy_get(vkey, out);
}
