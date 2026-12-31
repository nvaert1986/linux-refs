// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wpolicy_ns.c - the per-version table of the namespace writer (spec
 * 034 T001, plan "Per-version differences"). No other file of the writer
 * tests a version for these items. V = verified fact.
 */
#include "refs_format.h"
#include "refs_util.h"
#include "refs_vbr.h"
#include "refs_wns.h"
#include "refs_wver.h"

static const struct refs_wns_policy wns_pol[] = {
	{
		.minor = 1,		/* 3.1: 3.4's rows, F-WR-087, V */
		.file_schema = 0x110,		/* F-V31-006, F-WR-087, V */
		.dir_schema = 0x170,		/* F-V31-006, F-WR-087, V */
		.stream_schema = 0x120,		/* F-V31-007, F-WR-127, V */
		.file_rec_len = 400,		/* F-WR-087 byte map, V */
		.dir_rec_len = 400,		/* F-WR-087 W-2 part, V */
		.ref_row_len = 72,		/* F-WR-087 (rows as 3.4), V */
		.i30_len = 148,			/* F-WR-087 (rows as 3.4), V */
		.name_attr = 0x38,		/* F-WR-087 (rows as 3.4), V */
		.hard_links = false,		/* F-WR-087 (q06x link step), V */
		.move_form = REFS_WNS_MOVE_RECORD,	/* F-WR-087 W-4, V */
		.rmdir_keep = REFS_WNS_KEEP_OBJ_PC,	/* F-WR-131 W-4b, V */
		.rec_counter = true,		/* F-WR-087 (as 3.4), V */
		.first_file = 1,		/* F-WR-087 (as 3.4), V */
		.resident_empty = false,	/* F-WR-087 byte map, V */
		.case_sensitive = false,	/* F-WR-087 (as 3.4), V */
	},
	{
		.minor = 2,		/* 3.2: as 3.1, F-WR-087, V */
		.file_schema = 0x110,		/* F-V31-006, F-WR-087, V */
		.dir_schema = 0x170,		/* F-V31-006, F-WR-087, V */
		.stream_schema = 0x120,		/* F-V31-007, F-WR-127, V */
		.file_rec_len = 400,		/* F-WR-087 byte map, V */
		.dir_rec_len = 400,		/* F-WR-087 W-2 part, V */
		.ref_row_len = 72,		/* F-WR-087 (rows as 3.4), V */
		.i30_len = 148,			/* F-WR-087 (rows as 3.4), V */
		.name_attr = 0x38,		/* F-WR-087 (rows as 3.4), V */
		.hard_links = false,		/* F-WR-087 (q06x link step), V */
		.move_form = REFS_WNS_MOVE_RECORD,	/* F-WR-087 W-4, V */
		.rmdir_keep = REFS_WNS_KEEP_OBJ_PC,	/* F-WR-131 W-4b, V */
		.rec_counter = true,		/* F-WR-087 (as 3.4), V */
		.first_file = 1,		/* F-WR-087 (as 3.4), V */
		.resident_empty = false,	/* F-WR-087 byte map, V */
		.case_sensitive = false,	/* F-WR-087 (as 3.4), V */
	},
	{
		.minor = 3,		/* 3.4's: F-WR-127, F-WR-087, V */
		.file_schema = 0x180,		/* F-REC-003, V */
		.dir_schema = 0x190,		/* F-REC-004, V */
		.stream_schema = 0x1A0,		/* F-REC-005, V */
		.file_rec_len = 640,		/* F-WR-095, V */
		.dir_rec_len = 640,		/* F-WR-095, V */
		.ref_row_len = 72,		/* F-NS-017, V */
		.i30_len = 148,			/* F-WR-043, V */
		.name_attr = 0x38,		/* F-WR-043, V */
		.hard_links = false,		/* F-WR-055, V */
		.move_form = REFS_WNS_MOVE_RECORD,	/* F-WR-026, V */
		.rmdir_keep = REFS_WNS_KEEP_OBJ_PC,	/* F-WR-114, V */
		.rec_counter = true,		/* F-WR-026, V */
		.first_file = 1,		/* F-WR-026, V */
		.resident_empty = false,	/* F-WR-095, V */
		.case_sensitive = false,	/* F-NS-024, V */
		.dir_two_level = true,		/* as 3.4: F-WR-127, V */
	},
	{
		.minor = 4,
		.file_schema = 0x180,		/* F-REC-003, V */
		.dir_schema = 0x190,		/* F-REC-004, V */
		.stream_schema = 0x1A0,		/* F-REC-005, V */
		.file_rec_len = 640,		/* F-WR-095, V */
		.dir_rec_len = 640,		/* F-WR-095, V */
		.ref_row_len = 72,		/* F-NS-017, V */
		.i30_len = 148,			/* F-WR-043, V */
		.name_attr = 0x38,		/* F-WR-043, V */
		.hard_links = false,		/* F-WR-055, V */
		.move_form = REFS_WNS_MOVE_RECORD,	/* F-WR-026, V */
		.rmdir_keep = REFS_WNS_KEEP_OBJ_PC,	/* F-WR-114, V */
		.rec_counter = true,		/* F-WR-026, V */
		.first_file = 1,		/* F-WR-026, V */
		.resident_empty = false,	/* F-WR-095, V */
		.case_sensitive = false,	/* F-NS-024, V */
		.reparse_create = true,		/* F-WR-134, V */
		.rp_two_level = true,		/* F-WR-134 R-10, R-11, V */
		.rp_dir_two_level = true,	/* F-WR-134 R-12, V */
		.dir_two_level = true,		/* F-REC-008, F-WR-095, V */
	},
	{
		.minor = 7,
		.file_schema = 0x1C0,		/* F-REC-003, V */
		.dir_schema = 0x1D0,		/* F-REC-004, V */
		.stream_schema = 0x1A0,		/* F-REC-005, V */
		.file_rec_len = 800,		/* F-WR-095, V */
		.dir_rec_len = 640,		/* F-WR-095, V */
		.ref_row_len = 72,		/* F-NS-017, V */
		.i30_len = 140,			/* F-WR-043, V */
		.name_attr = 0x39,		/* F-WR-043, V */
		.hard_links = true,		/* F-WR-055, V */
		.move_form = REFS_WNS_MOVE_0X40,	/* F-WR-026, V */
		.rmdir_keep = REFS_WNS_KEEP_OBJ,	/* F-WR-114, V */
		.rec_counter = true,		/* F-WR-026, V */
		.first_file = 2,		/* F-WR-026, V */
		.resident_empty = false,	/* F-WR-095, V */
		.case_sensitive = false,	/* F-NS-024, V */
		.reparse_create = true,		/* F-WR-134, V */
		.rp_two_level = true,		/* F-WR-134 R-10, R-11, V */
		.rp_dir_two_level = true,	/* F-WR-134 R-12, F-WR-138, H */
		.dir_two_level = true,		/* F-WR-138, V */
	},
	{
		.minor = 14,
		.file_schema = 0x1E0,		/* F-REC-003, V */
		.dir_schema = 0x1F0,		/* F-REC-004, V */
		.stream_schema = 0x200,		/* F-REC-005, V */
		.file_rec_len = 0,		/* fit to size, F-WR-095, V */
		.dir_rec_len = 0,		/* fit to size, F-WR-095, V */
		.ref_row_len = 84,		/* F-NS-017, V */
		.i30_len = 140,			/* F-WR-043, V */
		.name_attr = 0x39,		/* F-WR-043, V */
		.hard_links = true,		/* F-WR-055, V */
		.move_form = REFS_WNS_MOVE_0X40,	/* F-WR-026, V */
		.rmdir_keep = REFS_WNS_KEEP_OBJ,	/* F-WR-114, V */
		.rec_counter = false,		/* +0x58 is 0, F-WR-026, V */
		.first_file = 2,		/* F-WR-026, V */
		.resident_empty = true,		/* F-WR-095, V */
		.case_sensitive = true,		/* F-NS-024, V */
		.reparse_create = true,		/* F-WR-134, V */
		.rp_two_level = false,	/* R-10, R-11 state 3.4, 3.7 */
	},
};

/**
 * refs_wns_policy_get() - the namespace writer's table entry of a version
 * @vkey: version key (refs_wver_key())
 * @out: set to the entry
 *
 * Return: 0, or -EOPNOTSUPP for any version but 3.1, 3.2, 3.3, 3.4, 3.7 and
 * 3.14 (034 FR-002, spec 046).
 */
int refs_wns_policy_get(u8 vkey, const struct refs_wns_policy **out)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(wns_pol); i++) {
		if (wns_pol[i].minor == vkey) {
			*out = &wns_pol[i];
			return 0;
		}
	}
	return -EOPNOTSUPP;
}

/*
 * A 3.4 volume upgraded to 3.7 (Server 2022) or 3.14 (Server 2025) keeps
 * 3.4's move, delete and replace rules and refuses hard links (F-WR-125,
 * V); its records and tables are the version's (F-REC-083), but a
 * folder's name row stays 3.4's 0x38 row (F-WR-125 Q-107 (1)), so only
 * these four entries differ from the version's own
 */
static const struct refs_wns_policy wns_pol_up34[] = {
	{
		.minor = 7,
		.file_schema = 0x1C0,		/* F-REC-003, V */
		.dir_schema = 0x1D0,		/* F-REC-004, V */
		.stream_schema = 0x1A0,		/* F-REC-005, V */
		.file_rec_len = 800,		/* F-WR-095, V */
		.dir_rec_len = 640,		/* F-WR-095, V */
		.ref_row_len = 72,		/* F-NS-017, V */
		.i30_len = 140,			/* F-WR-043, V */
		.name_attr = 0x38,		/* F-WR-125 Q-107, V */
		.hard_links = false,		/* F-WR-125, V */
		.move_form = REFS_WNS_MOVE_RECORD,	/* F-WR-125, V */
		.rmdir_keep = REFS_WNS_KEEP_OBJ_PC,	/* F-WR-125, V */
		.rec_counter = true,		/* F-WR-026, V */
		.first_file = 2,		/* F-WR-026, V */
		.resident_empty = false,	/* F-WR-095, V */
		.case_sensitive = false,	/* F-NS-024, V */
		.reparse_create = true,		/* F-WR-134, V */
		.rp_two_level = false,	/* not stated (R-10, R-11) */
		.rp_dir_two_level = true,	/* as 3.4 and 3.7, H */
		.dir_two_level = true,		/* F-WR-138, H */
	},
	{
		.minor = 14,
		.file_schema = 0x1E0,		/* F-REC-003, V */
		.dir_schema = 0x1F0,		/* F-REC-004, V */
		.stream_schema = 0x200,		/* F-REC-005, V */
		.file_rec_len = 0,		/* fit to size, F-WR-095, V */
		.dir_rec_len = 0,		/* fit to size, F-WR-095, V */
		.ref_row_len = 84,		/* F-NS-017, V */
		.i30_len = 140,			/* F-WR-043, V */
		.name_attr = 0x38,		/* F-WR-125 Q-107, V */
		.hard_links = false,		/* F-WR-125, V */
		.move_form = REFS_WNS_MOVE_RECORD,	/* F-WR-125, V */
		.rmdir_keep = REFS_WNS_KEEP_OBJ_PC,	/* F-WR-125, V */
		.rec_counter = false,		/* +0x58 is 0, F-WR-026, V */
		.first_file = 2,		/* F-WR-026, V */
		.resident_empty = true,		/* F-WR-095, V */
		.case_sensitive = true,		/* F-NS-024, V */
		.reparse_create = true,		/* F-WR-134, V */
		.rp_two_level = false,	/* not stated (R-10, R-11) */
	},
};

/**
 * refs_wns_rules34() - does the volume follow 3.4's namespace rules
 * @v: its boot sector
 *
 * 3.4, and a 3.4 volume upgraded to 3.7 or 3.14: boot sector flag 0x20
 * clear (F-VBR-022, F-WR-125: the version bytes say 3.7 or 3.14, the flag
 * stays as 3.4 had it).
 *
 * Return: true for form-1 moves, no hard links.
 */
bool refs_wns_rules34(const struct refs_vbr *v)
{
	return refs_wver_rf34(refs_wver_key(v)) || !(v->flags & REFS_VBR_FLAG_LINKS);
}

/**
 * refs_wns_new_name_1x() - may a new name on 1.x have any code unit
 * @vkey: version key (refs_wver_key())
 *
 * Server 2012 R2 lists and does not open many names with a unit of
 * refs_wname_lower_pair() (F-V1X-057 (d)); Server 2012 has no such fault, they
 * are ordinary names there. Names that exist are used on both (spec 057
 * FR-034; the owner's choice, Open 8).
 *
 * Return: false when a name with one of them is not made.
 */
bool refs_wns_new_name_1x(u8 vkey)
{
	return vkey == REFS_WVER_11;
}

/**
 * refs_wns_pc_1x() - does a 1.x folder have a parent-child row
 * @vkey: version key (refs_wver_key())
 *
 * Return: true on 1.2; 1.1 never writes that table (F-V1X-047 (b)).
 */
bool refs_wns_pc_1x(u8 vkey)
{
	return vkey == REFS_WVER_12;
}

/* The flags word a 3.7 volume keeps when upgraded to 3.14 (F-WR-126) */
#define WNS_VBR_UP37		0x26

/**
 * refs_wns_up37() - is the volume a 3.7 volume upgraded to 3.14
 * @v: its boot sector
 *
 * Server 2025's upgrade of a 3.7 volume, and refs-upgrade's (spec 043
 * U3), keep 3.7's flags word 0x26 on the 3.14 volume; a 3.14 format has
 * 0x66 (F-WR-010) and a 3.4 source keeps 0x06 (F-WR-125; F-WR-126 G-10:
 * "a native 3.7 source ends with 0x26"). Which checkpoint flags and log
 * form go with it: refs_wgate_path().
 *
 * Return: true for such a volume.
 */
bool refs_wns_up37(const struct refs_vbr *v)
{
	return refs_wver_key(v) == 14 && v->flags == WNS_VBR_UP37;
}

/**
 * refs_wns_old_forms() - may the volume hold old-form file and directory
 *	records the writer converts before it changes them (spec 045)
 * @v: its boot sector
 *
 * A 3.4 volume upgraded to 3.7 or 3.14 (refs_wns_rules34()) and a 3.7
 * volume upgraded to 3.14 (refs_wns_up37()): an upgrade converts no record
 * nobody opened (F-WR-126), so their records may still have the source's
 * form (F-WR-129).
 *
 * Return: true for such a volume.
 */
bool refs_wns_old_forms(const struct refs_vbr *v)
{
	return ((refs_wver_key(v) == 7 || refs_wver_key(v) == 14) && refs_wns_rules34(v)) ||
	       refs_wns_up37(v);
}

/**
 * refs_wns_policy_vbr() - the namespace policy of a volume
 * @v: its boot sector
 * @out: the policy
 *
 * The version's (refs_wns_policy_get()); on a 3.4 volume upgraded to 3.7
 * or 3.14 (refs_wns_rules34()) the version's with 3.4's moves, rmdir and
 * no hard links (F-WR-125).
 *
 * Return: 0, -EOPNOTSUPP for a version without a policy.
 */
int refs_wns_policy_vbr(const struct refs_vbr *v,
			const struct refs_wns_policy **out)
{
	u32 i;

	if (refs_wver_rf34(refs_wver_key(v)) || !refs_wns_rules34(v))
		return refs_wns_policy_get(refs_wver_key(v), out);
	for (i = 0; i < ARRAY_SIZE(wns_pol_up34); i++) {
		if (wns_pol_up34[i].minor == refs_wver_key(v)) {
			*out = &wns_pol_up34[i];
			return 0;
		}
	}
	return -EOPNOTSUPP;
}
