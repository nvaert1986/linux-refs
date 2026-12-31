// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wpolicy_obj.c - the object rules of each version (spec 033 T001): the
 * one table the ID, number, row and format code reads; no other file tests
 * the version. Every entry names its class: V (seen on Windows images),
 * D (the driver's rule), H (a hypothesis the code guards).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Choices of this table that no fact states (the facts leave them open):
 *  - id_floor 0x700 on 3.4 as well: F-WR-039 gives 0x700 or the highest
 *    existing ID of 0x700 and above, whichever is larger, as the rule (V
 *    for the floor and the first ID 0x701, H that 3.4 derives it at mount);
 *  - there is no "first counter" entry: the counter of the root directory
 *    right after format is 1 on every version (Q-094 (4); fmt_ctr_600), so a
 *    first number of 1 (3.4) and 2 (3.7, 3.14) follows from F-WR-026, and
 *    refs_wids_next_file() refuses a counter of 0;
 *  - the format set lists the objects of F-WR-068 in ID order: the order is
 *    ours (the table is ordered by key anyway); the system files of 0x520
 *    are the file numbers of F-WR-069, in key order;
 *  - which objects have a payload at format: the two directories 0x520 and
 *    0x600 (F-OBJ-011, F-OBJ-012, Q-094 (4)); every other row is plain.
 */
#include "refs_wobj.h"
#include "refs_wver.h"

/* Objects after format (V, F-WR-068); 0x30 and 0x40 only on 3.14 */
static const u64 fmt_ids_34[] = {
	0x7, 0x8, 0x9, 0xA, 0xD, 0x500, 0x501, 0x520, 0x530, 0x540, 0x541,
	0x600,
};

static const u64 fmt_ids_314[] = {
	0x7, 0x8, 0x9, 0xA, 0xD, 0x30, 0x40, 0x500, 0x501, 0x520, 0x530,
	0x540, 0x541, 0x600,
};

/* The system files of 0x520 on 3.4 and 3.7 (V, F-WR-069) */
static const u64 sysfiles_34[] = { 0x100, 0x200, 0x400 };

static const struct refs_wobj_policy refs_wobj_pol[] = {
	{
		.minor = 1,			/* 3.1 as 3.4: F-WR-087, F-WR-089, V */
		.id_rule = REFS_WID_FROM_TABLE,		/* H, F-WR-039 */
		.ctr_rule = REFS_WCTR_NEXT,		/* V, F-WR-026 */
		.id_floor = REFS_WOBJ_ID_FLOOR,		/* V, F-WR-039 */
		.val_len_payload = 248,			/* V, F-OBJ-012 */
		.val_len_plain = 240,
		.payload_off = 0xC8,			/* V, F-OBJ-007 */
		.rec_counter = true,			/* V, F-WR-026 */
		.root_fields = false,			/* V, F-WR-039 */
		.fmt_ids = fmt_ids_34,
		.nfmt = ARRAY_SIZE(fmt_ids_34),
		.fmt_sysfiles = sysfiles_34,
		.nsysfiles = ARRAY_SIZE(sysfiles_34),
		.fmt_last_id = 0,			/* V, Q-094 (4) */
		.fmt_one = 0,
		.fmt_off70 = { true, 0xC },
		.fmt_ctr_520 = { true, 0x500 },
		.fmt_ctr_600 = { true, 1 },
	},
	{
		.minor = 2,			/* 3.2 as 3.4: F-WR-087, F-WR-089, V */
		.id_rule = REFS_WID_FROM_TABLE,		/* H, F-WR-039 */
		.ctr_rule = REFS_WCTR_NEXT,		/* V, F-WR-026 */
		.id_floor = REFS_WOBJ_ID_FLOOR,		/* V, F-WR-039 */
		.val_len_payload = 248,			/* V, F-OBJ-012 */
		.val_len_plain = 240,
		.payload_off = 0xC8,			/* V, F-OBJ-007 */
		.rec_counter = true,			/* V, F-WR-026 */
		.root_fields = false,			/* V, F-WR-039 */
		.fmt_ids = fmt_ids_34,
		.nfmt = ARRAY_SIZE(fmt_ids_34),
		.fmt_sysfiles = sysfiles_34,
		.nsysfiles = ARRAY_SIZE(sysfiles_34),
		.fmt_last_id = 0,			/* V, Q-094 (4) */
		.fmt_one = 0,
		.fmt_off70 = { true, 0xC },
		.fmt_ctr_520 = { true, 0x500 },
		.fmt_ctr_600 = { true, 1 },
	},
	{
		.minor = 3,			/* as 3.4: F-WR-087, F-WR-089, V */
		.id_rule = REFS_WID_FROM_TABLE,		/* H, F-WR-039 */
		.ctr_rule = REFS_WCTR_NEXT,		/* V, F-WR-026 */
		.id_floor = REFS_WOBJ_ID_FLOOR,		/* V, F-WR-039 */
		.val_len_payload = 248,			/* V, F-OBJ-012 */
		.val_len_plain = 240,
		.payload_off = 0xC8,			/* V, F-OBJ-007 */
		.rec_counter = true,			/* V, F-WR-026 */
		.root_fields = false,			/* V, F-WR-039 */
		.fmt_ids = fmt_ids_34,
		.nfmt = ARRAY_SIZE(fmt_ids_34),
		.fmt_sysfiles = sysfiles_34,
		.nsysfiles = ARRAY_SIZE(sysfiles_34),
		.fmt_last_id = 0,			/* V, Q-094 (4) */
		.fmt_one = 0,
		.fmt_off70 = { true, 0xC },
		.fmt_ctr_520 = { true, 0x500 },
		.fmt_ctr_600 = { true, 1 },
	},
	{
		.minor = 4,
		.id_rule = REFS_WID_FROM_TABLE,		/* H, F-WR-039 */
		.ctr_rule = REFS_WCTR_NEXT,		/* V, F-WR-026 */
		.id_floor = REFS_WOBJ_ID_FLOOR,		/* V, F-WR-039 */
		.val_len_payload = 248,			/* V, F-OBJ-012 */
		.val_len_plain = 240,
		.payload_off = 0xC8,			/* V, F-OBJ-007 */
		.rec_counter = true,			/* V, F-WR-026 */
		.root_fields = false,			/* V, F-WR-039 */
		.fmt_ids = fmt_ids_34,
		.nfmt = ARRAY_SIZE(fmt_ids_34),
		.fmt_sysfiles = sysfiles_34,
		.nsysfiles = ARRAY_SIZE(sysfiles_34),
		.fmt_last_id = 0,			/* V, Q-094 (4) */
		.fmt_one = 0,
		.fmt_off70 = { true, 0xC },
		.fmt_ctr_520 = { true, 0x500 },
		.fmt_ctr_600 = { true, 1 },
	},
	{
		.minor = 7,
		.id_rule = REFS_WID_STORED,		/* V, F-WR-039 */
		.ctr_rule = REFS_WCTR_LAST,		/* V, F-WR-026 */
		.id_floor = REFS_WOBJ_ID_FLOOR,
		.val_len_payload = 248,
		.val_len_plain = 240,
		.payload_off = 0xC8,
		.rec_counter = true,
		.root_fields = true,
		.fmt_ids = fmt_ids_34,
		.nfmt = ARRAY_SIZE(fmt_ids_34),
		.fmt_sysfiles = sysfiles_34,
		.nsysfiles = ARRAY_SIZE(sysfiles_34),
		.fmt_last_id = REFS_WOBJ_ID_FLOOR,	/* V, Q-094 (4) */
		.fmt_one = 1,
		.fmt_off70 = { true, 0xC },
		.fmt_ctr_520 = { true, 0x500 },
		.fmt_ctr_600 = { true, 1 },
	},
	{
		.minor = 14,
		.id_rule = REFS_WID_STORED,
		.ctr_rule = REFS_WCTR_LAST,
		.id_floor = REFS_WOBJ_ID_FLOOR,
		.val_len_payload = 88,			/* V, F-OBJ-012 */
		.val_len_plain = 80,
		.payload_off = 0x50,
		.rec_counter = false,			/* V, F-WR-026: 0 */
		.root_fields = true,
		.fmt_ids = fmt_ids_314,
		.nfmt = ARRAY_SIZE(fmt_ids_314),
		.fmt_sysfiles = NULL,			/* V, F-WR-068: none */
		.nsysfiles = 0,
		.fmt_last_id = REFS_WOBJ_ID_FLOOR,
		.fmt_one = 1,
		.fmt_off70 = { true, 0xE },
		.fmt_ctr_520 = { true, 0x500 },
		.fmt_ctr_600 = { true, 1 },
	},
};

/**
 * refs_wobj_policy_get() - the object rules of a version
 * @vkey: version key (refs_wver_key())
 * @out: set to the entry
 *
 * Return: 0, or -EOPNOTSUPP for any other version.
 */
int refs_wobj_policy_get(u8 vkey, const struct refs_wobj_policy **out)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(refs_wobj_pol); i++) {
		if (refs_wobj_pol[i].minor == vkey) {
			*out = &refs_wobj_pol[i];
			return 0;
		}
	}
	return -EOPNOTSUPP;
}

/**
 * refs_wobj_len_1x() - the length of an object table value of ReFS 1.x
 * @vkey: version key (refs_wver_key())
 *
 * One length per version, with a payload or without (F-V1X-013, F-V1X-025
 * (c)): another one means that both versions wrote the volume (spec 057
 * FR-004 item 4).
 *
 * Return: the bytes, 0 for a 3.x version.
 */
u32 refs_wobj_len_1x(u8 vkey)
{
	switch (vkey) {
	case REFS_WVER_11:
		return 24;
	case REFS_WVER_12:
		return 48;
	}
	return 0;
}
