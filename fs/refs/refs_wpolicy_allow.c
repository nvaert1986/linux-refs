// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wpolicy_allow.c - the per-version allow-list of the writer (spec 034
 * FR-035, T003; owner 2026-12-02): everything the writer may meet on a
 * volume it writes, each entry with the fact that states it, and the walk
 * of a volume against it. Anything else refuses writing with "not
 * supported yet: unknown <item>" naming it. Entries are added only with a
 * fact. V = verified fact.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Writer choices, not format facts (the facts leave them open):
 *  - a value that a fact names for a format or a later session is on the
 *    list; any other value of the same field is not, even where Windows
 *    might accept it (Principle I);
 *  - the objects above 0x700 are directories (F-WR-025: IDs are handed to
 *    directories from 0x701 up); one with another table schema is refused;
 *  - a root 6 row is accepted only in the layout F-WR-046 states: +0x14
 *    is 1 and +0x10 has bit 0 set; its upper bits are not read (F-WR-046,
 *    V, Q-103 (7)), so any are accepted; a row with bit 0 clear is refused
 *    (a write through it stopped Windows);
 *  - the walk reads through the reader's checked functions only and stops
 *    at the first item that is not on the list.
 */
#include "refs_btree.h"
#include "refs_compress.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_obj.h"
#include "refs_util.h"
#include "refs_wckpt.h"
#include "refs_wgate.h"
#include "refs_wpolicy_feat.h"
#include "refs_wrc.h"
#include "refs_wver.h"

/* The schema IDs of the schema table at format, per version (F-WR-109, V) */
static const u16 schemas_34[] = {
	0x0004, 0x0006, 0x0110, 0x0120, 0x0130, 0x0140, 0x0150, 0x0160,
	0x0170, 0x0180, 0x0190, 0x01A0, 0xE010, 0xE030, 0xE040, 0xE050,
	0xE060, 0xE070, 0xE080, 0xE090, 0xE0B0, 0xE0C0, 0xE0D0, 0xE0E0,
	0xE0F0, 0xE100, 0xE110,
};

/*
 * 3.1 and 3.2: 3.4's without 0x180, 0x190 and 0x1A0 (F-V31-008, F-V32-005,
 * F-WR-127, V)
 */
static const u16 schemas_31[] = {
	0x0004, 0x0006, 0x0110, 0x0120, 0x0130, 0x0140, 0x0150, 0x0160,
	0x0170, 0xE010, 0xE030, 0xE040, 0xE050, 0xE060, 0xE070, 0xE080,
	0xE090, 0xE0B0, 0xE0C0, 0xE0D0, 0xE0E0, 0xE0F0, 0xE100, 0xE110,
};

static const u16 schemas_37[] = {
	0x0004, 0x0006, 0x0110, 0x0120, 0x0130, 0x0140, 0x0150, 0x0160,
	0x0170, 0x0180, 0x0190, 0x01A0, 0x01B0, 0x01C0, 0x01D0, 0xE010,
	0xE030, 0xE040, 0xE050, 0xE060, 0xE070, 0xE080, 0xE090, 0xE0B0,
	0xE0C0, 0xE0D0, 0xE0E0, 0xE0F0, 0xE100, 0xE110,
};

static const u16 schemas_314[] = {
	0x0110, 0x0120, 0x0130, 0x0140, 0x0150, 0x0160, 0x0170, 0x0180,
	0x0190, 0x01A0, 0x01B0, 0x01C0, 0x01D0, 0x01E0, 0x01F0, 0x0200,
	0xE010, 0xE030, 0xE040, 0xE060, 0xE080, 0xE090, 0xE0B0, 0xE0C0,
	0xE0D0, 0xE100, 0xE110, 0xE120, 0xE130, 0xE140,
};

/*
 * 1.1 and 1.2: the 13 the driver registers itself (F-V1X-013, F-V1X-035,
 * V). 0x6 is the schema of second index roots only (F-V1X-051), never a
 * table's: refs_wallow_root2().
 */
#define WAL_SCHEMA_ROOT2	0x6
#define WAL_SEL_ROOT2		0xE020
static const u16 schemas_1x[] = {
	0x0004, WAL_SCHEMA_ROOT2, 0x0110, 0x0120, 0x0130, 0x0140, 0x0150,
	0xE010, 0xE030, 0xE040, 0xE050, 0xE060, 0xE070,
};

/* The system objects of format (F-WR-068, V) */
static const u16 objects_all[] = {
	0x7, 0x8, 0x9, 0xA, 0xD, 0x500, 0x501, 0x520, 0x530, 0x540, 0x541,
	0x600,
};

/* 3.14 only (F-WR-068, V) */
static const u16 objects_314[] = { 0x30, 0x40 };

/* 1.1 and 1.2 (F-V1X-013, V) */
static const u16 objects_1x[] = { 0x500, 0x520, 0x530, 0x600 };

/* 1.x: the rows of the volume table, object 0x500 (F-V1X-042, V) */
#define WAL_OBJ_VOLTAB		0x500
static const u16 voltab_1x[] = { 0x510, 0x520, 0x530, 0x540 };

/*
 * 1.x: the attributes of a record (F-V1X-017, V). Named streams exist on
 * 1.2 only (F-V1X-025 (e)), 0xF0 in the change journal's file only
 * (F-V1X-054 (b)).
 */
static const u16 attrs_1x[] = { 0x38, 0x80, 0x90, 0xC0 };

#define WAL_ATTR_NAMED		0xB0
#define WAL_ATTR_JOURNAL	0xF0

/* User directories from 0x701 up (F-WR-025, F-WR-039, V) */
#define WAL_FIRST_DIR		0x701

/* Container states per version (F-WR-042, V; tiered: Q-093, V) */
static const u16 cont_34[] = { 0x0000, 0x0001, 0x0200, 0x0040, 0x0440 };
static const u16 cont_37[] = {
	0x2000, 0x0000, 0x4000, 0x0001, 0x4001, 0x4200, 0x0200, 0x2040, 0x2440,
};

/*
 * 3.1 to 3.3 (F-WR-130, V on 74 formats and 54 step images; never changed
 * by writes): 0x0040 is a reserved container of 3.3 only
 */
static const u16 cont_31[] = { 0x0000, 0x0001, 0x0200, 0x0201 };
static const u16 cont_33[] = { 0x0000, 0x0001, 0x0200, 0x0201, 0x0040 };

/*
 * 3.14 with compressed containers (spec 053 FR-002): the compressed and
 * compacted row (0x2 with 0x8, F-FEAT-027, F-FEAT-032, V; 0x8 alone is not
 * read by the reader, so not written either) and a compaction reserve that
 * holds compacted data (0x2440 becomes 0x440, F-FEAT-032, V)
 */
static const u16 cont_314_cz[] = { 0x000A, 0x0440 };

/* Root 10 rows: key (u64 container, u32 index, u32 type) (F-FEAT-035, V) */
#define WAL_R10_KEY_LEN		16
#define WAL_R10_INDEX_OFF	8
#define WAL_R10_TYPE_OFF	12
#define WAL_R10_INITIAL		3	/* initial allocation bitmap */
#define WAL_R10_CURRENT		5	/* current allocation bitmap */
#define WAL_R10_HEADER		7	/* compression header */

/* Root 6 rows (F-WR-046, V) */
#define WAL_R6_VAL_LEN		2080
#define WAL_R6_ONE1_OFF		0x10
#define WAL_R6_ONE2_OFF		0x14
#define WAL_R6_BIT0		0x1

/* Root 6, the block reference count table (F-CKPT-035, V) */
#define WAL_ROOT_BLOCK_REFS	6

/* Container table flags word, at its root area +0x28 (F-FEAT-051, V) */
#define WAL_CONT_AREA_PTR_OFF	0x04	/* u16 at index root +4 */
#define WAL_CONT_FLAGS_OFF	0x28

/* Directory row key types (F-NS-002 to F-NS-005, V) */
#define WAL_KEY_OWN		0x10
#define WAL_KEY_ID		0x20
#define WAL_KEY_NAME		0x30
#define WAL_SUB_RECORD		1

/* The system files of object 0x520 (F-WR-037, 3.4 and 3.7; F-USN-001) */
static const char *const sysfiles_old[] = {
	"Volume Direct IO File", "Security Descriptor Stream", "Reparse Index",
};

static const char sysfile_journal[] = "Change Journal";

/* The flags word a 3.4 volume keeps when upgraded (F-WR-125 Q-107 (2)) */
#define WAL_VBR_UP34		0x06

/* The flags word a 3.7 volume keeps when upgraded to 3.14 (F-WR-126) */
#define WAL_VBR_UP37		0x26

/* The checkpoint flags of Server 2025's upgrade to 3.14 (F-CKPT-054, V) */
#define WAL_CKPT_UP314		0x2602

static bool in_list(const u16 *l, u32 n, u64 v)
{
	u32 i;

	for (i = 0; i < n; i++)
		if (l[i] == v)
			return true;
	return false;
}

/**
 * refs_wallow_vbr_flags() - VBR flags the writer keeps
 * @vkey: version key (refs_wver_key())
 * @flags: VBR flags (F-VBR-011)
 *
 * 0x6 on 3.4, 0x26 on 3.7, 0x66 on 3.14, as a clean volume has them
 * (F-WR-010, V); a pending upgrade (0x80, F-WR-012) is not on the list.
 * 0x6 on 3.7 and 3.14 too: a 3.4 volume Server 2022 upgraded to 3.7 or
 * Server 2025 upgraded to 3.14 keeps 3.4's flags word, flag 0x20 clear
 * (F-WR-125 Q-107 (2), F-VBR-022). 0x26 on 3.14: a 3.7 volume upgraded
 * to 3.14 keeps 3.7's (F-WR-126; refs_wns_up37()). 0x0A on 3.1 and 3.2,
 * 0x06 on 3.3 (spec 046 FR-002). 0x00 on 1.1 and 0x0A on 1.2 (spec 057
 * FR-005).
 *
 * Return: true when on the list.
 */
bool refs_wallow_vbr_flags(u8 vkey, u32 flags)
{
	switch (vkey) {
	case REFS_WVER_11:
		return flags == 0x00;	/* F-V1X-025 (a), V */
	case REFS_WVER_12:
		return flags == 0x0A;	/* F-V1X-002, V */
	case 1:
	case 2:
		return flags == 0x0A;	/* F-V31-003, F-V32-003, V */
	case 3:
		return flags == 0x06;	/* F-V32-003, V */
	case 4:
		return flags == 0x6;
	case 7:
		return flags == 0x26 || flags == 0x6;
	case 14:
		return flags == 0x66 || flags == 0x6 || flags == WAL_VBR_UP37;
	}
	return false;
}

/**
 * refs_wallow_ckpt_flags() - checkpoint flags the writer keeps
 * @vkey: version key (refs_wver_key())
 * @flags: checkpoint flags (+0x78, F-CKPT-011)
 *
 * 0x2 on 3.4 and 3.7, 0x2682 on 3.14 (F-WR-022, V), on 3.14 also with the
 * Dev Drive bit 0x40 (F-WR-072, V: a writer keeps it as found), and
 * 0x2602, which every Server 2025 upgrade to 3.14 leaves and a writer
 * keeps as found (F-CKPT-054, F-CKPT-025: bit 0x80 only picks the run
 * flag of new checksummed extent rows, refs_wext_geom_ck()). 0 on 3.1, 0x2
 * on 3.2 and 3.3 (F-V31-009, F-V32-004). On volumes on resilient Storage
 * Spaces (mirror, parity) the integrity state stays on and bit 0x2 is
 * clear (F-CKPT-056, V): 0x2680 on 3.14 (Server 2025), 0x0 on 3.4 and
 * 3.7; the writer keeps the word as found and never sets or clears 0x2.
 * 0x268A on 3.14 after a repair by refsutil leak /a (F-CKPT-051, V).
 * Which flags go with which boot sector flags: refs_wgate_path(). 1.x has
 * no such word (F-V1X-009), the reader gives 0.
 *
 * Return: true when on the list.
 */
bool refs_wallow_ckpt_flags(u8 vkey, u32 flags)
{
	if (refs_wver_rf1x(vkey))
		return !flags;
	if (vkey == 1)
		return flags == 0x0;	/* F-V31-009, V */
	if (vkey == 2 || vkey == 3)
		return flags == 0x2;
	if (vkey == 4 || vkey == 7)	/* 0x0: F-CKPT-056 */
		return flags == 0x2 || flags == 0x0;
	if (vkey == 14)
		return flags == 0x2682 || flags == (0x2682 | 0x40) ||
		       flags == 0x2680 ||	/* F-CKPT-056 */
		       flags == 0x2602 || flags == REFS_WCKPT_DEDUP_314 ||
		       flags == REFS_WCKPT_DEDUP_314_CLEARED ||
		       flags == REFS_WCKPT_LEAK_FIXED_314;
	return false;
}

/**
 * refs_wallow_cont_flags() - container states the writer meets
 * @vkey: version key (refs_wver_key())
 * @flags: the u32 at container row +0x14 (F-CONT-005)
 *
 * The values of F-WR-042 (and the tiered reserves of Q-093); on 3.14 also
 * a compressed and compacted container (0xA) and a compaction reserve that
 * holds compacted data (0x440) (spec 053 FR-002, F-FEAT-027, F-FEAT-032).
 * The writer keeps both as found and never allocates there (FR-003,
 * FR-004); a compacted container without compression (0x8 alone) is not
 * read by the reader and stays off the list. 3.1 to 3.3: the values of
 * F-WR-130 (spec 046 FR-007); no compressed or compacted container there.
 *
 * Return: true when on the list.
 */
bool refs_wallow_cont_flags(u8 vkey, u32 flags)
{
	if (flags > 0xFFFF)
		return false;
	if (vkey == 1 || vkey == 2)
		return in_list(cont_31, ARRAY_SIZE(cont_31), flags);
	if (vkey == 3)
		return in_list(cont_33, ARRAY_SIZE(cont_33), flags);
	if (vkey == 4)
		return in_list(cont_34, ARRAY_SIZE(cont_34), flags);
	if (vkey == 14 && in_list(cont_314_cz, ARRAY_SIZE(cont_314_cz), flags))
		return true;
	if (vkey == 7 || vkey == 14)
		return in_list(cont_37, ARRAY_SIZE(cont_37), flags);
	return false;
}

/**
 * refs_wallow_cont_root() - the container table's flags word
 * @vkey: version key (refs_wver_key())
 * @flags: the u32 at +0x28 of the container table root's area (F-FEAT-051)
 *
 * 0 on 3.1 and 3.2, 0x7 on 3.3 (F-WR-130, spec 046 FR-007);
 * 0x7 on 3.4 (Server 2019's format); 0xF on 3.7 and 3.14, where bit 0x8
 * (the allocation-status migration done) must be set: clear means the
 * migration is pending and refuses writing (F-WR-078 writer rule, owner
 * 2026-12-02).
 *
 * Return: true when on the list.
 */
bool refs_wallow_cont_root(u8 vkey, u32 flags)
{
	if (vkey == 1 || vkey == 2)
		return flags == 0x0;	/* F-WR-130 (C-2), V */
	if (vkey == 3 || vkey == 4)
		return flags == 0x7;
	if (vkey == 7 || vkey == 14)
		return flags == 0xF;
	return false;
}

/**
 * refs_wallow_schema() - a schema ID the writer knows
 * @vkey: version key (refs_wver_key())
 * @schema: schema ID (F-BTREE-020)
 *
 * The rows of the schema table at format (F-WR-109, V); 3.3 has 3.4's,
 * 3.1 and 3.2 those without 0x180, 0x190 and 0x1A0 (spec 046 FR-003);
 * 1.1 and 1.2 have 13 (spec 057 FR-008).
 *
 * Return: true when on the list.
 */
bool refs_wallow_schema(u8 vkey, u32 schema)
{
	switch (vkey) {
	case REFS_WVER_11:
	case REFS_WVER_12:
		return in_list(schemas_1x, ARRAY_SIZE(schemas_1x), schema);
	case 1:
	case 2:
		return in_list(schemas_31, ARRAY_SIZE(schemas_31), schema);
	case 3:
	case 4:
		return in_list(schemas_34, ARRAY_SIZE(schemas_34), schema);
	case 7:
		return in_list(schemas_37, ARRAY_SIZE(schemas_37), schema);
	case 14:
		return in_list(schemas_314, ARRAY_SIZE(schemas_314), schema);
	}
	return false;
}

/**
 * refs_wallow_schema_row() - a row of the schema table (roots 3 and 9) the
 *	writer keeps as found
 * @vkey: version key (refs_wver_key())
 * @vbr: VBR flags (F-VBR-011)
 * @ck: checkpoint flags (F-CKPT-011)
 * @schema: the row's schema ID
 *
 * The version's rows (refs_wallow_schema()); on a 3.4 volume Server 2025
 * upgraded to 3.14 (flags word 0x06, checkpoint flags 0x2602) also 3.4's:
 * the upgrade keeps them byte for byte, the six 3.14 lacks too (0x4, 0x6,
 * 0xE050, 0xE070, 0xE0E0, 0xE0F0), and no live table uses those (F-WR-125
 * Q-110 (1), V); on a 3.7 volume upgraded to 3.14 (flags word 0x26) 3.7's,
 * kept the same way with the six 3.14 rows added (F-WR-126 "Schema
 * table"). A table or root of such a schema is still refused: the
 * walk checks those against refs_wallow_schema() alone, and new tables
 * take the native 3.14 schemas.
 *
 * Return: true when on the list.
 */
bool refs_wallow_schema_row(u8 vkey, u32 vbr, u32 ck, u32 schema)
{
	if (refs_wallow_schema(vkey, schema))
		return true;
	if (vkey != 14 || ck != WAL_CKPT_UP314)
		return false;
	if (vbr == WAL_VBR_UP34)
		return refs_wallow_schema(4, schema);
	return vbr == WAL_VBR_UP37 && refs_wallow_schema(7, schema);
}

/**
 * refs_wallow_object() - an object ID the writer knows
 * @vkey: version key (refs_wver_key())
 * @id: object ID (F-OBJ-002)
 *
 * The system objects of format (F-WR-068; 0x30 and 0x40 on 3.14 only; the
 * same twelve on 3.1 to 3.3, F-WR-089; four on 1.x, F-V1X-013) and the
 * user directories from 0x701 (F-WR-025, F-V1X-013).
 *
 * Return: true when on the list.
 */
bool refs_wallow_object(u8 vkey, u64 id)
{
	bool v1 = refs_wver_rf1x(vkey);

	if (!v1 && !refs_wver_known(vkey))
		return false;
	if (id >= WAL_FIRST_DIR)
		return true;
	if (v1)
		return in_list(objects_1x, ARRAY_SIZE(objects_1x), id);
	if (in_list(objects_all, ARRAY_SIZE(objects_all), id))
		return true;
	return vkey == 14 && in_list(objects_314, ARRAY_SIZE(objects_314), id);
}

/**
 * refs_wallow_root6_row() - a block reference count row in its known form
 * @vkey: version key (refs_wver_key())
 * @val: the row value
 * @len: its length
 *
 * 2,080 bytes, +0x10 with bit 0 set (upper bits not read) and +0x14 1
 * (F-WR-046, V); any 4 trailing bytes. Entries with the deduplication
 * flags 0x8000 or 0x4000 only where deduplication exists (3.14, F-WR-081;
 * spec 055 FR-004: such volumes are no longer refused wholesale, the
 * changes touching flagged clusters are, refs_wrc_check()), never both on
 * one entry (F-WR-046 "Reference counts, checked"). 3.1 to 3.3 keep
 * release 2.3's check of the form alone: no change there touches a
 * cluster while root 6 holds a row (refs_wrc_load()).
 *
 * Return: true when on the list.
 */
bool refs_wallow_root6_row(u8 vkey, const u8 *val, u32 len)
{
	const struct refs_wpolicy_feat *fp;
	u32 i;

	if (len != WAL_R6_VAL_LEN ||
	    !(refs_le32(val + WAL_R6_ONE1_OFF) & WAL_R6_BIT0) ||
	    refs_le32(val + WAL_R6_ONE2_OFF) != 1)
		return false;
	/* 3.1 to 3.3: release 2.3's rule, the form only (refs_wrc_load()) */
	if (refs_wpolicy_feat_get(vkey, &fp))
		return refs_wver_known(vkey);
	for (i = 0; i < REFS_WRC_RANGE; i++) {
		u16 e = refs_le16(val + REFS_WRC_ENT_OFF + 2 * i);

		if ((e & REFS_WRC_FLAGS) &&
		    (!fp->rc_flags || (e & REFS_WRC_FLAGS) == REFS_WRC_FLAGS))
			return false;
	}
	return true;
}

static bool name_is(const u8 *name, u16 units, const char *s)
{
	u16 i;

	if (strlen(s) != units)
		return false;
	for (i = 0; i < units; i++)
		if (refs_le16(name + 2 * i) != (u8)s[i])
			return false;
	return true;
}

/**
 * refs_wallow_sysfile() - a file the system directory may hold
 * @vkey: version key (refs_wver_key())
 * @name: its name, UTF-16LE
 * @units: its length in code units
 *
 * On 3.1 to 3.4 and 3.7 the three files of format (F-WR-037, F-WR-127);
 * on every version the change journal's file (F-USN-001). 1.x has the
 * first two of the three (F-WR-092 "initial trees").
 *
 * Return: true when on the list.
 */
bool refs_wallow_sysfile(u8 vkey, const u8 *name, u16 units)
{
	bool v1 = refs_wver_rf1x(vkey);
	u32 i, n = ARRAY_SIZE(sysfiles_old);

	if (name_is(name, units, sysfile_journal))
		return v1 || refs_wver_known(vkey);
	if (vkey == 14 || (!v1 && !refs_wver_known(vkey)))
		return false;
	if (v1)
		n--;	/* no "Reparse Index", the last one */
	for (i = 0; i < n; i++)
		if (name_is(name, units, sysfiles_old[i]))
			return true;
	return false;
}

/**
 * refs_wallow_attr() - an attribute the records of a 1.x volume may hold
 * @vkey: version key (refs_wver_key())
 * @type: the attribute type
 * @journal: the record is that of the change journal's file
 *
 * Return: true when on the list (spec 057 FR-008); false on 3.x, whose
 * records refs_wgate_volume() judges by their schema.
 */
bool refs_wallow_attr(u8 vkey, u16 type, bool journal)
{
	if (!refs_wver_rf1x(vkey))
		return false;
	if (type == WAL_ATTR_NAMED)
		return vkey == REFS_WVER_12;
	if (type == WAL_ATTR_JOURNAL)
		return journal;
	return in_list(attrs_1x, ARRAY_SIZE(attrs_1x), type);
}

/**
 * refs_wallow_extent_csum() - the checksum type of a 1.x extent row
 * @vkey: version key (refs_wver_key())
 * @type: the byte at +0x1A of the row (F-V1X-016)
 *
 * Return: true for none and CRC-64 (F-V1X-020, F-V1X-038, V).
 */
bool refs_wallow_extent_csum(u8 vkey, u8 type)
{
	return refs_wver_rf1x(vkey) && (!type || type == REFS_CSUM_CRC64);
}

/**
 * refs_wallow_voltab_row() - a row of the volume table of a 1.x volume
 * @vkey: version key (refs_wver_key())
 * @id: the row's key
 *
 * Return: true when on the list (F-V1X-042, V).
 */
bool refs_wallow_voltab_row(u8 vkey, u64 id)
{
	return refs_wver_rf1x(vkey) &&
	       in_list(voltab_1x, ARRAY_SIZE(voltab_1x), id);
}

/**
 * refs_wallow_root2() - is what follows a 1.x index root one the writer
 *	knows
 * @vkey: version key (refs_wver_key())
 * @ir: the index root, at the start of a row value or in a root page
 * @avail: bytes from there to the end of the value or page
 *
 * A root with bit 0 of +0x08 set is the last one. Without it a second root
 * follows at the end of its key index: schema 0x6, selector 0xE020, and the
 * last (F-V1X-051, V). The fields inside are the page allocator's to check.
 *
 * Return: true when so.
 */
bool refs_wallow_root2(u8 vkey, const u8 *ir, u32 avail)
{
	u32 at, end;

	if (!refs_wver_rf1x(vkey) || avail < REFS_IROOT_MIN_FIXED)
		return false;
	if (refs_le32(ir + REFS_V1X_IROOT_CHAIN_OFF) & REFS_V1X_IROOT_LAST)
		return true;
	at = refs_le32(ir + REFS_IROOT_IHDR_OFF);
	if (!refs_in_bounds(avail, at, REFS_V1X_IHDR_SIZE))
		return false;
	end = refs_le32(ir + at + REFS_V1X_IHDR_KIDX_END_OFF);
	if (!refs_in_bounds(avail - at, end, REFS_IROOT_MIN_FIXED))
		return false;
	ir += at + end;
	return refs_le32(ir + REFS_IROOT_SCHEMA_OFF) == WAL_SCHEMA_ROOT2 &&
	       refs_le32(ir + REFS_V1X_IROOT_SCHEMA2_OFF) == WAL_SCHEMA_ROOT2 &&
	       refs_le16(ir + REFS_V1X_IROOT_SEL_OFF) == WAL_SEL_ROOT2 &&
	       (refs_le32(ir + REFS_V1X_IROOT_CHAIN_OFF) & REFS_V1X_IROOT_LAST);
}

/* The walk's state: the volume and the first refusal */
struct wal_ctx {
	struct refs_volume *vol;
	u8 vkey;
	char *msg;
	size_t len;
	u64 id;
	int ret;
};

static int refuse(struct wal_ctx *c, const char *what, u64 v)
{
	if (c->msg && c->len)
		snprintf(c->msg, c->len, "not supported yet: unknown %s 0x%llx",
			 what, (unsigned long long)v);
	c->ret = -EROFS;
	return -EROFS;
}

/* A global table as a tree of the reader */
static void groot_tree(struct refs_volume *vol, unsigned int i,
		       struct refs_tree *t)
{
	memset(t, 0, sizeof(*t));
	t->pc = &vol->pc;
	t->cmap = vol->ck.groots[i].real ? NULL : &vol->cmap;
	t->root = &vol->ck.roots[i];
	t->table_id = vol->ck.groots[i].table_id;
}

/* The flags of the VBR, the checkpoint, the containers and their table */
/**
 * refs_wallow_cont_root_flags() - read the container table's flags word
 * @vol: the open volume
 * @flags: gets the u32 at +0x28 of the area of root 7's root page
 *	(F-FEAT-051)
 *
 * Return: 0, -REFS_EFSCORRUPTED for an area outside the root's header, or
 * the reader's error.
 */
int refs_wallow_cont_root_flags(struct refs_volume *vol, u32 *flags)
{
	struct refs_page *pg = NULL;
	const u8 *ir;
	u32 area;
	int ret;

	ret = refs_page_read(&vol->pc, NULL, &vol->ck.roots[REFS_ROOT_CONTAINER],
			     refs_global_roots[REFS_ROOT_CONTAINER].table_id,
			     REFS_PAGE_ROOT, &pg);
	if (ret)
		return ret;
	ir = pg->data + REFS_HDR_SIZE;
	area = refs_le16(ir + WAL_CONT_AREA_PTR_OFF);
	if (pg->ihdr < REFS_HDR_SIZE ||
	    (u64)area + WAL_CONT_FLAGS_OFF + 4 > pg->ihdr - REFS_HDR_SIZE) {
		refs_page_put(pg);
		return -REFS_EFSCORRUPTED;
	}
	*flags = refs_le32(ir + area + WAL_CONT_FLAGS_OFF);
	refs_page_put(pg);
	return 0;
}

/**
 * refs_wallow_cont_root_u64() - read a u64 of the container table's root area
 * @vol: the open volume
 * @off: its offset in the area of root 7's root page (F-FEAT-051, F-WR-130:
 *	+0x10 the reservations times the container size)
 * @val: gets the value
 *
 * Return: 0, -REFS_EFSCORRUPTED for an area outside the root's header, or
 * the reader's error.
 */
int refs_wallow_cont_root_u64(struct refs_volume *vol, u32 off, u64 *val)
{
	struct refs_page *pg = NULL;
	const u8 *ir;
	u32 area;
	int ret;

	ret = refs_page_read(&vol->pc, NULL, &vol->ck.roots[REFS_ROOT_CONTAINER],
			     refs_global_roots[REFS_ROOT_CONTAINER].table_id,
			     REFS_PAGE_ROOT, &pg);
	if (ret)
		return ret;
	ir = pg->data + REFS_HDR_SIZE;
	area = refs_le16(ir + WAL_CONT_AREA_PTR_OFF);
	if (pg->ihdr < REFS_HDR_SIZE ||
	    (u64)area + off + 8 > pg->ihdr - REFS_HDR_SIZE) {
		refs_page_put(pg);
		return -REFS_EFSCORRUPTED;
	}
	*val = refs_le64(ir + area + off);
	refs_page_put(pg);
	return 0;
}

static int walk_flags(struct wal_ctx *c)
{
	struct refs_volume *vol = c->vol;
	u32 i, flags = 0;
	int ret;

	if (!refs_wallow_vbr_flags(c->vkey, vol->vbr.flags))
		return refuse(c, "VBR flags", vol->vbr.flags);
	if (!refs_wallow_ckpt_flags(c->vkey, vol->ck.flags))
		return refuse(c, "checkpoint flags", vol->ck.flags);
	for (i = 0; i < vol->cmap.count; i++) {
		u32 f = vol->cmap.e[i].flags;

		if (!refs_wallow_cont_flags(c->vkey, f)) {
			/*
			 * spec 048 FR-015: a 3.4 or later volume with the
			 * states of the 3.3 layout (F-WR-130), as an upgrade
			 * from 3.3 leaves it
			 */
			if (refs_wver_3x_from(c->vkey, 4) &&
			    refs_wallow_cont_flags(3, f)) {
				if (c->msg && c->len)
					snprintf(c->msg, c->len,
						 "not supported yet: writing a volume upgraded from 3.3 (container state 0x%x)",
						 f);
				c->ret = -EROFS;
				return -EROFS;
			}
			return refuse(c, "container state", f);
		}
		if (!(f & REFS_CONT_FLAG_COMPRESSED))
			continue;
		/*
		 * spec 053 FR-002: only forms the reader verifies; with an
		 * unverified= read option on, writing is refused (writes
		 * never depend on unverified facts)
		 */
		if (vol->cz_allow != REFS_CZ_ALLOW_DEFAULT)
			return refuse(c, "compressed container read option",
				      vol->cz_allow);
		ret = refs_cz_check(vol, i);
		if (ret == -EOPNOTSUPP || ret == -REFS_EFSCORRUPTED)
			return refuse(c, "compressed container form",
				      vol->cmap.e[i].id);
		if (ret)
			return ret;
	}
	ret = refs_wallow_cont_root_flags(vol, &flags);
	if (ret == -REFS_EFSCORRUPTED)
		return refuse(c, "container table area", 0);
	if (ret)
		return ret;
	if (!refs_wallow_cont_root(c->vkey, flags))
		return refuse(c, "container table flags", flags);
	return 0;
}

/* Every global root: its table and schema (F-CKPT-029 to F-CKPT-041) */
static int walk_roots(struct wal_ctx *c)
{
	struct refs_volume *vol = c->vol;
	unsigned int i;
	int ret;

	if (vol->ck.nroots != REFS_CKPT_ROOT_COUNT)
		return refuse(c, "root count", vol->ck.nroots);
	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		struct refs_tree t;
		struct refs_page *pg = NULL;
		u32 schema;

		groot_tree(vol, i, &t);
		ret = refs_tree_root(&t, &pg);
		if (ret)
			return ret;
		schema = pg->schema;
		refs_page_put(pg);
		if (schema != refs_global_roots[i].schema ||
		    !refs_wallow_schema(c->vkey, schema))
			return refuse(c, "root schema", schema);
	}
	return 0;
}

static int schema_row(void *ctx, const struct refs_row *row)
{
	struct wal_ctx *c = ctx;
	u32 schema;

	if (row->key_len != 4)
		return refuse(c, "schema key length", row->key_len);
	schema = refs_le32(row->key);
	if (!refs_wallow_schema_row(c->vkey, c->vol->vbr.flags,
				    c->vol->ck.flags, schema))
		return refuse(c, "schema", schema);
	return 0;
}

static int root6_row(void *ctx, const struct refs_row *row)
{
	struct wal_ctx *c = ctx;

	if (!refs_wallow_root6_row(c->vkey, row->val, row->val_len))
		return refuse(c, "root 6 row at",
			      row->key_len >= 8 ? refs_le64(row->key) : 0);
	return 0;
}

static int object_one(void *ctx, const struct refs_object *o)
{
	struct wal_ctx *c = ctx;
	u32 schema;
	int ret;

	/* spec 046 FR-006: what a newer driver adds to 3.3 (F-WR-087) */
	if (c->vkey == 3 && (o->id == 0x30 || o->id == 0x40)) {
		if (c->msg && c->len)
			snprintf(c->msg, c->len,
				 "not supported yet: a 3.3 volume a newer Windows wrote under an upgrade cap");
		c->ret = -EROFS;
		return -EROFS;
	}
	if (!refs_wallow_object(c->vkey, o->id))
		return refuse(c, "object", o->id);
	ret = refs_obj_schema(c->vol, o, &schema);
	if (ret) {
		c->ret = ret;
		return ret;
	}
	if (!refs_wallow_schema(c->vkey, schema) ||
	    (o->id >= WAL_FIRST_DIR && schema != 0x130))
		return refuse(c, "table schema", schema);
	return 0;
}

static int sysdir_row(void *ctx, const struct refs_row *row)
{
	struct wal_ctx *c = ctx;
	u16 type;

	if (row->key_len < 4)
		return refuse(c, "system directory key length", row->key_len);
	type = refs_le16(row->key);
	if (type == WAL_KEY_OWN || type == WAL_KEY_ID)
		return 0;
	if (type != WAL_KEY_NAME ||
	    refs_le16(row->key + 2) != WAL_SUB_RECORD || row->key_len % 2)
		return refuse(c, "system directory row", type);
	if (refs_wallow_sysfile(c->vkey, row->key + 4, (row->key_len - 4) / 2))
		return 0;
	/*
	 * a 3.4 volume Server 2025 upgraded to 3.14 (flags word 0x06) keeps
	 * the three files of 3.4's format, records of 3.4's schema that a
	 * writer copies unchanged (F-WR-125 Q-107 (3))
	 */
	if (c->vkey == 14 && c->vol->vbr.flags == WAL_VBR_UP34 &&
	    refs_wallow_sysfile(4, row->key + 4, (row->key_len - 4) / 2))
		return 0;
	/* the same for a 3.7 volume upgraded to 3.14 (F-WR-126) */
	if (c->vkey == 14 && c->vol->vbr.flags == WAL_VBR_UP37 &&
	    refs_wallow_sysfile(7, row->key + 4, (row->key_len - 4) / 2))
		return 0;
	return refuse(c, "system file of length", (row->key_len - 4) / 2);
}

/*
 * A row of root 10 (spec 053 FR-002, F-FEAT-035, V): the two bitmaps
 * (types 3 and 5, index 0) and the compression headers (type 7) of a
 * compressed container of the map; anything else is refused. The writer
 * never changes root 10 (FR-003).
 */
static int root10_row(void *ctx, const struct refs_row *row)
{
	struct wal_ctx *c = ctx;
	const struct refs_cmap *m = &c->vol->cmap;
	u32 type, idx, i;
	u64 id;

	if (c->vkey != 14 || row->key_len != WAL_R10_KEY_LEN)
		return refuse(c, "root 10 row of key length", row->key_len);
	id = refs_le64(row->key);
	idx = refs_le32(row->key + WAL_R10_INDEX_OFF);
	type = refs_le32(row->key + WAL_R10_TYPE_OFF);
	if (type != WAL_R10_HEADER &&
	    !((type == WAL_R10_INITIAL || type == WAL_R10_CURRENT) && !idx))
		return refuse(c, "root 10 row type", type);
	for (i = 0; i < m->count; i++)
		if (m->e[i].id == id)
			break;
	if (i == m->count || !(m->e[i].flags & REFS_CONT_FLAG_COMPRESSED))
		return refuse(c, "root 10 row of container", id);
	return 0;
}

static int walk_tree(struct wal_ctx *c, const struct refs_tree *t,
		     refs_row_fn fn)
{
	int ret = refs_tree_iter(t, fn, c, NULL);

	return c->ret ? c->ret : ret;
}

/*
 * The root page of a 1.x table: its schema, and its second index root. The
 * reader opens no table of a schema it has no selector for (-EOPNOTSUPP);
 * that is an unknown item here.
 */
static int root_1x(struct wal_ctx *c, const struct refs_tree *t,
		   const char *kind, u32 *schema)
{
	struct refs_page *pg = NULL;
	bool ok;
	int ret;

	ret = refs_tree_root(t, &pg);
	if (ret == -EOPNOTSUPP) {
		*schema = 0;
		return 0;
	}
	if (ret)
		return ret;
	*schema = pg->schema;
	ok = refs_wallow_root2(c->vkey, pg->data + REFS_V1X_HDR_SIZE,
			       pg->size - REFS_V1X_HDR_SIZE);
	refs_page_put(pg);
	return ok ? 0 : refuse(c, kind, t->table_id);
}

static int object_1x(void *ctx, const struct refs_object *o)
{
	struct wal_ctx *c = ctx;
	struct refs_tree t = { .pc = &c->vol->pc, .cmap = &c->vol->cmap,
			       .root = &o->root, .table_id = o->id };
	u32 schema;
	int ret;

	if (!refs_wallow_object(c->vkey, o->id))
		return refuse(c, "object", o->id);
	ret = root_1x(c, &t, "second index root of object", &schema);
	if (ret) {
		c->ret = ret;
		return ret;
	}
	if (!refs_wallow_schema(c->vkey, schema) ||
	    (o->id >= WAL_FIRST_DIR && schema != 0x130))
		return refuse(c, "table schema", schema);
	return 0;
}

static int voltab_row(void *ctx, const struct refs_row *row)
{
	struct wal_ctx *c = ctx;

	if (row->key_len != 8)
		return refuse(c, "volume table key length", row->key_len);
	if (!refs_wallow_voltab_row(c->vkey, refs_le64(row->key)))
		return refuse(c, "volume table row", refs_le64(row->key));
	return 0;
}

/* The rows of object @id */
static int walk_object(struct wal_ctx *c, u64 id, refs_row_fn fn)
{
	struct refs_tree t = { .pc = &c->vol->pc, .cmap = &c->vol->cmap,
			       .table_id = id };
	struct refs_object o;
	int ret;

	ret = refs_obj_lookup(c->vol, id, &o);
	if (ret)
		return ret;
	t.root = &o.root;
	return walk_tree(c, &t, fn);
}

/*
 * ReFS 1.x (spec 057 FR-007, FR-008): six roots, no containers, no reference
 * counts. What a record holds is asked when it is changed
 * (refs_wgate_entry()): no walk over the directories at mount (FR-004).
 */
static int walk_1x(struct wal_ctx *c)
{
	struct refs_volume *vol = c->vol;
	struct refs_tree t;
	u32 i, schema;
	int ret;

	if (!refs_wallow_vbr_flags(c->vkey, vol->vbr.flags))
		return refuse(c, "VBR flags", vol->vbr.flags);
	if (vol->ck.nroots != REFS_V1X_ROOT_COUNT)
		return refuse(c, "root count", vol->ck.nroots);
	for (i = 0; i < REFS_V1X_ROOT_COUNT; i++) {
		groot_tree(vol, i, &t);
		ret = root_1x(c, &t, "second index root of table", &schema);
		if (ret)
			return ret;
		if (schema != vol->ck.groots[i].schema)
			return refuse(c, "root schema", schema);
	}
	groot_tree(vol, REFS_V1X_ROOT_SCHEMA, &t);
	ret = walk_tree(c, &t, schema_row);
	if (ret)
		return ret;
	ret = refs_obj_iter(vol, object_1x, c);
	if (c->ret)
		return c->ret;
	if (ret)
		return ret;
	ret = walk_object(c, WAL_OBJ_VOLTAB, voltab_row);
	if (ret)
		return ret;
	return walk_object(c, 0x520, sysdir_row);
}

/**
 * refs_wallow_volume() - walk a volume against the allow-list
 * @vol: the open volume
 * @msg: gets "not supported yet: unknown <item> 0x<value>" on a refusal
 * @len: room in @msg
 *
 * The flags (VBR, checkpoint, containers, container table), every global
 * root with its table and schema, the schema table and its copy, every
 * object and its table schema, the rows of root 6 and root 10 and the
 * files of the system directory (034 FR-035, 053 FR-002). 1.x: walk_1x().
 *
 * Return: 0 when everything is on the list; -EROFS with @msg set for the
 * first item that is not; -EOPNOTSUPP for a version without a list; or
 * the reader's error.
 */
int refs_wallow_volume(struct refs_volume *vol, char *msg, size_t len)
{
	struct wal_ctx c = { .vol = vol, .msg = msg, .len = len };
	struct refs_object o;
	struct refs_tree t;
	int ret;

	if (!vol)
		return -EOPNOTSUPP;
	c.vkey = refs_wver_key(&vol->vbr);
	if (refs_wver_rf1x(c.vkey))
		return walk_1x(&c);
	if (!refs_wver_known(c.vkey))
		return -EOPNOTSUPP;
	ret = walk_flags(&c);
	if (!ret)
		ret = walk_roots(&c);
	if (!ret) {
		groot_tree(vol, REFS_ROOT_SCHEMA, &t);
		ret = walk_tree(&c, &t, schema_row);
	}
	if (!ret) {
		groot_tree(vol, REFS_ROOT_SCHEMA2, &t);
		ret = walk_tree(&c, &t, schema_row);
	}
	if (!ret) {
		ret = refs_obj_iter(vol, object_one, &c);
		if (c.ret)
			ret = c.ret;
	}
	if (!ret) {
		groot_tree(vol, WAL_ROOT_BLOCK_REFS, &t);
		ret = walk_tree(&c, &t, root6_row);
	}
	if (!ret) {
		groot_tree(vol, REFS_ROOT_COMPRESSION, &t);
		ret = walk_tree(&c, &t, root10_row);
	}
	if (!ret)
		ret = refs_obj_lookup(vol, 0x520, &o);
	if (!ret) {
		memset(&t, 0, sizeof(t));
		t.pc = &vol->pc;
		t.cmap = &vol->cmap;
		t.root = &o.root;
		t.table_id = 0x520;
		ret = walk_tree(&c, &t, sysdir_row);
	}
	return ret;
}
