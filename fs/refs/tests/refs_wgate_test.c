// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wgate_test.c - KUnit tests of the writer's mount gates and policy
 * tables (spec 034 T001, T003, T003a, T003b): the namespace policy per
 * version, every allow-list item with values on and off the list, the
 * order of the mount gates on builder volumes (the request for writing,
 * read-only devices, the clean payload, 030's refusals, then the
 * allow-list), the rule of spec 042 for asking for writing, and
 * the poison path with a page corrupted under the writer. The walks of
 * real volumes are tested on the Windows captures in userspace
 * (refs_wgate_grid_test.c). Invented data only.
 */
#include <kunit/test.h>

#include "../refs_alloc.h"
#include "../refs_btree.h"
#include "../refs_crc.h"
#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_obj.h"
#include "../refs_replay.h"
#include "../refs_util.h"
#include "../refs_wckpt.h"
#include "../refs_wgate.h"
#include "../refs_wbulk.h"
#include "../refs_wconv.h"
#include "../refs_wdata.h"
#include "../refs_wext.h"
#include "../refs_wformat.h"
#include "../refs_wns.h"
#include "../refs_wobj.h"
#include "../refs_wpolicy_feat.h"
#include "../refs_wrc.h"
#include "../refs_wrec.h"
#include "../refs_wres.h"
#include "../refs_wusn.h"
#include "../refs_wver.h"
#include "refs_wfix.h"

/* T001: one entry per version with the values of the plan's table */
static void wgate_ns_policy(struct kunit *test)
{
	const struct refs_wns_policy *p;
	static const u8 bad[] = { 0, 5, 6, 8, 10, 13, 15, 255 };
	u32 i;

	KUNIT_ASSERT_EQ(test, refs_wns_policy_get(4, &p), 0);
	KUNIT_EXPECT_EQ(test, p->file_schema, 0x180);
	KUNIT_EXPECT_EQ(test, p->dir_schema, 0x190);
	KUNIT_EXPECT_EQ(test, p->file_rec_len, 640);
	KUNIT_EXPECT_EQ(test, p->dir_rec_len, 640);
	KUNIT_EXPECT_EQ(test, p->ref_row_len, 72);
	KUNIT_EXPECT_EQ(test, p->i30_len, 148);
	KUNIT_EXPECT_EQ(test, p->name_attr, 0x38);
	KUNIT_EXPECT_FALSE(test, p->hard_links);
	KUNIT_EXPECT_EQ(test, p->move_form, REFS_WNS_MOVE_RECORD);
	KUNIT_EXPECT_EQ(test, p->rmdir_keep, REFS_WNS_KEEP_OBJ_PC);
	KUNIT_EXPECT_EQ(test, p->first_file, 1);
	KUNIT_EXPECT_TRUE(test, p->rec_counter);
	KUNIT_EXPECT_FALSE(test, p->case_sensitive);

	/* 3.1 and 3.2 (spec 046): 3.4's rows in 400-byte records (F-WR-087) */
	for (i = 1; i <= 2; i++) {
		KUNIT_ASSERT_EQ(test, refs_wns_policy_get(i, &p), 0);
		KUNIT_EXPECT_EQ(test, p->file_schema, 0x110);
		KUNIT_EXPECT_EQ(test, p->dir_schema, 0x170);
		KUNIT_EXPECT_EQ(test, p->stream_schema, 0x120);
		KUNIT_EXPECT_EQ(test, p->file_rec_len, 400);
		KUNIT_EXPECT_EQ(test, p->dir_rec_len, 400);
		KUNIT_EXPECT_EQ(test, p->ref_row_len, 72);
		KUNIT_EXPECT_EQ(test, p->i30_len, 148);
		KUNIT_EXPECT_EQ(test, p->name_attr, 0x38);
		KUNIT_EXPECT_FALSE(test, p->hard_links);
		KUNIT_EXPECT_EQ(test, p->move_form, REFS_WNS_MOVE_RECORD);
		KUNIT_EXPECT_EQ(test, p->first_file, 1);
	}

	KUNIT_ASSERT_EQ(test, refs_wns_policy_get(7, &p), 0);
	KUNIT_EXPECT_EQ(test, p->file_schema, 0x1C0);
	KUNIT_EXPECT_EQ(test, p->dir_schema, 0x1D0);
	KUNIT_EXPECT_EQ(test, p->file_rec_len, 800);
	KUNIT_EXPECT_EQ(test, p->dir_rec_len, 640);
	KUNIT_EXPECT_EQ(test, p->i30_len, 140);
	KUNIT_EXPECT_EQ(test, p->name_attr, 0x39);
	KUNIT_EXPECT_TRUE(test, p->hard_links);
	KUNIT_EXPECT_EQ(test, p->move_form, REFS_WNS_MOVE_0X40);
	KUNIT_EXPECT_EQ(test, p->rmdir_keep, REFS_WNS_KEEP_OBJ);
	KUNIT_EXPECT_EQ(test, p->first_file, 2);
	KUNIT_EXPECT_EQ(test, p->stream_schema, 0x1A0);

	KUNIT_ASSERT_EQ(test, refs_wns_policy_get(14, &p), 0);
	KUNIT_EXPECT_EQ(test, p->file_schema, 0x1E0);
	KUNIT_EXPECT_EQ(test, p->dir_schema, 0x1F0);
	KUNIT_EXPECT_EQ(test, p->stream_schema, 0x200);
	KUNIT_EXPECT_EQ(test, p->file_rec_len, 0);
	KUNIT_EXPECT_EQ(test, p->ref_row_len, 84);
	KUNIT_EXPECT_FALSE(test, p->rec_counter);
	KUNIT_EXPECT_TRUE(test, p->resident_empty);
	KUNIT_EXPECT_TRUE(test, p->case_sensitive);
	for (i = 0; i < ARRAY_SIZE(bad); i++)
		KUNIT_EXPECT_EQ(test, refs_wns_policy_get(bad[i], &p),
				-EOPNOTSUPP);
	/* 3.3 is 3.4's entry (spec 046 FR-021) */
	{
		const struct refs_wns_policy *p4;
		struct refs_wns_policy x;

		KUNIT_ASSERT_EQ(test, refs_wns_policy_get(3, &p), 0);
		KUNIT_ASSERT_EQ(test, refs_wns_policy_get(4, &p4), 0);
		x = *p;
		KUNIT_EXPECT_EQ(test, x.minor, 3);
		x.minor = 4;
		/* but no reparse creates: F-WR-134 states 3.4, not 3.3 */
		KUNIT_EXPECT_FALSE(test, x.reparse_create);
		KUNIT_EXPECT_TRUE(test, p4->reparse_create);
		x.reparse_create = true;
		/* nor R-10's two-level link record (3.4 and 3.7) */
		KUNIT_EXPECT_FALSE(test, x.rp_two_level);
		KUNIT_EXPECT_TRUE(test, p4->rp_two_level);
		x.rp_two_level = true;
		/* nor R-12's two-level folder record (3.4 only) */
		KUNIT_EXPECT_FALSE(test, x.rp_dir_two_level);
		KUNIT_EXPECT_TRUE(test, p4->rp_dir_two_level);
		x.rp_dir_two_level = true;
		KUNIT_EXPECT_EQ(test, memcmp(&x, p4, sizeof(x)), 0);
	}
}

/*
 * Spec 045 part D: which volumes may hold old-form records the writer
 * converts (flags word 0x06 on 3.7 and 3.14, 0x26 on 3.14)
 */
static void wgate_old_forms(struct kunit *test)
{
	static const struct {
		u8 minor;
		u32 flags;
		bool up37, old;
	} c[] = {
		{ 4, 0x06, false, false }, { 7, 0x26, false, false },
		{ 14, 0x66, false, false }, { 7, 0x06, false, true },
		{ 14, 0x06, false, true }, { 14, 0x26, true, true },
		{ 14, 0xA6, false, false }, { 7, 0xA6, false, false },
	};
	struct refs_vbr v = { .major = REFS_MAJOR };
	u32 i;

	for (i = 0; i < ARRAY_SIZE(c); i++) {
		v.minor = c[i].minor;
		v.flags = c[i].flags;
		KUNIT_EXPECT_EQ_MSG(test, refs_wns_up37(&v), c[i].up37,
				    "case %u", i);
		KUNIT_EXPECT_EQ_MSG(test, refs_wns_old_forms(&v), c[i].old,
				    "case %u", i);
	}
}

/*
 * Spec 045 FR-001 and G-10: which older records a volume holds for writing
 * (refs_wgate_old_record()): 3.4 records on 3.7/3.14 of 3.4 origin, any
 * older record of object 0x520, 3.7 records on the fifth path (3.14 with
 * flags 0x06: Server 2022's conversions, converted by the 3.7 to 3.14
 * rule, Q-120), 3.7 records on a 3.7 volume upgraded to 3.14 (0x26);
 * never a 0x40 row of a 3.4-origin volume, never on a native volume
 */
static void wgate_old_records(struct kunit *test)
{
	static const struct {
		u8 minor;
		u32 flags;
		u64 holder;
		u16 type;
		u32 schema;
		bool ok;
	} c[] = {
		{ 7, 0x06, 0x701, 0x30, 0x180, true },
		{ 7, 0x06, 0x701, 0x10, 0x190, true },
		{ 7, 0x06, 0x701, 0x40, 0x180, false },
		{ 7, 0x06, 0x701, 0x30, 0x110, false },
		{ 14, 0x06, 0x701, 0x30, 0x180, true },
		{ 14, 0x06, 0x701, 0x30, 0x1C0, true },
		{ 14, 0x06, 0x600, 0x10, 0x1D0, true },
		{ 14, 0x06, 0x701, 0x40, 0x1C0, false },
		{ 14, 0x06, 0x520, 0x30, 0x1C0, true },
		{ 14, 0x06, 0x520, 0x30, 0x180, true },
		{ 14, 0x26, 0x701, 0x40, 0x1C0, true },
		{ 14, 0x26, 0x701, 0x30, 0x180, false },
		{ 14, 0x66, 0x701, 0x30, 0x1C0, false },
		{ 7, 0x26, 0x701, 0x30, 0x180, false },
		{ 4, 0x06, 0x701, 0x30, 0x180, false },
	};
	struct refs_vbr v = { .major = REFS_MAJOR };
	u32 i;

	for (i = 0; i < ARRAY_SIZE(c); i++) {
		v.minor = c[i].minor;
		v.flags = c[i].flags;
		KUNIT_EXPECT_EQ_MSG(test,
				    refs_wgate_old_record(&v, c[i].holder,
							  c[i].type,
							  c[i].schema),
				    c[i].ok, "case %u", i);
	}
}

/* T003: each item on and off the list, per version */
static void wgate_allow_items(struct kunit *test)
{
	static const u8 n_vdi[] = { 'V', 0, 'o', 0, 'l', 0, 'u', 0, 'm', 0,
		'e', 0, ' ', 0, 'D', 0, 'i', 0, 'r', 0, 'e', 0, 'c', 0, 't', 0,
		' ', 0, 'I', 0, 'O', 0, ' ', 0, 'F', 0, 'i', 0, 'l', 0, 'e', 0 };
	static const u8 n_cj[] = { 'C', 0, 'h', 0, 'a', 0, 'n', 0, 'g', 0,
		'e', 0, ' ', 0, 'J', 0, 'o', 0, 'u', 0, 'r', 0, 'n', 0, 'a', 0,
		'l', 0 };
	static const u8 n_x[] = { 'x', 0, '.', 0, 't', 0, 'x', 0, 't', 0 };
	u8 *r6 = kunit_kzalloc(test, 2080, GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, r6);
	/* VBR and checkpoint flags (F-WR-010, F-WR-022, F-WR-072) */
	KUNIT_EXPECT_TRUE(test, refs_wallow_vbr_flags(4, 0x6));
	KUNIT_EXPECT_TRUE(test, refs_wallow_vbr_flags(7, 0x26));
	/* 3.4 upgraded by Server 2022 or 2025 (F-WR-125 Q-107 (2)) */
	KUNIT_EXPECT_TRUE(test, refs_wallow_vbr_flags(7, 0x6));
	KUNIT_EXPECT_TRUE(test, refs_wallow_vbr_flags(14, 0x6));
	KUNIT_EXPECT_TRUE(test, refs_wallow_vbr_flags(14, 0x66));
	KUNIT_EXPECT_FALSE(test, refs_wallow_vbr_flags(14, 0x66 | 0x80));
	KUNIT_EXPECT_FALSE(test, refs_wallow_vbr_flags(7, 0x66));
	KUNIT_EXPECT_FALSE(test, refs_wallow_vbr_flags(5, 0x26));
	KUNIT_EXPECT_TRUE(test, refs_wallow_ckpt_flags(4, 0x2));
	KUNIT_EXPECT_TRUE(test, refs_wallow_ckpt_flags(14, 0x2682));
	KUNIT_EXPECT_TRUE(test, refs_wallow_ckpt_flags(14, 0x26C2));
	KUNIT_EXPECT_FALSE(test, refs_wallow_ckpt_flags(14, 0x682));
	/* F-CKPT-056: resilient Storage Spaces, bit 0x2 clear */
	KUNIT_EXPECT_TRUE(test, refs_wallow_ckpt_flags(14, 0x2680));
	KUNIT_EXPECT_TRUE(test, refs_wallow_ckpt_flags(14, 0x268A));
	KUNIT_EXPECT_FALSE(test, refs_wallow_ckpt_flags(14, 0x260A));
	KUNIT_EXPECT_FALSE(test, refs_wallow_ckpt_flags(7, 0xA));
	KUNIT_EXPECT_TRUE(test, refs_wallow_ckpt_flags(7, 0x0));
	KUNIT_EXPECT_TRUE(test, refs_wallow_ckpt_flags(4, 0x0));
	KUNIT_EXPECT_FALSE(test, refs_wallow_ckpt_flags(14, 0x0));
	KUNIT_EXPECT_FALSE(test, refs_wallow_ckpt_flags(14, 0x26C0));
	KUNIT_EXPECT_FALSE(test, refs_wallow_ckpt_flags(14, 0x0680));
	KUNIT_EXPECT_FALSE(test, refs_wallow_ckpt_flags(7, 0x2682));
	/* every Server 2025 upgrade to 3.14 (F-CKPT-054), kept as found */
	KUNIT_EXPECT_TRUE(test, refs_wallow_ckpt_flags(14, 0x2602));
	KUNIT_EXPECT_FALSE(test, refs_wallow_ckpt_flags(7, 0x2602));
	/* a deduplicated Server 2025 volume, 0x20 set or cleared (F-CKPT-055) */
	KUNIT_EXPECT_TRUE(test, refs_wallow_ckpt_flags(14, 0x27B2));
	KUNIT_EXPECT_TRUE(test, refs_wallow_ckpt_flags(14, 0x2792));
	KUNIT_EXPECT_FALSE(test, refs_wallow_ckpt_flags(14, 0x07B2));
	KUNIT_EXPECT_FALSE(test, refs_wallow_ckpt_flags(14, 0x27F2));
	KUNIT_EXPECT_FALSE(test, refs_wallow_ckpt_flags(7, 0x27B2));
	/* containers (F-WR-042) and the container table word (F-FEAT-051) */
	KUNIT_EXPECT_TRUE(test, refs_wallow_cont_flags(4, 0x0040));
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_flags(4, 0x2000));
	KUNIT_EXPECT_TRUE(test, refs_wallow_cont_flags(14, 0x2440));
	KUNIT_EXPECT_TRUE(test, refs_wallow_cont_flags(7, 0x4001));
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_flags(14, 0x0002));
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_flags(14, 0x0008));
	/* spec 053 FR-002: compressed and compacted, a reserve with data */
	KUNIT_EXPECT_TRUE(test, refs_wallow_cont_flags(14, 0x000A));
	KUNIT_EXPECT_TRUE(test, refs_wallow_cont_flags(14, 0x0440));
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_flags(7, 0x000A));
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_flags(7, 0x0440));
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_flags(4, 0x000A));
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_flags(14, 0x400A));
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_flags(14, 0x10000));
	KUNIT_EXPECT_TRUE(test, refs_wallow_cont_root(4, 0x7));
	KUNIT_EXPECT_TRUE(test, refs_wallow_cont_root(14, 0xF));
	/* bit 0x8 clear: the migration is pending, refused (owner rule) */
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_root(14, 0x7));
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_root(7, 0x7));
	/* 3.1 to 3.3 (spec 046 FR-002, FR-003, FR-007; F-WR-130) */
	KUNIT_EXPECT_TRUE(test, refs_wallow_vbr_flags(1, 0x0A));
	KUNIT_EXPECT_TRUE(test, refs_wallow_vbr_flags(2, 0x0A));
	KUNIT_EXPECT_TRUE(test, refs_wallow_vbr_flags(3, 0x06));
	KUNIT_EXPECT_FALSE(test, refs_wallow_vbr_flags(3, 0x0A));
	KUNIT_EXPECT_FALSE(test, refs_wallow_vbr_flags(1, 0x06));
	KUNIT_EXPECT_TRUE(test, refs_wallow_ckpt_flags(1, 0x0));
	KUNIT_EXPECT_FALSE(test, refs_wallow_ckpt_flags(1, 0x2));
	KUNIT_EXPECT_TRUE(test, refs_wallow_ckpt_flags(2, 0x2));
	KUNIT_EXPECT_TRUE(test, refs_wallow_ckpt_flags(3, 0x2));
	KUNIT_EXPECT_FALSE(test, refs_wallow_ckpt_flags(3, 0x0));
	KUNIT_EXPECT_TRUE(test, refs_wallow_cont_flags(3, 0x0201));
	KUNIT_EXPECT_TRUE(test, refs_wallow_cont_flags(3, 0x0040));
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_flags(2, 0x0040));
	KUNIT_EXPECT_TRUE(test, refs_wallow_cont_flags(1, 0x0201));
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_flags(3, 0x2000));
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_flags(3, 0x4001));
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_flags(4, 0x0201));
	KUNIT_EXPECT_TRUE(test, refs_wallow_cont_root(3, 0x7));
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_root(3, 0x0));
	KUNIT_EXPECT_TRUE(test, refs_wallow_cont_root(1, 0x0));
	KUNIT_EXPECT_TRUE(test, refs_wallow_cont_root(2, 0x0));
	KUNIT_EXPECT_FALSE(test, refs_wallow_cont_root(2, 0x7));
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema(3, 0x1A0));
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema(1, 0x110));
	KUNIT_EXPECT_FALSE(test, refs_wallow_schema(1, 0x180));
	KUNIT_EXPECT_FALSE(test, refs_wallow_schema(2, 0x190));
	KUNIT_EXPECT_FALSE(test, refs_wallow_schema(2, 0x1A0));
	KUNIT_EXPECT_TRUE(test, refs_wallow_object(3, 0x520));
	KUNIT_EXPECT_FALSE(test, refs_wallow_object(3, 0x30));
	KUNIT_EXPECT_FALSE(test, refs_wallow_object(3, 0x40));
	KUNIT_EXPECT_TRUE(test, refs_wallow_sysfile(3, n_vdi, sizeof(n_vdi) / 2));
	KUNIT_EXPECT_TRUE(test, refs_wallow_sysfile(1, n_cj, sizeof(n_cj) / 2));
	/* schemas (F-WR-109) */
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema(4, 0xE0F0));
	KUNIT_EXPECT_FALSE(test, refs_wallow_schema(4, 0x1C0));
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema(7, 0x1D0));
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema(14, 0xE140));
	KUNIT_EXPECT_FALSE(test, refs_wallow_schema(14, 0x0004));
	KUNIT_EXPECT_FALSE(test, refs_wallow_schema(14, 0xE050));
	KUNIT_EXPECT_FALSE(test, refs_wallow_schema(14, 0x1234));
	/* schema table rows: 3.4's kept on Server 2025's upgrade (Q-110 (1)) */
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema_row(14, 0x66, 0x2682, 0xE140));
	KUNIT_EXPECT_FALSE(test, refs_wallow_schema_row(14, 0x66, 0x2682, 0x4));
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema_row(14, 0x06, 0x2602, 0x4));
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema_row(14, 0x06, 0x2602, 0x6));
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema_row(14, 0x06, 0x2602, 0xE050));
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema_row(14, 0x06, 0x2602, 0xE070));
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema_row(14, 0x06, 0x2602, 0xE0E0));
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema_row(14, 0x06, 0x2602, 0xE0F0));
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema_row(14, 0x06, 0x2602, 0xE140));
	KUNIT_EXPECT_FALSE(test, refs_wallow_schema_row(14, 0x06, 0x2602, 0x1234));
	/* the Windows 11 form (0x602) is not this one */
	KUNIT_EXPECT_FALSE(test, refs_wallow_schema_row(14, 0x06, 0x602, 0x4));
	/* 3.7 upgraded to 3.14 keeps 3.7's rows, 3.4's among them (F-WR-126) */
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema_row(14, 0x26, 0x2602, 0x4));
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema_row(14, 0x26, 0x2602, 0x1C0));
	KUNIT_EXPECT_FALSE(test, refs_wallow_schema_row(14, 0x26, 0x2602, 0x1234));
	KUNIT_EXPECT_FALSE(test, refs_wallow_schema_row(14, 0x26, 0x2682, 0x4));
	KUNIT_EXPECT_FALSE(test, refs_wallow_schema_row(14, 0x0A, 0x2602, 0x4));
	KUNIT_EXPECT_TRUE(test, refs_wallow_schema_row(7, 0x06, 0x2, 0x4));
	/* objects (F-WR-068, F-WR-025) */
	KUNIT_EXPECT_TRUE(test, refs_wallow_object(4, 0x520));
	KUNIT_EXPECT_TRUE(test, refs_wallow_object(7, 0x701));
	KUNIT_EXPECT_TRUE(test, refs_wallow_object(14, 0x40));
	KUNIT_EXPECT_FALSE(test, refs_wallow_object(7, 0x40));
	KUNIT_EXPECT_FALSE(test, refs_wallow_object(14, 0x700));
	KUNIT_EXPECT_FALSE(test, refs_wallow_object(14, 0x510));
	KUNIT_EXPECT_FALSE(test, refs_wallow_object(14, 0xB));
	/* root 6 rows (F-WR-046) */
	refs_put_le32(r6 + 0x10, 1);
	refs_put_le32(r6 + 0x14, 1);
	KUNIT_EXPECT_TRUE(test, refs_wallow_root6_row(14, r6, 2080));
	KUNIT_EXPECT_FALSE(test, refs_wallow_root6_row(14, r6, 2072));
	refs_put_le32(r6 + 0x10, 0x2825E001);
	KUNIT_EXPECT_TRUE(test, refs_wallow_root6_row(14, r6, 2080));
	refs_put_le32(r6 + 0x10, 0xFFFFF001);
	KUNIT_EXPECT_TRUE(test, refs_wallow_root6_row(14, r6, 2080));
	refs_put_le32(r6 + 0x10, 0x2825E000);
	KUNIT_EXPECT_FALSE(test, refs_wallow_root6_row(14, r6, 2080));
	refs_put_le32(r6 + 0x10, 0);
	KUNIT_EXPECT_FALSE(test, refs_wallow_root6_row(14, r6, 2080));
	refs_put_le32(r6 + 0x10, 1);
	refs_put_le32(r6 + 0x14, 2);
	KUNIT_EXPECT_FALSE(test, refs_wallow_root6_row(14, r6, 2080));
	refs_put_le32(r6 + 0x14, 1);
	/* deduplication's flags: 3.14 only, never both (055 FR-004) */
	KUNIT_EXPECT_TRUE(test, refs_wallow_root6_row(4, r6, 2080));
	refs_put_le16(r6 + 0x1C + 2 * 7, 0x8002);
	refs_put_le16(r6 + 0x1C + 2 * 9, 0x4000);
	refs_put_le32(r6 + 0x10, 0xC0000001);
	KUNIT_EXPECT_TRUE(test, refs_wallow_root6_row(14, r6, 2080));
	KUNIT_EXPECT_FALSE(test, refs_wallow_root6_row(7, r6, 2080));
	KUNIT_EXPECT_FALSE(test, refs_wallow_root6_row(4, r6, 2080));
	/* 3.1 to 3.3: release 2.3's form check (refs_wrc_load() refuses) */
	KUNIT_EXPECT_TRUE(test, refs_wallow_root6_row(1, r6, 2080));
	KUNIT_EXPECT_TRUE(test, refs_wallow_root6_row(3, r6, 2080));
	KUNIT_EXPECT_FALSE(test, refs_wallow_root6_row(3, r6, 2072));
	KUNIT_EXPECT_FALSE(test, refs_wallow_root6_row(5, r6, 2080));
	refs_put_le16(r6 + 0x1C + 2 * 9, 0xC000);
	KUNIT_EXPECT_FALSE(test, refs_wallow_root6_row(14, r6, 2080));
	refs_put_le16(r6 + 0x1C + 2 * 7, 0);
	refs_put_le16(r6 + 0x1C + 2 * 9, 0);
	refs_put_le32(r6 + 0x10, 1);
	/* system files (F-WR-037, F-USN-001) */
	KUNIT_EXPECT_TRUE(test, refs_wallow_sysfile(4, n_vdi, sizeof(n_vdi) / 2));
	KUNIT_EXPECT_FALSE(test, refs_wallow_sysfile(14, n_vdi,
						     sizeof(n_vdi) / 2));
	KUNIT_EXPECT_TRUE(test, refs_wallow_sysfile(14, n_cj, sizeof(n_cj) / 2));
	KUNIT_EXPECT_FALSE(test, refs_wallow_sysfile(7, n_x, sizeof(n_x) / 2));
	KUNIT_EXPECT_FALSE(test, refs_wallow_sysfile(7, n_cj,
						     sizeof(n_cj) / 2 - 1));
}

/* Both checkpoints of the image without the clean payload (F-WR-006) */
static void make_unclean(struct wfx *w)
{
	u32 cs = w->bp.cluster_size, c;

	for (c = 0; c < 2; c++) {
		u8 *ck = w->img + (c ? RB_CKPT_LCN1 : RB_CKPT_LCN0) * (u64)cs;

		rb_put32(ck + REFS_CKPT_PAYLOAD_OFF, 0);
		rb_put32(ck + REFS_CKPT_PAYLOAD_LEN, 0);
		rb_ckpt_fix_csum(ck, cs);
	}
}

/*
 * Both checkpoints of a 3.14 image in Windows 11's layout (F-CKPT-052
 * "Windows 11's layout", F-CKPT-006, F-CKPT-016, F-CKPT-017): root offset
 * array at +0xA8, self reference at 0xE0, the 13 roots after it, the
 * payload after the roots, the extra area at +0xA4's 0x3A8 (the builder's
 * flags 0x2682); @a4 other than 0x3A8 makes a variant the facts do not
 * describe
 */
#define W11_MSG_OTHER \
	"not supported yet: a 3.14 checkpoint layout the facts do not describe (self offset 0xe0)"

static void make_w11(struct wfx *w, u32 a4)
{
	u32 cs = w->bp.cluster_size, c, i;
	u8 *t = kunit_kzalloc(w->test, cs, GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(w->test, t);
	for (c = 0; c < 2; c++) {
		u8 *ck = w->img + (c ? RB_CKPT_LCN1 : RB_CKPT_LCN0) * (u64)cs;
		u32 rs = refs_le32(ck + REFS_CKPT_REF_SIZE_OFF);
		u32 arr = refs_le32(ck + REFS_CKPT_ROOT_LIST_OFF);
		u32 self = refs_le32(ck + REFS_CKPT_SELF_REF_OFF);
		u32 pl = refs_le32(ck + REFS_CKPT_PAYLOAD_OFF);
		u32 pl_len = refs_le32(ck + REFS_CKPT_PAYLOAD_LEN);
		u32 to = REFS_WCKPT_W11_SELF + 14 * rs;

		memcpy(t, ck, cs);
		memset(ck + REFS_CKPT_ROOT_LIST_OFF, 0,
		       cs - REFS_CKPT_ROOT_LIST_OFF);
		rb_put32(ck + REFS_CKPT_ROOT_LIST_OFF, REFS_WCKPT_W11_ARR);
		rb_put32(ck + REFS_CKPT_ROOT_ARRAY_LEN_OFF,
			 REFS_WCKPT_W11_ARR_LEN);
		for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
			u32 off = REFS_WCKPT_W11_SELF + (i + 1) * rs;

			rb_put32(ck + REFS_WCKPT_W11_ARR + 4 * i, off);
			memcpy(ck + off, t + refs_le32(t + arr + 4 * i), rs);
		}
		memcpy(ck + REFS_WCKPT_W11_SELF, t + self, rs);
		rb_put32(ck + REFS_CKPT_SELF_REF_OFF, REFS_WCKPT_W11_SELF);
		if (pl_len) {
			memcpy(ck + to, t + pl, pl_len);
			rb_put32(ck + REFS_CKPT_PAYLOAD_OFF, to);
		}
		rb_put32(ck + REFS_WCKPT_EXTRA_OFF_OFF, a4);
		ck[REFS_WCKPT_W11_EXTRA] = REFS_WCKPT_EXTRA_LEN;
		rb_ckpt_fix_csum(ck, cs);
	}
}

/*
 * Q-119 (b), owner decision 2026-12-14: a 3.14 checkpoint in Windows 11's
 * layout passes the gate (the writer keeps it, F-WR-125 "Q-119 (b)"), as
 * does the version's own; a layout the facts do not describe is refused
 * before any replay or write, the request and the device still first
 */
static void wgate_w11_ckpt(struct kunit *test)
{
	char *msg = kunit_kzalloc(test, REFS_WGATE_MSG_LEN, GFP_KERNEL);
	int l;

	KUNIT_ASSERT_NOT_NULL(test, msg);
	for (l = 0; l < 6; l++) {
		struct wfx *w = wfx_make(test, l);

		if (w->bp.minor != 14) {
			wfx_free(w);
			continue;
		}
		make_w11(w, REFS_WCKPT_W11_EXTRA);
		wfx_mem(w);
		wfx_open(w);
		/* the reader takes it, the gate too */
		KUNIT_EXPECT_EQ(test, w->vol->vbr.minor, 14);
		KUNIT_EXPECT_FALSE(test, w->vol->ck.unclean);
		KUNIT_EXPECT_EQ(test, refs_wgate_early(w->vol, REFS_WGATE_RW, msg,
						       REFS_WGATE_MSG_LEN), 0);
		/* (the builder volumes' container flags stop refs_wgate_mount()) */
		wfx_free(w);

		/* +0xA4 not 0x3A8 with flag 0x2000: not a layout of the facts */
		w = wfx_make(test, l);
		make_w11(w, REFS_WCKPT_W11_EXTRA + 8);
		wfx_mem(w);
		wfx_open(w);
		KUNIT_EXPECT_FALSE(test, w->vol->ck.unclean);
		KUNIT_EXPECT_EQ(test, refs_wgate_early(w->vol, REFS_WGATE_RW, msg,
						       REFS_WGATE_MSG_LEN), -EROFS);
		KUNIT_EXPECT_EQ(test, strcmp(msg, W11_MSG_OTHER), 0);
		KUNIT_EXPECT_EQ(test, refs_wgate_mount(w->vol, REFS_WGATE_RW, msg,
						       REFS_WGATE_MSG_LEN), -EROFS);
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "do not describe"));
		/* the request and the device still come first */
		KUNIT_EXPECT_EQ(test, refs_wgate_early(w->vol, 0, msg,
						       REFS_WGATE_MSG_LEN), -EROFS);
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "-o rw"));
		KUNIT_EXPECT_EQ(test, refs_wgate_early(w->vol, REFS_WGATE_RW |
						       REFS_WGATE_RODEV, msg,
						       REFS_WGATE_MSG_LEN), -EROFS);
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "Storage Spaces"));
		wfx_free(w);

		/* the version's own layout (0xE8) passes this gate */
		w = wfx_make(test, l);
		wfx_mem(w);
		wfx_open(w);
		KUNIT_EXPECT_EQ(test, refs_wgate_early(w->vol, REFS_WGATE_RW, msg,
						       REFS_WGATE_MSG_LEN), 0);
		wfx_free(w);
	}
}

/* T003a: the gates in their order, on builder volumes */
static void wgate_mount_order(struct kunit *test)
{
	char *msg = kunit_kzalloc(test, REFS_WGATE_MSG_LEN, GFP_KERNEL);
	int l;

	KUNIT_ASSERT_NOT_NULL(test, msg);
	for (l = 0; l < 6; l++) {
		struct wfx *w = wfx_make(test, l);

		wfx_mem(w);
		wfx_open(w);
		/* without the request: the message names rw */
		KUNIT_EXPECT_EQ(test, refs_wgate_mount(w->vol, 0, msg,
						       REFS_WGATE_MSG_LEN), -EROFS);
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "-o rw"));
		/*
		 * a read-only device (spec 056 FR-002): the whole message,
		 * which names spaces set up without --read-write, fits
		 */
		KUNIT_EXPECT_EQ(test, refs_wgate_mount(w->vol, REFS_WGATE_RW |
						       REFS_WGATE_RODEV, msg,
						       REFS_WGATE_MSG_LEN), -EROFS);
		KUNIT_EXPECT_STREQ(test, msg, REFS_WGATE_RODEV_MSG);
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "--read-write"));
		KUNIT_EXPECT_NULL(test, strstr(msg, "not supported yet"));
		/*
		 * spec 056 FR-002: a writable device passes the early gate
		 * whatever lies under it (spaces are not detected); the
		 * former spaces bit 0x2 refuses nothing
		 */
		KUNIT_EXPECT_EQ(test, refs_wgate_early(w->vol, REFS_WGATE_RW,
						       msg, REFS_WGATE_MSG_LEN),
				0);
		KUNIT_EXPECT_EQ(test, refs_wgate_early(w->vol, REFS_WGATE_RW |
						       0x2, msg,
						       REFS_WGATE_MSG_LEN), 0);
		/*
		 * 3.4 and 3.7 at 64 KiB pass the cluster size (F-WR-115); the
		 * builder's invented volume is not on the list
		 */
		KUNIT_EXPECT_EQ(test, refs_wgate_mount(w->vol, REFS_WGATE_RW,
						       msg, REFS_WGATE_MSG_LEN),
				-EROFS);
		KUNIT_EXPECT_NULL(test, strstr(msg, "64 KiB"));
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "unknown"));
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "not supported yet: "));
		wfx_free(w);

		/*
		 * not shut down cleanly (spec 042 FR-006): the checks a replay
		 * cannot change come first (the device), then the hook spec
		 * 041 replaces, before the allow-list
		 */
		w = wfx_make(test, l);
		make_unclean(w);
		wfx_mem(w);
		wfx_open(w);
		KUNIT_ASSERT_TRUE(test, w->vol->ck.unclean);
		KUNIT_EXPECT_EQ(test, refs_wgate_mount(w->vol, REFS_WGATE_RW |
						       REFS_WGATE_RODEV, msg,
						       REFS_WGATE_MSG_LEN), -EROFS);
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "Storage Spaces"));
		KUNIT_EXPECT_EQ(test, refs_wgate_mount(w->vol, REFS_WGATE_RW, msg,
						       REFS_WGATE_MSG_LEN), -EROFS);
		KUNIT_EXPECT_EQ(test, strcmp(msg,
					     "not supported yet: volume not shut down cleanly"),
				0);
		KUNIT_EXPECT_EQ(test, refs_wgate_unclean(w->vol, 0, msg,
							 REFS_WGATE_MSG_LEN),
				-EROFS);
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "not shut down cleanly"));
		/* the gates before spec 041's replay pass it */
		KUNIT_EXPECT_EQ(test, refs_wgate_early(w->vol, REFS_WGATE_RW, msg,
						       REFS_WGATE_MSG_LEN), 0);
		KUNIT_EXPECT_EQ(test, refs_wgate_early(w->vol, REFS_WGATE_RW |
						       REFS_WGATE_RODEV, msg,
						       REFS_WGATE_MSG_LEN), -EROFS);
		/*
		 * 041 FR-003: the discard checkpoint of the mount's own replay
		 * is accepted, any other clock refused
		 */
		KUNIT_EXPECT_EQ(test, refs_wgate_unclean(w->vol,
							 w->vol->ck.clock + 1,
							 msg, REFS_WGATE_MSG_LEN),
				-EROFS);
		KUNIT_EXPECT_EQ(test, refs_wgate_unclean(w->vol, w->vol->ck.clock,
							 msg, REFS_WGATE_MSG_LEN),
				0);
		refs_wgate_mount_replayed(w->vol, REFS_WGATE_RW, w->vol->ck.clock,
					  msg, REFS_WGATE_MSG_LEN);
		KUNIT_EXPECT_NULL(test, strstr(msg, "not shut down cleanly"));
		KUNIT_EXPECT_EQ(test, refs_wgate_mount_replayed(w->vol,
								REFS_WGATE_RW, 0,
								msg,
								REFS_WGATE_MSG_LEN),
				-EROFS);
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "not shut down cleanly"));
		/* the request still comes first */
		KUNIT_EXPECT_EQ(test, refs_wgate_mount(w->vol, 0, msg,
						       REFS_WGATE_MSG_LEN), -EROFS);
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "-o rw"));
		wfx_free(w);
	}
	/* other versions: refused naming the version */
	{
		struct refs_volume vol = {};

		/* 3.1 and 3.2 are written since spec 046 (2026-12-15) */
		vol.vbr.major = 3;
		vol.vbr.minor = 5;
		KUNIT_EXPECT_EQ(test, refs_wgate_mount(&vol, REFS_WGATE_RW, msg,
						       REFS_WGATE_MSG_LEN), -EROFS);
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "ReFS 3.5"));
		vol.vbr.minor = 9;
		KUNIT_EXPECT_EQ(test, refs_wgate_mount(&vol, REFS_WGATE_RW, msg,
						       REFS_WGATE_MSG_LEN), -EROFS);
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "ReFS 3.9"));
		vol.vbr.v1x = true;
		vol.vbr.major = 1;
		vol.vbr.minor = 3;
		KUNIT_EXPECT_EQ(test, refs_wgate_mount(&vol, REFS_WGATE_RW, msg,
						       REFS_WGATE_MSG_LEN), -EROFS);
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "ReFS 1.3"));
	}
}

/*
 * Spec 042 FR-002, FR-008, FR-010 (T004): a mount writes only when it
 * asked for writing (rw, or the alias experimental_write), and ro wins.
 * The kernel's inputs: ro is SB_RDONLY in the flags (MS_RDONLY, "ro" in
 * the data or the new mount API's flag), rw is SB_RDONLY in the mask
 * without it in the flags ("rw" in the data or the new mount API's flag);
 * a plain mount sets neither.
 */
static void wgate_asked(struct kunit *test)
{
	static const struct {
		bool ro, rw, alias, want;
	} t[] = {
		{ false, false, false, false },	/* plain mount, defaults */
		{ false, true, false, true },	/* -o rw */
		{ true, false, false, false },	/* -o ro */
		{ false, false, true, true },	/* experimental_write alone */
		{ false, true, true, true },	/* rw,experimental_write (2.1) */
		{ true, false, true, false },	/* ro,experimental_write */
		{ true, true, false, false },	/* refs-fuse rw,ro (refused there) */
		{ true, true, true, false },
	};
	u32 i;

	for (i = 0; i < ARRAY_SIZE(t); i++)
		KUNIT_EXPECT_EQ_MSG(test, refs_wgate_asked(t[i].ro, t[i].rw,
							   t[i].alias),
				    t[i].want, "case %u", i);
}

/*
 * T003b: a page corrupted under the writer: the load fails, the gate
 * poisons the mount, every later change fails with -EIO, nothing is
 * written, and the volume still reads (the corrupt page aside)
 */
static void wgate_poison(struct kunit *test)
{
	int l;

	for (l = 0; l < 3; l++) {
		struct wfx *w = wfx_make(test, l);
		struct refs_wgate g = {};
		struct refs_wtx_tbl tbl;
		struct refs_wnode n;
		struct refs_pageref root;
		u8 junk[64];
		u32 cs = w->bp.cluster_size;
		int ret;

		wfx_mem(w);
		wfx_open(w);
		KUNIT_EXPECT_EQ(test, refs_wgate_check(&g), 0);
		KUNIT_ASSERT_EQ(test, wfx_begin(w), 0);
		/* a change first, then the corrupt page of root 12 is met */
		wfx_touch_root(w, REFS_ROOT_ALLOC_MEDIUM);
		root = *refs_wtx_root(&w->tx, REFS_ROOT_ALLOC_SMALL);
		memset(junk, 0xA5, sizeof(junk));
		KUNIT_ASSERT_EQ(test, refs_dev_write(w->mem, root.lcn[0] * (u64)cs +
						     0x100, junk, sizeof(junk)), 0);
		KUNIT_ASSERT_EQ(test, refs_wtx_global_tbl(REFS_ROOT_ALLOC_SMALL,
							  &tbl), 0);
		ret = refs_wtx_load(&w->tx, &tbl, &root, true, &n);
		KUNIT_ASSERT_TRUE(test, ret < 0);
		KUNIT_EXPECT_EQ(test, refs_wgate_poison(&g, &w->tx, ret), ret);
		KUNIT_EXPECT_EQ(test, refs_wgate_check(&g), -EIO);
		KUNIT_EXPECT_EQ(test, w->tx.state, REFS_WTX_FAILED);
		KUNIT_EXPECT_EQ(test, w->al.npoison, 1);
		KUNIT_EXPECT_EQ(test, refs_wtx_commit(&w->tx, true), -EIO);
		KUNIT_EXPECT_EQ(test, refs_wtx_dismount(&w->tx, NULL), -EIO);
		/* the first error stays */
		KUNIT_EXPECT_EQ(test, refs_wgate_poison(&g, NULL, -ENOSPC), ret);
		/* reading goes on: the object table still answers */
		{
			struct refs_object o;

			KUNIT_EXPECT_EQ(test, refs_obj_lookup(w->vol, 0x500, &o), 0);
			KUNIT_EXPECT_EQ(test, o.id, 0x500);
		}
		wfx_free(w);
	}
}

/*
 * Q-108: the upgrade paths the writer takes and the ones it refuses with
 * the path named (F-WR-125 "Added 2026-12-08 (Q-108 (2))", F-CKPT-054);
 * an allow-list: any other combination of known values is refused too
 */
static void wgate_upgrade_paths(struct kunit *test)
{
	static const struct {
		u8 minor;
		u32 vbr, ck, log;
		int ret;
		const char *says;
	} c[] = {
		/* native volumes, the log not looked at */
		{ 1, 0x0A, 0x0, 0, 0, NULL },
		{ 2, 0x0A, 0x2, 0, 0, NULL },
		{ 3, 0x06, 0x2, 0, 0, NULL },
		{ 4, 0x06, 0x2, 0, 0, NULL },
		/* 3.1 to 3.3 in any other form (spec 046 FR-006) */
		{ 1, 0x0A, 0x2, 0, -EROFS, "writing 3.1 with boot sector flags 0xa" },
		{ 2, 0x0A, 0x0, 0, -EROFS, "writing 3.2 with" },
		{ 3, 0x0A, 0x2, 0, -EROFS, "writing 3.3 with boot sector flags 0xa" },
		{ 3, 0x06, 0x0, 0, -EROFS, "writing 3.3 with" },
		{ 2, 0x06, 0x2, 0, -EROFS, "writing 3.2 with" },
		{ 7, 0x26, 0x2, 0, 0, NULL },
		{ 14, 0x66, 0x2682, 0, 0, NULL },
		{ 14, 0x66, 0x26C2, 0x40, 0, NULL },
		/* deduplicated by Server 2025, 0x20 set or cleared (F-CKPT-055) */
		{ 14, 0x66, 0x27B2, 0x40, 0, NULL },
		{ 14, 0x66, 0x2792, 0x40, 0, NULL },
		{ 14, 0x06, 0x27B2, 0x40, -EROFS, "checkpoint flags 0x27b2" },
		/* 3.4 upgraded by Server 2022 and by Server 2025 */
		{ 7, 0x06, 0x2, 0, 0, NULL },
		{ 14, 0x06, 0x2602, 0x40, 0, NULL },
		/* a 3.1 or 3.2 source, at every version */
		{ 4, 0x0A, 0x2, 0, -EROFS, "3.1 or 3.2 volume upgraded to 3.4" },
		{ 7, 0x0A, 0x2, 0, -EROFS, "3.1 or 3.2 volume upgraded to 3.7" },
		{ 14, 0x0A, 0x2602, 0x40, -EROFS, "3.1 or 3.2" },
		{ 14, 0x0A, 0x602, 0x38, -EROFS, "3.1 or 3.2" },
		/* Windows 11: no 0x2000, or the 0x38 log kept */
		{ 14, 0x06, 0x602, 0x38, -EROFS, "Windows 11 upgrade" },
		{ 14, 0x06, 0x602, 0x40, -EROFS, "Windows 11 upgrade" },
		{ 14, 0x06, 0x2602, 0x38, -EROFS, "Windows 11 upgrade" },
		/* 3.7 upgraded by Server 2025 or refs-upgrade U3 (spec 045) */
		{ 14, 0x26, 0x2602, 0x40, 0, NULL },
		{ 14, 0x26, 0x2602, 0x38, -EROFS, "log is not in the 3.14 form" },
		{ 14, 0x26, 0x2682, 0x40, -EROFS, "checkpoint flags 0x2682" },
		/* the Server 2025 form with its log unreadable */
		{ 14, 0x06, 0x2602, 0, -EROFS, "log is not in the 3.14 form" },
		{ 14, 0x26, 0x2602, 0, -EROFS, "log is not in the 3.14 form" },
		/* known values, unknown combinations */
		{ 14, 0x06, 0x2682, 0x40, -EROFS, "checkpoint flags 0x2682" },
		{ 14, 0x66, 0x2602, 0x40, -EROFS, "boot sector flags 0x66" },
		{ 7, 0x26, 0x2, 0x40, 0, NULL },
		/* F-CKPT-056: native forms on resilient Storage Spaces */
		{ 14, 0x66, 0x2680, 0x40, 0, NULL },
		{ 14, 0x66, 0x268A, 0x40, 0, NULL },
		{ 14, 0x06, 0x268A, 0x40, -EROFS, "checkpoint flags 0x268a" },
		{ 7, 0x26, 0x0, 0x40, 0, NULL },
		{ 4, 0x06, 0x0, 0x40, 0, NULL },
		{ 14, 0x06, 0x2680, 0x40, -EROFS, "checkpoint flags 0x2680" },
		/* values the allow-list does not know: refused there */
		{ 7, 0x06, 0x2602, 0, 0, NULL },
		{ 14, 0x66, 0x682, 0, 0, NULL },
	};
	char msg[REFS_WGATE_MSG_LEN];
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(c); i++) {
		int ret = refs_wgate_path(c[i].minor, c[i].vbr, c[i].ck,
					  c[i].log, msg, sizeof(msg));

		KUNIT_EXPECT_EQ_MSG(test, ret, c[i].ret, "case %u", i);
		if (c[i].says)
			KUNIT_EXPECT_EQ_MSG(test, !!strstr(msg, c[i].says), 1,
					    "case %u: %s", i, msg);
	}
}

/*
 * Spec 057 T001 (FR-001, FR-047): ReFS 1.1 and 1.2 have the minor versions
 * of 3.1 and 3.2. Every per-version table asked for them gives a row of
 * their own or refuses, never the row of the 3.x version. The same through
 * the functions that take the boot sector.
 */
static void wgate_v1x_tables(struct kunit *test)
{
	static const u32 schemas[] = { 0x110, 0x120, 0x170, 0x180, 0x190, 0x1A0,
				       0x1C0, 0x1D0, 0x1E0, 0x1F0, 0x200 };
	static const u32 words[] = { 0x0, 0x1, 0x2, 0x4, 0x6, 0x7, 0xA, 0xF,
				     0x10, 0x26, 0x66, 0x2602, 0x2682 };
	static const u64 usn[4];
	static const u8 name[2] = { 'a', 0 };
	const u32 blen = 4096;
	struct refs_vbr v = { .major = 1, .v1x = true, .cluster_size = 65536,
			      .page_size = 16384, .csum_type = 2 };
	u8 *buf = kunit_kzalloc(test, blen, GFP_KERNEL);
	char *msg = kunit_kzalloc(test, REFS_WGATE_MSG_LEN, GFP_KERNEL);
	struct refs_wusn *j = kunit_kzalloc(test, sizeof(*j), GFP_KERNEL);
	struct refs_alloc *al = kunit_kzalloc(test, sizeof(*al), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, buf);
	KUNIT_ASSERT_NOT_NULL(test, msg);
	KUNIT_ASSERT_NOT_NULL(test, j);
	KUNIT_ASSERT_NOT_NULL(test, al);
	for (v.minor = 1; v.minor <= 2; v.minor++) {
		const u8 key = refs_wver_key(&v);
		const struct refs_wpolicy *wp = NULL;
		const struct refs_wns_policy *np = NULL;
		const struct refs_wdata_policy *dp = NULL;
		const struct refs_wobj_policy *op = NULL;
		const struct refs_wpolicy_feat *fp = NULL;
		const struct refs_ver_rules *vr = refs_ver_rules(key);
		struct refs_row rows[8] = {};
		struct refs_wext_geom g;
		u32 i, n = 0, size;

		/* the rows: the key's own, or none */
		if (!refs_wpolicy_get(key, &wp))
			KUNIT_EXPECT_EQ(test, wp->minor, key);
		if (!refs_wns_policy_get(key, &np))
			KUNIT_EXPECT_EQ(test, np->minor, key);
		if (!refs_wns_policy_vbr(&v, &np))
			KUNIT_EXPECT_EQ(test, np->minor, key);
		if (!refs_wdata_policy_get(key, &dp))
			KUNIT_EXPECT_EQ(test, dp->minor, key);
		if (!refs_wobj_policy_get(key, &op))
			KUNIT_EXPECT_EQ(test, op->minor, key);
		if (!refs_wpolicy_feat_get(key, &fp))
			KUNIT_EXPECT_EQ(test, fp->minor, key);
		if (vr)
			KUNIT_EXPECT_EQ(test, vr->minor, key);
		KUNIT_EXPECT_NULL(test, refs_wformat_ver_get(key));

		/* the functions that build or judge by the key */
		KUNIT_EXPECT_NE(test, refs_alloc_init(al, key, 1024, 1024), 0);
		KUNIT_EXPECT_EQ(test, refs_alloc_state_word(key, REFS_ACLS_DATA,
							    0), U32_MAX);
		KUNIT_EXPECT_EQ(test, refs_alloc_r6(key, 65536), 0ULL);
		KUNIT_EXPECT_EQ(test, refs_arow_fmt(key, REFS_AT_MEDIUM), 1);
		KUNIT_EXPECT_NE(test, refs_wusn_init(j, key, 1, REFS_WUSN_PAGE,
						     REFS_WUSN_PAGE, usn), 0);
		KUNIT_EXPECT_FALSE(test, refs_wrc_marks_void(key,
							     REFS_WCKPT_DEDUP_314));
		KUNIT_EXPECT_NE(test, refs_wrec_i30_row(key, &rows[0], buf, blen),
				0);
		KUNIT_EXPECT_NE(test, refs_wrec_name_row(key, 0x600, name, 1,
							 NULL, &rows[0], buf,
							 blen), 0);
		for (i = 0; i < ARRAY_SIZE(schemas); i++) {
			KUNIT_EXPECT_NE(test,
					refs_wbulk_emb_size(key, schemas[i], 0,
							    &size), 0);
			KUNIT_EXPECT_FALSE(test, refs_wnode_inkey_schema(key,
									 schemas[i]));
			/* its own: 0x110, 0x120 (wgate_v1x_allow has them all) */
			KUNIT_EXPECT_EQ(test, refs_wallow_schema(key, schemas[i]),
					schemas[i] <= 0x120);
			KUNIT_EXPECT_EQ(test, refs_wconv_kind(key, schemas[i],
							      i & 1),
					REFS_WCONV_OTHER);
		}
		for (i = 0; i < ARRAY_SIZE(words); i++) {
			const bool own = words[i] == (v.minor == 1 ? 0 : 0xA);

			KUNIT_EXPECT_EQ(test, refs_wallow_vbr_flags(key, words[i]),
					own);
			KUNIT_EXPECT_EQ(test, refs_wallow_ckpt_flags(key, words[i]),
					!words[i]);
			KUNIT_EXPECT_FALSE(test, refs_wallow_cont_flags(key,
									words[i]));
			KUNIT_EXPECT_FALSE(test, refs_wallow_cont_root(key,
								       words[i]));
			KUNIT_EXPECT_EQ(test, refs_wgate_path(key, words[i], 0, 0,
							      msg,
							      REFS_WGATE_MSG_LEN),
					own ? 0 : -EROFS);
		}
		/* four of the objects (3.x: twelve), and the directories */
		KUNIT_EXPECT_TRUE(test, refs_wallow_object(key, 0x500));
		KUNIT_EXPECT_FALSE(test, refs_wallow_object(key, 0x501));
		KUNIT_EXPECT_TRUE(test, refs_wallow_object(key, 0x701));

		/* the functions that take the boot sector */
		KUNIT_EXPECT_EQ(test, refs_wext_geom_get(&v, &g), 0);
		KUNIT_EXPECT_TRUE(test, g.rows1x);
		KUNIT_EXPECT_NE(test, refs_wdata_empty_rows(&v, false, rows,
							    ARRAY_SIZE(rows), &n,
							    buf, blen), 0);
		/* named streams: on 1.2 only (F-V1X-025 (e)) */
		KUNIT_EXPECT_EQ(test, refs_wres_stream_rows(&v, name, 1, name, 2,
							    false, rows,
							    ARRAY_SIZE(rows), &n,
							    buf, blen),
				v.minor == 1 ? -EOPNOTSUPP : 0);
	}
}

/*
 * Spec 057 T015, T017, T019: the gates of ReFS 1.1 and 1.2. Every case
 * changes one thing of a builder volume, puts the checksums above it right
 * again, and compares the whole device with its image after the refusal.
 * Blocks and offsets are the builder's (refs_build_v1x.c).
 */
#define V1_BS		REFS_V1X_BLOCK_SIZE
#define V1_SUPB		0x1E
#define V1_CKPT0	0x20
#define V1_CKPT1	0x21
#define V1_CKPT_SELF	0x80
#define V1_CKPT_ROOT0	0x98
#define V1_SUPB_LIST	0xA0
#define V1_SUPB_SELF	0xB0
#define V1_OBJTAB	0xC0
#define V1_SCHEMA	0xC4
#define V1_PARENT	0xC8
#define V1_VOLTAB	0xCC
#define V1_ROOTDIR	0xD0
#define V1_DOCS		0xD4
#define V1_SYSTEM	0xD8
#define V1_MANY		0xE8
#define V1_CMP		0x100000
#define V1_MIXED \
	"a mixed ReFS 1.1/1.2 volume (written by a newer Windows); writing is not supported"
#define V1_UNCLEAN "a ReFS 1.x volume not shut down cleanly"

/* The self checksum of a superblock or checkpoint */
static void v1_seal(u8 *img, u64 block, u32 self)
{
	u8 *b = img + block * V1_BS;
	u8 *ref = b + self;

	memset(ref, 0, REFS_V1X_REF_SIZE);
	refs_put_le64(ref + REFS_V1X_REF_DIGEST_OFF, refs_crc64_nvme(b, V1_BS));
	refs_put_le64(ref, block);
	ref[REFS_V1X_REF_CSUM_TYPE_OFF] = REFS_CSUM_CRC64;
	ref[REFS_V1X_REF_DIGEST_POS_OFF] = 8;
	refs_put_le32(ref + REFS_V1X_REF_DIGEST_LEN_OFF, 8);
}

/* The checksum of page @child in the reference to it in block @parent */
static bool v1_relink(u8 *img, u64 parent, u64 child)
{
	u8 *p = img + parent * V1_BS;
	u32 i;

	for (i = 0x30; i + REFS_V1X_REF_SIZE <= V1_BS; i += 8)
		if (refs_le64(p + i) == child &&
		    p[i + REFS_V1X_REF_CSUM_TYPE_OFF] == REFS_CSUM_CRC64 &&
		    p[i + REFS_V1X_REF_DIGEST_POS_OFF] == 8) {
			refs_put_le64(p + i + REFS_V1X_REF_DIGEST_OFF,
				      refs_crc64_nvme(img + child * V1_BS,
						      V1_BS));
			return true;
		}
	return false;
}

/* After a change of a global table's page, or of an object's (@obj) */
static bool v1_fix(u8 *img, u64 page, bool obj)
{
	bool ok = !obj || v1_relink(img, V1_OBJTAB, page);

	if (obj)
		page = V1_OBJTAB;
	ok = v1_relink(img, V1_CKPT0, page) && ok;
	ok = v1_relink(img, V1_CKPT1, page) && ok;
	v1_seal(img, V1_CKPT0, V1_CKPT_SELF);
	v1_seal(img, V1_CKPT1, V1_CKPT_SELF);
	return ok;
}

/* Every u32 @from of a page becomes @to; how many there were */
static u32 v1_swap(u8 *img, u64 block, u32 from, u32 to)
{
	u8 *p = img + block * V1_BS;
	u32 i, n = 0;

	for (i = 0x30; i < V1_BS; i += 4)
		if (refs_le32(p + i) == from) {
			refs_put_le32(p + i, to);
			n++;
		}
	return n;
}

static bool v1_same(struct refs_dev *dev, const u8 *img, u64 bytes)
{
	u8 *b = refs_alloc(V1_CMP);
	bool same = b;
	u64 at;

	for (at = 0; same && at < bytes; at += V1_CMP)
		same = !refs_dev_read(dev, at, b, V1_CMP) &&
		       !memcmp(b, img + at, V1_CMP);
	refs_free(b);
	return same;
}

/* The gates on a writable device with @img; it is the same afterwards */
static int v1_gate(struct kunit *test, const u8 *img, u64 bytes, char *msg)
{
	struct refs_volume *vol = NULL;
	struct refs_dev *dev;
	int ret;

	KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(img, bytes, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	msg[0] = 0;
	ret = refs_wgate_mount(vol, REFS_WGATE_RW, msg, REFS_WGATE_MSG_LEN);
	KUNIT_EXPECT_TRUE(test, v1_same(dev, img, bytes));
	refs_volume_close(vol);
	refs_dev_put(dev);
	return ret;
}

/* What a case changes */
enum v1_what {
	V1_NONE,
	V1_VBR,			/* u32 @val at @off of the boot sector */
	V1_CK,			/* u32 @val at @off of slot @arg (2: both) */
	V1_ONE_SIDED,		/* the payload's length alone, slot @arg */
	V1_EMPTY_CK,		/* no payload in either slot */
	V1_CK_BAD,		/* a byte of slot @arg, no new checksum */
	V1_SB,			/* u64 @val at @off of superblock copy @arg */
	V1_SB_BAD,		/* a byte of copy @arg, no new checksum */
	V1_PC_ROWS,		/* the parent-child table of a 1.2 volume */
	V1_GTAB,		/* every u32 @off of global page @arg to @val */
	V1_OTAB,		/* the same in an object's root page */
	V1_JNAME,		/* another name for the change journal */
	V1_BACKUP,		/* no backup boot sector */
};

struct v1_case {
	u8 minors;		/* bit 0: 1.1, bit 1: 1.2 */
	enum v1_what what;
	u32 arg, off, val;
	const char *says;	/* NULL: accepted */
};

static void v1_change(struct kunit *test, u8 *img, u64 bytes,
		      const struct v1_case *c)
{
	const u64 last = bytes / V1_BS;
	u32 s;

	switch (c->what) {
	case V1_NONE:
		break;
	case V1_VBR:
		refs_put_le32(img + c->off, c->val);
		rb_vbr_fix_csum(img);
		break;
	case V1_CK:
	case V1_ONE_SIDED:
	case V1_EMPTY_CK:
		for (s = 0; s < 2; s++) {
			u8 *b = img + (V1_CKPT0 + s) * V1_BS;

			if (c->what != V1_EMPTY_CK && c->arg != 2 && c->arg != s)
				continue;
			if (c->what == V1_CK)
				refs_put_le32(b + c->off, c->val);
			else
				refs_put_le32(b + REFS_V1X_CKPT_PAYLOAD_OFF, 0);
			if (c->what == V1_EMPTY_CK)
				refs_put_le32(b + REFS_V1X_CKPT_PAYLOAD_LEN, 0);
			v1_seal(img, V1_CKPT0 + s, V1_CKPT_SELF);
		}
		break;
	case V1_CK_BAD:
		img[(V1_CKPT0 + c->arg) * V1_BS + 0x3000] ^= 1;
		break;
	case V1_SB:
	case V1_SB_BAD: {
		u64 b = c->arg ? last - 1 - c->arg : V1_SUPB;

		if (c->what == V1_SB_BAD) {
			img[b * V1_BS + 0x3000] ^= 1;
			break;
		}
		refs_put_le64(img + b * V1_BS + c->off, c->val);
		v1_seal(img, b, V1_SUPB_SELF);
		break;
	}
	case V1_PC_ROWS: {
		u64 n;
		u8 *other = rb_v1x_volume(2, RB_V1X_OK, &n);

		KUNIT_ASSERT_NOT_NULL(test, other);
		memcpy(img + V1_PARENT * V1_BS, other + V1_PARENT * V1_BS,
		       V1_BS);
		refs_free(other);
		KUNIT_ASSERT_TRUE(test, v1_fix(img, V1_PARENT, false));
		break;
	}
	case V1_GTAB:
	case V1_OTAB:
		KUNIT_ASSERT_NE(test, v1_swap(img, c->arg, c->off, c->val), 0U);
		KUNIT_ASSERT_TRUE(test, v1_fix(img, c->arg, c->what == V1_OTAB));
		break;
	case V1_JNAME: {
		/* "nge " of the name's UTF-16 becomes "nce " */
		static const u8 nge[] = { 'n', 0, 'g', 0, 'e', 0, ' ', 0 };
		u8 *p = img + V1_SYSTEM * V1_BS;
		u32 i;

		for (i = 0; i + sizeof(nge) <= V1_BS; i += 2)
			if (!memcmp(p + i, nge, sizeof(nge)))
				p[i + 2] = 'c';
		KUNIT_ASSERT_TRUE(test, v1_fix(img, V1_SYSTEM, true));
		break;
	}
	case V1_BACKUP:
		memset(img + bytes - 512, 0, 512);
		break;
	}
}

static void v1_run(struct kunit *test, const struct v1_case *c, u32 n,
		   int fault)
{
	char *msg = kunit_kzalloc(test, REFS_WGATE_MSG_LEN, GFP_KERNEL);
	const bool was = refs_wver_test_old;
	u32 i, minor;
	u64 bytes;

	KUNIT_ASSERT_NOT_NULL(test, msg);
	refs_wver_test_old = true;
	for (i = 0; i < n; i++)
		for (minor = 1; minor <= 2; minor++) {
			u8 *img;
			int ret;

			if (!(c[i].minors & minor))
				continue;
			img = rb_v1x_volume(minor, fault, &bytes);
			KUNIT_ASSERT_NOT_NULL(test, img);
			v1_change(test, img, bytes, &c[i]);
			ret = v1_gate(test, img, bytes, msg);
			KUNIT_EXPECT_EQ_MSG(test, ret, c[i].says ? -EROFS : 0,
					    "case %u, 1.%u: %s", i, minor, msg);
			if (c[i].says)
				KUNIT_EXPECT_EQ_MSG(test,
						    !!strstr(msg, c[i].says), 1,
						    "case %u, 1.%u: %s", i,
						    minor, msg);
			refs_free(img);
		}
	refs_wver_test_old = was;
}

/* T015: the form of the volume (FR-002 to FR-007, FR-054, FR-056, FR-057) */
static void wgate_v1x_form(struct kunit *test)
{
	static const struct v1_case c[] = {
		/* the native forms, and one without a backup boot sector */
		{ .minors = 3, .what = V1_NONE },
		{ .minors = 3, .what = V1_BACKUP },
		/* boot sector flags (FR-004 item 1, FR-005) */
		{ 1, V1_VBR, 0, REFS_VBR_FLAGS_OFF, 0x06, V1_MIXED },
		{ 1, V1_VBR, 0, REFS_VBR_FLAGS_OFF, 0x10,
		  "not supported yet: unknown VBR flags 0x10" },
		{ 1, V1_VBR, 0, REFS_VBR_FLAGS_OFF, 0x100, "VBR flags 0x100" },
		{ 2, V1_VBR, 0, REFS_VBR_FLAGS_OFF, 0x1A, "VBR flags 0x1a" },
		{ 2, V1_VBR, 0, REFS_VBR_FLAGS_OFF, 0x00, "VBR flags 0x0" },
		{ 2, V1_VBR, 0, REFS_VBR_FLAGS_OFF, 0x06, "VBR flags 0x6" },
		{ 2, V1_VBR, 0, REFS_VBR_FLAGS_OFF, 0x8A, "VBR flags 0x8a" },
		/* the words that are zero on 1.x (FR-002) */
		{ 1, V1_VBR, 0, REFS_VBR_MAJOR_OFF, 0x00020101, "VBR checksum type 0x2" },
		{ 2, V1_VBR, 0, REFS_VBR_MAJOR_OFF, 0x00020201, "VBR checksum type 0x2" },
		{ 3, V1_VBR, 0, REFS_VBR_CONT_SIZE_OFF, 0x04000000,
		  "VBR container size 0x4000000" },
		/* checkpoints of another version (FR-004 items 2, 3) */
		{ 1, V1_CK, 0, REFS_V1X_CKPT_MAJOR_OFF, 0x00020001, V1_MIXED },
		{ 1, V1_CK, 1, REFS_V1X_CKPT_MAJOR_OFF, 0x00020001, V1_MIXED },
		{ 1, V1_CK, 2, REFS_V1X_CKPT_MAJOR_OFF, 0x00020001, V1_MIXED },
		{ 2, V1_CK, 0, REFS_V1X_CKPT_MAJOR_OFF, 0x00010001, V1_MIXED },
		{ 2, V1_CK, 1, REFS_V1X_CKPT_MAJOR_OFF, 0x00010001, V1_MIXED },
		/* rows only a 1.2 driver writes (FR-057) */
		{ 1, V1_PC_ROWS, 0, 0, 0, V1_MIXED },
		/* the checkpoints' form (FR-007) and payload (FR-056) */
		{ .minors = 3, .what = V1_CK_BAD, .arg = 0 },
		{ .minors = 3, .what = V1_CK_BAD, .arg = 1 },
		{ 3, V1_CK, 0, REFS_V1X_CKPT_ROOT_COUNT_OFF, 5,
		  "a damaged checkpoint copy" },
		{ 3, V1_CK, 1, REFS_V1X_CKPT_ROOT_COUNT_OFF, 5,
		  "a damaged checkpoint copy" },
		{ 3, V1_CK, 0, REFS_V1X_CKPT_FMT_OFF, 1, "unknown checkpoint layout" },
		{ 3, V1_CK, 1, REFS_V1X_CKPT_FMT_OFF, 1, "unknown checkpoint layout" },
		{ 3, V1_ONE_SIDED, 0, 0, 0, "unknown checkpoint payload" },
		{ 3, V1_ONE_SIDED, 1, 0, 0, "unknown checkpoint payload" },
		{ 3, V1_CK, 0, REFS_V1X_CKPT_PAYLOAD_LEN, 0, "unknown checkpoint payload" },
		{ 3, V1_CK, 1, REFS_V1X_CKPT_PAYLOAD_LEN, 0, "unknown checkpoint payload" },
		{ 3, V1_CK, 1, REFS_V1X_CKPT_PAYLOAD_LEN, 0x28,
		  "unknown checkpoint payload" },
		/* the superblock copies (FR-006): the key, the list, damage */
		{ 3, V1_SB, 0, REFS_V1X_SUPB_KEY_OFF, 9, "superblock copies differ" },
		{ 3, V1_SB, 2, REFS_V1X_SUPB_KEY_OFF, 9, "superblock copies differ" },
		{ 3, V1_SB, 1, V1_SUPB_LIST, 0x22, "superblock copies differ" },
		{ 3, V1_SB_BAD, 0, 0, 0, "superblock copies differ" },
		{ 3, V1_SB_BAD, 1, 0, 0, "superblock copies differ" },
		{ 3, V1_SB_BAD, 2, 0, 0, "superblock copies differ" },
	};
	struct refs_volume *vol = kunit_kzalloc(test, sizeof(*vol), GFP_KERNEL);
	char *msg = kunit_kzalloc(test, REFS_WGATE_MSG_LEN, GFP_KERNEL);
	const bool was = refs_wver_test_old;

	KUNIT_ASSERT_NOT_NULL(test, vol);
	KUNIT_ASSERT_NOT_NULL(test, msg);
	v1_run(test, c, ARRAY_SIZE(c), RB_V1X_OK);

	/* the reader opens no other cluster size; the gate asks too (FR-003) */
	vol->vbr.v1x = true;
	vol->vbr.major = 1;
	vol->vbr.minor = 2;
	vol->vbr.flags = 0x0A;
	vol->vbr.cluster_size = 4096;
	vol->ck.major = 1;
	vol->ck.minor = 2;
	refs_wver_test_old = true;
	KUNIT_EXPECT_EQ(test, refs_wgate_mount(vol, REFS_WGATE_RW, msg,
					       REFS_WGATE_MSG_LEN), -EROFS);
	refs_wver_test_old = was;
	KUNIT_EXPECT_NOT_NULL(test,
			      strstr(msg, "not supported yet: ReFS 1.x with 4 KiB clusters"));
}

/* A seventh root: the driver keeps it and does not use it (F-V1X-032) */
static void wgate_v1x_roots(struct kunit *test)
{
	char *msg = kunit_kzalloc(test, REFS_WGATE_MSG_LEN, GFP_KERNEL);
	const bool was = refs_wver_test_old;
	u32 s;
	u64 bytes;
	u8 *img = rb_v1x_volume(2, RB_V1X_OK, &bytes);

	KUNIT_ASSERT_NOT_NULL(test, msg);
	KUNIT_ASSERT_NOT_NULL(test, img);
	/* room for its list entry is there; it names root 5's place again */
	for (s = 0; s < 2; s++) {
		u8 *b = img + (V1_CKPT0 + s) * V1_BS;

		refs_put_le32(b + REFS_V1X_CKPT_ROOT_COUNT_OFF, 7);
		refs_put_le32(b + REFS_V1X_CKPT_ROOT_LIST_OFF + 24,
			      V1_CKPT_ROOT0 + 5 * REFS_V1X_REF_SIZE);
		v1_seal(img, V1_CKPT0 + s, V1_CKPT_SELF);
	}
	refs_wver_test_old = true;
	KUNIT_EXPECT_EQ(test, v1_gate(test, img, bytes, msg), -EROFS);
	refs_wver_test_old = was;
	KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "unknown checkpoint layout"));
	refs_free(img);
}

/*
 * T128, T097: a cut in a checkpoint write leaves one slot with a wrong
 * checksum (FR-007). That is an unclean volume, whatever payload the valid slot
 * has, and written when that slot's state is whole (FR-009); a second fault
 * keeps its own message, and without a valid slot the reader opens nothing.
 */
static void wgate_v1x_torn(struct kunit *test)
{
	static const struct v1_case bad[] = {
		{ .what = V1_CK_BAD, .arg = 0 },
		{ .what = V1_CK_BAD, .arg = 1 },
	};
	static const struct v1_case form = {
		.what = V1_CK, .off = REFS_V1X_CKPT_FMT_OFF, .val = 1,
	};
	static const int payload[] = { RB_V1X_OK, RB_V1X_UNCLEAN };
	char *msg = kunit_kzalloc(test, REFS_WGATE_MSG_LEN, GFP_KERNEL);
	const bool was = refs_wver_test_old;
	struct refs_volume *vol;
	struct refs_dev *dev;
	u32 i, minor;
	u64 bytes;
	u8 *img;

	KUNIT_ASSERT_NOT_NULL(test, msg);
	refs_wver_test_old = true;
	for (i = 0; i < 8; i++) {
		struct v1_case other = form;

		minor = 1 + (i & 1);
		img = rb_v1x_volume(minor, payload[i >> 2], &bytes);
		KUNIT_ASSERT_NOT_NULL(test, img);
		v1_change(test, img, bytes, &bad[i >> 1 & 1]);
		KUNIT_EXPECT_EQ(test, v1_gate(test, img, bytes, msg), 0);
		/* the valid slot is not one the writer knows */
		other.arg = !(i >> 1 & 1);
		v1_change(test, img, bytes, &other);
		KUNIT_EXPECT_EQ(test, v1_gate(test, img, bytes, msg), -EROFS);
		KUNIT_EXPECT_NOT_NULL(test,
				      strstr(msg, "unknown checkpoint layout"));
		refs_free(img);
	}
	for (minor = 1; minor <= 2; minor++) {
		img = rb_v1x_volume(minor, RB_V1X_OK, &bytes);
		KUNIT_ASSERT_NOT_NULL(test, img);
		v1_change(test, img, bytes, &bad[0]);
		v1_change(test, img, bytes, &bad[1]);
		KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(img, bytes, &dev), 0);
		KUNIT_EXPECT_NE(test, refs_volume_open(dev, NULL, &vol), 0);
		refs_dev_put(dev);
		refs_free(img);
	}
	refs_wver_test_old = was;
}

/*
 * T015, T019, T097: 1.1 and 1.2 are written without the test switch; a volume
 * not shut down cleanly is taken when its last checkpoint is whole, and no
 * replay runs on it (FR-001, FR-009)
 */
static void wgate_v1x_unclean(struct kunit *test)
{
	char *msg = kunit_kzalloc(test, REFS_WGATE_MSG_LEN, GFP_KERNEL);
	struct refs_replay *r = kunit_kzalloc(test, sizeof(*r), GFP_KERNEL);
	struct refs_rplan *p = kunit_kzalloc(test, sizeof(*p), GFP_KERNEL);
	const bool was = refs_wver_test_old;
	struct refs_volume *vol;
	struct refs_dev *dev;
	u8 minor, *img;
	u64 bytes;

	KUNIT_ASSERT_NOT_NULL(test, msg);
	KUNIT_ASSERT_NOT_NULL(test, r);
	KUNIT_ASSERT_NOT_NULL(test, p);
	for (minor = 1; minor <= 2; minor++) {
		img = rb_v1x_volume(minor, RB_V1X_UNCLEAN, &bytes);
		KUNIT_ASSERT_NOT_NULL(test, img);
		/* what a user's build says */
		refs_wver_test_old = false;
		KUNIT_EXPECT_EQ(test, v1_gate(test, img, bytes, msg), 0);

		KUNIT_ASSERT_EQ(test, refs_memdev_create_rw(img, bytes, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_EXPECT_FALSE(test, refs_replay_needed(vol));
		KUNIT_EXPECT_EQ(test,
				refs_wgate_mount_replayed(vol, REFS_WGATE_RW,
							  vol->ck.clock, msg,
							  REFS_WGATE_MSG_LEN),
				0);
		/* the plan refuses the version, the replay finds nothing to do */
		KUNIT_EXPECT_EQ(test, refs_rplan_build(vol, 0, p), 0);
		KUNIT_EXPECT_EQ(test, (int)p->why, (int)REFS_RWHY_VERSION);
		refs_rplan_free(p);
		refs_volume_close(vol);
		KUNIT_EXPECT_EQ(test, refs_replay_prepare(dev, NULL,
							  REFS_REPLAY_WRITE, 0,
							  r), 0);
		KUNIT_EXPECT_EQ(test, r->clock, 0ULL);
		KUNIT_EXPECT_TRUE(test, v1_same(dev, img, bytes));
		refs_dev_put(dev);
		refs_free(img);
	}
	refs_wver_test_old = was;
}

/*
 * T097: what stays refused of the volumes not shut down cleanly, in each of
 * the three forms: no payload, a torn older slot, a torn newer one. A clean
 * volume with the same damage is taken: nothing is walked there (FR-009,
 * Open 5).
 */
static void wgate_v1x_not_whole(struct kunit *test)
{
	static const struct v1_case form[] = {
		{ .what = V1_EMPTY_CK },
		{ .what = V1_CK_BAD, .arg = 0 },
		{ .what = V1_CK_BAD, .arg = 1 },
	};
	static const struct {
		int fault;
		bool taken;	/* when it was shut down cleanly */
		const char *says;
	} c[] = {
		/* a change journal (OQ-02) */
		{ RB_V1X_MORE, true, "with an active change journal" },
		{ RB_V1X_JOURNAL, true, "with an active change journal" },
		/* the root page of a folder */
		{ RB_V1X_BAD_DIRPAGE, false, "); copy the files off read-only (-o ro)" },
	};
	char *msg = kunit_kzalloc(test, REFS_WGATE_MSG_LEN, GFP_KERNEL);
	const bool was = refs_wver_test_old;
	u32 i, k, minor;
	u64 bytes;
	u8 *img;

	KUNIT_ASSERT_NOT_NULL(test, msg);
	refs_wver_test_old = true;
	for (i = 0; i < ARRAY_SIZE(c); i++)
		for (k = 0; k < 2 * ARRAY_SIZE(form); k++) {
			minor = 1 + k % 2;
			img = rb_v1x_volume(minor, c[i].fault, &bytes);
			KUNIT_ASSERT_NOT_NULL(test, img);
			if (c[i].taken)
				KUNIT_EXPECT_EQ(test, v1_gate(test, img, bytes, msg), 0);
			v1_change(test, img, bytes, &form[k / 2]);
			KUNIT_EXPECT_EQ(test, v1_gate(test, img, bytes, msg),
					-EROFS);
			KUNIT_EXPECT_EQ_MSG(test, !!strstr(msg, V1_UNCLEAN), 1, "%s",
					    msg);
			KUNIT_EXPECT_EQ_MSG(test, !!strstr(msg, c[i].says), 1, "%s",
					    msg);
			refs_free(img);
		}
	/* the page of many.bin, which nothing else at the mount reads */
	img = rb_v1x_volume(2, RB_V1X_OK, &bytes);
	KUNIT_ASSERT_NOT_NULL(test, img);
	img[V1_MANY * V1_BS + 0x3FF0] ^= 1;
	KUNIT_EXPECT_EQ(test, v1_gate(test, img, bytes, msg), 0);
	v1_change(test, img, bytes, &form[0]);
	KUNIT_EXPECT_EQ(test, v1_gate(test, img, bytes, msg), -EROFS);
	KUNIT_EXPECT_EQ_MSG(test, !!strstr(msg, c[2].says), 1, "%s", msg);
	refs_free(img);
	refs_wver_test_old = was;
}

/* T017: what the walk at mount asks of the tables (FR-007, FR-008) */
static void wgate_v1x_walk(struct kunit *test)
{
	static const struct v1_case c[] = {
		/* with a change journal and an integrity folder */
		{ .minors = 3, .what = V1_NONE },
		{ 3, V1_GTAB, V1_SCHEMA, 0xE070, 0xE080, "unknown schema 0xe080" },
		{ 3, V1_GTAB, V1_SCHEMA, 0xE060, 0xE090, "root schema" },
		{ 3, V1_GTAB, V1_OBJTAB, 0x530, 0x540, "unknown object 0x540" },
		{ 3, V1_OTAB, V1_VOLTAB, 0x530, 0x550,
		  "unknown volume table row 0x550" },
		{ 3, V1_OTAB, V1_DOCS, 0x130, 0x140, "unknown table schema 0x140" },
		{ 3, V1_OTAB, V1_DOCS, 0x130, 0x6, "table schema" },
		/* the second index root: its selector (F-V1X-051) */
		{ 3, V1_OTAB, V1_DOCS, 0xE0200028, 0x10028,
		  "unknown second index root of object 0x701" },
		{ 3, V1_GTAB, V1_SCHEMA, 0xE0200028, 0x10028,
		  "unknown second index root of table 0x1" },
		{ 3, V1_JNAME, 0, 0, 0, "unknown system file" },
	};

	v1_run(test, c, ARRAY_SIZE(c), RB_V1X_MORE);
}

/* T017: every item of FR-008 is on the list, its neighbours are not */
static void wgate_v1x_allow(struct kunit *test)
{
	static const u16 schemas[] = { 0x4, 0x6, 0x110, 0x120, 0x130, 0x140,
				       0x150, 0xE010, 0xE030, 0xE040, 0xE050,
				       0xE060, 0xE070 };
	static const u16 objs[] = { 0x500, 0x520, 0x530, 0x600 };
	static const u16 attrs[] = { 0x38, 0x80, 0x90, 0xB0, 0xC0 };
	const u8 keys[2] = { REFS_WVER_11, REFS_WVER_12 };
	u32 k, id, i, n;

	for (k = 0; k < 2; k++) {
		const u8 key = keys[k];

		for (id = 0, n = 0; id <= 0xFFFF; id++)
			n += refs_wallow_schema(key, id);
		KUNIT_EXPECT_EQ(test, n, (u32)ARRAY_SIZE(schemas));
		for (i = 0; i < ARRAY_SIZE(schemas); i++)
			KUNIT_EXPECT_TRUE(test, refs_wallow_schema(key,
								   schemas[i]));
		for (id = 0, n = 0; id < 0x701; id++)
			n += refs_wallow_object(key, id);
		KUNIT_EXPECT_EQ(test, n, (u32)ARRAY_SIZE(objs));
		for (i = 0; i < ARRAY_SIZE(objs); i++)
			KUNIT_EXPECT_TRUE(test, refs_wallow_object(key, objs[i]));
		KUNIT_EXPECT_TRUE(test, refs_wallow_object(key, 0x701));
		KUNIT_EXPECT_TRUE(test, refs_wallow_object(key, 0x12345678));
		for (id = 0, n = 0; id <= 0x1000; id++)
			n += refs_wallow_voltab_row(key, id);
		KUNIT_EXPECT_EQ(test, n, 4U);
		for (id = 0x510; id <= 0x540; id += 0x10)
			KUNIT_EXPECT_TRUE(test, refs_wallow_voltab_row(key, id));
		/* 0xB0 on 1.2 only, 0xF0 on the journal's file only */
		for (id = 0, n = 0; id <= 0xFFFF; id++)
			n += refs_wallow_attr(key, id, false);
		KUNIT_EXPECT_EQ(test, n, (u32)ARRAY_SIZE(attrs) - (k == 0));
		for (i = 0; i < ARRAY_SIZE(attrs); i++)
			KUNIT_EXPECT_EQ(test, refs_wallow_attr(key, attrs[i],
							       false),
					k == 1 || attrs[i] != 0xB0);
		KUNIT_EXPECT_TRUE(test, refs_wallow_attr(key, 0xF0, true));
		for (id = 0, n = 0; id <= 0xFF; id++)
			n += refs_wallow_extent_csum(key, id);
		KUNIT_EXPECT_EQ(test, n, 2U);
		KUNIT_EXPECT_TRUE(test, refs_wallow_extent_csum(key, 0));
		KUNIT_EXPECT_TRUE(test, refs_wallow_extent_csum(key, 2));
	}
	for (i = 0; i < 4; i++) {
		static const char * const names[] = {
			"Volume Direct IO File", "Security Descriptor Stream",
			"Change Journal", "Reparse Index" };
		u8 u[64] = {};

		for (n = 0; names[i][n]; n++)
			u[2 * n] = names[i][n];
		for (k = 0; k < 2; k++)
			KUNIT_EXPECT_EQ(test, refs_wallow_sysfile(keys[k], u, n),
					i < 3);
	}
	/* 3.x has rules of its own for these */
	KUNIT_EXPECT_FALSE(test, refs_wallow_attr(2, 0x80, false));
	KUNIT_EXPECT_FALSE(test, refs_wallow_voltab_row(1, 0x530));
	KUNIT_EXPECT_FALSE(test, refs_wallow_extent_csum(14, 2));
}

/* A record of a builder volume, for the gate of one entry */
struct v1_rec {
	const char *name;	/* NULL: the directory's own */
	u8 *rec;
	u32 len;
};

static int v1_rec_row(void *ctx, const struct refs_row *row)
{
	struct v1_rec *r = ctx;
	u32 i, n = r->name ? strlen(r->name) : 0;

	if (refs_le16(row->key) != (r->name ? 0x30 : 0x10))
		return 0;
	if (r->name && (refs_le16(row->key + 2) != 1 ||
			row->key_len != 4 + 2 * n))
		return 0;
	for (i = 0; i < n; i++)
		if (refs_le16(row->key + 4 + 2 * i) != (u8)r->name[i])
			return 0;
	r->rec = refs_alloc(row->val_len);
	if (!r->rec)
		return -ENOMEM;
	memcpy(r->rec, row->val, row->val_len);
	r->len = row->val_len;
	return REFS_ITER_STOP;
}

static void v1_rec_get(struct kunit *test, struct refs_volume *vol, u64 dir,
		       const char *name, struct v1_rec *r)
{
	struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
			       .table_id = dir };
	struct refs_object o;

	KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, dir, &o), 0);
	t.root = &o.root;
	*r = (struct v1_rec){ .name = name };
	KUNIT_ASSERT_TRUE(test, refs_tree_iter(&t, v1_rec_row, r, NULL) >= 0);
	KUNIT_ASSERT_NOT_NULL(test, r->rec);
}

/* The attribute row of @type in a record: its row header, or NULL */
static u8 *v1_attr(const struct v1_rec *r, u16 type)
{
	u32 at = 0xA8 + REFS_V1X_IHDR_SIZE, end = 0xA8 + refs_le32(r->rec + 0xAC);

	for (; at < end; at += refs_le32(r->rec + at))
		if (refs_le16(r->rec + at + 0x18) == type)
			return r->rec + at;
	return NULL;
}

static int v1_entry(struct refs_volume *vol, u64 dir, const struct v1_rec *r,
		    unsigned int allow, const char **feat)
{
	return refs_wgate_entry(&vol->pc, &vol->cmap, dir, r->rec, r->len,
				!r->name, allow, feat);
}

/*
 * T017, T018: the gate of one entry (FR-008, FR-053, FR-055). The builder's
 * records pass; one changed word in a copy refuses
 */
static void wgate_v1x_entry(struct kunit *test)
{
	static const struct {
		u64 dir;
		const char *name;
	} pass[] = {
		{ 0x600, NULL }, { 0x600, "alpha.txt" }, { 0x600, "beta.bin" },
		{ 0x600, "integrity.bin" }, { 0x600, "streams.txt" },
		{ 0x701, NULL }, { 0x701, "moved.txt" }, { 0x702, "many.bin" },
		{ 0x703, NULL }, { 0x703, "kept.bin" }, { 0x520, NULL },
		{ 0x520, "Change Journal" },
	};
	struct refs_volume *v[2];
	struct refs_dev *dev[2];
	const char *feat;
	struct v1_rec r;
	u32 k, i;

	for (k = 0; k < 2; k++) {
		u64 bytes;
		u8 *img = rb_v1x_volume(1 + k, RB_V1X_MORE, &bytes);

		KUNIT_ASSERT_NOT_NULL(test, img);
		KUNIT_ASSERT_EQ(test, refs_memdev_create(img, bytes, &dev[k]), 0);
		refs_free(img);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev[k], NULL, &v[k]), 0);
	}
	for (k = 0; k < 2; k++) {
		u8 *row, *st, *ext;

		for (i = 0; i < ARRAY_SIZE(pass); i++) {
			v1_rec_get(test, v[k], pass[i].dir, pass[i].name, &r);
			KUNIT_EXPECT_EQ_MSG(test, v1_entry(v[k], pass[i].dir, &r,
							   0, &feat), 0,
					    "1.%u %s: %s", 1 + k,
					    pass[i].name ? pass[i].name : "own",
					    feat ? feat : "");
			refs_free(r.rec);
		}
		/* 0xF0 in a file that is not the journal's */
		v1_rec_get(test, v[k], 0x520, "Change Journal", &r);
		KUNIT_EXPECT_EQ(test, v1_entry(v[k], 0x600, &r, 0, &feat),
				-EOPNOTSUPP);
		KUNIT_EXPECT_NOT_NULL(test, feat);
		/* or in another file of the system folder */
		refs_put_le64(r.rec + 0x28 + REFS_V1X_SI_FILENO_OFF, 0x200);
		KUNIT_EXPECT_EQ(test, v1_entry(v[k], 0x520, &r, 0, &feat),
				-EOPNOTSUPP);
		refs_free(r.rec);

		v1_rec_get(test, v[k], 0x600, "integrity.bin", &r);
		row = v1_attr(&r, 0x80);
		KUNIT_ASSERT_NOT_NULL(test, row);
		st = row + refs_le16(row + 0x0A);
		ext = st + refs_le32(st) + REFS_V1X_IHDR_SIZE;
		ext += refs_le16(ext + 0x0A);

		/* an extent of a checksum type the facts do not have */
		KUNIT_ASSERT_EQ(test, (u32)ext[REFS_V1X_EXT_CSUM_TYPE], 2U);
		ext[REFS_V1X_EXT_CSUM_TYPE] = 1;
		KUNIT_EXPECT_EQ(test, v1_entry(v[k], 0x600, &r, 0, &feat),
				-EOPNOTSUPP);
		ext[REFS_V1X_EXT_CSUM_TYPE] = 2;
		/* the integrity word: 0 and 2 only (FR-055) */
		st[REFS_V1X_IROOT_INTEGRITY_OFF] = 1;
		KUNIT_EXPECT_EQ(test, v1_entry(v[k], 0x600, &r, 0, &feat),
				-EOPNOTSUPP);
		KUNIT_ASSERT_NOT_NULL(test, feat);
		KUNIT_EXPECT_NOT_NULL(test, strstr(feat, "integrity"));
		st[REFS_V1X_IROOT_INTEGRITY_OFF] = 2;
		/* enforcement off (FR-053); an operation may allow it */
		st[8] |= 2;
		KUNIT_EXPECT_EQ(test, v1_entry(v[k], 0x600, &r, 0, &feat),
				-EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, v1_entry(v[k], 0x600, &r,
					       REFS_WGATE_F_NOENFORCE, &feat), 0);
		st[8] &= ~2;
		/* row flags of no fact, an unknown attribute, another schema */
		row[8] |= 0x10;
		KUNIT_EXPECT_NE(test, v1_entry(v[k], 0x600, &r, 0, &feat), 0);
		row[8] &= ~0x10;
		row[0x18] = 0xA0;
		KUNIT_EXPECT_EQ(test, v1_entry(v[k], 0x600, &r, 0, &feat),
				-EOPNOTSUPP);
		row[0x18] = 0x80;
		KUNIT_EXPECT_EQ(test, v1_entry(v[k], 0x600, &r, 0, &feat), 0);
		/* the record's second root (F-V1X-051) */
		KUNIT_ASSERT_EQ(test, refs_le32(r.rec + 0x320 + 0x0C), 6U);
		r.rec[0x320 + 0x0C] = 4;
		KUNIT_EXPECT_NE(test, v1_entry(v[k], 0x600, &r, 0, &feat), 0);
		r.rec[0x320 + 0x0C] = 6;
		/* a reparse point: attribute 0x400, tag at +0x64 */
		refs_put_le32(r.rec + 0x28 + 0x64, 0xA000000C);
		KUNIT_EXPECT_EQ(test, v1_entry(v[k], 0x600, &r, 0, &feat),
				-EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, v1_entry(v[k], 0x600, &r,
					       REFS_WGATE_F_REPARSE, &feat), 0);
		refs_put_le32(r.rec + 0x28 + 0x64, 0);
		refs_put_le32(r.rec + 0x0C, 0x120);
		refs_put_le32(r.rec + 0x10, 0x120);
		KUNIT_EXPECT_EQ(test, v1_entry(v[k], 0x600, &r, 0, &feat),
				-EOPNOTSUPP);
		refs_free(r.rec);
	}
	/* a named stream on 1.1: a newer Windows was here (FR-004 item 4) */
	v1_rec_get(test, v[1], 0x600, "streams.txt", &r);
	KUNIT_EXPECT_EQ(test, v1_entry(v[0], 0x600, &r, ~0U, &feat), -EROFS);
	refs_free(r.rec);
	for (k = 0; k < 2; k++) {
		refs_volume_close(v[k]);
		refs_dev_put(dev[k]);
	}
}

static struct kunit_case refs_wgate_test_cases[] = {
	KUNIT_CASE(wgate_ns_policy),
	KUNIT_CASE(wgate_v1x_tables),
	KUNIT_CASE(wgate_v1x_form),
	KUNIT_CASE(wgate_v1x_roots),
	KUNIT_CASE(wgate_v1x_unclean),
	KUNIT_CASE(wgate_v1x_torn),
	KUNIT_CASE(wgate_v1x_not_whole),
	KUNIT_CASE(wgate_v1x_walk),
	KUNIT_CASE(wgate_v1x_allow),
	KUNIT_CASE(wgate_v1x_entry),
	KUNIT_CASE(wgate_old_forms),
	KUNIT_CASE(wgate_old_records),
	KUNIT_CASE(wgate_allow_items),
	KUNIT_CASE(wgate_upgrade_paths),
	KUNIT_CASE(wgate_mount_order),
	KUNIT_CASE(wgate_w11_ckpt),
	KUNIT_CASE(wgate_asked),
	KUNIT_CASE(wgate_poison),
	{}
};

static struct kunit_suite refs_wgate_test_suite = {
	.name = "refs_wgate",
	.test_cases = refs_wgate_test_cases,
};

kunit_test_suite(refs_wgate_test_suite);
