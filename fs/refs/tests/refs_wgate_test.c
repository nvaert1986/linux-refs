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

#include "../refs_le.h"
#include "../refs_obj.h"
#include "../refs_util.h"
#include "../refs_wckpt.h"
#include "../refs_wgate.h"
#include "../refs_wns.h"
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
	struct refs_vbr v = {};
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
	struct refs_vbr v = {};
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
		vol.vbr.minor = 2;
		KUNIT_EXPECT_EQ(test, refs_wgate_mount(&vol, REFS_WGATE_RW, msg,
						       REFS_WGATE_MSG_LEN), -EROFS);
		KUNIT_EXPECT_NOT_NULL(test, strstr(msg, "ReFS 1.2"));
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

static struct kunit_case refs_wgate_test_cases[] = {
	KUNIT_CASE(wgate_ns_policy),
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
