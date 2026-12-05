// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_content_test.c - the content description of a fresh volume
 * (spec 040 T032 to T045): the objects and rows of F-WR-068 and F-WR-069
 * typed here again, flags and clocks, the gate for what no fact states, the
 * format-time rows of Q-100 against properties and values of the facts
 * (F-NS-040, F-NS-041, F-LOG-001, F-WR-105, F-WR-106, F-WR-108, F-WR-109) and
 * the log control blocks against a second implementation of F-LOG-008.
 * Userspace only; labels are invented.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_le.h"
#include "refs_mkfs.h"
#include "refs_sha256.h"

static void objects_and_rows(struct kunit *test)
{
	/*
	 * F-WR-068: objects 0x7 and 0x8 387 rows (27 at 64 KiB), 0x9 and 0xA 2,
	 * 0xD 0, 0x500 and 0x501 3, 0x530 2, 0x540 and 0x541 0, 0x600 1, 0x520
	 * 7 on 3.4 and 3.7 and 1 on 3.14, 0x30 and 0x40 on 3.14 only
	 */
	static const struct { u64 id; u32 r4, r64; } c[] = {
		{ 0x7, 387, 27 }, { 0x8, 387, 27 }, { 0x9, 2, 2 }, { 0xA, 2, 2 },
		{ 0xD, 0, 0 }, { 0x500, 3, 3 }, { 0x501, 3, 3 }, { 0x530, 2, 2 },
		{ 0x540, 0, 0 }, { 0x541, 0, 0 }, { 0x600, 1, 1 },
	};
	u32 m, i;
	static const u32 minors[] = { 4, 7, 14 };

	for (m = 0; m < 3; m++) {
		const struct refs_mkfs_content *ct = refs_mkfs_content_get(minors[m]);

		KUNIT_ASSERT_NOT_NULL(test, ct);
		KUNIT_EXPECT_EQ(test, ct->minor, minors[m]);
		KUNIT_EXPECT_EQ(test, ct->nobj, minors[m] == 14 ? 14 : 12);
		for (i = 0; i < ARRAY_SIZE(c); i++) {
			KUNIT_EXPECT_EQ(test, refs_mkfs_obj_rows(minors[m], 4096, c[i].id),
					c[i].r4);
			KUNIT_EXPECT_EQ(test, refs_mkfs_obj_rows(minors[m], 65536, c[i].id),
					c[i].r64);
		}
		KUNIT_EXPECT_EQ(test, refs_mkfs_obj_rows(minors[m], 4096, 0x520),
				minors[m] == 14 ? 1 : 7);
		/*
		 * 0x30 and 0x40 exist on 3.14 only and are empty (zero rows
		 * either way: the object list tells them apart)
		 */
		KUNIT_EXPECT_EQ(test, refs_mkfs_obj_rows(minors[m], 4096, 0x30), 0);
		KUNIT_EXPECT_EQ(test, ct->nobj > 12, minors[m] == 14);
	}
	KUNIT_EXPECT_NULL(test, refs_mkfs_content_get(8));
	KUNIT_EXPECT_EQ(test, refs_mkfs_obj_rows(7, 4096, 0x9999), 0);
}

static void clocks_flags_sizes(struct kunit *test)
{
	/* F-WR-066: clocks 15 and 16 (3.4), 17 and 18 (3.7), 30 and 29 (3.14) */
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(4)->clock[0], 15);
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(4)->clock[1], 16);
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(7)->clock[0], 17);
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(7)->clock[1], 18);
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(14)->clock[0], 30);
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(14)->clock[1], 29);
	/* F-WR-105: allocator clocks 11/12, 13/14, 25/24 */
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(4)->aclock[0], 11);
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(4)->aclock[1], 12);
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(7)->aclock[0], 13);
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(7)->aclock[1], 14);
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(14)->aclock[0], 25);
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(14)->aclock[1], 24);
	/* F-CKPT-004: format version 0.0 on 3.4 and 3.7, 3.14 on 3.14 */
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(7)->fmt_minor, 0);
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(14)->fmt_major, 3);
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(14)->fmt_minor, 14);
	/* the log position of Q-094 (2) */
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(4)->log_pos, 0x10000000FULL);
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(7)->log_pos, 0x10000000CULL);
	KUNIT_EXPECT_EQ(test, refs_mkfs_content_get(14)->log_pos, 0x10000000AULL);
	/* F-CKPT-024 to F-CKPT-028, F-WR-072 */
	KUNIT_EXPECT_EQ(test, refs_mkfs_ckpt_flags(4, REFS_MKFS_ORACLE_2025, false), 0x2);
	KUNIT_EXPECT_EQ(test, refs_mkfs_ckpt_flags(7, REFS_MKFS_ORACLE_2025, false), 0x2);
	KUNIT_EXPECT_EQ(test, refs_mkfs_ckpt_flags(14, REFS_MKFS_ORACLE_2025, false), 0x2682);
	KUNIT_EXPECT_EQ(test, refs_mkfs_ckpt_flags(14, REFS_MKFS_ORACLE_WIN11, false), 0x682);
	KUNIT_EXPECT_EQ(test, refs_mkfs_ckpt_flags(14, REFS_MKFS_ORACLE_WIN11, true), 0x6C2);
	/* a Dev Drive exists on 3.14 only */
	KUNIT_EXPECT_EQ(test, refs_mkfs_ckpt_flags(7, REFS_MKFS_ORACLE_2025, true), 0x2);
	/* F-WR-069 record sizes */
	KUNIT_EXPECT_EQ(test, refs_mkfs_rootdir_size(4), 640);
	KUNIT_EXPECT_EQ(test, refs_mkfs_rootdir_size(14), 456);
	KUNIT_EXPECT_EQ(test, refs_mkfs_sysdir_size(4), 640);
	KUNIT_EXPECT_EQ(test, refs_mkfs_sysdir_size(14), 488);
	/* F-WR-072: 0x8000 only with -I */
	KUNIT_EXPECT_EQ(test, refs_mkfs_rootdir_attr(false), 0);
	KUNIT_EXPECT_EQ(test, refs_mkfs_rootdir_attr(true), 0x8000);
}

/* the VBR and superblock constants live once, in the core */
static void vbr_fixed_values(struct kunit *test)
{
	const struct refs_wformat_ver *v4 = refs_wformat_ver_get(4);
	const struct refs_wformat_ver *v7 = refs_wformat_ver_get(7);
	const struct refs_wformat_ver *v14 = refs_wformat_ver_get(14);

	KUNIT_ASSERT_TRUE(test, v4 && v7 && v14);
	KUNIT_EXPECT_NULL(test, refs_wformat_ver_get(8));
	KUNIT_EXPECT_EQ(test, v4->vbr_flags, 0x06);
	KUNIT_EXPECT_EQ(test, v7->vbr_flags, 0x26);
	KUNIT_EXPECT_EQ(test, v14->vbr_flags, 0x66);
	KUNIT_EXPECT_EQ(test, v4->vbr_csum_type, 0);
	KUNIT_EXPECT_EQ(test, v7->vbr_csum_type, 0);
	KUNIT_EXPECT_EQ(test, v14->vbr_csum_type, 2);
	KUNIT_EXPECT_EQ(test, v4->supb_ref_len, 0x68);
	KUNIT_EXPECT_EQ(test, v14->supb_ref_len, 0x30);
	KUNIT_EXPECT_TRUE(test, v14->vbr_guid && !v4->vbr_guid && !v7->vbr_guid);
	KUNIT_EXPECT_TRUE(test, v14->attest && !v4->attest && !v7->attest);
}

static void gate_shipped_state(struct kunit *test)
{
	char err[REFS_MKFS_ERR_LEN];
	struct refs_mkfs_opts o = {};
	static const u32 minors[] = { 4, 7, 14 };
	u32 m;

	refs_mkfs_testvals_disable();
	/* every Server version is stated (Q-100 items 1 to 9) */
	o.oracle = REFS_MKFS_ORACLE_2025;
	for (m = 0; m < 3; m++) {
		o.minor = minors[m];
		KUNIT_EXPECT_EQ(test, refs_mkfs_ready(&o, err, sizeof(err)), 0);
	}
	o.dev_drive = true;
	KUNIT_EXPECT_EQ(test, refs_mkfs_ready(&o, err, sizeof(err)), 0);
	/* the Windows 11 checkpoint layout is not (Q-100 item 10) */
	o.dev_drive = false;
	o.oracle = REFS_MKFS_ORACLE_WIN11;
	KUNIT_EXPECT_EQ(test, refs_mkfs_ready(&o, err, sizeof(err)), -EOPNOTSUPP);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "not supported yet: "));
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "Q-100 item 10"));
	KUNIT_EXPECT_EQ(test, refs_mkfs_ready(&o, NULL, 0), -EOPNOTSUPP);
	/* -I: 4 KiB only (F-BTREE-065 H at 64 KiB) */
	o.oracle = REFS_MKFS_ORACLE_2025;
	o.integrity = true;
	o.cluster_size = 4096;
	KUNIT_EXPECT_EQ(test, refs_mkfs_ready(&o, NULL, 0), 0);
	o.cluster_size = 65536;
	KUNIT_EXPECT_EQ(test, refs_mkfs_ready(&o, err, sizeof(err)), -EOPNOTSUPP);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "-I with 64 KiB"));
	o.integrity = false;
	o.oracle = REFS_MKFS_ORACLE_WIN11;
	/* --oracle means nothing below 3.14 */
	o.minor = 7;
	KUNIT_EXPECT_EQ(test, refs_mkfs_ready(&o, NULL, 0), 0);
}

static void rows_logfile_volinfo(struct kunit *test)
{
	struct refs_mkfs_row rows[4];
	struct refs_alloc_layout al = { .log_start = 0x10000, .log_end = 0x20000,
					.ctl = { 0x8000, 0x8001 } };
	u8 buf[16 + REFS_MKFS_VOLINFO_LEN], lab[8] = { 'A', 0, 'B', 0, 'C', 0 };
	const u64 ft = 0x01DB0123456789ABULL;
	static const u32 minors[] = { 4, 7, 14 };
	u32 m, i;

	refs_mkfs_testvals_disable();
	/* logfile information (F-LOG-001): 25 ASCII bytes, then six u64 */
	KUNIT_ASSERT_EQ(test, refs_mkfs_rows_logfile(&al, buf, sizeof(buf), rows), 0);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[0].key), 0);
	KUNIT_EXPECT_EQ(test, rows[0].klen, 4);
	KUNIT_ASSERT_EQ(test, rows[0].vlen, 25);
	KUNIT_EXPECT_TRUE(test, !memcmp(rows[0].val, "Logfile Information Table", 25));
	KUNIT_EXPECT_EQ(test, refs_le32(rows[1].key), 1);
	KUNIT_ASSERT_EQ(test, rows[1].vlen, 48);
	KUNIT_EXPECT_EQ(test, refs_le64(rows[1].val), 0x10000);
	KUNIT_EXPECT_EQ(test, refs_le64(rows[1].val + 8), 0x20000);
	KUNIT_EXPECT_EQ(test, refs_le64(rows[1].val + 0x10), 0x10000);
	KUNIT_EXPECT_EQ(test, refs_le64(rows[1].val + 0x18), 0x8000);
	KUNIT_EXPECT_EQ(test, refs_le64(rows[1].val + 0x20), 0x8001);
	KUNIT_EXPECT_EQ(test, refs_le64(rows[1].val + 0x28), 0);
	KUNIT_EXPECT_EQ(test, refs_mkfs_rows_logfile(&al, buf, 10, rows), -ENOSPC);
	/* volume information (F-WR-069, F-WR-072, F-WR-108) */
	for (m = 0; m < 3; m++) {
		KUNIT_ASSERT_EQ(test, refs_mkfs_rows_volinfo(minors[m], ft, lab, 3, buf,
							     sizeof(buf), rows), 0);
		KUNIT_EXPECT_EQ(test, refs_le64(rows[0].key), 0x510);
		KUNIT_EXPECT_EQ(test, rows[0].vlen, 6);
		KUNIT_EXPECT_EQ(test, refs_le64(rows[1].key), 0x520);
		KUNIT_ASSERT_EQ(test, rows[1].vlen, 448);
		KUNIT_EXPECT_EQ(test, rows[1].val[0x80], 3);
		KUNIT_EXPECT_EQ(test, rows[1].val[0x81], minors[m]);
		KUNIT_EXPECT_EQ(test, rows[1].val[0x82], 3);
		KUNIT_EXPECT_EQ(test, rows[1].val[0x83], minors[m]);
		KUNIT_EXPECT_EQ(test, refs_le32(rows[1].val + 0x84),
				minors[m] == 14 ? 0 : 0x180);
		KUNIT_EXPECT_EQ(test, refs_le64(rows[1].val + 0x90), ft);
		KUNIT_EXPECT_EQ(test, refs_le64(rows[1].val + 0xA0), ft);
		for (i = 0; i < 448; i++)
			if (rows[1].val[i] && (i < 0x80 || (i >= 0x88 && i < 0x90) ||
					       (i >= 0x98 && i < 0xA0) || i >= 0xA8))
				break;
		KUNIT_EXPECT_EQ(test, i, 448);
		KUNIT_EXPECT_EQ(test, refs_le64(rows[2].key), 0x540);
		KUNIT_EXPECT_EQ(test, rows[2].vlen, 16);
		KUNIT_EXPECT_EQ(test, refs_le64(rows[2].val), 0x23);
		KUNIT_EXPECT_EQ(test, refs_le64(rows[2].val + 8), 1);
	}
	KUNIT_ASSERT_EQ(test, refs_mkfs_rows_volinfo(7, ft, NULL, 0, buf, sizeof(buf),
						     rows), 0);
	KUNIT_EXPECT_EQ(test, rows[0].vlen, 0);		/* no label: an empty value */
	KUNIT_EXPECT_EQ(test, refs_mkfs_rows_volinfo(7, ft, NULL, 0, buf, 100, rows),
			-ENOSPC);
	/* a test build marks the end of row 0x520 */
	refs_mkfs_testvals_enable();
	KUNIT_ASSERT_EQ(test, refs_mkfs_rows_volinfo(7, ft, NULL, 0, buf, sizeof(buf),
						     rows), 0);
	KUNIT_EXPECT_TRUE(test, !memcmp(rows[1].val + 448 - 16, "MKFSTEST", 8));
	refs_mkfs_testvals_disable();
}

static void rows_upcase(struct kunit *test)
{
	struct refs_mkfs_row *rows = kunit_kzalloc(test, 400 * sizeof(*rows),
						   GFP_KERNEL);
	u8 *buf = kunit_kzalloc(test, 16 + REFS_MKFS_UPCASE_LEN, GFP_KERNEL);
	u16 *map = kunit_kzalloc(test, 0x20000, GFP_KERNEL);
	u8 *seen = kunit_kzalloc(test, 0x10000, GFP_KERNEL);
	struct refs_sha256 sh;
	u8 dig[32];
	char hex[65];
	u32 n, i, tot, c, changed = 0;

	KUNIT_ASSERT_TRUE(test, rows && buf && map && seen);
	refs_mkfs_upcase_map(map);
	/* F-NS-040: ASCII, surrogates, idempotent, classes of one or two */
	for (c = 0; c < 0x80; c++)
		KUNIT_EXPECT_EQ(test, map[c], c >= 'a' && c <= 'z' ? c - 32 : c);
	for (c = 0xD800; c < 0xE000; c++)
		KUNIT_EXPECT_EQ(test, map[c], c);
	for (c = 0; c < 0x10000; c++) {
		KUNIT_EXPECT_EQ(test, map[map[c]], map[c]);
		if (map[c] != c) {
			changed++;
			KUNIT_EXPECT_EQ(test, seen[map[c]], 0);
			seen[map[c]] = 1;
		}
	}
	/* F-NS-041: 973 changed units; a few entries of the list */
	KUNIT_EXPECT_EQ(test, changed, 973);
	KUNIT_EXPECT_EQ(test, map[0x0178], 0x00FF);
	KUNIT_EXPECT_EQ(test, map[0x1F08], 0x1F00);
	KUNIT_EXPECT_EQ(test, map[0xA77D], 0xA77D - 35332);
	KUNIT_EXPECT_EQ(test, map[0x2C62], 0x2C62 - 10743);
	KUNIT_EXPECT_EQ(test, map[0xFF5A], 0xFF3A);
	KUNIT_EXPECT_EQ(test, map[0x0130], 0x0130);
	/* the rows: text, count, the table in pieces (F-NS-029 to F-NS-032) */
	KUNIT_ASSERT_EQ(test, refs_mkfs_rows_upcase(4096, buf, 16 + REFS_MKFS_UPCASE_LEN,
						    rows, &n), 0);
	KUNIT_EXPECT_EQ(test, n, 387);
	KUNIT_EXPECT_EQ(test, rows[0].vlen, 12);
	KUNIT_EXPECT_TRUE(test, !memcmp(rows[0].val, "Upcase Table", 12));
	KUNIT_EXPECT_EQ(test, refs_le32(rows[1].val), 0x10000);
	KUNIT_EXPECT_EQ(test, rows[2].vlen, 341);
	KUNIT_EXPECT_EQ(test, rows[385].vlen, 341);
	KUNIT_EXPECT_EQ(test, rows[386].vlen, 128);
	refs_sha256_init(&sh);
	for (i = 2, tot = 0; i < n; i++) {
		KUNIT_EXPECT_EQ(test, refs_le32(rows[i].key), i);
		refs_sha256_update(&sh, rows[i].val, rows[i].vlen);
		tot += rows[i].vlen;
	}
	KUNIT_EXPECT_EQ(test, tot, 131072);
	/* F-NS-040: the SHA-256 of the 3.x table starts 7412b7e12542f130 */
	refs_sha256_final(&sh, dig);
	refs_sha256_hex(dig, hex);
	KUNIT_EXPECT_TRUE(test, !strncmp(hex, "7412b7e12542f130", 16));
	KUNIT_ASSERT_EQ(test, refs_mkfs_rows_upcase(65536, buf, 16 + REFS_MKFS_UPCASE_LEN,
						    rows, &n), 0);
	KUNIT_EXPECT_EQ(test, n, 27);
	KUNIT_EXPECT_EQ(test, rows[2].vlen, 5461);
	KUNIT_EXPECT_EQ(test, rows[26].vlen, 8);
	KUNIT_EXPECT_EQ(test, refs_mkfs_rows_upcase(8192, buf, 16 + REFS_MKFS_UPCASE_LEN,
						    rows, &n), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_mkfs_rows_upcase(4096, buf, 1000, rows, &n),
			-ENOSPC);
}

static void rows_security(struct kunit *test)
{
	struct refs_mkfs_row rows[2];
	u8 buf[336];
	u32 i;

	/* F-WR-044, F-WR-106: lengths 0x70 and 0xE0, hash in key and value */
	KUNIT_ASSERT_EQ(test, refs_mkfs_rows_security(buf, 100, rows), -ENOSPC);
	KUNIT_ASSERT_EQ(test, refs_mkfs_rows_security(buf, sizeof(buf), rows), 0);
	KUNIT_EXPECT_EQ(test, rows[0].vlen, 112);
	KUNIT_EXPECT_EQ(test, rows[1].vlen, 224);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[0].key + 12), REFS_MKFS_SD_HASH_A);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[1].key + 12), REFS_MKFS_SD_HASH_B);
	for (i = 0; i < 2; i++) {
		KUNIT_EXPECT_EQ(test, refs_le32(rows[i].key), rows[i].vlen);
		KUNIT_EXPECT_EQ(test, refs_le32(rows[i].key + 4), 0);
		KUNIT_EXPECT_EQ(test, refs_le32(rows[i].key + 8), 1);
		KUNIT_EXPECT_EQ(test, refs_le32(rows[i].key + 12),
				refs_le32(rows[i].val));
		KUNIT_EXPECT_EQ(test, refs_le32(rows[i].val + 4), 1);
		KUNIT_EXPECT_EQ(test, refs_le32(rows[i].val + 8), rows[i].vlen);
		/* the hash follows from the bytes (F-WR-044 rule) */
		KUNIT_EXPECT_EQ(test, refs_mkfs_sd_hash(rows[i].val + 12,
							rows[i].vlen - 12),
				refs_le32(rows[i].val));
		/* revision 1, control 0x8004, DACL at 0x14, no SACL */
		KUNIT_EXPECT_EQ(test, rows[i].val[12], 1);
		KUNIT_EXPECT_EQ(test, refs_le16(rows[i].val + 12 + 2), 0x8004);
		KUNIT_EXPECT_EQ(test, refs_le32(rows[i].val + 12 + 12), 0);
		KUNIT_EXPECT_EQ(test, refs_le32(rows[i].val + 12 + 16), 0x14);
	}
	/* owner and group: 0x48 / 0x58 in row A, 0xB8 / 0xC8 in row B */
	KUNIT_EXPECT_EQ(test, refs_le32(rows[0].val + 12 + 4), 0x48);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[0].val + 12 + 8), 0x58);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[1].val + 12 + 4), 0xB8);
	KUNIT_EXPECT_EQ(test, refs_le32(rows[1].val + 12 + 8), 0xC8);
	/* DACL sizes 0x34 and 0xA4, 2 and 7 entries */
	KUNIT_EXPECT_EQ(test, refs_le16(rows[0].val + 12 + 0x14 + 2), 0x34);
	KUNIT_EXPECT_EQ(test, refs_le16(rows[0].val + 12 + 0x14 + 4), 2);
	KUNIT_EXPECT_EQ(test, refs_le16(rows[1].val + 12 + 0x14 + 2), 0xA4);
	KUNIT_EXPECT_EQ(test, refs_le16(rows[1].val + 12 + 0x14 + 4), 7);
}

/*
 * SHA-256 over every row (u32 key, then the 80-byte value) of the schema
 * table, computed from the tables of F-WR-109 as typed in the fact, per
 * version and cluster size (4 KiB, 64 KiB)
 */
static const char *const schema_sha[3][2] = {
	{ "79cb84f17b6dbc47362ee07b2b8bc94765a80c019610d62a6dc303f94220a0ea",
	  "4be9235ba0afa69485ca11d5f355d34f2c0dc2f22911fc267acfd9e93f1499a1" },
	{ "1ac75aa656c75bb9c74f53c1d9597d9b9d42d9133dd4f6baf874a2624ac036e3",
	  "48981aa6d6712fcd74c39198f320875111293ce47357968abd9c963d7f1ec247" },
	{ "7448cd61090ab4cd4fab8f5c265791468726ff713eecd8cbd92b6d72e0b75570",
	  "59c3798d444f8645f3e1f48a0d8784c1d92bff65798ffae5619d55e6364b66f6" },
};

static void rows_schema(struct kunit *test)
{
	struct refs_mkfs_row rows[REFS_MKFS_SCHEMA_MAX];
	u8 buf[REFS_MKFS_SCHEMA_MAX * 0x50];
	static const struct { u32 minor, n; } want[] = { { 4, 27 }, { 7, 30 }, { 14, 30 } };
	u32 m, c, i, n;

	for (m = 0; m < 3; m++)
		for (c = 0; c < 2; c++) {
			u32 cs = c ? 65536 : 4096;
			bool e060 = false;
			struct refs_sha256 sh;
			u8 dig[32];
			char hex[65];

			KUNIT_ASSERT_EQ(test, refs_mkfs_rows_schema(want[m].minor, cs, buf,
								    sizeof(buf), rows, &n), 0);
			KUNIT_EXPECT_EQ(test, n, want[m].n);
			refs_sha256_init(&sh);
			for (i = 0; i < n; i++) {
				refs_sha256_update(&sh, rows[i].key, rows[i].klen);
				refs_sha256_update(&sh, rows[i].val, rows[i].vlen);
			}
			refs_sha256_final(&sh, dig);
			refs_sha256_hex(dig, hex);
			KUNIT_EXPECT_MEMEQ(test, hex, schema_sha[m][c], 64);
			for (i = 0; i < n; i++) {
				const u8 *v = rows[i].val;
				u32 id = refs_le32(rows[i].key);

				KUNIT_EXPECT_EQ(test, rows[i].klen, 4);
				KUNIT_EXPECT_EQ(test, rows[i].vlen, 0x50);
				if (i)
					KUNIT_EXPECT_GT(test, id, refs_le32(rows[i - 1].key));
				/* F-WR-109: the words every row shares */
				KUNIT_EXPECT_EQ(test, refs_le32(v), 0x50);
				KUNIT_EXPECT_EQ(test, refs_le32(v + 4), 0x18);
				KUNIT_EXPECT_EQ(test, refs_le32(v + 0x18), 0x38);
				KUNIT_EXPECT_EQ(test, refs_le32(v + 0x24), id);
				KUNIT_EXPECT_EQ(test, refs_le32(v + 0x28), id);
				KUNIT_EXPECT_EQ(test, refs_le32(v + 0x3C),
						c ? 0x10000 : 0x4000);
				KUNIT_EXPECT_EQ(test, refs_le32(v + 0x48), 1);
				KUNIT_EXPECT_EQ(test, refs_le32(v + 0x4C), 0x4B);
				KUNIT_EXPECT_TRUE(test, refs_le32(v + 0x40) == 0xFFFFFFFF ||
						  refs_le32(v + 0x40) == (c ? 0x4000U : 0x1000U));
				if (id == 0xE060) {
					e060 = true;
					KUNIT_EXPECT_EQ(test, refs_le32(v + 0x30),
							want[m].minor == 14 ? 0 :
							c ? 0xD998 : 0xD98);
					KUNIT_EXPECT_EQ(test, refs_le32(v + 0x34), 0xC8);
				}
				if (id == 0xE010)
					KUNIT_EXPECT_EQ(test, refs_le32(v + 0x20), 0xE010);
			}
			KUNIT_EXPECT_TRUE(test, e060);
		}
	KUNIT_EXPECT_EQ(test, refs_mkfs_rows_schema(8, 4096, buf, sizeof(buf), rows, &n),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_mkfs_rows_schema(7, 8192, buf, sizeof(buf), rows, &n),
			-EINVAL);
	KUNIT_EXPECT_EQ(test, refs_mkfs_rows_schema(7, 4096, buf, 100, rows, &n),
			-ENOSPC);
}

/* F-CONT-019: the data block of the container table roots, the fact's table */
static void cont_area(struct kunit *test)
{
	static const struct {
		u32 minor, cs;
		u64 w10, w20, w28, w58, w78, w80;
	} t[] = {
		{ 4, 4096, 0x8000, 0, 7, 0, 0, 0 },
		{ 4, 65536, 0x800, 0, 7, 0, 0, 0 },
		{ 7, 4096, 0x4000, 0, 0xF, 0, 0, 0 },
		{ 7, 65536, 0x400, 0, 0xF, 0, 0, 0 },
		{ 14, 4096, 0x14000, 4, 0xF, 1, 0x1400069780ULL, 0x258 },
		{ 14, 65536, 0x1400, 4, 0xF, 1, 0x1400069780ULL, 0x258 },
	};
	u8 a[REFS_MKFS_CONT_AREA_LEN];
	u32 i, k;

	for (i = 0; i < ARRAY_SIZE(t); i++) {
		refs_mkfs_cont_area(t[i].minor, t[i].cs, 0x20, a, sizeof(a));
		KUNIT_EXPECT_EQ(test, refs_le64(a + 0x00), 0x20);
		KUNIT_EXPECT_EQ(test, refs_le64(a + 0x08),
				t[i].cs == 4096 ? 0x7FFFFFFFFF00ULL :
				0x7FFFFFFFFFF00ULL);
		KUNIT_EXPECT_EQ(test, refs_le64(a + 0x10), t[i].w10);
		KUNIT_EXPECT_EQ(test, refs_le64(a + 0x20), t[i].w20);
		KUNIT_EXPECT_EQ(test, refs_le64(a + 0x28), t[i].w28);
		KUNIT_EXPECT_EQ(test, refs_le64(a + 0x58), t[i].w58);
		KUNIT_EXPECT_EQ(test, refs_le64(a + 0x78), t[i].w78);
		KUNIT_EXPECT_EQ(test, refs_le64(a + 0x80), t[i].w80);
		/* all other words 0 */
		for (k = 0; k < sizeof(a); k += 8) {
			if (k == 0 || k == 0x08 || k == 0x10 || k == 0x20 ||
			    k == 0x28 || k == 0x58 || k == 0x78 || k == 0x80)
				continue;
			KUNIT_EXPECT_EQ(test, refs_le64(a + k), 0);
		}
	}
}

/* F-WR-112: the root 11 row, the fact's bytes at 2 GiB */
static void row_integrity(struct kunit *test)
{
	static const u8 at4k[24] = {
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0xc0, 0x07, 0x00, 0x00, 0x00, 0x00, 0x00,
		0xff, 0xff, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00,
	};
	static const u8 at64k[24] = {
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x7c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x7c, 0x02, 0x00, 0x00, 0x01, 0x00, 0x00,
	};
	u8 v[REFS_MKFS_INTEGRITY_LEN];

	refs_mkfs_row_integrity(0x7C000, v);
	KUNIT_EXPECT_MEMEQ(test, v, at4k, sizeof(at4k));
	refs_mkfs_row_integrity(0x7C00, v);
	KUNIT_EXPECT_MEMEQ(test, v, at64k, sizeof(at64k));
}

static void sd_hash(struct kunit *test)
{
	/* F-WR-044: start at 0, rotate left by 3 and add each u32 */
	const u8 two[8] = { 1, 0, 0, 0, 2, 0, 0, 0 };
	const u8 top[4] = { 0, 0, 0, 0x80 };
	const u8 twice[8] = { 0, 0, 0, 0x80, 0, 0, 0, 0 };

	KUNIT_EXPECT_EQ(test, refs_mkfs_sd_hash(two, 8), 10);
	KUNIT_EXPECT_EQ(test, refs_mkfs_sd_hash(top, 4), 0x80000000U);
	/* 0x80000000 rotated left by 3 is 4 */
	KUNIT_EXPECT_EQ(test, refs_mkfs_sd_hash(twice, 8), 4);
	KUNIT_EXPECT_EQ(test, refs_mkfs_sd_hash(two, 0), 0);
}

/* F-LOG-008, written again from the fact text */
static u32 ref_csum(const u8 *blk)
{
	u64 acc = 0;
	u32 i;

	for (i = 0; i < 4096; i += 8)
		acc ^= refs_le64(blk + i);
	return (u32)((acc ^ (acc >> 32)) & 0xFFFFFFFFULL);
}

static void control_blocks(struct kunit *test)
{
	static const u32 minors[] = { 4, 7, 14 };
	struct refs_alloc_layout al = { .log_start = 0x10000, .log_end = 0x20000,
					.cluster_size = 4096 };
	const u8 guid[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
	struct refs_mkfs_ctl c[2];
	u8 blk[4096], tmp[4096];
	u32 m, area, poff, i;
	/* F-LOG-009 at format: sequences and +0x44, first and second block */
	static const u64 seq[3][2] = { { 0xF, 0xE }, { 0x11, 0x10 }, { 0x15, 0x16 } };
	static const u32 w44[3][2] = { { 0xF, 0xE }, { 0x11, 0x10 }, { 0x1C, 0x1D } };

	for (m = 0; m < 3; m++) {
		area = minors[m] == 14 ? 0xB8 : 0xB0;
		poff = minors[m] == 14 ? 0x40 : 0x38;
		KUNIT_ASSERT_EQ(test, refs_mkfs_ctl_fill(minors[m], &al, guid, 0xCAFEF00D, c), 0);
		KUNIT_EXPECT_EQ(test, c[0].seq, seq[m][0]);
		KUNIT_EXPECT_EQ(test, c[1].seq, seq[m][1]);
		KUNIT_EXPECT_EQ(test, c[0].seq & 1, 1);
		KUNIT_ASSERT_EQ(test, refs_mkfs_ctl_build(minors[m], &c[1], blk), 0);
		/* F-LOG-003 */
		KUNIT_EXPECT_TRUE(test, !memcmp(blk, "MLog", 4));
		KUNIT_EXPECT_EQ(test, refs_le32(blk + 4), 0xCAFEF00D);
		KUNIT_EXPECT_EQ(test, refs_le32(blk + 8), 1);
		KUNIT_EXPECT_EQ(test, refs_le32(blk + 0xC), 0x1000);
		KUNIT_EXPECT_TRUE(test, !memcmp(blk + 0x10, guid, 16));
		/* F-LOG-003: a control block has entry LSN 0, previous LSN 0 */
		KUNIT_EXPECT_EQ(test, refs_le32(blk + 0x20), 2);
		KUNIT_EXPECT_EQ(test, refs_le64(blk + 0x28), 0);
		KUNIT_EXPECT_EQ(test, refs_le64(blk + 0x30), 0);
		KUNIT_EXPECT_EQ(test, refs_le32(blk + 0x38), 1);
		KUNIT_EXPECT_EQ(test, refs_le32(blk + 0x3C), 1);
		KUNIT_EXPECT_EQ(test, refs_le32(blk + 0x54), 0x78);
		/* F-LOG-004 */
		/* record LSN 0, payload length 0xE48 (F-LOG-003) */
		KUNIT_EXPECT_EQ(test, refs_le64(blk + 0x78), 0);
		KUNIT_EXPECT_EQ(test, refs_le32(blk + 0x78 + 0x20), 0xE48);
		KUNIT_EXPECT_EQ(test, refs_le32(blk + 0x78 + 0x28), poff);
		KUNIT_EXPECT_EQ(test, refs_le32(blk + 0x78 + 0x30), 1);
		/* F-LOG-004: +0x34 1 on 3.14 (0x40-byte header), else 0 */
		KUNIT_EXPECT_EQ(test, refs_le32(blk + 0x78 + 0x34),
				minors[m] == 14 ? 1 : 0);
		if (minors[m] == 14)	/* the 0x40-byte header's last 8 bytes */
			KUNIT_EXPECT_EQ(test, refs_le64(blk + 0x78 + 0x38), 0);
		KUNIT_EXPECT_EQ(test, 0x78 + poff, area);
		/* F-LOG-009 / F-WR-036: the area */
		KUNIT_EXPECT_EQ(test, refs_le64(blk + area), seq[m][1]);
		KUNIT_EXPECT_EQ(test, refs_le64(blk + area + 8), 0x10000);
		KUNIT_EXPECT_EQ(test, refs_le64(blk + area + 0x10), 0x20000);
		KUNIT_EXPECT_EQ(test, refs_le64(blk + area + 0x18),
				refs_mkfs_content_get(minors[m])->log_pos);
		KUNIT_EXPECT_EQ(test, refs_le64(blk + area + 0x20),
				refs_le64(blk + area + 0x18));
		KUNIT_EXPECT_TRUE(test, !memcmp(blk + area + 0x28, guid, 16));
		KUNIT_EXPECT_EQ(test, refs_le32(blk + area + 0x38), 2);
		KUNIT_EXPECT_EQ(test, refs_le32(blk + area + 0x3C), 1);
		KUNIT_EXPECT_EQ(test, refs_le32(blk + area + 0x40), 1);
		KUNIT_EXPECT_EQ(test, refs_le32(blk + area + 0x44), w44[m][1]);
		/* nothing after the area's fields but zeros (bar the checksum) */
		for (i = area + 0x48; i < 4096; i++)
			if (blk[i])
				break;
		KUNIT_EXPECT_EQ(test, i, 4096);
		/* F-LOG-008: the checksum at +0x80 with that u64 taken as zero */
		memcpy(tmp, blk, sizeof(tmp));
		memset(tmp + 0x80, 0, 8);
		KUNIT_EXPECT_EQ(test, refs_le64(blk + 0x80), ref_csum(tmp));
		KUNIT_EXPECT_EQ(test, refs_mkfs_log_csum(tmp, 4096), ref_csum(tmp));
		/* the two blocks differ in the sequence and so in the checksum */
		KUNIT_ASSERT_EQ(test, refs_mkfs_ctl_build(minors[m], &c[0], tmp), 0);
		KUNIT_EXPECT_EQ(test, refs_le64(tmp + area), seq[m][0]);
		KUNIT_EXPECT_EQ(test, refs_le32(tmp + area + 0x44), w44[m][0]);
		/* a flipped byte changes the checksum */
		memcpy(tmp, blk, sizeof(tmp));
		tmp[0x200] ^= 1;
		memset(tmp + 0x80, 0, 8);
		memset(blk + 0x80, 0, 8);
		KUNIT_EXPECT_NE(test, ref_csum(tmp), ref_csum(blk));
	}
	/* F-LOG-009: the range in 4 KiB log blocks: 16 times at 64 KiB */
	al.cluster_size = 65536;
	al.log_start = 0x1000;
	al.log_end = 0x3000;
	KUNIT_ASSERT_EQ(test, refs_mkfs_ctl_fill(4, &al, guid, 1, c), 0);
	KUNIT_EXPECT_EQ(test, c[0].log_start, 0x10000);
	KUNIT_EXPECT_EQ(test, c[0].log_end, 0x30000);
	KUNIT_EXPECT_EQ(test, refs_mkfs_ctl_build(8, &c[0], blk), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_mkfs_ctl_fill(8, &al, guid, 0, c), -EINVAL);
}

static struct kunit_case refs_mkfs_content_test_cases[] = {
	KUNIT_CASE(objects_and_rows),
	KUNIT_CASE(clocks_flags_sizes),
	KUNIT_CASE(vbr_fixed_values),
	KUNIT_CASE(gate_shipped_state),
	KUNIT_CASE(rows_logfile_volinfo),
	KUNIT_CASE(rows_upcase),
	KUNIT_CASE(rows_security),
	KUNIT_CASE(rows_schema),
	KUNIT_CASE(row_integrity),
	KUNIT_CASE(cont_area),
	KUNIT_CASE(sd_hash),
	KUNIT_CASE(control_blocks),
	{}
};

static struct kunit_suite refs_mkfs_content_test_suite = {
	.name = "refs_mkfs_content",
	.test_cases = refs_mkfs_content_test_cases,
};

kunit_test_suite(refs_mkfs_content_test_suite);
