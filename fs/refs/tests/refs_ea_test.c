// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_ea_test.c - KUnit tests for extended attributes (spec 015 T001;
 * F-FEAT-054 to F-FEAT-058): the EA information and EA list built by hand,
 * every check and refusal of refs_ea_parse(), the case-insensitive lookup
 * and the WSL values. Invented names and values only.
 */
#include <kunit/test.h>

#include "../refs_ea.h"
#include "../refs_le.h"
#include "../refs_util.h"
#include "../refs_record.h"
#include "../refs_stream.h"
#include "../refs_volume.h"
#include "refs_build.h"

#define HDR	12

static const u8 v_one[] = { 'x' };
static const u8 v_uid[] = { 0xE8, 0x03, 0, 0 };
static const u8 v_mode[] = { 0xA4, 0x81, 0, 0 };
static const u8 v_dev[] = { 8, 0, 0, 0, 1, 0, 0, 0 };

static void ea_valid(struct kunit *test)
{
	static u8 list[512], info[RB_EA_INFO_LEN];
	const struct rb_ea in[] = {
		{ "USER.ONE", 0, v_one, 1 },
		{ "USER.NEED", REFS_EA_FLAG_NEED, v_one, 1 },
		{ "USER.EMPTY", 0, NULL, 0 },
	};
	struct refs_ea_set s;
	const struct refs_ea *e;
	u32 len = rb_ea_list(in, 3, list, info);

	KUNIT_ASSERT_EQ(test, refs_ea_parse(info, sizeof(info), list, len, &s),
			0);
	KUNIT_EXPECT_EQ(test, s.n, 3);
	KUNIT_EXPECT_EQ(test, s.need, 1);
	KUNIT_EXPECT_EQ(test, s.e[1].flags, REFS_EA_FLAG_NEED);
	KUNIT_EXPECT_EQ(test, s.e[2].val_len, 0);
	/* names as stored, lookups case-insensitive (F-FEAT-056) */
	e = refs_ea_get(&s, (const u8 *)"user.one", 8);
	KUNIT_ASSERT_NOT_NULL(test, e);
	KUNIT_EXPECT_EQ(test, e->val_len, 1);
	KUNIT_EXPECT_EQ(test, e->val[0], 'x');
	KUNIT_EXPECT_EQ(test, memcmp(e->name, "USER.ONE", 8), 0);
	KUNIT_EXPECT_NULL(test, refs_ea_get(&s, (const u8 *)"USER.ON", 7));
	KUNIT_EXPECT_NULL(test, refs_ea_get(&s, (const u8 *)"OTHER", 5));
	refs_ea_free(&s);
	KUNIT_EXPECT_EQ(test, s.n, 0);
}

/* A large value: the list as the attribute layer joins split rows */
static void ea_large(struct kunit *test)
{
	u8 *list = kunit_kzalloc(test, HDR + 65100, GFP_KERNEL);
	u8 *val = kunit_kzalloc(test, 65000, GFP_KERNEL);
	u8 info[RB_EA_INFO_LEN];
	struct rb_ea in = { "USER.BIG", 0, val, 65000 };
	struct refs_ea_set s;
	u32 len, i;

	KUNIT_ASSERT_NOT_NULL(test, list);
	KUNIT_ASSERT_NOT_NULL(test, val);
	for (i = 0; i < 65000; i++)
		val[i] = i * 7;
	len = rb_ea_list(&in, 1, list, info);
	KUNIT_ASSERT_EQ(test, refs_ea_parse(info, sizeof(info), list, len, &s),
			0);
	KUNIT_EXPECT_EQ(test, s.packed, 65013);
	KUNIT_EXPECT_EQ(test, memcmp(s.e[0].val, val, 65000), 0);
	refs_ea_free(&s);
}

static void ea_refusals(struct kunit *test)
{
	static u8 list[512], info[RB_EA_INFO_LEN];
	const struct rb_ea in[] = {
		{ "USER.A", 0, v_one, 1 },
		{ "USER.B", 0, v_one, 1 },
	};
	struct refs_ea_set s;
	u32 len = rb_ea_list(in, 2, list, info);
	u32 e2 = HDR + refs_le32(list + HDR);	/* the second entry */

#define REFUSED() KUNIT_EXPECT_EQ(test, refs_ea_parse(info, sizeof(info), \
				  list, len, &s), -REFS_EFSCORRUPTED)

	KUNIT_ASSERT_EQ(test, refs_ea_parse(info, sizeof(info), list, len, &s),
			0);
	refs_ea_free(&s);

	/* value headers (F-FEAT-054) */
	rb_put32(list + 8, 0x10);
	REFUSED();
	rb_put32(list + 8, HDR);
	rb_put32(info + 4, 4);	/* EA information of 4 bytes */
	KUNIT_EXPECT_EQ(test, refs_ea_parse(info, HDR + 4, list, len, &s),
			-REFS_EFSCORRUPTED);
	rb_put32(info + 4, 8);
	KUNIT_EXPECT_EQ(test, refs_ea_parse(info, HDR, list, len, &s),
			-REFS_EFSCORRUPTED);	/* data beyond the value */
	KUNIT_EXPECT_EQ(test, refs_ea_parse(info, sizeof(info), list, 8, &s),
			-REFS_EFSCORRUPTED);	/* value shorter than its header */
	/* the header's first u32 is not checked (only seen as 0) */
	rb_put32(list, 5);
	KUNIT_EXPECT_EQ(test, refs_ea_parse(info, sizeof(info), list, len, &s),
			0);
	refs_ea_free(&s);
	rb_put32(list, 0);

	/* sizes (F-FEAT-055, F-FEAT-057) */
	rb_put32(info + HDR + 4, len - HDR + 4);
	REFUSED();	/* unpacked size disagrees with the list */
	rb_put32(info + HDR + 4, len - HDR);
	rb_put16(info + HDR, refs_le16(info + HDR) + 1);
	REFUSED();	/* packed size disagrees with the entries */
	rb_put16(info + HDR, 0xFFFC);
	REFUSED();	/* above 0xFFFB */
	rb_put16(info + HDR, 2 * (4 + 6 + 1 + 1));

	/* entries (F-FEAT-056) */
	list[e2 + 4] = 0x40;
	REFUSED();	/* a flag the driver does not accept */
	list[e2 + 4] = 0;
	rb_put32(list + e2, 4);
	REFUSED();	/* shorter than its own header, name and value */
	rb_put32(list + e2, 0);
	REFUSED();	/* 0 as the last entry's length (the interface form) */
	rb_put32(list + e2, 64);
	REFUSED();	/* overruns the list */
	rb_put32(list + e2, 16);
	list[e2 + 5] = 0;
	REFUSED();	/* entry without a name */
	list[e2 + 5] = 6;
	/* the name's terminator is not checked (only seen as 0) */
	list[e2 + 8 + 6] = 'z';
	KUNIT_EXPECT_EQ(test, refs_ea_parse(info, sizeof(info), list, len, &s),
			0);
	KUNIT_EXPECT_EQ(test, s.n, 2);
	refs_ea_free(&s);
#undef REFUSED
}

static void ea_wsl(struct kunit *test)
{
	static u8 list[512], info[RB_EA_INFO_LEN];
	const struct rb_ea in[] = {
		{ "$LXUID", 0, v_uid, 4 },
		{ "$LXGID", 0, v_uid, 4 },
		{ "$LXMOD", 0, v_mode, 4 },
		{ "$LXDEV", 0, v_dev, 8 },
	};
	const struct rb_ea bad[] = {
		{ "$LXUID", 0, v_dev, 8 },	/* wrong length: left out */
		{ "$LXMOD", 0, v_mode, 4 },
	};
	struct refs_ea_set s;
	struct refs_ea_wsl w;
	u32 len = rb_ea_list(in, 4, list, info);

	KUNIT_ASSERT_EQ(test, refs_ea_parse(info, sizeof(info), list, len, &s),
			0);
	refs_ea_wsl(&s, &w);
	KUNIT_EXPECT_EQ(test, w.have, REFS_WSL_UID | REFS_WSL_GID |
			REFS_WSL_MODE | REFS_WSL_DEV);
	KUNIT_EXPECT_EQ(test, w.uid, 1000);
	KUNIT_EXPECT_EQ(test, w.mode, 0x81A4);
	KUNIT_EXPECT_EQ(test, w.dev_major, 8);
	KUNIT_EXPECT_EQ(test, w.dev_minor, 1);
	refs_ea_free(&s);

	len = rb_ea_list(bad, 2, list, info);
	KUNIT_ASSERT_EQ(test, refs_ea_parse(info, sizeof(info), list, len, &s),
			0);
	refs_ea_wsl(&s, &w);
	KUNIT_EXPECT_EQ(test, w.have, REFS_WSL_MODE);
	refs_ea_free(&s);
}

/* Records with EA attributes (T002): rows, keys and a record value */
#define HOLDER	0x701
#define MAXROWS	16
#define KMAX	16
#define VMAX	8192

struct rec {
	struct rb_row rows[MAXROWS];
	u8 keys[MAXROWS][KMAX];
	u8 vals[MAXROWS][VMAX];
	u32 n;
};

/* One attribute (compact one-sub-key key, F-FEAT-054), split in @parts */
static void rec_attr(struct rec *r, u16 type, const u8 *val, u32 len,
		     u32 parts)
{
	u32 i, step = (len + parts - 1) / parts, off = 0;

	for (i = 0; i < parts && off < len; i++) {
		u32 n = len - off < step ? len - off : step;
		u8 *k = r->keys[r->n];

		memset(k, 0, 16);
		rb_put32(k, len);
		rb_put32(k + 4, off);
		rb_put16(k + 8, 1);
		rb_put16(k + 10, 0x8000);
		rb_put16(k + 12, type);
		memcpy(r->vals[r->n], val + off, n);
		r->rows[r->n] = (struct rb_row){ k, 16, r->vals[r->n], n, 0,
						 false };
		r->n++;
		off += n;
	}
}

static void rec_make(struct kunit *test, const struct refs_bparams *bp,
		     struct rec *r, struct refs_recval *rv)
{
	static const u64 lcns[4] = { 0x40, 0x41, 0x42, 0x43 };
	struct rb_iroot ir = { rb_rec_schema(bp, false), 0, r->n };
	struct refs_record src = { .size = 40, .alloc_size = 40, .link_count = 1,
				   .file_number = 2 };
	u8 *page = kunit_kzalloc(test, rb_page_size(bp), GFP_KERNEL);

	KUNIT_ASSERT_NOT_NULL(test, page);
	rv->val = kunit_kzalloc(test, rb_page_size(bp), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, rv->val);
	rb_page(page, bp, lcns, HOLDER, 0, &ir, r->rows, r->n);
	rv->len = rb_record_from_root(rv->val, page, bp, false, &src);
	rv->holder = HOLDER;
	KUNIT_ASSERT_EQ(test, refs_record_parse(rv->val, rv->len, REFS_REC_FILE,
						&rv->rec), 0);
}

enum ea_damage {
	EA_OK,
	EA_SIZES,	/* the unpacked size disagrees with the list */
	EA_OVERRUN,	/* an entry overruns the list */
	EA_FLAG,	/* a flag the driver does not accept */
	EA_PACKED,	/* packed size above 0xFFFB */
	EA_NO_INFO,	/* the 0xE0 attribute alone */
	EA_NO_LIST,	/* the 0xD0 attribute alone */
	EA_NDAMAGE
};

/*
 * A 3.14 file record: 40 bytes of resident data, the WSL EAs and a user
 * EA of @vlen bytes, the list split over @parts rows, with @dmg
 */
static void ea_record(struct kunit *test, const struct refs_bparams *bp,
		      u32 vlen, u32 parts, int dmg, struct refs_recval *rv)
{
	struct rec *r = kunit_kzalloc(test, sizeof(*r), GFP_KERNEL);
	u8 *val = kunit_kzalloc(test, vlen + 1, GFP_KERNEL);
	u8 *list = kunit_kzalloc(test, 2 * VMAX, GFP_KERNEL);
	u8 *data = kunit_kzalloc(test, VMAX, GFP_KERNEL);
	u8 info[RB_EA_INFO_LEN], k0[8] = { 0 };
	struct rb_ea in[4] = {
		{ "$LXUID", 0, v_uid, 4 }, { "$LXGID", 0, v_uid, 4 },
		{ "$LXMOD", 0, v_mode, 4 }, { "USER.LONG", 0, NULL, 0 },
	};
	u8 payload[40];
	u32 len, i;

	KUNIT_ASSERT_NOT_NULL(test, r);
	KUNIT_ASSERT_NOT_NULL(test, val);
	KUNIT_ASSERT_NOT_NULL(test, list);
	KUNIT_ASSERT_NOT_NULL(test, data);
	for (i = 0; i < vlen; i++)
		val[i] = 'a' + i % 26;
	for (i = 0; i < sizeof(payload); i++)
		payload[i] = 0x30 + i;
	in[3].val = val;
	in[3].vlen = vlen;
	len = rb_ea_list(in, 4, list, info);
	switch (dmg) {
	case EA_SIZES:
		rb_put32(info + HDR + 4, len - HDR + 4);
		break;
	case EA_OVERRUN:
		rb_put32(list + HDR, 0x4000);
		break;
	case EA_FLAG:
		list[HDR + 4] = 1;
		break;
	case EA_PACKED:
		rb_put16(info + HDR, 0xFFFC);
		break;
	}
	/* resident unnamed data on 3.14 (F-FEAT-026) */
	i = rb_value(data, 0, payload, sizeof(payload), true);
	rb_put16(k0, 1);
	rb_put16(k0 + 2, 0x8000);
	rb_put16(k0 + 4, REFS_ATTR_DATA);
	memset(r->keys[0], 0, 16);
	rb_put32(r->keys[0], i);
	memcpy(r->keys[0] + 8, k0, 8);
	memcpy(r->vals[0], data, i);
	r->rows[0] = (struct rb_row){ r->keys[0], 16, r->vals[0], i, 0, false };
	r->n = 1;
	if (dmg != EA_NO_INFO)
		rec_attr(r, REFS_ATTR_EA_INFO, info, sizeof(info), 1);
	if (dmg != EA_NO_LIST)
		rec_attr(r, REFS_ATTR_EA_LIST, list, len, parts);
	rec_make(test, bp, r, rv);
}

/* The EAs of whole records, also split lists and damage (T002) */
static void ea_records(struct kunit *test)
{
	static const u32 sizes[][2] = { { 1, 1 }, { 900, 1 }, { 3000, 3 },
					{ 6000, 4 } };
	unsigned int i, d;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		struct refs_volume *vol = NULL;
		struct refs_dev *dev;
		unsigned int z;

		if (bp->minor != 14)
			continue;
		KUNIT_ASSERT_EQ(test, rb_volume_dev(bp, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		for (z = 0; z < ARRAY_SIZE(sizes); z++) {
			struct refs_recval rv = {};
			struct refs_ea_set s;
			struct refs_ea_wsl w;
			const struct refs_ea *e;

			ea_record(test, bp, sizes[z][0], sizes[z][1], EA_OK,
				  &rv);
			KUNIT_ASSERT_EQ(test, refs_ea_read_rec(vol, &rv, &s), 0);
			KUNIT_EXPECT_EQ(test, s.n, 4);
			e = refs_ea_get(&s, (const u8 *)"user.long", 9);
			KUNIT_ASSERT_NOT_NULL(test, e);
			KUNIT_EXPECT_EQ(test, e->val_len, sizes[z][0]);
			KUNIT_EXPECT_EQ(test, e->val[e->val_len - 1],
					'a' + (sizes[z][0] - 1) % 26);
			refs_ea_wsl(&s, &w);
			KUNIT_EXPECT_EQ(test, w.have, REFS_WSL_UID |
					REFS_WSL_GID | REFS_WSL_MODE);
			refs_ea_free(&s);
		}
		/* damage: the EAs are refused, the file's data still reads */
		for (d = EA_SIZES; d < EA_NDAMAGE; d++) {
			struct refs_recval rv = {};
			struct refs_ea_set s;
			struct refs_stream *st = NULL;
			u8 buf[40];
			u32 done = 0;

			ea_record(test, bp, 100, 2, d, &rv);
			KUNIT_EXPECT_EQ(test, refs_ea_read_rec(vol, &rv, &s),
					-REFS_EFSCORRUPTED);
			KUNIT_EXPECT_EQ(test, s.n, 0);
			KUNIT_ASSERT_EQ(test,
					refs_stream_open_rec(vol, &rv, REFS_S_DATA,
							     NULL, 0, &st), 0);
			KUNIT_EXPECT_EQ(test, refs_stream_read(st, 0, buf, 40,
							       &done), 0);
			KUNIT_EXPECT_EQ(test, done, 40);
			KUNIT_EXPECT_EQ(test, buf[39], 0x30 + 39);
			refs_stream_close(st);
		}
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
}

/* A record without EAs gives an empty set; EAs below 3.8 are refused */
static void ea_versions(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		struct refs_volume *vol = NULL;
		struct refs_recval rv = {};
		struct refs_ea_set s;
		struct refs_dev *dev;

		if (bp->minor != 14)
			continue;
		KUNIT_ASSERT_EQ(test, rb_volume_dev(bp, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		ea_record(test, bp, 10, 1, EA_OK, &rv);
		vol->vbr.minor = 7;	/* as if the volume were 3.7 */
		KUNIT_EXPECT_EQ(test, refs_ea_read_rec(vol, &rv, &s),
				-EOPNOTSUPP);
		vol->vbr.minor = 8;
		KUNIT_EXPECT_EQ(test, refs_ea_read_rec(vol, &rv, &s), 0);
		refs_ea_free(&s);
		vol->vbr.minor = 14;
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
}

/* The fuzz seed records (rb_seed_ea_record(), T006) read whole */
static void ea_seeds(struct kunit *test)
{
	unsigned int i, parts;

	for (i = 0; i < RB_NLAYOUTS; i++) {
		const struct refs_bparams *bp = &rb_layouts[i];
		u8 *out = kunit_kzalloc(test, rb_page_size(bp), GFP_KERNEL);
		struct refs_volume *vol = NULL;
		struct refs_dev *dev;

		if (bp->minor != 14)
			continue;
		KUNIT_ASSERT_NOT_NULL(test, out);
		KUNIT_ASSERT_EQ(test, rb_volume_dev(bp, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		for (parts = 1; parts <= 8; parts *= 2) {
			struct refs_recval rv = { .val = out, .holder = 0x701 };
			struct refs_ea_set s;
			struct refs_ea_wsl w;
			const struct refs_ea *e;

			rv.len = rb_seed_ea_record(out, bp, parts);
			KUNIT_ASSERT_NE(test, rv.len, 0);
			KUNIT_ASSERT_EQ(test, refs_record_parse(out, rv.len,
								REFS_REC_FILE,
								&rv.rec), 0);
			KUNIT_ASSERT_EQ(test, refs_ea_read_rec(vol, &rv, &s), 0);
			KUNIT_EXPECT_EQ(test, s.n, 6);
			KUNIT_EXPECT_EQ(test, s.need, 1);
			e = refs_ea_get(&s, (const u8 *)"User.Note", 9);
			KUNIT_ASSERT_NOT_NULL(test, e);
			KUNIT_EXPECT_EQ(test, e->val_len, 2000);
			KUNIT_EXPECT_EQ(test, e->val[1999], 'a' + 1999 % 26);
			refs_ea_wsl(&s, &w);
			KUNIT_EXPECT_EQ(test, w.have, REFS_WSL_UID |
					REFS_WSL_GID | REFS_WSL_MODE |
					REFS_WSL_DEV);
			KUNIT_EXPECT_EQ(test, w.dev_minor, 1);
			refs_ea_free(&s);
		}
		refs_volume_close(vol);
		refs_dev_put(dev);
	}
}

/* xattr names: prefix + stored name; too long or with a NUL: left out */
static void ea_xattr_names(struct kunit *test)
{
	static u8 longname[250];
	char out[REFS_EA_XATTR_NAME_MAX + 1];
	struct refs_ea e = { .name = (const u8 *)"$LXUID", .name_len = 6 };

	KUNIT_EXPECT_EQ(test, refs_ea_xattr_name(&e, REFS_EA_XATTR_SYSTEM,
						 out, sizeof(out)), 21);
	KUNIT_EXPECT_EQ(test, strcmp(out, "system.refs_ea.$LXUID"), 0);
	KUNIT_EXPECT_EQ(test, refs_ea_xattr_name(&e, REFS_EA_XATTR_USER,
						 out, sizeof(out)), 19);
	KUNIT_EXPECT_EQ(test, strcmp(out, "user.refs_ea.$LXUID"), 0);
	KUNIT_EXPECT_EQ(test, refs_ea_xattr_name(&e, REFS_EA_XATTR_USER,
						 out, 19), -ENAMETOOLONG);
	memset(longname, 'N', sizeof(longname));
	e.name = longname;
	e.name_len = 241;	/* user.: 13 + 241 = 254, fits */
	KUNIT_EXPECT_EQ(test, refs_ea_xattr_name(&e, REFS_EA_XATTR_USER,
						 out, sizeof(out)), 254);
	KUNIT_EXPECT_EQ(test, refs_ea_xattr_name(&e, REFS_EA_XATTR_SYSTEM,
						 out, sizeof(out)),
			-ENAMETOOLONG);	/* system.: 15 + 241 = 256 */
	e.name = (const u8 *)"A\0B";
	e.name_len = 3;
	KUNIT_EXPECT_EQ(test, refs_ea_xattr_name(&e, REFS_EA_XATTR_USER,
						 out, sizeof(out)), -EINVAL);
}

/*
 * $LXDEV as a Linux device number (spec 018 FR-005): present and within
 * the 12-bit major and 20-bit minor, else not shown
 */
static void ea_wsl_dev(struct kunit *test)
{
	static const struct {
		unsigned int have;
		u32 major, minor;
		bool ok;
	} c[] = {
		{ REFS_WSL_DEV, 1, 3, true },
		{ REFS_WSL_DEV, 0, 0, true },
		{ REFS_WSL_DEV, 0xFFF, 0xFFFFF, true },
		{ REFS_WSL_DEV, 0x1000, 0, false },
		{ REFS_WSL_DEV, 0, 0x100000, false },
		{ REFS_WSL_DEV, 0xFFFFFFFF, 0xFFFFFFFF, false },
		{ REFS_WSL_UID | REFS_WSL_MODE, 1, 3, false },
		{ 0, 0, 0, false },
	};
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(c); i++) {
		struct refs_ea_wsl w = { .have = c[i].have,
					 .dev_major = c[i].major,
					 .dev_minor = c[i].minor };

		KUNIT_EXPECT_EQ_MSG(test, refs_ea_wsl_dev_ok(&w), c[i].ok,
				    "case %u", i);
	}
}

static struct kunit_case refs_ea_test_cases[] = {
	KUNIT_CASE(ea_valid),
	KUNIT_CASE(ea_large),
	KUNIT_CASE(ea_refusals),
	KUNIT_CASE(ea_wsl),
	KUNIT_CASE(ea_wsl_dev),
	KUNIT_CASE(ea_records),
	KUNIT_CASE(ea_versions),
	KUNIT_CASE(ea_seeds),
	KUNIT_CASE(ea_xattr_names),
	{}
};

static struct kunit_suite refs_ea_test_suite = {
	.name = "refs_ea",
	.test_cases = refs_ea_test_cases,
};

kunit_test_suite(refs_ea_test_suite);
