// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wsd_test.c - KUnit tests of the computed descriptor (spec 034
 * T014a, F-WR-116, F-WR-044): the parents p1, p3 and p4 of F-WR-116's
 * lab (their DACLs as the fact gives them; p1 also in the order Set-Acl
 * stored it, CREATOR OWNER first), the expected children worked out by
 * the fact's rules, the refusals and the hash; F-WR-116 below any parent
 * without 0x0400 (lab q104b's lg1 and lg3, two levels deep), F-WR-044's
 * 3.7 exception and its index rule (lab q104c). The group SID and the
 * colliding SIDs are invented.
 */
#include <kunit/test.h>

#include "../refs_le.h"
#include "../refs_util.h"
#include "../refs_wsd.h"
#include "../refs_wver.h"

/* SIDs as S-1-<auth>-<sub...> */
struct tsid {
	u8 auth;
	u8 n;
	u32 sub[5];
};

static const struct tsid SY = { 5, 1, { 18 } };
static const struct tsid BA = { 5, 2, { 32, 544 } };
static const struct tsid BU = { 5, 2, { 32, 545 } };
static const struct tsid BG = { 5, 2, { 32, 546 } };
static const struct tsid AU = { 5, 1, { 11 } };
static const struct tsid CO = { 3, 1, { 0 } };
static const struct tsid CG = { 3, 1, { 1 } };
static const struct tsid WD = { 1, 1, { 0 } };
static const struct tsid GRP = { 5, 5, { 21, 1001, 1002, 1003, 513 } };

static u32 sid_put(u8 *p, const struct tsid *s)
{
	u32 i;

	memset(p, 0, 8);
	p[0] = 1;
	p[1] = s->n;
	p[7] = s->auth;
	for (i = 0; i < s->n; i++)
		refs_put_le32(p + 8 + 4 * i, s->sub[i]);
	return 8 + 4 * s->n;
}

struct tace {
	u8 type;
	u8 flags;
	u32 mask;
	const struct tsid *sid;
};

static u32 acl_put(u8 *p, const struct tace *a, u32 n)
{
	u32 at = 8, i;

	memset(p, 0, 8);
	p[0] = 2;
	for (i = 0; i < n; i++) {
		u32 sl = sid_put(p + at + 8, a[i].sid);

		p[at] = a[i].type;
		p[at + 1] = a[i].flags;
		refs_put_le16(p + at + 2, 8 + sl);
		refs_put_le32(p + at + 4, a[i].mask);
		at += 8 + sl;
	}
	refs_put_le16(p + 2, at);
	refs_put_le16(p + 4, n);
	return at;
}

/* A self-relative descriptor: header, DACL, owner, group (F-WR-116) */
static u32 sd_put(u8 *p, u16 control, const struct tace *a, u32 n,
		  const struct tsid *owner, const struct tsid *group)
{
	u32 at = 20, ol;

	memset(p, 0, 20);
	p[0] = 1;
	refs_put_le16(p + 2, control);
	refs_put_le32(p + 16, 20);
	at += acl_put(p + at, a, n);
	refs_put_le32(p + 4, at);
	ol = sid_put(p + at, owner);
	at += ol;
	refs_put_le32(p + 8, at);
	at += sid_put(p + at, group);
	return at;
}

#define FA	0x1F01FFU
#define FR	0x120089U
#define GA	0x10000000U
#define GR	0x80000000U
#define GW	0x40000000U
#define GX	0x20000000U
#define WDAC	0x40000U

static void check(struct kunit *test, const struct tace *pa, u32 pn,
		  bool dir, const struct tace *ea, u32 en)
{
	u8 parent[512], want[512], got[512], ow[68], gr[68];
	u32 pl, wl, gl = 0;

	pl = sd_put(parent, 0x9404, pa, pn, &BA, &SY);
	wl = sd_put(want, 0x8C04, ea, en, &BA, &GRP);
	sid_put(ow, &BA);
	sid_put(gr, &GRP);
	KUNIT_ASSERT_EQ(test, refs_wsd_inherit(parent, pl, dir, ow, gr, got,
					       sizeof(got), &gl), 0);
	KUNIT_EXPECT_EQ(test, gl, wl);
	KUNIT_EXPECT_EQ(test, memcmp(got, want, wl), 0);
}

static const struct tace p1[] = {
	{ 0, 0x03, FA, &SY }, { 0, 0x03, FA, &BA },
	{ 0, 0x0B, GA, &CO }, { 0, 0x03, 0x1200A9, &BU } };
/* p1 as Set-Acl stored it: CREATOR OWNER first (F-WR-116) */
static const struct tace p1s[] = {
	{ 0, 0x0B, GA, &CO }, { 0, 0x03, FA, &SY },
	{ 0, 0x03, FA, &BA }, { 0, 0x03, 0x1200A9, &BU } };
static const struct tace p3[] = {
	{ 1, 0x03, WDAC, &BG }, { 0, 0x03, FA, &BA }, { 0, 0x0B, GR, &CG },
	{ 0, 0x0A, GW, &AU }, { 0, 0x01, FR, &SY } };
static const struct tace p4[] = {
	{ 0, 0x07, FA, &BA }, { 0, 0x03, FA, &SY },
	{ 0, 0x0B, GX | GR, &CO } };

static void wsd_inherit(struct kunit *test)
{
	/* p1: CREATOR OWNER becomes Administrators, a duplicate (merge) */
	static const struct tace p1f[] = {
		{ 0, 0x10, FA, &SY }, { 0, 0x10, FA, &BA },
		{ 0, 0x10, 0x1200A9, &BU } };
	static const struct tace p1d[] = {
		{ 0, 0x13, FA, &SY }, { 0, 0x13, FA, &BA },
		{ 0, 0x1B, GA, &CO }, { 0, 0x13, 0x1200A9, &BU } };
	/* stored order: the later Administrators entry becomes inherit-only */
	static const struct tace p1sd[] = {
		{ 0, 0x10, FA, &BA }, { 0, 0x1B, GA, &CO },
		{ 0, 0x13, FA, &SY }, { 0, 0x1B, FA, &BA },
		{ 0, 0x13, 0x1200A9, &BU } };
	static const struct tace p1sf[] = {
		{ 0, 0x10, FA, &BA }, { 0, 0x10, FA, &SY },
		{ 0, 0x10, 0x1200A9, &BU } };
	/* p3: a deny keeps its place; CREATOR GROUP; CI-only; OI-only */
	static const struct tace p3f[] = {
		{ 1, 0x10, WDAC, &BG }, { 0, 0x10, FA, &BA },
		{ 0, 0x10, FR, &GRP }, { 0, 0x10, FR, &SY } };
	static const struct tace p3d[] = {
		{ 1, 0x13, WDAC, &BG }, { 0, 0x13, FA, &BA },
		{ 0, 0x10, FR, &GRP }, { 0, 0x1B, GR, &CG },
		{ 0, 0x10, 0x120116, &AU }, { 0, 0x1A, GW, &AU },
		{ 0, 0x19, FR, &SY } };
	/* p4: no-propagate; generic execute and read mapped */
	static const struct tace p4f[] = {
		{ 0, 0x10, FA, &BA }, { 0, 0x10, FA, &SY },
		{ 0, 0x10, 0x1200A9, &BA } };
	static const struct tace p4d[] = {
		{ 0, 0x10, FA, &BA }, { 0, 0x13, FA, &SY },
		{ 0, 0x10, 0x1200A9, &BA }, { 0, 0x1B, GX | GR, &CO } };

	check(test, p1, 4, false, p1f, 3);
	check(test, p1, 4, true, p1d, 4);
	check(test, p1s, 4, false, p1sf, 3);
	check(test, p1s, 4, true, p1sd, 5);
	check(test, p3, 5, false, p3f, 4);
	check(test, p3, 5, true, p3d, 7);
	check(test, p4, 3, false, p4f, 3);
	check(test, p4, 3, true, p4d, 4);
}

static void wsd_refuse(struct kunit *test)
{
	static const struct tace none[] = { { 0, 0x00, FA, &BA } };
	static const struct tace ci[] = { { 0, 0x02, FA, &BA } };
	static const struct tace obj[] = { { 5, 0x03, FA, &BA } };
	u8 parent[512], got[512], ow[68], gr[68];
	const u8 *g;
	u32 pl, gl;

	sid_put(ow, &BA);
	sid_put(gr, &GRP);
	/* nothing inheritable for the new object: H */
	pl = sd_put(parent, 0x8404, none, 1, &BA, &SY);
	KUNIT_EXPECT_EQ(test, refs_wsd_inherit(parent, pl, true, ow, gr, got,
					       sizeof(got), &gl), -EOPNOTSUPP);
	pl = sd_put(parent, 0x8404, ci, 1, &BA, &SY);
	KUNIT_EXPECT_EQ(test, refs_wsd_inherit(parent, pl, false, ow, gr, got,
					       sizeof(got), &gl), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wsd_inherit(parent, pl, true, ow, gr, got,
					       sizeof(got), &gl), 0);
	/* a parent DACL not marked auto-inherited: any parent (Q-104) */
	pl = sd_put(parent, 0x8004, ci, 1, &BA, &SY);
	KUNIT_EXPECT_EQ(test, refs_wsd_inherit(parent, pl, true, ow, gr, got,
					       sizeof(got), &gl), 0);
	/* object-type entries: H */
	pl = sd_put(parent, 0x8404, obj, 1, &BA, &SY);
	KUNIT_EXPECT_EQ(test, refs_wsd_inherit(parent, pl, true, ow, gr, got,
					       sizeof(got), &gl), -EOPNOTSUPP);
	/* a SACL: H */
	pl = sd_put(parent, 0x8414, ci, 1, &BA, &SY);
	refs_put_le32(parent + 12, 20);
	KUNIT_EXPECT_EQ(test, refs_wsd_inherit(parent, pl, true, ow, gr, got,
					       sizeof(got), &gl), -EOPNOTSUPP);
	/* a DACL that does not fit */
	pl = sd_put(parent, 0x8404, ci, 1, &BA, &SY);
	refs_put_le16(parent + 22, 0x400);
	KUNIT_EXPECT_EQ(test, refs_wsd_inherit(parent, pl, true, ow, gr, got,
					       sizeof(got), &gl),
			-REFS_EFSCORRUPTED);
	/* the group: the parent's None-form group, else Administrators */
	pl = sd_put(parent, 0x8404, ci, 1, &BA, &GRP);
	KUNIT_EXPECT_EQ(test, refs_wsd_group(parent, pl, &g), 0);
	KUNIT_EXPECT_EQ(test, memcmp(g, gr, 28), 0);
	pl = sd_put(parent, 0x8404, ci, 1, &BA, &SY);
	KUNIT_EXPECT_EQ(test, refs_wsd_group(parent, pl, &g), 0);
	KUNIT_EXPECT_TRUE(test, g == refs_wsd_sid_admins);
	KUNIT_EXPECT_EQ(test, memcmp(refs_wsd_sid_admins, ow, 16), 0);
}

/* F-WR-116 extended: a parent without 0x0400 (control 0x8004) */
static void check_root(struct kunit *test, const struct tace *pa, u32 pn,
		       bool dir, unsigned int flags, const struct tace *ea,
		       u32 en)
{
	u8 parent[512], want[512], got[512], ow[68], gr[68];
	u32 pl, wl, gl = 0;

	pl = sd_put(parent, 0x8004, pa, pn, &BA, &SY);
	wl = sd_put(want, 0x8004, ea, en, &BA, &GRP);
	sid_put(ow, &BA);
	sid_put(gr, &GRP);
	KUNIT_ASSERT_EQ(test, refs_wsd_inherit_ex(parent, pl, dir, flags, ow,
						  gr, got, sizeof(got), &gl),
			0);
	KUNIT_EXPECT_EQ(test, gl, wl);
	KUNIT_EXPECT_EQ(test, memcmp(got, want, wl), 0);
}

static void wsd_root(struct kunit *test)
{
	static const struct tace root[] = {
		{ 0, 0x03, FA, &BA }, { 0, 0x0B, GA, &CO },
		{ 0, 0x03, FA, &SY } };
	/* 3.4/3.7: no 0x10 flag, no merge: the CREATOR OWNER pair stays */
	static const struct tace f34[] = {
		{ 0, 0x00, FA, &BA }, { 0, 0x00, FA, &BA },
		{ 0, 0x00, FA, &SY } };
	/* 3.14: a file's byte-identical duplicate is left out */
	static const struct tace f314[] = {
		{ 0, 0x00, FA, &BA }, { 0, 0x00, FA, &SY } };
	/* folders keep the pair on every version (flags 0x03 and 0x00) */
	static const struct tace d[] = {
		{ 0, 0x03, FA, &BA }, { 0, 0x00, FA, &BA },
		{ 0, 0x0B, GA, &CO }, { 0, 0x03, FA, &SY } };
	u8 parent[512], got[512], ow[68], gr[68];
	u32 pl, gl;

	check_root(test, root, 3, false, 0, f34, 3);
	check_root(test, root, 3, false, REFS_WSD_DROP_DUP, f314, 2);
	check_root(test, root, 3, true, 0, d, 4);
	check_root(test, root, 3, true, REFS_WSD_DROP_DUP, d, 4);
	/* other control bits than 0x8004 without 0x0400: refused */
	sid_put(ow, &BA);
	sid_put(gr, &GRP);
	pl = sd_put(parent, 0x9004, root, 3, &BA, &SY);
	KUNIT_EXPECT_EQ(test, refs_wsd_inherit_ex(parent, pl, false, 0, ow, gr,
						  got, sizeof(got), &gl),
			-EOPNOTSUPP);
}

/*
 * F-WR-116, any parent without 0x0400 (Q-104 part 2 (1), lab q104b): lg1
 * D:(A;OICI;FA;;;SY)(A;OICIIO;GA;;;CO)(A;CI;0x1200a9;;;WD)(A;OI;FR;;;AU)
 * (A;OICI;FA;;;BA)(A;OICIIO;GR;;;CG) and lg3
 * D:(A;OICINP;FA;;;BA)(A;CIIO;GX;;;AU)(A;OICI;0x1301bf;;;SY), stored with
 * control 0x8004 below the root; a file and a folder in it, and in that
 * folder a file and a folder (@f2, @d2: the rules applied to the new
 * folder; for lg1 that is the folder's own descriptor again).
 */
struct tlist {
	const struct tace *a;
	u32 n;
};

static void two_levels(struct kunit *test, const struct tace *pa, u32 pn,
		       unsigned int flags, struct tlist f, struct tlist d,
		       struct tlist f2, struct tlist d2)
{
	u8 *parent = kunit_kzalloc(test, 4 * 512, GFP_KERNEL);
	u8 *dir = parent + 512, *want = dir + 512, *got = want + 512;
	u8 ow[68], gr[68];
	u32 pl, dl = 0, wl, gl = 0;

	KUNIT_ASSERT_NOT_NULL(test, parent);
	sid_put(ow, &BA);
	sid_put(gr, &GRP);
	pl = sd_put(parent, 0x8004, pa, pn, &BA, &GRP);
	/* level 1 */
	check_root(test, pa, pn, false, flags, f.a, f.n);
	check_root(test, pa, pn, true, flags, d.a, d.n);
	KUNIT_ASSERT_EQ(test, refs_wsd_inherit_ex(parent, pl, true, flags, ow,
						  gr, dir, 512, &dl),
			0);
	/* level 2: below the new folder (control 0x8004 too) */
	KUNIT_ASSERT_EQ(test, refs_wsd_inherit_ex(dir, dl, true, flags, ow, gr,
						  got, 512, &gl), 0);
	wl = sd_put(want, 0x8004, d2.a, d2.n, &BA, &GRP);
	KUNIT_EXPECT_EQ(test, gl, wl);
	KUNIT_EXPECT_EQ(test, memcmp(got, want, wl), 0);
	wl = sd_put(want, 0x8004, f2.a, f2.n, &BA, &GRP);
	KUNIT_ASSERT_EQ(test, refs_wsd_inherit_ex(dir, dl, false, flags, ow,
						  gr, got, 512, &gl),
			0);
	KUNIT_EXPECT_EQ(test, gl, wl);
	KUNIT_EXPECT_EQ(test, memcmp(got, want, wl), 0);
}

static void wsd_legacy(struct kunit *test)
{
	static const struct tace lg1[] = {
		{ 0, 0x03, FA, &SY }, { 0, 0x0B, GA, &CO },
		{ 0, 0x02, 0x1200A9, &WD }, { 0, 0x01, FR, &AU },
		{ 0, 0x03, FA, &BA }, { 0, 0x0B, GR, &CG } };
	/* files: OI entries only, mapped, creators replaced, no 0x10 */
	static const struct tace lg1f[] = {
		{ 0, 0, FA, &SY }, { 0, 0, FA, &BA }, { 0, 0, FR, &AU },
		{ 0, 0, FA, &BA }, { 0, 0, FR, &GRP } };
	/* 3.14: the later byte-identical BA entry is left out */
	static const struct tace lg1f14[] = {
		{ 0, 0, FA, &SY }, { 0, 0, FA, &BA }, { 0, 0, FR, &AU },
		{ 0, 0, FR, &GRP } };
	static const struct tace lg1d[] = {
		{ 0, 0x03, FA, &SY }, { 0, 0x00, FA, &BA },
		{ 0, 0x0B, GA, &CO }, { 0, 0x02, 0x1200A9, &WD },
		{ 0, 0x09, FR, &AU }, { 0, 0x03, FA, &BA },
		{ 0, 0x00, FR, &GRP }, { 0, 0x0B, GR, &CG } };
	static const struct tace lg3[] = {
		{ 0, 0x07, FA, &BA }, { 0, 0x0A, GX, &AU },
		{ 0, 0x03, 0x1301BF, &SY } };
	static const struct tace lg3f[] = {
		{ 0, 0, FA, &BA }, { 0, 0, 0x1301BF, &SY } };
	static const struct tace lg3d[] = {
		{ 0, 0x00, FA, &BA }, { 0, 0x00, 0x1200A0, &AU },
		{ 0, 0x0A, GX, &AU }, { 0, 0x03, 0x1301BF, &SY } };

	/* lg3 level 2: the no-propagate BA entry does not come again */
	static const struct tace lg3f2[] = { { 0, 0, 0x1301BF, &SY } };
	static const struct tace lg3d2[] = {
		{ 0, 0x00, 0x1200A0, &AU }, { 0, 0x0A, GX, &AU },
		{ 0, 0x03, 0x1301BF, &SY } };
	const struct tlist f1 = { lg1f, 5 }, f14 = { lg1f14, 4 },
		d1 = { lg1d, 8 }, f3 = { lg3f, 2 }, d3 = { lg3d, 4 },
		f32 = { lg3f2, 1 }, d32 = { lg3d2, 3 };

	/* lg1: a folder below the new folder gets its descriptor again */
	two_levels(test, lg1, 6, 0, f1, d1, f1, d1);
	two_levels(test, lg1, 6, REFS_WSD_DROP_DUP, f14, d1, f14, d1);
	two_levels(test, lg3, 3, 0, f3, d3, f32, d32);
	two_levels(test, lg3, 3, REFS_WSD_DROP_DUP, f3, d3, f32, d32);
}

/*
 * F-WR-044's 3.7 exception: a DACL with an entry byte-identical to an
 * earlier one is hashed without the later copy (DACL size and count
 * lowered, owner and group offsets moved up); 3.4 and 3.14 hash the
 * stored bytes. The pair of F-WR-116 "parent without 0x0400" (CREATOR
 * OWNER beside the root's own Administrators entry).
 */
static void wsd_hash37(struct kunit *test)
{
	static const struct tace pair[] = {
		{ 0, 0, FA, &BA }, { 0, 0, FA, &BA }, { 0, 0, FA, &SY } };
	static const struct tace one[] = {
		{ 0, 0, FA, &BA }, { 0, 0, FA, &SY } };
	static const struct tace three[] = {
		{ 0, 0, FA, &BA }, { 0, 0, FA, &SY }, { 0, 0, FA, &BA },
		{ 0, 0, FA, &SY } };
	/* not byte-identical (flags differ): hashed as stored */
	static const struct tace flags[] = {
		{ 0, 3, FA, &BA }, { 0, 0, FA, &BA }, { 0, 3, FA, &SY } };
	u8 sd[512], cut[512];
	u32 l, cl;

	l = sd_put(sd, 0x8004, pair, 3, &BA, &GRP);
	cl = sd_put(cut, 0x8004, one, 2, &BA, &GRP);
	KUNIT_EXPECT_EQ(test, refs_wsd_hash_ver(sd, l, 7),
			refs_wsd_hash(cut, cl));
	KUNIT_EXPECT_NE(test, refs_wsd_hash(sd, l), refs_wsd_hash(cut, cl));
	KUNIT_EXPECT_EQ(test, refs_wsd_hash_ver(sd, l, 4), refs_wsd_hash(sd, l));
	KUNIT_EXPECT_EQ(test, refs_wsd_hash_ver(sd, l, 14),
			refs_wsd_hash(sd, l));
	/* 1.x follows 3.4 (F-V1X-054 (c)): the minor is not the version */
	KUNIT_EXPECT_EQ(test, refs_wsd_hash_ver(sd, l, REFS_WVER_11),
			refs_wsd_hash(sd, l));
	KUNIT_EXPECT_EQ(test, refs_wsd_hash_ver(sd, l, REFS_WVER_12),
			refs_wsd_hash(sd, l));
	KUNIT_EXPECT_EQ(test, refs_wsd_hash_ver(sd, l, 0x87), refs_wsd_hash(sd, l));
	/* every later copy is left out */
	l = sd_put(sd, 0x8004, three, 4, &BA, &GRP);
	KUNIT_EXPECT_EQ(test, refs_wsd_hash_ver(sd, l, 7),
			refs_wsd_hash(cut, cl));
	/* no byte-identical pair: the plain hash on 3.7 too */
	l = sd_put(sd, 0x8004, flags, 3, &BA, &GRP);
	KUNIT_EXPECT_EQ(test, refs_wsd_hash_ver(sd, l, 7), refs_wsd_hash(sd, l));
	l = sd_put(sd, 0x8C04, one, 2, &BA, &GRP);
	KUNIT_EXPECT_EQ(test, refs_wsd_hash_ver(sd, l, 7), refs_wsd_hash(sd, l));
	/* a DACL that does not fit: hashed as stored */
	l = sd_put(sd, 0x8004, pair, 3, &BA, &GRP);
	refs_put_le16(sd + 22, 0x400);
	KUNIT_EXPECT_EQ(test, refs_wsd_hash_ver(sd, l, 7), refs_wsd_hash(sd, l));
}

/* F-BTREE-071: the order of object 0x530's rows */
static void wsd_order(struct kunit *test)
{
	u8 a[16], b[16];
	int r = 0;

	memset(a, 0, 16);
	memset(b, 0, 16);
	/* the row length is not compared */
	refs_put_le32(a, 300);
	refs_put_le32(b, 100);
	refs_put_le32(a + 8, 1);
	refs_put_le32(b + 8, 1);
	refs_put_le32(a + 12, 0x10);
	refs_put_le32(b + 12, 0x10);
	KUNIT_EXPECT_EQ(test, refs_wsd_key_cmp(NULL, a, 16, b, 16, &r), 0);
	KUNIT_EXPECT_EQ(test, r, 0);
	/* hash first, unsigned: 0x80000000 after 0x7FFFFFFF */
	refs_put_le32(a + 12, 0x80000000);
	refs_put_le32(b + 12, 0x7FFFFFFF);
	KUNIT_EXPECT_EQ(test, refs_wsd_key_cmp(NULL, a, 16, b, 16, &r), 0);
	KUNIT_EXPECT_GT(test, r, 0);
	/* a larger index does not beat a larger hash */
	refs_put_le32(b + 8, 5);
	KUNIT_EXPECT_EQ(test, refs_wsd_key_cmp(NULL, a, 16, b, 16, &r), 0);
	KUNIT_EXPECT_GT(test, r, 0);
	/* equal hashes: by index */
	refs_put_le32(b + 12, 0x80000000);
	KUNIT_EXPECT_EQ(test, refs_wsd_key_cmp(NULL, a, 16, b, 16, &r), 0);
	KUNIT_EXPECT_LT(test, r, 0);
	KUNIT_EXPECT_EQ(test, refs_wsd_key_cmp(NULL, a, 15, b, 16, &r),
			-REFS_EFSCORRUPTED);
}

/* F-WR-044: the index rule and the row */
static void wsd_index(struct kunit *test)
{
	static const u8 sd[24] = { 1, 0, 4, 0x80, 20 };
	u8 key[16], val[64];
	u32 vl;

	KUNIT_EXPECT_EQ(test, refs_wsd_index(0, 0), 1u);
	KUNIT_EXPECT_EQ(test, refs_wsd_index(1, 0), 2u);
	KUNIT_EXPECT_EQ(test, refs_wsd_index(3, 0), 4u);
	KUNIT_EXPECT_EQ(test, refs_wsd_index(3, 2), 2u);
	vl = refs_wsd_row(sd, sizeof(sd), refs_wsd_hash(sd, sizeof(sd)), 1,
			  key, val, sizeof(val));
	KUNIT_EXPECT_EQ(test, vl, 36u);
	KUNIT_EXPECT_EQ(test, refs_le32(key), 36u);
	KUNIT_EXPECT_EQ(test, refs_le32(key + 4), 0u);
	KUNIT_EXPECT_EQ(test, refs_le32(key + 8), 1u);
	KUNIT_EXPECT_EQ(test, refs_le32(key + 12),
			refs_wsd_hash(sd, sizeof(sd)));
	KUNIT_EXPECT_EQ(test, refs_le32(val), refs_le32(key + 12));
	KUNIT_EXPECT_EQ(test, refs_le32(val + 4), 1u);
	KUNIT_EXPECT_EQ(test, refs_le32(val + 8), 36u);
	KUNIT_EXPECT_EQ(test, memcmp(val + 12, sd, sizeof(sd)), 0);
	KUNIT_EXPECT_EQ(test, refs_wsd_row(sd, sizeof(sd), 7, 1, key, val, 35),
			0u);
}

/*
 * F-WR-044's index rule as lab q104c saw it: descriptors sharing one hash
 * with other bytes (one SID word's top bit flipped, the next word moved
 * by 4); the first gets index 1, a collider 2, an exact copy of the first
 * reuses 1, the third collider 3; the rows sort by (hash, index).
 */
static void wsd_collide(struct kunit *test)
{
	static const struct tsid d0 = { 5, 5, { 21, 0x11111111, 0x22222222,
						0x33333333, 1000 } };
	static const struct tace e0[] = { { 0, 0, FA, &d0 } };
	struct tsid d1 = d0, d2 = d0;
	struct tace e1[1] = { e0[0] }, e2[1] = { e0[0] };
	u8 a[256], b[256], c[256], k[3][16], v[3][300];
	u32 al, bl, cl, h, i, rows = 0;
	int r = 0;

	al = sd_put(a, 0x8C04, e0, 1, &BA, &GRP);
	h = refs_wsd_hash(a, al);
	/* the change of the top bit moves the next word by +4 or -4 */
	d1.sub[1] ^= 0x80000000;
	d1.sub[2] += 4;
	e1[0].sid = &d1;
	bl = sd_put(b, 0x8C04, e1, 1, &BA, &GRP);
	if (refs_wsd_hash(b, bl) != h) {
		d1.sub[2] -= 8;
		bl = sd_put(b, 0x8C04, e1, 1, &BA, &GRP);
	}
	KUNIT_ASSERT_EQ(test, refs_wsd_hash(b, bl), h);
	KUNIT_ASSERT_NE(test, memcmp(a, b, al), 0);
	d2.sub[2] ^= 0x80000000;
	d2.sub[3] += 4;
	e2[0].sid = &d2;
	cl = sd_put(c, 0x8C04, e2, 1, &BA, &GRP);
	if (refs_wsd_hash(c, cl) != h) {
		d2.sub[3] -= 8;
		cl = sd_put(c, 0x8C04, e2, 1, &BA, &GRP);
	}
	KUNIT_ASSERT_EQ(test, refs_wsd_hash(c, cl), h);
	/* c1: a new hash */
	KUNIT_EXPECT_EQ(test, refs_wsd_index(rows, 0), 1u);
	refs_wsd_row(a, al, h, refs_wsd_index(rows++, 0), k[0], v[0], 300);
	/* a collider */
	KUNIT_EXPECT_EQ(test, refs_wsd_index(rows, 0), 2u);
	refs_wsd_row(b, bl, h, refs_wsd_index(rows++, 0), k[1], v[1], 300);
	/* an exact copy of c1 reuses index 1 */
	KUNIT_EXPECT_EQ(test, refs_wsd_index(rows, 1), 1u);
	/* the third collider */
	KUNIT_EXPECT_EQ(test, refs_wsd_index(rows, 0), 3u);
	refs_wsd_row(c, cl, h, refs_wsd_index(rows++, 0), k[2], v[2], 300);
	for (i = 1; i < 3; i++) {
		KUNIT_EXPECT_EQ(test, refs_wsd_key_cmp(NULL, k[i - 1], 16, k[i],
						       16, &r), 0);
		KUNIT_EXPECT_LT(test, r, 0);
		KUNIT_EXPECT_EQ(test, refs_le32(v[i] + 4), i + 1);
	}
}

static void wsd_hash(struct kunit *test)
{
	static const u8 sd[12] = { 1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0x80 };

	/* rotate left by 3, add: 1, then 8 + 2, then 80 + 0x80000000 */
	KUNIT_EXPECT_EQ(test, refs_wsd_hash(sd, 4), 1u);
	KUNIT_EXPECT_EQ(test, refs_wsd_hash(sd, 8), 10u);
	KUNIT_EXPECT_EQ(test, refs_wsd_hash(sd, 12), 0x80000050u);
}

/* The descriptors Windows gives new objects on 1.x (F-V1X-046 (b)) */
static void wsd_default_1x(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, refs_wsd_default_1x(REFS_WVER_11, false), 0x63858262u);
	KUNIT_EXPECT_EQ(test, refs_wsd_default_1x(REFS_WVER_11, true), 0xE30E0590u);
	KUNIT_EXPECT_EQ(test, refs_wsd_default_1x(REFS_WVER_12, false), 0xF666B620u);
	KUNIT_EXPECT_EQ(test, refs_wsd_default_1x(REFS_WVER_12, true), 0x75EF3987u);
	KUNIT_EXPECT_EQ(test, refs_wsd_default_1x(1, false), 0u);
	KUNIT_EXPECT_EQ(test, refs_wsd_default_1x(4, true), 0u);
}

static struct kunit_case refs_wsd_test_cases[] = {
	KUNIT_CASE(wsd_inherit),
	KUNIT_CASE(wsd_refuse),
	KUNIT_CASE(wsd_hash),
	KUNIT_CASE(wsd_root),
	KUNIT_CASE(wsd_order),
	KUNIT_CASE(wsd_index),
	KUNIT_CASE(wsd_legacy),
	KUNIT_CASE(wsd_hash37),
	KUNIT_CASE(wsd_collide),
	KUNIT_CASE(wsd_default_1x),
	{}
};

static struct kunit_suite refs_wsd_test_suite = {
	.name = "refs_wsd",
	.test_cases = refs_wsd_test_cases,
};

kunit_test_suite(refs_wsd_test_suite);
