// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wckpt_test.c - KUnit tests of the checkpoint builder (spec 030 T025
 * to T030): the table per version, the clocks and own LCN, the root list,
 * the log position, the payload and the self checksum, on the checkpoints
 * of the builder volumes. The byte compare against checkpoints of Windows
 * images is userspace/tests/refs_wckpt_lab_test.c (T031). Data is invented.
 */
#include <kunit/test.h>

#include "../refs_le.h"
#include "../refs_util.h"
#include "../refs_wckpt.h"
#include "../refs_wver.h"
#include "refs_wfix.h"

#define NLAYOUT	6

struct ck {
	struct wfx *w;
	struct refs_vbr v;
	u8 *base;
	u8 *out;
	struct refs_ckpt *bck;
	struct refs_wckpt_in in;
	struct refs_pageref roots[REFS_CKPT_ROOT_COUNT];
};

/* The builder checkpoints of layout @l: base = the newer, target = the other */
static struct ck *ck_make(struct kunit *test, int l)
{
	struct ck *c = kunit_kzalloc(test, sizeof(*c), GFP_KERNEL);
	u32 cs;

	KUNIT_ASSERT_NOT_NULL(test, c);
	c->w = wfx_make(test, l);
	KUNIT_ASSERT_EQ(test, rb_vbr_of(c->w->img, &c->w->bp, &c->v), 0);
	cs = c->v.cluster_size;
	c->base = c->w->img + RB_CKPT_LCN1 * (u64)cs;
	c->out = kunit_kzalloc(test, cs, GFP_KERNEL);
	c->bck = kunit_kzalloc(test, sizeof(*c->bck), GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, c->out);
	KUNIT_ASSERT_NOT_NULL(test, c->bck);
	KUNIT_ASSERT_EQ(test, refs_ckpt_parse(c->base, &c->v, RB_CKPT_LCN1, c->bck), 0);
	memcpy(c->roots, c->bck->roots, sizeof(c->roots));
	c->in.base = c->base;
	c->in.base_lcn = RB_CKPT_LCN1;
	c->in.slots[0] = RB_CKPT_LCN0;
	c->in.slots[1] = RB_CKPT_LCN1;
	c->in.target_lcn = RB_CKPT_LCN0;
	c->in.clock = RB_CKPT_CLOCK1 + 1;
	c->in.alloc_clock = refs_le64(c->base + REFS_WCKPT_ALLOC_CLOCK_OFF) + 1;
	c->in.roots = c->roots;
	c->in.changed = refs_wckpt_required(c->v.minor);
	return c;
}

/* A root that really differs: new LCNs and a new digest */
static void new_root(struct ck *c, unsigned int idx)
{
	u32 j;

	for (j = 0; j < c->v.clusters_per_page; j++)
		c->roots[idx].lcn[j] += refs_global_roots[idx].real ? 8 : 0x100;
	c->roots[idx].digest ^= 0x5a5a5a5a12345678ULL;
}

static void parse_out(struct kunit *test, struct ck *c, struct refs_ckpt *ck)
{
	KUNIT_ASSERT_EQ(test, refs_ckpt_parse(c->out, &c->v, c->in.target_lcn, ck), 0);
}

/* T025: the table, entry by entry */
static void wckpt_table(struct kunit *test)
{
	static const struct {
		u8 minor;
		u32 ref_size;
		u32 flags;
		u32 self_off;
		u32 payload_off;
		u32 always;
		u32 optional;
	} want[] = {
		/*
		 * 3.1 to 3.3 (spec 046 FR-009, FR-010): 3.4's, flags 0 on 3.1;
		 * root 6 stays out there (spec 055 is built for 3.4 and up)
		 */
		{ 1, 0x68, 0x0, 0xD0, 0x680, 0x1 | 0x2 | 0x4 | 0x20 | 0x80 | 0x100 | 0x1000, 0x10 },
		{ 2, 0x68, 0x2, 0xD0, 0x680, 0x1 | 0x2 | 0x4 | 0x20 | 0x80 | 0x100 | 0x1000, 0x10 },
		{ 3, 0x68, 0x2, 0xD0, 0x680, 0x1 | 0x2 | 0x4 | 0x20 | 0x80 | 0x100 | 0x1000, 0x10 },
		/* root 6 optional: counts of shared clusters (F-WR-046) */
		{ 4, 0x68, 0x2, 0xD0, 0x680, 0x1 | 0x2 | 0x4 | 0x20 | 0x80 | 0x100 | 0x1000,
		  0x10 | 0x40 },
		/* 7, 8, 12 optional on 3.7 and 3.14: data container states */
		{ 7, 0x68, 0x2, 0xD0, 0x680, 0x1 | 0x2 | 0x4 | 0x20,
		  0x10 | 0x40 | 0x80 | 0x100 | 0x1000 },
		/* 10 on 3.14: released compressed clusters (F-WR-083 (1)) */
		{ 14, 0x30, 0x2682, 0xE8, 0x388, 0x1 | 0x2 | 0x4 | 0x20,
		  0x10 | 0x40 | 0x80 | 0x100 | 0x400 | 0x1000 },
	};
	u32 i, r;
	unsigned int minor;

	for (i = 0; i < ARRAY_SIZE(want); i++) {
		const struct refs_wckpt_ver *v = refs_wckpt_ver_get(want[i].minor);

		KUNIT_ASSERT_NOT_NULL(test, v);
		KUNIT_EXPECT_EQ(test, v->minor, want[i].minor);
		KUNIT_EXPECT_EQ(test, v->ref_size, want[i].ref_size);
		KUNIT_EXPECT_EQ(test, v->flags, want[i].flags);
		KUNIT_EXPECT_EQ(test, v->self_off, want[i].self_off);
		/* payload = self offset + 14 x reference size (F-CKPT-052) */
		KUNIT_EXPECT_EQ(test, v->payload_off, want[i].payload_off);
		KUNIT_EXPECT_EQ(test, v->payload_off, v->self_off + 14 * v->ref_size);
		KUNIT_EXPECT_EQ(test, v->always, want[i].always);
		KUNIT_EXPECT_EQ(test, v->optional, want[i].optional);
		KUNIT_EXPECT_EQ(test, refs_wckpt_required(want[i].minor), want[i].always);
		/* the size agrees with the checksum policy (F-CSUM-008) */
		KUNIT_EXPECT_EQ(test, (int)v->ref_size,
				refs_wr_ckpt_ref_size(want[i].minor, 8));
		for (r = 0; r < REFS_CKPT_ROOT_COUNT; r++)
			KUNIT_EXPECT_EQ(test, refs_wckpt_root_allowed(want[i].minor, r),
					!!((want[i].always | want[i].optional) & (1U << r)));
		/* roots 3, 9, 11 never change (F-WR-022), 10 below 3.14 */
		for (r = 3; r < 12; r++)
			if (r == 3 || r == 9 || r == 11 ||
			    (r == 10 && want[i].minor != 14))
				KUNIT_EXPECT_FALSE(test,
						   refs_wckpt_root_allowed(want[i].minor, r));
	}
	for (minor = 0; minor < 20; minor++)
		if (minor > 4 && minor != 7 && minor != 14) {
			KUNIT_EXPECT_NULL(test, refs_wckpt_ver_get(minor));
			KUNIT_EXPECT_FALSE(test, refs_wckpt_root_allowed(minor, 0));
			KUNIT_EXPECT_EQ(test, refs_wckpt_required(minor), 0);
		}
	KUNIT_EXPECT_FALSE(test, refs_wckpt_root_allowed(14, 13));
}

/*
 * Spec 057 T001: 1.1 and 1.2 get a row of their own or none, never the one
 * of 3.1 or 3.2, whose minor versions they have
 */
static void wckpt_v1x(struct kunit *test)
{
	struct refs_vbr v = { .major = 1, .v1x = true };

	for (v.minor = 1; v.minor <= 2; v.minor++) {
		u8 key = refs_wver_key(&v);
		const struct refs_wckpt_ver *ver = refs_wckpt_ver_get(key);

		KUNIT_ASSERT_NOT_NULL(test, ver);
		KUNIT_EXPECT_EQ(test, ver->minor, key);
		KUNIT_EXPECT_EQ(test, ver->ref_size, REFS_V1X_REF_SIZE);
		KUNIT_EXPECT_EQ(test, refs_wckpt_required(key), 0);
		/* one object table: no pair to change with it */
		KUNIT_EXPECT_EQ(test, refs_wckpt_check_changed(key, 1, 0), 0);
		KUNIT_EXPECT_EQ(test, refs_wckpt_check_changed(key, 1U << 4, 0),
				-EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wr_ckpt_ref_size(key, 8), -EOPNOTSUPP);
	}
}

/* T026: clocks, own LCN, the slots */
static void wckpt_clocks(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct ck *c = ck_make(test, l);
		struct refs_ckpt *ck = kunit_kzalloc(test, sizeof(*ck), GFP_KERNEL);
		u32 cs = c->v.cluster_size;
		u8 *keep = kunit_kzalloc(test, cs, GFP_KERNEL);

		KUNIT_ASSERT_NOT_NULL(test, ck);
		KUNIT_ASSERT_NOT_NULL(test, keep);
		memcpy(keep, c->base, cs);
		KUNIT_ASSERT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		parse_out(test, c, ck);
		/* the higher clock plus 1, in both places (F-WR-022, F-CKPT-003) */
		KUNIT_EXPECT_EQ(test, ck->clock, c->bck->clock + 1);
		KUNIT_EXPECT_EQ(test, refs_le64(c->out + REFS_HDR_CLOCK_OFF), ck->clock);
		/* the allocator clock moved with it */
		KUNIT_EXPECT_EQ(test, refs_le64(c->out + REFS_WCKPT_ALLOC_CLOCK_OFF),
				refs_le64(c->base + REFS_WCKPT_ALLOC_CLOCK_OFF) + 1);
		/* its own LCN, in the header and in the self reference */
		KUNIT_EXPECT_EQ(test, ck->lcn, RB_CKPT_LCN0);
		KUNIT_EXPECT_EQ(test, refs_le64(c->out + REFS_HDR_SELF_LCN_OFF),
				RB_CKPT_LCN0);
		/* the flags and the version are as found */
		KUNIT_EXPECT_EQ(test, ck->flags, c->bck->flags);
		KUNIT_EXPECT_EQ(test, ck->minor, c->bck->minor);
		KUNIT_EXPECT_EQ(test, ck->log_lsn, c->bck->log_lsn);
		/* the base is not touched */
		KUNIT_EXPECT_MEMEQ(test, keep, c->base, cs);

		/* the target must be the other slot of the superblock */
		c->in.target_lcn = RB_CKPT_LCN1;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		c->in.target_lcn = 0x1E;		/* the superblock */
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		c->in.target_lcn = 0;			/* the VBR */
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		c->in.target_lcn = RB_CKPT_LCN0;
		/* a clock that does not rise, an allocator clock that falls */
		c->in.clock = RB_CKPT_CLOCK1;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		c->in.clock = RB_CKPT_CLOCK1 + 1;
		c->in.alloc_clock--;
		c->in.alloc_clock--;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		c->in.alloc_clock += 2;
		/* a clock that jumps (a clean dismount can, F-WR-022) is fine */
		c->in.clock = RB_CKPT_CLOCK1 + 5;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		/* a base that does not parse */
		c->w->img[RB_CKPT_LCN1 * (u64)cs + 0x30] ^= 1;
		KUNIT_EXPECT_NE(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		wfx_free(c->w);
	}
}

/* T027: the root list */
static void wckpt_roots(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct ck *c = ck_make(test, l);
		struct refs_ckpt *ck = kunit_kzalloc(test, sizeof(*ck), GFP_KERNEL);
		u32 need = refs_wckpt_required(c->v.minor), i;
		struct refs_pageref bad;

		KUNIT_ASSERT_NOT_NULL(test, ck);
		for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++)
			if (need & (1U << i))
				new_root(c, i);
		KUNIT_ASSERT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		parse_out(test, c, ck);
		KUNIT_EXPECT_EQ(test, ck->ref_size, c->v.minor >= 14 ? 0x30 : 0x68);
		for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
			const struct refs_pageref *want = (need & (1U << i)) ?
							  &c->roots[i] : &c->bck->roots[i];

			/* changed roots replaced, the others copied as they are */
			KUNIT_EXPECT_EQ(test, ck->roots[i].lcn[0], want->lcn[0]);
			KUNIT_EXPECT_EQ(test, ck->roots[i].digest, want->digest);
			KUNIT_EXPECT_EQ(test, ck->roots[i].csum_type, REFS_CSUM_CRC64);
		}
		/* the bytes of the unchanged references too, padding included */
		{
			u32 arr = (ck->flags & REFS_CKPT_FLAG_INDIRECT) ?
				  refs_le32(c->out + REFS_CKPT_ROOT_LIST_OFF) :
				  REFS_CKPT_ROOT_LIST_OFF;

			for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
				u32 off = refs_le32(c->out + arr + 4 * i);

				if (!(need & (1U << i)))
					KUNIT_EXPECT_MEMEQ(test, c->out + off,
							   c->base + off, ck->ref_size);
			}
		}

		/* every root outside the table of F-WR-022 is refused */
		for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
			if (refs_wckpt_root_allowed(c->v.minor, i))
				continue;
			c->in.changed = need | (1U << i);
			KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out),
					-EINVAL);
		}
		c->in.changed = need | ~REFS_WCKPT_ROOTS_ALL;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);

		/* a required root that was not set is refused, each one */
		for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
			if (!(need & (1U << i)))
				continue;
			c->in.changed = need & ~(1U << i);
			KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out),
					-EINVAL);
			/* unless the caller says it is a byte compare */
			c->in.flags = REFS_WCKPT_F_NO_REQUIRED;
			KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out),
					i == 0 || i == 5 || i == 7 || i == 8 ? -EINVAL : 0);
			c->in.flags = 0;
		}
		/* root 4 (a directory was made) may change, with the required ones */
		c->in.changed = need | (1U << 4);
		new_root(c, 4);
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		/* a bad reference: CRC-32C, a missing or an extra cluster */
		c->in.changed = need;
		bad = c->roots[0];
		bad.csum_type = REFS_CSUM_CRC32C;
		bad.digest_len = 4;
		c->roots[0] = bad;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		c->roots[0] = c->bck->roots[0];
		c->roots[0].lcn[0] = 0;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		c->roots[0] = c->bck->roots[0];
		c->roots[0].lcn[3] = 5;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out),
				c->v.clusters_per_page == 1 ? -EINVAL : 0);
		c->roots[0] = c->bck->roots[0];
		/* no roots at all, and a list that is missing */
		c->in.changed = 0;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		c->in.changed = need;
		c->in.roots = NULL;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		wfx_free(c->w);
	}
}

/* T028: the log position is kept; positions outside F-WR-003 are refused */
static void wckpt_log(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct ck *c = ck_make(test, l);
		struct refs_ckpt *ck = kunit_kzalloc(test, sizeof(*ck), GFP_KERNEL);
		u32 cs = c->v.cluster_size;
		u64 floor;

		KUNIT_ASSERT_NOT_NULL(test, ck);
		/* kept: the same value in the new checkpoint, with and without the control LSN */
		KUNIT_ASSERT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		KUNIT_EXPECT_EQ(test, refs_le64(c->out + REFS_CKPT_LOG_LSN_OFF),
				WFX_LOG_POS);
		/* unchanged (one past the newest entry) and up to 0x100 past it */
		for (floor = WFX_LOG_POS - REFS_WCKPT_LOG_SLACK; floor <= WFX_LOG_POS;
		     floor += REFS_WCKPT_LOG_SLACK / 2) {
			c->in.log_floor = floor;
			KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		}
		/* the newest entry's own LSN is below the control LSN: refused */
		c->in.log_floor = WFX_LOG_POS + 1;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		/* further than 0x100 past: refused */
		c->in.log_floor = WFX_LOG_POS - REFS_WCKPT_LOG_SLACK - 1;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		c->in.log_floor = 0;
		/* 0 is refused (F-WR-003) */
		rb_put64(c->base + REFS_CKPT_LOG_LSN_OFF, 0);
		rb_ckpt_fix_csum(c->base, cs);
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wckpt_log_ok(0, 0), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wckpt_log_ok(1, 0), 0);
		KUNIT_EXPECT_EQ(test, refs_wckpt_log_ok(0x1100, 0x1000), 0);
		KUNIT_EXPECT_EQ(test, refs_wckpt_log_ok(0x1101, 0x1000), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wckpt_log_ok(0xFFF, 0x1000), -EINVAL);
		wfx_free(c->w);
	}
}

/*
 * spec 041 T014: the discard checkpoint of a replay goes into the base's
 * own slot with the base's allocator clock and a log position above the
 * base's (F-WR-062 step 4)
 */
static void wckpt_replay(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct ck *c = ck_make(test, l);
		struct refs_ckpt *ck = kunit_kzalloc(test, sizeof(*ck), GFP_KERNEL);
		u64 aclock = refs_le64(c->base + REFS_WCKPT_ALLOC_CLOCK_OFF);

		KUNIT_ASSERT_NOT_NULL(test, ck);
		c->in.flags = REFS_WCKPT_F_REPLAY | REFS_WCKPT_F_NO_REQUIRED;
		c->in.changed = 0;
		c->in.target_lcn = RB_CKPT_LCN1;
		c->in.alloc_clock = aclock;
		c->in.log_pos = WFX_LOG_POS + (1ULL << 32);
		KUNIT_ASSERT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		parse_out(test, c, ck);
		KUNIT_EXPECT_EQ(test, ck->clock, RB_CKPT_CLOCK1 + 1);
		KUNIT_EXPECT_EQ(test, ck->log_lsn, WFX_LOG_POS + (1ULL << 32));
		KUNIT_EXPECT_EQ(test, refs_le64(c->out + REFS_WCKPT_ALLOC_CLOCK_OFF),
				aclock);
		KUNIT_EXPECT_EQ(test, refs_le64(c->out + REFS_HDR_SELF_LCN_OFF),
				(u64)RB_CKPT_LCN1);
		/* the allocator clock moved: refused */
		c->in.alloc_clock = aclock + 1;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		c->in.alloc_clock = aclock;
		/* a position not above the base's, or none: refused */
		c->in.log_pos = WFX_LOG_POS;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		c->in.log_pos = 0;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		c->in.log_pos = WFX_LOG_POS + 1;
		/* the other slot with the replay flag, the own one without */
		c->in.target_lcn = RB_CKPT_LCN0;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		c->in.target_lcn = RB_CKPT_LCN1;
		c->in.flags = REFS_WCKPT_F_NO_REQUIRED;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), -EINVAL);
		/* without the flag a log position above the base's is kept */
		c->in.target_lcn = RB_CKPT_LCN0;
		c->in.alloc_clock = aclock + 1;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		KUNIT_EXPECT_EQ(test, refs_le64(c->out + REFS_CKPT_LOG_LSN_OFF),
				WFX_LOG_POS + 1);
		wfx_free(c->w);
	}
}

/* T029: the payload */
static void wckpt_payload(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct ck *c = ck_make(test, l);
		struct refs_ckpt *ck = kunit_kzalloc(test, sizeof(*ck), GFP_KERNEL);
		const struct refs_wckpt_ver *ver = refs_wckpt_ver_get(c->v.minor);
		u32 cs = c->v.cluster_size, pl, i;
		u8 *zero = kunit_kzalloc(test, 0x70, GFP_KERNEL);

		KUNIT_ASSERT_NOT_NULL(test, ck);
		KUNIT_ASSERT_NOT_NULL(test, zero);
		/* as found: offset, length and bytes of the base */
		pl = refs_le32(c->base + REFS_CKPT_PAYLOAD_OFF);
		c->in.payload = REFS_WCKPT_PL_KEEP;
		KUNIT_ASSERT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		parse_out(test, c, ck);
		KUNIT_EXPECT_FALSE(test, ck->unclean);
		KUNIT_EXPECT_EQ(test, ck->pl_off, pl);
		KUNIT_EXPECT_EQ(test, ck->pl_len, 0x20);

		/* no payload: offset and length both 0, the old bytes gone (F-WR-006) */
		for (i = 0; i < 0x20; i++)
			c->base[pl + i] = 0x11 + i;
		rb_ckpt_fix_csum(c->base, cs);
		c->in.payload = REFS_WCKPT_PL_NONE;
		KUNIT_ASSERT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		parse_out(test, c, ck);
		KUNIT_EXPECT_TRUE(test, ck->unclean);
		KUNIT_EXPECT_EQ(test, refs_le32(c->out + REFS_CKPT_PAYLOAD_OFF), 0);
		KUNIT_EXPECT_EQ(test, refs_le32(c->out + REFS_CKPT_PAYLOAD_LEN), 0);
		KUNIT_EXPECT_MEMEQ(test, c->out + pl, zero, 0x20);

		/* the clean payload of a new volume (F-WR-010, F-CKPT-052) */
		c->in.payload = REFS_WCKPT_PL_CLEAN;
		KUNIT_ASSERT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		parse_out(test, c, ck);
		KUNIT_EXPECT_FALSE(test, ck->unclean);
		KUNIT_EXPECT_EQ(test, ck->pl_off, ver->payload_off);
		KUNIT_EXPECT_EQ(test, ck->pl_len, 0x20);
		KUNIT_EXPECT_MEMEQ(test, c->out + ver->payload_off, zero, 0x20);
		KUNIT_EXPECT_TRUE(test, ck->have_usn);
		for (i = 0; i < 4; i++)
			KUNIT_EXPECT_EQ(test, ck->usn[i], 0);
		if (ck->flags & REFS_WCKPT_FLAG_EXTRA) {
			/* the extra area behind it: first byte 0x48, the rest zero */
			KUNIT_EXPECT_EQ(test, refs_le32(c->out + REFS_WCKPT_EXTRA_OFF_OFF),
					ver->payload_off + 0x20);
			KUNIT_EXPECT_EQ(test, refs_le32(c->out + REFS_WCKPT_EXTRA_LEN_OFF),
					0x48);
			KUNIT_EXPECT_EQ(test, c->out[ver->payload_off + 0x20], 0x48);
			KUNIT_EXPECT_MEMEQ(test, c->out + ver->payload_off + 0x21, zero, 0x47);
		}
		/* the builder's own clean checkpoint (its other slot) has these bytes */
		KUNIT_EXPECT_MEMEQ(test, c->out + ver->payload_off,
				   c->w->img + RB_CKPT_LCN0 * (u64)cs + ver->payload_off,
				   0x20);
		if (ck->flags & REFS_WCKPT_FLAG_EXTRA)
			KUNIT_EXPECT_MEMEQ(test, c->out + ver->payload_off + 0x20,
					   c->w->img + RB_CKPT_LCN0 * (u64)cs +
					   ver->payload_off + 0x20, 0x48);

		/* the USN values of the journal, in their order (F-USN-005) */
		{
			static const u64 usn[REFS_WCKPT_USN_COUNT] = {
				0x1015000, 0x3014940, 0x2000000, 0x2000000
			};
			u32 saved = c->in.changed;

			c->in.usn = usn;
			KUNIT_ASSERT_EQ(test, refs_wckpt_build(&c->v, &c->in,
							       c->out), 0);
			parse_out(test, c, ck);
			for (i = 0; i < 4; i++) {
				KUNIT_EXPECT_EQ(test, ck->usn[i], usn[i]);
				KUNIT_EXPECT_EQ(test, refs_le64(c->out +
						ver->payload_off + 8 * i), usn[i]);
			}
			/* a dismount checkpoint: no root change (F-WR-010) */
			c->in.flags = REFS_WCKPT_F_DISMOUNT;
			KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in,
							       c->out), -EINVAL);
			c->in.changed = 0;
			KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in,
							       c->out), 0);
			parse_out(test, c, ck);
			KUNIT_EXPECT_FALSE(test, ck->unclean);
			KUNIT_EXPECT_EQ(test, ck->usn[1], usn[1]);
			/* ... and only with the clean payload */
			c->in.payload = REFS_WCKPT_PL_NONE;
			KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in,
							       c->out), -EINVAL);
			c->in.payload = REFS_WCKPT_PL_KEEP;
			KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in,
							       c->out), -EINVAL);
			/* without the flag no change is still refused */
			c->in.payload = REFS_WCKPT_PL_CLEAN;
			c->in.flags = 0;
			KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in,
							       c->out), -EINVAL);
			c->in.changed = saved;
			c->in.usn = NULL;
		}
		wfx_free(c->w);
	}
}

/* T030: the self checksum is the last change and the superblocks stay out of reach */
static void wckpt_self_csum(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct ck *c = ck_make(test, l);
		u32 cs = c->v.cluster_size;
		u8 *copy = kunit_kzalloc(test, cs, GFP_KERNEL);
		u32 ref_off, ref_size;
		struct refs_pageref self;
		u32 i;

		KUNIT_ASSERT_NOT_NULL(test, copy);
		for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++)
			if (refs_wckpt_required(c->v.minor) & (1U << i))
				new_root(c, i);
		c->in.payload = REFS_WCKPT_PL_NONE;
		KUNIT_ASSERT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		ref_off = refs_le32(c->out + REFS_CKPT_SELF_REF_OFF);
		ref_size = refs_le32(c->out + REFS_CKPT_REF_SIZE_OFF);
		KUNIT_ASSERT_EQ(test, refs_pageref_parse(c->out + ref_off, cs - ref_off,
							 ref_size, 1, &self), 0);
		/* CRC-32C at 4 KiB, CRC-64 at 64 KiB, and it verifies (F-CSUM-011, F-CSUM-013) */
		KUNIT_EXPECT_EQ(test, self.csum_type,
				cs == 4096 ? REFS_CSUM_CRC32C : REFS_CSUM_CRC64);
		KUNIT_EXPECT_EQ(test, self.lcn[0], RB_CKPT_LCN0);
		KUNIT_EXPECT_EQ(test, refs_self_csum_verify(c->out, cs, ref_off,
							    ref_size, &self), 0);
		/* any byte flipped afterwards is caught */
		memcpy(copy, c->out, cs);
		copy[0x200] ^= 1;
		KUNIT_EXPECT_NE(test, refs_self_csum_verify(copy, cs, ref_off,
							    ref_size, &self), 0);
		wfx_free(c->w);
	}
}

/*
 * A4: a base whose references overlap is refused before anything is edited
 * (a root written into a shared slot would overwrite another field)
 */
static void wckpt_layout(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct ck *c = ck_make(test, l);
		u32 cs = c->v.cluster_size, arr, ref_off, ref_size;
		u8 *bad = kunit_kzalloc(test, cs, GFP_KERNEL);
		int type = refs_wr_self_csum_type(cs);

		KUNIT_ASSERT_NOT_NULL(test, bad);
		KUNIT_ASSERT_TRUE(test, type >= 0);
		/* the builder volumes pass */
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		ref_off = refs_le32(c->base + REFS_CKPT_SELF_REF_OFF);
		ref_size = refs_le32(c->base + REFS_CKPT_REF_SIZE_OFF);
		arr = (c->bck->flags & REFS_CKPT_FLAG_INDIRECT) ?
		      refs_le32(c->base + REFS_CKPT_ROOT_LIST_OFF) :
		      REFS_CKPT_ROOT_LIST_OFF;
		/* root 1 shares root 0's slot */
		memcpy(bad, c->base, cs);
		refs_put_le32(bad + arr + 4, refs_le32(bad + arr));
		KUNIT_ASSERT_EQ(test, refs_self_csum_seal(bad, cs, ref_off, ref_size,
							  RB_CKPT_LCN1, (u8)type), 0);
		c->in.base = bad;
		KUNIT_EXPECT_EQ(test, refs_ckpt_parse(bad, &c->v, RB_CKPT_LCN1,
						      c->bck), 0);
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out),
				-EINVAL);
		/* root 2's slot on the self reference: the reader refuses it */
		memcpy(bad, c->base, cs);
		refs_put_le32(bad + arr + 8, ref_off);
		KUNIT_ASSERT_EQ(test, refs_self_csum_seal(bad, cs, ref_off, ref_size,
							  RB_CKPT_LCN1, (u8)type), 0);
		KUNIT_EXPECT_NE(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		wfx_free(c->w);
	}
}

/* A8: a new volume's checkpoint takes the version's flags and nothing else */
static void wckpt_format_flags(struct kunit *test)
{
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct ck *c = ck_make(test, l);
		const struct refs_wckpt_ver *ver = refs_wckpt_ver_get(c->v.minor);
		struct refs_wckpt_fmt in = {};
		int ret;

		KUNIT_ASSERT_NOT_NULL(test, ver);
		in.lcn = RB_CKPT_LCN0;
		in.clock = 2;
		in.alloc_clock = 1;
		in.log_lsn = c->bck->log_lsn ? c->bck->log_lsn : 0x20;
		in.volsig = refs_le32(c->base + REFS_HDR_VOLSIG_OFF);
		in.fmt_major = 1;
		in.fmt_minor = 1;
		in.roots = c->roots;
		in.flags = ver->flags;
		ret = refs_wckpt_format(&c->v, &in, c->out);
		KUNIT_EXPECT_EQ(test, ret, 0);
		if (ret) {
			wfx_free(c->w);
			continue;
		}
		in.flags = ver->flags | REFS_WCKPT_FLAG_DEV_DRIVE;
		KUNIT_EXPECT_EQ(test, refs_wckpt_format(&c->v, &in, c->out),
				c->v.minor == 14 ? 0 : -EOPNOTSUPP);
		in.flags = ver->flags | 0x1;
		KUNIT_EXPECT_EQ(test, refs_wckpt_format(&c->v, &in, c->out),
				-EOPNOTSUPP);
		in.flags = ver->flags & ~REFS_CKPT_FLAG_INDIRECT;
		KUNIT_EXPECT_EQ(test, refs_wckpt_format(&c->v, &in, c->out),
				in.flags == ver->flags ? 0 : -EOPNOTSUPP);
		wfx_free(c->w);
	}
}

/*
 * The builder's 3.14 base in Windows 11's layout (F-CKPT-052 "Windows 11's
 * layout", F-CKPT-006, F-CKPT-016, F-CKPT-017): root offset array at +0xA8
 * (0x38 bytes), self reference at 0xE0, the roots from 0x110 in steps of
 * the reference size, the clean payload at 0x380. @flags 0x2682 (a Server
 * 2025 volume): +0xA4 = 0x3A8 with the byte 0x48 there; 0x602 (Windows
 * 11's own upgrade): no extra area, +0xA4 = 0x2E8. @junk fills the 8
 * bytes after the payload and the extra area after its first byte with
 * bytes Windows 11 never leaves there.
 */
#define W11_A4_602	0x2E8

static void w11_base(struct kunit *test, struct ck *c, u8 *b, u32 flags,
		     bool junk)
{
	u32 cs = c->v.cluster_size, rs = c->bck->ref_size;
	u32 arr = refs_le32(c->base + 0x94), self, i;

	memset(b, 0, cs);
	memcpy(b, c->base, 0x94);
	refs_put_le32(b + REFS_CKPT_FLAGS_OFF, flags);
	refs_put_le32(b + 0x94, REFS_WCKPT_W11_ARR);
	refs_put_le32(b + 0x98, REFS_WCKPT_W11_ARR_LEN);
	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		u32 from = refs_le32(c->base + arr + 4 * i);

		refs_put_le32(b + REFS_WCKPT_W11_ARR + 4 * i,
			      REFS_WCKPT_W11_ROOT0 + i * rs);
		memcpy(b + REFS_WCKPT_W11_ROOT0 + i * rs, c->base + from, rs);
	}
	self = refs_le32(c->base + REFS_CKPT_SELF_REF_OFF);
	memcpy(b + REFS_WCKPT_W11_SELF, c->base + self, rs);
	refs_put_le32(b + REFS_CKPT_SELF_REF_OFF, REFS_WCKPT_W11_SELF);
	refs_put_le32(b + REFS_CKPT_PAYLOAD_OFF, REFS_WCKPT_W11_PAYLOAD);
	refs_put_le32(b + REFS_CKPT_PAYLOAD_LEN, REFS_WCKPT_PAYLOAD_LEN);
	if (flags & REFS_WCKPT_FLAG_EXTRA) {
		refs_put_le32(b + REFS_WCKPT_EXTRA_OFF_OFF, REFS_WCKPT_W11_EXTRA);
		b[REFS_WCKPT_W11_EXTRA] = REFS_WCKPT_EXTRA_LEN;
		if (junk) {
			memset(b + REFS_WCKPT_W11_PAYLOAD + REFS_WCKPT_PAYLOAD_LEN,
			       0xA5, REFS_WCKPT_W11_EXTRA - REFS_WCKPT_W11_PAYLOAD -
			       REFS_WCKPT_PAYLOAD_LEN);
			memset(b + REFS_WCKPT_W11_EXTRA + 1, 0x5A,
			       REFS_WCKPT_EXTRA_LEN - 1);
		}
	} else {
		refs_put_le32(b + REFS_WCKPT_EXTRA_OFF_OFF, W11_A4_602);
	}
	KUNIT_ASSERT_EQ(test, refs_self_csum_seal(b, cs, REFS_WCKPT_W11_SELF, rs,
						  RB_CKPT_LCN1,
						  (u8)refs_wr_self_csum_type(cs)), 0);
}

/* @b with the clocks of @clock and @alloc and sealed for @lcn */
static void w11_expect(struct kunit *test, struct ck *c, u8 *exp, const u8 *b,
		       u64 clock, u64 alloc, u64 lcn)
{
	u32 cs = c->v.cluster_size;

	memcpy(exp, b, cs);
	refs_put_le64(exp + REFS_HDR_CLOCK_OFF, clock);
	refs_put_le64(exp + REFS_CKPT_CLOCK_OFF, clock);
	refs_put_le64(exp + REFS_WCKPT_ALLOC_CLOCK_OFF, alloc);
	refs_put_le64(exp + REFS_HDR_SELF_LCN_OFF, lcn);
	KUNIT_ASSERT_EQ(test, refs_self_csum_seal(exp, cs, REFS_WCKPT_W11_SELF,
						  c->bck->ref_size, lcn,
						  (u8)refs_wr_self_csum_type(cs)), 0);
}

/*
 * Q-119 (b), owner decision 2026-12-14: a commit and the clean dismount
 * keep Windows 11's layout (F-CKPT-052, F-WR-125 "Q-119 (b)"), byte for
 * byte as Windows 11 writes it, with flags 0x2682 and 0x602; a layout the
 * facts do not describe gets no clean payload; the version's own layout
 * is built as before
 */
static void wckpt_w11_layout(struct kunit *test)
{
	static const u32 fl[] = { 0x2682, 0x602 };
	unsigned int f;
	int l;

	for (l = 0; l < NLAYOUT; l++) {
		struct ck *c = ck_make(test, l);
		u32 cs = c->v.cluster_size;
		u8 *b = kunit_kzalloc(test, cs, GFP_KERNEL);
		u8 *bj = kunit_kzalloc(test, cs, GFP_KERNEL);
		u8 *mid = kunit_kzalloc(test, cs, GFP_KERNEL);
		u8 *exp = kunit_kzalloc(test, cs, GFP_KERNEL);
		struct refs_ckpt *ck = kunit_kzalloc(test, sizeof(*ck), GFP_KERNEL);
		u32 rs = c->bck->ref_size;
		u64 alloc;

		KUNIT_ASSERT_NOT_NULL(test, b);
		KUNIT_ASSERT_NOT_NULL(test, bj);
		KUNIT_ASSERT_NOT_NULL(test, mid);
		KUNIT_ASSERT_NOT_NULL(test, exp);
		KUNIT_ASSERT_NOT_NULL(test, ck);
		if (c->v.minor != 14) {
			wfx_free(c->w);
			continue;
		}
		/* the version's own layout is not Windows 11's */
		KUNIT_EXPECT_FALSE(test, refs_wckpt_w11_layout(c->base, cs));
		for (f = 0; f < ARRAY_SIZE(fl); f++) {
			bool x = fl[f] & REFS_WCKPT_FLAG_EXTRA;

			w11_base(test, c, b, fl[f], false);
			w11_base(test, c, bj, fl[f], true);
			KUNIT_EXPECT_TRUE(test, refs_wckpt_w11_layout(b, cs));
			KUNIT_EXPECT_TRUE(test, refs_wckpt_w11_layout(bj, cs));
			KUNIT_ASSERT_EQ(test, refs_ckpt_parse(bj, &c->v, RB_CKPT_LCN1,
							      ck), 0);
			/* a commit: no payload, the rest of the layout as found */
			c->in.base = bj;
			c->in.base_lcn = RB_CKPT_LCN1;
			c->in.target_lcn = RB_CKPT_LCN0;
			c->in.clock = RB_CKPT_CLOCK1 + 1;
			c->in.flags = 0;
			c->in.payload = REFS_WCKPT_PL_NONE;
			c->in.changed = refs_wckpt_required(c->v.minor);
			KUNIT_ASSERT_EQ(test, refs_wckpt_build(&c->v, &c->in, mid), 0);
			KUNIT_EXPECT_EQ(test, refs_le32(mid + REFS_CKPT_SELF_REF_OFF),
					REFS_WCKPT_W11_SELF);
			KUNIT_EXPECT_EQ(test, refs_le32(mid + REFS_CKPT_PAYLOAD_OFF), 0);
			KUNIT_EXPECT_EQ(test, refs_le32(mid + REFS_CKPT_PAYLOAD_LEN), 0);
			KUNIT_EXPECT_EQ(test, refs_le32(mid + REFS_WCKPT_EXTRA_OFF_OFF),
					x ? REFS_WCKPT_W11_EXTRA : W11_A4_602);
			KUNIT_EXPECT_EQ(test, refs_le32(mid + REFS_WCKPT_EXTRA_LEN_OFF),
					REFS_WCKPT_W11_ROOT0);
			KUNIT_EXPECT_MEMEQ(test, mid + REFS_WCKPT_W11_ROOT0,
					   bj + REFS_WCKPT_W11_ROOT0,
					   REFS_CKPT_ROOT_COUNT * rs);
			KUNIT_EXPECT_MEMEQ(test, mid + REFS_WCKPT_W11_PAYLOAD +
					   REFS_WCKPT_PAYLOAD_LEN,
					   bj + REFS_WCKPT_W11_PAYLOAD +
					   REFS_WCKPT_PAYLOAD_LEN,
					   REFS_WCKPT_W11_END - REFS_WCKPT_W11_PAYLOAD -
					   REFS_WCKPT_PAYLOAD_LEN);
			KUNIT_EXPECT_TRUE(test, refs_wckpt_w11_layout(mid, cs));
			KUNIT_ASSERT_EQ(test, refs_ckpt_parse(mid, &c->v, RB_CKPT_LCN0,
							      ck), 0);
			KUNIT_EXPECT_TRUE(test, ck->unclean);

			/* the clean dismount: Windows 11's checkpoint, every byte */
			alloc = c->in.alloc_clock;
			c->in.base = mid;
			c->in.base_lcn = RB_CKPT_LCN0;
			c->in.target_lcn = RB_CKPT_LCN1;
			c->in.clock = RB_CKPT_CLOCK1 + 2;
			c->in.flags = REFS_WCKPT_F_DISMOUNT;
			c->in.payload = REFS_WCKPT_PL_CLEAN;
			c->in.changed = 0;
			KUNIT_ASSERT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out),
					0);
			parse_out(test, c, ck);
			KUNIT_EXPECT_FALSE(test, ck->unclean);
			KUNIT_EXPECT_EQ(test, ck->pl_off, REFS_WCKPT_W11_PAYLOAD);
			w11_expect(test, c, exp, b, RB_CKPT_CLOCK1 + 2, alloc,
				   RB_CKPT_LCN1);
			KUNIT_EXPECT_MEMEQ(test, c->out, exp, cs);

			/* a clean payload straight on the clean base: the same */
			c->in.base = bj;
			c->in.base_lcn = RB_CKPT_LCN1;
			c->in.target_lcn = RB_CKPT_LCN0;
			c->in.clock = RB_CKPT_CLOCK1 + 1;
			KUNIT_ASSERT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out),
					0);
			w11_expect(test, c, exp, b, RB_CKPT_CLOCK1 + 1, alloc,
				   RB_CKPT_LCN0);
			KUNIT_EXPECT_MEMEQ(test, c->out, exp, cs);
		}

		/* variants the facts do not describe: no clean payload */
		w11_base(test, c, b, 0x2682, false);
		refs_put_le32(b + REFS_WCKPT_EXTRA_OFF_OFF, REFS_WCKPT_W11_EXTRA + 8);
		KUNIT_EXPECT_FALSE(test, refs_wckpt_w11_layout(b, cs));
		KUNIT_ASSERT_EQ(test, refs_self_csum_seal(b, cs, REFS_WCKPT_W11_SELF,
							  rs, RB_CKPT_LCN1,
							  (u8)refs_wr_self_csum_type(cs)), 0);
		c->in.base = b;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out),
				-EINVAL);
		w11_base(test, c, b, 0x2682, false);
		refs_put_le32(b + REFS_WCKPT_W11_ARR + 4, REFS_WCKPT_W11_ROOT0 +
			      13 * rs);
		memcpy(b + REFS_WCKPT_W11_ROOT0 + 13 * rs,
		       b + REFS_WCKPT_W11_ROOT0 + rs, rs);
		KUNIT_EXPECT_FALSE(test, refs_wckpt_w11_layout(b, cs));
		/* the whole layout must be at hand */
		w11_base(test, c, b, 0x2682, false);
		KUNIT_EXPECT_TRUE(test, refs_wckpt_w11_layout(b, REFS_WCKPT_W11_END));
		KUNIT_EXPECT_FALSE(test, refs_wckpt_w11_layout(b,
							       REFS_WCKPT_W11_END - 1));

		/* the version's own layout: the dismount pair as before */
		c->in.base = c->base;
		KUNIT_EXPECT_EQ(test, refs_wckpt_build(&c->v, &c->in, c->out), 0);
		parse_out(test, c, ck);
		KUNIT_EXPECT_EQ(test, ck->pl_off, c->bck->pl_off);
		wfx_free(c->w);
	}
}

static struct kunit_case refs_wckpt_test_cases[] = {
	KUNIT_CASE(wckpt_table),
	KUNIT_CASE(wckpt_v1x),
	KUNIT_CASE(wckpt_clocks),
	KUNIT_CASE(wckpt_roots),
	KUNIT_CASE(wckpt_log),
	KUNIT_CASE(wckpt_replay),
	KUNIT_CASE(wckpt_payload),
	KUNIT_CASE(wckpt_self_csum),
	KUNIT_CASE(wckpt_format_flags),
	KUNIT_CASE(wckpt_layout),
	KUNIT_CASE(wckpt_w11_layout),
	{}
};

static struct kunit_suite refs_wckpt_test_suite = {
	.name = "refs_wckpt",
	.test_cases = refs_wckpt_test_cases,
};

kunit_test_suite(refs_wckpt_test_suite);
