// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_w1x_own_test.c - KUnit tests of the clusters a ReFS 1.x table owns
 * (spec 057 T114; F-V1X-051): the two templates of the facts, every damage
 * of a second index root refused, and random takes and frees of several
 * tables, of file data and of allocator pages against plain arrays with one
 * entry per block and per cluster. The second roots of whole volumes are
 * decoded and encoded in userspace/tests/refs_w1x_page_test.c. Invented data
 * but for the templates, which are the facts'.
 */
#include <kunit/test.h>

#include "../refs_le.h"
#include "../refs_shim.h"
#include "../refs_util.h"
#include "../refs_w1x_alloc.h"
#include "refs_build.h"

#define LEN_OBJ		0x968	/* an object's root page */
#define LEN_REC		0xF0	/* a file record */

/* F-V1X-051: +0x3698 to +0x3743 of a new directory's root page, block 0xE4 */
static const u8 new_dir[0xB0] = {
	0x38, 0, 0, 0, 0x28, 0, 0x20, 0xE0, 1, 0, 0, 0, 6, 0, 0, 0,
	6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	1, 0, 0, 0, 0, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0,
	3, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, 0x70, 0, 0, 0,
	0xBC, 8, 0, 0, 0, 2, 0, 0, 0x2C, 9, 0, 0, 1, 0, 0, 0,
	0x30, 9, 0, 0, 0, 0, 0, 0, 0x50, 0, 0, 0, 0x10, 0, 0x10, 0,
	0, 0, 0x10, 0, 0x40, 0, 0, 0, 0xE4, 0, 0, 0, 0, 0, 0, 0,
	4, 0, 0, 0, 0, 0, 0, 0, 0x40, 0, 0, 0, 4, 0, 0, 0,
	0, 0, 0, 0, 3, 0, 0, 0, 1, 0, 0, 0, 3, 0, 0, 0,
	1, 0, 0, 0, 0, 0, 0, 0, 0x38, 0, 0, 0, 8, 0, 0, 0,
	1, 0, 0, 0, 0, 0, 0, 0,
};

/* F-V1X-046: the second root of a new file record, record +0x320 */
static const u8 new_rec[LEN_REC] = {
	0x38, 0, 0, 0, 0x28, 0, 0x20, 0xE0, 1, 0, 0, 0, 6, 0, 0, 0,
	6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
	0, 0, 0, 0, 0, 0, 0, 0, 0x20, 0, 0, 0, 0x20, 0, 0, 0,
	0x98, 0, 0, 0, 0, 2, 0, 0, 0xB8, 0, 0, 0, 0, 0, 0, 0,
	0xB8, 0, 0, 0,
};

static void own_templates(struct kunit *test)
{
	struct refs_w1x_own o, c;
	u8 *b = refs_alloc(LEN_OBJ), *w = refs_zalloc(LEN_OBJ);

	KUNIT_ASSERT_NOT_NULL(test, b);
	KUNIT_ASSERT_NOT_NULL(test, w);
	memcpy(w, new_dir, sizeof(new_dir));
	w[LEN_OBJ - 4] = 0x20;
	KUNIT_ASSERT_EQ(test, refs_w1x_own_init(&o, LEN_OBJ), 0);
	KUNIT_EXPECT_EQ(test, o.cap, 27);
	o.n = 1;
	o.rows[0].start = 0xE4;
	o.rows[0].set = 1;
	memset(b, 0xAA, LEN_OBJ);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_encode(&o, b, LEN_OBJ, false), 0);
	KUNIT_EXPECT_MEMEQ(test, b, w, LEN_OBJ);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_decode(&c, b, LEN_OBJ, 4096, false), 0);
	KUNIT_EXPECT_EQ(test, c.len, o.len);
	KUNIT_EXPECT_EQ(test, c.cap, o.cap);
	KUNIT_ASSERT_EQ(test, c.n, o.n);
	KUNIT_EXPECT_MEMEQ(test, c.rows, o.rows, sizeof(*o.rows));
	refs_w1x_own_release(&c);
	KUNIT_EXPECT_EQ(test, refs_w1x_own_encode(&o, b, LEN_REC, false), -EINVAL);
	refs_w1x_own_release(&o);

	KUNIT_ASSERT_EQ(test, refs_w1x_own_init(&o, LEN_REC), 0);
	KUNIT_EXPECT_EQ(test, o.cap, 1);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_encode(&o, b, LEN_REC, true), 0);
	KUNIT_EXPECT_MEMEQ(test, b, new_rec, LEN_REC);
	/* one row: the count stays 0 below level 1, the totals do not */
	o.n = 1;
	o.rows[0].set = 3;
	KUNIT_ASSERT_EQ(test, refs_w1x_own_encode(&o, b, LEN_REC, true), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(b + 0x20), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(b + 0x28), 4);
	KUNIT_EXPECT_EQ(test, refs_le64(b + 0x30), 2);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_decode(&c, b, LEN_REC, 4096, true), 0);
	KUNIT_EXPECT_EQ(test, c.n, 1);
	refs_w1x_own_release(&c);
	KUNIT_EXPECT_NE(test, refs_w1x_own_decode(&c, b, LEN_REC, 4096, false), 0);
	refs_w1x_own_release(&c);
	refs_w1x_own_release(&o);

	KUNIT_ASSERT_EQ(test, refs_w1x_own_init(&o, 0x970), 0);
	KUNIT_EXPECT_EQ(test, o.cap, 27);
	refs_w1x_own_release(&o);
	KUNIT_EXPECT_EQ(test, refs_w1x_own_init(&o, 0xA8), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_w1x_own_init(&o, 0xF4), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_w1x_own_init(&o, 0x4000), -EINVAL);
	refs_free(b);
	refs_free(w);
}

/*
 * Every bit of the two rows of a second root, its index root, header and key
 * index changed, one at a time: refused, or (only the start of a row) read as
 * another cluster. Free space is not looked at.
 */
static void own_damage(struct kunit *test)
{
	struct refs_w1x_own o, c;
	u8 *b = refs_alloc(LEN_OBJ), *w = refs_alloc(LEN_OBJ);
	u32 i, k, taken = 0;

	KUNIT_ASSERT_NOT_NULL(test, b);
	KUNIT_ASSERT_NOT_NULL(test, w);
	KUNIT_ASSERT_EQ(test, refs_w1x_own_init(&o, LEN_OBJ), 0);
	o.n = 2;
	o.rows[0].start = 0xE4;
	o.rows[0].set = 5;
	o.rows[1].start = 0x1F0;
	o.rows[1].set = 0xF;
	KUNIT_ASSERT_EQ(test, refs_w1x_own_encode(&o, w, LEN_OBJ, false), 0);
	for (i = 0; i < LEN_OBJ; i++) {
		if (i >= 0x58 + 2 * 0x50 && i < LEN_OBJ - 8)
			continue;
		for (k = 0; k < 8; k++) {
			bool start = i >= 0x58 && (i - 0x58) % 0x50 >= 0x10 &&
				     (i - 0x58) % 0x50 < 0x18;
			int ret;

			/* the end of the rows may lie behind dead ones */
			if (i >= 0x3C && i < 0x40)
				continue;
			memcpy(b, w, LEN_OBJ);
			b[i] ^= (u8)(1U << k);
			ret = refs_w1x_own_decode(&c, b, LEN_OBJ, 4096, false);
			refs_w1x_own_release(&c);
			if (!ret && start)
				taken++;
			else
				KUNIT_EXPECT_EQ_MSG(test, ret, -REFS_EFSCORRUPTED,
						    "+0x%x bit %u", i, k);
		}
	}
	/* bits 2 to 11 of two starts, less those that break the order */
	KUNIT_EXPECT_LE(test, taken, 20);
	KUNIT_EXPECT_GT(test, taken, 10);
	refs_w1x_own_release(&o);
	refs_free(b);
	refs_free(w);
}

/* ---- the model ---- */

#define NR		3			/* ranges, the second without a row */
#define NB		(NR * 4096U)
#define NC		(NB / 4)
#define NOWN		5
#define C_FREE		0			/* tested as such */
#define C_RUN		1
#define C_DATA		2
#define C_OWN		3			/* + the table */

struct model {
	u8 c[NC];		/* who has the cluster */
	bool gone[NC];		/* its last page went */
	bool page[NB];		/* a page is in the block */
	u64 held[NB];		/* the checkpoint that frees it, or 0 */
	u64 seq, dseq;
	bool row[NR];		/* the range has a row in table 0x0D */
};

struct mt {
	struct kunit *test;
	struct refs_w1x_alloc a;
	struct refs_w1x_own o[NOWN];
	struct model *m;
	u64 seed;
};

static u32 rnd(struct mt *t, u32 n)
{
	t->seed = t->seed * 6364136223846793005ULL + 1442695040888963407ULL;
	return (u32)(t->seed >> 33) % n;
}

static const struct {
	u32 start, len;
} runs[3] = { { 0, 0x28 }, { 0x28, 0x24 }, { NB - 4, 4 } };

static bool block_in_run(u32 b)
{
	u32 i;

	for (i = 0; i < 3; i++)
		if (b >= runs[i].start && b < runs[i].start + runs[i].len)
			return true;
	return false;
}

/* The allocator and the arrays with the same content */
static void setup(struct mt *t, u32 fill)
{
	struct refs_w1x_atab *tab = t->a.tab;
	struct model *m = t->m;
	u32 i, k;

	memset(&t->a, 0, sizeof(t->a));
	memset(m, 0, sizeof(*m));
	t->a.nblocks = NB;
	t->a.seq = 1;
	m->seq = 1;
	for (i = 0; i < NB; i++)
		if (block_in_run(i)) {
			m->c[i / 4] = C_RUN;
			m->page[i] = i < 0x24 || i >= NB - 4;
		}
	m->row[0] = true;
	m->row[1] = fill > 100;
	m->row[2] = true;	/* the last run lies in it */
	for (i = 0; i < NC; i++)
		if (m->c[i] == C_FREE && m->row[i / 1024] && rnd(t, 100) < fill)
			m->c[i] = C_DATA;
	for (i = 0; i < 3; i++) {
		const u32 n[3] = { 1, 2 + m->row[1], 3 };

		tab[i].rows = refs_zalloc(8 * sizeof(*tab[i].rows));
		KUNIT_ASSERT_NOT_NULL(t->test, tab[i].rows);
		tab[i].cap = 8;
		tab[i].n = n[i];
		for (k = 0; k < n[i]; k++) {
			struct refs_w1x_arow *r = &tab[i].rows[k];
			u32 b;

			/* two rows: the first and the last range */
			r->start = i == 1 ? 4096 * (n[1] == 2 ? 2 * k : k) :
				   i == 2 ? runs[k].start : 0;
			r->bits = i == 0 ? NR : i == 1 ? 1024 : runs[k].len;
			r->bm = refs_zalloc(128);
			KUNIT_ASSERT_NOT_NULL(t->test, r->bm);
			r->clear = r->bits;
			for (b = 0; b < r->bits; b++) {
				bool set = (i == 0 && m->row[b]) ||
					   (i == 1 && m->c[r->start / 4 + b]) ||
					   (i == 2 && m->page[r->start + b]);

				if (!set)
					continue;
				r->bm[b / 8] |= (u8)(1U << (b % 8));
				r->clear--;
			}
			if (i == 1)
				t->a.free += r->clear;
			if (i == 1 && n[1] == 2 && !k)
				t->a.free += 1024;
		}
	}
	for (i = 0; i < NOWN; i++)
		KUNIT_ASSERT_EQ(t->test, refs_w1x_own_init(&t->o[i],
							   i < 3 ? LEN_OBJ :
								   LEN_REC), 0);
}

/* Everything the allocator and the owners say, against the arrays */
static bool same(struct mt *t)
{
	const struct refs_w1x_atab *tab = t->a.tab;
	const struct model *m = t->m;
	const struct refs_w1x_arow *r = NULL;
	u32 i, k, nfree = 0, pos[NOWN] = {}, nr = 0;

	if (t->a.seq != m->seq || t->a.dseq != m->dseq)
		return false;
	for (i = 0; i < NC; i++) {
		bool bit;
		u8 set = 0;

		if (!(i % 1024)) {
			r = nr < tab[1].n ? &tab[1].rows[nr] : NULL;
			if (r && r->start != 4 * i)
				r = NULL;
			nr += !!r;
			if (!r == m->row[i / 1024] ||
			    (tab[0].rows->bm[0] >> (i / 1024) & 1) != !!r)
				return false;
		}
		bit = r && (r->bm[i % 1024 / 8] >> (i % 8) & 1);
		nfree += m->c[i] == C_FREE;
		if (bit != !!m->c[i])
			return false;
		for (k = 0; k < 4; k++) {
			if (refs_w1x_held(&t->a, 4 * i + k, 1) !=
			    !!m->held[4 * i + k])
				return false;
			set |= (u8)(m->page[4 * i + k] << k);
		}
		if (m->c[i] >= C_OWN) {
			u32 w = m->c[i] - C_OWN, p = pos[w]++;

			if (p >= t->o[w].n || t->o[w].rows[p].start != 4 * i ||
			    t->o[w].rows[p].set != set ||
			    t->o[w].rows[p].gone != m->gone[i])
				return false;
		}
	}
	if (nr != tab[1].n)
		return false;
	for (i = 0; i < NOWN; i++)
		if (pos[i] != t->o[i].n)
			return false;
	for (i = 0; i < tab[1].n; i++) {
		u32 clear, from, run;

		refs_w1x_bm_words(tab[1].rows[i].bm, 1024, &clear, &from, &run);
		if (clear != tab[1].rows[i].clear)
			return false;
	}
	for (i = 0; i < 3; i++)
		for (k = 0; k < runs[i].len; k++)
			if ((tab[2].rows[i].bm[k / 8] >> (k % 8) & 1) !=
			    m->page[runs[i].start + k])
				return false;
	return nfree == t->a.free;
}

static bool cluster_ok(const struct model *m, u32 c)
{
	return m->c[c] == C_FREE && !m->held[4 * c] && !m->held[4 * c + 1] &&
	       !m->held[4 * c + 2] && !m->held[4 * c + 3];
}

static bool any_held(const struct model *m)
{
	u32 i;

	for (i = 0; i < NB; i++)
		if (m->held[i])
			return true;
	return false;
}

/* The lowest run of @min clusters inside one range, up to @want */
static u32 model_run(const struct model *m, u32 min, u32 want, u32 *n)
{
	u32 i, k;

	for (i = 0; i < NC; i++) {
		for (k = 0; k < want && i + k < NC &&
		     (i + k) / 1024 == i / 1024 && cluster_ok(m, i + k); k++)
			;
		if (k >= min) {
			*n = k;
			return i;
		}
	}
	return NC;
}

static void do_take(struct mt *t, u32 w)
{
	struct model *m = t->m;
	u32 i, n, want = NB;
	int ret, exp = 0;
	u64 b = 0;

	for (i = 0; i < NC && want == NB; i++) {
		if (m->c[i] != C_OWN + w)
			continue;
		for (n = 0; n < 4; n++) {
			if (m->page[4 * i + n])
				continue;
			if (!m->held[4 * i + n]) {
				want = 4 * i + n;
				break;
			}
		}
	}
	if (want == NB) {
		/* the root's 27 rows, or 1, are no limit: leaves take more */
		i = model_run(m, 1, 1, &n);
		if (i == NC)
			exp = any_held(m) ? -EBUSY : -ENOSPC;
		want = 4 * i;
	}
	ret = refs_w1x_own_take(&t->o[w], &t->a, &b);
	KUNIT_ASSERT_EQ(t->test, ret, exp);
	if (ret)
		return;
	KUNIT_ASSERT_EQ(t->test, b, want);
	KUNIT_ASSERT_TRUE(t->test, !m->page[b] && !m->held[b]);
	m->c[b / 4] = (u8)(C_OWN + w);
	m->row[b / 4096] = true;
	m->gone[b / 4] = false;
	m->page[b] = true;
}

static void hold(struct model *m, u32 b)
{
	if (!m->held[b])
		m->held[b] = m->seq;
}

/* A page of table @w goes; or a block that is none of its pages is refused */
static void do_free(struct mt *t, u32 w)
{
	struct model *m = t->m;
	u32 i, b = rnd(t, NB), c;

	for (i = 0; i < NB; i++, b = (b + 1) % NB)
		if (m->page[b] && m->c[b / 4] == C_OWN + w)
			break;
	if (i == NB || !rnd(t, 20)) {
		b = rnd(t, NB);
		if (m->page[b] && m->c[b / 4] == C_OWN + w)
			return;
		KUNIT_ASSERT_EQ(t->test, refs_w1x_own_free(&t->o[w], &t->a, b),
				-EROFS);
		return;
	}
	c = b / 4;
	KUNIT_ASSERT_EQ(t->test, refs_w1x_own_free(&t->o[w], &t->a, b), 0);
	m->page[b] = false;
	hold(m, b);
	m->gone[c] = !m->page[4 * c] && !m->page[4 * c + 1] &&
		     !m->page[4 * c + 2] && !m->page[4 * c + 3];
}

static void cluster_free(struct model *m, u32 c)
{
	u32 k;

	m->c[c] = C_FREE;
	m->gone[c] = false;
	for (k = 0; k < 4; k++) {
		m->page[4 * c + k] = false;
		hold(m, 4 * c + k);
	}
}

static void do_trim(struct mt *t, u32 w, bool all)
{
	struct model *m = t->m;
	u32 i;

	KUNIT_ASSERT_EQ(t->test, all ? refs_w1x_own_drop(&t->o[w], &t->a) :
			refs_w1x_own_trim(&t->o[w], &t->a), 0);
	for (i = 0; i < NC; i++)
		if (m->c[i] == C_OWN + w && (all || m->gone[i]))
			cluster_free(m, i);
}

static void do_data(struct mt *t)
{
	struct model *m = t->m;
	u32 min = 1 + rnd(t, 4), want = min + rnd(t, 60), n = 0, got = 0, i, k;
	u64 c = 0;
	int ret;

	if (rnd(t, 2)) {
		i = model_run(m, min, want, &n);
		ret = refs_w1x_data_take(&t->a, min, want, &c, &got);
		if (i == NC) {
			KUNIT_ASSERT_EQ(t->test, ret, any_held(m) ? -EBUSY :
								    -ENOSPC);
			return;
		}
		KUNIT_ASSERT_EQ(t->test, ret, 0);
		KUNIT_ASSERT_EQ(t->test, c, i);
		KUNIT_ASSERT_EQ(t->test, got, n);
		memset(&m->c[i], C_DATA, n);
		m->row[i / 1024] = true;
		return;
	}
	/* free: a run of data clusters, or a run with a cluster that is not */
	i = rnd(t, NC);
	for (k = 0; k < want && i + k < NC && m->c[i + k] == C_DATA; k++)
		;
	if (i + k < NC && m->c[i + k] < C_DATA)
		KUNIT_ASSERT_EQ(t->test, refs_w1x_data_free(&t->a, i, k + 1),
				-EROFS);
	if (!k)
		return;
	KUNIT_ASSERT_EQ(t->test, refs_w1x_data_free(&t->a, i, k), 0);
	while (k--)
		cluster_free(m, i++);
}

static void do_run(struct mt *t)
{
	struct model *m = t->m;
	bool held = false;
	u32 i, b;
	u64 got = 0;
	int ret;

	if (rnd(t, 2)) {
		for (b = 0; b < NB; b++) {
			if (!block_in_run(b) || m->page[b])
				continue;
			if (!m->held[b])
				break;
			held = true;
		}
		ret = refs_w1x_run_take(&t->a, &got);
		KUNIT_ASSERT_EQ(t->test, ret, b < NB ? 0 : held ? -EBUSY : -ENOSPC);
		if (ret)
			return;
		KUNIT_ASSERT_EQ(t->test, got, b);
		m->page[b] = true;
		return;
	}
	i = rnd(t, 3);
	b = runs[i].start + rnd(t, runs[i].len);
	ret = refs_w1x_run_free(&t->a, b);
	KUNIT_ASSERT_EQ(t->test, ret, m->page[b] ? 0 : -EROFS);
	if (!ret) {
		m->page[b] = false;
		hold(m, b);
	}
}

static void do_ckpt(struct mt *t)
{
	struct model *m = t->m;
	u32 i;

	if (rnd(t, 2)) {
		refs_w1x_alloc_checkpointed(&t->a);
		m->seq++;
		return;
	}
	refs_w1x_alloc_durable(&t->a);
	if (m->dseq + 1 < m->seq)
		m->dseq++;
	for (i = 0; i < NB; i++)
		if (m->held[i] && m->held[i] <= m->dseq)
			m->held[i] = 0;
}

static void teardown(struct mt *t)
{
	u32 i;

	for (i = 0; i < NOWN; i++)
		refs_w1x_own_release(&t->o[i]);
	refs_w1x_alloc_release(&t->a);
}

/*
 * Random operations of three tables of pages and two file records, file data
 * and allocator pages; some of them in a group that is undone. After each one
 * every bit, every owned cluster, every held block and the free count is what
 * the arrays say.
 */
static void own_model(struct kunit *test)
{
	struct mt *t = refs_zalloc(sizeof(*t));
	struct model *snap = refs_alloc(sizeof(*snap));
	struct refs_w1x_own *os = refs_alloc(NOWN * sizeof(*os));
	u32 seed, i, k, left = 0, w, big = 0;

	KUNIT_ASSERT_TRUE(test, t && snap && os);
	t->test = test;
	t->m = refs_alloc(sizeof(*t->m));
	KUNIT_ASSERT_NOT_NULL(test, t->m);
	for (seed = 1; seed <= 6; seed++) {
		u32 mark = 0;

		t->seed = seed;
		setup(t, seed < 4 ? 90 : 97 + seed);
		KUNIT_ASSERT_TRUE(test, same(t));
		for (i = 0; i < 1000; i++) {
			w = rnd(t, NOWN);
			if (!left && !rnd(t, 25)) {
				left = 1 + rnd(t, 12);
				memcpy(snap, t->m, sizeof(*snap));
				for (k = 0; k < NOWN; k++)
					KUNIT_ASSERT_EQ(test,
							refs_w1x_own_copy(&os[k],
									  &t->o[k]), 0);
				mark = refs_w1x_alloc_mark(&t->a);
			}
			switch (rnd(t, 12)) {
			case 0: case 1: case 2: case 3: case 4:
				do_take(t, w);
				break;
			case 5: case 6: case 7:
				do_free(t, w);
				break;
			case 8:
				do_trim(t, w, !rnd(t, 12));
				break;
			case 9:
				do_data(t);
				break;
			case 10:
				do_run(t);
				break;
			default:
				if (!left)
					do_ckpt(t);
			}
			KUNIT_ASSERT_TRUE(test, same(t));
			big += t->o[w].n > t->o[w].cap;
			if (left && !--left) {
				refs_w1x_alloc_undo(&t->a, mark);
				memcpy(t->m, snap, sizeof(*snap));
				for (k = 0; k < NOWN; k++) {
					refs_w1x_own_release(&t->o[k]);
					t->o[k] = os[k];
				}
				KUNIT_ASSERT_TRUE(test, same(t));
			}
		}
		if (left)
			for (k = 0; k < NOWN; k++)
				refs_w1x_own_release(&os[k]);
		left = 0;
		teardown(t);
	}
	KUNIT_EXPECT_GT(test, big, 0);
	refs_free(t->m);
	refs_free(os);
	refs_free(snap);
	refs_free(t);
}

/*
 * The rows leave the root: which leaf gets which, the words of the root, and
 * the most leaves of an object's root (38) and of a record (2). The pages are
 * named by references of our own; the leaves as pages, moved and read back,
 * are in userspace/tests/refs_w1x_steps_test.c.
 */
static void own_leaves(struct kunit *test)
{
	static const struct {
		u32 len, cap, leaves;
	} f[2] = { { LEN_OBJ, 27, 38 }, { LEN_REC, 1, 2 } };
	struct refs_w1x_own o, c;
	u8 *b = refs_alloc(LEN_OBJ);
	u32 k, i, n, max;

	KUNIT_ASSERT_NOT_NULL(test, b);
	for (k = 0; k < 2; k++) {
		const u32 len = f[k].len;
		const u8 *h = b + 0x38;

		KUNIT_ASSERT_EQ(test, refs_w1x_own_init(&o, len), 0);
		refs_free(o.rows);
		o.room = 8000;
		o.rows = refs_zalloc(o.room * sizeof(*o.rows));
		KUNIT_ASSERT_NOT_NULL(test, o.rows);
		/* rows to the right: every split leaves 174 */
		max = (f[k].leaves - 1) * 174 + 194;
		for (n = 0; n < max; ) {
			o.rows[n].start = 0x100 + 8 * n;
			o.rows[n].set = 1;
			o.n = ++n;
			KUNIT_ASSERT_EQ(test, refs_w1x_own_plan(&o), 0);
			KUNIT_ASSERT_EQ(test, o.nleaf, n <= f[k].cap ? 0 :
					n <= 194 ? 1 : 1 + (n - 194 + 173) / 174);
			if (n > f[k].cap && n % 97 && n != max)
				continue;
			for (i = 0; i < o.nleaf; i++) {
				o.leaf[i].ref.lcn[0] = 0x100 + 8 * i;
				o.leaf[i].ref.csum_type = REFS_CSUM_CRC64;
				o.leaf[i].ref.digest_len = 8;
				o.leaf[i].placed = true;
				KUNIT_EXPECT_FALSE(test,
						   refs_w1x_own_leaf_void(&o, i));
			}
			KUNIT_ASSERT_EQ(test,
					refs_w1x_own_encode(&o, b, len, k), 0);
			KUNIT_EXPECT_EQ(test, refs_le64(b + 0x18), o.nleaf);
			KUNIT_EXPECT_EQ(test, refs_le64(b + 0x20),
					k && !o.nleaf ? 0 : n);
			KUNIT_EXPECT_EQ(test, refs_le64(b + 0x28), 4 * n);
			KUNIT_EXPECT_EQ(test, refs_le64(b + 0x30), 3 * n);
			if (!o.nleaf)
				continue;
			KUNIT_EXPECT_EQ(test, h[0x0C], 1);
			KUNIT_EXPECT_EQ(test, h[0x0D], 3);
			KUNIT_EXPECT_EQ(test, refs_le32(h + 0x14), o.nleaf);
			KUNIT_EXPECT_EQ(test, refs_le32(h + 4),
					0x20 + 0x38 * (o.nleaf - 1) + 0x28);
			/* the last block of a leaf's last row, 1 */
			if (o.nleaf > 1) {
				KUNIT_EXPECT_EQ(test, refs_le64(h + 0x30),
						o.rows[173].start + 3);
				KUNIT_EXPECT_EQ(test, refs_le64(h + 0x38), 1);
			}
			KUNIT_EXPECT_EQ(test, refs_w1x_own_ref_off(&o, 0),
					0x58 + 0x10 + (o.nleaf > 1 ? 0x10 : 0));
			KUNIT_ASSERT_EQ(test, refs_w1x_own_decode(&c, b, len, 1 << 20,
								  k), 0);
			KUNIT_EXPECT_NOT_NULL(test, c.raw);
			refs_w1x_own_release(&c);
		}
		KUNIT_EXPECT_EQ(test, o.nleaf, f[k].leaves);
		o.rows[n].start = 0x100 + 8 * n;
		o.rows[n].set = 1;
		o.n++;
		KUNIT_EXPECT_EQ(test, refs_w1x_own_plan(&o), -EFBIG);
		/* rows that go do not count, and a leaf of such rows goes */
		o.rows[n].set = 0;
		o.rows[n].gone = true;
		KUNIT_EXPECT_EQ(test, refs_w1x_own_plan(&o), 0);
		for (i = 0; i < 174; i++) {
			o.rows[i].set = 0;
			o.rows[i].gone = true;
		}
		KUNIT_EXPECT_TRUE(test, refs_w1x_own_leaf_void(&o, 0));
		KUNIT_EXPECT_FALSE(test, refs_w1x_own_leaf_void(&o, 1));
		o.leaf[0].placed = false;
		refs_w1x_own_prune(&o);
		KUNIT_EXPECT_EQ(test, o.nleaf, f[k].leaves - 1);
		KUNIT_EXPECT_EQ(test, o.leaf[o.nleaf - 1].hi, U64_MAX);
		refs_w1x_own_release(&o);
	}
	refs_free(b);
}

static struct kunit_case refs_w1x_own_test_cases[] = {
	KUNIT_CASE(own_templates),
	KUNIT_CASE(own_leaves),
	KUNIT_CASE(own_damage),
	KUNIT_CASE(own_model),
	{}
};

static struct kunit_suite refs_w1x_own_test_suite = {
	.name = "refs_w1x_own",
	.test_cases = refs_w1x_own_test_cases,
};

kunit_test_suite(refs_w1x_own_test_suite);
