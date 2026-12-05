// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_fmt.c - format mode of the allocator (spec 031 Part G): from
 * the layout mkfs computed, the rows of the three allocator tables of a
 * fresh volume, their summaries and the container counters, with the fixed
 * set marked and the ranges of the other owners as rows without bitmap
 * (F-WR-033, F-WR-034, F-WR-068, F-WR-078, F-WR-096). mkfs then takes a
 * place for every page it builds (refs_alloc_take()) and asks for the final
 * rows and summaries (refs_alloc_emit()).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Choices that are not format facts (the facts leave them open; change one
 * only with a fact that says otherwise):
 *  - table 0x21 on 3.7 and 3.14 has rows for the whole volume, built per
 *    container class the way every grid image shows it: a bitmap row for
 *    each metadata container and the last container, a bitmap row with
 *    flags 0x5 (reserve 0x40) or 0x9 (reserve 0x440) for each reserved
 *    container, one row without bitmap and free 0 for the run of log
 *    containers, one such row for each container of table 0x20 and for the
 *    container of table 0x22, and one all-free row without bitmap for each
 *    run of data containers (free 0xFFFF when long); a fixed part inside a
 *    data run splits it (the allocation does that, refs_alloc_map.c); 3.4
 *    has no row for the log, 0x20 and 0x22 ranges (F-WR-034);
 *  - a fixed part that lies in a range without bitmap or without row is
 *    pinned only (F-WR-034: no bit); a part must lie in one container;
 *  - +0x16 on 3.7 and 3.14 counts the set bits of a fresh bitmap row, the
 *    fixed set included (V, F-WR-016: "equals the row's set bits exactly"),
 *    0xFFFF on a used row without bitmap, 0 on an all-free one; every
 *    cluster the fixed set marks counts as metadata there; the metadata
 *    count of the summary (+0x20) is the clusters of the log, 0x20 and 0x22
 *    containers plus those (Q-097 (2));
 *  - on 3.4 only the log control block run counts as metadata of a
 *    container (+0x28; the checkpoints, the start of the volume and the tail
 *    do not), the containers of the log, 0x20 and 0x22 count whole; the
 *    summary's +0x20 is the sum of the containers' +0x28 (V on every grid
 *    image, Q-097 (2)); +0x16 on 3.4 (a position hint, H, Windows keeps
 *    1, 7, 8 or 0xA) is 1 on a row without live page, 0xA on a row that
 *    holds one and 7 on the 0x22 row at 0x24, written when the rows are
 *    emitted; the facts show 1 on every all-free row and every row
 *    without bitmap (V);
 *  - +0x16 of the rows of tables 0x20 and 0x22 on 3.7 and 3.14 (row format
 *    1, not read by the driver, F-WR-016) is 0, although Windows leaves
 *    stale values there;
 *  - the 0x22 row at 0x24 is 3 pages long (12 clusters at 4 KiB, 3 at
 *    64 KiB, F-WR-033); with area24_live all its bits are set (3.7) and the
 *    clusters count in table 0x21 as fixed set;
 *  - table 0x22's summary words are taken from its rows at format (F-WR-018:
 *    H as a rule, V at format on every grid image);
 *  - container IDs are the layout's; the allocator only needs them for the
 *    virtual start of a place;
 *  - the pages of the three tables: refs_alloc_table_pages() counts the
 *    pages of a left-to-right bulk build that fills leaves to fill_pct of
 *    their capacity; the build of spec 032 must use the same percentage
 *    (the page shape is a free choice, F-WR-079).
 */
#include "refs_alloc.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_shim.h"
#include "refs_util.h"
#include "refs_wpage.h"

#define MIN_CONT_34	18	/* F-WR-066 */
#define MIN_CONT_37	13
#define MIN_CONT_314	17

static u32 cpp_of(u32 cluster_size)
{
	return cluster_size == 4096 ? 4 : 1;
}

static u32 min_conts(u32 minor)
{
	return minor == 4 ? MIN_CONT_34 : minor == 7 ? MIN_CONT_37 :
	       MIN_CONT_314;
}

static bool in_run(u64 lcn, u64 n, u64 start, u64 len)
{
	return lcn < start + len && start < lcn + n;
}

/* the checkpoint, control block and tail parts must each lie in a container */
static bool part_in_cont(const struct refs_alloc_layout *l, u64 lcn, u64 n)
{
	return n && lcn + n <= l->clusters &&
	       lcn / l->cont_clusters == (lcn + n - 1) / l->cont_clusters;
}

static bool owned(const struct refs_alloc_layout *l, u64 lcn, u64 n)
{
	u32 i;

	for (i = 0; i < l->nr20; i++)
		if (in_run(lcn, n, l->r20[i], l->cont_clusters))
			return true;
	return in_run(lcn, n, l->r22, l->cont_clusters) ||
	       in_run(lcn, n, l->log_start, l->log_end - l->log_start);
}

static int check_conts(const struct refs_alloc_layout *l)
{
	u32 i, j;

	for (i = 0; i < l->ncont; i++) {
		u64 s = (u64)i * l->cont_clusters;
		enum refs_acls want = (enum refs_acls)l->cls[i];
		bool is20 = false, w20 = want == REFS_ACLS_OWN20;
		bool is22 = l->r22 == s, w22 = want == REFS_ACLS_OWN22;
		bool islog = s >= l->log_start && s < l->log_end;
		bool wlog = want == REFS_ACLS_LOG;
		bool istail = i == l->ncont - 1, wtail = want == REFS_ACLS_TAIL;

		for (j = 0; j < l->nr20; j++)
			is20 |= l->r20[j] == s;
		if (is20 != w20 || is22 != w22 || islog != wlog ||
		    istail != wtail)
			return -EINVAL;
		if (!is20 && l->r22 != s && want != REFS_ACLS_LOG &&
		    want != REFS_ACLS_TAIL && want != REFS_ACLS_META &&
		    want != REFS_ACLS_DATA && want != REFS_ACLS_RESERVED)
			return -EINVAL;
	}
	/* the start of the volume (clusters 0 to 0x2F) is metadata */
	return l->cls[0] == REFS_ACLS_META ? 0 : -EINVAL;
}

/**
 * refs_alloc_layout_check() - validate a layout (spec 031 T038)
 * @l: the layout mkfs computed
 * @why: set to the open question behind -EOPNOTSUPP, may be NULL
 *
 * Refuses: a version other than 3.4, 3.7 and 3.14 or a cluster size other
 * than 4 KiB and 64 KiB (-EOPNOTSUPP); fewer containers than Windows formats
 * (18, 13, 17: F-WR-066); a volume that is not whole containers; the log
 * and the ranges of tables 0x20 and 0x22 that overlap, lie outside the
 * volume or are not whole containers; checkpoint or control block places
 * outside [0x1F, T - 3], overlapping or inside a range of another owner or
 * across a container border; container classes that contradict the ranges.
 * The container IDs are not checked for uniqueness (the container map
 * does, F-CONT-003).
 *
 * Return: 0, -EINVAL, -EOPNOTSUPP.
 */
int refs_alloc_layout_check(const struct refs_alloc_layout *l,
			    enum refs_aq *why)
{
	u64 cpp, c = l->cont_clusters;
	u32 i, j;

	if (why)
		*why = REFS_AQ_NONE;
	if (l->minor != 4 && l->minor != 7 && l->minor != 14)
		return -EOPNOTSUPP;
	if (l->cluster_size != 4096 && l->cluster_size != 65536) {
		if (why)
			*why = REFS_AQ_FORMAT_CS;
		return -EOPNOTSUPP;
	}
	cpp = cpp_of(l->cluster_size);
	if (c != 0x4000000ULL / l->cluster_size || !l->clusters ||
	    l->clusters % c || l->ncont != l->clusters / c ||
	    l->ncont < min_conts(l->minor) || l->part_clusters < l->clusters ||
	    !l->cid || !l->cls)
		return -EINVAL;
	for (i = 0; i < l->ncont; i++)
		if (!l->cid[i] || l->cls[i] >= REFS_ACLS_COUNT)
			return -EINVAL;
	/* the log */
	if (l->log_start >= l->log_end || l->log_end > l->clusters ||
	    l->log_start % c || l->log_end % c)
		return -EINVAL;
	/* table 0x20's ranges, table 0x22's range */
	if (!l->nr20 || l->nr20 > REFS_ALAY_R20_MAX || l->r22 % c ||
	    l->r22 >= l->clusters || l->r22 < c)
		return -EINVAL;
	for (i = 0; i < l->nr20; i++) {
		if (l->r20[i] % c || l->r20[i] >= l->clusters)
			return -EINVAL;
		if (i && l->r20[i] <= l->r20[i - 1])
			return -EINVAL;
		if (in_run(l->r20[i], c, l->r22, c) ||
		    in_run(l->r20[i], c, l->log_start, l->log_end - l->log_start))
			return -EINVAL;
		for (j = 0; j < i; j++)
			if (l->r20[i] == l->r20[j])
				return -EINVAL;
	}
	if (in_run(l->r22, c, l->log_start, l->log_end - l->log_start))
		return -EINVAL;
	/* the last container holds the tail and is nobody's range */
	if (owned(l, l->clusters - c, c))
		return -EINVAL;
	/* checkpoints, control blocks: inside [0x1F, T - 3], in one container */
	for (i = 0; i < 2; i++) {
		if (l->ckpt[i] < 0x1F || l->ckpt[i] + cpp > l->clusters - 3 ||
		    !part_in_cont(l, l->ckpt[i], cpp) ||
		    owned(l, l->ckpt[i], cpp))
			return -EINVAL;
		if (l->ctl[i] < REFS_FIXED_LOW ||
		    l->ctl[i] + 1 > l->clusters - REFS_FIXED_TAIL ||
		    owned(l, l->ctl[i], 1))
			return -EINVAL;
	}
	if (in_run(l->ckpt[0], cpp, l->ckpt[1], cpp))
		return -EINVAL;
	for (i = 0; i < 2; i++) {
		u64 run = REFS_FIXED_CTL_BYTES / l->cluster_size;

		if (!run)
			run = 1;
		if (!part_in_cont(l, l->ctl[0], run) ||
		    in_run(l->ctl[0], run, l->ckpt[i], cpp) ||
		    in_run(l->ctl[1], 1, l->ckpt[i], cpp) ||
		    owned(l, l->ctl[0], run) ||
		    /* the area at 0x24 and the start of the volume */
		    l->ckpt[i] < REFS_FIXED_LOW + 3 * cpp)
			return -EINVAL;
	}
	if (l->ctl[0] < REFS_FIXED_LOW + 3 * cpp ||
	    l->ctl[1] < REFS_FIXED_LOW + 3 * cpp)
		return -EINVAL;
	return check_conts(l);
}

/* How a row of table 0x21 is made */
enum rk {
	RK_BITMAP,	/* all free, with a bitmap */
	RK_USED,	/* no bitmap, all used */
	RK_FREE		/* no bitmap, all free */
};

static int add_row(struct refs_alloc *al, enum refs_atab tbl, u64 start,
		   u64 len, enum rk kind, u16 flags, bool pinned)
{
	struct refs_arow r = {};
	bool old = al->minor == 4;
	int ret;

	r.start = start;
	r.len = len;
	r.minor = al->minor;
	r.table = tbl;
	r.fmt = refs_arow_fmt(al->minor, tbl);
	switch (kind) {
	case RK_BITMAP:
		ret = refs_arow_make_bitmap(&r);
		if (ret)
			return ret;
		r.free = len;
		r.flags = flags ? flags : REFS_AF_BITMAP;
		r.bmoff = REFS_AROW_BMOFF_BITMAP;
		r.nc = old && r.fmt == 1 ? 1 : 0;
		break;
	case RK_USED:
		r.flags = REFS_AF_WHOLE;
		r.free = 0;
		r.nc = r.fmt == 2 ? REFS_AROW_NC_USED : 1;
		break;
	default:
		r.flags = REFS_AF_WHOLE;
		r.free = refs_arow_free_of(len, 0, false, false);
		r.nc = old ? 1 : 0;
		break;
	}
	r.pinned = pinned;
	ret = refs_atable_insert(al, tbl, &r);
	if (ret)
		refs_arow_release(&r);
	return ret;
}

static int build_small(const struct refs_alloc_layout *l, struct refs_alloc *al)
{
	struct refs_arow r = {};
	u64 len = 3 * cpp_of(l->cluster_size);
	int ret;

	/* the 12 cluster (3 at 64 KiB) row at 0x24, then the big row */
	r.start = REFS_FIXED_LOW;
	r.len = len;
	r.minor = al->minor;
	r.table = REFS_AT_SMALL;
	r.fmt = refs_arow_fmt(al->minor, REFS_AT_SMALL);
	ret = refs_arow_make_bitmap(&r);
	if (ret)
		return ret;
	r.free = len;
	r.flags = REFS_AF_BITMAP;
	r.bmoff = REFS_AROW_BMOFF_BITMAP;
	r.nc = al->minor == 4 ? 7 : 0;
	if (l->area24_live)
		ret = refs_arow_set(&r, REFS_FIXED_LOW, len, false, NULL);
	if (!ret)
		ret = refs_atable_insert(al, REFS_AT_SMALL, &r);
	if (ret) {
		refs_arow_release(&r);
		return ret;
	}
	return add_row(al, REFS_AT_SMALL, l->r22, l->cont_clusters, RK_BITMAP,
		       0, false);
}

static int build_medium(const struct refs_alloc_layout *l,
			struct refs_alloc *al)
{
	bool whole = refs_ver_rules(al->minor)->whole_rows;
	u64 c = l->cont_clusters;
	u32 i = 0, rsv = 0;
	int ret = 0;

	while (!ret && i < l->ncont) {
		enum refs_acls cls = l->cls[i];
		u64 s = (u64)i * c;
		u32 j = i + 1;

		switch (cls) {
		case REFS_ACLS_META:
		case REFS_ACLS_TAIL:
			ret = add_row(al, REFS_AT_MEDIUM, s, c, RK_BITMAP, 0,
				      false);
			break;
		case REFS_ACLS_RESERVED: {
			u32 w = refs_alloc_state_word(al->minor, cls, rsv++);

			ret = add_row(al, REFS_AT_MEDIUM, s, c, RK_BITMAP,
				      REFS_AF_BITMAP |
				      ((w & REFS_CF_RESERVE400) ?
				       REFS_AF_RESERVE8 : REFS_AF_RESERVE4),
				      true);
			break;
		}
		case REFS_ACLS_LOG:
			while (j < l->ncont && l->cls[j] == REFS_ACLS_LOG)
				j++;
			if (whole)
				ret = add_row(al, REFS_AT_MEDIUM, s,
					      (u64)(j - i) * c, RK_USED, 0,
					      false);
			break;
		case REFS_ACLS_OWN20:
		case REFS_ACLS_OWN22:
			if (whole)
				ret = add_row(al, REFS_AT_MEDIUM, s, c, RK_USED,
					      0, false);
			break;
		case REFS_ACLS_DATA:
			while (j < l->ncont && l->cls[j] == REFS_ACLS_DATA)
				j++;
			ret = add_row(al, REFS_AT_MEDIUM, s, (u64)(j - i) * c,
				      RK_FREE, 0, false);
			break;
		default:
			ret = -EINVAL;
		}
		i = j;
	}
	return ret;
}

static int build_conts(const struct refs_alloc_layout *l, struct refs_alloc *al)
{
	struct refs_acont *c;
	u32 i, rsv = 0;
	int ret;

	c = refs_zalloc((size_t)l->ncont * sizeof(*c));
	if (!c)
		return -ENOMEM;
	for (i = 0; i < l->ncont; i++) {
		enum refs_acls cls = l->cls[i];

		c[i].id = l->cid[i];
		c[i].start = (u64)i * l->cont_clusters;
		c[i].len = l->cont_clusters;
		c[i].flags = refs_alloc_state_word(l->minor, cls,
						   cls == REFS_ACLS_RESERVED ?
						   rsv++ : 0);
		c[i].live = l->minor == 4;
		/* the ranges of other owners are metadata as a whole */
		if (c[i].live && (cls == REFS_ACLS_LOG ||
				  cls == REFS_ACLS_OWN20 ||
				  cls == REFS_ACLS_OWN22))
			c[i].meta = c[i].len;
	}
	ret = refs_alloc_set_conts(al, c, l->ncont);
	refs_free(c);
	return ret;
}

/*
 * The part [lcn, lcn + n) goes into table 0x21's bits, unless it lies in a
 * range with no bitmap (F-WR-034)
 */
static int mark_part(struct refs_alloc *al, u64 lcn, u32 n, bool meta)
{
	int i = refs_atable_lookup(&al->t[REFS_AT_MEDIUM], lcn);

	if (i < 0 || refs_arow_is_used(&al->t[REFS_AT_MEDIUM].rows[i]))
		return 0;
	return refs_atable_set(al, REFS_AT_MEDIUM, lcn, n, meta);
}

static int mark_fixed(const struct refs_alloc_layout *l, struct refs_alloc *al)
{
	const struct refs_fixed *f = &al->fixed;
	bool all = al->minor != 4;
	u64 ctl_run = f->part[REFS_FP_CTL0].len;
	u32 p;
	int ret;

	for (p = 0; p < REFS_FP_COUNT; p++) {
		const struct refs_arun *a = &f->part[p];
		bool meta = all || p == REFS_FP_CTL0 || p == REFS_FP_CTL1;

		if (!a->len)
			continue;
		/* the second control block lies inside the first one's run */
		if (p == REFS_FP_CTL1 && a->start >= f->part[REFS_FP_CTL0].start &&
		    a->start < f->part[REFS_FP_CTL0].start + ctl_run)
			continue;
		ret = mark_part(al, a->start, (u32)a->len, meta);
		if (ret)
			return ret;
	}
	return 0;
}

static void sums_init(struct refs_alloc *al)
{
	u32 t, i;

	for (t = 0; t < REFS_AT_SMALL; t++) {
		struct refs_asum *s = &al->sum[t];

		memset(s, 0, sizeof(*s));
		for (i = 0; i < al->t[t].n; i++) {
			s->free += refs_arow_free_clusters(&al->t[t].rows[i]);
			if (t == REFS_AT_CONTAINER)
				s->total += al->t[t].rows[i].len;
		}
		s->have = true;
	}
	al->sum[REFS_AT_MEDIUM].total = al->clusters;
	/* the ranges of the log and the other tables count as metadata */
	for (i = 0; i < al->ncont; i++) {
		enum refs_acls cls = refs_alloc_class(al, &al->cont[i]);

		if (cls == REFS_ACLS_LOG || cls == REFS_ACLS_OWN20 ||
		    cls == REFS_ACLS_OWN22)
			al->sum[REFS_AT_MEDIUM].meta += al->cont[i].len;
	}
}

/**
 * refs_alloc_format() - the allocator of a fresh volume (spec 031 T039)
 * @l: the layout, checked by refs_alloc_layout_check()
 * @al: the allocator, overwritten; release with refs_alloc_release() (also
 *	after an error: the call releases what it made)
 *
 * Builds the container rows' counters, the rows of the three tables, the
 * summaries and the index root areas, and marks the fixed set. Nothing is
 * written anywhere. mkfs takes the places of its pages with
 * refs_alloc_take() and finishes with refs_alloc_emit().
 *
 * Return: 0, the errors of refs_alloc_layout_check(), -ENOMEM.
 */
int refs_alloc_format(const struct refs_alloc_layout *l, struct refs_alloc *al)
{
	struct refs_fixed_in in = {};
	u32 t, i;
	int ret;

	ret = refs_alloc_layout_check(l, &al->why);
	if (ret) {
		memset(al, 0, sizeof(*al));
		return ret;
	}
	ret = refs_alloc_init(al, l->minor, l->clusters, l->cont_clusters);
	if (ret)
		return ret;
	al->format = true;
	ret = build_conts(l, al);
	if (!ret)
		ret = build_small(l, al);
	for (i = 0; !ret && i < l->nr20; i++)
		ret = add_row(al, REFS_AT_CONTAINER, l->r20[i], l->cont_clusters,
			      RK_BITMAP, 0, false);
	if (!ret)
		ret = build_medium(l, al);
	if (ret)
		goto fail;
	in.clusters = l->clusters;
	in.cluster_size = l->cluster_size;
	in.cpp = cpp_of(l->cluster_size);
	in.ckpt[0] = l->ckpt[0];
	in.ckpt[1] = l->ckpt[1];
	in.have_log = true;
	in.log_start = l->log_start;
	in.log_end = l->log_end;
	in.ctl[0] = l->ctl[0];
	in.ctl[1] = l->ctl[1];
	in.t22 = &al->t[REFS_AT_SMALL];
	ret = refs_fixed_build(&al->fixed, &in);
	if (ret)
		goto fail;
	/* the classes the allocator derives must be the layout's */
	for (i = 0; i < al->ncont; i++)
		if (refs_alloc_class(al, &al->cont[i]) != l->cls[i]) {
			ret = -EINVAL;
			goto fail;
		}
	sums_init(al);
	/* the self check of every table call wants the live counters right */
	refs_alloc_cont_refresh(al, 0, al->clusters);
	ret = mark_fixed(l, al);
	if (ret)
		goto fail;
	for (t = 0; t < REFS_AT_COUNT; t++) {
		ret = refs_alloc_area_fmt(al, l->cluster_size, l->part_clusters,
					  t, al->area[t].b, &al->area[t].len);
		if (ret)
			goto fail;
	}
	return 0;
fail:
	refs_alloc_release(al);
	return ret;
}

/**
 * refs_alloc_table_pages() - pages a table needs for its rows (spec 031
 *	T042)
 * @al: the allocator
 * @tbl: the table
 * @page_bytes: 16384 or 65536
 * @fill_pct: how full a leaf is filled, 1 to 100; the root is filled as
 *	far as it goes
 * @pages: the pages of the tree, the root included
 *
 * Left to right: leaves take rows until the next one would pass @fill_pct
 * of the leaf capacity, inner nodes take references (0x30 bytes, 16 byte
 * keys) the same way; a tree that fits the root alone is one page. The
 * sizes are the page builder's (refs_wpage_keyed_row_size(),
 * refs_wpage_row_size(), the index header and the 4 byte key slot).
 *
 * Return: 0, -EINVAL for a bad argument or a row that no page holds.
 */
int refs_alloc_table_pages(const struct refs_alloc *al, enum refs_atab tbl,
			   u32 page_bytes, u32 fill_pct, u32 *pages)
{
	const struct refs_atable *t;
	u32 root_cap, leaf_cap, in_cap, need, nodes, level, i;
	u32 refsz = refs_wpage_row_size(REFS_AROW_KEY_LEN, 0x30) + 4;
	u64 used, level_rows;

	if ((unsigned int)tbl >= REFS_AT_COUNT || !fill_pct || fill_pct > 100 ||
	    (page_bytes != REFS_PAGE_SIZE_4K && page_bytes != REFS_PAGE_SIZE_64K))
		return -EINVAL;
	t = &al->t[tbl];
	root_cap = page_bytes - (REFS_PAGE_IHDR_PTR_OFF + REFS_IROOT_MIN_FIXED +
				 REFS_AAREA_FMT_LEN) - REFS_IHDR_SIZE;
	in_cap = page_bytes - (REFS_PAGE_IHDR_PTR_OFF + REFS_PAGE_NONROOT_IHDR_PTR) -
		 REFS_IHDR_SIZE;
	leaf_cap = in_cap / 100 * fill_pct;
	/* the whole table in the root? */
	need = 0;
	for (i = 0; i < t->n; i++) {
		u32 sz = refs_wpage_keyed_row_size(refs_arow_val_len(&t->rows[i])) + 4;

		if (sz > in_cap)
			return -EINVAL;
		need += sz;
		if (need > root_cap)
			break;
	}
	if (i == t->n) {
		*pages = 1;
		return 0;
	}
	/* leaves */
	nodes = 0;
	used = 0;
	for (i = 0; i < t->n; i++) {
		u32 sz = refs_wpage_keyed_row_size(refs_arow_val_len(&t->rows[i])) + 4;

		if (!nodes || used + sz > leaf_cap) {
			nodes++;
			used = 0;
		}
		used += sz;
	}
	*pages = nodes;
	level_rows = nodes;
	/* inner levels up to the root */
	for (level = 0; level < 8; level++) {
		if (level_rows * refsz <= root_cap) {
			(*pages)++;
			return 0;
		}
		level_rows = (level_rows * refsz + in_cap / 100 * fill_pct - 1) /
			     (in_cap / 100 * fill_pct);
		*pages += (u32)level_rows;
	}
	return -EINVAL;
}

static u32 nc_hint_34(const struct refs_alloc *al, enum refs_atab tbl,
		      const struct refs_arow *r)
{
	u64 set, fixed = 0;
	u32 k;

	if (tbl == REFS_AT_SMALL && r->start == REFS_FIXED_LOW)
		return 7;
	if (!r->bm)
		return 1;
	set = refs_arow_set_bits(r);
	if (tbl == REFS_AT_MEDIUM) {
		for (k = 0; k < REFS_FP_COUNT; k++) {
			const struct refs_arun *a = &al->fixed.part[k];
			u64 lo = a->start > r->start ? a->start : r->start;
			u64 hi = a->start + a->len < r->start + r->len ?
				 a->start + a->len : r->start + r->len;

			/* the control block parts overlap: count the union */
			if (a->len && lo < hi &&
			    !(k == REFS_FP_CTL1 &&
			      a->start >= al->fixed.part[REFS_FP_CTL0].start &&
			      a->start < al->fixed.part[REFS_FP_CTL0].start +
					 al->fixed.part[REFS_FP_CTL0].len))
				fixed += hi - lo;
		}
	}
	return set > fixed ? 0xA : 1;
}

/**
 * refs_alloc_emit() - the final rows and summary area of a table (spec 031
 *	T043)
 * @al: an allocator made by refs_alloc_format(), after mkfs took its pages
 * @tbl: the table
 * @out: filled; release with refs_alloc_emit_release()
 *
 * The rows in key order with their values as encoded (3.4: +0x16 as the
 * file comment says) and the index root area: table 0x21 and 0x20 with the
 * current free counts and metadata count, table 0x22 with the sums of its
 * rows (F-WR-018). mkfs builds the pages of the three tables from these.
 *
 * Return: 0, -ENOMEM, -EINVAL for an allocator that is not in format mode.
 */
int refs_alloc_emit(struct refs_alloc *al, enum refs_atab tbl,
		    struct refs_aemit *out)
{
	const struct refs_atable *t;
	u32 i, off = 0, vlen = 0, area_len;
	int ret;

	if (!al->format || (unsigned int)tbl >= REFS_AT_COUNT)
		return -EINVAL;
	t = &al->t[tbl];
	memset(out, 0, sizeof(*out));
	out->row = refs_zalloc((size_t)(t->n ? t->n : 1) * sizeof(*out->row));
	for (i = 0; i < t->n; i++)
		vlen += refs_arow_val_len(&t->rows[i]);
	out->blob = refs_zalloc(vlen ? vlen : 1);
	if (!out->row || !out->blob) {
		refs_alloc_emit_release(out);
		return -ENOMEM;
	}
	for (i = 0; i < t->n; i++) {
		struct refs_arow r = t->rows[i];
		struct refs_aemit_row *e = &out->row[i];
		u32 len = 0;

		if (al->minor == 4 && r.fmt == 1)
			r.nc = nc_hint_34(al, tbl, &r);
		ret = refs_arow_encode(&r, out->blob + off, vlen - off, &len);
		if (ret) {
			refs_alloc_emit_release(out);
			return ret;
		}
		refs_put_le64(e->key, r.start);
		refs_put_le64(e->key + 8, r.len);
		e->val = out->blob + off;
		e->vlen = len;
		off += len;
		out->n++;
	}
	ret = refs_alloc_asum_emit(al, tbl, out->area, sizeof(out->area),
				   &area_len);
	if (ret) {
		refs_alloc_emit_release(out);
		return ret;
	}
	if (tbl == REFS_AT_SMALL) {
		u64 total = 0, free = 0;

		for (i = 0; i < t->n; i++) {
			total += t->rows[i].len;
			free += refs_arow_free_clusters(&t->rows[i]);
		}
		refs_put_le64(out->area + 0x08, total);
		refs_put_le64(out->area + 0x10, free);
	}
	out->area_len = area_len;
	return 0;
}

/**
 * refs_alloc_emit_release() - free what refs_alloc_emit() allocated
 * @out: the result; zeroed afterwards
 */
void refs_alloc_emit_release(struct refs_aemit *out)
{
	refs_free(out->row);
	refs_free(out->blob);
	memset(out, 0, sizeof(*out));
}
