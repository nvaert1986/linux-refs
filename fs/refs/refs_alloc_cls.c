// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_cls.c - version rules, container classes, placement and the
 * calls of the write interface (spec 031 T013 to T019, T021, T022): which
 * container a request may use, first fit inside it, and take and free with
 * the guards and the hold list of F-WR-021.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Choices that are not format facts (the facts leave them open; change one
 * only with a fact that says otherwise):
 *  - a container is classed from its state word (F-WR-042) and the key
 *    ranges of the tables together; a state the table does not list, or one
 *    that contradicts the key ranges, is UNKNOWN and never used; any state
 *    with bit 0x40 or 0x400 is RESERVED (H), and so is a row beyond the
 *    volume's containers (F-CONT-017, spec 053 FR-004);
 *  - the last container, which holds the backup superblocks, has its own
 *    class TAIL and is never allocated from;
 *  - pages go to the first metadata container (F-WR-041 (1)); when it has
 *    no room they go to the next table 0x21 row in key order with room,
 *    a metadata or a data container, never a reserved one (F-WR-117,
 *    al->next_meta, set at the open); without al->next_meta (the tests of
 *    the old rule) the search stops with -EOPNOTSUPP and REFS_AQ_NEXT_META;
 *  - a container whose row holds checksum slots (F-CONT-010) takes pages
 *    like any other: on 3.4, 3.7 and 3.14 Windows puts its run-time
 *    metadata there and never maintains or checks the slots (Server 2019,
 *    2022 and 2025 accept it; Q-116 (e)); on 3.1 at 4 KiB the writer keeps
 *    the slots of a Windows-made container it touches (al->cslot,
 *    refs_alloc_cslot_seal());
 *  - 3.7 and 3.14 data containers in state 0x2000 (empty now) are written
 *    into directly, as Windows does (F-WR-100); the settle of the commit
 *    sets the state word of every data container the transaction touched
 *    exactly from its bitmap: 0x2000 all free, 0x4000 full, else neither
 *    (F-WR-078 writer rule, F-WR-100), in both container table copies;
 *    data is never put into a metadata container, although Windows does so
 *    in the format-time one on 3.7 and 3.14 (F-WR-100);
 *  - a free of data is allowed in a metadata container (a Windows volume
 *    can hold data there), a free of a page only in a metadata container,
 *    of a page of tables 0x20/0x21 only in a 0x20 range and of a container
 *    table page only in a 0x22 range, except the live pages in the 0x22
 *    row at 0x24 (3.7), which clear in table 0x22 only;
 *  - take and free open the transaction when none is open; it stays open
 *    until refs_alloc_checkpointed() (the commit's checkpoint is written),
 *    refs_alloc_durable() when no checkpointed call came, or
 *    refs_alloc_abort(); so it never spans two checkpoints;
 *  - a free puts the run on the hold list with the sequence of the
 *    transaction in progress (seq + 1, the checkpoint that will hold the
 *    free), except clusters the transaction itself took; refs_alloc_durable()
 *    of checkpoint M releases the runs with sequence M - 1 or less, so
 *    clusters freed by checkpoint N are available once checkpoint N + 1 is
 *    durable (stricter than Windows, F-WR-051), also when checkpoint N + 1
 *    was written before checkpoint N was flushed;
 *  - after refs_alloc_poison() (a commit failed after its checkpoint
 *    write) every change refuses with -EIO: the volume is reopened;
 *  - the free space figure counts the free clusters of data containers
 *    less the held ones (F-WR-042, FR-008);
 *  - the writer's margin (037 FR-015, owner 2026-12-06) is left free by
 *    every page and data take of a create or a data write, and may be used
 *    by deletes, renames and truncates (refs_alloc_margin_use()); it is a
 *    policy of ours on top of Total Reserved, which nothing takes
 *    (F-WR-042, F-WR-096);
 *  - the reserve guard counts net growth (see the list in refs_alloc_row.c),
 *    a long all-free row is found and split (refs_alloc_map.c), a volume
 *    without a log table takes and frees nothing.
 */
#include "refs_alloc.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_shim.h"
#include "refs_util.h"

#define VER34	0x1
#define VER37	0x2
#define VER314	0x4

/*
 * 3.1 to 3.3 (spec 046 FR-013 to FR-019, F-WR-130, all V): row format 1 in
 * every table, no rows for the log and full ranges (the 3.4 coverage
 * rule), +0x16 kept as found, container +0x20 live, +0x28 live on 3.2 and
 * 3.3 only, state words never changed; the roots of 3.4 (F-WR-087)
 */
#define OLD_RULES(m, ml)						\
	{								\
		.minor = (m),						\
		.fmt = { [REFS_AT_CONTAINER] = 1, [REFS_AT_MEDIUM] = 1,	\
			 [REFS_AT_SMALL] = 1 },				\
		.nc = REFS_NC_AS_FOUND,					\
		.whole_rows = false,					\
		.cmode = REFS_CM_LIVE,					\
		.roots = (1U << REFS_ROOT_ALLOC_MEDIUM) |		\
			 (1U << REFS_ROOT_ALLOC_CONTAINER) |		\
			 (1U << REFS_ROOT_CONTAINER) |			\
			 (1U << REFS_ROOT_CONTAINER2) |			\
			 (1U << REFS_ROOT_ALLOC_SMALL),			\
		.old = true,						\
		.meta_live = (ml),					\
	}

static const struct refs_ver_rules refs_vrules[] = {
	OLD_RULES(1, false),
	OLD_RULES(2, true),
	OLD_RULES(3, true),
	{
		.minor = 4,
		.fmt = { [REFS_AT_CONTAINER] = 1, [REFS_AT_MEDIUM] = 1,
			 [REFS_AT_SMALL] = 1 },
		.nc = REFS_NC_AS_FOUND,
		.whole_rows = false,
		.cmode = REFS_CM_LIVE,
		.roots = (1U << REFS_ROOT_ALLOC_MEDIUM) |
			 (1U << REFS_ROOT_ALLOC_CONTAINER) |
			 (1U << REFS_ROOT_CONTAINER) |
			 (1U << REFS_ROOT_CONTAINER2) |
			 (1U << REFS_ROOT_ALLOC_SMALL),
		.start_run = 0x34,
		.meta_live = true,
	},
	{
		.minor = 7,
		.fmt = { [REFS_AT_CONTAINER] = 1, [REFS_AT_MEDIUM] = 2,
			 [REFS_AT_SMALL] = 1 },
		.nc = REFS_NC_META,
		.whole_rows = true,
		.cmode = REFS_CM_ONES,
		.ones_2c = true,
		.roots = (1U << REFS_ROOT_ALLOC_MEDIUM) |
			 (1U << REFS_ROOT_ALLOC_CONTAINER),
		.start_run = 0x24,
		.data_states = true,
	},
	{
		.minor = 14,
		.fmt = { [REFS_AT_CONTAINER] = 1, [REFS_AT_MEDIUM] = 2,
			 [REFS_AT_SMALL] = 1 },
		.nc = REFS_NC_META,
		.whole_rows = true,
		.cmode = REFS_CM_ONES,
		.ones_2c = false,
		.roots = (1U << REFS_ROOT_ALLOC_MEDIUM) |
			 (1U << REFS_ROOT_ALLOC_CONTAINER),
		.start_run = 0x30,
		.data_states = true,
	},
};

/**
 * refs_ver_rules() - what the allocator does on a version
 * @vkey: version key (refs_wver_key())
 *
 * Return: the rules for 3.1 to 3.4, 3.7 and 3.14; NULL for every other
 * version (3.5, 3.6, 3.8 and the rest are refused).
 */
const struct refs_ver_rules *refs_ver_rules(unsigned int vkey)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(refs_vrules); i++)
		if (refs_vrules[i].minor == vkey)
			return &refs_vrules[i];
	return NULL;
}

static const struct {
	u32 flags;
	enum refs_acls cls;
	u8 vers;
} refs_cflags[] = {
	{ REFS_CF_DATA, REFS_ACLS_DATA, VER34 | VER37 | VER314 },
	{ REFS_CF_EMPTY, REFS_ACLS_DATA, VER37 | VER314 },
	{ REFS_CF_FULL, REFS_ACLS_DATA, VER37 | VER314 },
	{ REFS_CF_META, REFS_ACLS_META, VER34 | VER37 | VER314 },
	{ REFS_CF_FULL | REFS_CF_META, REFS_ACLS_META, VER37 | VER314 },
	{ REFS_CF_OWN20, REFS_ACLS_OWN20, VER34 | VER37 | VER314 },
	{ REFS_CF_FULL | REFS_CF_OWN20, REFS_ACLS_OWN20, VER37 | VER314 },
};

static const char * const refs_acls_names[REFS_ACLS_COUNT] = {
	[REFS_ACLS_UNKNOWN] = "unknown",
	[REFS_ACLS_META] = "metadata",
	[REFS_ACLS_OWN20] = "table 0x20 range",
	[REFS_ACLS_OWN22] = "table 0x22 range",
	[REFS_ACLS_LOG] = "log",
	[REFS_ACLS_TAIL] = "last container",
	[REFS_ACLS_DATA] = "data",
	[REFS_ACLS_RESERVED] = "reserved",
	[REFS_ACLS_BAND] = "metadata run",
	[REFS_ACLS_IDLE] = "not used by the writer",
};

/**
 * refs_acls_name() - the name of a class, for messages
 * @cls: the class
 *
 * Return: a short text.
 */
const char *refs_acls_name(enum refs_acls cls)
{
	if ((unsigned int)cls >= REFS_ACLS_COUNT)
		return refs_acls_names[REFS_ACLS_UNKNOWN];
	return refs_acls_names[cls];
}

enum refs_orel {
	REFS_OREL_NONE,
	REFS_OREL_IN,		/* the container lies inside a row's range */
	REFS_OREL_PARTIAL	/* a row overlaps without containing it */
};

/*
 * How the rows of table 0x20 or 0x22 relate to a container: the rows that
 * cover it together own it (table 0x20's 64 MiB range is in two rows,
 * F-WR-017); a small row inside the container (the 12 cluster row of table
 * 0x22 at 0x24, less than a quarter container, H) does not matter; any
 * other overlap is odd
 */
static enum refs_orel owner_rel(const struct refs_alloc *al, enum refs_atab tbl,
				const struct refs_acont *c)
{
	const struct refs_atable *t = &al->t[tbl];
	u64 cend = c->start + c->len, cur = c->start;
	u64 small = al->cont_clusters / 4;
	bool broken = false, other = false;
	u32 i;

	for (i = refs_atable_lower(t, c->start);
	     i < t->n && t->rows[i].start < cend; i++) {
		u64 rend = t->rows[i].start + t->rows[i].len;

		if (!broken && t->rows[i].start <= cur)
			cur = rend > cur ? rend : cur;
		else
			broken = true;
		if (!(t->rows[i].start >= c->start && rend <= cend &&
		      t->rows[i].len < small))
			other = true;
	}
	if (!broken && cur >= cend)
		return REFS_OREL_IN;
	return other ? REFS_OREL_PARTIAL : REFS_OREL_NONE;
}

/* Does any row of table @tbl lie in the container's range */
static bool rows_touch(const struct refs_alloc *al, enum refs_atab tbl,
		       const struct refs_acont *c)
{
	const struct refs_atable *t = &al->t[tbl];
	u32 i = refs_atable_lower(t, c->start);

	return i < t->n && t->rows[i].start < c->start + c->len;
}

/* A flags 0x6 row of table 0x21 in the container's range (F-WR-130) */
static bool reserve_row(const struct refs_alloc *al, const struct refs_acont *c)
{
	const struct refs_atable *t = &al->t[REFS_AT_MEDIUM];
	u64 end = c->start + c->len;
	u32 i;

	for (i = refs_atable_lower(t, c->start);
	     i < t->n && t->rows[i].start < end; i++)
		if (t->rows[i].pinned)
			return true;
	return false;
}

/*
 * 3.1 to 3.3 (spec 046 FR-014 to FR-017, F-WR-103, F-WR-130): the state
 * words are 0x0000, 0x0001, 0x0200, 0x0201 and on 3.3 0x0040, and they say
 * what format put there, never what a write does. The class comes from the
 * rows: a container with rows of table 0x20 or 0x22 holds metadata runs;
 * the log by its area; reserved by 0x0040 or a flags 0x6 row; data from
 * the data start of the summary on, in state 0 only; everything else is
 * left alone.
 */
static enum refs_acls old_class(const struct refs_alloc *al,
				const struct refs_acont *c)
{
	bool log, tail, band;

	if (c->flags != REFS_CF_DATA && c->flags != REFS_CF_META &&
	    c->flags != REFS_CF_OWN20 && c->flags != REFS_CF_OWN20_MIXED &&
	    !(c->flags == REFS_CF_RESERVE40 && al->vkey == 3))
		return REFS_ACLS_UNKNOWN;
	log = al->fixed.have_log && c->start < al->fixed.log_end &&
	      al->fixed.log_start < c->start + c->len;
	tail = al->clusters && c->start <= al->clusters - 1 &&
	       al->clusters - 1 < c->start + c->len;
	band = rows_touch(al, REFS_AT_CONTAINER, c) ||
	       rows_touch(al, REFS_AT_SMALL, c);
	if (c->flags == REFS_CF_RESERVE40)
		return log || band || tail ? REFS_ACLS_UNKNOWN :
		       REFS_ACLS_RESERVED;
	if (log)
		return band || c->flags != REFS_CF_META ? REFS_ACLS_UNKNOWN :
		       REFS_ACLS_LOG;
	if (band)
		return REFS_ACLS_BAND;
	if (c->flags == REFS_CF_OWN20 || c->flags == REFS_CF_OWN20_MIXED)
		return REFS_ACLS_UNKNOWN;
	if (tail)
		return REFS_ACLS_TAIL;
	if (reserve_row(al, c))
		return REFS_ACLS_RESERVED;
	if (c->flags == REFS_CF_DATA && al->data_start &&
	    c->start >= al->data_start)
		return REFS_ACLS_DATA;
	return REFS_ACLS_IDLE;
}

/**
 * refs_alloc_class() - what a container may be used for
 * @al: the allocator (tables, log area, volume size)
 * @c: the container
 *
 * F-WR-042 and F-WR-041: the state word and the key ranges decide together.
 * The word alone cannot tell a metadata container from the range of table
 * 0x22, the log or the last container, which all carry 0x0001.
 *
 * 3.1 to 3.3: old_class().
 *
 * Return: the class; REFS_ACLS_UNKNOWN for anything the facts do not
 * describe.
 */
enum refs_acls refs_alloc_class(const struct refs_alloc *al,
				const struct refs_acont *c)
{
	u8 ver = al->vkey == 4 ? VER34 : al->vkey == 7 ? VER37 : VER314;
	const struct refs_ver_rules *vr = refs_ver_rules(al->vkey);
	enum refs_acls cls = REFS_ACLS_UNKNOWN;
	enum refs_orel r20, r22;
	bool log, tail;
	u32 i;

	if (!vr)
		return REFS_ACLS_UNKNOWN;
	if (vr->old)
		return old_class(al, c);
	if (c->flags & (REFS_CF_RESERVE40 | REFS_CF_RESERVE400))
		return REFS_ACLS_RESERVED;
	/*
	 * a row beyond the volume's containers (IDs 2 to 1 + clusters /
	 * container clusters, a last partial container counted), added by
	 * compaction (F-CONT-017): never allocated from (spec 053 FR-004)
	 */
	if (al->cont_clusters && al->clusters &&
	    c->id > 1 + (al->clusters + al->cont_clusters - 1) /
			al->cont_clusters)
		return REFS_ACLS_RESERVED;
	for (i = 0; i < ARRAY_SIZE(refs_cflags); i++)
		if (refs_cflags[i].flags == c->flags && (refs_cflags[i].vers & ver))
			cls = refs_cflags[i].cls;
	if (cls == REFS_ACLS_UNKNOWN)
		return cls;
	r20 = owner_rel(al, REFS_AT_CONTAINER, c);
	r22 = owner_rel(al, REFS_AT_SMALL, c);
	log = al->fixed.have_log && c->start < al->fixed.log_end &&
	      al->fixed.log_start < c->start + c->len;
	tail = al->clusters && c->start <= al->clusters - 1 &&
	       al->clusters - 1 < c->start + c->len;
	if (cls == REFS_ACLS_OWN20)
		return r20 == REFS_OREL_IN && r22 == REFS_OREL_NONE && !log &&
		       !tail ? REFS_ACLS_OWN20 : REFS_ACLS_UNKNOWN;
	if (r20 != REFS_OREL_NONE)
		return REFS_ACLS_UNKNOWN;
	if (cls == REFS_ACLS_DATA)
		return r22 == REFS_OREL_NONE && !log && !tail ?
		       REFS_ACLS_DATA : REFS_ACLS_UNKNOWN;
	/* the state 0x0001 and 0x4001 */
	if (r22 == REFS_OREL_PARTIAL)
		return REFS_ACLS_UNKNOWN;
	if (log)
		return r22 == REFS_OREL_NONE ? REFS_ACLS_LOG :
		       REFS_ACLS_UNKNOWN;
	if (r22 == REFS_OREL_IN)
		return tail ? REFS_ACLS_UNKNOWN : REFS_ACLS_OWN22;
	return tail ? REFS_ACLS_TAIL : REFS_ACLS_META;
}

/**
 * refs_alloc_data_state() - the state word a data container gets from its
 *	bitmap (3.7, 3.14)
 * @al: the allocator
 * @k: index of the container in @al->cont
 * @state: the state word: 0x2000 when table 0x21 has every cluster of the
 *	container free, 0x4000 when it has none free, else 0 (F-WR-078 writer
 *	rule: "set 0x2000 or 0x4000 only exactly from the bitmap"; F-WR-100:
 *	the states Windows leaves after every step)
 *
 * A metadata container or the last one that is marked full (0x4001) and has
 * free clusters again goes back to 0x0001 (F-WR-100). The mark is never set
 * here.
 *
 * Return: true for a container of class DATA on 3.7 or 3.14 (its state is
 * one of 0x0000, 0x2000 and 0x4000, F-WR-042), and for one whose 0x4001 has
 * to go; false otherwise, @state
 * untouched: 3.4 keeps 0x0000 throughout (F-WR-100), 3.1 to 3.3 never
 * change a state word (F-WR-130) and other classes keep their word.
 */
bool refs_alloc_data_state(const struct refs_alloc *al, u32 k, u32 *state)
{
	const struct refs_ver_rules *vr = refs_ver_rules(al->vkey);
	const struct refs_acont *c;
	enum refs_acls cls;
	u64 alloc;

	if (!vr || !vr->data_states || k >= al->ncont)
		return false;
	c = &al->cont[k];
	cls = refs_alloc_class(al, c);
	if (cls == REFS_ACLS_META || cls == REFS_ACLS_TAIL) {
		if (c->flags != (REFS_CF_FULL | REFS_CF_META) ||
		    refs_alloc_cont_alloc(al, c->start, c->len) == c->len)
			return false;
		*state = REFS_CF_META;
		return true;
	}
	if (cls != REFS_ACLS_DATA)
		return false;
	alloc = refs_alloc_cont_alloc(al, c->start, c->len);
	*state = !alloc ? REFS_CF_EMPTY : alloc == c->len ? REFS_CF_FULL :
							   REFS_CF_DATA;
	return true;
}

static enum refs_acls kind_class(enum refs_walloc_kind k)
{
	switch (k) {
	case REFS_WA_PAGE:
		return REFS_ACLS_META;
	case REFS_WA_PAGE_ALLOC:
		return REFS_ACLS_OWN20;
	case REFS_WA_PAGE_CONT:
		return REFS_ACLS_OWN22;
	default:
		return REFS_ACLS_DATA;
	}
}

static enum refs_atab kind_table(enum refs_walloc_kind k)
{
	switch (k) {
	case REFS_WA_PAGE_ALLOC:
		return REFS_AT_CONTAINER;
	case REFS_WA_PAGE_CONT:
		return REFS_AT_SMALL;
	default:
		return REFS_AT_MEDIUM;
	}
}

/*
 * 3.1 to 3.3: may kind @k be taken in container @c of class @cls. Pages of
 * tables 0x20 and 0x22 (the container table) from the rows of their own
 * table inside the metadata runs (where they go once the runs are full is
 * open, W-7: refs_alloc_find() refuses); ordinary pages first in the free
 * tail of container 0, then in the free containers in ascending real
 * order, sharing them with data: the metadata runs' containers, those
 * below the data start (control blocks, checkpoints) and the data
 * containers alike, never a reserved one (state 0x0040 or a flags 0x6
 * row), the log's or the last; a full one is passed by the first fit
 * (F-WR-130 "Metadata space", answered 2026-12-14, V: EXP-842 to 844);
 * data in the data containers
 */
static bool old_take_ok(const struct refs_acont *c, enum refs_acls cls,
			enum refs_walloc_kind k)
{
	switch (k) {
	case REFS_WA_PAGE:
		return cls == REFS_ACLS_BAND || cls == REFS_ACLS_IDLE ||
		       cls == REFS_ACLS_DATA;
	case REFS_WA_PAGE_ALLOC:
	case REFS_WA_PAGE_CONT:
		return cls == REFS_ACLS_BAND;
	default:
		return cls == REFS_ACLS_DATA;
	}
}

/* May kind @k be taken in container @c (of class @cls) */
static bool take_ok(const struct refs_alloc *al, const struct refs_acont *c,
		    enum refs_acls cls, enum refs_walloc_kind k)
{
	const struct refs_ver_rules *vr = refs_ver_rules(al->vkey);

	/*
	 * 3.1 to 3.3: past container 0 only with al->next_meta (W-7, set at
	 * the open; cleared only by the tests of the old rule)
	 */
	if (vr && vr->old)
		return old_take_ok(c, cls, k) &&
		       (k != REFS_WA_PAGE || al->next_meta ||
			(cls == REFS_ACLS_BAND && c->start == 0));
	/* a page may go into a data container (F-WR-117) */
	return cls == kind_class(k) || (k == REFS_WA_PAGE && al->next_meta &&
					cls == REFS_ACLS_DATA);
}

/*
 * 3.1 to 3.3: the table a run is freed in. Every cluster inside a row of
 * table 0x20 or 0x22 belongs to that table (F-WR-125 Q-110 (3), F-WR-103),
 * whatever page it holds (format puts pages of other tables there); every
 * other cluster belongs to table 0x21. A run that is not wholly in one is
 * refused. The other versions: the kind's table (F-WR-017).
 */
static int free_table(const struct refs_alloc *al, enum refs_walloc_kind k,
		      u64 lcn, u32 n, enum refs_atab *tbl)
{
	const struct refs_ver_rules *vr = refs_ver_rules(al->vkey);
	static const enum refs_atab bands[] = {
		REFS_AT_CONTAINER, REFS_AT_SMALL
	};
	u32 b;

	*tbl = kind_table(k);
	if (!vr || !vr->old)
		return 0;
	for (b = 0; b < ARRAY_SIZE(bands); b++) {
		const struct refs_atable *t = &al->t[bands[b]];
		int i = refs_atable_lookup(t, lcn);
		u32 j = refs_atable_lower(t, lcn);

		if (i >= 0) {
			if (k == REFS_WA_DATA ||
			    lcn + n > t->rows[i].start + t->rows[i].len)
				return -EINVAL;
			*tbl = bands[b];
			return 0;
		}
		if (j < t->n && t->rows[j].start < lcn + n)
			return -EINVAL;
	}
	*tbl = REFS_AT_MEDIUM;
	return 0;
}

/* The container that holds a whole run; NULL when none does */
static const struct refs_acont *cont_of(const struct refs_alloc *al, u64 lcn,
					u64 n)
{
	u32 lo = 0, hi = al->ncont;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;
		const struct refs_acont *c = &al->cont[mid];

		if (c->start + c->len <= lcn)
			lo = mid + 1;
		else if (c->start > lcn)
			hi = mid;
		else
			return lcn + n <= c->start + c->len ? c : NULL;
	}
	return NULL;
}

/*
 * First fit in one row from @from. A long all-free row without bitmap (the
 * rest of the volume, F-WR-034) offers its container-sized pieces: the
 * allocation splits it (refs_atable_set()); a run never crosses a piece.
 */
static int row_run(struct refs_alloc *al, const struct refs_arow *r, u32 n,
		   u64 from, u64 *at)
{
	u64 bmax = refs_arow_bmax(r);

	if (r->bm || !r->free || r->len <= bmax)
		return refs_arow_find_run(r, n, from, at);
	if (r->pinned)
		return -EPERM;
	if (r->start % bmax || r->len % bmax) {
		al->why = REFS_AQ_LONG_ROW;
		return -EOPNOTSUPP;
	}
	if (from < r->start)
		from = r->start;
	if (from / bmax != (from + n - 1) / bmax)
		from = (from / bmax + 1) * bmax;
	if (from + n > r->start + r->len)
		return -ENOSPC;
	*at = from;
	return 0;
}

/* First fit of @n clusters inside one container, table @tbl */
static int find_in(struct refs_alloc *al, const struct refs_acont *c,
		   enum refs_atab tbl, u32 n, u64 *lcn)
{
	const struct refs_atable *t = &al->t[tbl];
	u64 cend = c->start + c->len;
	u32 i;

	for (i = refs_atable_lower(t, c->start);
	     i < t->n && t->rows[i].start < cend; i++) {
		const struct refs_arow *r = &t->rows[i];
		u64 from = r->start > c->start ? r->start : c->start;

		while (from < cend) {
			u64 at, e1 = 0, e2 = 0, e3 = 0;
			bool h, x;
			int ret = row_run(al, r, n, from, &at);

			if (ret == -ENOSPC || ret == -EPERM)
				break;
			if (ret)
				return ret;
			if (at + n > cend)
				break;
			h = refs_hold_overlaps(&al->hold, at, n, &e1);
			x = refs_fixed_overlaps(&al->fixed, at, n, &e2);
			if (refs_hold_overlaps(&al->deny, at, n, &e3)) {
				h = true;
				e1 = e1 > e3 ? e1 : e3;
			}
			if (h || x) {
				from = e1 > e2 ? e1 : e2;
				continue;
			}
			*lcn = at;
			return 0;
		}
	}
	return -ENOSPC;
}

/**
 * refs_alloc_find() - first fit for a place, without taking it
 * @al: the allocator
 * @k: what the place is for; decides the class and the table
 * @n: clusters, consecutive
 * @lcn: the real start found
 *
 * The lowest run of @n free clusters in the first container of the class
 * that has one, never across a container end, never on the hold list or in
 * the fixed set, never in a pinned row (F-WR-041, F-WR-042). Pages: see the
 * file comment for what happens when the first metadata container is full.
 *
 * Return: 0; -ENOSPC when none is left; -EOPNOTSUPP with al->why for the
 * two open questions; -EINVAL for @n of 0 or a bad kind.
 */
int refs_alloc_find(struct refs_alloc *al, enum refs_walloc_kind k, u32 n,
		    u64 *lcn)
{
	enum refs_atab tbl;
	u32 i;
	int ret;

	al->why = REFS_AQ_NONE;
	if (!n || !refs_walloc_kind_valid(k))
		return -EINVAL;
	tbl = kind_table(k);
	for (i = 0; i < al->ncont; i++) {
		const struct refs_acont *c = &al->cont[i];
		enum refs_acls cls = refs_alloc_class(al, c);

		/*
		 * F-WR-117: pages go on into the next table 0x21 row in key
		 * order that has room, a data container included (the first
		 * container of the all-free run row splits as any first take
		 * does, its state word follows its bitmap at the commit)
		 */
		if (!take_ok(al, c, cls, k))
			continue;
		ret = find_in(al, c, tbl, n, lcn);
		if (!ret)
			return 0;
		if (ret != -ENOSPC)
			return ret;
		if (k == REFS_WA_PAGE && !al->next_meta) {
			/* 3.1 to 3.3: container 0 only (refs_alloc_open()) */
			if (refs_ver_rules(al->vkey) &&
			    refs_ver_rules(al->vkey)->old) {
				al->why = REFS_AQ_META_CONT0;
				refs_log_ratelimited(REFS_LOG_WARN,
						     "refs: no room for a page (ENOSPC): %s",
						     refs_alloc_qtext(al->why));
				return -ENOSPC;
			}
			/* without F-WR-117's rule: stop at the first one */
			al->why = REFS_AQ_NEXT_META;
			return -EOPNOTSUPP;
		}
	}
	/*
	 * 3.1 to 3.3: where pages of tables 0x20 and 0x22 go once their runs
	 * are full is open (F-WR-130 "Metadata space", W-7)
	 */
	if (refs_ver_rules(al->vkey) && refs_ver_rules(al->vkey)->old &&
	    (k == REFS_WA_PAGE_ALLOC || k == REFS_WA_PAGE_CONT)) {
		al->why = REFS_AQ_RUNS_FULL;
		return -EOPNOTSUPP;
	}
	return -ENOSPC;
}

/**
 * refs_alloc_meta_room() - pages the first metadata container still holds
 * @al: the allocator
 * @n: clusters per page
 * @want: stop counting at this many pages
 *
 * Without Windows' rule for the next metadata container (al->next_meta,
 * Q-097 (1)) a page take fails once the first one is full, after the
 * change began (refs_alloc_find()); the writers ask this before a change
 * that adds data or names, so that it is refused before anything changes.
 * Counts the free runs of @n clusters as refs_alloc_find() takes them
 * (not held, not fixed, not pinned), at most @want; on 3.1 to 3.3 those of
 * container 0 (al->meta_cont0).
 *
 * Return: pages, at most @want; @want when the next container's rule is
 * known (the budget then covers it).
 */
u64 refs_alloc_meta_room(struct refs_alloc *al, u32 n, u64 want)
{
	const struct refs_atable *t = &al->t[kind_table(REFS_WA_PAGE)];
	u64 got = 0;
	u32 i, j;

	if (al->next_meta || !n)
		return want;
	for (j = 0; j < al->ncont; j++) {
		const struct refs_acont *c = &al->cont[j];
		u64 cend = c->start + c->len;

		if (!take_ok(al, c, refs_alloc_class(al, c), REFS_WA_PAGE))
			continue;
		for (i = refs_atable_lower(t, c->start);
		     i < t->n && t->rows[i].start < cend && got < want; i++) {
			const struct refs_arow *r = &t->rows[i];
			u64 from = r->start > c->start ? r->start : c->start;

			while (from < cend && got < want) {
				u64 at, e1 = 0, e2 = 0, e3 = 0;
				bool h, x;

				if (row_run(al, r, n, from, &at) ||
				    at + n > cend)
					break;
				h = refs_hold_overlaps(&al->hold, at, n, &e1);
				x = refs_fixed_overlaps(&al->fixed, at, n, &e2);
				if (refs_hold_overlaps(&al->deny, at, n, &e3)) {
					h = true;
					e1 = e1 > e3 ? e1 : e3;
				}
				if (h || x) {
					from = e1 > e2 ? e1 : e2;
					continue;
				}
				got++;
				from = at + n;
			}
		}
		break;	/* the first metadata container only */
	}
	al->why = REFS_AQ_NONE;
	return got;
}

/**
 * refs_alloc_virt() - the virtual start of a real run
 * @al: the allocator, with its container rows
 * @k: the kind of place; a real-addressed kind keeps the number
 * @lcn: real first cluster
 * @n: clusters
 * @vlcn: the virtual start (F-CONT-011: container ID * 2n + offset)
 *
 * Return: 0; -ENOENT when no container holds the whole run (a run that
 * crosses a container end is refused too).
 */
int refs_alloc_virt(const struct refs_alloc *al, enum refs_walloc_kind k,
		    u64 lcn, u32 n, u64 *vlcn)
{
	const struct refs_acont *c;
	u64 v;

	if (!n || !refs_walloc_kind_valid(k))
		return -EINVAL;
	if (refs_walloc_kind_real(k)) {
		*vlcn = lcn;
		return 0;
	}
	c = cont_of(al, lcn, n);
	if (!c || !al->cont_clusters)
		return -ENOENT;
	if (check_mul_overflow(c->id, 2 * al->cont_clusters, &v) ||
	    check_add_overflow(v, lcn - c->start, &v))
		return -ENOENT;
	*vlcn = v;
	return 0;
}

/* Open the transaction when none is; @mine tells that this call did */
static int txn_enter(struct refs_alloc *al, bool *mine)
{
	int ret;

	*mine = false;
	if (al->txn.active)
		return 0;
	ret = refs_atxn_open(al, true);
	if (!ret)
		*mine = true;
	return ret;
}

/*
 * The held clusters that are free in the bitmap: those the free count
 * holds. A run the log replay holds may still be allocated (@held_used).
 */
static u64 held_free(const struct refs_alloc *al)
{
	u64 held = refs_hold_clusters(&al->hold);

	return held > al->held_used ? held - al->held_used : 0;
}

/*
 * The reserve is untouchable for data and pages alike (F-WR-042, F-WR-096):
 * a take from table 0x21 needs n <= free count - Total Reserved - held
 * (the held clusters that the free count holds, held_free()).
 * A page take is credited with the clusters this transaction freed (held,
 * so not in the free count): only net growth of pages is refused, a
 * delete's copy-on-write pages on a full volume are not. A data take gets
 * no credit: the freed clusters stay held, so data that replaced them would
 * come out of the reserve.
 * Without a summary area the reserve is not known and not enforced (only
 * synthetic volumes have none).
 */
static int reserve_guard(struct refs_alloc *al, enum refs_walloc_kind k, u32 n)
{
	u64 res;
	s64 avail;
	int ret;

	if (k != REFS_WA_PAGE && k != REFS_WA_DATA)
		return 0;
	ret = refs_alloc_reserve(al, &res);
	if (ret == -ENODATA)
		return 0;
	if (ret) {
		al->why = REFS_AQ_RESERVE;
		return ret;
	}
	/*
	 * net growth of pages only: the clusters this transaction freed
	 * credit a page take; the figure is signed, earlier takes of this
	 * transaction may have used more than the budget the credit made room
	 * for
	 */
	avail = (s64)(al->sum[REFS_AT_MEDIUM].free - res - held_free(al));
	if (k == REFS_WA_PAGE)
		avail += (s64)al->txn.freed;
	/* the writer's margin: only deletes, renames, truncates (037 FR-015) */
	if (!al->margin_open)
		avail -= (s64)al->margin;
	return (s64)n > avail ? -ENOSPC : 0;
}

/**
 * refs_alloc_take_at() - take a given run
 * @al: the allocator
 * @k: what the place is for
 * @lcn: real first cluster
 * @n: clusters
 * @out: the place, with its virtual start
 *
 * For callers that choose the run themselves and for refs_alloc_take().
 * Guards: the run lies in one container of the class the kind allows
 * (FR-007), not in the fixed set, not on the hold list, not in a pinned
 * row, and every cluster is free. A failed call changes nothing.
 *
 * Return: 0; -EROFS while the hold is not known; -EINVAL for a wrong class,
 * the fixed set or a cluster already allocated; -EBUSY for a held cluster;
 * -EPERM for a pinned row; -ENOENT when no container holds the run;
 * -ENOSPC when the take would dig into the reserve (pages and data,
 * F-WR-042); the errors of refs_atable_set().
 */
int refs_alloc_take_at(struct refs_alloc *al, enum refs_walloc_kind k,
		       u64 lcn, u32 n, struct refs_walloc_place *out)
{
	const struct refs_acont *c;
	struct refs_walloc_place pl;
	enum refs_acls cls;
	bool mine;
	int ret;

	al->why = REFS_AQ_NONE;
	if (!n || !refs_walloc_kind_valid(k))
		return -EINVAL;
	if (al->poisoned)
		return -EIO;
	if (al->hold_unknown || al->no_log)
		return -EROFS;
	if (al->clusters && (lcn >= al->clusters || n > al->clusters - lcn))
		return -ERANGE;
	c = cont_of(al, lcn, n);
	if (!c)
		return -ENOENT;
	cls = refs_alloc_class(al, c);
	if (!take_ok(al, c, cls, k))
		return -EINVAL;
	if (refs_fixed_overlaps(&al->fixed, lcn, n, NULL))
		return -EINVAL;
	if (refs_hold_overlaps(&al->hold, lcn, n, NULL) ||
	    refs_hold_overlaps(&al->deny, lcn, n, NULL))
		return -EBUSY;
	ret = reserve_guard(al, k, n);
	if (ret)
		return ret;
	ret = refs_alloc_virt(al, k, lcn, n, &pl.vlcn);
	if (ret)
		return ret;
	pl.lcn = lcn;
	pl.n = n;
	ret = txn_enter(al, &mine);
	if (ret)
		return ret;
	ret = refs_atable_set(al, kind_table(k), lcn, n, k != REFS_WA_DATA);
	if (ret) {
		if (mine)
			refs_alloc_abort(al);
		return ret;
	}
	if (out)
		*out = pl;
	return 0;
}

/**
 * refs_alloc_take() - find and take a place (the take op of 030)
 * @al: the allocator
 * @k: what the place is for
 * @n: clusters, consecutive
 * @out: the place
 *
 * Return: as refs_alloc_find() and refs_alloc_take_at(); -EROFS while the
 * allocator cannot protect the fallback checkpoint.
 */
int refs_alloc_take(struct refs_alloc *al, enum refs_walloc_kind k, u32 n,
		    struct refs_walloc_place *out)
{
	u64 lcn;
	int ret;

	if (al->poisoned)
		return -EIO;
	if (al->hold_unknown || al->no_log)
		return -EROFS;
	ret = refs_alloc_find(al, k, n, &lcn);
	if (ret)
		return ret;
	return refs_alloc_take_at(al, k, lcn, n, out);
}

/* May a run of kind @k be freed in a container of class @cls */
static bool free_class_ok(const struct refs_alloc *al,
			  enum refs_walloc_kind k, enum refs_acls cls)
{
	const struct refs_ver_rules *vr = refs_ver_rules(al->vkey);

	/*
	 * 3.1 to 3.3: Windows puts pages and data where its allocator finds
	 * room (the lab images hold data in a checkpoint's container and
	 * pages in data containers), so a free is allowed wherever the run
	 * is not the log, reserved or of an unknown state; free_table()
	 * picks the table
	 */
	if (vr && vr->old)
		return cls != REFS_ACLS_LOG && cls != REFS_ACLS_RESERVED &&
		       cls != REFS_ACLS_UNKNOWN;
	/*
	 * Windows uses the last container too when the others are full (file
	 * data seen on 3.14); the backup superblocks there are in the fixed set
	 */
	if (cls == REFS_ACLS_TAIL)
		return k == REFS_WA_DATA || k == REFS_WA_PAGE;
	if (k == REFS_WA_DATA)
		return cls == REFS_ACLS_DATA || cls == REFS_ACLS_META;
	/* pages may sit in a data container too (F-WR-117) */
	if (k == REFS_WA_PAGE && al->next_meta && cls == REFS_ACLS_DATA)
		return true;
	return cls == kind_class(k);
}

/**
 * refs_alloc_free_at() - give a place back (the free_at op of 030)
 * @al: the allocator
 * @k: what the place was for: it must equal the kind the run was taken
 *	with (+0x16 of a table 0x21 row on 3.7 and 3.14 follows the kind, and
 *	the allocator cannot detect a mismatch)
 * @lcn: real first cluster
 * @n: clusters
 *
 * The bits clear at once; the run goes on the hold list with the sequence
 * of the transaction in progress unless this transaction took it itself.
 * Guards: not the fixed set (the live container table pages at 0x24 on
 * 3.7 clear in table 0x22 only), the class the kind allows, every cluster
 * allocated. A failed call changes nothing.
 *
 * Return: 0; -EINVAL for a double free, the fixed set or a wrong class;
 * -EPERM for a pinned row; -ENOENT when no container holds the run;
 * -EOPNOTSUPP (REFS_AQ_FREE_USED, REFS_AQ_FREE_ROWLESS) when the row cannot
 * be turned back into a bitmap row; -ENOMEM.
 */
int refs_alloc_free_at(struct refs_alloc *al, enum refs_walloc_kind k,
		       u64 lcn, u32 n)
{
	const struct refs_acont *c;
	bool mine, took = false, area24 = false;
	enum refs_atab tbl;
	u32 mark;
	int ret;

	al->why = REFS_AQ_NONE;
	if (!n || !refs_walloc_kind_valid(k))
		return -EINVAL;
	if (al->poisoned)
		return -EIO;
	if (al->no_log)
		return -EROFS;
	if (al->clusters && (lcn >= al->clusters || n > al->clusters - lcn))
		return -ERANGE;
	if (k == REFS_WA_PAGE_CONT && al->fixed.dual) {
		const struct refs_arun *a = &al->fixed.part[REFS_FP_AREA24];

		area24 = lcn >= a->start && lcn + n <= a->start + a->len;
	}
	if (!area24) {
		if (refs_fixed_overlaps(&al->fixed, lcn, n, NULL))
			return -EINVAL;
		c = cont_of(al, lcn, n);
		if (!c)
			return -ENOENT;
		if (!free_class_ok(al, k, refs_alloc_class(al, c)))
			return -EINVAL;
	}
	/* a held cluster has its bit clear: freeing it again is a double free */
	if (refs_hold_overlaps(&al->hold, lcn, n, NULL))
		return -EINVAL;
	ret = free_table(al, k, lcn, n, &tbl);
	if (ret)
		return ret;
	took = refs_atxn_took(al, tbl, lcn, n);
	ret = txn_enter(al, &mine);
	if (ret)
		return ret;
	mark = refs_atxn_mark(al);
	/*
	 * The hold entry first, with room for it: the log and the list cannot
	 * overflow later, and a failed clear rolls it back to the mark
	 */
	ret = refs_hold_reserve(&al->hold, 2);
	if (!ret && !took) {
		ret = refs_atxn_push_hold(&al->txn, lcn, n);
		if (!ret)
			ret = refs_hold_insert(&al->hold, lcn, n, al->seq + 1);
	}
	if (!ret)
		ret = refs_atable_clear(al, tbl, lcn, n, k != REFS_WA_DATA);
	if (ret) {
		refs_atxn_rollback(al, mark);
		if (mine)
			refs_alloc_abort(al);
		return ret;
	}
	if (!took && tbl == REFS_AT_MEDIUM)
		al->txn.freed += n;
	return 0;
}

/**
 * refs_alloc_can_reuse() - is a cluster off the hold list
 * @al: the allocator
 * @lcn: a cluster
 *
 * Return: false while the hold covers @lcn (F-WR-021).
 */
bool refs_alloc_can_reuse(const struct refs_alloc *al, u64 lcn)
{
	return !refs_hold_overlaps(&al->hold, lcn, 1, NULL);
}

/**
 * refs_alloc_checkpointed() - the commit's checkpoint is written
 * @al: the allocator
 *
 * Called after the checkpoint write succeeded and before the flush that
 * makes it durable. Keeps the open transaction's changes (abort no longer
 * undoes them; a later free of a run this transaction took is held) and
 * counts the checkpoint; the hold is not touched, refs_alloc_durable()
 * releases it once the checkpoint is durable.
 */
void refs_alloc_checkpointed(struct refs_alloc *al)
{
	if (al->poisoned)
		return;
	if (al->txn.active)
		refs_alloc_commit(al);
	al->seq++;
}

/**
 * refs_alloc_durable() - a checkpoint of this session is durable
 * @al: the allocator
 *
 * Called after the flush that follows the checkpoint write, once per
 * checkpoint and in order. Releases the runs freed by the checkpoint
 * before it or earlier: clusters freed by checkpoint N are available once
 * N + 1 is durable (F-WR-021, F-WR-051). When refs_alloc_checkpointed() did
 * not report the checkpoint (a caller that flushes every checkpoint at
 * once), the open transaction's changes are kept and the checkpoint
 * counted here; otherwise the transaction in progress (the next commit's)
 * stays open. The hold is known again, also after a failed seed at open.
 * The checkpoint clock plays no part: it can jump at a clean dismount
 * (F-WR-022).
 */
void refs_alloc_durable(struct refs_alloc *al)
{
	if (al->poisoned)
		return;
	if (al->dseq == al->seq) {
		if (al->txn.active)
			refs_alloc_commit(al);
		al->seq++;
	}
	al->dseq++;
	al->hold_unknown = false;
	refs_hold_release(&al->hold, al->dseq - 1);
	/* the replay's holds (tag 0) are gone with every release */
	al->held_used = 0;
}

/**
 * refs_alloc_poison() - the allocator no longer matches the volume
 * @al: the allocator
 *
 * A commit failed after its checkpoint write (or a flush failed with a
 * checkpoint pending): the volume holds that checkpoint or the one before,
 * and the in-memory state may be ahead of it. The open transaction is
 * dropped as it is (not rolled back: the checkpoint may be on disk) and
 * every later take, free, begin and settle refuses with -EIO; the volume is
 * opened again to go on.
 */
void refs_alloc_poison(struct refs_alloc *al)
{
	al->poisoned = true;
	if (al->txn.active)
		refs_alloc_commit(al);
}

static int op_take(void *ctx, enum refs_walloc_kind k, u32 n,
		   struct refs_w1x_own *own, struct refs_walloc_place *out)
{
	return refs_alloc_take(ctx, k, n, out);
}

static int op_free_at(void *ctx, enum refs_walloc_kind k, u64 lcn, u32 n,
		      struct refs_w1x_own *own)
{
	return refs_alloc_free_at(ctx, k, lcn, n);
}

static bool op_can_reuse(void *ctx, u64 lcn)
{
	return refs_alloc_can_reuse(ctx, lcn);
}

/* The rows of the three tables become page rewrites: spec 031 Part H */
static int op_settle(void *ctx, struct refs_wtx *tx)
{
	struct refs_alloc *al = ctx;

	if (al->poisoned)
		return -EIO;
	return refs_alloc_settle(al, tx);
}

/* The checksum slots of 3.1 at 4 KiB, from the pages written */
static int op_sealed(void *ctx, struct refs_wtx *tx)
{
	struct refs_alloc *al = ctx;

	if (al->poisoned)
		return -EIO;
	return refs_alloc_cslot_seal(al, tx);
}

static void op_durable(void *ctx, u64 clock_flushed)
{
	refs_alloc_durable(ctx);
}

static void op_abort(void *ctx)
{
	refs_alloc_abort(ctx);
}

static void op_checkpointed(void *ctx)
{
	refs_alloc_checkpointed(ctx);
}

static void op_poison(void *ctx)
{
	refs_alloc_poison(ctx);
}

static int op_status(void *ctx)
{
	const struct refs_alloc *al = ctx;

	return al->poisoned ? -EIO : 0;
}

/**
 * refs_alloc_walloc_ops() - the allocator as the operations of 030
 * @ops: filled; the context pointer of every call is the struct refs_alloc
 */
void refs_alloc_walloc_ops(struct refs_walloc_ops *ops)
{
	ops->take = op_take;
	ops->free_at = op_free_at;
	ops->can_reuse = op_can_reuse;
	ops->settle = op_settle;
	ops->durable = op_durable;
	ops->abort = op_abort;
	ops->checkpointed = op_checkpointed;
	ops->poison = op_poison;
	ops->status = op_status;
	ops->sealed = op_sealed;
}

/**
 * refs_wmargin_pages() - the writer's margin in pages (037 FR-015)
 * @depth: per table a delete or a rename touches (directory tables, the
 *	object table pair, the parent-child table, the allocators, root 6), its
 *	depth: the levels of its tree (1 for a root leaf)
 * @n: entries in @depth
 *
 * REFS_WMARGIN_OPS operations, each (depth + 1) pages for every table it
 * touches (a copy-on-write path and one split), at least
 * REFS_WMARGIN_MIN_PAGES pages (proposal adopted 2026-12-06). Our own
 * policy: the facts state only that Windows refuses metadata growth once
 * the free count is used up (F-WR-042).
 *
 * Return: pages.
 */
u64 refs_wmargin_pages(const u8 *depth, u32 n)
{
	u64 pages = 0;
	u32 i;

	for (i = 0; depth && i < n; i++)
		pages += (u64)depth[i] + 1;
	pages *= REFS_WMARGIN_OPS;
	return pages < REFS_WMARGIN_MIN_PAGES ? REFS_WMARGIN_MIN_PAGES : pages;
}

/**
 * refs_alloc_set_margin() - set the writer's margin
 * @al: the allocator
 * @clusters: the margin in clusters: refs_wmargin_pages() times the
 *	clusters of a page (4 at 4 KiB, 1 at 64 KiB, FR-006); 0 for none
 *
 * Computed at mount (037 FR-015). Page and data takes refuse with -ENOSPC
 * what would cut into it, unless refs_alloc_margin_use() opened it.
 */
void refs_alloc_set_margin(struct refs_alloc *al, u64 clusters)
{
	al->margin = clusters;
}

/**
 * refs_alloc_margin_use() - may the operation in progress use the margin
 * @al: the allocator
 * @open: true for a delete, a rename or a truncate (037 FR-015, 038
 *	FR-014); false again when it is done
 */
void refs_alloc_margin_use(struct refs_alloc *al, bool open)
{
	al->margin_open = open;
}

/**
 * refs_alloc_free_avail() - the free space statfs reports (037 FR-015)
 * @al: the allocator
 *
 * The free space of the data containers, but not more than Windows shows: the
 * free count less Total Reserved (F-WR-042, F-WR-096), of which more lies in
 * the data containers the smaller the volume is (64 MiB at 2 GiB). Held
 * clusters and the writer's margin are left out of both, so that this is 0
 * where refs_alloc_budget() has nothing left.
 *
 * Return: clusters.
 */
u64 refs_alloc_free_avail(const struct refs_alloc *al)
{
	u64 free = al->sum[REFS_AT_MEDIUM].free;
	u64 f = refs_alloc_free_data(al);
	u64 out = 0;

	/* without a known reserve nothing enforces one: reserve_guard() */
	if (!refs_alloc_reserve(al, &out)) {
		out += held_free(al);
		free = free > out ? free - out : 0;
		if (f > free)
			f = free;
	}
	return f > al->margin ? f - al->margin : 0;
}

/**
 * refs_alloc_free_data() - the free space as reported (F-WR-042)
 * @al: the allocator
 *
 * The free clusters of the data containers less the clusters on the hold
 * list inside them; everything else is the reserve. Freed data stays out
 * of the figure until the hold releases it (FR-011).
 *
 * Return: free clusters.
 */
u64 refs_alloc_free_data(const struct refs_alloc *al)
{
	u64 free = 0;
	u32 i;

	for (i = 0; i < al->ncont; i++) {
		const struct refs_acont *c = &al->cont[i];
		u64 f, held;

		if (refs_alloc_class(al, c) != REFS_ACLS_DATA)
			continue;
		/* the rows' free counts, the hold by binary search */
		f = refs_alloc_free_in(al, c->start, c->len);
		held = refs_hold_count(&al->hold, c->start, c->len);
		free += f > held ? f - held : 0;
	}
	/* the deny set's free clusters are never handed out (spec 055) */
	return free > al->deny_free ? free - al->deny_free : 0;
}

/**
 * refs_alloc_set_other() - count the clusters no file data can take
 * @al: the allocator, its tables loaded
 *
 * The length of every container that is not of class DATA, into
 * @al->other_len: at most this much of the free count is outside
 * refs_alloc_free_data().
 */
void refs_alloc_set_other(struct refs_alloc *al)
{
	u32 i;

	al->other_len = 0;
	for (i = 0; i < al->ncont; i++)
		if (refs_alloc_class(al, &al->cont[i]) != REFS_ACLS_DATA)
			al->other_len += al->cont[i].len;
}

/**
 * refs_alloc_set_deny() - count the free clusters of the deny set
 * @al: the allocator, @al->deny filled (refs_wrc_deny())
 *
 * Its clusters keep their state: the writer never takes them and never
 * frees one (a change that would free a flagged cluster is refused, spec
 * 055 FR-005), so the count stays right for the session.
 */
void refs_alloc_set_deny(struct refs_alloc *al)
{
	u32 i;
	u64 k;

	al->deny_free = 0;
	for (i = 0; i < al->deny.n; i++)
		for (k = 0; k < al->deny.runs[i].len; k++)
			if (refs_alloc_is_free(al, al->deny.runs[i].start + k))
				al->deny_free++;
}

/* The row of table @tbl that holds @lcn, or NULL */
static const struct refs_arow *row_of(const struct refs_alloc *al,
				      enum refs_atab tbl, u64 lcn)
{
	int i = refs_atable_lookup(&al->t[tbl], lcn);

	return i < 0 ? NULL : &al->t[tbl].rows[i];
}

static bool row_bit(const struct refs_arow *r, u64 lcn)
{
	u64 b = lcn - r->start;

	return r->bm[b >> 3] & (1u << (b & 7));
}

/**
 * refs_alloc_is_free() - is a cluster free in the tables
 * @al: the allocator
 * @lcn: a cluster
 *
 * F-WR-034: a bit of a table 0x21 bitmap row, or an all-free row, decides.
 * A cluster in a range table 0x21 marks used as a whole (a row without
 * bitmap and free 0, and on 3.4 no row at all) belongs to another owner:
 * the bitmap row of table 0x20 or 0x22 over it decides, and without one the
 * cluster is allocated. On 3.1 to 3.3 every cluster inside a row of table
 * 0x20 or 0x22 belongs to that table, whatever table 0x21 says over it (it
 * marks those runs used as a whole, F-WR-125 Q-110 (3); free_table()): that
 * row decides first, so the hold seed sees the older checkpoint's pages of
 * tables 0x20 and 0x21 that the newest one freed (F-WR-021). The hold list
 * is not looked at (a held cluster is free here).
 *
 * Return: true when free.
 */
bool refs_alloc_is_free(const struct refs_alloc *al, u64 lcn)
{
	static const enum refs_atab own[2] = { REFS_AT_CONTAINER,
					       REFS_AT_SMALL };
	const struct refs_ver_rules *vr = refs_ver_rules(al->vkey);
	const struct refs_arow *r;
	u32 i;

	for (i = 0; vr && vr->old && i < 2; i++) {
		r = row_of(al, own[i], lcn);
		if (r)
			return r->bm ? !row_bit(r, lcn) : r->free != 0;
	}
	r = row_of(al, REFS_AT_MEDIUM, lcn);
	if (r && r->bm)
		return !row_bit(r, lcn);
	if (r && r->free)
		return true;
	for (i = 0; i < 2; i++) {
		r = row_of(al, own[i], lcn);
		if (r)
			return r->bm ? !row_bit(r, lcn) : r->free != 0;
	}
	return false;
}

/**
 * refs_alloc_reserve() - Total Reserved (F-WR-096)
 * @al: the allocator
 * @reserve: the clusters
 *
 * R5 + R6 (table 0x21's summary words +0x28 and +0x30) + the containers
 * with bit 0x40 or 0x400 (summed when the container rows are set; Q-093: the
 * bit 0x400 counts on every version) + 0x20 clusters (4 KiB) or 8 clusters (64 KiB): the figure
 * fsutil shows right after format, measured at every size.
 *
 * Return: 0; -ENODATA without the summary area or the free count;
 * -EOPNOTSUPP at a cluster size the facts do not cover.
 */
int refs_alloc_reserve(const struct refs_alloc *al, u64 *reserve)
{
	const struct refs_aarea *ar = &al->area[REFS_AT_MEDIUM];
	const struct refs_ver_rules *vr = refs_ver_rules(al->vkey);
	u64 res, k;
	u32 i;

	if (ar->len < REFS_AAREA_ZONES || !al->sum[REFS_AT_MEDIUM].have)
		return -ENODATA;
	/*
	 * 3.1 to 3.3 (spec 046 FR-041): F-WR-096's Total Reserved is 3.4 and
	 * later; what is never taken here is the flags 0x6 rows (F-WR-130:
	 * writes never used them, not even out of space)
	 */
	if (vr && vr->old) {
		const struct refs_atable *t = &al->t[REFS_AT_MEDIUM];

		res = 0;
		for (i = 0; i < t->n; i++)
			if (t->rows[i].pinned)
				res += refs_arow_free_clusters(&t->rows[i]);
		*reserve = res;
		return 0;
	}
	if (al->cont_clusters == 0x4000)
		k = 0x20;
	else if (al->cont_clusters == 0x400)
		k = 8;
	else
		return -EOPNOTSUPP;
	res = refs_le64(ar->b + REFS_AAREA_R5) + refs_le64(ar->b + REFS_AAREA_R6) +
	      k + al->reserved;
	*reserve = res;
	return 0;
}

/**
 * refs_alloc_budget() - the clusters pages and data may still take
 * @al: the allocator
 *
 * The free count less Total Reserved and less the clusters on the hold
 * list (F-WR-042, F-WR-051: freed clusters are not free space until
 * released), and less the writer's margin unless the operation may use
 * it (037 FR-015). 0 when the reserve is not known or is not left.
 *
 * Return: clusters.
 */
u64 refs_alloc_budget(const struct refs_alloc *al)
{
	u64 res, held = held_free(al);
	u64 free = al->sum[REFS_AT_MEDIUM].free;
	u64 margin = al->margin_open ? 0 : al->margin;

	if (refs_alloc_reserve(al, &res))
		return 0;
	if (free < res + held + margin)
		return 0;
	return free - res - held - margin;
}
