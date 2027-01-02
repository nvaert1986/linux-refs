/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_alloc.h - the allocator (spec 031): the rows of the three allocator
 * tables 0x20, 0x21 and 0x22 (schema 0xE010) held decoded in memory, the
 * bit operations on them, the undo log of a transaction and the self check.
 *
 * Facts: row layout F-WR-016, ownership F-WR-017, summaries F-WR-018 and
 * F-WR-096, changes F-WR-019 and F-WR-100, invariant F-WR-020, container
 * counters F-WR-078, keyed leaf rows F-BTREE-066. Confidence is marked
 * V (verified), D (read from the driver, not seen checked) and H
 * (inferred) next to every field that is not V.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 */
#ifndef REFS_ALLOC_H
#define REFS_ALLOC_H

#include "refs_page.h"
#include "refs_walloc.h"

/* Row value layout (F-WR-016); the key is the first 0x10 bytes (F-BTREE-066) */
#define REFS_AROW_KEY_LEN	0x10
#define REFS_AROW_FREE_OFF	0x10	/* u16 free clusters */
#define REFS_AROW_FLAGS_OFF	0x12	/* u16 row flags (D) */
#define REFS_AROW_BMOFF_OFF	0x14	/* u8: 0x18 with a bitmap, else 0 */
#define REFS_AROW_FMT_OFF	0x15	/* u8 row format (D) */
#define REFS_AROW_NC_OFF	0x16	/* u16 non-compactible clusters (D) */
#define REFS_AROW_BM_OFF	0x18	/* bitmap, or the end of a row without */
#define REFS_AROW_BMOFF_BITMAP	0x18

/* Row flags +0x12 (F-WR-016, D); 0x4 and 0x8 are H */
#define REFS_AF_BITMAP		0x1	/* the row has a bitmap */
#define REFS_AF_WHOLE		0x2	/* no bitmap, the range in one state */
#define REFS_AF_RESERVE4	0x4	/* reserved range, kind unknown (H) */
#define REFS_AF_RESERVE8	0x8	/* reserved range, kind unknown (H) */

/* The free count saturates here on a row without bitmap (F-WR-016) */
#define REFS_AROW_FREE_MAX	0xFFFF
/*
 * Longest bitmap row when the container size is not known: a bitmap row
 * never covers more than one container (V, F-WR-016), 0x4000 clusters at
 * most, so its free count always fits the u16
 */
#define REFS_AROW_BM_MAX	0x4000
/* +0x16 of a row without bitmap that is all used (V, F-WR-016) */
#define REFS_AROW_NC_USED	0xFFFF

/**
 * enum refs_atab - the three allocator tables, by index in struct
 *	refs_alloc
 * @REFS_AT_CONTAINER: table 0x20 (root 2): pages of tables 0x20 and 0x21
 * @REFS_AT_MEDIUM: table 0x21 (root 1): all other pages, file data, the
 *	fixed structures
 * @REFS_AT_SMALL: table 0x22 (root 12): container table pages
 * @REFS_AT_COUNT: number of tables
 */
enum refs_atab {
	REFS_AT_CONTAINER,
	REFS_AT_MEDIUM,
	REFS_AT_SMALL,
	REFS_AT_COUNT
};

/**
 * enum refs_aq - the open questions behind an -EOPNOTSUPP, see
 *	refs_alloc_qtext()
 * @REFS_AQ_NONE: no question
 * @REFS_AQ_FREE_USED: free into a row without bitmap that is marked used,
 *	of table 0x20 or 0x22 (a table 0x21 row becomes a bitmap row)
 * @REFS_AQ_FREE_ROWLESS: free into a range with no 0x21 row (3.4) whose
 *	container is not known or that another row overlaps
 * @REFS_AQ_LONG_ROW: first allocation in an all-free row without bitmap
 *	that is longer than a bitmap row and not aligned to the container
 *	size (an aligned one is split)
 * @REFS_AQ_NEXT_META: the first metadata container has no room and which
 *	container Windows names next is not known (Q-097 (1), H)
 *	needs a container row change that Windows makes and we do not
 * @REFS_AQ_RUNS_FULL: 3.1 to 3.3: the runs of tables 0x20 and 0x22 are
 *	full; where their pages go next is not known (W-7 of spec 046)
 * @REFS_AQ_META_CONT0: 3.1 to 3.3: the format-time metadata container is
 *	full (@meta_cont0 of &struct refs_alloc) and pages are not placed in
 *	another container (F-WR-130 follow-up, container table +0x50 area
 *	open); the take fails with -ENOSPC
 * @REFS_AQ_RESERVE: the reserve (Total Reserved) is not known at this
 *	cluster size (F-WR-096 measured 4 KiB and 64 KiB)
 * @REFS_AQ_FORMAT_CS: format mode at a cluster size the facts do not cover
 *	(F-WR-066, F-WR-096 measured 4 KiB and 64 KiB)
 * @REFS_AQ_COUNT: number of questions
 */
enum refs_aq {
	REFS_AQ_NONE,
	REFS_AQ_FREE_USED,
	REFS_AQ_FREE_ROWLESS,
	REFS_AQ_LONG_ROW,
	REFS_AQ_NEXT_META,
	REFS_AQ_RESERVE,
	REFS_AQ_FORMAT_CS,
	REFS_AQ_RUNS_FULL,
	REFS_AQ_META_CONT0,
	REFS_AQ_COUNT
};

/**
 * struct refs_arow - one decoded row of table 0x20, 0x21 or 0x22
 * @start: first cluster (key, real clusters, F-WR-016)
 * @len: clusters
 * @free: +0x10 as stored: with a bitmap length minus set bits, without
 *	one 0 (all used) or the length (all free), 0xFFFF when that does not
 *	fit (refs_arow_free_of())
 * @flags: +0x12, all 16 bits as stored (D)
 * @bmoff: +0x14, 0x18 with a bitmap, else 0
 * @fmt: +0x15, 1 or 2 (D)
 * @nc: +0x16 as stored (D): the non-compactible cluster count when @fmt is
 *	2; kept as found on 3.4 and untouched by the bit operations
 * @bm: the bitmap as stored (@bm_len bytes), owned, NULL without one; bit k
 *	of byte i is cluster @start + 8i + k, 1 = allocated
 * @bm_len: bytes of bitmap held; at least (@len + 7) / 8, rows of less than
 *	64 clusters hold a multiple of 8 bytes on the Windows images
 * @table: the table the row belongs to
 * @vkey: version key of the volume (decides the padding bits of a short
 *	bitmap, refs_arow_make_bitmap())
 * @bmax: the longest bitmap row, the container's clusters; 0 when not known
 *	(REFS_AROW_BM_MAX)
 * @pinned: never taken from and never changed: the reserve flags 0x5 and 0x9
 *	(H, F-WR-016)
 * @stamp: a row a free made in a range without one (F-WR-131 W-10, Q-115
 *	G-25): its +0x16 is the clock of the commit that writes it, set by
 *	refs_alloc_settle() from the transaction and kept once the
 *	allocator's transaction ends
 */
struct refs_arow {
	u64 start;
	u64 len;
	u16 free;
	u16 flags;
	u8 bmoff;
	u8 fmt;
	u16 nc;
	u8 *bm;
	u32 bm_len;
	u8 table;
	u8 vkey;
	u32 bmax;
	bool pinned;
	bool stamp;
};

/**
 * struct refs_atable - one table as a sorted row array
 * @rows: sorted by start, no overlap
 * @n: rows
 * @cap: room in @rows
 */
struct refs_atable {
	struct refs_arow *rows;
	u32 n;
	u32 cap;
};

/**
 * struct refs_asum - the tables' own summary (F-WR-018, index root)
 * @have: the fields are known; the sum checks skip a table without
 * @total: table 0x21: +0x08, the volume's clusters (V); table 0x20: +0x08,
 *	the clusters its rows cover (V); table 0x22: +0x08 as found (H)
 * @free: +0x10: the sum of the rows' free counts (V for 0x21 and 0x20);
 *	table 0x22: as found, never recomputed (H)
 * @meta: table 0x21 only, +0x20: the metadata clusters (V)
 */
struct refs_asum {
	bool have;
	u64 total;
	u64 free;
	u64 meta;
};

/**
 * struct refs_acont - the counters of a container row (F-WR-019, F-WR-078)
 * @start: real first cluster of the container
 * @len: clusters
 * @alloc: +0x20, allocated clusters (live on 3.4 only, V): the container's
 *	clusters minus the free clusters table 0x21 has in its range
 * @meta: +0x28, non-compactible clusters (live on 3.4 only), at most @alloc
 *	(V); how it moves is H
 * @live: the counters are live (3.4); all-ones counters on 3.7 and 3.14
 *	are never checked
 * @id: container ID (F-CONT-003); the virtual start is @id * 2n (F-CONT-011)
 * @flags: the u32 at row +0x14 (F-WR-042): the container's state and class
 * @slots: the row's area from +0x50 to the range array (F-CONT-010) is not
 *	all zero: Windows keeps checksum slots for the container's metadata
 *	pages there (F-CONT-010); no page is placed in such a container
 *	(Q-116 (e))
 * @cslot: 3.1 at 4 KiB (&struct refs_alloc @cslot): the writer recomputes
 *	the slots of this run-time metadata container at every commit (it
 *	placed or freed a page here, or the row held slots and a commit
 *	changed its clusters); never the format-time container (real 0)
 */
struct refs_acont {
	u64 start;
	u64 len;
	u64 alloc;
	u64 meta;
	bool live;
	u64 id;
	u32 flags;
	bool slots;
	bool cslot;
};

/**
 * struct refs_hold_run - clusters that stay unavailable for allocation
 *	(F-WR-021, H)
 * @start: first cluster
 * @len: clusters
 * @seq: the tag: the number of the checkpoint of this session whose
 *	transaction freed them (&struct refs_alloc @seq + 1 at the free; 0 for
 *	the runs seeded from the older checkpoint at open); they are released
 *	once checkpoint @seq + 1 is durable
 */
struct refs_hold_run {
	u64 start;
	u64 len;
	u64 seq;
};

/**
 * struct refs_hold - the hold list, sorted by start, no overlap
 * @runs: the runs, owned
 * @n: runs
 * @cap: room in @runs
 * @total: the clusters on the list (kept up to date by every change)
 */
struct refs_hold {
	struct refs_hold_run *runs;
	u32 n;
	u32 cap;
	u64 total;
};

/**
 * enum refs_acls - what a container may be used for (F-WR-041, F-WR-042)
 * @REFS_ACLS_UNKNOWN: a state the facts do not describe; never allocated
 *	from
 * @REFS_ACLS_META: pages of ordinary tables (state 0x0001 or 0x4001 and no
 *	other owner)
 * @REFS_ACLS_OWN20: inside the key range of a table 0x20 row; pages of
 *	tables 0x20 and 0x21 only
 * @REFS_ACLS_OWN22: inside the key range of a table 0x22 row; container
 *	table pages and table 0x22's page only
 * @REFS_ACLS_LOG: overlaps the log area; nothing
 * @REFS_ACLS_TAIL: the volume's last container, with the backup superblocks
 *	and the last cluster; nothing
 * @REFS_ACLS_DATA: file data (state 0x0000, 0x2000, 0x4000)
 * @REFS_ACLS_RESERVED: bit 0x40 or 0x400 set, or (3.1 to 3.3) a flags 0x6
 *	row of table 0x21 in its range; never used, also at ENOSPC
 * @REFS_ACLS_BAND: 3.1 to 3.3: holds rows of table 0x20 or 0x22, the
 *	metadata runs of F-WR-103 "Per-size layout"; pages of those tables
 *	inside their rows, ordinary pages only in the free tail of container 0
 *	(F-WR-130 "Metadata space")
 * @REFS_ACLS_IDLE: 3.1 to 3.3: a container the writer leaves alone (state
 *	0x0001 with a checkpoint or the control blocks, or a data container
 *	below the data start of F-WR-103); never allocated from, frees allowed
 * @REFS_ACLS_COUNT: number of classes
 */
enum refs_acls {
	REFS_ACLS_UNKNOWN,
	REFS_ACLS_META,
	REFS_ACLS_OWN20,
	REFS_ACLS_OWN22,
	REFS_ACLS_LOG,
	REFS_ACLS_TAIL,
	REFS_ACLS_DATA,
	REFS_ACLS_RESERVED,
	REFS_ACLS_BAND,
	REFS_ACLS_IDLE,
	REFS_ACLS_COUNT
};

/* Container states (the u32 at container row +0x14, F-WR-042, H) */
#define REFS_CF_DATA		0x0000
#define REFS_CF_META		0x0001
#define REFS_CF_OWN20		0x0200
/* 3.1 to 3.3: a 0x20 run and more (F-WR-130) */
#define REFS_CF_OWN20_MIXED	0x0201
#define REFS_CF_RESERVE40	0x0040	/* reserved (H) */
#define REFS_CF_RESERVE400	0x0400	/* second kind of reserve (H, any version) */
#define REFS_CF_EMPTY		0x2000	/* 3.7, 3.14: empty now (F-WR-100) */
#define REFS_CF_FULL		0x4000	/* 3.7, 3.14: full */

/**
 * enum refs_ncrule - what +0x16 of a bitmap row does (F-WR-016, D)
 * @REFS_NC_AS_FOUND: kept as found, never changed (3.4)
 * @REFS_NC_META: counts the row's allocated metadata clusters (3.7, 3.14)
 */
enum refs_ncrule {
	REFS_NC_AS_FOUND,
	REFS_NC_META
};

/**
 * enum refs_cmode - the container row counters (F-WR-078)
 * @REFS_CM_LIVE: +0x20 and +0x28 follow the allocator (3.4)
 * @REFS_CM_ONES: all-ones, never changed (3.7, 3.14)
 */
enum refs_cmode {
	REFS_CM_LIVE,
	REFS_CM_ONES
};

/**
 * struct refs_ver_rules - what differs between the versions the allocator
 *	writes (spec 031 plan, "Per version")
 * @minor: version key (refs_wver_key())
 * @fmt: row format +0x15 per table (D, F-WR-016; 1 everywhere on 3.1 to 3.3,
 *	F-WR-130, V)
 * @nc: the rule for +0x16
 * @whole_rows: table 0x21 has rows for the whole volume, ranges of other
 *	owners and full ranges as rows without bitmap (3.7, 3.14); false:
 *	those ranges have no row (3.4, F-WR-034)
 * @cmode: container counters
 * @ones_2c: container row +0x2C: all ones (3.7) or zero (3.14); only with
 *	REFS_CM_ONES
 * @roots: bit mask of the global roots every commit rewrites (F-WR-022):
 *	1 and 2 always, 7, 8 and 12 on 3.4
 * @start_run: clusters of the start-of-volume run of table 0x21 right after
 *	format (F-WR-068); 0 where the allocator does not format (3.1 to 3.3)
 * @old: the allocator layout of 3.1 to 3.3 (spec 046): the metadata runs
 *	of tables 0x22 and 0x20, container states that never change after
 *	writes, flags 0x6 rows, the data start of the summary (F-WR-103,
 *	F-WR-130)
 * @meta_live: container row +0x28 follows the metadata pages (3.2 to 3.4,
 *	F-WR-019, F-WR-130); 3.1 keeps it as found
 * @data_states: the state word of a data container follows its bitmap
 *	(0x2000, 0x4000; 3.7 and 3.14, F-WR-100)
 */
struct refs_ver_rules {
	u8 minor;
	u8 fmt[REFS_AT_COUNT];
	enum refs_ncrule nc;
	bool whole_rows;
	enum refs_cmode cmode;
	bool ones_2c;
	u32 roots;
	u32 start_run;
	bool old;
	bool meta_live;
	bool data_states;
};

/**
 * struct refs_arun - a run of clusters
 * @start: first cluster
 * @len: clusters; 0 for no run
 */
struct refs_arun {
	u64 start;
	u64 len;
};

/**
 * enum refs_fpart - the parts of the fixed set (F-WR-033)
 * @REFS_FP_LOW: clusters 0 to 0x23: VBR, superblock, mount record
 * @REFS_FP_AREA24: the 0x22 row that starts at 0x24 (the format-time
 *	container table area)
 * @REFS_FP_CKPT0: the first checkpoint page
 * @REFS_FP_CKPT1: the second checkpoint page
 * @REFS_FP_CTL0: the log control block run from Logfile Information +0x18
 * @REFS_FP_CTL1: the second control block (+0x20)
 * @REFS_FP_TAIL: the last four clusters of the volume
 * @REFS_FP_COUNT: number of parts
 */
enum refs_fpart {
	REFS_FP_LOW,
	REFS_FP_AREA24,
	REFS_FP_CKPT0,
	REFS_FP_CKPT1,
	REFS_FP_CTL0,
	REFS_FP_CTL1,
	REFS_FP_TAIL,
	REFS_FP_COUNT
};

/* Fixed set geometry (F-WR-033) */
#define REFS_FIXED_LOW		0x24	/* clusters 0 to 0x23 */
#define REFS_FIXED_TAIL		4	/* the last clusters */
#define REFS_FIXED_CTL_BYTES	16384	/* control block run (H beyond 4/64 KiB) */

/**
 * struct refs_fixed_in - what refs_fixed_build() reads from the volume
 * @clusters: the volume's clusters (VBR)
 * @cluster_size: bytes per cluster (VBR)
 * @cpp: clusters per page (VBR)
 * @ckpt: the two checkpoint LCNs (superblock +0xC0)
 * @have_log: the Logfile Information row is known
 * @log_start: first cluster of the log area (row +0x00)
 * @log_end: cluster after it (row +0x08)
 * @ctl: the control block clusters (row +0x18, +0x20)
 * @t22: table 0x22's rows: the one at 0x24 gives the area part and whether
 *	it is marked in both tables; NULL for none
 */
struct refs_fixed_in {
	u64 clusters;
	u32 cluster_size;
	u32 cpp;
	u64 ckpt[2];
	bool have_log;
	u64 log_start;
	u64 log_end;
	u64 ctl[2];
	const struct refs_atable *t22;
};

/**
 * struct refs_fixed - the fixed set of a clean volume and the log area
 * @part: the parts, @len 0 for a part that is not there
 * @run: the union of the parts, sorted and merged, @nrun entries
 * @nrun: runs in @run
 * @dual: the 0x22 row at 0x24 has bits set: those clusters are live pages
 *	of the container table and marked in tables 0x21 and 0x22 (3.7, the
 *	only double marking, F-WR-033)
 * @have_log: @log_start and @log_end are known
 * @log_start: first cluster of the log area
 * @log_end: cluster after it
 */
struct refs_fixed {
	struct refs_arun part[REFS_FP_COUNT];
	struct refs_arun run[REFS_FP_COUNT];
	u32 nrun;
	bool dual;
	bool have_log;
	u64 log_start;
	u64 log_end;
};

/* Room for the table-specific area of an index root (64 to 512 bytes) */
#define REFS_AAREA_MAX		512

/* Table 0x21's summary words of the reserve (F-WR-096) */
#define REFS_AAREA_R5		0x28	/* reserve base */
#define REFS_AAREA_R6		0x30	/* small fixed reserve */
#define REFS_AAREA_ZONES	0x38	/* start of the allocation zone list */

/**
 * struct refs_aarea - the table-specific area of a table's index root as
 *	found (F-BTREE-025, F-WR-018, F-WR-096)
 * @len: bytes, 0 when not read
 * @b: the bytes; only the V words are replaced when it is written back
 */
struct refs_aarea {
	u32 len;
	u8 b[REFS_AAREA_MAX];
};

/* Kinds of undo log entry */
enum refs_aundo_kind {
	REFS_AU_BITS = 1,	/* a run of bits set or cleared */
	REFS_AU_TOUCH,		/* a row without bitmap became a bitmap row */
	REFS_AU_INSERT,		/* a row was inserted */
	REFS_AU_REPLACE,	/* a row was replaced */
	REFS_AU_HOLD		/* a run was added to the hold list */
};

/**
 * struct refs_aundo - one undo log entry
 * @kind: &enum refs_aundo_kind
 * @table: table of the row
 * @set: REFS_AU_BITS: the change was a set
 * @meta: REFS_AU_BITS: the clusters were metadata (+0x16 followed)
 * @nc_cut: REFS_AU_BITS: how far +0x16 went down to stay within the set bits
 * @n: REFS_AU_BITS: clusters
 * @start: REFS_AU_BITS: first cluster; others: the key start of the row
 * @old: REFS_AU_TOUCH: the row before (no bitmap); REFS_AU_REPLACE: the
 *	replaced row, with its bitmap
 *
 * REFS_AU_HOLD uses @start and @n: the run put on the hold list.
 */
struct refs_aundo {
	u8 kind;
	u8 table;
	bool set;
	bool meta;
	u16 nc_cut;
	u32 n;
	u64 start;
	struct refs_arow old;
};

/**
 * struct refs_aset - runs of clusters: sorted, disjoint, never touching
 * @runs: the runs
 * @n: runs in use
 * @cap: room in @runs
 */
struct refs_aset {
	struct refs_arun *runs;
	u32 n;
	u32 cap;
};

/**
 * struct refs_atxn - the undo log of the open transaction
 * @active: a transaction is open
 * @log: the entries, oldest first
 * @n: entries
 * @cap: room in @log
 * @sum: the summaries at the start, restored by abort
 * @cont: the container counters at the start (3.4), restored by abort; NULL
 *	when not taken (a call that is its own transaction)
 * @ncont: entries in @cont
 * @freed: clusters of tables 0x21 pages and data this transaction freed and
 *	put on the hold list (they credit the reserve guard: net growth only)
 * @settled: entries of @log that refs_alloc_settle() already turned into
 *	page rewrites (the rows they touched are in the trees of the
 *	transaction)
 * @took: per table, the clusters whose last bit change in @log is a set:
 *	what refs_atxn_took() looks up (a function of @log, rebuilt after a
 *	rollback)
 * @took_bad: @took could not follow (out of memory): refs_atxn_took()
 *	walks @log instead
 */
struct refs_atxn {
	bool active;
	struct refs_aundo *log;
	u32 n;
	u32 cap;
	struct refs_asum sum[REFS_AT_COUNT];
	struct refs_acont *cont;
	u32 ncont;
	u64 freed;
	u32 settled;
	struct refs_aset took[REFS_AT_COUNT];
	bool took_bad;
};

/**
 * struct refs_aupg - what the one commit of a refs-upgrade step from 3.1
 *	to 3.4 asks of the settle (spec 043; F-WR-126 "Table 0x21", "Container
 *	table"); all zero for every other commit
 * @rows: table 0x21 becomes one row per container before the first round
 *	(refs_alloc_upg_rows()); cleared once done
 * @status: the status bits 0x2000 and 0x4000 of the containers follow
 *	table 0x21 after the last change of its bits: in root 7 for every
 *	container, in root 8 for the containers whose row the settle rewrites
 *	for their counters (V root 7, H root 8: "the migration writes one
 *	copy")
 * @cont_flags: the flags word of both container table roots (area +0x28,
 *	F-FEAT-051) becomes this; 0 keeps it
 * @reserve: spec 048 U-8, U-10 (F-WR-126 "Container table and table
 *	0x21's summary from 3.1 to 3.3", V+D; a 3.1 or 3.2 source): every
 *	container a table 0x21 row with flags 0x4 or 0x8 overlaps gets state
 *	|= 0x0040 (and 0x0400 for 0x8) in both copies, and both roots' area
 *	+0x10 grows by those rows' clusters
 * @stationary: spec 048 U-8 (the same fact, V for the rule; Server 2019
 *	from 3.1 or 3.2): every container whose state has 0x0200 gets 0x0100
 *	in both copies
 * @zones: spec 048 U-9 (the same fact): table 0x21's summary word becomes
 *	2, from 3.1 and 3.2 with the zone list built from the range pairs at
 *	+0x38 (refs_alloc_upg_zones())
 * @fill_nc: +0x16 of the all-used rows @rows adds (0xFFFF; 0 from 3.1,
 *	F-WR-126)
 * @words314: the root area also gets Server 2025's words +0x58 = 1,
 *	+0x78 = 0x1400069780 and +0x80 = 0x258 (as a native 3.14 format)
 * @w10_add: the clusters @reserve adds to +0x10 (set by the settle)
 */
struct refs_aupg {
	bool rows;
	bool status;
	u32 cont_flags;
	bool reserve;
	bool stationary;
	bool zones;
	u16 fill_nc;
	bool words314;
	u64 w10_add;
};

/**
 * struct refs_ancrow - a table 0x21 row whose +0x16 on disk is wrong
 * @start: the row
 * @disk: +0x16 as found
 * @nc: its metadata clusters
 */
struct refs_ancrow {
	u64 start;
	u16 disk;
	u16 nc;
};

/**
 * struct refs_ancfix - the wrong +0x16 of a volume refs-upgrade 2.0.0-beta3
 *	to beta6 brought from 3.4 to 3.7 or 3.14 (nc_find() of
 *	refs_alloc_load.c)
 * @r: the rows not written yet, by start; in memory they have @nc already
 * @n: rows in @r
 * @known: looked for (a session passes the list from open to open)
 * @bound: a 3.4 volume once: a row may count more than it holds, which
 *	write_row() of refs_alloc_settle.c limits
 * @failed: there are such rows, but the count was not possible
 */
struct refs_ancfix {
	struct refs_ancrow *r;
	u32 n;
	bool known;
	bool bound;
	bool failed;
};

/**
 * struct refs_asep - a separator of a table that is not as Windows writes it
 * @tbl: the table
 * @start: a row of the page left of it
 */
struct refs_asep {
	enum refs_atab tbl;
	u64 start;
};

/**
 * struct refs_asepfix - the wrong separators the writer up to 2.0.0-beta7
 *	left in the allocator tables (sep_find() of refs_alloc_load.c)
 * @r: those no commit has corrected yet
 * @n: entries in @r
 * @cap: room in @r
 */
struct refs_asepfix {
	struct refs_asep *r;
	u32 n;
	u32 cap;
};

/**
 * struct refs_alloc - the allocator's in-memory state (the parts of spec
 *	031 Parts A and B)
 * @vkey: version key (refs_wver_key())
 * @clusters: the volume's clusters
 * @cont_clusters: clusters per container (F-CONT-011)
 * @t: the three tables
 * @sum: their summaries
 * @cont: the container counters (@ncont entries, owned)
 * @ncont: entries in @cont
 * @hold: the hold list
 * @held_used: clusters on @hold whose bit is set: the log replay holds
 *	every run a 0x06 or a 0x07 of the window names (spec 041 FR-024),
 *	allocated ones included; not free space, so the budget does not take
 *	them off the free count (its caller keeps the figure, refs_rapply.c);
 *	0 once a durable checkpoint released those runs
 * @seq: commit sequence, not the checkpoint clock: the checkpoints this
 *	session has written (refs_alloc_checkpointed(), or refs_alloc_durable()
 *	when none was reported); the open transaction becomes @seq + 1, the
 *	tag of the runs it puts on the hold list
 * @dseq: the checkpoints of this session that are durable; at most @seq
 *	(refs_alloc_durable() releases the runs tagged @dseq - 1 or lower)
 * @poisoned: a commit failed after its checkpoint was written
 *	(refs_alloc_poison()): take, free and begin refuse with -EIO
 * @txn: the undo log
 * @why: the question behind the last -EOPNOTSUPP
 * @fixed: the fixed set and the log area (pinned runs)
 * @area: the summary areas as found (refs_alloc_asum_emit())
 * @hold_unknown: the older checkpoint could not be walked, so the hold is
 *	not known: take refuses with -EROFS until a checkpoint of this
 *	session is durable
 * @reserved: clusters of the containers in a reserved state (bit 0x40 or
 *	0x400, F-WR-042), summed when the container rows are set
 * @no_log: opened without Logfile Information (REFS_AOPEN_NO_LOG): the
 *	fixed set is incomplete, so take and free refuse with -EROFS
 * @next_meta: pages go on into the next table 0x21 row with room in key
 *	order, data containers included (F-WR-117; set by refs_alloc_open()
 *	on 3.4 and later); false: a full first metadata container ends the
 *	search with -EOPNOTSUPP, on 3.1 to 3.3 with -ENOSPC
 *	(REFS_AQ_META_CONT0)
 * @format: made by refs_alloc_format(): refs_alloc_emit() computes table
 *	0x22's summary from its rows (F-WR-018)
 * @settle_rounds: rounds refs_alloc_settle() may run before it gives up
 *	with -EDEADLK; 0 for REFS_ASETTLE_ROUNDS (a lower value is for tests)
 * @margin: the writer's margin in clusters (037 FR-015, refs_wmargin_pages()):
 *	page and data takes leave it free unless @margin_open; 0 without one
 * @margin_open: the operation in progress is a delete, a rename or a
 *	truncate, which may use the margin (refs_alloc_margin_use())
 * @upg: a refs-upgrade step's requests to the settle (spec 043)
 * @clock: the clock of the checkpoint the state was loaded from
 *	(refs_alloc_open(); 0 otherwise): a table 0x21 row made on 3.4 gets
 *	the low bits of @clock + @seq + 1 at +0x16 (H, F-WR-016)
 * @deny: clusters never handed out: those whose root 6 entry carries a
 *	deduplication flag (spec 055 FR-008, refs_wrc_deny()); runs of real
 *	clusters, never released
 * @deny_free: the clusters of @deny the allocator counts as free; left
 *	out of the free space reported (refs_alloc_free_data())
 * @other_len: the clusters of the containers that take no file data, free
 *	or not (refs_alloc_set_other()); a container's class stays as it is
 *	while the volume is open
 * @data_start: 3.1 to 3.3: the first cluster file data may take (the
 *	summary's u64 +0x40 on 3.1 and 3.2, the start of the class 2 zone on
 *	3.3, F-WR-103); 0 on the other versions
 * @meta_cont0: 3.1 to 3.3 (refs_alloc_open()): ordinary pages go only into
 *	the format-time metadata container (real cluster 0); metadata outside
 *	it crashes Server 2016 (cause open, RE 2026-12-16), also at 4 KiB
 * @cslot: 3.1 at 4 KiB (refs_alloc_open()): the commit keeps the checksum
 *	slots (F-CONT-010) of a run-time container that holds slots (Windows-made)
 *	and where it frees or rewrites clusters (&struct refs_acont @cslot,
 *	refs_alloc_cslot_seal()); it places no new metadata there
 * @nc: the rows of table 0x21 with a wrong +0x16 (nc_find() of
 *	refs_alloc_load.c)
 * @sep: the wrong separators in the allocator tables
 */
struct refs_alloc {
	u32 vkey;
	u64 clusters;
	u64 cont_clusters;
	struct refs_atable t[REFS_AT_COUNT];
	struct refs_asum sum[REFS_AT_COUNT];
	struct refs_acont *cont;
	u32 ncont;
	struct refs_hold hold;
	u64 held_used;
	u64 seq;
	u64 dseq;
	bool poisoned;
	struct refs_atxn txn;
	enum refs_aq why;
	struct refs_fixed fixed;
	struct refs_aarea area[REFS_AT_COUNT];
	bool hold_unknown;
	u64 reserved;
	bool no_log;
	bool next_meta;
	bool format;
	u32 settle_rounds;
	u64 margin;
	bool margin_open;
	struct refs_aupg upg;
	u64 clock;
	struct refs_hold deny;
	u64 deny_free;
	u64 other_len;
	u64 data_start;
	bool meta_cont0;
	bool cslot;
	struct refs_ancfix nc;
	struct refs_asepfix sep;
};

/*
 * The writer's margin on a full volume (037 FR-015, proposal adopted by the
 * owner 2026-12-06; our own policy, no on-disk value): room for
 * REFS_WMARGIN_OPS deletes or renames, each (tree depth + 1) pages for
 * every table it touches, at least REFS_WMARGIN_MIN_PAGES pages
 */
#define REFS_WMARGIN_OPS	16
#define REFS_WMARGIN_MIN_PAGES	64

/* Reasons the self check reports (refs_alloc_check()) */
enum refs_ack {
	REFS_ACK_OK,
	REFS_ACK_BITMAP,	/* bitmap missing, short or offset wrong */
	REFS_ACK_FREE,		/* free count disagrees with the bits or rule */
	REFS_ACK_NC,		/* +0x16 above the set bits (fmt 2) */
	REFS_ACK_ORDER,		/* rows not sorted by start */
	REFS_ACK_OVERLAP,	/* two rows overlap */
	REFS_ACK_SUM_TOTAL,	/* summary total disagrees */
	REFS_ACK_SUM_FREE,	/* summary free sum disagrees with the rows */
	REFS_ACK_HOLD,		/* hold list unsorted, overlapping or empty run */
	REFS_ACK_CONT,		/* a container counter disagrees (3.4) */
	REFS_ACK_COUNT
};

/**
 * struct refs_acheck - the first problem refs_alloc_check() found
 * @code: &enum refs_ack
 * @table: table of the row, REFS_AT_COUNT when not about a row
 * @start: row start, run start or container start
 */
struct refs_acheck {
	enum refs_ack code;
	u8 table;
	u64 start;
};

/* refs_alloc_row.c: the row codec */
u8 refs_arow_fmt(unsigned int vkey, enum refs_atab tbl);
u16 refs_arow_free_of(u64 len, u64 set, bool bitmap, bool used);
u32 refs_arow_bm_bytes(u64 len);
u32 refs_arow_val_len(const struct refs_arow *a);
int refs_arow_decode(const struct refs_row *row, unsigned int vkey,
		     u64 cont_clusters, enum refs_atab tbl,
		     struct refs_arow *out);
int refs_arow_make_bitmap(struct refs_arow *r);
int refs_arow_encode(const struct refs_arow *a, u8 *val, u32 cap, u32 *len);
void refs_arow_release(struct refs_arow *a);
const char *refs_alloc_qtext(enum refs_aq q);
u64 refs_arow_set_bits(const struct refs_arow *a);

/**
 * refs_arow_bmax() - the longest bitmap row this row may become
 * @a: a row
 *
 * Return: the container's clusters when known, else REFS_AROW_BM_MAX.
 */
static inline u64 refs_arow_bmax(const struct refs_arow *a)
{
	return a->bmax ? a->bmax : REFS_AROW_BM_MAX;
}

/**
 * refs_arow_bm_ok() - does a row's bitmap have the length Windows writes
 * @a: a row with a bitmap
 *
 * Return: true when @a->bm_len is ceil(len / 8) rounded up to a multiple of
 * 8 bytes (F-WR-016).
 */
static inline bool refs_arow_bm_ok(const struct refs_arow *a)
{
	return a->bm && a->bm_len == refs_arow_bm_bytes(a->len);
}

/**
 * refs_arow_is_used() - is the whole range of a row without bitmap in use
 * @a: a row
 *
 * Return: true for a row without bitmap and free count 0 (F-WR-016).
 */
static inline bool refs_arow_is_used(const struct refs_arow *a)
{
	return !a->bm && a->free == 0;
}

/**
 * refs_arow_free_clusters() - the free clusters a row really has
 * @a: a row
 *
 * The stored count saturates on a long all-free row (0xFFFF); this is the
 * length then (F-WR-018: the sum of the rows' free counts).
 *
 * Return: free clusters.
 */
static inline u64 refs_arow_free_clusters(const struct refs_arow *a)
{
	if (a->bm)
		return a->free;
	return a->free ? a->len : 0;
}

/* refs_alloc_map.c: bit operations on a row, the tables as row arrays */
int refs_arow_count(const struct refs_arow *r, u64 lcn, u32 n, u64 *set);
int refs_arow_set(struct refs_arow *r, u64 lcn, u32 n, bool meta,
		  struct refs_atxn *tx);
int refs_arow_clear(struct refs_arow *r, u64 lcn, u32 n, bool meta,
		    struct refs_atxn *tx);
int refs_arow_find_run(const struct refs_arow *r, u32 n, u64 from, u64 *at);

int refs_alloc_init(struct refs_alloc *al, unsigned int vkey, u64 clusters,
		    u64 cont_clusters);
void refs_alloc_release(struct refs_alloc *al);
int refs_alloc_set_conts(struct refs_alloc *al, const struct refs_acont *c,
			 u32 n);
void refs_alloc_cont_refresh(struct refs_alloc *al, u64 lcn, u64 n);
u64 refs_alloc_cont_alloc(const struct refs_alloc *al, u64 start, u64 len);
u64 refs_alloc_free_in(const struct refs_alloc *al, u64 start, u64 len);
int refs_alloc_cslot(const struct refs_alloc *al, struct refs_dev *dev,
		     const struct refs_vbr *v, u32 k, u32 *p);
/*
 * Tests only: +0x16 as refs-upgrade 2.0.0-beta3 to beta6 wrote it. Never set
 * in the kernel or in the tools that are installed.
 */
extern bool refs_alloc_test_upg_clock;
int refs_atable_lookup(const struct refs_atable *t, u64 lcn);
u32 refs_atable_lower(const struct refs_atable *t, u64 lcn);
int refs_atable_insert(struct refs_alloc *al, enum refs_atab tbl,
		       struct refs_arow *row);
int refs_atable_replace(struct refs_alloc *al, enum refs_atab tbl,
			struct refs_arow *row);
int refs_atable_set(struct refs_alloc *al, enum refs_atab tbl, u64 lcn, u32 n,
		    bool meta);
int refs_atable_clear(struct refs_alloc *al, enum refs_atab tbl, u64 lcn,
		      u32 n, bool meta);
int refs_alloc_upg_rows(struct refs_alloc *al);
int refs_alloc_upg_zones(struct refs_alloc *al);
int refs_alloc_sum_row(struct refs_alloc *al, enum refs_atab tbl,
		       const struct refs_arow *r, bool add);

/* refs_alloc_txn.c: the undo log */
int refs_alloc_begin(struct refs_alloc *al);
int refs_atxn_open(struct refs_alloc *al, bool snapshot);
void refs_alloc_commit(struct refs_alloc *al);
void refs_alloc_abort(struct refs_alloc *al);
bool refs_atxn_took(const struct refs_alloc *al, enum refs_atab tbl, u64 lcn,
		    u32 n);
int refs_atxn_reserve(struct refs_atxn *tx, u32 more);
void refs_atxn_push_bits(struct refs_atxn *tx, u8 table, u64 start, u32 n,
			 bool set, bool meta);
void refs_atxn_push_row(struct refs_atxn *tx, enum refs_aundo_kind kind,
			const struct refs_arow *old);
int refs_atxn_push_hold(struct refs_atxn *tx, u64 start, u32 n);
u32 refs_atxn_mark(const struct refs_alloc *al);
int refs_atxn_rollback(struct refs_alloc *al, u32 mark);
u32 refs_acont_lower(const struct refs_alloc *al, u64 lcn);
void refs_atxn_release(struct refs_atxn *tx);
void *refs_alloc_grow(void *p, u32 *cap, size_t esz, u32 need);

/* refs_alloc_cls.c: version rules, classes, placement, the walloc calls */
const struct refs_ver_rules *refs_ver_rules(unsigned int vkey);
bool refs_alloc_data_state(const struct refs_alloc *al, u32 k, u32 *state);
enum refs_acls refs_alloc_class(const struct refs_alloc *al,
				const struct refs_acont *c);
const char *refs_acls_name(enum refs_acls cls);
int refs_alloc_find(struct refs_alloc *al, enum refs_walloc_kind k, u32 n,
		    u64 *lcn);
int refs_alloc_virt(const struct refs_alloc *al, enum refs_walloc_kind k,
		    u64 lcn, u32 n, u64 *vlcn);
int refs_alloc_take_at(struct refs_alloc *al, enum refs_walloc_kind k,
		       u64 lcn, u32 n, struct refs_walloc_place *out);
int refs_alloc_take(struct refs_alloc *al, enum refs_walloc_kind k, u32 n,
		    struct refs_walloc_place *out);
int refs_alloc_free_at(struct refs_alloc *al, enum refs_walloc_kind k,
		       u64 lcn, u32 n);
bool refs_alloc_can_reuse(const struct refs_alloc *al, u64 lcn);
void refs_alloc_durable(struct refs_alloc *al);
void refs_alloc_checkpointed(struct refs_alloc *al);
void refs_alloc_poison(struct refs_alloc *al);
void refs_alloc_walloc_ops(struct refs_walloc_ops *ops);
u64 refs_alloc_free_data(const struct refs_alloc *al);
int refs_alloc_reserve(const struct refs_alloc *al, u64 *reserve);
u64 refs_alloc_budget(const struct refs_alloc *al);
u64 refs_alloc_meta_room(struct refs_alloc *al, u32 n, u64 want);
void refs_alloc_stamp(struct refs_alloc *al, u64 clock);
u64 refs_wmargin_pages(const u8 *depth, u32 n);
void refs_alloc_set_margin(struct refs_alloc *al, u64 clusters);
void refs_alloc_margin_use(struct refs_alloc *al, bool open);
u64 refs_alloc_free_avail(const struct refs_alloc *al);
bool refs_alloc_is_free(const struct refs_alloc *al, u64 lcn);
void refs_alloc_set_deny(struct refs_alloc *al);
void refs_alloc_set_other(struct refs_alloc *al);

/* refs_alloc_hold.c: the hold list */
int refs_hold_reserve(struct refs_hold *h, u32 more);
int refs_hold_insert(struct refs_hold *h, u64 start, u64 len, u64 seq);
u64 refs_hold_count(const struct refs_hold *h, u64 start, u64 len);
void refs_hold_remove(struct refs_hold *h, u64 start, u64 len);
bool refs_hold_overlaps(const struct refs_hold *h, u64 lcn, u64 n, u64 *end);
u64 refs_hold_release(struct refs_hold *h, u64 seq);
u64 refs_hold_clusters(const struct refs_hold *h);

/* refs_alloc_fixed.c: the fixed set */
int refs_fixed_build(struct refs_fixed *f, const struct refs_fixed_in *in);
u64 refs_fixed_clusters(const struct refs_fixed *f);
u64 refs_fixed_marked(const struct refs_alloc *al);
bool refs_fixed_overlaps(const struct refs_fixed *f, u64 lcn, u64 n,
			 u64 *end);
int refs_alloc_asum_emit(const struct refs_alloc *al, enum refs_atab tbl,
			 u8 *out, u32 cap, u32 *len);

/* refs_alloc_chk.c: the self check */
int refs_alloc_check(const struct refs_alloc *al, struct refs_acheck *rep);
const char *refs_acheck_text(enum refs_ack code);

/* Format mode (spec 031 Part G) */

/* Table 0x20's own ranges: two up to 10 GiB, five at 40 GiB (F-WR-068) */
#define REFS_ALAY_R20_MAX	5
/* Length of the index root area of the three tables at format (V, F-WR-096) */
#define REFS_AAREA_FMT_LEN	512
/* Most allocation zones in table 0x21's summary (F-WR-096) */
#define REFS_AZONE_MAX		20
/* One zone entry in the summary: u64 start, u64 length, u16 packed */
#define REFS_AZONE_SIZE		18
/* Rounds of the settle loop (spec 031 plan: eight, then -EDEADLK) */
#define REFS_ASETTLE_ROUNDS	8

/**
 * struct refs_alloc_layout - what mkfs (spec 040) computes and the allocator
 *	takes as given: the places of a fresh volume (F-WR-066)
 * @minor: 4, 7 or 14
 * @cluster_size: 4096 or 65536
 * @clusters: the volume's clusters, whole containers (F-WR-066)
 * @part_clusters: the partition's clusters (partition bytes / cluster
 *	size), at least @clusters; only table 0x21's reserve base uses it
 *	(F-WR-096: R5 is a share of the partition, not of the volume)
 * @cont_clusters: clusters per container (64 MiB)
 * @ckpt: the two checkpoint places (F-WR-066)
 * @log_start: first cluster of the log area (F-LOG-001 row)
 * @log_end: the cluster after it
 * @ctl: the two log control blocks (F-LOG-001 row)
 * @r20: first cluster of each container table 0x20 keeps its own pages in
 * @nr20: entries in @r20
 * @r22: first cluster of the container table 0x22 keeps its pages in
 * @area24_live: the container table pages are at 0x24 to 0x2F (3.7): the
 *	0x22 row there is marked, in tables 0x22 and 0x21 (F-WR-033)
 * @ncont: containers: @clusters / @cont_clusters
 * @cid: container ID of each container, in key order (F-CONT-003)
 * @cls: class of each container as &enum refs_acls, in key order; the
 *	allocator derives the state word from it (refs_alloc_state_word())
 */
struct refs_alloc_layout {
	u32 minor;
	u32 cluster_size;
	u64 clusters;
	u64 part_clusters;
	u64 cont_clusters;
	u64 ckpt[2];
	u64 log_start;
	u64 log_end;
	u64 ctl[2];
	u64 r20[REFS_ALAY_R20_MAX];
	u32 nr20;
	u64 r22;
	bool area24_live;
	u32 ncont;
	const u64 *cid;
	const u8 *cls;
};

/**
 * struct refs_azone - one allocation zone of table 0x21's summary (F-WR-096)
 * @start: first cluster
 * @len: clusters
 * @packed: class (bits 0 to 2), range type (bits 3 to 7), kind (bits 8 to
 *	10)
 */
struct refs_azone {
	u64 start;
	u64 len;
	u16 packed;
};

/**
 * struct refs_aemit_row - one row as it goes into the tree
 * @key: the 16 byte key
 * @val: the value, in the @blob of the owner, starting with the key
 * @vlen: its length
 */
struct refs_aemit_row {
	u8 key[REFS_AROW_KEY_LEN];
	const u8 *val;
	u32 vlen;
};

/**
 * struct refs_aemit - the final content of one table (refs_alloc_emit())
 * @row: the rows in key order
 * @n: rows
 * @area: the index root area
 * @area_len: its length
 * @blob: the rows' values, one allocation; release with
 *	refs_alloc_emit_release()
 */
struct refs_aemit {
	struct refs_aemit_row *row;
	u32 n;
	u8 area[REFS_AAREA_MAX];
	u32 area_len;
	u8 *blob;
};

/* refs_alloc_sum.c: the summaries, the zones, the container counters */
u32 refs_alloc_state_word(unsigned int vkey, enum refs_acls cls, u32 ordinal);
u64 refs_alloc_r5(u32 cluster_size, u64 part_clusters);
u64 refs_alloc_r6(unsigned int vkey, u32 cluster_size);
int refs_alloc_zones(u32 cluster_size, u64 clusters, u64 cont_clusters,
		     struct refs_azone *z, u32 *nz);
int refs_alloc_area_fmt(const struct refs_alloc *al, u32 cluster_size,
			u64 part_clusters, enum refs_atab tbl, u8 *out,
			u32 *len);
int refs_alloc_cont_fill(const struct refs_alloc *al, u32 idx, u8 *val,
			 u32 len);

/* refs_alloc_fmt.c: format mode */
int refs_alloc_layout_check(const struct refs_alloc_layout *l,
			    enum refs_aq *why);
int refs_alloc_format(const struct refs_alloc_layout *l, struct refs_alloc *al);
int refs_alloc_table_pages(const struct refs_alloc *al, enum refs_atab tbl,
			   u32 page_bytes, u32 fill_pct, u32 *pages);
int refs_alloc_emit(struct refs_alloc *al, enum refs_atab tbl,
		    struct refs_aemit *out);
void refs_alloc_emit_release(struct refs_aemit *out);

/* refs_alloc_settle.c: the allocator's own pages (spec 031 Part H) */
int refs_alloc_settle(struct refs_alloc *al, struct refs_wtx *tx);
int refs_alloc_cslot_seal(struct refs_alloc *al, struct refs_wtx *tx);

#endif /* REFS_ALLOC_H */
