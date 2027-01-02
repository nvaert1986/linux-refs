// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_strict_v1x.c - the strict checker on ReFS 1.1 and 1.2 (spec 057
 * FR-005, FR-006, T007): the rules of F-WR-102 and the per-table facts of
 * docs/format/v1x-differences.md. Read-only; it reports, it never repairs.
 *
 * It judges what the 1.x writer makes, so it walks every tree itself: from
 * the reader it takes the block read, the reference and checkpoint parsers,
 * the upcase table and the checksum, nothing else, and it shares no code
 * with the writer.
 *
 * Every rule is one entry of rules[] below, with its check name, the fact
 * it rests on and its severity. S names are those of F-WR-102 (S2, S9, S11
 * and S14 do not apply to 1.x: no second object table, no container table,
 * no log); X names are the rules only 1.x has:
 *	X1 page headers, X2 index roots, X3 index headers and row areas,
 *	X4 row flags, X5 key order, X6 object and schema tables,
 *	X7 parent-child table, X8 records and their attribute rows,
 *	X9 rows of directories, X10 data stream tables, X11 descriptors,
 *	X12 second index roots, every table's own page allocator
 * A rule on a fact marked D or H, or on one Windows does not always follow,
 * is a warning (REFS_STRICT_WARN in rules[]).
 */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_crc.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_strict.h"
#include "refs_upcase.h"
#include "refs_util.h"
#include "refs_w1x_walk.h"

#define BS		REFS_V1X_BLOCK_SIZE
#define BPC		4U		/* blocks per cluster (F-V1X-004) */
#define RANGE		0x1000U		/* blocks per bit of table 0x0E */
#define CLUSTER		(BPC * BS)
#define V1_DEPTH	8		/* levels of one tree (0 to 2 seen) */
/* extents may overlap on a hostile volume, but not without end */
#define WORK_BUDGET(n)	(4 * (n))
#define LIST_MAX	12		/* findings listed per rule */
#define REC_LEN		1040U		/* F-V1X-046 (a), F-V1X-050 */
#define REC_ROOT2	0x320U		/* the second root (F-V1X-046) */
#define SI_OFF		0x28U		/* F-V1X-018 */
#define STREAM_LEN	352U		/* F-V1X-045 (b) */
#define NFIXED_0C	0x28U		/* format's first 0x0C row (F-WR-092) */

#define OBJ_VOLUME	0x500ULL
#define JOURNAL_NUM	0x500	/* the change journal's file number there */
#define OBJ_SYSTEM	0x520ULL
#define OBJ_SD		0x530ULL
#define OBJ_ROOT	0x600ULL
#define OBJ_USER	0x701ULL	/* F-V1X-013 */

#define ATTR_ARCHIVE	0x20U
#define ATTR_SPARSE	0x200U
#define ATTR_REPARSE	0x400U
#define ATTR_INTEGRITY	0x8000U
#define ATTR_DIR	0x10U
#define ATTR_DIRREF	0x10000000U

#define ULL(x)		((unsigned long long)(x))

enum rule {
	R_VBR_MIXED, R_VBR_FLAGS, R_SB_BAD, R_SB_FORM, R_SB_DIFF, R_CK_BAD,
	R_CK_FORM, R_CK_VER, R_PAYLOAD, R_SLOTS, R_CLOCK, R_READ, R_REF,
	R_RANGE, R_CRC, R_HDR_BLOCK, R_TWICE, R_HDR, R_OWNER, R_IROOT,
	R_PGROOT, R_BELOW, R_ROWS_GLOBAL, R_ROWS_OBJ, R_ROWS_LEAF, R_ROWS_REC,
	R_EMPTY, R_KIDX_END, R_IHDR, R_NODEFL, R_FREE, R_ROW,
	R_ALIGN, R_DEAD, R_ROWFLAG, R_ORDER, R_BOUNDS, R_AL_SEP, R_ORDER_ATTR,
	R_ORDER_SD, R_SAMENAME, R_UPCASE, R_AL_ROW, R_AL_WORDS, R_AL_0E,
	R_AL_0C, R_AL_FIXED, R_AL_PAGE, R_AL_DATA, R_AL_OWN, R_AL_RUN,
	R_OWNERS, R_AL_RESERVE, R_LEAK, R_LEAK_0C, R_OVERLAP, R_OBJ_VALUE,
	R_OBJ_VALUE11, R_OBJ_NEXT, R_OBJ_SYS, R_SCHEMAS, R_VOLTAB, R_PC,
	R_PC11, R_REC, R_DIRREC, R_ATTR, R_ATTR11, R_SPLIT, R_REPARSE, R_TAG,
	R_PART, R_SIFLAG, R_JOURNAL, R_DIRKEY, R_DIRREF, R_IDROW, R_IDROW_X,
	R_FWD, R_LINKS, R_DIRNAME, R_ORPHAN, R_REMOVED, R_DIRATTR, R_DANGLE,
	R_SIZE, R_ALLOCSZ, R_OLDALLOC, R_SIALLOC, R_VDL, R_EXTSZ, R_SPALLOC,
	R_SPARSE, R_EXTENT, R_DATACRC, R_DATACRC_OFF, R_INTEG, R_INTEG_DIR,
	R_INTEG_DIR_X, R_STREAMFL, R_LEAVES, R_SDREF, R_SDKEY, R_SDHASH,
	R_FNUM, R_COUNTER, R_FNUMDUP, R_LIMIT, R_R2_ROOT, R_R2_ROW, R_R2_BITS,
	R_R2_COUNT, R_R2_COUNT_REC, R_R2_SUM, R_R2_PAGE, R_R2_OUTSIDE,
	R_R2_STALE, R_R2_TWICE,
	R_NRULES
};

#define INF REFS_STRICT_INFO
#define WRN REFS_STRICT_WARN
#define ERR REFS_STRICT_ERR

/*
 * The rules. @lag: a warning instead of an error when the volume was not
 * shut down cleanly (the older checkpoint may be torn; F-V1X-046 (f): sizes
 * differed only in captures taken while files were written). 1.x has no log
 * and its newest checkpoint is complete (F-V1X-026, F-V1X-041), so the
 * other rules hold on unclean volumes too.
 */
static const struct {
	enum refs_strict_sev sev;
	bool lag;
	const char *check;
	const char *fact;
} rules[R_NRULES] = {
	[R_VBR_MIXED]	= { INF, false, "S12", "F-V1X-040" },
	[R_VBR_FLAGS]	= { WRN, false, "S12", "F-V1X-040" },
	[R_SB_BAD]	= { ERR, false, "S1", "F-V1X-007" },
	[R_SB_FORM]	= { ERR, false, "S1", "F-V1X-007" },
	[R_SB_DIFF]	= { ERR, false, "S1", "F-V1X-031" },
	[R_CK_BAD]	= { ERR, true, "S1", "F-V1X-009" },
	[R_CK_FORM]	= { ERR, false, "S1", "F-V1X-009" },
	[R_CK_VER]	= { ERR, false, "S12", "F-V1X-040" },
	[R_PAYLOAD]	= { ERR, false, "S10", "F-V1X-028" },
	/* D: a newer Windows copies the checkpoint at mount (F-V1X-032) */
	[R_SLOTS]	= { WRN, false, "S10", "F-V1X-048" },
	[R_CLOCK]	= { WRN, false, "S3", "F-V1X-005" },
	[R_READ]	= { ERR, false, "S1", "F-V1X-004" },
	[R_REF]		= { ERR, false, "S1", "F-V1X-006" },
	[R_RANGE]	= { ERR, false, "S1", "F-V1X-004" },
	[R_CRC]		= { ERR, false, "S1", "F-V1X-006" },
	[R_HDR_BLOCK]	= { ERR, false, "S1", "F-V1X-005" },
	[R_TWICE]	= { ERR, false, "S1", "F-V1X-044" },
	[R_HDR]		= { ERR, false, "X1", "F-V1X-005" },
	[R_OWNER]	= { ERR, false, "X1", "F-V1X-045" },
	[R_IROOT]	= { ERR, false, "X2", "F-V1X-049" },
	[R_PGROOT]	= { ERR, false, "X2", "F-BTREE-014" },
	[R_BELOW]	= { ERR, false, "X2", "F-V1X-049" },
	[R_ROWS_GLOBAL]	= { ERR, false, "X2", "F-V1X-045" },
	/*
	 * Too low only: Windows takes one off for a folder it made and removed
	 * between two checkpoints
	 */
	[R_ROWS_OBJ]	= { WRN, false, "X2", "F-V1X-045" },
	/*
	 * A folder's record. The count of a file's record or a stream table is
	 * no more than Windows' memory of it: too low when the table had rows
	 * before it got pages, or left from when it had them
	 */
	[R_ROWS_LEAF]	= { WRN, false, "X2", "F-V1X-045" },
	[R_ROWS_REC]	= { WRN, false, "X2", "F-V1X-045" },
	/* only table 0xd is known to keep them */
	[R_EMPTY]	= { WRN, false, "X2", "F-V1X-044" },
	[R_KIDX_END]	= { ERR, false, "X2", "F-V1X-051" },
	[R_IHDR]	= { ERR, false, "X3", "F-V1X-011" },
	[R_NODEFL]	= { ERR, false, "X3", "F-V1X-045" },
	[R_FREE]	= { ERR, false, "X3", "F-BTREE-028" },
	[R_ROW]		= { ERR, false, "X3", "F-V1X-034" },
	/*
	 * Seen on every 3.x row; 1.x has no such rule (F-V1X-034), and one
	 * inner row of 0x3A bytes was found on EXP-500 s1
	 */
	[R_ALIGN]	= { INF, false, "X3", "F-V1X-034" },
	[R_DEAD]	= { ERR, false, "X3", "F-V1X-034" },
	[R_ROWFLAG]	= { ERR, false, "X4", "F-V1X-012" },
	[R_ORDER]	= { ERR, false, "X5", "F-V1X-043" },
	/* V on 3.4, whose record rules 1.x follows (F-V1X-014) */
	[R_ORDER_ATTR]	= { ERR, false, "X5", "F-BTREE-070" },
	[R_ORDER_SD]	= { ERR, false, "X5", "F-V1X-054" },
	[R_BOUNDS]	= { ERR, false, "X5", "F-BTREE-056" },
	[R_AL_SEP]	= { ERR, false, "X5", "F-V1X-061" },
	/* Windows can make two equal names, but opens only one of them */
	[R_SAMENAME]	= { WRN, false, "X5", "F-V1X-057" },
	[R_UPCASE]	= { ERR, false, "S1", "F-V1X-042" },
	[R_AL_ROW]	= { ERR, false, "S6", "F-WR-092" },
	[R_AL_WORDS]	= { ERR, false, "S6", "F-WR-092" },
	[R_AL_0E]	= { ERR, false, "S7", "F-V1X-044" },
	[R_AL_0C]	= { ERR, false, "S7", "F-V1X-044" },
	[R_AL_FIXED]	= { ERR, false, "S7", "F-WR-092" },
	[R_AL_PAGE]	= { ERR, false, "S7", "F-V1X-044" },
	[R_AL_DATA]	= { ERR, false, "S7", "F-WR-091" },
	[R_AL_OWN]	= { ERR, false, "S7", "F-V1X-051" },
	[R_AL_RUN]	= { ERR, false, "S7", "F-V1X-051" },
	[R_OWNERS]	= { ERR, false, "S7", "F-V1X-051" },
	[R_AL_RESERVE]	= { ERR, false, "S7", "F-WR-088" },
	/* a power cut on Windows leaves some, also after its next mount */
	[R_LEAK]	= { WRN, false, "S8", "F-V1X-051" },
	[R_LEAK_0C]	= { ERR, true, "S8", "F-V1X-051" },
	[R_OVERLAP]	= { ERR, false, "S1", "F-V1X-016" },
	[R_OBJ_VALUE]	= { ERR, false, "X6", "F-V1X-047" },
	[R_OBJ_VALUE11]	= { ERR, false, "X6", "F-V1X-025" },
	[R_OBJ_NEXT]	= { ERR, false, "S13", "F-V1X-047" },
	[R_OBJ_SYS]	= { ERR, false, "X6", "F-V1X-013" },
	[R_SCHEMAS]	= { ERR, false, "X6", "F-V1X-013" },
	[R_VOLTAB]	= { ERR, false, "X6", "F-V1X-042" },
	[R_PC]		= { ERR, false, "X7", "F-V1X-047" },
	[R_PC11]	= { ERR, false, "X7", "F-V1X-025" },
	[R_REC]		= { ERR, false, "X8", "F-V1X-046" },
	[R_DIRREC]	= { ERR, false, "X8", "F-V1X-050" },
	[R_ATTR]	= { ERR, false, "X8", "F-V1X-017" },
	[R_ATTR11]	= { ERR, false, "X8", "F-V1X-025" },
	[R_SPLIT]	= { ERR, false, "X8", "F-STRM-007" },
	[R_REPARSE]	= { ERR, false, "X8", "F-V1X-037" },
	[R_TAG]		= { ERR, false, "X8", "F-V1X-056" },
	[R_PART]	= { ERR, false, "X8", "F-V1X-045" },
	[R_SIFLAG]	= { ERR, false, "X8", "F-V1X-037" },
	[R_JOURNAL]	= { ERR, false, "X8", "F-V1X-054" },
	[R_DIRKEY]	= { ERR, false, "X9", "F-V1X-015" },
	[R_DIRREF]	= { ERR, false, "X9", "F-V1X-046" },
	[R_IDROW]	= { ERR, false, "X9", "F-WR-091" },
	/* Server 2012 leaves one when it creates over a hidden name */
	[R_IDROW_X]	= { WRN, false, "X9", "F-V1X-057" },
	[R_FWD]		= { ERR, false, "X9", "F-V1X-053" },
	[R_LINKS]	= { ERR, false, "S5", "F-WR-091" },
	[R_DIRNAME]	= { ERR, false, "S5", "F-WR-091" },
	[R_ORPHAN]	= { ERR, false, "S5", "F-V1X-053" },
	[R_REMOVED]	= { ERR, false, "S5", "F-V1X-053" },
	[R_DIRATTR]	= { ERR, false, "X9", "F-V1X-055" },
	[R_DANGLE]	= { ERR, false, "S5", "F-V1X-015" },
	[R_SIZE]	= { ERR, true, "S4", "F-V1X-046" },
	[R_ALLOCSZ]	= { ERR, true, "S4", "F-V1X-046" },
	/*
	 * D: the record's copy serves listings only; three Windows-made 1.1
	 * captures keep a larger one (EXP-065, EXP-111, EXP-683)
	 */
	[R_SIALLOC]	= { WRN, false, "S4", "F-V1X-037" },
	[R_VDL]		= { ERR, true, "S4", "F-WR-092" },
	[R_EXTSZ]	= { ERR, true, "S4", "F-WR-091" },
	/* behind on some of Windows' own (EXP-065, EXP-111) */
	[R_SPALLOC]	= { WRN, false, "S4", "F-V1X-052" },
	[R_SPARSE]	= { ERR, false, "S4", "F-V1X-052" },
	/* left by a cleared sparse flag, there always the full allocation */
	[R_OLDALLOC]	= { WRN, false, "S4", "F-V1X-052" },
	[R_EXTENT]	= { ERR, false, "X10", "F-V1X-016" },
	[R_DATACRC]	= { ERR, false, "S1", "F-V1X-020" },
	[R_DATACRC_OFF]	= { WRN, false, "S1", "F-V1X-038" },
	[R_INTEG]	= { ERR, false, "X10", "F-V1X-052" },
	[R_INTEG_DIR]	= { ERR, false, "X10", "F-V1X-052" },
	/* what switching a folder off leaves: not seen */
	[R_INTEG_DIR_X]	= { WRN, false, "X10", "F-V1X-052" },
	[R_STREAMFL]	= { ERR, false, "X10", "F-V1X-052" },
	[R_LEAVES]	= { WRN, false, "X10", "F-V1X-045" },
	[R_SDREF]	= { ERR, false, "X11", "F-V1X-046" },
	[R_SDKEY]	= { ERR, false, "X11", "F-V1X-054" },
	[R_SDHASH]	= { ERR, false, "X11", "F-V1X-054" },
	[R_FNUM]	= { ERR, false, "S13", "F-V1X-046" },
	/* Windows refuses to make a file there until the number is free */
	[R_COUNTER]	= { ERR, false, "S13", "F-V1X-062" },
	[R_FNUMDUP]	= { ERR, false, "S13", "F-V1X-019" },
	[R_LIMIT]	= { ERR, false, "S1", "F-V1X-034" },
	[R_R2_ROOT]	= { ERR, false, "X12", "F-V1X-051" },
	[R_R2_ROW]	= { ERR, false, "X12", "F-V1X-051" },
	[R_R2_BITS]	= { ERR, false, "X12", "F-V1X-051" },
	[R_R2_COUNT]	= { ERR, false, "X12", "F-V1X-051" },
	/* the right count in place of 0: once on Windows' own (EXP-915) */
	[R_R2_COUNT_REC] = { WRN, false, "X12", "F-V1X-051" },
	[R_R2_SUM]	= { ERR, false, "X12", "F-V1X-051" },
	[R_R2_PAGE]	= { ERR, false, "X12", "F-V1X-051" },
	[R_R2_OUTSIDE]	= { ERR, false, "X12", "F-V1X-051" },
	[R_R2_STALE]	= { ERR, false, "X12", "F-V1X-051" },
	[R_R2_TWICE]	= { ERR, false, "X12", "F-V1X-051" },
};

/* How the keys of a table sort */
enum order {
	ORD_WORDS,	/* consecutive u64 words */
	ORD_U32,	/* one u32 (the schema table) */
	ORD_PAIR,	/* directories and records (F-V1X-043) */
	ORD_ATTR,	/* attribute rows of a record (F-BTREE-070) */
	ORD_SD,		/* table 0x530 (F-BTREE-071) */
};

/* One kind of table: the words of its index root (F-V1X-049) */
struct kind {
	const char *what;
	u32 size;		/* +0x00 */
	u32 sel;		/* +0x04: fixed size and root selector */
	u32 w8;			/* +0x08 */
	u32 w8_ok;		/* further bits allowed there */
	u32 schema;		/* +0x0C and +0x10 */
	u32 w14;		/* +0x14, low half */
	enum order ord;
	u32 klen;		/* key length, 0: free */
	bool global;		/* the row count at +0x20 is exact */
	bool crc;		/* 2 may stand at +0x16 (F-V1X-049, F-V1X-052) */
	u32 kend;		/* its key index ends there in a root page */
};

static const struct kind k_objtab = {
	"object table", 0xF0, 0x28, 0, 0, 0xE030,
	2, ORD_WORDS, 16, true, false, 0x3690
};

static const struct kind k_schema = {
	"schema table", 0xF0, 0x28, 0, 0, 0xE060,
	2, ORD_U32, 4, true, false, 0x3690
};

static const struct kind k_parent = {
	"parent-child table", 0xF0, 0x28, 0, 0, 0xE040,
	2, ORD_WORDS, 32, true, false, 0x3690
};

static const struct kind k_alloc = {
	"allocator", 0x38, 0xE0100028, 1, 0, 0xE010,
	2, ORD_WORDS, 16, true, false, BS
};

static const struct kind k_voltab = {
	"volume table", 0xE8, 0x10028, 0, 0, 0x150,
	2, ORD_WORDS, 8, true, false, 0x3698
};

static const struct kind k_sd = {
	"descriptor table", 0xE8, 0x10028, 0, 0, 0x140,
	2, ORD_SD, 16, true, false, 0x3698
};

static const struct kind k_dir = {
	"directory", 0xE8, 0x10028, 0, 0, 0x130,
	2, ORD_PAIR, 0, true, true, 0x3698
};

static const struct kind k_filerec = {
	"file record", 0xA8, 0x10028, 0, 0, 0x110,
	2, ORD_ATTR, 0, false, true, 0
};

static const struct kind k_dirrec = {
	"directory record", 0xA8, 0x10028, 1, 0, 0x110,
	2, ORD_ATTR, 0, false, false, 0
};

/* bit 1 of +0x08: the checksums are not enforced (F-V1X-038) */
static const struct kind k_stream = {
	"stream table", 0x88, 0x10028, 1, 2, 0x120,
	2, ORD_WORDS, 16, false, true, 0
};

/* the second root of a page or file record (F-V1X-051) */
static const struct kind k_root2 = {
	"second root", 0x38, 0xE0200028, 1, 0, 6,
	0, ORD_WORDS, 16, false, false, 0
};

struct dir {
	u64 id;
	u8 ref[24];		/* the page its tree starts with */
	u32 vlen;		/* object table value length */
	u64 obj_next;		/* the value's next file number (48 bytes) */
	u64 rec_next;		/* the record's (SI +0x68) */
	bool have_rec;
	u32 attr;
	u32 names;		/* reference rows that name it */
	u64 parent;		/* the last directory naming it */
	u32 ref_attr;
	u64 ref_name;		/* checksum of the name in that row */
	bool have38;
	u64 parent38;		/* the parent of its 0x38 attribute */
	u64 name38;
	u32 ref_tag;		/* reparse tags: in that row, its own */
	u32 tag;
	u32 removed;		/* SI +0x24 (F-V1X-053) */
	u64 rows;		/* named rows in it */
	u64 forwards;		/* forwarding rows of files that exist */
	u64 top;		/* the highest number in 0x20 rows of its own ID */
	u16 root_crc;		/* +0x16 of its root page (F-V1X-052) */
	u8 mark;		/* for the walk up to the root directory */
};

/*
 * A file: the two halves of its file ID, the directory it lies in, and its
 * name while in its table. A forwarding row (F-V1X-053): @at holds the row,
 * @to is where it leads.
 */
struct file {
	u64 dir;
	u64 num;
	u64 at;
	u64 to;
	u32 off;
	u32 len;
	bool seen;
};

struct filelist {
	struct file *f;
	u64 n;
	u64 cap;
};

struct blocks {
	u64 *b;
	u64 n;
	u64 cap;
};

/*
 * A table with an allocator of its own (F-V1X-051): an object with what is
 * embedded in its directory record, or a file record with its stream table
 */
struct unit {
	struct blocks pages;	/* reached */
	struct blocks marks;	/* the set bits of its second root */
	struct blocks clus;	/* the clusters of its rows */
	u64 blocks;		/* in all rows */
	u64 clear;		/* bits */
	bool broken;		/* a page of it was not followed */
};

struct v1 {
	struct refs_volume *vol;
	struct refs_strict_report *r;
	u32 count[R_NRULES];
	u16 *upcase;
	u64 nblocks;
	u64 nclusters;
	bool v12;		/* VBR version 1.2 */
	bool pure11;		/* 1.1 no newer Windows has written */
	u8 *page;		/* one bit per block: a page of a tree */
	u8 *tree;		/* the same without those of tables 0xc to 0xe */
	u8 *named;		/* one bit per cluster: in a second root's row */
	u8 *data;		/* one bit per cluster: file data */
	u8 *used;		/* one bit per cluster: table 0x0D */
	u8 *run;		/* one bit per block: in a 0x0C run */
	u8 *busy;		/* one bit per block: set in table 0x0C */
	u8 *range;		/* one bit per 64 MiB: table 0x0D has the row */
	u8 *range_e;		/* one bit per 64 MiB: set in table 0x0E */
	bool partial;		/* something could not be read or followed */
	bool nomem;
	struct dir *dirs;	/* the object table, by object ID */
	u64 ndirs;
	u64 dcap;
	u64 *pc;		/* parent-child rows: parent, child */
	u64 npc;
	u64 pccap;
	u64 *sds;		/* the descriptors: hash, index */
	u64 nsds;
	u64 sdcap;
	u32 schemas;		/* one bit per known schema seen */
	u32 nschemas;
	struct filelist files;	/* every file of the volume (S13) */
	struct filelist here;	/* the files of the current directory */
	struct filelist ids;	/* its 0x20 rows */
	struct filelist fwds;	/* the forwarding rows of the volume */
	u64 hidden;		/* names Server 2012 cannot find */
	u8 *names;		/* names of @here and @ids */
	u32 nameslen;
	u32 namescap;
	u64 work;		/* clusters of extents marked, bounded */
	u64 clock_over;
	u64 clock_max;
	u64 clock_first;
};

static void find(struct v1 *s, enum rule id, const char *fmt, ...)
	__printf(3, 4);

/* The repair class of a rule (spec 058): only what has one right value */
static enum refs_strict_cls rule_cls(enum rule id)
{
	switch (id) {
	case R_SB_BAD:
		return REFS_CLS_SUPB;
	case R_CK_BAD:
		return REFS_CLS_CKPT;
	case R_AL_WORDS:
		return REFS_CLS_COUNT;
	case R_AL_DATA:
	case R_AL_PAGE:
	case R_AL_OWN:
	case R_AL_0C:
	case R_AL_FIXED:
		return REFS_CLS_INUSE;
	case R_LEAK:
	case R_LEAK_0C:
		return REFS_CLS_LEAK;
	case R_SIZE:
		return REFS_CLS_SIZE;
	default:
		return REFS_CLS_NONE;
	}
}

static void find(struct v1 *s, enum rule id, const char *fmt, ...)
{
	enum refs_strict_sev sev = rules[id].sev;
	va_list ap;

	if (rules[id].lag && !s->r->clean && sev == REFS_STRICT_ERR)
		sev = REFS_STRICT_WARN;
	if (s->count[id]++ >= LIST_MAX)
		return;		/* one line at the end says how many */
	va_start(ap, fmt);
	refs_strict_vadd(s->r, sev, rules[id].check, rules[id].fact, fmt, ap);
	va_end(ap);
	refs_strict_at(s->r, &(struct refs_strict_place){ .cls = rule_cls(id) });
}

/* A line of information: what was not checked, or not known */
static void note(struct v1 *s, const char *check, const char *fact,
		 const char *fmt, ...) __printf(4, 5);

static void note(struct v1 *s, const char *check, const char *fact,
		 const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	refs_strict_vadd(s->r, REFS_STRICT_INFO, check, fact, fmt, ap);
	va_end(ap);
}

static bool bit(const u8 *b, u64 i)
{
	return b[i / 8] & (1 << (i % 8));
}

static void set_bit1(u8 *b, u64 i)
{
	b[i / 8] |= 1 << (i % 8);
}

/* Room for one more entry of @size bytes in an array of @n of @cap */
static void *room(struct v1 *s, void *p, u64 n, u64 *cap, size_t size)
{
	u64 c = *cap ? 2 * *cap : 64;
	void *q;

	if (n < *cap)
		return p;
	q = realloc(p, c * size);
	if (!q) {
		s->nomem = true;
		return NULL;
	}
	*cap = c;
	return q;
}

/* qsort() of an array that is NULL while it is empty */
static void sort(void *p, u64 n, size_t size,
		 int (*cmp)(const void *a, const void *b))
{
	if (n)
		qsort(p, n, size, cmp);
}

static bool zeros(const u8 *p, u32 n)
{
	while (n--)
		if (*p++)
			return false;
	return true;
}

static int u64_cmp(const void *a, const void *b)
{
	const u64 *x = a, *y = b;

	return *x < *y ? -1 : *x > *y;
}

static void block_add(struct v1 *s, struct blocks *l, u64 b)
{
	u64 *p = room(s, l->b, l->n, &l->cap, sizeof(*p));

	if (!p)
		return;
	l->b = p;
	p[l->n++] = b;
}

static bool block_in(const struct blocks *l, u64 b)
{
	return l->n && bsearch(&b, l->b, l->n, sizeof(b), u64_cmp);
}

static struct dir *dir_get(struct v1 *s, u64 id)
{
	u64 lo = 0, hi = s->ndirs;

	while (lo < hi) {
		u64 mid = (lo + hi) / 2;

		if (s->dirs[mid].id == id)
			return &s->dirs[mid];
		if (s->dirs[mid].id < id)
			lo = mid + 1;
		else
			hi = mid;
	}
	return NULL;
}

static bool is_dir_id(u64 id)
{
	return id == OBJ_SYSTEM || id == OBJ_ROOT || id >= OBJ_USER;
}

/* ---- pages, nodes and rows ---- */

struct row {
	const u8 *key;
	const u8 *val;
	u16 klen;
	u16 flags;
	u32 vlen;
	u32 size;
};

/*
 * One walk over a tree: @base is its root, at +0x30 of a page or at the
 * start of a row value; pages below it carry @owner. A move leaves the pages of
 * a file as they are, so with @moved they carry any folder's ID, also of one
 * that is gone (F-V1X-045 (a)).
 */
struct walk {
	struct v1 *s;
	const struct kind *k;
	u64 owner;
	bool moved;
	struct unit *unit;	/* whose pages these are, not for 0xc to 0xe */
	const char *where;
	void (*row)(struct walk *w, const struct row *r);
	void *ctx;
	const u8 *base;
	u8 *last;		/* the previous leaf key */
	u32 lastlen;
	bool have_last;
	u64 below;
	u64 rows;
	u32 level;		/* of the root */
	u32 leaves;
	bool broken;		/* part of the tree was not followed */
	u16 crc;		/* +0x16 of the root */
};

/*
 * The order of two keys: -1, 0, 1; @tie: equal but for the case of the
 * name (F-V1X-043); 2 when a key has no valid form
 */
static int key_cmp(struct v1 *s, enum order ord, const u8 *a, u32 al,
		   const u8 *b, u32 bl, bool *tie)
{
	u32 i, n, m = al < bl ? al : bl;
	int c;

	*tie = false;
	switch (ord) {
	case ORD_SD:
		if (al != 16 || bl != 16)
			return 2;
		return refs_le64(a + 8) < refs_le64(b + 8) ? -1 :
		       refs_le64(a + 8) > refs_le64(b + 8);
	case ORD_ATTR:
		/* the type and name after the prefix, then the part offset */
		if (al < 12 || bl < 12)
			return 2;
		c = key_cmp(s, ORD_PAIR, a + 8, al - 8, b + 8, bl - 8, tie);
		if (c)
			return c;
		return refs_le32(a + 4) < refs_le32(b + 4) ? -1 :
		       refs_le32(a + 4) > refs_le32(b + 4);
	case ORD_U32:
		if (al != 4 || bl != 4)
			return 2;
		return refs_le32(a) < refs_le32(b) ? -1 :
		       refs_le32(a) > refs_le32(b);
	case ORD_WORDS:
		if (al != bl || al % 8)
			return 2;
		for (i = 0; i < al; i += 8) {
			u64 x = refs_le64(a + i), y = refs_le64(b + i);

			if (x != y)
				return x < y ? -1 : 1;
		}
		return 0;
	case ORD_PAIR:
		break;
	}
	if (al < 4 || bl < 4 || al % 2 || bl % 2)
		return 2;
	if (refs_le16(a) != refs_le16(b))
		return refs_le16(a) < refs_le16(b) ? -1 : 1;
	if ((refs_le16(a + 2) | refs_le16(b + 2)) & 0x8000) {
		/* 0x20 rows: u32 words, then bytes, then the length */
		for (i = 4; i + 4 <= m; i += 4) {
			u32 x = refs_le32(a + i), y = refs_le32(b + i);

			if (x != y)
				return x < y ? -1 : 1;
		}
		for (; i < m; i++)
			if (a[i] != b[i])
				return a[i] < b[i] ? -1 : 1;
		return al < bl ? -1 : al > bl;
	}
	if (!s->upcase)
		return -1;	/* reported once (R_UPCASE) */
	for (i = 4; i < m; i += 2) {
		u16 x = s->upcase[refs_le16(a + i)];
		u16 y = s->upcase[refs_le16(b + i)];

		if (x != y)
			return x < y ? -1 : 1;
	}
	if (al != bl)
		return al < bl ? -1 : 1;
	for (i = 4, n = 0; i < m && !n; i += 2) {
		u16 x = refs_le16(a + i), y = refs_le16(b + i);

		if (x != y)
			n = x < y ? 1 : 2;
	}
	*tie = n;
	return n == 1 ? -1 : n == 2;
}

/* The page of a reference, checked; NULL when it cannot be followed */
static u8 *page_get(struct walk *w, const u8 *ref, u32 avail)
{
	const char *where = w->where;
	u64 block, clock, id;
	struct v1 *s = w->s;
	u8 *pg;

	if (avail < REFS_V1X_REF_SIZE) {
		find(s, R_REF, "%s: a page reference of %u bytes", where, avail);
		goto lost;
	}
	block = refs_le64(ref);
	if (refs_le16(ref + 8) || ref[0x0A] != REFS_CSUM_CRC64 ||
	    ref[0x0B] != 8 || refs_le32(ref + 0x0C) != 8) {
		find(s, R_REF,
		     "%s: the reference to block 0x%llx is not in the 1.x form (type %u, offset %u, length %u)",
		     where, ULL(block), ref[0x0A], ref[0x0B],
		     refs_le32(ref + 0x0C));
		goto lost;
	}
	if (!block || block >= s->nblocks) {
		find(s, R_RANGE, "%s: page block 0x%llx lies outside the volume",
		     where, ULL(block));
		goto lost;
	}
	if (bit(s->page, block)) {
		find(s, R_TWICE, "%s: page block 0x%llx is reached twice",
		     where, ULL(block));
		goto lost;
	}
	set_bit1(s->page, block);
	if (w->unit) {
		set_bit1(s->tree, block);
		block_add(s, &w->unit->pages, block);
	}
	pg = malloc(BS);
	if (!pg) {
		s->nomem = true;
		goto lost;
	}
	if (refs_read_v1x_block(s->vol->dev, &s->vol->vbr, block, pg)) {
		find(s, R_READ, "%s: page block 0x%llx cannot be read", where,
		     ULL(block));
		goto drop;
	}
	s->r->pages++;
	if (!refs_csum_ok(refs_crc64_nvme(pg, BS) == refs_le64(ref + 0x10))) {
		find(s, R_CRC, "%s: page block 0x%llx does not match the checksum of its reference",
		     where, ULL(block));
		goto drop;
	}
	if (refs_le64(pg) != block) {
		find(s, R_HDR_BLOCK, "%s: page block 0x%llx names itself 0x%llx",
		     where, ULL(block), ULL(refs_le64(pg)));
		goto drop;
	}
	clock = refs_le64(pg + 8);
	if (clock > s->vol->ck.clock) {
		if (!s->clock_over++)
			s->clock_first = block;
		if (clock > s->clock_max)
			s->clock_max = clock;
	}
	/* +0x2F counts failed writes (F-V1X-030) */
	if (refs_le64(pg + 0x10) || pg[0x20] != 1 || !zeros(pg + 0x21, 14))
		find(s, R_HDR,
		     "%s: page block 0x%llx: header words +0x10 0x%llx, +0x20 0x%x or the bytes after them",
		     where, ULL(block), ULL(refs_le64(pg + 0x10)), pg[0x20]);
	id = refs_le64(pg + 0x18);
	if (id != w->owner && !(w->moved && (id == OBJ_ROOT || id >= OBJ_USER)))
		find(s, R_OWNER, "%s: page block 0x%llx carries table 0x%llx, its tree is 0x%llx",
		     where, ULL(block), ULL(id), ULL(w->owner));
	return pg;
drop:
	free(pg);
lost:
	s->partial = true;
	if (w->unit)
		w->unit->broken = true;
	return NULL;
}

/* The seven words of an index root (F-V1X-049); false: not usable */
static bool check_iroot(struct walk *w, const u8 *b, u32 len)
{
	const struct kind *k = w->k;
	enum rule id = k != &k_root2 ? R_IROOT : R_R2_ROOT;
	u32 w14;

	if (len < k->size + REFS_V1X_IHDR_SIZE ||
	    refs_le32(b) != k->size || refs_le32(b + 4) != k->sel ||
	    refs_le32(b + 0x0C) != k->schema ||
	    refs_le32(b + 0x10) != k->schema) {
		find(w->s, id, "%s: the index root of the %s has 0x%x, 0x%x, schema 0x%x/0x%x",
		     w->where, k->what, refs_le32(b), refs_le32(b + 4),
		     refs_le32(b + 0x0C), refs_le32(b + 0x10));
		return false;
	}
	w14 = refs_le32(b + 0x14);
	if ((refs_le32(b + 8) & ~k->w8_ok) != k->w8 ||
	    (w14 & 0xFFFF) != k->w14 ||
	    (w14 >> 16 && (!k->crc || w14 >> 16 != REFS_V1X_INTEGRITY_CRC64)) ||
	    refs_le32(b + 0x1C))
		find(w->s, id, "%s: the index root of the %s has +0x08 0x%x, +0x14 0x%x",
		     w->where, k->what, refs_le32(b + 8), w14);
	w->crc = w14 >> 16;
	return true;
}

/*
 * The index header at @h and the row area: every bound, every named row,
 * and what lies between them (dead rows, flag 0x4). @len: bytes up to the
 * end of the page or value. False: the rows cannot be used.
 */
static bool check_node(struct walk *w, const u8 *h, u32 len, bool root,
		       int level)
{
	struct v1 *s = w->s;
	u32 re, ks, ke, n, i, pos, live = 0, found = 0;
	u8 named[BS / 8] = { 0 };
	bool ok = true, odd = false;

	if (len < REFS_V1X_IHDR_SIZE)
		return false;
	re = refs_le32(h + 4);
	ks = refs_le32(h + 0x10);
	n = refs_le32(h + 0x14);
	ke = refs_le32(h + 0x18);
	if (refs_le32(h) != REFS_V1X_IHDR_SIZE || re < REFS_V1X_IHDR_SIZE ||
	    re > ks || ks > ke || ke > len || n > BS / 4 || ke - ks != 4 * n ||
	    refs_le16(h + 0x0E) || refs_le32(h + 0x1C)) {
		find(s, R_IHDR,
		     "%s: index header of the %s: rows 0x%x to 0x%x, key index 0x%x to 0x%x for %u rows, 0x%x bytes there",
		     w->where, w->k->what, refs_le32(h), re, ks, ke, n, len);
		return false;
	}
	if (h[0x0D] != ((root ? REFS_NODE_ROOT : 0) | (h[0x0C] ? 1 : 0)) ||
	    (level >= 0 && h[0x0C] != level) || h[0x0C] >= V1_DEPTH) {
		find(s, R_NODEFL, "%s: node flags 0x%x at level %u in a %s of the %s",
		     w->where, h[0x0D], h[0x0C], root ? "root" : "page below",
		     w->k->what);
		if (h[0x0C] >= V1_DEPTH || (level >= 0 && h[0x0C] != level))
			return false;
	}
	for (i = 0; i < n; i++) {
		u32 off = refs_le32(h + ks + 4 * i), size;
		const u8 *p = h + off;

		if (off < REFS_V1X_IHDR_SIZE || off > re ||
		    re - off < 0x10)
			goto bad;
		size = refs_le32(p);
		if (size < 0x10 || size > re - off ||
		    refs_le16(p + 4) < 0x10 || refs_le16(p + 0x0A) < 0x10 ||
		    (u32)refs_le16(p + 4) + refs_le16(p + 6) > size ||
		    refs_le16(p + 0x0A) > size ||
		    refs_le32(p + 0x0C) > size - refs_le16(p + 0x0A) ||
		    bit(named, off))
			goto bad;
		set_bit1(named, off);
		live += size;
		continue;
bad:
		find(s, R_ROW, "%s: row %u of the %s (offset 0x%x) is out of bounds or named twice",
		     w->where, i, w->k->what, off);
		ok = false;
	}
	for (pos = REFS_V1X_IHDR_SIZE; ok && pos < re;) {
		u32 size = re - pos >= 0x10 ? refs_le32(h + pos) : 0;

		if (size < 0x10 || size > re - pos) {
			find(s, R_ROW, "%s: the row area of the %s breaks off at 0x%x",
			     w->where, w->k->what, pos);
			break;
		}
		odd = odd || size % 8;
		if (bit(named, pos))
			found++;
		else if (!(refs_le16(h + pos + 8) & 0x4))
			find(s, R_DEAD,
			     "%s: the row at 0x%x of the %s is in no key index entry and not marked dead (flags 0x%x)",
			     w->where, pos, w->k->what, refs_le16(h + pos + 8));
		pos += size;
	}
	if (ok && pos == re && found != n) {
		find(s, R_ROW, "%s: %u rows of the %s overlap others", w->where,
		     n - found, w->k->what);
		ok = false;
	}
	if (odd)
		find(s, R_ALIGN, "%s: a row of the %s is not a multiple of 8 bytes long",
		     w->where, w->k->what);
	if (ok && refs_le32(h + 8) != ks - REFS_V1X_IHDR_SIZE - live)
		find(s, R_FREE, "%s: %u free bytes stored in the %s, %u are free",
		     w->where, refs_le32(h + 8), w->k->what,
		     ks - REFS_V1X_IHDR_SIZE - live);
	return ok;
}

static void get_row(const u8 *h, u32 i, struct row *r)
{
	const u8 *p = h + refs_le32(h + refs_le32(h + 0x10) + 4 * i);

	r->key = p + refs_le16(p + 4);
	r->klen = refs_le16(p + 6);
	r->flags = refs_le16(p + 8);
	r->val = p + refs_le16(p + 0x0A);
	r->vlen = refs_le32(p + 0x0C);
	r->size = refs_le32(p);
}

static enum rule order_rule(const struct walk *w)
{
	return w->k->ord == ORD_ATTR ? R_ORDER_ATTR :
	       w->k->ord == ORD_SD ? R_ORDER_SD : R_ORDER;
}

/* A leaf key against the one before it and the separators above it */
/* The allocators and the second roots: their keys are ranges of blocks */
static bool block_ranges(const struct kind *k)
{
	return k == &k_alloc || k == &k_root2;
}

/*
 * A separator there is one block, not below the last one on its left and
 * below the first one on its right (F-V1X-061)
 */
static void check_range(struct walk *w, const struct row *r,
			const struct row *lo, const struct row *hi)
{
	u64 start = refs_le64(r->key), last = start + refs_le64(r->key + 8) - 1;

	if (lo && lo->klen == 16 && refs_le64(lo->key) >= start)
		find(w->s, R_AL_SEP,
		     "%s: the separator 0x%llx before a page of the %s is not below its first block 0x%llx",
		     w->where, ULL(refs_le64(lo->key)), w->k->what, ULL(start));
	if (hi && hi->klen == 16 && refs_le64(hi->key) < last)
		find(w->s, R_AL_SEP,
		     "%s: the separator 0x%llx of a page of the %s is below its last block 0x%llx",
		     w->where, ULL(refs_le64(hi->key)), w->k->what, ULL(last));
}

static void check_key(struct walk *w, const struct row *r,
		      const struct row *lo, const struct row *hi)
{
	struct v1 *s = w->s;
	bool tie;
	int c;

	if (w->k->klen && r->klen != w->k->klen) {
		find(s, R_ORDER, "%s: a key of %u bytes in the %s, %u expected",
		     w->where, r->klen, w->k->what, w->k->klen);
		return;
	}
	if (w->have_last) {
		c = key_cmp(s, w->k->ord, w->last, w->lastlen, r->key, r->klen,
			    &tie);
		if (tie)
			find(s, R_SAMENAME,
			     "%s: two rows of the %s differ only in the case of their name",
			     w->where, w->k->what);
		else if (c >= 0)
			find(s, order_rule(w),
			     "%s: row %llu of the %s is not above the one before it",
			     w->where, ULL(w->rows), w->k->what);
	}
	if (block_ranges(w->k)) {
		check_range(w, r, lo, hi);
	} else if (lo) {
		c = key_cmp(s, w->k->ord, lo->key, lo->klen, r->key, r->klen,
			    &tie);
		if (c >= 0)
			find(s, R_BOUNDS,
			     "%s: row %llu of the %s is not above the separator before its page",
			     w->where, ULL(w->rows), w->k->what);
		/* a search without the tie rule goes left (F-V1X-057 (c)) */
		else if (tie)
			s->hidden++;
	}
	if (hi && !block_ranges(w->k)) {
		c = key_cmp(s, w->k->ord, r->key, r->klen, hi->key, hi->klen,
			    &tie);
		if (c > 0)
			find(s, R_BOUNDS, "%s: row %llu of the %s is above its page's separator",
			     w->where, ULL(w->rows), w->k->what);
	}
	if (r->klen <= BS && w->last) {
		memcpy(w->last, r->key, r->klen);
		w->lastlen = r->klen;
		w->have_last = true;
	}
}

/* Part of a tree cannot be followed */
static void walk_lost(struct walk *w)
{
	w->broken = true;
	w->s->partial = true;
	if (w->unit)
		w->unit->broken = true;
}

/* Where a key index must end (F-V1X-051): @end bytes behind its header */
static void check_kend(struct walk *w, const u8 *h, u32 end, const char *what)
{
	if (refs_le32(h + 0x18) != end)
		find(w->s, R_KIDX_END,
		     "%s: the key index of %s ends 0x%x behind its header, 0x%x expected",
		     w->where, what, refs_le32(h + 0x18), end);
}

static void walk_node(struct walk *w, const u8 *h, u32 len, bool root,
		      int level, const struct row *lo, const struct row *hi)
{
	struct v1 *s = w->s;
	struct row r, prev;
	u32 i, n;

	if (!check_node(w, h, len, root, level)) {
		walk_lost(w);
		return;
	}
	n = refs_le32(h + 0x14);
	if (root)
		w->level = h[0x0C];
	if (!h[0x0C]) {
		w->leaves++;
		if (!n && !root && w->owner != 0x0D)
			find(s, R_EMPTY, "%s: a page of the %s without rows",
			     w->where, w->k->what);
		for (i = 0; i < n; i++) {
			get_row(h, i, &r);
			check_key(w, &r, lo, hi);
			w->rows++;
			w->row(w, &r);
		}
		return;
	}
	if (!n)
		find(s, R_IHDR, "%s: an inner node of the %s without rows",
		     w->where, w->k->what);
	for (i = 0; i < n; i++) {
		bool last = i == n - 1, tie;
		u8 *pg;

		get_row(h, i, &r);
		/* exactly the last row carries flag 0x2 (F-V1X-034) */
		if (r.flags != (last ? 0x2 : 0))
			find(s, R_ROWFLAG, "%s: inner row %u of %u of the %s has flags 0x%x",
			     w->where, i, n, w->k->what, r.flags);
		if (!last && i &&
		    key_cmp(s, w->k->ord, prev.key, prev.klen, r.key, r.klen,
			    &tie) >= 0)
			find(s, order_rule(w),
			     "%s: separator %u of the %s is not above the one before it",
			     w->where, i, w->k->what);
		if (!last && block_ranges(w->k) &&
		    (r.klen != 16 || refs_le64(r.key + 8) != 1))
			find(s, R_AL_SEP,
			     "%s: separator %u of the %s, %u bytes: its second word is not 1",
			     w->where, i, w->k->what, r.klen);
		pg = page_get(w, r.val, r.vlen);
		if (!pg) {
			w->broken = true;
			prev = r;
			continue;
		}
		w->below++;
		if (refs_le64(pg + 0x30) != 8) {
			find(s, R_PGROOT,
			     "%s: page block 0x%llx below the root has 0x%llx at +0x30",
			     w->where, ULL(refs_le64(pg)),
			     ULL(refs_le64(pg + 0x30)));
			walk_lost(w);
		} else {
			check_kend(w, pg + 0x38, BS - 0x38,
				   "a page below the root");
			walk_node(w, pg + 0x38, BS - 0x38, false,
				  h[0x0C] - 1, i ? &prev : lo,
				  last ? hi : &r);
		}
		free(pg);
		prev = r;
	}
}

/* Walk the tree whose root lies at @base; false: its root is unusable */
static bool walk_tree(struct walk *w, const u8 *base, u32 len)
{
	struct v1 *s = w->s;
	const struct kind *k = w->k;
	u64 cnt;

	w->base = base;
	if (len < 0x28 || !check_iroot(w, base, len)) {
		walk_lost(w);
		return false;
	}
	w->last = malloc(BS);
	if (!w->last)
		s->nomem = true;
	walk_node(w, base + k->size, len - k->size, true, -1, NULL, NULL);
	free(w->last);
	w->last = NULL;
	if (w->broken)
		return true;
	if (refs_le32(base + 0x18) != w->below)
		find(s, R_BELOW, "%s: %u pages below stored in the %s, %llu found",
		     w->where, refs_le32(base + 0x18), k->what, ULL(w->below));
	cnt = refs_le64(base + 0x20);
	if (k->global && cnt != w->rows) {
		bool low = (s64)cnt < (s64)w->rows;

		find(s, k == &k_objtab && low ? R_ROWS_OBJ : R_ROWS_GLOBAL,
		     "%s: %llu rows stored in the %s, %llu found",
		     w->where, ULL(cnt), k->what, ULL(w->rows));
	}
	if (k == &k_dirrec && w->level && cnt != w->rows)
		find(s, R_ROWS_REC, "%s: %llu attribute rows stored in the %s, %llu found",
		     w->where, ULL(cnt), k->what, ULL(w->rows));
	if (k == &k_dirrec && !w->level && cnt)
		find(s, R_ROWS_LEAF, "%s: row count %llu in a %s without pages, Windows keeps 0",
		     w->where, ULL(cnt), k->what);
	return true;
}

static void want_flags(struct walk *w, const struct row *r, u16 flags)
{
	if (r->flags != flags)
		find(w->s, R_ROWFLAG, "%s: a row of the %s has flags 0x%x, 0x%x expected",
		     w->where, w->k->what, r->flags, flags);
}

/* ---- second index roots: every table's own page allocator (F-V1X-051) ---- */

/* One cluster of a table: an allocator row of 4 bits, one per block */
static void root2_row(struct walk *w, const struct row *r)
{
	u32 i, clear = 0, at = 0, best = 0, from = 0, run = 0;
	struct unit *u = w->unit;
	struct v1 *s = w->s;
	const u8 *v = r->val;
	u64 start, map;

	want_flags(w, r, 0);
	start = r->vlen >= 8 ? refs_le64(v) : 0;
	/* the key is the start of the value, stored once */
	if (r->vlen != 0x40 || r->klen != 16 || r->key != v ||
	    r->size != 0x50 || !start || start % BPC || start >= s->nblocks ||
	    refs_le64(v + 8) != BPC || refs_le32(v + 0x10) != 0x40 ||
	    refs_le32(v + 0x14) != BPC || refs_le32(v + 0x18) ||
	    refs_le32(v + 0x28) != 1 || refs_le32(v + 0x2C) ||
	    refs_le32(v + 0x30) != 0x38 || refs_le32(v + 0x34) != 8 ||
	    refs_le64(v + 0x38) >> BPC) {
		find(s, R_R2_ROW,
		     "%s: the row at block 0x%llx of its second root (%u bytes) is not one cluster of 4 bits",
		     w->where, ULL(start), r->vlen);
		w->broken = true;
		s->partial = true;
		return;
	}
	map = refs_le64(v + 0x38);
	for (i = 0; i < BPC; i++) {
		if (map & (1U << i)) {
			block_add(s, &u->marks, start + i);
			run = 0;
			continue;
		}
		clear++;
		if (!run++)
			at = i;
		if (run > best) {
			best = run;
			from = at;
		}
	}
	if (refs_le32(v + 0x1C) != clear || refs_le32(v + 0x20) != from ||
	    refs_le32(v + 0x24) != best)
		find(s, R_R2_BITS,
		     "%s: row 0x%llx of its second root: free %u, longest run %u+%u; its bitmap has %u, %u+%u",
		     w->where, ULL(start), refs_le32(v + 0x1C),
		     refs_le32(v + 0x20), refs_le32(v + 0x24), clear, from,
		     best);
	u->blocks += BPC;
	u->clear += clear;
	if (bit(s->named, start / BPC))
		find(s, R_R2_TWICE,
		     "%s: cluster 0x%llx is in the second root of two tables, or twice in one",
		     w->where, ULL(start / BPC));
	set_bit1(s->named, start / BPC);
	block_add(s, &u->clus, start / BPC);
}

/* The pages of a table against the set bits and clusters it owns */
static void check_unit(struct v1 *s, struct unit *u, const char *where)
{
	u64 i;

	sort(u->pages.b, u->pages.n, sizeof(u64), u64_cmp);
	sort(u->marks.b, u->marks.n, sizeof(u64), u64_cmp);
	sort(u->clus.b, u->clus.n, sizeof(u64), u64_cmp);
	for (i = 0; i < u->pages.n; i++) {
		u64 b = u->pages.b[i];

		if (!block_in(&u->clus, b / BPC))
			find(s, R_R2_OUTSIDE,
			     "%s: page block 0x%llx lies in no cluster of its second root",
			     where, ULL(b));
		else if (!block_in(&u->marks, b))
			find(s, R_R2_PAGE,
			     "%s: page block 0x%llx is in use, but free in its second root",
			     where, ULL(b));
	}
	for (i = 0; !u->broken && i < u->marks.n; i++)
		if (!block_in(&u->pages, u->marks.b[i]))
			find(s, R_R2_STALE,
			     "%s: block 0x%llx is set in its second root and no page of it",
			     where, ULL(u->marks.b[i]));
}

static void unit_free(struct unit *u)
{
	free(u->pages.b);
	free(u->marks.b);
	free(u->clus.b);
}

/*
 * The second root at @base, @len bytes up to the end of the page or record,
 * after the first one was walked: a page that holds its rows is a page of
 * the same table, so the set bits are judged at the end. @embedded: in a file
 * record at level 0, whose row count stays 0.
 */
static void second_root(struct walk *first, const u8 *base, u32 len,
			bool embedded)
{
	struct unit *u = first->unit;
	struct v1 *s = first->s;
	struct walk w = { .s = s, .k = &k_root2, .owner = first->owner,
			  .moved = first->moved, .unit = u,
			  .where = first->where, .row = root2_row };
	u64 cnt;

	if (!walk_tree(&w, base, len))
		return;
	if (w.broken)
		return;
	check_kend(&w, base + k_root2.size, len - k_root2.size,
		   "the second root");
	cnt = refs_le64(base + 0x20);
	if (cnt != (embedded ? 0 : w.rows))
		find(s, embedded && cnt == w.rows ? R_R2_COUNT_REC : R_R2_COUNT,
		     "%s: %llu rows stored in its second root, %llu found%s",
		     w.where, ULL(cnt), ULL(w.rows),
		     embedded ? " (0 is stored in a record without pages)" : "");
	if (refs_le64(base + 0x28) != u->blocks ||
	    refs_le64(base + 0x30) != u->clear)
		find(s, R_R2_SUM,
		     "%s: its second root counts %llu blocks, %llu free; its rows have %llu, %llu",
		     w.where, ULL(refs_le64(base + 0x28)),
		     ULL(refs_le64(base + 0x30)), ULL(u->blocks),
		     ULL(u->clear));
	check_unit(s, u, w.where);
}

/* A tree whose root is a page, by its reference */
static void walk_page(struct walk *w, const u8 *ref, u32 avail)
{
	struct unit u = { 0 };
	const u8 *h;
	u8 *pg;

	/* the allocators' pages lie in the runs of table 0xc */
	if (!w->k->w8)
		w->unit = &u;
	pg = page_get(w, ref, avail);
	if (!pg) {
		w->broken = true;
		goto out;
	}
	h = pg + 0x30 + w->k->size;
	if (walk_tree(w, pg + 0x30, BS - 0x30) && !w->broken)
		check_kend(w, h, w->k->kend - (h - pg), "the root page");
	/* at a fixed place, so also when the first root is damaged */
	if (w->unit)
		second_root(w, pg + w->k->kend, BS - w->k->kend, false);
	free(pg);
out:
	unit_free(&u);
	w->unit = NULL;
}

/* ---- data stream tables ---- */

struct extents {
	u64 blocks;		/* mapped by the rows */
	u64 end;		/* end of the last one */
	bool crc;		/* the root enables checksums */
	bool enforced;
	u32 bad;		/* blocks that do not match */
};

static void ext_data(struct walk *w, const struct row *r, u64 block, u64 n)
{
	struct extents *x = w->ctx;
	struct v1 *s = w->s;
	u8 *buf = malloc(BS);
	u64 i;

	if (!buf) {
		s->nomem = true;
		return;
	}
	for (i = 0; i < n; i++) {
		if (refs_read_v1x_block(s->vol->dev, &s->vol->vbr, block + i,
					buf)) {
			find(s, R_READ, "%s: data block 0x%llx cannot be read",
			     w->where, ULL(block + i));
			break;
		}
		if (refs_crc64_nvme(buf, BS) == refs_le64(r->val + 0x20 + 8 * i))
			continue;
		x->bad++;
		find(s, x->enforced ? R_DATACRC : R_DATACRC_OFF,
		     "%s: data block 0x%llx does not match its checksum",
		     w->where, ULL(block + i));
	}
	free(buf);
}

/* One extent row (F-V1X-016, F-V1X-020) */
static void ext_row(struct walk *w, const struct row *r)
{
	struct extents *x = w->ctx;
	struct v1 *s = w->s;
	u64 vcn, n, block, i;
	bool fresh = true;

	want_flags(w, r, 0);
	if (r->vlen < 0x20 || r->klen != 16) {
		find(s, R_EXTENT, "%s: an extent row of %u bytes", w->where,
		     r->vlen);
		s->partial = true;
		return;
	}
	vcn = refs_le64(r->val);
	n = refs_le64(r->val + 8);
	block = refs_le64(r->val + 0x10);
	if (memcmp(r->key, r->val, 16))
		find(s, R_EXTENT,
		     "%s: the key of the extent at block 0x%llx does not repeat its start and count",
		     w->where, ULL(vcn));
	if (!n || (vcn | n | block) % BPC) {
		find(s, R_EXTENT, "%s: extent (0x%llx, 0x%llx, at 0x%llx) is not in whole clusters",
		     w->where, ULL(vcn), ULL(n), ULL(block));
		s->partial = true;
		return;
	}
	if (!block || block >= s->nblocks || n > s->nblocks - block) {
		find(s, R_RANGE, "%s: extent (0x%llx, 0x%llx, at 0x%llx) lies outside the volume",
		     w->where, ULL(vcn), ULL(n), ULL(block));
		s->partial = true;
		return;
	}
	if (vcn < x->end || vcn > U64_MAX - n)
		find(s, R_EXTENT, "%s: extent (0x%llx, 0x%llx) overlaps the one before it",
		     w->where, ULL(vcn), ULL(n));
	else
		x->end = vcn + n;
	x->blocks += n;
	s->work += n / BPC;
	if (s->work > WORK_BUDGET(s->nclusters)) {
		if (!s->count[R_LIMIT])
			find(s, R_LIMIT,
			     "the extents name more than %llu clusters in all: the rest is not checked",
			     ULL(WORK_BUDGET(s->nclusters)));
		s->partial = true;
		return;
	}
	for (i = block / BPC; i < (block + n) / BPC; i++) {
		if (bit(s->data, i)) {
			if (fresh)
				find(s, R_OVERLAP, "%s: cluster 0x%llx belongs to two extents",
				     w->where, ULL(i));
			fresh = false;
		}
		set_bit1(s->data, i);
	}
	if (r->val[0x18] != x->crc || r->val[0x19] || r->val[0x1B] != 8 ||
	    r->val[0x1A] != (x->crc ? REFS_CSUM_CRC64 : 0) ||
	    refs_le32(r->val + 0x1C) != (x->crc ? 8 * n : 0) ||
	    r->vlen != 0x20 + (x->crc ? 8 * n : 0)) {
		find(s, R_EXTENT,
		     "%s: checksum words of the extent at block 0x%llx: %u, %u, %u, length %u in a row of %u bytes",
		     w->where, ULL(block), r->val[0x18], r->val[0x1A],
		     r->val[0x1B], refs_le32(r->val + 0x1C), r->vlen);
		return;
	}
	/* once per cluster, so at most one pass over the volume */
	if (x->crc && fresh)
		ext_data(w, r, block, n);
}

/* The 352-byte value of a stream table; false: it could not be walked */
static bool check_stream(struct walk *in, const struct row *r,
			 const char *where, struct extents *x)
{
	struct v1 *s = in->s;
	struct walk w = { .s = s, .k = &k_stream, .owner = in->owner,
			  .moved = in->moved, .unit = in->unit, .where = where, .row = ext_row,
			  .ctx = x };

	memset(x, 0, sizeof(*x));
	if (r->vlen != STREAM_LEN) {
		find(s, R_IROOT, "%s: a stream table of %u bytes, %u expected",
		     where, r->vlen, STREAM_LEN);
		s->partial = true;
		return false;
	}
	x->crc = refs_le16(r->val + 0x16) == REFS_V1X_INTEGRITY_CRC64;
	x->enforced = !(refs_le32(r->val + 8) & 2);
	if (!walk_tree(&w, r->val, r->vlen) || w.broken)
		return false;
	if (w.level > 1 || (w.level && w.leaves != 1))
		find(s, R_LEAVES,
		     "%s: a stream table with %u levels and %u leaves (Windows was only seen with one leaf)",
		     where, w.level + 1, w.leaves);
	return true;
}

/* ---- records ---- */

struct rec {
	u64 dir;		/* the directory whose table holds it */
	bool is_dir;
	bool journal;		/* the Change Journal's (F-V1X-054) */
	u32 tag;		/* of its reparse attribute */
	u32 nf0;		/* its 0xF0 attributes */
	u64 jmax;		/* the maximum size there */
	u64 jsize;		/* the size of its stream */
	const u8 *si;
	const struct row *row;	/* its own, in the directory's table */
	u32 data;		/* unnamed 0x80 attributes */
	u32 n38;
	u32 n90;
	u32 reparse;
	struct dir *d;		/* a directory's own record */
	/* the value being joined from its parts (F-STRM-007) */
	bool open;
	u32 total;
	u32 next;
	u8 key[64];
	u32 keylen;
};

static void split_end(struct walk *w, struct rec *c)
{
	if (c->open)
		find(w->s, R_SPLIT, "%s: an attribute of 0x%x bytes ends at 0x%x",
		     w->where, c->total, c->next);
	c->open = false;
}

/* A part of an attribute value: contiguous from 0 to its total length */
static void split_part(struct walk *w, struct rec *c, const struct row *r)
{
	u32 total = refs_le32(r->key), off = refs_le32(r->key + 4);
	u32 rest = r->klen - 8, max;

	if (rest > sizeof(c->key))
		rest = sizeof(c->key);
	if (!off) {
		split_end(w, c);
		c->total = total;
		c->next = 0;
		c->keylen = rest;
		memcpy(c->key, r->key + 8, rest);
		c->open = true;
	}
	if (!c->open || c->total != total || c->next != off ||
	    c->keylen != rest || memcmp(c->key, r->key + 8, rest) ||
	    r->vlen > total - off || !r->vlen) {
		find(w->s, R_SPLIT,
		     "%s: attribute 0x%x: a part of 0x%x bytes at 0x%x of 0x%x does not follow",
		     w->where, refs_le32(r->key + 8), r->vlen, off, total);
		c->open = false;
		return;
	}
	c->next += r->vlen;
	if (c->next == total)
		c->open = false;
	/* a full part fills a row of 0x1010 bytes (F-V1X-045 (c)) */
	max = 0x1000 - ((r->klen + 7) & ~7U);
	if (r->klen < 0x1000 && (r->vlen > max || (c->open && r->vlen != max)))
		find(w->s, R_PART,
		     "%s: attribute 0x%x: a part of 0x%x bytes at 0x%x of 0x%x, 0x%x fit a row",
		     w->where, refs_le32(r->key + 8), r->vlen, off, total, max);
}

/* The size in the record of @c has to be @size (spec 058 R12) */
static void keep_size(struct v1 *s, const struct rec *c, u64 size)
{
	const struct refs_strict_fix in = {
		.cls = REFS_CLS_SIZE, .field = REFS_WREC_F_SIZE,
		.dir = c->dir, .want = size,
	};
	struct refs_strict_fix *f;

	if (!s->r->keep || c->journal)
		return;
	f = refs_strict_new_fix(s->r, &in, c->row->klen);
	if (f)
		memcpy(f->key, c->row->key, c->row->klen);
	else
		s->nomem = true;
}

/* The stream summary against the standard information and the extents */
static void check_sizes(struct walk *w, struct rec *c, const u8 *v,
			const struct extents *x, bool walked)
{
	struct v1 *s = w->s;
	const char *where = w->where;
	u64 alloc = refs_le64(v + 0x34), size = refs_le64(v + 0x3C);
	u64 vdl = refs_le64(v + 0x44), bytes = refs_le64(v + 0x4C);
	u64 si_size = refs_le64(c->si + 0x40), si_alloc = refs_le64(c->si + 0x48);
	u32 attr = refs_le32(c->si + 0x20);
	bool sparse = attr & ATTR_SPARSE;

	if (c->journal) {
		/* made at its full size, the record keeps 0 (F-V1X-054) */
		if (si_size || si_alloc || attr != ATTR_ARCHIVE ||
		    alloc != size || vdl != size)
			find(s, R_JOURNAL,
			     "%s: the change journal has attributes 0x%x, sizes %llu, %llu in the record and %llu, %llu, valid %llu in its stream table",
			     where, attr, ULL(si_size), ULL(si_alloc),
			     ULL(size), ULL(alloc), ULL(vdl));
		si_size = size;
		si_alloc = sparse ? bytes : alloc;
		c->jsize = size;
	}
	if ((refs_le32(v + 0x28) & 0x7FFFFFFF) != 1)
		find(s, R_STREAMFL,
		     "%s: the stream summary starts with 0x%x, 1 or 0x80000001 expected",
		     where, refs_le32(v + 0x28));
	if (size != si_size) {
		find(s, R_SIZE, "%s: size %llu in the record, %llu in its stream table",
		     where, ULL(si_size), ULL(size));
		keep_size(s, c, size);
	}
	if (size > U64_MAX - CLUSTER || alloc != (size + CLUSTER - 1) / CLUSTER * CLUSTER)
		find(s, R_ALLOCSZ, "%s: allocated size %llu for a size of %llu",
		     where, ULL(alloc), ULL(size));
	if (si_alloc != (sparse ? bytes : alloc))
		find(s, sparse ? R_SPALLOC : R_SIALLOC,
		     "%s: allocated size %llu in the record, %llu in its stream table",
		     where, ULL(si_alloc), ULL(sparse ? bytes : alloc));
	/* clearing the sparse flag leaves the word, 1.1 cannot do that */
	if (!sparse && bytes && (bytes != alloc || s->pure11))
		find(s, R_OLDALLOC,
		     "%s: %llu bytes allocated stored on a file that is not sparse, %llu are",
		     where, ULL(bytes), ULL(alloc));
	if (vdl > size)
		find(s, R_VDL, "%s: valid data length %llu above the size %llu",
		     where, ULL(vdl), ULL(size));
	if (sparse != !!(refs_le16(v + 0x2A) & 0x8000))
		find(s, R_SPARSE, "%s: attributes 0x%x, stream flags 0x%x",
		     where, attr, refs_le16(v + 0x2A));
	if (!walked)
		return;
	if (x->blocks * BS != (sparse ? bytes : alloc))
		find(s, R_EXTSZ, "%s: the extents map %llu bytes, %llu are allocated",
		     where, ULL(x->blocks * BS), ULL(sparse ? bytes : alloc));
	if (x->end * BS > alloc)
		find(s, R_EXTSZ, "%s: the extents end at %llu, the allocation at %llu",
		     where, ULL(x->end * BS), ULL(alloc));
	/* the system folder's stream has them without the bit (F-V1X-049) */
	if (x->crc != !!(attr & ATTR_INTEGRITY) && c->dir != OBJ_SYSTEM)
		find(s, R_INTEG, "%s: attributes 0x%x, checksums %s in the stream table",
		     where, attr, x->crc ? "on" : "off");
}

/*
 * The parent and name a directory keeps in its 0x38 attribute (F-V1X-050).
 * The name length is read as the u16 at +0x54: the bytes +0x57 to +0x59
 * are not initialised on Windows' volumes. The value length is a multiple of 8
 * plus 4 that holds the name, as on every directory of the lab images (the
 * formula in F-V1X-050 gives 8 more for some name lengths). The folders made
 * by format on 1.1 have 0 at +0x5C.
 */
static void check_attr38(struct walk *w, struct rec *c, const struct row *r)
{
	const u8 *v = r->val;
	u32 n = 0;

	if (r->vlen >= 0x5E + 2 && !v[0x56])
		n = refs_le16(v + 0x54);
	if (!n || n > (r->vlen - 0x5E) / 2 ||
	    refs_le32(v) || refs_le32(v + 4) != 0x52 + 2 * n ||
	    refs_le16(v + 8) != 0x0C || refs_le16(v + 0x0A) != 1 ||
	    refs_le16(v + 0x5A) != 0x30 ||
	    (refs_le16(v + 0x5C) != 2 && c->dir >= OBJ_USER) ||
	    r->vlen != ((0x5A + 2 * n + 7) & ~7U) + 4) {
		find(w->s, R_DIRREC,
		     "%s: the 0x38 attribute (%u bytes) is not in the form Windows writes",
		     w->where, r->vlen);
		return;
	}
	if (c->d) {
		c->d->have38 = true;
		c->d->parent38 = refs_le64(v + 0x0C);
		c->d->name38 = refs_crc64_nvme(v + 0x5E, 2 * n);
		if (c->dir == OBJ_ROOT &&
		    (c->d->parent38 != OBJ_ROOT || n != 1 ||
		     refs_le16(v + 0x5E) != '.'))
			find(w->s, R_DIRREC,
			     "%s: the root directory names the parent 0x%llx, not itself as \".\"",
			     w->where, ULL(c->d->parent38));
	}
}

/* The constant start of the 0x90 attribute, zeros after it (F-V1X-050) */
static const u8 body90[0x24] = {
	0, 0, 0, 0, 0x80, 0, 0, 0, 0x0C, 0, 0, 0, 0x30, 0, 0, 0,
	0x40, 0x02, 0x01, 0, 0x16, 0, 0, 0, 0x10, 0, 0, 0, 0x70, 0, 0, 0,
	0x70, 0, 0, 0,
};

/* One attribute row of a record */
static void attr_row(struct walk *w, const struct row *r)
{
	struct rec *c = w->ctx;
	struct v1 *s = w->s;
	struct extents x;
	bool named, walked;
	u32 type;

	if (r->klen < 12) {
		find(s, R_ATTR, "%s: an attribute key of %u bytes", w->where,
		     r->klen);
		return;
	}
	type = refs_le32(r->key + 8);
	named = r->klen > 14 || (r->klen == 14 && refs_le16(r->key + 12));
	split_part(w, c, r);
	want_flags(w, r, type == 0x80 ? REFS_V1X_ROW_FLAG_EMBEDDED : 0);
	switch (type) {
	case 0x80:
		if (c->is_dir || named || r->klen != 14 || c->data++) {
			find(s, R_ATTR, "%s: data attribute %u, key of %u bytes, in a %s record",
			     w->where, c->data, r->klen,
			     c->is_dir ? "directory" : "file");
			s->partial = true;
			return;
		}
		walked = check_stream(w, r, w->where, &x);
		if (r->vlen == STREAM_LEN)
			check_sizes(w, c, r->val, &x, walked);
		return;
	case 0x38:
		if (!c->is_dir || c->n38++)
			break;
		check_attr38(w, c, r);
		return;
	case 0x90:
		if (!c->is_dir || c->n90++)
			break;
		if (r->vlen != 0x94 || r->klen != 0x14 ||
		    memcmp(r->key + 12, "$\0I\0003\0000\0", 8) ||
		    memcmp(r->val, body90, sizeof(body90)) ||
		    !zeros(r->val + sizeof(body90), 0x94 - sizeof(body90)))
			find(s, R_DIRREC,
			     "%s: the 0x90 attribute (%u bytes) is not the constant Windows writes",
			     w->where, r->vlen);
		return;
	case 0xB0:
		if (s->pure11)
			find(s, R_ATTR11, "%s: a named stream on a 1.1 volume",
			     w->where);
		return;
	case 0xC0:
		/* the reparse buffer is behind a value header (F-V1X-021) */
		if (!c->reparse++ && r->vlen >= 0x10)
			c->tag = refs_le32(r->val + 0x0C);
		return;
	case 0xF0:
		if (!c->journal)
			break;
		c->nf0++;
		if (r->klen != 14 || r->vlen != 44 || refs_le32(r->val) ||
		    refs_le32(r->val + 4) != 0x20 ||
		    refs_le32(r->val + 8) != 0x0C ||
		    refs_le64(r->val + 0x14) || refs_le64(r->val + 0x24))
			find(s, R_JOURNAL,
			     "%s: its attribute 0xF0 (%u bytes) is not in the form Windows writes",
			     w->where, r->vlen);
		if (r->vlen >= 0x14)
			c->jmax = refs_le64(r->val + 0x0C);
		return;
	}
	find(s, R_ATTR, "%s: attribute 0x%x in a %s record", w->where, type,
	     c->is_dir ? "directory" : "file");
}

/* The security reference: a key of table 0x530 (F-V1X-046 (b)) */
static void check_sdref(struct v1 *s, const struct rec *c, const char *where)
{
	u32 hash = refs_le32(c->si + 0x38), idx = refs_le32(c->si + 0x3C);
	u64 key = (u64)hash << 32 | idx;

	/* a system file of 0x520 has none */
	if (!key && c->dir == OBJ_SYSTEM)
		return;
	if (s->nsds && bsearch(&key, s->sds, s->nsds, sizeof(key), u64_cmp))
		return;
	find(s, R_SDREF, "%s: security reference 0x%x, 0x%x names no descriptor",
	     where, hash, idx);
}

/* A record: a file's name row or a directory's 0x10 row */
/* The record of the Change Journal (F-V1X-054 (a), (b)) */
static void check_journal(struct v1 *s, const struct rec *c, const char *where)
{
	if (c->nf0 != 1 || c->jmax != c->jsize)
		find(s, R_JOURNAL,
		     "%s: the change journal has %u attributes 0xF0, a maximum of %llu bytes and a size of %llu",
		     where, c->nf0, ULL(c->jmax), ULL(c->jsize));
	if (refs_le64(c->si + 0x50) || refs_le64(c->si + 0x58))
		find(s, R_JOURNAL, "%s: the change journal has a USN 0x%llx, 0x%llx of its own",
		     where, ULL(refs_le64(c->si + 0x50)),
		     ULL(refs_le64(c->si + 0x58)));
}

static void check_record(struct walk *dw, const struct row *r, struct dir *d,
			 char *where, size_t wlen)
{
	struct v1 *s = dw->s;
	struct rec c = { .dir = dw->owner, .is_dir = d, .d = d };
	/* flag 0x8 of a file's row: never moved or renamed (F-V1X-053) */
	struct walk w = { .s = s, .k = d ? &k_dirrec : &k_filerec,
			  .owner = dw->owner,
			  .moved = !d && !(r->flags & REFS_V1X_ROW_FLAG_EMBEDDED),
			  .where = where, .row = attr_row,
			  .ctx = &c };
	struct unit u = { 0 };
	u32 attr, flags;

	if (r->vlen != REC_LEN) {
		find(s, R_REC, "%s: a record of %u bytes in object 0x%llx, %u expected",
		     d ? "directory" : "file", r->vlen, ULL(dw->owner),
		     REC_LEN);
		s->partial = true;
		return;
	}
	c.si = r->val + SI_OFF;
	c.row = r;
	attr = refs_le32(c.si + 0x20);
	c.journal = !d && dw->owner == OBJ_SYSTEM &&
		    refs_le64(c.si + 0x28) == OBJ_SYSTEM &&
		    refs_le64(c.si + 0x30) == JOURNAL_NUM;
	/* a directory's pages are the object's, a file has its own */
	w.unit = d ? dw->unit : &u;
	if (d)
		snprintf(where, wlen, "directory 0x%llx", ULL(d->id));
	else
		snprintf(where, wlen, "file 0x%llx:%llu",
			 ULL(refs_le64(c.si + 0x28)), ULL(refs_le64(c.si + 0x30)));
	if (walk_tree(&w, r->val, REC_ROOT2) && !w.broken) {
		check_kend(&w, r->val + w.k->size, REC_ROOT2 - w.k->size,
			   "the record");
		split_end(&w, &c);
		/* format's file 0x520:0x100 has none */
		if (!d && c.data != 1 && (c.data || dw->owner != OBJ_SYSTEM))
			find(s, R_ATTR, "%s: %u data attributes", where, c.data);
		if (d && (c.n38 != 1 || c.n90 != 1))
			find(s, R_DIRREC,
			     "%s: %u attributes 0x38 and %u attributes 0x90, one of each expected",
			     where, c.n38, c.n90);
		if (!c.reparse != !(attr & ATTR_REPARSE))
			find(s, R_REPARSE, "%s: attributes 0x%x with %u reparse attributes",
			     where, attr, c.reparse);
		if (c.reparse && attr & ATTR_REPARSE &&
		    (refs_le32(c.si + 0x64) != c.tag ||
		     refs_le32(c.si + 0x60) != (c.tag & 0xFFFF)))
			find(s, R_TAG, "%s: reparse tag 0x%x, its record says 0x%x, 0x%x",
			     where, c.tag, refs_le32(c.si + 0x64),
			     refs_le32(c.si + 0x60));
		if (c.journal)
			check_journal(s, &c, where);
	}
	if (refs_le16(c.si + 0x70) != 1)
		find(s, R_LINKS, "%s: link count %u, 1.x keeps 1", where,
		     refs_le16(c.si + 0x70));
	check_sdref(s, &c, where);
	flags = refs_le32(c.si + 0x24);
	if (flags && (!d || flags != 1))
		find(s, R_SIFLAG, "%s: the flags of its record are 0x%x", where,
		     flags);
	if (d) {
		if (refs_le64(c.si + 0x28) != d->id || refs_le64(c.si + 0x30))
			find(s, R_DIRREC, "%s: its record names 0x%llx, 0x%llx",
			     where, ULL(refs_le64(c.si + 0x28)),
			     ULL(refs_le64(c.si + 0x30)));
		if (!(attr & (ATTR_DIR | ATTR_DIRREF)))
			find(s, R_DIRREC, "%s: attributes 0x%x without a directory bit",
			     where, attr);
		if (!zeros(r->val + REC_ROOT2, REC_LEN - REC_ROOT2))
			find(s, R_DIRREC, "%s: bytes after the key index of the record",
			     where);
		d->have_rec = true;
		d->attr = attr;
		d->tag = c.reparse ? c.tag : 0;
		d->removed = flags;
		d->rec_next = refs_le64(c.si + 0x68);
		s->r->counters++;
		return;
	}
	second_root(&w, r->val + REC_ROOT2, REC_LEN - REC_ROOT2, !w.level);
	unit_free(&u);
}

/* ---- directories ---- */

static bool keep_name(struct v1 *s, struct filelist *l, u64 dir, u64 num,
		      const u8 *name, u32 len)
{
	struct file *f;

	f = room(s, l->f, l->n, &l->cap, sizeof(*f));
	if (!f)
		return false;
	l->f = f;
	while (len > s->namescap - s->nameslen) {
		u32 cap = s->namescap ? 2 * s->namescap : 1 << 16;
		u8 *p = cap > s->namescap ? realloc(s->names, cap) : NULL;

		if (!p) {
			s->nomem = true;
			return false;
		}
		s->names = p;
		s->namescap = cap;
	}
	memcpy(s->names + s->nameslen, name, len);
	l->f[l->n++] = (struct file){ .dir = dir, .num = num,
				      .off = s->nameslen, .len = len };
	s->nameslen += len;
	return true;
}

/* A subdirectory's row, 72 bytes (F-V1X-046 (d)) */
static void dir_ref(struct walk *w, const struct row *r)
{
	struct v1 *s = w->s;
	struct dir *d;
	u32 attr;
	u64 id;

	want_flags(w, r, 0);
	if (r->vlen != 72) {
		find(s, R_DIRREF, "%s: a directory reference of %u bytes",
		     w->where, r->vlen);
		s->partial = true;
		return;
	}
	id = refs_le64(r->val);
	attr = refs_le32(r->val + 0x40);
	if (refs_le64(r->val + 8) || !(attr & ATTR_DIRREF))
		find(s, R_DIRREF, "%s: the reference to 0x%llx has +0x08 0x%llx, attributes 0x%x",
		     w->where, ULL(id), ULL(refs_le64(r->val + 8)), attr);
	d = id >= OBJ_USER ? dir_get(s, id) : NULL;
	if (!d) {
		find(s, R_DANGLE, "%s: a name leads to object 0x%llx, which is no directory",
		     w->where, ULL(id));
		return;
	}
	d->names++;
	d->parent = w->owner;
	d->ref_attr = attr;
	d->ref_tag = refs_le32(r->val + 0x44);
	d->ref_name = refs_crc64_nvme(r->key + 4, r->klen - 4);
}

/* What a file leaves behind in its first folder when moved (F-V1X-053) */
static void forward_row(struct walk *w, const struct row *r)
{
	u64 dir = refs_le64(r->key + 8), num = refs_le64(r->key + 16);
	struct v1 *s = w->s;
	struct file *f;

	if (r->vlen != 24 || refs_le64(r->val + 0x10) || refs_le32(r->key + 4)) {
		find(s, R_FWD,
		     "%s: the forwarding row of file 0x%llx:%llu (%u bytes) is not 1, a folder, 0",
		     w->where, ULL(dir), ULL(num), r->vlen);
		return;
	}
	f = room(s, s->fwds.f, s->fwds.n, &s->fwds.cap, sizeof(*f));
	if (!f)
		return;
	s->fwds.f = f;
	f[s->fwds.n++] = (struct file){ .dir = dir, .num = num,
					.at = w->owner,
					.to = refs_le64(r->val + 8) };
}

static void dir_row(struct walk *w, const struct row *r)
{
	struct v1 *s = w->s;
	struct dir *d = w->ctx;
	char where[64];
	const u8 *si;
	u32 type, sub, off, len;
	struct file *f;

	if (r->klen < 4)
		return;		/* reported as a key without a form */
	type = refs_le16(r->key);
	sub = refs_le16(r->key + 2);
	if (type == 0x10 && !sub && r->klen == 4) {
		want_flags(w, r, REFS_V1X_ROW_FLAG_EMBEDDED);
		check_record(w, r, d, where, sizeof(where));
		return;
	}
	if (type == 0x20 && sub == 0x8000 && r->klen == 24) {
		want_flags(w, r, 0);
		if (refs_le64(r->key + 8) == w->owner &&
		    refs_le64(r->key + 16) > d->top)
			d->top = refs_le64(r->key + 16);
		if (r->vlen >= 8 && refs_le64(r->val) == 1) {
			forward_row(w, r);
			return;
		}
		off = r->vlen >= 0x0C ? refs_le16(r->val + 8) : 0;
		len = r->vlen >= 0x0C ? refs_le16(r->val + 0x0A) : 0;
		if (off != 0x0C || !len || len % 2 || len > r->vlen - off ||
		    r->vlen != ((off + len + 7) & ~7U) ||
		    refs_le64(r->val) || refs_le32(r->key + 4)) {
			find(s, R_IDROW,
			     "%s: the ID row of file 0x%llx:%llu (%u bytes) holds no name",
			     w->where, ULL(refs_le64(r->key + 8)),
			     ULL(refs_le64(r->key + 16)), r->vlen);
			return;
		}
		d->rows++;
		keep_name(s, &s->ids, refs_le64(r->key + 8),
			  refs_le64(r->key + 16), r->val + off, len);
		return;
	}
	if (type != 0x30 || (sub != 1 && sub != 2) || r->klen < 6) {
		find(s, R_DIRKEY, "%s: a row of type 0x%x, sub-type 0x%x, key of %u bytes",
		     w->where, type, sub, r->klen);
		return;
	}
	s->r->names++;
	d->rows++;
	if (sub == 2) {
		dir_ref(w, r);
		return;
	}
	s->r->files++;
	/* Windows writes 0 on file rows it moves or renames (F-V1X-053) */
	if (r->flags)
		want_flags(w, r, REFS_V1X_ROW_FLAG_EMBEDDED);
	check_record(w, r, NULL, where, sizeof(where));
	if (r->vlen < SI_OFF + 0x38)
		return;
	si = r->val + SI_OFF;
	keep_name(s, &s->here, refs_le64(si + 0x28), refs_le64(si + 0x30),
		  r->key + 4, r->klen - 4);
	f = room(s, s->files.f, s->files.n, &s->files.cap, sizeof(*f));
	if (!f)
		return;
	s->files.f = f;
	f[s->files.n++] = (struct file){ .dir = refs_le64(si + 0x28),
					 .num = refs_le64(si + 0x30),
					 .at = w->owner };
}

static int file_cmp(const void *a, const void *b)
{
	const struct file *x = a, *y = b;

	if (x->dir != y->dir)
		return x->dir < y->dir ? -1 : 1;
	return x->num < y->num ? -1 : x->num > y->num;
}

static struct file *file_find(const struct filelist *l, const struct file *f)
{
	return l->n ? bsearch(f, l->f, l->n, sizeof(*f), file_cmp) : NULL;
}

/* The 0x20 rows of a directory against its files */
static void check_ids(struct v1 *s, const char *where)
{
	u64 i;

	sort(s->ids.f, s->ids.n, sizeof(struct file), file_cmp);
	for (i = 0; i < s->here.n; i++) {
		struct file *f = &s->here.f[i], *id = file_find(&s->ids, f);

		if (!id) {
			find(s, R_IDROW, "%s: file 0x%llx:%llu has no ID row",
			     where, ULL(f->dir), ULL(f->num));
			continue;
		}
		id->seen = true;
		if (id->len != f->len ||
		    memcmp(s->names + id->off, s->names + f->off, f->len))
			find(s, R_IDROW, "%s: the ID row of file 0x%llx:%llu holds another name",
			     where, ULL(f->dir), ULL(f->num));
	}
	for (i = 0; i < s->ids.n; i++)
		if (!s->ids.f[i].seen)
			find(s, R_IDROW_X,
			     "%s: the ID row of file 0x%llx:%llu leads to no file there",
			     where, ULL(s->ids.f[i].dir), ULL(s->ids.f[i].num));
	s->here.n = 0;
	s->ids.n = 0;
	s->nameslen = 0;
}

/* ---- the global tables ---- */

/* One row of tables 0x0C, 0x0D and 0x0E (F-WR-092) */
struct alloc_ctx {
	u32 shift;		/* log2 of the blocks per bit */
	u64 next;		/* end of the row before */
};

static u64 min64(u64 a, u64 b)
{
	return a < b ? a : b;
}

static void alloc_row(struct walk *w, const struct row *r)
{
	struct alloc_ctx *a = w->ctx;
	struct v1 *s = w->s;
	u64 start, len, i;
	u32 bits, off, blen, clear = 0, at = 0, best = 0, from = 0, run = 0;
	const u8 *bm;

	want_flags(w, r, 0);
	s->r->alloc_rows++;
	if (r->vlen < 0x38 || r->klen != 16) {
		find(s, R_AL_ROW, "%s: a row of %u bytes", w->where, r->vlen);
		s->partial = true;
		return;
	}
	start = refs_le64(r->val);
	len = refs_le64(r->val + 8);
	bits = refs_le32(r->val + 0x14);
	off = refs_le32(r->val + 0x30);
	blen = refs_le32(r->val + 0x34);
	if (memcmp(r->key, r->val, 16) || !len || start >= s->nblocks ||
	    len > s->nblocks - start || start < a->next ||
	    refs_le32(r->val + 0x18) != a->shift ||
	    len != (u64)bits << a->shift || off < 0x38 || off > r->vlen ||
	    blen > r->vlen - off || bits > 8ULL * blen ||
	    (a->shift == 2 && (start % RANGE || len != RANGE)) ||
	    (!a->shift && bits > 1024) ||
	    /* 256 ranges a row on large volumes (EXP-916, EXP-917) */
	    (a->shift == 12 &&
	     (start != a->next || len != min64(s->nblocks - start, 256 * RANGE)))) {
		find(s, R_AL_ROW,
		     "%s: row 0x%llx+0x%llx: %u bits of 2^%u blocks, bitmap 0x%x+0x%x of %u bytes",
		     w->where, ULL(start), ULL(len), bits,
		     refs_le32(r->val + 0x18), off, blen, r->vlen);
		s->partial = true;
		return;
	}
	a->next = start + len;
	bm = r->val + off;
	for (i = 0; i < bits; i++) {
		if (bit(bm, i)) {
			run = 0;
			continue;
		}
		clear++;
		if (!run++)
			at = i;
		if (run > best) {
			best = run;
			from = at;
		}
	}
	if (refs_le32(r->val + 0x1C) != clear ||
	    refs_le32(r->val + 0x20) != from ||
	    refs_le32(r->val + 0x24) != best)
		find(s, R_AL_WORDS,
		     "%s: row 0x%llx: free %u, longest run %u+%u; its bitmap has %u, %u+%u",
		     w->where, ULL(start), refs_le32(r->val + 0x1C),
		     refs_le32(r->val + 0x20), refs_le32(r->val + 0x24), clear,
		     from, best);
	for (i = 0; i < bits; i++) {
		if (a->shift == 12) {
			if (bit(bm, i))
				set_bit1(s->range_e, start / RANGE + i);
		} else if (a->shift == 2) {
			if (bit(bm, i))
				set_bit1(s->used, start / BPC + i);
		} else {
			set_bit1(s->run, start + i);
			if (bit(bm, i))
				set_bit1(s->busy, start + i);
		}
	}
	if (a->shift == 2) {
		set_bit1(s->range, start / RANGE);
		s->r->alloc_free += clear;
	}
}

static void obj_row(struct walk *w, const struct row *r)
{
	struct v1 *s = w->s;
	struct dir *d;
	u64 id;

	want_flags(w, r, 0);
	if (r->klen != 16 || refs_le64(r->key)) {
		find(s, R_OBJ_SYS, "object table: a key of %u bytes with 0x%llx in front",
		     r->klen, r->klen >= 8 ? ULL(refs_le64(r->key)) : 0);
		s->partial = true;
		return;
	}
	id = refs_le64(r->key + 8);
	if (id != OBJ_VOLUME && id != OBJ_SD && !is_dir_id(id))
		find(s, R_OBJ_SYS, "object 0x%llx is none of 1.x", ULL(id));
	if (s->pure11 ? r->vlen != 24 : r->vlen != 48 && (s->v12 || r->vlen != 24)) {
		find(s, s->pure11 ? R_OBJ_VALUE11 : R_OBJ_VALUE,
		     "object 0x%llx: a value of %u bytes", ULL(id), r->vlen);
		if (r->vlen < 24) {
			s->partial = true;
			return;
		}
	}
	d = room(s, s->dirs, s->ndirs, &s->dcap, sizeof(*d));
	if (!d)
		return;
	s->dirs = d;
	d += s->ndirs++;
	memset(d, 0, sizeof(*d));
	d->id = id;
	d->vlen = r->vlen;
	memcpy(d->ref, r->val, sizeof(d->ref));
	if (id > s->r->last_id)
		s->r->last_id = id;
	if (r->vlen < 48)
		return;
	d->obj_next = refs_le64(r->val + 0x28);
	/* +0x18 can hold leftovers (F-V1X-047 (a)) */
	if (refs_le32(r->val + 0x20) != 8 || refs_le32(r->val + 0x24) != 8)
		find(s, R_OBJ_VALUE,
		     "object 0x%llx: value words +0x20 %u, +0x24 %u, 8 and 8 expected",
		     ULL(id), refs_le32(r->val + 0x20), refs_le32(r->val + 0x24));
}

/* The 13 schemas (F-V1X-013) */
static const u32 schema_ids[13] = {
	0x4, 0x6, 0x110, 0x120, 0x130, 0x140, 0x150, 0xE010, 0xE030, 0xE040,
	0xE050, 0xE060, 0xE070,
};

static void schema_row(struct walk *w, const struct row *r)
{
	struct v1 *s = w->s;
	u32 i;

	want_flags(w, r, 0);
	s->nschemas++;
	for (i = 0; r->klen == 4 && i < 13; i++)
		if (schema_ids[i] == refs_le32(r->key))
			s->schemas |= 1U << i;
}

static void pc_row(struct walk *w, const struct row *r)
{
	struct v1 *s = w->s;
	u64 *p;

	want_flags(w, r, 0);
	if (r->klen != 32 || r->vlen != 32 || memcmp(r->key, r->val, 32) ||
	    refs_le64(r->val) || refs_le64(r->val + 0x10)) {
		find(s, R_PC,
		     "parent-child table: a row of %u and %u bytes that is not (0, parent, 0, child) twice",
		     r->klen, r->vlen);
		return;
	}
	p = room(s, s->pc, s->npc, &s->pccap, 2 * sizeof(*p));
	if (!p)
		return;
	s->pc = p;
	p[2 * s->npc] = refs_le64(r->val + 0x18);
	p[2 * s->npc + 1] = refs_le64(r->val + 8);
	s->npc++;
}

/* The hash of a stored descriptor: rotate left by 3, add (F-V1X-054 (c)) */
static u32 sd_hash(const u8 *p, u32 n)
{
	u32 h = 0;

	for (; n >= 4; n -= 4, p += 4)
		h = (h << 3 | h >> 29) + refs_le32(p);
	return h;
}

/*
 * Object 0x530 (F-V1X-054 (c)): key length, 0, index, hash; value hash,
 * index, length, then the self-relative descriptor
 */
static void sd_row(struct walk *w, const struct row *r)
{
	struct v1 *s = w->s;
	u32 hash, idx;
	u64 *p;

	want_flags(w, r, 0);
	if (r->klen != 16 || r->vlen < 12 + 20) {
		find(s, R_SDKEY, "%s: a descriptor row of %u and %u bytes",
		     w->where, r->klen, r->vlen);
		return;
	}
	idx = refs_le32(r->key + 8);
	hash = refs_le32(r->key + 12);
	if (refs_le64(r->key) != r->vlen || !idx ||
	    refs_le32(r->val) != hash || refs_le32(r->val + 4) != idx ||
	    refs_le32(r->val + 8) != r->vlen)
		find(s, R_SDKEY,
		     "%s: a descriptor of %u bytes has the key 0x%llx, 0x%x, 0x%x and the value 0x%x, 0x%x, 0x%x",
		     w->where, r->vlen, ULL(refs_le64(r->key)), idx, hash,
		     refs_le32(r->val), refs_le32(r->val + 4),
		     refs_le32(r->val + 8));
	else if (sd_hash(r->val + 12, r->vlen - 12) != hash)
		find(s, R_SDHASH, "%s: the descriptor 0x%x has the hash 0x%x",
		     w->where, hash, sd_hash(r->val + 12, r->vlen - 12));
	p = room(s, s->sds, s->nsds, &s->sdcap, sizeof(*p));
	if (!p)
		return;
	s->sds = p;
	p[s->nsds++] = (u64)hash << 32 | idx;
}

/* Object 0x500 (F-V1X-042): the volume's rows and its two streams */
static void vol_row(struct walk *w, const struct row *r)
{
	struct v1 *s = w->s;
	struct extents x;
	char where[48];
	bool *upcase = w->ctx;
	u64 key = r->klen == 8 ? refs_le64(r->key) : 0;

	if (key != 0x530 && key != 0x540) {
		want_flags(w, r, 0);
		return;
	}
	want_flags(w, r, REFS_V1X_ROW_FLAG_EMBEDDED);
	snprintf(where, sizeof(where), "volume stream 0x%llx", ULL(key));
	if (!check_stream(w, r, where, &x) || key != 0x530)
		return;
	*upcase = true;
	if (x.end != 8 || x.blocks != 8 || !x.crc)
		find(s, R_VOLTAB, "the upcase table maps %llu blocks up to %llu, checksums %s",
		     ULL(x.blocks), ULL(x.end), x.crc ? "on" : "off");
}

/* ---- superblock, checkpoint, VBR ---- */

static void check_vbr(struct v1 *s)
{
	u32 f = s->vol->vbr.flags;

	if (!s->v12 && f == 0x06)
		find(s, R_VBR_MIXED,
		     "a 1.1 volume a newer Windows has written (boot sector flags 0x06): 1.2 forms are accepted");
	else if (f != (s->v12 ? 0x0A : 0))
		find(s, R_VBR_FLAGS, "boot sector flags 0x%x on 1.%u", f,
		     s->vol->vbr.minor);
}

static void check_supb(struct v1 *s)
{
	const u64 at[3] = { REFS_V1X_SUPB_BLOCK, s->nblocks - 3, s->nblocks - 2 };
	u8 *buf = malloc(2 * BS), *p;
	struct refs_supb sb;
	bool have = false;
	int i;

	if (!buf) {
		s->nomem = true;
		return;
	}
	for (i = 0; i < 3; i++) {
		p = buf + (have ? BS : 0);
		if (refs_read_v1x_block(s->vol->dev, &s->vol->vbr, at[i], p) ||
		    refs_supb_parse(p, &s->vol->vbr, at[i], &sb)) {
			find(s, R_SB_BAD, "the superblock copy at block 0x%llx is not valid",
			     ULL(at[i]));
			continue;
		}
		if (refs_le64(p + 0x10) || refs_le64(p + 0x18) || p[0x20] != 1 ||
		    refs_le64(p + 0x40) || refs_le32(p + 0x50) != 0xA0 ||
		    refs_le32(p + 0x58) != 0xB0 || refs_le32(p + 0x5C) != 0x18)
			find(s, R_SB_FORM,
			     "the superblock copy at block 0x%llx is not in the 1.x layout",
			     ULL(at[i]));
		if (have && memcmp(buf + 0x30, p + 0x30, 0xB0 - 0x30))
			find(s, R_SB_DIFF,
			     "the superblock copy at block 0x%llx differs from the first",
			     ULL(at[i]));
		have = true;
	}
	free(buf);
}

/* One valid checkpoint slot: the layout of F-V1X-009, version, payload */
static void check_slot(struct v1 *s, u64 block, const u8 *p)
{
	u32 off = refs_le32(p + 0x48), len = refs_le32(p + 0x4C), i;
	u16 minor = refs_le16(p + 0x36);
	bool ok = true;

	for (i = 0; i < 6; i++)
		ok = ok && refs_le32(p + 0x5C + 4 * i) == 0x98 + 0x18 * i;
	if (!ok || refs_le64(p + 0x10) || refs_le64(p + 0x18) || p[0x20] != 1 ||
	    refs_le32(p + 0x30) || refs_le32(p + 0x38) != 0x80 ||
	    refs_le32(p + 0x3C) != 0x18 || refs_le64(p + 0x50) ||
	    refs_le32(p + 0x58) != 6 || refs_le64(p + 8) != refs_le64(p + 0x40))
		find(s, R_CK_FORM, "checkpoint at block 0x%llx is not in the 1.x layout",
		     ULL(block));
	if (refs_le16(p + 0x34) != 1 || (minor != 1 && minor != 2) ||
	    (s->v12 && minor != 2) || (s->pure11 && minor != 1))
		find(s, R_CK_VER,
		     "checkpoint at block 0x%llx says version %u.%u on a 1.%u volume with boot sector flags 0x%x",
		     ULL(block), refs_le16(p + 0x34), minor, s->vol->vbr.minor,
		     s->vol->vbr.flags);
	if (!(off == 0x128 && len == 0x20) && (off || len))
		find(s, R_PAYLOAD,
		     "checkpoint at block 0x%llx: payload offset 0x%x, length 0x%x (0x128 and 0x20, or both 0)",
		     ULL(block), off, len);
}

static void check_ckpt(struct v1 *s)
{
	u8 *buf = calloc(2, BS);
	struct refs_ckpt ck;
	u64 clock[2] = { 0 };
	bool ok[2];
	int i, n;

	if (!buf) {
		s->nomem = true;
		return;
	}
	for (i = 0; i < 2; i++) {
		u64 b = s->vol->sb.ckpt_lcn[i];

		ok[i] = !refs_read_v1x_block(s->vol->dev, &s->vol->vbr, b,
					     buf + i * BS) &&
			!refs_ckpt_parse(buf + i * BS, &s->vol->vbr, b, &ck);
		if (!ok[i]) {
			find(s, R_CK_BAD, "the checkpoint at block 0x%llx is not valid",
			     ULL(b));
			continue;
		}
		clock[i] = ck.clock;
		check_slot(s, b, buf + i * BS);
	}
	n = clock[1] > clock[0];
	/* a clean dismount writes both slots (F-V1X-048 (d)) */
	if (ok[0] && ok[1] && s->r->clean) {
		if (memcmp(buf + 0x98, buf + BS + 0x98, 6 * 0x18) ||
		    memcmp(buf + 0x48, buf + BS + 0x48, 8) ||
		    memcmp(buf + 0x128, buf + BS + 0x128, 0x20))
			find(s, R_SLOTS,
			     "the two checkpoints of a clean dismount differ in their roots or payload");
		if (clock[n] - clock[!n] != 1)
			find(s, R_SLOTS, "checkpoint clocks 0x%llx and 0x%llx are not consecutive",
			     ULL(clock[!n]), ULL(clock[n]));
	}
	free(buf);
}

/* ---- the whole volume ---- */

static void check_objects(struct v1 *s)
{
	static const u64 need[4] = { OBJ_VOLUME, OBJ_SYSTEM, OBJ_SD, OBJ_ROOT };
	int i;

	for (i = 0; i < 4; i++)
		if (!dir_get(s, need[i]))
			find(s, R_OBJ_SYS, "object 0x%llx is missing",
			     ULL(need[i]));
	if (s->nschemas != 13 || s->schemas != 0x1FFF)
		find(s, R_SCHEMAS, "%u schemas, %d of the 13 of 1.x",
		     s->nschemas, __builtin_popcount(s->schemas));
}

/* The next file number, in the record and in the 1.2 object value */
static void check_counters(struct v1 *s)
{
	u64 i;

	for (i = 0; i < s->ndirs; i++) {
		struct dir *d = &s->dirs[i];

		if (d->have_rec && d->top && d->rec_next <= d->top)
			find(s, R_COUNTER,
			     "directory 0x%llx: the next file number is %llu, a 0x20 row of its own has %llu",
			     ULL(d->id), ULL(d->rec_next), ULL(d->top));
		if (d->vlen < 48)
			continue;
		if (is_dir_id(d->id) ? d->have_rec && d->obj_next != d->rec_next :
		    d->obj_next)
			find(s, R_OBJ_NEXT,
			     "object 0x%llx: next file number %llu in the object table, %llu in its record",
			     ULL(d->id), ULL(d->obj_next), ULL(d->rec_next));
	}
	sort(s->files.f, s->files.n, sizeof(struct file), file_cmp);
	for (i = 0; i < s->files.n; i++) {
		struct file *f = &s->files.f[i];
		struct dir *d = dir_get(s, f->dir);

		if (i && !file_cmp(f, f - 1))
			find(s, R_FNUMDUP, "two files have the ID 0x%llx:%llu",
			     ULL(f->dir), ULL(f->num));
		/*
		 * a moved file keeps the ID of its first folder; what has a
		 * 0x20 row there is reported above
		 */
		if (d && d->have_rec &&
		    (!f->num || (f->num >= d->rec_next && f->num > d->top)))
			find(s, R_FNUM, "file 0x%llx:%llu, the directory's next number is %llu",
			     ULL(f->dir), ULL(f->num), ULL(d->rec_next));
	}
}

/*
 * The forwarding rows against the files (F-V1X-053). Only the folder a
 * file's ID names has one, it leads straight to where the file lies, however
 * often it moved, and it goes with the file. As long as it is there, that
 * folder's object stays. Call after check_counters(), which sorts the files.
 */
static void check_moves(struct v1 *s)
{
	struct file *f, *e;
	struct dir *d;
	u64 i;

	sort(s->fwds.f, s->fwds.n, sizeof(struct file), file_cmp);
	for (i = 0; i < s->fwds.n; i++) {
		e = &s->fwds.f[i];
		f = file_find(&s->files, e);
		d = dir_get(s, e->at);
		if (e->at != e->dir)
			find(s, R_FWD,
			     "directory 0x%llx: a forwarding row of file 0x%llx:%llu, whose ID names another folder",
			     ULL(e->at), ULL(e->dir), ULL(e->num));
		else if (!f)
			find(s, R_FWD,
			     "directory 0x%llx: the forwarding row of file %llu leads to 0x%llx, and no such file exists",
			     ULL(e->at), ULL(e->num), ULL(e->to));
		else if (f->at != e->to)
			find(s, R_FWD,
			     "directory 0x%llx: the forwarding row of file %llu leads to 0x%llx, the file lies in 0x%llx",
			     ULL(e->at), ULL(e->num), ULL(e->to), ULL(f->at));
		if (d && f && e->at == e->dir)
			d->forwards++;
	}
	for (i = 0; i < s->files.n; i++) {
		f = &s->files.f[i];
		if (f->at != f->dir && !file_find(&s->fwds, f))
			find(s, R_FWD,
			     "file 0x%llx:%llu lies in directory 0x%llx, and its first folder %s",
			     ULL(f->dir), ULL(f->num), ULL(f->at),
			     dir_get(s, f->dir) ? "has no forwarding row" :
						  "is gone");
	}
}

/* The integrity attribute of a folder and its root page (F-V1X-052 (a)) */
static void check_folders(struct v1 *s)
{
	struct dir *d;
	u64 i;

	for (i = 0; i < s->ndirs; i++) {
		d = &s->dirs[i];
		/* the system folder has the word without the attribute */
		if (d->id != OBJ_SYSTEM && d->have_rec &&
		    !d->root_crc != !(d->attr & ATTR_INTEGRITY))
			find(s, d->root_crc ? R_INTEG_DIR_X : R_INTEG_DIR,
			     "directory 0x%llx: attributes 0x%x, checksum type %u in its root page",
			     ULL(d->id), d->attr, d->root_crc);
	}
}

/*
 * A directory without a name: rmdir keeps the object of one that files moved
 * out of still name in their ID, marked in its record (F-V1X-053). The folder
 * above such a one can be gone; its 0x38 attribute and its parent-child row
 * still name it.
 */
static void check_nameless(struct v1 *s, struct dir *d)
{
	if (d->removed == 1 && d->forwards && !d->rows)
		return;
	if (d->removed == 1 && d->rows)
		find(s, R_ORPHAN,
		     "directory 0x%llx has 0 names, is marked removed and holds %llu named rows",
		     ULL(d->id), ULL(d->rows));
	else if (d->removed != 1 && d->have38 && !dir_get(s, d->parent38))
		find(s, R_ORPHAN,
		     "directory 0x%llx has 0 names, is not marked removed and names the parent 0x%llx, which is gone",
		     ULL(d->id), ULL(d->parent38));
	else
		find(s, R_ORPHAN, "directory 0x%llx has 0 names, %s",
		     ULL(d->id), d->removed == 1 ?
		     "is marked removed and forwards to no file" :
		     "and its record is not marked removed");
}

/*
 * The copies of its attributes and tag in the row that names it (F-V1X-055,
 * F-V1X-056). Those of its 0x38 attribute are not compared: Windows writes
 * them with the name, so a later change is missing there (EXP-910, EXP-911).
 */
static void check_copies(struct v1 *s, struct dir *d)
{
	/* the directory bits differ, they are set late (F-V1X-046 (d)) */
	if ((d->ref_attr ^ d->attr) & ~(ATTR_DIR | ATTR_DIRREF))
		find(s, R_DIRATTR, "directory 0x%llx: attributes 0x%x, 0x%x in the row of its name",
		     ULL(d->id), d->attr, d->ref_attr);
	if (d->ref_tag != d->tag)
		find(s, R_TAG, "directory 0x%llx: reparse tag 0x%x, 0x%x in the row of its name",
		     ULL(d->id), d->tag, d->ref_tag);
}

/* Every directory named once, each leading up to the root directory */
static void check_dirs(struct v1 *s)
{
	u64 i;

	for (i = 0; i < s->ndirs; i++) {
		struct dir *d = &s->dirs[i], *p;
		u8 mark = 2;

		if (d->id < OBJ_USER)
			continue;
		if (!d->names)
			check_nameless(s, d);
		else if (d->names != 1)
			find(s, R_DIRNAME, "directory 0x%llx has %u names",
			     ULL(d->id), d->names);
		if (d->names && d->removed)
			find(s, R_REMOVED, "directory 0x%llx is marked removed and has a name",
			     ULL(d->id));
		if (d->names && d->have_rec)
			check_copies(s, d);
		if (d->names && d->have38 &&
		    (d->parent38 != d->parent || d->name38 != d->ref_name))
			find(s, R_DIRREC,
			     "directory 0x%llx: its record names the parent 0x%llx, the row lies in 0x%llx%s",
			     ULL(d->id), ULL(d->parent38), ULL(d->parent),
			     d->name38 != d->ref_name ? ", with another name" : "");
		/* up to the root, to a directory without a name, or round */
		for (p = d; p && p->id >= OBJ_USER && p->names && !p->mark;
		     p = dir_get(s, p->parent))
			p->mark = 1;
		if (p && p->id >= OBJ_USER && p->mark == 1) {
			find(s, R_DIRNAME, "directory 0x%llx leads back to itself",
			     ULL(p->id));
		}
		for (p = d; p && p->id >= OBJ_USER && p->mark == 1;
		     p = dir_get(s, p->parent))
			p->mark = mark;
	}
}

static int pair_cmp(const void *a, const void *b)
{
	const u64 *x = a, *y = b;

	if (x[0] != y[0])
		return x[0] < y[0] ? -1 : 1;
	return x[1] < y[1] ? -1 : x[1] > y[1];
}

/* Table 0x3 against the real tree (F-V1X-047 (b)) */
static void check_pc(struct v1 *s)
{
	u64 i, j = 0;

	if (!s->v12) {
		if (s->npc)
			find(s, R_PC11, "%llu parent-child rows on a 1.1 volume",
			     ULL(s->npc));
		return;
	}
	if (s->vol->vbr.flags & REFS_V1X_VBR_FLAG_PC_DOOMED)
		return;		/* given up by Windows (F-V1X-033) */
	sort(s->pc, s->npc, 2 * sizeof(u64), pair_cmp);
	for (i = 0; i < s->ndirs; i++) {
		struct dir *d = &s->dirs[i];
		u64 parent = d->id == OBJ_SYSTEM ? OBJ_ROOT :
			     d->names ? d->parent : d->parent38;

		for (; j < s->npc && s->pc[2 * j] < d->id; j++)
			find(s, R_PC, "parent-child row (0x%llx, 0x%llx) names no directory",
			     ULL(s->pc[2 * j + 1]), ULL(s->pc[2 * j]));
		/* a removed one keeps its row (F-V1X-053) */
		if (d->id != OBJ_SYSTEM &&
		    (d->id < OBJ_USER || (!d->names && !d->have38)))
			continue;
		if (j == s->npc || s->pc[2 * j] != d->id) {
			find(s, R_PC, "directory 0x%llx in 0x%llx has no parent-child row",
			     ULL(d->id), ULL(parent));
			continue;
		}
		if (s->pc[2 * j + 1] != parent)
			find(s, R_PC,
			     "parent-child row (0x%llx, 0x%llx), the directory lies in 0x%llx",
			     ULL(s->pc[2 * j + 1]), ULL(d->id), ULL(parent));
		j++;
	}
	for (; j < s->npc; j++)
		find(s, R_PC, "parent-child row (0x%llx, 0x%llx) names no directory",
		     ULL(s->pc[2 * j + 1]), ULL(s->pc[2 * j]));
}

/* A block in use by the volume itself: marked, also in its 0x0C run */
static void fixed_block(struct v1 *s, u64 b, const char *what)
{
	if (!bit(s->used, b / BPC) || (bit(s->run, b) && !bit(s->busy, b)))
		find(s, R_AL_FIXED, "block 0x%llx (%s) is marked free", ULL(b),
		     what);
	set_bit1(s->page, b);
}

/*
 * The runs of table 0xc (F-WR-088): format's first blocks, the clusters of
 * the checkpoints and of the superblock copies, and the reserve. The table
 * grows by a row of one cluster when a page of the three tables finds no free
 * block, as in Windows' format from about 4.6 TiB on.
 */
static void check_runs(struct v1 *s)
{
	u64 want = (s->nblocks / 1000 + 3) / 4 * 4 + 12, have = 0, b;
	const u64 end = (s->nblocks - 1) / BPC * BPC;
	u64 ck[2] = { s->vol->sb.ckpt_lcn[0] / BPC * BPC,
		      s->vol->sb.ckpt_lcn[1] / BPC * BPC };

	for (b = 0; b < s->nblocks; b++) {
		bool fixed = b < NFIXED_0C || b / BPC * BPC == ck[0] ||
			     b / BPC * BPC == ck[1] || b >= end;

		if (fixed && !bit(s->run, b)) {
			find(s, R_AL_RESERVE, "block 0x%llx lies in no run of table 0xc",
			     ULL(b));
			b = b / BPC * BPC + BPC - 1;
		}
		have += !fixed && bit(s->run, b);
	}
	if (have < want || (have - want) % BPC)
		find(s, R_AL_RESERVE, "table 0xc holds a reserve of %llu blocks, %llu expected",
		     ULL(have), ULL(want));
}

/*
 * The three allocators against each other and against what is reached. Used
 * clusters are those of the runs of table 0xc, those in second roots and
 * those of extents: each in one of them, and none left over (F-V1X-051).
 */
static void check_alloc(struct v1 *s)
{
	u64 i, b, leaks = 0, first = 0, bleaks = 0, bfirst = 0;

	for (i = 0; i < s->nblocks / RANGE; i++)
		if (bit(s->range, i) != bit(s->range_e, i))
			find(s, R_AL_0E,
			     "64 MiB range 0x%llx: its bit in table 0xe is %s, table 0xd has %s row",
			     ULL(i), bit(s->range_e, i) ? "set" : "clear",
			     bit(s->range, i) ? "a" : "no");
		else if (!bit(s->range, i))
			s->r->alloc_free += RANGE / BPC;
	for (b = 0; b < s->nblocks; b++) {
		if (!bit(s->page, b))
			continue;
		if (!bit(s->used, b / BPC))
			find(s, R_AL_PAGE,
			     "page block 0x%llx is in use, its cluster is free in table 0xd",
			     ULL(b));
		else if (bit(s->run, b) && !bit(s->busy, b))
			find(s, R_AL_PAGE, "page block 0x%llx is in use, but free in table 0xc",
			     ULL(b));
		else if (!bit(s->tree, b) && !bit(s->run, b))
			find(s, R_AL_RUN, "allocator page block 0x%llx lies in no run of table 0xc",
			     ULL(b));
		if (bit(s->data, b / BPC))
			find(s, R_OVERLAP, "page block 0x%llx lies in a cluster of file data",
			     ULL(b));
	}
	fixed_block(s, 0, "boot sector");
	fixed_block(s, REFS_V1X_SUPB_BLOCK, "superblock");
	fixed_block(s, s->nblocks - 3, "superblock copy");
	fixed_block(s, s->nblocks - 2, "superblock copy");
	fixed_block(s, s->nblocks - 1, "last block");
	fixed_block(s, s->vol->sb.ckpt_lcn[0], "checkpoint");
	fixed_block(s, s->vol->sb.ckpt_lcn[1], "checkpoint");
	for (i = 0; i < s->nclusters; i++) {
		bool own = bit(s->data, i), named = bit(s->named, i);
		bool run = false;

		if (own && !bit(s->used, i))
			find(s, R_AL_DATA,
			     "cluster 0x%llx holds file data and is free in table 0xd",
			     ULL(i));
		for (b = i * BPC; b < (i + 1) * BPC; b++) {
			own = own || bit(s->page, b);
			if (!bit(s->run, b))
				continue;
			run = true;
			/* format's first run is in use for good (F-WR-092) */
			if (bit(s->busy, b) && !bit(s->page, b) &&
			    b >= NFIXED_0C && b / BPC != (s->nblocks - 1) / BPC &&
			    b / BPC != s->vol->sb.ckpt_lcn[0] / BPC &&
			    b / BPC != s->vol->sb.ckpt_lcn[1] / BPC &&
			    !bleaks++)
				bfirst = b;
		}
		if (run && !bit(s->used, i))
			find(s, R_AL_0C,
			     "cluster 0x%llx lies in a run of table 0xc and is free in table 0xd",
			     ULL(i));
		if (named && !bit(s->used, i))
			find(s, R_AL_OWN,
			     "cluster 0x%llx is in a second root and free in table 0xd",
			     ULL(i));
		if (run + named + bit(s->data, i) > 1)
			find(s, R_OWNERS, "cluster 0x%llx has two owners:%s%s%s",
			     ULL(i), run ? " a run of table 0xc" : "",
			     named ? " a second root" : "",
			     bit(s->data, i) ? " an extent" : "");
		if (bit(s->used, i) && !own && !run && !named && !leaks++)
			first = i;
	}
	if (s->partial) {
		note(s, "S8", "F-WR-102",
		     "marked blocks without an owner not counted: part of the volume was not followed");
		return;
	}
	check_runs(s);
	if (leaks)
		find(s, R_LEAK,
		     "%llu clusters are marked in use and nothing reaches them (first 0x%llx)",
		     ULL(leaks), ULL(first));
	if (bleaks)
		find(s, R_LEAK_0C,
		     "%llu blocks are marked in use in table 0xc and nothing reaches them (first 0x%llx)",
		     ULL(bleaks), ULL(bfirst));
}

static void keep_bit(struct v1 *s, u64 at, enum refs_strict_cls cls, bool blocks)
{
	struct refs_strict_report *r = s->r;
	struct refs_strict_run *p = r->nruns ? &r->runs[r->nruns - 1] : NULL;
	const struct refs_strict_run run = {
		.lcn = at, .len = 1, .cls = cls, .blocks = blocks,
	};

	if (p && p->cls == cls && p->blocks == blocks && p->lcn + p->len == at)
		p->len++;
	else if (refs_strict_new_run(r, &run))
		s->nomem = true;
}

/*
 * For a repair: every cluster and every block of the runs whose bit is wrong
 * by the rules of check_alloc(), with nothing left out for the list
 */
static void keep_alloc(struct v1 *s)
{
	const u64 ck[2] = { s->vol->sb.ckpt_lcn[0], s->vol->sb.ckpt_lcn[1] };
	u64 i, b;

	for (i = 0; i < s->nclusters; i++) {
		bool own = bit(s->data, i) || bit(s->named, i);

		/* fixed_block() has marked its blocks as pages */
		for (b = i * BPC; b < (i + 1) * BPC; b++)
			own = own || bit(s->page, b) || bit(s->run, b);
		if (own != bit(s->used, i))
			keep_bit(s, i, own ? REFS_CLS_INUSE : REFS_CLS_LEAK,
				 false);
	}
	for (b = 0; b < s->nblocks; b++) {
		if (!bit(s->run, b))
			continue;
		if (bit(s->page, b) && !bit(s->busy, b))
			keep_bit(s, b, REFS_CLS_INUSE, true);
		else if (!bit(s->page, b) && bit(s->busy, b) &&
			 b >= NFIXED_0C && b / BPC != (s->nblocks - 1) / BPC &&
			 b / BPC != ck[0] / BPC && b / BPC != ck[1] / BPC)
			keep_bit(s, b, REFS_CLS_LEAK, true);
	}
}

static void walk_roots(struct v1 *s, const u8 *ck)
{
	static const struct {
		u32 root;
		u32 table;
		const struct kind *k;
		void (*row)(struct walk *w, const struct row *r);
		const char *where;
		u32 shift;
	} t[6] = {
		{ 1, 0x0E, &k_alloc, alloc_row, "table 0xe", 12 },
		{ 2, 0x0D, &k_alloc, alloc_row, "table 0xd", 2 },
		{ 3, 0x0C, &k_alloc, alloc_row, "table 0xc", 0 },
		{ 4, 0x01, &k_schema, schema_row, "table 0x1", 0 },
		{ 5, 0x03, &k_parent, pc_row, "table 0x3", 0 },
		{ 0, 0x02, &k_objtab, obj_row, "table 0x2", 0 },
	};
	int i;

	for (i = 0; i < 6; i++) {
		struct alloc_ctx a = { .shift = t[i].shift };
		struct walk w = { .s = s, .k = t[i].k, .owner = t[i].table,
				  .where = t[i].where, .row = t[i].row,
				  .ctx = &a };

		/* root 5 may be given up (F-V1X-033) */
		if (t[i].root == 5 &&
		    (s->vol->vbr.flags & REFS_V1X_VBR_FLAG_PC_DOOMED))
			continue;
		walk_page(&w, ck + 0x98 + 0x18 * t[i].root, 0x18);
		if (t[i].table == 0x0E && !w.broken && a.next != s->nblocks &&
		    !s->count[R_AL_ROW])
			find(s, R_AL_ROW, "table 0xe: its rows end at block 0x%llx of 0x%llx",
			     ULL(a.next), ULL(s->nblocks));
	}
}

static int obj_cmp(const void *a, const void *b)
{
	const struct dir *x = a, *y = b;

	return x->id < y->id ? -1 : x->id > y->id;
}

static void walk_object(struct v1 *s, struct dir *d)
{
	char where[48];
	bool upcase = false;
	struct walk w = { .s = s, .owner = d->id, .where = where };

	snprintf(where, sizeof(where), "object 0x%llx", ULL(d->id));
	if (d->id == OBJ_SD) {
		w.k = &k_sd;
		w.row = sd_row;
	} else if (d->id == OBJ_VOLUME) {
		w.k = &k_voltab;
		w.row = vol_row;
		w.ctx = &upcase;
	} else if (is_dir_id(d->id)) {
		w.k = &k_dir;
		w.row = dir_row;
		w.ctx = d;
		s->r->dirs++;
	} else {
		s->partial = true;
		return;		/* reported by obj_row() */
	}
	walk_page(&w, d->ref, sizeof(d->ref));
	d->root_crc = w.crc;
	if (d->id == OBJ_VOLUME && !upcase)
		find(s, R_VOLTAB, "object 0x500 has no usable upcase row 0x530");
	if (w.k != &k_dir)
		return;
	if (w.broken) {
		s->here.n = 0;
		s->ids.n = 0;
		s->nameslen = 0;
		return;
	}
	check_ids(s, where);
	if (!d->have_rec)
		find(s, R_DIRREC, "directory 0x%llx has no usable record of its own",
		     ULL(d->id));
}

/**
 * refs_strict_v1x_run() - the strict checks of an open 1.1 or 1.2 volume
 * @vol: the volume
 * @r: the report, zeroed by the caller
 *
 * Called by refs_strict_run(), which has checked the version.
 *
 * Return: 0 when the checks ran, or -ENOMEM.
 */
int refs_strict_v1x_run(struct refs_volume *vol, struct refs_strict_report *r)
{
	struct v1 s = {
		.vol = vol,
		.r = r,
		.nblocks = vol->vbr.v1x_blocks,
		.nclusters = vol->vbr.v1x_blocks / BPC,
		.v12 = vol->vbr.minor == REFS_MINOR_V12,
		.pure11 = vol->vbr.minor == REFS_MINOR_V11 && !vol->vbr.flags,
	};
	struct dir *sd;
	u8 *ck = NULL;
	u64 i;
	int ret = -ENOMEM;

	/* a slot torn by a cut too: warnings (spec 057 FR-007) */
	r->clean = !refs_w1x_dirty(vol);
	s.page = calloc(s.nblocks / 8 + 1, 1);
	s.run = calloc(s.nblocks / 8 + 1, 1);
	s.busy = calloc(s.nblocks / 8 + 1, 1);
	s.tree = calloc(s.nblocks / 8 + 1, 1);
	s.named = calloc(s.nclusters / 8 + 1, 1);
	s.data = calloc(s.nclusters / 8 + 1, 1);
	s.used = calloc(s.nclusters / 8 + 1, 1);
	s.range = calloc(s.nblocks / RANGE / 8 + 1, 1);
	s.range_e = calloc(s.nblocks / RANGE / 8 + 1, 1);
	ck = malloc(BS);
	if (!s.page || !s.run || !s.busy || !s.data || !s.used || !s.range ||
	    !s.range_e || !s.tree || !s.named || !ck)
		goto out;
	check_vbr(&s);
	check_supb(&s);
	check_ckpt(&s);
	ret = refs_upcase_load(vol, &s.upcase);
	if (ret) {
		s.upcase = NULL;
		if (ret == -ENOMEM)
			goto out;
		find(&s, R_UPCASE,
		     "the upcase table cannot be read (%d): the order of names is not checked",
		     ret);
	}
	ret = -ENOMEM;
	if (refs_read_v1x_block(vol->dev, &vol->vbr, vol->ck.lcn, ck)) {
		find(&s, R_READ, "the checkpoint at block 0x%llx cannot be read",
		     ULL(vol->ck.lcn));
		s.partial = true;
	} else {
		walk_roots(&s, ck);
	}
	sort(s.dirs, s.ndirs, sizeof(*s.dirs), obj_cmp);
	/* the descriptors first: every record names one */
	sd = dir_get(&s, OBJ_SD);
	if (sd)
		walk_object(&s, sd);
	sort(s.sds, s.nsds, sizeof(*s.sds), u64_cmp);
	for (i = 0; i < s.ndirs && !s.nomem; i++)
		if (&s.dirs[i] != sd)
			walk_object(&s, &s.dirs[i]);
	if (s.nomem)
		goto out;
	/* what other trees must agree with, when all of them were read */
	if (s.partial) {
		note(&s, "S5", "F-WR-102",
		     "names, parents and counters across directories not checked: part of the volume was not followed");
	} else {
		check_objects(&s);
		check_counters(&s);
		check_moves(&s);
		check_folders(&s);
		check_dirs(&s);
		check_pc(&s);
	}
	check_alloc(&s);
	if (r->keep && !s.partial) {
		keep_alloc(&s);
		r->data = s.data;
		s.data = NULL;
		r->exact = true;
	}
	if (s.clock_over)
		find(&s, R_CLOCK,
		     "%llu pages with a clock above the checkpoint's 0x%llx (first at block 0x%llx, highest 0x%llx)",
		     ULL(s.clock_over), ULL(vol->ck.clock), ULL(s.clock_first),
		     ULL(s.clock_max));
	if (s.hidden && !s.v12)
		note(&s, "X5", "F-V1X-057",
		     "%llu names Server 2012 lists but does not find: each equals, but for the case, the separator before its page",
		     ULL(s.hidden));
	for (i = 0; i < R_NRULES; i++)
		if (s.count[i] > LIST_MAX)
			note(&s, rules[i].check, rules[i].fact,
			     "%u findings of this kind, the first %d are listed",
			     s.count[i], LIST_MAX);
	ret = s.nomem ? -ENOMEM : 0;
out:
	refs_upcase_free(s.upcase);
	free(ck);
	free(s.page);
	free(s.run);
	free(s.busy);
	free(s.tree);
	free(s.named);
	free(s.data);
	free(s.used);
	free(s.range);
	free(s.range_e);
	free(s.dirs);
	free(s.pc);
	free(s.sds);
	free(s.files.f);
	free(s.here.f);
	free(s.ids.f);
	free(s.fwds.f);
	free(s.names);
	return ret;
}
