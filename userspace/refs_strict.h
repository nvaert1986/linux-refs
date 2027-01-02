/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_strict.h - the strict checker (spec 029 FR-009, plan part A):
 * what Windows does not check (docs/format/write-side.md F-WR-014,
 * F-WR-015), on ReFS 3.1 to 3.4, 3.7 and 3.14 (3.1 to 3.3: spec 049).
 * 1.1 and 1.2: spec 057, refs_strict_v1x.c, F-WR-102.
 * Read-only, userspace only; it reports, it never repairs.
 */
#ifndef REFS_STRICT_H
#define REFS_STRICT_H

#include <stdarg.h>

#include "refs_volume.h"
#include "refs_wrec.h"

enum refs_strict_sev {
	REFS_STRICT_INFO,
	REFS_STRICT_WARN,
	REFS_STRICT_ERR,
};

/**
 * enum refs_strict_cls - the repair class of a finding (spec 058)
 * @REFS_CLS_NONE: reported only
 * @REFS_CLS_SUPB: R1, a superblock copy
 * @REFS_CLS_CKPT: R2, one checkpoint slot
 * @REFS_CLS_OBJTAB: R3, one object table copy
 * @REFS_CLS_SYSTWIN: R4, object 0x500 or 0x501
 * @REFS_CLS_UPCASE: R5, upcase table 0x7 or 0x8
 * @REFS_CLS_INTEG: R6, the integrity state table
 * @REFS_CLS_PARENT: R7, the parent-child table
 * @REFS_CLS_LEAK: R8, allocated clusters nothing owns
 * @REFS_CLS_INUSE: R9, clusters in use marked free
 * @REFS_CLS_COUNT: R10, counts and sums of the allocator
 * @REFS_CLS_CONT: R11, row counts and container counters
 * @REFS_CLS_SIZE: R12, the sizes in a file's record
 * @REFS_CLS_LINKS: R13, a link count
 * @REFS_CLS_VBR: R14, the boot sector or its copy
 * @REFS_CLS_ROWS: R11, the row count in the root of a table
 * @REFS_CLS_SEP: R15, separators of the allocator's tables
 * @REFS_CLS_NC: R16, the count of metadata clusters of a full row (+0x16)
 * @REFS_CLS_NR: their number
 */
enum refs_strict_cls {
	REFS_CLS_NONE,
	REFS_CLS_SUPB,
	REFS_CLS_CKPT,
	REFS_CLS_OBJTAB,
	REFS_CLS_SYSTWIN,
	REFS_CLS_UPCASE,
	REFS_CLS_INTEG,
	REFS_CLS_PARENT,
	REFS_CLS_LEAK,
	REFS_CLS_INUSE,
	REFS_CLS_COUNT,
	REFS_CLS_CONT,
	REFS_CLS_SIZE,
	REFS_CLS_LINKS,
	REFS_CLS_VBR,
	REFS_CLS_ROWS,
	REFS_CLS_SEP,
	REFS_CLS_NC,
	REFS_CLS_NR
};

/**
 * struct refs_strict_place - where a finding is, for a repair
 * @cls: its repair class
 * @obj: table, object or directory ID; REFS_CLS_OBJTAB: the root (0 or 5)
 * @num: file number, or the byte offset of the field in the row
 * @lcn: first cluster
 * @len: clusters
 * @have: the value found
 * @want: the right value
 *
 * What a class does not use is 0. A repair finds everything of its class
 * again itself: findings are listed up to a limit, so they are not the
 * whole list of what to repair.
 * @total: the line only sums up a list that is longer than what is shown
 */
struct refs_strict_place {
	enum refs_strict_cls cls;
	u64 obj;
	u64 num;
	u64 lcn;
	u64 len;
	u64 have;
	u64 want;
	bool total;
};

/**
 * struct refs_strict_finding - one finding
 * @sev: severity
 * @check: the plan's check number ("S4"; "X1" to "X12" on 1.x only)
 * @fact: the fact it rests on ("F-REC-017")
 * @text: what was found, with the object, page or cluster
 * @at: its repair class and place
 */
struct refs_strict_finding {
	enum refs_strict_sev sev;
	const char *check;
	const char *fact;
	char text[200];
	struct refs_strict_place at;
};

/**
 * struct refs_strict_run - clusters the allocator is wrong about
 * @lcn: the first
 * @len: their number
 * @cls: REFS_CLS_INUSE, REFS_CLS_LEAK, or REFS_CLS_NONE for those an upgrade
 *	leaves (F-WR-125). REFS_CLS_CONT: the container that starts at @lcn
 *	counts @len clusters less as metadata than its clusters that are not
 *	file data (3.2, 3.3: lost file data)
 * @blocks: 1.x: @lcn and @len are blocks of 16 KiB, wrong in table 0x0C;
 *	else they are clusters, on 1.x wrong in table 0x0D
 */
struct refs_strict_run {
	u64 lcn;
	u64 len;
	enum refs_strict_cls cls;
	bool blocks;
};

/**
 * struct refs_strict_fix - one wrong field that can be calculated
 * @cls: REFS_CLS_SIZE, REFS_CLS_LINKS: a field of a file's record;
 *	REFS_CLS_CONT: a counter of a container; REFS_CLS_ROWS: the row count
 *	of a table; REFS_CLS_NONE: nothing wrong
 * @field: a record: which field
 * @dir: the folder whose table holds the record; the container's ID; the
 *	ID of the object whose table it is, 0 for a global table
 * @key: a record: the key of its row there, owned
 * @klen: its length
 * @at: a container: the offset of the counter in its row; a global table:
 *	the index of its root
 * @want: the right value
 */
struct refs_strict_fix {
	enum refs_strict_cls cls;
	enum refs_wrec_field field;
	u64 dir;
	u8 *key;
	u16 klen;
	u32 at;
	u64 want;
};

/* Tables one repair may build again at once: R3 to R7 */
#define REFS_STRICT_SKIPS	5

/**
 * struct refs_strict_skip - bad tables a repair is about to build again
 * @id: their table IDs (F-BTREE-008)
 * @n: their number
 *
 * They are not read, and what they hold counts as owned by nothing.
 */
struct refs_strict_skip {
	u64 id[REFS_STRICT_SKIPS];
	u32 n;
};

/**
 * struct refs_strict_report - the result of refs_strict_run()
 * @f: the findings, in the order found
 * @n: their number
 * @cap: allocated entries
 * @last: the finding added last, NULL when it could not be listed
 * @errors: findings of severity error
 * @warnings: of severity warning
 * @clean: the newest checkpoint has the clean payload (F-CKPT-048)
 * @dirs: directories listed
 * @files: files checked (each record once)
 * @names: names seen
 * @pages: pages read (each read counted)
 * @alloc_rows: allocator rows checked
 * @alloc_free: free clusters by table 0x21's rows (1.x: table 0xd)
 * @reserve: Total Reserved (F-WR-096, refs_alloc_reserve()) in clusters,
 *	when @have_reserve
 * @have_reserve: the allocator opened and the reserve is known
 * @counters: directories whose file number counter was read (S13)
 * @last_id: the last object ID the object table roots keep (3.7, 3.14)
 * @log_area: set by the caller: S15 reads the whole log area for the
 *	entries of the current generation (refs_log_gen_scan(), a read of
 *	the area: for the tools); else only the chain from the checkpoint
 * @keep: set by the caller (fsck.refs): fill the fields below
 * @skip: set by the caller: tables to leave out
 * @unsure28: 3.4: a container's +0x28 was not judged, so nothing is known of
 *	the kind of a lost cluster
 * @exact: every owner is known and was compared with the allocator (S8)
 * @runs: all clusters where they differ, not only those listed
 * @nruns: their number
 * @cruns: allocated entries
 * @data: one bit per cluster: file data
 * @fix: all wrong fields that can be calculated, not only those listed
 * @nfix: their number
 * @cfix: allocated entries
 */
struct refs_strict_report {
	struct refs_strict_finding *f;
	u32 n;
	u32 cap;
	struct refs_strict_finding *last;
	u32 errors;
	u32 warnings;
	bool clean;
	u64 dirs;
	u64 files;
	u64 names;
	u64 pages;
	u64 alloc_rows;
	u64 alloc_free;
	u64 reserve;
	bool have_reserve;
	u64 counters;
	u64 last_id;
	bool log_area;
	bool keep;
	struct refs_strict_skip skip;
	bool unsure28;
	bool exact;
	struct refs_strict_run *runs;
	u32 nruns;
	u32 cruns;
	u8 *data;
	struct refs_strict_fix *fix;
	u32 nfix;
	u32 cfix;
};

/**
 * struct refs_strict_ver - what the checker expects of one old version
 *	(spec 049 FR-003, F-WR-097; the fact of each value in
 *	refs_strict_ver.c)
 * @minor: 1, 2 or 3
 * @vbr_flags: boot sector flags (+0x2C)
 * @vbr_cont: boot sector container size field (+0x40)
 * @ck_flags: checkpoint flags (+0x78)
 * @nschemas: rows of the schema table (roots 3 and 9)
 * @file_schema: schema of file records
 * @dir_schema: schema of directory records
 * @stream_schema: schema of data stream tables
 * @sum_word: table 0x21's summary word +0x00 (0: no zones, 1: two zones)
 * @data_per_mille: the share of T behind the summary's data start (P or M)
 * @root11_upper: root 11's row count is an upper bound, not exact
 * @leaf_pages: file and directory records may keep their rows in a leaf
 *	page (S19)
 * @newer_objs: objects 0x30 and 0x40 are accepted (written by a newer
 *	Windows under an upgrade cap)
 * @cont_flags: the flags word of the container table root data block
 * @live28: container row +0x28 is live (else a format-time constant)
 * @blocked: the gaps rules wait on ("not checked" lines)
 */
struct refs_strict_ver {
	u8 minor;
	u32 vbr_flags;
	u64 vbr_cont;
	u32 ck_flags;
	u32 nschemas;
	u32 file_schema;
	u32 dir_schema;
	u32 stream_schema;
	u32 sum_word;
	u32 data_per_mille;
	bool root11_upper;
	bool leaf_pages;
	bool newer_objs;
	u64 cont_flags;
	bool live28;
	const char *blocked;
};

const struct refs_strict_ver *refs_strict_ver_get(u32 minor);
bool refs_strict_supported(const struct refs_volume *vol);
int refs_strict_run(struct refs_volume *vol, struct refs_strict_report *r);
struct refs_strict_fix *refs_strict_new_fix(struct refs_strict_report *r,
					    const struct refs_strict_fix *in,
					    u16 klen);
int refs_strict_new_run(struct refs_strict_report *r,
			const struct refs_strict_run *run);
int refs_strict_v1x_run(struct refs_volume *vol, struct refs_strict_report *r);
void refs_strict_vadd(struct refs_strict_report *r, enum refs_strict_sev sev,
		      const char *check, const char *fact, const char *fmt,
		      va_list ap) __printf(5, 0);
void refs_strict_at(struct refs_strict_report *r,
		    const struct refs_strict_place *at);
void refs_strict_free(struct refs_strict_report *r);

#endif /* REFS_STRICT_H */
