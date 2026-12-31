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

enum refs_strict_sev {
	REFS_STRICT_INFO,
	REFS_STRICT_WARN,
	REFS_STRICT_ERR,
};

/**
 * struct refs_strict_finding - one finding
 * @sev: severity
 * @check: the plan's check number ("S4"; "X1" to "X12" on 1.x only)
 * @fact: the fact it rests on ("F-REC-017")
 * @text: what was found, with the object, page or cluster
 */
struct refs_strict_finding {
	enum refs_strict_sev sev;
	const char *check;
	const char *fact;
	char text[200];
};

/**
 * struct refs_strict_report - the result of refs_strict_run()
 * @f: the findings, in the order found
 * @n: their number
 * @cap: allocated entries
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
 */
struct refs_strict_report {
	struct refs_strict_finding *f;
	u32 n;
	u32 cap;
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
int refs_strict_v1x_run(struct refs_volume *vol, struct refs_strict_report *r);
void refs_strict_vadd(struct refs_strict_report *r, enum refs_strict_sev sev,
		      const char *check, const char *fact, const char *fmt,
		      va_list ap) __printf(5, 0);
void refs_strict_free(struct refs_strict_report *r);

#endif /* REFS_STRICT_H */
