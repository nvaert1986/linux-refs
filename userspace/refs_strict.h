/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_strict.h - the strict checker (spec 029 FR-009, plan part A):
 * what Windows does not check (docs/format/write-side.md F-WR-014,
 * F-WR-015), on ReFS 3.4, 3.7 and 3.14. Read-only, userspace only; it
 * reports, it never repairs.
 */
#ifndef REFS_STRICT_H
#define REFS_STRICT_H

#include "refs_volume.h"

enum refs_strict_sev {
	REFS_STRICT_INFO,
	REFS_STRICT_WARN,
	REFS_STRICT_ERR,
};

/**
 * struct refs_strict_finding - one finding
 * @sev: severity
 * @check: the plan's check number ("S4")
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
 * @alloc_free: free clusters by table 0x21's rows
 * @reserve: Total Reserved (F-WR-096, refs_alloc_reserve()) in clusters,
 *	when @have_reserve
 * @have_reserve: the allocator opened and the reserve is known
 * @counters: directories whose file number counter was read (S13)
 * @last_id: the last object ID the object table roots keep (3.7, 3.14)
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
};

bool refs_strict_supported(const struct refs_volume *vol);
int refs_strict_run(struct refs_volume *vol, struct refs_strict_report *r);
void refs_strict_free(struct refs_strict_report *r);

#endif /* REFS_STRICT_H */
