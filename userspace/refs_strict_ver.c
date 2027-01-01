// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_strict_ver.c - the per-version constants of the strict checker on
 * ReFS 3.1, 3.2 and 3.3 (spec 049 FR-002, FR-003, FR-008): one table, each
 * value with the fact it comes from. No value is read from an image.
 */
#include <stdarg.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>

#include "refs_strict.h"
#include "refs_util.h"

static const struct refs_strict_ver vers[] = {
	{
		/* Server 2016 */
		.minor = 1,
		.vbr_flags = 0x0A,		/* F-V31-003 */
		.vbr_cont = 0,			/* F-V31-004 */
		.ck_flags = 0,			/* F-V31-009 */
		.nschemas = 24,			/* F-V31-008 */
		.file_schema = 0x110,		/* F-V31-006 */
		.dir_schema = 0x170,
		.stream_schema = 0x120,		/* F-V31-007 */
		.sum_word = 0,			/* F-WR-103 */
		.data_per_mille = 70,		/* P = ru(T x 70 / 1000) */
		.root11_upper = true,		/* F-V31-014 */
		.leaf_pages = true,		/* F-WR-127 */
		.newer_objs = false,		/* F-WR-087 */
		.cont_flags = 0,		/* F-WR-130 (C-2) */
		.live28 = false,		/* F-WR-130 (C-1) */
		.blocked = NULL,
	},
	{
		/* Windows 10 1703 */
		.minor = 2,
		.vbr_flags = 0x0A,		/* F-V32-003 */
		.vbr_cont = 0,
		.ck_flags = 0x2,		/* F-V32-004 */
		.nschemas = 24,			/* F-V32-005 */
		.file_schema = 0x110,
		.dir_schema = 0x170,
		.stream_schema = 0x120,
		.sum_word = 0,			/* F-WR-103 */
		.data_per_mille = 70,
		.root11_upper = false,		/* F-V32-006 */
		.leaf_pages = true,		/* F-WR-127 */
		.newer_objs = false,
		.cont_flags = 0,		/* F-WR-130 (C-2) */
		.live28 = true,			/* F-WR-130 (C-1) */
		.blocked = NULL,
	},
	{
		/* Windows 10 1709 */
		.minor = 3,
		.vbr_flags = 0x06,		/* F-V32-003 */
		.vbr_cont = 0x4000000,
		.ck_flags = 0x2,		/* F-V32-004 */
		.nschemas = 27,			/* F-V32-005, F-WR-127 */
		.file_schema = 0x180,
		.dir_schema = 0x190,
		.stream_schema = 0x1A0,
		.sum_word = 1,			/* F-WR-103: two zones */
		.data_per_mille = 30,		/* M = ru(T x 30 / 1000) */
		.root11_upper = false,		/* F-V32-006 */
		.leaf_pages = false,		/* F-WR-127: the 3.4 form */
		.newer_objs = true,		/* F-WR-087: 0x30, 0x40 accepted */
		.cont_flags = 7,		/* F-WR-130 (C-2) */
		.live28 = true,			/* F-WR-130 (C-1) */
		.blocked = NULL,
	},
};

/**
 * refs_strict_ver_get() - the constants of one version
 * @minor: the minor version
 *
 * Return: the row of ReFS 3.@minor, or NULL for a version the table does
 * not hold (3.4, 3.7 and 3.14 keep the rules of spec 029, SC-003).
 */
const struct refs_strict_ver *refs_strict_ver_get(u32 minor)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(vers); i++)
		if (vers[i].minor == minor)
			return &vers[i];
	return NULL;
}

/**
 * refs_strict_vadd() - append one finding to a report
 * @r: the report
 * @sev: severity; errors and warnings are counted
 * @check: the check's name
 * @fact: the fact it rests on
 * @fmt: what was found
 * @ap: its arguments
 */
void refs_strict_vadd(struct refs_strict_report *r, enum refs_strict_sev sev,
		      const char *check, const char *fact, const char *fmt,
		      va_list ap)
{
	struct refs_strict_finding *f;

	if (sev == REFS_STRICT_ERR)
		r->errors++;
	else if (sev == REFS_STRICT_WARN)
		r->warnings++;
	r->last = NULL;
	if (r->n == r->cap) {
		u32 cap = r->cap ? 2 * r->cap : 64;
		void *p = realloc(r->f, cap * sizeof(*r->f));

		if (!p)
			return;		/* counted, not listed */
		r->f = p;
		r->cap = cap;
	}
	f = &r->f[r->n++];
	f->sev = sev;
	f->check = check;
	f->fact = fact;
	f->at = (struct refs_strict_place){};
	vsnprintf(f->text, sizeof(f->text), fmt, ap);
	r->last = f;
}

/**
 * refs_strict_at() - give the finding just added its repair class and place
 * @r: the report
 * @at: the place
 */
void refs_strict_at(struct refs_strict_report *r,
		    const struct refs_strict_place *at)
{
	if (r->last)
		r->last->at = *at;
}
