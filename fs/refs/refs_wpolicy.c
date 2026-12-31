// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wpolicy.c - the per-version table of the B+ tree writer (spec 032
 * T001).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed, named by class (docs/format/write-side.md F-WR-050,
 * F-WR-077):
 *  - D (the driver's rule): insert split share 90 %; the 3.14 grow split
 *    share 50 %; the 3.14 merge above 24 % free; node flag 0x04 for the
 *    schemas with property bit 0x2;
 *  - V (observed): 3.4 and 3.7 never merge half-empty leaves, 3.14 does; an
 *    emptied table keeps a root node over one leaf on every version
 *    (Q-095).
 *
 * Writer choices, not format facts:
 *  - 3.4 and 3.7 take the insert share for an update that grows a row (the
 *    facts name a separate share for 3.14 only);
 *  - the grow share of 3.14 is stored here but only used when the caller
 *    asks for it; the shipped writer does not (spec 032 Open items);
 *  - versions other than 1.1, 1.2, 3.1 to 3.4, 3.7 and 3.14 are refused, as
 *    the page builder refuses them (3.1 and 3.2 only for the system tables
 *    refs-upgrade rewrites, spec 048).
 */
#include "refs_util.h"
#include "refs_wpage.h"
#include "refs_wpolicy.h"
#include "refs_wver.h"

static const struct refs_wpolicy policies[] = {
	{
		.minor = 1,		/* 3.4's pages, all tables: F-V31-002, F-WR-087 */
		.insert_split_pct = 90,		/* D */
		.grow_split_pct = 90,		/* ours: no rule of its own */
		.merge = false,			/* V */
		.merge_free_pct = 24,		/* D, unused while merge is off */
		.prop2 = true,			/* D, V */
		.empty = REFS_WPOL_EMPTY_KEEP_ROOT,	/* V, Q-095 */
	},
	{
		.minor = 2,		/* 3.1's: F-V32-001, F-WR-087 */
		.insert_split_pct = 90,		/* D */
		.grow_split_pct = 90,		/* ours: no rule of its own */
		.merge = false,			/* V */
		.merge_free_pct = 24,		/* D, unused while merge is off */
		.prop2 = true,			/* D, V */
		.empty = REFS_WPOL_EMPTY_KEEP_ROOT,	/* V, Q-095 */
	},
	{
		.minor = 3,		/* 3.4's shapes: F-WR-087, V */
		.insert_split_pct = 90,		/* D */
		.grow_split_pct = 90,		/* ours: no rule of its own */
		.merge = false,			/* V */
		.merge_free_pct = 24,		/* D, unused while merge is off */
		.prop2 = true,			/* D, V */
		.empty = REFS_WPOL_EMPTY_KEEP_ROOT,	/* V, Q-095 */
	},
	{
		.minor = 4,
		.insert_split_pct = 90,		/* D */
		.grow_split_pct = 90,		/* ours: no rule of its own */
		.merge = false,			/* V */
		.merge_free_pct = 24,		/* D, unused while merge is off */
		.prop2 = true,			/* D, V */
		.empty = REFS_WPOL_EMPTY_KEEP_ROOT,	/* V, Q-095 */
	},
	{
		.minor = 7,
		.insert_split_pct = 90,		/* D */
		.grow_split_pct = 90,		/* ours: no rule of its own */
		.merge = false,			/* V */
		.merge_free_pct = 24,		/* D, unused while merge is off */
		.prop2 = true,			/* D, V */
		.empty = REFS_WPOL_EMPTY_KEEP_ROOT,	/* V, Q-095 */
	},
	{
		.minor = 14,
		.insert_split_pct = 90,		/* D */
		.grow_split_pct = 50,		/* D, CmsTable::UpdateInIndexHelper */
		.merge = true,			/* D, V */
		.merge_free_pct = 24,		/* D, TryToCollapseFromPage */
		.prop2 = true,			/* D, V */
		.empty = REFS_WPOL_EMPTY_KEEP_ROOT,	/* V, Q-095 */
	},
	{
		.minor = REFS_WVER_11,
		.insert_split_pct = 90,		/* V, F-WR-092 */
		.grow_split_pct = 90,		/* ours: no rule of its own */
		.merge = false,			/* C, as 3.4: 057 FR-016 */
		.merge_free_pct = 24,		/* unused while merge is off */
		.prop2 = false,			/* node flags as found */
		.empty = REFS_WPOL_EMPTY_KEEP_ROOT,	/* C, as 3.4 */
		.whole_names = true,		/* V, F-V1X-057 */
	},
	{
		.minor = REFS_WVER_12,		/* as 1.1 */
		.insert_split_pct = 90,		/* V, F-WR-092 */
		.grow_split_pct = 90,		/* ours: no rule of its own */
		.merge = false,			/* C, as 3.4: 057 FR-016 */
		.merge_free_pct = 24,		/* unused while merge is off */
		.prop2 = false,			/* node flags as found */
		.empty = REFS_WPOL_EMPTY_KEEP_ROOT,	/* C, as 3.4 */
		.whole_names = true,		/* V, F-V1X-057 */
	},
};

/**
 * refs_wpolicy_get() - the writer's rules for a version
 * @vkey: version key (refs_wver_key())
 * @out: set to the policy entry, which lives as long as the module; NULL on
 *	an error
 *
 * Return: 0, or -EOPNOTSUPP for a version the writer does not write (only
 * 1.1, 1.2, 3.1 to 3.4, 3.7 and 3.14 are known).
 */
int refs_wpolicy_get(u8 vkey, const struct refs_wpolicy **out)
{
	unsigned int i;

	if (!out)
		return -EINVAL;
	*out = NULL;
	for (i = 0; i < ARRAY_SIZE(policies); i++) {
		if (policies[i].minor == vkey) {
			*out = &policies[i];
			return 0;
		}
	}
	return -EOPNOTSUPP;
}

/**
 * refs_wpolicy_grow_pct() - split share for an update that grows a row
 * @pol: the version's policy
 * @update_split: the caller asks for the driver's own update split (the
 *	3.14 rule, D); without it every version takes the insert share, which
 *	is valid for a reader
 *
 * Return: the share of the page that stays left, in percent.
 */
u8 refs_wpolicy_grow_pct(const struct refs_wpolicy *pol, bool update_split)
{
	return update_split ? pol->grow_split_pct : pol->insert_split_pct;
}

/**
 * refs_wpolicy_node_flags() - policy node flags for a new node of a table
 * @pol: the version's policy
 * @schema: schema ID of the table (F-BTREE-020)
 *
 * Node flag 0x04 on the nodes of the tables whose schema has property bit
 * 0x2 when the policy sets it (F-WR-077); the list of schemas is the page
 * builder's, so the two cannot disagree. Flag 0x08 is never written.
 *
 * Return: 0 or 0x04.
 */
u8 refs_wpolicy_node_flags(const struct refs_wpolicy *pol, u32 schema)
{
	return pol->prop2 ? refs_wpage_schema_flags(schema) : 0;
}
