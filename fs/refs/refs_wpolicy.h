/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wpolicy.h - what the B+ tree writer does differently per ReFS
 * version (spec 032 FR-002, FR-007, FR-011, plan "Per-version
 * differences"). One table, one entry per version; the writer reads its
 * choices here and never tests the version itself, so a rule that turns
 * out different is one line in refs_wpolicy.c.
 *
 * Every entry names its class in a comment of the source: D (the 3.14
 * driver's rule, F-WR-050), V (observed on Windows images) or "ours" (the
 * facts leave it open).
 */
#ifndef REFS_WPOLICY_H
#define REFS_WPOLICY_H

#include "refs_env.h"

/* Smallest and largest split share a caller may pass (any is valid) */
#define REFS_WPOL_PCT_MIN	1
#define REFS_WPOL_PCT_MAX	99

/**
 * enum refs_wpol_empty - the shape of a table whose last row was deleted
 * @REFS_WPOL_EMPTY_KEEP_ROOT: a root node over one leaf (F-WR-050, Q-095)
 * @REFS_WPOL_EMPTY_COLLAPSE: a root leaf with no rows (F-WR-024; also
 *	seen, valid for a reader, not the writer's choice)
 */
enum refs_wpol_empty {
	REFS_WPOL_EMPTY_KEEP_ROOT,
	REFS_WPOL_EMPTY_COLLAPSE,
};

/**
 * struct refs_wpolicy - the writer's rules of one version
 * @minor: version key (refs_wver_key())
 * @insert_split_pct: share of a page that stays left when a row that does
 *	not fit is inserted (D, F-WR-050: the driver's insert split)
 * @grow_split_pct: share that stays left when an update makes a row
 *	longer than its page holds (D, F-WR-050, 3.14 only: 50); 3.4 and 3.7
 *	have no rule of their own and take the insert share. Read through
 *	refs_wpolicy_grow_pct() only.
 * @merge: a leaf with more than @merge_free_pct free is merged with a
 *	neighbour after a delete when both fit one page (D, V, F-WR-050:
 *	3.14 only; 3.4 and 3.7 only free emptied leaves)
 * @merge_free_pct: the free share above which a leaf is a merge candidate
 *	(D, F-WR-050: 24)
 * @prop2: node flag 0x04 on the new nodes of the tables whose schema has
 *	property bit 0x2 (D, V, F-WR-077: every version); the schema list is
 *	refs_wpage_schema_flags()
 * @empty: the shape of an emptied table (V, F-WR-050 and Q-095: every
 *	version keeps a root node over one leaf)
 * @range_sep: separators as in table 0x0D of ReFS 1.x (REFS_WSEP_RANGE);
 *	set by its own policy only
 * @whole_names: a separator of names is the whole last name of the left
 *	page, and a new name that equals one but for case takes its place
 *	(1.x: F-V1X-057, V and H); else the cut name of F-WR-050
 */
struct refs_wpolicy {
	u8 minor;
	u8 insert_split_pct;
	u8 grow_split_pct;
	bool merge;
	u8 merge_free_pct;
	bool prop2;
	enum refs_wpol_empty empty;
	bool range_sep;
	bool whole_names;
};

int refs_wpolicy_get(u8 vkey, const struct refs_wpolicy **out);
u8 refs_wpolicy_grow_pct(const struct refs_wpolicy *pol, bool update_split);
u8 refs_wpolicy_node_flags(const struct refs_wpolicy *pol, u32 schema);

#endif /* REFS_WPOLICY_H */
