/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wpolicy_feat.h - the per-version table of the 2.4 feature writers
 * (specs 050 to 055, plan "Where each piece lives"): which feature a
 * version may write and how: extended attributes (050), files with stream
 * snapshots (052), volumes with compressed containers (053) and shared
 * clusters (055). The feature writers read their choices here and never
 * test the version themselves.
 */
#ifndef REFS_WPOLICY_FEAT_H
#define REFS_WPOLICY_FEAT_H

#include "refs_env.h"

/* What a tombstone's LCN field holds (F-FEAT-061) */
enum refs_wfeat_tomb_lcn {
	REFS_WFEAT_TOMB_NONE,		/* the version has no stream snapshots */
	REFS_WFEAT_TOMB_LOWER,		/* the clusters the lower layer maps */
	REFS_WFEAT_TOMB_START_VCN,	/* the row's own start VCN */
};

/**
 * struct refs_wpolicy_feat - the 2.4 feature rules of one version
 * @minor: version key (refs_wver_key())
 * @ea_write: extended attributes can be set, changed and removed, and
 *	entries with EAs are changed like others (050 FR-001, FR-002;
 *	F-WR-080, V: 3.4 and 3.7 refuse every EA call)
 * @ea_wsl: -o wsl makes chmod and chown write WSL's $LX EAs (050 FR-019;
 *	owner 2026-12-11 night, 03:25: 3.14 only)
 * @rc_flags: root 6 entries may carry the flag bits 0x8000 and 0x4000
 *	(055 FR-004; F-WR-046, F-WR-081, V: deduplication is 3.14 only)
 * @rc_flag_dec: counts of entries with flag bits may be lowered (055
 *	FR-005, owner question O-1: not taken, 2026-12-11)
 * @rc_alloc_skip: the allocator never hands out a cluster whose root 6
 *	entry carries a flag bit (055 FR-008, owner question O-2: yes; ours)
 * @snap_write: files with stream snapshots are written (spec 052 FR-001)
 * @tomb_flags: row flags of a tombstone (F-FEAT-061), 0 for none
 * @tomb_lcn: what a tombstone's LCN field holds
 * @cz_write: volumes with compressed containers are written (spec 053
 *	FR-001)
 * @cz_free_known: the accounting of compressed clusters a change leaves
 *	unreferenced is known (053 C-1, F-WR-083 (1)): such changes are made
 *	(refs_wcz.c); without it they are refused
 * @efs_write: encrypted entries are renamed, moved, deleted and get new
 *	times and attributes without their key (spec 054 FR-001, FR-002;
 *	F-FEAT-038, F-WR-084, V: EFS exists on 3.14 only)
 * @rp_file_move: a file that is a reparse point moves to another folder
 *	(spec 051 FR-001): on 3.4 the record moves whole (F-WR-026); on 3.7
 *	and 3.14 the move makes a reference row with the file's attributes
 *	(0x420) at +0x40 and its tag at +0x44 (F-WR-134 R-6)
 * @rp_delete: a reparse point is removed through the raw interface (051
 *	FR-009): on every version; 3.4 and 3.7 set the tag's copy at +0x50
 *	back to 0 (F-REC-020, F-WR-134 R-1 (b'))
 */
struct refs_wpolicy_feat {
	u8 minor;
	bool ea_write;
	bool ea_wsl;
	bool rc_flags;
	bool rc_flag_dec;
	bool rc_alloc_skip;
	bool snap_write;
	u16 tomb_flags;
	enum refs_wfeat_tomb_lcn tomb_lcn;
	bool cz_write;
	bool cz_free_known;
	bool efs_write;
	bool rp_file_move;
	bool rp_delete;
};

int refs_wpolicy_feat_get(u8 vkey, const struct refs_wpolicy_feat **out);

#endif /* REFS_WPOLICY_FEAT_H */
