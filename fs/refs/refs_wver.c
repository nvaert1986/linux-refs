// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wver.c - the writer's version profile (spec 046 FR-001, FR-042,
 * FR-043): one row per version with its record form and its readiness
 * switch. No other file of the writer decides whether a version is
 * written; the per-version values live in the tables of the parts
 * (refs_wckpt_ver, refs_wns_policy, refs_wdata_policy, refs_ver_rules,
 * the allow-list).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Readiness (FR-042): a version is switched on only when every gap it
 * needs is answered and implemented and its Windows acceptance (SC-001)
 * passed. 3.3: W-5 and W-6 are answered (F-WR-130) and implemented, W-7
 * is answered (F-WR-130 "Metadata space": pages past container 0) except
 * where pages of tables 0x20 and 0x22 go once their runs are full, which
 * refuses per operation (refs_alloc_find()); Windows 10 1709 accepted the four
 * round-trip images (F-WR-097, the paragraph "Windows 10 1709 on four 3.3
 * volumes another writer changed", V): switched on. 3.1 and 3.2: W-1, W-4
 * and W-8 are answered (F-WR-087 byte map and "Move (W-4)", the Q-116
 * status of W-8), W-2 and W-3 in part; switched on by the owner's decision
 * of 2026-12-15 with every shape the facts do not cover refused per
 * operation; F-WR-131 (2026-12-15) then covered W-2b mkdir, W-4b rmdir,
 * W-3a record leaf splits, W-4c a move back and a replace across folders,
 * W-10 and the forms of W-3b (a 0x120 stream table of any extent count,
 * accepted by Windows: F-WR-132); F-WR-132 (a) and (b) then covered a
 * move on into a third folder (W-4c) and record trees past one index
 * page (W-3a, up to a level 3 root; level 4 is H and refused per
 * operation); still refused: W-7b. SC-001 passed on the images of the
 * first two rounds (F-WR-132). Since Server 2016's bug check after our
 * pages went into another container (F-WR-130 follow-up, container table
 * +0x50 area open) 3.1 to 3.3 place pages in container 0 only and
 * refuse with ENOSPC once it is full (refs_alloc_open()); W-15 (a)
 * folds record trees on delete (refs_wedit.c). W-13 (F-WR-132): a
 * change journal whose stream is unwritten past its written front is
 * written, the front grows per commit (refs_wusn_split31()); one whose
 * unwritten part is more than one run is refused at the start.
 */
#include "refs_wver.h"

bool refs_wver_test_old;

static const struct {
	u8 vkey;
	enum refs_recform rf;
	bool ready;
	bool old_layout;
	const char *gaps;
} wver_rows[] = {
	{ 1, REFS_RF_31, true, true, NULL },
	{ 2, REFS_RF_31, true, true, NULL },
	{ 3, REFS_RF_34, true, true, NULL },
	{ 4, REFS_RF_34, true, false, NULL },
	{ 7, REFS_RF_37, true, false, NULL },
	{ 14, REFS_RF_314, true, false, NULL },
	/*
	 * spec 057 FR-001: on (T099, T100). What the spec's open questions
	 * leave uncovered is refused per operation
	 */
	{ REFS_WVER_11, REFS_RF_1X, true, false, NULL },
	{ REFS_WVER_12, REFS_RF_1X, true, false, NULL },
};

static int wver_row(unsigned int vkey)
{
	u32 i;

	for (i = 0; i < ARRAY_SIZE(wver_rows); i++)
		if (wver_rows[i].vkey == vkey)
			return (int)i;
	return -1;
}

/**
 * refs_wver_recform() - the record form a version writes
 * @vkey: version key (refs_wver_key())
 *
 * Return: REFS_RF_31 for 3.1 and 3.2, REFS_RF_34 for 3.3 and 3.4,
 * REFS_RF_37, REFS_RF_314, REFS_RF_1X for 1.1 and 1.2; REFS_RF_NONE for
 * every other version.
 */
enum refs_recform refs_wver_recform(unsigned int vkey)
{
	int i = wver_row(vkey);

	return i < 0 ? REFS_RF_NONE : wver_rows[i].rf;
}

/**
 * refs_wver_known() - is a version one the writer has tables for
 * @vkey: version key (refs_wver_key())
 *
 * 1.1 and 1.2 have a row here, but no rows in the tables of the parts yet
 * (spec 057): not known, so what asks this refuses them.
 *
 * Return: true for 3.1, 3.2, 3.3, 3.4, 3.7 and 3.14.
 */
bool refs_wver_known(unsigned int vkey)
{
	return refs_wver_rf_built(vkey);
}

/**
 * refs_wver_old_layout() - does a version have the allocator layout of 3.1
 *	to 3.3
 * @vkey: version key (refs_wver_key())
 *
 * The metadata runs of tables 0x22 and 0x20 (F-WR-103 "Per-size layout"),
 * container states that never change after writes (F-WR-130), flags 0x6
 * rows in table 0x21 (F-WR-125 Q-110 (3)).
 *
 * Return: true for 3.1, 3.2 and 3.3.
 */
bool refs_wver_old_layout(unsigned int vkey)
{
	int i = wver_row(vkey);

	return i >= 0 && wver_rows[i].old_layout;
}

/**
 * refs_wver_ready() - is writing a version switched on
 * @vkey: version key (refs_wver_key())
 * @gaps: set to the open items of a version that is not, for the message;
 *	NULL when none (may be NULL)
 *
 * Return: true for every version whose switch is on (now each one with a
 * row), or when a test build set refs_wver_test_old; false for unknown
 * versions.
 */
bool refs_wver_ready(unsigned int vkey, const char **gaps)
{
	int i = wver_row(vkey);

	if (gaps)
		*gaps = NULL;
	if (i < 0)
		return false;
	if (wver_rows[i].ready || refs_wver_test_old)
		return true;
	if (gaps)
		*gaps = wver_rows[i].gaps;
	return false;
}
