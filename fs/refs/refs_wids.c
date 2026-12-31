// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wids.c - object IDs and file numbers (spec 033 part B, FR-001,
 * FR-005): the next directory ID per version and the next file number of a
 * directory.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Choices, not format facts:
 *  - an ID is taken in the handle only (refs_wids_next_dir()); the stored
 *    +0x88 changes only through the transaction, and refs_wids_abort()
 *    puts the handle back, so a failed transaction burns no ID on disk and a
 *    retry gets the same one;
 *  - on 3.7 and 3.14 the stored value must equal the one of the copy, be at
 *    least 0x700 and at least the highest existing ID of 0x700 and above;
 *    otherwise the volume is refused (-EUCLEAN) instead of handing out an ID
 *    that exists (our own safety rule, constitution II); the highest ID
 *    is used for this check only, never to derive the next one (F-WR-039);
 *  - on 3.4 the handle counts up from max(0x700, highest existing ID of
 *    0x700 and above), so inside one handle an ID is never reused, even
 *    when the newest directory is deleted; a new handle (a remount) starts
 *    from the table again, which is the reuse Windows showed (F-FOR-005,
 *    H);
 *  - a counter of 0 is refused by refs_wids_next_file() on every version (a
 *    directory never has it: on 3.4 the first file gets 1, on 3.7 and 3.14
 *    the counter starts at 1 and the first file gets 2, F-WR-026);
 *  - a number is never one a 0x20 row of the directory holds (F-WR-125,
 *    Q-109): the caller looks the counter's number up and takes
 *    refs_wids_above() when a row has it.
 */
#include "refs_format.h"
#include "refs_util.h"
#include "refs_wobj.h"
#include "refs_wver.h"

/**
 * refs_wids_init() - start an ID source from values already read
 * @ids: the source
 * @pol: the version's rules
 * @stored0: +0x88 of the root of table 0x2
 * @stored5: +0x88 of the root of table 0x4
 * @highest: the highest existing object ID of the table that is at least
 *	0x700, 0 when there is none
 *
 * 3.7 and 3.14: both stored values must be equal (-EUCLEAN, F-WR-022), at
 * least the floor 0x700 and at least @highest. 3.4: the stored values are
 * not used (the version keeps none) and the last ID is the larger of 0x700
 * and @highest.
 *
 * Return: 0, or -EUCLEAN.
 */
int refs_wids_init(struct refs_wids *ids, const struct refs_wobj_policy *pol,
		   u64 stored0, u64 stored5, u64 highest)
{
	memset(ids, 0, sizeof(*ids));
	ids->pol = pol;
	if (pol->id_rule == REFS_WID_STORED) {
		if (stored0 != stored5 || stored0 < pol->id_floor ||
		    stored0 < highest)
			return -EUCLEAN;
		ids->last_id = stored0;
		ids->from_disk = true;
	} else {
		ids->last_id = highest > pol->id_floor ? highest : pol->id_floor;
	}
	ids->committed = ids->last_id;
	return 0;
}

/**
 * refs_wids_open() - start an ID source from the object table pair
 * @ids: the source
 * @pc: device, geometry and volume signature
 * @cmap: container map
 * @root0: root of table 0x2 as the base checkpoint names it
 * @root5: root of table 0x4
 *
 * Reads the fields of both root pages and the highest existing ID (one
 * descent to the rightmost row), then refs_wids_init(). Call it with the
 * committed roots, before the transaction changes the object table.
 *
 * Return: 0, -EOPNOTSUPP for a version without rules, -EUCLEAN, or the
 * reader's error.
 */
int refs_wids_open(struct refs_wids *ids, const struct refs_pctx *pc,
		   const struct refs_cmap *cmap, const struct refs_pageref *root0,
		   const struct refs_pageref *root5)
{
	const struct refs_wobj_policy *pol;
	struct refs_wobjroot a, b;
	u64 highest;
	int ret;

	/*
	 * 1.x: one object table, no ID stored, new ones above the highest
	 * from 0x701 on (spec 057 FR-031, F-V1X-035)
	 */
	if (refs_wver_rf1x(refs_wver_key(pc->v))) {
		ret = refs_wobj_highest(pc, cmap, root0, REFS_TID_OBJECT,
					&highest);
		if (ret)
			return ret;
		memset(ids, 0, sizeof(*ids));
		ids->last_id = highest > REFS_WOBJ_ID_FLOOR ? highest :
							  REFS_WOBJ_ID_FLOOR;
		ids->committed = ids->last_id;
		return 0;
	}
	ret = refs_wobj_policy_get(refs_wver_key(pc->v), &pol);
	if (ret)
		return ret;
	ret = refs_wobjroot_read(pc, cmap, root0, REFS_TID_OBJECT, &a);
	if (!ret)
		ret = refs_wobjroot_read(pc, cmap, root5, REFS_TID_OBJECT2, &b);
	if (ret)
		return ret;
	/* IDs below the floor are system IDs and never count */
	highest = a.highest >= pol->id_floor ? a.highest : 0;
	return refs_wids_init(ids, pol, a.last_id, b.last_id, highest);
}

/**
 * refs_wids_next_dir() - take the next directory ID
 * @ids: the source
 * @id: set to the new ID
 *
 * One above the last ID given. The ID is final only after
 * refs_wids_commit(); refs_wids_abort() takes it back.
 *
 * Return: 0, or -ENOSPC when the last ID is the largest u64.
 */
int refs_wids_next_dir(struct refs_wids *ids, u64 *id)
{
	if (ids->last_id == U64_MAX)
		return -ENOSPC;
	*id = ++ids->last_id;
	return 0;
}

/**
 * refs_wids_commit() - the transaction that used the IDs committed
 * @ids: the source
 */
void refs_wids_commit(struct refs_wids *ids)
{
	ids->committed = ids->last_id;
}

/**
 * refs_wids_abort() - the transaction that used the IDs failed
 * @ids: the source
 *
 * The next ID is the one that was taken first.
 */
void refs_wids_abort(struct refs_wids *ids)
{
	ids->last_id = ids->committed;
}

/**
 * refs_wids_next_file() - the next file number of a directory
 * @pol: the version's rules
 * @counter_in: the counter read from the directory's object row
 * @number: set to the number the new file gets
 * @counter_out: set to the counter to store (both copies of the row, and
 *	+0x58 of the directory's own record on 3.4 and 3.7)
 *
 * 3.4: the counter is the next number, the first file gets 1. 3.7 and
 * 3.14: the counter is the last number given, the first file gets 2
 * (F-WR-026). A delete or a rename does not change the counter, so a
 * number is never reused.
 *
 * Return: 0, -ENOSPC on overflow, -EUCLEAN for a counter of 0 (never
 * stored by any version).
 */
int refs_wids_next_file(const struct refs_wobj_policy *pol, u64 counter_in,
			u64 *number, u64 *counter_out)
{
	if (!counter_in)
		return -EUCLEAN;
	if (counter_in == U64_MAX)
		return -ENOSPC;
	if (pol->ctr_rule == REFS_WCTR_NEXT) {
		*number = counter_in;
		*counter_out = counter_in + 1;
	} else {
		*counter_out = counter_in + 1;
		*number = *counter_out;
	}
	return 0;
}

/**
 * refs_wids_above() - a file number above every 0x20 key of a directory
 * @pol: the version's rules
 * @max_key: the highest key of the directory's 0x20 rows
 * @number: set to the number the new file gets
 * @counter_out: set to the counter to store, as refs_wids_next_file()
 *	gives it for @number
 *
 * For a directory whose counter value is already the key of a 0x20 row,
 * a form-1 row included (F-WR-125, Q-109: Server 2022 steps the counter
 * back when the newest number leaves the folder): the new file takes the
 * next number above every key, never one a row holds.
 *
 * Return: 0, -ENOSPC on overflow.
 */
int refs_wids_above(const struct refs_wobj_policy *pol, u64 max_key,
		    u64 *number, u64 *counter_out)
{
	if (max_key == U64_MAX ||
	    (pol->ctr_rule == REFS_WCTR_NEXT && max_key == U64_MAX - 1))
		return -ENOSPC;
	*number = max_key + 1;
	*counter_out = pol->ctr_rule == REFS_WCTR_NEXT ? *number + 1 : *number;
	return 0;
}
