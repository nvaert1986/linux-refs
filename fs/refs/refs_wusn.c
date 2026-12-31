// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wusn.c - the change journal writer (spec 036): record encoder,
 * placement in the journal stream, per-handle reason sets, the
 * per-version record sets, the commit and the payload.
 *
 * Facts:
 *  - record layout USN_RECORD_V3 (F-USN-003): length 76 plus the name
 *    bytes rounded up to 8, never across a 4 KiB page, the rest of a page
 *    zero (F-WR-060 part 3); source info and security ID 0 (F-WR-032,
 *    F-WR-060);
 *  - USN = stream offset before a wrap (F-USN-004); after a wrap the
 *    mapping of F-USN-005, W growing by E per wrap and First USN = Next
 *    USN minus the maximum size rounded up to 4 KiB (F-WR-047 (2));
 *  - reasons (F-USN-008), coalescing per handle (F-WR-060 part 2), the
 *    record sets of F-WR-032, F-WR-060, F-USN-008, F-WR-055 and of an
 *    unlink of an open file (F-USN-009);
 *  - +0x40/+0x48 of every recorded entry (F-REC-019, F-WR-047 (4)).
 */
#include "refs_attr.h"
#include "refs_btree.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_shim.h"
#include "refs_stream.h"
#include "refs_util.h"
#include "refs_volume.h"
#include "refs_wext.h"
#include "refs_cont.h"
#include "refs_wusn.h"
#include "refs_wver.h"

static u64 page_up(u64 v)
{
	return (v + REFS_WUSN_PAGE - 1) & ~(u64)(REFS_WUSN_PAGE - 1);
}

/**
 * refs_wusn_rec_len() - the length of a record (F-WR-060 part 3)
 * @name_units: the name's length in code units
 *
 * Return: 76 plus the name bytes, rounded up to 8.
 */
u32 refs_wusn_rec_len(u16 name_units)
{
	return (REFS_WUSN_HDR + 2u * name_units + 7u) & ~7u;
}

/**
 * refs_wusn_rec_encode() - one USN_RECORD_V3 (F-USN-003)
 * @ent: the entry fields
 * @usn: the record's USN
 * @reason: its reason set
 * @out: the buffer
 * @size: its size
 *
 * Return: the record length, -EINVAL for a name over 255 units, -ENOSPC when @size
 * is too small.
 */
int refs_wusn_rec_encode(const struct refs_wusn_ent *ent, u64 usn, u32 reason,
			 u8 *out, u32 size)
{
	u32 len;

	if (ent->name_units > REFS_WUSN_NAME_MAX)
		return -EINVAL;
	len = refs_wusn_rec_len(ent->name_units);
	if (len > size)
		return -ENOSPC;
	memset(out, 0, len);
	refs_put_le32(out + 0x00, len);
	refs_put_le16(out + 0x04, 3);			/* major */
	refs_put_le16(out + 0x06, 0);			/* minor */
	refs_put_le64(out + 0x08, ent->file[0]);
	refs_put_le64(out + 0x10, ent->file[1]);
	refs_put_le64(out + 0x18, ent->parent[0]);
	refs_put_le64(out + 0x20, ent->parent[1]);
	refs_put_le64(out + 0x28, usn);
	refs_put_le64(out + 0x30, ent->time);
	refs_put_le32(out + 0x38, reason);
	/* +0x3C source info 0, +0x40 security ID 0 (F-WR-032, F-WR-060) */
	refs_put_le32(out + 0x44, ent->attributes);
	refs_put_le16(out + 0x48, (u16)(2 * ent->name_units));
	refs_put_le16(out + 0x4A, REFS_WUSN_HDR);
	memcpy(out + REFS_WUSN_HDR, ent->name, 2u * ent->name_units);
	return (int)len;
}

/**
 * refs_wusn_first_usn() - First USN after a wrap (F-WR-047 (2), F-USN-005)
 * @next: Next USN
 * @max_size: the journal's maximum size
 *
 * Return: @next minus @max_size, rounded up to 4 KiB (0 below it).
 */
u64 refs_wusn_first_usn(u64 next, u64 max_size)
{
	return next > max_size ? page_up(next - max_size) : 0;
}

/**
 * refs_wusn_offset() - where a USN lies in the stream (F-USN-004/005)
 * @j: the journal (W and E)
 * @usn: the USN
 *
 * Return: its stream offset.
 */
u64 refs_wusn_offset(const struct refs_wusn *j, u64 usn)
{
	if (!j->w)
		return usn;
	if (usn < j->w)
		return j->e - j->w + usn;
	return usn - j->w;
}

/**
 * refs_wusn_place() - the USN and stream offset of the next record
 * @j: the journal
 * @len: the record length (at most 4 KiB)
 * @usn: its USN
 * @off: its stream offset
 * @wrapped: set when this record wrapped to offset 0
 *
 * A record that would cross a 4 KiB page starts at the next page; one
 * that does not fit before the stream end wraps to offset 0 with USN W +
 * E, which becomes the new W (FR-005, FR-006; F-WR-060 part 3, F-WR-047
 * (2)). Advances Next USN.
 *
 * Return: 0, -EINVAL for a bad length or state.
 */
int refs_wusn_place(struct refs_wusn *j, u32 len, u64 *usn, u64 *off,
		    bool *wrapped)
{
	u64 o = refs_wusn_offset(j, j->next);

	*wrapped = false;
	if (!len || len > REFS_WUSN_PAGE || o > j->size)
		return -EINVAL;
	/*
	 * a 3.1/3.2 journal that would wrap: its stream after a wrap is not
	 * stated (F-WR-132 W-13 covers the written front only); nothing moves
	 */
	if (j->unw && o + len + (o % REFS_WUSN_PAGE + len > REFS_WUSN_PAGE ?
				 REFS_WUSN_PAGE - o % REFS_WUSN_PAGE : 0) >
		      j->size)
		return -EOPNOTSUPP;
	if (o % REFS_WUSN_PAGE + len > REFS_WUSN_PAGE) {
		j->next += REFS_WUSN_PAGE - o % REFS_WUSN_PAGE;
		o = refs_wusn_offset(j, j->next);
	}
	if (o + len > j->size) {
		/* o == size here: the stream ends on a page boundary */
		j->w += j->size;
		j->e = j->size;
		j->next = j->w;
		o = 0;
		*wrapped = true;
	}
	*usn = j->next;
	*off = o;
	j->next += len;
	return 0;
}

/**
 * refs_wusn_init() - the journal state at mount (FR-001, FR-002)
 * @j: the journal
 * @vkey: version key (refs_wver_key())
 * @journal_id: the journal ID (F-USN-001)
 * @max_size: the maximum size (0xF0, F-USN-002)
 * @size: the stream length
 * @payload: First, Next, W, E of the newest checkpoint (F-USN-004/005)
 *
 * Return: 0, -EOPNOTSUPP for a journal 036 does not write (FR-002: a
 * grown journal, values that break F-USN-004/005).
 */
int refs_wusn_init(struct refs_wusn *j, u8 vkey, u64 journal_id,
		   u64 max_size, u64 size, const u64 payload[4])
{
	u64 first = payload[0], next = payload[1], w = payload[2];
	u64 e = payload[3];

	memset(j, 0, sizeof(*j));
	if (!refs_wver_rf_built(vkey) && !refs_wver_rf1x(vkey))
		return -EOPNOTSUPP;
	/* 1.x: no other maximum was seen (057 FR-046) */
	if (refs_wver_rf1x(vkey) && max_size != REFS_WUSN_MAX_V1X)
		return -EOPNOTSUPP;
	if (!size || size % REFS_WUSN_PAGE || size != max_size)
		return -EOPNOTSUPP;
	if (first > next || w % REFS_WUSN_PAGE || e % REFS_WUSN_PAGE ||
	    e > size || !w != !e)
		return -EOPNOTSUPP;
	/* before a wrap First is 0 (F-USN-004); after one Next is past W */
	if (!w && (first || next > size))
		return -EOPNOTSUPP;
	if (w && (next < w || next - w > size || e != size))
		return -EOPNOTSUPP;
	/*
	 * the valid records fit the stream: First is at most one stream
	 * below Next (F-WR-047 (2)), and the part below W fits before E
	 * (F-USN-005)
	 */
	if (next - first > size || (w && first < w && w - first > e))
		return -EOPNOTSUPP;
	j->vkey = vkey;
	j->journal_id = journal_id;
	j->max_size = max_size;
	j->size = size;
	j->first = first;
	j->next = next;
	j->w = w;
	j->e = e;
	memcpy(j->disk, payload, sizeof(j->disk));
	return 0;
}

static void queue_free(struct refs_wusn *j)
{
	struct refs_wusn_q *q, *n;

	for (q = j->head; q; q = n) {
		n = q->next;
		refs_free(q);
	}
	j->head = NULL;
	j->tail = NULL;
	j->queued = 0;
	j->queued_bytes = 0;
}

/**
 * refs_wusn_release() - forget the queued records and their USNs (abort of
 *	the transaction, unmount)
 * @j: the journal, NULL when off
 */
void refs_wusn_release(struct refs_wusn *j)
{
	if (!j)
		return;
	queue_free(j);
	j->first = j->disk[0];
	j->next = j->disk[1];
	j->w = j->disk[2];
	j->e = j->disk[3];
}

/**
 * refs_wusn_mark() - remember the state before an operation's hooks
 * @j: the journal, NULL when off
 * @m: gets the state
 */
void refs_wusn_mark(const struct refs_wusn *j, struct refs_wusn_mark *m)
{
	if (!j)
		return;
	m->st[0] = j->first;
	m->st[1] = j->next;
	m->st[2] = j->w;
	m->st[3] = j->e;
	m->tail = j->tail;
	m->queued = j->queued;
	m->queued_bytes = j->queued_bytes;
	m->last_usn = j->last_usn;
}

/**
 * refs_wusn_rollback() - drop the records queued since @m (the operation
 *	failed before changing the volume)
 * @j: the journal, NULL when off
 * @m: the state of refs_wusn_mark()
 */
void refs_wusn_rollback(struct refs_wusn *j, const struct refs_wusn_mark *m)
{
	struct refs_wusn_q *q, *n;

	if (!j)
		return;
	q = m->tail ? m->tail->next : j->head;
	for (; q; q = n) {
		n = q->next;
		refs_free(q);
	}
	if (m->tail)
		m->tail->next = NULL;
	else
		j->head = NULL;
	j->tail = m->tail;
	j->queued = m->queued;
	j->queued_bytes = m->queued_bytes;
	j->last_usn = m->last_usn;
	j->first = m->st[0];
	j->next = m->st[1];
	j->w = m->st[2];
	j->e = m->st[3];
}

/**
 * refs_wusn_payload() - First, Next, W, E for the clean-dismount
 *	checkpoint (FR-019; F-WR-047 (4)): the state of the last commit, so
 *	no Next USN beyond the records written (F-WR-049); zeros with the
 *	journal off (F-USN-004).
 * @j: the journal, NULL when off
 * @out: gets First, Next, W, E
 */
void refs_wusn_payload(const struct refs_wusn *j, u64 out[4])
{
	if (!j) {
		out[0] = 0;
		out[1] = 0;
		out[2] = 0;
		out[3] = 0;
		return;
	}
	memcpy(out, j->disk, sizeof(j->disk));
}

/**
 * refs_wusn_check() - may an operation with @reasons run? (FR-008a)
 * @j: the journal, NULL when off
 * @reasons: the reasons it would write
 *
 * Return: 0, or -EOPNOTSUPP with the journal on when a reason has no
 * value stated by F-USN-008.
 */
int refs_wusn_check(const struct refs_wusn *j, u32 reasons)
{
	if (!j)
		return 0;
	return reasons & ~REFS_USN_STATED ? -EOPNOTSUPP : 0;
}

/**
 * refs_wusn_queue() - queue one record with exactly @reason (the hooks'
 *	common step; also the replay of Windows' records in the tests); it
 *	gets its USN and place now (@j->last_usn), and reaches the stream at
 *	the next commit
 * @j: the journal
 * @ent: the entry fields (the name is copied)
 * @reason: the record's reason set
 *
 * Return: 0, -EINVAL for a name over 255 units, -ENOSPC when the queue is full,
 * -ENOMEM.
 */
int refs_wusn_queue(struct refs_wusn *j, const struct refs_wusn_ent *ent,
		    u32 reason)
{
	struct refs_wusn_q *q;
	bool wrapped;
	int ret;

	if (ent->name_units > REFS_WUSN_NAME_MAX)
		return -EINVAL;
	if (j->queued >= REFS_WUSN_QUEUE_MAX)
		return -ENOSPC;
#if defined(REFS_TEST_FAULT) && REFS_TEST_FAULT == 3
	if (reason == REFS_USN_RENAME_NEW)	/* spec 039 T012: a missing record */
		return 0;
#endif
	q = refs_zalloc(sizeof(*q));
	if (!q)
		return -ENOMEM;
	ret = refs_wusn_place(j, refs_wusn_rec_len(ent->name_units), &q->usn,
			      &q->off, &wrapped);
	if (ret) {
		refs_free(q);
		return ret;
	}
	/* after a wrap First follows Next (F-WR-047 (2)) */
	if (j->w && refs_wusn_first_usn(j->next, j->max_size) > j->first)
		j->first = refs_wusn_first_usn(j->next, j->max_size);
	j->last_usn = q->usn;
	q->ent = *ent;
	memcpy(q->name, ent->name, 2u * ent->name_units);
	q->ent.name = q->name;
	q->reason = reason;
	if (j->tail)
		j->tail->next = q;
	else
		j->head = q;
	j->tail = q;
	j->queued++;
	j->queued_bytes += refs_wusn_rec_len(ent->name_units);
	return 0;
}

/**
 * refs_wusn_note() - an operation adds @reason to a handle (FR-009 to
 *	FR-016)
 * @j: the journal, NULL when off
 * @h: the handle's context; NULL for a path operation (open, op, close)
 * @ent: the entry as of this record
 * @reason: the reason(s) the operation adds
 *
 * A new reason queues a record with every reason gathered so far; a
 * repeated one queues nothing (F-WR-060 part 2). A path operation queues
 * the reason and then the same with Close.
 *
 * Return: 0, -EOPNOTSUPP for a reason without a stated value, -ENOSPC
 * when the queue is full (commit first), -ENOMEM.
 */
int refs_wusn_note(struct refs_wusn *j, struct refs_wusn_hctx *h,
		   const struct refs_wusn_ent *ent, u32 reason)
{
	int ret;

	if (!j)
		return 0;
	ret = refs_wusn_check(j, reason);
	if (ret)
		return ret;
	if (reason & REFS_USN_CLOSE)
		return -EINVAL;
	if (!h) {
		ret = refs_wusn_queue(j, ent, reason);
		return ret ? ret : refs_wusn_queue(j, ent, reason | REFS_USN_CLOSE);
	}
	if ((h->reasons & reason) == reason)
		return 0;
	ret = refs_wusn_queue(j, ent, h->reasons | reason);
	if (!ret)
		h->reasons |= reason;
	return ret;
}

/**
 * refs_wusn_close_handle() - the handle's last record: its reasons plus
 *	Close (F-WR-032); nothing for a handle without reasons
 * @j: the journal, NULL when off
 * @h: the handle's context; its reasons are cleared
 * @ent: the entry as of the close
 *
 * Return: 0 or the errors of refs_wusn_queue().
 */
int refs_wusn_close_handle(struct refs_wusn *j, struct refs_wusn_hctx *h,
			   const struct refs_wusn_ent *ent)
{
	u32 r = h->reasons;
	int ret;

	if (!j || !r)
		return 0;
	ret = refs_wusn_queue(j, ent, r | REFS_USN_CLOSE);
	if (!ret)
		h->reasons = 0;
	return ret;
}

/**
 * refs_wusn_rename() - a rename or move (FR-012): for a rename over an
 *	entry first the target's "File delete | Close" (F-WR-124, F-USN-008
 *	as corrected by Q-106 (1): in one folder and across folders), then
 *	"Rename: old name" with the old name and parent, "Rename: new name"
 *	and with Close with the new name and parent (F-WR-032, F-WR-060)
 * @j: the journal, NULL when off
 * @old: the entry under its old name and parent
 * @new: the entry under its new name and parent
 * @target: the entry replaced, or NULL
 *
 * Return: 0 or the errors of refs_wusn_queue().
 */
int refs_wusn_rename(struct refs_wusn *j, const struct refs_wusn_ent *old,
		     const struct refs_wusn_ent *new,
		     const struct refs_wusn_ent *target)
{
	int ret;

	if (!j)
		return 0;
	ret = target ? refs_wusn_queue(j, target,
				       REFS_USN_FILE_DELETE | REFS_USN_CLOSE) : 0;
	if (!ret)
		ret = refs_wusn_queue(j, old, REFS_USN_RENAME_OLD);
	if (!ret)
		ret = refs_wusn_queue(j, new, REFS_USN_RENAME_NEW);
	if (!ret)
		ret = refs_wusn_queue(j, new, REFS_USN_RENAME_NEW | REFS_USN_CLOSE);
	return ret;
}

/**
 * refs_wusn_link() - a new hard link: one "Hard link change | Close" with
 *	the new name and its directory as parent (F-USN-008; 3.7 and 3.14,
 *	F-WR-055)
 * @j: the journal, NULL when off
 * @ent: the entry under the new name
 *
 * Return: 0, -EOPNOTSUPP on 3.4 (no hard links), the errors of
 * refs_wusn_queue().
 */
int refs_wusn_link(struct refs_wusn *j, const struct refs_wusn_ent *ent)
{
	if (!j)
		return 0;
	if (refs_wver_rf34(j->vkey))
		return -EOPNOTSUPP;
	return refs_wusn_queue(j, ent, REFS_USN_HARD_LINK | REFS_USN_CLOSE);
}

/**
 * refs_wusn_unlink() - the records of a name removal (FR-013, FR-014)
 * @j: the journal, NULL when off
 * @kind: which removal
 * @removed: the entry under the removed name
 * @remaining: 3.7 REFS_WUSN_UL_ONE_OF and REFS_WUSN_UL_HOLD_CLOSE: the
 *	entry under the first remaining name of the record's 0x39 rows
 *	(F-USN-010); else unused
 *
 * Per version (F-WR-032, F-USN-008, F-USN-009):
 *  - last name of a 0x30 record: "File delete | Close";
 *  - last name of a 0x40 record (a moved file, or a linked file cut to
 *    one name; nothing on disk tells them apart): "File delete | Close"
 *    on 3.7 and 3.14 (F-USN-008 Q-111 (2));
 *  - one of several names: 3.7 "Hard link change" (removed name), then
 *    "Hard link change | Close" (remaining name); 3.14 one "Hard link
 *    change | Close" (removed name);
 *  - delete of a file another handle keeps open (F-USN-009): on 3.14 at
 *    the delete "Hard link change | Close" with the name and parent, at
 *    the last close "File delete | Close" with no name, an all-zero parent
 *    reference and the file's attributes at that time; on 3.4 and 3.7
 *    (the name stays until the last close) nothing at the delete and one
 *    "File delete | Close" with the name and parent at the last close;
 *  - 3.7, names of a file that go while it is open (F-USN-010): the first
 *    of an open period "Hard link change" (removed name); the last close
 *    "Hard link change | Close" (first remaining name) or, when its last
 *    name goes there after another one, "File delete | Hard link change |
 *    Close" with that name;
 *  - one name of several replaced by a rename or move over it (F-WR-124):
 *    one "Hard link change | Close" with that name, 3.7 and 3.14 alike.
 *
 * Return: 0, -EINVAL for a kind the version does not have, the errors of
 * refs_wusn_queue().
 */
int refs_wusn_unlink(struct refs_wusn *j, enum refs_wusn_unlink kind,
		     const struct refs_wusn_ent *removed,
		     const struct refs_wusn_ent *remaining)
{
	const u32 del = REFS_USN_FILE_DELETE | REFS_USN_CLOSE;
	const u32 hl = REFS_USN_HARD_LINK | REFS_USN_CLOSE;
	int ret;

	if (!j)
		return 0;
	switch (kind) {
	case REFS_WUSN_UL_LAST:
		return refs_wusn_queue(j, removed, del);
	case REFS_WUSN_UL_LAST_LINKED:
		if (refs_wver_rf34(j->vkey))
			return -EINVAL;	/* no 0x40 file rows on 3.4 */
		return refs_wusn_queue(j, removed, del);
	case REFS_WUSN_UL_ONE_OF:
		if (refs_wver_rf34(j->vkey))
			return -EINVAL;	/* no hard links on 3.4 */
		if (j->vkey == 14)
			return refs_wusn_queue(j, removed, hl);
		if (!remaining)
			return -EINVAL;
		ret = refs_wusn_queue(j, removed, REFS_USN_HARD_LINK);
		return ret ? ret : refs_wusn_queue(j, remaining, hl);
	case REFS_WUSN_UL_OPEN_HIDE:
		/* 3.4 and 3.7 keep the name until the last close: no record */
		if (j->vkey != 14)
			return 0;
		return refs_wusn_queue(j, removed, hl);
	case REFS_WUSN_UL_OPEN: {
		struct refs_wusn_ent e = *removed;

		/* 3.4, 3.7: as a plain delete, at the last close (F-USN-009) */
		if (j->vkey != 14)
			return refs_wusn_queue(j, removed, del);
		/* 3.14: no name, no parent, the attributes at that time */
		e.parent[0] = 0;
		e.parent[1] = 0;
		e.name_units = 0;
		return refs_wusn_queue(j, &e, del);
	}
	case REFS_WUSN_UL_HOLD_GO:
		if (j->vkey != 7)
			return -EINVAL;
		return refs_wusn_queue(j, removed, REFS_USN_HARD_LINK);
	case REFS_WUSN_UL_HOLD_CLOSE:
		if (j->vkey != 7 || !remaining)
			return -EINVAL;
		return refs_wusn_queue(j, remaining, hl);
	case REFS_WUSN_UL_OPEN_GONE:
		if (j->vkey != 7)
			return -EINVAL;
		return refs_wusn_queue(j, removed, del | REFS_USN_HARD_LINK);
	case REFS_WUSN_UL_REPLACED:
		/* no record without Close, also on 3.7 (F-WR-124) */
		if (refs_wver_rf34(j->vkey))
			return -EINVAL;	/* no hard links on 3.4 */
		return refs_wusn_queue(j, removed, hl);
	}
	return -EINVAL;
}

/**
 * refs_wusn_commit() - write the queued records (FR-005 to FR-008, FR-018)
 * @j: the journal, NULL when off
 * @s: the stream page I/O and, if set, the standard information patch
 *
 * Each record is encoded at the place it got when queued; a fresh page
 * starts zeroed, the page that holds the last commit's Next USN keeps the
 * records below it and is zeroed after it (F-USN-003). The dirty pages
 * are written in place. On an error nothing of the journal state changes
 * and the queue is kept; the caller aborts and calls refs_wusn_release().
 *
 * Return: 0 or a negative errno of the sink.
 */
int refs_wusn_commit(struct refs_wusn *j, const struct refs_wusn_sink *s)
{
	struct refs_wusn d = { .w = j ? j->disk[2] : 0,
			       .e = j ? j->disk[3] : 0 };
	u64 pg_off = U64_MAX, off;
	struct refs_wusn_q *q;
	bool dirty = false;
	u8 *pg;
	int ret = 0;

	if (!j || !j->head)
		return 0;
	pg = refs_zalloc(REFS_WUSN_PAGE);
	if (!pg)
		return -ENOMEM;
	off = refs_wusn_offset(&d, j->disk[1]);
	if (off % REFS_WUSN_PAGE && off < j->size) {
		/*
		 * The page of the last Next USN: keep the records below it,
		 * zero the rest (F-USN-003), also when the next record skips it
		 */
		pg_off = off - off % REFS_WUSN_PAGE;
		ret = s->read_page(s->ctx, pg_off, pg);
		if (ret)
			goto out;
		memset(pg + off % REFS_WUSN_PAGE, 0,
		       REFS_WUSN_PAGE - off % REFS_WUSN_PAGE);
		dirty = true;
	}
	for (q = j->head; q; q = q->next) {
		u64 page = q->off - q->off % REFS_WUSN_PAGE;

		if (page != pg_off) {
			if (dirty) {
				ret = s->write_page(s->ctx, pg_off, pg);
				if (ret)
					break;
			}
			if (q->off % REFS_WUSN_PAGE) {
				ret = -EINVAL;	/* only a fresh page here */
				break;
			}
			memset(pg, 0, REFS_WUSN_PAGE);
			pg_off = page;
		}
		ret = refs_wusn_rec_encode(&q->ent, q->usn, q->reason,
					   pg + q->off % REFS_WUSN_PAGE,
					   REFS_WUSN_PAGE - q->off % REFS_WUSN_PAGE);
		if (ret < 0)
			break;
		ret = 0;
		dirty = true;
		if (s->patch_si) {
			ret = s->patch_si(s->ctx, q->ent.file, q->usn,
					  j->journal_id);
			if (ret == -ENOENT)
				ret = 0;	/* the operation deleted it */
			if (ret)
				break;
		}
	}
	if (!ret && dirty)
		ret = s->write_page(s->ctx, pg_off, pg);
out:
	refs_free(pg);
	if (ret)
		return ret;
	j->disk[0] = j->first;
	j->disk[1] = j->next;
	j->disk[2] = j->w;
	j->disk[3] = j->e;
	queue_free(j);
	return 0;
}

/**
 * refs_wusn_want_commit() - should 037/038 commit now? (T017)
 * @j: the journal, NULL when off
 *
 * A bound of ours (constitution III): the queued records reach a quarter
 * of the journal's maximum size (later records of one queue would
 * otherwise overwrite earlier ones before they reach the disk) or half of
 * REFS_WUSN_QUEUE_MAX (the hard bound, where hooks fail with -ENOSPC).
 *
 * Return: true when a commit is due.
 */
bool refs_wusn_want_commit(const struct refs_wusn *j)
{
	if (!j)
		return false;
	return j->queued_bytes >= j->max_size / 4 ||
	       j->queued >= REFS_WUSN_QUEUE_MAX / 2;
}

/**
 * refs_wusn_written_need() - the written clusters a 3.1/3.2 journal needs
 * @j: the journal, NULL when off
 *
 * After each commit Windows' written part is exactly the clusters up to
 * Next USN rounded up to a cluster, from VCN 0 (F-WR-132 W-13).
 *
 * Return: that number, 0 without an unwritten journal.
 */
u64 refs_wusn_written_need(const struct refs_wusn *j)
{
	if (!j || !j->unw || !j->cluster_size)
		return 0;
	return j->next / j->cluster_size + !!(j->next % j->cluster_size);
}

/**
 * refs_wusn_split31() - turn the front of a 3.1/3.2 journal stream into
 *	written clusters (F-WR-132 W-13)
 * @m: the stream's extent map: written runs from VCN 0, then one
 *	unwritten (0x40) run, all one contiguous range of virtual LCNs
 * @need: the written clusters wanted from VCN 0
 *
 * The written row keeps the LCN of the front it takes, the unwritten row
 * moves up by the same number of clusters; the written runs become one
 * (the simplest form Windows itself produces). On an error @m is
 * unchanged.
 *
 * Return: 0; -EOPNOTSUPP for a map of another form (more than one
 * unwritten run, a gap in the LCNs, a written run after the unwritten
 * one) or @need beyond the stream or below its written part; -ENOMEM.
 */
int refs_wusn_split31(struct refs_wext_map *m, u64 need)
{
	struct refs_wext run = { 0 };
	u64 at = 0, written = 0;
	u32 i, unw = 0;

	if (!m || !m->n)
		return -EOPNOTSUPP;
	for (i = 0; i < m->n; i++) {
		const struct refs_wext *e = &m->r[i];

		if (e->vcn != at || e->dig ||
		    e->vlcn != m->r[0].vlcn + at)
			return -EOPNOTSUPP;
		if (e->flags == REFS_WEXT_WRITTEN && !unw)
			written += e->n;
		else if (e->flags == REFS_WEXT_UNWRITTEN)
			unw++;
		else
			return -EOPNOTSUPP;
		at += e->n;
	}
	if (unw > 1 || need < written || need > at)
		return -EOPNOTSUPP;
	/* nothing to convert, the written part one run already */
	if (need == written && (!written || m->r[0].n == written))
		return 0;
	run.vcn = 0;
	run.vlcn = m->r[0].vlcn;
	run.n = (u32)need;
	run.flags = REFS_WEXT_WRITTEN;
	if (run.n != need)
		return -EOPNOTSUPP;
	return refs_wext_replace(m, 0, need, &run, 1, NULL, NULL);
}

/* Where the journal is (F-USN-001) and its information attribute */
#define WUSN_DIR		0x520
#define WUSN_ATTR_INFO		0xF0
#define WUSN_INFO_LEN		44
/* The stream's extent rows: written (F-WR-047 (1)) */
#define WUSN_ROW_WRITTEN	0x50

struct wusn_info {
	bool simple;
	bool found;
	bool bad;
	u64 max_size;
	u64 journal_id;
};

/*
 * The 0xF0 row (F-USN-002, corrected by Q-103 part 8 (2)): one part
 * (prefix u32 0x2C, the value length, then u32 0, F-REC-028) whose key is
 * on 3.4 `F0 00 00 00 00 00` and on 3.7/3.14 the compact composite key
 * `01 00 00 80 F0 00 00 00` (F-REC-029 to F-REC-032). The 44-byte value:
 * u32 0, u32 0x20 (payload length; refs.sys accepts only 32), u32 0x0C
 * (payload offset), then four u64: the maximum size, 0, the journal ID
 * (+0x1C), 0.
 */
static const u8 wusn_key_simple[] = { 0xF0, 0, 0, 0, 0, 0 };
static const u8 wusn_key_compact[] = { 0x01, 0, 0, 0x80, 0xF0, 0, 0, 0 };

/**
 * refs_wusn_info_row() - is this row of the "Change Journal" record its
 *	0xF0 row, and is it one 036 writes with? (F-USN-002)
 * @key: the row's key
 * @klen: its length
 * @val: the row's value
 * @vlen: its length
 * @simple: the record uses the 3.4 key form (F-REC-028)
 * @max_size: gets the maximum size
 * @journal_id: gets the journal ID
 *
 * Return: 1 for a 0xF0 row of the stated form, 0 for another row,
 * -EOPNOTSUPP for a 0xF0 row of another form.
 */
int refs_wusn_info_row(const u8 *key, u32 klen, const u8 *val, u32 vlen,
		       bool simple, u64 *max_size, u64 *journal_id)
{
	const u8 *k = simple ? wusn_key_simple : wusn_key_compact;
	u32 n = simple ? sizeof(wusn_key_simple) : sizeof(wusn_key_compact);

	if (klen != 8 + n || memcmp(key + 8, k, n))
		return 0;
	if (refs_le32(key) != WUSN_INFO_LEN || refs_le32(key + 4) ||
	    vlen != WUSN_INFO_LEN || refs_le32(val) ||
	    refs_le32(val + 4) != 0x20 || refs_le32(val + 8) != 0x0C ||
	    refs_le64(val + 0x14) || refs_le64(val + 0x24))
		return -EOPNOTSUPP;
	*max_size = refs_le64(val + 0x0C);
	*journal_id = refs_le64(val + 0x1C);
	return 1;
}

static int info_row(void *ctx, const struct refs_row *row)
{
	struct wusn_info *in = ctx;
	u64 max = 0, jid = 0;
	int ret = refs_wusn_info_row(row->key, row->key_len, row->val,
				     row->val_len, in->simple, &max, &jid);

	if (!ret)
		return 0;
	if (ret < 0 || in->found) {
		in->bad = true;
		return 0;
	}
	in->found = true;
	in->max_size = max;
	in->journal_id = jid;
	return 0;
}

struct wusn_rows {
	bool old;		/* 3.1/3.2: written front, unwritten rest */
	bool bad;
	bool split;		/* the unwritten rest is more than one run */
	u32 unw_rows;
	u64 clusters;
	u64 written;
	u64 vlcn0;
	u64 vnext;
};

/*
 * 3.4 and later: written rows only (F-WR-047 (1)). 3.1/3.2: written rows
 * from VCN 0, then the unwritten rest (F-WR-132 W-13), all of it one
 * contiguous range of virtual LCNs: the form Windows makes on a fresh
 * volume, which one written row from VCN 0 plus the unwritten rest keeps
 */
static int rows_fn(void *ctx, u32 layer, u64 vcn, u32 count, u64 vlcn,
		   u16 flags)
{
	struct wusn_rows *r = ctx;

	if (layer || vcn != r->clusters || !count)
		r->bad = true;
	if (!r->old && flags != WUSN_ROW_WRITTEN)
		r->bad = true;
	if (r->old) {
		if (!r->clusters)
			r->vlcn0 = vlcn;
		else if (vlcn != r->vnext)
			r->split = true;
		r->vnext = vlcn + count;
		if (flags == WUSN_ROW_WRITTEN && !r->unw_rows)
			r->written += count;
		else if (flags == REFS_WEXT_UNWRITTEN)
			r->unw_rows++;
		else
			r->bad = true;
	}
	r->clusters += count;
	return 0;
}

/*
 * The whole stream of @si bytes on 1.x: plain data in whole clusters, sizes
 * and valid data length its maximum from the start (F-V1X-054 (a))
 */
static int rows_v1x(struct refs_stream *s, const struct refs_stream_info *si,
		    u32 cs, struct wusn_rows *r)
{
	struct refs_extent x;
	u64 off;
	int ret;

	if (si->resident || si->sparse || si->checksummed ||
	    si->vdl != si->size || si->alloc_size != si->size)
		r->bad = true;
	for (off = 0; !r->bad && off < si->size; off += x.len) {
		ret = refs_stream_extent(s, off, &x);
		if (ret)
			return ret;
		if (!x.mapped || x.csum || !x.len || x.len % cs || x.phys % cs)
			r->bad = true;
	}
	r->clusters = off / cs;
	return 0;
}

static int wusn_open(struct refs_ns *ns, bool recreated,
		     struct refs_wusn **out);

/**
 * refs_wusn_open() - the change journal of a volume opened for writing
 *	(FR-001, FR-002)
 * @ns: the namespace of the mounted volume
 * @out: gets the journal, or NULL when the volume has none (journal off)
 *
 * The journal is on while object 0x520 holds the "Change Journal" row
 * (F-USN-001, F-WR-047 (4)); its 0xF0 value gives the maximum size and
 * the journal ID (F-USN-002; the file's times may be older, F-USN-001
 * corrected); the stream must be exactly that long and
 * made of written extent rows only (F-WR-047 (1)), and the newest
 * checkpoint must carry the payload (a clean volume, F-CKPT-048).
 *
 * Return: 0; -EOPNOTSUPP for a journal 036 does not write; -ENOMEM; the
 * reader's errors.
 */
int refs_wusn_open(struct refs_ns *ns, struct refs_wusn **out)
{
	return wusn_open(ns, false, out);
}

/**
 * refs_wusn_open_recreated() - the change journal after a log replay that
 *	recreated it (spec 041 FR-040, F-WR-047 (3))
 * @ns: the namespace of the mounted volume
 * @out: gets the journal, or NULL when the volume has none
 *
 * As refs_wusn_open(), for a volume whose newest checkpoint is a replay's
 * and carries no payload: the journal is the recreated one, with First and
 * Next USN 0 and no valid record, under the new ID of its 0xF0 value.
 *
 * Return: as refs_wusn_open().
 */
int refs_wusn_open_recreated(struct refs_ns *ns, struct refs_wusn **out)
{
	return wusn_open(ns, true, out);
}

static int wusn_open(struct refs_ns *ns, bool recreated,
		     struct refs_wusn **out)
{
	static const u64 empty[4];
	static const char cj[] = "Change Journal";
	u8 uname[2 * (sizeof(cj) - 1)], *nb;
	struct wusn_info in = { 0 };
	struct wusn_rows rows = { 0 };
	struct refs_stream_info si;
	struct refs_stream *s = NULL;
	struct refs_volume *vol = ns->vol;
	struct refs_recval rv;
	struct refs_entry e;
	struct refs_wusn *j;
	u64 jid;
	u32 i, cs;
	int ret;

	*out = NULL;
	for (i = 0; i < sizeof(cj) - 1; i++) {
		uname[2 * i] = (u8)cj[i];
		uname[2 * i + 1] = 0;
	}
	nb = refs_zalloc(2 * REFS_NS_NAME_MAX);
	if (!nb)
		return -ENOMEM;
	ret = refs_ns_lookup(ns, WUSN_DIR, uname, sizeof(cj) - 1, &e, nb);
	if (ret == -ENOENT) {
		ret = 0;		/* journal off */
		goto out;
	}
	if (ret)
		goto out;
	if (e.is_dir) {
		ret = -EOPNOTSUPP;
		goto out;
	}
	ret = refs_ns_record(ns, &e, &rv);
	if (ret)
		goto out;
	{
		struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
				       .emb = rv.val, .emb_len = rv.len,
				       .table_id = rv.holder };

		in.simple = refs_attr_simple_keys(rv.rec.schema);
		ret = refs_tree_iter(&t, info_row, &in, NULL);
	}
	refs_recval_free(&rv);
	if (!ret && (!in.found || in.bad))
		ret = -EOPNOTSUPP;
	/*
	 * the journal ID is the 0xF0 value's (F-USN-002); the file's times
	 * equal it only when the journal was made with its file, a new
	 * journal on an existing file leaves them older (F-USN-001
	 * corrected, F-WR-125 Q-110 (2))
	 */
	jid = in.journal_id;
	if (!ret)
		ret = refs_stream_open(ns, &e, REFS_S_JOURNAL, NULL, 0, &s);
	if (ret)
		goto out;
	refs_stream_stat(s, &si);
	rows.old = refs_wver_rf31(refs_wver_key(&vol->vbr));
	cs = vol->vbr.cluster_size;
	ret = refs_wver_rf1x(refs_wver_key(&vol->vbr)) ?
	      rows_v1x(s, &si, cs, &rows) :
	      refs_stream_extents(s, rows_fn, &rows);
	/* 3.1/3.2: the file's size stays 0 (F-WR-132 W-13) */
	if (!ret && rows.old && !si.size)
		si.size = rows.clusters * cs;
	if (!ret && (rows.bad || si.resident || rows.clusters * cs != si.size ||
		     (!vol->ck.have_usn && !recreated)))
		ret = -EOPNOTSUPP;
	if (!ret && rows.old && (rows.split || rows.unw_rows > 1)) {
		refs_log_ratelimited(REFS_LOG_WARN, "refs: write refused: %s",
				     "a 3.1/3.2 change journal whose unwritten part is more than one run (W-13: only the one-run form is stated)");
		ret = -EOPNOTSUPP;
	}
	if (ret)
		goto out;
	j = refs_zalloc(sizeof(*j));
	if (!j) {
		ret = -ENOMEM;
		goto out;
	}
	ret = refs_wusn_init(j, refs_wver_key(&vol->vbr), jid, in.max_size,
			     si.size, recreated ? empty : vol->ck.usn);
	if (!ret && rows.old) {
		j->unw = true;
		j->vlcn0 = rows.vlcn0;
		j->clusters = rows.clusters;
		j->written = rows.written;
		j->cluster_size = cs;
		/*
		 * Windows' written part is exactly the clusters up to Next
		 * USN (F-WR-132 W-13); the recreated journal has none
		 */
		if (j->w || rows.written != refs_wusn_written_need(j))
			ret = -EOPNOTSUPP;
	}
	if (ret)
		refs_free(j);
	else
		*out = j;
out:
	refs_stream_close(s);
	refs_free(nb);
	return ret;
}

/**
 * refs_wusn_close() - forget the journal of refs_wusn_open() (unmount)
 * @j: the journal, NULL when off
 */
void refs_wusn_close(struct refs_wusn *j)
{
	if (!j)
		return;
	queue_free(j);
	refs_free(j);
}

/*
 * The stream sink of a mounted volume: pages of the journal stream read
 * from and written to its clusters in place (F-WR-047 (1): the stream is
 * written extents, the writer never allocates). The device is read
 * directly, so a page written earlier in the same commit is seen when a
 * 64 KiB cluster gets a second page.
 */
static int io_place(struct refs_wusn_io *io, u64 off, u64 *coff, u64 *lcn)
{
	u32 cs = io->v->cluster_size;
	bool mapped, csum;
	u64 len;
	int ret;

	*coff = off - off % cs;
	/*
	 * 3.1/3.2: the stream is one contiguous range of virtual LCNs, its
	 * front written and the rest unwritten until this commit converts it
	 * (F-WR-132 W-13); the file's size stays 0, so the reader does not
	 * map it
	 */
	if (io->j && io->j->unw) {
		if (*coff / cs >= io->j->clusters)
			return -EOPNOTSUPP;
		return refs_vlcn_to_lcn(io->cmap, io->j->vlcn0 + *coff / cs,
					lcn);
	}
	/* 1.x counts in blocks; whole clusters: rows_v1x() */
	if (refs_wver_rf1x(refs_wver_key(io->v))) {
		struct refs_extent x;

		ret = refs_stream_extent(io->s, *coff, &x);
		if (ret)
			return ret;
		if (!x.mapped || x.csum || x.phys % cs || x.len < cs)
			return -EOPNOTSUPP;
		*lcn = x.phys / cs;
		return 0;
	}
	ret = refs_stream_map_lcn(io->s, *coff, &len, &mapped, lcn, &csum);
	if (ret)
		return ret;
	/* plain clusters only; a checksummed journal stream is not stated */
	if (!mapped || csum || *lcn == U64_MAX || len < cs)
		return -EOPNOTSUPP;
	return 0;
}

static int io_read(void *ctx, u64 off, u8 *page)
{
	struct refs_wusn_io *io = ctx;
	u64 coff, lcn;
	int ret = io_place(io, off, &coff, &lcn);

	if (ret)
		return ret;
	return refs_dev_read(io->dev, lcn * io->v->cluster_size + off - coff,
			     page, REFS_WUSN_PAGE);
}

static int io_write(void *ctx, u64 off, const u8 *page)
{
	struct refs_wusn_io *io = ctx;
	u32 cs = io->v->cluster_size;
	u64 coff, lcn;
	int ret = io_place(io, off, &coff, &lcn);

	if (ret)
		return ret;
	if (cs == REFS_WUSN_PAGE)
		return refs_dev_write_clusters(io->dev, io->v, lcn, page, 1);
	/*
	 * the cluster this commit wrote last is in @buf; a 3.1/3.2 cluster
	 * this commit turns from unwritten to written starts as zeros (the
	 * bytes after Next USN are zero, F-WR-132 W-13)
	 */
	if (io->buf_cl != coff / cs) {
		if (io->j && io->j->unw && coff / cs >= io->j->written)
			memset(io->buf, 0, cs);
		else
			ret = refs_dev_read(io->dev, lcn * cs, io->buf, cs);
		if (ret)
			return ret;
		io->buf_cl = coff / cs;
	}
	memcpy(io->buf + (off - coff), page, REFS_WUSN_PAGE);
	return refs_dev_write_clusters(io->dev, io->v, lcn, io->buf, 1);
}

/**
 * refs_wusn_io_open() - the stream sink for refs_wusn_commit() (FR-007)
 * @ns: the namespace of the mounted volume
 * @dev: the writable device
 * @io: gets the journal stream and a cluster buffer
 * @sink: gets the page I/O (no +0x40 patch: the operations set it)
 *
 * Return: 0, -ENOENT without a journal, -ENOMEM, the reader's errors.
 */
int refs_wusn_io_open(struct refs_ns *ns, struct refs_dev *dev,
		      struct refs_wusn_io *io, struct refs_wusn_sink *sink)
{
	static const char cj[] = "Change Journal";
	u8 uname[2 * (sizeof(cj) - 1)], *nb;
	struct refs_entry e;
	u32 i;
	int ret;

	memset(io, 0, sizeof(*io));
	io->dev = dev;
	io->v = &ns->vol->vbr;
	io->cmap = &ns->vol->cmap;
	io->buf_cl = U64_MAX;
	for (i = 0; i < sizeof(cj) - 1; i++) {
		uname[2 * i] = (u8)cj[i];
		uname[2 * i + 1] = 0;
	}
	nb = refs_zalloc(2 * REFS_NS_NAME_MAX);
	io->buf = refs_zalloc(io->v->cluster_size);
	ret = nb && io->buf ? 0 : -ENOMEM;
	if (!ret)
		ret = refs_ns_lookup(ns, WUSN_DIR, uname, sizeof(cj) - 1, &e, nb);
	if (!ret)
		ret = refs_stream_open(ns, &e, REFS_S_JOURNAL, NULL, 0, &io->s);
	refs_free(nb);
	if (ret) {
		refs_wusn_io_close(io);
		return ret;
	}
	sink->ctx = io;
	sink->read_page = io_read;
	sink->write_page = io_write;
	sink->patch_si = NULL;
	return 0;
}

/**
 * refs_wusn_io_close() - release the sink of refs_wusn_io_open()
 * @io: the sink's state
 */
void refs_wusn_io_close(struct refs_wusn_io *io)
{
	refs_stream_close(io->s);
	refs_free(io->buf);
	io->s = NULL;
	io->buf = NULL;
}
