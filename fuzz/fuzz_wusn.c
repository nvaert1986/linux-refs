// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_wusn.c - libFuzzer harness for the change journal writer (spec 036
 * T019) against a model: the input drives the hooks (handle and path
 * reasons, renames, links, unlinks), marks and rollbacks, aborts and
 * commits (some with a failing page write) on a small journal stream in
 * memory that wraps often, starting empty or from a payload of the input
 * (what refs_wusn_init() accepts, the reader must accept); other inputs
 * go to the 0xF0 row check (refs_wusn_info_row()). The model is
 * the list of every record that reached the stream; after each commit
 * the reader's own walk of the
 * stream (refs_usn_segments(), refs_usn_iter() with the writer's payload)
 * must give exactly the model's records from First USN on, byte for byte.
 * A failed commit must leave the journal state as it was; the session
 * ends there (the stream pages written before the error are not undone:
 * the caller fails the mount). Errors only.
 */
#include <stdlib.h>
#include <string.h>

#include "refs_le.h"
#include "refs_usn.h"
#include "refs_user.h"
#include "refs_wusn.h"

#define PAGE		4096u
#define REC_MAX		(REFS_WUSN_HDR + 2 * REFS_WUSN_NAME_MAX + 8)
#define MODEL_MAX	20480u
#define STEPS_MAX	4096u

struct mrec {
	u64 usn;
	u32 len;
	u8 b[REC_MAX];
};

static struct mrec model[MODEL_MAX];
static u32 nmodel;
static u8 *stream;
static u64 ssize;
static int fail_at;	/* the page write that fails, -1: none */
static u64 known_from;	/* the stream below this USN is not the model's */

static int s_read(void *ctx, u64 off, u8 *page)
{
	if (off % PAGE || off + PAGE > ssize)
		__builtin_trap();
	memcpy(page, stream + off, PAGE);
	return 0;
}

static int s_write(void *ctx, u64 off, const u8 *page)
{
	if (off % PAGE || off + PAGE > ssize)
		__builtin_trap();
	if (fail_at == 0)
		return -EIO;
	if (fail_at > 0)
		fail_at--;
	memcpy(stream + off, page, PAGE);
	return 0;
}

static const u32 reasons[] = {
	REFS_USN_DATA_OVERWRITE, REFS_USN_DATA_EXTEND, REFS_USN_DATA_TRUNC,
	REFS_USN_NAMED_DATA_OVERWRITE, REFS_USN_NAMED_DATA_EXTEND,
	REFS_USN_NAMED_DATA_TRUNC, REFS_USN_FILE_CREATE, REFS_USN_SECURITY,
	REFS_USN_BASIC_INFO, REFS_USN_STREAM_CHANGE, REFS_USN_REPARSE,
	REFS_USN_INTEGRITY,
	0x8,	/* not stated: refused */
};

struct walk {
	u32 at;		/* the next model record expected */
	bool bad;
};

static int each(void *ctx, const struct refs_usn_rec *r)
{
	struct walk *w = ctx;
	const struct mrec *m;

	if (w->at >= nmodel) {
		w->bad = true;
		return 1;
	}
	m = &model[w->at++];
	if (r->usn != m->usn || r->len != m->len ||
	    memcmp((const u8 *)r->name - REFS_WUSN_HDR, m->b, m->len))
		w->bad = true;
	return 0;
}

/* the reader's walk with the writer's payload equals the model */
static void check(const struct refs_wusn *j)
{
	struct refs_usn_seg seg[2];
	struct walk w = { 0 };
	u64 p[4], next;
	u32 nseg, i;

	refs_wusn_payload(j, p);
	if (p[1] != j->next || p[0] > p[1])
		__builtin_trap();
	if (refs_usn_segments(p, ssize, seg, &nseg))
		__builtin_trap();
	/* records of a payload from the input are not in the stream */
	if (p[0] < known_from)
		return;
	/* the model from First USN on */
	while (w.at < nmodel && model[w.at].usn < p[0])
		w.at++;
	for (i = 0; i < nseg; i++) {
		int ret = refs_usn_iter(stream + seg[i].off,
					seg[i].stop - seg[i].off,
					seg[i].off + seg[i].delta,
					seg[i].stop + seg[i].delta, each, &w,
					&next);

		if (ret < 0)
			__builtin_trap();
	}
	if (w.bad || w.at != nmodel)
		__builtin_trap();
	/* records below First are gone for good: out of the model */
	for (i = 0; i < nmodel && model[i].usn < p[0]; i++)
		;
	memmove(model, model + i, sizeof(model[0]) * (nmodel - i));
	nmodel -= i;
}

/* the queued records: places, then copies into the model */
static void take(const struct refs_wusn *j)
{
	const struct refs_wusn_q *q;
	u64 prev = 0;
	bool first = true;

	for (q = j->head; q; q = q->next) {
		u32 len = refs_wusn_rec_len(q->ent.name_units);
		struct mrec *m;

		/* (an earlier record of the queue may lie before a later wrap) */
		if ((!first && q->usn <= prev) ||
		    q->off % PAGE + len > PAGE || q->off + len > ssize)
			__builtin_trap();
		first = false;
		prev = q->usn;
		if (nmodel == MODEL_MAX)
			__builtin_trap();
		m = &model[nmodel++];
		m->usn = q->usn;
		m->len = len;
		if (refs_wusn_rec_encode(&q->ent, q->usn, q->reason, m->b,
					 sizeof(m->b)) != (int)len)
			__builtin_trap();
	}
}

/* Entry point required by libFuzzer (name and signature are fixed). */
int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	static const u8 minors[] = { 4, 7, 14 };
	struct refs_wusn_sink sink = { NULL, s_read, s_write, NULL };
	struct refs_wusn_hctx h[2] = { { 0 }, { 0 } };
	struct refs_wusn_mark mk;
	struct refs_wusn j;
	u64 zero[4] = { 0 };
	u8 name[2 * REFS_WUSN_NAME_MAX];
	bool marked = false;
	u32 steps = 0, i;

	if (size < 2)
		return 0;
	refs_user_set_log_quiet(true);
	if ((data[0] & 0xC0) == 0x40) {
		/* the 0xF0 row of the journal file (F-USN-002) */
		u32 klen = data[1] % 24;
		u64 max = 0, jid = 0;
		u8 *k, *v;
		int ret;

		if (size < 2 + klen)
			return 0;
		k = malloc(klen + 1);	/* exact sizes: ASan sees overreads */
		v = malloc(size - 2 - klen + 1);
		if (k && v) {
			memcpy(k, data + 2, klen);
			memcpy(v, data + 2 + klen, size - 2 - klen);
			ret = refs_wusn_info_row(k, klen, v, size - 2 - klen,
						 data[0] & 1, &max, &jid);
			if (ret == 1 && (size - 2 - klen != 44 ||
					 max != refs_le64(v + 0x0C)))
				__builtin_trap();
		}
		free(k);
		free(v);
		return 0;
	}
	/* 4 to 19 pages: wraps come quickly */
	ssize = (u64)(4 + data[1] % 16) * PAGE;
	stream = calloc(1, ssize);
	if (!stream)
		return 0;
	nmodel = 0;
	known_from = 0;
	for (i = 0; i < sizeof(name); i++)
		name[i] = (u8)(0x41 + i % 26);
	if (data[0] & 0x80 && size >= 34) {
		/* a payload as a mount finds it (FR-002 refusals, wraps) */
		u64 pl[4];

		for (i = 0; i < 4; i++)
			pl[i] = refs_le64(data + 2 + 8 * i) % (4 * ssize);
		if (data[0] & 0x40)
			for (i = 0; i < 4; i++)
				pl[i] &= ~(u64)(PAGE - 1);
		if (refs_wusn_init(&j, minors[data[0] % 3], 1, ssize, ssize,
				   pl)) {
			free(stream);
			return 0;
		}
		/* what init accepted, the reader accepts too */
		known_from = pl[1];
		check(&j);
		data += 32;
		size -= 32;
	} else if (refs_wusn_init(&j, minors[data[0] % 3],
				  0x01DC000000000001ull, ssize, ssize, zero)) {
		__builtin_trap();
	}
	data += 2;
	size -= 2;
	for (; size >= 4 && steps < STEPS_MAX; data += 4, size -= 4, steps++) {
		u8 op = data[0], a = data[1], b = data[2], c = data[3];
		struct refs_wusn_ent e = {
			.file = { a % 8, 0x600 }, .parent = { 0, 0x600 },
			.time = 0x01DC000000000000ull + steps,
			.attributes = 0x20, .name = name, .name_units = c,
		};
		struct refs_wusn_ent e2 = e;
		u32 r = reasons[b % ARRAY_SIZE(reasons)];
		u64 st[4];
		int ret = 0;

		e2.name_units = (u16)(b % 64);
		e2.parent[1] = 0x700 + (a & 3);
		switch (op % 8) {
		case 0:
			ret = refs_wusn_note(&j, &h[a & 1], &e, r);
			break;
		case 1:
			ret = refs_wusn_close_handle(&j, &h[a & 1], &e);
			break;
		case 2:
			ret = refs_wusn_note(&j, NULL, &e, r);
			break;
		case 3:
			refs_wusn_mark(&j, &mk);
			marked = true;
			break;
		case 4:
			if (marked)
				refs_wusn_rollback(&j, &mk);
			marked = false;
			break;
		case 5:
			marked = false;
			fail_at = c & 1 ? (int)(b % 4) : -1;
			memcpy(st, j.disk, sizeof(st));
			take(&j);
			ret = refs_wusn_commit(&j, &sink);
			if (ret) {
				/* only a failing write; nothing changed */
				if (!(c & 1) || memcmp(st, j.disk, sizeof(st)))
					__builtin_trap();
				refs_wusn_release(&j);
				if (j.next != st[1] || j.queued)
					__builtin_trap();
				/*
				 * the pages written before the error may hold
				 * newer records over live ones: the caller fails
				 * the mount (030 poison path), so the session
				 * ends here
				 */
				free(stream);
				return 0;
			}
			check(&j);
			break;
		case 6:
			switch (b % 6) {
			case 0:
				ret = refs_wusn_rename(&j, &e, &e2,
						       c & 1 ? &e : NULL);
				break;
			case 1:
				ret = refs_wusn_link(&j, &e2);
				break;
			default:
				/* every kind, F-USN-010's included */
				ret = refs_wusn_unlink(&j, (enum refs_wusn_unlink)
						       ((b % 6 - 2) * 2 +
							(c & 1)),
						       &e, &e2);
				break;
			}
			break;
		case 7:
			marked = false;
			refs_wusn_release(&j);
			if (j.next != j.disk[1] || j.queued)
				__builtin_trap();
			break;
		}
		/* errors leave the queue bounded and consistent */
		if (ret && ret != -EOPNOTSUPP && ret != -EINVAL &&
		    ret != -ENOSPC && ret != -ENOMEM)
			__builtin_trap();
		if (j.queued > REFS_WUSN_QUEUE_MAX)
			__builtin_trap();
	}
	/* the end: everything queued goes to the stream */
	take(&j);
	fail_at = -1;
	if (refs_wusn_commit(&j, &sink))
		__builtin_trap();
	check(&j);
	free(stream);
	return 0;
}
