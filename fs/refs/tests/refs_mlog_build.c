// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mlog_build.c - test-only builder of redo log entries (spec 041
 * T015). Every value is invented; the layouts are F-LOG-003 (entry
 * header), F-LOG-004 (record header, batches, records), F-LOG-005 (path
 * elements on 8-byte boundaries) and F-LOG-008 (the block checksum).
 */
#include "../refs_le.h"
#include "../refs_format.h"
#include "refs_mlog_build.h"

#define RMB_REC_FIXED	REFS_MLOG_REC_FIXED

static u32 up8(u32 n)
{
	return (n + 7) & ~7U;
}

/**
 * rmb_record() - one redo record
 * @out: where it goes
 * @room: bytes there
 * @r: its content
 *
 * The fixed part (0x38 bytes), the path table and the value table of
 * (offset, length) pairs, then each element (holder, schema, 0, key) and
 * each value, every one on an 8-byte boundary; the length a multiple of 8.
 *
 * Return: the record's length, or -E2BIG.
 */
int rmb_record(u8 *out, u32 room, const struct rmb_rec *r)
{
	u32 len = RMB_REC_FIXED + 8 * r->npath + 8 * r->nval, i, at;

	for (i = 0; i < r->npath; i++)
		len += up8(12 + r->path[i].klen);
	for (i = 0; i < r->nval; i++)
		len += up8(r->val[i].len);
	if (len > room)
		return -E2BIG;
	memset(out, 0, len);
	refs_put_le32(out + 0x00, len);
	refs_put_le32(out + 0x04, r->op);
	refs_put_le32(out + 0x08, r->npath);
	refs_put_le32(out + 0x0C, RMB_REC_FIXED);
	refs_put_le32(out + 0x10, r->nval);
	refs_put_le32(out + 0x14, RMB_REC_FIXED + 8 * r->npath);
	refs_put_le64(out + 0x18, r->clock);
	refs_put_le64(out + 0x20, r->aclock);
	refs_put_le32(out + 0x2C, r->flags);
	at = RMB_REC_FIXED + 8 * r->npath + 8 * r->nval;
	for (i = 0; i < r->npath; i++) {
		const struct rmb_elt *e = &r->path[i];

		refs_put_le32(out + RMB_REC_FIXED + 8 * i, at);
		refs_put_le32(out + RMB_REC_FIXED + 8 * i + 4, 12 + e->klen);
		refs_put_le32(out + at, e->holder);
		refs_put_le32(out + at + 4, e->schema);
		if (e->klen)
			memcpy(out + at + 12, e->key, e->klen);
		at += up8(12 + e->klen);
	}
	for (i = 0; i < r->nval; i++) {
		u32 t = RMB_REC_FIXED + 8 * r->npath + 8 * i;

		refs_put_le32(out + t, at);
		refs_put_le32(out + t + 4, r->val[i].len);
		if (r->val[i].len)
			memcpy(out + at, r->val[i].p, r->val[i].len);
		at += up8(r->val[i].len);
	}
	return len;
}

/**
 * rmb_batch() - one redo batch: u32 length of its records, u32 offset of
 *	the first (8), the records
 * @out: where it goes
 * @room: bytes there
 * @recs: the records
 * @n: their number
 *
 * Return: the batch's length with its header, or -E2BIG.
 */
int rmb_batch(u8 *out, u32 room, const struct rmb_rec *recs, u32 n)
{
	u32 at = 8, i;
	int len;

	if (room < 8)
		return -E2BIG;
	for (i = 0; i < n; i++) {
		len = rmb_record(out + at, room - at, &recs[i]);
		if (len < 0)
			return len;
		at += len;
	}
	refs_put_le32(out, at - 8);
	refs_put_le32(out + 4, 8);
	return at;
}

/**
 * rmb_entry() - one 4 KiB data entry (F-LOG-003, F-LOG-004, F-LOG-008)
 * @blk: 4096 bytes
 * @l: the log's values
 * @lsn: the entry's LSN
 * @prev: the previous entry's LSN
 * @payload: its batches
 * @plen: their length
 *
 * Return: 0 or -E2BIG.
 */
int rmb_entry(u8 *blk, const struct rmb_log *l, u64 lsn, u64 prev,
	      const u8 *payload, u32 plen)
{
	u32 room = REFS_MLOG_BLOCK - REFS_MLOG_HDR_LEN - l->poff;

	if (plen > room)
		return -E2BIG;
	memset(blk, 0, REFS_MLOG_BLOCK);
	memcpy(blk, "MLog", 4);
	refs_put_le32(blk + 0x04, l->volsig);
	refs_put_le32(blk + 0x08, 1);
	refs_put_le32(blk + 0x0C, REFS_MLOG_BLOCK);
	memcpy(blk + 0x10, l->guid, 16);
	refs_put_le32(blk + 0x20, l->generation);
	refs_put_le64(blk + 0x28, lsn);
	refs_put_le64(blk + 0x30, prev);
	refs_put_le32(blk + 0x38, 1);
	refs_put_le32(blk + 0x3C, 1);
	refs_put_le32(blk + 0x54, REFS_MLOG_HDR_LEN);
	refs_put_le64(blk + 0x78, lsn);
	refs_put_le64(blk + 0x78 + 0x18, prev);
	refs_put_le32(blk + 0x78 + 0x20, room);
	refs_put_le32(blk + 0x78 + 0x28, l->poff);
	refs_put_le32(blk + 0x78 + 0x2C, 0xF88);
	refs_put_le32(blk + 0x78 + 0x30, REFS_MLOG_TYPE_REDO);
	refs_put_le32(blk + 0x78 + 0x34, l->form);
	if (plen)
		memcpy(blk + 0x78 + l->poff, payload, plen);
	refs_put_le64(blk + 0x80, refs_mlog_csum(blk, REFS_MLOG_BLOCK));
	return 0;
}

/**
 * rmb_log_from() - the entry values of an opened log
 * @l: filled
 * @log: from refs_mlog_open()
 */
void rmb_log_from(struct rmb_log *l, const struct refs_mlog *log)
{
	memcpy(l->guid, log->guid, 16);
	l->volsig = log->volsig;
	l->generation = log->generation;
	l->poff = log->poff;
	l->form = log->form;
}

/**
 * rmb_obj_key() - the 16-byte object-table key of an object (F-OBJ-002)
 * @key: 16 bytes
 * @id: the object ID
 */
void rmb_obj_key(u8 *key, u64 id)
{
	memset(key, 0, REFS_OBJ_KEY_LEN);
	refs_put_le64(key + REFS_OBJ_KEY_ID_OFF, id);
}
