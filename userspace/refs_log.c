// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_log.c - the redo log (MLog) as a timeline (release 1.5 F3, spec
 * 026). Userspace only.
 *
 * The log's place comes from the Logfile Information Table (system object
 * 0x09, its copy 0x0A; F-LOG-001). The log is a ring of 4 KiB blocks
 * (F-LOG-002); every entry starts with an 0x78-byte header that holds its
 * LSN and the previous entry's (F-LOG-003), then a record header and redo
 * batches of records (F-LOG-004) that name the table they change by a
 * path (F-LOG-005) and an operation (F-LOG-006). The replay window is the
 * chain of entries after the newest checkpoint's log position (F-LOG-007).
 * Every entry is checked before it is used; the chain stops at the first
 * entry that is not the next one. Nothing is applied to the trees.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "refs_btree.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_log.h"
#include "refs_mlog.h"
#include "refs_obj.h"
#include "refs_util.h"

#define LOG_BLOCK		4096
#define LOG_HDR_LEN		0x78	/* F-LOG-003 */
#define LOG_VOLSIG		0x04	/* F-LOG-003: the volume signature */
#define LOG_MAX_BLOCKS		16	/* blocks per entry we accept */
#define LOG_OBJ_INFO		0x09	/* F-LOG-001, copy 0x0A */

/*
 * The control area: where the control block record's payload starts
 * (F-WR-036: block +0xB0 on 3.4 and 3.7, +0xB8 on 3.14), and its fields.
 * The record header gives the payload offset at +0x28 (F-LOG-004: 0x38
 * or 0x40, a reader takes it from the field); a Windows 11 upgrade to
 * 3.14 keeps the 0x38 form (F-WR-125)
 */
#define CTL_AREA_V34		0xB0
#define CTL_AREA_V314		0xB8
#define CTL_REC_POFF		(LOG_HDR_LEN + 0x28)
#define CTL_COUNTER		0x00	/* one higher in the newer copy (H) */
#define CTL_LSN			0x18
#define CTL_GUID		0x28
#define CTL_GEN			0x38	/* F-LOG-009: the generation */
/* The entry header's generation and the record header's form (F-LOG-004) */
#define ENT_GEN			0x20
#define ENT_REC_POFF		(LOG_HDR_LEN + 0x28)
#define ENT_REC_FORM		(LOG_HDR_LEN + 0x34)

static const char *const op_names[] = {
	[0x00] = "open table", [0x01] = "insert row", [0x02] = "delete row",
	[0x03] = "update row", [0x04] = "set root payload",
	[0x05] = "reparent (rename/move)", [0x06] = "allocate range",
	[0x07] = "free range", [0x08] = "set range state",
	[0x09] = "set range state", [0x0A] = "duplicate extents",
	[0x0B] = "modify stream extent", [0x0C] = "strip checksums",
	[0x0D] = "set integrity information", [0x0E] = "set parent ID",
	[0x0F] = "delete table", [0x10] = "set object record payload",
	[0x11] = "add schema", [0x12] = "select table", [0x13] = "add container",
	[0x14] = "move container", [0x15] = "select table",
	[0x16] = "select table", [0x18] = "container compaction",
	[0x19] = "delete compression unit offsets",
	[0x1A] = "insert system row", [0x1B] = "ghost extents",
	[0x1C] = "compaction unreserve",
	[0x1D] = "set and unlink parent object ID",
	[0x1E] = "prepare table-set merge", [0x1F] = "update stream summary",
	[0x20] = "update stream user payload",
	[0x21] = "persist fast-path run insertion",
	[0x22] = "table-set operation", [0x23] = "table-set operation",
	[0x24] = "table-set operation", [0x25] = "table-set operation",
	[0x26] = "table-set operation",
	[0x27] = "set default compression parameters",
	[0x28] = "break weak references", [0x29] = "duplicate cluster",
	[0x2A] = "change range encrypted state",
	[0x2B] = "table-set operation",
};

/**
 * refs_log_op_name() - a name for an operation code (F-LOG-006)
 * @op: the code
 *
 * Return: the name, or "unknown" for codes the facts do not name.
 */
const char *refs_log_op_name(u32 op)
{
	if (op < ARRAY_SIZE(op_names) && op_names[op])
		return op_names[op];
	return "unknown";
}

struct find_ctx {
	struct refs_log_info *li;
	bool found;
};

static int info_row(void *ctx, const struct refs_row *row)
{
	struct find_ctx *fc = ctx;

	if (row->key_len != 4 || refs_le32(row->key) != 1 ||
	    row->val_len < 0x30)
		return 0;
	fc->li->start = refs_le64(row->val);
	fc->li->end = refs_le64(row->val + 0x08);
	fc->li->clusters = refs_le64(row->val + 0x10);
	fc->li->control[0] = refs_le64(row->val + 0x18);
	fc->li->control[1] = refs_le64(row->val + 0x20);
	fc->found = true;
	return REFS_ITER_STOP;
}

/*
 * The control area of the newer control block (F-WR-036): its LSNs and the
 * log's GUID. Entries with another GUID are not part of the log (stale
 * entries of an older log, F-WR-036), so the GUID is taken from here and
 * not from the first entry read. Without a readable area the old way
 * stays (the first valid entry's GUID).
 */
static void read_control(struct refs_volume *vol, struct refs_log_info *li)
{
	u32 cs = vol->vbr.cluster_size;
	u32 dflt = vol->vbr.minor >= 14 ? CTL_AREA_V314 : CTL_AREA_V34;
	u32 best = 0, area, poff, at[2] = {};
	u8 *buf;
	int i, pick = -1;
	static const u8 zero[16];

	if (cs < CTL_AREA_V314 + CTL_GUID + 16)
		return;
	buf = malloc(2 * (size_t)cs);
	if (!buf)
		return;
	for (i = 0; i < 2; i++) {
		u8 *b = buf + i * cs;
		u32 n;

		if (li->control[i] >= vol->vbr.clusters ||
		    refs_read_cluster(vol->dev, &vol->vbr, li->control[i], b))
			continue;
		poff = refs_le32(b + CTL_REC_POFF);
		area = poff == 0x38 || poff == 0x40 ? LOG_HDR_LEN + poff : dflt;
		if (!memcmp(b + area + CTL_GUID, zero, 16))
			continue;
		at[i] = area;
		n = refs_le32(b + area + CTL_COUNTER);
		if (pick < 0 || n > best) {
			pick = i;
			best = n;
		}
	}
	if (pick >= 0) {
		const u8 *a = buf + pick * cs + at[pick];

		li->ctl_lsn[0] = refs_le64(a + CTL_LSN);
		li->ctl_lsn[1] = refs_le64(a + CTL_LSN + 8);
		memcpy(li->guid, a + CTL_GUID, 16);
		li->generation = refs_le32(a + CTL_GEN);
		li->have_guid = true;
		li->have_ctl = true;
	}
	free(buf);
}

/**
 * refs_log_find() - where the redo log is
 * @vol: the open volume (3.x)
 * @li: filled
 *
 * Return: 0, -EOPNOTSUPP on 1.x, -ENOENT when the table is not found, or
 * -REFS_EFSCORRUPTED when its values do not fit the volume.
 */
int refs_log_find(struct refs_volume *vol, struct refs_log_info *li)
{
	struct find_ctx fc = { .li = li };
	struct refs_object o;
	u64 id;
	int ret = -ENOENT;

	memset(li, 0, sizeof(*li));
	if (vol->vbr.v1x)
		return -EOPNOTSUPP;
	for (id = LOG_OBJ_INFO; id <= LOG_OBJ_INFO + 1 && !fc.found; id++) {
		struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
				       .table_id = id };

		if (refs_obj_lookup(vol, id, &o))
			continue;
		t.root = &o.root;
		ret = refs_tree_iter(&t, info_row, &fc, NULL);
	}
	if (!fc.found)
		return ret ? ret : -ENOENT;
	if (li->start >= li->end || li->end > vol->vbr.clusters ||
	    li->clusters != li->end - li->start)
		return -REFS_EFSCORRUPTED;
	li->blocks = li->clusters * vol->vbr.cluster_size / LOG_BLOCK;
	if (li->blocks < 2 || li->blocks > 0xFFFFFFFFULL)
		return -REFS_EFSCORRUPTED;
	li->ckpt_lsn = vol->ck.log_lsn;
	li->volsig = vol->sb.volsig;
	read_control(vol, li);
	return 0;
}

/*
 * The entry in block @blk: header checks of F-LOG-003; its LSN, previous
 * LSN and length in blocks. 0 or -EINVAL.
 */
static int read_entry(struct refs_volume *vol, struct refs_log_info *li,
		      u64 blk, u8 *buf, u64 *lsn, u64 *prev, u32 *nblk)
{
	u64 off = li->start * vol->vbr.cluster_size + blk * LOG_BLOCK;

	if (!blk || blk >= li->blocks ||
	    refs_dev_read(vol->dev, off, buf, LOG_BLOCK) ||
	    memcmp(buf, "MLog", 4) || refs_le32(buf + 0x0C) != LOG_BLOCK ||
	    refs_le32(buf + 0x54) != LOG_HDR_LEN)
		return -EINVAL;
	*nblk = refs_le32(buf + 0x38);
	if (!*nblk || *nblk > LOG_MAX_BLOCKS || blk + *nblk > li->blocks)
		return -EINVAL;
	if (li->have_guid && memcmp(buf + 0x10, li->guid, 16))
		return -EINVAL;
	*lsn = refs_le64(buf + 0x28);
	*prev = refs_le64(buf + 0x30);
	if ((u32)*lsn != blk)
		return -EINVAL;
	if (*nblk > 1 && refs_dev_read(vol->dev, off + LOG_BLOCK,
				       buf + LOG_BLOCK,
				       (size_t)(*nblk - 1) * LOG_BLOCK))
		return -EINVAL;
	if (!li->have_guid) {
		memcpy(li->guid, buf + 0x10, 16);
		li->have_guid = true;
	}
	return 0;
}

/*
 * An entry counted by its record header form (F-LOG-004: payload offset
 * 0x38 with form 0, 0x40 with form 1 or 3 when a MAC follows)
 */
static void note_form(struct refs_log_info *li, const u8 *buf)
{
	u32 poff, form;

	poff = refs_le32(buf + ENT_REC_POFF);
	form = refs_le32(buf + ENT_REC_FORM);
	if (poff == 0x38 && form == 0)
		li->gen_form[REFS_LOG_FORM_38]++;
	else if (poff == 0x40 && (form == 1 || form == 3))
		li->gen_form[REFS_LOG_FORM_40]++;
	else
		li->gen_form[REFS_LOG_FORM_OTHER]++;
}

/*
 * An entry listed by the walk: +0x04 counted once per entry (F-LOG-003);
 * one of the control area's generation counted by its form
 */
static void note_sig(struct refs_log_info *li, const u8 *buf)
{
	if (refs_le32(buf + LOG_VOLSIG) != li->volsig)
		li->sig_bad++;
	if (li->have_ctl && refs_le32(buf + ENT_GEN) == li->generation)
		note_form(li, buf);
}

struct rec_tramp {
	refs_log_fn fn;
	void *ctx;
	bool after;
};

static int rec_tramp(void *ctx, const struct refs_mlog_rec *m)
{
	struct rec_tramp *t = ctx;
	struct refs_log_rec rec = {
		.lsn = m->lsn, .after = t->after, .batch = m->batch,
		.index = m->index, .op = m->op, .flags = m->flags,
		.rec = m->rec, .len = m->len, .npath = m->npath,
		.nval = m->nval,
	};

	return t->fn(t->ctx, &rec);
}

/**
 * refs_log_entry_records() - the redo records of one entry (F-LOG-004),
 *	in order
 * @buf: the entry, @nblk 4 KiB blocks (its header checked by the caller)
 * @nblk: its length in blocks
 * @lsn: its LSN
 * @after: it is after the checkpoint's position
 * @fn: called per record
 * @ctx: passed to @fn
 *
 * The core's lenient iterator (refs_mlog_records()): a batch or record
 * that does not fit ends the entry's listing. Exported for the fuzz
 * harness.
 *
 * Return: 0 or @fn's error.
 */
int refs_log_entry_records(const u8 *buf, u32 nblk, u64 lsn, bool after,
			   refs_log_fn fn, void *ctx)
{
	struct rec_tramp t = { .fn = fn, .ctx = ctx, .after = after };

	if (!nblk || nblk > LOG_MAX_BLOCKS)
		return 0;
	return refs_mlog_records(buf, nblk * LOG_BLOCK, lsn, 0, 0, rec_tramp,
				 &t);
}

/**
 * refs_log_walk() - report the records of the replay window
 * @vol: the open volume
 * @li: from refs_log_find()
 * @before_too: first the entries the checkpoint already holds, as far
 *	back as the chain goes (oldest first, @after false)
 * @fn: called per record
 * @ctx: passed to @fn
 *
 * The window starts after the newest checkpoint's LSN and follows the
 * chain while each entry is the next one (its previous LSN is the last
 * one's; the ring wraps to block 1 with the wrap count raised).
 *
 * Return: 0, @fn's error, or -ENOMEM.
 */
int refs_log_walk(struct refs_volume *vol, struct refs_log_info *li,
		  bool before_too, refs_log_fn fn, void *ctx)
{
	u8 *buf = malloc(LOG_MAX_BLOCKS * LOG_BLOCK);
	u64 cur = li->ckpt_lsn, lsn, prev, wrap, nb, i, *back = NULL, *nbk;
	u32 nblk, nback = 0, cap = 0;
	int ret = 0;

	if (!buf)
		return -ENOMEM;
	if (before_too) {
		u64 e = cur;

		/*
		 * back along the previous-LSN chain, strictly decreasing; the
		 * list grows as the chain goes (a forged log size must not
		 * size it)
		 */
		while (nback < li->blocks &&
		       !read_entry(vol, li, (u32)e, buf, &lsn, &prev, &nblk) &&
		       lsn == e) {
			if (nback == cap) {
				cap = cap ? 2 * cap : 256;
				nbk = realloc(back, sizeof(*back) * cap);
				if (!nbk) {
					free(back);
					free(buf);
					return -ENOMEM;
				}
				back = nbk;
			}
			back[nback++] = e;
			if (!prev || prev >= e)
				break;
			e = prev;
		}
		while (nback && !ret) {
			e = back[--nback];
			if (!read_entry(vol, li, (u32)e, buf, &lsn, &prev, &nblk)) {
				note_sig(li, buf);
				ret = refs_log_entry_records(buf, nblk, lsn,
							     false, fn, ctx);
			}
		}
		free(back);
	}
	/* the entry at the checkpoint's LSN, if it is still there */
	if (read_entry(vol, li, (u32)cur, buf, &lsn, &prev, &nblk) ||
	    lsn != cur)
		nblk = 1;
	wrap = cur >> 32;
	nb = (u32)cur + nblk;
	for (i = 0; i < li->blocks && !ret; i++) {
		if (nb >= li->blocks) {
			nb = 1;
			wrap++;
		}
		if (read_entry(vol, li, nb, buf, &lsn, &prev, &nblk) ||
		    lsn != (wrap << 32 | nb) || prev != cur)
			break;
		note_sig(li, buf);
		ret = refs_log_entry_records(buf, nblk, lsn, true, fn, ctx);
		cur = lsn;
		nb += nblk;
	}
	free(buf);
	return ret;
}

/**
 * refs_log_gen_scan() - the record header forms of every entry of the
 *	current generation in the log area
 * @vol: the open volume
 * @li: from refs_log_find(), with the control area read (@li->have_ctl);
 *	@li->gen_form is set again from the scan
 *
 * Entries of a generation stay in the log area beside the chain from the
 * checkpoint (a clean volume's chain may hold none of them; F-LOG-004:
 * "a check of the form applies to the control blocks and the current
 * generation only"), so every 4 KiB block of the area is read: a redo
 * entry (F-LOG-003, F-LOG-004 type 2) with the log's GUID, the control
 * area's generation and a valid checksum (F-LOG-008) is counted by its
 * form. Reads the whole area: for the tools, not per commit.
 *
 * Return: 0, -EINVAL without a control area, -ENOMEM or a read error.
 */
int refs_log_gen_scan(struct refs_volume *vol, struct refs_log_info *li)
{
	const u64 chunk = 256;	/* blocks per read: 1 MiB */
	u64 base = li->start * vol->vbr.cluster_size, b, n, i;
	u8 *buf;
	int ret = 0;

	if (!li->have_ctl)
		return -EINVAL;
	buf = malloc(chunk * LOG_BLOCK);
	if (!buf)
		return -ENOMEM;
	memset(li->gen_form, 0, sizeof(li->gen_form));
	for (b = 0; b < li->blocks && !ret; b += n) {
		n = li->blocks - b < chunk ? li->blocks - b : chunk;
		ret = refs_dev_read(vol->dev, base + b * LOG_BLOCK, buf,
				    n * LOG_BLOCK);
		for (i = 0; i < n && !ret; i++) {
			const u8 *e = buf + i * LOG_BLOCK;

			if (memcmp(e, "MLog", 4) ||
			    refs_le32(e + 0x0C) != LOG_BLOCK ||
			    refs_le32(e + 0x54) != LOG_HDR_LEN ||
			    memcmp(e + 0x10, li->guid, 16) ||
			    refs_le32(e + ENT_GEN) != li->generation ||
			    refs_le32(e + LOG_HDR_LEN + 0x30) !=
			    REFS_MLOG_TYPE_REDO || !refs_mlog_csum_ok(e))
				continue;
			note_form(li, e);
		}
	}
	free(buf);
	return ret;
}

/**
 * refs_log_path() - one element of a record's table path (F-LOG-005)
 * @r: the record
 * @i: the element, below @r->npath
 * @holder: schema of the table holding the row
 * @schema: schema of the table the row is
 * @key: the row's key
 * @klen: its length
 *
 * Return: 0 or -EINVAL for an element outside the record.
 */
int refs_log_path(const struct refs_log_rec *r, u32 i, u32 *holder,
		  u32 *schema, const u8 **key, u32 *klen)
{
	struct refs_mlog_rec m = { .rec = r->rec, .len = r->len,
				   .npath = r->npath, .nval = r->nval };

	return refs_mlog_path(&m, i, holder, schema, key, klen);
}

/**
 * refs_log_value() - one value of a record
 * @r: the record
 * @i: the value, below @r->nval
 * @val: its bytes
 * @len: their number
 *
 * Return: 0 or -EINVAL for a value outside the record.
 */
int refs_log_value(const struct refs_log_rec *r, u32 i, const u8 **val,
		   u32 *len)
{
	struct refs_mlog_rec m = { .rec = r->rec, .len = r->len,
				   .npath = r->npath, .nval = r->nval };

	return refs_mlog_value(&m, i, val, len);
}
