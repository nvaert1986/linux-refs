// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mlog.c - the redo log (MLog) reader of the shared core (spec 041
 * part A). Moved here from the userspace F3 code (release 1.5, spec 026)
 * and made kernel-safe; the F3 listing in userspace/refs_log.c stays on top
 * of the record iterator here, with its own walk.
 *
 * The facts: placement F-LOG-001 and F-LOG-002 (V); entry header F-LOG-003
 * (V fields, D checks); record header, batches and records F-LOG-004 (V
 * layout); paths F-LOG-005 (V); the block checksum F-LOG-008 (V
 * algorithm); the control area F-LOG-009 (D fields and choice, V the log
 * range and the format values), F-WR-036 (V layout); the end of the window
 * F-LOG-010 (D) with a damaged entry F-LOG-018 (V) and a wrap F-LOG-017
 * (V); the discard position F-LOG-014 and F-WR-062 step 4 (V on three
 * traces). Every value read from the log is untrusted (constitution III):
 * bounds-checked before use, the walk bounded by the area's block count.
 */
#include "refs_btree.h"
#include "refs_format.h"
#include "refs_le.h"
#include "refs_mlog.h"
#include "refs_obj.h"
#include "refs_util.h"

/* Entry header (F-LOG-003) */
#define EH_VOLSIG	0x04
#define EH_ONE		0x08
#define EH_BLKSIZE	0x0C
#define EH_GUID		0x10
#define EH_GEN		0x20
#define EH_LSN		0x28
#define EH_PREV		0x30
#define EH_NBLK		0x38
#define EH_HBLK		0x3C
#define EH_HLEN		0x54
/* Record header at +0x78 (F-LOG-004) */
#define RH		REFS_MLOG_HDR_LEN
#define RH_LSN		0x00
#define RH_CSUM		0x08	/* block +0x80, F-LOG-008 */
#define RH_PLEN		0x20
#define RH_POFF		0x28
#define RH_TYPE		0x30
#define RH_FORM		0x34
#define RH_FORM_MAC	3
/* Control area (F-LOG-009, F-WR-036) */
#define CA_SEQ		0x00
#define CA_RANGE0	0x08
#define CA_RANGE1	0x10
#define CA_START	0x18
#define CA_END		0x20
#define CA_GUID		0x28
#define CA_GEN		0x38
#define CA_FLAGS	0x3C
#define CA_ONE		0x40
#define CA_W44		0x44
/* A redo record (F-LOG-004) */
#define RR_LEN		0x00
#define RR_OP		0x04
#define RR_NPATH	0x08
#define RR_PATH		0x0C
#define RR_NVAL		0x10
#define RR_VAL		0x14
#define RR_CLOCK	0x18
#define RR_ACLOCK	0x20
#define RR_FLAGS	0x2C
/* A path element: holder schema, table schema, reserved, key (F-LOG-005) */
#define PE_KEY		0x0C
/* The logfile row: key 1, six u64 (F-LOG-001) */
#define ROW_LEN		0x30

static const char *const rwhy_text[REFS_RWHY_COUNT] = {
	[REFS_RWHY_OK] = "no refusal",
	[REFS_RWHY_NOMEM] = "out of memory",
	[REFS_RWHY_IO] = "read error in the log",
	[REFS_RWHY_VERSION] =
		"not supported yet: log replay of this version or cluster size",
	[REFS_RWHY_UPGRADED] =
		"not supported yet: log replay of an upgraded volume (G-16)",
	[REFS_RWHY_LOG_ROW] = "the logfile row does not fit the volume",
	[REFS_RWHY_LOG_ROWS_DIFFER] =
		"the two logfile rows (objects 0x9 and 0xA) differ",
	[REFS_RWHY_CTL_NONE] = "no log control block validates",
	[REFS_RWHY_CTL_MAC] = "the log carries a MAC (control flag 0x20)",
	[REFS_RWHY_CTL_FIELD] = "a log control area field not seen in the lab",
	[REFS_RWHY_CTL_START] =
		"the log start lies above the checkpoint's log position",
	[REFS_RWHY_LOG_FORM] = "a log entry or record form not seen in the lab",
	[REFS_RWHY_MALFORMED] = "a malformed log batch or record",
	[REFS_RWHY_WRAP] = "the log's wrap count would overflow",
	[REFS_RWHY_WRAP_GAP] =
		"not supported yet: a replay window across a log wrap (G-12)",
	[REFS_RWHY_FLAGS] = "a log record flag not seen in the lab",
	[REFS_RWHY_NESTED] = "a transaction starts before the last one commits",
	[REFS_RWHY_OUTSIDE] = "a log record outside a transaction",
	[REFS_RWHY_NO_PATH] = "a transaction whose first record has no path",
	[REFS_RWHY_OBJ_100] = "a log record names object 0x100",
	[REFS_RWHY_OP_SELECT] = "an operation 0x12 record of a form not seen in the lab",
	[REFS_RWHY_OP_UNSEEN] = "an operation code never seen in the lab",
	[REFS_RWHY_OP_ERROR] = "an operation code Windows' replay rejects",
	[REFS_RWHY_OP_GAP] = "not supported yet: log replay needs a format fact",
	[REFS_RWHY_VALUES] = "a record value form the facts do not list",
	[REFS_RWHY_UNVERIFIED] =
		"log replay rules not verified yet; mount with unverified=replay (tools: --unverified replay) to use them",
	[REFS_RWHY_SIZE] =
		"log replay larger than this release replays in memory; mount the volume on Windows once",
	[REFS_RWHY_APPLY] = "a log record cannot be applied",
	[REFS_RWHY_TABLE] =
		"not supported yet: log replay into this kind of table",
	[REFS_RWHY_RECHECK] = "the replayed volume fails a reader check",
	[REFS_RWHY_JOURNAL] =
		"not supported yet: change journal after an unclean shutdown",
	[REFS_RWHY_WRITE] = "the log control blocks cannot be written",
	[REFS_RWHY_REMOUNT] = "log replay needs a fresh read-write mount",
	[REFS_RWHY_NOWRITER] = "log replay needs the writer (built without it)",
	[REFS_RWHY_FORM_GAP] =
		"not supported yet: log replay needs a format fact for this record form",
	[REFS_RWHY_ALLOC] =
		"not supported yet: a log replay allocator change the writer does not make",
	[REFS_RWHY_RC_PAGE] =
		"not supported yet: log replay of a block clone whose reference count page is outside table 0x20's range",
	[REFS_RWHY_UPG_FORM] =
		"not supported yet: log replay of an upgraded volume's older table form (G-16)",
	[REFS_RWHY_LOG_W11] =
		"not supported yet: a log in Windows 11's 0x38 form on 3.14 (Q-119)",
	[REFS_RWHY_CK_FORM] =
		"not supported yet: log replay of a 3.14 volume with these checkpoint flags",
	[REFS_RWHY_META_CONT0] =
		"3.1 to 3.3: the replay needs metadata pages outside the format-time container (Server 2016 fails there, RE 2026-12-16)",
};

/**
 * refs_rwhy_text() - the message of a refusal (FR-043)
 * @why: the reason
 *
 * Return: a constant text without the "log replay refused: " prefix.
 */
const char *refs_rwhy_text(enum refs_rwhy why)
{
	if ((unsigned int)why >= REFS_RWHY_COUNT || !rwhy_text[why])
		return "unknown reason";
	return rwhy_text[why];
}

static const char *const end_text[] = {
	[REFS_MLOG_END_HEADER] = "header",
	[REFS_MLOG_END_GUID] = "other log GUID",
	[REFS_MLOG_END_LSN] = "older entry",
	[REFS_MLOG_END_PREV] = "previous LSN",
	[REFS_MLOG_END_GEN] = "lower generation",
	[REFS_MLOG_END_CSUM] = "checksum",
	[REFS_MLOG_END_BOUND] = "whole area",
	[REFS_MLOG_END_READ] = "read error",
};

/**
 * refs_mlog_end_text() - a short name for why the window ended
 * @end: the reason
 *
 * Return: a constant text.
 */
const char *refs_mlog_end_text(enum refs_mlog_end end)
{
	if ((unsigned int)end >= ARRAY_SIZE(end_text))
		return "unknown";
	return end_text[end];
}

/**
 * refs_mlog_csum() - the checksum of a log entry (F-LOG-008)
 * @blk: the entry
 * @len: its length, a multiple of 4096
 *
 * For each 4 KiB chunk: start from the previous result rotated left by
 * one bit (0 for the first), XOR in every little-endian u64 of the chunk,
 * fold to 32 bits by XOR-ing the halves. The checksum field (+0x80, a u64)
 * is taken as zero whatever it holds.
 *
 * Return: the checksum.
 */
u32 refs_mlog_csum(const u8 *blk, size_t len)
{
	u64 acc = 0;
	size_t c, i;

	for (c = 0; c + REFS_MLOG_BLOCK <= len; c += REFS_MLOG_BLOCK) {
		acc = (acc << 1) | (acc >> 63);
		for (i = 0; i < REFS_MLOG_BLOCK; i += 8)
			if (c || i != RH + RH_CSUM)
				acc ^= refs_le64(blk + c + i);
		acc = (acc ^ (acc >> 32)) & 0xFFFFFFFFULL;
	}
	return (u32)acc;
}

/**
 * refs_mlog_csum_ok() - does a one-block entry carry its checksum
 * @blk: 4096 bytes
 *
 * Return: true when the stored u64 (upper half 0) equals the checksum.
 */
bool refs_mlog_csum_ok(const u8 *blk)
{
	return refs_le64(blk + RH + RH_CSUM) ==
	       refs_mlog_csum(blk, REFS_MLOG_BLOCK);
}

/**
 * refs_mlog_ctl_build() - one control block as 4 KiB (moved from mkfs.refs)
 * @minor: 4, 7 or 14: the control area is at +0xB0 on 3.4 and 3.7, +0xB8
 *	on 3.14 (F-WR-036)
 * @c: its content
 * @blk: receives 4096 bytes
 *
 * Entry header (F-LOG-003: +0x04 the volume signature, entry LSN and
 * previous LSN 0), record header (F-LOG-003, F-LOG-004: LSN 0, payload
 * length 0xE48, payload offset 0x38 or 0x40, type 1) and the control area
 * (F-LOG-009), checksum last (F-LOG-008).
 *
 * Return: 0, -EINVAL for an unknown version.
 */
int refs_mlog_ctl_build(u32 minor, const struct refs_mlog_ctl *c, u8 *blk)
{
	u32 area, poff;

	if (minor == 14)
		poff = REFS_MLOG_POFF_314;
	else if (minor == 4 || minor == 7)
		poff = REFS_MLOG_POFF_34;
	else
		return -EINVAL;
	area = RH + poff;
	memset(blk, 0, REFS_MLOG_BLOCK);
	memcpy(blk, "MLog", 4);
	refs_put_le32(blk + EH_VOLSIG, c->volsig);
	refs_put_le32(blk + EH_ONE, 1);
	refs_put_le32(blk + EH_BLKSIZE, REFS_MLOG_BLOCK);
	memcpy(blk + EH_GUID, c->guid, 16);
	refs_put_le32(blk + EH_GEN, c->generation);
	refs_put_le64(blk + EH_LSN, 0);
	refs_put_le64(blk + EH_PREV, 0);
	refs_put_le32(blk + EH_NBLK, 1);
	refs_put_le32(blk + EH_HBLK, 1);
	refs_put_le32(blk + EH_HLEN, REFS_MLOG_HDR_LEN);
	refs_put_le64(blk + RH + RH_LSN, 0);
	refs_put_le64(blk + RH + 0x18, 0);
	refs_put_le32(blk + RH + RH_PLEN, REFS_MLOG_CTL_PAYLOAD);
	refs_put_le32(blk + RH + RH_POFF, poff);
	refs_put_le32(blk + RH + RH_TYPE, REFS_MLOG_TYPE_CTL);
	/* +0x34, the header form: 1 (0x40 bytes) on 3.14, else 0 (F-LOG-004) */
	refs_put_le32(blk + RH + RH_FORM, minor == 14 ? 1 : 0);
	refs_put_le64(blk + area + CA_SEQ, c->seq);
	/* the log range in 4 KiB log blocks (F-LOG-009, F-WR-036) */
	refs_put_le64(blk + area + CA_RANGE0, c->log_start);
	refs_put_le64(blk + area + CA_RANGE1, c->log_end);
	refs_put_le64(blk + area + CA_START, c->lsn);
	refs_put_le64(blk + area + CA_END, c->lsn);
	memcpy(blk + area + CA_GUID, c->guid, 16);
	refs_put_le32(blk + area + CA_GEN, c->generation);
	refs_put_le32(blk + area + CA_FLAGS,
		      c->flags ? c->flags : REFS_MLOG_CF_CSUM);
	refs_put_le32(blk + area + CA_ONE, 1);
	refs_put_le32(blk + area + CA_W44, c->w44);
	refs_put_le64(blk + RH + RH_CSUM, refs_mlog_csum(blk, REFS_MLOG_BLOCK));
	return 0;
}

/**
 * refs_mlog_ctl_next() - the next control block write of a replay
 *	(F-WR-062 steps 2 and 5, F-LOG-009)
 * @log: the opened log; the new block is the kept block's content
 * @seq: the write sequence (+0x00)
 * @start: the log start (+0x18)
 * @end: the end LSN (+0x20)
 * @generation: the generation (+0x38 and the entry header's +0x20)
 * @w44: +0x44
 * @blk: receives 4096 bytes, checksum set (F-LOG-008)
 *
 * Every other field (GUID, the log range, the record header) is the kept
 * block's; flags 0x1 and +0x40 = 1 as Windows writes them (F-WR-062).
 *
 * Return: 0, -EINVAL without a kept block.
 */
int refs_mlog_ctl_next(const struct refs_mlog *log, u64 seq, u64 start,
		       u64 end, u32 generation, u32 w44, u8 *blk)
{
	u8 *area;

	if (!log->ctl || log->kept < 0)
		return -EINVAL;
	memcpy(blk, log->ctl + log->kept * REFS_MLOG_BLOCK, REFS_MLOG_BLOCK);
	area = blk + RH + log->poff;
	refs_put_le32(blk + EH_GEN, generation);
	refs_put_le64(area + CA_SEQ, seq);
	refs_put_le64(area + CA_START, start);
	refs_put_le64(area + CA_END, end);
	refs_put_le32(area + CA_GEN, generation);
	refs_put_le32(area + CA_FLAGS, REFS_MLOG_CF_CSUM);
	refs_put_le32(area + CA_ONE, 1);
	refs_put_le32(area + CA_W44, w44);
	refs_put_le64(blk + RH + RH_CSUM, refs_mlog_csum(blk, REFS_MLOG_BLOCK));
	return 0;
}

/**
 * refs_mlog_ctl_w44() - +0x44 of a control block as read (F-LOG-009)
 * @log: the opened log
 * @i: 0 or 1
 *
 * Return: the value, or the kept block's when block @i does not validate.
 */
u32 refs_mlog_ctl_w44(const struct refs_mlog *log, int i)
{
	const u8 *b;

	if (i < 0 || i > 1 || !log->ctl_ok[i])
		i = log->kept;
	if (i < 0 || !log->ctl)
		return 0;
	b = log->ctl + i * REFS_MLOG_BLOCK;
	return refs_le32(b + RH + refs_le32(b + RH + RH_POFF) + CA_W44);
}

struct row_ctx {
	u8 val[ROW_LEN];
	bool found;
};

static int row_cb(void *ctx, const struct refs_row *row)
{
	struct row_ctx *rc = ctx;

	if (row->key_len != 4 || refs_le32(row->key) != 1)
		return 0;
	if (row->val_len < ROW_LEN)
		return -REFS_EFSCORRUPTED;
	memcpy(rc->val, row->val, ROW_LEN);
	rc->found = true;
	return REFS_ITER_STOP;
}

static int read_row(struct refs_volume *vol, u64 id, struct row_ctx *rc)
{
	struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
			       .table_id = id };
	struct refs_object o;
	int ret;

	rc->found = false;
	ret = refs_obj_lookup(vol, id, &o);
	if (ret)
		return ret;
	t.root = &o.root;
	ret = refs_tree_iter(&t, row_cb, rc, NULL);
	if (ret < 0)
		return ret;
	return rc->found ? 0 : -ENOENT;
}

/**
 * refs_mlog_find() - where the log is (F-LOG-001, FR-008)
 * @vol: the open volume (3.x)
 * @start: first cluster of the log area
 * @end: cluster after it
 * @clusters: its size in clusters
 * @ctl: the clusters of the two control blocks
 *
 * The key-1 row of objects 0x09 and 0x0A must both be there and equal;
 * every value must lie inside the volume, the control blocks outside the
 * area, and the area hold between 2 and 2^32 - 1 log blocks.
 *
 * Return: 0, -EOPNOTSUPP on 1.x, -ENOENT, -EMLINK when the rows differ, or
 * -REFS_EFSCORRUPTED.
 */
int refs_mlog_find(struct refs_volume *vol, u64 *start, u64 *end,
		   u64 *clusters, u64 ctl[2])
{
	struct row_ctx *rc;
	u64 blocks;
	int ret, i;

	if (vol->vbr.v1x)
		return -EOPNOTSUPP;
	rc = refs_zalloc(2 * sizeof(*rc));
	if (!rc)
		return -ENOMEM;
	ret = read_row(vol, REFS_MLOG_OBJ_INFO, &rc[0]);
	if (!ret)
		ret = read_row(vol, REFS_MLOG_OBJ_INFO + 1, &rc[1]);
	if (ret)
		goto out;
	if (memcmp(rc[0].val, rc[1].val, ROW_LEN)) {
		ret = -EMLINK;
		goto out;
	}
	*start = refs_le64(rc->val);
	*end = refs_le64(rc->val + 0x08);
	*clusters = refs_le64(rc->val + 0x10);
	ctl[0] = refs_le64(rc->val + 0x18);
	ctl[1] = refs_le64(rc->val + 0x20);
	ret = -REFS_EFSCORRUPTED;
	if (*start >= *end || *end > vol->vbr.clusters ||
	    *clusters != *end - *start)
		goto out;
	for (i = 0; i < 2; i++)
		if (ctl[i] >= vol->vbr.clusters ||
		    (ctl[i] >= *start && ctl[i] < *end))
			goto out;
	if (ctl[0] == ctl[1] ||
	    check_mul_overflow(*clusters, (u64)vol->vbr.cluster_size, &blocks))
		goto out;
	blocks /= REFS_MLOG_BLOCK;
	if (blocks < 2 || blocks > U32_MAX)
		goto out;
	ret = 0;
out:
	refs_free(rc);
	return ret;
}

/*
 * A control block (FR-009): an entry by F-LOG-003 with LSN 0, its record a
 * control record with payload length 0xE48 at offset 0x38 or 0x40, the
 * checksum (F-LOG-008), and the header GUID equal to the area's
 */
static bool ctl_valid(const u8 *b, u32 volsig)
{
	u32 poff = refs_le32(b + RH + RH_POFF);

	if (memcmp(b, "MLog", 4) || refs_le32(b + EH_VOLSIG) != volsig ||
	    refs_le32(b + EH_ONE) != 1 ||
	    refs_le32(b + EH_BLKSIZE) != REFS_MLOG_BLOCK ||
	    refs_le32(b + EH_HLEN) != REFS_MLOG_HDR_LEN ||
	    refs_le32(b + EH_NBLK) != 1 || refs_le32(b + EH_HBLK) != 1 ||
	    refs_le64(b + EH_LSN) || refs_le64(b + EH_PREV) ||
	    refs_le64(b + RH + RH_LSN) ||
	    refs_le32(b + RH + RH_TYPE) != REFS_MLOG_TYPE_CTL ||
	    refs_le32(b + RH + RH_PLEN) != REFS_MLOG_CTL_PAYLOAD ||
	    (poff != REFS_MLOG_POFF_34 && poff != REFS_MLOG_POFF_314))
		return false;
	if (memcmp(b + EH_GUID, b + RH + poff + CA_GUID, 16))
		return false;
	return refs_csum_ok(refs_mlog_csum_ok(b));
}

/* The choice of F-LOG-009: the valid one; of two, flag 0x2, else the
 * higher sequence
 */
static int ctl_choose(const struct refs_mlog *log)
{
	const u8 *a, *b;
	bool na, nb;

	if (!log->ctl_ok[0] || !log->ctl_ok[1])
		return log->ctl_ok[0] ? 0 : log->ctl_ok[1] ? 1 : -1;
	a = log->ctl + RH + refs_le32(log->ctl + RH + RH_POFF);
	b = log->ctl + REFS_MLOG_BLOCK + RH +
	    refs_le32(log->ctl + REFS_MLOG_BLOCK + RH + RH_POFF);
	na = refs_le32(a + CA_FLAGS) & REFS_MLOG_CF_NEW;
	nb = refs_le32(b + CA_FLAGS) & REFS_MLOG_CF_NEW;
	if (na != nb)
		return na ? 0 : 1;
	return log->seq[1] > log->seq[0] ? 1 : 0;
}

static int refuse(enum refs_rwhy *why, u64 *detail, enum refs_rwhy w, u64 d,
		  int err)
{
	if (why)
		*why = w;
	if (detail)
		*detail = d;
	return err;
}

/**
 * refs_mlog_open() - open the log of a volume (FR-008, FR-009)
 * @vol: the open volume (3.x)
 * @log: filled; release with refs_mlog_close()
 * @why: set to the refusal reason on -EROFS
 * @detail: set to the value it names (a flag, a field)
 *
 * Both control blocks are read and validated; the kept one is chosen by
 * F-LOG-009. Refused: neither validates (Windows then starts a new log,
 * which this release does not write), the MAC flag 0x20, a flag other
 * than 0x1 and 0x2, no checksum flag, +0x40 other than 1, a log range
 * other than the row's (in 4 KiB blocks), and a log start above the
 * newest checkpoint's log position (F-LOG-009: Windows does not replay).
 *
 * Return: 0, -EROFS for a refusal, -ENOMEM, or an I/O error.
 */
int refs_mlog_open(struct refs_volume *vol, struct refs_mlog *log,
		   enum refs_rwhy *why, u64 *detail)
{
	u64 end, b0, b1;
	const u8 *a;
	int ret, i;
	u32 cs = vol->vbr.cluster_size;

	memset(log, 0, sizeof(*log));
	log->kept = -1;
	refuse(why, detail, REFS_RWHY_OK, 0, 0);
	ret = refs_mlog_find(vol, &log->area_lcn, &end, &log->area_clusters,
			     log->ctl_lcn);
	if (ret == -ENOMEM)
		return refuse(why, detail, REFS_RWHY_NOMEM, 0, ret);
	if (ret == -EMLINK)
		return refuse(why, detail, REFS_RWHY_LOG_ROWS_DIFFER, 0,
			      -EROFS);
	if (ret)
		return refuse(why, detail, REFS_RWHY_LOG_ROW, (u64)-ret,
			      -EROFS);
	log->blocks = log->area_clusters * cs / REFS_MLOG_BLOCK;
	log->volsig = vol->sb.volsig;
	log->ckpt_lsn = vol->ck.log_lsn;
	log->ctl = refs_zalloc(2 * REFS_MLOG_BLOCK);
	if (!log->ctl)
		return refuse(why, detail, REFS_RWHY_NOMEM, 0, -ENOMEM);
	for (i = 0; i < 2; i++) {
		u8 *b = log->ctl + i * REFS_MLOG_BLOCK;

		ret = refs_dev_read(vol->dev, log->ctl_lcn[i] * cs, b,
				    REFS_MLOG_BLOCK);
		if (ret)
			continue;
		log->ctl_ok[i] = ctl_valid(b, log->volsig);
		if (log->ctl_ok[i])
			log->seq[i] = refs_le64(b + RH +
						refs_le32(b + RH + RH_POFF) +
						CA_SEQ);
	}
	log->kept = ctl_choose(log);
	if (log->kept < 0)
		return refuse(why, detail, REFS_RWHY_CTL_NONE, 0, -EROFS);
	a = log->ctl + log->kept * REFS_MLOG_BLOCK;
	log->poff = refs_le32(a + RH + RH_POFF);
	log->form = refs_le32(a + RH + RH_FORM);
	a += RH + log->poff;
	log->start_lsn = refs_le64(a + CA_START);
	log->end_lsn = refs_le64(a + CA_END);
	memcpy(log->guid, a + CA_GUID, 16);
	log->generation = refs_le32(a + CA_GEN);
	log->flags = refs_le32(a + CA_FLAGS);
	if (log->flags & REFS_MLOG_CF_MAC || log->form == RH_FORM_MAC)
		return refuse(why, detail, REFS_RWHY_CTL_MAC, log->flags,
			      -EROFS);
	if ((log->flags & ~(u32)(REFS_MLOG_CF_CSUM | REFS_MLOG_CF_NEW)) ||
	    !(log->flags & REFS_MLOG_CF_CSUM))
		return refuse(why, detail, REFS_RWHY_CTL_FIELD, log->flags,
			      -EROFS);
	if (refs_le32(a + CA_ONE) != 1)
		return refuse(why, detail, REFS_RWHY_CTL_FIELD,
			      refs_le32(a + CA_ONE), -EROFS);
	/* the range in 4 KiB blocks: the row's clusters x size / 4096 */
	b0 = log->area_lcn * cs / REFS_MLOG_BLOCK;
	b1 = end * cs / REFS_MLOG_BLOCK;
	if (refs_le64(a + CA_RANGE0) != b0 || refs_le64(a + CA_RANGE1) != b1)
		return refuse(why, detail, REFS_RWHY_CTL_FIELD,
			      refs_le64(a + CA_RANGE0), -EROFS);
	if (log->start_lsn > log->ckpt_lsn)
		return refuse(why, detail, REFS_RWHY_CTL_START, log->start_lsn,
			      -EROFS);
	return 0;
}

/**
 * refs_mlog_close() - free what refs_mlog_open() kept
 * @log: the log; may be zeroed
 */
void refs_mlog_close(struct refs_mlog *log)
{
	refs_free(log->ctl);
	log->ctl = NULL;
}

/**
 * refs_mlog_read() - read the block an LSN names (F-LOG-017)
 * @vol: the volume
 * @log: the log
 * @lsn: the LSN; its low 32 bits are the block index
 * @buf: 4096 bytes
 *
 * Return: 0, -EINVAL for a block outside the area, or a read error.
 */
int refs_mlog_read(struct refs_volume *vol, const struct refs_mlog *log,
		   u64 lsn, u8 *buf)
{
	u64 blk = (u32)lsn;

	if (blk >= log->blocks)
		return -EINVAL;
	return refs_dev_read(vol->dev, log->area_lcn * vol->vbr.cluster_size +
			     blk * REFS_MLOG_BLOCK, buf, REFS_MLOG_BLOCK);
}

/*
 * The checks of F-LOG-010 on the header of the entry expected at @lsn,
 * without the checksum: -1 when it is that entry, else the end reason.
 * @prev: the LSN its previous-LSN field must hold, or U64_MAX for the first
 * entry of the window (F-LOG-010 names only "the entry before").
 */
static int hdr_end(const struct refs_mlog *log, const u8 *b, u64 lsn,
		   u64 prev, u32 gen_max)
{
	if (memcmp(b, "MLog", 4) || refs_le32(b + EH_VOLSIG) != log->volsig ||
	    refs_le32(b + EH_ONE) != 1 ||
	    refs_le32(b + EH_BLKSIZE) != REFS_MLOG_BLOCK ||
	    refs_le32(b + EH_HLEN) != REFS_MLOG_HDR_LEN)
		return REFS_MLOG_END_HEADER;
	if (memcmp(b + EH_GUID, log->guid, 16))
		return REFS_MLOG_END_GUID;
	if (refs_le64(b + EH_LSN) != lsn)
		return REFS_MLOG_END_LSN;
	if (prev != U64_MAX && refs_le64(b + EH_PREV) != prev)
		return REFS_MLOG_END_PREV;
	if (refs_le32(b + EH_GEN) < gen_max)
		return REFS_MLOG_END_GEN;
	return -1;
}

/* The LSN after @lsn: block + 1, at the area's end block 0 of the next
 * pass (F-LOG-017); -EOVERFLOW past the last wrap count
 */
static int lsn_next(const struct refs_mlog *log, u64 lsn, u64 *next)
{
	u64 blk = (u32)lsn + 1ULL;

	if (blk < log->blocks) {
		*next = (lsn & ~0xFFFFFFFFULL) | blk;
		return 0;
	}
	if ((lsn >> 32) >= U32_MAX)
		return -EOVERFLOW;
	*next = ((lsn >> 32) + 1) << 32;
	return 0;
}

static int win_add(struct refs_mlog_win *win, u64 lsn)
{
	if (win->n == win->cap) {
		u32 cap = win->cap ? 2 * win->cap : 64;
		u64 *n = refs_alloc(cap * sizeof(*n));

		if (!n)
			return -ENOMEM;
		if (win->n)
			memcpy(n, win->lsn, win->n * sizeof(*n));
		refs_free(win->lsn);
		win->lsn = n;
		win->cap = cap;
	}
	win->lsn[win->n++] = lsn;
	return 0;
}

/* FR-013: valid headers that follow a damaged entry along the chain */
static u32 lookahead(struct refs_volume *vol, const struct refs_mlog *log,
		     u64 bad, u8 *buf)
{
	u64 lsn, prev = bad;
	u32 n = 0;

	while (n < log->blocks && !lsn_next(log, prev, &lsn) &&
	       !refs_mlog_read(vol, log, lsn, buf) &&
	       hdr_end(log, buf, lsn, prev, 0) < 0)  {
		n++;
		prev = lsn;
	}
	return n;
}

/**
 * refs_mlog_scan() - the replay window (FR-010 to FR-013)
 * @vol: the volume
 * @log: from refs_mlog_open()
 * @pos: the newest checkpoint's log position (F-CKPT-010)
 * @win: filled; release with refs_mlog_win_free()
 * @why: set on -EROFS
 * @detail: the LSN it names
 *
 * The window starts with the entry at @pos and follows the chain: each
 * next entry at the previous LSN + 1 block, after the area's last block
 * at block 0 with the wrap count + 1 (F-LOG-017). It ends normally at the
 * first entry that fails a check of F-LOG-010 (the checksum last); after a
 * checksum end the valid entries that follow are counted (FR-013). The
 * walk visits every block at most once. Control records met are skipped.
 * An entry longer than one block or with another header length is a form
 * not seen in the lab (F-LOG-003) and refuses.
 *
 * Return: 0, -EROFS for a refusal, -ENOMEM, or an I/O error (a read error
 * inside the window is an error, F-LOG-010).
 */
int refs_mlog_scan(struct refs_volume *vol, const struct refs_mlog *log,
		   u64 pos, struct refs_mlog_win *win, enum refs_rwhy *why,
		   u64 *detail)
{
	u64 lsn = pos, prev = U64_MAX, i;
	u32 gen_max = 0;
	u8 *buf;
	int ret = 0, e;

	memset(win, 0, sizeof(*win));
	refuse(why, detail, REFS_RWHY_OK, 0, 0);
	buf = refs_alloc(REFS_MLOG_BLOCK);
	if (!buf)
		return refuse(why, detail, REFS_RWHY_NOMEM, 0, -ENOMEM);
	if ((u32)pos >= log->blocks) {
		win->end = REFS_MLOG_END_LSN;
		win->end_lsn = pos;
		goto out;
	}
	for (i = 0;; i++) {
		if (i >= log->blocks) {
			win->end = REFS_MLOG_END_BOUND;
			break;
		}
		ret = refs_mlog_read(vol, log, lsn, buf);
		if (ret) {
			win->end = REFS_MLOG_END_READ;
			ret = refuse(why, detail, REFS_RWHY_IO, lsn, ret);
			break;
		}
		e = hdr_end(log, buf, lsn, prev, gen_max);
		if (e >= 0) {
			win->end = e;
			break;
		}
		if (refs_le32(buf + EH_NBLK) != 1 ||
		    refs_le32(buf + EH_HBLK) != 1) {
			ret = refuse(why, detail, REFS_RWHY_LOG_FORM, lsn,
				     -EROFS);
			break;
		}
		if (!refs_csum_ok(refs_mlog_csum_ok(buf))) {
			win->end = REFS_MLOG_END_CSUM;
			win->dropped = lookahead(vol, log, lsn, buf);
			break;
		}
		if (refs_le32(buf + EH_GEN) > gen_max)
			gen_max = refs_le32(buf + EH_GEN);
		if (refs_le32(buf + RH + RH_TYPE) == REFS_MLOG_TYPE_CTL) {
			win->ctl_skipped++;
		} else {
			ret = win_add(win, lsn);
			if (ret) {
				refuse(why, detail, REFS_RWHY_NOMEM, 0, ret);
				break;
			}
		}
		prev = lsn;
		if (lsn_next(log, lsn, &lsn)) {
			ret = refuse(why, detail, REFS_RWHY_WRAP, lsn, -EROFS);
			break;
		}
	}
	win->end_lsn = lsn;
out:
	refs_free(buf);
	return ret;
}

/**
 * refs_mlog_pending() - are there entries after the checkpoint's position
 * @vol: the open volume (3.x)
 * @n: set to their number
 *
 * Whatever the checkpoint's payload says: Windows replays by the position
 * (F-WR-003, F-WR-142). A log the open refuses counts as one without entries, as a
 * clean volume's log is not looked at otherwise; an entry of a form the scan
 * does not know counts as an entry.
 *
 * Return: 0, -ENOMEM, or an I/O error.
 */
int refs_mlog_pending(struct refs_volume *vol, u32 *n)
{
	struct refs_mlog_win win;
	struct refs_mlog log;
	enum refs_rwhy why;
	u64 detail;
	int ret;

	*n = 0;
	ret = refs_mlog_open(vol, &log, &why, &detail);
	if (ret) {
		refs_mlog_close(&log);
		return ret == -EROFS ? 0 : ret;
	}
	ret = refs_mlog_scan(vol, &log, log.ckpt_lsn, &win, &why, &detail);
	if (!ret || ret == -EROFS) {
		*n = win.n + (ret && why == REFS_RWHY_LOG_FORM);
		ret = 0;
	}
	refs_mlog_win_free(&win);
	refs_mlog_close(&log);
	return ret;
}

/**
 * refs_mlog_win_free() - free a window
 * @win: from refs_mlog_scan(); may be zeroed
 */
void refs_mlog_win_free(struct refs_mlog_win *win)
{
	refs_free(win->lsn);
	win->lsn = NULL;
	win->n = 0;
	win->cap = 0;
}

/* the (offset, length) pair @i of the table at record +@table */
static int pair(const struct refs_mlog_rec *r, u32 table, u32 n, u32 i,
		const u8 **p, u32 *len)
{
	u32 tab = refs_le32(r->rec + table), off, l;

	if (i >= n || tab > r->len || n > (r->len - tab) / 8)
		return -EINVAL;
	off = refs_le32(r->rec + tab + 8 * i);
	l = refs_le32(r->rec + tab + 8 * i + 4);
	if (off > r->len || l > r->len - off)
		return -EINVAL;
	*p = r->rec + off;
	*len = l;
	return 0;
}

/*
 * Strict checks of one record (FR-014, FR-047): every path element and
 * value inside the record, the element at least 12 bytes with the
 * reserved word 0 (F-LOG-005). -EINVAL malformed, -EOPNOTSUPP a form not
 * seen.
 */
static int rec_strict(const struct refs_mlog_rec *r)
{
	const u8 *p;
	u32 i, len;

	if ((r->npath && pair(r, RR_PATH, r->npath, r->npath - 1, &p, &len)) ||
	    (r->nval && pair(r, RR_VAL, r->nval, r->nval - 1, &p, &len)))
		return -EINVAL;
	for (i = 0; i < r->npath; i++) {
		if (pair(r, RR_PATH, r->npath, i, &p, &len) || len < PE_KEY)
			return -EINVAL;
		if (refs_le32(p + 8))
			return -EOPNOTSUPP;
	}
	for (i = 0; i < r->nval; i++)
		if (pair(r, RR_VAL, r->nval, i, &p, &len))
			return -EINVAL;
	return 0;
}

/**
 * refs_mlog_records() - the redo records of one entry (F-LOG-004), in order
 * @buf: the entry (its header checked by the caller)
 * @len: its length in bytes, a multiple of 4096
 * @lsn: its LSN
 * @poff: with REFS_MLOG_STRICT, the payload offset of the form the plan
 *	takes (0x38, or 0x40 on 3.14; 0x38 on a volume Windows 11 formatted,
 *	FR-021, Q-119 (a)); ignored otherwise
 * @flags: REFS_MLOG_STRICT for the replay
 * @fn: called per record
 * @ctx: passed to @fn
 *
 * Lenient (F3, release 1.5): a control record, or a batch or record that
 * does not fit, ends the entry's listing quietly. Strict (FR-014, FR-047):
 * the record header form must be the native one (3 = MAC refuses), every
 * batch at least 0x38 bytes with its first record at 8, the records fill
 * their batch exactly, and every path element and value lies inside its
 * record; a batch length of 0 ends the payload.
 *
 * Return: 0, @fn's error, or (strict) -EINVAL for a malformed batch or
 * record, -EOPNOTSUPP for a form not seen in the lab.
 */
int refs_mlog_records(const u8 *buf, u32 len, u64 lsn, u32 poff,
		      unsigned int flags, refs_mlog_fn fn, void *ctx)
{
	const u8 *rh = buf + RH, *pl;
	u32 room, plen, off, pos = 0, batch = 0;
	bool strict = flags & REFS_MLOG_STRICT;
	int ret;

	if (len < REFS_MLOG_BLOCK)
		return strict ? -EINVAL : 0;
	room = len - RH;
	if (refs_le32(rh + RH_TYPE) != REFS_MLOG_TYPE_REDO)
		return strict ? -EINVAL : 0;
	plen = refs_le32(rh + RH_PLEN);
	off = refs_le32(rh + RH_POFF);
	if (strict) {
		u32 form = refs_le32(rh + RH_FORM);

		if (form == RH_FORM_MAC || off != poff ||
		    form != (poff == REFS_MLOG_POFF_314 ? 1U : 0U))
			return -EOPNOTSUPP;
	}
	if (off > room || plen > room - off)
		return strict ? -EINVAL : 0;
	pl = rh + off;
	while (pos + 8 <= plen) {
		u32 blen = refs_le32(pl + pos), first = refs_le32(pl + pos + 4);
		u32 end, r, index = 0;

		if (!blen)
			break;
		if (blen > plen - pos - 8 || first < 8 || first > blen + 8) {
			if (strict)
				return -EINVAL;
			break;
		}
		if (strict && (blen < REFS_MLOG_REC_FIXED || first != 8))
			return -EINVAL;
		end = pos + 8 + blen;
		for (r = pos + first; r + REFS_MLOG_REC_FIXED <= end; index++) {
			struct refs_mlog_rec rec = {
				.lsn = lsn, .batch = batch, .index = index,
				.rec = pl + r,
			};

			rec.len = refs_le32(pl + r + RR_LEN);
			if (rec.len < REFS_MLOG_REC_FIXED || rec.len > end - r) {
				if (strict)
					return -EINVAL;
				break;
			}
			rec.op = refs_le32(pl + r + RR_OP);
			rec.npath = refs_le32(pl + r + RR_NPATH);
			rec.nval = refs_le32(pl + r + RR_NVAL);
			rec.flags = refs_le32(pl + r + RR_FLAGS);
			rec.clock = refs_le64(pl + r + RR_CLOCK);
			rec.aclock = refs_le64(pl + r + RR_ACLOCK);
			if (strict) {
				ret = rec_strict(&rec);
				if (ret)
					return ret;
			}
			ret = fn(ctx, &rec);
			if (ret)
				return ret;
			r += rec.len;
		}
		if (strict && r != end)
			return -EINVAL;
		pos = end;
		batch++;
	}
	return 0;
}

/**
 * refs_mlog_path() - one element of a record's table path (F-LOG-005)
 * @r: the record
 * @i: the element, below @r->npath
 * @holder: schema of the table holding the row
 * @schema: schema of the table the row is
 * @key: the row's key
 * @klen: its length
 *
 * Return: 0 or -EINVAL for an element outside the record.
 */
int refs_mlog_path(const struct refs_mlog_rec *r, u32 i, u32 *holder,
		   u32 *schema, const u8 **key, u32 *klen)
{
	const u8 *p;
	u32 len;

	if (pair(r, RR_PATH, r->npath, i, &p, &len) || len < PE_KEY)
		return -EINVAL;
	*holder = refs_le32(p);
	*schema = refs_le32(p + 4);
	*key = p + PE_KEY;
	*klen = len - PE_KEY;
	return 0;
}

/**
 * refs_mlog_value() - one value of a record (F-LOG-004)
 * @r: the record
 * @i: the value, below @r->nval
 * @val: its bytes
 * @len: their number
 *
 * Return: 0 or -EINVAL for a value outside the record.
 */
int refs_mlog_value(const struct refs_mlog_rec *r, u32 i, const u8 **val,
		    u32 *len)
{
	return pair(r, RR_VAL, r->nval, i, val, len);
}

/**
 * refs_mlog_discard_pos() - where a replay discards the log (F-LOG-014,
 *	F-WR-062 step 4, FR-034)
 * @start: the log start: the kept control block's +0x18
 * @pos: set to its block with the wrap count raised by one
 *
 * Return: 0, or -EOVERFLOW when the wrap count would pass 32 bits.
 */
int refs_mlog_discard_pos(u64 start, u64 *pos)
{
	if ((start >> 32) >= U32_MAX)
		return -EOVERFLOW;
	*pos = (((start >> 32) + 1) << 32) | (start & 0xFFFFFFFFULL);
	return 0;
}
