// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_content.c - what a fresh volume of each version holds (spec 040
 * part D, FR-009, FR-011, FR-012, FR-013): objects and row counts
 * (F-WR-068), the rows of the small tables (F-WR-069), checkpoint clocks
 * and flags (F-WR-066, F-CKPT-024 to F-CKPT-028, F-WR-072), the log
 * control blocks (F-LOG-001 to F-LOG-009, F-WR-036, F-WR-098), and the
 * format-time values of Q-100: the upcase table (F-NS-041), the logfile
 * information rows (F-LOG-001), row 0x520 of the volume information
 * (F-WR-108), the security descriptor rows (F-WR-106), the schema table
 * (F-WR-109) and the checkpoint clocks (F-WR-105). The per-version VBR
 * values live once, in fs/refs/refs_wformat.c.
 *
 * Rows come out as key bytes and value bytes in table order; the tree
 * builder (spec 032) adds them to the pages and the key order of the table
 * decides their final order. Records (the root directory, 0x520 and its
 * system files) and the object table are spec 033's; only their sizes are
 * given here.
 *
 * Choices that are not format facts (change one only with a fact):
 *  - the log position of both checkpoints is the one a Windows format
 *    leaves with its 12 entries (0x10000000F on 3.4, 0x10000000C on 3.7,
 *    0x10000000A on 3.14, Q-094 (2)), with an empty log area: F-WR-098
 *    tested exactly that (entries removed, control blocks and checkpoints
 *    unchanged);
 *  - control blocks (F-LOG-003 control-block note, F-LOG-009): the entry
 *    header generation (+0x20) equals the control area's (2), and the
 *    area's second LSN (+0x20, F-LOG-009: "rest H") is the log position as
 *    on every clean volume (F-WR-036); every byte no fact names is zero;
 *  - the root directory record is 640 bytes on 3.7 as on 3.4 (F-WR-095:
 *    every directory record is 640 bytes on both).
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_le.h"
#include "refs_mkfs.h"
#include "refs_mlog.h"
#include "refs_wckpt.h"
#include "refs_wver.h"

/*
 * 3.1 to 3.3 (F-WR-130 "Checkpoint log position at format", M-8): Windows
 * leaves (1 << 32) | (n + 1) for n entries; with an empty log 0x100000001
 * is H, while the empty-log runs of F-WR-127 mounted Healthy with
 * 0x100000009 in the checkpoints and the control blocks (V): that value
 */
#define LOGPOS_OLD	0x100000009ULL
#define LOGPOS_34	0x10000000FULL
#define LOGPOS_37	0x10000000CULL
#define LOGPOS_314	0x10000000AULL

static const struct refs_mkfs_obj objs_common[] = {
	{ 0x7, 387, 27 }, { 0x8, 387, 27 }, { 0x9, 2, 2 }, { 0xA, 2, 2 },
	{ 0xD, 0, 0 }, { 0x500, 3, 3 }, { 0x501, 3, 3 }, { 0x520, 7, 7 },
	{ 0x530, 2, 2 }, { 0x540, 0, 0 }, { 0x541, 0, 0 }, { 0x600, 1, 1 },
};

static const struct refs_mkfs_obj objs_314[] = {
	{ 0x7, 387, 27 }, { 0x8, 387, 27 }, { 0x9, 2, 2 }, { 0xA, 2, 2 },
	{ 0xD, 0, 0 }, { 0x500, 3, 3 }, { 0x501, 3, 3 }, { 0x520, 1, 1 },
	{ 0x530, 2, 2 }, { 0x540, 0, 0 }, { 0x541, 0, 0 }, { 0x600, 1, 1 },
	{ 0x30, 0, 0 }, { 0x40, 0, 0 },
};

/* Checkpoint clocks and allocator clocks, first and second slot (F-WR-105) */
static const struct refs_mkfs_content contents[] = {
	/* 3.1 puts 16/12 in the first slot, the others 15/11 (F-WR-089) */
	{ .minor = 1, .clock = { 16, 15 }, .aclock = { 12, 11 },
	  .log_pos = LOGPOS_OLD,
	  .nobj = ARRAY_SIZE(objs_common), .obj = objs_common },
	{ .minor = 2, .clock = { 15, 16 }, .aclock = { 11, 12 },
	  .log_pos = LOGPOS_OLD,
	  .nobj = ARRAY_SIZE(objs_common), .obj = objs_common },
	{ .minor = 3, .clock = { 15, 16 }, .aclock = { 11, 12 },
	  .log_pos = LOGPOS_OLD,
	  .nobj = ARRAY_SIZE(objs_common), .obj = objs_common },
	{ .minor = 4, .clock = { 15, 16 }, .aclock = { 11, 12 },
	  .log_pos = LOGPOS_34,
	  .nobj = ARRAY_SIZE(objs_common), .obj = objs_common },
	{ .minor = 7, .clock = { 17, 18 }, .aclock = { 13, 14 },
	  .log_pos = LOGPOS_37,
	  .nobj = ARRAY_SIZE(objs_common), .obj = objs_common },
	{ .minor = 14, .clock = { 30, 29 }, .aclock = { 25, 24 },
	  .log_pos = LOGPOS_314,
	  .fmt_major = 3, .fmt_minor = 14,
	  .nobj = ARRAY_SIZE(objs_314), .obj = objs_314 },
};

/**
 * refs_mkfs_content_get() - the content description of a version
 * @minor: 4, 7 or 14
 *
 * Return: the entry or NULL.
 */
const struct refs_mkfs_content *refs_mkfs_content_get(u32 minor)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(contents); i++)
		if (contents[i].minor == minor)
			return &contents[i];
	return NULL;
}

/**
 * refs_mkfs_obj_rows() - the rows an object has right after format
 * @minor: 4, 7 or 14
 * @cluster_size: 4096 or 65536 (only the upcase table depends on it)
 * @id: object ID
 *
 * Return: the row count, or 0 for an object the version does not have
 * (and for the empty ones: use refs_mkfs_content_get() to tell them apart).
 */
u32 refs_mkfs_obj_rows(u32 minor, u32 cluster_size, u64 id)
{
	const struct refs_mkfs_content *c = refs_mkfs_content_get(minor);
	u32 i;

	for (i = 0; c && i < c->nobj; i++)
		if (c->obj[i].id == id)
			return cluster_size == 4096 ? c->obj[i].rows :
						      c->obj[i].rows_64k;
	return 0;
}

/**
 * refs_mkfs_ckpt_flags() - the flags of the two checkpoints (+0x78)
 * @minor: 4, 7 or 14
 * @oracle: the 3.14 Windows to imitate
 * @dev_drive: a Dev Drive (3.14 only)
 *
 * 0 on 3.1 (F-V31-009), 0x2 on 3.2, 3.3 (F-V32-004), 3.4 and 3.7
 * (F-CKPT-024); on 3.14 0x2682 as Server 2025 formats
 * it and 0x682 as Windows 11 24H2 does (F-CKPT-025 to F-CKPT-028: the
 * 0x2000 bit is the difference), plus 0x40 for a Dev Drive (F-WR-072,
 * 0x6C2).
 *
 * Return: the flags.
 */
u32 refs_mkfs_ckpt_flags(u32 minor, enum refs_mkfs_oracle oracle, bool dev_drive)
{
	u32 f;

	if (minor == 1)
		return 0;
	if (minor != 14)
		return 0x2;
	f = oracle == REFS_MKFS_ORACLE_2025 ? 0x2682 : 0x682;
	if (dev_drive)
		f |= 0x40;
	return f;
}

/* ---- sizes of the records ---- */

/**
 * refs_mkfs_rootdir_size() - the root directory's record at format
 * @minor: 4, 7 or 14
 *
 * Return: 640 bytes on 3.4 and 3.7, 456 on 3.14 (F-WR-069, F-WR-095).
 */
u32 refs_mkfs_rootdir_size(u32 minor)
{
	return minor == 14 ? 456 : 640;
}

/**
 * refs_mkfs_sysdir_size() - the record of object 0x520's own row at format
 * @minor: 4, 7 or 14
 *
 * Return: 640 bytes on 3.4 and 3.7, 488 on 3.14 (F-WR-069).
 */
u32 refs_mkfs_sysdir_size(u32 minor)
{
	return minor == 14 ? 488 : 640;
}

/**
 * refs_mkfs_rootdir_attr() - the attribute bit -I adds to the root record
 * @integrity: -I was given
 *
 * Return: 0x8000 (integrity stream, record +0x48, F-WR-072) or 0.
 */
u32 refs_mkfs_rootdir_attr(bool integrity)
{
	return integrity ? 0x8000 : 0;
}

/* ---- the test build ---- */

/*
 * Set only by a test build (tests/refs_mkfs_testvals.c, never in a shipped
 * binary): it unlocks the test options and marks the volume
 */
const struct refs_mkfs_testvals *refs_mkfs_testvals;

/**
 * refs_mkfs_ready() - may this volume be written
 * @o: the options
 * @err: receives "not supported yet: <what>"
 * @errlen: its size
 *
 * The single place that refuses what the facts do not cover yet (owner
 * decision of 2026-12-02). Every value of a 3.4, 3.7 and 3.14 volume as
 * Server 2019, 2022 and 2025 format it is a fact (Q-100); what is left is
 * the checkpoint layout of the Windows 11 24H2 oracle (self offset 0xE0,
 * F-CKPT-006, Q-100 item 10): a 3.14 volume whose checkpoint flags lack
 * 0x2000 (--oracle win11, F-CKPT-025 to F-CKPT-028).
 *
 * Return: 0, or -EOPNOTSUPP with the reason in @err.
 */
int refs_mkfs_ready(const struct refs_mkfs_opts *o, char *err, size_t errlen)
{
	/*
	 * 3.1 to 3.3 (spec 047 FR-023): the shipped build refuses while a gap
	 * of the content is open; the test build writes its test values
	 * (refs_mkfs_testvals) and marks the volume
	 */
	if (refs_mkfs_is_old(o->minor) && refs_mkfs_old_gaps(o->minor) &&
	    !refs_mkfs_testvals) {
		if (err && errlen)
			snprintf(err, errlen,
				 "not supported yet: mkfs for 3.%u (%s); nothing was written",
				 o->minor, refs_mkfs_old_gaps(o->minor));
		return -EOPNOTSUPP;
	}
	if (refs_mkfs_is_old(o->minor) && (o->dev_drive || o->oracle_set)) {
		if (err && errlen)
			snprintf(err, errlen, "%s",
				 "--dev-drive and --oracle apply to 3.14 only; nothing was written");
		return -EOPNOTSUPP;
	}
	if (o->minor == 14 &&
	    !(refs_mkfs_ckpt_flags(o->minor, o->oracle, o->dev_drive) &
	      REFS_WCKPT_FLAG_EXTRA)) {
		if (err && errlen)
			snprintf(err, errlen, "%s",
				 "not supported yet: the checkpoint layout of the Windows 11 oracle (self offset 0xE0, F-CKPT-006, Q-100 item 10); nothing was written");
		return -EOPNOTSUPP;
	}
	/*
	 * -I at 64 KiB clusters: the root directory's table root needs its
	 * integrity checksum type at +0x16, which is only stated for 4 KiB
	 * (1, F-BTREE-065, F-WR-072); at 64 KiB it is H (1 or 2)
	 */
	if (o->integrity && o->cluster_size == 65536 &&
	    !refs_wver_rf1x(o->minor)) {	/* 1.x: F-V1X-067 */
		if (err && errlen)
			snprintf(err, errlen, "%s",
				 "not supported yet: -I with 64 KiB clusters (the root directory's integrity checksum type, F-BTREE-065); nothing was written");
		return -EOPNOTSUPP;
	}
	return 0;
}

/**
 * refs_mkfs_ready_layout() - may a layout of 3.1 to 3.3 be written
 * @l: the layout
 * @err: receives "not supported yet: <what>"
 * @errlen: its size
 *
 * Spec 047 FR-008: the shipped build makes a size only where every item is
 * V; the test build makes any size from the minimum to 100 GiB.
 *
 * Return: 0, or -EOPNOTSUPP with the reason in @err.
 */
int refs_mkfs_ready_layout(const struct refs_mkfs_layout *l, char *err,
			   size_t errlen)
{
	u32 h = l->is_old ? l->old.h : 0;
	char sizes[256];

	if (!h || refs_mkfs_testvals)
		return 0;
	refs_mkfs_old_sizes(l->al.minor, l->al.cluster_size, sizes,
			    sizeof(sizes));
	if (err && errlen)
		snprintf(err, errlen,
			 "not supported yet: 3.%u at 0x%llx clusters:%s%s%s (M-6); made only at the sizes Windows' own formats were captured at: %s (the target rounded down to 64 MiB); nothing was written",
			 l->al.minor, (unsigned long long)l->al.clusters,
			 h & REFS_MKFS_H_LOG ? " the log length" : "",
			 h & REFS_MKFS_H_CTL ? " the control block place" : "",
			 h & REFS_MKFS_H_RESV ? " the reserved containers" : "",
			 sizes);
	return -EOPNOTSUPP;
}

/* ---- the rows of the small tables ---- */

static void row_key32(struct refs_mkfs_row *r, u32 k)
{
	memset(r->key, 0, sizeof(r->key));
	refs_put_le32(r->key, k);
	r->klen = 4;
}

static void row_key64(struct refs_mkfs_row *r, u64 k)
{
	memset(r->key, 0, sizeof(r->key));
	refs_put_le64(r->key, k);
	r->klen = 8;
}

/* The text of row 0 of objects 0x9 and 0xA: ASCII, no terminator (F-LOG-001) */
static const char loginfo_text[] = "Logfile Information Table";
#define LOGINFO_TEXT_LEN	(sizeof(loginfo_text) - 1)

/**
 * refs_mkfs_rows_logfile() - the two rows of objects 0x9 and 0xA (F-LOG-001)
 * @al: the layout
 * @buf: room for 48 bytes the second row's value lives in
 * @buflen: its size
 * @rows: receives two rows
 *
 * Key 0 holds the 25 ASCII bytes "Logfile Information Table" (no terminator,
 * no padding), key 1 six u64: first and end cluster of the log area, its
 * length, the two control blocks, 0. Simple keys, row flags 0.
 *
 * Return: 0, -ENOSPC.
 */
int refs_mkfs_rows_logfile(const struct refs_alloc_layout *al, u8 *buf,
			   size_t buflen, struct refs_mkfs_row *rows)
{
	if (buflen < 48)
		return -ENOSPC;
	row_key32(&rows[0], 0);
	rows[0].val = (const u8 *)loginfo_text;
	rows[0].vlen = LOGINFO_TEXT_LEN;
	row_key32(&rows[1], 1);
	refs_put_le64(buf, al->log_start);
	refs_put_le64(buf + 0x08, al->log_end);
	refs_put_le64(buf + 0x10, al->log_end - al->log_start);
	refs_put_le64(buf + 0x18, al->ctl[0]);
	refs_put_le64(buf + 0x20, al->ctl[1]);
	refs_put_le64(buf + 0x28, 0);
	rows[1].val = buf;
	rows[1].vlen = 48;
	return 0;
}

/* Row 0x520 of objects 0x500 and 0x501 (F-WR-108) */
#define VI_VERSION	0x80
#define VI_FLAGS	0x84
#define VI_TIME_START	0x90
#define VI_TIME_DONE	0xA0
#define VI_FLAGS_34	0x180	/* 3.4 and 3.7; 0 on 3.14 */

/**
 * refs_mkfs_volinfo_520() - the 448-byte value of row 0x520 (F-WR-108)
 * @minor: 4, 7 or 14
 * @filetime: the format time (FILETIME, UTC)
 * @buf: receives REFS_MKFS_VOLINFO_LEN bytes
 *
 * All zero except: +0x80 u8 3, u8 the minor version, u8 3, u8 the minor
 * version; +0x84 u32 0x180 on 3.4 and 3.7, 0 on 3.14; +0x90 the time format
 * starts and +0xA0 the same or a later time, which is also the time of the
 * records: one time, @filetime, at both. A test build puts its marker at
 * the end (refs_mkfs_testvals), so that the Windows runner refuses the
 * volume.
 */
void refs_mkfs_volinfo_520(u32 minor, u64 filetime, u8 *buf)
{
	memset(buf, 0, REFS_MKFS_VOLINFO_LEN);
	buf[VI_VERSION] = 3;
	buf[VI_VERSION + 1] = minor;
	buf[VI_VERSION + 2] = 3;
	buf[VI_VERSION + 3] = minor;
	refs_put_le32(buf + VI_FLAGS, minor == 14 ? 0 : VI_FLAGS_34);
	refs_put_le64(buf + VI_TIME_START, filetime);
	refs_put_le64(buf + VI_TIME_DONE, filetime);
	if (refs_mkfs_testvals && refs_mkfs_testvals->marker) {
		size_t n = strnlen(refs_mkfs_testvals->marker, 16);

		memcpy(buf + REFS_MKFS_VOLINFO_LEN - 16,
		       refs_mkfs_testvals->marker, n);
	}
}

/**
 * refs_mkfs_rows_volinfo() - the three rows of objects 0x500 and 0x501
 * @minor: 4, 7 or 14
 * @filetime: the format time
 * @label: the label as UTF-16LE
 * @label_len: its code units
 * @buf: room for 16 + REFS_MKFS_VOLINFO_LEN bytes
 * @buflen: its size
 * @rows: receives three rows
 *
 * Key 0x510 holds the label without terminator, empty for none; 0x520 the
 * 448-byte value of refs_mkfs_volinfo_520(); 0x540 is u64 0x23, the mount
 * record's cluster, and u64 1 (F-WR-069, F-WR-072, F-WR-108).
 *
 * Return: 0, -ENOSPC.
 */
int refs_mkfs_rows_volinfo(u32 minor, u64 filetime, const u8 *label,
			   u32 label_len, u8 *buf, size_t buflen,
			   struct refs_mkfs_row *rows)
{
	if (buflen < 16 + REFS_MKFS_VOLINFO_LEN)
		return -ENOSPC;
	row_key64(&rows[0], 0x510);
	rows[0].val = label;
	rows[0].vlen = label_len * 2;
	row_key64(&rows[1], 0x520);
	refs_mkfs_volinfo_520(minor, filetime, buf + 16);
	rows[1].val = buf + 16;
	rows[1].vlen = REFS_MKFS_VOLINFO_LEN;
	row_key64(&rows[2], 0x540);
	refs_put_le64(buf, REFS_WFORMAT_MOUNT_LCN);
	refs_put_le64(buf + 8, 1);
	rows[2].val = buf;
	rows[2].vlen = 16;
	return 0;
}

/* ---- the upcase table (F-NS-041) ---- */

/**
 * struct upcase_run - code units that map to themselves plus a delta
 * @first: the first code unit
 * @last: the last one
 * @step: the distance between two units of the run
 * @delta: map[c] = c + @delta
 */
struct upcase_run {
	u16 first;
	u16 last;
	u8 step;
	s32 delta;
};

/*
 * F-NS-041: the 134 runs (973 code units) of the one 3.x table; every other
 * unit maps to itself. Copied from the list of the fact, in its order.
 */
static const struct upcase_run upcase_runs[] = {
	{ 0x0061, 0x007A, 1, -32 }, { 0x00E0, 0x00F6, 1, -32 },
	{ 0x00F8, 0x00FE, 1, -32 }, { 0x0101, 0x012F, 2, -1 },
	{ 0x0133, 0x0137, 2, -1 }, { 0x013A, 0x0148, 2, -1 },
	{ 0x014B, 0x0177, 2, -1 }, { 0x0178, 0x0178, 1, -121 },
	{ 0x017A, 0x017E, 2, -1 }, { 0x0183, 0x0185, 2, -1 },
	{ 0x0188, 0x0188, 1, -1 }, { 0x018C, 0x018C, 1, -1 },
	{ 0x0192, 0x0192, 1, -1 }, { 0x0199, 0x0199, 1, -1 },
	{ 0x01A1, 0x01A5, 2, -1 }, { 0x01A8, 0x01A8, 1, -1 },
	{ 0x01AD, 0x01AD, 1, -1 }, { 0x01B0, 0x01B0, 1, -1 },
	{ 0x01B4, 0x01B6, 2, -1 }, { 0x01B9, 0x01B9, 1, -1 },
	{ 0x01BD, 0x01BD, 1, -1 }, { 0x01C6, 0x01C6, 1, -2 },
	{ 0x01C9, 0x01C9, 1, -2 }, { 0x01CC, 0x01CC, 1, -2 },
	{ 0x01CE, 0x01DC, 2, -1 }, { 0x01DD, 0x01DD, 1, -79 },
	{ 0x01DF, 0x01EF, 2, -1 }, { 0x01F3, 0x01F3, 1, -2 },
	{ 0x01F5, 0x01F5, 1, -1 }, { 0x01F6, 0x01F6, 1, -97 },
	{ 0x01F7, 0x01F7, 1, -56 }, { 0x01F9, 0x021F, 2, -1 },
	{ 0x0220, 0x0220, 1, -130 }, { 0x0223, 0x0233, 2, -1 },
	{ 0x023C, 0x023C, 1, -1 }, { 0x023D, 0x023D, 1, -163 },
	{ 0x0242, 0x0242, 1, -1 }, { 0x0243, 0x0243, 1, -195 },
	{ 0x0247, 0x024F, 2, -1 }, { 0x0253, 0x0253, 1, -210 },
	{ 0x0254, 0x0254, 1, -206 }, { 0x0256, 0x0257, 1, -205 },
	{ 0x0259, 0x0259, 1, -202 }, { 0x025B, 0x025B, 1, -203 },
	{ 0x0260, 0x0260, 1, -205 }, { 0x0263, 0x0263, 1, -207 },
	{ 0x0268, 0x0268, 1, -209 }, { 0x0269, 0x0269, 1, -211 },
	{ 0x026F, 0x026F, 1, -211 }, { 0x0272, 0x0272, 1, -213 },
	{ 0x0275, 0x0275, 1, -214 }, { 0x0280, 0x0280, 1, -218 },
	{ 0x0283, 0x0283, 1, -218 }, { 0x0288, 0x0288, 1, -218 },
	{ 0x0289, 0x0289, 1, -69 }, { 0x028A, 0x028B, 1, -217 },
	{ 0x028C, 0x028C, 1, -71 }, { 0x0292, 0x0292, 1, -219 },
	{ 0x0371, 0x0373, 2, -1 }, { 0x0377, 0x0377, 1, -1 },
	{ 0x03AC, 0x03AC, 1, -38 }, { 0x03AD, 0x03AF, 1, -37 },
	{ 0x03B1, 0x03C1, 1, -32 }, { 0x03C3, 0x03CB, 1, -32 },
	{ 0x03CC, 0x03CC, 1, -64 }, { 0x03CD, 0x03CE, 1, -63 },
	{ 0x03D7, 0x03D7, 1, -8 }, { 0x03D9, 0x03EF, 2, -1 },
	{ 0x03F8, 0x03F8, 1, -1 }, { 0x03F9, 0x03F9, 1, -7 },
	{ 0x03FB, 0x03FB, 1, -1 }, { 0x03FD, 0x03FF, 1, -130 },
	{ 0x0430, 0x044F, 1, -32 }, { 0x0450, 0x045F, 1, -80 },
	{ 0x0461, 0x0481, 2, -1 }, { 0x048B, 0x04BF, 2, -1 },
	{ 0x04C2, 0x04CE, 2, -1 }, { 0x04CF, 0x04CF, 1, -15 },
	{ 0x04D1, 0x0523, 2, -1 }, { 0x0561, 0x0586, 1, -48 },
	{ 0x1E01, 0x1E95, 2, -1 }, { 0x1EA1, 0x1EFF, 2, -1 },
	{ 0x1F08, 0x1F0F, 1, -8 }, { 0x1F18, 0x1F1D, 1, -8 },
	{ 0x1F28, 0x1F2F, 1, -8 }, { 0x1F38, 0x1F3F, 1, -8 },
	{ 0x1F48, 0x1F4D, 1, -8 }, { 0x1F59, 0x1F5F, 2, -8 },
	{ 0x1F68, 0x1F6F, 1, -8 }, { 0x1F88, 0x1F8F, 1, -8 },
	{ 0x1F98, 0x1F9F, 1, -8 }, { 0x1FA8, 0x1FAF, 1, -8 },
	{ 0x1FB8, 0x1FB9, 1, -8 }, { 0x1FBA, 0x1FBB, 1, -74 },
	{ 0x1FBC, 0x1FBC, 1, -9 }, { 0x1FC8, 0x1FCB, 1, -86 },
	{ 0x1FCC, 0x1FCC, 1, -9 }, { 0x1FD8, 0x1FD9, 1, -8 },
	{ 0x1FDA, 0x1FDB, 1, -100 }, { 0x1FE8, 0x1FE9, 1, -8 },
	{ 0x1FEA, 0x1FEB, 1, -112 }, { 0x1FEC, 0x1FEC, 1, -7 },
	{ 0x1FF8, 0x1FF9, 1, -128 }, { 0x1FFA, 0x1FFB, 1, -126 },
	{ 0x1FFC, 0x1FFC, 1, -9 }, { 0x214E, 0x214E, 1, -28 },
	{ 0x2170, 0x217F, 1, -16 }, { 0x2184, 0x2184, 1, -1 },
	{ 0x24D0, 0x24E9, 1, -26 }, { 0x2C30, 0x2C5E, 1, -48 },
	{ 0x2C61, 0x2C61, 1, -1 }, { 0x2C62, 0x2C62, 1, -10743 },
	{ 0x2C63, 0x2C63, 1, -3814 }, { 0x2C64, 0x2C64, 1, -10727 },
	{ 0x2C65, 0x2C65, 1, -10795 }, { 0x2C66, 0x2C66, 1, -10792 },
	{ 0x2C68, 0x2C6C, 2, -1 }, { 0x2C6D, 0x2C6D, 1, -10780 },
	{ 0x2C6E, 0x2C6E, 1, -10749 }, { 0x2C6F, 0x2C6F, 1, -10783 },
	{ 0x2C73, 0x2C73, 1, -1 }, { 0x2C76, 0x2C76, 1, -1 },
	{ 0x2C81, 0x2CE3, 2, -1 }, { 0x2D00, 0x2D25, 1, -7264 },
	{ 0xA641, 0xA65F, 2, -1 }, { 0xA663, 0xA66D, 2, -1 },
	{ 0xA681, 0xA697, 2, -1 }, { 0xA723, 0xA72F, 2, -1 },
	{ 0xA733, 0xA76F, 2, -1 }, { 0xA77A, 0xA77C, 2, -1 },
	{ 0xA77D, 0xA77D, 1, -35332 }, { 0xA77F, 0xA787, 2, -1 },
	{ 0xA78C, 0xA78C, 1, -1 }, { 0xFF41, 0xFF5A, 1, -32 },
};

/**
 * refs_mkfs_upcase_map() - the 3.x upcase table (F-NS-040, F-NS-041)
 * @map: receives 0x10000 entries
 */
void refs_mkfs_upcase_map(u16 *map)
{
	size_t i;
	u32 c;

	for (c = 0; c < 0x10000; c++)
		map[c] = c;
	for (i = 0; i < ARRAY_SIZE(upcase_runs); i++)
		for (c = upcase_runs[i].first; c <= upcase_runs[i].last;
		     c += upcase_runs[i].step)
			map[c] = (u16)(c + upcase_runs[i].delta);
}

/**
 * refs_mkfs_rows_upcase() - the rows of objects 0x7 and 0x8 (F-NS-029 to
 *	F-NS-033, F-NS-041)
 * @cluster_size: 4096 or 65536: the piece size depends on it
 * @buf: room for 16 + REFS_MKFS_UPCASE_LEN bytes: the text, the count and
 *	the table as u16 little-endian
 * @buflen: its size
 * @rows: room for 387 rows
 * @n: receives the row count: 387 at 4 KiB, 27 at 64 KiB
 *
 * Row 0 is the ASCII text "Upcase Table", row 1 the entry count 0x10000,
 * rows 2 and up the 131,072-byte table in pieces of 341 bytes (385 rows,
 * the last piece 128 bytes) or 5,461 bytes (25 rows, the last 8). The rows
 * do not depend on the version.
 *
 * Return: 0, -EINVAL for another cluster size, -ENOSPC for a short @buf,
 * -ENOMEM.
 */
int refs_mkfs_rows_upcase(u32 cluster_size, u8 *buf, size_t buflen,
			  struct refs_mkfs_row *rows, u32 *n)
{
	u8 *tbl = buf + 16;
	u32 piece, off, k = 2, c;
	u16 *map;

	if (cluster_size != 4096 && cluster_size != 65536)
		return -EINVAL;
	if (buflen < 16 + REFS_MKFS_UPCASE_LEN)
		return -ENOSPC;
	map = malloc(0x10000 * sizeof(*map));
	if (!map)
		return -ENOMEM;
	refs_mkfs_upcase_map(map);
	for (c = 0; c < 0x10000; c++)
		refs_put_le16(tbl + 2 * c, map[c]);
	free(map);
	piece = cluster_size == 4096 ? 341 : 5461;
	row_key32(&rows[0], 0);
	memcpy(buf, "Upcase Table", 12);
	rows[0].val = buf;
	rows[0].vlen = 12;
	row_key32(&rows[1], 1);
	refs_put_le32(buf + 12, 0x10000);
	rows[1].val = buf + 12;
	rows[1].vlen = 4;
	for (off = 0; off < REFS_MKFS_UPCASE_LEN; off += piece, k++) {
		u32 l = REFS_MKFS_UPCASE_LEN - off < piece ?
			REFS_MKFS_UPCASE_LEN - off : piece;

		row_key32(&rows[k], k);
		rows[k].val = tbl + off;
		rows[k].vlen = l;
	}
	*n = k;
	return 0;
}

/**
 * refs_mkfs_sd_hash() - the security descriptor hash (F-WR-044)
 * @sd: the self-relative descriptor
 * @len: its length, a multiple of 4
 *
 * Start at 0; for every u32: rotate left by 3 and add the word.
 *
 * Return: the hash.
 */
u32 refs_mkfs_sd_hash(const u8 *sd, u32 len)
{
	u32 h = 0, i;

	for (i = 0; i + 4 <= len; i += 4)
		h = ((h << 3) | (h >> 29)) + refs_le32(sd + i);
	return h;
}

/*
 * F-WR-106: the two descriptors of object 0x530 at format (Server 2019,
 * 2022, 2025), well-known SIDs only. Row A (hash 0x20902505, 112-byte row):
 * O:BAG:SYD:(A;;FA;;;SY)(A;;FA;;;BA). Row B (hash 0xC1C574AC, 224-byte row):
 * O:BAG:SYD:(A;OICI;FA;;;BA)(A;OICI;FA;;;SY)(A;OICIIO;GA;;;CO)
 * (A;OICI;0x1200a9;;;BU)(A;CI;0x4;;;BU)(A;OICI;0x2;;;BU)(A;OICI;0x1200a9;;;WD).
 * The bytes of the fact, without the 12-byte row header.
 */
static const u8 sd_row_a[100] = {
	0x01, 0x00, 0x04, 0x80, 0x48, 0x00, 0x00, 0x00,
	0x58, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x14, 0x00, 0x00, 0x00, 0x02, 0x00, 0x34, 0x00,
	0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x14, 0x00,
	0xff, 0x01, 0x1f, 0x00, 0x01, 0x01, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x18, 0x00, 0xff, 0x01, 0x1f, 0x00,
	0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
	0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
	0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
	0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
	0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
	0x12, 0x00, 0x00, 0x00,
};

static const u8 sd_row_b[212] = {
	0x01, 0x00, 0x04, 0x80, 0xb8, 0x00, 0x00, 0x00,
	0xc8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x14, 0x00, 0x00, 0x00, 0x02, 0x00, 0xa4, 0x00,
	0x07, 0x00, 0x00, 0x00, 0x00, 0x03, 0x18, 0x00,
	0xff, 0x01, 0x1f, 0x00, 0x01, 0x02, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00,
	0x20, 0x02, 0x00, 0x00, 0x00, 0x03, 0x14, 0x00,
	0xff, 0x01, 0x1f, 0x00, 0x01, 0x01, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
	0x00, 0x0b, 0x14, 0x00, 0x00, 0x00, 0x00, 0x10,
	0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x03, 0x18, 0x00,
	0xa9, 0x00, 0x12, 0x00, 0x01, 0x02, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00,
	0x21, 0x02, 0x00, 0x00, 0x00, 0x02, 0x18, 0x00,
	0x04, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00,
	0x21, 0x02, 0x00, 0x00, 0x00, 0x03, 0x18, 0x00,
	0x02, 0x00, 0x00, 0x00, 0x01, 0x02, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x05, 0x20, 0x00, 0x00, 0x00,
	0x21, 0x02, 0x00, 0x00, 0x00, 0x03, 0x14, 0x00,
	0xa9, 0x00, 0x12, 0x00, 0x01, 0x01, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
	0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
	0x20, 0x00, 0x00, 0x00, 0x20, 0x02, 0x00, 0x00,
	0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05,
	0x12, 0x00, 0x00, 0x00,
};

/*
 * F-WR-127: the root folder's descriptor Windows 10 1703 and 1709 (3.2,
 * 3.3) write, hash 0x487E2D1B, 220-byte row: owner Administrators, group
 * SYSTEM, control 0x8004, DACL at 0x14 of 0xA0 bytes, owner at 0xB4, group
 * at 0xC4, seven allow ACEs in this order
 * (O:BAG:SYD:(A;OICI;FA;;;BA)(A;;FA;;;SY)(A;OICIIO;GA;;;SY)(A;;0x1301bf;;;AU)
 * (A;OICIIO;0xe0010000;;;AU)(A;;0x1200a9;;;BU)(A;OICIIO;0xa0000000;;;BU)),
 * built here from the list and checked against the hash
 */
#define SD_CLIENT_HASH	0x487E2D1BU
#define SD_CLIENT_LEN	0xD0
#define ACE_OICI	0x03
#define ACE_OICIIO	0x0B

enum wk_sid { SID_BA, SID_SY, SID_AU, SID_BU };

static u32 put_sid(u8 *p, enum wk_sid s)
{
	/* S-1-5-32-544, S-1-5-18, S-1-5-11, S-1-5-32-545 */
	static const u32 sub[4][2] = { { 32, 544 }, { 18, 0 }, { 11, 0 },
				       { 32, 545 } };
	u32 n = sub[s][1] ? 2 : 1, i;

	p[0] = 1;
	p[1] = (u8)n;
	memset(p + 2, 0, 5);
	p[7] = 5;
	for (i = 0; i < n; i++)
		refs_put_le32(p + 8 + 4 * i, sub[s][i]);
	return 8 + 4 * n;
}

static void sd_client(u8 *sd)
{
	static const struct {
		u8 flags;
		u32 mask;
		enum wk_sid sid;
	} aces[7] = {
		{ ACE_OICI, 0x1F01FF, SID_BA },
		{ 0, 0x1F01FF, SID_SY },
		{ ACE_OICIIO, 0x10000000, SID_SY },
		{ 0, 0x1301BF, SID_AU },
		{ ACE_OICIIO, 0xE0010000, SID_AU },
		{ 0, 0x1200A9, SID_BU },
		{ ACE_OICIIO, 0xA0000000, SID_BU },
	};
	u32 off = 0x14 + 8, i;

	memset(sd, 0, SD_CLIENT_LEN);
	sd[0] = 1;
	refs_put_le16(sd + 2, 0x8004);
	refs_put_le32(sd + 4, 0xB4);
	refs_put_le32(sd + 8, 0xC4);
	refs_put_le32(sd + 16, 0x14);
	sd[0x14] = 2;
	refs_put_le16(sd + 0x14 + 2, 0xA0);
	refs_put_le16(sd + 0x14 + 4, ARRAY_SIZE(aces));
	for (i = 0; i < ARRAY_SIZE(aces); i++) {
		u32 sl = put_sid(sd + off + 8, aces[i].sid);

		sd[off] = 0;
		sd[off + 1] = aces[i].flags;
		refs_put_le16(sd + off + 2, 8 + sl);
		refs_put_le32(sd + off + 4, aces[i].mask);
		off += 8 + sl;
	}
	put_sid(sd + 0xB4, SID_BA);
	put_sid(sd + 0xC4, SID_SY);
}

/**
 * refs_mkfs_root_sd_hash() - the hash of the root folder's descriptor row
 * @minor: the version
 *
 * The descriptor follows the Windows edition (F-WR-089, F-WR-127): the
 * client editions of 3.2 and 3.3 write 0x487E2D1B, the servers 0xC1C574AC.
 *
 * Return: the hash.
 */
u32 refs_mkfs_root_sd_hash(u32 minor)
{
	return minor == 2 || minor == 3 ? SD_CLIENT_HASH : REFS_MKFS_SD_HASH_B;
}

/**
 * refs_mkfs_rows_security() - the two rows of object 0x530 (F-WR-044,
 *	F-WR-106)
 * @buf: room for 336 bytes
 * @buflen: its size
 * @rows: receives two rows
 *
 * Key: u32 row length, u32 0, u32 index 1, u32 hash. Value: u32 hash, u32
 * index, u32 row length (this header included), the descriptor. Row A
 * (0x70 bytes) first, then row B (0xE0): the order of the key words.
 *
 * Return: 0, -ENOSPC.
 */
int refs_mkfs_rows_security(u8 *buf, size_t buflen, struct refs_mkfs_row *rows)
{
	return refs_mkfs_rows_security_ver(4, buf, buflen, rows);
}

/**
 * refs_mkfs_rows_security_ver() - the two rows of object 0x530 of a version
 * @minor: the version: row B on the servers' versions, the client row of
 *	F-WR-127 on 3.2 and 3.3 (refs_mkfs_root_sd_hash())
 * @buf: room for 336 bytes
 * @buflen: its size
 * @rows: receives two rows
 *
 * Return: 0, -ENOSPC, -EINVAL when the client descriptor does not hash to
 * 0x487E2D1B (a typing slip never reaches a disk).
 */
int refs_mkfs_rows_security_ver(u32 minor, u8 *buf, size_t buflen,
				struct refs_mkfs_row *rows)
{
	u8 client[SD_CLIENT_LEN];
	struct {
		const u8 *sd;
		u32 len;
	} sds[2] = {
		{ sd_row_a, sizeof(sd_row_a) },
		{ sd_row_b, sizeof(sd_row_b) },
	};
	size_t used = 0;
	int i;

	if (buflen < 336)
		return -ENOSPC;
	if (refs_mkfs_root_sd_hash(minor) == SD_CLIENT_HASH) {
		sd_client(client);
		if (refs_mkfs_sd_hash(client, sizeof(client)) != SD_CLIENT_HASH)
			return -EINVAL;
		sds[1].sd = client;
		sds[1].len = sizeof(client);
	}
	for (i = 0; i < 2; i++) {
		u32 rl = sds[i].len + 12;
		u32 h = refs_mkfs_sd_hash(sds[i].sd, sds[i].len);

		memset(rows[i].key, 0, sizeof(rows[i].key));
		refs_put_le32(rows[i].key, rl);
		refs_put_le32(rows[i].key + 8, REFS_MKFS_SD_INDEX);
		refs_put_le32(rows[i].key + 12, h);
		rows[i].klen = 16;
		refs_put_le32(buf + used, h);
		refs_put_le32(buf + used + 4, REFS_MKFS_SD_INDEX);
		refs_put_le32(buf + used + 8, rl);
		memcpy(buf + used + 12, sds[i].sd, sds[i].len);
		rows[i].val = buf + used;
		rows[i].vlen = rl;
		used += rl;
	}
	return 0;
}

/* ---- the container table roots (F-CONT-019) ---- */

/**
 * refs_mkfs_cont_area() - the root area of container table roots 7 and 8
 * @minor: 4, 7 or 14
 * @cluster_size: 4096 or 65536
 * @highest_id: the highest container ID (the row count + 1 at format)
 * @area: receives @len bytes
 * @len: the area's length, at least 0xC8
 *
 * The 0xC8-byte data block at root area +0x28 (the start of this area),
 * u64 words: +0x00 the highest container ID (refsutil sizes its cluster
 * map from it); +0x08 0x7FFFFFFFFF00 at 4 KiB, 0x7FFFFFFFFFF00 at 64 KiB;
 * +0x10 0x8000/0x800 on 3.4, 0x4000/0x400 on 3.7, 0x14000/0x1400 on 3.14
 * (4/64 KiB); +0x20 4 on 3.14; +0x28 7 on 3.4, 0xF on 3.7 and 3.14; on
 * 3.14 +0x58 1, +0x78 0x1400069780, +0x80 0x258; everything else 0. The
 * same in both roots.
 */
void refs_mkfs_cont_area(u32 minor, u32 cluster_size, u64 highest_id, u8 *area,
			 u32 len)
{
	bool big = cluster_size == 65536;

	memset(area, 0, len);
	if (len < 0xC8)
		return;
	refs_put_le64(area + 0x00, highest_id);
	refs_put_le64(area + 0x08, big ? 0x7FFFFFFFFFF00ULL : 0x7FFFFFFFFF00ULL);
	refs_put_le64(area + 0x10, minor == 4 ? (big ? 0x800 : 0x8000) :
				   minor == 7 ? (big ? 0x400 : 0x4000) :
				   (big ? 0x1400 : 0x14000));
	refs_put_le64(area + 0x28, minor == 4 ? 7 : 0xF);
	if (minor == 14) {
		refs_put_le64(area + 0x20, 4);
		refs_put_le64(area + 0x58, 1);
		refs_put_le64(area + 0x78, 0x1400069780ULL);
		refs_put_le64(area + 0x80, 0x258);
	}
}

/* ---- the integrity state table (F-WR-112) ---- */

/**
 * refs_mkfs_row_integrity() - the one row of global root 11 at format
 * @clusters: the volume's length in clusters (whole containers)
 * @val: receives REFS_MKFS_INTEGRITY_LEN bytes; the first 16 are the key
 *
 * The allocator row form of F-WR-016 for the whole volume, all free:
 * key u64 0 and u64 the length; value the key, then +0x10 u16
 * min(length, 0xFFFF), +0x12 u16 2 (whole range, no bitmap), +0x14 u8 0,
 * +0x15 u8 1, +0x16 u16 0. The same on 3.4, 3.7 and 3.14. On 3.4 at
 * 40 GiB Windows writes three rows (a bitmap row for one container of
 * metadata pages); where that starts above 10 GiB is H (F-WR-112), so the
 * one-row form is written at every size (an open question).
 */
void refs_mkfs_row_integrity(u64 clusters, u8 *val)
{
	memset(val, 0, REFS_MKFS_INTEGRITY_LEN);
	refs_put_le64(val + 0x08, clusters);
	refs_put_le16(val + 0x10, clusters < 0xFFFF ? clusters : 0xFFFF);
	refs_put_le16(val + 0x12, 2);
	val[0x15] = 1;
}

/* ---- the schema table (F-WR-109) ---- */

/* +0x40: all-ones, or C: 0x1000 at 4 KiB clusters and 0x4000 at 64 KiB */
#define SR_ONES		1
#define SR_C		2

/**
 * struct schema_row - the per-row words of a schema row (F-WR-109)
 * @id: the schema ID: the key and +0x24 and +0x28
 * @w1c: +0x1C
 * @w20: +0x20, the root selector
 * @w2c: +0x2C
 * @w30_4k: +0x30, the new embedded root size, at 4 KiB clusters
 * @w30_64k: the same at 64 KiB clusters
 * @w34: +0x34, the area length
 * @w38: +0x38
 * @w40: +0x40: SR_ONES or SR_C
 * @w44: +0x44, the property bits
 */
struct schema_row {
	u32 id, w1c, w20, w2c, w30_4k, w30_64k, w34, w38, w40, w44;
};

/* The rows of F-WR-109, one table per version, in key order */
static const struct schema_row schema_34[] = {
	{ 0x0004, 0x1, 0x0, 0xFFFFFFFF, 0x0, 0x0, 0x0, 0x0, SR_ONES, 0x0 },
	{ 0x0006, 0x3, 0xe020, 0xFFFFFFFF, 0x0, 0x0, 0x200, 0x0, SR_C, 0x32 },
	{ 0x0110, 0x9, 0x1, 0, 0x190, 0x190, 0x80, 0x0, SR_C, 0x1 },
	{ 0x0120, 0xb, 0x1, 0, 0x160, 0x160, 0x60, 0x0, SR_C, 0xe },
	{ 0x0130, 0x9, 0x1, 0, 0x0, 0x0, 0x40, 0x0, SR_C, 0x0 },
	{ 0x0140, 0x1, 0x1, 0, 0x0, 0x0, 0xc0, 0x0, SR_C, 0x81 },
	{ 0x0150, 0x1, 0x1, 0, 0x0, 0x0, 0xc0, 0x200, SR_C, 0x0 },
	{ 0x0160, 0x9, 0x1, 0, 0x0, 0x0, 0xc0, 0x0, SR_C, 0x0 },
	{ 0x0170, 0x9, 0x1, 0, 0x190, 0x190, 0x80, 0x0, SR_C, 0x9 },
	{ 0x0180, 0x9, 0x1, 0, 0x280, 0x280, 0x80, 0x0, SR_C, 0x1 },
	{ 0x0190, 0x9, 0x1, 0, 0x280, 0x280, 0x80, 0x0, SR_C, 0x9 },
	{ 0x01a0, 0xb, 0x1, 0, 0x178, 0x178, 0x60, 0x0, SR_C, 0xe },
	{ 0xe010, 0x3, 0xe010, 0xFFFFFFFF, 0x0, 0x0, 0x200, 0x0, SR_C, 0x32 },
	{ 0xe030, 0x6, 0x0, 0xFFFFFFFF, 0x0, 0x0, 0x200, 0x0, SR_C, 0x0 },
	{ 0xe040, 0x8, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x0 },
	{ 0xe050, 0xb, 0x0, 0, 0x100, 0x100, 0x48, 0x0, SR_C, 0x6 },
	{ 0xe060, 0x2, 0x0, 0, 0xd98, 0xd998, 0xc8, 0x0, SR_C, 0x0 },
	{ 0xe070, 0x3, 0x0, 0, 0x0, 0x0, 0x0, 0x0, SR_ONES, 0x0 },
	{ 0xe080, 0x3, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0xc2 },
	{ 0xe090, 0x2, 0x0, 0, 0x100, 0x100, 0x48, 0x100, SR_C, 0x0 },
	{ 0xe0b0, 0x3, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x42 },
	{ 0xe0c0, 0xa, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x500 },
	{ 0xe0d0, 0x6, 0x0, 0, 0x0, 0x0, 0xc0, 0x0, SR_C, 0x0 },
	{ 0xe0e0, 0x9, 0x1, 0, 0x190, 0x190, 0x80, 0x0, SR_C, 0x1 },
	{ 0xe0f0, 0xb, 0x1, 0, 0x160, 0x160, 0x60, 0x0, SR_C, 0xe },
	{ 0xe100, 0xa, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x200 },
	{ 0xe110, 0x1, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x80 },
};

static const struct schema_row schema_37[] = {
	{ 0x0004, 0x1, 0x0, 0xFFFFFFFF, 0x0, 0x0, 0x0, 0x0, SR_ONES, 0x0 },
	{ 0x0006, 0x3, 0xe020, 0xFFFFFFFF, 0x0, 0x0, 0x200, 0x0, SR_C, 0x32 },
	{ 0x0110, 0x9, 0x1, 0, 0x190, 0x190, 0x80, 0x0, SR_C, 0x1 },
	{ 0x0120, 0xb, 0x1, 0, 0x160, 0x160, 0x60, 0x0, SR_C, 0xe },
	{ 0x0130, 0x9, 0x1, 0, 0x0, 0x0, 0x40, 0x0, SR_C, 0x0 },
	{ 0x0140, 0x1, 0x1, 0, 0x0, 0x0, 0xc0, 0x0, SR_C, 0x81 },
	{ 0x0150, 0x1, 0x1, 0, 0x0, 0x0, 0xc0, 0x200, SR_C, 0x0 },
	{ 0x0160, 0x9, 0x1, 0, 0x0, 0x0, 0xc0, 0x0, SR_C, 0x0 },
	{ 0x0170, 0x9, 0x1, 0, 0x190, 0x190, 0x80, 0x0, SR_C, 0x9 },
	{ 0x0180, 0x9, 0x1, 0, 0x280, 0x280, 0x80, 0x0, SR_C, 0x1 },
	{ 0x0190, 0x9, 0x1, 0, 0x280, 0x280, 0x80, 0x0, SR_C, 0x9 },
	{ 0x01a0, 0xb, 0x1, 0, 0x178, 0x178, 0x60, 0x0, SR_C, 0xe },
	{ 0x01b0, 0x9, 0x1, 0, 0x320, 0x320, 0x80, 0x0, SR_C, 0x1 },
	{ 0x01c0, 0xf, 0x1, 0, 0x320, 0x320, 0x80, 0x0, SR_C, 0x1 },
	{ 0x01d0, 0xf, 0x1, 0, 0x280, 0x280, 0x80, 0x0, SR_C, 0x9 },
	{ 0xe010, 0x3, 0xe010, 0xFFFFFFFF, 0x0, 0x0, 0x200, 0x0, SR_C, 0x32 },
	{ 0xe030, 0x6, 0x0, 0xFFFFFFFF, 0x0, 0x0, 0x200, 0x0, SR_C, 0x0 },
	{ 0xe040, 0x8, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x0 },
	{ 0xe050, 0xb, 0x0, 0, 0x100, 0x100, 0x48, 0x0, SR_C, 0x6 },
	{ 0xe060, 0x2, 0x0, 0, 0xd98, 0xd998, 0xc8, 0x0, SR_C, 0x0 },
	{ 0xe070, 0x3, 0x0, 0, 0x0, 0x0, 0x0, 0x0, SR_ONES, 0x0 },
	{ 0xe080, 0x3, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0xc2 },
	{ 0xe090, 0x2, 0x0, 0, 0x0, 0x0, 0x48, 0x0, SR_C, 0x0 },
	{ 0xe0b0, 0x3, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x42 },
	{ 0xe0c0, 0xa, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x500 },
	{ 0xe0d0, 0x6, 0x0, 0, 0x0, 0x0, 0xc0, 0x0, SR_C, 0x0 },
	{ 0xe0e0, 0x9, 0x1, 0, 0x190, 0x190, 0x80, 0x0, SR_C, 0x1 },
	{ 0xe0f0, 0xb, 0x1, 0, 0x160, 0x160, 0x60, 0x0, SR_C, 0xe },
	{ 0xe100, 0xa, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x200 },
	{ 0xe110, 0x1, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x80 },
};

static const struct schema_row schema_314[] = {
	{ 0x0110, 0x9, 0x1, 0, 0x190, 0x190, 0x80, 0x0, SR_C, 0x1 },
	{ 0x0120, 0xb, 0x1, 0, 0x160, 0x160, 0x60, 0x0, SR_C, 0xe },
	{ 0x0130, 0x9, 0x1, 0, 0x0, 0x0, 0x40, 0x0, SR_C, 0x0 },
	{ 0x0140, 0x1, 0x1, 0, 0x0, 0x0, 0xc0, 0x0, SR_C, 0x81 },
	{ 0x0150, 0x1, 0x1, 0, 0x0, 0x0, 0xc0, 0x0, SR_C, 0x0 },
	{ 0x0160, 0x9, 0x1, 0, 0x0, 0x0, 0xc0, 0x0, SR_C, 0x0 },
	{ 0x0170, 0x9, 0x1, 0, 0x190, 0x190, 0x80, 0x0, SR_C, 0x9 },
	{ 0x0180, 0x9, 0x1, 0, 0x280, 0x280, 0x80, 0x0, SR_C, 0x1 },
	{ 0x0190, 0x9, 0x1, 0, 0x280, 0x280, 0x80, 0x0, SR_C, 0x9 },
	{ 0x01a0, 0xb, 0x1, 0, 0x178, 0x178, 0x60, 0x0, SR_C, 0xe },
	{ 0x01b0, 0x9, 0x1, 0, 0x320, 0x320, 0x80, 0x0, SR_C, 0x1 },
	{ 0x01c0, 0xf, 0x1, 0, 0x320, 0x320, 0x80, 0x0, SR_C, 0x1 },
	{ 0x01d0, 0xf, 0x1, 0, 0x280, 0x280, 0x80, 0x0, SR_C, 0x9 },
	{ 0x01e0, 0xf, 0x1, 0, 0x320, 0x320, 0x80, 0x0, SR_C, 0x1001 },
	{ 0x01f0, 0xf, 0x1, 0, 0x280, 0x280, 0x80, 0x0, SR_C, 0x1001 },
	{ 0x0200, 0xb, 0x1, 0, 0x178, 0x178, 0x60, 0x0, SR_C, 0x100e },
	{ 0xe010, 0x3, 0xe010, 0xFFFFFFFF, 0x0, 0x0, 0x200, 0x0, SR_C, 0x32 },
	{ 0xe030, 0x6, 0x0, 0xFFFFFFFF, 0x0, 0x0, 0x200, 0x0, SR_C, 0x0 },
	{ 0xe040, 0x8, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x0 },
	{ 0xe060, 0x2, 0x0, 0, 0x0, 0x0, 0xc8, 0x0, SR_C, 0x0 },
	{ 0xe080, 0x3, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x42 },
	{ 0xe090, 0x2, 0x0, 0, 0x0, 0x0, 0x48, 0x0, SR_C, 0x0 },
	{ 0xe0b0, 0x3, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x42 },
	{ 0xe0c0, 0xa, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x500 },
	{ 0xe0d0, 0x6, 0x0, 0, 0x0, 0x0, 0xc0, 0x0, SR_C, 0x0 },
	{ 0xe100, 0xa, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x200 },
	{ 0xe110, 0x1, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x80000000 },
	{ 0xe120, 0x10, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x0 },
	{ 0xe130, 0x11, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x0 },
	{ 0xe140, 0x2, 0x0, 0, 0x0, 0x0, 0x200, 0x0, SR_C, 0x81 },
};

#define SCHEMA_VAL_LEN	0x50

/**
 * refs_mkfs_rows_schema() - the rows of the schema table (global roots 3 and
 *	9) of a fresh volume (F-WR-109)
 * @minor: 4, 7 or 14
 * @cluster_size: 4096 or 65536
 * @buf: room for REFS_MKFS_SCHEMA_MAX values of 80 bytes
 * @buflen: its size
 * @rows: room for REFS_MKFS_SCHEMA_MAX rows
 * @n: receives their number: 27 on 3.3 and 3.4, 24 on 3.1 and 3.2, 30 on
 *	3.7 and 3.14
 *
 * Key: the u32 schema ID. Value: 20 u32 words; the same in every row:
 * +0x00 0x50, +0x04 0x18, +0x08 to +0x14 0, +0x18 0x38, +0x24 and +0x28 the
 * schema ID, +0x3C the metadata page size (0x4000 at 4 KiB, 0x10000 at
 * 64 KiB), +0x48 1, +0x4C 0x4B; the per-row words from the tables.
 *
 * Return: 0, -EINVAL for an unknown version or cluster size, -ENOSPC.
 */
int refs_mkfs_rows_schema(u32 minor, u32 cluster_size, u8 *buf, size_t buflen,
			  struct refs_mkfs_row *rows, u32 *n)
{
	const struct schema_row *t;
	bool big = cluster_size == 65536;
	u32 cnt, i, k;

	if (cluster_size != 4096 && cluster_size != 65536)
		return -EINVAL;
	switch (minor) {
	case 1:
	case 2:
	case 3:
	case 4:
		/* 3.3 = 3.4; 3.1, 3.2 without 0x180, 0x190, 0x1A0 (F-WR-127) */
		t = schema_34;
		cnt = ARRAY_SIZE(schema_34);
		break;
	case 7:
		t = schema_37;
		cnt = ARRAY_SIZE(schema_37);
		break;
	case 14:
		t = schema_314;
		cnt = ARRAY_SIZE(schema_314);
		break;
	default:
		return -EINVAL;
	}
	if (cnt > REFS_MKFS_SCHEMA_MAX || buflen < (size_t)cnt * SCHEMA_VAL_LEN)
		return -ENOSPC;
	for (i = 0, k = 0; i < cnt; i++) {
		u8 *v = buf + (size_t)k * SCHEMA_VAL_LEN;

		if ((minor == 1 || minor == 2) &&
		    (t[i].id == 0x180 || t[i].id == 0x190 || t[i].id == 0x1A0))
			continue;

		memset(v, 0, SCHEMA_VAL_LEN);
		refs_put_le32(v + 0x00, SCHEMA_VAL_LEN);
		refs_put_le32(v + 0x04, 0x18);
		refs_put_le32(v + 0x18, 0x38);
		refs_put_le32(v + 0x1C, t[i].w1c);
		refs_put_le32(v + 0x20, t[i].w20);
		refs_put_le32(v + 0x24, t[i].id);
		refs_put_le32(v + 0x28, t[i].id);
		refs_put_le32(v + 0x2C, t[i].w2c);
		refs_put_le32(v + 0x30, big ? t[i].w30_64k : t[i].w30_4k);
		refs_put_le32(v + 0x34, t[i].w34);
		refs_put_le32(v + 0x38, t[i].w38);
		refs_put_le32(v + 0x3C, big ? 0x10000 : 0x4000);
		refs_put_le32(v + 0x40, t[i].w40 == SR_ONES ? 0xFFFFFFFF :
			      big ? 0x4000 : 0x1000);
		refs_put_le32(v + 0x44, t[i].w44);
		refs_put_le32(v + 0x48, 1);
		refs_put_le32(v + 0x4C, 0x4B);
		row_key32(&rows[k], t[i].id);
		rows[k].val = v;
		rows[k].vlen = SCHEMA_VAL_LEN;
		k++;
	}
	*n = k;
	return 0;
}

/* ---- the log control blocks ---- */

/* The block, its builder and checksum: the core's (refs_mlog.c) */
#define CTL_BLOCK	REFS_MLOG_BLOCK
/* Generation of both control areas at format (F-LOG-009) */
#define CTL_GENERATION	2

/*
 * F-LOG-009 at format: the write sequence of the first and the second
 * control block (odd in the first), and area +0x44 (the sequence on 3.4
 * and 3.7, 0x1C / 0x1D on 3.14)
 */
static const struct {
	u32 minor;
	u64 seq[2];
	u32 w44[2];
} ctl_fmt[] = {
	{ 4, { 0xF, 0xE }, { 0xF, 0xE } },
	{ 7, { 0x11, 0x10 }, { 0x11, 0x10 } },
	{ 14, { 0x15, 0x16 }, { 0x1C, 0x1D } },
};

/**
 * refs_mkfs_log_csum() - the checksum of a log block (F-LOG-008)
 * @blk: the 4 KiB block with the checksum field (+0x80) taken as zero
 * @len: its length, a multiple of 4096
 *
 * For each 4 KiB chunk: start from the previous result rotated left by
 * one bit (0 for the first), XOR in every little-endian u64 of the chunk,
 * fold to 32 bits by XOR-ing the halves.
 *
 * Return: the checksum.
 */
u32 refs_mkfs_log_csum(const u8 *blk, size_t len)
{
	return refs_mlog_csum(blk, len);
}

/**
 * refs_mkfs_ctl_fill() - the content of both control blocks of a new log
 * @minor: 4, 7 or 14
 * @al: the layout
 * @guid: the new log GUID (F-WR-071)
 * @volsig: the volume signature (page header +0x0C, F-BTREE-004), which is
 *	+0x04 of every log block (F-LOG-003)
 * @c: receives the first and the second block's content
 *
 * The sequences, +0x44 and the generation of F-LOG-009 at format; the
 * log start LSN (+0x18) is the log position of the checkpoints.
 *
 * Return: 0, -EINVAL for an unknown version.
 */
int refs_mkfs_ctl_fill(u32 minor, const struct refs_alloc_layout *al,
		       const u8 guid[16], u32 volsig, struct refs_mkfs_ctl c[2])
{
	const struct refs_mkfs_content *ct = refs_mkfs_content_get(minor);
	size_t k;
	int i;

	for (k = 0; k < ARRAY_SIZE(ctl_fmt) && ctl_fmt[k].minor != minor; k++)
		;
	if (!ct || k == ARRAY_SIZE(ctl_fmt))
		return -EINVAL;
	for (i = 0; i < 2; i++) {
		memset(&c[i], 0, sizeof(c[i]));
		c[i].seq = ctl_fmt[k].seq[i];
		c[i].w44 = ctl_fmt[k].w44[i];
		/* clusters times cluster size / 4096 (F-LOG-009) */
		c[i].log_start = al->log_start * (al->cluster_size / CTL_BLOCK);
		c[i].log_end = al->log_end * (al->cluster_size / CTL_BLOCK);
		c[i].lsn = ct->log_pos;
		memcpy(c[i].guid, guid, 16);
		c[i].generation = CTL_GENERATION;
		c[i].volsig = volsig;
	}
	return 0;
}

/**
 * refs_mkfs_ctl_build() - one control block as 4 KiB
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
int refs_mkfs_ctl_build(u32 minor, const struct refs_mkfs_ctl *c, u8 *blk)
{
	struct refs_mlog_ctl m = {
		.seq = c->seq, .w44 = c->w44, .log_start = c->log_start,
		.log_end = c->log_end, .lsn = c->lsn,
		.generation = c->generation, .volsig = c->volsig,
	};

	memcpy(m.guid, c->guid, sizeof(m.guid));
	return refs_mlog_ctl_build(minor, &m, blk);
}
