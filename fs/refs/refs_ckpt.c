// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_ckpt.c - checkpoint checks, the choice of a copy and the root list
 * (spec 003 FR-030 to FR-032).
 */
#include "refs_ckpt.h"
#include "refs_le.h"
#include "refs_util.h"

/* Global table roots by index (F-CKPT-029 to F-CKPT-042) */
const struct refs_global_root refs_global_roots[REFS_CKPT_ROOT_COUNT] = {
	{ 0x02, 0xE030, false },	/* 0: object table */
	{ 0x21, 0xE010, false },	/* 1: allocator (medium) */
	{ 0x20, 0xE010, false },	/* 2: allocator (container) */
	{ 0x01, 0xE060, false },	/* 3: schema table */
	{ 0x03, 0xE040, false },	/* 4: parent-child table */
	{ 0x04, 0xE030, false },	/* 5: object table, second copy */
	{ 0x05, 0xE0B0, false },	/* 6: block reference counts */
	{ 0x0B, 0xE0C0, true },		/* 7: container table */
	{ 0x0C, 0xE0C0, true },		/* 8: container table, second copy */
	{ 0x06, 0xE060, false },	/* 9: schema table, second copy */
	{ 0x0E, 0xE100, false },	/* 10: container index */
	{ 0x0F, 0xE080, false },	/* 11: integrity state */
	{ 0x22, 0xE010, true },		/* 12: allocator (small) */
};

/*
 * ReFS 1.x (F-V1X-010): six roots by position, all addressed by block
 * number (no containers, F-V1X-004); only the object table is needed to
 * read files, the parent-child table (root 5) never is
 */
const struct refs_global_root refs_global_roots_v1x[REFS_V1X_ROOT_COUNT] = {
	{ 0x02, 0xE030, true },		/* 0: object table */
	{ 0x0E, 0xE010, true },		/* 1: allocator */
	{ 0x0D, 0xE010, true },		/* 2: allocator */
	{ 0x0C, 0xE010, true },		/* 3: allocator */
	{ 0x01, 0xE060, true },		/* 4: schema table */
	{ 0x03, 0xE040, true },		/* 5: parent-child table */
};

/*
 * ReFS 1.x (spec 016 T003; F-V1X-009, F-V1X-028, F-V1X-032, F-V1X-040): a
 * 16 KiB block, the 3.x layout 0x20 bytes earlier with no flags word.
 * Counts when the block holds its own number, the self reference (0x18
 * bytes at +0x38/+0x3C) verifies with CRC-64 (F-V1X-030), the root count
 * is 6 to block size / 4 (the first six are used), every root offset is
 * at least 0x60 + 4 x count, a multiple of 8, with its reference inside,
 * and a payload with a length lies inside, after the root list. The format
 * u16 at +0x30 may not exceed 1; the version must be 1.1 or 1.2 on either
 * VBR version (a newer Windows writes 1.2 checkpoints on 1.1 volumes); the
 * header clock (+0x08) is not checked (F-V1X-032). No payload (offset or
 * length 0) marks a volume not shut down cleanly (F-V1X-028).
 */
static int ckpt_parse_v1x(const u8 *buf, const struct refs_vbr *v, u64 block,
			  struct refs_ckpt *ck)
{
	u32 size = v->page_size, ref_off, count, base, off, pl_off, pl_len, i;
	struct refs_pageref self;
	int ret;

	if (refs_le64(buf + REFS_V1X_HDR_BLOCK_OFF) != block)
		return -REFS_EFSCORRUPTED;
	memset(ck, 0, sizeof(*ck));
	ck->lcn = block;
	ck->clock = refs_le64(buf + REFS_V1X_CKPT_CLOCK_OFF);
	ck->ref_size = refs_le32(buf + REFS_V1X_CKPT_REF_SIZE_OFF);
	ref_off = refs_le32(buf + REFS_V1X_CKPT_SELF_REF_OFF);
	if (ck->ref_size != REFS_V1X_REF_SIZE ||
	    ref_off < REFS_V1X_CKPT_ROOT_LIST_OFF ||
	    !refs_in_bounds(size, ref_off, ck->ref_size))
		return -REFS_EFSCORRUPTED;
	ret = refs_pageref_parse(buf + ref_off, size - ref_off, ck->ref_size, 0,
				 &self);
	if (ret)
		return ret;
	self.csum_type = REFS_CSUM_CRC64;	/* always, F-V1X-030 */
	if (self.digest_len != 8)
		return -REFS_EFSCORRUPTED;
	ret = refs_self_csum_verify(buf, size, ref_off, ck->ref_size, &self);
	if (ret)
		return ret;

	ck->fmt_major = refs_le16(buf + REFS_V1X_CKPT_FMT_OFF);
	ck->major = refs_le16(buf + REFS_V1X_CKPT_MAJOR_OFF);
	ck->minor = refs_le16(buf + REFS_V1X_CKPT_MINOR_OFF);
	if (ck->fmt_major > 1 || ck->major != REFS_MAJOR_V1X ||
	    (ck->minor != REFS_MINOR_V11 && ck->minor != REFS_MINOR_V12))
		return -EOPNOTSUPP;

	count = refs_le32(buf + REFS_V1X_CKPT_ROOT_COUNT_OFF);
	if (count < REFS_V1X_ROOT_COUNT || count > size / 4)
		return -REFS_EFSCORRUPTED;
	base = REFS_V1X_CKPT_ROOT_BASE + 4 * count;
	if (!refs_in_bounds(size, REFS_V1X_CKPT_ROOT_LIST_OFF, 4 * count))
		return -REFS_EFSCORRUPTED;
	for (i = 0; i < count; i++) {
		struct refs_pageref r;

		off = refs_le32(buf + REFS_V1X_CKPT_ROOT_LIST_OFF + 4 * i);
		if (off < base || off % REFS_CKPT_ROOT_ALIGN ||
		    !refs_in_bounds(size, off, ck->ref_size))
			return -REFS_EFSCORRUPTED;
		ret = refs_pageref_parse(buf + off, size - off, ck->ref_size,
					 0, &r);
		if (ret)
			return ret;
		if (i < REFS_V1X_ROOT_COUNT)
			ck->roots[i] = r;
	}
	pl_off = refs_le32(buf + REFS_V1X_CKPT_PAYLOAD_OFF);
	pl_len = refs_le32(buf + REFS_V1X_CKPT_PAYLOAD_LEN);
	if (pl_len && (pl_off < base || !refs_in_bounds(size, pl_off, pl_len)))
		return -REFS_EFSCORRUPTED;
	ck->unclean = !pl_off || !pl_len;
	/* the change journal state as on 3.x (F-V1X-048 (c)) */
	if (!ck->unclean && pl_len >= sizeof(ck->usn)) {
		for (i = 0; i < ARRAY_SIZE(ck->usn); i++)
			ck->usn[i] = refs_le64(buf + pl_off + 8 * i);
		ck->have_usn = true;
	}
	ck->nroots = REFS_V1X_ROOT_COUNT;
	ck->groots = refs_global_roots_v1x;
	return 0;
}

/*
 * Root list (F-CKPT-016, F-CKPT-020, F-CKPT-026): direct, the offsets
 * follow the root count; or indirect (flag 0x200), +0x94 and +0x98 give the
 * offset and byte length of the offset array. The driver's constraints are
 * applied as extra refusals (F-CKPT-021, F-CKPT-022). Returns the end of
 * the list in @list_end.
 */
static int parse_root_list(const u8 *buf, u32 size, struct refs_ckpt *ck,
			   unsigned int nlcns, u32 *list_end)
{
	u32 count = REFS_CKPT_ROOT_COUNT, arr_off, arr_len, off, i;
	int ret;

	if (ck->flags & REFS_CKPT_FLAG_INDIRECT) {
		if (ck->major == REFS_MAJOR && ck->minor < REFS_MINOR_INDIRECT_ROOTS)
			return -REFS_EFSCORRUPTED;
		arr_off = refs_le32(buf + REFS_CKPT_ROOT_LIST_OFF);
		arr_len = refs_le32(buf + REFS_CKPT_ROOT_ARRAY_LEN_OFF);
		if (arr_off < REFS_CKPT_ROOT_ARRAY_LEN_OFF + 4 ||
		    arr_len < 4 * count || !refs_in_bounds(size, arr_off, arr_len))
			return -REFS_EFSCORRUPTED;
		*list_end = arr_off + arr_len;
	} else {
		arr_off = REFS_CKPT_ROOT_LIST_OFF;
		*list_end = arr_off + 4 * count;
	}
	/* roots and payload start at 0xB0 + 4 x count or later (F-CKPT-021) */
	if (*list_end < REFS_CKPT_ROOT_MIN_BASE + 4 * count)
		*list_end = REFS_CKPT_ROOT_MIN_BASE + 4 * count;

	for (i = 0; i < count; i++) {
		off = refs_le32(buf + arr_off + 4 * i);
		if (off < *list_end || off % REFS_CKPT_ROOT_ALIGN ||
		    !refs_in_bounds(size, off, ck->ref_size))
			return -REFS_EFSCORRUPTED;
		ret = refs_pageref_parse(buf + off, size - off, ck->ref_size,
					 nlcns, &ck->roots[i]);
		if (ret)
			return ret;
	}
	return 0;
}

/*
 * A half-done refs-upgrade (spec 043 FR-022, the states after line 3 and
 * line 4; our own tool's state, no Windows writes it): the VBR already names
 * the step's target version while a checkpoint still has the source's
 * version and form: 3.4 under a 3.7 or 3.14 VBR, 3.7 under 3.14, 3.1 to 3.3
 * under 3.4, 3.7 or 3.14 (spec 048 T008), with the
 * source's reference size 0x68 (F-CKPT-007, F-CSUM-008). Such a checkpoint is
 * read like the source's own; the strict checker reports the state and no
 * writer takes the volume (refs_wtx_begin(), refs_wgate_mount() compare the
 * two versions). Any other mismatch stays refused (F-CKPT-005).
 */
static bool ckpt_upg_half(const struct refs_vbr *v, u16 major, u16 minor,
			  u32 ref_size)
{
	if (major != 3 || v->major != 3 || ref_size != REFS_REF_SIZE_LARGE)
		return false;
	/* spec 048: 3.1, 3.2, 3.3 under a 3.4, 3.7 or 3.14 VBR */
	if (minor >= 1 && minor <= 3)
		return v->minor == 4 || v->minor == 7 || v->minor == 14;
	return (minor == 4 && (v->minor == 7 || v->minor == 14)) ||
	       (minor == 7 && v->minor == 14);
}

/**
 * refs_ckpt_parse() - check one checkpoint copy
 * @buf: the cluster read from @lcn (v->cluster_size bytes); on 1.x the
 *	16 KiB block
 * @v: geometry and VBR version
 * @lcn: where the copy was read (a block number on 1.x)
 * @ck: result (@copy, @other_valid and @other_clock are left to the caller)
 *
 * Checks: signature and header version (F-CKPT-001, F-BTREE-002), self LCN
 * and header clock (F-CKPT-003), reference size (F-CKPT-007), self
 * reference and self checksum (F-CKPT-006, F-CKPT-018, F-CSUM-013), the
 * same version as the VBR (F-CKPT-005; the one exception is the
 * half-done refs-upgrade of ckpt_upg_half()), root count 13 (F-CKPT-015),
 * root list and roots
 * (F-CKPT-016 to F-CKPT-022), payload (F-CKPT-013, F-CKPT-014,
 * F-CKPT-023).
 *
 * Return: 0, -REFS_EFSCORRUPTED, -REFS_EFSBADCRC or -EOPNOTSUPP.
 */
int refs_ckpt_parse(const u8 *buf, const struct refs_vbr *v, u64 lcn,
		    struct refs_ckpt *ck)
{
	u32 size = v->cluster_size, ref_off, pl_off, pl_len, list_end, i;
	struct refs_pageref self;
	int ret;

	if (v->v1x)
		return ckpt_parse_v1x(buf, v, lcn, ck);

	if (memcmp(buf + REFS_HDR_SIG_OFF, REFS_SIG_CHKP, REFS_SIG_LEN) ||
	    refs_le32(buf + REFS_HDR_VERSION_OFF) != REFS_HDR_VERSION ||
	    refs_le64(buf + REFS_HDR_SELF_LCN_OFF) != lcn)
		return -REFS_EFSCORRUPTED;

	memset(ck, 0, sizeof(*ck));
	ck->lcn = lcn;
	ck->clock = refs_le64(buf + REFS_CKPT_CLOCK_OFF);
	ck->log_lsn = refs_le64(buf + REFS_CKPT_LOG_LSN_OFF);
	if (refs_le64(buf + REFS_HDR_CLOCK_OFF) != ck->clock)
		return -REFS_EFSCORRUPTED;

	ck->ref_size = refs_le32(buf + REFS_CKPT_REF_SIZE_OFF);
	if (ck->ref_size != REFS_REF_SIZE_SMALL &&
	    ck->ref_size != REFS_REF_SIZE_LARGE)
		return -REFS_EFSCORRUPTED;
	ref_off = refs_le32(buf + REFS_CKPT_SELF_REF_OFF);
	if (ref_off < REFS_CKPT_ROOT_LIST_OFF ||
	    !refs_in_bounds(size, ref_off, ck->ref_size))
		return -REFS_EFSCORRUPTED;
	ret = refs_pageref_parse(buf + ref_off, size - ref_off, ck->ref_size, 1,
				 &self);
	if (ret)
		return ret;
	if (self.lcn[0] != lcn)
		return -REFS_EFSCORRUPTED;
	ret = refs_self_csum_verify(buf, size, ref_off, ck->ref_size, &self);
	if (ret)
		return ret;

	ck->fmt_major = refs_le16(buf + REFS_CKPT_FMT_MAJOR_OFF);
	ck->fmt_minor = refs_le16(buf + REFS_CKPT_FMT_MINOR_OFF);
	ck->major = refs_le16(buf + REFS_CKPT_MAJOR_OFF);
	ck->minor = refs_le16(buf + REFS_CKPT_MINOR_OFF);
	ck->flags = refs_le32(buf + REFS_CKPT_FLAGS_OFF);
	if ((ck->major != v->major || ck->minor != v->minor) &&
	    !ckpt_upg_half(v, ck->major, ck->minor, ck->ref_size))
		return -EOPNOTSUPP;

	if (refs_le32(buf + REFS_CKPT_ROOT_COUNT_OFF) != REFS_CKPT_ROOT_COUNT)
		return -EOPNOTSUPP;
	ret = parse_root_list(buf, size, ck, v->clusters_per_page, &list_end);
	if (ret)
		return ret;

	pl_off = refs_le32(buf + REFS_CKPT_PAYLOAD_OFF);
	pl_len = refs_le32(buf + REFS_CKPT_PAYLOAD_LEN);
	if (pl_len && (pl_off < list_end || !refs_in_bounds(size, pl_off, pl_len)))
		return -REFS_EFSCORRUPTED;
	ck->pl_off = pl_off;
	ck->pl_len = pl_len;
	/* no payload: the volume was not dismounted cleanly (F-CKPT-048) */
	ck->unclean = !pl_len;
	/* the change journal state, four u64 (F-USN-004, F-USN-005) */
	if (pl_len >= sizeof(ck->usn)) {
		for (i = 0; i < ARRAY_SIZE(ck->usn); i++)
			ck->usn[i] = refs_le64(buf + pl_off + 8 * i);
		ck->have_usn = true;
	}
	ck->nroots = REFS_CKPT_ROOT_COUNT;
	ck->groots = refs_global_roots;
	return 0;
}

/**
 * refs_ckpt_read_which() - read both checkpoint copies and choose one
 * @dev: the volume device
 * @v: geometry
 * @sb: the chosen superblock (checkpoint LCNs)
 * @older: take the older copy (release 1.5 F1, F-CKPT-049) instead of
 *	the newest
 * @ck: result
 *
 * Normally takes the valid copy with the higher clock, the first one on a
 * tie (F-CKPT-002, spec 003 FR-030). With @older, both copies must be
 * valid and their clocks must differ: the one with the lower clock is
 * taken (F-CKPT-049).
 *
 * Return: 0, the first copy's error when neither copy is valid, or
 * -ENOENT when @older is asked and there is no older valid copy.
 */
int refs_ckpt_read_which(struct refs_dev *dev, const struct refs_vbr *v,
			 const struct refs_supb *sb, bool older,
			 struct refs_ckpt *ck)
{
	struct refs_ckpt *c;
	int ret[REFS_SUPB_CKPT_COUNT], i, best = -1;
	u8 *buf;

	c = refs_zalloc(REFS_SUPB_CKPT_COUNT * sizeof(*c));
	buf = refs_zalloc(v->v1x ? v->page_size : v->cluster_size);
	if (!c || !buf) {
		refs_free(c);
		refs_free(buf);
		return -ENOMEM;
	}
	for (i = 0; i < REFS_SUPB_CKPT_COUNT; i++) {
		ret[i] = v->v1x ?
			 refs_read_v1x_block(dev, v, sb->ckpt_lcn[i], buf) :
			 refs_read_cluster(dev, v, sb->ckpt_lcn[i], buf);
		if (!ret[i])
			ret[i] = refs_ckpt_parse(buf, v, sb->ckpt_lcn[i], &c[i]);
		if (ret[i]) {
			refs_warn("checkpoint copy %d at LCN %llu is invalid (%d)",
				  i, (unsigned long long)sb->ckpt_lcn[i], ret[i]);
			continue;
		}
		if (best < 0 || c[i].clock > c[best].clock)
			best = i;
	}
	refs_free(buf);
	if (best < 0) {
		refs_free(c);
		refs_err("no valid checkpoint");
		return ret[0];
	}

	if (older) {
		if (ret[0] || ret[1] || c[0].clock == c[1].clock) {
			refs_free(c);
			refs_err("no older checkpoint: %s",
				 ret[0] || ret[1] ? "only one copy is valid" :
				 "both copies have the same clock");
			return -ENOENT;
		}
		best = 1 - best;
	}
	*ck = c[best];
	/* whether the volume was shut down cleanly is the newest's to say
	 * (F-CKPT-048: periodic checkpoints never carry the payload)
	 */
	if (older)
		ck->unclean = c[1 - best].unclean;
	ck->copy = best;
	ck->other_valid = !ret[1 - best];
	if (ck->other_valid)
		ck->other_clock = c[1 - best].clock;
	refs_free(c);
	return 0;
}

/**
 * refs_ckpt_read() - read both checkpoint copies and choose the newest
 * @dev: the volume device
 * @v: geometry
 * @sb: the chosen superblock (checkpoint LCNs)
 * @ck: result
 *
 * Return: as refs_ckpt_read_which().
 */
int refs_ckpt_read(struct refs_dev *dev, const struct refs_vbr *v,
		   const struct refs_supb *sb, struct refs_ckpt *ck)
{
	return refs_ckpt_read_which(dev, v, sb, false, ck);
}
