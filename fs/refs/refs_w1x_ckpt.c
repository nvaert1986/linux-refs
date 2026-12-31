// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_w1x_ckpt.c - the checkpoint of a commit on ReFS 1.1 and 1.2 (spec
 * 057 FR-024 to FR-027). A 1.x checkpoint is a 16 KiB metadata block with no
 * signature, flags, log position or allocator clock and with six roots
 * (F-V1X-009, F-V1X-010, F-V1X-032). The driver writes one layout only, and
 * so does this file: a base in any other is refused, since what a reader
 * may accept (more roots, other offsets) has never been seen written.
 *
 * refs_wckpt_build() comes here for both versions; the callers of the
 * commit do not differ.
 */
#include "refs_crc.h"
#include "refs_le.h"
#include "refs_ref.h"
#include "refs_util.h"
#include "refs_wckpt.h"
#include "refs_wver.h"

/* The one layout (F-V1X-009, F-V1X-032) */
#define CK1_SELF_OFF	0x80
#define CK1_ROOT0_OFF	0x98
#define CK1_PL_OFF	0x128
#define CK1_CLOCK2_OFF	0x08	/* the clock again, in the page header */

/* The self reference, last: CRC-64 with its own place zero (F-V1X-030) */
static int ckpt_seal(u8 *b, u64 block)
{
	struct refs_pageref self = { .lcn = { block },
				     .csum_type = REFS_CSUM_CRC64,
				     .digest_len = 8 };

	memset(b + CK1_SELF_OFF, 0, REFS_V1X_REF_SIZE);
	self.digest = refs_crc64_nvme(b, REFS_V1X_BLOCK_SIZE);
	return refs_pageref_put_v1x(b + CK1_SELF_OFF, &self);
}

/**
 * refs_w1x_ckpt_layout() - is a 1.x checkpoint laid out as the driver does it
 * @ck: the block (REFS_V1X_BLOCK_SIZE bytes)
 *
 * Format version 0, self reference of 0x18 bytes at 0x80, exactly six roots
 * at 0x98 to 0x110 (spec 057 FR-007). The payload is asked apart
 * (refs_w1x_ckpt_payload_known()); checksum and version are the reader's.
 *
 * Return: true when it is.
 */
bool refs_w1x_ckpt_layout(const u8 *ck)
{
	u32 i;

	if (refs_le32(ck + REFS_V1X_CKPT_FMT_OFF) ||
	    refs_le32(ck + REFS_V1X_CKPT_SELF_REF_OFF) != CK1_SELF_OFF ||
	    refs_le32(ck + REFS_V1X_CKPT_REF_SIZE_OFF) != REFS_V1X_REF_SIZE ||
	    refs_le32(ck + REFS_V1X_CKPT_ROOT_COUNT_OFF) != REFS_V1X_ROOT_COUNT)
		return false;
	for (i = 0; i < REFS_V1X_ROOT_COUNT; i++)
		if (refs_le32(ck + REFS_V1X_CKPT_ROOT_LIST_OFF + 4 * i) !=
		    CK1_ROOT0_OFF + i * REFS_V1X_REF_SIZE)
			return false;
	return true;
}

/**
 * refs_w1x_ckpt_payload_known() - is the payload one the writer knows
 * @ck: the block
 *
 * None (0/0, not shut down cleanly) or the clean one (0x128/0x20), F-V1X-028.
 * Anything else, also with only one of the two zero, is an unknown state
 * (spec 057 FR-056).
 *
 * Return: true for those two.
 */
bool refs_w1x_ckpt_payload_known(const u8 *ck)
{
	u32 off = refs_le32(ck + REFS_V1X_CKPT_PAYLOAD_OFF);
	u32 len = refs_le32(ck + REFS_V1X_CKPT_PAYLOAD_LEN);

	return (!off && !len) ||
	       (off == CK1_PL_OFF && len == REFS_WCKPT_PAYLOAD_LEN);
}

static int check_in(const struct refs_vbr *v, const struct refs_wckpt_in *in)
{
	bool dismount = in->flags & REFS_WCKPT_F_DISMOUNT;
	u32 i, j;

	if (in->target_lcn == in->base_lcn ||
	    (in->target_lcn != in->slots[0] && in->target_lcn != in->slots[1]) ||
	    (in->base_lcn != in->slots[0] && in->base_lcn != in->slots[1]))
		return -EINVAL;
	/* no log, and no root outside the table (FR-025) */
	if ((in->flags & REFS_WCKPT_F_REPLAY) || in->log_floor || in->log_pos ||
	    in->extra)
		return -EINVAL;
	/*
	 * every commit marks the volume as not shut down cleanly, only the
	 * dismount pair, which changes no root, takes the mark away (FR-027)
	 */
	if (in->payload != (dismount ? REFS_WCKPT_PL_CLEAN : REFS_WCKPT_PL_NONE) ||
	    (dismount && in->changed))
		return -EINVAL;
	if (refs_wckpt_check_changed(refs_wver_key(v), in->changed, in->flags) ||
	    (in->changed && !in->roots))
		return -EINVAL;
	for (i = 0; i < REFS_V1X_ROOT_COUNT; i++) {
		const struct refs_pageref *r = &in->roots[i];

		if (!(in->changed & REFS_WCKPT_ROOT(i)))
			continue;
		/* CRC-64 on every page Windows wrote (F-V1X-006) */
		if (r->csum_type != REFS_CSUM_CRC64 || r->digest_len != 8 ||
		    !r->lcn[0] || r->lcn[0] >= v->v1x_blocks)
			return -EINVAL;
		for (j = 1; j < REFS_REF_LCNS; j++)
			if (r->lcn[j])
				return -EINVAL;
	}
	return 0;
}

/**
 * refs_w1x_ckpt_build() - refs_wckpt_build() for ReFS 1.1 and 1.2
 * @v: geometry of the volume
 * @in: as for refs_wckpt_build(); the LCNs are block numbers, @alloc_clock is
 *	not used, @log_floor, @log_pos and @extra must be 0
 * @out: REFS_V1X_BLOCK_SIZE bytes; the new checkpoint, sealed
 *
 * The base's block with a new clock (+0x40 and +0x08), its own block number,
 * the changed roots and the payload; +0x50, the version and every other
 * root stay (FR-024, FR-026). The clock is exactly one above the base's, as
 * Windows counts (F-V1X-048 (d)). The result is parsed again.
 *
 * Return: 0, -EINVAL for an input or a base outside the rules above,
 * -ENOMEM, or the reader's error for a base that does not parse.
 */
int refs_w1x_ckpt_build(const struct refs_vbr *v, const struct refs_wckpt_in *in,
			u8 *out)
{
	struct refs_ckpt *ck;
	u32 i;
	int ret;

	if (!v || !in || !in->base || !out || !refs_wver_rf1x(refs_wver_key(v)))
		return -EINVAL;
	ret = check_in(v, in);
	if (ret)
		return ret;
	ck = refs_zalloc(sizeof(*ck));
	if (!ck)
		return -ENOMEM;
	ret = refs_ckpt_parse(in->base, v, in->base_lcn, ck);
	if (ret)
		goto out;
	ret = -EINVAL;
	/* a 1.2 checkpoint on a 1.1 volume: a newer Windows was here (FR-004) */
	if (ck->minor != v->minor || ck->clock == U64_MAX ||
	    in->clock != ck->clock + 1 || !refs_w1x_ckpt_layout(in->base) ||
	    !refs_w1x_ckpt_payload_known(in->base))
		goto out;

	memcpy(out, in->base, REFS_V1X_BLOCK_SIZE);
	refs_put_le64(out + REFS_V1X_HDR_BLOCK_OFF, in->target_lcn);
	refs_put_le64(out + CK1_CLOCK2_OFF, in->clock);
	refs_put_le64(out + REFS_V1X_CKPT_CLOCK_OFF, in->clock);
	for (i = 0; i < REFS_V1X_ROOT_COUNT; i++)
		if ((in->changed & REFS_WCKPT_ROOT(i)) &&
		    refs_pageref_put_v1x(out + CK1_ROOT0_OFF +
					 i * REFS_V1X_REF_SIZE, &in->roots[i]))
			goto out;
	/* nothing of an older payload stays */
	memset(out + CK1_PL_OFF, 0, REFS_WCKPT_PAYLOAD_LEN);
	refs_put_le32(out + REFS_V1X_CKPT_PAYLOAD_OFF, 0);
	refs_put_le32(out + REFS_V1X_CKPT_PAYLOAD_LEN, 0);
	if (in->payload == REFS_WCKPT_PL_CLEAN) {
		refs_put_le32(out + REFS_V1X_CKPT_PAYLOAD_OFF, CK1_PL_OFF);
		refs_put_le32(out + REFS_V1X_CKPT_PAYLOAD_LEN,
			      REFS_WCKPT_PAYLOAD_LEN);
		for (i = 0; in->usn && i < REFS_WCKPT_USN_COUNT; i++)
			refs_put_le64(out + CK1_PL_OFF + 8 * i, in->usn[i]);
	}
	ret = ckpt_seal(out, in->target_lcn);
	if (!ret)
		ret = refs_ckpt_parse(out, v, in->target_lcn, ck);
	if (!ret && (ck->clock != in->clock ||
		     ck->unclean != !(in->payload == REFS_WCKPT_PL_CLEAN)))
		ret = -EINVAL;
out:
	refs_free(ck);
	return ret;
}

/**
 * refs_w1x_ckpt_copy() - the chosen checkpoint for the other slot
 * @v: geometry of the volume
 * @base: the checkpoint, as read
 * @base_lcn: its slot, a block number
 * @target_lcn: the other slot
 * @out: REFS_V1X_BLOCK_SIZE bytes; the copy, sealed
 *
 * What the driver does at every read-write mount (F-V1X-032): the same bytes
 * with the same clock, only the block number and the self checksum differ.
 *
 * Return: 0, -EINVAL for the same slot or a base in another form than the
 * driver's, -ENOMEM, or the reader's error for the base.
 */
int refs_w1x_ckpt_copy(const struct refs_vbr *v, const u8 *base, u64 base_lcn,
		       u64 target_lcn, u8 *out)
{
	struct refs_ckpt *ck;
	int ret;

	if (!v || !base || !out || target_lcn == base_lcn ||
	    !refs_wver_rf1x(refs_wver_key(v)))
		return -EINVAL;
	ck = refs_zalloc(sizeof(*ck));
	if (!ck)
		return -ENOMEM;
	ret = refs_ckpt_parse(base, v, base_lcn, ck);
	if (!ret && (!refs_w1x_ckpt_layout(base) ||
		     !refs_w1x_ckpt_payload_known(base)))
		ret = -EINVAL;
	if (!ret) {
		memcpy(out, base, REFS_V1X_BLOCK_SIZE);
		refs_put_le64(out + REFS_V1X_HDR_BLOCK_OFF, target_lcn);
		ret = ckpt_seal(out, target_lcn);
	}
	if (!ret)
		ret = refs_ckpt_parse(out, v, target_lcn, ck);
	refs_free(ck);
	return ret;
}
