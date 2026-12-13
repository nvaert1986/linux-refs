// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_upgrade_log.c - the new log of a refs-upgrade step to 3.14 (spec
 * 043 FR-018, FR-019, FR-022; G-4). F-WR-126 "The log" (V, traces of
 * Server 2025 from 3.4 and 3.7): Server 2025 starts a new log in the same
 * area: a new GUID, records with payload offset 0x40, control sequences
 * restarting at 1 and 2, flags 0x3 at the first control write then 0x1,
 * +0x44 from 0; the source's entries stay in the area untouched; the first
 * new entry goes at the block the old log position names, with the LSN's
 * wrap count one higher. Generation after the reset: the old one + 1 from
 * 3.4, 1 from 3.7. "Order": both control blocks are written after the VBR
 * and before the first checkpoint of the new version, which names the new
 * position (F-LOG-014: the log discarded as at the end of a replay).
 *
 * The step writes exactly those two control writes and no entry: the
 * checkpoints name the new position with no entry there yet, the state a
 * replay leaves right after its discard checkpoint, which Windows accepts
 * (F-WR-062 "A cut right after the discard checkpoint"). Whether Server
 * 2025 mounts this without events 138/182 is open (Q-114 G-4: needs our
 * output mounted).
 *
 * Choices, not format facts:
 *  - +0x44 is 0 in both control writes ("from 0"; what reads it is H);
 *  - the new GUID is the first 16 bytes of SHA-256 over a fixed text, the
 *    old GUID, the target version, the old position and the --seed value
 *    when given, so that a second run after a cut writes the same log as
 *    the first would have (resume, FR-024); a control block that holds the
 *    new log already gives its GUID and generation;
 *  - the range (+0x08, +0x10) and the volume signature (+0x04) are the old
 *    control blocks' (the logfile row and the volume do not change).
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_le.h"
#include "refs_log.h"
#include "refs_mlog.h"
#include "refs_sha256.h"
#include "refs_upgrade.h"
#include "refs_util.h"

/* Control block layout (F-LOG-003, F-LOG-004, F-LOG-009, F-WR-036) */
#define UL_VOLSIG	0x04
#define UL_REC		0x78
#define UL_POFF		(UL_REC + 0x28)
#define UL_SEQ		0x00
#define UL_RANGE0	0x08
#define UL_RANGE1	0x10
#define UL_START	0x18
#define UL_GUID		0x28
#define UL_GEN		0x38
#define UL_FLAGS	0x3C

/* One control block as read */
struct ul_blk {
	bool valid;
	u32 poff;
	u64 seq;
	u64 range0;
	u64 range1;
	u64 start;
	u8 guid[16];
	u32 gen;
	u32 flags;
	u32 volsig;
};

static void blk_parse(const u8 *b, struct ul_blk *k)
{
	const u8 *a;

	memset(k, 0, sizeof(*k));
	if (memcmp(b, "MLog", 4) || !refs_mlog_csum_ok(b))
		return;
	k->poff = refs_le32(b + UL_POFF);
	if (k->poff != REFS_MLOG_POFF_34 && k->poff != REFS_MLOG_POFF_314)
		return;
	a = b + UL_REC + k->poff;
	k->seq = refs_le64(a + UL_SEQ);
	k->range0 = refs_le64(a + UL_RANGE0);
	k->range1 = refs_le64(a + UL_RANGE1);
	k->start = refs_le64(a + UL_START);
	memcpy(k->guid, a + UL_GUID, 16);
	k->gen = refs_le32(a + UL_GEN);
	k->flags = refs_le32(a + UL_FLAGS);
	k->volsig = refs_le32(b + UL_VOLSIG);
	k->valid = true;
}

/* The block a reader keeps (F-LOG-009): flag 0x2 first, else the higher sequence */
static int kept_of(const struct ul_blk k[2])
{
	bool n0, n1;

	if (!k[0].valid || !k[1].valid)
		return k[0].valid ? 0 : k[1].valid ? 1 : -1;
	n0 = k[0].flags & REFS_MLOG_CF_NEW;
	n1 = k[1].flags & REFS_MLOG_CF_NEW;
	if (n0 != n1)
		return n0 ? 0 : 1;
	return k[1].seq > k[0].seq ? 1 : 0;
}

static void new_guid(const u8 old[16], u8 to, u64 old_pos,
		     const struct refs_upg_opts *o, u8 out[16])
{
	static const char tag[] = "refs-upgrade: the new log of a step";
	struct refs_sha256 h;
	u8 dig[32], b[8];

	refs_sha256_init(&h);
	refs_sha256_update(&h, tag, sizeof(tag) - 1);
	refs_sha256_update(&h, old, 16);
	refs_sha256_update(&h, &to, 1);
	refs_put_le64(b, old_pos);
	refs_sha256_update(&h, b, sizeof(b));
	if (o && o->have_seed) {
		refs_put_le64(b, o->seed);
		refs_sha256_update(&h, b, sizeof(b));
	}
	refs_sha256_final(&h, dig);
	memcpy(out, dig, 16);
}

/**
 * refs_upg_log_plan() - the two control blocks of a step's new log
 * @dev: the device
 * @vol: the source volume, open at its newest source checkpoint
 * @s: the step (REFS_UPG_LOG_NEW)
 * @o: the options (--seed)
 * @lg: gets the plan
 * @err: gets what failed
 * @errlen: room in @err
 *
 * The new position is the source checkpoint's log position with the wrap
 * count (high 32 bits) one higher (F-WR-126). A control block that holds
 * this log already (payload offset 0x40, log start the new position: an
 * earlier run was cut after writing it) gives the GUID and the generation;
 * else the GUID is made new and the generation follows the step.
 *
 * Return: 0; -EINVAL with @err set when neither control block reads or the
 * wrap count is at its end; the device's error.
 */
int refs_upg_log_plan(struct refs_dev *dev, struct refs_volume *vol,
		      const struct refs_upg_step *s,
		      const struct refs_upg_opts *o, struct refs_upg_newlog *lg,
		      char *err, size_t errlen)
{
	struct refs_log_info li;
	struct ul_blk k[2];
	u8 *b;
	u8 guid[16];
	u32 gen;
	int i, kept, ret;

	memset(lg, 0, sizeof(*lg));
	lg->old_pos = vol->ck.log_lsn;
	if ((lg->old_pos >> 32) >= 0xFFFFFFFFULL || !lg->old_pos) {
		snprintf(err, errlen, "log position 0x%llx: no wrap count left",
			 (unsigned long long)lg->old_pos);
		return -EINVAL;
	}
	lg->new_pos = lg->old_pos + (1ULL << 32);
	ret = refs_log_find(vol, &li);
	if (ret) {
		snprintf(err, errlen, "the log is not found (%d)", ret);
		return ret;
	}
	b = malloc(REFS_MLOG_BLOCK);
	if (!b)
		return -ENOMEM;
	for (i = 0; i < 2; i++) {
		lg->ctl_lcn[i] = li.control[i];
		memset(&k[i], 0, sizeof(k[i]));
		if (li.control[i] >= vol->vbr.clusters)
			continue;
		ret = refs_dev_read(dev, li.control[i] * vol->vbr.cluster_size, b,
				    REFS_MLOG_BLOCK);
		if (ret)
			break;
		blk_parse(b, &k[i]);
	}
	free(b);
	if (ret) {
		snprintf(err, errlen, "a log control block cannot be read (%d)",
			 ret);
		return ret;
	}
	kept = kept_of(k);
	if (kept < 0) {
		snprintf(err, errlen, "neither log control block reads");
		return -EINVAL;
	}
	/* a block of this new log written by an earlier, cut run */
	for (i = 0; i < 2; i++)
		if (k[i].valid && k[i].poff == REFS_MLOG_POFF_314 &&
		    k[i].start == lg->new_pos)
			break;
	if (i < 2) {
		memcpy(guid, k[i].guid, 16);
		gen = k[i].gen;
		lg->resumed = true;
	} else {
		new_guid(k[kept].guid, s->to, lg->old_pos, o, guid);
		gen = s->log_gen_one ? 1 : k[kept].gen + 1;
	}
	for (i = 0; i < 2; i++) {
		struct refs_mlog_ctl *c = &lg->c[i];

		c->seq = i + 1;
		c->w44 = 0;
		c->log_start = k[kept].range0;
		c->log_end = k[kept].range1;
		c->lsn = lg->new_pos;
		memcpy(c->guid, guid, 16);
		c->generation = gen;
		c->volsig = k[kept].volsig;
		c->flags = i ? REFS_MLOG_CF_CSUM :
			       REFS_MLOG_CF_CSUM | REFS_MLOG_CF_NEW;
	}
	return 0;
}

/**
 * refs_upg_log_write() - write both control blocks of the new log
 * @dev: the writable device
 * @v: the volume's geometry
 * @lg: the plan of refs_upg_log_plan()
 *
 * The first control write (sequence 1, flags 0x3) into the first block,
 * the second (sequence 2, flags 0x1) into the second (odd sequences in
 * the first block, F-LOG-009), each one 4 KiB block at the start of its
 * cluster (F-LOG-002); then a flush.
 *
 * Return: 0 or the device's error.
 */
int refs_upg_log_write(struct refs_dev *dev, const struct refs_vbr *v,
		       const struct refs_upg_newlog *lg)
{
	u8 *b = malloc(REFS_MLOG_BLOCK);
	int i, ret = 0;

	if (!b)
		return -ENOMEM;
	for (i = 0; i < 2 && !ret; i++) {
		ret = refs_mlog_ctl_build(14, &lg->c[i], b);
		if (!ret)
			ret = refs_dev_write(dev, lg->ctl_lcn[i] * v->cluster_size,
					     b, REFS_MLOG_BLOCK);
	}
	free(b);
	return ret ? ret : refs_dev_flush(dev);
}
