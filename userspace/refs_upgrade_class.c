// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_upgrade_class.c - what a volume is for a requested target (spec 043
 * block B, FR-007, FR-011, FR-024): the step's native source, one of the
 * half-done states of FR-022, the step's result, or something else with
 * its reason. Read-only; every value is read raw (VBR copies, both
 * checkpoint copies) and, where the volume opens, through the reader
 * (container table flags word, log control records, objects 0x30 and 0x40).
 *
 * Choices, not spec text:
 *  - a half-done state is recognised only together with the step's other
 *    marks: the backup VBR of U2, U3 and U13 is always the source's (never
 *    written); on U1 it is written in line 3 before sector 0, so after
 *    line 3 it is the target's, and before that line's flush either (a
 *    lost write); the flags word +0x2C is the source's in every state;
 *  - a checkpoint copy that does not parse (a torn write of line 4 or 5)
 *    counts as absent; at least one copy must parse;
 *  - the result of a step is TARGET when the VBR and both checkpoints are
 *    the target's, the log control records are of the new log's form
 *    (payload offset 0x40) on a step that starts one, and the container
 *    table's flags word is the step's (0xF, 0xD, 0x5) where it sets it (F-WR-126); the
 *    half-done states are recognised whatever the log and the container
 *    table hold (the log is written in line 3, the tables in line 1, never
 *    named before line 4). Objects 0x30 and 0x40 are never the tool's
 *    (F-WR-126).
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_le.h"
#include "refs_obj.h"
#include "refs_upgrade.h"
#include "refs_util.h"
#include "refs_vbr.h"
#include "refs_wgate.h"

#define VBR_FLAG_MARK		0x80	/* F-VBR-031 */
#define VBR_FLAGS_FROM31	0x0A	/* F-WR-125 */
#define CK_SRC_SELF		0xD0	/* F-CKPT-052 row 1 */
#define CK_314_SELF		0xE8	/* F-CKPT-052, F-CKPT-006 */
#define CK_SRC_PAYLOAD		0x680	/* F-CKPT-013 */
#define LOG_POFF_34		0x38	/* F-LOG-004 */
#define LOG_POFF_314		0x40	/* F-LOG-004 */
#define CONT_AREA_W10		0x10	/* reservations x C (F-WR-130) */
#define OBJ_HEAT		0x30	/* F-OBJ-016 */
#define OBJ_40			0x40	/* F-OBJ-017 */

static const char *const state_names[] = {
	[REFS_UPG_SOURCE] = "source",
	[REFS_UPG_HALF_VBR] = "half-done upgrade (VBR written, checkpoints not)",
	[REFS_UPG_HALF_CK] = "half-done upgrade (one checkpoint written)",
	[REFS_UPG_HALF_BAK] = "half-done upgrade (the backup VBR not written)",
	[REFS_UPG_TARGET] = "upgraded",
	[REFS_UPG_OTHER] = "not upgradable",
};

/**
 * refs_upg_state_name() - a state in words
 * @s: the state
 *
 * Return: the text.
 */
const char *refs_upg_state_name(enum refs_upg_state s)
{
	if ((unsigned int)s >= ARRAY_SIZE(state_names))
		return "unknown";
	return state_names[s];
}

static __printf(3, 4) int other(struct refs_upg_class *c,
				enum refs_upg_why why, const char *fmt, ...);

static int other(struct refs_upg_class *c, enum refs_upg_why why,
		 const char *fmt, ...)
{
	va_list ap;

	c->state = REFS_UPG_OTHER;
	c->why = why;
	c->step = NULL;
	va_start(ap, fmt);
	vsnprintf(c->text, sizeof(c->text), fmt, ap);
	va_end(ap);
	return 0;
}

/* One checkpoint copy, parsed with its own version */
static void read_ck(struct refs_dev *dev, const struct refs_vbr *v, u64 lcn,
		    u8 *buf, struct refs_upg_ckinfo *k)
{
	struct refs_vbr tv = *v;
	struct refs_ckpt ck;
	u16 minor;

	memset(k, 0, sizeof(*k));
	k->lcn = lcn;
	if (refs_read_cluster(dev, v, lcn, buf))
		return;
	minor = refs_le16(buf + REFS_CKPT_MINOR_OFF);
	if (!((minor >= 1 && minor <= 4) || minor == 7 || minor == 14))
		return;
	tv.minor = minor;
	if (refs_ckpt_parse(buf, &tv, lcn, &ck))
		return;
	k->valid = true;
	k->clock = ck.clock;
	k->minor = ck.minor;
	k->self_off = refs_le32(buf + REFS_CKPT_SELF_REF_OFF);
	k->ref_size = ck.ref_size;
	k->flags = ck.flags;
	k->pl_off = ck.pl_off;
	k->pl_len = ck.pl_len;
}

/*
 * Spec 048: a row of table 0x21 with flags 0x6 (reserved, all free, no
 * bitmap) is the 3.1 to 3.3 form (F-WR-130); 3.4 and later reserve with
 * bitmap rows 0x5 (F-WR-126 "Table 0x21"), and Server 2019's step to 3.4
 * keeps the 0x6 rows (F-WR-126 "Server 2019 to 3.4")
 */
#define T21_FLAGS_OFF		0x12
#define T21_FLAGS_RESERVE6	0x6

static int row06(void *ctx, const struct refs_row *row)
{
	bool *found = ctx;

	if (row->val_len >= T21_FLAGS_OFF + 2 &&
	    refs_le16(row->val + T21_FLAGS_OFF) == T21_FLAGS_RESERVE6) {
		*found = true;
		return REFS_ITER_STOP;
	}
	return 0;
}

/* The values the reader gives, where the volume opens */
static void read_vol(struct refs_dev *dev, struct refs_upg_class *c)
{
	struct refs_open_opts oo = {};
	struct refs_volume *vol;
	struct refs_object o;
	struct refs_tree t = {};

	if (refs_volume_open(dev, &oo, &vol))
		return;
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.root = &vol->ck.roots[REFS_ROOT_ALLOC_MEDIUM];
	t.table_id = refs_global_roots[REFS_ROOT_ALLOC_MEDIUM].table_id;
	if (refs_tree_iter(&t, row06, &c->rows06, NULL) < 0)
		c->rows06 = false;
	c->have_cont = !refs_wallow_cont_root_flags(vol, &c->cont_flags);
	c->have_w10 = !refs_wallow_cont_root_u64(vol, CONT_AREA_W10, &c->cont_w10);
	c->log_poff = refs_wgate_log_poff(vol);
	c->obj30 = !refs_obj_lookup(vol, OBJ_HEAT, &o);
	c->obj40 = !refs_obj_lookup(vol, OBJ_40, &o);
	refs_volume_close(vol);
}

static bool ck_source(const struct refs_upg_step *s,
		      const struct refs_upg_ckinfo *k)
{
	return k->valid && k->minor == s->from && k->self_off == CK_SRC_SELF &&
	       k->ref_size == REFS_REF_SIZE_LARGE && k->flags == s->src_ck_flags;
}

static bool ck_target(const struct refs_upg_step *s,
		      const struct refs_upg_ckinfo *k)
{
	if (!k->valid || k->minor != s->to || k->flags != s->ck_flags ||
	    k->pl_len != REFS_WCKPT_PAYLOAD_LEN)
		return false;
	if (s->ck_form == REFS_WCKPT_FORM_KEEP)
		return k->self_off == CK_SRC_SELF &&
		       k->ref_size == REFS_REF_SIZE_LARGE;
	return k->self_off == CK_314_SELF && k->ref_size == REFS_REF_SIZE_SMALL;
}

/*
 * A checkpoint of the target's version, flags and reference form without
 * a payload: Server 2019's checkpoints in the middle of its upgrading
 * mount (F-WR-126 "Server 2019 to 3.4": "checkpoints at the next log
 * position without payload"; its last checkpoints have one)
 */
static bool ck_target_nopl(const struct refs_upg_step *s,
			   const struct refs_upg_ckinfo *k)
{
	if (!k->valid || k->minor != s->to || k->flags != s->ck_flags ||
	    k->pl_len)
		return false;
	if (s->ck_form == REFS_WCKPT_FORM_KEEP)
		return k->self_off == CK_SRC_SELF &&
		       k->ref_size == REFS_REF_SIZE_LARGE;
	return k->self_off == CK_314_SELF && k->ref_size == REFS_REF_SIZE_SMALL;
}

/*
 * The half-done states and the result of step @s on a volume whose VBR
 * names its target (FR-022, FR-024); false when the marks do not fit.
 * HALF_BAK (F-WR-126 U-1 (7), V): Server 2019 writes the backup VBR last
 * and never rewrites it when it finishes a cut upgrade, so a volume whose
 * VBR and both checkpoints are the target's with the backup still the
 * source's is finished by writing that copy. A cut in the middle of the
 * mount (checkpoints without payload: the schema rows and row 0x520 come
 * later in the mount, which this run does not redo) is refused with what
 * to do.
 */
static bool half_or_target(const struct refs_upg_step *s,
			   struct refs_upg_class *c)
{
	const struct refs_upg_ckinfo *nw, *od;
	bool bak_src, bak_dst, od_src, od_dst;

	if (c->vbr_flags != s->src_vbr_flags || c->vbr_csum_type || c->newest < 0)
		return false;
	bak_src = c->bak_minor == s->from && c->bak_flags == s->src_vbr_flags;
	bak_dst = c->bak_minor == s->to && c->bak_flags == s->src_vbr_flags;
	nw = &c->ck[c->newest];
	od = &c->ck[1 - c->newest];
	od_src = ck_source(s, od);
	od_dst = ck_target(s, od);
	if (ck_source(s, nw) && (!od->valid || od_src)) {
		/* line 3 done: U1's backup may be either before the flush */
		if (s->vbr_both ? !(bak_src || bak_dst) : !bak_src)
			return false;
		c->state = REFS_UPG_HALF_VBR;
	} else if (ck_target(s, nw) && (!od->valid || od_src)) {
		if (s->vbr_both ? !bak_dst : !bak_src)
			return false;
		c->state = REFS_UPG_HALF_CK;
	} else if (ck_target(s, nw) && od_dst) {
		/* U-1 (7): a step of both copies with the backup not written */
		if (s->vbr_both ? !(bak_dst || bak_src) : !bak_src)
			return false;
		if (s->log == REFS_UPG_LOG_NEW && c->log_poff != LOG_POFF_314)
			return false;
		if (s->cont_flags_to &&
		    (!c->have_cont || c->cont_flags != s->cont_flags_to))
			return false;
		/* spec 048: the old rows stay where nothing migrates them */
		if (s->from < 4 && !s->cont_migrate && !c->rows06)
			return false;
		c->state = s->vbr_both && bak_src ? REFS_UPG_HALF_BAK :
			   REFS_UPG_TARGET;
	} else if (s->vbr_both && (bak_src || bak_dst) &&
		   ck_target_nopl(s, nw)) {
		if (bak_src)
			other(c, REFS_UPG_WHY_MIXED,
			      "a 3.%u to 3.%u upgrade by %s cut during its mount (checkpoints without payload, the backup VBR still 3.%u); mount it read-write on %s or later to finish it, then run refs-upgrade --to 3.%u again to write the backup VBR",
			      s->from, s->to, s->windows, s->from, s->windows,
			      s->to);
		else
			other(c, REFS_UPG_WHY_MIXED,
			      "a 3.%u to 3.%u upgrade by %s cut during its mount (checkpoints without payload); mount it read-write on %s or later to finish it",
			      s->from, s->to, s->windows, s->windows);
		return true;
	} else {
		return false;
	}
	c->step = s;
	c->why = REFS_UPG_WHY_NONE;
	snprintf(c->text, sizeof(c->text), "%s (%s, 3.%u to 3.%u)",
		 refs_upg_state_name(c->state), s->id, s->from, s->to);
	return true;
}

/*
 * The results of some steps carry the same marks (spec 048: U4 and U5, U7
 * and U8, U10 and U11 from 3.1 and 3.2; U1 and U9 from 3.4 and 3.3): the
 * text names every row the result fits
 */
static void target_text(struct refs_upg_class *c)
{
	const struct refs_upg_step *tab, *first = c->step;
	struct refs_upg_class t;
	size_t n, i, at;
	char from[64] = "";

	tab = refs_upg_steps(&n);
	at = snprintf(c->text, sizeof(c->text), "%s (%s", refs_upg_state_name(c->state),
		      first->id);
	snprintf(from, sizeof(from), "3.%u", first->from);
	for (i = 0; i < n; i++) {
		if (&tab[i] == first || tab[i].to != first->to)
			continue;
		t = *c;
		if (!half_or_target(&tab[i], &t) || t.state != REFS_UPG_TARGET)
			continue;
		if (at < sizeof(c->text))
			at += snprintf(c->text + at, sizeof(c->text) - at, " or %s",
				       tab[i].id);
		snprintf(from + strlen(from), sizeof(from) - strlen(from),
			 " or 3.%u", tab[i].from);
	}
	if (at < sizeof(c->text))
		snprintf(c->text + at, sizeof(c->text) - at, ", %s to 3.%u)", from,
			 first->to);
	c->step = first;
}

/* FR-011: the source form of step @s, each refusal with its own reason */
static int source(const struct refs_upg_step *s, struct refs_upg_class *c)
{
	u32 i;

	if (c->vbr_flags == VBR_FLAGS_FROM31 && c->vbr_minor >= 4)
		return other(c, REFS_UPG_WHY_FROM31,
			     "VBR flags 0x0A: a 3.1 or 3.2 volume a Windows upgraded to 3.%u; it is past this tool's steps from 3.1 and 3.2",
			     c->vbr_minor);
	/* spec 048 FR-004: 3.3 under the upgrade cap of a newer Windows */
	if (c->vbr_minor == 3 && (c->obj30 || c->obj40 ||
				  (c->ck[0].valid && c->ck[0].self_off == CK_314_SELF) ||
				  (c->ck[1].valid && c->ck[1].self_off == CK_314_SELF)))
		return other(c, REFS_UPG_WHY_CAPPED,
			     "a 3.3 volume a newer Windows wrote under an upgrade cap (F-WR-087)");
	for (i = 0; i < 2; i++)
		if (c->ck[i].valid && c->ck[i].self_off == CK_314_SELF)
			return other(c, REFS_UPG_WHY_DRIVER314,
				     "the 3.14 driver (Server 2025 or Windows 11) wrote this 3.%u volume without upgrading it (checkpoint self offset 0xE8)",
				     c->vbr_minor);
	if (c->obj30 || c->obj40)
		return other(c, REFS_UPG_WHY_DRIVER314,
			     "the 3.14 driver wrote this 3.%u volume without upgrading it (object 0x%x present)",
			     c->vbr_minor, c->obj30 ? OBJ_HEAT : OBJ_40);
	if (c->vbr_flags != s->src_vbr_flags)
		return other(c, REFS_UPG_WHY_VALUE,
			     "VBR flags 0x%x, not the 0x%02x of a native 3.%u volume",
			     c->vbr_flags, s->src_vbr_flags, s->from);
	if (c->vbr_csum_type)
		return other(c, REFS_UPG_WHY_VALUE,
			     "VBR checksum type 0x%x, not 0 as on a native 3.%u volume",
			     c->vbr_csum_type, s->from);
	/* the container size field: 0 on 3.1 and 3.2, set on 3.3 and later */
	if (s->vbr_cont_size != c->vbr_cont_default)
		return other(c, REFS_UPG_WHY_VALUE,
			     "VBR container size +0x40 %s, not as on a native 3.%u volume",
			     c->vbr_cont_default ? "0" : "set", s->from);
	for (i = 0; i < 2; i++) {
		const struct refs_upg_ckinfo *k = &c->ck[i];

		if (!k->valid)
			continue;
		if (!ck_source(s, k))
			return other(c, REFS_UPG_WHY_VALUE,
				     "checkpoint at LCN 0x%llx: version 3.%u, self offset 0x%x, reference size 0x%x, flags 0x%x; a native 3.%u checkpoint has 0xD0, 0x68, 0x%x",
				     (unsigned long long)k->lcn, k->minor,
				     k->self_off, k->ref_size, k->flags, s->from,
				     s->src_ck_flags);
		if (k->pl_len && k->pl_off != CK_SRC_PAYLOAD)
			return other(c, REFS_UPG_WHY_VALUE,
				     "checkpoint at LCN 0x%llx: payload offset 0x%x, not 0x680",
				     (unsigned long long)k->lcn, k->pl_off);
	}
	if (!c->have_cont)
		return other(c, REFS_UPG_WHY_VALUE,
			     "the container table's flags word cannot be read");
	if (c->cont_flags != s->src_cont_flags)
		return other(c, REFS_UPG_WHY_VALUE,
			     "container table flags word 0x%x, not the 0x%x of a native 3.%u volume",
			     c->cont_flags, s->src_cont_flags, s->from);
	if (c->log_poff != LOG_POFF_34)
		return other(c, REFS_UPG_WHY_VALUE,
			     "log control records with payload offset 0x%x, not 0x38 (0: not readable)",
			     c->log_poff);
	/*
	 * spec 048: the result of a step that migrates nothing must keep a
	 * 0x6 row, or it looks like a native volume of the target
	 */
	if (s->from < 4 && !s->cont_migrate && !c->rows06)
		return other(c, REFS_UPG_WHY_VALUE,
			     "no reserved row of flags 0x6 in table 0x21: the 3.%u volume is not of a form this step knows (F-WR-130)",
			     s->from);
	c->state = REFS_UPG_SOURCE;
	c->why = REFS_UPG_WHY_NONE;
	c->step = s;
	if (s->from == 7 && s->src_vbr_flags == 0x06)
		snprintf(c->text, sizeof(c->text),
			 "a 3.4 volume Server 2022 upgraded to 3.7 (%s, 3.%u to 3.%u)",
			 s->id, s->from, s->to);
	else
		snprintf(c->text, sizeof(c->text),
			 "a native 3.%u volume (%s, 3.%u to 3.%u)", s->from,
			 s->id, s->from, s->to);
	return 0;
}

/**
 * refs_upg_classify() - what a volume is for the target 3.@to
 * @dev: the volume's device (read only)
 * @to: the target minor version (7 or 14)
 * @c: the result, with the values read
 *
 * Return: 0 (the result says what was found, OTHER included), -ENOMEM, or
 * the device's error for the first sector.
 */
int refs_upg_classify(struct refs_dev *dev, u8 to, struct refs_upg_class *c)
{
	struct refs_vbr v, bv;
	struct refs_supb sb;
	size_t i;
	u8 *buf;
	int ret;

	memset(c, 0, sizeof(*c));
	c->newest = -1;
	buf = calloc(1, 65536);
	if (!buf)
		return -ENOMEM;
	ret = refs_dev_read(dev, 0, buf, REFS_VBR_SECTOR_SIZE);
	if (ret)
		goto out;
	if (refs_vbr_parse(buf, REFS_VBR_SECTOR_SIZE, dev->size, false, &v) ||
	    v.v1x || v.major != 3) {
		other(c, REFS_UPG_WHY_NOVBR, "no ReFS 3.x volume (VBR)");
		goto out;
	}
	c->vbr_minor = v.minor;
	c->vbr_flags = v.flags;
	c->vbr_cont_default = !refs_le64(buf + REFS_VBR_CONT_SIZE_OFF);
	c->cluster_size = v.cluster_size;
	c->vbr_csum_type = refs_le16(buf + REFS_VBR_CSUM_TYPE_OFF);
	/* the copy in the volume's last sector (F-VBR-026) */
	if (v.sectors && !refs_dev_read(dev, (v.sectors - 1) * v.sector_size,
					buf, REFS_VBR_SECTOR_SIZE) &&
	    !refs_vbr_parse(buf, REFS_VBR_SECTOR_SIZE, dev->size, false, &bv)) {
		c->bak_minor = bv.minor;
		c->bak_flags = bv.flags;
	}
	if (v.flags & VBR_FLAG_MARK) {
		refs_upg_decide(c, to);
		goto out;
	}
	if (v.cluster_size > 65536 || refs_supb_read(dev, &v, &sb)) {
		other(c, REFS_UPG_WHY_NOVBR, "no valid superblock");
		goto out;
	}
	for (i = 0; i < 2; i++)
		read_ck(dev, &v, sb.ckpt_lcn[i], buf, &c->ck[i]);
	for (i = 0; i < 2; i++)
		if (c->ck[i].valid &&
		    (c->newest < 0 || c->ck[i].clock > c->ck[c->newest].clock))
			c->newest = i;
	if (c->newest < 0) {
		other(c, REFS_UPG_WHY_NOVBR, "no valid checkpoint");
		goto out;
	}
	read_vol(dev, c);
	refs_upg_decide(c, to);
out:
	free(buf);
	return ret;
}

/**
 * refs_upg_decide() - the state from the values read (pure)
 * @c: the values of refs_upg_classify() (VBR copies, both checkpoints,
 *	container flags word, log form, objects); gets the state
 * @to: the target minor version
 *
 * The decision part of refs_upg_classify(), on its own for the unit tests
 * and the fuzzer: every refusal of FR-011 and FR-006, the half-done states
 * and the result of FR-022.
 */
void refs_upg_decide(struct refs_upg_class *c, u8 to)
{
	const struct refs_upg_step *tab, *s;
	char list[160];
	size_t n, i;

	if (c->vbr_flags & VBR_FLAG_MARK) {
		other(c, REFS_UPG_WHY_MARKED,
		      "Windows has marked this volume for its own upgrade (VBR flag 0x80); mount it on Server 2025 to finish it");
		return;
	}
	if (c->newest < 0 || c->newest > 1 || !c->ck[c->newest].valid) {
		other(c, REFS_UPG_WHY_NOVBR, "no valid checkpoint");
		return;
	}
	if (c->vbr_minor == to) {
		tab = refs_upg_steps(&n);
		for (i = 0; i < n; i++)
			if (tab[i].to == to && half_or_target(&tab[i], c)) {
				if (c->state == REFS_UPG_TARGET)
					target_text(c);
				return;
			}
		if (c->ck[c->newest].minor == to)
			other(c, REFS_UPG_WHY_NATIVE,
			      "the volume is 3.%u already and no run of refs-upgrade made it so; no step from 3.%u to 3.%u",
			      to, to, to);
		else
			other(c, REFS_UPG_WHY_MIXED,
			      "VBR 3.%u with checkpoints of 3.%u in a form no run of refs-upgrade leaves",
			      to, c->ck[c->newest].minor);
		return;
	}
	s = refs_upg_step_src(c->vbr_minor, to, c->vbr_flags);
	if (!s) {
		refs_upg_steps_from(c->vbr_minor, list, sizeof(list));
		other(c, REFS_UPG_WHY_NOSTEP, "no step from 3.%u to 3.%u; steps from 3.%u: %s",
		      c->vbr_minor, to, c->vbr_minor, list);
		return;
	}
	source(s, c);
}
