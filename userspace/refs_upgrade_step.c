// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_upgrade_step.c - the step table of refs-upgrade (spec 043 block D,
 * FR-005, FR-017 to FR-020), the one "not supported yet" gate of the open
 * format questions (refs_upg_ready()) and the change list the user sees
 * before anything is written (FR-030).
 *
 * The table is data, one row per step Windows itself takes (owner decision
 * 1 of 2026-12-10); a request runs exactly one row, there is no chaining.
 * Rows for 3.1, 3.2 and 3.3 sources are added in release 2.3 (F-WR-086)
 * without a change to the engine. Each value names its fact; a value no
 * fact gives yet is a gap, and a step with an open gap is refused before
 * the device is opened for writing.
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#include "refs_le.h"
#include "refs_upgrade.h"
#include "refs_volinfo.h"

/*
 * The rows the target has that the source lacks, with F-WR-109's native
 * values of the target (F-WR-125 Q-110 (1), F-WR-126 "Schema table": the
 * upgrade adds them and keeps the rows there byte for byte, 0xE090
 * included)
 */
static const u32 add_34_37[] = {
	0x1B0, 0x1C0, 0x1D0,
};

static const u32 add_34_314[] = {
	0x1B0, 0x1C0, 0x1D0, 0x1E0, 0x1F0, 0x200, 0xE120, 0xE130, 0xE140,
};

static const u32 add_37_314[] = {
	0x1E0, 0x1F0, 0x200, 0xE120, 0xE130, 0xE140,
};

/*
 * F-WR-126 (2026-12-10) answered every gap the steps had (G-1 to G-8,
 * G-10); a step that waits for a fact again lists it in .gaps and is
 * refused by refs_upg_ready() until its code is there.
 */
static const struct refs_upg_step steps[] = {
	/*
	 * FR-017: Server 2022's step (F-WR-067, F-WR-125, F-CKPT-052 row 1,
	 * F-WR-126: the container migration and table 0x21, the object
	 * table roots, row 0x520's version pair; the log and the journal kept)
	 */
	{ .id = "U1", .from = 4, .to = 7, .windows = "Server 2022",
	  .src_windows = "Server 2019", .src_vbr_flags = 0x06,
	  .src_cont_flags = 0x7, .vbr_both = true,
	  .ck_form = REFS_WCKPT_FORM_KEEP, .ck_flags = 0x2,
	  .schema_add = add_34_37, .nschema = ARRAY_SIZE(add_34_37),
	  .obj40 = false, .cont_migrate = true, .cont_words314 = false,
	  .objroot = true, .vi_b0 = false,
	  .log = REFS_UPG_LOG_KEEP, .journal = REFS_UPG_JNL_KEEP },
	/*
	 * FR-018: Server 2025's step from 3.4 (F-CKPT-052, F-WR-125,
	 * F-WR-126: as U1 plus the 3.14 words of the container roots, +0xB0
	 * of row 0x520, a new log of generation old + 1, the journal
	 * restarted)
	 */
	{ .id = "U2", .from = 4, .to = 14, .windows = "Server 2025",
	  .src_windows = "Server 2019", .src_vbr_flags = 0x06,
	  .src_cont_flags = 0x7, .vbr_both = false,
	  .ck_form = REFS_WCKPT_FORM_314, .ck_flags = 0x2602,
	  .schema_add = add_34_314, .nschema = ARRAY_SIZE(add_34_314),
	  .obj40 = false, .cont_migrate = true, .cont_words314 = true,
	  .objroot = true, .vi_b0 = true,
	  .log = REFS_UPG_LOG_NEW, .log_gen_one = false,
	  .journal = REFS_UPG_JNL_RESTART },
	/*
	 * FR-019: Server 2025's two-mount step, its final state (F-WR-126:
	 * the container table and table 0x21 already migrated, a new log of
	 * generation 1, the journal kept)
	 */
	{ .id = "U3", .from = 7, .to = 14, .windows = "Server 2025",
	  .src_windows = "Server 2022", .src_vbr_flags = 0x26,
	  .src_cont_flags = 0xF, .vbr_both = false,
	  .ck_form = REFS_WCKPT_FORM_314, .ck_flags = 0x2602,
	  .schema_add = add_37_314, .nschema = ARRAY_SIZE(add_37_314),
	  .obj40 = false, .cont_migrate = false, .cont_words314 = false,
	  .objroot = false, .vi_b0 = true,
	  .log = REFS_UPG_LOG_NEW, .log_gen_one = true,
	  .journal = REFS_UPG_JNL_KEEP },
};

/**
 * refs_upg_steps() - the step table
 * @n: gets the number of rows
 *
 * Return: the rows.
 */
const struct refs_upg_step *refs_upg_steps(size_t *n)
{
	*n = ARRAY_SIZE(steps);
	return steps;
}

/**
 * refs_upg_step_find() - the step from one version to another
 * @from: source minor version
 * @to: target minor version
 *
 * Return: the row, or NULL when Windows takes no such step.
 */
const struct refs_upg_step *refs_upg_step_find(u8 from, u8 to)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(steps); i++)
		if (steps[i].from == from && steps[i].to == to)
			return &steps[i];
	return NULL;
}

/**
 * refs_upg_target_known() - is a version the target of some step
 * @to: minor version
 *
 * Return: true for 3.7 and 3.14.
 */
bool refs_upg_target_known(u8 to)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(steps); i++)
		if (steps[i].to == to)
			return true;
	return false;
}

/**
 * refs_upg_steps_text() - every step, for the usage message (FR-001)
 * @out: gets "U1 3.4 to 3.7 (Server 2022), ..."
 * @len: room in @out
 */
void refs_upg_steps_text(char *out, size_t len)
{
	size_t i, at = 0;

	if (!len)
		return;
	out[0] = 0;
	for (i = 0; i < ARRAY_SIZE(steps) && at < len; i++)
		at += snprintf(out + at, len - at, "%s%s 3.%u to 3.%u (%s)",
			       i ? ", " : "", steps[i].id, steps[i].from,
			       steps[i].to, steps[i].windows);
}

/**
 * refs_upg_steps_from() - the steps from one version (FR-006)
 * @from: source minor version
 * @out: gets "3.7 (Server 2022), 3.14 (Server 2025)" or "none"
 * @len: room in @out
 */
void refs_upg_steps_from(u8 from, char *out, size_t len)
{
	size_t i, at = 0;
	bool any = false;

	if (!len)
		return;
	out[0] = 0;
	for (i = 0; i < ARRAY_SIZE(steps) && at < len; i++) {
		if (steps[i].from != from)
			continue;
		at += snprintf(out + at, len - at, "%s3.%u (%s)",
			       any ? ", " : "", steps[i].to, steps[i].windows);
		any = true;
	}
	if (!any)
		snprintf(out, len, "none");
}

/*
 * Set only by a test build (tests/refs_upgrade_testvals.c, never in a
 * shipped binary)
 */
const struct refs_upg_testvals *refs_upg_testvals;

/**
 * refs_upg_test_volume() - does a volume carry the test build's marker
 * @vol: the open volume
 *
 * The label must be the marker exactly (mkfs.refs' test build writes it as
 * the label; the Windows runner refuses such images).
 *
 * Return: true in a test build on a marked volume, else false.
 */
bool refs_upg_test_volume(struct refs_volume *vol)
{
	u8 label[REFS_LABEL_MAX_UNITS * 2];
	const char *m;
	u32 units = 0, i;

	if (!refs_upg_testvals || !refs_upg_testvals->marker || !vol)
		return false;
	if (refs_volume_label(vol, label, &units))
		return false;
	m = refs_upg_testvals->marker;
	if (units != strlen(m))
		return false;
	for (i = 0; i < units; i++)
		if (refs_le16(label + 2 * i) != (u8)m[i])
			return false;
	return true;
}

/**
 * refs_upg_ready() - the one "not supported yet" gate (plan block D)
 * @s: the step
 * @vol: the volume (for the test build's marker); may be NULL
 * @err: gets the refusal naming every open gap of the step
 * @errlen: room in @err
 *
 * A step runs only when every format question it needs is answered; a gap
 * is closed by the commit that adds its fact and its code. A test build
 * lets a step run on a volume with its marker, leaving out what the gaps
 * block (struct refs_upg_testvals).
 *
 * Return: 0, or -EOPNOTSUPP with @err set.
 */
int refs_upg_ready(const struct refs_upg_step *s, struct refs_volume *vol,
		   char *err, size_t errlen)
{
	size_t at;
	u32 i;

	if (!s->ngaps || refs_upg_test_volume(vol))
		return 0;
	at = snprintf(err, errlen,
		      "not supported yet: the step 3.%u to 3.%u (%s, as %s) waits for:",
		      s->from, s->to, s->id, s->windows);
	for (i = 0; i < s->ngaps && at < errlen; i++)
		at += snprintf(err + at, errlen - at, "%s %s (%s)",
			       i ? ";" : "", s->gaps[i].id, s->gaps[i].what);
	if (at < errlen)
		snprintf(err + at, errlen - at,
			 "; nothing was written");
	return -EOPNOTSUPP;
}

/* ---- the change list (FR-030) ---- */

struct cl {
	char *out;
	size_t len;
	size_t at;
};

static __printf(2, 3) void put(struct cl *c, const char *fmt, ...);

static void put(struct cl *c, const char *fmt, ...)
{
	va_list ap;
	int n;

	if (c->at >= c->len)
		return;
	va_start(ap, fmt);
	n = vsnprintf(c->out + c->at, c->len - c->at, fmt, ap);
	va_end(ap);
	if (n > 0)
		c->at += n;
}

/**
 * refs_upg_changes() - the change list printed before writing (FR-030)
 * @s: the step
 * @c: the classification (the values the volume has)
 * @vol: the open volume, or NULL (not used)
 * @out: gets the text, one change per line
 * @len: room in @out
 *
 * Per structure the old and the new value, generated from the step's row
 * and the volume's values; it ends with the sentence on the source
 * version's Windows.
 *
 * Return: 0, or -ENOSPC when @out was too small (the text is cut).
 */
int refs_upg_changes(const struct refs_upg_step *s,
		     const struct refs_upg_class *c, struct refs_volume *vol,
		     char *out, size_t len)
{
	struct cl l = { .out = out, .len = len };
	u32 i;

	if (len)
		out[0] = 0;
	put(&l, "Upgrade 3.%u to 3.%u (%s, as %s does it):\n", s->from, s->to,
	    s->id, s->windows);
	put(&l,
	    "  VBR at sector 0: version +0x29 %u -> %u, checksum +0x16 recomputed; flags +0x2C stay 0x%02x\n",
	    s->from, s->to, c->vbr_flags);
	if (s->vbr_both)
		put(&l, "  backup VBR in the last sector: the same bytes as sector 0\n");
	else
		put(&l, "  backup VBR in the last sector: unchanged (3.%u, flags 0x%02x)\n",
		    c->bak_minor, c->bak_flags);
	put(&l, "  superblocks: unchanged\n");
	put(&l,
	    "  checkpoints (both copies): version +0x54/+0x56 3.%u -> 3.%u; format version +0x50 stays 0.0\n",
	    s->from, s->to);
	if (s->ck_form == REFS_WCKPT_FORM_314) {
		put(&l, "%s",
		    "    self offset 0xD0 -> 0xE8, reference size 0x68 -> 0x30, root list direct -> indirect (0xB0, 0x38)\n");
		put(&l, "%s",
		    "    payload 0x680 -> 0x388 (its four USN values kept unless the journal restarts), extra area 0x3A8/0x48 added\n");
		put(&l, "    flags 0x%x -> 0x%x; log position: %s\n",
		    c->newest >= 0 ? c->ck[c->newest].flags : 0, s->ck_flags,
		    s->log == REFS_UPG_LOG_NEW ? "the new log's" : "kept");
	} else {
		put(&l, "    layout, payload and flags 0x%x kept; log position kept\n",
		    s->ck_flags);
	}
	if (s->nschema) {
		put(&l, "  schema table (roots 3 and 9): rows kept; %u rows added:",
		    s->nschema);
		for (i = 0; i < s->nschema; i++)
			put(&l, " 0x%X", s->schema_add[i]);
		put(&l, "\n");
	}
	if (s->to == 14)
		put(&l, "%s",
		    "  objects: none added; Server 2025 makes 0x30 and 0x40 at its first mount\n");
	else
		put(&l, "  objects: none added\n");
	put(&l,
	    "  objects 0x500 and 0x501, row 0x520: version +0x80 03 %02x 03 %02x -> 03 %02x 03 %02x%s\n",
	    s->from, s->from, s->to, s->to, s->vi_b0 ? "; +0xB0 0 -> 2" : "");
	if (s->objroot)
		put(&l, "%s",
		    "  object table roots (both copies): +0x78 0 -> 1, +0x88 0 -> the highest object ID\n");
	if (s->log == REFS_UPG_LOG_NEW)
		put(&l,
		    "  log: a new log in the same area, as %s starts one: new GUID, control records 0x38 -> 0x40, sequences 1 and 2, flags 0x3 then 0x1, generation %s; the position's wrap count + 1\n",
		    s->windows, s->log_gen_one ? "1" : "the old one's + 1");
	else
		put(&l, "  log: kept as it is (0x38 form, the same GUID)\n");
	if (s->cont_migrate) {
		put(&l,
		    "  container table: allocation-status migration, flags word 0x%x -> 0xF in both copies%s; status bits 0x2000 and 0x4000 from table 0x21; counters kept live\n",
		    c->have_cont ? c->cont_flags : s->src_cont_flags,
		    s->cont_words314 ? ", the 3.14 words +0x58, +0x78, +0x80" : "");
		put(&l, "%s",
		    "  table 0x21: one row per container (the free tail row cut, an all-used row where none was), +0x15 1 -> 2\n");
	} else {
		put(&l, "  container table: unchanged (flags word 0x%x)\n",
		    c->have_cont ? c->cont_flags : s->src_cont_flags);
	}
	if (s->journal == REFS_UPG_JNL_RESTART)
		put(&l, "%s",
		    "  change journal, if on: a new journal ID (the time of the upgrade), First, Next, W and E 0; the stream kept\n");
	else
		put(&l, "%s", "  change journal, if on: kept\n");
	put(&l, "%s",
	    "  records: none converted (Windows converts each record when it first opens it)\n");
	put(&l,
	    "Windows of the source version (%s for 3.%u) cannot mount the volume afterwards; this cannot be undone\n",
	    s->src_windows, s->from);
	return l.at >= len ? -ENOSPC : 0;
}
