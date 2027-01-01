// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_rplan.c - the analysis pass of a log replay (spec 041 part B,
 * FR-007 to FR-024): the window's transactions, the skip rule, the
 * allow-list of operation codes and value forms, the holds, the next object
 * ID and the size estimate. Every refusal is decided here, before any page
 * is built; nothing is written.
 *
 * The analysis goes on after the first refusal where it can (the plan of
 * `refs-log --replay-plan` lists every transaction, FR-045); the first
 * refusal in window order is the one reported.
 */
#include "refs_format.h"
#include "refs_le.h"
#include "refs_obj.h"
#include "refs_replay.h"
#include "refs_util.h"
#include "refs_wckpt.h"
#include "refs_wobj.h"

/* VBR flag 0x80: an upgrade is pending (F-WR-012) */
#define RP_VBR_UPGRADE		0x80
/* The object table, always skipped (F-LOG-011, F-LOG-019) */
#define RP_OBJ_OBJTAB		0x2
#define RP_OBJ_100		0x100
/* Pages one applied record may rewrite, for the estimate (FR-022) */
#define RP_EST_PAGES_PER_REC	4
#define RP_EST_PAGES_FIXED	64
/* Operation codes of F-LOG-006 */
#define RP_OP_OPEN		0x00
#define RP_OP_UPDATE		0x03
#define RP_OP_SELECT		0x12
#define RP_OP_BAD		0x17
#define RP_OP_LAST		0x2B

/* the 0x2000 transaction of 3.1 to 3.4 (F-LOG-019 "Other answers") */
#define RP_PAIR_FLAGS		0x2001
#define RP_PAIR_OBJ		0x500
#define RP_PAIR_KEY		0x510

/*
 * The ledger (FR-007): every fact the replay relies on, with its
 * confidence as docs/format states it on 2026-12-11. A row below V is a
 * D or H rule: a window that needs it runs only with unverified=replay.
 * The window, the transactions, the skip rule and the handlers of the codes
 * below were checked black-box against Windows' replayed images
 * (F-LOG-019, five passes); what stays D or H has a row of its own and is
 * needed only by the windows that use it.
 */
const struct refs_rledger refs_rledger[REFS_RLED_COUNT] = {
	[REFS_RLED_PLACE] = { "F-LOG-001", "log area, control blocks, 4 KiB blocks",
			      REFS_RCONF_V },
	[REFS_RLED_RECORD] = { "F-LOG-004", "record header, batches, records",
			       REFS_RCONF_V },
	[REFS_RLED_PATH] = { "F-LOG-005",
			     "paths; a pathless record works on the previous record's table",
			     REFS_RCONF_V },
	[REFS_RLED_CSUM] = { "F-LOG-008", "block checksum", REFS_RCONF_V },
	[REFS_RLED_KEPT] = { "F-WR-062", "the window starts at the kept control block's log start",
			     REFS_RCONF_V },
	[REFS_RLED_WINDOW] = { "F-LOG-019",
			       "transactions, record flags, skip rule, serial order",
			       REFS_RCONF_V },
	[REFS_RLED_END] = { "F-LOG-010",
			    "a window ended by the GUID, generation or previous-LSN rule",
			    REFS_RCONF_D },
	[REFS_RLED_NOCOMMIT] = { "F-LOG-011",
				 "a transaction without its commit is not applied",
				 REFS_RCONF_D },
	[REFS_RLED_HANDLER] = { "F-LOG-019",
				"handlers 0x00 to 0x0B, 0x0D to 0x10, 0x12, 0x1F, 0x20",
				REFS_RCONF_V },
	[REFS_RLED_UPDOFF] = { "F-LOG-019",
			       "0x03 written in place at value 2's offset; a shorter value 1 keeps the row's length",
			       REFS_RCONF_D },
	[REFS_RLED_DISCARD] = { "F-WR-062", "write order, discard position, clocks, control fields",
				REFS_RCONF_V },
	[REFS_RLED_WRAP] = { "F-LOG-017", "LSN form and wrap to block 0",
			     REFS_RCONF_V },
	[REFS_RLED_DAMAGE] = { "F-LOG-018", "a damaged entry ends the window",
			       REFS_RCONF_V },
	[REFS_RLED_JOURNAL] = { "F-WR-047", "the journal ID changed at a replay mount",
				REFS_RCONF_V },
	[REFS_RLED_CLONE] = { "F-LOG-019",
			      "0x0A values 1 to 3 as source start, target start and cluster count",
			      REFS_RCONF_D },
	[REFS_RLED_INTEG] = { "F-LOG-012",
			      "0x0D sets the integrity algorithm and enforcement bit",
			      REFS_RCONF_D },
	[REFS_RLED_SFLAGS] = { "F-LOG-012", "0x1F sets or clears stream flag 0x4",
			       REFS_RCONF_D },
	[REFS_RLED_ROWFLAGS] = { "F-LOG-019",
				 "0x01 stores value 3 AND 0x3 as the row flags (bit 0x4 never)",
				 REFS_RCONF_V },
	[REFS_RLED_RCPAGE] = { "F-WR-017",
			       "the pages of roots 6 and 11 come from and go back to table 0x20's range",
			       REFS_RCONF_V },
	[REFS_RLED_ATTRLEN] = { "F-REC-027",
				"an attribute row's prefix total follows its value's length",
				REFS_RCONF_V },
	[REFS_RLED_UPGRADED] = { "F-LOG-019",
				 "a 3.4 volume upgraded to 3.14: the window writes the new forms, converts nothing",
				 REFS_RCONF_V },
};

/*
 * The allow-list (FR-019, FR-020, FR-025): the codes Windows wrote in the
 * lab (F-LOG-006) whose replay rule F-LOG-019 checked, with the value
 * counts of the driver's records; refs_rplan_value_form() names the forms.
 */
static const struct refs_rcode rp_codes[] = {
	{ 0x00, true, 0, REFS_RLED_HANDLER, 0, 0 },	/* open, create */
	{ 0x01, true, 0, REFS_RLED_HANDLER, 2, 4 },
	{ 0x02, true, 0, REFS_RLED_HANDLER, 1, 1 },
	{ 0x03, true, 0, REFS_RLED_HANDLER, 2, 3 },
	{ 0x04, true, 0, REFS_RLED_HANDLER, 1, 2 },
	{ 0x05, true, 0, REFS_RLED_HANDLER, 2, 2 },
	{ 0x06, true, 0, REFS_RLED_HANDLER, 3, 3 },
	{ 0x07, true, 0, REFS_RLED_HANDLER, 2, 3 },
	{ 0x08, true, 0, REFS_RLED_HANDLER, 1, 1 },
	{ 0x09, true, 0, REFS_RLED_HANDLER, 1, 1 },
	{ 0x0A, true, 0, REFS_RLED_HANDLER, 4, 5 },	/* block clone */
	{ 0x0B, true, 0, REFS_RLED_HANDLER, 5, 5 },
	{ 0x0D, true, 0, REFS_RLED_HANDLER, 1, 1 },
	{ 0x0E, true, 0, REFS_RLED_HANDLER, 1, 1 },
	{ 0x0F, true, 0, REFS_RLED_HANDLER, 0, 1 },
	{ 0x10, true, 0, REFS_RLED_HANDLER, 1, 1 },
	{ 0x12, true, 0, REFS_RLED_HANDLER, 1, 1 },	/* no change */
	{ 0x1F, true, 0, REFS_RLED_HANDLER, 5, 5 },
	{ 0x20, true, 0, REFS_RLED_HANDLER, 1, 1 },
};

/*
 * Seen in the lab, replay rule D only (F-LOG-012 "Codes seen in the lab
 * with only a brief rule"): 0x0C, 0x11 (upgrades), 0x18, 0x1A, 0x27
 * (compression), 0x21, 0x2A (EFS). Refused (FR-019).
 */
static const u8 rp_seen_norule[] = {
	0x0C, 0x11, 0x18, 0x1A, 0x21, 0x27, 0x2A,
};

/* Open gaps of value forms (QUESTIONS-DRAFT.md) */
#define RP_GAP_INSERT3		20	/* 0x01 value 3, 4 bytes, not zero */
#define RP_GAP_ALLOC_FLAGS	22	/* 0x06 value 1 not 0, 0x20 or 0x40 */
#define RP_GAP_ZERO_ONLY	23	/* 0x1F flags other than 0x4 */
#define RP_GAP_CSUM_DATA	8	/* 0x0B without the logged checksums */
#define RP_GAP_CLONE_FLAGS	26	/* 0x0A with value 4 not 0 (H meanings) */
#define RP_GAP_INSERT_FLAGS	28	/* 0x01 value 3 with a bit not logged */

/*
 * 0x01 value 3 (F-LOG-012, F-LOG-019 fifth pass): the stored row flags are
 * the value AND 0x3; 0x4 is the driver's in-memory descriptor bit, never
 * stored. Logged on the lab volumes: 0, 0x4 and 0x5 only
 */
#define RP_ROW_FLAGS_LOGGED	0x5

/* 0x06 value 1 (F-LOG-012, F-LOG-019 fourth pass): 0x20 maps no data */
#define RP_RUN_NODATA		0x20
#define RP_RUN_ALLOC		0x40
/* 0x0D's algorithm: 0, 1, 2, 4, or 0xFFFF to keep (F-LOG-012) */
#define RP_INTEG_KEEP		0xFFFF
/* 0x1F's only logged flag: stream encrypted (F-LOG-012) */
#define RP_SFLAG_ENCRYPTED	0x4

/**
 * refs_rplan_code() - the allow-list entry of an operation code
 * @op: the code
 *
 * Return: the entry, or NULL for a code the replay never applies.
 */
const struct refs_rcode *refs_rplan_code(u32 op)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(rp_codes); i++)
		if (rp_codes[i].op == op)
			return &rp_codes[i];
	return NULL;
}

static bool seen_norule(u32 op)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(rp_seen_norule); i++)
		if (rp_seen_norule[i] == op)
			return true;
	return false;
}

static const char *const fate_text[] = {
	[REFS_RTX_APPLY] = "applied",
	[REFS_RTX_SKIP_OBJTAB] = "skipped (object table)",
	[REFS_RTX_SKIP_FLUSHED] = "skipped (flushed LSN)",
	[REFS_RTX_SKIP_ACLOCK] = "skipped (allocator clock)",
	[REFS_RTX_SKIP_NOROW] = "skipped (no object row)",
	[REFS_RTX_SKIP_NOCOMMIT] = "skipped (no commit)",
	[REFS_RTX_REFUSE] = "refused",
};

/**
 * refs_rtx_fate_text() - the word of FR-045 for a fate
 * @fate: the fate
 *
 * Return: a constant text.
 */
const char *refs_rtx_fate_text(enum refs_rtx_fate fate)
{
	if ((unsigned int)fate >= ARRAY_SIZE(fate_text))
		return "unknown";
	return fate_text[fate];
}

/**
 * refs_replay_needed() - does a volume need a replay (FR-001)
 * @vol: the volume, opened at its newest checkpoint
 *
 * Return: true when the newest valid checkpoint has no payload.
 */
bool refs_replay_needed(const struct refs_volume *vol)
{
	return !vol->vbr.v1x && vol->vbr.major == 3 && vol->ck.unclean;
}

static bool val_len(const struct refs_mlog_rec *r, u32 i, u32 want)
{
	const u8 *v;
	u32 len;

	if (i >= r->nval)
		return true;
	return !refs_mlog_value(r, i, &v, &len) && len == want;
}

static bool val_max(const struct refs_mlog_rec *r, u32 i, u32 lo, u32 hi)
{
	const u8 *v;
	u32 len;

	if (i >= r->nval)
		return true;
	return !refs_mlog_value(r, i, &v, &len) && len >= lo && len <= hi;
}

/* Value @i is present and all zero (an absent value counts as zero) */
static bool val_zero(const struct refs_mlog_rec *r, u32 i)
{
	const u8 *v;
	u32 len, k;

	if (i >= r->nval)
		return true;
	if (refs_mlog_value(r, i, &v, &len))
		return false;
	for (k = 0; k < len; k++)
		if (v[k])
			return false;
	return true;
}

/**
 * refs_rplan_embedded_path() - check 0x05's value 0, a table path in the
 *	embedded form (F-LOG-019 G-10): u32 count, u32 offset of an (offset,
 *	length) table, the table, then the elements of F-LOG-005
 * @v: the value
 * @len: its length
 * @i: the element wanted
 * @holder: set to its holder schema
 * @schema: set to its schema
 * @key: set to its key
 * @klen: set to the key's length
 *
 * Return: the number of elements (with @i beyond it nothing is set), or
 * -EINVAL for a value of another form.
 */
int refs_rplan_embedded_path(const u8 *v, u32 len, u32 i, u32 *holder,
			     u32 *schema, const u8 **key, u32 *klen)
{
	u32 n, toff, eoff, elen;

	if (len < 8)
		return -EINVAL;
	n = refs_le32(v);
	toff = refs_le32(v + 4);
	if (!n || n > REFS_MAX_DEPTH || toff < 8 || toff > len ||
	    (len - toff) / 8 < n)
		return -EINVAL;
	if (i >= n)
		return n;
	eoff = refs_le32(v + toff + 8 * i);
	elen = refs_le32(v + toff + 8 * i + 4);
	if (eoff > len || elen > len - eoff || elen < 13)
		return -EINVAL;
	*holder = refs_le32(v + eoff);
	*schema = refs_le32(v + eoff + 4);
	*key = v + eoff + 12;
	*klen = elen - 12;
	return n;
}

/**
 * refs_rplan_run_flags() - 0x06's value 1, the add-run flags
 * @r: an 0x06 record
 *
 * F-LOG-012, F-LOG-019 fourth pass: 0 (3.4, 3.7), 0x40 or 0x20 (3.14);
 * the new extent row's flags are 0x40 OR the value, and a 0x20 run maps no
 * data (its start is not an address).
 *
 * Return: the value, or U32_MAX for another value or a value 1 that is
 * missing or not 4 bytes.
 */
u32 refs_rplan_run_flags(const struct refs_mlog_rec *r)
{
	const u8 *v;
	u32 len, f;

	if (r->op != 0x06 || refs_mlog_value(r, 1, &v, &len) || len != 4)
		return U32_MAX;
	f = refs_le32(v);
	return f == 0 || f == RP_RUN_NODATA || f == RP_RUN_ALLOC ? f : U32_MAX;
}

/**
 * refs_rplan_value_form() - are a record's values a form the facts list
 *	(FR-020; F-LOG-006, F-LOG-019)
 * @r: the record of an allowed code
 *
 * Return: 0; a gap number (QUESTIONS-DRAFT.md) for a form whose rule is
 * still open; or -EINVAL for another count or length.
 */
int refs_rplan_value_form(const struct refs_mlog_rec *r)
{
	const struct refs_rcode *c = refs_rplan_code(r->op);
	const u8 *v;
	u32 len, i, h, sc, kl;
	bool ok = true;

	if (!c || r->nval < c->nval_min || r->nval > c->nval_max)
		return -EINVAL;
	switch (r->op) {
	case 0x01:	/* key, value, u32 zero tail, row flags */
		ok = val_max(r, 0, 1, U16_MAX) && val_max(r, 1, 0, U16_MAX) &&
		     val_len(r, 2, 4) && (val_len(r, 3, 2) || val_len(r, 3, 4));
		/*
		 * value 3 of 4 bytes (3.7, G-20): only with its upper half 0,
		 * which gives the same row flags whether the field is a u16 or
		 * a u32
		 */
		if (ok && r->nval > 3 && !val_len(r, 3, 2) &&
		    (refs_mlog_value(r, 3, &v, &len) || refs_le16(v + 2)))
			return RP_GAP_INSERT3;
		/*
		 * the row gets value 3 AND 0x3 (G-28 answered); a value with
		 * a bit never logged (0x2 would be the last row of an inner
		 * node, F-BTREE-046) is refused
		 */
		if (ok && r->nval > 3 && !refs_mlog_value(r, 3, &v, &len) &&
		    (refs_le16(v) & ~RP_ROW_FLAGS_LOGGED))
			return RP_GAP_INSERT_FLAGS;
		break;
	case 0x02:	/* key */
		ok = val_max(r, 0, 1, U16_MAX);
		break;
	case 0x03:	/* key, value, u32 tail or offset */
		ok = val_max(r, 0, 1, U16_MAX) && val_max(r, 1, 0, U16_MAX) &&
		     val_len(r, 2, 4);
		break;
	case 0x04:	/* data, u32 offset in the root area */
		ok = val_max(r, 0, 1, U16_MAX) && val_len(r, 1, 4);
		break;
	case 0x05:	/* the new parent path, the new key */
		ok = !refs_mlog_value(r, 0, &v, &len) &&
		     val_max(r, 1, 1, U16_MAX);
		for (i = 0; ok; i++) {
			const u8 *k;
			int n = refs_rplan_embedded_path(v, len, i, &h, &sc,
							 &k, &kl);

			if (n < 0)
				ok = false;
			if (n < 0 || (u32)n <= i)
				break;
		}
		break;
	case 0x06:	/* u64 start + u32 count, u32 flags, u64 position */
		ok = val_len(r, 0, 12) && val_len(r, 1, 4) && val_len(r, 2, 8);
		if (ok && refs_rplan_run_flags(r) == U32_MAX)
			return RP_GAP_ALLOC_FLAGS;
		break;
	case 0x07:	/* range, u32 (unused), u64 position */
		ok = val_len(r, 0, 16) && val_len(r, 1, 4) && val_len(r, 2, 8);
		break;
	case 0x08:
	case 0x09:	/* range */
		ok = val_len(r, 0, 16);
		break;
	case 0x0A:	/* source path, u64 x 3, optional u32 flags */
		ok = !refs_mlog_value(r, 0, &v, &len) && val_len(r, 1, 8) &&
		     val_len(r, 2, 8) && val_len(r, 3, 8) && val_len(r, 4, 4);
		for (i = 0; ok; i++) {
			const u8 *k;
			int n = refs_rplan_embedded_path(v, len, i, &h, &sc,
							 &k, &kl);

			if (n < 0)
				ok = false;
			if (n < 0 || (u32)n <= i)
				break;
		}
		/* value 4's flags have H meanings only (G-26): refused */
		if (ok && !val_zero(r, 4))
			return RP_GAP_CLONE_FLAGS;
		break;
	case 0x0B:	/* start + count, u32 0, u32 flags, bytes, u8 type */
		ok = val_len(r, 0, 12) && val_len(r, 1, 4) &&
		     val_len(r, 2, 4) && val_len(r, 4, 1) && val_zero(r, 1);
		if (ok && (refs_mlog_value(r, 3, &v, &len) || !len))
			return RP_GAP_CSUM_DATA;
		break;
	case 0x0D:	/* u16 algorithm, u16, u32 flags (F-LOG-012) */
		ok = val_max(r, 0, 8, U16_MAX) && !refs_mlog_value(r, 0, &v, &len);
		if (ok) {
			u16 alg = refs_le16(v);

			/* 3 and above 4 are invalid (F-LOG-012) */
			ok = alg <= 2 || alg == 4 || alg == RP_INTEG_KEEP;
		}
		break;
	case 0x0E:	/* the 16-byte parent ID */
	case 0x0F:	/* the optional 16-byte parent ID */
	case 0x12:	/* the 16-byte object ID */
		ok = (r->op == 0x0F && !r->nval) ||
		     (val_len(r, 0, 16) && !refs_mlog_value(r, 0, &v, &len) &&
		      !refs_le64(v));
		break;
	case 0x10:	/* the 8-byte payload */
		ok = val_len(r, 0, 8);
		break;
	case 0x1F:	/* u64 or empty, u64 or empty, ignored, u16, u16 */
		ok = (val_len(r, 0, 8) || val_len(r, 0, 0)) &&
		     (val_len(r, 1, 8) || val_len(r, 1, 0)) &&
		     val_len(r, 3, 2) && val_len(r, 4, 2);
		if (ok && !refs_mlog_value(r, 3, &v, &len)) {
			u16 set = refs_le16(v);

			ok = !refs_mlog_value(r, 4, &v, &len);
			/* only 0x4 is ever logged (F-LOG-012) */
			if (ok && (((set | refs_le16(v)) & ~RP_SFLAG_ENCRYPTED) ||
				   (set & refs_le16(v))))
				return RP_GAP_ZERO_ONLY;
		}
		break;
	case 0x20:	/* the user payload */
		ok = val_max(r, 0, 1, U16_MAX);
		break;
	}
	return ok ? 0 : -EINVAL;
}

struct rp_ctx {
	struct refs_rplan *p;
	struct refs_volume *vol;
	bool in_tx;
	bool started;
	int err;
	/* the first refusal inside the open transaction, decided at its fate */
	enum refs_rwhy tx_why;
	u64 tx_detail;
	/* holds of the open transaction, kept from @hold_mark on */
	u32 hold_mark;
	/* the object of the record before's path, when it names one */
	u64 last_obj;
	bool have_last_obj;
	/* the record before was the first of the 0x2000 pair (W-9) */
	bool pair;
};

static void note(struct refs_rplan *p, enum refs_rwhy why, u64 detail)
{
	if (p->why != REFS_RWHY_OK)
		return;
	p->why = why;
	p->detail = detail;
}

static void tx_note(struct rp_ctx *c, enum refs_rwhy why, u64 detail)
{
	if (c->tx_why == REFS_RWHY_OK) {
		c->tx_why = why;
		c->tx_detail = detail;
	}
}

static int grow(void **arr, u32 n, u32 *cap, size_t esz)
{
	u32 ncap;
	void *a;

	if (n < *cap)
		return 0;
	if (*cap > U32_MAX / 4)
		return -ENOMEM;
	ncap = *cap ? 2 * *cap : 64;
	a = refs_alloc((size_t)ncap * esz);
	if (!a)
		return -ENOMEM;
	if (n)
		memcpy(a, *arr, (size_t)n * esz);
	refs_free(*arr);
	*arr = a;
	*cap = ncap;
	return 0;
}

static int tx_add(struct refs_rplan *p, struct refs_rtx **out)
{
	int ret = grow((void **)&p->tx, p->ntx, &p->txcap, sizeof(*p->tx));

	if (ret)
		return ret;
	*out = &p->tx[p->ntx++];
	memset(*out, 0, sizeof(**out));
	return 0;
}

static int hold_add(struct refs_rplan *p, u64 lcn, u64 n)
{
	int ret;

	if (!n)
		return 0;
	ret = grow((void **)&p->hold, p->nhold, &p->holdcap, sizeof(*p->hold));
	if (ret)
		return ret;
	p->hold[p->nhold].lcn = lcn;
	p->hold[p->nhold].n = n;
	p->nhold++;
	return 0;
}

/* A mark of @obj in @m, or NULL */
static struct refs_rmark *mark_find(struct refs_rmark *m, u32 n, u64 obj)
{
	u32 i;

	for (i = 0; i < n; i++)
		if (m[i].obj == obj)
			return &m[i];
	return NULL;
}

/* An object a creation decided: flushed LSN 0 for the replay (F-LOG-011) */
static int ex_add(struct refs_rplan *p, u64 obj)
{
	int ret = grow((void **)&p->ex, p->nex, &p->excap, sizeof(*p->ex));

	if (ret)
		return ret;
	p->ex[p->nex].obj = obj;
	p->ex[p->nex].lsn = 0;
	p->nex++;
	return 0;
}

/* The object ID of a path element's key (F-OBJ-002, F-LOG-005) */
static int elt_obj(const struct refs_mlog_rec *r, u32 i, u64 *id)
{
	const u8 *key;
	u32 holder, schema, klen;

	if (refs_mlog_path(r, i, &holder, &schema, &key, &klen))
		return -EINVAL;
	if (holder != REFS_SCHEMA_OBJECT || klen != REFS_OBJ_KEY_LEN ||
	    refs_le64(key + REFS_OBJ_KEY_HI_OFF))
		return -EOPNOTSUPP;
	*id = refs_le64(key + REFS_OBJ_KEY_ID_OFF);
	return 0;
}

/*
 * FR-024: the runs 0x06 (start + count) and 0x07 (start, length; the
 * copy-on-write form with value 2) name, as real clusters: the extent rows
 * hold virtual LCNs (F-REC-063, F-REC-068), translated here; a run that
 * no container maps is refused
 */
static int rec_holds(struct refs_rplan *p, const struct refs_volume *vol,
		     const struct refs_mlog_rec *r)
{
	const u8 *v;
	u32 len;
	u64 vlcn, n, lcn, got;

	if (r->op == 0x06) {
		/* a run that maps no data names no clusters (F-LOG-012) */
		if (refs_mlog_value(r, 0, &v, &len) || len != 12 ||
		    refs_rplan_run_flags(r) == U32_MAX ||
		    refs_rplan_run_flags(r) == RP_RUN_NODATA)
			return 0;
		vlcn = refs_le64(v);
		n = refs_le32(v + 8);
	} else if (r->op == 0x07 && r->nval > 2) {
		if (refs_mlog_value(r, 0, &v, &len) || len != 16)
			return 0;
		vlcn = refs_le64(v);
		n = refs_le64(v + 8);
	} else {
		return 0;
	}
	while (n) {
		u32 ci;

		if (refs_vlcn_map(&vol->cmap, vlcn, n, &lcn, &got, &ci) || !got ||
		    got > n || lcn >= vol->vbr.clusters ||
		    got > vol->vbr.clusters - lcn)
			return -ERANGE;
		if (hold_add(p, lcn, got))
			return -ENOMEM;
		vlcn += got;
		n -= got;
	}
	return 0;
}

struct rp_row {
	u64 lsn;
	int err;
};

static int row_lsn(void *ctx, const struct refs_row *row)
{
	struct rp_row *rr = ctx;

	rr->err = refs_wobj_fields(row->val, row->val_len, &rr->lsn, NULL,
				   NULL);
	return REFS_ITER_STOP;
}

/**
 * refs_rplan_flushed() - an object's last flushed LSN (F-OBJ-009 +0x18)
 * @vol: the volume
 * @id: the object
 * @lsn: set to the value
 *
 * Return: 0, -ENOENT without an object-table row, or an error.
 */
int refs_rplan_flushed(struct refs_volume *vol, u64 id, u64 *lsn)
{
	struct rp_row rr = { 0, -ENOENT };
	u8 key[REFS_OBJ_KEY_LEN];
	int ret;

	refs_wobj_key(key, id);
	ret = refs_pair_lookup(&vol->objtab, key, sizeof(key), row_lsn, &rr);
	if (ret < 0 && ret != -ENOENT)
		return ret;
	if (!rr.err)
		*lsn = rr.lsn;
	return rr.err;
}

/* The newest checkpoint's allocator clock (F-CKPT-009, +0x68) */
static int ckpt_aclock(struct refs_volume *vol, u64 *aclock)
{
	u8 *buf = refs_alloc(vol->vbr.cluster_size);
	int ret;

	if (!buf)
		return -ENOMEM;
	ret = refs_read_cluster(vol->dev, &vol->vbr, vol->ck.lcn, buf);
	if (!ret)
		*aclock = refs_le64(buf + REFS_WCKPT_ALLOC_CLOCK_OFF);
	refs_free(buf);
	return ret;
}

/*
 * FR-017, the skip rule of F-LOG-011 ("Exact rule", F-LOG-019 sixth pass),
 * decided once per transaction from its first record's object: the
 * object's flushed LSN is a collected 0x12's value (sel_cb()), else its
 * object-table row's LSN (F-OBJ-009). An object with neither is a
 * creation when the transaction starts with an OpenTable of a one-element
 * path: flushed LSN 0, kept for the whole replay (@p->ex), so every later
 * transaction on it applies; any other transaction on it is skipped and
 * decides nothing. The first answer is kept for the whole replay: the
 * 0x12 values and the rows do not change during the analysis, so only the
 * creations need keeping.
 */
static void fate_object(struct rp_ctx *c, struct refs_rtx *t)
{
	struct refs_rplan *p = c->p;
	struct refs_rmark *m = mark_find(p->ex, p->nex, t->obj);
	int ret = 0;

	if (!m)
		m = mark_find(p->fl, p->nfl, t->obj);
	if (m)
		t->flushed = m->lsn;
	else
		ret = refs_rplan_flushed(c->vol, t->obj, &t->flushed);
	if (ret == -ENOENT) {
		if (!t->create) {
			t->fate = REFS_RTX_SKIP_NOROW;
			return;
		}
		t->flushed = 0;
		if (ex_add(p, t->obj))
			c->err = -ENOMEM;
	} else if (ret) {
		t->fate = REFS_RTX_REFUSE;
		t->why = REFS_RWHY_IO;
		t->detail = t->obj;
		return;
	}
	t->fate = t->flushed > t->lsn ? REFS_RTX_SKIP_FLUSHED : REFS_RTX_APPLY;
}

/* FR-017, FR-018: the fate of a committed transaction */
static void tx_fate(struct rp_ctx *c, struct refs_rtx *t)
{
	struct refs_rplan *p = c->p;

	if (t->fate == REFS_RTX_REFUSE)
		goto refused;
	if (t->obj == RP_OBJ_OBJTAB) {
		t->fate = REFS_RTX_SKIP_OBJTAB;
	} else if (t->obj == 0x1 || t->obj == 0xB || t->obj == 0xE) {
		/* "not older" includes equal (F-WR-062 step 4) */
		t->fate = t->aclock < p->aclock ? REFS_RTX_SKIP_ACLOCK :
						  REFS_RTX_APPLY;
	} else {
		fate_object(c, t);
	}
	if (t->fate == REFS_RTX_APPLY && c->tx_why != REFS_RWHY_OK) {
		t->fate = REFS_RTX_REFUSE;
		t->why = c->tx_why;
		t->detail = c->tx_detail;
	}
refused:
	if (t->fate == REFS_RTX_APPLY) {
		p->applied++;
		if (t->maxid > p->max_obj)
			p->max_obj = t->maxid;
		p->need_unverified |= t->need;
		/* the transaction's holds stay */
		c->hold_mark = p->nhold;
		return;
	}
	/* holds of a transaction not applied are dropped (FR-024) */
	p->nhold = c->hold_mark;
	if (t->fate == REFS_RTX_REFUSE)
		note(p, t->why, t->detail);
	else
		p->skipped++;
}

/*
 * The table forms a record of an upgraded volume may name (F-LOG-019
 * third pass: the g16u314 window names only these): the directory tree,
 * the 3.14 file and directory records and the 3.14 stream table. An older
 * record or stream table (0x180, 0x190, 0x1A0, 0x1C0, 0x1D0) is a form no
 * Windows replay was seen to change there.
 */
static bool upg_form(u32 schema)
{
	return schema == REFS_SCHEMA_DIRECTORY ||
	       schema == REFS_SCHEMA_FILE_314 ||
	       schema == REFS_SCHEMA_DIRREC_314 ||
	       schema == REFS_SCHEMA_STREAM_200;
}

/*
 * The first table form outside upg_form() that @r names: in its path, and
 * in the embedded path of value 0 of 0x05 (the new parent) and 0x0A (the
 * source stream); 0 when none
 */
static u32 upg_bad_form(const struct refs_mlog_rec *r)
{
	u32 holder, schema, klen, i;
	const u8 *key, *v;
	u32 len;
	int n;

	for (i = 0; i < r->npath; i++)
		if (!refs_mlog_path(r, i, &holder, &schema, &key, &klen) &&
		    !upg_form(schema))
			return schema;
	if ((r->op != 0x05 && r->op != 0x0A) ||
	    refs_mlog_value(r, 0, &v, &len))
		return 0;
	n = refs_rplan_embedded_path(v, len, 0, &holder, &schema, &key, &klen);
	for (i = 0; n > 0 && i < (u32)n; i++)
		if (refs_rplan_embedded_path(v, len, i, &holder, &schema, &key,
					     &klen) == n &&
		    !upg_form(schema))
			return schema;
	return 0;
}

/* The checks of one record of an open transaction (FR-019, FR-020) */
static void rec_checks(struct rp_ctx *c, struct refs_rtx *t,
		       const struct refs_mlog_rec *r)
{
	const struct refs_rcode *code = refs_rplan_code(r->op);
	int form;
	u64 id;

	if (r->op < 64)
		t->ops |= 1ULL << r->op;
	if (r->npath) {
		c->have_last_obj = !elt_obj(r, 0, &id);
		if (c->have_last_obj)
			c->last_obj = id;
	}
	if (r->npath && c->have_last_obj) {
		id = c->last_obj;
		if (id > t->maxid)
			t->maxid = id;
		/* never in a lab log (F-LOG-016): refused */
		if (id == RP_OBJ_100)
			tx_note(c, REFS_RWHY_OBJ_100, r->lsn);
	}
	/* FR-021: an upgraded volume's records name the new forms only */
	if (c->p->upgraded) {
		u32 bad = upg_bad_form(r);

		if (bad)
			tx_note(c, REFS_RWHY_UPG_FORM, bad);
	}
	if (r->op == RP_OP_BAD || r->op > RP_OP_LAST) {
		tx_note(c, REFS_RWHY_OP_ERROR, r->op);
	} else if (!code) {
		tx_note(c, seen_norule(r->op) ? REFS_RWHY_OP_GAP :
			REFS_RWHY_OP_UNSEEN, r->op);
	} else {
		form = refs_rplan_value_form(r);
		if (form < 0)
			tx_note(c, REFS_RWHY_VALUES, r->op);
		else if (form)
			tx_note(c, REFS_RWHY_FORM_GAP, (u64)form << 8 | r->op);
		t->need |= refs_rledger[code->led].conf != REFS_RCONF_V ?
			   1U << code->led : 0;
	}
	/*
	 * 0x03 with value 2: written at that offset (F-LOG-019 fifth pass,
	 * D); a shorter value 1 at offset 0 is gated by the apply pass
	 */
	if (r->op == 0x03 && r->nval > 2 && !val_zero(r, 2))
		t->need |= 1U << REFS_RLED_UPDOFF;
	/* 0x0A at other positions than 0 (F-LOG-019 fifth pass, D) */
	if (r->op == 0x0A && (!val_zero(r, 1) || !val_zero(r, 2)))
		t->need |= 1U << REFS_RLED_CLONE;
	/*
	 * 0x0D with an algorithm or a flag, 0x1F with a flag: the driver's
	 * rules (F-LOG-012, D); the all-zero 0x0D is decided by the apply
	 * pass (no change on a root without integrity)
	 */
	if (r->op == 0x0D && !val_zero(r, 0))
		t->need |= 1U << REFS_RLED_INTEG;
	if (r->op == 0x1F && (!val_zero(r, 3) || !val_zero(r, 4)))
		t->need |= 1U << REFS_RLED_SFLAGS;
	if (rec_holds(c->p, c->vol, r))
		tx_note(c, REFS_RWHY_VALUES, r->op);
}

/*
 * Record flags besides start and commit, on a first record only (F-LOG-019
 * "Other answers"): 0x4 and 0x1000 (3.1 to 3.4) or 0x2000 (3.7, 3.14). The
 * one 0x2000 on 3.1 to 3.4 is the pair taken by pair_rec()
 */
static bool flags_ok(const struct refs_volume *vol, u32 flags)
{
	u32 extra = flags & ~(u32)(REFS_MLOG_RF_START | REFS_MLOG_RF_COMMIT);
	u32 ver = vol->vbr.minor <= 4 ? 0x1000 : 0x2000;

	if (!extra)
		return true;
	return (flags & REFS_MLOG_RF_START) && !(extra & ~(0x4 | ver));
}

/*
 * F-LOG-019 "Other answers" (W-9, V): every log of 3.1 to 3.4 holds
 * exactly one transaction with 0x2000, an UpdateRow (0x03) on object
 * 0x500 with flags 0x2001 and one on object 0x501 with flags 0x2, each
 * with two values: the 8-byte key of row 0x510 and an empty new value (a
 * no-op; RE 65c1d0c). Normally before the newest checkpoint; inside the
 * window the replay takes 0x2000 on exactly that pair and nowhere else.
 * Returns 1 for the pair's first record, 2 for its second, 0 otherwise.
 */
static int pair_rec(const struct refs_mlog_rec *r, u32 flags, u64 obj)
{
	const u8 *v;
	u32 len;
	u64 id;

	/* key (value 0) is row 0x510, the new value (value 1) is empty */
	if (r->flags != flags || r->op != RP_OP_UPDATE || elt_obj(r, 0, &id) ||
	    id != obj || r->nval != 2 || refs_mlog_value(r, 0, &v, &len) ||
	    len != 8 || refs_le64(v) != RP_PAIR_KEY ||
	    refs_mlog_value(r, 1, &v, &len) || len)
		return 0;
	return obj == RP_PAIR_OBJ ? 1 : 2;
}

static int rec_cb(void *ctx, const struct refs_mlog_rec *r)
{
	struct rp_ctx *c = ctx;
	struct refs_rplan *p = c->p;
	struct refs_rtx *t;
	u32 idx = p->nrec++;
	int ret;

	if (c->pair) {
		/* the pair's second record, or the first was not the pair */
		c->pair = false;
		if (pair_rec(r, REFS_MLOG_RF_COMMIT, RP_PAIR_OBJ + 1) != 2)
			note(p, REFS_RWHY_FLAGS, RP_PAIR_FLAGS);
	} else if (c->vol->vbr.minor <= 4 && r->flags == RP_PAIR_FLAGS) {
		c->pair = true;
		if (pair_rec(r, RP_PAIR_FLAGS, RP_PAIR_OBJ) != 1)
			note(p, REFS_RWHY_FLAGS, r->flags);
	} else if (!flags_ok(c->vol, r->flags)) {
		note(p, REFS_RWHY_FLAGS, r->flags);
	}
	if (r->flags & REFS_MLOG_RF_START) {
		if (c->in_tx) {
			note(p, REFS_RWHY_NESTED, r->lsn);
			t = &p->tx[p->ntx - 1];
			t->fate = REFS_RTX_REFUSE;
			t->why = REFS_RWHY_NESTED;
			t->detail = r->lsn;
			p->nhold = c->hold_mark;
		}
		ret = tx_add(p, &t);
		if (ret)
			return ret;
		t->lsn = r->lsn;
		t->first = idx;
		t->last = idx;
		t->aclock = r->aclock;
		t->fate = REFS_RTX_SKIP_NOCOMMIT;
		c->in_tx = true;
		c->started = true;
		c->tx_why = REFS_RWHY_OK;
		c->hold_mark = p->nhold;
		if (!r->npath) {
			/* never seen (F-LOG-019, G-17) */
			t->fate = REFS_RTX_REFUSE;
			t->why = REFS_RWHY_NO_PATH;
			t->detail = r->lsn;
		} else {
			ret = elt_obj(r, 0, &t->obj);
			if (ret) {
				t->fate = REFS_RTX_REFUSE;
				t->why = ret == -EINVAL ? REFS_RWHY_MALFORMED :
					 REFS_RWHY_LOG_FORM;
				t->detail = r->lsn;
			}
			t->create = r->op == RP_OP_OPEN && r->npath == 1;
		}
	} else if (!c->in_tx) {
		/*
		 * before the first start: the tail of a transaction the log
		 * start cut, not applied (F-LOG-011, D); between two
		 * transactions: never seen, refused
		 */
		if (c->started)
			note(p, REFS_RWHY_OUTSIDE, r->lsn);
		else
			p->need_unverified |= 1U << REFS_RLED_NOCOMMIT;
		if (r->npath)
			c->have_last_obj = !elt_obj(r, 0, &c->last_obj);
		return 0;
	}
	t = &p->tx[p->ntx - 1];
	t->last = idx;
	rec_checks(c, t, r);
	if (r->flags & REFS_MLOG_RF_COMMIT) {
		c->in_tx = false;
		if (t->fate == REFS_RTX_SKIP_NOCOMMIT)
			t->fate = REFS_RTX_APPLY;
		tx_fate(c, t);
	}
	return c->err;
}

/*
 * Pass 1, the analysis pass's 0x12 records (F-LOG-011 "Exact rule"): only
 * those whose allocator clock (+0x20) is older than the checkpoint's
 * (+0x68) count; one with that clock or newer is ignored. The flushed LSN
 * is the entry's LSN with 1 added to its low 32 bits, so a transaction in
 * the same entry is skipped too. Several such records for one object with
 * different values: which counts is H, refused.
 */
static int sel_cb(void *ctx, const struct refs_mlog_rec *r)
{
	struct rp_ctx *c = ctx;
	struct refs_rplan *p = c->p;
	struct refs_rmark *m;
	const u8 *v;
	u32 len;
	u64 obj, lsn;
	int ret;

	if (r->op != RP_OP_SELECT)
		return 0;
	if (refs_mlog_value(r, 0, &v, &len) || len != 16 || refs_le64(v)) {
		note(p, REFS_RWHY_OP_SELECT, r->lsn);
		return 0;
	}
	if (r->aclock >= p->aclock)
		return 0;
	/* the low 32 bits at their maximum: never seen */
	if ((u32)r->lsn == U32_MAX) {
		note(p, REFS_RWHY_OP_SELECT, r->lsn);
		return 0;
	}
	obj = refs_le64(v + 8);
	lsn = r->lsn + 1;
	m = mark_find(p->fl, p->nfl, obj);
	if (m) {
		if (m->lsn != lsn)
			note(p, REFS_RWHY_OP_SELECT, r->lsn);
		return 0;
	}
	ret = grow((void **)&p->fl, p->nfl, &p->flcap, sizeof(*p->fl));
	if (ret)
		return ret;
	p->fl[p->nfl].obj = obj;
	p->fl[p->nfl].lsn = lsn;
	p->nfl++;
	return 0;
}

/*
 * FR-021: the versions and forms replayed: 3.1 to 3.4 and 3.7 at 4 KiB
 * clusters, 3.14 at 4 and 64 KiB, in the form the version's own Windows
 * writes (boot sector and checkpoint flags of F-WR-010, F-WR-022,
 * F-WR-072; 3.1 to 3.3: F-V31-003, F-V31-009, F-V32-003, F-V32-004), not
 * upgraded and no upgrade pending (F-WR-012). 3.1, 3.2 and 3.3: F-LOG-019
 * "Seventh pass" (W-9, V on 4 KiB clusters with the change journal off;
 * the journal's own refusal, FR-040, stays)
 */
static const struct {
	u8 minor;
	u32 vbr;
	u32 ck;
} rp_native[] = {
	{ 1, 0x0A, 0x0 },
	{ 2, 0x0A, 0x2 },
	{ 3, 0x06, 0x2 },
	{ 4, 0x06, 0x2 },
	{ 7, 0x26, 0x2 },
	{ 14, 0x66, 0x2682 },
	{ 14, 0x66, 0x26C2 },
	{ 14, 0x66, REFS_WCKPT_LEAK_FIXED_314 },
	/*
	 * on a resilient Storage Spaces space bit 0x2 is clear (F-CKPT-056,
	 * V); the window is written as the writer writes (flags kept, root 11
	 * left as found), as refs_wgate_path() takes these forms
	 */
	{ 14, 0x66, 0x2680 },
	{ 7, 0x26, 0x0 },
	{ 4, 0x06, 0x0 },
};

/**
 * refs_rplan_native_form() - is a volume form one the replay takes as
 *	native (not upgraded)
 * @minor: minor version
 * @vbr: boot sector flags
 * @ck: checkpoint flags
 *
 * Return: true when on the list (rp_native).
 */
bool refs_rplan_native_form(u8 minor, u32 vbr, u32 ck)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(rp_native); i++)
		if (rp_native[i].minor == minor && rp_native[i].vbr == vbr &&
		    rp_native[i].ck == ck)
			return true;
	return false;
}

/*
 * FR-021, G-16: the one upgraded form replayed: a 3.4 volume Server 2025
 * upgraded to 3.14 (boot sector flags 0x06, checkpoint flags 0x2602,
 * F-WR-126; the 3.14 log form, checked with the log), at 4 KiB clusters.
 * Its window writes the new forms and converts nothing (F-LOG-019 third
 * pass, g16u314; F-WR-126 G-9: new records in an old folder take the
 * current form, the old ones are left). Not covered, so refused: 3.4
 * upgraded to 3.7, 3.7 upgraded to 3.14 (flags 0x26), 64 KiB clusters.
 */
#define RP_UP314_VBR		0x06
#define RP_UP314_CK		0x2602

/*
 * Q-119 (a): a 3.14 volume Windows 11 formatted: the boot sector of
 * Server 2025's (flags 0x66, F-VBR-034), checkpoint flags 0x682 (no
 * 0x2000, F-CKPT-028). Not an upgrade: its log is in the 0x38 form
 * (F-LOG-004), which the log check decides on (log_form()).
 */
#define RP_314_VBR		0x66
#define RP_W11_CK		0x682

static void version_check(struct refs_rplan *p, const struct refs_volume *vol)
{
	const struct refs_vbr *v = &vol->vbr;

	if (v->v1x || v->major != 3 ||
	    (v->minor < 1 || (v->minor > 4 && v->minor != 7 &&
			      v->minor != 14)) ||
	    (v->cluster_size != 4096 &&
	     (v->minor != 14 || v->cluster_size != 65536))) {
		note(p, REFS_RWHY_VERSION, v->minor);
		return;
	}
	if (v->flags & RP_VBR_UPGRADE) {
		note(p, REFS_RWHY_UPGRADED, v->flags);
		return;
	}
	if (refs_rplan_native_form(v->minor, v->flags, vol->ck.flags))
		return;
	if (v->minor == 14 && v->flags == RP_UP314_VBR &&
	    vol->ck.flags == RP_UP314_CK && v->cluster_size == 4096) {
		p->upgraded = true;
		return;
	}
	if (v->minor == 14 && v->flags == RP_314_VBR) {
		/* 3.14's own boot sector: no upgrade, another checkpoint form */
		if (vol->ck.flags == RP_W11_CK)
			p->w11 = true;
		else
			note(p, REFS_RWHY_CK_FORM, vol->ck.flags);
		return;
	}
	note(p, REFS_RWHY_UPGRADED, v->flags);
}

/*
 * FR-021, F-LOG-015: the log form a version's own Windows writes, 0x38 on
 * 3.4 and 3.7, 0x40 on 3.14 (F-LOG-004). Windows 11 writes 0x38 on 3.14
 * and replays such a log; Server 2025 ignores it (redolog.md "Replay of a
 * 0x38 log on 3.14", Q-119 (a), V on Windows 11's own 4 KiB volumes only).
 * The record layout is the same in both forms (F-LOG-004, 3.2 to 3.14), and
 * the replay agrees with F-LOG-011, F-LOG-012 and F-LOG-019 there. So a
 * 0x38 log on 3.14 is replayed as Windows 11 does on a volume Windows 11
 * formatted at 4 KiB clusters and refused, naming Q-119, everywhere else
 * (a volume Windows 11 mounted after another writer, 64 KiB clusters);
 * a Windows 11 volume with a 0x40 log was not seen.
 */
static void log_form(struct refs_rplan *p, const struct refs_volume *vol)
{
	u32 poff = p->log.poff;

	if (vol->vbr.minor != 14) {
		if (poff != REFS_MLOG_POFF_34)
			note(p, REFS_RWHY_LOG_FORM, poff);
		return;
	}
	if (poff == REFS_MLOG_POFF_34) {
		if (!p->w11 || vol->vbr.cluster_size != 4096)
			note(p, REFS_RWHY_LOG_W11, poff);
		return;
	}
	if (poff != REFS_MLOG_POFF_314 || p->w11)
		note(p, REFS_RWHY_LOG_FORM, poff);
}

/* The window's records in order through @fn */
static int walk(struct rp_ctx *c, u8 *buf, refs_mlog_fn fn)
{
	struct refs_rplan *p = c->p;
	u32 i;
	int ret;

	for (i = 0; i < p->win.n; i++) {
		/* thousands of log entries, each read and parsed, twice */
		refs_cond_resched();
		ret = refs_mlog_read(c->vol, &p->log, p->win.lsn[i], buf);
		if (ret) {
			note(p, REFS_RWHY_IO, p->win.lsn[i]);
			return 0;
		}
		ret = refs_mlog_records(buf, REFS_MLOG_BLOCK, p->win.lsn[i],
					p->log.poff, REFS_MLOG_STRICT, fn, c);
		if (ret == -EINVAL) {
			note(p, REFS_RWHY_MALFORMED, p->win.lsn[i]);
			return 0;
		}
		if (ret == -EOPNOTSUPP) {
			note(p, REFS_RWHY_LOG_FORM, p->win.lsn[i]);
			return 0;
		}
		if (ret)
			return ret;
	}
	return 0;
}

static void holds_merge(struct refs_rplan *p)
{
	u32 i, j, out = 0;

	/* insertion sort: the holds of one window are few */
	for (i = 1; i < p->nhold; i++) {
		struct refs_rhold h = p->hold[i];

		for (j = i; j && p->hold[j - 1].lcn > h.lcn; j--)
			p->hold[j] = p->hold[j - 1];
		p->hold[j] = h;
	}
	for (i = 0; i < p->nhold; i++) {
		if (out && p->hold[out - 1].lcn + p->hold[out - 1].n >=
			   p->hold[i].lcn) {
			u64 end = p->hold[i].lcn + p->hold[i].n;

			if (end > p->hold[out - 1].lcn + p->hold[out - 1].n)
				p->hold[out - 1].n = end - p->hold[out - 1].lcn;
		} else {
			p->hold[out++] = p->hold[i];
		}
	}
	p->nhold = out;
}

/* FR-007: the ledger rows below V that this window needs */
static void ledger_need(struct refs_rplan *p)
{
	u32 i;

	/* the D reasons of F-LOG-010 that ended the window */
	if (p->win.end == REFS_MLOG_END_GUID || p->win.end == REFS_MLOG_END_GEN ||
	    p->win.end == REFS_MLOG_END_PREV)
		p->need_unverified |= 1U << REFS_RLED_END;
	/* a transaction open at the end, not applied (F-LOG-011) */
	for (i = 0; i < p->ntx; i++)
		if (p->tx[i].fate == REFS_RTX_SKIP_NOCOMMIT)
			p->need_unverified |= 1U << REFS_RLED_NOCOMMIT;
	for (i = 0; i < REFS_RLED_COUNT; i++)
		if (refs_rledger[i].conf == REFS_RCONF_V)
			p->need_unverified &= ~(1U << i);
}

/**
 * refs_rwhy_format() - the text of a refusal with the value it names
 *	(FR-043)
 * @why: the reason
 * @detail: the value (an operation code, a flag, an LSN)
 * @buf: receives the text
 * @len: room in @buf
 */
void refs_rwhy_format(enum refs_rwhy why, u64 detail, char *buf, size_t len)
{
	const struct refs_rcode *code;
	unsigned long long d = detail;

	if (!len)
		return;
	buf[0] = 0;
	switch (why) {
	case REFS_RWHY_OK:
		return;
	case REFS_RWHY_OP_GAP:
		code = refs_rplan_code(detail);
		if (code && code->gap)
			snprintf(buf, len,
				 "not supported yet: log replay needs the facts of operation 0x%02llx (G-%02u)",
				 d, code->gap);
		else if (code && !detail)
			snprintf(buf, len,
				 "not supported yet: log replay creating a table (operation 0x00, G-02)");
		else
			snprintf(buf, len,
				 "not supported yet: log replay needs a rule for operation 0x%02llx",
				 d);
		return;
	case REFS_RWHY_OP_UNSEEN:
	case REFS_RWHY_OP_ERROR:
	case REFS_RWHY_VALUES:
		snprintf(buf, len, "%s: 0x%02llx", refs_rwhy_text(why), d);
		return;
	case REFS_RWHY_FLAGS:
	case REFS_RWHY_CK_FORM:
		snprintf(buf, len, "%s: flags 0x%llx", refs_rwhy_text(why), d);
		return;
	case REFS_RWHY_FORM_GAP:
		snprintf(buf, len,
			 "not supported yet: log replay needs the facts of operation 0x%02llx in this value form (G-%02llu)",
			 d & 0xFF, d >> 8);
		return;
	case REFS_RWHY_UNVERIFIED:
		snprintf(buf, len, "%s (%s)", refs_rwhy_text(why),
			 refs_rplan_ledger_text((u32)detail));
		return;
	case REFS_RWHY_JOURNAL:
	case REFS_RWHY_WRITE:
	case REFS_RWHY_REMOUNT:
	case REFS_RWHY_NOWRITER:
	case REFS_RWHY_NOMEM:
	case REFS_RWHY_LOG_W11:
		snprintf(buf, len, "%s", refs_rwhy_text(why));
		return;
	default:
		snprintf(buf, len, "%s (0x%llx)", refs_rwhy_text(why), d);
	}
}

/**
 * refs_rplan_ledger_text() - the fact of the first ledger row in a mask
 * @mask: bits of enum refs_rled
 *
 * Return: a constant text: the fact and its use.
 */
const char *refs_rplan_ledger_text(u32 mask)
{
	u32 i;

	for (i = 0; i < REFS_RLED_COUNT; i++)
		if (mask & (1U << i))
			return refs_rledger[i].use;
	return "no rule";
}

/**
 * refs_rplan_text() - set the refusal line's reason of a plan (FR-043)
 * @p: the plan, @p->why and @p->detail set
 */
void refs_rplan_text(struct refs_rplan *p)
{
	refs_rwhy_format(p->why, p->detail, p->text, sizeof(p->text));
}

/**
 * refs_rplan_build() - the analysis of a volume's window (FR-007 to FR-024)
 * @vol: the volume, opened at its newest checkpoint
 * @flags: REFS_REPLAY_UNVERIFIED when the user gave unverified=replay
 * @p: filled; release with refs_rplan_free(), also after an error
 *
 * Opens the log, scans the window from the newest checkpoint's log
 * position, and decides every transaction. @p->why is REFS_RWHY_OK when
 * the window may be replayed; else it and @p->text name the first
 * refusal (FR-043). Nothing is written.
 *
 * Return: 0 (also with a refusal in @p), -ENOMEM, or an I/O error.
 */
int refs_rplan_build(struct refs_volume *vol, unsigned int flags,
		     struct refs_rplan *p)
{
	struct rp_ctx c = { .p = p, .vol = vol };
	u8 *buf = NULL;
	u64 pages, est;
	u32 i;
	int ret;

	memset(p, 0, sizeof(*p));
	p->log.kept = -1;
	p->flags = flags;
	p->cluster_size = vol->vbr.cluster_size;
	version_check(p, vol);
	if (p->why != REFS_RWHY_OK)
		goto out;
	ret = ckpt_aclock(vol, &p->aclock);
	if (ret)
		return ret;
	ret = refs_mlog_open(vol, &p->log, &p->why, &p->detail);
	if (ret && ret != -EROFS)
		return ret;
	if (ret)
		goto out;
	/* the log form of the version, or Windows 11's (FR-021, F-LOG-015) */
	log_form(p, vol);
	if (p->why != REFS_RWHY_OK)
		goto out;
	if (refs_mlog_discard_pos(p->log.start_lsn, &p->discard)) {
		note(p, REFS_RWHY_WRAP, p->log.start_lsn);
		goto out;
	}
	/*
	 * a replay cut after its discard checkpoint, before the control
	 * write that follows it: the newest checkpoint names the discard
	 * position of the kept control block's start; the replay is part of
	 * that checkpoint (F-WR-062 step 4, V), and Windows accepts the
	 * volume with the full replay's content (F-WR-062 "A cut right after
	 * the discard checkpoint", V). Nothing is read of the window. A
	 * discard checkpoint has no payload: one with the clean mark is not it.
	 */
	if (p->discard == p->log.ckpt_lsn && !vol->ck.pl_len) {
		p->complete = true;
		goto out;
	}
	/*
	 * the window starts at the kept control block's log start, not at
	 * the newest checkpoint's position: the skip rule decides what of it
	 * is applied (F-LOG-019, F-WR-062 step 4)
	 */
	ret = refs_mlog_scan(vol, &p->log, p->log.start_lsn, &p->win, &p->why,
			     &p->detail);
	if (ret && ret != -EROFS)
		return ret;
	if (ret)
		goto out;
	/* G-12: a window or a log start in another pass than the start */
	for (i = 0; i < p->win.n; i++)
		if ((p->win.lsn[i] >> 32) != (p->log.start_lsn >> 32))
			break;
	if (i < p->win.n || (p->log.ckpt_lsn >> 32) != (p->log.start_lsn >> 32))
		note(p, REFS_RWHY_WRAP_GAP,
		     i < p->win.n ? p->win.lsn[i] : p->log.ckpt_lsn);
	buf = refs_alloc(REFS_MLOG_BLOCK);
	if (!buf)
		return -ENOMEM;
	ret = walk(&c, buf, sel_cb);
	if (!ret)
		ret = walk(&c, buf, rec_cb);
	refs_free(buf);
	if (ret)
		return ret;
	/* a transaction open at the end: not applied (FR-015) */
	if (c.in_tx) {
		p->nhold = c.hold_mark;
		if (p->tx[p->ntx - 1].fate == REFS_RTX_SKIP_NOCOMMIT)
			p->skipped++;
	}
	holds_merge(p);
	/* FR-022: the staged pages, estimated, then bounded by the overlay */
	pages = RP_EST_PAGES_FIXED;
	for (i = 0; i < p->ntx; i++)
		if (p->tx[i].fate == REFS_RTX_APPLY)
			pages += (u64)(p->tx[i].last - p->tx[i].first + 1) *
				 RP_EST_PAGES_PER_REC;
	if (check_mul_overflow(pages, (u64)vol->vbr.cluster_size *
			       vol->vbr.clusters_per_page, &est))
		est = U64_MAX;
	/*
	 * the estimate is an upper bound for the listing; the bound itself is
	 * the overlay's, enforced at every write (FR-022)
	 */
	p->est_bytes = est;
	ledger_need(p);
	if (p->need_unverified && !(flags & REFS_REPLAY_UNVERIFIED))
		note(p, REFS_RWHY_UNVERIFIED, p->need_unverified);
out:
	refs_rplan_text(p);
	return 0;
}

/**
 * refs_rplan_free() - free a plan
 * @p: the plan; may be zeroed
 */
void refs_rplan_free(struct refs_rplan *p)
{
	refs_mlog_close(&p->log);
	refs_mlog_win_free(&p->win);
	refs_free(p->tx);
	refs_free(p->hold);
	refs_free(p->fl);
	refs_free(p->ex);
	p->tx = NULL;
	p->hold = NULL;
	p->fl = NULL;
	p->ex = NULL;
	p->ntx = 0;
	p->nhold = 0;
	p->nfl = 0;
	p->nex = 0;
}
