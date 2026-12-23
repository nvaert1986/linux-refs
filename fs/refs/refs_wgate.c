// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wgate.c - the mount gates of the writer (spec 034 T002, T003a,
 * T003b; FR-002, FR-033, FR-034, FR-036): the request for writing
 * (spec 042, the 2.1 opt-in before), the volume
 * refusals in a fixed order, the walk for records of an older version and
 * the poison state of a mount. Every refusal comes before anything is
 * written and names what refused.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Writer choices, not format facts:
 *  - the order of the checks is the plan's (034 plan "The mount gates"),
 *    with the clean payload moved after the checks a replay cannot change
 *    (spec 042 FR-006): request, version, read-only device, the metadata
 *    checksum (refs_wgate_early()), then the drivers run spec 041's
 *    replay, then the clean payload, the log position, the upgrade path,
 *    FR-002, the allow-list; the first failure is the one reported;
 *  - spaces are not detected (spec 056 FR-002): a ReFS volume on a
 *    Storage Spaces space is a plain-disk volume (F-WR-094), and
 *    linux-storage-spaces 2.0 serves simple and mirror spaces writable
 *    (sspaces-setup and sspaces-export --read-write); only a device that
 *    cannot be written is refused, with a message that names the spaces
 *    set up without --read-write, which are read-only;
 *  - the records walk reads every directory's table: the values of 0x10
 *    rows must have the version's directory schema, those of 0x30
 *    sub-type 1 and 0x40 rows its file schema (F-NS-006, F-REC-003,
 *    F-REC-004); a record of an older version marks an upgraded volume
 *    (F-REC-083). Spec 045: on a 3.4 volume upgraded to 3.7 or 3.14 a
 *    0x180 or 0x190 record in a 0x30 or 0x10 row is accepted, the writer
 *    converts it before it changes it (F-WR-129, refs_wconv.c), and so is
 *    any older record of object 0x520, which the writer never changes
 *    (F-WR-126: leaving a record unconverted is a state Windows leaves);
 *    on a 3.7 volume upgraded to 3.14 a 0x1C0 or 0x1D0 record; on the
 *    fifth path (3.4 by Server 2022, then Server 2025, F-WR-126 G-10) a
 *    0x1C0 or 0x1D0 record Server 2022 converted, which the writer
 *    converts by the 3.7 to 3.14 rule (F-WR-129 Q-120):
 *    refs_wgate_old_record().
 */
#include "refs_btree.h"
#include "refs_le.h"
#include "refs_obj.h"
#include "refs_util.h"
#include "refs_wckpt.h"
#include "refs_wconv.h"
#include "refs_wgate.h"
#include "refs_wns.h"
#include "refs_wpolicy_feat.h"
#include "refs_wtx.h"
#include "refs_wver.h"

/* Directory row key types (F-NS-002 to F-NS-005, V) */
#define WG_KEY_OWN		0x10
#define WG_KEY_NAME		0x30
#define WG_KEY_REC40		0x40
#define WG_SUB_RECORD		1
/* A directory's table schema (F-OBJ-024, namespace.md, V) */
#define WG_SCHEMA_DIR		0x130

static int say(char *msg, size_t len, const char *what)
{
	if (msg && len)
		snprintf(msg, len, "not supported yet: %s", what);
	return -EROFS;
}

/* The walk over the records of every directory */
struct wg_rec {
	struct refs_volume *vol;
	const struct refs_wns_policy *pol;
	u64 cur;		/* the directory walked */
	bool upgraded34;	/* 3.7 or 3.14 with boot sector flag 0x20 clear */
	bool old;
	bool noname;
	int ret;
	struct refs_dmg *dmg;	/* directories with an unreadable page */
	struct refs_pctx pc;	/* the volume's, with rec_bad() */
	const struct refs_pageref *root;	/* of the directory walked */
};

/*
 * A directory record's name row: 0x38 on 3.4, 0x39 on 3.7 and 3.14
 * (F-REC-036). Simple keys start with the type, composite ones with
 * 1 or 2, 0x8000 and the type (F-REC-028, F-REC-029); on a 3.4 volume
 * upgraded to 3.7 or 3.14 the 3.4 row 0x38 under 0x80000001 (F-WR-125
 * Q-107 (1)). @ctx gets the type found.
 */
#define WG_KEY_PREFIX		8

static int name_row(void *ctx, const struct refs_row *row)
{
	u16 *found = ctx;
	const u8 *lk = row->key + WG_KEY_PREFIX;
	u16 t;

	if (row->key_len < WG_KEY_PREFIX + 6)
		return 0;
	t = (refs_le16(lk) == 1 || refs_le16(lk) == 2) &&
	    refs_le16(lk + 2) == 0x8000 ? refs_le16(lk + 4) : refs_le16(lk);
	if (t != 0x38 && t != 0x39)
		return 0;
	*found = t;
	return REFS_ITER_STOP;
}

/*
 * On a 3.4 volume upgraded to 3.7 or 3.14 every folder's name row is 3.4's
 * 0x38 row (F-WR-125 Q-107 (1)); the writer takes parent and name from it
 * (dir_parent()) and writes that form on a rename, a move or a new folder.
 * A directory record with no name row at all is refused (c->noname).
 */
static int dir_has_name(struct wg_rec *c, const struct refs_row *row)
{
	struct refs_tree t = { .pc = &c->vol->pc, .cmap = &c->vol->cmap,
			       .table_id = c->cur, .emb = row->val,
			       .emb_len = row->val_len };
	u16 found = 0;
	int ret;

	ret = refs_tree_iter(&t, name_row, &found, NULL);
	if (ret < 0)
		return ret;
	if (!found)
		c->noname = true;
	return 0;
}

/*
 * Server 2025 leaves three records of object 0x520 at their old schema
 * when it upgrades 3.4 to 3.14 (flags word 0x06) and never converts them;
 * a writer copies them unchanged (F-WR-125 Q-107 (3)). Their name rows
 * (0x30, sub-key 1, then the name in UTF-16, F-NS-003) are exempt from
 * the walk; nothing else is.
 */
#define WG_OBJ_SYS520		0x520
#define WG_NAME_OFF		4

static bool sys520_kept(const struct wg_rec *c, const struct refs_row *row,
			u16 type)
{
	static const char * const names[] = {
		"Reparse Index", "Security Descriptor Stream",
		"Volume Direct IO File",
	};
	size_t i, j, n;

	if (c->cur != WG_OBJ_SYS520 || type != WG_KEY_NAME ||
	    c->vol->vbr.minor != 14 || c->vol->vbr.flags != 0x6)
		return false;
	for (i = 0; i < ARRAY_SIZE(names); i++) {
		n = strlen(names[i]);
		if (row->key_len != WG_NAME_OFF + 2 * n)
			continue;
		for (j = 0; j < n; j++)
			if (refs_le16(row->key + WG_NAME_OFF + 2 * j) !=
			    (u8)names[i][j])
				break;
		if (j == n)
			return true;
	}
	return false;
}

/**
 * refs_wgate_old_record() - may a volume hold an older record for writing
 *	(spec 045 FR-001)
 * @v: the volume's boot sector
 * @holder: the directory whose table holds the record
 * @type: the holding row's key type (0x10, 0x30 sub-type 1 or 0x40)
 * @schema: the record's schema (index root +0x0C)
 *
 * On a 3.4 volume upgraded to 3.7 or 3.14 (flag 0x20 clear, F-WR-125): a
 * 3.4 file or directory record (0x180, 0x190) in a 0x30 or 0x10 row, which
 * the writer converts when it changes it (F-WR-129; a record the
 * conversion does not cover is refused then, per operation); any 3.4 or
 * 3.7 record of object 0x520, which the writer never changes; and on 3.14
 * (the fifth path, 3.4 upgraded by Server 2022 and then Server 2025,
 * F-WR-126 G-10) a 3.7 record (0x1C0, 0x1D0) that Server 2022 converted,
 * which refs_wconv_record() converts by the 3.7 to 3.14 rule (F-WR-129
 * Q-120; a record with rows the rule does not cover, such as the Change
 * Journal's, is refused per operation). On a 3.7 volume upgraded to 3.14
 * (flags word 0x26, F-WR-126): a 3.7 record in a 0x30, 0x40 or 0x10 row,
 * any folder's included (F-WR-129 "From 3.7 to 3.14", the pair
 * nos37-314, whose 0x40 record Windows converted the same way). Not: a
 * 3.1 record (only a 3.1 source holds one, F-WR-125 path table, refused
 * by refs_wgate_path()), any older 0x40 row of a 3.4-origin volume (3.4
 * has none).
 *
 * Return: true when the record does not refuse the volume.
 */
bool refs_wgate_old_record(const struct refs_vbr *v, u64 holder, u16 type,
			   u32 schema)
{
	enum refs_wconv_from f;

	f = refs_wconv_kind(v->minor, schema, type == WG_KEY_OWN);
	if (refs_wns_up37(v))
		return f == REFS_WCONV_FROM37;
	if (v->minor <= 4 || (v->flags & REFS_VBR_FLAG_LINKS) ||
	    type == WG_KEY_REC40)
		return false;
	if (holder == WG_OBJ_SYS520 || (v->minor == 14 &&
					f == REFS_WCONV_FROM37))
		return f == REFS_WCONV_FROM34 || f == REFS_WCONV_FROM37;
	return f == REFS_WCONV_FROM34 && (schema == 0x180 || schema == 0x190);
}

static bool old_ok(const struct wg_rec *c, u16 type, u32 schema)
{
	return refs_wgate_old_record(&c->vol->vbr, c->cur, type, schema);
}

static int rec_row(void *ctx, const struct refs_row *row)
{
	struct wg_rec *c = ctx;
	struct refs_iroot ir;
	u16 type, want;

	if (row->key_len < 2)
		return 0;
	type = refs_le16(row->key);
	if (type == WG_KEY_OWN)
		want = c->pol->dir_schema;
	else if (type == WG_KEY_REC40 ||
		 (type == WG_KEY_NAME && row->key_len >= 4 &&
		  refs_le16(row->key + 2) == WG_SUB_RECORD))
		want = c->pol->file_schema;
	else
		return 0;
	if (refs_iroot_parse(row->val, row->val_len, &ir)) {
		c->ret = -REFS_EFSCORRUPTED;
		return c->ret;
	}
	if (ir.schema != want && !sys520_kept(c, row, type) &&
	    !old_ok(c, type, ir.schema)) {
		c->old = true;
		return REFS_ITER_STOP;
	}
	if (type == WG_KEY_OWN && c->upgraded34) {
		c->ret = dir_has_name(c, row);
		if (c->ret)
			return c->ret;
		if (c->noname)
			return REFS_ITER_STOP;
	}
	return 0;
}

static bool dmg_has(const struct refs_dmg *d, u64 id)
{
	u32 i;

	for (i = 0; i < d->n; i++)
		if (d->ids[i] == id)
			return true;
	return false;
}

static int dmg_add(struct refs_dmg *d, u64 id)
{
	if (dmg_has(d, id))
		return 0;
	if (d->n == d->cap) {
		u32 cap = d->cap ? d->cap * 2 : 8;
		u64 *n = refs_zalloc(cap * sizeof(*n));

		if (!n)
			return -ENOMEM;
		if (d->n)
			memcpy(n, d->ids, d->n * sizeof(*n));
		refs_free(d->ids);
		d->ids = n;
		d->cap = cap;
	}
	d->ids[d->n++] = id;
	return 1;
}

/*
 * Spec 056 FR-012: a page of the directory walked that cannot be read
 * (a mirror's differing copies, a bad checksum). Its records cannot be
 * checked, so the directory is refused per operation instead of the
 * mount (refs_dmg_blocked()); a page of any other table fails the gate.
 */
static bool same_root(const struct wg_rec *c, const struct refs_pageref *ref)
{
	return c->root && c->root->lcn[0] == ref->lcn[0];
}

static int rec_bad(void *ctx, u64 table_id, const struct refs_pageref *ref,
		   int err)
{
	struct wg_rec *c = ctx;

	/*
	 * the system directory (0x520) holds the format-time files the
	 * writer needs; a directory's root page names its own record, the
	 * walk cannot tell the directory apart without it (refused too)
	 */
	if (!c->cur || table_id != c->cur || table_id == WG_OBJ_SYS520 ||
	    same_root(c, ref))
		return err;
	if (!c->dmg) {
		c->dmg = refs_zalloc(sizeof(*c->dmg));
		if (!c->dmg)
			return -ENOMEM;
	}
	refs_log(REFS_LOG_WARN,
		 "directory 0x%llx: page at cluster 0x%llx cannot be read (%d); changes in or below it are refused",
		 (unsigned long long)table_id, (unsigned long long)ref->lcn[0],
		 err);
	return dmg_add(c->dmg, table_id) < 0 ? -ENOMEM : 0;
}

/*
 * Every directory below a refused one, from the parent-child table
 * (F-WR-025: parent ID at +8, child ID at +24), until no row adds one
 */
struct wg_pc {
	struct refs_dmg *dmg;
	bool added;
};

static int pc_below(void *ctx, const struct refs_row *row)
{
	struct wg_pc *p = ctx;
	int ret;

	if (row->key_len < REFS_PC_KEY_LEN)
		return -REFS_EFSCORRUPTED;
	if (!dmg_has(p->dmg, refs_le64(row->key + REFS_PC_PARENT_OFF)))
		return 0;
	ret = dmg_add(p->dmg, refs_le64(row->key + REFS_PC_CHILD_OFF));
	if (ret > 0)
		p->added = true;
	return ret < 0 ? ret : 0;
}

static int dmg_below(struct refs_volume *vol, struct refs_dmg *dmg)
{
	const struct refs_global_root *g =
		&vol->ck.groots[REFS_ROOT_PARENT_CHILD];
	struct refs_tree t = { .pc = &vol->pc,
			       .cmap = g->real ? NULL : &vol->cmap,
			       .root = &vol->ck.roots[REFS_ROOT_PARENT_CHILD],
			       .table_id = g->table_id };
	struct wg_pc p = { .dmg = dmg };
	int ret;

	do {
		p.added = false;
		ret = refs_tree_iter(&t, pc_below, &p, NULL);
	} while (!ret && p.added);
	return ret;
}

static int rec_dir(void *ctx, const struct refs_object *o)
{
	struct wg_rec *c = ctx;
	struct refs_tree t = {};
	u32 schema;
	int ret;

	ret = refs_obj_schema(c->vol, o, &schema);
	if (ret)
		return ret;
	if (schema != WG_SCHEMA_DIR)
		return 0;
	t.pc = &c->pc;
	t.cmap = &c->vol->cmap;
	t.root = &o->root;
	t.table_id = o->id;
	c->cur = o->id;
	c->root = &o->root;
	ret = refs_tree_iter(&t, rec_row, c, NULL);
	if (c->ret)
		return c->ret;
	if (ret < 0)
		return ret;
	return c->old || c->noname ? REFS_ITER_STOP : 0;
}

/**
 * refs_wgate_volume() - refuse a volume upgraded from an older version
 * @vol: the open volume
 * @msg: gets "not supported yet: upgraded volume" on a refusal
 * @len: room in @msg
 *
 * Walks every directory table (034 FR-002, spec Open 2): a record whose
 * schema is not the version's own (F-REC-003, F-REC-004), as an upgrade
 * leaves on records nobody opened since (F-REC-083), refuses writing; so
 * does, on a 3.4 volume upgraded to 3.7 or 3.14, a directory record
 * without a name row (dir_has_name()). Exempt: the three 0x520 records
 * Server 2025 leaves at the old schema (sys520_kept()), and since spec 045
 * the older records old_ok() names, which the writer converts.
 *
 * Return: 0, -EROFS with @msg set, -EOPNOTSUPP for a version other than
 * 3.4, 3.7, 3.14, or the reader's error.
 */
int refs_wgate_volume(struct refs_volume *vol, char *msg, size_t len)
{
	struct wg_rec c = { .vol = vol };
	int ret;

	if (!vol || vol->vbr.v1x || vol->vbr.major != 3)
		return -EOPNOTSUPP;
	/*
	 * spec 046 FR-022 to FR-028: the 3.1/3.2 record form is written since
	 * W-1 and W-4 are answered (F-WR-087); what the facts do not cover is
	 * refused per operation (a record tree past level 3, W-3a; W-7b)
	 */
	ret = refs_wns_policy_get(vol->vbr.minor, &c.pol);
	if (ret)
		return ret;
	c.upgraded34 = vol->vbr.minor > 4 &&
		       !(vol->vbr.flags & REFS_VBR_FLAG_LINKS);
	/*
	 * spec 056 FR-012: an unreadable page of a directory table refuses
	 * per operation; the object table's own pages are read through the
	 * volume's context, without the hook
	 */
	c.pc = vol->pc;
	c.pc.bad = rec_bad;
	c.pc.bad_ctx = &c;
	ret = refs_obj_iter(vol, rec_dir, &c);
	if (!ret && !c.ret && c.dmg)
		ret = dmg_below(vol, c.dmg);
	if (!ret && !c.ret && !c.old && !c.noname && c.dmg) {
		if (vol->pc.dmg) {
			refs_free(vol->pc.dmg->ids);
			refs_free(vol->pc.dmg);
		}
		vol->pc.dmg = c.dmg;
		c.dmg = NULL;
	}
	if (c.dmg) {
		refs_free(c.dmg->ids);
		refs_free(c.dmg);
	}
	if (c.ret)
		return c.ret;
	if (ret < 0)
		return ret;
	if (c.noname)
		return say(msg, len,
			   "upgraded volume (directory record without name row)");
	if (c.old)
		return say(msg, len, "upgraded volume");
	return 0;
}

/*
 * Upgrade paths (F-WR-125 "Added 2026-12-08 (Q-108 (2), upgrade paths)",
 * F-CKPT-054, F-CKPT-028, F-WR-067; owner decision for 2.0.0-beta2): the
 * writer takes a volume only in one of the forms below, keyed by version,
 * boot sector flags (+0x2C), checkpoint flags (+0x78) and, for the Server
 * 2025 upgrade, the payload offset of the log control records
 * (F-LOG-004). Every other combination of values the allow-list knows one
 * by one is refused here with the path it names; values the allow-list
 * does not know are refused there (refs_wallow_volume()).
 */
#define WG_VBR_FROM31		0x0A	/* a 3.1 or 3.2 source (F-WR-067) */
#define WG_CK_2000		0x2000	/* F-CKPT-028 */
#define WG_LOG_ANY		0	/* the log is not looked at */

static const struct {
	u8 minor;
	u32 vbr;
	u32 ck;
	u32 log;
} wg_paths[] = {
	{ 1, 0x0A, 0x0, WG_LOG_ANY },		/* F-V31-003, F-V31-009 */
	{ 2, 0x0A, 0x2, WG_LOG_ANY },		/* F-V32-003, F-V32-004 */
	{ 3, 0x06, 0x2, WG_LOG_ANY },		/* F-V32-003, F-V32-004 */
	{ 4, 0x06, 0x2, WG_LOG_ANY },		/* F-WR-010, F-WR-022 */
	{ 7, 0x26, 0x2, WG_LOG_ANY },		/* F-WR-010, F-WR-022 */
	{ 14, 0x66, 0x2682, WG_LOG_ANY },	/* F-WR-010, F-WR-022 */
	{ 14, 0x66, 0x26C2, WG_LOG_ANY },	/* Dev Drive, F-WR-072 */
	/*
	 * on a resilient Storage Spaces space the integrity state stays on,
	 * bit 0x2 clear (F-CKPT-056, V): kept as found
	 */
	{ 14, 0x66, 0x2680, WG_LOG_ANY },
	{ 7, 0x26, 0x0, WG_LOG_ANY },
	{ 4, 0x06, 0x0, WG_LOG_ANY },
	/* deduplicated by Server 2025; 0x20 cleared by our commit (F-CKPT-055) */
	{ 14, 0x66, 0x27B2, WG_LOG_ANY },
	{ 14, 0x66, 0x2792, WG_LOG_ANY },
	/* 3.4 (or 3.3) upgraded to 3.7 by Server 2022 (F-WR-125) */
	{ 7, 0x06, 0x2, WG_LOG_ANY },
	/* 3.4 (or 3.3) upgraded to 3.14 by Server 2025 (F-WR-125) */
	{ 14, 0x06, 0x2602, 0x40 },
	/*
	 * 3.7 upgraded to 3.14 by Server 2025 or refs-upgrade U3: 3.7's flags
	 * word, the upgrade's checkpoint flags, a new log in the 0x40 form
	 * (F-WR-126 "Order", "The log", "Windows on refs-upgrade's own
	 * results"; spec 045 Open 2)
	 */
	{ 14, 0x26, 0x2602, 0x40 },
};

/**
 * refs_wgate_path() - is a volume's form one of the paths the writer takes
 * @minor: minor version
 * @vbr: boot sector flags
 * @ck: checkpoint flags
 * @log: payload offset of the log control records (0x38 or 0x40), or 0
 *	when they could not be read
 * @msg: gets the refusal, naming the path
 * @len: room in @msg
 *
 * Return: 0 when on the list or left to the allow-list (a value it does
 * not know); -EROFS with @msg set for a known path the writer does not
 * take and for any other combination of known values.
 */
int refs_wgate_path(u8 minor, u32 vbr, u32 ck, u32 log, char *msg,
		    size_t len)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(wg_paths); i++)
		if (wg_paths[i].minor == minor && wg_paths[i].vbr == vbr &&
		    wg_paths[i].ck == ck &&
		    (wg_paths[i].log == WG_LOG_ANY || wg_paths[i].log == log))
			return 0;
	if (msg && len)
		msg[0] = 0;
	if (vbr == WG_VBR_FROM31 && minor >= 4) {
		if (msg && len)
			snprintf(msg, len,
				 "not supported yet: writing a 3.1 or 3.2 volume upgraded to 3.%u (boot sector flags 0x%x)",
				 minor, vbr);
		return -EROFS;
	}
	/* spec 046 FR-006: 3.1 to 3.3 only in their native form */
	if (refs_wver_old_layout(minor)) {
		if (msg && len)
			snprintf(msg, len,
				 "not supported yet: writing 3.%u with boot sector flags 0x%x, checkpoint flags 0x%x",
				 minor, vbr, ck);
		return -EROFS;
	}
	if (minor == 14 && !(vbr & REFS_VBR_FLAG_LINKS) &&
	    (!(ck & WG_CK_2000) || log == 0x38)) {
		if (msg && len)
			snprintf(msg, len,
				 "not supported yet: writing a Windows 11 upgrade to 3.14 (checkpoint flags 0x%x)",
				 ck);
		return -EROFS;
	}
	if (minor == 14 && (vbr == 0x06 || vbr == 0x26) && ck == 0x2602)
		return say(msg, len,
			   "writing a Server 2025 upgrade whose log is not in the 3.14 form");
	if (!refs_wallow_vbr_flags(minor, vbr) ||
	    !refs_wallow_ckpt_flags(minor, ck))
		return 0;
	if (msg && len)
		snprintf(msg, len,
			 "not supported yet: writing 3.%u with boot sector flags 0x%x, checkpoint flags 0x%x",
			 minor, vbr, ck);
	return -EROFS;
}

/*
 * The payload offset of both log control records (F-LOG-001: the
 * logfile information table, objects 0x09 and 0x0A, row 1, +0x18 and
 * +0x20 the control blocks; F-LOG-003, F-LOG-004: the record header at
 * +0x78 of the block, its payload offset at +0x28). 0 when they cannot be
 * read or differ.
 */
#define WG_LOG_OBJ		0x09
#define WG_LOG_ROW_LEN		0x30
#define WG_LOG_CTL0		0x18
#define WG_LOG_REC		0x78
#define WG_LOG_POFF		0x28

static int log_row(void *ctx, const struct refs_row *row)
{
	u64 *ctl = ctx;

	if (row->key_len != 4 || refs_le32(row->key) != 1 ||
	    row->val_len < WG_LOG_ROW_LEN)
		return 0;
	ctl[0] = refs_le64(row->val + WG_LOG_CTL0);
	ctl[1] = refs_le64(row->val + WG_LOG_CTL0 + 8);
	return REFS_ITER_STOP;
}

/**
 * refs_wgate_log_poff() - the payload offset of the log control records
 * @vol: the open volume
 *
 * Return: 0x38 or 0x40 as both control records hold it (F-LOG-004), or 0
 * when they cannot be read or differ.
 */
u32 refs_wgate_log_poff(struct refs_volume *vol)
{
	u8 b[WG_LOG_REC + WG_LOG_POFF + 4];
	u64 ctl[2] = {};
	struct refs_object o;
	u32 poff = 0, p;
	int i;

	if (refs_obj_lookup(vol, WG_LOG_OBJ, &o) == 0) {
		struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
				       .root = &o.root,
				       .table_id = WG_LOG_OBJ };

		if (refs_tree_iter(&t, log_row, ctl, NULL) < 0)
			return 0;
	}
	for (i = 0; i < 2; i++) {
		if (!ctl[i] || ctl[i] >= vol->vbr.clusters ||
		    refs_dev_read(vol->dev, ctl[i] * vol->vbr.cluster_size, b,
				  sizeof(b)) ||
		    memcmp(b, "MLog", 4))
			return 0;
		p = refs_le32(b + WG_LOG_REC + WG_LOG_POFF);
		if (i && p != poff)
			return 0;
		poff = p;
	}
	return poff;
}

/**
 * refs_wgate_unclean() - a read-write mount of a volume that was not shut
 *	down cleanly (spec 042 FR-006), after spec 041's replay hook
 * @vol: the volume, opened by the reader
 * @clock: the clock of the discard checkpoint the mount's read-write
 *	replay wrote (refs_replay_prepare(), struct refs_replay @clock), or 0
 * @msg: gets the reason of a refusal, for the caller to print
 * @len: room in @msg (REFS_WGATE_MSG_LEN)
 *
 * The newest checkpoint without the clean payload (F-WR-006, F-CKPT-048)
 * means the redo log holds work Windows did not finish. The drivers run
 * spec 041's replay for such a volume before these gates (kernel
 * refs_kreplay_rw(), refs-fuse write_start()); a replay refusal ends the
 * mount there with 041's line. What is left for this check:
 *  - the discard checkpoint of the mount's own replay (041 FR-003,
 *    FR-037: newest, no payload) is accepted when @clock names it;
 *  - every other volume without the payload is refused: one the replay
 *    does not cover (refs_replay_needed() false), one opened before the
 *    replay wrote, and every caller that did not replay (@clock 0).
 * A read-only mount never replays and still reads the last checkpoint.
 * See specs/042-plain-rw/IMPL-NOTES.md, "The merged flow".
 *
 * Return: 0 for a clean volume or the replay's own checkpoint; -EROFS
 * with @msg set.
 */
int refs_wgate_unclean(struct refs_volume *vol, u64 clock, char *msg,
		       size_t len)
{
	if (!vol->ck.unclean)
		return 0;
	if (clock && vol->ck.clock == clock)
		return 0;
	/*
	 * spec 046 FR-005: 3.1 to 3.3 replay as 3.4 does since F-LOG-019's
	 * seventh pass (W-9); a volume the replay did not take stays here
	 */
	return say(msg, len, "volume not shut down cleanly");
}

/* refs_wgate_path() on an open volume */
static int wg_path(struct refs_volume *vol, char *msg, size_t len)
{
	const struct refs_vbr *v = &vol->vbr;

	return refs_wgate_path(v->minor, v->flags, vol->ck.flags,
			       v->minor == 14 &&
			       (!(v->flags & REFS_VBR_FLAG_LINKS) ||
				refs_wns_up37(v)) ?
			       refs_wgate_log_poff(vol) : WG_LOG_ANY, msg, len);
}

/*
 * The 3.14 checkpoint layouts the writer keeps (F-CKPT-052; owner decision
 * 2026-12-14 on F-WR-125 "Q-119 (b)"): Server 2025's (self offset 0xE8)
 * and Windows 11's exactly as the facts give it (refs_wckpt_w11_layout():
 * self offset 0xE0, the root offset array at +0xA8, the extra area at
 * +0xA4's 0x3A8 with flag 0x2000). A commit and the clean dismount write
 * the layout of the newest checkpoint (refs_wckpt_build()); Windows 11
 * writes nothing else, Server 2025 rewrites it to its own at its first
 * read-write mount, and both accept it from another writer. Any other
 * layout is refused, decided before a replay, which would write a
 * checkpoint too. A volume whose upgrade path the writer does not take (a
 * Windows 11 upgrade, a 3.1 or 3.2 source) keeps its own reason, as after
 * a replay (refs_wgate_path()).
 */
#define WG_CK_SELF_314		0xE8

static int wg_ckpt_layout(struct refs_volume *vol, char *msg, size_t len)
{
	bool known;
	u32 self;
	u8 *b;
	int ret;

	if (vol->vbr.minor != 14)
		return 0;
	b = refs_zalloc(REFS_WCKPT_W11_END);
	if (!b)
		return -ENOMEM;
	ret = refs_dev_read(vol->dev, vol->sb.ckpt_lcn[vol->ck.copy] *
			    vol->vbr.cluster_size, b, REFS_WCKPT_W11_END);
	self = refs_le32(b + REFS_CKPT_SELF_REF_OFF);
	known = self == WG_CK_SELF_314 ||
		refs_wckpt_w11_layout(b, REFS_WCKPT_W11_END);
	refs_free(b);
	if (ret || known)
		return ret;
	/* an upgrade path the writer does not take keeps its own reason */
	ret = wg_path(vol, msg, len);
	if (ret)
		return ret;
	if (msg && len)
		snprintf(msg, len,
			 "not supported yet: a 3.14 checkpoint layout the facts do not describe (self offset 0x%x)",
			 self);
	return -EROFS;
}

/**
 * refs_wgate_early() - the mount gates a replay cannot change
 * @vol: the volume, opened by the reader
 * @flags: as refs_wgate_mount()
 * @msg: gets the reason of a refusal, for the caller to print
 * @len: room in @msg (REFS_WGATE_MSG_LEN)
 *
 * Spec 042 FR-006: decided before spec 041's replay, so a volume the
 * writer refuses is never replayed: the request (without it -EROFS); a
 * version other than 3.1 to 3.4, 3.7, 3.14, or one whose readiness switch
 * is off (spec 046 FR-042, refs_wver_ready()); a half-done refs-upgrade
 * (the newest checkpoint's version is not the boot sector's, spec 043
 * FR-022); a
 * read-only device (spec 056 FR-002); a metadata checksum other
 * than CRC-64 (F-VBR-012); a 3.14 checkpoint in a layout other than
 * Server 2025's and Windows 11's (wg_ckpt_layout(), F-CKPT-052).
 *
 * Return: 0, -EROFS with @msg set, -EINVAL without a volume, or a read
 * error.
 */
int refs_wgate_early(struct refs_volume *vol, unsigned int flags, char *msg,
		     size_t len)
{
	const struct refs_vbr *v;
	const char *gaps;

	if (msg && len)
		msg[0] = 0;
	if (!(flags & REFS_WGATE_RW)) {
		if (msg && len)
			snprintf(msg, len, "writing was not asked for (-o rw)");
		return -EROFS;
	}
	if (!vol)
		return -EINVAL;
	v = &vol->vbr;
	if (v->v1x || v->major != 3 || !refs_wckpt_ver_get(v->minor)) {
		if (msg && len)
			snprintf(msg, len, "not supported yet: writing ReFS %u.%u",
				 v->major, v->minor);
		return -EROFS;
	}
	/* spec 046 FR-001, FR-042: the version's readiness switch */
	if (!(flags & REFS_WGATE_UPGRADE) && !refs_wver_ready(v->minor, &gaps)) {
		if (msg && len)
			snprintf(msg, len,
				 "not supported yet: writing ReFS 3.%u (%s)",
				 v->minor, gaps ? gaps : "not ready");
		return -EROFS;
	}
	/* the newest checkpoint of a half-done refs-upgrade (spec 043 FR-022) */
	if (vol->ck.major != v->major || vol->ck.minor != v->minor)
		return say(msg, len,
			   "half-done refs-upgrade; run refs-upgrade again");
	if (flags & REFS_WGATE_RODEV) {
		if (msg && len)
			snprintf(msg, len, "%s", REFS_WGATE_RODEV_MSG);
		return -EROFS;
	}
	if (refs_wr_vbr_csum_check(v))
		return say(msg, len, "metadata checksum other than CRC-64");
	return wg_ckpt_layout(vol, msg, len);
}

/*
 * Spec 046 FR-002, FR-006: a 3.1 to 3.3 checkpoint has its references from
 * self offset 0xD0 (F-V31-002, F-V32-004); 0xE8 on 3.3 is a newer driver's
 * under an upgrade cap (F-V32-010, F-WR-087), any other value unknown.
 */
#define WG_CK_SELF_OLD		0xD0
#define WG_CK_SELF_CAPPED	0xE8

static int wg_old_ckpt(struct refs_volume *vol, char *msg, size_t len)
{
	u8 b[REFS_CKPT_SELF_REF_OFF + 4];
	u32 self;
	int ret;

	if (!refs_wver_old_layout(vol->vbr.minor))
		return 0;
	ret = refs_dev_read(vol->dev, vol->sb.ckpt_lcn[vol->ck.copy] *
			    vol->vbr.cluster_size, b, sizeof(b));
	if (ret)
		return ret;
	self = refs_le32(b + REFS_CKPT_SELF_REF_OFF);
	if (self == WG_CK_SELF_OLD)
		return 0;
	if (self == WG_CK_SELF_CAPPED && vol->vbr.minor == 3)
		return say(msg, len,
			   "a 3.3 volume a newer Windows wrote under an upgrade cap");
	if (msg && len)
		snprintf(msg, len,
			 "not supported yet: unknown checkpoint self offset 0x%x",
			 self);
	return -EROFS;
}

/**
 * refs_wgate_mount_replayed() - may this mount write, after its replay
 * @vol: the volume, opened by the reader (again, after a replay that wrote)
 * @flags: as refs_wgate_mount()
 * @clock: the discard checkpoint's clock of the mount's own read-write
 *	replay, or 0 (refs_wgate_unclean())
 * @msg: gets the reason of a refusal, for the caller to print
 * @len: room in @msg (REFS_WGATE_MSG_LEN)
 *
 * In this order (034 FR-033, FR-034; spec 042 FR-006; spec 041):
 * refs_wgate_early(); a volume not shut down cleanly
 * (refs_wgate_unclean()); the other refusals of 030 (3.4 and 3.7 at
 * 64 KiB clusters; a log position a writer cannot keep, F-WR-003); an
 * upgrade path the writer does not take (refs_wgate_path()); an upgraded
 * volume (FR-002); then the allow-list (FR-035). Nothing is written; a
 * refused volume can still be mounted read-only.
 *
 * Return: 0 when writing may start; -EROFS with @msg set; or the reader's
 * error.
 */
int refs_wgate_mount_replayed(struct refs_volume *vol, unsigned int flags,
			      u64 clock, char *msg, size_t len)
{
	const struct refs_vbr *v;
	int ret;

	ret = refs_wgate_early(vol, flags, msg, len);
	if (ret)
		return ret;
	v = &vol->vbr;
	ret = refs_wgate_unclean(vol, clock, msg, len);
	if (ret)
		return ret;
	/* 64 KiB clusters on 3.4 and 3.7 are written as at 4 KiB (F-WR-115) */
	if (refs_wckpt_log_ok(vol->ck.log_lsn, 0))
		return say(msg, len, "log position");
	ret = wg_path(vol, msg, len);
	if (ret)
		return ret;
	ret = wg_old_ckpt(vol, msg, len);
	if (ret)
		return ret;
	/* refs-upgrade converts no record: the 3.1 form is no reason there */
	if (!(flags & REFS_WGATE_UPGRADE) ||
	    refs_wver_recform(v->minor) != REFS_RF_31) {
		ret = refs_wgate_volume(vol, msg, len);
		if (ret)
			return ret;
	}
	return refs_wallow_volume(vol, msg, len);
}

/**
 * refs_wgate_mount() - may this mount write
 * @vol: the volume, opened by the reader
 * @flags: REFS_WGATE_RW when writing was asked for (refs_wgate_asked());
 *	REFS_WGATE_RODEV for a device that cannot be written; REFS_WGATE_UPGRADE for refs-upgrade's
 *	check of a source (no readiness switch, no 3.1 record-form refusal)
 * @msg: gets the reason of a refusal, for the caller to print
 * @len: room in @msg (REFS_WGATE_MSG_LEN)
 *
 * refs_wgate_mount_replayed() without a replay: a volume not shut down
 * cleanly is refused.
 *
 * Return: 0 when writing may start; -EROFS with @msg set; or the reader's
 * error.
 */
int refs_wgate_mount(struct refs_volume *vol, unsigned int flags, char *msg,
		     size_t len)
{
	return refs_wgate_mount_replayed(vol, flags, 0, msg, len);
}

/**
 * refs_wgate_poison() - stop all writes of the mount after an error
 * @g: the mount's gate state
 * @tx: its transaction handle, or NULL when none was begun
 * @err: the checksum, consistency or I/O error found while writing
 *
 * 034 FR-036: the running transaction is aborted and the handle poisoned
 * (030 refs_wtx_poison()), every later change fails with -EIO
 * (refs_wgate_check()), reading continues from the last committed
 * checkpoint. The first error is kept.
 *
 * Return: the error that poisoned the mount.
 */
int refs_wgate_poison(struct refs_wgate *g, struct refs_wtx *tx, int err)
{
	if (!err)
		err = -EIO;
	if (!g->poisoned) {
		g->poisoned = true;
		g->err = err;
	}
	if (tx && refs_wtx_state(tx) != REFS_WTX_NONE)
		refs_wtx_poison(tx, err);
	return g->err;
}

/**
 * refs_wgate_check() - may the mount still change anything
 * @g: the mount's gate state
 *
 * Return: 0, or -EIO once the mount is poisoned.
 */
int refs_wgate_check(const struct refs_wgate *g)
{
	return g->poisoned ? -EIO : 0;
}

/*
 * The per-entry gate (T015, FR-030): one table of the features 2.1 does
 * not write. Facts, all V: the attributes reparse point 0x400, extended
 * attributes 0x40000 and encrypted 0x4000 (F-WR-074, F-NS-017, F-WR-084);
 * the reparse tag in the standard information +0x54 (F-REC-021); the EA
 * size at +0x50 on 3.14 (F-REC-020); the rows 0xC0 (reparse point,
 * F-REC-077), 0xD0 and 0xE0 (EAs, F-FEAT-054), 0x100 (EFS, F-WR-084);
 * stream snapshots as stream table rows of other elements than 0x1000
 * and a set header other than (0x1001, 1) (F-FEAT-011 to F-FEAT-013) or
 * snapshot values (flags 0x1C000000, 0x9C000000, F-FEAT-016); the record's
 * schema (FR-002, F-REC-003, F-REC-004); the deduplication tag
 * 0x80000013 at +0x54 (F-WR-081, spec 051 FR-001).
 */
#define WG_ATTR_REPARSE		0x400
#define WG_ATTR_EFS		0x4000
#define WG_ATTR_EA		0x40000
#define WG_SI0			0x28
#define WG_SI_ATTR		0x20
#define WG_SI_EA		0x50
#define WG_SI_REPARSE		0x54
#define WG_SNAP_FLAGS		0x1C000000	/* with 0x80000000 on sparse */
#define WG_PREFIX		8
#define WG_SCHEMA_FILE31	0x110
#define WG_SCHEMA_DIR31		0x170
#define WG_TAG_DEDUP		0x80000013U

struct wg_entry {
	unsigned int found;
	int err;
};

/* The attribute type of a record row (simple, compact or non-compact key) */
static u16 wg_row_type(const struct refs_row *row)
{
	const u8 *lk = row->key + WG_PREFIX;

	if (row->key_len < WG_PREFIX + 6)
		return 0;
	if ((refs_le16(lk) == 1 || refs_le16(lk) == 2) &&
	    refs_le16(lk + 2) == 0x8000)
		return refs_le16(lk + 4);
	if (refs_le16(lk) == 3 && !refs_le16(lk + 2) &&
	    row->key_len >= WG_PREFIX + 0x22)
		return refs_le16(lk + 0x20);	/* F-STRM-014 */
	return refs_le16(lk);
}

/* A stream set element key (24 bytes) at the end of @row's key, or NULL */
static const u8 *wg_elem(const struct refs_row *row)
{
	return row->key_len >= WG_PREFIX + 32 ?
	       row->key + row->key_len - 24 : NULL;
}

static int wg_row_cb(void *ctx, const struct refs_row *row)
{
	struct wg_entry *g = ctx;
	u16 t = wg_row_type(row);
	const u8 *el;

	switch (t) {
	case 0xC0:
		g->found |= REFS_WGATE_F_REPARSE;
		break;
	case 0xD0:
	case 0xE0:
		g->found |= REFS_WGATE_F_EA;
		break;
	case 0x100:
		g->found |= REFS_WGATE_F_EFS;
		break;
	case 0xB0:
		if (row->val_len >= 4 &&
		    (refs_le32(row->val) & ~0x80000000U) == WG_SNAP_FLAGS)
			g->found |= REFS_WGATE_F_SNAPSHOT;
		break;
	case 0x80:
	case 0x200:
		el = wg_elem(row);
		if (!el || (refs_le16(row->key + WG_PREFIX) == 1 &&
			    t == 0x80))
			break;	/* resident 3.14 data or 3.4's one row */
		if (refs_le64(el) == 8 && row->val_len >= 0x0C &&
		    (refs_le64(row->val) != 0x1001 ||
		     refs_le32(row->val + 8) != 1))
			g->found |= REFS_WGATE_F_SNAPSHOT;
		else if (refs_le64(el) != 8 && refs_le64(el) != 0x1000)
			g->found |= REFS_WGATE_F_SNAPSHOT;
		break;
	default:
		break;
	}
	return 0;
}

/**
 * refs_wgate_feature() - the name of a feature bit of refs_wgate_entry()
 * @bit: one REFS_WGATE_F_* bit
 *
 * Return: a short name for the log line (constitution II).
 */
const char *refs_wgate_feature(unsigned int bit)
{
	switch (bit) {
	case REFS_WGATE_F_REPARSE:
		return "reparse point";
	case REFS_WGATE_F_EA:
		return "extended attributes";
	case REFS_WGATE_F_EFS:
		return "EFS encryption";
	case REFS_WGATE_F_SNAPSHOT:
		return "stream snapshots";
	case REFS_WGATE_F_SCHEMA:
		return "a record of another version";
	case REFS_WGATE_F_DEDUPTAG:
		return "a deduplicated file";
	default:
		return "an unknown feature";
	}
}

/**
 * refs_wgate_entry() - may an entry be changed (T015, FR-030)
 * @pc: page context of the volume (a record's child pages)
 * @cmap: its container map
 * @holder: the directory whose table holds the record (F-REC-008)
 * @rec: the record (a file's or a directory's own)
 * @len: its length
 * @dir: a directory's own record
 * @allow: REFS_WGATE_F_* bits the operation may meet (a rename of a
 *	reparse point, FR-030's owner exceptions; 2.4: specs 051 and 054)
 * @feature: set to the first refused bit's name (refs_wgate_feature())
 *
 * REFS_WGATE_F_EFS in @allow counts only where EFS entries are written
 * (refs_wpolicy_feat_get(): 3.14, spec 054 FR-001); there an operation
 * that may not meet an encrypted entry needs its key (054 FR-004).
 *
 * Return: 0 when the entry may be changed; -EOPNOTSUPP with @feature for
 * a feature the operation does not allow; -EACCES with @feature when that
 * feature is EFS on a version that writes EFS entries; a reader error.
 */
int refs_wgate_entry(const struct refs_pctx *pc, const struct refs_cmap *cmap,
		     u64 holder, const u8 *rec, u32 len, bool dir,
		     unsigned int allow, const char **feature)
{
	const struct refs_wpolicy_feat *fp;
	const struct refs_wns_policy *pol;
	struct refs_tree t = {};
	struct wg_entry g = {};
	u32 attr, bit, fs, ds;
	bool efs = false;
	int ret;

	*feature = NULL;
	ret = refs_wns_policy_get(pc->v->minor, &pol);
	if (!ret) {
		fs = pol->file_schema;
		ds = pol->dir_schema;
	} else if (refs_wver_recform(pc->v->minor) == REFS_RF_31) {
		/* no writer table: the 3.1 form (F-V31-006, F-V31-007) */
		fs = WG_SCHEMA_FILE31;
		ds = WG_SCHEMA_DIR31;
	} else {
		return ret;
	}
	if (len < 0xA8 || refs_le32(rec) != 0xA8)
		return -REFS_EFSCORRUPTED;
	if (refs_le32(rec + 0x0C) != (dir ? ds : fs))
		g.found |= REFS_WGATE_F_SCHEMA;
	attr = refs_le32(rec + WG_SI0 + WG_SI_ATTR);
	if ((attr & WG_ATTR_REPARSE) || refs_le32(rec + WG_SI0 + WG_SI_REPARSE))
		g.found |= REFS_WGATE_F_REPARSE;
	if (refs_le32(rec + WG_SI0 + WG_SI_REPARSE) == WG_TAG_DEDUP)
		g.found |= REFS_WGATE_F_DEDUPTAG;
	if ((attr & WG_ATTR_EA) ||
	    (pc->v->minor == 14 && refs_le32(rec + WG_SI0 + WG_SI_EA)))
		g.found |= REFS_WGATE_F_EA;
	if (attr & WG_ATTR_EFS)
		g.found |= REFS_WGATE_F_EFS;
	t.pc = pc;
	t.cmap = cmap;
	t.table_id = holder;
	t.emb = rec;
	t.emb_len = len;
	ret = refs_tree_iter(&t, wg_row_cb, &g, NULL);
	if (ret < 0)
		return ret;
	/*
	 * 2.4 (spec 050 FR-002): entries with EAs are changed like others
	 * where EAs are written (refs_wpolicy_feat_get(): 3.14, F-WR-080);
	 * a record of another schema keeps its refusal (F-WR-129: old-form
	 * records with EAs are not covered)
	 */
	if (!refs_wpolicy_feat_get(pc->v->minor, &fp)) {
		if (fp->ea_write && !(g.found & REFS_WGATE_F_SCHEMA))
			g.found &= ~REFS_WGATE_F_EA;
		efs = fp->efs_write;
	}
	/*
	 * 2.4 (spec 054 FR-001): encrypted entries take the operations of
	 * FR-002 and FR-003 where EFS exists (3.14, F-FEAT-038, F-WR-084);
	 * elsewhere 0x4000 stays a refused feature
	 */
	if (!efs)
		allow &= ~REFS_WGATE_F_EFS;
	g.found &= ~allow;
	for (bit = 1; bit <= REFS_WGATE_F_LAST; bit <<= 1)
		if (g.found & bit) {
			*feature = refs_wgate_feature(bit);
			return bit == REFS_WGATE_F_EFS && efs ? -EACCES :
			       -EOPNOTSUPP;
		}
	return 0;
}
