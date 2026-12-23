// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_upgrade_check.c - the checks of refs-upgrade before anything is
 * written (spec 043 block C, FR-009, FR-010, FR-012 to FR-016): the clean
 * test, the strict checker, the census through the writer's per-file
 * policy, the change journal, the cluster size, the space, and the
 * writer's own mount gate (a read-only device, the allow-list).
 * Read-only.
 *
 * Choices, not spec text:
 *  - the census walks every directory table as the writer's gate does and
 *    asks the writer's per-entry gate (refs_wgate_entry()) for each record;
 *    a record is counted under the first feature the gate names, so the
 *    list follows the writer (FR-013);
 *  - the space estimate takes, for every global table the step's
 *    transaction may rewrite, its depth plus one pages (a copy-on-write path
 *    and one split), and needs them free in the first metadata container
 *    and in the allocator's budget with the writer's margin left (037
 *    FR-015).
 */
#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_alloc_load.h"
#include "refs_btree.h"
#include "refs_le.h"
#include "refs_log.h"
#include "refs_obj.h"
#include "refs_page.h"
#include "refs_upgrade.h"
#include "refs_util.h"
#include "refs_wgate.h"
#include "refs_wns.h"

#define KEY_OWN		0x10	/* F-NS-002 */
#define KEY_NAME	0x30	/* F-NS-003 */
#define KEY_REC40	0x40	/* F-NS-005 */
#define SUB_RECORD	1
#define SCHEMA_DIR	0x130	/* F-OBJ-024 */
#define OBJ_SYSDIR	0x520	/* F-WR-069 */
#define NAME_OFF	4	/* the name after type and sub-type (F-NS-003) */

static __printf(4, 5) int say(char *err, size_t errlen, int code,
			       const char *fmt, ...);

static int say(char *err, size_t errlen, int code, const char *fmt, ...)
{
	va_list ap;

	if (err && errlen) {
		va_start(ap, fmt);
		vsnprintf(err, errlen, fmt, ap);
		va_end(ap);
	}
	return code;
}

/**
 * refs_upg_clean() - was the volume shut down cleanly (FR-010)
 * @vol: the open volume
 * @s: the step (for the message)
 * @err: gets the refusal
 * @errlen: room in @err
 *
 * The newest checkpoint carries the clean payload (offset and length 0x20,
 * F-CKPT-048, F-WR-006) and its log position equals both LSNs of the newer
 * log control area (F-WR-003, F-WR-009, F-WR-012). The log is never
 * touched here, whatever the answer.
 *
 * Return: 0, or REFS_UPG_EXIT_REFUSED with @err set.
 */
int refs_upg_clean(struct refs_volume *vol, const struct refs_upg_step *s,
		   char *err, size_t errlen)
{
	struct refs_log_info li;
	const struct refs_ckpt *ck = &vol->ck;
	bool clean;

	clean = ck->pl_len == REFS_WCKPT_PAYLOAD_LEN && ck->pl_off;
	if (clean && (refs_log_find(vol, &li) || !li.have_ctl ||
		      ck->log_lsn != li.ctl_lsn[0] || ck->log_lsn != li.ctl_lsn[1]))
		clean = false;
	if (clean)
		return 0;
	/*
	 * spec 048 FR-005 with 043 FR-010: refs-upgrade never replays. Since
	 * F-LOG-019's seventh pass (W-9) linux-refs replays 3.1 to 3.3 logs
	 * as 3.4's, and since spec 046 (2026-12-15) it writes 3.1 and 3.2
	 * too, so all three are replayed read-write by linux-refs 2.3 where
	 * its rules allow, or on their Windows
	 */
	return say(err, errlen, REFS_UPG_EXIT_REFUSED,
		   "not shut down cleanly: mount it read-write with linux-refs %s or on the Windows of version 3.%u (%s) to replay its log, then run refs-upgrade again; nothing was written",
		   s->from < 4 ? "2.3" : "2.2", s->from, s->src_windows);
}

/* The census (FR-013) */
struct census {
	struct refs_volume *vol;
	struct refs_upg_census *c;
	u64 cur;
	int ret;
};

static void count(struct refs_upg_census *c, const char *feature)
{
	if (!strcmp(feature, refs_wgate_feature(REFS_WGATE_F_REPARSE)))
		c->reparse++;
	else if (!strcmp(feature, refs_wgate_feature(REFS_WGATE_F_EA)))
		c->ea++;
	else if (!strcmp(feature, refs_wgate_feature(REFS_WGATE_F_EFS)))
		c->efs++;
	else if (!strcmp(feature, refs_wgate_feature(REFS_WGATE_F_SNAPSHOT)))
		c->snapshot++;
	else
		c->schema++;
}

static bool old_taken(const struct census *w, u16 type,
		      const struct refs_row *row)
{
	u32 schema;

	if (row->val_len < REFS_IROOT_SCHEMA_OFF + 4)
		return false;
	schema = refs_le32(row->val + REFS_IROOT_SCHEMA_OFF);
	return refs_wgate_old_record(&w->vol->vbr, w->cur, type, schema);
}

static int census_row(void *ctx, const struct refs_row *row)
{
	struct census *w = ctx;
	const char *feature = NULL;
	bool dir;
	u16 type;
	int ret;

	if (row->key_len < 2)
		return 0;
	type = refs_le16(row->key);
	if (type == KEY_OWN)
		dir = true;
	else if (type == KEY_REC40 ||
		 (type == KEY_NAME && row->key_len >= NAME_OFF &&
		  refs_le16(row->key + 2) == SUB_RECORD))
		dir = false;
	else
		return 0;
	w->c->files++;
	/*
	 * an older record the writer takes on this volume (U13's source: the
	 * 3.4 records Server 2022 left, F-WR-126 G-10) is no refusal here
	 */
	ret = refs_wgate_entry(&w->vol->pc, &w->vol->cmap, w->cur, row->val,
			       row->val_len, dir,
			       old_taken(w, type, row) ? REFS_WGATE_F_SCHEMA : 0,
			       &feature);
	if (ret == -EOPNOTSUPP && feature) {
		count(w->c, feature);
		return 0;
	}
	if (ret) {
		w->ret = ret;
		return ret;
	}
	return 0;
}

static int census_dir(void *ctx, const struct refs_object *o)
{
	struct census *w = ctx;
	struct refs_tree t = {};
	u32 schema;
	int ret;

	ret = refs_obj_schema(w->vol, o, &schema);
	if (ret)
		return ret;
	if (schema != SCHEMA_DIR)
		return 0;
	t.pc = &w->vol->pc;
	t.cmap = &w->vol->cmap;
	t.root = &o->root;
	t.table_id = o->id;
	w->cur = o->id;
	ret = refs_tree_iter(&t, census_row, w, NULL);
	if (w->ret)
		return w->ret;
	return ret < 0 ? ret : 0;
}

/**
 * refs_upg_census_run() - count the files the writer would keep read-only
 * @vol: the open volume
 * @c: gets the counts per feature (zeroed first)
 *
 * Every record of every directory table, through the writer's per-entry
 * gate (spec 034 T015, refs_wgate_entry()).
 *
 * Return: 0, or the reader's error.
 */
int refs_upg_census_run(struct refs_volume *vol, struct refs_upg_census *c)
{
	struct census w = { .vol = vol, .c = c };
	int ret;

	memset(c, 0, sizeof(*c));
	ret = refs_obj_iter(vol, census_dir, &w);
	if (w.ret)
		return w.ret;
	return ret < 0 ? ret : 0;
}

/* The change journal's row in the system directory (F-USN-001) */
static int jnl_row(void *ctx, const struct refs_row *row)
{
	static const char name[] = "Change Journal";
	bool *active = ctx;
	size_t n = sizeof(name) - 1, i;

	if (row->key_len != NAME_OFF + 2 * n || refs_le16(row->key) != KEY_NAME)
		return 0;
	for (i = 0; i < n; i++)
		if (refs_le16(row->key + NAME_OFF + 2 * i) != (u8)name[i])
			return 0;
	*active = true;
	return REFS_ITER_STOP;
}

/**
 * refs_upg_journal() - is the change journal on (FR-015)
 * @vol: the open volume
 * @active: gets the answer: the "Change Journal" row of object 0x520
 *	(F-USN-001)
 *
 * Return: 0, or the reader's error.
 */
int refs_upg_journal(struct refs_volume *vol, bool *active)
{
	struct refs_object o;
	struct refs_tree t = {};
	int ret;

	*active = false;
	ret = refs_obj_lookup(vol, OBJ_SYSDIR, &o);
	if (ret)
		return ret;
	t.pc = &vol->pc;
	t.cmap = &vol->cmap;
	t.root = &o.root;
	t.table_id = OBJ_SYSDIR;
	ret = refs_tree_iter(&t, jnl_row, active, NULL);
	return ret < 0 ? ret : 0;
}

/* The global tables a step's transaction may rewrite */
static const unsigned int step_roots[] = {
	REFS_ROOT_OBJECT, REFS_ROOT_OBJECT2, REFS_ROOT_ALLOC_MEDIUM,
	REFS_ROOT_ALLOC_CONTAINER, REFS_ROOT_ALLOC_SMALL, REFS_ROOT_SCHEMA,
	REFS_ROOT_SCHEMA2, REFS_ROOT_CONTAINER, REFS_ROOT_CONTAINER2,
};

/**
 * refs_upg_space_need() - pages a step's transaction may take (FR-016)
 * @s: the step
 * @vol: the open volume
 *
 * Per global table the step may rewrite: its levels plus one (the
 * copy-on-write path and one split), plus one page per added schema row
 * pair and one for object 0x40's table, two for each of objects 0x500 and
 * 0x501, four for a restarted journal's record and two for the growth of
 * table 0x21. An unreadable root counts as four levels.
 *
 * Return: pages.
 */
u64 refs_upg_space_need(const struct refs_upg_step *s, struct refs_volume *vol)
{
	u64 pages = 0;
	u32 i;

	for (i = 0; i < ARRAY_SIZE(step_roots); i++) {
		unsigned int r = step_roots[i];
		struct refs_page *pg = NULL;
		u32 depth = 4;

		if (!refs_page_read(&vol->pc,
				    refs_global_roots[r].real ? NULL : &vol->cmap,
				    &vol->ck.roots[r],
				    refs_global_roots[r].table_id, REFS_PAGE_ROOT,
				    &pg)) {
			depth = pg->level + 1;
			refs_page_put(pg);
		}
		pages += depth + 1;
	}
	if (s->nschema)
		pages += 2;
	if (s->obj40)
		pages += 1;
	/* objects 0x500 and 0x501 (row 0x520): a root page each, and a split */
	pages += 4;
	/* the journal record in object 0x520's table: its path and a split */
	if (s->journal == REFS_UPG_JNL_RESTART)
		pages += 4;
	/* table 0x21 one row per container: its growth */
	if (s->cont_migrate)
		pages += 2;
	return pages;
}

/**
 * refs_upg_space() - do the step's pages fit (FR-016)
 * @vol: the open volume
 * @s: the step
 * @err: gets the refusal
 * @errlen: room in @err
 *
 * Return: 0, REFS_UPG_EXIT_REFUSED ("not enough free space"), or
 * REFS_UPG_EXIT_IO when the allocator does not open.
 */
int refs_upg_space(struct refs_volume *vol, const struct refs_upg_step *s,
		   char *err, size_t errlen)
{
	u8 depth[ARRAY_SIZE(step_roots)];
	struct refs_alloc *al;
	u64 need, margin, budget, room;
	u32 cpp = vol->vbr.clusters_per_page, i;
	int ret;

	al = calloc(1, sizeof(*al));
	if (!al)
		return say(err, errlen, REFS_UPG_EXIT_IO, "out of memory");
	ret = refs_alloc_open(vol, NULL, al);
	if (ret) {
		free(al);
		return say(err, errlen, REFS_UPG_EXIT_IO,
			   "the allocator tables cannot be read (%d)", ret);
	}
	for (i = 0; i < ARRAY_SIZE(step_roots); i++)
		depth[i] = 2;
	margin = refs_wmargin_pages(depth, ARRAY_SIZE(depth)) * cpp;
	refs_alloc_set_margin(al, margin);
	need = refs_upg_space_need(s, vol);
	budget = refs_alloc_budget(al);
	room = refs_alloc_meta_room(al, cpp, need);
	refs_alloc_release(al);
	free(al);
	if (budget < need * cpp || room < need)
		return say(err, errlen, REFS_UPG_EXIT_REFUSED,
			   "not enough free space: the step needs %llu pages (%llu clusters) with the writer's margin of %llu clusters; nothing was written",
			   (unsigned long long)need,
			   (unsigned long long)(need * cpp),
			   (unsigned long long)margin);
	return 0;
}

/* Append to the report text */
static __printf(3, 4) void out_add(char *out, size_t outlen,
				    const char *fmt, ...);

static void out_add(char *out, size_t outlen, const char *fmt, ...)
{
	size_t at = out ? strnlen(out, outlen) : 0;
	va_list ap;

	if (!out || at + 1 >= outlen)
		return;
	va_start(ap, fmt);
	vsnprintf(out + at, outlen - at, fmt, ap);
	va_end(ap);
}

/**
 * refs_upg_census_text() - the refusal of FR-013 for a census
 * @c: the counts
 * @err: gets "not supported yet: 12 files with reparse points; ..."
 * @errlen: room in @err
 *
 * Return: 0 when every count is 0, else REFS_UPG_EXIT_REFUSED with @err set.
 */
int refs_upg_census_text(const struct refs_upg_census *c, char *err,
			 size_t errlen)
{
	static const char *const names[] = {
		"reparse points", "extended attributes", "EFS encryption",
		"stream snapshots", "records of another version",
	};
	const u64 n[] = { c->reparse, c->ea, c->efs, c->snapshot, c->schema };
	size_t at = 0, i;
	bool any = false;

	for (i = 0; i < ARRAY_SIZE(n); i++) {
		if (!n[i])
			continue;
		if (at < errlen)
			at += snprintf(err + at, errlen - at,
				       "%snot supported yet: %llu files with %s",
				       any ? "; " : "", (unsigned long long)n[i],
				       names[i]);
		any = true;
	}
	if (any && at < errlen)
		snprintf(err + at, errlen - at,
			 " (the writer of linux-refs keeps them read-only; nothing was written)");
	return any ? REFS_UPG_EXIT_REFUSED : 0;
}

/**
 * refs_upg_checks() - every check of a source before writing
 * @vol: the open source volume (read-only)
 * @s: the step
 * @rodev: the device cannot be written (for example a Storage Spaces
 *	space set up without --read-write; spaces are not detected, spec 056
 *	FR-002)
 * @out: gets the strict checker's warnings, one per line (may be NULL)
 * @outlen: room in @out
 * @err: gets the refusal
 * @errlen: room in @err
 *
 * In this order: cluster size (FR-014), clean (FR-010), the strict checker
 * (FR-012: before anything else reads the directory tables, so a damaged
 * page is reported with its finding), the writer's mount gate on the source
 * (a read-only device, the version's allow-list, FR-009,
 * FR-011), the change journal (FR-015), the census (FR-013), the space
 * (FR-016). The first refusal is the one reported.
 *
 * Return: 0, REFS_UPG_EXIT_REFUSED or REFS_UPG_EXIT_IO with @err set.
 */
int refs_upg_checks(struct refs_volume *vol, const struct refs_upg_step *s,
		    bool rodev, char *out, size_t outlen, char *err,
		    size_t errlen)
{
	struct refs_strict_report sr = {};
	struct refs_upg_census cen;
	char msg[REFS_WGATE_MSG_LEN];
	bool jnl;
	u32 i;
	int ret;

	if (out && outlen)
		out[0] = 0;
	/*
	 * F-WR-126 "64 KiB clusters" (G-7): every rule holds at 64 KiB; the
	 * traces had 512-byte sectors, 64 KiB on 4096-byte sectors was not
	 * run (Q-114 G-7)
	 */
	if (vol->vbr.cluster_size != 4096 && vol->vbr.cluster_size != 65536)
		return say(err, errlen, REFS_UPG_EXIT_REFUSED,
			   "not supported: upgrade of a %u KiB cluster volume; nothing was written",
			   vol->vbr.cluster_size / 1024);
	/* spec 048 FR-006: the 64 KiB rules are stated for 3.4 and 3.7 only */
	if (vol->vbr.cluster_size == 65536 && s->from < 4)
		return say(err, errlen, REFS_UPG_EXIT_REFUSED,
			   "not supported yet: upgrade of a 3.%u volume with 64 KiB clusters (U-6); nothing was written",
			   s->from);
	if (vol->vbr.cluster_size == 65536 && vol->vbr.sector_size != 512)
		return say(err, errlen, REFS_UPG_EXIT_REFUSED,
			   "not supported yet: upgrade of a 64 KiB cluster volume on %u-byte sectors (G-7: not run on Windows); nothing was written",
			   vol->vbr.sector_size);
	ret = refs_upg_clean(vol, s, err, errlen);
	if (ret)
		return ret;
	ret = refs_strict_run(vol, &sr);
	if (ret) {
		refs_strict_free(&sr);
		return say(err, errlen, REFS_UPG_EXIT_IO,
			   "the strict check could not run (%d)", ret);
	}
	for (i = 0; i < sr.n; i++)
		if (sr.f[i].sev == REFS_STRICT_WARN)
			out_add(out, outlen, "warning: %s %s: %s\n", sr.f[i].check,
				sr.f[i].fact, sr.f[i].text);
	if (sr.errors) {
		size_t at;

		at = snprintf(err, errlen,
			      "the volume has %u checksum or consistency errors; nothing was written:",
			      sr.errors);
		for (i = 0; i < sr.n && at < errlen; i++)
			if (sr.f[i].sev == REFS_STRICT_ERR)
				at += snprintf(err + at, errlen - at, "\n  %s %s: %s",
					       sr.f[i].check, sr.f[i].fact,
					       sr.f[i].text);
		refs_strict_free(&sr);
		return REFS_UPG_EXIT_REFUSED;
	}
	refs_strict_free(&sr);
	ret = refs_wgate_mount(vol, REFS_WGATE_RW | REFS_WGATE_UPGRADE |
			       (rodev ? REFS_WGATE_RODEV : 0), msg, sizeof(msg));
	if (ret == -EROFS)
		return say(err, errlen, REFS_UPG_EXIT_REFUSED,
			   "%s (the writer's own check of the source); nothing was written",
			   msg[0] ? msg : "refused by the writer's gate");
	if (ret)
		return say(err, errlen, REFS_UPG_EXIT_IO,
			   "the writer's check of the source failed (%d)", ret);
	ret = refs_upg_journal(vol, &jnl);
	if (ret)
		return say(err, errlen, REFS_UPG_EXIT_IO,
			   "the system directory cannot be read (%d)", ret);
	if (jnl && s->journal == REFS_UPG_JNL_REFUSE)
		return say(err, errlen, REFS_UPG_EXIT_REFUSED,
			   "not supported yet: upgrade of a 3.%u volume with a change journal (U-4: what %s does with it is not known); nothing was written",
			   s->from, s->windows);
	if (jnl && out && s->journal == REFS_UPG_JNL_RESTART)
		out_add(out, outlen,
			"note: the change journal restarts with a new ID and no records, as %s does (F-WR-126)\n",
			s->windows);
	ret = refs_upg_census_run(vol, &cen);
	if (ret)
		return say(err, errlen, REFS_UPG_EXIT_IO,
			   "the directory tables cannot be read (%d)", ret);
	ret = refs_upg_census_text(&cen, err, errlen);
	if (ret)
		return ret;
	return refs_upg_space(vol, s, err, errlen);
}
