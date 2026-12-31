// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs-info - show the identity, geometry, checkpoint state and tables of
 * a ReFS volume, and optionally verify every reachable tree (spec 003
 * FR-080, FR-081, FR-014). Read-only: the image or device is opened for
 * reading only.
 *
 * Usage: refs-info [--check] [--strict] [--json] [--force-version]
 *                  [--offset BYTES | --partition N] IMAGE
 * Exit status: 0 success (with --check: no failures; with --strict: no
 * errors), 1 --check found failures or --strict errors, 2 the volume
 * cannot be opened, the arguments are wrong, or --strict does not know
 * the version.
 *
 * --strict (spec 029 FR-009): the checks of refs_strict.c after --check,
 * on ReFS 3.4, 3.7 and 3.14.
 */
#include <getopt.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

#include "refs_crc.h"
#include "refs_le.h"
#include "refs_obj.h"
#include "refs_replay.h"
#include "refs_strict.h"
#include "refs_copy.h"
#include "refs_tool.h"
#include "refs_user.h"
#include "refs_util.h"
#include "refs_volinfo.h"
#include "refs_name.h"

/* Result of walking one tree */
struct walk {
	u64 pages;
	u64 rows;
	u64 hash;	/* CRC-64 over all keys and values in order */
	int err;
	u32 schema;
	bool cont;	/* container table: status bits left out of the hash */
};

/*
 * Status bits of container rows that the 3.14 driver rewrites in one copy
 * of the container table at mount (F-CONT-015); not compression (0x2) or
 * compaction (0x8, F-FEAT-027)
 */
#define CONT_STATUS_BITS	0x6000

/* Per global root, objects, copies, VBR copy */
struct check {
	struct walk root[REFS_CKPT_ROOT_COUNT];
	u64 objects;
	u64 obj_pages;
	u64 obj_rows;
	u64 obj_failures;
	u64 first_bad_obj;
	int first_bad_err;
	bool pair_same[3];
	bool backup_vbr_same;
	bool backup_vbr_upgraded;
	int backup_vbr_err;
	int failures;
	int warnings;
};

static bool backup_of_upgrade(const u8 *a, const u8 *b, u16 len);

/* Pairs of redundant tables (F-CKPT-043) */
static const int pairs[3][2] = { { 0, 5 }, { 3, 9 }, { 7, 8 } };

/* ---------- output: text or JSON with the same values ---------- */

static bool json;
static int jdepth;
static bool jfirst[16];

static void jsep(void)
{
	if (!jfirst[jdepth])
		putchar(',');
	jfirst[jdepth] = false;
}

static void jkey(const char *k)
{
	jsep();
	if (k)
		printf("\"%s\":", k);
}

static void jopen(const char *k, char c)
{
	jkey(k);
	putchar(c);
	jfirst[++jdepth] = true;
}

static void jclose(char c)
{
	jdepth--;
	putchar(c);
}

static void jnum(const char *k, u64 v)
{
	jkey(k);
	printf("%" PRIu64, v);
}

static void jint(const char *k, int v)
{
	jkey(k);
	printf("%d", v);
}

static void jbool(const char *k, bool v)
{
	jkey(k);
	fputs(v ? "true" : "false", stdout);
}

__printf(2, 3)
static void jstr(const char *k, const char *fmt, ...)
{
	va_list ap;

	jkey(k);
	putchar('"');
	va_start(ap, fmt);
	vprintf(fmt, ap);
	va_end(ap);
	putchar('"');
}

static const char *copy_name(int copy)
{
	static const char *const names[] = { "primary", "backup 1", "backup 2" };

	return copy >= 0 && copy < 3 ? names[copy] : "?";
}

static void guid_str(const u8 *g, char *out)
{
	sprintf(out, "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		refs_le32(g), refs_le16(g + 4), refs_le16(g + 6), g[8], g[9],
		g[10], g[11], g[12], g[13], g[14], g[15]);
}

/* ---------- walking ---------- */

static int hash_row(void *ctx, const struct refs_row *row)
{
	struct walk *w = ctx;
	u8 len[6];

	len[0] = row->key_len;
	len[1] = row->key_len >> 8;
	len[2] = row->val_len;
	len[3] = row->val_len >> 8;
	len[4] = row->val_len >> 16;
	len[5] = row->val_len >> 24;
	w->hash = refs_crc64_update(w->hash, len, sizeof(len));
	w->hash = refs_crc64_update(w->hash, row->key, row->key_len);
	if (w->cont && row->val_len >= REFS_CONT_FLAGS_OFF + 4 &&
	    row->val_len <= 0x400) {
		u8 v[0x400];
		u32 f;

		memcpy(v, row->val, row->val_len);
		f = refs_le32(v + REFS_CONT_FLAGS_OFF) & ~CONT_STATUS_BITS;
		v[REFS_CONT_FLAGS_OFF] = f;
		v[REFS_CONT_FLAGS_OFF + 1] = f >> 8;
		v[REFS_CONT_FLAGS_OFF + 2] = f >> 16;
		v[REFS_CONT_FLAGS_OFF + 3] = f >> 24;
		w->hash = refs_crc64_update(w->hash, v, row->val_len);
		return 0;
	}
	w->hash = refs_crc64_update(w->hash, row->val, row->val_len);
	return 0;
}

static refs_key_cmp root_cmp(const struct refs_volume *vol, int i)
{
	if (vol->vbr.v1x)	/* spec 016: only the object table is searched */
		return i == REFS_V1X_ROOT_OBJ ? refs_cmp_obj_key : NULL;
	if (i == REFS_ROOT_OBJECT || i == REFS_ROOT_OBJECT2)
		return refs_cmp_obj_key;
	if (i == REFS_ROOT_CONTAINER || i == REFS_ROOT_CONTAINER2)
		return refs_cmp_u64_pair;
	return NULL;
}

static void walk_tree(struct refs_volume *vol, const struct refs_pageref *root,
		      u64 table_id, bool real, refs_key_cmp cmp,
		      struct walk *w)
{
	struct refs_tree t = { .pc = &vol->pc,
			       .cmap = real || vol->vbr.v1x ? NULL : &vol->cmap,
			       .root = root, .table_id = table_id, .cmp = cmp };
	struct refs_tree_info info = {};

	w->hash = ~0ULL;
	w->cont = table_id == REFS_TID_CONTAINER ||
		  table_id == REFS_TID_CONTAINER2;
	w->err = refs_tree_iter(&t, hash_row, w, &info);
	w->pages = info.pages;
	w->rows = info.rows;
	w->schema = info.schema;
}

struct objwalk {
	struct refs_volume *vol;
	struct check *c;
};

static int walk_object(void *ctx, const struct refs_object *o)
{
	struct objwalk *ow = ctx;
	struct walk w = {};

	ow->c->objects++;
	walk_tree(ow->vol, &o->root, o->id, false, NULL, &w);	/* 1.x: real */
	ow->c->obj_pages += w.pages;
	ow->c->obj_rows += w.rows;
	if (w.err) {
		if (!ow->c->obj_failures++) {
			ow->c->first_bad_obj = o->id;
			ow->c->first_bad_err = w.err;
		}
	}
	return 0;
}

static void run_check(struct refs_volume *vol, struct check *c)
{
	struct objwalk ow = { vol, c };
	u8 a[REFS_VBR_SECTOR_SIZE], b[REFS_VBR_SECTOR_SIZE];
	int i, ret;

	for (i = 0; i < (int)vol->ck.nroots; i++) {
		const struct refs_global_root *g = &vol->ck.groots[i];
		struct walk *w = &c->root[i];

		/* 1.x: root 5 is not opened with VBR flag 0x10 (F-V1X-033) */
		if (vol->vbr.v1x && i == REFS_V1X_ROOT_PARENT &&
		    (vol->vbr.flags & REFS_V1X_VBR_FLAG_PC_DOOMED))
			continue;
		walk_tree(vol, &vol->ck.roots[i], g->table_id, g->real,
			  root_cmp(vol, i), w);
		if (!w->err && w->schema != g->schema)
			w->err = -REFS_EFSCORRUPTED;
		/* 1.x: root 5 is optional, the driver mounts without it */
		if (w->err && vol->vbr.v1x && i == REFS_V1X_ROOT_PARENT)
			c->warnings++;
		else if (w->err)
			c->failures++;
	}
	for (i = 0; i < 3 && !vol->vbr.v1x; i++) {
		const struct walk *x = &c->root[pairs[i][0]];
		const struct walk *y = &c->root[pairs[i][1]];

		c->pair_same[i] = !x->err && !y->err && x->rows == y->rows &&
				  x->hash == y->hash;
		if (!x->err && !y->err && !c->pair_same[i])
			c->warnings++;
	}

	ret = refs_obj_iter(vol, walk_object, &ow);
	if (ret)
		c->failures++;
	c->failures += c->obj_failures;

	/* backup VBR in the volume's last sector (F-VBR-026, FR-014) */
	c->backup_vbr_err = refs_dev_read(vol->dev, 0, a, sizeof(a));
	if (!c->backup_vbr_err)
		c->backup_vbr_err = refs_dev_read(vol->dev,
						  (vol->vbr.sectors - 1) *
						  vol->vbr.sector_size, b, sizeof(b));
	c->backup_vbr_same = !c->backup_vbr_err && !memcmp(a, b, sizeof(a));
	/*
	 * 1.x: Server 2012 put the backup in the partition's last sector
	 * instead (F-V1X-025 (b), F-WR-092: the last 4096-byte one on such a
	 * disk); look there too (F-V1X-029, F-V1X-040)
	 */
	if (vol->vbr.v1x && !c->backup_vbr_err && !c->backup_vbr_same &&
	    vol->dev->size >= vol->vbr.sector_size &&
	    !refs_dev_read(vol->dev, vol->dev->size - vol->vbr.sector_size, b,
			   sizeof(b)))
		c->backup_vbr_same = !memcmp(a, b, sizeof(a));
	c->backup_vbr_upgraded = !c->backup_vbr_same && !c->backup_vbr_err &&
				 backup_of_upgrade(a, b, vol->vbr.vbr_len);
	if (!c->backup_vbr_same && !c->backup_vbr_upgraded)
		c->warnings++;
}

/*
 * After an in-place upgrade Windows does not update the backup VBR: it
 * keeps the old version, with flag 0x80 ("upgrade pending") (F-VBR-026,
 * F-VBR-030, F-VBR-031) or, when the volume reached the new version at its
 * first mount, without it (F-VBR-036), and its own valid checksum. True
 * when @b differs from the primary @a exactly that way and nowhere else.
 */
static bool backup_of_upgrade(const u8 *a, const u8 *b, u16 len)
{
	u32 fa = refs_le32(a + REFS_VBR_FLAGS_OFF);
	u32 fb = refs_le32(b + REFS_VBR_FLAGS_OFF);
	u32 i;

	if (len < REFS_VBR_MIN_LEN || len > REFS_VBR_SECTOR_SIZE ||
	    refs_vbr_checksum(b, len) != refs_le16(b + REFS_VBR_CSUM_OFF) ||
	    b[REFS_VBR_MAJOR_OFF] != a[REFS_VBR_MAJOR_OFF] ||
	    b[REFS_VBR_MINOR_OFF] >= a[REFS_VBR_MINOR_OFF] ||
	    (fb & ~0x80U) != (fa & ~0x80U))
		return false;
	for (i = 0; i < REFS_VBR_SECTOR_SIZE; i++) {
		bool known = (i >= REFS_VBR_CSUM_OFF && i < REFS_VBR_CSUM_OFF + 2) ||
			     i == REFS_VBR_MINOR_OFF ||
			     (i >= REFS_VBR_FLAGS_OFF && i < REFS_VBR_FLAGS_OFF + 4);

		if (!known && a[i] != b[i])
			return false;
	}
	return true;
}

/* ---------- printing ---------- */

static int count_obj(void *ctx, const struct refs_object *o)
{
	(*(u64 *)ctx)++;
	return 0;
}

static int hexlen(u64 v)
{
	int n = 1;

	while (v >>= 4)
		n++;
	return n;
}

/*
 * The volume label (1.6, spec 095) in display form; "" without a label,
 * NULL where it cannot be read or the version has no verified facts
 */
static const char *label_of(struct refs_volume *vol)
{
	static char out[4 * REFS_LABEL_MAX_UNITS + 1];
	u8 l16[2 * REFS_LABEL_MAX_UNITS];
	u32 units;
	int ret = refs_volume_label(vol, l16, &units);

	if (ret == -ENOENT)
		return "";
	if (ret)
		return NULL;
	refs_utf16_to_display(l16, units, out, sizeof(out));
	return out;
}

/* FR-044: what a log replay would do, or that the view is replayed */
static char replay_line[REFS_RWHY_LEN + 32];

static void replay_info(struct refs_volume *vol, bool replayed,
			bool unverified)
{
	struct refs_rplan *p;

	if (replayed) {
		snprintf(replay_line, sizeof(replay_line),
			 "replayed in memory (R1), the image is unchanged");
		return;
	}
	if (!refs_replay_needed(vol))
		return;
	p = calloc(1, sizeof(*p));
	if (!p)
		return;
	if (refs_rplan_build(vol, unverified ? REFS_REPLAY_UNVERIFIED : 0, p))
		snprintf(replay_line, sizeof(replay_line),
			 "the log cannot be read");
	else if (p->why == REFS_RWHY_OK)
		snprintf(replay_line, sizeof(replay_line),
			 "possible (%u transactions)", p->applied);
	else
		snprintf(replay_line, sizeof(replay_line), "refused: %s",
			 p->text);
	refs_rplan_free(p);
	free(p);
}

static void print_text(struct refs_volume *vol, u64 objects, int obj_err,
		       const struct check *c)
{
	const struct refs_vbr *v = &vol->vbr;
	const struct refs_ckpt *ck = &vol->ck;
	char guid[40];
	int i;

	guid_str(vol->sb.guid, guid);
	printf("Volume\n");
	printf("  ReFS version:       %u.%u\n", v->major, v->minor);
	printf("  Bytes per sector:   %u\n", v->sector_size);
	printf("  Cluster size:       %u\n", v->cluster_size);
	printf("  Volume length:      %" PRIu64 " sectors, %" PRIu64
	       " bytes, %" PRIu64 " clusters\n", v->sectors,
	       v->sectors * v->sector_size, v->clusters);
	printf("  Serial number:      0x%016" PRIx64 "\n", v->serial);
	if (label_of(vol))
		printf("  Label:              %s\n",
		       refs_tool_text(label_of(vol)));
	if (v->v1x)		/* spec 016 T013 */
		printf("  Metadata blocks:    %u bytes, %" PRIu64
		       " (no containers)\n", v->page_size, v->v1x_blocks);
	else
		printf("  Container size:     %" PRIu64 " bytes, %" PRIu64
		       " clusters%s\n", v->container_size,
		       v->clusters_per_container,
		       v->cont_size_default ?
		       " (field 0: the ReFS 3.1 default)" : "");
	printf("  VBR flags:          0x%08x\n", v->flags);
	printf("Superblock\n");
	printf("  Copy:               %s, %s %" PRIu64 "\n",
	       copy_name(vol->sb.copy), v->v1x ? "block" : "LCN", vol->sb.lcn);
	printf("  Volume GUID:        %s\n", guid);
	if (!v->v1x)
		printf("  Volume signature:   0x%08x\n", vol->sb.volsig);
	printf("Checkpoint\n");
	printf("  Copy:               %d, %s %" PRIu64 ", clock %" PRIu64 "\n",
	       ck->copy, v->v1x ? "block" : "LCN", ck->lcn, ck->clock);
	if (ck->other_valid)
		printf("  Other copy:         clock %" PRIu64 "\n", ck->other_clock);
	else
		printf("  Other copy:         invalid\n");
	printf("  Version:            %u.%u (format %u.%u)\n", ck->major,
	       ck->minor, ck->fmt_major, ck->fmt_minor);
	if (!v->v1x)
		printf("  Flags:              0x%08x\n", ck->flags);
	/* F-V1X-028; 3.x: F-CKPT-048 (as of the checkpoint in use) */
	printf("  Shut down cleanly:  %s\n", ck->unclean ? "no" : "yes");
	if (replay_line[0])
		printf("  Log replay:         %s\n", replay_line);
	printf("  Reference size:     0x%x\n", ck->ref_size);
	printf("Global tables\n");
	printf("  Root  Table  Address  %s%s\n", v->v1x ? "Block" : "LCN",
	       !c ? "" : v->v1x ? "          Pages      Rows  Result" :
	       "            Pages      Rows  Result");
	for (i = 0; i < (int)ck->nroots; i++) {
		const struct refs_global_root *g = &ck->groots[i];

		printf("  %4d  0x%02" PRIx64 "   %-7s  0x%" PRIx64, i,
		       g->table_id, g->real ? "real" : "virtual",
		       ck->roots[i].lcn[0]);
		if (c)
			printf("%*s", 12 - hexlen(ck->roots[i].lcn[0]), "");
		if (c)
			printf("  %5" PRIu64 "  %8" PRIu64 "  %s", c->root[i].pages,
			       c->root[i].rows, c->root[i].err ? "FAILED" : "ok");
		putchar('\n');
	}
	printf("Tables\n");
	if (v->v1x)
		printf("  Containers:         none (ReFS 1.x)\n");
	else
		printf("  Containers:         %u (root %d)\n", vol->cmap.count,
		       vol->cont_copy ? 8 : 7);
	if (obj_err)
		printf("  Objects:            unreadable (%d)\n", obj_err);
	else
		printf("  Objects:            %" PRIu64 " (root %d)\n", objects,
		       vol->objtab.first_bad ? 5 : 0);
	if (!c)
		return;
	printf("Check\n");
	printf("  Object trees:       %" PRIu64 " walked, %" PRIu64 " pages, %"
	       PRIu64 " rows, %" PRIu64 " failed\n", c->objects, c->obj_pages,
	       c->obj_rows, c->obj_failures);
	if (c->obj_failures)
		printf("  First failure:      object 0x%" PRIx64 " (%d)\n",
		       c->first_bad_obj, c->first_bad_err);
	for (i = 0; i < 3 && !vol->vbr.v1x; i++)
		printf("  Roots %d and %d:      %s\n", pairs[i][0], pairs[i][1],
		       c->pair_same[i] ? "same rows" : "DIFFER or unreadable");
	printf("  Backup VBR:         %s\n",
	       c->backup_vbr_same ? "same as primary" :
	       c->backup_vbr_upgraded ?
	       "older version (volume upgraded in place)" :
	       "DIFFERS or unreadable");
	printf("  Result:             %d failures, %d warnings\n", c->failures,
	       c->warnings);
}

static const char *const sev_name[] = { "info", "warning", "error" };

#define STRICT_TEXT_MAX	50

static void print_strict_text(const struct refs_volume *vol,
			      const struct refs_strict_report *r)
{
	u32 i;

	if (vol->vbr.v1x)
		printf("\nStrict checks (spec 057; ReFS 1.1 and 1.2)\n");
	else
		printf("\nStrict checks (specs 029, 049; ReFS 3.1 to 3.4, 3.7, 3.14)\n");
	printf("  Clean payload:      %s\n", r->clean ? "yes" : "no");
	printf("  Read:               %llu directories, %llu files, %llu names, %llu page reads\n",
	       (unsigned long long)r->dirs, (unsigned long long)r->files,
	       (unsigned long long)r->names, (unsigned long long)r->pages);
	printf("  Allocator rows:     %llu (table %s: %llu clusters free)\n",
	       (unsigned long long)r->alloc_rows, vol->vbr.v1x ? "0xd" : "0x21",
	       (unsigned long long)r->alloc_free);
	if (r->have_reserve)
		printf("  Total Reserved:     %llu clusters (F-WR-096)\n",
		       (unsigned long long)r->reserve);
	for (i = 0; i < r->n && i < STRICT_TEXT_MAX; i++)
		printf("  %-7s %-3s %-11s %s\n", sev_name[r->f[i].sev],
		       r->f[i].check, r->f[i].fact, r->f[i].text);
	if (r->n > STRICT_TEXT_MAX)
		printf("  ... %u more (--json lists all)\n",
		       r->n - STRICT_TEXT_MAX);
	printf("  Result:             %u errors, %u warnings\n", r->errors,
	       r->warnings);
}

static void print_strict_json(const struct refs_strict_report *r)
{
	u32 i;

	jopen("strict", '{');
	jbool("clean_payload", r->clean);
	jnum("directories", r->dirs);
	jnum("files", r->files);
	jnum("names", r->names);
	jnum("page_reads", r->pages);
	jnum("allocator_rows", r->alloc_rows);
	jnum("allocator_free", r->alloc_free);
	if (r->have_reserve)
		jnum("total_reserved", r->reserve);
	jnum("directory_counters", r->counters);
	jnum("last_object_id", r->last_id);
	jopen("findings", '[');
	for (i = 0; i < r->n; i++) {
		jopen(NULL, '{');
		jstr("severity", "%s", sev_name[r->f[i].sev]);
		jstr("check", "%s", r->f[i].check);
		jstr("fact", "%s", r->f[i].fact);
		jstr("text", "%s", r->f[i].text);
		jclose('}');
	}
	jclose(']');
	jnum("errors", r->errors);
	jnum("warnings", r->warnings);
	jclose('}');
}

static void print_json(struct refs_volume *vol, u64 objects, int obj_err,
		       const struct check *c,
		       const struct refs_strict_report *sr)
{
	const struct refs_vbr *v = &vol->vbr;
	const struct refs_ckpt *ck = &vol->ck;
	char guid[40];
	int i;

	guid_str(vol->sb.guid, guid);
	jfirst[0] = true;
	jopen(NULL, '{');
	jstr("version", "%u.%u", v->major, v->minor);
	jnum("sector_size", v->sector_size);
	jnum("cluster_size", v->cluster_size);
	jnum("sectors", v->sectors);
	jnum("clusters", v->clusters);
	jstr("serial", "0x%016" PRIx64, v->serial);
	if (label_of(vol)) {
		const char *l = label_of(vol);

		jkey("label");
		putchar('"');
		for (; *l; l++)
			if (*l == '"' || *l == '\\')
				printf("\\%c", *l);
			else if ((unsigned char)*l < 0x20)
				printf("\\u%04x", *l);
			else
				putchar(*l);
		putchar('"');
	}
	jnum("container_size", v->container_size);
	if (v->cont_size_default)	/* spec 011 FR-004 */
		jbool("container_size_default", true);
	if (v->v1x) {			/* spec 016 */
		jnum("metadata_block_size", v->page_size);
		jnum("metadata_blocks", v->v1x_blocks);
	}
	jnum("vbr_flags", v->flags);
	jopen("superblock", '{');
	jint("copy", vol->sb.copy);
	jnum("lcn", vol->sb.lcn);
	jstr("guid", "%s", guid);
	jstr("volume_signature", "0x%08x", vol->sb.volsig);
	jclose('}');
	jopen("checkpoint", '{');
	jint("copy", ck->copy);
	jnum("lcn", ck->lcn);
	jnum("clock", ck->clock);
	jbool("other_valid", ck->other_valid);
	jnum("other_clock", ck->other_valid ? ck->other_clock : 0);
	jstr("version", "%u.%u", ck->major, ck->minor);
	jstr("format_version", "%u.%u", ck->fmt_major, ck->fmt_minor);
	jnum("flags", ck->flags);
	jnum("ref_size", ck->ref_size);
	jbool("clean_shutdown", !ck->unclean);
	if (replay_line[0])
		jstr("log_replay", "%s", replay_line);
	jclose('}');
	jopen("roots", '[');
	for (i = 0; i < (int)ck->nroots; i++) {
		const struct refs_global_root *g = &ck->groots[i];

		jopen(NULL, '{');
		jint("index", i);
		jnum("table_id", g->table_id);
		jbool("real", g->real);
		jnum("lcn", ck->roots[i].lcn[0]);
		if (c) {
			jnum("pages", c->root[i].pages);
			jnum("rows", c->root[i].rows);
			jint("error", c->root[i].err);
		}
		jclose('}');
	}
	jclose(']');
	jnum("containers", vol->cmap.count);
	jint("container_root", vol->cont_copy ? 8 : 7);
	jnum("objects", obj_err ? 0 : objects);
	jint("objects_error", obj_err);
	jint("object_root", vol->objtab.first_bad ? 5 : 0);
	if (c) {
		jopen("check", '{');
		jnum("object_trees", c->objects);
		jnum("object_pages", c->obj_pages);
		jnum("object_rows", c->obj_rows);
		jnum("object_failures", c->obj_failures);
		jopen("pairs_same", '[');
		for (i = 0; i < 3; i++)
			jbool(NULL, c->pair_same[i]);
		jclose(']');
		jbool("backup_vbr_same", c->backup_vbr_same);
		jbool("backup_vbr_upgraded", c->backup_vbr_upgraded);
		jint("failures", c->failures);
		jint("warnings", c->warnings);
		jclose('}');
	}
	if (sr)
		print_strict_json(sr);
	jclose('}');
	putchar('\n');
}

/* ---------- main ---------- */

static struct refs_tool tool = {
	.name = "refs-info",
	.usage = "refs-info [--check] [--strict] [--json] [--force-version]\n"
		 "                 [--copy VIEW]... [--offset BYTES | --partition N] IMAGE\n"
		 "       refs-info --partitions IMAGE",
	.help = "Show what a ReFS volume holds: boot record, superblock,\n"
		"checkpoints, tables. Read-only.\n\n"
		"  --check            walk every table and report damage (exit 1)\n"
		"  --strict           --check, then what Windows does not check:\n"
		"                     sizes, link counts, table copies, allocator\n"
		"                     counts (ReFS 1.1, 1.2, 3.1 to 3.4, 3.7, 3.14;\n"
		"                     exit 1 on errors)\n"
		"  --copy VIEW        with --check: a read-only view of one copy of a\n"
		"                     Storage Spaces mirror, 2 or 3 times in copy\n"
		"                     order; each page or integrity range that fails\n"
		"                     on IMAGE is reported per copy (spec 056)\n"
		"  --json             machine-readable output\n"
		"  --force-version    accept a 3.x version outside 3.1 to 3.14\n",
};

int main(int argc, char **argv)
{
	static const struct option lopts[] = {
		{ "check", no_argument, NULL, 'c' },
		{ "strict", no_argument, NULL, 's' },
		{ "json", no_argument, NULL, 'j' },
		{ "force-version", no_argument, NULL, 'f' },
		{ "copy", required_argument, NULL, 'C' },
		{}
	};
	struct refs_open_opts opts = {};
	struct refs_dev *dev = NULL;
	struct refs_volume *vol = NULL;
	struct check *c = NULL;
	struct refs_strict_report sr = {};
	bool check = false, strict = false;
	const char *copy[REFS_COPIES_MAX + 1] = { NULL };
	struct refs_copies copies;
	u32 ncopy = 0;
	u64 objects = 0;
	int opt, ret, obj_err;

	while ((opt = refs_tool_getopt(&tool, argc, argv, "", lopts)) != -1) {
		switch (opt) {
		case 'c':
			check = true;
			break;
		case 's':
			check = true;
			strict = true;
			break;
		case 'j':
			json = true;
			break;
		case 'f':
			opts.force_version = true;
			break;
		case 'C':	/* spec 056 FR-031 */
			if (ncopy < REFS_COPIES_MAX + 1)
				copy[ncopy] = optarg;
			ncopy++;
			break;
		default:
			refs_tool_usage(&tool);
		}
	}
	refs_tool_args(&tool, argc, argv, 1, 1);
	if (strict && tool.older_ckpt) {
		fprintf(stderr, "refs-info: --strict checks the newest checkpoint only\n");
		return REFS_EXIT_START;
	}

	if (ncopy && !check) {
		fprintf(stderr, "refs-info: --copy needs --check\n");
		return REFS_EXIT_START;
	}
	if (refs_tool_open(&tool, argv[optind], &dev))
		return REFS_EXIT_START;
	if (refs_tool_copies_open("refs-info", argv[optind], dev,
				  tool.img.nparents > 0, copy, ncopy, NULL,
				  &copies)) {
		refs_tool_copies_close(&copies);
		refs_dev_put(dev);
		return REFS_EXIT_START;
	}
	/* FR-031: every per-copy line, without the rate limit */
	copies.always_log = true;
	opts.copies = copies.n ? &copies : NULL;
	opts.older_ckpt = tool.older_ckpt;
	ret = refs_volume_open(dev, &opts, &vol);
	if (ret) {
		fprintf(stderr, "refs-info: %s: %s (%d)\n", argv[optind],
			ret == -EINVAL ? "not a ReFS volume" :
			ret == -EOPNOTSUPP ? "not supported" : "cannot be opened",
			ret);
		refs_tool_copies_close(&copies);
		refs_dev_put(dev);
		return REFS_EXIT_START;
	}

	if (!tool.older_ckpt)
		replay_info(vol, tool.replay, tool.unverified_replay);
	obj_err = refs_obj_iter(vol, count_obj, &objects);
	if (check) {
		c = calloc(1, sizeof(*c));
		if (!c) {
			fprintf(stderr, "refs-info: out of memory\n");
			return REFS_EXIT_START;
		}
		run_check(vol, c);
		c->warnings += (vol->sb.copy != 0) + !vol->ck.other_valid +
			       vol->cont_copy + vol->objtab.first_bad;
	}
	if (strict) {
		if (!refs_strict_supported(vol)) {
			fprintf(stderr, "refs-info: --strict: ReFS %u.%u %s\n",
				vol->vbr.major, vol->vbr.minor,
				"is not supported yet (1.1, 1.2, 3.1 to 3.4, 3.7, 3.14 are)");
			free(c);
			refs_volume_close(vol);
			refs_dev_put(dev);
			return REFS_EXIT_START;
		}
		sr.log_area = true;
		ret = refs_strict_run(vol, &sr);
		if (ret) {
			fprintf(stderr, "refs-info: strict checks failed to run (%d)\n",
				ret);
			free(c);
			refs_volume_close(vol);
			refs_dev_put(dev);
			return REFS_EXIT_START;
		}
	}
	if (json) {
		print_json(vol, objects, obj_err, c, strict ? &sr : NULL);
	} else {
		print_text(vol, objects, obj_err, c);
		if (strict)
			print_strict_text(vol, &sr);
	}

	ret = (c && c->failures) || sr.errors ? 1 : 0;
	/*
	 * FR-031: a range that failed on IMAGE is damage there, also when a
	 * view verified (the per-copy lines are on stderr)
	 */
	/* in JSON mode on stderr, so that stdout stays one JSON document */
	if (copies.n && (copies.served || copies.unsaved)) {
		fprintf(json ? stderr : stdout,
			"copies: %llu reads failed on the volume and verified on a view, %llu reads verified on no view\n",
			(unsigned long long)copies.served,
			(unsigned long long)copies.unsaved);
		ret = 1;
	} else if (copies.n) {
		fprintf(json ? stderr : stdout,
			"copies: no read failed on the volume\n");
	}
	refs_strict_free(&sr);
	free(c);
	refs_volume_close(vol);
	refs_tool_copies_close(&copies);
	refs_dev_put(dev);
	return ret;
}
