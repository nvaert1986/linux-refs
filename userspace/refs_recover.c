// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_recover.c - deleted files found in outdated pages (release 1.5 F2,
 * spec 025). Userspace only.
 *
 * Copy-on-write leaves the outdated copies of a directory's pages on the
 * disk (F-EXP-006, F-EXP-007): a deleted file's row, with its file record
 * and data runs, stays in them until the clusters are reused (Q-044 part
 * 2). The steps:
 *   1. the current tree: every live file ID, every live directory's name,
 *      and every cluster a live file's data uses;
 *   2. a scan of every cluster for B+ tree pages that pass the header and
 *      row checks, with self LCNs that the current container table
 *      translates to where they were found (F-FOR-001, F-FOR-003; real
 *      LCNs only for the tables that use them); every such page marks its
 *      clusters as holding a page, and the page references in inner rows
 *      and object table rows are kept;
 *   3. in the leaves of directory tables, file rows whose file ID is not
 *      live: the newest copy (highest page clock, +0x10, F-FOR-002) of
 *      each is a candidate (F-FOR-005); subdirectory rows give the names
 *      for the paths; the page a candidate came from is "verified" when a
 *      kept reference names it with a matching checksum (F-FOR-004);
 *   4. per candidate, its data read with the normal stream rules; bytes in
 *      clusters a live file or any page uses now are reused, bytes failing
 *      their integrity checksum failed; the verdict follows from both, and
 *      data without checksums is never called complete (F-FOR-006).
 * Nothing is written to the volume.
 */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_format.h"
#include "refs_obj.h"
#include "refs_ref.h"
#include "refs_le.h"
#include "refs_page.h"
#include "refs_recover.h"
#include "refs_stream.h"
#include "refs_user.h"
#include "refs_utf.h"
#include "refs_util.h"

#define RR_SCAN_CHUNK		0x100000U
#define RR_READ_CHUNK		0x100000U
#define RR_MAX_DEPTH		256
/* the display form of a name of 255 units needs up to 6 bytes per unit */
#define RR_NAME_MAX		(6 * REFS_NS_NAME_MAX + 8)

/* ---- a small hash table of (u64, u64) keys ---- */

struct rr_slot {
	u64 a, b, c;
	u32 val;	/* index + 1; 0 = empty */
};

struct rr_map {
	struct rr_slot *s;
	u32 cap;	/* a power of two */
	u32 n;
};

static u32 rr_hash(u64 a, u64 b, u64 c)
{
	u64 h = a * 0x9E3779B97F4A7C15ULL ^ (b + 0x632BE59BD9B4E019ULL) ^
		(c * 0xD6E8FEB86659FD93ULL);

	h ^= h >> 31;
	h *= 0xBF58476D1CE4E5B9ULL;
	return (u32)(h ^ (h >> 29));
}

static int rr_map_grow(struct rr_map *m)
{
	struct rr_map n = { .cap = m->cap ? 2 * m->cap : 1024 };
	u32 i;

	n.s = calloc(n.cap, sizeof(*n.s));
	if (!n.s)
		return -ENOMEM;
	for (i = 0; i < m->cap; i++) {
		struct rr_slot *o = &m->s[i];
		u32 j;

		if (!o->val)
			continue;
		for (j = rr_hash(o->a, o->b, o->c) & (n.cap - 1); n.s[j].val;
		     j = (j + 1) & (n.cap - 1))
			;
		n.s[j] = *o;
	}
	n.n = m->n;
	free(m->s);
	*m = n;
	return 0;
}

/* The slot of (a, b, c): the existing one, or a free one */
static struct rr_slot *rr_map_slot3(struct rr_map *m, u64 a, u64 b, u64 c)
{
	u32 j;

	if (!m->cap)
		return NULL;
	for (j = rr_hash(a, b, c) & (m->cap - 1); m->s[j].val;
	     j = (j + 1) & (m->cap - 1))
		if (m->s[j].a == a && m->s[j].b == b && m->s[j].c == c)
			return &m->s[j];
	return &m->s[j];
}

static u32 rr_map_get3(struct rr_map *m, u64 a, u64 b, u64 c)
{
	struct rr_slot *s = rr_map_slot3(m, a, b, c);

	return s ? s->val : 0;
}

static int rr_map_put3(struct rr_map *m, u64 a, u64 b, u64 c, u32 val)
{
	struct rr_slot *s;
	int ret;

	if (4 * (m->n + 1) > 3 * m->cap) {
		ret = rr_map_grow(m);
		if (ret)
			return ret;
	}
	s = rr_map_slot3(m, a, b, c);
	if (!s->val)
		m->n++;
	s->a = a;
	s->b = b;
	s->c = c;
	s->val = val;
	return 0;
}

static u32 rr_map_get(struct rr_map *m, u64 a, u64 b)
{
	return rr_map_get3(m, a, b, 0);
}

static int rr_map_put(struct rr_map *m, u64 a, u64 b, u32 val)
{
	return rr_map_put3(m, a, b, 0, val);
}

/* ---- bitmaps of clusters ---- */

static bool bit_get(const u8 *bm, u64 n, u64 i)
{
	return i < n && bm[i / 8] >> (i % 8) & 1;
}

static void bits_set(u8 *bm, u64 n, u64 first, u64 count)
{
	u64 i;

	for (i = first; i < first + count && i < n; i++)
		bm[i / 8] |= 1 << (i % 8);
}

/* ---- the state ---- */

struct rr_ref {
	struct refs_pageref ref;
	u32 next;	/* index + 1 of the next reference to the same LCN */
};

struct rr_dir {
	u64 id;
	u64 parent;
	u64 clock;	/* U64_MAX: live */
	char *name;
};

struct refs_rr {
	struct refs_volume *vol;
	struct refs_ns *ns;
	u64 clusters;
	u32 cs;
	u8 *live;	/* clusters a live file's data uses */
	u8 *pages;	/* clusters that hold a page (any, live or outdated) */
	struct rr_map live_files;
	struct rr_map dirs_map;
	struct rr_dir *dirs;
	u32 ndirs;
	struct rr_map cand_map;
	struct refs_rr_file *files;
	u32 nfiles;
	struct rr_map refs_map;	/* virtual LCN -> first of @refs */
	struct rr_ref *refs;
	u32 nrefs;
	struct rr_map visited;	/* live directories already walked */
	struct refs_rr_stats st;
};

/**
 * refs_rr_name_utf8() - the display form of a stored name
 * @name: the name, UTF-16LE
 * @units: its length in code units
 *
 * The result is sized by the conversion itself, so a name is never cut
 * (an unpaired surrogate unit becomes the six bytes \uXXXX).
 *
 * Return: the name in a new buffer, or NULL when out of memory.
 */
char *refs_rr_name_utf8(const u8 *name, u16 units)
{
	size_t len = refs_utf16_to_display(name, units, NULL, 0);
	char *out = malloc(len + 1);

	if (out)
		refs_utf16_to_display(name, units, out, len + 1);
	return out;
}

static int dir_note(struct refs_rr *rr, u64 id, u64 parent, u64 clock,
		    const u8 *name, u16 units)
{
	u32 i = rr_map_get(&rr->dirs_map, id, 0);
	struct rr_dir *d;
	char *n;

	if (i) {
		d = &rr->dirs[i - 1];
		if (d->clock >= clock)
			return 0;		/* a newer (or the live) name */
		n = refs_rr_name_utf8(name, units);
		if (!n)
			return -ENOMEM;
		free(d->name);
		d->name = n;
		d->parent = parent;
		d->clock = clock;
		return 0;
	}
	d = realloc(rr->dirs, (rr->ndirs + 1) * sizeof(*d));
	if (!d)
		return -ENOMEM;
	rr->dirs = d;
	d = &rr->dirs[rr->ndirs];
	d->id = id;
	d->parent = parent;
	d->clock = clock;
	d->name = refs_rr_name_utf8(name, units);
	if (!d->name)
		return -ENOMEM;
	rr->ndirs++;
	return rr_map_put(&rr->dirs_map, id, 0, rr->ndirs);
}

static int add_ref(struct refs_rr *rr, const struct refs_pageref *ref)
{
	u32 head = rr_map_get(&rr->refs_map, ref->lcn[0], 0);
	struct rr_ref *n;

	n = realloc(rr->refs, (rr->nrefs + 1) * sizeof(*n));
	if (!n)
		return -ENOMEM;
	rr->refs = n;
	n[rr->nrefs].ref = *ref;
	n[rr->nrefs].next = head;
	rr->nrefs++;
	rr->st.refs++;
	return rr_map_put(&rr->refs_map, ref->lcn[0], 0, rr->nrefs);
}

/* ---- 1. the current tree ---- */

struct live_ctx {
	struct refs_rr *rr;
	u64 dir;
	u64 *subdirs;
	u32 nsub;
	int err;
};

/*
 * Mark the clusters of one open stream as used by live data. What cannot
 * be marked (a run in a compressed container, a map error) makes the map
 * incomplete: reuse by that data cannot be seen (reported, spec 025).
 */
static void mark_stream(struct refs_rr *rr, struct refs_stream *s)
{
	struct refs_stream_info si;
	u64 off = 0, len, lcn;
	bool mapped, csum;

	refs_stream_stat(s, &si);
	if (si.resident)
		return;
	while (off < si.size) {
		if (refs_stream_map_lcn(s, off, &len, &mapped, &lcn, &csum) ||
		    !len) {
			rr->st.live_incomplete = true;
			return;
		}
		if (mapped && lcn == U64_MAX)
			rr->st.live_incomplete = true;	/* compressed */
		else if (mapped)
			bits_set(rr->live, rr->clusters, lcn,
				 (off % rr->cs + len + rr->cs - 1) / rr->cs);
		off += len;
	}
}

struct named_ctx {
	struct refs_rr *rr;
	const struct refs_entry *e;
};

/* Named streams and stream snapshots hold clusters too */
static int mark_named(void *ctx, const struct refs_stream_ent *se)
{
	struct named_ctx *nc = ctx;
	struct refs_stream *s;

	if (se->resident)
		return 0;
	if (refs_stream_open(nc->rr->ns, nc->e,
			     se->snapshot ? REFS_S_SNAPSHOT : REFS_S_NAMED,
			     se->name, se->name_len, &s)) {
		nc->rr->st.live_incomplete = true;
		return 0;
	}
	mark_stream(nc->rr, s);
	refs_stream_close(s);
	return 0;
}

static void mark_live_data(struct refs_rr *rr, const struct refs_entry *e)
{
	struct named_ctx nc = { .rr = rr, .e = e };
	struct refs_stream *s;

	/* an EFS-encrypted file without its key, an unsupported form: its
	 * clusters stay unknown
	 */
	if (refs_stream_open(rr->ns, e, REFS_S_DATA, NULL, 0, &s)) {
		rr->st.live_incomplete = true;
		return;
	}
	mark_stream(rr, s);
	refs_stream_close(s);
	if (refs_stream_list(rr->ns, e, mark_named, &nc))
		rr->st.live_incomplete = true;
}

static int live_entry(void *ctx, const struct refs_entry *e)
{
	struct live_ctx *lc = ctx;
	struct refs_rr *rr = lc->rr;
	struct refs_file_id id;
	struct refs_record r;
	u64 *n;
	int ret;

	if (e->is_dir) {
		ret = dir_note(rr, e->dir_id, lc->dir, U64_MAX, e->name,
			       e->name_len);
		if (ret)
			return ret;
		n = realloc(lc->subdirs, (lc->nsub + 1) * sizeof(*n));
		if (!n)
			return -ENOMEM;
		lc->subdirs = n;
		n[lc->nsub++] = e->dir_id;
		return 0;
	}
	if (e->subtype != 1) {
		/* a hard link's name: the file and its record are elsewhere;
		 * its data counts as live (marked through the name)
		 */
		if (!refs_ns_link_record(rr->ns, e->file_number, e->dir_id, &r))
			ret = rr_map_put3(&rr->live_files, e->dir_id,
					  e->file_number, r.t.creation, 1);
		else
			ret = 0, rr->st.live_incomplete = true;
		if (ret)
			return ret;
		mark_live_data(rr, e);
		return 0;
	}
	rr->st.live_files++;
	/* IDs are reused after a delete: the creation time tells the files
	 * apart (a file keeps it in every copy of its row). The ID is the one
	 * Windows reports (refs_entry_id()): a file moved on 3.4 keeps its
	 * original ID, so its copy from before the move, in its first
	 * directory, still counts as this live file (F-REC-023).
	 */
	refs_entry_id(e, &id);
	ret = rr_map_put3(&rr->live_files, id.dir, id.number,
			  e->rec_err ? 0 : e->rec.t.creation, 1);
	if (ret)
		return ret;
	if (e->rec_err)
		rr->st.live_incomplete = true;
	else
		mark_live_data(rr, e);
	return 0;
}

static int walk_live(struct refs_rr *rr, u64 dir, u32 depth)
{
	struct live_ctx lc = { .rr = rr, .dir = dir };
	u32 i;
	int ret;

	/* each directory once: a hostile tree may name one twice or loop */
	if (rr_map_get(&rr->visited, dir, 0))
		return 0;
	ret = rr_map_put(&rr->visited, dir, 0, 1);
	if (ret)
		return ret;
	if (depth > RR_MAX_DEPTH) {
		rr->st.live_incomplete = true;
		return 0;
	}
	ret = refs_ns_list(rr->ns, dir, 0, live_entry, &lc);
	if (ret && ret != -ENOMEM)
		rr->st.live_incomplete = true;	/* a damaged live directory */
	for (i = 0; ret != -ENOMEM && i < lc.nsub; i++)
		ret = walk_live(rr, lc.subdirs[i], depth + 1);
	free(lc.subdirs);
	return ret == -ENOMEM ? ret : 0;
}

/* ---- 2. and 3. the scan ---- */

/* Copies of one file are those with its ID (refs_entry_id()) and ctime */
static int candidate(struct refs_rr *rr, const struct refs_entry *e,
		     const struct refs_file_id *id, const struct refs_row *row,
		     u64 clock, u64 lcn, u64 vlcn)
{
	u32 i = rr_map_get3(&rr->cand_map, id->dir, id->number,
			    e->rec.t.creation);
	struct refs_rr_file *f;
	u8 *val;
	char *name;

	if (i && rr->files[i - 1].clock >= clock)
		return 0;		/* a newer copy is known */
	val = malloc(row->val_len ? row->val_len : 1);
	name = refs_rr_name_utf8(e->name, e->name_len);
	if (!val || !name) {
		free(val);
		free(name);
		return -ENOMEM;
	}
	memcpy(val, row->val, row->val_len);
	if (!i) {
		f = realloc(rr->files, (rr->nfiles + 1) * sizeof(*f));
		if (!f) {
			free(val);
			free(name);
			return -ENOMEM;
		}
		rr->files = f;
		i = ++rr->nfiles;
		memset(&rr->files[i - 1], 0, sizeof(*f));
		if (rr_map_put3(&rr->cand_map, id->dir, id->number,
				e->rec.t.creation, i)) {
			free(val);	/* review, below the bar */
			free(name);
			return -ENOMEM;
		}
	}
	f = &rr->files[i - 1];
	free(f->val);
	free(f->name);
	f->dir_id = e->dir_id;
	f->file_number = e->file_number;
	f->id_dir = id->dir;
	f->id_number = id->number;
	f->clock = clock;
	f->lcn = lcn;
	f->page_vlcn = vlcn;
	f->name = name;
	f->rec = e->rec;
	f->val = val;
	f->len = row->val_len;
	return 0;
}

static int dir_page(struct refs_rr *rr, struct refs_page *pg, u64 clock,
		    u64 lcn, u64 vlcn)
{
	struct refs_file_id id;
	struct refs_row row;
	struct refs_entry e;
	u32 i;
	int ret;

	rr->st.dir_pages++;
	for (i = 0; i < pg->nrows; i++) {
		refs_page_row(pg, i, &row);
		if (row.key_len < 4 || refs_le16(row.key) != 0x30)
			continue;
		memset(&e, 0, sizeof(e));
		if (refs_ns_row_entry(&row, pg->table_id, &e))
			continue;
		refs_entry_id(&e, &id);
		if (e.is_dir) {
			ret = dir_note(rr, e.dir_id, pg->table_id, clock,
				       e.name, e.name_len);
		} else if (e.subtype == 1 && !e.rec_err &&
			   !rr_map_get3(&rr->live_files, id.dir, id.number,
					e.rec.t.creation)) {
			ret = candidate(rr, &e, &id, &row, clock, lcn, vlcn);
		} else {
			ret = 0;
		}
		if (ret)
			return ret;
	}
	return 0;
}

/* The tables that use real LCNs in their self LCNs (F-FOR-003) */
static bool real_table(u64 table)
{
	return table == 0x0B || table == 0x0C || table == 0x22;
}

/*
 * Where the clusters of a page with these self LCNs are: through the
 * current container table, or as they are for the tables that use real
 * LCNs (F-FOR-003). -ERANGE when a cluster is not inside the volume.
 */
static int page_place(struct refs_rr *rr, u64 table, const u64 *self,
		      u64 *real)
{
	u32 cpp = rr->vol->vbr.clusters_per_page, i;

	for (i = 0; i < cpp; i++) {
		if (real_table(table))
			real[i] = self[i];
		else if (refs_vlcn_to_lcn(&rr->vol->cmap, self[i], &real[i]))
			return -ERANGE;
		if (real[i] >= rr->clusters)
			return -ERANGE;
	}
	return 0;
}

/*
 * Page references that may prove other pages intact (F-FOR-004): the
 * rows of inner pages, and the root references in object table rows
 */
static int keep_refs(struct refs_rr *rr, const struct refs_page *pg,
		     u64 table)
{
	u32 cpp = rr->vol->vbr.clusters_per_page, i;
	struct refs_pageref ref;
	struct refs_object o;
	struct refs_row row;
	int ret = 0;

	for (i = 0; i < pg->nrows && !ret; i++) {
		refs_page_row(pg, i, &row);
		if (pg->level) {
			if (!refs_pageref_parse(row.val, row.val_len,
						REFS_REF_ROW_SIZE, cpp, &ref))
				ret = add_ref(rr, &ref);
		} else if (table == REFS_TID_OBJECT ||
			   table == REFS_TID_OBJECT2) {
			if (!refs_obj_parse(&row, cpp, &o))
				ret = add_ref(rr, &o.root);
		}
	}
	return ret;
}

/*
 * A page that starts in cluster @lcn: header checks, self LCNs that name
 * where it is (virtual through the current container table, or real), the
 * other clusters read from where its self LCNs say, then the index and row
 * checks of the normal path (without the checksum: that is kept in the
 * reference to the page, which a scan does not have).
 */
static int try_page(struct refs_rr *rr, u64 lcn, const u8 *first, u8 *buf)
{
	const struct refs_vbr *v = &rr->vol->vbr;
	u32 cpp = v->clusters_per_page, i;
	struct refs_page pg;
	u64 self[4], real[4], table, clock;
	int ret;

	if (refs_le32(first + REFS_HDR_VERSION_OFF) != REFS_HDR_VERSION ||
	    refs_le32(first + REFS_HDR_VOLSIG_OFF) != rr->vol->sb.volsig ||
	    refs_le64(first + REFS_HDR_TABLE_HI_OFF) || cpp > 4 || !cpp)
		return 0;
	table = refs_le64(first + REFS_HDR_TABLE_LO_OFF);
	clock = refs_le64(first + REFS_HDR_CLOCK_OFF);
	/* all four as stored (unused ones are zero; the page check compares
	 * them all)
	 */
	for (i = 0; i < 4; i++)
		self[i] = refs_le64(first + REFS_HDR_SELF_LCN_OFF + 8 * i);
	ret = page_place(rr, table, self, real);
	if (ret || real[0] != lcn)
		return 0;
	memcpy(buf, first, rr->cs);
	for (i = 1; i < cpp; i++) {
		if (refs_dev_read(rr->vol->dev, real[i] * rr->cs,
				  buf + (u64)i * rr->cs, rr->cs))
			return 0;
	}
	memset(&pg, 0, sizeof(pg));
	pg.data = buf;
	pg.size = v->page_size;
	pg.borrowed = true;
	if (refs_page_parse(&pg, self, rr->vol->sb.volsig, table, 0) &&
	    refs_page_parse(&pg, self, rr->vol->sb.volsig, table,
			    REFS_PAGE_ROOT))
		return 0;
	rr->st.pages++;
	for (i = 0; i < cpp; i++)
		bits_set(rr->pages, rr->clusters, real[i], 1);
	ret = keep_refs(rr, &pg, table);
	if (ret)
		return ret;
	/* directory tables: the root directory and every one after it */
	if (pg.level || table < REFS_NS_ROOT)
		return 0;
	return dir_page(rr, &pg, clock, lcn, self[0]);
}

static int scan(struct refs_rr *rr)
{
	u64 per = RR_SCAN_CHUNK / rr->cs, c, k;
	u8 *chunk, *page;
	int ret = 0;

	if (!per)
		per = 1;
	chunk = malloc(per * rr->cs);
	page = malloc(rr->vol->vbr.page_size);
	if (!chunk || !page) {
		free(chunk);
		free(page);
		return -ENOMEM;
	}
	for (c = 0; c < rr->clusters && !ret; c += per) {
		u64 n = rr->clusters - c < per ? rr->clusters - c : per;

		if (refs_dev_read(rr->vol->dev, c * rr->cs, chunk,
				  n * rr->cs)) {
			rr->st.unreadable += n;	/* skipped, and counted */
			continue;
		}
		for (k = 0; k < n && !ret; k++) {
			const u8 *p = chunk + k * rr->cs;

			if (!memcmp(p, REFS_SIG_PAGE, 4))
				ret = try_page(rr, c + k, p, page);
		}
		rr->st.clusters += n;
	}
	free(chunk);
	free(page);
	return ret;
}

/* Whether a kept reference names the page at @vlcn with its checksum */
static bool page_proven(struct refs_rr *rr, u64 vlcn, u64 lcn, u8 *buf)
{
	u32 cpp = rr->vol->vbr.clusters_per_page, i, k;
	u64 self[4], real[4], table;

	k = rr_map_get(&rr->refs_map, vlcn, 0);
	if (!k || refs_dev_read(rr->vol->dev, lcn * rr->cs, buf, rr->cs))
		return false;
	table = refs_le64(buf + REFS_HDR_TABLE_LO_OFF);
	for (i = 0; i < 4; i++)
		self[i] = refs_le64(buf + REFS_HDR_SELF_LCN_OFF + 8 * i);
	if (page_place(rr, table, self, real))
		return false;
	for (i = 1; i < cpp; i++)
		if (refs_dev_read(rr->vol->dev, real[i] * rr->cs,
				  buf + (u64)i * rr->cs, rr->cs))
			return false;
	for (; k; k = rr->refs[k - 1].next)
		if (!refs_pageref_verify(&rr->refs[k - 1].ref, buf,
					 rr->vol->vbr.page_size))
			return true;
	return false;
}

static int verify_pages(struct refs_rr *rr)
{
	u8 *buf = malloc(rr->vol->vbr.page_size);
	struct rr_map seen = { 0 };
	u32 i, j;
	int ret = 0;

	if (!buf)
		return -ENOMEM;
	for (i = 0; i < rr->nfiles && !ret; i++) {
		struct refs_rr_file *f = &rr->files[i];

		/* each page copy is judged once (value: 1 + 1 if proven) */
		j = rr_map_get(&seen, f->lcn, 0);
		if (!j) {
			f->page_verified = page_proven(rr, f->page_vlcn, f->lcn,
						       buf);
			ret = rr_map_put(&seen, f->lcn, 0,
					 1 + f->page_verified);
		} else {
			f->page_verified = j == 2;
		}
	}
	free(seen.s);
	free(buf);
	return ret;
}

/**
 * refs_rr_open() - find the deleted files of a volume
 * @vol: the open volume (3.x)
 * @ns: its namespace
 * @out: the result; free with refs_rr_close()
 *
 * Return: 0, -EOPNOTSUPP on ReFS 1.x, or a negative errno.
 */
int refs_rr_open(struct refs_volume *vol, struct refs_ns *ns,
		 struct refs_rr **out)
{
	struct refs_rr *rr;
	int ret;

	*out = NULL;
	if (vol->vbr.v1x)
		return -EOPNOTSUPP;
	rr = calloc(1, sizeof(*rr));
	if (!rr)
		return -ENOMEM;
	rr->vol = vol;
	rr->ns = ns;
	rr->clusters = vol->vbr.clusters;
	rr->cs = vol->vbr.cluster_size;
	rr->live = calloc(1, rr->clusters / 8 + 1);
	rr->pages = calloc(1, rr->clusters / 8 + 1);
	ret = !rr->live || !rr->pages ? -ENOMEM : 0;
	if (!ret)
		ret = walk_live(rr, REFS_NS_ROOT, 0);
	if (!ret) {
		/* outdated and foreign pages fail checks by design: quiet */
		refs_user_set_log_quiet(true);
		ret = scan(rr);
		refs_user_set_log_quiet(false);
	}
	if (!ret)
		ret = verify_pages(rr);
	if (ret) {
		refs_rr_close(rr);
		return ret;
	}
	rr->st.candidates = rr->nfiles;
	*out = rr;
	return 0;
}

/**
 * refs_rr_close() - free the result of refs_rr_open()
 * @rr: the result, may be NULL
 */
void refs_rr_close(struct refs_rr *rr)
{
	u32 i;

	if (!rr)
		return;
	for (i = 0; i < rr->nfiles; i++) {
		free(rr->files[i].val);
		free(rr->files[i].name);
	}
	for (i = 0; i < rr->ndirs; i++)
		free(rr->dirs[i].name);
	free(rr->files);
	free(rr->dirs);
	free(rr->live_files.s);
	free(rr->dirs_map.s);
	free(rr->cand_map.s);
	free(rr->refs_map.s);
	free(rr->refs);
	free(rr->visited.s);
	free(rr->live);
	free(rr->pages);
	free(rr);
}

/**
 * refs_rr_stats() - the scan in numbers
 * @rr: the result
 * @st: filled
 */
void refs_rr_stats(const struct refs_rr *rr, struct refs_rr_stats *st)
{
	*st = rr->st;
}

/**
 * refs_rr_count() - the number of deleted files found
 * @rr: the result
 *
 * Return: the count.
 */
u32 refs_rr_count(const struct refs_rr *rr)
{
	return rr->nfiles;
}

/**
 * refs_rr_get() - one deleted file
 * @rr: the result
 * @i: below refs_rr_count()
 *
 * Return: the file.
 */
const struct refs_rr_file *refs_rr_get(const struct refs_rr *rr, u32 i)
{
	return &rr->files[i];
}

/* A name made safe as one path component */
static void safe_component(const char *in, char *out, size_t size)
{
	size_t n = 0;

	if (!strcmp(in, ".") || !strcmp(in, "..") || !*in) {
		snprintf(out, size, "_%s", in);
		return;
	}
	for (; *in && n + 1 < size; in++)
		out[n++] = *in == '/' || (u8)*in < 0x20 || *in == 0x7F ?
			   '_' : *in;
	out[n] = 0;
}

/**
 * refs_rr_path() - the path a deleted file had, as far as it is known
 * @rr: the result
 * @f: the file
 * @out: the path, relative, components made safe
 * @size: room in @out
 *
 * Directories whose name is not found anywhere give "lost+found/dir-ID".
 *
 * Return: 0 or -ENAMETOOLONG.
 */
int refs_rr_path(const struct refs_rr *rr, const struct refs_rr_file *f,
		 char *out, size_t size)
{
	/* names have at most 255 units (F-NS-038): RR_NAME_MAX holds any */
	char comp[RR_NAME_MAX], *tmp;
	u64 dir = f->dir_id;
	u32 depth = 0, i;
	size_t len;

	tmp = malloc(size);
	if (!tmp)
		return -ENOMEM;
	safe_component(f->name, comp, sizeof(comp));
	if ((size_t)snprintf(out, size, "%s", comp) >= size) {
		free(tmp);
		return -ENAMETOOLONG;
	}
	while (dir != REFS_NS_ROOT) {
		/* a chain of parents that loops or is too deep: not trusted */
		if (depth++ >= RR_MAX_DEPTH) {
			snprintf(comp, sizeof(comp), "lost+found/dir-%llx",
				 (unsigned long long)dir);
			len = (size_t)snprintf(tmp, size, "%s/%s", comp, out);
			if (len >= size) {
				free(tmp);
				return -ENAMETOOLONG;
			}
			memcpy(out, tmp, len + 1);
			break;
		}
		i = rr_map_get((struct rr_map *)&rr->dirs_map, dir, 0);
		if (!i) {
			snprintf(comp, sizeof(comp), "lost+found/dir-%llx",
				 (unsigned long long)dir);
		} else {
			safe_component(rr->dirs[i - 1].name, comp,
				       sizeof(comp));
			dir = rr->dirs[i - 1].parent;
		}
		len = (size_t)snprintf(tmp, size, "%s/%s", comp, out);
		if (len >= size) {
			free(tmp);
			return -ENAMETOOLONG;
		}
		memcpy(out, tmp, len + 1);
		if (!i)
			break;
	}
	free(tmp);
	return 0;
}

/**
 * refs_rr_status_name() - the status as a word
 * @s: the status
 *
 * Return: the word.
 */
const char *refs_rr_status_name(enum refs_rr_status s)
{
	switch (s) {
	case REFS_RR_COMPLETE:
		return "complete";
	case REFS_RR_UNVERIFIED:
		return "unverified";
	case REFS_RR_PARTIAL:
		return "partial";
	case REFS_RR_OVERWRITTEN:
		return "overwritten";
	case REFS_RR_UNREADABLE:
		return "unreadable";
	}
	return "unknown";
}

static bool in_use(const struct refs_rr *rr, u64 lcn)
{
	return bit_get(rr->live, rr->clusters, lcn) ||
	       bit_get(rr->pages, rr->clusters, lcn);
}

/*
 * Whether the cluster at @lcn (the data starting @skip bytes into it) is
 * in use by a live file or a page now; @len is cut to the bytes whose
 * clusters are in the same state, so that a partly reused run gives exact
 * counts (cluster granularity)
 */
static bool reuse_span(const struct refs_rr *rr, u64 lcn, u64 skip, u64 *len)
{
	bool first = in_use(rr, lcn);
	u64 bytes = rr->cs - skip, c = lcn + 1;

	while (bytes < *len && in_use(rr, c) == first) {
		bytes += rr->cs;
		c++;
	}
	if (bytes < *len)
		*len = bytes;
	return first;
}

/**
 * refs_rr_read() - read a deleted file and judge it
 * @rr: the result
 * @f: the file
 * @fn: receives the data bytes in order (zeros where not intact); holes
 *	are not delivered; may be NULL
 * @ctx: passed to @fn
 * @res: the verdict and the counts
 *
 * Reuse is judged per cluster: a cluster that a live file or any found
 * page uses now is reused. complete needs every data byte read and
 * verified by its checksum; data without checksums is at best unverified
 * (F-FOR-006).
 *
 * Return: 0 (the verdict is in @res), or a negative errno (@fn's, or
 * -ENOMEM; @res then says unreadable).
 */
int refs_rr_read(struct refs_rr *rr, const struct refs_rr_file *f,
		 refs_rr_write_fn fn, void *ctx, struct refs_rr_result *res)
{
	struct refs_recval rv = {
		.val = f->val, .len = f->len, .holder = f->dir_id,
		.rec = f->rec,
	};
	struct refs_stream_info si;
	struct refs_stream *s;
	u64 off = 0, len, lcn, data = 0;
	bool mapped, csum, all_csum = true;
	u8 *buf;
	u32 done;
	int ret;

	memset(res, 0, sizeof(*res));
	res->status = REFS_RR_UNREADABLE;
	if (refs_stream_open_rec(rr->vol, &rv, REFS_S_DATA, NULL, 0, &s))
		return 0;
	refs_stream_stat(s, &si);
	/*
	 * Both record sizes 0 while the stream has data: a row from before
	 * the open that sets the sizes (F-LOG-019 "EXP-824"). A live file is
	 * read so; an old copy may be from before its data was written (an
	 * allocated, unwritten extent reads as zeros), so its bytes are no
	 * confirmed state: unreadable, as before that rule
	 */
	if (!f->rec.size && !f->rec.alloc_size && si.size) {
		refs_stream_close(s);
		return 0;
	}
	res->size = si.size;
	res->resident = si.resident;
	buf = malloc(RR_READ_CHUNK);
	if (!buf) {
		refs_stream_close(s);
		return -ENOMEM;
	}
	ret = 0;
	while (off < si.size && !ret) {
		bool reused = false;

		if (refs_stream_map_lcn(s, off, &len, &mapped, &lcn, &csum) ||
		    !len) {
			/* the rest cannot be mapped: failed, zeros by size */
			res->failed += si.size - off;
			data += si.size - off;
			all_csum = false;
			break;
		}
		if (!mapped) {		/* a hole: zeros, not delivered */
			res->good += len;
			off += len;
			continue;
		}
		if (len > RR_READ_CHUNK)
			len = RR_READ_CHUNK;
		if (lcn != U64_MAX)
			reused = reuse_span(rr, lcn, off % rr->cs, &len);
		else if (!si.resident)
			res->unchecked += len;	/* a compressed container */
		data += len;
		all_csum = all_csum && csum;
		if (reused) {
			res->reused += len;
			memset(buf, 0, len);
		} else if (refs_stream_read(s, off, buf, (u32)len, &done) ||
			   done != len) {
			res->failed += len;
			memset(buf, 0, len);
		} else {
			res->good += len;
			if (csum)
				res->verified += len;
		}
		if (fn)
			ret = fn(ctx, off, buf, (u32)len);
		off += len;
	}
	free(buf);
	refs_stream_close(s);
	if (ret)
		return ret;
	res->checksummed = data && all_csum;
	if (!res->reused && !res->failed)
		res->status = res->checksummed && res->verified == data ?
			      REFS_RR_COMPLETE : REFS_RR_UNVERIFIED;
	else if (data && res->reused + res->failed >= data)
		res->status = REFS_RR_OVERWRITTEN;
	else
		res->status = REFS_RR_PARTIAL;
	return 0;
}
