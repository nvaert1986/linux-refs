// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_load.c - open the allocator on a volume (spec 031 T023, T028,
 * T029): the three tables of the newest checkpoint, the container rows, the
 * summary areas as found, the fixed set and the hold seeded from the older
 * checkpoint.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Choices that are not format facts:
 *  - a compressed and compacted container of 3.14 (flags 0xA, spec 053
 *    FR-002) is left out of the allocator's containers: its range is a
 *    virtual LCN in a compaction reserve (F-FEAT-034), it owns no clusters
 *    of its own and is never allocated from nor changed (FR-003, FR-004);
 *  - a version other than 3.4, 3.7 and 3.14, any other compacted or
 *    compressed container, more rows in a table than containers + REFS_AOPEN_MAX_ROWS
 *    and a row that does not decode, overlaps its neighbour or lies
 *    outside the volume refuse the open; a summary that disagrees with its rows does
 *    not (the self check and the settle step report it);
 *  - the summary area is kept whole as found; only the V words are written
 *    back (refs_alloc_asum_emit());
 *  - the hold is seeded by walking every table, directory, file record and
 *    stream of the older checkpoint with the page observer (the clusters
 *    of its pages that the newest bitmap shows free go on the hold with
 *    sequence 0, released by the first durable checkpoint of this
 *    session); data clusters are not part of it (spec 031 T025, 2.1);
 *  - when that walk cannot be made (no valid older checkpoint, a read
 *    error) the hold is unknown and take refuses with -EROFS.
 */
#include "refs_alloc_load.h"
#include "refs_format.h"
#include "refs_attr.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_shim.h"
#include "refs_stream.h"
#include "refs_util.h"

#define LOG_OBJ_INFO		0x09	/* F-LOG-001, copy 0x0A */
#define REFS_DIR_SYSTEM		0x520	/* F-OBJ-019 */
#define CONT_ALLOC_OFF		0x20	/* F-WR-078, 3.4 */
#define CONT_META_OFF		0x28
#define CONT_MIN_LEN		0x50
#define AREA_TOTAL		0x08
#define AREA_FREE		0x10
#define AREA_META		0x20

static void root_tree(struct refs_volume *vol, int root, struct refs_tree *t)
{
	const struct refs_global_root *g = &vol->ck.groots[root];

	memset(t, 0, sizeof(*t));
	t->pc = &vol->pc;
	t->cmap = g->real ? NULL : &vol->cmap;
	t->root = &vol->ck.roots[root];
	t->table_id = g->table_id;
}

/* The container table rows, matched with the container map by position */
struct cwalk {
	struct refs_volume *vol;
	struct refs_acont *c;
	u32 n;
	u32 rows;	/* rows seen, the position in the container map */
	bool live;
};

/*
 * The row's area between the fixed part and the range array holds
 * checksum slots when it is not all zero (F-CONT-010, Q-116 (e)); a row
 * whose range array does not fit counts as one with slots
 */
static bool cont_slots(const struct refs_row *row)
{
	u32 count = refs_le32(row->val + REFS_CONT_RANGE_COUNT_OFF);
	u32 i, end;

	if (count > REFS_CONT_MAX_RANGES ||
	    row->val_len < REFS_CONT_FIXED_SIZE + count * REFS_CONT_RANGE_SIZE)
		return true;
	end = row->val_len - count * REFS_CONT_RANGE_SIZE;
	for (i = REFS_CONT_FIXED_SIZE; i < end; i++)
		if (row->val[i])
			return true;
	return false;
}

static int cont_row(void *ctx, const struct refs_row *row)
{
	struct cwalk *w = ctx;
	const struct refs_cont *e;
	struct refs_acont *c;
	u32 cz = REFS_CONT_FLAG_COMPRESSED | REFS_CONT_FLAG_COMPACTED;

	if (w->rows >= w->vol->cmap.count ||
	    row->val_len < CONT_MIN_LEN)
		return -REFS_EFSCORRUPTED;
	e = &w->vol->cmap.e[w->rows++];
	if ((e->flags & cz) == cz && w->vol->vbr.minor == 14)
		return 0;	/* spec 053: not an allocator container */
	if (e->flags & cz)
		return -EOPNOTSUPP;
	c = &w->c[w->n++];
	c->id = e->id;
	c->start = e->start;
	c->len = e->len;
	c->flags = e->flags;
	c->live = w->live;
	c->slots = cont_slots(row);
	if (w->live) {
		c->alloc = refs_le64(row->val + CONT_ALLOC_OFF);
		c->meta = refs_le64(row->val + CONT_META_OFF);
	}
	return 0;
}

static int load_conts(struct refs_volume *vol, struct refs_alloc *al)
{
	const struct refs_ver_rules *vr = refs_ver_rules(al->minor);
	struct cwalk w = { .vol = vol,
			   .live = vr && vr->cmode == REFS_CM_LIVE };
	struct refs_tree t;
	int root = vol->cont_copy ? REFS_ROOT_CONTAINER2 : REFS_ROOT_CONTAINER;
	int ret;

	if (!vol->cmap.count)
		return 0;
	w.c = refs_zalloc((size_t)vol->cmap.count * sizeof(*w.c));
	if (!w.c)
		return -ENOMEM;
	root_tree(vol, root, &t);
	ret = refs_tree_iter(&t, cont_row, &w, NULL);
	if (!ret && w.rows != vol->cmap.count)
		ret = -REFS_EFSCORRUPTED;
	if (!ret)
		ret = refs_alloc_set_conts(al, w.c, w.n);
	if (ret == -EINVAL)
		ret = -REFS_EFSCORRUPTED;
	refs_free(w.c);
	return ret;
}

struct twalk {
	struct refs_alloc *al;
	struct refs_volume *vol;
	enum refs_atab tbl;
	u32 rows;
	u32 max_rows;
};

static int table_row(void *ctx, const struct refs_row *row)
{
	struct twalk *w = ctx;
	struct refs_arow a;
	int ret;

	if (++w->rows > w->max_rows)
		return -EFBIG;
	ret = refs_arow_decode(row, w->al->minor, w->al->cont_clusters, w->tbl,
			       &a);
	if (ret)
		return ret;
	if (a.start >= w->al->clusters || a.len > w->al->clusters - a.start) {
		refs_arow_release(&a);
		return -REFS_EFSCORRUPTED;
	}
	ret = refs_atable_insert(w->al, w->tbl, &a);
	if (ret) {
		refs_arow_release(&a);
		return ret == -ENOMEM ? ret : -REFS_EFSCORRUPTED;
	}
	return 0;
}

/* The table-specific area of a root's index root, kept as found */
static int load_area(struct refs_volume *vol, int root, enum refs_atab tbl,
		     struct refs_alloc *al)
{
	const struct refs_global_root *g = &vol->ck.groots[root];
	struct refs_aarea *ar = &al->area[tbl];
	struct refs_asum *s = &al->sum[tbl];
	struct refs_iroot ir;
	struct refs_page *pg;
	const u8 *a;
	u32 len;
	int ret;

	ret = refs_page_read(&vol->pc, g->real ? NULL : &vol->cmap,
			     &vol->ck.roots[root], g->table_id, REFS_PAGE_ROOT,
			     &pg);
	if (ret)
		return ret;
	ret = refs_iroot_parse(pg->data + REFS_HDR_SIZE,
			       pg->size - REFS_HDR_SIZE, &ir);
	if (ret || ir.ihdr_off - ir.fixed > REFS_AAREA_MAX) {
		refs_page_put(pg);
		return ret ? ret : -EOPNOTSUPP;
	}
	len = ir.ihdr_off - ir.fixed;
	a = pg->data + REFS_HDR_SIZE + ir.fixed;
	memcpy(ar->b, a, len);
	ar->len = len;
	if (len >= AREA_FREE + 8) {
		s->have = true;
		s->total = refs_le64(a + AREA_TOTAL);
		s->free = refs_le64(a + AREA_FREE);
		if (tbl == REFS_AT_MEDIUM) {
			if (len >= AREA_META + 8)
				s->meta = refs_le64(a + AREA_META);
			else
				s->have = false;
		}
	}
	refs_page_put(pg);
	return 0;
}

struct logw {
	struct refs_fixed_in *in;
	bool found;
};

static int log_row(void *ctx, const struct refs_row *row)
{
	struct logw *w = ctx;

	if (row->key_len != 4 || refs_le32(row->key) != 1 || row->val_len < 0x30)
		return 0;
	w->in->log_start = refs_le64(row->val);
	w->in->log_end = refs_le64(row->val + 0x08);
	w->in->ctl[0] = refs_le64(row->val + 0x18);
	w->in->ctl[1] = refs_le64(row->val + 0x20);
	w->found = true;
	return REFS_ITER_STOP;
}

/* The Logfile Information row (F-LOG-001): objects 0x09, then its copy */
static int find_log(struct refs_volume *vol, struct refs_fixed_in *in)
{
	struct logw w = { .in = in };
	u64 id;
	int ret = -ENOENT;

	for (id = LOG_OBJ_INFO; id <= LOG_OBJ_INFO + 1 && !w.found; id++) {
		struct refs_object o;
		struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
				       .table_id = id };

		if (refs_obj_lookup(vol, id, &o))
			continue;
		t.root = &o.root;
		ret = refs_tree_iter(&t, log_row, &w, NULL);
		if (ret < 0)
			return ret;
	}
	return w.found ? 0 : -ENOENT;
}

bool refs_alloc_test_no_hold;

/* The hold seed: every page the older checkpoint reaches */
struct seed {
	struct refs_alloc *al;
	struct refs_volume *vol;
	struct refs_ns *ns;
	u64 *dirs;
	u32 ndirs;
	u32 dcap;
	int err;
};

static void seed_seen(void *ctx, const u64 *lcns, u32 nlcns,
		      const struct refs_page *pg)
{
	struct seed *s = ctx;
	u32 i;

	for (i = 0; i < nlcns && !s->err; i++) {
		int ret;

		if (lcns[i] >= s->al->clusters ||
		    !refs_alloc_is_free(s->al, lcns[i]))
			continue;
		ret = refs_hold_insert(&s->al->hold, lcns[i], 1, 0);
		if (ret && ret != -EEXIST)
			s->err = ret;
	}
}

static int row_none(void *ctx, const struct refs_row *row)
{
	return 0;
}

static int obj_tree(void *ctx, const struct refs_object *o)
{
	struct seed *s = ctx;
	struct refs_tree t = { .pc = &s->vol->pc, .cmap = &s->vol->cmap,
			       .root = &o->root, .table_id = o->id };

	return refs_tree_iter(&t, row_none, NULL, NULL);
}

static int attr_none(void *ctx, const struct refs_attr *a)
{
	return 0;
}

static int ext_none(void *ctx, u32 layer, u64 vcn, u32 count, u64 vlcn,
		    u16 flags)
{
	return 0;
}

static int named_stream(void *ctx, const struct refs_stream_ent *se)
{
	const struct refs_recval *rv = ((void **)ctx)[0];
	struct seed *s = ((void **)ctx)[1];
	struct refs_stream *st;
	int ret;

	if (se->snapshot || se->resident)
		return 0;
	/* extents only: an encrypted file's marks too (spec 054) */
	ret = refs_stream_open_rec(s->vol, rv, REFS_S_NAMED_EXT, se->name,
				   se->name_len, &st);
	if (ret)
		return ret;
	ret = refs_stream_extents(st, ext_none, NULL);
	refs_stream_close(st);
	return ret;
}

/*
 * The pages a record owns: attributes and named streams. The format-time
 * files of the system directory own no stream table (F-WR-037).
 */
static int walk_named(struct seed *s, const struct refs_recval *rv,
		      bool streams)
{
	void *args[2] = { (void *)rv, s };
	int ret = refs_attr_iter(s->vol, rv, attr_none, NULL);

	if (!ret && streams)
		ret = refs_stream_list_rec(s->vol, rv, named_stream, args);
	return ret;
}

static int seed_entry(void *ctx, const struct refs_entry *e)
{
	struct seed *s = ctx;
	struct refs_recval rv;
	struct refs_stream *st;
	bool sys0 = false;
	int ret;

	ret = refs_ns_record(s->ns, e, &rv);
	if (ret)
		return ret;
	if (!e->is_dir) {
		sys0 = e->dir_id == REFS_DIR_SYSTEM && !rv.rec.size &&
		       !rv.rec.alloc_size;
		ret = refs_stream_open_rec(s->vol, &rv, REFS_S_DATA_EXT, NULL,
					   0, &st);
		if (!ret) {
			ret = refs_stream_extents(st, ext_none, NULL);
			refs_stream_close(st);
		} else if (ret == -ENODATA || ret == -EOPNOTSUPP) {
			ret = 0;
		}
	}
	if (!ret)
		ret = walk_named(s, &rv, !sys0);
	refs_recval_free(&rv);
	return ret;
}

static int add_dir(struct seed *s, u64 id)
{
	u32 i;

	for (i = 0; i < s->ndirs; i++)
		if (s->dirs[i] == id)
			return 0;
	if (s->ndirs == s->dcap) {
		void *n = refs_alloc_grow(s->dirs, &s->dcap, sizeof(*s->dirs),
					  s->ndirs + 1);

		if (!n)
			return -ENOMEM;
		s->dirs = n;
	}
	s->dirs[s->ndirs++] = id;
	return 0;
}

static int pc_row(void *ctx, const struct refs_row *row)
{
	if (row->key_len < 32)
		return -REFS_EFSCORRUPTED;
	return add_dir(ctx, refs_le64(row->key + 24));
}

static int walk_older(struct seed *s)
{
	struct refs_volume *old = s->vol;
	struct refs_tree t;
	u32 i;
	int ret;

	for (i = 0; i < old->ck.nroots; i++) {
		root_tree(old, i, &t);
		ret = refs_tree_iter(&t, row_none, NULL, NULL);
		if (ret < 0)
			return ret;
	}
	ret = refs_obj_iter(old, obj_tree, s);
	if (ret < 0)
		return ret;
	ret = refs_ns_open(old, &s->ns);
	if (ret)
		return ret;
	ret = add_dir(s, REFS_NS_ROOT);
	if (!ret) {
		root_tree(old, REFS_ROOT_PARENT_CHILD, &t);
		ret = refs_tree_iter(&t, pc_row, s, NULL);
	}
	for (i = 0; !ret && i < s->ndirs; i++)
		ret = refs_ns_list(s->ns, s->dirs[i], REFS_NS_INFO, seed_entry,
				   s);
	refs_ns_close(s->ns);
	return ret < 0 ? ret : 0;
}

/*
 * Seed the hold from the older checkpoint (F-WR-021). No valid older
 * checkpoint, or a walk that fails, makes the hold unknown.
 */
static int seed_hold(struct refs_volume *vol, struct refs_alloc *al)
{
	/*
	 * the mount's mirror views too (spec 056 FR-023): a page of the
	 * older checkpoint that a view serves must not make the hold unknown
	 */
	struct refs_open_opts oo = { .older_ckpt = true,
				     .copies = vol->pc.copies };
	struct refs_volume *old;
	struct seed s = { .al = al };
	int ret;

	if (!vol->ck.other_valid) {
		al->hold_unknown = true;
		return 0;
	}
	/*
	 * both slots hold the same checkpoint: the not-clean copy of a log
	 * replay's step 1 (F-WR-062), which copies the newest with its clock;
	 * the other one needs exactly the newest's clusters: nothing to hold
	 */
	if (vol->ck.other_clock == vol->ck.clock || refs_alloc_test_no_hold)
		return 0;
	ret = refs_volume_open(vol->dev, &oo, &old);
	if (ret == -ENOMEM)
		return ret;
	if (ret) {
		al->hold_unknown = true;
		return 0;
	}
	s.vol = old;
	old->pc.seen = seed_seen;
	old->pc.seen_ctx = &s;
	ret = walk_older(&s);
	refs_free(s.dirs);
	refs_volume_close(old);
	if (s.err == -ENOMEM || ret == -ENOMEM)
		return -ENOMEM;
	if (ret || s.err)
		al->hold_unknown = true;
	return 0;
}

/*
 * 3.1 to 3.3 (spec 046 FR-016, FR-017; F-WR-103, F-WR-130 "Allocator
 * summaries"): where file data starts. 3.1 and 3.2: word +0x00 is 0 and
 * the u64 at +0x40 is the start of the data area P; 3.3: word +0x00 is 1
 * and the zone list of F-WR-096's form holds [0, M) class 1 kind 0 (packed
 * 0x011) and [M, T) class 2 kind 0 (0x012), data going to the second. Any
 * other summary refuses (-EOPNOTSUPP).
 */
#define OLD_DATA_P		0x40
#define OLD_ZONE_LEN		18
#define OLD_ZONE_META		0x011
#define OLD_ZONE_DATA		0x012

static int old_data_start(struct refs_alloc *al)
{
	const struct refs_aarea *ar = &al->area[REFS_AT_MEDIUM];
	const u8 *z = ar->b + REFS_AAREA_ZONES;
	u64 cc = al->cont_clusters, p, m;

	if (ar->len < REFS_AAREA_ZONES + 2 * OLD_ZONE_LEN || !cc)
		return -EOPNOTSUPP;
	if (al->minor != 3) {
		p = refs_le64(ar->b + OLD_DATA_P);
		if (refs_le64(ar->b) != 0 || !p || p >= al->clusters || p % cc)
			return -EOPNOTSUPP;
		al->data_start = p;
		return 0;
	}
	m = refs_le64(z + 8);
	if (refs_le64(ar->b) != 1 || refs_le64(z) != 0 ||
	    refs_le16(z + 16) != OLD_ZONE_META || !m || m % cc ||
	    refs_le64(z + OLD_ZONE_LEN) != m ||
	    refs_le64(z + OLD_ZONE_LEN + 8) != al->clusters - m ||
	    refs_le16(z + OLD_ZONE_LEN + 16) != OLD_ZONE_DATA ||
	    m >= al->clusters)
		return -EOPNOTSUPP;
	al->data_start = m;
	return 0;
}

/**
 * refs_alloc_open() - load the allocator of a volume
 * @vol: the open volume (newest checkpoint)
 * @o: options, or NULL for none
 * @al: the allocator, zeroed first; release with refs_alloc_release() after
 *	a successful open (after a failed one it is already released)
 *
 * Reads the three tables of the newest checkpoint (F-WR-016), the container
 * rows (F-CONT-*, 3.4 counters live), the summary areas (F-WR-018), builds
 * the fixed set (F-WR-033) and seeds the hold (F-WR-021). Without a log
 * table (REFS_AOPEN_NO_LOG) take and free refuse with -EROFS.
 *
 * Return: 0; -EOPNOTSUPP for a version without allocator rules, for
 * compacted or compressed containers and for a 3.1 to 3.3 summary
 * old_data_start() does not take; -EFBIG for more rows in a table than
 * the volume's containers plus REFS_AOPEN_MAX_ROWS; -REFS_EFSCORRUPTED for damaged rows;
 * -ENOENT without a log table (unless the options allow); -ENOMEM; read errors.
 */
int refs_alloc_open(struct refs_volume *vol, const struct refs_aopen_opts *o,
		    struct refs_alloc *al)
{
	unsigned int flags = o ? o->flags : 0;
	u32 max_rows = o && o->max_rows ? o->max_rows :
		       (vol->cmap.count > U32_MAX - REFS_AOPEN_MAX_ROWS ? U32_MAX :
			vol->cmap.count + REFS_AOPEN_MAX_ROWS);
	static const struct {
		int root;
		enum refs_atab tbl;
	} tabs[REFS_AT_COUNT] = {
		{ REFS_ROOT_ALLOC_CONTAINER, REFS_AT_CONTAINER },
		{ REFS_ROOT_ALLOC_MEDIUM, REFS_AT_MEDIUM },
		{ REFS_ROOT_ALLOC_SMALL, REFS_AT_SMALL },
	};
	struct refs_fixed_in in = {};
	u32 i;
	int ret;

	memset(al, 0, sizeof(*al));
	if (vol->vbr.v1x || !refs_ver_rules(vol->vbr.minor))
		return -EOPNOTSUPP;
	ret = refs_alloc_init(al, vol->vbr.minor, vol->vbr.clusters,
			      vol->vbr.clusters_per_container);
	if (ret)
		return ret;
	ret = load_conts(vol, al);
	for (i = 0; !ret && i < REFS_AT_COUNT; i++) {
		struct refs_tree t;
		struct twalk w = { .al = al, .vol = vol, .tbl = tabs[i].tbl,
				   .max_rows = max_rows };

		root_tree(vol, tabs[i].root, &t);
		ret = refs_tree_iter(&t, table_row, &w, NULL);
		if (!ret)
			ret = load_area(vol, tabs[i].root, tabs[i].tbl, al);
	}
	if (!ret && refs_ver_rules(al->minor)->old)
		ret = old_data_start(al);
	if (ret)
		goto fail;
	in.clusters = vol->vbr.clusters;
	in.cluster_size = vol->vbr.cluster_size;
	in.cpp = vol->vbr.clusters_per_page;
	in.ckpt[0] = vol->sb.ckpt_lcn[0];
	in.ckpt[1] = vol->sb.ckpt_lcn[1];
	in.t22 = &al->t[REFS_AT_SMALL];
	ret = find_log(vol, &in);
	if (!ret)
		in.have_log = true;
	else if (ret == -ENOENT && (flags & REFS_AOPEN_NO_LOG))
		ret = 0;
	if (!ret)
		ret = refs_fixed_build(&al->fixed, &in);
	al->no_log = !in.have_log;
	/*
	 * the next metadata container is known (F-WR-117). 3.1 to 3.3: also
	 * (F-WR-130 "Metadata space", W-7), but Server 2016 fails (event 134
	 * "file size exceeds the limit", volume offline) once our pages are in
	 * a container other than the format-time one: metadata outside the
	 * format-time container (Server 2016 fails, cause open, RE
	 * 2026-12-16); at 4 KiB it fails even with the container's checksum
	 * parity (F-CONT-010) written right (16 of 16 words; 72 clusters pass,
	 * 368 and more fail). So on 3.1 to 3.3, at every cluster size, pages
	 * stay in container 0 and the take fails with ENOSPC instead.
	 * al->cslot (3.1 at 4 KiB) only keeps the parity of a run-time
	 * container that already holds slots (Windows-made) when a commit
	 * frees or rewrites clusters there; it never places new metadata
	 */
	al->cslot = al->minor == 1 && vol->vbr.cluster_size == 4096;
	al->next_meta = !refs_ver_rules(al->minor)->old;
	al->meta_cont0 = !al->next_meta;
	al->clock = vol->ck.clock;
	if (!ret)
		ret = seed_hold(vol, al);
	if (!ret)
		return 0;
fail:
	refs_alloc_release(al);
	return ret;
}

/**
 * refs_alloc_asum_emit() - the summary area of a table, as it is written
 * @al: the allocator
 * @tbl: the table
 * @out: room for the area
 * @cap: bytes in @out
 * @len: the area's length
 *
 * The area as found with the V words replaced from the current summary
 * (table 0x21: +0x08 total, +0x10 free, +0x20 metadata; table 0x20: +0x08
 * covered, +0x10 free); every other byte, and table 0x22's whole area, as
 * found (F-WR-018, F-WR-096: H). With no change since the open the bytes
 * equal the stored ones.
 *
 * Return: 0, -ENOENT when the area was not read, -ENOSPC when @cap is short.
 */
int refs_alloc_asum_emit(const struct refs_alloc *al, enum refs_atab tbl,
			 u8 *out, u32 cap, u32 *len)
{
	const struct refs_aarea *ar;
	const struct refs_asum *s;

	if ((unsigned int)tbl >= REFS_AT_COUNT)
		return -EINVAL;
	ar = &al->area[tbl];
	s = &al->sum[tbl];
	if (!ar->len)
		return -ENOENT;
	if (cap < ar->len)
		return -ENOSPC;
	memcpy(out, ar->b, ar->len);
	if (s->have && tbl != REFS_AT_SMALL) {
		refs_put_le64(out + AREA_TOTAL, s->total);
		refs_put_le64(out + AREA_FREE, s->free);
		if (tbl == REFS_AT_MEDIUM)
			refs_put_le64(out + AREA_META, s->meta);
	}
	*len = ar->len;
	return 0;
}
