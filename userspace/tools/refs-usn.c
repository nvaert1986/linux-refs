// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs-usn - the change journal (USN) of a ReFS volume as a timeline
 * (release 1.5 F4, spec 027). The journal is the unnamed data stream of
 * the file "Change Journal" in the system directory 0x520 (F-USN-001); its
 * records are Windows' USN_RECORD_V3 (F-USN-003), placed in the stream by
 * their USN as F-USN-004 and F-USN-005 say. Reads IMAGE read-only.
 *
 * Usage: refs-usn [--offset BYTES | --partition N] [--json] IMAGE
 */
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "refs_le.h"
#include "refs_ns.h"
#include "refs_stream.h"
#include "refs_tool.h"
#include "refs_usn.h"
#include "refs_user.h"
#include "refs_utf.h"
#include "refs_util.h"

#define FILETIME_UNIX	116444736000000000ULL
#define USN_DIR		0x520	/* F-USN-001: the system directory */
#define CHUNK		0x100000U	/* 1 MiB */
#define MAX_DIRS	0x100000U

static struct refs_tool tool = {
	.name = "refs-usn",
	.usage = "refs-usn [--offset BYTES | --partition N] [--json] IMAGE\n"
		 "       refs-usn --partitions IMAGE",
	.help = "List the change journal (USN journal) of a ReFS volume, oldest first:\n"
		"every change Windows recorded to every file while the journal was on\n"
		"(creates, deletes, renames, data and attribute changes), with the time\n"
		"and the path where its folder still exists. Reads IMAGE read-only.\n\n"
		"  --json             one JSON object per record\n",
};

/*
 * Directories: object ID -> parent and name, for paths. The live tree's,
 * and those the journal's own directory records name (folders deleted
 * since), each sorted by ID.
 */
struct dir {
	u64 id;
	u64 parent;
	char *name;
	u64 seq;
};

struct dirs {
	struct dir *d;
	u32 n, cap;
};

struct walk {
	struct dirs *ds;
	u64 cur;
	u64 *sub;
	u32 nsub, subcap;
};

static int dir_entry(void *ctx, const struct refs_entry *e)
{
	struct walk *w = ctx;
	char name[3 * REFS_NS_NAME_MAX + 8];
	struct dir *d;
	u64 *s;

	if (!e->is_dir || w->ds->n >= MAX_DIRS)
		return 0;
	/* grown by doubling (was one element per directory) */
	if (w->ds->n == w->ds->cap) {
		u32 cap = w->ds->cap ? 2 * w->ds->cap : 64;

		d = realloc(w->ds->d, (size_t)cap * sizeof(*d));
		if (!d)
			return -ENOMEM;
		w->ds->d = d;
		w->ds->cap = cap;
	}
	if (w->nsub == w->subcap) {
		u32 cap = w->subcap ? 2 * w->subcap : 16;

		s = realloc(w->sub, (size_t)cap * sizeof(*s));
		if (!s)
			return -ENOMEM;
		w->sub = s;
		w->subcap = cap;
	}
	d = w->ds->d;
	s = w->sub;
	refs_utf16_to_display(e->name, e->name_len, name, sizeof(name));
	d[w->ds->n].id = e->dir_id;
	d[w->ds->n].parent = w->cur;
	d[w->ds->n].name = strdup(name);
	d[w->ds->n].seq = w->ds->n;	/* a stable order for ties */
	w->ds->n++;
	s[w->nsub++] = e->dir_id;
	return 0;
}

static void walk_dirs(struct refs_ns *ns, struct dirs *ds, u64 dir, u32 depth,
		      struct refs_idset *seen)
{
	struct walk w = { .ds = ds, .cur = dir };
	u32 i;

	/* every directory listed once (review finding 23) */
	if (depth > 256 || refs_idset_add(seen, dir) <= 0)
		return;
	refs_ns_list(ns, dir, 0, dir_entry, &w);
	for (i = 0; i < w.nsub; i++)
		walk_dirs(ns, ds, w.sub[i], depth + 1, seen);
	free(w.sub);
}

static int dir_cmp(const void *a, const void *b)
{
	const struct dir *x = a, *y = b;

	if (x->id != y->id)
		return x->id < y->id ? -1 : 1;
	return x->seq < y->seq ? -1 : x->seq > y->seq;
}

/* Sorted by ID; of several entries for one ID the last one stays */
static void dirs_finish(struct dirs *ds)
{
	u32 i, n = 0;

	if (!ds->n)
		return;
	qsort(ds->d, ds->n, sizeof(*ds->d), dir_cmp);
	for (i = 0; i < ds->n; i++) {
		if (n && ds->d[n - 1].id == ds->d[i].id) {
			free(ds->d[n - 1].name);
			ds->d[n - 1] = ds->d[i];
		} else {
			ds->d[n++] = ds->d[i];
		}
	}
	ds->n = n;
}

static const struct dir *find_dir(const struct dirs *ds, u64 id)
{
	struct dir key = { .id = id };
	u32 lo = 0, hi = ds->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (ds->d[mid].id < key.id)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo < ds->n && ds->d[lo].id == id ? &ds->d[lo] : NULL;
}

/*
 * The folder's path: the live tree's names, and for folders it no longer
 * has, the names of the journal's last record of them (*@from_journal).
 * With @text each name is escaped by refs_tool_text_name() before the
 * joining, so that a stored '/' is no folder level; the cut at @size falls
 * between escapes.
 */
static void dir_path(const struct dirs *live, const struct dirs *gone, u64 id,
		     char *out, size_t size, bool *from_journal, bool text)
{
	const struct dir *chain[256];
	u32 n = 0, i;
	size_t pos = 0;
	int w;

	out[0] = 0;
	*from_journal = false;
	if (!id)
		return;
	while (id != REFS_NS_ROOT && n < ARRAY_SIZE(chain)) {
		chain[n] = find_dir(live, id);
		if (!chain[n]) {
			chain[n] = find_dir(gone, id);
			if (chain[n])
				*from_journal = true;
		}
		if (!chain[n])
			break;
		id = chain[n++]->parent;
	}
	if (id != REFS_NS_ROOT) {	/* a folder nothing names */
		w = snprintf(out, size, "<folder 0x%llx>",
			     (unsigned long long)id);
		pos = w > 0 ? (size_t)w : 0;
	}
	for (i = n; i-- > 0 && pos < size;) {
		const char *nm = chain[i]->name ? chain[i]->name : "?";

		if (text) {	/* cut between escapes, as the plain form cuts */
			pos = refs_tool_text_cat(out, size, pos,
						 pos ? "/" : "",
						 refs_tool_text_name(nm));
			continue;
		}
		w = snprintf(out + pos, size - pos, "%s%s", pos ? "/" : "",
			     nm);
		if (w < 0)
			break;
		pos += (size_t)w;
	}
}

struct ctx {
	const struct dirs *ds;
	struct dirs gone;
	bool json;
	bool v1x;
	u64 n;
};

#define ATTR_DIRECTORY	0x10	/* FILE_ATTRIBUTE_DIRECTORY */

/*
 * The folder's object ID in a version 3 reference: the second half
 * (F-USN-006), on 1.x the first (F-V1X-019)
 */
static u64 ref_dir(const u8 *ref, bool v1x)
{
	return refs_le64(ref + (v1x ? 0 : 8));
}

/*
 * First pass: the directories the journal names, by the object ID in
 * their reference, with their name and parent
 */
static int collect_dir(void *vctx, const struct refs_usn_rec *r)
{
	struct ctx *c = vctx;
	char name[3 * 255 + 8] = "";
	struct dir *d;

	if (r->major != 3 || !(r->attributes & ATTR_DIRECTORY) || !r->name ||
	    c->gone.n >= MAX_DIRS)
		return 0;
	d = realloc(c->gone.d, (c->gone.n + 1) * sizeof(*d));
	if (!d)
		return -ENOMEM;
	c->gone.d = d;
	refs_utf16_to_display(r->name, r->name_units, name, sizeof(name));
	d += c->gone.n;
	d->id = ref_dir(r->file, c->v1x);
	d->parent = ref_dir(r->parent, c->v1x);
	d->name = strdup(name);
	d->seq = r->usn;
	c->gone.n++;
	return 0;
}

static void json_str(const char *s)
{
	putchar('"');
	for (; *s; s++) {
		if (*s == '"' || *s == '\\')
			printf("\\%c", *s);
		else if ((unsigned char)*s < 0x20)
			printf("\\u%04x", *s);
		else
			putchar(*s);
	}
	putchar('"');
}

static int each(void *vctx, const struct refs_usn_rec *r)
{
	struct ctx *c = vctx;
	char name[3 * 255 + 8] = "", dir[2048], reasons[512], t[32] = "-";
	u64 pdir = ref_dir(r->parent, c->v1x);
	bool from_journal;
	time_t tt;
	struct tm tm;

	if (r->name)
		refs_utf16_to_display(r->name, r->name_units, name,
				      sizeof(name));
	if (r->major == 2)	/* a 64-bit reference: no path (F-USN-006) */
		pdir = 0;
	dir_path(c->ds, &c->gone, pdir, dir, sizeof(dir), &from_journal,
		 !c->json);
	refs_usn_reasons(r->reason, reasons, sizeof(reasons));
	if (r->time >= FILETIME_UNIX) {
		tt = (time_t)((r->time - FILETIME_UNIX) / 10000000);
		gmtime_r(&tt, &tm);
		strftime(t, sizeof(t), "%Y-%m-%dT%H:%M:%SZ", &tm);
	}
	c->n++;
	if (c->json) {
		printf("{\"usn\":%llu,\"time\":\"%s\",\"reason\":%u,\"reasons\":",
		       (unsigned long long)r->usn, t, r->reason);
		json_str(reasons);
		/* as Windows prints a FILE_ID_128: one 128-bit number */
		printf(",\"file_id\":\"%016llx%016llx\",\"parent_id\":\"%016llx%016llx\",\"name\":",
		       (unsigned long long)refs_le64(r->file + 8),
		       (unsigned long long)refs_le64(r->file),
		       (unsigned long long)refs_le64(r->parent + 8),
		       (unsigned long long)refs_le64(r->parent));
		json_str(name);
		printf(",\"folder\":");
		json_str(dir);
		printf(",\"folder_from_journal\":%s,\"attributes\":%u,\"source\":%u",
		       from_journal ? "true" : "false", r->attributes, r->source);
		printf(",\"version\":%u,\"minor\":%u,\"length\":%u,\"filetime\":%llu}\n",
		       r->major, r->minor, r->len,
		       (unsigned long long)r->time);
		return 0;
	}
	printf("%10llu %s  %-34s %s%s%s\n", (unsigned long long)r->usn, t,
	       reasons, refs_tool_text(dir), *dir ? "/" : "",
	       refs_tool_text_name(name));
	return 0;
}

struct journal {
	struct refs_stream *s;
	u64 size;
	struct refs_usn_seg seg[2];
	u32 nseg;
	bool known;	/* the end is known (a checkpoint payload) */
	u8 *buf;
};

/* Where the records are (F-USN-005); without a payload from offset 0 */
static int journal_segs(struct journal *j, const struct refs_ckpt *ck)
{
	j->known = ck->have_usn;
	if (!ck->have_usn) {
		j->seg[0] = (struct refs_usn_seg){ 0, j->size, 0 };
		j->nseg = 1;
		return 0;
	}
	return refs_usn_segments(ck->usn, j->size, j->seg, &j->nseg);
}

/* One stretch; *@last: the USN after the last record seen */
static int read_seg(const struct journal *j, const struct refs_usn_seg *g,
		    refs_usn_fn fn, void *ctx, u64 *last, bool quiet)
{
	u64 off = g->off, len, start, next;
	u64 end = j->known ? g->stop + g->delta : U64_MAX;
	int ret, rc = REFS_EXIT_OK;
	bool mapped;
	u32 done;

	while (off < g->stop) {
		if (refs_stream_map(j->s, off, &start, &len, &mapped) || !len)
			break;
		/* chunks end on page boundaries: records never cross them */
		len = len > CHUNK - off % 4096 ? CHUNK - off % 4096 : len;
		if (len > g->stop - off)
			len = g->stop - off;
		if (!mapped) {
			if (j->known) {
				if (!quiet)
					fprintf(stderr, "refs-usn: USN %llu: not allocated\n",
						(unsigned long long)(off + g->delta));
				rc = REFS_EXIT_SOME;
			}
			break;
		}
		if (refs_stream_read(j->s, off, j->buf, (u32)len, &done) ||
		    done != len) {
			if (!quiet)
				fprintf(stderr, "refs-usn: USN %llu: cannot be read\n",
					(unsigned long long)(off + g->delta));
			rc = REFS_EXIT_SOME;
			break;
		}
		ret = refs_usn_iter(j->buf, len, off + g->delta, end, fn, ctx,
				    &next);
		*last = next;
		if (ret < 0 && ret != -EINVAL)
			return REFS_EXIT_SOME;	/* the callback's error */
		if (ret < 0) {
			if (!quiet)
				fprintf(stderr, "refs-usn: USN %llu: not a valid record\n",
					(unsigned long long)next);
			rc = REFS_EXIT_SOME;
		}
		if (ret)
			break;
		off += len;
	}
	return rc;
}

/*
 * Without a checkpoint payload: does the stream start with a record whose
 * USN is not 0 (a journal that has wrapped, F-USN-005)?
 */
static bool wrapped_unknown(const struct journal *j)
{
	struct refs_usn_rec r;
	u32 done;

	if (j->size < 4096 || refs_stream_read(j->s, 0, j->buf, 4096, &done) ||
	    done != 4096)
		return false;
	return refs_usn_parse(j->buf, 4096, &r) > 0 && r.usn;
}

/* Every stretch in USN order. Return: REFS_EXIT_OK or REFS_EXIT_SOME */
static int read_journal(const struct journal *j, refs_usn_fn fn, void *ctx,
			u64 *last, bool quiet)
{
	int rc = REFS_EXIT_OK;
	u32 i;

	*last = j->nseg ? j->seg[0].off + j->seg[0].delta : 0;
	for (i = 0; i < j->nseg; i++)
		if (read_seg(j, &j->seg[i], fn, ctx, last, quiet))
			rc = REFS_EXIT_SOME;
	return rc;
}

int main(int argc, char **argv)
{
	static const struct option lopts[] = {
		{ "json", no_argument, NULL, 'j' },
		{ NULL, 0, NULL, 0 },
	};
	static const char cj[] = "Change Journal";
	u8 uname[2 * sizeof(cj)], nb[2 * REFS_NS_NAME_MAX];
	struct refs_stream_info si;
	struct dirs ds = { 0 };
	struct ctx c = { .ds = &ds };
	struct refs_volume *vol = NULL;
	struct refs_stream *s = NULL;
	struct refs_ns *ns = NULL;
	struct refs_entry e;
	struct refs_dev *dev;
	u64 last = 0;
	struct journal jr;
	u8 *buf = NULL;
	u32 i;
	int opt, ret, rc = REFS_EXIT_OK;

	while ((opt = refs_tool_getopt(&tool, argc, argv, "", lopts)) != -1) {
		if (opt == 'j')
			c.json = true;
		else
			refs_tool_usage(&tool);
	}
	refs_tool_args(&tool, argc, argv, 1, 1);
	for (i = 0; i < sizeof(cj) - 1; i++) {
		uname[2 * i] = (u8)cj[i];
		uname[2 * i + 1] = 0;
	}
	if (refs_tool_open(&tool, argv[optind], &dev))
		return REFS_EXIT_START;
	ret = refs_volume_open(dev, &(struct refs_open_opts){
			       .older_ckpt = tool.older_ckpt }, &vol);
	if (!ret) {
		c.v1x = vol->vbr.v1x;
		ret = refs_ns_open(vol, &ns);
	}
	if (!ret) {
		ret = refs_ns_lookup(ns, USN_DIR, uname, sizeof(cj) - 1, &e, nb);
		if (ret == -ENOENT) {
			fprintf(stderr, "refs-usn: %s: the volume has no change journal\n",
				argv[optind]);
			rc = REFS_EXIT_SOME;
			goto out;
		}
	}
	/*
	 * spec 041 FR-041: after a replay Windows recreates the journal at
	 * its read-write mount (F-WR-047): R1 shows it empty
	 */
	if (!ret && tool.replay && vol->ck.unclean) {
		fprintf(stderr,
			"refs-usn: %s: the journal is recreated by Windows at the next read-write mount (F-WR-047)\n",
			argv[optind]);
		goto out;
	}
	if (!ret)
		ret = refs_stream_open(ns, &e, REFS_S_JOURNAL, NULL, 0, &s);
	buf = malloc(CHUNK);
	if (!ret && !buf)
		ret = -ENOMEM;
	if (ret) {
		fprintf(stderr, "refs-usn: %s: %s (%d)\n", argv[optind],
			refs_tool_errtext(ret), ret);
		rc = REFS_EXIT_START;
		goto out;
	}
	{
		struct refs_idset seen = {};

		walk_dirs(ns, &ds, REFS_NS_ROOT, 0, &seen);
		refs_idset_free(&seen);
	}
	refs_stream_stat(s, &si);
	jr = (struct journal){ .s = s, .size = si.size, .buf = buf };
	if (journal_segs(&jr, &vol->ck)) {
		fprintf(stderr, "refs-usn: %s: %s\n", argv[optind],
			"the checkpoint's journal state does not fit the journal");
		rc = REFS_EXIT_START;
		goto out;
	}
	if (!jr.known)
		fprintf(stderr, "refs-usn: %s: not shut down cleanly; %s\n",
			argv[optind], "the journal's end is taken from its records");
	dirs_finish(&ds);
	read_journal(&jr, collect_dir, &c, &last, true);
	dirs_finish(&c.gone);
	rc = read_journal(&jr, each, &c, &last, false);
	if (!jr.known && !c.n && wrapped_unknown(&jr)) {
		fprintf(stderr, "refs-usn: %s: %s; %s\n", argv[optind],
			"the journal has wrapped",
			"without the checkpoint's journal state its records cannot be placed");
		rc = REFS_EXIT_SOME;
	}
	fprintf(stderr, "refs-usn: %llu records, next USN %llu\n",
		(unsigned long long)c.n, (unsigned long long)last);
out:
	for (i = 0; i < ds.n; i++)
		free(ds.d[i].name);
	free(ds.d);
	for (i = 0; i < c.gone.n; i++)
		free(c.gone.d[i].name);
	free(c.gone.d);
	free(buf);
	refs_stream_close(s);
	refs_ns_close(ns);
	refs_volume_close(vol);
	refs_dev_put(dev);
	return rc;
}
