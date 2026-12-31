// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs-ls - list directories of a ReFS volume (spec 004 FR-060, T011).
 * Read-only.
 *
 * Usage: refs-ls [-l] [-R] [--json] [--offset BYTES | --partition N]
 *                IMAGE [PATH]
 * Exit status: 0 success, 1 an entry could not be read or PATH was not
 * found, 2 the volume cannot be opened or the arguments are wrong.
 */
#include <getopt.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "refs_ns.h"
#include "refs_ea.h"
#include "refs_reparse.h"
#include "refs_stream.h"
#include "refs_volinfo.h"
#include "refs_tool.h"
#include "refs_user.h"
#include "refs_utf.h"

#define MAX_DEPTH	256
#define PATH_MAX_BYTES	8192

static bool long_fmt, recursive, json, markers, security;
static struct refs_ns *gns;
static bool first_json = true;
static int status;

/* Directory IDs already listed with -R: no directory twice, no cycles */
static struct refs_idset visited;

/* Every directory once (a crafted volume can reference one twice) */
static bool visit(u64 id)
{
	return refs_idset_add(&visited, id) > 0;
}

/* FILETIME (100 ns since 1601) as UTC ISO 8601 with 100 ns */
static void filetime(u64 ft, char *out, size_t size)
{
	const u64 unix_offset = 116444736000000000ULL;
	s64 t100 = (s64)(ft - unix_offset);
	s64 secs = t100 >= 0 ? t100 / 10000000 : -((-t100 + 9999999) / 10000000);
	s64 frac = t100 - secs * 10000000;
	time_t tt = (time_t)secs;
	struct tm tm;

	if (!gmtime_r(&tt, &tm)) {
		snprintf(out, size, "FILETIME:%" PRIu64, ft);
		return;
	}
	snprintf(out, size, "%04d-%02d-%02dT%02d:%02d:%02d.%07" PRId64 "Z",
		 tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour,
		 tm.tm_min, tm.tm_sec, frac);
}

/* JSON string body: the display form, with " and control bytes escaped */
static void json_str(const char *s)
{
	putchar('"');
	for (; *s; s++) {
		if (*s == '"')
			fputs("\\\"", stdout);
		else if ((unsigned char)*s < 0x20)
			printf("\\u%04x", (unsigned char)*s);
		else
			putchar(*s);
	}
	putchar('"');
}

/* Length of a valid UTF-8 sequence at @b (shortest form, no surrogate) */
static size_t utf8_len(const u8 *b, size_t left)
{
	u32 c;
	size_t n, i;

	if (b[0] < 0xC2 || b[0] > 0xF4)
		return 0;
	n = b[0] >= 0xF0 ? 4 : b[0] >= 0xE0 ? 3 : 2;
	if (n > left)
		return 0;
	c = b[0] & (0x7F >> n);
	for (i = 1; i < n; i++) {
		if ((b[i] & 0xC0) != 0x80)
			return 0;
		c = c << 6 | (b[i] & 0x3F);
	}
	if ((n == 3 && (c < 0x800 || (c >= 0xD800 && c <= 0xDFFF))) ||
	    (n == 4 && (c < 0x10000 || c > 0x10FFFF)))
		return 0;
	return n;
}

/*
 * JSON string of raw bytes from the volume (an EA name), not in display
 * form: quote, backslash and controls escaped (review finding 8), valid
 * UTF-8 kept as it is (review N8), any other byte as \u00XX
 */
static void json_bytes(const u8 *b, size_t len)
{
	size_t i = 0, n;

	putchar('"');
	while (i < len) {
		if (b[i] == '"' || b[i] == '\\') {
			printf("\\%c", b[i++]);
		} else if (b[i] < 0x20 || b[i] == 0x7F) {
			printf("\\u%04x", b[i++]);
		} else if (b[i] < 0x80) {
			putchar(b[i++]);
		} else {
			n = utf8_len(b + i, len - i);
			if (n && !(n == 2 && b[i] == 0xC2 && b[i + 1] < 0xA0)) {
				fwrite(b + i, 1, n, stdout);	/* no C1 */
				i += n;
			} else {
				printf("\\u%04x", b[i++]);
			}
		}
	}
	putchar('"');
}

/*
 * Attribute letters (FR-030, F-NS-022, F-NS-037) in a fixed order; the
 * directory bits (0x10, 0x10000000) and NORMAL (0x80) are not shown,
 * other bits as "+0x...". "-" when none.
 */
static const struct {
	u32 bit;
	char c;
} attr_letters[] = {
	{ 0x1, 'R' }, { 0x2, 'H' }, { 0x4, 'S' }, { 0x20, 'A' },
	{ 0x100, 'T' }, { 0x1000, 'O' }, { 0x2000, 'I' }, { 0x20000, 'X' },
	{ 0x80000, 'P' }, { 0x100000, 'U' }, { 0x200, 'F' }, { 0x400, 'L' },
	{ 0x8000, 'E' },
};

#define ATTR_HIDDEN_BITS	(0x10 | 0x80 | 0x10000000)

static void attr_text(u32 a, char *out, size_t size)
{
	size_t i, n = 0;

	a &= ~ATTR_HIDDEN_BITS;
	for (i = 0; i < ARRAY_SIZE(attr_letters); i++)
		if (a & attr_letters[i].bit) {
			out[n++] = attr_letters[i].c;
			a &= ~attr_letters[i].bit;
		}
	if (!n && !a)
		out[n++] = '-';
	out[n] = 0;
	if (a)
		snprintf(out + n, size - n, "+0x%x", a);
}

/* What -l and --json add: link target, named streams (FR-030), EAs */
struct details {
	struct refs_ea_set eas;	/* extended attributes (spec 015 T005) */
	bool link;		/* a symlink or junction with a target */
	struct refs_reparse rp;
	const u8 *lxt;		/* WSL's LX_SYMLINK target, in @rp (spec 018) */
	u32 lxt_len;
	bool dev;		/* a WSL device node with usable numbers */
	struct refs_ea_wsl wsl;	/* its $LXDEV */
	char subst[3 * 2 * REFS_NS_NAME_MAX + 8];
	char print[3 * 2 * REFS_NS_NAME_MAX + 8];
	u32 nstreams;
	u32 nsnaps;
	bool listing;		/* collect the stream list for JSON */
	char *list;		/* JSON array body */
	size_t list_len;
};

static int count_stream(void *ctx, const struct refs_stream_ent *se)
{
	struct details *d = ctx;
	char name[3 * 2 * REFS_NS_NAME_MAX + 8];
	char *p;
	size_t i, k;

	if (se->snapshot)
		d->nsnaps++;
	else
		d->nstreams++;
	if (!d->listing)
		return 0;
	refs_utf16_to_display(se->name, se->name_len, name, sizeof(name));
	/* {"name":"...","size":N,"snapshot":b}; worst case 6 bytes a byte */
	p = realloc(d->list, d->list_len + 6 * strlen(name) + 96);
	if (!p)
		return -ENOMEM;
	d->list = p;
	k = d->list_len;
	k += sprintf(p + k, "%s{\"name\":\"", k ? "," : "");
	for (i = 0; name[i]; i++) {
		if (name[i] == '"' || name[i] == '\\')
			k += sprintf(p + k, "\\%c", name[i]);
		else if ((unsigned char)name[i] < 0x20)
			k += sprintf(p + k, "\\u%04x", (unsigned char)name[i]);
		else
			p[k++] = name[i];
	}
	k += sprintf(p + k, "\",\"size\":%" PRIu64 ",\"snapshot\":%s}",
		     se->size, se->snapshot ? "true" : "false");
	d->list_len = k;
	return 0;
}

/*
 * "dir", "file", or "sock" for Windows' AF_UNIX sockets (spec 018); WSL's
 * types (spec 018 FR-001) as the letters of ls -l in text ("l", "p", "c",
 * "b"), as "lxlink", "fifo", "chardev" and "blockdev" in JSON
 */
static const char *kind_word(const struct refs_entry *e, bool in_json)
{
	if (e->is_dir)
		return "dir";
	if (e->rec_err)
		return "file";
	switch (refs_entry_ftype(e)) {
	case REFS_FT_SOCK:
		return in_json ? "socket" : "sock";
	case REFS_FT_LXLINK:
		return in_json ? "lxlink" : "l";
	case REFS_FT_FIFO:
		return in_json ? "fifo" : "p";
	case REFS_FT_CHR:
		return in_json ? "chardev" : "c";
	case REFS_FT_BLK:
		return in_json ? "blockdev" : "b";
	default:
		return "file";
	}
}

/* A WSL type shown as its Linux type (no raw reparse= in -l) */
static bool wsl_type(const struct refs_entry *e)
{
	enum refs_ftype ft = e->rec_err ? REFS_FT_REG : refs_entry_ftype(e);

	return ft == REFS_FT_LXLINK || ft == REFS_FT_FIFO ||
	       ft == REFS_FT_CHR || ft == REFS_FT_BLK;
}

static void get_details(const char *path, const struct refs_entry *e,
			struct details *d)
{
	u32 tag = e->rec.reparse_tag ? e->rec.reparse_tag : e->ref_reparse_tag;
	int ret;

	if (e->rec_err)
		return;
	if (tag) {
		ret = refs_reparse_read(gns, e, &d->rp);
		if (ret) {
			fprintf(stderr, "refs-ls: %s: reparse point: %s (%d)\n",
				path, refs_tool_errtext(ret), ret);
			status = 1;
		} else if (d->rp.subst) {
			d->link = true;
			refs_utf16_to_display(d->rp.subst, d->rp.subst_len,
					      d->subst, sizeof(d->subst));
			refs_utf16_to_display(d->rp.print, d->rp.print_len,
					      d->print, sizeof(d->print));
		} else if (refs_entry_ftype(e) == REFS_FT_LXLINK) {
			/* WSL's symlink: its UTF-8 target as stored */
			ret = refs_reparse_lx_target(&d->rp, &d->lxt,
						     &d->lxt_len);
			if (ret) {
				fprintf(stderr, "refs-ls: %s: WSL symlink target: %s (%d)\n",
					path, refs_tool_errtext(ret), ret);
				status = 1;
				d->lxt = NULL;
			}
		}
	}
	ret = refs_stream_list(gns, e, count_stream, d);
	if (ret) {
		fprintf(stderr, "refs-ls: %s: named streams: %s (%d)\n",
			path, refs_tool_errtext(ret), ret);
		status = 1;
	}
	ret = refs_ea_read(gns, e, &d->eas);
	if (ret) {
		fprintf(stderr, "refs-ls: %s: extended attributes: %s (%d)\n",
			path, refs_tool_errtext(ret), ret);
		status = 1;
		return;
	}
	/*
	 * a WSL device node: the numbers of $LXDEV (F-FEAT-058), shown 0,0
	 * when missing or too large for Linux, as the drivers do
	 */
	if (refs_entry_ftype(e) == REFS_FT_CHR ||
	    refs_entry_ftype(e) == REFS_FT_BLK) {
		refs_ea_wsl(&d->eas, &d->wsl);
		d->dev = refs_ea_wsl_dev_ok(&d->wsl);
	}
}

/* A WSL symlink's target for text output, control bytes escaped */
static void put_lx_target(const u8 *t, u32 len)
{
	u32 i;

	for (i = 0; i < len; i++) {
		if (t[i] < 0x20 || t[i] == 0x7f)
			printf("\\x%02x", t[i]);
		else
			putchar(t[i]);
	}
}

/* --json: "eas":[{"name":"...","flags":N,"value":"<base64>"}] */
static void json_eas(const struct refs_ea_set *s)
{
	static const char b64[] =
		"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
	u32 i, k;

	printf(",\"eas\":[");
	for (i = 0; i < s->n; i++) {
		const struct refs_ea *e = &s->e[i];

		printf("%s{\"name\":", i ? "," : "");
		json_bytes((const u8 *)e->name, e->name_len);
		printf(",\"flags\":%u,\"value\":\"", e->flags);
		for (k = 0; k < e->val_len; k += 3) {
			u32 v = e->val[k] << 16, n = e->val_len - k;

			if (n > 1)
				v |= e->val[k + 1] << 8;
			if (n > 2)
				v |= e->val[k + 2];
			putchar(b64[v >> 18 & 63]);
			putchar(b64[v >> 12 & 63]);
			putchar(n > 1 ? b64[v >> 6 & 63] : '=');
			putchar(n > 2 ? b64[v & 63] : '=');
		}
		printf("\"}");
	}
	putchar(']');
}

/*
 * For -l: a link target as Windows shows it. The display form doubles
 * backslashes (lossless, refs_utf16_to_display()); --json keeps that form,
 * which decodes to the stored text.
 */
static void put_target(const char *s)
{
	for (; *s; s++) {
		if (s[0] == '\\' && s[1] == '\\')
			s++;
		if ((unsigned char)*s < 0x20 || *s == 0x7F)	/* finding 12 */
			printf("\\x%02x", (unsigned char)*s);
		else
			putchar(*s);
	}
}

/*
 * --security (1.6, spec 096): the entry's Windows security descriptor,
 * self-relative, as hex (F-WR-044, F-REC-016); "security_error" where it
 * cannot be read, nothing on versions without verified facts
 */
static void json_security(const struct refs_entry *e)
{
	static u8 sd[REFS_SD_MAX];
	u32 len, i;
	int ret;

	if (!refs_volinfo_known(gns->vol) || e->rec_err)
		return;
	ret = refs_security_get(gns->vol, e->rec.sec_hash, e->rec.sec_index,
				sd, sizeof(sd), &len);
	if (ret) {
		printf(",\"security_error\":%d", ret);
		return;
	}
	fputs(",\"security\":\"", stdout);
	for (i = 0; i < len; i++)
		printf("%02x", sd[i]);
	putchar('"');
}

/*
 * --markers (spec 090 FR-009): bytes of a file's data in compressed
 * containers and in clusters other files name too; shared_bytes is null
 * where the version does not allow telling it
 */
static void json_markers(const struct refs_entry *e)
{
	struct refs_markers m;
	struct refs_stream *s;
	int ret;

	ret = refs_stream_open(gns, e, REFS_S_DATA, NULL, 0, &s);
	if (!ret) {
		ret = refs_stream_markers(s, &m);
		refs_stream_close(s);
	}
	if (ret) {
		printf(",\"markers_error\":%d", ret);
		return;
	}
	printf(",\"compressed_bytes\":%" PRIu64, m.compressed);
	if (m.shared_known)
		printf(",\"shared_bytes\":%" PRIu64, m.shared);
	else
		printf(",\"shared_bytes\":null");
}

/*
 * @path: the path as it is (--json)
 * @spath: the same ready for text output and messages (each name escaped
 * by refs_tool_text_name(), see on_entry())
 * @name: the stored name, display form
 * The file ID shown (id=, JSON "file_number" and "dir_id") is the one
 * Windows reports, refs_entry_id(): for a file moved on 3.4 or on 1.x its
 * original ID (F-REC-023, F-V1X-053), else the location as before.
 */
static void print_entry(const char *path, const char *spath,
			const char *name, const struct refs_entry *e)
{
	struct details d = { .listing = json };
	char at[40];
	const struct refs_record *r = &e->rec;
	struct refs_file_id id;
	char t[4][96];
	int i;

	refs_entry_id(e, &id);

	if (e->rec_err) {
		fprintf(stderr, "refs-ls: %s: cannot be read (%d)\n",
			spath, e->rec_err);
		status = 1;
	}
	if (json || long_fmt) {
		get_details(spath, e, &d);
		attr_text(r->attributes, at, sizeof(at));
	}
	if (json) {
		const u64 tv[4] = { r->t.creation, r->t.write, r->t.change,
				    r->t.access };
		static const char *const tn[4] = { "creation", "last_write",
						   "change", "last_access" };

		printf("%s\n{\"path\":", first_json ? "[" : ",");
		first_json = false;
		json_str(path);
		printf(",\"name\":");
		json_str(name);
		printf(",\"type\":\"%s\",\"file_number\":%" PRIu64
		       ",\"dir_id\":%" PRIu64 ",\"error\":%d",
		       kind_word(e, true), id.number,
		       id.dir, e->rec_err);
		if (!e->rec_err) {
			printf(",\"size\":%" PRIu64, r->size);
			printf(",\"alloc_size\":%" PRIu64, r->alloc_size);
			printf(",\"attributes\":%u", r->attributes);
			printf(",\"attributes_raw\":%u", r->attributes_raw);
			printf(",\"link_count\":%u", r->link_count);
			printf(",\"reparse_tag\":%u", r->reparse_tag ?
			       r->reparse_tag : e->ref_reparse_tag);
			printf(",\"times\":{");
			for (i = 0; i < 4; i++)
				printf("%s\"%s\":%" PRIu64, i ? "," : "", tn[i],
				       tv[i]);
			putchar('}');
			printf(",\"attributes_text\":");
			json_str(at);
			if (d.lxt) {
				printf(",\"lx_target\":");
				json_bytes(d.lxt, d.lxt_len);
			}
			if (refs_entry_ftype(e) == REFS_FT_CHR ||
			    refs_entry_ftype(e) == REFS_FT_BLK)
				printf(",\"rdev\":{\"major\":%u,\"minor\":%u}",
				       d.dev ? d.wsl.dev_major : 0,
				       d.dev ? d.wsl.dev_minor : 0);
			if (d.link) {
				printf(",\"reparse\":{\"tag\":%u", d.rp.tag);
				printf(",\"relative\":%s,\"substitute\":",
				       d.rp.relative ? "true" : "false");
				json_str(d.subst);
				printf(",\"print\":");
				json_str(d.print);
				putchar('}');
			}
			printf(",\"streams\":[%.*s]", (int)d.list_len,
			       d.list ? d.list : "");
			json_eas(&d.eas);
			if (markers && !e->is_dir && !d.link)
				json_markers(e);
			if (security)
				json_security(e);
		}
		putchar('}');
		goto out;
	}
	if (!long_fmt) {
		printf("%s\n", recursive ? spath : refs_tool_text_name(name));
		goto out;
	}
	if (e->rec_err) {
		printf("%-4s %s (unreadable)\n", e->is_dir ? "dir" : "file",
		       recursive ? spath : refs_tool_text_name(name));
		goto out;
	}
	filetime(r->t.creation, t[0], sizeof(t[0]));
	filetime(r->t.write, t[1], sizeof(t[1]));
	filetime(r->t.change, t[2], sizeof(t[2]));
	filetime(r->t.access, t[3], sizeof(t[3]));
	/* a device node: "major, minor" where the size goes, as ls -l */
	if (refs_entry_ftype(e) == REFS_FT_CHR ||
	    refs_entry_ftype(e) == REFS_FT_BLK) {
		char nums[32];

		snprintf(nums, sizeof(nums), "%u, %u",
			 d.dev ? d.wsl.dev_major : 0,
			 d.dev ? d.wsl.dev_minor : 0);
		printf("%-4s %12s", kind_word(e, false), nums);
	} else {
		printf("%-4s %12" PRIu64, kind_word(e, false), r->size);
	}
	printf(" %s %-6s %c links=%u id=%016" PRIx64 "%016" PRIx64, t[1], at,
	       d.nstreams || d.nsnaps ? 's' : '-', r->link_count, id.dir,
	       id.number);
	if ((r->reparse_tag || e->ref_reparse_tag) && !d.link && !wsl_type(e))
		printf(" reparse=0x%08x",
		       r->reparse_tag ? r->reparse_tag : e->ref_reparse_tag);
	if (d.eas.n)
		printf(" eas=%u", d.eas.n);	/* spec 015 T005 */
	printf(" %s", recursive ? spath : refs_tool_text_name(name));
	if (d.link) {
		fputs(" -> ", stdout);
		put_target(d.subst);
	} else if (d.lxt) {
		fputs(" -> ", stdout);
		put_lx_target(d.lxt, d.lxt_len);
	}
	putchar('\n');
	(void)t[0];
out:
	refs_reparse_free(&d.rp);
	refs_ea_free(&d.eas);
	free(d.list);
}

/* Children of one directory, collected before recursing */
struct child {
	char *path;
	char *tpath;	/* path for text output, names escaped */
	u64 dir_id;
};

struct list_ctx {
	const char *parent;
	const char *tparent;
	struct child *kids;
	size_t nkids, maxkids;
};

static int on_entry(void *ctx, const struct refs_entry *e)
{
	struct list_ctx *lc = ctx;
	char name[3 * 2 * REFS_NS_NAME_MAX + 8], path[PATH_MAX_BYTES];
	char tpath[PATH_MAX_BYTES];
	size_t tn;

	refs_utf16_to_display(e->name, e->name_len, name, sizeof(name));
	snprintf(path, sizeof(path), "%s%s%s", lc->parent,
		 *lc->parent ? "/" : "", name);
	/* each name escaped before the joining: a stored '/' is no level */
	tn = refs_tool_text_cat(tpath, sizeof(tpath), 0, "", lc->tparent);
	refs_tool_text_cat(tpath, sizeof(tpath), tn,
			   *lc->tparent ? "/" : "", refs_tool_text_name(name));
	print_entry(path, tpath, name, e);
	if (recursive && e->is_dir && !e->rec_err) {
		if (lc->nkids == lc->maxkids) {
			size_t m = lc->maxkids ? 2 * lc->maxkids : 16;
			struct child *k = realloc(lc->kids, m * sizeof(*k));

			if (!k)
				return -ENOMEM;
			lc->kids = k;
			lc->maxkids = m;
		}
		lc->kids[lc->nkids].path = strdup(path);
		lc->kids[lc->nkids].tpath = strdup(tpath);
		lc->kids[lc->nkids].dir_id = e->dir_id;
		if (!lc->kids[lc->nkids].path || !lc->kids[lc->nkids].tpath) {
			free(lc->kids[lc->nkids].path);
			free(lc->kids[lc->nkids].tpath);
			return -ENOMEM;
		}
		lc->nkids++;
	}
	return 0;
}

static void list_dir(struct refs_ns *ns, u64 dir_id, const char *path,
		     const char *tpath, int depth)
{
	struct list_ctx lc = { .parent = path, .tparent = tpath };
	size_t i;
	int ret;

	if (!visit(dir_id)) {
		fprintf(stderr, "refs-ls: %s: directory reached twice, skipped\n",
			tpath);
		status = 1;
		return;
	}
	ret = refs_ns_list(ns, dir_id, REFS_NS_INFO, on_entry, &lc);
	if (ret) {
		fprintf(stderr, "refs-ls: %s: cannot be listed (%d)\n",
			*path ? tpath : "/", ret);
		status = 1;
	}
	for (i = 0; i < lc.nkids; i++) {
		if (depth + 1 < MAX_DEPTH)
			list_dir(ns, lc.kids[i].dir_id, lc.kids[i].path,
				 lc.kids[i].tpath, depth + 1);
		free(lc.kids[i].path);
		free(lc.kids[i].tpath);
	}
	free(lc.kids);
}

static struct refs_tool tool = {
	.name = "refs-ls",
	.usage = "refs-ls [-l] [-R] [--json] [--offset BYTES | --partition N] IMAGE [PATH]\n"
		 "       refs-ls --partitions IMAGE",
	.help = "List a directory (default: the root) or a file of a ReFS\n"
		"volume. Read-only.\n\n"
		"  -l                 long format: type, size, last write, attributes\n"
		"                     (R H S A T O I X P U F L E), s for named\n"
		"                     streams, links, file ID, link target\n"
		"  -R                 recurse into subdirectories\n"
		"  --json             machine-readable output (all details)\n"
		"  --markers          with --json: compressed_bytes and\n"
		"                     shared_bytes of each file (walks its data map)\n"
		"  --security         with --json: each entry's Windows security\n"
		"                     descriptor as hex (ReFS 3.4, 3.7, 3.14)\n",
};

int main(int argc, char **argv)
{
	static const struct option lopts[] = {
		{ "json", no_argument, NULL, 'j' },
		{ "markers", no_argument, NULL, 'm' },
		{ "security", no_argument, NULL, 's' },
		{}
	};
	struct refs_dev *dev = NULL;
	struct refs_volume *vol = NULL;
	struct refs_ns *ns = NULL;
	static u8 path16[2 * PATH_MAX_BYTES], stored[2 * REFS_NS_NAME_MAX];
	const char *path = "";
	struct refs_entry e;
	size_t units = 0;
	int opt, ret;

	while ((opt = refs_tool_getopt(&tool, argc, argv, "lR", lopts)) != -1) {
		switch (opt) {
		case 'l':
			long_fmt = true;
			break;
		case 'R':
			recursive = true;
			break;
		case 'j':
			json = true;
			break;
		case 'm':
			markers = true;
			break;
		case 's':
			security = true;
			break;
		default:
			refs_tool_usage(&tool);
		}
	}
	refs_tool_args(&tool, argc, argv, 1, 2);
	if (optind == argc - 2)
		path = argv[optind + 1];
	while (*path == '/')
		path++;
	if (refs_utf8_to_utf16(path, strlen(path), path16, PATH_MAX_BYTES,
			       &units)) {
		fprintf(stderr, "refs-ls: %s: not valid UTF-8 or too long\n",
			path);
		return REFS_EXIT_START;
	}

	if (refs_tool_open(&tool, argv[optind], &dev))
		return REFS_EXIT_START;
	ret = refs_volume_open(dev, &(struct refs_open_opts){
			       .older_ckpt = tool.older_ckpt }, &vol);
	if (!ret)
		ret = refs_ns_open(vol, &ns);
	gns = ns;
	if (ret) {
		fprintf(stderr, "refs-ls: %s: volume cannot be opened: %s (%d)\n",
			argv[optind], refs_tool_errtext(ret), ret);
		refs_volume_close(vol);
		refs_dev_put(dev);
		return REFS_EXIT_START;
	}

	ret = refs_ns_resolve(ns, path16, units, &e, stored);
	if (ret) {
		fprintf(stderr, "refs-ls: %s: %s (%d)\n", *path ? path : "/",
			refs_tool_errtext(ret), ret);
		status = 1;
	} else if (e.is_dir) {
		char p[PATH_MAX_BYTES], tp[PATH_MAX_BYTES];

		snprintf(p, sizeof(p), "%s", path);
		/* "a/b/" lists as "a/b" */
		while (*p && p[strlen(p) - 1] == '/')
			p[strlen(p) - 1] = 0;
		/* the first path is as typed: its '/' are the user's own */
		refs_tool_text_cat(tp, sizeof(tp), 0, "", refs_tool_text(p));
		list_dir(ns, e.dir_id, p, tp, 0);
	} else {
		/* print the name as stored, the path as given */
		char name[3 * 2 * REFS_NS_NAME_MAX + 8];
		const char *base = strrchr(path, '/');

		if (e.name)
			refs_utf16_to_display(e.name, e.name_len, name,
					      sizeof(name));
		else
			snprintf(name, sizeof(name), "%s", base ? base + 1 : path);
		print_entry(path, refs_tool_text(path), name, &e);
	}
	if (json)
		printf("%s\n", first_json ? "[]" : "\n]");

	refs_idset_free(&visited);
	refs_ns_close(ns);
	refs_volume_close(vol);
	refs_dev_put(dev);
	return status;
}
