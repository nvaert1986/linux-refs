// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs-log - the redo log of a ReFS volume as a timeline (release 1.5 F3,
 * spec 026). Lists what the log records after the newest checkpoint (the
 * changes a crash or power loss left out of it), oldest first; with --all
 * also the entries the checkpoint already holds. Reads IMAGE read-only;
 * nothing is applied.
 *
 * Usage: refs-log [--offset BYTES | --partition N] [--all] [--json] IMAGE
 *        refs-log --replay-plan IMAGE (spec 041 FR-045)
 */
#include <errno.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "refs_format.h"
#include "refs_le.h"
#include "refs_log.h"
#include "refs_replay.h"
#include "refs_tool.h"
#include "refs_user.h"
#include "refs_utf.h"

#define FILETIME_UNIX	116444736000000000ULL
#define OBJTAB_SCHEMA	0xE030	/* F-CKPT-029 */

static struct refs_tool tool = {
	.name = "refs-log",
	.usage = "refs-log [--offset BYTES | --partition N] [--all] [--json] IMAGE\n"
		 "       refs-log --replay-plan IMAGE\n"
		 "       refs-log --partitions IMAGE",
	.help = "List what the redo log of a ReFS volume (3.4 to 3.14) records after\n"
		"its newest checkpoint: the changes that a crash or power loss kept\n"
		"out of the checkpoint (creates, deletes, renames, changes of sizes and\n"
		"times), oldest first. Nothing is applied to the volume's tree, and\n"
		"IMAGE is read read-only. File contents are not in the log.\n\n"
		"  --all              also the older entries the checkpoint already\n"
		"                     holds (as far back as the log still has them)\n"
		"  --json             one JSON object per record\n"
		"  --replay-plan      what a log replay would do: every transaction\n"
		"                     of the window with its first object, its\n"
		"                     operation codes and \"applied\", \"skipped\" (and\n"
		"                     why) or the reason the replay is refused\n",
};

/* FR-045: the plan of a replay, one line per transaction */
static int replay_plan(struct refs_volume *vol, const char *image)
{
	struct refs_rplan *p = calloc(1, sizeof(*p));
	u32 i, op;
	int ret;

	if (!p)
		return -ENOMEM;
	ret = refs_rplan_build(vol, tool.unverified_replay ?
			       REFS_REPLAY_UNVERIFIED : 0, p);
	if (ret) {
		refs_rplan_free(p);
		free(p);
		return ret;
	}
	printf("# replay window: %u entries", p->win.n);
	if (p->win.n)
		printf(", LSN 0x%llx to 0x%llx",
		       (unsigned long long)p->win.lsn[0],
		       (unsigned long long)p->win.lsn[p->win.n - 1]);
	printf(", end: %s; log start 0x%llx, discard position 0x%llx\n",
	       refs_mlog_end_text(p->win.end),
	       (unsigned long long)p->log.start_lsn,
	       (unsigned long long)p->discard);
	if (p->win.dropped)
		printf("# the entry at LSN 0x%llx is damaged; %u later entries %s\n",
		       (unsigned long long)p->win.end_lsn, p->win.dropped,
		       "are ignored, as Windows does");
	for (i = 0; i < p->ntx; i++) {
		const struct refs_rtx *t = &p->tx[i];
		char codes[3 * 64 + 1] = "";
		size_t n = 0;

		for (op = 0; op < 64 && n + 4 < sizeof(codes); op++)
			if (t->ops & (1ULL << op))
				n += snprintf(codes + n, sizeof(codes) - n,
					      "%s%02x", n ? "," : "", op);
		printf("0x%010llx  object 0x%-6llx  codes %-20s %s",
		       (unsigned long long)t->lsn, (unsigned long long)t->obj,
		       codes, refs_rtx_fate_text(t->fate));
		if (t->fate == REFS_RTX_SKIP_FLUSHED)
			printf(" (LSN 0x%llx)", (unsigned long long)t->flushed);
		if (t->fate == REFS_RTX_REFUSE) {
			char why[REFS_RWHY_LEN];

			refs_rwhy_format(t->why, t->detail, why, sizeof(why));
			printf(": %s", why);
		}
		printf("\n");
	}
	printf("# %u transactions: %u to apply, %u skipped\n", p->ntx,
	       p->applied, p->skipped);
	if (p->why != REFS_RWHY_OK) {
		printf("# log replay refused: %s\n", p->text);
		fprintf(stderr, "refs-log: %s: log replay refused: %s\n", image,
			p->text);
	}
	ret = p->why != REFS_RWHY_OK ? 1 : 0;
	refs_rplan_free(p);
	free(p);
	return ret;
}

struct ctx {
	bool json;
	u64 n;
	u64 after;
	char open[1024];	/* the path of the last "open table" */
	char topen[1024];	/* the same for text output, parts escaped */
};

/* A key as text: an object ID, a name, a small number, or hex */
static void key_text(u32 holder, const u8 *k, u32 klen, char *out,
		     size_t size)
{
	char name[3 * 255 + 8];
	size_t n = 0;
	u32 i;

	if (holder == OBJTAB_SCHEMA && klen == 16) {
		snprintf(out, size, "object 0x%llx",
			 (unsigned long long)refs_le64(k + 8));
	} else if (klen > 4 && refs_le16(k) == 0x30 && !(klen % 2)) {
		refs_utf16_to_display(k + 4, (klen - 4) / 2, name,
				      sizeof(name));
		snprintf(out, size, "name \"%s\"", name);
	} else if (klen == 4 || klen == 8) {
		snprintf(out, size, "key 0x%llx",
			 (unsigned long long)(klen == 4 ? refs_le32(k) :
					      refs_le64(k)));
	} else {
		n = (size_t)snprintf(out, size, "key ");
		for (i = 0; i < klen && i < 16 && n + 3 < size; i++)
			n += (size_t)snprintf(out + n, size - n, "%02x", k[i]);
		if (klen > 16 && n + 4 < size)
			snprintf(out + n, size - n, "...");
	}
}

static void time_text(u64 ft, char *out, size_t size)
{
	time_t t;
	struct tm tm;

	if (ft < FILETIME_UNIX) {
		snprintf(out, size, "-");
		return;
	}
	t = (time_t)((ft - FILETIME_UNIX) / 10000000);
	gmtime_r(&t, &tm);
	strftime(out, size, "%Y-%m-%dT%H:%M:%SZ", &tm);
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

static int each(void *vctx, const struct refs_log_rec *r)
{
	struct ctx *c = vctx;
	char path[2048] = "", tpath[2048] = "", part[1024];
	char extra[1100] = "", textra[4400] = "", t[32];
	const u8 *k, *v;
	u32 holder, schema, klen, vlen, i;
	size_t n = 0, tn = 0;

	c->n++;
	c->after += r->after;
	for (i = 0; i < r->npath && i < 16; i++) {
		if (refs_log_path(r, i, &holder, &schema, &k, &klen))
			break;
		key_text(holder, k, klen, part, sizeof(part));
		n += (size_t)snprintf(path + n, sizeof(path) - n, "%s%s",
				      i ? " / " : "", part);
		/* text: each part escaped before the joining (name spoofing) */
		tn = refs_tool_text_cat(tpath, sizeof(tpath), tn,
					i ? " / " : "",
					refs_tool_text_name(part));
		if (n >= sizeof(path))
			break;
	}
	/* a record without a path works on the last opened table (F-LOG-005) */
	if (r->op == 0x00) {
		snprintf(c->open, sizeof(c->open), "%s", path);
		snprintf(c->topen, sizeof(c->topen), "%s", tpath);
	} else if (!r->npath && c->open[0]) {
		snprintf(path, sizeof(path), "[%s]", c->open);
		snprintf(tpath, sizeof(tpath), "[%s]", c->topen);
	}
	if (r->op == 0x05 && !refs_log_value(r, 1, &v, &vlen) && r->npath &&
	    !refs_log_path(r, r->npath - 1, &holder, &schema, &k, &klen)) {
		key_text(holder, v, vlen, part, sizeof(part));
		snprintf(extra, sizeof(extra), "-> %s", part);
		snprintf(textra, sizeof(textra), "-> %s",
			 refs_tool_text_name(part));
	} else if (r->op == 0x04 && !refs_log_value(r, 0, &v, &vlen) &&
		   vlen >= REFS_SI_ALLOC_OFF) {
		time_text(refs_le64(v + REFS_SI_WRITE_OFF), t, sizeof(t));
		snprintf(extra, sizeof(extra), "size %llu, written %s",
			 (unsigned long long)refs_le64(v + REFS_SI_SIZE_OFF), t);
		snprintf(textra, sizeof(textra), "%s", extra);
	} else if ((r->op == 0x01 || r->op == 0x02 || r->op == 0x03) &&
		   !refs_log_value(r, 0, &v, &vlen) && r->npath &&
		   !refs_log_path(r, r->npath - 1, &holder, &schema, &k,
				  &klen)) {
		key_text(schema, v, vlen, part, sizeof(part));
		snprintf(extra, sizeof(extra), "row %s", part);
		snprintf(textra, sizeof(textra), "row %s",
			 refs_tool_text_name(part));
	}
	if (c->json) {
		printf("{\"lsn\":\"0x%llx\",\"after_checkpoint\":%s,\"batch\":%u,\"record\":%u,",
		       (unsigned long long)r->lsn, r->after ? "true" : "false",
		       r->batch, r->index);
		printf("\"op\":%u,\"operation\":", r->op);
		json_str(refs_log_op_name(r->op));
		printf(",\"path\":");
		json_str(path);
		printf(",\"detail\":");
		json_str(extra);
		printf("}\n");
		return 0;
	}
	printf("%c 0x%010llx  %-26s %s%s%s\n", r->after ? '+' : ' ',
	       (unsigned long long)r->lsn, refs_log_op_name(r->op),
	       refs_tool_text(tpath), *textra ? "  " : "",
	       refs_tool_text(textra));
	return 0;
}

int main(int argc, char **argv)
{
	static const struct option lopts[] = {
		{ "all", no_argument, NULL, 'a' },
		{ "json", no_argument, NULL, 'j' },
		{ "replay-plan", no_argument, NULL, 'p' },
		{ NULL, 0, NULL, 0 },
	};
	struct ctx c = { 0 };
	struct refs_log_info li;
	struct refs_volume *vol = NULL;
	struct refs_dev *dev;
	bool all = false, plan = false;
	int opt, ret;

	while ((opt = refs_tool_getopt(&tool, argc, argv, "", lopts)) != -1) {
		switch (opt) {
		case 'a':
			all = true;
			break;
		case 'j':
			c.json = true;
			break;
		case 'p':
			plan = true;
			break;
		default:
			refs_tool_usage(&tool);
		}
	}
	refs_tool_args(&tool, argc, argv, 1, 1);
	if (plan && (tool.older_ckpt || tool.replay || all || c.json))
		refs_tool_usage(&tool);
	if (refs_tool_open(&tool, argv[optind], &dev))
		return REFS_EXIT_START;
	ret = refs_volume_open(dev, &(struct refs_open_opts){
			       .older_ckpt = tool.older_ckpt }, &vol);
	/*
	 * F-LOG-005 to F-LOG-007: 3.4, 3.7, 3.14; the replay plan also on
	 * 3.1 to 3.3 (F-LOG-019 seventh pass), whose plan decides on them
	 */
	if (!ret && (vol->vbr.minor < (plan ? 1 : 4) ||
		     (vol->vbr.minor > 4 && vol->vbr.minor != 7 &&
		      vol->vbr.minor != 14)))
		ret = -EOPNOTSUPP;
	if (!ret)
		ret = refs_log_find(vol, &li);
	if (ret) {
		fprintf(stderr, "refs-log: %s: %s (%d)\n", argv[optind],
			ret == -EOPNOTSUPP ?
			plan ? "no replay plan for this ReFS version" :
			"the redo log can be read on ReFS 3.4, 3.7 and 3.14 only" :
			ret == -ENOENT ? "no redo log information table found" :
			refs_tool_errtext(ret), ret);
		refs_volume_close(vol);
		refs_dev_put(dev);
		return REFS_EXIT_START;
	}
	if (plan) {
		ret = vol->ck.unclean ? replay_plan(vol, argv[optind]) : 0;
		if (!vol->ck.unclean)
			printf("# the volume was shut down cleanly: no replay\n");
		if (ret < 0)
			fprintf(stderr, "refs-log: %s: %s (%d)\n", argv[optind],
				refs_tool_errtext(ret), ret);
		refs_volume_close(vol);
		refs_dev_put(dev);
		return ret < 0 ? REFS_EXIT_START :
		       ret ? REFS_EXIT_SOME : REFS_EXIT_OK;
	}
	if (!c.json)
		printf("# log: clusters %llu to %llu, %llu blocks;",
		       (unsigned long long)li.start,
		       (unsigned long long)li.end,
		       (unsigned long long)li.blocks);
	if (!c.json)
		printf(" checkpoint at LSN 0x%llx; + = after it\n",
		       (unsigned long long)li.ckpt_lsn);
	ret = refs_log_walk(vol, &li, all, each, &c);
	if (ret)
		fprintf(stderr, "refs-log: %s: %s (%d)\n", argv[optind],
			refs_tool_errtext(ret), ret);
	fprintf(stderr, "refs-log: %llu records, %llu after the checkpoint (%s)\n",
		(unsigned long long)c.n, (unsigned long long)c.after,
		vol->ck.unclean ? "the volume was not shut down cleanly" :
		"the volume was shut down cleanly");
	refs_volume_close(vol);
	refs_dev_put(dev);
	return ret ? REFS_EXIT_SOME : REFS_EXIT_OK;
}
