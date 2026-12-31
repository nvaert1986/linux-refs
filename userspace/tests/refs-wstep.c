// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs-wstep - the core executor of the writer fuzzer (spec 044 part B,
 * T006 to T011). Test tool: built with the tools and in the fuzz build
 * (refs-wstep-asan), never installed.
 *
 * Usage: refs-wstep --image SEED --ops FLAT --out DIR [options]
 *   --image SEED     the seed image (opened read-only, never written)
 *   --ops FLAT       the step in the flat form (tests/kernel/step-flat.py
 *                    --v2): one operation per line, fields by tabs; also
 *                    "easet P NAME SIZE SEED FLAGS" and "eadel P NAME"
 *                    (spec 050: system.refs_ea.NAME); "rpset P SIZE
 *                    SEED" (a new buffer of the entry's own tag with
 *                    SIZE data bytes; on an entry without one tag
 *                    0x80001234) and "rpdel P" (spec 051:
 *                    system.refs_reparse)
 *   --out DIR        results (made if missing): ops.json, checks.jsonl,
 *                    result.json
 *   --every-commit   the checks after every commit (FR-010)
 *   --cuts K         K crash cuts after the run (replay.py's points and
 *                    loss, FR-012); "all": every cut
 *   --cut-seed S     their seed (default 1)
 *   --loss L         none, drop or tear (default tear)
 *   --fail-at N      device event N fails (FR-014)
 *   --bound BYTES    file data that commits early (the session's bound)
 *   --max-mem MIB    the overlay and the record together (default 512):
 *                    a run over it stops as "too large" (FR-031)
 *   --log FILE       the write log of the run (029 F format)
 *   --save-image F   the final image as a sparse file
 *   --save-cut N:F   the image after cut N as a sparse file
 *   --no-listing     checks without the listing (strict and reader only)
 *   --ea-pad 1|8     EA lists with their data padded to that multiple in
 *                    the value (default 8, Windows' form; 1 is the
 *                    unpadded form Windows also accepts, F-FEAT-054)
 *   --low-rows S     1.x: after some operations (S and the operation say
 *                    which) the file's row counts are what Windows leaves
 *                    there, too low or below 0 (F-V1X-045 (b))
 *
 * REFS_TEST_WRITE_OLD in the environment writes the versions whose
 * readiness switch is off (spec 046 FR-042: 3.3; test tooling only).
 * REFS_TEST_Q119=newlog starts a new log in the 0x40 form at the first
 * commit on a 3.14 volume whose log Windows 11 rewrote to the 0x38 form,
 * for the images of docs/format questions Q-119 (test tooling only; enum
 * ws_q119). Without it the writer leaves such a log as it is, as shipped;
 * either way the clean dismount keeps the checkpoint layout it found
 * (Windows 11's included, F-CKPT-052).
 *
 * The verdict is the caller's (tests/lab/wfuzz/wfuzz.py): this program
 * records what happened. Exit status: 0 ran, 2 usage or setup, 3 too
 * large, 4 the writer did not start.
 */
#include <getopt.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include "refs_sha256.h"
#include "refs_user.h"
#include "refs_wckpt.h"
#include "refs_wea.h"
#include "refs_wrc.h"
#include "refs_wver.h"
#include "tests/refs_wstep.h"

struct run {
	FILE *checks;
	struct refs_dev *base;
	struct ws s;
	bool every;
	bool listing;
	u32 commits;
	u32 fails;
};

static void check_line(struct run *r, struct refs_dev *dev, const char *kind,
		       long n, long op, bool mid, u32 events)
{
	struct refs_dev *v = NULL;
	struct ws_check c;

	fprintf(r->checks, "{\"kind\":\"%s\",\"n\":%ld,\"op\":%ld,", kind, n,
		op);
	fprintf(r->checks, "\"mid\":%s,\"events\":%u,\"manifest\":",
		mid ? "true" : "false", events);
	if (ws_view_create(dev, &v)) {
		fputs("null,\"check\":{\"opened\":false,\"first\":\"out of memory\"}}\n",
		      r->checks);
		return;
	}
	if (!r->listing)
		fputs("null", r->checks);
	ws_check_dev(v, r->listing ? r->checks : NULL, true, &c);
	if (r->listing && !c.listed)
		fputs("null", r->checks);
	fputs(",\"check\":", r->checks);
	ws_check_json(r->checks, &c);
	fputs("}\n", r->checks);
	fflush(r->checks);
	refs_dev_put(v);
}

static void on_commit(struct ws *s, void *ctx)
{
	struct run *r = ctx;

	r->commits++;
	if (r->every)
		check_line(r, s->ov, "commit", r->commits, s->index, s->in_op,
			   refs_wdev_nevents(s->rec));
}

static const struct {
	const char *word;
	enum ws_kind kind;
	int nf;
	bool via;
} words[] = {
	{ "mkdir", WS_MKDIR, 2, false }, { "create", WS_CREATE, 4, false },
	{ "overwrite", WS_OVERWRITE, 4, false },
	{ "write", WS_WRITE, 5, false }, { "append", WS_APPEND, 4, false },
	{ "trunc", WS_TRUNC, 3, false }, { "rename", WS_RENAME, 3, false },
	{ "move", WS_RENAME, 4, false }, { "link", WS_LINK, 3, false },
	{ "sparse", WS_SPARSE, 5, false }, { "setattr", WS_SETATTR, 3, false },
	{ "attrib", WS_ATTRIB, 3, false }, { "settime", WS_SETTIME, 4, false },
	{ "delete", WS_DELETE, 2, false }, { "rmdir", WS_RMDIR, 2, false },
	{ "fsync", WS_FSYNC, 2, false }, { "sync", WS_SYNC, 1, false },
	{ "commit", WS_COMMIT, 1, false }, { "xset", WS_XSET, 5, false },
	{ "xdel", WS_XDEL, 3, false }, { "falloc", WS_FALLOC, 4, false },
	{ "hold", WS_HOLD, 3, true }, { "close", WS_CLOSE, 2, true },
	{ "write_h", WS_WRITE, 6, true }, { "append_h", WS_APPEND, 5, true },
	{ "trunc_h", WS_TRUNC, 4, true }, { "falloc_h", WS_FALLOC, 4, true },
	{ "symlink", WS_SYMLINK, 2, false }, { "mknod", WS_MKNOD, 2, false },
	{ "unsupported", WS_UNSUPPORTED, 1, false },
	{ "easet", WS_EASET, 6, false }, { "eadel", WS_EADEL, 3, false },
	{ "punch", WS_PUNCH, 4, false },
	{ "rpset", WS_RPSET, 4, false }, { "rpdel", WS_RPDEL, 2, false },
	{ "slink", WS_SLINK, 3, false },
	{ "mkdev", WS_MKDEV, 7, false },	/* core only, not the kernel */
	{ "integ", WS_INTEG, 3, false },	/* integ P 0|1 */
	{ "spflag", WS_SPFLAG, 3, false },	/* spflag P 0|1 */
};

/*
 * The writer refused with ENOSPC by the 3.1 to 3.3 page rule: the budget
 * found container 0 full, or a page take met its end
 */
static bool cont0_full(const struct refs_wsess *w)
{
	return w->al && w->al->meta_cont0 &&
	       (w->meta_full || w->al->why == REFS_AQ_META_CONT0);
}

static u64 num(const char *s)
{
	return strcmp(s, "-") ? strtoull(s, NULL, 10) : ~0ULL;
}

/* One line of the flat form into @op (its strings point into @line) */
static int parse(char *line, struct ws_op *op)
{
	char *f[8], *p = line;
	int nf = 0, i;
	size_t k;

	while (nf < 8 && p) {
		f[nf++] = p;
		p = strchr(p, '\t');
		if (p)
			*p++ = 0;
	}
	memset(op, 0, sizeof(*op));
	op->via = -1;
	for (k = 0; k < ARRAY_SIZE(words); k++)
		if (!strcmp(f[0], words[k].word))
			break;
	if (k == ARRAY_SIZE(words) || nf != words[k].nf)
		return -EINVAL;
	op->kind = words[k].kind;
	i = 1;
	if (words[k].via)	/* hold H P, close H, *_h H P ... */
		op->via = atoi(f[i++]);
	if (i < nf)
		op->path = f[i++];
	switch (op->kind) {
	case WS_CREATE:
	case WS_OVERWRITE:
	case WS_APPEND:
		op->a = num(f[i]);
		op->seed = f[i + 1];
		break;
	case WS_WRITE:
		op->a = num(f[i]);
		op->b = num(f[i + 1]);
		op->seed = f[i + 2];
		break;
	case WS_TRUNC:
	case WS_SETATTR:
	case WS_ATTRIB:
		op->a = num(f[i]);
		break;
	case WS_FALLOC:
		op->a = num(f[i]);
		op->c = op->via < 0 ? num(f[i + 1]) : 0;
		break;
	case WS_RENAME:
	case WS_LINK:
	case WS_SLINK:	/* slink P TARGET */
		op->dst = f[i];
		op->a = nf == 4 ? num(f[i + 1]) : 0;
		break;
	case WS_SPARSE:
		op->a = num(f[i]);
		op->seed = f[i + 1];
		op->zeros = f[i + 2];
		break;
	case WS_INTEG:
	case WS_SPFLAG:
		op->a = num(f[i]);
		break;
	case WS_SETTIME:
	case WS_PUNCH:
		op->a = num(f[i]);
		op->b = num(f[i + 1]);
		break;
	case WS_XSET:
		op->stream = f[i];
		op->a = num(f[i + 1]);
		op->seed = f[i + 2];
		break;
	case WS_XDEL:
	case WS_EADEL:
		op->stream = f[i];
		break;
	case WS_RPSET:	/* rpset P SIZE SEED */
		op->a = num(f[i]);
		op->seed = f[i + 1];
		break;
	case WS_MKDEV:	/* mkdev P MODE MAJOR MINOR UID GID (decimal); */
			/* a FIFO or socket MODE: mknod(2) of the kernel */
		op->a = num(f[i]);
		op->b = num(f[i + 1]) << 32 | (u32)num(f[i + 2]);
		op->c = num(f[i + 4]) << 32 | (u32)num(f[i + 3]);
		break;
	case WS_EASET:	/* easet P NAME SIZE SEED FLAGS */
		op->stream = f[i];
		op->a = num(f[i + 1]);
		op->seed = f[i + 2];
		op->c = num(f[i + 3]);
		break;
	default:
		break;
	}
	return 0;
}

static int sha_sink(void *ctx, const void *buf, size_t len)
{
	refs_sha256_update(ctx, buf, len);
	return 0;
}

static int file_sink(void *ctx, const void *buf, size_t len)
{
	return fwrite(buf, 1, len, ctx) == len ? 0 : -EIO;
}

/*
 * --low-rows: one operation of four, by its own line @h, so that a shorter step
 * keeps those of the others
 */
static void low_rows(struct ws *s, const struct ws_op *op, u32 h)
{
	static const u64 count[] = { 0, 1, 2, 4, ~0ULL, ~1ULL, ~2ULL, 1ULL << 63 };

	if (!op->path || h % 4)
		return;
	ws_low_rows(s, op->path, count[h / 4 % ARRAY_SIZE(count)],
		    count[h / 64 % ARRAY_SIZE(count)]);
}

/* FNV-1a */
static u32 line_hash(const char *line, u32 seed)
{
	u32 h = 0x811C9DC5U ^ seed;

	while (*line)
		h = (h ^ (u8)*line++) * 0x01000193U;
	return h ^ h >> 15;
}

static int bad_args(void)
{
	fputs("Usage: refs-wstep --image SEED --ops FLAT --out DIR [--every-commit]\n"
	      "       [--cuts K|all] [--cut-seed S] [--loss none|drop|tear]\n"
	      "       [--fail-at N] [--bound BYTES] [--max-mem MIB] [--log FILE]\n"
	      "       [--save-image FILE] [--save-cut N:FILE] [--no-listing]\n"
	      "       [--ea-pad 1|8] [--low-rows S]\n",
	      stderr);
	return 2;
}

int main(int argc, char **argv)
{
	static const struct option lo[] = {
		{ "image", required_argument, NULL, 'i' },
		{ "ops", required_argument, NULL, 'o' },
		{ "out", required_argument, NULL, 'd' },
		{ "every-commit", no_argument, NULL, 'e' },
		{ "cuts", required_argument, NULL, 'k' },
		{ "cut-seed", required_argument, NULL, 's' },
		{ "loss", required_argument, NULL, 'l' },
		{ "fail-at", required_argument, NULL, 'f' },
		{ "bound", required_argument, NULL, 'b' },
		{ "max-mem", required_argument, NULL, 'm' },
		{ "log", required_argument, NULL, 'L' },
		{ "save-image", required_argument, NULL, 'S' },
		{ "save-cut", required_argument, NULL, 'C' },
		{ "no-listing", no_argument, NULL, 'n' },
		{ "ea-pad", required_argument, NULL, 'P' },
		{ "low-rows", required_argument, NULL, 'R' },
		{ NULL, 0, NULL, 0 },
	};
	const char *image = NULL, *flat = NULL, *out = NULL, *logp = NULL;
	const char *save = NULL, *savecut = NULL;
	u64 cut_seed = 1, bound = 0, maxmem = 512ULL << 20;
	u32 ncuts = 0, fail_at = REFS_WDEV_NEVER, savecut_n = ~0U, i, n;
	int loss = WS_LOSS_TEAR, ret, opt, status = 0;
	bool all_cuts = false, too_large = false, low = false;
	u32 low_seed = 0;
	struct run r = { .listing = true };
	char path[4096], msg[REFS_WGATE_MSG_LEN] = "", *line = NULL;
	size_t cap = 0;
	FILE *in, *ops, *res;

	if (getenv("REFS_TEST_WRITE_OLD"))
		refs_wver_test_old = true;
	struct refs_sha256 sh;
	u8 dig[32];
	char hex[65];
	u32 *pts;
	long index = 0;
	int close_ret;

	while ((opt = getopt_long(argc, argv, "", lo, NULL)) != -1) {
		switch (opt) {
		case 'i':
			image = optarg;
			break;
		case 'o':
			flat = optarg;
			break;
		case 'd':
			out = optarg;
			break;
		case 'e':
			r.every = true;
			break;
		case 'k':
			if (!strcmp(optarg, "all"))
				all_cuts = true;
			else
				ncuts = strtoul(optarg, NULL, 10);
			break;
		case 's':
			cut_seed = strtoull(optarg, NULL, 10);
			break;
		case 'l':
			loss = !strcmp(optarg, "none") ? WS_LOSS_NONE :
			       !strcmp(optarg, "drop") ? WS_LOSS_DROP :
			       !strcmp(optarg, "tear") ? WS_LOSS_TEAR : -1;
			if (loss < 0)
				return bad_args();
			break;
		case 'f':
			fail_at = strtoul(optarg, NULL, 10);
			break;
		case 'b':
			bound = strtoull(optarg, NULL, 10);
			break;
		case 'm':
			maxmem = strtoull(optarg, NULL, 10) << 20;
			break;
		case 'L':
			logp = optarg;
			break;
		case 'S':
			save = optarg;
			break;
		case 'C':
			savecut_n = strtoul(optarg, NULL, 10);
			savecut = strchr(optarg, ':');
			if (!savecut)
				return bad_args();
			savecut++;
			break;
		case 'n':
			r.listing = false;
			break;
		case 'P':
			/* the padding of an EA list (F-FEAT-054) */
			refs_wea_pad = atoi(optarg);
			if (refs_wea_pad != 1 && refs_wea_pad != 8)
				return bad_args();
			break;
		case 'R':
			low = true;
			low_seed = strtoul(optarg, NULL, 10);
			break;
		default: return bad_args();
		}
	}
	if (!image || !flat || !out || optind != argc)
		return bad_args();
	if (ws_q119_mode(getenv("REFS_TEST_Q119"), &r.s.q119)) {
		fprintf(stderr, "refs-wstep: REFS_TEST_Q119 is newlog\n");
		return 2;
	}
	/* REFS_TEST_LOG=1 (or REFS_WSTEP_LOG=1) shows the core's log lines */
	refs_user_set_log_quiet(!getenv("REFS_TEST_LOG") &&
				!getenv("REFS_WSTEP_LOG"));
	mkdir(out, 0755);
	in = fopen(flat, "r");
	snprintf(path, sizeof(path), "%s/checks.jsonl", out);
	r.checks = fopen(path, "w");
	snprintf(path, sizeof(path), "%s/ops.json", out);
	ops = fopen(path, "w");
	if (!in || !r.checks || !ops || refs_filedev_open(image, &r.base)) {
		fprintf(stderr, "refs-wstep: cannot open the inputs or %s\n", out);
		return 2;
	}
	/* the seed as it is: the before listing, its warnings and leaks */
	check_line(&r, r.base, "before", 0, -1, false, 0);
	r.s.on_commit = on_commit;
	r.s.ctx = &r;
	ret = ws_start(&r.s, r.base, bound, msg, sizeof(msg));
	snprintf(path, sizeof(path), "%s/result.json", out);
	res = fopen(path, "w");
	if (!res)
		return 2;
	if (ret) {
		fprintf(res, "{\"status\":\"start\",\"errno\":%d,\"msg\":\"%s\"}\n",
			-ret, msg);
		fclose(res);
		fprintf(stderr, "refs-wstep: the writer did not start (%d): %s\n",
			ret, msg);
		ws_free(&r.s);
		refs_dev_put(r.base);
		return 4;
	}
	if (fail_at != REFS_WDEV_NEVER)
		refs_wdev_fail_at(r.s.rec, fail_at);
	fputs("[", ops);
	while (getline(&line, &cap, in) > 0) {
		struct ws_op op;
		u32 e0 = refs_wdev_nevents(r.s.rec), c0, h;
		u64 fp0, fp1;

		line[strcspn(line, "\n")] = 0;
		h = line_hash(line, low_seed);
		if (parse(line, &op)) {
			fprintf(stderr, "refs-wstep: line %ld: not understood\n",
				index + 1);
			return 2;
		}
		c0 = r.s.w.commits;
		fp0 = ws_fingerprint(&r.s);
		ret = ws_do(&r.s, &op);
		/*
		 * a commit inside it (-EAGAIN: commit, then again) writes the
		 * earlier operations' changes, not this one's
		 */
		fp1 = r.s.w.commits == c0 ? ws_fingerprint(&r.s) : fp0;
		fprintf(ops, "%s{\"index\":%ld,\"errno\":%d,\"start_ns\":%u,",
			index ? ",\n" : "\n", index, -ret, e0);
		/*
		 * 3.1 to 3.3: ENOSPC because pages stay in container 0
		 * (refs_alloc_open(), F-WR-130 follow-up)
		 */
		if (ret == -ENOSPC && cont0_full(&r.s.w))
			fputs("\"why\":\"cont0\",", ops);
		fprintf(ops, "\"end_ns\":%u,\"dirty\":%s}",
			refs_wdev_nevents(r.s.rec),
			ret && !r.s.w.poisoned && fp0 != fp1 ? "true" : "false");
		index++;
		if (low && !ret && !r.s.w.poisoned)
			low_rows(&r.s, &op, h);
		if (ws_ov_bytes(r.s.ov) + r.s.rec->bloblen > maxmem) {
			too_large = true;
			break;
		}
	}
	fputs("\n]\n", ops);
	fclose(ops);
	fclose(in);
	free(line);
	close_ret = too_large ? 0 : ws_finish(&r.s);
	if (!too_large)
		check_line(&r, r.s.ov, "final", 0, index, false,
			   refs_wdev_nevents(r.s.rec));
	/* the crash cuts (FR-012) */
	n = refs_wdev_nevents(r.s.rec) + 1;
	pts = calloc(n, sizeof(*pts));
	if (!pts)
		return 2;
	n = too_large ? 0 : all_cuts ? ws_points(r.s.rec, n, cut_seed, pts) :
	    ncuts ? ws_points(r.s.rec, ncuts, cut_seed, pts) : 0;
	for (i = 0; i < n; i++) {
		struct refs_dev *cut = NULL;

		if (ws_cut(r.s.rec, r.base, pts[i], cut_seed, loss, 512, &cut)) {
			fprintf(r.checks, "{\"kind\":\"cut\",\"n\":%u,", pts[i]);
			fputs("\"manifest\":null,\"check\":{\"opened\":false,",
			      r.checks);
			fputs("\"first\":\"the cut could not be made\"}}\n",
			      r.checks);
			continue;
		}
		check_line(&r, cut, "cut", pts[i], -1, false, pts[i]);
		if (savecut && pts[i] == savecut_n)
			ws_ov_save(cut, image, savecut);
		refs_dev_put(cut);
	}
	if (savecut && !n && savecut_n <= refs_wdev_nevents(r.s.rec)) {
		struct refs_dev *cut = NULL;

		if (!ws_cut(r.s.rec, r.base, savecut_n, cut_seed, loss, 512,
			    &cut)) {
			ws_ov_save(cut, image, savecut);
			refs_dev_put(cut);
		}
	}
	free(pts);
	fclose(r.checks);
	if (save && ws_ov_save(r.s.ov, image, save))
		fprintf(stderr, "refs-wstep: %s not saved\n", save);
	refs_sha256_init(&sh);
	ws_log_emit(r.s.rec, r.base->size, 512, sha_sink, &sh);
	refs_sha256_final(&sh, dig);
	refs_sha256_hex(dig, hex);
	if (logp) {
		FILE *lf = fopen(logp, "wbx");

		if (!lf || ws_log_emit(r.s.rec, r.base->size, 512, file_sink, lf))
			status = 2;
		if (lf && fclose(lf))
			status = 2;
	}
	fprintf(res, "{\"status\":\"%s\",\"ops\":%ld,\"events\":%u,",
		too_large ? "too-large" : "ran", index,
		refs_wdev_nevents(r.s.rec));
	fprintf(res, "\"commits\":%u,\"poisoned\":%s,\"close_errno\":%d,",
		r.commits, r.s.w.poisoned ? "true" : "false", -close_ret);
	fprintf(res, "\"log_sha256\":\"%s\",\"bytes_written\":%llu,", hex,
		(unsigned long long)r.s.rec->bloblen);
	fprintf(res, "\"overlay_bytes\":%llu}\n",
		(unsigned long long)ws_ov_bytes(r.s.ov));
	fclose(res);
	ws_free(&r.s);
	refs_dev_put(r.base);
	return status ? status : too_large ? 3 : 0;
}
