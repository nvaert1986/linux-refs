// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs-recover - find and copy out deleted files of a ReFS volume (release
 * 1.5 F2, spec 025). Reads IMAGE read-only; nothing is written to it.
 *
 * Usage: refs-recover [--offset BYTES | --partition N] [--json]
 *                     [--keep-overwritten] IMAGE [DEST]
 * Without DEST the deleted files are listed; with DEST they are copied
 * there under the path they had, and a report is written to
 * DEST/refs-recover.json.
 */
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "refs_recover.h"
#include "refs_tool.h"
#include "refs_user.h"

static struct refs_tool tool = {
	.name = "refs-recover",
	.usage = "refs-recover [--offset BYTES | --partition N] [--json]\n"
		 "                    [--keep-overwritten] IMAGE [DEST]\n"
		 "       refs-recover --partitions IMAGE",
	.help = "Find files that were deleted from a ReFS volume (3.4 to 3.14)\n"
		"in the outdated copies of its directory pages, and copy them\n"
		"out. Without DEST they are listed. Reads IMAGE read-only.\n\n"
		"Each file gets a status:\n"
		"  complete      every byte read and its integrity checksums matched\n"
		"  unverified    every byte read; the file has no checksums, so the\n"
		"                bytes cannot be proven to be its own\n"
		"  partial       some ranges are in use by other data now, or failed\n"
		"                their checksums: those ranges are zeros in the copy\n"
		"  overwritten   nothing left of the data: not copied (unless\n"
		"                --keep-overwritten)\n"
		"  unreadable    its record cannot be read\n\n"
		"  --json             the list (or the report) as JSON lines\n"
		"  --keep-overwritten copy overwritten files too (all zeros)\n",
};

struct out {
	int fd;
};

static int write_fn(void *ctx, u64 off, const void *buf, u32 len)
{
	struct out *o = ctx;
	const u8 *p = buf;

	while (len) {
		ssize_t n = pwrite(o->fd, p, len, (off_t)off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		p += n;
		off += (u64)n;
		len -= (u32)n;
	}
	return 0;
}

/* mkdir -p of the directories in @rel below @dest */
static int make_dirs(int dest, char *rel)
{
	char *slash = rel;
	int ret = 0;

	while ((slash = strchr(slash, '/'))) {
		*slash = 0;
		if (mkdirat(dest, rel, 0755) && errno != EEXIST)
			ret = -errno;
		*slash = '/';
		if (ret)
			return ret;
		slash++;
	}
	return 0;
}

/* A new file at @rel, numbered when the name is taken */
static int create_file(int dest, char *rel, size_t size)
{
	size_t len = strlen(rel);
	int fd, i;

	for (i = 0; i < 1000; i++) {
		if (i && (size_t)snprintf(rel + len, size - len, ".%d", i) >=
			  size - len)
			return -ENAMETOOLONG;
		fd = openat(dest, rel, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
			    O_CLOEXEC, 0644);
		if (fd >= 0 || errno != EEXIST)
			return fd >= 0 ? fd : -errno;
	}
	return -EEXIST;
}

static void json_str(FILE *f, const char *s)
{
	fputc('"', f);
	for (; *s; s++) {
		if (*s == '"' || *s == '\\')
			fprintf(f, "\\%c", *s);
		else if ((unsigned char)*s < 0x20)
			fprintf(f, "\\u%04x", *s);
		else
			fputc(*s, f);
	}
	fputc('"', f);
}

static void report(FILE *f, bool json, const char *path,
		   const struct refs_rr_file *rf,
		   const struct refs_rr_result *r, const char *copied)
{
	if (!json) {
		/* C1 controls pass safe_component(): escaped here (R4) */
		fprintf(f, "%-11s %14llu  %s%s%s\n", refs_rr_status_name(r->status),
			(unsigned long long)r->size, refs_tool_text_path(path),
			copied ? "  -> " : "",
			copied ? refs_tool_text_path(copied) : "");
		return;
	}
	fprintf(f, "{\"path\":");
	json_str(f, path);
	fprintf(f, ",\"status\":\"%s\",\"size\":%llu",
		refs_rr_status_name(r->status), (unsigned long long)r->size);
	fprintf(f, ",\"good\":%llu,\"reused\":%llu,\"failed\":%llu",
		(unsigned long long)r->good, (unsigned long long)r->reused,
		(unsigned long long)r->failed);
	fprintf(f, ",\"verified\":%llu,\"unchecked\":%llu",
		(unsigned long long)r->verified,
		(unsigned long long)r->unchecked);
	fprintf(f, ",\"checksummed\":%s,\"resident\":%s",
		r->checksummed ? "true" : "false",
		r->resident ? "true" : "false");
	fprintf(f, ",\"file_id\":\"%llx:%llx\",\"page_clock\":%llu",
		(unsigned long long)rf->id_dir,
		(unsigned long long)rf->id_number,
		(unsigned long long)rf->clock);
	fprintf(f, ",\"page_lcn\":%llu,\"page\":\"%s\"",
		(unsigned long long)rf->lcn,
		rf->page_verified ? "verified" :
		"unverified, header checks passed");
	if (copied) {
		fprintf(f, ",\"copied_to\":");
		json_str(f, copied);
	}
	fprintf(f, "}\n");
}

int main(int argc, char **argv)
{
	static const struct option lopts[] = {
		{ "json", no_argument, NULL, 'j' },
		{ "keep-overwritten", no_argument, NULL, 'k' },
		{ NULL, 0, NULL, 0 },
	};
	bool json = false, keep = false;
	struct refs_rr_stats st;
	struct refs_volume *vol = NULL;
	struct refs_dev *dev;
	struct refs_ns *ns = NULL;
	struct refs_rr *rr = NULL;
	const char *dest = NULL;
	char path[PATH_MAX];
	int destfd = -1, opt, ret, rc = REFS_EXIT_OK;
	FILE *rep = stdout;
	u32 i, n[REFS_RR_UNREADABLE + 1] = { 0 };

	while ((opt = refs_tool_getopt(&tool, argc, argv, "", lopts)) != -1) {
		switch (opt) {
		case 'j':
			json = true;
			break;
		case 'k':
			keep = true;
			break;
		default:
			refs_tool_usage(&tool);
		}
	}
	refs_tool_args(&tool, argc, argv, 1, 2);
	if (argc - optind == 2)
		dest = argv[optind + 1];
	if (dest) {
		if (mkdir(dest, 0755) && errno != EEXIST) {
			fprintf(stderr, "refs-recover: %s: cannot create: %s\n",
				dest, strerror(errno));
			return REFS_EXIT_START;
		}
		destfd = open(dest, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (destfd < 0) {
			fprintf(stderr, "refs-recover: %s: not a directory: %s\n",
				dest, strerror(errno));
			return REFS_EXIT_START;
		}
		ret = openat(destfd, "refs-recover.json",
			     O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0644);
		rep = ret < 0 ? NULL : fdopen(ret, "w");
		if (!rep) {
			fprintf(stderr, "refs-recover: %s/refs-recover.json: %s\n",
				dest, strerror(errno));
			return REFS_EXIT_START;
		}
		json = true;
	}
	if (refs_tool_open(&tool, argv[optind], &dev))
		return REFS_EXIT_START;
	ret = refs_volume_open(dev, &(struct refs_open_opts){
			       .older_ckpt = tool.older_ckpt }, &vol);
	if (!ret)
		ret = refs_ns_open(vol, &ns);
	if (!ret && (vol->vbr.minor < 4 || (vol->vbr.minor > 4 &&
					    vol->vbr.minor != 7 &&
					    vol->vbr.minor != 14)))
		ret = -EOPNOTSUPP;	/* Q-044 part 2: 3.4, 3.7, 3.14 */
	if (!ret)
		ret = refs_rr_open(vol, ns, &rr);
	if (ret) {
		fprintf(stderr, "refs-recover: %s: %s (%d)\n", argv[optind],
			ret == -EOPNOTSUPP ?
			"deleted files can be searched on ReFS 3.4, 3.7 and 3.14 only" :
			refs_tool_errtext(ret), ret);
		rc = REFS_EXIT_START;
		goto out;
	}
	for (i = 0; i < refs_rr_count(rr); i++) {
		const struct refs_rr_file *f = refs_rr_get(rr, i);
		struct refs_rr_result r;
		struct out o = { .fd = -1 };
		char *copied = NULL;

		if (refs_rr_path(rr, f, path, sizeof(path) - 16)) {
			snprintf(path, sizeof(path), "lost+found/file-%llx-%llx",
				 (unsigned long long)f->id_dir,
				 (unsigned long long)f->id_number);
		}
		/* the verdict first, without writing */
		ret = refs_rr_read(rr, f, NULL, NULL, &r);
		if (!ret && destfd >= 0 && r.status != REFS_RR_UNREADABLE &&
		    (r.status != REFS_RR_OVERWRITTEN || keep)) {
			ret = make_dirs(destfd, path);
			o.fd = ret ? ret : create_file(destfd, path, sizeof(path));
			if (o.fd >= 0) {
				ret = refs_rr_read(rr, f, write_fn, &o, &r);
				if (!ret && ftruncate(o.fd, (off_t)r.size))
					ret = -errno;
				if (close(o.fd) && !ret)
					ret = -errno;
				copied = path;
			} else {
				ret = o.fd;
			}
		}
		if (ret) {
			/* no partial copy left behind (review finding 14) */
			if (copied)
				unlinkat(destfd, path, 0);
			fprintf(stderr, "refs-recover: %s: cannot copy: %s%s\n",
				refs_tool_text(path), strerror(-ret),
				copied ? " (the partial copy removed)" : "");
			rc = REFS_EXIT_SOME;
			continue;
		}
		n[r.status]++;
		report(rep, json, path, f, &r, copied);
	}
	refs_rr_stats(rr, &st);
	fprintf(stderr, "refs-recover: %llu clusters scanned, %llu pages",
		(unsigned long long)st.clusters, (unsigned long long)st.pages);
	fprintf(stderr, " (%llu of directories), %llu live files\n",
		(unsigned long long)st.dir_pages,
		(unsigned long long)st.live_files);
	if (st.unreadable)
		fprintf(stderr, "refs-recover: %llu clusters could not be read and were skipped\n",
			(unsigned long long)st.unreadable);
	if (st.live_incomplete)
		fputs("refs-recover: note: some live data could not be mapped (an encrypted\n"
		      "  file without its key, a compressed container or a damaged folder):\n"
		      "  reuse of its clusters cannot be seen, so \"unverified\" is weaker here\n",
		      stderr);
	fprintf(stderr, "refs-recover: %u deleted files: %u complete,",
		refs_rr_count(rr), n[REFS_RR_COMPLETE]);
	fprintf(stderr, " %u unverified, %u partial, %u overwritten,",
		n[REFS_RR_UNVERIFIED], n[REFS_RR_PARTIAL],
		n[REFS_RR_OVERWRITTEN]);
	fprintf(stderr, " %u unreadable\n", n[REFS_RR_UNREADABLE]);
out:
	refs_rr_close(rr);
	refs_ns_close(ns);
	refs_volume_close(vol);
	refs_dev_put(dev);
	/* a report the disk did not take is an error (review finding 14) */
	if (rep) {
		bool bad = ferror(rep);

		/* closed also after a write error */
		bad |= rep != stdout ? fclose(rep) != 0 : fflush(rep) != 0;
		if (bad) {
			fprintf(stderr, "refs-recover: %s\n",
				"the report could not be written completely");
			rc = REFS_EXIT_SOME;
		}
	}
	if (destfd >= 0)
		close(destfd);
	return rc;
}
