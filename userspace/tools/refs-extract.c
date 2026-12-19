// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs-extract - copy files and directory trees out of a ReFS volume
 * (spec 006 FR-020 to FR-023, T007, T008). Reads the image read-only and
 * writes only below DEST.
 *
 * Usage: refs-extract [--offset BYTES | --partition N] [--streams]
 *        [--xattrs] [--wsl]
 *                     [--driveletter X] [--force] [--keep-partial] [--json]
 *                     IMAGE PATH DEST
 *
 * DEST stands for the volume root: PATH is created at DEST/PATH (the whole
 * volume for PATH "/"). Data is copied through the stream layer (checksums
 * verified, refusals as in refs-cat), holes stay holes, last-write and
 * last-access times are set (directories after their contents). Hard
 * links are recreated with link(); symlinks and junctions become Linux
 * symlinks (relative targets with / for \, absolute targets on the
 * --driveletter drive rewritten into DEST, others as stored); other
 * reparse points are extracted as files or directories with their data
 * (F-REC-087 to F-REC-089). WSL's types (spec 018 FR-001): an LX_SYMLINK
 * becomes a symlink with its target as stored, an LX_FIFO a FIFO
 * (mkfifo); device nodes and AF_UNIX sockets are skipped with a message
 * (refs-extract has no option for special files). With --streams the named streams go to
 * DEST/.refs-streams/<path>/<stream>, with --snapshots the stream snapshots
 * to DEST/.refs-streams/<path>/:snapshots/<name> (spec 014). A file that cannot be read is
 * removed (or kept as NAME.partial) and reported; the rest goes on.
 * Nothing is followed through symlinks inside DEST: directories are
 * opened with O_NOFOLLOW, hard links through RESOLVE_BENEATH.
 *
 * Exit status: 0 everything copied, 1 something was not copied, 2 cannot
 * start.
 */
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdarg.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/xattr.h>
#include <unistd.h>

#include "refs_ea.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_reparse.h"
#include "refs_stream.h"
#include "refs_tool.h"
#include "refs_user.h"
#include "refs_utf.h"

#define PATH_MAX_BYTES	8192
#define NAME_BYTES	(3 * 2 * REFS_NS_NAME_MAX + 8)
#define CHUNK		0x100000	/* 1 MiB per read */
#define MAX_DEPTH	256
#define STREAM_DIR	".refs-streams"
#define FILETIME_UNIX	116444736000000000ULL

static struct refs_tool tool = {
	.name = "refs-extract",
	.usage = "refs-extract [--offset BYTES | --partition N] [--streams]\n"
		 "                    [--snapshots] [--xattrs] [--wsl]\n"
		 "                    [--driveletter X] [--force] [--keep-partial] [--json]\n"
		 "                    IMAGE PATH DEST\n"
		 "       refs-extract --partitions IMAGE",
	.help = "Copy the file or directory tree at PATH of a ReFS volume into\n"
		"DEST, which stands for the volume root (PATH is created at\n"
		"DEST/PATH; \"/\" copies the whole volume). Reads IMAGE read-only.\n\n"
		"  --streams          also copy named streams, to\n"
		"                     DEST/.refs-streams/<path>/<stream>\n"
		"  --snapshots        also copy stream snapshots, to\n"
		"                     DEST/.refs-streams/<path>/:snapshots/<name>\n"
		"  --xattrs           write the extended attributes as the xattrs\n"
		"                     user.refs_ea.<NAME>\n"
		"  --wsl              set owner, group and permissions from WSL's\n"
		"                     metadata (owner and group need root)\n"
		"  --driveletter X    absolute link targets on drive X: point into\n"
		"                     DEST (others are created as stored)\n"
		"  --force            replace existing files in DEST\n"
		"  --keep-partial     keep what was read of a failing file as\n"
		"                     NAME.partial instead of removing it\n"
		"  --json             print the summary as a JSON object\n"
		REFS_TOOL_EFS_HELP,
};

struct hardlink {
	struct refs_file_id id;	/* refs_entry_id() */
	char *path;		/* relative to DEST */
};

struct counts {
	u64 files, dirs, links, hardlinks, streams, bytes, failed, escaped;
	u64 eas;
	u64 snapshots;
	u64 sockets;	/* skipped (spec 018, clarification 3) */
	u64 fifos;	/* WSL's FIFOs made (spec 018 FR-001) */
	u64 devices;	/* WSL's device nodes, skipped */
};

struct ctx {
	bool write_failed;	/* the last copy_stream() failed writing */
	struct refs_ns *ns;
	int destfd;
	bool streams, force, keep_partial, json;
	bool xattrs, wsl;	/* --xattrs, --wsl (spec 015 T005) */
	bool snapshots;		/* --snapshots (spec 014 T006) */
	char drive;		/* upper case, 0 without --driveletter */
	struct counts n;
	struct hardlink *hl;
	size_t nhl, maxhl;
	struct refs_idset visited;	/* directories reached */
	u8 *buf;
};

/* A child of a directory, copied out of the listing callback */
/* The stored name at its own size (was 510 bytes each; review finding 6) */
struct child {
	struct refs_entry e;
	u8 *name16;
};

struct children {
	struct child *c;
	size_t n, max;
};

static void report(struct ctx *c, const char *path, const char *fmt, ...)
	__printf(3, 4);

static void report(struct ctx *c, const char *path, const char *fmt, ...)
{
	va_list ap;

	fprintf(stderr, "refs-extract: %s: ", *path ? refs_tool_text(path) : "/");
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
	c->n.failed++;
}

static bool visit(struct ctx *c, u64 id)
{
	return refs_idset_add(&c->visited, id) > 0;
}

static void filetime_ts(u64 ft, struct timespec *ts)
{
	/* floor division without negation: no overflow at all (review F1) */
	s64 t = (s64)(ft - FILETIME_UNIX), s = t / 10000000, r = t % 10000000;

	if (r < 0) {
		s--;
		r += 10000000;
	}
	ts->tv_sec = s;
	ts->tv_nsec = r * 100;
}

static void times_of(const struct refs_record *r, struct timespec ts[2])
{
	filetime_ts(r->t.access, &ts[0]);
	filetime_ts(r->t.write, &ts[1]);
}

/*
 * A stored name as a Linux name: refused when it holds '/' or NUL or is
 * "." or ".." (it would leave its directory); names that are not valid
 * UTF-16 are written in the escaped display form and reported.
 */
static int linux_name(struct ctx *c, const char *parent, const u8 *n16,
		      u16 units, char *out)
{
	u16 i;

	for (i = 0; i < units; i++) {
		u16 u = refs_le16(n16 + 2 * i);

		if (!u || u == '/')
			break;
	}
	refs_utf16_to_display(n16, units, out, NAME_BYTES);
	if (i < units || !units || !strcmp(out, ".") || !strcmp(out, "..")) {
		report(c, parent, "a name with '/', NUL or only dots (\"%s\") is not extracted",
		       refs_tool_text(out));
		return -EINVAL;
	}
	if (strchr(out, '\\')) {
		fprintf(stderr, "refs-extract: %s%s%s: %s\n",
			refs_tool_text(parent), *parent ? "/" : "",
			refs_tool_text(out),
			"name is not valid UTF-16, written in the escaped form");
		c->n.escaped++;
	}
	return 0;
}

static void join(char *out, const char *parent, const char *name)
{
	snprintf(out, PATH_MAX_BYTES, "%s%s%s", parent, *parent ? "/" : "",
		 name);
}

/* Make room for @name in @dirfd: refuse an existing entry unless --force */
static int clear_name(struct ctx *c, int dirfd, const char *name,
		      const char *path, bool dir_ok)
{
	struct stat st;

	if (fstatat(dirfd, name, &st, AT_SYMLINK_NOFOLLOW)) {
		if (errno == ENOENT)
			return 0;
		report(c, path, "%s", strerror(errno));
		return -errno;
	}
	if (dir_ok && S_ISDIR(st.st_mode))
		return 1;		/* merge into the directory */
	if (!c->force || S_ISDIR(st.st_mode)) {
		report(c, path, "exists in DEST%s",
		       S_ISDIR(st.st_mode) ? " as a directory" :
		       " (use --force to replace it)");
		return -EEXIST;
	}
	if (unlinkat(dirfd, name, 0)) {
		report(c, path, "cannot replace: %s", strerror(errno));
		return -errno;
	}
	return 0;
}

/*
 * Copy a stream into @fd: mapped runs are read and written, holes and
 * unwritten ranges are skipped (FR-020), then the size is set. On a read
 * error *@failoff is where it failed.
 */
/*
 * NAME to NAME.partial without ever replacing an existing NAME.partial
 * (review finding 18): renameat2(RENAME_NOREPLACE); where the file system
 * lacks the flag, a hard link and an unlink (linkat never replaces); where
 * it lacks hard links too, a rename after checking that nothing is there
 * (review N2: the fix for 18 lost the partial on such file systems).
 * Return: 0 kept, -EEXIST a NAME.partial exists, or another -errno.
 */
static int keep_partial(int dirfd, const char *name, const char *partial)
{
	struct stat st;

	if (!renameat2(dirfd, name, dirfd, partial, RENAME_NOREPLACE))
		return 0;
	/*
	 * the flag or the call unsupported: ENOSYS too, also on kernels of
	 * 6.18 and later under seccomp, gVisor or WSL1 (review R3)
	 */
	if (errno != EINVAL && errno != ENOTSUP && errno != ENOSYS)
		return -errno;
	if (!linkat(dirfd, name, dirfd, partial, 0)) {
		int e;

		if (!unlinkat(dirfd, name, 0))
			return 0;
		/* not kept after all: no second name left behind (R5) */
		e = -errno;
		unlinkat(dirfd, partial, 0);
		return e;
	}
	if (errno == EEXIST)
		return -EEXIST;
	if (!fstatat(dirfd, partial, &st, AT_SYMLINK_NOFOLLOW))
		return -EEXIST;
	if (errno != ENOENT)
		return -errno;
	return renameat(dirfd, name, dirfd, partial) ? -errno : 0;
}

/*
 * Write @len bytes at @off, all of them: a short write is continued and
 * EINTR retried, and the error is the one of the write that failed, not a
 * stale errno (review finding 7; as refs-recover's write_fn)
 */
static int write_all(int fd, const u8 *buf, size_t len, u64 off)
{
	while (len) {
		ssize_t n = pwrite(fd, buf, len, (off_t)off);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if (!n)
			return -EIO;
		buf += n;
		off += (u64)n;
		len -= (size_t)n;
	}
	return 0;
}

static int copy_stream(struct ctx *c, struct refs_stream *s, int fd,
		       u64 *failoff)
{
	struct refs_stream_info si;
	u64 off = 0, start, len;
	bool mapped;
	int ret = 0;

	refs_stream_stat(s, &si);
	while (off < si.size) {
		ret = refs_stream_map(s, off, &start, &len, &mapped);
		if (ret)
			break;
		if (!mapped) {
			off += len;
			continue;
		}
		while (len) {
			u32 want = len < CHUNK ? len : CHUNK, done = 0;

			ret = refs_stream_read(s, off, c->buf, want, &done);
			if (done) {
				int w = write_all(fd, c->buf, done, off);

				if (!ret && w) {
					ret = w;
					c->write_failed = true;
				}
			}
			off += done;
			len -= done;
			c->n.bytes += done;
			if (ret)
				break;
			if (!done) {
				ret = -EIO;
				break;
			}
		}
		if (ret)
			break;
	}
	*failoff = off;
	if (!ret && ftruncate(fd, si.size))
		ret = -errno;
	return ret;
}

/* One data stream into a new file @name of @dirfd; 0 or reported */
static int write_stream(struct ctx *c, int dirfd, const char *name,
			const char *path, const struct refs_entry *e,
			enum refs_stream_kind kind, const u8 *sname,
			u16 sname_len, const struct refs_record *times)
{
	struct refs_stream *s = NULL;
	struct timespec ts[2];
	u64 failoff = 0;
	int fd, ret;

	ret = refs_stream_open(c->ns, e, kind, sname, sname_len, &s);
	if (ret) {
		report(c, path, "%s (%d)", refs_tool_errtext(ret), ret);
		return ret;
	}
	ret = clear_name(c, dirfd, name, path, false);
	if (ret) {
		refs_stream_close(s);
		return ret;
	}
	fd = openat(dirfd, name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW |
		    O_CLOEXEC, 0644);
	if (fd < 0) {
		ret = -errno;
		report(c, path, "cannot create: %s", strerror(errno));
		refs_stream_close(s);
		return ret;
	}
	c->write_failed = false;
	ret = copy_stream(c, s, fd, &failoff);
	refs_stream_close(s);
	if (!ret && times) {
		times_of(times, ts);
		if (futimens(fd, ts))
			ret = -errno;
	}
	/* errors a file system reports only at close (review finding 7) */
	if (close(fd) && !ret) {
		ret = -errno;
		c->write_failed = true;
	}
	if (ret) {
		char partial[NAME_BYTES + 16], why[96] = "";
		int kept = -ENOENT;

		snprintf(partial, sizeof(partial), "%s.partial", name);
		if (c->keep_partial)
			kept = keep_partial(dirfd, name, partial);
		if (kept && unlinkat(dirfd, name, 0) && errno != ENOENT) {
			/* the incomplete file is still there: say so (R5) */
			snprintf(why, sizeof(why),
				 ", NOT removed (%s): the file is incomplete",
				 strerror(errno));
		} else if (c->keep_partial) {
			snprintf(why, sizeof(why), kept == -EEXIST ?
				 ", removed (a .partial exists)" : kept ?
				 ", removed (not kept: %s)" : ", kept as .partial",
				 strerror(-kept));
		}
		report(c, path, "offset %" PRIu64 ": %s%s (%d)%s", failoff,
		       c->write_failed ? "cannot be written: " : "",
		       c->write_failed ? strerror(-ret) : refs_tool_errtext(ret),
		       ret, why[0] ? why : ", removed");
	}
	return ret;
}

/* Open (creating if needed) directory @name of @dirfd without following */
static int open_dir(struct ctx *c, int dirfd, const char *name,
		    const char *path)
{
	int fd;

	if (mkdirat(dirfd, name, 0755) && errno != EEXIST) {
		report(c, path, "cannot create directory: %s", strerror(errno));
		return -1;
	}
	fd = openat(dirfd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW |
		    O_CLOEXEC);
	if (fd < 0)
		report(c, path, "cannot open directory in DEST: %s",
		       errno == ELOOP || errno == ENOTDIR ?
		       "a symlink or file is in the way" : strerror(errno));
	return fd;
}

/* DEST/.refs-streams/<path>, created as needed */
static int stream_dir(struct ctx *c, const char *path)
{
	char buf[PATH_MAX_BYTES], *p, *slash;
	int fd = open_dir(c, c->destfd, STREAM_DIR, STREAM_DIR), nfd;

	snprintf(buf, sizeof(buf), "%s", path);
	for (p = buf; fd >= 0 && *p; p = slash + 1) {
		slash = strchr(p, '/');
		if (slash)
			*slash = 0;
		nfd = open_dir(c, fd, p, path);
		close(fd);
		fd = nfd;
		if (!slash)
			break;
	}
	return fd;
}

struct slist {
	struct {
		u8 name[2 * REFS_NS_NAME_MAX];
		u16 len;
	} *s;
	size_t n, max;
	bool snap;		/* collect snapshots instead of streams */
};

static int collect_stream(void *ctx, const struct refs_stream_ent *se)
{
	struct slist *l = ctx;

	if (se->snapshot != l->snap)
		return 0;
	if (l->n == l->max) {
		size_t m = l->max ? 2 * l->max : 8;
		void *p = realloc(l->s, m * sizeof(*l->s));

		if (!p)
			return -ENOMEM;
		l->s = p;
		l->max = m;
	}
	memcpy(l->s[l->n].name, se->name, 2 * se->name_len);
	l->s[l->n].len = se->name_len;
	l->n++;
	return 0;
}

/*
 * --streams: the named streams of @e to DEST/.refs-streams/<path>/, those of
 * a directory to DEST/.refs-streams/<path>/:/ (spec 009 clarification 2: a
 * Windows name never holds ':', so they never meet its children's folders).
 * --snapshots (@snap): a file's stream snapshots to
 * DEST/.refs-streams/<path>/:snapshots/ (spec 014).
 */
static void extract_named(struct ctx *c, const char *path,
			  const struct refs_entry *e, bool snap)
{
	struct slist l = { .snap = snap };
	char name[NAME_BYTES], spath[PATH_MAX_BYTES];
	const char *own = snap ? "/:snapshots" : e->is_dir ? "/:" : "";
	size_t i;
	int ret, fd = -1, pfd;

	ret = refs_stream_list(c->ns, e, collect_stream, &l);
	if (ret)
		report(c, path, "%s: %s (%d)",
		       snap ? "stream snapshots" : "named streams",
		       refs_tool_errtext(ret), ret);
	for (i = 0; i < l.n; i++) {
		if (linux_name(c, path, l.s[i].name, l.s[i].len, name))
			continue;
		if (fd < 0) {
			fd = stream_dir(c, path);
			if (fd >= 0 && *own) {
				pfd = fd;
				fd = open_dir(c, pfd, own + 1, path);
				close(pfd);
			}
		}
		if (fd < 0)
			break;
		snprintf(spath, sizeof(spath), STREAM_DIR "/%s%s%s%s", path, own,
			 *path || *own ? "/" : "", name);
		if (write_stream(c, fd, name, spath, e,
				 snap ? REFS_S_SNAPSHOT : REFS_S_NAMED,
				 l.s[i].name, l.s[i].len, NULL))
			continue;
		if (snap)
			c->n.snapshots++;
		else
			c->n.streams++;
	}
	if (fd >= 0)
		close(fd);
	free(l.s);
}

/* --streams and --snapshots for @e */
static void extract_streams(struct ctx *c, const char *path,
			    const struct refs_entry *e)
{
	if (c->streams)
		extract_named(c, path, e, false);
	if (c->snapshots && !e->is_dir)
		extract_named(c, path, e, true);
}

/*
 * A symlink or junction (F-REC-087) as a Linux symlink, with the target
 * refs_reparse_target() gives (spec 006 FR-023).
 * Return: 1 when @rp is no link (other tags: extract as data), 0 done,
 * negative when reported.
 */
static int make_link(struct ctx *c, int dirfd, const char *name,
		     const char *path, const struct refs_entry *e)
{
	static u8 t16[2 * PATH_MAX_BYTES];
	char disp[PATH_MAX_BYTES * 3], target[PATH_MAX_BYTES * 3];
	struct refs_reparse rp;
	struct timespec ts[2];
	const char *p;
	u32 units, depth = 0;
	size_t k = 0;
	int ret;

	ret = refs_reparse_read(c->ns, e, &rp);
	if (ret) {
		report(c, path, "reparse point: %s (%d)", refs_tool_errtext(ret),
		       ret);
		return ret;
	}
	if (!rp.subst) {
		refs_reparse_free(&rp);
		return 1;
	}
	for (p = path; *p; p++)
		depth += *p == '/';
	ret = refs_reparse_target(&rp, c->drive, depth, t16, PATH_MAX_BYTES,
				  &units);
	refs_reparse_free(&rp);
	if (ret) {
		report(c, path, "link target too long");
		return ret;
	}
	/* the display form doubles backslashes: undo for the target text */
	refs_utf16_to_display(t16, units, disp, sizeof(disp));
	for (p = disp; *p && k < sizeof(target) - 1; p++) {
		if (p[0] == '\\' && p[1] == '\\')
			p++;
		target[k++] = *p;
	}
	target[k] = 0;
	ret = clear_name(c, dirfd, name, path, false);
	if (ret)
		return ret;
	if (symlinkat(target, dirfd, name)) {
		ret = -errno;
		report(c, path, "cannot create symlink: %s", strerror(errno));
		return ret;
	}
	times_of(&e->rec, ts);
	utimensat(dirfd, name, ts, AT_SYMLINK_NOFOLLOW);
	c->n.links++;
	return 0;
}

/* The first name of a hard-linked file, by file ID (FR-020) */
static struct hardlink *hl_find(struct ctx *c, const struct refs_entry *e)
{
	struct refs_file_id id;
	size_t i;

	refs_entry_id(e, &id);
	for (i = 0; i < c->nhl; i++)
		if (c->hl[i].id.number == id.number &&
		    c->hl[i].id.dir == id.dir &&
		    c->hl[i].id.moved == id.moved)
			return &c->hl[i];
	return NULL;
}

static void hl_add(struct ctx *c, const struct refs_entry *e,
		   const char *path)
{
	if (c->nhl == c->maxhl) {
		size_t m = c->maxhl ? 2 * c->maxhl : 64;
		struct hardlink *h = realloc(c->hl, m * sizeof(*h));

		if (!h)
			return;
		c->hl = h;
		c->maxhl = m;
	}
	c->hl[c->nhl].path = strdup(path);
	if (!c->hl[c->nhl].path)
		return;
	refs_entry_id(e, &c->hl[c->nhl].id);
	c->nhl++;
}

/* The directory of @path below DEST, opened without following symlinks */
static int open_beneath(struct ctx *c, const char *path, const char **base)
{
	struct open_how how = {
		.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
		.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
	};
	char dir[PATH_MAX_BYTES];
	const char *slash = strrchr(path, '/');

	*base = slash ? slash + 1 : path;
	snprintf(dir, sizeof(dir), "%.*s", slash ? (int)(slash - path) : 1,
		 slash ? path : ".");
	return syscall(SYS_openat2, c->destfd, dir, &how, sizeof(how));
}

static int link_to_first(struct ctx *c, int dirfd, const char *name,
			 const char *path, const struct hardlink *h)
{
	const char *base;
	int ret, fd;

	ret = clear_name(c, dirfd, name, path, false);
	if (ret)
		return ret;
	fd = open_beneath(c, h->path, &base);
	if (fd < 0 || linkat(fd, base, dirfd, name, 0)) {
		ret = -errno;
		report(c, path, "cannot link to %s: %s",
		       refs_tool_text(h->path), strerror(errno));
	} else {
		c->n.hardlinks++;
	}
	if (fd >= 0)
		close(fd);
	return ret;
}

static void extract_dir(struct ctx *c, int fd, const char *path, u64 dir_id,
			int depth);

/* One entry @e as @name in @dirfd; @path is its path below DEST */
/*
 * --xattrs: every EA of @e as user.refs_ea.<NAME> on @fd (spec 015
 * decision 1); --wsl: owner, group and permission bits from WSL's EAs
 * (decision 2; set-ID and sticky bits not taken over). Failures are
 * reported; the file stays. Linux allows user xattrs only on files and
 * directories, so on a FIFO (@special) the EAs are not written as xattrs:
 * one message, not a failure (--wsl still applies).
 */
static void extract_eas(struct ctx *c, int fd, const char *path,
			const struct refs_entry *e, bool special)
{
	char xn[REFS_EA_XATTR_NAME_MAX + 1];
	struct refs_ea_set set;
	struct refs_ea_wsl w;
	int ret;
	u32 i;

	ret = refs_ea_read(c->ns, e, &set);
	if (ret) {
		report(c, path, "extended attributes: %s (%d)",
		       refs_tool_errtext(ret), ret);
		return;
	}
	if (c->xattrs && special && set.n)
		fprintf(stderr,
			"refs-extract: %s: %u extended attributes not kept as xattrs: Linux allows user xattrs only on files and directories\n",
			refs_tool_text(path), set.n);
	for (i = 0; c->xattrs && !special && i < set.n; i++) {
		if (refs_ea_xattr_name(&set.e[i], REFS_EA_XATTR_USER, xn,
				       sizeof(xn)) < 0)
			continue;
		if (fsetxattr(fd, xn, set.e[i].val, set.e[i].val_len, 0))
			report(c, path, "xattr %s: %s", xn, strerror(errno));
		else
			c->n.eas++;
	}
	refs_ea_wsl(&set, &w);
	refs_ea_free(&set);
	if (!c->wsl)
		return;
	if ((w.have & (REFS_WSL_UID | REFS_WSL_GID)) &&
	    fchown(fd, w.have & REFS_WSL_UID ? w.uid : (uid_t)-1,
		   w.have & REFS_WSL_GID ? w.gid : (gid_t)-1))
		report(c, path, "owner from WSL: %s", strerror(errno));
	if ((w.have & REFS_WSL_MODE) && fchmod(fd, w.mode & 0777))
		report(c, path, "mode from WSL: %s", strerror(errno));
}

/* The EAs of a file just written, by name in @dirfd */
static void extract_file_eas(struct ctx *c, int dirfd, const char *name,
			     const char *path, const struct refs_entry *e)
{
	int fd;

	if (!c->xattrs && !c->wsl)
		return;
	/* O_NONBLOCK: a FIFO opens without a writer */
	fd = openat(dirfd, name, O_RDONLY | O_NONBLOCK | O_NOFOLLOW |
		    O_CLOEXEC);
	if (fd < 0) {
		report(c, path, "extended attributes: %s", strerror(errno));
		return;
	}
	extract_eas(c, fd, path, e,
		    refs_entry_ftype(e) == REFS_FT_FIFO);
	close(fd);
}

/*
 * WSL's symlink (LX_SYMLINK, spec 018 FR-001, F-FEAT-058): a Linux
 * symlink with the UTF-8 target as stored (no rewriting: it is a Linux
 * path already)
 */
static int make_lx_link(struct ctx *c, int dirfd, const char *name,
			const char *path, const struct refs_entry *e)
{
	struct refs_reparse rp;
	struct timespec ts[2];
	const u8 *t;
	char *target;
	u32 len;
	int ret;

	ret = refs_reparse_read(c->ns, e, &rp);
	if (ret) {
		report(c, path, "reparse point: %s (%d)", refs_tool_errtext(ret),
		       ret);
		return ret;
	}
	ret = refs_reparse_lx_target(&rp, &t, &len);
	if (ret) {
		refs_reparse_free(&rp);
		report(c, path, "WSL symlink target: %s (%d)",
		       refs_tool_errtext(ret), ret);
		return ret;
	}
	target = strndup((const char *)t, len);
	refs_reparse_free(&rp);
	if (!target) {
		report(c, path, "%s", strerror(ENOMEM));
		return -ENOMEM;
	}
	ret = clear_name(c, dirfd, name, path, false);
	if (!ret && symlinkat(target, dirfd, name)) {
		ret = -errno;
		report(c, path, "cannot create symlink: %s", strerror(errno));
	}
	free(target);
	if (ret)
		return ret;
	times_of(&e->rec, ts);
	utimensat(dirfd, name, ts, AT_SYMLINK_NOFOLLOW);
	c->n.links++;
	return 0;
}

/* WSL's FIFO (LX_FIFO): mkfifo, its EAs (--xattrs, --wsl), its times */
static int make_fifo(struct ctx *c, int dirfd, const char *name,
		     const char *path, const struct refs_entry *e)
{
	struct timespec ts[2];
	int ret;

	ret = clear_name(c, dirfd, name, path, false);
	if (ret)
		return ret;
	if (mkfifoat(dirfd, name, 0644)) {
		ret = -errno;
		report(c, path, "cannot create FIFO: %s", strerror(errno));
		return ret;
	}
	c->n.fifos++;
	extract_file_eas(c, dirfd, name, path, e);
	times_of(&e->rec, ts);
	utimensat(dirfd, name, ts, AT_SYMLINK_NOFOLLOW);
	return 0;
}

/*
 * WSL's device nodes (LX_CHR, LX_BLK): refs-extract has no option for
 * special files, so they are skipped with a message (spec 018 T013)
 */
static void skip_device(struct ctx *c, const char *path,
			const struct refs_entry *e)
{
	struct refs_ea_set set;
	struct refs_ea_wsl w = {};

	if (!refs_ea_read(c->ns, e, &set)) {
		refs_ea_wsl(&set, &w);
		refs_ea_free(&set);
	}
	if (!refs_ea_wsl_dev_ok(&w)) {
		w.dev_major = 0;
		w.dev_minor = 0;
	}
	fprintf(stderr,
		"refs-extract: %s: a WSL %s device (%u, %u), skipped: no option for device nodes\n",
		refs_tool_text(path),
		refs_entry_ftype(e) == REFS_FT_CHR ? "character" : "block",
		w.dev_major, w.dev_minor);
	c->n.devices++;
}

static void extract_entry(struct ctx *c, int dirfd, const char *name,
			  const char *path, const struct refs_entry *e,
			  int depth)
{
	u32 tag = e->rec.reparse_tag ? e->rec.reparse_tag : e->ref_reparse_tag;
	struct timespec ts[2];
	int fd, ret;

	if (e->rec_err) {
		report(c, path, "record: %s (%d)", refs_tool_errtext(e->rec_err),
		       e->rec_err);
		return;
	}
	/* a socket cannot be recreated: skipped with a message (spec 018) */
	if (refs_entry_ftype(e) == REFS_FT_SOCK) {
		fprintf(stderr, "refs-extract: %s: an AF_UNIX socket, skipped\n",
			refs_tool_text(path));
		c->n.sockets++;
		return;
	}
	/* WSL's types (spec 018 FR-001); a folder with a tag stays one */
	switch (refs_entry_ftype(e)) {
	case REFS_FT_CHR:
	case REFS_FT_BLK:
		skip_device(c, path, e);
		return;
	case REFS_FT_LXLINK:
	case REFS_FT_FIFO:
		ret = refs_entry_ftype(e) == REFS_FT_FIFO ?
		      make_fifo(c, dirfd, name, path, e) :
		      make_lx_link(c, dirfd, name, path, e);
		if (!ret && (c->streams || c->snapshots))
			extract_streams(c, path, e);
		return;
	default:
		break;
	}
	if (tag) {
		ret = make_link(c, dirfd, name, path, e);
		if (ret <= 0) {
			if (!ret && (c->streams || c->snapshots) && !e->is_dir)
				extract_streams(c, path, e);
			return;
		}
	}
	if (e->is_dir) {
		ret = clear_name(c, dirfd, name, path, true);
		if (ret < 0)
			return;
		fd = open_dir(c, dirfd, name, path);
		if (fd < 0)
			return;
		c->n.dirs++;
		extract_dir(c, fd, path, e->dir_id, depth + 1);
		if (c->streams)
			extract_streams(c, path, e);
		if (c->xattrs || c->wsl)
			extract_eas(c, fd, path, e, false);
		times_of(&e->rec, ts);
		futimens(fd, ts);
		close(fd);
		return;
	}
	if (e->rec.link_count > 1) {
		struct hardlink *h = hl_find(c, e);

		if (h) {
			link_to_first(c, dirfd, name, path, h);
			return;
		}
	}
	if (write_stream(c, dirfd, name, path, e, REFS_S_DATA, NULL, 0,
			 &e->rec))
		return;
	c->n.files++;
	extract_file_eas(c, dirfd, name, path, e);
	if (e->rec.link_count > 1)
		hl_add(c, e, path);
	if (c->streams || c->snapshots)
		extract_streams(c, path, e);
}

static int collect_child(void *ctx, const struct refs_entry *e)
{
	struct children *k = ctx;
	struct child *ch;

	if (k->n == k->max) {
		size_t m = k->max ? 2 * k->max : 32;
		struct child *p = realloc(k->c, m * sizeof(*p));

		if (!p)
			return -ENOMEM;
		k->c = p;
		k->max = m;
	}
	ch = &k->c[k->n];
	ch->e = *e;
	ch->name16 = malloc(e->name_len ? 2U * e->name_len : 1);
	if (!ch->name16)
		return -ENOMEM;
	memcpy(ch->name16, e->name, 2U * e->name_len);
	ch->e.name = ch->name16;
	k->n++;
	return 0;
}

/* The children of directory @dir_id into the open directory @fd */
static void extract_dir(struct ctx *c, int fd, const char *path, u64 dir_id,
			int depth)
{
	struct children k = {};
	char name[NAME_BYTES], cpath[PATH_MAX_BYTES];
	size_t i;
	int ret;

	if (depth >= MAX_DEPTH) {
		report(c, path, "deeper than %d levels, not extracted",
		       MAX_DEPTH);
		return;
	}
	if (!visit(c, dir_id)) {
		report(c, path, "directory reached twice, skipped");
		return;
	}
	ret = refs_ns_list(c->ns, dir_id, REFS_NS_INFO, collect_child, &k);
	if (ret)
		report(c, path, "cannot be listed: %s (%d)",
		       refs_tool_errtext(ret), ret);
	for (i = 0; i < k.n; i++) {
		if (linux_name(c, path, k.c[i].e.name, k.c[i].e.name_len, name))
			continue;
		join(cpath, path, name);
		if (strlen(cpath) >= PATH_MAX_BYTES - 1) {
			report(c, cpath, "path too long, not extracted");
			continue;
		}
		extract_entry(c, fd, name, cpath, &k.c[i].e, depth);
	}
	for (i = 0; i < k.n; i++)
		free(k.c[i].name16);
	free(k.c);
}

/*
 * PATH from the root: its directories are created below DEST with their
 * stored names; returns the open parent directory, the entry and its
 * path, or -1 after a message.
 */
static int walk_path(struct ctx *c, const char *arg, struct refs_entry *e,
		     u8 *stored, char *path, char *name)
{
	static u8 p16[2 * PATH_MAX_BYTES];
	static char tmp[PATH_MAX_BYTES];
	char comp[NAME_BYTES];
	const char *s = arg, *slash;
	size_t units, plen = 0;
	int fd = dup(c->destfd), nfd, ret;

	*path = 0;
	*name = 0;
	while (fd >= 0) {
		while (*s == '/')
			s++;
		if (!*s)
			break;
		slash = strchr(s, '/');
		plen = slash ? (size_t)(slash - arg) : strlen(arg);
		/*
		 * "." and ".." would be passed to the host's calls as they are
		 * and leave DEST (review finding 15): not accepted in PATH
		 */
		if ((plen - (s - arg) == 1 && s[0] == '.') ||
		    (plen - (s - arg) == 2 && s[0] == '.' && s[1] == '.')) {
			fprintf(stderr, "refs-extract: %s: %s\n", arg,
				"\".\" and \"..\" are not accepted in PATH");
			close(fd);
			return -1;
		}
		if (refs_utf8_to_utf16(arg, plen, p16, PATH_MAX_BYTES, &units)) {
			fprintf(stderr, "refs-extract: %s: not valid UTF-8 or too long\n",
				arg);
			close(fd);
			return -1;
		}
		ret = refs_ns_resolve(c->ns, p16, units, e, stored);
		if (ret) {
			fprintf(stderr, "refs-extract: %.*s: %s (%d)\n",
				(int)plen, arg, refs_tool_errtext(ret), ret);
			close(fd);
			return -1;
		}
		/*
		 * The stored name, not the given case, screened as every other
		 * stored name: a stored "..", "/" or NUL (matched through a
		 * crafted upcase table) must not reach the host's calls
		 * (review finding 15)
		 */
		if (!e->name) {
			fprintf(stderr, "refs-extract: %.*s: no stored name\n",
				(int)plen, arg);
			close(fd);
			return -1;
		}
		if (linux_name(c, path, e->name, e->name_len, comp)) {
			close(fd);
			return -2;	/* reported and counted by report() */
		}
		if (*name) {		/* the previous one is a directory */
			nfd = open_dir(c, fd, name, path);
			close(fd);
			fd = nfd;
			if (fd < 0)
				return -1;
		}
		memcpy(name, comp, NAME_BYTES);
		join(tmp, path, name);
		memcpy(path, tmp, PATH_MAX_BYTES);
		s = slash ? slash : s + strlen(s);
	}
	if (!*name) {				/* the root */
		ret = refs_ns_resolve(c->ns, p16, 0, e, stored);
		if (ret) {
			fprintf(stderr, "refs-extract: /: %s (%d)\n",
				refs_tool_errtext(ret), ret);
			close(fd);
			return -1;
		}
	}
	return fd;
}

static void summary(const struct ctx *c)
{
	const struct counts *n = &c->n;

	if (c->json) {
		printf("{\"files\":%" PRIu64 ",\"directories\":%" PRIu64
		       ",\"links\":%" PRIu64 ",\"hard_links\":%" PRIu64
		       ",\"streams\":%" PRIu64 ",\"bytes\":%" PRIu64
		       ",\"failed\":%" PRIu64 ",\"names_escaped\":%" PRIu64,
		       n->files, n->dirs, n->links, n->hardlinks, n->streams,
		       n->bytes, n->failed, n->escaped);
		if (c->xattrs)
			printf(",\"eas\":%" PRIu64, n->eas);
		if (c->snapshots)
			printf(",\"snapshots\":%" PRIu64, n->snapshots);
		if (n->sockets)
			printf(",\"sockets_skipped\":%" PRIu64, n->sockets);
		if (n->fifos)
			printf(",\"fifos\":%" PRIu64, n->fifos);
		if (n->devices)
			printf(",\"devices_skipped\":%" PRIu64, n->devices);
		printf("}\n");
		return;
	}
	printf("refs-extract: %" PRIu64 " files, %" PRIu64 " directories, %"
	       PRIu64 " links, %" PRIu64 " hard links, %" PRIu64 " streams, ",
	       n->files, n->dirs, n->links, n->hardlinks, n->streams);
	if (c->snapshots)
		printf("%" PRIu64 " snapshots, ", n->snapshots);
	if (n->fifos)
		printf("%" PRIu64 " FIFOs, ", n->fifos);
	if (n->sockets)
		printf("%" PRIu64 " sockets skipped, ", n->sockets);
	if (n->devices)
		printf("%" PRIu64 " devices skipped, ", n->devices);
	printf("%" PRIu64 " bytes; %" PRIu64 " not copied%s\n", n->bytes,
	       n->failed, n->escaped ? ", some names escaped" : "");
}

int main(int argc, char **argv)
{
	static const struct option lopts[] = {
		{ "streams", no_argument, NULL, 's' },
		{ "driveletter", required_argument, NULL, 'd' },
		{ "force", no_argument, NULL, 'f' },
		{ "keep-partial", no_argument, NULL, 'k' },
		{ "json", no_argument, NULL, 'j' },
		{ "xattrs", no_argument, NULL, 'x' },
		{ "wsl", no_argument, NULL, 'w' },
		{ "snapshots", no_argument, NULL, 'S' },
#ifdef REFS_HAVE_EFS
		{ "pfx", required_argument, NULL, REFS_TOOL_OPT_PFX },
		{ "pfx-pass-file", required_argument, NULL, REFS_TOOL_OPT_PFX_FILE },
		{ "pfx-pass-fd", required_argument, NULL, REFS_TOOL_OPT_PFX_FD },
#endif
		{}
	};
	static u8 stored[2 * REFS_NS_NAME_MAX];
	static char path[PATH_MAX_BYTES], name[NAME_BYTES];
	struct ctx c = { .destfd = -1 };
	struct refs_tool_efs efs = { .pass_fd = -1 };
	struct refs_dev *dev = NULL;
	struct refs_volume *vol = NULL;
	struct refs_entry e;
	const char *dest;
	int opt, ret, fd;

	while ((opt = refs_tool_getopt(&tool, argc, argv, "", lopts)) != -1) {
		ret = refs_tool_efs_opt(&efs, opt, optarg);
		if (ret < 0)
			refs_tool_usage(&tool);
		if (ret)
			continue;
		switch (opt) {
		case 's':
			c.streams = true;
			break;
		case 'S':
			c.snapshots = true;
			break;
		case 'd':
			if (strlen(optarg) > 2 || (optarg[1] && optarg[1] != ':') ||
			    !((optarg[0] | 0x20) >= 'a' && (optarg[0] | 0x20) <= 'z'))
				refs_tool_usage(&tool);
			c.drive = optarg[0] & ~0x20;
			break;
		case 'f':
			c.force = true;
			break;
		case 'k':
			c.keep_partial = true;
			break;
		case 'j':
			c.json = true;
			break;
		case 'x':
			c.xattrs = true;
			break;
		case 'w':
			c.wsl = true;
			break;
		default:
			refs_tool_usage(&tool);
		}
	}
	refs_tool_args(&tool, argc, argv, 3, 3);
	dest = argv[optind + 2];

	if (mkdir(dest, 0755) && errno != EEXIST) {
		fprintf(stderr, "refs-extract: %s: cannot create: %s\n", dest,
			strerror(errno));
		return REFS_EXIT_START;
	}
	c.destfd = open(dest, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
	if (c.destfd < 0) {
		fprintf(stderr, "refs-extract: %s: not a directory: %s\n", dest,
			strerror(errno));
		return REFS_EXIT_START;
	}
	c.buf = malloc(CHUNK);
	if (!c.buf)
		return REFS_EXIT_START;
	if (refs_tool_open(&tool, argv[optind], &dev))
		return REFS_EXIT_START;
	ret = refs_volume_open(dev, &(struct refs_open_opts){
			       .older_ckpt = tool.older_ckpt }, &vol);
	if (!ret && refs_tool_efs_load(&efs, "refs-extract", vol)) {
		refs_volume_close(vol);
		refs_dev_put(dev);
		return REFS_EXIT_START;
	}
	if (!ret)
		ret = refs_ns_open(vol, &c.ns);
	if (ret) {
		fprintf(stderr, "refs-extract: %s: volume cannot be opened: %s (%d)\n",
			argv[optind], refs_tool_errtext(ret), ret);
		refs_volume_close(vol);
		refs_dev_put(dev);
		return REFS_EXIT_START;
	}

	fd = walk_path(&c, argv[optind + 1], &e, stored, path, name);
	if (fd < 0) {
		if (fd != -2)		/* -2: counted already */
			c.n.failed++;
	} else if (!*name) {			/* the whole volume */
		extract_dir(&c, fd, "", e.dir_id, 0);
		if (c.streams)
			extract_streams(&c, "", &e);
		close(fd);
	} else {
		e.rec_err = e.rec_err ? e.rec_err : 0;
		extract_entry(&c, fd, name, path, &e, 0);
		close(fd);
	}
	summary(&c);

	refs_ns_close(c.ns);
	refs_volume_close(vol);
	refs_dev_put(dev);
	refs_tool_efs_free(&efs);
	close(c.destfd);
	free(c.buf);
	refs_idset_free(&c.visited);
	while (c.nhl)
		free(c.hl[--c.nhl].path);
	free(c.hl);
	return c.n.failed ? REFS_EXIT_SOME : REFS_EXIT_OK;
}
