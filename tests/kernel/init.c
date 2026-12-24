// SPDX-License-Identifier: GPL-2.0-only
/*
 * init.c - the static init of the kernel test VMs (spec 008 T005, T006).
 * Mounts proc, sys and devtmpfs; every disk QEMU attached (read-only,
 * /dev/vda on) is mounted (its ReFS partition, or the whole disk) with
 * driveletter=D and walked: one JSON line per entry on the output disk
 * (serial "out"; run.sh reads it back) for listing-check.py, named by
 * the disk's serial
 * (run.sh: img<N>): attributes, every file's SHA-256 (or the read
 * error), its holes from SEEK_DATA/SEEK_HOLE (which must read as zeros)
 * and every link's target (T008). The first ReFS disk also gets the
 * mount checks; the
 * disk with serial "zero" must be refused. One line per check on the
 * console:
 * "REFS-TEST: ok NAME" or "REFS-TEST: FAIL NAME: detail"; then the VM
 * ends (reboot with QEMU's -no-reboot). Disks with a serial starting
 * "hostile" (fault-injected builder volumes, spec 008 T011) are mounted
 * where they mount and walked; any error is fine, a crash or hang is not.
 * Disks with a serial starting "bench-refs" or "bench-ntfs3" (spec 012
 * T003) are not walked for a listing but timed, one after the other,
 * after the walkers: mount, a tree walk with stat, listing the largest
 * directory, sequential reads of every file, 4 KiB random reads, memory
 * used; cold (caches dropped before each workload) and warm, three runs;
 * one JSON record per run and state on the output disk. The KUnit suites built into the
 * kernel have already run during boot. Built with gcc -static; no
 * busybox (owner decision). Storage Spaces (spec 020): with /spaces.txt,
 * each space is set up through dm-sspaces and walked like a disk (see
 * walk_spaces()).
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <ftw.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sched.h>
#include <signal.h>
#include <dirent.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <stdbool.h>
#include <time.h>
#include <unistd.h>
#include <linux/dm-ioctl.h>
#include <linux/fanotify.h>
#include <linux/fiemap.h>
#include <sys/fanotify.h>

#include "refs_sha256.h"

#define REFS_MAGIC	0x52654653
#define CHUNK		(1 << 20)
/* <linux/fs.h> clashes with <sys/mount.h>: the two values (uapi) */
#ifndef FS_IOC_GETFLAGS
#define FS_IOC_GETFLAGS	_IOR('f', 1, long)
#endif
#ifndef FS_IOC_FIEMAP
#define FS_IOC_FIEMAP	_IOWR('f', 11, struct fiemap)
#endif
#ifndef FS_IOC_GETFSLABEL
#define FS_IOC_GETFSLABEL	_IOR(0x94, 49, char[256])
#endif
struct refs_fsuuid2 {			/* <linux/fs.h> struct fsuuid2 */
	__u8 len;
	__u8 uuid[16];
};
#ifndef FS_IOC_GETFSUUID
#define FS_IOC_GETFSUUID	_IOR(0x15, 0, struct refs_fsuuid2)
#endif

static int fails;

static void check(const char *name, int ok, const char *detail)
{
	printf("REFS-TEST: %s %s%s%s\n", ok ? "ok" : "FAIL", name,
	       ok ? "" : ": ", ok ? "" : detail);
	fails += !ok;
}

/* The /proc/mounts line of @dir, or "" */
static const char *mount_line(const char *dir)
{
	static char line[1024];
	char pat[128];
	FILE *f = fopen("/proc/mounts", "r");

	snprintf(pat, sizeof(pat), " %s ", dir);
	line[0] = 0;
	while (f && fgets(line, sizeof(line), f))
		if (strstr(line, pat))
			break;
		else
			line[0] = 0;
	if (f)
		fclose(f);
	return line;
}

/* One mount with @opts: is the stream folder @dir there, the line has @show */
static void option_check(const char *dev, const char *opts, const char *dir,
			 const char *show)
{
	char name[96], path[64];
	int r = mount(dev, "/mnt", "refs", MS_RDONLY, opts);
	const char *l;

	snprintf(name, sizeof(name), "mount with %s", opts);
	check(name, r == 0, strerror(errno));
	if (r)
		return;
	l = mount_line("/mnt");
	snprintf(path, sizeof(path), "/mnt/%s", dir ? dir : ".refs-streams");
	if (dir) {
		char upper[64];
		size_t i;

		/*
		 * review finding 20: a wrong-case lookup first must not hide
		 * the folder (no negative dentry equal to its name)
		 */
		for (i = 0; path[i] && i + 1 < sizeof(upper); i++)
			upper[i] = i >= 5 ? toupper((unsigned char)path[i]) :
					    path[i];
		upper[i] = 0;
		access(upper, F_OK);
	}
	snprintf(name, sizeof(name), "%s: stream folder %s", opts,
		 dir ? "shown" : "not shown");
	check(name, (access(path, F_OK) == 0) == !!dir, path);
	if (dir && strcmp(dir, ".refs-streams"))
		check("default folder name not shown",
		      access("/mnt/.refs-streams", F_OK) != 0, "shown");
	snprintf(name, sizeof(name), "%s: options shown", opts);
	check(name, !show || strstr(l, show), l);
	umount("/mnt");
}

/*
 * 1.6, spec 091: checkpoint=older mounts and is shown, or is refused:
 * EOPNOTSUPP on ReFS 1.x and the versions without F-CKPT-049, ENOENT when
 * the volume has no older copy (one valid copy or both with the same
 * clock, spec 023 story 2; the tools say "not found" there too);
 * checkpoint=bogus is refused
 */
static void ckpt_checks(const char *dev)
{
	int r = mount(dev, "/mnt", "refs", MS_RDONLY, "checkpoint=older");

	if (r) {
		check("checkpoint=older: mounted or refused (not supported, no older copy)",
		      errno == EOPNOTSUPP || errno == ENOENT, strerror(errno));
	} else {
		check("checkpoint=older: shown",
		      strstr(mount_line("/mnt"), "checkpoint=older") != NULL,
		      mount_line("/mnt"));
		DIR *dp = opendir("/mnt");

		check("checkpoint=older: root lists", dp != NULL,
		      strerror(errno));
		if (dp)
			closedir(dp);
		umount("/mnt");
	}
	r = mount(dev, "/mnt", "refs", MS_RDONLY, "checkpoint=bogus");
	check("checkpoint=bogus refused", r == -1, "accepted");
	if (!r)
		umount("/mnt");
}

/*
 * 1.6, spec 092: an idmapped bind mount (a user namespace mapping 0 to
 * 1000) shows the volume's owner 0 as 1000; the plain mount keeps 0. With
 * umask=077 (the root folder 0700) a process of uid 1000 may enter the
 * idmapped mount and not the plain one.
 */
/* uid 1000 enters the idmapped root (0700, mapped owner) only */
static void idmap_access(void)
{
	pid_t pid;
	int st;

	fflush(stdout);
	pid = fork();
	if (!pid) {
		if (setgid(1000) || setuid(1000))
			_exit(3);
		if (access("/mnt-idmap", R_OK | X_OK))
			_exit(1);
		if (!access("/mnt", X_OK) || errno != EACCES)
			_exit(2);
		_exit(0);
	}
	st = -1;
	if (pid > 0)
		waitpid(pid, &st, 0);
	check("idmap: uid 1000 enters the idmapped mount only",
	      WIFEXITED(st) && WEXITSTATUS(st) == 0,
	      !WIFEXITED(st) ? "child failed" : WEXITSTATUS(st) == 1 ?
	      "no access through the idmapped mount" : WEXITSTATUS(st) == 2 ?
	      "access to the plain mount" : "setuid failed");
}

static void idmap_check(const char *dev)
{
	struct mount_attr {
		__u64 attr_set, attr_clr, propagation, userns_fd;
	} attr = {};
	int pfd[2], tree = -1, ns = -1, r;
	char path[64];
	struct stat st;
	pid_t pid;

	/* a kernel without user namespaces (a restore-VM kernel) */
	if (access("/proc/self/ns/user", F_OK)) {
		printf("REFS-INFO: idmap: skipped, the kernel has no user namespaces\n");
		return;
	}
	if (mount(dev, "/mnt", "refs", MS_RDONLY, "umask=077")) {
		check("idmap: mount", 0, strerror(errno));
		return;
	}
	mkdir("/mnt-idmap", 0755);
	if (pipe(pfd)) {
		check("idmap: pipe", 0, strerror(errno));
		goto out;
	}
	pid = fork();
	if (!pid) {		/* holds the namespace until the pipe closes */
		char c;

		close(pfd[1]);
		if (unshare(CLONE_NEWUSER))
			_exit(1);
		if (read(pfd[0], &c, 1) < 0)
			_exit(1);
		_exit(0);
	}
	close(pfd[0]);
	usleep(200000);
	snprintf(path, sizeof(path), "/proc/%d/uid_map", (int)pid);
	r = open(path, O_WRONLY);
	if (r < 0 || write(r, "0 1000 1", 8) != 8)
		check("idmap: uid_map", 0, strerror(errno));
	if (r >= 0)
		close(r);
	snprintf(path, sizeof(path), "/proc/%d/gid_map", (int)pid);
	r = open(path, O_WRONLY);
	if (r < 0 || write(r, "0 1000 1", 8) != 8)
		check("idmap: gid_map", 0, strerror(errno));
	if (r >= 0)
		close(r);
	snprintf(path, sizeof(path), "/proc/%d/ns/user", (int)pid);
	ns = open(path, O_RDONLY);
	tree = syscall(SYS_open_tree, AT_FDCWD, "/mnt", 1 /* OPEN_TREE_CLONE */ |
		       O_CLOEXEC);
	attr.attr_set = 0x00100000;	/* MOUNT_ATTR_IDMAP */
	attr.userns_fd = ns;
	r = ns < 0 || tree < 0 ? -1 :
	    syscall(SYS_mount_setattr, tree, "", 0x1000 /* AT_EMPTY_PATH */,
		    &attr, sizeof(attr));
	check("idmap: mount_setattr MOUNT_ATTR_IDMAP", r == 0, strerror(errno));
	if (!r) {
		r = syscall(SYS_move_mount, tree, "", AT_FDCWD, "/mnt-idmap",
			    0x4 /* MOVE_MOUNT_F_EMPTY_PATH */);
		check("idmap: move_mount", r == 0, strerror(errno));
		/*
		 * the open_tree() file holds the mount: closed before the
		 * umount, or that fails with EBUSY and the volume stays
		 * mounted (the module cannot be unloaded)
		 */
		close(tree);
		tree = -1;
		if (!r) {
			check("idmap: owner mapped",
			      stat("/mnt-idmap", &st) == 0 && st.st_uid == 1000 &&
			      st.st_gid == 1000, "owner not 1000:1000");
			check("idmap: plain mount unchanged",
			      stat("/mnt", &st) == 0 && st.st_uid == 0, "owner");
			idmap_access();
			check("idmap: umount", umount("/mnt-idmap") == 0,
			      strerror(errno));
		}
	}
	close(pfd[1]);
	waitpid(pid, NULL, 0);
out:
	if (tree >= 0)
		close(tree);
	if (ns >= 0)
		close(ns);
	umount("/mnt");
}

/* Spec 009: streams=, streamdir=, nocsum */
static void option_checks(const char *dev)
{
	int r;

	option_check(dev, "streams=none", NULL, "streams=none");
	option_check(dev, "streams=xattr", NULL, "streams=xattr");
	option_check(dev, "streamdir=.alt-streams,nocsum", ".alt-streams",
		     "nocsum,streamdir=.alt-streams");
	r = mount(dev, "/mnt", "refs", MS_RDONLY, "streams=bogus");
	check("streams=bogus refused", r == -1, "accepted");
	if (!r)
		umount("/mnt");
	r = mount(dev, "/mnt", "refs", MS_RDONLY, "streamdir=:");
	check("streamdir=: refused", r == -1, "accepted");
	if (!r)
		umount("/mnt");
	/* unverified= is gone (CRC-64 units verified, owner 2026-11-23) */
	r = mount(dev, "/mnt", "refs", MS_RDONLY, "unverified=crc64");
	check("unverified=crc64 refused", r == -1, "accepted");
	if (!r)
		umount("/mnt");
	ckpt_checks(dev);
	idmap_check(dev);
}

static void mount_checks(const char *dev)
{
	struct statfs sf;
	const char *l;
	char err[160];
	int r;

	mkdir("/mnt", 0755);
	r = mount(dev, "/mnt", "refs", 0, NULL);
	snprintf(err, sizeof(err), "%s", strerror(errno));
	check("mount", r == 0, err);
	if (r)
		return;
	l = mount_line("/mnt");
	printf("REFS-INFO: %s", l);
	check("mounted read-only", strstr(l, " refs ro,") != NULL, l);
	check("statfs", statfs("/mnt", &sf) == 0 && sf.f_type == REFS_MAGIC &&
	      sf.f_blocks > 0, "f_type or f_blocks");
	/*
	 * EROFS from the driver; on a read-only device (the test disks)
	 * the VFS refuses first with EACCES. Either way: refused.
	 */
	r = mount(NULL, "/mnt", NULL, MS_REMOUNT, NULL);
	check("remount rw refused",
	      r == -1 && (errno == EROFS || errno == EACCES),
	      r ? strerror(errno) : "remount rw succeeded");
	check("still read-only", strstr(mount_line("/mnt"), " refs ro,") != NULL,
	      mount_line("/mnt"));
	/* a remount with options (libmount repeats fstab's): checked, kept */
	r = mount(NULL, "/mnt", NULL, MS_REMOUNT | MS_RDONLY,
		  "uid=0,driveletter=d,streams=xattr");
	check("remount with options", r == 0, strerror(errno));
	r = mount(NULL, "/mnt", NULL, MS_REMOUNT | MS_RDONLY, "streams=bogus");
	check("remount with a bad option refused", r == -1, "accepted");
	check("umount", umount("/mnt") == 0, strerror(errno));

	r = mount(dev, "/mnt", "refs", MS_RDONLY,
		  "uid=1000,gid=1001,umask=027,driveletter=d");
	snprintf(err, sizeof(err), "%s", strerror(errno));
	check("mount with options", r == 0, err);
	if (!r) {
		l = mount_line("/mnt");
		printf("REFS-INFO: %s", l);
		check("options shown", strstr(l, "uid=1000") && strstr(l, "gid=1001") &&
		      strstr(l, "fmask=0027") && strstr(l, "dmask=0027") &&
		      strstr(l, "driveletter=D"), l);
		umount("/mnt");
	}
	r = mount(dev, "/mnt", "refs", 0, "driveletter=12");
	check("bad option refused", r == -1, "accepted");
	if (!r)
		umount("/mnt");
	option_checks(dev);
}

/* The serial QEMU gave disk @d (run.sh: img<N> or zero), or the name */
static void disk_serial(const char *d, char *out, size_t size)
{
	char path[64];
	FILE *f;

	snprintf(path, sizeof(path), "/sys/block/%s/serial", d);
	f = fopen(path, "r");
	if (!f || !fgets(out, size, f) || !out[0])
		snprintf(out, size, "%s", d);
	out[strcspn(out, "\n ")] = 0;
	if (f)
		fclose(f);
}

static FILE *listing;
static const char *walk_disk;
static size_t walk_root;

static void json_str(FILE *f, const char *s)
{
	fputc('"', f);
	for (; *s; s++) {
		unsigned char c = *s;

		if (c == '"' || c == '\\')
			fprintf(f, "\\%c", c);
		else if (c < 0x20)
			fprintf(f, "\\u%04x", c);
		else
			fputc(c, f);
	}
	fputc('"', f);
}

/* seconds and nanoseconds apart: 1601 does not fit in 64-bit ns */
static void ts(FILE *f, const char *name, struct statx_timestamp t)
{
	fprintf(f, ",\"%s\":[%lld,%u]", name, (long long)t.tv_sec, t.tv_nsec);
}

/* Entries walked so far, shared with the watchdog */
static volatile unsigned long *progress;

static char chunk[CHUNK];

/* Every byte of @fd from @off for @len is zero; -1 on a read error */
static int all_zero(int fd, off_t off, off_t len)
{
	while (len > 0) {
		ssize_t n = pread(fd, chunk, len < CHUNK ? len : CHUNK, off);
		ssize_t i;

		if (n <= 0)
			return -1;
		for (i = 0; i < n; i++)
			if (chunk[i])
				return 0;
		off += n;
		len -= n;
		(*progress)++;
	}
	return 1;
}

/*
 * The file's content: "sha256" (or "read_errno"), then "hole_bytes"
 * from the SEEK_DATA/SEEK_HOLE walk and "hole_nonzero" when a hole does
 * not read as zeros (or "seek_errno").
 */
static void file_content(const char *path, off_t size)
{
	struct refs_sha256 c;
	off_t pos = 0, hole_bytes = 0;
	int fd, nonzero = 0;
	char hex[65];
	u8 dig[32];
	ssize_t n;

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		fprintf(listing, ",\"read_errno\":%d", errno);
		return;
	}
	refs_sha256_init(&c);
	while ((n = read(fd, chunk, CHUNK)) > 0) {
		refs_sha256_update(&c, chunk, n);
		(*progress)++;
	}
	if (n < 0) {
		fprintf(listing, ",\"read_errno\":%d", errno);
		close(fd);
		return;
	}
	refs_sha256_final(&c, dig);
	refs_sha256_hex(dig, hex);
	fprintf(listing, ",\"sha256\":\"%s\"", hex);
	while (pos < size) {
		off_t h = lseek(fd, pos, SEEK_HOLE), d;
		int z;

		if (h < 0) {
			fprintf(listing, ",\"seek_errno\":%d", errno);
			close(fd);
			return;
		}
		if (h >= size)
			break;
		d = lseek(fd, h, SEEK_DATA);
		if (d < 0 && errno != ENXIO) {
			fprintf(listing, ",\"seek_errno\":%d", errno);
			close(fd);
			return;
		}
		if (d < 0)
			d = size;
		if (d <= h) {
			fprintf(listing, ",\"seek_errno\":-1");
			close(fd);
			return;
		}
		z = all_zero(fd, h, d - h);
		nonzero |= z != 1;
		hole_bytes += d - h;
		pos = d;
	}
	fprintf(listing, ",\"hole_bytes\":%lld", (long long)hole_bytes);
	if (nonzero)
		fputs(",\"hole_nonzero\":1", listing);
	close(fd);
}

/*
 * The watchdog: no new entry for 30 s is a hang; every task's stack goes
 * to the console (sysrq t) and the check fails. A killable or
 * interruptible wait escapes the kernel's hung-task detector.
 */
static pid_t watchdog(void)
{
	unsigned long last = (unsigned long)-1;
	pid_t pid = fork();
	int fd;

	if (pid)
		return pid;
	for (;;) {
		sleep(30);
		if (*progress != last) {
			last = *progress;
			continue;
		}
		check("progress", 0, "no new entry for 30 s, task stacks follow");
		fflush(stdout);
		fd = open("/proc/sysrq-trigger", O_WRONLY);
		if (fd >= 0) {
			if (write(fd, "t", 1) < 0)
				perror("sysrq");
			close(fd);
		}
		sleep(5);
		sync();
		reboot(RB_AUTOBOOT);
	}
}

static void hex(FILE *f, const unsigned char *p, ssize_t n)
{
	ssize_t i;

	for (i = 0; i < n; i++)
		fprintf(f, "%02x", p[i]);
}

/*
 * The entry's xattrs (spec 009): "xattrs" maps every listed name to the
 * SHA-256 of its value; "attrib" holds system.dos_attrib, ntfs_attrib and
 * ntfs_attrib_be in hex (not listed, asked for by name), null if absent
 */
static void xattrs(const char *path)
{
	static const char * const attr[] = {
		"system.dos_attrib", "system.ntfs_attrib", "system.ntfs_attrib_be",
	};
	static char names[65536];
	ssize_t n = llistxattr(path, names, sizeof(names)), i, v;
	struct refs_sha256 c;
	char hx[65];
	u8 dig[32];
	int k;

	fputs(",\"xattrs\":{", listing);
	for (i = 0; n > 0 && i < n; i += strlen(names + i) + 1) {
		v = lgetxattr(path, names + i, chunk, CHUNK);
		fprintf(listing, "%s", i ? "," : "");
		json_str(listing, names + i);
		if (v < 0) {
			fprintf(listing, ":%d", errno);
			continue;
		}
		refs_sha256_init(&c);
		refs_sha256_update(&c, chunk, v);
		refs_sha256_final(&c, dig);
		refs_sha256_hex(dig, hx);
		fprintf(listing, ":\"%s\"", hx);
	}
	fputs("},\"attrib\":[", listing);
	for (k = 0; k < 3; k++) {
		v = lgetxattr(path, attr[k], chunk, 4);
		fputs(k ? "," : "", listing);
		if (v < 0) {
			fputs("null", listing);
		} else {
			fputc('"', listing);
			hex(listing, (unsigned char *)chunk, v);
			fputc('"', listing);
		}
	}
	fputc(']', listing);
	/* 1.6, spec 096: the Windows security descriptor, as SHA-256 */
	v = lgetxattr(path, "system.ntfs_security", chunk, CHUNK);
	if (v < 0) {
		fprintf(listing, ",\"sd\":%d", -errno);
	} else {
		refs_sha256_init(&c);
		refs_sha256_update(&c, chunk, v);
		refs_sha256_final(&c, dig);
		refs_sha256_hex(dig, hx);
		fprintf(listing, ",\"sd\":\"%s\"", hx);
	}
}

/*
 * 1.6, spec 090: the file's flags (lsattr), a FIEMAP summary and the two
 * marker xattrs, compared on the host (listing-check.py)
 */
#define FM_EXT	256

static void markers(const char *path)
{
	static char fbuf[sizeof(struct fiemap) +
			 FM_EXT * sizeof(struct fiemap_extent)];
	struct fiemap *fm = (struct fiemap *)fbuf;
	unsigned long long ext = 0, enc = 0, shr = 0, inl = 0, start = 0;
	static const char * const mx[] = { "system.refs_compressed",
					   "system.refs_shared" };
	int fd = open(path, O_RDONLY | O_NOFOLLOW), fl = 0, last = 0, k;
	unsigned int i;
	char v[32];
	ssize_t n;

	if (fd < 0) {
		fprintf(listing, ",\"markers_errno\":%d", errno);
		return;
	}
	if (ioctl(fd, FS_IOC_GETFLAGS, &fl))
		fprintf(listing, ",\"flags_errno\":%d", errno);
	else
		fprintf(listing, ",\"flags\":%d", fl);
	while (!last) {
		memset(fm, 0, sizeof(*fm));
		fm->fm_start = start;
		fm->fm_length = ~0ULL;
		fm->fm_extent_count = FM_EXT;
		if (ioctl(fd, FS_IOC_FIEMAP, fm)) {
			fprintf(listing, ",\"fiemap_errno\":%d", errno);
			break;
		}
		if (!fm->fm_mapped_extents)
			break;
		for (i = 0; i < fm->fm_mapped_extents; i++) {
			const struct fiemap_extent *e = &fm->fm_extents[i];

			ext++;
			if (e->fe_flags & FIEMAP_EXTENT_ENCODED)
				enc += e->fe_length;
			if (e->fe_flags & FIEMAP_EXTENT_SHARED)
				shr += e->fe_length;
			if (e->fe_flags & FIEMAP_EXTENT_DATA_INLINE)
				inl += e->fe_length;
			if (e->fe_flags & FIEMAP_EXTENT_LAST)
				last = 1;
			start = e->fe_logical + e->fe_length;
		}
	}
	fprintf(listing, ",\"fiemap\":{\"extents\":%llu,\"encoded\":%llu,"
		"\"shared\":%llu,\"inline\":%llu}", ext, enc, shr, inl);
	close(fd);
	for (k = 0; k < 2; k++) {
		n = lgetxattr(path, mx[k], v, sizeof(v) - 1);
		fprintf(listing, ",\"%s\":", k ? "x_shared" : "x_compressed");
		if (n < 0) {
			fprintf(listing, "%d", -errno);
		} else {
			v[n] = 0;
			fprintf(listing, "\"%s\"", v);
		}
	}
}

/*
 * 1.6, spec 094: every entry's file handle opens the same inode at once
 * ("fh"), and a sample of them again after the caches were dropped
 * ("cold" lines after the walk): the NFS export path without nfsd
 */
#define FH_SAMPLE	2000

static void drop_caches(void);

static int walk_mfd = -1;
static struct {
	struct file_handle *h;
	unsigned long long ino;
	char type;
	char *path;
} fh_keep[FH_SAMPLE];
static unsigned int fh_n;

static void handle(const char *path, unsigned long long ino, char type)
{
	struct file_handle *h = malloc(sizeof(*h) + MAX_HANDLE_SZ);
	struct stat st;
	int mid, fd;

	if (!h)
		return;
	h->handle_bytes = MAX_HANDLE_SZ;
	if (name_to_handle_at(AT_FDCWD, path, h, &mid, 0)) {
		fprintf(listing, ",\"fh\":%d", -errno);
		free(h);
		return;
	}
	fd = open_by_handle_at(walk_mfd, h, O_PATH | O_NOFOLLOW);
	if (fd < 0) {
		fprintf(listing, ",\"fh\":%d", -errno);
		free(h);
		return;
	}
	fprintf(listing, ",\"fh\":%d",
		fstat(fd, &st) ? -errno : st.st_ino == ino ? 0 : -1);
	close(fd);
	if (fh_n < FH_SAMPLE) {
		fh_keep[fh_n].h = h;
		fh_keep[fh_n].ino = ino;
		fh_keep[fh_n].type = type;
		fh_keep[fh_n].path = strdup(path + walk_root + 1);
		fh_n++;
	} else {
		free(h);
	}
}

/* The kept handles after drop_caches: one JSON line each */
static void handles_cold(void)
{
	struct stat st;
	unsigned int i;
	int fd, r;

	drop_caches();
	for (i = 0; i < fh_n; i++) {
		fd = open_by_handle_at(walk_mfd, fh_keep[i].h,
				       O_PATH | O_NOFOLLOW);
		r = fd < 0 ? -errno : fstat(fd, &st) ? -errno :
		    st.st_ino == fh_keep[i].ino ? 0 : -1;
		if (fd >= 0)
			close(fd);
		fprintf(listing, "{\"disk\":\"%s\",\"cold\":", walk_disk);
		json_str(listing, fh_keep[i].path ? fh_keep[i].path : "");
		fprintf(listing, ",\"type\":\"%c\",\"fh\":%d}\n",
			fh_keep[i].type, r);
		free(fh_keep[i].h);
		free(fh_keep[i].path);
	}
	fh_n = 0;
}

/*
 * 1.6, spec 093: FAN_FS_ERROR events of the walked mount, one JSON line
 * per disk; damaged copies must have some, clean disks none
 */
static int fan_open(const char *mnt)
{
	int fd = fanotify_init(FAN_CLASS_NOTIF | FAN_REPORT_FID | FAN_NONBLOCK,
			       O_RDONLY);
	int err;

	if (fd < 0)
		return -errno;
	if (fanotify_mark(fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM, FAN_FS_ERROR,
			  AT_FDCWD, mnt)) {
		err = -errno;
		close(fd);
		return err;
	}
	return fd;
}

/* 1.6, spec 095: the label and UUID of the walked mount, one JSON line */
static void volinfo_report(void)
{
	struct refs_fsuuid2 u = { .len = 0 };
	char label[256] = "";
	int i;

	fprintf(listing, "{\"disk\":\"%s\",\"label\":", walk_disk);
	if (ioctl(walk_mfd, FS_IOC_GETFSLABEL, label))
		fprintf(listing, "%d", -errno);
	else
		json_str(listing, label);
	fputs(",\"uuid\":", listing);
	if (ioctl(walk_mfd, FS_IOC_GETFSUUID, &u)) {
		fprintf(listing, "%d}\n", -errno);
		return;
	}
	fputc('"', listing);
	for (i = 0; i < u.len && i < 16; i++)
		fprintf(listing, "%02x", u.uuid[i]);
	fputs("\"}\n", listing);
}

static void fan_report(int fd)
{
	static char buf[8192];
	unsigned int events = 0;
	ssize_t n;

	if (fd < 0) {	/* -errno: -ENOSYS on a kernel without fanotify */
		fprintf(listing, "{\"disk\":\"%s\",\"fs_errors\":%d}\n",
			walk_disk, fd);
		return;
	}
	while ((n = read(fd, buf, sizeof(buf))) > 0) {
		struct fanotify_event_metadata *m = (void *)buf;

		for (; FAN_EVENT_OK(m, n); m = FAN_EVENT_NEXT(m, n))
			if (m->mask & FAN_FS_ERROR)
				events++;
	}
	close(fd);
	fprintf(listing, "{\"disk\":\"%s\",\"fs_errors\":%u}\n", walk_disk,
		events);
}

/* Every path walked, for other_case() */
static struct {
	char *path;
	unsigned long long ino;
} *oc_list;
static size_t oc_n, oc_max;

static void other_case_keep(const char *path, unsigned long long ino)
{
	if (!strncmp(path + walk_root, "/.refs-streams", 14))
		return;
	if (oc_n == oc_max) {
		void *l;

		oc_max = oc_max ? 2 * oc_max : 1024;
		l = realloc(oc_list, oc_max * sizeof(*oc_list));
		if (!l) {
			check(walk_disk, 0, "no memory for the names");
			_exit(1);
		}
		oc_list = l;
	}
	oc_list[oc_n].path = strdup(path);
	oc_list[oc_n++].ino = ino;
}

static int walk_one(const char *path, const struct stat *st, int flag,
		    struct FTW *ftw)
{
	struct statx sx;
	char type;

	(void)st;
	(void)flag;
	(void)ftw;
	(*progress)++;
	if (strlen(path) <= walk_root)
		return 0;		/* the root itself */
	if (statx(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW,
		  STATX_BASIC_STATS | STATX_BTIME, &sx)) {
		fprintf(listing, "{\"disk\":\"%s\",\"path\":", walk_disk);
		json_str(listing, path + walk_root + 1);
		fprintf(listing, ",\"error\":%d}\n", errno);
		return 0;
	}
	type = S_ISDIR(sx.stx_mode) ? 'd' : S_ISLNK(sx.stx_mode) ? 'l' :
	       S_ISREG(sx.stx_mode) ? 'f' : 'o';
	fprintf(listing, "{\"disk\":\"%s\",\"path\":", walk_disk);
	json_str(listing, path + walk_root + 1);
	fprintf(listing, ",\"type\":\"%c\",\"size\":%llu,\"nlink\":%u,\"ino\":%llu,"
		"\"mode\":%u,\"uid\":%u,\"gid\":%u,\"has_btime\":%d", type,
		(unsigned long long)sx.stx_size, sx.stx_nlink,
		(unsigned long long)sx.stx_ino, sx.stx_mode & 07777,
		sx.stx_uid, sx.stx_gid, !!(sx.stx_mask & STATX_BTIME));
	ts(listing, "mtime", sx.stx_mtime);
	ts(listing, "atime", sx.stx_atime);
	ts(listing, "ctime", sx.stx_ctime);
	ts(listing, "btime", sx.stx_btime);
	xattrs(path);
	handle(path, sx.stx_ino, type);
	other_case_keep(path, sx.stx_ino);
	if (type == 'f') {
		markers(path);
		file_content(path, sx.stx_size);
	} else if (type == 'l') {
		static char target[4097];
		ssize_t n = readlink(path, target, sizeof(target) - 1);

		if (n < 0) {
			fprintf(listing, ",\"link_errno\":%d", errno);
		} else {
			target[n] = 0;
			fputs(",\"target\":", listing);
			json_str(listing, target);
		}
	}
	fputs("}\n", listing);
	return 0;
}

/*
 * Mount disk @d (its partitions first, then the whole disk) at @mnt; a disk
 * whose serial ends in "nocsum" with that option (spec 009 FR-041), one
 * whose serial ends in "wsl" with that option (spec 015 T004), one whose
 * serial ends in "older" with checkpoint=older (1.6, spec 091)
 */
static int mount_disk(const char *d, char *dev, size_t size, const char *mnt)
{
	char serial[64];
	const char *opts;
	int i;

	disk_serial(d, serial, sizeof(serial));
	opts = strstr(serial, "nocsum") ? "driveletter=D,nocsum" :
	       strstr(serial, "wsl") ? "driveletter=D,wsl" :
	       strstr(serial, "older") ? "driveletter=D,checkpoint=older" :
	       "driveletter=D";
	for (i = 1; i <= 8; i++) {
		snprintf(dev, size, "/dev/%s%d", d, i);
		if (access(dev, F_OK) == 0 &&
		    !mount(dev, mnt, "refs", MS_RDONLY, opts))
			return 0;
	}
	snprintf(dev, size, "/dev/%s", d);
	return mount(dev, mnt, "refs", MS_RDONLY, opts);
}

/* A fault-injected volume: mount if it mounts, walk, unmount */
static void hostile_disk(const char *d, const char *serial)
{
	char dev[32], mnt[32];

	snprintf(mnt, sizeof(mnt), "/mnt-%s", d);
	mkdir(mnt, 0755);
	if (mount_disk(d, dev, sizeof(dev), mnt)) {
		printf("REFS-INFO: %s refused (%s)\n", serial, strerror(errno));
		return;
	}
	printf("REFS-INFO: %s mounted from %s\n", serial, dev);
	walk_disk = serial;
	walk_root = strlen(mnt);
	nftw(mnt, walk_one, 64, FTW_PHYS);	/* errors are expected */
	check(serial, umount(mnt) == 0, strerror(errno));
}

/* The benchmark (spec 012 T003) */
#define BENCH_RUNS	3
#define BENCH_RAND	4096	/* 4 KiB random reads per run */
#define BENCH_MAXFILES	200000

static struct {
	char **path;
	off_t *size;
	size_t n;
	char bigdir[512];
	size_t bigdir_n;
	unsigned long long entries;
} bf;

static double now_ms(void)
{
	struct timespec t;

	clock_gettime(CLOCK_MONOTONIC, &t);
	return t.tv_sec * 1e3 + t.tv_nsec / 1e6;
}

static void drop_caches(void)
{
	int fd = open("/proc/sys/vm/drop_caches", O_WRONLY);

	sync();
	if (fd >= 0) {
		if (write(fd, "3", 1) != 1)
			printf("REFS-INFO: drop_caches failed\n");
		close(fd);
	}
}

/*
 * Memory in kB (/proc/meminfo): in use (total minus free), the kernel's
 * slab caches (inodes, dentries, the driver's own allocations) and the
 * page cache. The total alone was too noisy to compare (spec 012 T003);
 * slab and page cache say what a file system holds.
 */
struct bench_mem {
	long used;
	long slab;
	long cached;
};

static struct bench_mem mem_now(void)
{
	char line[128];
	long total = 0, free_kb = 0, v;
	struct bench_mem m = {};
	FILE *f = fopen("/proc/meminfo", "r");

	while (f && fgets(line, sizeof(line), f)) {
		if (sscanf(line, "MemTotal: %ld", &v) == 1)
			total = v;
		else if (sscanf(line, "MemFree: %ld", &v) == 1)
			free_kb = v;
		else if (sscanf(line, "Slab: %ld", &v) == 1)
			m.slab = v;
		else if (sscanf(line, "Cached: %ld", &v) == 1)
			m.cached = v;
	}
	if (f)
		fclose(f);
	m.used = total - free_kb;
	return m;
}

/* Discovery (untimed): every regular file, the largest directory */
static int bench_find(const char *path, const struct stat *st, int flag,
		      struct FTW *ftw)
{
	(*progress)++;
	if (flag == FTW_D) {
		DIR *dir = opendir(path);
		size_t n = 0;

		while (dir && readdir(dir))
			n++;
		if (dir)
			closedir(dir);
		if (n > bf.bigdir_n && strlen(path) < sizeof(bf.bigdir)) {
			bf.bigdir_n = n;
			snprintf(bf.bigdir, sizeof(bf.bigdir), "%s", path);
		}
	} else if (flag == FTW_F && S_ISREG(st->st_mode) &&
		   bf.n < BENCH_MAXFILES) {
		bf.path[bf.n] = strdup(path);
		bf.size[bf.n++] = st->st_size;
	}
	return 0;
}

static int bench_count(const char *path, const struct stat *st, int flag,
		       struct FTW *ftw)
{
	bf.entries++;
	(*progress)++;
	return 0;
}

/* Every file read in 1 MiB pieces; the bytes read */
static unsigned long long bench_seq(void)
{
	unsigned long long total = 0;
	size_t i;

	for (i = 0; i < bf.n; i++) {
		int fd = open(bf.path[i], O_RDONLY);
		ssize_t n;

		while (fd >= 0 && (n = read(fd, chunk, CHUNK)) > 0) {
			total += n;
			(*progress)++;	/* the watchdog sees long reads move */
		}
		if (fd >= 0)
			close(fd);
	}
	return total;
}

/* BENCH_RAND 4 KiB reads at fixed pseudo-random places in large files */
static unsigned int bench_rand(void)
{
	unsigned long long x = 0x9E3779B97F4A7C15ULL;
	unsigned int done = 0, tries;
	size_t i;

	for (tries = 0; done < BENCH_RAND && tries < 8 * BENCH_RAND; tries++) {
		int fd;

		x ^= x << 13;
		x ^= x >> 7;
		x ^= x << 17;
		i = x % (bf.n ? bf.n : 1);
		if (!bf.n || bf.size[i] < 65536)
			continue;
		fd = open(bf.path[i], O_RDONLY);
		if (fd < 0)
			continue;
		if (pread(fd, chunk, 4096,
			  (off_t)((x >> 20) % (bf.size[i] / 4096)) * 4096) == 4096)
			done++;
		(*progress)++;
		close(fd);
	}
	return done;
}

static void bench_walk(void)
{
	bf.entries = 0;
	nftw("/bench", bench_count, 64, FTW_PHYS);
}

static void bench_list(void)
{
	DIR *dir = opendir(bf.bigdir);

	while (dir && readdir(dir))
		(*progress)++;
	if (dir)
		closedir(dir);
}

static unsigned long long seq_bytes;
static unsigned int rand_reads;

/* lstat() of every regular file by its full path (spec 012 T008) */
static void bench_stat(void)
{
	struct stat st;
	size_t i;

	for (i = 0; i < bf.n; i++) {
		lstat(bf.path[i], &st);
		(*progress)++;
	}
}

static void bench_seq_run(void)
{
	seq_bytes = bench_seq();
}

static void bench_rand_run(void)
{
	rand_reads = bench_rand();
}

/*
 * One workload timed: cold drops the caches first, warm runs it once
 * untimed first (so the caches hold what it needs)
 */
static double timed(bool cold, void (*fn)(void))
{
	double t;

	if (cold)
		drop_caches();
	else
		fn();
	t = now_ms();
	fn();
	return now_ms() - t;
}

/* One record: the workloads of @state; memory used after the walk */
static void bench_record(const char *serial, const char *fs, int run,
			 const char *state, double mount_ms,
			 const struct bench_mem *base)
{
	bool cold = *state == 'c';
	double walk, list, seq, rnd, sta;
	struct bench_mem m;

	walk = timed(cold, bench_walk);
	m = mem_now();
	list = timed(cold, bench_list);
	seq = timed(cold, bench_seq_run);
	rnd = timed(cold, bench_rand_run);
	sta = timed(cold, bench_stat);
	fprintf(listing,
		"{\"bench\":\"%s\",\"fs\":\"%s\",\"run\":%d,\"state\":\"%s\","
		"\"mount_ms\":%.3f,\"walk_ms\":%.3f,\"entries\":%llu,"
		"\"list_ms\":%.3f,\"list_entries\":%zu,\"seq_ms\":%.3f,"
		"\"seq_bytes\":%llu,\"rand_ms\":%.3f,\"rand_reads\":%u,"
		"\"stat_ms\":%.3f,\"stat_files\":%zu,"
		"\"mem_kb\":%ld,\"slab_kb\":%ld,\"cache_kb\":%ld}\n", serial,
		fs, run, state, mount_ms, walk, bf.entries, list, bf.bigdir_n,
		seq, seq_bytes, rnd, rand_reads, sta, bf.n, m.used - base->used,
		m.slab - base->slab, m.cached - base->cached);
	fflush(listing);
}

/* Mount disk @d with @fs at /bench (its partition, or the whole disk) */
static int bench_mount(const char *d, const char *fs, double *ms)
{
	const char *opts = strcmp(fs, "refs") ? NULL : "driveletter=D";
	char dev[32];
	double t = now_ms();
	int i;

	for (i = 1; i <= 8; i++) {
		snprintf(dev, sizeof(dev), "/dev/%s%d", d, i);
		if (!access(dev, F_OK) &&
		    !mount(dev, "/bench", fs, MS_RDONLY, opts))
			goto ok;
	}
	snprintf(dev, sizeof(dev), "/dev/%s", d);
	if (mount(dev, "/bench", fs, MS_RDONLY, opts))
		return -1;
ok:
	*ms = now_ms() - t;
	return 0;
}

static void bench_disk(const char *d, const char *serial)
{
	const char *fs = strncmp(serial, "bench-ntfs3", 11) ? "refs" : "ntfs3";
	double mount_ms;
	struct bench_mem base;
	size_t i;
	int run;

	mkdir("/bench", 0755);
	bf.path = calloc(BENCH_MAXFILES, sizeof(*bf.path));
	bf.size = calloc(BENCH_MAXFILES, sizeof(*bf.size));
	if (!bf.path || !bf.size || bench_mount(d, fs, &mount_ms)) {
		check(serial, 0, "bench: no mount");
		return;
	}
	nftw("/bench", bench_find, 64, FTW_PHYS);
	umount("/bench");
	printf("REFS-INFO: bench %s (%s): %zu files, largest directory %zu entries\n",
	       serial, fs, bf.n, bf.bigdir_n);
	for (run = 1; run <= BENCH_RUNS; run++) {
		drop_caches();
		base = mem_now();
		if (bench_mount(d, fs, &mount_ms)) {
			check(serial, 0, "bench: mount failed");
			break;
		}
		bench_record(serial, fs, run, "cold", mount_ms, &base);
		bench_record(serial, fs, run, "warm", 0, &base);
		umount("/bench");
	}
	check(serial, run > BENCH_RUNS, "bench runs");
	for (i = 0; i < bf.n; i++)
		free(bf.path[i]);
	free(bf.path);
	free(bf.size);
	memset(&bf, 0, sizeof(bf));
}

#define WALKERS		4	/* disks walked at once (4 vCPUs) */

/* Walk disk @d (serial @serial) in a child; its listing in /walk-<d> */
/*
 * Every entry by its name in upper case, in lower case and with its last
 * letter in the other case (ASCII letters): each must give the same inode.
 * A mount of its own per spelling: a name the dentry cache holds in one case
 * answers for every other, and the driver would not search the directory.
 * One JSON line per failure ("oc": -errno, or -1 for another inode), and
 * one with the number of lookups. Mounts disk @d, or device @pdev when set
 * (a space).
 */
static void other_case(const char *d, const char *pdev, const char *mnt)
{
	unsigned long long asked = 0;
	char dev[32];
	size_t i;
	int m;

	for (m = 0; m < 3; m++) {
		if (pdev ? mount(pdev, mnt, "refs", MS_RDONLY, "driveletter=D") :
			   mount_disk(d, dev, sizeof(dev), mnt)) {
			check(walk_disk, 0, "no mount for the other case");
			return;
		}
		for (i = 0; i < oc_n; i++) {
			const char *path = oc_list[i].path;
			char *v = strdup(path), *last = NULL, *p;
			struct stat st;
			int res = 0;

			if (!v)
				_exit(1);
			(*progress)++;
			for (p = strrchr(v, '/') + 1; *p; p++) {
				int low = *p >= 'a' && *p <= 'z';
				int up = *p >= 'A' && *p <= 'Z';

				if (low || up)
					last = p;
				if ((m == 0 && low) || (m == 1 && up))
					*p ^= 0x20;
			}
			if (m == 2 && last)
				*last ^= 0x20;
			if (strcmp(v, path)) {
				asked++;
				if (lstat(v, &st))
					res = -errno;
				else if (st.st_ino != oc_list[i].ino)
					res = -1;
			}
			if (res) {
				fprintf(listing, "{\"disk\":\"%s\",\"oc_path\":",
					walk_disk);
				json_str(listing, path + walk_root + 1);
				fputs(",\"oc_name\":", listing);
				json_str(listing, strrchr(v, '/') + 1);
				fprintf(listing, ",\"oc\":%d}\n", res);
			}
			free(v);
		}
		umount(mnt);
	}
	fprintf(listing, "{\"disk\":\"%s\",\"oc_asked\":%llu}\n", walk_disk,
		asked);
}

static pid_t walk_child(const char *d, const char *serial)
{
	char dev[32], mnt[32], path[32];
	pid_t pid;

	fflush(stdout);
	pid = fork();
	if (pid)
		return pid;
	fails = 0;
	snprintf(path, sizeof(path), "/walk-%s", d);
	listing = fopen(path, "w");
	if (!listing) {
		check(serial, 0, "no listing file");
		_exit(1);
	}
	if (!strncmp(serial, "hostile", 7)) {
		hostile_disk(d, serial);
	} else {
		snprintf(mnt, sizeof(mnt), "/mnt-%s", d);
		mkdir(mnt, 0755);
		if (mount_disk(d, dev, sizeof(dev), mnt)) {
			check(serial, 0, "no ReFS volume mounts");
		} else {
			printf("REFS-INFO: %s (%s) mounted from %s\n", serial, d,
			       dev);
			int fan = fan_open(mnt);

			walk_disk = serial;
			walk_root = strlen(mnt);
			walk_mfd = open(mnt, O_RDONLY | O_DIRECTORY);
			check(serial, nftw(mnt, walk_one, 64, FTW_PHYS) == 0,
			      "walk failed");
			handles_cold();
			volinfo_report();
			fan_report(fan);
			close(walk_mfd);
			walk_mfd = -1;
			umount(mnt);
			other_case(d, NULL, mnt);
		}
	}
	fclose(listing);
	fflush(stdout);
	_exit(fails > 255 ? 255 : fails);
}

/* Wait for one walker; its failures count here */
static void walk_wait(int *running)
{
	int st;

	if (wait(&st) > 0) {
		(*running)--;
		fails += WIFEXITED(st) ? WEXITSTATUS(st) : 1;
	}
}

static int load_one(const char *path);

/*
 * Storage Spaces (spec 020 T002): with /spaces.txt in the initramfs (lines
 * "NAME SERIAL..."; the member disks, attached read-only with serials
 * "member..."), /dm-sspaces.ko is loaded and each space set up with
 * /sspaces-setup as /dev/mapper/NAME. The ReFS partition of the space (its
 * GPT; each partition mapped with a dm "linear" device until one mounts,
 * else the whole space) is walked like a disk: its listing lines named
 * NAME, compared on the host with the pool's manifest. A space that cannot
 * be set up or mounted is a failure; the member disks are not walked.
 */
#define SPACES_MAX	32

static int run_prog(char *const argv[])
{
	pid_t pid;
	int st;

	fflush(stdout);
	pid = fork();
	if (pid == 0) {
		execv(argv[0], argv);
		_exit(127);
	}
	if (pid < 0 || waitpid(pid, &st, 0) < 0)
		return -1;
	return WIFEXITED(st) ? WEXITSTATUS(st) : -1;
}

static void dm_hdr(struct dm_ioctl *io, size_t size, const char *name)
{
	memset(io, 0, size);
	io->version[0] = DM_VERSION_MAJOR;
	io->data_size = (__u32)size;
	io->data_start = sizeof(*io);
	snprintf(io->name, sizeof(io->name), "%s", name);
}

/* a read-only dm "linear" device @name: @len sectors of @dev from @start */
static int dm_linear(const char *name, const char *dev,
		     unsigned long long start, unsigned long long len)
{
	char buf[sizeof(struct dm_ioctl) + sizeof(struct dm_target_spec) + 256];
	struct dm_ioctl *io = (struct dm_ioctl *)buf;
	struct dm_target_spec *ts;
	struct dm_ioctl simple;
	int fd = open("/dev/mapper/control", O_RDWR), r = -1;

	if (fd < 0)
		return -1;
	dm_hdr(&simple, sizeof(simple), name);
	if (ioctl(fd, DM_DEV_CREATE, &simple))
		goto out;
	dm_hdr(io, sizeof(buf), name);
	io->target_count = 1;
	io->flags = DM_READONLY_FLAG;
	ts = (struct dm_target_spec *)(buf + sizeof(*io));
	ts->sector_start = 0;
	ts->length = len;
	snprintf(ts->target_type, sizeof(ts->target_type), "linear");
	snprintf((char *)(ts + 1), 200, "%s %llu", dev, start);
	if (ioctl(fd, DM_TABLE_LOAD, io))
		goto out;
	dm_hdr(&simple, sizeof(simple), name);
	r = ioctl(fd, DM_DEV_SUSPEND, &simple);		/* resume */
out:
	close(fd);
	return r;
}

static void dm_remove(const char *name)
{
	struct dm_ioctl io;
	int fd = open("/dev/mapper/control", O_RDWR);

	if (fd < 0)
		return;
	dm_hdr(&io, sizeof(io), name);
	ioctl(fd, DM_DEV_REMOVE, &io);
	close(fd);
}

/* /dev/dm-N of the device-mapper device @name, from sysfs */
static int dm_dev(const char *name, char *out, size_t len)
{
	DIR *dir = opendir("/sys/block");
	struct dirent *de;
	int r = -1;

	while (dir && (de = readdir(dir))) {
		char p[300], n[160];
		FILE *f;

		if (strncmp(de->d_name, "dm-", 3))
			continue;
		snprintf(p, sizeof(p), "/sys/block/%s/dm/name", de->d_name);
		f = fopen(p, "r");
		if (!f)
			continue;
		if (fgets(n, sizeof(n), f)) {
			n[strcspn(n, "\n")] = 0;
			if (!strcmp(n, name)) {
				snprintf(out, len, "/dev/%s", de->d_name);
				r = 0;
			}
		}
		fclose(f);
	}
	if (dir)
		closedir(dir);
	return r;
}

static unsigned long long le64(const unsigned char *p)
{
	unsigned long long v = 0;
	int i;

	for (i = 7; i >= 0; i--)
		v = v << 8 | p[i];
	return v;
}

/*
 * The partitions of the GPT on @dev (logical sectors of 512 or 4096
 * bytes): up to @max (start, length) pairs in 512-byte sectors; the count
 */
static int gpt_parts(const char *dev, unsigned long long (*part)[2], int max)
{
	static unsigned char hdr[4096], ent[512];
	unsigned long long lba;
	unsigned int n, size, i, lbs;
	int fd = open(dev, O_RDONLY), cnt = 0;

	if (fd < 0)
		return 0;
	for (lbs = 512; lbs <= 4096; lbs *= 8)
		if (pread(fd, hdr, 92, lbs) == 92 && !memcmp(hdr, "EFI PART", 8))
			break;
	if (lbs > 4096)
		goto out;
	lba = le64(hdr + 72);
	n = hdr[80] | hdr[81] << 8 | hdr[82] << 16 | (unsigned int)hdr[83] << 24;
	size = hdr[84] | hdr[85] << 8;
	if (size < 128 || size > sizeof(ent) || n > 1024)
		goto out;
	for (i = 0; i < n && cnt < max; i++) {
		static const unsigned char zero[16];
		unsigned long long first, last;

		if (pread(fd, ent, size, lba * lbs + (off_t)i * size) != size)
			break;
		if (!memcmp(ent, zero, 16))
			continue;
		first = le64(ent + 32);
		last = le64(ent + 40);
		if (last < first)
			continue;
		part[cnt][0] = first * (lbs / 512);
		part[cnt][1] = (last - first + 1) * (lbs / 512);
		cnt++;
	}
out:
	close(fd);
	return cnt;
}

/* /dev/vdX of the disk with serial @serial */
static int disk_by_serial(const char *serial, char *out, size_t len)
{
	char d[8], s[64];
	int i;

	for (i = 0; i < 26; i++) {
		snprintf(d, sizeof(d), "vd%c", 'a' + i);
		snprintf(out, len, "/dev/%s", d);
		if (access(out, F_OK))
			break;
		disk_serial(d, s, sizeof(s));
		if (!strcmp(s, serial))
			return 0;
	}
	return -1;
}

/* set up, mount and walk the space of one /spaces.txt line, in a child */
static pid_t space_child(char *line, int idx)
{
	char *argv[40], *tok, *save = NULL, name[64], space[300], part[80];
	char pdev[300], mnt[32], path[32], devs[30][32];
	unsigned long long parts[8][2];
	int argc = 0, n, i, rc, mounted = 0;
	pid_t pid;

	tok = strtok_r(line, " \t\n", &save);
	if (!tok)
		return 0;
	snprintf(name, sizeof(name), "%s", tok);
	fflush(stdout);
	pid = fork();
	if (pid)
		return pid;
	fails = 0;
	snprintf(path, sizeof(path), "/walk-space%02d", idx);
	listing = fopen(path, "w");
	if (!listing) {
		check(name, 0, "no listing file");
		_exit(1);
	}
	argv[argc++] = "/sspaces-setup";
	argv[argc++] = "--name";
	argv[argc++] = name;
	while (argc < 33 && (tok = strtok_r(NULL, " \t\n", &save))) {
		if (disk_by_serial(tok, devs[argc - 3], sizeof(devs[0]))) {
			check(name, 0, "a member disk is not attached");
			_exit(1);
		}
		argv[argc] = devs[argc - 3];
		argc++;
	}
	argv[argc] = NULL;
	rc = run_prog(argv);
	if (rc || dm_dev(name, space, sizeof(space))) {
		check(name, 0, "sspaces-setup failed");
		_exit(1);
	}
	snprintf(mnt, sizeof(mnt), "/mnt-space%02d", idx);
	mkdir(mnt, 0755);
	snprintf(part, sizeof(part), "%s-part", name);
	n = gpt_parts(space, parts, 8);
	for (i = 0; i < n && !mounted; i++) {
		if (dm_linear(part, space, parts[i][0], parts[i][1]) ||
		    dm_dev(part, pdev, sizeof(pdev))) {
			dm_remove(part);
			continue;
		}
		if (!mount(pdev, mnt, "refs", MS_RDONLY, "driveletter=D"))
			mounted = 1;
		else
			dm_remove(part);
	}
	if (!mounted && !mount(space, mnt, "refs", MS_RDONLY, "driveletter=D")) {
		snprintf(pdev, sizeof(pdev), "%s", space);
		mounted = 1;
	}
	if (!mounted) {
		check(name, 0, "no ReFS volume mounts");
	} else {
		printf("REFS-INFO: %s mounted from %s (%s)\n", name, pdev,
		       space);
		walk_disk = name;
		walk_root = strlen(mnt);
		/* open_by_handle_at() needs a descriptor of this mount */
		walk_mfd = open(mnt, O_RDONLY | O_DIRECTORY);
		check(name, nftw(mnt, walk_one, 64, FTW_PHYS) == 0,
		      "walk failed");
		handles_cold();
		close(walk_mfd);
		walk_mfd = -1;
		check(name, umount(mnt) == 0, strerror(errno));
		other_case(NULL, pdev, mnt);
	}
	dm_remove(part);
	argv[0] = "/sspaces-setup";
	argv[1] = "--remove";
	argv[2] = name;
	argv[3] = NULL;
	check(name, run_prog(argv) == 0, "sspaces-setup --remove failed");
	fclose(listing);
	fflush(stdout);
	_exit(fails > 255 ? 255 : fails);
}

/* every space of /spaces.txt, at most WALKERS at once; the count */
static int walk_spaces(int *running)
{
	static char lines[SPACES_MAX][1024];
	FILE *f = fopen("/spaces.txt", "r");
	int n = 0, i, r;

	if (!f)
		return 0;
	r = load_one("/dm-sspaces.ko");
	check("dm-sspaces load", !r, strerror(r));
	while (n < SPACES_MAX && fgets(lines[n], sizeof(lines[n]), f))
		if (lines[n][0] != '\n' && lines[n][0] != '#')
			n++;
	fclose(f);
	for (i = 0; i < n; i++) {
		while (*running >= WALKERS)
			walk_wait(running);
		if (space_child(lines[i], i) > 0)
			(*running)++;
	}
	return n;
}

static void walk_disks(void)
{
	char d[8], dev[32], mnt[32], serial[64], first[8] = "", path[32];
	int i, running = 0, n = 0, c, nspaces;
	FILE *f;

	/* the output disk, not a serial port: a busy 8250 under KVM can stall */
	for (i = 0; i < 26 && !listing; i++) {
		snprintf(d, sizeof(d), "vd%c", 'a' + i);
		disk_serial(d, serial, sizeof(serial));
		snprintf(dev, sizeof(dev), "/dev/%s", d);
		if (!strcmp(serial, "out"))
			listing = fopen(dev, "w");
	}
	if (!listing) {
		check("output disk", 0, "no disk with serial out");
		return;
	}
	mkdir("/mnt", 0755);	/* the empty disk and the mount checks */
	/* every disk in its own walker, at most WALKERS at once */
	for (i = 0; i < 26; i++) {
		snprintf(d, sizeof(d), "vd%c", 'a' + i);
		snprintf(dev, sizeof(dev), "/dev/%s", d);
		if (access(dev, F_OK))
			break;
		n = i + 1;
		disk_serial(d, serial, sizeof(serial));
		if (!strcmp(serial, "out"))
			continue;
		if (!strcmp(serial, "zero")) {
			int r = mount(dev, "/mnt", "refs", 0, NULL);

			check("not ReFS refused", r == -1 && errno == EINVAL,
			      r ? strerror(errno) : "mounted");
			if (!r)
				umount("/mnt");
			continue;
		}
		if (!strncmp(serial, "bench-", 6))
			continue;	/* timed alone, below */
		if (!strncmp(serial, "member", 6))
			continue;	/* a Storage Spaces member, below */
		if (!first[0] && strncmp(serial, "hostile", 7))
			snprintf(first, sizeof(first), "%s", d);
		while (running >= WALKERS)
			walk_wait(&running);
		if (walk_child(d, serial) > 0)
			running++;
	}
	while (running)
		walk_wait(&running);
	nspaces = walk_spaces(&running);
	while (running)
		walk_wait(&running);
	/* the benchmark disks, one at a time, nothing else running */
	for (i = 0; i < n; i++) {
		snprintf(d, sizeof(d), "vd%c", 'a' + i);
		disk_serial(d, serial, sizeof(serial));
		if (!strncmp(serial, "bench-", 6))
			bench_disk(d, serial);
	}
	/* the listings in disk order */
	for (i = 0; i < n; i++) {
		snprintf(path, sizeof(path), "/walk-vd%c", 'a' + i);
		f = fopen(path, "r");
		if (!f)
			continue;
		while ((c = getc(f)) != EOF)
			putc(c, listing);
		fclose(f);
		unlink(path);
	}
	for (i = 0; i < nspaces; i++) {
		snprintf(path, sizeof(path), "/walk-space%02d", i);
		f = fopen(path, "r");
		if (!f)
			continue;
		while ((c = getc(f)) != EOF)
			putc(c, listing);
		fclose(f);
		unlink(path);
	}
	fprintf(listing, "{\"end\":true}\n");
	fflush(listing);
	fsync(fileno(listing));
	fclose(listing);
	/* the mount checks on the first ReFS disk */
	if (first[0]) {
		snprintf(mnt, sizeof(mnt), "/mnt-%s", first);
		if (!mount_disk(first, dev, sizeof(dev), mnt)) {
			umount(mnt);
			mount_checks(dev);
		}
	}
}

/*
 * The module variant (spec 008 T010): run.sh puts the driver at /refs.ko
 * and the modules it needs (the CRC library) in /deps, as modprobe would
 * load them; loaded before the walk (its KUnit suites run at load), the
 * driver unloaded after (every inode and the inode cache must go).
 */
static int have_module;

/* finit_module() of @path: 0 or an errno */
static int load_one(const char *path)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC), r;

	if (fd < 0)
		return errno;
	r = syscall(SYS_finit_module, fd, "", 0) ? errno : 0;
	close(fd);
	return r;
}

static void module_load(void)
{
	char path[300];
	struct dirent *de;
	DIR *dir;
	int r;

	if (access("/refs.ko", F_OK))
		return;		/* built in */
	have_module = 1;
	dir = opendir("/deps");
	while (dir && (de = readdir(dir))) {
		if (!strstr(de->d_name, ".ko"))
			continue;
		snprintf(path, sizeof(path), "/deps/%s", de->d_name);
		r = load_one(path);
		check(de->d_name, !r, strerror(r));
	}
	if (dir)
		closedir(dir);
	r = load_one("/refs.ko");
	check("module load", !r, strerror(r));
}

static void module_unload(void)
{
	char ref[32] = "?";
	FILE *f;
	int r;

	if (!have_module)
		return;
	/* the module's users: 0 when every volume is unmounted */
	f = fopen("/sys/module/refs/refcnt", "r");
	if (f) {
		if (fgets(ref, sizeof(ref), f))
			ref[strcspn(ref, "\n")] = 0;
		fclose(f);
	}
	printf("REFS-INFO: refs module refcount before unload: %s\n", ref);
	r = syscall(SYS_delete_module, "refs", O_NONBLOCK) ? errno : 0;
	check("module unload", !r, strerror(r));
}

int main(void)
{
	mkdir("/proc", 0755);
	mkdir("/sys", 0755);
	mkdir("/dev", 0755);
	mount("proc", "/proc", "proc", 0, NULL);
	mount("sysfs", "/sys", "sysfs", 0, NULL);
	mount("devtmpfs", "/dev", "devtmpfs", 0, NULL);
	printf("REFS-INIT: start\n");
	fflush(stdout);
	module_load();
	progress = mmap(NULL, sizeof(*progress), PROT_READ | PROT_WRITE,
			MAP_SHARED | MAP_ANONYMOUS, -1, 0);
	if (progress != MAP_FAILED) {
		pid_t dog = watchdog();

		walk_disks();
		kill(dog, SIGKILL);
	} else {
		walk_disks();
	}
	module_unload();
	printf("REFS-INIT: done, %d failed\n", fails);
	fflush(stdout);
	sync();
	reboot(RB_AUTOBOOT);
	return 0;
}
