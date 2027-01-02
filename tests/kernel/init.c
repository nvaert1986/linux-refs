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
 * walk_spaces()). Disks with a serial starting "rw" (spec 038, run.sh
 * ::rw: attached writable, a whole ReFS volume) get the write checks
 * (write_checks()) after the walk, one after the other; the caller checks
 * the image after the VM; a serial starting "rwstep" runs its step file
 * instead (step_disk()); "rwfrz", "rwfill" and "rwint" run the freeze,
 * fill and integrity checks (freeze_checks(), fill_checks(),
 * intg_checks()); "rwcopy" is the target of a freeze check's copy;
 * "rwpend" waits to be killed with a pending delete (pend_checks());
 * "rwusn" runs the F-USN-010 sequences on a journal image (usn_checks());
 * "rwgate" and "rwgatero" must be refused read-write, "rwgatereplay"
 * refused at the remount and replayed by the mount, "rwgatepass" written
 * through the remount and mounted read-write again (gate_checks());
 * "rwcase" and "rwv1case" (on ReFS 1.1 and 1.2) make, rename and delete
 * names that differ only in case
 * (case_checks());
 * "rwsmall" takes small pieces of data while nearly full (small_checks());
 * "rwlong" has folders with long names, and folders from before an upgrade
 * (long_checks());
 * "rwsoak" disks run the soak commands, all at once (soak_disk());
 * "rwreplay" is mounted read-write with the log replay of spec 041 and
 * walked (replay_rw()). A read-only disk whose serial holds "replay" is
 * mounted with replay (R1) and walked; "replayref" must be refused.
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
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <sys/sysmacros.h>
#include <sys/socket.h>
#include <linux/falloc.h>
#include <stdbool.h>
#include <time.h>
#include <unistd.h>
#include <linux/dm-ioctl.h>
#include <linux/fanotify.h>
#include <linux/fiemap.h>
#include <sys/fanotify.h>

#include "refs_sha256.h"
#include "case-cached.h"
#include "dead-names.h"
#include "small-rw.h"
#include "v1x-rw.h"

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

/* Write @len bytes of pattern @seed ((offset * seed + 3) & 0xff) at @off */
static int wpattern_fd(int fd, off_t off, size_t len, int seed)
{
	static unsigned char buf[1 << 16];
	int ok = fd >= 0;

	while (ok && len) {
		size_t n = len < sizeof(buf) ? len : sizeof(buf), i;

		for (i = 0; i < n; i++)
			buf[i] = (unsigned char)((off + i) * seed + 3);
		ok = pwrite(fd, buf, n, off) == (ssize_t)n;
		off += n;
		len -= n;
	}
	return ok;
}

/* The same through @path, opened with @flags */
static int wpattern(const char *path, int flags, off_t off, size_t len, int seed)
{
	int fd = open(path, O_WRONLY | flags, 0644), ok;

	ok = wpattern_fd(fd, off, len, seed);
	if (fd >= 0 && close(fd))
		ok = 0;
	return ok;
}

/* Is [@off, @off + @len) of @path pattern @seed (0: zeros) */
static int wcheck(const char *path, off_t off, size_t len, int seed)
{
	static unsigned char buf[1 << 16];
	int fd = open(path, O_RDONLY), ok = fd >= 0;

	while (ok && len) {
		size_t n = len < sizeof(buf) ? len : sizeof(buf), i;

		ok = pread(fd, buf, n, off) == (ssize_t)n;
		for (i = 0; ok && i < n; i++)
			ok = buf[i] == (seed ? (unsigned char)((off + i) * seed + 3) : 0);
		off += n;
		len -= n;
	}
	if (fd >= 0)
		close(fd);
	return ok;
}

/*
 * /mx: 12 separate extents, 4096 bytes of seed 31 every 128 KiB (one
 * cluster with a hole after it at 4 and 64 KiB), so that its stream table
 * has a page below the record on 3.4 and 3.7 (F-WR-118); moved to /c it
 * is read back after the remount (3.4: the pages take /c's table ID,
 * F-REC-008)
 */
#define MX_EXTENTS	12
#define MX_STRIDE	(128 << 10)
#define MX_SIZE		((MX_EXTENTS - 1) * MX_STRIDE + 4096)

static int mx_write(const char *path)
{
	int i, ok = 1;

	for (i = 0; ok && i < MX_EXTENTS; i++)
		ok = wpattern(path, i ? 0 : O_CREAT | O_EXCL,
			      (off_t)i * MX_STRIDE, 4096, 31);
	return ok;
}

static int mx_check(const char *path)
{
	struct stat st;
	int i, ok = stat(path, &st) == 0 && st.st_size == MX_SIZE;

	for (i = 0; ok && i < MX_EXTENTS; i++)
		ok = wcheck(path, (off_t)i * MX_STRIDE, 4096, 31) &&
		     (i == MX_EXTENTS - 1 ||
		      wcheck(path, (off_t)i * MX_STRIDE + 4096,
			     MX_STRIDE - 4096, 0));
	return ok;
}

static void drop_caches(void);

/*
 * The kernel's log lines from now on (spec 042: its log lines): kmsg_mark()
 * before, kmsg_since() after, then kmsg_count() of a text in them
 */
static char kmsg_buf[1 << 16];

static int kmsg_mark(void)
{
	int fd = open("/dev/kmsg", O_RDONLY | O_NONBLOCK);

	if (fd >= 0)
		lseek(fd, 0, SEEK_END);
	return fd;
}

static void kmsg_since(int fd)
{
	size_t len = 0;
	ssize_t n;

	kmsg_buf[0] = 0;
	while (fd >= 0 && len < sizeof(kmsg_buf) - 1) {
		n = read(fd, kmsg_buf + len, sizeof(kmsg_buf) - 1 - len);
		if (n < 0 && errno == EPIPE)
			continue;	/* records overwritten: go on */
		if (n <= 0)
			break;
		len += n;
	}
	kmsg_buf[len] = 0;
	if (fd >= 0)
		close(fd);
}

static int kmsg_count(const char *s)
{
	const char *p = kmsg_buf;
	int c = 0;

	while ((p = strstr(p, s))) {
		c++;
		p += strlen(s);
	}
	return c;
}

/* The super block options of @dir from mountinfo ("rw,uid=0,..."), or "" */
static const char *super_opts(const char *dir)
{
	static char line[1024], opts[512];
	char pat[128], *p;
	FILE *f = fopen("/proc/self/mountinfo", "r");

	snprintf(pat, sizeof(pat), " %s ", dir);
	opts[0] = 0;
	while (f && fgets(line, sizeof(line), f)) {
		if (!strstr(line, pat) || !(p = strstr(line, " - refs ")))
			continue;
		p = strchr(p + 8, ' ');	/* after the source */
		if (p && sscanf(p, " %511s", opts) != 1)
			opts[0] = 0;
		break;
	}
	if (f)
		fclose(f);
	return opts;
}

/*
 * A mount through the new mount API (fsopen, fsconfig, fsmount,
 * move_mount): @flag "rw", "ro", "experimental_write" or NULL (nothing
 * said). Return: 0 or -1 with errno.
 */
static int api_mount(const char *dev, const char *mnt, const char *flag)
{
	int fd = fsopen("refs", FSOPEN_CLOEXEC), m = -1, r = -1, e;

	if (fd < 0)
		return -1;
	if (!fsconfig(fd, FSCONFIG_SET_STRING, "source", dev, 0) &&
	    (!flag || !fsconfig(fd, FSCONFIG_SET_FLAG, flag, NULL, 0)) &&
	    !fsconfig(fd, FSCONFIG_CMD_CREATE, NULL, NULL, 0))
		m = fsmount(fd, FSMOUNT_CLOEXEC, 0);
	if (m >= 0)
		r = move_mount(m, "", AT_FDCWD, mnt, MOVE_MOUNT_F_EMPTY_PATH);
	e = errno;
	if (m >= 0)
		close(m);
	close(fd);
	errno = e;
	return r;
}

/* A reconfigure through the new mount API: @flag and/or commit=@commit */
static int api_remount(const char *mnt, const char *flag, const char *commit)
{
	int fd = fspick(AT_FDCWD, mnt, FSPICK_CLOEXEC), r = -1, e;

	if (fd < 0)
		return -1;
	if ((!flag || !fsconfig(fd, FSCONFIG_SET_FLAG, flag, NULL, 0)) &&
	    (!commit || !fsconfig(fd, FSCONFIG_SET_STRING, "commit", commit, 0)))
		r = fsconfig(fd, FSCONFIG_CMD_RECONFIGURE, NULL, NULL, 0);
	e = errno;
	close(fd);
	errno = e;
	return r;
}

/* The super block of @mnt is read-write (mountinfo's super options) */
static bool super_rw(const char *mnt)
{
	const char *s = super_opts(mnt);

	return !strncmp(s, "rw", 2) && (s[2] == ',' || !s[2]);
}

/*
 * A reconfigure (api_remount()) changes the super block's mode only; the
 * mount's own read-only flag, which a mount(2) remount with MS_RDONLY set,
 * is cleared by mount_setattr(), as util-linux's mount -o remount,rw does
 * after the reconfigure. Return: 0 or -1 with errno.
 */
static int mnt_clear_ro(const char *mnt)
{
	struct mount_attr {
		__u64 attr_set, attr_clr, propagation, userns_fd;
	} attr = { .attr_clr = 0x1 /* MOUNT_ATTR_RDONLY */ };

	return syscall(SYS_mount_setattr, AT_FDCWD, mnt, 0, &attr, sizeof(attr));
}

/*
 * Spec 042 (T001, T004, T005, T007, T008, SC-001, SC-005) on writable
 * disk @dev, nothing changed on the volume: what asks for writing through
 * mount(2) and through the new mount API, ro winning, the alias with its
 * notice, the legacy line, /proc/mounts, and the remounts.
 */
static void plainrw_checks(const char *dev, const char *serial)
{
	static const struct {
		const char *what;
		unsigned long flags;
		const char *data;
		int api;		/* through fsopen with data as the flag */
		bool rw;
	} t[] = {
		{ "mount(2) data rw", 0, "rw", 0, true },
		{ "mount(2) nothing said", 0, NULL, 0, false },
		{ "mount(2) MS_RDONLY", MS_RDONLY, NULL, 0, false },
		{ "mount(2) data ro", 0, "ro", 0, false },
		{ "mount(2) the alias", 0, "experimental_write", 0, true },
		{ "mount(2) the alias with ro", MS_RDONLY, "experimental_write", 0,
		  false },
		{ "mount(2) rw and the alias", 0, "rw,experimental_write", 0, true },
		{ "fsconfig rw", 0, "rw", 1, true },
		{ "fsconfig nothing said", 0, NULL, 1, false },
		{ "fsconfig ro", 0, "ro", 1, false },
		{ "fsconfig the alias", 0, "experimental_write", 1, true },
	};
	const char *mnt = "/wmnt", *l;
	char name[200], det[600];
	int i, r, km;

	for (i = 0; i < (int)(sizeof(t) / sizeof(t[0])); i++) {
		int notice, legacy, rwline, km = kmsg_mark();

		r = t[i].api ? api_mount(dev, mnt, t[i].data) :
			       mount(dev, mnt, "refs", t[i].flags, t[i].data);
		kmsg_since(km);
		notice = kmsg_count("experimental_write is no longer needed");
		legacy = kmsg_count("mount(2) cannot pass rw");
		rwline = kmsg_count("mounted read-write (ReFS ");
		l = r ? strerror(errno) : mount_line(mnt);
		snprintf(det, sizeof(det), "%s", l);
		snprintf(name, sizeof(name), "%s: 042 %s: %s", serial, t[i].what,
			 t[i].rw ? "read-write" : "read-only");
		check(name, !r && strstr(det, t[i].rw ? " refs rw," : " refs ro,") &&
		      !strstr(det, "experimental_write") &&
		      !strstr(det, "commit=") == !t[i].rw, det);
		snprintf(name, sizeof(name), "%s: 042 %s: log lines", serial,
			 t[i].what);
		snprintf(det, sizeof(det), "notice %d, legacy line %d, rw line %d",
			 notice, legacy, rwline);
		check(name, notice == (t[i].data &&
				       strstr(t[i].data, "experimental_write")) &&
		      legacy == (!t[i].api && !t[i].flags && !t[i].data) &&
		      rwline == t[i].rw, det);
		if (r)
			continue;
		/* T008: a remount with exactly the options shown changes nothing */
		snprintf(det, sizeof(det), "%s", super_opts(mnt));
		r = mount(NULL, mnt, NULL, MS_REMOUNT | (t[i].rw ? 0 : MS_RDONLY),
			  det);
		snprintf(name, sizeof(name), "%s: 042 %s: remount with the options shown",
			 serial, t[i].what);
		check(name, !r && !strcmp(det, super_opts(mnt)),
		      r ? strerror(errno) : super_opts(mnt));
		check("umount", umount(mnt) == 0, strerror(errno));
	}
	/* remounts (FR-013): other options only keep ro or rw */
	r = mount(dev, mnt, "refs", 0, "rw");
	snprintf(name, sizeof(name), "%s: 042 remounts: mount rw", serial);
	check(name, r == 0, strerror(errno));
	if (r)
		return;
	r = mount(NULL, mnt, NULL, MS_REMOUNT, "commit=9");
	snprintf(name, sizeof(name), "%s: 042 remount commit=9 keeps rw", serial);
	check(name, !r && strstr(mount_line(mnt), " refs rw,") &&
	      strstr(mount_line(mnt), "commit=9"), r ? strerror(errno) : mount_line(mnt));
	r = api_remount(mnt, NULL, "7");
	snprintf(name, sizeof(name), "%s: 042 fsconfig commit=7 keeps rw", serial);
	check(name, !r && strstr(mount_line(mnt), " refs rw,") &&
	      strstr(mount_line(mnt), "commit=7"), r ? strerror(errno) : mount_line(mnt));
	r = api_remount(mnt, "ro", NULL);
	snprintf(name, sizeof(name), "%s: 042 fsconfig ro remounts read-only", serial);
	check(name, !r && strstr(mount_line(mnt), " refs ro,") &&
	      !strstr(mount_line(mnt), "commit="), r ? strerror(errno) : mount_line(mnt));
	r = api_remount(mnt, NULL, NULL);
	snprintf(name, sizeof(name), "%s: 042 fsconfig nothing said keeps ro", serial);
	check(name, !r && strstr(mount_line(mnt), " refs ro,"),
	      r ? strerror(errno) : mount_line(mnt));
	r = mount(NULL, mnt, NULL, MS_REMOUNT | MS_RDONLY, "cache_mb=128");
	snprintf(name, sizeof(name), "%s: 042 remount cache_mb=128 keeps ro", serial);
	check(name, !r && strstr(mount_line(mnt), " refs ro,"),
	      r ? strerror(errno) : mount_line(mnt));
	km = kmsg_mark();
	r = api_remount(mnt, "rw", NULL);
	kmsg_since(km);
	/*
	 * the super block follows the reconfigure; the mount keeps the read-only
	 * flag of the remount above until mnt_clear_ro(), so /proc/mounts shows
	 * ro until then; access(W_OK) needs both writable (nothing is changed)
	 */
	snprintf(name, sizeof(name), "%s: 042 fsconfig rw makes the super block read-write",
		 serial);
	check(name, !r && super_rw(mnt) &&
	      kmsg_count("mounted read-write (ReFS ") == 1,
	      r ? strerror(errno) : super_opts(mnt));
	r = r ? r : mnt_clear_ro(mnt);
	snprintf(name, sizeof(name), "%s: 042 fsconfig rw remounts read-write", serial);
	check(name, !r && strstr(mount_line(mnt), " refs rw,") &&
	      !access(mnt, W_OK), r ? strerror(errno) : mount_line(mnt));
	r = mount(NULL, mnt, NULL, MS_REMOUNT | MS_RDONLY, NULL);
	snprintf(name, sizeof(name), "%s: 042 remount ro", serial);
	check(name, r == 0, strerror(errno));
	/* a mount(2) remount without MS_RDONLY states rw by definition */
	r = mount(NULL, mnt, NULL, MS_REMOUNT, NULL);
	snprintf(name, sizeof(name), "%s: 042 mount(2) remount without MS_RDONLY writes",
		 serial);
	check(name, !r && strstr(mount_line(mnt), " refs rw,"),
	      r ? strerror(errno) : mount_line(mnt));
	r = mount(NULL, mnt, NULL, MS_REMOUNT | MS_RDONLY, NULL);
	check("remount ro", r == 0, strerror(errno));
	r = mount(NULL, mnt, NULL, MS_REMOUNT, "experimental_write");
	snprintf(name, sizeof(name), "%s: 042 remount with the alias writes", serial);
	check(name, !r && strstr(mount_line(mnt), " refs rw,") &&
	      !strstr(mount_line(mnt), "experimental_write"),
	      r ? strerror(errno) : mount_line(mnt));
	r = mount(NULL, mnt, NULL, MS_REMOUNT | MS_RDONLY, NULL);
	check("remount ro", r == 0, strerror(errno));
	/* the alias alone through fsconfig: the super block follows */
	r = api_remount(mnt, "experimental_write", NULL);
	snprintf(name, sizeof(name), "%s: 042 fsconfig alias makes the super block read-write",
		 serial);
	check(name, !r && super_rw(mnt) && strstr(super_opts(mnt), "commit="),
	      r ? strerror(errno) : super_opts(mnt));
	r = r ? r : mnt_clear_ro(mnt);
	snprintf(name, sizeof(name), "%s: 042 fsconfig alias remounts read-write", serial);
	check(name, !r && strstr(mount_line(mnt), " refs rw,") &&
	      strstr(mount_line(mnt), "commit=") && !access(mnt, W_OK),
	      r ? strerror(errno) : mount_line(mnt));
	snprintf(name, sizeof(name), "%s: 042 umount", serial);
	check(name, umount(mnt) == 0, strerror(errno));
}

/*
 * The write checks of spec 038 on writable disk @dev (serial @serial):
 * the opt-in mounts read-write, the refusals of FR-001 and FR-002, statfs,
 * sync, the remount rules, unmount. Nothing is changed on the volume, so
 * the caller expects the image unchanged (FR-003, F-WR-011).
 */
/* defined below: the output disk */
static FILE *listing;

static void write_checks(const char *dev, const char *serial)
{
	const char *mnt = "/wmnt";
	struct statfs sf;
	char name[160], err[160];
	const char *l;
	int r, fd, ufd;

	mkdir(mnt, 0755);
#define WCHECK(what, ok, detail) do { \
		snprintf(name, sizeof(name), "%s: %s", serial, what); \
		check(name, ok, detail); \
	} while (0)
	r = mount(dev, mnt, "refs", 0, "commit=0,experimental_write");
	WCHECK("commit=0 refused", r == -1 && errno == EINVAL,
	       r ? strerror(errno) : "mounted");
	if (!r)
		umount(mnt);
	r = mount(dev, mnt, "refs", 0, "nocsum,experimental_write");
	WCHECK("nocsum with writing refused", r == -1 && errno == EROFS,
	       r ? strerror(errno) : "mounted");
	if (!r)
		umount(mnt);
	r = mount(dev, mnt, "refs", MS_RDONLY, "experimental_write");
	snprintf(err, sizeof(err), "%s", strerror(errno));
	WCHECK("opt-in with ro mounts read-only", !r &&
	       strstr(mount_line(mnt), " refs ro,"), r ? err : mount_line(mnt));
	if (!r)
		umount(mnt);
	plainrw_checks(dev, serial);
	r = mount(dev, mnt, "refs", 0, "experimental_write,commit=7");
	snprintf(err, sizeof(err), "%s", strerror(errno));
	WCHECK("mount read-write", r == 0, err);
	if (r)
		return;
	l = mount_line(mnt);
	printf("REFS-INFO: %s", l);
	/* spec 042 FR-016: rw and commit=, never the alias */
	WCHECK("mounted read-write", strstr(l, " refs rw,") &&
	       !strstr(l, "experimental_write") && strstr(l, "commit=7"), l);
	WCHECK("statfs free space", statfs(mnt, &sf) == 0 && sf.f_bfree > 0 &&
	       sf.f_bfree <= sf.f_blocks && sf.f_bavail == sf.f_bfree,
	       "f_bfree");
	/*
	 * T019: the host compares it with refs-fuse on the same image; also
	 * in the listing, because a kernel message can split the console line
	 */
	printf("REFS-INFO: %s: statfs %llu %llu %llu\n", serial,
	       (unsigned long long)sf.f_bsize, (unsigned long long)sf.f_blocks,
	       (unsigned long long)sf.f_bfree);
	if (listing) {
		fprintf(listing, "{\"disk\":\"%s\",\"statfs\":[%llu,%llu,%llu]}\n",
			serial, (unsigned long long)sf.f_bsize,
			(unsigned long long)sf.f_blocks,
			(unsigned long long)sf.f_bfree);
		fflush(listing);
	}
	fd = open(mnt, O_RDONLY | O_DIRECTORY);
	WCHECK("fsync of the root", fd >= 0 && fsync(fd) == 0, strerror(errno));
	WCHECK("syncfs", fd >= 0 && syncfs(fd) == 0, strerror(errno));
	if (fd >= 0)
		close(fd);
	r = mount(NULL, mnt, NULL, MS_REMOUNT | MS_RDONLY, NULL);
	WCHECK("remount read-only", r == 0 &&
	       strstr(mount_line(mnt), " refs ro,"), r ? strerror(errno) : mount_line(mnt));
	r = mount(NULL, mnt, NULL, MS_REMOUNT, "experimental_write");
	WCHECK("remount read-write", r == 0 &&
	       strstr(mount_line(mnt), " refs rw,"), r ? strerror(errno) : mount_line(mnt));
	r = mount(NULL, mnt, NULL, MS_REMOUNT, "commit=3");
	WCHECK("remount commit=3", r == 0 && strstr(mount_line(mnt), "commit=3"),
	       r ? strerror(errno) : mount_line(mnt));
	/* the plan's remount table: nocsum or force_version with rw */
	r = mount(NULL, mnt, NULL, MS_REMOUNT, "nocsum");
	WCHECK("remount rw with nocsum refused", r == -1 && errno == EROFS &&
	       strstr(mount_line(mnt), " refs rw,"), r ? strerror(errno) : "accepted");
	r = mount(NULL, mnt, NULL, MS_REMOUNT, "force_version");
	WCHECK("remount rw with force_version refused", r == -1 && errno == EROFS,
	       r ? strerror(errno) : "accepted");
	r = mount(NULL, mnt, NULL, MS_REMOUNT | MS_RDONLY, NULL);
	WCHECK("remount read-only again", r == 0, strerror(errno));
	r = mount(NULL, mnt, NULL, MS_REMOUNT, "experimental_write,nocsum");
	WCHECK("remount ro to rw with nocsum refused", r == -1 && errno == EROFS &&
	       strstr(mount_line(mnt), " refs ro,"), r ? strerror(errno) : "accepted");
	WCHECK("umount", umount(mnt) == 0, strerror(errno));
	r = mount(dev, mnt, "refs", 0, NULL);
	WCHECK("without rw read-only", !r &&
	       strstr(mount_line(mnt), " refs ro,"), r ? strerror(errno) : mount_line(mnt));
	if (!r) {
		/*
		 * spec 042 FR-013: a mount(2) remount without MS_RDONLY asks
		 * for writing (2.1 refused it without the opt-in)
		 */
		r = mount(NULL, mnt, NULL, MS_REMOUNT, NULL);
		WCHECK("remount rw without the alias writes",
		       !r && strstr(mount_line(mnt), " refs rw,"),
		       r ? strerror(errno) : mount_line(mnt));
		umount(mnt);
	}
	if (!strncmp(serial, "rwkeep", 6))
		return;
	/*
	 * Namespace changes (T008); the host checks the result with
	 * refs-extract: /a with the empty file f4, /c
	 */
	r = mount(dev, mnt, "refs", 0, "experimental_write");
	WCHECK("mount for changes", r == 0, strerror(errno));
	if (r)
		return;
	WCHECK("mkdir /a", mkdir("/wmnt/a", 0755) == 0, strerror(errno));
	WCHECK("mkdir /a/b", mkdir("/wmnt/a/b", 0755) == 0, strerror(errno));
	fd = open("/wmnt/a/f1", O_CREAT | O_EXCL | O_WRONLY, 0644);
	WCHECK("create /a/f1", fd >= 0, strerror(errno));
	if (fd >= 0)
		close(fd);
	fd = open("/wmnt/f2", O_CREAT | O_EXCL | O_WRONLY, 0644);
	WCHECK("create /f2", fd >= 0, strerror(errno));
	if (fd >= 0)
		close(fd);
	WCHECK("create /f2 again refused", open("/wmnt/f2", O_CREAT | O_EXCL |
	       O_WRONLY, 0644) == -1 && errno == EEXIST, strerror(errno));
	WCHECK("rename /a/f1 /a/f4", rename("/wmnt/a/f1", "/wmnt/a/f4") == 0,
	       strerror(errno));
	/* a move between folders (3.4 too since the pages below follow) */
	r = rename("/wmnt/f2", "/wmnt/a/f3");
	WCHECK("move /f2 /a/f3", r == 0, strerror(errno));
	WCHECK("unlink of the moved file", unlink(r ? "/wmnt/f2" : "/wmnt/a/f3") == 0,
	       strerror(errno));
	WCHECK("rmdir /a/b", rmdir("/wmnt/a/b") == 0, strerror(errno));
	WCHECK("rmdir of a non-empty folder refused", rmdir("/wmnt/a") == -1 &&
	       errno == ENOTEMPTY, strerror(errno));
	WCHECK("mkdir /c", mkdir("/wmnt/c", 0755) == 0, strerror(errno));
	{
		struct stat st;

		WCHECK("stat /a/f4", stat("/wmnt/a/f4", &st) == 0 &&
		       S_ISREG(st.st_mode) && st.st_size == 0, strerror(errno));
		WCHECK("old names gone", stat("/wmnt/a/f1", &st) == -1 &&
		       stat("/wmnt/f2", &st) == -1 && stat("/wmnt/a/b", &st) == -1,
		       "a name is still there");
	}
	{
		DIR *dir = opendir("/wmnt/a");
		struct dirent *de;
		int names = 0, f4 = 0;

		while (dir && (de = readdir(dir))) {
			if (de->d_name[0] == '.')
				continue;
			names++;
			f4 += !strcmp(de->d_name, "f4");
		}
		if (dir)
			closedir(dir);
		WCHECK("listing of /a", names == 1 && f4 == 1, "not just f4");
	}
	/*
	 * File data (T011 to T014): f4 10000 bytes (seed 7), fsynced; big
	 * 300 KiB (seed 11), 5000 bytes at 100000 (seed 13), cut to 200000;
	 * sparse: 1 MiB long, 4096 bytes at 512 KiB (seed 17)
	 */
	WCHECK("write /a/f4", wpattern("/wmnt/a/f4", 0, 0, 10000, 7), strerror(errno));
	fd = open("/wmnt/a/f4", O_RDONLY);
	WCHECK("fsync /a/f4", fd >= 0 && fsync(fd) == 0, strerror(errno));
	if (fd >= 0)
		close(fd);
	WCHECK("write /c/big", wpattern("/wmnt/c/big", O_CREAT, 0, 300 << 10, 11) &&
	       wpattern("/wmnt/c/big", 0, 100000, 5000, 13) &&
	       truncate("/wmnt/c/big", 200000) == 0, strerror(errno));
	WCHECK("write /c/sparse", truncate("/wmnt/a/f4", 10000) == 0 &&
	       wpattern("/wmnt/c/sparse", O_CREAT, 0, 0, 1) &&
	       truncate("/wmnt/c/sparse", 1 << 20) == 0 &&
	       wpattern("/wmnt/c/sparse", 0, 512 << 10, 4096, 17), strerror(errno));
	WCHECK("read back", wcheck("/wmnt/a/f4", 0, 10000, 7) &&
	       wcheck("/wmnt/c/big", 0, 100000, 11) &&
	       wcheck("/wmnt/c/big", 100000, 5000, 13) &&
	       wcheck("/wmnt/c/big", 105000, 95000, 11) &&
	       wcheck("/wmnt/c/sparse", 0, 512 << 10, 0) &&
	       wcheck("/wmnt/c/sparse", 512 << 10, 4096, 17), "content");
	WCHECK("write /mx", mx_write("/wmnt/mx"), strerror(errno));
	WCHECK("move /mx /c/mx", rename("/wmnt/mx", "/wmnt/c/mx") == 0,
	       strerror(errno));
	WCHECK("read back /c/mx", mx_check("/wmnt/c/mx"), "content");
	/*
	 * F-WR-123, F-WR-124: back home under a new name (3.4: the name form
	 * again, the pages take the root's ID), over a new /c/mx in another
	 * folder, back home over /mxr, over a new /c/mx again; /c/mx ends
	 * with the 12 extents
	 */
	WCHECK("move /c/mx back home as /mxb",
	       rename("/wmnt/c/mx", "/wmnt/mxb") == 0 && mx_check("/wmnt/mxb"),
	       strerror(errno));
	WCHECK("move /mxb over a new /c/mx",
	       wpattern("/wmnt/c/mx", O_CREAT | O_EXCL, 0, 1000, 37) &&
	       rename("/wmnt/mxb", "/wmnt/c/mx") == 0 && mx_check("/wmnt/c/mx"),
	       strerror(errno));
	WCHECK("move /c/mx back home over /mxr",
	       wpattern("/wmnt/mxr", O_CREAT | O_EXCL, 0, 1000, 41) &&
	       rename("/wmnt/c/mx", "/wmnt/mxr") == 0 && mx_check("/wmnt/mxr"),
	       strerror(errno));
	WCHECK("move /mxr over a new /c/mx",
	       wpattern("/wmnt/c/mx", O_CREAT | O_EXCL, 0, 1000, 37) &&
	       rename("/wmnt/mxr", "/wmnt/c/mx") == 0 && mx_check("/wmnt/c/mx"),
	       strerror(errno));
	{
		struct stat st;

		WCHECK("moved and replaced names gone",
		       stat("/wmnt/mxb", &st) == -1 && stat("/wmnt/mxr", &st) == -1 &&
		       stat("/wmnt/mx", &st) == -1, "a name is still there");
	}
	/* a folder moves under a new name in one rename (spec 060), and goes */
	WCHECK("folder /a/md to /c/me with its file",
	       mkdir("/wmnt/a/md", 0755) == 0 &&
	       wpattern("/wmnt/a/md/f", O_CREAT | O_EXCL, 0, 9000, 43) &&
	       rename("/wmnt/a/md", "/wmnt/c/me") == 0 &&
	       wcheck("/wmnt/c/me/f", 0, 9000, 43) &&
	       access("/wmnt/a/md", F_OK) == -1 && errno == ENOENT &&
	       rename("/wmnt/c/me", "/wmnt/c/me/x") == -1 && errno == EINVAL,
	       strerror(errno));
	WCHECK("folder /c/me to /mf, removed",
	       rename("/wmnt/c/me", "/wmnt/mf") == 0 &&
	       wcheck("/wmnt/mf/f", 0, 9000, 43) &&
	       unlink("/wmnt/mf/f") == 0 && rmdir("/wmnt/mf") == 0,
	       strerror(errno));
	/*
	 * inode numbers (as refs-fuse, 037 "Stable inode numbers"): on 3.4 a
	 * move changes only the moved flag of the file ID (F-REC-023), and
	 * the file keeps its st_ino for the mount, also when its inode was
	 * evicted between (caches dropped twice) and after a move back home;
	 * on 3.7 and 3.14 the record moves, the number is printed only
	 */
	{
		struct stat s0, s1, s2;
		char why[160];
		bool v34 = false;
		int ok;

		ok = wpattern("/wmnt/in", O_CREAT | O_EXCL, 0, 3000, 79) &&
		     stat("/wmnt/in", &s0) == 0 &&
		     rename("/wmnt/in", "/wmnt/c/in") == 0 &&
		     (drop_caches(), drop_caches(), stat("/wmnt/c/in", &s1) == 0) &&
		     rename("/wmnt/c/in", "/wmnt/in") == 0 &&
		     (drop_caches(), drop_caches(), stat("/wmnt/in", &s2) == 0) &&
		     wcheck("/wmnt/in", 0, 3000, 79);
		snprintf(why, sizeof(why), "st_ino %llx, moved %llx, home %llx (%s)",
			 (unsigned long long)s0.st_ino,
			 (unsigned long long)s1.st_ino,
			 (unsigned long long)s2.st_ino, strerror(errno));
		printf("REFS-INFO: %s: inode numbers: %s\n", serial, why);
		/* 3.4 refuses hard links (EPERM): the version without a probe */
		v34 = !link("/wmnt/in", "/wmnt/in.l") ? (unlink("/wmnt/in.l"), false) :
		      errno == EPERM;
		WCHECK("move and back home, caches dropped", ok, why);
		if (v34)
			WCHECK("3.4: st_ino kept across a move and back home",
			       ok && s0.st_ino == s1.st_ino && s1.st_ino == s2.st_ino,
			       why);
		WCHECK("unlink /in", unlink("/wmnt/in") == 0, strerror(errno));
	}
	/*
	 * a target that keeps another name (3.7, 3.14; 3.4 refuses links):
	 * the inode is addressed by that name afterwards, writes through it
	 * land in the right file
	 */
	if (wpattern("/wmnt/c/h", O_CREAT | O_EXCL, 0, 2000, 43) &&
	    link("/wmnt/c/h", "/wmnt/c/h2") == 0) {
		struct stat st;

		WCHECK("move /hs over /c/h, a name of a linked file",
		       wpattern("/wmnt/hs", O_CREAT | O_EXCL, 0, 3000, 47) &&
		       rename("/wmnt/hs", "/wmnt/c/h") == 0 &&
		       wcheck("/wmnt/c/h", 0, 3000, 47) &&
		       stat("/wmnt/c/h2", &st) == 0 && st.st_nlink == 1 &&
		       wcheck("/wmnt/c/h2", 0, 2000, 43), strerror(errno));
		WCHECK("write through the remaining name",
		       wpattern("/wmnt/c/h2", 0, 0, 100, 53) &&
		       wcheck("/wmnt/c/h2", 0, 100, 53) &&
		       wcheck("/wmnt/c/h", 0, 3000, 47), "content");
		WCHECK("unlink /c/h /c/h2", unlink("/wmnt/c/h") == 0 &&
		       unlink("/wmnt/c/h2") == 0, strerror(errno));
		/* again with the caches dropped: no alias of the other name */
		WCHECK("move over a linked name, caches dropped",
		       wpattern("/wmnt/c/k", O_CREAT | O_EXCL, 0, 2000, 59) &&
		       link("/wmnt/c/k", "/wmnt/c/k2") == 0 &&
		       wpattern("/wmnt/ks", O_CREAT | O_EXCL, 0, 3000, 61) &&
		       (drop_caches(), rename("/wmnt/ks", "/wmnt/c/k") == 0) &&
		       wpattern("/wmnt/c/k2", 0, 0, 100, 67) &&
		       wcheck("/wmnt/c/k2", 0, 100, 67) &&
		       wcheck("/wmnt/c/k", 0, 3000, 61) &&
		       unlink("/wmnt/c/k") == 0 && unlink("/wmnt/c/k2") == 0,
		       strerror(errno));
		/*
		 * the name an open file was found by unlinked, its other
		 * name not cached: the inode is addressed by the name its
		 * record lists (refs-fuse: fuse-fuzz seed 4373). The caches
		 * dropped twice (one pass may only age a recent dentry), so
		 * the inode comes back found by the second name only.
		 */
		ufd = -1;
		WCHECK("unlink of an open file's name, caches dropped",
		       wpattern("/wmnt/c/u", O_CREAT | O_EXCL, 0, 2000, 71) &&
		       link("/wmnt/c/u", "/wmnt/c/u2") == 0 &&
		       (drop_caches(), drop_caches(),
			(ufd = open("/wmnt/c/u2", O_WRONLY)) >= 0) &&
		       unlink("/wmnt/c/u2") == 0 &&
		       wpattern_fd(ufd, 0, 100, 73) && fsync(ufd) == 0 &&
		       wcheck("/wmnt/c/u", 0, 100, 73) &&
		       wcheck("/wmnt/c/u", 100, 1900, 71), strerror(errno));
		if (ufd >= 0)
			close(ufd);
		WCHECK("unlink /c/u", unlink("/wmnt/c/u") == 0, strerror(errno));
	} else {
		WCHECK("link refused on 3.4", errno == EPERM &&
		       unlink("/wmnt/c/h") == 0, strerror(errno));
	}
	/*
	 * Pending deletes (T010, FR-017): /c/p (8192 bytes, seed 19) unlinked
	 * while open: the name is hidden, the data stay readable through the
	 * descriptor, the name is refused to a new file (EBUSY) until the
	 * last close deletes it. A rename over an open file is EBUSY.
	 */
	{
		unsigned char b[8192];
		struct stat st;
		DIR *dir;
		struct dirent *de;
		int pfd, p = 0, q;

		WCHECK("write /c/p", wpattern("/wmnt/c/p", O_CREAT, 0, 8192, 19),
		       strerror(errno));
		pfd = open("/wmnt/c/p", O_RDWR);
		WCHECK("unlink of an open file", pfd >= 0 &&
		       unlink("/wmnt/c/p") == 0, strerror(errno));
		WCHECK("its name hidden", stat("/wmnt/c/p", &st) == -1 &&
		       errno == ENOENT, "still there");
		dir = opendir("/wmnt/c");
		while (dir && (de = readdir(dir)))
			p += !strcmp(de->d_name, "p");
		if (dir)
			closedir(dir);
		WCHECK("its name not listed", dir && !p, "listed");
		q = open("/wmnt/c/p", O_CREAT | O_EXCL | O_WRONLY, 0644);
		WCHECK("its name refused to a new file", q == -1 &&
		       errno == EBUSY, strerror(errno));
		if (q >= 0)
			close(q);
		WCHECK("read and fsync through the descriptor", pfd >= 0 &&
		       pread(pfd, b, sizeof(b), 0) == sizeof(b) &&
		       pwrite(pfd, b, 100, 8192) == 100 && fsync(pfd) == 0 &&
		       fstat(pfd, &st) == 0 && st.st_size == 8292 &&
		       st.st_nlink == 0, strerror(errno));
		if (pfd >= 0)
			close(pfd);
		WCHECK("the last close deletes it", stat("/wmnt/c/p", &st) == -1 &&
		       errno == ENOENT, "still there");
		q = open("/wmnt/c/p", O_CREAT | O_EXCL | O_WRONLY, 0644);
		WCHECK("its name free again", q >= 0, strerror(errno));
		if (q >= 0)
			close(q);
		q = open("/wmnt/c/q", O_CREAT | O_EXCL | O_RDWR, 0644);
		WCHECK("rename over an open file refused", q >= 0 &&
		       rename("/wmnt/c/p", "/wmnt/c/q") == -1 && errno == EBUSY,
		       strerror(errno));
		if (q >= 0)
			close(q);
		WCHECK("rename over it after the close", rename("/wmnt/c/p",
		       "/wmnt/c/q") == 0 && unlink("/wmnt/c/q") == 0,
		       strerror(errno));
	}
	/*
	 * Named streams through user.<stream> and the attribute xattrs (T009),
	 * chmod a-w as the read-only attribute (037 FR-014); f4 ends as it
	 * was (the host compares its tree)
	 */
	{
		char v[16];
		unsigned char da = 0, db = 0;
		struct stat st;
		int wfd;

		WCHECK("setxattr user.s1", setxattr("/wmnt/a/f4", "user.s1",
		       "hello", 5, 0) == 0, strerror(errno));
		WCHECK("getxattr user.s1", getxattr("/wmnt/a/f4", "user.s1", v,
		       sizeof(v)) == 5 && !memcmp(v, "hello", 5), strerror(errno));
		WCHECK("XATTR_CREATE of an existing one refused",
		       setxattr("/wmnt/a/f4", "user.s1", "x", 1, XATTR_CREATE) ==
		       -1 && errno == EEXIST, strerror(errno));
		WCHECK("XATTR_REPLACE of a missing one refused",
		       setxattr("/wmnt/a/f4", "user.s2", "x", 1, XATTR_REPLACE) ==
		       -1 && errno == ENODATA, strerror(errno));
		WCHECK("replace user.s1", setxattr("/wmnt/a/f4", "user.s1",
		       "world!", 6, XATTR_REPLACE) == 0 &&
		       getxattr("/wmnt/a/f4", "user.s1", v, sizeof(v)) == 6 &&
		       !memcmp(v, "world!", 6), strerror(errno));
		WCHECK("listxattr has user.s1", listxattr("/wmnt/a/f4", v,
		       sizeof(v)) == 8 && !strcmp(v, "user.s1"), strerror(errno));
		WCHECK("removexattr user.s1", removexattr("/wmnt/a/f4",
		       "user.s1") == 0 && getxattr("/wmnt/a/f4", "user.s1", v,
		       sizeof(v)) == -1 && errno == ENODATA, strerror(errno));
		WCHECK("removexattr of a missing one ENODATA",
		       removexattr("/wmnt/a/f4", "user.s1") == -1 &&
		       errno == ENODATA, strerror(errno));
		WCHECK("system.dos_attrib written as read",
		       getxattr("/wmnt/a/f4", "system.dos_attrib", &da, 1) == 1 &&
		       setxattr("/wmnt/a/f4", "system.dos_attrib", &da, 1, 0) ==
		       0, strerror(errno));
		wfd = open("/wmnt/a/f4", O_WRONLY);
		WCHECK("chmod a-w sets the read-only attribute",
		       chmod("/wmnt/a/f4", 0444) == 0 &&
		       stat("/wmnt/a/f4", &st) == 0 && !(st.st_mode & 0222) &&
		       getxattr("/wmnt/a/f4", "system.dos_attrib", &db, 1) == 1 &&
		       (db & 1), strerror(errno));
		WCHECK("chmod of other bits refused", chmod("/wmnt/a/f4", 0555) ==
		       -1 && errno == EPERM, strerror(errno));
		/*
		 * the read-only attribute (owner 2026-12-07): no change by
		 * anyone, root included, until u+w; f4 stays as it was
		 */
		{
			struct timespec ts[2] = { { 100000000, 0 },
						  { 100000000, 0 } };
			int o = open("/wmnt/a/rox", O_CREAT | O_EXCL | O_WRONLY,
				     0644);

			if (o >= 0)
				close(o);
			WCHECK("ro: open for writing EPERM (root)",
			       open("/wmnt/a/f4", O_WRONLY) == -1 &&
			       errno == EPERM, strerror(errno));
			WCHECK("ro: write through an earlier descriptor EPERM",
			       wfd >= 0 && write(wfd, "x", 1) == -1 &&
			       errno == EPERM, strerror(errno));
			WCHECK("ro: truncate EPERM", truncate("/wmnt/a/f4", 0) ==
			       -1 && errno == EPERM, strerror(errno));
			WCHECK("ro: times EPERM", utimensat(AT_FDCWD,
			       "/wmnt/a/f4", ts, 0) == -1 && errno == EPERM,
			       strerror(errno));
			WCHECK("ro: user.* EPERM", setxattr("/wmnt/a/f4",
			       "user.s9", "x", 1, 0) == -1 && errno == EPERM,
			       strerror(errno));
			WCHECK("ro: unlink EPERM", unlink("/wmnt/a/f4") == -1 &&
			       errno == EPERM, strerror(errno));
			/* F-WR-120: rename and move allowed, the attribute kept */
			WCHECK("ro: rename of it allowed, still read-only",
			       rename("/wmnt/a/f4", "/wmnt/a/f4x") == 0 &&
			       stat("/wmnt/a/f4x", &st) == 0 &&
			       !(st.st_mode & 0222) &&
			       rename("/wmnt/a/f4x", "/wmnt/a/f4") == 0,
			       strerror(errno));
			/* still open: EPERM comes before EBUSY */
			WCHECK("ro: rename over it EPERM", o >= 0 &&
			       rename("/wmnt/a/rox", "/wmnt/a/f4") == -1 &&
			       errno == EPERM, strerror(errno));
			WCHECK("ro: the other file deleted",
			       unlink("/wmnt/a/rox") == 0, strerror(errno));
			if (wfd >= 0)
				close(wfd);
		}
		WCHECK("chmod u+w clears it", chmod("/wmnt/a/f4", 0644) == 0 &&
		       getxattr("/wmnt/a/f4", "system.dos_attrib", &db, 1) == 1 &&
		       db == da, strerror(errno));
		/*
		 * F-WR-120: the rmdir of a read-only folder is refused
		 * (refs_kns_ro_del()); the writer does not set attributes on
		 * folders (refs_wns_setattr()), so only a folder
		 * Windows marked has it: here the refusal to mark one
		 */
		{
			unsigned char dd = 0x11;
			char why[96];
			int r1, e1, r2, e2;

			mkdir("/wmnt/a/rod", 0755);
			r1 = setxattr("/wmnt/a/rod", "system.dos_attrib", &dd, 1,
				      0);
			e1 = errno;
			r2 = rmdir("/wmnt/a/rod");
			e2 = errno;
			snprintf(why, sizeof(why), "setxattr %d (%s), rmdir %d (%s)",
				 r1, strerror(e1), r2, strerror(e2));
			/* the core answers EINVAL for 0x10 in the value */
			WCHECK("ro: attribute on a folder refused, rmdir works",
			       r1 == -1 && (e1 == EPERM || e1 == EINVAL) &&
			       r2 == 0, why);
		}
	}
	/* fallocate (T016): mode 0 past the end sets the size, others refused */
	{
		struct stat st;
		int ffd = open("/wmnt/c/fa", O_CREAT | O_EXCL | O_RDWR, 0644);

		WCHECK("fallocate mode 0", ffd >= 0 &&
		       fallocate(ffd, 0, 0, 10000) == 0 &&
		       fstat(ffd, &st) == 0 && st.st_size == 10000 &&
		       fallocate(ffd, 0, 0, 100) == 0 &&
		       fstat(ffd, &st) == 0 && st.st_size == 10000,
		       strerror(errno));
		WCHECK("fallocate keep size refused", ffd >= 0 &&
		       fallocate(ffd, FALLOC_FL_KEEP_SIZE, 0, 20000) == -1 &&
		       errno == EOPNOTSUPP, strerror(errno));
		if (ffd >= 0)
			close(ffd);
		WCHECK("fallocated file reads zeros", wcheck("/wmnt/c/fa", 0,
		       10000, 0) && unlink("/wmnt/c/fa") == 0, strerror(errno));
	}
	/*
	 * A shared writable mapping (T015): /c/mm 8192 bytes (seed 23),
	 * [1000, 4000) written through the mapping (seed 29); checked after
	 * the remount and on the host
	 */
	{
		unsigned char *m = MAP_FAILED;
		int mfd, i;

		WCHECK("write /c/mm", wpattern("/wmnt/c/mm", O_CREAT, 0, 8192, 23),
		       strerror(errno));
		mfd = open("/wmnt/c/mm", O_RDWR);
		if (mfd >= 0)
			m = mmap(NULL, 8192, PROT_READ | PROT_WRITE, MAP_SHARED,
				 mfd, 0);
		if (m != MAP_FAILED) {
			for (i = 1000; i < 4000; i++)
				m[i] = (unsigned char)(i * 29 + 3);
		}
		WCHECK("shared mmap write", m != MAP_FAILED &&
		       msync(m, 8192, MS_SYNC) == 0 && munmap(m, 8192) == 0,
		       strerror(errno));
		if (mfd >= 0)
			close(mfd);
		WCHECK("mmap write read back", wcheck("/wmnt/c/mm", 0, 1000, 23) &&
		       wcheck("/wmnt/c/mm", 1000, 3000, 29) &&
		       wcheck("/wmnt/c/mm", 4000, 4192, 23), "content");
	}
	sync();
	WCHECK("umount after changes", umount(mnt) == 0, strerror(errno));
	r = mount(dev, mnt, "refs", MS_RDONLY, NULL);
	WCHECK("read-only mount after changes", r == 0, strerror(errno));
	if (!r) {
		struct stat st;

		WCHECK("changes there after a remount",
		       stat("/wmnt/a/f4", &st) == 0 && st.st_size == 10000 &&
		       stat("/wmnt/c", &st) == 0 &&
		       stat("/wmnt/a/b", &st) == -1 &&
		       stat("/wmnt/c/p", &st) == -1, "missing or extra");
		WCHECK("data after a remount", wcheck("/wmnt/a/f4", 0, 10000, 7) &&
		       stat("/wmnt/c/big", &st) == 0 && st.st_size == 200000 &&
		       wcheck("/wmnt/c/big", 100000, 5000, 13) &&
		       wcheck("/wmnt/c/big", 105000, 95000, 11) &&
		       stat("/wmnt/c/sparse", &st) == 0 && st.st_size == 1 << 20 &&
		       wcheck("/wmnt/c/sparse", 512 << 10, 4096, 17) &&
		       wcheck("/wmnt/c/sparse", 528384, 520192, 0) &&
		       wcheck("/wmnt/c/mm", 0, 1000, 23) &&
		       wcheck("/wmnt/c/mm", 1000, 3000, 29) &&
		       wcheck("/wmnt/c/mm", 4000, 4192, 23), "content");
		WCHECK("moved /c/mx after a remount", mx_check("/wmnt/c/mx"),
		       "content");
		umount(mnt);
	}
#undef WCHECK
}

/*
 * The 029 step executor for the kernel (spec 038 write itest): runs
 * /steps/<serial>.ops (tests/kernel/step-flat.py) below @mnt as
 * tests/lab/w20/run-step.py does, and writes one JSON line per operation
 * to the output disk: {"step": serial, "index": i, "result": ok,
 * unsupported, or the errno number}. Content: the lab content stream, byte o of (seed, key) is
 * byte o % 32 of SHA256("linux-refs-lab-v1\0" seed "\0" key "\0" o/32).
 */
/* defined below: the output disk and the watchdog's counter */
static FILE *listing;
static volatile unsigned long *progress;

static void lab_bytes(const char *seed, const char *key, unsigned long long off,
		      unsigned char *out, size_t len)
{
	unsigned long long block = off / 32;
	size_t skip = off % 32, done = 0;

	while (done < len) {
		struct refs_sha256 c;
		u8 dig[32];
		char num[24];
		size_t n;

		refs_sha256_init(&c);
		refs_sha256_update(&c, "linux-refs-lab-v1", 18);
		refs_sha256_update(&c, seed, strlen(seed) + 1);
		refs_sha256_update(&c, key, strlen(key) + 1);
		snprintf(num, sizeof(num), "%llu", block);
		refs_sha256_update(&c, num, strlen(num));
		refs_sha256_final(&c, dig);
		n = 32 - skip < len - done ? 32 - skip : len - done;
		memcpy(out + done, dig + skip, n);
		done += n;
		skip = 0;
		block++;
	}
}

/* Write @len bytes of the content of (@seed, @path) at @off to @fd */
static int lab_write(int fd, const char *seed, const char *path,
		     unsigned long long off, unsigned long long len, int append)
{
	static unsigned char buf[1 << 20];

	while (len) {
		size_t n = len < sizeof(buf) ? len : sizeof(buf);
		ssize_t w;

		lab_bytes(seed, path + 1, off, buf, n);
		w = append ? write(fd, buf, n) : pwrite(fd, buf, n, off);
		if (w < 0)
			return -1;
		/* a short write: the next call names the error (ENOSPC) */
		if (!w)
			return errno = EIO, -1;
		off += w;
		len -= w;
	}
	return 0;
}

/* rmr: one entry of a tree being deleted, deepest first */
static int rmr_one(const char *path, const struct stat *st, int flag,
		   struct FTW *ftw)
{
	(void)st;
	(void)ftw;
	return flag == FTW_DP ? rmdir(path) : unlink(path);
}

/* put: a new file with the bytes of @hex */
static int put_hex(const char *path, const char *hex)
{
	static unsigned char buf[1 << 16];
	size_t n = strlen(hex) / 2, i, k;
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0644), r = 0;

	if (fd < 0)
		return -1;
	for (i = 0; !r && i < n; i += k) {
		for (k = 0; k < sizeof(buf) && i + k < n; k++) {
			unsigned int b;

			if (sscanf(hex + 2 * (i + k), "%2x", &b) != 1) {
				close(fd);
				errno = EINVAL;
				return -1;
			}
			buf[k] = (unsigned char)b;
		}
		r = write(fd, buf, k) != (ssize_t)k;
	}
	return close(fd) || r ? -1 : 0;
}

/* the held handles of a step v2 (spec 044): hold H P ... close H */
#define STEP_HANDLES	16
static int step_hfd[STEP_HANDLES] = { -1, -1, -1, -1, -1, -1, -1, -1, -1, -1,
				       -1, -1, -1, -1, -1, -1 };

/*
 * Handle @h, which must be held (@open_one: close, write_h, ...) or free
 * (a hold); EBADF otherwise, as the model of step.py says
 */
static int step_handle(const char *h, bool open_one)
{
	int k = atoi(h);
	bool held;

	if (k < 0 || k >= STEP_HANDLES)
		return errno = EBADF, -1;
	held = step_hfd[k] >= 0;
	if (held != open_one)
		return errno = EBADF, -1;
	return k;
}

/*
 * The rule above, before a step runs: a hold of a free handle goes on, a
 * second hold and a close of a free handle are EBADF (every hold of the
 * beta3 gate's kernel runs was EBADF before)
 */
static void step_handle_check(const char *serial)
{
	char name[128];
	int ok;

	ok = step_handle("0", false) == 0 && step_handle("0", true) < 0 &&
	     errno == EBADF && step_handle("16", false) < 0;
	step_hfd[0] = 0;	/* as if held; nothing is closed below */
	ok = ok && step_handle("0", true) == 0 &&
	     step_handle("0", false) < 0 && errno == EBADF;
	step_hfd[0] = -1;
	snprintf(name, sizeof(name), "%s: step handle rule", serial);
	check(name, ok, "hold, close and their EBADF");
}

/* The operations of step format v2 (spec 044, step-flat.py --v2) */
static int step_one_v2(char **f, int nf, const char *a, const char *b,
		       const char *mnt)
{
	struct stat st;
	int fd, k, r;

	if (!strcmp(f[0], "move") && nf == 4)
		return renameat2(AT_FDCWD, a, AT_FDCWD, b, atoi(f[3]));
	/* punch P OFF LEN: one hole (a fragmented sparse file, 6844cf2 check) */
	if (!strcmp(f[0], "punch") && nf == 4) {
		fd = open(a, O_WRONLY);
		if (fd < 0)
			return -1;
		r = fallocate(fd, FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
			      strtoll(f[2], NULL, 10), strtoll(f[3], NULL, 10));
		k = errno;
		close(fd);
		return errno = k, r;
	}
	if (!strcmp(f[0], "falloc") && nf == 4) {
		fd = open(a, O_WRONLY);
		if (fd < 0)
			return -1;
		r = fallocate(fd, atoi(f[3]), 0, strtoll(f[2], NULL, 10));
		k = errno;
		close(fd);
		return errno = k, r;
	}
	if (!strcmp(f[0], "attrib") && nf == 3) {
		unsigned int bits = (unsigned int)atoi(f[2]);
		unsigned char v = (unsigned char)bits;
		unsigned char le[4] = { v, bits >> 8, bits >> 16, bits >> 24 };

		/* the pinned bits are not in the low byte (057 FR-043) */
		if (bits > 0xFF)
			return setxattr(a, "system.ntfs_attrib", le, 4, 0);
		return setxattr(a, "system.dos_attrib", &v, 1, 0);
	}
	/*
	 * easet P NAME SIZE SEED 0 and rpset P SIZE SEED: only in steps for
	 * 1.x, which has neither and must refuse both (057 FR-044), so the
	 * content is zeros; a Microsoft tag (its top bit) has no GUID, with
	 * one the buffer is malformed: EINVAL before the version is asked
	 */
	if (!strcmp(f[0], "easet") && nf == 6) {
		static unsigned char ea[65536];
		char name[128];

		snprintf(name, sizeof(name), "system.refs_ea.%.64s", f[2]);
		k = atoi(f[3]);
		if (k < 0 || k > (int)sizeof(ea))
			return errno = EINVAL, -1;
		return setxattr(a, name, ea, k, 0);
	}
	if (!strcmp(f[0], "rpset") && nf == 4) {
		static unsigned char rp[8 + 16376] = { 0x34, 0x12, 0, 0x80 };

		k = atoi(f[2]);
		if (k < 0 || k > 16376)
			return errno = EINVAL, -1;
		rp[4] = k;
		rp[5] = k >> 8;
		return setxattr(a, "system.refs_reparse", rp, 8 + k, 0);
	}
	/*
	 * an explicit commit point (spec 044): every operation before it
	 * durable, as the core executor's session commit and refs-fuse's
	 * fsync of the root folder (its writes reach the core at once) make
	 * it. Here that is syncfs, which writes back every dirty folio and
	 * commits (038 FR-011); the folder's fsync only commits, so the data
	 * of other files still in the page cache was judged lost
	 */
	if (!strcmp(f[0], "commit") && nf == 1) {
		fd = open(mnt, O_RDONLY | O_DIRECTORY);
		if (fd < 0)
			return -1;
		r = syncfs(fd);
		k = errno;
		close(fd);
		return errno = k, r;
	}
	if (!strcmp(f[0], "symlink") && nf == 2)
		return symlink("target", a);
	if (!strcmp(f[0], "mknod") && nf == 2)
		return mknod(a, S_IFIFO | 0644, 0);
	if (!strcmp(f[0], "hold") && nf == 3) {
		static char p[4200];

		k = step_handle(f[1], false);
		if (k < 0)
			return -1;
		snprintf(p, sizeof(p), "%.64s%.4096s", mnt, f[2]);
		step_hfd[k] = open(p, O_WRONLY);
		return step_hfd[k] < 0 ? -1 : 0;
	}
	if (!strcmp(f[0], "close") && nf == 2) {
		k = step_handle(f[1], true);
		if (k < 0)
			return -1;
		r = close(step_hfd[k]);
		step_hfd[k] = -1;
		return r;
	}
	/* through a held handle: H P ..., P is the content key */
	if (nf < 4 || strncmp(f[0] + strlen(f[0]) - 2, "_h", 2))
		return errno = EINVAL, -1;
	k = step_handle(f[1], true);
	if (k < 0)
		return -1;
	fd = step_hfd[k];
	if (!strcmp(f[0], "write_h") && nf == 6)
		return lab_write(fd, f[5], f[2], strtoull(f[3], NULL, 10),
				 strtoull(f[4], NULL, 10), 0);
	if (!strcmp(f[0], "append_h") && nf == 5)
		return fstat(fd, &st) ? -1 :
		       lab_write(fd, f[4], f[2], st.st_size,
				 strtoull(f[3], NULL, 10), 0);
	if (!strcmp(f[0], "trunc_h") && nf == 4)
		return ftruncate(fd, strtoll(f[3], NULL, 10));
	if (!strcmp(f[0], "falloc_h") && nf == 4)
		return fallocate(fd, 0, 0, strtoll(f[3], NULL, 10));
	return errno = EINVAL, -1;
}

/*
 * A sparse refused after its data or size were there: the zero ranges done
 * and the bytes of the next one, as run-step.py's "partial"; -1: not so;
 * @step_new: the operation made the file
 */
static int step_ranges = -1;
static bool step_new;
static unsigned long long step_bytes;

static int step_one(char **f, int nf, const char *mnt)
{
	char a[512], b[512];
	struct stat st;
	int fd, r = 0;

	if (nf > 1)
		snprintf(a, sizeof(a), "%s%s", mnt, f[1]);
	if (nf > 2)
		snprintf(b, sizeof(b), "%s%s", mnt, f[2]);
	if (!strcmp(f[0], "unsupported"))
		return 1;
	if (!strcmp(f[0], "mkdir"))
		return mkdir(a, 0755);
	/* the tool sequences (tool-seq-itest.sh): put, rmr, xval */
	if (!strcmp(f[0], "put") && nf == 3)
		return put_hex(a, f[2]);
	if (!strcmp(f[0], "rmr") && nf == 2)
		return nftw(a, rmr_one, 16, FTW_DEPTH | FTW_PHYS);
	if (!strcmp(f[0], "xval") && nf == 4) {
		char xn[300];

		snprintf(xn, sizeof(xn), "user.%s", f[2]);
		return setxattr(a, xn, f[3], strlen(f[3]), 0);
	}
	if (!strcmp(f[0], "create") && nf == 4) {
		fd = open(a, O_WRONLY | O_CREAT | O_EXCL, 0644);
		if (fd < 0)
			return -1;
		r = lab_write(fd, f[3], f[1], 0, strtoull(f[2], NULL, 10), 0);
		if (r && errno == ENOSPC) {
			/*
			 * refused for space (spec 038 T027, the fill): the
			 * file goes again, so the step model, which has no
			 * file for a refused create, still holds
			 */
			close(fd);
			unlink(a);
			return errno = ENOSPC, -1;
		}
		return close(fd) || r ? -1 : 0;
	}
	/* open with O_TRUNC, the new content (a shell's ">") */
	if (!strcmp(f[0], "overwrite") && nf == 4) {
		fd = open(a, O_WRONLY | O_TRUNC);
		if (fd < 0)
			return -1;
		r = lab_write(fd, f[3], f[1], 0, strtoull(f[2], NULL, 10), 0);
		return close(fd) || r ? -1 : 0;
	}
	if (!strcmp(f[0], "write") && nf == 5) {
		fd = open(a, O_WRONLY);
		if (fd < 0)
			return -1;
		r = lab_write(fd, f[4], f[1], strtoull(f[2], NULL, 10),
			      strtoull(f[3], NULL, 10), 0);
		return close(fd) || r ? -1 : 0;
	}
	if (!strcmp(f[0], "append") && nf == 4) {
		fd = open(a, O_WRONLY | O_APPEND);
		if (fd < 0)
			return -1;
		r = fstat(fd, &st) ? -1 :
		    lab_write(fd, f[3], f[1], st.st_size, strtoull(f[2], NULL, 10), 1);
		return close(fd) || r ? -1 : 0;
	}
	if (!strcmp(f[0], "trunc") && nf == 3)
		return truncate(a, strtoll(f[2], NULL, 10));
	if (!strcmp(f[0], "rename") && nf == 3)
		return rename(a, b);
	if (!strcmp(f[0], "link") && nf == 3)
		return link(a, b);
	if (!strcmp(f[0], "sparse") && nf == 5) {
		static unsigned char zero[1 << 16];
		long long size = strtoll(f[2], NULL, 10);
		int exists = !lstat(a, &st);
		char *z = f[4];

		fd = open(a, O_WRONLY | (exists ? 0 : O_CREAT | O_EXCL), 0644);
		if (fd < 0)
			return -1;
		r = exists ? ftruncate(fd, size) : lab_write(fd, f[3], f[1], 0, size, 0);
		step_new = !exists;
		if (!r)
			step_ranges = 0;
		/* no punch hole in 2.1: zeros written, as run-step.py's fallback */
		while (!r && strcmp(z, "-") && *z) {
			unsigned long long off = strtoull(z, &z, 10), len;

			len = *z == ',' ? strtoull(z + 1, &z, 10) : 0;
			step_bytes = 0;
			while (!r && len) {
				size_t n = len < sizeof(zero) ? len : sizeof(zero);

				r = pwrite(fd, zero, n, off) == (ssize_t)n ? 0 : -1;
				if (r)
					break;
				step_bytes += n;
				off += n;
				len -= n;
			}
			step_ranges += !r;
			if (*z == ';')
				z++;
		}
		return close(fd) || r ? -1 : 0;
	}
	/* named streams as user.<stream> (run-step.py --streams xattr) */
	if (!strcmp(f[0], "xset") && nf == 5) {
		static unsigned char xv[65536];
		unsigned long long n = strtoull(f[3], NULL, 10);
		char key[600], xn[300];

		if (n > sizeof(xv))
			return 1;
		snprintf(key, sizeof(key), "%s:%s", f[1] + 1, f[2]);
		snprintf(xn, sizeof(xn), "user.%s", f[2]);
		lab_bytes(f[4], key, 0, xv, n);
		return setxattr(a, xn, xv, n, 0);
	}
	if (!strcmp(f[0], "xdel") && nf == 3) {
		char xn[300];

		snprintf(xn, sizeof(xn), "user.%s", f[2]);
		return removexattr(a, xn);
	}
	if (!strcmp(f[0], "setattr") && nf == 3) {
		if (stat(a, &st))
			return -1;
		return chmod(a, atoi(f[2]) ? st.st_mode & 07555 : (st.st_mode & 07777) | 0200);
	}
	if (!strcmp(f[0], "settime") && nf == 4) {
		struct timespec ts[2];

		if (stat(a, &st))
			return -1;
		if (!S_ISDIR(st.st_mode) && !(st.st_mode & 0222))
			return errno = EACCES, -1;
		ts[0] = st.st_atim;
		ts[1] = st.st_mtim;
		if (strcmp(f[2], "-")) {
			long long t = strtoll(f[2], NULL, 10);

			ts[0].tv_sec = t / 1000000000;
			ts[0].tv_nsec = t % 1000000000;
		}
		if (strcmp(f[3], "-")) {
			long long t = strtoll(f[3], NULL, 10);

			ts[1].tv_sec = t / 1000000000;
			ts[1].tv_nsec = t % 1000000000;
		}
		return utimensat(AT_FDCWD, a, ts, 0);
	}
	if (!strcmp(f[0], "delete"))
		return unlink(a);
	if (!strcmp(f[0], "rmdir"))
		return rmdir(a);
	if (!strcmp(f[0], "fsync")) {
		fd = open(a, O_RDONLY);
		if (fd < 0)
			return -1;
		r = fsync(fd);
		return close(fd) || r ? -1 : 0;
	}
	if (!strcmp(f[0], "sync")) {
		sync();
		return 0;
	}
	return step_one_v2(f, nf, a, b, mnt);
}

static int step_reads, step_errs;

static int step_read_one(const char *path, const struct stat *st, int flag,
			 struct FTW *ftw)
{
	static char buf[1 << 16];
	int fd;
	ssize_t n;

	(void)ftw;
	if (flag != FTW_F || !S_ISREG(st->st_mode))
		return 0;
	step_reads++;
	fd = open(path, O_RDONLY);
	if (fd < 0) {
		step_errs++;
		return 0;
	}
	while ((n = read(fd, buf, sizeof(buf))) > 0)
		;
	step_errs += n < 0;
	close(fd);
	return 0;
}

/*
 * The soak runs (specs 037, 038; tests/soak/kernel-soak.sh): the disk is
 * mounted read-write at /soak-<serial>, the folders soak and soak/fio made,
 * then every line of /soak/cmds runs in turn (tab-separated argv, "@D" in
 * an argument replaced by the mount point; the programs are the host's
 * stress-ng and fio with their libraries in /soak/lib), its output in
 * /soaklog-<serial>-<k>. Results go to /soakres-<serial> (JSON lines and
 * the logs, the caller copies them to the output disk); then the unmount.
 * Runs in a child of its own, at the same time as the other soak disks.
 */
static int soak_disk(const char *dev, const char *serial)
{
	static char line[4096];
	char mnt[64], path[128], name[128], *argv[64];
	int k = 0, r, bad = 0;
	FILE *cmds, *res, *lf;

	snprintf(path, sizeof(path), "/soakres-%s", serial);
	res = fopen(path, "w");
	cmds = fopen("/soak/cmds", "r");
	snprintf(name, sizeof(name), "%s: soak commands", serial);
	check(name, cmds && res, "/soak/cmds");
	if (!cmds || !res)
		return 1;
	snprintf(mnt, sizeof(mnt), "/soak-%s", serial);
	mkdir(mnt, 0755);
	/* rw=soakwsl: with -o wsl (stale-views.sh case 7) */
	r = mount(dev, mnt, "refs", 0, strstr(serial, "wsl") ?
		  "experimental_write,commit=5,wsl" :
		  "experimental_write,commit=5");
	snprintf(name, sizeof(name), "%s: soak mount", serial);
	check(name, r == 0, strerror(errno));
	if (r)
		return 1;
	snprintf(path, sizeof(path), "%s/soak", mnt);
	mkdir(path, 0755);
	snprintf(path, sizeof(path), "%s/soak/fio", mnt);
	mkdir(path, 0755);
	while (fgets(line, sizeof(line), cmds)) {
		static char args[64][256];
		int na = 0, st = 0;
		char *p = line, *t;
		pid_t pid;

		line[strcspn(line, "\n")] = 0;
		if (!line[0])
			continue;
		while (na < 63 && p) {
			t = strchr(p, '\t');
			if (t)
				*t++ = 0;
			if (!strncmp(p, "@D", 2))
				snprintf(args[na], sizeof(args[na]), "%s%s", mnt,
					 p + 2);
			else if (strstr(p, "=@D"))
				snprintf(args[na], sizeof(args[na]), "%.*s%s%s",
					 (int)(strstr(p, "=@D") - p + 1), p, mnt,
					 strstr(p, "=@D") + 3);
			else
				snprintf(args[na], sizeof(args[na]), "%s", p);
			argv[na] = args[na];
			na++;
			p = t;
		}
		argv[na] = NULL;
		snprintf(path, sizeof(path), "/soaklog-%s-%d", serial, k);
		fflush(stdout);
		pid = fork();
		if (pid == 0) {
			int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0644);

			if (fd >= 0) {
				dup2(fd, 1);
				dup2(fd, 2);
				close(fd);
			}
			if (chdir(mnt))
				_exit(126);
			setenv("LD_LIBRARY_PATH", "/soak/lib", 1);
			execv(argv[0], argv);
			_exit(127);
		}
		/*
		 * the program runs for minutes: the watchdog sees progress
		 * while it runs (a hang shows as the VM timeout, the kernel's
		 * hung-task reports and the missing end lines)
		 */
		for (;;) {
			pid_t w = pid < 0 ? -1 : waitpid(pid, &st, WNOHANG);

			if (w != 0) {
				if (w < 0)
					st = -1;
				break;
			}
			if (progress)
				(*progress)++;
			sleep(1);
		}
		fprintf(res, "{\"soak\":\"%s\",\"cmd\":%d,\"prog\":\"%s\",\"status\":%d}\n",
			serial, k, argv[0], WIFEXITED(st) ? WEXITSTATUS(st) :
			1000 + WTERMSIG(st));
		lf = fopen(path, "r");
		while (lf && fgets(line, sizeof(line), lf))
			fprintf(res, "SOAKLOG %s %d: %s", serial, k, line);
		if (lf)
			fclose(lf);
		unlink(path);
		k++;
	}
	fclose(cmds);
	r = umount(mnt);
	snprintf(name, sizeof(name), "%s: soak unmount", serial);
	check(name, r == 0, strerror(errno));
	bad |= r != 0;
	fprintf(res, "{\"soak\":\"%s\",\"umount\":%d}\n", serial, r);
	fclose(res);
	return bad;
}

static void step_disk(const char *dev, const char *serial)
{
	static char *line;
	static size_t cap;
	const char *mnt = "/smnt";
	char path[96], name[128], *f[8];
	int index = 0, r, e;
	struct timespec t0, t1;
	FILE *ops;

	snprintf(path, sizeof(path), "/steps/%s.ops", serial);
	ops = fopen(path, "r");
	snprintf(name, sizeof(name), "%s: step file", serial);
	check(name, ops != NULL, path);
	if (!ops)
		return;
	step_handle_check(serial);
	mkdir(mnt, 0755);
	r = mount(dev, mnt, "refs", 0, "experimental_write,commit=5");
	snprintf(name, sizeof(name), "%s: step mount", serial);
	check(name, r == 0, strerror(errno));
	if (r) {
		fclose(ops);
		return;
	}
	clock_gettime(CLOCK_MONOTONIC, &t0);
	while (getline(&line, &cap, ops) > 0) {
		int nf = 0;
		char *p = line;

		line[strcspn(line, "\n")] = 0;
		while (nf < 8 && p) {
			f[nf++] = p;
			p = strchr(p, '\t');
			if (p)
				*p++ = 0;
		}
		step_ranges = -1;
		errno = 0;
		r = step_one(f, nf, mnt);
		e = errno;
		/* on the output disk: console lines mix with kernel messages */
		if (r > 0)
			fprintf(listing, "{\"step\":\"%s\",\"index\":%d,\"result\":\"unsupported\"}\n",
				serial, index);
		else if (r == 0)
			fprintf(listing, "{\"step\":\"%s\",\"index\":%d,\"result\":\"ok\"}\n",
				serial, index);
		else
			fprintf(listing, "{\"step\":\"%s\",\"index\":%d,\"result\":\"%d\"}\n",
				serial, index, e);
		/*
		 * and on the console at once: the crash harness stamps each
		 * line with the host's clock as it arrives (never earlier
		 * than the operation returned; kernel-crash.sh)
		 */
		printf("REFS-OP: %s %d %s%d", serial, index,
		       r > 0 ? "u" : r == 0 ? "ok" : "e", r < 0 ? e : 0);
		if (r < 0 && step_ranges >= 0)
			printf("+%d,%llu,%d", step_ranges, step_bytes, step_new);
		printf("\n");
		fflush(stdout);
		index++;
		if (progress)
			(*progress)++;	/* the watchdog */
	}
	fclose(ops);
	/* handles a step v2 left open (a run cut short) close before the end */
	for (r = 0; r < STEP_HANDLES; r++)
		if (step_hfd[r] >= 0) {
			close(step_hfd[r]);
			step_hfd[r] = -1;
		}
	/* the time the operations took (write performance, 2.1 baseline) */
	clock_gettime(CLOCK_MONOTONIC, &t1);
	printf("REFS-INFO: %s: %d operations in %ld ms\n", serial, index,
	       (long)((t1.tv_sec - t0.tv_sec) * 1000 +
		      (t1.tv_nsec - t0.tv_nsec) / 1000000));
	/*
	 * every file read back through the mount (spec 038 T007: after the
	 * mount turned read-only reads go on); the errors are counted
	 */
	step_reads = step_errs = 0;
	r = nftw(mnt, step_read_one, 16, FTW_PHYS);
	printf("REFS-INFO: %s: read back %d files, %d errors\n", serial,
	       step_reads, step_errs);
	snprintf(name, sizeof(name), "%s: read back after the steps", serial);
	check(name, r == 0, "walk failed");
	snprintf(name, sizeof(name), "%s: step umount", serial);
	check(name, umount(mnt) == 0, strerror(errno));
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

/* The CPU ticks of process @pid and of its children that ended, or 0 */
static unsigned long pid_ticks(const char *pid)
{
	unsigned long ut, st, cut, cst;
	char path[64], buf[512], *p;
	int ppid;
	FILE *f;

	snprintf(path, sizeof(path), "/proc/%.20s/stat", pid);
	f = fopen(path, "r");
	if (!f)
		return 0;
	p = fgets(buf, sizeof(buf), f);
	fclose(f);
	/* after the name: state, ppid, fields 5 to 13, then the four times */
	p = p ? strrchr(buf, ')') : NULL;
	if (!p || sscanf(p + 1, " %*c %d %*d %*d %*d %*d %*u %*u %*u %*u %*u %lu %lu %lu %lu",
			 &ppid, &ut, &st, &cut, &cst) != 5)
		return 0;
	/* kernel threads say nothing about the walk */
	return ppid == 2 || !strcmp(pid, "2") ? 0 : ut + st + cut + cst;
}

/*
 * CPU seconds the init and the programs it started have used, user and
 * system: a long call may be one of a child's
 */
static long walker_cpu(void)
{
	long hz = sysconf(_SC_CLK_TCK);
	unsigned long sum = 0;
	struct dirent *e;
	DIR *d = opendir("/proc");

	if (!d)
		return -1;
	while ((e = readdir(d)))
		if (isdigit((unsigned char)e->d_name[0]))
			sum += pid_ticks(e->d_name);
	closedir(d);
	return hz > 0 ? (long)(sum / (unsigned long)hz) : -1;
}

/*
 * The watchdog: no new entry for 30 s is a hang; every task's stack goes
 * to the console (sysrq t) and the check fails. A killable or
 * interruptible wait escapes the kernel's hung-task detector.
 *
 * One call can take longer without hanging: a read-write mount replays
 * the redo log inside mount(2) (tens of thousands of transactions in
 * suff22/g16, about a minute on a KASAN kernel). Such a call keeps the
 * init on a CPU, a hang does not: a period with no new entry in which the
 * init used at least half its time in CPU is waited out, at most
 * WATCHDOG_BUSY_MAX times in a row (10 minutes), each with a line.
 */
#define WATCHDOG_PERIOD		30
#define WATCHDOG_BUSY_MAX	20

static pid_t watchdog(void)
{
	unsigned long last = (unsigned long)-1;
	pid_t pid = fork();
	long cpu = -1, now;
	int fd, busy = 0;

	if (pid)
		return pid;
	for (;;) {
		sleep(WATCHDOG_PERIOD);
		now = walker_cpu();
		if (*progress != last) {
			last = *progress;
			cpu = now;
			busy = 0;
			continue;
		}
		if (cpu >= 0 && now >= 0 && now - cpu >= WATCHDOG_PERIOD / 2 &&
		    busy < WATCHDOG_BUSY_MAX) {
			busy++;
			printf("REFS-INIT: no new entry for %d s, %ld s of CPU: a long call\n",
			       busy * WATCHDOG_PERIOD, now - cpu);
			fflush(stdout);
			cpu = now;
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
		if (progress)
			(*progress)++;	/* the watchdog */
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
 * serial ends in "older" with checkpoint=older (1.6, spec 091), one whose
 * serial holds "replay" with the log replay into memory (R1, spec 041)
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
	       strstr(serial, "replay") ?
	       "driveletter=D,replay,unverified=replay" : "driveletter=D";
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

/*
 * Spec 041 T027: a volume whose replay the tools refuse; the R1 mount
 * (replay, unverified=replay) must be refused too, with EROFS; the host
 * compares the kernel's reason line with the tools'
 */
static void replay_refused(const char *d, const char *serial)
{
	char dev[32], mnt[32], name[96];
	int r, e;

	snprintf(mnt, sizeof(mnt), "/mnt-%s", d);
	mkdir(mnt, 0755);
	r = mount_disk(d, dev, sizeof(dev), mnt);
	e = errno;
	if (!r)
		umount(mnt);
	printf("REFS-INFO: %s: replay: %s\n", serial,
	       r ? strerror(e) : "mounted");
	snprintf(name, sizeof(name), "%s: log replay refused", serial);
	check(name, r == -1 && e == EROFS, r ? strerror(e) : "mounted");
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
	} else if (strstr(serial, "replayref")) {
		replay_refused(d, serial);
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

/*
 * a dm "linear" device @name: @len sectors of @dev from @start; read-only
 * unless @rw (spec 056: the partition of a space set up read-write)
 */
static int dm_linear(const char *name, const char *dev,
		     unsigned long long start, unsigned long long len, int rw)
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
	io->flags = rw ? 0 : DM_READONLY_FLAG;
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

/* a dm device @name of one @type target over @len sectors with @params */
static int dm_target(const char *name, const char *type,
		     unsigned long long len, const char *params)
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
	ts = (struct dm_target_spec *)(buf + sizeof(*io));
	ts->length = len;
	snprintf(ts->target_type, sizeof(ts->target_type), "%s", type);
	snprintf((char *)(ts + 1), 200, "%s", params);
	if (ioctl(fd, DM_TABLE_LOAD, io))
		goto out;
	dm_hdr(&simple, sizeof(simple), name);
	r = ioctl(fd, DM_DEV_SUSPEND, &simple);		/* resume */
out:
	close(fd);
	return r;
}

/* a target message (dm-log-writes: "mark NAME") */
static int dm_message(const char *name, const char *msg)
{
	char buf[sizeof(struct dm_ioctl) + sizeof(struct dm_target_msg) + 200];
	struct dm_ioctl *io = (struct dm_ioctl *)buf;
	struct dm_target_msg *m;
	int fd = open("/dev/mapper/control", O_RDWR), r;

	if (fd < 0)
		return -1;
	dm_hdr(io, sizeof(buf), name);
	m = (struct dm_target_msg *)(buf + sizeof(*io));
	m->sector = 0;
	snprintf(m->message, 190, "%s", msg);
	r = ioctl(fd, DM_TARGET_MSG, io);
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
		if (dm_linear(part, space, parts[i][0], parts[i][1], 0) ||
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
		/*
		 * spec 034 FR-034, 039 FR-005: writing to a space is
		 * refused, also with the opt-in (the members are attached
		 * read-only, so nothing can change them either way)
		 */
		if (!mount(pdev, mnt, "refs", 0, "experimental_write")) {
			check(name, 0, "rw,experimental_write mount not refused");
			umount(mnt);
		} else {
			printf("REFS-INFO: %s rw,experimental_write refused: %s\n",
			       name, strerror(errno));
		}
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

/*
 * Spec 056 T013: ReFS writing on a space set up read-write. With
 * /spaces-rw.txt (lines "NAME STEP SERIAL..."; the members attached
 * writable by run.sh, REFS_SPACES_RW, always scratch copies), each space
 * is set up with "/sspaces-setup --read-write --name NAME", its ReFS
 * partition mapped writable, and the step file /steps/STEP.ops run on it
 * by step_disk() (mount, operations, read back, unmount; the JSON lines
 * on the output disk as for "rw" disks). Then the partition mapping and
 * the space are removed: the target flushes every member and writes its
 * clean dirty region table (linux-storage-spaces FR-034). One space at a
 * time, in this process. The host checks the members afterwards
 * (sspaces-check, the strict checker, the manifest, Windows).
 */
static int copies_walk(const char *dir, int *entries);

static void step_disk(const char *dev, const char *serial);

/*
 * spec 056 T041: crash cuts across the members of a mirror. The disk of
 * serial rwlwall<N> holds the members back to back (the first line of
 * /steps/<serial>.ops: "members COUNT SECTORS"); a dm-log-writes device
 * over it logs to the disk of serial rwlwlog*, and the members are linear
 * slices of it, so every member write of the space lands in one log in
 * one order. The space is set up read-write, its ReFS partition mounted
 * read-write, ten files written and fsynced one by one (mark f0 to f9
 * after each fsync), three written without a sync (mark unsynced), the
 * volume unmounted (mark umount) and the space removed (mark released).
 * The host cuts the log (tests/lab/spaces-logcut.py).
 */
static void spaces_logged(const char *dev, const char *serial)
{
	static unsigned char blk[65536];
	char path[96], line[128], logdev[32] = "", d[8], sr[64], lw[300];
	char sl[4][300], params[400], mark[32], f[96], space[300], pdev[300];
	unsigned long long msec = 0, parts[8][2];
	const char *mnt = "/lwmnt", *name = "lwspace";
	char *argv[12];
	int nmem = 0, i, n, fd, r, found = 0;
	FILE *ops;

	snprintf(path, sizeof(path), "/steps/%s.ops", serial);
	ops = fopen(path, "r");
	if (!ops || !fgets(line, sizeof(line), ops) ||
	    sscanf(line, "members %d %llu", &nmem, &msec) != 2 ||
	    nmem < 2 || nmem > 4) {
		check("logged cuts: step file", 0, path);
		if (ops)
			fclose(ops);
		return;
	}
	fclose(ops);
	r = load_one("/dm-sspaces.ko");
	check("logged cuts: dm-sspaces load", !r || r == EEXIST, strerror(r));
	for (i = 0; i < 26 && !logdev[0]; i++) {
		snprintf(d, sizeof(d), "vd%c", 'a' + i);
		disk_serial(d, sr, sizeof(sr));
		if (!strncmp(sr, "rwlwlog", 7))
			snprintf(logdev, sizeof(logdev), "/dev/%s", d);
	}
	snprintf(params, sizeof(params), "%s %s", dev, logdev);
	r = !logdev[0] || dm_target("lw", "log-writes", nmem * msec, params) ||
	    dm_dev("lw", lw, sizeof(lw));
	check("logged cuts: log-writes device", !r, logdev);
	if (r)
		return;
	for (i = 0; i < nmem; i++) {
		char nm[8];

		snprintf(nm, sizeof(nm), "lwm%d", i);
		if (dm_linear(nm, lw, i * msec, msec, 1) ||
		    dm_dev(nm, sl[i], sizeof(sl[i]))) {
			check("logged cuts: member slices", 0, nm);
			goto out;
		}
	}
	n = 0;
	argv[n++] = "/sspaces-setup";
	argv[n++] = "--read-write";
	argv[n++] = "--name";
	argv[n++] = (char *)name;
	for (i = 0; i < nmem; i++)
		argv[n++] = sl[i];
	argv[n] = NULL;
	r = run_prog(argv) || dm_dev(name, space, sizeof(space));
	check("logged cuts: sspaces-setup --read-write", !r, "failed");
	if (r)
		goto out;
	dm_message("lw", "mark setup");
	mkdir(mnt, 0755);
	n = gpt_parts(space, parts, 8);
	for (i = 0; i < n && !found; i++) {
		if (dm_linear("lwpart", space, parts[i][0], parts[i][1], 1) ||
		    dm_dev("lwpart", pdev, sizeof(pdev))) {
			dm_remove("lwpart");
			continue;
		}
		/* the ReFS partition: the one that mounts read-only */
		found = !mount(pdev, mnt, "refs", MS_RDONLY, "");
		if (found)
			umount(mnt);
		else
			dm_remove("lwpart");
	}
	check("logged cuts: ReFS partition (read-only probe)", found,
	      strerror(errno));
	if (found) {
		found = !mount(pdev, mnt, "refs", 0, "experimental_write");
		if (!found)
			dm_remove("lwpart");
	}
	check("logged cuts: read-write mount", found, strerror(errno));
	if (!found)
		goto unset;
	for (i = 0; i < 13; i++) {
		memset(blk, 0x40 + i, sizeof(blk));
		snprintf(f, sizeof(f), "%s/%s%d.bin", mnt, i < 10 ? "f" : "u", i);
		fd = open(f, O_CREAT | O_WRONLY | O_TRUNC, 0644);
		r = fd >= 0 && write(fd, blk, sizeof(blk)) == sizeof(blk) &&
		    (i >= 10 || !fsync(fd));
		if (fd >= 0)
			close(fd);
		if (!r) {
			check("logged cuts: a file of the script", 0, f);
			break;
		}
		if (i < 10) {
			snprintf(mark, sizeof(mark), "mark f%d", i);
			dm_message("lw", mark);
		}
	}
	dm_message("lw", "mark unsynced");
	check("logged cuts: umount", umount(mnt) == 0, strerror(errno));
	dm_message("lw", "mark umount");
	dm_remove("lwpart");
unset:
	argv[0] = "/sspaces-setup";
	argv[1] = "--remove";
	argv[2] = (char *)name;
	argv[3] = NULL;
	check("logged cuts: sspaces-setup --remove", run_prog(argv) == 0,
	      "failed");
	dm_message("lw", "mark released");
	printf("REFS-INFO: logged cuts: script done (marks setup, f0-f9, unsynced, umount, released)\n");
out:
	for (i = 0; i < 4; i++) {
		char nm[8];

		snprintf(nm, sizeof(nm), "lwm%d", i);
		dm_remove(nm);
	}
	dm_remove("lw");
}

/* the first folder below @dir whose listing fails, into @bad; 0 if none */
static int diff_find(const char *dir, char *bad, size_t len, int *err)
{
	struct dirent *de;
	char path[512];
	DIR *d = opendir(dir);

	if (!d) {
		*err = errno;
		snprintf(bad, len, "%s", dir);
		return 1;
	}
	errno = 0;
	while ((de = readdir(d))) {
		struct stat st;

		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..") ||
		    !strcmp(de->d_name, ".refs-streams"))
			continue;
		snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
		if (lstat(path, &st)) {
			*err = errno;
			snprintf(bad, len, "%s", dir);
			closedir(d);
			return 1;
		}
		if (S_ISDIR(st.st_mode) && diff_find(path, bad, len, err)) {
			closedir(d);
			return 1;
		}
		errno = 0;
	}
	if (errno) {
		*err = errno;
		snprintf(bad, len, "%s", dir);
		closedir(d);
		return 1;
	}
	closedir(d);
	return 0;
}

/*
 * spec 056 FR-012, T035: a mirror whose copies differ in a page, without
 * views. A read of it fails with EIO; a change in that folder fails and
 * turns the mount read-only; nothing is repaired (the host checks the
 * damaged byte afterwards).
 */
static void spaces_diff(const char *name, const char *pdev)
{
	const char *mnt = "/rwprobe";
	char what[160], bad[512], f[600];
	struct statfs sf;
	int r, err = 0, fd;

	int rw;

	/*
	 * the write gates walk the tables at a read-write mount: a page they
	 * read that gives EIO refuses writing (EROFS, "the write gates
	 * failed"); the volume is then read read-only
	 */
	r = mount(pdev, mnt, "refs", 0, "experimental_write");
	rw = !r;
	printf("REFS-TEST: %s: diff: read-write mount %s\n", name,
	       rw ? "taken" : strerror(errno));
	snprintf(what, sizeof(what), "%s: diff: a mount (read-write, or read-only after a refusal)",
		 name);
	if (!rw) {
		check("diff: read-write refused with EROFS", errno == EROFS,
		      strerror(errno));
		r = mount(pdev, mnt, "refs", MS_RDONLY, "");
	}
	check(what, r == 0, strerror(errno));
	if (r)
		return;
	r = diff_find(mnt, bad, sizeof(bad), &err);
	printf("REFS-TEST: %s: diff: first failing folder %s (%s)\n", name,
	       r ? bad : "none", r ? strerror(err) : "-");
	snprintf(what, sizeof(what), "%s: diff: the read gives EIO", name);
	check(what, r && err == EIO, r ? strerror(err) : "no failure");
	if (!rw) {
		/* FR-012: a remount to read-write is refused the same way */
		r = mount(NULL, mnt, NULL, MS_REMOUNT, "experimental_write");
		snprintf(what, sizeof(what), "%s: diff: a remount to read-write is refused",
			 name);
		check(what, r == -1, "accepted");
		snprintf(what, sizeof(what), "%s: diff: the mount stays read-only",
			 name);
		check(what, !statfs(mnt, &sf) && (sf.f_flags & ST_RDONLY),
		      "writable");
	}
	if (r && rw) {
		snprintf(f, sizeof(f), "%s/diff-probe.txt", bad);
		fd = open(f, O_CREAT | O_WRONLY | O_TRUNC, 0644);
		if (fd >= 0) {
			r = write(fd, "x", 1) == 1 && !fsync(fd);
			close(fd);
		} else {
			r = 0;
		}
		snprintf(what, sizeof(what), "%s: diff: a change in that folder fails",
			 name);
		check(what, !r, "succeeded");
		snprintf(what, sizeof(what), "%s: diff: the mount is read-only then",
			 name);
		check(what, !statfs(mnt, &sf) && (sf.f_flags & ST_RDONLY),
		      "still writable");
	}
	snprintf(what, sizeof(what), "%s: diff: umount", name);
	check(what, umount(mnt) == 0, strerror(errno));
}

/*
 * spec 056, linux-storage-spaces T037: a whole space served by
 * sspaces-export --read-write and attached through QEMU's nbd client
 * (serial rwnbdsp<N>): its ReFS partition mapped with dm-linear and the
 * step file of the serial run on it.
 */
static void nbd_space_step(const char *dev, const char *serial)
{
	unsigned long long parts[8][2];
	char part[64], pdev[300], what[128];
	const char *mnt = "/rwprobe";
	int n, i, found = 0;

	mkdir(mnt, 0755);
	n = gpt_parts(dev, parts, 8);
	for (i = 0; i < n && !found; i++) {
		snprintf(part, sizeof(part), "%s-part", serial);
		if (dm_linear(part, dev, parts[i][0], parts[i][1], 1) ||
		    dm_dev(part, pdev, sizeof(pdev))) {
			dm_remove(part);
			continue;
		}
		if (!mount(pdev, mnt, "refs", MS_RDONLY, "")) {
			umount(mnt);
			found = 1;
		} else {
			dm_remove(part);
		}
	}
	snprintf(what, sizeof(what), "%s: ReFS partition on the nbd space",
		 serial);
	check(what, found, "none mounts");
	if (!found)
		return;
	printf("REFS-INFO: %s: step on %s (nbd space %s)\n", serial, pdev, dev);
	step_disk(pdev, serial);
	dm_remove(part);
}

/*
 * spec 056 TR-002, linux-storage-spaces TR-001 (marks at setup): files
 * written and fsynced one by one; each line REFS-DURABLE names a file
 * whose fsync returned. Then writing goes on without syncs until the host
 * kills the VM (never a clean remove).
 */
static void spaces_kill(const char *name, const char *pdev)
{
	static unsigned char blk[1 << 20];
	const char *mnt = "/rwprobe";
	char what[160], f[64];
	int fd, i, r;

	r = mount(pdev, mnt, "refs", 0, "experimental_write");
	snprintf(what, sizeof(what), "%s: kill: read-write mount", name);
	check(what, r == 0, strerror(errno));
	if (r)
		return;
	for (i = 0; i < 100000; i++) {
		memset(blk, i & 0xff, sizeof(blk));
		snprintf(f, sizeof(f), "%s/k%05d.bin", mnt, i);
		fd = open(f, O_CREAT | O_WRONLY | O_TRUNC, 0644);
		if (fd < 0)
			break;
		r = write(fd, blk, sizeof(blk)) == sizeof(blk);
		if (r && i < 40)
			r = !fsync(fd);
		close(fd);
		if (!r)
			break;
		if (i < 40) {
			printf("REFS-DURABLE: %s k%05d.bin\n", name, i);
			fflush(stdout);
		}
	}
	printf("REFS-INFO: %s: kill: writing ended at file %d (not killed?)\n",
	       name, i);
}

/*
 * spec 056 FR-010, TR-003: a thin space filled past its allocated slabs.
 * The ReFS partition @pdev is mounted read-write and one file grows in
 * 1 MiB writes with an fsync every 16 MiB until a call fails; that error
 * must be EIO (the device's ENOSPC at writeback or commit, OQ-03) or
 * ENOSPC from the volume itself, the mount must then be read-only, and
 * the files synced before stay readable. The host checks the log line
 * that names the thin space.
 */
static void spaces_fill(const char *name, const char *pdev)
{
	static char blk[1 << 20];
	const char *mnt = "/rwprobe";
	char what[160], f[64];
	struct statfs sf;
	long long mib = 0;
	int fd, r, err = 0;

	r = mount(pdev, mnt, "refs", 0, "experimental_write");
	snprintf(what, sizeof(what), "%s: fill: read-write mount", name);
	check(what, r == 0, strerror(errno));
	if (r)
		return;
	snprintf(f, sizeof(f), "%s/fill-early.bin", mnt);
	memset(blk, 0x6b, sizeof(blk));
	fd = open(f, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	r = fd >= 0 && write(fd, blk, sizeof(blk)) == sizeof(blk) && !fsync(fd);
	if (fd >= 0)
		close(fd);
	snprintf(what, sizeof(what), "%s: fill: a synced file first", name);
	check(what, r, strerror(errno));
	snprintf(f, sizeof(f), "%s/fill.bin", mnt);
	fd = open(f, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	while (fd >= 0 && mib < (64LL << 10)) {	/* at most 64 GiB */
		if (write(fd, blk, sizeof(blk)) != sizeof(blk)) {
			err = errno;
			break;
		}
		mib++;
		if (!(mib % 16) && fsync(fd)) {
			err = errno;
			break;
		}
	}
	if (fd >= 0 && !err && fsync(fd))
		err = errno;
	if (fd >= 0)
		close(fd);
	printf("REFS-TEST: %s: fill: %lld MiB written, then %s\n", name, mib,
	       err ? strerror(err) : "no error");
	snprintf(what, sizeof(what), "%s: fill: the write past the slabs fails with EIO or ENOSPC",
		 name);
	check(what, err == EIO || err == ENOSPC || err == EROFS,
	      err ? strerror(err) : "no error");
	/* a commit after the failure, then the mode */
	sync();
	snprintf(what, sizeof(what), "%s: fill: the mount is read-only afterwards",
		 name);
	check(what, err == ENOSPC ||
	      (!statfs(mnt, &sf) && (sf.f_flags & ST_RDONLY)),
	      "still writable");
	snprintf(f, sizeof(f), "%s/fill-early.bin", mnt);
	fd = open(f, O_RDONLY);
	r = fd >= 0 && read(fd, blk, sizeof(blk)) == sizeof(blk) &&
	    blk[0] == 0x6b && blk[sizeof(blk) - 1] == 0x6b;
	if (fd >= 0)
		close(fd);
	snprintf(what, sizeof(what), "%s: fill: the synced file still reads", name);
	check(what, r, "differs or unreadable");
	snprintf(what, sizeof(what), "%s: fill: umount", name);
	check(what, umount(mnt) == 0, strerror(errno));
}

/*
 * spec 056 T079: the read-only views of a space set up with
 * --copy-views (NAME-c0, NAME-c1, ...), each mapped at the ReFS
 * partition's place (@start, @len sectors); the mounted partition @pdev
 * mounted read-only and read-write with copy= on them and walked. The
 * host damaged one copy of a page the walk reads; the report lines are
 * checked in the console by the host.
 */
static void spaces_copies(const char *name, const char *pdev,
			  unsigned long long start, unsigned long long len)
{
	char view[96], vdev[300], vpart[96], vpdev[4][300], opts[1400], what[160];
	const char *mnt = "/rwprobe";
	int n, k, r, entries;

	for (n = 0; n < 4; n++) {
		snprintf(view, sizeof(view), "%s-c%d", name, n);
		if (dm_dev(view, vdev, sizeof(vdev)))
			break;
		snprintf(vpart, sizeof(vpart), "%s-c%dpart", name, n);
		if (dm_linear(vpart, vdev, start, len, 0) ||
		    dm_dev(vpart, vpdev[n], sizeof(vpdev[n]))) {
			check(name, 0, "a view's partition cannot be mapped");
			n = -1;
			break;
		}
	}
	snprintf(what, sizeof(what), "%s: copies: views of the space", name);
	check(what, n >= 2, "fewer than 2 views");
	/* the KUnit suites fill the log's rate limit: let it reset */
	sleep(6);
	if (n < 2)
		goto out;
	opts[0] = 0;
	for (k = 0; k < n; k++)
		snprintf(opts + strlen(opts), sizeof(opts) - strlen(opts),
			 "%scopy=%s", k ? "," : "", vpdev[k]);
	for (k = 0; k < 2; k++) {
		char o2[1500];
		struct statfs sf;

		/*
		 * mount(2) cannot pass rw: the driver writes only with
		 * experimental_write (the alias), else it stays read-only
		 */
		snprintf(o2, sizeof(o2), "%s%s", opts,
			 k ? ",experimental_write" : "");
		r = mount(pdev, mnt, "refs", k ? 0 : MS_RDONLY, o2);
		snprintf(what, sizeof(what), "%s: copies: %s mount with %d views",
			 name, k ? "read-write" : "read-only", n);
		check(what, r == 0, strerror(errno));
		if (r)
			continue;
		snprintf(what, sizeof(what), "%s: copies: %s mount is %s", name,
			 k ? "read-write" : "read-only",
			 k ? "writable" : "read-only");
		check(what, !statfs(mnt, &sf) &&
		      !!(sf.f_flags & ST_RDONLY) == !k, "wrong mode");
		entries = 0;
		snprintf(what, sizeof(what), "%s: copies: %s walk", name,
			 k ? "read-write" : "read-only");
		check(what, copies_walk(mnt, &entries) == 0 && entries > 0,
		      "an entry failed");
		printf("REFS-TEST: %s: copies: %d entries (%s)\n", name, entries,
		       k ? "read-write" : "read-only");
		if (k) {
			/* a write that commits: the mount really writes */
			static char blk[4096];
			char f[64];
			int fd, w = -1;

			memset(blk, 0x5a, sizeof(blk));
			snprintf(f, sizeof(f), "%s/copies-probe.bin", mnt);
			fd = open(f, O_CREAT | O_WRONLY | O_TRUNC, 0644);
			if (fd >= 0) {
				w = write(fd, blk, sizeof(blk)) == sizeof(blk) &&
				    !fsync(fd) ? 0 : -1;
				close(fd);
			}
			snprintf(what, sizeof(what), "%s: copies: a file written and synced",
				 name);
			check(what, w == 0, strerror(errno));
		}
		snprintf(what, sizeof(what), "%s: copies: %s umount", name,
			 k ? "read-write" : "read-only");
		check(what, umount(mnt) == 0, strerror(errno));
	}
out:
	for (k = 0; k < 4; k++) {
		snprintf(vpart, sizeof(vpart), "%s-c%dpart", name, k);
		dm_remove(vpart);
		snprintf(view, sizeof(view), "%s-c%d", name, k);
		dm_remove(view);
	}
}

static void spaces_rw(void)
{
	static char line[1024];
	FILE *f = fopen("/spaces-rw.txt", "r");
	int r, idx = 0;

	if (!f)
		return;
	r = load_one("/dm-sspaces.ko");
	check("dm-sspaces load (read-write)", !r || r == EEXIST, strerror(r));
	while (fgets(line, sizeof(line), f)) {
		char *argv[40], *tok, *save = NULL, name[64], step[64];
		char space[300], part[80], pdev[300], devs[30][32];
		unsigned long long parts[8][2];
		const char *mnt = "/rwprobe";
		int argc = 0, n, i, found = 0;

		if (line[0] == '\n' || line[0] == '#')
			continue;
		tok = strtok_r(line, " \t\n", &save);
		if (!tok)
			continue;
		snprintf(name, sizeof(name), "%s", tok);
		tok = strtok_r(NULL, " \t\n", &save);
		if (!tok) {
			check(name, 0, "no step file named");
			continue;
		}
		snprintf(step, sizeof(step), "%s", tok);
		argv[argc++] = "/sspaces-setup";
		argv[argc++] = "--read-write";
		/* spec 056 T079: the step "copies" sets up the views as well */
		argv[argc++] = strcmp(step, "copies") ? "--read-write" :
			       "--copy-views";
		argv[argc++] = "--name";
		argv[argc++] = name;
		while (argc < 34 && (tok = strtok_r(NULL, " \t\n", &save))) {
			if (disk_by_serial(tok, devs[argc - 5],
					   sizeof(devs[0]))) {
				check(name, 0, "a member disk is not attached");
				argc = -1;
				break;
			}
			argv[argc] = devs[argc - 5];
			argc++;
		}
		if (argc < 6)
			continue;
		argv[argc] = NULL;
		r = run_prog(argv);
		if (r || dm_dev(name, space, sizeof(space))) {
			/* exit status 3: refused for writing, listed as such */
			printf("REFS-INFO: %s: sspaces-setup --read-write %s (%d)\n",
			       name, r == 3 ? "refused" : "failed", r);
			check(name, r == 3, "sspaces-setup --read-write failed");
			continue;
		}
		snprintf(part, sizeof(part), "%s-rwpart%02d", name, idx++);
		mkdir(mnt, 0755);
		n = gpt_parts(space, parts, 8);
		/* the ReFS partition: the one that mounts read-only */
		for (i = 0; i < n && !found; i++) {
			if (dm_linear(part, space, parts[i][0], parts[i][1], 1) ||
			    dm_dev(part, pdev, sizeof(pdev))) {
				dm_remove(part);
				continue;
			}
			if (!mount(pdev, mnt, "refs", MS_RDONLY, "")) {
				umount(mnt);
				found = 1;
			} else {
				dm_remove(part);
			}
		}
		if (!found) {
			check(name, 0, "no ReFS partition on the space");
		} else {
			printf("REFS-INFO: %s: read-write on %s (%s), step %s\n",
			       name, pdev, space, step);
			if (!strcmp(step, "copies"))
				spaces_copies(name, pdev, parts[i - 1][0],
					      parts[i - 1][1]);
			else if (!strcmp(step, "fill"))
				spaces_fill(name, pdev);
			else if (!strcmp(step, "kill"))
				spaces_kill(name, pdev);
			else if (!strcmp(step, "diff"))
				spaces_diff(name, pdev);
			else
				step_disk(pdev, step);
			dm_remove(part);
		}
		argv[0] = "/sspaces-setup";
		argv[1] = "--remove";
		argv[2] = name;
		argv[3] = NULL;
		check(name, run_prog(argv) == 0,
		      "sspaces-setup --remove failed");
	}
	fclose(f);
}

/*
 * Spec 038 T022: fsfreeze. On disk @dev (serial rwfrz<N>): files written,
 * FIFREEZE, the whole device copied to the next disk (serial
 * rwcopy<N+1>, all-zero MiB chunks skipped: the host made it sparse),
 * FITHAW, one more file. The host checks the copy: a clean volume with
 * the files of before the freeze.
 */
#ifndef FIFREEZE
#define FIFREEZE	_IOWR('X', 119, int)
#define FITHAW		_IOWR('X', 120, int)
#endif
static void freeze_checks(const char *dev, const char *serial)
{
	static unsigned char buf[CHUNK];
	const char *mnt = "/fmnt";
	char name[160], copy[32], cdev[32];
	int r, fd, in, out, ok = 1;
	off_t off = 0;
	ssize_t n;

#define FCHECK(what, cond, detail) do { \
		snprintf(name, sizeof(name), "%s: %s", serial, what); \
		check(name, cond, detail); \
	} while (0)
	mkdir(mnt, 0755);
	snprintf(copy, sizeof(copy), "rwcopy%d", atoi(serial + 5) + 1);
	r = disk_by_serial(copy, cdev, sizeof(cdev));
	FCHECK("copy disk", r == 0, copy);
	if (r)
		return;
	r = mount(dev, mnt, "refs", 0, "experimental_write");
	FCHECK("mount", r == 0, strerror(errno));
	if (r)
		return;
	FCHECK("files before the freeze", mkdir("/fmnt/f", 0755) == 0 &&
	       wpattern("/fmnt/f/a", O_CREAT, 0, 50000, 31) &&
	       wpattern("/fmnt/f/z", O_CREAT, 0, 300000, 41), strerror(errno));
	fd = open(mnt, O_RDONLY | O_DIRECTORY);
	r = fd >= 0 ? ioctl(fd, FIFREEZE, 0) : -1;
	FCHECK("FIFREEZE", r == 0, strerror(errno));
	if (!r) {
		in = open(dev, O_RDONLY);
		out = open(cdev, O_WRONLY);
		ok = in >= 0 && out >= 0;
		while (ok && (n = pread(in, buf, CHUNK, off)) > 0) {
			ssize_t i;

			for (i = 0; i < n && !buf[i]; i++)
				;
			if (i < n)
				ok = pwrite(out, buf, n, off) == n;
			off += n;
		}
		if (out >= 0 && (fsync(out) || close(out)))
			ok = 0;
		if (in >= 0)
			close(in);
		FCHECK("device copied while frozen", ok && off > 0, strerror(errno));
		r = ioctl(fd, FITHAW, 0);
		FCHECK("FITHAW", r == 0, strerror(errno));
	}
	if (fd >= 0)
		close(fd);
	FCHECK("a file after the thaw", wpattern("/fmnt/f/b", O_CREAT, 0, 7000, 37) &&
	       wcheck("/fmnt/f/a", 0, 50000, 31), strerror(errno));
	FCHECK("umount", umount(mnt) == 0, strerror(errno));
#undef FCHECK
}

/*
 * Spec 038 T018: a volume filled to ENOSPC through write(2) (serial
 * rwfill<N>): the write that does not fit fails at the call, the data
 * accepted before all reach the volume (fsync returns 0: no writeback
 * error), deletes work and free the space again.
 */
static void fill_checks(const char *dev, const char *serial)
{
	static unsigned char buf[CHUNK];
	const char *mnt = "/lmnt";
	char name[160], detail[160];
	unsigned long long total = 0;
	struct statfs sf;
	int r, fd, err = 0;
	ssize_t n;

#define LCHECK(what, cond, d) do { \
		snprintf(name, sizeof(name), "%s: %s", serial, what); \
		check(name, cond, d); \
	} while (0)
	mkdir(mnt, 0755);
	r = mount(dev, mnt, "refs", 0, "experimental_write");
	LCHECK("mount", r == 0, strerror(errno));
	if (r)
		return;
	memset(buf, 0x5a, sizeof(buf));
	fd = open("/lmnt/big", O_WRONLY | O_CREAT | O_EXCL, 0644);
	LCHECK("create", fd >= 0, strerror(errno));
	if (fd < 0) {
		umount(mnt);
		return;
	}
	for (;;) {
		n = write(fd, buf, sizeof(buf));
		if (n > 0)
			total += n;
		if (n != (ssize_t)sizeof(buf)) {
			if (n < 0)
				err = errno;
			else
				err = write(fd, buf, sizeof(buf)) < 0 ? errno : 0;
			break;
		}
		if (progress)
			(*progress)++;	/* the watchdog */
	}
	snprintf(detail, sizeof(detail), "errno %d after %llu bytes", err, total);
	printf("REFS-INFO: %s: filled: %s\n", serial, detail);
	LCHECK("ENOSPC at the write", err == ENOSPC && total > (64ULL << 20), detail);
	LCHECK("fsync after ENOSPC (no writeback error)", fsync(fd) == 0,
	       strerror(errno));
	LCHECK("close", close(fd) == 0, strerror(errno));
	LCHECK("statfs on a full volume", statfs(mnt, &sf) == 0, strerror(errno));
	printf("REFS-INFO: %s: f_bfree %llu of %llu\n", serial,
	       (unsigned long long)sf.f_bfree, (unsigned long long)sf.f_blocks);
	LCHECK("delete on a full volume", unlink("/lmnt/big") == 0,
	       strerror(errno));
	fd = open(mnt, O_RDONLY | O_DIRECTORY);
	LCHECK("syncfs after the delete", fd >= 0 && syncfs(fd) == 0,
	       strerror(errno));
	if (fd >= 0)
		close(fd);
	LCHECK("a file after the delete", wpattern("/lmnt/after", O_CREAT, 0,
						   1 << 20, 43), strerror(errno));
	LCHECK("umount", umount(mnt) == 0, strerror(errno));
#undef LCHECK
}

/*
 * Spec 038 T017 (F-WR-052): on a copy of the lab's data-digest image (one
 * byte of the first unit of \int\a1k changed; serial rwint<N>) writes
 * into the bad unit fail with EIO at the call, also one that covers the
 * whole page; nothing is written (the host compares the image).
 */
static void intg_checks(const char *dev, const char *serial)
{
	static unsigned char buf[4096];
	const char *mnt = "/imnt";
	char name[160];
	int r, fd;
	ssize_t n;

#define ICHECK(what, cond, d) do { \
		snprintf(name, sizeof(name), "%s: %s", serial, what); \
		check(name, cond, d); \
	} while (0)
	mkdir(mnt, 0755);
	r = mount(dev, mnt, "refs", 0, "experimental_write");
	ICHECK("mount", r == 0, strerror(errno));
	if (r)
		return;
	memset(buf, 0x61, sizeof(buf));
	fd = open("/imnt/int/a1k", O_WRONLY);
	ICHECK("open", fd >= 0, strerror(errno));
	if (fd >= 0) {
		n = pwrite(fd, buf, 100, 500);
		ICHECK("100 bytes at 500: EIO", n < 0 && errno == EIO,
		       n < 0 ? strerror(errno) : "written");
		n = pwrite(fd, buf, 1024, 0);
		ICHECK("1024 bytes at 0: EIO", n < 0 && errno == EIO,
		       n < 0 ? strerror(errno) : "written");
		n = pwrite(fd, buf, 4096, 0);
		ICHECK("a whole page at 0: EIO", n < 0 && errno == EIO,
		       n < 0 ? strerror(errno) : "written");
		ICHECK("fsync", fsync(fd) == 0, strerror(errno));
		close(fd);
	}
	ICHECK("umount", umount(mnt) == 0, strerror(errno));
#undef ICHECK
}

/*
 * Spec 038 T010 (F-WR-082): a crash before the last close of a file
 * unlinked while open (serial rwpend<N>, kernel-crash.sh --pending):
 * /p/held written and synced, opened, unlinked, the volume synced (the
 * hidden state committed), then "REFS-KILLME" on the console and the
 * init waits: the host kills QEMU. The file must come back.
 */
static void pend_checks(const char *dev, const char *serial)
{
	const char *mnt = "/pmnt";
	char name[160];
	int r, fd, dfd;

	mkdir(mnt, 0755);
	r = mount(dev, mnt, "refs", 0, "experimental_write");
	snprintf(name, sizeof(name), "%s: mount", serial);
	check(name, r == 0, strerror(errno));
	if (r)
		return;
	r = mkdir("/pmnt/p", 0755) || !wpattern("/pmnt/p/held", O_CREAT, 0, 20000, 47) ||
	    !wpattern("/pmnt/p/kept", O_CREAT, 0, 3000, 53);
	dfd = open(mnt, O_RDONLY | O_DIRECTORY);
	r = r || dfd < 0 || syncfs(dfd);
	fd = open("/pmnt/p/held", O_RDWR);
	r = r || fd < 0 || unlink("/pmnt/p/held") ||
	    pwrite(fd, "x", 1, 0) != 1 || fsync(fd) || syncfs(dfd);
	snprintf(name, sizeof(name), "%s: open, unlink, sync", serial);
	check(name, !r, strerror(errno));
	printf("REFS-KILLME: %s\n", serial);
	fflush(stdout);
	for (;;)
		pause();
}

/*
 * F-USN-010 (Q-104 parts 3 and 4): names deleted while a file is open,
 * on a copy of a lab step image with the change journal (serial
 * rwusn7x<N> for a 3.7 volume, rwusn14x<N> for 3.14; the host reads
 * the records with refs-usn). In \tm: on 3.7 the names held by open
 * files go at their close; on 3.14 the unlink is a POSIX delete.
 */
static int usn_mk(const char *path, const char *data)
{
	int fd = open(path, O_CREAT | O_WRONLY | O_TRUNC, 0644);
	int r = fd < 0 || write(fd, data, strlen(data)) != (ssize_t)strlen(data);

	if (fd >= 0)
		r |= close(fd);
	return r;
}

/*
 * Per-handle reasons (F-WR-032, F-WR-060 part 2, F-USN-008), the same on
 * 3.7 and 3.14, in \tm under names starting with w (the host's list in
 * write-itest.sh): a create written twice with an fsync between, a
 * rewrite (O_TRUNC, two writes), an append, an overwrite in place, an
 * overwrite past the end, a truncate through the file and one by path, a
 * mapped write, a fallocate past the end. Each handle closes before its
 * data are written back (commit= is 5 s): the records are the handle's.
 */
static int usn_wr(const char *path, int flags, off_t at, const char *a,
		  const char *b, bool sync)
{
	int fd = open(path, flags, 0644);
	int r = fd < 0;

	if (!r && a)
		r = (at < 0 ? write(fd, a, strlen(a)) :
		     pwrite(fd, a, strlen(a), at)) != (ssize_t)strlen(a);
	if (!r && sync)
		r = fsync(fd);
	if (!r && b)
		r = write(fd, b, strlen(b)) != (ssize_t)strlen(b);
	if (fd >= 0)
		r |= close(fd);
	return r;
}

static int usn_handles(void)
{
	const char *w = "/umnt/tm/";
	char p[64];
	int r, fd;
	char *m;

	snprintf(p, sizeof(p), "%swc1", w);
	r = usn_wr(p, O_CREAT | O_WRONLY | O_TRUNC, -1, "first", "second", true);
	snprintf(p, sizeof(p), "%swt1", w);
	r = r || usn_mk(p, "a longer content");
	r = r || usn_wr(p, O_WRONLY | O_TRUNC, -1, "new", "er", false);
	snprintf(p, sizeof(p), "%swa1", w);
	r = r || usn_mk(p, "base");
	r = r || usn_wr(p, O_WRONLY | O_APPEND, -1, "+one", "+two", false);
	snprintf(p, sizeof(p), "%swo1", w);
	r = r || usn_mk(p, "0123456789");
	r = r || usn_wr(p, O_WRONLY, 2, "ab", NULL, false);
	snprintf(p, sizeof(p), "%swe1", w);
	r = r || usn_mk(p, "0123456789");
	r = r || usn_wr(p, O_WRONLY, 8, "abcd", NULL, false);
	snprintf(p, sizeof(p), "%swf1", w);
	r = r || usn_mk(p, "0123456789");
	fd = open(p, O_RDWR);
	r = r || fd < 0 || ftruncate(fd, 4) || close(fd);
	snprintf(p, sizeof(p), "%swp1", w);
	r = r || usn_mk(p, "0123456789") || truncate(p, 3);
	snprintf(p, sizeof(p), "%swm1", w);
	r = r || usn_mk(p, "0123456789");
	fd = r ? -1 : open(p, O_RDWR);
	m = fd < 0 ? MAP_FAILED :
	    mmap(NULL, 10, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	r = r || m == MAP_FAILED;
	if (!r) {
		m[1] = 'M';
		r = munmap(m, 10);
	}
	r |= fd >= 0 && close(fd);
	snprintf(p, sizeof(p), "%swx1", w);
	r = r || usn_mk(p, "0123456789");
	fd = r ? -1 : open(p, O_RDWR);
	r = r || fd < 0 || fallocate(fd, 0, 0, 8192) || close(fd);
	return r;
}

/*
 * Files open across the end of a write session (038 IMPL-NOTES,
 * 2026-12-09): a freeze and a thaw, a remount to read-only and back. On
 * 3.7 the open periods of F-USN-010 (and a name deleted while held) must
 * live on into the new session: the close used to read the old one's
 * freed list (KASAN). Names start with q (not in the host's lists).
 */
static int usn_sess_freeze(void)
{
	int fd, dfd, r;
	char buf[8] = "";

	r = usn_mk("/umnt/tm/qf1", "frozen");
	fd = r ? -1 : open("/umnt/tm/qf1", O_RDWR);
	dfd = open("/umnt", O_RDONLY | O_DIRECTORY);
	r = r || fd < 0 || dfd < 0 || ioctl(dfd, FIFREEZE, 0) ||
	    ioctl(dfd, FITHAW, 0) || pwrite(fd, "F", 1, 0) != 1;
	if (fd >= 0)
		r |= close(fd);
	if (dfd >= 0)
		r |= close(dfd);
	fd = r ? -1 : open("/umnt/tm/qf1", O_RDONLY);
	r = r || fd < 0 || read(fd, buf, 6) != 6 || memcmp(buf, "Frozen", 6);
	if (fd >= 0)
		r |= close(fd);
	return r;
}

static int usn_sess_remount(bool v7)
{
	struct stat st;
	int a, b = -1, r;

	r = usn_mk("/umnt/tm/qr1", "remount") ||
	    usn_mk("/umnt/tm/qa1", "held");
	a = r ? -1 : open("/umnt/tm/qr1", O_RDONLY);
	/* 3.7: a name of a file with two deleted while held */
	r = r || a < 0 || link("/umnt/tm/qa1", "/umnt/tm/qb1");
	b = r || !v7 ? -1 : open("/umnt/tm/qa1", O_RDONLY);
	r = r || (v7 && (b < 0 || unlink("/umnt/tm/qa1")));
	r = r || mount(NULL, "/umnt", NULL, MS_REMOUNT | MS_RDONLY, NULL) ||
	    mount(NULL, "/umnt", NULL, MS_REMOUNT, "experimental_write");
	if (a >= 0)
		r |= close(a);
	if (b >= 0)
		r |= close(b);
	/* the held name went at its close, in the new session */
	r = r || (v7 && (!access("/umnt/tm/qa1", F_OK) ||
			 stat("/umnt/tm/qb1", &st) || st.st_nlink != 1));
	return r || usn_mk("/umnt/tm/qn1", "after");
}

static void usn_checks(const char *dev, const char *serial)
{
	const char *mnt = "/umnt";
	char name[160];
	struct stat st;
	int r, a, b;
	bool v7;

#define UCHECK(what, cond) do { \
		snprintf(name, sizeof(name), "%s: %s", serial, what); \
		check(name, cond, strerror(errno)); \
	} while (0)
	mkdir(mnt, 0755);
	r = mount(dev, mnt, "refs", 0, "experimental_write");
	UCHECK("mount", r == 0);
	if (r)
		return;
	v7 = !strncmp(serial, "rwusn7x", 7);
	/* first: 3.14's nameless delete stays the last record */
	if (!access("/umnt/tm", F_OK))
		UCHECK("per-handle reasons", !usn_handles());
	if (!access("/umnt/tm", F_OK)) {
		UCHECK("open across a freeze", !usn_sess_freeze());
		UCHECK("open across a remount ro and rw",
		       !usn_sess_remount(v7));
	}
	if (!access("/umnt/tm", F_OK) && v7) {
		/* one handle through the deleted name: both at its close */
		r = usn_mk("/umnt/tm/ka1", "one");
		a = open("/umnt/tm/ka1", O_RDONLY);
		r = r || a < 0 || link("/umnt/tm/ka1", "/umnt/tm/kb1") ||
		    link("/umnt/tm/ka1", "/umnt/tm/kc1") ||
		    unlink("/umnt/tm/ka1") || !access("/umnt/tm/ka1", F_OK);
		UCHECK("3.7 held name hidden", !r);
		UCHECK("3.7 close", a >= 0 && !close(a));
		/* the handle on a name that stays */
		r = usn_mk("/umnt/tm/kd1", "two");
		a = open("/umnt/tm/kd1", O_RDONLY);
		r = r || a < 0 || link("/umnt/tm/kd1", "/umnt/tm/ke1") ||
		    unlink("/umnt/tm/ke1");
		UCHECK("3.7 other name", !r);
		UCHECK("3.7 close 2", a >= 0 && !close(a));
		/* q104d: two names, a handle through each, both deleted */
		r = usn_mk("/umnt/tm/ky1", "three");
		r = r || link("/umnt/tm/ky1", "/umnt/tm/kz1");
		a = open("/umnt/tm/ky1", O_RDONLY);
		b = open("/umnt/tm/kz1", O_RDONLY);
		r = r || a < 0 || b < 0 || unlink("/umnt/tm/ky1") ||
		    unlink("/umnt/tm/kz1");
		UCHECK("3.7 both held", !r);
		UCHECK("3.7 close y, z", a >= 0 && b >= 0 && !close(a) &&
		       !close(b));
		/* one name */
		r = usn_mk("/umnt/tm/kp1", "four");
		a = open("/umnt/tm/kp1", O_RDONLY);
		r = r || a < 0 || unlink("/umnt/tm/kp1");
		UCHECK("3.7 one name", !r);
		UCHECK("3.7 close 4", a >= 0 && !close(a));
		/* a handle through a name of a file with two */
		a = open("/umnt/tm/kb1", O_RDONLY);
		r = a < 0 || unlink("/umnt/tm/kb1") ||
		    !access("/umnt/tm/kb1", F_OK) || stat("/umnt/tm/kc1", &st);
		UCHECK("3.7 two names, one held", !r);
		UCHECK("3.7 close 5", a >= 0 && !close(a));
		UCHECK("3.7 names after", access("/umnt/tm/kb1", F_OK) &&
		       !stat("/umnt/tm/kc1", &st) && st.st_nlink == 1);
	} else if (!access("/umnt/tm", F_OK)) {
		/* 3.14: a name of an open file with others goes at once */
		r = usn_mk("/umnt/tm/ja1", "one");
		a = open("/umnt/tm/ja1", O_RDONLY);
		r = r || a < 0 || link("/umnt/tm/ja1", "/umnt/tm/jb1") ||
		    unlink("/umnt/tm/ja1");
		UCHECK("3.14 one of two", !r);
		UCHECK("3.14 close", a >= 0 && !close(a));
		/* both names deleted while one is open */
		r = usn_mk("/umnt/tm/jy1", "two");
		r = r || link("/umnt/tm/jy1", "/umnt/tm/jz1");
		a = open("/umnt/tm/jz1", O_RDONLY);
		r = r || a < 0 || unlink("/umnt/tm/jy1") ||
		    unlink("/umnt/tm/jz1");
		UCHECK("3.14 both names", !r);
		UCHECK("3.14 close 2", a >= 0 && !close(a));
	} else {
		UCHECK("the folder tm", 0);
	}
	UCHECK("umount", umount(mnt) == 0);
#undef UCHECK
}

/*
 * beta5 spec 018 / 051 / 052 / F-WR-135: the kernel writer's new paths on a
 * fresh volume (serial rwwsl<V>x<N>, V = 34, 37 or 314): symlink(2) in the
 * Windows form (relative target) and the LX form (absolute target), mkfifo,
 * a socket, mknod of device nodes (3.14; EOPNOTSUPP on 3.4 and 3.7),
 * system.refs_reparse on an empty folder, system.refs_integrity, and
 * fallocate punch and zero range on plain, sparse and integrity files. Each
 * result is a line; the volume is unmounted, mounted again and read back
 * (once more read-only with -o wsl); the host checks the volume afterwards.
 */
static unsigned char wsl_pat(long i)
{
	return (unsigned char)((i * 31 + 3) & 0xff);
}

static int wsl_fill(const char *path, long size, bool sparse)
{
	unsigned char *b = malloc(size);
	long i;
	int fd, r = 0;

	if (!b)
		return -1;
	for (i = 0; i < size; i++)
		b[i] = wsl_pat(i);
	fd = open(path, O_RDWR | O_CREAT | O_EXCL, 0644);
	if (fd < 0) {
		free(b);
		return -1;
	}
	if (sparse)	/* a hole, 4 KiB of data in the middle, a hole */
		r = ftruncate(fd, size) ||
		    pwrite(fd, b + (size / 2), 4096, size / 2) != 4096;
	else
		r = write(fd, b, size) != size;
	r = r || fsync(fd);
	free(b);
	return close(fd) || r ? -1 : 0;
}

/* Is the file the pattern with the zeroed ranges (sparse: only the middle) */
static int wsl_verify(const char *path, long size, bool sparse,
		      const long (*z)[2], int nz, const char **why)
{
	unsigned char *b = malloc(size);
	struct stat st;
	long i;
	int fd, k;
	ssize_t n;

	if (!b)
		return *why = "malloc", -1;
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return free(b), *why = "open", -1;
	n = pread(fd, b, size, 0);
	if (n != size || fstat(fd, &st) || st.st_size != size) {
		close(fd);
		free(b);
		return *why = "size or read", -1;
	}
	close(fd);
	for (i = 0; i < size; i++) {
		unsigned char want = wsl_pat(i);

		if (sparse && !(i >= size / 2 && i < size / 2 + 4096))
			want = 0;
		for (k = 0; k < nz; k++)
			if (i >= z[k][0] && i < z[k][0] + z[k][1])
				want = 0;
		if (b[i] != want) {
			free(b);
			*why = "content";
			return -1;
		}
	}
	free(b);
	return 0;
}

static void wsl_checks(const char *dev, const char *serial)
{
	const char *mnt = "/wmnt";
	const int dev314 = !strncmp(serial, "rwwsl314", 8);
	const long SZ = 1 << 20;
	/* a punch and a zero range, both with KEEP_SIZE */
	const long z[2][2] = { { 65536, 131072 }, { 524288 + 100, 70000 } };
	static const char *const names[] = { "plain", "sparse", "integ" };
	char name[160], p[128], tgt[256], err[160];
	struct stat st;
	const char *why = "";
	char vb[16];
	ssize_t n;
	int r, fd, i, ph, kk, lx_ok, fifo_ok, sock_ok, integ_ok;

	mkdir(mnt, 0755);
#define LCHECK(what, ok, detail) do { \
		snprintf(name, sizeof(name), "%s: %s", serial, what); \
		check(name, ok, detail); \
	} while (0)
	r = mount(dev, mnt, "refs", 0, "experimental_write,commit=5");
	snprintf(err, sizeof(err), "%s", strerror(errno));
	LCHECK("mount read-write", r == 0, err);
	if (r)
		return;
	integ_ok = 0;
	mkdir("/wmnt/emptyf", 0755);
	r = symlink("rel/target.txt", "/wmnt/ls_win");
	LCHECK("symlink relative (Windows form)", r == 0, strerror(errno));
	/*
	 * 3.4 and 3.7: a tag other than the Windows link stays one level
	 * (refs_wns_create_rp(): -E2BIG, shown by symlink as ENAMETOOLONG
	 * and by mknod as E2BIG); such a refusal is a limit of the core, not
	 * a failure here, but it is printed (REFS-INFO) and read back as absent
	 */
	r = symlink("/abs/target/dir", "/wmnt/ls_lx");
	lx_ok = r == 0;
	snprintf(err, sizeof(err), "%s", strerror(errno));
	printf("REFS-INFO: %s symlink LX: %s\n", serial, lx_ok ? "ok" : err);
	LCHECK("symlink absolute (LX form)",
	       lx_ok || (!dev314 && errno == ENAMETOOLONG), err);
	r = mkfifo("/wmnt/ff", 0640);
	fifo_ok = r == 0;
	snprintf(err, sizeof(err), "%s", strerror(errno));
	printf("REFS-INFO: %s mkfifo: %s\n", serial, fifo_ok ? "ok" : err);
	LCHECK("mkfifo", fifo_ok || (!dev314 && errno == E2BIG), err);
	r = mknod("/wmnt/nc", S_IFCHR | 0640, makedev(1, 3));
	snprintf(err, sizeof(err), "%d %s", r, strerror(errno));
	LCHECK("mknod char", dev314 ? r == 0 : (r == -1 && errno == EOPNOTSUPP),
	       err);
	r = mknod("/wmnt/nb", S_IFBLK | 0600, makedev(7, 5));
	snprintf(err, sizeof(err), "%d %s", r, strerror(errno));
	LCHECK("mknod block", dev314 ? r == 0 : (r == -1 && errno == EOPNOTSUPP),
	       err);
	/* the guest kernel has no AF_UNIX (tinyconfig): mknod(S_IFSOCK) */
	r = mknod("/wmnt/sk", S_IFSOCK | 0640, 0);
	sock_ok = r == 0;
	snprintf(err, sizeof(err), "%s", strerror(errno));
	printf("REFS-INFO: %s mknod socket: %s\n", serial, sock_ok ? "ok" : err);
	LCHECK("mknod socket", sock_ok || (!dev314 && errno == E2BIG), err);
	{
		/* tag 0x80001234, 16 data bytes */
		unsigned char rp[24] = { 0x34, 0x12, 0x00, 0x80, 16, 0, 0, 0 };

		for (i = 8; i < 24; i++)
			rp[i] = (unsigned char)i;
		r = setxattr("/wmnt/emptyf", "system.refs_reparse", rp,
			     sizeof(rp), 0);
		snprintf(err, sizeof(err), "%s", strerror(errno));
		LCHECK("setxattr system.refs_reparse on an empty folder",
		       r == 0, err);
	}
	for (i = 0; i < 3; i++) {
		snprintf(p, sizeof(p), "/wmnt/fa_%s", names[i]);
		r = wsl_fill(p, SZ, i == 1);
		snprintf(err, sizeof(err), "%s", strerror(errno));
		LCHECK("create file", r == 0, err);
		if (i == 2) {
			r = setxattr(p, "system.refs_integrity", "1", 1, 0);
			integ_ok = r == 0;
			snprintf(err, sizeof(err), "%s", strerror(errno));
			printf("REFS-INFO: %s integrity on: %s\n", serial,
			       integ_ok ? "ok" : err);
			LCHECK("integrity on (file with data)",
			       integ_ok || (!dev314 && errno == EOPNOTSUPP), err);
		}
		fd = open(p, O_RDWR);
		r = fd < 0 ? -1 : fallocate(fd, FALLOC_FL_PUNCH_HOLE |
					    FALLOC_FL_KEEP_SIZE, z[0][0], z[0][1]);
		snprintf(err, sizeof(err), "%s", strerror(errno));
		snprintf(tgt, sizeof(tgt), "fallocate -p on %s file", names[i]);
		LCHECK(tgt, r == 0, err);
		r = fd < 0 ? -1 : fallocate(fd, FALLOC_FL_ZERO_RANGE |
					    FALLOC_FL_KEEP_SIZE, z[1][0], z[1][1]);
		snprintf(err, sizeof(err), "%s", strerror(errno));
		snprintf(tgt, sizeof(tgt), "fallocate -z on %s file", names[i]);
		LCHECK(tgt, r == 0, err);
		if (fd >= 0)
			close(fd);
		snprintf(tgt, sizeof(tgt), "%s file after -p and -z", names[i]);
		LCHECK(tgt, wsl_verify(p, SZ, i == 1, z, 2, &why) == 0, why);
	}
	wsl_fill("/wmnt/fa_ioff", SZ, false);
	r = setxattr("/wmnt/fa_ioff", "system.refs_integrity", "1", 1, 0);
	r = r || setxattr("/wmnt/fa_ioff", "system.refs_integrity", "0", 1, 0);
	snprintf(err, sizeof(err), "%s", strerror(errno));
	LCHECK("integrity 1 then 0", r == 0 || (!dev314 && errno == EOPNOTSUPP),
	       err);
	LCHECK("integrity file data after 0",
	       wsl_verify("/wmnt/fa_ioff", SZ, false, z, 0, &why) == 0, why);
	LCHECK("umount", umount(mnt) == 0, strerror(errno));

	/* the readbacks: ph 0 read-write mount again, ph 1 read-only with wsl */
	for (ph = 0; ph < 2; ph++) {
		const char *tag = ph ? "readback (ro,wsl)" : "readback (remount rw)";

		r = mount(dev, mnt, "refs", ph ? MS_RDONLY : 0, ph ?
			  "wsl" : "experimental_write,commit=5");
		snprintf(err, sizeof(err), "%s", strerror(errno));
		snprintf(tgt, sizeof(tgt), "%s: mount", tag);
		LCHECK(tgt, r == 0, err);
		if (r)
			continue;
		snprintf(tgt, sizeof(tgt), "%s: symlink Windows form", tag);
		n = readlink("/wmnt/ls_win", err, sizeof(err) - 1);
		if (n >= 0)
			err[n] = 0;
		LCHECK(tgt, lstat("/wmnt/ls_win", &st) == 0 && S_ISLNK(st.st_mode) &&
		       n > 0, n < 0 ? strerror(errno) : err);
		printf("REFS-INFO: %s %s ls_win -> %s\n", serial, tag, n > 0 ? err : "?");
		snprintf(tgt, sizeof(tgt), "%s: symlink LX form", tag);
		n = readlink("/wmnt/ls_lx", err, sizeof(err) - 1);
		if (n >= 0)
			err[n] = 0;
		LCHECK(tgt, lx_ok ? (lstat("/wmnt/ls_lx", &st) == 0 &&
		       S_ISLNK(st.st_mode) && n == 15 &&
		       !strncmp(err, "/abs/target/dir", 15)) :
		       lstat("/wmnt/ls_lx", &st) == -1,
		       n < 0 ? strerror(errno) : err);
		snprintf(tgt, sizeof(tgt), "%s: fifo", tag);
		LCHECK(tgt, fifo_ok ? (lstat("/wmnt/ff", &st) == 0 &&
		       S_ISFIFO(st.st_mode)) : lstat("/wmnt/ff", &st) == -1,
		       "type");
		snprintf(tgt, sizeof(tgt), "%s: socket", tag);
		LCHECK(tgt, sock_ok ? (lstat("/wmnt/sk", &st) == 0 &&
		       S_ISSOCK(st.st_mode)) : lstat("/wmnt/sk", &st) == -1,
		       "type");
		if (dev314) {
			snprintf(tgt, sizeof(tgt), "%s: char device", tag);
			r = lstat("/wmnt/nc", &st);
			snprintf(err, sizeof(err), "r=%d mode=%o rdev=%u:%u", r,
				 st.st_mode, major(st.st_rdev), minor(st.st_rdev));
			printf("REFS-INFO: %s %s nc %s\n", serial, tag, err);
			LCHECK(tgt, r == 0 && S_ISCHR(st.st_mode) &&
			       st.st_rdev == makedev(1, 3), err);
			snprintf(tgt, sizeof(tgt), "%s: block device", tag);
			r = lstat("/wmnt/nb", &st);
			snprintf(err, sizeof(err), "r=%d mode=%o rdev=%u:%u", r,
				 st.st_mode, major(st.st_rdev), minor(st.st_rdev));
			printf("REFS-INFO: %s %s nb %s\n", serial, tag, err);
			LCHECK(tgt, r == 0 && S_ISBLK(st.st_mode) &&
			       st.st_rdev == makedev(7, 5), err);
		} else {
			snprintf(tgt, sizeof(tgt), "%s: no device nodes", tag);
			LCHECK(tgt, lstat("/wmnt/nc", &st) == -1 &&
			       lstat("/wmnt/nb", &st) == -1, "exists");
		}
		snprintf(tgt, sizeof(tgt), "%s: emptyf reparse xattr", tag);
		{
			unsigned char rb[64];

			n = getxattr("/wmnt/emptyf", "system.refs_reparse", rb, sizeof(rb));
			snprintf(err, sizeof(err), "n=%zd %s", n, n < 0 ? strerror(errno) : "");
			LCHECK(tgt, n == 24 && rb[0] == 0x34 && rb[1] == 0x12 &&
			       rb[3] == 0x80, err);
		}
		for (i = 0; i < 3; i++) {
			snprintf(p, sizeof(p), "/wmnt/fa_%s", names[i]);
			snprintf(tgt, sizeof(tgt), "%s: %s file", tag, names[i]);
			LCHECK(tgt, wsl_verify(p, SZ, i == 1, z, 2, &why) == 0, why);
		}
		snprintf(tgt, sizeof(tgt), "%s: integrity xattr", tag);
		n = getxattr("/wmnt/fa_integ", "system.refs_integrity", vb, sizeof(vb));
		kk = n == 1 && vb[0] == '1';
		n = getxattr("/wmnt/fa_ioff", "system.refs_integrity", vb, sizeof(vb));
		snprintf(err, sizeof(err), "integ=%d ioff n=%zd v=%c", kk, n,
			 n > 0 ? vb[0] : '?');
		LCHECK(tgt, (kk || !integ_ok) && (n <= 0 || vb[0] == '0'), err);
		snprintf(tgt, sizeof(tgt), "%s: fa_ioff data", tag);
		LCHECK(tgt, wsl_verify("/wmnt/fa_ioff", SZ, false, z, 0, &why) == 0, why);
		{
			DIR *d = opendir(mnt);
			struct dirent *e;
			int ok = 0;

			while (d && (e = readdir(d))) {
				if (!strcmp(e->d_name, "ls_win") ||
				    !strcmp(e->d_name, "ls_lx"))
					ok += e->d_type == DT_LNK;
				else if (!strcmp(e->d_name, "ff"))
					ok += e->d_type == DT_FIFO;
				else if (!strcmp(e->d_name, "sk"))
					ok += e->d_type == DT_SOCK;
				else if (!strcmp(e->d_name, "nc"))
					ok += e->d_type == DT_CHR;
				else if (!strcmp(e->d_name, "nb"))
					ok += e->d_type == DT_BLK;
			}
			if (d)
				closedir(d);
			snprintf(tgt, sizeof(tgt), "%s: readdir d_type", tag);
			snprintf(err, sizeof(err), "%d matches", ok);
			LCHECK(tgt, ok == 1 + lx_ok + fifo_ok + sock_ok +
			       (dev314 ? 2 : 0), err);
		}
		LCHECK("umount", umount(mnt) == 0, strerror(errno));
	}
#undef LCHECK
}

/*
 * 2.2: the 1.6 features on a writable mount (serial rwp16<N>, a fresh
 * volume attached writable; specs 091 to 096, IMPL-NOTES-2x.md of each).
 * The host checks the volume afterwards (strict checker, clean payload,
 * the tree: /q/p16/f2 and /q/p16/g, nothing else of p16).
 */
#define FS_IOC_SETFSLABEL_P16	_IOW(0x94, 50, char[256])

/* An idmapped mount (0 shown as 1000) of @src at @dst; *@pid holds it */
static int p16_idmap(const char *src, const char *dst, pid_t *pid, int *wfd)
{
	struct mount_attr {
		__u64 attr_set, attr_clr, propagation, userns_fd;
	} attr = {};
	int pfd[2], tree, ns, r, i;
	char path[64];

	*pid = -1;
	*wfd = -1;
	if (pipe(pfd))
		return -1;
	fflush(stdout);
	*pid = fork();
	if (!*pid) {
		char c;

		close(pfd[1]);
		if (unshare(CLONE_NEWUSER))
			_exit(1);
		if (read(pfd[0], &c, 1) < 0)
			_exit(1);
		_exit(0);
	}
	close(pfd[0]);
	*wfd = pfd[1];
	usleep(200000);
	for (i = 0; i < 2; i++) {
		snprintf(path, sizeof(path), "/proc/%d/%s", (int)*pid,
			 i ? "gid_map" : "uid_map");
		r = open(path, O_WRONLY);
		if (r < 0 || write(r, "0 1000 1", 8) != 8) {
			if (r >= 0)
				close(r);
			return -1;
		}
		close(r);
	}
	snprintf(path, sizeof(path), "/proc/%d/ns/user", (int)*pid);
	ns = open(path, O_RDONLY);
	tree = syscall(SYS_open_tree, AT_FDCWD, src, 1 /* OPEN_TREE_CLONE */ |
		       O_CLOEXEC);
	attr.attr_set = 0x00100000;	/* MOUNT_ATTR_IDMAP */
	attr.userns_fd = ns;
	r = ns < 0 || tree < 0 ? -1 :
	    syscall(SYS_mount_setattr, tree, "", 0x1000 /* AT_EMPTY_PATH */,
		    &attr, sizeof(attr));
	if (!r) {
		mkdir(dst, 0755);
		r = syscall(SYS_move_mount, tree, "", AT_FDCWD, dst,
			    0x4 /* MOVE_MOUNT_F_EMPTY_PATH */);
	}
	if (tree >= 0)
		close(tree);
	if (ns >= 0)
		close(ns);
	return r;
}

static void p16_idmap_done(pid_t pid, int wfd)
{
	if (wfd >= 0)
		close(wfd);
	if (pid > 0)
		waitpid(pid, NULL, 0);
}

/*
 * Through the idmapped mount as uid 1000: a new file shows the mapped
 * owner, chown to that owner is no change (allowed), to another EPERM
 */
static int p16_idmap_child(const char *dir)
{
	char path[192];
	struct stat st;
	int fd;

	if (setgid(1000) || setuid(1000))
		return 10;
	snprintf(path, sizeof(path), "%s/g", dir);
	fd = open(path, O_CREAT | O_WRONLY | O_EXCL, 0644);
	if (fd < 0)
		return 11;
	close(fd);
	if (stat(path, &st) || st.st_uid != 1000 || st.st_gid != 1000)
		return 12;
	if (chown(path, 1000, 1000))
		return 13;
	/*
	 * a refusal: EPERM from the owner rules, or EOVERFLOW from the VFS
	 * when the target id has no mapping in the idmapped mount
	 */
	if (!chown(path, 1001, -1))
		return 14;
	if (errno != EPERM && errno != EOVERFLOW)
		return 15;
	return 0;
}

static void p16_checks(const char *dev, const char *serial)
{
	const char *mnt = "/wmnt", *imnt = "/wmnt-idmap";
	struct file_handle *hd = NULL, *hf = NULL, *hx = NULL;
	char name[160], det[32], label[256] = "", sd[4096], path[160];
	struct refs_fsuuid2 u = { .len = 0 };
	struct stat st, st2;
	int r, mfd = -1, fd, fan, mid, older_ro, older_err, wfd;
	ssize_t n;
	pid_t pid;

	mkdir(mnt, 0755);
#define PCHECK(what, ok, detail) do { \
		snprintf(name, sizeof(name), "%s: %s", serial, what); \
		check(name, ok, detail); \
	} while (0)
	/*
	 * spec 091: checkpoint=older stays read-only; a volume without an
	 * older copy refuses it with ENOENT (1.6), the writer's request then
	 * the same way, since the volume is opened before the write gates
	 */
	older_ro = mount(dev, mnt, "refs", MS_RDONLY, "checkpoint=older");
	older_err = older_ro ? errno : 0;
	if (!older_ro) {
		r = mount(NULL, mnt, NULL, MS_REMOUNT, "experimental_write");
		PCHECK("checkpoint=older: remount rw refused",
		       r == -1 && errno == EROFS &&
		       strstr(mount_line(mnt), " refs ro,"),
		       r ? strerror(errno) : "remounted");
		umount(mnt);
	}
	r = mount(dev, mnt, "refs", 0, "experimental_write,checkpoint=older");
	PCHECK("checkpoint=older with writing refused",
	       r == -1 && (older_ro ? errno == older_err &&
				      (errno == EOPNOTSUPP || errno == ENOENT) :
				      errno == EROFS),
	       r ? strerror(errno) : "mounted");
	if (!r)
		umount(mnt);

	/* spec 094: handles of a read-only mount, then the writer */
	r = mount(dev, mnt, "refs", MS_RDONLY, "experimental_write");
	PCHECK("mount read-only with the opt-in", r == 0, strerror(errno));
	if (r)
		return;
	r = mount(NULL, mnt, NULL, MS_REMOUNT, "experimental_write");
	PCHECK("remount read-write", r == 0, strerror(errno));
	r = mkdir("/wmnt/p16", 0755);
	fd = open("/wmnt/p16/f", O_CREAT | O_WRONLY, 0644);
	if (fd >= 0) {
		r |= write(fd, "p16", 3) != 3;
		close(fd);
	}
	fd = open("/wmnt/p16/del", O_CREAT | O_WRONLY, 0644);
	if (fd >= 0)
		close(fd);
	PCHECK("files made", !r && fd >= 0, strerror(errno));
	r = mount(NULL, mnt, NULL, MS_REMOUNT | MS_RDONLY, NULL);
	PCHECK("remount read-only", r == 0, strerror(errno));
	mfd = open(mnt, O_RDONLY | O_DIRECTORY);
	hd = malloc(sizeof(*hd) + MAX_HANDLE_SZ);
	hf = malloc(sizeof(*hf) + MAX_HANDLE_SZ);
	hx = malloc(sizeof(*hx) + MAX_HANDLE_SZ);
	if (!hd || !hf || !hx || mfd < 0)
		goto out;
	hd->handle_bytes = hf->handle_bytes = hx->handle_bytes = MAX_HANDLE_SZ;
	r = name_to_handle_at(AT_FDCWD, "/wmnt/p16", hd, &mid, 0) ||
	    name_to_handle_at(AT_FDCWD, "/wmnt/p16/f", hf, &mid, 0) ||
	    name_to_handle_at(AT_FDCWD, "/wmnt/p16/del", hx, &mid, 0);
	PCHECK("handles of a read-only mount", r == 0, strerror(errno));
	if (r)
		goto out;
	fd = open_by_handle_at(mfd, hf, O_RDONLY);
	PCHECK("handle opens on a read-only mount", fd >= 0, strerror(errno));
	if (fd >= 0)
		close(fd);
	r = mount(NULL, mnt, NULL, MS_REMOUNT, "experimental_write");
	PCHECK("remount read-write again", r == 0, strerror(errno));
	fd = open_by_handle_at(mfd, hf, O_RDONLY);
	PCHECK("handles stale while writable", fd < 0 && errno == ESTALE,
	       fd < 0 ? strerror(errno) : "opened");
	if (fd >= 0)
		close(fd);
	r = rename("/wmnt/p16/f", "/wmnt/p16/f2") || unlink("/wmnt/p16/del") ||
	    mkdir("/wmnt/q", 0755) || rename("/wmnt/p16", "/wmnt/q/p16");
	PCHECK("rename, unlink, move", r == 0, strerror(errno));
	r = mount(NULL, mnt, NULL, MS_REMOUNT | MS_RDONLY, NULL);
	PCHECK("remount read-only after the changes", r == 0, strerror(errno));
	drop_caches();
	fd = open_by_handle_at(mfd, hd, O_RDONLY | O_DIRECTORY);
	PCHECK("moved directory: its handle still opens",
	       fd >= 0 && !fstat(fd, &st) && !stat("/wmnt/q/p16", &st2) &&
	       st.st_ino == st2.st_ino, fd < 0 ? strerror(errno) : "another");
	if (fd >= 0)
		close(fd);
	fd = open_by_handle_at(mfd, hf, O_RDONLY);
	PCHECK("renamed file: the same file or ESTALE",
	       fd < 0 ? errno == ESTALE :
	       !fstat(fd, &st) && !stat("/wmnt/q/p16/f2", &st2) &&
	       st.st_ino == st2.st_ino, fd < 0 ? strerror(errno) : "another");
	if (fd >= 0)
		close(fd);
	fd = open_by_handle_at(mfd, hx, O_RDONLY);
	PCHECK("deleted file: ESTALE", fd < 0 && errno == ESTALE,
	       fd < 0 ? strerror(errno) : "opened");
	if (fd >= 0)
		close(fd);
	close(mfd);
	mfd = -1;
	umount(mnt);

	/*
	 * a read-write mount: handles encode (fanotify's filesystem mark
	 * needs export operations) and do not resolve while writing
	 */
	r = mount(dev, mnt, "refs", 0, "experimental_write");
	PCHECK("mount read-write", r == 0, strerror(errno));
	if (r)
		goto out;
	fan = fan_open(mnt);
	if (fan == -ENOSYS)
		printf("REFS-INFO: %s: fanotify: skipped, the kernel has no fanotify\n",
		       serial);
	else
		PCHECK("fanotify FAN_FS_ERROR mark on a read-write mount",
		       fan >= 0, fan < 0 ? strerror(-fan) : "");
	mfd = open(mnt, O_RDONLY | O_DIRECTORY);
	hf->handle_bytes = MAX_HANDLE_SZ;
	r = name_to_handle_at(AT_FDCWD, "/wmnt/q/p16/f2", hf, &mid, 0);
	PCHECK("handle encoded on a read-write mount", r == 0, strerror(errno));
	fd = r || mfd < 0 ? -1 : open_by_handle_at(mfd, hf, O_RDONLY);
	PCHECK("not resolved on a read-write mount (no NFS export)",
	       !r && fd < 0 && errno == ESTALE,
	       fd < 0 ? strerror(errno) : "opened");
	if (fd >= 0)
		close(fd);

	/* spec 095: label and UUID; setting the label is not offered */
	PCHECK("FS_IOC_GETFSLABEL", mfd >= 0 &&
	       !ioctl(mfd, FS_IOC_GETFSLABEL, label), strerror(errno));
	PCHECK("FS_IOC_GETFSUUID: 8 bytes", mfd >= 0 &&
	       !ioctl(mfd, FS_IOC_GETFSUUID, &u) && u.len == 8,
	       strerror(errno));
	r = mfd < 0 ? -1 : ioctl(mfd, FS_IOC_SETFSLABEL_P16, "P16");
	PCHECK("FS_IOC_SETFSLABEL refused", r == -1 && errno == ENOTTY,
	       r ? strerror(errno) : "accepted");

	/* spec 096: the descriptor of a new file; setting it refused */
	fd = open("/wmnt/q/p16/sd", O_CREAT | O_WRONLY, 0644);
	if (fd >= 0)
		close(fd);
	n = getxattr("/wmnt/q/p16/sd", "system.ntfs_security", sd, sizeof(sd));
	PCHECK("new file: system.ntfs_security, revision 1, self-relative",
	       n >= 20 && sd[0] == 1 && (sd[3] & 0x80),
	       n < 0 ? strerror(errno) : "form");
	n = getxattr("/wmnt", "system.ntfs_security", sd, sizeof(sd));
	PCHECK("root: system.ntfs_security", n >= 20 && sd[0] == 1,
	       n < 0 ? strerror(errno) : "form");
	r = setxattr("/wmnt/q/p16/sd", "system.ntfs_security", sd,
		     n > 0 ? n : 20, 0);
	PCHECK("setting system.ntfs_security refused",
	       r == -1 && errno == EOPNOTSUPP, r ? strerror(errno) : "set");
	r = removexattr("/wmnt/q/p16/sd", "system.ntfs_security");
	PCHECK("removing system.ntfs_security refused",
	       r == -1 && errno == EOPNOTSUPP, r ? strerror(errno) : "removed");
	r = unlink("/wmnt/q/p16/sd");
	PCHECK("unlink sd", r == 0, strerror(errno));

	/* spec 092: an idmapped mount of the read-write mount */
	pid = -1;
	wfd = -1;
	if (access("/proc/self/ns/user", F_OK)) {
		/* a kernel without user namespaces (a restore-VM kernel) */
		printf("REFS-INFO: %s: idmap: skipped, the kernel has no user namespaces\n",
		       serial);
		r = -1;
	} else {
		r = p16_idmap(mnt, imnt, &pid, &wfd);
		PCHECK("idmapped mount of a read-write mount", r == 0,
		       strerror(errno));
	}
	if (!r) {
		int stw = -1;
		pid_t c;

		snprintf(path, sizeof(path), "%s/q/p16", imnt);
		fflush(stdout);
		c = fork();
		if (!c)
			_exit(p16_idmap_child(path));
		if (c > 0)
			waitpid(c, &stw, 0);
		snprintf(det, sizeof(det), "exit %d",
			 WIFEXITED(stw) ? WEXITSTATUS(stw) : -1);
		PCHECK("idmap: create, owner, chown through the idmapped mount",
		       WIFEXITED(stw) && WEXITSTATUS(stw) == 0, det);
		PCHECK("idmap: the plain mount shows owner 0",
		       !stat("/wmnt/q/p16/g", &st) && st.st_uid == 0, "owner");
		r = chown("/wmnt/q/p16/g", 0, 0);
		PCHECK("chown to the owner on the plain mount", r == 0,
		       strerror(errno));
		r = chown("/wmnt/q/p16/g", 5, -1);
		PCHECK("chown to another owner refused", r == -1 &&
		       errno == EPERM, r ? strerror(errno) : "changed");
		umount(imnt);
	}
	p16_idmap_done(pid, wfd);

	/* spec 093: a clean session reports nothing */
	if (fan >= 0) {
		static char buf[4096];
		unsigned int events = 0;

		while ((n = read(fan, buf, sizeof(buf))) > 0) {
			struct fanotify_event_metadata *m = (void *)buf;

			for (; FAN_EVENT_OK(m, n); m = FAN_EVENT_NEXT(m, n))
				events += !!(m->mask & FAN_FS_ERROR);
		}
		close(fan);
		snprintf(det, sizeof(det), "%u", events);
		PCHECK("no error events in a clean session", !events, det);
	}
	if (mfd >= 0)
		close(mfd);
	mfd = -1;
	PCHECK("umount", umount(mnt) == 0, strerror(errno));
out:
	if (mfd >= 0)
		close(mfd);
	umount(mnt);	/* EINVAL when not mounted */
	free(hd);
	free(hf);
	free(hx);
#undef PCHECK
}

/*
 * rwcase<N>: names that differ only in case (F-NS-028) on a new volume.
 * /d gets n000B to n299B and then n000c to n299c: the splits of the first
 * set leave page separators such as n045C, which equal a name of the second
 * set but for the case (F-BTREE-061). A new name that exists in another case
 * is refused with EEXIST by create, mkdir, link and a rename that may not
 * replace: with the names still in the open transaction, and after a new
 * mount. Then names are renamed and deleted by another case. The host checks
 * the volume and the names it ends with (write-itest.sh).
 */
#define CASE_NUM	300

/*
 * The dentries go without a sync: the names stay in the open transaction,
 * and the next lookup of each asks the driver, not the dentry cache, which
 * compares without case itself. Twice: one pass may only age them.
 */
static void drop_dentries(void)
{
	int i, fd;

	for (i = 0; i < 2; i++) {
		fd = open("/proc/sys/vm/drop_caches", O_WRONLY);
		if (fd < 0 || write(fd, "2", 1) != 1)
			printf("REFS-INFO: drop_caches failed\n");
		if (fd >= 0)
			close(fd);
	}
}

/* One check for a whole set of names: @bad of them went wrong, first @why */
static void case_result(const char *serial, const char *when, const char *what,
			int bad, const char *why)
{
	char name[160], detail[200];

	snprintf(name, sizeof(name), "%s: %s%s%s", serial, when,
		 *when ? ": " : "", what);
	snprintf(detail, sizeof(detail), "%d wrong, first %s", bad, why);
	check(name, !bad, detail);
}

/* Counts a wrong answer; @err: the errno, or 0 when the call succeeded */
static void case_bad(int *bad, char *why, size_t len, const char *path, int err)
{
	if (!(*bad)++)
		snprintf(why, len, "%s: %s", path, err ? strerror(err) : "done");
}

/* Every way to make a name, for names that exist in another case */
static void case_refused(const char *serial, const char *when, bool links)
{
	static const char *const what[] = {
		"create", "mkdir", "rename without replacing", "link" };
	int op, i, r, bad;
	char p[32], why[96] = "";

	for (op = 0; op < (links ? 4 : 3); op++) {
		drop_dentries();
		bad = 0;
		for (i = 0; i < CASE_NUM; i++) {
			snprintf(p, sizeof(p), "/wmnt/d/%c%03u%c",
				 op & 1 ? 'n' : 'N', i, (i ^ op) & 1 ? 'C' : 'b');
			if (op == 0) {
				r = open(p, O_CREAT | O_EXCL | O_WRONLY, 0644);
				if (r >= 0)
					r = close(r);
			} else if (op == 1) {
				r = mkdir(p, 0755);
			} else if (op == 2) {
				r = renameat2(AT_FDCWD, "/wmnt/src", AT_FDCWD, p,
					      RENAME_NOREPLACE);
				/* the source back, for the next name */
				if (!r && rename(p, "/wmnt/src"))
					errno = 0;
			} else {
				r = link("/wmnt/src", p);
			}
			if (!r || errno != EEXIST)
				case_bad(&bad, why, sizeof(why), p, r ? errno : 0);
		}
		snprintf(p, sizeof(p), "%s refused", what[op]);
		case_result(serial, when, p, bad, why);
	}
}

/* Every name of the two sets by three other spellings */
static void case_found(const char *serial, const char *when)
{
	int m, i, bad = 0;
	char p[32], why[96] = "";
	struct stat st;

	for (m = 0; m < 6; m++) {
		if (!(m & 1))
			drop_dentries();	/* one spelling of a name each */
		for (i = 0; i < CASE_NUM; i++) {
			snprintf(p, sizeof(p), "/wmnt/d/%c%03u%c",
				 m < 4 ? 'N' : 'n', i, "BcbCbC"[m]);
			if (stat(p, &st))
				case_bad(&bad, why, sizeof(why), p, errno);
		}
	}
	case_result(serial, when, "found in another case", bad, why);
}

static const char *cached_serial;

static void cached_result(const char *step, bool ok, const char *why)
{
	char name[96];

	snprintf(name, sizeof(name), "%s: cached names: %s", cached_serial, step);
	check(name, ok, why);
}

static void dead_result(const char *step, bool ok, const char *why)
{
	char name[96];

	snprintf(name, sizeof(name), "%s: %s", cached_serial, step);
	check(name, ok, why);
}

static void v1x_result(const char *step, bool ok, const char *why)
{
	char name[96];

	snprintf(name, sizeof(name), "%s: %s", cached_serial, step);
	check(name, ok, why);
	if (progress)
		(*progress)++;	/* the watchdog */
}

static void case_checks(const char *dev, const char *serial)
{
	const char *mnt = "/wmnt";
	int k, i, r, fd, bad = 0;
	char p[32], q[32], why[96] = "", name[96];
	struct stat st;
	bool links;

	mkdir(mnt, 0755);
	/* 60 s is the most: the names are asked for before the timer commits */
	r = mount(dev, mnt, "refs", 0, "rw,commit=60");
	snprintf(name, sizeof(name), "%s: mount read-write", serial);
	check(name, r == 0, strerror(errno));
	if (r)
		return;
	fd = open("/wmnt/src", O_CREAT | O_EXCL | O_WRONLY, 0644);
	if (fd < 0 || close(fd) || mkdir("/wmnt/d", 0755))
		case_bad(&bad, why, sizeof(why), "/src or /d", errno);
	for (k = 0; k < 2; k++) {
		for (i = 0; i < CASE_NUM; i++) {
			snprintf(p, sizeof(p), "/wmnt/d/n%03u%c", i, "Bc"[k]);
			fd = open(p, O_CREAT | O_EXCL | O_WRONLY, 0644);
			if (fd < 0)
				case_bad(&bad, why, sizeof(why), p, errno);
			else
				close(fd);
		}
	}
	case_result(serial, "", "names made", bad, why);
	/* 3.1 and 3.4 have no hard links */
	links = !link("/wmnt/src", "/wmnt/src2") && !unlink("/wmnt/src2");
	printf("REFS-INFO: %s: hard links %s\n", serial, links ? "yes" : "no");
	case_found(serial, "open transaction");
	case_refused(serial, "open transaction", links);
	snprintf(name, sizeof(name), "%s: new mount", serial);
	r = umount(mnt) || mount(dev, mnt, "refs", 0, "rw,commit=60");
	check(name, r == 0, strerror(errno));
	if (r)
		return;
	case_found(serial, "new mount");
	case_refused(serial, "new mount", links);
	/*
	 * by another case: n<i>c renamed to x<i> (i % 3 == 0) or deleted
	 * (1), n<i>B renamed to y<i> (2); the old name is gone in its own
	 * case as well
	 */
	drop_dentries();
	for (bad = 0, i = 0; i < CASE_NUM; i++) {
		snprintf(p, sizeof(p), "/wmnt/d/N%03u%c", i, i % 3 == 2 ? 'b' : 'C');
		snprintf(q, sizeof(q), "/wmnt/d/%c%03u", i % 3 ? 'y' : 'x', i);
		if (i % 3 == 1 ? unlink(p) : rename(p, q))
			case_bad(&bad, why, sizeof(why), p, errno);
		snprintf(p, sizeof(p), "/wmnt/d/n%03u%c", i, i % 3 == 2 ? 'B' : 'c');
		if (!stat(p, &st) || errno != ENOENT)
			case_bad(&bad, why, sizeof(why), p, 0);
	}
	case_result(serial, "", "renames and deletes by another case", bad, why);
	/* the freed names in another case: new files, no old entry found */
	drop_dentries();
	for (bad = 0, i = 1; i < CASE_NUM; i += 3) {
		snprintf(p, sizeof(p), "/wmnt/d/N%03uC", i);
		fd = open(p, O_CREAT | O_EXCL | O_WRONLY, 0644);
		if (fd < 0)
			case_bad(&bad, why, sizeof(why), p, errno);
		else
			close(fd);
	}
	case_result(serial, "", "deleted names made again in another case", bad,
		    why);
	cached_serial = serial;
	case_cached(mnt, links, drop_dentries, cached_result);
	/* only 1.x replaces an empty folder */
	dead_names(mnt, !strncmp(serial, "rwv1", 4), dead_result);
	snprintf(name, sizeof(name), "%s: umount", serial);
	check(name, umount(mnt) == 0, strerror(errno));
}

/*
 * rwsmall<N>: a nearly full volume of 64 KiB clusters: accepted data are
 * never lost, what does not fit is refused at the call (small-rw.h)
 */
static void small_result(const char *step, bool ok, const char *why)
{
	char name[96];

	snprintf(name, sizeof(name), "%s: %s", cached_serial, step);
	check(name, ok, why);
	if (progress)
		(*progress)++;	/* the watchdog */
}

static void small_checks(const char *dev, const char *serial)
{
	const char *mnt = "/wmnt";
	char name[96];
	int r;

	mkdir(mnt, 0755);
	/* the timer must not write the data back before there is no room */
	r = mount(dev, mnt, "refs", 0, "rw,commit=60");
	snprintf(name, sizeof(name), "%s: mount read-write", serial);
	check(name, r == 0, strerror(errno));
	if (r)
		return;
	cached_serial = serial;
	small_rw(mnt, drop_caches, small_result);
	snprintf(name, sizeof(name), "%s: umount", serial);
	check(name, umount(mnt) == 0, strerror(errno));
}

/*
 * rwlong<N>: folder names from 97 to 255 characters. 3.7 keeps such a name
 * in a page of the folder (F-WR-138), so a rename to a short name and back
 * changes where it is. On a volume upgraded from 3.4 the host has left /old
 * and a folder of 200 "o", both not changed since: each is removed as the
 * first change of a mount, when only its converted record is in the
 * transaction. The host checks the volume afterwards (write-itest.sh).
 */
static const int long_len[] = { 97, 255, 0 };

/* /wmnt/ and @len times @c, then @tail */
static const char *long_path(char c, int len, const char *tail)
{
	static char buf[4][320];
	static int k;
	char *p;

	k = (k + 1) % 4;
	p = stpcpy(buf[k], "/wmnt/");
	memset(p, c, len);
	memcpy(p + len, tail, strlen(tail) + 1);
	return buf[k];
}

/* A folder's listing has the name of @len times @c, in full */
static bool long_listed(char c, int len)
{
	const char *want = long_path(c, len, "") + strlen("/wmnt/");
	DIR *dir = opendir("/wmnt");
	struct dirent *de;
	bool found = false;

	while (dir && !found && (de = readdir(dir)))
		found = !strcmp(de->d_name, want);
	if (dir)
		closedir(dir);
	return found;
}

static bool long_remount(const char *dev)
{
	return !umount("/wmnt") &&
	       !mount(dev, "/wmnt", "refs", 0, "rw,commit=60");
}

static void long_checks(const char *dev, const char *serial)
{
	char name[160], to[32];
	struct stat st;
	int i, len;
	bool ok;

#define LCHECK(what, n, cond) do { \
		errno = 0; \
		ok = cond; \
		snprintf(name, sizeof(name), "%s: %s (%d)", serial, what, n); \
		check(name, ok, errno ? strerror(errno) : "wrong"); \
	} while (0)
	mkdir("/wmnt", 0755);
	LCHECK("mount read-write", 0,
	       !mount(dev, "/wmnt", "refs", 0, "rw,commit=60"));
	if (!ok)
		return;
	if (!stat("/wmnt/old", &st)) {
		LCHECK("upgraded: rmdir as the first change", 3,
		       !rmdir("/wmnt/old") && stat("/wmnt/old", &st) == -1);
		LCHECK("upgraded: new mount", 3, long_remount(dev));
		LCHECK("upgraded: rmdir as the first change", 200,
		       !rmdir(long_path('o', 200, "")) &&
		       stat(long_path('o', 200, ""), &st) == -1);
		LCHECK("upgraded: new mount", 200, long_remount(dev));
		LCHECK("upgraded: both are gone", 0,
		       stat("/wmnt/old", &st) == -1 &&
		       stat(long_path('o', 200, ""), &st) == -1);
	}
	for (i = 0; (len = long_len[i]); i++) {
		LCHECK("mkdir", len, !mkdir(long_path('l', len, ""), 0755));
		LCHECK("a file in it", len,
		       wpattern(long_path('l', len, "/f"), O_CREAT, 0, 50000, 31));
		drop_dentries();
		LCHECK("listed", len, long_listed('l', len));
		LCHECK("renamed to a short name", len,
		       !rename(long_path('l', len, ""), "/wmnt/s"));
		drop_dentries();
		LCHECK("the file under the short name", len,
		       wcheck("/wmnt/s/f", 0, 50000, 31) &&
		       stat(long_path('l', len, ""), &st) == -1);
		LCHECK("new mount, short", len, long_remount(dev));
		LCHECK("renamed back", len,
		       !rename("/wmnt/s", long_path('l', len, "")));
		LCHECK("new mount, long", len, long_remount(dev));
		LCHECK("the file under the long name", len,
		       wcheck(long_path('l', len, "/f"), 0, 50000, 31) &&
		       stat("/wmnt/s", &st) == -1 && long_listed('l', len));
		/* one that goes again, over a commit */
		LCHECK("mkdir and rmdir", len,
		       !mkdir(long_path('g', len, ""), 0755) &&
		       long_remount(dev) && !rmdir(long_path('g', len, "")));
		/* one that ends with a short name */
		snprintf(to, sizeof(to), "/wmnt/k%d", len);
		LCHECK("ends with a short name", len,
		       !mkdir(long_path('k', len, ""), 0755) &&
		       long_remount(dev) &&
		       !rename(long_path('k', len, ""), to));
		if (progress)
			(*progress)++;	/* the watchdog */
	}
	LCHECK("umount", 0, umount("/wmnt") == 0);
#undef LCHECK
}

/* Every file of folder @path can be read to its end, and there are some */
static bool v1x_reads(const char *path)
{
	DIR *dir = opendir(path);
	static char buf[65536];
	struct dirent *de;
	int fd, files = 0;
	bool ok = true;
	ssize_t n;

	while (dir && ok && (de = readdir(dir))) {
		if (de->d_type != DT_REG)
			continue;
		fd = openat(dirfd(dir), de->d_name, O_RDONLY);
		while ((n = read(fd, buf, sizeof(buf))) > 0)
			;
		ok = !n;
		close(fd);
		files++;
	}
	if (dir)
		closedir(dir);
	return ok && files;
}

/*
 * Spec 057 T083, ReFS 1.1 and 1.2 (write-itest.sh; the host checks each
 * image afterwards):
 * rwv1x<N>: the steps of v1x-rw.h, the cached names of case-cached.h, and
 *	dirty data through a remount to read-only and back;
 * rwv1full<N>: a volume with no cluster left for data;
 * rwv1err<N>: every write to the disk fails (run.sh: blkdebug): the commit
 *	timer finds out, the mount takes no more changes and goes on reading;
 * rwv1cut<N>, rwv1torn<N>: volumes not shut down cleanly (T097,
 *	tests/crash/unclean1x.py): the first one mounted read-only and
 *	remounted read-write, then the steps of rwv1x<N> on both;
 * rwv1bad<N>: such a volume whose last checkpoint is not whole: refused.
 */
static void v1x_checks(const char *dev, const char *serial)
{
	const char *mnt = "/wmnt", *opts = "rw,commit=60";
	char name[160], detail[160];
	int r, fd, km = kmsg_mark();

#define XCHECK(what, cond, d) do { \
		snprintf(name, sizeof(name), "%s: %s", serial, what); \
		check(name, cond, d); \
	} while (0)
	mkdir(mnt, 0755);
	cached_serial = serial;
	if (!strncmp(serial, "rwv1err", 7))
		opts = "rw,commit=1";
	if (!strncmp(serial, "rwv1cut", 7)) {
		r = mount(dev, mnt, "refs", MS_RDONLY, NULL);
		XCHECK("mounted read-only", r == 0, strerror(errno));
		if (!r)
			XCHECK("reads", v1x_reads("/wmnt/sizes"),
			       strerror(errno));
		if (!r)
			r = mount(NULL, mnt, NULL, MS_REMOUNT, opts);
	} else {
		r = mount(dev, mnt, "refs", 0, opts);
	}
	if (!strncmp(serial, "rwv1bad", 7)) {
		int e = errno;

		kmsg_since(km);
		XCHECK("writing refused", r == -1 && e == EROFS &&
		       kmsg_count("whose last checkpoint is not whole") >= 1,
		       r ? strerror(e) : "mounted");
		if (!r)
			umount(mnt);
		r = mount(dev, mnt, "refs", MS_RDONLY, NULL);
		XCHECK("mounted read-only", r == 0, strerror(errno));
		if (r)
			return;
		r = mount(NULL, mnt, NULL, MS_REMOUNT, "rw");
		XCHECK("remount read-write refused", r == -1 && errno == EROFS,
		       r ? strerror(errno) : "remounted");
		XCHECK("reads", v1x_reads("/wmnt/sizes"), strerror(errno));
		XCHECK("umount", umount(mnt) == 0, strerror(errno));
		return;
	}
	XCHECK("mount read-write", r == 0, strerror(errno));
	if (r) {
		close(km);
		return;
	}
	if (!strncmp(serial, "rwv1full", 8)) {
		v1x_full(mnt, drop_caches, v1x_result);
	} else if (!strncmp(serial, "rwv1err", 7)) {
		XCHECK("a file in the open transaction",
		       wpattern("/wmnt/k1", O_CREAT, 0, 5000, 31), strerror(errno));
		sleep(4);
		/* no fsync was asked for: the timer committed and failed */
		r = mkdir("/wmnt/k2", 0755);
		XCHECK("no change after the write error", r == -1 && errno == EROFS,
		       r ? strerror(errno) : "made");
		fd = open("/wmnt/k1", O_RDONLY);
		if (fd < 0)
			fd = open(mnt, O_RDONLY);
		r = fsync(fd);
		XCHECK("fsync after the write error", r == -1 && errno == EIO,
		       r ? strerror(errno) : "succeeded");
		close(fd);
		drop_caches();
		XCHECK("reading goes on", v1x_reads("/wmnt/sizes"),
		       strerror(errno));
		kmsg_since(km);
		km = -1;
		snprintf(detail, sizeof(detail), "%d lines",
			 kmsg_count("writing stopped, the"));
		XCHECK("one log line for it", kmsg_count("writing stopped, the") == 1,
		       detail);
	} else {
		v1x_steps(mnt, false, drop_caches, v1x_result);
		case_cached(mnt, false, drop_dentries, cached_result);
		dead_names(mnt, true, dead_result);
		XCHECK("dirty data before a remount",
		       wpattern("/wmnt/rm1", O_CREAT, 0, 100000, 31), strerror(errno));
		r = mount(NULL, mnt, NULL, MS_REMOUNT | MS_RDONLY, NULL);
		XCHECK("remount read-only", r == 0, strerror(errno));
		drop_caches();
		XCHECK("the data are there", wcheck("/wmnt/rm1", 0, 100000, 31),
		       "content");
		XCHECK("no writing read-only", mkdir("/wmnt/rm2", 0755) == -1 &&
		       errno == EROFS, strerror(errno));
		r = mount(NULL, mnt, NULL, MS_REMOUNT, "rw,commit=1");
		XCHECK("remount read-write", r == 0 &&
		       strstr(mount_line(mnt), "commit=1"),
		       r ? strerror(errno) : mount_line(mnt));
		XCHECK("written after the remount",
		       wpattern("/wmnt/rm1", 0, 50000, 100, 37) &&
		       wcheck("/wmnt/rm1", 50000, 100, 37), strerror(errno));
	}
	if (km >= 0) {
		kmsg_since(km);
		snprintf(detail, sizeof(detail), "%d lines",
			 kmsg_count("not shut down cleanly"));
		/* rwv1cut: the first mount says so once, of what it found */
		XCHECK("not called unclean while it is written",
		       kmsg_count("not shut down cleanly") ==
		       !strncmp(serial, "rwv1cut", 7), detail);
	}
	XCHECK("umount", umount(mnt) == 0, strerror(errno));
#undef XCHECK
}

/*
 * A read-write mount of @serial at @mnt: walked into the listing as disk
 * @serial, then unmounted (the clean dismount; the host checks the image)
 * and @dev mounted read-only for the names in another case
 */
static void rw_walk(const char *dev, const char *mnt, const char *serial)
{
	char name[96];

	oc_n = 0;	/* this process walks several volumes */
	walk_disk = serial;
	walk_root = strlen(mnt);
	walk_mfd = open(mnt, O_RDONLY | O_DIRECTORY);
	snprintf(name, sizeof(name), "%s: walk", serial);
	check(name, nftw(mnt, walk_one, 64, FTW_PHYS) == 0, "walk failed");
	close(walk_mfd);
	walk_mfd = -1;
	snprintf(name, sizeof(name), "%s: clean unmount", serial);
	check(name, umount(mnt) == 0, strerror(errno));
	other_case(NULL, dev, mnt);
}

/*
 * Spec 038 T003: a volume the gates refuse (serial rwgate<N>, attached
 * writable; rwgatero<N>: attached read-only). The ReFS volume (the
 * whole disk or a partition) must mount read-only, the remount to
 * read-write (reconfigure) must be refused with the mount staying
 * read-only and readable, and the read-write mount (fill_super) must be
 * refused; the reason is the kernel's log line of each (the host checks
 * both and that the image did not change).
 * rwgatereplay<N> (spec 041 FR-002, FR-005): a volume whose redo log the
 * kernel replays; the remount is refused the same way (a replay needs a
 * fresh read-write mount), then the read-write mount (rw, no
 * unverified=replay) must replay and succeed: walked into the listing
 * and unmounted cleanly (the host checks the image against Windows').
 * rwgatepass<N> (Q-119 (b)): a volume the gates must now pass, a 3.14
 * volume Windows 11 mounted read-write last (its checkpoint in Windows
 * 11's layout, F-CKPT-052): the remount to read-write writes (the folder
 * /q119k, the file /q119k/f of 100000 bytes of pattern 5, renamed to
 * /q119k/g), the unmount shuts it down; then a read-write mount reads it
 * back and unmounts (the host checks the image: clean, strict clean, the
 * checkpoint still in Windows 11's layout, the file).
 */
static void gate_pass(const char *cand, const char *mnt, const char *serial)
{
	char name[160];
	struct stat st;
	int r;

	r = mount(cand, mnt, "refs", MS_REMOUNT, NULL);
	snprintf(name, sizeof(name), "%s: remount read-write", serial);
	check(name, r == 0, strerror(errno));
	if (!r) {
		snprintf(name, sizeof(name), "%s: mkdir /q119k", serial);
		check(name, mkdir("/gmnt/q119k", 0755) == 0, strerror(errno));
		snprintf(name, sizeof(name), "%s: write /q119k/f", serial);
		check(name, wpattern("/gmnt/q119k/f", O_CREAT, 0, 100000, 5),
		      strerror(errno));
		snprintf(name, sizeof(name), "%s: rename /q119k/f /q119k/g",
			 serial);
		check(name, rename("/gmnt/q119k/f", "/gmnt/q119k/g") == 0,
		      strerror(errno));
	}
	snprintf(name, sizeof(name), "%s: umount", serial);
	check(name, umount(mnt) == 0, strerror(errno));
	r = mount(cand, mnt, "refs", 0, "rw");
	printf("REFS-INFO: %s: %s read-write: %s\n", serial, cand,
	       r ? strerror(errno) : "mounted");
	snprintf(name, sizeof(name), "%s: read-write mount", serial);
	check(name, r == 0, strerror(errno));
	if (r)
		return;
	snprintf(name, sizeof(name), "%s: read back /q119k/g", serial);
	check(name, stat("/gmnt/q119k/g", &st) == 0 && st.st_size == 100000 &&
	      wcheck("/gmnt/q119k/g", 0, 100000, 5), strerror(errno));
	snprintf(name, sizeof(name), "%s: umount after reading", serial);
	check(name, umount(mnt) == 0, strerror(errno));
}

static void gate_checks(const char *dev, const char *serial)
{
	const char *mnt = "/gmnt";
	bool replay = strstr(serial, "replay");
	char name[160], cand[40], info[64];
	int i, r = -1, e;

	mkdir(mnt, 0755);
	for (i = 0; i <= 4 && r; i++) {
		if (i)
			snprintf(cand, sizeof(cand), "%s%d", dev, i);
		else
			snprintf(cand, sizeof(cand), "%s", dev);
		r = mount(cand, mnt, "refs", MS_RDONLY, NULL);
	}
	snprintf(name, sizeof(name), "%s: mounts read-only", serial);
	check(name, r == 0, cand);
	if (r)
		return;
	if (!strncmp(serial, "rwgatepass", 10)) {
		gate_pass(cand, mnt, serial);
		return;
	}
	/* the remount to read-write (reconfigure) is refused the same way */
	r = mount(cand, mnt, "refs", MS_REMOUNT, "experimental_write");
	e = errno;
	printf("REFS-INFO: %s: %s remount read-write: %s\n", serial, cand,
	       r ? strerror(e) : "mounted");
	snprintf(info, sizeof(info), "%s", r ? strerror(e) : "mounted");
	snprintf(name, sizeof(name), "%s: remount read-write refused", serial);
	check(name, r == -1 && (e == EROFS || (!strncmp(serial, "rwgatero", 8) &&
					       e == EACCES)), info);
	{
		struct statfs sf;
		DIR *dh = opendir(mnt);

		snprintf(name, sizeof(name), "%s: still read-only and readable",
			 serial);
		check(name, !statfs(mnt, &sf) && (sf.f_flags & ST_RDONLY) &&
		      dh && readdir(dh), strerror(errno));
		if (dh)
			closedir(dh);
	}
	umount(mnt);
	r = mount(cand, mnt, "refs", 0, replay ? "rw" : "experimental_write");
	e = errno;
	printf("REFS-INFO: %s: %s read-write: %s\n", serial, cand,
	       r ? strerror(e) : "mounted");
	if (replay) {
		snprintf(name, sizeof(name), "%s: read-write mount replays", serial);
		check(name, r == 0, r ? strerror(e) : "mounted");
		if (!r)
			rw_walk(cand, mnt, serial);
		return;
	}
	if (!r)
		umount(mnt);
	snprintf(info, sizeof(info), "%s", r ? strerror(e) : "mounted");
	snprintf(name, sizeof(name), "%s: read-write refused", serial);
	check(name, r == -1 && (e == EROFS || (!strncmp(serial, "rwgatero", 8) &&
					       e == EACCES)), info);
}

/*
 * Spec 041 T033: rwreplay<N> (attached writable, a copy of an unclean
 * volume): the read-write mount (rw,unverified=replay) replays the redo
 * log (spec 042's flow), the replayed volume is walked into the listing
 * as disk rwreplay<N> and unmounted cleanly; rwreplayref<N> must be
 * refused read-write with EROFS (the host checks the image, the reason
 * line and, for a replay, the volume with the tools)
 */
static void replay_rw(const char *dev, const char *serial)
{
	const char *mnt = "/rpmnt";
	char name[96], cand[40];
	bool ref = strstr(serial, "replayref") != NULL;
	int i, r = -1, e = 0;

	mkdir(mnt, 0755);
	for (i = 0; i <= 4 && r; i++) {
		if (i)
			snprintf(cand, sizeof(cand), "%s%d", dev, i);
		else
			snprintf(cand, sizeof(cand), "%s", dev);
		if (i && access(cand, F_OK))
			continue;
		/* spec 042: mount(2) without "rw" in its data mounts read-only */
		r = mount(cand, mnt, "refs", 0, "rw,unverified=replay");
		e = errno;
	}
	printf("REFS-INFO: %s: %s read-write replay: %s\n", serial, cand,
	       r ? strerror(e) : "mounted");
	if (ref) {
		if (!r)
			umount(mnt);
		snprintf(name, sizeof(name), "%s: read-write replay refused",
			 serial);
		check(name, r == -1 && e == EROFS, r ? strerror(e) : "mounted");
		return;
	}
	snprintf(name, sizeof(name), "%s: read-write replay mounts", serial);
	check(name, r == 0, strerror(e));
	if (!r)
		rw_walk(cand, mnt, serial);
}

/*
 * every folder below @dir listed and every entry stat'ed (the damaged
 * page is a folder's table); -1 at the first error
 */
static int copies_walk(const char *dir, int *entries)
{
	struct dirent *de;
	char path[512];
	DIR *d = opendir(dir);
	int ret = 0;

	if (!d)
		return -1;
	errno = 0;
	while ((de = readdir(d))) {
		struct stat st;

		if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..") ||
		    !strcmp(de->d_name, ".refs-streams"))
			continue;
		snprintf(path, sizeof(path), "%s/%s", dir, de->d_name);
		if (lstat(path, &st)) {
			ret = -1;
			break;
		}
		(*entries)++;
		if (S_ISDIR(st.st_mode)) {
			if (copies_walk(path, entries)) {
				ret = -1;
				break;
			}
		}
		errno = 0;
	}
	if (!de && errno)
		ret = -1;
	closedir(d);
	return ret;
}

/*
 * spec 056 T079: a volume with a damaged metadata page (serial copymain)
 * and the read-only views of its mirror copies (serials copyview, in
 * copy order). Without views the walk fails; with copy= it reads every
 * entry from the view that verifies; the refusals of FR-025 and FR-027.
 * The caller checks the report lines in the console and that no image
 * changed.
 */
static void copies_check(void)
{
	char d[8], serial[64], dev[32], main_dev[32] = "", views[4][32];
	char opts[256], one[96];
	int i, nv = 0, entries = 0, r;

	for (i = 0; i < 26; i++) {
		snprintf(d, sizeof(d), "vd%c", 'a' + i);
		snprintf(dev, sizeof(dev), "/dev/%s", d);
		if (access(dev, F_OK))
			break;
		disk_serial(d, serial, sizeof(serial));
		if (!strncmp(serial, "copymain", 8))
			snprintf(main_dev, sizeof(main_dev), "%s", dev);
		else if (!strncmp(serial, "copyview", 8) && nv < 4)
			snprintf(views[nv++], sizeof(views[0]), "%s", dev);
	}
	if (!main_dev[0])
		return;
	/* the KUnit suites fill the log's rate limit: let it reset */
	sleep(6);
	check("copies: views attached", nv >= 2, "fewer than 2 views");
	if (nv < 2)
		return;
	/* without views the damaged page stops the walk */
	r = mount(main_dev, "/mnt", "refs", MS_RDONLY, NULL);
	if (!r) {
		check("copies: without views the walk fails",
		      copies_walk("/mnt", &entries) != 0, "walked");
		umount("/mnt");
	}
	/* with views: two, then three if attached */
	for (int k = 2; k <= nv && k <= 3; k++) {
		int at = 0;

		opts[0] = 0;
		for (i = 0; i < k; i++)
			at += snprintf(opts + at, sizeof(opts) - at, "%scopy=%s",
				       i ? "," : "", views[i]);
		snprintf(one, sizeof(one), "copies: mount with %d views", k);
		r = mount(main_dev, "/mnt", "refs", MS_RDONLY, opts);
		check(one, r == 0, strerror(errno));
		if (r)
			continue;
		entries = 0;
		snprintf(one, sizeof(one), "copies: walk with %d views", k);
		check(one, copies_walk("/mnt", &entries) == 0 && entries > 0,
		      "an entry failed");
		printf("REFS-TEST: copies: %d entries with %d views\n", entries,
		       k);
		/* a remount may repeat the views, never change them */
		r = mount(NULL, "/mnt", NULL, MS_REMOUNT | MS_RDONLY, opts);
		check("copies: remount with the same views", r == 0,
		      strerror(errno));
		snprintf(one, sizeof(one), "copy=%s,copy=%s", views[1],
			 views[0]);
		r = mount(NULL, "/mnt", NULL, MS_REMOUNT | MS_RDONLY, one);
		check("copies: remount with other views refused",
		      r == -1 && errno == EINVAL, r ? strerror(errno) : "accepted");
		check("copies: umount", umount("/mnt") == 0, strerror(errno));
	}
	/* FR-025, FR-027 refusals */
	snprintf(one, sizeof(one), "copy=%s", views[1]);
	r = mount(main_dev, "/mnt", "refs", MS_RDONLY, one);
	check("copies: one view refused", r == -1 && errno == EINVAL,
	      r ? strerror(errno) : "mounted");
	if (!r)
		umount("/mnt");
	snprintf(one, sizeof(one), "copy=%s,copy=%s", main_dev, views[1]);
	r = mount(main_dev, "/mnt", "refs", MS_RDONLY, one);
	check("copies: own device refused", r == -1 && errno == EINVAL,
	      r ? strerror(errno) : "mounted");
	if (!r)
		umount("/mnt");
	snprintf(one, sizeof(one), "copy=%s,copy=%s", views[1], views[1]);
	r = mount(main_dev, "/mnt", "refs", MS_RDONLY, one);
	check("copies: a view twice refused", r == -1 && errno == EINVAL,
	      r ? strerror(errno) : "mounted");
	if (!r)
		umount("/mnt");
	snprintf(one, sizeof(one), "copy=%s,copy=%s,nocsum", views[0], views[1]);
	r = mount(main_dev, "/mnt", "refs", MS_RDONLY, one);
	check("copies: nocsum refused", r == -1 && errno == EINVAL,
	      r ? strerror(errno) : "mounted");
	if (!r)
		umount("/mnt");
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
		if (!strncmp(serial, "rw", 2))
			continue;	/* the write checks, below */
		if (!strncmp(serial, "copy", 4))
			continue;	/* copies_check(), below */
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
	spaces_rw();	/* spec 056: nothing else running */
	copies_check();	/* spec 056 T079: nothing else running */
	/* the benchmark disks, one at a time, nothing else running */
	for (i = 0; i < n; i++) {
		snprintf(d, sizeof(d), "vd%c", 'a' + i);
		disk_serial(d, serial, sizeof(serial));
		if (!strncmp(serial, "bench-", 6))
			bench_disk(d, serial);
	}
	/* the soak disks, all at once in children of their own */
	fflush(stdout);
	for (i = 0; i < n; i++) {
		pid_t sp;

		snprintf(d, sizeof(d), "vd%c", 'a' + i);
		snprintf(dev, sizeof(dev), "/dev/%s", d);
		disk_serial(d, serial, sizeof(serial));
		if (strncmp(serial, "rwsoak", 6))
			continue;
		sp = fork();
		if (sp == 0) {
			int rc = soak_disk(dev, serial);

			fflush(stdout);
			_exit(rc);
		}
		if (sp > 0)
			running++;
	}
	while (running)
		walk_wait(&running);
	for (i = 0; i < n; i++) {
		snprintf(d, sizeof(d), "vd%c", 'a' + i);
		disk_serial(d, serial, sizeof(serial));
		snprintf(path, sizeof(path), "/soakres-%s", serial);
		f = fopen(path, "r");
		if (!f)
			continue;
		while ((c = getc(f)) != EOF)
			putc(c, listing);
		fclose(f);
		unlink(path);
	}
	/* the writable disks (spec 038), one at a time */
	for (i = 0; i < n; i++) {
		snprintf(d, sizeof(d), "vd%c", 'a' + i);
		snprintf(dev, sizeof(dev), "/dev/%s", d);
		disk_serial(d, serial, sizeof(serial));
		if (!strncmp(serial, "rwstep", 6))
			step_disk(dev, serial);
		else if (!strncmp(serial, "rwnbdsp", 7))
			nbd_space_step(dev, serial);
		else if (!strncmp(serial, "rwlwall", 7))
			spaces_logged(dev, serial);
		else if (!strncmp(serial, "rwlwlog", 7))
			;	/* the log of spaces_logged() */
		else if (!strncmp(serial, "rwfrz", 5))
			freeze_checks(dev, serial);
		else if (!strncmp(serial, "rwfill", 6))
			fill_checks(dev, serial);
		else if (!strncmp(serial, "rwint", 5))
			intg_checks(dev, serial);
		else if (!strncmp(serial, "rwpend", 6))
			pend_checks(dev, serial);
		else if (!strncmp(serial, "rwusn", 5))
			usn_checks(dev, serial);
		else if (!strncmp(serial, "rwgate", 6))
			gate_checks(dev, serial);
		else if (!strncmp(serial, "rwcase", 6) ||
			 !strncmp(serial, "rwv1case", 8))
			case_checks(dev, serial);
		else if (!strncmp(serial, "rwsmall", 7))
			small_checks(dev, serial);
		else if (!strncmp(serial, "rwlong", 6))
			long_checks(dev, serial);
		else if (!strncmp(serial, "rwv1", 4))
			v1x_checks(dev, serial);
		else if (!strncmp(serial, "rwp16", 5))
			p16_checks(dev, serial);
		else if (!strncmp(serial, "rwwsl", 5))
			wsl_checks(dev, serial);
		else if (!strncmp(serial, "rwreplay", 8))
			replay_rw(dev, serial);
		else if (!strncmp(serial, "rwcopy", 6) ||
			 !strncmp(serial, "rwsoak", 6))
			;	/* freeze_checks() writes it; soaked above */
		else if (!strncmp(serial, "rw", 2))
			write_checks(dev, serial);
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
