/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wstep.h - the core executor of the writer fuzzer (spec 044 part B):
 * one writer session (refs_wsess, as refs-fuse and the kernel driver use
 * it) on an in-memory overlay of a read-only seed image, every device
 * write and flush recorded by 030's refs_wdev, the operations as refs-fuse
 * makes them on the shared core (Q-002 (a): the core calls, a small table
 * of open files of our own), a deterministic clock, the checks of an image
 * (strict checker, a full read, a listing), the write log of 029 F and the
 * crash cuts of tests/crash/replay.py ported to C. Test code only: built
 * into refs-wstep and fuzz_wseq, never installed.
 */
#ifndef REFS_WSTEP_H
#define REFS_WSTEP_H

#include <stdio.h>

#include "refs_upgrade.h"
#include "refs_wdev.h"
#include "refs_wsess.h"
#include "refs_wpend.h"
#include "refs_wusn.h"

/* the overlay's block: every write rounds out to these */
#define WS_BLK		4096U
/* the largest write request, as the FUSE kernel splits a write(2) */
#define WS_CHUNK	(128U << 10)
/* open files and handles a step may hold at a time */
#define WS_MAXF		16
#define WS_MAXH		16
/* 1 s per operation, from 2027-01-01 00:00 UTC (FILETIME) */
#define WS_CLOCK_BASE	133801632000000000ULL
#define WS_TICK		10000000ULL

/* operation kinds of the flat step form (tests/kernel/step-flat.py --v2) */
enum ws_kind {
	WS_MKDIR, WS_CREATE, WS_OVERWRITE, WS_WRITE, WS_APPEND, WS_TRUNC,
	WS_RENAME, WS_LINK, WS_SPARSE, WS_SETATTR, WS_ATTRIB, WS_SETTIME,
	WS_DELETE, WS_RMDIR, WS_FSYNC, WS_SYNC, WS_COMMIT, WS_XSET, WS_XDEL,
	WS_FALLOC, WS_HOLD, WS_CLOSE, WS_SYMLINK, WS_MKNOD, WS_UNSUPPORTED,
	WS_EASET, WS_EADEL,
	WS_PUNCH,	/* fallocate PUNCH_HOLE | KEEP_SIZE by path (spec 052) */
	WS_RPSET, WS_RPDEL,	/* system.refs_reparse (spec 051) */
	WS_SLINK,		/* symlink(2) with a target (spec 051) */
	/*
	 * a character or block device by the core (spec 051, F-WR-134 R-8):
	 * @a its st_mode, @b major << 32 | minor, @c gid << 32 | uid; tests
	 * only, the kernel
	 * refuses mknod(2) of a device until the readers show the type
	 */
	WS_MKDEV,
	WS_INTEG,	/* system.refs_integrity "0"/"1" (2.4, F-WR-075) */
	WS_SPFLAG,	/* the sparse flag alone, 1.x (057 T106); tests only */
};

/* rename flags (renameat2) */
#define WS_NOREPLACE	0x1
#define WS_EXCHANGE	0x2

/**
 * struct ws_op - one operation of the flat form
 * @kind: what it does
 * @path: its path, absolute, UTF-8 (the content key without the "/")
 * @dst: the target of a rename or link
 * @stream: the stream name of xset and xdel, the EA name of easet and
 *	eadel (spec 050: system.refs_ea.<NAME>)
 * @a: size, offset, read-only bit, attribute bits, rename flags or the
 *	access time (ns since the Unix epoch, ~0 to keep)
 * @b: length (of a write or a punch), or the write time as @a
 * @c: fallocate mode; the xattr flags of easet (1 create, 2 replace)
 * @seed: the content seed (decimal string of the step's seed)
 * @zeros: "off,len;..." of sparse, or NULL
 * @via: the handle it acts through (write_h, append_h, trunc_h,
 *	falloc_h, close, hold), or -1
 */
struct ws_op {
	enum ws_kind kind;
	const char *path;
	const char *dst;
	const char *stream;
	u64 a;
	u64 b;
	u64 c;
	const char *seed;
	const char *zeros;
	int via;
};

/* an open file: refs-fuse's node of a file some handle holds */
struct ws_file {
	u64 fdir;
	u64 fnum;
	u64 pdir;
	u8 name[2 * REFS_NS_NAME_MAX];
	u16 units;
	u32 open;
	u32 links;
	bool pending;
	bool gone;
	bool used;
};

struct ws_handle {
	struct ws_file *f;
	struct refs_whandle wh;
	struct refs_wusn_hctx uh;
	bool used;
};

/*
 * Test only (docs/format questions Q-119; REFS_TEST_Q119 of refs-wstep):
 * a 3.14 volume whose log Windows 11 rewrote to the 0x38 form (F-LOG-004)
 * @WS_Q119_OFF: the shipped writer, which leaves the log as it is (it
 *	writes no log entry or control block, F-WR-002, F-WR-003) and keeps
 *	the checkpoint layout it finds (F-CKPT-052, F-WR-125 "Q-119 (b)")
 * @WS_Q119_NEWLOG: the first commit starts a new log in the 0x40 form as
 *	refs-upgrade's U3 does (F-WR-126 "The log", generation 1 as at a 3.14
 *	reset, F-WR-036), for the images of the other choice F-WR-125 "Q-119
 *	(b)" describes
 */
enum ws_q119 {
	WS_Q119_OFF,
	WS_Q119_NEWLOG,
};

struct ws;
typedef void (*ws_commit_fn)(struct ws *s, void *ctx);
typedef void (*ws_content_fn)(const char *seed, const char *key, u64 off,
			      u8 *buf, size_t len);

/**
 * struct ws - the executor's state
 * @ov: the writable overlay over the seed
 * @rec: the recording device over @ov; the session writes through it
 * @w: the writer session
 * @started: @w was started
 * @now: the clock of the operation running
 * @index: the operation running
 * @in_op: an operation is running (a commit now is inside it)
 * @files: open files
 * @h: handles
 * @on_commit: called after every commit (step commits and bound commits)
 * @ctx: for @on_commit
 * @content: the content of writes (default: the lab content stream)
 * @buf: a buffer of WS_CHUNK bytes
 * @commit_events: events after each commit so far (the session's count)
 * @q119: the Q-119 test mode, set before ws_start()
 * @q119_lg: the new log of WS_Q119_NEWLOG
 * @q119_done: its control blocks are written
 */
struct ws {
	struct refs_dev *ov;
	struct refs_wdev *rec;
	struct refs_wsess w;
	bool started;
	u64 now;
	u32 index;
	bool in_op;
	struct ws_file files[WS_MAXF];
	struct ws_handle h[WS_MAXH];
	ws_commit_fn on_commit;
	void *ctx;
	ws_content_fn content;
	u8 *buf;
	enum ws_q119 q119;
	struct refs_upg_newlog q119_lg;
	bool q119_done;
};

int ws_q119_mode(const char *env, enum ws_q119 *mode);

/* the overlay */
int ws_ov_create(struct refs_dev *base, struct refs_dev **out);
u64 ws_ov_bytes(const struct refs_dev *ov);
int ws_ov_save(struct refs_dev *ov, const char *seed, const char *path);
int ws_view_create(struct refs_dev *dev, struct refs_dev **out);

/* the session */
int ws_start(struct ws *s, struct refs_dev *base, u64 data_bound, char *msg,
	     size_t len);
int ws_do(struct ws *s, const struct ws_op *op);
int ws_low_rows(struct ws *s, const char *path, u64 rec, u64 tab);
int ws_dir_leaf(struct ws *s, const char *path);
int ws_commit(struct ws *s);
int ws_finish(struct ws *s);
void ws_free(struct ws *s);
u64 ws_fingerprint(const struct ws *s);
void ws_lab_bytes(const char *seed, const char *key, u64 off, u8 *out,
		  size_t len);

/**
 * struct ws_check - the result of one image check
 * @opened: the volume opened
 * @strict_run: the strict checker ran (supported version)
 * @errors: its errors
 * @warnings: its warnings
 * @leaks: warnings of leaked clusters (F-WR-038)
 * @clean: the newest checkpoint has the clean payload
 * @read_errors: files, streams or folders the reader could not read
 * @files: files read
 * @bytes: their bytes
 * @first: the first strict error, or the first read error
 * @listed: the listing was written
 */
struct ws_check {
	bool opened;
	bool listed;
	bool strict_run;
	u32 errors;
	u32 warnings;
	u32 leaks;
	bool clean;
	u32 read_errors;
	u64 files;
	u64 bytes;
	char first[256];
};

int ws_check_dev(struct refs_dev *dev, FILE *manifest, bool strict,
		 struct ws_check *c);
void ws_check_json(FILE *f, const struct ws_check *c);

/* the crash cuts of tests/crash/replay.py and its write log, in C */
#define WS_LOSS_NONE	0
#define WS_LOSS_DROP	1
#define WS_LOSS_TEAR	2
u32 ws_points(const struct refs_wdev *rec, u32 count, u64 seed, u32 *out);
int ws_cut(const struct refs_wdev *rec, struct refs_dev *base, u32 n, u64 seed,
	   int loss, u32 sector, struct refs_dev **out);
typedef int (*ws_sink_fn)(void *ctx, const void *buf, size_t len);
int ws_log_emit(const struct refs_wdev *rec, u64 size, u32 sector,
		ws_sink_fn sink, void *ctx);

#endif /* REFS_WSTEP_H */
