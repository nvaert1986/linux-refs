/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_fsck.h - fsck.refs (spec 058): the command line, the exit codes and
 * the undo file. Userspace only.
 */
#ifndef REFS_FSCK_H
#define REFS_FSCK_H

#include <stdio.h>

#include "refs_alloc.h"
#include "refs_obj.h"
#include "refs_shim.h"
#include "refs_strict.h"

struct refs_aopen_opts;
struct refs_ns;
struct refs_volume;
struct refs_wtx;

/* Exit codes, those of fsck(8) (FR-004); they add up */
#define REFS_FSCK_EXIT_OK	0	/* nothing wrong */
#define REFS_FSCK_EXIT_FIXED	1	/* errors were repaired */
#define REFS_FSCK_EXIT_LEFT	4	/* errors are left */
#define REFS_FSCK_EXIT_ERROR	8	/* could not do it */
#define REFS_FSCK_EXIT_USAGE	16	/* wrong command line */
#define REFS_FSCK_EXIT_CANCEL	32	/* the user stopped it */

/**
 * enum refs_fsck_mode - what one run does
 * @REFS_FSCK_REPORT: check and report, write nothing (the default, -n)
 * @REFS_FSCK_REPAIR: repair, with a question per class or -y
 * @REFS_FSCK_BOOT: -a or -p: a short look, no question, no repair (FR-003)
 * @REFS_FSCK_UNDO: put the blocks of an undo file back
 */
enum refs_fsck_mode {
	REFS_FSCK_REPORT,
	REFS_FSCK_REPAIR,
	REFS_FSCK_BOOT,
	REFS_FSCK_UNDO,
};

/**
 * struct refs_fsck_opts - the parsed command line
 * @mode: what to do
 * @target: the block device or image; kept by pointer
 * @undo_file: --undo-file (a repair) or --undo (putting back)
 * @no_undo: --no-undo: repair without an undo file (FR-041)
 * @yes: -y: do not ask
 * @quiet: -q: only the result
 * @help: -h, --help
 * @version: -V, --version
 * @partition: --partition N, 0: not given
 */
struct refs_fsck_opts {
	enum refs_fsck_mode mode;
	const char *target;
	const char *undo_file;
	bool no_undo;
	bool yes;
	bool quiet;
	bool help;
	bool version;
	u32 partition;
};

const char *refs_fsck_usage(void);
const char *refs_fsck_help(void);
int refs_fsck_opts_parse(int argc, char *const *argv,
			 struct refs_fsck_opts *o, char *err, size_t errlen);

/* ---- the undo file (FR-040 to FR-043, refs_fsck_undo.c) ---- */

#define REFS_UNDO_BLK	4096U	/* the unit: every block is whole */

/**
 * enum refs_undo_state - what the device holds, against the undo file
 * @REFS_UNDO_DONE: every block holds its new content: the repair is whole
 * @REFS_UNDO_NONE: every block holds its old content: nothing to put back
 * @REFS_UNDO_PART: old, new and in between: an interrupted repair or undo
 * @REFS_UNDO_OTHER: a block holds something else: the volume was used since
 *	or is another one
 */
enum refs_undo_state {
	REFS_UNDO_DONE,
	REFS_UNDO_NONE,
	REFS_UNDO_PART,
	REFS_UNDO_OTHER,
};

struct refs_undo;

int refs_undo_new(struct refs_dev *dev, u64 serial, u64 limit,
		  struct refs_undo **out);
int refs_undo_add(struct refs_undo *u, u64 off, const u8 *data, bool witness);
int refs_undo_add_mid(struct refs_undo *u, u64 off, const u8 *data);
int refs_undo_save(struct refs_undo *u, int fd);
int refs_undo_load(int fd, u64 limit, struct refs_undo **out);
int refs_undo_state(const struct refs_undo *u, struct refs_dev *dev,
		    enum refs_undo_state *st, u64 *bad);
int refs_undo_apply(const struct refs_undo *u, struct refs_dev *dev);
u32 refs_undo_blocks(const struct refs_undo *u);
u64 refs_undo_serial(const struct refs_undo *u);
void refs_undo_free(struct refs_undo *u);

/* ---- the list of files (FR-020, refs_fsck_list.c) ---- */

#define REFS_FSCK_MAY_SIZE	1U	/* the two sizes in a file's record */
#define REFS_FSCK_MAY_LINKS	2U	/* its link count */

/**
 * struct refs_fsck_ent - one row of a folder's table
 * @dir: the folder's object ID
 * @name: hash of the key (the name)
 * @hash: hash of the row and its attributes, without the next three
 * @data: hash of the extents of all its streams
 * @size: size in the record
 * @alloc: allocated size in the record
 * @links: link count in the record
 * @err: it could not be read (whole)
 */
struct refs_fsck_ent {
	u64 dir;
	u64 name;
	u64 hash;
	u64 data;
	u64 size;
	u64 alloc;
	u32 links;
	int err;
};

/**
 * struct refs_fsck_list - every file and folder, in the order of the tables
 * @e: the entries
 * @n: their number
 * @cap: room in @e
 * @dirs: folders
 * @files: file records
 * @bad: things that could not be read
 */
struct refs_fsck_list {
	struct refs_fsck_ent *e;
	u64 n;
	u64 cap;
	u64 dirs;
	u64 files;
	u64 bad;
};

int refs_fsck_list_make(struct refs_volume *vol, struct refs_fsck_list *l);
void refs_fsck_list_free(struct refs_fsck_list *l);
bool refs_fsck_list_same(const struct refs_fsck_list *a,
			 const struct refs_fsck_list *b, unsigned int allow,
			 char *why, size_t len);

/* ---- the report (FR-011, FR-012, refs_fsck_report.c) ---- */

bool refs_fsck_can(const struct refs_volume *vol, enum refs_strict_cls cls);
/* What an unclean volume is reported as */
enum refs_fsck_state {
	REFS_FSCK_AS_IS,	/* its last checkpoint */
	REFS_FSCK_REPLAYED,	/* after the replay of its log in memory */
	REFS_FSCK_REPAIRING,	/* as it is, and what follows may write */
};

int refs_fsck_report(FILE *out, const struct refs_volume *vol,
		     const struct refs_strict_report *r,
		     enum refs_fsck_state state, bool quiet);

/* ---- the parent-child table (R7, refs_fsck_parent.c) ---- */

/**
 * struct refs_fsck_pcs - folders and their parents
 * @r: the entries
 * @n: their number
 * @cap: allocated entries
 */
struct refs_fsck_pcs {
	struct refs_pc *r;
	u32 n;
	u32 cap;
};

int refs_fsck_pcs_make(struct refs_ns *ns, struct refs_fsck_pcs *dirs,
		       struct refs_fsck_pcs *want, struct refs_fsck_pcs *have,
		       int *table);
void refs_fsck_pcs_free(struct refs_fsck_pcs *p);
int refs_fsck_parent_bad(struct refs_volume *vol, int *bad);
int refs_fsck_parent_build(struct refs_ns *ns, struct refs_wtx *tx);
int refs_fsck_look_parent(struct refs_volume *vol,
			  struct refs_strict_report *r);

/* ---- the engine (FR-020 to FR-023, refs_fsck_eng.c) ---- */

/**
 * struct refs_fsck_step - one group of repairs, made and checked at once
 * @name: for messages, "the free space counts"
 * @classes: bit per enum refs_strict_cls it has to clear
 * @allow: REFS_FSCK_MAY_*: what may differ in the list of files
 * @fix: make the repair on @dev; it finds what to do from the volume, never
 *	from the findings (they are listed up to a limit)
 * @ctx: for @fix
 */
struct refs_fsck_step {
	const char *name;
	u32 classes;
	unsigned int allow;
	int (*fix)(struct refs_dev *dev, void *ctx);
	void *ctx;
};

/**
 * enum refs_fsck_try - what became of a step
 * @REFS_FSCK_DONE: made and checked, in memory
 * @REFS_FSCK_NOTHING: it wrote nothing
 * @REFS_FSCK_REFUSED: dropped: it failed or its result was not right
 */
enum refs_fsck_try {
	REFS_FSCK_DONE,
	REFS_FSCK_NOTHING,
	REFS_FSCK_REFUSED,
};

struct refs_fsck_eng;

/* A change with nothing to do: no commit */
#define REFS_FSCK_NO_CHANGE	1

/* One change of refs_fsck_commit(); @map: refs_strict_report.runs, .data */
typedef int (*refs_fsck_change)(struct refs_ns *ns, struct refs_wtx *tx,
				const struct refs_strict_report *map,
				void *ctx);

int refs_fsck_commit(struct refs_dev *dev, const struct refs_aopen_opts *o,
		     const struct refs_strict_skip *skip, refs_fsck_change fn,
		     void *ctx);
int refs_fsck_commit_cls(struct refs_dev *dev, const struct refs_aopen_opts *o,
			 const struct refs_strict_skip *skip,
			 enum refs_strict_cls cls, refs_fsck_change fn,
			 void *ctx);
int refs_fsck_commit_v1x(struct refs_dev *dev, struct refs_volume *vol,
			 const struct refs_strict_report *map,
			 enum refs_strict_cls cls, refs_fsck_change fn,
			 void *ctx);
/**
 * struct refs_fsck_replay - what refs_fsck_fix_replay() did
 * @clock: 3.x: of the checkpoint the replay wrote
 * @applied: transactions of the log applied
 * @dropped: log entries after a damaged one, ignored as Windows does
 * @msg: the reason of a refusal
 */
struct refs_fsck_replay {
	u64 clock;
	u32 applied;
	u32 dropped;
	char msg[256];
};

int refs_fsck_fix_replay(struct refs_dev *dev, void *ctx);
int refs_fsck_eng_base(struct refs_fsck_eng *e, const struct refs_fsck_step *st,
		       bool *done);
int refs_fsck_eng_new(struct refs_dev *dev, u64 limit,
		      const struct refs_fsck_step *first,
		      struct refs_fsck_eng **out);
void refs_fsck_eng_free(struct refs_fsck_eng *e);
const struct refs_strict_report *
refs_fsck_eng_report(const struct refs_fsck_eng *e);
int refs_fsck_eng_try(struct refs_fsck_eng *e, const struct refs_fsck_step *st,
		      enum refs_fsck_try *res, char *why, size_t len);
const char *refs_fsck_eng_barred(const struct refs_fsck_eng *e);
bool refs_fsck_eng_copies(const struct refs_fsck_eng *e);
u32 refs_fsck_eng_steps(const struct refs_fsck_eng *e);
int refs_fsck_eng_undo(struct refs_fsck_eng *e, u64 limit,
		       struct refs_undo **out);
int refs_fsck_eng_write(struct refs_fsck_eng *e, struct refs_dev *dev);

struct refs_dev *refs_fsck_eng_dev(const struct refs_fsck_eng *e);

/* ---- a whole run (refs_fsck_run.c) ---- */

/**
 * struct refs_fsck_run - one repair or undo
 * @dev: the volume, writable
 * @undo_file: the file to make or to read; NULL: a repair without one
 * @yes: do not ask
 * @quiet: no list of findings
 * @ask: put a question; returns 1 yes, 0 no, -ECANCELED when nobody answers
 * @ask_ctx: for @ask
 * @out: where the messages go
 */
struct refs_fsck_run {
	struct refs_dev *dev;
	const char *undo_file;
	bool yes;
	bool quiet;
	int (*ask)(void *ctx, const char *question);
	void *ask_ctx;
	FILE *out;
};

int refs_fsck_repair(const struct refs_fsck_run *run);
int refs_fsck_unrepair(const struct refs_fsck_run *run);

/* ---- the copies at fixed places (R1, R2, R14, refs_fsck_copy.c) ---- */

int refs_fsck_look(struct refs_volume *vol, struct refs_strict_report *r);
void __printf(5, 6) refs_fsck_found(struct refs_strict_report *r,
				    const struct refs_strict_place *at,
				    const char *check, const char *fact,
				    const char *fmt, ...);
int refs_fsck_fix_supb(struct refs_dev *dev, void *ctx);
int refs_fsck_fix_ckpt(struct refs_dev *dev, void *ctx);
int refs_fsck_fix_vbr_copy(struct refs_dev *dev, void *ctx);
int refs_fsck_fix_vbr(struct refs_dev *dev, void *ctx);

/* ---- the allocator (R8, R9, R10, refs_fsck_alloc.c) ---- */

int refs_fsck_rewrite(struct refs_alloc *al, enum refs_atab tbl, u32 k, u16 nc);
int refs_fsck_fix_count(struct refs_dev *dev, void *ctx);
int refs_fsck_fix_sep(struct refs_dev *dev, void *ctx);
int refs_fsck_fix_nc(struct refs_dev *dev, void *ctx);
int refs_fsck_fix_inuse(struct refs_dev *dev, void *ctx);
int refs_fsck_fix_leak(struct refs_dev *dev, void *ctx);
int refs_fsck_free_lost(struct refs_wtx *tx,
			const struct refs_strict_report *map);
int refs_fsck_fix_tables(struct refs_dev *dev, void *ctx);
int refs_fsck_obj_root(struct refs_wtx *tx, u64 dir, struct refs_pageref *root);
/* Change the value @val of @len bytes; an error stops the transaction */
typedef int (*refs_fsck_patch)(void *ctx, u8 *val, u32 len);
int refs_fsck_edit_row(struct refs_ns *ns, struct refs_wtx *tx, u64 dir,
		       const u8 *key, u16 klen, refs_fsck_patch fn, void *ctx);
int refs_fsck_set_field(struct refs_ns *ns, struct refs_wtx *tx, u64 dir,
			const u8 *key, u16 klen, enum refs_wrec_field field,
			u64 value);
int refs_fsck_fix_size(struct refs_dev *dev, void *ctx);
int refs_fsck_set_rows(struct refs_wtx *tx, u64 id, unsigned int root,
		       u64 rows);
int refs_fsck_set_cont(struct refs_wtx *tx, u64 id, u32 off, u64 value);
int refs_fsck_write_conts(struct refs_wtx *tx,
			  const struct refs_strict_report *map, bool *any);
int refs_fsck_fix_used(struct refs_dev *dev, void *ctx);
int refs_fsck_fix_links(struct refs_dev *dev, void *ctx);

#endif /* REFS_FSCK_H */
