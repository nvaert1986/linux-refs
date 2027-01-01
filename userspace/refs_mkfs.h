/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_mkfs.h - mkfs.refs (spec 040): options, device checks, the volume
 * layout, the content description, random values and time. Userspace only.
 * The one header the tool, the tests and the build of part G share.
 */
#ifndef REFS_MKFS_H
#define REFS_MKFS_H

#include <stddef.h>
#include <sys/types.h>

#include "refs_alloc.h"
#include "refs_dev_inuse.h"
#include "refs_wformat.h"

/* Exit codes (FR-018) */
#define REFS_MKFS_EXIT_OK	0
#define REFS_MKFS_EXIT_REFUSED	1	/* a check refused */
#define REFS_MKFS_EXIT_USAGE	2
#define REFS_MKFS_EXIT_IO	3

/* Messages the tool prints before "mkfs.refs: " are built into err buffers */
#define REFS_MKFS_ERR_LEN	512

/* A volume is whole 64 MiB containers (F-WR-066) */
#define REFS_MKFS_CONT_BYTES	0x4000000ULL
/* The smallest volume on every version: 18 containers (FR-006, F-WR-066) */
#define REFS_MKFS_MIN_CONT	18
/* The largest volume the layout rules are verified for: 3.75 TiB (Q-094 (3)) */
#define REFS_MKFS_MAX_CONT	61439
/* Label: at most this many UTF-16 code units (a limit of ours, F-WR-072) */
#define REFS_MKFS_LABEL_MAX	32

/**
 * struct refs_mkfs_ver - one version mkfs makes
 * @name: the spelling of -V
 * @minor: 4, 7 or 14
 * @windows: what Windows needs to mount it (help text)
 * @oracle: the Windows whose format we imitate (F-WR-066)
 */
struct refs_mkfs_ver {
	const char *name;
	u32 minor;
	const char *windows;
	const char *oracle;
};

/**
 * enum refs_mkfs_oracle - the 3.14 checkpoint flag set (FR-011)
 * @REFS_MKFS_ORACLE_2025: Server 2025: 0x2682 (F-CKPT-028)
 * @REFS_MKFS_ORACLE_WIN11: Windows 11 24H2: 0x682, 0x6C2 with Dev Drive
 */
enum refs_mkfs_oracle {
	REFS_MKFS_ORACLE_2025,
	REFS_MKFS_ORACLE_WIN11,
};

/**
 * struct refs_mkfs_opts - the parsed command line
 * @minor: 1, 2, 3, 4, 7 or 14, for 1.x REFS_WVER_11 or REFS_WVER_12; 0 until
 *	-V was parsed
 * @cluster_size: 4096 (default) or 65536; 1.x: 65536 only
 * @target: the device or image file (points into argv)
 * @label: the label as UTF-16LE, @label_len code units
 * @label_len: code units in @label
 * @integrity: integrity streams on the root directory (-I)
 * @dev_drive: Dev Drive (3.14 only)
 * @oracle: the 3.14 flag set
 * @oracle_set: --oracle was given
 * @force: -f
 * @dry_run: -n
 * @quiet: -q
 * @no_check: --no-check
 * @help: --help was given, nothing else is checked
 * @version: --version was given, nothing else is checked
 * @have_size: --size was given
 * @size: its bytes
 * @sector_size: --sector-size, 0 for the device's own
 * @have_seed: hidden --seed
 * @seed: its value
 * @have_time: hidden --time
 * @filetime: its value, a FILETIME
 * @min_containers: hidden --min-containers, 0 for REFS_MKFS_MIN_CONT
 */
struct refs_mkfs_opts {
	u32 minor;
	u32 cluster_size;
	const char *target;
	u8 label[REFS_MKFS_LABEL_MAX * 2];
	u32 label_len;
	bool integrity;
	bool dev_drive;
	enum refs_mkfs_oracle oracle;
	bool oracle_set;
	bool force;
	bool dry_run;
	bool quiet;
	bool no_check;
	bool help;
	bool version;
	bool have_size;
	u64 size;
	u32 sector_size;
	bool have_seed;
	u64 seed;
	bool have_time;
	u64 filetime;
	u32 min_containers;
};

const struct refs_mkfs_ver *refs_mkfs_ver_find(const char *name);
const struct refs_mkfs_ver *refs_mkfs_ver_by_minor(u32 minor);
const struct refs_mkfs_ver *refs_mkfs_ver_table(size_t *n);
void refs_mkfs_ver_help(char *out, size_t len);
const char *refs_mkfs_note(u32 minor);
const char *refs_mkfs_usage(void);
const char *refs_mkfs_help(void);
int refs_mkfs_opts_parse(int argc, char *const *argv,
			 struct refs_mkfs_opts *o, char *err, size_t errlen);

/* ---- device checks (part B) ---- */

/*
 * enum refs_mkfs_sig - what the signature probe recognises
 */
enum refs_mkfs_sig {
	REFS_MKFS_SIG_NONE,
	REFS_MKFS_SIG_REFS,
	REFS_MKFS_SIG_NTFS,
	REFS_MKFS_SIG_EXFAT,
	REFS_MKFS_SIG_EXT,
	REFS_MKFS_SIG_XFS,
	REFS_MKFS_SIG_BTRFS,
	REFS_MKFS_SIG_FAT,
	REFS_MKFS_SIG_LUKS,
	REFS_MKFS_SIG_SWAP,
	REFS_MKFS_SIG_GPT,
	REFS_MKFS_SIG_MBR,
	REFS_MKFS_SIG_BITLOCKER,
	REFS_MKFS_SIG_LVM,
	REFS_MKFS_SIG_MD,
	REFS_MKFS_SIG_F2FS,
	REFS_MKFS_SIG_BCACHEFS,
	REFS_MKFS_SIG_DATA,	/* none of the above, but not zero */
};

/* Bytes the signature probe reads: enough for the btrfs magic at 0x10040 */
#define REFS_MKFS_PROBE_LEN	0x10100
/* Anything but zero in the first or last this many bytes is "something" */
#define REFS_MKFS_PROBE_ZERO	0x10000
/* What a forced format wipes at both ends of the target (old signatures) */
#define REFS_MKFS_WIPE_LEN	0x100000

/**
 * struct refs_mkfs_target - a target that passed the checks
 * @path: as given
 * @is_blk: a block device (else a regular file)
 * @exists: the path exists (false: --size creates it)
 * @bytes: its size in bytes; with --size the size it will get
 * @sector_size: 512 or 4096
 * @containers: whole 64 MiB containers in it
 * @sig: what the probe found (REFS_MKFS_SIG_NONE for nothing)
 * @grow: --size is larger than the file: the file grows after the checks
 * @checked_size: the size the checks saw (0 for a file not yet made)
 * @rdev: a block device's device number, as checked
 * @st_dev: an existing image file's device, as checked
 * @ino: and its inode: the target opened for writing must be the same
 */
struct refs_mkfs_target {
	const char *path;
	bool is_blk;
	bool exists;
	u64 bytes;
	u32 sector_size;
	u64 containers;
	enum refs_mkfs_sig sig;
	bool grow;
	u64 checked_size;
	dev_t rdev;
	dev_t st_dev;
	ino_t ino;
};

const char *refs_mkfs_sig_name(enum refs_mkfs_sig sig);
enum refs_mkfs_sig refs_mkfs_sig_find(const u8 *buf, size_t len);
enum refs_mkfs_sig refs_mkfs_sig_find_tail(const u8 *tail, size_t len);
enum refs_mkfs_sig refs_mkfs_sig_probe(const u8 *head, size_t hlen, const u8 *tail,
				       size_t tlen);
int refs_mkfs_sector_check(u32 sector, char *err, size_t errlen);
int refs_mkfs_size_check(u64 bytes, u32 min_containers, u64 *containers,
			 char *err, size_t errlen);
int refs_mkfs_dev_check(const struct refs_mkfs_opts *o,
			const struct refs_inuse_env *env,
			struct refs_mkfs_target *t, char *err, size_t errlen);
int refs_mkfs_dev_grow(const struct refs_mkfs_target *t, char *err,
		       size_t errlen);
int refs_mkfs_dev_open(const struct refs_mkfs_target *t, struct refs_dev **dev,
		       char *err, size_t errlen);

/* ---- the layout (part C) ---- */

/*
 * enum refs_mkfs_why - why a layout is refused
 */
enum refs_mkfs_why {
	REFS_MKFS_WHY_NONE,
	REFS_MKFS_WHY_VERSION,		/* a version other than 3.4, 3.7, 3.14 */
	REFS_MKFS_WHY_CLUSTER,		/* a cluster size other than 4/64 KiB */
	REFS_MKFS_WHY_SECTOR,		/* a sector size other than 512/4096 */
	REFS_MKFS_WHY_MIN,		/* fewer containers than the minimum */
	REFS_MKFS_WHY_MAX,		/* above 3.75 TiB (Q-094 (3)) */
	REFS_MKFS_WHY_ROOM,		/* the special containers do not fit */
	REFS_MKFS_WHY_INTERNAL,		/* 031's layout check refused ours */
	REFS_MKFS_WHY_MAX_OLD,		/* 3.1 to 3.3 above 100 GiB (M-6) */
	REFS_MKFS_WHY_MAX_1X,		/* 1.x: more rows than two levels hold */
};

/* ---- 3.1, 3.2 and 3.3 (spec 047) ---- */

/* The smallest volume Windows formats: 10 containers on 3.1/3.2, 14 on 3.3 (F-WR-089) */
#define REFS_MKFS_MIN_CONT_31	10
#define REFS_MKFS_MIN_CONT_33	14
/* 1.x: 512 MiB (F-WR-088) */
#define REFS_MKFS_MIN_CONT_1X	8
/*
 * The largest 3.1 to 3.3 volume the rules are V for: the 100 GiB captures
 * (1,597 containers, F-WR-103 "Per-size layout": table 0x22's length is
 * known up to there; M-6 above)
 */
#define REFS_MKFS_MAX_CONT_OLD	1597
/* Rows of table 0x20 or 0x22 a layout may have (1 TiB needs about 90) */
#define REFS_MKFS_OLD_RUNS	128

/**
 * struct refs_mkfs_run - one row of table 0x20 or 0x22
 * @start: first cluster
 * @len: clusters
 */
struct refs_mkfs_run {
	u64 start;
	u64 len;
};

/* The items of spec 047 FR-008 that may be H at a size (refs_mkfs_old.h) */
#define REFS_MKFS_H_LOG		0x1	/* log length */
#define REFS_MKFS_H_CTL		0x2	/* control block place */
#define REFS_MKFS_H_RESV	0x4	/* the reserved containers (uncaptured size) */
#define REFS_MKFS_H_SIZE	0x8	/* table 0x22's length above 100 GiB */

/**
 * struct refs_mkfs_old - what the layout of 3.1 to 3.3 adds (F-WR-103
 *	"Per-size layout", F-WR-130 "Reserved containers")
 * @r22: the rows of table 0x22, in cluster order
 * @n22: their number
 * @r20: the rows of table 0x20
 * @n20: their number
 * @band_end: E, the cluster after the last row of table 0x20
 * @zone: table 0x21's data start: P (3.1, 3.2) or M (3.3)
 * @resv: the first cluster of each reserved container
 * @nresv: their number, 1 or 2
 * @resv0_two: the first is written as a flags 0x2 row, still counted by the
 *	container table root (F-WR-130's exception, copied from the capture)
 * @h: REFS_MKFS_H_* of the items that are H at this size
 */
struct refs_mkfs_old {
	struct refs_mkfs_run r22[REFS_MKFS_OLD_RUNS];
	u32 n22;
	struct refs_mkfs_run r20[REFS_MKFS_OLD_RUNS];
	u32 n20;
	u64 band_end;
	u64 zone;
	u64 resv[2];
	u32 nresv;
	bool resv0_two;
	u32 h;
};

/**
 * struct refs_mkfs_in - what the layout is computed from
 * @minor: 4, 7 or 14
 * @target_bytes: the target's size
 * @cluster_size: 4096 or 65536
 * @sector_size: 512 or 4096; does not change the layout (F-WR-066)
 * @min_containers: 0 for REFS_MKFS_MIN_CONT (tests may lower it)
 */
struct refs_mkfs_in {
	u32 minor;
	u64 target_bytes;
	u32 cluster_size;
	u32 sector_size;
	u32 min_containers;
};

/**
 * struct refs_mkfs_layout - the volume's places (F-WR-066, F-WR-096)
 * @al: what the allocator takes (refs_alloc_format()): checkpoints, log
 *	area, control blocks, the ranges of tables 0x20 and 0x22, the class
 *	and ID of every container; @al.cid and @al.cls point into @mem
 * @volume_bytes: @al.clusters * cluster size
 * @target_bytes: the target's size
 * @sector_size: as in the input
 * @supb: the three superblock LCNs (F-SUPB-002 to F-SUPB-004)
 * @from_table: log area and control blocks come from the documented table
 *	of F-WR-066 (a size Windows was observed to format); else from our rule
 * @why: why the computation refused
 * @mem: the arrays behind @al.cid and @al.cls
 * @is_old: 3.1, 3.2 or 3.3: @old holds the allocator runs, @al.nr20 and
 *	@al.r22 are unused, and 031's layout check does not apply
 * @old: the layout of 3.1 to 3.3
 * @v1x: the layout of 1.1 and 1.2, NULL for the other versions; owned
 */
struct refs_mkfs_layout {
	struct refs_alloc_layout al;
	u64 volume_bytes;
	u64 target_bytes;
	u32 sector_size;
	u64 supb[3];
	bool from_table;
	enum refs_mkfs_why why;
	void *mem;
	bool is_old;
	struct refs_mkfs_old old;
	struct refs_mkfs_v1x_layout *v1x;	/* 1.1 and 1.2, owned */
};

int refs_mkfs_layout_compute(const struct refs_mkfs_in *in,
			     struct refs_mkfs_layout *out);
void refs_mkfs_layout_free(struct refs_mkfs_layout *l);
const char *refs_mkfs_why_text(enum refs_mkfs_why why);
void refs_mkfs_ckpt_places(u32 cluster_size, u64 clusters, u64 *first,
			   u64 *second);
u64 refs_mkfs_log_bytes(u32 minor, u64 volume_bytes);
int refs_mkfs_layout_text(const struct refs_mkfs_layout *l, char *out,
			  size_t len);
u32 refs_mkfs_min_cont(u32 minor);
bool refs_mkfs_is_old(u32 minor);
int refs_mkfs_layout_old(const struct refs_mkfs_in *in,
			 struct refs_mkfs_layout *out);
int refs_mkfs_layout_old_text(const struct refs_mkfs_layout *l, char *out,
			      size_t len);
const char *refs_mkfs_old_gaps(u32 minor);
void refs_mkfs_old_sizes(u32 minor, u32 cluster_size, char *out, size_t len);

/**
 * struct refs_mkfs_oalloc - the allocator of a 3.1 to 3.3 format
 *	(refs_mkfs_old.c)
 * @l: the layout
 * @t: the volume's clusters
 * @c: clusters per container
 * @cpp: clusters per page
 * @used: table 0x21's bit of every cluster
 * @pg: the clusters of the pages format wrote
 * @pages_out: page clusters outside the runs of tables 0x20 and 0x22
 */
struct refs_mkfs_oalloc {
	const struct refs_mkfs_layout *l;
	u64 t;
	u64 c;
	u32 cpp;
	u8 *used;
	u8 *pg;
	u64 pages_out;
};

int refs_mkfs_oalloc_init(struct refs_mkfs_oalloc *oa,
			  const struct refs_mkfs_layout *l);
void refs_mkfs_oalloc_free(struct refs_mkfs_oalloc *oa);
int refs_mkfs_oalloc_take(struct refs_mkfs_oalloc *oa, enum refs_walloc_kind k,
			  struct refs_walloc_place *pl);
int refs_mkfs_oalloc_take_spaced(struct refs_mkfs_oalloc *oa, u32 n,
				 u32 stride, struct refs_walloc_place *pl);
int refs_mkfs_oalloc_emit(struct refs_mkfs_oalloc *oa, u64 table,
			  struct refs_aemit *out);
int refs_mkfs_oalloc_cont_rows(struct refs_mkfs_oalloc *oa, u32 vlen,
			       struct refs_row **rows, u8 **blob);
void refs_mkfs_oalloc_cont_area(const struct refs_mkfs_oalloc *oa, u8 *area,
				u32 len);

/* ---- the content description (part D) ---- */

/**
 * struct refs_mkfs_obj - an object of a fresh volume
 * @id: object ID
 * @rows: rows of its table at 4 KiB clusters (F-WR-068, F-WR-069)
 * @rows_64k: rows at 64 KiB clusters (only the upcase table differs)
 */
struct refs_mkfs_obj {
	u64 id;
	u32 rows;
	u32 rows_64k;
};

/**
 * struct refs_mkfs_content - what a version's fresh volume holds
 * @minor: 4, 7 or 14
 * @clock: the two checkpoint clocks, first and second (F-WR-066, F-WR-105)
 * @aclock: the allocator clocks (+0x68) of the two checkpoints (F-WR-105)
 * @log_pos: the log position both checkpoints name (F-WR-066, Q-094 (2))
 * @fmt_major: checkpoint +0x50 format version, major (F-CKPT-004)
 * @fmt_minor: checkpoint +0x52: 0 on 3.4 and 3.7, 14 on 3.14
 * @nobj: entries in @obj
 * @obj: the objects and the rows each has (F-WR-068, F-WR-069)
 */
struct refs_mkfs_content {
	u32 minor;
	u64 clock[2];
	u64 aclock[2];
	u64 log_pos;
	u16 fmt_major;
	u16 fmt_minor;
	u32 nobj;
	const struct refs_mkfs_obj *obj;
};

const struct refs_mkfs_content *refs_mkfs_content_get(u32 minor);
u32 refs_mkfs_obj_rows(u32 minor, u32 cluster_size, u64 id);
u32 refs_mkfs_ckpt_flags(u32 minor, enum refs_mkfs_oracle oracle,
			 bool dev_drive);
int refs_mkfs_ready(const struct refs_mkfs_opts *o, char *err, size_t errlen);
int refs_mkfs_ready_layout(const struct refs_mkfs_layout *l, char *err,
			   size_t errlen);

/**
 * struct refs_mkfs_row - a row of a small table, in table order
 * @key: the key bytes
 * @klen: their number
 * @val: the value bytes
 * @vlen: their number
 */
struct refs_mkfs_row {
	u8 key[16];
	u16 klen;
	const u8 *val;
	u32 vlen;
};

int refs_mkfs_rows_logfile(const struct refs_alloc_layout *al, u8 *buf,
			   size_t buflen, struct refs_mkfs_row *rows);
void refs_mkfs_volinfo_520(u32 minor, u64 filetime, u8 *buf);
int refs_mkfs_rows_volinfo(u32 minor, u64 filetime, const u8 *label,
			   u32 label_len, u8 *buf, size_t buflen,
			   struct refs_mkfs_row *rows);
void refs_mkfs_upcase_map(u16 *map);
int refs_mkfs_rows_upcase(u32 cluster_size, u8 *buf, size_t buflen,
			  struct refs_mkfs_row *rows, u32 *n);
int refs_mkfs_rows_security(u8 *buf, size_t buflen,
			    struct refs_mkfs_row *rows);
int refs_mkfs_rows_security_ver(u32 minor, u8 *buf, size_t buflen,
				struct refs_mkfs_row *rows);
u32 refs_mkfs_root_sd_hash(u32 minor);
int refs_mkfs_rows_schema(u32 minor, u32 cluster_size, u8 *buf, size_t buflen,
			  struct refs_mkfs_row *rows, u32 *n);
u32 refs_mkfs_sd_hash(const u8 *sd, u32 len);
/* The root area of the container table roots, with its data block (F-CONT-019) */
#define REFS_MKFS_CONT_AREA_LEN	512
void refs_mkfs_cont_area(u32 minor, u32 cluster_size, u64 highest_id, u8 *area,
			 u32 len);
/* The row of the integrity state table (root 11) at format (F-WR-112) */
#define REFS_MKFS_INTEGRITY_LEN	0x18
void refs_mkfs_row_integrity(u64 clusters, u8 *val);

/* The root directory and 0x520 records at format (F-WR-069, F-WR-072) */
u32 refs_mkfs_rootdir_size(u32 minor);
u32 refs_mkfs_sysdir_size(u32 minor);
u32 refs_mkfs_rootdir_attr(bool integrity);

/**
 * struct refs_mkfs_ctl - the content of one log control block (F-LOG-009,
 *	F-WR-036, F-WR-098)
 * @seq: write sequence, odd in the first block (F-LOG-009)
 * @w44: area +0x44 (F-LOG-009)
 * @log_start: start of the log area in 4 KiB log blocks (F-LOG-009)
 * @log_end: its end in 4 KiB log blocks
 * @lsn: the area's two LSNs (+0x18, +0x20): the log position
 * @guid: the new log GUID
 * @generation: the log generation (2 at format, F-LOG-009)
 * @volsig: block +0x04, the volume signature (F-LOG-003, F-BTREE-004)
 */
struct refs_mkfs_ctl {
	u64 seq;
	u32 w44;
	u64 log_start;
	u64 log_end;
	u64 lsn;
	u8 guid[16];
	u32 generation;
	u32 volsig;
};

int refs_mkfs_ctl_build(u32 minor, const struct refs_mkfs_ctl *c, u8 *blk);
int refs_mkfs_ctl_fill(u32 minor, const struct refs_alloc_layout *al,
		       const u8 guid[16], u32 volsig,
		       struct refs_mkfs_ctl c[2]);
u32 refs_mkfs_log_csum(const u8 *blk, size_t len);

/* Sizes of the format-time rows */
#define REFS_MKFS_UPCASE_LEN	131072	/* F-NS-032 */
#define REFS_MKFS_VOLINFO_LEN	448	/* F-WR-108 */
#define REFS_MKFS_SCHEMA_MAX	32	/* F-WR-109: 27 or 30 rows */

/*
 * The two security descriptor rows of 0x530 (F-WR-106): row A, referenced
 * by the 0x520 directory, `Reparse Index` and `Volume Direct IO File`; row
 * B, referenced by the root directory. Index 1 on both.
 */
#define REFS_MKFS_SD_HASH_A	0x20902505U
#define REFS_MKFS_SD_HASH_B	0xC1C574ACU
#define REFS_MKFS_SD_INDEX	1

/**
 * struct refs_mkfs_testvals - what a test build adds
 *	(tests/refs_mkfs_testvals.c, never linked into a shipped binary)
 * @marker: written at the end of row 0x520 of objects 0x500 and 0x501, and as
 *	the label without -L, so that the Windows runner rejects the volume;
 *	its presence also unlocks the test options (--seed, --time,
 *	--min-containers)
 */
struct refs_mkfs_testvals {
	const char *marker;
};

/**
 * struct refs_mkfs_testval - one entry of the test values file
 * @gap: the gap ID it stands for (spec 040 task or F-WR fact it was made for)
 * @id: its name; the string exists only in a test build
 * @value: what the test build adds (NULL when the entry is a switch)
 *
 * tests/mkfs/testvals-gate.sh reads this table: every entry has a gap ID,
 * and neither id nor value is in any shipped build (spec 047 T026).
 */
struct refs_mkfs_testval {
	const char *gap;
	const char *id;
	const char *value;
};

extern const struct refs_mkfs_testval refs_mkfs_testvals_table[];
extern const struct refs_mkfs_testvals *refs_mkfs_testvals;
void refs_mkfs_testvals_enable(void);
void refs_mkfs_testvals_disable(void);

/* ---- random values and time (part E) ---- */

/**
 * struct refs_mkfs_rng - the random source of a run
 * @seeded: --seed: splitmix64, tests only
 * @state: its state
 * @src: replaces getrandom() (tests inject a failing source)
 */
struct refs_mkfs_rng {
	bool seeded;
	u64 state;
	ssize_t (*src)(void *buf, size_t len);
};

/**
 * struct refs_mkfs_ids - the values drawn for one volume
 * @f: the VBR serial, the 3.14 VBR GUID and the superblock GUID
 * @log_guid: the new log GUID (F-WR-071)
 * @page_value: the value at +0x0C of every page
 */
struct refs_mkfs_ids {
	struct refs_wformat_ids f;
	u8 log_guid[16];
	u32 page_value;
};

void refs_mkfs_rng_init(struct refs_mkfs_rng *r, const struct refs_mkfs_opts *o);
int refs_mkfs_rng_fill(struct refs_mkfs_rng *r, void *buf, size_t len);
int refs_mkfs_ids_draw(struct refs_mkfs_rng *r, struct refs_mkfs_ids *ids);
u64 refs_mkfs_filetime(const struct refs_mkfs_opts *o);

/* ---- the build (part G) ---- */

int refs_mkfs_build_dev(const struct refs_mkfs_opts *o,
			const struct refs_mkfs_target *t,
			const struct refs_mkfs_layout *l, struct refs_dev *dev,
			char *err, size_t errlen);
int refs_mkfs_wipe(struct refs_dev *dev, u32 sector_size, u64 bytes, u64 head);
int refs_mkfs_check(const struct refs_mkfs_target *t, char *err, size_t errlen);
int refs_mkfs_build(const struct refs_mkfs_opts *o,
		    const struct refs_mkfs_target *t,
		    const struct refs_mkfs_layout *l, char *err, size_t errlen);

#endif /* REFS_MKFS_H */
