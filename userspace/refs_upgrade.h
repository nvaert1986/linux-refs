/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_upgrade.h - refs-upgrade (spec 043): the options, the step table,
 * the classification of a volume, the checks before writing, the run and
 * its resume. Userspace only; the core parts are refs_wckpt_convert(),
 * refs_wformat_vbr_minor() and refs_wupg.c.
 */
#ifndef REFS_UPGRADE_H
#define REFS_UPGRADE_H

#include <stddef.h>

#include "refs_dev_inuse.h"
#include "refs_mlog.h"
#include "refs_strict.h"
#include "refs_volume.h"
#include "refs_wckpt.h"

/* Exit codes (FR-004) */
#define REFS_UPG_EXIT_OK	0	/* done, or with --check: would run */
#define REFS_UPG_EXIT_REFUSED	1
#define REFS_UPG_EXIT_USAGE	2
#define REFS_UPG_EXIT_IO	3	/* I/O error, or the result failed the check */

/* Room for one message */
#define REFS_UPG_ERR_LEN	1024

/* The lines of the write order of FR-022 that --stop-after may name */
#define REFS_UPG_LINE_PAGES	1	/* new pages, flush */
#define REFS_UPG_LINE_VBR	3	/* the VBR copies, flush */
#define REFS_UPG_LINE_CKPT_A	4	/* checkpoint A, flush */
#define REFS_UPG_LINE_CKPT_B	5	/* checkpoint B, flush */

/**
 * struct refs_upg_opts - the parsed command line (FR-001 to FR-003)
 * @to: target minor version, 4, 7 or 14; 0 when --to was not given
 * @to_arg: --to as given (for messages)
 * @target: the device, partition or image file (points into argv)
 * @partition: --partition N, 0 when not given
 * @check: -n, --check: nothing is opened for writing
 * @yes: -y
 * @quiet: -q
 * @no_check: --no-check: no strict check of the result (FR-026)
 * @help: --help
 * @version: --version
 * @have_seed: hidden --seed: mixed into the new log's GUID
 * @seed: its value
 * @have_time: hidden --time: the FILETIME of the upgrade (the new journal
 *	ID of a restarted change journal)
 * @filetime: its value
 * @stop_after: hidden --stop-after LINE (1, 3, 4 or 5): stop after that
 *	line's flush, for the Windows runs on the half-done states; 0: no stop
 */
struct refs_upg_opts {
	u8 to;
	const char *to_arg;
	const char *target;
	u32 partition;
	bool check;
	bool yes;
	bool quiet;
	bool no_check;
	bool help;
	bool version;
	bool have_seed;
	u64 seed;
	bool have_time;
	u64 filetime;
	u32 stop_after;
};

const char *refs_upg_usage(void);
const char *refs_upg_help(void);
int refs_upg_opts_parse(int argc, char *const *argv, struct refs_upg_opts *o,
			char *err, size_t errlen);

/* ---- the step table (FR-005, FR-017 to FR-020) ---- */

/**
 * struct refs_upg_gap - a format question a step waits for (QUESTIONS-DRAFT)
 * @id: "G-1" and so on
 * @what: what it blocks, for the message
 */
struct refs_upg_gap {
	const char *id;
	const char *what;
};

/**
 * enum refs_upg_log - what a step does with the log
 * @REFS_UPG_LOG_KEEP: kept as it is (0x38 form, the same GUID; F-WR-125,
 *	F-WR-126 "The log": Server 2022 keeps the log)
 * @REFS_UPG_LOG_NEW: a new log in the same area as Server 2025 starts one
 *	(F-WR-126 "The log"): a new GUID, control records with payload offset
 *	0x40 (F-LOG-004), sequences 1 and 2, flags 0x3 then 0x1, +0x44 0, the
 *	position at the old one's block with the wrap count one higher
 */
enum refs_upg_log {
	REFS_UPG_LOG_KEEP,
	REFS_UPG_LOG_NEW,
};

/**
 * enum refs_upg_jnl - what a step does with an active change journal
 * @REFS_UPG_JNL_KEEP: kept, the USNs continue (F-WR-125 Q-106 (3); F-WR-126:
 *	Server 2022 from 3.4 and Server 2025 from 3.7)
 * @REFS_UPG_JNL_RESTART: a new journal ID (the upgrade's FILETIME) and the
 *	four USN values of the checkpoints 0, the stream kept (F-WR-126 "An
 *	active change journal": Server 2025 from 3.4)
 * @REFS_UPG_JNL_REFUSE: a source with an active journal is refused: what
 *	Windows does with it is not known (spec 048 U-4; the 3.1 to 3.3 seeds
 *	of F-WR-126 had none)
 */
enum refs_upg_jnl {
	REFS_UPG_JNL_KEEP,
	REFS_UPG_JNL_RESTART,
	REFS_UPG_JNL_REFUSE,
};

/**
 * struct refs_upg_step - one step: what Windows does to the source (FR-005)
 * @id: "U1" to "U13"
 * @from: source minor version
 * @to: target minor version
 * @windows: the Windows the step imitates
 * @src_windows: the Windows of the source version, locked out afterwards
 * @src_vbr_flags: the VBR flags of the native source (+0x2C, FR-011)
 * @src_ck_flags: the checkpoint flags of the native source (+0x78: 0 on
 *	3.1, 0x2 on 3.2 to 3.7; F-WR-127, F-WR-010)
 * @src_cont_flags: the container table flags word of the source (F-FEAT-051;
 *	0 on 3.1 and 3.2, 0x7 on 3.3 and 3.4, F-WR-130)
 * @vbr_cont_size: the VBR's container size +0x40 goes from 0 (the 3.1 and
 *	3.2 default) to 64 MiB in the same sector write (F-WR-086, F-VBR-016)
 * @vbr_both: the backup VBR is written too (Server 2022, F-VBR-030)
 * @ck_form: the target checkpoint's layout (FR-023)
 * @ck_flags: the target checkpoint's flags (F-CKPT-052, F-CKPT-054)
 * @schema_add: schema IDs the step adds (F-WR-125 Q-110 (1), F-WR-126),
 *	with the target's native rows of F-WR-109
 * @nschema: their number
 * @obj40: object 0x40 is added; false on every step: Server 2025 makes
 *	0x30 and 0x40 at its first mount, a tool need not (F-WR-126, G-8)
 * @cont_migrate: the container table's allocation-status migration and
 *	table 0x21 one row per container (F-WR-126 "Container table", "Table
 *	0x21"; a 3.4 source)
 * @cont_flags_to: the container table flags word after the step: 0xF
 *	from 0x7 (3.3, 3.4), 0xD from 0 (3.1, 3.2; F-WR-126), 0x5 from 0 on
 *	Server 2019's 3.4 (U-8); 0 keeps it
 * @cont_reserve: the reserved containers of a 3.1 or 3.2 source are marked
 *	(F-WR-126 "Container table and table 0x21's summary from 3.1 to 3.3",
 *	U-8, U-10, V+D): state 0x0040 on the containers table 0x21's rows
 *	with flags 0x4 or 0x8 overlap (0x0400 too for 0x8), both roots' +0x10
 *	grows by those rows' clusters (0x8000 to 0x10000 at 2 GiB)
 * @cont_stationary: 0x0100 on every container whose state has 0x0200
 *	(the same fact, "0x0100 on Server 2019": V for the rule, H for the
 *	meaning; Server 2019 from 3.1 and 3.2 only)
 * @fill_nc: +0x16 of the all-used rows table 0x21 gets for the containers
 *	without a row: 0xFFFF, 0 from 3.1 (F-WR-126)
 * @cont_words314: the container table roots also get Server 2025's 3.14
 *	words (F-WR-126 "Container table")
 * @objroot: the object table roots get +0x78 = 1 and +0x88 = the highest
 *	object ID (F-WR-126 "Other tables"; a 3.4 source)
 * @vi_b0: row 0x520 of objects 0x500/0x501 gets u64 2 at +0xB0 (Server
 *	2025, F-WR-126 "Other tables"); the version pair at +0x80 changes on
 *	every step
 * @vi_time: row 0x520's FILETIME at +0xA0 becomes the time of the upgrade
 *	(F-WR-126: from 3.1, 3.2 and 3.3 sources, every target)
 * @log: the log
 * @log_gen_one: the new log's generation is 1 (3.7 source); else the old
 *	log's + 1 (3.4 source; F-WR-126 "The log")
 * @journal: an active change journal
 * @gaps: the open format questions the step needs
 * @ngaps: their number
 */
struct refs_upg_step {
	const char *id;
	u8 from;
	u8 to;
	const char *windows;
	const char *src_windows;
	u32 src_vbr_flags;
	u32 src_ck_flags;
	u32 src_cont_flags;
	bool vbr_cont_size;
	bool vbr_both;
	enum refs_wckpt_form ck_form;
	u32 ck_flags;
	const u32 *schema_add;
	u32 nschema;
	bool obj40;
	bool cont_migrate;
	u32 cont_flags_to;
	bool cont_reserve;
	bool cont_stationary;
	u16 fill_nc;
	bool cont_words314;
	bool objroot;
	bool vi_b0;
	bool vi_time;
	enum refs_upg_log log;
	bool log_gen_one;
	enum refs_upg_jnl journal;
	const struct refs_upg_gap *gaps;
	u32 ngaps;
};

const struct refs_upg_step *refs_upg_steps(size_t *n);
const struct refs_upg_step *refs_upg_step_find(u8 from, u8 to);
const struct refs_upg_step *refs_upg_step_src(u8 from, u8 to, u32 vbr_flags);
void refs_upg_steps_text(char *out, size_t len);
void refs_upg_steps_from(u8 from, char *out, size_t len);
bool refs_upg_target_known(u8 to);

/**
 * struct refs_upg_testvals - what a test build adds
 *	(tests/refs_upgrade_testvals.c, never linked into a shipped binary)
 * @marker: the label a volume must carry for the test values to apply:
 *	the marker of mkfs.refs' test build, so every result of a test run
 *	carries it and the Windows runner refuses it
 * @any_volume: the test values apply to every volume (the oracle runs of
 *	spec 048 on copies of Windows-made sources, REFS_UPG_ORACLE=1 in the
 *	environment of a test build; the results are compared, never mounted)
 *
 * With it the gate (refs_upg_ready()) lets a step with open gaps run on a
 * marked volume, leaving out what the gaps block (no step has one since
 * F-WR-126). Never a Windows-accepted result.
 */
struct refs_upg_testvals {
	const char *marker;
	bool any_volume;
};

extern const struct refs_upg_testvals *refs_upg_testvals;
void refs_upg_testvals_enable(void);
void refs_upg_testvals_disable(void);

int refs_upg_ready(const struct refs_upg_step *s, struct refs_volume *vol,
		   char *err, size_t errlen);
bool refs_upg_test_volume(struct refs_volume *vol);

/* ---- the classification (FR-007, FR-011, FR-024) ---- */

/**
 * enum refs_upg_state - what a volume is for a requested target
 * @REFS_UPG_SOURCE: the step's native source form (FR-011)
 * @REFS_UPG_HALF_VBR: VBR at the target, both checkpoints of the source
 *	version and form (FR-022, after line 3)
 * @REFS_UPG_HALF_CK: VBR at the target, the newest checkpoint of the target
 *	form, the older of the source form (after line 4)
 * @REFS_UPG_HALF_BAK: a step that writes both VBR copies, cut by Windows
 *	after its checkpoints and before its backup VBR (F-WR-126 U-1 (7)):
 *	VBR and both checkpoints of the target version, the backup VBR still
 *	the source's
 * @REFS_UPG_TARGET: the step's result ("already 3.N")
 * @REFS_UPG_OTHER: anything else; @reason says why
 */
enum refs_upg_state {
	REFS_UPG_SOURCE,
	REFS_UPG_HALF_VBR,
	REFS_UPG_HALF_CK,
	REFS_UPG_HALF_BAK,
	REFS_UPG_TARGET,
	REFS_UPG_OTHER,
};

/**
 * enum refs_upg_why - why a volume is OTHER (FR-006, FR-011)
 * @REFS_UPG_WHY_NONE: not OTHER
 * @REFS_UPG_WHY_NOVBR: no valid VBR, or not ReFS 3.x
 * @REFS_UPG_WHY_NOSTEP: no step from the volume's version to the target
 * @REFS_UPG_WHY_MARKED: VBR flag 0x80, Windows' pending mark (F-VBR-031)
 * @REFS_UPG_WHY_DRIVER314: a 3.4 or 3.7 volume the 3.14 driver wrote
 *	(checkpoint self offset 0xE8, or objects 0x30/0x40; F-V3X-013)
 * @REFS_UPG_WHY_FROM31: VBR flags 0x0A: a 3.1 or 3.2 origin (F-WR-125)
 * @REFS_UPG_WHY_UP34: not used since G-10 was answered (F-WR-126): a 3.7
 *	volume with VBR flags 0x06 is the source of U13
 * @REFS_UPG_WHY_VALUE: a value the source form does not have
 * @REFS_UPG_WHY_MIXED: a combination no run of ours leaves
 * @REFS_UPG_WHY_NATIVE: already the target version, not by this tool
 * @REFS_UPG_WHY_CAPPED: a 3.3 volume a newer Windows wrote under an upgrade
 *	cap (objects 0x30/0x40 or a 0xE8 checkpoint; spec 048 FR-004, F-WR-087)
 */
enum refs_upg_why {
	REFS_UPG_WHY_NONE,
	REFS_UPG_WHY_NOVBR,
	REFS_UPG_WHY_NOSTEP,
	REFS_UPG_WHY_MARKED,
	REFS_UPG_WHY_DRIVER314,
	REFS_UPG_WHY_FROM31,
	REFS_UPG_WHY_UP34,
	REFS_UPG_WHY_VALUE,
	REFS_UPG_WHY_MIXED,
	REFS_UPG_WHY_NATIVE,
	REFS_UPG_WHY_CAPPED,
};

/**
 * struct refs_upg_ckinfo - one checkpoint copy as read raw
 * @valid: it parsed (with its own version, refs_ckpt_parse())
 * @lcn: its slot
 * @clock: its clock
 * @minor: its version (+0x56)
 * @self_off: +0x58
 * @ref_size: +0x5C
 * @flags: +0x78
 * @pl_off: payload offset
 * @pl_len: payload length
 */
struct refs_upg_ckinfo {
	bool valid;
	u64 lcn;
	u64 clock;
	u16 minor;
	u32 self_off;
	u32 ref_size;
	u32 flags;
	u32 pl_off;
	u32 pl_len;
};

/**
 * struct refs_upg_class - the result of refs_upg_classify()
 * @state: see enum refs_upg_state
 * @why: for OTHER
 * @step: the step the state belongs to (NULL for OTHER)
 * @vbr_minor: the primary VBR's version
 * @vbr_flags: its flags
 * @vbr_csum_type: +0x2A
 * @vbr_cont_default: the container size +0x40 is 0 (the 3.1 and 3.2 form)
 * @cluster_size: the volume's cluster size
 * @bak_minor: the backup VBR's version, 0 when it does not parse
 * @bak_flags: its flags
 * @ck: both checkpoint copies, by slot
 * @newest: the index of the newest valid copy, -1 when none
 * @cont_flags: the container table flags word, when @have_cont
 * @have_cont: it could be read
 * @cont_w10: the container table root's +0x10 (reservations x C), when
 *	@have_w10
 * @have_w10: it could be read
 * @rows06: table 0x21 has a row of flags 0x6 (the 3.1 to 3.3 form, spec 048)
 * @log_poff: the payload offset of the log control records, 0 if unknown
 * @obj30: object 0x30 exists
 * @obj40: object 0x40 exists
 * @text: the reason in words (OTHER), or the state's name
 */
struct refs_upg_class {
	enum refs_upg_state state;
	enum refs_upg_why why;
	const struct refs_upg_step *step;
	u8 vbr_minor;
	u32 vbr_flags;
	u16 vbr_csum_type;
	bool vbr_cont_default;
	u32 cluster_size;
	u8 bak_minor;
	u32 bak_flags;
	struct refs_upg_ckinfo ck[2];
	int newest;
	u32 cont_flags;
	bool have_cont;
	u64 cont_w10;
	bool have_w10;
	bool rows06;
	u32 log_poff;
	bool obj30;
	bool obj40;
	char text[256];
};

int refs_upg_classify(struct refs_dev *dev, u8 to, struct refs_upg_class *c);
void refs_upg_decide(struct refs_upg_class *c, u8 to);
const char *refs_upg_state_name(enum refs_upg_state s);

/* ---- the checks before writing (FR-008 to FR-016) ---- */

/**
 * struct refs_upg_census - the files the writer would keep read-only
 *	(FR-013), by feature
 * @reparse: files with reparse points
 * @ea: with extended attributes
 * @efs: EFS-encrypted
 * @snapshot: with stream snapshots
 * @schema: records of another version
 * @files: records seen
 */
struct refs_upg_census {
	u64 reparse;
	u64 ea;
	u64 efs;
	u64 snapshot;
	u64 schema;
	u64 files;
};

int refs_upg_clean(struct refs_volume *vol, const struct refs_upg_step *s,
		   char *err, size_t errlen);
int refs_upg_census_run(struct refs_volume *vol, struct refs_upg_census *c);
int refs_upg_census_text(const struct refs_upg_census *c, char *err,
			 size_t errlen);
int refs_upg_journal(struct refs_volume *vol, bool *active);
u64 refs_upg_space_need(const struct refs_upg_step *s, struct refs_volume *vol);
int refs_upg_space(struct refs_volume *vol, const struct refs_upg_step *s,
		   char *err, size_t errlen);
int refs_upg_checks(struct refs_volume *vol, const struct refs_upg_step *s,
		    bool rodev, char *out, size_t outlen, char *err,
		    size_t errlen);

/* ---- the change list (FR-030) ---- */

int refs_upg_changes(const struct refs_upg_step *s,
		     const struct refs_upg_class *c, struct refs_volume *vol,
		     char *out, size_t len);

/* ---- the run (FR-022 to FR-026) ---- */

/**
 * struct refs_upg_run - one run on an open device
 * @dev: the writable device (a run) or the read-only one (--check)
 * @opts: the options
 * @env: where the in-use checks look (tests); NULL for the system's
 * @log: progress and findings go here (NULL: nothing printed)
 * @state_after: the state the volume is in when the run ends
 * @lines_done: the last line of FR-022 whose flush succeeded (0: none)
 * @strict_errors: errors the final check found
 */
struct refs_upg_run {
	struct refs_dev *dev;
	const struct refs_upg_opts *opts;
	const struct refs_inuse_env *env;
	void *log;
	enum refs_upg_state state_after;
	u32 lines_done;
	u32 strict_errors;
};

/**
 * struct refs_upg_newlog - the new log of a step (refs_upgrade_log.c)
 * @ctl_lcn: the clusters of the two control blocks (F-LOG-001)
 * @old_pos: the source checkpoint's log position
 * @new_pos: the new log's position: @old_pos with the wrap count + 1
 * @c: the two control writes (F-WR-126 "The log")
 * @resumed: a control block held this log already (a run cut after it)
 */
struct refs_upg_newlog {
	u64 ctl_lcn[2];
	u64 old_pos;
	u64 new_pos;
	struct refs_mlog_ctl c[2];
	bool resumed;
};

int refs_upg_log_plan(struct refs_dev *dev, struct refs_volume *vol,
		      const struct refs_upg_step *s,
		      const struct refs_upg_opts *o, struct refs_upg_newlog *lg,
		      char *err, size_t errlen);
int refs_upg_log_write(struct refs_dev *dev, const struct refs_vbr *v,
		       const struct refs_upg_newlog *lg);
u64 refs_upg_filetime(const struct refs_upg_opts *o);

int refs_upg_plan(struct refs_dev *dev, const struct refs_upg_opts *o,
		  bool rodev, struct refs_upg_class *c, char *out,
		  size_t outlen, char *err, size_t errlen);
int refs_upg_apply(struct refs_upg_run *r, const struct refs_upg_class *c,
		   char *err, size_t errlen);
int refs_upg_final_check(struct refs_dev *dev, struct refs_strict_report *sr);

#endif /* REFS_UPGRADE_H */
