/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wckpt.h - the checkpoint builder of the write core (spec 030 block
 * E): the new checkpoint of a commit, made from the newest one and written
 * into the slot of the older one (F-WR-022, F-WR-002).
 */
#ifndef REFS_WCKPT_H
#define REFS_WCKPT_H

#include "refs_ckpt.h"

/* Allocator clock of a checkpoint (F-CKPT-009), u64 */
#define REFS_WCKPT_ALLOC_CLOCK_OFF	0x68
/* Bytes of a clean payload: four USN values (F-CKPT-048, F-USN-004) */
#define REFS_WCKPT_PAYLOAD_LEN		0x20
/* The four u64 of the payload: First, Next, W, E (F-USN-004, F-USN-005) */
#define REFS_WCKPT_USN_COUNT		4
/* Checkpoint flag 0x2000: the 0x48-byte extra area (F-CKPT-017, F-CKPT-028) */
#define REFS_WCKPT_FLAG_EXTRA		0x2000
/* Dev Drive, 3.14 only (F-WR-072) */
#define REFS_WCKPT_FLAG_DEV_DRIVE	0x0040
/* Deduplication enabled, 3.14 (F-CKPT-053) */
#define REFS_WCKPT_FLAG_DEDUP		0x0010
/* Block weak references enabled, 3.14 (F-CKPT-053, F-CKPT-055) */
#define REFS_WCKPT_FLAG_WEAKREF		0x0020
/*
 * A deduplicated Server 2025 volume (F-CKPT-055, V: 0x2682 with 0x10, 0x20
 * and 0x100) and the same with 0x20 cleared by a writer's first commit
 */
#define REFS_WCKPT_DEDUP_314		0x27B2
#define REFS_WCKPT_DEDUP_314_CLEARED	0x2792
/*
 * A 3.14 volume of Server 2025 on which refsutil leak /a repaired something:
 * 0x2682 with 0x8 (F-CKPT-051, V). Kept as found
 */
#define REFS_WCKPT_LEAK_FIXED_314	0x268A
#define REFS_WCKPT_EXTRA_LEN		0x48
#define REFS_WCKPT_EXTRA_OFF_OFF	0xA4
#define REFS_WCKPT_EXTRA_LEN_OFF	0xA8
/*
 * Windows 11's 3.14 checkpoint layout (F-CKPT-052 "Windows 11's layout",
 * F-CKPT-006, F-CKPT-016, F-CKPT-017): self reference at 0xE0, the root
 * offset array at +0xA8 (0x38 bytes), the 13 roots from 0x110 in steps of
 * 0x30, the clean payload at 0x380, 8 zero bytes, and with flag 0x2000 the
 * extra area at 0x3A8 as +0xA4 says; +0xA8 is the first root offset there
 */
#define REFS_WCKPT_W11_SELF		0xE0
#define REFS_WCKPT_W11_REF_SIZE		0x30
#define REFS_WCKPT_W11_ARR		0xA8
#define REFS_WCKPT_W11_ARR_LEN		0x38
#define REFS_WCKPT_W11_ROOT0		0x110
#define REFS_WCKPT_W11_PAYLOAD		0x380
#define REFS_WCKPT_W11_EXTRA		0x3A8
/* Bytes from the start of a checkpoint that hold the whole layout */
#define REFS_WCKPT_W11_END		(REFS_WCKPT_W11_EXTRA + REFS_WCKPT_EXTRA_LEN)
/* The most a log position may lie past the control area's LSN (F-WR-003) */
#define REFS_WCKPT_LOG_SLACK		0x100

/* Bit of root index @i in a root mask */
#define REFS_WCKPT_ROOT(i)		(1U << (i))
/* All 13 roots */
#define REFS_WCKPT_ROOTS_ALL		((1U << REFS_CKPT_ROOT_COUNT) - 1)

/**
 * enum refs_wckpt_payload - what the new checkpoint carries as payload
 * @REFS_WCKPT_PL_KEEP: as found: offset, length and bytes of the checkpoint
 *	the new one is made from (F-WR-002: accepted unchanged)
 * @REFS_WCKPT_PL_CLEAN: the clean-dismount payload: offset = self offset +
 *	14 x reference size, length 0x20, four zero USN values, and the extra
 *	area where flag 0x2000 is set (F-CKPT-048, F-CKPT-052, F-WR-010; in
 *	Windows 11's layout where +0xA4 puts it); for a new volume and a clean
 *	unmount
 * @REFS_WCKPT_PL_NONE: no payload, offset and length both 0 (F-WR-006,
 *	F-WR-007): the volume reads as not shut down cleanly
 */
enum refs_wckpt_payload {
	REFS_WCKPT_PL_KEEP,
	REFS_WCKPT_PL_CLEAN,
	REFS_WCKPT_PL_NONE,
};

/**
 * struct refs_wckpt_ver - what the checkpoint writer knows of one version
 * @minor: version key (refs_wver_key())
 * @ref_size: size of every page reference of the checkpoint (F-CSUM-008)
 * @flags: checkpoint flags of a checkpoint a new volume gets (F-WR-022);
 *	an existing checkpoint keeps its own
 * @self_off: self reference offset of a new volume's checkpoint
 *	(F-CKPT-052, written by the driver of the version's own Windows)
 * @payload_off: payload offset of a new volume's checkpoint: @self_off +
 *	14 x @ref_size (F-CKPT-052); on 1.x the only one, after 7 (F-V1X-032)
 * @always: roots that change in every step (F-WR-022)
 * @optional: roots that may change (F-WR-022: root 4 when a directory is
 *	made)
 *
 * Every other root never changes (F-WR-022).
 */
struct refs_wckpt_ver {
	u8 minor;
	u32 ref_size;
	u32 flags;
	u32 self_off;
	u32 payload_off;
	u32 always;
	u32 optional;
};

/**
 * struct refs_wckpt_in - what refs_wckpt_build() needs
 * @base: the cluster the new checkpoint is made from (the newest valid one)
 * @base_lcn: its real LCN
 * @slots: the two checkpoint LCNs of the superblock (F-SUPB-014)
 * @target_lcn: where the new checkpoint goes: one of @slots, not @base_lcn
 * @clock: the new clock (+0x60 and +0x10); above the base's
 * @alloc_clock: the allocator clock (+0x68)
 * @changed: bit per root index that is replaced (REFS_WCKPT_ROOT())
 * @roots: the new references where @changed has the bit; the digest must
 *	be final
 * @payload: the payload to write
 * @usn: with REFS_WCKPT_PL_CLEAN, the four USN values of the payload in
 *	their order (First USN, Next USN, W, E; F-USN-004, F-USN-005); NULL
 *	writes four zeros (a volume without a USN journal, F-CKPT-048)
 * @log_floor: the log control area's LSN, one past the newest log entry
 *	(F-WR-009), or 0 when the caller has not read the log; with it the
 *	log position must lie in [@log_floor, @log_floor + 0x100] (F-WR-003)
 * @log_pos: 0 keeps the base's log position (F-WR-002, F-WR-003); a log
 *	replay (spec 041 FR-034) gives the discard position, which must lie
 *	above the base's (a position never moves back)
 * @flags: REFS_WCKPT_F_*
 * @extra: roots outside F-WR-022's table that may be in @changed (the
 *	writer's struct refs_wtx_opts @roots_extra); 0 for none
 */
struct refs_wckpt_in {
	const u8 *base;
	u64 base_lcn;
	u64 slots[REFS_SUPB_CKPT_COUNT];
	u64 target_lcn;
	u64 clock;
	u64 alloc_clock;
	u32 changed;
	const struct refs_pageref *roots;
	enum refs_wckpt_payload payload;
	const u64 *usn;
	u64 log_floor;
	u64 log_pos;
	unsigned int flags;
	u32 extra;
};

/* Do not demand that the roots F-WR-022 lists as changing every step did */
#define REFS_WCKPT_F_NO_REQUIRED	0x1
/*
 * A checkpoint of the clean dismount sequence (F-WR-010): no root changes
 * (the two copies differ only in the clocks, the self LCN and the self
 * checksum) and the clean payload
 */
#define REFS_WCKPT_F_DISMOUNT		0x2
/*
 * The discard checkpoint of a log replay (spec 041 FR-034, F-WR-062 step
 * 4): it goes into the slot of the base it is made from (the step 1 copy
 * of the base is in the other slot), with the base's allocator clock (the
 * replay never advances it)
 */
#define REFS_WCKPT_F_REPLAY		0x4

/**
 * struct refs_wckpt_fmt - what refs_wckpt_format() needs (a new volume has no
 *	base checkpoint)
 * @lcn: the cluster the checkpoint goes to (one of the superblock's two)
 * @clock: +0x60 and +0x10
 * @alloc_clock: +0x68
 * @log_lsn: +0x70, the log position (never 0, F-WR-003)
 * @flags: +0x78 (F-CKPT-024 to F-CKPT-028, F-WR-072)
 * @volsig: the volume's per-page value (+0x0C)
 * @fmt_major: +0x50 (0 on 3.4 and 3.7, 3 on 3.14, F-CKPT-004)
 * @fmt_minor: +0x52 (0, 0, 14)
 * @roots: the 13 root references, final digests
 */
struct refs_wckpt_fmt {
	u64 lcn;
	u64 clock;
	u64 alloc_clock;
	u64 log_lsn;
	u32 flags;
	u32 volsig;
	u16 fmt_major;
	u16 fmt_minor;
	const struct refs_pageref *roots;
};

/**
 * enum refs_wckpt_form - the layout refs_wckpt_convert() writes (spec 043)
 * @REFS_WCKPT_FORM_KEEP: the base's layout (self offset 0xD0, reference
 *	size 0x68, direct root list, payload at 0x680): Server 2022's step
 *	3.4 to 3.7 (F-CKPT-052 row 1, F-WR-067)
 * @REFS_WCKPT_FORM_314: the layout Server 2025 writes on volumes it
 *	upgraded to 3.14: self offset 0xE8, references 0x30, indirect list,
 *	payload at 0x388, extra area at 0x3A8 (F-CKPT-052 last row, F-CKPT-020,
 *	F-CKPT-017)
 */
enum refs_wckpt_form {
	REFS_WCKPT_FORM_KEEP,
	REFS_WCKPT_FORM_314,
};

/**
 * struct refs_wckpt_conv - what refs_wckpt_convert() needs
 * @base: the newest valid checkpoint of the source volume (one cluster),
 *	with the clean payload (F-CKPT-048)
 * @base_lcn: its LCN
 * @slots: the two checkpoint LCNs of the superblock (F-SUPB-014)
 * @target_lcn: the other slot
 * @clock: the new clock, above the base's
 * @alloc_clock: the allocator clock (+0x68), not below the base's
 * @changed: bit per root replaced by @roots (REFS_WCKPT_ROOT())
 * @roots: the new references where @changed has the bit, final digests
 * @extra_roots: roots outside F-WR-022's table @changed may hold (the
 *	schema table pair 3 and 9 of an upgrade to 3.14)
 * @form: the layout to write
 * @to_minor: the target version's minor (7 or 14)
 * @flags: the target's checkpoint flags (+0x78): 0x2 for KEEP, 0x2602 for
 *	314 (F-CKPT-052, F-CKPT-054)
 * @log_floor: the log control area's LSN, 0 when not read (F-WR-003)
 * @log_lsn: the target's log position (+0x70), above the base's; 0 keeps
 *	the base's. A step that starts a new log (Server 2025, F-WR-126 "The
 *	log") names the old position's block with the wrap count raised by one
 * @usn_zero: the payload's four USN values (First, Next, W, E) are 0: the
 *	change journal restarted (Server 2025 on a 3.4 source, F-WR-126 "An
 *	active change journal"); false carries the base's over
 */
struct refs_wckpt_conv {
	const u8 *base;
	u64 base_lcn;
	u64 slots[REFS_SUPB_CKPT_COUNT];
	u64 target_lcn;
	u64 clock;
	u64 alloc_clock;
	u32 changed;
	const struct refs_pageref *roots;
	u32 extra_roots;
	enum refs_wckpt_form form;
	u8 to_minor;
	u32 flags;
	u64 log_floor;
	u64 log_lsn;
	bool usn_zero;
};

const struct refs_wckpt_ver *refs_wckpt_ver_get(u8 vkey);
int refs_wckpt_format(const struct refs_vbr *v, const struct refs_wckpt_fmt *in,
		      u8 *out);
bool refs_wckpt_root_allowed(u8 vkey, unsigned int idx);
u32 refs_wckpt_required(u8 vkey);
int refs_wckpt_check_changed(u8 vkey, u32 changed, unsigned int flags);
int refs_wckpt_log_ok(u64 pos, u64 floor);
bool refs_wckpt_w11_layout(const u8 *ck, u32 len);
int refs_wckpt_build(const struct refs_vbr *v, const struct refs_wckpt_in *in,
		     u8 *out);
int refs_wckpt_convert(const struct refs_vbr *v,
		       const struct refs_wckpt_conv *in, u8 *out);
int refs_w1x_ckpt_build(const struct refs_vbr *v, const struct refs_wckpt_in *in,
			u8 *out);
int refs_w1x_ckpt_copy(const struct refs_vbr *v, const u8 *base, u64 base_lcn,
		       u64 target_lcn, u8 *out);
bool refs_w1x_ckpt_layout(const u8 *ck);
bool refs_w1x_ckpt_payload_known(const u8 *ck);
int refs_wckpt_twin(const struct refs_vbr *v, const u8 *a, u64 a_lcn,
		    u64 target_lcn, u8 *out);

#endif /* REFS_WCKPT_H */
