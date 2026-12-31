/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wgate.h - the mount gates of the writer (spec 034 FR-002, FR-033 to
 * FR-036): the request for writing (spec 042), the volume refusals, the
 * per-version allow-list (refs_wpolicy_allow.c) and the poison state of a
 * mount. refs-fuse (037) and the kernel driver (038) only pass the request
 * and print the message.
 */
#ifndef REFS_WGATE_H
#define REFS_WGATE_H

#include "refs_volume.h"

struct refs_wtx;

/* Room for a refusal message, the terminating zero included */
#define REFS_WGATE_MSG_LEN	160

/*
 * The 2.1 opt-in's name (034 FR-033): since 2.2 an alias of rw, accepted
 * for the whole 2.x line (spec 042 FR-008, FR-009)
 */
#define REFS_WGATE_OPTION	"experimental_write"

/*
 * The refusal of a device that cannot be written (spec 056 FR-002); a
 * Storage Spaces space is read-only unless set up with --read-write
 */
#define REFS_WGATE_RODEV_MSG \
	"read-only device (a Storage Spaces space set up without --read-write is read-only)"

/* Flags of refs_wgate_mount() */
#define REFS_WGATE_RW		0x1	/* writing was asked for (spec 042) */
/*
 * 0x2 was REFS_WGATE_SPACES until spec 056 FR-002 (2.5): spaces are not
 * detected and not refused; the bit stays unused in 2.x
 */
#define REFS_WGATE_RODEV	0x4	/* the device cannot be written */
/*
 * refs-upgrade's check of a source (spec 048 FR-004): the tool writes the
 * step's global tables only, never a record, so the version's readiness
 * switch and the 3.1/3.2 record-form refusal do not apply; every other
 * gate and the allow-list do. Userspace only.
 */
#define REFS_WGATE_UPGRADE	0x8

/* Item kinds of the allow-list (034 FR-035) */
enum refs_wal_kind {
	REFS_WAL_VBR_FLAGS,
	REFS_WAL_CKPT_FLAGS,
	REFS_WAL_CONT_FLAGS,
	REFS_WAL_CONT_ROOT_FLAGS,
	REFS_WAL_ROOT,
	REFS_WAL_SCHEMA,
	REFS_WAL_OBJECT,
	REFS_WAL_ROOT6_ROW,
	REFS_WAL_SYSFILE,
};

/**
 * struct refs_wgate - the gate state of one read-write mount
 * @poisoned: refs_wgate_poison() ran: every later change fails with -EIO
 *	(034 FR-036)
 * @err: the error that poisoned it
 */
struct refs_wgate {
	bool poisoned;
	int err;
};

/* The allow-list's items (refs_wpolicy_allow.c), one test each */
bool refs_wallow_vbr_flags(u8 vkey, u32 flags);
bool refs_wallow_ckpt_flags(u8 vkey, u32 flags);
bool refs_wallow_cont_flags(u8 vkey, u32 flags);
bool refs_wallow_cont_root(u8 vkey, u32 flags);
int refs_wallow_cont_root_flags(struct refs_volume *vol, u32 *flags);
int refs_wallow_cont_root_u64(struct refs_volume *vol, u32 off, u64 *val);
bool refs_wallow_schema(u8 vkey, u32 schema);
bool refs_wallow_schema_row(u8 vkey, u32 vbr, u32 ck, u32 schema);
bool refs_wallow_object(u8 vkey, u64 id);
bool refs_wallow_root6_row(u8 vkey, const u8 *val, u32 len);
bool refs_wallow_sysfile(u8 vkey, const u8 *name, u16 units);
bool refs_wallow_attr(u8 vkey, u16 type, bool journal);
bool refs_wallow_extent_csum(u8 vkey, u8 type);
bool refs_wallow_voltab_row(u8 vkey, u64 id);
bool refs_wallow_root2(u8 vkey, const u8 *ir, u32 avail);
int refs_wallow_volume(struct refs_volume *vol, char *msg, size_t len);
int refs_wgate_path(u8 vkey, u32 vbr, u32 ck, u32 log, char *msg,
		    size_t len);
u32 refs_wgate_log_poff(struct refs_volume *vol);

/**
 * refs_wgate_asked() - did a mount ask for writing (spec 042 FR-002,
 *	FR-008, FR-010)
 * @ro: it said ro (the kernel's read-only flag in any form; refs-fuse -o ro)
 * @rw: it said rw explicitly (the new mount API's flag or rw in the
 *	mount(2) data; refs-fuse -o rw)
 * @alias: it gave experimental_write, the 2.1 opt-in
 *
 * Read-only is the default: a mount writes only when it asked for writing,
 * and ro wins over both forms of the request (constitution I).
 *
 * Return: true when the mount is read-write.
 */
static inline bool refs_wgate_asked(bool ro, bool rw, bool alias)
{
	return !ro && (rw || alias);
}

/* The gates (refs_wgate.c) */
int refs_wgate_unclean(struct refs_volume *vol, u64 clock, char *msg,
		       size_t len);
int refs_wgate_volume(struct refs_volume *vol, char *msg, size_t len);
bool refs_wgate_old_record(const struct refs_vbr *v, u64 holder, u16 type,
			   u32 schema);
int refs_wgate_early(struct refs_volume *vol, unsigned int flags, char *msg,
		     size_t len);
int refs_wgate_mount_replayed(struct refs_volume *vol, unsigned int flags,
			      u64 clock, char *msg, size_t len);
int refs_wgate_mount(struct refs_volume *vol, unsigned int flags, char *msg,
		     size_t len);
int refs_wgate_poison(struct refs_wgate *g, struct refs_wtx *tx, int err);
int refs_wgate_check(const struct refs_wgate *g);

/* Features of an entry the 2.1 writer does not change (T015, FR-030) */
#define REFS_WGATE_F_REPARSE	0x1
#define REFS_WGATE_F_EA		0x2
#define REFS_WGATE_F_EFS	0x4
#define REFS_WGATE_F_SNAPSHOT	0x8
#define REFS_WGATE_F_SCHEMA	0x10
/* the deduplication tag 0x80000013: rename and move only (051 FR-001) */
#define REFS_WGATE_F_DEDUPTAG	0x20
/* 1.x: an attribute, row flag or extent form off the list (057 FR-008) */
#define REFS_WGATE_F_UNKNOWN	0x40
/* 1.x: integrity checks turned off (FR-053), an unknown state (FR-055) */
#define REFS_WGATE_F_NOENFORCE	0x80
#define REFS_WGATE_F_INTEGRITY	0x100
#define REFS_WGATE_F_LAST	REFS_WGATE_F_INTEGRITY

struct refs_pctx;
struct refs_cmap;
const char *refs_wgate_feature(unsigned int bit);
int refs_wgate_entry(const struct refs_pctx *pc, const struct refs_cmap *cmap,
		     u64 holder, const u8 *rec, u32 len, bool dir,
		     unsigned int allow, const char **feature);

#endif /* REFS_WGATE_H */
