/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wgate.h - the mount gates of the writer (spec 034 FR-002, FR-033 to
 * FR-036): the opt-in, the volume refusals, the per-version allow-list
 * (refs_wpolicy_allow.c) and the poison state of a mount. refs-fuse (037)
 * and the kernel driver (038) only pass the option and print the message.
 */
#ifndef REFS_WGATE_H
#define REFS_WGATE_H

#include "refs_volume.h"

struct refs_wtx;

/* Room for a refusal message, the terminating zero included */
#define REFS_WGATE_MSG_LEN	96

/* The opt-in option's name (034 FR-033, plan-2.x settled points) */
#define REFS_WGATE_OPTION	"experimental_write"

/* Flags of refs_wgate_mount() */
#define REFS_WGATE_OPTIN	0x1	/* -o rw,experimental_write was given */
#define REFS_WGATE_SPACES	0x2	/* the device is a Storage Spaces space */
#define REFS_WGATE_RODEV	0x4	/* the device cannot be written */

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
bool refs_wallow_vbr_flags(u8 minor, u32 flags);
bool refs_wallow_ckpt_flags(u8 minor, u32 flags);
bool refs_wallow_cont_flags(u8 minor, u32 flags);
bool refs_wallow_cont_root(u8 minor, u32 flags);
bool refs_wallow_schema(u8 minor, u32 schema);
bool refs_wallow_schema_row(u8 minor, u32 vbr, u32 ck, u32 schema);
bool refs_wallow_object(u8 minor, u64 id);
bool refs_wallow_root6_row(const u8 *val, u32 len);
bool refs_wallow_sysfile(u8 minor, const u8 *name, u16 units);
int refs_wallow_volume(struct refs_volume *vol, char *msg, size_t len);
int refs_wgate_path(u8 minor, u32 vbr, u32 ck, u32 log, char *msg,
		    size_t len);

/* The gates (refs_wgate.c) */
int refs_wgate_volume(struct refs_volume *vol, char *msg, size_t len);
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

struct refs_pctx;
struct refs_cmap;
const char *refs_wgate_feature(unsigned int bit);
int refs_wgate_entry(const struct refs_pctx *pc, const struct refs_cmap *cmap,
		     u64 holder, const u8 *rec, u32 len, bool dir,
		     unsigned int allow, const char **feature);

#endif /* REFS_WGATE_H */
