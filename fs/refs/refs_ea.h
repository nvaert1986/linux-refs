/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_ea.h - extended attributes (spec 015; docs/format/features.md
 * F-FEAT-054 to F-FEAT-058).
 */
#ifndef REFS_EA_H
#define REFS_EA_H

#include "refs_attr.h"

/* Attribute types (F-FEAT-054) */
#define REFS_ATTR_EA_INFO	0xD0
#define REFS_ATTR_EA_LIST	0xE0

/* Limits (F-FEAT-057) */
#define REFS_EA_PACKED_MAX	0xFFFB
#define REFS_EA_FLAG_NEED	0x80	/* FILE_NEED_EA (F-FEAT-056) */

/**
 * struct refs_ea - one extended attribute
 * @name: its name as stored (ASCII, upper case, not terminated)
 * @name_len: its length (1 to 255)
 * @flags: 0 or REFS_EA_FLAG_NEED
 * @val: its value
 * @val_len: the value's length
 */
struct refs_ea {
	const u8 *name;
	u8 name_len;
	u8 flags;
	const u8 *val;
	u16 val_len;
};

/**
 * struct refs_ea_set - the extended attributes of one file or directory
 * @n: number of entries (0: none)
 * @e: the entries, in stored order
 * @list: the EA list they point into (owned)
 * @list_len: its length
 * @packed: the packed EA size of the EA information (F-FEAT-055)
 * @need: entries with REFS_EA_FLAG_NEED, as the EA information counts them
 */
struct refs_ea_set {
	u32 n;
	struct refs_ea *e;
	u8 *list;
	u32 list_len;
	u16 packed;
	u16 need;
};

/**
 * struct refs_ea_wsl - WSL's Linux metadata (F-FEAT-058)
 * @have: REFS_WSL_* bits of the values present with a valid length
 * @uid: $LXUID
 * @gid: $LXGID
 * @mode: $LXMOD (the full st_mode)
 * @dev_major: $LXDEV, first u32
 * @dev_minor: $LXDEV, second u32
 */
struct refs_ea_wsl {
	unsigned int have;
	u32 uid;
	u32 gid;
	u32 mode;
	u32 dev_major;
	u32 dev_minor;
};

#define REFS_WSL_UID	0x1
#define REFS_WSL_GID	0x2
#define REFS_WSL_MODE	0x4
#define REFS_WSL_DEV	0x8

/*
 * The xattr names (spec 015 clarification 1, decision 1): the mounts show
 * system.refs_ea.<NAME>, refs-extract writes user.refs_ea.<NAME>
 */
#define REFS_EA_XATTR_SYSTEM	"system.refs_ea."
#define REFS_EA_XATTR_USER	"user.refs_ea."
#define REFS_EA_XATTR_NAME_MAX	255	/* XATTR_NAME_MAX */

int refs_ea_sizes(const u8 *info, u32 len, u16 *packed, u32 *unpacked);
int refs_ea_parse(const u8 *info, u32 info_len, const u8 *list,
		  u32 list_len, struct refs_ea_set *set);
int refs_ea_read_rec(struct refs_volume *vol, const struct refs_recval *rv,
		     struct refs_ea_set *set);
int refs_ea_read(struct refs_ns *ns, const struct refs_entry *e,
		 struct refs_ea_set *set);
void refs_ea_free(struct refs_ea_set *set);
int refs_ea_xattr_name(const struct refs_ea *ea, const char *prefix,
		       char *out, size_t max);
const struct refs_ea *refs_ea_get(const struct refs_ea_set *set,
				  const u8 *name, size_t name_len);
void refs_ea_wsl(const struct refs_ea_set *set, struct refs_ea_wsl *w);
bool refs_ea_wsl_dev_ok(const struct refs_ea_wsl *w);

#endif /* REFS_EA_H */
