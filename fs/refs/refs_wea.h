/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wea.h - the EA list of the writer (spec 050 part B): names, the
 * list as Windows keeps it, its encoding and its rows. The record side is
 * refs_wns_ea_set() (refs_wns.c).
 */
#ifndef REFS_WEA_H
#define REFS_WEA_H

#include "refs_env.h"

struct refs_vbr;
struct refs_row;
struct refs_ea_set;

/* The longest EA name Windows stores (F-FEAT-070, V) */
#define REFS_WEA_NAME_MAX	254
/* The longest EA value of the interface (FR-004) */
#define REFS_WEA_VAL_MAX	65535
/* The 0xD0 data (F-FEAT-055) and the 12-byte value header (F-FEAT-054) */
#define REFS_WEA_INFO_LEN	8
#define REFS_WEA_HDR		0x0C

/* refs_wea_apply() flags: the values of XATTR_CREATE and XATTR_REPLACE */
#define REFS_WEA_CREATE		0x1
#define REFS_WEA_REPLACE	0x2

/**
 * struct refs_wea_ent - one EA of the list being changed
 * @flags: 0 or REFS_EA_FLAG_NEED (F-FEAT-056)
 * @nlen: name length (1 to 255 as found, 1 to 254 when set)
 * @vlen: value length (1 to 65,535)
 * @buf: the name, then the value (owned)
 */
struct refs_wea_ent {
	u8 flags;
	u8 nlen;
	u16 vlen;
	u8 *buf;
};

/**
 * struct refs_wea_list - the EAs of one entry, in list order
 * @n: entries
 * @cap: room in @e
 * @e: the entries
 */
struct refs_wea_list {
	u32 n;
	u32 cap;
	struct refs_wea_ent *e;
};

/**
 * struct refs_wea_op - one change of a call
 * @name: the name as given (not upper-cased)
 * @nlen: its length
 * @val: the value; NULL or @vlen 0 removes the EA
 * @vlen: its length
 * @xflags: REFS_WEA_CREATE, REFS_WEA_REPLACE
 */
struct refs_wea_op {
	const u8 *name;
	u32 nlen;
	const u8 *val;
	u32 vlen;
	unsigned int xflags;
};

int refs_wea_name(const u8 *name, u32 len, u8 *out);
int refs_wea_load(struct refs_wea_list *l, const struct refs_ea_set *set);
int refs_wea_apply(struct refs_wea_list *l, const u8 *name, u8 nlen,
		   const u8 *val, u32 vlen, unsigned int xflags);
u32 refs_wea_packed(const struct refs_wea_list *l);
int refs_wea_lx_dev(struct refs_wea_list *l, u32 uid, u32 gid, u32 mode,
		    u32 major, u32 minor);
u32 refs_wea_list_len(const struct refs_wea_list *l);
int refs_wea_encode(const struct refs_wea_list *l, u8 *info, u8 *list,
		    u32 max, u32 *len);
int refs_wea_rows(const struct refs_vbr *v, const u8 *info, const u8 *list,
		  u32 llen, u32 tail, struct refs_row *rows, u32 max, u32 *n,
		  u8 *buf, u32 buflen);
u32 refs_wea_rows_buf(const struct refs_vbr *v, u32 llen, u32 tail,
		      u32 *rows);

/*
 * What the 0xE0 data is padded to inside its value (F-FEAT-054, V): 8,
 * Windows' form, the header's data length not counting the padding. 1
 * (no padding, which Windows also accepts) only from tests and the test
 * tools.
 */
extern int refs_wea_pad;
u32 refs_wea_tail(u32 llen, int pad);

/* A reference row's EA bytes (F-NS-017): u16 +0x48 the packed size */
#define REFS_WEA_REF_SIZE	0x48
#define REFS_WEA_REF_END	0x54	/* +0x48 to +0x53 */
int refs_wea_ref_ok(const u8 *row, u32 len, u32 packed);

void refs_wea_free(struct refs_wea_list *l);

#endif /* REFS_WEA_H */
