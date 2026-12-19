/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_reparse.h - reparse points: the Windows reparse buffer in a
 * record's 0xC0 attribute (spec 006 FR-031; F-REC-077, F-REC-087 to
 * F-REC-089). Symlinks and junctions are parsed; other tags are passed on
 * as raw data.
 */
#ifndef REFS_REPARSE_H
#define REFS_REPARSE_H

#include "refs_attr.h"

#define REFS_ATTR_REPARSE	0xC0		/* F-REC-041, F-REC-077 */
#define REFS_TAG_SYMLINK	0xA000000CU	/* F-REC-087 */
#define REFS_TAG_JUNCTION	0xA0000003U	/* F-REC-087 */
#define REFS_TAG_MICROSOFT	0x80000000U	/* bit 31: Microsoft tag */
#define REFS_TAG_AF_UNIX	0x80000023U	/* F-REC-088, F-REC-090 */

/*
 * The Linux file type of an entry (spec 018): WSL's tags (F-FEAT-058,
 * REFS_TAG_LX_* in refs_wrp.h) on files are their Linux types
 */
enum refs_ftype {
	REFS_FT_REG,
	REFS_FT_DIR,
	REFS_FT_LINK,	/* symlink or junction (F-REC-087) */
	REFS_FT_SOCK,	/* AF_UNIX socket (F-REC-088, F-REC-090) */
	REFS_FT_LXLINK,	/* LX_SYMLINK, a UTF-8 target (F-FEAT-058) */
	REFS_FT_FIFO,	/* LX_FIFO */
	REFS_FT_CHR,	/* LX_CHR, numbers in $LXDEV */
	REFS_FT_BLK,	/* LX_BLK, numbers in $LXDEV */
};

/* A type without data: no stream is read or opened (spec 018) */
static inline bool refs_ftype_special(enum refs_ftype t)
{
	return t == REFS_FT_SOCK || t == REFS_FT_FIFO || t == REFS_FT_CHR ||
	       t == REFS_FT_BLK;
}

/* A Linux symlink: a Windows link or WSL's LX_SYMLINK */
static inline bool refs_ftype_symlink(enum refs_ftype t)
{
	return t == REFS_FT_LINK || t == REFS_FT_LXLINK;
}

/**
 * struct refs_reparse - a parsed reparse buffer
 * @tag: the reparse tag
 * @relative: a symlink with a relative target (flags bit 0, F-REC-087)
 * @subst: substitute name of a symlink or junction, UTF-16LE as stored
 *	(the target a reader resolves, F-REC-087)
 * @subst_len: its length in code units (never 0)
 * @print: print name, UTF-16LE (may be empty)
 * @print_len: its length in code units
 * @guid: the 16-byte GUID of a non-Microsoft tag (F-REC-088), else NULL
 * @data: the tag-specific data (after the header and any GUID)
 * @data_len: its length in bytes
 * @buf: the whole reparse buffer (refs_reparse_read*() own it)
 * @buf_len: its length
 */
struct refs_reparse {
	u32 tag;
	bool relative;
	const u8 *subst;
	u16 subst_len;
	const u8 *print;
	u16 print_len;
	const u8 *guid;
	const u8 *data;
	u16 data_len;
	u8 *buf;
	u32 buf_len;
};

int refs_reparse_parse(const u8 *buf, u32 len, struct refs_reparse *r);
int refs_reparse_read_rec(struct refs_volume *vol,
			  const struct refs_recval *rv, struct refs_reparse *r);
int refs_reparse_read(struct refs_ns *ns, const struct refs_entry *e,
		      struct refs_reparse *r);
void refs_reparse_free(struct refs_reparse *r);
u32 refs_entry_tag(const struct refs_entry *e);
enum refs_ftype refs_entry_ftype(const struct refs_entry *e);
enum refs_ftype refs_tag_ftype(u32 tag, bool dir);
int refs_reparse_target(const struct refs_reparse *r, u16 drive, u32 depth,
			u8 *out, u32 max_units, u32 *units);
int refs_reparse_lx_target(const struct refs_reparse *r, const u8 **target,
			   u32 *len);

#endif /* REFS_REPARSE_H */
