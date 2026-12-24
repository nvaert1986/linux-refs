// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_record.c - file and directory records (spec 004 FR-020 to FR-022).
 * A record is an embedded table (F-REC-002); this file reads only its
 * standard information, the index root's 0x80-byte table-specific area
 * (F-REC-009). The record's attribute rows are not read here.
 */
#include "refs_format.h"
#include "refs_le.h"
#include "refs_page.h"
#include "refs_record.h"
#include "refs_util.h"

static bool file_schema(u32 s)
{
	return s == REFS_SCHEMA_FILE_31 || s == REFS_SCHEMA_FILE_34 ||
	       s == REFS_SCHEMA_FILE_37 || s == REFS_SCHEMA_FILE_314;
}

static bool dir_schema(u32 s)
{
	return s == REFS_SCHEMA_DIRREC_31 || s == REFS_SCHEMA_DIRREC_34 ||
	       s == REFS_SCHEMA_DIRREC_37 || s == REFS_SCHEMA_DIRREC_314;
}

/**
 * refs_record_parse() - check a record and read its standard information
 * @val: the row value that holds the record
 * @len: its length
 * @kind: which kind of record is expected
 * @r: result
 *
 * The value must start with an index root (F-BTREE-016, F-BTREE-017) of
 * fixed size 0x28 whose index header is at +0xA8, so that the standard
 * information fills +0x28 to +0xA8 (F-REC-009), and whose schema is one of
 * the file or directory record schemas, accepted by ID (F-REC-003,
 * F-REC-004, F-REC-007). Attributes are reported as Windows reports them
 * (F-NS-022): directories get 0x10, a file that stores 0 reports 0x80.
 *
 * Return: 0, -EOPNOTSUPP for another schema or layout, or
 * -REFS_EFSCORRUPTED.
 */
int refs_record_parse(const u8 *val, u32 len, enum refs_rec_kind kind,
		      struct refs_record *r)
{
	return refs_record_parse_ex(val, len, kind, false, r);
}

/* Object IDs of folders: the system folder, the root, every other one */
static bool folder_id(u64 id)
{
	/* F-OBJ-019, F-OBJ-022, F-OBJ-023 */
	return id == 0x520 || id == 0x600 || id >= 0x701;
}

/*
 * ReFS 1.x (spec 016 T005; F-V1X-017, F-V1X-018, F-V1X-036, F-V1X-037):
 * files and directories both have schema 0x110, so @kind tells them apart
 * (REFS_REC_ANY: a file). The standard information has the 3.4 times and
 * attributes, the ID of the folder a file was created in at +0x28 and its
 * number there at +0x30, both kept when it moves (F-V1X-018, F-V1X-019; a
 * directory's own record has its own ID and 0), the size at +0x40, the
 * allocated size at +0x48, the reparse tag at +0x64 and a u16 link count at
 * +0x70.
 */
static int record_v1x(const u8 *val, const struct refs_iroot *ir,
		      enum refs_rec_kind kind, struct refs_record *r)
{
	const u8 *si = val + REFS_REC_STDINFO_OFF;

	if (ir->schema != REFS_SCHEMA_REC_V1X)
		return -EOPNOTSUPP;
	r->v1x = true;
	r->schema = ir->schema;
	r->is_dir = kind == REFS_REC_DIR;
	r->t.creation = refs_le64(si + REFS_SI_CREATION_OFF);
	r->t.write = refs_le64(si + REFS_SI_WRITE_OFF);
	r->t.change = refs_le64(si + REFS_SI_CHANGE_OFF);
	r->t.access = refs_le64(si + REFS_SI_ACCESS_OFF);
	r->attributes_raw = refs_le32(si + REFS_SI_ATTR_OFF);
	r->flags_raw = refs_le32(si + REFS_SI_FLAGS_OFF);
	r->size = refs_le64(si + REFS_V1X_SI_SIZE_OFF);
	r->alloc_size = refs_le64(si + REFS_V1X_SI_ALLOC_OFF);
	if ((r->size | r->alloc_size) >> 63)	/* F-REC-091 */
		return -REFS_EFSCORRUPTED;
	r->reparse_tag = refs_le32(si + REFS_V1X_SI_REPARSE_OFF);
	r->link_count = refs_le16(si + REFS_V1X_SI_LINKS_OFF);
	if (!r->is_dir) {
		u64 home = refs_le64(si + REFS_V1X_SI_HOME_OFF);

		r->file_number = refs_le64(si + REFS_V1X_SI_FILENO_OFF);
		if (folder_id(home))
			r->home_dir = home;
	}
	return 0;
}

/**
 * refs_record_parse_ex() - refs_record_parse() for 3.x or ReFS 1.x
 * @val: the row value that holds the record
 * @len: its length
 * @kind: which kind of record is expected
 * @v1x: a 1.x record (record_v1x())
 * @r: result
 *
 * Return: as refs_record_parse().
 */
int refs_record_parse_ex(const u8 *val, u32 len, enum refs_rec_kind kind,
			 bool v1x, struct refs_record *r)
{
	struct refs_iroot ir;
	const u8 *si;
	int ret;

	ret = refs_iroot_parse_ex(val, len, v1x, &ir);
	if (ret)
		return ret == -EOPNOTSUPP ? ret : -REFS_EFSCORRUPTED;
	if (ir.fixed != REFS_IROOT_MIN_FIXED || ir.ihdr_off != REFS_REC_IHDR_OFF)
		return -EOPNOTSUPP;

	memset(r, 0, sizeof(*r));
	if (v1x) {
		ret = record_v1x(val, &ir, kind, r);
		if (ret)
			return ret;
		goto attributes;
	}
	r->schema = ir.schema;
	if (dir_schema(ir.schema))
		r->is_dir = true;
	else if (!file_schema(ir.schema))
		return -EOPNOTSUPP;
	if ((kind == REFS_REC_FILE && r->is_dir) ||
	    (kind == REFS_REC_DIR && !r->is_dir))
		return -REFS_EFSCORRUPTED;

	si = val + REFS_REC_STDINFO_OFF;
	r->t.creation = refs_le64(si + REFS_SI_CREATION_OFF);
	r->t.write = refs_le64(si + REFS_SI_WRITE_OFF);
	r->t.change = refs_le64(si + REFS_SI_CHANGE_OFF);
	r->t.access = refs_le64(si + REFS_SI_ACCESS_OFF);
	r->attributes_raw = refs_le32(si + REFS_SI_ATTR_OFF);
	r->flags_raw = refs_le32(si + REFS_SI_FLAGS_OFF);
	r->size = refs_le64(si + REFS_SI_SIZE_OFF);
	r->alloc_size = refs_le64(si + REFS_SI_ALLOC_OFF);
	if ((r->size | r->alloc_size) >> 63)	/* F-REC-091 */
		return -REFS_EFSCORRUPTED;
	r->reparse_tag = refs_le32(si + REFS_SI_REPARSE_OFF);
	r->link_count = refs_le32(si + REFS_SI_LINKS_OFF);
	/* the record's security descriptor row (F-REC-016; spec 096) */
	r->sec_hash = refs_le32(si + REFS_SI_SEC_HASH_OFF);
	r->sec_index = refs_le32(si + REFS_SI_SEC_INDEX_OFF);
	if (!r->is_dir) {
		r->file_number = refs_le64(si + REFS_SI_FILENO_OFF);
		/* 0 except in files moved on 3.4 (F-REC-023, F-NS-042) */
		r->orig_number = refs_le64(si + REFS_SI_ORIG_FILENO_OFF);
		r->orig_dir = refs_le64(si + REFS_SI_ORIG_DIR_OFF);
	}
attributes:
	/*
	 * Only the bits Windows reports (F-NS-039): internal ones such as
	 * 0x40000 (has EAs) and the directory form 0x10000000 (a 3.4
	 * directory record can hold it, F-NS-022) are never shown.
	 * Directories: 0x10 is not stored but always reported.
	 */
	r->attributes = r->attributes_raw & REFS_ATTR_SHOWN_MASK;
	if (r->is_dir)
		r->attributes |= REFS_ATTR_DIRECTORY;
	else if (!r->attributes)
		r->attributes = REFS_ATTR_NORMAL;
	return 0;
}
