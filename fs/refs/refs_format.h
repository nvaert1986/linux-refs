/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_format.h - on-disk layout of the ReFS 3.x structures the shared core
 * reads, as documented in docs/format/. Each value names the fact it comes
 * from. All integers on disk are little-endian (F-CONV-001) and are read
 * with refs_le16/32/64() at these offsets; no structure is overlaid on disk
 * bytes.
 *
 * Offsets are relative to the start of the structure named in the prefix:
 * VBR = volume start, HDR = any page (superblock, checkpoint, B+ tree page),
 * SUPB = superblock, CKPT = checkpoint, REF = page reference, IROOT = index
 * root, IHDR = index header, ROW = row, CONT/OBJ = a row's value.
 */
#ifndef REFS_FORMAT_H
#define REFS_FORMAT_H

/* Volume boot record (docs/format/vbr.md) */
#define REFS_VBR_FSNAME_OFF		0x03	/* F-VBR-002, 8 bytes */
#define REFS_VBR_FSNAME			"ReFS\0\0\0\0"
#define REFS_VBR_FSNAME_LEN		8
#define REFS_VBR_SIG_OFF		0x10	/* F-VBR-004 */
#define REFS_VBR_SIG			"FSRS"
#define REFS_VBR_LEN_OFF		0x14	/* F-VBR-005, u16 */
#define REFS_VBR_MIN_LEN		0x58	/* F-VBR-005 */
#define REFS_VBR_CSUM_OFF		0x16	/* F-VBR-006, F-VBR-019, u16 */
#define REFS_VBR_CSUM_START		3	/* F-VBR-019 */
#define REFS_VBR_SECTORS_OFF		0x18	/* F-VBR-007, u64 */
#define REFS_VBR_SECTOR_SIZE_OFF	0x20	/* F-VBR-008, u32 */
#define REFS_VBR_SECT_PER_CLUS_OFF	0x24	/* F-VBR-009, u32 */
#define REFS_VBR_MAJOR_OFF		0x28	/* F-VBR-010, u8 */
#define REFS_VBR_MINOR_OFF		0x29	/* F-VBR-011, u8 */
#define REFS_VBR_CSUM_TYPE_OFF		0x2A	/* F-VBR-012, F-FEAT-031, u16 */
#define REFS_VBR_FLAGS_OFF		0x2C	/* F-VBR-013, u32 */
#define REFS_VBR_FLAG_CSUM_TYPE		0x40	/* F-VBR-012: +0x2A is used */
#define REFS_CSUM_TYPE_DEFAULT		2	/* F-FEAT-031: by cluster size */
#define REFS_VBR_SERIAL_OFF		0x38	/* F-VBR-015, u64 */
#define REFS_VBR_CONT_SIZE_OFF		0x40	/* F-VBR-016, u64, bytes */
/* the container size of 3.1, whose field is 0 (F-V31-004) */
#define REFS_CONT_SIZE_31		0x4000000ULL
#define REFS_VBR_FLAG_OLD_OK		0x04	/* F-VBR-021 */
/*
 * F-VBR-022: set on 3.7 and 3.14, clear on 3.4 and on a 3.4 volume
 * upgraded to 3.7 or 3.14, which keeps 3.4's namespace rules (F-WR-125)
 */
#define REFS_VBR_FLAG_LINKS		0x20
#define REFS_VBR_SECTOR_SIZE		512	/* F-VBR-008, the verified value */
#define REFS_VBR_SPC_4K			8	/* F-VBR-009 */
#define REFS_VBR_SPC_64K		128	/* F-VBR-009 */
#define REFS_VBR_SECTOR_4KN		4096	/* F-VBR-008: 3.14 only */
#define REFS_VBR_SPC_4KN		1	/* F-VBR-009: 4 KiB clusters */
#define REFS_VBR_SPC_4KN_64K		16	/* F-VBR-009: 64 KiB (F-VBR-035) */
#define REFS_MAJOR			3	/* F-VBR-010 */
#define REFS_MINOR_31			1	/* F-V31-003, spec 011 FR-001 */
#define REFS_MINOR_32			2	/* F-V32-003, spec 022 */
#define REFS_MINOR_33			3	/* F-V32-003, spec 022 */
#define REFS_MINOR_MIN			4	/* F-VBR-011, spec 003 FR-012 */
#define REFS_MINOR_MAX			14	/* F-VBR-011, spec 003 FR-012 */

/* ReFS 1.x (Server 2012, 2012 R2; spec 016, docs/format/v1x-differences.md) */
#define REFS_MAJOR_V1X			1	/* F-V1X-002, F-V1X-029 */
#define REFS_MINOR_V11			1	/* F-V1X-025 (a) */
#define REFS_MINOR_V12			2	/* F-V1X-002 */
#define REFS_V1X_BLOCK_SIZE		16384	/* F-V1X-004, F-V1X-030 */
#define REFS_V1X_BLOCKS_ROUND		4096	/* F-V1X-030: block count rounding */
#define REFS_V1X_LEN_ROUND		(64ULL << 20)	/* F-V1X-029 */
#define REFS_V1X_HDR_SIZE		0x30	/* F-V1X-005 */
#define REFS_V1X_HDR_BLOCK_OFF		0x00	/* F-V1X-005, u64 */
#define REFS_V1X_HDR_CLOCK_OFF		0x08	/* F-V1X-005, u64 */
#define REFS_V1X_HDR_TABLE_HI_OFF	0x10	/* F-V1X-005, u64, zero */
#define REFS_V1X_HDR_TABLE_OFF		0x18	/* F-V1X-005, u64 */
#define REFS_V1X_REF_SIZE		0x18	/* F-V1X-006 */
#define REFS_V1X_REF_BLOCK_OFF		0x00	/* F-V1X-006, u64 */
#define REFS_V1X_REF_CSUM_TYPE_OFF	0x0A	/* F-V1X-006, F-V1X-030, u8 */
#define REFS_V1X_REF_DIGEST_POS_OFF	0x0B	/* F-V1X-006, u8: from +0x08 */
#define REFS_V1X_REF_DIGEST_LEN_OFF	0x0C	/* F-V1X-006, F-V1X-030, u32 */
#define REFS_V1X_REF_DIGEST_OFF		0x10	/* F-V1X-006 */
#define REFS_V1X_IHDR_SIZE		0x20	/* F-V1X-011 */
#define REFS_V1X_IHDR_KIDX_END_OFF	0x18	/* F-V1X-011, u32 */
#define REFS_V1X_IROOT_SEL_OFF		0x06	/* F-V1X-034, u16: root selector */
#define REFS_V1X_IROOT_CHAIN_OFF	0x08	/* F-V1X-034, F-V1X-051, u32 */
#define REFS_V1X_IROOT_LAST		0x1	/* F-V1X-034: no root follows */
#define REFS_V1X_IROOT_NOENFORCE	0x2	/* F-V1X-038: checksums unchecked */
#define REFS_V1X_IROOT_SCHEMA2_OFF	0x10	/* F-V1X-035, u32: schema again */
#define REFS_V1X_ROW_FLAG_EMBEDDED	0x0008	/* F-V1X-012 */
#define REFS_V1X_SUPB_BLOCK		0x1E	/* F-V1X-007, F-V1X-031 */
#define REFS_V1X_SUPB_GUID_OFF		0x30	/* F-V1X-007, 16 bytes */
#define REFS_V1X_SUPB_KEY_OFF		0x48	/* F-V1X-031, u64: copy key */
#define REFS_V1X_SUPB_CKPT_LIST_OFF	0x50	/* F-V1X-007, u32 */
#define REFS_V1X_SUPB_CKPT_COUNT_OFF	0x54	/* F-V1X-007, u32 */
#define REFS_V1X_SUPB_SELF_REF_OFF	0x58	/* F-V1X-007, u32 */
#define REFS_V1X_SUPB_SELF_REF_LEN	0x5C	/* F-V1X-007, u32 */
#define REFS_V1X_SUPB_LIST_MIN		0xA0	/* F-V1X-031 */
#define REFS_V1X_HDR_BYTE20_OFF		0x20	/* F-V1X-005, F-V1X-031 */
#define REFS_V1X_CKPT_FMT_OFF		0x30	/* F-V1X-009, F-V1X-032, u16 */
#define REFS_V1X_CKPT_MAJOR_OFF		0x34	/* F-V1X-009, u16 */
#define REFS_V1X_CKPT_MINOR_OFF		0x36	/* F-V1X-009, u16 */
#define REFS_V1X_CKPT_SELF_REF_OFF	0x38	/* F-V1X-009, u32 */
#define REFS_V1X_CKPT_REF_SIZE_OFF	0x3C	/* F-V1X-009, u32 */
#define REFS_V1X_CKPT_CLOCK_OFF		0x40	/* F-V1X-008, u64 */
#define REFS_V1X_CKPT_PAYLOAD_OFF	0x48	/* F-V1X-009, F-V1X-028, u32 */
#define REFS_V1X_CKPT_PAYLOAD_LEN	0x4C	/* F-V1X-009, F-V1X-028, u32 */
#define REFS_V1X_CKPT_ROOT_COUNT_OFF	0x58	/* F-V1X-009, u32 */
#define REFS_V1X_CKPT_ROOT_LIST_OFF	0x5C	/* F-V1X-009, u32 each */
#define REFS_V1X_CKPT_ROOT_BASE		0x60	/* F-V1X-032: + 4 x count */
#define REFS_V1X_ROOT_COUNT		6	/* F-V1X-010, F-V1X-032 */
#define REFS_V1X_VBR_FLAG_PC_DOOMED	0x10	/* F-V1X-029, F-V1X-033 */
#define REFS_V1X_SI_HOME_OFF		0x28	/* F-V1X-046, F-V1X-053, u64 */
#define REFS_V1X_SI_FILENO_OFF		0x30	/* F-V1X-018, u64 */
#define REFS_V1X_SI_SEC_OFF		0x38	/* F-V1X-037, F-V1X-046, 2 x u32 */
#define REFS_V1X_SI_SIZE_OFF		0x40	/* F-V1X-018, u64 */
#define REFS_V1X_SI_ALLOC_OFF		0x48	/* F-V1X-018, u64 */
#define REFS_V1X_SI_USN_OFF		0x50	/* F-V1X-037: and journal ID */
#define REFS_V1X_SI_EA_OFF		0x60	/* F-V1X-036, u32 */
#define REFS_V1X_SI_REPARSE_OFF		0x64	/* F-V1X-036, u32 */
#define REFS_V1X_SI_COUNTER_OFF		0x68	/* F-V1X-037: a folder's, u64 */
#define REFS_V1X_SI_LINKS_OFF		0x70	/* F-V1X-018, F-V1X-037, u16 */
#define REFS_SCHEMA_REC_V1X		0x110	/* F-V1X-017: files, directories */
#define REFS_V1X_EXT_VCN		0x00	/* F-V1X-016, u64, blocks */
#define REFS_V1X_EXT_COUNT		0x08	/* F-V1X-016, u64 */
#define REFS_V1X_EXT_BLOCK		0x10	/* F-V1X-016, u64 */
#define REFS_V1X_EXT_CSUM_TYPE		0x1A	/* F-V1X-016, F-V1X-038, u8 */
#define REFS_V1X_EXT_CSUM_LEN		0x1C	/* F-V1X-016, u32 */
#define REFS_V1X_EXT_SIZE		0x20	/* F-V1X-016: checksums follow */
#define REFS_V1X_EXT_KEY_LEN		16	/* F-V1X-016: VCN, count */
#define REFS_V1X_IROOT_INTEGRITY_OFF	0x16	/* F-V1X-020, F-V1X-038, u16 */
#define REFS_V1X_INTEGRITY_CRC64	2	/* F-V1X-020 */

/* Common page header (docs/format/btree.md) */
#define REFS_HDR_SIG_OFF		0x00	/* F-BTREE-001 */
#define REFS_HDR_VERSION_OFF		0x04	/* F-BTREE-002, u32 */
#define REFS_HDR_VERSION		2	/* F-BTREE-002 */
#define REFS_HDR_VOLSIG_OFF		0x0C	/* F-BTREE-004, u32 */
#define REFS_HDR_CLOCK_OFF		0x10	/* F-BTREE-005, u64 */
#define REFS_HDR_SELF_LCN_OFF		0x20	/* F-BTREE-007, 4 x u64 */
#define REFS_HDR_TABLE_HI_OFF		0x40	/* F-BTREE-008, u64, zero */
#define REFS_HDR_TABLE_LO_OFF		0x48	/* F-BTREE-008, u64 */
#define REFS_HDR_SIZE			0x50	/* F-BTREE-013 */
#define REFS_SIG_SUPB			"SUPB"
#define REFS_SIG_CHKP			"CHKP"
#define REFS_SIG_PAGE			"MSB+"
#define REFS_SIG_LEN			4

/* Superblock (docs/format/superblock.md) */
#define REFS_SUPB_LCN			0x1E	/* F-SUPB-002 */
#define REFS_SUPB_BACKUP1_FROM_END	2	/* F-SUPB-003 */
#define REFS_SUPB_BACKUP2_FROM_END	3	/* F-SUPB-004 */
#define REFS_SUPB_GUID_OFF		0x50	/* F-SUPB-007, 4 x u32 */
#define REFS_SUPB_CKPT_LIST_OFF		0x70	/* F-SUPB-010, u32 */
#define REFS_SUPB_CKPT_COUNT_OFF	0x74	/* F-SUPB-011, u32 */
#define REFS_SUPB_CKPT_COUNT		2	/* F-SUPB-011 */
#define REFS_SUPB_SELF_REF_OFF		0x78	/* F-SUPB-012, u32 */
#define REFS_SUPB_SELF_REF_LEN		0x7C	/* F-SUPB-013, u32 */

/* Checkpoint (docs/format/checkpoint.md) */
#define REFS_CKPT_FMT_MAJOR_OFF		0x50	/* F-CKPT-004, u16 */
#define REFS_CKPT_FMT_MINOR_OFF		0x52	/* F-CKPT-004, u16 */
#define REFS_CKPT_MAJOR_OFF		0x54	/* F-CKPT-005, u16 */
#define REFS_CKPT_MINOR_OFF		0x56	/* F-CKPT-005, u16 */
#define REFS_CKPT_SELF_REF_OFF		0x58	/* F-CKPT-006, u32 */
#define REFS_CKPT_REF_SIZE_OFF		0x5C	/* F-CKPT-007, u32 */
#define REFS_CKPT_CLOCK_OFF		0x60	/* F-CKPT-008, u64 */
#define REFS_CKPT_FLAGS_OFF		0x78	/* F-CKPT-011, u32 */
#define REFS_CKPT_LOG_LSN_OFF		0x70	/* F-CKPT-010, F-LOG-007, u64 */
#define REFS_CKPT_PAYLOAD_OFF		0x88	/* F-CKPT-013, u32 */
#define REFS_CKPT_PAYLOAD_LEN		0x8C	/* F-CKPT-014, u32 */
#define REFS_CKPT_ROOT_COUNT_OFF	0x90	/* F-CKPT-015, u32 */
#define REFS_CKPT_ROOT_LIST_OFF		0x94	/* F-CKPT-016 */
#define REFS_CKPT_ROOT_ARRAY_LEN_OFF	0x98	/* F-CKPT-016, indirect, u32 */
#define REFS_CKPT_FLAG_INDIRECT		0x0200	/* F-CKPT-026 */
#define REFS_CKPT_ROOT_COUNT		13	/* F-CKPT-015, the verified value */
#define REFS_CKPT_ROOT_MIN_BASE		0xB0	/* F-CKPT-021, F-CKPT-023 */
#define REFS_CKPT_ROOT_ALIGN		8	/* F-CKPT-019, F-CKPT-021 */
#define REFS_MINOR_INDIRECT_ROOTS	11	/* F-CKPT-022, from 3.11 */

/* Global table roots: index in the root list (F-CKPT-029 to F-CKPT-041) */
#define REFS_ROOT_OBJECT		0	/* F-CKPT-029 */
#define REFS_ROOT_ALLOC_MEDIUM		1	/* F-CKPT-030, F-WR-016 */
#define REFS_ROOT_ALLOC_CONTAINER	2	/* F-CKPT-031, F-WR-016 */
#define REFS_ROOT_SCHEMA		3	/* F-CKPT-032 */
#define REFS_ROOT_PARENT_CHILD		4	/* F-CKPT-033, F-WR-025 */
#define REFS_ROOT_OBJECT2		5	/* F-CKPT-034 */
#define REFS_ROOT_CONTAINER		7	/* F-CKPT-036 */
#define REFS_ROOT_CONTAINER2		8	/* F-CKPT-037 */
#define REFS_ROOT_SCHEMA2		9	/* F-CKPT-038 */
#define REFS_ROOT_ALLOC_SMALL		12	/* F-CKPT-041, F-WR-016 */

/* Table IDs of the global tables this core reads (F-BTREE-008) */
#define REFS_TID_OBJECT			0x02	/* F-CKPT-029 */
#define REFS_TID_OBJECT2		0x04	/* F-CKPT-034 */
#define REFS_TID_CONTAINER		0x0B	/* F-CKPT-036 */
#define REFS_TID_CONTAINER2		0x0C	/* F-CKPT-037 */

/* Schema IDs of the tables this core interprets (F-BTREE-020) */
#define REFS_SCHEMA_OBJECT		0xE030	/* F-CKPT-029, F-CKPT-034 */
#define REFS_SCHEMA_CONTAINER		0xE0C0	/* F-CKPT-036, F-CKPT-037 */
#define REFS_SCHEMA_CZINDEX		0xE100	/* F-CKPT-039 */

/* Page reference (docs/format/checksums.md) */
#define REFS_REF_LCNS			4	/* F-CSUM-002 */
#define REFS_REF_LCN_OFF		0x00	/* F-CSUM-002, 4 x u64 */
#define REFS_REF_CSUM_FLAGS_OFF		0x20	/* F-CSUM-003, u16 */
#define REFS_REF_CSUM_TYPE_OFF		0x22	/* F-CSUM-004, u8 */
#define REFS_REF_DIGEST_POS_OFF		0x23	/* F-CSUM-005, u8 */
#define REFS_REF_DIGEST_LEN_OFF		0x24	/* F-CSUM-006, u32 */
#define REFS_REF_DIGEST_OFF		0x28	/* F-CSUM-007 */
#define REFS_REF_BLOB_OFF		0x20	/* F-CSUM-005: blob start */
#define REFS_REF_DIGEST_POS		8	/* F-CSUM-005 */
#define REFS_CSUM_CRC32C		1	/* F-CSUM-004, F-CSUM-009 */
#define REFS_CSUM_CRC64			2	/* F-CSUM-004, F-CSUM-010 */
#define REFS_REF_SIZE_SMALL		0x30	/* F-CSUM-008 */
#define REFS_REF_SIZE_LARGE		0x68	/* F-CSUM-008 */
#define REFS_REF_ROW_SIZE		0x30	/* F-CSUM-008, F-BTREE-055 */

/* Page sizes (F-BTREE-010, F-BTREE-011) */
#define REFS_PAGE_SIZE_4K		0x4000
#define REFS_PAGE_SIZE_64K		0x10000

/* B+ tree page (docs/format/btree.md) */
#define REFS_PAGE_IHDR_PTR_OFF		0x50	/* F-BTREE-014, u32 */
#define REFS_PAGE_NONROOT_IHDR_PTR	8	/* F-BTREE-014 */

/* Index root */
#define REFS_IROOT_IHDR_OFF		0x00	/* F-BTREE-016, u32 */
#define REFS_IROOT_FIXED_SIZE_OFF	0x04	/* F-BTREE-017, u16 */
#define REFS_IROOT_MIN_FIXED		0x28	/* F-BTREE-017 */
#define REFS_IROOT_SCHEMA_OFF		0x0C	/* F-BTREE-020, u32 */
#define REFS_IROOT_PAGES_BELOW_OFF	0x18	/* F-BTREE-023, u64 */
#define REFS_IROOT_ROW_COUNT_OFF	0x20	/* F-BTREE-024, u64 */

/* Index header */
#define REFS_IHDR_ROWS_START_OFF	0x00	/* F-BTREE-026, u32 */
#define REFS_IHDR_ROWS_END_OFF		0x04	/* F-BTREE-027, u32 */
#define REFS_IHDR_LEVEL_OFF		0x0C	/* F-BTREE-029, u8 */
#define REFS_IHDR_NODE_FLAGS_OFF	0x0D	/* F-BTREE-030, u8 */
#define REFS_IHDR_KIDX_START_OFF	0x10	/* F-BTREE-032, u32 */
#define REFS_IHDR_ROW_COUNT_OFF		0x14	/* F-BTREE-033, u32 */
#define REFS_IHDR_BASE_KEY_OFF		0x18	/* F-BTREE-034, u64 */
#define REFS_IHDR_KIDX_END_OFF		0x20	/* F-BTREE-035, u32 */
#define REFS_IHDR_SIZE			0x28	/* F-BTREE-026 */
#define REFS_NODE_INNER			0x01	/* F-BTREE-030 */
#define REFS_NODE_ROOT			0x02	/* F-BTREE-030 */
#define REFS_NODE_DELTA			0x08	/* F-BTREE-060, delta keys */
#define REFS_KIDX_ENTRY_SIZE		4	/* F-BTREE-038 */
#define REFS_KIDX_OFF_MASK		0xFFFF	/* F-BTREE-038 */

/* Row header */
#define REFS_ROW_SIZE_OFF		0x00	/* F-BTREE-039, u32 */
#define REFS_ROW_KEY_OFF_OFF		0x04	/* F-BTREE-040, u16 */
#define REFS_ROW_KEY_LEN_OFF		0x06	/* F-BTREE-041, u16 */
#define REFS_ROW_FLAGS_OFF		0x08	/* F-BTREE-042, u16 */
#define REFS_ROW_VAL_OFF_OFF		0x0A	/* F-BTREE-043, u16 */
#define REFS_ROW_VAL_LEN_OFF		0x0C	/* F-BTREE-044, u32 */
#define REFS_ROW_HDR_SIZE		0x10	/* F-BTREE-039 */
#define REFS_ROW_FLAG_EMBEDDED		0x0001	/* F-BTREE-047 */
#define REFS_ROW_FLAG_LAST		0x0002	/* F-BTREE-046 */
#define REFS_ROW_FLAG_COMPACT		0x0040	/* F-BTREE-049 */
#define REFS_CROW_LEN_OFF		0x0A	/* F-BTREE-049, u16 */
#define REFS_CROW_KEY_OFF		0x0C	/* F-BTREE-049 */
#define REFS_CROW_KEY_LEN		12	/* F-BTREE-049 */
#define REFS_CROW_MIN			0x18	/* key end (F-REC-065) */
#define REFS_CROW_REJECT		0xF007	/* F-BTREE-054 (D) */

/* Container table row (docs/format/containers.md) */
#define REFS_CONT_KEY_LEN		16	/* F-CONT-002 */
#define REFS_CONT_KEY_ID_OFF		0x00	/* F-CONT-002, u64 */
#define REFS_CONT_KEY_TAIL_OFF		0x08	/* F-CONT-002, 8 bytes */
#define REFS_CONT_KEY_TAIL		"\0\0\0\0\1\0\0\0"
#define REFS_CONT_ID_OFF		0x00	/* F-CONT-003, u64 */
#define REFS_CONT_FLAGS_OFF		0x14	/* F-FEAT-027, u32 (D) */
#define REFS_CONT_FLAG_COMPRESSED	0x2	/* F-FEAT-027 (D) */
#define REFS_CONT_FLAG_COMPACTED	0x8	/* F-FEAT-027 (D) */
#define REFS_CONT_CLUSTERS_OFF		0x18	/* F-CONT-006, u64 */
/* F-FEAT-029 (D): u64 in the container table root's table-specific area */
#define REFS_CONT_AREA_COMPRESSED_OFF	0x38
#define REFS_ROOT_COMPRESSION		10	/* F-CKPT-039, F-FEAT-029 */
/* integrity state; its row count can be one high (F-V31-014) */
#define REFS_ROOT_INTEGRITY		11	/* F-CKPT-040 */
#define REFS_CONT_RANGE_COUNT_OFF	0x4C	/* F-CONT-008, u32 */
#define REFS_CONT_FIXED_SIZE		0x50	/* F-CONT-010 */
#define REFS_CONT_RANGE_SIZE		16	/* F-CONT-009 */
#define REFS_CONT_MAX_RANGES		4	/* F-CONT-013, compacted rows */
/* Compressed container row (F-FEAT-034) */
#define REFS_CONT_CZ_FORMAT_OFF		0x30	/* u16 */
#define REFS_CONT_CZ_UNIT_OFF		0x34	/* u32, bytes */
#define REFS_CONT_CZ_UPH_OFF		0x3A	/* u16, units per header */
#define REFS_CONT_CZ_CSUM_OFF		0x44	/* u16, unit checksum type */
#define REFS_CZ_FORMAT_LZ4		1
#define REFS_CZ_FORMAT_ZSTD		2
#define REFS_CZ_FORMAT_LZ4_HW		3	/* LZ4 with QAT (D) */
#define REFS_CZ_CSUM_NONE		0	/* below 3.13 (F-FEAT-052) */
#define REFS_CZ_CSUM_CRC32C		1	/* F-FEAT-036 */
#define REFS_CZ_CSUM_CRC64		2	/* F-FEAT-053 (D-high) */
/* Global root 10 rows (F-FEAT-035): key u64 container, u32 index, u32 type */
#define REFS_CZ_KEY_LEN			16
#define REFS_CZ_KEY_INDEX_OFF		0x08
#define REFS_CZ_KEY_TYPE_OFF		0x0C
#define REFS_CZ_ROW_BITMAP		3	/* initial allocation bitmap */
#define REFS_CZ_ROW_HEADER		7	/* compression header */
#define REFS_CZ_BM_ONE_OFF		0x10	/* u8, 1 */
#define REFS_CZ_BM_FIRST_OFF		0x18	/* u64, first virtual LCN */
#define REFS_CZ_BM_BITS_OFF		0x20	/* u64, bits */
#define REFS_CZ_BM_DATA_OFF_OFF		0x28	/* u8, offset of the bitmap */
#define REFS_CZ_BM_DATA_OFF		0x30
#define REFS_CZ_HDR_USTART_OFF		0x10	/* u64 */
#define REFS_CZ_HDR_ULEN_OFF		0x18	/* u64 */
#define REFS_CZ_HDR_SSTART_OFF		0x20	/* u64 */
#define REFS_CZ_HDR_SLEN_OFF		0x28	/* u64 */
#define REFS_CZ_HDR_FLAGS_OFF		0x30	/* u32 */
#define REFS_CZ_HDR_UNITS_OFF		0x34	/* u32 */
#define REFS_CZ_HDR_SIZE_OFF		0x38	/* u32, 0x40 */
#define REFS_CZ_HDR_CSUM_OFF		0x3C	/* u16 */
#define REFS_CZ_HDR_SIZE		0x40
#define REFS_CZ_HDR_F_SHORT		0x1	/* last unit short, raw */
#define REFS_CZ_HDR_F_CSUMS		0x2	/* unit checksums present */

/* Object table row (docs/format/objects.md) */
#define REFS_OBJ_KEY_LEN		16	/* F-OBJ-002 */
#define REFS_OBJ_KEY_HI_OFF		0x00	/* F-OBJ-002, u64 */
#define REFS_OBJ_KEY_ID_OFF		0x08	/* F-OBJ-002, u64 */
#define REFS_OBJ_FORMAT_OFF		0x00	/* F-OBJ-003, u32 */
#define REFS_OBJ_FORMAT			2	/* F-OBJ-003 */
#define REFS_OBJ_POS_A_OFF		0x08	/* F-OBJ-005, u32 */
#define REFS_OBJ_POS_A			0x18	/* F-OBJ-005, the verified value */
#define REFS_OBJ_ROOT_FROM_A		8	/* F-OBJ-005, F-OBJ-010 */
#define REFS_OBJ_PAYLOAD_OFF		0x10	/* F-OBJ-007, u32 */
#define REFS_OBJ_PAYLOAD_LEN		0x14	/* F-OBJ-008, u32 */
#define REFS_OBJ_LSN_OFF		0x18	/* F-OBJ-009, u64 */
#define REFS_OBJ_VAL_UNKNOWN		0x0C	/* F-OBJ-006, u32 0x30 */
#define REFS_OBJ_PAYLOAD_SIZE		8	/* F-OBJ-008, F-OBJ-011 */

/*
 * Fields of the root page of the object table and of its copy (spec 033
 * T003, F-WR-039). The index root starts at page +0x50 (F-BTREE-014): +0x70
 * is index root +0x20, the row count of the tree (F-BTREE-024); the
 * table-specific area starts at index root +0x28 (F-BTREE-025, F-BTREE-017),
 * page +0x78, and holds u64 1 (3.7, 3.14) or 0 (3.4) at its start and the
 * last object ID given (3.7, 3.14; 0 on 3.4) at area +0x10 = page +0x88.
 */
#define REFS_OBJROOT_COUNT_OFF		0x70	/* F-WR-039 (H), F-BTREE-024 */
/*
 * T005: +0x70 is the exact leaf row count of the tree: it equals the count
 * on every 3.4, 3.7 and 3.14 image of the lab (the 20 format captures and
 * the base and feature images), so the tree writer's own count is written
 */
#define REFS_OBJROOT_70_IS_ROWCOUNT	1
#define REFS_OBJROOT_ONE_OFF		0x78	/* F-WR-039 */
#define REFS_OBJROOT_LASTID_OFF		0x88	/* F-WR-039 */
#define REFS_OBJROOT_TSA_ONE		0x00	/* the same, from the area */
#define REFS_OBJROOT_TSA_LASTID		0x10
#define REFS_OBJROOT_TSA_MIN		0x18	/* area bytes the fields need */

/* Parent-child table rows (F-WR-025): key = value, four u64 */
#define REFS_PC_KEY_LEN			32
#define REFS_PC_PARENT_OFF		0x08
#define REFS_PC_CHILD_OFF		0x18

/*
 * File and directory records (docs/format/records.md): an embedded table
 * whose index root's table-specific area is the standard information.
 * Offsets of the standard information are relative to its start, value
 * +0x28 (F-REC-009).
 */
#define REFS_REC_STDINFO_OFF		0x28	/* F-REC-009 */
#define REFS_REC_STDINFO_LEN		0x80	/* F-REC-009 */
#define REFS_REC_IHDR_OFF		0xA8	/* F-REC-009 */
#define REFS_SI_CREATION_OFF		0x00	/* F-REC-010, u64 FILETIME */
#define REFS_SI_WRITE_OFF		0x08	/* F-REC-011 */
#define REFS_SI_CHANGE_OFF		0x10	/* F-REC-012 */
#define REFS_SI_ACCESS_OFF		0x18	/* F-REC-013 */
#define REFS_SI_ATTR_OFF		0x20	/* F-REC-014, u32 */
#define REFS_SI_FLAGS_OFF		0x24	/* F-REC-015, u32, meaning H */
#define REFS_SI_SEC_HASH_OFF		0x28	/* F-REC-016, u32 (1.6 spec 096) */
#define REFS_SI_SEC_INDEX_OFF		0x2C	/* F-REC-016, u32 */
#define REFS_SI_SIZE_OFF		0x30	/* F-REC-017, u64 */
#define REFS_SI_ALLOC_OFF		0x38	/* F-REC-018, u64 */
#define REFS_SI_REPARSE_OFF		0x54	/* F-REC-021, u32 */
#define REFS_SI_FILENO_OFF		0x58	/* F-REC-022, u64 */
#define REFS_SI_ORIG_FILENO_OFF		0x60	/* F-REC-023, u64 */
#define REFS_SI_ORIG_DIR_OFF		0x68	/* F-REC-023, u64 */
#define REFS_SI_LINKS_OFF		0x70	/* F-REC-024, u32 */

/*
 * Record schemas, accepted by ID on every version (F-REC-003, F-REC-004,
 * F-REC-007): the 3.1 schemas occur on volumes upgraded from Server 2016
 * and read with the rules of 0x180, 0x190 and 0x1A0 (F-V31-006,
 * F-V31-007, F-V31-013)
 */
#define REFS_SCHEMA_FILE_31		0x110
#define REFS_SCHEMA_FILE_34		0x180
#define REFS_SCHEMA_FILE_37		0x1C0
#define REFS_SCHEMA_FILE_314		0x1E0
#define REFS_SCHEMA_DIRREC_31		0x170
#define REFS_SCHEMA_DIRREC_34		0x190
#define REFS_SCHEMA_DIRREC_37		0x1D0
#define REFS_SCHEMA_DIRREC_314		0x1F0
/* A directory's own table (F-OBJ-024) */
#define REFS_SCHEMA_STREAM_120		0x120	/* F-V31-007, F-REC-007 */
#define REFS_SCHEMA_STREAM_1A0		0x1A0	/* F-REC-005: 3.4, 3.7 */
#define REFS_SCHEMA_STREAM_200		0x200	/* F-REC-005: 3.14 */
#define REFS_SCHEMA_DIRECTORY		0x130

/* Windows attributes as reported (F-NS-022) */
#define REFS_ATTR_DIRECTORY		0x10
#define REFS_ATTR_NORMAL		0x80
#define REFS_ATTR_SPARSE		0x200		/* F-NS-039 */
#define REFS_ATTR_ENCRYPTED		0x4000		/* EFS (F-FEAT-039) */
#define REFS_ATTR_REF_DIRECTORY		0x10000000	/* in references */
/*
 * The stored bits Windows reports (F-NS-039): never 0x40000 (has EAs),
 * 0x10000000 (the directory form), 0x8, 0x40, 0x10000, 0x200000, 0x800000
 * and above
 */
#define REFS_ATTR_SHOWN_MASK		0x5AFFB7

#endif /* REFS_FORMAT_H */
