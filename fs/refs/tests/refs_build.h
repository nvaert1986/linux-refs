/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_build.h - test-only builder of valid ReFS metadata, written from the
 * facts in docs/format/ for the three examined layouts (3.4, 3.7, 3.14) and
 * both cluster sizes. Content (GUIDs, serials, LCNs of roots) is invented.
 * Built only into the test objects.
 */
#ifndef REFS_TEST_BUILD_H
#define REFS_TEST_BUILD_H

#include "../refs_format.h"
#include "../refs_record.h"
#include "../refs_vbr.h"

/* Checkpoint LCNs and clocks the builder uses (copy 1 is the newer one) */
#define RB_CKPT_LCN0	34
#define RB_CKPT_LCN1	36
#define RB_CKPT_CLOCK0	0x41
#define RB_CKPT_CLOCK1	0x42

/**
 * struct refs_bparams - layout of a synthetic volume
 * @minor: 1, 4, 7 or 14 (selects the version-specific layout)
 * @cluster_size: 4096 or 65536
 * @clusters: volume length in clusters (128 in the layouts)
 */
struct refs_bparams {
	u8 minor;
	u32 cluster_size;
	u64 clusters;
};

/* Container size of the synthetic volumes, in clusters (n of F-CONT-011) */
#define RB_CONT_CLUSTERS	64
/* Containers: ID 2 (8 clusters) and ID 3 (64 clusters) at these real LCNs */
#define RB_NCONTS		2
#define RB_CONT2_START		16
#define RB_CONT3_START		40
#define RB_CONT3_LEN		64
/* Volumes of this many clusters or more get containers 4 and 5 */
#define RB_BIG_CLUSTERS		256
#define RB_CONT4_START		128
#define RB_CONT5_START		192
#define RB_CONT5_LEN		60
/* Virtual LCN = real LCN + this, inside container 3 (F-CONT-011) */
#define RB_CONT3_VDELTA		(3ULL * 2 * RB_CONT_CLUSTERS - RB_CONT3_START)
#define RB_CONT4_VDELTA		(4ULL * 2 * RB_CONT_CLUSTERS - RB_CONT4_START)
#define RB_CONT5_VDELTA		(5ULL * 2 * RB_CONT_CLUSTERS - RB_CONT5_START)
extern const u64 rb_conts[RB_NCONTS][3];
/* Metadata pages with real LCNs live from LCN 4 on, one slot per page */
#define RB_PAGE_AREA		4
#define RB_SLOT_CONT		0	/* container table, root 7 */
#define RB_SLOT_CONT2		1	/* its second copy, root 8 */
#define RB_SLOT_ROOT12		2	/* allocator (small), root 12 */
/* Size of the builder's index root (0x28 fixed + 0x40 table area) */
#define RB_IROOT_SIZE		0x68

/**
 * struct rb_row - a row for rb_page()
 * @key: key bytes
 * @klen: key length
 * @val: value bytes
 * @vlen: value length
 * @flags: row flags; with REFS_ROW_FLAG_COMPACT the row is written in
 *	compact form (F-BTREE-049): @val is the whole row (its length field
 *	at +0x0A and key at +0x0C included), @key is ignored and the flags
 *	are stored at +0x08
 * @dead: written to the row area but not named by the key index
 */
struct rb_row {
	const void *key;
	u16 klen;
	const void *val;
	u32 vlen;
	u16 flags;
	bool dead;
};

/**
 * struct rb_iroot - index root values of a root page
 * @schema: schema ID
 * @pages_below: pages in the tree minus one
 * @rows: leaf rows in the tree
 */
struct rb_iroot {
	u32 schema;
	u64 pages_below;
	u64 rows;
};

#define RB_NLAYOUTS 8
/* global root 6, the block reference count table (F-CKPT-035) */
#define RB_ROOT_REFCOUNT	6
/* global root 4, the parent-child table (F-CKPT-033) */
#define RB_ROOT_PARENT		4
extern const struct refs_bparams rb_layouts[RB_NLAYOUTS];
#define RB_VOLSIG 0xd3e0b586U	/* XOR of the builder's GUID words */

void rb_put16(u8 *p, u16 v);
void rb_put32(u8 *p, u32 v);
void rb_put64(u8 *p, u64 v);
int rb_vbr_of(const u8 *vol, const struct refs_bparams *bp, struct refs_vbr *v);
u32 rb_ref_size(const struct refs_bparams *bp);
u8 rb_self_csum_type(const struct refs_bparams *bp);
u64 rb_bytes(const struct refs_bparams *bp);

void rb_pageref(u8 *p, u32 ref_size, const u64 *lcns, unsigned int n,
		u8 type, u64 digest);
void rb_vbr(u8 *sector, const struct refs_bparams *bp);
void rb_vbr_fix_csum(u8 *sector);
void rb_supb(u8 *clus, const struct refs_bparams *bp, u64 lcn);
void rb_ckpt(u8 *clus, const struct refs_bparams *bp, u64 lcn, u64 clock);
void rb_self_csum(u8 *clus, u32 size, u32 ref_off, u32 ref_len);
void rb_supb_fix_csum(u8 *clus, u32 size);
void rb_ckpt_fix_csum(u8 *clus, u32 size);
u8 *rb_volume(const struct refs_bparams *bp);
int rb_volume_dev(const struct refs_bparams *bp, struct refs_dev **out);
u32 rb_page_size(const struct refs_bparams *bp);
u32 rb_cpp(const struct refs_bparams *bp);
u32 rb_embed_root(u8 *out, const u8 *page);
u32 rb_record_from_root(u8 *out, const u8 *page, const struct refs_bparams *bp,
			bool dir, const struct refs_record *src);
struct rb_ext;
struct rb_sum;
u32 rb_value(u8 *v, u32 flags, const u8 *data, u32 size, bool data_attr);
u8 rb_data_byte(u64 real_lcn, u32 off);
void rb_data_fill(u8 *vol, const struct refs_bparams *bp, u64 real_lcn,
		  u32 count);
void rb_fill_marker(u8 *vol, const struct refs_bparams *bp, u64 real_lcn,
		    u32 count);
u32 rb_crow(u8 *r, const struct rb_ext *e, const u8 *digests, u32 dlen);
u32 rb_stream_table(u8 *out, const struct refs_bparams *bp, bool form34,
		    const struct rb_ext *e, u32 n, const struct rb_sum *sum);
u32 rb_stream_table_vol(u8 *out, const struct refs_bparams *bp, bool form34,
			const struct rb_ext *e, u32 n, const struct rb_sum *sum,
			const u8 *vol);
u32 rb_stream_table_extra(u8 *out, const struct refs_bparams *bp, bool form34,
			  const struct rb_ext *e, u32 n,
			  const struct rb_sum *sum, const u8 *vol,
			  const u32 *extra);
u64 rb_vlcn_real(const struct refs_bparams *bp, u64 vlcn);
u8 *rb_data_volume(const struct refs_bparams *bp);
u32 rb_seed_record(u8 *out, const struct refs_bparams *bp, int kind,
		   const u8 *vol);
#define RB_SEED_KINDS	5

/* An extended attribute for rb_ea_list() (spec 015) */
struct rb_ea {
	const char *name;
	u8 flags;
	const u8 *val;
	u16 vlen;
};

#define RB_EA_INFO_LEN	20	/* 0xD0 value: header + 8 bytes */
u32 rb_ea_list(const struct rb_ea *in, u32 n, u8 *list, u8 *info);
u32 rb_seed_ea_record(u8 *out, const struct refs_bparams *bp, u32 parts);

/*
 * A $EFS value in the layout of F-FEAT-043 (spec 017): one DDF entry for
 * @thumb (20 bytes) with @wrapped as its wrapped key; RB_EFS_VAL_LEN(n)
 * bytes for a key of n bytes
 */
#define RB_EFS_ENT_KEY		0x80	/* the wrapped key in the entry */
#define RB_EFS_ENT_LEN(n)	(RB_EFS_ENT_KEY + (n))
#define RB_EFS_BODY_LEN(n)	(0x58 + RB_EFS_ENT_LEN(n))
#define RB_EFS_VAL_LEN(n)	(0x0C + RB_EFS_BODY_LEN(n))
u32 rb_efs_value(u8 *v, const u8 *thumb, const u8 *wrapped, u32 wrapped_len);
u32 rb_seed_efs_record(u8 *out, const struct refs_bparams *bp);

/*
 * A $EFS entry for rb_efs_value_v2() and rb_efs_value_v4(): @thumb (20
 * bytes), @wrapped (@wrapped_len bytes; for version 4 with @prot 2 the
 * RSA-wrapped master key, with another @prot an invented 40-byte key
 * agreement value), in the DRF list when @drf
 */
struct rb_efs_ent {
	const u8 *thumb;
	const u8 *wrapped;
	u32 wrapped_len;
	u16 prot;
	bool drf;
};

#define RB_EFS_MAX	4096	/* room for any value the builders make */
u32 rb_efs_value_v2(u8 *v, const struct rb_efs_ent *e, u32 n);
u32 rb_efs_value_v4(u8 *v, u32 alg, const u8 *wfek, const u8 *wiv,
		    const struct rb_efs_ent *e, u32 n);
int rb_stream_table_ml(u8 *vol, const struct refs_bparams *bp, bool form34,
		       const struct rb_ext *e, u32 n, const struct rb_sum *sum,
		       u64 table_id, u64 first_lcn, u64 limit_lcn, u64 vdelta,
		       u32 per_leaf, u8 *out, u32 *len);
u32 rb_page(u8 *page, const struct refs_bparams *bp, const u64 *lcns,
	    u64 table_id, u8 level, const struct rb_iroot *ir,
	    const struct rb_row *rows, u32 n);
void rb_page_ref(u8 *ref, u32 ref_size, const struct refs_bparams *bp,
		 const u8 *page, const u64 *lcns);
void rb_put_page(u8 *vol, const struct refs_bparams *bp, const u64 *lcns,
		 const u8 *page);
void rb_ckpt_set_root(u8 *clus, const struct refs_bparams *bp,
		      unsigned int idx, const u8 *ref);
u32 rb_cont_vlen(const struct refs_bparams *bp);
void rb_cont_row(u8 *key, u8 *val, const struct refs_bparams *bp, u64 id,
		 u64 start, u64 len, u32 nranges);
void rb_slot_lcns(const struct refs_bparams *bp, u32 slot, u64 *lcns);

/* Defects rb_tree() can build in (0: none) */
enum rb_fault {
	RB_FAULT_NONE,
	RB_FAULT_LEAF_FLAG,	/* unknown flag 0x0004 on the first leaf row */
	RB_FAULT_LEAF_ORDER,	/* first two leaf rows swapped */
	RB_FAULT_ROWS,		/* root row counter one too high */
	RB_FAULT_PAGES,		/* root page counter one too high */
	RB_FAULT_LAST_FLAG,	/* root's last row without flag 0x0002 */
	RB_FAULT_EARLY_LAST,	/* flag 0x0002 on the root's first row */
	RB_FAULT_REF_LEN,	/* root's first child reference 0x28 bytes */
	RB_FAULT_DUP_CHILD,	/* root's second child = its first child */
	RB_FAULT_SEPARATOR,	/* root's first separator below its child */
	RB_FAULT_SKIP_LEVEL,	/* root's first child is a leaf (3 levels) */
	/* from here on rb_tree() also writes keyed last rows (keyed_last) */
	RB_FAULT_KEYED,		/* no defect: keyed last rows as Windows */
	RB_FAULT_LAST_KEY_WRONG,	/* a keyed last row with another key */
	RB_FAULT_LAST_KEY_RIGHTMOST,	/* a key in a rightmost node's last row */
};

#define RB_TREE_MAX_ROWS	64
#define RB_TREE_MAX_VAL		256

/**
 * struct rb_tree_args - a tree for rb_tree_build()
 * @bp: layout
 * @first_lcn: real LCN of the first page; pages follow in build order
 * @vdelta: added to real LCNs for the LCNs in headers and references
 *	(0 for a really addressed table; RB_CONT3_VDELTA inside container 3)
 * @table_id: table ID of every page
 * @schema: schema ID of the root
 * @ids: ascending IDs; keys are object-style 16-byte keys
 * @n: number of IDs
 * @per_leaf: rows per leaf
 * @per_inner: children per inner node (at least 2)
 * @fault: enum rb_fault
 * @seps: rb_tree_rows(): the separator behind every leaf but the last, by
 *	leaf number, instead of the leaf's last key (F-BTREE-061: a made-up
 *	one); an entry without a key leaves the last key; or NULL
 * @limit_lcn: pages must end below this real LCN (0: the volume end)
 * @keyed_last: non-rightmost inner nodes end with a last row that carries
 *	the parent's separator for them, as on Windows volumes (F-BTREE-061)
 * @val: writes the value of a leaf row and its length; NULL for 8 bytes
 * @ctx: passed to @val
 */
struct rb_tree_args {
	const struct refs_bparams *bp;
	u64 first_lcn;
	u64 vdelta;
	u64 table_id;
	u32 schema;
	const u64 *ids;
	u32 n;
	u32 per_leaf;
	u32 per_inner;
	int fault;
	bool keyed_last;
	const struct rb_row *seps;
	u64 limit_lcn;
	void (*val)(void *ctx, u64 id, u8 *buf, u32 *len);
	void *ctx;
};

/**
 * struct rb_vol_opts - contents of rb_volume_ex()
 * @nobj: number of objects (rb_obj_ids), 3 by default
 * @per_leaf: object table rows per leaf; fewer than @nobj gives an object
 *	table of two or more levels
 * @nobj2: objects in the second copy of the object table, 0 for @nobj
 *	(a smaller value makes the copies differ)
 * @no_globals: leave the other nine global roots pointing nowhere (saves
 *	room in container 3 for large object tables)
 * @ns: namespace volume: upcase table objects 0x7 and 0x8 (4 KiB layouts
 *	need RB_BIG_CLUSTERS clusters)
 * @uc_fault: defect in upcase object 0x7 (enum rb_uc_fault)
 * @uc_fault2: defect in upcase object 0x8
 * @ns_dirs: also the directories of rb_ns_entries() (0x520, 0x600 and
 *	0x701 to 0x703; needs @nobj of at most 3)
 * @ns_fault: defect in directory RB_NS_FAULT_DIR (enum rb_ns_fault)
 * @cont4_flags: the flags word (value +0x14, F-FEAT-027) of container 4
 *	in both container tables
 * @cont4_slot: the first byte of container 4's +0x50 area (F-CONT-010,
 *	checksum slots when not zero, Q-116 (e)) in both container tables
 * @cz: container 4 compressed and compacted into container 5 (needs
 *	RB_BIG_CLUSTERS clusters; replaces the @csigns root 10 row)
 * @rc_rows: rows of the block reference count table (global root 6,
 *	F-WR-046), in key order, one leaf page; NULL for an empty table
 * @rc_n: their number
 * @pc_rows: rows of the parent-child table (global root 4, F-WR-025), in
 *	key order, one leaf page; NULL for an empty table
 * @pc_n: their number
 * @csigns: signs of compression to build (REFS_VOL_SIGN_ROOT10: a row in
 *	global root 10; REFS_VOL_SIGN_COUNT: a nonzero compressed-container
 *	count in both container table roots), F-FEAT-029
 */
/**
 * struct rb_cz - container 4 compressed and compacted (spec 013 T004;
 *	F-FEAT-034 to F-FEAT-037, F-FEAT-048, F-CONT-013, F-CONT-016)
 * @format: the row's compression format (1 LZ4, 2 ZSTD; others refused)
 * @bitmap: container 4's allocation bitmap, one bit per cluster
 * @uph: units per compression header
 * @nranges: compacted ranges the stream is split into (1 to 4), laid out
 *	in container 5 in reverse order
 * @fault: one defect (enum rb_cz_fault)
 * @sum: the unit checksums (enum rb_cz_sum): CRC-32C (the default), none
 *	(as below 3.13, F-FEAT-052) or CRC-64 (F-FEAT-053)
 *
 * The dense data is cut into RB_CZ_UNIT units (the last one short); even
 * units of at least 8 KiB are compressed (an LZ4 block or a ZSTD frame
 * written without a compressor: literals, a run of one byte, five literal
 * bytes), the others stored raw. Every unit has its CRC-32C.
 */
struct rb_cz {
	u16 format;
	u64 bitmap;
	u16 uph;
	u32 nranges;
	int fault;
	int sum;
};

enum rb_cz_sum {
	RB_CZ_SUM_CRC32C,
	RB_CZ_SUM_NONE,
	RB_CZ_SUM_CRC64,
};

#define RB_CZ_UNIT		65536
#define RB_CZ_STREAM_START	210	/* real LCN in container 5 */
#define RB_CZ_STREAM_MAX	42	/* clusters there up to its end */

enum rb_cz_fault {
	RB_CZ_OK,
	RB_CZ_BM_FIRST,		/* the bitmap names another first LCN */
	RB_CZ_BM_MISSING,	/* no type 3 row */
	RB_CZ_HDR_GAP,		/* header 1 does not start where 0 ends */
	RB_CZ_HDR_UNITS,	/* header 0 has more units than per header */
	RB_CZ_HDR_MISSING,	/* header 0 left out */
	RB_CZ_UNIT_ORDER,	/* unit 1's end before unit 0's */
	RB_CZ_UNIT_CSUM,	/* unit 0's checksum wrong */
	RB_CZ_DECODE,		/* unit 0 decodes one byte short */
	RB_CZ_CSUM_TYPE,	/* the row's checksum type 2 */
	RB_CZ_HDR_FLAGS,	/* header 0 without unit checksums */
	RB_CZ_TARGET,		/* range 0 starts in container 4 itself */
	RB_CZ_STREAM_LONG,	/* the last header's stream end past the ranges */
	RB_CZ_BM_TWICE,		/* two type 3 rows (another index too) */
	RB_CZ_BM_INDEX,		/* the type 3 row has index 1 */
	RB_CZ_HDR_TWICE,	/* header 0's row twice */
	RB_CZ_HDR_SHORTVAL,	/* header 0's value cut before its checksums */
	RB_CZ_NO_HDRS,		/* no type 7 rows */
	RB_CZ_HDR_ODDLEN,	/* the last header's length not whole clusters */
	RB_CZ_NFAULTS
};

u8 rb_cz_byte(const struct refs_bparams *bp, const struct rb_cz *z, u64 coff,
	      u32 b);

struct rb_vol_opts {
	u32 nobj;
	u32 per_leaf;
	u32 nobj2;
	bool no_globals;
	bool ns;
	int uc_fault;
	int uc_fault2;
	bool ns_dirs;
	int ns_fault;
	unsigned int csigns;
	u32 cont4_flags;
	u8 cont4_slot;
	const struct rb_cz *cz;
	const struct rb_row *rc_rows;
	u32 rc_n;
	const struct rb_row *pc_rows;
	u32 pc_n;
};

/**
 * struct rb_ext - one extent of a builder stream table (F-REC-063 to
 *	F-REC-067)
 * @vcn: first cluster of the file covered
 * @count: number of clusters
 * @vlcn: virtual LCN of the first cluster (0 for holes markers)
 * @flags: row flags (0x40, 0x50, 0x60, 0xD0, 0x150)
 */
struct rb_ext {
	u64 vcn;
	u32 count;
	u64 vlcn;
	u16 flags;
};

/**
 * struct rb_sum - the summary of a builder stream table (F-REC-057 to
 *	F-REC-062)
 * @size: size in bytes
 * @alloc: allocated size
 * @vdl: valid data length
 * @bytes: bytes actually allocated
 * @flags: summary flags (0x1, and 0x80000000 for sparse files)
 */
struct rb_sum {
	u64 size;
	u64 alloc;
	u64 vdl;
	u64 bytes;
	u32 flags;
};

/* Defects of the namespace builder, all in directory Docs */
#define RB_NS_FAULT_DIR	0x701
enum rb_ns_fault {
	RB_NS_OK,
	RB_NS_NO_OWN,		/* no own record (0x10 row) */
	RB_NS_TWO_OWN,		/* two own records */
	RB_NS_BAD_REC,		/* first file's record has a wrong schema */
	RB_NS_BAD_SUBTYPE,	/* first name row has sub-type 3 */
	RB_NS_NO_LINKROW,	/* the hard-linked file's 0x40 row is missing */
	RB_NS_LINK_ON_34,	/* hard links also on 3.4 layouts */
	RB_NS_CYCLE,		/* Many holds "loop", a reference to the root */
	RB_NS_CASE_DUP,		/* Case: case duplicates on all, no flag */
	RB_NS_CASE_ROOT,	/* README.TXT beside Readme.txt in the root */
	/*
	 * Many: every separator between two names is the next leaf's first
	 * name in capitals, which sorts before it (F-BTREE-061). No defect:
	 * Windows leaves these.
	 */
	RB_NS_SEP_CASE,
	RB_NS_BAD_ORDER,	/* the first two name rows swapped */
	RB_NS_SPOOF,		/* Readme.txt and Docs hold '>' and '/' in the name */
	/*
	 * A file moved into Docs on 3.4 (F-REC-023, F-NS-042): Docs holds
	 * "moved.bin" under 0x20 row RB_NS_MOVED_ROW. No defect: Windows
	 * writes these. MOVED: as Server 2025 on an upgraded 3.4, +0x58 2
	 * (the number of a.txt in Docs), original ID (2, Many). MOVED_2019:
	 * +0x58 is the new number, original ID (3, Many). MOVED_BACK: the
	 * original directory is Docs itself, (2, Docs). ORIG_HALF: +0x60 set,
	 * +0x68 0; ORIG_DIR_ONLY: +0x60 0, +0x68 set: both not moved.
	 */
	RB_NS_MOVED,
	RB_NS_MOVED_2019,
	RB_NS_MOVED_BACK,
	RB_NS_ORIG_HALF,
	RB_NS_ORIG_DIR_ONLY,
	/*
	 * 2.0 strict checker (S5, F-NS-036): root file 4's record keeps
	 * number 3 at +0x58 with no original ID set; NOID: the same, and file
	 * 4 has no 0x20 row
	 */
	RB_NS_NUM_KEPT,
	RB_NS_NUM_KEPT_NOID,
};

/* The moved file of RB_NS_MOVED to RB_NS_ORIG_DIR_ONLY: its number in Docs */
#define RB_NS_MOVED_ROW	5

/* The hard-linked file: three names, record in Docs (3.7 and 3.14) */
#define RB_NS_LINK_FNO	9
#define RB_NS_LINK_DIR	0x701

#define RB_MAX_OBJ		8
/* All objects of a volume, with the namespace objects */
#define RB_MAX_ALLOBJ		(RB_MAX_OBJ + 8)
extern const u64 rb_obj_ids[RB_MAX_OBJ];

void rb_obj_key(u8 *key, u64 id);
u64 rb_tree_val(u64 id);
int rb_tree_build(u8 *vol, const struct rb_tree_args *a, u8 *root_ref,
		  u32 *npages);
u32 rb_obj_schema(u64 id);
bool rb_obj_has_payload(u64 id);
u8 *rb_volume_ex(const struct refs_bparams *bp, const struct rb_vol_opts *o);
int rb_volume_ex_dev(const struct refs_bparams *bp,
		     const struct rb_vol_opts *o, struct refs_dev **out);
int rb_tree(u8 *vol, const struct refs_bparams *bp, u64 first_lcn,
	    u64 table_id, u32 schema, const u64 *ids, u32 n, u32 per_leaf,
	    u32 per_inner, int fault, u8 *root_ref, u32 *npages);

/*
 * Records: value length written by rb_record() (index root, standard
 * information, empty index header)
 */
#define RB_REC_LEN	(REFS_REC_IHDR_OFF + REFS_IHDR_SIZE)

u32 rb_rec_schema(const struct refs_bparams *bp, bool dir);
void rb_record(u8 *val, const struct refs_bparams *bp, bool dir,
	       const struct refs_record *src);

/* Upcase tables (F-NS-023) */
#define RB_UC_BYTES	131072
#define RB_UC_ROWS	(2 + (RB_UC_BYTES + 340) / 341)

enum rb_uc_fault {
	RB_UC_OK,
	RB_UC_GAP,	/* keys jump from 6 to 8 */
	RB_UC_TEXT,	/* row 0 holds another text */
	RB_UC_COUNT,	/* row 1 holds another count */
	RB_UC_SHORT,	/* the second piece one byte short */
	RB_UC_EXTRA,	/* one piece too many */
	/* contents against F-NS-040 (review finding 19) */
	RB_UC_ASCII,	/* '.' maps to 'A' */
	RB_UC_SURR,	/* 0xD800 maps to 0xD801 */
	RB_UC_IDEM,	/* 0xE0 maps to 0xE1, which maps to 0xC1 */
	RB_UC_THREE,	/* 0xE1 maps to 0xC0: 0xC0, 0xE0, 0xE1 fold together */
	RB_UC_TO_ASCII,	/* 0x2024 maps to '.' (review N3) */
};

u32 rb_nconts(const struct refs_bparams *bp);
int rb_tree_rows(u8 *vol, const struct rb_tree_args *a,
		 const struct rb_row *rows, u32 n, u8 *root_ref, u32 *npages);
void rb_upcase_map(u16 *map);
bool rb_case_pair(u32 n, u16 *low, u16 *up);
u32 rb_upcase_rows(u8 *keys, struct rb_row *rows, const u8 *tab, u8 *cnt,
		   int fault, u32 piece);

/* Namespace content (spec 004) */
#define RB_NS_NAME_MAX	120
#define RB_NS_MANY	100
#define RB_NS_MAX	(32 + RB_NS_MANY)
#define RB_NS_KEY_MAX	(4 + 2 * RB_NS_NAME_MAX)
#define RB_NS_VAL_MAX	(12 + 2 * RB_NS_NAME_MAX + RB_REC_LEN)

/**
 * struct rb_nsent - one name of a synthetic namespace
 * @parent: object ID of the directory that holds the name
 * @name: UTF-16 code units
 * @len: number of code units
 * @file_number: file number (files), 0 for subdirectories
 * @subdir: object ID of the subdirectory, 0 for files
 * @attr: stored attributes of the file record
 * @link_dir: for a name of a hard-linked file, the directory whose 0x40
 *	row holds its record (F-NS-019); 0 otherwise
 * @row_number: the number of its 0x20 row (F-NS-042) when not
 *	@file_number (a moved file), else 0
 * @orig_number: record +0x60, the original file number (F-REC-023)
 * @orig_dir: record +0x68, the original directory (F-REC-023)
 */
struct rb_nsent {
	u64 parent;
	u16 name[RB_NS_NAME_MAX];
	u16 len;
	u64 file_number;
	u64 subdir;
	u32 attr;
	u64 link_dir;
	u64 row_number;
	u64 orig_number;
	u64 orig_dir;
};

#define RB_NS_NDIRS	5
extern const u64 rb_ns_dirs[RB_NS_NDIRS];
bool rb_ns_is_dir(u64 id);

u32 rb_ns_entries(struct rb_nsent *out, const struct refs_bparams *bp,
		  int fault);
void rb_ns_record_info(const struct rb_nsent *e, struct refs_record *r);

/* ReFS 1.x volumes (spec 016 T007, refs_build_v1x.c) */
#define RB_V1X_BLOCKS	4096	/* 64 MiB: the smallest rounded count */
#define RB_V1X_REC_LEN	1040	/* a record (F-V1X-046) */
enum rb_v1x_fault {
	RB_V1X_OK,
	RB_V1X_BAD_SUPB0,	/* primary superblock damaged: a backup */
	RB_V1X_BAD_CKPT_NEW,	/* the newer checkpoint damaged: the older */
	RB_V1X_BAD_OBJTAB,	/* object table page damaged: refused */
	RB_V1X_BAD_DATA_CSUM,	/* a block of integrity.bin damaged: EIO */
	RB_V1X_BAD_DIRPAGE,	/* the page of Docs damaged: Docs refused */
	RB_V1X_UNCLEAN,		/* no checkpoint payload: reported */
	RB_V1X_MORE,		/* no fault: more kinds of objects */
	RB_V1X_RARE,		/* the same and what is seldom left behind */
	RB_V1X_OLD_FOLDER,	/* no fault: a file's page has another folder's ID */
	RB_V1X_JOURNAL,		/* no fault: a change journal of 32 MiB */
	RB_V1X_JOURNAL_VDL,	/* its valid data length is short: refused */
	RB_V1X_JOURNAL_MAX,	/* its 0xF0 has another maximum: refused */
	RB_V1X_NFAULTS
};

void rb_v1x_geom(struct refs_vbr *v, u8 minor, u64 blocks);
u8 rb_v1x_data_byte(u64 block, u32 off);
u32 rb_v1x_record(u8 *v, u64 fno);
u8 *rb_v1x_volume(u8 minor, int fault, u64 *bytes);
u8 *rb_v1x_volume_of(u8 minor, int fault, u32 ranges, u64 *bytes);
void rb_v1x_to_4kn(u8 *vol, u64 bytes);

#endif /* REFS_TEST_BUILD_H */
