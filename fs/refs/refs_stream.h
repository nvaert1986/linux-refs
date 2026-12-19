/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_stream.h - reading file data: the unnamed data stream, named streams
 * and snapshots (spec 005 FR-020 to FR-073).
 */
#ifndef REFS_STREAM_H
#define REFS_STREAM_H

#include "refs_attr.h"

enum refs_stream_kind {
	REFS_S_DATA,		/* the unnamed data stream (live data) */
	REFS_S_NAMED,		/* a named stream (F-STRM-002) */
	REFS_S_SNAPSHOT,	/* a stream snapshot (F-FEAT-016) */
	/*
	 * The unnamed data stream of the change journal (userspace, spec
	 * 027): its standard information holds no sizes (F-USN-001), so they
	 * are not compared
	 */
	REFS_S_JOURNAL,
	/*
	 * The unnamed data stream without comparing the standard
	 * information's sizes (userspace, the strict checker of spec 029
	 * compares them itself and reports each difference)
	 */
	REFS_S_DATA_RAW,
	/*
	 * The extents of the unnamed data stream or of a named stream, as
	 * REFS_S_DATA_RAW and REFS_S_NAMED, for the writer's delete (spec
	 * 054): the EFS stream marks of an encrypted file (summary flag
	 * 0x40000000, extent rows 0x850, F-FEAT-039; 0x8D0 in an integrity
	 * folder, F-FEAT-072 F-3) are accepted without a decryptor, and
	 * refs_stream_read() refuses such a stream: its bytes are never read
	 */
	REFS_S_DATA_EXT,
	REFS_S_NAMED_EXT,
};

/**
 * struct refs_stream_info - what refs_stream_stat() reports
 * @size: size in bytes
 * @alloc_size: allocated size
 * @vdl: valid data length
 * @resident: the data is held in the record
 * @sparse: the summary's sparse flag (F-REC-057)
 * @bytes: the bytes actually allocated (F-REC-062)
 * @checksummed: some extent carries data checksums (F-FEAT-003)
 * @layers: delta layers read for it (1 without snapshots)
 */
struct refs_stream_info {
	u64 size;
	u64 alloc_size;
	u64 vdl;
	bool resident;
	bool sparse;
	u64 bytes;
	bool checksummed;
	u32 layers;
};

/**
 * struct refs_stream_ent - one named stream or snapshot (FR-071)
 * @name: its name, UTF-16LE as stored; valid only during the callback
 * @name_len: length in code units
 * @snapshot: a stream snapshot (F-FEAT-016), not a named stream
 * @resident: the data is held in the record
 * @size: size in bytes
 * @snap_elem: the snapshot's layer
 * @snap_time: the snapshot's FILETIME
 * @efs: a named stream of an encrypted file (reference 0x50000000,
 *	F-FEAT-072 F-5); its data is refused, its extents open with
 *	REFS_S_NAMED_EXT
 */
struct refs_stream_ent {
	const u8 *name;
	u16 name_len;
	bool snapshot;
	bool resident;
	u64 size;
	u64 snap_elem;
	u64 snap_time;
	bool efs;
};

typedef int (*refs_stream_fn)(void *ctx, const struct refs_stream_ent *se);

/*
 * One extent row of a stream table (spec 029): @layer is the index in the
 * stream's layer set, @vlcn the row's (virtual) LCN, @flags its flags
 */
typedef int (*refs_extent_fn)(void *ctx, u32 layer, u64 vcn, u32 count,
			      u64 vlcn, u16 flags);
/**
 * struct refs_extent - the piece of a stream that holds a byte offset
 * @len: bytes from the offset in one piece (cut where the clusters stop
 *	being contiguous on the disk)
 * @vlcn: virtual LCN of the offset's cluster; U64_MAX when resident or
 *	not mapped
 * @lcn: real LCN of that cluster (the block on ReFS 1.x); U64_MAX when
 *	resident, compressed or not mapped
 * @phys: byte address of the offset on the device; U64_MAX as @lcn
 * @mapped: written data (false: a hole or an unwritten range, zeros)
 * @resident: the data is in the record
 * @compressed: the data is in a compressed container (spec 013)
 * @csum: the data carries checksums that a read verifies
 */
struct refs_extent {
	u64 len;
	u64 vlcn;
	u64 lcn;
	u64 phys;
	bool mapped;
	bool resident;
	bool compressed;
	bool csum;
};

/**
 * struct refs_markers - compressed and shared bytes of a stream (spec 090)
 * @compressed: bytes in compressed containers
 * @shared: bytes in clusters that other files name too (whole clusters)
 * @shared_known: @shared is counted (asked for, and the volume version
 *	allows it)
 */
struct refs_markers {
	u64 compressed;
	u64 shared;
	bool shared_known;
};

struct refs_stream;

int refs_stream_open_rec(struct refs_volume *vol,
			 const struct refs_recval *rv,
			 enum refs_stream_kind kind, const u8 *name,
			 u16 name_len, struct refs_stream **out);
int refs_stream_open(struct refs_ns *ns, const struct refs_entry *e,
		     enum refs_stream_kind kind, const u8 *name, u16 name_len,
		     struct refs_stream **out);
void refs_stream_close(struct refs_stream *s);
int refs_stream_read_v1x_table(struct refs_volume *vol, u64 holder,
			       const u8 *val, u32 vlen, void *buf, u32 len);
void refs_stream_stat(const struct refs_stream *s,
		      struct refs_stream_info *info);
int refs_stream_read(struct refs_stream *s, u64 off, void *buf, u32 len,
		     u32 *done);
int refs_stream_map(struct refs_stream *s, u64 off, u64 *start, u64 *len,
		    bool *mapped);
int refs_stream_map_lcn(struct refs_stream *s, u64 off, u64 *len,
			bool *mapped, u64 *lcn, bool *csum);
int refs_stream_extents(struct refs_stream *s, refs_extent_fn fn, void *ctx);
int refs_stream_rows(struct refs_stream *s, refs_row_fn fn, void *ctx);
int refs_stream_rows_info(struct refs_stream *s, refs_row_fn fn, void *ctx,
			  struct refs_tree_info *info);
u32 refs_stream_layers(const struct refs_stream *s);
int refs_stream_layer(const struct refs_stream *s, u32 i, u64 *elem,
		      u64 *parent, const u8 **val, u32 *len);
int refs_stream_layer_rows(struct refs_stream *s, u32 i, refs_row_fn fn,
			   void *ctx, struct refs_tree_info *info);
int refs_stream_extent(struct refs_stream *s, u64 off, struct refs_extent *x);
void refs_stream_markers_init(const struct refs_stream *s,
			      struct refs_markers *m, bool shared);
int refs_stream_markers(struct refs_stream *s, struct refs_markers *m);
int refs_stream_markers_step(struct refs_stream *s, struct refs_markers *m,
			     u64 *off, u32 max_runs);
int refs_stream_list_rec(struct refs_volume *vol, const struct refs_recval *rv,
			 refs_stream_fn fn, void *ctx);
int refs_stream_list(struct refs_ns *ns, const struct refs_entry *e,
		     refs_stream_fn fn, void *ctx);

#endif /* REFS_STREAM_H */
