/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_mlog_build.h - test-only builder of redo log entries (spec 041
 * T015): invented records, batches and entries in the form of F-LOG-003
 * to F-LOG-005 and F-LOG-008, for the synthetic replay tests and the fuzz
 * seeds. Never part of a shipped binary.
 */
#ifndef REFS_TEST_MLOG_BUILD_H
#define REFS_TEST_MLOG_BUILD_H

#include "../refs_mlog.h"

/**
 * struct rmb_elt - one table path element (F-LOG-005)
 * @holder: schema of the table holding the row
 * @schema: schema of the table the row is
 * @key: the row's key
 * @klen: its length
 */
struct rmb_elt {
	u32 holder;
	u32 schema;
	const void *key;
	u32 klen;
};

/**
 * struct rmb_val - one value of a record
 * @p: its bytes
 * @len: their number
 */
struct rmb_val {
	const void *p;
	u32 len;
};

/**
 * struct rmb_rec - one redo record (F-LOG-004)
 * @op: operation code
 * @flags: record flags (+0x2C)
 * @clock: volume clock (+0x18)
 * @aclock: allocator clock (+0x20)
 * @path: path elements
 * @npath: their number
 * @val: values
 * @nval: their number
 */
struct rmb_rec {
	u32 op;
	u32 flags;
	u64 clock;
	u64 aclock;
	const struct rmb_elt *path;
	u32 npath;
	const struct rmb_val *val;
	u32 nval;
};

/**
 * struct rmb_log - what an entry needs of its log
 * @guid: the log GUID
 * @volsig: the volume signature
 * @generation: the entry header generation
 * @poff: record payload offset (0x38, or 0x40 on 3.14)
 * @form: record header form (+0x34: 0, or 1 on 3.14)
 */
struct rmb_log {
	u8 guid[16];
	u32 volsig;
	u32 generation;
	u32 poff;
	u32 form;
};

int rmb_record(u8 *out, u32 room, const struct rmb_rec *r);
int rmb_batch(u8 *out, u32 room, const struct rmb_rec *recs, u32 n);
int rmb_entry(u8 *blk, const struct rmb_log *l, u64 lsn, u64 prev,
	      const u8 *payload, u32 plen);
void rmb_log_from(struct rmb_log *l, const struct refs_mlog *log);
void rmb_obj_key(u8 *key, u64 id);

#endif /* REFS_TEST_MLOG_BUILD_H */
