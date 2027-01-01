/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wmodel.h - the model harness of the B+ tree writer (spec 032 part
 * F, T040 to T042), shared by the model test and the fuzzer: a tree in a
 * page store in memory (struct refs_wtree_ops), an in-memory sorted model
 * of its rows, and the checks that compare the two after every operation.
 *
 * The store hands out page places and writes pages at once; a place freed
 * by an edit becomes usable again only at the next commit of the store,
 * so the committed tree stays readable until then, as with the
 * transaction of spec 030. An abort gives back every place taken since the
 * commit and takes back every place freed since then. Failures can be
 * injected: the allocator refuses the k-th take, the device fails the
 * k-th write. Test code only; the keys and values are invented.
 */
#ifndef REFS_TEST_WMODEL_H
#define REFS_TEST_WMODEL_H

#include "refs_btree.h"
#include "refs_wtree.h"
#include "tests/refs_build.h"

/* First cluster of the page store */
#define WM_FIRST	8
/* Largest name of the name keys, in UTF-16 units */
#define WM_NAME_MAX	250

/**
 * enum wm_kind - the kind of table a tree under test is
 * @WM_KIND_OBJ: object keys, schema 0x140
 * @WM_KIND_NAME: directory names, schema 0x130
 * @WM_KIND_STREAM: a stream table, 16-byte keys of a start VCN, schema 0x1A0
 * @WM_KIND_KEYED: keys that start the value (F-BTREE-066), schema 0xE080
 * @WM_KIND_RANGE: an allocator table, keys (first block, blocks), schema
 *	0xE010: row @id is the 8 blocks at 8 * @id (24 when it is
 *	@long_id), and every separator is checked
 */
enum wm_kind {
	WM_KIND_OBJ,
	WM_KIND_NAME,
	WM_KIND_STREAM,
	WM_KIND_KEYED,
	WM_KIND_RANGE,
};

/**
 * struct wm_row - one row of the model
 * @id: the key's number; keys sort as their numbers
 * @plen: payload length of the value
 * @gen: generation, changed by every update
 */
struct wm_row {
	u64 id;
	u32 plen;
	u8 gen;
};

/**
 * struct wm - a tree under test
 * @v: geometry of the volume
 * @dev: the memory device the pages go to
 * @own_dev: @dev is released by wm_close()
 * @pc: page context of the reader (no callback)
 * @pcs: the same with the walk callback of the checks
 * @cpp: clusters per page
 * @nslots: page places of the store
 * @next: first place never handed out
 * @used: one byte per place: part of the current tree
 * @fresh: one byte per place: taken since the last commit
 * @refused: one byte per place: the reader refused it when the writer
 *	loaded it (the fuzzer's corrupted pages)
 * @freel: places that can be handed out again
 * @nfree: their number
 * @pend: places freed since the last commit
 * @npend: their number
 * @inuse: places in use
 * @ntake: takes so far
 * @nwrite: page writes so far
 * @fail_take: the take with this number fails with -ENOSPC (0 = never)
 * @fail_write: the write with this number fails with -EIO (0 = never)
 * @edited_refused: put or free was called on a refused page
 * @store_err: the error the store returned in the current edit, 0 if none
 * @lax: any return of an edit is accepted (corrupted pages)
 * @bad_ret: edits whose return the model did not expect
 * @last_bad: the last such return
 * @clock: page clock of the pages written
 * @names: the keys are directory names (schema 0x130), else see @kind
 * @kind: see enum wm_kind
 * @long_id: WM_KIND_RANGE: the row that is 24 blocks long (0: none)
 * @old_seps: WM_KIND_RANGE: the separators may be the old, wrong ones
 * @root16: index root +0x16 every root of the tree must carry
 * @namelen: length of the names in UTF-16 units
 * @schema: schema of the table
 * @tsa_len: length of its table-specific area
 * @upcase: upcase table of the names
 * @cmp: key order
 * @cmp_ctx: passed to @cmp
 * @t: the reader's view; its root is @croot
 * @wt: the writer's handle
 * @pol: the version's policy
 * @croot: the root of the committed tree
 * @m: the model of the current tree
 * @nm: its rows
 * @cm: the model of the committed tree
 * @ncm: its rows
 * @capm: room in @m and @cm
 * @vbuf: a value buffer
 * @seen: one byte per place: reached by the last walk
 * @walk_pages: pages of the last walk
 * @walk_dup: places reached twice
 * @walk_bad: pages outside the store, or not in use
 * @empties: empty leaves below the root in the last walk
 * @max_levels: most levels a walk has seen since wm_open()
 * @max_pages: most pages a walk has seen since wm_open()
 * @nops: operations so far
 * @emb: the root of the tree is embedded in a row value (wm_open_emb()):
 *	@croot is not used, the committed value is @cemb
 * @cemb: the committed embedded value (REFS_WBULK_EMB_MAX bytes of room)
 * @cemb_len: its length
 */
struct wm {
	struct refs_vbr v;
	struct refs_dev *dev;
	bool own_dev;
	struct refs_pctx pc;
	struct refs_pctx pcs;
	u32 cpp;
	u32 nslots;
	u32 next;
	u8 *used;
	u8 *fresh;
	u8 *refused;
	u32 *freel;
	u32 nfree;
	u32 *pend;
	u32 npend;
	u32 inuse;
	u32 ntake;
	u32 nwrite;
	u32 fail_take;
	u32 fail_write;
	bool edited_refused;
	int store_err;
	bool lax;
	u32 bad_ret;
	int last_bad;
	u64 clock;
	bool names;
	enum wm_kind kind;
	u64 long_id;
	bool old_seps;
	u16 root16;
	u32 namelen;
	u32 schema;
	u32 tsa_len;
	u16 *upcase;
	refs_key_cmp cmp;
	const void *cmp_ctx;
	struct refs_tree t;
	struct refs_wtree wt;
	struct refs_wpolicy pol;
	struct refs_pageref croot;
	struct wm_row *m;
	u32 nm;
	struct wm_row *cm;
	u32 ncm;
	u32 capm;
	u8 *vbuf;
	u8 *seen;
	u32 walk_pages;
	u32 walk_dup;
	u32 walk_bad;
	u32 empties;
	u32 max_levels;
	u32 max_pages;
	u64 nops;
	bool emb;
	u8 *cemb;
	u32 cemb_len;
};

int wm_open(struct wm *h, const struct refs_bparams *bp, struct refs_dev *dev,
	    bool names, u32 namelen, u32 capm, bool cache);
int wm_open_kind(struct wm *h, const struct refs_bparams *bp,
		 struct refs_dev *dev, enum wm_kind kind, u32 namelen, u32 capm,
		 bool cache, u16 root16);
int wm_open_emb(struct wm *h, const struct refs_bparams *bp,
		struct refs_dev *dev, u32 capm);
void wm_close(struct wm *h);
int wm_bulk(struct wm *h, const u64 *ids, u32 n, u32 plen, u8 fill_pct);
u32 wm_plen_max(const struct wm *h);
u16 wm_key(const struct wm *h, u64 id, u8 *k);
u32 wm_val(const struct wm *h, u64 id, u8 gen, u32 plen, u8 *buf);
u32 wm_find(const struct wm *h, u64 id, bool *found);
int wm_insert(struct wm *h, u64 id, u8 gen, u32 plen);
int wm_update(struct wm *h, u64 id, u8 gen, u32 plen);
int wm_delete(struct wm *h, u64 id);
void wm_commit(struct wm *h);
int wm_old_seps(struct wm *h, u64 *ids, u32 max, u32 *n);
int wm_abort(struct wm *h);
int wm_check(struct wm *h, const char **why);
int wm_check_refused(struct wm *h, const char **why);
int wm_check_committed(struct wm *h, const char **why);
int wm_check_failed(struct wm *h, int ret, const char **why);

#endif /* REFS_TEST_WMODEL_H */
