/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wchk.h - test-only helpers of the B+ tree writer tests (spec 032):
 * the structure checks of F-BTREE-062 on one page and on a tree, and a
 * small synthetic volume on which hand-built pages are placed and read
 * back by the reader. Built only into the test objects.
 */
#ifndef REFS_TEST_WCHK_H
#define REFS_TEST_WCHK_H

#include <kunit/test.h>

#include "../refs_ckpt.h"
#include "../refs_wnode.h"
#include "refs_build.h"
#include "refs_overlay.h"

/* What refs_wchk_page() checks besides the structure of F-BTREE-062 */
#define WCHK_PLAIN	0x1	/* a plain node: 0xFFFF high bits, base key 0, no 0x08 */
#define WCHK_PROP2	0x2	/* node flag 0x04 exactly for the schemas of F-WR-077 */
#define WCHK_FORMS	0x4	/* row offsets and sizes as F-BTREE-066, F-BTREE-067 */
#define WCHK_WRITER	(WCHK_PLAIN | WCHK_PROP2 | WCHK_FORMS)

int refs_wchk_page(const struct refs_page *pg, const struct refs_vbr *v,
		   u32 schema, unsigned int flags, refs_key_cmp cmp,
		   const void *cmp_ctx, const char **why);
int refs_wchk_tree(const struct refs_tree *t, unsigned int flags, u32 *pages,
		   const char **why);

/**
 * struct wvol - a synthetic volume the tests place pages on
 * @ov: the overlay device over the builder volume
 * @v: geometry
 * @sb: superblock
 * @ck: checkpoint
 * @pc: page context for the readers
 * @bp: the builder layout
 */
struct wvol {
	struct refs_dev *ov;
	struct refs_vbr v;
	struct refs_supb sb;
	struct refs_ckpt ck;
	struct refs_pctx pc;
	const struct refs_bparams *bp;
};

void wvol_open(struct kunit *test, const struct refs_bparams *bp,
	       struct wvol *w);
void wvol_close(struct wvol *w);
/* First real LCN of the first page the tests place, one page per slot */
u64 wvol_lcn(const struct wvol *w, u32 slot);
void wvol_put(struct kunit *test, struct wvol *w, const struct refs_wnode *n,
	      u32 slot, const u64 *pages_below, const u64 *tree_rows,
	      struct refs_pageref *ref);
void wvol_tree(const struct wvol *w, u64 table_id, refs_key_cmp cmp,
	       const struct refs_pageref *root, struct refs_tree *t);

#endif /* REFS_TEST_WCHK_H */
