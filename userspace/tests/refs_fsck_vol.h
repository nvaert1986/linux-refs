/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_fsck_vol.h - complete fresh volumes with one thing damaged, for the
 * tests of fsck.refs (spec 058): made by mkfs.refs, one page edited, its
 * digest put right in both checkpoints, so only the edit is wrong.
 */
#ifndef REFS_FSCK_VOL_H
#define REFS_FSCK_VOL_H

#include <kunit/test.h>

#include "refs_btree.h"
#include "refs_strict.h"
#include "refs_volume.h"

/**
 * struct refs_fvol - one volume in a temporary file
 * @path: the file
 * @dev: the file, writable
 * @vol: the open volume; fvol_reopen() after a change
 */
struct refs_fvol {
	char path[64];
	struct refs_dev *dev;
	struct refs_volume *vol;
};

void fvol_make(struct kunit *test, struct refs_fvol *f, const char *ver);
void fvol_reopen(struct kunit *test, struct refs_fvol *f);
void fvol_free(struct refs_fvol *f);
u8 *fvol_root(struct kunit *test, struct refs_fvol *f, unsigned int root);
void fvol_put_root(struct kunit *test, struct refs_fvol *f, unsigned int root,
		   const u8 *page, bool seal);
u8 *fvol_row(struct kunit *test, struct refs_fvol *f, unsigned int root,
	     u8 *page, bool (*want)(const struct refs_row *row), u32 *len);
void fvol_strict(struct kunit *test, struct refs_fvol *f,
		 struct refs_strict_report *r);

#endif /* REFS_FSCK_VOL_H */
