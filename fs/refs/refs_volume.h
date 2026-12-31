/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_volume.h - an open ReFS volume: the only interface later features
 * use (spec 003 plan "Opening a volume").
 */
#ifndef REFS_VOLUME_H
#define REFS_VOLUME_H

#include "refs_btree.h"
#include "refs_ckpt.h"
#include "refs_compress.h"
#include "refs_cont.h"

struct refs_efs_ops;

/**
 * struct refs_open_opts - options for refs_volume_open()
 * @force_version: accept a 3.x version outside 3.1 to 3.14 (logged)
 * @nocsum: do not compare data checksums (integrity streams) for
 *	recovery; metadata checksums stay on (spec 009 clarification 3)
 * @unverified: compressed forms to read on driver facts only
 *	(REFS_CZ_ALLOW_OPTIN bits, from refs_cz_unverified(); logged)
 * @pcache: the verified-page cache to use instead of the environment's
 *	default (refs_pcache_default()), or NULL
 * @pcache_bytes: its size per volume; 0 with @pcache set: no cache
 * @older_ckpt: read the volume as of its older checkpoint (release 1.5
 *	F1, F-CKPT-049; ReFS 3.1 to 3.4, 3.7, 3.14; the tools only)
 * @copies: the views of the mirror's copies (copy=, spec 056), or NULL
 * @again: the writer opens its own volume after a commit: not shut down
 *	cleanly is what it is until the unmount, no warning
 */
struct refs_open_opts {
	bool force_version;
	bool nocsum;
	bool older_ckpt;
	bool again;
	unsigned int unverified;
	const struct refs_pcache_ops *pcache;
	u64 pcache_bytes;
	struct refs_copies *copies;
};

/**
 * struct refs_volume - an open volume
 * @dev: the device (not owned; must outlive the volume)
 * @vbr: VBR values and geometry
 * @sb: the superblock copy in use
 * @ck: the checkpoint copy in use
 * @pc: what page reading needs
 * @cmap: the container table
 * @cont_copy: 0 when root 7 was used, 1 for root 8
 * @objtab: the object table and its second copy (roots 0 and 5)
 * @compress_signs: signs of compression found at open (F-FEAT-029):
 *	REFS_VOL_SIGN_ROOT10, REFS_VOL_SIGN_COUNT; logged, never fatal
 * @nocsum: data checksums are not compared (refs_open_opts)
 * @cz_allow: compressed forms the facts do not verify yet, read anyway
 *	(REFS_CZ_ALLOW_*; REFS_CZ_ALLOW_DEFAULT at open, tests turn more on)
 * @cz: compression state, loaded on first use (refs_compress.c)
 * @efs: decryptor for EFS files (spec 017), set by userspace tools after
 *	open; NULL (always in the kernel): encrypted files are refused
 */
struct refs_volume {
	struct refs_dev *dev;
	struct refs_vbr vbr;
	struct refs_supb sb;
	struct refs_ckpt ck;
	struct refs_pctx pc;
	struct refs_cmap cmap;
	int cont_copy;
	struct refs_tree_pair objtab;
	unsigned int compress_signs;
	bool nocsum;
	unsigned int cz_allow;
	struct refs_cz *cz;
	const struct refs_efs_ops *efs;
};

#define REFS_VOL_SIGN_ROOT10	0x1	/* global root 10 holds rows */
#define REFS_VOL_SIGN_COUNT	0x2	/* compressed-container count != 0 */

int refs_volume_open(struct refs_dev *dev, const struct refs_open_opts *opts,
		     struct refs_volume **out);
void refs_volume_close(struct refs_volume *vol);

#endif /* REFS_VOLUME_H */
