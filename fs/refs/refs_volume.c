// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_volume.c - opening a volume (spec 003 FR-010 to FR-070, plan
 * "Opening a volume"): VBR, superblock, checkpoint, container table and
 * the object table root, each step failing the open with its own error.
 * Nothing after the VBR is read when the device is not ReFS.
 */
#include "refs_le.h"
#include "refs_util.h"
#include "refs_volume.h"
#include "refs_mlog.h"
#include "refs_copy.h"

/*
 * A checkpoint can carry the clean mark and still have log entries after its
 * position: Server 2025 left a volume so when it could not write its last
 * checkpoint. Windows goes by the position and replays them (F-WR-142), so
 * the volume counts as not shut down cleanly here too. Not for the older
 * checkpoint, which has the newer one's entries after it, nor for the
 * writer's own reopens. A log that cannot be read does not stop the open:
 * refs_wgate_unclean() asks again before anything is written.
 */
static int log_left(struct refs_volume *vol, const struct refs_open_opts *opts)
{
	u32 n;
	int ret;

	if (vol->vbr.v1x || vol->ck.unclean ||
	    (opts && (opts->again || opts->older_ckpt)))
		return 0;
	ret = refs_mlog_pending(vol, &n);
	if (!ret && n) {
		vol->ck.unclean = true;
		refs_warn("the volume is marked clean, but its redo log holds %u entries Windows has not finished",
			  n);
	}
	return ret == -ENOMEM ? ret : 0;
}

/* Check the object table root of one copy (schema, F-CKPT-029) */
static int check_objtab_root(struct refs_volume *vol, int copy)
{
	const struct refs_tree *t = &vol->objtab.t[copy];
	struct refs_page *pg;
	int ret;

	ret = refs_page_read(&vol->pc, &vol->cmap, t->root, t->table_id,
			     REFS_PAGE_ROOT,			     &pg);
	if (ret)
		return ret;
	if (pg->schema != REFS_SCHEMA_OBJECT) {
		refs_err("object table 0x%llx has schema 0x%x",
			 (unsigned long long)t->table_id, pg->schema);
		ret = -REFS_EFSCORRUPTED;
	}
	refs_page_put(pg);
	return ret;
}

static void init_objtab(struct refs_volume *vol)
{
	static const u64 tid[2] = { REFS_TID_OBJECT, REFS_TID_OBJECT2 };
	static const int root[2] = { REFS_ROOT_OBJECT, REFS_ROOT_OBJECT2 };
	int i;

	for (i = 0; i < 2; i++) {
		struct refs_tree *t = &vol->objtab.t[i];

		t->pc = &vol->pc;
		t->cmap = &vol->cmap;
		t->root = &vol->ck.roots[root[i]];
		t->table_id = tid[i];
		t->cmp = refs_cmp_obj_key;
		/* 1.x: one object table, root 0, by block number (F-V1X-010) */
		if (vol->vbr.v1x) {
			t->cmap = NULL;
			t->root = &vol->ck.roots[REFS_V1X_ROOT_OBJ];
			t->table_id = REFS_TID_OBJECT;
		}
	}
	vol->objtab.first_bad = false;
}

static int any_row(void *ctx, const struct refs_row *row)
{
	*(bool *)ctx = true;
	return REFS_ITER_STOP;
}

/*
 * Signs that the volume holds compressed containers (F-FEAT-029, D): rows
 * in global root 10, or a nonzero count of compressed containers in the
 * container table root's table-specific area (index root +0x28). Only
 * logged, as information: compressed containers are read through
 * refs_compress.c (spec 013).
 * A table that cannot be read here is left to the code that needs it.
 */
static void compression_signs(struct refs_volume *vol)
{
	const struct refs_global_root *g =
		&refs_global_roots[REFS_ROOT_COMPRESSION];
	struct refs_tree t = { .pc = &vol->pc, .cmap = &vol->cmap,
			       .root = &vol->ck.roots[REFS_ROOT_COMPRESSION],
			       .table_id = g->table_id };
	int r = vol->cont_copy ? REFS_ROOT_CONTAINER2 : REFS_ROOT_CONTAINER;
	struct refs_page *pg;
	struct refs_iroot ir;
	bool rows = false;

	if (!refs_tree_iter(&t, any_row, &rows, NULL) && rows)
		vol->compress_signs |= REFS_VOL_SIGN_ROOT10;
	if (!refs_page_read(&vol->pc, NULL, &vol->ck.roots[r],
			    refs_global_roots[r].table_id, REFS_PAGE_ROOT, &pg)) {
		const u8 *irp = pg->data + REFS_HDR_SIZE;

		if (!refs_iroot_parse(irp, pg->size - REFS_HDR_SIZE, &ir) &&
		    ir.ihdr_off >= REFS_IROOT_MIN_FIXED +
				   REFS_CONT_AREA_COMPRESSED_OFF + 8 &&
		    refs_le64(irp + REFS_IROOT_MIN_FIXED +
			      REFS_CONT_AREA_COMPRESSED_OFF))
			vol->compress_signs |= REFS_VOL_SIGN_COUNT;
		refs_page_put(pg);
	}
	if (vol->compress_signs)
		refs_info("volume holds compressed containers (signs 0x%x)",
			  vol->compress_signs);
}

/*
 * The verified-page cache (spec 012): the caller's (the kernel driver's,
 * with its size), else the environment's; none when it is off or cannot
 * be made (the volume works without)
 */
static void open_pcache(struct refs_volume *vol,
			const struct refs_open_opts *opts)
{
	u64 bytes;
	const struct refs_pcache_ops *ops;

	if (opts && opts->pcache) {
		ops = opts->pcache;
		bytes = opts->pcache_bytes;
	} else {
		ops = refs_pcache_default(&bytes);
	}

	if (ops && bytes)
		vol->pc.cache = ops->create(bytes);
	if (vol->pc.cache)
		vol->pc.cops = ops;
}

/**
 * refs_volume_open() - open a ReFS volume read-only
 * @dev: the volume device; must stay valid until refs_volume_close()
 * @opts: options, or NULL for the defaults
 * @out: the volume
 *
 * Return: 0; -EINVAL when the device is not ReFS; -EOPNOTSUPP for a
 * version, geometry or layout this driver does not support; another
 * negative errno for damaged metadata or I/O errors.
 */
int refs_volume_open(struct refs_dev *dev, const struct refs_open_opts *opts,
		     struct refs_volume **out)
{
	struct refs_volume *vol;
	u8 *sector;
	int ret;

	if (!dev || !out || dev->size < REFS_VBR_SECTOR_SIZE)
		return -EINVAL;
	vol = refs_zalloc(sizeof(*vol));
	sector = refs_zalloc(REFS_VBR_SECTOR_SIZE);
	if (!vol || !sector) {
		refs_free(vol);
		refs_free(sector);
		return -ENOMEM;
	}
	vol->dev = dev;
	vol->nocsum = opts && opts->nocsum;
	vol->cz_allow = REFS_CZ_ALLOW_DEFAULT |
			(opts ? opts->unverified & REFS_CZ_ALLOW_OPTIN : 0);

	/* 1. VBR (FR-010 to FR-013) */
	ret = refs_dev_read(dev, 0, sector, REFS_VBR_SECTOR_SIZE);
	if (!ret)
		ret = refs_vbr_parse(sector, REFS_VBR_SECTOR_SIZE, dev->size,
				     opts && opts->force_version, &vol->vbr);
	refs_free(sector);
	if (ret)
		goto fail;
	/* 2. superblock (FR-020, FR-021), 3. checkpoint (FR-030 to FR-032) */
	ret = refs_supb_read(dev, &vol->vbr, &vol->sb);
	if (!ret && opts && opts->older_ckpt &&
	    (vol->vbr.v1x || (vol->vbr.minor > REFS_MINOR_MIN &&
			      vol->vbr.minor != 7 &&
			      vol->vbr.minor != REFS_MINOR_MAX))) {
		/* F-CKPT-049 is verified on 3.1 to 3.4, 3.7 and 3.14 */
		refs_err("the older checkpoint is not supported on ReFS %u.%u",
			 vol->vbr.major, vol->vbr.minor);
		ret = -EOPNOTSUPP;
	}
	if (!ret)
		ret = refs_ckpt_read_which(dev, &vol->vbr, &vol->sb,
					   opts && opts->older_ckpt, &vol->ck);
	if (ret)
		goto fail;
	vol->pc.dev = dev;
	vol->pc.v = &vol->vbr;
	/*
	 * views of a mirror's copies (spec 056 FR-023, FR-027): checked at
	 * the first open of the mount only, the reopens attach them
	 */
	if (opts && opts->copies && opts->copies->n) {
		if (!opts->copies->checked) {
			ret = refs_copy_check(opts->copies, dev, opts->nocsum);
			if (ret)
				goto fail;
			opts->copies->checked = true;
		}
		vol->pc.copies = opts->copies;
	}
	vol->pc.volsig = vol->sb.volsig;
	open_pcache(vol, opts);

	/* 4. container table (FR-060, FR-061); none on 1.x (F-V1X-004) */
	ret = vol->vbr.v1x ? 0 : refs_cmap_init(&vol->cmap, &vol->vbr);
	if (!ret && !vol->vbr.v1x)
		ret = refs_cmap_load_pair(&vol->cmap, &vol->pc, &vol->ck,
					  &vol->cont_copy);
	if (ret)
		goto fail;

	/* 5. object table root (FR-070), second copy on failure (not 1.x) */
	init_objtab(vol);
	ret = check_objtab_root(vol, 0);
	if (ret && vol->vbr.v1x) {
		refs_err("the object table is unreadable");
		goto fail;
	}
	if (ret) {
		refs_warn("object table (root 0) unreadable (%d), using root 5",
			  ret);
		vol->objtab.first_bad = true;
		ret = check_objtab_root(vol, 1);
		if (ret) {
			refs_err("both object tables are unreadable");
			goto fail;
		}
	}

	/* 6. signs of compression (F-FEAT-029, spec 005 FR-061); 3.x only */
	if (!vol->vbr.v1x)
		compression_signs(vol);
	ret = log_left(vol, opts);
	if (ret)
		goto fail;
	/* 1.x: no payload in the checkpoint (F-V1X-028, F-V1X-026, F-V1X-027);
	 * 3.x reads as of its newest checkpoint as before (F-CKPT-046), its
	 * state is shown by refs-info
	 */
	if (vol->vbr.v1x && vol->ck.unclean && !(opts && opts->again))
		refs_warn("ReFS %u.%u volume was not shut down cleanly: changes of its last seconds (renames above all) may be missing",
			  vol->vbr.major, vol->vbr.minor);

	refs_dbg("ReFS %u.%u, %u-byte clusters, %llu clusters, checkpoint clock %llu",
		 vol->vbr.major, vol->vbr.minor, vol->vbr.cluster_size,
		 (unsigned long long)vol->vbr.clusters,
		 (unsigned long long)vol->ck.clock);
	/* forms turned on by an option, on driver facts only: once per open */
	if (vol->cz_allow & ~REFS_CZ_ALLOW_DEFAULT)
		refs_warn("compressed forms read on driver facts only (0x%x; not tested on real volumes)",
			  vol->cz_allow & ~REFS_CZ_ALLOW_DEFAULT);
	*out = vol;
	return 0;
fail:
	if (vol->pc.cache)
		vol->pc.cops->destroy(vol->pc.cache);
	refs_cmap_free(&vol->cmap);
	refs_free(vol);
	return ret;
}

/**
 * refs_volume_close() - release an open volume (not its device)
 * @vol: the volume, or NULL
 */
void refs_volume_close(struct refs_volume *vol)
{
	if (!vol)
		return;
	refs_cz_free(vol);
	if (vol->pc.dmg) {
		refs_free(vol->pc.dmg->ids);
		refs_free(vol->pc.dmg);
	}
	if (vol->pc.cache)
		vol->pc.cops->destroy(vol->pc.cache);
	refs_cmap_free(&vol->cmap);
	refs_free(vol);
}
