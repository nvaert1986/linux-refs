// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_wns.c - libFuzzer harness for the namespace and data writer (spec
 * 034 T035): a fresh mkfs.refs volume of 3.4, 3.7 or 3.14 gets a few files
 * (data of several sizes, a named stream, a hard link where the version
 * has them) once; each input then changes bytes of the root directory's
 * table root page and of the object table root page through an overlay
 * (checksums never reject in this build, refs_util.h), and runs a short
 * sequence of operations (create, write, SetLength, rename, unlink, link,
 * stream write, attributes, moves between the root and a folder, over
 * existing names too) in one transaction, committing on -EAGAIN as
 * 037 will. The code must end with an error or a commit, without a crash,
 * a hang or a leak; after a commit the volume is read again and checked
 * by the strict checker, which must not crash either.
 *
 * Input: byte 0 selects the version (3.4, 3.7, 3.14), byte 1 the number
 * of patches (0 to 7), each patch 4 bytes (target page, u16 offset,
 * value), then 4 bytes per operation (kind, file, two argument bytes).
 *
 * No upgraded 3.4 volume: a 3.7 or 3.14 mkfs volume with boot sector
 * flag 0x20 cleared in memory is not one since Q-107 (its folders have
 * the version's 0x39 name rows, an upgraded volume 3.4's 0x38 rows,
 * F-WR-125 Q-107 (1)), so the writer's first mkdir there fails and every
 * input of those two versions stopped the harness. The real Server 2022
 * upgrades are written by tests/review/q107-upgraded34-rw.sh.
 */
#include <stdio.h>
#include <unistd.h>

#include "fuzz_common.h"
#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_mkfs.h"
#include "refs_cont.h"
#include "refs_format.h"
#include "refs_ns.h"
#include "refs_obj.h"
#include "refs_strict.h"
#include "refs_wckpt.h"
#include "refs_wname.h"
#include "refs_wns.h"
#include "refs_wobj.h"
#include "refs_wpend.h"
#include "refs_wtx.h"
#include "refs_wver.h"
#include "tests/refs_overlay.h"

#define NVER	3	/* 3.4, 3.7, 3.14 */
#define NFILES	6

static struct refs_dev *base[NVER];	/* the mkfs volume, read-only */
static struct refs_dev *pop[NVER];	/* an overlay with the files */
static u64 tgt_off[NVER][2];		/* root dir table root, object root */
static u32 tgt_len[NVER];
static u64 sub_dir[NVER];		/* the folder files move to and from */

static int borrow_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	return refs_dev_read(dev->priv, off, buf, len);
}

static int borrow_write(struct refs_dev *dev, u64 off, const void *buf,
			size_t len)
{
	return refs_overlay_patch(dev->priv, off, buf, len);
}

/* the overlay is memory: a cache flush (F-WR-023 order) has nothing to do */
static int borrow_flush(struct refs_dev *dev)
{
	return 0;
}

static const struct refs_dev_ops borrow_ops = { .read = borrow_read };
static const struct refs_dev_ops ow_ops = { .read = borrow_read,
					    .write = borrow_write,
					    .flush = borrow_flush };

/* A fresh mkfs.refs volume (the minimum, 18 containers), as fuzz_strict */
static int mkfs_base(unsigned int k, struct refs_dev **out)
{
	static const char *const vers[NVER] = { "3.4", "3.7", "3.14" };
	const char *tmp = getenv("TMPDIR");
	char path[4096], err[512];
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in;
	const char *const argv[] = { "mkfs.refs", "-q", "-V", vers[k], "--size",
				     "1207959552", path, NULL };
	int fd, ret;

	snprintf(path, sizeof(path), "%s/fuzz-wns-XXXXXX", tmp ? tmp : "/tmp");
	fd = mkstemp(path);
	if (fd < 0)
		return -1;
	close(fd);
	unlink(path);
	ret = refs_mkfs_opts_parse(7, (char *const *)argv, &o, err, sizeof(err));
	if (!ret)
		ret = refs_mkfs_dev_check(&o, NULL, &t, err, sizeof(err));
	if (!ret) {
		in.minor = o.minor;
		in.target_bytes = t.bytes;
		in.cluster_size = o.cluster_size;
		in.sector_size = t.sector_size;
		in.min_containers = o.min_containers;
		ret = refs_mkfs_layout_compute(&in, &l);
		if (!ret) {
			o.no_check = true;
			ret = refs_mkfs_build(&o, &t, &l, err, sizeof(err));
			refs_mkfs_layout_free(&l);
		}
	}
	if (!ret)
		ret = refs_filedev_open(path, out);
	unlink(path);
	return ret;
}

/* A writable overlay over @lower (reads go below, writes are patches) */
struct ovw {
	struct refs_dev dev;	/* first: the device the writer uses */
	struct refs_dev *b;	/* the borrowed lower device (ours to free) */
};

static int overlay_rw(struct refs_dev *lower, struct refs_dev **out)
{
	struct refs_dev *b = calloc(1, sizeof(*b)), *ov = NULL;
	struct ovw *w;

	if (!b)
		return -ENOMEM;
	b->ops = &borrow_ops;
	b->priv = lower;
	b->size = lower->size;
	if (refs_overlay_create(b, &ov)) {
		free(b);
		return -ENOMEM;
	}
	w = calloc(1, sizeof(*w));
	if (!w) {
		refs_dev_put(ov);
		free(b);
		return -ENOMEM;
	}
	w->dev.ops = &ow_ops;
	w->dev.priv = ov;
	w->dev.size = ov->size;
	w->dev.writable = true;
	w->b = b;
	*out = &w->dev;
	return 0;
}

/* the overlay releases its lower device's reference, not the struct */
static void overlay_put(struct refs_dev *dev)
{
	struct ovw *w = (struct ovw *)dev;

	refs_dev_put(w->dev.priv);
	free(w->b);
	free(w);
}

/* The roots the checkpoint wants rewritten at every commit (F-WR-022) */
static int touch_required(struct refs_volume *vol, struct refs_wtx *tx)
{
	const struct refs_ver_rules *vr = refs_ver_rules(refs_wver_key(&vol->vbr));
	u32 need = refs_wckpt_required(refs_wver_key(&vol->vbr)), i;
	int ret = 0;

	for (i = 0; !ret && i < REFS_CKPT_ROOT_COUNT; i++) {
		struct refs_wtx_tbl tbl;
		struct refs_wnode n;
		struct refs_pageref old, nw;

		if (!(need & REFS_WCKPT_ROOT(i)) || (vr->roots & (1U << i)) ||
		    (tx->changed & REFS_WCKPT_ROOT(i)))
			continue;
		ret = refs_wtx_global_tbl(i, &tbl);
		old = *refs_wtx_root(tx, i);
		if (!ret)
			ret = refs_wtx_load(tx, &tbl, &old, true, &n);
		if (!ret) {
			ret = refs_wtx_put(tx, &n, &old, &nw);
			if (ret)
				refs_wnode_release(&n);
		}
		if (!ret)
			ret = refs_wtx_set_root(tx, i, &nw);
	}
	return ret;
}

struct session {
	struct refs_volume *vol;
	struct refs_ns *ns;
	struct refs_alloc al;
	struct refs_wtx tx;
	struct refs_walloc_ops ops;
	struct refs_wpend pend;
	struct refs_wns_ctx wns;
	struct refs_wids ids;
	u64 sub;
	bool open;
};

static int session_begin(struct session *s, struct refs_dev *dev,
			 unsigned int k)
{
	struct refs_wtx_opts opts = {};
	int ret;

	memset(s, 0, sizeof(*s));
	ret = refs_volume_open(dev, NULL, &s->vol);
	s->sub = sub_dir[k];
	if (!ret)
		ret = refs_ns_open(s->vol, &s->ns);
	if (!ret)
		ret = refs_alloc_open(s->vol, NULL, &s->al);
	if (ret)
		goto fail;
	refs_alloc_walloc_ops(&s->ops);
	ret = refs_wtx_begin(&s->tx, &s->vol->pc, &s->vol->cmap, &s->vol->sb,
			     &s->ops, &s->al, &opts);
	if (ret) {
		refs_alloc_release(&s->al);
		goto fail;
	}
	refs_wpend_init(&s->pend);
	s->wns.upcase = s->ns->upcase;
	s->wns.pend = &s->pend;
	s->wns.vol = s->vol;
	ret = refs_wids_open(&s->ids, &s->vol->pc, &s->vol->cmap,
			     &s->vol->ck.roots[REFS_ROOT_OBJECT],
			     &s->vol->ck.roots[REFS_ROOT_OBJECT2]);
	if (ret) {
		refs_wtx_abort(&s->tx);
		refs_wtx_release(&s->tx);
		refs_alloc_release(&s->al);
		refs_wpend_free(&s->pend);
		goto fail;
	}
	s->open = true;
	return 0;
fail:
	if (s->ns)
		refs_ns_close(s->ns);
	if (s->vol)
		refs_volume_close(s->vol);
	memset(s, 0, sizeof(*s));
	return ret ? ret : -EIO;
}

static int session_end(struct session *s, bool commit)
{
	int ret = 0;

	if (!s->open)
		return 0;
	if (commit) {
		ret = touch_required(s->vol, &s->tx);
		if (!ret)
			ret = refs_wtx_commit(&s->tx, true);
	}
	if (!commit || ret)
		refs_wtx_abort(&s->tx);
	if (commit && !ret)
		refs_wids_commit(&s->ids);
	else
		refs_wids_abort(&s->ids);
	refs_wtx_release(&s->tx);
	refs_alloc_release(&s->al);
	refs_wpend_free(&s->pend);
	refs_ns_close(s->ns);
	refs_volume_close(s->vol);
	s->open = false;
	return ret;
}

static u16 fname(unsigned int k, u8 *nm)
{
	char a[16];
	u16 n;

	snprintf(a, sizeof(a), "f%u.bin", k % NFILES);
	for (n = 0; a[n]; n++) {
		nm[2 * n] = (u8)a[n];
		nm[2 * n + 1] = 0;
	}
	return n;
}

static u8 wbuf[70000];

/* One operation on the files of the root (the kinds of the model test) */
static int one_op(struct session *s, const u8 *in, unsigned int minor)
{
	u8 nm[32], nm2[32], sn[2] = { 's', 0 };
	u16 u = fname(in[1], nm), u2;
	u64 t = 0x01DD200000000000ULL + in[2];
	u32 len = 1 + in[2] * 271u % 9000, off = in[3] * 977u;
	struct refs_wns_new nw;
	u64 root = REFS_NS_ROOT;

	switch (in[0] % 9) {
	case 0:
		return refs_wns_create(&s->tx, &s->wns, root, nm, u, t, &nw);
	case 1:
		return refs_wns_write(&s->tx, &s->wns, root, nm, u, off, wbuf,
				      len, t);
	case 2:
		return refs_wns_setsize(&s->tx, &s->wns, root, nm, u,
					in[3] * 1531u, t);
	case 3:
		u2 = fname(in[3], nm2);
		return refs_wns_rename(&s->tx, &s->wns, root, nm, u, nm2, u2, t);
	case 4:
		return refs_wns_unlink(&s->tx, &s->wns, root, nm, u, t);
	case 5: {
		int ret;

		u2 = fname(in[3], nm2);
		ret = refs_wns_link(&s->tx, &s->wns, root, nm, u, root, nm2, u2,
				    t);
		/* 3.4 and an upgraded 3.4 refuse links (F-WR-125) */
		return refs_wns_rules34(&s->vol->vbr) && ret == -EPERM ? 0 : ret;
	}
	case 6:
		return refs_wns_stream_write(&s->tx, &s->wns, root, nm, u, sn, 1,
					     wbuf, len % 4000, t);
	case 7:
		/* a move between the root and the folder, onto any name */
		u2 = fname(in[3], nm2);
		if (!s->sub)
			return 0;
		return in[2] & 1 ?
		       refs_wns_move(&s->tx, &s->wns, s->sub, nm, u, root, nm2,
				     u2, t) :
		       refs_wns_move(&s->tx, &s->wns, root, nm, u, s->sub, nm2,
				     u2, t);
	default:
		return refs_wns_setattr(&s->tx, &s->wns, root, nm, u,
					in[3] & 0x27, t);
	}
}

/* The files every input starts from */
static int populate(unsigned int k)
{
	static const u8 ops[][4] = {
		{ 0, 0, 0, 0 }, { 0, 1, 1, 0 }, { 0, 2, 2, 0 }, { 0, 3, 3, 0 },
		{ 1, 1, 10, 0 }, { 1, 2, 200, 3 }, { 1, 3, 33, 70 },
		{ 6, 1, 7, 0 }, { 5, 2, 9, 4 }, { 7, 3, 0, 3 },
	};
	struct session s;
	struct refs_object ob;
	u64 lcn;
	u32 i;
	int ret;

	ret = overlay_rw(base[k], &pop[k]);
	if (!ret)
		ret = session_begin(&s, pop[k], k);
	if (ret)
		return ret;
	{
		static const u8 dn[2] = { 'd', 0 };

		ret = refs_wns_mkdir(&s.tx, &s.wns, &s.ids, REFS_NS_ROOT, dn, 1,
				     0x01DD200000000000ULL, &sub_dir[k]);
		s.sub = sub_dir[k];
	}
	for (i = 0; !ret && i < ARRAY_SIZE(ops); i++) {
		ret = one_op(&s, ops[i], s.vol->vbr.minor);
		/* a 3.4 move after writes in the same transaction */
		if (ret == -EAGAIN) {
			ret = session_end(&s, true);
			if (!ret)
				ret = session_begin(&s, pop[k], k);
			if (!ret)
				ret = one_op(&s, ops[i], s.vol->vbr.minor);
		}
	}
	if (ret) {
		session_end(&s, false);
		return ret;
	}
	ret = session_end(&s, true);
	if (ret)
		return ret;
	/* the pages the inputs change: the root's table root, object root */
	if (session_begin(&s, pop[k], k))
		return -EIO;
	tgt_len[k] = s.vol->vbr.page_size;
	if (!refs_obj_lookup(s.vol, REFS_NS_ROOT, &ob) &&
	    !refs_vlcn_to_lcn(&s.vol->cmap, ob.root.lcn[0], &lcn))
		tgt_off[k][0] = lcn * s.vol->vbr.cluster_size;
	if (!refs_vlcn_to_lcn(&s.vol->cmap,
			      s.vol->ck.roots[REFS_ROOT_OBJECT].lcn[0], &lcn))
		tgt_off[k][1] = lcn * s.vol->vbr.cluster_size;
	session_end(&s, false);
	return 0;
}

static void check(struct refs_dev *dev)
{
	struct refs_volume *vol = NULL;
	struct refs_strict_report r = {};

	if (refs_volume_open(dev, NULL, &vol))
		return;
	if (refs_strict_supported(vol) && !refs_strict_run(vol, &r))
		refs_strict_free(&r);
	refs_volume_close(vol);
}

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	struct refs_dev *w = NULL;
	struct session s;
	unsigned int k, n, i, at;
	int ret = 0;

	if (size < 2)
		return 0;
	refs_user_set_log_quiet(true);
	k = data[0] % NVER;
	if (!base[k]) {
		for (i = 0; i < sizeof(wbuf); i++)
			wbuf[i] = (u8)(i * 7 + 1);
		FUZZ_ASSERT(!mkfs_base(k, &base[k]));
		FUZZ_ASSERT(!populate(k));
	}
	if (overlay_rw(pop[k], &w))
		return 0;
	n = data[1] % 8;
	for (i = 0, at = 2; i < n && at + 4 <= size; i++, at += 4) {
		u64 page = tgt_off[k][data[at] & 1];
		u32 off = refs_le16(data + at + 1) % (tgt_len[k] ? tgt_len[k] : 1);

		if (page)
			refs_overlay_patch(w->priv, page + off, data + at + 3, 1);
	}
	if (session_begin(&s, w, k)) {
		overlay_put(w);
		return 0;
	}
	for (; at + 4 <= size && !ret; at += 4) {
		ret = one_op(&s, data + at, s.vol->vbr.minor);
		if (ret == -EAGAIN) {
			ret = session_end(&s, true);
			if (!ret)
				ret = session_begin(&s, w, k);
			if (!ret)
				ret = one_op(&s, data + at, s.vol->vbr.minor);
		}
		/* refusals before a change leave the transaction usable */
		if (ret && refs_wtx_state(&s.tx) != REFS_WTX_FAILED)
			ret = 0;
		if (!s.open)
			break;
	}
	if (s.open && !session_end(&s, !ret))
		check(w);
	overlay_put(w);
	return 0;
}
