// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_replay.c - libFuzzer harness of the log replay (spec 041 T040,
 * SC-007): two unclean mkfs.refs volumes (3.4 and 3.14) are made once;
 * each input becomes the log entries after the newest checkpoint's
 * position (and, on request, changes to the control blocks), laid over
 * the volume with the test overlay. The whole replay runs (analysis,
 * overlay, apply, the reader's check, R1 with unverified=replay) and the
 * root directory of the replayed view is listed. Nothing may crash, hang
 * or leak; refusals are expected.
 *
 * Input: byte 0 flags (bit 0: 3.14, else 3.4; bit 1: raw blocks without
 * the header fix-up; bit 2: the control block change of byte 1 and 2),
 * bytes 1 and 2, then per entry a u16 length and that many payload bytes
 * (raw: 4096 bytes per block), at most 8 entries.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "refs_le.h"
#include "refs_mkfs.h"
#include "refs_ns.h"
#include "refs_replay.h"
#include "refs_user.h"
#include "tests/refs_mlog_build.h"
#include "tests/refs_overlay.h"

#define BLK		4096
#define MAX_ENTRIES	8

struct fimg {
	char path[64];
	u32 cs;
	u64 ck_lcn;
	u64 ck_lsn;
	u64 log_area;
	u64 ctl[2];
	struct rmb_log lg;
	bool ok;
};

static struct fimg imgs[2];
static u8 sink;

static void cleanup(void)
{
	int i;

	for (i = 0; i < 2; i++)
		if (imgs[i].path[0])
			unlink(imgs[i].path);
}

/* the newest checkpoint without its payload (F-CKPT-048): unclean */
static int make_unclean(struct fimg *m, u32 ref_size)
{
	struct refs_dev *d;
	u8 *b = calloc(1, m->cs);
	int ret = -ENOMEM;

	if (!b)
		return ret;
	ret = refs_filedev_open_rw(m->path, &d);
	if (ret)
		goto out;
	ret = refs_dev_read(d, m->ck_lcn * m->cs, b, m->cs);
	if (!ret) {
		refs_put_le32(b + REFS_CKPT_PAYLOAD_OFF, 0);
		refs_put_le32(b + REFS_CKPT_PAYLOAD_LEN, 0);
		ret = refs_self_csum_seal(b, m->cs,
					  refs_le32(b + REFS_CKPT_SELF_REF_OFF),
					  ref_size, m->ck_lcn,
					  refs_wr_self_csum_type(m->cs));
	}
	if (!ret)
		ret = refs_dev_write(d, m->ck_lcn * m->cs, b, m->cs);
	refs_dev_put(d);
out:
	free(b);
	return ret;
}

static void make_img(struct fimg *m, const char *ver)
{
	static const char *const fixed[] = {
		"mkfs.refs", "-V", NULL, "--size", "2147483648", "--seed", "7",
		"--time", "133000000000000000", "-q",
	};
	const char *argv[ARRAY_SIZE(fixed) + 2];
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in;
	struct refs_volume *vol;
	struct refs_mlog log;
	struct refs_dev *d;
	enum refs_rwhy why;
	char err[256];
	const char *dir = getenv("TMPDIR");
	u64 det;
	u32 ref_size;
	int fd;

	snprintf(m->path, sizeof(m->path), "%s/fuzz-replay-XXXXXX",
		 dir && strlen(dir) < 40 ? dir : "/tmp");
	fd = mkstemp(m->path);
	if (fd < 0)
		return;
	close(fd);
	unlink(m->path);
	memcpy(argv, fixed, sizeof(fixed));
	argv[2] = ver;
	argv[ARRAY_SIZE(fixed)] = m->path;
	argv[ARRAY_SIZE(fixed) + 1] = NULL;
	refs_mkfs_testvals_enable();
	memset(&l, 0, sizeof(l));
	if (refs_mkfs_opts_parse(11, (char *const *)argv, &o, err, sizeof(err)) ||
	    refs_mkfs_dev_check(&o, NULL, &t, err, sizeof(err)))
		return;
	in.minor = o.minor;
	in.target_bytes = t.bytes;
	in.cluster_size = o.cluster_size;
	in.sector_size = t.sector_size;
	in.min_containers = o.min_containers;
	if (refs_mkfs_layout_compute(&in, &l) ||
	    refs_mkfs_build(&o, &t, &l, err, sizeof(err))) {
		refs_mkfs_layout_free(&l);
		return;
	}
	refs_mkfs_layout_free(&l);
	if (refs_filedev_open(m->path, &d))
		return;
	if (!refs_volume_open(d, NULL, &vol)) {
		m->cs = vol->vbr.cluster_size;
		m->ck_lcn = vol->ck.lcn;
		m->ck_lsn = vol->ck.log_lsn;
		ref_size = vol->ck.ref_size;
		if (!refs_mlog_open(vol, &log, &why, &det)) {
			m->log_area = log.area_lcn * m->cs;
			m->ctl[0] = log.ctl_lcn[0] * m->cs;
			m->ctl[1] = log.ctl_lcn[1] * m->cs;
			rmb_log_from(&m->lg, &log);
			m->ok = true;
		}
		refs_mlog_close(&log);
		refs_volume_close(vol);
	}
	refs_dev_put(d);
	if (m->ok && make_unclean(m, ref_size))
		m->ok = false;
}

/* Called once by libFuzzer before the first input */
int LLVMFuzzerInitialize(int *argc, char ***argv)
{
	refs_user_set_log_quiet(true);
	make_img(&imgs[0], "3.4");
	make_img(&imgs[1], "3.14");
	atexit(cleanup);
	return 0;
}

static int list_cb(void *ctx, const struct refs_entry *e)
{
	sink ^= (u8)e->name_len;
	return 0;
}

/* the replayed view: open it and list the root directory */
static void walk(struct refs_dev *dev)
{
	struct refs_volume *vol;
	struct refs_ns *ns;

	if (refs_volume_open(dev, NULL, &vol))
		return;
	if (!refs_ns_open(vol, &ns)) {
		refs_ns_list(ns, REFS_NS_ROOT, 0, list_cb, NULL);
		refs_ns_close(ns);
	}
	refs_volume_close(vol);
}

/* Entry point required by libFuzzer (name and signature are fixed). */
int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	struct fimg *m;
	struct refs_dev *file, *ov;
	struct refs_replay r;
	u8 *blk;
	u64 lsn, prev;
	size_t at = 3;
	int e;

	if (size < 3)
		return 0;
	m = &imgs[data[0] & 1];
	if (!m->ok || refs_filedev_open(m->path, &file))
		return 0;
	if (refs_overlay_create(file, &ov)) {
		refs_dev_put(file);
		return 0;
	}
	blk = calloc(1, BLK);
	if (!blk) {
		refs_dev_put(ov);
		return 0;
	}
	if (data[0] & 4) {
		/* one byte of either control block (header, record, area) */
		u64 off = m->ctl[data[1] & 1] + (data[1] >> 1) * 16 +
			  (data[2] & 15);

		refs_overlay_patch(ov, off, &data[2], 1);
	}
	lsn = m->ck_lsn;
	prev = lsn - 1;
	for (e = 0; e < MAX_ENTRIES && at + 2 <= size; e++) {
		u32 len = refs_le16(data + at), room;

		at += 2;
		if (len > size - at)
			len = size - at;
		if (data[0] & 2) {
			memset(blk, 0, BLK);
			memcpy(blk, data + at, len > BLK ? BLK : len);
		} else {
			room = BLK - REFS_MLOG_HDR_LEN - m->lg.poff;
			if (rmb_entry(blk, &m->lg, lsn, prev, data + at,
				      len > room ? room : len))
				break;
		}
		at += len;
		refs_overlay_patch(ov, m->log_area + (u32)lsn * (u64)BLK, blk,
				   BLK);
		prev = lsn;
		lsn++;
	}
	free(blk);
	if (!refs_replay_prepare(ov, NULL, REFS_REPLAY_MEMORY,
				 REFS_REPLAY_UNVERIFIED, &r) && r.dev) {
		walk(r.dev);
		refs_dev_put(r.dev);
	}
	refs_dev_put(ov);
	return 0;
}
