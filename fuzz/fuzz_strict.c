// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_strict.c - libFuzzer harness for the strict checker (spec 029
 * T009): refs_strict_run() walks every directory, file record, data
 * stream and allocator row of a volume another program wrote, so all of
 * it is untrusted input. Input: one byte selecting a base, then patches as
 * in fuzz_open (4 bytes offset, 1 byte length, the bytes), through the
 * overlay device. The bases: the synthetic 3.x namespace volumes (builder
 * layouts) and, so that the allocator accounting (S6 to S8), the log
 * control blocks (S15) and the container table roots (S16) are reached
 * with real content, a fresh mkfs.refs volume of each version (1,152 MiB,
 * 4 KiB clusters, a sparse file in TMPDIR, made once per process and
 * unlinked at once); 3.1, 3.2 and 3.3 (spec 049 T014) from the test build
 * of spec 047 (their shipped build refuses while gaps are open).
 * The checks must end without a crash, a hang or a leak, and their counts
 * must agree with the findings.
 */
#include <stdio.h>
#include <unistd.h>

#include "fuzz_common.h"
#include "refs_mkfs.h"
#include "refs_strict.h"
#include "tests/refs_overlay.h"

#define NMKFS	6
static struct refs_dev *base[RB_NLAYOUTS + NMKFS];

/* A fresh mkfs.refs volume of 3.4, 3.7, 3.14, 3.1, 3.2 or 3.3 (18 containers) */
static int mkfs_base(unsigned int k, struct refs_dev **out)
{
	static const char *const vers[NMKFS] = { "3.4", "3.7", "3.14", "3.1",
						 "3.2", "3.3" };
	const char *tmp = getenv("TMPDIR");
	char path[4096], err[512];
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in;
	const char *const argv[] = { "mkfs.refs", "-q", "-V", vers[k], "--size",
				     "1207959552", path, NULL };
	int fd, ret;

	snprintf(path, sizeof(path), "%s/fuzz-strict-XXXXXX", tmp ? tmp : "/tmp");
	fd = mkstemp(path);
	if (fd < 0)
		return -1;
	close(fd);
	unlink(path);
	if (k >= 3)
		refs_mkfs_testvals_enable();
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
	refs_mkfs_testvals_disable();
	return ret;
}

static int borrow_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	return refs_dev_read(dev->priv, off, buf, len);
}

static const struct refs_dev_ops borrow_ops = { .read = borrow_read };

static void check(struct refs_volume *vol)
{
	struct refs_strict_report r = {};
	u32 i, errs = 0, warns = 0;

	if (!refs_strict_supported(vol))
		return;
	if (refs_strict_run(vol, &r))
		return;
	for (i = 0; i < r.n; i++) {
		FUZZ_ASSERT(r.f[i].check && r.f[i].fact);
		FUZZ_ASSERT(memchr(r.f[i].text, 0, sizeof(r.f[i].text)));
		errs += r.f[i].sev == REFS_STRICT_ERR;
		warns += r.f[i].sev == REFS_STRICT_WARN;
	}
	FUZZ_ASSERT(errs == r.errors && warns == r.warnings);
	FUZZ_ASSERT(!vol->pc.seen && !vol->pc.seen_ctx);
	refs_strict_free(&r);
}

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	struct refs_dev borrowed = { &borrow_ops, NULL, 0 }, *ov = NULL;
	struct refs_volume *vol;
	unsigned int sel, i;

	if (size < 1)
		return 0;
	refs_user_set_log_quiet(true);
	sel = data[0] % (RB_NLAYOUTS + NMKFS);
	if (!base[sel] && sel >= RB_NLAYOUTS) {
		FUZZ_ASSERT(!mkfs_base(sel - RB_NLAYOUTS, &base[sel]));
	} else if (!base[sel]) {
		struct refs_bparams bp = rb_layouts[sel];
		struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8, .ns = true,
					 .ns_dirs = true };

		if (bp.cluster_size == 4096)
			bp.clusters = RB_BIG_CLUSTERS;
		FUZZ_ASSERT(!rb_volume_ex_dev(&bp, &o, &base[sel]));
	}
	borrowed.priv = base[sel];
	borrowed.size = base[sel]->size;
	if (refs_overlay_create(&borrowed, &ov))
		return 0;
	for (i = 1; i + 5 <= size;) {
		u32 len = data[i + 4];
		u64 off = refs_le32(data + i) % ov->size;

		i += 5;
		if (len > size - i)
			len = size - i;
		if (len && off + len <= ov->size)
			refs_overlay_patch(ov, off, data + i, len);
		i += len;
	}
	if (!refs_volume_open(ov, NULL, &vol)) {
		check(vol);
		refs_volume_close(vol);
	}
	refs_dev_put(ov);
	return 0;
}
