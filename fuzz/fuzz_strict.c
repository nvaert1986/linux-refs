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
 * of spec 047 (their shipped build refuses while gaps are open). Behind
 * them the builder's 1.1 and 1.2 volumes (spec 057 T007), whose checker has
 * its own walker. On those two a patch of length 0 is a mutation of its own:
 * the row count of an index root in a record or a stream table without pages gets
 * a value of a list, below 0 too. That word is a hint (F-V1X-045 (b)), so an
 * input of such patches alone has to give the findings of the base.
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
#define NV1X	2
#define NBASES	(RB_NLAYOUTS + NMKFS + NV1X)
static struct refs_dev *base[NBASES];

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

/* The builder's volume of 1.1 or 1.2 */
static int v1x_base(u8 minor, struct refs_dev **out)
{
	u64 bytes;
	u8 *img = rb_v1x_volume(minor, RB_V1X_RARE, &bytes);
	int ret = img ? refs_memdev_create(img, bytes, out) : -1;

	refs_free(img);
	return ret;
}

#define V1X_SPAN	(0xF8 * 16384)	/* the builder's pages are below it */
#define MAX_ROOTS	256

/* The row count words of base @k (1.x) that are hints, once */
static struct {
	u32 at[MAX_ROOTS];
	u32 n;
	u32 found;	/* findings of the base as it is */
} hints[NV1X];

static void hints_get(unsigned int k, struct refs_dev *dev)
{
	u8 *b = refs_alloc(V1X_SPAN);
	u32 i, size;
	bool tab;

	FUZZ_ASSERT(b && !refs_dev_read(dev, 0, b, V1X_SPAN));
	/*
	 * a root of 0x88 or 0xA8 bytes, schema 0x120 or 0x110, level 0; the word
	 * +0x08 is 1 in a folder's record, whose count is checked (F-V1X-049)
	 */
	for (i = 0; i + 0x100 < V1X_SPAN && hints[k].n < MAX_ROOTS; i += 4) {
		size = refs_le32(b + i);
		tab = size == 0x88;
		if ((tab || size == 0xA8) && refs_le32(b + i + 4) == 0x10028 &&
		    refs_le32(b + i + 0x0C) == (tab ? 0x120U : 0x110U) &&
		    refs_le32(b + i + 8) == tab && !b[i + size + 0x0C])
			hints[k].at[hints[k].n++] = i + 0x20;
	}
	refs_free(b);
	FUZZ_ASSERT(hints[k].n);
}

/* Mutation @what of one of them */
static void hint_patch(unsigned int k, struct refs_dev *ov, u32 what)
{
	static const u64 val[] = { ~0ULL, 0, 1, 2, 3, ~1ULL, 1ULL << 63, ~0ULL >> 1 };
	u8 b[8];

	refs_put_le64(b, val[(what >> 16) % ARRAY_SIZE(val)]);
	refs_overlay_patch(ov, hints[k].at[(what & 0xFFFF) % hints[k].n], b, sizeof(b));
}

static int borrow_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	return refs_dev_read(dev->priv, off, buf, len);
}

static const struct refs_dev_ops borrow_ops = { .read = borrow_read };

/* The findings of @vol, U32_MAX when it cannot be checked */
static u32 check(struct refs_volume *vol)
{
	struct refs_strict_report r = {};
	u32 i, errs = 0, warns = 0;

	if (!refs_strict_supported(vol))
		return U32_MAX;
	if (refs_strict_run(vol, &r))
		return U32_MAX;
	for (i = 0; i < r.n; i++) {
		FUZZ_ASSERT(r.f[i].check && r.f[i].fact);
		FUZZ_ASSERT(memchr(r.f[i].text, 0, sizeof(r.f[i].text)));
		errs += r.f[i].sev == REFS_STRICT_ERR;
		warns += r.f[i].sev == REFS_STRICT_WARN;
	}
	FUZZ_ASSERT(errs == r.errors && warns == r.warnings);
	FUZZ_ASSERT(!vol->pc.seen && !vol->pc.seen_ctx);
	refs_strict_free(&r);
	return errs + warns;
}

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	struct refs_dev borrowed = { &borrow_ops, NULL, 0 }, *ov = NULL;
	struct refs_volume *vol;
	unsigned int sel, i, k;
	bool only = true;
	u32 found;
	int ret;
	u64 span;

	if (size < 1)
		return 0;
	refs_user_set_log_quiet(true);
	sel = data[0] % NBASES;
	if (!base[sel] && sel >= RB_NLAYOUTS + NMKFS) {
		FUZZ_ASSERT(!v1x_base(sel - RB_NLAYOUTS - NMKFS + 1, &base[sel]));
	} else if (!base[sel] && sel >= RB_NLAYOUTS) {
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
	k = sel - RB_NLAYOUTS - NMKFS;
	span = sel < RB_NLAYOUTS + NMKFS ? ov->size : V1X_SPAN;
	if (sel >= RB_NLAYOUTS + NMKFS && !hints[k].n) {
		hints_get(k, base[sel]);
		FUZZ_ASSERT(!refs_volume_open(base[sel], NULL, &vol));
		hints[k].found = check(vol);
		FUZZ_ASSERT(hints[k].found != U32_MAX);
		refs_volume_close(vol);
	}
	for (i = 1; i + 5 <= size;) {
		u32 len = data[i + 4];
		u64 off = refs_le32(data + i) % span;

		if (!len && k < NV1X) {
			hint_patch(k, ov, refs_le32(data + i));
			i += 5;
			continue;
		}
		only = false;
		i += 5;
		if (len > size - i)
			len = size - i;
		if (len && off + len <= ov->size)
			refs_overlay_patch(ov, off, data + i, len);
		i += len;
	}
	ret = refs_volume_open(ov, NULL, &vol);
	FUZZ_ASSERT(!ret || !only);
	if (!ret) {
		found = check(vol);
		FUZZ_ASSERT(!only || k >= NV1X || found == hints[k].found);
		refs_volume_close(vol);
	}
	refs_dev_put(ov);
	return 0;
}
