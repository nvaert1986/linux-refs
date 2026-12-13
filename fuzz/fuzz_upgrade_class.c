// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_upgrade_class.c - libFuzzer harness for refs-upgrade's
 * classification and check mode (spec 043 T051, SC-006). Two volumes of
 * mkfs.refs' test build (3.4 and 3.7) are made once in a temporary file;
 * every input picks one and a target, then mutates the structures the
 * classification reads (the VBR sector and its copy, the superblock, both
 * checkpoint slots, the first clusters after them) through a read-only
 * overlay; refs_upg_classify() and refs_upg_plan() in check mode must
 * never crash, and what they report must be consistent: a state of the
 * enum, a step for every state but OTHER, an exit code of check mode.
 * Nothing is written: the overlay has no write operation.
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>

#include "fuzz_common.h"
#include "refs_mkfs.h"
#include "refs_upgrade.h"
#include "refs_vbr.h"
#include "tests/refs_overlay.h"

#define IMG_SIZE	(1216ULL << 20)	/* 19 containers of 64 MiB */
#define MUT_MAX		64
#define REGIONS		6

static char paths[2][256];
static u64 region_off[2][REGIONS];
static bool ready;

static int make_image(int i, const char *ver)
{
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in;
	struct refs_dev *dev;
	struct refs_supb sb;
	struct refs_vbr v;
	char err[512], z[32];
	u8 sec[REFS_VBR_SECTOR_SIZE];
	const char *argv[16];
	int fd, n = 0;

	snprintf(paths[i], sizeof(paths[i]), "%s/fuzz-upg-XXXXXX",
		 getenv("TMPDIR") ? getenv("TMPDIR") : "/tmp");
	fd = mkstemp(paths[i]);
	if (fd < 0)
		return -1;
	close(fd);
	unlink(paths[i]);
	snprintf(z, sizeof(z), "%llu", (unsigned long long)IMG_SIZE);
	argv[n++] = "mkfs.refs";
	argv[n++] = "-V";
	argv[n++] = ver;
	argv[n++] = "--size";
	argv[n++] = z;
	argv[n++] = "--seed";
	argv[n++] = "3";
	argv[n++] = "--time";
	argv[n++] = "133000000000000000";
	argv[n++] = "-q";
	argv[n++] = paths[i];
	argv[n] = NULL;
	refs_mkfs_testvals_enable();
	if (refs_mkfs_opts_parse(n, (char *const *)argv, &o, err, sizeof(err)) ||
	    refs_mkfs_dev_check(&o, NULL, &t, err, sizeof(err)))
		return -1;
	in.minor = o.minor;
	in.target_bytes = t.bytes;
	in.cluster_size = o.cluster_size;
	in.sector_size = t.sector_size;
	in.min_containers = o.min_containers;
	if (refs_mkfs_layout_compute(&in, &l))
		return -1;
	if (refs_mkfs_build(&o, &t, &l, err, sizeof(err))) {
		refs_mkfs_layout_free(&l);
		return -1;
	}
	refs_mkfs_layout_free(&l);
	if (refs_filedev_open(paths[i], &dev))
		return -1;
	if (refs_dev_read(dev, 0, sec, sizeof(sec)) ||
	    refs_vbr_parse(sec, sizeof(sec), dev->size, false, &v) ||
	    refs_supb_read(dev, &v, &sb)) {
		refs_dev_put(dev);
		return -1;
	}
	region_off[i][0] = 0;
	region_off[i][1] = (v.sectors - 1) * v.sector_size;
	region_off[i][2] = REFS_SUPB_LCN * 4096ULL;
	region_off[i][3] = sb.ckpt_lcn[0] * 4096ULL;
	region_off[i][4] = sb.ckpt_lcn[1] * 4096ULL;
	region_off[i][5] = (REFS_SUPB_LCN + 1) * 4096ULL;
	refs_dev_put(dev);
	return 0;
}

static void cleanup(void)
{
	unlink(paths[0]);
	unlink(paths[1]);
}

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	struct refs_upg_opts o = { .check = true, .target = "img" };
	struct refs_upg_class c;
	struct refs_dev *base, *dev;
	char err[REFS_UPG_ERR_LEN], *out;
	size_t i;
	int img, ret;

	if (!ready) {
		if (make_image(0, "3.4") || make_image(1, "3.7"))
			abort();
		atexit(cleanup);
		ready = true;
	}
	if (size < 1)
		return 0;
	img = data[0] & 1;
	o.to = (data[0] & 2) ? 14 : 7;
	refs_upg_testvals_enable();
	if (refs_filedev_open(paths[img], &base))
		return 0;
	if (refs_overlay_create(base, &dev))
		return 0;
	/* mutations: region, offset (u16, below 4096), xor byte */
	for (i = 1; i + 4 <= size && i < 1 + 4 * MUT_MAX; i += 4) {
		u8 r = data[i] % REGIONS, b;
		u32 off = (data[i + 1] | data[i + 2] << 8) & 0xFFF;
		u64 at = region_off[img][r] + off;

		if (refs_dev_read(dev, at, &b, 1))
			continue;
		b ^= data[i + 3];
		refs_overlay_patch(dev, at, &b, 1);
	}
	ret = refs_upg_classify(dev, o.to, &c);
	if (!ret) {
		FUZZ_ASSERT(c.state <= REFS_UPG_OTHER);
		FUZZ_ASSERT((c.state == REFS_UPG_OTHER) == !c.step);
		FUZZ_ASSERT(strnlen(c.text, sizeof(c.text)) < sizeof(c.text));
	}
	out = malloc(16384);
	if (out) {
		ret = refs_upg_plan(dev, &o, false, &c, out, 16384, err,
				    sizeof(err));
		FUZZ_ASSERT(ret == REFS_UPG_EXIT_OK || ret == REFS_UPG_EXIT_REFUSED ||
			    ret == REFS_UPG_EXIT_IO);
		FUZZ_ASSERT(strnlen(err, sizeof(err)) < sizeof(err));
		free(out);
	}
	refs_dev_put(dev);
	return 0;
}
