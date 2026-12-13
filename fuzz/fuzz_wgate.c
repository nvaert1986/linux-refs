// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_wgate.c - libFuzzer harness of the read-write start (spec 044
 * FR-025, T020; T018 found no harness that reaches refs_wgate_mount() and
 * refs_wsess_start() on damaged volumes): a fresh mkfs.refs volume of 3.4,
 * 3.7 or 3.14 gets patches on its metadata (the boot sector, the
 * superblock, both checkpoints and the root page of every checkpoint
 * table; checksums never reject in this build) through an overlay, then
 * the write gates and the writer session start as refs-fuse runs them
 * (tests/refs_wstep.c). Each must refuse or start, never crash, hang or
 * leak; a started session creates one file, writes to it and unmounts
 * cleanly, or stops writing with an error.
 *
 * Input: byte 0 the version, then 5 bytes per patch: the target page,
 * u16 offset in it, the value, and a mode byte (set or flip).
 */
#include <stdio.h>
#include <unistd.h>

#include "fuzz_common.h"
#include "refs_mkfs.h"
#include "tests/refs_wstep.h"

#define NVER	3
#define NTGT	(3 + REFS_CKPT_ROOT_COUNT)

static struct refs_dev *base[NVER];
static u64 tgt[NVER][NTGT];
static u32 ntgt[NVER];
static u32 tlen[NVER];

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

	snprintf(path, sizeof(path), "%s/fuzz-wgate-XXXXXX", tmp ? tmp : "/tmp");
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

/* The metadata pages the patches go to */
static void targets(unsigned int k)
{
	struct refs_volume *vol = NULL;
	u64 cs, lcn;
	u32 i;

	FUZZ_ASSERT(!refs_volume_open(base[k], NULL, &vol));
	cs = vol->vbr.cluster_size;
	tlen[k] = vol->vbr.page_size;
	tgt[k][ntgt[k]++] = 0;
	tgt[k][ntgt[k]++] = vol->sb.lcn * cs;
	tgt[k][ntgt[k]++] = vol->ck.lcn * cs;
	for (i = 0; i < REFS_CKPT_ROOT_COUNT && ntgt[k] < NTGT; i++)
		if (vol->ck.roots[i].lcn[0] &&
		    !refs_vlcn_to_lcn(&vol->cmap, vol->ck.roots[i].lcn[0], &lcn))
			tgt[k][ntgt[k]++] = lcn * cs;
	refs_volume_close(vol);
}

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	static const struct ws_op mk = { .kind = WS_CREATE, .path = "/g",
					 .seed = "1", .a = 5000, .via = -1 };
	static const struct ws_op wr = { .kind = WS_WRITE, .path = "/g",
					 .seed = "2", .a = 100, .b = 9000,
					 .via = -1 };
	char msg[REFS_WGATE_MSG_LEN];
	struct refs_dev *pat = NULL;
	struct ws s = { 0 };
	unsigned int k;
	size_t at;

	if (size < 1)
		return 0;
	refs_user_set_log_quiet(true);
	k = data[0] % NVER;
	if (!base[k]) {
		FUZZ_ASSERT(!mkfs_base(k, &base[k]));
		targets(k);
	}
	/* the damaged volume: an overlay with the patches */
	FUZZ_ASSERT(!ws_ov_create(base[k], &pat));
	for (at = 1; at + 5 <= size && at < 1 + 5 * 16; at += 5) {
		u64 off = tgt[k][data[at] % ntgt[k]] +
			  refs_le16(data + at + 1) % tlen[k];
		u8 b = 0;

		if (refs_dev_read(pat, off, &b, 1))
			continue;
		b = data[at + 4] & 1 ? b ^ data[at + 3] : data[at + 3];
		refs_dev_write(pat, off, &b, 1);
	}
	if (!ws_start(&s, pat, 0, msg, sizeof(msg))) {
		if (!ws_do(&s, &mk))
			ws_do(&s, &wr);
		ws_finish(&s);
	}
	ws_free(&s);
	refs_dev_put(pat);
	return 0;
}
