// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_fsck.c - libFuzzer harness of fsck.refs (spec 058 T092, SC-004): a
 * volume with changed metadata goes through the check, every repair, the
 * undo file and the undo. All of it is untrusted input, and the repair
 * writes: nothing may crash, hang or leak, no write may lie outside the
 * volume, a repaired volume must open, and its undo must have every byte
 * back. Refusals are expected.
 *
 * Bases: fresh mkfs.refs volumes of 3.4, 3.7 and 3.14 (1,152 MiB, 4 KiB
 * clusters, a sparse file in TMPDIR, made once per process and unlinked at
 * once), and the builder's 1.1 and 1.2 volumes, also with a change journal.
 *
 * Input: byte 0 the base (bits 0 to 6) and whether the clean mark is taken
 * off both checkpoints (bit 7); then changes of 5 bytes and their data: u16
 * which metadata page (0xFFFF: anywhere, in steps of 4 KiB by the next
 * word), u16 the offset in it, u8 the length.
 */
#include <stdio.h>
#include <unistd.h>

#include "fuzz_common.h"
#include "refs_ckpt.h"
#include "refs_fsck.h"
#include "refs_mkfs.h"
#include "refs_replay.h"
#include "refs_strict.h"
#include "refs_volume.h"
#include "refs_wver.h"

#define NMKFS		3
#define NV1X		4
#define NBASES		(NMKFS + NV1X)
#define LIMIT		(64ULL << 20)
#define MAX_PAGES	4096
#define MAX_PATCHES	32

static struct fbase {
	struct refs_dev *dev;
	u64 page[MAX_PAGES];	/* byte offsets of the metadata pages */
	u32 n;
	u32 unit;		/* bytes of a page */
	u64 ckpt[2];
	bool v1x;
} base[NBASES];

static FILE *null;

static int mkfs_base(unsigned int k, struct refs_dev **out)
{
	static const char *const vers[NMKFS] = { "3.4", "3.7", "3.14" };
	const char *tmp = getenv("TMPDIR");
	char path[4096], err[512];
	const char *const argv[] = { "mkfs.refs", "-q", "-V", vers[k], "--size",
				     "1207959552", path, NULL };
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	struct refs_mkfs_opts o;
	struct refs_mkfs_in in;
	int fd, ret;

	snprintf(path, sizeof(path), "%s/fuzz-fsck-XXXXXX", tmp ? tmp : "/tmp");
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

static int v1x_base(unsigned int k, struct refs_dev **out)
{
	u64 bytes;
	u8 *img = rb_v1x_volume(1 + k % 2, k / 2 ? RB_V1X_JOURNAL : RB_V1X_RARE,
				&bytes);
	int ret = img ? refs_memdev_create(img, bytes, out) : -1;

	refs_free(img);
	return ret;
}

/* What the check reads of the volume, noted by a device in between */
struct spy {
	struct refs_dev dev;
	struct fbase *b;
};

static int spy_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	struct fbase *b = ((struct spy *)dev->priv)->b;
	u32 i;

	for (i = 0; i < b->n && b->page[i] != off; i++)
		;
	if (i == b->n && b->n < MAX_PAGES && len <= 65536)
		b->page[b->n++] = off;
	return refs_dev_read(b->dev, off, buf, len);
}

static const struct refs_dev_ops spy_ops = { .read = spy_read };

static void base_get(unsigned int sel)
{
	struct fbase *b = &base[sel];
	struct refs_strict_report r = {};
	struct spy s = { .b = b };
	struct refs_volume *vol;
	int i;

	if (b->dev)
		return;
	b->v1x = sel >= NMKFS;
	FUZZ_ASSERT(!(b->v1x ? v1x_base(sel - NMKFS, &b->dev) :
			       mkfs_base(sel, &b->dev)));
	s.dev = (struct refs_dev){ &spy_ops, &s, b->dev->size };
	FUZZ_ASSERT(!refs_volume_open(&s.dev, NULL, &vol));
	b->unit = b->v1x ? REFS_V1X_BLOCK_SIZE : vol->vbr.cluster_size;
	for (i = 0; i < 2; i++)
		b->ckpt[i] = vol->sb.ckpt_lcn[i] * b->unit;
	FUZZ_ASSERT(!refs_fsck_look(vol, &r));
	refs_strict_free(&r);
	refs_volume_close(vol);
	FUZZ_ASSERT(b->n);
}

/* The volume to repair: every write is inside it */
static int guard_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	return refs_dev_read(dev->priv, off, buf, len);
}

static int guard_write(struct refs_dev *dev, u64 off, const void *buf,
		       size_t len)
{
	struct refs_dev *to = dev->priv;

	FUZZ_ASSERT(off <= to->size && len <= to->size - off);
	return refs_dev_write(to, off, buf, len);
}

static int guard_flush(struct refs_dev *dev)
{
	return refs_dev_flush(dev->priv);
}

static const struct refs_dev_ops guard_ops = {
	.read = guard_read, .write = guard_write, .flush = guard_flush,
};

static int same_block(void *ctx, u64 off, const u8 *data)
{
	struct refs_dev *was = ctx;
	u8 b[4096];

	FUZZ_ASSERT(!refs_dev_read(was, off, b, sizeof(b)));
	FUZZ_ASSERT(!memcmp(b, data, sizeof(b)));
	return 0;
}

static void change(const struct fbase *b, struct refs_dev *bad, const u8 *data,
		   size_t size)
{
	u32 zero[2] = {}, k, off, len;
	size_t i = 1;
	u64 at;
	int n;

	if (data[0] & 0x80)
		for (n = 0; n < 2; n++) {
			if (b->v1x) {
				refs_dev_write(bad, b->ckpt[n] +
					       REFS_V1X_CKPT_PAYLOAD_OFF,
					       zero, 4);
				refs_dev_write(bad, b->ckpt[n] +
					       REFS_V1X_CKPT_PAYLOAD_LEN,
					       zero, 4);
			} else {
				refs_dev_write(bad, b->ckpt[n] +
					       REFS_CKPT_PAYLOAD_OFF, zero, 4);
				refs_dev_write(bad, b->ckpt[n] +
					       REFS_CKPT_PAYLOAD_LEN, zero, 4);
			}
		}
	for (n = 0; n < MAX_PATCHES && i + 5 < size; n++) {
		k = refs_le16(data + i);
		off = refs_le16(data + i + 2);
		len = data[i + 4];
		i += 5;
		if (len > size - i)
			len = size - i;
		at = k == 0xFFFF ? (u64)off * 4096 :
		     b->page[k % b->n] + off % b->unit;
		if (len && at + len <= bad->size)
			refs_dev_write(bad, at, data + i, len);
		i += len;
	}
}

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	struct refs_dev *bad, *work, guard;
	struct refs_fsck_run run = { .yes = true };
	char undo[4096];
	const char *tmp = getenv("TMPDIR");
	struct refs_volume *vol;
	unsigned int sel;
	int code;

	if (size < 1)
		return 0;
	if (!null) {
		null = fopen("/dev/null", "w");
		FUZZ_ASSERT(null && !setenv("REFS_TEST_FSCK_ALL", "1", 1));
		refs_user_set_log_quiet(true);
		refs_wver_test_old = true;
	}
	sel = (data[0] & 0x7F) % NBASES;
	base_get(sel);
	if (refs_rovl_create(base[sel].dev, false, LIMIT, &bad))
		return 0;
	change(&base[sel], bad, data, size);
	if (refs_rovl_create(bad, false, LIMIT, &work)) {
		refs_dev_put(bad);
		return 0;
	}
	guard = (struct refs_dev){ &guard_ops, work, work->size };
	guard.writable = true;
	snprintf(undo, sizeof(undo), "%s/fuzz-fsck-%d.undo", tmp ? tmp : "/tmp",
		 (int)getpid());
	unlink(undo);
	run.dev = &guard;
	run.out = null;
	run.undo_file = undo;
	code = refs_fsck_repair(&run);
	if (code & REFS_FSCK_EXIT_FIXED) {
		FUZZ_ASSERT(!refs_volume_open(work, NULL, &vol));
		refs_volume_close(vol);
		FUZZ_ASSERT(refs_fsck_unrepair(&run) == REFS_FSCK_EXIT_OK);
		FUZZ_ASSERT(!refs_rovl_each(work, same_block, bad));
		unlink(undo);
	} else {
		/* nothing changed, and no undo file for nothing */
		FUZZ_ASSERT(code & REFS_FSCK_EXIT_ERROR || !refs_rovl_bytes(work));
		FUZZ_ASSERT(code & REFS_FSCK_EXIT_ERROR || access(undo, F_OK));
		unlink(undo);
	}
	refs_dev_put(work);
	refs_dev_put(bad);
	return 0;
}
