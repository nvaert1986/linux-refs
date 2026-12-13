// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_globals.c - libFuzzer harness for the 1.6 readers of global tables:
 * the block reference count table (root 6, refs_refcount_shared(), spec
 * 090) and the parent-child table (root 4, refs_ns_parent(), spec 094).
 * Each input builds a namespace volume of the builder with fuzzed rows in
 * both roots, then asks both readers.
 *
 * Input: a selector byte (layout = sel % RB_NLAYOUTS), a byte with the row
 * counts (low nibble: root 6, high nibble: root 4, at most 3 each), then
 * per row u16 key length, u16 value length and the bytes (lengths capped),
 * then queries: u64 virtual LCN, u32 count, u64 directory ID, repeated
 * while input lasts (at most 8).
 */
#include "fuzz_common.h"
#include "refs_ns.h"
#include "refs_refcount.h"
#include "refs_volume.h"

#define MAX_ROWS	3
#define MAX_KEY		64
#define MAX_VAL		2200

struct in {
	const u8 *p;
	size_t left;
};

static bool take(struct in *in, void *out, size_t n)
{
	if (in->left < n)
		return false;
	memcpy(out, in->p, n);
	in->p += n;
	in->left -= n;
	return true;
}

static u32 rows_of(struct in *in, struct rb_row *rows, u32 n)
{
	u32 i;

	for (i = 0; i < n; i++) {
		u8 hdr[4];
		u16 kl, vl;

		if (!take(in, hdr, sizeof(hdr)))
			break;
		kl = refs_le16(hdr) % (MAX_KEY + 1);
		vl = refs_le16(hdr + 2) % (MAX_VAL + 1);
		if (!kl || in->left < (size_t)kl + vl)
			break;
		rows[i] = (struct rb_row){ in->p, kl, in->p + kl, vl, 0, false };
		in->p += kl + vl;
		in->left -= kl + vl;
	}
	return i;
}

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	struct rb_row rc[MAX_ROWS], pc[MAX_ROWS];
	struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8, .ns = true,
				 .ns_dirs = true };
	struct in in = { data, size };
	struct refs_volume *vol = NULL;
	struct refs_dev *dev = NULL;
	struct refs_ns *ns = NULL;
	struct refs_bparams bp;
	u8 sel, counts;
	u32 q;

	if (!take(&in, &sel, 1) || !take(&in, &counts, 1))
		return 0;
	bp = rb_layouts[sel % RB_NLAYOUTS];
	if (bp.cluster_size == 4096)
		bp.clusters = RB_BIG_CLUSTERS;
	o.rc_n = rows_of(&in, rc, (counts & 0xF) % (MAX_ROWS + 1));
	o.rc_rows = o.rc_n ? rc : NULL;
	o.pc_n = rows_of(&in, pc, (counts >> 4) % (MAX_ROWS + 1));
	o.pc_rows = o.pc_n ? pc : NULL;
	if (rb_volume_ex_dev(&bp, &o, &dev))
		return 0;	/* rows the builder cannot place */
	if (refs_volume_open(dev, NULL, &vol) || refs_ns_open(vol, &ns))
		goto out;
	for (q = 0; q < 8; q++) {
		u8 b[20];
		u64 vlcn, dir, n = 0, parent = 0;
		u32 count;
		int ret;

		if (!take(&in, b, sizeof(b)))
			break;
		vlcn = refs_le64(b);
		count = refs_le32(b + 8) % (1U << 20);
		dir = refs_le64(b + 12);
		ret = refs_refcount_shared(vol, vlcn, count, &n);
		if (!ret)
			FUZZ_ASSERT(n <= count);
		else
			FUZZ_ASSERT(ret < 0 && !n);
		ret = refs_ns_parent(ns, dir, &parent);
		if (dir == REFS_NS_ROOT)
			FUZZ_ASSERT(!ret && parent == REFS_NS_ROOT);
		FUZZ_ASSERT(ret <= 0);
	}
out:
	refs_ns_close(ns);
	refs_volume_close(vol);
	refs_dev_put(dev);
	return 0;
}
