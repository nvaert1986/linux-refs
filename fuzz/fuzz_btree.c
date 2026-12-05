// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_btree.c - libFuzzer harness for the bounded B+ tree walk and lookup
 * (spec 003 T021). Input: one byte layout, one byte comparator (0 none,
 * 1 object keys, 2 container keys), 4 x 8 bytes root LCNs, 16 bytes search
 * key, then the device bytes from LCN 0 (real addressing).
 */
#include "fuzz_common.h"

#define HDR (2 + 32 + 16)

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	static const refs_key_cmp cmps[3] = { NULL, refs_cmp_obj_key,
					      refs_cmp_u64_pair };
	struct refs_tree_info info;
	struct refs_pageref root = {};
	struct refs_dev *dev = NULL;
	struct refs_pctx pc = {};
	struct refs_tree t = {};
	struct refs_vbr v;
	u8 hdr[REFS_HDR_SIZE] = {};
	u64 rows = 0, len;
	u8 *vol;
	int i;

	if (size <= HDR)
		return 0;
	refs_user_set_log_quiet(true);
	fuzz_layout(data[0], &v);
	/* the device holds the input, rounded up to whole clusters */
	len = (size - HDR + v.cluster_size - 1) / v.cluster_size * v.cluster_size;
	if (len > (u64)v.clusters * v.cluster_size)
		len = (u64)v.clusters * v.cluster_size;
	vol = calloc(1, len);
	if (!vol)
		return 0;
	memcpy(vol, data + HDR, size - HDR < len ? size - HDR : len);
	if (refs_memdev_create(vol, len, &dev)) {
		free(vol);
		return 0;
	}
	free(vol);
	for (i = 0; i < REFS_REF_LCNS; i++)
		root.lcn[i] = refs_le64(data + 2 + 8 * i) % (len / v.cluster_size);
	for (i = v.clusters_per_page; i < REFS_REF_LCNS; i++)
		root.lcn[i] = 0;
	root.csum_type = REFS_CSUM_CRC64;
	root.digest_len = 8;
	/* the root page's own volume signature and table ID */
	refs_dev_read(dev, root.lcn[0] * v.cluster_size, hdr, sizeof(hdr));
	pc.dev = dev;
	pc.v = &v;
	pc.volsig = refs_le32(hdr + REFS_HDR_VOLSIG_OFF);
	pc.cops = NULL;
	pc.cache = NULL;
	t.pc = &pc;
	t.cmap = NULL;
	t.root = &root;
	t.table_id = refs_le64(hdr + REFS_HDR_TABLE_LO_OFF);
	t.cmp = cmps[data[1] % 3];

	if (!refs_tree_iter(&t, fuzz_touch_row, &rows, &info))
		FUZZ_ASSERT(info.rows == rows);
	if (t.cmp) {
		refs_tree_lookup(&t, data + 34, 16, fuzz_touch_row, NULL, NULL);
		refs_tree_floor(&t, data + 34, 16, fuzz_touch_row, NULL, NULL);
		refs_tree_next(&t, data + 34, 16, fuzz_touch_row, NULL, NULL);
	}
	refs_dev_put(dev);
	return 0;
}
