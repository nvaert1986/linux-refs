// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_wrp.c - libFuzzer harness for the reparse writer's buffer checker
 * and rows (spec 051 T004, T005, T015; FR-003 to FR-005).
 *
 * Every accepted buffer must have the form of FR-004 and must make rows
 * that join back to the buffer, padded to 8 behind the 12-byte value
 * header, in both key forms; refs_reparse_parse() must take it back.
 * The same input is also tried as a symlink target (refs_wrp_link_form(),
 * refs_wrp_build_lx_link()).
 *
 * Input: the buffer.
 */
#include "fuzz_common.h"
#include "refs_page.h"
#include "refs_reparse.h"
#include "refs_vbr.h"
#include "refs_wrp.h"

static u8 out[REFS_WRP_MAX + 512];
static u8 joined[REFS_WRP_MAX + 64];
static u8 lx[REFS_WRP_MAX];

static void check_rows(const u8 *buf, u32 len, bool simple)
{
	struct refs_vbr v = { .minor = simple ? 4 : 14, .page_size = 16384,
			      .cluster_size = 4096 };
	struct refs_row rows[8];
	struct refs_reparse r;
	u32 n, nr, need, k, off = 0, vlen = 12 + ((len + 7) & ~7U);

	need = refs_wrp_rows_buf(&v, simple, len, &nr);
	FUZZ_ASSERT(need <= sizeof(out) && nr <= 8);
	FUZZ_ASSERT(!refs_wrp_rows(&v, simple, buf, len, rows, 8, &n, out,
				   need));
	FUZZ_ASSERT(n == nr);
	for (k = 0; k < n; k++) {
		FUZZ_ASSERT(refs_le32(rows[k].key) == vlen);
		FUZZ_ASSERT(refs_le32(rows[k].key + 4) == off);
		FUZZ_ASSERT(off + rows[k].val_len <= vlen);
		memcpy(joined + off, rows[k].val, rows[k].val_len);
		off += rows[k].val_len;
	}
	FUZZ_ASSERT(off == vlen);
	FUZZ_ASSERT(refs_le32(joined + 4) == len);
	FUZZ_ASSERT(!memcmp(joined + 12, buf, len));
	for (k = 12 + len; k < vlen; k++)
		FUZZ_ASSERT(!joined[k]);
	FUZZ_ASSERT(!refs_reparse_parse(joined + 12, len, &r));
}

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	u32 tag, len, t, dlen, form;
	int ret;

	if (size > REFS_WRP_MAX + 16)
		return 0;
	refs_user_set_log_quiet(true);
	ret = refs_wrp_check(data, size, &tag);
	if (!ret) {
		t = refs_le32(data);
		dlen = refs_le16(data + 4);
		FUZZ_ASSERT(t == tag && t > 1 && size <= REFS_WRP_MAX);
		FUZZ_ASSERT(!refs_le16(data + 6));
		FUZZ_ASSERT(t != REFS_TAG_SYMLINK && t != REFS_TAG_JUNCTION &&
			    t != REFS_TAG_DEDUP);
		if (t & REFS_TAG_MICROSOFT)
			FUZZ_ASSERT(size == 8 + dlen ||
				    (t == REFS_TAG_AF_UNIX && size == 24));
		else
			FUZZ_ASSERT(size == 24 + dlen);
		check_rows(data, size, true);
		check_rows(data, size, false);
	} else {
		FUZZ_ASSERT(ret == -EINVAL ||
			    (ret == -E2BIG && size > REFS_WRP_MAX));
	}
	form = refs_wrp_link_form(data, size);
	ret = refs_wrp_build_lx_link(data, size, lx, sizeof(lx), &len);
	if (ret == -ENAMETOOLONG)
		FUZZ_ASSERT(form && size > REFS_WRP_LX_TARGET_MAX);
	else
		FUZZ_ASSERT(!form == !!ret);
	if (!ret) {
		FUZZ_ASSERT(form == REFS_TAG_SYMLINK ||
			    form == REFS_TAG_LX_SYMLINK);
		FUZZ_ASSERT(!refs_wrp_check(lx, len, &tag));
		FUZZ_ASSERT(tag == REFS_TAG_LX_SYMLINK);
	}
	return 0;
}
