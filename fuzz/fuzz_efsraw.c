// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_efsraw.c - libFuzzer harness for the raw EFS backup stream parser
 * (spec 054 FR-008; F-FEAT-071): a stream checked by refs_efsraw_parse();
 * every chunk it hands out must lie inside the input, follow the one
 * before it and agree with the size.
 *
 * Input: the whole raw stream.
 */
#include "fuzz_common.h"
#include "refs_efsraw.h"

#define MAX_INPUT	1048576U

static bool inside(const u8 *data, size_t size, const u8 *p, size_t len)
{
	return p >= data && len <= size && (size_t)(p - data) <= size - len;
}

static void touch(const u8 *p, size_t len)
{
	refs_crc32c_update(0, p, len);
}

/* F-11: the payload of a chunk from its clusters holding data */
static u32 ct_len(u32 real, u16 present, u32 cs)
{
	u32 i, left, sum = 0;

	for (i = 0; i * cs < real; i++) {
		if (!(present & (1u << i)))
			continue;
		left = real - i * cs;
		sum += ((left < cs ? left : cs) + 511) & ~511U;
	}
	return sum;
}

static void check_chunks(const u8 *data, size_t size,
			 const struct refs_efsraw *r)
{
	struct refs_efsraw_iter it = { 0 };
	struct refs_efsraw_chunk c, d;
	u32 i = 0;
	u32 cs = r->cluster_log2 == 0x0C ? 4096 : 65536;
	u64 end = 0;

	while (!refs_efsraw_next(r, &it, &c)) {
		FUZZ_ASSERT(i < r->nchunks);
		FUZZ_ASSERT(c.off == (u64)i * REFS_EFSRAW_CHUNK);
		FUZZ_ASSERT(!refs_efsraw_chunk(r, i, &d));
		FUZZ_ASSERT(d.off == c.off && d.real == c.real &&
			    d.ct == c.ct && d.ct_len == c.ct_len &&
			    d.hole == c.hole && d.present == c.present);
		FUZZ_ASSERT(c.hole == !c.ct_len && c.hole == !c.ct);
		/* F-11: one entry per cluster holding data, the last short */
		FUZZ_ASSERT(c.real && c.real <= REFS_EFSRAW_CHUNK);
		FUZZ_ASSERT(c.hole == !c.present);
		FUZZ_ASSERT(c.ct_len == ct_len(c.real, c.present, cs));
		FUZZ_ASSERT(c.ct_len <= REFS_EFSRAW_CHUNK);
		end = c.off + c.real;
		/* every chunk but the last is a full one */
		FUZZ_ASSERT(i + 1 == r->nchunks || c.real == REFS_EFSRAW_CHUNK);
		if (c.ct_len) {
			FUZZ_ASSERT(inside(data, size, c.ct, c.ct_len));
			touch(c.ct, c.ct_len);
		}
		i++;
	}
	FUZZ_ASSERT(i == r->nchunks);
	FUZZ_ASSERT(r->size == end);
	FUZZ_ASSERT(r->size_stated);
	FUZZ_ASSERT(refs_efsraw_next(r, &it, &c) == -ENOENT);
	FUZZ_ASSERT(refs_efsraw_chunk(r, r->nchunks, &d) == -EINVAL);
}

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	struct refs_efsraw r;
	int ret;

	if (size > MAX_INPUT)
		return 0;
	refs_user_set_log_quiet(true);
	ret = refs_efsraw_parse(data, size, &r);
	if (ret) {
		FUZZ_ASSERT(ret == -EINVAL || ret == -EOPNOTSUPP ||
			    ret == -ENOMEM);
		FUZZ_ASSERT(!r.body && !r.chunks && !r.nchunks && !r.size);
		return 0;
	}
	FUZZ_ASSERT(r.efs_version == 2 || r.efs_version == 4);
	FUZZ_ASSERT(r.body_len && inside(data, size, r.body, r.body_len));
	touch(r.body, r.body_len);
	if (r.kind == REFS_EFSRAW_FOLDER) {
		FUZZ_ASSERT(!r.nchunks && !r.size && !r.sparse &&
			    !r.cluster_log2);
		return 0;
	}
	FUZZ_ASSERT(r.kind == REFS_EFSRAW_FILE);
	FUZZ_ASSERT(inside(data, size, r.chunks, r.chunks_len));
	/* an empty file with a named stream takes that stream's size */
	FUZZ_ASSERT((!r.nchunks && !r.size &&
		     (!r.cluster_log2 || r.named)) ||
		    r.cluster_log2 == 0x0C || r.cluster_log2 == 0x10);
	FUZZ_ASSERT(r.nchunks || !r.named || r.cluster_log2);
	check_chunks(data, size, &r);
	if (r.named) {
		struct refs_efsraw nr;

		/* one named stream (F-5): not empty, not sparse */
		FUZZ_ASSERT(!r.sparse && r.ns_nchunks && r.ns_units &&
			    r.ns_units <= REFS_EFSRAW_NAME_MAX);
		FUZZ_ASSERT(inside(data, size, r.ns_name, 2u * r.ns_units));
		FUZZ_ASSERT(r.chunks + r.chunks_len <= r.ns_chunks);
		FUZZ_ASSERT(refs_efsraw_named(&r, &nr) == 0);
		FUZZ_ASSERT(!nr.named && !nr.sparse && nr.size == r.ns_size &&
			    nr.cluster_log2 == r.cluster_log2);
		FUZZ_ASSERT(inside(data, size, nr.chunks, nr.chunks_len));
		check_chunks(data, size, &nr);
	} else {
		struct refs_efsraw nr;

		FUZZ_ASSERT(refs_efsraw_named(&r, &nr) == -ENOENT);
	}
	return 0;
}
