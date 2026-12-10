// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_wtree.c - libFuzzer harness for the B+ tree writer (spec 032 T042):
 * raw bytes as an operation stream on a tree in the page store of the
 * model harness (userspace/tests/refs_wmodel.c), with the checks of the
 * model test after every operation, and a variant that edits a tree whose
 * pages were corrupted on the device.
 *
 * Input: byte 0 selects the volume (bits 0-2: 0 to 5); the values 6 and 7
 * select the embedded variant instead (below), name
 * keys (bit 3), a bulk build first (bit 4), the corrupted variant (bit 5)
 * and the commit interval (bits 6-7); byte 1 the name length and the size
 * of the start tree. Then operations of 4 bytes: kind, two bytes of a key
 * number, one byte for the value length or a count.
 *
 * Model mode: every operation must give what the model expects; after
 * each one the tree equals the model, passes the F-BTREE-062 checks, its
 * counters equal a recount, no empty leaf sits below the root and no page
 * leaked. Injected store failures (a refused take, a failed page write)
 * must fail the edit and the handle and leave the committed tree as it
 * was; the harness then goes back to it. Any mismatch aborts the run.
 *
 * Embedded variant (spec 032 T035, 2.1): byte 0 bits 0-2 are 6 or 7, bits
 * 3-5 mod 6 the volume; a stream table whose root is embedded in a row
 * value (wm_open_emb()), filled from byte 1 as the start tree and then
 * edited by the same operations, so that it grows into pages below and
 * shrinks again; the model checks as above, and on 3.14 an edit past the
 * value's room must be refused with nothing changed (F-WR-095, F-WR-114).
 *
 * Corrupted mode: a start tree is built and committed, then patches (one
 * byte count, then per patch a page index, a u16 offset, a length byte and
 * the bytes) change its pages on the device. Edits may then fail, but an
 * edit in which the reader (or the node loader) refused a page must fail,
 * and no page refused in it may be rewritten or freed.
 */
#include "fuzz_common.h"
#include "refs_wtree.h"
#include "tests/refs_wchk.h"
#include "tests/refs_wmodel.h"

#define NLAY		6
#define MAXOPS		64
#define CAPM		4096

/* Stores of 8 MiB, one device per layout for the whole run */
static const struct refs_bparams fbp[NLAY] = {
	{ 4, 4096, 2048 }, { 7, 4096, 2048 }, { 14, 4096, 2048 },
	{ 4, 65536, 128 }, { 7, 65536, 128 }, { 14, 65536, 128 },
};

/*
 * One device per layout, kept for the whole process. Reruns of an input are
 * reproducible because the content left by an earlier input never matters:
 * wm_open() writes the empty root first, every later page is written
 * before the tree refers to it, the reader and the writer only follow
 * references, and the corrupted variant patches only places of the current
 * tree. Nothing reads a place this input did not write.
 */
static struct refs_dev *devs[NLAY];
static struct wm h;

/*
 * refs_wchk.c is linked for its tree checks; its volume helpers report
 * through KUnit, which the fuzzer never runs: a failed report traps.
 */
void kunit_report(struct kunit *test, bool ok, bool assert, const char *file,
		  int line, const char *what, long long left, long long right)
{
	FUZZ_ASSERT(ok);
}

static void must_check(void)
{
	const char *why = NULL;

	FUZZ_ASSERT(!wm_check(&h, &why));
}

/*
 * Commit the store and the model, then the committed tree must read back
 * as the model of it (not in the corrupted variant: its pages are patched,
 * and the model no longer describes them)
 */
static void commit_checked(bool corrupt)
{
	const char *why = NULL;

	wm_commit(&h);
	if (!corrupt)
		FUZZ_ASSERT(!wm_check_committed(&h, &why));
}

/* After an edit: a failed handle goes back to the committed tree */
static void after_op(int ret)
{
	const char *why = NULL;

	if (h.wt.failed) {
		FUZZ_ASSERT(!wm_check_failed(&h, ret, &why));
		FUZZ_ASSERT(!wm_abort(&h));
	}
	must_check();
}

static u32 plen_of(u8 c)
{
	return 9 + (u32)c * (wm_plen_max(&h) - 9) / 255;
}

/* One operation; @corrupt: the corrupted variant (no abort to the model) */
static int run_op(const u8 *op, bool corrupt, u32 every, u32 *since)
{
	u64 id = (op[1] | op[2] << 8) % CAPM;
	u32 i, n;
	int ret = 0;

	switch (op[0] % 8) {
	case 0:
		ret = wm_insert(&h, id, 0, plen_of(op[3]));
		break;
	case 1:
		ret = wm_update(&h, id, op[3], plen_of(op[3]));
		break;
	case 2:
		ret = wm_delete(&h, id);
		break;
	case 3:
		/* a run of model rows from a place */
		n = op[3] % 16 + 1;
		for (i = 0; i < n && h.nm && !ret; i++)
			ret = wm_delete(&h, h.m[(u32)id % h.nm].id);
		break;
	case 4:
		/* a run of new keys */
		n = op[3] % 32 + 1;
		for (i = 0; i < n && !ret; i++)
			ret = wm_insert(&h, (id + i) % CAPM, 0, plen_of(op[3] * 7));
		break;
	case 5:
		if (!h.wt.failed)
			commit_checked(corrupt);
		break;
	case 6:
		/* a store failure ahead */
		if (op[3] & 1)
			h.fail_write = h.nwrite + 1 + op[3] / 2 % 16;
		else
			h.fail_take = h.ntake + 1 + op[3] / 2 % 16;
		return 0;
	default:
		if (!corrupt)
			FUZZ_ASSERT(!wm_abort(&h));
		break;
	}
	if (++*since >= every && !h.wt.failed) {
		commit_checked(corrupt);
		*since = 0;
	}
	return ret;
}

/*
 * The start tree: in order, or as a bulk build. At most 71 rows of at most
 * a page each, committed every 8 rows, so the smallest store (120 places of
 * 64 KiB) always has room: a failure is a bug, not a full store.
 */
static void start_tree(u8 sel, u8 size)
{
	u64 ids[256];
	u32 n = size, i;

	for (i = 0; i < n; i++)
		ids[i] = 3 * (i + 1);
	if (sel & 0x10) {
		FUZZ_ASSERT(!wm_bulk(&h, ids, n, plen_of(size), 0));
		return;
	}
	for (i = 0; i < n; i++) {
		int ret = wm_insert(&h, ids[i], 0, plen_of(size));

		/* a 3.14 embedded root refuses to grow past its room */
		FUZZ_ASSERT(!ret || (h.emb && h.v.minor == 14 &&
				     ret == -EOPNOTSUPP));
		if (i % 8 == 7)
			commit_checked(false);
	}
	commit_checked(false);
}

/* The bytes of the corrupted variant: patches of the committed pages */
static size_t corrupt(const u8 *data, size_t size, size_t i)
{
	u32 np, p, slot, k;

	if (i >= size)
		return i;
	np = data[i++] % 8 + 1;
	for (p = 0; p < np && i + 4 <= size; p++) {
		u32 pick = data[i], off = data[i + 1] | data[i + 2] << 8;
		u32 len = data[i + 3] % 16 + 1;

		i += 4;
		if (len > size - i)
			len = size - i;
		/* the pick-th page in use */
		for (slot = 0, k = 0; slot < h.nslots; slot++)
			if (h.used[slot] && k++ == pick % h.inuse)
				break;
		if (slot < h.nslots && len) {
			u64 at = (WM_FIRST + (u64)slot * h.cpp) * h.v.cluster_size +
				 off % h.v.page_size;

			if (off % h.v.page_size + len > h.v.page_size)
				len = h.v.page_size - off % h.v.page_size;
			FUZZ_ASSERT(!refs_dev_write(h.dev, at, data + i, len));
		}
		i += len;
	}
	return i;
}

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	u32 lay, every, since = 0, nops = 0;
	bool names, bad = false, emb;
	size_t i;
	u8 sel;

	if (size < 2)
		return 0;
	refs_user_set_log_quiet(true);
	sel = data[0];
	emb = sel % 8 >= NLAY;
	lay = emb ? (sel >> 3) % 8 % NLAY : sel % 8;
	names = !emb && (sel & 0x08);
	bad = !emb && (sel & 0x20);
	every = 1 + (sel >> 6) * 5;
	if (!devs[lay]) {
		u8 *zero = refs_zalloc(rb_bytes(&fbp[lay]));

		FUZZ_ASSERT(zero);
		FUZZ_ASSERT(!refs_memdev_create_rw(zero, rb_bytes(&fbp[lay]),
						   &devs[lay]));
		refs_free(zero);
	}
	/* no page cache in the corrupted variant: pages change in place */
	if (emb)
		FUZZ_ASSERT(!wm_open_emb(&h, &fbp[lay], devs[lay], CAPM));
	else
		FUZZ_ASSERT(!wm_open(&h, &fbp[lay], devs[lay], names,
				     8 + data[1] % (WM_NAME_MAX - 7), CAPM,
				     !bad));
	start_tree(emb ? sel & ~0x10 : sel,
		   bad ? data[1] % 64 + 8 : data[1] % 32);
	must_check();
	i = 2;
	if (bad) {
		i = corrupt(data, size, i);
		h.lax = true;
		if (wm_abort(&h)) {
			wm_close(&h);
			return 0;
		}
	}
	for (; i + 4 <= size && nops < MAXOPS; i += 4, nops++) {
		int ret;

		if (bad) {
			u32 refused = 0, s;

			memset(h.refused, 0, h.nslots);
			h.edited_refused = false;
			ret = run_op(data + i, true, every, &since);
			for (s = 0; s < h.nslots; s++)
				refused += h.refused[s];
			/* a refused page fails the edit and is never rewritten */
			FUZZ_ASSERT(!h.edited_refused);
			if (refused && (data[i] % 8 < 5))
				FUZZ_ASSERT(ret);
			/*
			 * An edit that went through may leave pages it never
			 * touched corrupt, so the whole tree need not read;
			 * but it must not hold a page the writer refused. (The
			 * recount reads pages through the reader directly, not
			 * through wm_load(), so it is not part of this check.)
			 */
			if (!ret && !h.wt.failed) {
				const char *why = NULL;

				FUZZ_ASSERT(!wm_check_refused(&h, &why));
			}
			if (h.wt.failed)
				break;
			continue;
		}
		ret = run_op(data + i, false, every, &since);
		after_op(ret);
	}
	wm_close(&h);
	return 0;
}
