// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_user_test.c - KUnit-style tests of the userspace back end: file
 * devices and allocation failures. Userspace only (the kernel back end gets
 * its own tests with the block-device reader in spec 008). Test data is
 * invented and written to a temporary file.
 */
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_pcache.h"
#include "refs_user.h"
#include "refs_btree.h"
#include "refs_crc.h"
#include "refs_ns.h"
#include "refs_utf.h"
#include "refs_sha256.h"
#include "refs_tool.h"
#include "refs_le.h"
#include "tests/refs_build.h"

static const u8 content[32] = "linux-refs test file, invented.";

static int make_file(char *path, size_t pathlen)
{
	const char *tmp = getenv("TMPDIR");
	int fd;

	snprintf(path, pathlen, "%s/refs-user-test.XXXXXX", tmp ? tmp : "/tmp");
	fd = mkstemp(path);
	if (fd < 0)
		return -1;
	if (write(fd, content, sizeof(content)) != (ssize_t)sizeof(content)) {
		close(fd);
		unlink(path);
		return -1;
	}
	close(fd);
	return 0;
}

static void filedev_reads(struct kunit *test)
{
	struct refs_dev *dev = NULL;
	char path[512];
	u8 buf[8];

	KUNIT_ASSERT_EQ(test, make_file(path, sizeof(path)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &dev), 0);
	unlink(path);
	KUNIT_EXPECT_EQ(test, dev->size, sizeof(content));
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 6, buf, sizeof(buf)), 0);
	KUNIT_EXPECT_MEMEQ(test, buf, content + 6, sizeof(buf));
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 24, buf, sizeof(buf)), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 25, buf, sizeof(buf)), -ERANGE);
	refs_dev_put(dev);
}

static void filedev_open_errors(struct kunit *test)
{
	struct refs_dev *dev = NULL;

	KUNIT_EXPECT_EQ(test, refs_filedev_open("/nonexistent/refs-test", &dev),
			-ENOENT);
	KUNIT_EXPECT_EQ(test, refs_filedev_open("/", &dev), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_filedev_open(NULL, &dev), -EINVAL);
}

/* Spec 030 T004: writable file devices */
static void filedev_rw_write_flush(struct kunit *test)
{
	struct refs_dev *dev = NULL, *ro = NULL;
	static const u8 patch[8] = "PATCHED";
	char path[512];
	u8 buf[32];

	KUNIT_ASSERT_EQ(test, make_file(path, sizeof(path)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(path, &dev), 0);
	KUNIT_EXPECT_TRUE(test, dev->writable);
	KUNIT_EXPECT_EQ(test, dev->size, sizeof(content));
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 4, patch, sizeof(patch)), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_flush(dev), 0);
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 0, buf, sizeof(buf)), 0);
	KUNIT_EXPECT_MEMEQ(test, buf, content, 4);
	KUNIT_EXPECT_MEMEQ(test, buf + 4, patch, sizeof(patch));
	KUNIT_EXPECT_MEMEQ(test, buf + 12, content + 12, 20);
	/* the file is as long as before: no write past the end */
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 28, patch, sizeof(patch)), -ERANGE);
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 24, patch, sizeof(patch)), 0);

	/* readers are not locked out, and see the data after the flush */
	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &ro), 0);
	KUNIT_EXPECT_FALSE(test, ro->writable);
	KUNIT_EXPECT_EQ(test, refs_dev_write(ro, 0, patch, sizeof(patch)), -EROFS);
	KUNIT_EXPECT_EQ(test, refs_dev_read(ro, 24, buf, sizeof(patch)), 0);
	KUNIT_EXPECT_MEMEQ(test, buf, patch, sizeof(patch));
	refs_dev_put(ro);
	refs_dev_put(dev);
	unlink(path);
}

static void filedev_rw_exclusive(struct kunit *test)
{
	struct refs_dev *a = NULL, *b = NULL;
	char path[512];

	KUNIT_ASSERT_EQ(test, make_file(path, sizeof(path)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(path, &a), 0);
	KUNIT_EXPECT_EQ(test, refs_filedev_open_rw(path, &b), -EBUSY);
	KUNIT_EXPECT_NULL(test, b);
	refs_dev_put(a);
	/* the lock goes with the device */
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(path, &b), 0);
	refs_dev_put(b);
	unlink(path);
}

static void filedev_rw_open_errors(struct kunit *test)
{
	struct refs_dev *dev = NULL;
	char path[512];

	KUNIT_EXPECT_EQ(test, refs_filedev_open_rw("/nonexistent/refs-test", &dev),
			-ENOENT);
	KUNIT_EXPECT_EQ(test, refs_filedev_open_rw("/", &dev), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_filedev_open_rw(NULL, &dev), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_filedev_open_rw("/dev/null", &dev), -EINVAL);
	KUNIT_ASSERT_EQ(test, make_file(path, sizeof(path)), 0);
	KUNIT_EXPECT_EQ(test, refs_filedev_open_rw(path, NULL), -EINVAL);
	refs_user_fail_alloc_after(0);
	KUNIT_EXPECT_EQ(test, refs_filedev_open_rw(path, &dev), -ENOMEM);
	refs_user_fail_alloc_after(-1);
	/* the failed open did not keep the lock */
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(path, &dev), 0);
	refs_dev_put(dev);
	unlink(path);
}

/* A fake pwrite: at most 3 bytes per call, an interrupted call now and then */
static unsigned int fake_calls;
static int fake_mode;

static ssize_t fake_pwrite(int fd, const void *buf, size_t len, off_t off)
{
	fake_calls++;
	if (fake_mode == 1)		/* fail after a few calls */
		return fake_calls > 2 ? (errno = ENOSPC, -1) : (ssize_t)1;
	if (fake_mode == 2)		/* no progress */
		return 0;
	if (fake_calls % 4 == 0) {
		errno = EINTR;
		return -1;
	}
	return pwrite(fd, buf, len < 3 ? len : 3, off);
}

static void filedev_rw_short_writes(struct kunit *test)
{
	struct refs_dev *dev = NULL;
	u8 data[20], buf[20];
	char path[512];
	unsigned int i;

	refs_user_set_pwrite(NULL);	/* a failed earlier test may have left it */
	for (i = 0; i < sizeof(data); i++)
		data[i] = (u8)(0x40 + i);
	KUNIT_ASSERT_EQ(test, make_file(path, sizeof(path)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(path, &dev), 0);

	/* a short write is continued until every byte is written */
	fake_calls = 0;
	fake_mode = 0;
	refs_user_set_pwrite(fake_pwrite);
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 5, data, sizeof(data)), 0);
	KUNIT_EXPECT_EQ(test, fake_calls, 9);	/* 7 pieces of 3, 2 of them EINTR */
	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, 5, buf, sizeof(buf)), 0);
	KUNIT_EXPECT_MEMEQ(test, buf, data, sizeof(data));

	/* an error in the middle is the error of the write */
	fake_calls = 0;
	fake_mode = 1;
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 0, data, sizeof(data)), -ENOSPC);
	/* a call that makes no progress ends the loop with -EIO */
	fake_calls = 0;
	fake_mode = 2;
	KUNIT_EXPECT_EQ(test, refs_dev_write(dev, 0, data, sizeof(data)), -EIO);
	KUNIT_EXPECT_EQ(test, fake_calls, 1);
	refs_user_set_pwrite(NULL);
	refs_dev_put(dev);
	unlink(path);
}

static void allocation_failure(struct kunit *test)
{
	struct refs_dev *dev = NULL;
	char path[512];

	refs_user_fail_alloc_after(0);
	KUNIT_EXPECT_EQ(test, refs_memdev_create(content, 4, &dev), -ENOMEM);
	refs_user_fail_alloc_after(1);	/* the device works, its copy fails */
	KUNIT_EXPECT_EQ(test, refs_memdev_create(content, 4, &dev), -ENOMEM);
	refs_user_fail_alloc_after(0);
	KUNIT_ASSERT_EQ(test, make_file(path, sizeof(path)), 0);
	KUNIT_EXPECT_EQ(test, refs_filedev_open(path, &dev), -ENOMEM);
	unlink(path);
	refs_user_fail_alloc_after(-1);
	KUNIT_EXPECT_EQ(test, refs_memdev_create(content, 4, &dev), 0);
	refs_dev_put(dev);
}

static int count_rows(void *ctx, const struct refs_row *row)
{
	(*(u32 *)ctx)++;
	return 0;
}

/*
 * Every allocation of a walk and of a lookup fails in turn (visited set,
 * key buffers, pages): each attempt ends with -ENOMEM or succeeds, never
 * crashes or leaks (the sanitizer build checks leaks).
 */
static void btree_allocation_failure(struct kunit *test)
{
	static const struct refs_bparams bp = { 14, 4096, 128 };
	struct refs_dev *dev = NULL;
	struct refs_pageref root;
	struct refs_pctx pc = {};
	struct refs_tree t = {};
	struct refs_vbr v;
	u8 sec[512], ref[48], key[16];
	u64 ids[60];
	u8 *vol = calloc(1, rb_bytes(&bp));
	u32 npages, rows, i;
	int n, ret;

	KUNIT_ASSERT_NOT_NULL(test, vol);
	for (i = 0; i < 60; i++)
		ids[i] = 0x700 + 2 * i;
	KUNIT_ASSERT_EQ(test, rb_tree(vol, &bp, 1, 2, 0xE030, ids, 60, 4, 4, 0,
				      ref, &npages), 0);
	rb_vbr(sec, &bp);
	KUNIT_ASSERT_EQ(test, refs_vbr_parse(sec, 512, rb_bytes(&bp), false, &v),
			0);
	KUNIT_ASSERT_EQ(test, refs_memdev_create(vol, rb_bytes(&bp), &dev), 0);
	free(vol);
	KUNIT_ASSERT_EQ(test, refs_pageref_parse(ref, 48, 48, 4, &root), 0);
	pc.dev = dev;
	pc.v = &v;
	pc.volsig = RB_VOLSIG;
	pc.cops = NULL;
	pc.cache = NULL;
	t.pc = &pc;
	t.cmap = NULL;
	t.root = &root;
	t.table_id = 2;
	t.cmp = refs_cmp_obj_key;

	for (n = 0; n < 200; n++) {
		rows = 0;
		refs_user_fail_alloc_after(n);
		ret = refs_tree_iter(&t, count_rows, &rows, NULL);
		refs_user_fail_alloc_after(-1);
		if (!ret)
			break;
		KUNIT_EXPECT_EQ(test, ret, -ENOMEM);
	}
	KUNIT_EXPECT_EQ(test, ret, 0);
	KUNIT_EXPECT_EQ(test, rows, 60);
	KUNIT_EXPECT_GT(test, n, 2);	/* pages and the visited set failed */

	rb_obj_key(key, ids[37]);
	for (n = 0; n < 50; n++) {
		rows = 0;
		refs_user_fail_alloc_after(n);
		ret = refs_tree_lookup(&t, key, 16, count_rows, &rows, NULL);
		refs_user_fail_alloc_after(-1);
		if (!ret)
			break;
		KUNIT_EXPECT_EQ(test, ret, -ENOMEM);
	}
	KUNIT_EXPECT_EQ(test, ret, 0);
	KUNIT_EXPECT_EQ(test, rows, 1);
	refs_dev_put(dev);
}

/* Every allocation of a path resolution fails in turn: -ENOMEM or success */
static void ns_resolve_allocation_failure(struct kunit *test)
{
	struct refs_bparams bp = rb_layouts[2];
	struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8, .ns = true,
				 .ns_dirs = true };
	struct refs_volume *vol = NULL;
	struct refs_dev *dev = NULL;
	struct refs_ns *ns = NULL;
	static const char path[] = "/Docs/hl-a.bin";
	struct refs_entry e;
	u8 buf[64];
	int n, ret;
	u16 i;

	bp.clusters = RB_BIG_CLUSTERS;
	KUNIT_ASSERT_EQ(test, rb_volume_ex_dev(&bp, &o, &dev), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
	for (i = 0; path[i]; i++)
		rb_put16(buf + 2 * i, path[i]);
	for (n = 0; n < 400; n++) {
		refs_user_fail_alloc_after(n);
		ret = refs_ns_resolve(ns, buf, i, &e, NULL);
		refs_user_fail_alloc_after(-1);
		if (!ret && !e.rec_err)
			break;
		KUNIT_EXPECT_TRUE(test, ret == -ENOMEM || e.rec_err == -ENOMEM);
	}
	KUNIT_EXPECT_EQ(test, ret, 0);
	KUNIT_EXPECT_EQ(test, e.rec.link_count, 3);
	KUNIT_EXPECT_GT(test, n, 5);
	refs_ns_close(ns);
	refs_volume_close(vol);
	refs_dev_put(dev);
}

/* UTF-8 to UTF-16LE and back for display (spec 004 FR-060, T010) */
/* SHA-256 test vectors (FIPS 180-4 examples, spec 005 T012) */
static void sha256_vectors(struct kunit *test)
{
	static const char *const in[3] = {
		"", "abc",
		"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq" };
	static const char *const want[3] = {
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
		"248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1" };
	static u8 million[1000];
	struct refs_sha256 c;
	u8 dig[32];
	char hex[65];
	int i;

	for (i = 0; i < 3; i++) {
		refs_sha256_init(&c);
		refs_sha256_update(&c, in[i], strlen(in[i]));
		refs_sha256_final(&c, dig);
		refs_sha256_hex(dig, hex);
		KUNIT_EXPECT_EQ_MSG(test, strcmp(hex, want[i]), 0, "vector %d: %s", i, hex);
	}
	/* one million "a", in pieces of 1000 */
	memset(million, 'a', sizeof(million));
	refs_sha256_init(&c);
	for (i = 0; i < 1000; i++)
		refs_sha256_update(&c, million, sizeof(million));
	refs_sha256_final(&c, dig);
	refs_sha256_hex(dig, hex);
	{
		static const char m[] =
			"cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0";

		KUNIT_EXPECT_EQ(test, strcmp(hex, m), 0);
	}
}

/* The sliced CRC-64 equals the generic one at every length and offset */
static void crc64_sliced(struct kunit *test)
{
	static u8 buf[300];
	u64 seed = 0x9E3779B97F4A7C15ULL;
	size_t off, len;

	for (off = 0; off < sizeof(buf); off++) {
		seed = seed * 6364136223846793005ULL + 1442695040888963407ULL;
		buf[off] = seed >> 56;
	}
	for (off = 0; off < 9; off++)
		for (len = 0; len + off <= sizeof(buf); len += 7)
			KUNIT_EXPECT_EQ_MSG(test,
					    refs_crc64_update(~0ULL, buf + off, len),
					    refs_crc64_generic(~0ULL, buf + off, len),
					    "offset %zu length %zu", off, len);
	/* the check value of CRC-64/NVME: "123456789" */
	KUNIT_EXPECT_EQ(test, refs_crc64_nvme("123456789", 9),
			0xAE8B14860A799888ULL);
}

static char logged[128];
static int logged_level = -1;

static void capture(enum refs_log_level level, const char *line)
{
	logged_level = level;
	snprintf(logged, sizeof(logged), "%s", line);
}

/* The logging hook (spec 007 T004): a core line reaches the hook */
static void log_hook(struct kunit *test)
{
	refs_user_set_log_quiet(false);
	refs_user_set_log_fn(capture);
	refs_log(REFS_LOG_WARN, "invented %d", 42);
	refs_user_set_log_fn(NULL);
	refs_user_set_log_quiet(!getenv("REFS_TEST_LOG"));	/* as the runner */
	KUNIT_EXPECT_EQ(test, logged_level, REFS_LOG_WARN);
	KUNIT_EXPECT_EQ(test, strcmp(logged, "invented 42"), 0);
}

/* A page of @fill for put(): the cache takes it over */
static void *up_page(u8 fill)
{
	u8 *p = malloc(4096);

	if (p)
		memset(p, fill, 4096);
	return p;
}

/*
 * The userspace verified-page cache (spec 012 T006, T008): match, LRU,
 * bound, pages by reference (a held page survives leaving the cache)
 */
static void pcache_lru(struct kunit *test)
{
	const struct refs_pcache_ops *ops = &refs_user_pcache_ops;
	struct refs_pcache_key k[4];
	void *c = ops->create(3 * 4096), *ref, *ref0, *buf;
	const u8 *p, *held;
	unsigned int i;

	KUNIT_ASSERT_NOT_NULL(test, c);
	memset(k, 0, sizeof(k));
	for (i = 0; i < 4; i++) {
		k[i].lcn[0] = 100 + i;
		k[i].digest = 0xABC0 + i;
		k[i].table_id = 0x600;
		k[i].size = 4096;
		k[i].csum_type = 2;
	}
	for (i = 0; i < 3; i++) {
		buf = up_page(i + 1);
		KUNIT_ASSERT_EQ(test, ops->put(c, &k[i], buf, &ref), 0);
		ops->release(c, ref);
	}
	/* a second page under the same key is not taken: the caller's */
	buf = up_page(9);
	KUNIT_EXPECT_NE(test, ops->put(c, &k[0], buf, &ref), 0);
	free(buf);
	p = ops->get(c, &k[0], &ref);
	KUNIT_ASSERT_NOT_NULL(test, p);
	KUNIT_EXPECT_EQ(test, p[0], 1);
	ops->release(c, ref);
	/* any field differing is a miss */
	k[1].digest ^= 1;
	KUNIT_EXPECT_NULL(test, ops->get(c, &k[1], &ref));
	k[1].digest ^= 1;
	k[1].table_id++;
	KUNIT_EXPECT_NULL(test, ops->get(c, &k[1], &ref));
	k[1].table_id--;
	k[1].lcn[1] = 7;
	KUNIT_EXPECT_NULL(test, ops->get(c, &k[1], &ref));
	k[1].lcn[1] = 0;
	/* hold k[0]; a fourth page evicts the least recently used, k[1] */
	held = ops->get(c, &k[0], &ref0);
	KUNIT_ASSERT_NOT_NULL(test, held);
	buf = up_page(4);
	KUNIT_ASSERT_EQ(test, ops->put(c, &k[3], buf, &ref), 0);
	ops->release(c, ref);
	KUNIT_EXPECT_NULL(test, ops->get(c, &k[1], &ref));
	p = ops->get(c, &k[2], &ref);
	KUNIT_ASSERT_NOT_NULL(test, p);
	KUNIT_EXPECT_EQ(test, p[0], 3);
	ops->release(c, ref);
	/* two more pages push the held k[0] out; it stays valid */
	for (i = 1; i < 3; i++) {
		k[i].digest += 0x100;
		buf = up_page(5);
		KUNIT_ASSERT_EQ(test, ops->put(c, &k[i], buf, &ref), 0);
		ops->release(c, ref);
	}
	KUNIT_EXPECT_NULL(test, ops->get(c, &k[0], &ref));
	KUNIT_EXPECT_EQ(test, held[4095], 1);
	ops->release(c, ref0);
	ops->destroy(c);
	/* a page larger than the whole cache is not taken */
	c = ops->create(4095);
	KUNIT_ASSERT_NOT_NULL(test, c);
	buf = up_page(1);
	KUNIT_EXPECT_NE(test, ops->put(c, &k[0], buf, &ref), 0);
	free(buf);
	ops->destroy(c);
}

/* Review finding 12: names in text output without control bytes */
static void tool_text_escapes(struct kunit *test)
{
	const char *plain = "Docs/report v2.txt";

	KUNIT_EXPECT_PTR_EQ(test, refs_tool_text(plain), plain);
	KUNIT_EXPECT_EQ(test, strcmp(refs_tool_text("a\nb"), "a\\x0ab"), 0);
	KUNIT_EXPECT_EQ(test, strcmp(refs_tool_text("\x1b[2Jx\x7f"),
				     "\\x1b[2Jx\\x7f"), 0);
	KUNIT_EXPECT_EQ(test, strcmp(refs_tool_text("caf\xc3\xa9\t"),
				     "caf\xc3\xa9\\x09"), 0);
	/* C1 controls (CSI is U+009B), review N4; other UTF-8 kept */
	KUNIT_EXPECT_EQ(test, strcmp(refs_tool_text("a\xc2\x9b\x32J\xc2\xa0"),
				     "a\\xc2\\x9b2J\xc2\xa0"), 0);
}

/* Text listings: separators in a stored name are escaped per component */
static void tool_text_separators(struct kunit *test)
{
	const char *plain = "report v2.txt";

	KUNIT_EXPECT_PTR_EQ(test, refs_tool_text_name(plain), plain);
	KUNIT_EXPECT_EQ(test, strcmp(refs_tool_text_name("a -> /etc/x\n"),
				     "a -\\x3e \\x2fetc\\x2fx\\x0a"), 0);
	/* the plain variant keeps both characters */
	KUNIT_EXPECT_EQ(test, strcmp(refs_tool_text("a -> b/c"), "a -> b/c"), 0);
	/* a path keeps its '/', '>' goes */
	KUNIT_EXPECT_EQ(test, strcmp(refs_tool_text_path("d/a  -> b"),
				     "d/a  -\\x3e b"), 0);
}

/* A C1 control (U+009B) next to '/' and '>': two bytes, then the separator */
static void tool_text_c1_next_to_separator(struct kunit *test)
{
	KUNIT_EXPECT_EQ(test, strcmp(refs_tool_text_name("\xc2\x9b/\xc2\x80>"),
				     "\\xc2\\x9b\\x2f\\xc2\\x80\\x3e"), 0);
	KUNIT_EXPECT_EQ(test, strcmp(refs_tool_text_name(">\xc2\x9b/"),
				     "\\x3e\\xc2\\x9b\\x2f"), 0);
	/* U+00A0 is no control and stays */
	KUNIT_EXPECT_EQ(test, strcmp(refs_tool_text_name("/\xc2\xa0>"),
				     "\\x2f\xc2\xa0\\x3e"), 0);
}

/* A long name is cut at 16 KiB between escapes, never inside one */
static void tool_text_cut_keeps_escapes(struct kunit *test)
{
	char *in = malloc(20001);
	const char *out;
	size_t len, i;

	KUNIT_ASSERT_NOT_NULL(test, in);
	memset(in, '/', 20000);
	in[20000] = 0;
	out = refs_tool_text_name(in);
	len = strlen(out);
	KUNIT_EXPECT_LT(test, len, (size_t)16384);
	KUNIT_EXPECT_GT(test, len, (size_t)16000);
	KUNIT_EXPECT_EQ(test, len % 4, (size_t)0);
	for (i = 0; i < len; i += 4)
		KUNIT_EXPECT_EQ(test, strncmp(out + i, "\\x2f", 4), 0);
	free(in);
}

/* Four results stay valid together (the arguments of one printf) */
static void tool_text_slot_ring(struct kunit *test)
{
	const char *a = refs_tool_text_name("a>"), *b = refs_tool_text_name("b/");
	const char *c = refs_tool_text("c\n"), *d = refs_tool_text_path("d>");

	KUNIT_EXPECT_EQ(test, strcmp(a, "a\\x3e"), 0);
	KUNIT_EXPECT_EQ(test, strcmp(b, "b\\x2f"), 0);
	KUNIT_EXPECT_EQ(test, strcmp(c, "c\\x0a"), 0);
	KUNIT_EXPECT_EQ(test, strcmp(d, "d\\x3e"), 0);
}

/* A joined path is cut between escapes; without escapes at the same byte */
static void tool_text_cat_cuts_between_escapes(struct kunit *test)
{
	char buf[8];
	size_t pos;

	pos = refs_tool_text_cat(buf, sizeof(buf), 0, "", "ab");
	pos = refs_tool_text_cat(buf, sizeof(buf), pos, "/", "c\\x2fd");
	/* "ab/c" fits (4 more bytes would end at 8 incl. NUL): the escape
	 * "\x2f" does not and is dropped whole
	 */
	KUNIT_EXPECT_EQ(test, strcmp(buf, "ab/c"), 0);
	KUNIT_EXPECT_EQ(test, pos, (size_t)4);
	pos = refs_tool_text_cat(buf, sizeof(buf), 0, "", "abcdefghij");
	KUNIT_EXPECT_EQ(test, strcmp(buf, "abcdefg"), 0);
	KUNIT_EXPECT_EQ(test, pos, (size_t)7);
}

static struct kunit_case refs_user_test_cases[] = {
	KUNIT_CASE(tool_text_escapes),
	KUNIT_CASE(tool_text_separators),
	KUNIT_CASE(tool_text_c1_next_to_separator),
	KUNIT_CASE(tool_text_cut_keeps_escapes),
	KUNIT_CASE(tool_text_slot_ring),
	KUNIT_CASE(tool_text_cat_cuts_between_escapes),
	KUNIT_CASE(filedev_reads),
	KUNIT_CASE(filedev_open_errors),
	KUNIT_CASE(filedev_rw_write_flush),
	KUNIT_CASE(filedev_rw_exclusive),
	KUNIT_CASE(filedev_rw_open_errors),
	KUNIT_CASE(filedev_rw_short_writes),
	KUNIT_CASE(allocation_failure),
	KUNIT_CASE(btree_allocation_failure),
	KUNIT_CASE(ns_resolve_allocation_failure),
	KUNIT_CASE(log_hook),
	KUNIT_CASE(crc64_sliced),
	KUNIT_CASE(sha256_vectors),
	KUNIT_CASE(pcache_lru),
	{}
};

static struct kunit_suite refs_user_test_suite = {
	.name = "refs_user",
	.test_cases = refs_user_test_cases,
};

kunit_test_suite(refs_user_test_suite);
