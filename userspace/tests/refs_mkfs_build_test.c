// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_build_test.c - the build of mkfs.refs (spec 040 part G, T057 to
 * T068) on image files in a temporary directory with the test values: the
 * volume opens and passes the strict checker for every version and both
 * cluster sizes, the same options give the same bytes, the write order is
 * pages, flush, checkpoints, flush, superblocks, flush, VBR, flush, a cut at
 * any point before the VBR leaves no VBR, a broken volume is caught, and a
 * shipped build (no test values) refuses. Userspace only; invented data.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <kunit/test.h>

#include "refs_le.h"
#include "refs_log.h"
#include "refs_obj.h"
#include "refs_page.h"
#include "refs_mkfs.h"
#include "refs_strict.h"
#include "refs_user.h"
#include "refs_vbr.h"
#include "refs_volume.h"
#include "refs_wdev.h"

#define SIZE_2G	(2048ULL << 20)

struct mk {
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	char path[64];
};

static void mk_free(struct mk *m)
{
	refs_mkfs_layout_free(&m->l);
	unlink(m->path);
}

/*
 * Parse, check and lay out. With @over the image file m->path exists
 * already (an old volume to go over) and -f is given; without it the path
 * is new. @label may be NULL.
 */
static void mk_init_x(struct kunit *test, struct mk *m, const char *ver, u32 cs,
		      u64 size, const char *mc, bool over, const char *label)
{
	char err[512], c[16], z[32];
	const char *argv[24];
	struct refs_mkfs_in in;
	char *const *av;
	int fd, ret, n = 0;

	if (!over) {
		memset(m, 0, sizeof(*m));
		snprintf(m->path, sizeof(m->path), "/tmp/mkfs-build-XXXXXX");
		fd = mkstemp(m->path);
		KUNIT_ASSERT_TRUE(test, fd >= 0);
		close(fd);
		unlink(m->path);
	}
	snprintf(c, sizeof(c), "%u", cs);
	snprintf(z, sizeof(z), "%llu", (unsigned long long)size);
	argv[n++] = "mkfs.refs";
	argv[n++] = "-V";
	argv[n++] = ver;
	argv[n++] = "-c";
	argv[n++] = c;
	argv[n++] = "--size";
	argv[n++] = z;
	argv[n++] = "--seed";
	argv[n++] = "9";
	argv[n++] = "--time";
	argv[n++] = "133000000000000000";
	argv[n++] = "-q";
	argv[n++] = "--min-containers";
	argv[n++] = mc;
	if (over)
		argv[n++] = "-f";
	if (label) {
		argv[n++] = "-L";
		argv[n++] = label;
	}
	argv[n++] = m->path;
	argv[n] = NULL;
	refs_mkfs_testvals_enable();
	av = (char *const *)argv;
	ret = refs_mkfs_opts_parse(n, av, &m->o, err, sizeof(err));
	KUNIT_ASSERT_EQ(test, ret, 0);
	ret = refs_mkfs_dev_check(&m->o, NULL, &m->t, err, sizeof(err));
	KUNIT_ASSERT_EQ(test, ret, 0);
	in.minor = m->o.minor;
	in.target_bytes = m->t.bytes;
	in.cluster_size = m->o.cluster_size;
	in.sector_size = m->t.sector_size;
	in.min_containers = m->o.min_containers;
	KUNIT_ASSERT_EQ(test, refs_mkfs_layout_compute(&in, &m->l), 0);
}

static void mk_init(struct kunit *test, struct mk *m, const char *ver, u32 cs,
		    u64 size, const char *mc)
{
	mk_init_x(test, m, ver, cs, size, mc, false, NULL);
}

static void strict_clean(struct kunit *test, const char *path, const char *cell)
{
	struct refs_open_opts oo = {};
	struct refs_strict_report sr = {};
	struct refs_volume *vol;
	struct refs_dev *d;

	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &d), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(d, &oo, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_strict_run(vol, &sr), 0);
	if (sr.n)
		printf("        # %s: finding %s %s\n", cell, sr.f[0].check,
		       sr.f[0].text);
	KUNIT_EXPECT_EQ(test, sr.errors, 0);
	KUNIT_EXPECT_EQ(test, sr.warnings, 0);
	KUNIT_EXPECT_TRUE(test, sr.clean);
	refs_strict_free(&sr);
	refs_volume_close(vol);
	refs_dev_put(d);
}

static void build_all(struct kunit *test)
{
	static const char *const vers[] = { "3.4", "3.7", "3.14", "1.1", "1.2" };
	static const u32 sizes[] = { 65536, 4096 };
	unsigned int v, s;

	for (v = 0; v < 5; v++)
		for (s = 0; s < (v < 3 ? 2 : 1); s++) {	/* 1.x: 64 KiB only */
			struct mk m;
			char err[512], cell[48];
			int ret;

			snprintf(cell, sizeof(cell), "%s cluster %u", vers[v], sizes[s]);
			mk_init(test, &m, vers[v], sizes[s], SIZE_2G, "18");
			ret = refs_mkfs_build(&m.o, &m.t, &m.l, err, sizeof(err));
			KUNIT_ASSERT_EQ(test, ret, 0);
			strict_clean(test, m.path, cell);
			mk_free(&m);
		}
}

/* Two builds with one seed and one time are the same bytes (T050, T068) */
static void build_repeat(struct kunit *test)
{
	static const char *const vers[] = { "3.4", "3.7", "3.14", "1.1", "1.2" };
	unsigned int v;

	for (v = 0; v < 5; v++) {
		struct mk a, b;
		char err[512];
		FILE *fa, *fb;
		static u8 x[1 << 20], y[1 << 20];
		size_t n;
		bool same = true;
		int ret;

		mk_init(test, &a, vers[v], v < 3 ? 4096 : 65536,
			SIZE_2G, "18");
		ret = refs_mkfs_build(&a.o, &a.t, &a.l, err, sizeof(err));
		KUNIT_ASSERT_EQ(test, ret, 0);
		mk_init(test, &b, vers[v], v < 3 ? 4096 : 65536,
			SIZE_2G, "18");
		ret = refs_mkfs_build(&b.o, &b.t, &b.l, err, sizeof(err));
		KUNIT_ASSERT_EQ(test, ret, 0);
		fa = fopen(a.path, "r");
		fb = fopen(b.path, "r");
		KUNIT_ASSERT_TRUE(test, fa && fb);
		while ((n = fread(x, 1, sizeof(x), fa)) > 0 && same) {
			if (fread(y, 1, n, fb) != n || memcmp(x, y, n))
				same = false;
		}
		KUNIT_EXPECT_TRUE(test, same);
		fclose(fa);
		fclose(fb);
		mk_free(&a);
		mk_free(&b);
	}
}

static int run_dev(struct mk *m, u32 cut, struct refs_wdev **w, struct refs_dev **base)
{
	char err[512];
	struct refs_dev *d;
	int ret;

	ret = refs_mkfs_dev_open(&m->t, &d, err, sizeof(err));
	if (ret)
		return ret;
	ret = refs_wdev_create(d, w);
	if (ret)
		return ret;
	*base = d;
	refs_wdev_cut_at(*w, cut);
	return refs_mkfs_build_dev(&m->o, &m->t, &m->l, &(*w)->dev, err, sizeof(err));
}

/* The write order of a full build, and cuts before the VBR (T057, T064) */
static void order_of(struct kunit *test, const char *ver, u32 cs)
{
	struct mk m;
	struct refs_wdev *w;
	struct refs_dev *base;
	u32 i, n, flushes[8], nf = 0, step;

	mk_init(test, &m, ver, cs, SIZE_2G, "18");
	KUNIT_ASSERT_EQ(test, run_dev(&m, REFS_WDEV_NEVER, &w, &base), 0);
	n = refs_wdev_nevents(w);
	for (i = 0; i < n; i++)
		if (refs_wdev_event(w, i)->kind == REFS_WEV_FLUSH && nf < 8)
			flushes[nf++] = i;
	KUNIT_ASSERT_EQ(test, nf, 4);
	KUNIT_EXPECT_EQ(test, flushes[3], n - 1);
	/* two checkpoints, then three superblocks, then the VBR and its copy */
	KUNIT_EXPECT_EQ(test, flushes[1] - flushes[0] - 1, 2);
	KUNIT_EXPECT_EQ(test, flushes[2] - flushes[1] - 1, 3);
	KUNIT_EXPECT_EQ(test, flushes[3] - flushes[2] - 1, 2);
	KUNIT_EXPECT_EQ(test, refs_wdev_event(w, flushes[3] - 1)->off, 0);
	KUNIT_EXPECT_EQ(test, refs_wdev_event(w, flushes[2] + 1 > 0 ? flushes[2] + 1 : 0)->off,
			m.l.volume_bytes - 512);
	/* events 0 and 1 zero the two VBR sectors; no other write at offset 0
	 * until the VBR
	 */
	KUNIT_EXPECT_EQ(test, refs_wdev_event(w, 0)->off, m.l.volume_bytes - 512);
	KUNIT_EXPECT_EQ(test, refs_wdev_event(w, 1)->off, 0);
	for (i = 2; i < flushes[2] + 1; i++)
		KUNIT_EXPECT_TRUE(test, refs_wdev_event(w, i)->kind == REFS_WEV_FLUSH ||
				  refs_wdev_event(w, i)->off != 0);
	refs_wdev_free(w);
	refs_dev_put(base);
	mk_free(&m);

	/* cut at sampled points: no VBR, and the build reports the failure */
	step = n / 40 ? n / 40 : 1;
	for (i = 0; i < n; i += step) {
		struct refs_vbr v;
		u8 sec[512];
		FILE *f;

		mk_init(test, &m, ver, cs, SIZE_2G, "18");
		KUNIT_ASSERT_NE(test, run_dev(&m, i, &w, &base), 0);
		f = fopen(m.path, "r");
		KUNIT_ASSERT_NOT_NULL(test, f);
		KUNIT_ASSERT_EQ(test, fread(sec, 1, 512, f), 512);
		fclose(f);
		if (i < flushes[2] + 2)
			KUNIT_EXPECT_NE(test, refs_vbr_parse(sec, 512, SIZE_2G, false, &v), 0);
		refs_wdev_free(w);
		refs_dev_put(base);
		mk_free(&m);
	}
}

static void build_order(struct kunit *test)
{
	order_of(test, "3.7", 4096);
	order_of(test, "1.1", 65536);
	order_of(test, "1.2", 65536);
}

/* Prefill an image file of 2 GiB with the signature of an old volume */
static void old_volume(struct kunit *test, struct mk *m, int kind)
{
	static const u8 gpt[] = "EFI PART";
	static const u8 f2fs[] = { 0x10, 0x20, 0xF5, 0xF2 };
	char err[512];
	u8 junk[4096];
	struct refs_dev *d;
	struct mk old;
	int ret;

	memset(junk, 0xA5, sizeof(junk));
	if (kind == 2) {
		/* an old ReFS volume: a real format first, the same size */
		mk_init(test, &old, "3.14", 4096, SIZE_2G, "18");
		ret = refs_mkfs_build(&old.o, &old.t, &old.l, err, sizeof(err));
		KUNIT_ASSERT_EQ(test, ret, 0);
		snprintf(m->path, sizeof(m->path), "%s", old.path);
		refs_mkfs_layout_free(&old.l);
		return;
	}
	snprintf(m->path, sizeof(m->path), "/tmp/mkfs-build-XXXXXX");
	ret = mkstemp(m->path);
	KUNIT_ASSERT_TRUE(test, ret >= 0);
	close(ret);
	KUNIT_ASSERT_EQ(test, truncate(m->path, SIZE_2G), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(m->path, &d), 0);
	if (kind == 0) {
		/* ext4 with an F2FS and a swap magic and a stale label */
		refs_dev_write(d, 1024, junk, 56);
		refs_dev_write(d, 1080, "\x53\xef", 2);
		refs_dev_write(d, 0x400, f2fs, 4);
		refs_dev_write(d, 4086, "SWAPSPACE2", 10);
		refs_dev_write(d, 0x1000, junk, 4096);
	} else {
		/* a whole disk with a GPT: header at LBA 1, backup in the last sector */
		refs_dev_write(d, 512, gpt, 8);
		refs_dev_write(d, SIZE_2G - 512, gpt, 8);
		refs_dev_write(d, SIZE_2G - 33 * 512, junk, 512);
	}
	refs_dev_put(d);
}

static bool vbr_at(const char *path, u64 off)
{
	struct refs_vbr v;
	u8 sec[512];
	FILE *f = fopen(path, "r");
	bool ok;

	if (!f)
		return false;
	ok = !fseeko(f, off, SEEK_SET) && fread(sec, 1, 512, f) == 512 &&
	     !refs_vbr_parse(sec, 512, SIZE_2G, false, &v);
	fclose(f);
	return ok;
}

static bool all_zero_at(const char *path, u64 off, size_t n)
{
	u8 *buf = malloc(n);
	FILE *f = fopen(path, "r");
	size_t i;
	bool ok = false;

	if (f && buf && !fseeko(f, off, SEEK_SET) && fread(buf, 1, n, f) == n) {
		ok = true;
		for (i = 0; i < n && ok; i++)
			ok = !buf[i];
	}
	if (f)
		fclose(f);
	free(buf);
	return ok;
}

/*
 * A forced format over an ext4, GPT or ReFS image: every old signature is
 * gone afterwards and nothing but the new volume's VBR (both copies) is left
 * at the ends; a cut after the first two events leaves no VBR at either end
 */
static void build_over_old(struct kunit *test)
{
	int kind;

	for (kind = 0; kind < 3; kind++) {
		struct mk m = {};
		struct refs_wdev *w;
		struct refs_dev *base;
		u32 n, i, step;
		char err[512];
		bool z;
		int ret;

		old_volume(test, &m, kind);
		mk_init_x(test, &m, "3.7", 4096, SIZE_2G, "18", true, NULL);
		ret = refs_mkfs_build(&m.o, &m.t, &m.l, err, sizeof(err));
		KUNIT_ASSERT_EQ(test, ret, 0);
		/* the old signatures and everything near them are gone */
		z = all_zero_at(m.path, 512, 3584) &&
		    all_zero_at(m.path, SIZE_2G - 0x10000, 0x8000);
		KUNIT_EXPECT_TRUE(test, z || kind == 2);
		KUNIT_EXPECT_TRUE(test, vbr_at(m.path, 0));
		KUNIT_EXPECT_TRUE(test, vbr_at(m.path, SIZE_2G - 512));
		strict_clean(test, m.path, "over an old volume");
		refs_mkfs_layout_free(&m.l);

		/* the same volume again with cuts: for any cut after the two VBR
		 * sectors went, no VBR at either end
		 */
		old_volume(test, &m, kind);
		mk_init_x(test, &m, "3.7", 4096, SIZE_2G, "18", true, NULL);
		KUNIT_ASSERT_EQ(test, run_dev(&m, REFS_WDEV_NEVER, &w, &base), 0);
		n = refs_wdev_nevents(w);
		refs_wdev_free(w);
		refs_dev_put(base);
		refs_mkfs_layout_free(&m.l);
		unlink(m.path);
		step = n / 25 ? n / 25 : 1;
		for (i = 2; i < n; i += step) {
			old_volume(test, &m, kind);
			mk_init_x(test, &m, "3.7", 4096, SIZE_2G, "18", true, NULL);
			KUNIT_ASSERT_NE(test, run_dev(&m, i, &w, &base), 0);
			if (i < n - 6) {
				KUNIT_EXPECT_FALSE(test, vbr_at(m.path, 0));
				KUNIT_EXPECT_FALSE(test, vbr_at(m.path, SIZE_2G - 512));
			}
			refs_wdev_free(w);
			refs_dev_put(base);
			mk_free(&m);
		}
		unlink(m.path);
	}
}

/* The marker of a test image is in the volume whatever the label (T045) */
static int find_marker(void *ctx, const struct refs_row *row)
{
	bool *found = ctx;

	if (row->key_len == 8 && refs_le64(row->key) == 0x520 &&
	    row->val_len >= REFS_MKFS_VOLINFO_LEN &&
	    !memcmp(row->val + REFS_MKFS_VOLINFO_LEN - 16, "MKFSTEST", 8))
		*found = true;
	return 0;
}

static void build_marker(struct kunit *test)
{
	static const char *const labels[] = { NULL, "DATA" };
	unsigned int l;

	for (l = 0; l < 2; l++) {
		struct mk m;
		struct refs_open_opts oo = {};
		struct refs_volume *vol;
		struct refs_object ob;
		struct refs_tree t = {};
		struct refs_dev *d;
		char err[512];
		bool found = false;
		int ret;

		mk_init_x(test, &m, "3.7", 4096, SIZE_2G, "18", false, labels[l]);
		ret = refs_mkfs_build(&m.o, &m.t, &m.l, err, sizeof(err));
		KUNIT_ASSERT_EQ(test, ret, 0);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(m.path, &d), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(d, &oo, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, 0x500, &ob), 0);
		t.pc = &vol->pc;
		t.cmap = &vol->cmap;
		t.root = &ob.root;
		t.table_id = 0x500;
		KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, find_marker, &found, NULL), 0);
		KUNIT_EXPECT_TRUE(test, found);
		refs_volume_close(vol);
		refs_dev_put(d);
		mk_free(&m);
	}
}

/*
 * A failure before the first write leaves the target untouched (no block of
 * the sparse image allocated) and says so; a later one says it was changed
 */
static void build_early_failure(struct kunit *test)
{
	int n, early = 0;

	for (n = 1; n < 4000; n += 37) {
		struct mk m;
		struct refs_wdev *w;
		struct refs_dev *base;
		struct stat st;
		int ret;

		mk_init(test, &m, "3.7", 4096, SIZE_2G, "18");
		refs_user_fail_alloc_after(n);
		ret = run_dev(&m, REFS_WDEV_NEVER, &w, &base);
		refs_user_fail_alloc_after(-1);
		if (!ret) {
			refs_wdev_free(w);
			refs_dev_put(base);
			mk_free(&m);
			break;
		}
		if (stat(m.path, &st) == 0 && st.st_blocks == 0)
			early++;
		else
			KUNIT_EXPECT_NE(test, ret, REFS_MKFS_EXIT_REFUSED);
		refs_wdev_free(w);
		refs_dev_put(base);
		mk_free(&m);
	}
	KUNIT_EXPECT_TRUE(test, early > 0);
}

/* A broken volume is caught by the check of the tool's path (T065) */
static void build_broken(struct kunit *test)
{
	struct mk m;
	char err[512];
	struct refs_dev *d;
	u8 b = 0x5a;

	mk_init(test, &m, "3.4", 4096, SIZE_2G, "18");
	m.o.no_check = true;
	KUNIT_ASSERT_EQ(test, refs_mkfs_build(&m.o, &m.t, &m.l, err, sizeof(err)), 0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(m.path, &d), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_write(d, 0x2c, &b, 1), 0);
	refs_dev_put(d);
	KUNIT_EXPECT_EQ(test, refs_mkfs_check(&m.t, err, sizeof(err)),
			REFS_MKFS_EXIT_IO);
	KUNIT_EXPECT_NOT_NULL(test, strstr(err, "written but"));
	mk_free(&m);
}

/*
 * -I (F-WR-072, F-BTREE-065): the root directory's table root has the
 * integrity checksum type 1 at +0x16; without -I 0
 */
static void build_integrity_root(struct kunit *test)
{
	static const char *const vers[] = { "3.4", "3.7", "3.14" };
	unsigned int i;

	for (i = 0; i < 2 * ARRAY_SIZE(vers); i++) {
		struct refs_open_opts oo = {};
		struct refs_volume *vol;
		struct refs_object ob;
		struct refs_tree t = {};
		struct refs_page *pg;
		struct refs_dev *d;
		struct mk m;
		char err[512];

		mk_init(test, &m, vers[i / 2], 4096, SIZE_2G, "18");
		m.o.integrity = i & 1;
		KUNIT_ASSERT_EQ(test, refs_mkfs_build(&m.o, &m.t, &m.l, err,
						      sizeof(err)), 0);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(m.path, &d), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(d, &oo, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, 0x600, &ob), 0);
		t.pc = &vol->pc;
		t.cmap = &vol->cmap;
		t.root = &ob.root;
		t.table_id = 0x600;
		KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &pg), 0);
		KUNIT_EXPECT_EQ(test, refs_le16(pg->data + REFS_HDR_SIZE + 0x16),
				i & 1);
		refs_page_put(pg);
		refs_volume_close(vol);
		refs_dev_put(d);
		mk_free(&m);
	}
}

/*
 * The S15 findings the strict check gives on an image (@area: S15 reads the
 * whole log area, as refs-info does); without @want, info lines are not
 * counted
 */
static u32 s15_count_at(struct kunit *test, const char *path,
			const char *want, bool area, enum refs_strict_sev *sev)
{
	struct refs_strict_report sr = { .log_area = area };
	struct refs_open_opts oo = {};
	struct refs_volume *vol;
	struct refs_dev *d;
	u32 i, n = 0;

	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &d), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(d, &oo, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_strict_run(vol, &sr), 0);
	for (i = 0; i < sr.n; i++)
		if (!strcmp(sr.f[i].check, "S15") &&
		    (!want || strstr(sr.f[i].text, want)) &&
		    (want || sr.f[i].sev != REFS_STRICT_INFO)) {
			n++;
			if (sev)
				*sev = sr.f[i].sev;
		}
	refs_strict_free(&sr);
	refs_volume_close(vol);
	refs_dev_put(d);
	return n;
}

static u32 s15_count(struct kunit *test, const char *path, const char *want)
{
	return s15_count_at(test, path, want, false, NULL);
}

/* What a case changes; AREA + n is the control area + n */
#define AREA	0x10000
#define BLK1	0x100000	/* in the second control block */
#define NOSEAL	0x200000	/* leave the checksum as it was */

static const struct s15_cut {
	const char *ver;
	u32 cs;
	u32 off;
	u64 val;
	u32 len;
	const char *want;
} s15_cuts[] = {
	{ "3.14", 4096, 0x04, 0x12345678, 4, "volume signature" },
	{ "3.14", 4096, 0x08, 2, 4, "header sizes" },
	{ "3.14", 4096, 0x0C, 0x2000, 4, "header sizes" },
	{ "3.14", 4096, 0x38, 2, 4, "header sizes" },
	{ "3.14", 4096, 0x3C, 2, 4, "header sizes" },
	{ "3.14", 4096, 0x54, 0x80, 4, "header sizes" },
	{ "3.14", 4096, 0x28, 0x10000000F, 8, "LSN" },
	{ "3.14", 4096, 0x30, 1, 8, "LSN" },
	{ "3.14", 4096, 0x78, 0x10000000F, 8, "record LSN" },
	{ "3.14", 4096, 0x98, 0xF50, 4, "payload length" },
	{ "3.14", 4096, 0xA0, 0x30, 4, "payload offset" },
	/* the record header form (F-LOG-004): +0x34 0 or 1 with the offset */
	{ "3.14", 4096, 0xAC, 0, 4, "record header form" },
	{ "3.14", 4096, 0xAC, 2, 4, "record header form" },
	{ "3.4", 4096, 0xAC, 1, 4, "record header form" },
	{ "3.14", 4096, 0xA8, 2, 4, "record type" },
	{ "3.14", 4096, NOSEAL | 0x400, 0x5A, 1, "checksum" },
	{ "3.14", 4096, AREA + 0x28, 0x77, 1, "GUID" },
	{ "3.14", 4096, AREA + 0x3C, 0, 4, "flag 0x1" },
	{ "3.14", 4096, AREA + 0x40, 2, 4, "+0x40" },
	{ "3.14", 4096, AREA + 0x08, 0x123, 8, "log range" },
	{ "3.14", 4096, AREA + 0x00, 0x10, 8, "sequence" },
	{ "3.14", 4096, BLK1 | 0x04, 0x12345678, 4, "block 1" },
	{ "3.14", 4096, BLK1 | AREA, 0x15, 8, "sequence" },
	{ "3.4", 4096, 0x04, 0x12345678, 4, "volume signature" },
	{ "3.7", 4096, AREA + 0x40, 2, 4, "+0x40" },
	/* 64 KiB: the range in clusters (the row's unit) is refused */
	{ "3.4", 65536, AREA + 0x08, 0, 8, "4 KiB blocks" },
	{ "3.14", 65536, AREA + 0x08, 0, 8, "4 KiB blocks" },
};

/*
 * S15 (F-LOG-003, F-LOG-004, F-LOG-008, F-LOG-009): a fresh volume passes,
 * each rule broken alone fails, on both control blocks, every version and
 * both cluster sizes (the 64 KiB log range in 4 KiB blocks passes, in
 * clusters fails); the block is resealed (F-LOG-008) unless the case is
 * the checksum. A log entry without the volume signature at +0x04 is
 * found too. Unsupported versions are skipped by refs_strict_run()
 * (refs_strict_test.c strict_unsupported_run).
 */
static void build_log_ctl_checked(struct kunit *test)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(s15_cuts); i++) {
		const struct s15_cut *c = &s15_cuts[i];
		struct refs_open_opts oo = {};
		struct refs_volume *vol;
		struct refs_log_info li;
		struct refs_dev *d;
		struct mk m;
		char err[512];
		u8 blk[4096];
		u32 off = c->off & 0xFFFF, area, cs = c->cs;
		int b = !!(c->off & BLK1);
		u64 at;

		mk_init(test, &m, c->ver, cs, SIZE_2G, "18");
		m.o.no_check = true;
		KUNIT_ASSERT_EQ(test, refs_mkfs_build(&m.o, &m.t, &m.l, err,
						      sizeof(err)), 0);
		KUNIT_EXPECT_EQ_MSG(test, s15_count(test, m.path, NULL), 0,
				    "case %u: fresh volume", i);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(m.path, &d), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(d, &oo, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_log_find(vol, &li), 0);
		refs_volume_close(vol);
		refs_dev_put(d);
		at = li.control[b] * cs;
		KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(m.path, &d), 0);
		KUNIT_ASSERT_EQ(test, refs_dev_read(d, at, blk, sizeof(blk)), 0);
		area = 0x78 + refs_le32(blk + 0x78 + 0x28);
		if (c->off & AREA)
			off += area;
		if (c->off & AREA && (c->off & 0xFFFF) == 0x08 && cs != 4096) {
			/* the row's clusters instead of 4 KiB blocks */
			refs_put_le64(blk + area + 0x08, li.start);
			refs_put_le64(blk + area + 0x10, li.end);
		} else if (c->len == 8) {
			refs_put_le64(blk + off, c->val);
		} else if (c->len == 4) {
			refs_put_le32(blk + off, (u32)c->val);
		} else {
			blk[off] ^= (u8)c->val;
		}
		if (!(c->off & NOSEAL)) {
			refs_put_le64(blk + 0x80, 0);
			refs_put_le64(blk + 0x80, refs_mkfs_log_csum(blk, sizeof(blk)));
		}
		KUNIT_ASSERT_EQ(test, refs_dev_write(d, at, blk, sizeof(blk)), 0);
		refs_dev_put(d);
		KUNIT_EXPECT_EQ_MSG(test, s15_count(test, m.path, c->want), 1,
				    "case %u (%s %u, +0x%x): no S15 '%s'", i,
				    c->ver, cs, c->off, c->want);
		mk_free(&m);
	}
}

/*
 * S15: a log entry at the checkpoint's position with the log's GUID but
 * without the volume signature at +0x04 (F-LOG-003) is counted once
 */
static void build_log_entry_sig(struct kunit *test)
{
	struct refs_open_opts oo = {};
	struct refs_volume *vol;
	struct refs_log_info li;
	struct refs_dev *d;
	struct mk m;
	char err[512];
	u8 blk[4096] = {};
	u64 pos;

	mk_init(test, &m, "3.7", 4096, SIZE_2G, "18");
	m.o.no_check = true;
	KUNIT_ASSERT_EQ(test, refs_mkfs_build(&m.o, &m.t, &m.l, err, sizeof(err)),
			0);
	KUNIT_ASSERT_EQ(test, refs_filedev_open(m.path, &d), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(d, &oo, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_log_find(vol, &li), 0);
	pos = vol->ck.log_lsn;
	memcpy(blk, "MLog", 4);
	refs_put_le32(blk + 0x04, vol->sb.volsig ^ 1);
	refs_volume_close(vol);
	refs_dev_put(d);
	refs_put_le32(blk + 0x08, 1);
	refs_put_le32(blk + 0x0C, 4096);
	memcpy(blk + 0x10, li.guid, 16);
	refs_put_le64(blk + 0x28, pos);
	refs_put_le32(blk + 0x38, 1);
	refs_put_le32(blk + 0x3C, 1);
	refs_put_le32(blk + 0x54, 0x78);
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(m.path, &d), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_write(d, li.start * 4096 +
					     (u32)pos * 4096ULL, blk,
					     sizeof(blk)), 0);
	refs_dev_put(d);
	KUNIT_EXPECT_EQ(test, s15_count(test, m.path, "without the volume signature"),
			1);
	mk_free(&m);
}

/* The log's place and its control area's generation on a made volume */
static void s15_log(struct kunit *test, const char *path,
		    struct refs_log_info *li, u32 *volsig)
{
	struct refs_open_opts oo = {};
	struct refs_volume *vol;
	struct refs_dev *d;

	KUNIT_ASSERT_EQ(test, refs_filedev_open(path, &d), 0);
	KUNIT_ASSERT_EQ(test, refs_volume_open(d, &oo, &vol), 0);
	KUNIT_ASSERT_EQ(test, refs_log_find(vol, li), 0);
	KUNIT_ASSERT_TRUE(test, li->have_ctl);
	*volsig = vol->sb.volsig;
	refs_volume_close(vol);
	refs_dev_put(d);
}

/*
 * Control block @i of a 3.14 volume in the 0x38 form, as Windows 11 writes
 * it (F-LOG-004): the control area moves from +0xB8 to +0xB0, payload
 * offset 0x38, +0x34 = 0, resealed (F-LOG-008)
 */
static void s15_ctl38(struct kunit *test, const char *path,
		      const struct refs_log_info *li, int i)
{
	struct refs_dev *d;
	u8 blk[4096];
	u64 at = li->control[i] * 4096;

	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(path, &d), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_read(d, at, blk, sizeof(blk)), 0);
	KUNIT_ASSERT_EQ(test, refs_le32(blk + 0x78 + 0x28), 0x40u);
	memmove(blk + 0x78 + 0x38, blk + 0x78 + 0x40, 0xE48);
	memset(blk + 0x78 + 0x38 + 0xE48, 0, 8);
	refs_put_le32(blk + 0x78 + 0x28, 0x38);
	refs_put_le32(blk + 0x78 + 0x34, 0);
	refs_put_le64(blk + 0x80, 0);
	refs_put_le64(blk + 0x80, refs_mkfs_log_csum(blk, sizeof(blk)));
	KUNIT_ASSERT_EQ(test, refs_dev_write(d, at, blk, sizeof(blk)), 0);
	refs_dev_put(d);
}

/*
 * A redo entry (F-LOG-003, F-LOG-004 type 2) at block @nb of the log area,
 * of generation @gen, with payload offset @poff and form @form, sealed
 */
static void s15_entry(struct kunit *test, const char *path,
		      const struct refs_log_info *li, u32 volsig, u32 nb,
		      u32 gen, u32 poff, u32 form)
{
	struct refs_dev *d;
	u8 blk[4096] = {};

	memcpy(blk, "MLog", 4);
	refs_put_le32(blk + 0x04, volsig);
	refs_put_le32(blk + 0x08, 1);
	refs_put_le32(blk + 0x0C, 4096);
	memcpy(blk + 0x10, li->guid, 16);
	refs_put_le32(blk + 0x20, gen);
	refs_put_le64(blk + 0x28, 1ULL << 32 | nb);
	refs_put_le32(blk + 0x38, 1);
	refs_put_le32(blk + 0x3C, 1);
	refs_put_le32(blk + 0x54, 0x78);
	refs_put_le64(blk + 0x78, 1ULL << 32 | nb);
	refs_put_le32(blk + 0x78 + 0x20, 0xF50);
	refs_put_le32(blk + 0x78 + 0x28, poff);
	refs_put_le32(blk + 0x78 + 0x30, 2);
	refs_put_le32(blk + 0x78 + 0x34, form);
	refs_put_le64(blk + 0x80, refs_mkfs_log_csum(blk, sizeof(blk)));
	KUNIT_ASSERT_EQ(test, refs_filedev_open_rw(path, &d), 0);
	KUNIT_ASSERT_EQ(test, refs_dev_write(d, li->start * 4096 +
					     (u64)nb * 4096, blk,
					     sizeof(blk)), 0);
	refs_dev_put(d);
}

/*
 * S15 (F-LOG-004, 2026-12-12): Windows 11 24H2 writes the 0x38 form on 3.14
 * after its read-write mount, also over a 0x40 log; the 0x38 form
 * throughout the control blocks and the current generation is valid (a
 * warning: Server 2025 replaces it with event 138, F-WR-125 "Q-119 (b)"),
 * entries of earlier generations are not judged, a 0x40 entry of the
 * current generation is a mix (an error, without "Windows mounts without
 * the log": no read path checks the form)
 */
static void build_log_form38_314(struct kunit *test)
{
	enum refs_strict_sev sev = REFS_STRICT_INFO;
	struct refs_log_info li;
	struct mk m;
	char err[512];
	u32 volsig;

	mk_init(test, &m, "3.14", 4096, SIZE_2G, "18");
	m.o.no_check = true;
	KUNIT_ASSERT_EQ(test, refs_mkfs_build(&m.o, &m.t, &m.l, err, sizeof(err)),
			0);
	s15_log(test, m.path, &li, &volsig);
	s15_ctl38(test, m.path, &li, 0);
	s15_ctl38(test, m.path, &li, 1);
	KUNIT_EXPECT_EQ(test, s15_count_at(test, m.path, NULL, true, NULL), 1);
	KUNIT_EXPECT_EQ(test, s15_count_at(test, m.path, "0x38 form on 3.14",
					   true, &sev), 1);
	KUNIT_EXPECT_EQ(test, sev, REFS_STRICT_WARN);
	/* this generation's entries in the same form; an older one's not */
	s15_entry(test, m.path, &li, volsig, 7, li.generation, 0x38, 0);
	s15_entry(test, m.path, &li, volsig, 8, li.generation - 1, 0x40, 1);
	KUNIT_EXPECT_EQ(test, s15_count_at(test, m.path, NULL, true, NULL), 1);
	/* a 0x40 entry of this generation: a mix */
	s15_entry(test, m.path, &li, volsig, 9, li.generation, 0x40, 1);
	KUNIT_EXPECT_EQ(test, s15_count_at(test, m.path, "mixes the forms",
					   true, &sev), 1);
	KUNIT_EXPECT_EQ(test, sev, REFS_STRICT_ERR);
	KUNIT_EXPECT_EQ(test, s15_count_at(test, m.path, "without the log",
					   true, NULL), 0);
	/* the chain from the checkpoint does not reach it: the 0x38 warning */
	KUNIT_EXPECT_EQ(test, s15_count(test, m.path, NULL), 1);
	KUNIT_EXPECT_EQ(test, s15_count(test, m.path, "0x38 form on 3.14"), 1);
	mk_free(&m);
}

/*
 * S15: control blocks in two forms, a 0x40 entry of the current generation
 * on 3.4, and an entry of another pair are errors (F-LOG-004)
 */
static void build_log_form_mix(struct kunit *test)
{
	struct refs_log_info li;
	struct mk m;
	char err[512];
	u32 volsig;

	mk_init(test, &m, "3.14", 4096, SIZE_2G, "18");
	m.o.no_check = true;
	KUNIT_ASSERT_EQ(test, refs_mkfs_build(&m.o, &m.t, &m.l, err, sizeof(err)),
			0);
	s15_log(test, m.path, &li, &volsig);
	s15_ctl38(test, m.path, &li, 1);
	KUNIT_EXPECT_EQ(test, s15_count_at(test, m.path, "two forms", true,
					   NULL), 1);
	KUNIT_EXPECT_EQ(test, s15_count_at(test, m.path, NULL, true, NULL), 1);
	mk_free(&m);

	mk_init(test, &m, "3.4", 4096, SIZE_2G, "18");
	m.o.no_check = true;
	KUNIT_ASSERT_EQ(test, refs_mkfs_build(&m.o, &m.t, &m.l, err, sizeof(err)),
			0);
	s15_log(test, m.path, &li, &volsig);
	s15_entry(test, m.path, &li, volsig, 7, li.generation, 0x38, 0);
	KUNIT_EXPECT_EQ(test, s15_count_at(test, m.path, NULL, true, NULL), 0);
	s15_entry(test, m.path, &li, volsig, 8, li.generation, 0x38, 1);
	KUNIT_EXPECT_EQ(test, s15_count_at(test, m.path, "other than", true,
					   NULL), 1);
	s15_entry(test, m.path, &li, volsig, 8, li.generation, 0x40, 1);
	KUNIT_EXPECT_EQ(test, s15_count_at(test, m.path, "mixes the forms",
					   true, NULL), 1);
	KUNIT_EXPECT_EQ(test, s15_count_at(test, m.path, NULL, true, NULL), 1);
	mk_free(&m);
}

/*
 * A shipped build (no refs_mkfs_testvals) makes every Server version with
 * the values of the facts and no marker (Q-100); it refuses only the
 * Windows 11 oracle, and writes nothing then (T044, T062)
 */
static void build_shipped(struct kunit *test)
{
	static const char *const vers[] = { "3.4", "3.7", "3.14" };
	unsigned int i;

	for (i = 0; i < 2 * ARRAY_SIZE(vers); i++) {
		u32 cs = i & 1 ? 65536 : 4096;
		struct refs_page *pg;
		struct mk m;
		struct refs_open_opts oo = {};
		struct refs_volume *vol;
		struct refs_object ob;
		struct refs_tree t = {};
		struct refs_dev *d;
		char err[512];
		bool found = false;

		mk_init(test, &m, vers[i / 2], cs, SIZE_2G, "18");
		refs_mkfs_testvals_disable();
		KUNIT_ASSERT_EQ(test, refs_mkfs_build(&m.o, &m.t, &m.l, err,
						      sizeof(err)), 0);
		KUNIT_ASSERT_EQ(test, refs_filedev_open(m.path, &d), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(d, &oo, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, 0x500, &ob), 0);
		t.pc = &vol->pc;
		t.cmap = &vol->cmap;
		t.root = &ob.root;
		t.table_id = 0x500;
		KUNIT_ASSERT_EQ(test, refs_tree_iter(&t, find_marker, &found, NULL), 0);
		KUNIT_EXPECT_FALSE(test, found);
		/*
		 * F-WR-037, F-BTREE-065: object 0x520's table root has +0x16 = 1
		 * at 4 KiB and 2 at 64 KiB on 3.4 and 3.7, 0 on 3.14; +0x14 = 2
		 */
		KUNIT_ASSERT_EQ(test, refs_obj_lookup(vol, 0x520, &ob), 0);
		t.root = &ob.root;
		t.table_id = 0x520;
		KUNIT_ASSERT_EQ(test, refs_tree_root(&t, &pg), 0);
		KUNIT_EXPECT_EQ(test, refs_le16(pg->data + REFS_HDR_SIZE + 0x14), 2);
		KUNIT_EXPECT_EQ(test, refs_le16(pg->data + REFS_HDR_SIZE + 0x16),
				i / 2 == 2 ? 0 : cs == 4096 ? 1 : 2);
		refs_page_put(pg);
		/*
		 * F-WR-112: root 11 holds one whole-volume row; node flags 0x06
		 * and key index high half 0xFFFF on 3.4 and 3.7, 0x0E and 0 on
		 * 3.14 (delta keys, base key 0)
		 */
		{
			struct refs_tree g = { .pc = &vol->pc, .cmap = &vol->cmap,
					       .root = &vol->ck.roots[11],
					       .table_id = 0x0F };
			const u8 *h;

			KUNIT_ASSERT_EQ(test, refs_tree_root(&g, &pg), 0);
			h = pg->data + pg->ihdr;
			KUNIT_EXPECT_EQ(test, pg->nrows, 1);
			KUNIT_EXPECT_EQ(test, pg->ihdr, 0x278);
			KUNIT_EXPECT_EQ(test, pg->node_flags, i / 2 == 2 ? 0x0E : 0x06);
			KUNIT_EXPECT_EQ(test, refs_le32(pg->data + pg->size - 4),
					i / 2 == 2 ? 0x28U : 0xFFFF0028U);
			KUNIT_EXPECT_EQ(test, refs_le64(h + 0x28 + 0x10 + 8),
					vol->vbr.clusters);
			refs_page_put(pg);
		}
		refs_volume_close(vol);
		refs_dev_put(d);
		refs_mkfs_testvals_enable();
		mk_free(&m);
	}
	{
		struct mk m;
		char err[512];

		mk_init(test, &m, "3.14", 4096, SIZE_2G, "18");
		refs_mkfs_testvals_disable();
		m.o.oracle = REFS_MKFS_ORACLE_WIN11;
		KUNIT_EXPECT_EQ(test, refs_mkfs_build(&m.o, &m.t, &m.l, err,
						      sizeof(err)),
				REFS_MKFS_EXIT_REFUSED);
		KUNIT_EXPECT_NOT_NULL(test, strstr(err, "not supported yet"));
		KUNIT_EXPECT_NE(test, access(m.path, F_OK), 0);
		refs_mkfs_testvals_enable();
		mk_free(&m);
	}
}

static struct kunit_case build_cases[] = {
	KUNIT_CASE(build_all),
	KUNIT_CASE(build_repeat),
	KUNIT_CASE(build_order),
	KUNIT_CASE(build_early_failure),
	KUNIT_CASE(build_over_old),
	KUNIT_CASE(build_marker),
	KUNIT_CASE(build_broken),
	KUNIT_CASE(build_shipped),
	KUNIT_CASE(build_integrity_root),
	KUNIT_CASE(build_log_ctl_checked),
	KUNIT_CASE(build_log_entry_sig),
	KUNIT_CASE(build_log_form38_314),
	KUNIT_CASE(build_log_form_mix),
	{}
};

static struct kunit_suite build_suite = {
	.name = "refs_mkfs_build",
	.test_cases = build_cases,
};

kunit_test_suite(build_suite);
