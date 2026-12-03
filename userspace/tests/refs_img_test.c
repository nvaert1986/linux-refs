// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_img_test.c - KUnit-style tests of the disk image layer (spec 021):
 * detection, VHDX (dynamic, fixed, differencing, log replay), dynamic and
 * differencing VHD, qcow2 (versions 2 and 3, compressed clusters, extended
 * L2, backing files), parent chains and hostile images. Every image is
 * built here, byte by byte, from the formats' public documents ([MS-VHDX],
 * the VHD Image Format Specification 1.0 and QEMU's qcow2.rst), never with
 * the code under test. All data is invented byte patterns. Userspace only.
 */
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/types.h>

#ifdef REFS_HAVE_ZLIB
#include <zlib.h>
#endif
#ifdef REFS_HAVE_ZSTD
#include <zstd.h>
#endif

#include <kunit/test.h>

#include "refs_crc.h"
#include "refs_img.h"

#define KIB	1024ULL
#define MIB	(1024ULL * 1024)

/* ---- byte order, patterns, GUIDs ------------------------------------- */

static void put_le16(u8 *p, u16 v)
{
	p[0] = v;
	p[1] = v >> 8;
}

static void put_le32(u8 *p, u32 v)
{
	put_le16(p, v);
	put_le16(p + 2, v >> 16);
}

static void put_le64(u8 *p, u64 v)
{
	put_le32(p, v);
	put_le32(p + 4, v >> 32);
}

static void put_be16(u8 *p, u16 v)
{
	p[0] = v >> 8;
	p[1] = v;
}

static void put_be32(u8 *p, u32 v)
{
	put_be16(p, v >> 16);
	put_be16(p + 2, v);
}

static void put_be64(u8 *p, u64 v)
{
	put_be32(p, v >> 32);
	put_be32(p + 4, v);
}

/* never zero, so that data is told from zeros and one seed from another */
static u8 pat_byte(u32 seed, u64 off)
{
	return (u8)((seed * 131 + off * 29 + (off >> 7) * 7 + (off >> 15)) %
		    251) + 1;
}

static void pat_fill(u8 *p, u64 off, size_t n, u32 seed)
{
	size_t i;

	for (i = 0; i < n; i++)
		p[i] = pat_byte(seed, off + i);
}

/* runs of 128 equal bytes: compresses well and matches stay close by */
static void run_fill(u8 *p, size_t n, u32 seed)
{
	size_t i;

	for (i = 0; i < n; i++)
		p[i] = (u8)((seed + i / 128) % 251) + 1;
}

static int hexv(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';
	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;
	return c - 'A' + 10;
}

/* GUID text to its binary form: the first three fields little endian */
static void guid_parse(u8 *out, const char *s)
{
	u8 b[16];
	int n = 0;

	for (; *s && n < 16; s++) {
		if (*s == '-')
			continue;
		b[n++] = hexv(s[0]) << 4 | hexv(s[1]);
		s++;
	}
	out[0] = b[3];
	out[1] = b[2];
	out[2] = b[1];
	out[3] = b[0];
	out[4] = b[5];
	out[5] = b[4];
	out[6] = b[7];
	out[7] = b[6];
	memcpy(out + 8, b + 8, 8);
}

/* "{lowercase-guid}" as a VHDX parent locator stores a DataWriteGuid */
static void guid_braced(char *out, const char *g)
{
	size_t i, n = strlen(g);

	out[0] = '{';
	for (i = 0; i < n; i++)
		out[i + 1] = g[i] >= 'A' && g[i] <= 'Z' ? g[i] + 32 : g[i];
	out[n + 1] = '}';
	out[n + 2] = '\0';
}

/* ASCII to UTF-16, little or big endian; returns the byte length */
static size_t put_utf16(u8 *p, const char *s, bool big)
{
	size_t i, n = strlen(s);

	for (i = 0; i < n; i++) {
		if (big)
			put_be16(p + 2 * i, (u8)s[i]);
		else
			put_le16(p + 2 * i, (u8)s[i]);
	}
	return 2 * n;
}

static u32 crc(const void *p, size_t n)
{
	return refs_crc32c(p, n);
}

static u8 *zbuf(struct kunit *test, size_t n)
{
	u8 *p = calloc(1, n);

	KUNIT_ASSERT_NOT_NULL(test, p);
	return p;
}

/* ---- temporary directory ---------------------------------------------- */

struct tdir {
	char path[512];
};

static void tdir_make(struct kunit *test, struct tdir *d)
{
	const char *base = getenv("TMPDIR");

	snprintf(d->path, sizeof(d->path), "%s/refs-img-XXXXXX",
		 base && *base ? base : "/tmp");
	KUNIT_ASSERT_NOT_NULL(test, mkdtemp(d->path));
}

static void tpath(const struct tdir *d, const char *name, char *out, size_t n)
{
	snprintf(out, n, "%s/%s", d->path, name);
}

/* write @len bytes of @buf at @off of the file @name (created if needed) */
static void tput_at(struct kunit *test, const struct tdir *d, const char *name,
		    u64 off, const void *buf, size_t len)
{
	char path[1024];
	int fd;
	ssize_t n;

	tpath(d, name, path, sizeof(path));
	fd = open(path, O_WRONLY | O_CREAT, 0600);
	KUNIT_ASSERT_TRUE(test, fd >= 0);
	n = pwrite(fd, buf, len, off);
	KUNIT_EXPECT_EQ(test, n, (ssize_t)len);
	close(fd);
}

static void tput(struct kunit *test, const struct tdir *d, const char *name,
		 const void *buf, size_t len)
{
	char path[1024];

	tpath(d, name, path, sizeof(path));
	unlink(path);
	tput_at(test, d, name, 0, buf, len);
}

static void tsize(struct kunit *test, const struct tdir *d, const char *name,
		  u64 size)
{
	char path[1024];

	tpath(d, name, path, sizeof(path));
	KUNIT_EXPECT_EQ(test, truncate(path, size), 0);
}

/* does the file @name hold exactly @len bytes equal to @buf? */
static bool tsame(const struct tdir *d, const char *name, const void *buf,
		  size_t len)
{
	char path[1024];
	struct stat st;
	u8 *got;
	bool same = false;
	int fd;

	tpath(d, name, path, sizeof(path));
	fd = open(path, O_RDONLY);
	if (fd < 0)
		return false;
	if (fstat(fd, &st) == 0 && (u64)st.st_size == len) {
		got = malloc(len);
		if (got && pread(fd, got, len, 0) == (ssize_t)len)
			same = !memcmp(got, buf, len);
		free(got);
	}
	close(fd);
	return same;
}

static void tdir_drop(struct tdir *d)
{
	char path[1024];
	struct dirent *e;
	DIR *dir = opendir(d->path);

	if (dir) {
		while ((e = readdir(dir))) {
			if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
				continue;
			tpath(d, e->d_name, path, sizeof(path));
			unlink(path);
		}
		closedir(dir);
	}
	rmdir(d->path);
}

/* ---- opening and comparing ------------------------------------------- */

static int open_mem(const void *buf, size_t len,
		    const struct refs_img_opts *o, struct refs_dev **dev,
		    struct refs_img_info *info)
{
	struct refs_dev *f;
	int ret;

	*dev = NULL;
	memset(info, 0, sizeof(*info));
	ret = refs_memdev_create(buf, len, &f);
	if (ret)
		return ret;
	ret = refs_img_open_dev(f, NULL, o, dev, info);
	if (ret)
		*dev = NULL;
	return ret;
}

static int open_file(const struct tdir *d, const char *name,
		     const struct refs_img_opts *o, struct refs_dev **dev,
		     struct refs_img_info *info)
{
	char path[1024];
	int ret;

	*dev = NULL;
	memset(info, 0, sizeof(*info));
	tpath(d, name, path, sizeof(path));
	ret = refs_img_open(path, o, dev, info);
	if (ret)
		*dev = NULL;
	return ret;
}

static void close_dev(struct refs_dev *dev)
{
	if (dev)
		refs_dev_put(dev);
}

/* the open must have worked; on failure say why */
static void expect_open(struct kunit *test, int ret,
			const struct refs_img_info *info)
{
	if (ret)
		printf("        # open failed (%d): %s\n", ret, info->msg);
	KUNIT_ASSERT_EQ(test, ret, 0);
}

/* the open must have been refused with a message; @what names the case */
static void expect_refused(struct kunit *test, const char *what, int ret,
			   struct refs_dev *dev,
			   const struct refs_img_info *info)
{
	if (ret >= 0 || !info->msg[0])
		printf("        # %s: refusal expected (ret %d, msg \"%s\")\n",
		       what, ret, info->msg);
	KUNIT_EXPECT_LT(test, ret, 0);
	KUNIT_EXPECT_TRUE(test, info->msg[0] != '\0');
	close_dev(dev);
}

static long long first_diff(const u8 *a, const u8 *b, size_t n)
{
	size_t i;

	for (i = 0; i < n; i++)
		if (a[i] != b[i])
			return i;
	return -1;
}

/* read [off, off + len) and compare with @exp */
static void check_range(struct kunit *test, struct refs_dev *dev, u64 off,
			size_t len, const u8 *exp)
{
	u8 *got = zbuf(test, len);
	int ret = refs_dev_read(dev, off, got, len);

	KUNIT_EXPECT_EQ(test, ret, 0);
	if (!ret) {
		long long pos = first_diff(got, exp, len);

		if (pos >= 0)
			printf("        # bytes differ at offset %llu (read of %zu)\n",
			       (unsigned long long)off + pos, len);
		KUNIT_EXPECT_EQ(test, pos, -1LL);
	}
	free(got);
}

/* the whole disk equals @model: in one read, in odd pieces, byte by byte */
static void check_disk(struct kunit *test, struct refs_dev *dev,
		       const u8 *model, u64 len)
{
	u64 off, n;

	KUNIT_ASSERT_EQ(test, dev->size, len);
	check_range(test, dev, 0, len, model);
	for (off = 0; off < len; off += n) {
		n = len - off < 100003 ? len - off : 100003;
		check_range(test, dev, off, n, model + off);
	}
	for (off = 0; off < len; off += 4999)
		check_range(test, dev, off, 1, model + off);
	check_range(test, dev, len - 1, 1, model + len - 1);
}

static void expect_read_err(struct kunit *test, struct refs_dev *dev, u64 off,
			    size_t len)
{
	u8 *buf = zbuf(test, len);

	KUNIT_EXPECT_EQ(test, refs_dev_read(dev, off, buf, len), -EIO);
	free(buf);
}

/*
 * A stub shorter than a sector that starts like an image: the documents say
 * nothing about it, so it is refused or read as the bytes it holds; either
 * way nothing else may come out of it.
 */
static void expect_tiny(struct kunit *test, const char *what, const void *buf,
			size_t len)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	int ret = open_mem(buf, len, NULL, &dev, &info);

	if (ret) {
		if (!info.msg[0])
			printf("        # %s: refused without a message\n", what);
		KUNIT_EXPECT_TRUE(test, info.msg[0] != '\0');
		return;
	}
	KUNIT_EXPECT_EQ(test, dev->size, len);
	check_range(test, dev, 0, len, buf);
	close_dev(dev);
}

/* ---- VHDX builder ([MS-VHDX]) ----------------------------------------- */

#define VX_META_OFF	(1 * MIB)
#define VX_BAT_OFF	(2 * MIB)
#define VX_LOG_OFF	(3 * MIB)
#define VX_UNK_OFF	(4 * MIB)
#define VX_MAXENT	24

/* payload BAT states (2.5.1.1) and the sector bitmap state (2.5.1.2) */
#define VX_NOTPRESENT	0
#define VX_UNDEFINED	1
#define VX_ZERO		2
#define VX_UNMAPPED	3
#define VX_FULL		6
#define VX_PARTIAL	7
#define VX_SB_PRESENT	6

static const char VX_G_BAT[] = "2DC27766-F623-4200-9D64-115E9BFD4A08";
static const char VX_G_META[] = "8B7CA206-4790-4B9A-B8FE-575F050F886E";
static const char VX_G_FPARAM[] = "CAA16737-FA36-4D43-B3B6-33F0AA44E76B";
static const char VX_G_VSIZE[] = "2FA54224-CD1B-4876-B211-5DBED83BF4B8";
static const char VX_G_VID[] = "BECA12AB-B2E6-4523-93EF-C309E000C746";
static const char VX_G_LSS[] = "8141BF1D-A96F-4709-BA47-F233A8FAAB5F";
static const char VX_G_PSS[] = "CDA348C7-445D-4471-9CC9-E9885251C556";
static const char VX_G_PLOC[] = "A8D35F2D-B30B-454D-ABF7-D3D84834AB0C";
static const char VX_G_PLTYPE[] = "B04AEFB7-D19E-4A81-B789-25B8E9445913";

/* invented identifiers */
static const char G_UNKNOWN[] = "5c0a7d11-2b64-4f0e-9a3d-7e81c4b6d2f9";
static const char G_FILE[] = "0d4b8f26-93a1-4c5e-8b7a-2f6e1d9c3a45";
static const char G_DATA_A[] = "3a9f1c72-8d45-4e16-b0a7-61d2e84c5f03";
static const char G_DATA_B[] = "c7d4e2a9-1b83-4f65-8e20-94a6b3d17c58";
static const char G_LOG[] = "e1b5a8f3-6c92-47d0-a4e7-0b3f9d2c8a61";
static const char G_LOG_OLD[] = "9b2e6d40-71fa-4a38-83c5-d0e4f7a1b926";

struct vx_ent {
	u32 idx;
	u64 val;
};

struct vhdx {
	u8 *buf;
	size_t size;
	u64 vsize;
	u32 block;
	u32 lss;
	u32 pss;
	bool has_parent;
	bool leave_alloc;
	u16 version;
	u64 seq[2];
	const char *wguid[2];	/* DataWriteGuid of each header */
	const char *log_guid;	/* NULL: no log */
	u16 log_version;
	int unk_region;		/* 0 none, 1 optional, 2 required */
	int unk_meta;		/* 0 none, 1 optional, 2 required */
	u64 bat_off;
	u32 bat_len;
	const char *plink;	/* parent_linkage, with braces */
	const char *prel;	/* relative_path */
	const char *pabs;	/* absolute_win32_path */
	struct vx_ent ent[VX_MAXENT];
	u32 nent;
};

static struct vhdx *vx_new(struct kunit *test, size_t size, u32 block,
			   u64 vsize)
{
	struct vhdx *v = calloc(1, sizeof(*v));

	KUNIT_ASSERT_NOT_NULL(test, v);
	v->buf = zbuf(test, size);
	v->size = size;
	v->block = block;
	v->vsize = vsize;
	v->lss = 512;
	v->pss = 512;
	v->version = 1;
	v->seq[0] = 1;
	v->seq[1] = 2;
	v->wguid[0] = G_DATA_A;
	v->wguid[1] = G_DATA_A;
	v->bat_off = VX_BAT_OFF;
	v->bat_len = MIB;
	return v;
}

static void vx_free(struct vhdx *v)
{
	free(v->buf);
	free(v);
}

static u64 vx_ratio(const struct vhdx *v)
{
	return (8388608ULL * v->lss) / v->block;
}

static void vx_raw(struct vhdx *v, u32 idx, u64 val)
{
	v->ent[v->nent].idx = idx;
	v->ent[v->nent].val = val;
	v->nent++;
}

/* payload block @blk: its entry sits after the sector bitmap entries */
static void vx_pblock(struct vhdx *v, u32 blk, u32 state, u64 mb)
{
	vx_raw(v, blk + blk / vx_ratio(v), state | mb << 20);
}

/* the sector bitmap entry of chunk @chunk follows its payload entries */
static void vx_sblock(struct vhdx *v, u32 chunk, u64 mb)
{
	vx_raw(v, (chunk + 1) * vx_ratio(v) + chunk, VX_SB_PRESENT | mb << 20);
}

static void vx_region_table(const struct vhdx *v, u8 *t)
{
	u32 n = 0;
	u8 *e;

	memset(t, 0, 64 * KIB);
	memcpy(t, "regi", 4);
	e = t + 16;
	guid_parse(e, VX_G_BAT);
	put_le64(e + 16, v->bat_off);
	put_le32(e + 24, v->bat_len);
	put_le32(e + 28, 1);
	e += 32;
	n++;
	guid_parse(e, VX_G_META);
	put_le64(e + 16, VX_META_OFF);
	put_le32(e + 24, MIB);
	put_le32(e + 28, 1);
	e += 32;
	n++;
	if (v->unk_region) {
		guid_parse(e, G_UNKNOWN);
		put_le64(e + 16, VX_UNK_OFF);
		put_le32(e + 24, MIB);
		put_le32(e + 28, v->unk_region == 2);
		n++;
	}
	put_le32(t + 8, n);
	put_le32(t + 4, crc(t, 64 * KIB));
}

static void vx_meta_entry(u8 *m, u32 *n, const char *guid, u32 off, u32 len,
			  u32 flags)
{
	u8 *e = m + 32 + 32 * (*n)++;

	guid_parse(e, guid);
	put_le32(e + 16, off);
	put_le32(e + 20, len);
	put_le32(e + 24, flags);
}

/* parent locator item (2.6.2.6): header, entries, then UTF-16LE strings */
static u32 vx_ploc(const struct vhdx *v, u8 *p)
{
	const struct {
		const char *key;
		const char *val;
	} kv[3] = {
		{ "parent_linkage", v->plink },
		{ "relative_path", v->prel },
		{ "absolute_win32_path", v->pabs },
	};
	u32 cnt = 0, soff, i;

	for (i = 0; i < 3; i++)
		cnt += !!kv[i].val;
	guid_parse(p, VX_G_PLTYPE);
	put_le16(p + 18, cnt);
	soff = 20 + 12 * cnt;
	cnt = 0;
	for (i = 0; i < 3; i++) {
		u8 *e = p + 20 + 12 * cnt;
		size_t kl, vl;

		if (!kv[i].val)
			continue;
		kl = put_utf16(p + soff, kv[i].key, false);
		put_le32(e, soff);
		put_le16(e + 8, kl);
		soff += kl;
		vl = put_utf16(p + soff, kv[i].val, false);
		put_le32(e + 4, soff);
		put_le16(e + 10, vl);
		soff += vl;
		cnt++;
	}
	return soff;
}

static void vx_metadata(const struct vhdx *v)
{
	u8 *m = v->buf + VX_META_OFF;
	u32 n = 0, plen;

	memset(m, 0, MIB);
	memcpy(m, "metadata", 8);
	vx_meta_entry(m, &n, VX_G_FPARAM, 64 * KIB, 8, 4);
	put_le32(m + 64 * KIB, v->block);
	put_le32(m + 64 * KIB + 4, v->leave_alloc | (v->has_parent ? 2 : 0));
	vx_meta_entry(m, &n, VX_G_VSIZE, 64 * KIB + 16, 8, 6);
	put_le64(m + 64 * KIB + 16, v->vsize);
	vx_meta_entry(m, &n, VX_G_VID, 64 * KIB + 32, 16, 6);
	guid_parse(m + 64 * KIB + 32, G_FILE);
	vx_meta_entry(m, &n, VX_G_LSS, 64 * KIB + 48, 4, 6);
	put_le32(m + 64 * KIB + 48, v->lss);
	vx_meta_entry(m, &n, VX_G_PSS, 64 * KIB + 52, 4, 6);
	put_le32(m + 64 * KIB + 52, v->pss);
	if (v->plink || v->prel || v->pabs) {
		plen = vx_ploc(v, m + 64 * KIB + 4096);
		vx_meta_entry(m, &n, VX_G_PLOC, 64 * KIB + 4096, plen, 4);
	}
	if (v->unk_meta) {
		vx_meta_entry(m, &n, G_UNKNOWN, 64 * KIB + 8192, 8,
			      v->unk_meta == 2 ? 4 : 0);
		put_le64(m + 64 * KIB + 8192, 0x1122334455667788ULL);
	}
	put_le16(m + 10, n);
}

static void vx_header(const struct vhdx *v, int h)
{
	u8 *p = v->buf + (h + 1) * 64 * KIB;

	memset(p, 0, 64 * KIB);
	memcpy(p, "head", 4);
	put_le64(p + 8, v->seq[h]);
	guid_parse(p + 16, G_FILE);
	guid_parse(p + 32, v->wguid[h]);
	if (v->log_guid)
		guid_parse(p + 48, v->log_guid);
	put_le16(p + 64, v->log_version);
	put_le16(p + 66, v->version);
	put_le32(p + 68, MIB);
	put_le64(p + 72, VX_LOG_OFF);
	put_le32(p + 4, crc(p, 4096));
}

/* write the whole structure of the file from the description */
static void vx_finish(struct vhdx *v)
{
	u32 i;

	memcpy(v->buf, "vhdxfile", 8);
	put_utf16(v->buf + 8, "refs-img-test", false);
	vx_header(v, 0);
	vx_header(v, 1);
	vx_region_table(v, v->buf + 192 * KIB);
	vx_region_table(v, v->buf + 256 * KIB);
	vx_metadata(v);
	if (v->bat_off <= v->size && v->bat_len <= v->size - v->bat_off) {
		memset(v->buf + v->bat_off, 0, v->bat_len);
		for (i = 0; i < v->nent; i++)
			if ((u64)v->ent[i].idx * 8 + 8 <= v->bat_len)
				put_le64(v->buf + v->bat_off + 8 * v->ent[i].idx,
					 v->ent[i].val);
	}
}

/* recompute the checksums of both headers and region tables after a
 * change to the raw bytes
 */
static void vx_fix_crc(u8 *buf)
{
	int i;

	for (i = 0; i < 2; i++) {
		u8 *h = buf + (i + 1) * 64 * KIB;
		u8 *t = buf + (i + 3) * 64 * KIB;

		put_le32(h + 4, 0);
		put_le32(h + 4, crc(h, 4096));
		put_le32(t + 4, 0);
		put_le32(t + 4, crc(t, 64 * KIB));
	}
}

static int vx_open(struct vhdx *v, const struct refs_img_opts *o,
		   struct refs_dev **dev, struct refs_img_info *info)
{
	vx_finish(v);
	return open_mem(v->buf, v->size, o, dev, info);
}

/* a one-block disk (1 MiB) holding pattern 1, the base of the refusals */
static struct vhdx *vx_simple(struct kunit *test)
{
	struct vhdx *v = vx_new(test, 6 * MIB, MIB, MIB);

	vx_pblock(v, 0, VX_FULL, 5);
	pat_fill(v->buf + 5 * MIB, 0, MIB, 1);
	return v;
}

static void vx_refuse(struct kunit *test, struct vhdx *v, const char *what)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	int ret = vx_open(v, NULL, &dev, &info);

	expect_refused(test, what, ret, dev, &info);
	vx_free(v);
}

/* ---- VHDX log builder (2.3) -------------------------------------------- */

struct vx_desc {
	bool zero;
	u64 foff;		/* file offset, a multiple of 4 KiB */
	u64 zlen;		/* zero descriptor: bytes to zero */
	const u8 *data;		/* data descriptor: the 4096 bytes to write */
};

/* one log entry at @e; returns its length */
static u32 vx_log_entry(u8 *e, u64 seq, const char *guid, u32 tail,
			u64 flushed, const struct vx_desc *d, u32 nd)
{
	u32 i, ndata = 0, len;

	for (i = 0; i < nd; i++)
		ndata += !d[i].zero;
	len = 4096 * (1 + ndata);
	memset(e, 0, len);
	memcpy(e, "loge", 4);
	put_le32(e + 8, len);
	put_le32(e + 12, tail);
	put_le64(e + 16, seq);
	put_le32(e + 24, nd);
	guid_parse(e + 32, guid);
	put_le64(e + 48, flushed);
	put_le64(e + 56, flushed);
	ndata = 0;
	for (i = 0; i < nd; i++) {
		u8 *p = e + 64 + 32 * i;

		put_le64(p + 16, d[i].foff);
		put_le64(p + 24, seq);
		if (d[i].zero) {
			memcpy(p, "zero", 4);
			put_le64(p + 8, d[i].zlen);
		} else {
			u8 *s = e + 4096 * (1 + ndata++);

			memcpy(p, "desc", 4);
			memcpy(p + 4, d[i].data + 4092, 4);
			memcpy(p + 8, d[i].data, 8);
			memcpy(s, "data", 4);
			put_le32(s + 4, seq >> 32);
			memcpy(s + 8, d[i].data + 8, 4084);
			put_le32(s + 4092, seq);
		}
	}
	put_le32(e + 4, crc(e, len));
	return len;
}

/* ---- VHD builder (VHD Image Format Specification 1.0) ----------------- */

#define VHD_BAT_OFF	2048
#define VHD_LOC_OFF	1536
#define VHD_UNUSED	0xFFFFFFFFU

struct vhd {
	u8 *buf;
	size_t size;
	u32 type;		/* 3 dynamic, 4 differencing */
	u64 vsize;
	u32 bsize;
	u32 maxent;
	u8 uid[16];
	u8 puid[16];
	const char *prel;	/* W2ru path */
	u32 bitmap;		/* bytes of a block bitmap (whole sectors) */
	u32 slot;		/* bytes of a block with its bitmap */
	u64 first;		/* file offset of the first block slot */
	u64 bat_off;
	u64 data_off;		/* footer: where the dynamic header is */
};

static void vhd_cksum(u8 *p, size_t n, size_t at)
{
	u32 sum = 0;
	size_t i;

	put_be32(p + at, 0);
	for (i = 0; i < n; i++)
		sum += p[i];
	put_be32(p + at, ~sum);
}

static void vhd_footer(u8 *f, u32 type, u64 vsize, u64 data_off,
		       const u8 *uid)
{
	memset(f, 0, 512);
	memcpy(f, "conectix", 8);
	put_be32(f + 8, 2);
	put_be32(f + 12, 0x00010000);
	put_be64(f + 16, data_off);
	put_be32(f + 24, 1000);
	memcpy(f + 28, "rtst", 4);
	put_be32(f + 32, 0x00010000);
	put_be32(f + 36, 0x5769326b);
	put_be64(f + 40, vsize);
	put_be64(f + 48, vsize);
	put_be16(f + 56, vsize / 512 / 68 > 65535 ? 65535 : vsize / 512 / 68);
	f[58] = 4;
	f[59] = 17;
	put_be32(f + 60, type);
	memcpy(f + 68, uid, 16);
	vhd_cksum(f, 512, 64);
}

static struct vhd *vhd_new(struct kunit *test, u32 type, u64 vsize, u32 bsize,
			   u32 nslots)
{
	struct vhd *v = calloc(1, sizeof(*v));
	u32 batlen, i;

	KUNIT_ASSERT_NOT_NULL(test, v);
	v->type = type;
	v->vsize = vsize;
	v->bsize = bsize;
	v->maxent = vsize / bsize;
	v->bat_off = VHD_BAT_OFF;
	v->data_off = 512;
	batlen = (v->maxent * 4 + 511) / 512 * 512;
	v->bitmap = (bsize / 512 / 8 + 511) / 512 * 512;
	v->slot = v->bitmap + bsize;
	v->first = VHD_BAT_OFF + batlen;
	v->size = v->first + (u64)nslots * v->slot + 512;
	v->buf = zbuf(test, v->size);
	for (i = 0; i < 16; i++)
		v->uid[i] = 0x40 + i;
	for (i = 0; i < v->maxent; i++)
		put_be32(v->buf + VHD_BAT_OFF + 4 * i, VHD_UNUSED);
	return v;
}

static void vhd_free(struct vhd *v)
{
	free(v->buf);
	free(v);
}

/* the bitmap and data of block slot @n */
static u8 *vhd_slot(const struct vhd *v, u32 n)
{
	return v->buf + v->first + (u64)n * v->slot;
}

/* BAT entry @idx points at slot @n (a sector number) */
static void vhd_bat(struct vhd *v, u32 idx, u32 n)
{
	put_be32(v->buf + v->bat_off + 4 * idx,
		 (v->first + (u64)n * v->slot) / 512);
}

/* write the footers and the dynamic header, with their checksums */
static void vhd_finish(struct vhd *v)
{
	u8 *h = v->buf + 512;

	vhd_footer(v->buf, v->type, v->vsize, v->data_off, v->uid);
	vhd_footer(v->buf + v->size - 512, v->type, v->vsize, v->data_off,
		   v->uid);
	memset(h, 0, 1024);
	memcpy(h, "cxsparse", 8);
	put_be64(h + 8, ~0ULL);
	put_be64(h + 16, v->bat_off);
	put_be32(h + 24, 0x00010000);
	put_be32(h + 28, v->maxent);
	put_be32(h + 32, v->bsize);
	if (v->type == 4) {
		u8 *l = h + 576;
		size_t n;

		memcpy(h + 40, v->puid, 16);
		put_be32(h + 56, 1000);
		put_utf16(h + 64, "parent.vhd", true);
		memset(v->buf + VHD_LOC_OFF, 0, 512);
		n = put_utf16(v->buf + VHD_LOC_OFF, v->prel, false);
		put_be32(l, 0x57327275);		/* W2ru */
		put_be32(l + 4, 1);
		put_be32(l + 8, n);
		put_be64(l + 16, VHD_LOC_OFF);
	}
	vhd_cksum(h, 1024, 36);
}

/* a fixed VHD: @len bytes of pattern @seed, then the footer */
static u8 *vhd_fixed(struct kunit *test, size_t len, u32 seed, const u8 *uid)
{
	u8 *b = zbuf(test, len + 512);

	pat_fill(b, 0, len, seed);
	vhd_footer(b + len, 2, len, ~0ULL, uid);
	return b;
}

static int vhd_open(struct vhd *v, const struct refs_img_opts *o,
		    struct refs_dev **dev, struct refs_img_info *info)
{
	vhd_finish(v);
	return open_mem(v->buf, v->size, o, dev, info);
}

/* ---- qcow2 builder (qcow2.rst) --------------------------------------- */

#define Q2_COPIED	0x8000000000000000ULL
#define Q2_COMPRESSED	0x4000000000000000ULL
#define Q2_FIRST	4	/* first cluster free for data */

/*
 * Layout: cluster 0 header, 1 the L1 table, 2 the refcount table (empty,
 * never read), 3 the first L2 table, 4 and up data.
 */
struct q2 {
	u8 *buf;
	size_t size;
	u32 version;
	u32 cbits;
	size_t cs;		/* the real cluster size, whatever cbits says */
	u64 vsize;
	bool ext;
	u64 incompat;
	u64 compat;
	u64 autoclear;
	u32 crypt;
	u32 comp;		/* compression type byte (header_length > 104) */
	u32 hlen;
	u32 l1_size;
	u64 l1_off;
	u32 nsnap;
	u64 snap_off;
	u32 bf_size;		/* 0: the length of the name */
	u64 bf_off;		/* 0: right after the extensions */
	const char *backing;
	const char *bfmt;
	bool feat_ext;
	bool unk_ext;
};

static size_t q2_cs(const struct q2 *q)
{
	return q->cs;
}

static u8 *q2_cl(const struct q2 *q, u32 n)
{
	return q->buf + (size_t)n * q2_cs(q);
}

static struct q2 *q2_new(struct kunit *test, u32 version, u32 cbits,
			 u64 vsize, u32 ncl, bool ext)
{
	struct q2 *q = calloc(1, sizeof(*q));
	u64 cs = 1ULL << cbits, l2e = cs / (ext ? 16 : 8);
	u64 nvc = (vsize + cs - 1) / cs;

	KUNIT_ASSERT_NOT_NULL(test, q);
	q->version = version;
	q->cbits = cbits;
	q->cs = cs;
	q->vsize = vsize;
	q->ext = ext;
	q->hlen = 104;
	q->size = ncl * cs;
	q->buf = zbuf(test, q->size);
	q->l1_size = (nvc + l2e - 1) / l2e;
	q->l1_off = cs;
	if (ext)
		q->incompat = 1 << 4;
	put_be64(q->buf + cs, 3 * cs | Q2_COPIED);
	return q;
}

static void q2_free(struct q2 *q)
{
	free(q->buf);
	free(q);
}

/* L2 entry of virtual cluster @vc (in the first L2 table) */
static void q2_l2(struct q2 *q, u32 vc, u64 entry)
{
	put_be64(q2_cl(q, 3) + 8 * (size_t)vc, entry);
}

/* extended L2 entry: descriptor and subcluster bitmap */
static void q2_l2x(struct q2 *q, u32 vc, u64 entry, u64 bitmap)
{
	put_be64(q2_cl(q, 3) + 16 * (size_t)vc, entry);
	put_be64(q2_cl(q, 3) + 16 * (size_t)vc + 8, bitmap);
}

/* virtual cluster @vc is host cluster @n holding pattern @seed; also in
 * the model of the disk
 */
static void q2_map(struct q2 *q, u8 *model, u32 vc, u32 n, u32 seed)
{
	size_t cs = q2_cs(q);

	q2_l2(q, vc, (u64)n * cs | Q2_COPIED);
	pat_fill(q2_cl(q, n), 0, cs, seed);
	if (model)
		pat_fill(model + vc * cs, 0, cs, seed);
}

static size_t q2_ext(u8 *p, u32 type, const void *data, u32 len)
{
	put_be32(p, type);
	put_be32(p + 4, len);
	memcpy(p + 8, data, len);
	return 8 + (len + 7) / 8 * 8;
}

static void q2_finish(struct q2 *q)
{
	u8 *h = q->buf;
	u32 off = q->version == 2 ? 72 : q->hlen;

	memset(h, 0, q2_cs(q));
	memcpy(h, "QFI\xfb", 4);
	put_be32(h + 4, q->version);
	put_be32(h + 20, q->cbits);
	put_be64(h + 24, q->vsize);
	put_be32(h + 32, q->crypt);
	put_be32(h + 36, q->l1_size);
	put_be64(h + 40, q->l1_off);
	put_be64(h + 48, 2 * q2_cs(q));
	put_be32(h + 56, 1);
	put_be32(h + 60, q->nsnap);
	put_be64(h + 64, q->snap_off);
	if (q->version >= 3) {
		put_be64(h + 72, q->incompat);
		put_be64(h + 80, q->compat);
		put_be64(h + 88, q->autoclear);
		put_be32(h + 96, 4);
		put_be32(h + 100, q->hlen);
		if (q->hlen > 104)
			h[104] = q->comp;
	}
	if (q->bfmt)
		off += q2_ext(h + off, 0xe2792aca, q->bfmt, strlen(q->bfmt));
	if (q->feat_ext) {
		u8 ent[48] = { 0 };

		ent[0] = 0;
		ent[1] = 5;
		memcpy(ent + 2, "invented feature", 16);
		off += q2_ext(h + off, 0x6803f857, ent, sizeof(ent));
	}
	if (q->unk_ext)
		off += q2_ext(h + off, 0x12345678, "abcde", 5);
	off += 8;			/* end of the extensions */
	if (q->backing) {
		put_be64(h + 8, q->bf_off ? q->bf_off : off);
		put_be32(h + 16, q->bf_size ? q->bf_size : strlen(q->backing));
		memcpy(h + off, q->backing, strlen(q->backing));
	}
}

static int q2_open(struct q2 *q, const struct refs_img_opts *o,
		   struct refs_dev **dev, struct refs_img_info *info)
{
	q2_finish(q);
	return open_mem(q->buf, q->size, o, dev, info);
}

/* descriptor of a compressed cluster stored at byte @host_off, @clen long */
static u64 q2_comp_desc(u32 cbits, u64 host_off, size_t clen)
{
	u32 x = 62 - (cbits - 8);
	u64 nadd = (host_off + clen - 1) / 512 - host_off / 512;

	return Q2_COMPRESSED | nadd << x | host_off;
}

/* raw deflate of @src: zlib's output without its 2-byte header and its
 * 4-byte Adler-32 trailer; returns the length, 0 when zlib is missing
 */
static size_t deflate_raw(const u8 *src, size_t n, u8 *dst, size_t cap)
{
#ifdef REFS_HAVE_ZLIB
	unsigned long dl = cap;

	if (compress2(dst, &dl, src, n, 6) != Z_OK || dl < 6)
		return 0;
	memmove(dst, dst + 2, dl - 6);
	return dl - 6;
#else
	return 0;
#endif
}

/* a zstd frame of @src; returns the length, 0 when libzstd is missing */
static size_t zstd_frame(const u8 *src, size_t n, u8 *dst, size_t cap)
{
#ifdef REFS_HAVE_ZSTD
	size_t r = ZSTD_compress(dst, cap, src, n, 3);

	return r <= cap ? r : 0;
#else
	return 0;
#endif
}

/* ---- detection ----------------------------------------------------------- */

static void detect_raw(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	struct tdir d;
	u8 *raw = zbuf(test, 64 * KIB);
	int ret;

	/* no signature: read as it is, whatever the content */
	pat_fill(raw, 0, 64 * KIB, 5);
	ret = open_mem(raw, 64 * KIB, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_RAW);
	KUNIT_EXPECT_EQ(test, info.vsize, 64 * KIB);
	KUNIT_EXPECT_EQ(test, info.depth, 1);
	check_disk(test, dev, raw, 64 * KIB);
	close_dev(dev);

	/* the first bytes of a signature are not the signature */
	memcpy(raw, "QFI\xfa", 4);
	ret = open_mem(raw, 64 * KIB, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_RAW);
	check_disk(test, dev, raw, 64 * KIB);
	close_dev(dev);
	memcpy(raw, "vhdxfil", 7);
	raw[7] = 'x' ^ 1;
	ret = open_mem(raw, 64 * KIB, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_RAW);
	close_dev(dev);

	/* a file on disk, found by its content and not by its name */
	tdir_make(test, &d);
	tput(test, &d, "disk.vhdx", raw, 64 * KIB);
	ret = open_file(&d, "disk.vhdx", NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_RAW);
	check_disk(test, dev, raw, 64 * KIB);
	close_dev(dev);
	tdir_drop(&d);
	free(raw);
}

static void detect_raw_option(struct kunit *test)
{
	struct refs_img_opts o = { .raw = true };
	struct refs_img_info info;
	struct refs_dev *dev;
	struct vhdx *v = vx_simple(test);
	struct q2 *q = q2_new(test, 3, 12, 64 * KIB, 6, false);
	struct vhd *h = vhd_new(test, 3, 4 * MIB, 512 * KIB, 1);
	int ret;

	/* a VHDX signature file reads as the bytes it holds */
	vx_finish(v);
	ret = open_mem(v->buf, v->size, &o, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_RAW);
	KUNIT_EXPECT_EQ(test, info.vsize, v->size);
	check_disk(test, dev, v->buf, v->size);
	close_dev(dev);
	vx_free(v);

	q2_finish(q);
	ret = open_mem(q->buf, q->size, &o, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_RAW);
	check_disk(test, dev, q->buf, q->size);
	close_dev(dev);
	q2_free(q);

	vhd_finish(h);
	ret = open_mem(h->buf, h->size, &o, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_RAW);
	KUNIT_EXPECT_EQ(test, info.vsize, h->size);
	close_dev(dev);
	vhd_free(h);
}

/* ---- VHDX ---------------------------------------------------------------- */

/* eight 1 MiB blocks in every payload state the document defines */
static void vhdx_dynamic_states(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	struct vhdx *v = vx_new(test, 12 * MIB, MIB, 8 * MIB);
	u8 *model = zbuf(test, 8 * MIB);
	u8 id[16];
	int ret;

	vx_pblock(v, 0, VX_FULL, 11);
	pat_fill(v->buf + 11 * MIB, 0, MIB, 1);
	pat_fill(model, 0, MIB, 1);
	vx_pblock(v, 1, VX_ZERO, 6);
	pat_fill(v->buf + 6 * MIB, 0, MIB, 2);	/* stale, behind a zero block */
	vx_pblock(v, 2, VX_UNMAPPED, 0);
	vx_pblock(v, 3, VX_NOTPRESENT, 0);
	vx_pblock(v, 4, VX_UNDEFINED, 0);
	vx_pblock(v, 5, VX_FULL, 5);
	pat_fill(v->buf + 5 * MIB, 0, MIB, 3);
	pat_fill(model + 5 * MIB, 0, MIB, 3);
	vx_pblock(v, 6, VX_FULL, 7);
	pat_fill(v->buf + 7 * MIB, 0, MIB, 4);
	pat_fill(model + 6 * MIB, 0, MIB, 4);
	vx_pblock(v, 7, VX_ZERO, 0);
	/* structures this reader does not know, but may skip */
	v->unk_region = 1;
	v->unk_meta = 1;
	ret = vx_open(v, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_VHDX);
	KUNIT_EXPECT_EQ(test, info.vsize, 8 * MIB);
	KUNIT_EXPECT_EQ(test, info.block, MIB);
	KUNIT_EXPECT_EQ(test, info.lsector, 512);
	KUNIT_EXPECT_EQ(test, info.depth, 1);
	KUNIT_EXPECT_FALSE(test, info.log_replayed);
	guid_parse(id, G_DATA_A);
	KUNIT_ASSERT_TRUE(test, info.has_id);
	KUNIT_EXPECT_EQ(test, memcmp(info.id, id, 16), 0);
	check_disk(test, dev, model, 8 * MIB);
	close_dev(dev);
	vx_free(v);
	free(model);
}

/* the BAT index of a payload block counts the sector bitmap entries: with
 * 256 MiB blocks and 512-byte sectors a chunk holds 16 blocks, so block 16
 * is entry 17 and entry 16 is the sector bitmap entry of chunk 0
 */
static void vhdx_chunk_ratio(struct kunit *test)
{
	const u64 bs = 256 * MIB;
	struct refs_img_info info;
	struct refs_dev *dev;
	struct tdir d;
	struct vhdx *v = vx_new(test, 5 * MIB, bs, 17 * bs);
	u8 *exp = zbuf(test, 8192);
	int ret;

	KUNIT_EXPECT_EQ(test, vx_ratio(v), 16);
	vx_pblock(v, 14, VX_ZERO, 0);
	vx_pblock(v, 15, VX_FULL, 5);
	vx_pblock(v, 16, VX_FULL, 261);
	vx_finish(v);
	tdir_make(test, &d);
	tput(test, &d, "big.vhdx", v->buf, v->size);
	tsize(test, &d, "big.vhdx", 517 * MIB);
	pat_fill(exp, 0, 4096, 15);
	tput_at(test, &d, "big.vhdx", 5 * MIB, exp, 4096);
	pat_fill(exp, bs - 8192, 8192, 15);
	tput_at(test, &d, "big.vhdx", 5 * MIB + bs - 8192, exp, 8192);
	pat_fill(exp, 0, 8192, 16);
	tput_at(test, &d, "big.vhdx", 261 * MIB, exp, 8192);
	pat_fill(exp, bs - 4096, 4096, 16);
	tput_at(test, &d, "big.vhdx", 261 * MIB + bs - 4096, exp, 4096);

	ret = open_file(&d, "big.vhdx", NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.vsize, 17 * bs);
	KUNIT_EXPECT_EQ(test, info.block, bs);

	/* the end of block 15 and the start of block 16 */
	pat_fill(exp, bs - 8192, 4096, 15);
	pat_fill(exp + 4096, 0, 4096, 15);
	check_range(test, dev, 15 * bs + 0, 4096, exp + 4096);
	pat_fill(exp, bs - 8192, 8192, 15);
	check_range(test, dev, 16 * bs - 8192, 8192, exp);
	pat_fill(exp, bs - 4096, 4096, 15);
	pat_fill(exp + 4096, 0, 4096, 16);
	check_range(test, dev, 16 * bs - 4096, 8192, exp);
	pat_fill(exp, 0, 8192, 16);
	check_range(test, dev, 16 * bs, 8192, exp);
	/* block 14 is zero, then block 15 begins */
	memset(exp, 0, 4096);
	pat_fill(exp + 4096, 0, 4096, 15);
	check_range(test, dev, 15 * bs - 4096, 8192, exp);
	/* the last sectors of the disk */
	pat_fill(exp, bs - 4096, 4096, 16);
	check_range(test, dev, 17 * bs - 4096, 4096, exp);
	close_dev(dev);
	tdir_drop(&d);
	vx_free(v);
	free(exp);
}

/* 4096-byte logical sectors: chunk ratio 32768, the size is reported */
static void vhdx_fixed_4k(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	struct vhdx *v = vx_new(test, 9 * MIB, MIB, 4 * MIB);
	u8 *model = zbuf(test, 4 * MIB);
	u32 i;
	int ret;

	v->lss = 4096;
	v->pss = 4096;
	v->leave_alloc = true;
	KUNIT_EXPECT_EQ(test, vx_ratio(v), 32768);
	for (i = 0; i < 4; i++) {
		vx_pblock(v, i, VX_FULL, 5 + i);
		pat_fill(v->buf + (5 + i) * MIB, 0, MIB, 20 + i);
		pat_fill(model + i * MIB, 0, MIB, 20 + i);
	}
	ret = vx_open(v, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_VHDX);
	KUNIT_EXPECT_EQ(test, info.lsector, 4096);
	check_disk(test, dev, model, 4 * MIB);
	close_dev(dev);
	vx_free(v);
	free(model);
}

static void vx_id_check(struct kunit *test, struct vhdx *v, const char *guid,
			bool corrupt0, bool corrupt1, const char *what)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	u8 id[16], exp[4096];
	int ret;

	vx_finish(v);
	if (corrupt0)
		v->buf[64 * KIB + 100] ^= 0x55;
	if (corrupt1)
		v->buf[128 * KIB + 100] ^= 0x55;
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	if (!guid) {
		expect_refused(test, what, ret, dev, &info);
		return;
	}
	if (ret)
		printf("        # %s: %s\n", what, info.msg);
	KUNIT_ASSERT_EQ(test, ret, 0);
	guid_parse(id, guid);
	KUNIT_ASSERT_TRUE(test, info.has_id);
	if (memcmp(info.id, id, 16))
		printf("        # %s: the wrong header was used\n", what);
	KUNIT_EXPECT_EQ(test, memcmp(info.id, id, 16), 0);
	pat_fill(exp, 0, 4096, 1);
	check_range(test, dev, 0, 4096, exp);
	close_dev(dev);
}

static void vhdx_header_choice(struct kunit *test)
{
	struct vhdx *v = vx_simple(test);

	/* both valid: the higher sequence number wins */
	v->seq[0] = 5;
	v->seq[1] = 7;
	v->wguid[0] = G_DATA_A;
	v->wguid[1] = G_DATA_B;
	vx_id_check(test, v, G_DATA_B, false, false, "second header newer");
	v->seq[0] = 9;
	vx_id_check(test, v, G_DATA_A, false, false, "first header newer");
	/* the newer one damaged: the other one is used */
	vx_id_check(test, v, G_DATA_B, true, false, "first (newer) bad crc");
	v->seq[0] = 5;
	vx_id_check(test, v, G_DATA_A, false, true, "second (newer) bad crc");
	/* neither valid */
	vx_id_check(test, v, NULL, true, true, "both headers bad crc");
	vx_free(v);
}

/*
 * A log entry that patches the BAT (block 2 becomes present, block 0's
 * entry travels in LeadingBytes), a payload sector (leading and trailing
 * bytes visible) and a zero descriptor; behind it a stale entry of an older
 * LogGuid with the next sequence number, which must be ignored. The file
 * on disk must stay as it was.
 */
static void vhdx_log_replay(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	struct tdir d;
	struct vhdx *v = vx_new(test, 8 * MIB, MIB, 4 * MIB);
	u8 *model = zbuf(test, 4 * MIB);
	u8 *bat_new = zbuf(test, 4096);
	u8 *sec = zbuf(test, 4096);
	u8 *junk = zbuf(test, 4096);
	u8 *orig;
	struct vx_desc ds[3], stale;
	u32 len;
	int ret;

	v->log_guid = G_LOG;
	vx_pblock(v, 0, VX_FULL, 5);
	pat_fill(v->buf + 5 * MIB, 0, MIB, 1);
	pat_fill(model, 0, MIB, 1);
	vx_pblock(v, 1, VX_ZERO, 0);
	pat_fill(v->buf + 6 * MIB, 0, MIB, 2);	/* block 2 only after replay */
	pat_fill(model + 2 * MIB, 0, MIB, 2);
	vx_pblock(v, 3, VX_FULL, 7);
	pat_fill(v->buf + 7 * MIB, 0, MIB, 3);
	pat_fill(model + 3 * MIB, 0, MIB, 3);
	vx_finish(v);

	memcpy(bat_new, v->buf + VX_BAT_OFF, 4096);
	put_le64(bat_new + 16, VX_FULL | 6ULL << 20);
	pat_fill(sec, 0, 4096, 9);
	pat_fill(model + 3 * MIB + 8192, 0, 4096, 9);
	memset(model + 3 * MIB + 16384, 0, 8192);
	ds[0] = (struct vx_desc){ .foff = VX_BAT_OFF, .data = bat_new };
	ds[1] = (struct vx_desc){ .foff = 7 * MIB + 8192, .data = sec };
	ds[2] = (struct vx_desc){ .zero = true, .foff = 7 * MIB + 16384,
				  .zlen = 8192 };
	len = vx_log_entry(v->buf + VX_LOG_OFF, 77, G_LOG, 0, 8 * MIB, ds, 3);
	pat_fill(junk, 0, 4096, 99);
	stale = (struct vx_desc){ .foff = 5 * MIB, .data = junk };
	vx_log_entry(v->buf + VX_LOG_OFF + len, 78, G_LOG_OLD, 0, 8 * MIB,
		     &stale, 1);

	orig = zbuf(test, v->size);
	memcpy(orig, v->buf, v->size);
	tdir_make(test, &d);
	tput(test, &d, "log.vhdx", v->buf, v->size);
	ret = open_file(&d, "log.vhdx", NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_TRUE(test, info.log_replayed);
	check_disk(test, dev, model, 4 * MIB);
	close_dev(dev);
	KUNIT_EXPECT_TRUE(test, tsame(&d, "log.vhdx", orig, v->size));
	tdir_drop(&d);

	/* the same image from memory reads the same */
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_open(test, ret, &info);
	check_disk(test, dev, model, 4 * MIB);
	close_dev(dev);
	vx_free(v);
	free(orig);
	free(model);
	free(bat_new);
	free(sec);
	free(junk);
}

/* two entries in sequence: the later one overrides the earlier one */
static void vhdx_log_two_entries(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	struct vhdx *v = vx_simple(test);
	u8 *model = zbuf(test, MIB);
	u8 *p1 = zbuf(test, 4096), *p2 = zbuf(test, 4096);
	struct vx_desc a, b[2];
	u32 len;
	int ret;

	v->log_guid = G_LOG;
	vx_finish(v);
	pat_fill(model, 0, MIB, 1);
	pat_fill(p1, 0, 4096, 30);
	pat_fill(p2, 0, 4096, 31);
	pat_fill(model + 4096, 0, 4096, 31);
	memset(model + 8192, 0, 4096);
	a = (struct vx_desc){ .foff = 5 * MIB + 4096, .data = p1 };
	b[0] = (struct vx_desc){ .foff = 5 * MIB + 4096, .data = p2 };
	b[1] = (struct vx_desc){ .zero = true, .foff = 5 * MIB + 8192,
				 .zlen = 4096 };
	/* a tail of 0 in the second entry: the sequence runs from the first */
	len = vx_log_entry(v->buf + VX_LOG_OFF, 10, G_LOG, 0, 6 * MIB, &a, 1);
	vx_log_entry(v->buf + VX_LOG_OFF + len, 11, G_LOG, 0, 6 * MIB, b, 2);
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_TRUE(test, info.log_replayed);
	check_disk(test, dev, model, MIB);
	close_dev(dev);
	vx_free(v);
	free(model);
	free(p1);
	free(p2);
}

/* a one-descriptor log entry for the refusal cases; @bug says what is wrong */
static struct vhdx *vx_with_entry(struct kunit *test, const char *guid,
				  u64 flushed, int bug)
{
	struct vhdx *v = vx_simple(test);
	u8 *sec = zbuf(test, 4096);
	struct vx_desc ds = { .foff = 5 * MIB, .data = sec };
	u8 *e = v->buf + VX_LOG_OFF;
	u32 len;

	pat_fill(sec, 0, 4096, 7);
	v->log_guid = G_LOG;
	vx_finish(v);
	len = vx_log_entry(e, 5, guid, 0, flushed, &ds, 1);
	switch (bug) {
	case 1:			/* a flipped data byte: the checksum fails */
		e[4096 + 100] ^= 0x10;
		break;
	case 2:			/* descriptor with another sequence number */
		put_le64(e + 64 + 24, 6);
		put_le32(e + 4, 0);
		put_le32(e + 4, crc(e, len));
		break;
	case 3:			/* data sector with another sequence number */
		put_le32(e + 4096 + 4, 1);
		put_le32(e + 4, 0);
		put_le32(e + 4, crc(e, len));
		break;
	case 4:			/* not a data descriptor, not a zero one */
		memcpy(e + 64, "xxxx", 4);
		put_le32(e + 4, 0);
		put_le32(e + 4, crc(e, len));
		break;
	}
	free(sec);
	return v;
}

static void vhdx_log_invalid(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	struct vhdx *v;
	u8 *exp = zbuf(test, MIB);
	int ret;

	/* control: a valid entry is replayed (the first sector changes) */
	v = vx_with_entry(test, G_LOG, 6 * MIB, 0);
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_open(test, ret, &info);
	pat_fill(exp, 0, MIB, 1);
	pat_fill(exp, 0, 4096, 7);
	KUNIT_EXPECT_TRUE(test, info.log_replayed);
	check_range(test, dev, 0, MIB, exp);
	close_dev(dev);
	vx_free(v);

	v = vx_with_entry(test, G_LOG, 6 * MIB, 1);
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_refused(test, "entry checksum", ret, dev, &info);
	vx_free(v);
	v = vx_with_entry(test, G_LOG, 6 * MIB, 2);
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_refused(test, "descriptor sequence number", ret, dev, &info);
	vx_free(v);
	v = vx_with_entry(test, G_LOG, 6 * MIB, 3);
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_refused(test, "data sector sequence number", ret, dev, &info);
	vx_free(v);
	v = vx_with_entry(test, G_LOG, 6 * MIB, 4);
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_refused(test, "unknown descriptor", ret, dev, &info);
	vx_free(v);
	/* the entry carries another LogGuid than the header */
	v = vx_with_entry(test, G_LOG_OLD, 6 * MIB, 0);
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_refused(test, "log guid mismatch", ret, dev, &info);
	vx_free(v);
	/* the file is shorter than the entry's FlushedFileOffset */
	v = vx_with_entry(test, G_LOG, 64 * MIB, 0);
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_refused(test, "truncated file", ret, dev, &info);
	vx_free(v);

	/* LogGuid zero: the log is empty, whatever the region holds */
	v = vx_with_entry(test, G_LOG, 6 * MIB, 0);
	v->log_guid = NULL;
	vx_finish(v);
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_FALSE(test, info.log_replayed);
	pat_fill(exp, 0, MIB, 1);
	check_range(test, dev, 0, MIB, exp);
	close_dev(dev);
	vx_free(v);
	free(exp);
}

static void vhdx_refusals(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	struct vhdx *v;
	u8 *m;
	int ret;

	v = vx_simple(test);
	v->unk_region = 2;
	vx_refuse(test, v, "unknown required region");
	v = vx_simple(test);
	v->unk_meta = 2;
	vx_refuse(test, v, "unknown required metadata item");
	v = vx_simple(test);
	v->version = 2;
	vx_refuse(test, v, "version 2");
	v = vx_simple(test);
	v->version = 0;
	vx_refuse(test, v, "version 0");

	v = vx_new(test, 6 * MIB, 3 * MIB, 3 * MIB);
	vx_pblock(v, 0, VX_FULL, 5);
	vx_refuse(test, v, "block size 3 MiB");
	v = vx_new(test, 6 * MIB, 512 * KIB, MIB);
	vx_pblock(v, 0, VX_FULL, 5);
	vx_refuse(test, v, "block size 512 KiB");
	v = vx_new(test, 6 * MIB, 512 * MIB, 512 * MIB);
	vx_pblock(v, 0, VX_FULL, 5);
	vx_refuse(test, v, "block size 512 MiB");
	v = vx_new(test, 6 * MIB, 0, MIB);
	vx_refuse(test, v, "block size 0");

	v = vx_simple(test);
	v->vsize = MIB + 100;
	vx_refuse(test, v, "size not a multiple of 512");
	v = vx_simple(test);
	v->lss = 4096;
	v->pss = 4096;
	v->vsize = MIB + 512;
	vx_refuse(test, v, "size not a multiple of 4096");
	v = vx_simple(test);
	v->lss = 1024;
	vx_refuse(test, v, "logical sector size 1024");

	v = vx_simple(test);
	v->log_guid = G_LOG;
	v->log_version = 1;
	vx_refuse(test, v, "log version 1 with a log");
	v = vx_simple(test);
	v->has_parent = true;
	vx_refuse(test, v, "differencing without parent locator");
	v = vx_simple(test);
	v->has_parent = true;
	v->prel = ".\\parent.vhdx";
	vx_refuse(test, v, "parent locator without parent_linkage");

	/* both region tables damaged */
	v = vx_simple(test);
	vx_finish(v);
	v->buf[192 * KIB + 40] ^= 1;
	v->buf[256 * KIB + 40] ^= 1;
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_refused(test, "both region tables bad", ret, dev, &info);
	vx_free(v);

	/* metadata table with a wrong signature, or without the disk size */
	v = vx_simple(test);
	vx_finish(v);
	memset(v->buf + VX_META_OFF, 0, 8);
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_refused(test, "metadata signature", ret, dev, &info);
	vx_free(v);
	v = vx_simple(test);
	vx_finish(v);
	m = v->buf + VX_META_OFF;
	put_le16(m + 10, 1);		/* only the file parameters */
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_refused(test, "no virtual disk size", ret, dev, &info);
	vx_free(v);

	/* a file cut after the header section, and one that is only a stub */
	expect_tiny(test, "vhdx signature only", "vhdxfile", 8);
	v = vx_simple(test);
	vx_finish(v);
	ret = open_mem(v->buf, MIB, NULL, &dev, &info);
	expect_refused(test, "cut after header section", ret, dev, &info);
	vx_free(v);
}

/* hostile tables: the read fails, or the open is refused; nothing crashes */
static void vhdx_hostile(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	struct vhdx *v;
	u8 *exp = zbuf(test, 4096);
	int ret;

	/* a block beyond the end of the file: only its reads fail */
	v = vx_new(test, 6 * MIB, MIB, 2 * MIB);
	vx_pblock(v, 0, VX_FULL, 100);
	vx_pblock(v, 1, VX_FULL, 5);
	pat_fill(v->buf + 5 * MIB, 0, MIB, 2);
	ret = vx_open(v, NULL, &dev, &info);
	expect_open(test, ret, &info);
	expect_read_err(test, dev, 0, 4096);
	expect_read_err(test, dev, MIB - 512, 1024);
	pat_fill(exp, 0, 4096, 2);
	check_range(test, dev, MIB, 4096, exp);
	close_dev(dev);
	vx_free(v);

	/* a block inside the header section: the document forbids it */
	v = vx_new(test, 6 * MIB, MIB, MIB);
	vx_pblock(v, 0, VX_FULL, 0);
	ret = vx_open(v, NULL, &dev, &info);
	if (!ret) {
		expect_read_err(test, dev, 0, 4096);
		close_dev(dev);
	} else {
		KUNIT_EXPECT_TRUE(test, info.msg[0] != '\0');
	}
	vx_free(v);

	/* partially present in a disk without a parent, and reserved states */
	v = vx_new(test, 8 * MIB, MIB, 4 * MIB);
	vx_pblock(v, 0, VX_PARTIAL, 5);
	vx_pblock(v, 1, VX_FULL, 6);
	vx_pblock(v, 2, 4, 6);
	vx_pblock(v, 3, 5, 6);
	pat_fill(v->buf + 5 * MIB, 0, MIB, 1);
	pat_fill(v->buf + 6 * MIB, 0, MIB, 2);
	ret = vx_open(v, NULL, &dev, &info);
	expect_open(test, ret, &info);
	expect_read_err(test, dev, 0, 4096);
	expect_read_err(test, dev, 2 * MIB, 4096);
	expect_read_err(test, dev, 3 * MIB, 4096);
	pat_fill(exp, 0, 4096, 2);
	check_range(test, dev, MIB, 4096, exp);
	close_dev(dev);
	vx_free(v);

	/* region offsets that overflow */
	v = vx_simple(test);
	v->bat_off = 0xFFFFFFFFFFF00000ULL;
	vx_refuse(test, v, "BAT region offset overflows");

	/* sizes the BAT region cannot describe, and sizes above 64 TB */
	v = vx_new(test, 6 * MIB, MIB, 1ULL << 46);
	vx_refuse(test, v, "BAT too small for 64 TiB");
	v = vx_new(test, 6 * MIB, 256 * MIB, (1ULL << 46) + 512);
	vx_refuse(test, v, "size above 64 TB");
	v = vx_new(test, 6 * MIB, MIB, 0xFFFFFFFFFFFFFE00ULL);
	vx_refuse(test, v, "size 2^64 - 512");
	free(exp);
}

/* ---- differencing VHDX --------------------------------------------------- */

#define VX_NBM	13

static const u32 vx_bm_sectors[VX_NBM] = { 0, 1, 9, 10, 100, 101, 102, 103,
					    104, 105, 106, 107, 2047 };

/*
 * parent.vhdx and child.vhdx in @d, and the disk as Hyper-V presents it in
 * @model (4 MiB). Child block 0 is not present (the parent's), 1 is fully
 * present, 2 is partially present (a few sectors from the child), 3 is
 * zero over data in the parent.
 */
static void vx_pair(struct kunit *test, const struct tdir *d,
		    const char *link_guid, const char *prel, const char *pabs,
		    bool sb, u8 *model)
{
	struct vhdx *p = vx_new(test, 9 * MIB, MIB, 4 * MIB);
	struct vhdx *c = vx_new(test, 8 * MIB, MIB, 4 * MIB);
	char link[64];
	u8 *bm;
	u32 i, s;

	p->wguid[0] = G_DATA_B;
	p->wguid[1] = G_DATA_B;
	for (i = 0; i < 4; i++) {
		vx_pblock(p, i, VX_FULL, 5 + i);
		pat_fill(p->buf + (5 + i) * MIB, 0, MIB, 1 + i);
	}
	vx_finish(p);
	tput(test, d, "parent.vhdx", p->buf, p->size);
	vx_free(p);

	guid_braced(link, link_guid);
	c->has_parent = true;
	c->plink = link;
	c->prel = prel;
	c->pabs = pabs;
	vx_pblock(c, 1, VX_FULL, 5);
	pat_fill(c->buf + 5 * MIB, 0, MIB, 11);
	vx_pblock(c, 2, VX_PARTIAL, 6);
	pat_fill(c->buf + 6 * MIB, 0, MIB, 12);
	vx_pblock(c, 3, VX_ZERO, 0);
	if (sb)
		vx_sblock(c, 0, 7);
	/* bit k of byte k / 8 is sector k of the chunk, bit 0 the first */
	bm = c->buf + 7 * MIB;
	bm[0] |= 1;			/* block 0: not present, bit ignored */
	for (i = 0; i < VX_NBM; i++) {
		s = 2 * 2048 + vx_bm_sectors[i];
		bm[s / 8] |= 1 << (s % 8);
	}
	vx_finish(c);
	tput(test, d, "child.vhdx", c->buf, c->size);
	vx_free(c);

	if (!model)
		return;
	pat_fill(model, 0, MIB, 1);
	pat_fill(model + MIB, 0, MIB, 11);
	pat_fill(model + 2 * MIB, 0, MIB, 3);
	for (i = 0; i < VX_NBM; i++) {
		s = vx_bm_sectors[i];
		pat_fill(model + 2 * MIB + s * 512ULL, s * 512ULL, 512, 12);
	}
	memset(model + 3 * MIB, 0, MIB);
}

static void vhdx_differencing(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	struct tdir d;
	u8 *model = zbuf(test, 4 * MIB);
	int ret;

	tdir_make(test, &d);
	vx_pair(test, &d, G_DATA_B, ".\\parent.vhdx", NULL, true, model);
	ret = open_file(&d, "child.vhdx", NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_VHDX_DIFF);
	KUNIT_EXPECT_EQ(test, info.vsize, 4 * MIB);
	KUNIT_EXPECT_EQ(test, info.depth, 2);
	KUNIT_EXPECT_EQ(test, info.chain[0], REFS_IMG_VHDX_DIFF);
	KUNIT_EXPECT_EQ(test, info.chain[1], REFS_IMG_VHDX);
	check_disk(test, dev, model, 4 * MIB);
	close_dev(dev);

	/* the parent alone is a plain dynamic disk */
	ret = open_file(&d, "parent.vhdx", NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_VHDX);
	KUNIT_EXPECT_EQ(test, info.depth, 1);
	close_dev(dev);
	tdir_drop(&d);
	free(model);
}

static void vhdx_parent_lookup(struct kunit *test)
{
	struct refs_img_opts o = { .nparents = 1 };
	struct refs_img_info info;
	struct refs_dev *dev;
	struct tdir d;
	char path[1024];
	u8 *model = zbuf(test, 4 * MIB), *pbytes = zbuf(test, 9 * MIB);
	FILE *f;
	int ret;

	/* a stored path that is wrong: the file name alone is tried next */
	tdir_make(test, &d);
	vx_pair(test, &d, G_DATA_B, "..\\nowhere\\parent.vhdx", NULL, true, model);
	ret = open_file(&d, "child.vhdx", NULL, &dev, &info);
	expect_open(test, ret, &info);
	check_disk(test, dev, model, 4 * MIB);
	close_dev(dev);
	tdir_drop(&d);

	/* only a Windows absolute path, which names the file */
	tdir_make(test, &d);
	vx_pair(test, &d, G_DATA_B, NULL, "\\\\?\\d:\\vms\\parent.vhdx", true, model);
	ret = open_file(&d, "child.vhdx", NULL, &dev, &info);
	expect_open(test, ret, &info);
	check_disk(test, dev, model, 4 * MIB);
	close_dev(dev);
	tdir_drop(&d);

	/* the wrong parent: its DataWriteGuid is not the stored linkage */
	tdir_make(test, &d);
	vx_pair(test, &d, G_DATA_A, ".\\parent.vhdx", NULL, true, NULL);
	ret = open_file(&d, "child.vhdx", NULL, &dev, &info);
	expect_refused(test, "parent_linkage mismatch", ret, dev, &info);
	/* the message must not tell the parent's GUID (review finding 17) */
	KUNIT_EXPECT_NULL(test, strcasestr(info.msg, G_DATA_A));
	KUNIT_EXPECT_NULL(test, strcasestr(info.msg, G_DATA_B));
	tdir_drop(&d);

	/* no parent at all */
	tdir_make(test, &d);
	vx_pair(test, &d, G_DATA_B, ".\\parent.vhdx", NULL, true, NULL);
	tpath(&d, "parent.vhdx", path, sizeof(path));
	KUNIT_EXPECT_EQ(test, unlink(path), 0);
	ret = open_file(&d, "child.vhdx", NULL, &dev, &info);
	expect_refused(test, "missing parent", ret, dev, &info);
	tdir_drop(&d);

	/* --parent: the parent under another name */
	tdir_make(test, &d);
	vx_pair(test, &d, G_DATA_B, ".\\parent.vhdx", NULL, true, model);
	tpath(&d, "parent.vhdx", path, sizeof(path));
	f = fopen(path, "rb");
	KUNIT_ASSERT_NOT_NULL(test, f);
	KUNIT_EXPECT_EQ(test, fread(pbytes, 1, 9 * MIB, f), 9 * MIB);
	fclose(f);
	KUNIT_EXPECT_EQ(test, unlink(path), 0);
	tput(test, &d, "other-name.bin", pbytes, 9 * MIB);
	tpath(&d, "other-name.bin", path, sizeof(path));
	o.parents[0] = path;
	ret = open_file(&d, "child.vhdx", &o, &dev, &info);
	expect_open(test, ret, &info);
	check_disk(test, dev, model, 4 * MIB);
	close_dev(dev);
	/* without --parent that directory has no parent for the child */
	ret = open_file(&d, "child.vhdx", NULL, &dev, &info);
	expect_refused(test, "renamed parent without --parent", ret, dev,
		       &info);
	tdir_drop(&d);

	/* partially present, but the sector bitmap block is not there */
	tdir_make(test, &d);
	vx_pair(test, &d, G_DATA_B, ".\\parent.vhdx", NULL, false, NULL);
	ret = open_file(&d, "child.vhdx", NULL, &dev, &info);
	if (!ret) {
		expect_read_err(test, dev, 2 * MIB, 4096);
		close_dev(dev);
	} else {
		KUNIT_EXPECT_TRUE(test, info.msg[0] != '\0');
	}
	tdir_drop(&d);
	free(model);
	free(pbytes);
}

/* ---- VHD ----------------------------------------------------------------- */

/* sector @s of a block bitmap, most significant bit first */
static void vhd_bm_set(u8 *bm, u32 s)
{
	bm[s / 8] |= 0x80 >> (s % 8);
}

/* eight blocks of 512 KiB: unused, sparse, out of order, full */
static struct vhd *vhd_dyn_base(struct kunit *test, u8 *model)
{
	static const u32 sec[] = { 0, 1, 9, 1023 };
	struct vhd *v = vhd_new(test, 3, 4 * MIB, 512 * KIB, 3);
	u32 i;

	/* block 0 in slot 2: every sector holds data */
	memset(vhd_slot(v, 2), 0xFF, v->bitmap);
	pat_fill(vhd_slot(v, 2) + v->bitmap, 0, 512 * KIB, 1);
	vhd_bat(v, 0, 2);
	/* block 2 in slot 0: four sectors hold data, the rest is zero */
	for (i = 0; i < 4; i++) {
		vhd_bm_set(vhd_slot(v, 0), sec[i]);
		pat_fill(vhd_slot(v, 0) + v->bitmap + sec[i] * 512ULL,
			 sec[i] * 512ULL, 512, 2);
	}
	vhd_bat(v, 2, 0);
	/* block 3 in slot 1 */
	memset(vhd_slot(v, 1), 0xFF, v->bitmap);
	pat_fill(vhd_slot(v, 1) + v->bitmap, 0, 512 * KIB, 3);
	vhd_bat(v, 3, 1);

	pat_fill(model, 0, 512 * KIB, 1);
	for (i = 0; i < 4; i++)
		pat_fill(model + 2 * 512 * KIB + sec[i] * 512ULL,
			 sec[i] * 512ULL, 512, 2);
	pat_fill(model + 3 * 512 * KIB, 0, 512 * KIB, 3);
	return v;
}

static void vhd_dynamic(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	u8 *model = zbuf(test, 4 * MIB);
	struct vhd *v = vhd_dyn_base(test, model);
	int ret;

	ret = vhd_open(v, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_VHD_DYNAMIC);
	KUNIT_EXPECT_EQ(test, info.vsize, 4 * MIB);
	KUNIT_EXPECT_EQ(test, info.block, 512 * KIB);
	KUNIT_EXPECT_EQ(test, info.depth, 1);
	KUNIT_ASSERT_TRUE(test, info.has_id);
	KUNIT_EXPECT_EQ(test, memcmp(info.id, v->uid, 16), 0);
	check_disk(test, dev, model, 4 * MIB);
	close_dev(dev);

	/* the footer at the end of the file is damaged: the copy at the
	 * start still opens it
	 */
	v->buf[v->size - 512 + 70] ^= 0x20;
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_VHD_DYNAMIC);
	check_disk(test, dev, model, 4 * MIB);
	close_dev(dev);
	vhd_free(v);
	free(model);
}

/* the default block size, 2 MiB: its bitmap is exactly one sector */
static void vhd_dynamic_2m(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	struct vhd *v = vhd_new(test, 3, 4 * MIB, 2 * MIB, 1);
	u8 *model = zbuf(test, 4 * MIB);
	int ret;

	KUNIT_EXPECT_EQ(test, v->bitmap, 512);
	memset(vhd_slot(v, 0), 0xFF, v->bitmap);
	pat_fill(vhd_slot(v, 0) + v->bitmap, 0, 2 * MIB, 4);
	vhd_bat(v, 1, 0);
	pat_fill(model + 2 * MIB, 0, 2 * MIB, 4);
	ret = vhd_open(v, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.block, 2 * MIB);
	check_disk(test, dev, model, 4 * MIB);
	close_dev(dev);
	vhd_free(v);
	free(model);
}

static void vhd_refuse(struct kunit *test, struct vhd *v, const char *what)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	int ret = vhd_open(v, NULL, &dev, &info);

	expect_refused(test, what, ret, dev, &info);
	vhd_free(v);
}

static void vhd_refusals(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	u8 *model = zbuf(test, 4 * MIB);
	struct vhd *v;
	int ret;

	/* a damaged dynamic header */
	v = vhd_dyn_base(test, model);
	vhd_finish(v);
	v->buf[512 + 300] ^= 1;
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_refused(test, "dynamic header checksum", ret, dev, &info);
	vhd_free(v);

	/* a wrong cookie with a valid checksum */
	v = vhd_dyn_base(test, model);
	vhd_finish(v);
	memcpy(v->buf + 512, "cxsparsX", 8);
	vhd_cksum(v->buf + 512, 1024, 36);
	ret = open_mem(v->buf, v->size, NULL, &dev, &info);
	expect_refused(test, "dynamic header cookie", ret, dev, &info);
	vhd_free(v);

	v = vhd_dyn_base(test, model);
	v->bsize = 3 * 512 * KIB;
	vhd_refuse(test, v, "block size not a power of two");
	v = vhd_dyn_base(test, model);
	v->bsize = 0;
	vhd_refuse(test, v, "block size 0");
	v = vhd_dyn_base(test, model);
	v->bsize = 256;
	vhd_refuse(test, v, "block size below a sector");
	v = vhd_dyn_base(test, model);
	v->bat_off = v->size + 4096;
	vhd_refuse(test, v, "BAT beyond the file");
	v = vhd_dyn_base(test, model);
	v->bat_off = 0xFFFFFFFFFFFFFE00ULL;
	vhd_refuse(test, v, "BAT offset overflows");
	v = vhd_dyn_base(test, model);
	v->maxent = 0xFFFFFFFFU;
	vhd_refuse(test, v, "4 billion BAT entries");
	v = vhd_dyn_base(test, model);
	v->vsize = 0xFFFFFFFFFFFFFE00ULL;
	vhd_refuse(test, v, "size 2^64 - 512");
	v = vhd_dyn_base(test, model);
	v->vsize = 4 * MIB + 1;
	vhd_refuse(test, v, "size not a multiple of 512");
	v = vhd_dyn_base(test, model);
	v->data_off = v->size + 512;
	vhd_refuse(test, v, "dynamic header beyond the file");

	/* a BAT that is too short for the size: refused, or the read fails */
	v = vhd_dyn_base(test, model);
	v->maxent = 2;
	ret = vhd_open(v, NULL, &dev, &info);
	if (!ret) {
		expect_read_err(test, dev, 3 * 512 * KIB, 4096);
		close_dev(dev);
	} else {
		KUNIT_EXPECT_TRUE(test, info.msg[0] != '\0');
	}
	vhd_free(v);

	/* a block beyond the file, and one cut off at the end of the file */
	v = vhd_dyn_base(test, model);
	put_be32(v->buf + v->bat_off + 4 * 3, 0xFFFFFFFEU);
	put_be32(v->buf + v->bat_off + 4 * 5, (v->size - 1024) / 512);
	ret = vhd_open(v, NULL, &dev, &info);
	expect_open(test, ret, &info);
	expect_read_err(test, dev, 3 * 512 * KIB, 4096);
	expect_read_err(test, dev, 5 * 512 * KIB, 512 * KIB);
	check_range(test, dev, 0, 4096, model);
	close_dev(dev);
	vhd_free(v);

	/* nothing but the footer of a dynamic disk, and a 20-byte file */
	v = vhd_dyn_base(test, model);
	vhd_finish(v);
	ret = open_mem(v->buf + v->size - 512, 512, NULL, &dev, &info);
	if (!ret)
		close_dev(dev);
	KUNIT_EXPECT_TRUE(test, ret != 0 || info.format != REFS_IMG_VHD_DYNAMIC);
	vhd_free(v);
	expect_tiny(test, "vhd cookie only", "conectix", 8);
	free(model);
}

#define VHD_NBM	6

/*
 * parent.vhd (a fixed VHD) and child.vhd (differencing) in @d, and the disk
 * in @model. Child block 1 has sectors 0 to 3, 8 and 1023 of its own, block
 * 2 is entirely the child's, block 3 is allocated but entirely the parent's.
 */
static void vhd_pair(struct kunit *test, const struct tdir *d,
		     const char *prel, bool good_uid, u8 *model)
{
	static const u32 sec[VHD_NBM] = { 0, 1, 2, 3, 8, 1023 };
	u8 puid[16];
	struct vhd *c = vhd_new(test, 4, 4 * MIB, 512 * KIB, 3);
	u8 *p;
	u32 i;

	for (i = 0; i < 16; i++)
		puid[i] = 0xA0 + i;
	p = vhd_fixed(test, 4 * MIB, 50, puid);
	tput(test, d, "parent.vhd", p, 4 * MIB + 512);
	free(p);

	memcpy(c->puid, puid, 16);
	if (!good_uid)
		c->puid[5] ^= 0xFF;
	c->prel = prel;
	for (i = 0; i < VHD_NBM; i++) {
		vhd_bm_set(vhd_slot(c, 0), sec[i]);
		pat_fill(vhd_slot(c, 0) + c->bitmap + sec[i] * 512ULL,
			 sec[i] * 512ULL, 512, 61);
	}
	vhd_bat(c, 1, 0);
	memset(vhd_slot(c, 1), 0xFF, c->bitmap);
	pat_fill(vhd_slot(c, 1) + c->bitmap, 0, 512 * KIB, 62);
	vhd_bat(c, 2, 1);
	vhd_bat(c, 3, 2);		/* all bits zero: the parent's */
	vhd_finish(c);
	tput(test, d, "child.vhd", c->buf, c->size);
	vhd_free(c);

	if (!model)
		return;
	pat_fill(model, 0, 4 * MIB, 50);
	for (i = 0; i < VHD_NBM; i++)
		pat_fill(model + 512 * KIB + sec[i] * 512ULL,
			 sec[i] * 512ULL, 512, 61);
	pat_fill(model + 2 * 512 * KIB, 0, 512 * KIB, 62);
}

static void vhd_differencing(struct kunit *test)
{
	struct refs_img_opts o = { .nparents = 1 };
	struct refs_img_info info;
	struct refs_dev *dev;
	struct tdir d;
	char path[1024], to[1024];
	u8 *model = zbuf(test, 4 * MIB);
	int ret;

	tdir_make(test, &d);
	vhd_pair(test, &d, ".\\parent.vhd", true, model);
	ret = open_file(&d, "child.vhd", NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_VHD_DIFF);
	KUNIT_EXPECT_EQ(test, info.vsize, 4 * MIB);
	KUNIT_EXPECT_EQ(test, info.depth, 2);
	KUNIT_EXPECT_EQ(test, info.chain[1], REFS_IMG_VHD_FIXED);
	check_disk(test, dev, model, 4 * MIB);
	close_dev(dev);
	tdir_drop(&d);

	/* a stored path that is wrong: the file name alone is tried */
	tdir_make(test, &d);
	vhd_pair(test, &d, ".\\nowhere\\parent.vhd", true, model);
	ret = open_file(&d, "child.vhd", NULL, &dev, &info);
	expect_open(test, ret, &info);
	check_disk(test, dev, model, 4 * MIB);
	close_dev(dev);
	tdir_drop(&d);

	/* the parent's unique id is not the one the child stored */
	tdir_make(test, &d);
	vhd_pair(test, &d, ".\\parent.vhd", false, NULL);
	ret = open_file(&d, "child.vhd", NULL, &dev, &info);
	expect_refused(test, "parent unique id mismatch", ret, dev, &info);
	tdir_drop(&d);

	/* the parent is gone */
	tdir_make(test, &d);
	vhd_pair(test, &d, ".\\parent.vhd", true, NULL);
	tpath(&d, "parent.vhd", path, sizeof(path));
	KUNIT_EXPECT_EQ(test, unlink(path), 0);
	ret = open_file(&d, "child.vhd", NULL, &dev, &info);
	expect_refused(test, "missing parent", ret, dev, &info);
	tdir_drop(&d);

	/* --parent names a parent that is stored under another name */
	tdir_make(test, &d);
	vhd_pair(test, &d, ".\\parent.vhd", true, model);
	tpath(&d, "parent.vhd", path, sizeof(path));
	tpath(&d, "renamed.img", to, sizeof(to));
	KUNIT_EXPECT_EQ(test, rename(path, to), 0);
	o.parents[0] = to;
	ret = open_file(&d, "child.vhd", &o, &dev, &info);
	expect_open(test, ret, &info);
	check_disk(test, dev, model, 4 * MIB);
	close_dev(dev);
	tdir_drop(&d);
	free(model);
}

/* ---- qcow2 --------------------------------------------------------------- */

/* version 2, 512-byte clusters: the smallest the format allows */
static void qcow2_v2(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	struct q2 *q = q2_new(test, 2, 9, 32 * KIB, 8, false);
	u8 *model = zbuf(test, 32 * KIB);
	int ret;

	q2_map(q, model, 0, 4, 1);
	q2_map(q, model, 2, 5, 2);
	q2_map(q, model, 63, 6, 3);
	q2_map(q, model, 33, 7, 4);
	/* a descriptor without the "refcount is one" flag is as good */
	q2_l2(q, 10, 7ULL * 512);
	pat_fill(model + 10 * 512, 0, 512, 4);
	ret = q2_open(q, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_QCOW2);
	KUNIT_EXPECT_EQ(test, info.vsize, 32 * KIB);
	KUNIT_EXPECT_EQ(test, info.block, 512);
	KUNIT_EXPECT_EQ(test, info.depth, 1);
	KUNIT_EXPECT_FALSE(test, info.dirty);
	check_disk(test, dev, model, 32 * KIB);
	close_dev(dev);
	q2_free(q);
	free(model);
}

/* version 3 with 64 KiB clusters: unallocated, zero and preallocated zero */
static void qcow2_v3(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	struct q2 *q = q2_new(test, 3, 16, MIB, 8, false);
	size_t cs = q2_cs(q);
	u8 *model = zbuf(test, MIB);
	int ret;

	q2_map(q, model, 0, 4, 1);
	/* zero cluster that keeps a host cluster: its data is not read */
	pat_fill(q2_cl(q, 5), 0, cs, 2);
	q2_l2(q, 1, 5 * cs | Q2_COPIED | 1);
	q2_l2(q, 2, 1);
	q2_map(q, model, 4, 6, 3);
	q2_map(q, model, 15, 7, 4);
	/* features and header extensions that do not matter for reading */
	q->compat = 1 | 1 << 7;
	q->autoclear = 1 << 9;
	q->feat_ext = true;
	q->unk_ext = true;
	ret = q2_open(q, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_QCOW2);
	KUNIT_EXPECT_EQ(test, info.vsize, MIB);
	KUNIT_EXPECT_EQ(test, info.block, cs);
	KUNIT_EXPECT_FALSE(test, info.extended_l2);
	check_disk(test, dev, model, MIB);
	close_dev(dev);
	q2_free(q);
	free(model);
}

/* the dirty bit, snapshots and unused refcount fields do not matter */
static void qcow2_dirty_snapshots(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	struct q2 *q = q2_new(test, 3, 12, 64 * KIB, 8, false);
	u8 *model = zbuf(test, 64 * KIB);
	int ret;

	q2_map(q, model, 0, 4, 1);
	q2_map(q, model, 7, 5, 2);
	q->incompat = 1;
	q->nsnap = 3;
	q->snap_off = 6 * 4096;
	pat_fill(q2_cl(q, 6), 0, 4096, 9);	/* junk where snapshots would be */
	ret = q2_open(q, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_TRUE(test, info.dirty);
	check_disk(test, dev, model, 64 * KIB);
	close_dev(dev);
	q2_free(q);
	free(model);
}

/*
 * Compressed clusters with raw deflate: the data starts anywhere in a
 * sector, a stream may end in the sector the next one starts in and may
 * run over into the next host cluster. Streams that do not make exactly one
 * cluster, garbage and descriptors beyond the file fail only their reads.
 */
static void qcow2_deflate_one(struct kunit *test, u32 cbits)
{
#ifdef REFS_HAVE_ZLIB
	struct refs_img_info info;
	struct refs_dev *dev;
	struct q2 *q = q2_new(test, 3, cbits, 16ULL << cbits, 12, false);
	size_t cs = q2_cs(q), n0, n1, n3, nh, nd, cur;
	u8 *model = zbuf(test, 16 * cs), *src = zbuf(test, 2 * cs);
	u8 *tmp = zbuf(test, 4 * cs);
	u64 o0 = 5 * cs + 100, o1, o3 = 7 * cs + cs - 20;
	int ret;

	run_fill(src, cs, 1);
	n0 = deflate_raw(src, cs, tmp, 4 * cs);
	KUNIT_ASSERT_TRUE(test, n0 > 0 && n0 < cs);
	memcpy(q->buf + o0, tmp, n0);
	q2_l2(q, 0, q2_comp_desc(cbits, o0, n0));
	run_fill(model, cs, 1);

	o1 = o0 + n0;			/* shares the last sector of the first */
	run_fill(src, cs, 2);
	n1 = deflate_raw(src, cs, tmp, 4 * cs);
	KUNIT_ASSERT_TRUE(test, n1 > 0 && n1 < cs);
	memcpy(q->buf + o1, tmp, n1);
	q2_l2(q, 1, q2_comp_desc(cbits, o1, n1));
	run_fill(model + cs, cs, 2);

	q2_map(q, model, 2, 4, 3);	/* a standard cluster in between */

	run_fill(src, cs, 4);		/* over a host cluster boundary */
	n3 = deflate_raw(src, cs, tmp, 4 * cs);
	KUNIT_ASSERT_TRUE(test, n3 > 0 && n3 < cs);
	memcpy(q->buf + o3, tmp, n3);
	q2_l2(q, 3, q2_comp_desc(cbits, o3, n3));
	run_fill(model + 3 * cs, cs, 4);

	/* the bad ones: half a cluster, two clusters, garbage, beyond */
	cur = 9 * cs;
	run_fill(src, cs / 2, 5);
	nh = deflate_raw(src, cs / 2, tmp, 4 * cs);
	KUNIT_ASSERT_TRUE(test, nh > 0);
	memcpy(q->buf + cur, tmp, nh);
	q2_l2(q, 4, q2_comp_desc(cbits, cur, nh));
	cur += nh;
	run_fill(src, 2 * cs, 6);
	nd = deflate_raw(src, 2 * cs, tmp, 4 * cs);
	KUNIT_ASSERT_TRUE(test, nd > 0);
	memcpy(q->buf + cur, tmp, nd);
	q2_l2(q, 5, q2_comp_desc(cbits, cur, nd));
	cur += nd;
	memset(q->buf + cur, 0xFF, 32);
	q2_l2(q, 6, q2_comp_desc(cbits, cur, 32));
	q2_l2(q, 7, q2_comp_desc(cbits, q->size + 4096, 64));

	ret = q2_open(q, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_QCOW2);
	check_range(test, dev, 0, 4 * cs, model);
	check_range(test, dev, 8 * cs, 8 * cs, model + 8 * cs);
	expect_read_err(test, dev, 4 * cs, cs);
	/* two clusters of data: QEMU stops after the first one, so either
	 * that first cluster or an error is right
	 */
	{
		u8 *got = zbuf(test, cs);

		run_fill(src, cs, 6);
		ret = refs_dev_read(dev, 5 * cs, got, cs);
		if (ret)
			KUNIT_EXPECT_EQ(test, ret, -EIO);
		else
			KUNIT_EXPECT_EQ(test, first_diff(got, src, cs), -1LL);
		free(got);
	}
	expect_read_err(test, dev, 6 * cs, cs);
	expect_read_err(test, dev, 7 * cs, cs);
	/* the neighbours of a bad cluster stay readable */
	check_range(test, dev, 3 * cs, cs, model + 3 * cs);
	close_dev(dev);
	q2_free(q);
	free(model);
	free(src);
	free(tmp);
#else
	kunit_skip(test, "built without zlib");
#endif
}

static void qcow2_deflate(struct kunit *test)
{
	qcow2_deflate_one(test, 12);
}

static void qcow2_deflate_512(struct kunit *test)
{
	qcow2_deflate_one(test, 9);
}

static void qcow2_deflate_16k(struct kunit *test)
{
	qcow2_deflate_one(test, 14);
}

/* zstd frames (compression type 1: header_length 112, incompatible bit 3) */
static void qcow2_zstd(struct kunit *test)
{
#ifdef REFS_HAVE_ZSTD
	struct refs_img_info info;
	struct refs_dev *dev;
	struct q2 *q = q2_new(test, 3, 14, 256 * KIB, 8, false);
	size_t cs = q2_cs(q), n0, n1;
	u8 *model = zbuf(test, 256 * KIB), *src = zbuf(test, cs);
	u8 *tmp = zbuf(test, 2 * cs);
	u64 o0 = 5 * cs + 100, o1;
	int ret;

	q->incompat = 1 << 3;
	q->hlen = 112;
	q->comp = 1;
	run_fill(src, cs, 7);
	n0 = zstd_frame(src, cs, tmp, 2 * cs);
	KUNIT_ASSERT_TRUE(test, n0 > 0 && n0 < cs);
	memcpy(q->buf + o0, tmp, n0);
	q2_l2(q, 0, q2_comp_desc(14, o0, n0));
	run_fill(model, cs, 7);
	o1 = o0 + n0;
	run_fill(src, cs, 8);
	n1 = zstd_frame(src, cs, tmp, 2 * cs);
	KUNIT_ASSERT_TRUE(test, n1 > 0 && n1 < cs);
	memcpy(q->buf + o1, tmp, n1);
	q2_l2(q, 1, q2_comp_desc(14, o1, n1));
	run_fill(model + cs, cs, 8);
	q2_map(q, model, 2, 4, 9);
	ret = q2_open(q, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_TRUE(test, info.compress && !strcmp(info.compress, "zstd"));
	check_disk(test, dev, model, 256 * KIB);
	close_dev(dev);
	q2_free(q);
	free(model);
	free(src);
	free(tmp);
#else
	kunit_skip(test, "built without libzstd");
#endif
}

/* subclusters of 512 bytes: allocated, zero and unallocated in one cluster */
static void qcow2_extended_l2(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	struct q2 *q = q2_new(test, 3, 14, 256 * KIB, 8, true);
	size_t cs = q2_cs(q), sub = cs / 32;
	u8 *model = zbuf(test, 256 * KIB);
	u64 alloc = 0x0000FF0FULL, zero = 0x30ULL;
	u32 s;
	int ret;

	/* cluster 0: subclusters 0-3 and 8-15 data, 4 and 5 zero, rest not
	 * allocated, so zeros without a backing file
	 */
	pat_fill(q2_cl(q, 4), 0, cs, 1);
	q2_l2x(q, 0, 4 * cs | Q2_COPIED, alloc | zero << 32);
	for (s = 0; s < 32; s++)
		if (alloc & (1ULL << s))
			memcpy(model + s * sub, q2_cl(q, 4) + s * sub, sub);
	/* cluster 1 not allocated at all; 2 fully allocated */
	pat_fill(q2_cl(q, 5), 0, cs, 2);
	q2_l2x(q, 2, 5 * cs | Q2_COPIED, 0xFFFFFFFFULL);
	pat_fill(model + 2 * cs, 0, cs, 2);
	/* 3: every subcluster zero over a preallocated host cluster */
	pat_fill(q2_cl(q, 6), 0, cs, 3);
	q2_l2x(q, 3, 6 * cs | Q2_COPIED, 0xFFFFFFFFULL << 32);
	ret = q2_open(q, NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_TRUE(test, info.extended_l2);
	KUNIT_EXPECT_EQ(test, info.block, cs);
	check_disk(test, dev, model, 256 * KIB);
	close_dev(dev);
	q2_free(q);
	free(model);
}

static void q2_refuse(struct kunit *test, struct q2 *q, const char *what)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	int ret = q2_open(q, NULL, &dev, &info);

	expect_refused(test, what, ret, dev, &info);
	q2_free(q);
}

/* a 64 KiB disk of 4 KiB clusters, one of them mapped */
static struct q2 *q2_simple(struct kunit *test, u8 *model)
{
	struct q2 *q = q2_new(test, 3, 12, 64 * KIB, 6, false);

	q2_map(q, model, 0, 4, 1);
	return q;
}

static void qcow2_refusals(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	u8 *model = zbuf(test, 64 * KIB);
	struct q2 *q;
	int ret;

	q = q2_simple(test, model);
	q->crypt = 1;
	q2_refuse(test, q, "AES encryption");
	q = q2_simple(test, model);
	q->crypt = 2;
	q2_refuse(test, q, "LUKS encryption");
	q = q2_simple(test, model);
	q->incompat = 1 << 1;
	q2_refuse(test, q, "corrupt bit");
	q = q2_simple(test, model);
	q->incompat = 1 << 2;
	q2_refuse(test, q, "external data file");
	q = q2_simple(test, model);
	q->incompat = 1 << 5;
	q2_refuse(test, q, "unknown incompatible bit 5");
	q = q2_simple(test, model);
	q->incompat = 1ULL << 63;
	q2_refuse(test, q, "unknown incompatible bit 63");
	q = q2_simple(test, model);
	q->incompat = 1 << 3;
	q->hlen = 112;
	q->comp = 2;
	q2_refuse(test, q, "unknown compression type");
	q = q2_simple(test, model);
	q->incompat = 1 << 4;
	q2_refuse(test, q, "extended L2 with 4 KiB clusters");
	q = q2_simple(test, model);
	q->version = 1;
	q2_refuse(test, q, "version 1");
	q = q2_simple(test, model);
	q->version = 4;
	q2_refuse(test, q, "version 4");
	q = q2_simple(test, model);
	q->hlen = 96;
	q2_refuse(test, q, "header_length 96");
	q = q2_simple(test, model);
	q->hlen = 108;
	q2_refuse(test, q, "header_length 108");

	q = q2_simple(test, model);
	q->cbits = 8;
	q2_refuse(test, q, "cluster_bits 8");
	q = q2_simple(test, model);
	q->cbits = 63;
	q2_refuse(test, q, "cluster_bits 63");
	q = q2_simple(test, model);
	q->cbits = 64;
	q2_refuse(test, q, "cluster_bits 64");
	q = q2_simple(test, model);
	q->cbits = 0;
	q2_refuse(test, q, "cluster_bits 0");

	q = q2_simple(test, model);
	q->l1_off = q->size + 4096;
	q2_refuse(test, q, "L1 table beyond the file");
	q = q2_simple(test, model);
	q->l1_off = q2_cs(q) + 8;
	q2_refuse(test, q, "L1 table not cluster aligned");
	q = q2_simple(test, model);
	q->l1_size = 0xFFFFFFFFU;
	q2_refuse(test, q, "4 billion L1 entries");
	q = q2_simple(test, model);
	q->l1_off = 0xFFFFFFFFFFFFF000ULL;
	q2_refuse(test, q, "L1 offset overflows");
	q = q2_simple(test, model);
	q->l1_size = 1 << 20;
	q2_refuse(test, q, "L1 table larger than the file");

	q = q2_simple(test, model);
	q->vsize = 1ULL << 63;
	q2_refuse(test, q, "size 2^63");
	q = q2_simple(test, model);
	q->vsize = ~0ULL;
	q2_refuse(test, q, "size 2^64 - 1");

	/* a backing file name outside the first cluster, or past the file */
	q = q2_simple(test, model);
	q->backing = "base.raw";
	q->bf_off = 0x7FFFFFFFFFFFFFF0ULL;
	q2_refuse(test, q, "backing name offset huge");
	q = q2_simple(test, model);
	q->backing = "base.raw";
	q->bf_off = q->size - 4;
	q2_refuse(test, q, "backing name past the end");

	/* cut short: the header, the first cluster only, the magic only */
	q = q2_simple(test, model);
	q2_finish(q);
	expect_tiny(test, "qcow2 header cut at 70 bytes", q->buf, 70);
	ret = open_mem(q->buf, q2_cs(q), NULL, &dev, &info);
	expect_refused(test, "file of one cluster", ret, dev, &info);
	expect_tiny(test, "qcow2 magic only", "QFI\xfb", 4);
	q2_free(q);
	free(model);
}

/* hostile tables: reads fail with -EIO, the open and other reads do not */
static void qcow2_hostile(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	u8 *model = zbuf(test, 64 * KIB);
	struct q2 *q = q2_simple(test, model);
	size_t cs = q2_cs(q);
	int ret;

	q2_l2(q, 1, (q->size + 4096) | Q2_COPIED);	/* beyond the file */
	q2_l2(q, 2, ((1ULL << 56) - cs) | Q2_COPIED);	/* the largest offset */
	q2_l2(q, 3, (4 * cs + 512) | Q2_COPIED);		/* not aligned */
	q2_l2(q, 4, 4 * cs | Q2_COPIED | (1ULL << 60));	/* reserved bits */
	ret = q2_open(q, NULL, &dev, &info);
	expect_open(test, ret, &info);
	check_range(test, dev, 0, cs, model);
	expect_read_err(test, dev, cs, cs);
	expect_read_err(test, dev, 2 * cs, cs);
	expect_read_err(test, dev, 3 * cs, cs);
	expect_read_err(test, dev, 4 * cs, cs);
	expect_read_err(test, dev, cs - 8, 16);
	check_range(test, dev, 5 * cs, 11 * cs, model + 5 * cs);
	close_dev(dev);
	q2_free(q);

	/* an L1 entry beyond the file; 128 clusters of 512 bytes, two L2s */
	q = q2_new(test, 3, 9, 64 * KIB, 8, false);
	KUNIT_EXPECT_EQ(test, q->l1_size, 2);
	put_be64(q2_cl(q, 1) + 8, (q->size + 4096) | Q2_COPIED);
	q2_map(q, NULL, 0, 4, 1);
	ret = q2_open(q, NULL, &dev, &info);
	expect_open(test, ret, &info);
	expect_read_err(test, dev, 32 * KIB, 512);
	expect_read_err(test, dev, 32 * KIB - 256, 512);
	pat_fill(model, 0, 512, 1);
	check_range(test, dev, 0, 512, model);
	close_dev(dev);
	/* the same L1 entry now unaligned, and now an L2 that is the header */
	put_be64(q2_cl(q, 1) + 8, 3 * 512ULL + 256);
	ret = q2_open(q, NULL, &dev, &info);
	if (!ret) {
		expect_read_err(test, dev, 32 * KIB, 512);
		close_dev(dev);
	}
	q2_free(q);
	free(model);
}

/* ---- qcow2 with backing files ------------------------------------------- */

static void q2_put(struct kunit *test, const struct tdir *d, const char *name,
		   struct q2 *q)
{
	q2_finish(q);
	tput(test, d, name, q->buf, q->size);
}

static void qcow2_backing_raw(struct kunit *test)
{
	struct refs_img_opts o = { .nparents = 1 };
	struct refs_img_info info;
	struct refs_dev *dev;
	struct tdir d;
	size_t blen = 10 * 4096 + 100;
	u8 *base = zbuf(test, blen), *model = zbuf(test, 64 * KIB);
	struct q2 *q = q2_new(test, 3, 12, 64 * KIB, 8, false);
	char alt[1024], gone[1024];
	int ret;

	pat_fill(base, 0, blen, 20);
	memcpy(model, base, blen);
	q->backing = "base.raw";
	q->bfmt = "raw";
	q2_map(q, model, 1, 4, 5);
	q2_l2(q, 2, 1);				/* zero: not the backing file */
	memset(model + 2 * 4096, 0, 4096);
	q2_map(q, model, 4, 5, 6);
	q2_map(q, model, 12, 6, 7);		/* beyond the backing file */

	tdir_make(test, &d);
	tput(test, &d, "base.raw", base, blen);
	q2_put(test, &d, "child.qcow2", q);
	/* a stored raw backing name alone is not followed (finding 2) */
	ret = open_file(&d, "child.qcow2", NULL, &dev, &info);
	expect_refused(test, "stored raw backing", ret, dev, &info);
	KUNIT_EXPECT_NOT_NULL(test, strstr(info.msg, "--parent"));
	tpath(&d, "base.raw", alt, sizeof(alt));
	o.parents[0] = alt;
	ret = open_file(&d, "child.qcow2", &o, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.format, REFS_IMG_QCOW2);
	KUNIT_EXPECT_EQ(test, info.vsize, 64 * KIB);
	KUNIT_EXPECT_EQ(test, info.depth, 2);
	check_disk(test, dev, model, 64 * KIB);
	close_dev(dev);

	/* --parent replaces the stored name */
	tput(test, &d, "alt.bin", base, blen);
	tpath(&d, "alt.bin", alt, sizeof(alt));
	o.parents[0] = alt;
	KUNIT_EXPECT_TRUE(test, !!tsame(&d, "alt.bin", base, blen));
	tpath(&d, "base.raw", gone, sizeof(gone));
	KUNIT_EXPECT_EQ(test, unlink(gone), 0);
	ret = open_file(&d, "child.qcow2", &o, &dev, &info);
	expect_open(test, ret, &info);
	check_disk(test, dev, model, 64 * KIB);
	close_dev(dev);
	/* and without it the backing file is missing: a message, no data */
	ret = open_file(&d, "child.qcow2", NULL, &dev, &info);
	expect_refused(test, "missing backing file", ret, dev, &info);
	tdir_drop(&d);
	q2_free(q);
	free(base);
	free(model);
}

/* extended L2 over a backing file: unallocated subclusters read the
 * backing file, zero subclusters zeros
 */
static void qcow2_backing_extended(struct kunit *test)
{
	struct refs_img_opts o = { .nparents = 1 };
	char bpath[1024];
	struct refs_img_info info;
	struct refs_dev *dev;
	struct tdir d;
	size_t blen = 40 * KIB;
	u8 *base = zbuf(test, blen), *model = zbuf(test, 64 * KIB);
	struct q2 *q = q2_new(test, 3, 14, 64 * KIB, 6, true);
	size_t cs = q2_cs(q), sub = cs / 32;
	u64 alloc = 0xF, zero = 1ULL << 4;
	u32 s;
	int ret;

	pat_fill(base, 0, blen, 21);
	memcpy(model, base, blen);
	q->backing = "base.raw";
	q->bfmt = "raw";
	pat_fill(q2_cl(q, 4), 0, cs, 22);
	q2_l2x(q, 0, 4 * cs | Q2_COPIED, alloc | zero << 32);
	for (s = 0; s < 32; s++) {
		if (alloc & (1ULL << s))
			memcpy(model + s * sub, q2_cl(q, 4) + s * sub, sub);
		else if (zero & (1ULL << s))
			memset(model + s * sub, 0, sub);
	}
	q2_l2x(q, 3, 0, 0xFFFFFFFFULL << 32);	/* all zero, no host cluster */
	memset(model + 3 * cs, 0, cs);
	tdir_make(test, &d);
	tput(test, &d, "base.raw", base, blen);
	q2_put(test, &d, "ext.qcow2", q);
	tpath(&d, "base.raw", bpath, sizeof(bpath));
	o.parents[0] = bpath;
	ret = open_file(&d, "ext.qcow2", &o, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_TRUE(test, info.extended_l2);
	check_disk(test, dev, model, 64 * KIB);
	close_dev(dev);
	tdir_drop(&d);
	q2_free(q);
	free(base);
	free(model);
}

/* raw base, a qcow2 over it, a qcow2 over that, with other cluster sizes */
static void qcow2_backing_chain(struct kunit *test)
{
	struct refs_img_opts o = { .nparents = 2 };
	char bpath[1024];
	struct refs_img_info info;
	struct refs_dev *dev;
	struct tdir d;
	u8 *base = zbuf(test, 16 * KIB), *model = zbuf(test, 16 * KIB);
	struct q2 *mid = q2_new(test, 3, 9, 16 * KIB, 8, false);
	struct q2 *top = q2_new(test, 3, 12, 16 * KIB, 8, false);
	int ret;

	pat_fill(base, 0, 16 * KIB, 30);
	memcpy(model, base, 16 * KIB);
	mid->backing = "base.raw";
	mid->bfmt = "raw";
	q2_map(mid, model, 9, 4, 31);		/* 512-byte clusters: 4608.. */
	q2_map(mid, model, 10, 5, 32);
	q2_map(mid, model, 20, 6, 33);		/* in cluster 2 of top */
	top->backing = "mid.qcow2";
	top->bfmt = "qcow2";
	q2_map(top, model, 2, 4, 34);
	q2_l2(top, 3, 1);			/* zero over the base data */
	memset(model + 3 * 4096, 0, 4096);
	tdir_make(test, &d);
	tput(test, &d, "base.raw", base, 16 * KIB);
	q2_put(test, &d, "mid.qcow2", mid);
	q2_put(test, &d, "top.qcow2", top);
	tpath(&d, "base.raw", bpath, sizeof(bpath));
	o.parents[1] = bpath;		/* mid's raw base by hand (finding 2) */
	ret = open_file(&d, "top.qcow2", &o, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.depth, 3);
	KUNIT_EXPECT_EQ(test, info.chain[0], REFS_IMG_QCOW2);
	KUNIT_EXPECT_EQ(test, info.chain[1], REFS_IMG_QCOW2);
	check_disk(test, dev, model, 16 * KIB);
	close_dev(dev);
	tdir_drop(&d);
	q2_free(mid);
	q2_free(top);
	free(base);
	free(model);
}

/*
 * Review finding 17: a backing name stored in a qcow2 is followed only into
 * the image's own folder or below; elsewhere it needs --parent
 */
static void q2_chain_file(struct kunit *test, const struct tdir *d,
			  const char *name, const char *next);

static void qcow2_backing_folder(struct kunit *test)
{
	struct refs_img_opts o = { .nparents = 1 };
	struct refs_img_info info;
	struct refs_dev *dev;
	struct tdir d, far;
	char path[1024], stored[1024];
	int ret;

	tdir_make(test, &d);
	tdir_make(test, &far);
	tpath(&d, "inner", path, sizeof(path));
	KUNIT_ASSERT_EQ(test, mkdir(path, 0700), 0);
	q2_chain_file(test, &d, "base.qcow2", NULL);
	q2_chain_file(test, &far, "far.qcow2", NULL);

	/* "../base.qcow2" from inner/: outside, refused; --parent opens it */
	q2_chain_file(test, &d, "inner/up.qcow2", "../base.qcow2");
	ret = open_file(&d, "inner/up.qcow2", NULL, &dev, &info);
	expect_refused(test, "backing outside the folder", ret, dev, &info);
	KUNIT_EXPECT_NOT_NULL(test, strstr(info.msg, "outside the image's folder"));
	tpath(&d, "base.qcow2", path, sizeof(path));
	o.parents[0] = path;
	ret = open_file(&d, "inner/up.qcow2", &o, &dev, &info);
	expect_open(test, ret, &info);
	close_dev(dev);

	/* an absolute name of another folder: refused */
	tpath(&far, "far.qcow2", stored, sizeof(stored));
	q2_chain_file(test, &d, "abs.qcow2", stored);
	ret = open_file(&d, "abs.qcow2", NULL, &dev, &info);
	expect_refused(test, "absolute backing elsewhere", ret, dev, &info);

	/* below the folder, relative or absolute: followed */
	q2_chain_file(test, &d, "inner/low.qcow2", NULL);
	q2_chain_file(test, &d, "down.qcow2", "inner/low.qcow2");
	ret = open_file(&d, "down.qcow2", NULL, &dev, &info);
	expect_open(test, ret, &info);
	KUNIT_EXPECT_EQ(test, info.depth, 2);
	close_dev(dev);
	tpath(&d, "inner/low.qcow2", stored, sizeof(stored));
	q2_chain_file(test, &d, "absdown.qcow2", stored);
	ret = open_file(&d, "absdown.qcow2", NULL, &dev, &info);
	expect_open(test, ret, &info);
	close_dev(dev);

	tpath(&d, "inner/up.qcow2", path, sizeof(path));
	unlink(path);
	tpath(&d, "inner/low.qcow2", path, sizeof(path));
	unlink(path);
	tpath(&d, "inner", path, sizeof(path));
	rmdir(path);
	tdir_drop(&d);
	tdir_drop(&far);
}

/*
 * Review N1 and N10: the folder rule for every format, and a symbolic link
 * inside the folder that points out of it (the open file is checked, not
 * the name)
 */
static void parent_folder_all_formats(struct kunit *test)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	struct tdir d, far;
	char path[1024], to[1024], prel[300];
	const char *farname;
	int ret;

	/* VHDX: "..\<far>\parent.vhdx", the parent only there: refused */
	tdir_make(test, &d);
	tdir_make(test, &far);
	farname = strrchr(far.path, '/') + 1;
	snprintf(prel, sizeof(prel), "..\\%s\\parent.vhdx", farname);
	vx_pair(test, &d, G_DATA_B, prel, NULL, true, NULL);
	tpath(&d, "parent.vhdx", path, sizeof(path));
	tpath(&far, "parent.vhdx", to, sizeof(to));
	KUNIT_ASSERT_EQ(test, rename(path, to), 0);
	ret = open_file(&d, "child.vhdx", NULL, &dev, &info);
	expect_refused(test, "VHDX parent outside the folder", ret, dev, &info);
	KUNIT_EXPECT_NOT_NULL(test, strstr(info.msg, "outside the image's folder"));
	tdir_drop(&d);
	tdir_drop(&far);

	/* qcow2: a link in the folder to an image outside: refused */
	tdir_make(test, &d);
	tdir_make(test, &far);
	q2_chain_file(test, &far, "far.qcow2", NULL);
	tpath(&far, "far.qcow2", to, sizeof(to));
	tpath(&d, "link.qcow2", path, sizeof(path));
	KUNIT_ASSERT_EQ(test, symlink(to, path), 0);
	q2_chain_file(test, &d, "child.qcow2", "link.qcow2");
	ret = open_file(&d, "child.qcow2", NULL, &dev, &info);
	expect_refused(test, "link out of the folder", ret, dev, &info);
	KUNIT_EXPECT_NOT_NULL(test, strstr(info.msg, "parent not found in the image's folder"));
	/* a dangling link gives the same answer: no existence oracle (R6) */
	tpath(&far, "none.qcow2", to, sizeof(to));
	tpath(&d, "gone.qcow2", path, sizeof(path));
	KUNIT_ASSERT_EQ(test, symlink(to, path), 0);
	q2_chain_file(test, &d, "child2.qcow2", "gone.qcow2");
	ret = open_file(&d, "child2.qcow2", NULL, &dev, &info);
	expect_refused(test, "dangling link", ret, dev, &info);
	KUNIT_EXPECT_NOT_NULL(test, strstr(info.msg, "parent not found in the image's folder"));
	/* a link to an image inside the folder: followed */
	q2_chain_file(test, &d, "base.qcow2", NULL);
	tpath(&d, "base.qcow2", to, sizeof(to));
	tpath(&d, "inlink.qcow2", path, sizeof(path));
	KUNIT_ASSERT_EQ(test, symlink(to, path), 0);
	q2_chain_file(test, &d, "child2.qcow2", "inlink.qcow2");
	ret = open_file(&d, "child2.qcow2", NULL, &dev, &info);
	expect_open(test, ret, &info);
	close_dev(dev);

	/*
	 * Review R1: a stored name that is not a regular file (here a FIFO;
	 * a device or terminal the same) is never opened, only looked at
	 * (O_PATH raises no inotify event, an open does)
	 */
	{
		char ev[256];
		int in, wd;

		tpath(&d, "fifo.qcow2", path, sizeof(path));
		KUNIT_ASSERT_EQ(test, mkfifo(path, 0600), 0);
		in = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
		KUNIT_ASSERT_TRUE(test, in >= 0);
		wd = inotify_add_watch(in, path, IN_OPEN);
		KUNIT_ASSERT_TRUE(test, wd >= 0);
		q2_chain_file(test, &d, "child3.qcow2", "fifo.qcow2");
		ret = open_file(&d, "child3.qcow2", NULL, &dev, &info);
		expect_refused(test, "FIFO as parent", ret, dev, &info);
		KUNIT_EXPECT_LT(test, read(in, ev, sizeof(ev)), 0);
		close(in);
	}
	tdir_drop(&d);
	tdir_drop(&far);
}

/* a file of the chain: eight 512-byte clusters, backing @next */
static void q2_chain_file(struct kunit *test, const struct tdir *d,
			  const char *name, const char *next)
{
	struct q2 *q = q2_new(test, 2, 9, 4096, 5, false);

	if (next) {
		q->backing = next;
		q->bfmt = "qcow2";
	} else {
		q2_map(q, NULL, 0, 4, 40);
	}
	q2_put(test, d, name, q);
	q2_free(q);
}

static void q2_chain(struct kunit *test, struct tdir *d, int n)
{
	char name[32], next[32];
	int i;

	for (i = 0; i < n; i++) {
		snprintf(name, sizeof(name), "c%d.qcow2", i);
		snprintf(next, sizeof(next), "c%d.qcow2", i + 1);
		q2_chain_file(test, d, name, i + 1 < n ? next : NULL);
	}
}

static void qcow2_chain_limits(struct kunit *test)
{
	static const int ok[] = { 1, 2, 15, 16 };
	struct refs_img_info info;
	struct refs_dev *dev;
	struct tdir d;
	u8 exp[512];
	char what[48];
	int i, ret;

	pat_fill(exp, 0, 512, 40);
	for (i = 0; i < 4; i++) {
		tdir_make(test, &d);
		q2_chain(test, &d, ok[i]);
		ret = open_file(&d, "c0.qcow2", NULL, &dev, &info);
		snprintf(what, sizeof(what), "chain of %d", ok[i]);
		if (ret)
			printf("        # %s: %s\n", what, info.msg);
		KUNIT_EXPECT_EQ(test, ret, 0);
		if (!ret) {
			KUNIT_EXPECT_EQ(test, info.depth, ok[i]);
			check_range(test, dev, 0, 512, exp);
			close_dev(dev);
		}
		tdir_drop(&d);
	}
	/* one deeper than the limit of 16 */
	tdir_make(test, &d);
	q2_chain(test, &d, 17);
	ret = open_file(&d, "c0.qcow2", NULL, &dev, &info);
	expect_refused(test, "chain of 17", ret, dev, &info);
	tdir_drop(&d);
	tdir_make(test, &d);
	q2_chain(test, &d, 100);
	ret = open_file(&d, "c0.qcow2", NULL, &dev, &info);
	expect_refused(test, "chain of 100", ret, dev, &info);
	tdir_drop(&d);

	/* a file that is its own backing file, and two that are */
	tdir_make(test, &d);
	q2_chain_file(test, &d, "self.qcow2", "self.qcow2");
	ret = open_file(&d, "self.qcow2", NULL, &dev, &info);
	expect_refused(test, "image is its own backing file", ret, dev, &info);
	tdir_drop(&d);
	tdir_make(test, &d);
	q2_chain_file(test, &d, "a.qcow2", "b.qcow2");
	q2_chain_file(test, &d, "b.qcow2", "a.qcow2");
	ret = open_file(&d, "a.qcow2", NULL, &dev, &info);
	expect_refused(test, "loop of two images", ret, dev, &info);
	tdir_drop(&d);
}

/* ---- damaged images: nothing may crash ----------------------------------- */

typedef void (*fixfn)(u8 *buf, size_t len);

/* read what a damaged image still offers, ignoring every error */
static void poke_read(struct refs_dev *dev)
{
	u8 *buf = malloc(64 * KIB);
	u64 off, n, size = dev->size;

	if (!buf || !size)
		goto out;
	if (size <= 16 * MIB) {
		for (off = 0; off < size; off += n) {
			n = size - off < 64 * KIB ? size - off : 64 * KIB;
			refs_dev_read(dev, off, buf, n);
		}
	} else {
		refs_dev_read(dev, 0, buf, 64 * KIB);
		refs_dev_read(dev, size / 2, buf, 64 * KIB);
		refs_dev_read(dev, size - 64 * KIB, buf, 64 * KIB);
		refs_dev_read(dev, size - 1, buf, 1);
	}
out:
	free(buf);
}

/*
 * Change every byte in the given ranges (pairs of start and end) two ways,
 * repair the checksums with @fix, open the image and read what it offers.
 */
static void sweep(struct kunit *test, const u8 *img, size_t len,
		  const u32 *ranges, int nranges, fixfn fix)
{
	struct refs_img_info info;
	struct refs_dev *dev;
	u8 *w = zbuf(test, len);
	u32 pos;
	int r, v;

	memcpy(w, img, len);
	for (r = 0; r < nranges; r++) {
		for (pos = ranges[2 * r]; pos < ranges[2 * r + 1] && pos < len;
		     pos++) {
			u8 old = w[pos];

			for (v = 0; v < 2; v++) {
				w[pos] = v ? old ^ 0x80 : 0xFF;
				if (fix)
					fix(w, len);
				if (!open_mem(w, len, NULL, &dev, &info)) {
					poke_read(dev);
					close_dev(dev);
				}
			}
			w[pos] = old;
		}
	}
	free(w);
}

static void vx_fix_crc_len(u8 *buf, size_t len)
{
	vx_fix_crc(buf);
}

static void vhd_fix_len(u8 *buf, size_t len)
{
	vhd_cksum(buf, 512, 64);
	vhd_cksum(buf + len - 512, 512, 64);
	vhd_cksum(buf + 512, 1024, 36);
}

static void mutation_vhdx(struct kunit *test)
{
	const u32 ranges[] = {
		64 * KIB, 64 * KIB + 80,
		192 * KIB, 192 * KIB + 112,
		MIB, MIB + 192,
		MIB + 64 * KIB, MIB + 64 * KIB + 56,
		2 * MIB, 2 * MIB + 16,
		3 * MIB, 3 * MIB + 112,
		3 * MIB + 4096, 3 * MIB + 4096 + 16,
	};
	struct vhdx *v = vx_with_entry(test, G_LOG, 6 * MIB, 0);

	sweep(test, v->buf, v->size, ranges, 7, vx_fix_crc_len);
	vx_free(v);
	KUNIT_EXPECT_TRUE(test, true);
}

static void mutation_vhd(struct kunit *test)
{
	u8 *model = zbuf(test, 4 * MIB);
	struct vhd *v = vhd_dyn_base(test, model);
	u32 ranges[] = {
		0, 100,
		512, 612,
		VHD_BAT_OFF, VHD_BAT_OFF + 36,
		0, 0,
		0, 0,
	};

	vhd_finish(v);
	ranges[6] = v->first;
	ranges[7] = v->first + 24;
	ranges[8] = v->size - 512;
	ranges[9] = v->size - 412;
	sweep(test, v->buf, v->size, ranges, 5, vhd_fix_len);
	vhd_free(v);
	free(model);
	KUNIT_EXPECT_TRUE(test, true);
}

/* standard and compressed clusters, zero clusters, extended L2 or not */
static struct q2 *q2_mixed(struct kunit *test, bool ext)
{
	u32 cbits = ext ? 14 : 12;
	struct q2 *q = q2_new(test, 3, cbits, 16ULL << cbits, 8, ext);
	size_t cs = q2_cs(q), n;
	u8 *src = zbuf(test, cs), *tmp = zbuf(test, 4 * cs);
	u64 desc;

	pat_fill(q2_cl(q, 4), 0, cs, 1);
	if (ext) {
		q2_l2x(q, 0, 4 * cs | Q2_COPIED, 0x0000FF0FULL | 0x30ULL << 32);
		q2_l2x(q, 1, 0, 0xFFFFFFFFULL << 32);
	} else {
		q2_l2(q, 0, 4 * cs | Q2_COPIED);
		q2_l2(q, 1, 1);
	}
	run_fill(src, cs, 3);
	n = deflate_raw(src, cs, tmp, 4 * cs);
	if (n) {
		memcpy(q->buf + 5 * cs + 100, tmp, n);
		desc = q2_comp_desc(cbits, 5 * cs + 100, n);
		if (ext)
			q2_l2x(q, 2, desc, 0);
		else
			q2_l2(q, 2, desc);
	}
	free(src);
	free(tmp);
	q2_finish(q);
	return q;
}

static void mutation_qcow2(struct kunit *test)
{
	struct q2 *q = q2_mixed(test, false);
	size_t cs = q2_cs(q);
	u32 ranges[] = {
		0, 116,
		0, 0,
		0, 0,
		0, 0,
	};

	ranges[2] = cs;
	ranges[3] = cs + 16;
	ranges[4] = 3 * cs;
	ranges[5] = 3 * cs + 48;
	ranges[6] = 5 * cs + 90;
	ranges[7] = 5 * cs + 190;
	sweep(test, q->buf, q->size, ranges, 4, NULL);
	q2_free(q);

	q = q2_mixed(test, true);
	cs = q2_cs(q);
	ranges[2] = cs;
	ranges[3] = cs + 16;
	ranges[4] = 3 * cs;
	ranges[5] = 3 * cs + 64;
	ranges[6] = 5 * cs + 90;
	ranges[7] = 5 * cs + 190;
	sweep(test, q->buf, q->size, ranges, 4, NULL);
	q2_free(q);
	KUNIT_EXPECT_TRUE(test, true);
}

static struct kunit_case refs_img_test_cases[] = {
	KUNIT_CASE(detect_raw),
	KUNIT_CASE(detect_raw_option),
	KUNIT_CASE(vhdx_dynamic_states),
	KUNIT_CASE(vhdx_chunk_ratio),
	KUNIT_CASE(vhdx_fixed_4k),
	KUNIT_CASE(vhdx_header_choice),
	KUNIT_CASE(vhdx_log_replay),
	KUNIT_CASE(vhdx_log_two_entries),
	KUNIT_CASE(vhdx_log_invalid),
	KUNIT_CASE(vhdx_refusals),
	KUNIT_CASE(vhdx_hostile),
	KUNIT_CASE(vhdx_differencing),
	KUNIT_CASE(vhdx_parent_lookup),
	KUNIT_CASE(vhd_dynamic),
	KUNIT_CASE(vhd_dynamic_2m),
	KUNIT_CASE(vhd_refusals),
	KUNIT_CASE(vhd_differencing),
	KUNIT_CASE(qcow2_v2),
	KUNIT_CASE(qcow2_v3),
	KUNIT_CASE(qcow2_dirty_snapshots),
	KUNIT_CASE(qcow2_deflate),
	KUNIT_CASE(qcow2_deflate_512),
	KUNIT_CASE(qcow2_deflate_16k),
	KUNIT_CASE(qcow2_zstd),
	KUNIT_CASE(qcow2_extended_l2),
	KUNIT_CASE(qcow2_refusals),
	KUNIT_CASE(qcow2_hostile),
	KUNIT_CASE(qcow2_backing_raw),
	KUNIT_CASE(qcow2_backing_extended),
	KUNIT_CASE(qcow2_backing_chain),
	KUNIT_CASE(qcow2_backing_folder),
	KUNIT_CASE(parent_folder_all_formats),
	KUNIT_CASE(qcow2_chain_limits),
	KUNIT_CASE(mutation_vhdx),
	KUNIT_CASE(mutation_vhd),
	KUNIT_CASE(mutation_qcow2),
	{}
};

static struct kunit_suite refs_img_test_suite = {
	.name = "refs_img",
	.test_cases = refs_img_test_cases,
};

kunit_test_suite(refs_img_test_suite);
