// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_undo.c - the undo file of fsck.refs (spec 058 FR-040 to FR-043).
 *
 * Layout, little-endian:
 *   0      header, one block of 4096 bytes: magic, format, number of blocks,
 *          device size, volume serial, CRC-64 of the index, CRC-64 of the
 *          header itself (its own field as zero), number of contents in
 *          between
 *   4096   index: per block 64 bytes: byte offset on the device, CRC-64 of
 *          the old content, CRC-64 of the new content, zero, CRC-32C of
 *          each 512-byte sector of the new content; then in the same form,
 *          with only the offset and the sectors, every content a block has
 *          for a while during the repair; padded with zeros to a whole block
 *   then   the old content of every block, in index order
 *
 * The header is written last, after a flush of everything else, and flushed
 * again: a file with a valid header is whole, and the device is written
 * only after that. The offsets rise, so no block can be in it twice.
 *
 * A repair may be several commits in a row, and a power cut may leave a block
 * half written. So a block belongs to the repair when each of its sectors is
 * the old one, the new one or one from in between.
 *
 * A witness is a block kept although the repair does not change it (boot
 * sector, superblock, checkpoints): it tells that the volume was used since.
 *
 * An undo file is input like any other: every number in it is checked
 * against the file and the device before it is used.
 */
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <sys/stat.h>

#include "refs_crc.h"
#include "refs_fsck.h"
#include "refs_le.h"

#define UNDO_MAGIC		"REFSUNDO"
#define UNDO_FORMAT		1U
#define H_FORMAT		0x08
#define H_COUNT			0x0C
#define H_DEVSIZE		0x10
#define H_SERIAL		0x18
#define H_INDEX_CRC		0x20
#define H_SELF_CRC		0x28
#define H_MIDS			0x30
#define UNDO_ENT		64U
#define UNDO_SECTORS		8U
#define UNDO_SECTOR		(REFS_UNDO_BLK / UNDO_SECTORS)
#define UNDO_MIDS_MAX		0x100000U

struct undo_ent {
	u64 off;
	u64 old_crc;
	u64 new_crc;
	u32 sec[UNDO_SECTORS];
	u8 *old;
};

/* A content a block has for a while: its sectors */
struct undo_mid {
	u64 off;
	u32 sec[UNDO_SECTORS];
};

/**
 * struct refs_undo - the blocks of one repair
 * @dev: the device the old content is read from; NULL after a load
 * @size: its size in bytes
 * @serial: the volume's serial number
 * @limit: the most bytes of old content to keep in memory
 * @e: the blocks, by rising offset
 * @n: their number
 * @cap: room in @e
 * @m: the contents in between, by rising offset
 * @nm: their number
 * @mcap: room in @m
 */
struct refs_undo {
	struct refs_dev *dev;
	u64 size;
	u64 serial;
	u64 limit;
	struct undo_ent *e;
	u32 n;
	u32 cap;
	struct undo_mid *m;
	u32 nm;
	u32 mcap;
};

/**
 * refs_undo_new() - start an undo file in memory
 * @dev: the device before the repair
 * @serial: the volume's serial number
 * @limit: the most bytes of old content (memory)
 * @out: result, refs_undo_free()
 *
 * Return: 0, -EINVAL or -ENOMEM.
 */
int refs_undo_new(struct refs_dev *dev, u64 serial, u64 limit,
		  struct refs_undo **out)
{
	struct refs_undo *u;

	if (!dev || !out || dev->size < REFS_UNDO_BLK)
		return -EINVAL;
	u = calloc(1, sizeof(*u));
	if (!u)
		return -ENOMEM;
	u->dev = dev;
	u->size = dev->size;
	u->serial = serial;
	u->limit = limit;
	*out = u;
	return 0;
}

/**
 * refs_undo_free() - free an undo file in memory
 * @u: may be NULL
 */
void refs_undo_free(struct refs_undo *u)
{
	u32 i;

	if (!u)
		return;
	for (i = 0; i < u->n; i++)
		free(u->e[i].old);
	free(u->e);
	free(u->m);
	free(u);
}

/**
 * refs_undo_blocks() - number of blocks
 * @u: the undo file
 *
 * Return: the number, witnesses included.
 */
u32 refs_undo_blocks(const struct refs_undo *u)
{
	return u->n;
}

/**
 * refs_undo_serial() - the volume an undo file belongs to
 * @u: the undo file
 *
 * Return: the serial number given to refs_undo_new().
 */
u64 refs_undo_serial(const struct refs_undo *u)
{
	return u->serial;
}

/* The first entry at or after @off */
static u32 find(const struct refs_undo *u, u64 off)
{
	u32 lo = 0, hi = u->n;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (u->e[mid].off < off)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

static void sectors(const u8 *data, u32 *sec)
{
	u32 i;

	for (i = 0; i < UNDO_SECTORS; i++)
		sec[i] = refs_crc32c(data + i * UNDO_SECTOR, UNDO_SECTOR);
}

static int grow(struct refs_undo *u)
{
	u32 cap = u->cap ? 2 * u->cap : 64;
	struct undo_ent *e;

	if (u->n < u->cap)
		return 0;
	if (cap <= u->cap)
		return -EFBIG;
	e = realloc(u->e, cap * sizeof(*e));
	if (!e)
		return -ENOMEM;
	u->e = e;
	u->cap = cap;
	return 0;
}

/**
 * refs_undo_add() - keep the old content of one block
 * @u: the undo file, from refs_undo_new()
 * @off: byte offset, a multiple of REFS_UNDO_BLK
 * @data: the new content
 * @witness: keep it also when the repair does not change it
 *
 * Return: 0, -EINVAL, -EEXIST for a block added before, -EFBIG past the
 * limit, -ENOMEM or the error of the read.
 */
int refs_undo_add(struct refs_undo *u, u64 off, const u8 *data, bool witness)
{
	struct undo_ent n = { .off = off };
	int ret;
	u32 i;

	if (!u->dev || !data || off % REFS_UNDO_BLK ||
	    off > u->size - REFS_UNDO_BLK)
		return -EINVAL;
	i = find(u, off);
	if (i < u->n && u->e[i].off == off)
		return -EEXIST;
	n.old = malloc(REFS_UNDO_BLK);
	if (!n.old)
		return -ENOMEM;
	ret = refs_dev_read(u->dev, off, n.old, REFS_UNDO_BLK);
	if (ret)
		goto fail;
	if (!witness && !memcmp(n.old, data, REFS_UNDO_BLK)) {
		free(n.old);
		return 0;
	}
	ret = -EFBIG;
	if (((u64)u->n + 1) * REFS_UNDO_BLK > u->limit)
		goto fail;
	ret = grow(u);
	if (ret)
		goto fail;
	n.old_crc = refs_crc64_nvme(n.old, REFS_UNDO_BLK);
	n.new_crc = refs_crc64_nvme(data, REFS_UNDO_BLK);
	sectors(data, n.sec);
	memmove(&u->e[i + 1], &u->e[i], (u->n - i) * sizeof(*u->e));
	u->e[i] = n;
	u->n++;
	return 0;
fail:
	free(n.old);
	return ret;
}

/* The first content in between at or after @off */
static u32 find_mid(const struct refs_undo *u, u64 off)
{
	u32 lo = 0, hi = u->nm;

	while (lo < hi) {
		u32 mid = lo + (hi - lo) / 2;

		if (u->m[mid].off < off)
			lo = mid + 1;
		else
			hi = mid;
	}
	return lo;
}

/**
 * refs_undo_add_mid() - keep a content a block has during the repair
 * @u: the undo file, from refs_undo_new()
 * @off: byte offset, a multiple of REFS_UNDO_BLK
 * @data: the content
 *
 * Return: 0, -EINVAL, -EFBIG for too many or -ENOMEM.
 */
int refs_undo_add_mid(struct refs_undo *u, u64 off, const u8 *data)
{
	struct undo_mid *m;
	u32 i;

	if (!u->dev || !data || off % REFS_UNDO_BLK ||
	    off > u->size - REFS_UNDO_BLK)
		return -EINVAL;
	if (u->nm == UNDO_MIDS_MAX)
		return -EFBIG;
	if (u->nm == u->mcap) {
		u32 cap = u->mcap ? 2 * u->mcap : 64;

		m = realloc(u->m, cap * sizeof(*m));
		if (!m)
			return -ENOMEM;
		u->m = m;
		u->mcap = cap;
	}
	i = find_mid(u, off);
	memmove(&u->m[i + 1], &u->m[i], (u->nm - i) * sizeof(*u->m));
	u->m[i].off = off;
	sectors(data, u->m[i].sec);
	u->nm++;
	return 0;
}

static int write_all(int fd, u64 off, const u8 *p, size_t len)
{
	while (len) {
		ssize_t k = pwrite(fd, p, len, off);

		if (k < 0 && errno == EINTR)
			continue;
		if (k <= 0)
			return k ? -errno : -EIO;
		p += k;
		off += k;
		len -= k;
	}
	return 0;
}

static int read_all(int fd, u64 off, u8 *p, size_t len)
{
	while (len) {
		ssize_t k = pread(fd, p, len, off);

		if (k < 0 && errno == EINTR)
			continue;
		if (k < 0)
			return -errno;
		if (!k)
			return -EBADMSG;	/* shorter than it says */
		p += k;
		off += k;
		len -= k;
	}
	return 0;
}

static size_t index_len(const struct refs_undo *u, u32 n)
{
	size_t len = ((size_t)n + u->nm) * UNDO_ENT;

	return (len + REFS_UNDO_BLK - 1) / REFS_UNDO_BLK * REFS_UNDO_BLK;
}

/**
 * refs_undo_save() - write the undo file and flush it
 * @u: the undo file
 * @fd: a new, empty file
 *
 * Return: 0 once everything is on stable storage; before that nothing may
 * be written to the volume. -EINVAL for an empty undo file, else the error
 * of the write or the flush.
 */
int refs_undo_save(struct refs_undo *u, int fd)
{
	u64 at = REFS_UNDO_BLK + index_len(u, u->n);
	u8 head[REFS_UNDO_BLK] = {};
	u8 *idx;
	int ret;
	u32 i, k;

	if (!u->n)
		return -EINVAL;
	idx = calloc(1, index_len(u, u->n));
	if (!idx)
		return -ENOMEM;
	for (i = 0; i < u->n; i++) {
		u8 *r = idx + (size_t)i * UNDO_ENT;

		refs_put_le64(r, u->e[i].off);
		refs_put_le64(r + 8, u->e[i].old_crc);
		refs_put_le64(r + 16, u->e[i].new_crc);
		for (k = 0; k < UNDO_SECTORS; k++)
			refs_put_le32(r + 32 + 4 * k, u->e[i].sec[k]);
	}
	for (i = 0; i < u->nm; i++) {
		u8 *r = idx + ((size_t)u->n + i) * UNDO_ENT;

		refs_put_le64(r, u->m[i].off);
		for (k = 0; k < UNDO_SECTORS; k++)
			refs_put_le32(r + 32 + 4 * k, u->m[i].sec[k]);
	}
	ret = write_all(fd, REFS_UNDO_BLK, idx, index_len(u, u->n));
	for (i = 0; !ret && i < u->n; i++)
		ret = write_all(fd, at + (u64)i * REFS_UNDO_BLK, u->e[i].old,
				REFS_UNDO_BLK);
	if (!ret && fsync(fd))
		ret = -errno;
	if (ret)
		goto out;
	memcpy(head, UNDO_MAGIC, 8);
	refs_put_le32(head + H_FORMAT, UNDO_FORMAT);
	refs_put_le32(head + H_COUNT, u->n);
	refs_put_le64(head + H_DEVSIZE, u->size);
	refs_put_le64(head + H_SERIAL, u->serial);
	refs_put_le32(head + H_MIDS, u->nm);
	refs_put_le64(head + H_INDEX_CRC, refs_crc64_nvme(idx, index_len(u, u->n)));
	refs_put_le64(head + H_SELF_CRC, refs_crc64_nvme(head, sizeof(head)));
	ret = write_all(fd, 0, head, sizeof(head));
	if (!ret && fsync(fd))
		ret = -errno;
out:
	free(idx);
	return ret;
}

static int load_head(int fd, u64 limit, struct refs_undo *u, u64 *index_crc)
{
	u8 head[REFS_UNDO_BLK];
	struct stat st;
	u64 crc;
	int ret;

	if (fstat(fd, &st))
		return -errno;
	ret = read_all(fd, 0, head, sizeof(head));
	if (ret)
		return ret;
	if (memcmp(head, UNDO_MAGIC, 8))
		return -EBADMSG;
	crc = refs_le64(head + H_SELF_CRC);
	refs_put_le64(head + H_SELF_CRC, 0);
	if (crc != refs_crc64_nvme(head, sizeof(head)))
		return -EBADMSG;
	if (refs_le32(head + H_FORMAT) != UNDO_FORMAT)
		return -EOPNOTSUPP;
	u->cap = refs_le32(head + H_COUNT);
	u->size = refs_le64(head + H_DEVSIZE);
	u->serial = refs_le64(head + H_SERIAL);
	*index_crc = refs_le64(head + H_INDEX_CRC);
	u->nm = refs_le32(head + H_MIDS);
	if (!u->cap || u->size < REFS_UNDO_BLK)
		return -EBADMSG;
	if ((u64)u->cap * REFS_UNDO_BLK > limit || u->nm > UNDO_MIDS_MAX)
		return -EFBIG;
	if (st.st_size < 0 || (u64)st.st_size != REFS_UNDO_BLK +
	    index_len(u, u->cap) + (u64)u->cap * REFS_UNDO_BLK)
		return -EBADMSG;
	return 0;
}

/**
 * refs_undo_load() - read an undo file and check all of it
 * @fd: the file
 * @limit: the most bytes of old content to accept
 * @out: result, refs_undo_free()
 *
 * Return: 0, -EBADMSG for a file that is not whole, damaged or no undo
 * file, -EOPNOTSUPP for a newer format, -EFBIG past @limit, -ENOMEM or the
 * error of the read.
 */
int refs_undo_load(int fd, u64 limit, struct refs_undo **out)
{
	struct refs_undo *u = calloc(1, sizeof(*u));
	u8 *idx = NULL;
	u64 crc, at;
	u32 i, k, n;
	int ret;

	if (!u)
		return -ENOMEM;
	ret = load_head(fd, limit, u, &crc);
	if (ret)
		goto fail;
	n = u->cap;
	at = REFS_UNDO_BLK + index_len(u, n);
	ret = -ENOMEM;
	idx = malloc(index_len(u, n));
	u->e = calloc(n, sizeof(*u->e));
	u->m = calloc((size_t)u->nm + 1, sizeof(*u->m));
	if (!idx || !u->e || !u->m)
		goto fail;
	ret = read_all(fd, REFS_UNDO_BLK, idx, index_len(u, n));
	if (!ret && crc != refs_crc64_nvme(idx, index_len(u, n)))
		ret = -EBADMSG;
	for (i = 0; !ret && i < n; i++) {
		const u8 *r = idx + (size_t)i * UNDO_ENT;
		struct undo_ent *e = &u->e[i];

		e->off = refs_le64(r);
		e->old_crc = refs_le64(r + 8);
		e->new_crc = refs_le64(r + 16);
		for (k = 0; k < UNDO_SECTORS; k++)
			e->sec[k] = refs_le32(r + 32 + 4 * k);
		if (e->off % REFS_UNDO_BLK || e->off > u->size - REFS_UNDO_BLK ||
		    (i && e->off <= u->e[i - 1].off)) {
			ret = -EBADMSG;
			break;
		}
		e->old = malloc(REFS_UNDO_BLK);
		if (!e->old) {
			ret = -ENOMEM;
			break;
		}
		u->n = i + 1;
		ret = read_all(fd, at + (u64)i * REFS_UNDO_BLK, e->old,
			       REFS_UNDO_BLK);
		if (!ret && e->old_crc != refs_crc64_nvme(e->old, REFS_UNDO_BLK))
			ret = -EBADMSG;
	}
	for (i = 0; !ret && i < u->nm; i++) {
		const u8 *r = idx + ((size_t)n + i) * UNDO_ENT;

		u->m[i].off = refs_le64(r);
		for (k = 0; k < UNDO_SECTORS; k++)
			u->m[i].sec[k] = refs_le32(r + 32 + 4 * k);
		if (i && u->m[i].off < u->m[i - 1].off)
			ret = -EBADMSG;
	}
	if (ret)
		goto fail;
	free(idx);
	*out = u;
	return 0;
fail:
	free(idx);
	refs_undo_free(u);
	return ret;
}

/* Each sector of @buf is one this block has before, during or after */
static bool part_of(const struct refs_undo *u, const struct undo_ent *e,
		    const u8 *buf)
{
	u32 first = find_mid(u, e->off);
	u32 sec[UNDO_SECTORS];
	u32 i, k;

	sectors(buf, sec);
	for (k = 0; k < UNDO_SECTORS; k++) {
		u32 at = k * UNDO_SECTOR;

		if (sec[k] == e->sec[k] ||
		    !memcmp(buf + at, e->old + at, UNDO_SECTOR))
			continue;
		for (i = first; i < u->nm && u->m[i].off == e->off; i++)
			if (u->m[i].sec[k] == sec[k])
				break;
		if (i == u->nm || u->m[i].off != e->off)
			return false;
	}
	return true;
}

/**
 * refs_undo_state() - compare the device with the undo file
 * @u: the undo file
 * @dev: the device
 * @st: result
 * @bad: with REFS_UNDO_OTHER the first block that holds something else
 *	(or the device size when that differs); may be NULL
 *
 * Return: 0 or the error of a read.
 */
int refs_undo_state(const struct refs_undo *u, struct refs_dev *dev,
		    enum refs_undo_state *st, u64 *bad)
{
	bool is_old = true, is_new = true;
	u8 buf[REFS_UNDO_BLK];
	u32 i;

	*st = REFS_UNDO_OTHER;
	if (dev->size != u->size) {
		if (bad)
			*bad = dev->size;
		return 0;
	}
	for (i = 0; i < u->n; i++) {
		const struct undo_ent *e = &u->e[i];
		int ret = refs_dev_read(dev, e->off, buf, sizeof(buf));
		bool o, n;
		u64 crc;

		if (ret)
			return ret;
		crc = refs_crc64_nvme(buf, sizeof(buf));
		o = crc == e->old_crc && !memcmp(buf, e->old, sizeof(buf));
		n = crc == e->new_crc;
		if (!o && !n && !part_of(u, e, buf)) {
			if (bad)
				*bad = e->off;
			return 0;
		}
		is_old &= o;
		is_new &= n;
	}
	*st = is_old ? REFS_UNDO_NONE : is_new ? REFS_UNDO_DONE : REFS_UNDO_PART;
	return 0;
}

/**
 * refs_undo_apply() - put the old content back and flush
 * @u: the undo file
 * @dev: the device, writable
 *
 * It checks first and writes nothing on a volume that was used since. It
 * may be stopped at any point and run again.
 *
 * Return: 0, -ESTALE when refs_undo_state() says REFS_UNDO_OTHER, or the
 * error of a read, write or flush.
 */
int refs_undo_apply(const struct refs_undo *u, struct refs_dev *dev)
{
	enum refs_undo_state st;
	int ret;
	u32 i;

	ret = refs_undo_state(u, dev, &st, NULL);
	if (ret)
		return ret;
	if (st == REFS_UNDO_OTHER)
		return -ESTALE;
	if (st == REFS_UNDO_NONE)
		return 0;
	for (i = 0; i < u->n; i++) {
		if (u->e[i].old_crc == u->e[i].new_crc)
			continue;	/* a witness */
		ret = refs_dev_write(dev, u->e[i].off, u->e[i].old,
				     REFS_UNDO_BLK);
		if (ret)
			return ret;
	}
	return refs_dev_flush(dev);
}
