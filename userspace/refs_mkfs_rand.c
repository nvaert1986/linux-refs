// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_rand.c - random values and time of mkfs.refs (spec 040 part E,
 * FR-014): getrandom() draws, a seeded generator for tests, the XOR page
 * value, the format time.
 *
 * Choices that are not format facts:
 *  - the draw order is the VBR serial, the 3.14 VBR GUID, the superblock
 *    GUID, the log GUID; all four are drawn on every version, so a seed
 *    gives the same serial and superblock GUID on every version (the value
 *    at +0x04 of the log blocks is no draw: it is the volume signature,
 *    F-LOG-003);
 *  - a superblock GUID whose four words XOR to zero is drawn again (the
 *    per-page value would be zero);
 *  - --seed uses splitmix64 (tests only, no security role); without it the
 *    tool uses getrandom() and fails on a short or failed read, never a
 *    fallback to rand() or the clock;
 *  - --time replaces "now" in every FILETIME mkfs writes.
 */
#include <errno.h>
#include <string.h>
#include <sys/random.h>
#include <time.h>

#include "refs_mkfs.h"
#include "refs_le.h"

#define FILETIME_UNIX	116444736000000000ULL

/**
 * refs_mkfs_rng_init() - set up the random source of a run
 * @r: the source
 * @o: the options: --seed makes it a seeded generator
 */
void refs_mkfs_rng_init(struct refs_mkfs_rng *r, const struct refs_mkfs_opts *o)
{
	memset(r, 0, sizeof(*r));
	if (o->have_seed) {
		r->seeded = true;
		r->state = o->seed;
	}
}

static u64 splitmix(u64 *s)
{
	u64 z = (*s += 0x9E3779B97F4A7C15ULL);

	z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
	z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
	return z ^ (z >> 31);
}

/**
 * refs_mkfs_rng_fill() - draw bytes
 * @r: the source
 * @buf: receives them
 * @len: how many
 *
 * Return: 0, -EIO when the source fails or returns fewer bytes.
 */
int refs_mkfs_rng_fill(struct refs_mkfs_rng *r, void *buf, size_t len)
{
	u8 *p = buf;
	size_t done = 0;

	if (r->seeded) {
		while (done < len) {
			u64 v = splitmix(&r->state);
			size_t k = len - done < 8 ? len - done : 8;

			memcpy(p + done, &v, k);
			done += k;
		}
		return 0;
	}
	if (r->src)
		return r->src(buf, len) == (ssize_t)len ? 0 : -EIO;
	while (done < len) {
		ssize_t n = getrandom(p + done, len - done, 0);

		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			return -EIO;
		done += n;
	}
	return 0;
}

/**
 * refs_mkfs_ids_draw() - the random values of one volume
 * @r: the source
 * @ids: receives them
 *
 * Return: 0 or -EIO.
 */
int refs_mkfs_ids_draw(struct refs_mkfs_rng *r, struct refs_mkfs_ids *ids)
{
	u8 tmp[8];
	int ret, tries;

	memset(ids, 0, sizeof(*ids));
	ret = refs_mkfs_rng_fill(r, tmp, 8);
	if (ret)
		return ret;
	ids->f.serial = refs_le64(tmp);
	ret = refs_mkfs_rng_fill(r, ids->f.vbr_guid, 16);
	if (ret)
		return ret;
	for (tries = 0; tries < 8; tries++) {
		ret = refs_mkfs_rng_fill(r, ids->f.sb_guid, 16);
		if (ret)
			return ret;
		ids->page_value = refs_wformat_page_value(ids->f.sb_guid);
		if (ids->page_value)
			break;
	}
	if (!ids->page_value)
		return -EIO;
	return refs_mkfs_rng_fill(r, ids->log_guid, 16);
}

/**
 * refs_mkfs_filetime() - the format time
 * @o: the options: --time replaces now
 *
 * Return: a FILETIME (100 ns since 1601).
 */
u64 refs_mkfs_filetime(const struct refs_mkfs_opts *o)
{
	if (o->have_time)
		return o->filetime;
	return FILETIME_UNIX + (u64)time(NULL) * 10000000ULL;
}
