// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wdev.c - the recording and cutting device (spec 030 T032, T033;
 * see refs_wdev.h). Userspace only.
 *
 * Writer choices, not format facts (test tooling, no format fact involved):
 *  - the subset replay applies each write since the last flush with
 *    probability 1/2 from a seeded generator and keeps the order of the
 *    applied ones; writes before the last flush are always applied (a
 *    flush makes them durable);
 *  - a torn write is a prefix of its bytes.
 */
#include <stdlib.h>
#include <string.h>

#include "refs_wdev.h"

static int wdev_grow(struct refs_wdev *w, size_t len)
{
	u64 need;

	if (w->nev == w->cap) {
		u32 ncap = w->cap ? w->cap * 2 : 64;
		struct refs_wev *n;
		size_t bytes;

		if (ncap < w->cap ||
		    check_mul_overflow((size_t)ncap, sizeof(*n), &bytes))
			return -ENOMEM;
		n = realloc(w->ev, bytes);
		if (!n)
			return -ENOMEM;
		w->ev = n;
		w->cap = ncap;
	}
	if (check_add_overflow(w->bloblen, (u64)len, &need) || need > SIZE_MAX)
		return -ENOMEM;
	if (need > w->blobcap) {
		u64 ncap = w->blobcap ? w->blobcap : 1 << 16;
		u8 *n;

		while (ncap < need) {
			if (ncap > U64_MAX / 2)
				return -ENOMEM;
			ncap *= 2;
		}
		if (ncap > SIZE_MAX)
			ncap = need;
		n = realloc(w->blob, ncap);
		if (!n)
			return -ENOMEM;
		w->blob = n;
		w->blobcap = ncap;
	}
	return 0;
}

/* Does the event at this count fail (the cut, or the single failure) */
static bool wdev_dead(struct refs_wdev *w)
{
	u32 k = w->count++;

	return k >= w->cut_at || k == w->fail_at;
}

static int wdev_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	struct refs_wdev *w = (struct refs_wdev *)dev;

	return refs_dev_read(w->base, off, buf, len);
}

static int wdev_write(struct refs_dev *dev, u64 off, const void *buf,
		      size_t len)
{
	struct refs_wdev *w = (struct refs_wdev *)dev;
	int ret;

	if (wdev_dead(w))
		return -EIO;
	ret = wdev_grow(w, len);
	if (ret)
		return ret;
	ret = refs_dev_write(w->base, off, buf, len);
	if (ret)
		return ret;
	w->ev[w->nev].kind = REFS_WEV_WRITE;
	w->ev[w->nev].off = off;
	w->ev[w->nev].len = len;
	w->ev[w->nev].data_at = w->bloblen;
	memcpy(w->blob + w->bloblen, buf, len);
	w->bloblen += len;
	w->nev++;
	return 0;
}

static int wdev_flush(struct refs_dev *dev)
{
	struct refs_wdev *w = (struct refs_wdev *)dev;
	int ret;

	if (wdev_dead(w))
		return -EIO;
	ret = wdev_grow(w, 0);
	if (ret)
		return ret;
	ret = refs_dev_flush(w->base);
	if (ret)
		return ret;
	memset(&w->ev[w->nev], 0, sizeof(w->ev[0]));
	w->ev[w->nev].kind = REFS_WEV_FLUSH;
	w->nev++;
	return 0;
}

static void wdev_release(struct refs_dev *dev)
{
	/* the owner frees it with refs_wdev_free(); the base is not ours */
}

static const struct refs_dev_ops wdev_ops = {
	.read = wdev_read,
	.write = wdev_write,
	.flush = wdev_flush,
	.release = wdev_release,
};

/**
 * refs_wdev_create() - wrap a writable device
 * @base: the device the events go to; must outlive the wrapper
 * @out: the wrapper; its @dev member is what the core is given; free with
 *	refs_wdev_free()
 *
 * Return: 0, -EROFS when @base is not writable, -ENOMEM.
 */
int refs_wdev_create(struct refs_dev *base, struct refs_wdev **out)
{
	struct refs_wdev *w;

	if (!base || !out)
		return -EINVAL;
	if (!base->writable)
		return -EROFS;
	w = calloc(1, sizeof(*w));
	if (!w)
		return -ENOMEM;
	w->dev.ops = &wdev_ops;
	w->dev.size = base->size;
	w->dev.writable = true;
	w->base = base;
	w->cut_at = REFS_WDEV_NEVER;
	w->fail_at = REFS_WDEV_NEVER;
	*out = w;
	return 0;
}

/**
 * refs_wdev_free() - free a wrapper and its record
 * @w: the wrapper, or NULL
 */
void refs_wdev_free(struct refs_wdev *w)
{
	if (!w)
		return;
	free(w->ev);
	free(w->blob);
	free(w);
}

/**
 * refs_wdev_cut_at() - cut the stream at an event
 * @w: the wrapper
 * @k: events 0 to @k - 1 are applied; event @k and all later fail with -EIO
 */
void refs_wdev_cut_at(struct refs_wdev *w, u32 k)
{
	w->cut_at = k;
}

/**
 * refs_wdev_fail_at() - make one event fail
 * @w: the wrapper
 * @k: the event; it returns -EIO and is not applied, later ones work
 */
void refs_wdev_fail_at(struct refs_wdev *w, u32 k)
{
	w->fail_at = k;
}

/**
 * refs_wdev_nevents() - events recorded so far
 * @w: the wrapper
 *
 * Return: the number of applied events (writes and flushes).
 */
u32 refs_wdev_nevents(const struct refs_wdev *w)
{
	return w->nev;
}

/**
 * refs_wdev_event() - one recorded event
 * @w: the wrapper
 * @i: its index
 *
 * Return: the event, or NULL beyond the record.
 */
const struct refs_wev *refs_wdev_event(const struct refs_wdev *w, u32 i)
{
	return i < w->nev ? &w->ev[i] : NULL;
}

/**
 * refs_wdev_data() - the bytes of a recorded write
 * @w: the wrapper
 * @e: an event of the record
 *
 * Return: the bytes, @e->len of them.
 */
const u8 *refs_wdev_data(const struct refs_wdev *w, const struct refs_wev *e)
{
	return w->blob + e->data_at;
}

static int apply(const struct refs_wdev *w, const struct refs_wev *e,
		 size_t bytes, u8 *image, size_t len)
{
	u64 end;

	if (check_add_overflow(e->off, (u64)e->len, &end) || end > len ||
	    bytes > e->len)
		return -ERANGE;
	memcpy(image + e->off, w->blob + e->data_at, bytes);
	return 0;
}

/**
 * refs_wdev_replay() - the first events applied to an image
 * @w: the wrapper with its record
 * @n: how many events (at most the record)
 * @image: a copy of the image as it was before the run
 * @len: its length
 *
 * Return: 0, -ERANGE for an event outside @image or @n beyond the record.
 */
int refs_wdev_replay(const struct refs_wdev *w, u32 n, u8 *image, size_t len)
{
	u32 i;
	int ret;

	if (n > w->nev)
		return -ERANGE;
	for (i = 0; i < n; i++) {
		if (w->ev[i].kind != REFS_WEV_WRITE)
			continue;
		ret = apply(w, &w->ev[i], w->ev[i].len, image, len);
		if (ret)
			return ret;
	}
	return 0;
}

/* xorshift32: a seeded generator, the same sequence on every run */
static u32 next_rand(u32 *s)
{
	u32 x = *s ? *s : 0x9E3779B9U;

	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	*s = x;
	return x;
}

/**
 * refs_wdev_replay_subset() - the first events with a lossy disk cache
 * @w: the wrapper with its record
 * @n: how many events
 * @seed: seed of the choice
 * @image: a copy of the image as it was before the run
 * @len: its length
 *
 * Writes before the last flush among the first @n events are applied; each
 * write after it is applied or lost by a seeded coin, in order: the state
 * a power cut can leave while a flush is pending (F-WR-040 rule 1).
 *
 * Return: 0, -ERANGE.
 */
int refs_wdev_replay_subset(const struct refs_wdev *w, u32 n, u32 seed,
			    u8 *image, size_t len)
{
	u32 i, last = 0, s = seed;
	int ret;

	if (n > w->nev)
		return -ERANGE;
	for (i = 0; i < n; i++)
		if (w->ev[i].kind == REFS_WEV_FLUSH)
			last = i + 1;
	for (i = 0; i < n; i++) {
		if (w->ev[i].kind != REFS_WEV_WRITE)
			continue;
		if (i >= last && (next_rand(&s) & 1))
			continue;
		ret = apply(w, &w->ev[i], w->ev[i].len, image, len);
		if (ret)
			return ret;
	}
	return 0;
}

/**
 * refs_wdev_replay_torn() - the first events, then a torn write
 * @w: the wrapper with its record
 * @n: events applied in full; event @n is the one that is torn
 * @bytes: how many bytes of event @n reach the disk
 * @image: a copy of the image as it was before the run
 * @len: its length
 *
 * Return: 0, -ERANGE, -EINVAL when event @n is not a write.
 */
int refs_wdev_replay_torn(const struct refs_wdev *w, u32 n, size_t bytes,
			  u8 *image, size_t len)
{
	int ret = refs_wdev_replay(w, n, image, len);

	if (ret)
		return ret;
	if (n >= w->nev || w->ev[n].kind != REFS_WEV_WRITE)
		return -EINVAL;
	return apply(w, &w->ev[n], bytes, image, len);
}
