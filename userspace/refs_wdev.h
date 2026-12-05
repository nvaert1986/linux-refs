/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wdev.h - the recording and cutting device of the write core tests
 * (spec 030 block G, FR-014). It sits between the core and any writable
 * device, records every write and flush in arrival order, and can cut the
 * stream at any event, which is what a power cut looks like to the core.
 * The events can then be replayed onto a copy of the image before the run,
 * as a prefix, with a seeded subset of the writes since the last flush (a
 * disk cache may lose or reorder those), or with the last write torn at a
 * sector boundary. The crash harness of spec 029 part F uses it unchanged.
 */
#ifndef REFS_WDEV_H
#define REFS_WDEV_H

#include "refs_shim.h"

/* Never cut, never fail */
#define REFS_WDEV_NEVER		0xFFFFFFFFU

/**
 * enum refs_wev_kind - kind of a recorded event
 * @REFS_WEV_WRITE: a write of @len bytes at byte offset @off
 * @REFS_WEV_FLUSH: a cache flush
 */
enum refs_wev_kind {
	REFS_WEV_WRITE,
	REFS_WEV_FLUSH,
};

/**
 * struct refs_wev - one event
 * @kind: write or flush
 * @off: byte offset of a write
 * @len: its length
 * @data_at: offset of its bytes in the data blob
 */
struct refs_wev {
	enum refs_wev_kind kind;
	u64 off;
	size_t len;
	u64 data_at;
};

/**
 * struct refs_wdev - the recording device
 * @dev: the face the core sees; first member
 * @base: the device the events go to; not owned
 * @ev: the events
 * @nev: their number
 * @cap: room in @ev
 * @blob: the bytes of every write, back to back
 * @bloblen: bytes used in @blob
 * @blobcap: room in @blob
 * @cut_at: the event at which the cut happens: events 0 to @cut_at - 1 are
 *	applied, event @cut_at and every later one fails with -EIO and is not
 *	applied (and not recorded)
 * @fail_at: only this event fails with -EIO (it is not applied and not
 *	recorded; later ones work)
 * @count: events seen, applied or not
 */
struct refs_wdev {
	struct refs_dev dev;
	struct refs_dev *base;
	struct refs_wev *ev;
	u32 nev;
	u32 cap;
	u8 *blob;
	u64 bloblen;
	u64 blobcap;
	u32 cut_at;
	u32 fail_at;
	u32 count;
};

int refs_wdev_create(struct refs_dev *base, struct refs_wdev **out);
void refs_wdev_free(struct refs_wdev *w);
void refs_wdev_cut_at(struct refs_wdev *w, u32 k);
void refs_wdev_fail_at(struct refs_wdev *w, u32 k);
u32 refs_wdev_nevents(const struct refs_wdev *w);
const struct refs_wev *refs_wdev_event(const struct refs_wdev *w, u32 i);
const u8 *refs_wdev_data(const struct refs_wdev *w, const struct refs_wev *e);
int refs_wdev_replay(const struct refs_wdev *w, u32 n, u8 *image,
		     size_t len);
int refs_wdev_replay_subset(const struct refs_wdev *w, u32 n, u32 seed,
			    u8 *image, size_t len);
int refs_wdev_replay_torn(const struct refs_wdev *w, u32 n, size_t bytes,
			  u8 *image, size_t len);

#endif /* REFS_WDEV_H */
