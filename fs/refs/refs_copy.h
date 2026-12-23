/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_copy.h - reading a damaged range from the copies of a mirror
 * (spec 056 FR-022 to FR-029).
 *
 * The administrator names read-only views of a mirror's copies (the
 * per-copy views of linux-storage-spaces, its FR-080); the core knows
 * nothing about Storage Spaces (FR-002): a view is any read-only device
 * of the volume's size with the volume's VBR. When a metadata page or
 * integrity data fails to read or to verify, refs_copy_rescue() reads the
 * same range from every view, verifies each with the caller's check,
 * serves the read from the first view that verifies (when every view that
 * verifies holds the same bytes), and reports. It never writes anything.
 */
#ifndef REFS_COPY_H
#define REFS_COPY_H

#include "refs_env.h"

struct refs_dev;

#define REFS_COPIES_MIN		2
#define REFS_COPIES_MAX		3
/* ranges reported per mount, so that each logs once (FR-029) */
#define REFS_COPY_SEEN		64
/* bytes of the VBR compared for the identity check (FR-027) */
#define REFS_COPY_VBR_BYTES	512

/**
 * enum refs_copy_outcome - what one view gave for a range (FR-029)
 * @REFS_COPY_NOT_READ: not tried
 * @REFS_COPY_VERIFIES: read and verified
 * @REFS_COPY_BAD: read, failed the check
 * @REFS_COPY_IOERR: the read failed
 * @REFS_COPY_DIFFERS: verified, but other views that verify hold other
 *	bytes
 */
enum refs_copy_outcome {
	REFS_COPY_NOT_READ,
	REFS_COPY_VERIFIES,
	REFS_COPY_BAD,
	REFS_COPY_IOERR,
	REFS_COPY_DIFFERS,
};

/**
 * struct refs_copies - the views of a mount (FR-025, FR-026)
 * @n: views, 0 (none: no rescue) or 2 or 3
 * @checked: refs_copy_check() passed; set by refs_volume_open(), so that
 *	the reopens after each commit attach the views without checking
 *	them again (a view that fails later gives "device error" in a
 *	rescue, never a failed reopen)
 * @dev: the views, read-only, in copy order (not owned)
 * @name: their paths for the report (not owned)
 * @always_log: log every report line, without the rate limit (refs-info
 *	--check --copy, FR-031)
 * @lock: serialises @served, @unsaved and @seen; NULL where the caller
 *	is single-threaded
 * @unlock: releases @lock
 * @lock_ctx: their argument
 * @served: reads served from a view
 * @unsaved: reads no view saved (both count reads, not ranges)
 * @seen: volume offsets already reported (a ring); an offset is added only
 *	when its line was logged, so a line the rate limit dropped comes
 *	again at the next failed read
 * @n_seen: entries used in @seen
 * @seen_next: next slot of @seen to overwrite
 */
struct refs_copies {
	u32 n;
	bool checked;
	struct refs_dev *dev[REFS_COPIES_MAX];
	const char *name[REFS_COPIES_MAX];
	bool always_log;
	void (*lock)(void *ctx);
	void (*unlock)(void *ctx);
	void *lock_ctx;
	u64 served;
	u64 unsaved;
	u64 seen[REFS_COPY_SEEN];
	u32 n_seen;
	u32 seen_next;
};

/**
 * struct refs_copy_job - one range to rescue
 * @what: what the range is, for the report ("table 0x...: page",
 *	"data in table 0x...")
 * @voff: its volume byte offset (the first cluster for a page)
 * @len: bytes to read from each view
 * @read: reads the range from @dev into @buf (@len bytes)
 * @verify: true when @buf (@len bytes) passes the check of the failed read
 * @ctx: argument of @read and @verify
 */
struct refs_copy_job {
	const char *what;
	u64 voff;
	size_t len;
	int (*read)(void *ctx, struct refs_dev *dev, u8 *buf);
	bool (*verify)(void *ctx, const u8 *buf);
	void *ctx;
};

int refs_copy_rescue(struct refs_copies *c, const struct refs_copy_job *j,
		     u8 *out, enum refs_copy_outcome *outcome);
int refs_copy_check(const struct refs_copies *c, struct refs_dev *main,
		    bool nocsum);
void refs_copy_summary(const struct refs_copies *c);
const char *refs_copy_outcome_name(enum refs_copy_outcome o);

#endif /* REFS_COPY_H */
