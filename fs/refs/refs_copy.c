// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_copy.c - reading a damaged range from the copies of a mirror
 * (spec 056 FR-022 to FR-029). See refs_copy.h.
 */
#include "refs_copy.h"
#include "refs_shim.h"

/**
 * refs_copy_outcome_name() - the report's word for an outcome (FR-029)
 * @o: the outcome
 *
 * Return: a static string.
 */
const char *refs_copy_outcome_name(enum refs_copy_outcome o)
{
	switch (o) {
	case REFS_COPY_VERIFIES:
		return "verifies";
	case REFS_COPY_BAD:
		return "bad checksum";
	case REFS_COPY_IOERR:
		return "device error";
	case REFS_COPY_DIFFERS:
		return "verifies but differs";
	default:
		return "not read";
	}
}

static void copies_lock(struct refs_copies *c)
{
	if (c->lock)
		c->lock(c->lock_ctx);
}

static void copies_unlock(struct refs_copies *c)
{
	if (c->unlock)
		c->unlock(c->lock_ctx);
}

/* @voff was reported in this mount; under the lock */
static bool seen_has(const struct refs_copies *c, u64 voff)
{
	u32 i;

	for (i = 0; i < c->n_seen; i++)
		if (c->seen[i] == voff)
			return true;
	return false;
}

/* @voff is reported from now on; under the lock */
static void seen_add(struct refs_copies *c, u64 voff)
{
	if (seen_has(c, voff))
		return;
	c->seen[c->seen_next] = voff;
	c->seen_next = (c->seen_next + 1) % REFS_COPY_SEEN;
	if (c->n_seen < REFS_COPY_SEEN)
		c->n_seen++;
}

#define REPORT_LEN	512

/*
 * The report line of FR-029: per view its outcome, then which view
 * served the read. Built off the stack. True when the line was logged.
 */
static bool report(const struct refs_copies *c, const struct refs_copy_job *j,
		   const enum refs_copy_outcome *o, int used, bool differ)
{
	enum refs_log_level level = used >= 0 ? REFS_LOG_WARN : REFS_LOG_ERR;
	char *line = refs_alloc(REPORT_LEN);
	size_t at;
	bool done;
	u32 i;
	int k;

	if (!line)
		return false;
	k = snprintf(line, REPORT_LEN, "%s at volume offset %llu (%zu bytes):",
		     j->what, (unsigned long long)j->voff, j->len);
	at = k > 0 && k < REPORT_LEN ? (size_t)k : 0;
	for (i = 0; i < c->n && at < REPORT_LEN; i++) {
		k = snprintf(line + at, REPORT_LEN - at, "%s copy %u (%s) %s",
			     i ? "," : "", i, c->name[i] ? c->name[i] : "?",
			     refs_copy_outcome_name(o[i]));
		if (k < 0)
			break;
		at += (size_t)k;
	}
	if (at >= REPORT_LEN)
		at = REPORT_LEN - 1;
	if (used >= 0)
		snprintf(line + at, REPORT_LEN - at,
			 "; served from copy %d, nothing repaired", used);
	else if (differ)
		snprintf(line + at, REPORT_LEN - at,
			 "; copies that verify differ, none used");
	else
		snprintf(line + at, REPORT_LEN - at, "; no copy verifies");
	if (c->always_log) {
		refs_log(level, "%s", line);
		done = true;
	} else {
		done = refs_log_ratelimited(level, "%s", line);
	}
	refs_free(line);
	return done;
}

/**
 * refs_copy_rescue() - serve a failed read from a view that verifies
 * @c: the views of the mount, or NULL
 * @j: the range, how to read it from a view and how to check it
 * @out: @j->len bytes, filled only on success
 * @outcome: per view the outcome (REFS_COPIES_MAX entries), or NULL
 *
 * Every view is read and checked, also after one verified, so that the
 * report is complete (FR-023). The read is served from the first view
 * that verifies when every view that verifies holds the same bytes. The
 * views' bytes go only into buffers of this function and @out; nothing
 * is written to any device (FR-028). One report line per range per mount
 * (FR-029), or one per read with @c->always_log.
 *
 * Return: 0 when @out holds verified bytes; -ENODEV when there are no
 * views (the caller keeps its own error); -EIO when no view verifies or
 * the views that verify differ; -ENOMEM.
 */
int refs_copy_rescue(struct refs_copies *c, const struct refs_copy_job *j,
		     u8 *out, enum refs_copy_outcome *outcome)
{
	enum refs_copy_outcome o[REFS_COPIES_MAX] = { REFS_COPY_NOT_READ };
	int first = -1, used = -1;
	bool differ = false, log;
	u8 *buf;
	u32 i;

	if (!c || c->n < REFS_COPIES_MIN || c->n > REFS_COPIES_MAX)
		return -ENODEV;
	if (!j || !j->len || !j->read || !j->verify || !out ||
	    j->len > SIZE_MAX / REFS_COPIES_MAX)
		return -EINVAL;
	buf = refs_alloc(j->len * c->n);
	if (!buf)
		return -ENOMEM;
	for (i = 0; i < c->n; i++) {
		u8 *b = buf + (size_t)i * j->len;

		if (!c->dev[i] || j->read(j->ctx, c->dev[i], b)) {
			o[i] = REFS_COPY_IOERR;
			continue;
		}
		o[i] = j->verify(j->ctx, b) ? REFS_COPY_VERIFIES : REFS_COPY_BAD;
		if (o[i] != REFS_COPY_VERIFIES)
			continue;
		if (first < 0)
			first = (int)i;
		else if (memcmp(buf + (size_t)first * j->len, b, j->len))
			differ = true;
	}
	if (first >= 0 && differ) {
		/* two verifying views with other bytes: trust neither */
		for (i = 0; i < c->n; i++)
			if (o[i] == REFS_COPY_VERIFIES)
				o[i] = REFS_COPY_DIFFERS;
	} else if (first >= 0) {
		used = first;
		memcpy(out, buf + (size_t)first * j->len, j->len);
	}
	refs_free(buf);
	copies_lock(c);
	if (used >= 0)
		c->served++;
	else
		c->unsaved++;
	log = c->always_log || !seen_has(c, j->voff);
	copies_unlock(c);
	if (log && report(c, j, o, used, differ)) {
		copies_lock(c);
		seen_add(c, j->voff);
		copies_unlock(c);
	}
	if (outcome)
		memcpy(outcome, o, sizeof(o));
	return used >= 0 ? 0 : -EIO;
}

/**
 * refs_copy_check() - the mount checks of FR-027 the core can make
 * @c: the views named, or NULL
 * @main: the mounted device
 * @nocsum: checksums are not compared on this mount
 *
 * The driver checks what only it can see (the same device named twice or
 * the mounted device itself, writable views, logical block sizes); this
 * checks the count, the sizes, the VBR bytes and @nocsum. Each failure is
 * logged naming the view.
 *
 * Return: 0, or -EINVAL; -ENOMEM; a device error reading a VBR.
 */
int refs_copy_check(const struct refs_copies *c, struct refs_dev *main,
		    bool nocsum)
{
	u8 *a, *b;
	u32 i;
	int ret = 0;

	if (!c || !c->n)
		return 0;
	if (c->n < REFS_COPIES_MIN || c->n > REFS_COPIES_MAX) {
		refs_err("copy=: %u views given, a mirror has 2 or 3 copies",
			 c->n);
		return -EINVAL;
	}
	if (nocsum) {
		refs_err("copy=: refused with nocsum (no checksum to choose a copy by)");
		return -EINVAL;
	}
	if (!main || main->size < REFS_COPY_VBR_BYTES)
		return -EINVAL;
	a = refs_alloc(2 * REFS_COPY_VBR_BYTES);
	if (!a)
		return -ENOMEM;
	b = a + REFS_COPY_VBR_BYTES;
	ret = refs_dev_read(main, 0, a, REFS_COPY_VBR_BYTES);
	for (i = 0; !ret && i < c->n; i++) {
		const char *name = c->name[i] ? c->name[i] : "?";

		if (!c->dev[i] || c->dev[i] == main) {
			refs_err("copy=%s: not a view of its own", name);
			ret = -EINVAL;
		} else if (c->dev[i]->size != main->size) {
			refs_err("copy=%s: %llu bytes, the volume device has %llu",
				 name, (unsigned long long)c->dev[i]->size,
				 (unsigned long long)main->size);
			ret = -EINVAL;
		} else if (refs_dev_read(c->dev[i], 0, b, REFS_COPY_VBR_BYTES)) {
			refs_err("copy=%s: its VBR cannot be read", name);
			ret = -EINVAL;
		} else if (memcmp(a, b, REFS_COPY_VBR_BYTES)) {
			refs_err("copy=%s: its VBR differs from the volume's (not a copy of this volume)",
				 name);
			ret = -EINVAL;
		}
	}
	refs_free(a);
	return ret;
}

/**
 * refs_copy_summary() - the unmount line of FR-029
 * @c: the views of the mount, or NULL
 */
void refs_copy_summary(const struct refs_copies *c)
{
	if (!c || !c->n || (!c->served && !c->unsaved))
		return;
	refs_warn("copies: %llu reads served from another copy, %llu reads no copy saved; nothing was repaired",
		  (unsigned long long)c->served,
		  (unsigned long long)c->unsaved);
}
