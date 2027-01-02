// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wusn_grid_test.c - the change journal writer against Windows' own
 * journals (spec 036 T006, T007, T015 byte replay): the plain step
 * images of the w20steps export (REFS_W20_DIR; skipped without it). For
 * every image whose volume has the journal on (F-USN-001) and has not
 * wrapped, the records Windows added since the previous step are parsed
 * with the reader (refs_usn_parse), queued with their own fields and
 * reasons, and committed by refs_wusn_commit() into a copy of the
 * previous step's stream. The result must equal the step's stream byte
 * for byte from the previous Next USN up to the step's Next USN (record
 * encoding, page skips with zero tails, F-USN-003, F-WR-060 part 3), and
 * the journal's Next USN must equal the checkpoint payload's (F-USN-004).
 * REFS_W1X_DIR gives the same for the journals of ReFS 1.1 and 1.2.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_alloc.h"
#include "refs_alloc_load.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_walloc.h"
#include "refs_wns.h"
#include "refs_wpend.h"
#include "refs_wckpt.h"
#include "refs_wnode.h"
#include "refs_wobj.h"
#include "refs_wrec.h"
#include "refs_wtx.h"
#include "tests/refs_overlay.h"
#include "refs_stream.h"
#include "refs_user.h"
#include "refs_usn.h"
#include "refs_volume.h"
#include "refs_wusn.h"

#define USN_DIR		0x520	/* F-USN-001 */
#define MAX_STREAM	(64u << 20)

static const u16 exps[] = {
	184, 185, 186, 187, 188, 189, 190, 191, 192, 200, 201, 202, 203, 204,
	205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 220, 221, 222, 226,
	227, 228, 229, 230, 231, 232, 233, 234, 382, 383, 384, 475, 476, 477,
	726,
};

/* On 1.2, then the same steps on 1.1 (REFS_W1X_DIR) */
static const u16 exps_v1x[] = { 565, 581, 910, 911, 912, 913 };

struct jimg {
	u8 *stream;
	u64 size;
	u64 payload[4];
	u64 jid;
	u8 vkey;
	int open_ret;		/* refs_wusn_open() */
	bool open_on;		/* it gave a journal */
	bool open_same;		/* with the payload and the maximum read here */
	bool exists;
};

/* 1: journal read, 0: no journal or no image, < 0: error */
static int jimg_load(const char *path, struct jimg *ji)
{
	static const char cj[] = "Change Journal";
	u8 uname[2 * sizeof(cj)], nb[2 * REFS_NS_NAME_MAX];
	struct refs_stream_info si;
	struct refs_volume *vol = NULL;
	struct refs_stream *s = NULL;
	struct refs_ns *ns = NULL;
	struct refs_dev *dev = NULL;
	struct refs_entry e;
	u64 off;
	u32 i, done;
	int ret;

	memset(ji, 0, sizeof(*ji));
	if (refs_filedev_open(path, &dev))
		return 0;
	ji->exists = true;
	for (i = 0; i < sizeof(cj) - 1; i++) {
		uname[2 * i] = (u8)cj[i];
		uname[2 * i + 1] = 0;
	}
	ret = refs_volume_open(dev, NULL, &vol);
	if (!ret)
		ret = refs_ns_open(vol, &ns);
	if (!ret) {
		struct refs_wusn *wj;
		u64 p[4];

		ji->open_ret = refs_wusn_open(ns, &wj);
		ji->open_on = wj;
		if (wj) {
			refs_wusn_payload(wj, p);
			ji->open_same = !memcmp(p, vol->ck.usn, sizeof(p)) &&
					wj->max_size == 0x2000000;
		}
		refs_wusn_close(wj);
	}
	if (!ret) {
		ret = refs_ns_lookup(ns, USN_DIR, uname, sizeof(cj) - 1, &e, nb);
		if (ret == -ENOENT) {
			ret = 0;
			goto out;
		}
	}
	if (!ret)
		ret = refs_stream_open(ns, &e, REFS_S_JOURNAL, NULL, 0, &s);
	if (ret)
		goto out;
	refs_stream_stat(s, &si);
	if (!vol->ck.have_usn || !si.size || si.size > MAX_STREAM) {
		ret = 0;
		goto out;
	}
	memcpy(ji->payload, vol->ck.usn, sizeof(ji->payload));
	ji->vkey = refs_wver_key(&vol->vbr);
	ji->size = si.size;
	ji->stream = calloc(1, si.size);
	if (!ji->stream) {
		ret = -ENOMEM;
		goto out;
	}
	/* only the part up to the page after Next USN matters */
	for (off = 0; off < si.size && off < ji->payload[1] + 4096;
	     off += 1u << 20) {
		u32 len = si.size - off < (1u << 20) ? (u32)(si.size - off) :
			  1u << 20;

		ret = refs_stream_read(s, off, ji->stream + off, len, &done);
		if (ret || done != len) {
			ret = ret ? ret : -EIO;
			goto out;
		}
	}
	/* the journal ID only reaches +0x48, which the replay does not check */
	ji->jid = 1;
	ret = 1;
out:
	if (ret <= 0) {
		free(ji->stream);
		ji->stream = NULL;
	}
	refs_stream_close(s);
	refs_ns_close(ns);
	refs_volume_close(vol);
	refs_dev_put(dev);
	return ret;
}

struct rsink {
	u8 *stream;
	u64 size;
};

static int r_read(void *ctx, u64 off, u8 *page)
{
	struct rsink *r = ctx;

	memcpy(page, r->stream + off, REFS_WUSN_PAGE);
	return 0;
}

static int r_write(void *ctx, u64 off, const u8 *page)
{
	struct rsink *r = ctx;

	if (off + REFS_WUSN_PAGE > r->size)
		return -EIO;
	memcpy(r->stream + off, page, REFS_WUSN_PAGE);
	return 0;
}

static int r_patch(void *ctx, const u64 file[2], u64 usn, u64 jid)
{
	return 0;
}

struct gstats {
	u32 images, steps, records, same_steps, tail_nonzero, skipped;
	u32 opened, off_images;
};

/*
 * Replay the records of @cur after @from on a copy of @base; after a wrap all
 * it still has, from its First USN on
 */
static int replay(struct kunit *test, const struct jimg *base,
		  const struct jimg *cur, struct gstats *st)
{
	struct rsink rs = { .size = cur->size };
	struct refs_wusn_sink snk = { &rs, r_read, r_write, r_patch };
	bool wrapped = cur->payload[2];
	u64 from = wrapped ? cur->payload[0] : base ? base->payload[1] : 0;
	u64 off = from, end = cur->payload[1], i, p0[4] = { 0, from, 0, 0 };
	/* the end of the older part, and where a USN after a wrap is */
	u64 w = cur->payload[2], sz = cur->size;
	struct refs_usn_rec r;
	struct refs_wusn j;
	int ret, n = 0;

	if (wrapped && from >= sz) {
		p0[0] = from;
		p0[2] = from - from % sz;
		p0[3] = sz;
	}
	rs.stream = calloc(1, cur->size);
	if (!rs.stream)
		return -ENOMEM;
	if (base && !wrapped)
		memcpy(rs.stream, base->stream, base->size);
	ret = refs_wusn_init(&j, cur->vkey, cur->jid, cur->size, cur->size,
			     p0);
	if (ret)
		printf("refs_wusn_grid: journal state refused (%d): size %llu, Next %llu\n",
		       ret, (unsigned long long)cur->size,
		       (unsigned long long)from);
	while (!ret && off < end) {
		const u8 *at = cur->stream + off % sz;
		struct refs_wusn_ent ent;

		if (off % 4096 + REFS_WUSN_HDR > 4096 || !refs_le32(at)) {
			off = (off + 4096) & ~4095ull;	/* page tail */
			continue;
		}
		ret = refs_usn_parse(at, 4096 - off % 4096, &r);
		if (ret <= 0 || r.major != 3) {
			printf("refs_wusn_grid: no V3 record at USN %llu (%d)\n",
			       (unsigned long long)off, ret);
			ret = -EINVAL;
			break;
		}
		ret = 0;
		ent.file[0] = refs_le64(r.file);
		ent.file[1] = refs_le64(r.file + 8);
		ent.parent[0] = refs_le64(r.parent);
		ent.parent[1] = refs_le64(r.parent + 8);
		ent.time = r.time;
		ent.attributes = r.attributes;
		ent.name = r.name;
		ent.name_units = r.name_units;
		ret = refs_wusn_queue(&j, &ent, r.reason);
		if (ret)
			printf("refs_wusn_grid: USN %llu not queued (%d)\n",
			       (unsigned long long)off, ret);
		off += r.len;
		n++;
		if (!ret && refs_wusn_want_commit(&j))
			ret = refs_wusn_commit(&j, &snk);
	}
	if (!ret)
		ret = refs_wusn_commit(&j, &snk);
	if (!ret) {
		st->records += n;
		KUNIT_EXPECT_EQ(test, j.next, end);
		if (wrapped)
			KUNIT_EXPECT_TRUE(test, !memcmp(j.disk, cur->payload,
							sizeof(j.disk)));
		if (wrapped && j.next == end &&
		    !memcmp(rs.stream + from % sz, cur->stream + from % sz,
			    sz - from % sz) &&
		    !memcmp(rs.stream, cur->stream, end - w))
			st->same_steps++;
		else if (!wrapped && j.next == end &&
			 !memcmp(rs.stream + (from & ~4095ull),
				 cur->stream + (from & ~4095ull),
				 end - (from & ~4095ull)))
			st->same_steps++;
		else
			printf("refs_wusn_grid: records differ: USN %llu to %llu\n",
			       (unsigned long long)from,
			       (unsigned long long)end);
		/* Windows' bytes after Next in its page (informational) */
		for (i = end % sz; i % 4096; i++)
			if (cur->stream[i]) {
				st->tail_nonzero++;
				break;
			}
	}
	refs_wusn_release(&j);
	free(rs.stream);
	return ret;
}

static void grid(struct kunit *test, const char *dir, const u16 *exp, u32 nexp)
{
	struct gstats st = { 0 };
	char path[1024];
	struct jimg prev, cur;
	bool have_prev, fresh;
	u32 k, step;
	int ret;

	for (k = 0; k < nexp; k++) {
		have_prev = false;
		for (step = 0; step <= 9; step++) {
			snprintf(path, sizeof(path), "%s/exp%u_step%02u.raw", dir,
				 exp[k], step);
			ret = jimg_load(path, &cur);
			KUNIT_ASSERT_TRUE(test, ret >= 0);
			/* T004: the null journal without the row, else its state */
			KUNIT_EXPECT_EQ(test, cur.open_ret, 0);
			KUNIT_EXPECT_EQ(test, cur.open_on, ret == 1);
			if (ret == 1 && cur.open_same)
				st.opened++;
			if (!ret && cur.exists && !cur.open_on && !cur.open_ret)
				st.off_images++;
			if (!ret) {
				if (have_prev)
					free(prev.stream);
				have_prev = false;
				continue;
			}
			st.images++;
			fresh = have_prev && (prev.jid != cur.jid ||
					      prev.size != cur.size ||
					      prev.payload[1] > cur.payload[1]);
			/* wrapped or a new journal; 1.x: a wrapped one too */
			if (fresh || (cur.payload[2] && !refs_wver_rf1x(cur.vkey))) {
				st.skipped++;
			} else {
				st.steps++;
				KUNIT_EXPECT_EQ(test, replay(test, have_prev ?
							     &prev : NULL,
							     &cur, &st), 0);
			}
			if (have_prev)
				free(prev.stream);
			prev = cur;
			have_prev = true;
		}
		if (have_prev)
			free(prev.stream);
	}
	printf("refs_wusn_grid: journal images %u (opened %u), without one %u\n",
	       st.images, st.opened, st.off_images);
	printf("refs_wusn_grid: replayed steps %u (equal %u), records %u, skipped %u\n",
	       st.steps, st.same_steps, st.records, st.skipped);
	printf("refs_wusn_grid: Windows' page tail after Next not zero: %u\n",
	       st.tail_nonzero);
	KUNIT_EXPECT_EQ(test, st.opened, st.images);
	KUNIT_EXPECT_EQ(test, st.same_steps, st.steps);
}

static void wusn_grid(struct kunit *test)
{
	const char *dir = getenv("REFS_W20_DIR");

	if (!dir)
		kunit_skip(test, "REFS_W20_DIR not set");
	grid(test, dir, exps, ARRAY_SIZE(exps));
}

/* The journals of 1.x: one page rule, one state, two of them wrapped twice */
static void wusn_grid_v1x(struct kunit *test)
{
	const char *dir = getenv("REFS_W1X_DIR");

	if (!dir)
		kunit_skip(test, "REFS_W1X_DIR not set");
	grid(test, dir, exps_v1x, ARRAY_SIZE(exps_v1x));
}

/*
 * T013 pilot, FR-015: refs_wns_settimes() on tm\\t1.txt of the step 1
 * image with the journal on gives the records Windows wrote for its
 * SetFileTime in step 2 (each of Windows' three calls gave "Basic info
 * change" and the same with Close, F-WR-060; ours sets the three times in
 * one call): every byte equal but the USN, with Windows' record time as
 * the operation time. Other operations are refused with the journal on.
 */
/* A writable overlay over a read-only image: writes become patches */
static int ow_read(struct refs_dev *d, u64 off, void *buf, size_t len)
{
	return refs_dev_read(d->priv, off, buf, len);
}

static int ow_write(struct refs_dev *d, u64 off, const void *buf, size_t len)
{
	return refs_overlay_patch(d->priv, off, buf, len);
}

static int ow_flush(struct refs_dev *d)
{
	return 0;	/* the overlay is memory */
}

static void ow_release(struct refs_dev *d)
{
	refs_dev_put(d->priv);
	free(d);
}

static const struct refs_dev_ops ow_ops = {
	.read = ow_read, .write = ow_write, .flush = ow_flush,
	.release = ow_release,
};

static int ow_open(const char *path, struct refs_dev **out)
{
	struct refs_dev *file = NULL, *ov = NULL, *d;
	int ret;

	ret = refs_filedev_open(path, &file);
	if (ret)
		return ret;
	ret = refs_overlay_create(file, &ov);
	if (ret) {
		refs_dev_put(file);
		return ret;
	}
	d = calloc(1, sizeof(*d));
	if (!d) {
		refs_dev_put(ov);
		return -ENOMEM;
	}
	d->ops = &ow_ops;
	d->priv = ov;
	d->size = ov->size;
	d->writable = true;
	*out = d;
	return 0;
}

static u16 asc16(const char *s, u8 *out)
{
	u16 n = 0;

	for (; *s; s++, n++) {
		out[2 * n] = (u8)*s;
		out[2 * n + 1] = 0;
	}
	return n;
}

/* Windows' first record of @name with @reason after USN @from */
static const u8 *win_rec(const struct jimg *ji, u64 from, const u8 *name,
			 u16 units, u32 reason)
{
	struct refs_usn_rec r;
	u64 off = from;

	while (off < ji->payload[1]) {
		if (off % 4096 + REFS_WUSN_HDR > 4096 ||
		    !refs_le32(ji->stream + off)) {
			off = (off + 4096) & ~4095ull;
			continue;
		}
		if (refs_usn_parse(ji->stream + off, 4096 - off % 4096, &r) <= 0)
			return NULL;
		if (r.reason == reason && r.name_units == units &&
		    !memcmp(r.name, name, 2u * units))
			return ji->stream + off;
		off += r.len;
	}
	return NULL;
}

/* Load the checkpoint's required roots (as refs_wns_grid's op_run) */
static int touch_required(struct refs_volume *vol, struct refs_wtx *tx)
{
	const struct refs_ver_rules *vr = refs_ver_rules(vol->vbr.minor);
	u32 need = refs_wckpt_required(vol->vbr.minor), i;
	int ret = 0;

	for (i = 0; !ret && i < REFS_CKPT_ROOT_COUNT; i++) {
		struct refs_wtx_tbl tbl;
		struct refs_wnode n;
		struct refs_pageref old, nw;

		if (!(need & REFS_WCKPT_ROOT(i)) || (vr->roots & (1U << i)) ||
		    (tx->changed & REFS_WCKPT_ROOT(i)))
			continue;
		ret = refs_wtx_global_tbl(i, &tbl);
		old = *refs_wtx_root(tx, i);
		if (!ret)
			ret = refs_wtx_load(tx, &tbl, &old, true, &n);
		if (!ret) {
			ret = refs_wtx_put(tx, &n, &old, &nw);
			if (ret)
				refs_wnode_release(&n);
		}
		if (!ret)
			ret = refs_wtx_set_root(tx, i, &nw);
	}
	return ret;
}

/*
 * After the commit and the clean dismount: the volume opens with our
 * payload, the stream holds our two records at their USNs, and t1.txt's
 * +0x40/+0x48 name the last one and the journal ID (F-REC-019)
 */
static bool check_disk(struct kunit *test, struct refs_dev *dev, u64 last,
		       u64 next, u64 jid, const u8 *t1, u16 nt1)
{
	u8 tm[8], nb[2 * REFS_NS_NAME_MAX], pg[4096];
	struct refs_volume *vol = NULL;
	struct refs_wusn_sink sink;
	struct refs_ns *ns = NULL;
	struct refs_wusn *j = NULL;
	struct refs_wusn_io io;
	struct refs_recval rv;
	struct refs_entry e, f;
	struct refs_usn_rec r;
	u64 usn = 0, jv = 0;
	bool ok = false;

	if (refs_volume_open(dev, NULL, &vol) || refs_ns_open(vol, &ns))
		goto out;
	if (refs_wusn_open(ns, &j) || !j || j->next != next)
		goto out;
	if (refs_ns_lookup(ns, 0x600, tm, asc16("tm", tm), &e, nb) ||
	    refs_ns_lookup(ns, e.dir_id, t1, nt1, &f, nb) ||
	    refs_ns_record(ns, &f, &rv))
		goto out;
	refs_wrec_get_si(4, rv.val, rv.len, REFS_WREC_F_USN, &usn);
	refs_wrec_get_si(4, rv.val, rv.len, REFS_WREC_F_JOURNAL, &jv);
	refs_recval_free(&rv);
	KUNIT_EXPECT_EQ(test, usn, last);
	KUNIT_EXPECT_EQ(test, jv, jid);
	/* T015: the journal file keeps size 0 and its times (F-USN-001) */
	{
		static const char cj[] = "Change Journal";
		u8 un[2 * sizeof(cj)];
		u16 i;

		for (i = 0; i < sizeof(cj) - 1; i++) {
			un[2 * i] = (u8)cj[i];
			un[2 * i + 1] = 0;
		}
		if (refs_ns_lookup(ns, 0x520, un, sizeof(cj) - 1, &f, nb) ||
		    refs_ns_record(ns, &f, &rv))
			goto out;
		KUNIT_EXPECT_EQ(test, rv.rec.size, 0ull);
		KUNIT_EXPECT_EQ(test, rv.rec.alloc_size, 0ull);
		jv = rv.rec.t.creation == jid && rv.rec.t.write == jid &&
		     rv.rec.t.change == jid && rv.rec.t.access == jid ? jid : 0;
		refs_recval_free(&rv);
		KUNIT_EXPECT_EQ(test, jv, jid);
	}
	if (refs_wusn_io_open(ns, dev, &io, &sink))
		goto out;
	if (!sink.read_page(sink.ctx, last & ~4095ull, pg) &&
	    refs_usn_parse(pg + last % 4096, 4096 - last % 4096, &r) > 0 &&
	    r.usn == last && r.reason == (REFS_USN_BASIC_INFO | REFS_USN_CLOSE))
		ok = usn == last && jv == jid;
	refs_wusn_io_close(&io);
out:
	refs_wusn_close(j);
	refs_ns_close(ns);
	refs_volume_close(vol);
	return ok;
}

static void wusn_settimes(struct kunit *test)
{
	static const u16 runs[] = { 232, 233, 234 };
	const u64 ct = 132223104001234567ULL, wt = 132539328007654321ULL;
	const u64 at = 132855552000000001ULL;
	const char *dir = getenv("REFS_W20_DIR");
	u8 tm[8], t1[16], t2[16], nb[2 * REFS_NS_NAME_MAX], rec[128];
	u32 k, same = 0, refused = 0, on_disk = 0;
	char path[1024];

	if (!dir)
		kunit_skip(test, "REFS_W20_DIR not set");
	for (k = 0; k < ARRAY_SIZE(runs); k++) {
		struct refs_alloc *al = calloc(1, sizeof(*al));
		struct refs_wtx *tx = calloc(1, sizeof(*tx));
		struct refs_wtx_opts opts = {};
		struct refs_walloc_ops ops;
		struct refs_wns_ctx wn = { 0 };
		struct refs_volume *vol = NULL;
		struct refs_ns *ns = NULL;
		struct refs_dev *dev = NULL;
		struct refs_wusn *j = NULL;
		struct jimg win;
		struct refs_entry e;
		const u8 *w0, *w1;
		u16 ntm = asc16("tm", tm), nt1 = asc16("t1.txt", t1);
		u16 nt2 = asc16("t2.txt", t2);
		u64 t1_last;
		u64 base;
		int ret;

		KUNIT_ASSERT_TRUE(test, al && tx);
		snprintf(path, sizeof(path), "%s/exp%u_step02.raw", dir, runs[k]);
		if (jimg_load(path, &win) != 1) {
			free(al);
			free(tx);
			continue;
		}
		snprintf(path, sizeof(path), "%s/exp%u_step01.raw", dir, runs[k]);
		KUNIT_ASSERT_EQ(test, ow_open(path, &dev), 0);
		KUNIT_ASSERT_EQ(test, refs_volume_open(dev, NULL, &vol), 0);
		KUNIT_ASSERT_EQ(test, refs_ns_open(vol, &ns), 0);
		KUNIT_ASSERT_EQ(test, refs_wusn_open(ns, &j), 0);
		KUNIT_ASSERT_NOT_NULL(test, j);
		base = j->next;
		KUNIT_ASSERT_EQ(test, refs_ns_lookup(ns, 0x600, tm, ntm, &e, nb),
				0);
		w0 = win_rec(&win, base, t1, nt1, REFS_USN_BASIC_INFO);
		w1 = win_rec(&win, base, t1, nt1,
			     REFS_USN_BASIC_INFO | REFS_USN_CLOSE);
		KUNIT_ASSERT_TRUE(test, w0 && w1);
		KUNIT_ASSERT_EQ(test, refs_alloc_open(vol, NULL, al), 0);
		refs_alloc_walloc_ops(&ops);
		KUNIT_ASSERT_EQ(test, refs_wtx_begin(tx, &vol->pc, &vol->cmap,
						     &vol->sb, &ops, al, &opts),
				0);
		wn.upcase = ns->upcase;
		wn.vol = vol;
		wn.usn = j;
		/* the operation time: Windows' record time */
		ret = refs_wns_settimes(tx, &wn, e.dir_id, t1, nt1, &ct, &wt,
					&at, refs_le64(w0 + 0x30));
		KUNIT_EXPECT_EQ(test, ret, 0);
		KUNIT_EXPECT_EQ(test, j->queued, 2u);
		if (!ret && j->queued == 2) {
			int len = refs_wusn_rec_encode(&j->head->ent,
						       refs_le64(w0 + 0x28),
						       j->head->reason, rec,
						       sizeof(rec));

			KUNIT_ASSERT_EQ(test, len, (int)refs_le32(w0));
			if (!memcmp(rec, w0, refs_le32(w0)))
				same++;
			len = refs_wusn_rec_encode(&j->tail->ent,
						   refs_le64(w1 + 0x28),
						   j->tail->reason, rec, sizeof(rec));
			KUNIT_ASSERT_EQ(test, len, (int)refs_le32(w1));
			/* Windows' Close record of the first call: same time */
			refs_put_le64(rec + 0x30, refs_le64(w1 + 0x30));
			if (!memcmp(rec, w1, refs_le32(w1)))
				same++;
			KUNIT_EXPECT_EQ(test, j->last_usn, base + refs_le32(w0));
		}
		t1_last = j->last_usn;
		/* setattr of tm\\t2.txt to 3 (step 2 "attributes"), same check */
		w0 = win_rec(&win, base, t2, nt2, REFS_USN_BASIC_INFO);
		w1 = win_rec(&win, base, t2, nt2,
			     REFS_USN_BASIC_INFO | REFS_USN_CLOSE);
		KUNIT_ASSERT_TRUE(test, w0 && w1);
		if (!ret)
			ret = refs_wns_setattr(tx, &wn, e.dir_id, t2, nt2, 3,
					       refs_le64(w0 + 0x30));
		KUNIT_EXPECT_EQ(test, ret, 0);
		if (!ret && j->queued == 4) {
			int len = refs_wusn_rec_encode(&j->head->next->next->ent,
						       refs_le64(w0 + 0x28),
						       j->head->next->next->reason,
						       rec, sizeof(rec));

			if (len == (int)refs_le32(w0) && !memcmp(rec, w0, len))
				same++;
			len = refs_wusn_rec_encode(&j->tail->ent,
						   refs_le64(w1 + 0x28),
						   j->tail->reason, rec, sizeof(rec));
			refs_put_le64(rec + 0x30, refs_le64(w1 + 0x30));
			if (len == (int)refs_le32(w1) && !memcmp(rec, w1, len))
				same++;
		}
		/*
		 * a record the facts do not state: refused, nothing queued (a
		 * folder deleted while open, H on 3.14, F-USN-009; Q-104 part
		 * 1 made the earlier probe, a new empty stream, stated)
		 */
		if (refs_wns_usn_hide(tx, &wn, 0x600, tm, ntm, 1) ==
		    -EOPNOTSUPP)
			refused++;
		/* T015, T016: records, transaction, clean dismount payload */
		if (!ret) {
			struct refs_wusn_sink sink;
			struct refs_wusn_io io;
			u64 next = j->next, p[4];

			ret = refs_wusn_io_open(ns, dev, &io, &sink);
			if (!ret)
				ret = refs_wusn_commit(j, &sink);
			refs_wusn_io_close(&io);
			if (ret)
				printf("refs_wusn_grid: journal commit %d\n", ret);
			if (!ret)
				ret = touch_required(vol, tx);
			if (!ret)
				ret = refs_wtx_commit(tx, true);
			if (ret)
				printf("refs_wusn_grid: transaction commit %d\n", ret);
			refs_wusn_payload(j, p);
			if (!ret)
				ret = refs_wtx_dismount(tx, p);
			KUNIT_EXPECT_EQ(test, ret, 0);
			if (!ret) {
				KUNIT_EXPECT_EQ(test, p[1], next);
				refs_wtx_release(tx);
				refs_alloc_release(al);
				refs_ns_close(ns);
				refs_volume_close(vol);
				if (check_disk(test, dev, t1_last, next,
					       j->journal_id, t1, nt1))
					on_disk++;
				refs_wusn_close(j);
				refs_dev_put(dev);
				free(win.stream);
				free(al);
				free(tx);
				continue;
			}
		}
		refs_wtx_abort(tx);
		refs_wusn_release(j);
		KUNIT_EXPECT_EQ(test, j->next, base);
		refs_wtx_release(tx);
		refs_alloc_release(al);
		refs_wusn_close(j);
		refs_ns_close(ns);
		refs_volume_close(vol);
		refs_dev_put(dev);
		free(win.stream);
		free(al);
		free(tx);
	}
	printf("refs_wusn_grid: settimes, setattr: as Windows' %u (of 12), refused %u, disk %u\n",
	       same, refused, on_disk);
	KUNIT_EXPECT_EQ(test, on_disk, 3u);
	KUNIT_EXPECT_EQ(test, same, 12u);
	KUNIT_EXPECT_EQ(test, refused, 3u);
}

/*
 * T013, T014, T009: the hooks of 034 and 035 replayed against Windows.
 * Each case opens step K-1 of a run with the journal on, runs through
 * 034 the operations Windows ran in step K, and compares every record
 * queued with Windows' record of the same entry (file reference), name
 * and reason in step K: every byte but the USN and the time stamp. Then
 * the records are committed with the transaction and a clean dismount;
 * the reopened volume opens with our payload, holds our records at their
 * USNs, and every entry that still exists names its last record in
 * +0x40 and the journal ID in +0x48 (F-REC-019). No case writes a record
 * Windows did not write (T014: no parent records, none for 0x520).
 */
#define RP_MAX	512

struct rp_rec {
	u64 usn;
	u64 file[2];
	u64 parent;
	u32 len;
	u32 reason;
	u16 units;
	u8 name[2 * REFS_WUSN_NAME_MAX];
	u8 rec[REFS_WUSN_PAGE];
};

struct rp {
	struct kunit *test;
	struct refs_volume *vol;
	struct refs_ns *ns;
	struct refs_wusn *j;
	struct refs_wtx *tx;
	struct refs_alloc *al;
	struct refs_dev *dev;
	struct refs_wns_ctx wn;
	struct refs_wids ids;
	struct refs_walloc_ops ops;	/* the transaction keeps a pointer */
	struct jimg win;
	u64 base;
	u8 minor;
	u32 same, diff, refused, disk, mid;
	u64 used[RP_MAX];
	u32 nused;
	struct rp_rec *recs;
	u32 nrecs;
};

static int rp_open(struct rp *r, const char *dir, u16 run, u32 step)
{
	/* the writer's checkpoints carry no payload (F-WR-007, F-CKPT-048) */
	struct refs_wtx_opts opts = { .payload = REFS_WCKPT_PL_NONE };
	char path[1024];

	memset(&r->win, 0, sizeof(r->win));
	snprintf(path, sizeof(path), "%s/exp%u_step%02u.raw", dir, run, step);
	if (jimg_load(path, &r->win) != 1)
		return -ENOENT;
	snprintf(path, sizeof(path), "%s/exp%u_step%02u.raw", dir, run,
		 step - 1);
	r->al = calloc(1, sizeof(*r->al));
	r->tx = calloc(1, sizeof(*r->tx));
	r->recs = calloc(RP_MAX, sizeof(*r->recs));
	if (!r->al || !r->tx || !r->recs || ow_open(path, &r->dev) ||
	    refs_volume_open(r->dev, NULL, &r->vol) ||
	    refs_ns_open(r->vol, &r->ns) || refs_wusn_open(r->ns, &r->j) ||
	    !r->j || refs_alloc_open(r->vol, NULL, r->al))
		return -EIO;
	r->minor = r->vol->vbr.minor;
	r->base = r->j->next;
	refs_alloc_walloc_ops(&r->ops);
	if (refs_wtx_begin(r->tx, &r->vol->pc, &r->vol->cmap, &r->vol->sb,
			   &r->ops, r->al, &opts))
		return -EIO;
	if (refs_wids_open(&r->ids, &r->vol->pc, &r->vol->cmap,
			   &r->vol->ck.roots[REFS_ROOT_OBJECT],
			   &r->vol->ck.roots[REFS_ROOT_OBJECT2]))
		return -EIO;
	memset(&r->wn, 0, sizeof(r->wn));
	r->wn.upcase = r->ns->upcase;
	r->wn.vol = r->vol;
	r->wn.usn = r->j;
	r->nused = 0;
	r->nrecs = 0;
	return 0;
}

/* the object ID of @path ("a" or "a/b") below the root */
static u64 rp_dir(struct rp *r, const char *path)
{
	u8 nb[2 * REFS_NS_NAME_MAX], un[64];
	struct refs_entry e;
	char part[32];
	u64 id = 0x600;

	while (*path) {
		size_t n = strcspn(path, "/");

		snprintf(part, sizeof(part), "%.*s", (int)n, path);
		if (refs_ns_lookup(r->ns, id, un, asc16(part, un), &e, nb))
			return 0;
		id = e.dir_id;
		path += n + (path[n] == '/');
	}
	return id;
}

/* Compare the records queued since @from with Windows' records */
static void rp_compare(struct rp *r, const struct refs_wusn_q *from)
{
	const struct refs_wusn_q *q;

	for (q = from ? from->next : r->j->head; q; q = q->next) {
		u8 ours[REFS_WUSN_PAGE];
		struct refs_usn_rec w;
		u64 off = r->base;
		bool found = false;
		int len;
		u32 i;

		len = refs_wusn_rec_encode(&q->ent, q->usn, q->reason, ours,
					   sizeof(ours));
		while (len > 0 && off < r->win.payload[1]) {
			const u8 *p = r->win.stream + off;
			bool used = false;

			if (off % 4096 + REFS_WUSN_HDR > 4096 || !refs_le32(p)) {
				off = (off + 4096) & ~4095ull;
				continue;
			}
			if (refs_usn_parse(p, 4096 - off % 4096, &w) <= 0)
				break;
			for (i = 0; i < r->nused; i++)
				used |= r->used[i] == off;
			if (!used && w.reason == q->reason &&
			    !memcmp(p + 8, ours + 8, 16) &&
			    w.name_units == q->ent.name_units &&
			    !memcmp(w.name, q->ent.name, 2u * w.name_units)) {
				found = true;
				if (r->nused < RP_MAX)
					r->used[r->nused++] = off;
				if ((int)w.len == len &&
				    !memcmp(p, ours, 0x28) &&
				    !memcmp(p + 0x38, ours + 0x38, len - 0x38)) {
					r->same++;
				} else {
					int d = 0;

					while (d < len && (p[d] == ours[d] ||
							   (d >= 0x28 && d < 0x38)))
						d++;
					printf("refs_wusn_grid: %#x at +%#x: %#x, Windows %#x\n",
					       q->reason, d, d < len ? ours[d] : 0,
					       d < len ? p[d] : 0);
					r->diff++;
				}
				break;
			}
			off += w.len;
		}
		if (!found) {
			r->diff++;
			printf("refs_wusn_grid: no Windows record %#x (%u, %llx:%llx)\n",
			       q->reason, q->ent.name_units,
			       (unsigned long long)q->ent.file[1],
			       (unsigned long long)q->ent.file[0]);
		}
	}
}

/* Keep copies of the queued records for the check after the commit */
static void rp_save(struct rp *r)
{
	const struct refs_wusn_q *q;

	for (q = r->j->head; q && r->nrecs < RP_MAX; q = q->next) {
		struct rp_rec *x = &r->recs[r->nrecs++];
		int len = refs_wusn_rec_encode(&q->ent, q->usn, q->reason,
					       x->rec, sizeof(x->rec));

		x->len = len > 0 ? (u32)len : 0;
		x->usn = q->usn;
		x->reason = q->reason;
		x->file[0] = q->ent.file[0];
		x->file[1] = q->ent.file[1];
		x->parent = q->ent.parent[1];
		x->units = q->ent.name_units;
		memcpy(x->name, q->ent.name, 2u * x->units);
	}
}

/* The reopened volume: payload, records at their USNs, +0x40/+0x48 */
static bool rp_check_disk(struct rp *r, const u64 p[4], u64 jid)
{
	u8 nb[2 * REFS_NS_NAME_MAX], pg[REFS_WUSN_PAGE];
	struct refs_volume *vol = NULL;
	struct refs_wusn_sink sink;
	struct refs_ns *ns = NULL;
	struct refs_wusn *j = NULL;
	struct refs_wusn_io io;
	bool ok = false;
	u32 i, k;

	if (refs_volume_open(r->dev, NULL, &vol) || refs_ns_open(vol, &ns) ||
	    refs_wusn_open(ns, &j) || !j || j->next != p[1] ||
	    refs_wusn_io_open(ns, r->dev, &io, &sink))
		goto out;
	ok = true;
	for (i = 0; i < r->nrecs; i++) {
		const struct rp_rec *x = &r->recs[i];

		if (sink.read_page(sink.ctx, x->usn & ~4095ull, pg) ||
		    memcmp(pg + x->usn % 4096, x->rec, x->len))
			ok = false;
	}
	refs_wusn_io_close(&io);
	/* the last record of each entry that still has its name */
	for (i = 0; i < r->nrecs; i++) {
		const struct rp_rec *x = &r->recs[i];
		struct refs_recval rv;
		struct refs_file_id id;
		struct refs_entry e;
		u64 usn = 0, jv = 0;
		bool last = true;

		for (k = i + 1; k < r->nrecs; k++)
			last &= r->recs[k].file[0] != x->file[0] ||
				r->recs[k].file[1] != x->file[1];
		if (!last || !x->units ||
		    refs_ns_lookup(ns, x->parent, x->name, x->units, &e, nb))
			continue;
		/* a name a later move gave another file (F-WR-124) */
		refs_entry_id(&e, &id);
		if (id.number != x->file[0] || id.dir != x->file[1] ||
		    refs_ns_record(ns, &e, &rv))
			continue;
		refs_wrec_get_si(4, rv.val, rv.len, REFS_WREC_F_USN, &usn);
		refs_wrec_get_si(4, rv.val, rv.len, REFS_WREC_F_JOURNAL, &jv);
		refs_recval_free(&rv);
		if (usn != x->usn || jv != jid) {
			printf("refs_wusn_grid: +0x40 %#llx (want %#llx), +0x48 %s\n",
			       (unsigned long long)usn,
			       (unsigned long long)x->usn,
			       jv == jid ? "ok" : "wrong");
			ok = false;
		}
	}
out:
	refs_wusn_close(j);
	refs_ns_close(ns);
	refs_volume_close(vol);
	return ok;
}

/*
 * A commit in the middle of a session: the journal's records and the
 * transaction go to disk; the journal state stays in memory, the volume
 * is opened again for the next transaction
 */
static int rp_mid(struct rp *r)
{
	struct refs_wtx_opts opts = {};
	struct refs_wusn_sink sink;
	struct refs_wusn_io io;
	int ret;

	rp_save(r);
	ret = refs_wusn_io_open(r->ns, r->dev, &io, &sink);
	if (!ret)
		ret = refs_wusn_commit(r->j, &sink);
	refs_wusn_io_close(&io);
	if (!ret)
		ret = touch_required(r->vol, r->tx);
	if (!ret)
		ret = refs_wtx_commit(r->tx, true);
	if (ret)
		return ret;
	/* the session goes on from its own payload-less checkpoint */
	opts.flags = REFS_WTX_SESSION;
	opts.payload = REFS_WCKPT_PL_NONE;
	opts.session_clock = r->tx->base.clock;
	refs_wids_commit(&r->ids);
	refs_wtx_release(r->tx);
	memset(r->tx, 0, sizeof(*r->tx));
	refs_alloc_release(r->al);
	memset(r->al, 0, sizeof(*r->al));
	refs_ns_close(r->ns);
	refs_volume_close(r->vol);
	r->ns = NULL;
	r->vol = NULL;
	ret = refs_volume_open(r->dev, NULL, &r->vol);
	if (!ret)
		ret = refs_ns_open(r->vol, &r->ns);
	if (!ret)
		ret = refs_alloc_open(r->vol, NULL, r->al);
	if (ret) {
		printf("refs_wusn_grid: reopen after the mid commit %d\n", ret);
		return ret;
	}
	/*
	 * T016: the mid-session checkpoint has no payload (F-CKPT-048,
	 * F-WR-007): the reopened volume reads as not clean, and only the
	 * session's own checkpoint is accepted (REFS_WTX_SESSION)
	 */
	if (!r->vol->ck.unclean) {
		printf("refs_wusn_grid: the mid-session checkpoint has a payload\n");
		return -EINVAL;
	}
	{
		struct refs_wtx_opts other = opts;

		other.session_clock++;
		refs_alloc_walloc_ops(&r->ops);
		if (refs_wtx_begin(r->tx, &r->vol->pc, &r->vol->cmap,
				   &r->vol->sb, &r->ops, r->al, &other) !=
		    -EUCLEAN) {
			printf("refs_wusn_grid: a foreign unclean checkpoint was accepted\n");
			return -EINVAL;
		}
	}
	r->mid++;
	refs_alloc_walloc_ops(&r->ops);
	ret = refs_wtx_begin(r->tx, &r->vol->pc, &r->vol->cmap, &r->vol->sb,
			     &r->ops, r->al, &opts);
	if (!ret)
		ret = refs_wids_open(&r->ids, &r->vol->pc, &r->vol->cmap,
				     &r->vol->ck.roots[REFS_ROOT_OBJECT],
				     &r->vol->ck.roots[REFS_ROOT_OBJECT2]);
	r->wn.upcase = r->ns->upcase;
	r->wn.vol = r->vol;
	return ret;
}

/* Commit (@ret 0) or abort, check the disk, free everything */
static void rp_close(struct rp *r, int ret)
{
	u64 p[4], jid = r->j ? r->j->journal_id : 0;

	if (!ret && r->j && (r->j->queued || r->nrecs)) {
		struct refs_wusn_sink sink;
		struct refs_wusn_io io;

		rp_save(r);
		ret = refs_wusn_io_open(r->ns, r->dev, &io, &sink);
		if (!ret)
			ret = refs_wusn_commit(r->j, &sink);
		refs_wusn_io_close(&io);
		if (!ret)
			ret = touch_required(r->vol, r->tx);
		if (!ret)
			ret = refs_wtx_commit(r->tx, true);
		refs_wusn_payload(r->j, p);
		if (!ret)
			ret = refs_wtx_dismount(r->tx, p);
		if (ret)
			printf("refs_wusn_grid: commit %d\n", ret);
		if (!ret) {
			refs_wids_commit(&r->ids);
			refs_wtx_release(r->tx);
			refs_alloc_release(r->al);
			refs_ns_close(r->ns);
			refs_volume_close(r->vol);
			r->ns = NULL;
			r->vol = NULL;
			if (rp_check_disk(r, p, jid))
				r->disk++;
		}
	} else {
		ret = -1;
	}
	if (ret && r->tx) {
		refs_wtx_abort(r->tx);
		refs_wusn_release(r->j);
		refs_wids_abort(&r->ids);
		refs_wtx_release(r->tx);
		refs_alloc_release(r->al);
	}
	refs_wusn_close(r->j);
	refs_ns_close(r->ns);
	refs_volume_close(r->vol);
	if (r->dev)
		refs_dev_put(r->dev);
	free(r->win.stream);
	free(r->al);
	free(r->tx);
	free(r->recs);
	r->j = NULL;
	r->ns = NULL;
	r->vol = NULL;
	r->dev = NULL;
	r->al = NULL;
	r->tx = NULL;
	r->recs = NULL;
}

/* run one operation; -EOPNOTSUPP counts as refused and queues nothing */
/* (the case's struct rp is always the variable r) */
#define RP_OP(call) do {						\
	const struct refs_wusn_q *t_ = r->j->tail;			\
	u32 n_ = r->j->queued;						\
	int e_ = ret ? 0 : (call);					\
	if (e_ == -EOPNOTSUPP) {					\
		r->refused++;						\
		KUNIT_EXPECT_EQ(r->test, r->j->queued, n_);		\
	} else {							\
		KUNIT_EXPECT_EQ(r->test, e_, 0);			\
		if (e_)							\
			ret = e_;					\
		else							\
			rp_compare(r, n_ ? t_ : NULL);			\
	}								\
} while (0)

static const u64 rp_time = 134405040000000000ULL;
static u8 rp_data[1u << 16];

/* step 2 of q06y: stream, its rewrite, a SetLength and a write, a link */
static int rp_q06y_s2(struct rp *r)
{
	u8 a[32], b[32], s1[8], s2[8];
	u64 tm = rp_dir(r, "tm"), ns = rp_dir(r, "ns"), sp = rp_dir(r, "sp");
	u64 hl = rp_dir(r, "hl"), hm = rp_dir(r, "hm");
	int ret = 0;

	if (!tm || !ns || !sp || !hl || !hm)
		return -ENOENT;
	/*
	 * hm\\x2.txt removed (3.7, 3.14; on 3.7 two names remain: the first
	 * remaining one in name-row order, F-USN-010)
	 */
	if (r->minor != 4)
		RP_OP(refs_wns_unlink(r->tx, &r->wn, hm, a,
				      asc16("x2.txt", a), rp_time));
	/* 3.7: the same 0x40 record again: a commit between (-EAGAIN) */
	if (!ret && r->minor == 7)
		ret = rp_mid(r);
	/*
	 * the append through hl\\x.txt (a 0x40 record on 3.7, 3.14: named
	 * as F-USN-010 allows, usn_link_ent())
	 */
	RP_OP(refs_wns_write(r->tx, &r->wn, hl, a, asc16("x.txt", a), 100,
			     rp_data, 100, rp_time));
	/* a new named stream with data */
	RP_OP(refs_wns_stream_write(r->tx, &r->wn, tm, a,
				    asc16("t3.txt", a), s1, asc16("s", s1),
				    rp_data, 200, rp_time));
	/* SetLength up, then a write inside the new range */
	RP_OP(refs_wns_setsize(r->tx, &r->wn, sp, b, asc16("v.bin", b),
			       10485760, rp_time));
	RP_OP(refs_wns_write(r->tx, &r->wn, sp, b, asc16("v.bin", b),
			     8388608, rp_data, 4096, rp_time));
	/* a stream deleted, another created */
	RP_OP(refs_wns_stream_delete(r->tx, &r->wn, ns, a,
				     asc16("multi.bin", a), s1,
				     asc16("m2", s1), rp_time));
	/* the same record again: a commit between (-EAGAIN otherwise) */
	if (!ret)
		ret = rp_mid(r);
	if (!ret)
		RP_OP(refs_wns_stream_write(r->tx, &r->wn, ns, a,
					    asc16("multi.bin", a), s2,
					    asc16("m4", s2), rp_data, 100,
					    rp_time));
	return ret;
}

/* step 3 of q06y: truncate, stream delete, link, delete, folder rename */
static int rp_q06y_s3(struct rp *r)
{
	u8 a[32], b[32], s1[8];
	u64 tm = rp_dir(r, "tm"), hl = rp_dir(r, "hl"), hm = rp_dir(r, "hm");
	int ret = 0;

	if (!tm || !hl || !hm)
		return -ENOENT;
	/* read-only off (Windows' attributes record), then SetLength down */
	RP_OP(refs_wns_setattr(r->tx, &r->wn, tm, a, asc16("t2.txt", a),
			       0x2, rp_time));
	RP_OP(refs_wns_setsize(r->tx, &r->wn, tm, a, asc16("t2.txt", a),
			       10, rp_time));
	RP_OP(refs_wns_stream_delete(r->tx, &r->wn, tm, a,
				     asc16("t3.txt", a), s1, asc16("s", s1),
				     rp_time));
	if (r->minor != 4)
		RP_OP(refs_wns_link(r->tx, &r->wn, hl, a, asc16("x.txt", a),
				    hm, b, asc16("y.txt", b), rp_time));
	/* the record again: a commit between (-EAGAIN otherwise) */
	if (!ret && r->minor != 4)
		ret = rp_mid(r);
	/* the first name (3.4: the file; 3.7: two names remain, Q-104) */
	RP_OP(refs_wns_unlink(r->tx, &r->wn, hl, a, asc16("x.txt", a),
			      rp_time));
	RP_OP(refs_wns_rename(r->tx, &r->wn, 0x600, a, asc16("tm", a), b,
			      asc16("tn", b), rp_time));
	return ret;
}

/* exp726 step 2 (3.14): a folder, then a file created and written */
static int rp_q21a_s2(struct rp *r)
{
	struct refs_wusn_hctx h = { 0 };
	struct refs_wns_new nw;
	u8 a[32], b[32];
	u64 e = 0;
	int ret = 0;

	RP_OP(refs_wns_mkdir(r->tx, &r->wn, &r->ids, 0x600, a,
			     asc16("e", a), rp_time, &e));
	if (ret || !e)
		return ret ? ret : -EIO;
	/* the new folder's table: a commit first, as 037 does between ops */
	ret = rp_mid(r);
	KUNIT_EXPECT_EQ(r->test, r->mid, 1u);
	if (ret)
		return ret;
	/* one handle: create, write, close (F-WR-032) */
	r->wn.usn_h = &h;
	RP_OP(refs_wns_create(r->tx, &r->wn, e, b, asc16("lower.txt", b),
			      rp_time, &nw));
	if (!ret)
		RP_OP(refs_wns_write(r->tx, &r->wn, e, b,
				     asc16("lower.txt", b), 0, rp_data, 64,
				     rp_time));
	if (!ret)
		RP_OP(refs_wns_usn_close(r->tx, &r->wn, e, b,
					 asc16("lower.txt", b), rp_time));
	r->wn.usn_h = NULL;
	return ret;
}

/*
 * The same as the kernel does it (spec 038, per-handle reasons): the
 * write's reason through the handle at write(2) (refs_wns_usn_note()),
 * the data at writeback without the journal, then the Close record;
 * Windows' records are the same
 */
static int rp_q21a_s2k(struct rp *r)
{
	struct refs_wusn_hctx h = { 0 };
	struct refs_wusn *j = r->wn.usn;
	struct refs_wns_new nw;
	u8 a[32], b[32];
	u64 e = 0;
	int ret = 0;

	RP_OP(refs_wns_mkdir(r->tx, &r->wn, &r->ids, 0x600, a,
			     asc16("e", a), rp_time, &e));
	if (ret || !e)
		return ret ? ret : -EIO;
	ret = rp_mid(r);
	if (ret)
		return ret;
	r->wn.usn_h = &h;
	RP_OP(refs_wns_create(r->tx, &r->wn, e, b, asc16("lower.txt", b),
			      rp_time, &nw));
	RP_OP(refs_wns_usn_note(r->tx, &r->wn, e, b, asc16("lower.txt", b),
				REFS_USN_DATA_EXTEND, rp_time));
	/* a second write through the handle: nothing new */
	RP_OP(refs_wns_usn_note(r->tx, &r->wn, e, b, asc16("lower.txt", b),
				REFS_USN_DATA_EXTEND, rp_time));
	KUNIT_EXPECT_EQ(r->test, refs_wns_usn_note(r->tx, &r->wn, e, b,
						   asc16("lower.txt", b),
						   REFS_USN_CLOSE, rp_time),
			-EINVAL);
	/* writeback: the data without a journal record */
	r->wn.usn = NULL;
	if (!ret)
		ret = refs_wns_write(r->tx, &r->wn, e, b,
				     asc16("lower.txt", b), 0, rp_data, 64,
				     rp_time);
	KUNIT_EXPECT_EQ(r->test, ret, 0);
	r->wn.usn = j;
	if (!ret)
		RP_OP(refs_wns_usn_close(r->tx, &r->wn, e, b,
					 asc16("lower.txt", b), rp_time));
	KUNIT_EXPECT_EQ(r->test, h.reasons, 0u);
	r->wn.usn_h = NULL;
	return ret;
}

struct rp_case {
	u16 run;
	u8 step;
	int (*op)(struct rp *r);
	u32 same;	/* records equal to Windows' */
	u32 refused;	/* operations refused (Q-104) */
};

static const struct rp_case rp_cases[] = {
	{ 232, 2, rp_q06y_s2, 2 + 4 + 4 + 6, 0 },
	{ 233, 2, rp_q06y_s2, 2 + 2 + 4 + 4 + 6, 0 },
	{ 234, 2, rp_q06y_s2, 1 + 2 + 4 + 4 + 6, 0 },
	{ 232, 3, rp_q06y_s3, 4 + 2 + 1 + 3, 0 },
	{ 233, 3, rp_q06y_s3, 4 + 2 + 1 + 2 + 3, 0 },
	{ 234, 3, rp_q06y_s3, 4 + 2 + 1 + 1 + 3, 0 },
	{ 726, 2, rp_q21a_s2, 2 + 3, 0 },
	{ 726, 2, rp_q21a_s2k, 2 + 3, 0 },
};

static void wusn_hooks(struct kunit *test)
{
	const char *dir = getenv("REFS_W20_DIR");
	u32 k, same = 0, want = 0, disk = 0, cases = 0;

	if (!dir)
		kunit_skip(test, "REFS_W20_DIR not set");
	memset(rp_data, 0x5A, sizeof(rp_data));
	for (k = 0; k < ARRAY_SIZE(rp_cases); k++) {
		const struct rp_case *c = &rp_cases[k];
		struct rp r = { .test = test };
		int ret = rp_open(&r, dir, c->run, c->step);

		if (ret == -ENOENT)
			continue;
		KUNIT_EXPECT_EQ(test, ret, 0);
		if (!ret)
			ret = c->op(&r);
		KUNIT_EXPECT_EQ(test, ret, 0);
		rp_close(&r, ret);
		printf("refs_wusn_grid: exp%u s%u: same %u/%u, other %u, refused %u/%u, disk %u\n",
		       c->run, c->step, r.same, c->same, r.diff, r.refused,
		       c->refused, r.disk);
		KUNIT_EXPECT_EQ(test, r.same, c->same);
		KUNIT_EXPECT_EQ(test, r.diff, 0u);
		KUNIT_EXPECT_EQ(test, r.refused, c->refused);
		KUNIT_EXPECT_EQ(test, r.disk, 1u);
		same += r.same;
		want += c->same;
		disk += r.disk;
		cases++;
	}
	printf("refs_wusn_grid: hooks: %u cases, records as Windows' %u of %u, disk %u\n",
	       cases, same, want, disk);
}

/*
 * Q-104 part 1 (F-USN-009 extended, F-USN-010) on the step 1 images of
 * q06y (EXP-232 3.4, EXP-233 3.7, EXP-234 3.14, journal on), the cases no
 * step image holds: each operation's records (reasons, names, parents,
 * file references) as the facts state them; the step commits and
 * dismounts cleanly and the records are on the disk (rp_close()).
 */
struct qrec {
	u32 reason;
	const char *name;	/* NULL: no name (F-USN-009) */
	u64 parent;		/* U64_MAX: not checked */
};

/*
 * run @call (once more after a commit on -EAGAIN), then check its records
 * against @want (NULL: none)
 */
static int q_op(struct rp *r, int (*call)(struct rp *r, void *arg),
		void *arg, const struct qrec *want)
{
	const struct refs_wusn_q *t, *q;
	u32 i, n0, n = 0;
	int ret;

	while (want && want[n].reason)
		n++;

	for (;;) {
		t = r->j->tail;
		n0 = r->j->queued;
		ret = call(r, arg);
		if (ret != -EAGAIN)
			break;
		ret = rp_mid(r);
		if (ret)
			return ret;
	}
	KUNIT_EXPECT_EQ(r->test, ret, 0);
	if (ret)
		return ret;
	KUNIT_EXPECT_EQ(r->test, r->j->queued - n0, n);
	q = n0 ? t->next : r->j->head;
	for (i = 0; i < n && q; i++, q = q->next) {
		u8 nm[64];
		u16 u = want[i].name ? asc16(want[i].name, nm) : 0;

		KUNIT_EXPECT_EQ(r->test, q->reason, want[i].reason);
		KUNIT_EXPECT_EQ(r->test, q->ent.name_units, u);
		KUNIT_EXPECT_EQ(r->test, memcmp(q->ent.name, nm, 2u * u), 0);
		if (want[i].parent != U64_MAX)
			KUNIT_EXPECT_EQ(r->test, q->ent.parent[1],
					want[i].parent);
		r->same++;
	}
	return 0;
}

struct qarg {
	u64 dir;
	const char *name;
	const char *sname;
	u64 val;
	u32 len;
	u64 to;
	const char *nname;
};

static int q_setsize(struct rp *r, void *p)
{
	struct qarg *a = p;
	u8 n[64];

	return refs_wns_setsize(r->tx, &r->wn, a->dir, n, asc16(a->name, n),
				a->val, rp_time);
}

static int q_write(struct rp *r, void *p)
{
	struct qarg *a = p;
	u8 n[64];

	return refs_wns_write(r->tx, &r->wn, a->dir, n, asc16(a->name, n),
			      a->val, rp_data, a->len, rp_time);
}

static int q_swrite(struct rp *r, void *p)
{
	struct qarg *a = p;
	u8 n[64], sn[32];

	return refs_wns_stream_write(r->tx, &r->wn, a->dir, n,
				     asc16(a->name, n), sn,
				     asc16(a->sname, sn),
				     a->len ? rp_data : NULL, a->len, rp_time);
}

static int q_sdel(struct rp *r, void *p)
{
	struct qarg *a = p;
	u8 n[64], sn[32];

	return refs_wns_stream_delete(r->tx, &r->wn, a->dir, n,
				      asc16(a->name, n), sn,
				      asc16(a->sname, sn), rp_time);
}

static int q_hide(struct rp *r, void *p)
{
	struct qarg *a = p;
	u8 n[64];

	return refs_wns_usn_hide(r->tx, &r->wn, a->dir, n, asc16(a->name, n),
				 rp_time);
}

static int q_unlink_open(struct rp *r, void *p)
{
	struct qarg *a = p;
	u8 n[64];
	int ret;

	r->wn.usn_open_delete = true;
	ret = refs_wns_unlink(r->tx, &r->wn, a->dir, n, asc16(a->name, n),
			      rp_time);
	r->wn.usn_open_delete = false;
	return ret;
}

static int q_setattr(struct rp *r, void *p)
{
	struct qarg *a = p;
	u8 n[64];

	return refs_wns_setattr(r->tx, &r->wn, a->dir, n, asc16(a->name, n),
				(u32)a->val, rp_time);
}

static int q_rename(struct rp *r, void *p)
{
	struct qarg *a = p;
	u8 n[64], nn[64];

	return refs_wns_rename(r->tx, &r->wn, a->dir, n, asc16(a->name, n),
			       nn, asc16(a->nname, nn), rp_time);
}

/* the records an operation must queue, ended by a reason of 0 */
#define QN(...) ((const struct qrec[]){ __VA_ARGS__, { 0 } })
#define C(x) ((x) | REFS_USN_CLOSE)

static int q104_case(struct rp *r)
{
	u64 tm = rp_dir(r, "tm"), ns = rp_dir(r, "ns"), hl = rp_dir(r, "hl");
	u64 hm = rp_dir(r, "hm");
	struct qarg t1 = { .dir = tm, .name = "t1.txt" };
	struct qarg t2 = { .dir = tm, .name = "t2.txt" };
	const u32 ext = REFS_USN_DATA_EXTEND, sc = REFS_USN_STREAM_CHANGE;
	const u32 tr = REFS_USN_DATA_TRUNC, ntr = REFS_USN_NAMED_DATA_TRUNC;
	const u32 hlc = REFS_USN_HARD_LINK, del = REFS_USN_FILE_DELETE;
	int ret;

	if (!tm || !ns || !hl || !hm)
		return -ENOENT;
	/* SetLength to 5, then to the same size: no record */
	t1.val = 5;
	ret = q_op(r, q_setsize, &t1, QN({ tr, "t1.txt", tm },
					 { C(tr), "t1.txt", tm }));
	if (!ret)
		ret = q_op(r, q_setsize, &t1, NULL);
	/* a write starting past the end: only "Data extend" */
	t1.val = 300;
	t1.len = 10;
	if (!ret)
		ret = q_op(r, q_write, &t1, QN({ ext, "t1.txt", tm },
					       { C(ext), "t1.txt", tm }));
	/* an empty named stream created, deleted: "Stream change" */
	t2.sname = "e";
	t2.len = 0;
	if (!ret)
		ret = q_op(r, q_swrite, &t2, QN({ sc, "t2.txt", tm },
						{ C(sc), "t2.txt", tm }));
	if (!ret)
		ret = q_op(r, q_sdel, &t2, QN({ sc, "t2.txt", tm },
					      { C(sc), "t2.txt", tm }));
	/* a stream with data rewritten to no data: "Named data truncation" */
	t2.sname = "d";
	t2.len = 100;
	if (!ret)
		ret = q_op(r, q_swrite, &t2,
			   QN({ sc, "t2.txt", tm }, { C(sc), "t2.txt", tm },
			      { REFS_USN_NAMED_DATA_EXTEND, "t2.txt", tm },
			      { C(REFS_USN_NAMED_DATA_EXTEND), "t2.txt", tm }));
	t2.len = 0;
	if (!ret)
		ret = q_op(r, q_swrite, &t2, QN({ ntr, "t2.txt", tm },
						{ C(ntr), "t2.txt", tm }));
	/* delete while open: 3.4, 3.7 one record at the last close */
	if (!ret && r->minor != 14)
		ret = q_op(r, q_hide, &t1, NULL);
	if (!ret && r->minor == 14)
		ret = q_op(r, q_hide, &t1, QN({ C(hlc), "t1.txt", tm }));
	if (!ret && r->minor != 14)
		ret = q_op(r, q_unlink_open, &t1, QN({ C(del), "t1.txt", tm }));
	if (!ret && r->minor == 14)
		ret = q_op(r, q_unlink_open, &t1, QN({ C(del), NULL, 0 }));
	if (ret || r->minor == 4)
		return ret;
	/* hl\\x.txt, a 0x40 record: changes through hm\\x2.txt name x.txt */
	{
		struct qarg x2 = { .dir = hm, .name = "x2.txt", .val = 0x20 };
		struct qarg xr = { .dir = hm, .name = "x2.txt", .to = hm,
				   .nname = "x2r.txt" };
		struct qarg x2r = { .dir = hm, .name = "x2r.txt" };

		ret = q_op(r, q_setattr, &x2,
			   QN({ REFS_USN_BASIC_INFO, "x.txt", hl },
			      { C(REFS_USN_BASIC_INFO), "x.txt", hl }));
		/* the rename of a link: as for a file with one name */
		if (!ret)
			ret = q_op(r, q_rename, &xr,
				   QN({ REFS_USN_RENAME_OLD, "x2.txt", hm },
				      { REFS_USN_RENAME_NEW, "x2r.txt", hm },
				      { C(REFS_USN_RENAME_NEW), "x2r.txt", hm }));
		/* one name of several deleted while open, the others stay */
		/* 3.14: a POSIX delete, the record at the unlink */
		if (!ret && r->minor == 7)
			ret = q_op(r, q_hide, &x2r, NULL);
		if (!ret && r->minor == 14)
			ret = q_op(r, q_hide, &x2r,
				   QN({ C(hlc), "x2r.txt", hm }));
		if (!ret && r->minor == 14)
			ret = q_op(r, q_unlink_open, &x2r, NULL);
		if (!ret && r->minor == 7)
			ret = q_op(r, q_unlink_open, &x2r,
				   QN({ hlc, "x2r.txt", hm },
				      { C(hlc), "x.txt", hl }));
	}
	return ret;
}

static void wusn_q104(struct kunit *test)
{
	static const u16 runs[] = { 232, 233, 234 };
	const char *dir = getenv("REFS_W20_DIR");
	u32 k, cases = 0;

	if (!dir)
		kunit_skip(test, "REFS_W20_DIR not set");
	memset(rp_data, 0x5A, sizeof(rp_data));
	for (k = 0; k < ARRAY_SIZE(runs); k++) {
		struct rp r = { .test = test };
		int ret = rp_open(&r, dir, runs[k], 2);

		if (ret == -ENOENT)
			continue;
		KUNIT_EXPECT_EQ(test, ret, 0);
		if (!ret)
			ret = q104_case(&r);
		KUNIT_EXPECT_EQ(test, ret, 0);
		rp_close(&r, ret);
		KUNIT_EXPECT_EQ(test, r.disk, 1u);
		printf("refs_wusn_grid: Q-104 on exp%u (3.%u): %u records as stated, disk %u\n",
		       runs[k], r.minor, r.same, r.disk);
		cases++;
	}
	if (!cases)
		kunit_skip(test, "no q06y images");
}

/*
 * F-USN-010, names deleted while a handle is open (Q-104 parts 3 and 4;
 * lab q104d, q104f, q104h): the cases of the fact through the core's
 * open periods (refs_wns_hopen(), refs_wns_hheld(), refs_wns_hhide(),
 * refs_wns_hclose(), the delete at the last close) as the drivers call
 * them, on step 1 of exp233 (3.7) and exp234 (3.14). Each operation has
 * its own time; the records of one call must carry it.
 */
static u64 hq_dir, hq_t;
static struct refs_wpend hq_pend;

struct ha {
	const char *name;
	const char *nname;
	struct refs_whandle wh;
	struct refs_wns_hgone g;
	u64 fd, fn;
	bool held, known;
};

static int hq_op(struct rp *r, int (*call)(struct rp *r, void *arg),
		 void *arg, const struct qrec *want)
{
	const struct refs_wusn_q *t, *q;
	u32 i, n0, n = 0;
	int ret;

	while (want && want[n].reason)
		n++;
	for (;;) {
		t = r->j->tail;
		n0 = r->j->queued;
		ret = call(r, arg);
		if (ret != -EAGAIN)
			break;
		ret = rp_mid(r);
		if (ret)
			return ret;
	}
	if (ret)
		return ret;
	KUNIT_EXPECT_EQ(r->test, r->j->queued - n0, n);
	q = n0 ? t->next : r->j->head;
	for (i = 0; i < n && q; i++, q = q->next) {
		u8 nm[64];
		u16 u = want[i].name ? asc16(want[i].name, nm) : 0;

		KUNIT_EXPECT_EQ(r->test, q->reason, want[i].reason);
		KUNIT_EXPECT_EQ(r->test, q->ent.name_units, u);
		KUNIT_EXPECT_EQ(r->test, memcmp(q->ent.name, nm, 2u * u), 0);
		KUNIT_EXPECT_EQ(r->test, q->ent.parent[1],
				want[i].name ? hq_dir : 0);
		KUNIT_EXPECT_EQ(r->test, q->ent.time, hq_t);
		r->same++;
	}
	return 0;
}

static int h_id(struct rp *r, const char *name, u64 *fd, u64 *fn)
{
	u8 n[64], nb[2 * REFS_NS_NAME_MAX];
	struct refs_file_id id;
	struct refs_entry e;
	bool changed;
	int ret;

	ret = refs_wns_lookup(r->tx, &r->wn, hq_dir, n, asc16(name, n), &e,
			      nb, &changed);
	if (ret)
		return ret;
	refs_entry_id(&e, &id);
	*fd = id.dir;
	*fn = id.number;
	return 0;
}

static int c_mk(struct rp *r, void *p)
{
	struct ha *a = p;
	struct refs_wns_new nw;
	u8 n[64];

	return refs_wns_create(r->tx, &r->wn, hq_dir, n, asc16(a->name, n),
			       hq_t, &nw);
}

static int c_ln(struct rp *r, void *p)
{
	struct ha *a = p;
	u8 n[64], nn[64];

	return refs_wns_link(r->tx, &r->wn, hq_dir, n, asc16(a->name, n),
			     hq_dir, nn, asc16(a->nname, nn), hq_t);
}

static int c_rename(struct rp *r, void *p)
{
	struct ha *a = p;
	u8 n[64], nn[64];

	return refs_wns_rename(r->tx, &r->wn, hq_dir, n, asc16(a->name, n),
			       nn, asc16(a->nname, nn), hq_t);
}

static int c_open(struct rp *r, void *p)
{
	struct ha *a = p;
	u8 n[64];
	int ret = h_id(r, a->name, &a->fd, &a->fn);

	if (ret)
		return ret;
	return refs_wns_hopen(&r->wn, a->fd, a->fn, hq_dir,
			      a->known ? n : NULL,
			      a->known ? asc16(a->name, n) : 0, &a->wh);
}

static int c_del(struct rp *r, void *p)
{
	struct ha *a = p;
	u64 fd, fn;
	u8 n[64];
	u16 u = asc16(a->name, n);
	int ret = h_id(r, a->name, &fd, &fn);

	if (ret)
		return ret;
	a->held = refs_wns_hheld(&r->wn, fd, fn, hq_dir, n, u);
	if (a->held)
		return refs_wns_hhide(r->tx, &r->wn, fd, fn, hq_dir, n, u,
				      hq_t);
	return refs_wns_unlink(r->tx, &r->wn, hq_dir, n, u, hq_t);
}

static int c_close(struct rp *r, void *p)
{
	struct ha *a = p;

	return refs_wns_hclose(r->tx, &r->wn, &a->wh, hq_t, &a->g);
}

/* the delete of the last name at the last close, as the drivers run it */
static int c_final(struct rp *r, void *p)
{
	struct ha *a = p;
	u8 n16[2 * REFS_NS_NAME_MAX];
	u64 dir = 0;
	u16 units = 0;
	int ret;

	ret = refs_wpend_drop(&hq_pend, a->fd, a->fn, &dir, n16, &units);
	if (ret)
		return ret;
	r->wn.usn_open_delete = true;
	ret = refs_wns_unlink(r->tx, &r->wn, dir, n16, units, hq_t);
	r->wn.usn_open_delete = false;
	if (ret)
		refs_wpend_add_name(&hq_pend, dir, n16, units, a->fd, a->fn);
	return ret;
}

/* 3.14 as refs-fuse runs it: the name hidden at the unlink */
static int c_hide14(struct rp *r, void *p)
{
	struct ha *a = p;
	u8 n[64];

	return refs_wns_usn_hide(r->tx, &r->wn, hq_dir, n, asc16(a->name, n),
				 hq_t);
}

static int c_unlink_open(struct rp *r, void *p)
{
	struct ha *a = p;
	u8 n[64];
	int ret;

	r->wn.usn_open_delete = true;
	ret = refs_wns_unlink(r->tx, &r->wn, hq_dir, n, asc16(a->name, n),
			      hq_t);
	r->wn.usn_open_delete = false;
	return ret;
}

/* one operation at its own time, records checked (NULL: none) */
#define HQ(call, arg, want) do {					\
	if (!ret) {							\
		hq_t += 10000000;					\
		ret = hq_op(r, call, arg, want);			\
		KUNIT_EXPECT_EQ(r->test, ret, 0);			\
	}								\
} while (0)
/* one operation whose records the case does not check */
#define HR(call, arg) do {						\
	if (!ret) {							\
		hq_t += 10000000;					\
		while ((ret = call(r, arg)) == -EAGAIN && !rp_mid(r))	\
			;						\
		KUNIT_EXPECT_EQ(r->test, ret, 0);			\
	}								\
} while (0)
#define HA(nm, ...) struct ha nm = { .known = true, __VA_ARGS__ }

static int q104h_v7(struct rp *r)
{
	const u32 hl = REFS_USN_HARD_LINK, del = REFS_USN_FILE_DELETE;
	int ret = 0;

	/* q104h: names a b c, one handle through a, a deleted, then closed */
	{
		HA(a, .name = "a1");
		HA(b, .name = "a1", .nname = "b1");
		HA(c, .name = "a1", .nname = "c1");

		HR(c_mk, &a);
		HR(c_ln, &b);
		HR(c_ln, &c);
		HQ(c_open, &a, NULL);
		HQ(c_del, &a, NULL);
		KUNIT_EXPECT_TRUE(r->test, a.held);
		HQ(c_close, &a, QN({ hl, "a1", 0 }, { C(hl), "b1", 0 }));
		KUNIT_EXPECT_TRUE(r->test, a.g.removed && !a.g.final);
	}
	/* the handle through b, b deleted: a remains first */
	{
		HA(a, .name = "a2");
		HA(b, .name = "a2", .nname = "b2");
		HA(c, .name = "a2", .nname = "c2");
		HA(hb, .name = "b2");

		HR(c_mk, &a);
		HR(c_ln, &b);
		HR(c_ln, &c);
		HQ(c_open, &hb, NULL);
		HQ(c_del, &hb, NULL);
		HQ(c_close, &hb, QN({ hl, "b2", 0 }, { C(hl), "a2", 0 }));
	}
	/* m c x: x deleted, c named (name-row order, not the oldest m) */
	{
		HA(m, .name = "m3");
		HA(c, .name = "m3", .nname = "c3");
		HA(x, .name = "m3", .nname = "x3");
		HA(hx, .name = "x3");

		HR(c_mk, &m);
		HR(c_ln, &c);
		HR(c_ln, &x);
		HQ(c_open, &hx, NULL);
		HQ(c_del, &hx, NULL);
		HQ(c_close, &hx, QN({ hl, "x3", 0 }, { C(hl), "c3", 0 }));
	}
	/* two handles on the deleted name: both records at the second close */
	{
		HA(a, .name = "a4");
		HA(b, .name = "a4", .nname = "b4");
		HA(h2, .name = "a4");

		HR(c_mk, &a);
		HR(c_ln, &b);
		HQ(c_open, &a, NULL);
		HQ(c_open, &h2, NULL);
		HQ(c_del, &a, NULL);
		HQ(c_close, &a, NULL);
		KUNIT_EXPECT_TRUE(r->test, !a.g.removed && !a.g.final);
		HQ(c_close, &h2, QN({ hl, "a4", 0 }, { C(hl), "b4", 0 }));
	}
	/* no handle: both records at the delete */
	{
		HA(a, .name = "a5");
		HA(b, .name = "a5", .nname = "b5");

		HR(c_mk, &a);
		HR(c_ln, &b);
		HQ(c_del, &a, QN({ hl, "a5", 0 }, { C(hl), "b5", 0 }));
		KUNIT_EXPECT_FALSE(r->test, a.held);
	}
	/* the handle on a name that stays: bare record at the delete */
	{
		HA(a, .name = "a6");
		HA(b, .name = "a6", .nname = "b6");
		HA(db, .name = "b6");

		HR(c_mk, &a);
		HR(c_ln, &b);
		HQ(c_open, &a, NULL);
		HQ(c_del, &db, QN({ hl, "b6", 0 }));
		KUNIT_EXPECT_FALSE(r->test, db.held);
		HQ(c_close, &a, QN({ C(hl), "a6", 0 }));
		KUNIT_EXPECT_FALSE(r->test, a.g.removed);
	}
	/* q104f: u v w, u and v deleted while held, closed v then u */
	{
		HA(u, .name = "u7");
		HA(v, .name = "u7", .nname = "v7");
		HA(w, .name = "u7", .nname = "w7");
		HA(hv, .name = "v7");

		HR(c_mk, &u);
		HR(c_ln, &v);
		HR(c_ln, &w);
		HQ(c_open, &u, NULL);
		HQ(c_open, &hv, NULL);
		HQ(c_del, &u, NULL);
		HQ(c_del, &hv, NULL);
		HQ(c_close, &hv, QN({ hl, "v7", 0 }));
		HQ(c_close, &u, QN({ C(hl), "w7", 0 }));
	}
	/* q104d: y z both deleted while held: the name of the last close */
	{
		HA(y, .name = "y8");
		HA(z, .name = "y8", .nname = "z8");
		HA(hz, .name = "z8");

		HR(c_mk, &y);
		HR(c_ln, &z);
		HQ(c_open, &y, NULL);
		HQ(c_open, &hz, NULL);
		HQ(c_del, &y, NULL);
		HQ(c_del, &hz, NULL);
		HQ(c_close, &y, QN({ hl, "y8", 0 }));
		HQ(c_close, &hz, NULL);
		KUNIT_EXPECT_TRUE(r->test, hz.g.final);
		HQ(c_final, &hz, QN({ C(del | hl), "z8", 0 }));
	}
	{
		HA(y, .name = "y9");
		HA(z, .name = "y9", .nname = "z9");
		HA(hz, .name = "z9");

		HR(c_mk, &y);
		HR(c_ln, &z);
		HQ(c_open, &y, NULL);
		HQ(c_open, &hz, NULL);
		HQ(c_del, &hz, NULL);
		HQ(c_del, &y, NULL);
		HQ(c_close, &hz, QN({ hl, "z9", 0 }));
		HQ(c_close, &y, NULL);
		KUNIT_EXPECT_TRUE(r->test, y.g.final);
		HQ(c_final, &y, QN({ C(del | hl), "y9", 0 }));
	}
	/* one name (a 0x30 record), one handle: "File delete | Close" */
	{
		HA(p, .name = "p10");

		HR(c_mk, &p);
		HQ(c_open, &p, NULL);
		HQ(c_del, &p, NULL);
		KUNIT_EXPECT_TRUE(r->test, p.held);
		HQ(c_close, &p, NULL);
		KUNIT_EXPECT_TRUE(r->test, p.g.final);
		HQ(c_final, &p, QN({ C(del), "p10", 0 }));
	}
	/* the last name of a 0x40 record, one handle, no other name went */
	{
		HA(a, .name = "a11");
		HA(b, .name = "a11", .nname = "b11");
		HA(db, .name = "b11");

		HR(c_mk, &a);
		HR(c_ln, &b);
		HQ(c_del, &db, QN({ hl, "b11", 0 }, { C(hl), "a11", 0 }));
		HQ(c_open, &a, NULL);
		HQ(c_del, &a, NULL);
		HQ(c_close, &a, NULL);
		KUNIT_EXPECT_TRUE(r->test, a.g.final);
		HQ(c_final, &a, QN({ C(del), "a11", 0 }));
	}
	/* a held name renamed: the handle follows it */
	{
		HA(a, .name = "a12");
		HA(b, .name = "a12", .nname = "b12");
		HA(rn, .name = "a12", .nname = "r12");
		HA(dr, .name = "r12");

		HR(c_mk, &a);
		HR(c_ln, &b);
		HQ(c_open, &a, NULL);
		HR(c_rename, &rn);
		HQ(c_del, &dr, NULL);
		KUNIT_EXPECT_TRUE(r->test, dr.held);
		HQ(c_close, &a, QN({ hl, "r12", 0 }, { C(hl), "b12", 0 }));
	}
	/* a handle whose name is not known: an unlink is refused */
	{
		HA(a, .name = "a13");
		HA(b, .name = "a13", .nname = "b13");
		struct ha u = { .name = "a13" };

		HR(c_mk, &a);
		HR(c_ln, &b);
		HQ(c_open, &u, NULL);
		if (!ret) {
			int e;

			hq_t += 10000000;
			while ((e = c_del(r, &a)) == -EAGAIN && !rp_mid(r))
				;
			KUNIT_EXPECT_EQ(r->test, e, -EOPNOTSUPP);
		}
		HQ(c_close, &u, NULL);
		HQ(c_del, &a, QN({ hl, "a13", 0 }, { C(hl), "b13", 0 }));
	}
	KUNIT_EXPECT_EQ(r->test, hq_pend.count, 0u);
	KUNIT_EXPECT_EQ(r->test, hq_pend.nfiles, 0u);
	return ret;
}

static int q104h_v14(struct rp *r)
{
	const u32 hl = REFS_USN_HARD_LINK, del = REFS_USN_FILE_DELETE;
	int ret = 0;

	/* no open periods on 3.14: the unlink is a POSIX delete */
	{
		HA(a, .name = "a1");
		HA(b, .name = "a1", .nname = "b1");

		HR(c_mk, &a);
		HR(c_ln, &b);
		HQ(c_open, &a, NULL);
		KUNIT_EXPECT_TRUE(r->test, !a.wh.f);
		KUNIT_EXPECT_FALSE(r->test, refs_wns_hperiods(&r->wn));
		/* the kernel: a name of an open file with others goes now */
		HQ(c_del, &a, QN({ C(hl), "a1", 0 }));
		HQ(c_close, &a, NULL);
	}
	/* refs-fuse: hidden at the unlink, the record then; none at close */
	{
		HA(a, .name = "a2");
		HA(b, .name = "a2", .nname = "b2");

		HR(c_mk, &a);
		HR(c_ln, &b);
		HQ(c_hide14, &a, QN({ C(hl), "a2", 0 }));
		HQ(c_unlink_open, &a, NULL);
	}
	/* both names deleted while one is open: the nameless record last */
	{
		HA(y, .name = "y3");
		HA(z, .name = "y3", .nname = "z3");
		HA(dz, .name = "z3");

		HR(c_mk, &y);
		HR(c_ln, &z);
		HQ(c_del, &y, QN({ C(hl), "y3", 0 }));
		HQ(c_hide14, &dz, QN({ C(hl), "z3", 0 }));
		HQ(c_unlink_open, &dz, QN({ C(del), NULL, 0 }));
	}
	return ret;
}

static void wusn_q104h(struct kunit *test)
{
	static const u16 runs[] = { 233, 234 };
	const char *dir = getenv("REFS_W20_DIR");
	u32 k, cases = 0;

	if (!dir)
		kunit_skip(test, "REFS_W20_DIR not set");
	for (k = 0; k < ARRAY_SIZE(runs); k++) {
		struct rp r = { .test = test };
		int ret = rp_open(&r, dir, runs[k], 2);

		if (ret == -ENOENT)
			continue;
		KUNIT_EXPECT_EQ(test, ret, 0);
		refs_wpend_init(&hq_pend);
		r.wn.pend = &hq_pend;
		hq_t = rp_time + 1000000000ULL;
		hq_dir = rp_dir(&r, "tm");
		KUNIT_EXPECT_NE(test, hq_dir, 0ULL);
		if (!ret && hq_dir)
			ret = r.minor == 7 ? q104h_v7(&r) : q104h_v14(&r);
		KUNIT_EXPECT_EQ(test, ret, 0);
		rp_close(&r, ret);
		refs_wpend_free(&hq_pend);
		KUNIT_EXPECT_EQ(test, r.disk, 1u);
		printf("refs_wusn_grid: Q-104 part 4, exp%u (3.%u): %u records, disk %u\n",
		       runs[k], r.minor, r.same, r.disk);
		cases++;
	}
	if (!cases)
		kunit_skip(test, "no q06y images");
}

/*
 * Q-105 (F-WR-123, F-WR-124) on step 1 of q06y (EXP-232 3.4, EXP-233 3.7,
 * EXP-234 3.14, journal on): a move over an existing name in another
 * folder writes the target's "File delete | Close" under its name, then
 * the move's three rename records; a target that keeps another name (3.7,
 * 3.14) one "Hard link change | Close" instead. A 3.4 move back home is
 * an ordinary move whose records keep the original file ID.
 */
static int x_mk(struct rp *r, u64 dir, const char *name)
{
	struct refs_wns_new nw;
	u8 n[64];
	int ret;

	do {
		ret = refs_wns_create(r->tx, &r->wn, dir, n, asc16(name, n),
				      rp_time, &nw);
	} while (ret == -EAGAIN && !rp_mid(r));
	return ret;
}

static int x_move(struct rp *r, void *p)
{
	struct qarg *a = p;
	u8 n[64], nn[64];

	return refs_wns_move(r->tx, &r->wn, a->dir, n, asc16(a->name, n),
			     a->to, nn, asc16(a->nname, nn), rp_time);
}

static int x_link(struct rp *r, void *p)
{
	struct qarg *a = p;
	u8 n[64], nn[64];

	return refs_wns_link(r->tx, &r->wn, a->dir, n, asc16(a->name, n),
			     a->to, nn, asc16(a->nname, nn), rp_time);
}

/* the file reference of the last record queued */
static void x_last_id(struct rp *r, u64 number, u64 dir)
{
	KUNIT_EXPECT_EQ(r->test, r->j->tail->ent.file[0], number);
	KUNIT_EXPECT_EQ(r->test, r->j->tail->ent.file[1], dir);
}

static int q105_case(struct rp *r)
{
	const u32 ro = REFS_USN_RENAME_OLD, rn = REFS_USN_RENAME_NEW;
	const u32 del = REFS_USN_FILE_DELETE, hlc = REFS_USN_HARD_LINK;
	u64 a = rp_dir(r, "tm"), b = rp_dir(r, "ns");
	struct qarg x = { .dir = a, .name = "q5s", .to = b, .nname = "q5t" };
	struct refs_entry e;
	struct refs_file_id id;
	u8 n[64], nb[2 * REFS_NS_NAME_MAX];
	bool ch;
	int ret;

	if (!a || !b)
		return -ENOENT;
	/*
	 * r1: A\s over B\t. Here and below the target has its name in
	 * another case: its record keeps that, the others have the name as
	 * given (F-WR-144)
	 */
	ret = x_mk(r, a, "q5s");
	if (!ret)
		ret = x_mk(r, b, "Q5T");
	if (!ret)
		ret = q_op(r, x_move, &x, QN({ C(del), "Q5T", b },
					     { ro, "q5s", a }, { rn, "q5t", b },
					     { C(rn), "q5t", b }));
	/* r3: A\s over A\t, the target first as across folders (Q-106 (1)) */
	if (!ret) {
		struct qarg y = { .dir = a, .name = "q5r", .nname = "q5w" };

		ret = x_mk(r, a, "q5r");
		if (!ret)
			ret = x_mk(r, a, "Q5w");
		if (!ret)
			ret = q_op(r, q_rename, &y, QN({ C(del), "Q5w", a },
						       { ro, "q5r", a },
						       { rn, "q5w", a },
						       { C(rn), "q5w", a }));
	}
	/* 3.4: a move back home keeps the original file ID (F-WR-123) */
	if (!ret && r->minor == 4) {
		struct qarg m1 = { .dir = a, .name = "q5m", .to = b,
				   .nname = "q5m" };
		struct qarg m2 = { .dir = b, .name = "q5m", .to = a,
				   .nname = "q5m2" };

		ret = x_mk(r, a, "q5m");
		if (!ret)
			ret = refs_wns_lookup(r->tx, &r->wn, a, n,
					      asc16("q5m", n), &e, nb, &ch);
		refs_entry_id(&e, &id);
		if (!ret)
			ret = q_op(r, x_move, &m1, QN({ ro, "q5m", a },
						      { rn, "q5m", b },
						      { C(rn), "q5m", b }));
		if (!ret)
			x_last_id(r, id.number, a);
		if (!ret)
			ret = q_op(r, x_move, &m2, QN({ ro, "q5m", b },
						      { rn, "q5m2", a },
						      { C(rn), "q5m2", a }));
		if (!ret)
			x_last_id(r, id.number, a);
		return ret;
	}
	if (ret || r->minor == 4)
		return ret;
	/* r5: a target with a second name keeps it */
	{
		struct qarg l = { .dir = b, .name = "q5u", .to = b,
				  .nname = "q5u2" };
		struct qarg y = { .dir = a, .name = "q5v", .to = b,
				  .nname = "q5U" };
		/* then its last name goes, over by a file of the same folder */
		struct qarg z = { .dir = b, .name = "q5x", .nname = "Q5u2" };

		ret = x_mk(r, b, "q5u");
		if (!ret)
			ret = x_mk(r, a, "q5v");
		if (!ret)
			ret = q_op(r, x_link, &l, QN({ C(hlc), "q5u2", b }));
		if (!ret)
			ret = q_op(r, x_move, &y, QN({ C(hlc), "q5u", b },
						     { ro, "q5v", a },
						     { rn, "q5U", b },
						     { C(rn), "q5U", b }));
		if (!ret)
			ret = x_mk(r, b, "q5x");
		if (!ret)
			ret = q_op(r, q_rename, &z, QN({ C(del), "q5u2", b },
						       { ro, "q5x", b },
						       { rn, "Q5u2", b },
						       { C(rn), "Q5u2", b }));
	}
	return ret;
}

static void wusn_q105(struct kunit *test)
{
	static const u16 runs[] = { 232, 233, 234 };
	const char *dir = getenv("REFS_W20_DIR");
	u32 k, cases = 0;

	if (!dir)
		kunit_skip(test, "REFS_W20_DIR not set");
	for (k = 0; k < ARRAY_SIZE(runs); k++) {
		struct rp r = { .test = test };
		int ret = rp_open(&r, dir, runs[k], 2);

		if (ret == -ENOENT)
			continue;
		KUNIT_EXPECT_EQ(test, ret, 0);
		if (!ret)
			ret = q105_case(&r);
		KUNIT_EXPECT_EQ(test, ret, 0);
		rp_close(&r, ret);
		KUNIT_EXPECT_EQ(test, r.disk, 1u);
		printf("refs_wusn_grid: Q-105 on exp%u (3.%u): %u records as stated, disk %u\n",
		       runs[k], r.minor, r.same, r.disk);
		cases++;
	}
	if (!cases)
		kunit_skip(test, "no q06y images");
}

/*
 * Q-111 (2) (F-USN-008): nothing on disk tells a moved file from a linked
 * file cut to one name; the delete of a last name is "File delete |
 * Close" on 3.7 and 3.14 for both, "Hard link change | Close" stays for a
 * delete that leaves another name
 */
static int x_unlink(struct rp *r, void *p)
{
	struct qarg *a = p;
	u8 n[64];

	return refs_wns_unlink(r->tx, &r->wn, a->dir, n, asc16(a->name, n),
			       rp_time);
}

static int q111_case(struct rp *r)
{
	const u32 ro = REFS_USN_RENAME_OLD, rn = REFS_USN_RENAME_NEW;
	const u32 del = REFS_USN_FILE_DELETE, hlc = REFS_USN_HARD_LINK;
	u64 a = rp_dir(r, "tm"), b = rp_dir(r, "ns");
	struct qarg m = { .dir = a, .name = "q11m", .to = b, .nname = "q11m" };
	struct qarg mb = { .dir = b, .name = "q11m" };
	struct qarg l = { .dir = a, .name = "q11h", .to = b, .nname = "q11h2" };
	struct qarg ha = { .dir = a, .name = "q11h" };
	struct qarg hb = { .dir = b, .name = "q11h2" };
	int ret;

	if (!a || !b)
		return -ENOENT;
	/* a moved file deleted: its last name */
	ret = x_mk(r, a, "q11m");
	if (!ret)
		ret = q_op(r, x_move, &m, QN({ ro, "q11m", a },
					     { rn, "q11m", b },
					     { C(rn), "q11m", b }));
	if (!ret)
		ret = q_op(r, x_unlink, &mb, QN({ C(del), "q11m", b }));
	/* a linked file: the first name while another remains, the last */
	if (!ret)
		ret = x_mk(r, a, "q11h");
	if (!ret)
		ret = q_op(r, x_link, &l, QN({ C(hlc), "q11h2", b }));
	if (!ret && r->minor == 14)
		ret = q_op(r, x_unlink, &ha, QN({ C(hlc), "q11h", a }));
	if (!ret && r->minor == 7)
		ret = q_op(r, x_unlink, &ha, QN({ hlc, "q11h", a },
						{ C(hlc), "q11h2", b }));
	if (!ret)
		ret = q_op(r, x_unlink, &hb, QN({ C(del), "q11h2", b }));
	return ret;
}

static void wusn_q111(struct kunit *test)
{
	static const u16 runs[] = { 233, 234 };
	const char *dir = getenv("REFS_W20_DIR");
	u32 k, cases = 0;

	if (!dir)
		kunit_skip(test, "REFS_W20_DIR not set");
	for (k = 0; k < ARRAY_SIZE(runs); k++) {
		struct rp r = { .test = test };
		int ret = rp_open(&r, dir, runs[k], 2);

		if (ret == -ENOENT)
			continue;
		KUNIT_EXPECT_EQ(test, ret, 0);
		if (!ret)
			ret = q111_case(&r);
		KUNIT_EXPECT_EQ(test, ret, 0);
		rp_close(&r, ret);
		KUNIT_EXPECT_EQ(test, r.disk, 1u);
		printf("refs_wusn_grid: Q-111 on exp%u (3.%u): %u records as stated, disk %u\n",
		       runs[k], r.minor, r.same, r.disk);
		cases++;
	}
	if (!cases)
		kunit_skip(test, "no q06y images");
}

static struct kunit_case refs_wusn_grid_cases[] = {
	KUNIT_CASE(wusn_grid),
	KUNIT_CASE(wusn_grid_v1x),
	KUNIT_CASE(wusn_settimes),
	KUNIT_CASE(wusn_hooks),
	KUNIT_CASE(wusn_q104),
	KUNIT_CASE(wusn_q104h),
	KUNIT_CASE(wusn_q105),
	KUNIT_CASE(wusn_q111),
	{}
};

static struct kunit_suite refs_wusn_grid_suite = {
	.name = "refs_wusn_grid",
	.test_cases = refs_wusn_grid_cases,
};

kunit_test_suite(refs_wusn_grid_suite);
