// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wusn_test.c - KUnit tests of the change journal writer (spec 036
 * T001, T003, T005 (values), T006 to T008, T010 to T015 (memory sink),
 * T024): the null object, the reason values, the record encoder, page
 * skips and wraps, coalescing per handle, the per-version record sets
 * and a commit into an in-memory stream; the 3.1/3.2 journal stream's
 * written front (F-WR-132 W-13). Invented names only.
 */
#include <kunit/test.h>

#include "../refs_format.h"
#include "../refs_le.h"
#include "../refs_vbr.h"
#include "../refs_wext.h"
#include "../refs_wusn.h"

static u16 asc(const char *s, u8 *out)
{
	u16 n = 0;

	for (; *s; s++, n++)
		refs_put_le16(out + 2 * n, (u8)*s);
	return n;
}

static void ent_init(struct refs_wusn_ent *e, u8 *nb, const char *name,
		     u64 num)
{
	memset(e, 0, sizeof(*e));
	e->file[0] = num;
	e->file[1] = 0x600;
	e->parent[1] = 0x600;
	e->time = 0x01DC000000000000ull;
	e->attributes = 0x20;
	e->name = nb;
	e->name_units = asc(name, nb);
}

static const u64 zero4[4];

/* An in-memory journal stream and the +0x40 patches it saw */
struct msink {
	u8 *stream;
	u64 size;
	u32 writes;
	u64 last_usn[8];	/* by file number */
	u64 jid;
};

static int m_read(void *ctx, u64 off, u8 *page)
{
	struct msink *m = ctx;

	memcpy(page, m->stream + off, REFS_WUSN_PAGE);
	return 0;
}

static int m_write(void *ctx, u64 off, const u8 *page)
{
	struct msink *m = ctx;

	if (off % REFS_WUSN_PAGE || off + REFS_WUSN_PAGE > m->size)
		return -EIO;
	memcpy(m->stream + off, page, REFS_WUSN_PAGE);
	m->writes++;
	return 0;
}

static int m_patch(void *ctx, const u64 file[2], u64 usn, u64 jid)
{
	struct msink *m = ctx;

	if (file[0] >= ARRAY_SIZE(m->last_usn))
		return -ENOENT;
	m->last_usn[file[0]] = usn;
	m->jid = jid;
	return 0;
}

/* T001: every call on the null object returns 0 and changes nothing */
static void wusn_null(struct kunit *test)
{
	struct refs_wusn_hctx h = { .reasons = 0 };
	struct refs_wusn_ent e;
	u64 p[4] = { 1, 2, 3, 4 };
	u8 nb[64];

	ent_init(&e, nb, "a.txt", 1);
	KUNIT_EXPECT_EQ(test, refs_wusn_note(NULL, &h, &e, 0x4), 0);
	KUNIT_EXPECT_EQ(test, h.reasons, 0u);
	KUNIT_EXPECT_EQ(test, refs_wusn_note(NULL, NULL, &e, 0x100), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_close_handle(NULL, &h, &e), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_rename(NULL, &e, &e, &e), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_link(NULL, &e), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_unlink(NULL, REFS_WUSN_UL_LAST, &e,
					       NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_check(NULL, 0x4), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_commit(NULL, NULL), 0);
	refs_wusn_payload(NULL, p);
	KUNIT_EXPECT_EQ(test, p[0] | p[1] | p[2] | p[3], 0ull);
	refs_wusn_release(NULL);
}

/* T003: the values of F-USN-008; an unstated value refuses */
static void wusn_reasons(struct kunit *test)
{
	struct refs_wusn j;

	KUNIT_EXPECT_EQ(test, REFS_USN_DATA_EXTEND | REFS_USN_FILE_CREATE |
			REFS_USN_CLOSE, 0x80000102u);
	KUNIT_EXPECT_EQ(test, REFS_USN_DATA_OVERWRITE | REFS_USN_DATA_EXTEND,
			0x3u);
	KUNIT_EXPECT_EQ(test, REFS_USN_FILE_DELETE | REFS_USN_CLOSE,
			0x80000200u);
	KUNIT_EXPECT_EQ(test, REFS_USN_HARD_LINK | REFS_USN_CLOSE, 0x80010000u);
	KUNIT_EXPECT_EQ(test, REFS_USN_STREAM_CHANGE, 0x200000u);
	KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, 14, 7, 0x2000000, 0x2000000,
					     zero4), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_check(&j, 0x80000102u), 0);
	/* Q-103 part 8 (1): Data truncation, Named data overwrite, Security */
	KUNIT_EXPECT_EQ(test, REFS_USN_DATA_TRUNC, 0x4u);
	KUNIT_EXPECT_EQ(test, REFS_USN_NAMED_DATA_OVERWRITE, 0x10u);
	KUNIT_EXPECT_EQ(test, REFS_USN_SECURITY, 0x800u);
	KUNIT_EXPECT_EQ(test, refs_wusn_check(&j, 0x80000007u), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_check(&j, 0x80000004u), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_check(&j, 0x810), 0);
	/* a value F-USN-008 does not state */
	KUNIT_EXPECT_EQ(test, refs_wusn_check(&j, 0x8), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wusn_check(&j, 0x80), -EOPNOTSUPP);
}

/* T005: the FR-002 refusals of forged states */
static void wusn_init_refuse(struct kunit *test)
{
	const u64 m = 0x2000000;
	struct refs_wusn j;
	u64 p[4] = { 0, 0x1FB0, 0, 0 };

	KUNIT_EXPECT_EQ(test, refs_wusn_init(&j, 7, 1, m, m, p), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_init(&j, 7, 1, m, 2 * m, p),
			-EOPNOTSUPP);		/* grown journal */
	KUNIT_EXPECT_EQ(test, refs_wusn_init(&j, 7, 1, m, m + 512, p),
			-EOPNOTSUPP);
	p[0] = 0x2000;				/* Next below First */
	KUNIT_EXPECT_EQ(test, refs_wusn_init(&j, 7, 1, m, m, p), -EOPNOTSUPP);
	p[0] = 0;
	{
		/* First more than one stream below Next, or below W - E */
		u64 q[4] = { 0x1000, m + 0x2000, m, m };

		KUNIT_EXPECT_EQ(test, refs_wusn_init(&j, 7, 1, m, m, q),
				-EOPNOTSUPP);
		q[0] = 0x2000;
		KUNIT_EXPECT_EQ(test, refs_wusn_init(&j, 7, 1, m, m, q), 0);
	}
	p[1] = m + 8;				/* Next outside the stream */
	KUNIT_EXPECT_EQ(test, refs_wusn_init(&j, 7, 1, m, m, p), -EOPNOTSUPP);
	p[0] = 0x1015000;			/* EXP-156 after the first wrap */
	p[1] = 0x3014940;
	p[2] = m;
	p[3] = m;
	KUNIT_EXPECT_EQ(test, refs_wusn_init(&j, 14, 1, m, m, p), 0);
	p[2] = m + 512;				/* W not on a page */
	KUNIT_EXPECT_EQ(test, refs_wusn_init(&j, 14, 1, m, m, p), -EOPNOTSUPP);
	p[2] = m;
	p[3] = 0;				/* W without E */
	KUNIT_EXPECT_EQ(test, refs_wusn_init(&j, 14, 1, m, m, p), -EOPNOTSUPP);
}

/* T006: the layout of F-USN-003, the length rule of F-WR-060 part 3 */
static void wusn_encode(struct kunit *test)
{
	struct refs_wusn_ent e;
	u8 nb[2 * 255], rec[1024];
	u16 n;

	ent_init(&e, nb, "notes.txt", 0x2A);
	e.file[1] = 0x701;
	e.parent[1] = 0x701;
	KUNIT_ASSERT_EQ(test, refs_wusn_rec_encode(&e, 0x1FB0, 0x80000102u, rec,
						   sizeof(rec)), 96);
	KUNIT_EXPECT_EQ(test, refs_le32(rec), 96u);
	KUNIT_EXPECT_EQ(test, refs_le16(rec + 4), 3);
	KUNIT_EXPECT_EQ(test, refs_le16(rec + 6), 0);
	KUNIT_EXPECT_EQ(test, refs_le64(rec + 8), 0x2Aull);
	KUNIT_EXPECT_EQ(test, refs_le64(rec + 0x10), 0x701ull);
	KUNIT_EXPECT_EQ(test, refs_le64(rec + 0x18), 0ull);
	KUNIT_EXPECT_EQ(test, refs_le64(rec + 0x20), 0x701ull);
	KUNIT_EXPECT_EQ(test, refs_le64(rec + 0x28), 0x1FB0ull);
	KUNIT_EXPECT_EQ(test, refs_le32(rec + 0x38), 0x80000102u);
	KUNIT_EXPECT_EQ(test, refs_le32(rec + 0x3C), 0u);
	KUNIT_EXPECT_EQ(test, refs_le32(rec + 0x40), 0u);
	KUNIT_EXPECT_EQ(test, refs_le32(rec + 0x44), 0x20u);
	KUNIT_EXPECT_EQ(test, refs_le16(rec + 0x48), 18);
	KUNIT_EXPECT_EQ(test, refs_le16(rec + 0x4A), 76);
	KUNIT_EXPECT_EQ(test, memcmp(rec + 76, nb, 18), 0);
	KUNIT_EXPECT_EQ(test, rec[94] | rec[95], 0);
	for (n = 1; n <= 255; n++)
		KUNIT_EXPECT_EQ(test, refs_wusn_rec_len(n),
				(76u + 2u * n + 7u) / 8u * 8u);
	e.name_units = 0;
	KUNIT_EXPECT_EQ(test, refs_wusn_rec_encode(&e, 0, 1, rec, sizeof(rec)),
			80);
	e.name_units = 256;
	KUNIT_EXPECT_EQ(test, refs_wusn_rec_encode(&e, 0, 1, rec, sizeof(rec)),
			-EINVAL);
	e.name_units = 10;
	KUNIT_EXPECT_EQ(test, refs_wusn_rec_encode(&e, 0, 1, rec, 64), -ENOSPC);
}

/* T007: names of 1 to 255 units across page ends, USN = offset */
static void wusn_place(struct kunit *test)
{
	struct refs_wusn j;
	u64 usn, off, prev_end = 0;
	bool wr;
	u32 i, len;

	KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, 7, 1, 0x2000000, 0x2000000,
					     zero4), 0);
	for (i = 0; i < 3000; i++) {
		len = refs_wusn_rec_len((u16)(1 + i % 255));
		KUNIT_ASSERT_EQ(test, refs_wusn_place(&j, len, &usn, &off, &wr),
				0);
		KUNIT_EXPECT_FALSE(test, wr);
		KUNIT_EXPECT_EQ(test, usn, off);
		KUNIT_EXPECT_LE(test, off % 4096 + len, 4096ull);
		/* either right after the previous record or at the next page */
		if (usn != prev_end)
			KUNIT_EXPECT_EQ(test, usn, (prev_end + 4095) / 4096 * 4096);
		prev_end = usn + len;
		KUNIT_EXPECT_EQ(test, j.next, prev_end);
	}
}

/* T008: wraps in a stream of three pages; the First USN arithmetic */
static void wusn_wrap(struct kunit *test)
{
	const u64 sz = 3 * 4096;
	struct refs_wusn_ent e;
	struct refs_wusn j;
	u64 usn, off;
	u32 len = refs_wusn_rec_len(250), wraps = 0, i;
	u8 nb[2 * 250];
	bool wr;

	KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, 14, 1, sz, sz, zero4), 0);
	for (i = 0; i < 60; i++) {
		KUNIT_ASSERT_EQ(test, refs_wusn_place(&j, len, &usn, &off, &wr),
				0);
		KUNIT_EXPECT_EQ(test, refs_wusn_offset(&j, usn), off);
		if (wr) {
			wraps++;
			KUNIT_EXPECT_EQ(test, off, 0ull);
			KUNIT_EXPECT_EQ(test, usn, wraps * sz);
			KUNIT_EXPECT_EQ(test, j.w, wraps * sz);
			KUNIT_EXPECT_EQ(test, j.e, sz);
		}
	}
	KUNIT_EXPECT_GE(test, wraps, 2u);
	/* queued records keep First at Next minus the maximum, rounded */
	memset(nb, 'a', sizeof(nb));
	memset(&e, 0, sizeof(e));
	e.name = nb;
	e.name_units = 250;
	KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, 14, 1, sz, sz, zero4), 0);
	for (i = 0; i < 60; i++)
		KUNIT_ASSERT_EQ(test, refs_wusn_queue(&j, &e, 0x2), 0);
	KUNIT_EXPECT_EQ(test, j.first, (j.next - sz + 4095) / 4096 * 4096);
	KUNIT_EXPECT_EQ(test, j.last_usn, j.next - len);
	refs_wusn_release(&j);
	KUNIT_EXPECT_EQ(test, j.next, 0ull);
	/* EXP-156, F-WR-047 (2) */
	KUNIT_EXPECT_EQ(test, refs_wusn_first_usn(0x3014940, 0x2000000),
			0x1015000ull);
	KUNIT_EXPECT_EQ(test, refs_wusn_first_usn(0x30148D8, 0x2000000),
			0x1015000ull);
	KUNIT_EXPECT_EQ(test, refs_wusn_first_usn(0x60286D0, 0x2000000),
			0x4029000ull);
	KUNIT_EXPECT_EQ(test, refs_wusn_first_usn(0x6028600, 0x2000000),
			0x4029000ull);
	/* the reader's mapping (F-USN-005) for a USN below W */
	j.w = 0x6000000;
	j.e = 0x2000000;
	KUNIT_EXPECT_EQ(test, refs_wusn_offset(&j, 0x5000000), 0x1000000ull);
	KUNIT_EXPECT_EQ(test, refs_wusn_offset(&j, 0x6000010), 0x10ull);
}

/* Reasons of the queued records, in order */
static u32 qreasons(struct kunit *test, struct refs_wusn *j, u32 *out,
		    u32 max)
{
	struct msink m = { 0 };
	struct refs_wusn_sink s = { &m, m_read, m_write, m_patch };
	u64 off;
	u32 n = 0;

	m.size = 64 * 1024;
	m.stream = kunit_kzalloc(test, m.size, GFP_KERNEL);
	if (!m.stream)
		return 0;
	off = j->disk[1];
	if (refs_wusn_commit(j, &s))
		n = 0;
	while (off < j->next && n < max) {
		u32 len = refs_le32(m.stream + off);

		if (!len) {
			off = (off + 4096) & ~4095ull;
			continue;
		}
		out[n++] = refs_le32(m.stream + off + 0x38);
		off += len;
	}
	return n;
}

/* T010: coalescing per handle (F-WR-060 part 2, F-WR-032) */
static void wusn_coalesce(struct kunit *test)
{
	struct refs_wusn_hctx h = { 0 }, h2 = { 0 };
	struct refs_wusn_ent e;
	struct refs_wusn j;
	u32 r[16], n;
	u8 nb[64];

	ent_init(&e, nb, "f.bin", 1);
	KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, 14, 9, 0x10000, 0x10000,
					     zero4), 0);
	/* create, three writes and a time set on one handle */
	KUNIT_ASSERT_EQ(test, refs_wusn_note(&j, &h, &e, REFS_USN_FILE_CREATE),
			0);
	KUNIT_ASSERT_EQ(test, refs_wusn_note(&j, &h, &e, REFS_USN_DATA_EXTEND),
			0);
	KUNIT_ASSERT_EQ(test, refs_wusn_note(&j, &h, &e, REFS_USN_DATA_EXTEND),
			0);
	KUNIT_ASSERT_EQ(test, refs_wusn_note(&j, &h, &e, REFS_USN_DATA_EXTEND),
			0);
	KUNIT_ASSERT_EQ(test, refs_wusn_note(&j, &h, &e, REFS_USN_BASIC_INFO),
			0);
	KUNIT_ASSERT_EQ(test, refs_wusn_close_handle(&j, &h, &e), 0);
	KUNIT_EXPECT_EQ(test, h.reasons, 0u);
	/* two appends through two handles */
	refs_wusn_note(&j, &h, &e, REFS_USN_DATA_EXTEND);
	refs_wusn_close_handle(&j, &h, &e);
	refs_wusn_note(&j, &h2, &e, REFS_USN_DATA_EXTEND);
	refs_wusn_close_handle(&j, &h2, &e);
	/* a path operation: open, set times, close */
	refs_wusn_note(&j, NULL, &e, REFS_USN_BASIC_INFO);
	/* a handle without reasons writes no Close record */
	KUNIT_EXPECT_EQ(test, refs_wusn_close_handle(&j, &h, &e), 0);
	/* a reason without a stated value: refused, nothing queued */
	KUNIT_EXPECT_EQ(test, refs_wusn_note(&j, &h, &e, 0x8), -EOPNOTSUPP);
	n = qreasons(test, &j, r, ARRAY_SIZE(r));
	KUNIT_ASSERT_EQ(test, n, 10u);
	KUNIT_EXPECT_EQ(test, r[0], 0x100u);
	KUNIT_EXPECT_EQ(test, r[1], 0x102u);
	KUNIT_EXPECT_EQ(test, r[2], 0x8102u);
	KUNIT_EXPECT_EQ(test, r[3], 0x80008102u);
	KUNIT_EXPECT_EQ(test, r[4], 0x2u);
	KUNIT_EXPECT_EQ(test, r[5], 0x80000002u);
	KUNIT_EXPECT_EQ(test, r[6], 0x2u);
	KUNIT_EXPECT_EQ(test, r[7], 0x80000002u);
	KUNIT_EXPECT_EQ(test, r[8], 0x8000u);
	KUNIT_EXPECT_EQ(test, r[9], 0x80008000u);
}

/* T011, T013: rename over a file; parents of a move */
static void wusn_rename(struct kunit *test)
{
	struct refs_wusn_ent o, nw, t;
	struct refs_wusn j;
	u8 b1[64], b2[64], b3[64];
	u32 r[8];

	ent_init(&o, b1, "old.txt", 1);
	ent_init(&nw, b2, "new.txt", 1);
	nw.parent[1] = 0x705;
	ent_init(&t, b3, "new.txt", 2);
	KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, 7, 9, 0x10000, 0x10000,
					     zero4), 0);
	KUNIT_ASSERT_EQ(test, refs_wusn_rename(&j, &o, &nw, &t), 0);
	KUNIT_ASSERT_EQ(test, j.queued, 4u);
	KUNIT_EXPECT_EQ(test, j.head->ent.parent[1], 0x600ull);
	KUNIT_EXPECT_EQ(test, j.tail->ent.parent[1], 0x705ull);
	KUNIT_ASSERT_EQ(test, qreasons(test, &j, r, 8), 4u);
	/* the target's "File delete | Close" first (F-WR-124, Q-106 (1)) */
	KUNIT_EXPECT_EQ(test, r[0], 0x80000200u);
	KUNIT_EXPECT_EQ(test, r[1], 0x1000u);
	KUNIT_EXPECT_EQ(test, r[2], 0x2000u);
	KUNIT_EXPECT_EQ(test, r[3], 0x80002000u);
}

/* T012, T013, T024: the per-version unlink and link sets */
static void wusn_unlink(struct kunit *test)
{
	struct refs_wusn_ent a, b;
	struct refs_wusn j;
	u8 b1[64], b2[64];
	u32 r[8];

	ent_init(&a, b1, "n3a", 1);
	ent_init(&b, b2, "n3b", 1);
	/* 3.4: no links, no 0x40 file rows */
	KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, 4, 9, 0x10000, 0x10000,
					     zero4), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_link(&j, &a), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wusn_unlink(&j, REFS_WUSN_UL_ONE_OF, &a, &b),
			-EINVAL);
	/*
	 * the delete of an open file (F-USN-009, Q-104 part 1): nothing at
	 * the delete, one "File delete | Close" with the name at the last
	 * close
	 */
	KUNIT_EXPECT_EQ(test, refs_wusn_unlink(&j, REFS_WUSN_UL_OPEN_HIDE, &a,
					       NULL), 0);
	KUNIT_EXPECT_EQ(test, j.queued, 0u);
	KUNIT_EXPECT_EQ(test, refs_wusn_unlink(&j, REFS_WUSN_UL_OPEN, &a, NULL),
			0);
	KUNIT_ASSERT_EQ(test, j.queued, 1u);
	KUNIT_EXPECT_EQ(test, j.tail->ent.name_units, a.name_units);
	KUNIT_EXPECT_EQ(test, j.tail->ent.parent[1], a.parent[1]);
	KUNIT_ASSERT_EQ(test, qreasons(test, &j, r, 8), 1u);
	KUNIT_EXPECT_EQ(test, r[0], 0x80000200u);
	/* 3.7 */
	KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, 7, 9, 0x10000, 0x10000,
					     zero4), 0);
	refs_wusn_link(&j, &b);
	refs_wusn_unlink(&j, REFS_WUSN_UL_ONE_OF, &a, &b);
	refs_wusn_unlink(&j, REFS_WUSN_UL_LAST_LINKED, &b, NULL);
	KUNIT_EXPECT_EQ(test, refs_wusn_unlink(&j, REFS_WUSN_UL_OPEN_HIDE, &b,
					       NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_unlink(&j, REFS_WUSN_UL_OPEN, &b, NULL),
			0);
	KUNIT_EXPECT_PTR_EQ(test, j.head->next->ent.name,
			    (const u8 *)j.head->next->name);
	KUNIT_EXPECT_EQ(test, memcmp(j.head->next->next->name, b2, 6), 0);
	KUNIT_EXPECT_EQ(test, j.tail->ent.name_units, b.name_units);
	KUNIT_ASSERT_EQ(test, qreasons(test, &j, r, 8), 5u);
	KUNIT_EXPECT_EQ(test, r[0], 0x80010000u);
	KUNIT_EXPECT_EQ(test, r[1], 0x10000u);
	KUNIT_EXPECT_EQ(test, r[2], 0x80010000u);
	KUNIT_EXPECT_EQ(test, r[3], 0x80000200u);
	KUNIT_EXPECT_EQ(test, r[4], 0x80000200u);
	/* 3.14 */
	KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, 14, 9, 0x10000, 0x10000,
					     zero4), 0);
	refs_wusn_unlink(&j, REFS_WUSN_UL_ONE_OF, &a, &b);
	refs_wusn_unlink(&j, REFS_WUSN_UL_LAST_LINKED, &b, NULL);
	refs_wusn_unlink(&j, REFS_WUSN_UL_LAST, &b, NULL);
	/* F-USN-009: at the delete, then the nameless last record */
	KUNIT_EXPECT_EQ(test, refs_wusn_unlink(&j, REFS_WUSN_UL_OPEN_HIDE, &b,
					       NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_unlink(&j, REFS_WUSN_UL_OPEN, &b, NULL),
			0);
	KUNIT_EXPECT_EQ(test, j.tail->ent.name_units, 0);
	KUNIT_EXPECT_EQ(test, j.tail->ent.parent[0] | j.tail->ent.parent[1],
			0ull);
	KUNIT_EXPECT_EQ(test, j.tail->ent.file[0], b.file[0]);
	KUNIT_EXPECT_EQ(test, j.tail->off - j.tail->usn, 0ull);
	{
		u8 rec[96];

		KUNIT_EXPECT_EQ(test, refs_wusn_rec_encode(&j.tail->ent, 0,
							   j.tail->reason, rec,
							   sizeof(rec)), 80);
		KUNIT_EXPECT_EQ(test, refs_le16(rec + 0x4A), 0x4C);
		KUNIT_EXPECT_EQ(test, refs_le16(rec + 0x48), 0);
	}
	/* the file's attributes at that time (F-USN-009, Q-104 part 1) */
	b.attributes = 0x2020;
	KUNIT_EXPECT_EQ(test, refs_wusn_unlink(&j, REFS_WUSN_UL_OPEN, &b, NULL),
			0);
	KUNIT_EXPECT_EQ(test, j.tail->ent.attributes, 0x2020u);
	KUNIT_EXPECT_EQ(test, j.tail->ent.name_units, 0);
	KUNIT_ASSERT_EQ(test, qreasons(test, &j, r, 8), 6u);
	KUNIT_EXPECT_EQ(test, r[0], 0x80010000u);
	/* the last name: "File delete | Close" (F-USN-008 Q-111 (2)) */
	KUNIT_EXPECT_EQ(test, r[1], 0x80000200u);
	KUNIT_EXPECT_EQ(test, r[2], 0x80000200u);
	KUNIT_EXPECT_EQ(test, r[3], 0x80010000u);
	KUNIT_EXPECT_EQ(test, r[4], 0x80000200u);
	KUNIT_EXPECT_EQ(test, r[5], 0x80000200u);
}

/*
 * F-USN-010 (Q-104 parts 3 and 4): the records of names that go while the
 * file is open, 3.7 only: "Hard link change" with the name that goes,
 * "Hard link change | Close" with the first remaining one, "File delete |
 * Hard link change | Close" with the last name
 */
static void wusn_hold(struct kunit *test)
{
	static const u8 minors[] = { 4, 14 };
	struct refs_wusn_ent a, b;
	struct refs_wusn j;
	u8 b1[64], b2[64];
	u32 r[8], i;

	ent_init(&a, b1, "a", 1);
	ent_init(&b, b2, "b", 1);
	KUNIT_EXPECT_EQ(test, refs_wusn_unlink(NULL, REFS_WUSN_UL_HOLD_GO, &a,
					       NULL), 0);
	KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, 7, 9, 0x10000, 0x10000,
					     zero4), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_unlink(&j, REFS_WUSN_UL_HOLD_GO, &a,
					       NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_unlink(&j, REFS_WUSN_UL_HOLD_CLOSE,
					       NULL, NULL), -EINVAL);
	KUNIT_EXPECT_EQ(test, refs_wusn_unlink(&j, REFS_WUSN_UL_HOLD_CLOSE,
					       NULL, &b), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_unlink(&j, REFS_WUSN_UL_OPEN_GONE, &a,
					       NULL), 0);
	/* the names before the commit (qreasons() writes the queue out) */
	KUNIT_ASSERT_EQ(test, j.queued, 3u);
	KUNIT_EXPECT_EQ(test, memcmp(j.head->ent.name, b1, 2), 0);
	KUNIT_EXPECT_EQ(test, memcmp(j.head->next->ent.name, b2, 2), 0);
	KUNIT_EXPECT_EQ(test, memcmp(j.tail->ent.name, b1, 2), 0);
	KUNIT_EXPECT_EQ(test, j.tail->ent.parent[1], 0x600ull);
	KUNIT_ASSERT_EQ(test, qreasons(test, &j, r, 8), 3u);
	KUNIT_EXPECT_EQ(test, r[0], 0x00010000u);
	KUNIT_EXPECT_EQ(test, r[1], 0x80010000u);
	KUNIT_EXPECT_EQ(test, r[2], 0x80010200u);
	/* 3.4 and 3.14 have none of them */
	for (i = 0; i < ARRAY_SIZE(minors); i++) {
		KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, minors[i], 9, 0x10000,
						     0x10000, zero4), 0);
		KUNIT_EXPECT_EQ(test, refs_wusn_unlink(&j, REFS_WUSN_UL_HOLD_GO,
						       &a, NULL), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wusn_unlink(&j,
						       REFS_WUSN_UL_HOLD_CLOSE,
						       NULL, &b), -EINVAL);
		KUNIT_EXPECT_EQ(test, refs_wusn_unlink(&j,
						       REFS_WUSN_UL_OPEN_GONE,
						       &a, NULL), -EINVAL);
		KUNIT_EXPECT_EQ(test, j.queued, 0u);
	}
}

/*
 * F-USN-008 (Q-103 part 8 (1)): SetLength down in a later open gives
 * 0x4, then 0x80000004; extend, write and shrink in one open end in 0x7,
 * then 0x80000007 (the new reasons join as F-WR-060 part 2 states)
 */
static void wusn_trunc(struct kunit *test)
{
	struct refs_wusn_hctx h = { 0 };
	struct refs_wusn_ent e;
	struct refs_wusn j;
	u8 b[64];
	u32 r[8];

	ent_init(&e, b, "d5.bin", 3);
	KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, 14, 9, 0x10000, 0x10000,
					     zero4), 0);
	KUNIT_ASSERT_EQ(test, refs_wusn_note(&j, &h, &e, REFS_USN_DATA_TRUNC),
			0);
	KUNIT_ASSERT_EQ(test, refs_wusn_close_handle(&j, &h, &e), 0);
	refs_wusn_note(&j, &h, &e, REFS_USN_DATA_EXTEND);
	refs_wusn_note(&j, &h, &e, REFS_USN_DATA_OVERWRITE);
	refs_wusn_note(&j, &h, &e, REFS_USN_DATA_TRUNC);
	refs_wusn_note(&j, &h, &e, REFS_USN_DATA_TRUNC);	/* repeated */
	refs_wusn_close_handle(&j, &h, &e);
	KUNIT_ASSERT_EQ(test, qreasons(test, &j, r, 8), 6u);
	KUNIT_EXPECT_EQ(test, r[0], 0x4u);
	KUNIT_EXPECT_EQ(test, r[1], 0x80000004u);
	KUNIT_EXPECT_EQ(test, r[2], 0x2u);
	KUNIT_EXPECT_EQ(test, r[3], 0x3u);
	KUNIT_EXPECT_EQ(test, r[4], 0x7u);
	KUNIT_EXPECT_EQ(test, r[5], 0x80000007u);
}

/* T017: the commit signal at a quarter of the maximum size */
static void wusn_want_commit(struct kunit *test)
{
	struct refs_wusn_ent e;
	struct refs_wusn j;
	u8 b[64];
	u32 i;

	KUNIT_EXPECT_FALSE(test, refs_wusn_want_commit(NULL));
	ent_init(&e, b, "a", 1);		/* 80-byte records */
	KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, 14, 9, 0x10000, 0x10000,
					     zero4), 0);
	for (i = 0; i < 204; i++)
		KUNIT_ASSERT_EQ(test, refs_wusn_queue(&j, &e, 0x100), 0);
	KUNIT_EXPECT_EQ(test, j.queued_bytes, 16320u);
	KUNIT_EXPECT_FALSE(test, refs_wusn_want_commit(&j));
	KUNIT_ASSERT_EQ(test, refs_wusn_queue(&j, &e, 0x100), 0);
	KUNIT_EXPECT_TRUE(test, refs_wusn_want_commit(&j));
	refs_wusn_release(&j);
	KUNIT_EXPECT_FALSE(test, refs_wusn_want_commit(&j));
}

/* T015: a commit into a stream that already holds records */
static void wusn_commit(struct kunit *test)
{
	struct msink m = { 0 };
	struct refs_wusn_sink s = { &m, m_read, m_write, m_patch };
	struct refs_wusn_hctx h = { 0 };
	struct refs_wusn_ent e, f;
	u64 p[4] = { 0, 0xFC0, 0, 0 };
	struct refs_wusn j;
	u8 b1[64], b2[64], rec[128];
	int i;

	m.size = 16384;
	m.stream = kunit_kzalloc(test, m.size, GFP_KERNEL);
	KUNIT_ASSERT_NOT_NULL(test, m.stream);
	memset(m.stream, 0xA5, m.size);		/* old bytes after Next */
	ent_init(&e, b1, "d1", 3);
	ent_init(&f, b2, "longer-name.dat", 4);
	KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, 7, 0x01DC1234, m.size, m.size,
					     p), 0);
	refs_wusn_note(&j, &h, &e, REFS_USN_FILE_CREATE);
	refs_wusn_close_handle(&j, &h, &e);
	refs_wusn_note(&j, NULL, &f, REFS_USN_BASIC_INFO);
	KUNIT_ASSERT_EQ(test, refs_wusn_commit(&j, &s), 0);
	KUNIT_EXPECT_EQ(test, j.queued, 0u);
	/* bytes below Next untouched */
	for (i = 0; i < 0xFC0; i++)
		KUNIT_ASSERT_EQ(test, m.stream[i], 0xA5);
	/* 0xFC0 + 80 crosses the page: the first record starts at 0x1000 */
	KUNIT_EXPECT_EQ(test, m.stream[0xFC0], 0);	/* zeroed tail */
	KUNIT_EXPECT_EQ(test, m.last_usn[3], 0x1050ull);
	KUNIT_EXPECT_EQ(test, m.jid, 0x01DC1234ull);
	KUNIT_ASSERT_EQ(test, refs_wusn_rec_encode(&e, 0x1000, 0x100, rec,
						   sizeof(rec)), 80);
	KUNIT_EXPECT_EQ(test, memcmp(m.stream + 0x1000, rec, 80), 0);
	KUNIT_EXPECT_EQ(test, m.last_usn[4], 0x1000ull + 160 + 112);
	KUNIT_EXPECT_EQ(test, j.next, 0x1000ull + 160 + 224);
	/* the rest of the page after Next is zero */
	for (i = 0x1000 + 384; i < 0x2000; i++)
		KUNIT_ASSERT_EQ(test, m.stream[i], 0);
	KUNIT_EXPECT_EQ(test, m.stream[0x2000], 0xA5);
	refs_wusn_payload(&j, p);
	KUNIT_EXPECT_EQ(test, p[1], j.next);
	KUNIT_EXPECT_EQ(test, p[0] | p[2] | p[3], 0ull);
	/* a sink error keeps the committed state; release drops the queue */
	m.size = 0;
	refs_wusn_note(&j, NULL, &f, REFS_USN_BASIC_INFO);
	KUNIT_EXPECT_EQ(test, j.last_usn, 0x1000ull + 384 + 112);
	KUNIT_EXPECT_EQ(test, refs_wusn_commit(&j, &s), -EIO);
	KUNIT_EXPECT_EQ(test, j.queued, 2u);
	refs_wusn_payload(&j, p);
	KUNIT_EXPECT_EQ(test, p[1], 0x1000ull + 384);
	refs_wusn_release(&j);
	KUNIT_EXPECT_EQ(test, j.queued, 0u);
	KUNIT_EXPECT_EQ(test, j.next, 0x1000ull + 384);
}

/* An operation that fails drops its own records only */
static void wusn_rollback(struct kunit *test)
{
	struct refs_wusn_mark mk;
	struct refs_wusn_ent e;
	struct refs_wusn j;
	u8 nb[64];

	ent_init(&e, nb, "r.txt", 1);
	KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, 7, 9, 0x10000, 0x10000,
					     zero4), 0);
	refs_wusn_note(&j, NULL, &e, REFS_USN_BASIC_INFO);
	refs_wusn_mark(&j, &mk);
	refs_wusn_note(&j, NULL, &e, REFS_USN_BASIC_INFO);
	KUNIT_EXPECT_EQ(test, j.queued, 4u);
	refs_wusn_rollback(&j, &mk);
	KUNIT_EXPECT_EQ(test, j.queued, 2u);
	KUNIT_EXPECT_EQ(test, j.next, 176ull);
	KUNIT_EXPECT_EQ(test, j.last_usn, 88ull);
	KUNIT_EXPECT_NULL(test, j.tail->next);
	refs_wusn_mark(&j, &mk);
	refs_wusn_release(&j);
	refs_wusn_mark(&j, &mk);
	refs_wusn_note(&j, NULL, &e, REFS_USN_BASIC_INFO);
	refs_wusn_rollback(&j, &mk);
	KUNIT_EXPECT_NULL(test, j.head);
	KUNIT_EXPECT_EQ(test, j.next, 0ull);
}

/* 3.1/3.2: the written clusters a journal needs (F-WR-132 W-13) */
static void wusn_need31(struct kunit *test)
{
	struct refs_wusn j = {};
	bool wr;
	u64 usn, off;

	KUNIT_EXPECT_EQ(test, refs_wusn_written_need(NULL), 0ull);
	KUNIT_ASSERT_EQ(test, refs_wusn_init(&j, 1, 9, 0x8000, 0x8000,
					     zero4), 0);
	KUNIT_EXPECT_EQ(test, refs_wusn_written_need(&j), 0ull);
	j.unw = true;
	j.cluster_size = 4096;
	j.clusters = 8;
	KUNIT_EXPECT_EQ(test, refs_wusn_written_need(&j), 0ull);
	j.next = 1;
	KUNIT_EXPECT_EQ(test, refs_wusn_written_need(&j), 1ull);
	j.next = 0xF13C0;	/* the example Next USN of F-WR-132 */
	KUNIT_EXPECT_EQ(test, refs_wusn_written_need(&j), 0xF2ull);
	j.next = 0x2000;
	KUNIT_EXPECT_EQ(test, refs_wusn_written_need(&j), 2ull);
	j.cluster_size = 65536;
	KUNIT_EXPECT_EQ(test, refs_wusn_written_need(&j), 1ull);
	/* a wrap of a 3.1/3.2 journal is not stated: refused */
	j.next = 0x8000 - 0x10;
	KUNIT_EXPECT_EQ(test, refs_wusn_place(&j, 0x60, &usn, &off, &wr),
			-EOPNOTSUPP);
	j.unw = false;
	KUNIT_EXPECT_EQ(test, refs_wusn_place(&j, 0x60, &usn, &off, &wr), 0);
	KUNIT_EXPECT_TRUE(test, wr);
}

static void map31(struct kunit *test, struct refs_wext_map *m,
		  const struct refs_wext *r, u32 n)
{
	struct refs_wext_geom g;
	struct refs_vbr v = {};
	u32 i;

	v.major = 3;
	v.minor = 1;
	v.cluster_size = 4096;
	v.csum_type = REFS_CSUM_TYPE_DEFAULT;
	KUNIT_ASSERT_EQ(test, refs_wext_geom_get(&v, &g), 0);
	refs_wext_init(m, &g);
	for (i = 0; i < n; i++)
		KUNIT_ASSERT_EQ(test, refs_wext_add(m, &r[i]), 0);
}

static void expect_run(struct kunit *test, const struct refs_wext *e,
		       u64 vcn, u64 vlcn, u32 n, u16 flags)
{
	KUNIT_EXPECT_EQ(test, e->vcn, vcn);
	KUNIT_EXPECT_EQ(test, e->vlcn, vlcn);
	KUNIT_EXPECT_EQ(test, e->n, n);
	KUNIT_EXPECT_EQ(test, e->flags, flags);
}

/*
 * The split (F-WR-132 W-13): the written row takes the front's LCN, the
 * unwritten row moves up by the same count; the written rows become one
 */
static void wusn_split31(struct kunit *test)
{
	static const struct refs_wext fresh[] = {
		{ .vcn = 0, .vlcn = 0x18000, .n = 8192,
		  .flags = REFS_WEXT_UNWRITTEN },
	};
	/* one written row per commit, contiguous (Windows' other form) */
	static const struct refs_wext rows[] = {
		{ .vcn = 0, .vlcn = 0x100, .n = 1, .flags = REFS_WEXT_WRITTEN },
		{ .vcn = 1, .vlcn = 0x101, .n = 25, .flags = REFS_WEXT_WRITTEN },
		{ .vcn = 26, .vlcn = 0x11A, .n = 230,
		  .flags = REFS_WEXT_UNWRITTEN },
	};
	/* the unwritten part in two runs (the a-3.1 shape): refused */
	static const struct refs_wext two[] = {
		{ .vcn = 0, .vlcn = 0x200, .n = 2, .flags = REFS_WEXT_WRITTEN },
		{ .vcn = 2, .vlcn = 0x202, .n = 238,
		  .flags = REFS_WEXT_UNWRITTEN },
		{ .vcn = 240, .vlcn = 0x300, .n = 240,
		  .flags = REFS_WEXT_UNWRITTEN },
	};
	/* one LCN gap between the written and the unwritten run: refused */
	static const struct refs_wext gap[] = {
		{ .vcn = 0, .vlcn = 0x200, .n = 2, .flags = REFS_WEXT_WRITTEN },
		{ .vcn = 2, .vlcn = 0x210, .n = 30,
		  .flags = REFS_WEXT_UNWRITTEN },
	};
	struct refs_wext_map m;

	map31(test, &m, fresh, ARRAY_SIZE(fresh));
	KUNIT_EXPECT_EQ(test, refs_wusn_split31(&m, 0), 0);
	KUNIT_EXPECT_EQ(test, m.n, 1u);
	KUNIT_EXPECT_EQ(test, refs_wusn_split31(&m, 1), 0);
	KUNIT_ASSERT_EQ(test, m.n, 2u);
	expect_run(test, &m.r[0], 0, 0x18000, 1, REFS_WEXT_WRITTEN);
	expect_run(test, &m.r[1], 1, 0x18001, 8191, REFS_WEXT_UNWRITTEN);
	KUNIT_EXPECT_EQ(test, refs_wusn_split31(&m, 12), 0);
	KUNIT_ASSERT_EQ(test, m.n, 2u);
	expect_run(test, &m.r[0], 0, 0x18000, 12, REFS_WEXT_WRITTEN);
	expect_run(test, &m.r[1], 12, 0x1800C, 8180, REFS_WEXT_UNWRITTEN);
	/* below the written part, past the stream: refused, unchanged */
	KUNIT_EXPECT_EQ(test, refs_wusn_split31(&m, 11), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, refs_wusn_split31(&m, 8193), -EOPNOTSUPP);
	expect_run(test, &m.r[0], 0, 0x18000, 12, REFS_WEXT_WRITTEN);
	/* the whole stream written: one row */
	KUNIT_EXPECT_EQ(test, refs_wusn_split31(&m, 8192), 0);
	KUNIT_ASSERT_EQ(test, m.n, 1u);
	expect_run(test, &m.r[0], 0, 0x18000, 8192, REFS_WEXT_WRITTEN);
	refs_wext_free(&m);

	map31(test, &m, rows, ARRAY_SIZE(rows));
	KUNIT_EXPECT_EQ(test, refs_wusn_split31(&m, 26), 0);
	KUNIT_ASSERT_EQ(test, m.n, 2u);
	expect_run(test, &m.r[0], 0, 0x100, 26, REFS_WEXT_WRITTEN);
	expect_run(test, &m.r[1], 26, 0x11A, 230, REFS_WEXT_UNWRITTEN);
	refs_wext_free(&m);

	map31(test, &m, two, ARRAY_SIZE(two));
	KUNIT_EXPECT_EQ(test, refs_wusn_split31(&m, 3), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, m.n, 3u);
	refs_wext_free(&m);

	map31(test, &m, gap, ARRAY_SIZE(gap));
	KUNIT_EXPECT_EQ(test, refs_wusn_split31(&m, 3), -EOPNOTSUPP);
	KUNIT_EXPECT_EQ(test, m.n, 2u);
	refs_wext_free(&m);
}

static struct kunit_case refs_wusn_test_cases[] = {
	KUNIT_CASE(wusn_null),
	KUNIT_CASE(wusn_reasons),
	KUNIT_CASE(wusn_init_refuse),
	KUNIT_CASE(wusn_encode),
	KUNIT_CASE(wusn_place),
	KUNIT_CASE(wusn_wrap),
	KUNIT_CASE(wusn_coalesce),
	KUNIT_CASE(wusn_rename),
	KUNIT_CASE(wusn_unlink),
	KUNIT_CASE(wusn_hold),
	KUNIT_CASE(wusn_trunc),
	KUNIT_CASE(wusn_want_commit),
	KUNIT_CASE(wusn_commit),
	KUNIT_CASE(wusn_rollback),
	KUNIT_CASE(wusn_need31),
	KUNIT_CASE(wusn_split31),
	{}
};

static struct kunit_suite refs_wusn_test_suite = {
	.name = "refs_wusn",
	.test_cases = refs_wusn_test_cases,
};

kunit_test_suite(refs_wusn_test_suite);
