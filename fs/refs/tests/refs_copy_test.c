// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_copy_test.c - KUnit tests of the per-copy rescue and its mount
 * checks (spec 056 FR-023, FR-027 to FR-029). Memory devices stand in for
 * the views; the check accepts a range whose first byte is 'G'. Test data
 * is invented.
 */
#include <kunit/test.h>

#include "../refs_copy.h"
#include "../refs_shim.h"

#define LEN	64
#define DEVSZ	1024
#define OFF	512

/* a device of DEVSZ bytes: a fixed VBR area, then @fill at OFF */
static struct refs_dev *mkdev(struct kunit *test, u8 fill, u8 vbr)
{
	struct refs_dev *d;
	u8 *b = refs_zalloc(DEVSZ);

	KUNIT_ASSERT_NOT_NULL(test, b);
	memset(b, vbr, REFS_COPY_VBR_BYTES);
	memset(b + OFF, fill, LEN);
	KUNIT_ASSERT_EQ(test, refs_memdev_create(b, DEVSZ, &d), 0);
	refs_free(b);
	return d;
}

static int failing_read(struct refs_dev *dev, u64 off, void *buf, size_t len)
{
	return -EIO;
}

static const struct refs_dev_ops failing_ops = { .read = failing_read };

static int job_read(void *ctx, struct refs_dev *dev, u8 *buf)
{
	return refs_dev_read(dev, OFF, buf, LEN);
}

static bool job_verify(void *ctx, const u8 *buf)
{
	return buf[0] == 'G';
}

static void job_init(struct refs_copy_job *j)
{
	j->what = "test range";
	j->voff = OFF;
	j->len = LEN;
	j->read = job_read;
	j->verify = job_verify;
	j->ctx = NULL;
}

static void copies_init(struct refs_copies *c, struct refs_dev *a,
			struct refs_dev *b, struct refs_dev *x)
{
	memset(c, 0, sizeof(*c));
	c->dev[0] = a;
	c->dev[1] = b;
	c->dev[2] = x;
	c->n = x ? 3 : 2;
	c->name[0] = "view0";
	c->name[1] = "view1";
	c->name[2] = "view2";
	/* every line logged: the rate limit must not decide what is seen */
	c->always_log = true;
}

/* every byte of @d at OFF still @fill: nothing was written (FR-028) */
static void expect_unchanged(struct kunit *test, struct refs_dev *d, u8 fill)
{
	u8 b[LEN];
	int i;

	KUNIT_ASSERT_EQ(test, refs_dev_read(d, OFF, b, LEN), 0);
	for (i = 0; i < LEN; i++)
		KUNIT_EXPECT_EQ(test, b[i], fill);
}

static void served_from_second(struct kunit *test)
{
	struct refs_dev *a = mkdev(test, 'B', 1), *b = mkdev(test, 'G', 1);
	enum refs_copy_outcome o[REFS_COPIES_MAX];
	struct refs_copies c;
	struct refs_copy_job j;
	u8 out[LEN];

	copies_init(&c, a, b, NULL);
	job_init(&j);
	KUNIT_EXPECT_EQ(test, refs_copy_rescue(&c, &j, out, o), 0);
	KUNIT_EXPECT_EQ(test, out[0], 'G');
	KUNIT_EXPECT_EQ(test, out[LEN - 1], 'G');
	KUNIT_EXPECT_EQ(test, o[0], REFS_COPY_BAD);
	KUNIT_EXPECT_EQ(test, o[1], REFS_COPY_VERIFIES);
	KUNIT_EXPECT_EQ(test, c.served, 1ULL);
	KUNIT_EXPECT_EQ(test, c.unsaved, 0ULL);
	expect_unchanged(test, a, 'B');
	expect_unchanged(test, b, 'G');
	refs_dev_put(a);
	refs_dev_put(b);
}

static void first_good_wins(struct kunit *test)
{
	struct refs_dev *a = mkdev(test, 'G', 1), *b = mkdev(test, 'B', 1),
			*x = mkdev(test, 'G', 1);
	enum refs_copy_outcome o[REFS_COPIES_MAX];
	struct refs_copies c;
	struct refs_copy_job j;
	u8 out[LEN];

	copies_init(&c, a, b, x);
	job_init(&j);
	KUNIT_EXPECT_EQ(test, refs_copy_rescue(&c, &j, out, o), 0);
	KUNIT_EXPECT_EQ(test, o[0], REFS_COPY_VERIFIES);
	KUNIT_EXPECT_EQ(test, o[1], REFS_COPY_BAD);
	/* every view is read, also after one verified (FR-023) */
	KUNIT_EXPECT_EQ(test, o[2], REFS_COPY_VERIFIES);
	refs_dev_put(a);
	refs_dev_put(b);
	refs_dev_put(x);
}

static void none_verifies(struct kunit *test)
{
	struct refs_dev *a = mkdev(test, 'B', 1), *b = mkdev(test, 'X', 1);
	struct refs_copies c;
	struct refs_copy_job j;
	u8 out[LEN] = { 0 };

	copies_init(&c, a, b, NULL);
	job_init(&j);
	KUNIT_EXPECT_EQ(test, refs_copy_rescue(&c, &j, out, NULL), -EIO);
	KUNIT_EXPECT_EQ(test, out[0], 0);
	KUNIT_EXPECT_EQ(test, c.unsaved, 1ULL);
	refs_dev_put(a);
	refs_dev_put(b);
}

static void verifying_copies_differ(struct kunit *test)
{
	struct refs_dev *a = mkdev(test, 'G', 1), *b = mkdev(test, 'B', 1),
			*x = mkdev(test, 'G', 1);
	enum refs_copy_outcome o[REFS_COPIES_MAX];
	struct refs_copies c;
	struct refs_copy_job j;
	u8 out[LEN], last = 'H';

	/* view 2 also starts with 'G' but holds other bytes after it */
	refs_dev_put(x);
	{
		u8 *buf = refs_zalloc(DEVSZ);

		KUNIT_ASSERT_NOT_NULL(test, buf);
		memset(buf, 1, REFS_COPY_VBR_BYTES);
		memset(buf + OFF, 'G', LEN);
		buf[OFF + LEN - 1] = last;
		KUNIT_ASSERT_EQ(test, refs_memdev_create(buf, DEVSZ, &x), 0);
		refs_free(buf);
	}
	copies_init(&c, a, b, x);
	job_init(&j);
	KUNIT_EXPECT_EQ(test, refs_copy_rescue(&c, &j, out, o), -EIO);
	KUNIT_EXPECT_EQ(test, o[0], REFS_COPY_DIFFERS);
	KUNIT_EXPECT_EQ(test, o[1], REFS_COPY_BAD);
	KUNIT_EXPECT_EQ(test, o[2], REFS_COPY_DIFFERS);
	refs_dev_put(a);
	refs_dev_put(b);
	refs_dev_put(x);
}

static void device_error_on_one_view(struct kunit *test)
{
	struct refs_dev bad = { &failing_ops, NULL, DEVSZ, false };
	struct refs_dev *b = mkdev(test, 'G', 1);
	enum refs_copy_outcome o[REFS_COPIES_MAX];
	struct refs_copies c;
	struct refs_copy_job j;
	u8 out[LEN];

	copies_init(&c, &bad, b, NULL);
	job_init(&j);
	KUNIT_EXPECT_EQ(test, refs_copy_rescue(&c, &j, out, o), 0);
	KUNIT_EXPECT_EQ(test, o[0], REFS_COPY_IOERR);
	KUNIT_EXPECT_EQ(test, o[1], REFS_COPY_VERIFIES);
	refs_dev_put(b);
}

static void no_views(struct kunit *test)
{
	struct refs_copies c;
	struct refs_copy_job j;
	u8 out[LEN];

	memset(&c, 0, sizeof(c));
	job_init(&j);
	KUNIT_EXPECT_EQ(test, refs_copy_rescue(NULL, &j, out, NULL), -ENODEV);
	KUNIT_EXPECT_EQ(test, refs_copy_rescue(&c, &j, out, NULL), -ENODEV);
}

static void reported_once(struct kunit *test)
{
	struct refs_dev *a = mkdev(test, 'B', 1), *b = mkdev(test, 'G', 1);
	struct refs_copies c;
	struct refs_copy_job j;
	u8 out[LEN];

	copies_init(&c, a, b, NULL);
	job_init(&j);
	KUNIT_EXPECT_EQ(test, refs_copy_rescue(&c, &j, out, NULL), 0);
	KUNIT_EXPECT_EQ(test, refs_copy_rescue(&c, &j, out, NULL), 0);
	KUNIT_EXPECT_EQ(test, c.n_seen, 1U);
	KUNIT_EXPECT_EQ(test, c.served, 2ULL);
	j.voff = OFF + LEN;
	KUNIT_EXPECT_EQ(test, refs_copy_rescue(&c, &j, out, NULL), 0);
	KUNIT_EXPECT_EQ(test, c.n_seen, 2U);
	refs_dev_put(a);
	refs_dev_put(b);
}

static void mount_checks(struct kunit *test)
{
	struct refs_dev *m = mkdev(test, 'G', 1), *a = mkdev(test, 'G', 1),
			*b = mkdev(test, 'G', 1), *other = mkdev(test, 'G', 2),
			*small;
	struct refs_copies c;
	u8 buf[REFS_COPY_VBR_BYTES + 256];	/* not DEVSZ */

	memset(buf, 1, sizeof(buf));
	KUNIT_ASSERT_EQ(test, refs_memdev_create(buf, sizeof(buf), &small), 0);

	copies_init(&c, a, b, NULL);
	KUNIT_EXPECT_EQ(test, refs_copy_check(&c, m, false), 0);
	KUNIT_EXPECT_EQ(test, refs_copy_check(NULL, m, false), 0);
	/* views with nocsum: no checksum to choose by */
	KUNIT_EXPECT_EQ(test, refs_copy_check(&c, m, true), -EINVAL);
	/* one view: a mirror has 2 or 3 copies */
	c.n = 1;
	KUNIT_EXPECT_EQ(test, refs_copy_check(&c, m, false), -EINVAL);
	c.n = 4;
	KUNIT_EXPECT_EQ(test, refs_copy_check(&c, m, false), -EINVAL);
	/* the mounted device itself */
	copies_init(&c, a, m, NULL);
	KUNIT_EXPECT_EQ(test, refs_copy_check(&c, m, false), -EINVAL);
	/* another size */
	copies_init(&c, a, small, NULL);
	KUNIT_EXPECT_EQ(test, refs_copy_check(&c, m, false), -EINVAL);
	/* another volume: its VBR differs */
	copies_init(&c, a, other, NULL);
	KUNIT_EXPECT_EQ(test, refs_copy_check(&c, m, false), -EINVAL);
	refs_dev_put(m);
	refs_dev_put(a);
	refs_dev_put(b);
	refs_dev_put(other);
	refs_dev_put(small);
}

static void outcome_names(struct kunit *test)
{
	KUNIT_EXPECT_STREQ(test, refs_copy_outcome_name(REFS_COPY_VERIFIES),
			   "verifies");
	KUNIT_EXPECT_STREQ(test, refs_copy_outcome_name(REFS_COPY_BAD),
			   "bad checksum");
	KUNIT_EXPECT_STREQ(test, refs_copy_outcome_name(REFS_COPY_IOERR),
			   "device error");
	KUNIT_EXPECT_STREQ(test, refs_copy_outcome_name(REFS_COPY_DIFFERS),
			   "verifies but differs");
}

static struct kunit_case refs_copy_test_cases[] = {
	KUNIT_CASE(served_from_second),
	KUNIT_CASE(first_good_wins),
	KUNIT_CASE(none_verifies),
	KUNIT_CASE(verifying_copies_differ),
	KUNIT_CASE(device_error_on_one_view),
	KUNIT_CASE(no_views),
	KUNIT_CASE(reported_once),
	KUNIT_CASE(mount_checks),
	KUNIT_CASE(outcome_names),
	{}
};

static struct kunit_suite refs_copy_test_suite = {
	.name = "refs_copy",
	.test_cases = refs_copy_test_cases,
};

kunit_test_suite(refs_copy_test_suite);
