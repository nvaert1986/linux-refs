/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * kunit/test.h - userspace stand-in for the subset of the kernel's KUnit API
 * that the linux-refs core tests use, so the same test sources run in the
 * kernel (real KUnit) and in userspace (kunit_runner.c).
 *
 * Supported: struct kunit_case, KUNIT_CASE(), struct kunit_suite with .name
 * and .test_cases, kunit_test_suite(), KUNIT_EXPECT_* and KUNIT_ASSERT_* for
 * EQ, NE, LT, LE, GT, GE, TRUE, FALSE, NULL, NOT_NULL, PTR_EQ and MEMEQ,
 * kunit_kzalloc() (freed when the case ends) with GFP_KERNEL, kunit_skip().
 * Add more only together with a test that needs them.
 */
#ifndef REFS_USER_KUNIT_TEST_H
#define REFS_USER_KUNIT_TEST_H

#include <setjmp.h>
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

/**
 * struct kunit - state of one running test case
 * @name: case name
 * @failed: set when an expectation or assertion failed
 * @abort: jump target for failed assertions
 * @allocs: memory from kunit_kzalloc(), freed when the case ends
 * @skip_reason: set by kunit_skip(); the case is reported as skipped
 */
struct kunit {
	const char *name;
	bool failed;
	jmp_buf abort;
	void *allocs;
	const char *skip_reason;
};

void kunit_skip_case(struct kunit *test, const char *reason);
/* the reason must be a plain string in userspace */
#define kunit_skip(test, reason) kunit_skip_case(test, reason)

/* allocation flags are ignored in userspace */
#define GFP_KERNEL 0U

void *kunit_kzalloc(struct kunit *test, size_t size, unsigned int gfp);

/**
 * struct kunit_case - one test case
 * @run_case: the test function
 * @name: its name
 */
struct kunit_case {
	void (*run_case)(struct kunit *test);
	const char *name;
};

/**
 * struct kunit_suite - a named list of test cases ending with an empty entry
 * @name: suite name
 * @test_cases: the cases
 */
struct kunit_suite {
	const char name[256];
	struct kunit_case *test_cases;
};

#define KUNIT_CASE(fn) { .run_case = fn, .name = #fn }
/* The kernel marks long cases slow (a filter); here they simply run */
#define KUNIT_CASE_SLOW(fn) KUNIT_CASE(fn)

void kunit_register_suite(struct kunit_suite *suite);
void kunit_report(struct kunit *test, bool ok, bool assert, const char *file,
		  int line, const char *what, long long left, long long right);

#define kunit_test_suite(suite)						\
	static void __attribute__((constructor)) kunit_register_##suite(void) \
	{								\
		kunit_register_suite(&suite);				\
	}

#define KUNIT_BINARY_CHECK(test, assert, op, left, right) do {		\
	long long _l = (long long)(left);				\
	long long _r = (long long)(right);				\
	kunit_report(test, _l op _r, assert, __FILE__, __LINE__,	\
		     #left " " #op " " #right, _l, _r);			\
} while (0)

#define KUNIT_BOOL_CHECK(test, assert, cond) do {			\
	bool _c = !!(cond);						\
	kunit_report(test, _c, assert, __FILE__, __LINE__, #cond, _c, 1); \
} while (0)

#define KUNIT_EXPECT_EQ(t, l, r) KUNIT_BINARY_CHECK(t, false, ==, l, r)
#define KUNIT_EXPECT_NE(t, l, r) KUNIT_BINARY_CHECK(t, false, !=, l, r)
#define KUNIT_EXPECT_LT(t, l, r) KUNIT_BINARY_CHECK(t, false, <, l, r)
#define KUNIT_EXPECT_LE(t, l, r) KUNIT_BINARY_CHECK(t, false, <=, l, r)
#define KUNIT_EXPECT_GT(t, l, r) KUNIT_BINARY_CHECK(t, false, >, l, r)
#define KUNIT_EXPECT_GE(t, l, r) KUNIT_BINARY_CHECK(t, false, >=, l, r)
#define KUNIT_EXPECT_TRUE(t, c) KUNIT_BOOL_CHECK(t, false, c)
#define KUNIT_EXPECT_FALSE(t, c) KUNIT_BOOL_CHECK(t, false, !(c))
#define KUNIT_EXPECT_NULL(t, p) KUNIT_BOOL_CHECK(t, false, (p) == NULL)
#define KUNIT_EXPECT_NOT_NULL(t, p) KUNIT_BOOL_CHECK(t, false, (p) != NULL)
#define KUNIT_EXPECT_PTR_EQ(t, l, r) KUNIT_BOOL_CHECK(t, false, (l) == (r))
#define KUNIT_EXPECT_MEMEQ(t, l, r, n) \
	KUNIT_BOOL_CHECK(t, false, memcmp(l, r, n) == 0)
/* as the kernel's: strcmp() of two C strings (the strings not printed) */
#define KUNIT_EXPECT_STREQ(t, l, r) \
	KUNIT_BOOL_CHECK(t, false, strcmp(l, r) == 0)
#define KUNIT_EXPECT_STRNEQ(t, l, r) \
	KUNIT_BOOL_CHECK(t, false, strcmp(l, r) != 0)

/* the message is not printed in userspace */
#define KUNIT_EXPECT_EQ_MSG(t, l, r, fmt, ...) do {			\
	(void)(fmt);							\
	KUNIT_EXPECT_EQ(t, l, r);					\
} while (0)

#define KUNIT_ASSERT_EQ(t, l, r) KUNIT_BINARY_CHECK(t, true, ==, l, r)
#define KUNIT_ASSERT_NE(t, l, r) KUNIT_BINARY_CHECK(t, true, !=, l, r)
#define KUNIT_ASSERT_TRUE(t, c) KUNIT_BOOL_CHECK(t, true, c)
#define KUNIT_ASSERT_FALSE(t, c) KUNIT_BOOL_CHECK(t, true, !(c))
#define KUNIT_ASSERT_NOT_NULL(t, p) KUNIT_BOOL_CHECK(t, true, (p) != NULL)
#define KUNIT_ASSERT_STREQ(t, l, r) \
	KUNIT_BOOL_CHECK(t, true, strcmp(l, r) == 0)

#endif /* REFS_USER_KUNIT_TEST_H */
