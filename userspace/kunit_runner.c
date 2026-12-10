// SPDX-License-Identifier: GPL-2.0-only
/*
 * kunit_runner.c - runs the KUnit-style suites in userspace and prints
 * KTAP-like output in the same shape as the kernel's KUnit.
 */
#include <setjmp.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <kunit/test.h>

#include "refs_pcache.h"
#include "refs_user.h"

#define MAX_SUITES 128

static struct kunit_suite *suites[MAX_SUITES];
static int nsuites;

void kunit_register_suite(struct kunit_suite *suite)
{
	if (nsuites == MAX_SUITES) {
		fprintf(stderr, "kunit_runner: too many suites\n");
		exit(2);
	}
	suites[nsuites++] = suite;
}

void kunit_report(struct kunit *test, bool ok, bool assert, const char *file,
		  int line, const char *what, long long left, long long right)
{
	if (ok)
		return;
	test->failed = true;
	printf("        # %s: %s failed at %s:%d: %s (%lld vs %lld)\n",
	       test->name, assert ? "ASSERTION" : "EXPECTATION", file, line,
	       what, left, right);
	if (assert)
		longjmp(test->abort, 1);
}

/* header of a kunit_kzalloc() block */
struct kunit_alloc {
	struct kunit_alloc *next;
	max_align_t data[];
};

void *kunit_kzalloc(struct kunit *test, size_t size, unsigned int gfp)
{
	struct kunit_alloc *a = calloc(1, sizeof(*a) + size);

	if (!a)
		return NULL;
	a->next = test->allocs;
	test->allocs = a;
	return a->data;
}

static void kunit_free_all(struct kunit *test)
{
	struct kunit_alloc *a = test->allocs, *next;

	for (; a; a = next) {
		next = a->next;
		free(a);
	}
	test->allocs = NULL;
}

void kunit_skip_case(struct kunit *test, const char *reason)
{
	test->skip_reason = reason;
	longjmp(test->abort, 1);
}

/*
 * The test state lives outside this stack frame: objects changed between
 * setjmp() and longjmp() must not be automatic variables of the function
 * that called setjmp().
 */
static struct kunit current_test;

static bool run_case(const struct kunit_case *c)
{
	memset(&current_test, 0, sizeof(current_test));
	current_test.name = c->name;
	if (!setjmp(current_test.abort))
		c->run_case(&current_test);
	kunit_free_all(&current_test);
	return current_test.failed;
}

static int run_suite(struct kunit_suite *s, int number)
{
	struct kunit_case *c;
	int total = 0, failed = 0, i = 0;

	for (c = s->test_cases; c->run_case; c++)
		total++;
	printf("    KTAP version 1\n    # Subtest: %s\n    1..%d\n", s->name,
	       total);
	for (c = s->test_cases; c->run_case; c++) {
		const char *only = getenv("REFS_TEST_CASES");
		bool bad;

		/* REFS_TEST_CASES: only the cases whose name starts with it */
		if (only && strncmp(c->name, only, strlen(only))) {
			printf("    ok %d %s # SKIP not selected\n", ++i, c->name);
			continue;
		}
		bad = run_case(c);

		if (current_test.skip_reason && !bad)
			printf("    ok %d %s # SKIP %s\n", ++i, c->name,
			       current_test.skip_reason);
		else
			printf("    %s %d %s\n", bad ? "not ok" : "ok", ++i,
			       c->name);
		if (bad)
			failed++;
	}
	printf("%s %d %s\n", failed ? "not ok" : "ok", number, s->name);
	return failed;
}

/* REFS_TEST_SUITES: run only the suites whose name starts with this */
static bool selected(const struct kunit_suite *s)
{
	const char *only = getenv("REFS_TEST_SUITES");

	return !only || !strncmp(s->name, only, strlen(only));
}

int main(void)
{
	int failed_suites = 0, n = 0, i;

	/* the refusal tests log on purpose; REFS_TEST_LOG=1 shows the lines */
	if (!getenv("REFS_TEST_LOG"))
		refs_user_set_log_quiet(true);
	/*
	 * the suites run without the verified-page cache, as the kernel's
	 * do; REFS_TEST_PCACHE=1 runs them all with it (spec 012 T005)
	 */
	refs_user_set_pcache(getenv("REFS_TEST_PCACHE") ?
			     (u64)REFS_PCACHE_DEFAULT_MB << 20 : 0);
	for (i = 0; i < nsuites; i++)
		n += selected(suites[i]);
	printf("KTAP version 1\n1..%d\n", n);
	for (i = 0, n = 0; i < nsuites; i++)
		if (selected(suites[i]) && run_suite(suites[i], ++n))
			failed_suites++;
	printf("# Totals: %d suites, %d failed\n", n, failed_suites);
	return failed_suites ? 1 : 0;
}
