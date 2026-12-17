// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_mkfs_testvals.c - what a test build of mkfs.refs adds (spec 040 block
 * D). TEST ONLY: this file is in TEST_SRC and in the test build of the tool
 * (build/mkfs.refs.test), never in LIB_SRC, so no shipped binary links it.
 *
 * Every format-time value now comes from the facts (Q-100), so a test build
 * no longer supplies values. It keeps two things the tests need:
 *  - the marker, written at the end of row 0x520 of objects 0x500 and 0x501
 *    and as the label without -L, so that the Windows runner
 *    (tests/lab/w20/wincheck.sh) refuses an image of a test build;
 *  - the test options (--seed, --time, --min-containers), which the option
 *    parser accepts only while refs_mkfs_testvals is set.
 */
#include "refs_mkfs.h"

#define MARKER		"MKFSTEST"

const struct refs_mkfs_testval refs_mkfs_testvals_table[] = {
	{ "040-T045", "TESTVAL-MARKER", MARKER },
	{ "040-T050", "TESTVAL-SEED-TIME", NULL },
	{ "F-WR-066", "TESTVAL-MIN-CONTAINERS", NULL },
};

static const struct refs_mkfs_testvals refs_mkfs_testvals_data = {
	.marker = MARKER,
};

/**
 * refs_mkfs_testvals_enable() - switch to a test build: marker and test options
 */
void refs_mkfs_testvals_enable(void)
{
	refs_mkfs_testvals = &refs_mkfs_testvals_data;
}

/**
 * refs_mkfs_testvals_disable() - back to the shipped state
 */
void refs_mkfs_testvals_disable(void)
{
	refs_mkfs_testvals = NULL;
}
