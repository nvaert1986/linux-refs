// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_upgrade_testvals.c - what a test build of refs-upgrade adds (spec 043
 * T019). TEST ONLY: this file is in TEST_SRC and in the test build of the
 * tool (build/refs-upgrade.test), never in LIB_SRC, so no shipped binary
 * links it.
 *
 * It lets a step whose format questions are still open run on a volume
 * that carries mkfs.refs' test marker as its label, with the gaps' test
 * values: the parts a gap blocks are left out. The marker stays on the
 * volume, so the Windows runner (tests/lab/w20/wincheck.sh) refuses every
 * result of a test run.
 */
#include <stdlib.h>
#include <string.h>

#include "refs_upgrade.h"

#define MARKER		"MKFSTEST"
/*
 * Spec 048: the oracle compare of a step with an open gap (pairs.sh
 * --test-build) runs it on a copy of a Windows-made source, which has no
 * marker. Such a result is compared and deleted, never given to Windows.
 */
#define ORACLE_ENV	"REFS_UPG_ORACLE"

static const struct refs_upg_testvals refs_upg_testvals_data = {
	.marker = MARKER,
};

static const struct refs_upg_testvals refs_upg_testvals_oracle = {
	.marker = MARKER,
	.any_volume = true,
};

/**
 * refs_upg_testvals_enable() - switch to a test build
 */
void refs_upg_testvals_enable(void)
{
	const char *e = getenv(ORACLE_ENV);

	refs_upg_testvals = e && !strcmp(e, "1") ? &refs_upg_testvals_oracle :
			    &refs_upg_testvals_data;
}

/**
 * refs_upg_testvals_disable() - back to the shipped state
 */
void refs_upg_testvals_disable(void)
{
	refs_upg_testvals = NULL;
}
