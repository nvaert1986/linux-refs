// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_upgrade_opts.c - libFuzzer harness for the command line of
 * refs-upgrade (spec 043 T005, SC-006): the input is cut at NUL bytes into
 * arguments and refs_upg_opts_parse() must never crash or read outside
 * them; what it accepts must satisfy the option rules (a target version of
 * 3.7 or 3.14, a target, --stop-after 0, 1, 3, 4 or 5 and never with
 * --check, a partition number within 1 to 65535).
 */
#include <string.h>

#include "fuzz_common.h"
#include "refs_upgrade.h"

#define MAX_ARGS	24

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	struct refs_upg_opts o;
	char err[REFS_UPG_ERR_LEN];
	char *copy, *argv[MAX_ARGS + 2];
	int argc = 1, ret;
	size_t i, start = 0;

	if (!size || size > 4096)
		return 0;
	copy = malloc(size + 1);
	if (!copy)
		return 0;
	memcpy(copy, data, size);
	copy[size] = 0;
	argv[0] = (char *)"refs-upgrade";
	for (i = 0; i <= size && argc <= MAX_ARGS; i++) {
		if (copy[i])
			continue;
		argv[argc++] = copy + start;
		start = i + 1;
	}
	argv[argc] = NULL;
	ret = refs_upg_opts_parse(argc, argv, &o, err, sizeof(err));
	if (ret == REFS_UPG_EXIT_USAGE) {
		FUZZ_ASSERT(strlen(err) < sizeof(err));
	} else {
		FUZZ_ASSERT(ret == 0);
		if (!o.help && !o.version) {
			/* spec 048: 3.4 is a target from 3.1 to 3.3 */
			FUZZ_ASSERT(o.to == 4 || o.to == 7 || o.to == 14);
			FUZZ_ASSERT(o.target);
			FUZZ_ASSERT(o.stop_after == 0 || o.stop_after == 1 ||
				    o.stop_after == 3 || o.stop_after == 4 ||
				    o.stop_after == 5);
			FUZZ_ASSERT(!o.check || !o.stop_after);
			FUZZ_ASSERT(o.partition <= 0xFFFF);
		}
	}
	free(copy);
	return 0;
}
