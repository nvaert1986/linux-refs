// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_mkfs_opts.c - libFuzzer harness for the command line of mkfs.refs
 * (spec 040 T009, SC-004): the input is cut at NUL bytes into arguments and
 * refs_mkfs_opts_parse() must never crash or read outside them; what it
 * accepts must satisfy the rules of the option table (a version, a cluster
 * size of 4096 or 65536, a label of at most 32 code units, no Dev Drive
 * outside 3.14, a target).
 */
#include <string.h>

#include "fuzz_common.h"
#include "refs_mkfs.h"

#define MAX_ARGS	24

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	struct refs_mkfs_opts o;
	char err[REFS_MKFS_ERR_LEN];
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
	argv[0] = (char *)"mkfs.refs";
	for (i = 0; i <= size && argc <= MAX_ARGS; i++) {
		if (copy[i])
			continue;
		argv[argc++] = copy + start;
		start = i + 1;
	}
	argv[argc] = NULL;
	ret = refs_mkfs_opts_parse(argc, argv, &o, err, sizeof(err));
	if (ret == REFS_MKFS_EXIT_USAGE) {
		FUZZ_ASSERT(strlen(err) < sizeof(err));
	} else {
		FUZZ_ASSERT(ret == 0);
		if (!o.help && !o.version) {
			FUZZ_ASSERT(o.minor == 4 || o.minor == 7 || o.minor == 14);
			FUZZ_ASSERT(o.cluster_size == 4096 || o.cluster_size == 65536);
			FUZZ_ASSERT(o.label_len <= REFS_MKFS_LABEL_MAX);
			FUZZ_ASSERT(!o.dev_drive || o.minor == 14);
			FUZZ_ASSERT(!o.oracle_set || o.minor == 14);
			FUZZ_ASSERT(o.target);
			FUZZ_ASSERT(!o.sector_size || o.sector_size == 512 ||
				    o.sector_size == 4096);
		}
	}
	free(copy);
	return 0;
}
