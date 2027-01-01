// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_mkfs_opts.c - libFuzzer harness for the command line of mkfs.refs
 * (spec 040 T009, SC-004): the input is cut at NUL bytes into arguments and
 * refs_mkfs_opts_parse() must never crash or read outside them; what it
 * accepts must satisfy the rules of the option table (a version, a cluster
 * size of 4096 or 65536, a label of at most 32 code units, no Dev Drive
 * outside 3.14, a target). The versions: 3.4, 3.7, 3.14 (spec 040),
 * 3.1, 3.2, 3.3 (spec 047 FR-001) and 1.1 and 1.2 at 64 KiB clusters
 * (spec 059), in the shipped and the test build. With
 * --size, the layout of the accepted options is computed too (up to 4 TiB):
 * on 3.1 to 3.3 every run, the log, the control blocks and the reserved
 * containers lie inside the volume and apart, and the refusal of an H size
 * is a "not supported yet" text (spec 047 FR-008); on 1.1 and 1.2 (up to
 * 6 TiB) every fixed place lies inside the volume and no two are the same.
 */
#include <string.h>

#include "fuzz_common.h"
#include "refs_mkfs.h"
#include "refs_mkfs_v1x.h"
#include "refs_wver.h"

#define MAX_ARGS	24
#define MAX_LAYOUT	(4ULL << 40)
#define MAX_LAYOUT_1X	(6ULL << 40)	/* they have no limit at 3.75 TiB */

/* ReFS 1.1 and 1.2: every fixed place lies inside the volume, no two are one */
static void check_v1x(const struct refs_mkfs_v1x_layout *v)
{
	u64 n = v->nblocks;
	u32 i, k;

	FUZZ_ASSERT(refs_wver_rf1x(v->vkey) && n);
	for (i = 0; i < 3; i++)
		FUZZ_ASSERT(v->sb[i] < n);
	FUZZ_ASSERT(v->sb[0] != v->sb[1] && v->sb[1] != v->sb[2] &&
		    v->sb[0] != v->sb[2]);
	FUZZ_ASSERT(v->ck[0] < n && v->ck[1] < n && v->ck[0] != v->ck[1]);
	FUZZ_ASSERT(v->reserve < n && v->nreserve <= n - v->reserve);
	FUZZ_ASSERT(v->upcase <= n - REFS_MKFS_V1X_UPCASE_LEN);
	FUZZ_ASSERT(v->stream <= n - REFS_MKFS_V1X_STREAM_LEN);
	for (i = 0; i < REFS_MKFS_V1X_PAGES; i++) {
		FUZZ_ASSERT(v->page[i] < n);
		/* 0: this version has no such table */
		for (k = 0; k < i && v->page[i]; k++)
			FUZZ_ASSERT(v->page[i] != v->page[k]);
	}
	for (i = 0; i < REFS_W1X_TABS; i++) {
		FUZZ_ASSERT(v->root[i] < n);
		FUZZ_ASSERT(v->leaf[i] < n && v->nleaf[i] <= n - v->leaf[i]);
	}
}

static void check_layout(const struct refs_mkfs_opts *o)
{
	struct refs_mkfs_in in = { .minor = o->minor,
				   .cluster_size = o->cluster_size,
				   .sector_size = o->sector_size ? o->sector_size : 512,
				   .target_bytes = o->size,
				   .min_containers = o->min_containers };
	const struct refs_alloc_layout *al;
	struct refs_mkfs_layout l;
	char err[REFS_MKFS_ERR_LEN * 2], text[4096];
	u64 t, c;
	u32 i;

	if (!o->have_size ||
	    o->size > (refs_wver_rf1x(o->minor) ? MAX_LAYOUT_1X : MAX_LAYOUT) ||
	    refs_mkfs_layout_compute(&in, &l))
		return;
	if (l.v1x) {
		check_v1x(l.v1x);
		refs_mkfs_layout_free(&l);
		return;
	}
	al = &l.al;
	t = al->clusters;
	c = al->cont_clusters;
	if (l.is_old) {
		FUZZ_ASSERT(al->log_start < al->log_end && al->log_end <= t);
		FUZZ_ASSERT(al->log_start % c == 0 && al->log_end % c == 0);
		FUZZ_ASSERT(al->ctl[1] == al->ctl[0] + 1 && al->ctl[1] < t);
		FUZZ_ASSERT(l.old.band_end <= t && l.old.n22 && l.old.n20);
		FUZZ_ASSERT(l.old.nresv >= 1 && l.old.nresv <= 2);
		for (i = 0; i < l.old.nresv; i++) {
			FUZZ_ASSERT(l.old.resv[i] % c == 0 && l.old.resv[i] < t);
			FUZZ_ASSERT(l.old.resv[i] >= al->log_end ||
				    l.old.resv[i] < al->log_start);
			FUZZ_ASSERT(al->ctl[0] < l.old.resv[i] ||
				    al->ctl[0] >= l.old.resv[i] + c);
		}
		for (i = 0; i < l.old.n22; i++)
			FUZZ_ASSERT(l.old.r22[i].start + l.old.r22[i].len <= t);
		for (i = 0; i < l.old.n20; i++)
			FUZZ_ASSERT(l.old.r20[i].start + l.old.r20[i].len <= t);
		FUZZ_ASSERT(!refs_mkfs_layout_old_text(&l, text, sizeof(text)));
		if (refs_mkfs_ready_layout(&l, err, sizeof(err)))
			FUZZ_ASSERT(l.old.h &&
				    !strncmp(err, "not supported yet: ", 19));
	}
	refs_mkfs_layout_free(&l);
}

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
			/* for 1.1 and 1.2 the version key (spec 059) */
			FUZZ_ASSERT((o.minor >= 1 && o.minor <= 4) ||
				    o.minor == 7 || o.minor == 14 ||
				    refs_wver_rf1x(o.minor));
			FUZZ_ASSERT(!refs_wver_rf1x(o.minor) ||
				    o.cluster_size == 65536);
			FUZZ_ASSERT(refs_mkfs_ver_by_minor(o.minor));
			FUZZ_ASSERT(o.cluster_size == 4096 || o.cluster_size == 65536);
			FUZZ_ASSERT(o.label_len <= REFS_MKFS_LABEL_MAX);
			FUZZ_ASSERT(!o.dev_drive || o.minor == 14);
			FUZZ_ASSERT(!o.oracle_set || o.minor == 14);
			FUZZ_ASSERT(o.target);
			FUZZ_ASSERT(!o.sector_size || o.sector_size == 512 ||
				    o.sector_size == 4096);
			check_layout(&o);
		}
	}
	free(copy);
	return 0;
}
