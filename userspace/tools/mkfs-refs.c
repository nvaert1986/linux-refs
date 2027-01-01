// SPDX-License-Identifier: GPL-2.0-only
/*
 * mkfs.refs - make an empty ReFS 3.4, 3.7 or 3.14 volume as that version's
 * Windows formats it (spec 040). This file is the tool's main(): it parses
 * the command line, checks the target, computes the layout, shows the plan
 * and calls the build (refs_mkfs_build(), part G). Nothing is written before
 * every check passed; -n prints the layout and stops.
 *
 * Usage: see refs_mkfs_usage(). Exit status: 0 done, 1 refused by a check,
 * 2 usage, 3 I/O error.
 */
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_mkfs.h"
#include "refs_name.h"

#ifndef REFS_VERSION
#define REFS_VERSION "unknown"
#endif

#define NAME	"mkfs.refs"

static void plan_line(const struct refs_mkfs_opts *o,
		      const struct refs_mkfs_target *t,
		      const struct refs_mkfs_layout *l)
{
	char label[3 * REFS_MKFS_LABEL_MAX + 8] = "none";
	const struct refs_mkfs_ver *v = refs_mkfs_ver_by_minor(o->minor);

	if (o->label_len)
		refs_utf16_to_display(o->label, o->label_len, label,
				      sizeof(label));
	printf(NAME ": ReFS %s on %s: volume %" PRIu64 " MiB (target %" PRIu64
	       " MiB, rounded down to whole 64 MiB containers), cluster %u, sector %u, label %s, integrity %s%s\n",
	       v->name, t->path, l->volume_bytes >> 20, t->bytes >> 20,
	       o->cluster_size, t->sector_size, label,
	       o->integrity ? "on" : "off", o->dev_drive ? ", Dev Drive" : "");
}

int main(int argc, char **argv)
{
	char err[REFS_MKFS_ERR_LEN * 2];
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in;
	char text[8192];
	int ret;

#ifdef REFS_MKFS_TEST_VALUES
	refs_mkfs_testvals_enable();
#endif
	ret = refs_mkfs_opts_parse(argc, argv, &o, err, sizeof(err));
	if (ret) {
		fprintf(stderr, NAME ": %s\nusage: %s\n", err, refs_mkfs_usage());
		return ret;
	}
	if (o.version) {
		printf(NAME " (linux-refs) %s\n", REFS_VERSION);
		return 0;
	}
	if (o.help) {
		printf("usage: %s\n\n%s", refs_mkfs_usage(), refs_mkfs_help());
		return 0;
	}
	ret = refs_mkfs_dev_check(&o, NULL, &t, err, sizeof(err));
	if (ret) {
		fprintf(stderr, NAME ": %s\n", err);
		return ret;
	}
	if (t.sig != REFS_MKFS_SIG_NONE)
		fprintf(stderr, NAME ": warning: %s holds %s; it will be overwritten (-f)\n",
			t.path, refs_mkfs_sig_name(t.sig));
	in.minor = o.minor;
	in.target_bytes = t.bytes;
	in.cluster_size = o.cluster_size;
	in.sector_size = t.sector_size;
	in.min_containers = o.min_containers;
	ret = refs_mkfs_layout_compute(&in, &l);
	if (ret) {
		fprintf(stderr, NAME ": %s\n", refs_mkfs_why_text(l.why));
		return REFS_MKFS_EXIT_REFUSED;
	}
	if (!o.quiet)
		plan_line(&o, &t, &l);
	if (!o.quiet && refs_mkfs_note(o.minor))
		printf(NAME ": %s\n", refs_mkfs_note(o.minor));
	/* refusals apply to -n too: the plan shown is one that can be written */
	if (refs_mkfs_ready(&o, err, sizeof(err))) {
		fprintf(stderr, NAME ": %s\n", err);
		refs_mkfs_layout_free(&l);
		return REFS_MKFS_EXIT_REFUSED;
	}
	if (o.dry_run) {
		if (refs_mkfs_layout_text(&l, text, sizeof(text)))
			ret = REFS_MKFS_EXIT_IO;
		else
			fputs(text, stdout);
		refs_mkfs_layout_free(&l);
		return ret;
	}
	ret = refs_mkfs_build(&o, &t, &l, err, sizeof(err));
	if (ret)
		fprintf(stderr, NAME ": %s\n", err);
	refs_mkfs_layout_free(&l);
	return ret;
}
