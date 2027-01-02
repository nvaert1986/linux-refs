// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_fsck_report.c - the report of fsck.refs (spec 058 FR-011, FR-012):
 * the findings of the strict checker grouped by kind of damage, with what
 * each kind means and whether it can be repaired. Userspace only.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "refs_ckpt.h"
#include "refs_fsck.h"
#include "refs_volume.h"
#include "refs_wver.h"

#define SHOWN	5U	/* findings of one kind that are printed */

static const struct {
	const char *title;
	const char *means;
} text[REFS_CLS_NR] = {
	[REFS_CLS_NONE] = {
		"Other damage",
		"This tool does not repair this kind. If files cannot be read, copy off what can be (refs-recover) and make the volume again."
	},
	[REFS_CLS_SUPB] = {
		"A copy of the superblock is bad",
		"The volume works from another copy. No file is affected."
	},
	[REFS_CLS_CKPT] = {
		"One of the two checkpoints is bad",
		"The volume works from the other one. The newest changes may be missing."
	},
	[REFS_CLS_OBJTAB] = {
		"One of the two object tables is bad",
		"The volume works from the other one. No file is affected."
	},
	[REFS_CLS_SYSTWIN] = {
		"One of the two volume information tables is bad",
		"The volume works from the other one. No file is affected."
	},
	[REFS_CLS_UPCASE] = {
		"One of the two upper case tables is bad",
		"The volume works from the other one. No file is affected."
	},
	[REFS_CLS_INTEG] = {
		"The integrity state table is bad",
		"Some versions of Windows refuse the volume. No file is affected."
	},
	[REFS_CLS_PARENT] = {
		"The table of parent folders is bad",
		"Windows may drop it and ask for a check. The folders themselves tell the same."
	},
	[REFS_CLS_LEAK] = {
		"Clusters are marked in use that nothing uses",
		"They are lost space, as after a power cut. No file is affected."
	},
	[REFS_CLS_INUSE] = {
		"Clusters in use are marked free",
		"New data can overwrite files. Do not write to this volume before it is repaired."
	},
	[REFS_CLS_COUNT] = {
		"Counts of free space are wrong",
		"The free space that is shown is not right. No file is affected."
	},
	[REFS_CLS_CONT] = {
		"Counters of containers are wrong",
		"They are used to move data around. No file is affected."
	},
	[REFS_CLS_SIZE] = {
		"The size in a file's record is wrong",
		"The folder shows a wrong size. The data of the file is not affected."
	},
	[REFS_CLS_LINKS] = {
		"A file's number of names is wrong",
		"Deleting one of its names could go wrong. The data is not affected."
	},
	[REFS_CLS_VBR] = {
		"The boot sector or its copy is bad",
		"With a bad boot sector Windows shows the volume as RAW. No file is affected."
	},
	[REFS_CLS_ROWS] = {
		"The number of rows noted for a table is wrong",
		"Windows does not use it. No file is affected."
	},
	[REFS_CLS_SEP] = {
		"Limits in the tables of free space are wrong",
		"Beta versions of linux-refs wrote them. Windows may refuse the volume after a change. No file is affected."
	},
	[REFS_CLS_NC] = {
		"Full parts of the volume are marked as if they held no file data",
		"Beta versions of linux-refs wrote that. Windows does not compact or compress them. No file is affected."
	},
};

#define BIT_OF(c)	(1U << REFS_CLS_##c)
/* On every version */
#define PROVEN_ALL	(BIT_OF(SUPB) | BIT_OF(CKPT) | BIT_OF(LEAK) | \
			 BIT_OF(INUSE) | BIT_OF(SIZE) | BIT_OF(VBR))
/* On 3.1 and later */
#define PROVEN_3X	(PROVEN_ALL | BIT_OF(OBJTAB) | BIT_OF(SYSTWIN) | \
			 BIT_OF(UPCASE) | BIT_OF(PARENT) | BIT_OF(COUNT) | \
			 BIT_OF(LINKS) | BIT_OF(ROWS))

/*
 * What Windows accepted (spec 058 T091, 2026-12-30; NC: T107, 2027-01-01):
 * every file read and right, no error, mounted again after its own writes, the damage not back
 */
static const struct {
	u16 ver;
	u32 set;
} proven[] = {
	{ REFS_WVER_11, PROVEN_ALL },
	{ REFS_WVER_12, PROVEN_ALL },
	{ 1, PROVEN_3X | BIT_OF(CONT) },
	{ 2, PROVEN_3X | BIT_OF(CONT) },
	{ 3, PROVEN_3X | BIT_OF(CONT) },
	{ 4, PROVEN_3X | BIT_OF(CONT) | BIT_OF(SEP) },
	{ 7, PROVEN_3X | BIT_OF(INTEG) | BIT_OF(SEP) | BIT_OF(NC) },
	{ 14, PROVEN_3X | BIT_OF(INTEG) | BIT_OF(SEP) | BIT_OF(NC) },
};

/**
 * refs_fsck_can() - is the repair of a class switched on (FR-030)
 * @vol: the volume
 * @cls: the class
 *
 * A class is switched on for a version once the Windows of that version has
 * taken a volume repaired by it.
 *
 * Return: true when it can be repaired.
 */
bool refs_fsck_can(const struct refs_volume *vol, enum refs_strict_cls cls)
{
	u32 ver = refs_wver_key(&vol->vbr);
	unsigned int i;

	if (cls == REFS_CLS_NONE)
		return false;
	/* for the tests: also what has no proof yet */
	if (getenv("REFS_TEST_FSCK_ALL"))
		return true;
	for (i = 0; i < ARRAY_SIZE(proven); i++)
		if (proven[i].ver == ver)
			return proven[i].set >> cls & 1;
	return false;
}

/* Is there damage that hides who owns a cluster (FR-024) */
static bool hidden(const struct refs_strict_report *r)
{
	u32 i;

	for (i = 0; i < r->n; i++)
		if (r->f[i].sev == REFS_STRICT_ERR &&
		    (!strcmp(r->f[i].check, "S1") ||
		     strstr(r->f[i].text, "metadata at once")))
			return true;
	return false;
}

static void group(FILE *out, const struct refs_volume *vol,
		  const struct refs_strict_report *r, enum refs_strict_cls cls)
{
	const struct refs_strict_finding *total = NULL;
	bool err = false;
	u32 i, n = 0;

	for (i = 0; i < r->n; i++) {
		if (r->f[i].at.cls != cls || r->f[i].sev == REFS_STRICT_INFO)
			continue;
		n += !r->f[i].at.total;
		err |= r->f[i].sev == REFS_STRICT_ERR;
	}
	if (!n)
		return;
	if (cls == REFS_CLS_NONE && !err && r->clean) {
		fprintf(out, "\nWarning: Unusual, but not an error, %u found\n", n);
		fputs("  Windows itself leaves some of these behind.", out);
		fputs(" Nothing has to be repaired.\n", out);
		goto list;
	}
	fprintf(out, "\n%s: %s, %u found, %s\n", err ? "ERROR" : "Warning",
		text[cls].title, n, refs_fsck_can(vol, cls) ?
		"can be repaired" : "cannot be repaired by this version");
	fprintf(out, "  %s\n", cls == REFS_CLS_LEAK && hidden(r) ?
		"Not everything could be read: files that are damaged may own them." :
		text[cls].means);
list:
	n = 0;
	for (i = 0; i < r->n; i++) {
		if (r->f[i].at.cls != cls || r->f[i].sev == REFS_STRICT_INFO)
			continue;
		/* the total of a list comes after it, whatever the number */
		if (r->f[i].at.total)
			total = &r->f[i];
		else if (n++ < SHOWN)
			fprintf(out, "    %s: %s\n", r->f[i].check,
				r->f[i].text);
	}
	if (total)
		fprintf(out, "    %s: %s\n", total->check, total->text);
	else if (n > SHOWN)
		fprintf(out, "    and %u more (refs-info --check --strict --json lists them)\n",
			n - SHOWN);
}

/* What the checker had to leave out: never shown as good (FR-011) */
static u32 not_checked(FILE *out, const struct refs_strict_report *r)
{
	u32 i, n = 0;

	for (i = 0; i < r->n; i++) {
		if (r->f[i].sev != REFS_STRICT_INFO ||
		    !strstr(r->f[i].text, "not checked"))
			continue;
		if (!n++ && out)
			fputs("\nNot checked:\n", out);
		if (n <= SHOWN && out)
			fprintf(out, "    %s: %s\n", r->f[i].check,
				r->f[i].text);
	}
	if (n > SHOWN && out)
		fprintf(out, "    and %u more\n", n - SHOWN);
	return n;
}

/**
 * refs_fsck_report() - print the findings by kind of damage
 * @out: where to
 * @vol: the volume
 * @r: the findings
 * @state: what an unclean volume is reported as
 * @quiet: only the last line
 *
 * Return: REFS_FSCK_EXIT_OK, or REFS_FSCK_EXIT_LEFT when there are errors;
 * warnings alone are no error (FR-004).
 */
int refs_fsck_report(FILE *out, const struct refs_volume *vol,
		     const struct refs_strict_report *r,
		     enum refs_fsck_state state, bool quiet)
{
	unsigned int c;
	u32 skipped;

	if (!quiet) {
		if (vol->vbr.v1x)
			fprintf(out, "ReFS 1.%u, ", vol->vbr.minor);
		else
			fprintf(out, "ReFS %u.%u, ", vol->vbr.major,
				vol->vbr.minor);
		fprintf(out, "%u KiB clusters, %llu folders, %llu files\n",
			vol->vbr.cluster_size / 1024,
			(unsigned long long)r->dirs,
			(unsigned long long)r->files);
		if (state == REFS_FSCK_REPLAYED || vol->ck.unclean) {
			fputs("It was not shut down cleanly: ", out);
			if (state == REFS_FSCK_REPLAYED && !vol->vbr.v1x)
				fputs("its log was replayed in memory, that state is checked.\n",
				      out);
			else
				fputs("the state of its last checkpoint is checked.\n", out);
		}
		/* what matters most first: damage nothing can repair */
		for (c = 0; c < REFS_CLS_NR; c++)
			group(out, vol, r, c);
	}
	skipped = not_checked(quiet ? NULL : out, r);
	if (!quiet)
		fputc('\n', out);
	if (!r->errors && !r->warnings)
		fprintf(out, "No damage found%s.\n",
			skipped ? " in what was checked" : "");
	else
		fprintf(out, "Errors: %u, warnings: %u.%s\n",
			r->errors, r->warnings,
			state == REFS_FSCK_REPAIRING ? "" :
						       " Nothing was written.");
	return r->errors ? REFS_FSCK_EXIT_LEFT : REFS_FSCK_EXIT_OK;
}
