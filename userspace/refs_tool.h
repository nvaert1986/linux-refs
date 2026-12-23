/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_tool.h - what every tool shares (spec 006 FR-011, FR-040): the
 * options --offset, --partition, --partitions, --help and --version, the
 * choice of the ReFS partition of a disk image, messages and exit status.
 * Userspace only.
 */
#ifndef REFS_TOOL_H
#define REFS_TOOL_H

#include <getopt.h>
#include <pthread.h>
#include <stdio.h>

#include "refs_img.h"
#include "refs_part.h"

#ifndef REFS_VERSION
#define REFS_VERSION "unknown"
#endif

/* exit status of every tool (FR-040) */
#define REFS_EXIT_OK	0	/* everything done */
#define REFS_EXIT_SOME	1	/* something was not found, read or copied */
#define REFS_EXIT_START	2	/* cannot start: arguments, image, volume */

/**
 * struct refs_tool - one tool run
 * @name: the tool's name, the prefix of every message
 * @usage: the usage lines without "usage: " (several lines joined by
 *	"\n       ")
 * @help: the tool's own option lines for --help
 * @offset: --offset in bytes
 * @have_offset: --offset was given (it wins over the partition choice)
 * @partition: --partition N (0: not given)
 * @list: --partitions
 * @img: how to open the image (--raw, --parent; spec 021)
 * @older_ckpt: --checkpoint older (release 1.5 F1)
 * @replay: --replay: R1, the volume as Windows shows it after its log
 *	replay (spec 041)
 * @unverified_replay: --unverified replay (spec 041 FR-007)
 * @rw: open the image for writing, exclusively, raw images only
 *	(refs-fuse -o rw, spec 037 FR-002, spec 042)
 */
struct refs_tool {
	const char *name;
	const char *usage;
	const char *help;
	u64 offset;
	bool have_offset;
	u32 partition;
	bool list;
	struct refs_img_opts img;
	bool older_ckpt;
	bool replay;
	bool unverified_replay;
	bool rw;
};

/**
 * struct refs_tool_efs - EFS decryption options of a tool (spec 017 T006)
 * @pfx: --pfx FILE, the user's key (PKCS#12), or NULL
 * @pass_file: --pfx-pass-file FILE, or NULL
 * @pass_fd: --pfx-pass-fd N, or -1
 * @key: the loaded key
 *
 * The options exist only when built with OpenSSL (REFS_HAVE_EFS); the
 * password never comes from an argument or the environment.
 */
struct refs_tool_efs {
	const char *pfx;
	const char *pass_file;
	int pass_fd;
	struct refs_efs_key *key;
};

#define REFS_TOOL_OPT_PFX	0x200
#define REFS_TOOL_OPT_PFX_FILE	0x201
#define REFS_TOOL_OPT_PFX_FD	0x202

/*
 * The options themselves are listed in each tool's option table, inside
 * #ifdef REFS_HAVE_EFS (a macro for table entries is not checkpatch-clean)
 */
#ifdef REFS_HAVE_EFS
#define REFS_TOOL_EFS_HELP \
	"  --pfx FILE         decrypt EFS-encrypted files with the key in FILE\n" \
	"                     (PKCS#12); the password is asked on the terminal\n" \
	"  --pfx-pass-file F  read the PFX password from the first line of F\n" \
	"  --pfx-pass-fd N    read the PFX password from descriptor N\n"
#else
#define REFS_TOOL_EFS_HELP ""
#endif

struct refs_volume;

int refs_tool_efs_opt(struct refs_tool_efs *e, int opt, const char *arg);
int refs_tool_efs_load(struct refs_tool_efs *e, const char *name,
		       struct refs_volume *vol);
void refs_tool_efs_free(struct refs_tool_efs *e);

int refs_tool_getopt(struct refs_tool *t, int argc, char **argv,
		     const char *shortopts, const struct option *lopts);
__noreturn void refs_tool_usage(const struct refs_tool *t);
void refs_tool_args(struct refs_tool *t, int argc, char **argv, int min,
		    int max);
int refs_tool_open(const struct refs_tool *t, const char *image,
		   struct refs_dev **dev);
const char *refs_tool_errtext(int err);
const char *refs_tool_text(const char *s);
const char *refs_tool_text_name(const char *s);
const char *refs_tool_text_path(const char *s);
size_t refs_tool_text_cat(char *out, size_t size, size_t pos, const char *sep,
			  const char *s);

/* A set of 64-bit IDs (visited directories), hashed */
struct refs_idset {
	u64 *slot;
	size_t mask;
	size_t used;
};

int refs_idset_add(struct refs_idset *s, u64 id);
void refs_idset_free(struct refs_idset *s);
void refs_part_print(FILE *out, const char *image, const struct refs_disk *d);
void refs_img_print(FILE *out, const char *image,
		    const struct refs_img_info *info);

struct refs_copies;
int refs_tool_copies_open(const char *name, const char *image,
			  struct refs_dev *dev, bool parent,
			  const char *const *paths, u32 n,
			  pthread_mutex_t *lock, struct refs_copies *c);
void refs_tool_copies_close(struct refs_copies *c);

#endif /* REFS_TOOL_H */
