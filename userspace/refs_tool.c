// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_tool.c - options, partition choice and messages shared by the
 * tools (spec 006 FR-011, FR-040, plan "Common options"). Userspace only.
 */
#include <ctype.h>
#include <pthread.h>
#include <fcntl.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <unistd.h>
#include <linux/fs.h>
#include <inttypes.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include <errno.h>

#include "refs_replay.h"
#include "refs_tool.h"
#include "refs_copy.h"
#include "refs_le.h"
#include "refs_user.h"
#include "refs_util.h"
#include "refs_utf.h"
#include "refs_volume.h"
#include "refs_wgate.h"
#ifdef REFS_HAVE_EFS
#include "refs_efs_key.h"
#endif

static const char common_help[] =
	"  --offset BYTES     the volume starts at this byte offset (wins over\n"
	"                     the partition choice)\n"
	"  --partition N      use partition N of a disk image (1-based)\n"
	"  --partitions       list the partitions of IMAGE and exit\n"
	"  --cache-mb N       cache of verified metadata pages, in MiB\n"
	"                     (default 64; 0 turns it off)\n"
	"  --parent FILE      parent or backing file of a differencing image,\n"
	"                     instead of the stored path (repeat for each\n"
	"                     level, the image's own parent first)\n"
	"  --raw              read IMAGE as it is, without detecting VHDX,\n"
	"                     VHD or qcow2\n"
	"  --checkpoint WHICH newest (default) or older: read the volume as\n"
	"                     of its older checkpoint, the state one step\n"
	"                     before (ReFS 3.1 to 3.4, 3.7, 3.14)\n"
	"  --replay           read the volume as Windows shows it after it\n"
	"                     replays the redo log of a volume that was not\n"
	"                     shut down cleanly, in memory (R1); the image is\n"
	"                     not written\n"
	"  --unverified replay  allow the replay rules the format facts do not\n"
	"                     verify yet (not tested on real volumes)\n"

	"  --help             show this help and exit\n"
	"  --version          show the version and exit\n"
	"\n"
	"IMAGE is a partition, a whole disk or a disk image: raw, VHDX, VHD\n"
	"(fixed, dynamic or differencing) or qcow2, with a GPT or MBR; with\n"
	"exactly one ReFS partition it is found by itself. Images are never\n"
	"written to.\n"
	"Exit status: 0 done, 1 something was not found, read or copied,\n"
	"2 cannot start.\n";

__noreturn void refs_tool_usage(const struct refs_tool *t)
{
	fprintf(stderr, "usage: %s\n", t->usage);
	exit(REFS_EXIT_START);
}

enum {
	OPT_OFFSET = 0x100,
	OPT_PARTITION,
	OPT_PARTITIONS,
	OPT_CACHE_MB,
	OPT_PARENT,
	OPT_RAW,
	OPT_CHECKPOINT,
	OPT_REPLAY,
	OPT_UNVERIFIED,
	OPT_HELP,
	OPT_VERSION,
};

static const struct option common_opts[] = {
	{ "offset", required_argument, NULL, OPT_OFFSET },
	{ "partition", required_argument, NULL, OPT_PARTITION },
	{ "partitions", no_argument, NULL, OPT_PARTITIONS },
	{ "cache-mb", required_argument, NULL, OPT_CACHE_MB },
	{ "parent", required_argument, NULL, OPT_PARENT },
	{ "raw", no_argument, NULL, OPT_RAW },
	{ "checkpoint", required_argument, NULL, OPT_CHECKPOINT },
	{ "replay", no_argument, NULL, OPT_REPLAY },
	{ "unverified", required_argument, NULL, OPT_UNVERIFIED },
	{ "help", no_argument, NULL, OPT_HELP },
	{ "version", no_argument, NULL, OPT_VERSION },
};

#define MAX_OPTS	32
#define REFS_TOOL_CACHE_MB_MAX	65536

/* one of the common options; --help and --version exit 0 */
static void common_option(struct refs_tool *t, int opt, const char *arg)
{
	unsigned long long v;
	char *end;

	switch (opt) {
	case OPT_OFFSET:
	case OPT_PARTITION:
		errno = 0;
		v = strtoull(arg, &end, 0);
		if (*end || !*arg || *arg == '-' || errno ||
		    (opt == OPT_PARTITION && (!v || v > REFS_PART_MAX)))
			refs_tool_usage(t);
		if (opt == OPT_OFFSET) {
			t->offset = v;
			t->have_offset = true;
		} else {
			t->partition = v;
		}
		break;
	case OPT_PARTITIONS:
		t->list = true;
		break;
	case OPT_CACHE_MB:	/* spec 012 T006 */
		errno = 0;
		v = strtoull(arg, &end, 0);
		if (*end || !*arg || *arg == '-' || errno ||
		    v > REFS_TOOL_CACHE_MB_MAX)
			refs_tool_usage(t);
		refs_user_set_pcache(v << 20);
		break;
	case OPT_PARENT:	/* spec 021 */
		if (t->img.nparents >= REFS_IMG_MAX_PARENTS || !*arg)
			refs_tool_usage(t);
		t->img.parents[t->img.nparents++] = arg;
		break;
	case OPT_RAW:
		t->img.raw = true;
		break;
	case OPT_CHECKPOINT:	/* release 1.5 F1 */
		if (!strcmp(arg, "older"))
			t->older_ckpt = true;
		else if (!strcmp(arg, "newest"))
			t->older_ckpt = false;
		else
			refs_tool_usage(t);
		break;
	case OPT_REPLAY:	/* spec 041 R1 */
		t->replay = true;
		break;
	case OPT_UNVERIFIED:	/* spec 041 FR-007 */
		if (strcmp(arg, REFS_REPLAY_UNVERIFIED_NAME))
			refs_tool_usage(t);
		t->unverified_replay = true;
		break;
	case OPT_HELP:
		printf("usage: %s\n\n%s%s", t->usage, t->help ? t->help : "",
		       common_help);
		exit(REFS_EXIT_OK);
	case OPT_VERSION:
		printf("%s (linux-refs) %s\n", t->name, REFS_VERSION);
		exit(REFS_EXIT_OK);
	}
}

/**
 * refs_tool_getopt() - getopt_long() with the common options added
 * @t: the run; the common options are stored here
 * @argc: main()'s argc
 * @argv: main()'s argv
 * @shortopts: the tool's short options
 * @lopts: the tool's long options, ending with an empty entry
 *
 * The common options (--offset, --partition, --partitions, --help,
 * --version) are handled here; --help and --version print and exit 0, a
 * bad value or an unknown option prints the usage and exits 2.
 *
 * Return: the next option of the tool's own, or -1 at the end.
 */
int refs_tool_getopt(struct refs_tool *t, int argc, char **argv,
		     const char *shortopts, const struct option *lopts)
{
	static struct option all[MAX_OPTS];
	size_t n = 0, i;
	int opt;

	if (!all[0].name) {
		while (lopts[n].name && n < MAX_OPTS - ARRAY_SIZE(common_opts) - 1)
			n++;
		memcpy(all, lopts, n * sizeof(*all));
		for (i = 0; i < ARRAY_SIZE(common_opts); i++)
			all[n + i] = common_opts[i];
	}
	for (;;) {
		opt = getopt_long(argc, argv, shortopts, all, NULL);
		if (opt < OPT_OFFSET || opt > OPT_VERSION)
			break;
		common_option(t, opt, optarg);
	}
	if (opt == '?' || opt == ':')
		refs_tool_usage(t);
	return opt;
}

static int list_partitions(const struct refs_tool *t, const char *image);

/**
 * refs_tool_args() - check the number of arguments after the options
 * @t: the run
 * @argc: main()'s argc
 * @argv: main()'s argv
 * @min: fewest arguments, IMAGE included
 * @max: most arguments (INT_MAX for no limit)
 *
 * With --partitions only IMAGE may follow; the list is printed and the
 * tool exits. Otherwise a wrong count prints the usage and exits 2.
 */
void refs_tool_args(struct refs_tool *t, int argc, char **argv, int min,
		    int max)
{
	int n = argc - optind;

	if (t->list) {
		if (n != 1)
			refs_tool_usage(t);
		exit(list_partitions(t, argv[optind]));
	}
	if (n < min || n > max)
		refs_tool_usage(t);
}

static size_t idset_slot(u64 key, size_t mask)
{
	return (size_t)((key * 0x9E3779B97F4A7C15ULL) >> 20) & mask;
}

/**
 * refs_idset_add() - add an ID to a set (directories reached; the walks of
 *	refs-ls, refs-extract and refs-usn, review finding 23)
 * @s: the set, zeroed at first
 * @id: the ID
 *
 * Return: 1 when added, 0 when it was in the set, -ENOMEM.
 */
int refs_idset_add(struct refs_idset *s, u64 id)
{
	u64 key = id + 1;	/* 0 marks a free slot */
	size_t i;

	if (!key)
		key = 1;	/* U64_MAX and 0 share a slot key: harmless */
	if (!s->slot || 2 * (s->used + 1) > s->mask + 1) {
		size_t size = s->slot ? 2 * (s->mask + 1) : 64, j;
		u64 *n = calloc(size, sizeof(*n));

		if (!n)
			return -ENOMEM;
		for (j = 0; s->slot && j <= s->mask; j++) {
			if (!s->slot[j])
				continue;
			i = idset_slot(s->slot[j], size - 1);
			while (n[i])
				i = (i + 1) & (size - 1);
			n[i] = s->slot[j];
		}
		free(s->slot);
		s->slot = n;
		s->mask = size - 1;
	}
	i = idset_slot(key, s->mask);
	while (s->slot[i]) {
		if (s->slot[i] == key)
			return 0;
		i = (i + 1) & s->mask;
	}
	s->slot[i] = key;
	s->used++;
	return 1;
}

/**
 * refs_idset_free() - release a set
 * @s: the set
 */
void refs_idset_free(struct refs_idset *s)
{
	free(s->slot);
	memset(s, 0, sizeof(*s));
}

#define TEXT_SLOTS	4
#define TEXT_BYTES	16384

/*
 * Bytes to escape at @p: 1 for C0 controls and DEL, 2 for a C1 control in
 * UTF-8 (U+0080 to U+009F, C2 80 to C2 9F: CSI is among them; review N4)
 */
static size_t text_control(const char *p)
{
	unsigned char c = (unsigned char)p[0];

	if (c < 0x20 || c == 0x7F)
		return 1;
	if (c == 0xC2 && (unsigned char)p[1] >= 0x80 &&
	    (unsigned char)p[1] <= 0x9F)
		return 2;
	return 0;
}

/* Text escaping: controls always; '>' and '/' as the flags say */
#define TEXT_GT		1u	/* '>' as \x3e */
#define TEXT_SLASH	2u	/* '/' as \x2f */

static size_t text_special(const char *p, unsigned int flags)
{
	if ((*p == '>' && (flags & TEXT_GT)) ||
	    (*p == '/' && (flags & TEXT_SLASH)))
		return 1;
	return text_control(p);
}

static const char *text_escape(const char *s, unsigned int flags)
{
	static char buf[TEXT_SLOTS][TEXT_BYTES];
	static unsigned int slot;
	const char *p;
	char *o;
	size_t n = 0;

	for (p = s; *p; p++)
		if (text_special(p, flags))
			break;
	if (!*p)
		return s;
	o = buf[slot++ % TEXT_SLOTS];
	for (p = s; *p && n + 9 < TEXT_BYTES; p++) {
		size_t k = text_special(p, flags);

		if (!k) {
			o[n++] = *p;
			continue;
		}
		while (k--) {
			n += snprintf(o + n, TEXT_BYTES - n, "\\x%02x",
				      (unsigned char)*p);
			if (k)
				p++;
		}
	}
	o[n] = 0;
	return o;
}

/**
 * refs_tool_text() - a name for text output: control characters (C0,
 *	DEL and C1) as \\xHH per byte, as ls -b does
 * @s: a display-form name or path
 *
 * A stored name may hold a newline or an escape sequence; printed as it is
 * it forges lines for scripts reading the output, or reaches the terminal
 * (review finding 12). The display form itself is unchanged: \\x is not
 * one of its escapes, so the result is unambiguous. JSON output escapes
 * on its own.
 *
 * Return: @s, or one of a few static buffers (enough for the arguments of
 * one printf); cut at TEXT_BYTES.
 */
const char *refs_tool_text(const char *s)
{
	return text_escape(s, 0);
}

/**
 * refs_tool_text_name() - one stored name for text output, next to a
 *	separator the tool prints itself
 * @s: a display-form name (one path component, never a whole path)
 *
 * Like refs_tool_text(), and also '>' as \\x3e and '/' as \\x2f: a name
 * holding " -> " or "/" cannot imitate a link or a deeper folder in a
 * listing (review item "text listings: separators can be spoofed").
 * Windows names hold neither character, so names on a real volume print
 * as before. Escape each component before joining; the separators the
 * tool adds stay as they are. JSON output is exact and does not use this.
 *
 * Return: @s, or one of the static buffers of refs_tool_text().
 */
const char *refs_tool_text_name(const char *s)
{
	return text_escape(s, TEXT_GT | TEXT_SLASH);
}

/**
 * refs_tool_text_path() - a path made of safe components for text output
 * @s: a relative path whose components hold no '/' of their own
 *
 * Like refs_tool_text(), and also '>' as \\x3e so that the path cannot
 * hold the " -> " a tool prints after it. The '/' separators stay.
 *
 * Return: @s, or one of the static buffers of refs_tool_text().
 */
const char *refs_tool_text_path(const char *s)
{
	return text_escape(s, TEXT_GT);
}

/*
 * Bytes of the unit at @s that a cut must not split: a "\\" pair of the
 * display form, a "\xHH" escape of the text functions, else one byte
 */
static size_t text_unit(const char *s)
{
	if (s[0] == '\\' && s[1] == '\\')
		return 2;
	if (s[0] == '\\' && s[1] == 'x' && isxdigit((unsigned char)s[2]) &&
	    isxdigit((unsigned char)s[3]))
		return 4;
	return 1;
}

/**
 * refs_tool_text_cat() - append text to a joined path of escaped names
 * @out: the buffer
 * @size: its size including the terminating NUL
 * @pos: bytes in @out now
 * @sep: a separator printed by the tool, or ""
 * @s: a name made by refs_tool_text_name() (or an earlier result of this)
 *
 * Appends @sep and @s. When they do not fit, the result is cut as
 * refs_tool_text() cuts (no marker), but only between escapes, so a cut
 * never leaves half of a "\xHH". With the same @size as the buffer of the
 * plain path, a path without escapes is cut at the same byte.
 *
 * Return: the new number of bytes in @out.
 */
size_t refs_tool_text_cat(char *out, size_t size, size_t pos, const char *sep,
			  const char *s)
{
	const char *piece[2] = { sep, s };
	int i;

	for (i = 0; i < 2; i++) {
		const char *p = piece[i];

		while (*p) {
			size_t u = text_unit(p);

			if (pos + u >= size)
				goto done;
			memcpy(out + pos, p, u);
			pos += u;
			p += u;
		}
	}
done:
	out[pos] = 0;
	return pos;
}

/**
 * refs_tool_errtext() - the reason in a message, for a negative errno
 * @err: the error
 *
 * Return: a short text.
 */
const char *refs_tool_errtext(int err)
{
	switch (err) {
	case -ENOENT:
		return "not found";
	case -ENOTDIR:
		return "not a directory";
	case -EISDIR:
		return "is a directory";
	case -EOPNOTSUPP:
		return "uses a form this reader does not support";
	case -EIO:
		return "checksum mismatch or I/O error";
	case -REFS_EFSCORRUPTED:
		return "is damaged";
	case -EACCES:
	case -EPERM:
		return "permission denied";
	case -ENOMEM:
		return "out of memory";
	}
	return "cannot be read";
}

static void guid_text(const u8 *g, char *out)
{
	sprintf(out,
		"%08" PRIX32 "-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X",
		refs_le32(g), refs_le16(g + 4), refs_le16(g + 6), g[8], g[9],
		g[10], g[11], g[12], g[13], g[14], g[15]);
}

/**
 * refs_part_print() - the partition list of --partitions and of refusals
 * @out: stdout or stderr
 * @image: the image path for the heading
 * @d: what refs_part_scan() found
 */
void refs_part_print(FILE *out, const char *image, const struct refs_disk *d)
{
	u32 i;

	fprintf(out, "%s: %s, %" PRIu32 "-byte sectors%s%s\n", image,
		d->scheme == REFS_PART_NONE ? "no partition table" :
		d->scheme == REFS_PART_GPT ? "GPT" : "MBR", d->sector,
		d->gpt_backup ? ", backup GPT (primary damaged)" : "",
		d->vhd ? ", fixed VHD" : "");
	if (!d->count) {
		fprintf(out, "  no partitions\n");
		return;
	}
	fprintf(out, "  %-3s %14s %14s  %-36s  %s\n", "NR", "START", "SIZE",
		"TYPE", "CONTENT");
	for (i = 0; i < d->count; i++) {
		const struct refs_part *p = &d->part[i];
		char type[40], name[3 * REFS_PART_NAME_UNITS + 8] = "";

		if (d->scheme == REFS_PART_GPT)
			guid_text(p->type_guid, type);
		else if (d->scheme == REFS_PART_MBR)
			snprintf(type, sizeof(type), "0x%02X%s", p->mbr_type,
				 p->extended ? " (extended)" : "");
		else
			snprintf(type, sizeof(type), "-");
		if (p->name_len)
			refs_utf16_to_display(p->name, p->name_len, name,
					      sizeof(name));
		fprintf(out, "  %-3" PRIu32 " %14" PRIu64 " %14" PRIu64
			"  %-36s  ", p->num, p->start, p->size, type);
		if (p->refs)
			fprintf(out, "ReFS %u.%u", p->major, p->minor);
		else if (p->extended)
			fprintf(out, "not followed");
		else
			fprintf(out, "not ReFS");
		fprintf(out, "%s%s\n", *name ? "  " : "", refs_tool_text(name));
	}
}

/**
 * refs_img_print() - the image line of --partitions and of refusals
 * @out: stdout or stderr
 * @image: the image path
 * @info: what refs_img_open() found
 */
void refs_img_print(FILE *out, const char *image,
		    const struct refs_img_info *info)
{
	u32 i;

	if (info->format == REFS_IMG_RAW)
		return;
	fprintf(out, "%s: %s image, virtual disk %" PRIu64 " bytes", image,
		refs_img_format_name(info->format), info->vsize);
	if (info->block)
		fprintf(out, ", %s %" PRIu32 " bytes",
			info->format == REFS_IMG_QCOW2 ? "clusters" : "blocks",
			info->block);
	if (info->lsector)
		fprintf(out, ", %" PRIu32 "-byte sectors", info->lsector);
	if (info->format == REFS_IMG_QCOW2 && info->extended_l2)
		fprintf(out, ", subclusters");
	if (info->depth > 1) {
		fprintf(out, ", parents:");
		for (i = 1; i < info->depth && i < REFS_IMG_MAX_DEPTH; i++)
			fprintf(out, "%s %s", i > 1 ? "," : "",
				refs_img_format_name(info->chain[i]));
	}
	if (info->log_replayed)
		fprintf(out, ", log replayed in memory");
	if (info->dirty)
		fprintf(out, ", dirty (not closed by QEMU)");
	fprintf(out, "\n");
}

/*
 * @t->rw (refs-fuse -o rw, spec 037 FR-002): the file opened for writing
 * and exclusively (030 FR-002); only raw images, the other formats' readers
 * stay read-only
 */
static int open_image_rw(const struct refs_tool *t, const char *image,
			 struct refs_dev **file, struct refs_img_info *info)
{
	struct refs_dev *f;
	int ret;

	memset(info, 0, sizeof(*info));
	ret = refs_filedev_open_rw(image, &f);
	if (ret == -EROFS) {
		/*
		 * spec 056 FR-002: a read-only device (for example a Storage
		 * Spaces space set up without --read-write, or an nbd device
		 * attached -readonly) gets the kernel's mount gate message
		 */
		fprintf(stderr,
			"%s: %s: read-write refused: %s; use -o ro to read\n",
			t->name, image, REFS_WGATE_RODEV_MSG);
		return ret;
	}
	if (ret) {
		fprintf(stderr, "%s: %s: cannot open for writing: %s (%d)\n",
			t->name, image, ret == -EBUSY ?
			"in use by another writer" : strerror(-ret), ret);
		return ret;
	}
	ret = refs_img_open_dev(f, image, &t->img, file, info);
	if (ret) {
		fprintf(stderr, "%s: %s: cannot open: %s (%d)\n", t->name,
			image, info->msg[0] ? info->msg : strerror(-ret), ret);
		return ret;
	}
	if (info->format != REFS_IMG_RAW || !(*file)->writable) {
		fprintf(stderr,
			"%s: %s: read-write refused: not supported yet: rw on %s images; use -o ro to read\n",
			t->name, image, refs_img_format_name(info->format));
		refs_dev_put(*file);
		*file = NULL;
		return -EOPNOTSUPP;
	}
	return 0;
}

static int open_image(const struct refs_tool *t, const char *image,
		      struct refs_dev **file, struct refs_img_info *info)
{
	int ret;

	if (t->rw)
		return open_image_rw(t, image, file, info);
	ret = refs_img_open(image, &t->img, file, info);

	if (ret)
		fprintf(stderr, "%s: %s: cannot open: %s (%d)\n", t->name,
			image, info->msg[0] ? info->msg :
			ret == -EINVAL ? "not a file or block device" :
			strerror(-ret), ret);
	return ret;
}

static int scan(const struct refs_tool *t, const char *image,
		struct refs_dev **file, struct refs_disk **d,
		struct refs_img_info *info)
{
	int ret;

	*d = NULL;
	ret = open_image(t, image, file, info);
	if (ret)
		return ret;
	*d = malloc(sizeof(**d));
	ret = *d ? refs_part_scan(*file, *d) : -ENOMEM;
	if (ret) {
		refs_img_print(stderr, image, info);
		fprintf(stderr, "%s: %s: %s (%d)\n", t->name, image,
			ret == -EOPNOTSUPP ?
			"dynamic or differencing VHD that could not be opened" :
			ret == -REFS_EFSCORRUPTED ?
			"damaged partition table (give --offset)" :
			refs_tool_errtext(ret), ret);
		free(*d);
		*d = NULL;
		refs_dev_put(*file);
		*file = NULL;
	}
	return ret;
}

static int list_partitions(const struct refs_tool *t, const char *image)
{
	struct refs_img_info info;
	struct refs_dev *file;
	struct refs_disk *d;

	if (scan(t, image, &file, &d, &info))
		return REFS_EXIT_START;
	refs_img_print(stdout, image, &info);
	refs_part_print(stdout, image, d);
	free(d);
	refs_dev_put(file);
	return REFS_EXIT_OK;
}

/**
 * open_dev() - the device of the ReFS volume in @image
 * @t: the run (--offset, --partition)
 * @image: a partition, a disk image or a block device
 * @dev: receives the device; release it with refs_dev_put()
 *
 * --offset wins; else partition --partition N; else the only ReFS
 * partition (FR-011). Every refusal is printed with the partition list.
 *
 * Return: 0, or a negative errno after a message on stderr.
 */
static int open_dev(const struct refs_tool *t, const char *image,
		    struct refs_dev **dev)
{
	const struct refs_part *pick = NULL;
	struct refs_img_info info;
	struct refs_dev *file;
	struct refs_disk *d;
	u32 i, nrefs = 0;
	int ret;

	*dev = NULL;
	if (t->have_offset) {
		ret = open_image(t, image, &file, &info);
		if (ret)
			return ret;
		ret = refs_slicedev_create(file, t->offset, dev);
		if (ret)
			fprintf(stderr, "%s: %s: offset %" PRIu64
				" is outside the image\n", t->name, image,
				t->offset);
		return ret;
	}
	ret = scan(t, image, &file, &d, &info);
	if (ret)
		return ret;
	for (i = 0; i < d->count; i++) {
		if (t->partition && d->part[i].num == t->partition)
			pick = &d->part[i];
		nrefs += d->part[i].refs;
		if (!t->partition && d->part[i].refs && nrefs == 1)
			pick = &d->part[i];
	}
	ret = -ENOENT;
	if (t->partition && !pick)
		fprintf(stderr, "%s: %s: there is no partition %" PRIu32 "\n",
			t->name, image, t->partition);
	else if (t->partition && !pick->refs)
		fprintf(stderr, "%s: %s: partition %" PRIu32
			" holds no ReFS volume\n", t->name, image,
			t->partition);
	else if (!t->partition && !nrefs)
		fprintf(stderr, "%s: %s: no ReFS volume found\n", t->name,
			image);
	else if (!t->partition && nrefs > 1)
		fprintf(stderr, "%s: %s: %" PRIu32
			" ReFS partitions, choose one with --partition\n",
			t->name, image, nrefs);
	else
		ret = 0;
	if (ret) {
		refs_img_print(stderr, image, &info);
		refs_part_print(stderr, image, d);
		refs_dev_put(file);
	} else {
		ret = refs_slicedev_range(file, pick->start, pick->size, dev);
		if (ret)
			fprintf(stderr, "%s: %s: cannot open partition %" PRIu32
				" (%d)\n", t->name, image, pick->num, ret);
	}
	free(d);
	return ret;
}

/*
 * R1 (spec 041 FR-004, FR-042, FR-043): the replay into an overlay that
 * owns @dev; a refusal ends the tool with exit status 1
 */
static int run_r1(const struct refs_tool *t, const char *image,
		  struct refs_dev **dev)
{
	struct refs_replay r;
	int ret;

	ret = refs_replay_prepare(*dev, NULL, REFS_REPLAY_MEMORY,
				  REFS_REPLAY_OWN_BASE |
				  (t->unverified_replay ?
				   REFS_REPLAY_UNVERIFIED : 0), &r);
	if (ret == -EROFS) {
		fprintf(stderr, "%s: %s: log replay refused: %s\n", t->name,
			image, r.msg);
		refs_dev_put(*dev);
		*dev = NULL;
		exit(REFS_EXIT_SOME);
	}
	if (ret) {
		fprintf(stderr, "%s: %s: log replay failed: %s\n", t->name,
			image, refs_tool_errtext(ret));
		refs_dev_put(*dev);
		*dev = NULL;
		return ret;
	}
	if (!r.dev) {
		fprintf(stderr,
			"%s: log replay: not needed, the volume was shut down cleanly\n",
			t->name);
		return 0;
	}
	if (t->unverified_replay)
		fprintf(stderr,
			"%s: log replay with unverified=replay: rules not verified on real volumes\n",
			t->name);
	fprintf(stderr,
		"%s: log replay: window 0x%llx to 0x%llx, %u entries, %u transactions applied, %u skipped\n",
		t->name, (unsigned long long)r.first_lsn,
		(unsigned long long)r.last_lsn, r.entries, r.applied,
		r.skipped);
	if (r.dropped)
		fprintf(stderr,
			"%s: log replay: the entry at LSN 0x%llx is damaged; %u later entries are ignored, as Windows does\n",
			t->name, (unsigned long long)r.bad_lsn, r.dropped);
	*dev = r.dev;
	return 0;
}

/**
 * refs_tool_open() - open the volume of a tool run
 * @t: the run
 * @image: IMAGE
 * @dev: set to the volume's device
 *
 * As open_dev(); with --replay the device is the replay's overlay (R1,
 * spec 041): the volume reads as Windows shows it after its replay, and
 * the image is not written. --replay with --checkpoint older is a usage
 * error (FR-004); a refused replay ends the tool with exit status 1.
 *
 * Return: 0, or a negative errno after a message on stderr.
 */
int refs_tool_open(const struct refs_tool *t, const char *image,
		   struct refs_dev **dev)
{
	int ret;

	if (t->replay && t->older_ckpt)
		refs_tool_usage(t);
	ret = open_dev(t, image, dev);
	if (ret || !t->replay)
		return ret;
	return run_r1(t, image, dev);
}

/**
 * refs_tool_efs_opt() - take one of the EFS options (spec 017 T006)
 * @e: the options so far (zeroed, @pass_fd -1, before the first call)
 * @opt: the option code from getopt
 * @arg: its argument
 *
 * Return: 1 when @opt was an EFS option, 0 when not, -1 for a bad value.
 */
int refs_tool_efs_opt(struct refs_tool_efs *e, int opt, const char *arg)
{
	char *end;
	long fd;

	switch (opt) {
	case REFS_TOOL_OPT_PFX:
		e->pfx = arg;
		return 1;
	case REFS_TOOL_OPT_PFX_FILE:
		e->pass_file = arg;
		return 1;
	case REFS_TOOL_OPT_PFX_FD:
		errno = 0;
		fd = strtol(arg, &end, 10);
		if (errno || *end || end == arg || fd < 0 || fd > INT_MAX)
			return -1;
		e->pass_fd = fd;
		return 1;
	}
	return 0;
}

/**
 * refs_tool_efs_load() - load the key of --pfx and give it to the volume
 * @e: the options
 * @name: the tool's name, for messages
 * @vol: the open volume; its @efs is set
 *
 * Return: 0 (also without --pfx), or a negative errno after a message.
 */
int refs_tool_efs_load(struct refs_tool_efs *e, const char *name,
		       struct refs_volume *vol)
{
#ifdef REFS_HAVE_EFS
	struct refs_efs_pass pass = { .file = e->pass_file, .fd = e->pass_fd };
	char err[512];
	int ret;

	if (!e->pfx) {
		if (e->pass_file || e->pass_fd >= 0) {
			fprintf(stderr, "%s: a PFX password without --pfx\n", name);
			return -EINVAL;
		}
		return 0;
	}
	ret = refs_efs_key_load(e->pfx, &pass, &e->key, err, sizeof(err));
	if (ret) {
		fprintf(stderr, "%s: %s\n", name, err);
		return ret;
	}
	vol->efs = refs_efs_key_ops(e->key);
#endif
	return 0;
}

/**
 * refs_tool_efs_free() - release the key, after the volume is closed
 * @e: the options
 */
void refs_tool_efs_free(struct refs_tool_efs *e)
{
#ifdef REFS_HAVE_EFS
	refs_efs_key_free(e->key);
	e->key = NULL;
#endif
}

static void copies_lock_fn(void *ctx)
{
	pthread_mutex_lock(ctx);
}

static void copies_unlock_fn(void *ctx)
{
	pthread_mutex_unlock(ctx);
}

/* same file or device: the duplicate rule of FR-027 */
static bool same_file(const struct stat *a, const struct stat *b)
{
	if (S_ISBLK(a->st_mode) && S_ISBLK(b->st_mode))
		return a->st_rdev == b->st_rdev;
	return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}

/* the logical block sizes of two block devices differ (or cannot be read) */
static bool lbs_differ(const char *a, const char *b)
{
	int fa = open(a, O_RDONLY | O_CLOEXEC), fb = open(b, O_RDONLY | O_CLOEXEC);
	int la = 0, lb = -1;

	if (fa >= 0 && ioctl(fa, BLKSSZGET, &la) < 0)
		la = 0;
	if (fb >= 0 && ioctl(fb, BLKSSZGET, &lb) < 0)
		lb = -1;
	if (fa >= 0)
		close(fa);
	if (fb >= 0)
		close(fb);
	return la != lb;
}

/**
 * refs_tool_copies_open() - open the views of a mirror's copies (spec 056
 *	FR-026, FR-027; refs-fuse -o copy=, refs-info --copy)
 * @name: the tool, for messages
 * @image: the volume's image or device as given
 * @dev: the volume's device from refs_tool_open()
 * @parent: a parent image was given (refused: views cannot follow it)
 * @paths: the views in copy order
 * @n: how many were given
 * @lock: a mutex for the counters (the tool's threads), or NULL
 * @c: filled; release with refs_tool_copies_close(), also on failure
 *
 * Each view is opened read-only (refs_viewdev_open()) and read at the
 * volume's offset in its image; the volume's own file, a view named twice
 * and another size are refused here, the count, VBR and nocsum by the core
 * at volume open.
 *
 * Return: 0, or a negative errno after a message on stderr.
 */
int refs_tool_copies_open(const char *name, const char *image,
			  struct refs_dev *dev, bool parent,
			  const char *const *paths, u32 n,
			  pthread_mutex_t *lock, struct refs_copies *c)
{
	struct stat main_st, st[REFS_COPIES_MAX];
	u64 off, base_size;
	u32 i, j;
	int ret;

	memset(c, 0, sizeof(*c));
	if (!n)
		return 0;
	if (n < REFS_COPIES_MIN || n > REFS_COPIES_MAX) {
		fprintf(stderr, "%s: copy=: %u views given, a mirror has 2 or 3 copies\n",
			name, n);
		return -EINVAL;
	}
	if (parent || refs_slicedev_where(dev, &off, &base_size)) {
		fprintf(stderr,
			"%s: copy=: only with a raw image or a block device (not a container image, parent= or replay)\n",
			name);
		return -EINVAL;
	}
	if (stat(image, &main_st) < 0)
		return -errno;
	if (lock) {
		c->lock = copies_lock_fn;
		c->unlock = copies_unlock_fn;
		c->lock_ctx = lock;
	}
	for (i = 0; i < n; i++) {
		struct refs_dev *view;
		const char *path = paths[i];

		if (!path)
			return -ENOMEM;
		ret = refs_viewdev_open(path, &st[i], &view);
		if (ret) {
			fprintf(stderr, "%s: copy=%s: %s\n", name, path,
				ret == -EPERM ?
				"a writable block device (attach views read-only)" :
				strerror(-ret));
			return ret == -EPERM ? -EINVAL : ret;
		}
		ret = same_file(&st[i], &main_st) ? -EINVAL : 0;
		for (j = 0; !ret && j < i; j++)
			if (same_file(&st[i], &st[j]))
				ret = -EINVAL;
		if (ret) {
			fprintf(stderr,
				"%s: copy=%s: the volume's own device or a view named twice\n",
				name, path);
			refs_dev_put(view);
			return ret;
		}
		/* FR-027: the same logical block size, both block devices */
		if (S_ISBLK(st[i].st_mode) && S_ISBLK(main_st.st_mode) &&
		    lbs_differ(image, path)) {
			fprintf(stderr,
				"%s: copy=%s: another logical block size than the volume's device\n",
				name, path);
			refs_dev_put(view);
			return -EINVAL;
		}
		if (view->size != base_size) {
			fprintf(stderr, "%s: copy=%s: %llu bytes, the volume's device has %llu\n",
				name, path, (unsigned long long)view->size,
				(unsigned long long)base_size);
			refs_dev_put(view);
			return -EINVAL;
		}
		/* the slice owns @view from now on, also on failure */
		ret = refs_slicedev_range(view, off, dev->size, &c->dev[i]);
		if (ret)
			return ret;
		c->name[i] = path;
		c->n = i + 1;
	}
	return 0;
}

/**
 * refs_tool_copies_close() - the unmount line of FR-029, the views released
 * @c: from refs_tool_copies_open()
 */
void refs_tool_copies_close(struct refs_copies *c)
{
	u32 i;

	refs_copy_summary(c);
	for (i = 0; i < c->n; i++)
		refs_dev_put(c->dev[i]);
	c->n = 0;
}
