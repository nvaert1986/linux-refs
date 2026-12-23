// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs-efs - the raw EFS backup stream of an encrypted entry of a ReFS
 * volume (spec 054 FR-005, FR-006, T007), without any key; and its
 * restore (FR-007, T009).
 *
 * Usage: refs-efs [--offset BYTES | --partition N] backup IMAGE PATH OUT
 *        refs-efs [--offset BYTES | --partition N] restore IMAGE PATH IN
 *
 * backup writes the stream Windows' ReadEncryptedFileRaw gives for an
 * encrypted folder (F-FEAT-071: the header, the "10 19" name record and
 * the metadata record) or file (then the "::$DATA" name record and per 64
 * KiB chunk a data record: the F-FEAT-072 F-1 header and the stored
 * ciphertext of the covered bytes rounded up to 512; for a sparse file
 * the F-1 sparse header and the clusters holding data, whole; then a
 * named stream's ":NAME:$DATA" name record and its own data records,
 * F-5) to OUT, a new file of mode 0600. More than one named stream, an
 * empty or sparse named stream, checksummed (integrity) data and a sparse
 * file whose size is not a multiple of 64 KiB (its stream cannot state
 * it, F-1) are refused.
 *
 * restore (spec 054 FR-007, T012; Windows' WriteEncryptedFileRaw) checks
 * IN, a raw stream, against FR-008 and every data record header against
 * F-FEAT-072 F-1 for the volume's cluster size, and checks that PATH does
 * not exist; then it writes the file in one transaction
 * (refs_wns_efs_restore(): the 0x100 row, an encrypted stream table with
 * 0x850 rows, the ciphertext as whole clusters, attributes 0x4020, the
 * F-2 journal records; a sparse file gets attributes 0x4220, a sparse
 * summary and a 0x40 row per cluster without data, F-9, one that is not
 * sparse an 0x840 row per unwritten cluster, F-13; one named stream
 * gets a 0xB0 reference with its own encrypted stream table, F-5, and the
 * journal's Stream change and Named data extend, F-8). Built for a file
 * with at most one named stream (not empty, not sparse, not of a sparse
 * file) that is not in an integrity folder. A folder stream gives a new,
 * empty folder (refs_wns_efs_restore_dir(): the 0x100 rows in its record,
 * attributes 0x4000, 0x10004000 in its parent's reference, F-4; the
 * journal 0x100, 0x8100, 0x48100, 0x80048100, F-2); a folder stream holds
 * no child (F-FEAT-071), so none is restored. A volume not shut down
 * cleanly is refused.
 * Exit status: 0 success, 1 PATH not found, not encrypted or refused, 2
 * the volume cannot be opened, OUT cannot be written or the arguments are
 * wrong.
 */
#include <fcntl.h>
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#include "refs_efs.h"
#include "refs_efsraw.h"
#include "refs_le.h"
#include "refs_ns.h"
#include "refs_stream.h"
#include "refs_volume.h"
#include "refs_tool.h"
#include "refs_user.h"
#include "refs_util.h"
#include "refs_utf.h"
#include "refs_wgate.h"
#include "refs_wsess.h"
#include "refs_replay.h"

/* rows listed at most (the test files have a few hundred) */
#define REFS_EFS_ROWS_MAX	4096

#define PATH_MAX_BYTES	8192
#define FILETIME_UNIX	116444736000000000ULL

static struct refs_tool tool = {
	.name = "refs-efs",
	.usage = "refs-efs [--offset BYTES | --partition N] backup IMAGE PATH OUT\n"
		 "       refs-efs [--offset BYTES | --partition N] restore IMAGE PATH IN\n"
		 "       refs-efs [--offset BYTES | --partition N] rows IMAGE PATH\n"
		 "       refs-efs --partitions IMAGE",
	.help = "Write the raw EFS backup stream of an encrypted folder or\n"
		"file of a ReFS volume to OUT (a new file, mode 0600), as\n"
		"Windows' ReadEncryptedFileRaw gives it. No key is read or\n"
		"needed. Integrity files, more than one named stream,\n"
		"sparse files whose size is not a multiple of 64 KiB and\n"
		"files of 4 GiB (2^32 bytes) or more are refused.\n"
		"restore writes the encrypted file PATH (a new name) from the\n"
		"raw stream IN, as WriteEncryptedFileRaw does, with at most\n"
		"one named stream; more named streams, empty or sparse ones\n"
		"and integrity folders are refused. A folder stream gives a\n"
		"new, empty encrypted folder PATH (the stream holds no child).\n"
		"rows lists the extent rows of a file's data stream as\n"
		"VCN+COUNT@REL/FLAGS, REL the LCN less the file's lowest\n"
		"(a test aid; the data is not read).\n",
};

struct rows_ctx {
	u64 vcn[REFS_EFS_ROWS_MAX];
	u64 vlcn[REFS_EFS_ROWS_MAX];
	u32 n[REFS_EFS_ROWS_MAX];
	u16 fl[REFS_EFS_ROWS_MAX];
	u32 cnt;
};

static int rows_one(void *ctx, u32 layer, u64 vcn, u32 count, u64 vlcn,
		    u16 flags)
{
	struct rows_ctx *r = ctx;

	if (r->cnt == REFS_EFS_ROWS_MAX)
		return -E2BIG;
	r->vcn[r->cnt] = vcn;
	r->vlcn[r->cnt] = vlcn;
	r->n[r->cnt] = count;
	r->fl[r->cnt++] = flags;
	return 0;
}

/* The extent rows of PATH's data stream, LCNs relative (spec 054 F-9) */
static int rows(struct refs_ns *ns, const char *path)
{
	static u8 path16[2 * PATH_MAX_BYTES], stored[2 * REFS_NS_NAME_MAX];
	static struct rows_ctx r;
	struct refs_stream *s;
	struct refs_entry e;
	size_t units = 0;
	u64 low = U64_MAX;
	u32 i;
	int ret;

	while (*path == '/')
		path++;
	if (refs_utf8_to_utf16(path, strlen(path), path16, PATH_MAX_BYTES,
			       &units)) {
		fprintf(stderr, "refs-efs: %s: not valid UTF-8 or too long\n",
			path);
		return 2;
	}
	r.cnt = 0;
	ret = refs_ns_resolve(ns, path16, units, &e, stored);
	if (!ret)
		ret = refs_stream_open(ns, &e, REFS_S_DATA_EXT, NULL, 0, &s);
	if (!ret) {
		ret = refs_stream_extents(s, rows_one, &r);
		refs_stream_close(s);
	}
	if (ret) {
		fprintf(stderr, "refs-efs: /%s: %s (%d)\n", path,
			refs_tool_errtext(ret), ret);
		return 1;
	}
	for (i = 0; i < r.cnt; i++)
		if (r.vlcn[i] < low)
			low = r.vlcn[i];
	for (i = 0; i < r.cnt; i++)
		printf("%llu+%u@%llu/0x%x\n", (unsigned long long)r.vcn[i],
		       r.n[i], (unsigned long long)(r.vlcn[i] - low), r.fl[i]);
	return 0;
}

#define RESTORE_MAX	(256u << 20)	/* the largest stream read in */

/* Named streams of the file (F-5): counted, the backup refuses them */
/* The one named stream of a file (F-FEAT-072 F-5), its name copied */
struct named_one {
	u32 n;
	u16 units;
	bool efs;
	u8 name[2 * REFS_NS_NAME_MAX];
};

static int count_named(void *ctx, const struct refs_stream_ent *se)
{
	struct named_one *o = ctx;

	if (se->snapshot)
		return 0;
	if (!o->n++ && se->name_len <= REFS_NS_NAME_MAX) {
		o->units = se->name_len;
		o->efs = se->efs;
		memcpy(o->name, se->name, 2 * (size_t)se->name_len);
	}
	return 0;
}

/*
 * @len bytes of the stored ciphertext from @off of the encrypted data
 * stream @s into @buf: the clusters as they are on the disk (F-FEAT-045).
 * The last 512-byte unit reaches past the size, so each cluster is looked
 * up at its start and read from there, one cluster at a time; holes,
 * compressed and checksummed data are refused.
 */
static int read_ct(struct refs_volume *vol, struct refs_stream *s, u64 off,
		   u8 *buf, u32 len)
{
	u32 cs = vol->vbr.cluster_size, in, n;
	struct refs_extent x;
	int ret;

	while (len) {
		in = off % cs;
		ret = refs_stream_extent(s, off - in, &x);
		if (ret)
			return ret;
		if (!x.mapped || x.resident || x.compressed || x.csum ||
		    x.phys == U64_MAX)
			return -EOPNOTSUPP;
		n = cs - in < len ? cs - in : len;
		ret = refs_dev_read(vol->dev, x.phys + in, buf, n);
		if (ret)
			return ret;
		off += n;
		buf += n;
		len -= n;
	}
	return 0;
}

/*
 * The clusters of the 64 KiB chunk at @off of the stream @s that hold
 * data (bit i: cluster i of the chunk), F-FEAT-072 F-11: a hole and an
 * unwritten range (a 0x40 row, F-9, or an 0x840 row, F-13) hold none
 */
static int chunk_present(struct refs_volume *vol, struct refs_stream *s,
			 u64 off, u64 size, u16 *present)
{
	u32 cs = vol->vbr.cluster_size, i;
	struct refs_extent x;
	int ret;

	*present = 0;
	for (i = 0; i < REFS_EFSRAW_CHUNK / cs && off + (u64)i * cs < size;
	     i++) {
		ret = refs_stream_extent(s, off + (u64)i * cs, &x);
		if (ret)
			return ret;
		if (x.mapped)
			*present |= 1u << i;
	}
	return 0;
}

/* Room for the data records of @size bytes (one per 64 KiB chunk) */
static size_t data_room(u64 size)
{
	return (size_t)((size + REFS_EFSRAW_CHUNK - 1) / REFS_EFSRAW_CHUNK) *
	       (REFS_EFSRAW_REC_HDR + REFS_EFSRAW_CHUNK);
}

/*
 * The data records of the stream @s into @buf at @*at (F-FEAT-072 F-1,
 * F-11): per 64 KiB chunk the header, then per cluster holding data its
 * stored ciphertext (the cluster, the file's last cluster its bytes
 * rounded up to 512); a chunk without data a header only
 */
static int put_data(struct refs_ns *ns, struct refs_stream *s,
		    const struct refs_stream_info *si, u8 *buf, size_t *at)
{
	u32 cs = ns->vol->vbr.cluster_size, payload, i, n;
	u64 off, left;
	int ret = 0;

	for (off = 0; !ret && off < si->size; off += REFS_EFSRAW_CHUNK) {
		u8 *ct = buf + *at + REFS_EFSRAW_REC_HDR;
		u16 present = 0;

		ret = chunk_present(ns->vol, s, off, si->size, &present);
		if (!ret)
			ret = refs_efsraw_data_hdr(buf + *at, off, si->size, cs,
						   si->sparse, present, &payload);
		for (i = 0; !ret && i < REFS_EFSRAW_CHUNK / cs; i++) {
			if (!(present & (1u << i)))
				continue;
			left = si->size - off - (u64)i * cs;
			n = left < cs ? (u32)left : cs;
			n = (n + REFS_EFSRAW_UNIT - 1) / REFS_EFSRAW_UNIT *
			    REFS_EFSRAW_UNIT;
			ret = read_ct(ns->vol, s, off + (u64)i * cs, ct, n);
			ct += n;
		}
		if (!ret && ct != buf + *at + REFS_EFSRAW_REC_HDR + payload)
			ret = -EIO;
		if (!ret)
			*at += REFS_EFSRAW_REC_HDR + payload;
	}
	return ret;
}

/*
 * The raw stream of an encrypted file (F-FEAT-071, F-FEAT-072 F-1, F-5):
 * the folder part, the "::$DATA" name record and the data records of the
 * unnamed stream, then for a named stream its ":NAME:$DATA" name record
 * and its own data records. Into a new @*out. Refused: more than one
 * named stream, an empty or sparse named stream (no sample: EXP-807/808
 * hold one 50-byte stream).
 */
static int build_file(struct refs_ns *ns, const struct refs_entry *e,
		      const struct refs_efs *efs, u8 **out, size_t *len)
{
	struct refs_stream_info si, ni = {};
	struct refs_stream *s, *ns_s = NULL;
	struct named_one *o;
	size_t at = 0, need, nrec = 0;
	u8 *buf = NULL;
	int ret;

	o = calloc(1, sizeof(*o));
	if (!o)
		return -ENOMEM;
	ret = refs_stream_list(ns, e, count_named, o);
	if (!ret && o->n > 1)
		ret = -EOPNOTSUPP;
	if (!ret && o->n &&
	    (!o->efs || !o->units || o->units > REFS_NS_NAME_MAX))
		ret = -EOPNOTSUPP;
	if (ret) {
		free(o);
		return ret;
	}
	ret = refs_stream_open(ns, e, REFS_S_DATA_EXT, NULL, 0, &s);
	if (ret) {
		free(o);
		return ret;
	}
	refs_stream_stat(s, &si);
	ret = -EOPNOTSUPP;
	/* F-FEAT-078: no raw stream of 2^32 bytes or more (Windows makes none) */
	if (si.resident || si.checksummed || si.size > SIZE_MAX / 4 ||
	    si.size >= REFS_EFSRAW_SIZE_MAX)
		goto out;
	if (o->n) {
		ret = refs_stream_open(ns, e, REFS_S_NAMED_EXT, o->name,
				       o->units, &ns_s);
		if (ret)
			goto out;
		refs_stream_stat(ns_s, &ni);
		ret = -EOPNOTSUPP;
		if (ni.resident || ni.checksummed || ni.sparse || !ni.size ||
		    ni.size > SIZE_MAX / 4 || ni.size >= REFS_EFSRAW_SIZE_MAX)
			goto out;
		nrec = REFS_EFSRAW_NAME_FIXED + 2 * ((size_t)o->units + 7);
	}
	need = refs_efsraw_folder_len(efs->len) + REFS_EFSRAW_DATA_NAME_LEN +
	       data_room(si.size) + nrec + (o->n ? data_room(ni.size) : 0);
	ret = -ENOMEM;
	buf = malloc(need);
	if (!buf)
		goto out;
	ret = refs_efsraw_build_folder(efs->body, efs->len, buf, need, &at);
	if (!ret) {
		refs_efsraw_data_name(buf + at);
		at += REFS_EFSRAW_DATA_NAME_LEN;
		ret = put_data(ns, s, &si, buf, &at);
	}
	if (!ret && o->n)
		ret = refs_efsraw_named_name(o->name, o->units, buf + at,
					     need - at, &nrec);
	if (!ret && o->n) {
		at += nrec;
		ret = put_data(ns, ns_s, &ni, buf, &at);
	}
	if (ret)
		goto out;
	*out = buf;
	*len = at;
	buf = NULL;
out:
	free(buf);
	free(o);
	if (ns_s)
		refs_stream_close(ns_s);
	refs_stream_close(s);
	return ret;
}

/* The stream of @path into @out: 0, 1 (not found or refused) or 2 */
static int backup(struct refs_ns *ns, const char *path, const char *out)
{
	static u8 path16[2 * PATH_MAX_BYTES], stored[2 * REFS_NS_NAME_MAX];
	struct refs_recval rv;
	struct refs_entry e;
	struct refs_efs efs;
	size_t units = 0, len = 0, need;
	u8 *buf;
	int ret, fd;

	while (*path == '/')
		path++;
	if (refs_utf8_to_utf16(path, strlen(path), path16, PATH_MAX_BYTES,
			       &units)) {
		fprintf(stderr, "refs-efs: %s: not valid UTF-8 or too long\n",
			path);
		return 2;
	}
	ret = refs_ns_resolve(ns, path16, units, &e, stored);
	if (!ret)
		ret = refs_ns_record(ns, &e, &rv);
	if (ret) {
		fprintf(stderr, "refs-efs: /%s: %s (%d)\n", path,
			refs_tool_errtext(ret), ret);
		return 1;
	}
	ret = refs_efs_read_rec(ns->vol, &rv, &efs);
	refs_recval_free(&rv);
	if (ret == -ENOENT) {
		fprintf(stderr, "refs-efs: /%s: not encrypted\n", path);
		return 1;
	}
	if (ret) {
		fprintf(stderr, "refs-efs: /%s: its $EFS cannot be read: %s (%d)\n",
			path, refs_tool_errtext(ret), ret);
		return 1;
	}
	if (!e.is_dir) {
		buf = NULL;
		ret = build_file(ns, &e, &efs, &buf, &len);
		refs_efs_free(&efs);
		if (ret == -EOPNOTSUPP) {
			fprintf(stderr, "refs-efs: /%s: %s\n", path,
				"not supported yet: an integrity file, more than one named stream, or a sparse one");
			return 1;
		}
	} else {
		need = refs_efsraw_folder_len(efs.len);
		buf = malloc(need);
		ret = buf ? refs_efsraw_build_folder(efs.body, efs.len, buf,
						     need, &len) : -ENOMEM;
		refs_efs_free(&efs);
	}
	if (ret) {
		fprintf(stderr, "refs-efs: /%s: %s (%d)\n", path,
			refs_tool_errtext(ret), ret);
		free(buf);
		return 1;
	}
	fd = open(out, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
	if (fd < 0 || write(fd, buf, len) != (ssize_t)len || close(fd)) {
		perror(out);
		if (fd >= 0)
			unlink(out);
		free(buf);
		return 2;
	}
	free(buf);
	return 0;
}

/* @in whole into a new buffer: 0, 1 (too large) or 2 */
static int read_in(const char *in, u8 **buf, size_t *len)
{
	size_t cap = 1u << 20, have = 0;
	ssize_t n;
	u8 *b = NULL, *nb;
	int fd = open(in, O_RDONLY | O_CLOEXEC);

	if (fd < 0) {
		perror(in);
		return 2;
	}
	for (;;) {
		if (!b || have == cap) {
			if (b)
				cap *= 2;
			if (cap > RESTORE_MAX) {
				fprintf(stderr, "refs-efs: %s: larger than %u bytes\n",
					in, RESTORE_MAX);
				free(b);
				close(fd);
				return 1;
			}
			nb = realloc(b, cap);
			if (!nb) {
				perror(in);
				free(b);
				close(fd);
				return 2;
			}
			b = nb;
		}
		n = read(fd, b + have, cap - have);
		if (n < 0) {
			perror(in);
			free(b);
			close(fd);
			return 2;
		}
		if (!n)
			break;
		have += n;
	}
	close(fd);
	*buf = b;
	*len = have;
	return 0;
}

/* The current time as a FILETIME */
static u64 now_filetime(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (u64)ts.tv_sec * 10000000ULL + (u64)ts.tv_nsec / 100 +
	       FILETIME_UNIX;
}

/*
 * The parent folder of @path16 (@units, no leading slash): its directory
 * ID in @pdir, the leaf name's offset in @leaf
 */
static int restore_parent(struct refs_ns *ns, const u8 *path16, size_t units,
			  u64 *pdir, size_t *leaf)
{
	static u8 stored[2 * REFS_NS_NAME_MAX];
	struct refs_entry e;
	size_t i;
	int ret;

	for (i = units; i && refs_le16(path16 + 2 * (i - 1)) != '/'; i--)
		;
	*leaf = i;
	if (!i) {
		*pdir = REFS_NS_ROOT;
		return 0;
	}
	ret = refs_ns_resolve(ns, path16, i - 1, &e, stored);
	if (!ret && !e.is_dir)
		ret = -ENOTDIR;
	if (!ret)
		*pdir = e.dir_id;
	return ret;
}

/*
 * The write of a checked stream @r to @path: one transaction (spec 054
 * T009). The session takes @vol and @ns (both set to NULL). 0, 1 or 2.
 */
static int restore_write(struct refs_volume **vol, struct refs_ns **ns,
			 const char *path, const u8 *path16, size_t units,
			 const struct refs_efsraw *r)
{
	struct refs_open_opts oo = { 0 };
	char msg[REFS_WGATE_MSG_LEN] = "";
	struct refs_wsess w = {};
	struct refs_wns_ctx c;
	struct refs_wns_new out;
	size_t leaf = 0;
	u64 pdir = 0, id = 0;
	int ret, cret;

	ret = restore_parent(*ns, path16, units, &pdir, &leaf);
	if (ret) {
		fprintf(stderr, "refs-efs: /%s: parent folder: %s\n", path,
			refs_tool_errtext(ret));
		return 1;
	}
	if (refs_replay_needed(*vol)) {
		fprintf(stderr, "refs-efs: /%s: volume not shut down cleanly: refused\n",
			path);
		return 1;
	}
	ret = refs_wgate_mount(*vol, REFS_WGATE_RW, msg, sizeof(msg));
	if (ret) {
		fprintf(stderr, "refs-efs: /%s: writing refused: %s\n", path,
			msg[0] ? msg : refs_tool_errtext(ret));
		return 1;
	}
	ret = refs_wsess_start(&w, (*vol)->pc.dev, &oo, *vol, *ns,
			       REFS_WSESS_COMMIT_DEFAULT);
	*vol = NULL;
	*ns = NULL;
	if (ret) {
		fprintf(stderr, "refs-efs: /%s: the writer could not start: %s (%d)\n",
			path, refs_tool_errtext(ret), ret);
		refs_wsess_free(&w);
		return 1;
	}
	refs_wsess_ctx(&w, &c);
	/* a folder stream: a new, empty folder (spec 054 T010) */
	if (r->kind == REFS_EFSRAW_FOLDER)
		ret = refs_wns_efs_restore_dir(w.tx, &c, &w.ids, pdir,
					       path16 + 2 * leaf,
					       (u16)(units - leaf),
					       now_filetime(), r, &id);
	else
		ret = refs_wns_efs_restore(w.tx, &c, pdir, path16 + 2 * leaf,
					   (u16)(units - leaf), now_filetime(),
					   r, &out);
	ret = refs_wsess_done(&w, ret, r->size);
	if (!ret)
		ret = refs_wsess_commit(&w);
	cret = refs_wsess_close(&w);
	if (!ret)
		ret = cret;
	refs_wsess_free(&w);
	if (ret) {
		fprintf(stderr, "refs-efs: /%s: restore failed: %s (%d)\n",
			path, refs_tool_errtext(ret), ret);
		return ret == -EOPNOTSUPP || ret == -EEXIST || ret == -E2BIG ||
		       ret == -EACCES ? 1 : 2;
	}
	return 0;
}

/* A restore of @in to @path: 0, 1 (refused) or 2 */
static int restore(struct refs_volume **vol, struct refs_ns **ns,
		   const char *path, const char *in)
{
	static u8 path16[2 * PATH_MAX_BYTES], stored[2 * REFS_NS_NAME_MAX];
	u32 cs = (*vol)->vbr.cluster_size;
	struct refs_efsraw r;
	struct refs_entry e;
	size_t units = 0, len = 0;
	u8 *buf = NULL;
	int ret;

	while (*path == '/')
		path++;
	if (refs_utf8_to_utf16(path, strlen(path), path16, PATH_MAX_BYTES,
			       &units) || !units) {
		fprintf(stderr, "refs-efs: %s: not valid UTF-8 or too long\n",
			path);
		return 2;
	}
	ret = refs_ns_resolve(*ns, path16, units, &e, stored);
	if (ret != -ENOENT) {
		fprintf(stderr, "refs-efs: /%s: %s\n", path,
			ret ? refs_tool_errtext(ret) : "exists");
		return 1;
	}
	ret = read_in(in, &buf, &len);
	if (ret)
		return ret;
	ret = refs_efsraw_parse(buf, len, &r);
	if (ret) {
		fprintf(stderr, "refs-efs: %s: not a raw EFS stream this tool takes (%d)\n",
			in, ret);
		free(buf);
		return 1;
	}
	/* the parser checked every header byte against F-FEAT-072 F-1 */
	ret = refs_efsraw_restore_ok(&r, cs);
	if (ret) {
		fprintf(stderr, "refs-efs: %s: %s\n", in,
			r.kind == REFS_EFSRAW_FOLDER ?
			"a folder stream with data records: refused" :
			"a data record header outside F-FEAT-072 F-1 for this volume's cluster size");
		free(buf);
		return 1;
	}
	ret = restore_write(vol, ns, path, path16, units, &r);
	free(buf);
	return ret;
}

int main(int argc, char **argv)
{
	static const struct option lopts[] = { {} };
	struct refs_dev *dev = NULL;
	struct refs_volume *vol = NULL;
	struct refs_ns *ns = NULL;
	int opt, ret, status;

	while ((opt = refs_tool_getopt(&tool, argc, argv, "", lopts)) != -1)
		refs_tool_usage(&tool);
	refs_tool_args(&tool, argc, argv, 3, 4);
	if (argc - optind == 3 ? strcmp(argv[optind], "rows") :
	    strcmp(argv[optind], "backup") && strcmp(argv[optind], "restore"))
		refs_tool_usage(&tool);
	/* restore writes: the image exclusively, raw images only */
	tool.rw = !strcmp(argv[optind], "restore");
	if (refs_tool_open(&tool, argv[optind + 1], &dev))
		return REFS_EXIT_START;
	ret = refs_volume_open(dev, &(struct refs_open_opts){
			       .older_ckpt = tool.older_ckpt }, &vol);
	if (!ret)
		ret = refs_ns_open(vol, &ns);
	if (ret) {
		fprintf(stderr, "refs-efs: %s: volume cannot be opened: %s (%d)\n",
			argv[optind + 1], refs_tool_errtext(ret), ret);
		refs_volume_close(vol);
		refs_dev_put(dev);
		return REFS_EXIT_START;
	}
	if (!strcmp(argv[optind], "rows"))
		status = rows(ns, argv[optind + 2]);
	else if (strcmp(argv[optind], "restore"))
		status = backup(ns, argv[optind + 2], argv[optind + 3]);
	else
		status = restore(&vol, &ns, argv[optind + 2], argv[optind + 3]);
	refs_ns_close(ns);
	refs_volume_close(vol);
	refs_dev_put(dev);
	return status;
}
