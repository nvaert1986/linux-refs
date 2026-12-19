// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_data.c - libFuzzer harness for reading file data (spec 005 T016):
 * attribute keys and values, and whole record values opened as streams
 * (summaries, extent rows, layer chains, named streams, snapshots,
 * checksums) against a data volume of the builder.
 *
 * Input: one selector byte, then the data. Selector: layout =
 * sel % RB_NLAYOUTS, mode = sel / RB_NLAYOUTS % 4: 0 and 3 a record value,
 * 1 a logical attribute key, 2 an attribute value (and the same bytes as a
 * reparse buffer, spec 006 T013). Record values also have their reparse
 * point and their extended attributes (spec 015 T006) read.
 *
 * The data volumes carry a fake decryptor (spec 017 T008): an encrypted
 * file whose $EFS entry has a thumbprint starting with 0xA0 opens, and its
 * units are "decrypted" by XOR, so the decryption paths of the stream
 * layer are reached; other thumbprints get no key.
 */
#include "fuzz_common.h"
#include "refs_ea.h"
#include "refs_efs.h"
#include "refs_reparse.h"
#include "refs_stream.h"

#define READ_CAP	(256 * 1024)	/* bytes read per input at most */

static struct {
	struct refs_dev *dev;
	struct refs_volume *vol;
} dv[RB_NLAYOUTS];

static int fake_open(const struct refs_efs_ops *ops, const struct refs_efs *efs,
		     void **fkey)
{
	u32 i;

	FUZZ_ASSERT(efs->n && efs->n <= REFS_EFS_MAX_ENTRIES);
	for (i = 0; i < efs->n; i++)
		if (efs->e[i].thumb[0] == 0xA0 &&
		    efs->e[i].prot != REFS_EFS_PROT_UNSUP)
			break;
	if (i == efs->n)
		return -EACCES;
	*fkey = (void *)ops;
	return 0;
}

static int fake_decrypt(const struct refs_efs_ops *ops, void *fkey, u64 off,
			u8 *buf, u32 len)
{
	u32 i;

	/* the stream layer hands out whole units only (F-FEAT-045) */
	FUZZ_ASSERT(fkey == ops && !(off % REFS_EFS_UNIT) &&
		    len && !(len % REFS_EFS_UNIT));
	for (i = 0; i < len; i++)
		buf[i] ^= (u8)(off + i);
	return 0;
}

static void fake_close(const struct refs_efs_ops *ops, void *fkey)
{
	FUZZ_ASSERT(fkey == ops);
}

static const struct refs_efs_ops fake_efs = {
	.open = fake_open, .decrypt = fake_decrypt, .close = fake_close,
};

/* One data volume per layout, built once (rb_data_volume()) */
static struct refs_volume *data_vol(unsigned int l)
{
	struct refs_bparams bp = rb_layouts[l];
	u8 *img;

	if (dv[l].vol)
		return dv[l].vol;
	img = rb_data_volume(&bp);
	FUZZ_ASSERT(img);
	bp.clusters = RB_BIG_CLUSTERS;
	FUZZ_ASSERT(!refs_memdev_create(img, rb_bytes(&bp), &dv[l].dev));
	FUZZ_ASSERT(!refs_volume_open(dv[l].dev, NULL, &dv[l].vol));
	dv[l].vol->efs = &fake_efs;
	refs_free(img);
	return dv[l].vol;
}

static int count_ent(void *ctx, const struct refs_stream_ent *se)
{
	FUZZ_ASSERT(se->name && se->name_len);
	(*(u32 *)ctx)++;
	return 0;
}

/* Open one stream and read it within the cap; check what comes back */
/*
 * 1.6, spec 090: the pieces of refs_stream_extent() tile the stream (each
 * at least one byte, none past the size), a compressed or resident piece
 * has no disk address, and the marker totals stay within the size
 */
static void check_extents(struct refs_stream *s,
			  const struct refs_stream_info *si)
{
	struct refs_markers m;
	struct refs_extent x;
	u64 off = 0;
	u32 n = 0;

	while (off < si->size && n++ < 4096) {
		if (refs_stream_extent(s, off, &x))
			return;
		FUZZ_ASSERT(x.len && x.len <= si->size - off);
		if (x.compressed || x.resident)
			FUZZ_ASSERT(x.lcn == U64_MAX && x.mapped);
		if (x.resident)
			FUZZ_ASSERT(x.vlcn == U64_MAX && !x.compressed);
		if (!x.mapped)
			FUZZ_ASSERT(x.lcn == U64_MAX && x.vlcn == U64_MAX);
		off += x.len;
	}
	if (off >= si->size)
		FUZZ_ASSERT(refs_stream_extent(s, si->size, &x) == -ENXIO);
	if (si->size < (64ULL << 20) && !refs_stream_markers(s, &m))
		FUZZ_ASSERT(m.compressed <= si->size && m.shared <= si->size);
}

static void read_stream(struct refs_volume *vol, const struct refs_recval *rv,
			enum refs_stream_kind kind, const char *ascii)
{
	static u8 buf[65536];
	u8 name[16];
	struct refs_stream_info si;
	struct refs_stream *s;
	u64 off = 0, st, len;
	u32 total = 0, done, i;
	bool mapped;

	for (i = 0; ascii && ascii[i]; i++) {
		name[2 * i] = ascii[i];
		name[2 * i + 1] = 0;
	}
	if (refs_stream_open_rec(vol, rv, kind, ascii ? name : NULL, i, &s))
		return;
	refs_stream_stat(s, &si);
	while (off < si.size && total < READ_CAP) {
		if (refs_stream_read(s, off, buf, sizeof(buf), &done))
			break;
		FUZZ_ASSERT(done <= sizeof(buf) && done);
		total += done;
		off += done;
	}
	/* the last bytes, and a map in the middle */
	if (si.size && !refs_stream_read(s, si.size - 1, buf, 16, &done))
		FUZZ_ASSERT(done == 1);
	if (si.size && !refs_stream_map(s, si.size / 2, &st, &len, &mapped))
		FUZZ_ASSERT(len && st == si.size / 2 &&
			    len <= si.size - si.size / 2);
	check_extents(s, &si);
	refs_stream_close(s);
}

/* The extended attributes of a record: entries inside their list */
static void check_eas(struct refs_volume *vol, const struct refs_recval *rv)
{
	struct refs_ea_set s;
	struct refs_ea_wsl w;
	u32 i;

	if (refs_ea_read_rec(vol, rv, &s)) {
		FUZZ_ASSERT(!s.n && !s.list);
		return;
	}
	for (i = 0; i < s.n; i++)
		FUZZ_ASSERT(s.e[i].name >= s.list &&
			    s.e[i].val + s.e[i].val_len <=
			    s.list + s.list_len);
	refs_ea_wsl(&s, &w);
	refs_ea_free(&s);
}

/*
 * A reparse buffer (F-REC-077, F-REC-087): names and data inside it;
 * LX_SYMLINK's target (spec 018 FR-001) inside the data, without a NUL
 */
static void check_reparse(const u8 *buf, u32 len)
{
	struct refs_reparse r;
	const u8 *t;
	u32 tlen;

	if (refs_reparse_parse(buf, len, &r))
		return;
	FUZZ_ASSERT(r.data >= buf && r.data + r.data_len <= buf + len);
	if (!refs_reparse_lx_target(&r, &t, &tlen))
		FUZZ_ASSERT(tlen && t >= r.data + 4 &&
			    t + tlen <= r.data + r.data_len &&
			    !memchr(t, 0, tlen));
	if (r.subst) {
		FUZZ_ASSERT(r.subst_len && r.subst >= buf &&
			    r.subst + 2 * r.subst_len <= buf + len);
		FUZZ_ASSERT(r.print >= buf &&
			    r.print + 2 * r.print_len <= buf + len);
		fuzz_touch_row(NULL, &(struct refs_row){
			.key = r.subst, .key_len = 2 * r.subst_len,
			.val = r.print, .val_len = 2 * r.print_len });
	}
}

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	unsigned int l, mode;
	struct refs_attr a;
	struct refs_value v;

	if (size < 2 || size > 65536)
		return 0;
	refs_user_set_log_quiet(true);
	l = data[0] % RB_NLAYOUTS;
	mode = data[0] / RB_NLAYOUTS % 4;
	data++;
	size--;
	if (mode == 1) {		/* a logical key (F-REC-078) */
		if (!refs_attr_key(data, size, data[0] & 1, &a) && a.name)
			FUZZ_ASSERT(a.name >= data &&
				    a.name + 2 * a.name_len <= data + size);
		return 0;
	}
	if (mode == 2) {		/* a value (F-REC-079, F-FEAT-026) */
		memset(&a, 0, sizeof(a));
		a.type = data[0] & 1 ? REFS_ATTR_STREAM : REFS_ATTR_DATA;
		a.val = data;
		a.len = size;
		if (!refs_attr_value(&a, 1 + (data[0] >> 1 & 1), &v) && v.data)
			FUZZ_ASSERT(v.data + v.size <= data + size);
		check_reparse(data, size);
		return 0;
	}
	{			/* a record value, opened every way */
		struct refs_volume *vol = data_vol(l);
		struct refs_recval rv = { .holder = 0x701 };
		struct refs_reparse rp;
		u32 n = 0;

		rv.val = malloc(size);
		FUZZ_ASSERT(rv.val);
		memcpy(rv.val, data, size);
		rv.len = size;
		if (!refs_record_parse(rv.val, rv.len, REFS_REC_ANY, &rv.rec)) {
			read_stream(vol, &rv, REFS_S_DATA, NULL);
			read_stream(vol, &rv, REFS_S_NAMED, "s1");
			read_stream(vol, &rv, REFS_S_NAMED, "s2");
			read_stream(vol, &rv, REFS_S_SNAPSHOT, "snap1");
			refs_stream_list_rec(vol, &rv, count_ent, &n);
			check_eas(vol, &rv);
			if (!refs_reparse_read_rec(vol, &rv, &rp)) {
				check_reparse(rp.buf, rp.buf_len);
				refs_reparse_free(&rp);
			}
		}
		free(rv.val);
	}
	return 0;
}
