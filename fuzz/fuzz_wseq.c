// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_wseq.c - libFuzzer harness of the writer fuzzer (spec 044 FR-024,
 * T019): input bytes as an operation sequence on the core executor's loop
 * (tests/refs_wstep.c: the writer session as refs-fuse uses it, on an
 * overlay of a fresh mkfs.refs volume of 3.4, 3.7 or 3.14), with commits
 * as the input asks and as the session's bounds make them. A small model
 * in C (names, kinds, sizes, link counts, the data and one named stream
 * per file) is checked after every commit through a read-only view of
 * the image: the strict checker without error, every name of the model
 * and nothing else, every byte. Then a cut: input bytes choose an event of
 * the write log and a loss (tests/crash/replay.py's rules), and the image
 * after the cut must pass the strict checker without error and read in
 * full. Coverage guidance finds paths the random step generator rarely
 * reaches; any mismatch aborts.
 *
 * Every operation is one core call (a create is empty, a write one
 * request), so a refused operation changed nothing and the model applies
 * exactly the operations that returned 0. A commit inside an operation
 * (its -EAGAIN retry, or a bound after it) shows the model before or
 * after that operation.
 *
 * A rename can give its target in upper case (spec 060): the view must show
 * each name as it was given last (F-WR-144).
 *
 * EAs (spec 050): set and remove of four names on 3.14, in the model as a
 * list in Windows' order (F-WR-080), checked through the reader; lists
 * are written in Windows' form, padded to 8 (F-FEAT-054, refs_wea_pad).
 *
 * Input: byte 0 the version, then 4 bytes per operation (kind, name, two
 * argument bytes), then 3 bytes of the cut (event, two bytes; loss).
 *
 * Unlike the other harnesses this one is built without REFS_FUZZING: the
 * input mutates no metadata, and a torn checkpoint of a cut keeps the new
 * clock in its first sector while the rest of the slot is old, so only
 * its self checksum makes the reader take the other copy (F-CKPT-002,
 * F-CSUM-013), as the kernel driver, refs-fuse and the tools do.
 */
#include <stdio.h>
#include <unistd.h>

#include "fuzz_common.h"

#ifdef REFS_FUZZING
#error "fuzz_wseq needs the checksums on: build it without REFS_FUZZING"
#endif
#include "refs_ea.h"
#include "refs_mkfs.h"
#include "refs_stream.h"
#include "refs_strict.h"
#include "refs_wea.h"
#include "tests/refs_wstep.h"

#define NVER	3
#define NNAME	8	/* names: f0..f3 in the root, f0..f3 in /d */
#define NOBJ	8
#define MAXDATA	(48U << 10)
#define MAXSTRM	2048U
#define MAXOPS	96
#define NEA	4	/* EA names: ea0..ea3 */
#define MAXEA	600

static struct refs_dev *base[NVER];

/* the model: name slots pointing at file objects */
struct mobj {
	bool used;
	u8 *data;
	u32 size;
	u8 *sdata;
	u32 ssize;
	bool stream;
	/* EAs (spec 050): slots of EANAMES in list order, their values */
	u8 nea;
	u8 ea[NEA];
	u16 ealen[NEA];
	u8 eaval[NEA][MAXEA];
};

struct model {
	int name[NNAME];	/* object of each name, -1: none */
	bool upper[NNAME];	/* it was given in upper case */
	struct mobj o[NOBJ];
	bool links;		/* the version has hard links */
};

static struct model cur, pre, post;

static void m_free(struct model *m)
{
	int i;

	for (i = 0; i < NOBJ; i++) {
		free(m->o[i].data);
		free(m->o[i].sdata);
	}
	memset(m, 0, sizeof(*m));
}

static void m_copy(struct model *d, const struct model *s)
{
	int i;

	m_free(d);
	*d = *s;
	for (i = 0; i < NOBJ; i++) {
		d->o[i].data = NULL;
		d->o[i].sdata = NULL;
		if (!s->o[i].used)
			continue;
		d->o[i].data = malloc(MAXDATA);
		d->o[i].sdata = malloc(MAXSTRM);
		FUZZ_ASSERT(d->o[i].data && d->o[i].sdata);
		memcpy(d->o[i].data, s->o[i].data, s->o[i].size);
		memcpy(d->o[i].sdata, s->o[i].sdata, s->o[i].ssize);
	}
}

static const char *const eanames[NEA] = { "ea0", "ea1", "ea2", "ea3" };

static const char *const paths[NNAME] = {
	"/f0", "/f1", "/f2", "/f3", "/d/f0", "/d/f1", "/d/f2", "/d/f3",
};

static const char *const upaths[NNAME] = {
	"/F0", "/F1", "/F2", "/F3", "/d/F0", "/d/F1", "/D/F2", "/D/F3",
};

/* the content of every write: cheap, and a function of key and offset */
static void content(const char *seed, const char *key, u64 off, u8 *buf,
		    size_t len)
{
	u32 h = 2166136261U;
	size_t i;

	for (; *key; key++)
		h = (h ^ (u8)*key) * 16777619U;
	h ^= (u32)strtoul(seed, NULL, 10);
	for (i = 0; i < len; i++)
		buf[i] = (u8)(h + (off + i) * 0x9DU + ((off + i) >> 7));
}

static int m_links(const struct model *m, int obj)
{
	int i, n = 0;

	for (i = 0; i < NNAME; i++)
		n += m->name[i] == obj;
	return n;
}

static int m_new(struct model *m)
{
	int i;

	for (i = 0; i < NOBJ; i++)
		if (!m->o[i].used) {
			memset(&m->o[i], 0, sizeof(m->o[i]));
			m->o[i].used = true;
			m->o[i].data = calloc(1, MAXDATA);
			m->o[i].sdata = calloc(1, MAXSTRM);
			FUZZ_ASSERT(m->o[i].data && m->o[i].sdata);
			return i;
		}
	return -1;
}

static void m_drop_name(struct model *m, int n)
{
	int obj = m->name[n];

	m->name[n] = -1;
	if (obj >= 0 && !m_links(m, obj)) {
		free(m->o[obj].data);
		free(m->o[obj].sdata);
		memset(&m->o[obj], 0, sizeof(m->o[obj]));
	}
}

/* An operation of the input as a ws_op; its effect on @m if it works */
struct fop {
	struct ws_op op;
	char seed[12];
	int kind;
	int a;		/* name slot */
	int b;		/* second name slot */
	u32 off;
	u32 len;
};

static void m_apply(struct model *m, const struct fop *f)
{
	struct mobj *o = m->name[f->a] >= 0 ? &m->o[m->name[f->a]] : NULL;

	switch (f->kind) {
	case 0:		/* create */
		m->name[f->a] = m_new(m);
		m->upper[f->a] = false;
		break;
	case 1:		/* write */
		content(f->seed, paths[f->a] + 1, f->off, o->data + f->off,
			f->len);
		if (f->off > o->size)
			memset(o->data + o->size, 0, f->off - o->size);
		if (f->off + f->len > o->size)
			o->size = f->off + f->len;
		break;
	case 2:		/* truncate */
		if (f->off > o->size)
			memset(o->data + o->size, 0, f->off - o->size);
		o->size = f->off;
		break;
	case 3:		/* unlink */
		m_drop_name(m, f->a);
		break;
	case 4:		/* rename or move, over a name too */
	{
		int obj = m->name[f->a];

		if (f->a == f->b)
			break;
		m->name[f->a] = -1;
		if (m->name[f->b] >= 0)
			m_drop_name(m, f->b);
		m->name[f->b] = obj;
		m->upper[f->b] = f->op.dst == upaths[f->b];
		break;
	}
	case 5:		/* link */
		m->name[f->b] = m->name[f->a];
		m->upper[f->b] = false;
		break;
	case 6:		/* the named stream, whole */
	{
		char key[16];

		snprintf(key, sizeof(key), "%s:s", paths[f->a] + 1);
		content(f->seed, key, 0, o->sdata, f->len);
		o->ssize = f->len;
		o->stream = true;
		break;
	}
	case 7:		/* EA set: a hit moves to the end (F-WR-080) */
	case 8:		/* EA remove */
	{
		char key[24];
		int i, k = f->b % NEA;

		for (i = 0; i < o->nea && o->ea[i] != k; i++)
			;
		if (i < o->nea) {
			for (; i + 1 < o->nea; i++) {
				o->ea[i] = o->ea[i + 1];
				o->ealen[i] = o->ealen[i + 1];
				memcpy(o->eaval[i], o->eaval[i + 1], MAXEA);
			}
			o->nea--;
		}
		if (f->kind == 8 || !f->len)
			break;
		snprintf(key, sizeof(key), "%s:%s", paths[f->a] + 1,
			 eanames[k]);
		content(f->seed, key, 0, o->eaval[o->nea], f->len);
		o->ea[o->nea] = k;
		o->ealen[o->nea++] = f->len;
		break;
	}
	default:	/* commits */
		break;
	}
}

/* The EAs of @e equal the model's (names upper-cased, F-FEAT-070) */
static bool eas_are(struct refs_ns *ns, const struct refs_entry *e,
		    const struct mobj *o)
{
	struct refs_ea_set set;
	bool ok;
	int i;

	if (refs_ea_read(ns, e, &set))
		return false;
	ok = set.n == o->nea;
	for (i = 0; ok && i < o->nea; i++) {
		char up[4] = { 'E', 'A', (char)('0' + o->ea[i]), 0 };

		ok = set.e[i].name_len == 3 && !memcmp(set.e[i].name, up, 3) &&
		     set.e[i].val_len == o->ealen[i] &&
		     !memcmp(set.e[i].val, o->eaval[i], o->ealen[i]);
	}
	refs_ea_free(&set);
	return ok;
}

static int checks_bad;

/* The view of @dev against @m: names, sizes, bytes, link counts */
static bool view_is(struct refs_dev *dev, const struct model *m)
{
	static u8 buf[MAXDATA];
	struct refs_volume *vol = NULL;
	struct refs_ns *ns = NULL;
	u8 stored[2 * REFS_NS_NAME_MAX];
	bool ok = true;
	u64 dir = REFS_NS_ROOT;
	int i;

	if (refs_volume_open(dev, NULL, &vol))
		return false;
	if (refs_ns_open(vol, &ns)) {
		refs_volume_close(vol);
		return false;
	}
	for (i = 0; ok && i < NNAME; i++) {
		const char *nm = strrchr(paths[i], '/') + 1;
		u8 n16[8];
		struct refs_entry e;
		struct refs_stream *st;
		struct refs_stream_info si;
		u32 done = 0;
		int ret;

		n16[0] = nm[0];
		n16[1] = 0;
		n16[2] = nm[1];
		n16[3] = 0;
		if (i == 4) {	/* the folder /d */
			u8 d16[2] = { 'd', 0 };

			if (refs_ns_lookup(ns, REFS_NS_ROOT, d16, 1, &e, stored) ||
			    !e.is_dir) {
				ok = false;
				break;
			}
			dir = e.dir_id;
		}
		ret = refs_ns_lookup(ns, dir, n16, 2, &e, stored);
		if (m->name[i] < 0) {
			ok = ret == -ENOENT;
			continue;
		}
		if (ret || e.is_dir || e.rec_err ||
		    refs_le16(e.name) != (m->upper[i] ? 'F' : 'f')) {
			ok = false;
			break;
		}
		if (m->links &&
		    (e.rec.link_count ? e.rec.link_count : 1) !=
		    (u32)m_links(m, m->name[i]))
			ok = false;
		if (!ok || refs_stream_open(ns, &e, REFS_S_DATA, NULL, 0, &st)) {
			ok = false;
			break;
		}
		refs_stream_stat(st, &si);
		ok = si.size == m->o[m->name[i]].size &&
		     (!si.size || (!refs_stream_read(st, 0, buf, (u32)si.size,
						     &done) && done == si.size &&
				   !memcmp(buf, m->o[m->name[i]].data, si.size)));
		refs_stream_close(st);
		if (ok)
			ok = eas_are(ns, &e, &m->o[m->name[i]]);
		if (ok && m->o[m->name[i]].stream) {
			u8 sn[2] = { 's', 0 };

			ok = !refs_stream_open(ns, &e, REFS_S_NAMED, sn, 1, &st);
			if (ok) {
				refs_stream_stat(st, &si);
				ok = si.size == m->o[m->name[i]].ssize &&
				     (!si.size ||
				      (!refs_stream_read(st, 0, buf, (u32)si.size,
							 &done) &&
				       !memcmp(buf, m->o[m->name[i]].sdata,
					       si.size)));
				refs_stream_close(st);
			}
		}
	}
	refs_ns_close(ns);
	refs_volume_close(vol);
	return ok;
}

/* The strict checker and a full read of @dev: no error */
static void image_ok(struct refs_dev *dev)
{
	struct refs_dev *v = NULL;
	struct ws_check c;

	FUZZ_ASSERT(!ws_view_create(dev, &v));
	FUZZ_ASSERT(!ws_check_dev(v, NULL, true, &c));
	if (!c.opened || c.errors || c.read_errors)
		fprintf(stderr, "fuzz_wseq: %u strict errors, %u read errors: %s\n",
			c.errors, c.read_errors, c.first);
	FUZZ_ASSERT(c.opened && !c.errors && !c.read_errors);
	refs_dev_put(v);
}

static void on_commit(struct ws *s, void *ctx)
{
	struct refs_dev *v = NULL;
	bool in_op = s->in_op;

	(void)ctx;
	image_ok(s->ov);
	FUZZ_ASSERT(!ws_view_create(s->ov, &v));
	/* inside an operation: before it (an -EAGAIN retry) or after it */
	if (!view_is(v, in_op ? &pre : &cur) && !(in_op && view_is(v, &post)))
		checks_bad++;
	refs_dev_put(v);
}

/* A fresh mkfs.refs volume (the minimum), as fuzz_wns */
static int mkfs_base(unsigned int k, struct refs_dev **out)
{
	static const char *const vers[NVER] = { "3.4", "3.7", "3.14" };
	const char *tmp = getenv("TMPDIR");
	char path[4096], err[512];
	struct refs_mkfs_opts o;
	struct refs_mkfs_target t;
	struct refs_mkfs_layout l;
	struct refs_mkfs_in in;
	const char *const argv[] = { "mkfs.refs", "-q", "-V", vers[k], "--size",
				     "1207959552", path, NULL };
	int fd, ret;

	snprintf(path, sizeof(path), "%s/fuzz-wseq-XXXXXX", tmp ? tmp : "/tmp");
	fd = mkstemp(path);
	if (fd < 0)
		return -1;
	close(fd);
	unlink(path);
	ret = refs_mkfs_opts_parse(7, (char *const *)argv, &o, err, sizeof(err));
	if (!ret)
		ret = refs_mkfs_dev_check(&o, NULL, &t, err, sizeof(err));
	if (!ret) {
		in.minor = o.minor;
		in.target_bytes = t.bytes;
		in.cluster_size = o.cluster_size;
		in.sector_size = t.sector_size;
		in.min_containers = o.min_containers;
		ret = refs_mkfs_layout_compute(&in, &l);
		if (!ret) {
			o.no_check = true;
			ret = refs_mkfs_build(&o, &t, &l, err, sizeof(err));
			refs_mkfs_layout_free(&l);
		}
	}
	if (!ret)
		ret = refs_filedev_open(path, out);
	unlink(path);
	return ret;
}

/* Decode one operation; false when it is not valid on the model */
static bool decode(const u8 *in, unsigned int idx, struct fop *f)
{
	int a = in[1] % NNAME, b = in[3] % NNAME, oa = cur.name[a];

	memset(f, 0, sizeof(*f));
	snprintf(f->seed, sizeof(f->seed), "%u", idx);
	f->op.seed = f->seed;
	f->op.via = -1;
	f->op.path = paths[a];
	f->a = a;
	f->b = b;
	f->kind = in[0] % 11;
	switch (f->kind) {
	case 0:
		f->op.kind = WS_CREATE;	/* empty: one core call */
		return oa < 0;
	case 1:
		f->off = (u32)in[2] * 151U % (MAXDATA / 2);
		f->len = 1 + (u32)in[3] * 97U % (MAXDATA / 2);
		f->op.kind = WS_WRITE;
		f->op.a = f->off;
		f->op.b = f->len;
		return oa >= 0;
	case 2:
		f->off = (u32)in[2] * in[3] % MAXDATA;
		f->op.kind = WS_TRUNC;
		f->op.a = f->off;
		return oa >= 0;
	case 3:
		f->op.kind = WS_DELETE;
		return oa >= 0;
	case 4:
		f->op.kind = WS_RENAME;
		f->op.dst = in[2] & 2 ? upaths[b] : paths[b];
		f->op.a = in[2] & 1;	/* RENAME_NOREPLACE */
		if (f->op.a && cur.name[b] >= 0 && a != b)
			return false;
		return oa >= 0 && (a == b || cur.name[b] != oa);
	case 5:
		f->op.kind = WS_LINK;
		f->op.dst = paths[b];
		return cur.links && oa >= 0 && cur.name[b] < 0;
	case 6:
		f->len = (u32)in[2] * 8U % MAXSTRM;
		f->op.kind = WS_XSET;
		f->op.stream = "s";
		f->op.a = f->len;
		return oa >= 0;
	case 7:
	case 8:
		/* an EA: value 0 to MAXEA - 1 bytes (0 removes, FR-004) */
		f->len = (u32)in[2] * 13U % MAXEA;
		f->op.kind = f->kind == 7 ? WS_EASET : WS_EADEL;
		f->op.stream = eanames[b % NEA];
		f->op.a = f->len;
		if (f->kind == 7 && !f->len)
			return false;	/* an empty set is a remove */
		return oa >= 0;
	default:
		f->op.kind = in[2] & 1 ? WS_COMMIT : WS_SYNC;
		return true;
	}
}

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	static const struct ws_op mkd = { .kind = WS_MKDIR, .path = "/d",
					  .via = -1 };
	char msg[REFS_WGATE_MSG_LEN];
	struct refs_dev *cut = NULL;
	struct ws s = { 0 };
	size_t at;
	unsigned int k, n = 0, i;
	u32 ev, nev;

	if (size < 1)
		return 0;
	refs_user_set_log_quiet(true);
	refs_wea_pad = 8;	/* F-FEAT-054: as Windows' lists */
	k = data[0] % NVER;
	if (!base[k])
		FUZZ_ASSERT(!mkfs_base(k, &base[k]));
	m_free(&cur);
	for (i = 0; i < NNAME; i++)
		cur.name[i] = -1;
	cur.links = k != 0;
	checks_bad = 0;
	s.content = content;
	s.on_commit = on_commit;
	m_copy(&pre, &cur);
	m_copy(&post, &cur);
	FUZZ_ASSERT(!ws_start(&s, base[k], 0, msg, sizeof(msg)));
	FUZZ_ASSERT(!ws_do(&s, &mkd));
	for (at = 1; at + 4 <= size - (size > 4 ? 3 : 0) && n < MAXOPS;
	     at += 4, n++) {
		struct fop f;
		u64 fp0, fp1;
		u32 c0;
		int ret;

		if (!decode(data + at, n, &f))
			continue;
		m_copy(&pre, &cur);
		m_copy(&post, &cur);
		m_apply(&post, &f);
		c0 = s.w.commits;
		fp0 = ws_fingerprint(&s);
		ret = ws_do(&s, &f.op);
		fp1 = ws_fingerprint(&s);
		FUZZ_ASSERT(!checks_bad);
		if (s.w.poisoned)
			break;		/* a core error: the session stops */
		if (!ret) {
			m_apply(&cur, &f);
			continue;
		}
		/* refused: nothing changed (FR-013) */
		FUZZ_ASSERT(s.w.commits != c0 || fp0 == fp1);
	}
	if (!s.w.poisoned) {
		m_copy(&pre, &cur);
		m_copy(&post, &cur);
		FUZZ_ASSERT(!ws_finish(&s));
		FUZZ_ASSERT(!checks_bad);
		image_ok(s.ov);
	}
	/* the cut: an event and a loss from the last bytes */
	nev = refs_wdev_nevents(s.rec);
	ev = size >= 4 ? (u32)(data[size - 3] | data[size - 2] << 8) % (nev + 1) :
	     nev;
	if (!ws_cut(s.rec, base[k], ev, n, size >= 4 ? data[size - 1] % 3 : 0,
		    512, &cut)) {
		image_ok(cut);
		refs_dev_put(cut);
	}
	ws_free(&s);
	m_free(&pre);
	m_free(&post);
	return 0;
}
