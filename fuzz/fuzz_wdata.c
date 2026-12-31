// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_wdata.c - libFuzzer harness for the data writer's extent map (spec
 * 035 T037, first part: the extent map; the write paths join it as they
 * are built).
 *
 * Input: byte 0 selects the geometry (3.4, 3.7 or 3.14 at 4 or 64 KiB
 * clusters). Then a load phase: a count byte and that many rows, each a
 * length byte and the row's bytes, are loaded as stored extent rows; every
 * row must be refused or decode and encode back to the same bytes, the
 * loaded map passes its check, and digests verify on the clusters their
 * own digests were made from. Then an edit phase of 6-byte operations,
 * replaces of random ranges with random runs, holes and digests, against a
 * model of one entry per cluster: after every edit the map equals the
 * model, the dropped parts are the model's old clusters, and the map is
 * merged. With bit 0x40 of byte 0 a write phase follows: writes, extends
 * and truncates of one stream through the write paths (refs_wdata_write(),
 * _extend(), _truncate()) on a memory device with a container map and an
 * allocator of its own (test scaffolding: one container, no hold), against
 * a byte model: after every operation every byte reads back as the model,
 * holes and unwritten clusters as zeros, and the clusters the allocator
 * has taken are exactly the map's (no leak, no double use). With bit 0x2
 * of the phase's first byte the stream belongs to an integrity file (copy
 * on write, F-WR-048): every run is checksummed or unwritten, every digest
 * verifies on the device, the bytes after the end of file are zero, and a
 * unit changed on the device behind the writer's back makes a partial
 * write fail with -EIO and change nothing. With bit 0x20 of byte 0 a
 * stream phase builds named-stream rows of random sizes and names
 * (F-STRM-018, the chunk rule of F-WR-030) and re-sizes mutated reference
 * values (refs_wres_stream_ref_patch()): the joined parts decode to the
 * data, every prefix names the total and the part's offset; new 3.14
 * references (refs_wres_stream_ref()) carry the ID, 0x1000 at +0x44 and
 * zeros after it, and a reference not in that form (a snapshot stream)
 * is never patched. Any mismatch aborts.
 */
#include "fuzz_common.h"
#include "refs_format.h"
#include "refs_vbr.h"
#include "refs_wext.h"
#include "refs_wintg.h"
#include "refs_cont.h"
#include "refs_walloc.h"
#include "refs_wdata.h"
#include "refs_wres.h"
#include "refs_le.h"

#define PV		160	/* clusters of the edit model */
#define MAXROW		(0x18 + 255)

struct fcl {
	u16 flags;
	u64 vlcn;
	u8 dig[32];
};

static struct fcl model[PV], prev[PV];
static struct refs_wext nr[PV];
static u8 digbuf[PV * 32];

static const unsigned char *in_p;
static size_t in_left;

static u8 get8(void)
{
	if (!in_left)
		return 0;
	in_left--;
	return *in_p++;
}

/* The map against the model, cluster by cluster */
static void compare(const struct refs_wext_map *m, u32 cdig)
{
	u64 v = 0;
	u32 i, k;

	FUZZ_ASSERT(!refs_wext_check(m, true));
	for (i = 0; i < m->n; i++) {
		const struct refs_wext *e = &m->r[i];

		FUZZ_ASSERT(e->vcn + e->n <= PV);
		for (; v < e->vcn; v++)
			FUZZ_ASSERT(!model[v].flags);
		for (k = 0; k < e->n; k++, v++) {
			FUZZ_ASSERT(model[v].flags == e->flags);
			FUZZ_ASSERT(model[v].vlcn == e->vlcn + k);
			if (e->dig)
				FUZZ_ASSERT(!memcmp(model[v].dig,
						    e->dig + (u64)k * cdig, cdig));
		}
	}
	for (; v < PV; v++)
		FUZZ_ASSERT(!model[v].flags);
}

static void load_phase(const struct refs_wext_geom *g)
{
	struct refs_wext_map m;
	u8 row[MAXROW], back[MAXROW];
	u32 n = get8() % 16, i, len, blen;

	refs_wext_init(&m, g);
	for (i = 0; i < n && in_left; i++) {
		struct refs_wext e;
		int ret;

		len = get8();
		if (len > in_left)
			len = in_left;
		memcpy(row, in_p, len);
		in_p += len;
		in_left -= len;
		/* a valid length field half the time, so rows get past it */
		if (len >= 0x0C && (row[0] & 1))
			refs_put_le16(row + 0x0A, len);
		ret = refs_wext_row_parse(g, row, len, &e);
		if (ret)
			continue;
		ret = refs_wext_row_build(g, &e, back, sizeof(back), &blen);
		FUZZ_ASSERT(!ret);
		FUZZ_ASSERT(blen == len && !memcmp(back, row, len));
		(void)refs_wext_add(&m, &e);
	}
	FUZZ_ASSERT(!refs_wext_check(&m, false));
	refs_wext_free(&m);
}

static void edit_phase(const struct refs_wext_geom *g)
{
	struct refs_wext_map m;
	u32 cdig = g->units_per_cluster * g->dsize, steps = 0;
	u32 max = 1 + get8() % 128;	/* leaves input for the write phase */

	memset(model, 0, sizeof(model));
	refs_wext_init(&m, g);
	while (in_left >= 6 && steps++ < max) {
		u8 a = get8(), b = get8(), c = get8(), d = get8(), e8 = get8();
		u8 f = get8();
		u64 vcn = a % PV, n = 1 + b % (PV - vcn), at, k;
		struct refs_wext *drop = NULL;
		u32 nn = 0, nd = 0, used = 0, i, seed = c | d << 8 | e8 << 16;
		u64 seen = 0;

		memcpy(prev, model, sizeof(model));
		for (at = vcn; at < vcn + n;) {
			u64 len = 1 + (seed % (vcn + n - at));
			struct refs_wext *r = &nr[nn];

			seed = seed * 1103515245 + 12345;
			if (len > 8)
				len = 1 + len % 8;
			if ((seed >> 8) % 4 == 0) {
				at += len;
				continue;
			}
			r->vcn = at;
			r->n = (u32)len;
			switch ((seed >> 12) % 3) {
			case 0:
				r->flags = REFS_WEXT_WRITTEN;
				break;
			case 1:
				r->flags = REFS_WEXT_UNWRITTEN;
				break;
			default:
				r->flags = g->csum_flag;
			}
			r->vlcn = nn && (f & 1) ?
				  nr[nn - 1].vlcn + (at - nr[nn - 1].vcn) :
				  0x100 + (seed >> 4) % 0x1000;
			r->dig = NULL;
			if (r->flags == g->csum_flag) {
				r->dig = digbuf + used;
				for (k = 0; k < len * cdig; k++)
					r->dig[k] = (u8)(seed >> (k % 24));
				used += len * cdig;
			}
			nn++;
			at += len;
			f >>= 1;
		}
		FUZZ_ASSERT(!refs_wext_replace(&m, vcn, n, nr, nn, &drop, &nd));
		for (i = 0; i < nd; i++)
			for (k = 0; k < drop[i].n; k++) {
				const struct fcl *o = &prev[drop[i].vcn + k];

				FUZZ_ASSERT(drop[i].vcn + k >= vcn &&
					    drop[i].vcn + k < vcn + n);
				FUZZ_ASSERT(o->flags == drop[i].flags &&
					    o->vlcn == drop[i].vlcn + k);
				seen++;
			}
		for (k = vcn; k < vcn + n; k++)
			if (prev[k].flags)
				seen--;
		FUZZ_ASSERT(!seen);
		refs_wext_free_runs(drop, nd);
		for (k = vcn; k < vcn + n; k++)
			memset(&model[k], 0, sizeof(model[k]));
		for (i = 0; i < nn; i++)
			for (k = 0; k < nr[i].n; k++) {
				struct fcl *cl = &model[nr[i].vcn + k];

				cl->flags = nr[i].flags;
				cl->vlcn = nr[i].vlcn + k;
				if (nr[i].dig)
					memcpy(cl->dig, nr[i].dig + k * cdig, cdig);
			}
		compare(&m, cdig);
	}
	refs_wext_free(&m);
}

/* Digests made from clusters verify on them; one flipped byte fails */
static void digest_phase(const struct refs_wext_geom *g)
{
	static u8 data[65536 * 2];
	u8 dig[64];
	u32 i, ncl = 1 + (get8() & 1);

	for (i = 0; i < ncl * g->cluster_size; i++)
		data[i] = (u8)(i * 31 + get8());
	FUZZ_ASSERT(!refs_wintg_digests(g, data, ncl, dig));
	FUZZ_ASSERT(!refs_wintg_verify(g, data, ncl, dig));
	data[get8() * 97 % (ncl * g->cluster_size)] ^= 0x5A;
	FUZZ_ASSERT(refs_wintg_verify(g, data, ncl, dig) == -EIO);
}

/* ---- the write phase: one container, a bitmap allocator ---- */

#define WP_CONT		48	/* clusters of the data container */
#define WP_START	16	/* its first real cluster */
#define WP_ID		1	/* its container ID */
#define WP_MAXCL	40	/* clusters of the stream at most */

struct wp_alloc {
	u8 used[WP_START + WP_CONT];
};

static int wp_take(void *ctx, enum refs_walloc_kind k, u32 n,
		   struct refs_w1x_own *own, struct refs_walloc_place *out)
{
	struct wp_alloc *a = ctx;
	u32 l, c;

	FUZZ_ASSERT(k == REFS_WA_DATA && n);
	for (l = WP_START; l + n <= WP_START + WP_CONT; l++) {
		for (c = 0; c < n && !a->used[l + c]; c++)
			;
		if (c < n)
			continue;
		memset(a->used + l, 1, n);
		out->lcn = l;
		/* virtual = container ID x 2n + offset (F-CONT-011) */
		out->vlcn = (u64)WP_ID * 2 * WP_CONT + (l - WP_START);
		out->n = n;
		return 0;
	}
	return -ENOSPC;
}

static int wp_free(void *ctx, enum refs_walloc_kind k, u64 lcn, u32 n,
		   struct refs_w1x_own *own)
{
	struct wp_alloc *a = ctx;
	u32 c;

	FUZZ_ASSERT(k == REFS_WA_DATA);
	for (c = 0; c < n; c++) {
		FUZZ_ASSERT(lcn + c >= WP_START && lcn + c < WP_START + WP_CONT);
		FUZZ_ASSERT(a->used[lcn + c]);	/* never freed twice */
		a->used[lcn + c] = 0;
	}
	return 0;
}

static const struct refs_walloc_ops wp_ops = {
	.take = wp_take,
	.free_at = wp_free,
};

/* Every run checksummed or unwritten, digests valid, zeros past the end */
static void check_integrity(struct refs_wdata_ctx *c, u8 *cl)
{
	const struct refs_wext_geom *g = &c->m->g;
	u32 cs = g->cluster_size, i, k, z;

	for (i = 0; i < c->m->n; i++) {
		const struct refs_wext *e = &c->m->r[i];

		if (e->flags == REFS_WEXT_UNWRITTEN) {
			FUZZ_ASSERT(!e->dig);
			continue;
		}
		FUZZ_ASSERT(e->flags == g->csum_flag && e->dig);
		for (k = 0; k < e->n; k++) {
			u64 lcn, vcn = e->vcn + k;

			FUZZ_ASSERT(!refs_vlcn_to_lcn(c->cmap, e->vlcn + k, &lcn));
			FUZZ_ASSERT(!refs_dev_read(c->dev, lcn * cs, cl, cs));
			FUZZ_ASSERT(!refs_wintg_verify(g, cl, 1, e->dig + (u64)k *
						       g->units_per_cluster *
						       g->dsize));
			if (vcn * cs < c->size && (vcn + 1) * cs > c->size)
				for (z = (u32)(c->size - vcn * cs); z < cs; z++)
					FUZZ_ASSERT(!cl[z]);
		}
	}
}

/* A changed byte under a digest: a partial write fails and changes nothing */
static void bad_unit(struct refs_wdata_ctx *c, struct wp_alloc *al, u8 sel)
{
	struct refs_wext_map before;
	const struct refs_wext *e = NULL;
	u32 cs = c->v->cluster_size, i, taken = 0, taken2 = 0;
	u8 cl[8], byte;
	u64 lcn, size = c->size;

	for (i = 0; i < c->m->n && !e; i++)
		if (c->m->r[i].dig && (c->m->r[i].vcn + 1) * cs <= c->size)
			e = &c->m->r[i];
	if (!e)
		return;
	FUZZ_ASSERT(!refs_vlcn_to_lcn(c->cmap, e->vlcn, &lcn));
	FUZZ_ASSERT(!refs_dev_read(c->dev, lcn * cs + 3, &byte, 1));
	byte ^= 1 + (sel & 0x7F);
	FUZZ_ASSERT(!refs_dev_write(c->dev, lcn * cs + 3, &byte, 1));
	FUZZ_ASSERT(!refs_wext_clone(&before, c->m));
	for (i = 0; i < WP_START + WP_CONT; i++)
		taken += al->used[i];
	memset(cl, 0x5A, sizeof(cl));
	FUZZ_ASSERT(refs_wdata_write(c, e->vcn * cs + 100, cl, sizeof(cl)) ==
		    -EIO);
	FUZZ_ASSERT(c->size == size && before.n == c->m->n);
	for (i = 0; i < before.n; i++)
		FUZZ_ASSERT(before.r[i].vlcn == c->m->r[i].vlcn &&
			    before.r[i].n == c->m->r[i].n);
	for (i = 0; i < WP_START + WP_CONT; i++)
		taken2 += al->used[i];
	FUZZ_ASSERT(taken == taken2);
	refs_wext_free(&before);
}

static void write_phase(const struct refs_vbr *v, const struct refs_wext_geom *g)
{
	static u8 model[WP_MAXCL * 65536], back[WP_MAXCL * 65536];
	static u8 buf[3 * 65536];
	struct refs_cont cont = { .id = WP_ID, .start = WP_START, .len = WP_CONT,
				  .cz = U32_MAX };
	struct refs_cmap cm = {};
	struct refs_wext_map m;
	struct refs_wdata_ctx c = {};
	struct wp_alloc al = {};
	struct refs_dev *dev = NULL;
	u32 cs = v->cluster_size, steps = 0, i, k, mapped, taken;
	u8 *img = calloc(WP_START + WP_CONT, cs);

	FUZZ_ASSERT(img);
	FUZZ_ASSERT(!refs_memdev_create_rw(img, (size_t)(WP_START + WP_CONT) * cs,
					   &dev));
	free(img);
	cm.n = WP_CONT;
	cm.vol_clusters = WP_START + WP_CONT;
	cm.count = 1;
	cm.max = 1;
	cm.e = &cont;
	refs_wext_init(&m, g);
	c.dev = dev;
	c.v = v;
	c.cmap = &cm;
	c.al = &wp_ops;
	c.al_ctx = &al;
	c.m = &m;
	k = get8();
	c.sparse = k & 1;
	c.integrity = k & 2;
	memset(model, 0, (size_t)WP_MAXCL * cs);
	while (in_left >= 4 && steps++ < 64) {
		u8 op = get8(), a = get8(), b = get8(), d = get8();
		u64 off;
		u32 len;
		int ret;

		switch (op % 4) {
		case 0:
		case 1:
			off = (u64)a * (WP_MAXCL * cs) / 256 + d;
			len = 1 + (u32)b * (2 * cs) / 256 + (op >> 2);
			if (off + len > (u64)WP_MAXCL * cs)
				continue;
			for (k = 0; k < len; k++)
				buf[k] = (u8)(k * 7 + d);
			ret = refs_wdata_write(&c, off, buf, len);
			FUZZ_ASSERT(!ret || ret == -ENOSPC);
			if (ret)
				goto out;	/* the map is no longer the model */
			memcpy(model + off, buf, len);
			break;
		case 2:
			off = c.size + (u64)a * (4 * cs) / 256;
			if (off > (u64)WP_MAXCL * cs)
				continue;
			ret = refs_wdata_extend(&c, off);
			FUZZ_ASSERT(!ret || ret == -ENOSPC);
			if (ret)
				goto out;
			break;
		default:
			off = c.size * a / 256;
			ret = refs_wdata_truncate(&c, off);
			/* integrity: the kept cluster is copied (a take) */
			FUZZ_ASSERT(!ret || (c.integrity && ret == -ENOSPC));
			if (ret)
				goto out;
			memset(model + off, 0, (size_t)WP_MAXCL * cs - off);
		}
		if (c.integrity && !(steps % 8))
			check_integrity(&c, back);
		FUZZ_ASSERT(!refs_wext_check(&m, true));
		if (c.size)
			FUZZ_ASSERT(!refs_wdata_read(&c, 0, back, (u32)c.size));
		FUZZ_ASSERT(!memcmp(back, model, c.size));
		for (i = 0, mapped = 0; i < m.n; i++)
			mapped += m.r[i].n;
		for (i = 0, taken = 0; i < WP_START + WP_CONT; i++)
			taken += al.used[i];
		FUZZ_ASSERT(mapped == taken);
	}
	if (c.integrity) {
		check_integrity(&c, back);
		if (in_left)
			bad_unit(&c, &al, get8());
	}
out:
	refs_wext_free(&m);
	refs_dev_put(dev);
}

/* ---- named streams: rows of F-STRM-018, references re-sized ---- */

static void stream_phase(const struct refs_vbr *v)
{
	static u8 data[131073], join[132000], buf[160 * 1024];
	static struct refs_row rows[64];
	u8 name[2 * 255], old[0x74], sel = get8();
	u16 units = 1 + get8() % 255, k;
	u32 size = ((u32)get8() << 9 | get8()) % 131074, n, i, at = 0;
	bool integ = sel & 1;
	int ret;

	for (k = 0; k < units; k++)
		refs_put_le16(name + 2 * k, 'a' + (k + sel) % 26);
	for (i = 0; i < size; i++)
		data[i] = (u8)(i * 13 + sel);
	ret = refs_wres_stream_rows(v, name, units, data, size, integ, rows, 64,
				    &n, buf, sizeof(buf));
	if (!ret) {
		FUZZ_ASSERT(n && n <= 64);
		for (i = 0; i < n; i++) {
			FUZZ_ASSERT(refs_le32(rows[i].key) == 0x3C + size);
			FUZZ_ASSERT(refs_le32(rows[i].key + 4) == at);
			FUZZ_ASSERT(at + rows[i].val_len <= sizeof(join));
			memcpy(join + at, rows[i].val, rows[i].val_len);
			at += rows[i].val_len;
		}
		FUZZ_ASSERT(at == 0x3C + size);
		FUZZ_ASSERT(refs_le64(join + 0x20) == size &&
			    refs_le64(join + 0x18) == size &&
			    refs_le32(join + 0x04) == 0x30 + size);
		FUZZ_ASSERT(!memcmp(join + 0x3C, data, size));
	} else {
		FUZZ_ASSERT(ret == -EFBIG || ret == -E2BIG ||
			    ret == -EOPNOTSUPP || ret == -ENOSPC);
		FUZZ_ASSERT(ret != -E2BIG || (v->minor == 14 && size >= 2048));
		FUZZ_ASSERT(ret != -EFBIG || size > 131072);
	}
	/* a reference value, mutated, re-sized: only F-STRM-018's fields */
	for (i = 0; i < sizeof(old); i++)
		old[i] = in_left ? get8() : (u8)i;
	if (sel & 2) {
		refs_put_le32(old, 0x10000000);
		refs_put_le32(old + 4, 0x68);
		refs_put_le16(old + 8, 0x0C);
	}
	if (sel & 4) {
		memset(old + 0x40, 0, sizeof(old) - 0x40);
		refs_put_le32(old + 0x44, 0x1000);
	}
	ret = refs_wres_stream_ref_patch(v, old, sizeof(old), size, buf);
	if (ret == -EOPNOTSUPP) {
		for (i = 0x48; i < sizeof(old) && !old[i]; i++)
			;
		FUZZ_ASSERT(refs_le32(old + 0x40) ||
			    refs_le32(old + 0x44) != 0x1000 || i < sizeof(old));
	}
	if (!ret) {
		u64 alloc = ((u64)size + v->cluster_size - 1) / v->cluster_size *
			    v->cluster_size;

		FUZZ_ASSERT(refs_le64(buf + 0x18) == alloc &&
			    refs_le32(buf + 0x30) == alloc &&
			    refs_le64(buf + 0x20) == size &&
			    refs_le64(buf + 0x28) == size);
		FUZZ_ASSERT(!memcmp(buf, old, 0x18) &&
			    !memcmp(buf + 0x34, old + 0x34, sizeof(old) - 0x34));
		FUZZ_ASSERT(refs_le32(old + 0x44) == 0x1000);
	}
	/* a new reference (F-STRM-018) */
	{
		u8 tbl[8] = {};
		u32 id = (u32)get8() << 8 | get8();

		ret = refs_wres_stream_ref(v, name, units, id, size, integ, tbl,
					   sizeof(tbl), rows, buf, sizeof(buf));
		if (!ret) {
			const u8 *rv = rows[0].val;

			FUZZ_ASSERT(v->minor == 14 && rows[0].val_len == 0x74);
			FUZZ_ASSERT(refs_le32(rv) == 0x10000000 &&
				    refs_le32(rv + 0x3C) == id &&
				    refs_le32(rv + 0x40) == 0 &&
				    refs_le32(rv + 0x44) == 0x1000 &&
				    refs_le64(rv + 0x20) == size);
			for (i = 0x48; i < 0x74; i++)
				FUZZ_ASSERT(!rv[i]);
			ret = refs_wres_stream_ref_patch(v, rv, 0x74, size, old);
			FUZZ_ASSERT(!ret && !memcmp(old, rv, 0x74));
		} else {
			FUZZ_ASSERT(v->minor != 14 || ret == -EOPNOTSUPP);
		}
	}
}

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	static const u8 minors[3] = { 4, 7, 14 };
	struct refs_vbr v = {};
	struct refs_wext_geom g;
	u8 sel;

	if (size < 1)
		return 0;
	in_p = data;
	in_left = size;
	sel = get8();
	v.major = 3;
	v.minor = minors[sel % 3];
	v.cluster_size = (sel / 3) & 1 ? 65536 : 4096;
	v.csum_type = REFS_CSUM_TYPE_DEFAULT;
	FUZZ_ASSERT(!refs_wext_geom_get(&v, &g));
	load_phase(&g);
	if (sel & 0x80)
		digest_phase(&g);
	edit_phase(&g);
	v.page_size = v.cluster_size == 4096 ? 16384 : 65536;
	v.clusters_per_page = v.cluster_size == 4096 ? 4 : 1;
	if (sel & 0x20)
		stream_phase(&v);
	if (sel & 0x40) {
		v.clusters = WP_START + WP_CONT;
		write_phase(&v, &g);
	}
	return 0;
}
