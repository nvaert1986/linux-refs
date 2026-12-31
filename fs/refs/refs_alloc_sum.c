// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_alloc_sum.c - what a new volume's allocator summaries hold and what
 * the container rows' allocator fields look like (spec 031 Part F and the
 * summary part of Part G): the zone list and reserve words of table 0x21's
 * index root area (F-WR-096), the area of the three tables at format
 * (F-WR-018), the state word of a container (F-WR-042) and the counters of a
 * container row (F-WR-019, F-WR-078).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library. The functions are pure: no I/O, no allocation.
 *
 * Choices that are not format facts (the facts leave them open; change one
 * only with a fact that says otherwise):
 *  - zones, R5 and R6 are written by the rules of F-WR-096 for 4 KiB and
 *    64 KiB clusters, the only sizes measured; another cluster size is
 *    refused (-EOPNOTSUPP): the rule behind the numbers (D) is known, its
 *    inputs at other cluster sizes are not;
 *  - R5 uses the partition's clusters rounded down to a multiple of 4 (H
 *    for the rounding to 4: one size shows it, F-WR-096);
 *  - which reserved container is the plain 0x2040 one on 3.14, and which
 *    ones carry the compaction bit (0x2440): the first reserved container in
 *    key order is 0x2040, the others 0x2440 (V on every 3.14 grid image);
 *    on 3.4 all reserved containers are 0x0040, on 3.7 the one is 0x2040;
 *  - the area of tables 0x20 and 0x22 holds only +0x08 and +0x10 (V on every
 *    grid image: the rest is zero); table 0x22's two words are the sum of
 *    its rows' lengths and free counts (V at format on every grid image,
 *    H as a rule: F-WR-018 notes they are not always the rows' free count
 *    later, so open mode keeps them as found);
 *  - a container row on 3.7 and 3.14 gets all ones in +0x20 to +0x2B,
 *    +0x2C all ones on 3.7 and zero on 3.14, and zero at +0x3C (F-WR-078);
 *    every other byte is the caller's.
 */
#include "refs_alloc.h"
#include "refs_le.h"
#include "refs_shim.h"
#include "refs_util.h"
#include "refs_wver.h"

#define AS_1G		0x40000000ULL
#define AS_4G		0x100000000ULL
#define AS_32G		0x800000000ULL
#define AS_256M		0x10000000ULL
#define AS_512M		0x20000000ULL
#define AS_512G		0x8000000000ULL

/* Offsets of the words of table 0x21's area (F-WR-018, F-WR-096) */
#define AREA_W0		0x00	/* 2 */
#define AREA_TOTAL	0x08
#define AREA_FREE	0x10
#define AREA_META	0x20

/**
 * refs_alloc_state_word() - the state word of a container at format
 * @vkey: version key (refs_wver_key())
 * @cls: the container's class
 * @ordinal: for a reserved container: its index among the reserved
 *	containers, in key order; ignored for the other classes
 *
 * F-WR-042: the u32 at container row +0x14 against what the container
 * holds. 3.7 and 3.14 mark the full ranges at format with 0x4000 (the log,
 * the 0x20 and the 0x22 ranges) and empty data containers with 0x2000;
 * 3.4 has neither bit and shows empty containers as 0.
 *
 * Return: the state word; U32_MAX for a class that has none (UNKNOWN) or a
 * version other than 3.4, 3.7 and 3.14.
 */
u32 refs_alloc_state_word(unsigned int vkey, enum refs_acls cls, u32 ordinal)
{
	bool old = vkey == 4;

	if (vkey != 4 && vkey != 7 && vkey != 14)
		return U32_MAX;
	switch (cls) {
	case REFS_ACLS_META:
	case REFS_ACLS_TAIL:
		return REFS_CF_META;
	case REFS_ACLS_OWN22:
	case REFS_ACLS_LOG:
		return old ? REFS_CF_META : REFS_CF_META | REFS_CF_FULL;
	case REFS_ACLS_OWN20:
		return old ? REFS_CF_OWN20 : REFS_CF_OWN20 | REFS_CF_FULL;
	case REFS_ACLS_DATA:
		return old ? REFS_CF_DATA : REFS_CF_EMPTY;
	case REFS_ACLS_RESERVED:
		if (old)
			return REFS_CF_RESERVE40;
		if (vkey == 7 || !ordinal)
			return REFS_CF_EMPTY | REFS_CF_RESERVE40;
		return REFS_CF_EMPTY | REFS_CF_RESERVE40 | REFS_CF_RESERVE400;
	default:
		return U32_MAX;
	}
}

/**
 * refs_alloc_r5() - the reserve base of table 0x21's summary (+0x28)
 * @cluster_size: bytes per cluster
 * @part_clusters: the partition's clusters (not the volume's)
 *
 * F-WR-096: the partition's clusters / 250 rounded down to a multiple of 4,
 * at least 256 MiB in clusters.
 *
 * Return: R5 in clusters; 0 for a zero cluster size.
 */
u64 refs_alloc_r5(u32 cluster_size, u64 part_clusters)
{
	u64 r5, min;

	if (!cluster_size)
		return 0;
	r5 = part_clusters / 250;
	r5 -= r5 % 4;
	min = AS_256M / cluster_size;
	return r5 > min ? r5 : min;
}

/**
 * refs_alloc_r6() - the small fixed reserve of table 0x21's summary (+0x30)
 * @vkey: version key (refs_wver_key())
 * @cluster_size: bytes per cluster
 *
 * F-WR-096: 5 MiB on 3.4 and 3.7, 16 MiB on 3.14, in clusters.
 *
 * Return: R6 in clusters; 0 for a zero cluster size and on 1.x, which has
 * no table 0x21.
 */
u64 refs_alloc_r6(unsigned int vkey, u32 cluster_size)
{
	if (!cluster_size || refs_wver_rf1x(vkey))
		return 0;
	return (vkey == 14 ? 0x1000000ULL : 0x500000ULL) / cluster_size;
}

static u64 round_up(u64 x, u64 to)
{
	return (x + to - 1) / to * to;
}

static void zone_set(struct refs_azone *z, u64 start, u64 len, u16 cls,
		     u16 kind)
{
	z->start = start;
	z->len = len;
	/* range type 2 on a plain volume (F-WR-096) */
	z->packed = cls | (2 << 3) | (kind << 8);
}

/**
 * refs_alloc_zones() - the allocation zones format writes (F-WR-096)
 * @cluster_size: 4096 or 65536
 * @clusters: the volume's clusters T
 * @cont_clusters: clusters per container C
 * @z: room for REFS_AZONE_MAX zones
 * @nz: the zones written
 *
 * A volume of 32 GiB or less has two zones, [0, 2C) and [2C, T). A larger
 * one has a metadata zone of M = ru(max(T * p / 1000, 1 GiB) + log) with p
 * = 30 at 4 KiB and 2 at 64 KiB, then L = min(ru(T * q / 1000), T - M) with
 * q = 70 and 25: [0, M), [M, M + L), and when M + L < T the rest as a
 * second class twice (class 2 kind 0 and class 1 kind 2). ru() rounds up to
 * C; the divisions are integer divisions done before it.
 *
 * Return: 0; -EOPNOTSUPP for a cluster size other than 4 KiB and 64 KiB;
 * -EINVAL for a volume smaller than two containers or a container size that
 * is not 64 MiB.
 */
int refs_alloc_zones(u32 cluster_size, u64 clusters, u64 cont_clusters,
		     struct refs_azone *z, u32 *nz)
{
	u64 vol, p, q, log, m, l, gib;
	u32 n = 0;

	if (cluster_size != 4096 && cluster_size != 65536)
		return -EOPNOTSUPP;
	if (cont_clusters != 0x4000000ULL / cluster_size ||
	    clusters < 2 * cont_clusters || clusters % cont_clusters)
		return -EINVAL;
	vol = clusters * cluster_size;
	if (vol <= AS_32G) {
		zone_set(&z[n++], 0, 2 * cont_clusters, 1, 0);
		zone_set(&z[n++], 2 * cont_clusters, clusters - 2 * cont_clusters,
			 1, 1);
		*nz = n;
		return 0;
	}
	p = cluster_size == 4096 ? 30 : 2;
	q = cluster_size == 4096 ? 70 : 25;
	log = vol < AS_4G ? AS_256M : vol < AS_512G ? AS_512M : AS_1G;
	gib = AS_1G / cluster_size;
	m = clusters * p / 1000;
	if (m < gib)
		m = gib;
	m = round_up(m + log / cluster_size, cont_clusters);
	if (m >= clusters)
		return -EINVAL;
	l = round_up(clusters * q / 1000, cont_clusters);
	if (l > clusters - m)
		l = clusters - m;
	zone_set(&z[n++], 0, m, 1, 0);
	zone_set(&z[n++], m, l, 1, 1);
	if (m + l < clusters) {
		zone_set(&z[n++], m + l, clusters - m - l, 2, 0);
		zone_set(&z[n++], m + l, clusters - m - l, 1, 2);
	}
	*nz = n;
	return 0;
}

/**
 * refs_alloc_area_fmt() - the index root area a table has at format
 * @al: the allocator, with its rows and summaries (format mode)
 * @cluster_size: bytes per cluster
 * @part_clusters: the partition's clusters (R5)
 * @tbl: the table
 * @out: room for REFS_AAREA_FMT_LEN bytes
 * @len: the area's length
 *
 * Table 0x21 (F-WR-096): u64 2, the volume's clusters, the free count, 0,
 * the metadata clusters, R5, R6 and the zone list from +0x38, the rest
 * zero. Table 0x20 (F-WR-018): the clusters its rows cover at +0x08 and
 * their free count at +0x10. Table 0x22: the same two words from its rows.
 * The free counts and the metadata count are the allocator's current
 * ones (@al->sum for 0x21 and 0x20), so the area can be rebuilt after
 * every page taken.
 *
 * Return: 0; -EOPNOTSUPP at a cluster size the zones are not known for;
 * -EINVAL for a bad table.
 */
int refs_alloc_area_fmt(const struct refs_alloc *al, u32 cluster_size,
			u64 part_clusters, enum refs_atab tbl, u8 *out, u32 *len)
{
	const struct refs_atable *t;
	u64 total = 0, free = 0;
	u32 i;

	if ((unsigned int)tbl >= REFS_AT_COUNT)
		return -EINVAL;
	memset(out, 0, REFS_AAREA_FMT_LEN);
	*len = REFS_AAREA_FMT_LEN;
	if (tbl == REFS_AT_MEDIUM) {
		struct refs_azone z[REFS_AZONE_MAX];
		u32 nz = 0;
		int ret = refs_alloc_zones(cluster_size, al->clusters,
					   al->cont_clusters, z, &nz);

		if (ret)
			return ret;
		refs_put_le64(out + AREA_W0, 2);
		refs_put_le64(out + AREA_TOTAL, al->sum[tbl].total);
		refs_put_le64(out + AREA_FREE, al->sum[tbl].free);
		refs_put_le64(out + AREA_META, al->sum[tbl].meta);
		refs_put_le64(out + REFS_AAREA_R5,
			      refs_alloc_r5(cluster_size, part_clusters));
		refs_put_le64(out + REFS_AAREA_R6,
			      refs_alloc_r6(al->vkey, cluster_size));
		for (i = 0; i < nz; i++) {
			u8 *e = out + REFS_AAREA_ZONES + i * REFS_AZONE_SIZE;

			refs_put_le64(e, z[i].start);
			refs_put_le64(e + 8, z[i].len);
			refs_put_le16(e + 16, z[i].packed);
		}
		return 0;
	}
	t = &al->t[tbl];
	for (i = 0; i < t->n; i++) {
		total += t->rows[i].len;
		free += refs_arow_free_clusters(&t->rows[i]);
	}
	refs_put_le64(out + AREA_TOTAL, total);
	refs_put_le64(out + AREA_FREE, free);
	return 0;
}

/**
 * refs_alloc_cont_fill() - the allocator's fields of a container row
 * @al: the allocator
 * @idx: the container's index in key order
 * @val: the container row's value, @len bytes (0xA0 or 0xE0); only the
 *	fields below are written
 * @len: its length, at least 0x50
 *
 * The u32 state word at +0x14 (F-WR-042); on 3.4 the live counters, +0x20
 * allocated and +0x28 metadata clusters (F-WR-019, F-WR-078); on 3.7 and
 * 3.14 all ones in +0x20 to +0x2B, +0x2C all ones (3.7) or zero (3.14) and
 * zero at +0x3C, never changed afterwards (F-WR-078).
 *
 * Return: 0, -EINVAL for an index outside the containers or a short value.
 */
int refs_alloc_cont_fill(const struct refs_alloc *al, u32 idx, u8 *val,
			 u32 len)
{
	const struct refs_ver_rules *vr = refs_ver_rules(al->vkey);
	const struct refs_acont *c;

	if (!vr || idx >= al->ncont || len < 0x50)
		return -EINVAL;
	c = &al->cont[idx];
	refs_put_le32(val + 0x14, c->flags);
	if (vr->cmode == REFS_CM_LIVE) {
		refs_put_le64(val + 0x20, c->alloc);
		refs_put_le64(val + 0x28, c->meta);
		return 0;
	}
	memset(val + 0x20, 0xFF, 12);
	refs_put_le32(val + 0x2C, vr->ones_2c ? 0xFFFFFFFF : 0);
	refs_put_le32(val + 0x3C, 0);
	return 0;
}
