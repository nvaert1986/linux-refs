// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wckpt.c - the checkpoint builder (spec 030 block E). A new checkpoint
 * is the newest one with the changes F-WR-022 lists: the clock, the
 * allocator clock, its own LCN, the changed root references and, as chosen,
 * the payload; everything else is copied as found, so the layout of the
 * driver that wrote the base (self offset 0xD0 or 0xE8, F-CKPT-006) stays.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library. Marks: V = verified fact, D = driver rule, H = inferred.
 *
 * Writer choices, not format facts (the facts leave these open):
 *  - the allocator clock of the new checkpoint is a caller input; the
 *    transaction passes the base's plus 1 (F-WR-002 says "+1", F-WR-022
 *    "moves with it"; H: the driver advances it per tree update, D);
 *  - a checkpoint with no changed root at all is refused by default and so
 *    is one that leaves out a root F-WR-022 says changes in every step
 *    (V for the versions and steps seen); the flag NO_REQUIRED turns that
 *    check off for byte compares;
 *  - the log position is kept as found; a position of 0 is refused (V,
 *    F-WR-003), and, when the caller knows the control area's LSN, so is
 *    one outside [LSN, LSN + 0x100] (V up to 0x100 past; the rest is
 *    refused although 3.14 would reset the log, F-WR-003 and F-WR-012 H);
 *  - the payload of PL_CLEAN carries the four USN values the caller hands
 *    in (the change journal's state, F-USN-004, F-USN-005), or four zeros
 *    without them (the volumes of mkfs have no USN journal, F-CKPT-048);
 *  - a checkpoint of the clean dismount sequence (flag DISMOUNT) changes no
 *    root and carries the clean payload, as both copies of a clean
 *    dismount do (V, F-WR-010); the roots F-WR-022 requires in every step
 *    are not required of it;
 *  - the result is parsed with refs_ckpt_parse() before it is returned, so
 *    a builder bug never reaches the device;
 *  - the superblocks and the VBR are not reachable: the target must be one
 *    of the two slots the caller read from the superblock, and not the
 *    slot the base lives in (F-WR-040 rule 6, spec 030 FR-012).
 */
#include "refs_le.h"
#include "refs_util.h"
#include "refs_wckpt.h"

/*
 * Roots 7, 8 and 12 change in every step on 3.4 only (F-WR-022); on 3.7 and
 * 3.14 they change when a data container's state word does (F-WR-100: 0x2000,
 * 0x0000 and 0x4000 follow the data in the same checkpoint; F-WR-078: both
 * copies alike; the container table's pages lie in table 0x22's range,
 * F-WR-017)
 */
#define V34_CONT	(REFS_WCKPT_ROOT(REFS_ROOT_CONTAINER) | \
			 REFS_WCKPT_ROOT(REFS_ROOT_CONTAINER2) | \
			 REFS_WCKPT_ROOT(REFS_ROOT_ALLOC_SMALL))
/* Roots 0 and 5 (object tables), 1 and 2 (allocators): every step (V) */
#define ALWAYS_ALL	(REFS_WCKPT_ROOT(REFS_ROOT_OBJECT) | \
			 REFS_WCKPT_ROOT(REFS_ROOT_OBJECT2) | \
			 REFS_WCKPT_ROOT(REFS_ROOT_ALLOC_MEDIUM) | \
			 REFS_WCKPT_ROOT(REFS_ROOT_ALLOC_CONTAINER))

/*
 * The table of F-WR-022, F-CSUM-008 and F-CKPT-052, one entry per version.
 * Flags: 0x2 on 3.4 and 3.7, 0x2682 on 3.14 (V, F-WR-022). Self offset and
 * payload offset of the driver that formats the version itself: Server
 * 2019/2022 on 3.4/3.7, Server 2025 on 3.14 (V, F-CKPT-052).
 */
static const struct refs_wckpt_ver wckpt_vers[] = {
	{ 4, REFS_REF_SIZE_LARGE, 0x2, 0xD0, 0xD0 + 14 * REFS_REF_SIZE_LARGE,
	  ALWAYS_ALL | V34_CONT, REFS_WCKPT_ROOT(REFS_ROOT_PARENT_CHILD) },
	{ 7, REFS_REF_SIZE_LARGE, 0x2, 0xD0, 0xD0 + 14 * REFS_REF_SIZE_LARGE,
	  ALWAYS_ALL, REFS_WCKPT_ROOT(REFS_ROOT_PARENT_CHILD) | V34_CONT },
	{ 14, REFS_REF_SIZE_SMALL, 0x2682, 0xE8, 0xE8 + 14 * REFS_REF_SIZE_SMALL,
	  ALWAYS_ALL, REFS_WCKPT_ROOT(REFS_ROOT_PARENT_CHILD) | V34_CONT },
};

/**
 * refs_wckpt_ver_get() - the writer's table entry of a version
 * @minor: minor version of the volume
 *
 * Return: the entry for 3.4, 3.7 or 3.14, NULL for any other version.
 */
const struct refs_wckpt_ver *refs_wckpt_ver_get(u8 minor)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(wckpt_vers); i++)
		if (wckpt_vers[i].minor == minor)
			return &wckpt_vers[i];
	return NULL;
}

/**
 * refs_wckpt_root_allowed() - may a transaction change a global root
 * @minor: minor version of the volume
 * @idx: root index, 0 to 12
 *
 * The roots that change in a step or may change (F-WR-022); roots 3, 6, 9,
 * 10 and 11 never do; roots 7, 8 and 12 always on 3.4 and on 3.7 and 3.14
 * only with a data container's state word (F-WR-100).
 *
 * Return: true when the root may be set.
 */
bool refs_wckpt_root_allowed(u8 minor, unsigned int idx)
{
	const struct refs_wckpt_ver *ver = refs_wckpt_ver_get(minor);

	if (!ver || idx >= REFS_CKPT_ROOT_COUNT)
		return false;
	return (ver->always | ver->optional) & REFS_WCKPT_ROOT(idx);
}

/**
 * refs_wckpt_required() - the roots every step must change
 * @minor: minor version of the volume
 *
 * Return: the mask (0 for an unknown version).
 */
u32 refs_wckpt_required(u8 minor)
{
	const struct refs_wckpt_ver *ver = refs_wckpt_ver_get(minor);

	return ver ? ver->always : 0;
}

/**
 * refs_wckpt_log_ok() - is a log position one a writer may keep
 * @pos: the log position (+0x70) the checkpoint will carry
 * @floor: the log control area's LSN (F-WR-009), or 0 when not known
 *
 * 0 is refused (V, F-WR-003: the redo pass fails); with @floor the
 * position must be at it or at most 0x100 past it: the newest entry's own
 * LSN and anything back in the log are refused (F-WR-003).
 *
 * Return: 0, or -EINVAL.
 */
int refs_wckpt_log_ok(u64 pos, u64 floor)
{
	if (!pos)
		return -EINVAL;
	if (floor && (pos < floor || pos - floor > REFS_WCKPT_LOG_SLACK))
		return -EINVAL;
	return 0;
}

/* Offset of the offset array of the root list (F-CKPT-016) */
static u32 root_array(const u8 *buf, u32 flags)
{
	return (flags & REFS_CKPT_FLAG_INDIRECT) ?
	       refs_le32(buf + REFS_CKPT_ROOT_LIST_OFF) :
	       REFS_CKPT_ROOT_LIST_OFF;
}

/**
 * refs_wckpt_check_changed() - is a set of changed roots one F-WR-022 allows
 * @minor: minor version of the volume
 * @changed: bit per root index (REFS_WCKPT_ROOT())
 * @flags: REFS_WCKPT_F_*
 *
 * Only the roots of the table of F-WR-022 (refs_wckpt_root_allowed()), the
 * pairs 0/5 and 7/8 together (F-CKPT-043), and every root that changes in
 * every step (unless REFS_WCKPT_F_NO_REQUIRED or REFS_WCKPT_F_DISMOUNT:
 * the checkpoints of a clean dismount change no root, F-WR-010).
 *
 * Return: 0, -EINVAL, -EOPNOTSUPP for an unknown version.
 */
int refs_wckpt_check_changed(u8 minor, u32 changed, unsigned int flags)
{
	const struct refs_wckpt_ver *ver = refs_wckpt_ver_get(minor);

	if (!ver)
		return -EOPNOTSUPP;
	if (changed & ~REFS_WCKPT_ROOTS_ALL)
		return -EINVAL;
	/* a root outside the table of F-WR-022 is refused before any write */
	if (changed & ~(ver->always | ver->optional))
		return -EINVAL;
	/* the pairs change together (F-WR-022, F-CKPT-043) */
	if (!(changed & REFS_WCKPT_ROOT(REFS_ROOT_OBJECT)) !=
	    !(changed & REFS_WCKPT_ROOT(REFS_ROOT_OBJECT2)))
		return -EINVAL;
	if (!(changed & REFS_WCKPT_ROOT(REFS_ROOT_CONTAINER)) !=
	    !(changed & REFS_WCKPT_ROOT(REFS_ROOT_CONTAINER2)))
		return -EINVAL;
	if (!(flags & (REFS_WCKPT_F_NO_REQUIRED | REFS_WCKPT_F_DISMOUNT)) &&
	    (changed & ver->always) != ver->always)
		return -EINVAL;
	return 0;
}

static int check_roots(const struct refs_vbr *v, const struct refs_wckpt_in *in)
{
	u32 i, j;
	int ret;

	ret = refs_wckpt_check_changed(v->minor, in->changed, in->flags);
	if (ret)
		return ret;
	if (in->changed && !in->roots)
		return -EINVAL;
	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		const struct refs_pageref *r = &in->roots[i];

		if (!(in->changed & REFS_WCKPT_ROOT(i)))
			continue;
		/* B+ tree pages: CRC-64 always (F-CSUM-012) */
		if (r->csum_type != refs_wr_page_csum_type() || r->digest_len != 8)
			return -EINVAL;
		for (j = 0; j < REFS_REF_LCNS; j++) {
			bool used = j < v->clusters_per_page;

			if (used != !!r->lcn[j])
				return -EINVAL;
			/* real-addressed roots lie inside the volume */
			if (used && refs_global_roots[i].real &&
			    r->lcn[j] >= v->clusters)
				return -EINVAL;
		}
	}
	return 0;
}

/* A byte range of the checkpoint cluster that the builder rewrites */
struct ck_area {
	u32 off;
	u32 len;
};

static bool areas_disjoint(const struct ck_area *a, u32 n)
{
	u32 i, j;

	for (i = 0; i < n; i++)
		for (j = i + 1; j < n; j++)
			if (a[i].off < a[j].off + a[j].len &&
			    a[j].off < a[i].off + a[i].len)
				return false;
	return true;
}

/*
 * Before anything is edited: the base's self reference, its 13 root
 * references and its payload (and extra area) lie in the cluster and do
 * not overlap, so that a root written into its slot can never land on
 * another field; the clean payload a commit writes at self offset + 14 x
 * reference size needs the version's own self offset (F-CKPT-052) and must
 * miss every reference as well
 */
static int check_layout(const u8 *base, u32 size, u32 flags, u32 ref_size,
			const struct refs_wckpt_ver *ver,
			enum refs_wckpt_payload pl)
{
	struct ck_area a[REFS_CKPT_ROOT_COUNT + 4];
	u32 n = 0, arr = root_array(base, flags), i, len;

	a[n].off = refs_le32(base + REFS_CKPT_SELF_REF_OFF);
	a[n++].len = ref_size;
	if (!refs_in_bounds(size, arr, 4 * REFS_CKPT_ROOT_COUNT))
		return -EINVAL;
	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		a[n].off = refs_le32(base + arr + 4 * i);
		a[n++].len = ref_size;
	}
	len = refs_le32(base + REFS_CKPT_PAYLOAD_LEN);
	if (len) {
		a[n].off = refs_le32(base + REFS_CKPT_PAYLOAD_OFF);
		a[n++].len = len;
	}
	if (flags & REFS_WCKPT_FLAG_EXTRA) {
		len = refs_le32(base + REFS_WCKPT_EXTRA_LEN_OFF);
		if (len) {
			a[n].off = refs_le32(base + REFS_WCKPT_EXTRA_OFF_OFF);
			a[n++].len = len;
		}
	}
	for (i = 0; i < n; i++)
		if (!refs_in_bounds(size, a[i].off, a[i].len))
			return -EINVAL;
	if (!areas_disjoint(a, n))
		return -EINVAL;
	if (pl != REFS_WCKPT_PL_CLEAN)
		return 0;
	if (a[0].off != ver->self_off)
		return -EINVAL;
	/* the new payload (and extra area) against the references only */
	n = 1 + REFS_CKPT_ROOT_COUNT;
	a[n].off = ver->self_off + 14 * ref_size;
	a[n++].len = REFS_WCKPT_PAYLOAD_LEN +
		     ((flags & REFS_WCKPT_FLAG_EXTRA) ? REFS_WCKPT_EXTRA_LEN : 0);
	if (!refs_in_bounds(size, a[n - 1].off, a[n - 1].len))
		return -EINVAL;
	return areas_disjoint(a, n) ? 0 : -EINVAL;
}

/* The payload, written before the self checksum (F-CKPT-048, F-CKPT-052) */
static int put_payload(const struct refs_wckpt_in *in, u8 *out, u32 size,
		       u32 flags, u32 self_off, u32 ref_size)
{
	u32 off = refs_le32(out + REFS_CKPT_PAYLOAD_OFF);
	u32 len = refs_le32(out + REFS_CKPT_PAYLOAD_LEN);

	if (in->payload == REFS_WCKPT_PL_KEEP)
		return 0;
	/* the old payload bytes go in every case: nothing stale stays */
	if (len && refs_in_bounds(size, off, len))
		memset(out + off, 0, len);
	if (in->payload == REFS_WCKPT_PL_NONE) {
		refs_put_le32(out + REFS_CKPT_PAYLOAD_OFF, 0);
		refs_put_le32(out + REFS_CKPT_PAYLOAD_LEN, 0);
		return 0;
	}
	off = self_off + 14 * ref_size;
	if (!refs_in_bounds(size, off, REFS_WCKPT_PAYLOAD_LEN))
		return -EINVAL;
	memset(out + off, 0, REFS_WCKPT_PAYLOAD_LEN);
	/* First USN, Next USN, W, E (F-CKPT-048, F-USN-004, F-USN-005) */
	if (in->usn) {
		u32 i;

		for (i = 0; i < REFS_WCKPT_USN_COUNT; i++)
			refs_put_le64(out + off + 8 * i, in->usn[i]);
	}
	refs_put_le32(out + REFS_CKPT_PAYLOAD_OFF, off);
	refs_put_le32(out + REFS_CKPT_PAYLOAD_LEN, REFS_WCKPT_PAYLOAD_LEN);
	if (flags & REFS_WCKPT_FLAG_EXTRA) {
		u32 x = off + REFS_WCKPT_PAYLOAD_LEN;

		if (!refs_in_bounds(size, x, REFS_WCKPT_EXTRA_LEN))
			return -EINVAL;
		memset(out + x, 0, REFS_WCKPT_EXTRA_LEN);
		out[x] = REFS_WCKPT_EXTRA_LEN;
		refs_put_le32(out + REFS_WCKPT_EXTRA_OFF_OFF, x);
		refs_put_le32(out + REFS_WCKPT_EXTRA_LEN_OFF, REFS_WCKPT_EXTRA_LEN);
	}
	return 0;
}

/**
 * refs_wckpt_build() - make the new checkpoint of a commit
 * @v: geometry of the volume
 * @in: the base checkpoint, the slot, the clocks, the changed roots and the
 *	payload choice
 * @out: one cluster; the new checkpoint, sealed
 *
 * Copies the base cluster, then sets the clock (+0x60 and +0x10, F-WR-022),
 * the allocator clock (+0x68), the own LCN (+0x20) and the self reference,
 * replaces the changed root references with the size of the base's
 * references (F-CSUM-008) and writes the payload as asked. The self
 * checksum comes last (F-CSUM-013). The flags (+0x78), the version fields
 * and every unchanged root are copied as found. The base is parsed first,
 * so it must be a valid checkpoint of this volume; the result is parsed
 * again before it is returned. Nothing is written to a device.
 *
 * Return: 0, -EINVAL for an input the facts refuse (a root outside
 * F-WR-022, a missing required root, a log position outside F-WR-003, a
 * target that is not the other slot, a clock that does not rise, a
 * reference size that is not the version's, a base whose self reference,
 * root references and payload overlap or leave the cluster, a clean
 * payload asked for a base whose self offset is not the version's, a
 * dismount checkpoint with a changed root or without the clean payload),
 * -EOPNOTSUPP for a version or
 * checksum the writer does not produce, -ENOMEM, or the reader's error for
 * a base that does not parse.
 */
int refs_wckpt_build(const struct refs_vbr *v, const struct refs_wckpt_in *in,
		     u8 *out)
{
	const struct refs_wckpt_ver *ver;
	struct refs_ckpt *ck;
	u32 size, ref_off, arr, i;
	int type, ret;

	if (!v || !in || !in->base || !out || v->v1x)
		return -EINVAL;
	ver = refs_wckpt_ver_get(v->minor);
	if (!ver)
		return -EOPNOTSUPP;
	ret = refs_wr_vbr_csum_check(v);
	if (ret)
		return ret;
	type = refs_wr_self_csum_type(v->cluster_size);
	if (type < 0)
		return type;
	if (in->target_lcn == in->base_lcn ||
	    (in->target_lcn != in->slots[0] && in->target_lcn != in->slots[1]) ||
	    (in->base_lcn != in->slots[0] && in->base_lcn != in->slots[1]))
		return -EINVAL;
	ck = refs_zalloc(sizeof(*ck));
	if (!ck)
		return -ENOMEM;
	size = v->cluster_size;
	ret = refs_ckpt_parse(in->base, v, in->base_lcn, ck);
	if (ret)
		goto out;
	ret = -EINVAL;
	/* the size the structure has must be the size the version writes */
	if (ck->ref_size != ver->ref_size || ck->nroots != REFS_CKPT_ROOT_COUNT ||
	    ck->groots != refs_global_roots)
		goto out;
	if (in->clock <= ck->clock || in->alloc_clock < refs_le64(in->base +
				REFS_WCKPT_ALLOC_CLOCK_OFF) ||
	    refs_wckpt_log_ok(ck->log_lsn, in->log_floor))
		goto out;
	/* the dismount pair: no root change, the clean payload (F-WR-010) */
	if ((in->flags & REFS_WCKPT_F_DISMOUNT) &&
	    (in->changed || in->payload != REFS_WCKPT_PL_CLEAN))
		goto out;
	if (check_roots(v, in))
		goto out;
	if (check_layout(in->base, size, ck->flags, ck->ref_size, ver,
			 in->payload))
		goto out;

	memcpy(out, in->base, size);
	refs_put_le64(out + REFS_HDR_CLOCK_OFF, in->clock);
	refs_put_le64(out + REFS_CKPT_CLOCK_OFF, in->clock);
	refs_put_le64(out + REFS_WCKPT_ALLOC_CLOCK_OFF, in->alloc_clock);
	refs_put_le64(out + REFS_HDR_SELF_LCN_OFF, in->target_lcn);
	arr = root_array(out, ck->flags);
	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		u32 off = refs_le32(out + arr + 4 * i);

		if (!(in->changed & REFS_WCKPT_ROOT(i)))
			continue;
		ret = refs_pageref_put(out + off, ck->ref_size, &in->roots[i]);
		if (ret)
			goto out;
	}
	ref_off = refs_le32(out + REFS_CKPT_SELF_REF_OFF);
	ret = put_payload(in, out, size, ck->flags, ref_off, ck->ref_size);
	if (ret)
		goto out;
	ret = refs_self_csum_seal(out, size, ref_off, ck->ref_size,
				  in->target_lcn, type);
	if (ret)
		goto out;
	/* what is returned is a checkpoint our own reader accepts */
	ret = refs_ckpt_parse(out, v, in->target_lcn, ck);
	if (!ret && (ck->clock != in->clock || ck->ref_size != ver->ref_size))
		ret = -EINVAL;
out:
	refs_free(ck);
	return ret;
}

/**
 * refs_wckpt_format() - the checkpoint of a new volume, clean (F-WR-066)
 * @v: geometry of the volume
 * @in: the clocks, flags and the 13 roots
 * @out: one cluster; the checkpoint, sealed
 *
 * Laid out as the version's own Windows writes it (F-CKPT-052): header,
 * self reference at the self offset, the 13 root references after it, then
 * the clean payload (four zero USN values) and, with flag 0x2000, the
 * 0x48-byte extra area. 3.14 uses the indirect root list (offset array at
 * 0xB0). The result is parsed again before it is returned.
 *
 * The flags must be the version's (&struct refs_wckpt_ver), on 3.14 with
 * the Dev Drive bit 0x40 (F-WR-072) or without it; the Windows 11 flags
 * 0x682 (no extra area) are not written.
 *
 * Return: 0, -EINVAL for roots the facts refuse, -EOPNOTSUPP for a version
 * or flags the writer does not produce, -ENOMEM.
 */
int refs_wckpt_format(const struct refs_vbr *v, const struct refs_wckpt_fmt *in,
		      u8 *out)
{
	const struct refs_wckpt_ver *ver;
	struct refs_ckpt *ck;
	u32 size, self_off, ref_size, pl_off, i;
	int type, ret;

	if (!v || !in || !in->roots || !out || v->v1x || !in->log_lsn)
		return -EINVAL;
	ver = refs_wckpt_ver_get(v->minor);
	if (!ver)
		return -EOPNOTSUPP;
	ret = refs_wr_vbr_csum_check(v);
	if (ret)
		return ret;
	type = refs_wr_self_csum_type(v->cluster_size);
	if (type < 0)
		return type;
	size = v->cluster_size;
	ref_size = ver->ref_size;
	self_off = ver->self_off;
	/* the Windows 11 layout (self offset 0xE0, no extra area) is not stated */
	if (v->minor == 14 && !(in->flags & REFS_WCKPT_FLAG_EXTRA))
		return -EOPNOTSUPP;
	/* any other flag word: the layout below is not the one it needs */
	if (in->flags != ver->flags &&
	    (v->minor != 14 ||
	     in->flags != (ver->flags | REFS_WCKPT_FLAG_DEV_DRIVE)))
		return -EOPNOTSUPP;
	pl_off = self_off + 14 * ref_size;
	memset(out, 0, size);
	memcpy(out + REFS_HDR_SIG_OFF, REFS_SIG_CHKP, REFS_SIG_LEN);
	refs_put_le32(out + REFS_HDR_VERSION_OFF, REFS_HDR_VERSION);
	refs_put_le32(out + REFS_HDR_VOLSIG_OFF, in->volsig);
	refs_put_le64(out + REFS_HDR_CLOCK_OFF, in->clock);
	refs_put_le64(out + REFS_HDR_SELF_LCN_OFF, in->lcn);
	refs_put_le16(out + REFS_CKPT_FMT_MAJOR_OFF, in->fmt_major);
	refs_put_le16(out + REFS_CKPT_FMT_MINOR_OFF, in->fmt_minor);
	refs_put_le16(out + REFS_CKPT_MAJOR_OFF, v->major);
	refs_put_le16(out + REFS_CKPT_MINOR_OFF, v->minor);
	refs_put_le32(out + REFS_CKPT_SELF_REF_OFF, self_off);
	refs_put_le32(out + REFS_CKPT_REF_SIZE_OFF, ref_size);
	refs_put_le64(out + REFS_CKPT_CLOCK_OFF, in->clock);
	refs_put_le64(out + REFS_WCKPT_ALLOC_CLOCK_OFF, in->alloc_clock);
	refs_put_le64(out + REFS_CKPT_LOG_LSN_OFF, in->log_lsn);
	refs_put_le32(out + REFS_CKPT_FLAGS_OFF, in->flags);
	refs_put_le32(out + REFS_CKPT_ROOT_COUNT_OFF, REFS_CKPT_ROOT_COUNT);
	if (v->minor == 14) {
		/* indirect list: the offset array at 0xB0, 0x38 bytes (F-CKPT-020) */
		refs_put_le32(out + REFS_CKPT_ROOT_LIST_OFF, 0xB0);
		refs_put_le32(out + REFS_CKPT_ROOT_ARRAY_LEN_OFF, 0x38);
	}
	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		u32 off = self_off + (i + 1) * ref_size;
		u32 slot = v->minor == 14 ? 0xB0 + 4 * i :
			   REFS_CKPT_ROOT_LIST_OFF + 4 * i;

		refs_put_le32(out + slot, off);
		ret = refs_pageref_put(out + off, ref_size, &in->roots[i]);
		if (ret)
			return ret;
	}
	if (!refs_in_bounds(size, pl_off, REFS_WCKPT_PAYLOAD_LEN))
		return -EINVAL;
	refs_put_le32(out + REFS_CKPT_PAYLOAD_OFF, pl_off);
	refs_put_le32(out + REFS_CKPT_PAYLOAD_LEN, REFS_WCKPT_PAYLOAD_LEN);
	if (in->flags & REFS_WCKPT_FLAG_EXTRA) {
		u32 x = pl_off + REFS_WCKPT_PAYLOAD_LEN;

		if (!refs_in_bounds(size, x, REFS_WCKPT_EXTRA_LEN))
			return -EINVAL;
		out[x] = REFS_WCKPT_EXTRA_LEN;
		refs_put_le32(out + REFS_WCKPT_EXTRA_OFF_OFF, x);
		refs_put_le32(out + REFS_WCKPT_EXTRA_LEN_OFF, REFS_WCKPT_EXTRA_LEN);
	}
	ret = refs_self_csum_seal(out, size, self_off, ref_size, in->lcn,
				  (u8)type);
	if (ret)
		return ret;
	ck = refs_zalloc(sizeof(*ck));
	if (!ck)
		return -ENOMEM;
	ret = refs_ckpt_parse(out, v, in->lcn, ck);
	if (!ret && (ck->clock != in->clock || ck->ref_size != ref_size))
		ret = -EINVAL;
	refs_free(ck);
	return ret;
}
