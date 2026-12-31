// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wckpt.c - the checkpoint builder (spec 030 block E). A new checkpoint
 * is the newest one with the changes F-WR-022 lists: the clock, the
 * allocator clock, its own LCN, the changed root references and, as chosen,
 * the payload; everything else is copied as found, so the layout of the
 * driver that wrote the base (self offset 0xD0 or 0xE8, F-CKPT-006; on 3.14
 * also Windows 11's 0xE0, F-CKPT-052) stays.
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
#include "refs_wver.h"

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
/*
 * Root 6 (block reference counts) when a count changes (F-WR-046: its rows
 * change in the clone steps on every version; its pages from table 0x20's
 * range, F-WR-017, spec 055 D-5)
 */
#define RC_ROOT6	REFS_WCKPT_ROOT(6)
/*
 * Root 10 (compression) on 3.14 when a change leaves compressed clusters
 * unreferenced (F-WR-083 (1): their type 5 bits are cleared, EXP-456)
 */
#define CZ_ROOT10	REFS_WCKPT_ROOT(REFS_ROOT_COMPRESSION)
/* Roots 0 and 5 (object tables), 1 and 2 (allocators): every step (V) */
#define ALWAYS_ALL	(REFS_WCKPT_ROOT(REFS_ROOT_OBJECT) | \
			 REFS_WCKPT_ROOT(REFS_ROOT_OBJECT2) | \
			 REFS_WCKPT_ROOT(REFS_ROOT_ALLOC_MEDIUM) | \
			 REFS_WCKPT_ROOT(REFS_ROOT_ALLOC_CONTAINER))

/*
 * 1.x (spec 057 FR-025, F-WR-091): the object table and the allocators,
 * each when its table changes; the schema table never, the parent-child
 * table (root 5) on 1.2 only. No root has to change in every step.
 */
#define V1X_ROOTS	(REFS_WCKPT_ROOT(REFS_V1X_ROOT_OBJ) | \
			 REFS_WCKPT_ROOT(1) | REFS_WCKPT_ROOT(2) | \
			 REFS_WCKPT_ROOT(3))

/*
 * The table of F-WR-022, F-CSUM-008 and F-CKPT-052, one entry per version.
 * Flags: 0x2 on 3.4 and 3.7, 0x2682 on 3.14 (V, F-WR-022). Self offset and
 * payload offset of the driver that formats the version itself: Server
 * 2019/2022 on 3.4/3.7, Server 2025 on 3.14 (V, F-CKPT-052). 3.1 to 3.3
 * (spec 046 FR-009, FR-010): references of 0x68 bytes from self offset 0xD0
 * (F-V31-002, F-V32-004), the payload by F-CKPT-052's rule, flags 0 on 3.1
 * and 0x2 on 3.2 and 3.3 (F-V31-009, F-V32-004), the roots of 3.4 (F-WR-087:
 * the allocator tables and the container table change in nearly every
 * step; every step is a choice F-WR-093 accepts).
 */
static const struct refs_wckpt_ver wckpt_vers[] = {
	{ 1, REFS_REF_SIZE_LARGE, 0x0, 0xD0, 0xD0 + 14 * REFS_REF_SIZE_LARGE,
	  ALWAYS_ALL | V34_CONT, REFS_WCKPT_ROOT(REFS_ROOT_PARENT_CHILD) },
	{ 2, REFS_REF_SIZE_LARGE, 0x2, 0xD0, 0xD0 + 14 * REFS_REF_SIZE_LARGE,
	  ALWAYS_ALL | V34_CONT, REFS_WCKPT_ROOT(REFS_ROOT_PARENT_CHILD) },
	{ 3, REFS_REF_SIZE_LARGE, 0x2, 0xD0, 0xD0 + 14 * REFS_REF_SIZE_LARGE,
	  ALWAYS_ALL | V34_CONT, REFS_WCKPT_ROOT(REFS_ROOT_PARENT_CHILD) },
	{ 4, REFS_REF_SIZE_LARGE, 0x2, 0xD0, 0xD0 + 14 * REFS_REF_SIZE_LARGE,
	  ALWAYS_ALL | V34_CONT,
	  REFS_WCKPT_ROOT(REFS_ROOT_PARENT_CHILD) | RC_ROOT6 },
	{ 7, REFS_REF_SIZE_LARGE, 0x2, 0xD0, 0xD0 + 14 * REFS_REF_SIZE_LARGE,
	  ALWAYS_ALL,
	  REFS_WCKPT_ROOT(REFS_ROOT_PARENT_CHILD) | V34_CONT | RC_ROOT6 },
	{ 14, REFS_REF_SIZE_SMALL, 0x2682, 0xE8, 0xE8 + 14 * REFS_REF_SIZE_SMALL,
	  ALWAYS_ALL,
	  REFS_WCKPT_ROOT(REFS_ROOT_PARENT_CHILD) | V34_CONT | RC_ROOT6 |
	  CZ_ROOT10 },
	{ REFS_WVER_11, REFS_V1X_REF_SIZE, 0, 0x80, 0x128, 0, V1X_ROOTS },
	{ REFS_WVER_12, REFS_V1X_REF_SIZE, 0, 0x80, 0x128, 0,
	  V1X_ROOTS | REFS_WCKPT_ROOT(REFS_V1X_ROOT_PARENT) },
};

/**
 * refs_wckpt_ver_get() - the writer's table entry of a version
 * @vkey: version key (refs_wver_key())
 *
 * Return: the entry for 1.1, 1.2, 3.1, 3.2, 3.3, 3.4, 3.7 or 3.14, NULL
 * for any other version.
 */
const struct refs_wckpt_ver *refs_wckpt_ver_get(u8 vkey)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(wckpt_vers); i++)
		if (wckpt_vers[i].minor == vkey)
			return &wckpt_vers[i];
	return NULL;
}

/**
 * refs_wckpt_root_allowed() - may a transaction change a global root
 * @vkey: version key (refs_wver_key())
 * @idx: root index, 0 to 12
 *
 * The roots that change in a step or may change (F-WR-022); roots 3, 9, 10
 * and 11 never do, root 6 when a shared cluster's count changes
 * (F-WR-046); roots 7, 8 and 12 always on 3.4 and on 3.7 and 3.14 only
 * with a data container's state word (F-WR-100). The six roots of 1.x:
 * spec 057 FR-025.
 *
 * Return: true when the root may be set.
 */
bool refs_wckpt_root_allowed(u8 vkey, unsigned int idx)
{
	const struct refs_wckpt_ver *ver = refs_wckpt_ver_get(vkey);

	if (!ver || idx >= REFS_CKPT_ROOT_COUNT)
		return false;
	return (ver->always | ver->optional) & REFS_WCKPT_ROOT(idx);
}

/**
 * refs_wckpt_required() - the roots every step must change
 * @vkey: version key (refs_wver_key())
 *
 * Return: the mask (0 for an unknown version).
 */
u32 refs_wckpt_required(u8 vkey)
{
	const struct refs_wckpt_ver *ver = refs_wckpt_ver_get(vkey);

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
 * @vkey: version key (refs_wver_key())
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
int refs_wckpt_check_changed(u8 vkey, u32 changed, unsigned int flags)
{
	const struct refs_wckpt_ver *ver = refs_wckpt_ver_get(vkey);

	if (!ver)
		return -EOPNOTSUPP;
	if (changed & ~REFS_WCKPT_ROOTS_ALL)
		return -EINVAL;
	/* a root outside the table of F-WR-022 is refused before any write */
	if (changed & ~(ver->always | ver->optional))
		return -EINVAL;
	if (refs_wver_rf1x(vkey))	/* no second copies (F-V1X-010) */
		return 0;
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

	ret = refs_wckpt_check_changed(refs_wver_key(v), in->changed & ~in->extra,
				       in->flags);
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

/**
 * refs_wckpt_w11_layout() - is a 3.14 checkpoint in Windows 11's layout
 * @ck: the start of the checkpoint
 * @len: bytes at @ck (at least REFS_WCKPT_W11_END to say yes)
 *
 * Exactly as F-CKPT-052 "Windows 11's layout" gives it (V on Windows 11
 * 24H2's checkpoints of Server 2025's volumes, flags 0x2682, and of its
 * own upgrades, 0x602): self reference at 0xE0, references of 0x30, the
 * indirect root list with its 0x38-byte offset array at +0xA8, 13 roots
 * at 0x110 + i x 0x30, no payload or the clean one at 0x380 (0x20
 * bytes), and with flag 0x2000 the extra area at +0xA4 = 0x3A8. Any other
 * value is a layout the facts do not describe. The version is the
 * caller's to check.
 *
 * Return: true for Windows 11's layout.
 */
bool refs_wckpt_w11_layout(const u8 *ck, u32 len)
{
	u32 flags, pl_len, i;

	if (!ck || len < REFS_WCKPT_W11_END)
		return false;
	flags = refs_le32(ck + REFS_CKPT_FLAGS_OFF);
	if (refs_le32(ck + REFS_CKPT_SELF_REF_OFF) != REFS_WCKPT_W11_SELF ||
	    refs_le32(ck + REFS_CKPT_REF_SIZE_OFF) != REFS_WCKPT_W11_REF_SIZE ||
	    !(flags & REFS_CKPT_FLAG_INDIRECT) ||
	    refs_le32(ck + REFS_CKPT_ROOT_COUNT_OFF) != REFS_CKPT_ROOT_COUNT ||
	    refs_le32(ck + REFS_CKPT_ROOT_LIST_OFF) != REFS_WCKPT_W11_ARR ||
	    refs_le32(ck + REFS_CKPT_ROOT_ARRAY_LEN_OFF) != REFS_WCKPT_W11_ARR_LEN)
		return false;
	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++)
		if (refs_le32(ck + REFS_WCKPT_W11_ARR + 4 * i) !=
		    REFS_WCKPT_W11_ROOT0 + i * REFS_WCKPT_W11_REF_SIZE)
			return false;
	pl_len = refs_le32(ck + REFS_CKPT_PAYLOAD_LEN);
	if (pl_len && (pl_len != REFS_WCKPT_PAYLOAD_LEN ||
		       refs_le32(ck + REFS_CKPT_PAYLOAD_OFF) !=
		       REFS_WCKPT_W11_PAYLOAD))
		return false;
	return !(flags & REFS_WCKPT_FLAG_EXTRA) ||
	       refs_le32(ck + REFS_WCKPT_EXTRA_OFF_OFF) == REFS_WCKPT_W11_EXTRA;
}

/* Windows 11's layout on a 3.14 checkpoint of @size bytes */
static bool w11_layout(const struct refs_wckpt_ver *ver, const u8 *ck,
		       u32 size)
{
	return ver->minor == 14 && refs_wckpt_w11_layout(ck, size);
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
 * reference size needs the version's own self offset or Windows 11's
 * layout (@w11, F-CKPT-052) and must miss every reference as well. In
 * Windows 11's layout +0xA8 is a root offset: the extra area is the
 * 0x48 bytes at +0xA4, and the clean payload, the 8 bytes after it and
 * the extra area are written as one range
 */
static int check_layout(const u8 *base, u32 size, u32 flags, u32 ref_size,
			const struct refs_wckpt_ver *ver,
			enum refs_wckpt_payload pl, bool w11)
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
		len = w11 ? REFS_WCKPT_EXTRA_LEN :
		      refs_le32(base + REFS_WCKPT_EXTRA_LEN_OFF);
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
	if (a[0].off != ver->self_off && !w11)
		return -EINVAL;
	/* the new payload (and extra area) against the references only */
	n = 1 + REFS_CKPT_ROOT_COUNT;
	a[n].off = a[0].off + 14 * ref_size;
	if (!(flags & REFS_WCKPT_FLAG_EXTRA))
		a[n].len = REFS_WCKPT_PAYLOAD_LEN;
	else if (w11)
		a[n].len = REFS_WCKPT_W11_END - a[n].off;
	else
		a[n].len = REFS_WCKPT_PAYLOAD_LEN + REFS_WCKPT_EXTRA_LEN;
	n++;
	if (!refs_in_bounds(size, a[n - 1].off, a[n - 1].len))
		return -EINVAL;
	return areas_disjoint(a, n) ? 0 : -EINVAL;
}

/*
 * The payload, written before the self checksum (F-CKPT-048, F-CKPT-052).
 * With flag 0x2000 the extra area follows: right after the payload, its
 * place in +0xA4 and +0xA8; in Windows 11's layout (@w11) 8 zero bytes
 * after the payload, the area where +0xA4 puts it (0x3A8), +0xA4 and
 * +0xA8 (a root offset there) as they are
 */
static int put_payload(const struct refs_wckpt_in *in, u8 *out, u32 size,
		       u32 flags, u32 self_off, u32 ref_size, bool w11)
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
	if (!(flags & REFS_WCKPT_FLAG_EXTRA))
		return 0;
	if (w11) {
		u32 x = refs_le32(out + REFS_WCKPT_EXTRA_OFF_OFF);
		u32 end = off + REFS_WCKPT_PAYLOAD_LEN;

		if (x < end || !refs_in_bounds(size, x, REFS_WCKPT_EXTRA_LEN))
			return -EINVAL;
		memset(out + end, 0, x - end + REFS_WCKPT_EXTRA_LEN);
		out[x] = REFS_WCKPT_EXTRA_LEN;
		return 0;
	}
	off += REFS_WCKPT_PAYLOAD_LEN;
	if (!refs_in_bounds(size, off, REFS_WCKPT_EXTRA_LEN))
		return -EINVAL;
	memset(out + off, 0, REFS_WCKPT_EXTRA_LEN);
	out[off] = REFS_WCKPT_EXTRA_LEN;
	refs_put_le32(out + REFS_WCKPT_EXTRA_OFF_OFF, off);
	refs_put_le32(out + REFS_WCKPT_EXTRA_LEN_OFF, REFS_WCKPT_EXTRA_LEN);
	return 0;
}

/**
 * refs_wckpt_build() - make the new checkpoint of a commit
 * @v: geometry of the volume
 * @in: the base checkpoint, the slot, the clocks, the changed roots and the
 *	payload choice
 * @out: one cluster; the new checkpoint, sealed
 *
 * ReFS 1.1 and 1.2 have a checkpoint of their own (refs_w1x_ckpt_build(), one
 * 16 KiB block). On 3.x: copies the base cluster, then sets the clock (+0x60 and +0x10, F-WR-022),
 * the allocator clock (+0x68), the own LCN (+0x20) and the self reference,
 * replaces the changed root references with the size of the base's
 * references (F-CSUM-008) and writes the payload as asked. The self
 * checksum comes last (F-CSUM-013). The flags (+0x78), the version fields
 * and every unchanged root are copied as found. The base is parsed first,
 * so it must be a valid checkpoint of this volume; the result is parsed
 * again before it is returned. Nothing is written to a device. The layout
 * stays the base's: on 3.14 Server 2025's or Windows 11's (F-CKPT-052,
 * refs_wckpt_w11_layout(); Windows 11 writes nothing else and both
 * systems accept it from another writer, F-WR-125 "Q-119 (b)").
 *
 * Return: 0, -EINVAL for an input the facts refuse (a root outside
 * F-WR-022, a missing required root, a log position outside F-WR-003 or
 * not above the base's, a target that is not the other slot (the base's
 * own slot with REFS_WCKPT_F_REPLAY, which also keeps the base's
 * allocator clock and needs a log position), a clock that does not rise, a
 * reference size that is not the version's, a base whose self reference,
 * root references and payload overlap or leave the cluster, a clean
 * payload asked for a base whose self offset is not the version's and
 * that is not in Windows 11's layout, a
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
	bool replay, same, w11;

	if (!v || !in || !in->base || !out)
		return -EINVAL;
	ver = refs_wckpt_ver_get(refs_wver_key(v));
	if (!ver)
		return -EOPNOTSUPP;
	if (refs_wver_rf1x(refs_wver_key(v)))
		return refs_w1x_ckpt_build(v, in, out);
	ret = refs_wr_vbr_csum_check(v);
	if (ret)
		return ret;
	type = refs_wr_self_csum_type(v->cluster_size);
	if (type < 0)
		return type;
	replay = in->flags & REFS_WCKPT_F_REPLAY;
	same = in->target_lcn == in->base_lcn;
	if (replay != same ||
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
	/* a replay: the base's allocator clock, a position above the base's */
	if (replay &&
	    (in->alloc_clock != refs_le64(in->base + REFS_WCKPT_ALLOC_CLOCK_OFF) ||
	     !in->log_pos))
		goto out;
	if (in->log_pos && in->log_pos <= ck->log_lsn)
		goto out;
	/* the dismount pair: no root change, the clean payload (F-WR-010) */
	if ((in->flags & REFS_WCKPT_F_DISMOUNT) &&
	    (in->changed || in->payload != REFS_WCKPT_PL_CLEAN))
		goto out;
	if (check_roots(v, in))
		goto out;
	w11 = w11_layout(ver, in->base, size);
	if (check_layout(in->base, size, ck->flags, ck->ref_size, ver,
			 in->payload, w11))
		goto out;

	memcpy(out, in->base, size);
	refs_put_le64(out + REFS_HDR_CLOCK_OFF, in->clock);
	refs_put_le64(out + REFS_CKPT_CLOCK_OFF, in->clock);
	refs_put_le64(out + REFS_WCKPT_ALLOC_CLOCK_OFF, in->alloc_clock);
	refs_put_le64(out + REFS_HDR_SELF_LCN_OFF, in->target_lcn);
	if (in->log_pos)
		refs_put_le64(out + REFS_CKPT_LOG_LSN_OFF, in->log_pos);
	/*
	 * A deduplicated volume: weak references off from the first commit
	 * on, the marks are neither kept nor broken (F-CKPT-055, V)
	 */
	if (refs_wver_key(v) == 14 && ck->flags == REFS_WCKPT_DEDUP_314)
		refs_put_le32(out + REFS_CKPT_FLAGS_OFF,
			      ck->flags & ~REFS_WCKPT_FLAG_WEAKREF);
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
	ret = put_payload(in, out, size, ck->flags, ref_off, ck->ref_size, w11);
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

	if (!v || !in || !in->roots || !out || !in->log_lsn)
		return -EINVAL;
	ver = refs_wckpt_ver_get(refs_wver_key(v));
	if (!ver || refs_wver_rf1x(refs_wver_key(v)))	/* 1.x is never formatted */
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
	if (refs_wver_key(v) == 14 && !(in->flags & REFS_WCKPT_FLAG_EXTRA))
		return -EOPNOTSUPP;
	/* any other flag word: the layout below is not the one it needs */
	if (in->flags != ver->flags &&
	    (refs_wver_key(v) != 14 ||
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
	if (refs_wver_key(v) == 14) {
		/* indirect list: the offset array at 0xB0, 0x38 bytes (F-CKPT-020) */
		refs_put_le32(out + REFS_CKPT_ROOT_LIST_OFF, 0xB0);
		refs_put_le32(out + REFS_CKPT_ROOT_ARRAY_LEN_OFF, 0x38);
	}
	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		u32 off = self_off + (i + 1) * ref_size;
		u32 slot = refs_wver_key(v) == 14 ? 0xB0 + 4 * i :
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

/*
 * The checkpoint form change of refs-upgrade (spec 043 block F, FR-023):
 * the source form both steps start from (F-CKPT-052 row 1, F-WR-010) and
 * the 3.14 form of Server 2025's upgrade (F-CKPT-052 last row, F-CKPT-020,
 * F-CKPT-017, F-CKPT-054)
 */
#define CONV_SRC_SELF		0xD0
#define CONV_SRC_FLAGS		0x2
#define CONV_314_SELF		0xE8
#define CONV_314_ARRAY		0xB0
#define CONV_314_ARRAY_LEN	0x38
#define CONV_314_FLAGS		0x2602
#define CONV_SCHEMA_PAIR	(REFS_WCKPT_ROOT(REFS_ROOT_SCHEMA) | \
				 REFS_WCKPT_ROOT(REFS_ROOT_SCHEMA2))

/*
 * A root reference of the 0x68 form read for its fields: it must be what
 * the writer itself would write for them (F-CSUM-008: the same fields, the
 * digest area padded with zeros), so a non-zero byte in the padding, or in
 * any byte the fields do not cover, refuses the conversion. With @any_pad
 * (a 3.1 to 3.3 base, spec 048) only the fields are read: Windows 10 1709
 * leaves other bytes in the padding of its references (seen on the seed
 * EXP-439), which the KEEP form copies as they are and the 3.14 form drops
 * (F-CSUM-008: the 0x30 form has no padding); a choice, not a fact
 */
static int conv_ref(const u8 *p, u32 cpp, bool any_pad, struct refs_pageref *r)
{
	u8 tmp[REFS_REF_SIZE_LARGE];
	int ret;

	ret = refs_pageref_parse(p, REFS_REF_SIZE_LARGE, REFS_REF_SIZE_LARGE,
				 cpp, r);
	if (ret || any_pad)
		return ret;
	ret = refs_pageref_put(tmp, REFS_REF_SIZE_LARGE, r);
	if (ret)
		return ret;
	return memcmp(tmp, p, sizeof(tmp)) ? -EINVAL : 0;
}

/* The roots a conversion may replace: F-WR-022's, plus the schema pair */
static int conv_check_roots(const struct refs_vbr *v,
			    const struct refs_wckpt_conv *in)
{
	const struct refs_wckpt_ver *ver = refs_wckpt_ver_get(refs_wver_key(v));
	u32 allowed, i, j;

	if (in->extra_roots & ~CONV_SCHEMA_PAIR)
		return -EINVAL;
	allowed = ver->always | ver->optional | in->extra_roots;
	if (in->changed & ~allowed)
		return -EINVAL;
	if (!(in->changed & REFS_WCKPT_ROOT(REFS_ROOT_OBJECT)) !=
	    !(in->changed & REFS_WCKPT_ROOT(REFS_ROOT_OBJECT2)) ||
	    !(in->changed & REFS_WCKPT_ROOT(REFS_ROOT_CONTAINER)) !=
	    !(in->changed & REFS_WCKPT_ROOT(REFS_ROOT_CONTAINER2)) ||
	    !(in->changed & REFS_WCKPT_ROOT(REFS_ROOT_SCHEMA)) !=
	    !(in->changed & REFS_WCKPT_ROOT(REFS_ROOT_SCHEMA2)))
		return -EINVAL;
	if (in->changed && !in->roots)
		return -EINVAL;
	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		const struct refs_pageref *r = &in->roots[i];

		if (!(in->changed & REFS_WCKPT_ROOT(i)))
			continue;
		if (r->csum_type != refs_wr_page_csum_type() || r->digest_len != 8)
			return -EINVAL;
		for (j = 0; j < REFS_REF_LCNS; j++) {
			bool used = j < v->clusters_per_page;

			if (used != !!r->lcn[j])
				return -EINVAL;
			if (used && refs_global_roots[i].real &&
			    r->lcn[j] >= v->clusters)
				return -EINVAL;
		}
	}
	return 0;
}

/*
 * Is (source, target, form, flags) one of the steps of spec 043 (3.4 to
 * 3.7, 3.4 and 3.7 to 3.14) or spec 048 (3.1, 3.2, 3.3 to 3.4, 3.7, 3.14;
 * F-WR-126: the 3.4 and 3.7 targets keep the layout with flags 0x2, the
 * 3.14 target is the 3.14 form with 0x2602)
 */
static bool conv_step_ok(u8 from, const struct refs_wckpt_conv *in)
{
	bool old = from >= 1 && from <= 3;

	if (old && in->to_minor == 4)
		return in->form == REFS_WCKPT_FORM_KEEP &&
		       in->flags == CONV_SRC_FLAGS;
	if ((old || from == 4) && in->to_minor == 7)
		return in->form == REFS_WCKPT_FORM_KEEP &&
		       in->flags == CONV_SRC_FLAGS;
	if ((old || from == 4 || from == 7) && in->to_minor == 14)
		return in->form == REFS_WCKPT_FORM_314 &&
		       in->flags == CONV_314_FLAGS;
	return false;
}

/* The checks on the base before anything is built */
static int conv_base(const struct refs_vbr *v, const struct refs_wckpt_conv *in,
		     struct refs_ckpt *ck)
{
	const struct refs_wckpt_ver *ver = refs_wckpt_ver_get(refs_wver_key(v));
	const u8 *b = in->base;
	int ret;

	ret = refs_ckpt_parse(b, v, in->base_lcn, ck);
	if (ret)
		return ret;
	if (ck->ref_size != REFS_REF_SIZE_LARGE || ck->nroots != REFS_CKPT_ROOT_COUNT ||
	    ck->groots != refs_global_roots || ck->major != v->major ||
	    ck->minor != v->minor)
		return -EINVAL;
	/*
	 * the source form exactly, with the clean payload (FR-010, FR-011):
	 * the version's own flags (0 on 3.1, spec 048 FR-004)
	 */
	if (refs_le32(b + REFS_CKPT_SELF_REF_OFF) != CONV_SRC_SELF ||
	    ck->flags != ver->flags ||
	    ck->pl_off != ver->payload_off || ck->pl_len != REFS_WCKPT_PAYLOAD_LEN)
		return -EINVAL;
	if (in->clock <= ck->clock ||
	    in->alloc_clock < refs_le64(b + REFS_WCKPT_ALLOC_CLOCK_OFF) ||
	    refs_wckpt_log_ok(ck->log_lsn, in->log_floor) ||
	    (in->log_lsn && in->log_lsn <= ck->log_lsn))
		return -EINVAL;
	return check_layout(b, v->cluster_size, ck->flags, ck->ref_size, ver,
			    REFS_WCKPT_PL_KEEP, false);
}

/* The 3.14 layout around the roots, the base's payload and its log position */
static int conv_build_314(const struct refs_vbr *tv,
			  const struct refs_wckpt_conv *in,
			  const struct refs_ckpt *ck,
			  const struct refs_pageref *roots, u8 *out)
{
	const u32 rs = REFS_REF_SIZE_SMALL, size = tv->cluster_size;
	const u8 *b = in->base;
	u32 pl = CONV_314_SELF + 14 * rs, x = pl + REFS_WCKPT_PAYLOAD_LEN, i;
	int ret;

	if (!refs_in_bounds(size, x, REFS_WCKPT_EXTRA_LEN))
		return -EINVAL;
	memset(out, 0, size);
	memcpy(out + REFS_HDR_SIG_OFF, REFS_SIG_CHKP, REFS_SIG_LEN);
	refs_put_le32(out + REFS_HDR_VERSION_OFF, REFS_HDR_VERSION);
	refs_put_le32(out + REFS_HDR_VOLSIG_OFF, refs_le32(b + REFS_HDR_VOLSIG_OFF));
	refs_put_le64(out + REFS_HDR_CLOCK_OFF, in->clock);
	refs_put_le64(out + REFS_HDR_SELF_LCN_OFF, in->target_lcn);
	/* the format version stays the source's: 0.0 (F-CKPT-004) */
	refs_put_le16(out + REFS_CKPT_FMT_MAJOR_OFF, ck->fmt_major);
	refs_put_le16(out + REFS_CKPT_FMT_MINOR_OFF, ck->fmt_minor);
	refs_put_le16(out + REFS_CKPT_MAJOR_OFF, tv->major);
	refs_put_le16(out + REFS_CKPT_MINOR_OFF, tv->minor);
	refs_put_le32(out + REFS_CKPT_SELF_REF_OFF, CONV_314_SELF);
	refs_put_le32(out + REFS_CKPT_REF_SIZE_OFF, rs);
	refs_put_le64(out + REFS_CKPT_CLOCK_OFF, in->clock);
	refs_put_le64(out + REFS_WCKPT_ALLOC_CLOCK_OFF, in->alloc_clock);
	/* the log position: kept (F-WR-003, F-WR-009), or the new log's */
	refs_put_le64(out + REFS_CKPT_LOG_LSN_OFF,
		      in->log_lsn ? in->log_lsn : ck->log_lsn);
	refs_put_le32(out + REFS_CKPT_FLAGS_OFF, in->flags);
	refs_put_le32(out + REFS_CKPT_ROOT_COUNT_OFF, REFS_CKPT_ROOT_COUNT);
	/* the indirect list: offset array at 0xB0, 0x38 bytes (F-CKPT-020) */
	refs_put_le32(out + REFS_CKPT_ROOT_LIST_OFF, CONV_314_ARRAY);
	refs_put_le32(out + REFS_CKPT_ROOT_ARRAY_LEN_OFF, CONV_314_ARRAY_LEN);
	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		u32 off = CONV_314_SELF + (i + 1) * rs;

		refs_put_le32(out + CONV_314_ARRAY + 4 * i, off);
		ret = refs_pageref_put(out + off, rs, &roots[i]);
		if (ret)
			return ret;
	}
	/* the clean payload with the base's four USN values (F-CKPT-048) */
	if (!in->usn_zero)
		memcpy(out + pl, b + ck->pl_off, REFS_WCKPT_PAYLOAD_LEN);
	refs_put_le32(out + REFS_CKPT_PAYLOAD_OFF, pl);
	refs_put_le32(out + REFS_CKPT_PAYLOAD_LEN, REFS_WCKPT_PAYLOAD_LEN);
	/* the extra area of flag 0x2000: the V values (F-CKPT-017) */
	out[x] = REFS_WCKPT_EXTRA_LEN;
	refs_put_le32(out + REFS_WCKPT_EXTRA_OFF_OFF, x);
	refs_put_le32(out + REFS_WCKPT_EXTRA_LEN_OFF, REFS_WCKPT_EXTRA_LEN);
	return 0;
}

/**
 * refs_wckpt_convert() - the first checkpoint of a refs-upgrade step
 * @v: geometry of the source volume (its version: 3.1 to 3.4, or 3.7)
 * @in: the base, the slot, the clocks, the new roots, the target form
 * @out: one cluster; the checkpoint of the target version, sealed
 *
 * A pure function from the source checkpoint to the target one (spec 043
 * FR-023): the base must be the source form exactly (self offset 0xD0,
 * reference size 0x68, the version's flags (0x2; 0 on 3.1), direct list,
 * the clean payload at 0x680; F-CKPT-052 row 1). KEEP (to 3.4 or 3.7,
 * Server 2019 and 2022) copies the base and changes only the current
 * version (+0x54, +0x56), the flags (0 to 0x2 from 3.1, spec 048 FR-009),
 * the clocks, its own LCN and the roots the step replaced (F-WR-067). 314
 * (to 3.14, Server 2025)
 * writes the 3.14 layout: self offset 0xE8, every reference in the 0x30
 * form (the same LCNs, checksum type and digest; only the padding goes,
 * F-CSUM-008), the indirect list at 0xB0, the payload at 0x388 with the
 * base's four USN values, the extra area at 0x3A8 (first byte 0x48), flags
 * 0x2602, the format version (+0x50) and the log position (+0x70) kept
 * (F-CKPT-004, F-CKPT-017, F-CKPT-020, F-CKPT-054, F-WR-003). In either
 * form @in->log_lsn replaces the log position (a new log, F-WR-126) and
 * @in->usn_zero the four USN values with 0 (a restarted journal). The self
 * checksum comes last (CRC-32C at 4 KiB, F-CSUM-011, F-CSUM-013); the
 * result passes the layout check of every checkpoint the writer makes and
 * is parsed again with the target version before it is returned. Nothing
 * is written to a device.
 *
 * Return: 0, -EOPNOTSUPP for a step, form or flags not of spec 043, -EINVAL
 * for an input the rules refuse (a base not of the source form or without
 * the clean payload, a root reference whose padding is not zero, a root
 * outside F-WR-022 and the schema pair, a pair half changed, a clock that
 * does not rise, a target that is not the other slot), -ENOMEM, or the
 * reader's error for a base that does not parse.
 */
int refs_wckpt_convert(const struct refs_vbr *v,
		       const struct refs_wckpt_conv *in, u8 *out)
{
	struct refs_pageref *roots;
	const struct refs_wckpt_ver *tver;
	struct refs_vbr *tv;
	struct refs_ckpt *ck;
	u32 size, arr, i, self_off, rs;
	int type, ret;
	u8 from;

	if (!v || !in || !in->base || !out)
		return -EINVAL;
	from = refs_wver_key(v);
	if (!refs_wver_3x_from(from, 1) || refs_wver_3x_from(from, 8) ||
	    !conv_step_ok(from, in))
		return -EOPNOTSUPP;
	tver = refs_wckpt_ver_get(in->to_minor);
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
	size = v->cluster_size;
	ck = refs_zalloc(sizeof(*ck));
	roots = refs_zalloc(REFS_CKPT_ROOT_COUNT * sizeof(*roots));
	tv = refs_zalloc(sizeof(*tv));
	if (!ck || !roots || !tv) {
		ret = -ENOMEM;
		goto out;
	}
	ret = conv_base(v, in, ck);
	if (!ret)
		ret = conv_check_roots(v, in);
	if (ret)
		goto out;
	*tv = *v;
	tv->minor = in->to_minor;
	arr = root_array(in->base, ck->flags);
	for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
		if (in->changed & REFS_WCKPT_ROOT(i)) {
			roots[i] = in->roots[i];
			continue;
		}
		ret = conv_ref(in->base + refs_le32(in->base + arr + 4 * i),
			       v->clusters_per_page, refs_wver_old_layout(from),
			       &roots[i]);
		if (ret)
			goto out;
	}
	if (in->form == REFS_WCKPT_FORM_KEEP) {
		memcpy(out, in->base, size);
		refs_put_le16(out + REFS_CKPT_MAJOR_OFF, tv->major);
		refs_put_le16(out + REFS_CKPT_MINOR_OFF, tv->minor);
		/* 0 -> 0x2 from 3.1 (spec 048 FR-009); else unchanged */
		refs_put_le32(out + REFS_CKPT_FLAGS_OFF, in->flags);
		refs_put_le64(out + REFS_HDR_CLOCK_OFF, in->clock);
		refs_put_le64(out + REFS_CKPT_CLOCK_OFF, in->clock);
		refs_put_le64(out + REFS_WCKPT_ALLOC_CLOCK_OFF, in->alloc_clock);
		refs_put_le64(out + REFS_HDR_SELF_LCN_OFF, in->target_lcn);
		if (in->log_lsn)
			refs_put_le64(out + REFS_CKPT_LOG_LSN_OFF, in->log_lsn);
		if (in->usn_zero)
			memset(out + ck->pl_off, 0, REFS_WCKPT_PAYLOAD_LEN);
		for (i = 0; i < REFS_CKPT_ROOT_COUNT; i++) {
			if (!(in->changed & REFS_WCKPT_ROOT(i)))
				continue;
			ret = refs_pageref_put(out + refs_le32(out + arr + 4 * i),
					       REFS_REF_SIZE_LARGE, &roots[i]);
			if (ret)
				goto out;
		}
		self_off = CONV_SRC_SELF;
		rs = REFS_REF_SIZE_LARGE;
	} else {
		ret = conv_build_314(tv, in, ck, roots, out);
		if (ret)
			goto out;
		self_off = CONV_314_SELF;
		rs = REFS_REF_SIZE_SMALL;
	}
	ret = refs_self_csum_seal(out, size, self_off, rs, in->target_lcn, type);
	if (ret)
		goto out;
	/* the layout rules of every checkpoint the writer makes, then a reread */
	ret = check_layout(out, size, in->flags, rs, tver, REFS_WCKPT_PL_CLEAN,
			   false);
	if (!ret)
		ret = refs_ckpt_parse(out, tv, in->target_lcn, ck);
	if (!ret && (ck->clock != in->clock || ck->ref_size != rs ||
		     ck->minor != in->to_minor || ck->flags != in->flags ||
		     ck->pl_len != REFS_WCKPT_PAYLOAD_LEN))
		ret = -EINVAL;
out:
	refs_free(tv);
	refs_free(roots);
	refs_free(ck);
	return ret;
}

/**
 * refs_wckpt_twin() - the second checkpoint of a refs-upgrade step
 * @v: geometry with the target version
 * @a: the first checkpoint of the step (refs_wckpt_convert()), as written
 * @a_lcn: its slot
 * @target_lcn: the other slot
 * @out: one cluster; the copy, sealed
 *
 * Both copies of a clean dismount differ only in the clocks, their own LCN
 * and the self checksum (F-WR-010): the clock is one above @a's, the
 * allocator clock one above as well (as refs_wtx_dismount() writes it),
 * every other byte is @a's.
 *
 * Return: 0, -EINVAL for a missing argument, the same slot, a checkpoint
 * without the clean payload or a clock at its end, -ENOMEM, or the reader's
 * error for @a.
 */
int refs_wckpt_twin(const struct refs_vbr *v, const u8 *a, u64 a_lcn,
		    u64 target_lcn, u8 *out)
{
	struct refs_ckpt *ck;
	u32 size, self_off;
	int type, ret;

	if (!v || !a || !out || v->v1x || target_lcn == a_lcn)
		return -EINVAL;
	type = refs_wr_self_csum_type(v->cluster_size);
	if (type < 0)
		return type;
	ck = refs_zalloc(sizeof(*ck));
	if (!ck)
		return -ENOMEM;
	size = v->cluster_size;
	ret = refs_ckpt_parse(a, v, a_lcn, ck);
	if (ret)
		goto out;
	ret = -EINVAL;
	if (!ck->pl_len || ck->clock == U64_MAX ||
	    ck->major != v->major || ck->minor != v->minor)
		goto out;
	memcpy(out, a, size);
	refs_put_le64(out + REFS_HDR_CLOCK_OFF, ck->clock + 1);
	refs_put_le64(out + REFS_CKPT_CLOCK_OFF, ck->clock + 1);
	refs_put_le64(out + REFS_WCKPT_ALLOC_CLOCK_OFF,
		      refs_le64(a + REFS_WCKPT_ALLOC_CLOCK_OFF) + 1);
	refs_put_le64(out + REFS_HDR_SELF_LCN_OFF, target_lcn);
	self_off = refs_le32(a + REFS_CKPT_SELF_REF_OFF);
	ret = refs_self_csum_seal(out, size, self_off, ck->ref_size, target_lcn,
				  type);
	if (!ret)
		ret = refs_ckpt_parse(out, v, target_lcn, ck);
out:
	refs_free(ck);
	return ret;
}
