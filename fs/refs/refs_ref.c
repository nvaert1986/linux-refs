// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_ref.c - page references (F-CSUM-001 to F-CSUM-008) and checksum
 * verification: referenced checksums of B+ tree pages (F-CSUM-014) and
 * self checksums of superblock and checkpoint (F-CSUM-013), and the writers
 * of both (spec 030 block B) with the checksum policy of the writer.
 */
#include "refs_crc.h"
#include "refs_le.h"
#include "refs_ref.h"
#include "refs_util.h"

/**
 * refs_pageref_parse() - parse and check a page reference
 * @p: start of the reference
 * @avail: bytes available from @p
 * @ref_size: size of the reference as given by the containing structure
 *	(superblock +0x7C, checkpoint +0x5C, 0x30 in rows; F-CSUM-008)
 * @nlcns: number of clusters of the referenced page (1 to 4), or 0 for
 *	the 0x18-byte reference of ReFS 1.x, whose block number is given in
 *	@ref->lcn[0] (F-V1X-006)
 * @ref: result
 *
 * Accepts checksum type 1 with a 4-byte digest and type 2 with an 8-byte
 * digest, both at digest offset 8 (FR-040); the other types the driver
 * knows (F-CSUM-004) are refused. LCN slots after @nlcns must be zero
 * (F-CSUM-002).
 *
 * Return: 0, -EOPNOTSUPP for another checksum layout, or
 * -REFS_EFSCORRUPTED when the reference does not fit or is inconsistent.
 */
/*
 * ReFS 1.x (spec 016 T002, F-V1X-006, F-V1X-030): 0x18 bytes, block number
 * at +0x00, the checksum type at +0x0A, its offset from +0x08 at +0x0B
 * (8), a u32 length at +0x0C and the checksum at +0x10; the u16 at +0x08 is
 * not used. The same checksum types as on 3.x.
 */
static int pageref_parse_v1x(const u8 *p, size_t avail, size_t ref_size,
			     struct refs_pageref *ref)
{
	u32 dlen;
	u8 type;

	if (ref_size < REFS_V1X_REF_DIGEST_OFF || ref_size > avail)
		return -REFS_EFSCORRUPTED;
	memset(ref->lcn, 0, sizeof(ref->lcn));
	ref->lcn[0] = refs_le64(p + REFS_V1X_REF_BLOCK_OFF);
	type = p[REFS_V1X_REF_CSUM_TYPE_OFF];
	dlen = refs_le32(p + REFS_V1X_REF_DIGEST_LEN_OFF);
	if (p[REFS_V1X_REF_DIGEST_POS_OFF] != REFS_REF_DIGEST_POS)
		return -EOPNOTSUPP;
	if (!(type == REFS_CSUM_CRC32C && dlen == 4) &&
	    !(type == REFS_CSUM_CRC64 && dlen == 8))
		return -EOPNOTSUPP;
	if (!refs_in_bounds(ref_size, REFS_V1X_REF_DIGEST_OFF, dlen))
		return -REFS_EFSCORRUPTED;
	ref->csum_type = type;
	ref->digest_len = dlen;
	ref->digest = dlen == 4 ? refs_le32(p + REFS_V1X_REF_DIGEST_OFF) :
				  refs_le64(p + REFS_V1X_REF_DIGEST_OFF);
	return 0;
}

int refs_pageref_parse(const u8 *p, size_t avail, size_t ref_size,
		       unsigned int nlcns, struct refs_pageref *ref)
{
	unsigned int i;
	u32 dlen;
	u8 type;

	if (!nlcns)		/* a 1.x volume (clusters_per_page 0) */
		return pageref_parse_v1x(p, avail, ref_size, ref);
	if (nlcns < 1 || nlcns > REFS_REF_LCNS ||
	    ref_size < REFS_REF_DIGEST_OFF || ref_size > avail)
		return -REFS_EFSCORRUPTED;

	for (i = 0; i < REFS_REF_LCNS; i++) {
		ref->lcn[i] = refs_le64(p + REFS_REF_LCN_OFF + 8 * i);
		if (i >= nlcns && ref->lcn[i])
			return -REFS_EFSCORRUPTED;
	}

	type = p[REFS_REF_CSUM_TYPE_OFF];
	dlen = refs_le32(p + REFS_REF_DIGEST_LEN_OFF);
	if (p[REFS_REF_DIGEST_POS_OFF] != REFS_REF_DIGEST_POS)
		return -EOPNOTSUPP;
	if (!(type == REFS_CSUM_CRC32C && dlen == 4) &&
	    !(type == REFS_CSUM_CRC64 && dlen == 8))
		return -EOPNOTSUPP;
	if (!refs_in_bounds(ref_size, REFS_REF_DIGEST_OFF, dlen))
		return -REFS_EFSCORRUPTED;

	ref->csum_type = type;
	ref->digest_len = dlen;
	ref->digest = dlen == 4 ? refs_le32(p + REFS_REF_DIGEST_OFF) :
				  refs_le64(p + REFS_REF_DIGEST_OFF);
	return 0;
}

/* A checksum computed in pieces, of the type a reference names. */
struct refs_csum {
	u8 type;
	u64 reg;
};

static void csum_start(struct refs_csum *c, u8 type)
{
	c->type = type;
	c->reg = type == REFS_CSUM_CRC32C ? (u64)~0U : ~0ULL;
}

static void csum_add(struct refs_csum *c, const void *p, size_t len)
{
	if (c->type == REFS_CSUM_CRC32C)
		c->reg = refs_crc32c_update((u32)c->reg, p, len);
	else
		c->reg = refs_crc64_update(c->reg, p, len);
}

static void csum_add_zeros(struct refs_csum *c, size_t len)
{
	static const u8 zeros[64];

	while (len) {
		size_t n = len < sizeof(zeros) ? len : sizeof(zeros);

		csum_add(c, zeros, n);
		len -= n;
	}
}

static u64 csum_end(const struct refs_csum *c)
{
	return c->type == REFS_CSUM_CRC32C ? (u32)~c->reg : ~c->reg;
}

/**
 * refs_pageref_verify() - check a page against its reference's checksum
 * @ref: the parsed reference
 * @data: the whole page as read from disk
 * @len: page length
 *
 * The checksum covers the whole page as it is on disk (F-CSUM-014).
 *
 * Return: 0 or -REFS_EFSBADCRC.
 */
int refs_pageref_verify(const struct refs_pageref *ref, const void *data,
			size_t len)
{
	struct refs_csum c;

	csum_start(&c, ref->csum_type);
	csum_add(&c, data, len);
	return refs_csum_ok(csum_end(&c) == ref->digest) ? 0 : -REFS_EFSBADCRC;
}

/**
 * refs_self_csum_verify() - check the self checksum of a block
 * @block: superblock or checkpoint, one cluster
 * @len: cluster size
 * @ref_off: offset of the block's own page reference
 * @ref_len: length of that reference
 * @ref: the reference parsed from the block
 *
 * The checksum is computed over the whole block with the self reference set
 * to zero (F-CSUM-013); the block itself is not changed.
 *
 * Return: 0, -REFS_EFSCORRUPTED when the reference lies outside the block,
 * or -REFS_EFSBADCRC.
 */
int refs_self_csum_verify(const u8 *block, size_t len, u32 ref_off,
			  u32 ref_len, const struct refs_pageref *ref)
{
	struct refs_csum c;

	if (!refs_in_bounds(len, ref_off, ref_len))
		return -REFS_EFSCORRUPTED;
	csum_start(&c, ref->csum_type);
	csum_add(&c, block, ref_off);
	csum_add_zeros(&c, ref_len);
	csum_add(&c, block + ref_off + ref_len, len - ref_off - ref_len);
	return refs_csum_ok(csum_end(&c) == ref->digest) ? 0 : -REFS_EFSBADCRC;
}

/**
 * refs_wr_page_csum_type() - checksum type of a B+ tree page reference
 *
 * B+ tree pages are always CRC-64, at both cluster sizes and on every
 * version (F-CSUM-012, F-CSUM-014); never a choice of the caller.
 *
 * Return: REFS_CSUM_CRC64.
 */
u8 refs_wr_page_csum_type(void)
{
	return REFS_CSUM_CRC64;
}

/**
 * refs_wr_self_csum_type() - checksum type of a superblock or checkpoint
 * @cluster_size: bytes per cluster of the volume
 *
 * The self checksum is CRC-32C at 4 KiB clusters and CRC-64 at 64 KiB
 * clusters, not by version (F-CSUM-011, F-CSUM-013). Other cluster sizes
 * have no fact and are refused.
 *
 * Return: REFS_CSUM_CRC32C or REFS_CSUM_CRC64, or -EINVAL.
 */
int refs_wr_self_csum_type(u32 cluster_size)
{
	if (cluster_size == 4096)
		return REFS_CSUM_CRC32C;
	if (cluster_size == 65536)
		return REFS_CSUM_CRC64;
	return -EINVAL;
}

/**
 * refs_wr_csum_check() - is a checksum type one the writer produces
 * @type: type byte of a reference (F-CSUM-004)
 *
 * Only CRC-32C and CRC-64 are written. SHA-256 (type 4, F-CSUM-004) and
 * the driver-only types are refused (F-WR-072); the code never writes a
 * checksum it has no verified layout for.
 *
 * Return: 0, or -EOPNOTSUPP.
 */
int refs_wr_csum_check(u8 type)
{
	if (type == REFS_CSUM_CRC32C || type == REFS_CSUM_CRC64)
		return 0;
	return -EOPNOTSUPP;
}

/**
 * refs_wr_vbr_csum_check() - refuse volumes with another metadata checksum
 * @v: geometry of the volume
 *
 * The metadata checksum type of the volume (VBR +0x2A, F-VBR-012) must be
 * CRC-64; a SHA-256 volume (type 4) is refused, as is any other value.
 *
 * Return: 0, or -EOPNOTSUPP.
 */
int refs_wr_vbr_csum_check(const struct refs_vbr *v)
{
	if (!v)
		return -EINVAL;
	if (v->csum_type != REFS_CSUM_CRC64)
		return -EOPNOTSUPP;
	return 0;
}

/**
 * refs_wr_ckpt_ref_size() - size of the root references of a checkpoint
 * @vkey: version key (refs_wver_key())
 * @digest_len: digest length of the volume's metadata checksum
 *
 * 0x68 on 3.1 to 3.4 and 3.7, 0x30 on 3.14 (F-CSUM-008), the metadata
 * checksum being CRC-64 (digest 8). Only these observed sizes are accepted,
 * not the 3.14 rule for other digest lengths (D, so refused); the size
 * does not depend on the type of the self checksum. A reader takes the size
 * from the structure; this is the size a writer produces.
 *
 * Return: 0x68 or 0x30, or -EOPNOTSUPP for any other version or
 * digest length.
 */
int refs_wr_ckpt_ref_size(u8 vkey, u32 digest_len)
{
	if (digest_len != 8)
		return -EOPNOTSUPP;
	/* 3.1 to 3.3: F-V31-002, F-V32-004 */
	if ((vkey >= 1 && vkey <= 4) || vkey == 7)
		return REFS_REF_SIZE_LARGE;
	if (vkey == 14)
		return REFS_REF_SIZE_SMALL;
	return -EOPNOTSUPP;
}

static u32 pageref_digest_len(u8 type)
{
	return type == REFS_CSUM_CRC32C ? 4 : 8;
}

/**
 * refs_pageref_build() - make the reference of a page from its bytes
 * @ref: result
 * @type: REFS_CSUM_CRC32C or REFS_CSUM_CRC64
 * @lcns: the clusters that hold the page, in order (F-CSUM-002)
 * @n: how many, 1 to 4; the other slots of @ref stay zero
 * @data: the whole page exactly as it will be written
 * @len: page length
 *
 * The checksum covers the whole page as it is on disk (F-CSUM-014); the
 * inverse of refs_pageref_parse() and refs_pageref_verify().
 *
 * Return: 0, -EINVAL for a missing argument, a zero length or a cluster
 * count outside 1 to 4, or -EOPNOTSUPP for a type other than CRC-32C or
 * CRC-64.
 */
int refs_pageref_build(struct refs_pageref *ref, u8 type, const u64 *lcns,
		       unsigned int n, const void *data, size_t len)
{
	struct refs_csum c;
	unsigned int i;
	int ret;

	if (!ref || !lcns || !data || !len || n < 1 || n > REFS_REF_LCNS)
		return -EINVAL;
	ret = refs_wr_csum_check(type);
	if (ret)
		return ret;
	memset(ref, 0, sizeof(*ref));
	for (i = 0; i < n; i++)
		ref->lcn[i] = lcns[i];
	csum_start(&c, type);
	csum_add(&c, data, len);
	ref->csum_type = type;
	ref->digest_len = pageref_digest_len(type);
	ref->digest = csum_end(&c);
	return 0;
}

/**
 * refs_pageref_put() - write a reference in its on-disk form
 * @p: where the reference goes, @ref_size writable bytes
 * @ref_size: size of the reference as the containing structure has it
 *	(0x68 or 0x30 in a checkpoint, 0x30 in a row; F-CSUM-008)
 * @ref: the reference
 *
 * The whole @ref_size bytes are written; the digest area after the digest
 * is zero padded and the checksum flags are 0 (F-CSUM-003). The inverse of
 * refs_pageref_parse().
 *
 * Return: 0, -EINVAL for a missing argument, a type and digest length that
 * do not match (F-CSUM-006) or a size too small for the digest, or
 * -EOPNOTSUPP for a type other than CRC-32C or CRC-64.
 */
int refs_pageref_put(u8 *p, u32 ref_size, const struct refs_pageref *ref)
{
	unsigned int i;
	int ret;

	if (!p || !ref)
		return -EINVAL;
	ret = refs_wr_csum_check(ref->csum_type);
	if (ret)
		return ret;
	if (ref->digest_len != pageref_digest_len(ref->csum_type) ||
	    ref_size < (u32)REFS_REF_DIGEST_OFF + ref->digest_len)
		return -EINVAL;
	if (ref->digest_len == 4 && (ref->digest >> 32))
		return -EINVAL;
	memset(p, 0, ref_size);
	for (i = 0; i < REFS_REF_LCNS; i++)
		refs_put_le64(p + REFS_REF_LCN_OFF + 8 * i, ref->lcn[i]);
	p[REFS_REF_CSUM_TYPE_OFF] = ref->csum_type;
	p[REFS_REF_DIGEST_POS_OFF] = REFS_REF_DIGEST_POS;
	refs_put_le32(p + REFS_REF_DIGEST_LEN_OFF, ref->digest_len);
	if (ref->digest_len == 4)
		refs_put_le32(p + REFS_REF_DIGEST_OFF, (u32)ref->digest);
	else
		refs_put_le64(p + REFS_REF_DIGEST_OFF, ref->digest);
	return 0;
}

/**
 * refs_pageref_put_v1x() - write a reference in the form of ReFS 1.x
 * @p: where the reference goes, REFS_V1X_REF_SIZE writable bytes
 * @ref: the reference: one block number and a CRC-64
 *
 * Block number, u16 0, type 2, digest offset 8, u32 length 8, checksum
 * (F-V1X-006). The inverse of refs_pageref_parse() with no cluster count.
 *
 * Return: 0, or -EINVAL for a missing argument, a reference to more than one
 * block or another checksum.
 */
int refs_pageref_put_v1x(u8 *p, const struct refs_pageref *ref)
{
	if (!p || !ref || ref->lcn[1] || ref->lcn[2] || ref->lcn[3] ||
	    ref->csum_type != REFS_CSUM_CRC64 || ref->digest_len != 8)
		return -EINVAL;
	memset(p, 0, REFS_V1X_REF_SIZE);
	refs_put_le64(p + REFS_V1X_REF_BLOCK_OFF, ref->lcn[0]);
	p[REFS_V1X_REF_CSUM_TYPE_OFF] = ref->csum_type;
	p[REFS_V1X_REF_DIGEST_POS_OFF] = REFS_REF_DIGEST_POS;
	refs_put_le32(p + REFS_V1X_REF_DIGEST_LEN_OFF, ref->digest_len);
	refs_put_le64(p + REFS_V1X_REF_DIGEST_OFF, ref->digest);
	return 0;
}

/**
 * refs_self_csum_seal() - write the self reference of a block
 * @block: superblock or checkpoint, one cluster, changed in place
 * @len: cluster size
 * @ref_off: offset of the block's own page reference (from the block's own
 *	field, which the caller has already set)
 * @ref_len: length of that reference
 * @lcn: real LCN where the block goes
 * @type: REFS_CSUM_CRC32C or REFS_CSUM_CRC64, as refs_wr_self_csum_type()
 *	gives for the cluster size
 *
 * Zeroes the reference area, computes the checksum over the whole block
 * with that area zero and writes the reference with the digest (F-CSUM-013).
 * It must be the last change to the block. The inverse of
 * refs_self_csum_verify().
 *
 * Return: 0, -EINVAL for a missing block or a reference that is too small
 * for the digest, -REFS_EFSCORRUPTED for a reference outside the block, or
 * -EOPNOTSUPP for a type other than CRC-32C or CRC-64.
 */
int refs_self_csum_seal(u8 *block, size_t len, u32 ref_off, u32 ref_len,
			u64 lcn, u8 type)
{
	struct refs_pageref ref;
	struct refs_csum c;
	int ret;

	if (!block)
		return -EINVAL;
	ret = refs_wr_csum_check(type);
	if (ret)
		return ret;
	if (!refs_in_bounds(len, ref_off, ref_len))
		return -REFS_EFSCORRUPTED;
	if (ref_len < REFS_REF_DIGEST_OFF + pageref_digest_len(type))
		return -EINVAL;
	memset(block + ref_off, 0, ref_len);
	csum_start(&c, type);
	csum_add(&c, block, len);
	memset(&ref, 0, sizeof(ref));
	ref.lcn[0] = lcn;
	ref.csum_type = type;
	ref.digest_len = pageref_digest_len(type);
	ref.digest = csum_end(&c);
	return refs_pageref_put(block + ref_off, ref_len, &ref);
}
