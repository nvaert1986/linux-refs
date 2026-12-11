// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_ref.c - page references (F-CSUM-001 to F-CSUM-008) and checksum
 * verification: referenced checksums of B+ tree pages (F-CSUM-014) and
 * self checksums of superblock and checkpoint (F-CSUM-013).
 */
#include "refs_crc.h"
#include "refs_le.h"
#include "refs_ref.h"
#include "refs_util.h"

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
