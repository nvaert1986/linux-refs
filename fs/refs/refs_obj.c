// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_obj.c - object table rows and lookups (spec 003 FR-070, FR-071).
 * The object's root reference is found through the value's offset fields,
 * never at a fixed position (F-OBJ-012).
 */
#include "refs_le.h"
#include "refs_obj.h"
#include "refs_util.h"

static int obj_bad(const char *what)
{
	refs_err_ratelimited("object table: %s", what);
	return -REFS_EFSCORRUPTED;
}

/**
 * refs_obj_parse() - parse an object table row
 * @row: a leaf row of the object table
 * @nlcns: clusters per B+ tree page; 0 on ReFS 1.x
 * @o: result
 *
 * Key: high u64 zero, object ID (F-OBJ-002). Value: record format 2
 * (F-OBJ-003); position offset A (F-OBJ-005) must be 0x18, the only
 * verified value; the root reference at value + 8 + A (F-OBJ-010); the
 * payload, when present, inside the value (F-OBJ-007, F-OBJ-008).
 *
 * Return: 0, -EOPNOTSUPP or -REFS_EFSCORRUPTED.
 */
int refs_obj_parse(const struct refs_row *row, unsigned int nlcns,
		   struct refs_object *o)
{
	const u8 *v = row->val;
	u32 a, pl_off, pl_len, ref_off;

	if (row->key_len != REFS_OBJ_KEY_LEN ||
	    refs_le64(row->key + REFS_OBJ_KEY_HI_OFF))
		return obj_bad("row key");
	o->id = refs_le64(row->key + REFS_OBJ_KEY_ID_OFF);
	/*
	 * 1.x (@nlcns 0, spec 016 T004): the 0x18-byte reference starts the
	 * value, 24 bytes on 1.1 and 48 on 1.2; the rest (a payload only
	 * self-healing uses) is ignored (F-V1X-013, F-V1X-025 (c), F-V1X-035)
	 */
	if (!nlcns) {
		if (row->val_len < REFS_V1X_REF_SIZE ||
		    refs_pageref_parse(v, row->val_len, REFS_V1X_REF_SIZE, 0,
				       &o->root))
			return obj_bad("root reference");
		return 0;
	}
	if (row->val_len < REFS_OBJ_PAYLOAD_LEN + 4)
		return obj_bad("value too short");
	if (refs_le32(v + REFS_OBJ_FORMAT_OFF) != REFS_OBJ_FORMAT ||
	    refs_le32(v + REFS_OBJ_POS_A_OFF) != REFS_OBJ_POS_A) {
		refs_err_ratelimited("object %llu: record layout not supported",
				     (unsigned long long)o->id);
		return -EOPNOTSUPP;
	}
	a = refs_le32(v + REFS_OBJ_POS_A_OFF);
	ref_off = REFS_OBJ_ROOT_FROM_A + a;
	if (!refs_in_bounds(row->val_len, ref_off, REFS_REF_ROW_SIZE))
		return obj_bad("root reference outside the value");
	pl_off = refs_le32(v + REFS_OBJ_PAYLOAD_OFF);
	pl_len = refs_le32(v + REFS_OBJ_PAYLOAD_LEN);
	if (pl_len && !refs_in_bounds(row->val_len, pl_off, pl_len))
		return obj_bad("payload outside the value");
	if (refs_pageref_parse(v + ref_off, row->val_len - ref_off,
			       REFS_REF_ROW_SIZE, nlcns, &o->root))
		return obj_bad("root reference");
	return 0;
}

/**
 * refs_pc_parse() - parse a parent-child table row
 * @row: a leaf row of table 0x03 (root 4)
 * @pc: result
 *
 * Key and value are the same 32 bytes: u64 0, parent ID, u64 0, child ID
 * (F-WR-025). A row whose key and value differ or whose zero words are not
 * zero is refused.
 *
 * Return: 0 or -REFS_EFSCORRUPTED.
 */
int refs_pc_parse(const struct refs_row *row, struct refs_pc *pc)
{
	if (row->key_len != REFS_PC_KEY_LEN || row->val_len != REFS_PC_KEY_LEN ||
	    memcmp(row->key, row->val, REFS_PC_KEY_LEN) ||
	    refs_le64(row->key) || refs_le64(row->key + 0x10))
		return obj_bad("parent-child row");
	pc->parent = refs_le64(row->key + REFS_PC_PARENT_OFF);
	pc->child = refs_le64(row->key + REFS_PC_CHILD_OFF);
	return 0;
}

/**
 * refs_cmp_pc_key() - compare parent-child keys as four little-endian u64,
 *	the first word first (F-WR-025; the order matches the images' rows)
 * @ctx: not used
 * @a: first key
 * @alen: its length (must be 32)
 * @b: second key
 * @blen: its length (must be 32)
 * @res: result
 *
 * Return: 0 or -REFS_EFSCORRUPTED.
 */
int refs_cmp_pc_key(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		    u16 blen, int *res)
{
	int i;

	if (alen != REFS_PC_KEY_LEN || blen != REFS_PC_KEY_LEN)
		return -REFS_EFSCORRUPTED;
	for (i = 0; i < 4; i++) {
		u64 x = refs_le64(a + 8 * i), y = refs_le64(b + 8 * i);

		if (x != y) {
			*res = x < y ? -1 : 1;
			return 0;
		}
	}
	*res = 0;
	return 0;
}

struct obj_ctx {
	refs_obj_fn fn;
	void *ctx;
	unsigned int nlcns;
	struct refs_object *out;
};

static int obj_row(void *ctx, const struct refs_row *row)
{
	struct obj_ctx *oc = ctx;
	struct refs_object o;
	int ret;

	ret = refs_obj_parse(row, oc->nlcns, &o);
	if (ret)
		return ret;
	if (oc->out) {
		*oc->out = o;
		return REFS_ITER_STOP;
	}
	return oc->fn(oc->ctx, &o);
}

/**
 * refs_obj_lookup() - find an object by ID
 * @vol: the volume
 * @id: object ID
 * @o: result
 *
 * Return: 0, -ENOENT, or a negative errno.
 */
int refs_obj_lookup(struct refs_volume *vol, u64 id, struct refs_object *o)
{
	struct obj_ctx oc = { .nlcns = vol->vbr.clusters_per_page, .out = o };
	u8 key[REFS_OBJ_KEY_LEN];
	int i;

	for (i = 0; i < 8; i++) {
		key[REFS_OBJ_KEY_HI_OFF + i] = 0;
		key[REFS_OBJ_KEY_ID_OFF + i] = (u8)(id >> (8 * i));
	}
	return refs_pair_lookup(&vol->objtab, key, sizeof(key), obj_row, &oc);
}

/**
 * refs_obj_iter() - deliver every object in ID order
 * @vol: the volume
 * @fn: called per object; returns 0, REFS_ITER_STOP or a negative errno
 * @ctx: passed to @fn
 *
 * Return: 0, @fn's negative return, or a negative errno.
 */
int refs_obj_iter(struct refs_volume *vol, refs_obj_fn fn, void *ctx)
{
	struct obj_ctx oc = { fn, ctx, vol->vbr.clusters_per_page, NULL };

	return refs_pair_iter(&vol->objtab, obj_row, &oc, NULL);
}

/**
 * refs_obj_schema() - schema ID of an object's table (F-BTREE-020)
 * @vol: the volume
 * @o: the object
 * @schema: result
 *
 * Reads the root page of the object's tree, whose pages carry the object
 * ID as table ID (F-BTREE-008) and virtual LCNs (F-CONT-012).
 *
 * Return: 0 or a negative errno.
 */
int refs_obj_schema(struct refs_volume *vol, const struct refs_object *o,
		    u32 *schema)
{
	struct refs_page *pg;
	int ret;

	ret = refs_page_read(&vol->pc, &vol->cmap, &o->root, o->id, REFS_PAGE_ROOT, &pg);
	if (ret)
		return ret;
	*schema = pg->schema;
	refs_page_put(pg);
	return 0;
}
