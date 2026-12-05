/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_obj.h - the object table (docs/format/objects.md, spec 003 FR-070,
 * FR-071).
 */
#ifndef REFS_OBJ_H
#define REFS_OBJ_H

#include "refs_volume.h"

/**
 * struct refs_object - an object with its own B+ tree (F-OBJ-001)
 * @id: object ID (F-OBJ-002); also the table ID of its pages (F-BTREE-008)
 * @root: reference to the root page of its tree (F-OBJ-010)
 */
struct refs_object {
	u64 id;
	struct refs_pageref root;
};

/**
 * struct refs_pc - a parent-child table row (F-WR-025)
 * @parent: object ID of the parent directory
 * @child: object ID of the child directory
 */
struct refs_pc {
	u64 parent;
	u64 child;
};

typedef int (*refs_obj_fn)(void *ctx, const struct refs_object *o);

int refs_obj_parse(const struct refs_row *row, unsigned int nlcns,
		   struct refs_object *o);
int refs_pc_parse(const struct refs_row *row, struct refs_pc *pc);
int refs_cmp_pc_key(const void *ctx, const u8 *a, u16 alen, const u8 *b,
		    u16 blen, int *res);
int refs_obj_lookup(struct refs_volume *vol, u64 id, struct refs_object *o);
int refs_obj_iter(struct refs_volume *vol, refs_obj_fn fn, void *ctx);
int refs_obj_schema(struct refs_volume *vol, const struct refs_object *o,
		    u32 *schema);

#endif /* REFS_OBJ_H */
