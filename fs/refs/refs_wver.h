/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wver.h - the writer's version profile (spec 046 FR-001, FR-042,
 * FR-043): which versions the writer knows, the record form each one
 * writes and whether writing it is switched on. Code that once asked
 * "minor == 4" for a record or namespace rule asks the record form, so
 * 3.3 takes every 3.4 rule without a test of its own.
 *
 * Every per-version table of the writer is asked with the version key
 * (refs_wver_key(), spec 057 FR-001, FR-047), never with the minor version:
 * ReFS 1.1 and 1.2 have the minor versions of 3.1 and 3.2.
 */
#ifndef REFS_WVER_H
#define REFS_WVER_H

#include "refs_format.h"
#include "refs_util.h"
#include "refs_vbr.h"

/*
 * The version keys of ReFS 1.x: this bit and the minor version. A 3.x
 * version's key is its minor version, so all of those are smaller: never
 * order keys, ask the record form or refs_wver_3x_from()
 */
#define REFS_WVER_1X	0x80
#define REFS_WVER_11	(REFS_WVER_1X | REFS_MINOR_V11)
#define REFS_WVER_12	(REFS_WVER_1X | REFS_MINOR_V12)

/**
 * enum refs_recform - the record and namespace form of a version
 * @REFS_RF_NONE: a version the writer does not know
 * @REFS_RF_31: 3.1 and 3.2: 0x110/0x170 records, rows in a leaf page of
 *	their own (F-WR-087, F-WR-127)
 * @REFS_RF_34: 3.3 and 3.4: 0x180/0x190 records of 640 bytes (F-WR-127
 *	"3.3 is the 3.4 form", F-WR-087, F-V32-005)
 * @REFS_RF_37: 3.7
 * @REFS_RF_314: 3.14
 * @REFS_RF_1X: 1.1 and 1.2: 0x110 records of their own layout (F-V1X-017,
 *	F-V1X-018), the attribute keys of 3.4 (F-V1X-046)
 */
enum refs_recform {
	REFS_RF_NONE = 0,
	REFS_RF_31 = 31,
	REFS_RF_34 = 34,
	REFS_RF_37 = 37,
	REFS_RF_314 = 314,
	REFS_RF_1X = 1000,
};

/*
 * Test builds only (never set by a shipped tool or the kernel module): the
 * versions whose readiness switch is off are written anyway (spec 046
 * FR-042; the round trips that decide the switch need them written). No
 * version is off now; the next one that is added starts so.
 */
extern bool refs_wver_test_old;

enum refs_recform refs_wver_recform(unsigned int vkey);
bool refs_wver_known(unsigned int vkey);
bool refs_wver_ready(unsigned int vkey, const char **gaps);
bool refs_wver_old_layout(unsigned int vkey);

/**
 * refs_wver_key() - the version key of a volume
 * @v: its boot sector
 *
 * What every per-version table and function of the writer is asked with:
 * the minor version of a 3.x volume, REFS_WVER_11 or REFS_WVER_12 of a 1.x
 * one. Anything else gets 0, which no table has a row for.
 *
 * Return: the key.
 */
static inline u8 refs_wver_key(const struct refs_vbr *v)
{
	if (v->v1x)
		return v->major == REFS_MAJOR_V1X && v->minor < REFS_WVER_1X ?
		       REFS_WVER_1X | v->minor : 0;
	return v->major == REFS_MAJOR && v->minor < REFS_WVER_1X ? v->minor : 0;
}

/**
 * refs_wver_rf1x() - does a version write the records of ReFS 1.x
 * @vkey: version key (refs_wver_key())
 *
 * Return: true for 1.1 and 1.2.
 */
static inline bool refs_wver_rf1x(unsigned int vkey)
{
	return refs_wver_recform(vkey) == REFS_RF_1X;
}

/**
 * refs_wver_3x_from() - is a version 3.@minor or a later 3.x
 * @vkey: version key (refs_wver_key())
 * @minor: the first minor version
 *
 * Return: true from 3.@minor on; false below it and on 1.x, whose keys are
 * larger than any minor version.
 */
static inline bool refs_wver_3x_from(unsigned int vkey, unsigned int minor)
{
	return vkey < REFS_WVER_1X && vkey >= minor;
}

/**
 * refs_wver_rf34() - does a version write the rows of 3.4
 * @vkey: version key (refs_wver_key())
 *
 * The rows a namespace or data change adds, changes and deletes, their
 * keys and value forms, are 3.4's on 3.1, 3.2 and 3.3 (F-WR-087 "Equal to
 * 3.4 on all three", V); only the record that holds them differs on 3.1
 * and 3.2 (refs_wver_rf31()). 1.1 and 1.2 have the same keys and rows
 * (F-V1X-046) in records of their own (refs_wver_rf1x()).
 *
 * Return: true on 3.1, 3.2, 3.3 and 3.4, and on 1.1 and 1.2.
 */
static inline bool refs_wver_rf34(unsigned int vkey)
{
	enum refs_recform rf = refs_wver_recform(vkey);

	return rf == REFS_RF_34 || rf == REFS_RF_31 || rf == REFS_RF_1X;
}

/**
 * refs_wver_rf31() - does a version keep a record's rows in a leaf page
 * @vkey: version key (refs_wver_key())
 *
 * 3.1 and 3.2: 400-byte 0x110/0x170 records whose embedded root holds
 * page references only, the rows in leaf pages of the holder's table, and
 * the 352-byte 0x120 stream table (F-WR-087 "a page of its own for every
 * file", byte map V; F-WR-127).
 *
 * Return: true on 3.1 and 3.2.
 */
static inline bool refs_wver_rf31(unsigned int vkey)
{
	return refs_wver_recform(vkey) == REFS_RF_31;
}

/**
 * refs_wver_page_units() - how many units the place of a page counts
 * @v: the boot sector
 *
 * A 3.x page is a run of clusters, a 1.x page one 16 KiB block, and its
 * place a block number (F-V1X-004).
 *
 * Return: 1 on 1.x, else the clusters of a page.
 */
static inline u32 refs_wver_page_units(const struct refs_vbr *v)
{
	return v->v1x ? 1 : v->clusters_per_page;
}

/**
 * refs_wver_page_end() - the end of the units pages are placed in
 * @v: the boot sector
 *
 * Return: the blocks of a 1.x volume, else the clusters.
 */
static inline u64 refs_wver_page_end(const struct refs_vbr *v)
{
	return v->v1x ? v->v1x_blocks : v->clusters;
}

/**
 * refs_wver_ckpt_size() - bytes of a checkpoint as it is read and written
 * @v: the boot sector
 *
 * Return: one 16 KiB block on 1.x (F-V1X-009), else one cluster.
 */
static inline u32 refs_wver_ckpt_size(const struct refs_vbr *v)
{
	return v->v1x ? REFS_V1X_BLOCK_SIZE : v->cluster_size;
}

/**
 * refs_wver_rf_built() - does the writer build the records of a version
 * @vkey: version key (refs_wver_key())
 *
 * Return: true for the record forms 31, 34, 37 and 314; false for unknown
 * versions, and for 1.1 and 1.2 until spec 057 builds theirs.
 */
static inline bool refs_wver_rf_built(unsigned int vkey)
{
	enum refs_recform rf = refs_wver_recform(vkey);

	return rf != REFS_RF_NONE && rf != REFS_RF_1X;
}

#endif /* REFS_WVER_H */
