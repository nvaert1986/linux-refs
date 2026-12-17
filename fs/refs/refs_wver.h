/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wver.h - the writer's version profile (spec 046 FR-001, FR-042,
 * FR-043): which versions the writer knows, the record form each one
 * writes and whether writing it is switched on. Code that once asked
 * "minor == 4" for a record or namespace rule asks the record form, so
 * 3.3 takes every 3.4 rule without a test of its own.
 */
#ifndef REFS_WVER_H
#define REFS_WVER_H

#include "refs_util.h"

/**
 * enum refs_recform - the record and namespace form of a version
 * @REFS_RF_NONE: a version the writer does not know
 * @REFS_RF_31: 3.1 and 3.2: 0x110/0x170 records, rows in a leaf page of
 *	their own (F-WR-087, F-WR-127)
 * @REFS_RF_34: 3.3 and 3.4: 0x180/0x190 records of 640 bytes (F-WR-127
 *	"3.3 is the 3.4 form", F-WR-087, F-V32-005)
 * @REFS_RF_37: 3.7
 * @REFS_RF_314: 3.14
 */
enum refs_recform {
	REFS_RF_NONE = 0,
	REFS_RF_31 = 31,
	REFS_RF_34 = 34,
	REFS_RF_37 = 37,
	REFS_RF_314 = 314,
};

/*
 * Test builds only (never set by a shipped tool or the kernel module): the
 * versions whose readiness switch is off are written anyway (spec 046
 * FR-042; the round trips that decide the switch need them written)
 */
extern bool refs_wver_test_old;

enum refs_recform refs_wver_recform(unsigned int minor);
bool refs_wver_known(unsigned int minor);
bool refs_wver_ready(unsigned int minor, const char **gaps);
bool refs_wver_old_layout(unsigned int minor);

/**
 * refs_wver_rf34() - does a version write the rows of 3.4
 * @minor: minor version
 *
 * The rows a namespace or data change adds, changes and deletes, their
 * keys and value forms, are 3.4's on 3.1, 3.2 and 3.3 (F-WR-087 "Equal to
 * 3.4 on all three", V); only the record that holds them differs on 3.1
 * and 3.2 (refs_wver_rf31()).
 *
 * Return: true on 3.1, 3.2, 3.3 and 3.4.
 */
static inline bool refs_wver_rf34(unsigned int minor)
{
	enum refs_recform rf = refs_wver_recform(minor);

	return rf == REFS_RF_34 || rf == REFS_RF_31;
}

/**
 * refs_wver_rf31() - does a version keep a record's rows in a leaf page
 * @minor: minor version
 *
 * 3.1 and 3.2: 400-byte 0x110/0x170 records whose embedded root holds
 * page references only, the rows in leaf pages of the holder's table, and
 * the 352-byte 0x120 stream table (F-WR-087 "a page of its own for every
 * file", byte map V; F-WR-127).
 *
 * Return: true on 3.1 and 3.2.
 */
static inline bool refs_wver_rf31(unsigned int minor)
{
	return refs_wver_recform(minor) == REFS_RF_31;
}

/**
 * refs_wver_rf_built() - does the writer build the records of a version
 * @minor: minor version
 *
 * Return: true for the record forms 31, 34, 37 and 314; false for unknown
 * versions.
 */
static inline bool refs_wver_rf_built(unsigned int minor)
{
	return refs_wver_recform(minor) != REFS_RF_NONE;
}

#endif /* REFS_WVER_H */
