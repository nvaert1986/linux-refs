/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wname.h - names of the namespace writer (spec 034 part B).
 */
#ifndef REFS_WNAME_H
#define REFS_WNAME_H

#include "refs_env.h"

/* The longest name in UTF-16 code units (F-NS-038) */
#define REFS_WNAME_MAX		255

int refs_wname_from_utf8(const u8 *s, u32 len, u8 *out, u16 *units);
int refs_wname_check(const u8 *name, u16 units);
bool refs_wname_lower_pair(const u8 *name, u16 units);
bool refs_wname_equal(const u16 *upcase, const u8 *a, u16 alen, const u8 *b,
		      u16 blen, bool case_sensitive);

#endif /* REFS_WNAME_H */
