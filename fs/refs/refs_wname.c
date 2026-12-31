// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wname.c - names of the namespace writer (spec 034 part B, T006 to
 * T008): UTF-8 from Linux to the UTF-16LE of a name row, the names Win32
 * cannot open (FR-010, owner 2026-12-06), and name equality through the
 * reader's upcase rules.
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library.
 *
 * Facts followed, V: names are 1 to 255 UTF-16 code units (F-NS-038);
 * equality of names is by the upcase table of the volume (F-NS-023,
 * F-NS-027, F-NS-041), and by raw units in a 3.14 directory with
 * case-sensitivity (+0x24 bit 0x2, F-NS-024, F-NS-028).
 *
 * Owner rules (2026-12-06, plan-2.x "Names Win32 cannot open"): create and
 * rename refuse with -EINVAL a trailing dot or space, the device names CON,
 * PRN, AUX, NUL, COM1 to COM9 and LPT1 to LPT9 with or without an
 * extension, in any case, and the characters \ / : * ? " < > | and control
 * characters (below 0x20).
 *
 * Writer choices: invalid UTF-8 (overlong forms, surrogate code points,
 * values above U+10FFFF, cut sequences) is refused; the device names are
 * compared in ASCII case folding, which is what "in any case" means for
 * these ASCII names.
 */
#include "refs_le.h"
#include "refs_upcase.h"
#include "refs_util.h"
#include "refs_wname.h"

/**
 * refs_wname_from_utf8() - a Linux name as the UTF-16LE of a name row
 * @s: the UTF-8 bytes
 * @len: their number
 * @out: gets the UTF-16LE units (REFS_WNAME_MAX units of room)
 * @units: set to the number of units
 *
 * Code points above U+FFFF become surrogate pairs.
 *
 * Return: 0, -EINVAL for an empty name or invalid UTF-8, -ENAMETOOLONG
 * beyond 255 units (F-NS-038).
 */
int refs_wname_from_utf8(const u8 *s, u32 len, u8 *out, u16 *units)
{
	u32 i = 0, n = 0;

	if (!s || !len || !out || !units)
		return -EINVAL;
	while (i < len) {
		u32 c = s[i], need, k, min;

		if (c < 0x80) {
			need = 0;
			min = 0;
		} else if ((c & 0xE0) == 0xC0) {
			need = 1;
			c &= 0x1F;
			min = 0x80;
		} else if ((c & 0xF0) == 0xE0) {
			need = 2;
			c &= 0x0F;
			min = 0x800;
		} else if ((c & 0xF8) == 0xF0) {
			need = 3;
			c &= 0x07;
			min = 0x10000;
		} else {
			return -EINVAL;
		}
		if (need >= len - i)
			return -EINVAL;
		for (k = 1; k <= need; k++) {
			if ((s[i + k] & 0xC0) != 0x80)
				return -EINVAL;
			c = c << 6 | (s[i + k] & 0x3F);
		}
		if (c < min || c > 0x10FFFF || (c >= 0xD800 && c <= 0xDFFF))
			return -EINVAL;
		i += need + 1;
		if (c >= 0x10000) {
			if (n + 2 > REFS_WNAME_MAX)
				return -ENAMETOOLONG;
			c -= 0x10000;
			refs_put_le16(out + 2 * n++, 0xD800 | (c >> 10));
			refs_put_le16(out + 2 * n++, 0xDC00 | (c & 0x3FF));
		} else {
			if (n + 1 > REFS_WNAME_MAX)
				return -ENAMETOOLONG;
			refs_put_le16(out + 2 * n++, c);
		}
	}
	*units = n;
	return 0;
}

static u16 up_ascii(u16 c)
{
	return c >= 'a' && c <= 'z' ? c - 0x20 : c;
}

/* Is units [0, n) one of the device names (owner rule FR-010) */
static bool device_name(const u8 *name, u16 n)
{
	static const char *const dev3[] = { "CON", "PRN", "AUX", "NUL" };
	char b[5];
	u16 i;

	if (n < 3 || n > 4)
		return false;
	for (i = 0; i < n; i++) {
		u16 c = up_ascii(refs_le16(name + 2 * i));

		if (c > 0x7F)
			return false;
		b[i] = (char)c;
	}
	b[n] = 0;
	if (n == 3) {
		for (i = 0; i < ARRAY_SIZE(dev3); i++)
			if (!strcmp(b, dev3[i]))
				return true;
		return false;
	}
	return (!strncmp(b, "COM", 3) || !strncmp(b, "LPT", 3)) &&
	       b[3] >= '1' && b[3] <= '9';
}

/**
 * refs_wname_check() - may a new name be created (FR-010, owner 2026-12-06)
 * @name: UTF-16LE units
 * @units: their number
 *
 * Applied to new names only (create, mkdir, link, rename target); an
 * existing name of any form can still be removed or renamed away.
 *
 * Return: 0, -EINVAL for a refused name, -ENAMETOOLONG beyond 255 units.
 */
int refs_wname_check(const u8 *name, u16 units)
{
	static const char bad[] = "\\/:*?\"<>|";
	u16 i, last, stem;

	if (!name || !units)
		return -EINVAL;
	if (units > REFS_WNAME_MAX)
		return -ENAMETOOLONG;
	for (i = 0; i < units; i++) {
		u16 c = refs_le16(name + 2 * i);

		if (c < 0x20 || (c < 0x80 && strchr(bad, c)))
			return -EINVAL;
	}
	last = refs_le16(name + 2 * (units - 1));
	if (last == '.' || last == ' ')
		return -EINVAL;
	/* the device names with or without an extension */
	for (stem = 0; stem < units && refs_le16(name + 2 * stem) != '.'; stem++)
		;
	return device_name(name, stem) ? -EINVAL : 0;
}

/**
 * refs_wname_equal() - are two names the same name in a directory
 * @upcase: the volume's upcase table (F-NS-023)
 * @a: first name, UTF-16LE
 * @alen: its length in units
 * @b: second name
 * @blen: its length in units
 * @case_sensitive: a 3.14 directory with +0x24 bit 0x2 (F-NS-024)
 *
 * The reader's comparison: equal length and units after upcasing, or the
 * raw units in a case-sensitive directory (F-NS-027, F-NS-028).
 *
 * Return: true when equal.
 */
bool refs_wname_equal(const u16 *upcase, const u8 *a, u16 alen, const u8 *b,
		      u16 blen, bool case_sensitive)
{
	if (case_sensitive || !upcase)
		return refs_name_eq_exact(a, alen, b, blen);
	return refs_name_eq_nocase(upcase, a, alen, b, blen);
}

/*
 * The lower-case members of the 113 case pairs that the upcase table of a 1.x
 * volume maps to the upper-case member and that of 3.x to this one (F-V1X-042),
 * as read from the volumes of both
 */
static const u16 lower_pair[][2] = {
	{ 0x00FF, 0x00FF }, { 0x0180, 0x0180 }, { 0x0195, 0x0195 },
	{ 0x019A, 0x019A }, { 0x019E, 0x019E }, { 0x01BF, 0x01BF },
	{ 0x0250, 0x0251 }, { 0x026B, 0x026B }, { 0x0271, 0x0271 },
	{ 0x027D, 0x027D }, { 0x037B, 0x037D }, { 0x03F2, 0x03F2 },
	{ 0x1D79, 0x1D79 }, { 0x1D7D, 0x1D7D }, { 0x1F00, 0x1F07 },
	{ 0x1F10, 0x1F15 }, { 0x1F20, 0x1F27 }, { 0x1F30, 0x1F37 },
	{ 0x1F40, 0x1F45 }, { 0x1F51, 0x1F51 }, { 0x1F53, 0x1F53 },
	{ 0x1F55, 0x1F55 }, { 0x1F57, 0x1F57 }, { 0x1F60, 0x1F67 },
	{ 0x1F70, 0x1F7D }, { 0x1F80, 0x1F87 }, { 0x1F90, 0x1F97 },
	{ 0x1FA0, 0x1FA7 }, { 0x1FB0, 0x1FB1 }, { 0x1FB3, 0x1FB3 },
	{ 0x1FC3, 0x1FC3 }, { 0x1FD0, 0x1FD1 }, { 0x1FE0, 0x1FE1 },
	{ 0x1FE5, 0x1FE5 }, { 0x1FF3, 0x1FF3 },
};

/**
 * refs_wname_lower_pair() - has a name a lower-case member of such a pair
 * @name: UTF-16LE units
 * @units: their number
 *
 * Server 2012 R2 lists but does not open many of these names (F-V1X-057 (d)).
 *
 * Return: true when it has one.
 */
bool refs_wname_lower_pair(const u8 *name, u16 units)
{
	u32 i, k;

	for (i = 0; i < units; i++) {
		u16 c = refs_le16(name + 2 * i);

		for (k = 0; k < ARRAY_SIZE(lower_pair) && c >= lower_pair[k][0]; k++)
			if (c <= lower_pair[k][1])
				return true;
	}
	return false;
}
