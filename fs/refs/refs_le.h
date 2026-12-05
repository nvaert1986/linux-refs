/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_le.h - little-endian loads and stores on byte pointers.
 *
 * All on-disk integers are little-endian. These helpers read and write them
 * byte by byte, so they work for any alignment and any host byte order.
 * Callers must have checked that the bytes are inside their buffer.
 */
#ifndef REFS_LE_H
#define REFS_LE_H

#include "refs_env.h"

/**
 * refs_le16() - load a little-endian 16-bit value
 * @p: pointer to at least 2 readable bytes
 *
 * Return: the value in host byte order.
 */
static inline u16 refs_le16(const u8 *p)
{
	return (u16)p[0] | (u16)p[1] << 8;
}

/**
 * refs_le32() - load a little-endian 32-bit value
 * @p: pointer to at least 4 readable bytes
 *
 * Return: the value in host byte order.
 */
static inline u32 refs_le32(const u8 *p)
{
	return (u32)p[0] | (u32)p[1] << 8 | (u32)p[2] << 16 | (u32)p[3] << 24;
}

/**
 * refs_le64() - load a little-endian 64-bit value
 * @p: pointer to at least 8 readable bytes
 *
 * Return: the value in host byte order.
 */
static inline u64 refs_le64(const u8 *p)
{
	return (u64)refs_le32(p) | (u64)refs_le32(p + 4) << 32;
}

/**
 * refs_put_le16() - store a 16-bit value little-endian
 * @p: pointer to at least 2 writable bytes
 * @v: the value in host byte order
 */
static inline void refs_put_le16(u8 *p, u16 v)
{
	p[0] = (u8)(v & 0xFF);
	p[1] = (u8)((v >> 8) & 0xFF);
}

/**
 * refs_put_le32() - store a 32-bit value little-endian
 * @p: pointer to at least 4 writable bytes
 * @v: the value in host byte order
 */
static inline void refs_put_le32(u8 *p, u32 v)
{
	refs_put_le16(p, (u16)(v & 0xFFFF));
	refs_put_le16(p + 2, (u16)((v >> 16) & 0xFFFF));
}

/**
 * refs_put_le64() - store a 64-bit value little-endian
 * @p: pointer to at least 8 writable bytes
 * @v: the value in host byte order
 */
static inline void refs_put_le64(u8 *p, u64 v)
{
	refs_put_le32(p, (u32)(v & 0xFFFFFFFFU));
	refs_put_le32(p + 4, (u32)(v >> 32));
}

#endif /* REFS_LE_H */
