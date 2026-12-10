/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_env.h - the only place where the shared core differs between the
 * kernel and userspace.
 *
 * The core may use: the fixed-width types u8..u64 and s8..s64, bool, size_t,
 * the errno values, likely()/unlikely(), __printf(), __noreturn,
 * noinline_for_stack,
 * check_add_overflow(), check_mul_overflow(),
 * U16_MAX/U32_MAX/U64_MAX, SIZE_MAX, ARRAY_SIZE(), memzero_explicit() and
 * memcpy()/memmove()/memset()/memcmp().
 * Everything else it needs goes through refs_shim.h.
 */
#ifndef REFS_ENV_H
#define REFS_ENV_H

#ifdef __KERNEL__

#include <linux/types.h>
#include <linux/errno.h>
#include <linux/array_size.h>
#include <linux/compiler.h>
#include <linux/limits.h>
#include <linux/overflow.h>
#include <linux/string.h>
#include <linux/sprintf.h>

#else /* userspace */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <errno.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef int8_t s8;
typedef int16_t s16;
typedef int32_t s32;
typedef int64_t s64;

#define U16_MAX UINT16_MAX
#define U32_MAX UINT32_MAX
#define U64_MAX UINT64_MAX

#define likely(x) __builtin_expect(!!(x), 1)
#define unlikely(x) __builtin_expect(!!(x), 0)
#define __printf(a, b) __attribute__((format(printf, a, b)))
#define __noreturn __attribute__((noreturn))
/* a function that holds a big object stays a function of its own */
#define noinline_for_stack __attribute__((noinline))
#define check_add_overflow(a, b, d) __builtin_add_overflow(a, b, d)
#define check_mul_overflow(a, b, d) __builtin_mul_overflow(a, b, d)
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
/* the kernel's wipe that the compiler may not drop (glibc 2.25 and later) */
#define memzero_explicit(p, n) explicit_bzero(p, n)

#endif /* __KERNEL__ */

#endif /* REFS_ENV_H */
