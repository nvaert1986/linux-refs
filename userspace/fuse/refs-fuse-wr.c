// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs-fuse-wr.c - refs-fuse's side of the writer session (spec 037); the
 * session is the core's refs_wsess.
 */
#include <time.h>

#include "refs-fuse-wr.h"

#define FILETIME_UNIX	116444736000000000ULL

/* The current time as a FILETIME */
u64 fwr_now(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_REALTIME, &ts);
	return (u64)ts.tv_sec * 10000000ULL + (u64)ts.tv_nsec / 100 +
	       FILETIME_UNIX;
}
