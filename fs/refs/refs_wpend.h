/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_wpend.h - pending deletes of the namespace writer (spec 034 T016,
 * FR-018, FR-027): names unlinked while their file is open, held in
 * memory until the last close.
 */
#ifndef REFS_WPEND_H
#define REFS_WPEND_H

#include "refs_env.h"

struct refs_wpend_ent;
struct refs_wpend_hold;

/**
 * struct refs_wpend_file - one file's open period (3.7 with the change
 *	journal, F-USN-010): from its first open to its last close
 * @next: the next file
 * @file_dir: the file's identity: holding directory
 * @file_number: and its number there
 * @handles: its open handles
 * @unknown: of them, the handles whose name is not known (refs-fuse:
 *	opened while the file had more than one name)
 * @hl: a name went in this period: its "Hard link change" is written
 * @final: the last handle closed and the delete of its last name follows
 *	(kept for that delete's record; freed by it)
 * @holds: the names handles were opened through
 */
struct refs_wpend_file {
	struct refs_wpend_file *next;
	u64 file_dir;
	u64 file_number;
	u32 handles;
	u32 unknown;
	bool hl;
	bool final;
	struct refs_wpend_hold *holds;
};

/**
 * struct refs_wpend_hold - a name handles of a file were opened through
 * @next: the next name of the file
 * @dir_id: its directory
 * @count: the open handles opened through it
 * @deleted: unlinked while they are open: hidden, it goes when the last of
 *	them closes (F-USN-010, 3.7)
 * @units: the name's length in code units
 * @name: the name, UTF-16LE, as the driver gave it
 */
struct refs_wpend_hold {
	struct refs_wpend_hold *next;
	u64 dir_id;
	u32 count;
	bool deleted;
	u16 units;
	u8 name[2 * 255];
};

/**
 * struct refs_whandle - what the core keeps of one open handle (a driver
 *	keeps it with the handle; all zero: not tracked)
 * @f: the file's open period
 * @h: the name the handle was opened through, NULL when not known
 */
struct refs_whandle {
	struct refs_wpend_file *f;
	struct refs_wpend_hold *h;
};

/**
 * struct refs_wpend - the pending deletes of one mount (memory only; a
 *	crash forgets them, and the file is back, F-WR-082)
 * @head: the entries, newest first
 * @count: their number
 * @files: the open periods of files (refs_wpend_hopen())
 * @nfiles: their number
 *
 * Not locked: refs-fuse (037) and the kernel (038) call it under the lock
 * that serialises their namespace changes.
 */
struct refs_wpend {
	struct refs_wpend_ent *head;
	u32 count;
	struct refs_wpend_file *files;
	u32 nfiles;
};

/* Most pending deletes of a mount (a bound of ours, constitution III) */
#define REFS_WPEND_MAX	65536

void refs_wpend_init(struct refs_wpend *p);
void refs_wpend_free(struct refs_wpend *p);
int refs_wpend_add(struct refs_wpend *p, u64 dir_id, const u8 *name,
		   u16 units, u64 file_dir, u64 file_number);
bool refs_wpend_lookup(const struct refs_wpend *p, const u16 *upcase,
		       bool case_sensitive, u64 dir_id, const u8 *name,
		       u16 units);
int refs_wpend_check_new(const struct refs_wpend *p, const u16 *upcase,
			 bool case_sensitive, u64 dir_id, const u8 *name,
			 u16 units);
int refs_wpend_drop(struct refs_wpend *p, u64 file_dir, u64 file_number,
		    u64 *dir_id, u8 *name, u16 *units);
int refs_wpend_add_name(struct refs_wpend *p, u64 dir_id, const u8 *name,
			u16 units, u64 file_dir, u64 file_number);
int refs_wpend_drop_name(struct refs_wpend *p, const u16 *upcase,
			 u64 dir_id, const u8 *name, u16 units);

/* open periods (F-USN-010) */
int refs_wpend_hopen(struct refs_wpend *p, const u16 *upcase, u64 file_dir,
		     u64 file_number, u64 dir_id, const u8 *name, u16 units,
		     struct refs_whandle *wh);
void refs_wpend_hput(struct refs_wpend *p, struct refs_whandle *wh);
struct refs_wpend_file *refs_wpend_file_find(const struct refs_wpend *p,
					     u64 file_dir, u64 file_number);
struct refs_wpend_hold *refs_wpend_hold_find(const struct refs_wpend_file *f,
					     const u16 *upcase, u64 dir_id,
					     const u8 *name, u16 units);
void refs_wpend_fdone(struct refs_wpend *p, struct refs_wpend_file *f);
void refs_wpend_hrename(struct refs_wpend *p, const u16 *upcase, u64 odir,
			const u8 *oname, u16 ounits, u64 ndir,
			const u8 *nname, u16 nunits);

#endif /* REFS_WPEND_H */
