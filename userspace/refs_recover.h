/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * refs_recover.h - deleted files found in outdated pages (release 1.5 F2,
 * spec 025). Userspace only: the normal read path never scans for pages
 * (F-EXP-007); this does, on purpose, and reads what it finds with the
 * normal record and stream rules.
 */
#ifndef REFS_RECOVER_H
#define REFS_RECOVER_H

#include "refs_ns.h"
#include "refs_volume.h"

enum refs_rr_status {
	REFS_RR_COMPLETE,	/* every byte read, integrity checksums matched */
	REFS_RR_UNVERIFIED,	/* every byte read, nothing to check it with */
	REFS_RR_PARTIAL,	/* some ranges reused or failing their checks */
	REFS_RR_OVERWRITTEN,	/* no data range left intact */
	REFS_RR_UNREADABLE,	/* the record or its stream cannot be read */
};

/**
 * struct refs_rr_file - one deleted file found in an outdated page
 * @dir_id: the directory that held it; its record's child pages carry it
 *	as table ID (F-REC-008)
 * @file_number: its record's file number (+0x58, F-REC-022)
 * @id_dir: high half of its file ID as Windows reports it
 *	(refs_entry_id(); for a file moved on 3.4 its original directory,
 *	F-REC-023), else @dir_id
 * @id_number: low half of that file ID, else @file_number
 * @clock: the page clock (+0x10) of the newest copy it was found in
 * @lcn: where that page copy was found
 * @name: its name, UTF-8
 * @rec: its record (sizes, times, attributes)
 * @val: the record value (the row's value)
 * @len: its length in bytes
 * @page_vlcn: the virtual LCN (self LCN) of the page copy it came from
 * @page_verified: a reference elsewhere on the volume still names that
 *	page with a matching checksum (F-FOR-004); otherwise only its header
 *	checks passed
 */
struct refs_rr_file {
	u64 dir_id;
	u64 file_number;
	u64 id_dir;
	u64 id_number;
	u64 clock;
	u64 lcn;
	char *name;
	struct refs_record rec;
	u8 *val;
	u32 len;
	u64 page_vlcn;
	bool page_verified;
};

/**
 * struct refs_rr_result - what refs_rr_read() found for one file
 * @status: the verdict
 * @size: the file's size
 * @good: bytes read that are neither reused nor failing (holes count)
 * @reused: bytes in clusters a live file or a page uses now
 * @failed: bytes that failed to read (checksum mismatch, I/O)
 * @verified: bytes whose checksums matched
 * @unchecked: data bytes whose clusters cannot be checked for reuse (in a
 *	compressed container)
 * @checksummed: every data byte has checksums (complete needs this)
 * @resident: the data was in the record
 */
struct refs_rr_result {
	enum refs_rr_status status;
	u64 size;
	u64 good;
	u64 reused;
	u64 failed;
	u64 verified;
	u64 unchecked;
	bool checksummed;
	bool resident;
};

/**
 * struct refs_rr_stats - the scan in numbers
 * @clusters: clusters scanned
 * @pages: pages found that pass the header and row checks
 * @dir_pages: of those, pages of directory tables (leaves)
 * @live_files: files in the current tree
 * @candidates: deleted files found
 * @refs: page references collected (inner rows, object table rows)
 * @unreadable: clusters the scan could not read (skipped)
 * @live_incomplete: some live data could not be mapped (an EFS file
 *	without its key, a compressed container, a damaged live directory):
 *	reuse by it cannot be seen, so "unverified" is weaker on this volume
 */
struct refs_rr_stats {
	u64 clusters;
	u64 pages;
	u64 dir_pages;
	u64 live_files;
	u64 candidates;
	u64 refs;
	u64 unreadable;
	bool live_incomplete;
};

/*
 * refs_rr_read()'s output: @len bytes of the file at @off; zeros where
 * not intact. Holes are not delivered: the caller sizes the copy to the
 * file's size (a sparse file).
 */
typedef int (*refs_rr_write_fn)(void *ctx, u64 off, const void *buf, u32 len);

struct refs_rr;

int refs_rr_open(struct refs_volume *vol, struct refs_ns *ns,
		 struct refs_rr **out);
void refs_rr_close(struct refs_rr *rr);
void refs_rr_stats(const struct refs_rr *rr, struct refs_rr_stats *st);
u32 refs_rr_count(const struct refs_rr *rr);
const struct refs_rr_file *refs_rr_get(const struct refs_rr *rr, u32 i);
int refs_rr_path(const struct refs_rr *rr, const struct refs_rr_file *f,
		 char *out, size_t size);
int refs_rr_read(struct refs_rr *rr, const struct refs_rr_file *f,
		 refs_rr_write_fn fn, void *ctx, struct refs_rr_result *res);
const char *refs_rr_status_name(enum refs_rr_status s);
char *refs_rr_name_utf8(const u8 *name, u16 units);

#endif /* REFS_RECOVER_H */
