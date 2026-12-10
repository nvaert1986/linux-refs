// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_wpend.c - pending deletes (spec 034 T016, FR-018, FR-027; owner
 * rule of 2026-12-02 "Unlink of an open file"): Linux hides the name at
 * once, the name row and the record stay on disk until the last close;
 * meanwhile a create or a rename to the same name fails with -EBUSY. A
 * crash loses the table and the file is back, as on Windows (F-WR-082).
 *
 * Names compare as the directory compares them: through the volume's
 * upcase table, or by raw units in a 3.14 case-sensitive directory
 * (refs_wname_equal(), F-NS-024, F-NS-027, F-NS-028).
 *
 * Shared core: compiled unchanged into the kernel module and the userspace
 * library. Memory only; nothing here touches the volume.
 */
#include "refs_shim.h"
#include "refs_util.h"
#include "refs_wname.h"
#include "refs_wpend.h"

/* Longest name in bytes (F-NS-038) */
#define WP_NAME_MAX	(2 * 255)

struct refs_wpend_ent {
	struct refs_wpend_ent *next;
	u64 dir_id;		/* the directory whose name row is hidden */
	u64 file_dir;		/* the file's identity: holding directory */
	u64 file_number;	/* and its number there */
	u16 units;
	u8 name[WP_NAME_MAX];
};

/**
 * refs_wpend_init() - an empty table
 * @p: the table
 */
void refs_wpend_init(struct refs_wpend *p)
{
	p->head = NULL;
	p->count = 0;
	p->files = NULL;
	p->nfiles = 0;
}

static void file_free(struct refs_wpend_file *f)
{
	while (f->holds) {
		struct refs_wpend_hold *h = f->holds;

		f->holds = h->next;
		refs_free(h);
	}
	refs_free(f);
}

/**
 * refs_wpend_free() - forget every entry (unmount)
 * @p: the table; left empty
 */
void refs_wpend_free(struct refs_wpend *p)
{
	while (p->head) {
		struct refs_wpend_ent *e = p->head;

		p->head = e->next;
		refs_free(e);
	}
	p->count = 0;
	while (p->files) {
		struct refs_wpend_file *f = p->files;

		p->files = f->next;
		file_free(f);
	}
	p->nfiles = 0;
}

/**
 * refs_wpend_add() - hide a name whose file is still open
 * @p: the table
 * @dir_id: the directory that holds the name row
 * @name: the name, UTF-16LE, as stored
 * @units: its length, 1 to 255
 * @file_dir: the file's identity: the directory holding its record
 * @file_number: and its file number there
 *
 * Return: 0, -EINVAL, -EEXIST when the file already has a pending name,
 * -ENOSPC past REFS_WPEND_MAX entries, -ENOMEM.
 */
int refs_wpend_add(struct refs_wpend *p, u64 dir_id, const u8 *name,
		   u16 units, u64 file_dir, u64 file_number)
{
	struct refs_wpend_ent *e;

	if (!p || !name || !units || units > 255)
		return -EINVAL;
	for (e = p->head; e; e = e->next)
		if (e->file_dir == file_dir && e->file_number == file_number)
			return -EEXIST;
	return refs_wpend_add_name(p, dir_id, name, units, file_dir,
				   file_number);
}

/**
 * refs_wpend_add_name() - hide one more name of an open file (F-USN-010:
 *	on 3.7 each name deleted while a handle opened through it is open
 *	stays until that handle closes, so a file may have several)
 * @p: the table
 * @dir_id: the directory of the name
 * @name: the name, UTF-16LE
 * @units: its length (1 to 255)
 * @file_dir: the file's identity: holding directory
 * @file_number: and its number there
 *
 * Return: 0, -EINVAL, -ENOSPC past REFS_WPEND_MAX, -ENOMEM.
 */
int refs_wpend_add_name(struct refs_wpend *p, u64 dir_id, const u8 *name,
			u16 units, u64 file_dir, u64 file_number)
{
	struct refs_wpend_ent *e;

	if (!p || !name || !units || units > 255)
		return -EINVAL;
	if (p->count >= REFS_WPEND_MAX)
		return -ENOSPC;
	e = refs_zalloc(sizeof(*e));
	if (!e)
		return -ENOMEM;
	e->dir_id = dir_id;
	e->file_dir = file_dir;
	e->file_number = file_number;
	e->units = units;
	memcpy(e->name, name, 2u * units);
	e->next = p->head;
	p->head = e;
	p->count++;
	return 0;
}

/**
 * refs_wpend_lookup() - is a name of a directory pending (hidden)?
 * @p: the table
 * @upcase: the volume's upcase table
 * @case_sensitive: the directory is a 3.14 case-sensitive one
 * @dir_id: the directory
 * @name: the name, UTF-16LE
 * @units: its length
 *
 * Lookup and readdir in 037 and 038 hide a name for which this is true.
 *
 * Return: true when a pending entry of @dir_id has the same name.
 */
bool refs_wpend_lookup(const struct refs_wpend *p, const u16 *upcase,
		       bool case_sensitive, u64 dir_id, const u8 *name,
		       u16 units)
{
	const struct refs_wpend_ent *e;

	if (!p || !name)
		return false;
	for (e = p->head; e; e = e->next)
		if (e->dir_id == dir_id &&
		    refs_wname_equal(upcase, e->name, e->units, name, units,
				     case_sensitive))
			return true;
	return false;
}

/**
 * refs_wpend_check_new() - may a create, mkdir, link or rename use a name?
 * @p: the table
 * @upcase: the volume's upcase table
 * @case_sensitive: the directory is a 3.14 case-sensitive one
 * @dir_id: the directory
 * @name: the new name, UTF-16LE
 * @units: its length
 *
 * Return: 0, or -EBUSY while the name is held by a pending delete (FR-018,
 * FR-027).
 */
int refs_wpend_check_new(const struct refs_wpend *p, const u16 *upcase,
			 bool case_sensitive, u64 dir_id, const u8 *name,
			 u16 units)
{
	if (refs_wpend_lookup(p, upcase, case_sensitive, dir_id, name, units))
		return -EBUSY;
	return 0;
}

/**
 * refs_wpend_drop() - take a file's pending entry out (its last close)
 * @p: the table
 * @file_dir: the file's identity: the directory holding its record
 * @file_number: and its number there
 * @dir_id: if not NULL, set to the directory of the hidden name
 * @name: if not NULL, gets the hidden name (2 x 255 bytes)
 * @units: if not NULL, set to its length
 *
 * The caller then runs the real delete (refs_wns_release()).
 *
 * Return: 0 or -ENOENT when the file has no pending name.
 */
int refs_wpend_drop(struct refs_wpend *p, u64 file_dir, u64 file_number,
		    u64 *dir_id, u8 *name, u16 *units)
{
	struct refs_wpend_ent **pp, *e;

	if (!p)
		return -ENOENT;
	for (pp = &p->head; *pp; pp = &(*pp)->next) {
		e = *pp;
		if (e->file_dir != file_dir || e->file_number != file_number)
			continue;
		if (dir_id)
			*dir_id = e->dir_id;
		if (name)
			memcpy(name, e->name, 2u * e->units);
		if (units)
			*units = e->units;
		*pp = e->next;
		refs_free(e);
		p->count--;
		return 0;
	}
	return -ENOENT;
}

/**
 * refs_wpend_drop_name() - a hidden name goes (its delete ran)
 * @p: the table
 * @upcase: the upcase table
 * @dir_id: the directory of the name
 * @name: the name, UTF-16LE
 * @units: its length
 *
 * Return: 0 or -ENOENT when the name is not hidden.
 */
int refs_wpend_drop_name(struct refs_wpend *p, const u16 *upcase,
			 u64 dir_id, const u8 *name, u16 units)
{
	struct refs_wpend_ent **pp, *e;

	if (!p || !name)
		return -ENOENT;
	for (pp = &p->head; *pp; pp = &(*pp)->next) {
		e = *pp;
		if (e->dir_id != dir_id ||
		    !refs_wname_equal(upcase, e->name, e->units, name, units,
				      false))
			continue;
		*pp = e->next;
		refs_free(e);
		p->count--;
		return 0;
	}
	return -ENOENT;
}

/**
 * refs_wpend_file_find() - the open period of a file
 * @p: the table
 * @file_dir: the file's identity: holding directory
 * @file_number: and its number there
 *
 * Return: the period, or NULL when the file has none.
 */
struct refs_wpend_file *refs_wpend_file_find(const struct refs_wpend *p,
					     u64 file_dir, u64 file_number)
{
	struct refs_wpend_file *f;

	for (f = p ? p->files : NULL; f; f = f->next)
		if (f->file_dir == file_dir && f->file_number == file_number)
			return f;
	return NULL;
}

/**
 * refs_wpend_hold_find() - a name handles of a file were opened through
 * @f: the file's open period, or NULL
 * @upcase: the upcase table
 * @dir_id: the directory of the name
 * @name: the name, UTF-16LE
 * @units: its length
 *
 * Return: the name's entry, or NULL.
 */
struct refs_wpend_hold *refs_wpend_hold_find(const struct refs_wpend_file *f,
					     const u16 *upcase, u64 dir_id,
					     const u8 *name, u16 units)
{
	struct refs_wpend_hold *h;

	for (h = f ? f->holds : NULL; h; h = h->next)
		if (h->dir_id == dir_id &&
		    refs_wname_equal(upcase, h->name, h->units, name, units,
				     false))
			return h;
	return NULL;
}

/**
 * refs_wpend_hopen() - a handle of a file opened (F-USN-010)
 * @p: the table
 * @upcase: the upcase table
 * @file_dir: the file's identity: holding directory
 * @file_number: and its number there
 * @dir_id: the directory of the name it was opened through
 * @name: that name, UTF-16LE; NULL when not known
 * @units: its length
 * @wh: set to the handle's entries, for refs_wpend_hput()
 *
 * Return: 0, -EINVAL, -ENOSPC past REFS_WPEND_MAX periods or names,
 * -ENOMEM; @wh is all zero on an error.
 */
int refs_wpend_hopen(struct refs_wpend *p, const u16 *upcase, u64 file_dir,
		     u64 file_number, u64 dir_id, const u8 *name, u16 units,
		     struct refs_whandle *wh)
{
	struct refs_wpend_file *f;
	struct refs_wpend_hold *h = NULL;
	bool fresh = false;

	memset(wh, 0, sizeof(*wh));
	if (!p || (name && (!units || units > 255)))
		return -EINVAL;
	f = refs_wpend_file_find(p, file_dir, file_number);
	if (!f) {
		if (p->nfiles >= REFS_WPEND_MAX)
			return -ENOSPC;
		f = refs_zalloc(sizeof(*f));
		if (!f)
			return -ENOMEM;
		f->file_dir = file_dir;
		f->file_number = file_number;
		fresh = true;
	}
	if (name) {
		h = refs_wpend_hold_find(f, upcase, dir_id, name, units);
		if (!h) {
			if (f->handles >= REFS_WPEND_MAX)
				goto nospc;
			h = refs_zalloc(sizeof(*h));
			if (!h)
				goto nomem;
			h->dir_id = dir_id;
			h->units = units;
			memcpy(h->name, name, 2u * units);
			h->next = f->holds;
			f->holds = h;
		}
		h->count++;
	} else {
		f->unknown++;
	}
	/* a new period after the delete of the last name was refused */
	if (!f->handles)
		f->final = false;
	f->handles++;
	if (fresh) {
		f->next = p->files;
		p->files = f;
		p->nfiles++;
	}
	wh->f = f;
	wh->h = h;
	return 0;
nospc:
	if (fresh)
		refs_free(f);
	return -ENOSPC;
nomem:
	if (fresh)
		refs_free(f);
	return -ENOMEM;
}

/**
 * refs_wpend_fdone() - forget a file's open period
 * @p: the table
 * @f: the period (its handles all closed), or NULL
 */
void refs_wpend_fdone(struct refs_wpend *p, struct refs_wpend_file *f)
{
	struct refs_wpend_file **pp;

	for (pp = &p->files; f && *pp; pp = &(*pp)->next) {
		if (*pp != f)
			continue;
		*pp = f->next;
		file_free(f);
		p->nfiles--;
		return;
	}
}

/**
 * refs_wpend_hput() - a handle closed: its counts drop; a name no handle
 *	holds any more is forgotten, and so is the period after its last
 *	close unless the delete of its last name follows (@f->final)
 * @p: the table
 * @wh: the handle's entries; cleared
 */
void refs_wpend_hput(struct refs_wpend *p, struct refs_whandle *wh)
{
	struct refs_wpend_file *f = wh->f;
	struct refs_wpend_hold **pp, *h = wh->h;

	memset(wh, 0, sizeof(*wh));
	if (!f)
		return;
	if (h && h->count && !--h->count) {
		for (pp = &f->holds; *pp; pp = &(*pp)->next)
			if (*pp == h) {
				*pp = h->next;
				refs_free(h);
				break;
			}
	} else if (!h && f->unknown) {
		f->unknown--;
	}
	if (f->handles)
		f->handles--;
	if (!f->handles && !f->final)
		refs_wpend_fdone(p, f);
}

/**
 * refs_wpend_hrename() - a name handles were opened through was renamed or
 *	moved: they follow it (as a Windows handle follows its link)
 * @p: the table
 * @upcase: the upcase table
 * @odir: the old directory
 * @oname: the old name, UTF-16LE
 * @ounits: its length
 * @ndir: the new directory
 * @nname: the new name
 * @nunits: its length (1 to 255)
 */
void refs_wpend_hrename(struct refs_wpend *p, const u16 *upcase, u64 odir,
			const u8 *oname, u16 ounits, u64 ndir,
			const u8 *nname, u16 nunits)
{
	struct refs_wpend_file *f;
	struct refs_wpend_hold *h;

	if (!p || !nunits || nunits > 255)
		return;
	for (f = p->files; f; f = f->next) {
		h = refs_wpend_hold_find(f, upcase, odir, oname, ounits);
		if (!h)
			continue;
		h->dir_id = ndir;
		h->units = nunits;
		memcpy(h->name, nname, 2u * nunits);
	}
}
