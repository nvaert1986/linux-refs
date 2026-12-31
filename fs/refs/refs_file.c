// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_file.c - file data and link targets of the kernel driver (spec 008
 * FR-013, FR-020, T008). Data goes through the page cache: the stream
 * layer fills each folio (holes and unwritten ranges as zeros, data
 * checksums verified). A file's stream is opened once, on first use, and
 * kept with its inode until eviction. Every core call holds the volume
 * lock (FR-032).
 */
#include <linux/fiemap.h>
#include <linux/fileattr.h>
#include <linux/fs.h>
#include <linux/highmem.h>
#include <linux/mm.h>
#include <linux/pagemap.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/writeback.h>

#include "refs_fs.h"
#ifdef REFS_FS_WRITE
#include "refs_kwr.h"
#include "refs_wrec.h"
#endif
#include "refs_name.h"
#include "refs_refcount.h"
#include "refs_reparse.h"
#include "refs_wrp.h"
#include "refs_util.h"

#define LINK_UNITS	4096	/* longest target, in UTF-16 code units */

/* The errors a reader sees: damage and anything unexpected become EIO */
static int refs_user_err(int ret)
{
	switch (ret) {
	case -ENOMEM:
	case -EOPNOTSUPP:
	case -EIO:
	case -ENAMETOOLONG:
		return ret;
	default:
		return -EIO;
	}
}

/*
 * As refs_user_err(), but a stream file whose owner is gone answers
 * -ENOENT (refs_stream_get(), spec 042 FR-020)
 */
static int refs_read_err(struct inode *inode, int ret)
{
	if (ret == -ENOENT && REFS_I(inode)->kind != REFS_K_REAL)
		return ret;
	return refs_user_err(ret);
}

/* A rate-limited line naming the file and the reason (spec 008 US2) */
static void refs_file_warn(struct inode *inode, const char *what, int ret)
{
	struct refs_inode_info *ri = REFS_I(inode);
	char name[96];

	/* a stream file whose owner is gone (spec 042, refs_sdir_owner()) */
	if (ret == -ENOENT && ri->kind != REFS_K_REAL)
		return;
	refs_report_err(inode, ret);	/* spec 093 */
	if (ri->e.name)
		refs_utf16_to_display(ri->e.name, ri->e.name_len, name,
				      sizeof(name));
	else
		name[0] = 0;
	/* i_ino is unsigned long up to 6.18 and u64 from 7.x */
	pr_warn_ratelimited("refs: %pg: inode %llu (\"%s\"): %s failed (%d)\n",
			    inode->i_sb->s_bdev, (unsigned long long)inode->i_ino,
			    name, what, ret);
}

/* The inode's data stream, opened on first use; caller holds the lock */
static int refs_stream_get(struct inode *inode, struct refs_stream **s)
{
	struct refs_inode_info *ri = REFS_I(inode);
	int ret;

#ifdef REFS_FS_WRITE
	/* the open changes first when they changed this inode; a stream of
	 * a volume a commit closed since is opened again (spec 038)
	 */
	refs_kns_settle(inode);
	/* its clusters may be another file's by now */
	if (ri->wgone)
		return -ENOENT;
	if (ri->stream && ri->sgen != REFS_SB(inode->i_sb)->vgen) {
		refs_stream_close(ri->stream);
		ri->stream = NULL;
	}
	/* the entry of its name as the volume has it now (links move records) */
	if (!ri->stream && REFS_SB(inode->i_sb)->kwr)
		refs_kns_refresh(inode);
#endif
	/*
	 * a stream file: its owner as the volume has it now (spec 042
	 * FR-020); -ENOENT when it is gone
	 */
	if (!ri->stream && ri->kind != REFS_K_REAL) {
		ret = refs_sdir_owner(inode);
		if (ret)
			return ret;
	}
	if (!ri->stream) {
		ri->sgen = REFS_SB(inode->i_sb)->vgen;
		/* a stream or snapshot file of the stream folder */
		if (ri->kind == REFS_K_SFILE || ri->kind == REFS_K_SNAPFILE)
			ret = refs_stream_open(REFS_SB(inode->i_sb)->ns, &ri->e,
					       ri->kind == REFS_K_SFILE ?
					       REFS_S_NAMED : REFS_S_SNAPSHOT,
					       ri->sname, ri->slen,
					       &ri->stream);
		else
			ret = refs_stream_open(REFS_SB(inode->i_sb)->ns, &ri->e,
					       REFS_S_DATA, NULL, 0, &ri->stream);
		if (ret) {
			ri->stream = NULL;
			return ret;
		}
	}
	*s = ri->stream;
	return 0;
}

/**
 * refs_file_evict() - close the stream of an inode being evicted
 * @inode: the inode
 */
void refs_file_evict(struct inode *inode)
{
	struct refs_inode_info *ri = REFS_I(inode);

	/*
	 * No volume lock: closing only frees the stream's own memory, and
	 * eviction can run from reclaim inside a section that holds it
	 */
	refs_stream_close(ri->stream);
	ri->stream = NULL;
}

/* Fill @folio from the stream, page by page (highmem safe); lock held */
static int refs_fill_folio(struct inode *inode, struct folio *folio)
{
	loff_t pos = folio_pos(folio);
	struct refs_stream *s;
	size_t off;
	int ret;

	ret = refs_stream_get(inode, &s);
	for (off = 0; !ret && off < folio_size(folio); off += PAGE_SIZE) {
		char *kaddr = kmap_local_folio(folio, off);
		u32 done = 0;

		if (pos + off < i_size_read(inode))
			ret = refs_stream_read(s, pos + off, kaddr, PAGE_SIZE,
					       &done);
		if (!ret && done < PAGE_SIZE)
			memset(kaddr + done, 0, PAGE_SIZE - done);
		kunmap_local(kaddr);
	}
	if (ret) {
		refs_file_warn(inode, "read", ret);
		ret = refs_read_err(inode, ret);
	}
	folio_end_read(folio, !ret);
	return ret;
}

static int refs_read_folio(struct file *file, struct folio *folio)
{
	struct inode *inode = folio->mapping->host;
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	int ret;

	mutex_lock(&sbi->lock);
	ret = refs_fill_folio(inode, folio);
	mutex_unlock(&sbi->lock);
	return ret;
}

/* Copy @folio from the chunk in @buf that starts at @start; lock held */
static void refs_copy_folio(struct folio *folio, const u8 *buf, loff_t start,
			    size_t valid)
{
	size_t at = folio_pos(folio) - start, off;

	for (off = 0; off < folio_size(folio); off += PAGE_SIZE) {
		char *kaddr = kmap_local_folio(folio, off);
		size_t n = 0;

		if (at + off < valid)
			n = min_t(size_t, PAGE_SIZE, valid - at - off);
		memcpy(kaddr, buf + at + off, n);
		memset(kaddr + n, 0, PAGE_SIZE - n);
		kunmap_local(kaddr);
	}
	folio_end_read(folio, true);
}

/*
 * The whole window in chunks of REFS_RA_BUF through one stream read each
 * (a read walks the extent tree: one per page would cost 32 times more
 * than refs-fuse's 128 KiB reads). A chunk that fails is read again
 * folio by folio, so only the damaged range fails.
 */
static void refs_readahead(struct readahead_control *rac)
{
	struct inode *inode = rac->mapping->host;
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	loff_t end = readahead_pos(rac) + readahead_length(rac);
	loff_t start = 0, size = i_size_read(inode);
	struct refs_stream *s = NULL;
	struct folio *folio;
	u32 valid = 0;
	bool have = false;
	int ret;

	mutex_lock(&sbi->lock);
	ret = refs_stream_get(inode, &s);
	while ((folio = readahead_folio(rac))) {
		loff_t pos = folio_pos(folio);

		if (ret || !sbi->ra_buf) {
			refs_fill_folio(inode, folio);	/* fails it, or reads */
			/* it fetched the stream itself: ours again (a commit
			 * there would have reopened the volume)
			 */
			ret = refs_stream_get(inode, &s);
			have = false;
			continue;
		}
		if (!have || pos + folio_size(folio) > start + REFS_RA_BUF) {
			u32 len = min_t(loff_t, REFS_RA_BUF, end - pos);

			start = pos;
			valid = 0;
			have = pos >= size ||
			       !refs_stream_read(s, pos, sbi->ra_buf, len, &valid);
		}
		if (have) {
			refs_copy_folio(folio, sbi->ra_buf, start, valid);
		} else {
			refs_fill_folio(inode, folio);
			ret = refs_stream_get(inode, &s);	/* as above */
		}
	}
	mutex_unlock(&sbi->lock);
}

#ifdef REFS_FS_WRITE
/*
 * Buffered writes (spec 038 T011, T012 in a first form): data goes into
 * the page cache; write_begin checks the space (FR-013, without
 * reservation counters yet) and reads a partly written folio from the
 * stream; writeback hands each folio's bytes to the core's data write
 * (refs_kns_write(), the call refs-fuse makes), which places them in the
 * open transaction; the commit makes them durable.
 */
/*
 * T017 (spec design note, F-WR-052): the clusters of an integrity file a
 * write carries bytes over from (the first and last it touches unless
 * wholly overwritten, and the one the file ends in when the write goes
 * past the end) are read now; the read checks their digests, so a bad
 * unit fails the write(2) with EIO instead of the writeback later. Whole
 * clusters are read, so a bad unit next to the written range also
 * refuses (stricter than the core's per-unit check, never weaker).
 */
static int refs_write_precheck(struct inode *inode, loff_t pos,
			       unsigned int len)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_stream_info si;
	struct refs_stream *s;
	u64 end = (u64)pos + len, vcn[3];
	u32 cs, done;
	void *buf;
	int i, ret;

	mutex_lock(&sbi->lock);
	/*
	 * a file made in the open transaction has nothing stored to check;
	 * decided here, under the lock, so a commit since cannot leave the
	 * answer stale (review of the 2.x lock pattern)
	 */
	ret = 0;
	if (REFS_I(inode)->wnew == sbi->vgen + 1)
		goto out;
	ret = refs_stream_get(inode, &s);
	if (ret)
		goto out;
	refs_stream_stat(s, &si);
	if (!si.checksummed || !si.size)
		goto out;
	cs = sbi->vol->vbr.cluster_size;
	vcn[0] = div_u64(pos, cs);
	vcn[1] = div_u64(end - 1, cs);
	vcn[2] = end > si.size ? div_u64(si.size - 1, cs) : vcn[0];
	buf = kvmalloc(cs, GFP_NOFS);
	if (!buf) {
		ret = -ENOMEM;
		goto out;
	}
	for (i = 0; !ret && i < 3; i++) {
		u64 start = vcn[i] * cs;
		u32 n;

		if ((i && vcn[i] == vcn[0]) || (i == 2 && vcn[2] == vcn[1]))
			continue;
		if (start >= si.size)
			continue;
		/* wholly overwritten and not where the file ends */
		if (start >= (u64)pos && start + cs <= end && start + cs < si.size)
			continue;
		n = min_t(u64, cs, si.size - start);
		ret = refs_stream_read(s, start, buf, n, &done);
	}
	kvfree(buf);
	if (ret) {
		refs_file_warn(inode, "check before a write", ret);
		ret = refs_user_err(ret);
	}
out:
	mutex_unlock(&sbi->lock);
	return ret;
}

/* A write that ends before the end refs_write_begin() counted clusters for */
static void refs_write_waits(struct inode *inode)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);

	if (!READ_ONCE(REFS_I(inode)->waits))
		return;
	mutex_lock(&sbi->lock);
	refs_kns_waits(inode, i_size_read(inode));
	mutex_unlock(&sbi->lock);
}

static int refs_write_begin(const struct kiocb *iocb,
			    struct address_space *mapping, loff_t pos,
			    unsigned int len, struct folio **foliop,
			    void **fsdata)
{
	struct inode *inode = mapping->host;
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct folio *folio;
	int ret, waited = 0;

	do {
		mutex_lock(&sbi->lock);
		ret = refs_kns_space_file(inode, pos + len, len);
		if (!ret) {
			atomic_inc(&REFS_I(inode)->adding);
			refs_kns_waits(inode, max_t(u64, pos + len,
						    i_size_read(inode)));
			refs_kns_waits_at(inode, pos, len);
		}
		mutex_unlock(&sbi->lock);
	} while (ret == -ENOSPC && !waited++ && refs_kns_room_wait(inode->i_sb));
	if (ret)
		return ret;
	if (REFS_I(inode)->intg)
		ret = refs_write_precheck(inode, pos, len);
	if (ret)
		goto refused;
	folio = __filemap_get_folio(mapping, pos / PAGE_SIZE, FGP_WRITEBEGIN,
				    mapping_gfp_mask(mapping));
	if (IS_ERR(folio)) {
		ret = PTR_ERR(folio);
		goto refused;
	}
	if (!folio_test_uptodate(folio) && len != folio_size(folio)) {
		if (folio_pos(folio) >= i_size_read(inode)) {
			folio_zero_range(folio, 0, folio_size(folio));
			folio_mark_uptodate(folio);
		} else {
			/* the rest of the folio as stored; it unlocks */
			mutex_lock(&sbi->lock);
			ret = refs_fill_folio(inode, folio);
			mutex_unlock(&sbi->lock);
			folio_lock(folio);
			if (!ret && !folio_test_uptodate(folio))
				ret = -EIO;
			if (ret) {
				folio_unlock(folio);
				folio_put(folio);
				goto refused;
			}
		}
	}
	*foliop = folio;
	return 0;
refused:
	refs_write_waits(inode);
	atomic_dec(&REFS_I(inode)->adding);
	return ret;
}

static int refs_write_end(const struct kiocb *iocb,
			  struct address_space *mapping, loff_t pos,
			  unsigned int len, unsigned int copied,
			  struct folio *folio, void *fsdata)
{
	struct inode *inode = mapping->host;

	if (!folio_test_uptodate(folio)) {
		/* a whole folio was to be written: only a full copy counts */
		if (copied < len) {
			folio_unlock(folio);
			folio_put(folio);
			refs_write_waits(inode);
			atomic_dec(&REFS_I(inode)->adding);
			return 0;
		}
		folio_mark_uptodate(folio);
	}
	if (pos + copied > inode->i_size)
		i_size_write(inode, pos + copied);
	folio_mark_dirty(folio);
	folio_unlock(folio);
	folio_put(folio);
	if (copied < len)
		refs_write_waits(inode);
	atomic_dec(&REFS_I(inode)->adding);
	return copied;
}

/* One folio to the core: the bytes below i_size, page by page */
static int refs_write_folio(struct inode *inode, struct folio *folio)
{
	loff_t pos = folio_pos(folio), size = i_size_read(inode);
	size_t off;
	int ret = 0;

	for (off = 0; !ret && off < folio_size(folio) && pos + off < size;
	     off += PAGE_SIZE) {
		u32 n = min_t(loff_t, PAGE_SIZE, size - pos - off);
		char *kaddr = kmap_local_folio(folio, off);

		ret = refs_kns_write(inode, pos + off, kaddr, n);
		kunmap_local(kaddr);
	}
	return ret;
}

/*
 * Consecutive dirty folios go to the core in one call of up to
 * REFS_WB_BATCH bytes (spec 038, write performance): a call per page cost
 * a commit per page where the core asks for one first (-EAGAIN of a file
 * whose data table changed in the open transaction, rec_clean()). Our own
 * size.
 */
#define REFS_WB_BATCH	(1024 * 1024)

struct refs_wb {
	struct inode *inode;
	u8 *buf;
	struct folio **fol;
	u32 n;
	u32 len;
	loff_t pos;
};

/* The batch to the core, then its folios end their writeback */
static int refs_wb_flush(struct refs_wb *b)
{
	struct address_space *mapping = b->inode->i_mapping;
	struct refs_kwr *k = REFS_SB(b->inode->i_sb)->kwr;
	int ret = 0;
	u32 i;

	if (!b->n)
		return 0;
	if (b->len)
		ret = refs_kns_write(b->inode, b->pos, b->buf, b->len);
	if (ret)
		mapping_set_error(mapping, ret);
	for (i = 0; i < b->n; i++) {
		/* the core holds its clusters now (or the data failed) */
		if (k)
			refs_kresv_put(&k->dirty, folio_size(b->fol[i]));
		folio_end_writeback(b->fol[i]);
	}
	b->n = 0;
	b->len = 0;
	return ret;
}

static int refs_writepages(struct address_space *mapping,
			   struct writeback_control *wbc)
{
	struct inode *inode = mapping->host;
	struct refs_kwr *k = REFS_SB(inode->i_sb)->kwr;
	struct refs_wb b = { .inode = inode };
	struct folio *folio = NULL;
	int err = 0, ret;

	WRITE_ONCE(REFS_I(inode)->last, U64_MAX);
	b.buf = kvmalloc(REFS_WB_BATCH, GFP_NOFS);
	b.fol = kmalloc_array(REFS_WB_BATCH / PAGE_SIZE, sizeof(*b.fol),
			      GFP_NOFS);
	while ((folio = writeback_iter(mapping, wbc, folio, &err))) {
		loff_t pos = folio_pos(folio), size = i_size_read(inode);
		size_t fs = folio_size(folio);
		u32 n = pos < size ? min_t(loff_t, fs, size - pos) : 0;

		folio_start_writeback(folio);
		folio_unlock(folio);
		if (!b.buf || !b.fol || fs > REFS_WB_BATCH) {
			/* no batch memory: folio by folio, as before */
			err = refs_write_folio(inode, folio);
			if (err)
				mapping_set_error(mapping, err);
			if (k)
				refs_kresv_put(&k->dirty, fs);
			folio_end_writeback(folio);
			continue;
		}
		if (b.n && (pos != b.pos + b.len || b.len % fs ||
			    b.len + fs > REFS_WB_BATCH ||
			    b.n == REFS_WB_BATCH / PAGE_SIZE)) {
			ret = refs_wb_flush(&b);
			err = err ? err : ret;
		}
		if (!b.n)
			b.pos = pos;
		if (n)
			memcpy_from_folio(b.buf + b.len, folio, 0, n);
		b.len += n;
		b.fol[b.n++] = folio;
		/* the end of the file: nothing can follow */
		if (n < fs) {
			ret = refs_wb_flush(&b);
			err = err ? err : ret;
		}
	}
	ret = refs_wb_flush(&b);
	err = err ? err : ret;
	kfree(b.fol);
	kvfree(b.buf);
	refs_kns_waits_done(inode);
	return err;
}

/*
 * A folio turning dirty reserves its size (T018, refs_kwr.h) and arms the
 * commit work
 */
static bool refs_dirty_folio(struct address_space *mapping,
			     struct folio *folio)
{
	struct refs_kwr *k = REFS_SB(mapping->host->i_sb)->kwr;

	if (!filemap_dirty_folio(mapping, folio))
		return false;
	if (k) {
		atomic64_add(folio_size(folio), &k->dirty);
		/*
		 * the commit work writes it back and commits within commit=
		 * seconds (FR-009); a no-op while queued, safe in any context
		 */
		queue_delayed_work(system_unbound_wq, &k->commit_work,
				   READ_ONCE(k->w.commit_s) * HZ);
	}
	return true;
}

/*
 * A dirty folio truncated away gives its reservation back; the mapping
 * has AS_RELEASE_ALWAYS (refs_iget()), so truncation calls this before
 * it cancels the dirty bit
 */
static void refs_invalidate_folio(struct folio *folio, size_t off, size_t len)
{
	struct refs_kwr *k = REFS_SB(folio->mapping->host->i_sb)->kwr;

	if (k && !off && len == folio_size(folio) && folio_test_dirty(folio))
		refs_kresv_put(&k->dirty, folio_size(folio));
}

/* No private data: a clean folio can always go */
static bool refs_release_folio(struct folio *folio, gfp_t gfp)
{
	return true;
}

/*
 * O_DIRECT writes are refused in 2.1 (FR-012); reads keep working. With the
 * change journal the write's reasons join the handle before the bytes go
 * to the page cache (refs_kns_wnote()): generic_file_write_iter() with
 * that step between the checks and the write
 */
static ssize_t refs_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
	struct file *file = iocb->ki_filp;
	struct inode *inode = file_inode(file);
	ssize_t ret;
	int err;

	if (iocb->ki_flags & IOCB_DIRECT)
		return -EINVAL;
	/* a descriptor opened before the read-only attribute was set */
	if (refs_kns_ro(inode))
		return -EPERM;
	if (!file->private_data)
		return generic_file_write_iter(iocb, from);
	inode_lock(inode);
	ret = generic_write_checks(iocb, from);
	if (ret > 0) {
		err = refs_kns_wnote(file, iocb->ki_pos, ret);
		ret = err ? err : __generic_file_write_iter(iocb, from);
	}
	inode_unlock(inode);
	if (ret > 0)
		ret = generic_write_sync(iocb, ret);
	return ret;
}

/* fsync, fdatasync (FR-011): write back, then commit */
static int refs_file_fsync(struct file *file, loff_t start, loff_t end,
			   int datasync)
{
	int ret = file_write_and_wait_range(file, start, end);

	return ret ? ret : refs_kwr_sync(file_inode(file)->i_sb);
}
#endif

const struct address_space_operations refs_aops = {
	.read_folio = refs_read_folio,
	.readahead = refs_readahead,
#ifdef REFS_FS_WRITE
	.write_begin = refs_write_begin,
	.write_end = refs_write_end,
	.writepages = refs_writepages,
	.dirty_folio = refs_dirty_folio,
	.invalidate_folio = refs_invalidate_folio,
	.release_folio = refs_release_folio,
	.migrate_folio = filemap_migrate_folio,
#endif
};

/* Open: the stream must open (a refused form fails here, for this file) */
static int refs_file_open(struct inode *inode, struct file *file)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_stream *s;
	int ret;

	ret = generic_file_open(inode, file);
	if (ret)
		return ret;
	mutex_lock(&sbi->lock);
#ifdef REFS_FS_WRITE
	/*
	 * A file changed in the open transaction (a create a moment ago):
	 * its stream opens after the next commit, not here (an open would
	 * commit each time, spec 038 write performance). Whether its data
	 * carry checksums (T017): as known from an earlier open, or the
	 * record's integrity attribute; the check before a write then reads
	 * the stream (a new file has nothing stored to check).
	 */
	if (REFS_I(inode)->kind == REFS_K_REAL && refs_kns_changed(inode)) {
		REFS_I(inode)->intg = REFS_I(inode)->intg ||
			(REFS_I(inode)->e.rec.attributes_raw &
			 REFS_WREC_ATTR_INTEGRITY);
		mutex_unlock(&sbi->lock);
		goto opened;
	}
#endif
	ret = refs_stream_get(inode, &s);
	if (!ret) {
		struct refs_stream_info si;

		refs_stream_stat(s, &si);
		REFS_I(inode)->intg = si.checksummed;
	}
	mutex_unlock(&sbi->lock);
	if (ret) {
		refs_file_warn(inode, "open", ret);
		return refs_read_err(inode, ret);
	}
#ifdef REFS_FS_WRITE
opened:
	/* the open period of F-USN-010 (3.7 with the journal) */
	ret = refs_kns_open(inode, file);
	if (ret)
		return refs_user_err(ret);
#endif
	if (REFS_I(inode)->kind == REFS_K_REAL)
		atomic_inc(&REFS_I(inode)->nopen);
	return 0;
}

/* The open count of pending deletes (spec 038 T010) */
static int refs_file_release(struct inode *inode, struct file *file)
{
#ifdef REFS_FS_WRITE
	refs_kns_release(inode, file);
#endif
	if (REFS_I(inode)->kind == REFS_K_REAL)
		atomic_dec(&REFS_I(inode)->nopen);
	return 0;
}

/* Extents looked at between checks for a fatal signal (finding 11) */
#define SEEK_BATCH	1024

/* SEEK_DATA and SEEK_HOLE from the extent map (FR-020), as refs-fuse */
static loff_t refs_seek_data_hole(struct file *file, loff_t off, int whence)
{
	struct inode *inode = file_inode(file);
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	bool mapped, want_data = whence == SEEK_DATA;
	loff_t size = i_size_read(inode);
	u64 pos = off, start, len;
	struct refs_stream *s;
	u32 steps = 0;
	int ret;

	if (off < 0 || off >= size)
		return -ENXIO;
	mutex_lock(&sbi->lock);
	ret = refs_stream_get(inode, &s);
	while (!ret) {
		/*
		 * A file of millions of extents: killable, and the volume lock
		 * is let go now and then (review finding 11)
		 */
		if (!(++steps % SEEK_BATCH)) {
			if (fatal_signal_pending(current)) {
				ret = -EINTR;
				break;
			}
			mutex_unlock(&sbi->lock);
			cond_resched();
			mutex_lock(&sbi->lock);
			/*
			 * a commit while the lock was free closes the volume
			 * and opens it again: the stream is fetched again, on
			 * the volume the mount has now
			 */
			ret = refs_stream_get(inode, &s);
			if (ret)
				break;
		}
		ret = refs_stream_map(s, pos, &start, &len, &mapped);
		if (ret == -ENXIO) {	/* the end: a hole there, no data */
			ret = want_data ? -ENXIO : 0;
			pos = size;
			break;
		}
		if (ret || mapped == want_data)
			break;
		pos += len;
	}
	mutex_unlock(&sbi->lock);
	if (ret == -ENXIO || ret == -EINTR)
		return ret;
	if (ret)
		return refs_user_err(ret);
	return vfs_setpos(file, pos, inode->i_sb->s_maxbytes);
}

static loff_t refs_file_llseek(struct file *file, loff_t off, int whence)
{
	if (whence == SEEK_DATA || whence == SEEK_HOLE)
		return refs_seek_data_hole(file, off, whence);
	return generic_file_llseek(file, off, whence);
}

#ifdef REFS_FS_WRITE
/*
 * A shared writable mapping (spec 038 T015): the page cache's fault
 * paths; a page made writable is checked against the space as a
 * write(2) is (refs-fuse's rule), then marked dirty: writeback hands it
 * to the core as any dirty folio. The change journal: "Data overwrite"
 * (a mapping does not change the size) through the file that mapped,
 * whose release comes after the last unmap, so its Close follows the
 * mapped writes; later faults find the reason in the handle and cost
 * nothing. filemap_page_mkwrite() with these steps inside the freeze
 * protection: a fault during a freeze waits for the thaw and the new
 * session instead of failing on the stopped one.
 */
static vm_fault_t refs_page_mkwrite(struct vm_fault *vmf)
{
	struct file *file = vmf->vma->vm_file;
	struct inode *inode = file_inode(file);
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct folio *folio = page_folio(vmf->page);
	vm_fault_t vret = VM_FAULT_LOCKED;
	int ret, waited = 0;

	if (refs_kns_ro(inode))
		return VM_FAULT_SIGBUS;	/* the read-only attribute */
	sb_start_pagefault(inode->i_sb);
	atomic_inc(&REFS_I(inode)->adding);
	do {
		mutex_lock(&sbi->lock);
		ret = refs_kns_space_file(inode, 0, PAGE_SIZE);	/* no growth */
		if (!ret)
			refs_kns_waits_at(inode, page_offset(vmf->page),
					  PAGE_SIZE);
		mutex_unlock(&sbi->lock);
	} while (ret == -ENOSPC && !waited++ && refs_kns_room_wait(inode->i_sb));
	if (!ret)
		ret = refs_kns_unote(file, REFS_USN_DATA_OVERWRITE);
	if (ret) {
		vret = vmf_error(ret);
		goto out;
	}
	file_update_time(file);
	folio_lock(folio);
	if (folio->mapping != inode->i_mapping) {
		folio_unlock(folio);
		vret = VM_FAULT_NOPAGE;
		goto out;
	}
	/* dirty now: writeback during a freeze write-protects it again */
	folio_mark_dirty(folio);
	folio_wait_stable(folio);
out:
	atomic_dec(&REFS_I(inode)->adding);
	sb_end_pagefault(inode->i_sb);
	return vret;
}

static const struct vm_operations_struct refs_file_vm_ops = {
	.fault = filemap_fault,
	.map_pages = filemap_map_pages,
	.page_mkwrite = refs_page_mkwrite,
};

/* Read-only mounts: as 1.x (a shared writable mapping refused) */
static int refs_file_mmap(struct file *file, struct vm_area_struct *vma)
{
	if (!REFS_SB(file_inode(file)->i_sb)->kwr)
		return generic_file_readonly_mmap(file, vma);
	file_accessed(file);
	vma->vm_ops = &refs_file_vm_ops;
	return 0;
}
#endif

/* ---------- compressed and shared markers, FIEMAP (spec 090) ---------- */

/**
 * refs_file_markers() - compressed and shared bytes of a file's data
 * @inode: a file (or a file of the stream folder)
 * @m: filled in
 * @shared: count shared bytes too (reads the reference count table)
 *
 * One walk over the runs with the volume lock let go now and then, as
 * SEEK_DATA does; whether the file is compressed is kept on the inode for
 * statx (spec 090 FR-005).
 *
 * Return: 0 or a negative errno for the reader.
 */
int refs_file_markers(struct inode *inode, struct refs_markers *m,
		      bool shared)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	struct refs_inode_info *ri = REFS_I(inode);
	struct refs_stream *s;
	u64 off = 0;
	int ret;

	memset(m, 0, sizeof(*m));
	mutex_lock(&sbi->lock);
	ret = refs_stream_get(inode, &s);
	if (!ret)
		refs_stream_markers_init(s, m, shared);
	while (!ret) {
		ret = refs_stream_markers_step(s, m, &off, SEEK_BATCH);
		if (ret != 1)
			break;
		if (fatal_signal_pending(current)) {
			ret = -EINTR;
			break;
		}
		mutex_unlock(&sbi->lock);
		cond_resched();
		mutex_lock(&sbi->lock);
		/* a commit meanwhile reopened the volume: the stream again */
		ret = refs_stream_get(inode, &s);
	}
	if (!ret) {
		WRITE_ONCE(ri->cz, m->compressed != 0);
		WRITE_ONCE(ri->cz_known, true);
	}
	mutex_unlock(&sbi->lock);
	if (ret == -EINTR)
		return ret;
	if (ret)
		refs_file_warn(inode, "markers", ret);
	return ret ? refs_user_err(ret) : 0;
}

/**
 * refs_fileattr_get() - the flags lsattr shows: c on a file with data in
 *	a compressed container (spec 090 FR-004); nothing else
 * @dentry: the entry
 * @fa: filled in
 *
 * Return: 0 or a negative errno.
 */
int refs_fileattr_get(struct dentry *dentry, struct file_kattr *fa)
{
	struct inode *inode = d_inode(dentry);
	struct refs_markers m;
	int ret;

	if (!S_ISREG(inode->i_mode)) {
		fileattr_fill_flags(fa, 0);
		return 0;
	}
	ret = refs_file_markers(inode, &m, false);
	if (ret)
		return ret;
	fileattr_fill_flags(fa, m.compressed ? FS_COMPR_FL : 0);
	return 0;
}

/**
 * refs_ioctl() - FS_IOC_GETFSLABEL (spec 095): the volume label read at
 *	mount; FS_IOC_GETFSUUID, the flags and FIEMAP the VFS answers itself
 * @file: any open file or directory of the volume
 * @cmd: the command
 * @arg: the user buffer
 *
 * Setting the label (FS_IOC_SETFSLABEL) is out of scope on writable
 * mounts too (spec 095 FR-005): -ENOIOCTLCMD, which the VFS gives as
 * ENOTTY.
 *
 * Return: 0, -EFAULT, or -ENOIOCTLCMD for every other command.
 */
long refs_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct refs_sb_info *sbi = REFS_SB(file_inode(file)->i_sb);
	char label[FSLABEL_MAX] = {};

	if (cmd != FS_IOC_GETFSLABEL)
		return -ENOIOCTLCMD;
	strscpy(label, sbi->label, sizeof(label));
	return copy_to_user((char __user *)arg, label, sizeof(label)) ?
	       -EFAULT : 0;
}

/* One extent waiting to be handed to FIEMAP (the last one gets _LAST) */
struct refs_fiemap_pend {
	bool have;
	u64 logical, phys, len;
	u32 flags;
};

/* Hand @p over without the volume lock (the copy to user can fault) */
static int refs_fiemap_emit(struct refs_sb_info *sbi,
			    struct fiemap_extent_info *fi,
			    struct refs_fiemap_pend *p, u32 last)
{
	int ret;

	if (!p->have)
		return 0;
	mutex_unlock(&sbi->lock);
	ret = fiemap_fill_next_extent(fi, p->logical, p->phys, p->len,
				      p->flags | last);
	mutex_lock(&sbi->lock);
	p->have = false;
	return ret;
}

/*
 * FIEMAP (spec 090 FR-006): each written piece of the data with its place
 * on the disk; ENCODED (place unknown) in a compressed container, SHARED
 * when another file names one of its clusters (F-WR-046, 3.4, 3.7, 3.14
 * only), DATA_INLINE for data in the record; holes and unwritten ranges
 * are not listed. The stream stays with the inode, which the caller holds.
 *
 * The volume is sbi->vol under the lock, read again after every point where
 * the lock was let go: on a writable mount a commit in between frees the
 * volume and opens it again (a use-after-free in refs_refcount_known() on
 * the kept pointer, beta3 gate soak); refs_stream_get() then gives the
 * stream of the new volume.
 */
static int refs_fiemap(struct inode *inode, struct fiemap_extent_info *fi,
		       u64 start, u64 len)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	u64 size = i_size_read(inode), cs, off, end;
	struct refs_fiemap_pend p = {};
	struct refs_extent x;
	struct refs_stream *s;
	u32 steps = 0;
	int ret;

	ret = fiemap_prep(inode, fi, start, &len, 0);
	if (ret)
		return ret;
	if (start >= size || !len)
		return 0;
	end = len > size - start ? size : start + len;
	mutex_lock(&sbi->lock);
	cs = sbi->vol->vbr.cluster_size;	/* the same on every reopen */
	off = start - start % cs;
	ret = refs_stream_get(inode, &s);
	while (!ret && off < end) {
		if (!(++steps % SEEK_BATCH)) {
			if (fatal_signal_pending(current)) {
				ret = -EINTR;
				break;
			}
			mutex_unlock(&sbi->lock);
			cond_resched();
			mutex_lock(&sbi->lock);
			/* a commit meanwhile reopened the volume */
			ret = refs_stream_get(inode, &s);
			if (ret)
				break;
		}
		ret = refs_stream_extent(s, off, &x);
		if (!ret && !x.len)
			ret = -REFS_EFSCORRUPTED;
		if (ret)
			break;
		if (x.mapped) {
			u32 flags = 0;
			u64 phys = 0, n;

			if (x.resident) {
				flags = FIEMAP_EXTENT_DATA_INLINE;
			} else {
				if (x.compressed)
					flags = FIEMAP_EXTENT_ENCODED |
						FIEMAP_EXTENT_UNKNOWN;
				else
					phys = x.phys;
				/* not on compressed runs (review of 1.6, 9) */
				if (!x.compressed &&
				    refs_refcount_known(sbi->vol)) {
					u64 nc = (off % cs + x.len + cs - 1) / cs;

					ret = refs_refcount_shared(sbi->vol,
								   x.vlcn, nc,
								   &n);
					if (ret)
						break;
					if (n)
						flags |= FIEMAP_EXTENT_SHARED;
				}
			}
			ret = refs_fiemap_emit(sbi, fi, &p, 0);
			if (!ret)	/* the lock was let go for the copy */
				ret = refs_stream_get(inode, &s);
			if (ret)
				break;
			p = (struct refs_fiemap_pend){ .have = true,
				.logical = off, .phys = phys, .len = x.len,
				.flags = flags };
		}
		off += x.len;
	}
	if (!ret)
		ret = refs_fiemap_emit(sbi, fi, &p,
				       off >= size ? FIEMAP_EXTENT_LAST : 0);
	mutex_unlock(&sbi->lock);
	if (ret == 1)		/* the caller's array is full */
		return 0;
	if (ret == -EINTR)
		return ret;
	if (ret) {
		refs_file_warn(inode, "fiemap", ret);
		return refs_user_err(ret);
	}
	return 0;
}

const struct file_operations refs_file_fops = {
	.open = refs_file_open,
	.release = refs_file_release,
	.unlocked_ioctl = refs_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
	.llseek = refs_file_llseek,
	.read_iter = generic_file_read_iter,
#ifdef REFS_FS_WRITE
	.mmap = refs_file_mmap,
#else
	.mmap = generic_file_readonly_mmap,
#endif
	.splice_read = filemap_splice_read,
#ifdef REFS_FS_WRITE
	.write_iter = refs_write_iter,
	.fsync = refs_file_fsync,
	.fallocate = refs_kns_fallocate,
#endif
};

const struct inode_operations refs_file_iops = {
	.getattr = refs_getattr,
	.listxattr = refs_listxattr,
#ifdef REFS_FS_WRITE
	.setattr = refs_kns_setattr,
	.permission = refs_kns_permission,
#endif

	.fileattr_get = refs_fileattr_get,
	.fiemap = refs_fiemap,
};

/* ---------- links (FR-013) ---------- */

/*
 * WSL's LX_SYMLINK (spec 018 FR-001): its UTF-8 target as stored
 * (refs_reparse_lx_target()); one Linux cannot follow (PATH_MAX and
 * longer) is ENAMETOOLONG, as for a Windows link
 */
static int refs_lx_target(const struct refs_reparse *rp, char **out)
{
	const u8 *t;
	char *s;
	u32 len;
	int ret;

	ret = refs_reparse_lx_target(rp, &t, &len);
	if (ret)
		return ret;
	if (len >= PATH_MAX)
		return -ENAMETOOLONG;
	s = kmemdup_nul((const char *)t, len, GFP_KERNEL);
	if (!s)
		return -ENOMEM;
	*out = s;
	return len;
}

/**
 * refs_link_target() - the Linux target of a symlink, junction or WSL
 *	symlink
 * @inode: the link
 * @depth: how many directories it sits below the volume root
 * @out: set to the target (kmalloc'd, NUL-terminated)
 *
 * The core's rule (refs_reparse_target(), spec 006 FR-023) with the
 * mount's drive letter, as UTF-8 with the stored backslashes kept single,
 * as refs-fuse shows it; LX_SYMLINK's target as stored. The caller holds
 * the volume lock.
 *
 * Return: the target's length, or a negative errno.
 */
int refs_link_target(struct inode *inode, u32 depth, char **out)
{
	struct refs_sb_info *sbi = REFS_SB(inode->i_sb);
	size_t dmax = 3 * LINK_UNITS + 8, k = 0;
	struct refs_reparse rp;
	char *disp, *t;
	const char *p;
	u8 *t16;
	u32 units;
	int ret;

	t16 = kmalloc(2 * LINK_UNITS, GFP_KERNEL);
	disp = kmalloc(dmax, GFP_KERNEL);
	t = kmalloc(dmax, GFP_KERNEL);
	ret = -ENOMEM;
	if (!t16 || !disp || !t)
		goto out;
	ret = refs_reparse_read(sbi->ns, &REFS_I(inode)->e, &rp);
	if (ret)
		goto out;
	if (rp.tag == REFS_TAG_LX_SYMLINK) {
		ret = refs_lx_target(&rp, out);
		refs_reparse_free(&rp);
		goto out;
	}
	ret = refs_reparse_target(&rp, sbi->opts.drive, depth, t16, LINK_UNITS,
				  &units);
	refs_reparse_free(&rp);
	if (ret)
		goto out;
	if (refs_utf16_to_display(t16, units, disp, dmax) >= dmax) {
		ret = -ENAMETOOLONG;
		goto out;
	}
	/* the display form doubles backslashes: undo for the target text */
	for (p = disp; *p; p++) {
		if (p[0] == '\\' && p[1] == '\\')
			p++;
		t[k++] = *p;
	}
	t[k] = 0;
	*out = t;
	t = NULL;
	ret = k;
out:
	kfree(t);
	kfree(disp);
	kfree(t16);
	return ret;
}

/**
 * refs_dentry_depth() - directories between a dentry and the volume root
 * @dentry: a dentry with its parent set (0 for a name in the root)
 *
 * Return: the depth.
 */
u32 refs_dentry_depth(struct dentry *dentry)
{
	struct dentry *d;
	unsigned int seq;
	u32 depth;

	/*
	 * The volume is read-only, but the dcache still moves a directory's
	 * dentry when a second name of it is looked up (d_splice_alias():
	 * __d_unalias(), __d_move()), so its parent may change and be freed
	 * meanwhile: walk under RCU and retry when a move happened (review
	 * finding 5), as dentry_path() does
	 */
	rcu_read_lock();
	do {
		seq = read_seqbegin(&rename_lock);
		depth = 0;
		for (d = READ_ONCE(dentry->d_parent); !IS_ROOT(d);
		     d = READ_ONCE(d->d_parent))
			depth++;
	} while (read_seqretry(&rename_lock, seq));
	rcu_read_unlock();
	return depth;
}

static const char *refs_get_link(struct dentry *dentry, struct inode *inode,
				 struct delayed_call *done)
{
	struct refs_sb_info *sbi;
	char *target;
	int ret;

	if (!dentry)
		return ERR_PTR(-ECHILD);	/* not in RCU walk: it may sleep */
	sbi = REFS_SB(inode->i_sb);
	mutex_lock(&sbi->lock);
#ifdef REFS_FS_WRITE
	/* the record where it is now (a link or a move may have moved it) */
	refs_kns_prepare_read(inode);
#endif
	if (IS_ROOT(dentry) && dentry != inode->i_sb->s_root) {
		/*
		 * disconnected: reached through a file handle (NFS, spec 094);
		 * the depth from the directory that holds the link
		 */
		struct refs_inode_info *ri = REFS_I(inode);
		u32 depth;

		ret = refs_dir_depth(sbi, ri->wpdir ? ri->wpdir : ri->e.dir_id,
				     &depth);
		if (!ret)
			ret = refs_link_target(inode, depth, &target);
	} else {
		ret = refs_link_target(inode, refs_dentry_depth(dentry),
				       &target);
	}
	mutex_unlock(&sbi->lock);
	if (ret == -ESTALE)	/* NFS: the client looks the name up again */
		return ERR_PTR(ret);
	if (ret < 0) {
		refs_file_warn(inode, "link target", ret);
		return ERR_PTR(refs_user_err(ret));
	}
	set_delayed_call(done, kfree_link, target);
	return target;
}

const struct inode_operations refs_symlink_iops = {
	.get_link = refs_get_link,
	.getattr = refs_getattr,
};
