// SPDX-License-Identifier: GPL-2.0-only
/*
 * rb-write - write a synthetic test volume from the test builder to a
 * file, for tests of the userspace tools. Content is invented.
 *
 * Usage: rb-write LAYOUT MODE FILE [PREFIX]
 *   LAYOUT  0 to 5: 3.4, 3.7, 3.14 with 4 KiB, then the same with 64 KiB
 *   MODE    ok | bad-objtree | pair-differ | bad-objtab | bad-supb | ns |
 *           ns-badrec | ns-spoof | ns-moved | cz-lz4 | cz-zstd
 *           (ns: a namespace volume with the upcase table and the
 *           directories of the builder; 4 KiB layouts get 256 clusters;
 *           ns-moved: with a file moved into Docs, RB_NS_MOVED)
 *   PREFIX  bytes of zeros before the volume (to test --offset)
 */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "refs_format.h"
#include "refs_le.h"
#include "refs_user.h"
#include "refs_vbr.h"
#include "tests/refs_build.h"

static int write_all(int fd, const void *buf, size_t len)
{
	const char *p = buf;

	while (len) {
		ssize_t n = write(fd, p, len);

		if (n <= 0)
			return -1;
		p += n;
		len -= n;
	}
	return 0;
}

/*
 * The backup VBR (last sector, F-VBR-026) one minor version older, as an
 * in-place upgrade leaves it (F-VBR-030, F-VBR-031): with flag 0x80 and a
 * valid checksum when @pending, without the flag otherwise
 */
static void older_backup(u8 *vol, bool pending, int delta)
{
	u64 sectors = refs_le64(vol + REFS_VBR_SECTORS_OFF);
	u8 *b = vol + (sectors - 1) * REFS_VBR_SECTOR_SIZE;
	u32 flags = refs_le32(b + REFS_VBR_FLAGS_OFF);
	u16 len = refs_le16(b + REFS_VBR_LEN_OFF), csum;

	b[REFS_VBR_MINOR_OFF] = (u8)(b[REFS_VBR_MINOR_OFF] + delta);
	if (pending)
		flags |= 0x80;
	b[REFS_VBR_FLAGS_OFF] = flags;
	b[REFS_VBR_FLAGS_OFF + 1] = flags >> 8;
	b[REFS_VBR_FLAGS_OFF + 2] = flags >> 16;
	b[REFS_VBR_FLAGS_OFF + 3] = flags >> 24;
	csum = refs_vbr_checksum(b, len);
	b[REFS_VBR_CSUM_OFF] = csum;
	b[REFS_VBR_CSUM_OFF + 1] = csum >> 8;
}

/* 1.x modes: v11, v12, v12-badsupb, -badckpt, -badobj, -badcsum, -baddir,
 * v11-unclean, v12-more, v12-rare, v12-oldfolder, v12-journal, -journalvdl,
 * -journalmax (the layout argument is not used)
 */
static int write_v1x(const char *mode, const char *file, unsigned long prefix)
{
	static const char *const faults[RB_V1X_NFAULTS] = {
		"", "-badsupb", "-badckpt", "-badobj", "-badcsum", "-baddir",
		"-unclean", "-more", "-rare", "-oldfolder", "-journal",
		"-journalvdl", "-journalmax" };
	u8 minor = mode[2] == '1' ? 1 : mode[2] == '2' ? 2 : 0;
	u64 bytes;
	u8 *vol, *zeros;
	int f, fd;

	for (f = 0; f < RB_V1X_NFAULTS; f++)
		if (!strcmp(mode + 3, faults[f]))
			break;
	if (!minor || f == RB_V1X_NFAULTS) {
		fprintf(stderr, "rb-write: unknown mode %s\n", mode);
		return 2;
	}
	vol = rb_v1x_volume(minor, f, &bytes);
	zeros = calloc(1, prefix ? prefix : 1);
	fd = open(file, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	if (!vol || !zeros || fd < 0 || write_all(fd, zeros, prefix) ||
	    write_all(fd, vol, bytes) || close(fd)) {
		perror(file);
		return 1;
	}
	free(zeros);
	refs_free(vol);
	return 0;
}

int main(int argc, char **argv)
{
	struct rb_vol_opts o = { .nobj = 3, .per_leaf = 8 };
	struct rb_cz z = { REFS_CZ_FORMAT_LZ4, 0x3FFULL | 0xFFFFFFF000ULL, 2, 2,
			   RB_CZ_OK, RB_CZ_SUM_CRC32C };
	struct refs_bparams nsbp;
	const struct refs_bparams *bp;
	unsigned long layout, prefix = 0;
	const char *mode;
	u8 *vol, *zeros;
	u32 cs;
	int fd;

	if (argc < 4 || argc > 5)
		goto usage;
	layout = strtoul(argv[1], NULL, 0);
	mode = argv[2];
	if (argc == 5)
		prefix = strtoul(argv[4], NULL, 0);
	/* v11, v12 and their fault modes: a 1.x volume (spec 016 T007) */
	if (!strncmp(mode, "v1", 2))
		return write_v1x(mode, argv[3], prefix);
	if (layout >= RB_NLAYOUTS)
		goto usage;
	bp = &rb_layouts[layout];
	cs = bp->cluster_size;
	if (!strcmp(mode, "pair-differ"))
		o.nobj2 = 2;
	/* cz-lz4, cz-zstd: container 4 compressed (spec 013 T004) */
	if (!strcmp(mode, "cz-lz4") || !strcmp(mode, "cz-zstd")) {
		nsbp = *bp;
		nsbp.clusters = RB_BIG_CLUSTERS;
		bp = &nsbp;
		cs = bp->cluster_size;
		if (!strcmp(mode, "cz-zstd"))
			z.format = REFS_CZ_FORMAT_ZSTD;
		o.cz = &z;
	}
	if (!strcmp(mode, "ns") || !strcmp(mode, "ns-badrec") ||
	    !strcmp(mode, "ns-spoof") || !strcmp(mode, "ns-moved")) {
		nsbp = *bp;
		if (nsbp.cluster_size == 4096)
			nsbp.clusters = RB_BIG_CLUSTERS;
		bp = &nsbp;
		cs = bp->cluster_size;
		o.ns = true;
		o.ns_dirs = true;
		if (!strcmp(mode, "ns-badrec"))
			o.ns_fault = RB_NS_BAD_REC;
		if (!strcmp(mode, "ns-spoof"))
			o.ns_fault = RB_NS_SPOOF;
		if (!strcmp(mode, "ns-moved"))
			o.ns_fault = RB_NS_MOVED;
	}
	/* recN: a seed record value of kind N for fuzz_data (spec 005 T016) */
	if (!strncmp(mode, "rec", 3) && mode[3] >= '0' &&
	    mode[3] < '0' + RB_SEED_KINDS && !mode[4]) {
		u8 *img = rb_data_volume(bp), *rec = refs_zalloc(65536);
		u32 len = img && rec ? rb_seed_record(rec, bp, mode[3] - '0',
						      img) : 0;
		FILE *f = len ? fopen(argv[3], "wb") : NULL;
		int bad = !f || fwrite(rec, 1, len, f) != len;

		if (f && fclose(f))
			bad = 1;
		refs_free(img);
		refs_free(rec);
		return bad;
	}
	/* efs2, efs4: $EFS values for fuzz_efs seeds (spec 017 T010) */
	if (!strcmp(mode, "efs2") || !strcmp(mode, "efs4")) {
		static u8 val[RB_EFS_MAX], key[256], th[3][20], w[40], iv[24];
		const struct rb_efs_ent e2[3] = {
			{ th[0], key, 256, 0, false }, { th[1], key, 256, 0, false },
			{ th[2], key, 256, 0, true },
		};
		const struct rb_efs_ent e4[2] = {
			{ th[0], w, 40, 1, false }, { th[2], key, 256, 2, true },
		};
		u32 len, i;
		FILE *f;
		int bad;

		for (i = 0; i < sizeof(key); i++)
			key[i] = i;
		for (i = 0; i < 20; i++)
			th[0][i] = 0xA0 + i, th[1][i] = 0xB0 + i, th[2][i] = 0xC0 + i;
		memset(w, 0x5A, sizeof(w));
		memset(iv, 0x3C, sizeof(iv));
		len = mode[3] == '2' ? rb_efs_value_v2(val, e2, 3) :
			rb_efs_value_v4(val, 0x6610, w, iv, e4, 2);
		f = fopen(argv[3], "wb");
		bad = !f || fwrite(val, 1, len, f) != len;
		if (f && fclose(f))
			bad = 1;
		return bad;
	}
	/* recefs: a seed record of an EFS-encrypted file (spec 017 T008) */
	if (!strcmp(mode, "recefs")) {
		u8 *rec = refs_zalloc(65536);
		u32 len = rec ? rb_seed_efs_record(rec, bp) : 0;
		FILE *f = len ? fopen(argv[3], "wb") : NULL;
		int bad = !f || fwrite(rec, 1, len, f) != len;

		if (f && fclose(f))
			bad = 1;
		refs_free(rec);
		return bad;
	}
	/* reaN: a seed record with EAs, list in N rows (spec 015 T006) */
	if (!strncmp(mode, "rea", 3) && mode[3] >= '1' && mode[3] <= '8' &&
	    !mode[4]) {
		u8 *rec = refs_zalloc(65536);
		u32 len = rec ? rb_seed_ea_record(rec, bp, mode[3] - '0') : 0;
		FILE *f = len ? fopen(argv[3], "wb") : NULL;
		int bad = !f || fwrite(rec, 1, len, f) != len;

		if (f && fclose(f))
			bad = 1;
		refs_free(rec);
		return bad;
	}
	vol = rb_volume_ex(bp, &o);
	if (!vol)
		return 1;
	if (!strcmp(mode, "bad-objtree"))	/* first object's tree */
		vol[RB_CONT3_START * cs + 0x200] ^= 1;
	else if (!strcmp(mode, "bad-objtab"))	/* object table, root 0 */
		vol[(RB_CONT3_START + 3 * rb_cpp(bp)) * cs + 0x200] ^= 1;
	else if (!strcmp(mode, "bad-supb"))	/* primary superblock */
		vol[REFS_SUPB_LCN * cs + 0x60] ^= 1;
	else if (!strcmp(mode, "vbr-upgraded") || !strcmp(mode, "vbr-older"))
		older_backup(vol, !strcmp(mode, "vbr-upgraded"), -1);
	else if (!strcmp(mode, "vbr-newer"))
		older_backup(vol, false, 1);
	else if (strcmp(mode, "ok") && strcmp(mode, "pair-differ") &&
		 strcmp(mode, "ns") && strcmp(mode, "ns-badrec") &&
		 strcmp(mode, "ns-spoof") && strcmp(mode, "ns-moved") && !o.cz)
		goto usage;

	fd = open(argv[3], O_WRONLY | O_CREAT | O_TRUNC, 0644);
	zeros = calloc(1, prefix ? prefix : 1);
	if (fd < 0 || !zeros || write_all(fd, zeros, prefix) ||
	    write_all(fd, vol, rb_bytes(bp)) || close(fd)) {
		perror(argv[3]);
		return 1;
	}
	free(zeros);
	refs_free(vol);
	return 0;
usage:
	fprintf(stderr, "usage: rb-write LAYOUT MODE FILE [PREFIX]\n"
		"MODE: ok, bad-objtree, pair-differ, bad-objtab, bad-supb, ns, ns-badrec, ns-spoof,\n"
		"      ns-moved (a file moved into Docs on 3.4),\n"
		"      cz-lz4, cz-zstd (container 4 compressed into container 5),\n"
		"      vbr-upgraded, vbr-older (backup VBR of an older version,\n"
		"      with or without flag 0x80), vbr-newer (of a newer one),\n"
		"      rec0 to rec4 (a seed record value for fuzz_data),\n"
		"      rea1 to rea8 (a seed record with EAs, the list in 1 to 8 rows),\n"
		"      recefs (a seed record of an EFS-encrypted file),\n"
		"      efs2, efs4 (EFS values: three entries, version 4),\n"
		"      v11, v12 (ReFS 1.x volumes; LAYOUT not used) and the 1.x faults\n"
		"      v12-badsupb, -badckpt, -badobj, -badcsum, -baddir, v11-unclean\n");
	return 2;
}
