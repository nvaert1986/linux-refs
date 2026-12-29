// SPDX-License-Identifier: GPL-2.0-only
/*
 * fuzz_vbr.c - libFuzzer harness for the VBR parser (spec 003 T021).
 * Input: 8 bytes device size, then the first sector; one more byte
 * selects force_version.
 */
#include "fuzz_common.h"

int LLVMFuzzerTestOneInput(const u8 *data, size_t size)
{
	u8 sec[REFS_VBR_SECTOR_SIZE] = {};
	struct refs_vbr v;
	u64 dev;

	if (size < 9)
		return 0;
	refs_user_set_log_quiet(true);
	dev = refs_le64(data);
	data += 8;
	size -= 8;
	memcpy(sec, data, size < sizeof(sec) ? size : sizeof(sec));
	if (refs_vbr_parse(sec, sizeof(sec), dev,
			   size > sizeof(sec) && (data[sizeof(sec)] & 1), &v))
		return 0;
	/*
	 * ReFS 1.x (spec 016 T001): 512- or 4096-byte sectors (F-WR-092), 64
	 * KiB clusters, 16 KiB metadata blocks counted in whole 4,096s inside
	 * the volume, no containers, the volume inside the device rounded down
	 * to 64 MiB
	 */
	if (v.v1x) {
		FUZZ_ASSERT(v.major == REFS_MAJOR_V1X &&
			    (v.minor == REFS_MINOR_V11 ||
			     v.minor == REFS_MINOR_V12));
		FUZZ_ASSERT((v.sector_size == 512 || v.sector_size == 4096) &&
			    v.cluster_size == 65536);
		FUZZ_ASSERT(v.page_size == REFS_V1X_BLOCK_SIZE &&
			    !v.clusters_per_page && !v.clusters_per_container);
		FUZZ_ASSERT(v.v1x_blocks &&
			    v.v1x_blocks % REFS_V1X_BLOCKS_ROUND == 0 &&
			    v.v1x_blocks * REFS_V1X_BLOCK_SIZE <=
			    v.sectors * v.sector_size);
		FUZZ_ASSERT(v.sectors * v.sector_size <=
			    (dev & ~(REFS_V1X_LEN_ROUND - 1)));
		return 0;
	}
	/*
	 * what an accepted VBR guarantees: 512-byte sectors, or 4096-byte
	 * sectors on a 3.x version from 3.1 on (F-VBR-035, F-VBR-036), with
	 * 4 KiB or 64 KiB clusters (checked below)
	 */
	FUZZ_ASSERT(v.sector_size == 512 ||
		    (v.sector_size == 4096 && v.major == REFS_MAJOR &&
		     v.minor >= REFS_MINOR_31));
	FUZZ_ASSERT(v.cluster_size == 4096 || v.cluster_size == 65536);
	FUZZ_ASSERT(v.clusters && v.clusters * v.cluster_size <= dev);
	FUZZ_ASSERT(v.page_size == v.clusters_per_page * v.cluster_size);
	FUZZ_ASSERT(v.clusters_per_container &&
		    v.container_size % v.cluster_size == 0);
	return 0;
}
