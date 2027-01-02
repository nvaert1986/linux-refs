# SPDX-License-Identifier: GPL-2.0-only
#
# Userspace build of the shared core: librefs.a, the KUnit-style test
# runner and the fuzz harness. Run through the top-level Makefile.

CORE    := ../fs/refs
B       := build
CC      ?= gcc
CLANG   ?= clang
CFLAGS  ?= -O2 -g
WARN    := -Wall -Wextra -Werror -Wno-unused-parameter -Wshadow \
	   -Wstrict-prototypes -Wmissing-prototypes -Wpointer-arith -Wvla
VERSION ?= 2.0.0-beta10
# Codecs for compressed data (spec 013): liblz4 and libzstd, each optional
# (without one, files in its format are refused naming the package).
# REFS_NO_LZ4=1 or REFS_NO_ZSTD=1 builds without one, for the tests.
LZ4_OK  := $(if $(REFS_NO_LZ4),,$(shell pkg-config --exists liblz4 2>/dev/null && echo y))
ZSTD_OK := $(if $(REFS_NO_ZSTD),,$(shell pkg-config --exists libzstd 2>/dev/null && echo y))
CODEC_CFLAGS := $(if $(LZ4_OK),-DREFS_HAVE_LZ4 $(shell pkg-config --cflags liblz4)) \
		$(if $(ZSTD_OK),-DREFS_HAVE_ZSTD $(shell pkg-config --cflags libzstd))
CODEC_LIBS   := $(if $(LZ4_OK),$(shell pkg-config --libs liblz4)) \
		$(if $(ZSTD_OK),$(shell pkg-config --libs libzstd))
# EFS decryption (spec 017): libcrypto (OpenSSL 3), optional; without it
# the tools build without --pfx. REFS_NO_EFS=1 builds without it.
EFS_OK     := $(if $(REFS_NO_EFS),,$(shell pkg-config --atleast-version=3.0 libcrypto 2>/dev/null && echo y))
CODEC_CFLAGS += $(if $(EFS_OK),-DREFS_HAVE_EFS -Iefs $(shell pkg-config --cflags libcrypto))
CODEC_LIBS   += $(if $(EFS_OK),$(shell pkg-config --libs libcrypto))
# Compressed qcow2 clusters (spec 021): zlib for deflate, optional;
# REFS_NO_ZLIB=1 builds without it (such clusters are then refused).
ZLIB_OK := $(if $(REFS_NO_ZLIB),,$(shell pkg-config --exists zlib 2>/dev/null && echo y))
CODEC_CFLAGS += $(if $(ZLIB_OK),-DREFS_HAVE_ZLIB $(shell pkg-config --cflags zlib))
CODEC_LIBS   += $(if $(ZLIB_OK),$(shell pkg-config --libs zlib)) -lpthread
ALLCFLAGS := -std=gnu11 -D_GNU_SOURCE -DREFS_VERSION='"$(VERSION)"' $(WARN) \
	     -I$(CORE) -I. $(CODEC_CFLAGS) $(CFLAGS)

CORE_SRC := $(CORE)/refs_dev.c $(CORE)/refs_copy.c $(CORE)/refs_crc.c $(CORE)/refs_ref.c \
	    $(CORE)/refs_vbr.c $(CORE)/refs_supb.c $(CORE)/refs_ckpt.c \
	    $(CORE)/refs_page.c $(CORE)/refs_cont.c $(CORE)/refs_btree.c \
	    $(CORE)/refs_obj.c $(CORE)/refs_volume.c $(CORE)/refs_record.c \
	    $(CORE)/refs_upcase.c $(CORE)/refs_ns.c $(CORE)/refs_attr.c \
	    $(CORE)/refs_stream.c $(CORE)/refs_reparse.c $(CORE)/refs_name.c \
	    $(CORE)/refs_map.c $(CORE)/refs_compress.c $(CORE)/refs_refcount.c $(CORE)/refs_volinfo.c $(CORE)/refs_ea.c \
	    $(CORE)/refs_efs.c $(CORE)/refs_efsraw.c $(CORE)/refs_wpage.c $(CORE)/refs_w1x_own.c $(CORE)/refs_w1x_alloc.c $(CORE)/refs_w1x_ext.c $(CORE)/refs_w1x_rec.c $(CORE)/refs_w1x_walk.c \
	    $(CORE)/refs_alloc_row.c $(CORE)/refs_alloc_map.c \
	    $(CORE)/refs_alloc_txn.c $(CORE)/refs_alloc_chk.c
# the B+ tree writer (spec 032)
CORE_SRC += $(CORE)/refs_wpolicy.c $(CORE)/refs_wnode.c $(CORE)/refs_wsplit.c \
	    $(CORE)/refs_wtree.c $(CORE)/refs_wedit.c
CORE_SRC += $(CORE)/refs_wbulk.c
# the version profile of the writer (spec 046)
CORE_SRC += $(CORE)/refs_wver.c
# after refs_wtx.c: the edits on the transaction (spec 032 part E)
CORE_SRC += $(CORE)/refs_wtree_tx.c
CORE_SRC += $(CORE)/refs_alloc_cls.c $(CORE)/refs_alloc_hold.c \
	    $(CORE)/refs_alloc_fixed.c $(CORE)/refs_alloc_load.c \
	    $(CORE)/refs_alloc_sum.c $(CORE)/refs_alloc_fmt.c \
	    $(CORE)/refs_alloc_settle.c
# the write transaction, checkpoint builder and commit (spec 030 D to F)
CORE_SRC += $(CORE)/refs_wckpt.c $(CORE)/refs_w1x_ckpt.c $(CORE)/refs_wtx.c $(CORE)/refs_wtx_own.c $(CORE)/refs_wcommit.c
# objects and IDs (spec 033)
CORE_SRC += $(CORE)/refs_wpolicy_obj.c $(CORE)/refs_wids.c $(CORE)/refs_wobj.c \
	    $(CORE)/refs_wpc.c $(CORE)/refs_wobjroot.c $(CORE)/refs_wfmt.c
# namespace groundwork and the mount gates (spec 034 part A)
CORE_SRC += $(CORE)/refs_wpolicy_ns.c $(CORE)/refs_wpolicy_allow.c \
	    $(CORE)/refs_wgate.c $(CORE)/refs_wname.c $(CORE)/refs_wrec.c $(CORE)/refs_wconv.c $(CORE)/refs_wdirrow.c \
	    $(CORE)/refs_wpend.c $(CORE)/refs_wns.c $(CORE)/refs_wsd.c
# file data (spec 035)
CORE_SRC += $(CORE)/refs_wpolicy_data.c $(CORE)/refs_wext.c $(CORE)/refs_wintg.c \
	    $(CORE)/refs_wdata.c $(CORE)/refs_wres.c
# the 2.4 feature writers (specs 050 to 055)
CORE_SRC += $(CORE)/refs_wpolicy_feat.c $(CORE)/refs_wea.c $(CORE)/refs_wrc.c \
	    $(CORE)/refs_wcz.c $(CORE)/refs_wsnap.c $(CORE)/refs_wrp.c
# the change journal writer (spec 036)
CORE_SRC += $(CORE)/refs_wusn.c
# the writer session of one mount (refs-fuse and the kernel, spec 038)
CORE_SRC += $(CORE)/refs_wsess.c
# the redo log reader and the replay (spec 041)
CORE_SRC += $(CORE)/refs_mlog.c $(CORE)/refs_rplan.c $(CORE)/refs_rovl.c \
	    $(CORE)/refs_rapply.c $(CORE)/refs_rwrite.c
LIB_EXTRA_W := refs_wdev.c
# mkfs.refs (spec 040): the format writer of the core and the tool's parts
CORE_SRC += $(CORE)/refs_wformat.c
# refs-upgrade (spec 043): the step's tree changes (userspace only)
CORE_SRC += $(CORE)/refs_wupg.c
LIB_EXTRA_W += refs_mkfs_opt.c refs_mkfs_dev.c refs_mkfs_layout.c \
	       refs_mkfs_content.c refs_mkfs_rand.c refs_mkfs_build.c \
	       refs_mkfs_rec.c refs_mkfs_tbl.c refs_mkfs_old.c refs_mkfs_v1x.c \
	       refs_mkfs_v1x_rows.c refs_mkfs_v1x_build.c \
	       refs_dev_inuse.c
# refs-upgrade (spec 043): options, step table, classification, checks, run
LIB_EXTRA_W += refs_upgrade_opt.c refs_upgrade_step.c refs_upgrade_class.c \
	       refs_upgrade_check.c refs_upgrade_run.c refs_upgrade_log.c
# fsck.refs (spec 058): options, the undo file
LIB_EXTRA_W += refs_fsck_opt.c refs_fsck_undo.c refs_fsck_list.c \
	       refs_fsck_eng.c refs_fsck_tx.c refs_fsck_report.c refs_fsck_copy.c \
	       refs_fsck_alloc.c refs_fsck_table.c \
	       refs_fsck_parent.c refs_fsck_rec.c refs_fsck_used.c refs_fsck_run.c \
	       refs_fsck_v1x.c refs_fsck_replay.c
# the crashlog build (spec 029 T024: B=build/crashlog, CFLAGS with
# -DREFS_TEST_WRITE_LOG) writes the crash harness' write log; no other build
# has the writer
LIB_EXTRA_W += $(if $(findstring REFS_TEST_WRITE_LOG,$(CFLAGS)),refs_wlog.c)
LIB_SRC  := $(CORE_SRC) refs_user.c refs_pcache.c refs_codec.c refs_sha256.c refs_part.c refs_tool.c \
	    refs_img.c refs_vhdx.c refs_vhd.c refs_qcow2.c refs_recover.c refs_log.c refs_usn.c refs_strict.c refs_strict_ver.c refs_strict_v1x.c $(LIB_EXTRA_W) \
	    $(if $(EFS_OK),efs/refs_efs_key.c)
TEST_SRC := kunit_runner.c $(CORE)/tests/refs_dev_test.c $(CORE)/tests/refs_copy_test.c \
	    $(CORE)/tests/refs_util_test.c $(CORE)/tests/refs_crc_test.c \
	    $(CORE)/tests/refs_build.c $(CORE)/tests/refs_build_v1x.c $(CORE)/tests/refs_ref_test.c \
	    $(CORE)/tests/refs_vbr_test.c $(CORE)/tests/refs_supb_test.c \
	    $(CORE)/tests/refs_ckpt_test.c $(CORE)/tests/refs_overlay.c \
	    $(CORE)/tests/refs_fixture_test.c $(CORE)/tests/refs_page_test.c \
	    $(CORE)/tests/refs_cont_test.c $(CORE)/tests/refs_btree_test.c \
	    $(CORE)/tests/refs_obj_test.c $(CORE)/tests/refs_volume_test.c \
	    $(CORE)/tests/refs_record_test.c $(CORE)/tests/refs_upcase_test.c \
	    $(CORE)/tests/refs_ns_test.c $(CORE)/tests/refs_attr_test.c \
	    $(CORE)/tests/refs_stream_test.c $(CORE)/tests/refs_reparse_test.c \
	    $(CORE)/tests/refs_name_test.c $(CORE)/tests/refs_map_test.c \
	    $(CORE)/tests/refs_ea_test.c $(CORE)/tests/refs_efs_test.c \
	    $(CORE)/tests/refs_efsraw_test.c \
	    $(CORE)/tests/refs_v1x_test.c $(CORE)/tests/refs_refcount_test.c $(CORE)/tests/refs_nsparent_test.c $(CORE)/tests/refs_wpage_test.c \
	    $(CORE)/tests/refs_walloc_test.c $(CORE)/tests/refs_alloc_row_test.c \
	    $(CORE)/tests/refs_alloc_map_test.c $(CORE)/tests/refs_alloc_tx_test.c \
	    tests/refs_user_test.c tests/refs_part_test.c tests/refs_img_test.c tests/refs_lab_test.c \
	    tests/refs_recover_test.c tests/refs_usn_test.c tests/refs_strict_test.c \
	    tests/refs_strict_v1x_test.c tests/refs_w1x_page_test.c \
	    tests/refs_strict_old_test.c \
	    tests/refs_wdev_test.c tests/refs_wcommit_test.c tests/refs_wckpt_lab_test.c \
	    tests/refs_alloc_grid_test.c tests/refs_alloc_fmt_grid_test.c \
	    tests/refs_alloc_settle_lab_test.c tests/refs_alloc_sep_test.c \
	    $(if $(EFS_OK),tests/refs_efs_key_test.c)
TEST_SRC += $(CORE)/tests/refs_wchk.c $(CORE)/tests/refs_wnode_test.c \
	    $(CORE)/tests/refs_wsplit_test.c $(CORE)/tests/refs_wtree_test.c \
	    $(CORE)/tests/refs_wedit_test.c \
	    tests/refs_wnode_grid_test.c
TEST_SRC += $(CORE)/tests/refs_wbulk_test.c $(CORE)/tests/refs_wemb_test.c tests/refs_wtree_tx_test.c \
	    tests/refs_wtree_lab_test.c tests/refs_wbulk_lab_test.c
TEST_SRC += $(CORE)/tests/refs_wfix.c $(CORE)/tests/refs_wtx_test.c $(CORE)/tests/refs_wckpt_test.c $(CORE)/tests/refs_w1x_ckpt_test.c
# the model test of the tree writer (spec 032 T040, T041)
TEST_SRC += tests/refs_wmodel.c tests/refs_wtree_model_test.c
TEST_SRC += $(CORE)/tests/refs_wids_test.c $(CORE)/tests/refs_wobj_test.c \
	    $(CORE)/tests/refs_wpc_test.c $(CORE)/tests/refs_wfmt_test.c \
	    tests/refs_wobj_grid_test.c tests/refs_wobj_model_test.c
TEST_SRC += $(CORE)/tests/refs_wgate_test.c tests/refs_wgate_grid_test.c
# the version profile (spec 046)
TEST_SRC += $(CORE)/tests/refs_wver_test.c
TEST_SRC += $(CORE)/tests/refs_w1x_own_test.c $(CORE)/tests/refs_w1x_alloc_test.c \
	    $(CORE)/tests/refs_w1x_ext_test.c $(CORE)/tests/refs_w1x_rec_test.c \
	    tests/refs_w1x_session_test.c tests/refs_w1x_steps_test.c \
	    tests/refs_w1x_cut_test.c \
	    tests/refs_wstep_v1x_test.c
TEST_SRC += $(CORE)/tests/refs_wname_test.c $(CORE)/tests/refs_wrec_test.c \
	    $(CORE)/tests/refs_wpend_test.c $(CORE)/tests/refs_wsd_test.c \
	    tests/refs_wns_grid_test.c
# old-form record conversion (spec 045)
TEST_SRC += $(CORE)/tests/refs_wconv_test.c tests/refs_wconv_lab_test.c
TEST_SRC += $(CORE)/tests/refs_wdata_test.c tests/refs_wdata_grid_test.c tests/refs_wdata_steps_test.c
TEST_SRC += $(CORE)/tests/refs_wusn_test.c tests/refs_wusn_grid_test.c
# the 2.4 feature writers (specs 050 to 055)
TEST_SRC += $(CORE)/tests/refs_wea_test.c $(CORE)/tests/refs_wrc_test.c \
	    tests/refs_wrc_grid_test.c tests/refs_wea_grid_test.c tests/refs_wroom_test.c \
	    tests/refs_wea_steps_test.c tests/refs_wlong_steps_test.c tests/refs_wmvdir_steps_test.c tests/refs_wstep.c tests/refs_wcase_test.c \
	    $(CORE)/tests/refs_wsnap_test.c $(CORE)/tests/refs_wrp_test.c
TEST_SRC += $(CORE)/tests/refs_alloc_cls_test.c $(CORE)/tests/refs_alloc_hold_test.c \
	    $(CORE)/tests/refs_alloc_fixed_test.c $(CORE)/tests/refs_alloc_load_test.c \
	    $(CORE)/tests/refs_alloc_sum_test.c $(CORE)/tests/refs_alloc_fmt_test.c

# mkfs.refs tests (spec 040); refs_mkfs_testvals.c is for tests only and is
# never in LIB_SRC, so no shipped binary has the test options or the marker
TEST_SRC += tests/refs_mkfs_testvals.c tests/refs_mkfs_opts_test.c \
	    tests/refs_mkfs_dev_test.c tests/refs_mkfs_layout_test.c \
	    tests/refs_mkfs_layout_old_test.c \
	    tests/refs_mkfs_v1x_layout_test.c \
	    tests/refs_mkfs_content_test.c tests/refs_mkfs_rand_test.c \
	    tests/refs_mkfs_layout_grid_test.c $(CORE)/tests/refs_wformat_test.c \
	    tests/refs_mkfs_rec_test.c tests/refs_mkfs_rec_lab_test.c \
	    tests/refs_mkfs_build_test.c tests/refs_mkfs_cmp_lab_test.c
# the log replay (spec 041): the test log builder, KUnit and synthetic tests
TEST_SRC += $(CORE)/tests/refs_mlog_build.c $(CORE)/tests/refs_mlog_test.c \
	    $(CORE)/tests/refs_rovl_test.c tests/refs_replay_test.c
# refs-upgrade tests (spec 043); refs_upgrade_testvals.c is for tests only
TEST_SRC += tests/refs_upgrade_testvals.c tests/refs_upgrade_opts_test.c \
	    tests/refs_upgrade_run_test.c tests/refs_upgrade_crash_test.c
# fsck.refs tests (spec 058)
TEST_SRC += tests/refs_fsck_opts_test.c tests/refs_fsck_undo_test.c \
	    tests/refs_fsck_vol.c tests/refs_fsck_place_test.c \
	    tests/refs_fsck_eng_test.c tests/refs_fsck_copy_test.c \
	    tests/refs_fsck_alloc_test.c tests/refs_fsck_twin_test.c tests/refs_fsck_parent_test.c \
	    tests/refs_fsck_rec_test.c tests/refs_fsck_refuse_test.c tests/refs_fsck_used_test.c \
	    tests/refs_fsck_run_test.c tests/refs_wcz_commit_test.c \
	    tests/refs_fsck_v1x_test.c tests/refs_fsck_replay_test.c

LIB_OBJ  := $(patsubst %.c,$(B)/obj/%.o,$(notdir $(LIB_SRC)))
TEST_OBJ := $(patsubst %.c,$(B)/obj/%.o,$(notdir $(TEST_SRC)))

vpath %.c $(CORE) $(CORE)/tests . tests efs

.PHONY: lib test tools fuzz fuzz-build fuzz-cov clean
lib: $(B)/librefs.a

# refs-fuse (spec 007): libfuse 3.10 or later; skipped with a message
FUSE_OK     := $(shell pkg-config --atleast-version=3.10 fuse3 2>/dev/null && echo y)
FUSE_CFLAGS := $(shell pkg-config --cflags fuse3 2>/dev/null)
FUSE_LIBS   := $(shell pkg-config --libs fuse3 2>/dev/null)

tools: $(B)/refs-info $(B)/refs-ls $(B)/refs-cat $(B)/refs-extract $(B)/refs-recover \
	$(B)/refs-log $(B)/refs-usn $(B)/refs-efs \
	$(B)/mkfs.refs \
	$(B)/refs-upgrade \
	$(B)/fsck.refs \
	$(B)/rb-write \
	$(B)/rb-imgcat $(B)/rb-damage \
	$(B)/rb-tdump \
	$(B)/rb-cslot \
	$(B)/fuzz-image \
	$(B)/refs-wstep \
	$(if $(FUSE_OK),$(B)/refs-fuse,fuse-missing)

.PHONY: fuse-missing
fuse-missing:
	@echo "refs-fuse: libfuse 3.10 or later not found (pkg-config fuse3); not built"

$(B)/refs-fuse: fuse/refs-fuse.c fuse/refs-fuse-wr.c fuse/refs-fuse-wr.h $(B)/librefs.a \
		$(wildcard $(CORE)/*.h) refs_user.h refs_utf.h refs_tool.h
	$(CC) $(ALLCFLAGS) -Ifuse $(LDFLAGS) $(LDFLAGS) $(FUSE_CFLAGS) -o $@ fuse/refs-fuse.c \
		fuse/refs-fuse-wr.c $(B)/librefs.a \
		$(FUSE_LIBS) -lpthread $(CODEC_LIBS)

# mkfs.refs (spec 040): the shipped tool, and a test build that links
# tests/refs_mkfs_testvals.c: the test options and the MKFSTEST marker (never
# installed; the Windows runner rejects its images)
$(B)/mkfs.refs: tools/mkfs-refs.c $(B)/librefs.a $(wildcard $(CORE)/*.h) refs_mkfs.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) -o $@ tools/mkfs-refs.c $(B)/librefs.a $(CODEC_LIBS)

$(B)/mkfs.refs.test: tools/mkfs-refs.c tests/refs_mkfs_testvals.c $(B)/librefs.a \
		$(wildcard $(CORE)/*.h) refs_mkfs.h
	$(CC) $(ALLCFLAGS) -DREFS_MKFS_TEST_VALUES $(LDFLAGS) -o $@ tools/mkfs-refs.c \
		tests/refs_mkfs_testvals.c $(B)/librefs.a $(CODEC_LIBS)

# refs-upgrade (spec 043): the shipped tool, and a test build that links
# tests/refs_upgrade_testvals.c: steps with open gaps run on volumes with the
# MKFSTEST marker only (never installed; the Windows runner rejects them)
$(B)/refs-upgrade: tools/refs-upgrade.c $(B)/librefs.a $(wildcard $(CORE)/*.h) \
		refs_upgrade.h refs_tool.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) -o $@ tools/refs-upgrade.c $(B)/librefs.a $(CODEC_LIBS)

$(B)/refs-upgrade.test: tools/refs-upgrade.c tests/refs_upgrade_testvals.c \
		$(B)/librefs.a $(wildcard $(CORE)/*.h) refs_upgrade.h refs_tool.h
	$(CC) $(ALLCFLAGS) -DREFS_UPG_TEST_VALUES $(LDFLAGS) -o $@ tools/refs-upgrade.c \
		tests/refs_upgrade_testvals.c $(B)/librefs.a $(CODEC_LIBS)

# fsck.refs (spec 058)
$(B)/fsck.refs: tools/fsck-refs.c $(B)/librefs.a $(wildcard $(CORE)/*.h) \
		refs_fsck.h refs_strict.h refs_tool.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) -o $@ tools/fsck-refs.c $(B)/librefs.a $(CODEC_LIBS)

$(B)/refs-info: tools/refs-info.c $(B)/librefs.a $(wildcard $(CORE)/*.h) refs_user.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) $(LDFLAGS) -o $@ tools/refs-info.c $(B)/librefs.a $(CODEC_LIBS)

$(B)/refs-ls: tools/refs-ls.c $(B)/librefs.a $(wildcard $(CORE)/*.h) refs_user.h \
		refs_utf.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) $(LDFLAGS) -o $@ tools/refs-ls.c $(B)/librefs.a $(CODEC_LIBS)

$(B)/refs-cat: tools/refs-cat.c $(B)/librefs.a $(wildcard $(CORE)/*.h) refs_user.h \
		refs_utf.h refs_sha256.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) $(LDFLAGS) -o $@ tools/refs-cat.c $(B)/librefs.a $(CODEC_LIBS)

# the raw EFS stream of encrypted folders (spec 054 T007); not installed yet
$(B)/refs-efs: tools/refs-efs.c $(B)/librefs.a $(wildcard $(CORE)/*.h) refs_user.h \
		refs_utf.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) -o $@ tools/refs-efs.c $(B)/librefs.a $(CODEC_LIBS)

$(B)/refs-usn: tools/refs-usn.c $(B)/librefs.a $(wildcard $(CORE)/*.h) \
		refs_user.h refs_usn.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) -o $@ tools/refs-usn.c $(B)/librefs.a $(CODEC_LIBS)

$(B)/refs-log: tools/refs-log.c $(B)/librefs.a $(wildcard $(CORE)/*.h) \
		refs_user.h refs_log.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) -o $@ tools/refs-log.c $(B)/librefs.a $(CODEC_LIBS)

$(B)/refs-recover: tools/refs-recover.c $(B)/librefs.a $(wildcard $(CORE)/*.h) \
		refs_user.h refs_recover.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) -o $@ tools/refs-recover.c $(B)/librefs.a $(CODEC_LIBS)

$(B)/refs-extract: tools/refs-extract.c $(B)/librefs.a $(wildcard $(CORE)/*.h) \
		refs_user.h refs_utf.h refs_tool.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) $(LDFLAGS) -o $@ tools/refs-extract.c $(B)/librefs.a $(CODEC_LIBS)

# refs-fuse with ASan and UBSan (clang), for one lab mount pass (spec 007
# T009): REFS_FUSE=userspace/build/refs-fuse-asan make itest. Checksums
# stay on (no REFS_FUZZING).
FUSE_ASAN_FLAGS := -std=gnu11 -D_GNU_SOURCE -DREFS_VERSION='"$(VERSION)"' -g -O1 \
	-fno-omit-frame-pointer -fsanitize=address,undefined \
	-fno-sanitize-recover=all -I$(CORE) -I. $(CODEC_CFLAGS)

.PHONY: fuse-asan
fuse-asan: $(B)/refs-fuse-asan

$(B)/refs-fuse-asan: fuse/refs-fuse.c fuse/refs-fuse-wr.c fuse/refs-fuse-wr.h $(LIB_SRC) \
		$(wildcard $(CORE)/*.h) refs_user.h refs_utf.h refs_tool.h
	$(CLANG) $(FUSE_ASAN_FLAGS) -Ifuse $(FUSE_CFLAGS) -o $@ fuse/refs-fuse.c fuse/refs-fuse-wr.c \
		$(LIB_SRC) $(FUSE_LIBS) -lpthread $(CODEC_LIBS)

# kernel campaign helper (spec 010 T002): a fuzz_open input as a disk image
$(B)/fuzz-image: tests/fuzz-image.c $(CORE)/tests/refs_build.c $(CORE)/tests/refs_build_v1x.c $(B)/librefs.a \
		$(wildcard $(CORE)/tests/*.h)
	$(CC) $(ALLCFLAGS) $(LDFLAGS) $(LDFLAGS) -o $@ tests/fuzz-image.c $(CORE)/tests/refs_build.c $(CORE)/tests/refs_build_v1x.c \
		$(B)/librefs.a $(CODEC_LIBS)
# the core executor of the writer fuzzer (spec 044 part B): a test tool,
# never installed; refs-wstep-asan is its fuzz build (ASan, UBSan; the
# checksums stay on, no REFS_FUZZING)
WSTEP_SRC := tests/refs-wstep.c tests/refs_wstep.c
$(B)/refs-wstep: $(WSTEP_SRC) tests/refs_wstep.h $(B)/librefs.a $(wildcard $(CORE)/*.h)
	$(CC) $(ALLCFLAGS) $(LDFLAGS) -o $@ $(WSTEP_SRC) $(B)/librefs.a $(CODEC_LIBS)

$(B)/refs-wstep-asan: $(WSTEP_SRC) tests/refs_wstep.h $(LIB_SRC) $(wildcard $(CORE)/*.h) \
		$(wildcard *.h)
	@mkdir -p $(dir $@)
	$(CLANG) $(FUSE_ASAN_FLAGS) $(WARN) -o $@ $(WSTEP_SRC) $(LIB_SRC) $(CODEC_LIBS)

# test helper: writes builder volumes to files for the tool tests
$(B)/rb-tdump: tests/rb-tdump.c $(B)/librefs.a $(wildcard $(CORE)/*.h)
	$(CC) $(ALLCFLAGS) $(LDFLAGS) -o $@ tests/rb-tdump.c $(B)/librefs.a $(CODEC_LIBS)

$(B)/rb-cslot: tests/rb-cslot.c $(B)/librefs.a $(wildcard $(CORE)/*.h)
	$(CC) $(ALLCFLAGS) $(LDFLAGS) -o $@ tests/rb-cslot.c $(B)/librefs.a $(CODEC_LIBS)

# test helper: one kind of damage to a volume (spec 058 T090)
$(B)/rb-damage: tests/rb-damage.c $(B)/librefs.a $(wildcard $(CORE)/*.h) refs_fsck.h refs_strict.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) -o $@ tests/rb-damage.c $(B)/librefs.a $(CODEC_LIBS)

$(B)/rb-imgcat: tests/rb-imgcat.c $(B)/librefs.a $(wildcard $(CORE)/*.h) refs_img.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) -o $@ tests/rb-imgcat.c $(B)/librefs.a $(CODEC_LIBS)

$(B)/rb-write: tests/rb-write.c $(CORE)/tests/refs_build.c $(CORE)/tests/refs_build_v1x.c $(B)/librefs.a \
		$(wildcard $(CORE)/tests/*.h)
	$(CC) $(ALLCFLAGS) $(LDFLAGS) $(LDFLAGS) -o $@ tests/rb-write.c $(CORE)/tests/refs_build.c $(CORE)/tests/refs_build_v1x.c \
		$(B)/librefs.a $(CODEC_LIBS)

# the table operations of the allocator run its self check after every call
$(B)/obj/refs_alloc_map.o: ALLCFLAGS += -DREFS_ALLOC_DEBUG
# the version string is compiled into refs_tool.o: rebuild it when VERSION
# changes (an incremental build kept 1.5.0 after the 1.5.1 bump)
$(B)/obj/refs_tool.o: Makefile

$(B)/obj/%.o: %.c $(wildcard $(CORE)/*.h $(CORE)/tests/*.h) $(wildcard *.h) \
		$(wildcard tests/*.h) kunit/test.h
	@mkdir -p $(dir $@)
	$(CC) $(ALLCFLAGS) -c -o $@ $<

$(B)/librefs.a: $(LIB_OBJ)
	$(AR) rcs $@ $^

$(B)/refs-kunit: $(TEST_OBJ) $(B)/librefs.a
	$(CC) $(ALLCFLAGS) $(LDFLAGS) $(LDFLAGS) -o $@ $(TEST_OBJ) $(B)/librefs.a $(CODEC_LIBS)

test: $(B)/refs-kunit $(B)/mkfs.refs.test $(B)/refs-upgrade.test $(B)/refs-info $(B)/refs-ls
	TMPDIR="$${TMPDIR:-/tmp}" ./$(B)/refs-kunit
	../tests/mkfs/run-matrix.sh $(B)
	../tests/mkfs/overwrite.sh $(B)

# Fuzzing: clang with libFuzzer, ASan and UBSan; separate objects. The
# core is compiled with REFS_FUZZING (FUZZ_DEFS): checksums never reject
# (refs_util.h).
FUZZ_DEFS := -DREFS_FUZZING
FUZZFLAGS := -std=gnu11 -D_GNU_SOURCE -g -O1 -I$(CORE) -I. $(CODEC_CFLAGS) \
	     -I../fuzz -fsanitize=address,undefined -fno-sanitize-recover=all
FUZZ_TIME ?= 10
FUZZERS := fuzz_img fuzz_recover fuzz_log fuzz_usn fuzz_dev fuzz_vbr fuzz_supb fuzz_ckpt fuzz_page fuzz_btree fuzz_open fuzz_ns fuzz_data \
	   fuzz_part fuzz_compress fuzz_ea fuzz_efs fuzz_efsraw fuzz_strict fuzz_mkfs_opts fuzz_globals
FUZZERS += fuzz_wobj
FUZZERS += fuzz_alloc
FUZZ_EXTRA := $(CORE)/tests/refs_build.c $(CORE)/tests/refs_build_v1x.c $(CORE)/tests/refs_overlay.c
# the tree writer (spec 032 T042): the model harness and the checker of the
# writer tests come along
FUZZERS += fuzz_wtree
FUZZERS += fuzz_wdata
FUZZERS += fuzz_wns
FUZZERS += fuzz_wusn
# the reparse writer's buffers (spec 051 T015)
FUZZERS += fuzz_wrp
# the writer fuzzer (spec 044): sequences on the core executor's loop, and
# the read-write start of damaged volumes
FUZZERS += fuzz_wseq fuzz_wgate
$(B)/fuzz_wseq $(B)/fuzz_wgate: FUZZ_EXTRA += tests/refs_wstep.c
$(B)/fuzz_wseq $(B)/fuzz_wgate: tests/refs_wstep.c tests/refs_wstep.h
# fuzz_wseq mutates no metadata (every image is the writer's) and checks
# crash cuts, whose torn checkpoint only its self checksum rejects
# (F-CKPT-002, F-CSUM-013): its checksums stay on, as in refs-wstep-asan
$(B)/fuzz_wseq: FUZZ_DEFS :=
# the log replay (spec 041 T040): mkfs.refs volumes made at start, the log
# entries built with the test log builder
FUZZERS += fuzz_replay
# every repair of fsck.refs with its undo (spec 058 SC-004)
FUZZERS += fuzz_fsck
$(B)/fuzz_replay: FUZZ_EXTRA += tests/refs_mkfs_testvals.c $(CORE)/tests/refs_mlog_build.c
$(B)/fuzz_replay: tests/refs_mkfs_testvals.c $(CORE)/tests/refs_mlog_build.c
# refs-upgrade (spec 043 T005, T051): the parser; classification and check
# mode on mutated mkfs test volumes (the test values come along)
FUZZERS += fuzz_upgrade_opts fuzz_upgrade_class
# fuzz_strict: the mkfs.refs bases of 3.1 to 3.3 are test-build volumes (spec 049 T014)
$(B)/fuzz_strict: FUZZ_EXTRA += tests/refs_mkfs_testvals.c
$(B)/fuzz_strict: tests/refs_mkfs_testvals.c
$(B)/fuzz_upgrade_class: FUZZ_EXTRA += tests/refs_mkfs_testvals.c tests/refs_upgrade_testvals.c
$(B)/fuzz_upgrade_class: tests/refs_mkfs_testvals.c tests/refs_upgrade_testvals.c
$(B)/fuzz_wtree: FUZZ_EXTRA += tests/refs_wmodel.c $(CORE)/tests/refs_wchk.c
$(B)/fuzz_wtree: tests/refs_wmodel.c tests/refs_wmodel.h $(CORE)/tests/refs_wchk.c

$(B)/fuzz_%: ../fuzz/fuzz_%.c $(LIB_SRC) $(FUZZ_EXTRA) $(wildcard $(CORE)/*.h) \
		$(wildcard $(CORE)/tests/*.h) ../fuzz/fuzz_common.h
	@mkdir -p $(B)/corpus/$*
	$(CLANG) $(FUZZFLAGS) $(FUZZ_DEFS) -fsanitize=fuzzer -o $@ $< $(LIB_SRC) $(FUZZ_EXTRA) \
		$(CODEC_LIBS)

fuzz-build: $(addprefix $(B)/,$(FUZZERS)) $(B)/refs-wstep-asan

# Smoke run: every harness FUZZ_TIME seconds, starting from the committed
# seeds in fuzz/corpus/<harness>/ (new inputs go to build/corpus/).
fuzz: fuzz-build
	@for f in $(FUZZERS); do \
		mkdir -p $(B)/corpus/$$f; \
		seeds=../fuzz/corpus/$$f; [ -d $$seeds ] || seeds=; \
		./$(B)/$$f -max_total_time=$(FUZZ_TIME) -print_final_stats=1 \
			$(B)/corpus/$$f $$seeds >$(B)/$$f.log 2>&1; \
		if grep -qE 'ERROR|SUMMARY' $(B)/$$f.log; then \
			grep -E 'ERROR|SUMMARY|#[0-9] ' $(B)/$$f.log | head -20; \
			echo "== $$f: FAILED (log $(B)/$$f.log)"; exit 1; \
		fi; \
		echo "== $$f: $$(grep -o 'number_of_executed_units: [0-9]*' $(B)/$$f.log) runs, no findings"; \
	done

# Line coverage of the core files reached by one harness's corpus:
#   make fuzz-cov FUZZ_COV=fuzz_open [FUZZ_CORPUS=dir]
FUZZ_COV ?= fuzz_open
FUZZ_CORPUS ?= $(B)/fuzzrun/$(FUZZ_COV)/corpus
LLVM_BIN ?= $(dir $(shell command -v llvm-cov 2>/dev/null))
fuzz-cov:
	@mkdir -p $(B)/cov
	$(CLANG) -std=gnu11 -D_GNU_SOURCE -DREFS_FUZZING -g -O1 -I$(CORE) -I. \
		$(CODEC_CFLAGS) -I../fuzz -fsanitize=fuzzer -fprofile-instr-generate \
		-fcoverage-mapping -o $(B)/cov/$(FUZZ_COV) ../fuzz/$(FUZZ_COV).c \
		$(LIB_SRC) $(FUZZ_EXTRA) $(CODEC_LIBS)
	LLVM_PROFILE_FILE=$(B)/cov/$(FUZZ_COV).profraw $(B)/cov/$(FUZZ_COV) \
		-runs=0 $(FUZZ_CORPUS) ../fuzz/corpus/$(FUZZ_COV) >/dev/null 2>&1
	$(LLVM_BIN)llvm-profdata merge -sparse $(B)/cov/$(FUZZ_COV).profraw \
		-o $(B)/cov/$(FUZZ_COV).profdata
	$(LLVM_BIN)llvm-cov report $(B)/cov/$(FUZZ_COV) \
		-instr-profile=$(B)/cov/$(FUZZ_COV).profdata \
		$(filter-out %_kshim.c,$(wildcard $(CORE)/refs_*.c)) refs_part.c

clean:
	rm -rf $(B)
