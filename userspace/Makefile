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
VERSION ?= 1.6.0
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

CORE_SRC := $(CORE)/refs_dev.c $(CORE)/refs_crc.c $(CORE)/refs_ref.c \
	    $(CORE)/refs_vbr.c $(CORE)/refs_supb.c $(CORE)/refs_ckpt.c \
	    $(CORE)/refs_page.c $(CORE)/refs_cont.c $(CORE)/refs_btree.c \
	    $(CORE)/refs_obj.c $(CORE)/refs_volume.c $(CORE)/refs_record.c \
	    $(CORE)/refs_upcase.c $(CORE)/refs_ns.c $(CORE)/refs_attr.c \
	    $(CORE)/refs_stream.c $(CORE)/refs_reparse.c $(CORE)/refs_name.c \
	    $(CORE)/refs_map.c $(CORE)/refs_compress.c $(CORE)/refs_refcount.c $(CORE)/refs_volinfo.c $(CORE)/refs_ea.c \
	    $(CORE)/refs_efs.c
LIB_SRC  := $(CORE_SRC) refs_user.c refs_pcache.c refs_codec.c refs_sha256.c refs_part.c refs_tool.c \
	    refs_img.c refs_vhdx.c refs_vhd.c refs_qcow2.c refs_recover.c refs_log.c refs_usn.c \
	    $(if $(EFS_OK),efs/refs_efs_key.c)
TEST_SRC := kunit_runner.c $(CORE)/tests/refs_dev_test.c \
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
	    $(CORE)/tests/refs_v1x_test.c $(CORE)/tests/refs_refcount_test.c $(CORE)/tests/refs_nsparent_test.c \
	    tests/refs_user_test.c tests/refs_part_test.c tests/refs_img_test.c tests/refs_lab_test.c \
	    tests/refs_recover_test.c tests/refs_usn_test.c \
	    $(if $(EFS_OK),tests/refs_efs_key_test.c)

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
	$(B)/refs-log $(B)/refs-usn \
	$(B)/rb-write \
	$(B)/rb-imgcat \
	$(B)/fuzz-image \
	$(if $(FUSE_OK),$(B)/refs-fuse,fuse-missing)

.PHONY: fuse-missing
fuse-missing:
	@echo "refs-fuse: libfuse 3.10 or later not found (pkg-config fuse3); not built"

$(B)/refs-fuse: fuse/refs-fuse.c $(B)/librefs.a $(wildcard $(CORE)/*.h) \
		refs_user.h refs_utf.h refs_tool.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) $(LDFLAGS) $(FUSE_CFLAGS) -o $@ fuse/refs-fuse.c $(B)/librefs.a \
		$(FUSE_LIBS) -lpthread $(CODEC_LIBS)

$(B)/refs-info: tools/refs-info.c $(B)/librefs.a $(wildcard $(CORE)/*.h) refs_user.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) $(LDFLAGS) -o $@ tools/refs-info.c $(B)/librefs.a $(CODEC_LIBS)

$(B)/refs-ls: tools/refs-ls.c $(B)/librefs.a $(wildcard $(CORE)/*.h) refs_user.h \
		refs_utf.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) $(LDFLAGS) -o $@ tools/refs-ls.c $(B)/librefs.a $(CODEC_LIBS)

$(B)/refs-cat: tools/refs-cat.c $(B)/librefs.a $(wildcard $(CORE)/*.h) refs_user.h \
		refs_utf.h refs_sha256.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) $(LDFLAGS) -o $@ tools/refs-cat.c $(B)/librefs.a $(CODEC_LIBS)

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

$(B)/refs-fuse-asan: fuse/refs-fuse.c $(LIB_SRC) $(wildcard $(CORE)/*.h) \
		refs_user.h refs_utf.h refs_tool.h
	$(CLANG) $(FUSE_ASAN_FLAGS) $(FUSE_CFLAGS) -o $@ fuse/refs-fuse.c \
		$(LIB_SRC) $(FUSE_LIBS) -lpthread $(CODEC_LIBS)

# kernel campaign helper (spec 010 T002): a fuzz_open input as a disk image
$(B)/fuzz-image: tests/fuzz-image.c $(CORE)/tests/refs_build.c $(CORE)/tests/refs_build_v1x.c $(B)/librefs.a \
		$(wildcard $(CORE)/tests/*.h)
	$(CC) $(ALLCFLAGS) $(LDFLAGS) $(LDFLAGS) -o $@ tests/fuzz-image.c $(CORE)/tests/refs_build.c $(CORE)/tests/refs_build_v1x.c \
		$(B)/librefs.a $(CODEC_LIBS)
# test helper: writes builder volumes to files for the tool tests
$(B)/rb-imgcat: tests/rb-imgcat.c $(B)/librefs.a $(wildcard $(CORE)/*.h) refs_img.h
	$(CC) $(ALLCFLAGS) $(LDFLAGS) -o $@ tests/rb-imgcat.c $(B)/librefs.a $(CODEC_LIBS)

$(B)/rb-write: tests/rb-write.c $(CORE)/tests/refs_build.c $(CORE)/tests/refs_build_v1x.c $(B)/librefs.a \
		$(wildcard $(CORE)/tests/*.h)
	$(CC) $(ALLCFLAGS) $(LDFLAGS) $(LDFLAGS) -o $@ tests/rb-write.c $(CORE)/tests/refs_build.c $(CORE)/tests/refs_build_v1x.c \
		$(B)/librefs.a $(CODEC_LIBS)

# the version string is compiled into refs_tool.o: rebuild it when VERSION
# changes (an incremental build kept 1.5.0 after the 1.5.1 bump)
$(B)/obj/refs_tool.o: Makefile

$(B)/obj/%.o: %.c $(wildcard $(CORE)/*.h $(CORE)/tests/*.h) $(wildcard *.h) \
		kunit/test.h
	@mkdir -p $(dir $@)
	$(CC) $(ALLCFLAGS) -c -o $@ $<

$(B)/librefs.a: $(LIB_OBJ)
	$(AR) rcs $@ $^

$(B)/refs-kunit: $(TEST_OBJ) $(B)/librefs.a
	$(CC) $(ALLCFLAGS) $(LDFLAGS) $(LDFLAGS) -o $@ $(TEST_OBJ) $(B)/librefs.a $(CODEC_LIBS)

test: $(B)/refs-kunit
	TMPDIR="$${TMPDIR:-/tmp}" ./$(B)/refs-kunit

# Fuzzing: clang with libFuzzer, ASan and UBSan; separate objects. The
# core is compiled with REFS_FUZZING: checksums never reject (refs_util.h).
FUZZFLAGS := -std=gnu11 -D_GNU_SOURCE -DREFS_FUZZING -g -O1 -I$(CORE) -I. $(CODEC_CFLAGS) \
	     -I../fuzz -fsanitize=address,undefined -fno-sanitize-recover=all
FUZZ_TIME ?= 10
FUZZERS := fuzz_img fuzz_recover fuzz_log fuzz_usn fuzz_dev fuzz_vbr fuzz_supb fuzz_ckpt fuzz_page fuzz_btree fuzz_open fuzz_ns fuzz_data \
	   fuzz_part fuzz_compress fuzz_ea fuzz_efs fuzz_globals
FUZZ_EXTRA := $(CORE)/tests/refs_build.c $(CORE)/tests/refs_build_v1x.c $(CORE)/tests/refs_overlay.c

$(B)/fuzz_%: ../fuzz/fuzz_%.c $(LIB_SRC) $(FUZZ_EXTRA) $(wildcard $(CORE)/*.h) \
		$(wildcard $(CORE)/tests/*.h) ../fuzz/fuzz_common.h
	@mkdir -p $(B)/corpus/$*
	$(CLANG) $(FUZZFLAGS) -fsanitize=fuzzer -o $@ $< $(LIB_SRC) $(FUZZ_EXTRA) $(CODEC_LIBS)

fuzz-build: $(addprefix $(B)/,$(FUZZERS))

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
