# SPDX-License-Identifier: GPL-2.0-only
#
# linux-refs top-level Makefile.
#
#   make lib       userspace library (userspace/build/librefs.a)
#   make test      KUnit-style unit tests in userspace
#   make tools     userspace tools (refs-info, refs-ls, refs-cat,
#                  refs-extract)
#   make install   the tools (and refs-fuse where libfuse 3.10+ is found),
#                  their manual pages and refs(5) below PREFIX
#                  (default /usr/local), with DESTDIR for staging
#   make uninstall removes exactly those files
#   make itest     integration tests on the lab images (tests/lab/itest.sh;
#                  ITEST_ARGS=--verify-images also checks their SHA256)
#   make itest-spaces  ReFS on Storage Spaces (spec 019): the lab pools of
#                 linux-storage-spaces through its sspaces-export
#   make itest-spaces-dm  the same pools through dm-sspaces in test VMs
#                 (spec 020; kernels built with SSPACES_DIR)
#   make itest-spaces-rw  ReFS writing on those pools (spec 056; test VMs,
#                 SPACES_RW_ARGS="--mnt DIR" or "--host" for no VM)
#   make itest-large  the 10 GiB lab images in cache/large
#                  (tests/lab/itest-large.sh)
#   make kmod      kernel module refs.ko (out of tree, KDIR=...)
#   make ktest     kernel module with the KUnit tests built in (needs a
#                  kernel with CONFIG_KUNIT); load it with scripts/kunit-host.sh
#   make quality   checkpatch --strict, kernel-doc, SPDX, sparse if installed
#   make fuzz      libFuzzer harness (clang), FUZZ_TIME seconds (default 30)
#   make clean

KDIR ?= /lib/modules/$(shell uname -r)/build
PREFIX ?= /usr/local
DESTDIR ?=
BINDIR := $(PREFIX)/bin
MANDIR := $(PREFIX)/share/man/man1
# mkfs.refs (spec 040) is a system tool: sbin and man8, so mkfs -t refs finds it
SBINDIR := $(PREFIX)/sbin
MAN8DIR := $(PREFIX)/share/man/man8
# the kernel driver's mount options (spec 042): refs(5)
MAN5DIR := $(PREFIX)/share/man/man5
ALL_TOOLS := refs-info refs-ls refs-cat refs-extract refs-recover refs-log refs-usn refs-fuse
# refs-fuse only where libfuse 3.10 or later is found (spec 007)
FUSE_OK := $(shell pkg-config --atleast-version=3.10 fuse3 2>/dev/null && echo y)
TOOLS := refs-info refs-ls refs-cat refs-extract refs-recover refs-log refs-usn $(if $(FUSE_OK),refs-fuse)
JOBS ?= $(shell nproc)

.PHONY: all lib test tools itest itest-spaces itest-spaces-dm itest-spaces-rw itest-large itest-replay itest-containers kmod ktest quality set-version check-version fuzz clean \
	install uninstall
all: lib test tools kmod

lib tools fuzz:
	$(MAKE) -C userspace -j$(JOBS) $@

# The tool tests run a test build of the tools (userspace/build/test): only
# it honours REFS_TEST_ANY_CONTAINER_SIZE, for the synthetic volumes
# (review N5); the installed tools never do
TESTB := userspace/build/test

test:
	$(MAKE) -C userspace -j$(JOBS) test tools
	$(MAKE) -C userspace -j$(JOBS) B=build/test \
		CFLAGS="-O2 -g -DREFS_TEST_HOOKS" tools
	tests/tools/refs-info-test.sh $(TESTB)
	tests/tools/refs-ls-test.sh $(TESTB)
	tests/tools/refs-cat-test.sh $(TESTB)
	tests/tools/refs-part-test.sh $(TESTB)
	tests/tools/refs-extract-test.sh $(TESTB)
	tests/tools/refs-fuse-test.sh $(TESTB)
	tests/tools/refs-fuse-rw-test.sh $(TESTB)
	tests/tools/refs-fuse-ea-test.sh $(TESTB)
	tests/tools/refs-fuse-stale-test.sh $(TESTB)
	tests/tools/refs-fuse-copy-test.sh $(TESTB)
	tests/tools/refs-fuse-dmg-test.sh $(TESTB)
	tests/tools/install-test.sh
	tests/tools/gate-scripts-test.sh
	tests/tools/refs-upgrade-man-test.sh userspace/build
	tests/tools/fsck-refs-test.sh userspace/build
	tests/tools/pingpong-test.sh $(TESTB)
	tests/upgrade/exit-codes.sh userspace/build
	tests/upgrade/old-records.sh userspace/build
	tests/mkfs/exit-codes.sh $(TESTB)
	tests/mkfs/testvals-gate.sh userspace/build
	cd tests/lab/w20 && python3 -I -m unittest discover -s . -p test_wincheck.py
	@# these two use the content rules of the Windows lab, which the public
	@# source does not have
	@if [ -f tests/lab/verify/labcontent.py ]; then \
		tests/crash/test-crash.sh && tests/lab/wfuzz/test-wfuzz.sh; \
	else \
		echo "tests/crash, tests/lab/wfuzz: skipped (no Windows lab files in this tree)"; \
	fi
	tests/soak/soak-args-test.sh
	@# the review findings' own tests (exit 77: skipped, e.g. no lab cache)
	@for t in tests/review/*.sh; do \
		out=$$("$$t" $(TESTB) 2>&1); rc=$$?; \
		case $$rc in 0) echo "$$t: pass" ;; 77) echo "$$t: skipped" ;; \
		*) echo "$$t: FAILED ($$rc)"; echo "$$out" | tail -15; \
		   exit 1 ;; esac; \
	done

# spec 006 FR-042: tools and manual pages only, nothing else
install: tools
	install -d "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(MANDIR)"
	install -m 0755 $(addprefix userspace/build/,$(TOOLS)) "$(DESTDIR)$(BINDIR)/"
	install -m 0644 $(addprefix man/,$(addsuffix .1,$(TOOLS))) "$(DESTDIR)$(MANDIR)/"
	install -d "$(DESTDIR)$(SBINDIR)" "$(DESTDIR)$(MAN8DIR)"
	install -m 0755 userspace/build/mkfs.refs "$(DESTDIR)$(SBINDIR)/"
	install -m 0644 man/mkfs.refs.8 "$(DESTDIR)$(MAN8DIR)/"
	install -d "$(DESTDIR)$(MAN5DIR)"
	install -m 0644 man/refs.5 "$(DESTDIR)$(MAN5DIR)/"
	install -m 0755 userspace/build/refs-upgrade "$(DESTDIR)$(SBINDIR)/"
	install -m 0644 man/refs-upgrade.8 "$(DESTDIR)$(MAN8DIR)/"
	install -m 0755 userspace/build/fsck.refs "$(DESTDIR)$(SBINDIR)/"
	install -m 0644 man/fsck.refs.8 "$(DESTDIR)$(MAN8DIR)/"

uninstall:
	rm -f $(addprefix "$(DESTDIR)$(BINDIR)"/,$(ALL_TOOLS)) \
		$(addprefix "$(DESTDIR)$(MANDIR)"/,$(addsuffix .1,$(ALL_TOOLS)))
	rm -f "$(DESTDIR)$(SBINDIR)/mkfs.refs" "$(DESTDIR)$(MAN8DIR)/mkfs.refs.8"
	rm -f "$(DESTDIR)$(MAN5DIR)/refs.5"
	rm -f "$(DESTDIR)$(SBINDIR)/refs-upgrade" "$(DESTDIR)$(MAN8DIR)/refs-upgrade.8"
	rm -f "$(DESTDIR)$(SBINDIR)/fsck.refs" "$(DESTDIR)$(MAN8DIR)/fsck.refs.8"

itest: test
	tests/lab/itest.sh $(ITEST_ARGS)

# the 10 GiB lab images (cache/large); hashes about 10 GiB per image
# spec 019: ReFS on the lab pools of linux-storage-spaces, through its
# sspaces-export (SSPACES_DIR, its tools built)
itest-spaces: tools
	tests/lab/itest-spaces.sh

# spec 020: the same pools through dm-sspaces and the kernel driver, in
# the test VMs (tests/kernel/build-kernel.sh VERSION KIND with SSPACES_DIR)
itest-spaces-dm:
	tests/lab/itest-spaces-dm.sh

# spec 056: ReFS writing on Storage Spaces (test VMs; --host for no VM)
itest-spaces-rw:
	tests/lab/itest-spaces-rw.sh $(SPACES_RW_ARGS)

# spec 021: the base lab images as VHDX, VHD and qcow2 (qemu-img), through
# the image layer and the tools
itest-containers: tools
	tests/lab/itest-containers.sh

itest-large: test
	tests/lab/itest-large.sh

# spec 041: R1 on the replay oracles (cache/unclean against cache/replayed)
itest-replay: tools
	tests/lab/itest-replay.sh

kmod:
	$(MAKE) -C $(KDIR) M=$(CURDIR)/fs/refs -j$(JOBS) modules

ktest:
	@grep -qE '^CONFIG_KUNIT=(y|m)' $(KDIR)/.config || \
		{ echo "ktest: $(KDIR) has no CONFIG_KUNIT; see specs/002 plan"; exit 1; }
	$(MAKE) -C $(KDIR) M=$(CURDIR)/fs/refs -j$(JOBS) REFS_KUNIT=y modules

quality:
	KDIR=$(KDIR) scripts/check-quality.sh

# the version of RELEASE-NOTES.md in the tools, the module and the manual
# pages; check-version only compares and fails when they differ
set-version:
	scripts/set-version.sh
check-version:
	scripts/set-version.sh --check

clean:
	$(MAKE) -C userspace clean
	-$(MAKE) -C $(KDIR) M=$(CURDIR)/fs/refs clean
