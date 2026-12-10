# SPDX-License-Identifier: GPL-2.0-only
#
# The crash harness' C tool (spec 029 part F): logdev, the NBD server that
# records a write log. Output in $(B) (default build/).
B       ?= build
CC      ?= gcc
CFLAGS  ?= -O2 -g
WARN    := -Wall -Wextra -Werror -Wshadow -Wstrict-prototypes \
	   -Wmissing-prototypes -Wpointer-arith -Wvla -Wno-unused-parameter
USER    := ../../userspace
CORE    := ../../fs/refs

all: $(B)/logdev

$(B)/logdev: logdev.c $(USER)/refs_wlog.c $(USER)/refs_wlog.h
	@mkdir -p $(B)
	$(CC) -std=gnu11 -D_GNU_SOURCE $(WARN) -I$(CORE) -I$(USER) $(CFLAGS) \
		-o $@ logdev.c $(USER)/refs_wlog.c -lpthread

clean:
	rm -rf $(B)

.PHONY: all clean
