# SPDX-License-Identifier: GPL-2.0-only
# shellcheck shell=bash disable=SC2034
#
# kernels.sh: sourced by the release gate and the tests that boot kernels: the
# two long-term kernels a release is tested on. Look up the newest 6.18.x and
# 7.3.x on kernel.org at the start of every release (owner, 2026-12-27) and
# change them here only. Another version for one run: the variable.
REFS_K618=${REFS_K618:-6.18.71}
REFS_K73=${REFS_K73:-7.3.11}
