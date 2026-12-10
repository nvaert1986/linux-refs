# SPDX-License-Identifier: GPL-2.0-only
#
# soak-args.sh: the stress-ng and fio command lines of the soak runs (specs
# 037 and 038), shared by fuse-soak.sh and kernel-soak.sh. Sourced.
#
# soak_stress DIR SECONDS SEED: prints the stress-ng arguments (one per
# line): the file system stressors dir, dentry, link, rename, xattr,
# fallocate, iomix and hdd, one instance each (8 workers), a fixed seed,
# hdd with --verify. REFS_SOAK_STRESSORS (words) replaces the stressor
# list, for a measurement of some of them (write performance).
# soak_fio DIR SECONDS SEED: prints the fio arguments: random overwrites of
# 4 to 64 KiB blocks in two 32 MiB files (one per job), every block checked
# with crc32c while the job runs (verify_backlog) and a fatal verify error.
# The job name must not name anything in fio's working folder: without a
# filename fio uses the job name itself as the file of every job when a
# path of that name exists and is not a regular file. The kernel soak runs
# fio in the mount root, which holds the folder "soak": with the job name
# "soak" both jobs shared one file, and a verify read that raced the other
# job's write of the same block failed (also on tmpfs; 038 IMPL-NOTES).
# soak_fio_files LOG: 0 when the fio log shows one laid-out file per job.
#
# The refusals a 2.1 writer answers on purpose, which the stressors report
# as failures (soak_expected): EOPNOTSUPP ("not supported yet", for example
# a record with too many runs or names, a folder table of two levels),
# EBUSY (a name held by a pending delete), EXDEV (stress-ng links across
# file systems), ENOTEMPTY (a folder whose rmdir was refused before),
# EPERM (the read-only attribute, chmod rules), ENOSPC (the first
# metadata container is full, Q-097 (1): refused before the change; on
# 64 KiB volumes after some hundred folders) and errno 0 (stress-ng's link
# stressor prints 0 for a refused link). For the xattr stressor also E2BIG:
# its values at the VFS limit of 64 KiB are refused by the VFS before the
# driver, so an XATTR_CREATE of such a name cannot answer EEXIST.

soak_stress() {
	local -a sel
	if [[ -n ${REFS_SOAK_STRESSORS:-} ]]; then
		read -ra sel <<<"$REFS_SOAK_STRESSORS"
	else
		sel=(--dir 1 --dentry 1 --link 1 --rename 1 --xattr 1
			--fallocate 1 --fallocate-bytes 16M --iomix 1
			--iomix-bytes 16M --hdd 1 --hdd-bytes 32M --verify)
	fi
	printf '%s\n' --temp-path "$1" --timeout "${2}s" --seed "$3" \
		"${sel[@]}" --metrics-brief
}

soak_fio() {
	printf '%s\n' --name=fiojob --directory="$1" --ioengine=psync \
		--rw=randwrite --bsrange=4k-64k --size=32M --numjobs=2 \
		--fallocate=none --overwrite=1 --verify=crc32c --verify_backlog=64 \
		--verify_fatal=1 --do_verify=1 --time_based --runtime="$2" \
		--randseed="$3" --group_reporting --verify_state_save=0
}

soak_fio_files() {
	[[ $(grep -c 'Laying out IO file' "$1") -eq 2 ]]
}

# soak_expected LOG: 0 when every "fail:" line of a stress-ng log names
# one of the refusals above, else 1 (the lines that do not are printed)
soak_expected() {
	local bad
	bad=$(grep -E 'stress-ng: fail:' "$1" |
		grep -vE 'errno=(95|16|18|39|28|1|0) ' |
		grep -vE 'xattr: .*errno=7 ')
	[[ -z $bad ]] && return 0
	printf '%s\n' "$bad" | head -20
	return 1
}
