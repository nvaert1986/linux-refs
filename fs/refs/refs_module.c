// SPDX-License-Identifier: GPL-2.0-only
/*
 * refs_module.c - module entry points: registers the read-only filesystem
 * type "refs" (spec 008). In test builds the KUnit suites run when the
 * module loads or at boot.
 */
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/module.h>

#include "refs_fs.h"
#include "refs_vbr.h"
#include "refs_wver.h"

static int __init refs_init(void)
{
	int ret = refs_inode_cache_init();

	if (ret)
		return ret;
	ret = register_filesystem(&refs_fs_type);
	if (ret)
		refs_inode_cache_destroy();
	return ret;
}

static void __exit refs_exit(void)
{
	unregister_filesystem(&refs_fs_type);
	refs_inode_cache_destroy();
}

module_init(refs_init);
module_exit(refs_exit);

/*
 * For the test VMs only (tests/kernel): synthetic volumes have containers
 * smaller than the 64 MiB Windows writes (refs_vbr.c). Off by default;
 * read-only once loaded (refs.test_any_container_size=1 at boot or load).
 */
module_param_named(test_any_container_size, refs_vbr_any_container_size,
		   bool, 0444);
MODULE_PARM_DESC(test_any_container_size,
		 "tests only: accept container sizes other than 64 MiB");

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Microsoft ReFS support");
/* the release (userspace/Makefile VERSION): modinfo names it */
MODULE_VERSION("2.0.0-beta10");
