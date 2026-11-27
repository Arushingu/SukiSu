#ifdef MODULE
#ifndef CONFIG_ARM64
#error "LKM is only supported on ARM64!"
#endif

// for OOT builds like on ddk, just enable everything
#ifndef CONFIG_KSU_HEURISTIC_IN_TREE_BUILD
	// #define LSM_USES_BRANCH_LINK 1
	#define CONFIG_KSU_LSM_SECURITY_HOOKS 1
	#define CONFIG_KSU_AUTO_HOOK 1
	#define CONFIG_KSU_FEATURE_ADBROOT 1
	#define CONFIG_KSU_THRONE_TRACKER_ALWAYS_THREADED 1
#endif // CONFIG_KSU_HEURISTIC_IN_TREE_BUILD

// for in-tree, this has to be detected
#ifndef CONFIG_KALLSYMS_ALL
#error "LKM requires KALLSYMS_ALL!"
#endif
#endif // MODULE

#include "include/prelude.h"

// KSU_AUTO_HOOK is the only configured switch. Pick the actual syscall
// backend here so the rest of the tree never sees a per-backend config.
// branch_link is ARM64-only and needs kallsyms; 3.4-3.9 keep the table.
#if defined(CONFIG_KSU_AUTO_HOOK)
#	if defined(CONFIG_ARM64) && defined(CONFIG_KALLSYMS) && \
	(LINUX_VERSION_CODE >= KERNEL_VERSION(3, 10, 0))
#		define KSU_HOOK_BRANCH_LINK 1
#	else
#		define KSU_HOOK_SYSCALL_TABLE 1
#	endif
#endif

#include "unity.h"
#include "boot.c"
#include "module.c"
