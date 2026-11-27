// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 \xx
 *
 * This file is a downstream extension and NOT affiliated, endorsed by,
 * or maintained by the official KernelSU developers.
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2 as
 * published by the Free Software Foundation.
 *
 */

#if !defined(CONFIG_ARM64)
#error "automated LSM hooking on 6.8+ is only for ARM64!"
#endif

#if !defined(CONFIG_KALLSYMS)
#error "automated LSM hooking on 6.8+ requires kallsyms!"
#endif

// security.c hijack for 6.8+

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0)
extern int vfs_rename(struct renamedata *rd);
static int ksu_vfs_rename(struct renamedata *rd)
{
	int ret = vfs_rename(rd);
	if (!ret)
		ksu_rename_observer(rd->old_dentry, rd->new_dentry);
	return ret;
}
#endif

#include "common.h"

#define __AARCH64_setresuid 147
static void *aarch64_setresuid __read_mostly = nullptr;
asmlinkage long hook_aarch64_setresuid(const struct pt_regs *regs)
{
	extern long __arm64_sys_setresuid(const struct pt_regs *regs);
	const struct cred old = *current_cred();

	long ret = __arm64_sys_setresuid(regs);
	if (!ret)
		ksu_handle_setresuid_cred(current_cred(), &old);
	return ret;
}

#ifdef CONFIG_COMPAT
#define __ARMEABI_setresuid 208
static void *armeabi_setresuid __read_mostly = nullptr;
asmlinkage long hook_armeabi_setresuid(const struct pt_regs *regs)
{
	extern long __arm64_sys_setresuid(const struct pt_regs *regs);
	const struct cred old = *current_cred();

	long ret = __arm64_sys_setresuid(regs);
	if (!ret)
		ksu_handle_setresuid_cred(current_cred(), &old);
	return ret;
}
#endif

#define __ksym_size(callsite)	ksu_get_ksym_size(callsite, (256 * sizeof(uint32_t)))
static void print_branch_targets(uintptr_t callsite, uintptr_t symbol_addr, char *hook_name)
{
	char buf1[KSYM_SYMBOL_LEN];
	sprint_symbol_no_offset(buf1, symbol_addr);
	pr_info("LSM: Initializing hook for %s -> %s \n", buf1, hook_name);
}
#define patch_arm64_branches_trampolined(callsite, symbol_addr, hook) ({					\
	print_branch_targets(callsite, symbol_addr, #hook);							\
	arm64_branch_patch_trampolined(callsite, __ksym_size(callsite), symbol_addr, (uintptr_t)hook, true);	\
})

static void __init ksu_lsm_hook_init(void)
{
	int ret;
	uintptr_t target_callsite;
	uintptr_t symbol_addr;

	/* 6.8+ calls the security_* body directly; capture it as the tail call. */
	task_fix_setuid_fn = security_task_fix_setuid;
	inode_rename_fn = security_inode_rename;
	file_permission_fn = security_file_permission;
	setprocattr_fn = (void *)security_setprocattr;
	inode_setxattr_fn = (void *)security_inode_setxattr;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 12, 0) 
	target_callsite = kallsyms_lookup_retry("filename_renameat2", lookup_noscan); // k7.0
	if (!target_callsite)
		target_callsite = kallsyms_lookup_retry("do_renameat2");
	symbol_addr = kallsyms_lookup_retry("vfs_rename");
	ret = patch_arm64_branches_trampolined(target_callsite, symbol_addr, ksu_vfs_rename);
	pr_info("LSM: vfs_rename: ret %d \n", ret);
	if (!ret)
		goto rename_hook_done;
#endif // > 5.12
	target_callsite = kallsyms_lookup_retry("vfs_rename2", lookup_noscan); // vfs2
	if (!target_callsite)
		target_callsite = kallsyms_lookup_retry("vfs_rename");
	symbol_addr = kallsyms_lookup_retry("security_inode_rename");
	ret = patch_arm64_branches_trampolined(target_callsite, symbol_addr, ksu_inode_rename);
	pr_info("LSM: security_inode_rename: ret %d \n", ret);
rename_hook_done:

	target_callsite = kallsyms_lookup_retry("__sys_setresuid");
	if (!target_callsite)
		target_callsite = kallsyms_lookup_retry("__arm64_sys_setresuid");
	symbol_addr = kallsyms_lookup_retry("security_task_fix_setuid");
	ret = patch_arm64_branches_trampolined(target_callsite, symbol_addr, ksu_task_fix_setuid);
	if (ret) {
		pr_info("LSM: security_task_fix_setuid: err: %d ! fallback to sys_setresuid!\n", ret);
#ifndef CONFIG_KSU_SUSFS
		replace_syscall((void *)&aarch64_setresuid, __AARCH64_setresuid, (void *)hook_aarch64_setresuid, native_sct);
	#ifdef CONFIG_COMPAT
		replace_syscall((void *)&armeabi_setresuid, __ARMEABI_setresuid, (void *)hook_armeabi_setresuid, compat_sct);
	#endif
#endif // CONFIG_KSU_SUSFS
	} else
		pr_info("LSM: security_task_fix_setuid: ret %d \n", ret);

#ifndef CONFIG_KSU_SUSFS
	/*
	 * One choke point for read/write/readv/writev: security_file_permission
	 * is called from rw_verify_area(). This also carries the init.rc read
	 * hook that used to live on sys_read.
	 */
	target_callsite = kallsyms_lookup_retry("rw_verify_area");
	symbol_addr = kallsyms_lookup_retry("security_file_permission");
	ret = patch_arm64_branches_trampolined(target_callsite, symbol_addr, ksu_file_permission);
	pr_info("LSM: security_file_permission: ret %d \n", ret);
#endif

}

// see selinux_hide.c
static void ksu_decide_inode_setxattr(bool sh_hooked)
{
	if (sh_hooked)
		return;
	inode_setxattr_fn = (void *)security_inode_setxattr;
	uintptr_t target_callsite = kallsyms_lookup_retry("__vfs_setxattr_locked"); // exported symbol
	uintptr_t symbol_addr = kallsyms_lookup_retry("security_inode_setxattr");
	int ret = patch_arm64_branches_trampolined(target_callsite, symbol_addr, ksu_inode_setxattr_overloaded);
	pr_info("LSM: security_inode_setxattr: ret %d \n", ret);
}

static void ksu_decide_setprocattr(bool sh_hooked)
{
	if (sh_hooked)
		return;
	setprocattr_fn = (void *)security_setprocattr;
	uintptr_t target_callsite = kallsyms_lookup_retry("proc_pid_attr_write"); // fn ptr on dispatch table
	uintptr_t symbol_addr = kallsyms_lookup_retry("security_setprocattr");
	int ret = patch_arm64_branches_trampolined(target_callsite, symbol_addr, ksu_setprocattr_overloaded);
	pr_info("LSM: security_setprocattr: ret %d \n", ret);
}

#undef patch_arm64_branches_trampolined
#undef __ksym_size

#undef INODE_SETXATTR_TYPE_idmap
#undef INODE_SETXATTR_TYPE_userns
#undef INODE_SETXATTR_TYPE_idmap
#undef ksu_inode_setxattr_overloaded

#undef SETPROCATTR_TYPE_lsmid
#undef SETPROCATTR_TYPE_lsm
#undef SETPROCATTR_TYPE_name
#undef ksu_setprocattr_overloaded

