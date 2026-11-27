// SPDX-License-Identifier: GPL-2.0-only
/*
 * Shared LSM hook handlers for the ops (3.x) and list (4.2-6.7) backends.
 *
 * The backends only capture the previous hook into <name>_fn and rewrite the
 * slot; every handler body lives here.  static.c (6.8+) keeps its own
 * call-site handlers because it calls security_* directly instead of
 * replacing a dispatch slot.
 */
#ifndef __KSU_H_LSM_COMMON
#define __KSU_H_LSM_COMMON

static int (*task_fix_setuid_fn)(struct cred *new, const struct cred *old, int flags) __read_mostly = nullptr;
static __nocfi int ksu_task_fix_setuid(struct cred *new, const struct cred *old, int flags)
{
#ifndef CONFIG_KSU_SUSFS
	// see sys_setresuid
	if (flags == LSM_SETID_RES)
		ksu_handle_setresuid_cred(new, old);
#endif

	return task_fix_setuid_fn(new, old, flags);
}

#define RENAME_TYPE_4	struct inode *old_dir, struct dentry *old_dentry, struct inode *new_dir, struct dentry *new_dentry
#define RENAME_TYPE_5	RENAME_TYPE_4, unsigned int flags
static int (*inode_rename_fn)(RENAME_TYPE_5) __read_mostly = nullptr;
__overloaded static __nocfi int ksu_inode_rename_4(RENAME_TYPE_4)
{
	ksu_rename_observer(old_dentry, new_dentry);
	return ((typeof(ksu_inode_rename_4) *)inode_rename_fn)(old_dir, old_dentry, new_dir, new_dentry);
}
__overloaded static __nocfi int ksu_inode_rename_5(RENAME_TYPE_5)
{
	ksu_rename_observer(old_dentry, new_dentry);
	return ((typeof(ksu_inode_rename_5) *)inode_rename_fn)(old_dir, old_dentry, new_dir, new_dentry, flags);
}
#define ksu_inode_rename _Generic((security_inode_rename),		\
	int (*)(RENAME_TYPE_4) :ksu_inode_rename_4,			\
	int (*)(RENAME_TYPE_5) :ksu_inode_rename_5			\
)

static int (*file_permission_fn)(struct file *file, int mask) __read_mostly = nullptr;
static void *inode_setxattr_fn __read_mostly = nullptr;

/*
 * Permanent file_permission layer: carries both the init.rc read hook and
 * mount_hide's /proc mount filter, then chains the stock LSM hook. It stays
 * in place after the init.rc read hook retires, so mount_hide never bypasses
 * the stock check.
 */
static __nocfi int ksu_file_permission(struct file *file, int mask)
{
#ifndef CONFIG_KSU_SUSFS
	if (unlikely(ksu_vfs_read_hook))
		ksu_install_rc_hook(file);
#endif

	ksu_mount_hide_file_permission(file, mask);

	if (file_permission_fn)
		return file_permission_fn(file, mask);
	return 0;
}

static int (*bprm_set_creds_fn)(struct linux_binprm *bprm) __read_mostly = nullptr;
static __nocfi int ksu_bprm_set_creds(struct linux_binprm *bprm)
{
	if (likely(!is_init(current_cred())))
		goto capability_fn;

	if (!bprm->filename)
		goto capability_fn;

	if (!!strcmp(bprm->filename, "/data/adb/ksud"))
		goto capability_fn;

	pr_info("bprm_set_creds: escape init executing %s with pid: %d\n", bprm->filename, current->pid);
	escape_to_root_forced(); // give this context all permissions

capability_fn:
	return bprm_set_creds_fn(bprm);
}

#define SETPROCATTR_TYPE_task	struct task_struct *p, char *name, void *, size_t
#define SETPROCATTR_TYPE_name	const char *name, void *, size_t
#define SETPROCATTR_TYPE_lsm	const char *lsm, const char *name, void *, size_t
#define SETPROCATTR_TYPE_lsmid	int lsmid, const char *name, void *, size_t

static void *setprocattr_fn __read_mostly = nullptr;

__overloaded static __nocfi int ksu_setprocattr_task(struct task_struct *p, char *name, void *value, size_t size)
{
	int hide_ret = ksu_hide_setprocattr_inline(name, value, size);
	if (hide_ret)
		return hide_ret;
	return ((typeof(ksu_setprocattr_task) *)setprocattr_fn)(p, name, value, size);
}

__overloaded static __nocfi int ksu_setprocattr_new(const char *name, void *value, size_t size)
{
	int hide_ret = ksu_hide_setprocattr_inline(name, value, size);
	if (hide_ret)
		return hide_ret;
	return ((typeof(ksu_setprocattr_new) *)setprocattr_fn)(name, value, size);
}

__overloaded static __nocfi int ksu_setprocattr_lsm(const char *lsm, const char *name, void *value, size_t size)
{
	int hide_ret = ksu_hide_setprocattr_inline(name, value, size);
	if (hide_ret)
		return hide_ret;
	return ((typeof(ksu_setprocattr_lsm) *)setprocattr_fn)(lsm, name, value, size);
}

__overloaded static __nocfi int ksu_setprocattr_lsmid(int lsmid, const char *name, void *value, size_t size)
{
	int hide_ret = ksu_hide_setprocattr_inline(name, value, size);
	if (hide_ret)
		return hide_ret;
	return ((typeof(ksu_setprocattr_lsmid) *)setprocattr_fn)(lsmid, name, value, size);
}

#define ksu_setprocattr_overloaded _Generic((security_setprocattr),	\
	int (*)(SETPROCATTR_TYPE_task)  :ksu_setprocattr_task,		\
	int (*)(SETPROCATTR_TYPE_name)  :ksu_setprocattr_new,		\
	int (*)(SETPROCATTR_TYPE_lsm)   :ksu_setprocattr_lsm,		\
	int (*)(SETPROCATTR_TYPE_lsmid) :ksu_setprocattr_lsmid		\
)

struct mnt_idmap;
#define INODE_SETXATTR_TYPE_idmap	struct mnt_idmap *idmap, struct dentry *dentry, const char *name, const void *value, size_t size, int flags
__overloaded static __nocfi int ksu_inode_setxattr_idmap(INODE_SETXATTR_TYPE_idmap)
{
	int hide_ret = ksu_hide_setxattr_inline(name, value, size);
	if (hide_ret)
		return hide_ret;
	return ((typeof(ksu_inode_setxattr_idmap) *)inode_setxattr_fn)(idmap, dentry, name, value, size, flags);
}

struct user_namespace;
#define INODE_SETXATTR_TYPE_userns	struct user_namespace *mnt_userns, struct dentry *dentry, const char *name, const void *value, size_t size, int flags
__overloaded static __nocfi int ksu_inode_setxattr_userns(INODE_SETXATTR_TYPE_userns)
{
	int hide_ret = ksu_hide_setxattr_inline(name, value, size);
	if (hide_ret)
		return hide_ret;
	return ((typeof(ksu_inode_setxattr_userns) *)inode_setxattr_fn)(mnt_userns, dentry, name, value, size, flags);
}

#define INODE_SETXATTR_TYPE_legacy	struct dentry *dentry, const char *name, const void *value, size_t size, int flags
__overloaded static __nocfi int ksu_inode_setxattr_legacy(INODE_SETXATTR_TYPE_legacy)
{
	int hide_ret = ksu_hide_setxattr_inline(name, value, size);
	if (hide_ret)
		return hide_ret;
	return ((typeof(ksu_inode_setxattr_legacy) *)inode_setxattr_fn)(dentry, name, value, size, flags);
}

#define ksu_inode_setxattr_overloaded _Generic((security_inode_setxattr),	\
	int (*)(INODE_SETXATTR_TYPE_idmap)  :ksu_inode_setxattr_idmap,		\
	int (*)(INODE_SETXATTR_TYPE_userns) :ksu_inode_setxattr_userns,		\
	int (*)(INODE_SETXATTR_TYPE_legacy) :ksu_inode_setxattr_legacy		\
)

#endif /* __KSU_H_LSM_COMMON */
