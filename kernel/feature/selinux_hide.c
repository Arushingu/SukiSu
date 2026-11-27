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

/**
 *  NOTE: this isnt the fullblown thing like upstream's where we straight up backport
 *  SELinux. This is just questionable to do when we want to support a plethora of
 *  non-standard kernels.
 *
 *  While what we are doing here is kinda improper, for most cases this should be
 *  more than enough.
 *
 *  this will hook the ff:
 *	sel_open_handle_status
 *	selinux_transaction_write
 *	selinux_setprocattr
 *	slow_avc_audit (attempt, not available upstream)
 *
 *  our goal for this one is to be self contained as much as possible
 *  with only one call from ksu's initcall.
 *
 *  The hidden type/rule list is immutable, RCU published and only replaced as
 *  a whole. The previous hazard pointer implementation had to busy wait on
 *  every CPU and even called kick_all_cpus_sync() in the read path, which is
 *  both slow and broken on PREEMPT_RT / !SMP builds.
 */

/* enabled by default */
bool ksu_selinux_hide_enabled __read_mostly = true;

/* the page we serve to unprivileged readers of /sys/fs/selinux/status */
struct page *ksu_fake_status_page __read_mostly = NULL;

struct ksu_sepol_hide_set {
	struct rcu_head rcu;
	u32 count;
	size_t len;
	char data[];
};

static struct ksu_sepol_hide_set __rcu *ksu_hide_types __read_mostly;
static struct ksu_sepol_hide_set __rcu *ksu_hide_rules __read_mostly;
static DEFINE_MUTEX(ksu_hide_list_lock);

/* selinuxfs nodes, resolved once before any hook is installed */
static struct inode *ksu_sel_context_inode __read_mostly;
static struct inode *ksu_sel_access_inode __read_mostly;
static struct file_operations *ksu_sel_context_fops __read_mostly;
static struct file_operations *ksu_sel_access_fops __read_mostly;

static void ksu_maybe_resolve_selinuxfs_nodes(void);

static void ksu_sepol_hide_free_rcu(struct rcu_head *head)
{
	kfree(container_of(head, struct ksu_sepol_hide_set, rcu));
}

static struct ksu_sepol_hide_set *ksu_sepol_hide_set_grow(const struct ksu_sepol_hide_set *cur,
							  size_t add)
{
	struct ksu_sepol_hide_set *new_set;
	size_t len = cur ? cur->len : 0;
	size_t total;

	if (add > (size_t)-1 - sizeof(*new_set) - len)
		return NULL;

	total = sizeof(*new_set) + len + add;
	new_set = kmalloc(total, GFP_KERNEL);
	if (!new_set)
		return NULL;

	new_set->count = cur ? cur->count : 0;
	new_set->len = len + add;
	if (cur && len)
		memcpy(new_set->data, cur->data, len);

	return new_set;
}

static bool ksu_sepol_hide_set_contains(const struct ksu_sepol_hide_set *set,
					const char *name, size_t len)
{
	size_t off = 0;
	u32 i;

	if (!set || !len)
		return false;

	for (i = 0; i < set->count && off < set->len; i++) {
		const char *cur = set->data + off;
		size_t cur_len = strlen(cur);

		if (cur_len == len && !memcmp(cur, name, len))
			return true;

		off += cur_len + 1;
	}

	return false;
}

static bool ksu_sepol_hide_rule_contains(const struct ksu_sepol_hide_set *set,
					 const char *src, size_t src_len,
					 const char *tgt, size_t tgt_len)
{
	size_t off = 0;
	u32 i;

	if (!set || !src_len || !tgt_len)
		return false;

	for (i = 0; i < set->count && off < set->len; i++) {
		const char *cur_src = set->data + off;
		size_t cur_src_len = strlen(cur_src);
		const char *cur_tgt;
		size_t cur_tgt_len;

		off += cur_src_len + 1;
		if (off >= set->len)
			break;

		cur_tgt = set->data + off;
		cur_tgt_len = strlen(cur_tgt);
		off += cur_tgt_len + 1;

		if (cur_src_len == src_len && !memcmp(cur_src, src, src_len) &&
		    cur_tgt_len == tgt_len && !memcmp(cur_tgt, tgt, tgt_len))
			return true;
	}

	return false;
}

static void ksu_sepol_hide_publish(struct ksu_sepol_hide_set __rcu **slot,
				   struct ksu_sepol_hide_set *new_set)
{
	struct ksu_sepol_hide_set *old;

	old = rcu_dereference_protected(*slot, lockdep_is_held(&ksu_hide_list_lock));
	rcu_assign_pointer(*slot, new_set);
	if (old)
		call_rcu(&old->rcu, ksu_sepol_hide_free_rcu);
}

void ksu_selinux_hide_add_type(const char *type)
{
	struct ksu_sepol_hide_set *cur, *new_set;
	char *dst;
	size_t len;

	if (!type)
		return;

	len = strlen(type);
	/* a type name is a single token: no ':' / whitespace allowed */
	if (!len || len > 255 || memchr(type, ':', len) || memchr(type, ' ', len) ||
	    memchr(type, '\t', len))
		return;

	mutex_lock(&ksu_hide_list_lock);

	cur = rcu_dereference_protected(ksu_hide_types, lockdep_is_held(&ksu_hide_list_lock));
	if (ksu_sepol_hide_set_contains(cur, type, len))
		goto out_unlock;

	new_set = ksu_sepol_hide_set_grow(cur, len + 1);
	if (!new_set)
		goto out_unlock;

	dst = new_set->data + (cur ? cur->len : 0);
	memcpy(dst, type, len);
	dst[len] = '\0';
	new_set->count++;

	ksu_sepol_hide_publish(&ksu_hide_types, new_set);
	pr_info("selinux_hide: tracking type %s\n", type);

out_unlock:
	mutex_unlock(&ksu_hide_list_lock);
}

void ksu_selinux_hide_add_rule(const char *src, const char *tgt)
{
	struct ksu_sepol_hide_set *cur, *new_set;
	char *dst;
	size_t src_len, tgt_len;

	if (!src || !tgt)
		return;

	src_len = strlen(src);
	tgt_len = strlen(tgt);
	if (!src_len || !tgt_len || src_len > 255 || tgt_len > 255 ||
	    memchr(src, ':', src_len) || memchr(tgt, ':', tgt_len))
		return;

	mutex_lock(&ksu_hide_list_lock);

	cur = rcu_dereference_protected(ksu_hide_rules, lockdep_is_held(&ksu_hide_list_lock));
	if (ksu_sepol_hide_rule_contains(cur, src, src_len, tgt, tgt_len))
		goto out_unlock;

	new_set = ksu_sepol_hide_set_grow(cur, src_len + 1 + tgt_len + 1);
	if (!new_set)
		goto out_unlock;

	dst = new_set->data + (cur ? cur->len : 0);
	memcpy(dst, src, src_len);
	dst[src_len] = '\0';
	memcpy(dst + src_len + 1, tgt, tgt_len);
	dst[src_len + 1 + tgt_len] = '\0';
	new_set->count++;

	ksu_sepol_hide_publish(&ksu_hide_rules, new_set);
	pr_info("selinux_hide: tracking rule %s %s\n", src, tgt);

out_unlock:
	mutex_unlock(&ksu_hide_list_lock);
}

/*
 * Translates an applied sepolicy command into hide list entries.
 *
 * GENFSCON takes (name, path, context) - the second argument is a path, not a
 * type, so it must not be turned into a rule pair (the old argc based code did
 * exactly that and poisoned the rule list with garbage).
 */
void ksu_add_shit_to_list(u32 cmd, const char *const args[])
{
	if (!args || !args[0])
		return;

	switch (cmd) {
	case KSU_SEPOLICY_CMD_TYPE:
	case KSU_SEPOLICY_CMD_TYPE_ATTR:
	case KSU_SEPOLICY_CMD_TYPE_STATE:
	case KSU_SEPOLICY_CMD_ATTR:
		ksu_selinux_hide_add_type(args[0]);
		break;
	case KSU_SEPOLICY_CMD_NORMAL_PERM:
	case KSU_SEPOLICY_CMD_XPERM:
	case KSU_SEPOLICY_CMD_TYPE_TRANSITION:
	case KSU_SEPOLICY_CMD_TYPE_CHANGE:
		if (args[1])
			ksu_selinux_hide_add_rule(args[0], args[1]);
		break;
	default:
		break;
	}
}

/*
 * SELinux context      : user:role:type[:mls]
 * avc audit record      : ... scontext=user:role:type:mls tcontext=...
 * selinuxfs access node : "scon tcon class perms"
 * single context        : user:role:type:mls
 *
 * Return the type field and its length, NULL if this is not a context.
 */
static const char *ksu_sepol_ctx_type(const char *s, size_t len, size_t *type_len)
{
	const char *p = s;
	const char *end = s + len;
	const char *type = NULL;
	int colons = 0;

	while (p < end && *p) {
		if (*p == ':') {
			colons++;
			if (colons == 2) {
				type = p + 1;
				break;
			}
		}
		p++;
	}

	if (colons != 2)
		return NULL;

	p = type;
	while (p < end && *p && *p != ':')
		p++;

	/* a context always has an MLS/level field after the type */
	if (p >= end || *p != ':' || p == type)
		return NULL;

	*type_len = p - type;
	return type;
}

static const char *ksu_sepol_find_value(const char *s, size_t len, const char *tag,
					size_t *value_len)
{
	size_t tag_len = strlen(tag);
	size_t i;

	if (!s || len <= tag_len)
		return NULL;

	for (i = 0; i + tag_len < len; i++) {
		const char *value;
		size_t value_size = 0;

		if (s[i] != tag[0] || memcmp(s + i, tag, tag_len))
			continue;

		value = s + i + tag_len;
		while (i + tag_len + value_size < len && value[value_size] &&
		       value[value_size] != ' ' && value[value_size] != '\t' &&
		       value[value_size] != '\n' && value[value_size] != '\r')
			value_size++;

		if (!value_size)
			return NULL;

		*value_len = value_size;
		return value;
	}

	return NULL;
}

static void ksu_sepol_extract_plain_contexts(const char *str, size_t limit,
					     const char **sctx, size_t *sctx_len,
					     const char **tctx, size_t *tctx_len,
					     bool two_contexts)
{
	const char *p, *end = str + limit;
	size_t len;

	/* plain "scon tcon class perm" (selinuxfs access/relabel/user nodes) */
	p = str;
	while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'))
		p++;

	len = 0;
	while (p + len < end && p[len] && p[len] != ' ' && p[len] != '\t' &&
	       p[len] != '\n' && p[len] != '\r')
		len++;
	if (!len)
		return;

	*sctx = p;
	*sctx_len = len;

	if (!two_contexts)
		return;

	p += len;
	while (p < end && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r'))
		p++;

	len = 0;
	while (p + len < end && p[len] && p[len] != ' ' && p[len] != '\t' &&
	       p[len] != '\n' && p[len] != '\r')
		len++;
	if (!len)
		return;

	*tctx = p;
	*tctx_len = len;
}

static void ksu_sepol_extract_contexts(const char *str, size_t limit,
				       const char **sctx, size_t *sctx_len,
				       const char **tctx, size_t *tctx_len)
{
	*sctx = ksu_sepol_find_value(str, limit, "scontext=", sctx_len);
	*tctx = ksu_sepol_find_value(str, limit, "tcontext=", tctx_len);
	if (*sctx || *tctx)
		return;

	ksu_sepol_extract_plain_contexts(str, limit, sctx, sctx_len, tctx,
					 tctx_len, true);
}

static bool ksu_should_destroy_context_parts(const char *sctx, size_t sctx_len,
					     const char *tctx, size_t tctx_len,
					     bool types_only)
{
	const struct ksu_sepol_hide_set *types;
	const struct ksu_sepol_hide_set *rules;
	const char *stype = NULL, *ttype = NULL;
	size_t stype_len = 0, ttype_len = 0;
	bool hit = false;

	if (sctx)
		stype = ksu_sepol_ctx_type(sctx, sctx_len, &stype_len);
	if (tctx)
		ttype = ksu_sepol_ctx_type(tctx, tctx_len, &ttype_len);
	if (!stype)
		return false;

	rcu_read_lock();

	types = rcu_dereference(ksu_hide_types);
	if (types && ksu_sepol_hide_set_contains(types, stype, stype_len)) {
		hit = true;
		goto out;
	}

	if (types_only)
		goto out;

	if (types && ttype && ksu_sepol_hide_set_contains(types, ttype, ttype_len)) {
		hit = true;
		goto out;
	}

	rules = rcu_dereference(ksu_hide_rules);
	if (rules && ttype &&
	    ksu_sepol_hide_rule_contains(rules, stype, stype_len, ttype, ttype_len))
		hit = true;

out:
	rcu_read_unlock();
	return hit;
}

bool ksu_should_destroy_context(const char *str, size_t limit, bool types_only)
{
	const char *sctx = NULL, *tctx = NULL;
	size_t sctx_len = 0, tctx_len = 0;

	if (!str || !limit)
		return false;

	ksu_sepol_extract_contexts(str, limit, &sctx, &sctx_len, &tctx, &tctx_len);

	return ksu_should_destroy_context_parts(sctx, sctx_len, tctx, tctx_len,
						types_only);
}

/*
 * Transaction nodes are parsed by SELinuxFS itself, not by the AVC/setxattr
 * scanners. Match those parser boundaries exactly:
 *   /context: one C string, ignore bytes after the first NUL
 *   /access : "scon tcon class ...", ignore every field after tcon
 * Do not look for scontext=/tcontext= tags or scan a tail the kernel parser
 * would never consume; doing so turns an otherwise ignored suffix into an
 * observable KSU-only rejection.
 */
bool ksu_should_destroy_transaction_context(const char *str, size_t limit,
					    bool access_node)
{
	const char *sctx = NULL, *tctx = NULL;
	size_t sctx_len = 0, tctx_len = 0;

	if (!str || !limit)
		return false;

	ksu_sepol_extract_plain_contexts(str, limit, &sctx, &sctx_len, &tctx,
					 &tctx_len, access_node);

	return ksu_should_destroy_context_parts(sctx, sctx_len, tctx, tctx_len,
						!access_node);
}

bool ksu_selinux_hide_is_context_inode(const struct inode *inode)
{
	if (!inode)
		return false;

	if (unlikely(!READ_ONCE(ksu_sel_context_inode)))
		ksu_maybe_resolve_selinuxfs_nodes();

	return inode == READ_ONCE(ksu_sel_context_inode);
}

bool ksu_selinux_hide_is_access_inode(const struct inode *inode)
{
	if (!inode)
		return false;

	if (unlikely(!READ_ONCE(ksu_sel_access_inode)))
		ksu_maybe_resolve_selinuxfs_nodes();

	return inode == READ_ONCE(ksu_sel_access_inode);
}

/* selinux_setprocattr handler */
int ksu_hide_setprocattr_inline(const char *name, const void *value, size_t size)
{
	const char *str = value;

	if (unlikely(!ksu_selinux_hide_enabled))
		return 0;

	/* only hook when seccomp is enabled */
	if (!ksu_is_seccomp_enabled())
		return 0;

	/* only appuid */
	if (current_uid().val < 10000)
		return 0;

	if (!size || !str || !str[0] || !name)
		return 0;

	if (memcmp(name, "current", sizeof("current")))
		return 0;

	if (!ksu_should_destroy_context(str, size, true))
		return 0;

	pr_info_ratelimited("selinux_hide: setprocattr rejected: %.*s\n",
			    (int)min_t(size_t, size, 128), str);
	return -EINVAL;
}

int ksu_hide_setxattr_inline(const char *name, const void *value, size_t size)
{
	const char *str = value;

	if (unlikely(!ksu_selinux_hide_enabled))
		return 0;

	if (!ksu_is_seccomp_enabled())
		return 0;

	if (current_uid().val < 10000)
		return 0;

	if (!size || !str || !str[0] || !name)
		return 0;

	if (memcmp(name, "security.selinux", sizeof("security.selinux")))
		return 0;

	if (!ksu_should_destroy_context(str, size, true))
		return 0;

	pr_info_ratelimited("selinux_hide: inode_setxattr rejected: %.*s\n",
			    (int)min_t(size_t, size, 128), str);
	return -EINVAL;
}

/* selinux_transaction_write hijack */
static ssize_t (*selinux_transaction_write_fn)(struct file *file, const char __user *buf,
					       size_t size, loff_t *pos) __read_mostly = NULL;

/*
 * security_compute_av_user() stamps every /sys/fs/selinux/access reply with the
 * current policy generation. Publish the boot time value instead so an app
 * cannot tell that the policy has been patched by simply reading it back.
 */
static ssize_t ksu_selinux_hide_fake_access_seqno(struct file *file, ssize_t ret)
{
	struct simple_transaction_argresp *ar = file->private_data;
	u32 allowed, ff, auditallow, auditdeny, seqno, flags;
	int len;

	if (!ar)
		return ret;

	if (sscanf(ar->data, "%x %x %x %x %u %x", &allowed, &ff, &auditallow,
		   &auditdeny, &seqno, &flags) != 6)
		return ret;

	if (seqno == KSU_SELINUX_FAKE_SEQNO)
		return ret;

	len = scnprintf(ar->data, SIMPLE_TRANSACTION_LIMIT, "%x %x %x %x %u %x",
			allowed, ff, auditallow, auditdeny, KSU_SELINUX_FAKE_SEQNO, flags);

	/* publish the payload before the size, same ordering as simple_transaction_set */
	smp_wmb();
	WRITE_ONCE(ar->size, len);

	return ret;
}

static __nocfi ssize_t ksu_selinux_transaction_write(struct file *file, const char __user *buf,
						     size_t size, loff_t *pos)
{
	struct inode *inode = file_inode(file);
	ssize_t ret;
	char kbuf[128];
	char *tx;
	size_t len;
	bool check;
	bool context_node = false;
	bool access_node = false;
	bool hidden = false;

	check = ksu_selinux_hide_enabled && ksu_is_seccomp_enabled() &&
		current_uid().val >= 10000;
	if (check) {
		context_node = ksu_selinux_hide_is_context_inode(inode);
		access_node = ksu_selinux_hide_is_access_inode(inode);
		check = context_node || access_node;
	}

	if (check) {
		len = min(size, sizeof(kbuf) - 1);
		if (!copy_from_user(kbuf, buf, len)) {
			kbuf[len] = '\0';
			hidden = ksu_should_destroy_transaction_context(kbuf, len,
								       access_node);
		}
	}

	/*
	 * Stock selinux_transaction_write() calls simple_transaction_get()
	 * before write_op() validates the payload. That allocation is what
	 * makes a second write on the same fd return -EBUSY, even when the
	 * first write's context is rejected. A hidden payload must consume the
	 * transaction and then fail before write_op(), never the other way
	 * around: an early -EINVAL leaves the fd reusable and is an observable
	 * ordering difference. Non-hidden payloads still run the original
	 * handler unchanged.
	 */
	if (hidden) {
		tx = simple_transaction_get(file, buf, size);
		if (IS_ERR(tx))
			return PTR_ERR(tx);

		pr_info_ratelimited("selinux_hide: transaction_write rejected: %s\n", kbuf);
		return -EINVAL;
	}

	ret = selinux_transaction_write_fn(file, buf, size, pos);
	if (ret <= 0 || !access_node)
		return ret;

	return ksu_selinux_hide_fake_access_seqno(file, ret);
}

static int ksu_resolve_selinuxfs_node(const char *path_str, struct inode **out_inode,
				      struct file_operations **out_fops)
{
	struct path path;
	struct inode *inode;
	int err;

	err = kern_path(path_str, LOOKUP_FOLLOW, &path);
	if (err)
		return err;

	if (!path.dentry || !d_inode(path.dentry)) {
		path_put(&path);
		return -ENOENT;
	}

	inode = d_inode(path.dentry);
	if (!inode->i_fop) {
		path_put(&path);
		return -ENOENT;
	}

	*out_inode = inode;
	if (out_fops)
		*out_fops = (struct file_operations *)inode->i_fop;

	path_put(&path);
	return 0;
}

/*
 * selinuxfs is mounted by userspace init, which runs after us, so this can
 * legitimately fail early. Both fops patching and the inode identity checks
 * depend on it, so the init thread waits for it and the hot path re-tries on
 * demand (only until the first success).
 */
static DEFINE_MUTEX(ksu_sel_nodes_lock);

static int ksu_resolve_selinuxfs_nodes(void)
{
	int err, err2;

	err = ksu_resolve_selinuxfs_node("/sys/fs/selinux/context", &ksu_sel_context_inode,
					 &ksu_sel_context_fops);
	err2 = ksu_resolve_selinuxfs_node("/sys/fs/selinux/access", &ksu_sel_access_inode,
					  &ksu_sel_access_fops);

	if (err || err2)
		return err ? err : err2;

	return 0;
}

static void ksu_maybe_resolve_selinuxfs_nodes(void)
{
	if (READ_ONCE(ksu_sel_context_inode) && READ_ONCE(ksu_sel_access_inode))
		return;

	/* never block a write while another task is already resolving */
	if (!mutex_trylock(&ksu_sel_nodes_lock))
		return;

	if (!ksu_sel_context_inode || !ksu_sel_access_inode)
		ksu_resolve_selinuxfs_nodes();

	mutex_unlock(&ksu_sel_nodes_lock);
}

static int ksu_patch_transaction_write(struct file_operations *fops)
{
	int ret;

	if (!fops || !fops->write)
		return -ENOENT;

	if (fops->write == ksu_selinux_transaction_write)
		return 0;

	if (!selinux_transaction_write_fn) {
		selinux_transaction_write_fn = fops->write;
		pr_info("selinux_hide: found transaction_ops->write at 0x%lx\n",
			(uintptr_t)fops->write);
	}

	ret = patch_ro_slot((uintptr_t)&fops->write, (uintptr_t)ksu_selinux_transaction_write);
	pr_info("selinux_hide: transaction_ops->write hijack ret: %d\n", ret);
	return ret;
}

static void ksu_init_hook_transaction_ops_write(void)
{
	bool context_ok;
	bool access_ok;

	context_ok = ksu_patch_transaction_write(ksu_sel_context_fops) == 0;
	access_ok = ksu_patch_transaction_write(ksu_sel_access_fops) == 0;

	if (!context_ok && !access_ok)
		pr_info("selinux_hide: transaction write hook not installed\n");
}

/* sel_open_handle_status hijack */
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 4, 0) && defined(KSU_COMPAT_HAS_SELINUX_STATE)
extern struct selinux_state selinux_state;
#define ksu_selinux_kernel_status_page() selinux_kernel_status_page(&selinux_state)
#else
#define ksu_selinux_kernel_status_page() selinux_kernel_status_page()
#endif

static int ksu_prepare_fake_status_page(void)
{
	struct selinux_kernel_status *real_status;
	struct selinux_kernel_status *fake_status;
	struct page *real_page;
	struct page *new_page;

	if (ksu_fake_status_page)
		return 0;

	real_page = ksu_selinux_kernel_status_page();
	if (!real_page)
		return -EAGAIN;

	/* we will leak this page, but it is used for the whole uptime */
	new_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
	if (!new_page)
		return -ENOMEM;

	real_status = page_address(real_page);
	fake_status = page_address(new_page);
	memcpy(fake_status, real_status, sizeof(*fake_status));

	fake_status->enforcing = 1;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	fake_status->sequence = 4;
	fake_status->policyload = 1;
#else
	fake_status->sequence = 0;
	fake_status->policyload = 0;
#endif

	ksu_fake_status_page = new_page;
	pr_info("selinux_hide: ksu_fake_status_page ready! seq=%u\n", fake_status->sequence);

	return 0;
}

#ifdef CONFIG_KSU_SUSFS
/*
 * The SUSFS kernel patch handles /sys/fs/selinux/{status,context,access}
 * and selinux_setprocattr() in the kernel source when
 * ksu_selinux_hide_running is set. It needs these exact symbols.
 *
 * fake_status_initialize_key ABI by version (3.4 - 5.4 ARM64):
 *   >= 4.3 : extern struct static_key_false fake_status_initialize_key;
 *            test with static_branch_unlikely(&fake_status_initialize_key);
 *   <  4.3 : extern bool fake_status_initialize_key;
 *            test with a plain READ_ONCE().
 */
bool ksu_selinux_hide_running __read_mostly = false;
struct page *fake_status __read_mostly = NULL;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(4, 3, 0)
DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);
#define ksu_fake_status_init_pending()	static_key_enabled(&fake_status_initialize_key.key)
#define ksu_fake_status_init_start()	static_key_enable(&fake_status_initialize_key.key)
#define ksu_fake_status_init_stop()	static_branch_disable(&fake_status_initialize_key)
#else
bool fake_status_initialize_key __read_mostly = false;
#define ksu_fake_status_init_pending()	(READ_ONCE(fake_status_initialize_key))
#define ksu_fake_status_init_start()	WRITE_ONCE(fake_status_initialize_key, true)
#define ksu_fake_status_init_stop()	WRITE_ONCE(fake_status_initialize_key, false)
#endif

void initialize_fake_status(void)
{
	if (fake_status)
		return;

	if (!ksu_prepare_fake_status_page())
		fake_status = ksu_fake_status_page;
}
#endif /* CONFIG_KSU_SUSFS */

static int (*sel_open_handle_status_fn)(struct inode *inode, struct file *filp) __read_mostly = NULL;

static __nocfi int ksu_sel_open_handle_status(struct inode *inode, struct file *filp)
{
	if (ksu_selinux_hide_enabled && ksu_is_seccomp_enabled() &&
	    current_uid().val >= 10000 && ksu_fake_status_page) {
		/* the page is never freed and selinuxfs has no release op for it */
		filp->private_data = ksu_fake_status_page;
		pr_info_ratelimited("selinux_hide: served fake status page\n");
		return 0;
	}

	return sel_open_handle_status_fn(inode, filp);
}

static void ksu_init_hook_sel_handle_status_ops_open(void)
{
	struct file_operations *fops = NULL;
	struct inode *inode = NULL;
	int ret;

	if (ksu_resolve_selinuxfs_node("/sys/fs/selinux/status", &inode, &fops)) {
		pr_info("selinux_hide: unable to resolve selinuxfs status node\n");
		return;
	}

	if (!fops->open)
		return;

	sel_open_handle_status_fn = fops->open;

	ret = patch_ro_slot((uintptr_t)&fops->open, (uintptr_t)ksu_sel_open_handle_status);
	pr_info("selinux_hide: sel_handle_status_ops->open hijack ret: %d\n", ret);
}

/* init kthread */
static int ksu_selinux_hide_init_thread(void *data)
{
	int tries = 0;

	set_user_nice(current, 19); /* low prio */

	if (*(volatile bool *)&ksu_vfs_read_hook)
		msleep(1000);

	/* resolve legacy policy_rwlock/latest_granting while we may scan kallsyms */
	ksu_selinux_policy_init();

	/* the base types and rules we always create ourselves */
	ksu_selinux_hide_add_type(KERNEL_SU_DOMAIN);
	ksu_selinux_hide_add_type(KERNEL_SU_FILE);
	ksu_selinux_hide_add_rule("init", "adb_data_file");

	/*
	 * The status page is allocated by selinux_init()/security_load_policy().
	 * If it never shows up we still install every other hook, only the status
	 * spoof is unavailable then.
	 */
	tries = 0;
	while (ksu_prepare_fake_status_page()) {
		if (++tries > 10) {
			pr_warn("selinux_hide: status page never appeared, status spoof disabled\n");
			break;
		}
		msleep(1000);
	}

	/*
	 * Needed by both the fops fallback and the arm64 branch hooks. selinuxfs
	 * is mounted by userspace init, so give it some time to show up.
	 */
	tries = 0;
	while (ksu_resolve_selinuxfs_nodes()) {
		if (++tries > 30)
			break;
		msleep(500);
	}
	if (tries > 30)
		pr_info("selinux_hide: selinuxfs never appeared, transaction hooks skipped\n");

#if defined(KSU_HAS_ARM64_SELINUX_HIDE)
#ifdef CONFIG_KSU_SUSFS
	/* the kernel patch serves fake_status itself, no fops hijack needed */
	initialize_fake_status();
	if (fake_status) {
		if (ksu_fake_status_init_pending())
			ksu_fake_status_init_stop();
		if (ksu_selinux_hide_enabled)
			ksu_selinux_hide_running = true;
	} else {
		pr_warn("selinux_hide: fake status not ready, SUSFS status spoof disabled\n");
	}
#else
	init_arm64_selinux_hide();
#endif
#else
	ksu_init_hook_sel_handle_status_ops_open();
	ksu_init_hook_transaction_ops_write();
#endif

	/* selinux_setprocattr hook init is on lsm. */

	/* feature/avc_audit.h */
	ksu_init_slow_avc_audit_hook();

	return 0;
}

static int selinux_hide_feature_get(u64 *value)
{
	*value = ksu_selinux_hide_enabled ? 1 : 0;
	return 0;
}

static int selinux_hide_feature_set(u64 value)
{
	bool enable = value != 0;

	if (enable == ksu_selinux_hide_enabled)
		return 0;

	pr_info("selinux_hide: set to %d\n", enable);
	WRITE_ONCE(ksu_selinux_hide_enabled, enable);

#ifdef CONFIG_KSU_SUSFS
	/* kernel-side status/context/access spoof follows this flag */
	ksu_selinux_hide_running = ksu_selinux_hide_enabled && !!fake_status;
#endif

	return 0;
}

static const struct ksu_feature_handler selinux_hide_handler = {
	.feature_id = KSU_FEATURE_SELINUX_HIDE,
	.name = "selinux_hide",
	.get_handler = selinux_hide_feature_get,
	.set_handler = selinux_hide_feature_set,
};

void __init ksu_selinux_hide_init(void)
{
#ifdef CONFIG_KSU_SUSFS
	/* allow selinuxfs.c to lazily build the fake status page on first open */
	ksu_fake_status_init_start();
#endif

	/* we init this on a kthread */
	kthread_run(ksu_selinux_hide_init_thread, NULL, "ksu_selinux_hide");

	if (ksu_register_feature_handler(&selinux_hide_handler))
		pr_err("Failed to register selinux_hide feature handler\n");
}

void __exit ksu_selinux_hide_exit(void)
{
#ifdef CONFIG_KSU_SUSFS
	ksu_selinux_hide_running = false;
#endif
	ksu_unregister_feature_handler(KSU_FEATURE_SELINUX_HIDE);
}
