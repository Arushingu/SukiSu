// SPDX-License-Identifier: GPL-2.0-only
/*
 * SELinux policy patching for KernelSU.
 *
 * Two completely different installation paths exist:
 *
 *  - 5.10+ (or vendor kernels that backported struct selinux_policy):
 *    the policy is an RCU protected, immutable object. We clone it, patch the
 *    clone and swap the pointer. No locking tricks needed.
 *
 *  - Older kernels: the policy is a single mutable struct policydb that every
 *    reader protects with policy_rwlock. We clone it *outside* of the lock,
 *    then swap the whole struct in place while holding policy_rwlock for
 *    writing. Every allocation happens before the lock is taken, so nothing
 *    can sleep in atomic context, and the swap is atomic for all readers.
 *
 * The old implementation patched the live policydb either under a raw rwlock
 * (which is illegal, the policy helpers allocate) or with stop_machine()
 * (which stops every other CPU). Both are gone now.
 */

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0) || defined(KSU_COMPAT_HAS_SELINUX_POLICY_STRUCT)
/* struct selinux_policy, selinux_state.policy_mutex and RCU based policy */
#define KSU_SELINUX_POLICY_V2 1
#endif

#define ALL NULL

#if defined(CONFIG_KALLSYMS)
#define ksu_lookup_symbol(name) ((uintptr_t)kallsyms_lookup_retry(name))
#else
#define ksu_lookup_symbol(name) 0UL
#endif

#if ((!defined(KSU_COMPAT_USE_SELINUX_STATE)) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0))
extern int avc_ss_reset(u32 seqno);
#else
extern int avc_ss_reset(struct selinux_avc *avc, u32 seqno);
#endif

/* reset avc cache table, otherwise the new rules will not take effect if already denied */
static void reset_avc_cache(u32 seqno)
{
#if ((!defined(KSU_COMPAT_USE_SELINUX_STATE)) || LINUX_VERSION_CODE >= KERNEL_VERSION(6, 4, 0))
	avc_ss_reset(seqno);
	selnl_notify_policyload(seqno);
	selinux_status_update_policyload(seqno);
#else
	struct selinux_avc *avc = selinux_state.avc;
	avc_ss_reset(avc, seqno);
	selnl_notify_policyload(seqno);
	selinux_status_update_policyload(&selinux_state, seqno);
#endif
	selinux_xfrm_notify_policyload();

#ifdef CONFIG_KSU_SUSFS
	/* refresh the SID cache after every policy load/update, SUSFS' avc spoof
	 * and our setresuid hook both compare against these */
	susfs_set_batch_sid();
#endif
}

#ifndef KSU_SELINUX_POLICY_V2

/*
 * Legacy policy accessors.
 *
 * Latest Android kernels (5.10+) are handled by the other branch, so this
 * only ever runs on 3.x/4.x/5.4 style trees. There are three variants:
 *
 *   - CONFIG_KSU_COMPAT_HAS_SELINUX_STATE (4.19 - 5.9): state is wrapped in
 *     struct selinux_state, everything is reachable through ->ss.
 *   - pre-4.19 trees that define policy_rwlock as a global symbol: a direct
 *     extern works (detected by the Makefile).
 *   - anything else: resolve the pointer through kallsyms. Those symbols
 *     belong to the policy core, they never move, so caching them is safe.
 */
#if defined(KSU_COMPAT_USE_SELINUX_STATE)

static struct policydb *ksu_get_policydb(void)
{
	return &selinux_state.ss->policydb;
}

static rwlock_t *ksu_get_policy_rwlock(void)
{
	return &selinux_state.ss->policy_rwlock;
}

static u32 *ksu_get_latest_granting(void)
{
	return &selinux_state.ss->latest_granting;
}

#else /* !KSU_COMPAT_USE_SELINUX_STATE */

static struct policydb *ksu_get_policydb(void)
{
	return &policydb;
}

static rwlock_t *ksu_legacy_policy_rwlock;
static u32 *ksu_legacy_latest_granting;

static rwlock_t *ksu_get_policy_rwlock(void)
{
	return READ_ONCE(ksu_legacy_policy_rwlock);
}

static u32 *ksu_get_latest_granting(void)
{
	return READ_ONCE(ksu_legacy_latest_granting);
}

/*
 * Must be called from process context. When called early from our init
 * kthread kallsyms can build its cache, later calls only do a lookup.
 *
 * The direct extern references are only used when the Makefile proved the
 * symbols are global on this tree; a mangled link is much worse than a
 * missing symbol at runtime.
 */
static int ksu_resolve_legacy_policy_symbols(void)
{
#if defined(KSU_COMPAT_HAS_EXPORTED_POLICY_RWLOCK)
	if (!ksu_legacy_policy_rwlock) {
		extern rwlock_t policy_rwlock;

		ksu_legacy_policy_rwlock = &policy_rwlock;
	}
#endif
#if defined(KSU_COMPAT_HAS_GLOBAL_LATEST_GRANTING)
	if (!ksu_legacy_latest_granting) {
		extern u32 latest_granting;

		ksu_legacy_latest_granting = &latest_granting;
	}
#endif

	if (!ksu_legacy_policy_rwlock)
		ksu_legacy_policy_rwlock = (rwlock_t *)ksu_lookup_symbol("policy_rwlock");
	if (!ksu_legacy_latest_granting)
		ksu_legacy_latest_granting = (u32 *)ksu_lookup_symbol("latest_granting");

	if (!ksu_legacy_policy_rwlock || !ksu_legacy_latest_granting) {
		pr_err("kernelsu: unable to resolve legacy selinux policy symbols, sepolicy patching disabled\n");
		return -ENOENT;
	}

	return 0;
}

#endif /* !KSU_COMPAT_USE_SELINUX_STATE */

#define KSU_POLICY_SWAP_RETRIES 16

typedef int (*ksu_policydb_mutator)(struct policydb *db, void *arg);

static void ksu_policydb_reset(struct policydb *db)
{
	ksu_policydb_destroy(db);
	memset(db, 0, sizeof(*db));
}

/*
 * Take an immutable snapshot of the live policy.
 *
 * policy_rwlock disables preemption, so everything that can sleep (the
 * serialization buffer, policydb_read) happens outside of it: the buffer is
 * allocated first, then serialized under the read lock, and only afterwards
 * parsed into the private copy. If the snapshot grew past the buffer the whole
 * thing is retried with a bigger one.
 */
static int ksu_policydb_snapshot(struct policydb *live, rwlock_t *lock,
				 struct policydb *next, u32 *generation)
{
	ssize_t serialized;
	size_t cap;
	void *buf;
	int grow, ret;

	cap = ksu_policydb_size_hint(live);

	for (grow = 0; grow < 4; grow++) {
		buf = kvmalloc(cap, GFP_KERNEL);
		if (!buf)
			return -ENOMEM;

		read_lock(lock);
		*generation = READ_ONCE(*ksu_get_latest_granting());
		serialized = ksu_policydb_serialize(live, buf, cap);
		read_unlock(lock);

		if (serialized >= 0) {
			ret = ksu_policydb_parse(next, buf, (size_t)serialized);
			kvfree(buf);
			return ret;
		}

		kvfree(buf);

		/* buffer too small, try again with twice the room */
		if (cap > (32U * 1024U * 1024U) / 2)
			break;
		cap *= 2;
	}

	pr_err("kernelsu: unable to snapshot the running policy\n");

	return -EINVAL;
}

/*
 * Clone -> mutate -> swap. The clone is taken with the read lock held so it
 * can never observe a half swapped table, the mutation runs on private memory
 * and the (tiny, allocation free) struct swap happens under the write lock.
 *
 * If userspace managed to load a policy between our clone and the swap, the
 * generation number moved and we simply retry with a fresh clone.
 */
static int ksu_replace_policy_legacy(ksu_policydb_mutator mutate, void *arg)
{
	struct policydb *live = ksu_get_policydb();
	rwlock_t *lock;
	struct policydb *next, *old;
	u32 generation = 0;
	bool next_loaded = false;
	int attempt;
	int ret;

#if !defined(KSU_COMPAT_USE_SELINUX_STATE)
	if (!ksu_get_policy_rwlock() || !ksu_get_latest_granting()) {
		if (ksu_resolve_legacy_policy_symbols())
			return -EOPNOTSUPP;
	}
#endif

	lock = ksu_get_policy_rwlock();
	if (!lock || !ksu_get_latest_granting())
		return -EOPNOTSUPP;

	/* no policy loaded yet, nothing to patch */
	if (!READ_ONCE(live->len))
		return -EAGAIN;

	next = kzalloc(sizeof(*next), GFP_KERNEL);
	old = kmalloc(sizeof(*old), GFP_KERNEL);
	if (!next || !old) {
		ret = -ENOMEM;
		goto out;
	}

	ret = -EAGAIN;
	for (attempt = 0; attempt < KSU_POLICY_SWAP_RETRIES; attempt++) {
		ret = ksu_policydb_snapshot(live, lock, next, &generation);
		if (ret < 0)
			goto out;

		next_loaded = true;

		ret = mutate(next, arg);
		if (ret < 0) {
			ksu_policydb_reset(next);
			next_loaded = false;
			goto out;
		}

		write_lock_irq(lock);
		if (READ_ONCE(*ksu_get_latest_granting()) != generation) {
			write_unlock_irq(lock);
			ksu_policydb_reset(next);
			next_loaded = false;
			cond_resched();
			continue;
		}

		/* The readers only ever see the whole struct, never a mix. */
		memcpy(old, live, sizeof(*old));
		memcpy(live, next, sizeof(*next));
		memset(next, 0, sizeof(*next));
		next_loaded = false;
		WRITE_ONCE(*ksu_get_latest_granting(), generation + 1);
		write_unlock_irq(lock);

		/* tables that belonged to the old policy, safe to free unlocked */
		ksu_policydb_reset(old);

		/* flush the avc so the freshly added rules are actually used */
		reset_avc_cache(generation + 1);
		ret = 0;
		goto out;
	}

	pr_err("kernelsu: policy is being reloaded concurrently, giving up after %d attempts\n",
	       KSU_POLICY_SWAP_RETRIES);
	ret = -EAGAIN;

out:
	if (next_loaded)
		ksu_policydb_reset(next);
	kfree(next);
	kfree(old);
	return ret;
}

#endif /* !KSU_SELINUX_POLICY_V2 */

static int apply_kernelsu_rules_fn(void *ptr)
{
	struct policydb *db = (struct policydb *)ptr;

	ksu_type(db, KERNEL_SU_DOMAIN, "domain");
	ksu_permissive(db, KERNEL_SU_DOMAIN);
	ksu_typeattribute(db, KERNEL_SU_DOMAIN, "mlstrustedsubject");
	ksu_typeattribute(db, KERNEL_SU_DOMAIN, "netdomain");
	ksu_typeattribute(db, KERNEL_SU_DOMAIN, "bluetoothdomain");

	/* Create unconstrained file type */
	ksu_type(db, KERNEL_SU_FILE, "file_type");
	ksu_typeattribute(db, KERNEL_SU_FILE, "mlstrustedobject");
	ksu_allow(db, "domain", KERNEL_SU_FILE, ALL, ALL);

	/* allow all! */
	ksu_allow(db, KERNEL_SU_DOMAIN, ALL, ALL, ALL);

	/* allow us do any ioctl */
	if (db->policyvers >= POLICYDB_VERSION_XPERMS_IOCTL) {
		ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "blk_file", ALL);
		ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "fifo_file", ALL);
		ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "chr_file", ALL);
		ksu_allowxperm(db, KERNEL_SU_DOMAIN, ALL, "file", ALL);
	}

	/* our ksud triggered by init */
	ksu_allow(db, "init", KERNEL_SU_DOMAIN, ALL, ALL);

	/* restored from https://github.com/tiann/KernelSU/pull/3031 */
	ksu_allow(db, "init", "adb_data_file", "file", ALL);
	ksu_allow(db, "init", "adb_data_file", "dir", ALL); /* #1289 */

	/* copied from Magisk rules */
	/* suRights */
	ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "dir", "search");
	ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "dir", "read");
	ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "file", "open");
	ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "file", "read");
	ksu_allow(db, "servicemanager", KERNEL_SU_DOMAIN, "process", "getattr");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "process", "sigchld");

	/* allowLog */
	ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "dir", "search");
	ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "file", "read");
	ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "file", "open");
	ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "file", "getattr");

	/* dumpsys, send fd */
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fd", "use");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "write");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "read");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "open");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "fifo_file", "getattr");

	/* use memfd created by su domain */
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "execute");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "getattr");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "map");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "read");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "memfd_file", "write");

	/* bootctl */
	ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "dir", "search");
	ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "file", "read");
	ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "file", "open");
	ksu_allow(db, "hwservicemanager", KERNEL_SU_DOMAIN, "process", "getattr");

	/* Allow all binder transactions */
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "binder", ALL);

	/* Let logd get root process attr */
	ksu_allow(db, "logd", KERNEL_SU_DOMAIN, "process", "getattr");

	/* Allow system server kill su process */
	ksu_allow(db, "system_server", KERNEL_SU_DOMAIN, "process", "getpgid");
	ksu_allow(db, "system_server", KERNEL_SU_DOMAIN, "process", "sigkill");

	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "read");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "write");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "connectto");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "getopt");
	ksu_allow(db, "domain", KERNEL_SU_DOMAIN, "unix_stream_socket", "getattr");

	return 0;
}

#ifdef KSU_SELINUX_POLICY_V2

void apply_kernelsu_rules(void)
{
	struct selinux_policy *pol, *old_pol;
	int ret;

	if (!getenforce())
		pr_info("SELinux permissive or disabled, apply rules!\n");

	mutex_lock(&selinux_state.policy_mutex);

	old_pol = rcu_dereference_protected(selinux_state.policy,
					    lockdep_is_held(&selinux_state.policy_mutex));
	if (!old_pol) {
		pr_err("failed to apply kernelsu rules: no policy loaded yet\n");
		mutex_unlock(&selinux_state.policy_mutex);
		return;
	}
	pol = ksu_dup_sepolicy(old_pol);
	if (IS_ERR(pol)) {
		pr_err("failed to dup selinux_policy: %ld\n", PTR_ERR(pol));
		mutex_unlock(&selinux_state.policy_mutex);
		return;
	}

	ret = apply_kernelsu_rules_fn(&pol->policydb);
	if (ret < 0) {
		pr_err("failed to apply kernelsu rules: %d\n", ret);
		ksu_destroy_sepolicy(pol);
		mutex_unlock(&selinux_state.policy_mutex);
		return;
	}

	pol->latest_granting = old_pol->latest_granting + 1;
	rcu_assign_pointer(selinux_state.policy, pol);
	synchronize_rcu();
	ksu_destroy_sepolicy(old_pol);

	mutex_unlock(&selinux_state.policy_mutex);

	reset_avc_cache(pol->latest_granting);
}

#else /* KSU_SELINUX_POLICY_V2 */

static int ksu_mutate_default_rules(struct policydb *db, void *arg)
{
	(void)arg;

	return apply_kernelsu_rules_fn(db);
}

void apply_kernelsu_rules(void)
{
	if (!getenforce())
		pr_info("SELinux permissive or disabled, apply rules!\n");

	if (ksu_replace_policy_legacy(ksu_mutate_default_rules, ALL) < 0)
		pr_err("failed to apply kernelsu rules to the running policy\n");
}

#endif /* KSU_SELINUX_POLICY_V2 */

#define KSU_SEPOLICY_MAX_BATCH_SIZE (8U * 1024U * 1024U)
#define KSU_SEPOLICY_MAX_ARGS 5

struct sepol_data {
	u32 cmd;
	u32 subcmd;
};

struct sepol_batch_cursor {
	const u8 *cur;
	const u8 *end;
};

static size_t sepol_remaining(const struct sepol_batch_cursor *cursor)
{
	return (size_t)(cursor->end - cursor->cur);
}

static int sepol_read_cmd_header(struct sepol_batch_cursor *cursor, struct sepol_data *header)
{
	if (sepol_remaining(cursor) < sizeof(*header))
		return -EINVAL;

	memcpy(header, cursor->cur, sizeof(*header));
	cursor->cur += sizeof(*header);

	return 0;
}

static int sepol_read_string(struct sepol_batch_cursor *cursor, const char **out)
{
	u32 len;
	const char *str;

	if (sepol_remaining(cursor) < sizeof(len))
		return -EINVAL;

	memcpy(&len, cursor->cur, sizeof(len));
	cursor->cur += sizeof(len);

	if (len >= sepol_remaining(cursor))
		return -EINVAL;

	str = (const char *)cursor->cur;
	if (memchr(str, '\0', len) != NULL || str[len] != '\0')
		return -EINVAL;

	cursor->cur += len + 1;
	if (len == 0) {
		*out = ALL;
		return 0;
	}

	*out = str;
	return 0;
}

static int sepol_require_not_all(const char *value, const char *name)
{
	if (value != ALL)
		return 0;

	pr_err("sepol: %s cannot be ALL.\n", name);
	return -EINVAL;
}

static int sepol_expected_argc(u32 cmd)
{
	switch (cmd) {
	case KSU_SEPOLICY_CMD_NORMAL_PERM:
		return 4;
	case KSU_SEPOLICY_CMD_XPERM:
		return 5;
	case KSU_SEPOLICY_CMD_TYPE_STATE:
		return 1;
	case KSU_SEPOLICY_CMD_TYPE:
	case KSU_SEPOLICY_CMD_TYPE_ATTR:
		return 2;
	case KSU_SEPOLICY_CMD_ATTR:
		return 1;
	case KSU_SEPOLICY_CMD_TYPE_TRANSITION:
		return 5;
	case KSU_SEPOLICY_CMD_TYPE_CHANGE:
		return 4;
	case KSU_SEPOLICY_CMD_GENFSCON:
		return 3;
	default:
		return -EINVAL;
	}
}

static int apply_one_sepolicy_cmd(struct policydb *db, const struct sepol_data *header, const char **args)
{
	bool success = false;
	int ret;

	switch (header->cmd) {
	case KSU_SEPOLICY_CMD_NORMAL_PERM:
		if (header->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_ALLOW) {
			success = ksu_allow(db, args[0], args[1], args[2], args[3]);
		} else if (header->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_DENY) {
			success = ksu_deny(db, args[0], args[1], args[2], args[3]);
		} else if (header->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_AUDITALLOW) {
			success = ksu_auditallow(db, args[0], args[1], args[2], args[3]);
		} else if (header->subcmd == KSU_SEPOLICY_SUBCMD_NORMAL_PERM_DONTAUDIT) {
			success = ksu_dontaudit(db, args[0], args[1], args[2], args[3]);
		} else {
			pr_err("sepol: unknown subcmd: %d\n", header->subcmd);
		}
		return success ? 0 : -EINVAL;

	case KSU_SEPOLICY_CMD_XPERM:
		ret = sepol_require_not_all(args[3], "operation");
		if (ret < 0)
			return ret;
		ret = sepol_require_not_all(args[4], "perm_set");
		if (ret < 0)
			return ret;

		if (header->subcmd == KSU_SEPOLICY_SUBCMD_XPERM_ALLOW) {
			success = ksu_allowxperm(db, args[0], args[1], args[2], args[4]);
		} else if (header->subcmd == KSU_SEPOLICY_SUBCMD_XPERM_AUDITALLOW) {
			success = ksu_auditallowxperm(db, args[0], args[1], args[2], args[4]);
		} else if (header->subcmd == KSU_SEPOLICY_SUBCMD_XPERM_DONTAUDIT) {
			success = ksu_dontauditxperm(db, args[0], args[1], args[2], args[4]);
		} else {
			pr_err("sepol: unknown subcmd: %d\n", header->subcmd);
		}
		return success ? 0 : -EINVAL;

	case KSU_SEPOLICY_CMD_TYPE_STATE:
		ret = sepol_require_not_all(args[0], "type");
		if (ret < 0)
			return ret;

		if (header->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_STATE_PERMISSIVE) {
			success = ksu_permissive(db, args[0]);
		} else if (header->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_STATE_ENFORCE) {
			success = ksu_enforce(db, args[0]);
		} else {
			pr_err("sepol: unknown subcmd: %d\n", header->subcmd);
		}
		return success ? 0 : -EINVAL;

	case KSU_SEPOLICY_CMD_TYPE:
	case KSU_SEPOLICY_CMD_TYPE_ATTR:
		ret = sepol_require_not_all(args[0], "type");
		if (ret < 0)
			return ret;
		ret = sepol_require_not_all(args[1], "attribute");
		if (ret < 0)
			return ret;

		if (header->cmd == KSU_SEPOLICY_CMD_TYPE)
			success = ksu_type(db, args[0], args[1]);
		else
			success = ksu_typeattribute(db, args[0], args[1]);

		if (!success) {
			pr_err("sepol: %d failed.\n", header->cmd);
			return -EINVAL;
		}
		return 0;

	case KSU_SEPOLICY_CMD_ATTR:
		ret = sepol_require_not_all(args[0], "attribute");
		if (ret < 0)
			return ret;

		if (!ksu_attribute(db, args[0])) {
			pr_err("sepol: %d failed.\n", header->cmd);
			return -EINVAL;
		}
		return 0;

	case KSU_SEPOLICY_CMD_TYPE_TRANSITION: {
		const char *object = ALL;

		ret = sepol_require_not_all(args[0], "src");
		if (ret < 0)
			return ret;
		ret = sepol_require_not_all(args[1], "tgt");
		if (ret < 0)
			return ret;
		ret = sepol_require_not_all(args[2], "cls");
		if (ret < 0)
			return ret;
		ret = sepol_require_not_all(args[3], "default_type");
		if (ret < 0)
			return ret;

		object = args[4];

		success = ksu_type_transition(db, args[0], args[1], args[2], args[3], object);
		return success ? 0 : -EINVAL;
	}

	case KSU_SEPOLICY_CMD_TYPE_CHANGE:
		ret = sepol_require_not_all(args[0], "src");
		if (ret < 0)
			return ret;
		ret = sepol_require_not_all(args[1], "tgt");
		if (ret < 0)
			return ret;
		ret = sepol_require_not_all(args[2], "cls");
		if (ret < 0)
			return ret;
		ret = sepol_require_not_all(args[3], "default_type");
		if (ret < 0)
			return ret;

		if (header->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_CHANGE_CHANGE) {
			success = ksu_type_change(db, args[0], args[1], args[2], args[3]);
		} else if (header->subcmd == KSU_SEPOLICY_SUBCMD_TYPE_CHANGE_MEMBER) {
			success = ksu_type_member(db, args[0], args[1], args[2], args[3]);
		} else {
			pr_err("sepol: unknown subcmd: %d\n", header->subcmd);
		}
		return success ? 0 : -EINVAL;

	case KSU_SEPOLICY_CMD_GENFSCON:
		ret = sepol_require_not_all(args[0], "name");
		if (ret < 0)
			return ret;
		ret = sepol_require_not_all(args[1], "path");
		if (ret < 0)
			return ret;
		ret = sepol_require_not_all(args[2], "context");
		if (ret < 0)
			return ret;

		if (!ksu_genfscon(db, args[0], args[1], args[2])) {
			pr_err("sepol: %d failed.\n", header->cmd);
			return -EINVAL;
		}
		return 0;

	default:
		pr_err("sepol: unknown cmd: %d\n", header->cmd);
		return -EINVAL;
	}
}

struct sepol_batch_ctx {
	const u8 *payload;
	size_t len;
	int success_cmd_count;
};

/*
 * Applies every command of a batch to the (private) policy copy. A malformed
 * stream aborts the whole batch, a single failing command is only logged and
 * skipped. Every successfully applied command is fed to the SELinux hide list.
 */
static int ksu_apply_sepolicy_batch(struct policydb *db, void *arg)
{
	struct sepol_batch_ctx *ctx = arg;
	struct sepol_batch_cursor cursor = {
		.cur = ctx->payload,
		.end = ctx->payload + ctx->len,
	};
	u32 cmd_index = 0;

	ctx->success_cmd_count = 0;

	while (cursor.cur < cursor.end) {
		struct sepol_data header;
		const char *args[KSU_SEPOLICY_MAX_ARGS] = { 0 };
		int expected_argc;
		u32 arg_index;
		int ret;

		ret = sepol_read_cmd_header(&cursor, &header);
		if (ret < 0) {
			pr_err("sepol: failed to read cmd header #%u.\n", cmd_index);
			return ret;
		}

		expected_argc = sepol_expected_argc(header.cmd);
		if (expected_argc < 0 || expected_argc > KSU_SEPOLICY_MAX_ARGS) {
			pr_err("sepol: invalid cmd header #%u.\n", cmd_index);
			return -EINVAL;
		}

		for (arg_index = 0; arg_index < (u32)expected_argc; arg_index++) {
			ret = sepol_read_string(&cursor, &args[arg_index]);
			if (ret < 0) {
				pr_err("sepol: failed to read cmd #%u arg #%u.\n", cmd_index, arg_index);
				return ret;
			}
		}

		ret = apply_one_sepolicy_cmd(db, &header, args);
		if (ret < 0) {
			pr_err("sepol: cmd #%u failed, cmd=%u subcmd=%u.\n", cmd_index, header.cmd, header.subcmd);
		} else {
			ctx->success_cmd_count++;
			ksu_add_shit_to_list(header.cmd, args);
		}

		cmd_index++;
		if (!(cmd_index & 0x3ff))
			cond_resched();
	}

	return 0;
}

#ifdef KSU_SELINUX_POLICY_V2

int handle_sepolicy(void __user *user_data, u64 data_len)
{
	struct selinux_policy *pol, *old_pol;
	struct sepol_batch_ctx ctx;
	u8 *payload;
	u32 seqno;
	int ret;

	if (!user_data || !data_len)
		return -EINVAL;

	if (data_len > KSU_SEPOLICY_MAX_BATCH_SIZE)
		return -E2BIG;

	payload = kvmalloc((size_t)data_len, GFP_KERNEL);
	if (!payload)
		return -ENOMEM;

	if (copy_from_user(payload, user_data, (size_t)data_len)) {
		ret = -EFAULT;
		goto out_free;
	}

	if (!getenforce())
		pr_info("SELinux permissive or disabled when handle policy!\n");

	ctx.payload = payload;
	ctx.len = (size_t)data_len;
	ctx.success_cmd_count = 0;

	mutex_lock(&selinux_state.policy_mutex);

	old_pol = rcu_dereference_protected(selinux_state.policy,
					    lockdep_is_held(&selinux_state.policy_mutex));
	if (!old_pol) {
		ret = -EAGAIN;
		pr_err("handle_sepolicy: no policy loaded yet\n");
		mutex_unlock(&selinux_state.policy_mutex);
		goto out_free;
	}
	pol = ksu_dup_sepolicy(old_pol);
	if (IS_ERR(pol)) {
		ret = PTR_ERR(pol);
		pr_err("ksu_dup_sepolicy err: %d\n", ret);
		mutex_unlock(&selinux_state.policy_mutex);
		goto out_free;
	}

	ret = ksu_apply_sepolicy_batch(&pol->policydb, &ctx);
	if (ret < 0) {
		ksu_destroy_sepolicy(pol);
		mutex_unlock(&selinux_state.policy_mutex);
		goto out_free;
	}

	pol->latest_granting = old_pol->latest_granting + 1;
	seqno = pol->latest_granting;
	rcu_assign_pointer(selinux_state.policy, pol);
	synchronize_rcu();
	ksu_destroy_sepolicy(old_pol);

	mutex_unlock(&selinux_state.policy_mutex);

	reset_avc_cache(seqno);
	ret = ctx.success_cmd_count;

out_free:
	kvfree(payload);
	return ret;
}

#else /* KSU_SELINUX_POLICY_V2 */

int handle_sepolicy(void __user *user_data, u64 data_len)
{
	struct sepol_batch_ctx ctx;
	u8 *payload;
	int ret;

	if (!user_data || !data_len)
		return -EINVAL;

	if (data_len > KSU_SEPOLICY_MAX_BATCH_SIZE)
		return -E2BIG;

	payload = kvmalloc((size_t)data_len, GFP_KERNEL);
	if (!payload)
		return -ENOMEM;

	if (copy_from_user(payload, user_data, (size_t)data_len)) {
		ret = -EFAULT;
		goto out_free;
	}

	if (!getenforce())
		pr_info("SELinux permissive or disabled when handle policy!\n");

	ctx.payload = payload;
	ctx.len = (size_t)data_len;
	ctx.success_cmd_count = 0;

	ret = ksu_replace_policy_legacy(ksu_apply_sepolicy_batch, &ctx);
	if (ret == 0)
		ret = ctx.success_cmd_count;

out_free:
	kvfree(payload);
	return ret;
}

#endif /* KSU_SELINUX_POLICY_V2 */

/* Called once from our init kthread, before any supercall can apply rules. */
void ksu_selinux_policy_init(void)
{
#if !defined(KSU_COMPAT_USE_SELINUX_STATE) && !defined(KSU_SELINUX_POLICY_V2)
	ksu_resolve_legacy_policy_symbols();
#endif
}
