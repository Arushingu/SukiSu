#ifndef __KSU_H_SEPOLICY
#define __KSU_H_SEPOLICY

#include "ss/policydb.h"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0) || defined(KSU_COMPAT_HAS_SELINUX_POLICY_STRUCT)
struct selinux_policy *ksu_dup_sepolicy(struct selinux_policy *old_pol);

void ksu_destroy_sepolicy(struct selinux_policy *orig);
#endif

/*
 * Deep copies a policydb through the policy file serialization format.
 *
 * The serialized policy is the only sane way to clone a policydb across
 * kernel versions, but it means the caller has to make sure the source
 * database cannot be swapped while we read it (legacy kernels use policy_rwlock,
 * 5.10+ keeps immutable policy objects alive through RCU).
 *
 * new_db must be zeroed. On success it owns freshly allocated tables, on
 * failure it is left untouched and the caller must not destroy it.
 */
int ksu_policydb_dup(struct policydb *old_db, struct policydb *new_db);
void ksu_policydb_destroy(struct policydb *db);

/*
 * Lock safe split of ksu_policydb_dup:
 *
 * ksu_policydb_serialize() writes the policy into a preallocated buffer and
 * never allocates, so it may be called under policy_rwlock.
 * ksu_policydb_parse() allocates the tables and must be called unlocked.
 * Both return 0 / a non negative length on success and a negative errno
 * otherwise.
 */
size_t ksu_policydb_size_hint(const struct policydb *db);
ssize_t ksu_policydb_serialize(struct policydb *db, void *buf, size_t buflen);
int ksu_policydb_parse(struct policydb *db, void *buf, size_t len);


// Operation on types
bool ksu_type(struct policydb *db, const char *name, const char *attr);
bool ksu_attribute(struct policydb *db, const char *name);
bool ksu_permissive(struct policydb *db, const char *type);
bool ksu_enforce(struct policydb *db, const char *type);
bool ksu_typeattribute(struct policydb *db, const char *type, const char *attr);
bool ksu_exists(struct policydb *db, const char *type);

// Access vector rules
bool ksu_allow(struct policydb *db, const char *src, const char *tgt,
	       const char *cls, const char *perm);
bool ksu_deny(struct policydb *db, const char *src, const char *tgt,
	      const char *cls, const char *perm);
bool ksu_auditallow(struct policydb *db, const char *src, const char *tgt,
		    const char *cls, const char *perm);
bool ksu_dontaudit(struct policydb *db, const char *src, const char *tgt,
		   const char *cls, const char *perm);

// Extended permissions access vector rules
bool ksu_allowxperm(struct policydb *db, const char *src, const char *tgt,
		    const char *cls, const char *range);
bool ksu_auditallowxperm(struct policydb *db, const char *src, const char *tgt,
			 const char *cls, const char *range);
bool ksu_dontauditxperm(struct policydb *db, const char *src, const char *tgt,
			const char *cls, const char *range);

// Type rules
bool ksu_type_transition(struct policydb *db, const char *src, const char *tgt,
			 const char *cls, const char *def, const char *obj);
bool ksu_type_change(struct policydb *db, const char *src, const char *tgt,
		     const char *cls, const char *def);
bool ksu_type_member(struct policydb *db, const char *src, const char *tgt,
		     const char *cls, const char *def);

// File system labeling
bool ksu_genfscon(struct policydb *db, const char *fs_name, const char *path,
		  const char *ctx);

#endif
