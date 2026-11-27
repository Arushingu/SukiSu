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

#ifndef __KSU_H_SELINUX_HIDE
#define __KSU_H_SELINUX_HIDE

#include <linux/types.h>

struct inode;
struct page;

/*
 * selinux_hide keeps a small, immutable, RCU published list of SELinux type
 * names and (src, tgt) type pairs that must not be visible to unprivileged
 * apps. Readers are on hot paths (setxattr, setprocattr, context lookup) and
 * may run in atomic context, so everything is lock free on the read side and
 * writers publish complete new snapshots through rcu_assign_pointer() /
 * call_rcu().
 */

void ksu_selinux_hide_init(void);
void ksu_selinux_hide_exit(void);

extern bool ksu_selinux_hide_enabled;
extern struct page *ksu_fake_status_page;

/* policy generation reported to unprivileged readers */
#define KSU_SELINUX_FAKE_SEQNO 1

/* selinuxfs node identity, resolved once at init */
bool ksu_selinux_hide_is_context_inode(const struct inode *inode);
bool ksu_selinux_hide_is_access_inode(const struct inode *inode);

/* list management */
void ksu_add_shit_to_list(u32 cmd, const char *const args[]);
void ksu_selinux_hide_add_type(const char *type);
void ksu_selinux_hide_add_rule(const char *src, const char *tgt);

/*
 * True when the given string (a context, a "scon tcon class perm" access
 * request, or an avc audit record) refers to a hidden type or rule.
 * Safe to call from atomic context.
 */
bool ksu_should_destroy_context(const char *str, size_t limit, bool types_only);

/*
 * Check a selinuxfs transaction payload using the same field boundaries as
 * sel_write_context()/sel_write_access(). Unlike ksu_should_destroy_context(),
 * this never scans scontext=/tcontext= tags or bytes past the parser's input.
 */
bool ksu_should_destroy_transaction_context(const char *str, size_t limit,
					    bool access_node);

/*
 * LSM reachable filters. Return 0 to let the operation continue, -EINVAL to
 * reject it with the same error SELinux would use for an unknown context.
 */
int ksu_hide_setprocattr_inline(const char *name, const void *value, size_t size);
int ksu_hide_setxattr_inline(const char *name, const void *value, size_t size);

#endif
