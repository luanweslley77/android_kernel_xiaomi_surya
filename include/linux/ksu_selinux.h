/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_KSU_SELINUX_H
#define _LINUX_KSU_SELINUX_H

#include <linux/types.h>

struct cred;

#define KERNEL_SU_DOMAIN "ksu"
#define KERNEL_SU_CONTEXT "u:r:" KERNEL_SU_DOMAIN ":s0"

void setup_selinux(const char *domain, struct cred *cred);
#ifdef CONFIG_KSU_SUSFS
bool susfs_is_current_ksu_domain(void);
#endif

#endif
