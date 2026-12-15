#include "selinux_hide.h"
#include <linux/init.h>
#include <linux/jump_label.h>
#include <linux/memory.h>
#include <linux/mutex.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/version.h>
#include <linux/kconfig.h>

#include <security.h>
#include <ss/services.h>

#include "compat/kernel_compat.h"
#include "infra/symbol_resolver.h"
#include "klog.h" // IWYU pragma: keep
#include "ksu.h"
#include "policy/feature.h"
#include "selinux/selinux.h"
#include "selinux/sepolicy.h"

#ifdef CONFIG_KSU_SUSFS
#define __maybe_static
#else
#define __maybe_static static
#endif

static DEFINE_MUTEX(selinux_hide_mutex);
__maybe_static bool ksu_selinux_hide_enabled __read_mostly = false;
__maybe_static bool ksu_selinux_hide_running __read_mostly = false;

#ifdef KSU_COMPAT_USE_STATIC_KEY
__maybe_static DEFINE_STATIC_KEY_FALSE(fake_status_initialize_key);
#else
__maybe_static bool fake_status_initialize_key __read_mostly = false;
#endif

__maybe_static struct page *fake_status = NULL;
static struct mutex *ksu_selinux_status_lock = NULL;
__maybe_static void initialize_fake_status();

enum sel_inos {
    SEL_ROOT_INO = 2,
    SEL_LOAD,
    SEL_ENFORCE,
    SEL_CONTEXT,
    SEL_ACCESS,
    SEL_CREATE,
    SEL_RELABEL,
    SEL_USER,
    SEL_POLICYVERS,
    SEL_COMMIT_BOOLS,
    SEL_MLS,
    SEL_DISABLE,
    SEL_MEMBER,
    SEL_CHECKREQPROT,
    SEL_COMPAT_NET,
    SEL_REJECT_UNKNOWN,
    SEL_DENY_UNKNOWN,
    SEL_STATUS,
    SEL_POLICY,
    SEL_VALIDATE_TRANS,
    SEL_INO_NEXT,
};

#ifdef CONFIG_KSU_SUSFS
#include "selinux_hide_susfs.c"
#else
#include "selinux_hide_auto.c"
#endif

static inline bool ksu_selinux_hide_requires_backup(void)
{
#ifdef CONFIG_KSU_SUSFS
    return false;
#else
    return true;
#endif
}

static int ksu_selinux_hide_enable(void)
{
    pr_info("selinux_hide: init selinux hide\n");
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0) || defined(KSU_COMPAT_HAS_SELINUX_POLICY_STRUCT)
    if (!backup_sepolicy && ksu_selinux_hide_requires_backup()) {
        pr_err("no backup sepolicy available, please save feature and reboot to retry!\n");
        return -EAGAIN;
    }
#else
    if (ksu_selinux_hide_requires_backup()) {
        if (!backup_policydb) {
            pr_err("no backup policydb available, please save feature and reboot to retry!\n");
            return -EAGAIN;
        }
        if (!backup_sidtab) {
            pr_err("no backup sidtab available, please save feature and reboot to retry!\n");
            return -EAGAIN;
        }
    }
#endif
    ksu_selinux_hide_prepare();
    return ksu_selinux_hide_hook();
}

static void ksu_selinux_hide_disable(void)
{
    pr_info("selinux_hide: exit selinux hide\n");
    ksu_selinux_hide_unhook();
}

static int selinux_hide_feature_get(u64 *value)
{
    *value = ksu_selinux_hide_enabled ? 1 : 0;
    return 0;
}

static int selinux_hide_feature_set(u64 value)
{
    bool enable = value != 0;
    int ret = 0;
    pr_info("selinux_hide: set to %d\n", enable);
    mutex_lock(&selinux_hide_mutex);
    ksu_selinux_hide_enabled = enable;
    if (enable) {
        if (!ksu_selinux_hide_running) {
            ret = ksu_selinux_hide_enable();
            if (!ret) {
                ksu_selinux_hide_running = true;
                pr_info("selinux_hide: feature enabled (running=1)\n");
            } else {
                pr_err("selinux_hide: enable failed ret=%d\n", ret);
            }
        }
    } else {
        if (ksu_selinux_hide_running) {
            ksu_selinux_hide_disable();
            ksu_selinux_hide_running = false;
        }
    }
    mutex_unlock(&selinux_hide_mutex);
    return ret;
}

static const struct ksu_feature_handler selinux_hide_handler = {
    .feature_id = KSU_FEATURE_SELINUX_HIDE,
    .name = "selinux_hide",
    .get_handler = selinux_hide_feature_get,
    .set_handler = selinux_hide_feature_set,
};

static void ksu_selinux_hide_mark_fake_status_ready(void)
{
#ifdef KSU_COMPAT_USE_STATIC_KEY
    if (static_key_enabled(&fake_status_initialize_key.key))
        static_key_disable(&fake_status_initialize_key.key);
#else
    fake_status_initialize_key = true;
#endif
}

void ksu_selinux_hide_handle_second_stage(void)
{
    initialize_fake_status();
    if (fake_status) {
        ksu_selinux_hide_mark_fake_status_ready();
    } else {
        pr_warn("selinux_hide: fake status need late initialization\n");
    }
}

void ksu_selinux_hide_handle_post_fs_data(void)
{
    ksu_selinux_hide_mark_fake_status_ready();
    if (!fake_status) {
        pr_err("selinux_hide: fake status is not initialized after post-fs-data!\n");
    }
}

void __init ksu_selinux_hide_init(void)
{
    if (ksu_register_feature_handler(&selinux_hide_handler)) {
        pr_err("Failed to register selinux_hide feature handler\n");
    }
    if (ksu_late_loaded) {
        initialize_fake_status();
    } else {
#ifdef KSU_COMPAT_USE_STATIC_KEY
        static_key_enable(&fake_status_initialize_key.key);
#else
        fake_status_initialize_key = false;
#endif
    }
    ksu_selinux_hide_prepare();
}

void __exit ksu_selinux_hide_exit(void)
{
    mutex_lock(&selinux_hide_mutex);
    if (ksu_selinux_hide_running) {
        ksu_selinux_hide_disable();
        ksu_selinux_hide_running = false;
    }
    mutex_unlock(&selinux_hide_mutex);
    ksu_unregister_feature_handler(KSU_FEATURE_SELINUX_HIDE);

    if (ksu_selinux_status_lock) {
        mutex_lock(ksu_selinux_status_lock);
        if (fake_status)
            __free_page(fake_status);
        fake_status = NULL;
        mutex_unlock(ksu_selinux_status_lock);
    } else if (fake_status) {
        __free_page(fake_status);
        fake_status = NULL;
    }
}

void ksu_selinux_hide_drop_backup_if_unused(void)
{
    mutex_lock(&selinux_hide_mutex);
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0) || defined(KSU_COMPAT_HAS_SELINUX_POLICY_STRUCT)
    if (!ksu_selinux_hide_backup_in_use() && backup_sepolicy) {
        pr_info("selinux_hide is not enabled - drop backup_sepolicy\n");
        sidtab_destroy(backup_sepolicy->sidtab);
        kfree(backup_sepolicy->sidtab);
        ksu_destroy_sepolicy(backup_sepolicy);
        backup_sepolicy = NULL;
    }
#else
    if (!ksu_selinux_hide_backup_in_use() && backup_policydb && backup_sidtab) {
        pr_info("selinux_hide is not enabled - drop backup_policydb\n");
        sidtab_destroy(backup_sidtab);
        kfree(backup_sidtab);
        ksu_destroy_policydb(backup_policydb);
        kfree(backup_policydb);
        backup_policydb = NULL;
        backup_sidtab = NULL;
    }
#endif
    mutex_unlock(&selinux_hide_mutex);
}

__maybe_static void initialize_fake_status(void)
{
    struct mutex *lock = NULL;
    struct page *selinux_status_page = NULL;

#if LINUX_VERSION_CODE > KERNEL_VERSION(5, 7, 0) || defined(KSU_COMPAT_SELINUX_STATUS_VAR_IN_SELINUX_STATE)
    lock = &selinux_state.status_lock;
    selinux_status_page = selinux_state.status_page;
#elif defined(KSU_COMPAT_USE_SELINUX_STATE)
    lock = &selinux_state.ss->status_lock;
    selinux_status_page = selinux_state.ss->status_page;
#elif defined(CONFIG_KALLSYMS_ALL)
    lock = (struct mutex *)ksu_resolve_symbol_for_functable_hook("selinux_status_lock");
    if (lock) {
        void *sym = ksu_resolve_symbol_for_functable_hook("selinux_status_page");
        if (sym)
            selinux_status_page = *((struct page **)sym);
    }
#else
    pr_warn("initialize_fake_status: cannot resolve selinux_status_lock/status_page "
            "(CONFIG_KALLSYMS_ALL=n). Enable CONFIG_KALLSYMS_ALL or apply vendor patch.\n");
    return;
#endif

    if (!lock) {
        pr_warn("initialize_fake_status: selinux_status_lock not found\n");
        return;
    }
    if (!selinux_status_page) {
        pr_warn("initialize_fake_status: selinux_status_page not found\n");
        return;
    }

    ksu_selinux_status_lock = lock;
    mutex_lock(ksu_selinux_status_lock);
    if (fake_status)
        goto out;

    /* page_address() can legitimately return NULL this early in boot
     * if the status page hasn't been mapped into the kernel's linear
     * mapping yet. Dereferencing that was another latent crash path:
     * bail out and let a later call (post-fs-data / second stage)
     * retry instead of faulting here. */
    struct selinux_kernel_status *status = page_address(selinux_status_page);
    if (!status) {
        pr_warn("initialize_fake_status: status page not mapped yet, will retry later\n");
        goto out;
    }
    if (!status->enforcing && !ksu_late_loaded) {
        pr_warn("initialize_fake_status: skip not enforcing\n");
        goto out;
    }

    struct page *new_page = alloc_page(GFP_KERNEL | __GFP_ZERO);
    if (!new_page) {
        pr_err("initialize_fake_status: failed to allocate page\n");
        goto out;
    }

    struct selinux_kernel_status *new_status = page_address(new_page);
    memcpy(new_status, status, sizeof(*status));
    if (ksu_late_loaded) {
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
        new_status->sequence = 4;
        new_status->policyload = 1;
#else
        new_status->sequence = 0;
        new_status->policyload = 0;
#endif
        if (!new_status->enforcing)
            new_status->enforcing = 1;
    }

    fake_status = new_page;
    pr_info("initialize_fake_status initialized: sequence=%d, policyload=%d, enforcing=%d\n",
            new_status->sequence, new_status->policyload, new_status->enforcing);

out:
    mutex_unlock(ksu_selinux_status_lock);
}