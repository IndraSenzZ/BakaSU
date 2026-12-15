// WARN: NEVER compile standalone
// This file MUST be include by selinux_hide.c !!!

#ifndef SELINUX_HIDE_SUSFS_C
#define SELINUX_HIDE_SUSFS_C

#include <linux/cred.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/sched.h>
#include <linux/vmalloc.h>
#include <linux/namei.h>
#include <linux/uaccess.h>
#include <linux/mutex.h>
#include <linux/string.h>
#include <linux/kernel.h>
#include <linux/smp.h>
#include <linux/jump_label.h>

#include "hook/patch_memory.h"

#ifndef SIMPLE_TRANSACTION_LIMIT
#define SIMPLE_TRANSACTION_LIMIT (PAGE_SIZE - 1)
#endif

/* enum sel_inos di security/selinux/selinuxfs.c (Android 4.19):
 * SEL_CONTEXT = 5, SEL_ACCESS = 6, SEL_MEMBER = 14
 * write_op[] punya indeks maksimum 14 -> panjang array 15.
 */
#define KSU_SEL_CONTEXT_INO_DEFAULT 5
#define KSU_SEL_ACCESS_INO_DEFAULT  6
#define KSU_WRITE_OP_MAX            15

typedef ssize_t (*write_op_fn)(struct file *, char *, size_t);

struct ksu_dirty_rule {
    const char *scon;
    const char *tcon;
};

/* Hanya rule dengan type yang ADA di stock policy.
 * su/adbroot sudah ditangani hidden-context -> EINVAL.
 * ksu/magisk/droidspacesd/msd_* juga hidden-context -> EINVAL.
 */
static const struct ksu_dirty_rule ksu_dirty_rules[] = {
    { "u:r:zygote:s0", "u:object_r:adb_data_file:s0"   },
    { "u:r:kernel:s0", "u:object_r:adb_data_file:s0"   },
    { "u:r:zygote:s0", "u:object_r:system_lib_file:s0" },
};

static DEFINE_MUTEX(ksu_susfs_hook_mutex);

/* Cocokkan full context string prefix (dengan : atau NUL setelahnya) */
static bool ksu_context_match(const char *ctx, const char *rule)
{
    size_t len;

    if (!ctx || !rule)
        return false;

    len = strlen(rule);
    if (strncmp(ctx, rule, len) != 0)
        return false;
    return (ctx[len] == '\0' || ctx[len] == ':');
}

/* Ambil komponen type dari "u:r:<type>:s0" / "u:object_r:<type>:s0" */
static bool ksu_context_has_type(const char *ctx, const char *type)
{
    const char *p, *q;
    size_t tlen;

    if (!ctx || !type)
        return false;

    p = strchr(ctx, ':');
    if (!p)
        return false;
    p = strchr(p + 1, ':');
    if (!p)
        return false;
    p++;
    q = strchr(p, ':');
    if (!q)
        return false;

    tlen = q - p;
    return strlen(type) == tlen && strncmp(p, type, tlen) == 0;
}

/* Type non-stock: di stock user build tidak ada -> EINVAL */
static bool ksu_is_hidden_context(const char *ctx)
{
    static const char * const hidden_types[] = {
        "su", "adbroot",
        "ksu", "ksu_file",
        "magisk", "magisk_file",
        "zygisk", "zygisk_file",
        "lsposed", "lsposed_file",
        "droidspacesd", "droidspaces_file",
        "msd_app", "msd_daemon",
    };
    int i;

    if (!ctx)
        return false;

    for (i = 0; i < ARRAY_SIZE(hidden_types); i++) {
        if (ksu_context_has_type(ctx, hidden_types[i]))
            return true;
    }
    return false;
}

static bool ksu_is_dirty_access_query(const char *scon, const char *tcon)
{
    int i;

    if (!scon || !tcon)
        return false;

    for (i = 0; i < ARRAY_SIZE(ksu_dirty_rules); i++) {
        const struct ksu_dirty_rule *r = &ksu_dirty_rules[i];
        if (ksu_context_match(scon, r->scon) &&
            ksu_context_match(tcon, r->tcon))
            return true;
    }
    return false;
}

static int ksu_patch_fops_slot(void **slot, void *new_fn)
{
    unsigned long addr   = (unsigned long)slot;
    unsigned long base   = addr & PAGE_MASK;
    unsigned long offset = addr & ~PAGE_MASK;
    struct page *page    = phys_to_page(__pa(base));
    void *w;

    if (!page)
        return -EFAULT;

    w = vmap(&page, 1, VM_MAP, PAGE_KERNEL);
    if (!w)
        return -ENOMEM;

    WRITE_ONCE(*(void **)((unsigned long)w + offset), new_fn);
    smp_mb();
    vunmap(w);
    return 0;
}

static struct file_operations *ksu_resolve_fops(const char *path_str)
{
    struct path path;
    struct file_operations *fops = NULL;

    if (kern_path(path_str, LOOKUP_FOLLOW, &path))
        return NULL;
    if (path.dentry && d_inode(path.dentry))
        fops = (struct file_operations *)d_inode(path.dentry)->i_fop;
    path_put(&path);
    return fops;
}

static write_op_fn *g_write_op __read_mostly;
static write_op_fn orig_context_write __read_mostly;
static write_op_fn orig_access_write __read_mostly;
static int g_context_idx = KSU_SEL_CONTEXT_INO_DEFAULT;
static int g_access_idx  = KSU_SEL_ACCESS_INO_DEFAULT;
static bool g_context_hooked;
static bool g_access_hooked;

/* app_zygote pada fase preload berjalan sebagai UID 0. Filter lama
 * (current_uid < 10000) membuat query DirtySepolicy dari app_zygote
 * lolos tanpa diintersep. Ganti dengan cek kernel thread: hanya
 * current->mm == NULL (kernel thread / exiting) yang di-passthrough.
 */
static inline bool ksu_should_passthrough(void)
{
    return unlikely(!ksu_selinux_hide_running) || !current->mm;
}

static ssize_t ksu_write_context(struct file *file, char *buf, size_t size)
{
    ssize_t ret;
    char ctx[256];
    size_t n;

    if (ksu_should_passthrough())
        return orig_context_write(file, buf, size);

    pr_info_once("selinux_hide_susfs: context hook active, uid=%u\n",
                 current_uid().val);

    if (unlikely(!size || size >= sizeof(ctx)))
        return orig_context_write(file, buf, size);

    n = min_t(size_t, size, sizeof(ctx) - 1);
    memcpy(ctx, buf, n);
    ctx[n] = '\0';

    ret = orig_context_write(file, buf, size);
    if (ret <= 0)
        return ret;

    /* Simulasi stock: type tidak ada -> EINVAL (setelah permission check) */
    if (ksu_is_hidden_context(ctx))
        return -EINVAL;

    return ret;
}

static ssize_t ksu_write_access(struct file *file, char *buf, size_t size)
{
    ssize_t len;
    char qbuf[256];
    char scon[128] = {0}, tcon[128] = {0};
    unsigned int tclass = 0;
    bool has_query;
    unsigned int allowed, ff, auditallow, auditdeny, seqno, flags;
    size_t qlen;

    if (ksu_should_passthrough())
        return orig_access_write(file, buf, size);

    pr_info_once("selinux_hide_susfs: access hook active, uid=%u\n",
                 current_uid().val);

    if (unlikely(!size || size >= sizeof(qbuf)))
        return orig_access_write(file, buf, size);

    qlen = min_t(size_t, size, sizeof(qbuf) - 1);
    memcpy(qbuf, buf, qlen);
    qbuf[qlen] = '\0';

    has_query = (sscanf(qbuf, "%127s %127s %u", scon, tcon, &tclass) == 3);
    (void)tclass;

    len = orig_access_write(file, buf, size);
    if (len <= 0 || len >= SIMPLE_TRANSACTION_LIMIT)
        return len;

    if (has_query) {
        /* Type non-stock -> EINVAL, stock-faithful, tidak membocorkan type */
        if (ksu_is_hidden_context(scon) || ksu_is_hidden_context(tcon))
            return -EINVAL;

        /* Dirty rule untuk type stock -> fake Denied + seqno=1 */
        if (ksu_is_dirty_access_query(scon, tcon))
            return scnprintf(buf, SIMPLE_TRANSACTION_LIMIT,
                             "0 ffffffff 0 ffffffff 1 0");
    }

    /* Patch avd.seqno=1; format 6-field (Android 4.19 backport) utama,
     * fallback 5-field mainline.
     */
    if (sscanf(buf, "%x %x %x %x %u %x",
               &allowed, &ff, &auditallow, &auditdeny, &seqno, &flags) == 6) {
        return scnprintf(buf, SIMPLE_TRANSACTION_LIMIT,
                         "%x %x %x %x 1 %x",
                         allowed, 0xffffffff, auditallow, auditdeny, flags);
    }

    if (sscanf(buf, "%x %x %x %x %u",
               &allowed, &ff, &auditallow, &auditdeny, &seqno) == 5) {
        return scnprintf(buf, SIMPLE_TRANSACTION_LIMIT,
                         "%x %x %x %x 1",
                         allowed, 0xffffffff, auditallow, auditdeny);
    }

    return len;
}

static void ksu_resolve_write_op_indices(void)
{
    write_op_fn ctx_fn = NULL;
    write_op_fn acc_fn = NULL;
    int i;

#ifdef CONFIG_KALLSYMS
    extern unsigned long kallsyms_lookup_name(const char *name);
    ctx_fn = (write_op_fn)kallsyms_lookup_name("sel_write_context");
    acc_fn = (write_op_fn)kallsyms_lookup_name("sel_write_access");
#endif

    if (ctx_fn) {
        for (i = 0; i < KSU_WRITE_OP_MAX; i++) {
            if (g_write_op[i] == ctx_fn) {
                g_context_idx = i;
                break;
            }
        }
    }

    if (acc_fn) {
        for (i = 0; i < KSU_WRITE_OP_MAX; i++) {
            if (g_write_op[i] == acc_fn) {
                g_access_idx = i;
                break;
            }
        }
    }

    pr_info("selinux_hide_susfs: write_op idx ctx=%d acc=%d (ctx_fn=%px acc_fn=%px)\n",
            g_context_idx, g_access_idx, ctx_fn, acc_fn);
}

static int ksu_hook_transaction_write(void)
{
    extern ssize_t (*const write_op[])(struct file *, char *, size_t);
    write_op_fn my_access  = ksu_write_access;
    write_op_fn my_context = ksu_write_context;
    int ret;
    int err = 0;

    mutex_lock(&ksu_susfs_hook_mutex);

    if (g_context_hooked && g_access_hooked) {
        mutex_unlock(&ksu_susfs_hook_mutex);
        return 0;
    }

    if (!g_write_op) {
        g_write_op = (write_op_fn *)&write_op;
        ksu_resolve_write_op_indices();
    }

    if (g_context_idx >= KSU_WRITE_OP_MAX ||
        g_access_idx >= KSU_WRITE_OP_MAX) {
        err = -EINVAL;
        goto out;
    }

    if (!g_context_hooked && g_write_op[g_context_idx] &&
        g_write_op[g_context_idx] != my_context) {
        orig_context_write = g_write_op[g_context_idx];
        ret = ksu_patch_fops_slot((void **)&g_write_op[g_context_idx], my_context);
        if (ret) {
            pr_err("selinux_hide_susfs: patch context err: %d\n", ret);
            err = ret;
        } else {
            g_context_hooked = true;
        }
    }

    if (!g_access_hooked && g_write_op[g_access_idx] &&
        g_write_op[g_access_idx] != my_access) {
        orig_access_write = g_write_op[g_access_idx];
        ret = ksu_patch_fops_slot((void **)&g_write_op[g_access_idx], my_access);
        if (ret) {
            pr_err("selinux_hide_susfs: patch access err: %d\n", ret);
            err = err ? err : ret;
        } else {
            g_access_hooked = true;
        }
    }

    if (!g_context_hooked && !g_access_hooked)
        err = err ? err : -ENOSYS;

out:
    mutex_unlock(&ksu_susfs_hook_mutex);
    return err;
}

static ssize_t (*orig_proc_pid_attr_write)(struct file *, const char __user *, size_t, loff_t *) __read_mostly;
static struct file_operations *g_proc_attr_fops;

static ssize_t ksu_proc_pid_attr_write(struct file *file, const char __user *ubuf, size_t size, loff_t *pos)
{
    char kbuf[128];
    const char *attr_name;

    if (ksu_should_passthrough())
        goto passthrough;

    pr_info_once("selinux_hide_susfs: attr hook active, uid=%u\n",
                 current_uid().val);

    attr_name = file->f_path.dentry->d_name.name;
    if (!attr_name || (strcmp(attr_name, "current") && strcmp(attr_name, "exec")))
        goto passthrough;

    if (size == 0)
        return 0;
    if (size >= sizeof(kbuf))
        return -E2BIG;

    if (copy_from_user(kbuf, ubuf, size))
        return -EFAULT;
    kbuf[size] = '\0';

    /* Early-abort sebelum transisi; su/adbroot juga dianggap non-stock */
    if (ksu_is_hidden_context(kbuf))
        return -EINVAL;

passthrough:
    return orig_proc_pid_attr_write(file, ubuf, size, pos);
}

static int ksu_hook_proc_attr_write(void)
{
    struct file_operations *fops;
    ssize_t (*my_write)(struct file *, const char __user *, size_t, loff_t *) = ksu_proc_pid_attr_write;
    int ret;

    mutex_lock(&ksu_susfs_hook_mutex);
    if (orig_proc_pid_attr_write) {
        mutex_unlock(&ksu_susfs_hook_mutex);
        return 0;
    }

    fops = ksu_resolve_fops("/proc/self/attr/current");
    if (!fops || !fops->write || fops->write == my_write) {
        mutex_unlock(&ksu_susfs_hook_mutex);
        return -ENOENT;
    }

    g_proc_attr_fops = fops;
    orig_proc_pid_attr_write = fops->write;
    ret = ksu_patch_fops_slot((void **)&fops->write, my_write);
    if (ret) {
        orig_proc_pid_attr_write = NULL;
        g_proc_attr_fops = NULL;
    }
    mutex_unlock(&ksu_susfs_hook_mutex);
    return ret;
}

/* --- Hook mmap /sys/fs/selinux/status (Opsi A) --- */
static int (*orig_status_mmap)(struct file *, struct vm_area_struct *) __read_mostly;
static struct file_operations *g_status_fops __read_mostly;
static bool g_status_hooked;

static int ksu_status_mmap(struct file *file, struct vm_area_struct *vma)
{
    unsigned long size;
    struct page *status;

    if (unlikely(!ksu_selinux_hide_running || !fake_status))
        return orig_status_mmap(file, vma);

#ifdef KSU_COMPAT_USE_STATIC_KEY
    if (static_key_enabled(&fake_status_initialize_key.key))
        return orig_status_mmap(file, vma);
#else
    if (!fake_status_initialize_key)
        return orig_status_mmap(file, vma);
#endif

    status = (struct page *)fake_status;
    size = vma->vm_end - vma->vm_start;

    /* Kontrak yang sama dengan sel_mmap_handle_status() di selinuxfs.c */
    if (vma->vm_pgoff > 0 || size != PAGE_SIZE)
        return -EIO;
    if (vma->vm_flags & VM_WRITE)
        return -EPERM;
    vma->vm_flags &= ~VM_MAYWRITE;

    return remap_pfn_range(vma, vma->vm_start,
                           page_to_pfn(status),
                           size, vma->vm_page_prot);
}

static int ksu_hook_status_mmap(void)
{
    struct file_operations *fops;
    int (*my_mmap)(struct file *, struct vm_area_struct *) = ksu_status_mmap;
    int ret;

    mutex_lock(&ksu_susfs_hook_mutex);
    if (g_status_hooked) {
        mutex_unlock(&ksu_susfs_hook_mutex);
        return 0;
    }

    fops = ksu_resolve_fops("/sys/fs/selinux/status");
    if (!fops || !fops->mmap || fops->mmap == my_mmap) {
        mutex_unlock(&ksu_susfs_hook_mutex);
        return -ENOENT;
    }

    g_status_fops = fops;
    orig_status_mmap = fops->mmap;
    ret = ksu_patch_fops_slot((void **)&fops->mmap, my_mmap);
    if (ret) {
        orig_status_mmap = NULL;
        g_status_fops = NULL;
    } else {
        g_status_hooked = true;
    }
    mutex_unlock(&ksu_susfs_hook_mutex);
    return ret;
}

/* Stub ABI: dibiarkan kosong karena parent sudah skip backup check untuk SUSFS */
static void ksu_selinux_hide_prepare(void)
{
}

static int ksu_selinux_hide_hook(void)
{
    int ret_ctx, ret_attr, ret_status;

    ret_ctx    = ksu_hook_transaction_write();
    ret_attr   = ksu_hook_proc_attr_write();
    ret_status = ksu_hook_status_mmap();

    if (!g_context_hooked && !g_access_hooked &&
        !orig_proc_pid_attr_write && !g_status_hooked) {
        pr_err("selinux_hide_susfs: all hooks failed (ctx=%d attr=%d status=%d)\n",
               ret_ctx, ret_attr, ret_status);
        return -ENOSYS;
    }

    if (!g_context_hooked || !g_access_hooked ||
        !orig_proc_pid_attr_write || !g_status_hooked)
        pr_warn("selinux_hide_susfs: partial hook (ctx=%d acc=%d attr=%d status=%d)\n",
                g_context_hooked, g_access_hooked,
                !!orig_proc_pid_attr_write, g_status_hooked);
    else
        pr_info("selinux_hide_susfs: all hooks installed (ctx=1 acc=1 attr=1 status=1)\n");

    return 0;
}

static void ksu_selinux_hide_unhook(void)
{
    mutex_lock(&ksu_susfs_hook_mutex);

    if (g_write_op && g_context_hooked && orig_context_write) {
        if (ksu_patch_fops_slot((void **)&g_write_op[g_context_idx], orig_context_write))
            pr_err("selinux_hide_susfs: restore context failed\n");
        else
            g_context_hooked = false;
    }

    if (g_write_op && g_access_hooked && orig_access_write) {
        if (ksu_patch_fops_slot((void **)&g_write_op[g_access_idx], orig_access_write))
            pr_err("selinux_hide_susfs: restore access failed\n");
        else
            g_access_hooked = false;
    }

    if (!g_context_hooked && !g_access_hooked) {
        g_write_op = NULL;
        orig_context_write = NULL;
        orig_access_write = NULL;
    }

    if (g_proc_attr_fops && orig_proc_pid_attr_write) {
        if (ksu_patch_fops_slot((void **)&g_proc_attr_fops->write, orig_proc_pid_attr_write))
            pr_err("selinux_hide_susfs: restore proc attr failed\n");
        else {
            g_proc_attr_fops = NULL;
            orig_proc_pid_attr_write = NULL;
        }
    }

    if (g_status_fops && g_status_hooked && orig_status_mmap) {
        if (ksu_patch_fops_slot((void **)&g_status_fops->mmap, orig_status_mmap))
            pr_err("selinux_hide_susfs: restore status mmap failed\n");
        else {
            g_status_hooked = false;
            g_status_fops = NULL;
            orig_status_mmap = NULL;
        }
    }

    mutex_unlock(&ksu_susfs_hook_mutex);
}

/* SUSFS variant tidak menyimpan backup_sepolicy; kembalikan running
 * sesuai ABI parent selinux_hide.c.
 */
static bool ksu_selinux_hide_backup_in_use(void)
{
    return ksu_selinux_hide_running;
}

#endif /* SELINUX_HIDE_SUSFS_C */