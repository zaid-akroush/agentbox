#include "agentbox.h"

#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sched.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>

#if defined(__x86_64__)
#define EXPECTED_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define EXPECTED_ARCH AUDIT_ARCH_AARCH64
#else
#error "Unsupported architecture for seccomp BPF filter"
#endif

#define CLONE_NS_FLAGS (CLONE_NEWNS | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWUSER | \
                        CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWCGROUP)

#define DENY_SYSCALL(nr) \
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (nr), 0, 1), \
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & 0x0000ffff))

int seccomp_install_filter(void) {
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return -1;
    }

    struct sock_filter filter[] = {
        /* Verify architecture. */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, EXPECTED_ARCH, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL),

        /* Load syscall number. */
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
#if defined(__x86_64__)
        /* x32 syscalls (nr | 0x40000000) share AUDIT_ARCH_X86_64 and would skip every rule below. */
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
#endif

        /* clone3 passes flags by pointer, which BPF can't read: ENOSYS makes libc fall back to clone. */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone3, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | ENOSYS),

        /* clone with any CLONE_NEW* flag (flags are arg0 on x86_64 and aarch64). */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0])),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, CLONE_NS_FLAGS, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),

        /* Block high-risk kernel / escape syscalls with EPERM. */
        DENY_SYSCALL(SYS_ptrace),
        DENY_SYSCALL(SYS_kexec_load),
        DENY_SYSCALL(SYS_init_module),
        DENY_SYSCALL(SYS_finit_module),
        DENY_SYSCALL(SYS_delete_module),
        DENY_SYSCALL(SYS_reboot),
        DENY_SYSCALL(SYS_swapon),
        DENY_SYSCALL(SYS_swapoff),
        DENY_SYSCALL(SYS_mount),
        DENY_SYSCALL(SYS_umount2),
        DENY_SYSCALL(SYS_bpf),
        DENY_SYSCALL(SYS_userfaultfd),
        DENY_SYSCALL(SYS_keyctl),
        DENY_SYSCALL(SYS_add_key),
        DENY_SYSCALL(SYS_request_key),
        /* Namespace escapes and chroot breakouts (we are root inside the user namespace). */
        DENY_SYSCALL(SYS_unshare),
        DENY_SYSCALL(SYS_setns),
        DENY_SYSCALL(SYS_chroot),
        DENY_SYSCALL(SYS_pivot_root),
        /* New mount API would sidestep the mount/umount2 rules. */
        DENY_SYSCALL(SYS_open_tree),
        DENY_SYSCALL(SYS_move_mount),
        DENY_SYSCALL(SYS_fsopen),
        DENY_SYSCALL(SYS_fsconfig),
        DENY_SYSCALL(SYS_fsmount),
        DENY_SYSCALL(SYS_fspick),
        DENY_SYSCALL(SYS_mount_setattr),
        /* io_uring runs file and network ops without passing through seccomp. */
        DENY_SYSCALL(SYS_io_uring_setup),
        DENY_SYSCALL(SYS_io_uring_enter),
        DENY_SYSCALL(SYS_io_uring_register),
        DENY_SYSCALL(SYS_perf_event_open),
        DENY_SYSCALL(SYS_process_vm_readv),
        DENY_SYSCALL(SYS_process_vm_writev),
        DENY_SYSCALL(SYS_open_by_handle_at),

        /* Allow everything else. */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) {
        return -1;
    }
    return 0;
}
