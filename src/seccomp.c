#include "agentbox.h"

#include <errno.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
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
