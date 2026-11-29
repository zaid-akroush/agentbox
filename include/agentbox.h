#ifndef AGENTBOX_H
#define AGENTBOX_H

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

typedef struct {
    const char *root_dir;
    const char *workdir;
    long mem_limit_mb;
    long pids_limit;
    int timeout_sec;
    bool allow_net;
    bool enable_seccomp;
    bool verbose;
    char *const *argv;
} agentbox_config_t;

/* Run the target command inside an isolated sandbox and return its exit code. */
int agentbox_run(const agentbox_config_t *cfg);

/* Cgroup v2 + rlimit helpers. */
int cgroup_setup(pid_t pid, long mem_mb, long pids_limit, char *out_path, size_t out_len);
void cgroup_cleanup(const char *cgroup_path);
int apply_rlimits(long mem_mb, long pids_limit);

/* Seccomp-BPF syscall filter. */
int seccomp_install_filter(void);

#endif /* AGENTBOX_H */
