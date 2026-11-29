#include "agentbox.h"

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <unistd.h>

static int write_file_str(const char *path, const char *val) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) {
        return -1;
    }
    size_t len = strlen(val);
    ssize_t n = write(fd, val, len);
    close(fd);
    return (n == (ssize_t)len) ? 0 : -1;
}

int cgroup_setup(pid_t pid, long mem_mb, long pids_limit, char *out_path, size_t out_len) {
    char cg_dir[256];
    snprintf(cg_dir, sizeof(cg_dir), "/sys/fs/cgroup/agentbox_%d", (int)getpid());

    if (mkdir(cg_dir, 0755) != 0) {
        return -1;
    }

    char path[320];
    char val[64];

    if (mem_mb > 0) {
        snprintf(path, sizeof(path), "%s/memory.max", cg_dir);
        snprintf(val, sizeof(val), "%ld", mem_mb * 1024L * 1024L);
        (void)write_file_str(path, val);
    }

    if (pids_limit > 0) {
        snprintf(path, sizeof(path), "%s/pids.max", cg_dir);
        snprintf(val, sizeof(val), "%ld", pids_limit);
        (void)write_file_str(path, val);
    }

    snprintf(path, sizeof(path), "%s/cgroup.procs", cg_dir);
    snprintf(val, sizeof(val), "%d", (int)pid);
    if (write_file_str(path, val) != 0) {
        rmdir(cg_dir);
        return -1;
    }

    snprintf(out_path, out_len, "%s", cg_dir);
    return 0;
}

void cgroup_cleanup(const char *cgroup_path) {
    if (cgroup_path && cgroup_path[0] != '\0') {
        (void)rmdir(cgroup_path);
    }
}

int apply_rlimits(long mem_mb, long pids_limit) {
    int rc = 0;

    if (mem_mb > 0) {
        rlim_t bytes = (rlim_t)mem_mb * 1024ULL * 1024ULL;
        struct rlimit rl = {.rlim_cur = bytes, .rlim_max = bytes};
        if (setrlimit(RLIMIT_AS, &rl) != 0) {
            rc = -1;
        }
    }

    if (pids_limit > 0) {
        struct rlimit rl = {.rlim_cur = (rlim_t)pids_limit, .rlim_max = (rlim_t)pids_limit};
        if (setrlimit(RLIMIT_NPROC, &rl) != 0) {
            rc = -1;
        }
    }

    /* Prevent core dumps from leaking sandboxed memory. */
    struct rlimit core_rl = {.rlim_cur = 0, .rlim_max = 0};
    (void)setrlimit(RLIMIT_CORE, &core_rl);

    return rc;
}
