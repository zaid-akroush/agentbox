#include "agentbox.h"

#include <errno.h>
#include <fcntl.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define CHILD_STACK_SIZE (1024 * 1024)

typedef struct {
    const agentbox_config_t *cfg;
    int sync_pipe_read;
    int sync_pipe_write;
} child_args_t;

static int write_proc_file(const char *path, const char *content) {
    int fd = open(path, O_WRONLY);
    if (fd < 0) {
        return -1;
    }
    size_t len = strlen(content);
    ssize_t n = write(fd, content, len);
    int saved_errno = errno;
    close(fd);
    errno = saved_errno;
    return (n == (ssize_t)len) ? 0 : -1;
}

static int map_user_namespace(pid_t child_pid, uid_t uid, gid_t gid) {
    char path[128];
    char buf[128];

    snprintf(path, sizeof(path), "/proc/%d/setgroups", child_pid);
    (void)write_proc_file(path, "deny");

    snprintf(path, sizeof(path), "/proc/%d/uid_map", child_pid);
    snprintf(buf, sizeof(buf), "0 %u 1\n", (unsigned)uid);
    if (write_proc_file(path, buf) < 0) {
        return -1;
    }

    snprintf(path, sizeof(path), "/proc/%d/gid_map", child_pid);
    snprintf(buf, sizeof(buf), "0 %u 1\n", (unsigned)gid);
    if (write_proc_file(path, buf) < 0) {
        return -1;
    }
    return 0;
}

static int child_entry(void *arg) {
    child_args_t *cargs = (child_args_t *)arg;
    const agentbox_config_t *cfg = cargs->cfg;
    close(cargs->sync_pipe_write);

    /* Wait for parent to finish uid_map / gid_map and cgroup setup. */
    char ready = 0;
    if (read(cargs->sync_pipe_read, &ready, 1) != 1) {
        _exit(126);
    }
    close(cargs->sync_pipe_read);

    if (sethostname("agentbox", 8) != 0 && cfg->verbose) {
        perror("agentbox: sethostname");
    }

    /* Make mount propagation private so mounts don't leak to the host. */
    (void)mount(NULL, "/", NULL, MS_REC | MS_PRIVATE, NULL);

    if (cfg->root_dir != NULL) {
        if (chroot(cfg->root_dir) != 0) {
            perror("agentbox: chroot");
            _exit(126);
        }
        if (chdir("/") != 0) {
            perror("agentbox: chdir(/)");
            _exit(126);
        }
    }

    if (cfg->workdir != NULL) {
        if (chdir(cfg->workdir) != 0) {
            perror("agentbox: chdir(workdir)");
            _exit(126);
        }
    }

    /* Best-effort private /proc mount for the new PID namespace. */
    (void)mount("proc", "/proc", "proc", MS_NOSUID | MS_NOEXEC | MS_NODEV, NULL);

    if (apply_rlimits(cfg->mem_limit_mb, cfg->pids_limit) != 0 && cfg->verbose) {
        fprintf(stderr, "agentbox: warning: some rlimits could not be applied\n");
    }

    if (cfg->enable_seccomp) {
        if (seccomp_install_filter() != 0) {
            perror("agentbox: seccomp");
            _exit(126);
        }
    }

    execvp(cfg->argv[0], cfg->argv);
    perror("agentbox: execvp");
    _exit(127);
}

static double elapsed_sec(struct timespec start) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double)(now.tv_sec - start.tv_sec) +
           (double)(now.tv_nsec - start.tv_nsec) / 1e9;
}

int agentbox_run(const agentbox_config_t *cfg) {
    uid_t orig_uid = getuid();
    gid_t orig_gid = getgid();

    int sync_pipe[2];
    if (pipe(sync_pipe) != 0) {
        perror("agentbox: pipe");
        return 1;
    }

    char *stack = malloc(CHILD_STACK_SIZE);
    if (!stack) {
        perror("agentbox: malloc");
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        return 1;
    }

    int flags = SIGCHLD | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWUTS |
                CLONE_NEWIPC | CLONE_NEWNS;
    if (!cfg->allow_net) {
        flags |= CLONE_NEWNET;
    }

    child_args_t cargs = {
        .cfg = cfg,
        .sync_pipe_read = sync_pipe[0],
        .sync_pipe_write = sync_pipe[1],
    };

    struct timespec start_ts;
    clock_gettime(CLOCK_MONOTONIC, &start_ts);

    pid_t pid = clone(child_entry, stack + CHILD_STACK_SIZE, flags, &cargs);
    if (pid < 0) {
        perror("agentbox: clone");
        free(stack);
        close(sync_pipe[0]);
        close(sync_pipe[1]);
        return 1;
    }

    close(sync_pipe[0]);

    if (map_user_namespace(pid, orig_uid, orig_gid) != 0 && cfg->verbose) {
        fprintf(stderr, "agentbox: warning: failed to write uid/gid map\n");
    }

    char cgroup_path[256] = {0};
    if (cgroup_setup(pid, cfg->mem_limit_mb, cfg->pids_limit, cgroup_path,
                     sizeof(cgroup_path)) == 0) {
        if (cfg->verbose) {
            fprintf(stderr, "agentbox: cgroup active at %s\n", cgroup_path);
        }
    } else if (cfg->verbose) {
        fprintf(stderr, "agentbox: cgroup v2 unavailable, using rlimit fallback\n");
    }

    /* Release child to exec. */
    if (write(sync_pipe[1], "1", 1) != 1) {
        perror("agentbox: sync write");
    }
    close(sync_pipe[1]);

    int status = 0;
    int exit_code = 1;
    struct timespec poll_sleep = {.tv_sec = 0, .tv_nsec = 5 * 1000 * 1000};

    for (;;) {
        pid_t w = waitpid(pid, &status, WNOHANG);
        if (w == pid) {
            if (WIFEXITED(status)) {
                exit_code = WEXITSTATUS(status);
            } else if (WIFSIGNALED(status)) {
                exit_code = 128 + WTERMSIG(status);
            }
            break;
        }
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            perror("agentbox: waitpid");
            break;
        }
        if (cfg->timeout_sec > 0 && elapsed_sec(start_ts) >= (double)cfg->timeout_sec) {
            kill(pid, SIGKILL);
            (void)waitpid(pid, &status, 0);
            if (cfg->verbose) {
                fprintf(stderr, "agentbox: timed out after %ds\n", cfg->timeout_sec);
            }
            exit_code = 124;
            break;
        }
        nanosleep(&poll_sleep, NULL);
    }

    cgroup_cleanup(cgroup_path);
    free(stack);
    return exit_code;
}
