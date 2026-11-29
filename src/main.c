#include "agentbox.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void print_usage(const char *prog) {
    fprintf(stderr,
            "Usage: %s [options] -- <command> [args...]\n"
            "\n"
            "Options:\n"
            "  --root <dir>      Chroot into directory before executing\n"
            "  --workdir <dir>   Working directory inside sandbox\n"
            "  --mem-mb <MB>     Memory limit in MiB (default: 256)\n"
            "  --pids <N>        Max processes/threads (default: 64)\n"
            "  --timeout <sec>   Kill sandboxed command after N seconds (default: 30)\n"
            "  --net             Allow network access (default: isolated)\n"
            "  --no-seccomp      Disable seccomp-BPF syscall filter\n"
            "  --verbose         Print sandbox setup details\n"
            "  -h, --help        Show this help message\n",
            prog);
}

static long parse_positive_long(const char *arg, const char *flag) {
    char *end = NULL;
    long val = strtol(arg, &end, 10);
    if (end == arg || *end != '\0' || val <= 0) {
        fprintf(stderr, "agentbox: invalid value for %s: '%s'\n", flag, arg);
        exit(2);
    }
    return val;
}

int main(int argc, char *argv[]) {
    agentbox_config_t cfg = {
        .root_dir = NULL,
        .workdir = NULL,
        .mem_limit_mb = 256,
        .pids_limit = 64,
        .timeout_sec = 30,
        .allow_net = false,
        .enable_seccomp = true,
        .verbose = false,
        .argv = NULL,
    };

    int i = 1;
    for (; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) {
            i++;
            break;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else if (strcmp(argv[i], "--root") == 0 && i + 1 < argc) {
            cfg.root_dir = argv[++i];
        } else if (strcmp(argv[i], "--workdir") == 0 && i + 1 < argc) {
            cfg.workdir = argv[++i];
        } else if (strcmp(argv[i], "--mem-mb") == 0 && i + 1 < argc) {
            cfg.mem_limit_mb = parse_positive_long(argv[++i], "--mem-mb");
        } else if (strcmp(argv[i], "--pids") == 0 && i + 1 < argc) {
            cfg.pids_limit = parse_positive_long(argv[++i], "--pids");
        } else if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) {
            cfg.timeout_sec = (int)parse_positive_long(argv[++i], "--timeout");
        } else if (strcmp(argv[i], "--net") == 0) {
            cfg.allow_net = true;
        } else if (strcmp(argv[i], "--no-seccomp") == 0) {
            cfg.enable_seccomp = false;
        } else if (strcmp(argv[i], "--verbose") == 0) {
            cfg.verbose = true;
        } else {
            fprintf(stderr, "agentbox: unknown or incomplete option '%s'\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    if (i >= argc) {
        fprintf(stderr, "agentbox: missing command after '--'\n");
        print_usage(argv[0]);
        return 2;
    }

    cfg.argv = &argv[i];
    return agentbox_run(&cfg);
}
