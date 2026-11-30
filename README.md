# agentbox

[![CI](https://github.com/zaid-akroush/agentbox/actions/workflows/ci.yml/badge.svg)](https://github.com/zaid-akroush/agentbox/actions/workflows/ci.yml)
![C](https://img.shields.io/badge/C-11-blue)
![Linux](https://img.shields.io/badge/platform-Linux-lightgrey)
![License](https://img.shields.io/badge/license-MIT-green)

A lightweight Linux sandbox in C11 for running untrusted commands and AI-generated code, built directly on kernel **namespaces**, **cgroups v2** / **`setrlimit`**, and a raw **seccomp-BPF** syscall filter. Zero external dependencies.

```bash
agentbox --mem-mb 128 --pids 32 --timeout 5 -- python3 untrusted.py
```

## How it works

1. **Linux Namespaces (`src/ns.c`)**
   Spawns the target inside `CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWUTS | CLONE_NEWIPC | CLONE_NEWNS` (and `CLONE_NEWNET` by default, unless `--net` is passed). Writes `uid_map`/`gid_map` via a synchronization pipe before `execvp` so it can run rootless.
2. **Resource Limits (`src/cgroup.c`)**
   Creates a transient cgroup v2 (`memory.max`, `pids.max`) when cgroup v2 is writable, and applies `setrlimit` (`RLIMIT_AS`, `RLIMIT_NPROC`, `RLIMIT_CORE=0`) inside the child as a fallback.
3. **Seccomp-BPF Filter (`src/seccomp.c`)**
   Installs a raw kernel BPF program (`PR_SET_NO_NEW_PRIVS` + `SECCOMP_MODE_FILTER`) supporting `x86_64` and `aarch64`, blocking high-risk syscalls with `EPERM`: kernel/module control (`kexec_load`, `init_module`, `bpf`, `perf_event_open`, …), nested namespaces (`unshare`, `setns`, `clone` with `CLONE_NEW*`), chroot breakouts (`chroot`, `pivot_root`), both mount APIs (`mount`, `fsopen`, `open_tree`, …), `io_uring`, and cross-process memory access (`ptrace`, `process_vm_*`). On x86_64 it kills x32-ABI syscalls, which would otherwise skip the filter.
4. **Wall-Clock Timeout**
   Monitors the sandboxed child and kills it with `SIGKILL` (exit code `124`) if it exceeds `--timeout`.

## What it does not protect

agentbox is a learning project, not a hardened sandbox. Know these limits before you run untrusted code in it:

- **The filesystem is shared by default.** Without `--root`, the command sees and can write everything your user can. Pass `--root` with a prepared directory to restrict it.
- **The seccomp filter is a denylist.** Syscalls it doesn't name are allowed, and new kernels add new ones. Production sandboxes (gVisor, Firecracker, bubblewrap with a strict profile) use allowlists or a separate kernel.
- **It relies on unprivileged user namespaces.** Some distros disable them, and they enlarge the kernel attack surface the sandboxed code can reach.

## Build & test (Linux)

```bash
make build       # compiles ./build/agentbox (-Wall -Wextra -Werror)
make test        # runs integration tests (namespaces, timeout, seccomp)
make test-asan   # same tests compiled with ASan + UBSan
make bench       # measures average sandbox spawn latency
```

## Options

```
--root <dir>      Chroot into directory before executing
--workdir <dir>   Working directory inside sandbox
--mem-mb <MB>     Memory limit in MiB (default: 256)
--pids <N>        Max processes/threads (default: 64)
--timeout <sec>   Kill sandboxed command after N seconds (default: 30)
--net             Allow network access (default: isolated)
--no-seccomp      Disable seccomp-BPF syscall filter
--verbose         Print sandbox setup details
```

## License

MIT — see [LICENSE](LICENSE).
