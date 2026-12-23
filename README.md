<h1 align="center">agentbox</h1>

<p align="center">
  <b>A small Linux sandbox for untrusted commands and AI-generated code.</b><br>
  Written in C11 on namespaces, cgroups v2 and seccomp-BPF, with no dependencies and no root needed.
</p>

<p align="center">
  <a href="#installation">Installation</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#security-limits">Security limits</a>
</p>

<p align="center">
  <a href="https://github.com/zaid-akroush/agentbox/actions/workflows/ci.yml"><img alt="CI status" src="https://github.com/zaid-akroush/agentbox/actions/workflows/ci.yml/badge.svg"></a>
  <a href="LICENSE"><img alt="MIT license" src="https://img.shields.io/badge/license-MIT-blue"></a>
  <img alt="C11" src="https://img.shields.io/badge/C-11-555">
  <img alt="Linux on x86_64 and aarch64" src="https://img.shields.io/badge/Linux-x86__64%20%7C%20aarch64-555">
</p>

<p align="center">
  <img src=".github/demo.png" width="760" alt="Terminal session: inside agentbox the hostname is agentbox, ps shows one process, curl cannot resolve a host, unshare is refused, and a 60-second sleep is killed after 2 seconds with exit code 124">
</p>

## Highlights

- **Isolated by default.** The command gets its own user, PID, mount, hostname and IPC namespaces, and a network with only a loopback interface.
- **Runs without root.** It maps your user to root inside a new user namespace.
- **Limits memory, processes and time.** The defaults are 256 MiB, 64 processes and 30 seconds.
- **Filters syscalls.** A hand-written BPF program refuses `ptrace`, `bpf`, `mount`, `unshare`, `io_uring` and other calls used in escapes.
- **Starts in about 6 ms.** That is the average of 50 runs of `/bin/true` under WSL2. Run `make bench` to measure your machine.

> [!WARNING]
> agentbox is a learning project, not a hardened sandbox. By default the command can read and write every file that you can. Read [Security limits](#security-limits) first.

## Installation

You need Linux, `make` and a C compiler.

```bash
git clone https://github.com/zaid-akroush/agentbox
cd agentbox
make
./build/agentbox -- echo "hello from the sandbox"
```

agentbox needs unprivileged user namespaces, which some distributions restrict. If it fails there, run it with `sudo`.

## Usage

Put the options first, then `--`, then the command:

```bash
agentbox --mem-mb 128 --pids 32 --timeout 5 -- python3 untrusted.py
```

| Option | Effect | Default |
| --- | --- | --- |
| `--root <dir>` | Chroot into a directory first | host filesystem |
| `--workdir <dir>` | Set the working directory inside the sandbox | current directory |
| `--mem-mb <MB>` | Limit memory, in MiB | 256 |
| `--pids <N>` | Limit processes and threads | 64 |
| `--timeout <sec>` | Kill the command after this many seconds | 30 |
| `--net` | Allow network access | off |
| `--no-seccomp` | Turn off the syscall filter | filter on |
| `--verbose` | Print sandbox setup details | off |

agentbox exits with the command's own exit code, or `124` if the command timed out.

## How it works

| Step | Source | What happens |
| --- | --- | --- |
| Namespaces | [`src/ns.c`](src/ns.c) | `clone` starts the child in new namespaces. The child waits on a pipe until the parent has written `uid_map` and `gid_map`. |
| Limits | [`src/cgroup.c`](src/cgroup.c) | Sets `memory.max` and `pids.max` in a temporary cgroup when cgroup v2 is writable. Always sets `setrlimit` limits too. |
| Syscall filter | [`src/seccomp.c`](src/seccomp.c) | Returns `EPERM` for blocked calls. On x86_64 it kills x32 calls, which would otherwise skip the filter. |
| Timeout | [`src/ns.c`](src/ns.c) | The parent sends `SIGKILL` when the time is up. |

## Security limits

- **The filesystem is shared by default.** Pass `--root` with a prepared directory to restrict it.
- **The syscall filter is a denylist.** It allows every call that it does not name, including calls that new kernels add. Production sandboxes such as gVisor and Firecracker use an allowlist or a separate kernel.
- **User namespaces expose more of the kernel** to the sandboxed code.
- **Without a writable cgroup, the memory limit applies to each process**, not to the whole sandbox. This is the usual case when you run without root.

## Development

```bash
make test        # 9 integration tests
make test-asan   # the same tests with AddressSanitizer and UBSan
make bench       # average startup time
```

## License

agentbox is released under the [MIT License](LICENSE).
