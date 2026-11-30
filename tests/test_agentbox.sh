#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-./build/agentbox}"
PASS=0
FAIL=0

run_test() {
    local name="$1"
    shift
    if "$@"; then
        echo "  ok  $name"
        PASS=$((PASS + 1))
    else
        echo "  FAIL $name"
        FAIL=$((FAIL + 1))
    fi
}

test_basic_echo() {
    local out
    out=$("$BIN" -- /bin/echo "hello sandbox")
    [ "$out" = "hello sandbox" ]
}

test_exit_code_propagation() {
    local rc=0
    "$BIN" -- /bin/sh -c "exit 42" || rc=$?
    [ "$rc" -eq 42 ]
}

test_uts_hostname_isolation() {
    local out
    out=$("$BIN" -- /bin/hostname)
    [ "$out" = "agentbox" ]
}

test_network_isolation() {
    # Without --net, only loopback (lo) exists in /proc/net/dev.
    local out
    out=$("$BIN" -- /bin/sh -c "awk -F: '/:/{gsub(/ /, \"\", \$1); print \$1}' /proc/net/dev")
    [ "$out" = "lo" ]
}

test_timeout_kills_process() {
    local rc=0
    "$BIN" --timeout 1 -- /bin/sleep 10 || rc=$?
    [ "$rc" -eq 124 ]
}

test_seccomp_blocks_mount() {
    # mount(2) is blocked by our seccomp-BPF filter with EPERM.
    local rc=0
    "$BIN" -- /bin/mount -t tmpfs none /mnt 2>/dev/null || rc=$?
    [ "$rc" -ne 0 ]
}

test_seccomp_blocks_nested_userns() {
    # A nested user namespace is the usual first step of a kernel exploit.
    local rc=0
    "$BIN" -- /usr/bin/unshare -U /bin/true 2>/dev/null || rc=$?
    [ "$rc" -ne 0 ]
}

test_seccomp_blocks_chroot_escape() {
    local rc=0
    "$BIN" -- /usr/sbin/chroot / /bin/true 2>/dev/null || rc=$?
    [ "$rc" -ne 0 ]
}

test_child_processes_still_work() {
    # Plain fork/clone must keep working after the clone flag filter.
    local out
    out=$("$BIN" -- /bin/sh -c 'echo a | cat; (echo b)')
    [ "$out" = "a
b" ]
}

echo "Running agentbox integration tests ($BIN)..."
run_test "test_basic_echo" test_basic_echo
run_test "test_exit_code_propagation" test_exit_code_propagation
run_test "test_uts_hostname_isolation" test_uts_hostname_isolation
run_test "test_network_isolation" test_network_isolation
run_test "test_timeout_kills_process" test_timeout_kills_process
run_test "test_seccomp_blocks_mount" test_seccomp_blocks_mount
run_test "test_seccomp_blocks_nested_userns" test_seccomp_blocks_nested_userns
run_test "test_seccomp_blocks_chroot_escape" test_seccomp_blocks_chroot_escape
run_test "test_child_processes_still_work" test_child_processes_still_work

echo ""
echo "$PASS/$((PASS + FAIL)) tests passed"
[ "$FAIL" -eq 0 ]
