#!/usr/bin/env bash
set -euo pipefail

BIN="${1:-./build/agentbox}"
ITERATIONS=50

start_ns=$(date +%s%N)
for _ in $(seq 1 "$ITERATIONS"); do
    "$BIN" -- /bin/true
done
end_ns=$(date +%s%N)

elapsed_ms=$(( (end_ns - start_ns) / 1000000 ))
avg_ms=$(awk "BEGIN { printf \"%.2f\", $elapsed_ms / $ITERATIONS }")

echo "agentbox startup benchmark: $ITERATIONS runs in ${elapsed_ms}ms (${avg_ms}ms avg per sandbox)"
