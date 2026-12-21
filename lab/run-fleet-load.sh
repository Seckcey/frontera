#!/usr/bin/env bash
# Synthetic, loopback-only. No installed gateway, credentials or public endpoints.
set -euo pipefail
cd "$(dirname "$0")/../server"
if [[ $(uname -s) != Linux ]]; then
    echo "Run the full relay load test on Linux." >&2
    exit 2
fi
limit=$(ulimit -Sn)
if [[ $limit != unlimited && $limit -lt 8192 ]]; then
    ulimit -Sn 8192 || { echo "Need at least 8192 open files for both ends of the sockets." >&2; exit 2; }
fi
exec nice -n 10 go test -tags=fleetload -short=false -count=1 -timeout=3m -v -run '^TestFleetRelayLoad$' ./internal/managed
