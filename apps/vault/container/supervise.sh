#!/bin/bash
# SPDX-License-Identifier: BUSL-1.1
# Runs connect-sync and connect-api side by side in one container. They share
# the data dir (same filesystem) and talk over the bus on loopback with fixed
# ports, so no broadcast discovery (NET_BROADCAST) is needed. If either exits,
# the other is stopped and the container exits with that status, so the
# Durable Object sees one clear exit and starts a fresh instance next time.
# SIGTERM (or INT) stops both and exits 143.
#
# It prints nothing and never reads or lists its environment: both processes
# inherit it untouched. No tracing (set -x) here, ever.
set -u

export OP_LOG_LEVEL="${OP_LOG_LEVEL:-warn}"

OP_HTTP_PORT=8081 OP_BUS_PORT=11221 OP_BUS_PEERS=127.0.0.1:11220 connect-sync &
sync_pid=$!
OP_HTTP_PORT=8080 OP_BUS_PORT=11220 OP_BUS_PEERS=127.0.0.1:11221 connect-api &
api_pid=$!

stop() { kill -TERM "$api_pid" "$sync_pid" 2>/dev/null; }
trap 'stop; wait; exit 143' TERM INT

wait -n "$api_pid" "$sync_pid"
status=$?
stop
wait
exit "$status"
