#!/usr/bin/env bash
# Throwaway local Postgres 16 on a unix socket (no TCP), for development and tests.
#   bash scripts/pg-local.sh start   -> prints the env to export
#   bash scripts/pg-local.sh stop
# Data and socket live in fresh mktemp dirs under /tmp (socket paths must stay under ~100 bytes).
set -euo pipefail
cd "$(dirname "$0")/.."
STATE=.pgdata.env
PORT="${CREDENCE_PGPORT:-55502}"
BIN="${PG_BIN:-/opt/homebrew/bin}"
case "${1:-}" in
  start)
    if [ -f "$STATE" ]; then . "./$STATE"; else
      DATA="$(mktemp -d /tmp/credence-data.XXXX)"; SOCK="$(mktemp -d /tmp/credence-sock.XXXX)"
      "$BIN/initdb" -D "$DATA/pg" -U postgres -A trust --no-locale -E UTF8 >/dev/null
      printf 'DATA=%s\nSOCK=%s\n' "$DATA" "$SOCK" > "$STATE"
    fi
    "$BIN/pg_ctl" -D "$DATA/pg" -l "$DATA/server.log" -o "-p $PORT -k $SOCK -c listen_addresses='' -c max_connections=400" -w start >/dev/null
    echo "export CREDENCE_PGHOST=$SOCK CREDENCE_PGPORT=$PORT CREDENCE_TEST_PGHOST=$SOCK CREDENCE_TEST_PGPORT=$PORT"
    ;;
  stop)
    . "./$STATE"; "$BIN/pg_ctl" -D "$DATA/pg" -m fast stop
    ;;
  *) echo "usage: $0 start|stop"; exit 1 ;;
esac
