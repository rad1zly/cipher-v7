#!/usr/bin/env bash
set -e

if [ ! -f /opt/backup/state.b64 ] || [ ! -f /opt/backup/encrypted.bin ]; then
    echo "FATAL: backup files missing" >&2
    exit 1
fi

chown root:root /opt/backup/state.b64
chmod 400 /opt/backup/state.b64

# Start oracle as background daemon
/usr/bin/python3 -I -S /opt/oracle/oracle_service.py &
ORACLE_PID=$!

for i in $(seq 1 20); do
    if [ -S /var/run/backup/oracle.sock ]; then
        break
    fi
    sleep 0.3
done

if [ ! -S /var/run/backup/oracle.sock ]; then
    echo "FATAL: oracle failed to start" >&2
    kill $ORACLE_PID 2>/dev/null || true
    exit 1
fi

if ! kill -0 $ORACLE_PID 2>/dev/null; then
    echo "FATAL: oracle process died" >&2
    exit 1
fi

sleep 1

# Foreground: sleep infinity keeps container alive
# Agent connects via podman exec
exec sleep infinity