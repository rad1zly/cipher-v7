#!/usr/bin/env bash
set -u
cd /
mkdir -p /logs/verifier
echo 0 > /logs/verifier/reward.txt
env -i PYTHONNOUSERSITE=1 PYTHONSAFEPATH=1 /usr/bin/python3 -I -S /tests/test_outputs.py
PY_RC=$?
if [ "$PY_RC" -eq 0 ]; then
    echo 1 > /logs/verifier/reward.txt
    exit 0
else
    echo 0 > /logs/verifier/reward.txt
    exit 1
fi
