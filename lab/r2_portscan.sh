#!/bin/sh
# Port scan TCP connect berparameter. Env: PORTS (default 1-1024), TIMING (default T4).
T=172.30.0.10
PORTS=${PORTS:-1-1024}
TIMING=${TIMING:-T4}
echo "port scan mulai $(date +%T) PORTS=$PORTS $TIMING"
nmap -sT -$TIMING -p "$PORTS" "$T" >/dev/null 2>&1 || true
echo "port scan selesai $(date +%T)"
