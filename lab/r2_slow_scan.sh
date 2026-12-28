#!/bin/sh
# Evasion: pemindaian lambat menyebar lintas jendela. Env: PORTS (default 20-140), DELAY (default 1500ms).
T=172.30.0.10
PORTS=${PORTS:-20-140}
DELAY=${DELAY:-1500ms}
echo "slow scan mulai $(date +%T) PORTS=$PORTS delay=$DELAY"
nmap -sT -T1 --scan-delay "$DELAY" -p "$PORTS" "$T" >/dev/null 2>&1 || true
echo "slow scan selesai $(date +%T)"
