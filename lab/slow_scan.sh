#!/bin/sh
# Evasion: pemindaian lambat dengan jeda antar-probe supaya menyebar lintas jendela.
T=172.30.0.10
echo "slow scan mulai $(date +%T)"
nmap -sT -T1 --scan-delay 1500ms -p 20-140 "$T" >/dev/null
echo "slow scan selesai $(date +%T)"
