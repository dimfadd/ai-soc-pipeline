#!/bin/sh
# Pemindaian port TCP connect ke target. Menghasilkan banyak flow ke port berbeda.
set -e
T=172.30.0.10
echo "port scan mulai $(date +%T)"
nmap -sT -T4 -p 1-1024 "$T" >/dev/null
nmap -sT -T4 -p 1-2048 "$T" >/dev/null
echo "port scan selesai $(date +%T)"
